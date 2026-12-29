"""Event-driven SQLite WAL dispatch engine and reconciler (v0.3.0)."""

from __future__ import annotations

import errno
import os
import re
import select
import sqlite3
import stat
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fulcrum.codex_cutover import promote_route_to_active_tx
from fulcrum.codex_guard import WakeStateSnapshot, snapshot_wake_dispatch_state, verify_queued_codex_routes
from fulcrum.codex_host import CodexHostSource, build_codex_classifier, resolve_codex_policy
from fulcrum.codex_readiness import summarize_dispatcher_readiness
from fulcrum.events_metrics import KNOWN_OUTCOME_REASONS
from fulcrum.codex_ownership import (
    VerifiedCodexRow,
    dispatcher_has_remote_submitter,
    is_codex_row_verified_for_reserve,
    reconcile_legacy_claims_before_reserve,
)
from fulcrum.events_adapters import VALID_ROUTES, AdapterResult, DispatchTarget, RouteAdapter, route_for_address
from fulcrum.events_dispatch import persist_intent_resolved_tx
from fulcrum.events_revalidate import (
    WAKE_RECEIPT_ROUTES, broker_transaction_busy, freeze_corrupt_wake_state_in_tx, revalidate_before_effect_tx,
)
from fulcrum.events_store import (
    ROUTE_MODES, STATES, Tx, apply_individual_results, cli_events, ensure_schema_in_tx,
    fetch_active_candidate_page, insert_observe_decisions,
    load_reservation_state, open_inotify, open_private_sqlite, query_metrics_snapshot,
    row_to_target, scan_legacy_inbox_dir,
)
from fulcrum.storage import StorageLayout

_VALID_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")

__all__ = ["EventDispatcher", "ROUTE_MODES", "STATES", "route_for_address", "run_cli_events"]


def run_cli_events(
    cmd: str,
    layout: StorageLayout,
    *,
    db_path: str | None = None,
    route: str | None = None,
    mode: str | None = None,
    as_json: bool = False,
) -> int:
    return cli_events(cmd, layout, db_path=db_path, route=route, mode=mode, as_json=as_json)


class EventDispatcher:
    """Persistent WAL event-driven dispatcher with single-route ownership and reconciliation."""

    def __init__(
        self, db_path: Path, *, adapters: dict[str, RouteAdapter] | None = None,
        is_revoked: Callable[[str], bool] | None = None, max_inflight_per_recipient: int = 2,
        max_attempts: int = 5, max_hops: int = 4, base_backoff_s: float = 1.0,
        safety_reconcile_s: float = 15.0, legacy_inbox_dir: Path | None = None,
        extra_wake_fd: int | None = None, codex_classifier: Callable[[str], str] | None = None,
        codex_policy: str | None = None, remote_submitter_ready: Callable[[], bool] | bool | None = None,
        layout: StorageLayout | None = None, host_source: CodexHostSource | None = None,
    ) -> None:
        self.db_path = db_path
        self._layout = layout if layout is not None else StorageLayout.resolve()
        self._host_source, self._explicit_codex_policy_arg = host_source, codex_policy
        self._codex_policy_valid = codex_policy is None or codex_policy in ("transition_observe", "strict")
        self._lock, self.conn = threading.RLock(), None
        self._wake_r: int | None = None
        self._wake_w: int | None = None
        self._inotify_fd: int | None = None
        self._extra_wake_fd = extra_wake_fd
        self._db_identity: tuple[int, int] | None = None
        self._bus_root_identity: tuple[int, int] | None = None
        self._db_identity_valid = self._schema_valid_on_open = self._closed = False
        try:
            from fulcrum.codex_cutover import capture_sqlite_open_identities
            from fulcrum.codex_io import consume_last_prep_token
            from fulcrum.codex_sqlite import init_dispatcher_schema
            try:
                _st0 = os.lstat(db_path)
                existed_nonempty = stat.S_ISREG(_st0.st_mode) and _st0.st_size > 0
            except FileNotFoundError: existed_nonempty = False
            except OSError: existed_nonempty = True
            self.conn, self._db_identity, bus_id, self._db_identity_valid = capture_sqlite_open_identities(db_path, open_private_sqlite)
            self._bus_root_identity = bus_id if db_path.parent.name == "bus-v1" else None
            _prep = consume_last_prep_token()
            _can_init = (not existed_nonempty) and self._db_identity_valid and self._db_identity is not None and (_prep is None or (_prep[0] and self._db_identity == _prep[1]))
            self._schema_valid_on_open = init_dispatcher_schema(self.conn, self._lock, existed_nonempty=(not _can_init))
            self._adapters: dict[str, RouteAdapter] = dict(adapters or {})
            self._is_revoked = is_revoked or (lambda _addr: False)
            self._codex_classifier = build_codex_classifier(self._layout, source=host_source) if (codex_classifier is None and host_source is not None) else codex_classifier
            self._codex_policy = (("strict" if not self._codex_policy_valid else codex_policy) if codex_policy is not None else ("strict" if self._codex_classifier is not None else resolve_codex_policy(self._layout)))
            self._remote_submitter_ready = remote_submitter_ready
            self.max_inflight_per_recipient, self.max_attempts = max(1, int(max_inflight_per_recipient)), max(1, int(max_attempts))
            self.max_hops, self.base_backoff_s, self.safety_reconcile_s = max(1, int(max_hops)), max(0.01, float(base_backoff_s)), max(0.1, float(safety_reconcile_s))
            self.legacy_inbox_dir = legacy_inbox_dir
            self._legacy_cursor: dict[str, tuple[int, int]] = {}
            self._wake_r, self._wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            self._inotify_fd = open_inotify(legacy_inbox_dir)
            self._rr_cursor, self._empty_queue_ai_calls = 0, 0
        except Exception:
            self.close()
            raise

    def __enter__(self) -> EventDispatcher: return self
    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None: self.close()
    def __del__(self) -> None: self.close()
    def _ensure_open(self) -> sqlite3.Connection:
        if self._closed or self.conn is None: raise ValueError("EventDispatcher is closed")
        return self.conn
    def _tx(self) -> Tx: return Tx(self._ensure_open(), self._lock)
    def close(self) -> None:
        with self._lock:
            if self._closed: return
            self._closed = True
            for attr in ("_wake_r", "_wake_w", "_inotify_fd"):
                fd = getattr(self, attr, None)
                setattr(self, attr, None)
                if fd is not None:
                    try: os.close(fd)
                    except OSError: pass
            if self.conn is not None:
                conn, self.conn = self.conn, None
                try: conn.close()
                except (OSError, sqlite3.Error): pass
    def signal_wake(self) -> None:
        wfd = self._wake_w
        if self._closed or wfd is None: return
        try: os.write(wfd, b"w")
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK): raise

    def _check_bound_identity(self, *, for_active: bool = True) -> None:
        msg = "Cannot promote route to active: non_canonical_bus_db" if for_active else "non_canonical_bus_db"
        if not self._db_identity_valid or self._db_identity is None: raise ValueError(msg)
        from fulcrum.codex_io import stat_path_identity
        if stat_path_identity(self.db_path) != self._db_identity: raise ValueError(msg)
        if self._bus_root_identity is not None and stat_path_identity(self.db_path.parent, is_dir=True) != self._bus_root_identity: raise ValueError(msg)
    def set_route_mode(self, route: str, mode: str, *, now: float | None = None) -> None:
        with self._lock: self._ensure_open()
        if route not in VALID_ROUTES: raise ValueError(f"Unknown route {route!r}")
        if mode not in ROUTE_MODES: raise ValueError(f"Invalid mode {mode!r}")
        self._check_bound_identity(for_active=(mode == "active"))
        if mode == "active" and route in ("codex_local", "codex_remote"):
            from fulcrum.codex_promotion import promote_codex_route_dispatcher
            promote_codex_route_dispatcher(self, route, now=now); return
        from fulcrum.codex_context import DbIdentityMismatchError, DbSchemaDataError, enforce_private_db_mode, inspect_notify_canonical_context, verify_private_db_mode_and_identity
        from fulcrum.codex_cutover import verify_non_codex_post_chmod
        from fulcrum.codex_guard import snapshot_wake_dispatch_state
        from fulcrum.codex_io import bounded_transaction, cooperative_bus_locks
        from fulcrum.codex_sqlite import apply_route_suspension_tx, validate_db_schema_and_types
        if mode == "active" and not self._schema_valid_on_open: raise DbSchemaDataError("missing_core_table")
        if mode == "active" and not inspect_notify_canonical_context(self._layout): raise ValueError("Cannot promote route to active: non_canonical_bus_db")
        bus_dir = self.db_path.parent
        def _apply() -> None:
            with Tx(self._ensure_open(), self._lock, exclusive=(mode == "active"), require_locks=(mode == "active")):
                conn, ts = self._ensure_open(), (time.time() if now is None else float(now))
                self._check_bound_identity(for_active=(mode == "active"))
                if mode == "active":
                    validate_db_schema_and_types(conn, require_core_tables=True); ensure_schema_in_tx(conn)
                    wake_before = snapshot_wake_dispatch_state(bus_dir / "wake-dispatch.json") if route in WAKE_RECEIPT_ROUTES else None
                    promote_route_to_active_tx(conn, route, ts, db_path=self.db_path, wake_snap=wake_before)
                    conn.execute("INSERT INTO routes(route, mode, updated_at) VALUES (?, ?, ?) ON CONFLICT(route) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at", (route, mode, ts))
                    try: verify_non_codex_post_chmod(self._layout, self.db_path, route, self._db_identity, self._bus_root_identity, wake_before)
                    except DbIdentityMismatchError as exc: raise ValueError("Cannot promote route to active: non_canonical_bus_db") from exc
                else:
                    apply_route_suspension_tx(conn, route, mode, ts, existed_nonempty=True)
                    try: enforce_private_db_mode(self.db_path, expected_db_id=self._db_identity, expected_bus_id=self._bus_root_identity)
                    except DbIdentityMismatchError as exc: raise ValueError("non_canonical_bus_db") from exc
                    if not verify_private_db_mode_and_identity(self.db_path, self._db_identity, self._bus_root_identity): raise ValueError("non_canonical_bus_db")
        if mode == "active":
            ctx = cooperative_bus_locks(self._layout.state_dir, bus_dir) if (self._layout.state_dir.is_dir() or bus_dir.name == "bus-v1") else bounded_transaction(bus_dir)
            with ctx: _apply()
        else: _apply()
    def has_remote_submitter(self) -> bool:
        if self._remote_submitter_ready is not None:
            return bool(self._remote_submitter_ready()) if callable(self._remote_submitter_ready) else bool(self._remote_submitter_ready)
        return dispatcher_has_remote_submitter(self)
    def route_modes(self) -> dict[str, str]:
        with self._lock:
            return {row["route"]: row["mode"] for row in self._ensure_open().execute("SELECT route, mode FROM routes ORDER BY route").fetchall()}

    def revert_route(self, route: str, *, now: float | None = None) -> dict[str, int]:
        """Suspend new dispatches on route, reconcile attempting rows, and restore legacy mode."""
        self._ensure_open()
        if route not in VALID_ROUTES: raise ValueError(f"Unknown route {route!r}")
        self._check_bound_identity(for_active=False)
        ts = time.time() if now is None else float(now)
        from fulcrum.codex_context import DbIdentityMismatchError, enforce_private_db_mode, verify_private_db_mode_and_identity
        from fulcrum.codex_sqlite import apply_route_suspension_tx
        with self._tx():
            self._check_bound_identity(for_active=False)
            reconciled = apply_route_suspension_tx(self._ensure_open(), route, "legacy", ts, existed_nonempty=True)
            try: enforce_private_db_mode(self.db_path, expected_db_id=self._db_identity, expected_bus_id=self._bus_root_identity)
            except DbIdentityMismatchError as exc: raise ValueError("non_canonical_bus_db") from exc
            if not verify_private_db_mode_and_identity(self.db_path, self._db_identity, self._bus_root_identity): raise ValueError("non_canonical_bus_db")
        self.signal_wake()
        return {"reconciled_inflight": reconciled}

    def persist_intent_resolved(
        self,
        target: DispatchTarget,
        *,
        event_type: str = "wake",
        expect_reply: bool = False,
        is_receipt: bool = False,
        is_terminal_reply: bool = False,
        source_type: str = "bus.v1",
        signal: bool = True,
        now: float | None = None,
        outcome_reason_override: str | None = None,
        authoritative_route: bool = True,
    ) -> tuple[str, str, str, str]:
        """Persist intent atomically and return effective (route, state, outcome_reason, lease_owner)."""
        if not _VALID_ID_RE.fullmatch(target.message_id): raise ValueError("Invalid message_id UUID")
        if target.route not in VALID_ROUTES: raise ValueError(f"Unsupported route {target.route!r}")
        if (target.recipient not in ("broadcast", "all") and ":" not in target.recipient) or ":" not in target.sender: raise ValueError("Invalid sender or recipient address")
        if outcome_reason_override is not None and outcome_reason_override != "" and outcome_reason_override not in KNOWN_OUTCOME_REASONS: raise ValueError("Unsupported outcome_reason_override")
        ts = time.time() if now is None else float(now)
        suppress = target.recipient == target.sender or target.recipient in ("broadcast", "all") or is_receipt or is_terminal_reply
        reason = "suppressed_silent" if suppress else ("max_hops" if target.hop > self.max_hops else ("expired" if target.expires_at_epoch <= ts else (outcome_reason_override or "")))
        assert self.conn is not None
        inserted_new, eff = persist_intent_resolved_tx(
            self._ensure_open(), self._lock, target, event_type=event_type, expect_reply=expect_reply,
            is_receipt=is_receipt, is_terminal_reply=is_terminal_reply, source_type=source_type,
            signal=signal, reason=reason, ts=ts, authoritative_route=authoritative_route,
        )
        if inserted_new and signal and reason == "":
            self.signal_wake()
        return eff

    def persist_intent(
        self,
        target: DispatchTarget,
        *,
        event_type: str = "wake",
        expect_reply: bool = False,
        is_receipt: bool = False,
        is_terminal_reply: bool = False,
        source_type: str = "bus.v1",
        signal: bool = True,
        now: float | None = None,
        outcome_reason_override: str | None = None,
    ) -> str:
        """Persist dispatch intent durably before signaling any consumer."""
        _route, state, reason, _lease = self.persist_intent_resolved(
            target,
            event_type=event_type,
            expect_reply=expect_reply,
            is_receipt=is_receipt,
            is_terminal_reply=is_terminal_reply,
            source_type=source_type,
            signal=signal,
            now=now,
            outcome_reason_override=outcome_reason_override,
        )
        return reason or state

    def scan_legacy_inbox(self) -> int:
        """Observe closed local legacy files by (mtime_ns, size) without executing as commands."""
        return scan_legacy_inbox_dir(self.legacy_inbox_dir, self._legacy_cursor)

    def reconcile_startup(self, *, now: float | None = None, stale_attempt_s: float = 30.0) -> dict[str, int]:
        """Recover unsignaled persisted rows and stale attempting rows without blind resends."""
        ts = time.time() if now is None else float(now)
        with self._tx():
            assert self.conn is not None
            c1 = self.conn.execute(
                "UPDATE dispatches SET state = 'queued', queued_at = COALESCE(queued_at, ?) "
                "WHERE state = 'persisted' AND outcome_reason = ''",
                (ts,),
            )
            c2 = self.conn.execute(
                "UPDATE dispatches SET state = 'queued', outcome_reason = 'uncertain', "
                "lease_owner = '', next_retry_at = COALESCE(next_retry_at, ?) "
                "WHERE state = 'attempting' AND COALESCE(attempt_started_at, 0) <= ?",
                (ts, ts - stale_attempt_s),
            )
        self.scan_legacy_inbox()
        return {"promoted_persisted": c1.rowcount, "recovered_uncertain": c2.rowcount}

    def _reconcile_uncertain_rows(self, ts: float) -> int:
        with self._lock:
            assert self.conn is not None
            rows = self.conn.execute(
                "SELECT * FROM dispatches WHERE state = 'queued' AND outcome_reason = 'uncertain' "
                "AND (next_retry_at IS NULL OR next_retry_at <= ?) ORDER BY created_at_epoch, id LIMIT 64",
                (ts,),
            ).fetchall()
        resolved = 0
        for row in rows:
            adapter = self._adapters.get(row["route"])
            probed = adapter.probe_status(row_to_target(row)) if adapter is not None else None
            lease = (row["id"], row["lease_owner"], row["ownership_version"])
            with self._tx():
                assert self.conn is not None
                if probed in ("accepted", "native_started"):
                    new_state = "native_started" if probed == "native_started" else "adapter_accepted"
                    cur = self.conn.execute(
                        "UPDATE dispatches SET state = ?, outcome_reason = '', "
                        "accepted_at = COALESCE(accepted_at, ?), next_retry_at = NULL "
                        "WHERE id = ? AND state = 'queued' AND outcome_reason = 'uncertain' "
                        "AND lease_owner = ? AND ownership_version = ?",
                        (new_state, ts, *lease),
                    )
                    resolved += cur.rowcount
                elif row["attempts"] >= self.max_attempts:
                    # Exhausted uncertain rows settle cleanly without looping or blind-resending.
                    self.conn.execute(
                        "UPDATE dispatches SET outcome_reason = 'uncertain_exhausted', next_retry_at = NULL "
                        "WHERE id = ? AND state = 'queued' AND outcome_reason = 'uncertain' "
                        "AND lease_owner = ? AND ownership_version = ?",
                        lease,
                    )
                else:
                    self.conn.execute(
                        "UPDATE dispatches SET attempts = attempts + 1, next_retry_at = ? "
                        "WHERE id = ? AND state = 'queued' AND outcome_reason = 'uncertain' "
                        "AND lease_owner = ? AND ownership_version = ?",
                        (ts + self.base_backoff_s * (2 ** min(row["attempts"], 5)), *lease),
                    )
        return resolved

    def _record_observe_only(self, rows: list[sqlite3.Row], ts: float) -> None:
        assert self.conn is not None
        insert_observe_decisions(self.conn, self._lock, rows, ts, self._is_revoked)

    def _reserve_batch(
        self,
        worker_id: str,
        ts: float,
        verified_codex: dict[int, VerifiedCodexRow],
        max_batch: int = 8,
        *,
        expected_wake_digest: str | None = None,
    ) -> list[sqlite3.Row]:
        """Reserve work for active routes enforcing fairness, FIFO, verification, and wake-receipt binding."""
        reserved: list[sqlite3.Row] = []
        with self._tx():
            assert self.conn is not None
            cur_snap = snapshot_wake_dispatch_state(self.db_path.parent / "wake-dispatch.json")
            if cur_snap.corrupt:
                freeze_corrupt_wake_state_in_tx(self.conn)
            wake_changed = cur_snap.corrupt or (
                expected_wake_digest is not None and cur_snap.digest != expected_wake_digest
            )
            if verified_codex and broker_transaction_busy(self.db_path.parent):
                verified_codex = {}
            inflight, blocked_corrs = load_reservation_state(self.conn, ts)
            eligible_by_recipient: dict[str, list[sqlite3.Row]] = {}
            earliest_by_corr: dict[str, tuple[float, int]] = {}
            cursor_ts, cursor_id, scanned = -1.0, -1, 0
            while scanned < 4096:
                page = fetch_active_candidate_page(self.conn, ts, cursor_ts, cursor_id, limit=256)
                if not page:
                    break
                scanned += len(page)
                cursor_ts, cursor_id = float(page[-1]["created_at_epoch"]), int(page[-1]["id"])
                for row in page:
                    if row["expires_at_epoch"] <= ts:
                        self.conn.execute("UPDATE dispatches SET outcome_reason = 'expired', next_retry_at = NULL WHERE id = ?", (row["id"],))
                        continue
                    if self._is_revoked(row["sender"]) or self._is_revoked(row["recipient"]):
                        self.conn.execute("UPDATE dispatches SET outcome_reason = 'revoked', next_retry_at = NULL WHERE id = ?", (row["id"],))
                        continue
                    if row["attempts"] >= self.max_attempts:
                        self.conn.execute("UPDATE dispatches SET outcome_reason = 'max_attempts', next_retry_at = NULL WHERE id = ?", (row["id"],))
                        continue
                    corr = str(row["correlation_id"])
                    row_key = (float(row["created_at_epoch"]), int(row["id"]))
                    blk = blocked_corrs.get(corr)
                    if blk is not None and (blk == (-1.0, -1) or blk <= row_key):
                        continue
                    prev_el = earliest_by_corr.get(corr)
                    if prev_el is None or row_key < prev_el:
                        earliest_by_corr[corr] = row_key
                    if wake_changed and row["route"] in WAKE_RECEIPT_ROUTES:
                        continue
                    if not is_codex_row_verified_for_reserve(row, verified_codex, expected_wake_digest=cur_snap.digest):
                        continue
                    eligible_by_recipient.setdefault(row["recipient"], []).append(row)
                ready_recs = sum(1 for rname, lst in eligible_by_recipient.items() if inflight.get(rname, 0) < self.max_inflight_per_recipient and lst)
                if ready_recs >= max_batch:
                    break
            recipients = sorted(eligible_by_recipient)
            if not recipients:
                return []
            start_idx = self._rr_cursor % len(recipients)
            ordered = recipients[start_idx:] + recipients[:start_idx]
            self._rr_cursor = (self._rr_cursor + 1) % len(recipients)
            per_rec_idx = {rec: 0 for rec in ordered}
            progressed = True
            while len(reserved) < max_batch and progressed:
                progressed = False
                for rec in ordered:
                    if len(reserved) >= max_batch:
                        break
                    cur_inflight = inflight.get(rec, 0)
                    if cur_inflight >= self.max_inflight_per_recipient:
                        continue
                    rows_for_rec = eligible_by_recipient[rec]
                    idx = per_rec_idx[rec]
                    while idx < len(rows_for_rec):
                        cand = rows_for_rec[idx]
                        c_corr = str(cand["correlation_id"])
                        c_key = (float(cand["created_at_epoch"]), int(cand["id"]))
                        if blocked_corrs.get(c_corr) == (-1.0, -1) or earliest_by_corr.get(c_corr, c_key) < c_key:
                            idx += 1
                            continue
                        break
                    per_rec_idx[rec] = idx + 1
                    if idx >= len(rows_for_rec):
                        continue
                    row = rows_for_rec[idx]
                    res = self.conn.execute(
                        "UPDATE dispatches SET state = 'attempting', outcome_reason = '', "
                        "attempts = attempts + 1, attempt_started_at = ?, lease_owner = ?, "
                        "ownership_version = ownership_version + 1 "
                        "WHERE id = ? AND message_id = ? AND recipient = ? AND route = ? "
                        "AND state = 'queued' AND lease_owner = '' AND ownership_version = ? "
                        "AND EXISTS (SELECT 1 FROM routes r WHERE r.route = dispatches.route AND r.mode = 'active')",
                        (ts, worker_id, row["id"], row["message_id"], row["recipient"], row["route"], row["ownership_version"]),
                    )
                    if res.rowcount == 1:
                        inflight[rec] = cur_inflight + 1
                        blocked_corrs[str(row["correlation_id"])] = (-1.0, -1)
                        reserved.append(row)
                        progressed = True
        return reserved

    def _revalidate_before_effect(
        self,
        rows: list[sqlite3.Row],
        worker_id: str,
        fresh_ts: Callable[[], float],
        expected_wake_digest: str,
    ) -> list[sqlite3.Row]:
        assert self.conn is not None
        return revalidate_before_effect_tx(
            self.conn, self._lock, self.db_path, rows, worker_id, fresh_ts, expected_wake_digest, self._is_revoked
        )

    def run_once(self, *, worker_id: str = "worker-1", now: float | None = None, max_batch: int = 16) -> int:
        """Execute one deterministic reconciliation and dispatch pass."""
        t0_wall = time.time() if now is None else float(now)
        t0_mono = time.monotonic()

        def _fresh_ts() -> float:
            return time.time() if now is None else (t0_wall + max(0.0, time.monotonic() - t0_mono))

        self.reconcile_startup(now=t0_wall)
        self._reconcile_uncertain_rows(t0_wall)
        assert self.conn is not None
        wake_snap: WakeStateSnapshot = snapshot_wake_dispatch_state(self.db_path.parent / "wake-dispatch.json")
        reconcile_legacy_claims_before_reserve(self.conn, self._lock, set(wake_snap.claimed), wake_snap.corrupt)
        verified_codex = verify_queued_codex_routes(
            self.conn,
            self._lock,
            self._codex_classifier,
            has_remote_submitter=self.has_remote_submitter(),
            codex_policy=self._codex_policy,
            wake_snapshot=wake_snap,
        )
        post_verify_ts = _fresh_ts()
        with self._lock:
            assert self.conn is not None
            observe_rows = self.conn.execute(
                "SELECT d.* FROM dispatches d JOIN routes r ON r.route = d.route "
                "WHERE r.mode = 'observe' AND d.state = 'queued' AND NOT EXISTS ("
                "SELECT 1 FROM observe_decisions o WHERE o.message_id = d.message_id "
                "AND o.recipient = d.recipient AND o.route = d.route) "
                "ORDER BY d.created_at_epoch ASC, d.id ASC LIMIT 256"
            ).fetchall()
        self._record_observe_only(observe_rows, post_verify_ts)
        batch = self._reserve_batch(
            worker_id, post_verify_ts, verified_codex, max_batch=max_batch, expected_wake_digest=wake_snap.digest
        )

        def revalidate(rows: list[sqlite3.Row]) -> list[sqlite3.Row]:
            return self._revalidate_before_effect(rows, worker_id, _fresh_ts, wake_snap.digest)

        dispatched = 0
        by_route: dict[str, list[sqlite3.Row]] = {}
        for row in batch:
            by_route.setdefault(row["route"], []).append(row)

        for route, group in by_route.items():
            adapter = self._adapters.get(route)
            grok_batch = route == "grok" and adapter is not None and len(group) > 1
            chunk_size = 1
            if grok_batch:
                is_eligible = getattr(adapter, "is_eligible", None)
                if callable(is_eligible):
                    eligible: list[sqlite3.Row] = []
                    excluded: list[sqlite3.Row] = []
                    for row in group:
                        (eligible if is_eligible(row_to_target(row)) else excluded).append(row)
                    refused = AdapterResult("refused", "excluded_by_grok_names")
                    if rejected := revalidate(excluded):
                        self._apply_individual_results([(row, refused) for row in rejected], _fresh_ts())
                        dispatched += len(rejected)
                    group = eligible
                chunk_size = max(1, int(getattr(adapter, "max_batch", len(group))))
            for start in range(0, len(group), chunk_size):
                live = revalidate(group[start : start + chunk_size])
                if not live:
                    continue
                if adapter is None:
                    result = AdapterResult("unavailable", "missing_adapter")
                elif grok_batch:
                    targets = [row_to_target(row) for row in live]
                    result = adapter.dispatch(targets[0], batch=targets)
                else:
                    result = adapter.dispatch(row_to_target(live[0]))
                self._apply_individual_results([(row, result) for row in live], _fresh_ts())
                dispatched += len(live)
        return dispatched

    def _apply_individual_results(self, items: list[tuple[sqlite3.Row, AdapterResult]], ts: float) -> None:
        assert self.conn is not None
        apply_individual_results(self.conn, self._lock, items, ts, max_attempts=self.max_attempts, base_backoff_s=self.base_backoff_s)

    def record_native_started(self, message_id: str, recipient: str, *, event_type: str = "wake", at: float | None = None) -> bool:
        ts = time.time() if at is None else float(at)
        with self._tx():
            assert self.conn is not None
            cur = self.conn.execute("UPDATE dispatches SET state = 'native_started', outcome_reason = '', native_started_at = COALESCE(native_started_at, ?) WHERE message_id = ? AND recipient = ? AND event_type = ? AND state IN ('adapter_accepted', 'attempting', 'queued')", (ts, message_id, recipient, event_type))
            return cur.rowcount == 1

    def record_ack(self, message_id: str, recipient: str, *, event_type: str = "wake", at: float | None = None) -> bool:
        ts = time.time() if at is None else float(at)
        with self._tx():
            assert self.conn is not None
            cur = self.conn.execute(
                "UPDATE dispatches SET state = CASE WHEN state = 'replied' THEN 'replied' ELSE 'acked' END, "
                "outcome_reason = CASE WHEN state = 'replied' THEN outcome_reason ELSE '' END, "
                "acked_at = COALESCE(acked_at, ?) WHERE message_id = ? AND recipient = ? AND event_type = ?",
                (ts, message_id, recipient, event_type),
            )
            return cur.rowcount == 1

    def record_reply(self, message_id: str, recipient: str, *, event_type: str = "wake", at: float | None = None) -> bool:
        ts = time.time() if at is None else float(at)
        with self._tx():
            assert self.conn is not None
            cur = self.conn.execute("UPDATE dispatches SET state = 'replied', outcome_reason = '', replied_at = COALESCE(replied_at, ?) WHERE message_id = ? AND recipient = ? AND event_type = ? AND expect_reply = 1", (ts, message_id, recipient, event_type))
            return cur.rowcount == 1

    def wait_for_work(self, *, now: float | None = None) -> bool:
        """Sleep until wake pipe or inotify signals, or next retry/safety deadline arrives."""
        if self._closed or self._wake_r is None:
            return False
        ts = time.time() if now is None else float(now)
        with self._lock:
            assert self.conn is not None
            row = self.conn.execute(
                "SELECT MIN(next_retry_at) AS next_due FROM dispatches "
                "WHERE state = 'queued' AND next_retry_at IS NOT NULL"
            ).fetchone()
        next_due = row["next_due"] if row is not None else None
        timeout = self.safety_reconcile_s if next_due is None else max(0.0, min(self.safety_reconcile_s, float(next_due) - ts))
        watch_fds = [self._wake_r] + [fd for fd in (self._inotify_fd, self._extra_wake_fd) if fd is not None]
        rlist, _, _ = select.select(watch_fds, [], [], timeout)
        if not rlist:
            return False
        for fd in rlist:
            while True:
                try:
                    if not os.read(fd, 4096):
                        break
                except OSError as exc:
                    if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                        break
                    raise
        return True
    def get_record(self, message_id: str, recipient: str, event_type: str = "wake") -> dict[str, Any] | None:
        with self._lock:
            row = self._ensure_open().execute("SELECT * FROM dispatches WHERE message_id = ? AND recipient = ? AND event_type = ?", (message_id, recipient, event_type)).fetchone()
            return dict(row) if row is not None else None

    def metrics_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            conn = self._ensure_open()
            readiness = summarize_dispatcher_readiness(self._codex_policy, self._adapters, self._codex_classifier, layout=self._layout, host_source=self._host_source, now=now)
            return query_metrics_snapshot(conn, self.route_modes(), self._empty_queue_ai_calls, now=now, codex_readiness=readiness)
