"""Event-driven SQLite WAL dispatch engine and reconciler (v0.3.0)."""

from __future__ import annotations

import errno
import os
import re
import select
import sqlite3
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fulcrum.codex_guard import is_wake_state_corrupt, local_wake_claimed_ids_ro, verify_queued_codex_routes
from fulcrum.codex_ownership import (
    VerifiedCodexRow,
    dispatcher_has_remote_submitter,
    ensure_ownership_schema,
    is_codex_row_verified_for_reserve,
    reconcile_legacy_claims_before_reserve,
)
from fulcrum.events_adapters import VALID_ROUTES, AdapterResult, DispatchTarget, RouteAdapter, route_for_address
from fulcrum.events_store import (
    ROUTE_MODES,
    SCHEMA_SQL,
    STATES,
    Tx,
    apply_individual_results,
    cli_events,
    fetch_active_candidate_page,
    init_default_routes,
    insert_observe_decisions,
    load_reservation_state,
    open_inotify,
    open_private_sqlite,
    query_metrics_snapshot,
    row_to_target,
    scan_legacy_inbox_dir,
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
        self,
        db_path: Path,
        *,
        adapters: dict[str, RouteAdapter] | None = None,
        is_revoked: Callable[[str], bool] | None = None,
        max_inflight_per_recipient: int = 2,
        max_attempts: int = 5,
        max_hops: int = 4,
        base_backoff_s: float = 1.0,
        safety_reconcile_s: float = 15.0,
        legacy_inbox_dir: Path | None = None,
        extra_wake_fd: int | None = None,
        codex_classifier: Callable[[str], str] | None = None,
        remote_submitter_ready: Callable[[], bool] | bool | None = None,
    ) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self.conn: sqlite3.Connection | None = None
        self._wake_r: int | None = None
        self._wake_w: int | None = None
        self._inotify_fd: int | None = None
        self._extra_wake_fd: int | None = extra_wake_fd
        self._closed = False
        try:
            self.conn = open_private_sqlite(db_path)
            self.conn.executescript(SCHEMA_SQL)
            ensure_ownership_schema(self.conn, self._lock)
            self._adapters: dict[str, RouteAdapter] = dict(adapters or {})
            self._is_revoked = is_revoked or (lambda _addr: False)
            self._codex_classifier = codex_classifier
            self._remote_submitter_ready = remote_submitter_ready
            self.max_inflight_per_recipient = max(1, int(max_inflight_per_recipient))
            self.max_attempts = max(1, int(max_attempts))
            self.max_hops = max(1, int(max_hops))
            self.base_backoff_s = max(0.01, float(base_backoff_s))
            self.safety_reconcile_s = max(0.1, float(safety_reconcile_s))
            self.legacy_inbox_dir = legacy_inbox_dir
            self._legacy_cursor: dict[str, tuple[int, int]] = {}
            self._wake_r, self._wake_w = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            self._inotify_fd = open_inotify(legacy_inbox_dir)
            self._rr_cursor = 0
            self._empty_queue_ai_calls = 0
            init_default_routes(self.conn, self._lock)
        except Exception:
            self.close()
            raise

    def __enter__(self) -> EventDispatcher:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None: self.close()

    def __del__(self) -> None: self.close()

    def _tx(self) -> Tx:
        assert self.conn is not None
        return Tx(self.conn, self._lock)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        for attr in ("_wake_r", "_wake_w", "_inotify_fd"):
            fd = getattr(self, attr, None)
            setattr(self, attr, None)
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if self.conn is not None:
            conn = self.conn
            self.conn = None
            try:
                conn.close()
            except (OSError, sqlite3.Error):
                pass

    def signal_wake(self) -> None:
        wfd = self._wake_w
        if self._closed or wfd is None:
            return
        try:
            os.write(wfd, b"w")
        except OSError as exc:
            if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise

    def set_route_mode(self, route: str, mode: str, *, now: float | None = None) -> None:
        if route not in VALID_ROUTES:
            raise ValueError(f"Unknown route {route!r}")
        if mode not in ROUTE_MODES:
            raise ValueError(f"Invalid mode {mode!r}")
        ts = time.time() if now is None else float(now)
        with self._tx():
            assert self.conn is not None
            self.conn.execute(
                "INSERT INTO routes(route, mode, updated_at) VALUES (?, ?, ?) "
                "ON CONFLICT(route) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at",
                (route, mode, ts),
            )
            if mode == "active":
                self.conn.execute(
                    "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
                    "ownership_version = ownership_version + 1 "
                    "WHERE route = ? AND state IN ('persisted', 'queued') "
                    "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') AND lease_owner = ''",
                    (route,),
                )

    def has_remote_submitter(self) -> bool:
        if self._remote_submitter_ready is not None:
            return bool(self._remote_submitter_ready()) if callable(self._remote_submitter_ready) else bool(self._remote_submitter_ready)
        return dispatcher_has_remote_submitter(self)

    def route_modes(self) -> dict[str, str]:
        with self._lock:
            assert self.conn is not None
            rows = self.conn.execute("SELECT route, mode FROM routes ORDER BY route").fetchall()
            return {row["route"]: row["mode"] for row in rows}

    def revert_route(self, route: str, *, now: float | None = None) -> dict[str, int]:
        """Suspend new dispatches on route, reconcile attempting rows, and restore legacy mode."""
        if route not in VALID_ROUTES:
            raise ValueError(f"Unknown route {route!r}")
        ts = time.time() if now is None else float(now)
        with self._tx():
            assert self.conn is not None
            self.conn.execute("UPDATE routes SET mode = 'legacy', updated_at = ? WHERE route = ?", (ts, route))
            cur = self.conn.execute(
                "UPDATE dispatches SET state = 'queued', outcome_reason = 'uncertain', "
                "lease_owner = '', next_retry_at = ?, ownership_version = ownership_version + 1 "
                "WHERE route = ? AND state = 'attempting'",
                (ts, route),
            )
            reconciled = cur.rowcount
        self.signal_wake()
        return {"reconciled_inflight": reconciled}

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
        if not _VALID_ID_RE.fullmatch(target.message_id):
            raise ValueError("Invalid message_id UUID")
        if target.route not in VALID_ROUTES:
            raise ValueError(f"Unsupported route {target.route!r}")
        if (target.recipient not in ("broadcast", "all") and ":" not in target.recipient) or ":" not in target.sender:
            raise ValueError("Invalid sender or recipient address")
        ts = time.time() if now is None else float(now)
        suppress = target.recipient == target.sender or target.recipient in ("broadcast", "all") or is_receipt or is_terminal_reply
        reason = "suppressed_silent" if suppress else ("max_hops" if target.hop > self.max_hops else ("expired" if target.expires_at_epoch <= ts else (outcome_reason_override or "")))
        with self._tx():
            assert self.conn is not None
            self.conn.execute(
                "INSERT OR IGNORE INTO dispatches (message_id, recipient, route, event_type, sender, "
                "correlation_id, hop, source_type, expect_reply, is_receipt, is_terminal_reply, state, "
                "outcome_reason, persisted_at, created_at_epoch, expires_at_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'persisted', ?, ?, ?, ?)",
                (target.message_id, target.recipient, target.route, event_type, target.sender, target.correlation_id,
                 int(target.hop), source_type, int(expect_reply), int(is_receipt), int(is_terminal_reply),
                 reason, ts, float(target.created_at_epoch), float(target.expires_at_epoch)),
            )
            if signal and reason == "":
                self.conn.execute(
                    "UPDATE dispatches SET state = 'queued', queued_at = COALESCE(queued_at, ?) "
                    "WHERE message_id = ? AND recipient = ? AND event_type = ? "
                    "AND state = 'persisted' AND outcome_reason = ''",
                    (ts, target.message_id, target.recipient, event_type),
                )

        if signal and reason == "":
            self.signal_wake()
        with self._lock:
            assert self.conn is not None
            row = self.conn.execute(
                "SELECT state, outcome_reason FROM dispatches "
                "WHERE message_id = ? AND recipient = ? AND event_type = ?",
                (target.message_id, target.recipient, event_type),
            ).fetchone()
            return str(row["outcome_reason"] or row["state"])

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
            with self._tx():
                assert self.conn is not None
                if probed in ("accepted", "native_started"):
                    new_state = "native_started" if probed == "native_started" else "adapter_accepted"
                    cur = self.conn.execute(
                        "UPDATE dispatches SET state = ?, outcome_reason = '', "
                        "accepted_at = COALESCE(accepted_at, ?), next_retry_at = NULL "
                        "WHERE id = ? AND state = 'queued' AND outcome_reason = 'uncertain'",
                        (new_state, ts, row["id"]),
                    )
                    resolved += cur.rowcount
                elif row["attempts"] >= self.max_attempts:
                    # Exhausted uncertain rows settle cleanly without looping or blind-resending.
                    self.conn.execute(
                        "UPDATE dispatches SET outcome_reason = 'uncertain_exhausted', next_retry_at = NULL "
                        "WHERE id = ? AND state = 'queued' AND outcome_reason = 'uncertain'",
                        (row["id"],),
                    )
                else:
                    self.conn.execute(
                        "UPDATE dispatches SET attempts = attempts + 1, next_retry_at = ? "
                        "WHERE id = ? AND state = 'queued' AND outcome_reason = 'uncertain'",
                        (ts + self.base_backoff_s * (2 ** min(row["attempts"], 5)), row["id"]),
                    )
        return resolved

    def _record_observe_only(self, rows: list[sqlite3.Row], ts: float) -> None:
        assert self.conn is not None
        insert_observe_decisions(self.conn, self._lock, rows, ts, self._is_revoked)

    def _reserve_batch(
        self,
        worker_id: str,
        ts: float,
        max_batch: int = 8,
        *,
        verified_codex: dict[int, VerifiedCodexRow] | None = None,
    ) -> list[sqlite3.Row]:
        """Reserve work for active routes enforcing fairness, correlation FIFO, and verification binding."""
        reserved: list[sqlite3.Row] = []
        with self._tx():
            assert self.conn is not None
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
                    if not is_codex_row_verified_for_reserve(row, verified_codex):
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

    def run_once(self, *, worker_id: str = "worker-1", now: float | None = None, max_batch: int = 16) -> int:
        """Execute one deterministic reconciliation and dispatch pass."""
        ts = time.time() if now is None else float(now)
        self.reconcile_startup(now=ts)
        self._reconcile_uncertain_rows(ts)
        assert self.conn is not None
        claimed_local = local_wake_claimed_ids_ro(self.db_path.parent / "wake-dispatch.json")
        reconcile_legacy_claims_before_reserve(
            self.conn, self._lock, claimed_local, is_wake_state_corrupt(claimed_local)
        )
        verified_codex = verify_queued_codex_routes(
            self.conn, self._lock, self._codex_classifier, has_remote_submitter=self.has_remote_submitter()
        )
        with self._lock:
            assert self.conn is not None
            observe_rows = self.conn.execute(
                "SELECT d.* FROM dispatches d JOIN routes r ON r.route = d.route "
                "WHERE r.mode = 'observe' AND d.state = 'queued' AND NOT EXISTS ("
                "SELECT 1 FROM observe_decisions o WHERE o.message_id = d.message_id "
                "AND o.recipient = d.recipient AND o.route = d.route) "
                "ORDER BY d.created_at_epoch ASC, d.id ASC LIMIT 256"
            ).fetchall()
        self._record_observe_only(observe_rows, ts)
        batch = self._reserve_batch(worker_id, ts, max_batch=max_batch, verified_codex=verified_codex)
        if not batch:
            return 0

        dispatched = 0
        by_route: dict[str, list[sqlite3.Row]] = {}
        for row in batch:
            by_route.setdefault(row["route"], []).append(row)

        for route, group in by_route.items():
            adapter = self._adapters.get(route)
            if route == "grok" and adapter is not None and len(group) > 1:
                eligible: list[sqlite3.Row] = []
                excluded: list[tuple[sqlite3.Row, AdapterResult]] = []
                is_elig_fn = getattr(adapter, "is_eligible", None)
                for r in group:
                    if callable(is_elig_fn) and not is_elig_fn(row_to_target(r)):
                        excluded.append((r, AdapterResult(outcome="refused", reason="excluded_by_grok_names")))
                    else:
                        eligible.append(r)
                if excluded:
                    self._apply_individual_results(excluded, ts)
                    dispatched += len(excluded)
                chunk_size = max(1, int(getattr(adapter, "max_batch", len(eligible) or 1)))
                for start in range(0, len(eligible), chunk_size):
                    chunk = eligible[start : start + chunk_size]
                    targets = [row_to_target(r) for r in chunk]
                    result = adapter.dispatch(targets[0], batch=targets)
                    self._apply_individual_results([(row, result) for row in chunk], ts)
                    dispatched += len(chunk)
                continue
            results = [
                (
                    row,
                    AdapterResult(outcome="unavailable", reason="missing_adapter")
                    if adapter is None
                    else adapter.dispatch(row_to_target(row)),
                )
                for row in group
            ]
            self._apply_individual_results(results, ts)
            dispatched += len(group)
        return dispatched

    def _apply_individual_results(
        self,
        items: list[tuple[sqlite3.Row, AdapterResult]],
        ts: float,
    ) -> None:
        assert self.conn is not None
        apply_individual_results(
            self.conn,
            self._lock,
            items,
            ts,
            max_attempts=self.max_attempts,
            base_backoff_s=self.base_backoff_s,
        )

    def record_native_started(self, message_id: str, recipient: str, *, event_type: str = "wake", at: float | None = None) -> bool:
        ts = time.time() if at is None else float(at)
        with self._tx():
            assert self.conn is not None
            cur = self.conn.execute(
                "UPDATE dispatches SET state = 'native_started', outcome_reason = '', "
                "native_started_at = COALESCE(native_started_at, ?) "
                "WHERE message_id = ? AND recipient = ? AND event_type = ? "
                "AND state IN ('adapter_accepted', 'attempting', 'queued')",
                (ts, message_id, recipient, event_type),
            )
            return cur.rowcount == 1

    def record_ack(self, message_id: str, recipient: str, *, event_type: str = "wake", at: float | None = None) -> bool:
        ts = time.time() if at is None else float(at)
        with self._tx():
            assert self.conn is not None
            cur = self.conn.execute(
                "UPDATE dispatches SET "
                "state = CASE WHEN state = 'replied' THEN 'replied' ELSE 'acked' END, "
                "outcome_reason = CASE WHEN state = 'replied' THEN outcome_reason ELSE '' END, "
                "acked_at = COALESCE(acked_at, ?) "
                "WHERE message_id = ? AND recipient = ? AND event_type = ?",
                (ts, message_id, recipient, event_type),
            )
            return cur.rowcount == 1

    def record_reply(self, message_id: str, recipient: str, *, event_type: str = "wake", at: float | None = None) -> bool:
        ts = time.time() if at is None else float(at)
        with self._tx():
            assert self.conn is not None
            cur = self.conn.execute(
                "UPDATE dispatches SET state = 'replied', outcome_reason = '', "
                "replied_at = COALESCE(replied_at, ?) "
                "WHERE message_id = ? AND recipient = ? AND event_type = ? AND expect_reply = 1",
                (ts, message_id, recipient, event_type),
            )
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
            assert self.conn is not None
            row = self.conn.execute(
                "SELECT * FROM dispatches WHERE message_id = ? AND recipient = ? AND event_type = ?",
                (message_id, recipient, event_type),
            ).fetchone()
            return dict(row) if row is not None else None

    def metrics_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        with self._lock:
            assert self.conn is not None
            return query_metrics_snapshot(self.conn, self.route_modes(), self._empty_queue_ai_calls, now=now)
