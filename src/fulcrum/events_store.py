"""SQLite WAL schema, private connection helpers, and metrics aggregation for events."""

from __future__ import annotations

import ctypes
import json
import os
import socket
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from fulcrum.events_adapters import VALID_ROUTES, AdapterResult, DispatchTarget, build_capabilities_matrix
from fulcrum.events_metrics import empty_metrics_snapshot, query_metrics_snapshot
from fulcrum.storage import StorageLayout, ensure_private_dir

STATES = (
    "persisted",
    "queued",
    "attempting",
    "adapter_accepted",
    "native_started",
    "acked",
    "replied",
)
ROUTE_MODES = ("legacy", "observe", "active")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS routes (
    route TEXT PRIMARY KEY,
    mode TEXT NOT NULL CHECK(mode IN ('legacy', 'observe', 'active')),
    updated_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS dispatches (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL,
    recipient TEXT NOT NULL,
    route TEXT NOT NULL,
    event_type TEXT NOT NULL,
    sender TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    hop INTEGER NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'bus.v1',
    expect_reply INTEGER NOT NULL DEFAULT 0,
    is_receipt INTEGER NOT NULL DEFAULT 0,
    is_terminal_reply INTEGER NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK(state IN (
        'persisted', 'queued', 'attempting', 'adapter_accepted',
        'native_started', 'acked', 'replied'
    )),
    outcome_reason TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    next_retry_at REAL,
    persisted_at REAL NOT NULL,
    created_at_epoch REAL NOT NULL,
    expires_at_epoch REAL NOT NULL,
    queued_at REAL,
    attempt_started_at REAL,
    accepted_at REAL,
    native_started_at REAL,
    acked_at REAL,
    replied_at REAL,
    batch_ms REAL,
    network_ms REAL,
    lease_owner TEXT NOT NULL DEFAULT '',
    last_error TEXT NOT NULL DEFAULT '',
    ownership_version INTEGER NOT NULL DEFAULT 0,
    UNIQUE(message_id, recipient, event_type)
);

CREATE INDEX IF NOT EXISTS idx_dispatches_queue
    ON dispatches(state, route, next_retry_at, created_at_epoch, id);

CREATE INDEX IF NOT EXISTS idx_dispatches_corr
    ON dispatches(correlation_id, created_at_epoch, id);

CREATE TABLE IF NOT EXISTS observe_decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message_id TEXT NOT NULL,
    recipient TEXT NOT NULL,
    route TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    recorded_at REAL NOT NULL,
    UNIQUE(message_id, recipient, route)
);
"""


class Tx:
    """Thread-safe SQLite write transaction context manager (IMMEDIATE or EXCLUSIVE)."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock | None = None, *, exclusive: bool = False, require_locks: bool = False) -> None:
        self.conn = conn
        self.lock = lock
        self._begin_sql = "BEGIN EXCLUSIVE" if exclusive else "BEGIN IMMEDIATE"
        self._require_locks = require_locks

    def __enter__(self) -> None:
        if self.lock is not None:
            self.lock.acquire()
        try:
            self.conn.execute(self._begin_sql)
        except Exception:
            if self.lock is not None:
                self.lock.release()
            raise

    def __exit__(self, exc_type: Any, _exc: Any, _tb: Any) -> None:
        try:
            if exc_type is None:
                if self._require_locks:
                    from fulcrum.codex_locks import check_bounded_transactions_polled
                    try: check_bounded_transactions_polled(require_nonempty=True)
                    except Exception:
                        try: self.conn.execute("ROLLBACK")
                        except sqlite3.Error: pass
                        raise
                self.conn.execute("COMMIT")
            else:
                self.conn.execute("ROLLBACK")
        finally:
            if self.lock is not None: self.lock.release()


def open_private_sqlite(db_path: Path) -> sqlite3.Connection:
    """Open WAL SQLite database pre-created with 0600 permissions inside a 0700 parent dir (R7-05)."""
    from fulcrum.codex_io import open_private_db_prep
    ensure_private_dir(db_path.parent)
    open_private_db_prep(db_path)
    prev_umask = os.umask(0o077)
    try:
        conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA foreign_keys=ON")
        except Exception:
            conn.close()
            raise
        return conn
    finally:
        os.umask(prev_umask)


def row_to_target(row: sqlite3.Row) -> DispatchTarget:
    return DispatchTarget(
        message_id=str(row["message_id"]), recipient=str(row["recipient"]), route=str(row["route"]),
        event_type=str(row["event_type"]), sender=str(row["sender"]), correlation_id=str(row["correlation_id"]),
        hop=int(row["hop"]), created_at_epoch=float(row["created_at_epoch"]), expires_at_epoch=float(row["expires_at_epoch"]),
    )


def apply_individual_results(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    items: list[tuple[sqlite3.Row, AdapterResult]],
    ts: float,
    *,
    max_attempts: int,
    base_backoff_s: float,
) -> None:
    """Apply adapter outcomes atomically while protecting post-dispatch terminal states."""
    with Tx(conn, lock):
        for row, result in items:
            outcome = result.outcome
            attempts = int(row["attempts"])
            lease = (row["id"], row["lease_owner"], row["ownership_version"])
            backoff = base_backoff_s * (2 ** min(attempts - 1, 5))
            if outcome == "accepted":
                conn.execute(
                    "UPDATE dispatches SET state = 'adapter_accepted', outcome_reason = '', "
                    "accepted_at = ?, batch_ms = ?, network_ms = ?, lease_owner = '', next_retry_at = NULL "
                    "WHERE id = ? AND state = 'attempting' AND lease_owner = ? AND ownership_version = ?",
                    (ts, result.batch_ms, result.network_ms, *lease),
                )
            elif outcome == "native_started":
                started = result.native_started_at if result.native_started_at is not None else ts
                conn.execute(
                    "UPDATE dispatches SET state = 'native_started', outcome_reason = '', "
                    "accepted_at = COALESCE(accepted_at, ?), native_started_at = ?, "
                    "batch_ms = ?, network_ms = ?, lease_owner = '', next_retry_at = NULL "
                    "WHERE id = ? AND state = 'attempting' AND lease_owner = ? AND ownership_version = ?",
                    (ts, started, result.batch_ms, result.network_ms, *lease),
                )
            elif outcome == "pre_send_failed":
                retry_at = (ts + backoff) if attempts < max_attempts else None
                final_reason = "pre_send_failed" if retry_at is not None else "max_attempts"
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = ?, "
                    "next_retry_at = ?, lease_owner = '', last_error = ? "
                    "WHERE id = ? AND state = 'attempting' AND lease_owner = ? AND ownership_version = ?",
                    (final_reason, retry_at, result.reason[:200], *lease),
                )
            elif outcome == "ambiguous_outcome":
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = 'uncertain', "
                    "next_retry_at = ?, batch_ms = ?, network_ms = ?, lease_owner = '', last_error = ? "
                    "WHERE id = ? AND state = 'attempting' AND lease_owner = ? AND ownership_version = ?",
                    (ts + backoff, result.batch_ms, result.network_ms, result.reason[:200], *lease),
                )
            elif outcome == "refused":
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = 'refused', "
                    "next_retry_at = NULL, lease_owner = '', last_error = ? "
                    "WHERE id = ? AND state = 'attempting' AND lease_owner = ? AND ownership_version = ?",
                    (result.reason[:200], *lease),
                )
            else:
                retry_at = (ts + backoff) if attempts < max_attempts else None
                final_reason = "unavailable" if retry_at is not None else "max_attempts"
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = ?, "
                    "next_retry_at = ?, lease_owner = '', last_error = ? "
                    "WHERE id = ? AND state = 'attempting' AND lease_owner = ? AND ownership_version = ?",
                    (final_reason, retry_at, result.reason[:200], *lease),
                )


def ensure_schema_in_tx(conn: sqlite3.Connection) -> None:
    """Create schema tables/indexes inside an active transaction without executescript's implicit COMMIT."""
    for stmt in SCHEMA_SQL.split(";"):
        if sql := stmt.strip():
            conn.execute(sql)


def init_default_routes(conn: sqlite3.Connection, lock: threading.RLock) -> None:
    """Seed default legacy route rows without overwriting existing assignments."""
    now = time.time()
    with Tx(conn, lock):
        for route in VALID_ROUTES:
            conn.execute("INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)", (route, now))


def open_inotify(directory: Path | None) -> int | None:
    """Open a non-blocking Linux inotify fd watching IN_CLOSE_WRITE | IN_MOVED_TO."""
    if directory is None:
        return None
    try:
        ensure_private_dir(directory)
        libc = ctypes.CDLL(None, use_errno=True)
        init1 = getattr(libc, "inotify_init1", None)
        add_watch = getattr(libc, "inotify_add_watch", None)
        if init1 is None or add_watch is None:
            return None
        fd = int(init1(os.O_NONBLOCK | os.O_CLOEXEC))
        if fd < 0:
            return None
        mask = 0x00000008 | 0x00000080  # IN_CLOSE_WRITE | IN_MOVED_TO
        wd = int(add_watch(fd, os.fsencode(directory), mask))
        if wd < 0:
            os.close(fd)
            return None
        return fd
    except OSError:
        return None


def scan_legacy_inbox_dir(legacy_inbox_dir: Path | None, cursor: dict[str, tuple[int, int]]) -> int:
    """Observe closed local legacy files by (mtime_ns, size) without executing as commands."""
    if legacy_inbox_dir is None or not legacy_inbox_dir.is_dir():
        return 0
    observed = 0
    for path in sorted(legacy_inbox_dir.iterdir()):
        if path.is_symlink() or not path.is_file() or not path.name.endswith(".json"):
            continue
        if path.name.endswith(".bus.json") or path.name.endswith(".ack.json"):
            continue
        try:
            st = path.stat()
        except OSError:
            continue
        sig = (st.st_mtime_ns, st.st_size)
        if cursor.get(path.name) == sig:
            continue
        cursor[path.name] = sig
        observed += 1
    return observed


def load_reservation_state(conn: sqlite3.Connection, ts: float) -> tuple[dict[str, int], dict[str, tuple[float, int]]]:
    """Compute per-recipient inflight counts and per-correlation head-of-line barriers."""
    inflight: dict[str, int] = {}
    blocked_corrs: dict[str, tuple[float, int]] = {}
    for r in conn.execute(
        """
        SELECT recipient, correlation_id, state, outcome_reason, next_retry_at, created_at_epoch, id
        FROM dispatches
        WHERE state = 'attempting'
           OR (state = 'persisted' AND outcome_reason = '')
           OR (state = 'queued' AND (
                outcome_reason IN ('uncertain', 'uncertain_exhausted')
                OR (outcome_reason IN ('', 'pre_send_failed', 'unavailable') AND next_retry_at > ?)
           ))
        """,
        (ts,),
    ):
        if r["state"] == "attempting":
            rec = str(r["recipient"])
            inflight[rec] = inflight.get(rec, 0) + 1
            blocked_corrs[str(r["correlation_id"])] = (-1.0, -1)
        else:
            corr = str(r["correlation_id"])
            key = (float(r["created_at_epoch"]), int(r["id"]))
            prev = blocked_corrs.get(corr)
            if prev is None or (prev != (-1.0, -1) and key < prev):
                blocked_corrs[corr] = key
    return inflight, blocked_corrs


def fetch_active_candidate_page(
    conn: sqlite3.Connection,
    ts: float,
    cursor_ts: float,
    cursor_id: int,
    *,
    limit: int = 256,
) -> list[sqlite3.Row]:
    """Fetch one keyset-paginated batch of runnable rows for active routes."""
    return conn.execute(
        """
        SELECT d.* FROM dispatches d
        JOIN routes r ON r.route = d.route
        WHERE r.mode = 'active'
          AND d.state = 'queued'
          AND d.lease_owner = ''
          AND d.outcome_reason IN ('', 'pre_send_failed', 'unavailable')
          AND (d.next_retry_at IS NULL OR d.next_retry_at <= ?)
          AND (d.created_at_epoch > ? OR (d.created_at_epoch = ? AND d.id > ?))
        ORDER BY d.created_at_epoch ASC, d.id ASC
        LIMIT ?
        """,
        (ts, cursor_ts, cursor_ts, cursor_id, limit),
    ).fetchall()


def insert_observe_decisions(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    rows: list[sqlite3.Row],
    ts: float,
    is_revoked: Any,
) -> None:
    """Persist shadow observe-mode decisions without triggering external wakes."""
    if not rows:
        return
    with Tx(conn, lock):
        for row in rows:
            reason = (
                "expired"
                if row["expires_at_epoch"] <= ts
                else ("revoked" if is_revoked(row["sender"]) or is_revoked(row["recipient"]) else "would_dispatch")
            )
            decision = "drop" if reason in ("expired", "revoked") else "dispatch"
            conn.execute(
                "INSERT OR IGNORE INTO observe_decisions(message_id, recipient, route, decision, reason, recorded_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (row["message_id"], row["recipient"], row["route"], decision, reason, ts),
            )


def _pulse_events_wake(db_path: Path) -> None:
    sock_path = db_path.parent / "events-wake.sock"
    if not sock_path.is_socket():
        return
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.sendto(b"w", str(sock_path))
    except OSError:
        pass


def register_events_parser(subparsers: Any) -> None:
    """Register `fulcrum events` subcommands on the CLI root parser."""
    p_ev = subparsers.add_parser("events", help="Inspect and control v0.3.0 event-driven route dispatch.")
    ev_sub = p_ev.add_subparsers(dest="events_cmd", required=True)
    for name in ("dispatch-metrics", "routes", "readiness"):
        sub_p = ev_sub.add_parser(name)
        sub_p.add_argument("--db", default=None, help="Optional dispatch SQLite DB path.")
        if name == "readiness":
            sub_p.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_set = ev_sub.add_parser("set-mode", help="Set dispatch mode for a single route.")
    p_set.add_argument("route", choices=VALID_ROUTES)
    p_set.add_argument("mode", choices=ROUTE_MODES)
    p_set.add_argument("--db", default=None, help="Optional dispatch SQLite DB path.")
    p_set.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_rev = ev_sub.add_parser("revert", help="Revert a route cleanly to legacy mode.")
    p_rev.add_argument("route", choices=VALID_ROUTES)
    p_rev.add_argument("--db", default=None, help="Optional dispatch SQLite DB path.")
    p_rev.add_argument("--json", action="store_true", help="Emit JSON output.")


def cli_events(
    cmd: str,
    layout: StorageLayout,
    *,
    db_path: str | None = None,
    route: str | None = None,
    mode: str | None = None,
    as_json: bool = False,
) -> int:
    """Handle `fulcrum events` read-only queries and explicit per-route mode changes."""
    from fulcrum.codex_context import (
        DbBusyError, DbCorruptOrInvalidError, DbIdentityMismatchError, DbReadonlyAuxError,
        DbSchemaDataError, classify_sqlite_error, enforce_private_db_mode,
        open_existing_sqlite_no_pragma, open_readonly_sqlite_no_aux, publish_new_sqlite_atomic,
        validate_db_schema_and_types, verify_private_db_mode_and_identity,
    )
    from fulcrum.codex_io import capture_sqlite_open_identities, cooperative_bus_locks, verify_bounded_transactions_alive
    from fulcrum.codex_sqlite import apply_route_suspension_tx, stat_path_identity as _stat_id
    import stat as _stat
    def _emit_err(err: str, *, blockers: list[str] | None = None) -> int:
        payload: dict[str, Any] = {"ok": False, "error": err}
        if route is not None: payload["route"] = route
        if blockers is not None: payload.update(requested_mode=mode, promotion_blockers=blockers)
        print(json.dumps(payload, indent=2, sort_keys=True, allow_nan=False))
        return 1
    bus_root = layout.state_dir / "bus-v1"
    target_db = Path(db_path) if db_path else (bus_root / "dispatch.sqlite3")
    if cmd in ("set-mode", "revert"):
        from fulcrum.codex_cutover import (
            WakeStateCorruptError, check_non_codex_active_guard_fenced, promote_route_to_active_tx,
            validate_canonical_bus_db, verify_non_codex_post_chmod,
        )
        from fulcrum.codex_guard import snapshot_wake_dispatch_state
        from fulcrum.events_revalidate import WAKE_RECEIPT_ROUTES
        try: target_db = validate_canonical_bus_db(bus_root, target_db)
        except ValueError: return 2
        if route not in VALID_ROUTES or (cmd == "set-mode" and mode not in ROUTE_MODES): return 2
        if cmd == "set-mode" and mode == "active" and route in ("codex_local", "codex_remote"):
            from fulcrum.codex_promotion import promote_codex_route_cli
            ready_ok, blockers, reconciled_legacy = promote_codex_route_cli(layout, route, target_db)
            if not ready_ok:
                err_code = blockers[0] if (len(blockers) == 1 and blockers[0].startswith("db_")) else "promotion_blocked"
                return _emit_err(err_code, blockers=blockers)
            _pulse_events_wake(target_db)
            print(json.dumps({"route": route, "mode": mode, "legacy_marked": reconciled_legacy}, indent=2, sort_keys=True, allow_nan=False))
            return 0
        is_activate = cmd == "set-mode" and mode == "active"
        def _guard(exp_digest: str | None = None) -> list[str]:
            return check_non_codex_active_guard_fenced(layout, bus_root, route, expected_wake_digest=exp_digest, snap_fn=snapshot_wake_dispatch_state)
        if is_activate and (b := _guard()): return _emit_err("promotion_blocked", blockers=b)
        lock = threading.RLock()
        if not bus_root.exists(): ensure_private_dir(bus_root)
        out: dict[str, Any] | None = None
        try:
            with cooperative_bus_locks(layout.state_dir, bus_root):
                bus_id = _stat_id(bus_root, is_dir=True)
                if bus_id is None: return _emit_err("promotion_blocked", blockers=["non_canonical_bus_db"])
                if is_activate and (b := _guard()): return _emit_err("promotion_blocked", blockers=b)
                try: st_tgt = os.lstat(target_db); target_exists = True
                except FileNotFoundError: st_tgt = None; target_exists = False
                except OSError: return _emit_err("db_readonly_aux_unavailable")
                if not target_exists:
                    ts_new = time.time()
                    wake_init = snapshot_wake_dispatch_state(bus_root / "wake-dispatch.json") if (is_activate and route in WAKE_RECEIPT_ROUTES) else None
                    if wake_init is not None and wake_init.corrupt: return _emit_err("promotion_blocked", blockers=["wake_state_corrupt"])
                    def _init_db(new_conn: sqlite3.Connection) -> None:
                        with Tx(new_conn, require_locks=True):
                            ensure_schema_in_tx(new_conn)
                            for rname in VALID_ROUTES: new_conn.execute("INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)", (rname, ts_new))
                            new_conn.execute("UPDATE routes SET mode = ?, updated_at = ? WHERE route = ?", (mode if cmd == "set-mode" else "legacy", ts_new, route))
                    def _pre_link() -> None:
                        verify_bounded_transactions_alive()
                        if _stat_id(bus_root, is_dir=True) != bus_id: raise ValueError("non_canonical_bus_db")
                        if is_activate and (gb := _guard(wake_init.digest if wake_init is not None else None)): raise ValueError(gb[0])
                    try: published = publish_new_sqlite_atomic(bus_root, target_db, _init_db, pre_link_check=_pre_link)
                    except DbBusyError: return _emit_err("db_busy")
                    except DbSchemaDataError: return _emit_err("db_schema_corrupt")
                    except DbCorruptOrInvalidError: return _emit_err("db_corrupt_or_invalid")
                    except DbReadonlyAuxError: return _emit_err("db_readonly_aux_unavailable")
                    except sqlite3.DatabaseError as exc: return _emit_err(classify_sqlite_error(exc))
                    except ValueError as exc: return _emit_err("promotion_blocked", blockers=[str(exc)])
                    if published:
                        out = {"route": route, "mode": mode, "legacy_marked": 0} if cmd == "set-mode" else {"route": route, "mode": "legacy", "reconciled_inflight": 0}
                if out is None:
                    try: st_tgt = os.lstat(target_db)
                    except OSError: return _emit_err("db_readonly_aux_unavailable")
                    existed_nonempty = _stat.S_ISREG(st_tgt.st_mode) and st_tgt.st_size > 0
                    db_id = _stat_id(target_db)
                    if db_id is None: return _emit_err("db_readonly_aux_unavailable")
                    try: conn, opened_db_id, opened_bus_id, open_valid = capture_sqlite_open_identities(target_db, open_existing_sqlite_no_pragma)
                    except DbBusyError: return _emit_err("db_busy")
                    except DbSchemaDataError: return _emit_err("db_schema_corrupt")
                    except DbCorruptOrInvalidError: return _emit_err("db_corrupt_or_invalid")
                    except DbIdentityMismatchError: return _emit_err("promotion_blocked", blockers=["non_canonical_bus_db"])
                    except DbReadonlyAuxError: return _emit_err("db_readonly_aux_unavailable")
                    except sqlite3.DatabaseError as exc: return _emit_err(classify_sqlite_error(exc))
                    if not open_valid or opened_db_id != db_id or opened_bus_id != bus_id:
                        try: conn.close()
                        except sqlite3.Error: pass
                        return _emit_err("promotion_blocked", blockers=["non_canonical_bus_db"])
                    late_blocker: list[str] | None = None
                    try:
                        with Tx(conn, lock, exclusive=is_activate, require_locks=True):
                            if _stat_id(target_db) != db_id or _stat_id(bus_root, is_dir=True) != bus_id:
                                late_blocker = ["non_canonical_bus_db"]; raise ValueError("non_canonical_bus_db")
                            if is_activate and (gb := _guard()):
                                late_blocker = gb; raise ValueError(gb[0])
                            wake_before = snapshot_wake_dispatch_state(target_db.parent / "wake-dispatch.json") if (is_activate and route in WAKE_RECEIPT_ROUTES) else None
                            if wake_before is not None and wake_before.corrupt: raise WakeStateCorruptError("wake_state_corrupt")
                            ts = time.time()
                            if is_activate:
                                validate_db_schema_and_types(conn, require_core_tables=True); ensure_schema_in_tx(conn)
                                if "ownership_version" not in {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}:
                                    conn.execute("ALTER TABLE dispatches ADD COLUMN ownership_version INTEGER NOT NULL DEFAULT 0")
                                for rname in VALID_ROUTES: conn.execute("INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)", (rname, ts))
                                assert mode is not None
                                reconciled_legacy = promote_route_to_active_tx(conn, route, ts, db_path=target_db, wake_snap=wake_before)
                                conn.execute("INSERT INTO routes(route, mode, updated_at) VALUES (?, ?, ?) ON CONFLICT(route) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at", (route, mode, ts))
                                out = {"route": route, "mode": mode, "legacy_marked": reconciled_legacy}
                                enforce_private_db_mode(target_db, expected_db_id=db_id, expected_bus_id=bus_id)
                                try: verify_non_codex_post_chmod(layout, target_db, route, db_id, bus_id, wake_before)
                                except WakeStateCorruptError: raise
                                except ValueError as exc: late_blocker = [str(exc)]; raise
                            else:
                                eff_mode = "legacy" if cmd == "revert" else str(mode)
                                rec = apply_route_suspension_tx(conn, route, eff_mode, ts, existed_nonempty=existed_nonempty)
                                out = {"route": route, "mode": "legacy", "reconciled_inflight": rec} if cmd == "revert" else {"route": route, "mode": eff_mode, "legacy_marked": 0}
                                verify_bounded_transactions_alive()
                                enforce_private_db_mode(target_db, expected_db_id=db_id, expected_bus_id=bus_id)
                                if not verify_private_db_mode_and_identity(target_db, db_id, bus_id):
                                    late_blocker = ["non_canonical_bus_db"]; raise ValueError("non_canonical_bus_db")
                    except DbIdentityMismatchError: return _emit_err("promotion_blocked", blockers=["non_canonical_bus_db"])
                    except WakeStateCorruptError: return _emit_err("promotion_blocked", blockers=["wake_state_corrupt"])
                    except DbSchemaDataError: return _emit_err("db_schema_corrupt")
                    except DbReadonlyAuxError: return _emit_err("db_readonly_aux_unavailable")
                    except ValueError: return _emit_err("promotion_blocked", blockers=late_blocker or ["non_canonical_bus_db"])
                    except sqlite3.DatabaseError as exc: return _emit_err(classify_sqlite_error(exc))
                    finally:
                        try: conn.close()
                        except sqlite3.Error: pass
        except DbBusyError: return _emit_err("db_busy")
        assert out is not None
        _pulse_events_wake(target_db); print(json.dumps(out, indent=2, sort_keys=True, allow_nan=False)); return 0

    default_modes = {r: "legacy" for r in VALID_ROUTES}
    if cmd not in ("dispatch-metrics", "routes", "readiness"):
        return 2
    from fulcrum.codex_readiness import evaluate_codex_readiness, inspect_live_route_capabilities

    live_caps = inspect_live_route_capabilities(layout)
    cap_adapters = {r: type("_CapProxy", (), {"route_name": r, "capabilities": (lambda _self, c=c: c)})() for r, c in live_caps.items()}
    try:
        target_st = os.lstat(target_db)
    except FileNotFoundError:
        target_st = None
    except OSError:
        print(json.dumps({"ok": False, "error": "db_readonly_aux_unavailable"}, indent=2, sort_keys=True, allow_nan=False))
        return 1
    if target_st is not None and (_stat.S_ISLNK(target_st.st_mode) or not _stat.S_ISREG(target_st.st_mode)):
        print(json.dumps({"ok": False, "error": "db_readonly_aux_unavailable"}, indent=2, sort_keys=True, allow_nan=False))
        return 2
    if target_st is None or target_st.st_size == 0:
        readiness = evaluate_codex_readiness(layout, db_path=target_db, adapters=cap_adapters)
        if cmd == "dispatch-metrics": print(json.dumps(empty_metrics_snapshot(default_modes, codex_readiness=readiness), indent=2, sort_keys=True, allow_nan=False))
        elif cmd == "routes": print(json.dumps(build_capabilities_matrix(default_modes, adapters=cap_adapters, codex_readiness=readiness), indent=2, allow_nan=False))
        else: print(json.dumps(readiness, indent=2, sort_keys=True, allow_nan=False))
        return 0
    try: conn = open_readonly_sqlite_no_aux(target_db)
    except DbBusyError: return _emit_err("db_busy")
    except DbSchemaDataError: return _emit_err("db_schema_corrupt")
    except DbCorruptOrInvalidError: return _emit_err("db_corrupt_or_invalid")
    except DbReadonlyAuxError: return _emit_err("db_readonly_aux_unavailable")
    try:
        conn.execute("BEGIN")
        validate_db_schema_and_types(conn, require_core_tables=True)
        modes = dict(default_modes)
        for r in conn.execute("SELECT route, mode FROM routes ORDER BY route"):
            rn, rm = str(r["route"]), str(r["mode"])
            if rn in modes and rm in ROUTE_MODES: modes[rn] = rm
        now_ts = time.time()
        readiness = evaluate_codex_readiness(layout, conn=conn, db_path=target_db, adapters=cap_adapters, now=now_ts)
        if readiness.get("db_schema_corrupt"): return _emit_err("db_schema_corrupt")
        if cmd == "dispatch-metrics": print(json.dumps(query_metrics_snapshot(conn, modes, 0, now=now_ts, codex_readiness=readiness), indent=2, sort_keys=True, allow_nan=False))
        elif cmd == "routes": print(json.dumps(build_capabilities_matrix(modes, adapters=cap_adapters, codex_readiness=readiness), indent=2, allow_nan=False))
        else: print(json.dumps(readiness, indent=2, sort_keys=True, allow_nan=False))
        return 0
    except DbSchemaDataError: return _emit_err("db_schema_corrupt")
    except sqlite3.DatabaseError as exc: return _emit_err(classify_sqlite_error(exc))
    finally: conn.close()
