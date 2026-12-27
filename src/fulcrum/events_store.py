"""SQLite WAL schema, private connection helpers, and metrics aggregation for events."""

from __future__ import annotations

import ctypes
import json
import math
import os
import socket
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from fulcrum.events_adapters import VALID_ROUTES, AdapterResult, DispatchTarget, build_capabilities_matrix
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
    """Thread-safe immediate SQLite transaction context manager."""

    def __init__(self, conn: sqlite3.Connection, lock: threading.RLock | None = None) -> None:
        self.conn = conn
        self.lock = lock

    def __enter__(self) -> None:
        if self.lock is not None:
            self.lock.acquire()
        try:
            self.conn.execute("BEGIN IMMEDIATE")
        except Exception:
            if self.lock is not None:
                self.lock.release()
            raise

    def __exit__(self, exc_type: Any, _exc: Any, _tb: Any) -> None:
        try:
            if exc_type is None:
                self.conn.execute("COMMIT")
            else:
                self.conn.execute("ROLLBACK")
        finally:
            if self.lock is not None:
                self.lock.release()


def open_private_sqlite(db_path: Path) -> sqlite3.Connection:
    """Open WAL SQLite database pre-created with 0600 permissions inside a 0700 parent dir."""
    ensure_private_dir(db_path.parent)
    if not db_path.exists():
        fd = os.open(db_path, os.O_CREAT | os.O_RDWR, 0o600)
        os.close(fd)
    if db_path.stat().st_mode & 0o777 != 0o600:
        os.chmod(db_path, 0o600)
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


def percentile(sorted_vals: list[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    idx = max(0, min(len(sorted_vals) - 1, int((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 3)


def row_to_target(row: sqlite3.Row) -> DispatchTarget:
    return DispatchTarget(
        message_id=str(row["message_id"]),
        recipient=str(row["recipient"]),
        route=str(row["route"]),
        event_type=str(row["event_type"]),
        sender=str(row["sender"]),
        correlation_id=str(row["correlation_id"]),
        hop=int(row["hop"]),
        created_at_epoch=float(row["created_at_epoch"]),
        expires_at_epoch=float(row["expires_at_epoch"]),
    )


def query_metrics_snapshot(
    conn: sqlite3.Connection,
    route_modes: dict[str, str],
    empty_queue_ai_calls: int,
    *,
    now: float | None = None,
    unconfirmed_after_s: float = 120.0,
) -> dict[str, Any]:
    """Compute SQL-side telemetry without exposing message bodies, secrets, or tokens."""
    ts = time.time() if now is None else float(now)
    after_s = float(unconfirmed_after_s)
    if not math.isfinite(ts) or not math.isfinite(after_s) or after_s < 0.0:
        raise ValueError("now and unconfirmed_after_s must be finite with unconfirmed_after_s >= 0")
    started_tx = not conn.in_transaction
    if started_tx:
        conn.execute("BEGIN")
    try:
        return _query_metrics_snapshot_in_tx(conn, route_modes, empty_queue_ai_calls, ts, after_s)
    finally:
        if started_tx and conn.in_transaction:
            conn.execute("COMMIT")


def _query_metrics_snapshot_in_tx(
    conn: sqlite3.Connection,
    route_modes: dict[str, str],
    empty_queue_ai_calls: int,
    ts: float,
    after_s: float,
) -> dict[str, Any]:
    by_state = {r["state"]: int(r["cnt"]) for r in conn.execute("SELECT state, COUNT(*) AS cnt FROM dispatches GROUP BY state")}
    by_reason = {
        r["outcome_reason"]: int(r["cnt"])
        for r in conn.execute("SELECT outcome_reason, COUNT(*) AS cnt FROM dispatches WHERE outcome_reason != '' GROUP BY outcome_reason")
    }
    backlog_count, oldest, expired_in_observe, expired_in_legacy = 0, None, 0, 0
    for r in conn.execute(
        "SELECT route, SUM(CASE WHEN expires_at_epoch > ? THEN 1 ELSE 0 END) AS live_cnt, "
        "MIN(CASE WHEN expires_at_epoch > ? THEN persisted_at ELSE NULL END) AS live_oldest, "
        "SUM(CASE WHEN expires_at_epoch <= ? THEN 1 ELSE 0 END) AS exp_cnt "
        "FROM dispatches WHERE state IN ('persisted', 'queued') "
        "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable', 'uncertain') GROUP BY route",
        (ts, ts, ts),
    ):
        backlog_count += int(r["live_cnt"] or 0)
        if r["live_oldest"] is not None:
            row_oldest_f = float(r["live_oldest"])
            oldest = row_oldest_f if oldest is None else min(oldest, row_oldest_f)
        rmode = route_modes.get(str(r["route"]), "legacy")
        exp_cnt = int(r["exp_cnt"] or 0)
        if rmode == "observe":
            expired_in_observe += exp_cnt
        elif rmode == "legacy":
            expired_in_legacy += exp_cnt
    unconfirmed_row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM dispatches WHERE state = 'adapter_accepted' "
        "AND expires_at_epoch > ? AND (? - COALESCE(accepted_at, created_at_epoch)) > ?",
        (ts, ts, after_s),
    ).fetchone()
    unconfirmed_accepted_count = int(unconfirmed_row["cnt"] or 0) if unconfirmed_row is not None else 0
    max_queue_age_s = round(max(0.0, ts - oldest), 3) if oldest is not None else 0.0
    p_to_a, batch_vals, net_vals, start_vals, ack_vals = [], [], [], [], []
    for r in conn.execute(
        "SELECT persisted_at, attempt_started_at, batch_ms, network_ms, native_started_at, acked_at "
        "FROM dispatches WHERE attempt_started_at IS NOT NULL OR native_started_at IS NOT NULL OR acked_at IS NOT NULL"
    ):
        if r["attempt_started_at"] is not None:
            p_to_a.append(max(0.0, (float(r["attempt_started_at"]) - float(r["persisted_at"])) * 1000.0))
        if r["batch_ms"] is not None:
            batch_vals.append(float(r["batch_ms"]))
        if r["network_ms"] is not None:
            net_vals.append(float(r["network_ms"]))
        if r["native_started_at"] is not None:
            start_vals.append(max(0.0, (float(r["native_started_at"]) - float(r["persisted_at"])) * 1000.0))
        if r["acked_at"] is not None:
            ack_vals.append(max(0.0, (float(r["acked_at"]) - float(r["persisted_at"])) * 1000.0))
    for lst in (p_to_a, batch_vals, net_vals, start_vals, ack_vals):
        lst.sort()
    return {
        "total": sum(by_state.values()),
        "by_state": by_state,
        "by_reason": by_reason,
        "backlog_count": backlog_count,
        "expired_in_observe": expired_in_observe,
        "expired_in_legacy": expired_in_legacy,
        "unconfirmed_accepted_count": unconfirmed_accepted_count,
        "max_queue_age_s": max_queue_age_s,
        "empty_queue_ai_calls": empty_queue_ai_calls,
        "routes": route_modes,
        "stage_latency_ms": {
            "persist_to_attempt": {"samples": len(p_to_a), "p50": percentile(p_to_a, 50), "p95": percentile(p_to_a, 95)},
            "batch": {"samples": len(batch_vals), "p50": percentile(batch_vals, 50), "p95": percentile(batch_vals, 95)},
            "network": {"samples": len(net_vals), "p50": percentile(net_vals, 50), "p95": percentile(net_vals, 95)},
            "native_start": {"samples": len(start_vals), "p50": percentile(start_vals, 50), "p95": percentile(start_vals, 95)},
            "ack": {"samples": len(ack_vals), "p50": percentile(ack_vals, 50), "p95": percentile(ack_vals, 95)},
        },
    }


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
            attempts = int(row["attempts"]) + 1
            backoff = base_backoff_s * (2 ** min(attempts - 1, 5))
            if outcome == "accepted":
                conn.execute(
                    "UPDATE dispatches SET state = 'adapter_accepted', outcome_reason = '', "
                    "accepted_at = ?, batch_ms = ?, network_ms = ?, lease_owner = '', next_retry_at = NULL "
                    "WHERE id = ? AND state = 'attempting'",
                    (ts, result.batch_ms, result.network_ms, row["id"]),
                )
            elif outcome == "native_started":
                started = result.native_started_at if result.native_started_at is not None else ts
                conn.execute(
                    "UPDATE dispatches SET state = 'native_started', outcome_reason = '', "
                    "accepted_at = COALESCE(accepted_at, ?), native_started_at = ?, "
                    "batch_ms = ?, network_ms = ?, lease_owner = '', next_retry_at = NULL "
                    "WHERE id = ? AND state = 'attempting'",
                    (ts, started, result.batch_ms, result.network_ms, row["id"]),
                )
            elif outcome == "pre_send_failed":
                retry_at = (ts + backoff) if attempts < max_attempts else None
                final_reason = "pre_send_failed" if retry_at is not None else "max_attempts"
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = ?, "
                    "next_retry_at = ?, lease_owner = '', last_error = ? "
                    "WHERE id = ? AND state = 'attempting'",
                    (final_reason, retry_at, result.reason[:200], row["id"]),
                )
            elif outcome == "ambiguous_outcome":
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = 'uncertain', "
                    "next_retry_at = ?, batch_ms = ?, network_ms = ?, lease_owner = '', last_error = ? "
                    "WHERE id = ? AND state = 'attempting'",
                    (ts + backoff, result.batch_ms, result.network_ms, result.reason[:200], row["id"]),
                )
            elif outcome == "refused":
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = 'refused', "
                    "next_retry_at = NULL, lease_owner = '', last_error = ? "
                    "WHERE id = ? AND state = 'attempting'",
                    (result.reason[:200], row["id"]),
                )
            else:
                retry_at = (ts + backoff) if attempts < max_attempts else None
                final_reason = "unavailable" if retry_at is not None else "max_attempts"
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = ?, "
                    "next_retry_at = ?, lease_owner = '', last_error = ? "
                    "WHERE id = ? AND state = 'attempting'",
                    (final_reason, retry_at, result.reason[:200], row["id"]),
                )


def init_default_routes(conn: sqlite3.Connection, lock: threading.RLock) -> None:
    """Seed default legacy route rows without overwriting existing assignments."""
    now = time.time()
    with Tx(conn, lock):
        for route in VALID_ROUTES:
            conn.execute(
                "INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)",
                (route, now),
            )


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
    for name in ("dispatch-metrics", "routes"):
        sub_p = ev_sub.add_parser(name)
        sub_p.add_argument("--db", default=None, help="Optional dispatch SQLite DB path.")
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
    target_db = Path(db_path) if db_path else (layout.state_dir / "bus-v1" / "dispatch.sqlite3")
    if cmd in ("set-mode", "revert"):
        if route not in VALID_ROUTES:
            return 2
        if cmd == "set-mode" and mode not in ROUTE_MODES:
            return 2
        lock = threading.RLock()
        conn = open_private_sqlite(target_db)
        try:
            conn.executescript(SCHEMA_SQL)
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
            if "ownership_version" not in cols:
                conn.execute("ALTER TABLE dispatches ADD COLUMN ownership_version INTEGER NOT NULL DEFAULT 0")
            init_default_routes(conn, lock)
            ts = time.time()
            with Tx(conn, lock):
                if cmd == "set-mode":
                    assert mode is not None
                    conn.execute(
                        "INSERT INTO routes(route, mode, updated_at) VALUES (?, ?, ?) "
                        "ON CONFLICT(route) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at",
                        (route, mode, ts),
                    )
                    reconciled_legacy = 0
                    if mode == "active":
                        # Mark pre-cutover queued/persisted rows legacy_owned so activating a route never replays them.
                        cur = conn.execute(
                            "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
                            "ownership_version = ownership_version + 1 "
                            "WHERE route = ? AND state IN ('persisted', 'queued') "
                            "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') AND lease_owner = ''",
                            (route,),
                        )
                        reconciled_legacy = cur.rowcount
                    out: dict[str, Any] = {"route": route, "mode": mode, "legacy_marked": reconciled_legacy}
                else:
                    conn.execute("UPDATE routes SET mode = 'legacy', updated_at = ? WHERE route = ?", (ts, route))
                    cur = conn.execute(
                        "UPDATE dispatches SET state = 'queued', outcome_reason = 'uncertain', "
                        "lease_owner = '', next_retry_at = ?, ownership_version = ownership_version + 1 "
                        "WHERE route = ? AND state = 'attempting'",
                        (ts, route),
                    )
                    out = {"route": route, "mode": "legacy", "reconciled_inflight": cur.rowcount}
        finally:
            conn.close()
        _pulse_events_wake(target_db)
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0

    default_modes = {r: "legacy" for r in VALID_ROUTES}
    if not target_db.exists() or target_db.stat().st_size == 0:
        if cmd == "dispatch-metrics":
            empty = {
                "total": 0,
                "by_state": {},
                "by_reason": {},
                "backlog_count": 0,
                "expired_in_observe": 0,
                "expired_in_legacy": 0,
                "unconfirmed_accepted_count": 0,
                "max_queue_age_s": 0.0,
                "empty_queue_ai_calls": 0,
                "routes": default_modes,
                "stage_latency_ms": {
                    k: {"samples": 0, "p50": None, "p95": None}
                    for k in ("persist_to_attempt", "batch", "network", "native_start", "ack")
                },
            }
            print(json.dumps(empty, indent=2, sort_keys=True))
            return 0
        if cmd == "routes":
            print(json.dumps(build_capabilities_matrix(default_modes), indent=2))
            return 0
        return 2

    conn = sqlite3.connect(f"{target_db.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        conn.row_factory = sqlite3.Row
        conn.execute("BEGIN")
        modes = dict(default_modes)
        for r in conn.execute("SELECT route, mode FROM routes ORDER BY route"):
            modes[r["route"]] = r["mode"]
        if cmd == "dispatch-metrics":
            print(json.dumps(query_metrics_snapshot(conn, modes, 0), indent=2, sort_keys=True))
            return 0
        if cmd == "routes":
            print(json.dumps(build_capabilities_matrix(modes), indent=2))
            return 0
    finally:
        conn.close()
    return 2
