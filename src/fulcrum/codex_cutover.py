"""Canonical DB validation, notify SQLite ownership, and active cutover reconciliation."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import threading
from collections.abc import Callable
from pathlib import Path

from fulcrum.codex_guard import CODEX_GUARD_REASONS, FROZEN_CODEX_REASONS, classify_codex_target, snapshot_wake_dispatch_state
from fulcrum.codex_ownership import ensure_ownership_schema
from fulcrum.events_store import SCHEMA_SQL, Tx, init_default_routes, open_private_sqlite

NOTIFY_LEASE_INFLIGHT = "notify:inflight"
NOTIFY_LEASE_RETRY = "notify:retry"
NOTIFY_LEASE_ACCEPTED = "notify:accepted"
NOTIFY_LEASE_EXHAUSTED = "notify:exhausted"
NOTIFY_LEASE_UNCERTAIN = "notify:uncertain"

_HANDLED_STATES: frozenset[str] = frozenset(
    {"attempting", "adapter_accepted", "native_started", "acked", "replied"}
)
_HANDLED_REASONS: frozenset[str] = frozenset(
    {
        "refused",
        "max_attempts",
        "uncertain",
        "uncertain_exhausted",
        "suppressed_silent",
        "max_hops",
        "expired",
        "revoked",
    }
)


def validate_canonical_bus_db(bus_root: Path, db_path: Path) -> Path:
    """Reject any dispatch DB path other than the canonical <bus_root>/dispatch.sqlite3."""
    expected = (bus_root.expanduser().resolve() / "dispatch.sqlite3")
    actual = db_path.expanduser().resolve()
    if actual != expected:
        raise ValueError(f"Non-canonical dispatch database path for bus root: {actual} != {expected}")
    return actual


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


_MAX_PEERS_BYTES = 1024 * 1024
_MAX_ENV_BYTES = 256 * 1024


def _read_bounded_regular(path: Path, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(path, flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError(f"{path.name} is not a regular file")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(max_bytes + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    if len(data) > max_bytes:
        raise ValueError(f"{path.name} exceeds max bytes")
    return data


def _has_live_unread_signed_envelope(db_path: Path, message_id: str, recipient: str, ts: float) -> bool:
    """Return True iff a live, unread, verified signed bus.v1 wake envelope exists for this row."""
    from fulcrum.bus import InvalidSignature, verify_delivery

    if ":" not in recipient:
        return False
    rt, sid = recipient.split(":", 1)
    bus_root = db_path.parent
    ack_path = bus_root / "acks" / rt / sid / f"{message_id}.json"
    if ack_path.is_symlink() or ack_path.is_file():
        return False
    env_path = bus_root.parent / "inbox" / rt / sid / f"{message_id}.json"
    peers_path = bus_root / "peers.json"
    try:
        peers = json.loads(_read_bounded_regular(peers_path, _MAX_PEERS_BYTES).decode("utf-8"))
        if not isinstance(peers, dict) or recipient not in peers:
            return False
        raw = json.loads(_read_bounded_regular(env_path, _MAX_ENV_BYTES).decode("utf-8"))
        frame = verify_delivery(raw, recipient, message_id, peers)
    except (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError, InvalidSignature):
        return False
    if raw.get("acked") or frame.get("recipient_identity") != peers.get(recipient):
        return False
    if frame.get("notification_policy") != "wake":
        return False
    try:
        return float(frame["expires_at_epoch"]) > ts
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


def promote_route_to_active_tx(
    conn: sqlite3.Connection,
    route: str,
    ts: float,
    *,
    db_path: Path,
    fresh_window_s: float = 300.0,
) -> int:
    """Promote route to active inside an existing BEGIN IMMEDIATE transaction.

    Blocks promotion if wake-dispatch.json is corrupt. Marks historical, expired,
    retried, claimed, or missing-envelope pre-cutover rows legacy_owned while
    leaving fresh unowned live signed deliveries runnable for the active worker.
    """
    snap = snapshot_wake_dispatch_state(db_path.parent / "wake-dispatch.json")
    if snap.corrupt:
        raise ValueError("Cannot promote route to active while wake-dispatch.json is corrupt")
    rows = conn.execute(
        "SELECT id, message_id, recipient, outcome_reason, attempts, persisted_at, expires_at_epoch "
        "FROM dispatches WHERE route = ? AND state IN ('persisted', 'queued') "
        "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') AND lease_owner = ''",
        (route,),
    ).fetchall()
    legacy_marked = 0
    for row in rows:
        row_id = int(row["id"])
        mid = str(row["message_id"])
        recipient = str(row["recipient"])
        is_fresh_unowned = (
            str(row["outcome_reason"]) == ""
            and int(row["attempts"]) == 0
            and float(row["expires_at_epoch"]) > ts
            and (ts - float(row["persisted_at"])) <= fresh_window_s
            and (mid, recipient) not in snap.claimed
            and _has_live_unread_signed_envelope(db_path, mid, recipient, ts)
        )
        if is_fresh_unowned:
            conn.execute(
                "UPDATE dispatches SET state = 'queued', queued_at = COALESCE(queued_at, ?), "
                "ownership_version = ownership_version + 1 WHERE id = ? AND lease_owner = ''",
                (ts, row_id),
            )
            continue
        cur = conn.execute(
            "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
            "ownership_version = ownership_version + 1 WHERE id = ? AND lease_owner = ''",
            (row_id,),
        )
        legacy_marked += cur.rowcount
    return legacy_marked


def acquire_notify_wake_reservation(
    db_path: Path,
    *,
    message_id: str,
    recipient: str,
    route: str,
    sender: str,
    correlation_id: str,
    created_at_epoch: float,
    expires_at_epoch: float,
    attempts: int,
    now: float,
    should_freeze_route_conflict: bool = False,
    codex_classifier: Callable[[str], str] | None = None,
    codex_policy: str | None = None,
) -> tuple[str, bool]:
    """Claim persistent SQLite ownership for an initial signed bus.v1 notifier wake."""
    if recipient.startswith("codex:") and route != "codex_local":
        return "codex_target_ambiguous", False
    pre_kind: str | None = None
    eff_policy = "strict"
    if recipient.startswith("codex:") and (codex_classifier is not None or codex_policy is not None):
        eff_policy = codex_policy if codex_policy in ("transition_observe", "strict") else "strict"
        pre_kind = classify_codex_target(recipient, codex_classifier=codex_classifier)
    conn = open_private_sqlite(db_path)
    lock = threading.RLock()
    try:
        if not _table_exists(conn, "dispatches"):
            conn.executescript(SCHEMA_SQL)
        ensure_ownership_schema(conn, lock)
        init_default_routes(conn, lock)
        with Tx(conn, lock):
            mode_row = conn.execute("SELECT mode FROM routes WHERE route = ?", (route,)).fetchone()
            mode_val = str(mode_row["mode"]) if mode_row is not None else "legacy"
            if mode_val == "active":
                return "events-active", False
            if recipient.startswith("codex:"):
                snap = snapshot_wake_dispatch_state(db_path.parent / "wake-dispatch.json")
                if snap.corrupt:
                    return "codex_target_ambiguous", False
                if (message_id, recipient) in snap.claimed:
                    return "events-handled", False
                if pre_kind is not None:
                    allow_trans_unknown = (
                        pre_kind == "unknown"
                        and eff_policy == "transition_observe"
                        and mode_val in ("legacy", "observe")
                    )
                    if pre_kind != "local" and not allow_trans_unknown:
                        return CODEX_GUARD_REASONS[pre_kind], False
            row = conn.execute(
                "SELECT id, route, state, outcome_reason, lease_owner "
                "FROM dispatches WHERE message_id = ? AND recipient = ? AND event_type = 'wake'",
                (message_id, recipient),
            ).fetchone()
            if row is not None:
                row_id = int(row["id"])
                if str(row["state"]) in _HANDLED_STATES or str(row["outcome_reason"]) in _HANDLED_REASONS:
                    return "events-handled", False
                if str(row["outcome_reason"]) in FROZEN_CODEX_REASONS:
                    return str(row["outcome_reason"]), False
                if recipient.startswith("codex:") and str(row["route"]) != "codex_local":
                    if should_freeze_route_conflict:
                        conn.execute(
                            "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
                            "next_retry_at = NULL, ownership_version = ownership_version + 1 "
                            "WHERE id = ? AND state IN ('persisted', 'queued') AND lease_owner = '' "
                            "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable', 'durable_no_submitter')",
                            (row_id,),
                        )
                    return "codex_target_ambiguous", False
                row_lease = str(row["lease_owner"])
                if row_lease not in ("", NOTIFY_LEASE_RETRY):
                    return "events-handled", False
                cur = conn.execute(
                    "UPDATE dispatches SET outcome_reason = 'legacy_owned', lease_owner = ?, "
                    "attempts = ?, attempt_started_at = ?, next_retry_at = NULL, "
                    "ownership_version = ownership_version + 1 "
                    "WHERE id = ? AND state IN ('persisted', 'queued') AND lease_owner = ?",
                    (NOTIFY_LEASE_INFLIGHT, int(attempts), float(now), row_id, row_lease),
                )
                if cur.rowcount != 1:
                    return "events-handled", False
            else:
                conn.execute(
                    "INSERT INTO dispatches ("
                    "message_id, recipient, route, event_type, sender, correlation_id, hop, "
                    "source_type, expect_reply, is_receipt, is_terminal_reply, state, "
                    "outcome_reason, attempts, next_retry_at, persisted_at, "
                    "created_at_epoch, expires_at_epoch, attempt_started_at, lease_owner, ownership_version"
                    ") VALUES (?, ?, ?, 'wake', ?, ?, 1, 'bus.v1', 1, 0, 0, 'persisted', "
                    "'legacy_owned', ?, NULL, ?, ?, ?, ?, ?, 1)",
                    (
                        message_id,
                        recipient,
                        route,
                        sender,
                        correlation_id,
                        int(attempts),
                        float(now),
                        float(created_at_epoch),
                        float(expires_at_epoch),
                        float(now),
                        NOTIFY_LEASE_INFLIGHT,
                    ),
                )
            return "reserved", True
    finally:
        conn.close()


def finalize_notify_wake_reservation(
    db_path: Path,
    message_id: str,
    recipient: str,
    final_status: str,
    *,
    now: float,
) -> None:
    """Finalize notify:* lease status without disturbing worker or WakeQueue ownership."""
    if not db_path.exists() or db_path.stat().st_size == 0:
        return
    if final_status in ("notified", "queue-accepted", "woken"):
        lease = NOTIFY_LEASE_ACCEPTED
    elif final_status == "retry":
        lease = NOTIFY_LEASE_RETRY
    elif final_status == "exhausted":
        lease = NOTIFY_LEASE_EXHAUSTED
    else:
        lease = NOTIFY_LEASE_UNCERTAIN
    conn = open_private_sqlite(db_path)
    lock = threading.RLock()
    try:
        ensure_ownership_schema(conn, lock)
        with Tx(conn, lock):
            if lease == NOTIFY_LEASE_ACCEPTED:
                conn.execute(
                    "UPDATE dispatches SET lease_owner = ?, accepted_at = COALESCE(accepted_at, ?), "
                    "ownership_version = ownership_version + 1 "
                    "WHERE message_id = ? AND recipient = ? AND event_type = 'wake' "
                    "AND lease_owner LIKE 'notify:%'",
                    (lease, float(now), message_id, recipient),
                )
            else:
                conn.execute(
                    "UPDATE dispatches SET lease_owner = ?, ownership_version = ownership_version + 1 "
                    "WHERE message_id = ? AND recipient = ? AND event_type = 'wake' "
                    "AND lease_owner LIKE 'notify:%'",
                    (lease, message_id, recipient),
                )
    finally:
        conn.close()


def mark_notify_wake_rearmed(db_path: Path, message_id: str) -> None:
    """Reset a stopped notify:* lease back to notify:retry on explicit --retry."""
    if not db_path.exists() or db_path.stat().st_size == 0:
        return
    conn = open_private_sqlite(db_path)
    lock = threading.RLock()
    try:
        ensure_ownership_schema(conn, lock)
        with Tx(conn, lock):
            conn.execute(
                "UPDATE dispatches SET lease_owner = ?, ownership_version = ownership_version + 1 "
                "WHERE message_id = ? AND event_type = 'wake' "
                "AND lease_owner IN (?, ?) "
                "AND NOT EXISTS (SELECT 1 FROM routes r WHERE r.route = dispatches.route AND r.mode = 'active')",
                (NOTIFY_LEASE_RETRY, message_id, NOTIFY_LEASE_UNCERTAIN, NOTIFY_LEASE_EXHAUSTED),
            )
    finally:
        conn.close()
