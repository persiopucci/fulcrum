"""Shared persistent ownership and verification-bound reservation helpers for H-029."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fulcrum.events_store import SCHEMA_SQL, Tx, init_default_routes, open_private_sqlite

LEGACY_LEASE_PREFIX = "legacy:"
LEGACY_LEASE_INFLIGHT = "legacy:inflight"
LEGACY_LEASE_RETRY = "legacy:retry"
LEGACY_LEASE_ACCEPTED = "legacy:accepted"
LEGACY_LEASE_REJECTED = "legacy:rejected"
LEGACY_LEASE_EXHAUSTED = "legacy:exhausted"
LEGACY_LEASE_UNCERTAIN = "legacy:uncertain"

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
_FROZEN_CODEX_REASONS: frozenset[str] = frozenset(
    {"durable_no_submitter", "codex_target_unknown", "codex_target_ambiguous"}
)
_CODEX_ROUTES: frozenset[str] = frozenset({"codex_local", "codex_remote"})


@dataclass(frozen=True)
class VerifiedCodexRow:
    """Identity, version, and wake-receipt digest snapshot of a verified Codex row."""

    row_id: int
    message_id: str
    recipient: str
    route: str
    ownership_version: int
    wake_digest: str = ""


def ensure_ownership_schema(conn: sqlite3.Connection, lock: threading.RLock) -> None:
    """Ensure dispatches.ownership_version exists on both new and pre-existing DBs."""
    with lock:
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
    if "ownership_version" in cols:
        return
    with Tx(conn, lock):
        cols_now = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
        if "ownership_version" not in cols_now:
            conn.execute("ALTER TABLE dispatches ADD COLUMN ownership_version INTEGER NOT NULL DEFAULT 0")


def adapter_has_remote_submitter(adapter: Any) -> bool:
    """Return True iff codex_remote adapter has both an authorized endpoint and submitter."""
    cur = adapter
    seen: set[int] = set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        check = getattr(cur, "has_authorized_submitter", None)
        if callable(check):
            return bool(check())
        cur = getattr(cur, "_inner", None)
    return False


def dispatcher_has_remote_submitter(disp: Any) -> bool:
    """Inspect EventDispatcher adapters for real authorized codex_remote submitter capability."""
    adapters = getattr(disp, "_adapters", None)
    if not isinstance(adapters, dict):
        return False
    return adapter_has_remote_submitter(adapters.get("codex_remote"))


def is_codex_row_verified_for_reserve(
    row: sqlite3.Row,
    verified_codex: dict[int, VerifiedCodexRow],
    *,
    expected_wake_digest: str | None = None,
) -> bool:
    """Verify a candidate row matches its Codex verification snapshot in this round."""
    route = str(row["route"])
    if route not in _CODEX_ROUTES:
        return True
    row_id = int(row["id"])
    snap = verified_codex.get(row_id)
    if snap is None:
        return False
    digest_ok = expected_wake_digest is None or snap.wake_digest == expected_wake_digest
    return (
        digest_ok
        and snap.row_id == row_id
        and snap.message_id == str(row["message_id"])
        and snap.recipient == str(row["recipient"])
        and snap.route == route
        and snap.ownership_version == int(row["ownership_version"])
        and str(row["state"]) == "queued"
        and str(row["lease_owner"]) == ""
    )


def _legacy_lease_for_status(final_status: str) -> str:
    if final_status == "retry":
        return LEGACY_LEASE_RETRY
    if final_status in ("queue-accepted", "forwarded"):
        return LEGACY_LEASE_ACCEPTED
    if final_status == "rejected":
        return LEGACY_LEASE_REJECTED
    if final_status == "exhausted":
        return LEGACY_LEASE_EXHAUSTED
    return LEGACY_LEASE_UNCERTAIN


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone()
    return row is not None


def reconcile_legacy_claims_before_reserve(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    claimed_local: set[tuple[str, str]],
    corrupt_wake: bool,
) -> None:
    """Reconcile legacy wake-dispatch.json claims for non-Codex routes before worker reservation."""
    if not claimed_local and not corrupt_wake:
        return
    with lock:
        rows = conn.execute(
            "SELECT id, message_id, recipient, route, ownership_version FROM dispatches "
            "WHERE state = 'queued' AND route IN ('agy_gui', 'agy_cli') "
            "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') AND lease_owner = ''"
        ).fetchall()
    if not rows:
        return
    to_mark: list[tuple[int, int]] = []
    for row in rows:
        key = (str(row["message_id"]), str(row["recipient"]))
        if corrupt_wake or key in claimed_local:
            to_mark.append((int(row["id"]), int(row["ownership_version"])))
    if not to_mark:
        return
    with Tx(conn, lock):
        for row_id, version in to_mark:
            conn.execute(
                "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
                "ownership_version = ownership_version + 1 "
                "WHERE id = ? AND state = 'queued' AND lease_owner = '' AND ownership_version = ? "
                "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable')",
                (row_id, version),
            )


def acquire_legacy_wake_reservation(
    db_path: Path,
    *,
    message_id: str,
    recipient: str,
    expected_route: str,
    sender: str,
    correlation_id: str,
    hop: int,
    created_at_epoch: float,
    expires_at_epoch: float,
    attempts: int,
    now: float,
    allow_due_retry: bool,
    should_freeze_route_conflict: bool,
    on_reserved_write: Callable[[], None],
) -> tuple[str, bool]:
    """Atomically claim legacy ownership for (message_id, recipient, 'wake') before dispatch.

    Revalidates route mode, route, state, outcome_reason, and lease_owner inside
    BEGIN IMMEDIATE on dispatch.sqlite3, creating the row if only the envelope
    existed on disk, and invokes on_reserved_write before COMMIT so the legacy
    receipt and SQLite ownership agree atomically.
    """
    conn = open_private_sqlite(db_path)
    lock = threading.RLock()
    try:
        if not _table_exists(conn, "dispatches"):
            conn.executescript(SCHEMA_SQL)
        ensure_ownership_schema(conn, lock)
        init_default_routes(conn, lock)
        with Tx(conn, lock):
            mode_row = conn.execute("SELECT mode FROM routes WHERE route = ?", (expected_route,)).fetchone()
            if mode_row is not None and str(mode_row["mode"]) == "active":
                return "events-active", False
            row = conn.execute(
                "SELECT id, route, state, outcome_reason, lease_owner, ownership_version "
                "FROM dispatches WHERE message_id = ? AND recipient = ? AND event_type = 'wake'",
                (message_id, recipient),
            ).fetchone()
            if row is not None:
                row_id = int(row["id"])
                row_route = str(row["route"])
                row_state = str(row["state"])
                row_reason = str(row["outcome_reason"])
                row_lease = str(row["lease_owner"])
                if row_state in _HANDLED_STATES or row_reason in _HANDLED_REASONS:
                    return "events-handled", False
                if row_reason in ("codex_target_unknown", "codex_target_ambiguous"):
                    return row_reason, False
                if recipient.startswith("codex:") and row_route != "codex_local":
                    if should_freeze_route_conflict:
                        conn.execute(
                            "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
                            "next_retry_at = NULL, ownership_version = ownership_version + 1 "
                            "WHERE id = ? AND state IN ('persisted', 'queued') AND lease_owner = '' "
                            "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable', 'durable_no_submitter')",
                            (row_id,),
                        )
                        return "codex_target_ambiguous", False
                    return "durable_no_submitter", False
                if row_reason == "durable_no_submitter":
                    return row_reason, False
                if row_lease not in ("", LEGACY_LEASE_RETRY):
                    return "events-handled", False
                if row_lease == LEGACY_LEASE_RETRY and not allow_due_retry:
                    return "retry", False
                cur = conn.execute(
                    "UPDATE dispatches SET outcome_reason = 'legacy_owned', lease_owner = ?, "
                    "attempts = ?, attempt_started_at = ?, next_retry_at = NULL, "
                    "ownership_version = ownership_version + 1 "
                    "WHERE id = ? AND state IN ('persisted', 'queued') "
                    "AND lease_owner = ? AND outcome_reason NOT IN ('codex_target_unknown', 'codex_target_ambiguous', 'durable_no_submitter')",
                    (LEGACY_LEASE_INFLIGHT, int(attempts), float(now), row_id, row_lease),
                )
                if cur.rowcount != 1:
                    return "events-handled", False
            else:
                conn.execute(
                    """
                    INSERT INTO dispatches (
                        message_id, recipient, route, event_type, sender, correlation_id, hop,
                        source_type, expect_reply, is_receipt, is_terminal_reply, state,
                        outcome_reason, attempts, next_retry_at, persisted_at,
                        created_at_epoch, expires_at_epoch, attempt_started_at,
                        lease_owner, ownership_version
                    ) VALUES (?, ?, ?, 'wake', ?, ?, ?, 'bus.v1', 1, 0, 0, 'persisted',
                              'legacy_owned', ?, NULL, ?, ?, ?, ?, ?, 1)
                    """,
                    (
                        message_id,
                        recipient,
                        expected_route,
                        sender,
                        correlation_id,
                        int(hop),
                        int(attempts),
                        float(now),
                        float(created_at_epoch),
                        float(expires_at_epoch),
                        float(now),
                        LEGACY_LEASE_INFLIGHT,
                    ),
                )
            on_reserved_write()
            return "reserved", True
    finally:
        conn.close()


def finalize_legacy_wake_reservation(
    db_path: Path,
    message_id: str,
    recipient: str,
    final_status: str,
    *,
    now: float,
) -> None:
    """Update persistent legacy lease status after dispatch returns without stealing active worker rows."""
    if not db_path.exists() or db_path.stat().st_size == 0:
        return
    lease = _legacy_lease_for_status(final_status)
    conn = open_private_sqlite(db_path)
    lock = threading.RLock()
    try:
        ensure_ownership_schema(conn, lock)
        with Tx(conn, lock):
            if lease == LEGACY_LEASE_ACCEPTED:
                conn.execute(
                    "UPDATE dispatches SET lease_owner = ?, accepted_at = COALESCE(accepted_at, ?), "
                    "ownership_version = ownership_version + 1 "
                    "WHERE message_id = ? AND recipient = ? AND event_type = 'wake' "
                    "AND lease_owner LIKE 'legacy:%'",
                    (lease, float(now), message_id, recipient),
                )
            else:
                conn.execute(
                    "UPDATE dispatches SET lease_owner = ?, ownership_version = ownership_version + 1 "
                    "WHERE message_id = ? AND recipient = ? AND event_type = 'wake' "
                    "AND lease_owner LIKE 'legacy:%'",
                    (lease, message_id, recipient),
                )
    finally:
        conn.close()


def mark_legacy_wake_rearmed(
    db_path: Path,
    message_id: str,
    recipient: str,
    *,
    expected_route: str | None = None,
    on_rearmed_write: Callable[[], None] | None = None,
) -> bool:
    """Atomically validate eligibility and transition a stopped legacy row to legacy:retry."""
    if not db_path.exists() or db_path.stat().st_size == 0:
        if on_rearmed_write is not None:
            on_rearmed_write()
        return True
    conn = open_private_sqlite(db_path)
    lock = threading.RLock()
    try:
        ensure_ownership_schema(conn, lock)
        with Tx(conn, lock):
            if expected_route:
                mode_row = conn.execute("SELECT mode FROM routes WHERE route = ?", (expected_route,)).fetchone()
                if mode_row is not None and str(mode_row["mode"]) == "active":
                    return False
            row = conn.execute(
                "SELECT id, route, state, outcome_reason, lease_owner "
                "FROM dispatches WHERE message_id = ? AND recipient = ? AND event_type = 'wake'",
                (message_id, recipient),
            ).fetchone()
            if row is not None:
                if recipient.startswith("codex:") and str(row["route"]) != "codex_local":
                    return False
                if str(row["state"]) not in ("persisted", "queued"):
                    return False
                if str(row["outcome_reason"]) in _FROZEN_CODEX_REASONS or str(row["outcome_reason"]) in _HANDLED_REASONS:
                    return False
                if str(row["lease_owner"]) in (LEGACY_LEASE_INFLIGHT, LEGACY_LEASE_ACCEPTED):
                    return False
                if str(row["outcome_reason"]) == "legacy_owned":
                    cur = conn.execute(
                        "UPDATE dispatches SET lease_owner = ?, attempts = 0, "
                        "ownership_version = ownership_version + 1 "
                        "WHERE id = ? AND state IN ('persisted', 'queued') "
                        "AND outcome_reason = 'legacy_owned' AND lease_owner = ?",
                        (LEGACY_LEASE_RETRY, int(row["id"]), str(row["lease_owner"])),
                    )
                    if cur.rowcount != 1:
                        return False
            if on_rearmed_write is not None:
                on_rearmed_write()
            return True
    finally:
        conn.close()


def read_legacy_lease_owner_ro(db_path: Path, message_id: str, recipient: str) -> str | None:
    """Return current lease_owner for a wake row read-only, or None if missing."""
    if not db_path.exists() or db_path.stat().st_size == 0:
        return None
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        row = conn.execute(
            "SELECT lease_owner FROM dispatches WHERE message_id = ? AND recipient = ? AND event_type = 'wake'",
            (message_id, recipient),
        ).fetchone()
        return str(row[0]) if row is not None else None
    finally:
        conn.close()
