"""Recheck each independent adapter effect against its current SQLite lease and wake ledger."""

from __future__ import annotations

import fcntl
import os
import sqlite3
import stat
import threading
from collections.abc import Callable
from pathlib import Path

from fulcrum.codex_guard import WakeStateSnapshot, snapshot_wake_dispatch_state
from fulcrum.events_store import Tx

WAKE_RECEIPT_ROUTES = frozenset({"agy_gui", "agy_cli", "codex_local", "codex_remote"})


def broker_transaction_busy(bus_root: Path) -> bool:
    """Check the broker's envelope-to-intent critical section without waiting under SQLite."""
    try:
        fd = os.open(bus_root / ".transaction", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return True
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except OSError:
        return True
    finally:
        os.close(fd)


def freeze_corrupt_wake_state_in_tx(conn: sqlite3.Connection) -> None:
    """Freeze queued Codex rows and mark queued AGY rows legacy_owned when wake-dispatch.json is corrupt."""
    conn.execute(
        "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
        "next_retry_at = NULL, ownership_version = ownership_version + 1 "
        "WHERE state = 'queued' AND route IN ('codex_local', 'codex_remote') "
        "AND lease_owner = '' AND outcome_reason IN ('', 'pre_send_failed', 'unavailable')"
    )
    conn.execute(
        "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
        "ownership_version = ownership_version + 1 "
        "WHERE state = 'queued' AND route IN ('agy_gui', 'agy_cli') "
        "AND lease_owner = '' AND outcome_reason IN ('', 'pre_send_failed', 'unavailable')"
    )


def _receipt_hold(row: sqlite3.Row, snapshot: WakeStateSnapshot, expected_digest: str) -> str | None:
    """Return a terminal hold, an empty reason for retry, or None for an unchanged ledger."""
    if snapshot.corrupt:
        return "codex_target_ambiguous" if row["route"].startswith("codex_") else "legacy_owned"
    if (row["message_id"], row["recipient"]) in snapshot.claimed:
        return "codex_target_ambiguous" if row["route"] == "codex_remote" else "legacy_owned"
    return "" if snapshot.digest != expected_digest else None


def _release_unattempted(conn: sqlite3.Connection, row: sqlite3.Row, reason: str) -> None:
    """The adapter was never entered. Give the attempt back only to our own lease."""
    state = "persisted" if reason == "codex_target_ambiguous" else "queued"
    conn.execute(
        "UPDATE dispatches SET state = ?, outcome_reason = ?, lease_owner = '', "
        "attempts = MAX(0, attempts - 1), next_retry_at = NULL, ownership_version = ownership_version + 1 "
        "WHERE id = ? AND state = 'attempting' AND lease_owner = ? AND ownership_version = ?",
        (state, reason, row["id"], row["lease_owner"], row["ownership_version"]),
    )


def revalidate_before_effect_tx(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    db_path: Path,
    rows: list[sqlite3.Row],
    worker_id: str,
    fresh_ts: Callable[[], float],
    expected_wake_digest: str,
    is_revoked: Callable[[str], bool],
) -> list[sqlite3.Row]:
    """Authorize one call (a single delivery or one Grok request), returning its current leases."""
    if not rows:
        return []
    live: list[sqlite3.Row] = []
    with Tx(conn, lock):
        slots = ",".join("?" for _ in rows)
        current = {
            r["id"]: r for r in conn.execute(
                "SELECT d.*, r.mode FROM dispatches d LEFT JOIN routes r ON r.route = d.route "
                f"WHERE d.id IN ({slots}) AND d.state = 'attempting' AND d.lease_owner = ? "
                "AND d.acked_at IS NULL AND d.replied_at IS NULL AND d.outcome_reason = ''",
                (*(row["id"] for row in rows), worker_id),
            )
        }
        candidates: list[sqlite3.Row] = []
        for row in rows:
            cur = current.get(row["id"])
            if cur is None or cur["ownership_version"] != row["ownership_version"] + 1:
                continue
            if any(cur[k] != row[k] for k in ("route", "message_id", "recipient", "sender", "event_type")):
                continue
            if cur["mode"] != "active":
                _release_unattempted(conn, cur, "")
            elif is_revoked(cur["sender"]) or is_revoked(cur["recipient"]):
                _release_unattempted(conn, cur, "revoked")
            else:
                candidates.append(cur)

        snapshot = None
        if any(row["route"] in WAKE_RECEIPT_ROUTES for row in candidates):
            snapshot = snapshot_wake_dispatch_state(db_path.parent / "wake-dispatch.json")
        # Sample only after the writer wait, peer checks and receipt read, even for a synthetic clock.
        ts = fresh_ts()
        for cur in candidates:
            reason = None
            if snapshot is not None and cur["route"] in WAKE_RECEIPT_ROUTES:
                reason = _receipt_hold(cur, snapshot, expected_wake_digest)
            if reason is None and cur["expires_at_epoch"] <= ts:
                reason = "expired"
            if reason is None:
                live.append(cur)
            else:
                _release_unattempted(conn, cur, reason)
    return live
