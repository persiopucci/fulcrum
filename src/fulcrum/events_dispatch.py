"""Atomic persist-conflict resolution and pre-effect revalidation helpers for EventDispatcher."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from pathlib import Path

from fulcrum.codex_guard import snapshot_wake_dispatch_state
from fulcrum.events_adapters import DispatchTarget
from fulcrum.events_store import Tx

_ACTIVE_OWNED_LEASES: frozenset[str] = frozenset(
    {
        "legacy:inflight",
        "legacy:accepted",
        "legacy:uncertain",
        "notify:inflight",
        "notify:accepted",
        "notify:uncertain",
    }
)
_PRE_EFFECT_REASONS: frozenset[str] = frozenset(
    {"", "pre_send_failed", "unavailable", "legacy_owned", "durable_no_submitter", "codex_target_unknown"}
)


def persist_intent_resolved_tx(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    target: DispatchTarget,
    *,
    event_type: str,
    expect_reply: bool,
    is_receipt: bool,
    is_terminal_reply: bool,
    source_type: str,
    signal: bool,
    reason: str,
    ts: float,
    authoritative_route: bool = True,
) -> tuple[bool, tuple[str, str, str, str]]:
    """Insert or reconcile an intent row inside BEGIN IMMEDIATE; return (inserted_new, eff_tuple)."""
    with Tx(conn, lock):
        ex = conn.execute(
            "SELECT id, route, state, outcome_reason, lease_owner FROM dispatches "
            "WHERE message_id = ? AND recipient = ? AND event_type = ?",
            (target.message_id, target.recipient, event_type),
        ).fetchone()
        if ex is not None:
            ex_route, ex_state, ex_reason, ex_lease = (
                str(ex["route"]),
                str(ex["state"]),
                str(ex["outcome_reason"]),
                str(ex["lease_owner"]),
            )
            is_pre_effect = (
                ex_state in ("persisted", "queued")
                and ex_lease not in _ACTIVE_OWNED_LEASES
                and ex_reason in _PRE_EFFECT_REASONS
            )
            if is_pre_effect and target.route in ("codex_local", "codex_remote") and (
                (authoritative_route and ex_route != target.route) or reason == "codex_target_ambiguous"
            ):
                conn.execute(
                    "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
                    "next_retry_at = NULL, ownership_version = ownership_version + 1 WHERE id = ?",
                    (int(ex["id"]),),
                )
        else:
            conn.execute(
                "INSERT OR IGNORE INTO dispatches (message_id, recipient, route, event_type, sender, "
                "correlation_id, hop, source_type, expect_reply, is_receipt, is_terminal_reply, state, "
                "outcome_reason, persisted_at, created_at_epoch, expires_at_epoch) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'persisted', ?, ?, ?, ?)",
                (
                    target.message_id,
                    target.recipient,
                    target.route,
                    event_type,
                    target.sender,
                    target.correlation_id,
                    int(target.hop),
                    source_type,
                    int(expect_reply),
                    int(is_receipt),
                    int(is_terminal_reply),
                    reason,
                    ts,
                    float(target.created_at_epoch),
                    float(target.expires_at_epoch),
                ),
            )
            if signal and reason == "":
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', queued_at = COALESCE(queued_at, ?) "
                    "WHERE message_id = ? AND recipient = ? AND event_type = ? "
                    "AND state = 'persisted' AND outcome_reason = '' AND lease_owner = ''",
                    (ts, target.message_id, target.recipient, event_type),
                )
        row = conn.execute(
            "SELECT route, state, outcome_reason, lease_owner FROM dispatches "
            "WHERE message_id = ? AND recipient = ? AND event_type = ?",
            (target.message_id, target.recipient, event_type),
        ).fetchone()
        eff = (str(row["route"]), str(row["state"]), str(row["outcome_reason"]), str(row["lease_owner"]))
    return (ex is None), eff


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


def revalidate_before_effect_tx(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    db_path: Path,
    rows: list[sqlite3.Row],
    worker_id: str,
    fresh_ts: float,
    expected_wake_digest: str,
    is_revoked: Callable[[str], bool],
) -> list[sqlite3.Row]:
    """Revalidate expiry, revocation, state, owner, mode, and wake receipt at the point of no return.

    Once this transaction commits and returns a row, adapter.dispatch begins and any
    subsequent revert_route can only reconcile the row to queued/uncertain.
    """
    live: list[sqlite3.Row] = []
    with Tx(conn, lock):
        cur_snap = snapshot_wake_dispatch_state(db_path.parent / "wake-dispatch.json")
        for row in rows:
            row_id = int(row["id"])
            route = str(row["route"])
            expected_ver = int(row["ownership_version"]) + 1
            cur = conn.execute(
                "SELECT state, lease_owner, ownership_version, expires_at_epoch, sender, recipient "
                "FROM dispatches WHERE id = ?",
                (row_id,),
            ).fetchone()
            mode_row = conn.execute("SELECT mode FROM routes WHERE route = ?", (route,)).fetchone()
            if cur is None or mode_row is None or str(mode_row["mode"]) != "active":
                continue
            if str(cur["state"]) != "attempting" or str(cur["lease_owner"]) != worker_id or int(cur["ownership_version"]) != expected_ver:
                continue
            if cur_snap.corrupt:
                if route in ("codex_local", "codex_remote"):
                    conn.execute(
                        "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
                        "lease_owner = '', next_retry_at = NULL, ownership_version = ownership_version + 1 "
                        "WHERE id = ? AND state = 'attempting' AND lease_owner = ?",
                        (row_id, worker_id),
                    )
                elif route in ("agy_gui", "agy_cli"):
                    conn.execute(
                        "UPDATE dispatches SET state = 'queued', outcome_reason = 'legacy_owned', "
                        "lease_owner = '', next_retry_at = NULL, ownership_version = ownership_version + 1 "
                        "WHERE id = ? AND state = 'attempting' AND lease_owner = ?",
                        (row_id, worker_id),
                    )
                else:
                    conn.execute(
                        "UPDATE dispatches SET state = 'queued', outcome_reason = '', lease_owner = '', "
                        "attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END, "
                        "next_retry_at = NULL, ownership_version = ownership_version + 1 "
                        "WHERE id = ? AND state = 'attempting' AND lease_owner = ?",
                        (row_id, worker_id),
                    )
                continue
            if route in ("codex_local", "codex_remote"):
                if (str(row["message_id"]), str(cur["recipient"])) in cur_snap.claimed:
                    if route == "codex_remote":
                        conn.execute(
                            "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
                            "lease_owner = '', next_retry_at = NULL, ownership_version = ownership_version + 1 "
                            "WHERE id = ? AND state = 'attempting' AND lease_owner = ?",
                            (row_id, worker_id),
                        )
                    else:
                        conn.execute(
                            "UPDATE dispatches SET state = 'queued', outcome_reason = 'legacy_owned', "
                            "lease_owner = '', next_retry_at = NULL, ownership_version = ownership_version + 1 "
                            "WHERE id = ? AND state = 'attempting' AND lease_owner = ?",
                            (row_id, worker_id),
                        )
                    continue
                if cur_snap.digest != expected_wake_digest:
                    conn.execute(
                        "UPDATE dispatches SET state = 'queued', outcome_reason = '', lease_owner = '', "
                        "attempts = CASE WHEN attempts > 0 THEN attempts - 1 ELSE 0 END, "
                        "next_retry_at = NULL, ownership_version = ownership_version + 1 "
                        "WHERE id = ? AND state = 'attempting' AND lease_owner = ?",
                        (row_id, worker_id),
                    )
                    continue
            if float(cur["expires_at_epoch"]) <= fresh_ts:
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = 'expired', "
                    "lease_owner = '', next_retry_at = NULL, ownership_version = ownership_version + 1 "
                    "WHERE id = ? AND state = 'attempting' AND lease_owner = ?",
                    (row_id, worker_id),
                )
                continue
            if is_revoked(str(cur["sender"])) or is_revoked(str(cur["recipient"])):
                conn.execute(
                    "UPDATE dispatches SET state = 'queued', outcome_reason = 'revoked', "
                    "lease_owner = '', next_retry_at = NULL, ownership_version = ownership_version + 1 "
                    "WHERE id = ? AND state = 'attempting' AND lease_owner = ?",
                    (row_id, worker_id),
                )
                continue
            live.append(row)
    return live
