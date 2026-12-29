"""Atomic persist-conflict resolution for EventDispatcher."""

from __future__ import annotations

import sqlite3
import threading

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
        # A tentative route is only for shadow observation. Recheck mode after
        # waiting for the writer, without turning an unknown into local proof.
        if not authoritative_route and target.route == "codex_local" and not reason:
            if conn.execute(
                "SELECT 1 FROM routes WHERE route = ? AND mode IN ('legacy', 'observe')",
                (target.route,),
            ).fetchone() is None:
                reason = "codex_target_unknown"
                authoritative_route = True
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
            # Two writers may agree on a route but disagree on whether there
            # is sufficient host evidence or an authorized submitter.
            blocked = {"codex_target_unknown", "durable_no_submitter"}
            conflict = reason == "codex_target_ambiguous" or (
                authoritative_route and (
                    ex_route != target.route
                    or (reason != ex_reason and (reason in blocked or ex_reason in blocked))
                )
            )
            if is_pre_effect and target.route in ("codex_local", "codex_remote") and conflict:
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
