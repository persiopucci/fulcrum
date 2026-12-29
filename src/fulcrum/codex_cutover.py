"""Canonical DB validation, notify SQLite ownership, and active cutover reconciliation."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fulcrum.codex_guard import CODEX_GUARD_REASONS, FROZEN_CODEX_REASONS, WakeStateSnapshot, classify_codex_target, snapshot_wake_dispatch_state
from fulcrum.codex_ownership import ensure_ownership_schema
from fulcrum.codex_sqlite import parse_sqlite_float, parse_sqlite_int, validate_db_schema_and_types
from fulcrum.events_revalidate import WAKE_RECEIPT_ROUTES
from fulcrum.events_store import SCHEMA_SQL, Tx, init_default_routes, open_private_sqlite
from fulcrum.notify_history import read_notify_history
from fulcrum.notify_verify import _read_bounded_regular, verified_wake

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


class WakeStateCorruptError(ValueError):
    """Raised when wake-dispatch.json is unreadable or fails schema validation."""


@dataclass(frozen=True)
class PreparedPromotionPlan:
    """Lock-free reconciliation plan verified and batch-applied inside BEGIN EXCLUSIVE."""

    prior_route_state: tuple[str, float] | None
    prior_candidates: dict[int, tuple[int, str, str, str, str, int, float, float, float]]
    fresh_candidates: tuple[tuple[int, int, str, str, float, float], ...]
    legacy_no_diag: tuple[tuple[int, int], ...]
    legacy_with_diag: tuple[tuple[str, int, int], ...]
    fresh_window_s: float = 300.0


def validate_canonical_bus_db(bus_root: Path, db_path: Path) -> Path:
    """Reject any dispatch DB path other than the canonical <bus_root>/dispatch.sqlite3."""
    expected = bus_root.expanduser().resolve() / "dispatch.sqlite3"
    actual = db_path.expanduser().resolve()
    if bus_root.is_symlink() or db_path.is_symlink() or actual != expected:
        raise ValueError(f"Non-canonical dispatch database path for bus root: {actual} != {expected}")
    return actual


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


def _ack_diagnostic(bus_root: Path, mid: str, recipient: str, *, _acks_dir_cache: dict[str, bool] | None = None) -> str:
    """An empty or malformed artifact is grounds for retention, never proof of ACK."""
    try:
        rt, sid = recipient.split(":", 1)
    except ValueError:
        return ""
    if _acks_dir_cache is not None:
        key = f"{rt}/{sid}"
        exists = _acks_dir_cache.get(key)
        if exists is None:
            exists = os.path.isdir(bus_root / "acks" / rt / sid)
            _acks_dir_cache[key] = exists
        if not exists:
            return ""
    try:
        data = _read_bounded_regular(bus_root / "acks" / rt / sid / f"{mid}.json", 262144, root=bus_root)
        ack = json.loads(data.decode("utf-8"))
        if isinstance(ack, dict) and isinstance(ack.get("receipt"), dict) and ack.get("signature"):
            return "ack_artifact_present"
    except FileNotFoundError:
        return ""
    except (ValueError, OSError, RecursionError):
        return "ack_artifact_unverified"
    return "ack_artifact_unverified"


def prepare_route_promotion_plan(
    bus_root: Path,
    route: str,
    ts: float,
    *,
    prior_route_state: tuple[str, float] | None,
    candidate_rows: list[dict[str, Any]],
    wake_claimed: frozenset[tuple[str, str]],
    fresh_window_s: float = 300.0,
) -> PreparedPromotionPlan:
    """Precompute promotion reconciliation outside SQLite write locks."""
    history = read_notify_history(bus_root)
    prior_candidates: dict[int, tuple[int, str, str, str, str, int, float, float, float]] = {}
    fresh_candidates: list[tuple[int, int, str, str, float, float]] = []
    legacy_no_diag: list[tuple[int, int]] = []
    legacy_with_diag: list[tuple[str, int, int]] = []
    acks_cache: dict[str, bool] = {}
    inbox_cache: dict[str, bool] = {}

    for row in candidate_rows:
        row_id = int(row["id"])
        own_ver = int(row.get("ownership_version", 0))
        state = str(row["state"])
        reason = str(row["outcome_reason"])
        mid = str(row["message_id"])
        recipient = str(row["recipient"])
        attempts = int(row["attempts"])
        persisted_at = float(row["persisted_at"])
        created_at = float(row["created_at_epoch"])
        min_ts = min(persisted_at, created_at)
        exp_ts = float(row["expires_at_epoch"])
        prior_candidates[row_id] = (own_ver, state, reason, recipient, mid, attempts, persisted_at, created_at, exp_ts)

        might_be_fresh = (
            reason == ""
            and int(row["attempts"]) == 0
            and exp_ts > ts
            and ts - min_ts <= fresh_window_s
            and (mid, recipient) not in wake_claimed
            and not history.holds(mid, route)
        )
        if might_be_fresh:
            try:
                rt, sid = recipient.split(":", 1)
                ikey = f"{rt}/{sid}"
                has_box = inbox_cache.get(ikey)
                if has_box is None:
                    has_box = os.path.isdir(bus_root.parent / "inbox" / rt / sid)
                    inbox_cache[ikey] = has_box
            except ValueError:
                has_box = False
            if has_box and verified_wake(bus_root, mid, recipient, ts, allow_broker=True) is not None:
                fresh_candidates.append((row_id, own_ver, mid, recipient, min_ts, exp_ts))
                continue

        diag = _ack_diagnostic(bus_root, mid, recipient, _acks_dir_cache=acks_cache)
        if diag:
            legacy_with_diag.append((diag, row_id, own_ver))
        else:
            legacy_no_diag.append((row_id, own_ver))

    return PreparedPromotionPlan(
        prior_route_state=prior_route_state,
        prior_candidates=prior_candidates,
        fresh_candidates=tuple(fresh_candidates),
        legacy_no_diag=tuple(legacy_no_diag),
        legacy_with_diag=tuple(legacy_with_diag),
        fresh_window_s=float(fresh_window_s),
    )


def apply_route_promotion_plan_tx(
    conn: sqlite3.Connection,
    route: str,
    ts: float,
    *,
    bus_root: Path,
    plan: PreparedPromotionPlan,
    verified_codex_kinds: dict[str, str],
    active_codex_peers: frozenset[str],
    revoked_addresses: frozenset[str],
    wake_claimed: frozenset[tuple[str, str]],
) -> tuple[int, list[tuple[int, float, float, str, str]]]:
    """Apply a precomputed reconciliation plan inside an active BEGIN EXCLUSIVE transaction."""
    history = read_notify_history(bus_root)
    expected_kind = "local" if route == "codex_local" else ("durable" if route == "codex_remote" else None)
    queue_params: list[tuple[float, int, int]] = []
    queued_fresh: list[tuple[int, float, float, str, str]] = []
    freeze_params: list[tuple[int, int]] = []
    legacy_no_diag = list(plan.legacy_no_diag)
    legacy_with_diag = list(plan.legacy_with_diag)
    acks_cache: dict[str, bool] = {}

    for row_id, own_ver, mid, recipient, min_ts, exp_ts in plan.fresh_candidates:
        still_fresh = (
            exp_ts > ts
            and (ts - min_ts) <= plan.fresh_window_s
            and (mid, recipient) not in wake_claimed
            and not history.holds(mid, route)
            and verified_wake(bus_root, mid, recipient, ts, allow_broker=True) is not None
        )
        if not still_fresh:
            diag = _ack_diagnostic(bus_root, mid, recipient, _acks_dir_cache=acks_cache)
            if diag:
                legacy_with_diag.append((diag, row_id, own_ver))
            else:
                legacy_no_diag.append((row_id, own_ver))
            continue
        if expected_kind is not None:
            kind = verified_codex_kinds.get(recipient, "unknown")
            disallowed_peer = (
                recipient in revoked_addresses
                or (route == "codex_local" and recipient not in active_codex_peers)
            )
            if kind != expected_kind or disallowed_peer:
                freeze_params.append((row_id, own_ver))
                continue
        queue_params.append((ts, row_id, own_ver))
        queued_fresh.append((row_id, min_ts, exp_ts, mid, recipient))

    updated = 0
    if queue_params:
        cur = conn.executemany(
            "UPDATE dispatches SET state = 'queued', queued_at = COALESCE(queued_at, ?), "
            "ownership_version = ownership_version + 1 "
            "WHERE id = ? AND lease_owner = '' AND ownership_version = ?",
            queue_params,
        )
        updated += cur.rowcount
    if freeze_params:
        cur = conn.executemany(
            "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
            "next_retry_at = NULL, ownership_version = ownership_version + 1 "
            "WHERE id = ? AND lease_owner = '' AND ownership_version = ?",
            freeze_params,
        )
        updated += cur.rowcount
    legacy_marked = 0
    if legacy_no_diag:
        cur = conn.executemany(
            "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
            "ownership_version = ownership_version + 1 "
            "WHERE id = ? AND lease_owner = '' AND ownership_version = ?",
            legacy_no_diag,
        )
        legacy_marked += cur.rowcount
        updated += cur.rowcount
    if legacy_with_diag:
        cur = conn.executemany(
            "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
            "last_error = ?, ownership_version = ownership_version + 1 "
            "WHERE id = ? AND lease_owner = '' AND ownership_version = ?",
            legacy_with_diag,
        )
        legacy_marked += cur.rowcount
        updated += cur.rowcount
    if updated != len(plan.prior_candidates):
        raise ValueError("Concurrent dispatch update during promotion")
    return legacy_marked, queued_fresh


_OPEN_FD_LOCK = threading.Lock()


def capture_sqlite_open_identities(
    db_path: Path, open_fn: Callable[[Path], sqlite3.Connection],
) -> tuple[sqlite3.Connection, tuple[int, int] | None, tuple[int, int] | None, bool]:
    """Open SQLite while binding the exact opened inode via /proc/self/fd diff (R6-01)."""
    from fulcrum.codex_io import stat_path_identity
    with _OPEN_FD_LOCK:
        pre_bus_id = stat_path_identity(db_path.parent, is_dir=True)
        pre_db_id = stat_path_identity(db_path)
        try: fds_before = set(os.listdir("/proc/self/fd"))
        except OSError: fds_before = set()
        conn = open_fn(db_path)
        try: fds_after = set(os.listdir("/proc/self/fd"))
        except OSError: fds_after = set()
        opened_db_id: tuple[int, int] | None = None
        for entry in fds_after - fds_before:
            try:
                fst = os.stat(f"/proc/self/fd/{entry}")
                link = os.readlink(f"/proc/self/fd/{entry}")
            except OSError:
                continue
            if not link.endswith(("-wal", "-shm", "-journal")) and (link == str(db_path.resolve()) or (pre_db_id is not None and (fst.st_dev, fst.st_ino) == pre_db_id)):
                opened_db_id = (fst.st_dev, fst.st_ino)
                break
        post_bus_id = stat_path_identity(db_path.parent, is_dir=True)
        post_db_id = stat_path_identity(db_path)
    if opened_db_id is None:
        opened_db_id = pre_db_id or post_db_id
    valid = (
        opened_db_id is not None
        and post_db_id == opened_db_id
        and (pre_db_id is None or pre_db_id == opened_db_id)
        and post_bus_id is not None
        and (pre_bus_id is None or pre_bus_id == post_bus_id)
    )
    return conn, opened_db_id, (pre_bus_id or post_bus_id), valid


def verify_non_codex_post_chmod(
    layout: Any, db_path: Path, route: str,
    expected_db_id: tuple[int, int] | None, expected_bus_id: tuple[int, int] | None,
    wake_before: WakeStateSnapshot | None,
) -> None:
    """Re-verify wake digest, notify context, lstat fence, and DB identity/0600 mode after chmod (D2a, D5, N5, R6-03)."""
    from fulcrum.codex_context import inspect_notify_canonical_context, verify_private_db_mode_and_identity
    from fulcrum.codex_io import lstat_file_sig
    wake_p = db_path.parent / "wake-dispatch.json"
    notify_p = layout.config_dir / "notify.json"
    sig_wake_1 = lstat_file_sig(wake_p)
    sig_notify_1 = lstat_file_sig(notify_p)
    if not inspect_notify_canonical_context(layout):
        raise ValueError("non_canonical_bus_db")
    if route in WAKE_RECEIPT_ROUTES and wake_before is not None:
        wake_after = snapshot_wake_dispatch_state(wake_p)
        if wake_after.corrupt:
            raise WakeStateCorruptError("wake_state_corrupt")
        if wake_after.digest != wake_before.digest:
            raise ValueError("wake_state_changed")
    if lstat_file_sig(notify_p) != sig_notify_1:
        raise ValueError("non_canonical_bus_db")
    if route in WAKE_RECEIPT_ROUTES and lstat_file_sig(wake_p) != sig_wake_1:
        raise ValueError("wake_state_changed")
    if not verify_private_db_mode_and_identity(db_path, expected_db_id, expected_bus_id):
        raise ValueError("non_canonical_bus_db")


def promote_route_to_active_tx(
    conn: sqlite3.Connection,
    route: str,
    ts: float,
    *,
    db_path: Path,
    fresh_window_s: float = 300.0,
    codex_classifier: Callable[[str], str] | None = None,
    verified_codex_kinds: dict[str, str] | None = None,
    active_codex_peers: frozenset[str] | None = None,
    revoked_addresses: frozenset[str] | None = None,
    wake_snap: WakeStateSnapshot | None = None,
) -> int:
    """Promote route to active inside an existing BEGIN IMMEDIATE transaction."""
    snap = wake_snap if wake_snap is not None else snapshot_wake_dispatch_state(db_path.parent / "wake-dispatch.json")
    if route in WAKE_RECEIPT_ROUTES and snap.corrupt:
        raise WakeStateCorruptError("Cannot promote route to active while wake-dispatch.json is corrupt")
    if route in ("codex_local", "codex_remote") and verified_codex_kinds is None and codex_classifier is None:
        raise ValueError(f"Cannot promote {route!r} to active without verified Codex host proof")
    validate_db_schema_and_types(conn)
    rows = conn.execute(
        "SELECT id, message_id, recipient, outcome_reason, attempts, persisted_at, created_at_epoch, expires_at_epoch "
        "FROM dispatches WHERE route = ? AND state IN ('persisted', 'queued') "
        "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') AND lease_owner = ''",
        (route,),
    ).fetchall()
    history = read_notify_history(db_path.parent)
    expected_kind = "local" if route == "codex_local" else ("durable" if route == "codex_remote" else None)
    legacy_marked = 0
    acks_cache: dict[str, bool] = {}
    for row in rows:
        row_id = parse_sqlite_int(row["id"])
        mid = str(row["message_id"])
        recipient = str(row["recipient"])
        attempts = parse_sqlite_int(row["attempts"])
        persisted_at = parse_sqlite_float(row["persisted_at"])
        created_at = parse_sqlite_float(row["created_at_epoch"])
        expires_at = parse_sqlite_float(row["expires_at_epoch"])
        is_fresh_unowned = (
            str(row["outcome_reason"]) == ""
            and attempts == 0
            and expires_at > ts
            and ts - min(persisted_at, created_at) <= fresh_window_s
            and (mid, recipient) not in snap.claimed
            and not history.holds(mid, route)
            and verified_wake(db_path.parent, mid, recipient, ts, allow_broker=True) is not None
        )
        if is_fresh_unowned:
            if expected_kind is not None:
                if verified_codex_kinds is not None:
                    kind = verified_codex_kinds.get(recipient, "unknown")
                else:
                    assert codex_classifier is not None
                    kind = classify_codex_target(recipient, codex_classifier=codex_classifier)
                disallowed_peer = (
                    (revoked_addresses is not None and recipient in revoked_addresses)
                    or (route == "codex_local" and active_codex_peers is not None and recipient not in active_codex_peers)
                )
                if kind != expected_kind or disallowed_peer:
                    conn.execute(
                        "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
                        "next_retry_at = NULL, ownership_version = ownership_version + 1 "
                        "WHERE id = ? AND lease_owner = ''",
                        (row_id,),
                    )
                    continue
            conn.execute(
                "UPDATE dispatches SET state = 'queued', queued_at = COALESCE(queued_at, ?), "
                "ownership_version = ownership_version + 1 WHERE id = ? AND lease_owner = ''",
                (ts, row_id),
            )
            continue
        cur = conn.execute(
            "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
            "last_error = COALESCE(NULLIF(?, ''), last_error), "
            "ownership_version = ownership_version + 1 WHERE id = ? AND lease_owner = ''",
            (_ack_diagnostic(db_path.parent, mid, recipient, _acks_dir_cache=acks_cache), row_id),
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
    if not recipient.startswith("codex:") and not (recipient.startswith("grok:") and route == "grok"):
        return "ineligible", False
    if db_path.parent.name != "bus-v1" or db_path.parent.is_symlink():
        return "ineligible", False
    db_path = validate_canonical_bus_db(db_path.parent, db_path)
    pre_kind = classify_codex_target(recipient, codex_classifier=codex_classifier) if route == "codex_local" else None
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
                allow_trans_unknown = (
                    pre_kind == "unknown"
                    and codex_classifier is not None
                    and codex_policy == "transition_observe"
                    and mode_val in ("legacy", "observe")
                )
                if pre_kind != "local" and not allow_trans_unknown:
                    return CODEX_GUARD_REASONS[pre_kind or "unknown"], False
            if read_notify_history(db_path.parent).holds(message_id, route):
                return "events-handled", False
            frame = verified_wake(db_path.parent, message_id, recipient, now)
            if frame is None or sender != frame["from"]["address"] or correlation_id != frame["correlation_id"]:
                return "ineligible", False
            created_at_epoch = frame["created_at_epoch"]
            expires_at_epoch = frame["expires_at_epoch"]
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
                    ") VALUES (?, ?, ?, 'wake', ?, ?, ?, 'bus.v1', 1, 0, 0, 'persisted', "
                    "'legacy_owned', ?, NULL, ?, ?, ?, ?, ?, 1)",
                    (
                        message_id,
                        recipient,
                        route,
                        sender,
                        correlation_id,
                        frame.get("hop", 1),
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
    db_path = validate_canonical_bus_db(db_path.parent, db_path)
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
            if lease == NOTIFY_LEASE_ACCEPTED and verified_wake(db_path.parent, message_id, recipient, now) is None:
                lease = NOTIFY_LEASE_UNCERTAIN
            if lease == NOTIFY_LEASE_ACCEPTED:
                conn.execute(
                    "UPDATE dispatches SET lease_owner = ?, accepted_at = COALESCE(accepted_at, ?), "
                    "ownership_version = ownership_version + 1 "
                    "WHERE message_id = ? AND recipient = ? AND event_type = 'wake' "
                    "AND lease_owner = 'notify:inflight'",
                    (lease, float(now), message_id, recipient),
                )
            else:
                conn.execute(
                    "UPDATE dispatches SET lease_owner = ?, ownership_version = ownership_version + 1 "
                    "WHERE message_id = ? AND recipient = ? AND event_type = 'wake' "
                    "AND lease_owner = 'notify:inflight'",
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
