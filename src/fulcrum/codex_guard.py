"""Single-decision Codex target classification and cross-phase conflict guards."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import threading
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from fulcrum.codex_ownership import VerifiedCodexRow, ensure_ownership_schema
from fulcrum.core.identity import parse_address
from fulcrum.events_store import Tx, open_private_sqlite
from fulcrum.storage import write_private_text

CodexTargetKind = Literal["local", "durable", "unknown", "ambiguous"]
_VALID_CODEX_KINDS: frozenset[str] = frozenset({"local", "durable", "unknown", "ambiguous"})
DURABLE_REMOTE_LOCAL_GUARD = "durable_remote_only"
CODEX_GUARD_REASONS: dict[str, str] = {
    "durable": "durable_no_submitter",
    "unknown": "codex_target_unknown",
    "ambiguous": "codex_target_ambiguous",
}
FROZEN_CODEX_REASONS: frozenset[str] = frozenset(CODEX_GUARD_REASONS.values())
_CORRUPT_WAKE_STATE_SENTINEL: tuple[str, str] = ("*", "*")
_WAKE_UUID_RE = re.compile(r"^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
_WAKE_TARGET_RE = re.compile(r"^(?:agy|codex):[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
_ALLOWED_WAKE_STATUSES: frozenset[str] = frozenset(
    {"uncertain", "retry", "exhausted", "rejected", "forwarded", "queue-accepted"}
)
_ALLOWED_WAKE_RECEIPT_KEYS: frozenset[str] = frozenset(
    {
        "status", "attempts", "expires", "attempted_at", "rearmed",
        "to", "sender", "correlation", "finished_at", "due",
        "adapter_outcome", "ack_checked_at", "unconfirmed_at",
        "resume_requested", "stderr_present",
    }
)


@dataclass(frozen=True)
class DeliveryDecision:
    """Single resolved route, mode, and guard outcome carried from delivery to wake."""

    message_id: str
    recipient: str
    route: str
    mode: str
    codex_kind: CodexTargetKind | None = None
    guard_reason: str | None = None
    policy: str = "strict"


@dataclass(frozen=True)
class WakeStateSnapshot:
    """Content digest and claimed IDs from a single validated read of wake-dispatch.json."""

    digest: str
    claimed: frozenset[tuple[str, str]]
    corrupt: bool


def connect_ro(db_path: Path) -> sqlite3.Connection:
    """Open an existing SQLite database read-only with bounded busy timeout."""
    uri = f"{db_path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    try:
        conn.execute("PRAGMA busy_timeout=5000")
    except Exception:
        conn.close()
        raise
    return conn


def _normalize_policy(policy: str) -> str:
    return policy if policy in ("transition_observe", "strict") else "strict"


def classify_codex_target(
    address: str,
    *,
    codex_classifier: Callable[[str], str] | None = None,
) -> CodexTargetKind:
    """Classify a Codex target via an explicit authoritative host classifier (fail closed)."""
    if not isinstance(address, str) or not _WAKE_TARGET_RE.fullmatch(address) or not address.startswith("codex:"):
        return "ambiguous"
    if codex_classifier is None:
        return "unknown"
    try:
        kind = codex_classifier(address)
    except Exception:
        return "ambiguous"
    if isinstance(kind, str) and kind in _VALID_CODEX_KINDS:
        return kind  # type: ignore[return-value]
    return "ambiguous"


def persisted_codex_routes_ro(
    db_path: Path,
    message_ids: list[str] | set[str],
) -> dict[tuple[str, str], tuple[str, str, str]]:
    """Return {(message_id, recipient): (route, state, outcome_reason)} for persisted wake rows."""
    if not message_ids or not db_path.exists() or db_path.stat().st_size == 0:
        return {}
    ids = [str(m) for m in message_ids if isinstance(m, str) and m]
    if not ids:
        return {}
    conn = connect_ro(db_path)
    try:
        found: dict[tuple[str, str], tuple[str, str, str]] = {}
        for start in range(0, len(ids), 200):
            chunk = ids[start : start + 200]
            placeholders = ",".join("?" for _ in chunk)
            sql = (
                f"SELECT message_id, recipient, route, state, outcome_reason FROM dispatches "
                f"WHERE event_type = 'wake' AND message_id IN ({placeholders})"
            )
            for row in conn.execute(sql, chunk):
                found[(str(row[0]), str(row[1]))] = (str(row[2]), str(row[3]), str(row[4]))
        return found
    finally:
        conn.close()


_MAX_WAKE_TIMESTAMP = 1e15
_MAX_WAKE_ATTEMPTS = 1_000_000
MAX_WAKE_ATTEMPTS = _MAX_WAKE_ATTEMPTS
_MAX_WAKE_STATE_BYTES = 16 * 1024 * 1024


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _is_valid_timestamp(val: object) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    try:
        num = float(val)
    except OverflowError:
        return False
    return math.isfinite(num) and 0.0 <= num <= _MAX_WAKE_TIMESTAMP


def _is_valid_sender(sender: object) -> bool:
    if not isinstance(sender, str) or not sender:
        return False
    try:
        rt, sid = parse_address(sender)
    except ValueError:
        return False
    if f"{rt}:{sid}" != sender or rt == "human":
        return False
    if rt == "muse" and sender != "muse:mewie":
        return False
    return True


def _validate_wake_state_data(data: object) -> dict[str, dict[str, object]] | None:
    if not isinstance(data, dict):
        return None
    for mid, entry in data.items():
        if (
            not isinstance(mid, str)
            or not _WAKE_UUID_RE.fullmatch(mid)
            or not isinstance(entry, dict)
            or not (set(entry) <= _ALLOWED_WAKE_RECEIPT_KEYS)
            or not isinstance(entry.get("to"), str)
            or not _WAKE_TARGET_RE.fullmatch(entry["to"])
            or not _is_valid_sender(entry.get("sender"))
            or not isinstance(entry.get("correlation"), str)
            or not entry["correlation"]
            or not isinstance(entry.get("status"), str)
            or entry["status"] not in _ALLOWED_WAKE_STATUSES
            or isinstance(entry.get("attempts"), bool)
            or not isinstance(entry.get("attempts"), int)
            or not (0 <= entry["attempts"] <= _MAX_WAKE_ATTEMPTS)
            or not _is_valid_timestamp(entry.get("expires"))
            or not _is_valid_timestamp(entry.get("attempted_at"))
        ):
            return None
        status = entry["status"]
        if status == "retry" and not _is_valid_timestamp(entry.get("due")):
            return None
        if status in ("forwarded", "queue-accepted", "exhausted", "rejected") and not _is_valid_timestamp(
            entry.get("finished_at")
        ):
            return None
        if status == "retry" and not entry.get("rearmed") and not _is_valid_timestamp(entry.get("finished_at")):
            return None
        for opt_num in ("due", "finished_at", "ack_checked_at", "unconfirmed_at"):
            if opt_num in entry and not _is_valid_timestamp(entry[opt_num]):
                return None
        for opt_bool in ("rearmed", "resume_requested", "stderr_present"):
            if opt_bool in entry and not isinstance(entry[opt_bool], bool):
                return None
        if "adapter_outcome" in entry and (
            not isinstance(entry["adapter_outcome"], str) or not entry["adapter_outcome"]
        ):
            return None
    return data


def _read_wake_dispatch_bytes(wake_state_path: Path) -> tuple[bytes | None, dict[str, dict[str, object]] | None]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(wake_state_path, flags)
    except FileNotFoundError:
        return b"", {}
    except OSError:
        return None, None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw_bytes = fh.read(_MAX_WAKE_STATE_BYTES + 1)
    except OSError:
        return None, None
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw_bytes) > _MAX_WAKE_STATE_BYTES:
        return raw_bytes, None
    try:
        raw = raw_bytes.decode("utf-8")
        data = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("non-finite JSON constant")),
        )
    except (ValueError, RecursionError):
        return raw_bytes, None
    return raw_bytes, _validate_wake_state_data(data)


def read_wake_dispatch_state(wake_state_path: Path) -> dict[str, dict[str, object]] | None:
    """Read and strictly validate wake-dispatch.json; return None on any read, UTF-8, JSON, dup-key, or schema error."""
    _raw, data = _read_wake_dispatch_bytes(wake_state_path)
    return data


def snapshot_wake_dispatch_state(wake_state_path: Path) -> WakeStateSnapshot:
    """Capture content digest and claimed IDs from one validated read of wake-dispatch.json."""
    raw_bytes, data = _read_wake_dispatch_bytes(wake_state_path)
    if data is None:
        return WakeStateSnapshot(digest="CORRUPT", claimed=frozenset(), corrupt=True)
    digest = hashlib.sha256(raw_bytes or b"").hexdigest() if raw_bytes else ""
    claimed = frozenset((mid, str(entry["to"])) for mid, entry in data.items())
    return WakeStateSnapshot(digest=digest, claimed=claimed, corrupt=False)


def serialize_validated_wake_state(state: Mapping[str, Any]) -> str:
    """Serialize wake-dispatch state after enforcing schema, attempt caps, finite numbers, and size limit."""
    encoded = json.dumps(state, allow_nan=False)
    if len(encoded.encode("utf-8")) > _MAX_WAKE_STATE_BYTES:
        raise ValueError("Wake dispatch state exceeds maximum size")
    parsed = json.loads(
        encoded,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("non-finite JSON constant")),
    )
    if _validate_wake_state_data(parsed) is None:
        raise ValueError("Wake dispatch state failed schema validation")
    return encoded


def write_validated_wake_state(wake_state_path: Path, state: Mapping[str, Any]) -> None:
    """Atomically persist wake-dispatch.json only after full pre-write schema and size validation."""
    write_private_text(wake_state_path, serialize_validated_wake_state(state))


def local_wake_claimed_ids_ro(wake_state_path: Path) -> set[tuple[str, str]]:
    """Return {(message_id, recipient)} claimed by local WakeQueue; fail closed on corrupt state."""
    data = read_wake_dispatch_state(wake_state_path)
    if data is None:
        return {_CORRUPT_WAKE_STATE_SENTINEL}
    return {(mid, str(entry["to"])) for mid, entry in data.items()}


def is_wake_state_corrupt(claimed: set[tuple[str, str]]) -> bool:
    """Return True if wake-dispatch.json was unreadable or malformed."""
    return _CORRUPT_WAKE_STATE_SENTINEL in claimed


def is_claimed_local(claimed: set[tuple[str, str]], message_id: str, recipient: str) -> bool:
    """Return True if wake-dispatch state claims this message locally or is unreadable."""
    return _CORRUPT_WAKE_STATE_SENTINEL in claimed or (message_id, recipient) in claimed


def freeze_codex_conflict_conn(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    message_id: str,
    recipient: str,
) -> bool:
    """Freeze a non-terminal pre-effect wake row on cross-phase Codex route conflict."""
    ensure_ownership_schema(conn, lock)
    with Tx(conn, lock):
        cur = conn.execute(
            "UPDATE dispatches "
            "SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
            "next_retry_at = NULL, ownership_version = ownership_version + 1 "
            "WHERE message_id = ? AND recipient = ? AND event_type = 'wake' "
            "AND state IN ('persisted', 'queued') "
            "AND lease_owner NOT IN ('legacy:inflight', 'legacy:accepted', 'legacy:uncertain', "
            "'notify:inflight', 'notify:accepted', 'notify:uncertain') "
            "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable', 'legacy_owned', "
            "'durable_no_submitter', 'codex_target_unknown')",
            (message_id, recipient),
        )
        return cur.rowcount > 0


def freeze_codex_conflict_db(db_path: Path, message_id: str, recipient: str) -> bool:
    """Open dispatch DB privately and freeze a conflicting non-terminal Codex wake row."""
    if not db_path.exists() or db_path.stat().st_size == 0:
        return False
    conn = open_private_sqlite(db_path)
    try:
        return freeze_codex_conflict_conn(conn, threading.RLock(), message_id, recipient)
    finally:
        conn.close()


def resolve_codex_decision(
    message_id: str,
    recipient: str,
    *,
    persisted: tuple[str, str, str] | None,
    claimed_local: bool,
    codex_classifier: Callable[[str], str] | None,
    modes: dict[str, str],
    corrupt_wake_state: bool = False,
    has_remote_submitter: bool = False,
    codex_policy: str = "strict",
) -> tuple[DeliveryDecision, str | None, bool]:
    """Resolve (decision, persist_guard, should_freeze_existing) for a Codex wake envelope."""
    policy = _normalize_policy(codex_policy)
    if corrupt_wake_state:
        route = persisted[0] if persisted is not None else "codex_remote"
        dec = DeliveryDecision(message_id, recipient, route, modes.get(route, "legacy"), "ambiguous", "codex_target_ambiguous", policy)
        return dec, "codex_target_ambiguous", persisted is not None
    kind = classify_codex_target(recipient, codex_classifier=codex_classifier)
    if kind == "unknown" and policy == "transition_observe" and modes.get("codex_local", "legacy") in ("legacy", "observe"):
        if persisted is not None and persisted[2] in FROZEN_CODEX_REASONS:
            f_reason = persisted[2]
            f_kind: CodexTargetKind = "unknown" if f_reason == "codex_target_unknown" else ("durable" if f_reason == "durable_no_submitter" else "ambiguous")
            dec = DeliveryDecision(message_id, recipient, persisted[0], modes.get(persisted[0], "legacy"), f_kind, f_reason, policy)
            return dec, f_reason, False
        if persisted is not None and persisted[0] != "codex_local":
            dec = DeliveryDecision(message_id, recipient, persisted[0], modes.get(persisted[0], "legacy"), "unknown", "codex_target_unknown", policy)
            return dec, "codex_target_unknown", False
        return DeliveryDecision(message_id, recipient, "codex_local", modes.get("codex_local", "legacy"), "unknown", None, policy), None, False
    c_route = "codex_local" if kind == "local" else "codex_remote"
    if (persisted is not None and persisted[0] != c_route) or (claimed_local and kind != "local"):
        route = persisted[0] if persisted is not None else "codex_remote"
        dec = DeliveryDecision(message_id, recipient, route, modes.get(route, "legacy"), "ambiguous", "codex_target_ambiguous", policy)
        return dec, "codex_target_ambiguous", persisted is not None
    if persisted is not None and persisted[2] in FROZEN_CODEX_REASONS:
        f_reason = persisted[2]
        f_kind = "unknown" if f_reason == "codex_target_unknown" else ("durable" if f_reason == "durable_no_submitter" else "ambiguous")
        dec = DeliveryDecision(message_id, recipient, persisted[0], modes.get(persisted[0], "legacy"), f_kind, f_reason, policy)
        return dec, f_reason, False
    if kind in ("unknown", "ambiguous"):
        reason = CODEX_GUARD_REASONS[kind]
        return DeliveryDecision(message_id, recipient, c_route, modes.get(c_route, "legacy"), kind, reason, policy), reason, False
    if kind == "durable":
        if not has_remote_submitter:
            reason = "durable_no_submitter"
            return DeliveryDecision(message_id, recipient, c_route, modes.get(c_route, "legacy"), kind, reason, policy), reason, False
        return DeliveryDecision(message_id, recipient, c_route, modes.get(c_route, "legacy"), kind, DURABLE_REMOTE_LOCAL_GUARD, policy), None, False
    return DeliveryDecision(message_id, recipient, c_route, modes.get(c_route, "legacy"), kind, None, policy), None, False


def verify_queued_codex_routes(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    codex_classifier: Callable[[str], str] | None,
    *,
    has_remote_submitter: bool = False,
    codex_policy: str = "strict",
    wake_snapshot: WakeStateSnapshot | None = None,
) -> dict[int, VerifiedCodexRow]:
    """Validate queued Codex rows and check durable_no_submitter conflicts without holding SQLite locks."""
    policy = _normalize_policy(codex_policy)
    with lock:
        rows = conn.execute(
            """
            SELECT id, message_id, recipient, route, state, outcome_reason, ownership_version
            FROM dispatches
            WHERE route IN ('codex_local', 'codex_remote')
              AND lease_owner = ''
              AND (
                (state = 'queued' AND outcome_reason IN ('', 'pre_send_failed', 'unavailable'))
                OR (state = 'persisted' AND outcome_reason = 'durable_no_submitter')
              )
            """
        ).fetchall()
        if not rows:
            return {}
        db_rows = conn.execute("PRAGMA database_list").fetchall()
    main_db = next((str(r[2]) for r in db_rows if str(r[1]) == "main" and r[2]), "")
    snap = wake_snapshot if wake_snapshot is not None else (
        snapshot_wake_dispatch_state(Path(main_db).parent / "wake-dispatch.json") if main_db else WakeStateSnapshot("", frozenset(), False)
    )
    claimed = snap.claimed
    corrupt_wake = snap.corrupt
    kind_by_recipient: dict[str, CodexTargetKind] = {}
    conflict_ids: list[tuple[int, int]] = []
    unknown_ids: list[tuple[int, int]] = []
    legacy_claimed_ids: list[tuple[int, int]] = []
    no_submitter_ids: list[tuple[int, int]] = []
    verified: dict[int, VerifiedCodexRow] = {}
    for row in rows:
        row_id, mid, recipient, route = int(row["id"]), str(row["message_id"]), str(row["recipient"]), str(row["route"])
        row_state, row_reason, version = str(row["state"]), str(row["outcome_reason"]), int(row["ownership_version"])
        is_retained_durable = row_state == "persisted" and row_reason == "durable_no_submitter"
        if corrupt_wake or (route == "codex_remote" and (mid, recipient) in claimed):
            conflict_ids.append((row_id, version))
            continue
        if recipient not in kind_by_recipient:
            kind_by_recipient[recipient] = classify_codex_target(recipient, codex_classifier=codex_classifier)
        kind = kind_by_recipient[recipient]
        if is_retained_durable:
            if kind in ("local", "ambiguous"):
                conflict_ids.append((row_id, version))
            continue
        if kind == "unknown":
            unknown_ids.append((row_id, version))
            continue
        expected_route = "codex_local" if kind == "local" else ("codex_remote" if kind == "durable" else None)
        if expected_route is None or expected_route != route or (kind != "local" and (mid, recipient) in claimed):
            conflict_ids.append((row_id, version))
            continue
        if route == "codex_local" and (mid, recipient) in claimed:
            legacy_claimed_ids.append((row_id, version))
            continue
        if route == "codex_remote" and not has_remote_submitter:
            no_submitter_ids.append((row_id, version))
            continue
        verified[row_id] = VerifiedCodexRow(
            row_id=row_id, message_id=mid, recipient=recipient, route=route, ownership_version=version, wake_digest=snap.digest
        )
    if conflict_ids or unknown_ids or legacy_claimed_ids or no_submitter_ids:
        with Tx(conn, lock):
            for row_id, version in conflict_ids:
                conn.execute(
                    "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_ambiguous', "
                    "next_retry_at = NULL, ownership_version = ownership_version + 1 "
                    "WHERE id = ? AND lease_owner = '' AND ownership_version = ? "
                    "AND ((state = 'queued' AND outcome_reason IN ('', 'pre_send_failed', 'unavailable')) "
                    "OR (state = 'persisted' AND outcome_reason = 'durable_no_submitter'))",
                    (row_id, version),
                )
            for row_id, version in unknown_ids:
                conn.execute(
                    "UPDATE dispatches SET state = 'persisted', outcome_reason = 'codex_target_unknown', "
                    "next_retry_at = NULL, ownership_version = ownership_version + 1 "
                    "WHERE id = ? AND state = 'queued' AND lease_owner = '' AND ownership_version = ? "
                    "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') "
                    "AND NOT (? = 'transition_observe' AND route = 'codex_local' AND EXISTS ("
                    "SELECT 1 FROM routes WHERE route = dispatches.route AND mode IN ('legacy', 'observe')))",
                    (row_id, version, policy),
                )
            for row_id, version in legacy_claimed_ids:
                conn.execute(
                    "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
                    "ownership_version = ownership_version + 1 "
                    "WHERE id = ? AND state = 'queued' AND lease_owner = '' AND ownership_version = ? "
                    "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable')",
                    (row_id, version),
                )
            for row_id, version in no_submitter_ids:
                conn.execute(
                    "UPDATE dispatches SET state = 'persisted', outcome_reason = 'durable_no_submitter', "
                    "next_retry_at = NULL, ownership_version = ownership_version + 1 "
                    "WHERE id = ? AND state = 'queued' AND lease_owner = '' AND ownership_version = ? "
                    "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable')",
                    (row_id, version),
                )
    return verified
