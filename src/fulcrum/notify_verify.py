"""Canonical inbox, registry and signed wake checks for notify and route cutover."""

from __future__ import annotations

import json
import os
import stat
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from fulcrum.codex_guard import (
    _is_valid_timestamp,
    _reject_duplicate_keys,
    _WAKE_UUID_RE,
    snapshot_wake_dispatch_state,
)

_MAX_PEERS_BYTES = 1024 * 1024
_MAX_ENV_BYTES = 256 * 1024


def canonical_bus_root(inbox: Path, cfg: dict[str, Any]) -> Path:
    """Derive shared state exclusively from the inbox. Overrides must agree."""
    from fulcrum.codex_context import resolve_raw_override_path

    if cfg.get("_invalid_notify_config"):
        raise ValueError("Invalid notify configuration")
    state = inbox.parent.resolve()
    root = state / "bus-v1"
    if inbox.name != "inbox" or inbox.is_symlink() or root.is_symlink():
        raise ValueError("Expected a canonical inbox and bus directory")
    db = root / "dispatch.sqlite3"
    peers = root / "peers.json"
    if db.is_symlink() or peers.is_symlink():
        raise ValueError("Expected canonical bus files")
    for name, expected in (("peers_file", peers), ("db", db), ("dispatch_db", db), ("state_dir", state)):
        value = cfg.get(name)
        if value not in (None, ""):
            resolved = resolve_raw_override_path(value)
            if resolved is None or resolved != expected:
                raise ValueError(f"{name} is inconsistent with the inbox")
    return root


def validate_notify_state(bus_root: Path, state: Path) -> None:
    """Signed wakes must leave a history discoverable by recovery and cutover."""
    from fulcrum.notify_history import notify_state_dirs

    if any(path.is_symlink() for path in (state, state / "state.json", state / "lock")):
        raise ValueError("Notification state cannot be symlinked")
    if state.resolve() not in {p.resolve() for p in notify_state_dirs(bus_root)}:
        raise ValueError("Notification state is inconsistent with the inbox")


def _read_bounded_regular(path: Path, max_bytes: int, *, root: Path | None = None) -> bytes:
    """Walk from the trusted root, rejecting symlinks/special files and avoiding parent fcntl lock loss."""
    from fulcrum.codex_sqlite import inode_open_in_current_process, read_bounded_bytes_safe

    root = path.parent if root is None else root
    components = path.relative_to(root).parts
    if not components or ".." in components:
        raise ValueError("Invalid path under inbox root")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as stack:
        fd = os.open(root, flags | os.O_DIRECTORY)
        stack.callback(os.close, fd)
        for name in components[:-1]:
            fd = os.open(name, flags | os.O_DIRECTORY, dir_fd=fd)
            stack.callback(os.close, fd)
        st = os.stat(components[-1], dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path.name} is not a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{path.name} exceeds max bytes")
        if st.st_nlink > 1 or inode_open_in_current_process(st.st_dev, st.st_ino):
            raw, exists, invalid = read_bounded_bytes_safe(path, max_bytes=max_bytes, reject_sqlite_magic=True)
            if not exists:
                raise FileNotFoundError(str(path))
            if invalid or raw is None:
                raise ValueError(f"{path.name} rejected by lock-safe reader")
            return raw
        file_fd = os.open(components[-1], flags, dir_fd=fd)
        stack.callback(os.close, file_fd)
        fst = os.fstat(file_fd)
        if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            raise ValueError(f"{path.name} is not a regular file")
        with os.fdopen(file_fd, "rb", closefd=False) as stream:
            data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"{path.name} exceeds max bytes")
    return data


def read_envelope(inbox: Path, path: Path) -> dict[str, Any]:
    raw = _read_bounded_regular(path, _MAX_ENV_BYTES, root=inbox)
    value = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    if not isinstance(value, dict):
        raise ValueError("Invalid envelope")
    return value


def _registry_file(root: Path, name: str, default: Any) -> Any:
    try:
        data = _read_bounded_regular(root / name, _MAX_PEERS_BYTES)
    except FileNotFoundError:
        return default
    return json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)


def active_peers(root: Path) -> dict[str, str]:
    peers = _registry_file(root, "peers.json", None)
    revocations = _registry_file(root, "session-revocations.json", [])
    policy = _registry_file(root, "session-policy.json", {})
    if not isinstance(peers, dict) or not isinstance(policy, dict):
        raise ValueError("Invalid peer registry or session policy")
    revoked: set[str] = set()
    for addresses in (revocations, policy.get("revoked", [])):
        if not isinstance(addresses, list) or not all(isinstance(a, str) for a in addresses):
            raise ValueError("Invalid session revocations")
        revoked.update(addresses)
    return {a: key for a, key in peers.items() if isinstance(key, str) and a not in revoked}


def verified_wake(
    bus_root: Path, mid: str, recipient: str, now: float, *, allow_broker: bool = False,
) -> dict[str, Any] | None:
    """Verify the current envelope, both active identities, unread state and wake eligibility."""
    from fulcrum.bus import _CRYPTO_AVAILABLE, InvalidSignature, canonical, verify_delivery

    if not _CRYPTO_AVAILABLE or not _WAKE_UUID_RE.fullmatch(mid):
        return None
    try:
        rt, sid = canonical(recipient).split(":", 1)
        rel = Path(rt, sid, f"{mid}.json")
        try:
            _read_bounded_regular(bus_root / "acks" / rel, _MAX_ENV_BYTES, root=bus_root)
        except FileNotFoundError:
            pass  # Only an absent ACK artifact permits a wake.
        else:
            return None
        inbox = bus_root.parent / "inbox"
        raw = read_envelope(inbox, inbox / rel)
        peers = active_peers(bus_root)
        frame = verify_delivery(raw, recipient, mid, peers)
        sender = canonical(frame["from"]["address"])
        hop = frame.get("hop", 1)
        if (
            raw.get("acked") is not False
            or raw.get("acked_at") is not None
            or sender == recipient
            or frame["recipient_identity"] != peers[recipient]
            or len(bytes.fromhex(peers[recipient])) != 32
            or frame["notification_policy"] != "wake"
            or ("wake_owner" in frame and not (allow_broker and frame["wake_owner"] == "broker"))
            or not isinstance(frame["correlation_id"], str)
            or not frame["correlation_id"]
            or type(hop) is not int or not 1 <= hop <= 4
            or not _is_valid_timestamp(frame["created_at_epoch"])
            or not _is_valid_timestamp(frame["expires_at_epoch"])
            or not frame["created_at_epoch"] < frame["expires_at_epoch"]
            or not frame["expires_at_epoch"] > now
        ):
            return None
        return frame
    except (OSError, KeyError, ValueError, TypeError, OverflowError, RecursionError, InvalidSignature):
        return None


def batch_still_eligible(
    bus_root: Path, batch: list[dict[str, Any]], now: float, wake_digest: str | None,
) -> bool:
    """Recheck immediately before a single queue call or webhook POST."""
    for msg in batch:
        if msg.get("type") == "bus.v1":
            frame = verified_wake(bus_root, msg["message_id"], msg["to"], now)
            if frame is None or frame["from"]["address"] != msg["from"] or frame["correlation_id"] != msg["correlation_id"]:
                return False
    if wake_digest is None:
        return True
    snap = snapshot_wake_dispatch_state(bus_root / "wake-dispatch.json")
    return not snap.corrupt and snap.digest == wake_digest and all(
        (m["message_id"], m["to"]) not in snap.claimed for m in batch
    )
