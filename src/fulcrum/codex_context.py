"""Shared pure-stdlib path, JSON, registry, and canonical-context helpers (v0.4.5)."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fulcrum.codex_sqlite import (
    DbBusyError,
    DbCorruptOrInvalidError,
    DbReadonlyAuxError,
    DbSchemaDataError,
    classify_sqlite_error,
    enforce_private_db_mode,
    open_existing_sqlite_no_pragma,
    open_readonly_sqlite_no_aux,
    parse_sqlite_float,
    parse_sqlite_int,
    publish_new_sqlite_atomic,
)
from fulcrum.core.identity import normalize_runtime, parse_address
from fulcrum.storage import StorageLayout

CANONICAL_CODEX_ADDR_RE = re.compile(r"^codex:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
MAX_JSON_BYTES = 1_048_576
MAX_NOTIFY_BYTES = 65_536
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KNOWN_PROMOTION_BLOCKERS: frozenset[str] = frozenset(
    {
        "unknown_route", "non_canonical_bus_db", "codex_policy_invalid", "codex_policy_conflict",
        "codex_policy_not_strict", "codex_policy_changed", "no_authoritative_host_source",
        "host_source_conflict", "no_authorized_local_submitter", "no_authorized_remote_submitter",
        "registry_corrupt", "registry_changed", "wake_state_corrupt", "wake_state_changed",
        "db_schema_corrupt", "db_corrupt_or_invalid", "db_busy", "db_readonly_aux_unavailable",
        "host_source_probe_failed", "no_positive_local_proof", "stale_host_proof",
        "concurrent_candidate_arrival", "route_mode_changed", "promotion_blocked",
    }
)

__all__ = [
    "CANONICAL_CODEX_ADDR_RE", "KNOWN_PROMOTION_BLOCKERS", "MAX_JSON_BYTES", "MAX_NOTIFY_BYTES",
    "DbBusyError", "DbCorruptOrInvalidError", "DbReadonlyAuxError", "DbSchemaDataError",
    "RegistrySnapshot", "classify_sqlite_error", "enforce_private_db_mode",
    "inspect_notify_canonical_context", "load_registry_snapshot", "open_existing_sqlite_no_pragma",
    "open_readonly_sqlite_no_aux", "parse_bounded_timeout", "parse_sqlite_float", "parse_sqlite_int",
    "publish_new_sqlite_atomic", "read_bounded_bytes", "read_bounded_json", "reject_duplicate_keys",
    "resolve_raw_override_path", "safe_expand_path", "safe_resolve_path",
]


@dataclass(frozen=True)
class RegistrySnapshot:
    """Validated immutable snapshot of peers, policy, and revocations with combined digest."""

    active_codex_peers: tuple[str, ...]
    revoked_addresses: frozenset[str]
    corrupt: bool
    digest: str


def safe_expand_path(raw: object, *, max_len: int = 4096) -> Path | None:
    """Expand a path string safely, rejecting NUL bytes, lone surrogates, and unknown ~user errors."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > max_len or "\x00" in cleaned:
        return None
    try:
        expanded = Path(cleaned).expanduser()
        os.fsencode(expanded)
        return expanded
    except (RuntimeError, OSError, ValueError, UnicodeError):
        return None


def safe_resolve_path(raw: object, *, max_len: int = 4096) -> Path | None:
    """Expand and resolve a path string safely without raising on malformed inputs."""
    expanded = safe_expand_path(raw, max_len=max_len)
    if expanded is None:
        return None
    try:
        resolved = expanded.resolve()
        os.fsencode(resolved)
        return resolved
    except (RuntimeError, OSError, ValueError, UnicodeError):
        return None


def resolve_raw_override_path(raw: object, *, max_len: int = 4096) -> Path | None:
    """Resolve a notify.json override path without stripping whitespace (matches canonical_bus_root)."""
    if not isinstance(raw, str) or not raw or len(raw) > max_len or "\x00" in raw:
        return None
    try:
        os.fsencode(raw)
        resolved = Path(raw).expanduser().resolve()
        os.fsencode(resolved)
        return resolved
    except (RuntimeError, OSError, ValueError, UnicodeError):
        return None


def parse_bounded_timeout(raw: object, *, default: float | None = 10.0, max_s: float = 3600.0) -> float | None:
    """Parse a positive finite timeout bounded by max_s without overflowing on huge integers."""
    if raw is None:
        return default
    if isinstance(raw, bool):
        return None
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned or len(cleaned) > 64:
            return None
        target: str | int | float = cleaned
    elif isinstance(raw, (int, float)):
        target = raw
    else:
        return None
    try:
        val = float(target)
    except (ValueError, TypeError, OverflowError):
        return None
    return val if (math.isfinite(val) and 0.0 < val <= max_s) else None


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def read_bounded_bytes(path: Path, *, max_bytes: int = MAX_JSON_BYTES) -> tuple[bytes | None, bool, bool]:
    """Return (raw_bytes_or_none, exists, invalid) using non-following non-blocking open."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, False, False
    except OSError:
        return None, True, True
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None, True, True
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None, True, True
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        return None, True, True
    return raw, True, False


def read_bounded_json(path: Path, *, max_bytes: int = MAX_JSON_BYTES) -> tuple[object | None, bool, bool, bytes | None]:
    """Return (decoded_or_none, exists, corrupt, raw_bytes_or_none)."""
    raw, exists, invalid = read_bounded_bytes(path, max_bytes=max_bytes)
    if invalid:
        return None, exists, True, None
    if not exists or raw is None:
        return None, False, False, None
    try:
        decoded = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=reject_duplicate_keys,
            parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("non-finite JSON constant")),
        )
    except (ValueError, UnicodeError, RecursionError):
        return None, True, True, raw
    return decoded, True, False, raw


def inspect_notify_canonical_context(layout: StorageLayout) -> bool:
    """Verify inbox/bus symlinks and notify.json overrides strictly match canonical_bus_root."""
    bus_root = layout.state_dir / "bus-v1"
    if layout.inbox_dir.name != "inbox" or layout.inbox_dir.is_symlink() or bus_root.is_symlink():
        return False
    db_file, peers_file = bus_root / "dispatch.sqlite3", bus_root / "peers.json"
    if db_file.is_symlink() or peers_file.is_symlink():
        return False
    try:
        state = layout.inbox_dir.parent.resolve()
        expected_root = state / "bus-v1"
        if bus_root.resolve() != expected_root:
            return False
        expected_db, expected_peers = expected_root / "dispatch.sqlite3", expected_root / "peers.json"
    except (OSError, RuntimeError, ValueError, UnicodeError):
        return False
    cfg_raw, exists, corrupt, _b = read_bounded_json(layout.config_dir / "notify.json", max_bytes=MAX_NOTIFY_BYTES)
    if not exists:
        return True
    # Present but oversized, duplicate-key, malformed, or non-object notify.json fails closed.
    if corrupt or not isinstance(cfg_raw, Mapping):
        return False
    for name, expected in (("peers_file", expected_peers), ("db", expected_db), ("dispatch_db", expected_db), ("state_dir", state)):
        value = cfg_raw.get(name)
        if value in (None, ""):
            continue
        resolved = resolve_raw_override_path(value)
        if resolved is None or resolved != expected:
            return False
    return True


def _is_valid_canonical_runtime(name: object) -> bool:
    if not isinstance(name, str) or name != name.strip() or name == "human":
        return False
    try:
        return normalize_runtime(name) == name
    except ValueError:
        return False


def _is_valid_peer_addr(addr: object) -> bool:
    if not isinstance(addr, str) or "\x00" in addr:
        return False
    try:
        rt, sid = parse_address(addr)
    except ValueError:
        return False
    if f"{rt}:{sid}" != addr or rt == "human":
        return False
    if rt == "muse" and addr != "muse:mewie":
        return False
    if rt == "codex" and not CANONICAL_CODEX_ADDR_RE.fullmatch(addr):
        return False
    return True


def load_registry_snapshot(bus_root: Path) -> RegistrySnapshot:
    """Validate peers.json, session-policy.json, and session-revocations.json independently."""
    peers_raw, peers_exists, peers_corrupt, peers_bytes = read_bounded_json(bus_root / "peers.json")
    pol_raw, pol_exists, pol_corrupt, pol_bytes = read_bounded_json(bus_root / "session-policy.json")
    rev_raw, rev_exists, rev_corrupt, rev_bytes = read_bounded_json(bus_root / "session-revocations.json")

    hasher = hashlib.sha256()
    for tag, exists, corrupt, raw in ((b"peers:", peers_exists, peers_corrupt, peers_bytes), (b"policy:", pol_exists, pol_corrupt, pol_bytes), (b"rev:", rev_exists, rev_corrupt, rev_bytes)):
        hasher.update(tag)
        hasher.update(b"CORRUPT" if corrupt else (b"MISSING" if (not exists or raw is None) else hashlib.sha256(raw).digest()))
    digest = hasher.hexdigest()

    if peers_corrupt or pol_corrupt or rev_corrupt:
        return RegistrySnapshot((), frozenset(), True, digest)

    revoked: set[str] = set()
    if pol_exists:
        if not isinstance(pol_raw, Mapping) or not (set(pol_raw.keys()) <= {"runtimes", "revoked"}):
            return RegistrySnapshot((), frozenset(), True, digest)
        runtimes = pol_raw.get("runtimes", {})
        if not isinstance(runtimes, Mapping) or not all(_is_valid_canonical_runtime(k) and (v is None or isinstance(v, bool)) for k, v in runtimes.items()):
            return RegistrySnapshot((), frozenset(), True, digest)
        pol_rev = pol_raw.get("revoked", [])
        if not isinstance(pol_rev, list) or not all(_is_valid_peer_addr(x) for x in pol_rev):
            return RegistrySnapshot((), frozenset(), True, digest)
        revoked.update(pol_rev)
    if rev_exists:
        if not isinstance(rev_raw, list) or not all(_is_valid_peer_addr(x) for x in rev_raw):
            return RegistrySnapshot((), frozenset(), True, digest)
        revoked.update(rev_raw)
    active: list[str] = []
    if peers_exists:
        if not isinstance(peers_raw, Mapping):
            return RegistrySnapshot((), frozenset(revoked), True, digest)
        for addr, pub in peers_raw.items():
            if not _is_valid_peer_addr(addr) or not isinstance(pub, str) or not _HEX64_RE.fullmatch(pub):
                return RegistrySnapshot((), frozenset(revoked), True, digest)
            if addr not in revoked and CANONICAL_CODEX_ADDR_RE.fullmatch(addr):
                active.append(addr)
    return RegistrySnapshot(tuple(sorted(set(active))), frozenset(revoked), False, digest)
