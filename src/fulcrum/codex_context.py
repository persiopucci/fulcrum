"""Shared pure-stdlib path, JSON, registry, and zero-aux SQLite helpers (v0.4.5)."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import tempfile
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fulcrum.core.identity import normalize_runtime, parse_address
from fulcrum.storage import StorageLayout

CANONICAL_CODEX_ADDR_RE = re.compile(r"^codex:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")

MAX_JSON_BYTES = 1_048_576
MAX_NOTIFY_BYTES = 65_536
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SQLITE_MAGIC = b"SQLite format 3\x00"
KNOWN_PROMOTION_BLOCKERS: frozenset[str] = frozenset(
    {
        "unknown_route",
        "non_canonical_bus_db",
        "codex_policy_invalid",
        "codex_policy_conflict",
        "codex_policy_not_strict",
        "codex_policy_changed",
        "no_authoritative_host_source",
        "host_source_conflict",
        "no_authorized_local_submitter",
        "no_authorized_remote_submitter",
        "registry_corrupt",
        "registry_changed",
        "wake_state_corrupt",
        "wake_state_changed",
        "db_schema_corrupt",
        "db_corrupt_or_invalid",
        "db_readonly_aux_unavailable",
        "host_source_probe_failed",
        "no_positive_local_proof",
        "stale_host_proof",
        "concurrent_candidate_arrival",
        "route_mode_changed",
        "promotion_blocked",
    }
)


class DbReadonlyAuxError(Exception):
    """Raised when a read-only SQLite open cannot safely proceed without auxiliary files."""


class DbCorruptOrInvalidError(Exception):
    """Raised when a dispatch database file is malformed or not a valid SQLite database."""


@dataclass(frozen=True)
class RegistrySnapshot:
    """Validated immutable snapshot of peers, policy, and revocations with combined digest."""

    active_codex_peers: tuple[str, ...]
    revoked_addresses: frozenset[str]
    corrupt: bool
    digest: str


def safe_expand_path(raw: object, *, max_len: int = 4096) -> Path | None:
    """Expand a path string safely, rejecting NUL bytes, non-strings, and unknown ~user errors."""
    if not isinstance(raw, str):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > max_len or "\x00" in cleaned:
        return None
    try:
        return Path(cleaned).expanduser()
    except (RuntimeError, OSError, ValueError):
        return None


def safe_resolve_path(raw: object, *, max_len: int = 4096) -> Path | None:
    """Expand and resolve a path string safely without raising on malformed inputs."""
    expanded = safe_expand_path(raw, max_len=max_len)
    if expanded is None:
        return None
    try:
        return expanded.resolve()
    except (RuntimeError, OSError, ValueError):
        return None


def parse_bounded_timeout(
    raw: object,
    *,
    default: float | None = 10.0,
    max_s: float = 3600.0,
) -> float | None:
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
    """Verify inbox/bus symlinks and all four notify.json bus-path overrides agree when present."""
    bus_root = layout.state_dir / "bus-v1"
    if layout.inbox_dir.name != "inbox" or layout.inbox_dir.is_symlink() or bus_root.is_symlink():
        return False
    db_file = bus_root / "dispatch.sqlite3"
    peers_file = bus_root / "peers.json"
    if db_file.is_symlink() or peers_file.is_symlink():
        return False
    try:
        state = layout.inbox_dir.parent.resolve()
        expected_root = state / "bus-v1"
        if bus_root.resolve() != expected_root:
            return False
        expected_db = expected_root / "dispatch.sqlite3"
        expected_peers = expected_root / "peers.json"
    except (OSError, RuntimeError, ValueError):
        return False
    cfg_raw, exists, corrupt, _b = read_bounded_json(layout.config_dir / "notify.json", max_bytes=MAX_NOTIFY_BYTES)
    if not exists or corrupt or not isinstance(cfg_raw, Mapping):
        return True
    for name, expected in (
        ("peers_file", expected_peers),
        ("db", expected_db),
        ("dispatch_db", expected_db),
        ("state_dir", state),
    ):
        value = cfg_raw.get(name)
        if value in (None, ""):
            continue
        if isinstance(value, str) and not value.strip():
            continue
        resolved = safe_resolve_path(value)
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
    for tag, exists, corrupt, raw in (
        (b"peers:", peers_exists, peers_corrupt, peers_bytes),
        (b"policy:", pol_exists, pol_corrupt, pol_bytes),
        (b"rev:", rev_exists, rev_corrupt, rev_bytes),
    ):
        hasher.update(tag)
        if corrupt:
            hasher.update(b"CORRUPT")
        elif not exists or raw is None:
            hasher.update(b"MISSING")
        else:
            hasher.update(hashlib.sha256(raw).digest())
    digest = hasher.hexdigest()

    if peers_corrupt or pol_corrupt or rev_corrupt:
        return RegistrySnapshot((), frozenset(), True, digest)

    revoked: set[str] = set()
    if pol_exists:
        if not isinstance(pol_raw, Mapping) or not (set(pol_raw.keys()) <= {"runtimes", "revoked"}):
            return RegistrySnapshot((), frozenset(), True, digest)
        runtimes = pol_raw.get("runtimes", {})
        if not isinstance(runtimes, Mapping) or not all(
            _is_valid_canonical_runtime(k) and (v is None or isinstance(v, bool)) for k, v in runtimes.items()
        ):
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


def _is_corrupt_sqlite_exc(exc: sqlite3.DatabaseError) -> bool:
    if not isinstance(exc, sqlite3.OperationalError):
        return True
    msg = str(exc).lower()
    return any(tok in msg for tok in ("not a database", "malformed", "corrupt", "file is encrypted"))


def inspect_sqlite_file_header(db_path: Path) -> tuple[bool, bool]:
    """Return (exists_nonempty, is_wal_mode) without modifying the database or following symlinks."""
    try:
        st = os.lstat(db_path)
    except FileNotFoundError:
        return False, False
    except OSError as exc:
        raise DbReadonlyAuxError("db_stat_failed") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DbReadonlyAuxError("non_regular_db")
    if st.st_size == 0:
        return False, False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(db_path, flags)
    except OSError as exc:
        raise DbReadonlyAuxError("db_open_failed") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise DbReadonlyAuxError("non_regular_db")
        if fst.st_size < 100:
            raise DbCorruptOrInvalidError("invalid_sqlite_header")
        hdr = os.pread(fd, 100, 0)
    except OSError as exc:
        raise DbReadonlyAuxError("db_read_failed") from exc
    finally:
        os.close(fd)
    if len(hdr) < 100 or hdr[:16] != _SQLITE_MAGIC:
        raise DbCorruptOrInvalidError("invalid_sqlite_header")
    return True, (hdr[18] == 2 or hdr[19] == 2)


def _read_closed_wal_snapshot(db_path: Path, *, max_ram_bytes: int) -> sqlite3.Connection | None:
    """Deserialize a cleanly closed WAL DB into memory without creating -wal/-shm files."""
    for _ in range(3):
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(db_path, flags)
        except OSError as exc:
            raise DbReadonlyAuxError("db_open_failed") from exc
        try:
            st1 = os.fstat(fd)
            if not stat.S_ISREG(st1.st_mode):
                raise DbReadonlyAuxError("non_regular_db")
            if st1.st_size > max_ram_bytes:
                raise DbReadonlyAuxError("db_too_large_for_no_aux_read")
            wal_now = os.path.lexists(f"{db_path}-wal")
            shm_now = os.path.lexists(f"{db_path}-shm")
            if wal_now and shm_now:
                return None
            if wal_now:
                raise DbReadonlyAuxError("wal_without_shm")
            if st1.st_size < 100:
                raise DbCorruptOrInvalidError("invalid_sqlite_header")
            raw = bytearray()
            offset = 0
            while offset < st1.st_size:
                chunk = os.pread(fd, min(1_048_576, st1.st_size - offset), offset)
                if not chunk:
                    break
                raw.extend(chunk)
                offset += len(chunk)
            st2 = os.fstat(fd)
        finally:
            os.close(fd)
        if os.path.lexists(f"{db_path}-wal") and os.path.lexists(f"{db_path}-shm"):
            return None
        if os.path.lexists(f"{db_path}-wal"):
            raise DbReadonlyAuxError("wal_without_shm")
        if (st1.st_ino, st1.st_mtime_ns, st1.st_size) != (st2.st_ino, st2.st_mtime_ns, st2.st_size) or len(raw) != st1.st_size:
            continue
        if len(raw) < 100 or bytes(raw[:16]) != _SQLITE_MAGIC:
            raise DbCorruptOrInvalidError("invalid_sqlite_header")
        raw[18] = 1
        raw[19] = 1
        mem = sqlite3.connect(":memory:")
        try:
            mem.deserialize(bytes(raw))
            mem.row_factory = sqlite3.Row
            mem.execute("PRAGMA query_only = ON;")
            mem.execute("PRAGMA temp_store = MEMORY;")
            mem.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
            return mem
        except sqlite3.DatabaseError as exc:
            mem.close()
            raise DbCorruptOrInvalidError("invalid_sqlite_db") from exc
    raise DbReadonlyAuxError("db_concurrent_change")


def open_readonly_sqlite_no_aux(db_path: Path, *, max_ram_bytes: int = 67_108_864) -> sqlite3.Connection:
    """Open SQLite read-only without creating -wal/-shm on cleanly closed WAL DBs."""
    exists_nonempty, is_wal = inspect_sqlite_file_header(db_path)
    if not exists_nonempty:
        mem = sqlite3.connect(":memory:")
        mem.row_factory = sqlite3.Row
        mem.execute("PRAGMA query_only = ON;")
        return mem
    if is_wal:
        wal_exists = os.path.lexists(f"{db_path}-wal")
        shm_exists = os.path.lexists(f"{db_path}-shm")
        if not (wal_exists and shm_exists):
            try:
                parent_st = os.lstat(db_path.parent)
                dir_writable = bool((parent_st.st_mode & 0o222) != 0 and os.access(db_path.parent, os.W_OK | os.X_OK))
            except OSError as exc:
                raise DbReadonlyAuxError("parent_stat_failed") from exc
            if not dir_writable or wal_exists:
                raise DbReadonlyAuxError("aux_unavailable")
            mem_snap = _read_closed_wal_snapshot(db_path, max_ram_bytes=max_ram_bytes)
            if mem_snap is not None:
                return mem_snap
    try:
        conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
    except sqlite3.DatabaseError as exc:
        if _is_corrupt_sqlite_exc(exc):
            raise DbCorruptOrInvalidError("invalid_sqlite_db") from exc
        raise DbReadonlyAuxError("aux_unavailable") from exc
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return conn
    except sqlite3.DatabaseError as exc:
        conn.close()
        if _is_corrupt_sqlite_exc(exc):
            raise DbCorruptOrInvalidError("invalid_sqlite_db") from exc
        raise DbReadonlyAuxError("aux_unavailable") from exc


def open_existing_sqlite_no_pragma(db_path: Path) -> sqlite3.Connection:
    """Open an existing SQLite DB for transactional work without altering journal_mode or permissions."""
    inspect_sqlite_file_header(db_path)
    try:
        conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None, check_same_thread=False)
    except sqlite3.DatabaseError as exc:
        if _is_corrupt_sqlite_exc(exc):
            raise DbCorruptOrInvalidError("invalid_sqlite_db") from exc
        raise DbReadonlyAuxError("db_open_failed") from exc
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return conn
    except sqlite3.DatabaseError as exc:
        conn.close()
        if _is_corrupt_sqlite_exc(exc):
            raise DbCorruptOrInvalidError("invalid_sqlite_db") from exc
        raise DbReadonlyAuxError("db_open_failed") from exc


def publish_new_sqlite_atomic(
    bus_root: Path,
    target_db: Path,
    init_conn_fn: Callable[[sqlite3.Connection], None],
) -> bool:
    """Create a fresh 0600 WAL SQLite DB in a temp file and publish via exclusive hard-link.

    Returns True if published, False if target_db already appeared concurrently (never unlinks target_db).
    """
    fd, tmp_name = tempfile.mkstemp(prefix=".dispatch-init-", suffix=".sqlite3", dir=str(bus_root))
    os.close(fd)
    tmp_path = Path(tmp_name)
    prev_umask = os.umask(0o077)
    try:
        os.chmod(tmp_path, 0o600)
        conn = sqlite3.connect(str(tmp_path), timeout=5.0, isolation_level=None, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA busy_timeout=5000;")
            conn.execute("PRAGMA foreign_keys=ON;")
            init_conn_fn(conn)
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        finally:
            conn.close()
        with open(tmp_path, "rb") as fh:
            os.fsync(fh.fileno())
        try:
            os.link(tmp_path, target_db)
            return True
        except FileExistsError:
            return False
    finally:
        os.umask(prev_umask)
        for suffix in ("", "-wal", "-shm"):
            try:
                Path(f"{tmp_path}{suffix}").unlink(missing_ok=True)
            except OSError:
                pass
