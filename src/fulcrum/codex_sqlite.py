"""Child-process zero-lock-loss SQLite snapshot and safe DB helpers (v0.4.5, Python 3.10+)."""

from __future__ import annotations

import fcntl
import math
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

_SQLITE_MAGIC = b"SQLite format 3\x00"
_MAX_RAM_SNAP_BYTES = 67_108_864
_VALID_ROUTE_SQL = "('codex_local','codex_remote','agy_gui','agy_cli','grok','muse_mewie')"
_VALID_MODE_SQL = "('legacy','observe','active')"
_REQUIRED_ROUTES_COLS: frozenset[str] = frozenset({"route", "mode", "updated_at"})
_REQUIRED_DISPATCHES_COLS: frozenset[str] = frozenset(
    {
        "id", "message_id", "recipient", "route", "event_type", "sender", "correlation_id",
        "hop", "source_type", "expect_reply", "is_receipt", "is_terminal_reply",
        "state", "outcome_reason", "attempts", "persisted_at", "created_at_epoch",
        "expires_at_epoch", "lease_owner",
    }
)
_OPTIONAL_NUMERIC_DISPATCH_COLS: tuple[str, ...] = (
    "queued_at", "attempt_started_at", "accepted_at", "native_started_at",
    "acked_at", "replied_at", "batch_ms", "network_ms", "next_retry_at",
)


class DbReadonlyAuxError(Exception):
    """Raised when a read-only SQLite open cannot safely proceed without auxiliary files."""


class DbIdentityMismatchError(DbReadonlyAuxError):
    """Raised when DB or bus directory inode changes during an operation."""


class DbCorruptOrInvalidError(Exception):
    """Raised when a dispatch database file is malformed or not a valid SQLite database."""


class DbSchemaDataError(Exception):
    """Raised when SQLite schema or row values violate expected types or constraints."""


class DbBusyError(Exception):
    """Raised when SQLite or cooperative lock acquisition reports contention."""


def classify_sqlite_error(exc: sqlite3.DatabaseError) -> str:
    """Map sqlite3.DatabaseError to a closed structured diagnostic code."""
    if isinstance(exc, sqlite3.OperationalError):
        msg = str(exc).lower()
        if "locked" in msg or "busy" in msg:
            return "db_busy"
        if any(tok in msg for tok in ("not a database", "malformed", "corrupt", "file is encrypted", "disk image")):
            return "db_corrupt_or_invalid"
        if any(tok in msg for tok in ("no such table", "no such column", "has no column")):
            return "db_schema_corrupt"
        return "db_readonly_aux_unavailable"
    return "db_corrupt_or_invalid"


def raise_classified_sqlite_error(exc: sqlite3.DatabaseError) -> None:
    """Re-raise sqlite3.DatabaseError as the matching typed Fulcrum DB exception."""
    code = classify_sqlite_error(exc)
    if code == "db_busy":
        raise DbBusyError(code) from exc
    if code == "db_schema_corrupt":
        raise DbSchemaDataError(code) from exc
    if code == "db_corrupt_or_invalid":
        raise DbCorruptOrInvalidError(code) from exc
    raise DbReadonlyAuxError(code) from exc


def parse_sqlite_float(val: object) -> float:
    """Validate a finite numeric SQLite value (rejecting bool, None, strings, and NaN/Inf)."""
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise DbSchemaDataError("invalid_sqlite_float")
    out = float(val)
    if not math.isfinite(out):
        raise DbSchemaDataError("non_finite_sqlite_float")
    return out


def parse_sqlite_int(val: object) -> int:
    """Validate an integer SQLite value (rejecting bool, floats, None, and strings)."""
    if isinstance(val, bool) or not isinstance(val, int):
        raise DbSchemaDataError("invalid_sqlite_int")
    return val


def stat_path_identity(path: Path, *, is_dir: bool = False) -> tuple[int, int] | None:
    """Return (st_dev, st_ino) for a non-symlink regular file or directory, else None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or (is_dir and not stat.S_ISDIR(st.st_mode)) or (not is_dir and not stat.S_ISREG(st.st_mode)):
        return None
    return (st.st_dev, st.st_ino)


# Unconditional child reader: parent NEVER opens/closes configurable regular files (N1 + TOCTOU + dir_fd custody).
_READ_BYTES_HELPER = r"""
import os, stat, sys
target = sys.argv[1]
max_b, exp_dev, exp_ino, dfd = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
fd = -1
try:
    fd = os.open(target, flags, dir_fd=dfd) if dfd >= 0 else os.open(target, flags)
except FileNotFoundError:
    sys.exit(10)
except OSError:
    sys.exit(11)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (exp_dev, exp_ino):
        sys.exit(11)
    with os.fdopen(fd, "rb") as fh:
        fd = -1
        raw = fh.read(max_b + 1)
    if len(raw) > max_b:
        sys.exit(12)
    sys.stdout.buffer.write(raw)
except OSError:
    sys.exit(11)
finally:
    if fd >= 0:
        os.close(fd)
    if dfd >= 0:
        os.close(dfd)
"""


def read_bounded_bytes_safe(
    path: Path, *, max_bytes: int, reject_sqlite_magic: bool = True,
    dir_fd: int | None = None, leaf_name: str | None = None,
) -> tuple[bytes | None, bool, bool]:
    """Return (raw_or_none, exists, invalid) reading strictly inside a child subprocess (zero parent fcntl lock loss)."""
    if dir_fd is not None and leaf_name is not None:
        try: st = os.stat(leaf_name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError: return None, False, False
        except OSError: return None, True, True
        target, dfd = leaf_name, dir_fd
    else:
        try: st = os.lstat(path)
        except FileNotFoundError: return None, False, False
        except OSError: return None, True, True
        target, dfd = str(path), -1
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return None, True, True
    pass_fds: tuple[int, ...] = (dfd,) if dfd >= 0 else ()
    try:
        proc = subprocess.run(
            [sys.executable, "-BS", "-c", _READ_BYTES_HELPER, target, str(max_bytes), str(st.st_dev), str(st.st_ino), str(dfd)],
            pass_fds=pass_fds, check=False, timeout=3.0, capture_output=True,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None, True, True
    if proc.returncode == 10:
        return None, False, False
    if proc.returncode != 0 or len(proc.stdout) > max_bytes:
        return None, True, True
    raw = proc.stdout
    return (None, True, True) if (reject_sqlite_magic and raw.startswith(_SQLITE_MAGIC)) else (raw, True, False)


# 100% descriptor-only os.pread staging: libsqlite3 NEVER opens any path outside stage_dir (N1, D7).
_STAGE_HELPER = r"""
import fcntl, os, sqlite3, stat, struct, sys, time
from pathlib import Path

db = Path(sys.argv[1])
dst = Path(sys.argv[2])
max_bytes = int(sys.argv[3])
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

def _classify_exit(exc: sqlite3.DatabaseError) -> int:
    if isinstance(exc, sqlite3.OperationalError):
        msg = str(exc).lower()
        if "locked" in msg or "busy" in msg: return 13
        if any(t in msg for t in ("not a database", "malformed", "corrupt", "file is encrypted", "disk image")): return 12
        return 11
    return 12

def _exists_at(dir_fd: int, name: str) -> bool:
    try: os.stat(name, dir_fd=dir_fd, follow_symlinks=False); return True
    except FileNotFoundError: return False

def _identity_ok_paths(d_dev: int, d_ino: int, f_dev: int, f_ino: int) -> bool:
    try:
        cp, cf = os.lstat(db.parent), os.lstat(db)
    except OSError:
        return False
    return (cp.st_dev, cp.st_ino) == (d_dev, d_ino) and (cf.st_dev, cf.st_ino) == (f_dev, f_ino)

def _acquire_rdlock(target_fd: int, start: int, length: int, deadline: float) -> None:
    lockdata = struct.pack("hhllhh", fcntl.F_RDLCK, os.SEEK_SET, start, length, 0, 0)
    while True:
        try: fcntl.fcntl(target_fd, fcntl.F_SETLK, lockdata); return
        except BlockingIOError:
            if time.monotonic() >= deadline: sys.exit(13)
            time.sleep(0.01)

def _copy_fd(src_fd: int, src_size: int, out_path: Path) -> None:
    out_fd = os.open(out_path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        off = 0
        while off < src_size:
            chunk = os.pread(src_fd, min(1048576, src_size - off), off)
            if not chunk: break
            os.write(out_fd, chunk)
            off += len(chunk)
    finally:
        os.close(out_fd)
    if off != src_size:
        sys.exit(13)

def _sig(s: os.stat_result) -> tuple[int, int, int]:
    return (s.st_ino, s.st_mtime_ns, s.st_size)

dir_fd = fd = wal_fd = shm_fd = jrn_fd = -1
try:
    dir_fd = os.open(db.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    dir_st = os.fstat(dir_fd)
    cp0 = os.lstat(db.parent)
    if (cp0.st_dev, cp0.st_ino) != (dir_st.st_dev, dir_st.st_ino): sys.exit(13)
    fd = os.open(db.name, flags, dir_fd=dir_fd)
except FileNotFoundError:
    if dir_fd >= 0: os.close(dir_fd)
    sys.exit(10)
except OSError:
    if dir_fd >= 0: os.close(dir_fd)
    sys.exit(11)

try:
    st1 = os.fstat(fd)
    if not stat.S_ISREG(st1.st_mode): sys.exit(11)
    if not _identity_ok_paths(dir_st.st_dev, dir_st.st_ino, st1.st_dev, st1.st_ino): sys.exit(13)
    if st1.st_size == 0: sys.exit(10)
    if st1.st_size < 100: sys.exit(12)
    if st1.st_size > max_bytes: sys.exit(11)
    deadline = time.monotonic() + 4.5
    _acquire_rdlock(fd, 0x40000002, 510, deadline)
    hdr = os.pread(fd, 100, 0)
    if len(hdr) < 100 or hdr[:16] != b"SQLite format 3\x00": sys.exit(12)
    is_wal = (hdr[18] == 2 or hdr[19] == 2)
    wal_ex = _exists_at(dir_fd, f"{db.name}-wal")
    shm_ex = _exists_at(dir_fd, f"{db.name}-shm")
    jrn_ex = _exists_at(dir_fd, f"{db.name}-journal")
    writable = bool((dir_st.st_mode & 0o222) != 0 and os.access(f"/proc/self/fd/{dir_fd}", os.W_OK | os.X_OK))
    if is_wal:
        if wal_ex:
            wal_fd = os.open(f"{db.name}-wal", flags, dir_fd=dir_fd)
            st_wal = os.fstat(wal_fd)
            if not stat.S_ISREG(st_wal.st_mode): sys.exit(11)
            if shm_ex:
                shm_fd = os.open(f"{db.name}-shm", flags, dir_fd=dir_fd)
                if not stat.S_ISREG(os.fstat(shm_fd).st_mode): sys.exit(11)
                _acquire_rdlock(shm_fd, 120, 3, deadline)
            elif not writable:
                sys.exit(11)
            if st1.st_size + st_wal.st_size > max_bytes: sys.exit(11)
            _copy_fd(fd, st1.st_size, dst)
            _copy_fd(wal_fd, st_wal.st_size, Path(f"{dst}-wal"))
            if _sig(os.fstat(fd)) != _sig(st1) or _sig(os.fstat(wal_fd)) != _sig(st_wal): sys.exit(13)
            if shm_fd < 0 and _exists_at(dir_fd, f"{db.name}-shm"): sys.exit(13)
        else:
            if not writable: sys.exit(11)
            _copy_fd(fd, st1.st_size, dst)
            if _sig(os.fstat(fd)) != _sig(st1) or _exists_at(dir_fd, f"{db.name}-wal"): sys.exit(13)
    elif jrn_ex:
        if not writable: sys.exit(11)
        jrn_fd = os.open(f"{db.name}-journal", flags, dir_fd=dir_fd)
        st_jrn = os.fstat(jrn_fd)
        if not stat.S_ISREG(st_jrn.st_mode): sys.exit(11)
        if st1.st_size + st_jrn.st_size > max_bytes: sys.exit(11)
        _copy_fd(fd, st1.st_size, dst)
        _copy_fd(jrn_fd, st_jrn.st_size, Path(f"{dst}-journal"))
        if _sig(os.fstat(fd)) != _sig(st1) or _sig(os.fstat(jrn_fd)) != _sig(st_jrn): sys.exit(13)
    else:
        _copy_fd(fd, st1.st_size, dst)
        if _sig(os.fstat(fd)) != _sig(st1) or _exists_at(dir_fd, f"{db.name}-journal") or _exists_at(dir_fd, f"{db.name}-wal"): sys.exit(13)
    if not _identity_ok_paths(dir_st.st_dev, dir_st.st_ino, st1.st_dev, st1.st_ino): sys.exit(13)
except OSError:
    sys.exit(11)
finally:
    for cur_fd in (shm_fd, wal_fd, jrn_fd, fd, dir_fd):
        if cur_fd >= 0: os.close(cur_fd)

try:
    snap = sqlite3.connect(str(dst), timeout=5.0)
    try:
        if is_wal: snap.execute("PRAGMA journal_mode=DELETE").fetchall()
        snap.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
    finally:
        snap.close()
    if os.lstat(dst).st_size > max_bytes: sys.exit(11)
except sqlite3.DatabaseError as exc:
    sys.exit(_classify_exit(exc))
except OSError:
    sys.exit(11)
if not _identity_ok_paths(dir_st.st_dev, dir_st.st_ino, st1.st_dev, st1.st_ino): sys.exit(13)
"""


class _StagedReadonlyConnection:
    """sqlite3.Connection proxy that cleans up its private staging directory on close()."""

    def __init__(self, conn: sqlite3.Connection, stage_dir: Path) -> None:
        self._conn, self._stage_dir, self._closed = conn, stage_dir, False

    def __getattr__(self, name: str) -> Any:
        return getattr(self._conn, name)

    def __enter__(self) -> _StagedReadonlyConnection:
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._conn.close()
        finally:
            _cleanup_stage_dir(self._stage_dir)


def _cleanup_stage_dir(stage_dir: Path) -> None:
    try:
        for entry in os.listdir(stage_dir):
            try: os.unlink(stage_dir / entry)
            except OSError: pass
        os.rmdir(stage_dir)
    except OSError:
        pass


def _make_private_stage_dir() -> Path:
    base = "/tmp" if (os.path.isdir("/tmp") and not os.path.islink("/tmp")) else None
    try:
        stage_path = Path(tempfile.mkdtemp(prefix="fulcrum-ro-", dir=base))
    except OSError as exc:
        raise DbReadonlyAuxError("stage_dir_unavailable") from exc
    try:
        os.chmod(stage_path, 0o700)
        st = os.lstat(stage_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o777) != 0o700:
            raise DbReadonlyAuxError("stage_dir_insecure")
        return stage_path
    except Exception:
        _cleanup_stage_dir(stage_path)
        raise


def _make_memory_ro() -> sqlite3.Connection:
    mem = sqlite3.connect(":memory:")
    mem.row_factory = sqlite3.Row
    mem.execute("PRAGMA query_only = ON;")
    return mem


def open_readonly_sqlite_no_aux(db_path: Path, *, max_ram_bytes: int = _MAX_RAM_SNAP_BYTES) -> Any:
    """Open SQLite read-only via a descriptor-only child snapshot (zero parent lock loss, zero aux files)."""
    try:
        st = os.lstat(db_path)
    except FileNotFoundError:
        return _make_memory_ro()
    except OSError as exc:
        raise DbReadonlyAuxError("db_stat_failed") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DbReadonlyAuxError("non_regular_db")
    if st.st_size == 0:
        return _make_memory_ro()
    if st.st_size < 100:
        raise DbCorruptOrInvalidError("invalid_sqlite_header")

    stage_dir = _make_private_stage_dir()
    try:
        snap_path = stage_dir / "snap.sqlite3"
        try:
            proc = subprocess.run([sys.executable, "-BS", "-c", _STAGE_HELPER, str(db_path), str(snap_path), str(max_ram_bytes)], check=False, timeout=5.5, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise DbBusyError("db_busy") from exc
        if proc.returncode == 10:
            _cleanup_stage_dir(stage_dir); return _make_memory_ro()
        if proc.returncode == 12:
            raise DbCorruptOrInvalidError("db_corrupt_or_invalid")
        if proc.returncode == 13:
            raise DbBusyError("db_busy")
        if proc.returncode != 0:
            raise DbReadonlyAuxError("db_readonly_aux_unavailable")
        conn = sqlite3.connect(f"{snap_path.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only = ON;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        return _StagedReadonlyConnection(conn, stage_dir)
    except Exception:
        _cleanup_stage_dir(stage_dir)
        raise


def validate_db_schema_and_types(conn: sqlite3.Connection, *, require_core_tables: bool = False) -> None:
    """Run full-table SQL-side column, table, and value-type validation without sampling caps (N4)."""
    tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").fetchall()}
    if (require_core_tables or bool(tables)) and not ({"routes", "dispatches"} <= tables):
        raise DbSchemaDataError("missing_core_table")
    if "routes" in tables:
        rcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(routes)").fetchall()}
        if not (_REQUIRED_ROUTES_COLS <= rcols):
            raise DbSchemaDataError("missing_routes_col")
        if conn.execute(
            f"SELECT 1 FROM routes WHERE typeof(route) != 'text' OR typeof(mode) != 'text' "
            f"OR typeof(updated_at) NOT IN ('integer','real') OR ABS(updated_at) > 1e300 "
            f"OR route NOT IN {_VALID_ROUTE_SQL} OR mode NOT IN {_VALID_MODE_SQL} LIMIT 1"
        ).fetchone() is not None:
            raise DbSchemaDataError("invalid_routes_row")
    if "dispatches" in tables:
        dcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
        if not (_REQUIRED_DISPATCHES_COLS <= dcols):
            raise DbSchemaDataError("missing_dispatches_col")
        checks = [
            "typeof(id) != 'integer'", "typeof(attempts) != 'integer'", "attempts < 0",
            "typeof(hop) != 'integer'", "hop < 0", "typeof(source_type) != 'text'",
            "typeof(expect_reply) != 'integer'", "expect_reply NOT IN (0, 1)",
            "typeof(is_receipt) != 'integer'", "is_receipt NOT IN (0, 1)",
            "typeof(is_terminal_reply) != 'integer'", "is_terminal_reply NOT IN (0, 1)",
            "typeof(message_id) != 'text'", "typeof(recipient) != 'text'", "typeof(route) != 'text'",
            "typeof(state) != 'text'", "typeof(outcome_reason) != 'text'", "typeof(lease_owner) != 'text'",
            "typeof(persisted_at) NOT IN ('integer','real')", "ABS(persisted_at) > 1e100",
            "typeof(created_at_epoch) NOT IN ('integer','real')", "ABS(created_at_epoch) > 1e100",
            "typeof(expires_at_epoch) NOT IN ('integer','real')", "ABS(expires_at_epoch) > 1e100",
        ]
        for opt_col in _OPTIONAL_NUMERIC_DISPATCH_COLS:
            if opt_col in dcols:
                checks.append(f"({opt_col} IS NOT NULL AND (typeof({opt_col}) NOT IN ('integer','real') OR ABS({opt_col}) > 1e100))")
        for opt_txt in ("external_id", "last_error"):
            if opt_txt in dcols:
                checks.append(f"({opt_txt} IS NOT NULL AND typeof({opt_txt}) != 'text')")
        if "ownership_version" in dcols:
            checks.append("typeof(ownership_version) != 'integer'")
        if conn.execute(f"SELECT 1 FROM dispatches WHERE {' OR '.join(checks)} LIMIT 1").fetchone() is not None:
            raise DbSchemaDataError("invalid_dispatches_row")


def open_existing_sqlite_no_pragma(db_path: Path, *, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
    """Open an existing SQLite DB with mode=rw without creating files, changing journal_mode, or chmodding."""
    try:
        st = os.lstat(db_path)
    except FileNotFoundError as exc:
        raise DbReadonlyAuxError("db_missing") from exc
    except OSError as exc:
        raise DbReadonlyAuxError("db_stat_failed") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DbReadonlyAuxError("non_regular_db")
    if 0 < st.st_size < 100:
        raise DbCorruptOrInvalidError("invalid_sqlite_header")
    try:
        conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=rw", uri=True, timeout=max(0.05, busy_timeout_ms / 1000.0), isolation_level=None, check_same_thread=False)
    except sqlite3.DatabaseError as exc:
        raise_classified_sqlite_error(exc)
        raise  # pragma: no cover
    try:
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {max(50, int(busy_timeout_ms))};")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return conn
    except sqlite3.DatabaseError as exc:
        conn.close()
        raise_classified_sqlite_error(exc)
        raise  # pragma: no cover


def verify_private_db_mode_and_identity(db_path: Path, expected_db_id: tuple[int, int] | None, expected_bus_id: tuple[int, int] | None) -> bool:
    """Pure lstat check verifying directory/DB identities and strict 0600 mode on db and existing auxiliaries."""
    if expected_bus_id is not None and stat_path_identity(db_path.parent, is_dir=True) != expected_bus_id:
        return False
    if expected_db_id is not None and stat_path_identity(db_path) != expected_db_id:
        return False
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        try:
            st = os.lstat(p)
        except FileNotFoundError:
            if suffix == "": return False
            continue
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o777) != 0o600:
            return False
    return True


def enforce_private_db_mode(
    db_path: Path, *, expected_db_id: tuple[int, int] | None = None, expected_bus_id: tuple[int, int] | None = None,
) -> None:
    """Strictly enforce 0600 mode on db_path and existing WAL/SHM files while checking bound identities (D2a, N5)."""
    def _chk_id() -> None:
        if expected_bus_id is not None and stat_path_identity(db_path.parent, is_dir=True) != expected_bus_id:
            raise DbIdentityMismatchError("db_identity_mismatch")
        if expected_db_id is not None and stat_path_identity(db_path) != expected_db_id:
            raise DbIdentityMismatchError("db_identity_mismatch")

    _chk_id()
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        try:
            st = os.lstat(p)
        except FileNotFoundError as exc:
            if suffix == "": raise DbReadonlyAuxError("db_missing") from exc
            continue
        except OSError as exc:
            raise DbReadonlyAuxError("db_stat_failed") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise DbReadonlyAuxError("non_regular_db")
        if (st.st_mode & 0o777) != 0o600:
            try:
                os.chmod(p, 0o600)
            except OSError as exc:
                raise DbReadonlyAuxError("db_chmod_failed") from exc
            _chk_id()
            try:
                st2 = os.lstat(p)
            except OSError as exc:
                raise DbReadonlyAuxError("db_chmod_failed") from exc
            if stat.S_ISLNK(st2.st_mode) or not stat.S_ISREG(st2.st_mode) or (st2.st_mode & 0o777) != 0o600:
                raise DbReadonlyAuxError("db_chmod_failed")
    _chk_id()


@contextmanager
def bounded_transaction(directory: Path, *, timeout_s: float = 2.5) -> Iterator[None]:
    """Acquire directory/.transaction flock(LOCK_EX) with a monotonic deadline (fail closed with DbBusyError)."""
    lock_path = directory / ".transaction"
    flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags, 0o600)
    except OSError as exc:
        raise DbBusyError("lock_open_failed") from exc
    locked = False
    try:
        deadline = time.monotonic() + max(0.05, float(timeout_s))
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                locked = True
                break
            except BlockingIOError as exc:
                if time.monotonic() >= deadline:
                    raise DbBusyError("lock_timeout") from exc
                time.sleep(0.01)
        yield
    finally:
        if locked:
            try: fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError: pass
        os.close(fd)


def publish_new_sqlite_atomic(bus_root: Path, target_db: Path, init_conn_fn: Callable[[sqlite3.Connection], None], *, pre_link_check: Callable[[], None] | None = None) -> bool:
    """Create a fresh 0600 WAL SQLite DB in a temp file and publish via exclusive hard-link."""
    fd, tmp_name = tempfile.mkstemp(prefix=".dispatch-init-", suffix=".sqlite3", dir=str(bus_root))
    os.close(fd)
    tmp_path, prev_umask = Path(tmp_name), os.umask(0o077)
    try:
        os.chmod(tmp_path, 0o600)
        conn = sqlite3.connect(str(tmp_path), timeout=5.0, isolation_level=None, check_same_thread=False)
        try:
            conn.row_factory = sqlite3.Row
            for p in ("journal_mode=WAL", "synchronous=NORMAL", "busy_timeout=5000", "foreign_keys=ON"):
                conn.execute(f"PRAGMA {p};")
            init_conn_fn(conn)
            conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
        finally:
            conn.close()
        with open(tmp_path, "rb") as fh: os.fsync(fh.fileno())
        if pre_link_check is not None: pre_link_check()
        try: os.link(tmp_path, target_db); return True
        except FileExistsError: return False
    finally:
        os.umask(prev_umask)
        for suffix in ("", "-wal", "-shm"):
            try: Path(f"{tmp_path}{suffix}").unlink(missing_ok=True)
            except OSError: pass
