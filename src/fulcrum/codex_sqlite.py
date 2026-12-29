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
        "hop", "state", "outcome_reason", "attempts", "persisted_at", "created_at_epoch",
        "expires_at_epoch", "lease_owner",
    }
)
_OPTIONAL_NUMERIC_DISPATCH_COLS: tuple[str, ...] = (
    "queued_at", "attempt_started_at", "accepted_at", "native_started_at",
    "acked_at", "batch_ms", "network_ms", "next_retry_at",
)


class DbReadonlyAuxError(Exception):
    """Raised when a read-only SQLite open cannot safely proceed without auxiliary files."""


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


def inode_open_in_current_process(st_dev: int, st_ino: int) -> bool:
    """Return True if (st_dev, st_ino) is open on any fd in this process (or /proc/self/fd unavailable)."""
    try:
        entries = os.listdir("/proc/self/fd")
    except OSError:
        return True
    for entry in entries:
        try:
            fst = os.stat(f"/proc/self/fd/{entry}")
        except OSError:
            continue
        if (fst.st_dev, fst.st_ino) == (st_dev, st_ino):
            return True
    return False


# Child reader so opening/closing an aliased or hardlinked SQLite inode NEVER cancels parent fcntl locks (N1).
_READ_BYTES_HELPER = r"""
import os, stat, sys
p = sys.argv[1]
max_b, exp_dev, exp_ino = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
try:
    fd = os.open(p, flags)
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
"""


def _read_bytes_child(path: Path, max_bytes: int, st_dev: int, st_ino: int) -> tuple[bytes | None, bool, bool]:
    try:
        proc = subprocess.run([sys.executable, "-BS", "-c", _READ_BYTES_HELPER, str(path), str(max_bytes), str(st_dev), str(st_ino)], check=False, timeout=3.0, capture_output=True)
    except (subprocess.TimeoutExpired, OSError):
        return None, True, True
    if proc.returncode == 10:
        return None, False, False
    if proc.returncode != 0 or len(proc.stdout) > max_bytes:
        return None, True, True
    return proc.stdout, True, False


def stat_path_identity(path: Path, *, is_dir: bool = False) -> tuple[int, int] | None:
    """Return (st_dev, st_ino) for a non-symlink regular file or directory, else None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or (is_dir and not stat.S_ISDIR(st.st_mode)) or (not is_dir and not stat.S_ISREG(st.st_mode)):
        return None
    return (st.st_dev, st.st_ino)


def read_bounded_bytes_safe(path: Path, *, max_bytes: int, reject_sqlite_magic: bool = True) -> tuple[bytes | None, bool, bool]:
    """Return (raw_or_none, exists, invalid) without cancelling parent POSIX fcntl locks on aliases/hardlinks."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None, False, False
    except OSError:
        return None, True, True
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
        return None, True, True
    if st.st_nlink > 1 or inode_open_in_current_process(st.st_dev, st.st_ino):
        raw, exists, invalid = _read_bytes_child(path, max_bytes, st.st_dev, st.st_ino)
        if not exists or invalid or raw is None:
            return raw, exists, invalid
    else:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = -1
        try:
            fd = os.open(path, flags)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
                return None, True, True
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw = fh.read(max_bytes + 1)
        except FileNotFoundError:
            return None, False, False
        except OSError:
            return None, True, True
        finally:
            if fd >= 0:
                os.close(fd)
        if len(raw) > max_bytes:
            return None, True, True
    return (None, True, True) if (reject_sqlite_magic and raw.startswith(_SQLITE_MAGIC)) else (raw, True, False)


# Executed in a child process pinned via dir_fd so db.parent swaps NEVER touch replacement dirs (N1, D7).
_STAGE_HELPER = r"""
import fcntl, os, sqlite3, stat, struct, sys, time
from pathlib import Path
from urllib.parse import quote

db = Path(sys.argv[1])
dst = Path(sys.argv[2])
max_bytes = int(sys.argv[3])
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)

def _classify_exit(exc: sqlite3.DatabaseError) -> int:
    if isinstance(exc, sqlite3.OperationalError):
        msg = str(exc).lower()
        if "locked" in msg or "busy" in msg:
            return 13
        if any(t in msg for t in ("not a database", "malformed", "corrupt", "file is encrypted", "disk image")):
            return 12
        return 11
    return 12

def _exists_at(dir_fd: int, name: str) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False

def _identity_ok(dir_st: os.stat_result, file_st: os.stat_result) -> bool:
    try:
        cur_p = os.lstat(db.parent)
        cur_f = os.lstat(db)
    except OSError:
        return False
    return (cur_p.st_dev, cur_p.st_ino) == (dir_st.st_dev, dir_st.st_ino) and (cur_f.st_dev, cur_f.st_ino) == (file_st.st_dev, file_st.st_ino)

dir_fd = -1
fd = -1
try:
    dir_fd = os.open(db.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    dir_st = os.fstat(dir_fd)
    cur_p0 = os.lstat(db.parent)
    if (cur_p0.st_dev, cur_p0.st_ino) != (dir_st.st_dev, dir_st.st_ino):
        sys.exit(13)
    fd = os.open(db.name, flags, dir_fd=dir_fd)
except FileNotFoundError:
    if dir_fd >= 0:
        os.close(dir_fd)
    sys.exit(10)
except OSError:
    if dir_fd >= 0:
        os.close(dir_fd)
    sys.exit(11)
try:
    st1 = os.fstat(fd)
    if not stat.S_ISREG(st1.st_mode):
        sys.exit(11)
    if not _identity_ok(dir_st, st1):
        sys.exit(13)
    if st1.st_size == 0:
        sys.exit(10)
    if st1.st_size < 100:
        sys.exit(12)
    if st1.st_size > max_bytes:
        sys.exit(11)
    lockdata = struct.pack("hhllhh", fcntl.F_RDLCK, os.SEEK_SET, 0x40000002, 510, 0, 0)
    deadline = time.monotonic() + 4.5
    while True:
        try:
            fcntl.fcntl(fd, fcntl.F_SETLK, lockdata)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                sys.exit(13)
            time.sleep(0.01)
    hdr = os.pread(fd, 100, 0)
    if len(hdr) < 100 or hdr[:16] != b"SQLite format 3\x00":
        sys.exit(12)
    is_wal = (hdr[18] == 2 or hdr[19] == 2)
    wal_ex = _exists_at(dir_fd, f"{db.name}-wal")
    shm_ex = _exists_at(dir_fd, f"{db.name}-shm")
    jrn_ex = _exists_at(dir_fd, f"{db.name}-journal")
    if (is_wal and not (wal_ex and shm_ex)) or (not is_wal and not jrn_ex):
        if is_wal:
            writable = bool((dir_st.st_mode & 0o222) != 0 and os.access(f"/proc/self/fd/{dir_fd}", os.W_OK | os.X_OK))
            if not writable or wal_ex:
                sys.exit(11)
        out_fd = os.open(dst, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        try:
            off = 0
            while off < st1.st_size:
                chunk = os.pread(fd, min(1048576, st1.st_size - off), off)
                if not chunk:
                    break
                os.write(out_fd, chunk)
                off += len(chunk)
        finally:
            os.close(out_fd)
        st2 = os.fstat(fd)
        changed_aux = _exists_at(dir_fd, f"{db.name}-wal") if is_wal else _exists_at(dir_fd, f"{db.name}-journal")
        if (st1.st_ino, st1.st_mtime_ns, st1.st_size) != (st2.st_ino, st2.st_mtime_ns, st2.st_size) or off != st1.st_size or changed_aux or not _identity_ok(dir_st, st1):
            sys.exit(13)
        try:
            snap = sqlite3.connect(str(dst), timeout=5.0)
            try:
                if is_wal:
                    snap.execute("PRAGMA journal_mode=DELETE").fetchall()
                snap.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
            finally:
                snap.close()
        except sqlite3.DatabaseError as exc:
            sys.exit(_classify_exit(exc))
    else:
        if not _identity_ok(dir_st, st1):
            sys.exit(13)
        try:
            # Pin libsqlite3 to dir_fd so concurrent directory renames never touch replacement directories (D7).
            pinned_uri = f"file:/proc/self/fd/{dir_fd}/{quote(db.name)}?mode=ro"
            src = sqlite3.connect(pinned_uri, uri=True, timeout=4.5)
            try:
                snap = sqlite3.connect(str(dst), timeout=5.0)
                try:
                    os.chmod(dst, 0o600)
                    src.backup(snap)
                    snap.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
                finally:
                    snap.close()
            finally:
                src.close()
        except sqlite3.DatabaseError as exc:
            sys.exit(_classify_exit(exc))
        if not _identity_ok(dir_st, st1):
            sys.exit(13)
except OSError:
    sys.exit(11)
finally:
    if fd >= 0:
        os.close(fd)
    if dir_fd >= 0:
        os.close(dir_fd)
"""


class _StagedReadonlyConnection:
    """sqlite3.Connection proxy that cleans up its private staging directory on close()."""

    def __init__(self, conn: sqlite3.Connection, stage_dir: Path) -> None:
        self._conn = conn
        self._stage_dir = stage_dir
        self._closed = False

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
    stage_path = Path(tempfile.mkdtemp(prefix="fulcrum-ro-", dir=base))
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
    """Open SQLite read-only via a dir_fd-pinned child snapshot (zero parent lock loss, zero aux files)."""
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
            _cleanup_stage_dir(stage_dir)
            return _make_memory_ro()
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


def validate_db_schema_and_types(conn: sqlite3.Connection) -> None:
    """Run full-table SQL-side column and value-type validation without sampling caps (N4)."""
    tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()}
    if "routes" in tables:
        rcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(routes)").fetchall()}
        if not (_REQUIRED_ROUTES_COLS <= rcols):
            raise DbSchemaDataError("missing_routes_col")
        bad_r = conn.execute(
            f"SELECT 1 FROM routes WHERE typeof(route) != 'text' OR typeof(mode) != 'text' "
            f"OR typeof(updated_at) NOT IN ('integer','real') OR ABS(updated_at) > 1e300 "
            f"OR route NOT IN {_VALID_ROUTE_SQL} OR mode NOT IN {_VALID_MODE_SQL} LIMIT 1"
        ).fetchone()
        if bad_r is not None:
            raise DbSchemaDataError("invalid_routes_row")
    if "dispatches" in tables:
        dcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
        if not (_REQUIRED_DISPATCHES_COLS <= dcols):
            raise DbSchemaDataError("missing_dispatches_col")
        checks = [
            "typeof(id) != 'integer'", "typeof(attempts) != 'integer'", "typeof(hop) != 'integer'",
            "typeof(message_id) != 'text'", "typeof(recipient) != 'text'", "typeof(route) != 'text'",
            "typeof(state) != 'text'", "typeof(outcome_reason) != 'text'", "typeof(lease_owner) != 'text'",
            "typeof(persisted_at) NOT IN ('integer','real')", "ABS(persisted_at) > 1e100",
            "typeof(created_at_epoch) NOT IN ('integer','real')", "ABS(created_at_epoch) > 1e100",
            "typeof(expires_at_epoch) NOT IN ('integer','real')", "ABS(expires_at_epoch) > 1e100",
        ]
        for opt_col in _OPTIONAL_NUMERIC_DISPATCH_COLS:
            if opt_col in dcols:
                checks.append(f"({opt_col} IS NOT NULL AND (typeof({opt_col}) NOT IN ('integer','real') OR ABS({opt_col}) > 1e100))")
        if "ownership_version" in dcols:
            checks.append("typeof(ownership_version) != 'integer'")
        bad_d = conn.execute(f"SELECT 1 FROM dispatches WHERE {' OR '.join(checks)} LIMIT 1").fetchone()
        if bad_d is not None:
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
        conn = sqlite3.connect(
            f"{db_path.resolve().as_uri()}?mode=rw",
            uri=True,
            timeout=max(0.05, busy_timeout_ms / 1000.0),
            isolation_level=None,
            check_same_thread=False,
        )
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


def enforce_private_db_mode(db_path: Path) -> None:
    """Strictly enforce owner-only 0600 mode on db_path and any existing regular WAL/SHM files (N5)."""
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        try:
            st = os.lstat(p)
        except FileNotFoundError as exc:
            if suffix == "":
                raise DbReadonlyAuxError("db_missing") from exc
            continue
        except OSError as exc:
            raise DbReadonlyAuxError("db_stat_failed") from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise DbReadonlyAuxError("non_regular_db")
        if (st.st_mode & 0o777) != 0o600:
            try:
                os.chmod(p, 0o600)
                st2 = os.lstat(p)
            except OSError as exc:
                raise DbReadonlyAuxError("db_chmod_failed") from exc
            if stat.S_ISLNK(st2.st_mode) or not stat.S_ISREG(st2.st_mode) or (st2.st_mode & 0o777) != 0o600:
                raise DbReadonlyAuxError("db_chmod_failed")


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
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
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
