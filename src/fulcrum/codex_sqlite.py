"""Child-process zero-lock-loss SQLite snapshot and safe DB helpers (v0.4.5, Python 3.10+)."""

from __future__ import annotations

import math
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

_SQLITE_MAGIC = b"SQLite format 3\x00"
_MAX_RAM_SNAP_BYTES = 67_108_864


class DbReadonlyAuxError(Exception):
    """Raised when a read-only SQLite open cannot safely proceed without auxiliary files."""


class DbCorruptOrInvalidError(Exception):
    """Raised when a dispatch database file is malformed or not a valid SQLite database."""


class DbSchemaDataError(Exception):
    """Raised when SQLite schema or row values violate expected types or constraints."""


class DbBusyError(Exception):
    """Raised when SQLite reports lock contention (SQLITE_BUSY / SQLITE_LOCKED)."""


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


# Executed in a child process so opening/closing db_path NEVER cancels parent POSIX fcntl locks (N1).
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
        if "locked" in msg or "busy" in msg:
            return 13
        if any(t in msg for t in ("not a database", "malformed", "corrupt", "file is encrypted", "disk image")):
            return 12
        return 11
    return 12

try:
    fd = os.open(db, flags)
except FileNotFoundError:
    sys.exit(10)
except OSError:
    sys.exit(11)
try:
    st1 = os.fstat(fd)
    if not stat.S_ISREG(st1.st_mode):
        sys.exit(11)
    if st1.st_size == 0:
        sys.exit(10)
    if st1.st_size < 100:
        sys.exit(12)
    if st1.st_size > max_bytes:
        sys.exit(11)
    # Acquire SQLite SHARED lock range (0x40000002, 510) to block WAL teardown/unlink mid-open.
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
    wal_ex = os.path.lexists(f"{db}-wal")
    shm_ex = os.path.lexists(f"{db}-shm")
    if is_wal and not (wal_ex and shm_ex):
        try:
            p_st = os.lstat(db.parent)
            writable = bool((p_st.st_mode & 0o222) != 0 and os.access(db.parent, os.W_OK | os.X_OK))
        except OSError:
            sys.exit(11)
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
        if (st1.st_ino, st1.st_mtime_ns, st1.st_size) != (st2.st_ino, st2.st_mtime_ns, st2.st_size) or off != st1.st_size or os.path.lexists(f"{db}-wal"):
            sys.exit(13)
        try:
            snap = sqlite3.connect(str(dst), timeout=5.0)
            try:
                snap.execute("PRAGMA journal_mode=DELETE").fetchall()
                snap.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
            finally:
                snap.close()
        except sqlite3.DatabaseError as exc:
            sys.exit(_classify_exit(exc))
    else:
        try:
            src = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True, timeout=4.5)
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
except OSError:
    sys.exit(11)
finally:
    os.close(fd)
"""


class _StagedReadonlyConnection:
    """sqlite3.Connection proxy that cleans up its private /tmp snapshot on close()."""

    def __init__(self, conn: sqlite3.Connection, stage_dir: tempfile.TemporaryDirectory[str]) -> None:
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
            self._stage_dir.cleanup()


def open_readonly_sqlite_no_aux(db_path: Path, *, max_ram_bytes: int = _MAX_RAM_SNAP_BYTES) -> Any:
    """Open SQLite read-only via an isolated child-process snapshot (zero parent lock loss, zero aux files)."""
    try:
        st = os.lstat(db_path)
    except FileNotFoundError:
        mem = sqlite3.connect(":memory:")
        mem.row_factory = sqlite3.Row
        mem.execute("PRAGMA query_only = ON;")
        return mem
    except OSError as exc:
        raise DbReadonlyAuxError("db_stat_failed") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise DbReadonlyAuxError("non_regular_db")
    if st.st_size == 0:
        mem = sqlite3.connect(":memory:")
        mem.row_factory = sqlite3.Row
        mem.execute("PRAGMA query_only = ON;")
        return mem
    if st.st_size < 100:
        raise DbCorruptOrInvalidError("invalid_sqlite_header")

    stage_dir = tempfile.TemporaryDirectory(prefix="fulcrum-ro-")
    try:
        os.chmod(stage_dir.name, 0o700)
        snap_path = Path(stage_dir.name) / "snap.sqlite3"
        try:
            proc = subprocess.run(
                [sys.executable, "-BS", "-c", _STAGE_HELPER, str(db_path), str(snap_path), str(max_ram_bytes)],
                check=False,
                timeout=5.5,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (subprocess.TimeoutExpired, OSError) as exc:
            raise DbBusyError("db_busy") from exc
        if proc.returncode == 10:
            stage_dir.cleanup()
            mem = sqlite3.connect(":memory:")
            mem.row_factory = sqlite3.Row
            mem.execute("PRAGMA query_only = ON;")
            return mem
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
        stage_dir.cleanup()
        raise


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
    """Restore owner-only 0600 mode on db_path and existing regular WAL/SHM files after an authorized write."""
    for suffix in ("", "-wal", "-shm"):
        p = Path(f"{db_path}{suffix}")
        try:
            st = os.lstat(p)
            if stat.S_ISREG(st.st_mode) and (st.st_mode & 0o777) != 0o600:
                os.chmod(p, 0o600)
        except OSError:
            pass


def publish_new_sqlite_atomic(
    bus_root: Path,
    target_db: Path,
    init_conn_fn: Callable[[sqlite3.Connection], None],
    *,
    pre_link_check: Callable[[], None] | None = None,
) -> bool:
    """Create a fresh 0600 WAL SQLite DB in a temp file and publish via exclusive hard-link.

    Runs pre_link_check after checkpoint/close/fsync and immediately before os.link.
    Returns True if published, False on FileExistsError (never unlinks target_db).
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
        if pre_link_check is not None:
            pre_link_check()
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
