"""Child-process zero-lock-loss SQLite snapshot and schema validation helpers (v0.4.5, Python 3.10+)."""

from __future__ import annotations

import errno
import math
import os
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fulcrum.codex_io import (
    DbBusyError,
    DbCorruptOrInvalidError,
    DbIdentityMismatchError,
    DbReadonlyAuxError,
    DbSchemaDataError,
    _fchmod_verified_inode,
    bounded_transaction,
    capture_sqlite_open_identities,
    check_bounded_transactions_polled,
    enforce_private_db_mode,
    lstat_file_sig,
    open_private_db_prep,
    probe_transaction_busy,
    prove_sqlite_conn_identity,
    read_bounded_bytes_safe,
    stat_path_identity,
    verify_bounded_transactions_alive,
    verify_private_db_mode_and_identity,
    verify_sqlite_connect_inode,
)

__all__ = [
    "DbBusyError", "DbCorruptOrInvalidError", "DbIdentityMismatchError", "DbReadonlyAuxError",
    "DbSchemaDataError", "_fchmod_verified_inode", "apply_route_suspension_tx", "bounded_transaction",
    "capture_sqlite_open_identities", "classify_sqlite_error", "enforce_private_db_mode",
    "init_dispatcher_schema", "lstat_file_sig", "open_existing_sqlite_no_pragma",
    "open_private_db_prep", "open_readonly_sqlite_no_aux", "parse_sqlite_float", "parse_sqlite_int",
    "probe_transaction_busy", "publish_new_sqlite_atomic", "raise_classified_sqlite_error",
    "read_bounded_bytes_safe", "stat_path_identity", "validate_db_schema_and_types",
    "verify_bounded_transactions_alive", "verify_private_db_mode_and_identity",
    "verify_sqlite_connect_inode",
]

_MAX_RAM_SNAP_BYTES = 67_108_864
_VALID_ROUTE_SQL = "('codex_local','codex_remote','agy_gui','agy_cli','grok','muse_mewie')"
_VALID_MODE_SQL = "('legacy','observe','active')"
_REQUIRED_ROUTES_COLS: frozenset[str] = frozenset({"route", "mode", "updated_at"})
_REQUIRED_OBSERVE_COLS: frozenset[str] = frozenset({"id", "message_id", "recipient", "route", "decision", "reason", "recorded_at"})
_REQUIRED_DISPATCHES_COLS: frozenset[str] = frozenset(
    {
        "id", "message_id", "recipient", "route", "event_type", "sender", "correlation_id",
        "hop", "source_type", "expect_reply", "is_receipt", "is_terminal_reply",
        "state", "outcome_reason", "attempts", "next_retry_at", "persisted_at",
        "created_at_epoch", "expires_at_epoch", "queued_at", "attempt_started_at",
        "accepted_at", "native_started_at", "acked_at", "replied_at", "batch_ms",
        "network_ms", "lease_owner", "last_error",
    }
)
_OPTIONAL_NUMERIC_DISPATCH_COLS: tuple[str, ...] = (
    "queued_at", "attempt_started_at", "accepted_at", "native_started_at",
    "acked_at", "replied_at", "batch_ms", "network_ms", "next_retry_at",
)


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
    if code == "db_busy": raise DbBusyError(code) from exc
    if code == "db_schema_corrupt": raise DbSchemaDataError(code) from exc
    if code == "db_corrupt_or_invalid": raise DbCorruptOrInvalidError(code) from exc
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


# 100% descriptor-only os.pread staging with complete write loops and SIGXFSZ handling (N1, D7, R6-05).
_STAGE_HELPER = r"""
import fcntl, os, signal, sqlite3, stat, struct, sys, time
from pathlib import Path

if hasattr(signal, "SIGXFSZ"):
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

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
    try: cp, cf = os.lstat(db.parent), os.lstat(db)
    except OSError: return False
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
            mv = memoryview(chunk)
            sent = 0
            while sent < len(mv):
                n = os.write(out_fd, mv[sent:])
                if n <= 0: sys.exit(11)
                sent += n
            off += sent
        if off != src_size or os.fstat(out_fd).st_size != src_size:
            sys.exit(11)
    except OSError:
        sys.exit(11)
    finally:
        os.close(out_fd)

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
    except (OSError, DbReadonlyAuxError) as exc:
        _cleanup_stage_dir(stage_path)
        raise DbReadonlyAuxError("stage_dir_unavailable") from exc


def _make_memory_ro() -> sqlite3.Connection:
    mem = sqlite3.connect(":memory:")
    try:
        mem.row_factory = sqlite3.Row
        mem.execute("PRAGMA query_only = ON;")
        return mem
    except BaseException:
        try: mem.close()
        except sqlite3.Error: pass
        raise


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
        try:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only = ON;")
            conn.execute("PRAGMA temp_store = MEMORY;")
            return _StagedReadonlyConnection(conn, stage_dir)
        except BaseException:
            try: conn.close()
            except sqlite3.Error: pass
            raise
    except BaseException:
        _cleanup_stage_dir(stage_dir)
        raise


def _is_truly_uninitialized(conn: sqlite3.Connection, existed_nonempty: bool) -> bool:
    if existed_nonempty: return False
    sv = conn.execute("PRAGMA schema_version").fetchone()
    mc = conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
    return sv is not None and int(sv[0]) == 0 and mc is not None and int(mc[0]) == 0


def init_dispatcher_schema(conn: sqlite3.Connection, lock: threading.RLock, *, existed_nonempty: bool) -> bool:
    """Create schema strictly for uninitialized DBs; refuse recreating dropped core tables (R7-06, R9-04, R9-05)."""
    from fulcrum.codex_ownership import ensure_ownership_schema
    from fulcrum.events_store import SCHEMA_SQL, init_default_routes
    if _is_truly_uninitialized(conn, existed_nonempty):
        conn.executescript(SCHEMA_SQL)
    else:
        tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").fetchall()}
        if not ({"routes", "dispatches", "observe_decisions"} <= tables): return False
    ensure_ownership_schema(conn, lock)
    init_default_routes(conn, lock)
    return True


def validate_db_schema_and_types(conn: sqlite3.Connection, *, require_core_tables: bool = False) -> None:
    """Run full-table SQL-side column, table, and value-type validation without sampling caps (N4, R6-08, R7-06)."""
    tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").fetchall()}
    if (require_core_tables or bool(tables)) and not ({"routes", "dispatches", "observe_decisions"} <= tables):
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
            "typeof(event_type) != 'text'", "typeof(sender) != 'text'", "typeof(correlation_id) != 'text'",
            "typeof(expect_reply) != 'integer'", "expect_reply NOT IN (0, 1)",
            "typeof(is_receipt) != 'integer'", "is_receipt NOT IN (0, 1)",
            "typeof(is_terminal_reply) != 'integer'", "is_terminal_reply NOT IN (0, 1)",
            "typeof(message_id) != 'text'", "typeof(recipient) != 'text'", "typeof(route) != 'text'",
            "typeof(state) != 'text'", "typeof(outcome_reason) != 'text'", "typeof(lease_owner) != 'text'",
            "typeof(last_error) != 'text'",
            "typeof(persisted_at) NOT IN ('integer','real')", "ABS(persisted_at) > 1e100",
            "typeof(created_at_epoch) NOT IN ('integer','real')", "ABS(created_at_epoch) > 1e100",
            "typeof(expires_at_epoch) NOT IN ('integer','real')", "ABS(expires_at_epoch) > 1e100",
        ]
        for opt_col in _OPTIONAL_NUMERIC_DISPATCH_COLS:
            checks.append(f"({opt_col} IS NOT NULL AND (typeof({opt_col}) NOT IN ('integer','real') OR ABS({opt_col}) > 1e100))")
        if "external_id" in dcols:
            checks.append("(external_id IS NOT NULL AND typeof(external_id) != 'text')")
        if "ownership_version" in dcols:
            checks.append("typeof(ownership_version) != 'integer'")
        if conn.execute(f"SELECT 1 FROM dispatches WHERE {' OR '.join(checks)} LIMIT 1").fetchone() is not None:
            raise DbSchemaDataError("invalid_dispatches_row")
    if "observe_decisions" in tables:
        ocols = {str(r[1]) for r in conn.execute("PRAGMA table_info(observe_decisions)").fetchall()}
        if not (_REQUIRED_OBSERVE_COLS <= ocols):
            raise DbSchemaDataError("missing_observe_col")
        if conn.execute(
            "SELECT 1 FROM observe_decisions WHERE typeof(id) != 'integer' OR typeof(message_id) != 'text' "
            "OR typeof(recipient) != 'text' OR typeof(route) != 'text' OR typeof(decision) != 'text' "
            "OR typeof(reason) != 'text' OR typeof(recorded_at) NOT IN ('integer','real') OR ABS(recorded_at) > 1e100 LIMIT 1"
        ).fetchone() is not None:
            raise DbSchemaDataError("invalid_observe_row")


def apply_route_suspension_tx(
    conn: sqlite3.Connection, route: str, mode: str, ts: float, *, existed_nonempty: bool,
) -> int:
    """Persist route suspension/non-active mode without recreating missing core tables (R8-05, R9-04, R9-05)."""
    from fulcrum.events_adapters import VALID_ROUTES
    from fulcrum.events_store import ensure_schema_in_tx
    tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'").fetchall()}
    if not tables and _is_truly_uninitialized(conn, existed_nonempty):
        ensure_schema_in_tx(conn); tables = {"routes", "dispatches", "observe_decisions"}
    else:
        if "routes" not in tables: raise DbSchemaDataError("missing_core_table")
        if not (_REQUIRED_ROUTES_COLS <= {str(r[1]) for r in conn.execute("PRAGMA table_info(routes)").fetchall()}):
            raise DbSchemaDataError("missing_routes_col")
    for rname in VALID_ROUTES: conn.execute("INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)", (rname, ts))
    conn.execute("INSERT INTO routes(route, mode, updated_at) VALUES (?, ?, ?) ON CONFLICT(route) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at", (route, mode, ts))
    if mode != "legacy" or "dispatches" not in tables: return 0
    dcols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
    if not ({"state", "outcome_reason", "lease_owner", "next_retry_at", "route"} <= dcols): return 0
    ov = ", ownership_version = ownership_version + 1" if "ownership_version" in dcols else ""
    return conn.execute(f"UPDATE dispatches SET state = 'queued', outcome_reason = 'uncertain', lease_owner = '', next_retry_at = ?{ov} WHERE route = ? AND state = 'attempting'", (ts, route)).rowcount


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
    expected_id = (st.st_dev, st.st_ino)
    uri = f"{db_path.resolve().as_uri()}?mode=rw"
    connect_timeout = max(0.05, busy_timeout_ms / 1000.0)
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=connect_timeout, isolation_level=None, check_same_thread=False)
    except sqlite3.DatabaseError as exc:
        raise_classified_sqlite_error(exc)
        raise  # pragma: no cover
    try:
        conn.row_factory = sqlite3.Row
        conn.execute(f"PRAGMA busy_timeout = {max(50, int(busy_timeout_ms))};")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA temp_store = MEMORY;")
        if not prove_sqlite_conn_identity(conn, db_path, expected_id):
            raise DbIdentityMismatchError("db_identity_mismatch")
        conn.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()
        return conn
    except sqlite3.DatabaseError as exc:
        try: conn.close()
        except sqlite3.Error: pass
        raise_classified_sqlite_error(exc); raise  # pragma: no cover
    except BaseException:
        try: conn.close()
        except sqlite3.Error: pass
        raise


def _unlink_if_id(bus_dfd: int, leaf: str, expected_id: tuple[int, int]) -> None:
    try: st = os.stat(leaf, dir_fd=bus_dfd, follow_symlinks=False)
    except OSError: return
    if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == expected_id:
        try: os.unlink(leaf, dir_fd=bus_dfd)
        except OSError: pass


def _leaf_exists_at(bus_dfd: int, leaf: str) -> bool:
    try: os.stat(leaf, dir_fd=bus_dfd, follow_symlinks=False); return True
    except FileNotFoundError: return False
    except OSError: return True


_PROCFS_LINK_ERRNOS = frozenset({errno.ENOENT, errno.ENOTDIR, errno.ENOSYS, errno.EACCES, errno.EPERM, errno.EXDEV})


def _check_tmp_ready(bus_root: Path, bus_st0: os.stat_result, bus_dfd: int, sync_fd: int, leaf: str, tmp_id: tuple[int, int], exact_size: int | None = None) -> int:
    try: fst, lst, cbus = os.fstat(sync_fd), os.stat(leaf, dir_fd=bus_dfd, follow_symlinks=False), os.lstat(bus_root)
    except OSError as exc: raise DbReadonlyAuxError("db_init_unavailable") from exc
    aux_exists = any(_leaf_exists_at(bus_dfd, f"{leaf}{suf}") for suf in ("-wal", "-shm"))
    if (stat.S_ISLNK(cbus.st_mode) or not stat.S_ISDIR(cbus.st_mode) or (cbus.st_dev, cbus.st_ino) != (bus_st0.st_dev, bus_st0.st_ino)
        or stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode) or (lst.st_dev, lst.st_ino) != tmp_id or (fst.st_dev, fst.st_ino) != tmp_id
        or lst.st_nlink != 1 or fst.st_nlink != 1 or lst.st_size < 100 or fst.st_size != lst.st_size
        or (exact_size is not None and fst.st_size != exact_size)
        or (lst.st_mode & 0o777) != 0o600 or (fst.st_mode & 0o777) != 0o600 or aux_exists):
        raise DbReadonlyAuxError("db_init_unavailable")
    return fst.st_size


def publish_new_sqlite_atomic(bus_root: Path, target_db: Path, init_conn_fn: Callable[[sqlite3.Connection], None], *, pre_link_check: Callable[[], None] | None = None) -> bool:
    """Create a fresh 0600 WAL SQLite DB, revalidate tmp inode/mode/size/nlink post-ping, and hard-link atomically (R9-03)."""
    try: bus_dfd = os.open(bus_root, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc: raise DbReadonlyAuxError("db_init_unavailable") from exc
    sync_fd = -1; tmp_path: Path | None = None; tmp_id: tuple[int, int] | None = None; prev_umask = os.umask(0o077)
    try:
        bus_st0 = os.fstat(bus_dfd)
        try:
            fd, tmp_name = tempfile.mkstemp(prefix=".dispatch-init-", suffix=".sqlite3", dir=str(bus_root))
            tmp_path = Path(tmp_name)
            try:
                os.fchmod(fd, 0o600); ist = os.fstat(fd); tmp_id = (ist.st_dev, ist.st_ino)
            except OSError:
                try: os.unlink(tmp_path.name, dir_fd=bus_dfd)
                except OSError: pass
                raise
            finally: os.close(fd)
        except OSError as exc: raise DbReadonlyAuxError("db_init_unavailable") from exc
        try:
            conn = sqlite3.connect(str(tmp_path), timeout=5.0, isolation_level=None, check_same_thread=False)
            try:
                conn.row_factory = sqlite3.Row
                for p in ("journal_mode=WAL", "synchronous=NORMAL", "busy_timeout=5000", "foreign_keys=ON"): conn.execute(f"PRAGMA {p};")
                init_conn_fn(conn); conn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
            finally: conn.close()
        except sqlite3.DatabaseError as exc: raise_classified_sqlite_error(exc); raise  # pragma: no cover
        try:
            sync_fd = os.open(tmp_path.name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=bus_dfd)
            sst = os.fstat(sync_fd)
            if (sst.st_dev, sst.st_ino) != tmp_id: raise DbReadonlyAuxError("db_init_unavailable")
            os.fsync(sync_fd)
        except OSError as exc: raise DbReadonlyAuxError("db_init_unavailable") from exc
        if pre_link_check is not None: pre_link_check()
        check_bounded_transactions_polled()
        sz0 = _check_tmp_ready(bus_root, bus_st0, bus_dfd, sync_fd, tmp_path.name, tmp_id)
        try: os.link(f"/proc/self/fd/{sync_fd}", target_db.name, dst_dir_fd=bus_dfd, follow_symlinks=True)
        except FileExistsError: return False
        except OSError as exc:
            if exc.errno not in _PROCFS_LINK_ERRNOS: raise DbReadonlyAuxError("db_init_unavailable") from exc
            _check_tmp_ready(bus_root, bus_st0, bus_dfd, sync_fd, tmp_path.name, tmp_id, sz0)
            try: os.link(tmp_path.name, target_db.name, src_dir_fd=bus_dfd, dst_dir_fd=bus_dfd)
            except FileExistsError: return False
            except OSError as exc2: raise DbReadonlyAuxError("db_init_unavailable") from exc2
        return True
    finally:
        if sync_fd >= 0:
            try: os.close(sync_fd)
            except OSError: pass
        os.umask(prev_umask)
        if tmp_path is not None and tmp_id is not None:
            _unlink_if_id(bus_dfd, tmp_path.name, tmp_id)
            for suf in ("-wal", "-shm"):
                try: os.unlink(f"{tmp_path.name}{suf}", dir_fd=bus_dfd)
                except OSError: pass
        try: os.close(bus_dfd)
        except OSError: pass
