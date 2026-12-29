"""Pure-stdlib child-process file/permission helpers and causal SQLite lock proof (v0.4.5, Python 3.10+)."""

from __future__ import annotations

import os
import sqlite3
import stat
import subprocess
import sys
import threading
from collections.abc import Callable
from pathlib import Path

from fulcrum.codex_locks import (
    _ACTIVE_FLOCK_STATE,
    _FLOCK_HELPER,
    _PROBE_FLOCK_HELPER,
    DbBusyError,
    _active_flock_entries,
    _active_flock_procs,
    _read_bytes_poll,
    _read_one_byte_timeout,
    bounded_transaction,
    check_bounded_transactions_polled,
    cooperative_bus_locks,
    probe_transaction_busy,
    verify_bounded_transactions_alive,
)

__all__ = [
    "_ACTIVE_FLOCK_STATE", "_CAUSAL_LOCK_HELPER", "_FLOCK_HELPER", "_PROBE_FLOCK_HELPER",
    "DbBusyError", "DbCorruptOrInvalidError", "DbIdentityMismatchError", "DbReadonlyAuxError",
    "DbSchemaDataError", "_active_flock_entries", "_active_flock_procs", "_fchmod_verified_inode",
    "_read_one_byte_timeout", "bounded_transaction", "capture_sqlite_open_identities",
    "check_bounded_transactions_polled", "consume_last_prep_token", "cooperative_bus_locks",
    "enforce_private_db_mode", "lstat_file_sig", "open_private_db_prep", "probe_transaction_busy",
    "prove_sqlite_conn_identity", "read_bounded_bytes_safe", "stat_path_identity",
    "verify_bounded_transactions_alive", "verify_private_db_mode_and_identity", "verify_sqlite_connect_inode",
]

_SQLITE_MAGIC = b"SQLite format 3\x00"
_OPEN_FD_LOCK = threading.RLock()
_PREP_STATE = threading.local()


class DbReadonlyAuxError(Exception):
    """Raised when a read-only SQLite open cannot safely proceed without auxiliary files."""
class DbIdentityMismatchError(DbReadonlyAuxError):
    """Raised when DB or bus directory inode changes during an operation."""
class DbCorruptOrInvalidError(Exception):
    """Raised when a dispatch database file is malformed or not a valid SQLite database."""
class DbSchemaDataError(Exception):
    """Raised when SQLite schema or row values violate expected types or constraints."""


def consume_last_prep_token() -> tuple[bool, tuple[int, int] | None] | None:
    """Return and clear the thread-local (was_created_or_empty, dev_ino) token from open_private_db_prep (R9-05)."""
    tok: tuple[bool, tuple[int, int] | None] | None = getattr(_PREP_STATE, "token", None)
    _PREP_STATE.token = None
    return tok


def stat_path_identity(path: Path, *, is_dir: bool = False) -> tuple[int, int] | None:
    """Return (st_dev, st_ino) for a non-symlink regular file or directory, else None."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode) or (is_dir and not stat.S_ISDIR(st.st_mode)) or (not is_dir and not stat.S_ISREG(st.st_mode)):
        return None
    return (st.st_dev, st.st_ino)


def lstat_file_sig(path: Path) -> tuple[bool, int, int, int, int, int]:
    """Return (exists, dev, ino, size, mtime_ns, ctime_ns) via a single os.lstat (zero fd opened)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return (False, 0, 0, 0, 0, 0)
    except OSError:
        return (True, -1, -1, -1, -1, -1)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return (True, -1, -1, -1, -1, -1)
    return (True, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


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

# Child-process dir_fd + inode-verified fchmod: never chmods a swapped file or touches parent fcntl locks (R6-06).
_FCHMOD_HELPER = r"""
import os, stat, sys
dfd, leaf, exp_dev, exp_ino, mode = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
fd = -1
try:
    fd = os.open(leaf, flags, dir_fd=dfd)
except FileNotFoundError:
    os.close(dfd)
    sys.exit(10)
except OSError:
    os.close(dfd)
    sys.exit(11)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        sys.exit(11)
    if (st.st_dev, st.st_ino) != (exp_dev, exp_ino):
        sys.exit(14)
    os.fchmod(fd, mode)
except OSError:
    sys.exit(11)
finally:
    if fd >= 0: os.close(fd)
    os.close(dfd)
"""

# 2-phase causal lock challenge child: blocks expected inode in Phase 1, checks parent F_GETLK in Phase 2 (R9-01).
_CAUSAL_LOCK_HELPER = r"""
import fcntl, os, stat, struct, sys, time
db_dir, db_name, exp_dev, exp_ino, timeout_s = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])
ppid = os.getppid()
flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
dflags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
deadline = time.monotonic() + max(0.05, timeout_s)
def _pack(ltype, start, length): return struct.pack("hhllii", ltype, os.SEEK_SET, start, length, 0, 0)
def _try_lk(tfd, start, length):
    try: fcntl.fcntl(tfd, fcntl.F_SETLK, _pack(fcntl.F_WRLCK, start, length)); return True
    except BlockingIOError: return False
def _unlk(tfd, start, length):
    try: fcntl.fcntl(tfd, fcntl.F_SETLK, _pack(fcntl.F_UNLCK, start, length))
    except OSError: pass
def _held_by_parent(tfd, start):
    raw = fcntl.fcntl(tfd, fcntl.F_GETLK, _pack(fcntl.F_WRLCK, start, 1))
    t, _w, _s, _l, pid, _p = struct.unpack("hhllii", raw)
    return t != fcntl.F_UNLCK and pid == ppid

dfd = fd = sfd = -1
try:
    try:
        dfd = os.open(db_dir, dflags)
        fd = os.open(db_name, flags, dir_fd=dfd)
    except OSError:
        sys.exit(11)
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (exp_dev, exp_ino):
        sys.exit(14)
    while True:
        try: sfd = os.open(f"{db_name}-shm", flags, dir_fd=dfd)
        except FileNotFoundError: sfd = -1
        except OSError: sys.exit(11)
        if sfd >= 0:
            sst = os.fstat(sfd)
            if not stat.S_ISREG(sst.st_mode) or sst.st_nlink != 1 or sst.st_dev != exp_dev:
                sys.exit(14)
            got_res = _try_lk(fd, 0x40000001, 1)
            got_sh = _try_lk(fd, 0x40000002, 510)
            got_shm = _try_lk(sfd, 120, 1)
            if got_shm:
                break
            if got_res: _unlk(fd, 0x40000001, 1)
            if got_sh: _unlk(fd, 0x40000002, 510)
            os.close(sfd); sfd = -1
        else:
            got_res = _try_lk(fd, 0x40000001, 1)
            got_sh = _try_lk(fd, 0x40000002, 510)
            if got_res:
                break
            if got_sh: _unlk(fd, 0x40000002, 510)
        if time.monotonic() >= deadline:
            sys.exit(13)
        time.sleep(0.01)
    os.write(1, b"B\n")
    if os.read(0, 1) != b"U":
        sys.exit(0)
    _unlk(fd, 0x40000001, 1); _unlk(fd, 0x40000002, 510)
    if sfd >= 0:
        _unlk(sfd, 120, 1); os.close(sfd); sfd = -1
    os.write(1, b"U\n")
    if os.read(0, 1) != b"C":
        sys.exit(0)
    held = _held_by_parent(fd, 0x40000001)
    if not held:
        try: sfd = os.open(f"{db_name}-shm", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dfd)
        except FileNotFoundError: sfd = -1
        if sfd >= 0:
            sst = os.fstat(sfd)
            if stat.S_ISREG(sst.st_mode) and sst.st_nlink == 1 and sst.st_dev == exp_dev:
                held = _held_by_parent(sfd, 120)
            os.close(sfd); sfd = -1
    os.write(1, b"1\n" if held else b"0\n")
finally:
    for x in (sfd, fd, dfd):
        if x >= 0:
            try: os.close(x)
            except OSError: pass
"""


def read_bounded_bytes_safe(
    path: Path, *, max_bytes: int, reject_sqlite_magic: bool = True,
    dir_fd: int | None = None, leaf_name: str | None = None,
    expected_stat: os.stat_result | None = None,
) -> tuple[bytes | None, bool, bool]:
    """Return (raw_or_none, exists, invalid) reading strictly inside a child subprocess."""
    if dir_fd is not None and leaf_name is not None:
        if expected_stat is not None: st = expected_stat
        else:
            try: st = os.stat(leaf_name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError: return None, False, False
            except OSError: return None, True, True
        target, dfd = leaf_name, dir_fd
    else:
        if expected_stat is not None: st = expected_stat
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
    if proc.returncode == 10: return None, False, False
    if proc.returncode != 0 or len(proc.stdout) > max_bytes: return None, True, True
    raw = proc.stdout
    return (None, True, True) if (reject_sqlite_magic and raw.startswith(_SQLITE_MAGIC)) else (raw, True, False)


def _fchmod_verified_inode(dir_fd: int, leaf_name: str, exp_dev: int, exp_ino: int, mode: int = 0o600) -> None:
    """Apply fchmod inside a child process ONLY after verifying (fstat.st_dev, fstat.st_ino) == (exp_dev, exp_ino)."""
    try:
        proc = subprocess.run(
            [sys.executable, "-BS", "-c", _FCHMOD_HELPER, str(dir_fd), leaf_name, str(exp_dev), str(exp_ino), str(mode)],
            pass_fds=(dir_fd,), check=False, timeout=3.0, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise DbReadonlyAuxError("db_chmod_failed") from exc
    if proc.returncode == 14: raise DbIdentityMismatchError("db_identity_mismatch")
    if proc.returncode != 0: raise DbReadonlyAuxError("db_chmod_failed")


def verify_private_db_mode_and_identity(
    db_path: Path, expected_db_id: tuple[int, int] | None, expected_bus_id: tuple[int, int] | None,
) -> bool:
    """Single-lstat-per-file check verifying directory/DB identity and strict 0600 mode (R6-01)."""
    try: pst1 = os.lstat(db_path.parent)
    except OSError: return False
    if stat.S_ISLNK(pst1.st_mode) or not stat.S_ISDIR(pst1.st_mode): return False
    if expected_bus_id is not None and (pst1.st_dev, pst1.st_ino) != expected_bus_id: return False
    for suffix in ("-wal", "-shm"):
        try: ast = os.lstat(Path(f"{db_path}{suffix}"))
        except FileNotFoundError: continue
        except OSError: return False
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISREG(ast.st_mode) or ast.st_dev != pst1.st_dev or (ast.st_mode & 0o777) != 0o600:
            return False
    try: dst = os.lstat(db_path)
    except OSError: return False
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISREG(dst.st_mode) or (dst.st_mode & 0o777) != 0o600: return False
    if expected_db_id is not None and (dst.st_dev, dst.st_ino) != expected_db_id: return False
    try: pst2 = os.lstat(db_path.parent)
    except OSError: return False
    return (not stat.S_ISLNK(pst2.st_mode)) and stat.S_ISDIR(pst2.st_mode) and (pst2.st_dev, pst2.st_ino) == (pst1.st_dev, pst1.st_ino)


def enforce_private_db_mode(
    db_path: Path, *, expected_db_id: tuple[int, int] | None = None, expected_bus_id: tuple[int, int] | None = None,
) -> None:
    """Strictly enforce 0600 mode via dir_fd + inode-verified child fchmod (D2a, N5, R6-06)."""
    try:
        dir_fd = os.open(db_path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise DbReadonlyAuxError("db_stat_failed") from exc
    try:
        dir_st = os.fstat(dir_fd)
        if expected_bus_id is not None and (dir_st.st_dev, dir_st.st_ino) != expected_bus_id:
            raise DbIdentityMismatchError("db_identity_mismatch")
        for suffix in ("", "-wal", "-shm"):
            leaf = f"{db_path.name}{suffix}"
            try: st = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError as exc:
                if suffix == "": raise DbReadonlyAuxError("db_missing") from exc
                continue
            except OSError as exc:
                raise DbReadonlyAuxError("db_stat_failed") from exc
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise DbReadonlyAuxError("non_regular_db")
            if suffix == "" and expected_db_id is not None and (st.st_dev, st.st_ino) != expected_db_id:
                raise DbIdentityMismatchError("db_identity_mismatch")
            if (st.st_mode & 0o777) != 0o600:
                _fchmod_verified_inode(dir_fd, leaf, st.st_dev, st.st_ino, 0o600)
                try: st2 = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
                except OSError as exc: raise DbReadonlyAuxError("db_chmod_failed") from exc
                if stat.S_ISLNK(st2.st_mode) or not stat.S_ISREG(st2.st_mode) or (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) or (st2.st_mode & 0o777) != 0o600:
                    raise DbIdentityMismatchError("db_identity_mismatch") if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) else DbReadonlyAuxError("db_chmod_failed")
    finally:
        os.close(dir_fd)
    if not verify_private_db_mode_and_identity(db_path, expected_db_id, expected_bus_id):
        raise DbIdentityMismatchError("db_identity_mismatch")


def _self_pids() -> frozenset[str]:
    pids = {str(os.getpid())}
    try: pids.add(os.path.basename(os.readlink("/proc/self")))
    except OSError: pass
    return frozenset(pids)


def _scan_sqlite_fdinfo() -> tuple[set[tuple[tuple[int, int], str, str, str]], set[tuple[tuple[int, int], str, str, str]]]:
    """Scan /proc/self/fdinfo for POSIX ADVISORY locks owned by this process split by (rdwr, all)."""
    rdwr_held: set[tuple[tuple[int, int], str, str, str]] = set()
    all_held: set[tuple[tuple[int, int], str, str, str]] = set()
    my_pids = _self_pids()
    try: names = os.listdir("/proc/self/fd")
    except OSError: return rdwr_held, all_held
    for name in names:
        try: fd = int(name); st = os.fstat(fd)
        except (ValueError, OSError): continue
        if not stat.S_ISREG(st.st_mode): continue
        try:
            with open(f"/proc/self/fdinfo/{fd}", encoding="ascii", errors="ignore") as fh:
                content = fh.read()
        except OSError: continue
        is_rdwr, fd_locks = False, []
        for line in content.splitlines():
            if line.startswith("flags:"):
                try: is_rdwr = (int(line.split(":", 1)[1].strip(), 8) & os.O_ACCMODE) == os.O_RDWR
                except ValueError: is_rdwr = False
            elif line.startswith("lock:"):
                rest = line.split(":", 2)
                if len(rest) < 3: continue
                parts = rest[2].split()
                if len(parts) >= 7 and parts[0] == "POSIX" and parts[1] == "ADVISORY" and parts[3] in my_pids:
                    fd_locks.append((parts[2], parts[5], parts[6]))
        if fd_locks:
            dev_ino = (st.st_dev, st.st_ino)
            for ltuple in fd_locks:
                entry = (dev_ino, *ltuple)
                all_held.add(entry)
                if is_rdwr: rdwr_held.add(entry)
    return rdwr_held, all_held


def _shutdown_causal_helper(proc: subprocess.Popen[bytes]) -> None:
    if proc.stdin is not None:
        if proc.poll() is None:
            try: os.write(proc.stdin.fileno(), b"Q")
            except OSError: pass
        try: proc.stdin.close()
        except OSError: pass
    if proc.stdout is not None:
        try: proc.stdout.close()
        except OSError: pass
    try: proc.wait(timeout=2.0)
    except subprocess.TimeoutExpired:
        proc.kill(); proc.wait(timeout=2.0)


def prove_sqlite_conn_identity(conn: sqlite3.Connection, db_path: Path, expected_db_id: tuple[int, int]) -> bool:
    """Prove conn itself holds expected_db_id via 2-phase causal lock challenge + single-writer fdinfo + F_GETLK (R9-01)."""
    if not isinstance(conn, sqlite3.Connection):
        return False
    sqlite3.Connection.set_trace_callback(conn, None)
    sqlite3.Connection.set_progress_handler(conn, None, 0)
    sqlite3.Connection.set_authorizer(conn, None)
    if conn.in_transaction or stat_path_identity(db_path) != expected_db_id:
        return False
    db_list = sqlite3.Connection.execute(conn, "PRAGMA database_list").fetchall()
    if not any(len(r) >= 3 and r[1] == "main" and str(r[2]) for r in db_list):
        return False
    bt_row = sqlite3.Connection.execute(conn, "PRAGMA busy_timeout").fetchone()
    orig_bt = int(bt_row[0]) if bt_row is not None else 5000
    timeout_s = max(0.05, orig_bt / 1000.0)
    try:
        proc = subprocess.Popen(
            [sys.executable, "-BS", "-c", _CAUSAL_LOCK_HELPER, str(db_path.parent), db_path.name, str(expected_db_id[0]), str(expected_db_id[1]), f"{timeout_s:.3f}"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
        )
    except OSError as exc:
        raise DbReadonlyAuxError("db_readonly_aux_unavailable") from exc
    bt_modified = False
    try:
        assert proc.stdin is not None and proc.stdout is not None
        out_fd, in_fd = proc.stdout.fileno(), proc.stdin.fileno()
        try: ready = _read_bytes_poll(out_fd, 16, timeout_s + 2.0, until_nl=True)
        except (TimeoutError, OSError, ValueError) as exc:
            raise DbBusyError("db_busy") from exc
        if ready != b"B\n":
            proc.wait(timeout=2.0)
            if proc.returncode == 13: raise DbBusyError("db_busy")
            if proc.returncode == 14: return False
            raise DbReadonlyAuxError("db_readonly_aux_unavailable")
        # Phase 1: negative causal challenge — conn MUST fail to acquire BEGIN IMMEDIATE while child blocks expected_db_id.
        sqlite3.Connection.execute(conn, "PRAGMA busy_timeout = 0")
        bt_modified = True
        try:
            sqlite3.Connection.execute(conn, "BEGIN IMMEDIATE")
        except sqlite3.OperationalError as exc:
            msg = str(exc).lower()
            if "locked" not in msg and "busy" not in msg:
                raise
        else:
            try: sqlite3.Connection.execute(conn, "ROLLBACK")
            except sqlite3.Error: pass
            return False
        # Phase 2: release child lock, verify single new write lock in fdinfo AND child F_GETLK on expected_db_id.
        sqlite3.Connection.execute(conn, f"PRAGMA busy_timeout = {max(0, orig_bt)}")
        bt_modified = False
        try:
            if os.write(in_fd, b"U") != 1 or _read_bytes_poll(out_fd, 16, 1.5, until_nl=True) != b"U\n":
                raise DbBusyError("db_busy")
        except (TimeoutError, OSError, ValueError) as exc:
            raise DbBusyError("db_busy") from exc
        before_rdwr, _ = _scan_sqlite_fdinfo()
        del_key = (expected_db_id, "WRITE", "1073741825", "1073741825")
        sqlite3.Connection.execute(conn, "BEGIN IMMEDIATE")
        matched_key: tuple[tuple[int, int], str, str, str] | None = None
        try:
            if stat_path_identity(db_path) != expected_db_id:
                return False
            after_rdwr, after_all = _scan_sqlite_fdinfo()
            new_rdwr = after_rdwr - before_rdwr
            new_wrlocks = {k for k in new_rdwr if k[1] == "WRITE" and k[2] in ("1073741824", "1073741825", "120")}
            if len(new_wrlocks) != 1:
                return False
            if del_key in new_rdwr:
                matched_key = del_key
            else:
                try: sst = os.lstat(Path(f"{db_path}-shm"))
                except OSError: sst = None
                if sst is not None and not stat.S_ISLNK(sst.st_mode) and stat.S_ISREG(sst.st_mode) and sst.st_nlink == 1 and sst.st_dev == expected_db_id[0]:
                    shm_key = ((sst.st_dev, sst.st_ino), "WRITE", "120", "120")
                    if shm_key in new_rdwr and (expected_db_id, "READ", "1073741826", "1073742335") in after_all:
                        matched_key = shm_key
            if matched_key is None:
                return False
            try:
                if os.write(in_fd, b"C") != 1 or _read_bytes_poll(out_fd, 16, 1.5, until_nl=True) != b"1\n":
                    return False
            except (TimeoutError, OSError, ValueError):
                return False
            if stat_path_identity(db_path) != expected_db_id:
                return False
            if matched_key[1:] == ("WRITE", "120", "120") and stat_path_identity(Path(f"{db_path}-shm")) != matched_key[0]:
                return False
        finally:
            try: sqlite3.Connection.execute(conn, "ROLLBACK")
            except sqlite3.Error: pass
        return matched_key not in _scan_sqlite_fdinfo()[0]
    finally:
        if bt_modified:
            try: sqlite3.Connection.execute(conn, f"PRAGMA busy_timeout = {max(0, orig_bt)}")
            except sqlite3.Error: pass
        _shutdown_causal_helper(proc)


def capture_sqlite_open_identities(
    db_path: Path, open_fn: Callable[[Path], sqlite3.Connection],
) -> tuple[sqlite3.Connection, tuple[int, int] | None, tuple[int, int] | None, bool]:
    """Open SQLite and unconditionally require 2-phase causal lock proof (R9-01)."""
    with _OPEN_FD_LOCK:
        pre_bus_id = stat_path_identity(db_path.parent, is_dir=True)
        pre_db_id = stat_path_identity(db_path)
        conn = open_fn(db_path)
        try:
            post_bus_id = stat_path_identity(db_path.parent, is_dir=True)
            post_db_id = stat_path_identity(db_path)
            if (
                post_db_id is not None and (pre_db_id is None or pre_db_id == post_db_id)
                and post_bus_id is not None and (pre_bus_id is None or pre_bus_id == post_bus_id)
                and prove_sqlite_conn_identity(conn, db_path, post_db_id)
            ):
                return conn, post_db_id, post_bus_id, True
        except BaseException:
            try: conn.close()
            except sqlite3.Error: pass
            raise
    return conn, None, (pre_bus_id or post_bus_id), False


def verify_sqlite_connect_inode(
    expected_db_id: tuple[int, int], connect_fn: Callable[[], sqlite3.Connection], *, db_path: Path | None = None,
) -> sqlite3.Connection:
    """Connect SQLite and unconditionally require 2-phase causal lock proof (R9-01)."""
    with _OPEN_FD_LOCK:
        conn = connect_fn()
        try:
            ok = db_path is not None and prove_sqlite_conn_identity(conn, db_path, expected_db_id)
        except BaseException:
            try: conn.close()
            except sqlite3.Error: pass
            raise
    if not ok:
        try: conn.close()
        except sqlite3.Error: pass
        raise DbIdentityMismatchError("db_identity_mismatch")
    return conn


def open_private_db_prep(db_path: Path) -> None:
    """Ensure db_path exists with mode 0600 via dir_fd + inode-verified fchmod, recording atomic prep token (R7-05, R9-05)."""
    _PREP_STATE.token = (False, None)
    dir_fd = os.open(db_path.parent, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    try:
        try:
            st = os.stat(db_path.name, dir_fd=dir_fd, follow_symlinks=False)
        except FileNotFoundError:
            try:
                created_fd = os.open(db_path.name, os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600, dir_fd=dir_fd)
            except FileExistsError:
                st = os.stat(db_path.name, dir_fd=dir_fd, follow_symlinks=False)
            else:
                try:
                    os.fchmod(created_fd, 0o600)
                    cst = os.fstat(created_fd)
                    _PREP_STATE.token = (True, (cst.st_dev, cst.st_ino))
                finally:
                    os.close(created_fd)
                return
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return
        if (st.st_mode & 0o777) != 0o600:
            try:
                _fchmod_verified_inode(dir_fd, db_path.name, st.st_dev, st.st_ino, 0o600)
            except DbIdentityMismatchError:
                # Swapped-in DB left untouched; capture_sqlite_open_identities marks _db_identity_valid = False.
                return
        _PREP_STATE.token = (st.st_size == 0, (st.st_dev, st.st_ino))
    finally:
        os.close(dir_fd)
