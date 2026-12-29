"""Pure-stdlib child-process file, lock, and permission primitives (v0.4.5, Python 3.10+)."""

from __future__ import annotations

import os
import select
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

_SQLITE_MAGIC = b"SQLite format 3\x00"
_OPEN_FD_LOCK = threading.RLock()
_ACTIVE_FLOCK_STATE = threading.local()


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

# Child-process .transaction flock holder: parent NEVER opens/closes .transaction (R6-02, R7-02).
_FLOCK_HELPER = r"""
import fcntl, os, stat, sys, time
lock_path, timeout_s = sys.argv[1], float(sys.argv[2])
flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
try:
    fd = os.open(lock_path, flags, 0o600)
except OSError:
    sys.exit(11)
locked = False
try:
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1 or fst.st_size != 0:
        sys.exit(11)
    deadline = time.monotonic() + max(0.05, timeout_s)
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                sys.exit(13)
            time.sleep(0.01)
    os.write(1, b"L")
    while True:
        cmd = os.read(0, 1)
        if cmd != b"P":
            break
        st_now = os.fstat(fd)
        if not stat.S_ISREG(st_now.st_mode) or st_now.st_nlink != 1 or st_now.st_size != 0:
            sys.exit(14)
        os.write(1, b"K")
finally:
    if locked:
        try: fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError: pass
    os.close(fd)
"""

# Child-process non-blocking .transaction flock probe: parent NEVER opens/closes .transaction (R7-08).
_PROBE_FLOCK_HELPER = r"""
import fcntl, os, stat, sys
lock_path = sys.argv[1]
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
try:
    fd = os.open(lock_path, flags)
except FileNotFoundError:
    sys.exit(0)
except OSError:
    sys.exit(13)
try:
    fst = os.fstat(fd)
    if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1 or fst.st_size != 0:
        sys.exit(13)
    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
    sys.exit(0)
except OSError:
    sys.exit(13)
finally:
    os.close(fd)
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


def read_bounded_bytes_safe(
    path: Path, *, max_bytes: int, reject_sqlite_magic: bool = True,
    dir_fd: int | None = None, leaf_name: str | None = None,
    expected_stat: os.stat_result | None = None,
) -> tuple[bytes | None, bool, bool]:
    """Return (raw_or_none, exists, invalid) reading strictly inside a child subprocess."""
    if dir_fd is not None and leaf_name is not None:
        if expected_stat is not None:
            st = expected_stat
        else:
            try: st = os.stat(leaf_name, dir_fd=dir_fd, follow_symlinks=False)
            except FileNotFoundError: return None, False, False
            except OSError: return None, True, True
        target, dfd = leaf_name, dir_fd
    else:
        if expected_stat is not None:
            st = expected_stat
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


def _read_one_byte_timeout(fd: int, timeout_s: float) -> bytes:
    deadline = time.monotonic() + max(0.01, timeout_s)
    while True:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise TimeoutError("pipe read timed out")
        rlist, _, _ = select.select([fd], [], [], rem)
        if not rlist:
            raise TimeoutError("pipe read timed out")
        return os.read(fd, 1)


def _active_flock_procs() -> list[subprocess.Popen[bytes]]:
    procs: list[subprocess.Popen[bytes]] | None = getattr(_ACTIVE_FLOCK_STATE, "procs", None)
    if procs is None:
        procs = []
        _ACTIVE_FLOCK_STATE.procs = procs
    return procs


def verify_bounded_transactions_alive() -> None:
    """Ping every active .transaction child lock holder; raise DbBusyError('lock_lost') if any died (R7-02)."""
    for proc in list(_active_flock_procs()):
        if proc.poll() is not None or proc.stdin is None or proc.stdout is None:
            raise DbBusyError("lock_lost")
        try:
            if os.write(proc.stdin.fileno(), b"P") != 1:
                raise DbBusyError("lock_lost")
            ack = _read_one_byte_timeout(proc.stdout.fileno(), 1.0)
        except (OSError, TimeoutError, ValueError) as exc:
            raise DbBusyError("lock_lost") from exc
        if ack != b"K" or proc.poll() is not None:
            raise DbBusyError("lock_lost")


def probe_transaction_busy(bus_root: Path) -> bool:
    """Probe bus_root/.transaction flock strictly in a child process (zero parent lock loss, R7-08)."""
    lock_path = bus_root / ".transaction"
    try:
        st = os.lstat(lock_path)
    except FileNotFoundError:
        return False
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != 0:
        return True
    try:
        proc = subprocess.run(
            [sys.executable, "-BS", "-c", _PROBE_FLOCK_HELPER, str(lock_path)],
            check=False, timeout=2.0, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (subprocess.TimeoutExpired, OSError):
        return True
    return proc.returncode != 0


@contextmanager
def bounded_transaction(directory: Path, *, timeout_s: float = 2.5) -> Iterator[None]:
    """Acquire directory/.transaction flock(LOCK_EX) inside a monitored child process (R6-02, R7-02)."""
    lock_path = directory / ".transaction"
    try:
        st = os.lstat(lock_path)
    except FileNotFoundError:
        pass
    except OSError as exc:
        raise DbBusyError("lock_stat_failed") from exc
    else:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_size != 0:
            raise DbBusyError("invalid_lock_file")

    timeout_val = max(0.05, float(timeout_s))
    try:
        proc = subprocess.Popen(
            [sys.executable, "-BS", "-c", _FLOCK_HELPER, str(lock_path), f"{timeout_val:.3f}"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0,
        )
    except OSError as exc:
        raise DbBusyError("lock_spawn_failed") from exc

    acquired = False
    body_ok = False
    procs = _active_flock_procs()
    try:
        assert proc.stdout is not None and proc.stdin is not None
        try:
            ack = _read_one_byte_timeout(proc.stdout.fileno(), timeout_val + 2.0)
        except TimeoutError as exc:
            proc.kill()
            proc.wait(timeout=2.0)
            raise DbBusyError("lock_timeout") from exc
        except OSError as exc:
            proc.wait(timeout=2.0)
            raise DbBusyError("lock_open_failed") from exc
        if ack != b"L":
            proc.wait(timeout=2.0)
            raise DbBusyError("lock_timeout" if proc.returncode == 13 else "lock_open_failed")
        acquired = True
        procs.append(proc)
        yield
        body_ok = True
        verify_bounded_transactions_alive()
    finally:
        if proc in procs:
            procs.remove(proc)
        if proc.stdin is not None:
            if acquired and proc.poll() is None:
                try: os.write(proc.stdin.fileno(), b"Q")
                except OSError: pass
            try: proc.stdin.close()
            except OSError: pass
        if proc.stdout is not None:
            try: proc.stdout.close()
            except OSError: pass
        try:
            rc = proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            rc = proc.wait(timeout=2.0)
        if not acquired and proc.returncode is None:
            proc.kill()
            rc = proc.wait(timeout=2.0)
        if acquired and body_ok and rc != 0:
            raise DbBusyError("lock_lost")


def _fchmod_verified_inode(dir_fd: int, leaf_name: str, exp_dev: int, exp_ino: int, mode: int = 0o600) -> None:
    """Apply fchmod inside a child process ONLY after verifying (fstat.st_dev, fstat.st_ino) == (exp_dev, exp_ino)."""
    try:
        proc = subprocess.run(
            [sys.executable, "-BS", "-c", _FCHMOD_HELPER, str(dir_fd), leaf_name, str(exp_dev), str(exp_ino), str(mode)],
            pass_fds=(dir_fd,), check=False, timeout=3.0, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        raise DbReadonlyAuxError("db_chmod_failed") from exc
    if proc.returncode == 14:
        raise DbIdentityMismatchError("db_identity_mismatch")
    if proc.returncode != 0:
        raise DbReadonlyAuxError("db_chmod_failed")


def verify_private_db_mode_and_identity(
    db_path: Path, expected_db_id: tuple[int, int] | None, expected_bus_id: tuple[int, int] | None,
) -> bool:
    """Single-lstat-per-file check verifying directory/DB identity and strict 0600 mode (R6-01)."""
    try:
        pst1 = os.lstat(db_path.parent)
    except OSError:
        return False
    if stat.S_ISLNK(pst1.st_mode) or not stat.S_ISDIR(pst1.st_mode):
        return False
    if expected_bus_id is not None and (pst1.st_dev, pst1.st_ino) != expected_bus_id:
        return False
    for suffix in ("-wal", "-shm"):
        try:
            ast = os.lstat(Path(f"{db_path}{suffix}"))
        except FileNotFoundError:
            continue
        except OSError:
            return False
        if stat.S_ISLNK(ast.st_mode) or not stat.S_ISREG(ast.st_mode) or ast.st_dev != pst1.st_dev or (ast.st_mode & 0o777) != 0o600:
            return False
    try:
        dst = os.lstat(db_path)
    except OSError:
        return False
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISREG(dst.st_mode) or (dst.st_mode & 0o777) != 0o600:
        return False
    if expected_db_id is not None and (dst.st_dev, dst.st_ino) != expected_db_id:
        return False
    try:
        pst2 = os.lstat(db_path.parent)
    except OSError:
        return False
    if stat.S_ISLNK(pst2.st_mode) or not stat.S_ISDIR(pst2.st_mode):
        return False
    return (pst2.st_dev, pst2.st_ino) == (pst1.st_dev, pst1.st_ino)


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
            try:
                st = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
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
                try:
                    st2 = os.stat(leaf, dir_fd=dir_fd, follow_symlinks=False)
                except OSError as exc:
                    raise DbReadonlyAuxError("db_chmod_failed") from exc
                if stat.S_ISLNK(st2.st_mode) or not stat.S_ISREG(st2.st_mode) or (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) or (st2.st_mode & 0o777) != 0o600:
                    raise DbIdentityMismatchError("db_identity_mismatch") if (st2.st_dev, st2.st_ino) != (st.st_dev, st.st_ino) else DbReadonlyAuxError("db_chmod_failed")
    finally:
        os.close(dir_fd)
    if not verify_private_db_mode_and_identity(db_path, expected_db_id, expected_bus_id):
        raise DbIdentityMismatchError("db_identity_mismatch")


def _snapshot_open_reg_fds() -> dict[int, tuple[tuple[int, int], str]] | None:
    try: names = os.listdir("/proc/self/fd")
    except OSError: return None
    snap: dict[int, tuple[tuple[int, int], str]] = {}
    for name in names:
        try: fd = int(name); st = os.fstat(fd)
        except (ValueError, OSError): continue
        if not stat.S_ISREG(st.st_mode): continue
        try: link = os.readlink(f"/proc/self/fd/{fd}")
        except OSError: continue
        snap[fd] = ((st.st_dev, st.st_ino), link)
    return snap


def _new_main_db_inodes(
    before: dict[int, tuple[tuple[int, int], str]],
    after: dict[int, tuple[tuple[int, int], str]],
) -> list[tuple[int, int]]:
    inodes: set[tuple[int, int]] = set()
    for fd, (dev_ino, link) in after.items():
        if fd in before and before[fd][0] == dev_ino:
            continue
        clean = link[:-10] if link.endswith(" (deleted)") else link
        if not clean or clean.endswith(("-wal", "-shm", "-journal")):
            continue
        inodes.add(dev_ino)
    return list(inodes)


# Child-process F_GETLK proof for SQLite pUnused fd-reuse (R7-01): parent never opens/closes DB.
_CHECK_LOCK_HELPER = r"""
import fcntl, os, stat, struct, sys
db_dir, db_name, exp_dev, exp_ino, ppid, want = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
def _held(fd, off):
    lk = struct.pack("hhllii", fcntl.F_WRLCK, os.SEEK_SET, off, 1, 0, 0)
    t, _w, _s, _l, pid, _p = struct.unpack("hhllii", fcntl.fcntl(fd, fcntl.F_GETLK, lk))
    return t != fcntl.F_UNLCK and pid == ppid
dfd = -1
try:
    dfd = os.open(db_dir, os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0))
    fd = os.open(db_name, flags, dir_fd=dfd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (exp_dev, exp_ino): sys.exit(2)
        held = _held(fd, 0x40000001)
    finally: os.close(fd)
    if not held:
        try: sfd = os.open(f"{db_name}-shm", flags, dir_fd=dfd)
        except FileNotFoundError: sfd = -1
        if sfd >= 0:
            try:
                sst = os.fstat(sfd)
                if stat.S_ISREG(sst.st_mode) and sst.st_dev == exp_dev: held = _held(sfd, 120)
            finally: os.close(sfd)
    sys.exit(0 if (held == bool(want)) else 1)
except OSError: sys.exit(2)
finally:
    if dfd >= 0: os.close(dfd)
"""


def _check_parent_wrlock_on_inode(db_path: Path, exp_id: tuple[int, int], *, want_held: bool) -> bool:
    try:
        proc = subprocess.run([sys.executable, "-BS", "-c", _CHECK_LOCK_HELPER, str(db_path.parent), db_path.name, str(exp_id[0]), str(exp_id[1]), str(os.getpid()), "1" if want_held else "0"], check=False, timeout=3.0, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (subprocess.TimeoutExpired, OSError): return False
    return proc.returncode == 0


def _verify_conn_bound_inode(conn: sqlite3.Connection, db_path: Path, exp_id: tuple[int, int]) -> bool:
    if conn.in_transaction or not _check_parent_wrlock_on_inode(db_path, exp_id, want_held=False): return False
    try: conn.execute("BEGIN IMMEDIATE")
    except sqlite3.Error: return False
    try: return _check_parent_wrlock_on_inode(db_path, exp_id, want_held=True)
    finally:
        try: conn.execute("ROLLBACK")
        except sqlite3.Error: pass


def capture_sqlite_open_identities(
    db_path: Path, open_fn: Callable[[Path], sqlite3.Connection],
) -> tuple[sqlite3.Connection, tuple[int, int] | None, tuple[int, int] | None, bool]:
    """Open SQLite requiring positive /proc/self/fd (or kernel F_GETLK on pUnused reuse) inode proof (R7-01)."""
    with _OPEN_FD_LOCK:
        pre_bus_id = stat_path_identity(db_path.parent, is_dir=True)
        pre_db_id = stat_path_identity(db_path)
        before = _snapshot_open_reg_fds()
        conn = open_fn(db_path)
        after = _snapshot_open_reg_fds()
        post_bus_id = stat_path_identity(db_path.parent, is_dir=True)
        post_db_id = stat_path_identity(db_path)
    opened_db_id: tuple[int, int] | None = None
    if before is not None and after is not None:
        main_inodes = _new_main_db_inodes(before, after)
        if len(main_inodes) == 1:
            opened_db_id = main_inodes[0]
        elif len(main_inodes) == 0 and pre_db_id is not None and post_db_id == pre_db_id and any(d == pre_db_id for d, _ in before.values()) and _verify_conn_bound_inode(conn, db_path, pre_db_id):
            opened_db_id = pre_db_id
    valid = (
        opened_db_id is not None and post_db_id == opened_db_id and (pre_db_id is None or pre_db_id == opened_db_id)
        and post_bus_id is not None and (pre_bus_id is None or pre_bus_id == post_bus_id)
    )
    return conn, opened_db_id, (post_bus_id if valid else (pre_bus_id or post_bus_id)), valid


def verify_sqlite_connect_inode(
    expected_db_id: tuple[int, int], connect_fn: Callable[[], sqlite3.Connection], *, db_path: Path | None = None,
) -> sqlite3.Connection:
    """Connect SQLite and require newly opened fd (or kernel F_GETLK on pUnused reuse) to match expected_db_id (R7-01)."""
    with _OPEN_FD_LOCK:
        before = _snapshot_open_reg_fds()
        conn = connect_fn()
        after = _snapshot_open_reg_fds()
    main_inodes = _new_main_db_inodes(before, after) if (before is not None and after is not None) else []
    ok = (len(main_inodes) == 1 and main_inodes[0] == expected_db_id) or (
        len(main_inodes) == 0 and before is not None and db_path is not None
        and any(d == expected_db_id for d, _ in before.values()) and _verify_conn_bound_inode(conn, db_path, expected_db_id)
    )
    if not ok:
        try: conn.close()
        except sqlite3.Error: pass
        raise DbIdentityMismatchError("db_identity_mismatch")
    return conn


def open_private_db_prep(db_path: Path) -> None:
    """Ensure db_path exists with mode 0600 via dir_fd + inode-verified child fchmod (never chmods swapped DB, R7-05)."""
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
                pass
    finally:
        os.close(dir_fd)
