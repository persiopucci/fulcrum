"""Pure-stdlib child-process file, lock, and permission primitives (v0.4.5, Python 3.10+)."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

_SQLITE_MAGIC = b"SQLite format 3\x00"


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

# Child-process .transaction flock holder: parent NEVER opens/closes .transaction (R6-02).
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
    sys.stdout.buffer.write(b"L")
    sys.stdout.buffer.flush()
    os.read(0, 1)
finally:
    if locked:
        try: fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError: pass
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


@contextmanager
def bounded_transaction(directory: Path, *, timeout_s: float = 2.5) -> Iterator[None]:
    """Acquire directory/.transaction flock(LOCK_EX) inside a child process (zero parent lock loss, R6-02)."""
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
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
    except OSError as exc:
        raise DbBusyError("lock_spawn_failed") from exc

    acquired = False
    try:
        assert proc.stdout is not None
        # Wait with monotonic deadline using thread-safe read bounded by timeout_val + 1.5s.
        ack_buf: list[bytes] = []
        def _wait_ack() -> None:
            assert proc.stdout is not None
            ack_buf.append(proc.stdout.read(1))
        t = threading.Thread(target=_wait_ack, daemon=True)
        t.start()
        t.join(timeout=timeout_val + 2.0)
        if t.is_alive():
            proc.kill()
            proc.wait(timeout=2.0)
            raise DbBusyError("lock_timeout")
        if not ack_buf or ack_buf[0] != b"L":
            proc.wait(timeout=2.0)
            raise DbBusyError("lock_timeout" if proc.returncode == 13 else "lock_open_failed")
        acquired = True
        yield
    finally:
        if proc.stdin is not None:
            try: proc.stdin.close()
            except OSError: pass
        if proc.stdout is not None:
            try: proc.stdout.close()
            except OSError: pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
        if not acquired and proc.returncode is None:
            proc.kill()
            proc.wait(timeout=2.0)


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
