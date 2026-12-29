"""Pure-stdlib cooperative .transaction flock helpers using select.poll() (v0.4.5, Python 3.10+)."""

from __future__ import annotations

import math
import os
import select
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

_ACTIVE_FLOCK_STATE = threading.local()


class DbBusyError(Exception):
    """Raised when SQLite or cooperative lock acquisition reports contention."""


@dataclass(frozen=True)
class _FlockEntry:
    proc: subprocess.Popen[bytes]
    stdout_fd: int
    dir_path: Path
    lock_path: Path
    dir_id: tuple[int, int]
    lock_id: tuple[int, int]


# Child-process .transaction flock holder: verifies published (dir, leaf) identity on acquire and ping (R8-02b).
_FLOCK_HELPER = r"""
import fcntl, os, stat, sys, time
lock_path, timeout_s = sys.argv[1], float(sys.argv[2])
dir_path = os.path.dirname(lock_path) or "."
leaf = os.path.basename(lock_path)
flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
dir_flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
deadline = time.monotonic() + max(0.05, timeout_s)

def _check_pub(dir_id, lock_id):
    try:
        d = os.lstat(dir_path)
        l = os.lstat(lock_path)
    except OSError:
        return False
    if stat.S_ISLNK(d.st_mode) or not stat.S_ISDIR(d.st_mode) or (d.st_dev, d.st_ino) != dir_id:
        return False
    return (
        not stat.S_ISLNK(l.st_mode) and stat.S_ISREG(l.st_mode)
        and l.st_nlink == 1 and l.st_size == 0 and (l.st_dev, l.st_ino) == lock_id
    )

fd = dfd = -1
locked = False
dir_id = lock_id = None
try:
    while True:
        try:
            d0 = os.lstat(dir_path)
            if stat.S_ISLNK(d0.st_mode) or not stat.S_ISDIR(d0.st_mode):
                sys.exit(11)
            cand_dir_id = (d0.st_dev, d0.st_ino)
            dfd = os.open(dir_path, dir_flags)
            dfst = os.fstat(dfd)
            if (dfst.st_dev, dfst.st_ino) != cand_dir_id:
                os.close(dfd); dfd = -1
                if time.monotonic() >= deadline: sys.exit(13)
                time.sleep(0.01); continue
            fd = os.open(leaf, flags, 0o600, dir_fd=dfd)
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1 or fst.st_size != 0:
                sys.exit(11)
            cand_lock_id = (fst.st_dev, fst.st_ino)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
            if _check_pub(cand_dir_id, cand_lock_id):
                dir_id, lock_id = cand_dir_id, cand_lock_id
                os.close(dfd); dfd = -1
                break
            fcntl.flock(fd, fcntl.LOCK_UN); locked = False
            os.close(fd); fd = -1
            os.close(dfd); dfd = -1
        except BlockingIOError:
            if fd >= 0: os.close(fd); fd = -1
            if dfd >= 0: os.close(dfd); dfd = -1
        except OSError:
            sys.exit(11)
        if time.monotonic() >= deadline:
            sys.exit(13)
        time.sleep(0.01)
    hdr = f"L:{dir_id[0]}:{dir_id[1]}:{lock_id[0]}:{lock_id[1]}\n".encode("ascii")
    os.write(1, hdr)
    while True:
        cmd = os.read(0, 1)
        if cmd != b"P":
            break
        st_now = os.fstat(fd)
        if (
            not stat.S_ISREG(st_now.st_mode) or st_now.st_nlink != 1
            or st_now.st_size != 0 or (st_now.st_dev, st_now.st_ino) != lock_id
            or not _check_pub(dir_id, lock_id)
        ):
            sys.exit(14)
        os.write(1, b"K")
finally:
    if locked and fd >= 0:
        try: fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError: pass
    if fd >= 0:
        try: os.close(fd)
        except OSError: pass
    if dfd >= 0:
        try: os.close(dfd)
        except OSError: pass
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


def _read_bytes_poll(fd: int, count: int, timeout_s: float, *, until_nl: bool = False) -> bytes:
    """Read up to count bytes (or until newline) using select.poll() with zero 1024-fd cap (R8-07a)."""
    deadline = time.monotonic() + max(0.01, timeout_s)
    poller = select.poll()
    poller.register(fd, select.POLLIN | select.POLLERR | select.POLLHUP)
    buf = bytearray()
    while len(buf) < count:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise TimeoutError("pipe read timed out")
        timeout_ms = max(1, math.ceil(rem * 1000.0))
        events = poller.poll(timeout_ms)
        if not events:
            raise TimeoutError("pipe read timed out")
        ev = events[0][1]
        if ev & select.POLLNVAL:
            raise OSError("invalid pipe fd")
        chunk = os.read(fd, 1 if until_nl else (count - len(buf)))
        if not chunk:
            break
        buf.extend(chunk)
        if until_nl and chunk == b"\n":
            break
    return bytes(buf)


def _read_one_byte_timeout(fd: int, timeout_s: float) -> bytes:
    return _read_bytes_poll(fd, 1, timeout_s)


def _active_flock_entries() -> list[_FlockEntry]:
    entries: list[_FlockEntry] | None = getattr(_ACTIVE_FLOCK_STATE, "entries", None)
    if entries is None:
        entries = []
        _ACTIVE_FLOCK_STATE.entries = entries
    return entries


def _active_flock_procs() -> list[subprocess.Popen[bytes]]:
    return [entry.proc for entry in _active_flock_entries()]


def _entry_paths_valid(entry: _FlockEntry) -> bool:
    try:
        dst = os.lstat(entry.dir_path)
        lst = os.lstat(entry.lock_path)
    except OSError:
        return False
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISDIR(dst.st_mode) or (dst.st_dev, dst.st_ino) != entry.dir_id:
        return False
    return (
        not stat.S_ISLNK(lst.st_mode) and stat.S_ISREG(lst.st_mode)
        and lst.st_nlink == 1 and lst.st_size == 0 and (lst.st_dev, lst.st_ino) == entry.lock_id
    )


def check_bounded_transactions_polled(*, require_nonempty: bool = False) -> None:
    """Non-blocking pre-COMMIT/pre-link check for helper exit, pipe HUP, or lock path swap (R8-03/R8-04)."""
    entries = list(_active_flock_entries())
    if require_nonempty and not entries:
        raise DbBusyError("lock_lost")
    for entry in entries:
        if entry.proc.poll() is not None or not _entry_paths_valid(entry):
            raise DbBusyError("lock_lost")
        try:
            poller = select.poll()
            poller.register(entry.stdout_fd, select.POLLIN | select.POLLERR | select.POLLHUP)
            if poller.poll(0):
                raise DbBusyError("lock_lost")
        except (OSError, ValueError) as exc:
            raise DbBusyError("lock_lost") from exc


def verify_bounded_transactions_alive() -> None:
    """Ping every active .transaction child lock holder; raise DbBusyError('lock_lost') on failure (R7-02, R8-02b)."""
    for entry in list(_active_flock_entries()):
        proc = entry.proc
        if proc.poll() is not None or proc.stdin is None or proc.stdout is None:
            raise DbBusyError("lock_lost")
        try:
            if os.write(proc.stdin.fileno(), b"P") != 1:
                raise DbBusyError("lock_lost")
            ack = _read_one_byte_timeout(entry.stdout_fd, 1.0)
        except (OSError, TimeoutError, ValueError) as exc:
            raise DbBusyError("lock_lost") from exc
        if ack != b"K" or proc.poll() is not None or not _entry_paths_valid(entry):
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


def _parse_lock_handshake(raw: bytes) -> tuple[tuple[int, int], tuple[int, int]] | None:
    if not raw.startswith(b"L:") or not raw.endswith(b"\n"):
        return None
    parts = raw[2:-1].decode("ascii", errors="strict").split(":")
    if len(parts) != 4:
        return None
    try:
        d_dev, d_ino, l_dev, l_ino = (int(p) for p in parts)
    except ValueError:
        return None
    return (d_dev, d_ino), (l_dev, l_ino)


@contextmanager
def bounded_transaction(directory: Path, *, timeout_s: float = 2.5) -> Iterator[None]:
    """Acquire directory/.transaction flock(LOCK_EX) inside a monitored child process (R6-02, R7-02, R8-02b, R8-03)."""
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

    entry: _FlockEntry | None = None
    entries = _active_flock_entries()
    try:
        assert proc.stdout is not None and proc.stdin is not None
        out_fd = proc.stdout.fileno()
        try:
            raw = _read_bytes_poll(out_fd, 128, timeout_val + 2.0, until_nl=True)
        except TimeoutError as exc:
            proc.kill()
            proc.wait(timeout=2.0)
            raise DbBusyError("lock_timeout") from exc
        except (OSError, ValueError) as exc:
            proc.kill()
            proc.wait(timeout=2.0)
            raise DbBusyError("lock_open_failed") from exc
        try:
            parsed = _parse_lock_handshake(raw)
        except UnicodeDecodeError:
            parsed = None
        if parsed is None:
            proc.wait(timeout=2.0)
            raise DbBusyError("lock_timeout" if proc.returncode == 13 else "lock_open_failed")
        dir_id, lock_id = parsed
        entry = _FlockEntry(proc, out_fd, directory, lock_path, dir_id, lock_id)
        entries.append(entry)
        # Never ping or raise lock_lost after yield returns: callers validate pre-COMMIT / pre-link (R8-03).
        yield
    finally:
        if entry is not None and entry in entries:
            entries.remove(entry)
        if proc.stdin is not None:
            if entry is not None and proc.poll() is None:
                try: os.write(proc.stdin.fileno(), b"Q")
                except OSError: pass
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
        if entry is None and proc.returncode is None:
            proc.kill()
            proc.wait(timeout=2.0)


@contextmanager
def cooperative_bus_locks(state_dir: Path, bus_dir: Path, *, timeout_s: float = 2.5) -> Iterator[None]:
    """Acquire state_dir/.transaction and bus_dir/.transaction in canonical order (R8-02a)."""
    try:
        same = state_dir.resolve() == bus_dir.resolve()
    except OSError:
        same = state_dir == bus_dir
    if same:
        with bounded_transaction(bus_dir, timeout_s=timeout_s):
            yield
    else:
        with bounded_transaction(state_dir, timeout_s=timeout_s), bounded_transaction(bus_dir, timeout_s=timeout_s):
            yield
