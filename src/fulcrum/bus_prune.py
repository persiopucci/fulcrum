"""Safe, opt-in pruning for stale ephemeral Fulcrum bus peers and start notices."""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import stat
import time
from collections import Counter
from contextlib import nullcontext
from pathlib import Path
from typing import Any

from fulcrum.codex_guard import _reject_duplicate_keys, connect_ro
from fulcrum.storage import write_private_text

_UUID_PAT = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
_PRUNABLE_ADDR_RE = re.compile(rf"^(agy|codex):({_UUID_PAT})$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MAX_STATE_BYTES = 4 * 1024 * 1024
_MAX_ENVELOPE_BYTES = 256 * 1024
_ACTIVE_DISPATCH_STATES = ("persisted", "queued", "attempting", "adapter_accepted", "native_started")


def _read_json_bounded(path: Path, max_bytes: int = _MAX_STATE_BYTES) -> tuple[bool, Any]:
    """Read a regular non-symlink JSON file strictly bounded, rejecting duplicate keys."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return False, None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Non-regular file refused during prune: {path.name}")
        if st.st_size > max_bytes:
            raise ValueError(f"Oversized file refused during prune: {path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"File grew past limit during prune: {path.name}")
            chunks.append(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    return True, json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)


def _collect_peer_refs(obj: Any, out: set[str]) -> None:
    if isinstance(obj, str):
        if _PRUNABLE_ADDR_RE.fullmatch(obj):
            out.add(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _collect_peer_refs(k, out)
            _collect_peer_refs(v, out)
    elif isinstance(obj, list):
        for item in obj:
            _collect_peer_refs(item, out)


def _load_pinned_addresses(bus: Any) -> set[str]:
    pinned: set[str] = set()
    exists, policy = _read_json_bounded(bus.root / "session-policy.json")
    if exists:
        if not isinstance(policy, dict):
            raise ValueError("Invalid session-policy.json; refusing to prune")
        raw_pinned = policy.get("pinned_peers")
        if raw_pinned is not None:
            if not isinstance(raw_pinned, list) or not all(isinstance(x, str) for x in raw_pinned):
                raise ValueError("Invalid pinned_peers in session-policy.json; refusing to prune")
            pinned.update(raw_pinned)
    ref_paths = (
        bus.root / "last-start-agy.json",
        bus.root / "last-start-codex.json",
        bus.root / "pending-desktop.json",
        bus.layout.state_dir / "agy-permanent-agent.json",
    )
    for path in ref_paths:
        exists, data = _read_json_bounded(path)
        if exists:
            _collect_peer_refs(data, pinned)
    return pinned


def _active_dispatch_recipients(bus_root: Path, now: float) -> set[str]:
    try:
        rst = os.lstat(bus_root)
    except OSError as exc:
        raise ValueError(f"Cannot inspect bus directory during prune: {exc}") from exc
    if stat.S_ISLNK(rst.st_mode) or not stat.S_ISDIR(rst.st_mode):
        raise ValueError("Refusing to prune with non-directory or symlinked bus root")
    db_path = bus_root / "dispatch.sqlite3"
    try:
        dst = os.lstat(db_path)
    except FileNotFoundError:
        return set()
    except OSError as exc:
        raise ValueError(f"Cannot stat dispatch.sqlite3 during prune: {exc}") from exc
    if stat.S_ISLNK(dst.st_mode) or not stat.S_ISREG(dst.st_mode):
        raise ValueError("Refusing to prune with symlinked or non-regular dispatch.sqlite3")
    if dst.st_size == 0:
        raise ValueError("Refusing to prune with zero-size dispatch.sqlite3")
    conn: sqlite3.Connection | None = None
    try:
        conn = connect_ro(db_path)
        slots = ",".join("?" for _ in _ACTIVE_DISPATCH_STATES)
        rows = conn.execute(
            f"SELECT DISTINCT recipient FROM dispatches "
            f"WHERE state IN ({slots}) AND expires_at_epoch > ?",
            (*_ACTIVE_DISPATCH_STATES, now),
        ).fetchall()
        return {str(r[0]) for r in rows if isinstance(r[0], str)}
    except sqlite3.Error as exc:
        raise ValueError(f"Cannot safely read dispatch.sqlite3 during prune: {exc}") from exc
    finally:
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass


def _has_unread_or_unreadable_envelope(box_dir: Path, now: float) -> bool:
    try:
        entries = list(os.scandir(box_dir))
    except FileNotFoundError:
        return False
    except OSError:
        return True
    for entry in entries:
        if not entry.name.endswith(".json"):
            continue
        try:
            if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                return True
            exists, env = _read_json_bounded(Path(entry.path), max_bytes=_MAX_ENVELOPE_BYTES)
        except (OSError, ValueError, RecursionError):
            return True
        if not exists:
            continue
        if not isinstance(env, dict):
            return True
        if env.get("acked") is True:
            continue
        exp = env.get("expires_at_epoch")
        if isinstance(exp, bool) or not isinstance(exp, (int, float)) or not math.isfinite(float(exp)):
            return True
        if float(exp) > now:
            return True
    return False


_FileSnapshot = tuple[str, int, int, int]


def _open_dir_nofollow(path: Path) -> int | None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(path, flags)
    except FileNotFoundError:
        return None
    except OSError:
        return None


def _stale_start_notices(bus_root: Path, cutoff: float) -> tuple[int | None, list[_FileSnapshot]]:
    notices_dir = bus_root / "start-notices"
    dir_fd = _open_dir_nofollow(notices_dir)
    if dir_fd is None:
        return None, []
    stale: list[_FileSnapshot] = []
    for name in sorted(os.listdir(dir_fd)):
        if not name.endswith(".json"):
            continue
        try:
            st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode) and st.st_mtime < cutoff:
            stale.append((name, st.st_dev, st.st_ino, st.st_mtime_ns))
    return dir_fd, stale


def _unlink_verified_snapshot(dir_fd: int, snap: _FileSnapshot, cutoff: float) -> bool:
    name, exp_dev, exp_ino, exp_mtime_ns = snap
    try:
        st = os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    except OSError:
        return False
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_dev != exp_dev
        or st.st_ino != exp_ino
        or st.st_mtime_ns != exp_mtime_ns
        or st.st_mtime >= cutoff
    ):
        return False
    try:
        os.unlink(name, dir_fd=dir_fd)
        return True
    except FileNotFoundError:
        return False


def prune_stale_sessions(
    bus: Any,
    *,
    older_than_days: int = 14,
    dry_run: bool = False,
    now: float | None = None,
) -> dict[str, Any]:
    """Prune stale ephemeral agy/codex UUID peers and old start-notices (opt-in, fail-closed)."""
    if isinstance(older_than_days, bool) or not isinstance(older_than_days, int) or older_than_days < 1:
        raise ValueError("older_than_days must be an integer >= 1")
    ts = time.time() if now is None else float(now)
    if not math.isfinite(ts):
        raise ValueError("now must be finite")
    cutoff = ts - (older_than_days * 86400.0)

    lock_ctx = nullcontext() if dry_run else bus.layout.transaction(bus.root)
    with lock_ctx:
        exists, peers_raw = _read_json_bounded(bus.registry)
        if not exists:
            peers: dict[str, Any] = {}
        elif not isinstance(peers_raw, dict):
            raise ValueError("Invalid peers.json; refusing to prune")
        else:
            peers = peers_raw

        pinned = _load_pinned_addresses(bus)
        active_dispatch = _active_dispatch_recipients(bus.root, ts)
        protected: Counter[str] = Counter()
        pruned_by_rt: Counter[str] = Counter()
        to_prune: list[tuple[str, Any, _FileSnapshot | None]] = []
        inbox_dir: Path = bus.layout.inbox_dir
        bus_dir_fd = _open_dir_nofollow(bus.root)
        notices_dir_fd: int | None = None
        try:
            for addr, public in sorted(peers.items()):
                match = _PRUNABLE_ADDR_RE.fullmatch(addr) if isinstance(addr, str) else None
                if match is None:
                    protected["non_ephemeral"] += 1
                    continue
                rt, sid = match.group(1), match.group(2)
                if addr in pinned:
                    protected["pinned"] += 1
                    continue
                if addr in active_dispatch:
                    protected["active_dispatch"] += 1
                    continue
                key_snap: _FileSnapshot | None = None
                if isinstance(public, str) and _HEX64_RE.fullmatch(public) and bus_dir_fd is not None:
                    try:
                        kst = os.stat(public, dir_fd=bus_dir_fd, follow_symlinks=False)
                        if stat.S_ISLNK(kst.st_mode) or not stat.S_ISREG(kst.st_mode):
                            protected["unreadable"] += 1
                            continue
                        if kst.st_mtime >= cutoff:
                            protected["recent"] += 1
                            continue
                        key_snap = (public, kst.st_dev, kst.st_ino, kst.st_mtime_ns)
                    except FileNotFoundError:
                        pass
                    except OSError:
                        protected["unreadable"] += 1
                        continue
                box_dir = inbox_dir / rt / sid
                box_exists = False
                try:
                    bst = os.lstat(box_dir)
                    if stat.S_ISLNK(bst.st_mode) or not stat.S_ISDIR(bst.st_mode):
                        protected["unreadable"] += 1
                        continue
                    box_exists = True
                    if bst.st_mtime >= cutoff:
                        protected["recent"] += 1
                        continue
                except FileNotFoundError:
                    pass
                except OSError:
                    protected["unreadable"] += 1
                    continue
                if box_exists and _has_unread_or_unreadable_envelope(box_dir, ts):
                    protected["unread_envelope"] += 1
                    continue
                to_prune.append((addr, public, key_snap))
                pruned_by_rt[rt] += 1

            notices_dir_fd, stale_notices = _stale_start_notices(bus.root, cutoff)
            pruned_notices = len(stale_notices)

            if not dry_run:
                if to_prune:
                    remaining = dict(peers)
                    removed_snaps: dict[str, _FileSnapshot] = {}
                    for addr, _public, key_snap in to_prune:
                        remaining.pop(addr, None)
                        if key_snap is not None:
                            removed_snaps[key_snap[0]] = key_snap
                    write_private_text(bus.registry, json.dumps(remaining, sort_keys=True))
                    if bus_dir_fd is not None:
                        still_used = {v for v in remaining.values() if isinstance(v, str)}
                        for pub, snap in removed_snaps.items():
                            if pub not in still_used:
                                _unlink_verified_snapshot(bus_dir_fd, snap, cutoff)
                pruned_notices = 0
                if notices_dir_fd is not None:
                    for snap in stale_notices:
                        if _unlink_verified_snapshot(notices_dir_fd, snap, cutoff):
                            pruned_notices += 1
        finally:
            if notices_dir_fd is not None:
                os.close(notices_dir_fd)
            if bus_dir_fd is not None:
                os.close(bus_dir_fd)

        return {
            "dry_run": bool(dry_run),
            "older_than_days": older_than_days,
            "pruned_peers_count": len(to_prune),
            "pruned_peers_by_runtime": dict(sorted(pruned_by_rt.items())),
            "kept_peers_count": len(peers) - len(to_prune),
            "pruned_start_notices_count": pruned_notices,
            "protected_counts": dict(sorted(protected.items())),
        }
