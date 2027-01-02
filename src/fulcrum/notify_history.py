"""Locate the legacy notifier ledger alongside the canonical bus."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fulcrum.codex_guard import _reject_duplicate_keys
from fulcrum.events_store import Tx
from fulcrum.notify_verify import _read_bounded_regular
from fulcrum.storage import StorageLayout


def notify_state_dirs(bus_root: Path) -> tuple[Path, ...]:
    """Include the v0.4.3 default and any explicit override for this installation."""
    state = bus_root.parent
    paths = [state.parent / "fulcrum-notify", state / "notify-state"]
    if state.parts[-3:] == (".local", "state", "fulcrum"):
        paths.append(state.parents[2] / "notify-state")
    if state.name == "state":
        paths.append(state.parent / "notify-state")
    layout = StorageLayout.resolve()
    if state.resolve() == layout.state_dir.resolve():
        if override := os.environ.get("FULCRUM_NOTIFY_STATE_DIR"):
            paths.append(Path(override).expanduser())
        if os.environ.get("XDG_STATE_HOME") and not os.environ.get("FULCRUM_HOME"):
            paths.append(Path(os.environ["XDG_STATE_HOME"]).expanduser() / "fulcrum-notify")
        else:
            paths.append(layout.home / ".local" / "state" / "fulcrum-notify")
    return tuple(dict.fromkeys(paths))


@dataclass(frozen=True)
class NotifyHistory:
    claimed: frozenset[str]
    corrupt: bool = False

    def holds(self, mid: str, route: str) -> bool:
        return route in ("codex_local", "codex_remote", "grok") and (self.corrupt or mid in self.claimed)


def _state_files_fingerprint(bus_root: Path) -> tuple[bool, tuple[tuple[str, tuple[int, int, int, int, int] | None], ...]]:
    entries: list[tuple[str, tuple[int, int, int, int, int] | None]] = []
    for directory in notify_state_dirs(bus_root):
        state_path = directory / "state.json"
        try:
            st = os.lstat(state_path)
        except FileNotFoundError:
            entries.append((str(state_path), None))
            continue
        except OSError:
            return False, ()
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            return False, ()
        entries.append((str(state_path), (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)))
    return True, tuple(entries)


def read_notify_history(bus_root: Path, *, cache: dict[str, Any] | None = None) -> NotifyHistory:
    """Recognize prior effects, including crash markers preceding an ambiguous send."""
    cacheable = False
    fp: tuple[tuple[str, tuple[int, int, int, int, int] | None], ...] = ()
    if cache is not None:
        cacheable, fp = _state_files_fingerprint(bus_root)
        if cacheable and cache.get("notify_history_fp") == fp:
            cached = cache.get("notify_history_val")
            if isinstance(cached, NotifyHistory) and not cached.corrupt:
                return cached
    claimed: set[str] = set()
    for directory in notify_state_dirs(bus_root):
        try:
            data = _read_bounded_regular(directory / "state.json", 16 * 1024 * 1024)
            state = json.loads(data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
            if not isinstance(state, dict) or type(state.get("version")) is not int or state["version"] != 1:
                return NotifyHistory(frozenset(), True)
            for key in ("notified", "done", "failures"):
                entries = state.get(key)
                if not isinstance(entries, dict):
                    return NotifyHistory(frozenset(), True)
                for mid, entry in entries.items():
                    if key == "notified" and isinstance(entry, dict) and entry.get("status") in (
                        "seeded", "logged-only", "skipped", "no-backend",
                    ):
                        continue
                    if key == "failures" and isinstance(entry, dict) and entry.get("status") == "retry":
                        continue
                    claimed.add(mid)
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError):
            return NotifyHistory(frozenset(), True)
    result = NotifyHistory(frozenset(claimed))
    if cache is not None and cacheable and not result.corrupt:
        cache["notify_history_fp"] = fp
        cache["notify_history_val"] = result
    return result


def retain_legacy_rows(conn: sqlite3.Connection, lock: threading.RLock, history: NotifyHistory) -> None:
    """Hold pre-upgrade rows even if the worker starts with an already active route."""
    if not history.claimed and not history.corrupt:
        return
    sql = (
        "UPDATE dispatches SET outcome_reason = 'legacy_owned', next_retry_at = NULL, "
        "ownership_version = ownership_version + 1 WHERE event_type = 'wake' "
        "AND route IN ('codex_local', 'codex_remote', 'grok') AND lease_owner = '' "
        "AND state IN ('persisted', 'queued') AND outcome_reason IN ('', 'pre_send_failed', 'unavailable')"
    )
    with Tx(conn, lock):
        if history.corrupt:
            conn.execute(sql)
            return
        ids = tuple(history.claimed)
        for start in range(0, len(ids), 256):
            batch = ids[start : start + 256]
            slots = ",".join("?" for _ in batch)
            conn.execute(sql + f" AND message_id IN ({slots})", batch)
