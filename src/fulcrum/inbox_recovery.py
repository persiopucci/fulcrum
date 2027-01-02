"""Signed inbox recovery with bounded skip caches and Codex conflict guards."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fulcrum.codex_cutover import validate_canonical_bus_db
from fulcrum.codex_guard import (
    CODEX_GUARD_REASONS,
    CodexTargetKind,
    classify_codex_target,
    freeze_codex_conflict_conn,
    is_wake_state_corrupt,
    local_wake_claimed_ids_ro,
)
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import DispatchTarget
from fulcrum.events_revalidate import WAKE_RECEIPT_ROUTES
from fulcrum.notify_history import read_notify_history, retain_legacy_rows
from fulcrum.notify_verify import read_envelope

MAX_SKIP_CACHE_ENTRIES = 8192
SAFETY_RESCAN_SECONDS = 1800.0
SkipCacheKey = tuple[int, int, int, int, tuple[int, int, int, int] | None, str]
SkipCacheEntry = tuple[SkipCacheKey, float, float | None]


def _put_skip_cache(
    cache: dict[str, SkipCacheEntry],
    key: str,
    val: SkipCacheEntry,
) -> None:
    if key in cache:
        cache.pop(key, None)
    else:
        while len(cache) >= MAX_SKIP_CACHE_ENTRIES:
            cache.pop(next(iter(cache)), None)
    cache[key] = val


def _ack_fingerprint(bus_root: Path, rt: str, sid: str, mid: str) -> tuple[int, int, int, int] | None:
    try:
        st = (bus_root / "acks" / rt / sid / f"{mid}.json").stat()
        return (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
    except FileNotFoundError:
        return ()  # type: ignore[return-value]
    except OSError:
        return None


def _wake_dispatch_fingerprint(path: Path) -> tuple[bool, tuple[int, int, int, int, int] | None]:
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return True, None
    except OSError:
        return False, None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        return False, None
    return True, (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)


def recover_signed_inbox(
    bus: Any,
    disp: EventDispatcher,
    *,
    now: float | None = None,
    skip_cache: dict[str, Any] | None = None,
    meta_cache: dict[str, Any] | None = None,
    codex_classifier: Callable[[str], str] | None = None,
) -> int:
    """Reconcile any unread signed bus.v1 envelopes on disk not yet recorded in dispatch.sqlite3."""
    from fulcrum.broker_events import route_for_runtime_address
    from fulcrum.bus import InvalidSignature, verify_delivery

    validate_canonical_bus_db(bus.root, disp.db_path)
    ts = time.time() if now is None else float(now)
    now_mono = time.monotonic()
    inbox_dir: Path = bus.layout.inbox_dir
    history = read_notify_history(bus.root, cache=meta_cache)
    assert disp.conn is not None
    retain_legacy_rows(disp.conn, disp._lock, history)
    if not inbox_dir.is_dir():
        return 0
    peers = bus.peers()
    peers_digest = hashlib.sha256(
        json.dumps(sorted(peers.items()), separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    gemini_root = bus.layout.home / ".gemini"
    effective_clf = codex_classifier if codex_classifier is not None else getattr(disp, "_codex_classifier", None)
    effective_policy = str(getattr(disp, "_codex_policy", "strict"))
    has_remote = disp.has_remote_submitter()
    wake_path = bus.root / "wake-dispatch.json"
    wake_cacheable = False
    wake_fp: tuple[int, int, int, int, int] | None = None
    claimed_local: set[tuple[str, str]] | None = None
    if meta_cache is not None:
        wake_cacheable, wake_fp = _wake_dispatch_fingerprint(wake_path)
        if wake_cacheable and meta_cache.get("wake_dispatch_fp") == wake_fp:
            cached_wake = meta_cache.get("wake_dispatch_val")
            if isinstance(cached_wake, set) and not is_wake_state_corrupt(cached_wake):
                claimed_local = cached_wake
    if claimed_local is None:
        claimed_local = local_wake_claimed_ids_ro(wake_path)
        if meta_cache is not None and wake_cacheable and not is_wake_state_corrupt(claimed_local):
            meta_cache["wake_dispatch_fp"] = wake_fp
            meta_cache["wake_dispatch_val"] = claimed_local
    corrupt_wake = is_wake_state_corrupt(claimed_local)
    codex_kind_by_addr: dict[str, CodexTargetKind] = {}
    with disp._lock:
        assert disp.conn is not None
        known_rows = {
            (str(r[0]), str(r[1])): (str(r[2]), str(r[3]), str(r[4]))
            for r in disp.conn.execute(
                "SELECT message_id, recipient, route, state, outcome_reason FROM dispatches WHERE event_type = 'wake'"
            )
        }
    route_modes = disp.route_modes()
    seen_paths: set[str] | None = set() if skip_cache is not None else None
    recovered = 0
    try:
        rt_entries = sorted(os.scandir(inbox_dir), key=lambda e: e.name)
    except OSError:
        return 0
    for rt_entry in rt_entries:
        try:
            if rt_entry.is_symlink() or not rt_entry.is_dir(follow_symlinks=False):
                continue
            box_entries = sorted(os.scandir(rt_entry.path), key=lambda e: e.name)
        except OSError:
            continue
        for box_entry in box_entries:
            try:
                if box_entry.is_symlink() or not box_entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            addr = f"{rt_entry.name}:{box_entry.name}"
            peer_key = peers.get(addr)
            if not peer_key:
                continue
            try:
                file_entries = list(os.scandir(box_entry.path))
            except OSError:
                continue
            for env_entry in file_entries:
                if not env_entry.name.endswith(".json"):
                    continue
                try:
                    if env_entry.is_symlink() or not env_entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                mid = env_entry.name[:-5]
                known_entry = known_rows.get((mid, addr))
                if known_entry is not None:
                    # Check pre-effect Codex conflicts (including durable_no_submitter) on known rows.
                    if addr.startswith("codex:") and known_entry[1] in ("persisted", "queued") and known_entry[2] in (
                        "", "pre_send_failed", "unavailable", "legacy_owned", "durable_no_submitter",
                    ):
                        if corrupt_wake:
                            assert disp.conn is not None
                            freeze_codex_conflict_conn(disp.conn, disp._lock, mid, addr)
                        else:
                            if addr not in codex_kind_by_addr:
                                codex_kind_by_addr[addr] = classify_codex_target(addr, codex_classifier=effective_clf)
                            k_known = codex_kind_by_addr[addr]
                            remote = known_entry[0] == "codex_remote"
                            runnable = known_entry[2] in ("", "pre_send_failed", "unavailable")
                            conflict = (
                                k_known == "ambiguous"
                                or (k_known == "local" and remote)
                                or (k_known == "durable" and not remote)
                                or (remote and (mid, addr) in claimed_local)
                                or (remote and runnable and (
                                    (k_known == "unknown" and effective_policy == "strict")
                                    or (k_known == "durable" and not has_remote)
                                ))
                            )
                            if conflict:
                                freeze_codex_conflict_conn(disp.conn, disp._lock, mid, addr)
                    continue
                env_path_str = env_entry.path
                try:
                    st = env_entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                ack_fp = _ack_fingerprint(bus.root, rt_entry.name, box_entry.name, mid)
                cache_key: SkipCacheKey = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino, ack_fp, peers_digest)
                if skip_cache is not None:
                    assert seen_paths is not None
                    seen_paths.add(env_path_str)
                    cached = skip_cache.get(env_path_str)
                    if cached is not None:
                        c_key, c_mono, c_wall = cached
                        wall_ok = c_wall is None or ts >= c_wall
                        if c_key == cache_key and (now_mono - c_mono) < SAFETY_RESCAN_SECONDS and wall_ok:
                            skip_cache.pop(env_path_str, None)
                            skip_cache[env_path_str] = cached
                            continue
                try:
                    raw = read_envelope(inbox_dir, Path(env_path_str))
                except (ValueError, RecursionError):
                    if skip_cache is not None:
                        _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                    continue
                except OSError:
                    continue
                try:
                    frame = verify_delivery(raw, addr, mid, peers)
                except (ValueError, KeyError, TypeError, OverflowError, RecursionError, InvalidSignature):
                    if skip_cache is not None:
                        _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                    continue
                if frame.get("recipient_identity") != peer_key:
                    if skip_cache is not None:
                        _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                    continue
                if float(frame["expires_at_epoch"]) <= ts:
                    if skip_cache is not None:
                        _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, ts))
                    continue
                if raw.get("acked"):
                    if skip_cache is not None:
                        _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                    continue
                if frame.get("ack_policy") == "signed-v1" and bus.acknowledgment(addr, addr, mid):
                    if skip_cache is not None and ack_fp is not None and len(ack_fp) == 4:
                        ack_fp_after = _ack_fingerprint(bus.root, rt_entry.name, box_entry.name, mid)
                        if ack_fp_after == ack_fp:
                            _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                    continue
                guard_reason: str | None = None
                is_tentative_unknown = False
                if addr.startswith("codex:"):
                    if corrupt_wake:
                        route = "codex_remote"
                        guard_reason = "codex_target_ambiguous"
                    else:
                        if addr not in codex_kind_by_addr:
                            codex_kind_by_addr[addr] = classify_codex_target(addr, codex_classifier=effective_clf)
                        kind = codex_kind_by_addr[addr]
                        if kind == "unknown" and effective_policy == "transition_observe" and route_modes.get("codex_local", "legacy") in ("legacy", "observe"):
                            route = "codex_local"
                            is_tentative_unknown = True
                            if (mid, addr) in claimed_local:
                                guard_reason = "legacy_owned"
                        else:
                            route = "codex_local" if kind == "local" else "codex_remote"
                            if (mid, addr) in claimed_local:
                                guard_reason = "codex_target_ambiguous" if kind != "local" else "legacy_owned"
                            elif kind in ("unknown", "ambiguous"):
                                guard_reason = CODEX_GUARD_REASONS[kind]
                            elif kind == "durable" and not has_remote:
                                guard_reason = "durable_no_submitter"
                else:
                    try:
                        route = route_for_runtime_address(addr, gemini_root=gemini_root)
                    except ValueError:
                        if skip_cache is not None:
                            _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                        continue
                    if route in WAKE_RECEIPT_ROUTES and (corrupt_wake or (mid, addr) in claimed_local):
                        guard_reason = "legacy_owned"
                if guard_reason is None and history.holds(mid, route):
                    guard_reason = "legacy_owned"
                policy = str(frame.get("notification_policy") or "queue")
                is_reply = bool(frame.get("in_reply_to"))
                target = DispatchTarget(
                    message_id=mid,
                    recipient=addr,
                    route=route,
                    event_type="wake",
                    sender=str(frame["from"]["address"]),
                    correlation_id=str(frame["correlation_id"]),
                    hop=int(frame.get("hop") or 1),
                    created_at_epoch=float(frame["created_at_epoch"]),
                    expires_at_epoch=float(frame["expires_at_epoch"]),
                )
                disp.persist_intent_resolved(
                    target,
                    expect_reply=(not is_reply) and (policy == "wake"),
                    is_receipt=(policy != "wake"),
                    is_terminal_reply=False,
                    signal=(guard_reason is None),
                    now=ts,
                    outcome_reason_override=guard_reason,
                    authoritative_route=(not is_tentative_unknown),
                )
                if skip_cache is not None:
                    skip_cache.pop(env_path_str, None)
                recovered += 1
    if skip_cache is not None and seen_paths is not None:
        for stale_key in [k for k in skip_cache if k not in seen_paths]:
            skip_cache.pop(stale_key, None)
    return recovered
