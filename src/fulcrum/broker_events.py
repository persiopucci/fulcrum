"""AF_UNIX bridge between the Fulcrum broker/notifier and v0.3.0 event dispatch."""

from __future__ import annotations

import hashlib
import json
import os
import socket
import threading
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from fulcrum.codex_guard import (
    CODEX_GUARD_REASONS,
    CodexTargetKind,
    DeliveryDecision,
    FROZEN_CODEX_REASONS,
    classify_codex_target,
    connect_ro as _connect_ro,
    freeze_codex_conflict_conn,
    freeze_codex_conflict_db,
    is_claimed_local,
    is_wake_state_corrupt,
    local_wake_claimed_ids_ro,
    persisted_codex_routes_ro,
    resolve_codex_decision,
)
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import VALID_ROUTES, DispatchTarget

EVENTS_WAKE_SOCKET = "events-wake.sock"
TRIAGE_FEED_SOCKET = "triage-feed.sock"

__all__ = [
    "CODEX_GUARD_REASONS",
    "CodexTargetKind",
    "DeliveryDecision",
    "EVENTS_WAKE_SOCKET",
    "FROZEN_CODEX_REASONS",
    "TRIAGE_FEED_SOCKET",
    "BrokerEventsBridge",
    "classify_codex_target",
    "emit_triage_datagram",
    "event_handled_message_ids_ro",
    "freeze_codex_conflict_conn",
    "freeze_codex_conflict_db",
    "is_claimed_local",
    "is_wake_state_corrupt",
    "local_wake_claimed_ids_ro",
    "persisted_codex_routes_ro",
    "pulse_wake_socket",
    "read_route_modes_ro",
    "recover_signed_inbox",
    "route_for_runtime_address",
]


def pulse_wake_socket(bus_root: Path, *, dgram_sock: socket.socket | None = None) -> None:
    """Send a best-effort non-blocking wakeup byte to the event worker AF_UNIX datagram socket."""
    sock_path = bus_root / EVENTS_WAKE_SOCKET
    if not sock_path.is_socket():
        return
    try:
        if dgram_sock is not None:
            dgram_sock.sendto(b"w", str(sock_path))
            return
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.sendto(b"w", str(sock_path))
    except OSError:
        pass


def emit_triage_datagram(
    bus_root: Path,
    payload: dict[str, Any],
    *,
    dgram_sock: socket.socket | None = None,
) -> bool:
    """Best-effort non-blocking metadata tap to out-of-process triage (no-op unless active)."""
    sock_path = bus_root / TRIAGE_FEED_SOCKET
    if not sock_path.is_socket():
        return False
    try:
        raw = json.dumps(payload, separators=(",", ":"), allow_nan=False).encode("utf-8")
        if len(raw) > 8192:
            return False
        if dgram_sock is not None:
            dgram_sock.sendto(raw, str(sock_path))
            return True
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.setblocking(False)
            sock.sendto(raw, str(sock_path))
            return True
    except (OSError, TypeError, ValueError):
        return False


def route_for_runtime_address(
    address: str,
    *,
    gemini_root: Path | None = None,
    codex_classifier: Callable[[str], str] | None = None,
) -> str:
    """Resolve canonical Fulcrum event route from a recipient session address."""
    if ":" not in address:
        raise ValueError(f"Invalid session address {address!r}")
    runtime, _, sid = address.partition(":")
    runtime = runtime.strip().lower()
    if runtime == "codex":
        return "codex_local" if classify_codex_target(address, codex_classifier=codex_classifier) == "local" else "codex_remote"
    if runtime == "agy":
        root = gemini_root if gemini_root is not None else (Path.home() / ".gemini")
        cli_db = root / "antigravity-cli" / "conversations" / f"{sid}.db"
        gui_db = root / "antigravity" / "conversations" / f"{sid}.db"
        if sid and cli_db.is_file() and not gui_db.is_file():
            return "agy_cli"
        return "agy_gui"
    if runtime == "grok":
        return "grok"
    if runtime == "muse":
        if address != "muse:mewie":
            raise ValueError(f"Unsupported muse address {address!r}")
        return "muse_mewie"
    raise ValueError(f"Unsupported runtime {runtime!r}")


def read_route_modes_ro(db_path: Path) -> dict[str, str]:
    """Read route modes read-only; raise on live DB errors instead of failing open to legacy."""
    modes = {route: "legacy" for route in VALID_ROUTES}
    if not db_path.exists() or db_path.stat().st_size == 0:
        return modes
    conn = _connect_ro(db_path)
    try:
        for row in conn.execute("SELECT route, mode FROM routes"):
            route_name = str(row[0])
            mode_val = str(row[1])
            if route_name in modes and mode_val in ("legacy", "observe", "active"):
                modes[route_name] = mode_val
    finally:
        conn.close()
    return modes


def event_handled_message_ids_ro(db_path: Path, message_ids: list[str] | set[str]) -> set[str]:
    """Return message IDs already settled or frozen by v0.3.0 event dispatch (never blind-resend)."""
    if not message_ids or not db_path.exists() or db_path.stat().st_size == 0:
        return set()
    ids = [str(m) for m in message_ids if isinstance(m, str) and m]
    if not ids:
        return set()
    conn = _connect_ro(db_path)
    try:
        handled: set[str] = set()
        for start in range(0, len(ids), 200):
            chunk = ids[start : start + 200]
            placeholders = ",".join("?" for _ in chunk)
            sql = (
                f"SELECT message_id FROM dispatches WHERE message_id IN ({placeholders}) "
                "AND (state IN ('attempting', 'adapter_accepted', 'native_started', 'acked', 'replied') "
                "OR outcome_reason IN ('refused', 'max_attempts', 'uncertain', 'uncertain_exhausted', "
                "'suppressed_silent', 'max_hops', 'expired', 'revoked', "
                "'codex_target_unknown', 'codex_target_ambiguous', 'durable_no_submitter'))"
            )
            for row in conn.execute(sql, chunk):
                handled.add(str(row[0]))
        return handled
    finally:
        conn.close()


class BrokerEventsBridge:
    """Records broker deliveries, acks, and replies into dispatch.sqlite3 over WAL."""

    def __init__(
        self,
        bus: Any,
        *,
        codex_classifier: Callable[[str], str] | None = None,
        remote_submitter_ready: Callable[[], bool] | bool | None = None,
    ) -> None:
        self.bus = bus
        self.db_path: Path = bus.root / "dispatch.sqlite3"
        self.gemini_root: Path = bus.layout.home / ".gemini"
        self.codex_classifier = codex_classifier
        self.remote_submitter_ready = remote_submitter_ready
        self._lock = threading.RLock()
        self._disp: EventDispatcher | None = None
        self._dgram_sock: socket.socket | None = None
        self._triage_active: bool = False
        self._triage_checked_at: float = -1.0

    def _get_dgram_sock(self) -> socket.socket:
        with self._lock:
            if self._dgram_sock is None:
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
                sock.setblocking(False)
                self._dgram_sock = sock
            return self._dgram_sock

    def _dispatcher(self) -> EventDispatcher:
        with self._lock:
            if self._disp is None:
                self._disp = EventDispatcher(
                    self.db_path,
                    is_revoked=lambda addr: addr in self.bus.revoked_addresses(),
                    codex_classifier=self.codex_classifier,
                    remote_submitter_ready=self.remote_submitter_ready,
                )
            return self._disp

    def freeze_conflict(self, message_id: str, recipient: str) -> bool:
        disp = self._dispatcher()
        assert disp.conn is not None
        return freeze_codex_conflict_conn(disp.conn, disp._lock, message_id, recipient)

    def resolve_wake_decision(self, target: str, message_id: str) -> DeliveryDecision | None:
        """Resolve a single wake decision from persisted dispatch state and current classifier."""
        if target in ("all", "broadcast"):
            return None
        modes = read_route_modes_ro(self.db_path)
        handled = message_id in event_handled_message_ids_ro(self.db_path, [message_id])
        if target.startswith("codex:"):
            persisted = persisted_codex_routes_ro(self.db_path, [message_id]).get((message_id, target))
            claimed = local_wake_claimed_ids_ro(self.bus.root / "wake-dispatch.json")
            decision, _persist_guard, should_freeze = resolve_codex_decision(
                message_id,
                target,
                persisted=persisted,
                claimed_local=is_claimed_local(claimed, message_id, target),
                codex_classifier=self.codex_classifier,
                modes=modes,
                corrupt_wake_state=is_wake_state_corrupt(claimed),
                has_remote_submitter=self._dispatcher().has_remote_submitter(),
            )
            if should_freeze:
                self.freeze_conflict(message_id, target)
            if decision.guard_reason is None and decision.mode != "active" and handled:
                return DeliveryDecision(message_id, target, decision.route, decision.mode, decision.codex_kind, "events-handled")
            return decision
        try:
            route = route_for_runtime_address(target, gemini_root=self.gemini_root)
        except ValueError:
            return None
        mode = modes.get(route, "legacy")
        guard = "events-handled" if (mode != "active" and handled) else None
        return DeliveryDecision(message_id, target, route, mode, None, guard)

    def close(self) -> None:
        with self._lock:
            if self._dgram_sock is not None:
                try:
                    self._dgram_sock.close()
                except OSError:
                    pass
                self._dgram_sock = None
            if self._disp is not None:
                self._disp.close()
                self._disp = None

    def route_mode(self, target: str) -> str:
        if target in ("all", "broadcast"):
            return "legacy"
        try:
            route = route_for_runtime_address(
                target,
                gemini_root=self.gemini_root,
                codex_classifier=self.codex_classifier,
            )
        except ValueError:
            return "legacy"
        return read_route_modes_ro(self.db_path).get(route, "legacy")

    def on_delivery(
        self,
        sender: str,
        recipient: str,
        message_id: str,
        correlation_id: str,
        hop: int,
        created_at_epoch: float,
        expires_at_epoch: float,
        *,
        notification_policy: str,
        is_reply: bool = False,
        parent_id: str | None = None,
        body: str | None = None,
    ) -> DeliveryDecision | None:
        disp = self._dispatcher()
        modes = disp.route_modes()
        persist_guard: str | None = None
        conflict_with_existing = False
        decision: DeliveryDecision
        if recipient.startswith("codex:"):
            existing_rec = disp.get_record(message_id, recipient)
            persisted = (
                (str(existing_rec["route"]), str(existing_rec["state"]), str(existing_rec["outcome_reason"]))
                if existing_rec is not None
                else None
            )
            claimed = local_wake_claimed_ids_ro(self.bus.root / "wake-dispatch.json")
            decision, persist_guard, conflict_with_existing = resolve_codex_decision(
                message_id,
                recipient,
                persisted=persisted,
                claimed_local=is_claimed_local(claimed, message_id, recipient),
                codex_classifier=self.codex_classifier,
                modes=modes,
                corrupt_wake_state=is_wake_state_corrupt(claimed),
                has_remote_submitter=disp.has_remote_submitter(),
            )
            route = decision.route
        else:
            try:
                route = route_for_runtime_address(recipient, gemini_root=self.gemini_root)
            except ValueError:
                # Non-event runtimes (e.g. claude/gemini/chatgpt) remain inbox-only without failing delivery.
                return None
            decision = DeliveryDecision(message_id, recipient, route, modes.get(route, "legacy"))
        if is_reply and parent_id:
            disp.record_reply(parent_id, sender, at=created_at_epoch)
        expect_reply = (not is_reply) and (notification_policy == "wake")
        target = DispatchTarget(
            message_id=message_id,
            recipient=recipient,
            route=route,
            event_type="wake",
            sender=sender,
            correlation_id=correlation_id,
            hop=int(hop),
            created_at_epoch=float(created_at_epoch),
            expires_at_epoch=float(expires_at_epoch),
        )
        disp.persist_intent(
            target,
            event_type="wake",
            expect_reply=expect_reply,
            is_receipt=(notification_policy != "wake"),
            is_terminal_reply=False,
            source_type="bus.v1",
            signal=(persist_guard is None),
            now=created_at_epoch,
            outcome_reason_override=persist_guard,
        )
        if conflict_with_existing:
            self.freeze_conflict(message_id, recipient)
        dgram_sock = self._get_dgram_sock()
        pulse_wake_socket(self.bus.root, dgram_sock=dgram_sock)
        if body is not None:
            now_mono = time.monotonic()
            if (now_mono - self._triage_checked_at) >= 0.05 or self._triage_checked_at < 0.0:
                self._triage_active = (self.bus.root / TRIAGE_FEED_SOCKET).is_socket()
                self._triage_checked_at = now_mono
            if self._triage_active and not emit_triage_datagram(
                self.bus.root,
                {
                    "message_id": message_id,
                    "correlation_id": correlation_id,
                    "sender": sender,
                    "recipient": recipient,
                    "body": body[:2048],
                    "created_at_epoch": float(created_at_epoch),
                    "expires_at_epoch": float(expires_at_epoch),
                    "hop": int(hop),
                    "awaiting_reply": expect_reply,
                },
                dgram_sock=dgram_sock,
            ):
                self._triage_active = False
        return decision

    def on_ack(self, recipient: str, message_id: str) -> None:
        disp = self._dispatcher()
        disp.record_ack(message_id, recipient)
        pulse_wake_socket(self.bus.root, dgram_sock=self._get_dgram_sock())


MAX_SKIP_CACHE_ENTRIES = 8192
SAFETY_RESCAN_SECONDS = 300.0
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


def recover_signed_inbox(
    bus: Any,
    disp: EventDispatcher,
    *,
    now: float | None = None,
    skip_cache: dict[str, Any] | None = None,
    codex_classifier: Callable[[str], str] | None = None,
) -> int:
    """Reconcile any unread signed bus.v1 envelopes on disk not yet recorded in dispatch.sqlite3."""
    from fulcrum.bus import InvalidSignature, verify_delivery

    ts = time.time() if now is None else float(now)
    now_mono = time.monotonic()
    inbox_dir: Path = bus.layout.inbox_dir
    if not inbox_dir.is_dir():
        return 0
    peers = bus.peers()
    peers_digest = hashlib.sha256(
        json.dumps(sorted(peers.items()), separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    gemini_root = bus.layout.home / ".gemini"
    effective_clf = codex_classifier if codex_classifier is not None else getattr(disp, "_codex_classifier", None)
    has_remote = disp.has_remote_submitter()
    claimed_local = local_wake_claimed_ids_ro(bus.root / "wake-dispatch.json")
    corrupt_wake = is_wake_state_corrupt(claimed_local)
    codex_kind_by_addr: dict[str, CodexTargetKind] = {}
    with disp._lock:
        assert disp.conn is not None
        known = {
            (str(r[0]), str(r[1]))
            for r in disp.conn.execute("SELECT message_id, recipient FROM dispatches WHERE event_type = 'wake'")
        }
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
                if (mid, addr) in known:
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
                    raw_text = Path(env_path_str).read_text(encoding="utf-8")
                except UnicodeError:
                    if skip_cache is not None:
                        _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                    continue
                except OSError:
                    # Transient I/O or permission errors must never be permanently negative-cached.
                    continue
                try:
                    raw = json.loads(raw_text)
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
                        # Cache external-ACK skips only when a present receipt stat matches before and after lookup.
                        ack_fp_after = _ack_fingerprint(bus.root, rt_entry.name, box_entry.name, mid)
                        if ack_fp_after == ack_fp:
                            _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                    continue
                guard_reason: str | None = None
                if addr.startswith("codex:"):
                    if corrupt_wake:
                        route = "codex_remote"
                        guard_reason = "codex_target_ambiguous"
                    elif effective_clf is not None:
                        if addr not in codex_kind_by_addr:
                            codex_kind_by_addr[addr] = classify_codex_target(addr, codex_classifier=effective_clf)
                        kind = codex_kind_by_addr[addr]
                        route = "codex_local" if kind == "local" else "codex_remote"
                        if (mid, addr) in claimed_local:
                            guard_reason = "codex_target_ambiguous" if kind != "local" else "legacy_owned"
                        elif kind in ("unknown", "ambiguous"):
                            guard_reason = CODEX_GUARD_REASONS[kind]
                        elif kind == "durable" and not has_remote:
                            guard_reason = "durable_no_submitter"
                    else:
                        route = "codex_local"
                        if (mid, addr) in claimed_local:
                            guard_reason = "legacy_owned"
                else:
                    try:
                        route = route_for_runtime_address(addr, gemini_root=gemini_root)
                    except ValueError:
                        if skip_cache is not None:
                            _put_skip_cache(skip_cache, env_path_str, (cache_key, now_mono, None))
                        continue
                    if corrupt_wake or (mid, addr) in claimed_local:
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
                disp.persist_intent(
                    target,
                    expect_reply=(not is_reply) and (policy == "wake"),
                    is_receipt=(policy != "wake"),
                    is_terminal_reply=False,
                    signal=(guard_reason is None),
                    now=ts,
                    outcome_reason_override=guard_reason,
                )
                if skip_cache is not None:
                    skip_cache.pop(env_path_str, None)
                recovered += 1
    if skip_cache is not None and seen_paths is not None:
        for stale_key in [k for k in skip_cache if k not in seen_paths]:
            skip_cache.pop(stale_key, None)
    return recovered
