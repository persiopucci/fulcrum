"""AF_UNIX bridge between the Fulcrum broker/notifier and v0.3.0 event dispatch."""

from __future__ import annotations

import json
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
from fulcrum.codex_host import resolve_codex_policy
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import VALID_ROUTES, DispatchTarget
from fulcrum.inbox_recovery import (
    MAX_SKIP_CACHE_ENTRIES,
    SAFETY_RESCAN_SECONDS,
    recover_signed_inbox,
)

EVENTS_WAKE_SOCKET = "events-wake.sock"
TRIAGE_FEED_SOCKET = "triage-feed.sock"
_PROTECTED_STATES: frozenset[str] = frozenset({"attempting", "adapter_accepted", "native_started", "acked", "replied"})
_PROTECTED_LEASES: frozenset[str] = frozenset({
    "legacy:inflight", "legacy:accepted", "legacy:uncertain",
    "notify:inflight", "notify:accepted", "notify:uncertain",
})
_SETTLED_REASONS: frozenset[str] = frozenset({
    "refused", "max_attempts", "uncertain", "uncertain_exhausted",
    "suppressed_silent", "max_hops", "expired", "revoked",
})


def _is_settled_or_active(state: str, reason: str, lease: str) -> bool:
    return state in _PROTECTED_STATES or lease in _PROTECTED_LEASES or reason in _SETTLED_REASONS


def _read_wake_row_ro(db_path: Path, message_id: str, recipient: str) -> tuple[str, str, str, str] | None:
    if not db_path.exists() or db_path.stat().st_size == 0:
        return None
    conn = _connect_ro(db_path)
    try:
        row = conn.execute(
            "SELECT route, state, outcome_reason, lease_owner FROM dispatches "
            "WHERE message_id = ? AND recipient = ? AND event_type = 'wake'",
            (message_id, recipient),
        ).fetchone()
        return (str(row[0]), str(row[1]), str(row[2]), str(row[3])) if row is not None else None
    finally:
        conn.close()

__all__ = [
    "CODEX_GUARD_REASONS",
    "CodexTargetKind",
    "DeliveryDecision",
    "EVENTS_WAKE_SOCKET",
    "FROZEN_CODEX_REASONS",
    "TRIAGE_FEED_SOCKET",
    "MAX_SKIP_CACHE_ENTRIES",
    "SAFETY_RESCAN_SECONDS",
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
    codex_policy: str = "strict",
) -> str:
    """Resolve canonical Fulcrum event route from a recipient session address."""
    if ":" not in address:
        raise ValueError(f"Invalid session address {address!r}")
    runtime, _, sid = address.partition(":")
    runtime = runtime.strip().lower()
    if runtime == "codex":
        kind = classify_codex_target(address, codex_classifier=codex_classifier)
        if kind == "local" or (kind == "unknown" and codex_policy == "transition_observe"):
            return "codex_local"
        return "codex_remote"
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
        codex_policy: str | None = None,
        remote_submitter_ready: Callable[[], bool] | bool | None = None,
    ) -> None:
        self.bus = bus
        self.db_path: Path = bus.root / "dispatch.sqlite3"
        self.gemini_root: Path = bus.layout.home / ".gemini"
        self.codex_classifier = codex_classifier
        self.codex_policy = (
            ("strict" if codex_policy not in ("transition_observe", "strict") else codex_policy)
            if codex_policy is not None
            else ("strict" if codex_classifier is not None else resolve_codex_policy(bus.layout))
        )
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
                    codex_policy=self.codex_policy,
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
                codex_policy=self.codex_policy,
            )
            if should_freeze:
                if not self.freeze_conflict(message_id, target):
                    fresh = _read_wake_row_ro(self.db_path, message_id, target)
                    if fresh is not None:
                        if fresh[2] in FROZEN_CODEX_REASONS:
                            f_kind: CodexTargetKind = (
                                "unknown" if fresh[2] == "codex_target_unknown"
                                else ("durable" if fresh[2] == "durable_no_submitter" else "ambiguous")
                            )
                            return DeliveryDecision(
                                message_id, target, fresh[0], modes.get(fresh[0], "legacy"), f_kind, fresh[2], self.codex_policy
                            )
                        if handled or _is_settled_or_active(fresh[1], fresh[2], fresh[3]):
                            return DeliveryDecision(
                                message_id, target, fresh[0], modes.get(fresh[0], "legacy"),
                                "local" if fresh[0] == "codex_local" else "durable", "events-handled", self.codex_policy,
                            )
            elif decision.guard_reason == "codex_target_ambiguous":
                cur_row = _read_wake_row_ro(self.db_path, message_id, target)
                if cur_row is not None and cur_row[2] not in FROZEN_CODEX_REASONS and (
                    handled or _is_settled_or_active(cur_row[1], cur_row[2], cur_row[3])
                ):
                    return DeliveryDecision(
                        message_id, target, cur_row[0], modes.get(cur_row[0], "legacy"),
                        "local" if cur_row[0] == "codex_local" else "durable", "events-handled", self.codex_policy,
                    )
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
                codex_policy=self.codex_policy,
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
                codex_policy=self.codex_policy,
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
        is_tentative_unknown = (
            recipient.startswith("codex:") and decision.codex_kind == "unknown" and decision.guard_reason is None
        )
        eff_route, eff_state, eff_reason, eff_lease = disp.persist_intent_resolved(
            target,
            event_type="wake",
            expect_reply=expect_reply,
            is_receipt=(notification_policy != "wake"),
            is_terminal_reply=False,
            source_type="bus.v1",
            signal=(persist_guard is None),
            now=created_at_epoch,
            outcome_reason_override=persist_guard,
            authoritative_route=(not is_tentative_unknown),
        )
        if conflict_with_existing:
            if self.freeze_conflict(message_id, recipient):
                eff_reason = "codex_target_ambiguous"
            else:
                cur_rec = disp.get_record(message_id, recipient)
                if cur_rec is not None:
                    eff_route = str(cur_rec["route"])
                    eff_state = str(cur_rec["state"])
                    eff_reason = str(cur_rec["outcome_reason"])
                    eff_lease = str(cur_rec["lease_owner"])
        is_already_active = _is_settled_or_active(eff_state, eff_reason, eff_lease)
        if recipient.startswith("codex:") and (
            eff_route != decision.route
            or eff_reason in FROZEN_CODEX_REASONS
            or (is_already_active and decision.guard_reason == "codex_target_ambiguous")
        ):
            if eff_reason in FROZEN_CODEX_REASONS:
                eff_kind: CodexTargetKind = (
                    "unknown"
                    if eff_reason == "codex_target_unknown"
                    else ("durable" if eff_reason == "durable_no_submitter" else "ambiguous")
                )
                eff_guard: str | None = eff_reason
            elif is_already_active:
                eff_kind = "local" if eff_route == "codex_local" else "durable"
                eff_guard = "events-handled"
            elif is_tentative_unknown and eff_route != decision.route:
                eff_kind = "unknown"
                eff_guard = "codex_target_unknown"
            else:
                eff_kind = "ambiguous"
                eff_guard = decision.guard_reason if eff_route == decision.route else "codex_target_ambiguous"
            decision = DeliveryDecision(
                message_id, recipient, eff_route, modes.get(eff_route, "legacy"), eff_kind, eff_guard, self.codex_policy
            )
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
