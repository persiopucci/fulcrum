"""Isolated regression tests for H-029 Codex target guard (fixtures only)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from fulcrum.broker import Router
from fulcrum.broker_events import (
    event_handled_message_ids_ro,
    recover_signed_inbox,
    route_for_runtime_address,
)
from fulcrum.bus import Bus
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexRemoteAdapter, DispatchTarget
from fulcrum.notify import new_state
from fulcrum.notify_plan import DEFAULTS, plan
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue

LOCAL = "codex:00000000-0000-4000-8000-000000000011"
DURABLE = "codex:00000000-0000-4000-8000-000000000022"
UNKNOWN = "codex:00000000-0000-4000-8000-000000000033"
AMBIGUOUS = "codex:00000000-0000-4000-8000-000000000044"
SENDER = "agy:00000000-0000-4000-8000-000000000099"


def _fixture_classifier(addr: str) -> str:
    table = {
        LOCAL: "local",
        DURABLE: "durable",
        UNKNOWN: "unknown",
        AMBIGUOUS: "ambiguous",
    }
    return table.get(addr, "unknown")


def _setup_bus(tmp_path: Path) -> Bus:
    layout = StorageLayout.resolve(home=tmp_path)
    bus = Bus(layout)
    for addr in (SENDER, LOCAL, DURABLE, UNKNOWN, AMBIGUOUS):
        bus.change(addr)
    return bus


def test_repro_unguarded_nonlocal_codex_hits_local_wake_queue(tmp_path: Path) -> None:
    """Baseline reproduction on unmodified v0.4.1: non-local targets hit local dispatch."""
    bus = _setup_bus(tmp_path)
    local_calls: list[str] = []
    wq = WakeQueue(bus, dispatch=lambda to, _s, mid: (local_calls.append(to) or "session-unresolved"))
    res = bus.send(SENDER, DURABLE, "to durable", "corr-repro-1", ttl=3600, hop=1, broker_wake=True)
    mid = res["delivered"][DURABLE]
    # Without a classifier guard, durable target is routed to codex_local and invokes local queue.
    assert route_for_runtime_address(DURABLE) == "codex_local"
    wq.recover()
    assert local_calls == [DURABLE]
    assert wq.state()[mid]["status"] == "rejected"


@pytest.mark.parametrize("mode", ["legacy", "observe", "active"])
@pytest.mark.parametrize(
    ("target", "expected_route", "expected_wake_status", "expected_outcome_reason"),
    [
        (DURABLE, "codex_remote", "durable_no_submitter", "unavailable"),
        (UNKNOWN, "codex_remote", "codex_target_unknown", "codex_target_unknown"),
        (AMBIGUOUS, "codex_remote", "codex_target_ambiguous", "codex_target_ambiguous"),
    ],
)
def test_nonlocal_codex_guarded_across_delivery_recovery_and_rollback(
    tmp_path: Path,
    mode: str,
    target: str,
    expected_route: str,
    expected_wake_status: str,
    expected_outcome_reason: str,
) -> None:
    bus = _setup_bus(tmp_path)
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []

    def fake_local(to: str, _sender: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    router = Router(bus, codex_classifier=_fixture_classifier)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=_fixture_classifier)

    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={
            "codex_local": CodexRemoteAdapter(),  # must never be called for non-local
            "codex_remote": CodexRemoteAdapter(),  # no authorized submitter
        },
        is_revoked=lambda addr: addr in bus.revoked_addresses(),
    )
    try:
        disp.set_route_mode("codex_local", mode)
        disp.set_route_mode("codex_remote", mode)

        # 1. Classification is authoritative and never routes non-local to codex_local.
        assert route_for_runtime_address(target, codex_classifier=_fixture_classifier) == expected_route

        # 2. Initial delivery via Router persists envelope + dispatch record, zero local calls.
        res = bus.send(SENDER, target, "legit msg", f"corr-{mode}-{target[-2:]}", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][target]
        router.events.on_delivery(
            SENDER,
            target,
            mid,
            f"corr-{mode}-{target[-2:]}",
            1,
            time.time(),
            time.time() + 3600,
            notification_policy="wake",
        )
        out = router._dispatch_wake(
            SENDER,
            target,
            f"corr-{mode}-{target[-2:]}",
            {"notification_policy": "wake", "delivered": {target: mid}},
        )
        assert out["notification"] in ("inbox", "events-queued")
        assert local_calls == []
        assert remote_calls == []
        if mode != "active":
            assert out["wake_status"] == expected_wake_status

        # 3. Restart / recovery passes preserve pending inbox message with zero local dispatch.
        disp.reconcile_startup()
        assert recover_signed_inbox(bus, disp, codex_classifier=_fixture_classifier) == 0
        disp.run_once(worker_id="w1")
        router.wakes.recover()
        assert local_calls == []
        assert remote_calls == []

        rec = disp.get_record(mid, target)
        assert rec is not None
        assert rec["route"] == expected_route
        assert rec["state"] in ("persisted", "queued")
        if mode == "active" or target in (UNKNOWN, AMBIGUOUS):
            assert rec["outcome_reason"] == expected_outcome_reason

        # 4. Rollback active -> legacy must never replay guarded or handled messages to local queue.
        if mode == "active":
            disp.revert_route("codex_remote")
            disp.revert_route("codex_local")
            router.wakes.recover()
            assert local_calls == []
            if target in (UNKNOWN, AMBIGUOUS):
                assert mid in event_handled_message_ids_ro(bus.root / "dispatch.sqlite3", [mid])
    finally:
        disp.close()


def test_provable_local_codex_dispatch_preserved_and_no_duplicate_on_rollback(tmp_path: Path) -> None:
    bus = _setup_bus(tmp_path)
    local_calls: list[str] = []

    def fake_local(_to: str, _s: str, mid: str) -> str:
        local_calls.append(mid)
        return "queue-accepted"

    router = Router(bus, codex_classifier=_fixture_classifier)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=_fixture_classifier)

    # Legacy mode: provably local target dispatches once and does not duplicate on recover.
    assert route_for_runtime_address(LOCAL, codex_classifier=_fixture_classifier) == "codex_local"
    res = bus.send(SENDER, LOCAL, "hello local", "corr-local-1", ttl=3600, hop=1, broker_wake=True)
    mid = res["delivered"][LOCAL]
    out = router._dispatch_wake(
        SENDER,
        LOCAL,
        "corr-local-1",
        {"notification_policy": "wake", "delivered": {LOCAL: mid}},
    )
    assert out["notification"] == "queue-accepted"
    assert local_calls == [mid]
    router.wakes.recover()
    assert local_calls == [mid]

    # Active mode with uncertain/accepted outcome rolled back to legacy must NOT replay to WakeQueue.
    disp = EventDispatcher(bus.root / "dispatch.sqlite3", is_revoked=lambda a: a in bus.revoked_addresses())
    try:
        disp.set_route_mode("codex_local", "active")
        res2 = bus.send(SENDER, LOCAL, "hello active", "corr-local-2", ttl=3600, hop=1, broker_wake=True)
        mid2 = res2["delivered"][LOCAL]
        disp.persist_intent(
            DispatchTarget(
                message_id=mid2,
                recipient=LOCAL,
                route="codex_local",
                event_type="wake",
                sender=SENDER,
                correlation_id="corr-local-2",
                hop=1,
                created_at_epoch=time.time(),
                expires_at_epoch=time.time() + 3600,
            ),
            expect_reply=True,
        )
        disp._adapters["codex_local"] = _TimeoutAdapter()
        disp.run_once(worker_id="w1")
        rec = disp.get_record(mid2, LOCAL)
        assert rec is not None and rec["outcome_reason"] == "uncertain"

        disp.revert_route("codex_local")
        router.wakes.recover()
        assert mid2 not in local_calls
    finally:
        disp.close()


class _TimeoutAdapter:
    route_name = "codex_local"

    def dispatch(self, item: DispatchTarget, batch=None) -> AdapterResult:
        return AdapterResult(outcome="ambiguous_outcome", reason="codex_timeout")

    def probe_status(self, item: DispatchTarget):
        return None


def test_classifier_exception_or_invalid_value_fails_closed(tmp_path: Path) -> None:
    bus = _setup_bus(tmp_path)
    local_calls: list[str] = []

    def boom(_addr: str) -> str:
        raise RuntimeError("host probe down")

    def bogus(_addr: str) -> str:
        return "maybe-local"

    for clf in (boom, bogus):
        assert route_for_runtime_address(LOCAL, codex_classifier=clf) == "codex_remote"
        wq = WakeQueue(bus, dispatch=lambda to, _s, mid: (local_calls.append(mid) or "queue-accepted"), codex_classifier=clf)
        res = bus.send(SENDER, LOCAL, "guarded", f"corr-fc-{clf.__name__}", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][LOCAL]
        status, attempted = wq.attempt(LOCAL, mid)
        assert attempted is False
        assert status == "codex_target_ambiguous"
        assert local_calls == []


def test_notify_plan_skips_broker_owned_and_guards_legacy_nonlocal_codex(tmp_path: Path) -> None:
    bus = _setup_bus(tmp_path)
    state = new_state()
    state["initialized"] = True
    cfg = dict(DEFAULTS, agent_grace_seconds=0, agent_cooldown_seconds=0)
    now = time.time()
    unread = [
        {"to": DURABLE, "message_id": "m-broker", "from": SENDER, "wake_owner": "broker", "created_epoch": now},
        {"to": DURABLE, "message_id": "m-dur", "from": SENDER, "created_epoch": now},
        {"to": UNKNOWN, "message_id": "m-unk", "from": SENDER, "created_epoch": now},
        {"to": AMBIGUOUS, "message_id": "m-amb", "from": SENDER, "created_epoch": now},
        {"to": LOCAL, "message_id": "m-loc", "from": SENDER, "created_epoch": now},
    ]
    decision = plan(unread, state, cfg, now, inbox=bus.layout.inbox_dir, codex_classifier=_fixture_classifier)
    assert list(decision["by_to"].keys()) == [LOCAL]
    assert decision["excluded_by_codex_guard"] == {DURABLE: 1, UNKNOWN: 1, AMBIGUOUS: 1}


def test_single_pass_classification_prevents_local_to_durable_drift(tmp_path: Path) -> None:
    """Classifier is called exactly once per delivery/recovery decision (fixes P2 review finding)."""
    bus = _setup_bus(tmp_path)
    calls = 0

    def local_then_durable(_addr: str) -> str:
        nonlocal calls
        calls += 1
        return "local" if calls == 1 else "durable"

    router = Router(bus, codex_classifier=local_then_durable)
    res1 = bus.send(SENDER, DURABLE, "msg-1", "corr-sp-1", ttl=3600, hop=1, broker_wake=True)
    mid1 = res1["delivered"][DURABLE]
    router.events.on_delivery(SENDER, DURABLE, mid1, "corr-sp-1", 1, time.time(), time.time() + 3600, notification_policy="wake")
    assert calls == 1

    disp = EventDispatcher(bus.root / "dispatch.sqlite3", is_revoked=lambda a: a in bus.revoked_addresses())
    try:
        res2 = bus.send(SENDER, DURABLE, "msg-2", "corr-sp-2", ttl=3600, hop=1, broker_wake=True)
        mid2 = res2["delivered"][DURABLE]
        # Second call returns "durable" -> single classification routes straight to codex_remote.
        assert recover_signed_inbox(bus, disp, codex_classifier=local_then_durable) == 1
        assert calls == 2
        rec2 = disp.get_record(mid2, DURABLE)
        assert rec2 is not None
        assert rec2["route"] == "codex_remote"
    finally:
        disp.close()
