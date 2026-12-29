"""Isolated regression tests for H-029 Codex target guard (fixtures only)."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum.broker import Router
from fulcrum.broker_events import (
    event_handled_message_ids_ro,
    is_wake_state_corrupt,
    local_wake_claimed_ids_ro,
    recover_signed_inbox,
    route_for_runtime_address,
)
from fulcrum.bus import Bus
from fulcrum.codex_guard import read_wake_dispatch_state
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import (
    AdapterResult,
    CodexDesktopAdapter,
    CodexRemoteAdapter,
    DispatchTarget,
    RouteAdapter,
)
from fulcrum.notify import new_state
from fulcrum.notify_plan import DEFAULTS, plan
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import seed_route_mode_sql
from fulcrum.wake import WakeQueue

LOCAL = "codex:00000000-0000-4000-8000-000000000011"
DURABLE = "codex:00000000-0000-4000-8000-000000000022"
UNKNOWN = "codex:00000000-0000-4000-8000-000000000033"
AMBIGUOUS = "codex:00000000-0000-4000-8000-000000000044"
SENDER = "agy:00000000-0000-4000-8000-000000000099"


class _SpyAdapter:
    """Wraps a real RouteAdapter and records every dispatch entry."""

    def __init__(self, inner: RouteAdapter, entries: list[tuple[str, str]]) -> None:
        self._inner = inner
        self.route_name = inner.route_name
        self._entries = entries

    def dispatch(self, item: DispatchTarget, batch: Any = None) -> AdapterResult:
        self._entries.append((item.recipient, item.message_id))
        return self._inner.dispatch(item, batch=batch)

    def probe_status(self, item: DispatchTarget):
        return self._inner.probe_status(item)

    def has_authorized_submitter(self) -> bool:
        fn = getattr(self._inner, "has_authorized_submitter", None)
        return bool(fn()) if callable(fn) else False

    def capabilities(self) -> Any: return self._inner.capabilities()


class _SequenceClassifier:
    """Returns a scripted sequence of classifications (repeating last item when exhausted)."""

    def __init__(self, values: list[str]) -> None:
        self._values = list(values)
        self.calls: list[str] = []

    def __call__(self, addr: str) -> str:
        idx = min(len(self.calls), len(self._values) - 1)
        self.calls.append(addr)
        return self._values[idx]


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


def _wire_spy_adapters(
    disp: EventDispatcher,
    local_calls: list[tuple[str, str]],
    remote_calls: list[tuple[str, str]],
    local_entries: list[tuple[str, str]],
    remote_entries: list[tuple[str, str]],
    *,
    remote_endpoint: str | None = None,
) -> None:
    def _local_submit(item: DispatchTarget) -> AdapterResult:
        local_calls.append((item.recipient, item.message_id))
        return AdapterResult(outcome="accepted", reason="spy_local_accepted")

    def _remote_submit(_endpoint: str, item: DispatchTarget) -> AdapterResult:
        remote_calls.append((item.recipient, item.message_id))
        return AdapterResult(outcome="accepted", reason="spy_remote_accepted")

    local_adapter = CodexDesktopAdapter(submitter=_local_submit)
    remote_adapter = CodexRemoteAdapter(authorized_endpoint=remote_endpoint, submitter=_remote_submit)
    disp._adapters["codex_local"] = _SpyAdapter(local_adapter, local_entries)
    disp._adapters["codex_remote"] = _SpyAdapter(remote_adapter, remote_entries)


def test_repro_unguarded_nonlocal_codex_hits_local_wake_queue(tmp_path: Path) -> None:
    """Baseline reproduction on unmodified v0.4.1: non-local targets hit local dispatch."""
    bus = _setup_bus(tmp_path)
    local_calls: list[str] = []
    wq = WakeQueue(bus, dispatch=lambda to, _s, _mid: (local_calls.append(to) or "session-unresolved"))
    res = bus.send(SENDER, DURABLE, "to durable", "corr-repro-1", ttl=3600, hop=1, broker_wake=True)
    mid = res["delivered"][DURABLE]
    # Strict default fails closed to codex_remote; transition_observe preserves legacy codex_local routing.
    assert route_for_runtime_address(DURABLE) == "codex_remote"
    assert route_for_runtime_address(DURABLE, codex_policy="transition_observe") == "codex_local"
    wq.recover()
    assert local_calls == [DURABLE]
    assert wq.state()[mid]["status"] == "rejected"


@pytest.mark.parametrize("mode", ["legacy", "observe", "active"])
@pytest.mark.parametrize(
    ("target", "expected_route", "expected_wake_status", "expected_outcome_reason"),
    [
        (DURABLE, "codex_remote", "durable_no_submitter", "durable_no_submitter"),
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
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def fake_local(to: str, _sender: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    router = Router(bus, codex_classifier=_fixture_classifier)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=_fixture_classifier)
    disp = router.events._dispatcher()
    _wire_spy_adapters(
        disp,
        local_calls,
        remote_calls,
        local_entries,
        remote_entries,
        remote_endpoint=("https://127.0.0.1:9/authorized" if target in (UNKNOWN, AMBIGUOUS) else None),
    )
    try:
        seed_route_mode_sql(disp, "codex_local", mode)
        seed_route_mode_sql(disp, "codex_remote", mode)

        # 1. Classification is authoritative and never routes non-local to codex_local.
        assert route_for_runtime_address(target, codex_classifier=_fixture_classifier) == expected_route

        # 2. Full Router.route delivery persists envelope + dispatch record, zero local calls.
        corr = f"corr-{mode}-{target[-2:]}"
        out = router.route(SENDER, {"action": "send", "to": target, "body": "legit msg", "correlation": corr, "wake": True})
        mid = out["delivered"][target]
        assert out["notification"] == "inbox"
        assert out["wake_status"] == expected_wake_status
        assert local_calls == []
        assert remote_calls == []
        assert local_entries == []
        assert remote_entries == []

        # 3. Restart / recovery passes preserve pending inbox message with zero local dispatch.
        disp.reconcile_startup()
        assert recover_signed_inbox(bus, disp, codex_classifier=_fixture_classifier) == 0
        disp.run_once(worker_id="w1")
        router.wakes.recover()
        assert local_calls == []
        assert remote_calls == []
        assert local_entries == []
        assert remote_entries == []

        rec = disp.get_record(mid, target)
        assert rec is not None
        assert rec["route"] == expected_route
        assert rec["state"] == "persisted"
        assert rec["outcome_reason"] == expected_outcome_reason

        # 4. Rollback active -> legacy must never replay guarded or handled messages to local queue.
        if mode == "active":
            disp.revert_route("codex_remote")
            disp.revert_route("codex_local")
            router.wakes.recover()
            assert local_calls == []
            assert remote_calls == []
            assert mid in event_handled_message_ids_ro(bus.root / "dispatch.sqlite3", [mid])
    finally:
        router.events.close()


def test_coordinator_repro_conflicting_sequence_full_delivery_and_recovery(tmp_path: Path) -> None:
    """Exact coordinator repro: persisted codex_remote + later local reads hold with zero calls."""
    bus = _setup_bus(tmp_path)
    clf = _SequenceClassifier(["durable", "local", "local", "local"])
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def fake_local(to: str, _sender: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    router = Router(bus, codex_classifier=clf)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=clf)
    disp = router.events._dispatcher()
    _wire_spy_adapters(
        disp,
        local_calls,
        remote_calls,
        local_entries,
        remote_entries,
        remote_endpoint="https://127.0.0.1:9/fake",
    )
    try:
        disp.set_route_mode("codex_local", "observe")
        disp.set_route_mode("codex_remote", "legacy")

        out = router.route(
            SENDER,
            {"action": "send", "to": DURABLE, "body": "repro seq", "correlation": "corr-repro-seq", "wake": True},
        )
        mid = out["delivered"][DURABLE]
        assert len(clf.calls) == 1
        assert out["notification"] == "inbox"
        assert out["wake_status"] == "durable_remote_only"
        assert local_calls == []
        assert remote_calls == []
        assert local_entries == []
        assert remote_entries == []

        # Recovery sees persisted codex_remote vs current local -> freezes ambiguous, zero calls.
        router.wakes.recover()
        disp.run_once(worker_id="w1")
        seed_route_mode_sql(disp, "codex_local", "active")
        seed_route_mode_sql(disp, "codex_remote", "active")
        disp.run_once(worker_id="w1")
        disp.revert_route("codex_remote")
        disp.revert_route("codex_local")
        router.wakes.recover()

        assert local_calls == []
        assert remote_calls == []
        assert local_entries == []
        assert remote_entries == []

        rec = disp.get_record(mid, DURABLE)
        assert rec is not None
        assert rec["route"] == "codex_remote"
        assert rec["state"] == "persisted"
        assert rec["outcome_reason"] == "codex_target_ambiguous"
        assert bus.read(DURABLE, message_id=mid)

        # notify_plan also excludes the frozen conflicting message even if wake_owner is omitted.
        state = new_state()
        state["initialized"] = True
        cfg = dict(DEFAULTS, agent_grace_seconds=0, agent_cooldown_seconds=0)
        planned = plan(
            [{"to": DURABLE, "message_id": mid, "from": SENDER, "created_epoch": time.time()}],
            state,
            cfg,
            time.time(),
            inbox=bus.layout.inbox_dir,
            codex_classifier=clf,
        )
        assert planned["by_to"] == {}
        assert mid in event_handled_message_ids_ro(bus.root / "dispatch.sqlite3", [mid])
    finally:
        router.events.close()


@pytest.mark.parametrize(
    ("target", "sequence", "expected_route"),
    [
        (DURABLE, ["durable", "local", "local", "local"], "codex_remote"),
        (LOCAL, ["local", "durable", "durable", "durable"], "codex_local"),
    ],
)
def test_standalone_dispatch_wake_and_active_worker_freeze_on_conflict(
    tmp_path: Path,
    target: str,
    sequence: list[str],
    expected_route: str,
) -> None:
    bus = _setup_bus(tmp_path)
    clf = _SequenceClassifier(sequence)
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def fake_local(to: str, _sender: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    router = Router(bus, codex_classifier=clf)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=clf)
    disp = router.events._dispatcher()
    _wire_spy_adapters(
        disp,
        local_calls,
        remote_calls,
        local_entries,
        remote_entries,
        remote_endpoint="https://127.0.0.1:9/fake",
    )
    try:
        disp.set_route_mode("codex_local", "observe")
        disp.set_route_mode("codex_remote", "legacy")

        # 1. Standalone two-call split without passing decisions.
        sent1 = bus.send(SENDER, target, "split", f"corr-split-{target[-2:]}", ttl=3600, hop=1, broker_wake=True)
        mid1 = sent1["delivered"][target]
        router.events.on_delivery(
            SENDER, target, mid1, f"corr-split-{target[-2:]}", 1, time.time(), time.time() + 3600, notification_policy="wake"
        )
        out1 = router._dispatch_wake(
            SENDER, target, f"corr-split-{target[-2:]}", {"notification_policy": "wake", "delivered": {target: mid1}}
        )
        assert out1["notification"] == "inbox"
        assert out1["wake_status"] == "codex_target_ambiguous"
        rec1 = disp.get_record(mid1, target)
        assert rec1 is not None and rec1["route"] == expected_route
        assert rec1["state"] == "persisted" and rec1["outcome_reason"] == "codex_target_ambiguous"
        assert local_calls == []
        assert remote_calls == []

        # 2. Active-mode full Router.route followed by EventDispatcher.run_once with flipped classifier.
        clf2 = _SequenceClassifier(sequence)
        router2 = Router(bus, codex_classifier=clf2)
        router2.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=clf2)
        disp2 = router2.events._dispatcher()
        _wire_spy_adapters(
            disp2,
            local_calls,
            remote_calls,
            local_entries,
            remote_entries,
            remote_endpoint="https://127.0.0.1:9/fake",
        )
        try:
            seed_route_mode_sql(disp2, "codex_local", "active")
            seed_route_mode_sql(disp2, "codex_remote", "active")
            out2 = router2.route(
                SENDER,
                {"action": "send", "to": target, "body": "active flip", "correlation": f"corr-act-{target[-2:]}", "wake": True},
            )
            mid2 = out2["delivered"][target]
            # Flip occurs before worker runs; verify_queued_codex_routes freezes row before dispatch.
            clf2.calls.append("flip-seed")
            disp2.run_once(worker_id="w1")
            rec2 = disp2.get_record(mid2, target)
            assert rec2 is not None and rec2["route"] == expected_route
            assert rec2["state"] == "persisted" and rec2["outcome_reason"] == "codex_target_ambiguous"
            assert local_calls == []
            assert remote_calls == []
            assert local_entries == []
            assert remote_entries == []
        finally:
            router2.events.close()
    finally:
        router.events.close()


def test_authorized_durable_active_dispatches_remote_spy_once_and_never_local(tmp_path: Path) -> None:
    """Proves remote_calls spy is genuinely wired for authorized consistent codex_remote."""
    bus = _setup_bus(tmp_path)
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def fake_local(to: str, _sender: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    router = Router(bus, codex_classifier=_fixture_classifier)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=_fixture_classifier)
    disp = router.events._dispatcher()
    _wire_spy_adapters(
        disp,
        local_calls,
        remote_calls,
        local_entries,
        remote_entries,
        remote_endpoint="https://127.0.0.1:9/authorized",
    )
    try:
        disp.set_route_mode("codex_local", "observe")
        seed_route_mode_sql(disp, "codex_remote", "active")
        out = router.route(
            SENDER,
            {"action": "send", "to": DURABLE, "body": "auth remote", "correlation": "corr-rem-ok", "wake": True},
        )
        mid = out["delivered"][DURABLE]
        assert out["notification"] == "events-queued"
        assert disp.run_once(worker_id="w1") == 1
        assert remote_calls == [(DURABLE, mid)]
        assert remote_entries == [(DURABLE, mid)]
        assert local_calls == []
        assert local_entries == []

        disp.revert_route("codex_remote")
        router.wakes.recover()
        assert remote_calls == [(DURABLE, mid)]
        assert local_calls == []
    finally:
        router.events.close()


def test_provable_local_codex_dispatch_preserved_and_no_duplicate_on_rollback(tmp_path: Path) -> None:
    bus = _setup_bus(tmp_path)
    local_calls: list[str] = []

    def fake_local(_to: str, _s: str, mid: str) -> str:
        local_calls.append(mid)
        return "queue-accepted"

    router = Router(bus, codex_classifier=_fixture_classifier)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=_fixture_classifier)
    try:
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
        assert read_wake_dispatch_state(router.wakes.path) is not None
        assert not is_wake_state_corrupt(local_wake_claimed_ids_ro(router.wakes.path))
        router.wakes.recover()
        assert local_calls == [mid]

        # Active mode with uncertain/accepted outcome rolled back to legacy must NOT replay to WakeQueue.
        disp = router.events._dispatcher()
        seed_route_mode_sql(disp, "codex_local", "active")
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
        router.events.close()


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
        wq = WakeQueue(bus, dispatch=lambda _to, _s, mid: (local_calls.append(mid) or "queue-accepted"), codex_classifier=clf)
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
    try:
        res1 = bus.send(SENDER, DURABLE, "msg-1", "corr-sp-1", ttl=3600, hop=1, broker_wake=True)
        mid1 = res1["delivered"][DURABLE]
        router.events.on_delivery(SENDER, DURABLE, mid1, "corr-sp-1", 1, time.time(), time.time() + 3600, notification_policy="wake")
        assert calls == 1

        disp = router.events._dispatcher()
        res2 = bus.send(SENDER, DURABLE, "msg-2", "corr-sp-2", ttl=3600, hop=1, broker_wake=True)
        mid2 = res2["delivered"][DURABLE]
        # Second call returns "durable" -> single classification routes straight to codex_remote.
        assert recover_signed_inbox(bus, disp, codex_classifier=local_then_durable) == 1
        assert calls == 2
        rec2 = disp.get_record(mid2, DURABLE)
        assert rec2 is not None
        assert rec2["route"] == "codex_remote"
    finally:
        router.events.close()


def test_defect1_rollback_and_concurrent_freeze_block_attempt_and_dispatch_wake(tmp_path: Path) -> None:
    bus = _setup_bus(tmp_path)
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def fake_local(to: str, _s: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    router = Router(bus, codex_classifier=_fixture_classifier)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=_fixture_classifier)
    disp = router.events._dispatcher()
    _wire_spy_adapters(
        disp, local_calls, remote_calls, local_entries, remote_entries, remote_endpoint="https://127.0.0.1:9/fake"
    )
    try:
        # (a) active -> accepted -> revert -> direct attempt & standalone _dispatch_wake refuse replay.
        seed_route_mode_sql(disp, "codex_local", "active")
        out = router.route(SENDER, {"action": "send", "to": LOCAL, "body": "once", "correlation": "c-d1a", "wake": True})
        mid = out["delivered"][LOCAL]
        assert disp.run_once(worker_id="w1") == 1
        assert local_calls == [(LOCAL, mid)]
        disp.revert_route("codex_local")
        assert router.wakes.attempt(LOCAL, mid) == ("events-handled", False)
        out_split = router._dispatch_wake(SENDER, LOCAL, "c-d1a", {"notification_policy": "wake", "delivered": {LOCAL: mid}})
        assert out_split["notification"] == "inbox"
        assert out_split["wake_status"] == "events-handled"
        assert local_calls == [(LOCAL, mid)]
        assert remote_calls == []

        # (b) concurrent worker freeze blocks even _trusted_local=True attempt.
        clf_flip = _SequenceClassifier(["local", "durable", "durable"])
        router2 = Router(bus, codex_classifier=clf_flip)
        router2.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=clf_flip)
        disp2 = router2.events._dispatcher()
        _wire_spy_adapters(
            disp2, local_calls, remote_calls, local_entries, remote_entries, remote_endpoint="https://127.0.0.1:9/fake"
        )
        try:
            disp2.set_route_mode("codex_local", "observe")
            disp2.set_route_mode("codex_remote", "legacy")
            sent = bus.send(SENDER, LOCAL, "race", "c-d1b", ttl=3600, hop=1, broker_wake=True)
            mid2 = sent["delivered"][LOCAL]
            router2.events.on_delivery(
                SENDER, LOCAL, mid2, "c-d1b", 1, time.time(), time.time() + 3600, notification_policy="wake"
            )
            disp2.run_once(worker_id="w1")
            rec2 = disp2.get_record(mid2, LOCAL)
            assert rec2 is not None and rec2["outcome_reason"] == "codex_target_ambiguous"
            assert router2.wakes.attempt(LOCAL, mid2, _trusted_local=True) == ("codex_target_ambiguous", False)
            assert local_calls == [(LOCAL, mid)]
            assert remote_calls == []
        finally:
            router2.events.close()
    finally:
        router.events.close()


_VALID_RECEIPT_MID = "00000000-0000-4000-8000-000000000001"


def _valid_receipt_bytes(*, mid: str = _VALID_RECEIPT_MID, drop: tuple[str, ...] = (), **overrides: Any) -> bytes:
    import json

    entry: dict[str, Any] = {
        "to": LOCAL,
        "sender": SENDER,
        "correlation": "c-valid",
        "attempts": 1,
        "attempted_at": 1.0,
        "expires": 4102444800,
        "status": "forwarded",
        "finished_at": 2.0,
    }
    entry.update(overrides)
    for key in drop:
        entry.pop(key, None)
    return json.dumps({mid: entry}).encode("utf-8")


def test_valid_receipt_baseline_accepted(tmp_path: Path) -> None:
    p = tmp_path / "wake-dispatch.json"
    p.write_bytes(_valid_receipt_bytes())
    parsed = read_wake_dispatch_state(p)
    assert parsed is not None and _VALID_RECEIPT_MID in parsed
    assert not is_wake_state_corrupt(local_wake_claimed_ids_ro(p))


@pytest.mark.parametrize("mode", ["legacy", "observe", "active"])
@pytest.mark.parametrize(
    "corrupt_bytes",
    [
        b"{bad",
        b"[]",
        b'{"m": null}',
        b'{"m": {"to": "codex:test"}}',
        b'{"m": {"to": "codex:test", "expires": 4102444800, "status": "forwarded"}}',
        b'{"m": "\xc3',
        b"{" * 2000,
        _valid_receipt_bytes(expires=10**400),
        _valid_receipt_bytes(expires=-1),
        _valid_receipt_bytes(expires=float("nan")),
        _valid_receipt_bytes(attempted_at=10**400),
        _valid_receipt_bytes(finished_at=10**400),
        _valid_receipt_bytes(status="retry", due=10**400),
        _valid_receipt_bytes(ack_checked_at=10**400),
        _valid_receipt_bytes(unconfirmed_at=10**400),
        _valid_receipt_bytes(attempts=10**400),
        _valid_receipt_bytes(status="forwarded", drop=("finished_at",)),
        _valid_receipt_bytes(status="rejected", drop=("finished_at",)),
        _valid_receipt_bytes(status="retry", drop=("due",)),
        _valid_receipt_bytes(status="bogus"),
        _valid_receipt_bytes(to="corrupt-no-colon"),
        _valid_receipt_bytes(sender="human:ppucci"),
        _valid_receipt_bytes(mid="not-a-uuid"),
        _valid_receipt_bytes(unexpected=1),
    ],
)
def test_defect2_corrupt_wake_state_fails_closed_without_crash(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str, corrupt_bytes: bytes) -> None:
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    bus = _setup_bus(tmp_path)
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def fake_local(to: str, _s: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    wake_state = bus.root / "wake-dispatch.json"

    router = Router(bus, codex_classifier=_fixture_classifier)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=_fixture_classifier)
    disp = router.events._dispatcher()
    _wire_spy_adapters(
        disp, local_calls, remote_calls, local_entries, remote_entries, remote_endpoint="https://127.0.0.1:9/fake"
    )
    try:
        seed_route_mode_sql(disp, "codex_local", mode)
        seed_route_mode_sql(disp, "codex_remote", mode)
        wake_state.write_bytes(corrupt_bytes)
        if mode == "active":
            with pytest.raises(ValueError, match="corrupt"):
                disp.set_route_mode("codex_local", "active")
            assert wake_state.read_bytes() == corrupt_bytes
        out = router.route(SENDER, {"action": "send", "to": LOCAL, "body": "corrupt", "correlation": "c-d2c", "wake": True})
        mid = out["delivered"][LOCAL]
        assert out["notification"] == "inbox"
        assert out["wake_status"] == "codex_target_ambiguous"
        sent2 = bus.send(SENDER, LOCAL, "recover-corrupt", "c-d2c-rec", ttl=3600, hop=1, broker_wake=True)
        mid2 = sent2["delivered"][LOCAL]
        router.wakes.recover()
        recover_signed_inbox(bus, disp)
        disp.run_once(worker_id="w1")
        assert wake_state.read_bytes() == corrupt_bytes
        assert bus.read(LOCAL, message_id=mid)
        assert bus.read(LOCAL, message_id=mid2)
        rec = disp.get_record(mid, LOCAL)
        rec2 = disp.get_record(mid2, LOCAL)
        assert rec is not None and rec["outcome_reason"] == "codex_target_ambiguous"
        assert rec2 is not None and rec2["outcome_reason"] == "codex_target_ambiguous"
        state = new_state()
        state["initialized"] = True
        cfg = dict(DEFAULTS, agent_grace_seconds=0, agent_cooldown_seconds=0)
        planned = plan(
            [{"to": LOCAL, "message_id": mid, "from": SENDER, "created_epoch": time.time()}],
            state,
            cfg,
            time.time(),
            inbox=bus.layout.inbox_dir,
            codex_classifier=_fixture_classifier,
        )
        assert planned["by_to"] == {}
        assert local_calls == []
        assert remote_calls == []
        assert local_entries == []
        assert remote_entries == []
    finally:
        router.events.close()


def test_defect2_legacy_to_active_promotion_and_inherited_classifier(tmp_path: Path, monkeypatch: Any) -> None:
    from tests._codex_test_helpers import configure_strict_codex_readiness
    bus = _setup_bus(tmp_path)
    src = configure_strict_codex_readiness(bus.layout, monkeypatch, local_addrs=[LOCAL], durable_addrs=[DURABLE])
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def fake_local(to: str, _s: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    wq = WakeQueue(bus, dispatch=fake_local, codex_classifier=_fixture_classifier)
    sent_loc = bus.send(SENDER, LOCAL, "legacy first", "c-d2-loc", ttl=3600, hop=1, broker_wake=True)
    mid_loc = sent_loc["delivered"][LOCAL]
    wq.recover()
    assert local_calls == [(LOCAL, mid_loc)]

    sent_dur = bus.send(SENDER, DURABLE, "dur unread", "c-d2-dur", ttl=3600, hop=1, broker_wake=True)
    mid_dur = sent_dur["delivered"][DURABLE]

    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3", is_revoked=lambda a: a in bus.revoked_addresses(),
        layout=bus.layout, host_source=src, codex_policy="strict",
    )
    _wire_spy_adapters(disp, local_calls, remote_calls, local_entries, remote_entries, remote_endpoint="https://127.0.0.1:9/fake")
    try:
        disp.set_route_mode("codex_local", "active")
        disp.set_route_mode("codex_remote", "legacy")
        # Omit codex_classifier= so recover_signed_inbox inherits disp._codex_classifier.
        # mid_loc was already persisted atomically as legacy_owned by WakeQueue before dispatch.
        assert recover_signed_inbox(bus, disp) == 1
        disp.run_once(worker_id="w1")
        rec_loc = disp.get_record(mid_loc, LOCAL)
        rec_dur = disp.get_record(mid_dur, DURABLE)
        assert rec_loc is not None and rec_loc["outcome_reason"] == "legacy_owned"
        assert rec_loc["lease_owner"] == "legacy:accepted"
        assert rec_dur is not None and rec_dur["route"] == "codex_remote"
        assert local_calls == [(LOCAL, mid_loc)]
        assert remote_calls == []
    finally:
        disp.close()


def test_defect3_rearm_locked_freezes_dispatch_row_on_conflict(tmp_path: Path) -> None:
    bus = _setup_bus(tmp_path)
    clf = _SequenceClassifier(["local", "durable", "durable"])
    local_calls: list[tuple[str, str]] = []

    def reject_local(to: str, _s: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "session-unresolved"

    router = Router(bus, codex_classifier=clf)
    router.wakes = WakeQueue(bus, dispatch=reject_local, codex_classifier=clf)
    disp = router.events._dispatcher()
    try:
        disp.set_route_mode("codex_local", "observe")
        disp.set_route_mode("codex_remote", "legacy")
        out = router.route(SENDER, {"action": "send", "to": LOCAL, "body": "retry me", "correlation": "c-d3", "wake": True})
        mid = out["delivered"][LOCAL]
        assert out["wake_status"] == "rejected"
        with pytest.raises(ValueError, match="No stopped wake eligible"):
            router.route(SENDER, {"action": "wake-retry", "id": mid, "confirmed_not_forwarded": True})
        rec = disp.get_record(mid, LOCAL)
        assert rec is not None
        assert rec["state"] == "persisted"
        assert rec["outcome_reason"] == "codex_target_ambiguous"
        assert local_calls == [(LOCAL, mid)]
    finally:
        router.events.close()


def test_defect4_events_worker_freezes_legacy_codex_remote_conflict_before_wake_recover(tmp_path: Path) -> None:
    bus = _setup_bus(tmp_path)
    clf = _SequenceClassifier(["durable", "local", "local"])
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def fake_local(to: str, _s: str, mid: str) -> str:
        local_calls.append((to, mid))
        return "queue-accepted"

    router = Router(bus, codex_classifier=clf)
    router.wakes = WakeQueue(bus, dispatch=fake_local, codex_classifier=clf)
    disp = router.events._dispatcher()
    _wire_spy_adapters(
        disp, local_calls, remote_calls, local_entries, remote_entries, remote_endpoint="https://127.0.0.1:9/fake"
    )
    try:
        disp.set_route_mode("codex_local", "observe")
        disp.set_route_mode("codex_remote", "legacy")
        out = router.route(SENDER, {"action": "send", "to": DURABLE, "body": "early worker", "correlation": "c-d4", "wake": True})
        mid = out["delivered"][DURABLE]
        # EventDispatcher runs before WakeQueue.recover (production timing on socket pulse).
        disp.run_once(worker_id="w1")
        rec = disp.get_record(mid, DURABLE)
        assert rec is not None
        assert rec["route"] == "codex_remote"
        assert rec["state"] == "persisted"
        assert rec["outcome_reason"] == "codex_target_ambiguous"
        seed_route_mode_sql(disp, "codex_remote", "active")
        disp.run_once(worker_id="w1")
        assert local_calls == []
        assert remote_calls == []
        assert local_entries == []
        assert remote_entries == []
    finally:
        router.events.close()
