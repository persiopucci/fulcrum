"""Interleaved recovery, legacy ownership and cutover regressions."""

import json
import signal
import time
from pathlib import Path

import pytest

from fulcrum import events_worker, notify
from fulcrum.broker import Router
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.bus import Bus
from fulcrum.codex_guard import verify_queued_codex_routes
from fulcrum.events import EventDispatcher, run_cli_events
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter, CodexRemoteAdapter
from tests._codex_test_helpers import configure_strict_codex_readiness, seed_route_mode_sql
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue

TARGET = "codex:00000000-0000-4000-8000-000000000011"
SENDER = "agy:00000000-0000-4000-8000-000000000099"


@pytest.fixture
def bus(tmp_path, monkeypatch):
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    for key in ("FULCRUM_STATE_DIR", "FULCRUM_NOTIFY_STATE_DIR", "FULCRUM_CONFIG_DIR", "FULCRUM_CODEX_POLICY", "FULCRUM_CODEX_SOCKET", "FULCRUM_CODEX_RESUME"):
        monkeypatch.delenv(key, raising=False)
    instance = Bus(StorageLayout.resolve())
    for addr in (TARGET, SENDER):
        instance.change(addr)
    return instance


def _send(bus, broker=False):
    return bus.send(SENDER, TARGET, "message", "corr", ttl=3600, hop=1, broker_wake=broker)["delivered"][TARGET]


@pytest.mark.parametrize("method", ["attempt", "recover", "notify", "loop"])
def test_worker_preserves_unclassified_observe(bus, monkeypatch, method):
    monkeypatch.setattr(events_worker, "EVENTS_WAKE_SOCKET", str(bus.layout.home / "worker.sock"))
    calls = []
    router = Router(bus)
    queue = WakeQueue(bus, dispatch=lambda t, s, mid: calls.append(mid) or "queue-accepted")
    router.wakes = queue
    disp = router.events._dispatcher()
    disp.set_route_mode("codex_local", "observe")
    monkeypatch.setattr(events_worker, "build_live_adapters", lambda *a, **kw: {})
    try:
        if method == "attempt":
            original = router.events.on_delivery

            def interrupt(*args, **kwargs):
                decision = original(*args, **kwargs)
                assert decision.codex_kind == "unknown" and decision.guard_reason is None
                assert events_worker.main(["--once"]) == 0
                return decision

            monkeypatch.setattr(router.events, "on_delivery", interrupt)
            result = router.route(SENDER, dict(action="send", to=TARGET, body="text", correlation="c", wake=True))
            mid = result["delivered"][TARGET]
            assert result["wake_status"] == "queue-accepted"
        else:
            mid = _send(bus, broker=method != "notify")
            if method == "loop":
                monkeypatch.setattr(EventDispatcher, "wait_for_work", lambda self: signal.raise_signal(signal.SIGTERM))
                assert events_worker.main([]) == 0
            else:
                assert events_worker.main(["--once"]) == 0
            if method == "notify":
                cfg = dict(notify.DEFAULTS, agent_grace_seconds=0, agent_cooldown_seconds=0)
                fx = notify.Effects(cfg)
                monkeypatch.setattr(fx, "wake_codex", lambda addr, text: calls.append(mid) or True)
                notify.run_cycle(notify.default_paths(), cfg, fx)
            else:
                queue.recover()
        queue.recover()
        assert calls == [mid]
        assert disp.get_record(mid, TARGET)["lease_owner"] == (
            "notify:accepted" if method == "notify" else "legacy:accepted"
        )
    finally:
        router.events.close()


@pytest.mark.parametrize("change", ["revert", "version", "strict", "active"])
def test_unknown_freeze_checks_mode_and_version_at_write(bus, change):
    mid = _send(bus, broker=True)
    with EventDispatcher(bus.root / "dispatch.sqlite3", codex_classifier=lambda _: "local") as disp:
        if change == "strict":
            disp.set_route_mode("codex_local", "observe")
        else:
            seed_route_mode_sql(disp, "codex_local", "active")
        assert recover_signed_inbox(bus, disp) == 1

        def classify(_):
            if change == "revert":
                disp.revert_route("codex_local")
            if change == "version":
                disp.conn.execute("UPDATE dispatches SET ownership_version = ownership_version + 1")
            return "unknown"

        policy = "strict" if change == "strict" else "transition_observe"
        assert not verify_queued_codex_routes(disp.conn, disp._lock, classify, codex_policy=policy)
        row = disp.get_record(mid, TARGET)
        assert row["outcome_reason"] == ("" if change in ("revert", "version") else "codex_target_unknown")


@pytest.mark.parametrize("broker_kind", ["durable", "unknown", "ambiguous"])
def test_same_route_conflicting_classifications_cannot_dispatch(bus, broker_kind):
    calls = []
    adapter = CodexRemoteAdapter("synthetic", lambda _, item: calls.append(item) or AdapterResult("accepted", "ok"))
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_remote": adapter},
                         codex_classifier=lambda _: "durable") as worker:
        seed_route_mode_sql(worker, "codex_remote", "active")
        recovered = []

        def classify(_):
            recovered.append(recover_signed_inbox(bus, worker))
            return broker_kind

        router = Router(bus, codex_classifier=classify, codex_policy="strict")
        try:
            response = router.route(SENDER, dict(action="send", to=TARGET, body="text", correlation="c", wake=True))
            assert recovered == [1]
            mid = response["delivered"][TARGET]
            row = worker.get_record(mid, TARGET)
            assert worker.run_once() == 0 and not calls
            assert row["route"] == "codex_remote" and row["state"] == "persisted"
            assert row["outcome_reason"] == response["wake_status"] == "codex_target_ambiguous"
            assert row["ownership_version"] == 1
        finally:
            router.events.close()


@pytest.mark.parametrize("stage", ["recovery", "cutover", "active", "known"])
@pytest.mark.parametrize("delay", [1, 601])
def test_v043_acceptance_survives_recovery_and_promotion(bus, monkeypatch, stage, delay):
    mid = _send(bus)
    now = time.time()
    state_file = notify.default_paths()["state"] / "state.json"
    state_file.parent.mkdir(parents=True)
    history = notify.new_state()
    history["initialized"] = True
    history["notified"][mid] = {"to": TARGET, "at": now, "status": "queue-accepted"}
    calls = []
    adapter = CodexDesktopAdapter(submitter=lambda item: calls.append(item) or AdapterResult("accepted", "ok"))
    src = configure_strict_codex_readiness(bus.layout, monkeypatch, local_addrs=[TARGET])
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": adapter},
                         layout=bus.layout, host_source=src, codex_policy="strict") as disp:
        disp.set_route_mode("codex_local", "observe")
        if stage in ("cutover", "known"):
            assert recover_signed_inbox(bus, disp, now=now + delay)
        state_file.write_text(json.dumps(history))
        if stage == "active":
            disp.set_route_mode("codex_local", "active")
        if stage != "cutover":
            recover_signed_inbox(bus, disp, now=now + delay)
            assert disp.get_record(mid, TARGET)["outcome_reason"] == "legacy_owned"
        if stage != "active":
            assert run_cli_events("set-mode", bus.layout, route="codex_local", mode="active") == 0
        assert disp.run_once(now=now + delay + 1) == 0 and calls == []
        assert disp.get_record(mid, TARGET)["outcome_reason"] == "legacy_owned"


@pytest.mark.parametrize("artifact", ["recipient", "runtime", "ack", "corrupt", "uncertain"])
def test_unsafe_cutover_evidence_is_held(bus, monkeypatch, artifact):
    mid = _send(bus)
    calls = []
    adapter = CodexDesktopAdapter(submitter=lambda item: calls.append(item) or AdapterResult("accepted", "ok"))
    src = configure_strict_codex_readiness(bus.layout, monkeypatch, local_addrs=[TARGET])
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": adapter},
                         layout=bus.layout, host_source=src, codex_policy="strict") as disp:
        disp.set_route_mode("codex_local", "observe")
        assert recover_signed_inbox(bus, disp) == 1
        box = Path(*TARGET.split(":"))
        if artifact in ("runtime", "recipient"):
            directory = bus.layout.inbox_dir / (box.parent if artifact == "runtime" else box)
            moved = directory.rename(directory.with_name("moved"))
            directory.symlink_to(moved, target_is_directory=True)
        elif artifact == "ack":
            ack = bus.root / "acks" / box / f"{mid}.json"
            ack.parent.mkdir(parents=True, exist_ok=True)
            ack.write_text("{}")
            assert bus.acknowledgment(TARGET, TARGET, mid) is None
        else:
            state = notify.default_paths()["state"] / "state.json"
            state.parent.mkdir(parents=True)
            history = notify.new_state()
            history["failures"][mid] = dict(to=TARGET, attempts=1, status="uncertain", at=time.time())
            state.write_text("{bad" if artifact == "corrupt" else json.dumps(history))
        disp.set_route_mode("codex_local", "active")
        assert disp.run_once() == 0 and not calls
        row = disp.get_record(mid, TARGET)
        assert row["outcome_reason"] == "legacy_owned"
        if artifact == "ack":
            assert row["last_error"] == "ack_artifact_unverified"


@pytest.mark.parametrize("kind", ["unknown", "durable", "ambiguous"])
def test_recovery_blocks_conflicting_existing_remote_row(bus, kind):
    calls = []
    remote = CodexRemoteAdapter("synthetic", lambda _, item: calls.append(item) or AdapterResult("accepted"))
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_remote": remote},
                         codex_classifier=lambda _: "durable") as worker:
        seed_route_mode_sql(worker, "codex_remote", "active")
        mid = _send(bus)
        assert recover_signed_inbox(bus, worker) == 1
        with EventDispatcher(worker.db_path, codex_classifier=lambda _: kind) as second:
            recover_signed_inbox(bus, second)
        assert worker.run_once() == 0 and not calls
        assert worker.get_record(mid, TARGET)["outcome_reason"] == "codex_target_ambiguous"


def test_worker_waits_for_in_progress_broker_decision(bus):
    calls = []
    remote = CodexRemoteAdapter("synthetic", lambda _, item: calls.append(item) or AdapterResult("accepted"))
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_remote": remote},
                         codex_classifier=lambda _: "durable") as worker:
        seed_route_mode_sql(worker, "codex_remote", "active")
        runs = []

        def classify(_):
            recover_signed_inbox(bus, worker)
            runs.append(worker.run_once())
            return "unknown"

        router = Router(bus, codex_classifier=classify, codex_policy="strict")
        try:
            response = router.route(SENDER, dict(action="send", to=TARGET, body="text", wake=True))
            assert runs == [0] and not calls
            assert response["wake_status"] == "codex_target_ambiguous"
            assert worker.run_once() == 0 and not calls
        finally:
            router.events.close()


def test_promotion_uses_envelope_age_even_after_late_recovery(bus, monkeypatch):
    mid = _send(bus)
    late = time.time() + 600
    from fulcrum import codex_host
    from tests._codex_test_helpers import make_host_record

    configure_strict_codex_readiness(bus.layout, monkeypatch, local_addrs=[TARGET])
    host_id = codex_host.resolve_local_host_id(bus.layout)
    late_src = lambda addr, _t: make_host_record(addr, "local", host_id, late)  # noqa: E731
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _layout: late_src)
    late_clf = codex_host.build_codex_classifier(bus.layout, source=late_src, now_fn=lambda: late)
    adapter = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": adapter},
                         layout=bus.layout, host_source=late_src, codex_classifier=late_clf, codex_policy="strict") as disp:
        disp.set_route_mode("codex_local", "observe")
        assert recover_signed_inbox(bus, disp, now=late) == 1
        disp.set_route_mode("codex_local", "active", now=late + 1)
        assert disp.get_record(mid, TARGET)["outcome_reason"] == "legacy_owned"


def test_grok_can_recover_and_promote_with_corrupt_local_ledger(bus):
    bus.change("grok:alpha")
    mid = bus.send(SENDER, "grok:alpha", "message", "corr")["delivered"]["grok:alpha"]
    (bus.root / "wake-dispatch.json").write_bytes(b"{bad")
    with EventDispatcher(bus.root / "dispatch.sqlite3") as disp:
        disp.set_route_mode("grok", "observe")
        assert recover_signed_inbox(bus, disp) == 1
        disp.set_route_mode("grok", "active")
        assert disp.get_record(mid, "grok:alpha")["outcome_reason"] == ""
        assert disp.run_once() == 1


def test_worker_rejects_divergent_registry_before_creating_db(bus, monkeypatch):
    monkeypatch.setattr(events_worker, "EVENTS_WAKE_SOCKET", str(bus.layout.home / "worker.sock"))
    cfg = bus.layout.config_dir / "notify.json"
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps({"peers_file": str(bus.root.parent / "other" / "peers.json")}))
    assert events_worker.main(["--once"]) == 2
    assert not (bus.root / "dispatch.sqlite3").exists()
