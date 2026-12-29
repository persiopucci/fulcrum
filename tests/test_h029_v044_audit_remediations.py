"""Red-before-green regression tests for all 5 P1 and 6 P2 findings in H-029 Astra 6.3 audit (2026-12-28)."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_host, events_worker, notify
from fulcrum.broker import Router
from fulcrum.broker_events import recover_signed_inbox, route_for_runtime_address
from fulcrum.bus import Bus
from fulcrum.codex_guard import read_wake_dispatch_state
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter, CodexRemoteAdapter, DispatchTarget
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import seed_route_mode_sql
from fulcrum.wake import WakeQueue

LOCAL = "codex:00000000-0000-4000-8000-000000000011"
OTHER_UUID = "codex:00000000-0000-4000-8000-000000000055"
DURABLE = "codex:00000000-0000-4000-8000-000000000022"
SENDER = "agy:00000000-0000-4000-8000-000000000099"


def _setup_bus(tmp_path: Path, monkeypatch: pytest.MonkeyPatch | None = None) -> Bus:
    if monkeypatch is not None:
        monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
        monkeypatch.setenv("FULCRUM_STATE_DIR", str(tmp_path / "state"))
        monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(tmp_path / "config"))
        layout = StorageLayout.resolve()
    else:
        layout = StorageLayout.resolve(home=tmp_path)
    bus = Bus(layout)
    for addr in (SENDER, LOCAL, DURABLE, OTHER_UUID):
        bus.change(addr)
    return bus


def test_p1_1_transition_observe_preserves_local_observe_wakes_without_labeling_unknown_local(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1.1: default transition_observe preserves legacy/observe wakes while strict holds unknown."""
    bus = _setup_bus(tmp_path, monkeypatch)
    monkeypatch.delenv("FULCRUM_CODEX_POLICY", raising=False)
    legacy_calls: list[str] = []
    worker_calls: list[str] = []

    clf = codex_host.build_codex_classifier(bus.layout)
    assert clf(LOCAL) == "unknown"
    router = Router(bus, codex_classifier=clf, codex_policy=codex_host.resolve_codex_policy(bus.layout))
    router.wakes = WakeQueue(
        bus,
        dispatch=lambda _t, _s, m: (legacy_calls.append(m) or "queue-accepted"),
        codex_classifier=clf,
        codex_policy=codex_host.resolve_codex_policy(bus.layout),
    )
    disp = router.events._dispatcher()
    disp._adapters["codex_local"] = CodexDesktopAdapter(
        submitter=lambda i: (worker_calls.append(i.message_id) or AdapterResult("accepted", "ok"))
    )
    try:
        disp.set_route_mode("codex_local", "observe")
        disp.set_route_mode("codex_remote", "legacy")
        out = router.route(SENDER, {"action": "send", "to": LOCAL, "body": "obs-trans", "correlation": "c-p11", "wake": True})
        mid = out["delivered"][LOCAL]
        assert out["wake_status"] == "queue-accepted"
        assert legacy_calls == [mid]
        rec = disp.get_record(mid, LOCAL)
        assert rec is not None and rec["lease_owner"] == "legacy:accepted"
        # Active mode still requires positive local proof even in transition_observe.
        seed_route_mode_sql(disp, "codex_local", "active")
        out_act = router.route(SENDER, {"action": "send", "to": LOCAL, "body": "act-trans", "correlation": "c-p11a", "wake": True})
        mid_act = out_act["delivered"][LOCAL]
        disp.run_once(worker_id="w1")
        rec_act = disp.get_record(mid_act, LOCAL)
        assert rec_act is not None and rec_act["outcome_reason"] == "codex_target_unknown"
        assert worker_calls == []
    finally:
        router.events.close()

    # Strict policy holds unknown even in observe.
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")
    router_s = Router(bus, codex_classifier=clf)
    strict_calls: list[str] = []
    router_s.wakes = WakeQueue(bus, dispatch=lambda _t, _s, m: (strict_calls.append(m) or "queue-accepted"), codex_classifier=clf)
    disp_s = router_s.events._dispatcher()
    try:
        disp_s.set_route_mode("codex_local", "observe")
        out_s = router_s.route(SENDER, {"action": "send", "to": LOCAL, "body": "obs-strict", "correlation": "c-p11s", "wake": True})
        assert out_s["notification"] == "inbox" and out_s["wake_status"] == "codex_target_unknown"
        assert strict_calls == []
    finally:
        router_s.events.close()


def test_p1_2_concurrent_divergent_classifications_freeze_in_persistence_tx(tmp_path: Path) -> None:
    """P1.2: concurrent persist/recover divergence freezes on winning route inside BEGIN IMMEDIATE."""
    bus = _setup_bus(tmp_path)
    legacy_calls: list[str] = []
    worker_calls: list[str] = []
    paused = threading.Event()
    resume = threading.Event()

    def _broker_clf(_addr: str) -> str:
        paused.set()
        assert resume.wait(timeout=3.0)
        return "durable"

    router = Router(bus, codex_classifier=_broker_clf)
    router.wakes = WakeQueue(bus, dispatch=lambda _t, _s, m: (legacy_calls.append(m) or "queue-accepted"), codex_classifier=lambda _a: "local")
    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=lambda i: (worker_calls.append(i.message_id) or AdapterResult("accepted", "ok")))},
        is_revoked=lambda a: a in bus.revoked_addresses(),
        codex_classifier=lambda _a: "local",
    )
    seed_route_mode_sql(disp, "codex_local", "active")
    disp.set_route_mode("codex_remote", "legacy")
    out_holder: dict[str, Any] = {}
    errors: list[BaseException] = []

    def _send() -> None:
        try:
            out_holder["res"] = router.route(
                SENDER, {"action": "send", "to": LOCAL, "body": "race-p12", "correlation": "c-p12", "wake": True}
            )
        except BaseException as exc:
            errors.append(exc)

    th = threading.Thread(target=_send)
    th.start()
    try:
        assert paused.wait(timeout=3.0)
        # Second connection recovers the signed envelope as codex_local while broker is inside classifier.
        recover_signed_inbox(bus, disp, codex_classifier=lambda _a: "local")
        resume.set()
        th.join(timeout=5.0)
        assert not th.is_alive() and errors == []
        res = out_holder["res"]
        mid = res["delivered"][LOCAL]
        assert res["notification"] == "inbox"
        assert res["wake_status"] == "codex_target_ambiguous"
        disp.run_once(worker_id="w-p12")
        router.wakes.recover()
        rec = disp.get_record(mid, LOCAL)
        assert rec is not None and rec["route"] == "codex_local"
        assert rec["state"] == "persisted" and rec["outcome_reason"] == "codex_target_ambiguous"
        assert legacy_calls == [] and worker_calls == []
    finally:
        resume.set()
        disp.close()
        router.events.close()


def test_p1_3a_notify_initial_signed_wake_shares_sqlite_ownership_with_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1.3a: notify initial signed bus.v1 wake shares SQLite ownership with EventDispatcher."""
    bus = _setup_bus(tmp_path, monkeypatch)
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")
    host_id = "test-local-host-p13a"
    monkeypatch.setenv("FULCRUM_LOCAL_HOST_ID", host_id)
    monkeypatch.setattr(
        codex_host,
        "resolve_approved_host_source",
        lambda _layout: lambda addr, _t: {
            "schema": codex_host.CODEX_HOST_SCHEMA,
            "address": addr,
            "origin": "codex-host-readonly-v1",
            "read_only": True,
            "observed_at_epoch": time.time(),
            "host_kind": "local",
            "host_id": host_id,
            "local_proof": True,
            "durable_proof": False,
        },
    )
    mid = bus.send(SENDER, LOCAL, "notify-own", "c-p13a", ttl=3600, hop=1, broker_wake=False)["delivered"][LOCAL]
    cfg = {**notify.DEFAULTS, "recipients": "all", "agent_grace_seconds": 0, "agent_cooldown_seconds": 0}
    paths = {"inbox": bus.layout.inbox_dir, "state": tmp_path / "notify-state", "config": bus.layout.config_dir / "notify.json"}

    class _Fx(notify.Effects):
        def __init__(self, c: dict[str, Any]) -> None:
            super().__init__(c)
            self.wakes: list[str] = []

        def wake_codex(self, addr: str, _text: str) -> bool:
            self.wakes.append(addr)
            return True

    fx = _Fx(cfg)
    now = time.time()
    notify.run_cycle(paths, cfg, fx, now=now, out=lambda _m: None)
    assert fx.wakes == [LOCAL]

    worker_calls: list[str] = []
    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=lambda i: (worker_calls.append(i.message_id) or AdapterResult("accepted", "ok")))},
        is_revoked=lambda a: a in bus.revoked_addresses(),
        codex_classifier=codex_host.build_codex_classifier(bus.layout),
    )
    try:
        seed_route_mode_sql(disp, "codex_local", "active")
        recover_signed_inbox(bus, disp)
        disp.run_once(worker_id="w-p13a")
        assert worker_calls == []
        rec = disp.get_record(mid, LOCAL)
        assert rec is not None and rec["lease_owner"] == "notify:accepted"
    finally:
        disp.close()


def test_p1_3b_divergent_db_path_rejected_before_effect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1.3b: non-canonical --db path is refused by recover_signed_inbox and events_worker.main."""
    bus = _setup_bus(tmp_path, monkeypatch)
    bus.send(SENDER, LOCAL, "alt-db", "c-p13b", ttl=3600, hop=1, broker_wake=True)
    alt_db = tmp_path / "alt-dir" / "dispatch.sqlite3"
    alt_disp = EventDispatcher(alt_db, codex_classifier=lambda _a: "local")
    try:
        with pytest.raises(ValueError, match="[Cc]anonical"):
            recover_signed_inbox(bus, alt_disp)
    finally:
        alt_disp.close()

    assert events_worker.main(["--once", "--db", str(alt_db)]) == 2


def test_p1_4_duplicate_json_keys_and_mid_round_corrupt_wake_receipt_abort(tmp_path: Path) -> None:
    """P1.4: duplicate keys in wake-dispatch.json and mid-round receipt corruption abort reservation."""
    bus = _setup_bus(tmp_path)
    mid = bus.send(SENDER, LOCAL, "dup-key", "c-p14", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    now = time.time()
    dup_bytes = (
        f'{{"{mid}":{{"to":"{LOCAL}","to":"{OTHER_UUID}","sender":"{SENDER}","correlation":"c-p14",'
        f'"attempts":1,"attempted_at":{now},"finished_at":{now},"expires":{now + 3600},"status":"queue-accepted"}}}}'
    ).encode()
    wake_path = bus.root / "wake-dispatch.json"
    wake_path.write_bytes(dup_bytes)
    assert read_wake_dispatch_state(wake_path) is None

    # Outer-level duplicate message_id key must also fail closed.
    outer_dup_bytes = (
        f'{{"{mid}":{{"to":"{LOCAL}","sender":"{SENDER}","correlation":"c-p14",'
        f'"attempts":1,"attempted_at":{now},"finished_at":{now},"expires":{now + 3600},"status":"queue-accepted"}},'
        f'"{mid}":{{"to":"{OTHER_UUID}","sender":"{SENDER}","correlation":"c-p14",'
        f'"attempts":1,"attempted_at":{now},"finished_at":{now},"expires":{now + 3600},"status":"queue-accepted"}}}}'
    ).encode()
    wake_path.write_bytes(outer_dup_bytes)
    assert read_wake_dispatch_state(wake_path) is None

    # Valid unrelated receipt between _reserve_batch and _revalidate_before_effect releases row cleanly for retry.
    wake_path.unlink()
    unrelated_mid = "00000000-0000-4000-8000-000000000888"
    calls_rel: list[str] = []
    disp_rel = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=lambda i: (calls_rel.append(i.message_id) or AdapterResult("accepted", "ok")))},
        codex_classifier=lambda _a: "local",
    )
    try:
        seed_route_mode_sql(disp_rel, "codex_local", "active")
        recover_signed_inbox(bus, disp_rel)
        orig_res_rel = disp_rel._reserve_batch

        def _unrelated_write_then_return(*args: Any, **kwargs: Any) -> Any:
            rows = orig_res_rel(*args, **kwargs)
            wake_path.write_text(
                json.dumps(
                    {
                        unrelated_mid: {
                            "to": OTHER_UUID,
                            "sender": SENDER,
                            "correlation": "c-unrel",
                            "attempts": 1,
                            "attempted_at": now,
                            "finished_at": now,
                            "expires": now + 3600,
                            "status": "queue-accepted",
                        }
                    }
                ),
                encoding="utf-8",
            )
            return rows

        disp_rel._reserve_batch = _unrelated_write_then_return  # type: ignore[method-assign]
        assert disp_rel.run_once(worker_id="w-p14u") == 0
        assert calls_rel == []
        rec_rel = disp_rel.get_record(mid, LOCAL)
        assert rec_rel is not None and rec_rel["state"] == "queued" and rec_rel["outcome_reason"] == ""
        assert rec_rel["attempts"] == 0

        disp_rel._reserve_batch = orig_res_rel  # type: ignore[method-assign]
        assert disp_rel.run_once(worker_id="w-p14u") == 1
        assert calls_rel == [mid]
    finally:
        disp_rel.close()

    # Mid-round corruption between verify and reserve must abort without calling adapter.
    wake_path.unlink()
    calls: list[str] = []
    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=lambda i: (calls.append(i.message_id) or AdapterResult("accepted", "ok")))},
        codex_classifier=lambda _a: "local",
    )
    try:
        seed_route_mode_sql(disp, "codex_local", "active")
        disp.conn.execute("UPDATE dispatches SET state = 'queued', outcome_reason = '', lease_owner = '', attempts = 0 WHERE message_id = ?", (mid,))  # type: ignore[union-attr]
        disp.conn.commit()  # type: ignore[union-attr]
        orig_reserve = disp._reserve_batch

        def _corrupt_then_reserve(*args: Any, **kwargs: Any) -> Any:
            wake_path.write_bytes(b"{bad")
            return orig_reserve(*args, **kwargs)

        disp._reserve_batch = _corrupt_then_reserve  # type: ignore[method-assign]
        assert disp.run_once(worker_id="w-p14") == 0
        assert calls == []
        rec = disp.get_record(mid, LOCAL)
        assert rec is not None and rec["outcome_reason"] == "codex_target_ambiguous"
    finally:
        disp.close()


def test_p1_5_max_attempts_boundary_settles_exhausted_without_corrupting_wake_state(tmp_path: Path) -> None:
    """P1.5: attempts == 1_000_000 settles exhausted before increment so wake-dispatch.json stays valid."""
    bus = _setup_bus(tmp_path)
    mid = bus.send(SENDER, LOCAL, "max-att", "c-p15", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    (bus.root / "wake-dispatch.json").write_text(
        json.dumps(
            {
                mid: {
                    "to": LOCAL,
                    "sender": SENDER,
                    "correlation": "c-p15",
                    "attempts": 1_000_000,
                    "attempted_at": 1.0,
                    "finished_at": 2.0,
                    "due": 3.0,
                    "expires": 4_102_444_800,
                    "status": "retry",
                }
            }
        ),
        encoding="utf-8",
    )
    calls: list[str] = []
    wq = WakeQueue(bus, dispatch=lambda _t, _s, m: (calls.append(m) or "queue-accepted"), codex_classifier=lambda _a: "local")
    status, attempted = wq.attempt(LOCAL, mid)
    assert status == "exhausted" and attempted is False and calls == []
    parsed = wq.state()
    assert parsed[mid]["status"] == "exhausted" and parsed[mid]["attempts"] == 1_000_000


def test_p2_1_fresh_unowned_delivery_reconciled_across_active_promotion_without_releasing_old_stock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """P2.1: promoting to active preserves fresh unowned live delivery while marking old stock legacy_owned."""
    from tests._codex_test_helpers import configure_strict_codex_readiness

    bus = _setup_bus(tmp_path)
    now = time.time()
    mid_fresh = bus.send(SENDER, LOCAL, "fresh", "c-p21f", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    mid_old = bus.send(SENDER, LOCAL, "old", "c-p21o", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    src = configure_strict_codex_readiness(bus.layout, monkeypatch, local_addrs=[LOCAL])
    calls: list[str] = []
    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=lambda i: (calls.append(i.message_id) or AdapterResult("accepted", "ok")))},
        is_revoked=lambda a: a in bus.revoked_addresses(),
        layout=bus.layout,
        host_source=src,
        codex_policy="strict",
    )
    try:
        disp.set_route_mode("codex_local", "observe", now=now - 600.0)
        recover_signed_inbox(bus, disp, now=now)
        with disp._tx():
            assert disp.conn is not None
            disp.conn.execute("UPDATE dispatches SET persisted_at = ? WHERE message_id = ?", (now - 600.0, mid_old))
        disp.set_route_mode("codex_local", "active", now=now)
        assert disp.run_once(worker_id="w-p21", now=now) == 1
        assert calls == [mid_fresh]
        rec_old = disp.get_record(mid_old, LOCAL)
        assert rec_old is not None and rec_old["outcome_reason"] == "legacy_owned"
    finally:
        disp.close()


def test_p2_2_post_classifier_expiry_and_pre_effect_revert_or_ack_prevent_dispatch(tmp_path: Path) -> None:
    """P2.2: post-classifier fresh clock expiry and pre-effect revert/ack prevent adapter entry."""
    bus = _setup_bus(tmp_path)
    calls: list[str] = []
    now = time.time()
    # (a) Expires during classifier call.
    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=lambda i: (calls.append(i.message_id) or AdapterResult("accepted", "ok")))},
        codex_classifier=lambda _a: (time.sleep(0.22) or "local"),
    )
    try:
        seed_route_mode_sql(disp, "codex_local", "active")
        mid_exp = "00000000-0000-4000-8000-000000000901"
        disp.persist_intent(
            DispatchTarget(mid_exp, LOCAL, "codex_local", "wake", SENDER, "c-p22e", 1, now, now + 0.15),
            now=now,
        )
        disp.run_once(worker_id="w-p22")
        assert calls == []
        rec_e = disp.get_record(mid_exp, LOCAL)
        assert rec_e is not None and rec_e["outcome_reason"] == "expired"
    finally:
        disp.close()

    # (b) Pre-effect revert_route and record_ack block adapter.dispatch.
    disp2 = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=lambda i: (calls.append(i.message_id) or AdapterResult("accepted", "ok")))},
        codex_classifier=lambda _a: "local",
    )
    try:
        seed_route_mode_sql(disp2, "codex_local", "active")
        mid_rev = "00000000-0000-4000-8000-000000000902"
        disp2.persist_intent(
            DispatchTarget(mid_rev, LOCAL, "codex_local", "wake", SENDER, "c-p22r", 1, time.time(), time.time() + 3600),
        )
        orig_res = disp2._reserve_batch

        def _reserve_then_revert(*args: Any, **kwargs: Any) -> Any:
            rows = orig_res(*args, **kwargs)
            disp2.revert_route("codex_local")
            return rows

        disp2._reserve_batch = _reserve_then_revert  # type: ignore[method-assign]
        disp2.run_once(worker_id="w-p22r")
        assert calls == []
        rec_r = disp2.get_record(mid_rev, LOCAL)
        assert rec_r is not None and rec_r["outcome_reason"] == "uncertain"

        disp2._reserve_batch = orig_res  # type: ignore[method-assign]
        seed_route_mode_sql(disp2, "codex_local", "active")
        mid_ack = "00000000-0000-4000-8000-000000000903"
        disp2.persist_intent(
            DispatchTarget(mid_ack, LOCAL, "codex_local", "wake", SENDER, "c-p22a", 1, time.time(), time.time() + 3600),
        )

        def _reserve_then_ack(*args: Any, **kwargs: Any) -> Any:
            rows = orig_res(*args, **kwargs)
            disp2.record_ack(mid_ack, LOCAL)
            return rows

        disp2._reserve_batch = _reserve_then_ack  # type: ignore[method-assign]
        disp2.run_once(worker_id="w-p22a")
        assert calls == []
        rec_a = disp2.get_record(mid_ack, LOCAL)
        assert rec_a is not None and rec_a["state"] == "acked"
    finally:
        disp2.close()


def test_p2_3_wake_recover_freezes_durable_no_submitter_on_local_conflict(tmp_path: Path) -> None:
    """P2.3: WakeQueue.recover freezes durable_no_submitter when current classifier says local."""
    bus = _setup_bus(tmp_path)
    router = Router(bus, codex_classifier=lambda _a: "durable")
    disp = router.events._dispatcher()
    try:
        out = router.route(SENDER, {"action": "send", "to": DURABLE, "body": "dur-p23", "correlation": "c-p23", "wake": True})
        mid = out["delivered"][DURABLE]
        rec_before = disp.get_record(mid, DURABLE)
        assert rec_before is not None and rec_before["outcome_reason"] == "durable_no_submitter"
        calls: list[str] = []
        wq = WakeQueue(bus, dispatch=lambda _t, _s, m: (calls.append(m) or "queue-accepted"), codex_classifier=lambda _a: "local")
        wq.recover()
        assert calls == []
        rec_after = disp.get_record(mid, DURABLE)
        assert rec_after is not None and rec_after["state"] == "persisted"
        assert rec_after["outcome_reason"] == "codex_target_ambiguous"
        assert int(rec_after["ownership_version"]) > int(rec_before["ownership_version"])
    finally:
        router.events.close()


def test_p2_4_mandatory_verified_map_explicit_policy_and_local_host_id_binding(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P2.4: _reserve_batch requires verified_codex; None classifier fails closed; foreign host_id is ambiguous."""
    bus = _setup_bus(tmp_path, monkeypatch)
    monkeypatch.setenv("FULCRUM_LOCAL_HOST_ID", "caraxes-real")
    disp = EventDispatcher(bus.root / "dispatch.sqlite3", codex_classifier=lambda _a: "durable")
    try:
        with pytest.raises(TypeError):
            disp._reserve_batch("probe", time.time())  # type: ignore[call-arg]
    finally:
        disp.close()

    assert route_for_runtime_address(DURABLE) == "codex_remote"
    assert (
        codex_host.build_codex_classifier(
            bus.layout,
            source=lambda addr, _t: {
                "schema": codex_host.CODEX_HOST_SCHEMA,
                "address": addr,
                "origin": "codex-host-readonly-v1",
                "read_only": True,
                "observed_at_epoch": time.time(),
                "host_kind": "local",
                "host_id": "foreign-host",
                "local_proof": True,
                "durable_proof": False,
            },
        )(LOCAL)
        == "ambiguous"
    )
    # Silence unused import warning for CodexRemoteAdapter.
    assert CodexRemoteAdapter().has_authorized_submitter() is False


def test_p2_5_freeze_conflict_migrates_legacy_schema_without_ownership_version(tmp_path: Path) -> None:
    """P2.5: freeze_codex_conflict_db migrates ownership_version idempotently before updating."""
    bus = _setup_bus(tmp_path)
    mid = bus.send(SENDER, LOCAL, "mig-p25", "c-p25", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    db_path = bus.root / "dispatch.sqlite3"
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    conn.executescript(
        """
        CREATE TABLE routes (route TEXT PRIMARY KEY, mode TEXT NOT NULL, updated_at REAL NOT NULL);
        INSERT INTO routes VALUES ('codex_local', 'observe', 1.0);
        CREATE TABLE dispatches (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            message_id TEXT NOT NULL, recipient TEXT NOT NULL, route TEXT NOT NULL,
            event_type TEXT NOT NULL, sender TEXT NOT NULL, correlation_id TEXT NOT NULL,
            hop INTEGER NOT NULL, source_type TEXT NOT NULL DEFAULT 'bus.v1',
            expect_reply INTEGER NOT NULL DEFAULT 0, is_receipt INTEGER NOT NULL DEFAULT 0,
            is_terminal_reply INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL,
            outcome_reason TEXT NOT NULL DEFAULT '', attempts INTEGER NOT NULL DEFAULT 0,
            next_retry_at REAL, persisted_at REAL NOT NULL, created_at_epoch REAL NOT NULL,
            expires_at_epoch REAL NOT NULL, queued_at REAL, attempt_started_at REAL,
            accepted_at REAL, native_started_at REAL, acked_at REAL, replied_at REAL,
            batch_ms REAL, network_ms REAL, lease_owner TEXT NOT NULL DEFAULT '',
            last_error TEXT NOT NULL DEFAULT '',
            UNIQUE(message_id, recipient, event_type)
        );
        """
    )
    conn.execute(
        "INSERT INTO dispatches (message_id, recipient, route, event_type, sender, correlation_id, hop, state, persisted_at, created_at_epoch, expires_at_epoch) "
        "VALUES (?, ?, 'codex_local', 'wake', ?, 'c-p25', 1, 'persisted', 1.0, 1.0, 4102444800.0)",
        (mid, LOCAL, SENDER),
    )
    conn.close()

    calls: list[str] = []
    wq = WakeQueue(bus, dispatch=lambda _t, _s, m: (calls.append(m) or "queue-accepted"), codex_classifier=lambda _a: "durable")
    status, attempted = wq.attempt(LOCAL, mid)
    assert status == "codex_target_ambiguous" and attempted is False and calls == []


def test_unknown_never_unlocks_frozen_rows_and_rearm_respects_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Unknown in transition_observe never wakes/mutates frozen rows; rearm enforces policy."""
    # (a) Reverting codex_local from active -> legacy keeps codex_target_unknown and durable_no_submitter intact.
    bus = _setup_bus(tmp_path / "revert", monkeypatch)
    monkeypatch.delenv("FULCRUM_CODEX_POLICY", raising=False)
    mid_unk = bus.send(SENDER, LOCAL, "held-unk", "c-unk", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    mid_dur = bus.send(SENDER, DURABLE, "held-dur", "c-dur", ttl=3600, hop=1, broker_wake=True)["delivered"][DURABLE]
    disp = EventDispatcher(bus.root / "dispatch.sqlite3", codex_classifier=None, codex_policy="transition_observe")
    try:
        seed_route_mode_sql(disp, "codex_local", "active")
        disp.persist_intent(
            DispatchTarget(mid_unk, LOCAL, "codex_local", "wake", SENDER, "c-unk", 1, time.time(), time.time() + 3600),
            signal=False,
            outcome_reason_override="codex_target_unknown",
        )
        disp.persist_intent(
            DispatchTarget(mid_dur, DURABLE, "codex_remote", "wake", SENDER, "c-dur", 1, time.time(), time.time() + 3600),
            signal=False,
            outcome_reason_override="durable_no_submitter",
        )
        disp.revert_route("codex_local")
        calls: list[str] = []
        wq = WakeQueue(bus, dispatch=lambda _t, _s, m: (calls.append(m) or "queue-accepted"), codex_policy="transition_observe")
        wq.recover()
        assert calls == []
        # Also confirm BrokerEventsBridge.on_delivery with tentative unknown preserves codex_remote / durable_no_submitter.
        from fulcrum.broker_events import BrokerEventsBridge

        bridge = BrokerEventsBridge(bus, codex_classifier=None, codex_policy="transition_observe")
        try:
            now = time.time()
            dec_dur = bridge.on_delivery(
                SENDER, DURABLE, mid_dur, "c-dur", 1, now, now + 3600, notification_policy="wake"
            )
            assert dec_dur is not None and dec_dur.route == "codex_remote"
            assert dec_dur.guard_reason == "durable_no_submitter"
        finally:
            bridge.close()
        # Verify recover_signed_inbox and verify_queued_codex_routes leave durable_no_submitter intact under unknown.
        recover_signed_inbox(bus, disp)
        disp.run_once(worker_id="w-unk")
        rec_u = disp.get_record(mid_unk, LOCAL)
        rec_d = disp.get_record(mid_dur, DURABLE)
        assert rec_u is not None and rec_u["outcome_reason"] == "codex_target_unknown"
        assert rec_d is not None and rec_d["route"] == "codex_remote" and rec_d["outcome_reason"] == "durable_no_submitter"
    finally:
        disp.close()

    # (b) rearm_locked allows unknown in transition_observe (observe/legacy) and rejects unknown in strict (even clf=None).
    bus_r = _setup_bus(tmp_path / "rearm", monkeypatch)
    mid_r = bus_r.send(SENDER, LOCAL, "rearm-msg", "c-rearm", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    wq_t = WakeQueue(bus_r, dispatch=lambda _t, _s, _m: "session-unresolved", codex_policy="transition_observe")
    st, _ = wq_t.attempt(LOCAL, mid_r)
    assert st == "rejected"
    wq_strict = WakeQueue(bus_r, dispatch=lambda _t, _s, _m: "queue-accepted", codex_classifier=None, codex_policy="strict")
    with pytest.raises(ValueError, match="No stopped wake eligible"):
        wq_strict.rearm_locked(SENDER, mid_r)
    rearmed = wq_t.rearm_locked(SENDER, mid_r)
    assert rearmed["status"] == "retry"


def test_clean_context_audit_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regressions for all 6 findings from clean-context audit 234cfe26."""
    from fulcrum.broker_events import BrokerEventsBridge
    from fulcrum.codex_cutover import acquire_notify_wake_reservation, finalize_notify_wake_reservation
    from fulcrum.codex_guard import freeze_codex_conflict_db

    # REPRO_A1: freeze_codex_conflict_db must NOT clobber notify:accepted rows.
    bus_a = _setup_bus(tmp_path / "a1")
    mid_a1 = bus_a.send(SENDER, LOCAL, "notify-acc", "c-a1", ttl=3600, hop=1, broker_wake=False)["delivered"][LOCAL]
    db_a1 = bus_a.root / "dispatch.sqlite3"
    now = time.time()
    st, ok = acquire_notify_wake_reservation(
        db_a1, message_id=mid_a1, recipient=LOCAL, route="codex_local", sender=SENDER,
        correlation_id="c-a1", created_at_epoch=now, expires_at_epoch=now + 3600, attempts=1, now=now,
        codex_classifier=lambda _a: "local", codex_policy="strict",
    )
    assert st == "reserved" and ok is True
    finalize_notify_wake_reservation(db_a1, mid_a1, LOCAL, "queue-accepted", now=now)
    assert freeze_codex_conflict_db(db_a1, mid_a1, LOCAL) is False
    disp_a1 = EventDispatcher(db_a1, codex_classifier=lambda _a: "local")
    bridge_a1 = BrokerEventsBridge(bus_a, codex_classifier=lambda _a: "durable", codex_policy="strict")
    try:
        rec_a1 = disp_a1.get_record(mid_a1, LOCAL)
        assert rec_a1 is not None and rec_a1["outcome_reason"] == "legacy_owned" and rec_a1["lease_owner"] == "notify:accepted"
        dec_a1 = bridge_a1.resolve_wake_decision(LOCAL, mid_a1)
        assert dec_a1 is not None and dec_a1.guard_reason == "events-handled"
    finally:
        bridge_a1.close()
        disp_a1.close()

    # REPRO_A2: on_delivery must NOT overwrite eff_reason to codex_target_ambiguous on already-accepted row.
    bus_a2 = _setup_bus(tmp_path / "a2")
    mid_a2 = bus_a2.send(SENDER, LOCAL, "already-acc", "c-a2", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    disp_a2 = EventDispatcher(bus_a2.root / "dispatch.sqlite3", codex_classifier=lambda _a: "local")
    bridge_a2 = BrokerEventsBridge(bus_a2, codex_classifier=lambda _a: "durable", codex_policy="strict")
    try:
        disp_a2.persist_intent(DispatchTarget(mid_a2, LOCAL, "codex_local", "wake", SENDER, "c-a2", 1, now, now + 3600))
        with disp_a2._tx():
            assert disp_a2.conn is not None
            disp_a2.conn.execute("UPDATE dispatches SET state = 'adapter_accepted' WHERE message_id = ?", (mid_a2,))
        dec_a2 = bridge_a2.on_delivery(SENDER, LOCAL, mid_a2, "c-a2", 1, now, now + 3600, notification_policy="wake")
        assert dec_a2 is not None and dec_a2.guard_reason == "events-handled"
        rec_a2 = disp_a2.get_record(mid_a2, LOCAL)
        assert rec_a2 is not None and rec_a2["state"] == "adapter_accepted" and rec_a2["outcome_reason"] == ""
    finally:
        bridge_a2.close()
        disp_a2.close()

    # REPRO_B: _claim_initial_signed must refuse non-local / strict-unknown when no DB row exists.
    bus_b = _setup_bus(tmp_path / "b")
    mid_b = bus_b.send(SENDER, DURABLE, "flip-dur", "c-b", ttl=3600, hop=1, broker_wake=False)["delivered"][DURABLE]
    batch_b = [{"message_id": mid_b, "to": DURABLE, "type": "bus.v1", "from": SENDER, "correlation_id": "c-b", "created_epoch": now, "expires_at_epoch": now + 3600, "reminder": False}]
    assert notify._claim_initial_signed(bus_b.root / "dispatch.sqlite3", batch_b, {"failures": {}}, now, codex_classifier=lambda _a: "durable", codex_policy="strict") == []
    assert notify._claim_initial_signed(bus_b.root / "dispatch.sqlite3", batch_b, {"failures": {}}, now, codex_classifier=None, codex_policy="strict") == []

    # REPRO_J: recover_signed_inbox tentative unknown must NOT mutate codex_remote / durable_no_submitter.
    bus_j = _setup_bus(tmp_path / "j")
    mid_j = bus_j.send(SENDER, DURABLE, "race-dur", "c-j", ttl=3600, hop=1, broker_wake=True)["delivered"][DURABLE]
    disp_j = EventDispatcher(bus_j.root / "dispatch.sqlite3", codex_classifier=None, codex_policy="transition_observe")
    disp_j2 = EventDispatcher(bus_j.root / "dispatch.sqlite3", codex_classifier=lambda _a: "durable", codex_policy="strict")
    try:
        orig_verify = disp_j.persist_intent_resolved

        def _insert_remote_then_persist(*args: Any, **kwargs: Any) -> Any:
            disp_j2.persist_intent(
                DispatchTarget(mid_j, DURABLE, "codex_remote", "wake", SENDER, "c-j", 1, now, now + 3600),
                signal=False, outcome_reason_override="durable_no_submitter",
            )
            return orig_verify(*args, **kwargs)

        disp_j.persist_intent_resolved = _insert_remote_then_persist  # type: ignore[method-assign]
        recover_signed_inbox(bus_j, disp_j, now=now)
        rec_j = disp_j2.get_record(mid_j, DURABLE)
        assert rec_j is not None and rec_j["route"] == "codex_remote" and rec_j["outcome_reason"] == "durable_no_submitter"
    finally:
        disp_j2.close()
        disp_j.close()

    # REPRO_H: invalid explicit codex_policy fails closed to 'strict' even when codex_classifier=None.
    bus_h = _setup_bus(tmp_path / "h")
    monkeypatch.delenv("FULCRUM_CODEX_POLICY", raising=False)
    wq_h = WakeQueue(bus_h, codex_policy="strcit")
    disp_h = EventDispatcher(bus_h.root / "dispatch.sqlite3", codex_policy="strcit")
    bridge_h = BrokerEventsBridge(bus_h, codex_policy="strcit")
    router_h = Router(bus_h, codex_policy="strcit")
    try:
        assert wq_h.codex_policy == "strict"
        assert disp_h._codex_policy == "strict"
        assert bridge_h.codex_policy == "strict"
        assert router_h.codex_policy == "strict"
    finally:
        router_h.events.close()
        bridge_h.close()
        disp_h.close()

    # Symlink rejection (O_NOFOLLOW) on wake-dispatch.json and codex-policy.json.
    real_wake = tmp_path / "real-wake.json"
    real_wake.write_text("{}", encoding="utf-8")
    wake_sym = tmp_path / "wake-sym.json"
    wake_sym.symlink_to(real_wake)
    assert read_wake_dispatch_state(wake_sym) is None

    bus_s = _setup_bus(tmp_path / "sym", monkeypatch)
    real_pol = tmp_path / "real-pol.json"
    real_pol.write_text('{"codex_policy":"transition_observe"}', encoding="utf-8")
    bus_s.layout.config_dir.mkdir(parents=True, exist_ok=True)
    (bus_s.layout.config_dir / "codex-policy.json").symlink_to(real_pol)
    assert codex_host.resolve_codex_policy(bus_s.layout) == "strict"

    # Delta audit fixes: direct acquire_notify_wake_reservation rejects codex_remote and strict-unknown on empty DB.
    bus_d = _setup_bus(tmp_path / "delta")
    mid_d = bus_d.send(SENDER, DURABLE, "direct-res", "c-d", ttl=3600, hop=1, broker_wake=False)["delivered"][DURABLE]
    st_r, ok_r = acquire_notify_wake_reservation(
        bus_d.root / "dispatch.sqlite3", message_id=mid_d, recipient=DURABLE, route="codex_remote",
        sender=SENDER, correlation_id="c-d", created_at_epoch=now, expires_at_epoch=now + 3600, attempts=1, now=now,
    )
    assert st_r == "codex_target_ambiguous" and ok_r is False
    st_u, ok_u = acquire_notify_wake_reservation(
        bus_d.root / "dispatch.sqlite3", message_id=mid_d, recipient=DURABLE, route="codex_local",
        sender=SENDER, correlation_id="c-d", created_at_epoch=now, expires_at_epoch=now + 3600, attempts=1, now=now,
        codex_classifier=None, codex_policy="strict",
    )
    assert st_u == "codex_target_unknown" and ok_u is False

    # Delta audit fixes: settled row (refused) and resolve_wake_decision preserve events-handled when freeze returns False.
    bus_sr = _setup_bus(tmp_path / "settled")
    mid_sr = bus_sr.send(SENDER, LOCAL, "refused-row", "c-sr", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    disp_sr = EventDispatcher(bus_sr.root / "dispatch.sqlite3", codex_classifier=lambda _a: "local")
    bridge_sr = BrokerEventsBridge(bus_sr, codex_classifier=lambda _a: "durable", codex_policy="strict")
    try:
        disp_sr.persist_intent(DispatchTarget(mid_sr, LOCAL, "codex_local", "wake", SENDER, "c-sr", 1, now, now + 3600))
        with disp_sr._tx():
            assert disp_sr.conn is not None
            disp_sr.conn.execute("UPDATE dispatches SET outcome_reason = 'refused' WHERE message_id = ?", (mid_sr,))
        dec_on = bridge_sr.on_delivery(SENDER, LOCAL, mid_sr, "c-sr", 1, now, now + 3600, notification_policy="wake")
        assert dec_on is not None and dec_on.guard_reason == "events-handled"
        dec_rw = bridge_sr.resolve_wake_decision(LOCAL, mid_sr)
        assert dec_rw is not None and dec_rw.guard_reason == "events-handled"
    finally:
        bridge_sr.close()
        disp_sr.close()

    # Delta audit fixes: FIFO (non-regular file) must fail closed immediately without blocking (O_NONBLOCK + S_ISREG).
    import os
    from fulcrum.codex_cutover import _read_bounded_regular

    fifo_wake = tmp_path / "wake.fifo"
    os.mkfifo(fifo_wake)
    assert read_wake_dispatch_state(fifo_wake) is None
    with pytest.raises(ValueError, match="regular"):
        _read_bounded_regular(fifo_wake, 4096)
