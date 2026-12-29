"""Integration, concurrency, entrypoint, and lifecycle tests for H-029 Codex guard on v0.4.2."""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

from fulcrum.broker import Router
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.bus import Bus
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter, CodexRemoteAdapter, DispatchTarget
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue
from tests._codex_test_helpers import configure_strict_codex_readiness, seed_route_mode_sql

LOCAL = "codex:00000000-0000-4000-8000-000000000011"
DURABLE = "codex:00000000-0000-4000-8000-000000000022"
SENDER = "agy:00000000-0000-4000-8000-000000000099"


def _setup_bus(tmp_path: Path) -> Bus:
    layout = StorageLayout.resolve(home=tmp_path)
    bus = Bus(layout)
    for addr in (SENDER, LOCAL, DURABLE):
        bus.change(addr)
    return bus


def test_regression_bug1_unverified_row_between_verify_and_reserve(tmp_path: Path) -> None:
    """Bug A: a row inserted after verify_queued_codex_routes must not be reserved in the same pass."""
    bus = _setup_bus(tmp_path)
    local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []

    def _local_submit(item: DispatchTarget) -> AdapterResult:
        local_calls.append((item.recipient, item.message_id))
        return AdapterResult(outcome="accepted", reason="spy_local_accepted")

    def _remote_submit(_endpoint: str, item: DispatchTarget) -> AdapterResult:
        remote_calls.append((item.recipient, item.message_id))
        return AdapterResult(outcome="accepted", reason="spy_remote_accepted")

    router = Router(bus, codex_classifier=lambda _addr: "local")
    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={
            "codex_local": CodexDesktopAdapter(submitter=_local_submit),
            "codex_remote": CodexRemoteAdapter(
                authorized_endpoint="https://127.0.0.1:9/authorized",
                submitter=_remote_submit,
            ),
        },
        is_revoked=lambda a: a in bus.revoked_addresses(),
        codex_classifier=lambda _addr: "durable",
    )
    try:
        disp.conn.execute("INSERT OR REPLACE INTO routes(route, mode, updated_at) VALUES ('codex_local', 'active', 1.0)"); disp.conn.commit()
        disp.set_route_mode("codex_remote", "legacy")

        inserted: dict[str, str] = {}
        orig_reserve = disp._reserve_batch

        def _inject_before_reserve(*args: Any, **kwargs: Any) -> list[Any]:
            if "mid" not in inserted:
                out = router.route(
                    SENDER,
                    {"action": "send", "to": DURABLE, "body": "race-1", "correlation": "c-bug1", "wake": True},
                )
                inserted["mid"] = out["delivered"][DURABLE]
            return orig_reserve(*args, **kwargs)

        disp._reserve_batch = _inject_before_reserve  # type: ignore[method-assign]

        # Round 1 started on an empty queue: newly inserted Codex row must wait for the next round.
        disp.run_once(worker_id="w1")
        mid = inserted["mid"]
        rec1 = disp.get_record(mid, DURABLE)
        assert local_calls == [], f"Bug 1 reproduced: dispatched unverified row to codex_local: {rec1}"
        assert remote_calls == []
        assert rec1 is not None and rec1["state"] == "queued"

        # Round 2 verifies the row, detects codex_local vs durable conflict, and freezes it.
        disp._reserve_batch = orig_reserve  # type: ignore[method-assign]
        disp.run_once(worker_id="w1")
        rec2 = disp.get_record(mid, DURABLE)
        assert local_calls == []
        assert remote_calls == []
        assert rec2 is not None
        assert rec2["route"] == "codex_local"
        assert rec2["state"] == "persisted"
        assert rec2["outcome_reason"] == "codex_target_ambiguous"
    finally:
        disp.close()
        router.events.close()


def test_regression_bug2_legacy_to_active_promotion_double_delivery(tmp_path: Path, monkeypatch: Any) -> None:
    """Bug B: legacy->active promotion during WakeQueue.attempt must never double-deliver."""
    import fulcrum.wake as wake_mod
    from fulcrum.codex_host import build_codex_classifier
    bus = _setup_bus(tmp_path)
    src = configure_strict_codex_readiness(bus.layout, monkeypatch, local_addrs=[LOCAL, DURABLE])
    sent = bus.send(SENDER, LOCAL, "race-2", "c-bug2", ttl=3600, hop=1, broker_wake=True)
    mid = sent["delivered"][LOCAL]
    # Ensure no SQLite row exists yet (crash-after-envelope condition).
    db_path = bus.root / "dispatch.sqlite3"
    assert not db_path.exists()

    legacy_calls: list[tuple[str, str]] = []
    worker_local_calls: list[tuple[str, str]] = []
    remote_calls: list[tuple[str, str]] = []
    outcomes: dict[str, Any] = {}
    errors: list[BaseException] = []

    def _fake_legacy(to: str, _sender: str, m_id: str) -> str:
        legacy_calls.append((to, m_id))
        return "queue-accepted"

    def _fake_worker_local(item: DispatchTarget) -> AdapterResult:
        worker_local_calls.append((item.recipient, item.message_id))
        return AdapterResult(outcome="accepted", reason="spy_local_accepted")

    def _fake_remote(_ep: str, item: DispatchTarget) -> AdapterResult:
        remote_calls.append((item.recipient, item.message_id))
        return AdapterResult(outcome="accepted", reason="spy_remote_accepted")

    clf = build_codex_classifier(bus.layout, source=src)
    wq = WakeQueue(bus, dispatch=_fake_legacy, codex_classifier=clf)
    disp = EventDispatcher(
        db_path,
        adapters={
            "codex_local": CodexDesktopAdapter(submitter=_fake_worker_local),
            "codex_remote": CodexRemoteAdapter(authorized_endpoint="https://127.0.0.1:9/authorized", submitter=_fake_remote),
        },
        is_revoked=lambda a: a in bus.revoked_addresses(), layout=bus.layout, host_source=src, codex_policy="strict",
    )

    entered_barrier = threading.Barrier(2, timeout=5.0)
    release_barrier = threading.Barrier(2, timeout=5.0)
    orig_handled = wake_mod.event_handled_message_ids_ro
    t1_id = [0]

    def _wrapped_handled(path: Path, message_ids: Any) -> set[str]:
        import inspect

        res = orig_handled(path, message_ids)
        caller = inspect.currentframe()
        caller_name = caller.f_back.f_code.co_name if caller and caller.f_back else ""
        if threading.get_ident() == t1_id[0] and caller_name == "attempt" and mid in list(message_ids):
            entered_barrier.wait()
            release_barrier.wait()
        return res

    wake_mod.event_handled_message_ids_ro = _wrapped_handled
    try:
        def _t1() -> None:
            t1_id[0] = threading.get_ident()
            try:
                wq.recover()
                outcomes["legacy_state"] = wq.state().get(mid)
            except BaseException as exc:  # pragma: no cover - captured for assertion
                errors.append(exc)

        def _t2() -> None:
            try:
                entered_barrier.wait()
                disp.set_route_mode("codex_local", "active")
                recover_signed_inbox(bus, disp, codex_classifier=clf)
                outcomes["worker_ran"] = disp.run_once(worker_id="w1")
                release_barrier.wait()
            except BaseException as exc:  # pragma: no cover - captured for assertion
                errors.append(exc)

        th1 = threading.Thread(target=_t1, name="legacy-recover")
        th2 = threading.Thread(target=_t2, name="promote-active")
        th1.start()
        th2.start()
        th1.join(timeout=8.0)
        th2.join(timeout=8.0)
        assert not th1.is_alive() and not th2.is_alive()
        assert errors == []

        total = len(legacy_calls) + len(worker_local_calls)
        assert total == 1, (
            f"Bug 2 reproduced: total={total} legacy={legacy_calls} worker={worker_local_calls} outcomes={outcomes}"
        )
        assert remote_calls == []

        # Subsequent recovery passes must perform zero additional dispatches.
        wq.recover()
        disp.run_once(worker_id="w1")
        assert len(legacy_calls) + len(worker_local_calls) == 1
        assert remote_calls == []
    finally:
        wake_mod.event_handled_message_ids_ro = orig_handled
        disp.close()


def test_regression_bug2_reverse_ordering_and_with_existing_row(tmp_path: Path, monkeypatch: Any) -> None:
    """Reverse ordering: legacy acquires ownership first; active promotion must not steal it."""
    import fulcrum.wake as wake_mod
    from fulcrum.codex_host import build_codex_classifier
    from fulcrum.codex_ownership import LEGACY_LEASE_ACCEPTED
    bus = _setup_bus(tmp_path)
    src = configure_strict_codex_readiness(bus.layout, monkeypatch, local_addrs=[LOCAL, DURABLE])
    sent = bus.send(SENDER, LOCAL, "race-rev", "c-bug2-rev", ttl=3600, hop=1, broker_wake=True)
    mid = sent["delivered"][LOCAL]
    legacy_calls: list[tuple[str, str]] = []
    worker_calls: list[tuple[str, str]] = []
    clf = build_codex_classifier(bus.layout, source=src)

    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=lambda i: (worker_calls.append((i.recipient, i.message_id)) or AdapterResult("accepted", "ok")))},
        is_revoked=lambda a: a in bus.revoked_addresses(), layout=bus.layout, host_source=src, codex_policy="strict",
    )
    entered = threading.Barrier(2, timeout=5.0)
    release = threading.Barrier(2, timeout=5.0)
    errors: list[BaseException] = []

    def _legacy_dispatch(to: str, _s: str, m_id: str) -> str:
        legacy_calls.append((to, m_id))
        entered.wait()
        release.wait()
        return "queue-accepted"

    wq = WakeQueue(bus, dispatch=_legacy_dispatch, codex_classifier=clf)
    try:
        def _t_legacy() -> None:
            try:
                wq.attempt(LOCAL, mid, _trusted_local=True)
            except BaseException as exc:
                errors.append(exc)

        def _t_promote() -> None:
            try:
                entered.wait()
                disp.set_route_mode("codex_local", "active")
                recover_signed_inbox(bus, disp, codex_classifier=clf)
                disp.run_once(worker_id="w1")
                release.wait()
            except BaseException as exc:
                errors.append(exc)

        th1 = threading.Thread(target=_t_legacy)
        th2 = threading.Thread(target=_t_promote)
        th1.start()
        th2.start()
        th1.join(timeout=8.0)
        th2.join(timeout=8.0)
        assert not th1.is_alive() and not th2.is_alive()
        assert errors == []
        assert len(legacy_calls) == 1 and worker_calls == []
        rec = disp.get_record(mid, LOCAL)
        assert rec is not None and rec["outcome_reason"] == "legacy_owned"
        assert rec["lease_owner"] == LEGACY_LEASE_ACCEPTED
        # Reverse back to legacy and recover -> zero additional calls.
        disp.revert_route("codex_local")
        wq.recover()
        disp.run_once(worker_id="w1")
        assert len(legacy_calls) == 1 and worker_calls == []
    finally:
        assert wake_mod is not None
        disp.close()


def test_subprocess_crash_points_never_duplicate_effects(tmp_path: Path) -> None:
    """Disposable subprocesses simulate crashes after envelope, persistence, reservation, and effect-before-receipt."""
    import json
    import subprocess
    import sys

    home = tmp_path / "home"
    collector = tmp_path / "effects.jsonl"
    layout = StorageLayout.resolve(home=home)
    bus = Bus(layout)
    for addr in (SENDER, LOCAL):
        bus.change(addr)
    sent = bus.send(SENDER, LOCAL, "crash-test", "c-crash", ttl=3600, hop=1, broker_wake=True)
    mid = sent["delivered"][LOCAL]
    src_root = str(Path(__file__).resolve().parents[1] / "src")
    env = {"HOME": str(home), "FULCRUM_HOME": str(home), "PYTHONPATH": src_root, "PATH": "/usr/bin:/bin"}

    def _run(code: str, expect_rc: int) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=15)
        assert proc.returncode == expect_rc, f"rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}"
        return proc

    # 1. Crash after persistence (before reservation/effect).
    _run(
        """
import os
from fulcrum.bus import Bus
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.events import EventDispatcher
from fulcrum.storage import StorageLayout
bus = Bus(StorageLayout.resolve())
disp = EventDispatcher(bus.root / "dispatch.sqlite3", codex_classifier=lambda _a: "local")
disp.conn.execute("INSERT OR REPLACE INTO routes(route, mode, updated_at) VALUES ('codex_local', 'active', 1.0)"); disp.conn.commit()
recover_signed_inbox(bus, disp)
os._exit(7)
""",
        expect_rc=7,
    )
    # 2. Crash after reservation and effect-before-receipt (writing effect to disk collector then exiting).
    _run(
        f"""
import json, os, time
from pathlib import Path
from fulcrum.bus import Bus
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter
from fulcrum.storage import StorageLayout
bus = Bus(StorageLayout.resolve())
def _sub(item):
    with Path({str(collector)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"mid": item.message_id, "to": item.recipient, "src": "worker"}}) + "\\n")
        fh.flush()
        os.fsync(fh.fileno())
    os._exit(9)
disp = EventDispatcher(
    bus.root / "dispatch.sqlite3",
    adapters={{"codex_local": CodexDesktopAdapter(submitter=_sub)}},
    codex_classifier=lambda _a: "local",
)
disp.run_once(worker_id="crashed-w", now=time.time())
""",
        expect_rc=9,
    )
    # 3. Reopen across two more cycles past stale-attempt deadline and revert to legacy -> STILL exactly 1 effect!
    _run(
        f"""
import json, time
from pathlib import Path
from fulcrum.bus import Bus
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue
bus = Bus(StorageLayout.resolve())
def _sub(item):
    with Path({str(collector)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"mid": item.message_id, "to": item.recipient, "src": "worker-replay"}}) + "\\n")
    return AdapterResult("accepted", "ok")
def _leg(to, _s, m_id):
    with Path({str(collector)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"mid": m_id, "to": to, "src": "legacy-replay"}}) + "\\n")
    return "queue-accepted"
disp = EventDispatcher(
    bus.root / "dispatch.sqlite3",
    adapters={{"codex_local": CodexDesktopAdapter(submitter=_sub)}},
    codex_classifier=lambda _a: "local",
)
now = time.time() + 120.0
disp.reconcile_startup(now=now, stale_attempt_s=30.0)
disp.run_once(worker_id="recovery-1", now=now)
disp.revert_route("codex_local", now=now + 10.0)
wq = WakeQueue(bus, dispatch=_leg, codex_classifier=lambda _a: "local")
wq.recover()
disp.run_once(worker_id="recovery-2", now=now + 300.0)
rec = disp.get_record({mid!r}, {LOCAL!r})
assert rec is not None and rec["outcome_reason"] in ("uncertain", "uncertain_exhausted")
disp.close()
""",
        expect_rc=0,
    )
    effects = [json.loads(line) for line in collector.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(effects) == 1 and effects[0]["mid"] == mid and effects[0]["src"] == "worker"


def test_events_worker_entrypoint_partial_injection_counterproof(tmp_path: Path, monkeypatch) -> None:
    """events_worker.main(['--once']) uses build_codex_classifier; durable envelope never hits codex_local."""
    from fulcrum import codex_host, events_worker

    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    monkeypatch.setenv("FULCRUM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(tmp_path / "config"))
    layout = StorageLayout.resolve()
    bus = Bus(layout)
    bus.change(SENDER)
    bus.change(DURABLE)
    sent = bus.send(SENDER, DURABLE, "dur-entry", "c-ew", ttl=3600, hop=1, broker_wake=True)
    mid = sent["delivered"][DURABLE]

    local_calls: list[str] = []
    monkeypatch.setattr(
        codex_host,
        "resolve_approved_host_source",
        lambda _layout: lambda addr, _t: {
            "schema": codex_host.CODEX_HOST_SCHEMA,
            "address": addr,
            "origin": "codex-host-readonly-v1",
            "read_only": True,
            "observed_at_epoch": __import__("time").time(),
            "host_kind": "durable",
            "host_id": "dot-remote-1",
            "local_proof": False,
            "durable_proof": True,
        },
    )
    orig_build = events_worker.build_live_adapters

    def _wrapped_adapters(lay: StorageLayout, *, notify_cfg: Any = None):
        ads = orig_build(lay, notify_cfg=notify_cfg)
        ads["codex_local"] = CodexDesktopAdapter(
            submitter=lambda i: (local_calls.append(i.message_id) or AdapterResult("accepted", "bad"))
        )
        return ads

    monkeypatch.setattr(events_worker, "build_live_adapters", _wrapped_adapters)
    disp_init = EventDispatcher(bus.root / "dispatch.sqlite3")
    seed_route_mode_sql(disp_init, "codex_local", "active")
    disp_init.set_route_mode("codex_remote", "legacy")
    disp_init.close()

    assert events_worker.main(["--once"]) == 0
    assert local_calls == []
    disp = EventDispatcher(bus.root / "dispatch.sqlite3")
    try:
        rec = disp.get_record(mid, DURABLE)
        assert rec is not None
        assert rec["route"] == "codex_remote"
        assert rec["state"] == "persisted"
        assert rec["outcome_reason"] == "durable_no_submitter"
    finally:
        disp.close()


def test_broker_main_wires_build_codex_classifier_without_router_injection(tmp_path: Path, monkeypatch) -> None:
    """broker.main() initializes Router with build_codex_classifier(bus.layout) before serving."""
    import time

    from fulcrum import broker, codex_host

    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    monkeypatch.setenv("FULCRUM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setattr(broker.sys, "argv", ["fulcrum-broker"])
    captured: dict[str, Any] = {}

    monkeypatch.setattr(
        codex_host,
        "resolve_approved_host_source",
        lambda _layout: lambda addr, _t: {
            "schema": codex_host.CODEX_HOST_SCHEMA,
            "address": addr,
            "origin": "codex-host-readonly-v1",
            "read_only": True,
            "observed_at_epoch": time.time(),
            "host_kind": "durable",
            "host_id": "dot-1",
            "local_proof": False,
            "durable_proof": True,
        },
    )

    class _FakeServer:
        def __init__(self, _sock: str, _handler: Any) -> None:
            self.router: Any = None

        def __enter__(self) -> _FakeServer:
            return self

        def __exit__(self, *_args: Any) -> None:
            return None

        def serve_forever(self) -> None:
            captured["classifier"] = self.router.codex_classifier
            captured["wakes_classifier"] = self.router.wakes.codex_classifier
            captured["events_classifier"] = self.router.events.codex_classifier

    monkeypatch.setattr(broker, "Server", _FakeServer)
    broker.main()
    assert callable(captured["classifier"])
    assert captured["wakes_classifier"] is captured["classifier"]
    assert captured["events_classifier"] is captured["classifier"]
    assert captured["classifier"](DURABLE) == "durable"


def test_v042_metrics_exclude_codex_guards_and_preserve_non_codex_routes(tmp_path: Path) -> None:
    """v0.4.2 expired_in_observe/expired_in_legacy/backlog_count exclude guard reasons (shown in by_reason)."""
    import time

    from fulcrum.broker_events import route_for_runtime_address

    bus = _setup_bus(tmp_path)
    bus.change("grok:alpha")
    now = time.time()
    disp = EventDispatcher(bus.root / "dispatch.sqlite3", codex_classifier=lambda _a: "unknown")
    try:
        disp.set_route_mode("codex_remote", "observe", now=now)
        disp.set_route_mode("grok", "legacy", now=now)
        # Guarded unknown Codex row (expired) must appear in by_reason, NOT inflate backlog or expired_in_observe.
        disp.persist_intent(
            DispatchTarget(
                message_id="00000000-0000-4000-8000-000000000501",
                recipient=DURABLE,
                route="codex_remote",
                event_type="wake",
                sender=SENDER,
                correlation_id="c-m1",
                hop=1,
                created_at_epoch=now - 10,
                expires_at_epoch=now + 100,
            ),
            now=now,
            signal=False,
            outcome_reason_override="codex_target_unknown",
        )
        # Expired ordinary observe row MUST count in expired_in_observe.
        disp.persist_intent(
            DispatchTarget(
                message_id="00000000-0000-4000-8000-000000000502",
                recipient=DURABLE,
                route="codex_remote",
                event_type="wake",
                sender=SENDER,
                correlation_id="c-m2",
                hop=1,
                created_at_epoch=now - 10,
                expires_at_epoch=now + 5,
            ),
            now=now,
        )
        # Expired ordinary legacy row MUST count in expired_in_legacy.
        disp.persist_intent(
            DispatchTarget(
                message_id="00000000-0000-4000-8000-000000000503",
                recipient="grok:alpha",
                route="grok",
                event_type="wake",
                sender=SENDER,
                correlation_id="c-m3",
                hop=1,
                created_at_epoch=now - 10,
                expires_at_epoch=now + 5,
            ),
            now=now,
        )
        snap = disp.metrics_snapshot(now=now + 200)
        assert snap["by_reason"]["codex_target_unknown"] == 1
        assert snap["expired_in_observe"] == 1
        assert snap["expired_in_legacy"] == 1
        assert snap["backlog_count"] == 0
        # Non-Codex routes remain unaffected by Codex classifier.
        assert route_for_runtime_address("grok:alpha") == "grok"
        assert route_for_runtime_address("muse:mewie") == "muse_mewie"
        assert route_for_runtime_address("agy:00000000-0000-4000-8000-000000000001", gemini_root=tmp_path) == "agy_gui"
    finally:
        disp.close()


def test_mewie_external_send_uses_codex_guard_and_zero_local_calls(tmp_path: Path) -> None:
    """_route_external_send respects codex_classifier and holds durable targets without submitter."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from fulcrum.bus import MEWIE

    class _LocalSigner:
        def __init__(self) -> None:
            self._key = Ed25519PrivateKey.generate()
            self.public = self._key.public_key().public_bytes_raw().hex()

        def sign(self, data: bytes) -> bytes:
            return self._key.sign(data)

    bus = _setup_bus(tmp_path)
    mewie_id = _LocalSigner()
    bus.enroll_mewie(mewie_id.public)
    local_calls: list[str] = []
    router = Router(bus, codex_classifier=lambda _a: "durable")
    router.wakes = WakeQueue(bus, dispatch=lambda _t, _s, m: (local_calls.append(m) or "queue-accepted"), codex_classifier=lambda _a: "durable")
    try:
        out = router.route(
            MEWIE,
            {"action": "send", "to": DURABLE, "body": "from mewie", "correlation": "c-mw"},
            signer=mewie_id,
        )
        assert out["notification"] == "inbox"
        assert out["wake_status"] == "durable_no_submitter"
        assert local_calls == []
        mid = out["delivered"][DURABLE]
        rec = router.events._dispatcher().get_record(mid, DURABLE)
        assert rec is not None and rec["route"] == "codex_remote"
        assert rec["state"] == "persisted" and rec["outcome_reason"] == "durable_no_submitter"
    finally:
        router.events.close()


def test_audit_regressions_toctou_freeze_saturation_noncodex_and_dup_keys(tmp_path: Path) -> None:
    """Covers all audit findings: verify TOCTOU, freeze guard, timeout saturation, non-Codex claim, dup JSON keys, and migration."""
    import sqlite3
    import time

    from fulcrum.codex_guard import freeze_codex_conflict_conn, verify_queued_codex_routes
    from fulcrum.codex_host import CODEX_HOST_SCHEMA, build_codex_classifier
    from fulcrum.codex_ownership import ensure_ownership_schema

    bus = _setup_bus(tmp_path)
    agy_rec = "agy:00000000-0000-4000-8000-000000000088"
    bus.change(agy_rec)
    now = time.time()

    # 1. verify_queued_codex_routes must NOT overwrite uncertain written while classifier runs.
    disp = EventDispatcher(bus.root / "dispatch.sqlite3", codex_classifier=lambda _a: "local")
    try:
        mid_u = "00000000-0000-4000-8000-000000000701"
        disp.persist_intent(
            DispatchTarget(mid_u, LOCAL, "codex_local", "wake", SENDER, "c-au1", 1, now, now + 3600),
            now=now,
        )

        def _flipping_clf(_addr: str) -> str:
            with disp._tx():
                assert disp.conn is not None
                disp.conn.execute(
                    "UPDATE dispatches SET outcome_reason = 'uncertain', lease_owner = '', "
                    "ownership_version = ownership_version + 1 WHERE message_id = ?",
                    (mid_u,),
                )
            return "durable"

        verify_queued_codex_routes(disp.conn, disp._lock, _flipping_clf)  # type: ignore[arg-type]
        rec_u = disp.get_record(mid_u, LOCAL)
        assert rec_u is not None and rec_u["state"] == "queued" and rec_u["outcome_reason"] == "uncertain"

        # 2. freeze_codex_conflict_conn must NOT overwrite uncertain or legacy:accepted.
        assert freeze_codex_conflict_conn(disp.conn, disp._lock, mid_u, LOCAL) is False  # type: ignore[arg-type]
        mid_la = "00000000-0000-4000-8000-000000000702"
        disp.persist_intent(
            DispatchTarget(mid_la, LOCAL, "codex_local", "wake", SENDER, "c-au2", 1, now, now + 3600),
            now=now,
        )
        with disp._tx():
            assert disp.conn is not None
            disp.conn.execute(
                "UPDATE dispatches SET outcome_reason = 'legacy_owned', lease_owner = 'legacy:accepted' WHERE message_id = ?",
                (mid_la,),
            )
        assert freeze_codex_conflict_conn(disp.conn, disp._lock, mid_la, LOCAL) is False  # type: ignore[arg-type]
        rec_la = disp.get_record(mid_la, LOCAL)
        assert rec_la is not None and rec_la["outcome_reason"] == "legacy_owned"

        # 3. Non-Codex (agy_gui) claim in wake-dispatch.json blocks EventDispatcher reservation.
        import json

        mid_agy = "00000000-0000-4000-8000-000000000703"
        seed_route_mode_sql(disp, "agy_gui", "active", now=now)
        disp.persist_intent(
            DispatchTarget(mid_agy, agy_rec, "agy_gui", "wake", SENDER, "c-au3", 1, now, now + 3600),
            now=now,
        )
        (bus.root / "wake-dispatch.json").write_text(
            json.dumps(
                {
                    mid_agy: {
                        "to": agy_rec,
                        "sender": SENDER,
                        "correlation": "c-au3",
                        "attempts": 1,
                        "attempted_at": now,
                        "expires": now + 3600,
                        "status": "uncertain",
                    }
                }
            ),
            encoding="utf-8",
        )
        agy_calls: list[str] = []

        class _AgySpy:
            route_name = "agy_gui"

            def dispatch(self, item: DispatchTarget, batch: Any = None) -> AdapterResult:
                agy_calls.append(item.message_id)
                return AdapterResult("accepted", "ok")

            def probe_status(self, item: DispatchTarget):
                return None

        disp._adapters["agy_gui"] = _AgySpy()
        assert disp.run_once(worker_id="w-agy", now=now) == 0
        assert agy_calls == []
        rec_agy = disp.get_record(mid_agy, agy_rec)
        assert rec_agy is not None and rec_agy["outcome_reason"] == "legacy_owned"
    finally:
        disp.close()

    # 4. Concurrent build_codex_classifier timeouts never raise RuntimeError and fail closed as ambiguous.
    def _hang(_a: str, _t: float) -> Any:
        time.sleep(0.15)
        return None

    clf_hang = build_codex_classifier(bus.layout, source=_hang, timeout_s=0.02, now_fn=lambda: now)
    results: list[str] = []
    threads = [threading.Thread(target=lambda: results.append(clf_hang(LOCAL))) for _ in range(8)]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=3.0)
    assert len(results) == 8 and all(r == "ambiguous" for r in results)

    # 5. Duplicate JSON keys fail closed as ambiguous.
    dup_json = (
        f'{{"schema":"{CODEX_HOST_SCHEMA}","address":"{LOCAL}","origin":"codex-host-readonly-v1",'
        f'"read_only":true,"observed_at_epoch":{now},"host_kind":"local","host_id":"h1",'
        '"local_proof":true,"local_proof":false,"durable_proof":false}'
    )
    assert build_codex_classifier(bus.layout, source=lambda _a, _t: dup_json, now_fn=lambda: now)(LOCAL) == "ambiguous"

    # 6. Pre-existing DB without ownership_version migrates cleanly under atomic ensure_ownership_schema.
    legacy_db = tmp_path / "legacy-schema.sqlite3"
    conn = sqlite3.connect(str(legacy_db), isolation_level=None)
    conn.execute("CREATE TABLE dispatches (id INTEGER PRIMARY KEY, message_id TEXT)")
    ensure_ownership_schema(conn, threading.RLock())
    ensure_ownership_schema(conn, threading.RLock())
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
    conn.close()
    assert "ownership_version" in cols
