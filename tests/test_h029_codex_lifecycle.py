"""Additional H-029 lifecycle, crash-point, reverse-switch, and live-socket tests."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from fulcrum import broker, codex_host
from fulcrum.broker import Router
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.bus import Bus
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter, DispatchTarget
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue

LOCAL = "codex:00000000-0000-4000-8000-000000000011"
DURABLE = "codex:00000000-0000-4000-8000-000000000022"
SENDER = "agy:00000000-0000-4000-8000-000000000099"


def _setup_bus(tmp_path: Path) -> Bus:
    layout = StorageLayout.resolve(home=tmp_path)
    bus = Bus(layout)
    for addr in (SENDER, LOCAL, DURABLE):
        bus.change(addr)
    return bus


def _run_py(code: str, env: dict[str, str], expect_rc: int) -> None:
    proc = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True, text=True, timeout=15)
    assert proc.returncode == expect_rc, f"rc={proc.returncode} stdout={proc.stdout} stderr={proc.stderr}"


def test_subprocess_crash_after_envelope_only_delivers_once(tmp_path: Path) -> None:
    """Crash after envelope write (no SQLite row) recovers and dispatches exactly once."""
    home = tmp_path / "home"
    collector = tmp_path / "effects.jsonl"
    bus = Bus(StorageLayout.resolve(home=home))
    for addr in (SENDER, LOCAL):
        bus.change(addr)
    mid = bus.send(SENDER, LOCAL, "env-only", "c-env", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    env = {"HOME": str(home), "FULCRUM_HOME": str(home), "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"), "PATH": "/usr/bin:/bin"}
    _run_py(
        f"""
import json, time
from pathlib import Path
from fulcrum.bus import Bus
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue
bus = Bus(StorageLayout.resolve())
def _sub(item):
    with Path({str(collector)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"mid": item.message_id, "src": "worker"}}) + "\\n")
    return AdapterResult("accepted", "ok")
def _leg(_to, _s, m_id):
    with Path({str(collector)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"mid": m_id, "src": "legacy"}}) + "\\n")
    return "queue-accepted"
disp = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={{"codex_local": CodexDesktopAdapter(submitter=_sub)}}, codex_classifier=lambda _a: "local")
disp.conn.execute("INSERT OR REPLACE INTO routes(route, mode, updated_at) VALUES ('codex_local', 'active', 1.0)"); disp.conn.commit()
recover_signed_inbox(bus, disp)
assert disp.run_once(worker_id="w1", now=time.time()) == 1
disp.revert_route("codex_local")
WakeQueue(bus, dispatch=_leg, codex_classifier=lambda _a: "local").recover()
disp.run_once(worker_id="w2", now=time.time() + 120.0)
disp.close()
""",
        env,
        expect_rc=0,
    )
    effects = [json.loads(line) for line in collector.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert effects == [{"mid": mid, "src": "worker"}]


def test_subprocess_crash_after_reservation_before_effect_worker_and_wake(tmp_path: Path) -> None:
    """Crash after reservation before effect leaves zero replays across mode flips and retries."""
    src_root = str(Path(__file__).resolve().parents[1] / "src")

    # (a) EventDispatcher crashes in attempting before adapter call.
    home_w = tmp_path / "home_w"
    col_w = tmp_path / "col_w.jsonl"
    bus_w = Bus(StorageLayout.resolve(home=home_w))
    for addr in (SENDER, LOCAL):
        bus_w.change(addr)
    mid_w = bus_w.send(SENDER, LOCAL, "res-w", "c-rw", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    env_w = {"HOME": str(home_w), "FULCRUM_HOME": str(home_w), "PYTHONPATH": src_root, "PATH": "/usr/bin:/bin"}
    _run_py(
        """
import os, time
from fulcrum.bus import Bus
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import CodexDesktopAdapter
from fulcrum.storage import StorageLayout
bus = Bus(StorageLayout.resolve())
disp = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": CodexDesktopAdapter(submitter=lambda _i: os._exit(11))}, codex_classifier=lambda _a: "local")
disp.conn.execute("INSERT OR REPLACE INTO routes(route, mode, updated_at) VALUES ('codex_local', 'active', 1.0)"); disp.conn.commit()
recover_signed_inbox(bus, disp)
disp.run_once(worker_id="crash-res", now=time.time())
""",
        env_w,
        expect_rc=11,
    )
    _run_py(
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
    Path({str(col_w)!r}).write_text(json.dumps({{"mid": item.message_id}}), encoding="utf-8")
    return AdapterResult("accepted", "bad")
def _leg(_to, _s, m_id):
    Path({str(col_w)!r}).write_text(json.dumps({{"mid": m_id}}), encoding="utf-8")
    return "queue-accepted"
disp = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={{"codex_local": CodexDesktopAdapter(submitter=_sub)}}, codex_classifier=lambda _a: "local")
now = time.time() + 120.0
disp.reconcile_startup(now=now, stale_attempt_s=30.0)
disp.run_once(worker_id="r1", now=now)
disp.revert_route("codex_local", now=now + 5.0)
WakeQueue(bus, dispatch=_leg, codex_classifier=lambda _a: "local").recover()
disp.run_once(worker_id="r2", now=now + 300.0)
rec = disp.get_record({mid_w!r}, {LOCAL!r})
assert rec is not None and rec["outcome_reason"] in ("uncertain", "uncertain_exhausted")
disp.close()
""",
        env_w,
        expect_rc=0,
    )
    assert not col_w.exists()

    # (b) WakeQueue crashes after on_reserved_write before dispatch call.
    home_l = tmp_path / "home_l"
    col_l = tmp_path / "col_l.jsonl"
    bus_l = Bus(StorageLayout.resolve(home=home_l))
    for addr in (SENDER, LOCAL):
        bus_l.change(addr)
    mid_l = bus_l.send(SENDER, LOCAL, "res-l", "c-rl", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    env_l = {"HOME": str(home_l), "FULCRUM_HOME": str(home_l), "PYTHONPATH": src_root, "PATH": "/usr/bin:/bin"}
    _run_py(
        f"""
import os
from fulcrum.bus import Bus
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue
bus = Bus(StorageLayout.resolve())
WakeQueue(bus, dispatch=lambda *_a: os._exit(12), codex_classifier=lambda _a: "local").attempt({LOCAL!r}, {mid_l!r})
""",
        env_l,
        expect_rc=12,
    )
    _run_py(
        f"""
import json, time
from pathlib import Path
from fulcrum.bus import Bus
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue
bus = Bus(StorageLayout.resolve())
def _sub(item):
    Path({str(col_l)!r}).write_text(json.dumps({{"mid": item.message_id}}), encoding="utf-8")
    return AdapterResult("accepted", "bad")
def _leg(_to, _s, m_id):
    Path({str(col_l)!r}).write_text(json.dumps({{"mid": m_id}}), encoding="utf-8")
    return "queue-accepted"
WakeQueue(bus, dispatch=_leg, codex_classifier=lambda _a: "local").recover()
disp = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={{"codex_local": CodexDesktopAdapter(submitter=_sub)}}, codex_classifier=lambda _a: "local")
disp.conn.execute("INSERT OR REPLACE INTO routes(route, mode, updated_at) VALUES ('codex_local', 'active', 1.0)"); disp.conn.commit()
recover_signed_inbox(bus, disp)
disp.run_once(worker_id="r1", now=time.time() + 120.0)
disp.run_once(worker_id="r2", now=time.time() + 300.0)
disp.close()
""",
        env_l,
        expect_rc=0,
    )
    assert not col_l.exists()


def test_subprocess_wake_crash_after_effect_before_receipt_never_replays(tmp_path: Path) -> None:
    """WakeQueue crash after effect and before final receipt produces exactly 1 total effect."""
    home = tmp_path / "home"
    collector = tmp_path / "wake_eff.jsonl"
    bus = Bus(StorageLayout.resolve(home=home))
    for addr in (SENDER, LOCAL):
        bus.change(addr)
    mid = bus.send(SENDER, LOCAL, "wake-eff", "c-we", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    env = {"HOME": str(home), "FULCRUM_HOME": str(home), "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"), "PATH": "/usr/bin:/bin"}
    _run_py(
        f"""
import json, os
from pathlib import Path
from fulcrum.bus import Bus
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue
def _leg(to, _s, m_id):
    with Path({str(collector)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"mid": m_id, "to": to, "src": "wake-crash"}}) + "\\n")
        fh.flush()
        os.fsync(fh.fileno())
    os._exit(13)
WakeQueue(Bus(StorageLayout.resolve()), dispatch=_leg, codex_classifier=lambda _a: "local").attempt({LOCAL!r}, {mid!r})
""",
        env,
        expect_rc=13,
    )
    _run_py(
        f"""
import json, time
from pathlib import Path
from fulcrum.bus import Bus
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue
bus = Bus(StorageLayout.resolve())
def _sub(item):
    with Path({str(collector)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"mid": item.message_id, "src": "worker"}}) + "\\n")
    return AdapterResult("accepted", "bad")
def _leg(_to, _s, m_id):
    with Path({str(collector)!r}).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({{"mid": m_id, "src": "wake-replay"}}) + "\\n")
    return "queue-accepted"
disp = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={{"codex_local": CodexDesktopAdapter(submitter=_sub)}}, codex_classifier=lambda _a: "local")
disp.conn.execute("INSERT OR REPLACE INTO routes(route, mode, updated_at) VALUES ('codex_local', 'active', 1.0)"); disp.conn.commit()
recover_signed_inbox(bus, disp)
disp.run_once(worker_id="w1", now=time.time() + 120.0)
disp.revert_route("codex_local")
WakeQueue(bus, dispatch=_leg, codex_classifier=lambda _a: "local").recover()
disp.close()
""",
        env,
        expect_rc=0,
    )
    effects = [json.loads(line) for line in collector.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert effects == [{"mid": mid, "to": LOCAL, "src": "wake-crash"}]


@pytest.mark.parametrize("worker_first", [True, False])
def test_reverse_active_to_legacy_switch_concurrency_both_orders(tmp_path: Path, worker_first: bool) -> None:
    """active->legacy switch with barriers produces <= 1 effect total in both thread orderings."""
    bus = _setup_bus(tmp_path)
    mid = bus.send(SENDER, LOCAL, "rev-sw", "c-rsw", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    clf = lambda _a: "local"  # noqa: E731
    worker_calls: list[str] = []
    legacy_calls: list[str] = []
    entered = threading.Barrier(2, timeout=5.0)
    release = threading.Barrier(2, timeout=5.0)
    errors: list[BaseException] = []

    def _w_sub(item: DispatchTarget) -> AdapterResult:
        worker_calls.append(item.message_id)
        if worker_first:
            entered.wait()
            release.wait()
        return AdapterResult("accepted", "ok")

    def _l_sub(_to: str, _s: str, m_id: str) -> str:
        legacy_calls.append(m_id)
        return "queue-accepted"

    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter(submitter=_w_sub)},
        is_revoked=lambda a: a in bus.revoked_addresses(),
        codex_classifier=clf,
    )
    wq = WakeQueue(bus, dispatch=_l_sub, codex_classifier=clf)
    try:
        disp.conn.execute("INSERT OR REPLACE INTO routes(route, mode, updated_at) VALUES ('codex_local', 'active', 1.0)"); disp.conn.commit()
        recover_signed_inbox(bus, disp, codex_classifier=clf)

        def _t_worker() -> None:
            try:
                if not worker_first:
                    entered.wait()
                    release.wait()
                disp.run_once(worker_id="w-rev")
            except BaseException as exc:
                errors.append(exc)

        def _t_revert() -> None:
            try:
                if worker_first:
                    entered.wait()
                disp.revert_route("codex_local")
                wq.recover()
                if not worker_first:
                    entered.wait()
                release.wait()
            except BaseException as exc:
                errors.append(exc)

        t1 = threading.Thread(target=_t_worker)
        t2 = threading.Thread(target=_t_revert)
        t1.start()
        t2.start()
        t1.join(timeout=8.0)
        t2.join(timeout=8.0)
        assert not t1.is_alive() and not t2.is_alive()
        assert errors == []
        total = len(worker_calls) + len(legacy_calls)
        assert total == 1, f"worker={worker_calls} legacy={legacy_calls}"
        wq.recover()
        disp.run_once(worker_id="w-after")
        assert len(worker_calls) + len(legacy_calls) == 1
        assert (worker_calls == [mid]) or (legacy_calls == [mid])
    finally:
        disp.close()


def test_durable_no_submitter_to_local_conflict_freezes_in_wake_attempt(tmp_path: Path) -> None:
    """durable (no submitter) -> local flips to codex_target_ambiguous in WakeQueue.attempt."""
    bus = _setup_bus(tmp_path)
    calls: list[str] = []
    router = Router(bus, codex_classifier=lambda _a: "durable")
    disp = router.events._dispatcher()
    try:
        out = router.route(SENDER, {"action": "send", "to": DURABLE, "body": "dur->loc", "correlation": "c-dl", "wake": True})
        mid = out["delivered"][DURABLE]
        assert out["wake_status"] == "durable_no_submitter"
        wq_flip = WakeQueue(bus, dispatch=lambda _t, _s, m: (calls.append(m) or "queue-accepted"), codex_classifier=lambda _a: "local")
        status, attempted = wq_flip.attempt(DURABLE, mid)
        assert status == "codex_target_ambiguous" and attempted is False and calls == []
        rec = disp.get_record(mid, DURABLE)
        assert rec is not None and rec["state"] == "persisted" and rec["outcome_reason"] == "codex_target_ambiguous"
    finally:
        router.events.close()


def test_live_unix_socket_broker_send_reply_and_corrupt_db_fail_closed(tmp_path: Path, monkeypatch) -> None:
    """Live AF_UNIX Server/Handler wired with build_codex_classifier handles send+reply and corrupt DB fails closed."""
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    monkeypatch.setenv("FULCRUM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(tmp_path / "config"))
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
            "host_id": "dot-sock-1",
            "local_proof": False,
            "durable_proof": True,
        },
    )
    monkeypatch.setattr(broker, "runtime_of", lambda _pid: "agy")
    layout = StorageLayout.resolve()
    bus = Bus(layout)
    bus.change(SENDER)
    bus.change(DURABLE)
    sock_path = bus.root / "broker.sock"
    with broker.Server(str(sock_path), broker.Handler) as srv:
        srv.router = Router(bus, codex_classifier=codex_host.build_codex_classifier(bus.layout))
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            res = broker.request(bus, SENDER, {"action": "send", "to": DURABLE, "body": "via sock", "correlation": "c-sock", "wake": True})
            assert res["notification"] == "inbox" and res["wake_status"] == "durable_no_submitter"
            mid = res["delivered"][DURABLE]
            monkeypatch.setattr(broker, "runtime_of", lambda _pid: "codex")
            rep = broker.request(bus, DURABLE, {"action": "reply", "id": mid, "body": "reply via sock"})
            assert SENDER in rep["delivered"]
            # Corrupt dispatch.sqlite3 (and remove WAL/SHM) -> fails closed with events-error (no crash/blind wake).
            srv.router.events.close()
            for suffix in ("-wal", "-shm"):
                (bus.root / f"dispatch.sqlite3{suffix}").unlink(missing_ok=True)
            (bus.root / "dispatch.sqlite3").write_bytes(b"corrupt-sqlite-bytes")
            out_err = srv.router._dispatch_wake(SENDER, DURABLE, "c-sock", {"notification_policy": "wake", "delivered": {DURABLE: mid}})
            assert out_err["notification"] == "events-error" and out_err["wake_status"] == "events-error"
            with pytest.raises(sqlite3.DatabaseError):
                srv.router.wakes.attempt(DURABLE, mid)
        finally:
            srv.shutdown()
            srv.router.events.close()
