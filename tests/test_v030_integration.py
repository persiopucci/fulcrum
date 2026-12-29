"""End-to-end live integration tests for v0.3.0 Broker, Notifier, EventsWorker, and CLI cutover."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from fulcrum.broker import Router
from fulcrum.broker_events import pulse_wake_socket, recover_signed_inbox, route_for_runtime_address
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, DispatchTarget
from fulcrum.events_worker import _open_wake_dgram_socket, main as worker_main
from fulcrum.notify import Effects, new_state, run_cycle
from fulcrum.notify_plan import plan, scan
from fulcrum.storage import StorageLayout
from fulcrum.wake import dispatch_antigravity


def _setup_env(tmp_path: Path, monkeypatch) -> StorageLayout:
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    monkeypatch.setenv("FULCRUM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(tmp_path / "config"))
    return StorageLayout.resolve()


def test_router_events_cutover_observe_active_ack_reply_and_revert(tmp_path: Path, monkeypatch) -> None:
    layout = _setup_env(tmp_path, monkeypatch)
    bus = Bus(layout)
    sender = "agy:00000000-0000-4000-8000-000000000001"
    codex = "codex:00000000-0000-4000-8000-000000000002"
    claude = "claude:session-alpha"
    grok = "grok:alpha"
    for addr in (sender, codex, claude, grok):
        bus.change(addr)

    wake_calls: list[str] = []
    router = Router(bus, codex_classifier=lambda _a: "local")
    router.wakes.dispatch = lambda target, _s, mid: (wake_calls.append(f"{target}:{mid}") or "queue-accepted")
    try:
        # 1. Default 'legacy' route + non-events peer (claude) + broadcast never crash Router.
        r1 = router.route(sender, {"action": "send", "to": codex, "body": "Legacy phase", "correlation": "c-leg"})
        m1 = r1["delivered"][codex]
        assert len(wake_calls) == 1
        rec1 = router.events._dispatcher().get_record(m1, codex)
        assert rec1 is not None and rec1["state"] == "queued" and rec1["expect_reply"] == 1
        r_cl = router.route(sender, {"action": "send", "to": claude, "body": "Claude direct"})
        assert claude in r_cl["delivered"]
        r_all = router.route(sender, {"action": "send", "to": "all", "body": "Broadcast all"})
        assert claude in r_all["delivered"] and codex in r_all["delivered"]

        # Acknowledge m1 through Router.route -> updates dispatches.state == 'acked'.
        router.route(codex, {"action": "ack", "id": m1})
        rec1_acked = router.events._dispatcher().get_record(m1, codex)
        assert rec1_acked is not None and rec1_acked["state"] == "acked"

        # 2. Switch codex_local -> 'observe' via CLI: WakeQueue delivers m2; unacked m2 remains before cutover.
        assert cli_main(["events", "set-mode", "codex_local", "observe"]) == 0
        r2 = router.route(sender, {"action": "send", "to": codex, "body": "Observe phase", "correlation": "c-obs"})
        m2 = r2["delivered"][codex]
        assert len(wake_calls) == 2

        # 3. Switch codex_local -> 'active' via CLI: pre-cutover unacked m2 becomes legacy_owned (0 replay!).
        # Satisfy v0.4.5 fail-closed promotion gate (strict policy, stub executable, approved local proof).
        stub_codex = tmp_path / "stub-codex"
        stub_codex.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        stub_codex.chmod(0o700)
        monkeypatch.setenv("FULCRUM_CODEX_BIN", str(stub_codex))
        monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")
        from fulcrum import codex_host

        host_id = codex_host.resolve_local_host_id(bus.layout)
        monkeypatch.setattr(
            codex_host,
            "resolve_approved_host_source",
            lambda _layout: (
                lambda addr, _t: {
                    "schema": codex_host.CODEX_HOST_SCHEMA,
                    "address": addr,
                    "session_id": addr.split(":", 1)[1],
                    "origin": "codex-host-readonly-v1",
                    "read_only": True,
                    "observed_at_epoch": time.time(),
                    "host_kind": "local",
                    "host_id": host_id,
                    "local_proof": True,
                    "durable_proof": False,
                }
            ),
        )
        assert cli_main(["events", "set-mode", "codex_local", "active"]) == 0
        r3 = router.route(sender, {"action": "send", "to": codex, "body": "Active phase", "correlation": "c-act"})
        m3 = r3["delivered"][codex]
        assert r3["notification"] == "events-queued"
        assert r3["wake_status"] == "events-active"
        assert not any(m3 in c for c in wake_calls)

        # Reply on m2 goes to agy_gui (legacy), marks m2 'replied', and reply row has expect_reply == 0.
        r_rep = router.route(codex, {"action": "reply", "id": m2, "body": "Handled"})
        m_rep = r_rep["delivered"][sender]
        disp = router.events._dispatcher()
        rec2_rep = disp.get_record(m2, codex)
        rec_rep = disp.get_record(m_rep, sender)
        assert rec2_rep is not None and rec2_rep["state"] == "replied"
        assert rec_rep is not None and rec_rep["expect_reply"] == 0
        assert disp.record_reply(m_rep, sender) is False

        # WakeQueue.recover skips active codex_local target completely.
        before_rec = list(wake_calls)
        router.wakes.recover()
        assert wake_calls == before_rec

        # Active route dispatches ONLY m3 (never pre-cutover m2 or acked m1).
        dispatched_active: list[str] = []

        class _AcceptAdapter:
            route_name = "codex_local"

            def dispatch(self, item: DispatchTarget, batch=None) -> AdapterResult:
                dispatched_active.append(item.message_id)
                return AdapterResult(outcome="accepted", reason="ok")

            def probe_status(self, item: DispatchTarget):
                return None

        disp._adapters["codex_local"] = _AcceptAdapter()
        assert disp.run_once(now=time.time()) == 1
        assert dispatched_active == [m3]
        rec3 = disp.get_record(m3, codex)
        assert rec3 is not None and rec3["state"] == "adapter_accepted"

        # 4. Revert codex_local -> 'legacy': WakeQueue.recover MUST NOT blind-resend m3 (adapter_accepted)!
        assert cli_main(["events", "revert", "codex_local"]) == 0
        assert disp.route_modes()["codex_local"] == "legacy"
        router.wakes.recover()
        assert not any(m3 in c for c in wake_calls)
    finally:
        router.events.close()


def test_notify_skips_active_and_mixed_grok_names_plus_fail_closed_sqlite(tmp_path: Path, monkeypatch) -> None:
    layout = _setup_env(tmp_path, monkeypatch)
    secret_path = layout.config_dir / "grok-webhook.secret"
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    secret_bytes = b"top-secret-hmac-key"
    secret_path.write_bytes(secret_bytes)

    received: list[dict] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            sig_hdr = self.headers["X-Fulcrum-Signature"]
            ts_str, _, v1 = sig_hdr.partition(",")
            t_val = int(ts_str.split("=", 1)[1])
            expected = hmac.new(secret_bytes, f"{t_val}.".encode() + raw, hashlib.sha256).hexdigest()
            assert v1 == f"v1={expected}"
            received.append(json.loads(raw.decode("utf-8")))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *_args):
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        cfg_file = layout.config_dir / "notify.json"
        cfg = {
            "recipients": "enrolled",
            "peers_file": "",
            "webhook_url": f"http://127.0.0.1:{port}/hook",
            "secret_file": "~/.config/fulcrum/grok-webhook.secret",
            "grok_names": ["alpha"],
            "fresh_seconds": 7200,
            "reminder_seconds": 0,
            "preview_chars": 0,
            "webhook_timeout": 5,
            "agent_grace_seconds": 600,
            "agent_cooldown_seconds": 1800,
            "codex_wake": "log",
            "codex_bin": "codex",
            "codex_socket": "",
            "done_retention_seconds": 3600,
            "backoff_max_seconds": 60,
        }
        cfg_file.write_text(json.dumps(cfg), encoding="utf-8")

        bus = Bus(layout)
        sender = "agy:00000000-0000-4000-8000-000000000001"
        grok = "grok:alpha"
        grok_excluded = "grok:beta"
        for addr in (sender, grok, grok_excluded):
            bus.change(addr)

        sent_ok = bus.send(sender, grok, "Hello Grok active", correlation="c-grok")
        sent_ex = bus.send(sender, grok_excluded, "Hello excluded", correlation="c-grok-ex")
        mid_ok = sent_ok["delivered"][grok]
        mid_ex = sent_ex["delivered"][grok_excluded]

        # Active grok: notify skips grok:alpha completely.
        assert cli_main(["events", "set-mode", "grok", "active"]) == 0
        notify_paths = {"inbox": layout.inbox_dir, "state": tmp_path / "notify-state", "config": cfg_file}
        unread, _, _ = scan(layout.inbox_dir, new_state(), cfg, time.time())
        decision = plan(unread, new_state(), cfg, time.time(), inbox=layout.inbox_dir)
        assert decision["excluded_by_active_events"] == {grok: 1, grok_excluded: 1}
        assert run_cycle(notify_paths, cfg, Effects(cfg))["notified"] == 0 and received == []

        # fulcrum-events --once dispatches grok:alpha once and marks grok:beta 'refused' (NOT 'adapter_accepted'!).
        assert worker_main(["--once", "--config", str(cfg_file)]) == 0
        assert len(received) == 1 and [m["message_id"] for m in received[0]["messages"]] == [mid_ok]
        disp = EventDispatcher(bus.root / "dispatch.sqlite3")
        try:
            rec_ok = disp.get_record(mid_ok, grok)
            rec_ex = disp.get_record(mid_ex, grok_excluded)
            assert rec_ok is not None and rec_ok["state"] == "adapter_accepted"
            assert rec_ex is not None and rec_ex["state"] == "queued" and rec_ex["outcome_reason"] == "refused"
        finally:
            disp.close()

        # Corrupt dispatch.sqlite3 must fail closed in notify_plan (never silently revert to legacy!).
        (bus.root / "dispatch.sqlite3").write_bytes(b"corrupt-sqlite-header")
        with pytest.raises(sqlite3.DatabaseError):
            plan(unread, new_state(), cfg, time.time(), inbox=layout.inbox_dir)
    finally:
        server.shutdown()
        server.server_close()


def test_starvation_cross_corr_fifo_and_agy_cli_isolation(tmp_path: Path, monkeypatch) -> None:
    layout = _setup_env(tmp_path, monkeypatch)
    bus = Bus(layout)
    gem = tmp_path / ".gemini"
    cli_sid = "11111111-1111-4111-8111-111111111111"
    gui_sid = "22222222-2222-4222-8222-222222222222"
    (gem / "antigravity-cli" / "conversations").mkdir(parents=True)
    (gem / "antigravity-cli" / "conversations" / f"{cli_sid}.db").write_text("", encoding="utf-8")
    (gem / "antigravity" / "conversations").mkdir(parents=True)
    (gem / "antigravity" / "conversations" / f"{gui_sid}.db").write_text("", encoding="utf-8")

    assert route_for_runtime_address(f"agy:{cli_sid}", gemini_root=gem) == "agy_cli"
    assert route_for_runtime_address(f"agy:{gui_sid}", gemini_root=gem) == "agy_gui"
    assert route_for_runtime_address("muse:mewie") == "muse_mewie"

    # AgyCli explicit endpoint MUST NEVER fall back to FULCRUM_AGY_SOCKET even if CLI DB is absent.
    gui_sock = tmp_path / "gui.sock"
    monkeypatch.setenv("FULCRUM_AGY_SOCKET", str(gui_sock))
    assert dispatch_antigravity(f"agy:{cli_sid}", "codex:1", cli_sid, explicit_endpoint="") == "cli-unconfigured"
    assert dispatch_antigravity(f"agy:{cli_sid}", "codex:1", cli_sid, explicit_endpoint=str(gui_sock)) == "invalid-socket"

    # Starvation beyond 256 queued rows & cross-recipient correlation FIFO guard.
    dispatched: list[str] = []

    class _Rec:
        route_name = "codex_local"

        def dispatch(self, item: DispatchTarget, batch=None) -> AdapterResult:
            dispatched.append(item.message_id)
            return AdapterResult(outcome="accepted")

        def probe_status(self, item: DispatchTarget):
            return None

    sock = _open_wake_dgram_socket(bus.root / "events-wake.sock")
    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": _Rec()},
        max_inflight_per_recipient=1,
        extra_wake_fd=sock.fileno(),
        codex_classifier=lambda _a: "local",
    )
    try:
        disp.set_route_mode("codex_local", "active", now=100.0)
        # Jammed recipient C1 with an attempting row + 300 queued rows behind it.
        c1 = "codex:00000000-0000-4000-8000-000000000101"
        c2 = "codex:00000000-0000-4000-8000-000000000102"
        m_jam = DispatchTarget(
            message_id="00000000-0000-4000-8000-000000000001",
            recipient=c1, route="codex_local", event_type="wake",
            sender=f"agy:{gui_sid}", correlation_id="jam-init", hop=1, created_at_epoch=1.0, expires_at_epoch=9999.0,
        )
        disp.persist_intent(m_jam, now=1.0)
        with disp._tx():
            assert disp.conn is not None
            disp.conn.execute(
                "UPDATE dispatches SET state = 'attempting', attempt_started_at = 599.0 WHERE message_id = ?",
                (m_jam.message_id,),
            )
        for i in range(10, 310):
            disp.persist_intent(
                DispatchTarget(
                    message_id=f"00000000-0000-4000-8000-{i:012x}",
                    recipient=c1, route="codex_local", event_type="wake",
                    sender=f"agy:{gui_sid}", correlation_id=f"jam-{i}", hop=1, created_at_epoch=float(i), expires_at_epoch=9999.0,
                ),
                now=float(i),
            )
        # Newer eligible item for c2 in a different correlation MUST NOT be starved behind c1's 300 rows!
        # Meanwhile an item for c2 sharing correlation 'jam-10' (same as older blocked c1 item!) MUST wait!
        shared_later = DispatchTarget(
            message_id="00000000-0000-4000-8000-000000000998",
            recipient=c2, route="codex_local", event_type="wake",
            sender=f"agy:{gui_sid}", correlation_id="jam-10", hop=1, created_at_epoch=500.0, expires_at_epoch=9999.0,
        )
        c2_free = DispatchTarget(
            message_id="00000000-0000-4000-8000-000000000999",
            recipient=c2, route="codex_local", event_type="wake",
            sender=f"agy:{gui_sid}", correlation_id="c2-free", hop=1, created_at_epoch=501.0, expires_at_epoch=9999.0,
        )
        disp.persist_intent(shared_later, now=500.0)
        disp.persist_intent(c2_free, now=501.0)
        assert disp.run_once(now=600.0, max_batch=4) == 1
        assert dispatched == [c2_free.message_id]

        # Drain the self-pipe wakeup from persist_intent; the next wait must sleep without busy-spinning.
        assert disp.wait_for_work(now=600.0) is True
        disp.safety_reconcile_s = 0.12
        t0 = time.monotonic()
        assert disp.wait_for_work(now=600.0) is False
        assert time.monotonic() - t0 >= 0.08
        disp.safety_reconcile_s = 5.0

        pulse_wake_socket(bus.root)
        assert disp.wait_for_work(now=600.0) is True
        assert recover_signed_inbox(bus, disp) == 0
    finally:
        disp.close()
        sock.close()
