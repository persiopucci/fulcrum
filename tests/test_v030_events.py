"""Scale, concurrency, recovery, and adapter safety tests for Fulcrum v0.3.0 events."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import stat
import threading
import time
from pathlib import Path

import pytest

from fulcrum.cli import main as cli_main
from fulcrum.events import EventDispatcher, route_for_address
from fulcrum.events_adapters import (
    VALID_ROUTES,
    AdapterResult,
    AgyCliAdapter,
    AgyGuiAdapter,
    CodexDesktopAdapter,
    CodexRemoteAdapter,
    DispatchTarget,
    GrokWebhookAdapter,
    MewieAdapter,
    build_capabilities_matrix,
)
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import seed_route_mode_sql


def _uid(idx: int) -> str:
    return f"00000000-0000-4000-8000-{idx:012x}"


def _target(
    idx: int,
    *,
    recipient: str = "codex:00000000-0000-0000-0000-000000000001",
    sender: str = "agy:00000000-0000-0000-0000-000000000002",
    route: str = "codex_local",
    corr: str | None = None,
    hop: int = 1,
    created: float = 1000.0,
    expires: float = 999999.0,
) -> DispatchTarget:
    return DispatchTarget(
        message_id=_uid(idx),
        recipient=recipient,
        route=route,
        event_type="wake",
        sender=sender,
        correlation_id=corr or f"corr-{idx % 50}",
        hop=hop,
        created_at_epoch=created + idx * 0.0001,
        expires_at_epoch=expires,
    )


def test_10200_synthetic_deliveries_scale_recovery_and_latency(tmp_path: Path) -> None:
    db_path = tmp_path / "state" / "dispatch.sqlite3"
    counts: dict[str, int] = {}

    class FastAdapter:
        def __init__(self, route_name: str, outcome: str = "accepted") -> None:
            self.route_name = route_name
            self._outcome = outcome

        def dispatch(self, item: DispatchTarget, batch=None) -> AdapterResult:
            for target in (batch or [item]):
                key = f"{target.message_id}:{target.recipient}"
                counts[key] = counts.get(key, 0) + 1
            return AdapterResult(outcome=self._outcome, batch_ms=0.2, network_ms=0.4)  # type: ignore[arg-type]

        def probe_status(self, item: DispatchTarget):
            return None

    adapters = {
        "codex_local": FastAdapter("codex_local", "native_started"),
        "agy_gui": FastAdapter("agy_gui", "accepted"),
        "grok": FastAdapter("grok", "accepted"),
    }
    disp = EventDispatcher(
        db_path,
        adapters=adapters,
        max_inflight_per_recipient=64,
        codex_classifier=lambda _a: "local",
    )  # type: ignore[arg-type]
    try:
        assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        assert disp.conn is not None
        assert disp.conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert disp.conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1

        for r in ("codex_local", "agy_gui", "grok"):
            seed_route_mode_sql(disp, r, "active")

        recipients = [
            ("codex:00000000-0000-0000-0000-000000000101", "codex_local"),
            ("codex:00000000-0000-0000-0000-000000000102", "codex_local"),
            ("agy:00000000-0000-0000-0000-000000000201", "agy_gui"),
            ("grok:agent1", "grok"),
        ]
        total = 10200
        for burst_start in range(0, total, 100):
            now_t = time.time()
            with disp._tx():
                for i in range(burst_start, burst_start + 100):
                    rec, route = recipients[i % len(recipients)]
                    disp.conn.execute(
                        """
                        INSERT INTO dispatches (
                            message_id, recipient, route, event_type, sender, correlation_id, hop,
                            source_type, expect_reply, is_receipt, is_terminal_reply, state,
                            outcome_reason, persisted_at, created_at_epoch, expires_at_epoch, queued_at
                        ) VALUES (?, ?, ?, 'wake', ?, ?, 1, 'bus.v1', 0, 0, 0, 'queued', '', ?, ?, ?, ?)
                        """,
                        (
                            _uid(i),
                            rec,
                            route,
                            "agy:00000000-0000-0000-0000-000000000009",
                            f"corr-{i}",
                            now_t,
                            now_t + i * 1e-6,
                            now_t + 3600.0,
                            now_t,
                        ),
                    )
            assert disp.run_once(max_batch=128) == 100

        crash_t = time.time()
        for j in range(10):
            rec, route = recipients[j % len(recipients)]
            disp.persist_intent(
                _target(total + j, recipient=rec, route=route, corr=f"corr-crash-{j}", created=crash_t, expires=crash_t + 3600),
                signal=False,
                now=crash_t,
            )

        disp.close()
        disp = EventDispatcher(
        db_path,
        adapters=adapters,
        max_inflight_per_recipient=64,
        codex_classifier=lambda _a: "local",
    )  # type: ignore[arg-type]
        drained = 0
        for _ in range(100):
            step = disp.run_once(max_batch=128)
            drained += step
            if step == 0:
                break
        assert drained == 10

        metrics = disp.metrics_snapshot()
        assert metrics["total"] == 10210
        assert metrics["backlog_count"] == 0
        assert metrics["empty_queue_ai_calls"] == 0
        assert all(v == 1 for v in counts.values())
        assert metrics["stage_latency_ms"]["persist_to_attempt"]["p95"] is not None
        assert metrics["stage_latency_ms"]["persist_to_attempt"]["p95"] < 1000.0
    finally:
        disp.close()


def test_crash_and_exhaustion_reconcile_without_loops_or_blind_resends(tmp_path: Path) -> None:
    calls: list[str] = []
    probe_state = {"val": None}

    class CrashProbeAdapter:
        route_name = "codex_local"

        def dispatch(self, item: DispatchTarget, batch=None) -> AdapterResult:
            calls.append(item.message_id)
            return AdapterResult(outcome="ambiguous_outcome", reason="timeout_after_write")

        def probe_status(self, item: DispatchTarget):
            return probe_state["val"]  # type: ignore[return-value]

    db_path = tmp_path / "dispatch.sqlite3"
    disp = EventDispatcher(
        db_path,
        adapters={"codex_local": CrashProbeAdapter()},
        max_attempts=3,
        base_backoff_s=0.01,
        codex_classifier=lambda _a: "local",
    )
    try:
        seed_route_mode_sql(disp, "codex_local", "active")
        t1 = _target(1, corr="c-1", created=100.0, expires=5000.0)
        assert disp.persist_intent(t1, expect_reply=True, signal=True, now=100.0) == "queued"

        assert disp.run_once(now=101.0) == 1
        rec = disp.get_record(t1.message_id, t1.recipient)
        assert rec is not None and rec["outcome_reason"] == "uncertain"
        assert len(calls) == 1

        # Unknown probe status never resends blindly and advances toward acceptance when probe succeeds.
        assert disp.run_once(now=102.0) == 0
        assert len(calls) == 1

        probe_state["val"] = "accepted"  # type: ignore[assignment]
        assert disp.run_once(now=105.0) == 0
        rec = disp.get_record(t1.message_id, t1.recipient)
        assert rec is not None and rec["state"] == "adapter_accepted"
        assert disp.record_native_started(t1.message_id, t1.recipient, at=106.0)
        assert disp.record_reply(t1.message_id, t1.recipient, at=108.0)
        # Late ack must NOT overwrite 'replied' back to 'acked'.
        assert disp.record_ack(t1.message_id, t1.recipient, at=109.0)
        final = disp.get_record(t1.message_id, t1.recipient)
        assert final is not None and final["state"] == "replied" and final["acked_at"] == 109.0

        # Uncertain rows with permanently None probe hit 'uncertain_exhausted' in finite passes without looping.
        probe_state["val"] = None
        t2 = _target(2, corr="c-2", created=200.0, expires=5000.0)
        disp.persist_intent(t2, now=200.0)
        disp.run_once(now=201.0)
        for step_ts in (205.0, 215.0, 235.0, 265.0):
            disp.run_once(now=step_ts)
        r2 = disp.get_record(t2.message_id, t2.recipient)
        assert r2 is not None and r2["outcome_reason"] == "uncertain_exhausted"
        assert disp.metrics_snapshot()["backlog_count"] == 0
    finally:
        disp.close()


def test_fifo_fairness_max_hops_revocation_observe_and_revert(tmp_path: Path) -> None:
    legacy_dir = tmp_path / "legacy_inbox"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "unsigned.json").write_text('{"body":"untrusted"}', encoding="utf-8")

    revoked: set[str] = set()
    dispatched_ids: list[str] = []

    class RecAdapter:
        route_name = "codex_local"

        def dispatch(self, item: DispatchTarget, batch=None) -> AdapterResult:
            dispatched_ids.append(item.message_id)
            return AdapterResult(outcome="accepted")

        def probe_status(self, item: DispatchTarget):
            return None

    disp = EventDispatcher(
        tmp_path / "dispatch.sqlite3",
        adapters={"codex_local": RecAdapter()},
        is_revoked=lambda addr: addr in revoked,
        legacy_inbox_dir=legacy_dir,
        max_hops=4,
        codex_classifier=lambda _a: "local",
    )
    try:
        # Inotify wakes immediately on new legacy file close-write; still treated as data only.
        assert disp.scan_legacy_inbox() == 1
        (legacy_dir / "second.json").write_text('{"body":"still untrusted"}', encoding="utf-8")
        assert disp.wait_for_work(now=time.time()) is True
        assert disp.scan_legacy_inbox() == 1
        assert disp.metrics_snapshot()["total"] == 0

        # Anti-loop and max_hops bounds.
        assert disp.persist_intent(_target(10), is_receipt=True, now=100.0) == "suppressed_silent"
        assert disp.persist_intent(_target(11), is_terminal_reply=True, now=100.0) == "suppressed_silent"
        assert disp.persist_intent(_target(12, sender="codex:1", recipient="codex:1"), now=100.0) == "suppressed_silent"
        assert disp.persist_intent(_target(13, recipient="broadcast"), now=100.0) == "suppressed_silent"
        assert disp.persist_intent(_target(14, hop=5), now=100.0) == "max_hops"

        # Correlation FIFO: if msg A in corr-fifo is backing off / uncertain, msg B in corr-fifo MUST wait!
        seed_route_mode_sql(disp, "codex_local", "active", now=100.0)
        msg_a = _target(20, corr="corr-fifo", created=100.0, expires=500.0)
        msg_b = _target(21, corr="corr-fifo", created=101.0, expires=500.0)
        disp.persist_intent(msg_a, now=100.0)
        disp.persist_intent(msg_b, now=101.0)
        with disp._tx():
            assert disp.conn is not None
            disp.conn.execute(
                "UPDATE dispatches SET outcome_reason = 'pre_send_failed', next_retry_at = 200.0 WHERE message_id = ?",
                (msg_a.message_id,),
            )
        assert disp.run_once(now=105.0) == 0  # msg_b MUST NOT overtake msg_a!
        # Also verify an older eligible msg_0 IS NOT blocked by a newer deferred msg_b in the same correlation.
        msg_0 = _target(19, corr="corr-fifo", created=90.0, expires=500.0)
        disp.persist_intent(msg_0, now=90.0)
        assert disp.run_once(now=106.0) == 1
        assert disp.run_once(now=200.0) == 1  # msg_a runs next
        assert disp.run_once(now=201.0) == 1  # msg_b runs last
        assert dispatched_ids == [msg_0.message_id, msg_a.message_id, msg_b.message_id]

        # Observe mode handles >128 queued rows across cycles without stalling.
        disp.set_route_mode("codex_local", "observe", now=210.0)
        for idx in range(300, 560):
            disp.persist_intent(_target(idx, corr=f"obs-{idx}", created=210.0, expires=900.0), now=210.0)
        disp.run_once(now=211.0)
        disp.run_once(now=212.0)
        assert disp.conn is not None
        assert disp.conn.execute("SELECT COUNT(*) FROM observe_decisions").fetchone()[0] == 260

        # Revert restores legacy ownership without running further dispatches on active rows.
        rev = disp.revert_route("codex_local", now=215.0)
        assert rev["reconciled_inflight"] == 0
        assert disp.route_modes()["codex_local"] == "legacy"
        assert disp.run_once(now=216.0) == 0
    finally:
        disp.close()


def test_grok_microbatch_chunking_real_http_tls_and_pre_send_errors(tmp_path: Path) -> None:
    received_batches: list[list[str]] = []
    secret = b"wh-secret"

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers["Content-Length"]))
            sig = "sha256=" + hmac.new(secret, raw, hashlib.sha256).hexdigest()
            assert self.headers["X-Fulcrum-Signature"] == sig
            data = json.loads(raw.decode("utf-8"))
            received_batches.append([ev["message_id"] for ev in data["events"]])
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
        grok = GrokWebhookAdapter(host="127.0.0.1", port=port, use_tls=False, secret=secret, max_batch=5, timeout_s=2.0)
        disp = EventDispatcher(tmp_path / "grok.sqlite3", adapters={"grok": grok}, max_inflight_per_recipient=20)
        try:
            disp.set_route_mode("grok", "active", now=100.0)
            for idx in range(12):
                disp.persist_intent(_target(idx, recipient="grok:main", route="grok", corr=f"g-{idx}", created=100.0, expires=9999.0), now=100.0)
            # 12 messages with max_batch=5 -> 3 chunks (5, 5, 2) with 0 silent drops.
            assert disp.run_once(now=100.0, max_batch=12) == 12
            assert [len(b) for b in received_batches] == [5, 5, 2]
            assert disp.metrics_snapshot(now=100.0)["backlog_count"] == 0
        finally:
            disp.close()
    finally:
        server.shutdown()
        server.server_close()

    # Non-loopback plaintext forbidden; connection refused maps to pre_send_failed (retryable); 429 -> ambiguous_outcome.
    item = _target(99, recipient="grok:main", route="grok")
    assert GrokWebhookAdapter(host="example.com", use_tls=False, secret=secret).dispatch(item).reason == "plaintext_non_loopback_forbidden"
    refused = GrokWebhookAdapter(host="127.0.0.1", port=1, use_tls=False, secret=secret, timeout_s=0.5).dispatch(item)
    assert refused.outcome == "pre_send_failed"
    assert GrokWebhookAdapter(host="127.0.0.1", secret=secret, transport=lambda *_: 429).dispatch(item).outcome == "ambiguous_outcome"

    # Non-existent runtime and unknown routes fail closed.
    with pytest.raises(ValueError):
        route_for_address("unknown:session-1")
    with pytest.raises(ValueError):
        route_for_address("agy:session-1", agy_mode="invalid")

    # Concurrent WAL access across threads produces zero SQLite transaction errors.
    cdisp = EventDispatcher(
        tmp_path / "concurrent.sqlite3",
        adapters={"codex_local": CodexDesktopAdapter()},
        codex_classifier=lambda _a: "local",
    )
    try:
        seed_route_mode_sql(cdisp, "codex_local", "active")
        errors: list[Exception] = []

        def writer(offset: int) -> None:
            try:
                for i in range(40):
                    cdisp.persist_intent(_target(offset + i, corr=f"cw-{offset}-{i}"), now=100.0)
                    cdisp.run_once(now=100.0)
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        workers = [threading.Thread(target=writer, args=(k * 100,)) for k in range(3)]
        for w in workers:
            w.start()
        for w in workers:
            w.join(timeout=10.0)
        assert errors == []
    finally:
        cdisp.close()


def test_cli_events_readonly_without_creating_db_and_routes(tmp_path: Path, monkeypatch, capsys) -> None:
    missing_db = tmp_path / "never-created" / "dispatch.sqlite3"
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    monkeypatch.setenv("FULCRUM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(tmp_path / "config"))
    _ = StorageLayout.resolve()

    assert cli_main(["events", "dispatch-metrics", "--db", str(missing_db)]) == 0
    metrics = json.loads(capsys.readouterr().out)
    assert metrics["empty_queue_ai_calls"] == 0
    assert metrics["expired_in_observe"] == 0
    assert metrics["expired_in_legacy"] == 0
    assert not missing_db.exists()

    assert cli_main(["events", "routes", "--db", str(missing_db)]) == 0
    routes = json.loads(capsys.readouterr().out)
    assert len(routes) == 6
    assert not missing_db.exists()

    # Route capability & fail-closed checks on non-Grok adapters.
    item = _target(50, recipient="agy:cli-1", route="agy_cli")
    assert AgyCliAdapter().dispatch(item).reason == "no_cli_endpoint_inbox_only"
    assert AgyGuiAdapter(socket_exists=lambda: False).dispatch(item).outcome == "pre_send_failed"
    assert CodexRemoteAdapter().dispatch(item).outcome == "unavailable"
    assert MewieAdapter(socket_path=tmp_path / "missing.sock").dispatch(item).outcome == "pre_send_failed"
    assert build_capabilities_matrix({r: "legacy" for r in VALID_ROUTES})[0]["status"] == "limited"


def test_dispatch_metrics_expired_non_active_counts(tmp_path: Path, monkeypatch, capsys) -> None:
    from fulcrum import events_store

    db = tmp_path / "metrics.sqlite3"
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    monkeypatch.setenv("FULCRUM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(tmp_path / "config"))
    _ = StorageLayout.resolve()

    disp = EventDispatcher(db)
    try:
        # Empty schema-initialized DB returns zeroes for all counters.
        empty_snap = disp.metrics_snapshot(now=100.0)
        assert empty_snap["backlog_count"] == 0
        assert empty_snap["expired_in_observe"] == 0
        assert empty_snap["expired_in_legacy"] == 0

        disp.set_route_mode("codex_local", "observe", now=100.0)
        disp.set_route_mode("grok", "active", now=100.0)
        # Observe route: 1 live queued, 1 expired queued, 1 expired persisted (signal=False),
        # plus 1 expired queued with retryable/uncertain reasons.
        disp.persist_intent(_target(1, recipient="codex:s1", route="codex_local", corr="obs-live", created=100.0, expires=900.0), now=100.0)
        disp.persist_intent(_target(2, recipient="codex:s2", route="codex_local", corr="obs-exp-1", created=100.0, expires=400.0), now=100.0)
        disp.persist_intent(_target(3, recipient="codex:s3", route="codex_local", corr="obs-exp-2", created=100.0, expires=500.0), signal=False, now=100.0)
        # Included retryable/ambiguous reasons and excluded reasons.
        disp.persist_intent(_target(8, recipient="codex:s4", route="codex_local", corr="obs-ps", created=100.0, expires=350.0), now=100.0)
        disp.persist_intent(_target(9, recipient="codex:s5", route="codex_local", corr="obs-ref", created=100.0, expires=350.0), now=100.0)
        assert disp.conn is not None
        disp.conn.execute("UPDATE dispatches SET outcome_reason='pre_send_failed' WHERE correlation_id='obs-ps'")
        disp.conn.execute("UPDATE dispatches SET outcome_reason='refused' WHERE correlation_id='obs-ref'")
        disp.conn.commit()
        # Suppressed self and broadcast rows must never inflate expired counts.
        disp.persist_intent(
            _target(4, sender="codex:s1", recipient="codex:s1", route="codex_local", corr="obs-self", created=100.0, expires=300.0),
            now=100.0,
        )
        disp.persist_intent(
            _target(10, recipient="broadcast", route="codex_local", corr="obs-bc", created=100.0, expires=300.0),
            now=100.0,
        )
        # Legacy route: 1 expired queued ('uncertain'), 1 live queued.
        disp.persist_intent(_target(5, recipient="agy:cli-1", route="agy_cli", corr="leg-exp", created=100.0, expires=350.0), now=100.0)
        disp.conn.execute("UPDATE dispatches SET outcome_reason='uncertain' WHERE correlation_id='leg-exp'")
        disp.conn.commit()
        disp.persist_intent(_target(6, recipient="agy:cli-2", route="agy_cli", corr="leg-live", created=100.0, expires=950.0), now=100.0)
        # Active route: 1 expired queued must not count under observe or legacy.
        disp.persist_intent(_target(7, recipient="grok:main", route="grok", corr="act-exp", created=100.0, expires=350.0), now=100.0)

        snap = disp.metrics_snapshot(now=500.0)
        assert snap["backlog_count"] == 2
        assert snap["expired_in_observe"] == 3
        assert snap["expired_in_legacy"] == 1

        # Unknown route absent from route_modes falls back to expired_in_legacy.
        fallback_snap = events_store.query_metrics_snapshot(disp.conn, {"grok": "active"}, 0, now=500.0)
        assert fallback_snap["expired_in_observe"] == 0
        assert fallback_snap["expired_in_legacy"] == 4

        # Verify CLI read-only metrics path emits the same keys deterministically with mocked clock.
        monkeypatch.setattr(events_store.time, "time", lambda: 500.0)
        assert cli_main(["events", "dispatch-metrics", "--db", str(db)]) == 0
        cli_snap = json.loads(capsys.readouterr().out)
        assert {
            "total",
            "by_state",
            "by_reason",
            "backlog_count",
            "expired_in_observe",
            "expired_in_legacy",
            "max_queue_age_s",
            "empty_queue_ai_calls",
            "routes",
            "stage_latency_ms",
        } <= set(cli_snap.keys())
        assert cli_snap["expired_in_observe"] == 3
        assert cli_snap["expired_in_legacy"] == 1
        assert cli_snap["backlog_count"] == 2

        # Promoting observe route marks pre-cutover rows legacy_owned and zeroes expired_in_observe.
        from fulcrum.codex_cutover import promote_route_to_active_tx

        with disp._tx():
            assert disp.conn is not None
            promote_route_to_active_tx(disp.conn, "codex_local", 600.0, db_path=db, verified_codex_kinds={})
            disp.conn.execute("UPDATE routes SET mode = 'active', updated_at = 600.0 WHERE route = 'codex_local'")
        after = disp.metrics_snapshot(now=600.0)
        assert after["expired_in_observe"] == 0
        assert after["expired_in_legacy"] == 1
        assert after["by_reason"]["legacy_owned"] == 4
    finally:
        disp.close()
