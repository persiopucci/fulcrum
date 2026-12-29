"""Tests for Fulcrum v0.4.5 Codex readiness telemetry and fail-closed promotion gate."""

from __future__ import annotations

import json
import re
import socket
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_host, events_worker
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.codex_host import (
    CODEX_HOST_SCHEMA,
    CodexHostUnavailableError,
    build_codex_classifier,
    resolve_approved_host_source,
    resolve_local_host_id,
)
from fulcrum.codex_readiness import evaluate_codex_readiness
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import (
    AdapterResult,
    AgyCliAdapter,
    AgyGuiAdapter,
    CodexDesktopAdapter,
    CodexRemoteAdapter,
    DispatchTarget,
    GrokWebhookAdapter,
    MewieAdapter,
)
from fulcrum.storage import StorageLayout

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
LOCAL_ADDR = "codex:11111111-1111-4111-8111-111111111111"
REMOTE_ADDR = "codex:22222222-2222-4222-8222-222222222222"
SENDER = "agy:99999999-9999-4999-8999-999999999999"


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StorageLayout:
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    for key in (
        "FULCRUM_STATE_DIR",
        "FULCRUM_NOTIFY_STATE_DIR",
        "FULCRUM_CONFIG_DIR",
        "FULCRUM_CODEX_POLICY",
        "FULCRUM_CODEX_BIN",
        "FULCRUM_CODEX_SOCKET",
        "FULCRUM_CODEX_RESUME",
        "FULCRUM_CODEX_REMOTE_ENDPOINT",
        "FULCRUM_AGY_SOCKET",
        "FULCRUM_AGY_CLI_SOCKET",
        "FULCRUM_MEWIE_SOCKET",
    ):
        monkeypatch.delenv(key, raising=False)
    return StorageLayout.resolve()


def _record(
    addr: str,
    kind: str,
    host_id: str,
    now_ts: float,
    *,
    local_proof: bool | None = None,
    durable_proof: bool | None = None,
) -> dict[str, Any]:
    return {
        "schema": CODEX_HOST_SCHEMA,
        "address": addr,
        "session_id": addr.split(":", 1)[1],
        "origin": "codex-host-readonly-v1",
        "read_only": True,
        "observed_at_epoch": now_ts,
        "host_kind": kind,
        "host_id": host_id,
        "local_proof": (kind == "local") if local_proof is None else local_proof,
        "durable_proof": (kind == "durable") if durable_proof is None else durable_proof,
    }


def _make_stub_codex(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    stub = tmp_path / "stub-codex"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o700)
    monkeypatch.setenv("FULCRUM_CODEX_BIN", str(stub))
    return stub


def _make_bus(layout: StorageLayout) -> Bus:
    bus = Bus(layout)
    for addr in (LOCAL_ADDR, REMOTE_ADDR, SENDER):
        bus.change(addr)
    return bus


def test_default_readiness_preserves_h029_blocks(isolated_env: StorageLayout) -> None:
    assert resolve_approved_host_source(isolated_env) is None
    remote = CodexRemoteAdapter()
    assert remote.has_authorized_submitter() is False
    assert remote.capabilities().pull_only is True
    assert remote.capabilities().authorized_submitter_ready is False
    assert remote.capabilities().supports_status_probe is False

    rep = evaluate_codex_readiness(isolated_env)
    assert rep["effective_policy"] == "transition_observe"
    assert rep["authoritative_source_ready"] is False
    assert rep["authorized_submitter_ready"]["codex_remote"] is False
    assert rep["routes"]["codex_local"]["promotion_ready"] is False
    assert rep["routes"]["codex_remote"]["promotion_ready"] is False
    assert "codex_policy_not_strict" in rep["routes"]["codex_local"]["promotion_blockers"]
    assert "no_authoritative_host_source" in rep["routes"]["codex_local"]["promotion_blockers"]
    assert "no_authorized_remote_submitter" in rep["routes"]["codex_remote"]["promotion_blockers"]


def test_textual_configuration_never_counts_as_transport(
    isolated_env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("FULCRUM_CODEX_REMOTE_ENDPOINT", "https://example.invalid/dot")
    monkeypatch.setenv("FULCRUM_AGY_SOCKET", str(tmp_path / "missing-gui.sock"))
    monkeypatch.setenv("FULCRUM_AGY_CLI_SOCKET", str(tmp_path / "missing-cli.sock"))
    monkeypatch.setenv("FULCRUM_CODEX_BIN", str(tmp_path / "missing-codex"))
    monkeypatch.setenv("FULCRUM_MEWIE_SOCKET", str(tmp_path / "missing-mewie.sock"))

    adapters = events_worker.build_live_adapters(
        isolated_env, notify_cfg={"webhook_url": "https://example.invalid/hook"}
    )
    assert adapters["codex_remote"].capabilities().authorized_submitter_ready is False
    assert adapters["codex_remote"].capabilities().pull_only is True
    assert adapters["codex_local"].capabilities().authorized_submitter_ready is False
    assert adapters["agy_gui"].capabilities().authorized_submitter_ready is False
    assert adapters["agy_cli"].capabilities().authorized_submitter_ready is False
    assert adapters["grok"].capabilities().authorized_submitter_ready is False
    assert adapters["muse_mewie"].capabilities().authorized_submitter_ready is False
    assert adapters["muse_mewie"].capabilities().pull_only is True

    # Even with socket present and executable codex, FULCRUM_CODEX_RESUME=1 without socket fails readiness.
    _make_stub_codex(tmp_path, monkeypatch)
    assert adapters["codex_local"].capabilities().authorized_submitter_ready is True
    monkeypatch.setenv("FULCRUM_CODEX_RESUME", "1")
    assert adapters["codex_local"].capabilities().authorized_submitter_ready is False
    monkeypatch.delenv("FULCRUM_CODEX_RESUME", raising=False)
    monkeypatch.setenv("FULCRUM_CODEX_SOCKET", str(tmp_path / "missing-codex.sock"))
    assert adapters["codex_local"].capabilities().authorized_submitter_ready is False

    # Same-path GUI/CLI AGY socket is rejected.
    gui_sock = tmp_path / "shared.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.bind(str(gui_sock))
        monkeypatch.setenv("FULCRUM_AGY_SOCKET", str(gui_sock))
        monkeypatch.setenv("FULCRUM_AGY_CLI_SOCKET", str(gui_sock))
        adapters2 = events_worker.build_live_adapters(isolated_env, notify_cfg={})
        assert adapters2["agy_cli"].capabilities().authorized_submitter_ready is False

    # Plaintext non-loopback Grok webhook with secret is still not ready.
    grok_bad = GrokWebhookAdapter(host="example.com", use_tls=False, secret=b"x")
    assert grok_bad.capabilities().authorized_submitter_ready is False
    grok_ok = GrokWebhookAdapter(host="127.0.0.1", port=9999, use_tls=False, secret=b"x")
    assert grok_ok.capabilities().authorized_submitter_ready is True
    assert CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted")).capabilities().authorized_submitter_ready is True
    assert AgyGuiAdapter(socket_exists=lambda: True, forwarder=lambda _: AdapterResult("accepted")).capabilities().authorized_submitter_ready is True
    assert AgyCliAdapter(cli_endpoint="/tmp/x", sender=lambda *_: AdapterResult("accepted"), endpoint_ready=lambda: False).capabilities().authorized_submitter_ready is False
    assert MewieAdapter(socket_path=gui_sock, reader_active=lambda: True).capabilities().supports_status_probe is True


def test_read_only_cli_outputs_leak_no_ids_and_do_not_write(
    isolated_env: StorageLayout, capsys: pytest.CaptureFixture[str]
) -> None:
    missing_db = isolated_env.state_dir / "bus-v1" / "dispatch.sqlite3"
    assert cli_main(["events", "readiness", "--db", str(missing_db), "--json"]) == 0
    raw_missing = capsys.readouterr().out
    assert not missing_db.exists()
    assert not UUID_RE.search(raw_missing)

    bus = _make_bus(isolated_env)
    now = time.time()
    mid = bus.send(SENDER, LOCAL_ADDR, "msg", "corr", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL_ADDR]
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path) as disp:
        disp.persist_intent(
            DispatchTarget(mid, LOCAL_ADDR, "codex_local", "wake", SENDER, "corr", 1, now, now + 3600),
            signal=False,
            outcome_reason_override="codex_target_unknown",
        )
    before = (db_path.stat().st_size, db_path.stat().st_mtime_ns)
    for args in (
        ["events", "readiness", "--db", str(db_path), "--json"],
        ["events", "routes", "--db", str(db_path)],
        ["events", "dispatch-metrics", "--db", str(db_path)],
    ):
        assert cli_main(args) == 0
        out = capsys.readouterr().out
        assert not UUID_RE.search(out), f"UUID leaked in {args}: {out}"
        assert LOCAL_ADDR not in out and REMOTE_ADDR not in out and SENDER not in out
        parsed = json.loads(out)
        if args[1] == "readiness":
            assert parsed["guard_holds"]["codex_target_unknown"] == 1
        elif args[1] == "routes":
            assert len(parsed) == 6
            codex_local = next(r for r in parsed if r["route"] == "codex_local")
            assert codex_local["promotion_ready"] is False
            assert "promotion_blockers" in codex_local
        else:
            assert "codex_readiness" in parsed
            assert parsed["codex_readiness"]["authoritative_source_ready"] is False
    after = (db_path.stat().st_size, db_path.stat().st_mtime_ns)
    assert before == after


@pytest.mark.parametrize(
    "case,expected_blocker",
    [
        ("policy_transition", "codex_policy_not_strict"),
        ("source_none", "no_authoritative_host_source"),
        ("missing_bin", "no_authorized_local_submitter"),
        ("corrupt_wake", "wake_state_corrupt"),
        ("corrupt_peers", "registry_corrupt"),
        ("none_kind", "no_positive_local_proof"),
        ("stale_obs", "no_positive_local_proof"),
        ("durable_only", "no_positive_local_proof"),
        ("timeout_err", "host_source_probe_failed"),
        ("unavailable_err", "host_source_probe_failed"),
    ],
)
def test_cli_set_mode_codex_local_active_refusals(
    isolated_env: StorageLayout,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    case: str,
    expected_blocker: str,
) -> None:
    bus = _make_bus(isolated_env)
    now = time.time()
    host_id = resolve_local_host_id(isolated_env)
    _make_stub_codex(tmp_path, monkeypatch)
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")

    def _local_src(addr: str, _t: float) -> dict[str, Any]:
        return _record(addr, "local", host_id, now)

    source: Any = _local_src
    if case == "policy_transition":
        monkeypatch.setenv("FULCRUM_CODEX_POLICY", "transition_observe")
    elif case == "source_none":
        source = None
    elif case == "missing_bin":
        monkeypatch.setenv("FULCRUM_CODEX_BIN", str(tmp_path / "absent-codex"))
    elif case == "corrupt_wake":
        (bus.root / "wake-dispatch.json").write_text("{corrupt", encoding="utf-8")
    elif case == "corrupt_peers":
        (bus.root / "peers.json").write_text('{"a": 1, "a": 2}', encoding="utf-8")
    elif case == "none_kind":
        source = lambda addr, _t: _record(addr, "none", "", now, local_proof=False, durable_proof=False)  # noqa: E731
    elif case == "stale_obs":
        source = lambda addr, _t: _record(addr, "local", host_id, now - 120.0)  # noqa: E731
    elif case == "durable_only":
        source = lambda addr, _t: _record(addr, "durable", "remote-host", now)  # noqa: E731
    elif case == "timeout_err":
        def _slow(_addr: str, _t: float) -> dict[str, Any]:
            raise RuntimeError("boom")
        source = _slow
    elif case == "unavailable_err":
        def _unavail(_addr: str, _t: float) -> dict[str, Any]:
            raise CodexHostUnavailableError("down")
        source = _unavail

    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _layout: source)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert out["error"] == "promotion_blocked"
    assert expected_blocker in out["promotion_blockers"]
    with EventDispatcher(bus.root / "dispatch.sqlite3") as disp:
        assert disp.route_modes()["codex_local"] == "legacy"


def test_cli_set_mode_codex_remote_active_refused_with_endpoint_string(
    isolated_env: StorageLayout,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    bus = _make_bus(isolated_env)
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")
    monkeypatch.setenv("FULCRUM_CODEX_REMOTE_ENDPOINT", "https://example.invalid/dot")
    now = time.time()
    monkeypatch.setattr(
        codex_host,
        "resolve_approved_host_source",
        lambda _layout: (lambda addr, _t: _record(addr, "durable", "remote-host", now)),
    )
    assert cli_main(["events", "set-mode", "codex_remote", "active", "--json"]) == 1
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is False
    assert "no_authorized_remote_submitter" in out["promotion_blockers"]
    with EventDispatcher(bus.root / "dispatch.sqlite3") as disp:
        assert disp.route_modes()["codex_remote"] == "legacy"


def test_promotion_freezes_divergent_fresh_codex_rows(
    isolated_env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus = _make_bus(isolated_env)
    now = time.time()
    mid_local = bus.send(SENDER, LOCAL_ADDR, "local", "c-loc", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL_ADDR]
    mid_migrated = bus.send(SENDER, REMOTE_ADDR, "mig", "c-mig", ttl=3600, hop=1, broker_wake=True)["delivered"][REMOTE_ADDR]
    host_id = resolve_local_host_id(isolated_env)
    _make_stub_codex(tmp_path, monkeypatch)
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")

    def _source(addr: str, _t: float) -> dict[str, Any]:
        if addr == LOCAL_ADDR:
            return _record(addr, "local", host_id, time.time())
        return _record(addr, "durable", "remote-host", time.time())

    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _layout: _source)
    calls: list[str] = []
    adapter = CodexDesktopAdapter(submitter=lambda item: (calls.append(item.message_id) or AdapterResult("accepted", "ok")))
    with EventDispatcher(
        bus.root / "dispatch.sqlite3",
        adapters={"codex_local": adapter},
        codex_classifier=build_codex_classifier(isolated_env, source=_source),
        codex_policy="strict",
    ) as disp:
        disp.set_route_mode("codex_local", "observe", now=now)
        disp.persist_intent(
            DispatchTarget(mid_local, LOCAL_ADDR, "codex_local", "wake", SENDER, "c-loc", 1, now, now + 3600),
            signal=False,
            now=now,
        )
        disp.persist_intent(
            DispatchTarget(mid_migrated, REMOTE_ADDR, "codex_local", "wake", SENDER, "c-mig", 1, now, now + 3600),
            signal=False,
            now=now,
        )
        disp.set_route_mode("codex_local", "active", now=now + 1.0, enforce_readiness=True)
        migrated_row = disp.get_record(mid_migrated, REMOTE_ADDR)
        assert migrated_row is not None
        assert migrated_row["state"] == "persisted"
        assert migrated_row["outcome_reason"] == "codex_target_ambiguous"
        assert disp.run_once(now=now + 2.0) == 1
        assert calls == [mid_local]


def test_classifier_telemetry_counts_and_latency(isolated_env: StorageLayout) -> None:
    now = 1_700_000_000.0
    host_id = "caraxes"

    def _source(addr: str, _t: float) -> Any:
        if addr == LOCAL_ADDR:
            return _record(addr, "local", host_id, now - 10.0)
        if addr == REMOTE_ADDR:
            return _record(addr, "local", host_id, now - 120.0)
        return "not-json"

    clf = build_codex_classifier(
        isolated_env, source=_source, expected_local_host_id=host_id, now_fn=lambda: now
    )
    assert clf(LOCAL_ADDR) == "local"
    assert clf(REMOTE_ADDR) == "unknown"
    assert clf("codex:33333333-3333-4333-8333-333333333333") == "ambiguous"
    snap = clf.telemetry_snapshot(now=now)
    assert snap["class_coverage"] == {"local": 1, "durable": 0, "unknown": 1, "ambiguous": 1}
    assert snap["failures"]["stale_observation"] == 1
    assert snap["failures"]["invalid_payload"] == 1
    assert snap["last_observation_age_s"] == 10.0
    assert snap["probe_latency_ms"]["samples"] == 3
    assert snap["probe_latency_ms"]["p50"] is not None
    assert not UUID_RE.search(json.dumps(snap))
