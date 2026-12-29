"""Comprehensive Fulcrum v0.4.5 Codex readiness and Round-2 remediation tests (P1 #1-6, P2 #7-13)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_host, events_worker, wake
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.codex_host import (
    CodexHostUnavailableError,
    build_codex_classifier,
    resolve_approved_host_source,
    resolve_local_host_id,
)
from fulcrum.codex_queue import is_codex_queue_transport_ready, resolve_codex_queue_config
from fulcrum.codex_readiness import evaluate_codex_readiness, verify_route_promotion_readiness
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
    resolve_adapter_capabilities,
)
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import CLEAR_ENV_KEYS, configure_strict_codex_readiness, make_host_record

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE)
LOCAL_ADDR = "codex:11111111-1111-4111-8111-111111111111"
REMOTE_ADDR = "codex:22222222-2222-4222-8222-222222222222"
SENDER = "agy:99999999-9999-4999-8999-999999999999"


@pytest.fixture
def isolated_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StorageLayout:
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    for key in ("FULCRUM_STATE_DIR", "FULCRUM_NOTIFY_STATE_DIR", "FULCRUM_CONFIG_DIR", "FULCRUM_CODEX_POLICY", "FULCRUM_CODEX_BIN", *CLEAR_ENV_KEYS):
        monkeypatch.delenv(key, raising=False)
    return StorageLayout.resolve()


def _make_bus(layout: StorageLayout) -> Bus:
    bus = Bus(layout)
    for addr in (LOCAL_ADDR, REMOTE_ADDR, SENDER):
        bus.change(addr)
    return bus


def _db_sha(db_path: Path) -> str:
    return hashlib.sha256(db_path.read_bytes()).hexdigest()


def test_default_readiness_preserves_h029_blocks_and_api_enforces_by_default(isolated_env: StorageLayout) -> None:
    """P1 #1 + H-029: EventDispatcher.set_route_mode enforces readiness unconditionally by default."""
    assert resolve_approved_host_source(isolated_env) is None
    remote = CodexRemoteAdapter()
    assert remote.has_authorized_submitter() is False
    assert remote.capabilities().pull_only is True
    assert remote.probe_status(DispatchTarget("00000000-0000-4000-8000-000000000001", REMOTE_ADDR, "codex_remote", "wake", SENDER, "c", 1, 0, 1)) is None

    bus = _make_bus(isolated_env)
    with EventDispatcher(bus.root / "dispatch.sqlite3", layout=isolated_env) as disp:
        for route in ("codex_local", "codex_remote"):
            with pytest.raises(ValueError, match="Cannot promote"):
                disp.set_route_mode(route, "active")
            assert disp.route_modes()[route] == "legacy"

    rep = evaluate_codex_readiness(isolated_env)
    assert rep["effective_policy"] == "transition_observe"
    assert rep["authoritative_source_ready"] is False
    assert rep["authorized_submitter_ready"]["codex_remote"] is False
    assert "codex_policy_not_strict" in rep["routes"]["codex_local"]["promotion_blockers"]
    assert "no_authoritative_host_source" in rep["routes"]["codex_local"]["promotion_blockers"]
    assert "no_authorized_remote_submitter" in rep["routes"]["codex_remote"]["promotion_blockers"]


def test_p1_2_context_binding_policy_conflict_and_route_mismatch(isolated_env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P1 #2: divergent DB, mismatched policy, invalid policy env, and route-swapped adapter all block."""
    bus = _make_bus(isolated_env)
    src = configure_strict_codex_readiness(isolated_env, monkeypatch, local_addrs=[LOCAL_ADDR])
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))

    # Divergent DB path blocked.
    with EventDispatcher(tmp_path / "other.sqlite3", adapters={"codex_local": local_ok}, layout=isolated_env, host_source=src, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="non_canonical_bus_db"):
            disp.set_route_mode("codex_local", "active")

    # Env transition_observe vs dispatcher strict blocked.
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "transition_observe")
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=isolated_env, host_source=src, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="codex_policy_not_strict"):
            disp.set_route_mode("codex_local", "active")

    # Garbage FULCRUM_CODEX_POLICY blocked (error-fallback strict != explicit strict).
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "garbage")
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=isolated_env, host_source=src, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="codex_policy_invalid"):
            disp.set_route_mode("codex_local", "active")

    # Conflicting env vs codex-policy.json blocked.
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")
    isolated_env.config_dir.mkdir(parents=True, exist_ok=True)
    (isolated_env.config_dir / "codex-policy.json").write_text('{"codex_policy":"transition_observe"}', encoding="utf-8")
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=isolated_env, host_source=src, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="codex_policy_conflict"):
            disp.set_route_mode("codex_local", "active")
    (isolated_env.config_dir / "codex-policy.json").unlink()

    # CodexDesktopAdapter mistakenly mapped to codex_remote fails closed.
    assert resolve_adapter_capabilities("codex_remote", local_ok).authorized_submitter_ready is False
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_remote": local_ok}, layout=isolated_env, host_source=src, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="no_authorized_remote_submitter"):
            disp.set_route_mode("codex_remote", "active")

    # Bare lambda classifier without authoritative source is rejected.
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=isolated_env, codex_classifier=lambda _: "local", codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="no_authoritative_host_source"):
            disp.set_route_mode("codex_local", "active")

    # Divergent host_source (src_a != layout's approved src_b) and None approved source are both rejected.
    other_src = lambda addr, _t: make_host_record(addr, "local", resolve_local_host_id(isolated_env), time.time())  # noqa: E731
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=isolated_env, host_source=other_src, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="host_source_conflict"):
            disp.set_route_mode("codex_local", "active")
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: None)
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=isolated_env, host_source=src, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="no_authoritative_host_source"):
            disp.set_route_mode("codex_local", "active")


def test_p1_3_revoked_peer_missing_peers_and_bad_pubkey(isolated_env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """P1 #3: revoked/DB-only rows never authorize; session-policy checked without peers.json; bad hex key rejected."""
    # Missing peers.json must NOT hide malformed session-policy.json.
    bus_root = isolated_env.state_dir / "bus-v1"
    bus_root.mkdir(parents=True, exist_ok=True)
    (bus_root / "session-policy.json").write_text("{bad", encoding="utf-8")
    configure_strict_codex_readiness(isolated_env, monkeypatch, local_addrs=[LOCAL_ADDR])
    assert evaluate_codex_readiness(isolated_env)["registry_corrupt"] is True
    (bus_root / "session-policy.json").unlink()

    bus = _make_bus(isolated_env)
    # Invalid 2-char hex pubkey in peers.json must mark registry_corrupt.
    peers_path = bus.root / "peers.json"
    orig_peers = json.loads(peers_path.read_text(encoding="utf-8"))
    bad_peers = dict(orig_peers)
    bad_peers[LOCAL_ADDR] = "xx"
    peers_path.write_text(json.dumps(bad_peers), encoding="utf-8")
    assert evaluate_codex_readiness(isolated_env)["registry_corrupt"] is True
    peers_path.write_text(json.dumps(orig_peers), encoding="utf-8")

    # Fresh SQLite row for a revoked peer MUST NOT authorize promotion.
    now = time.time()
    mid = bus.send(SENDER, LOCAL_ADDR, "fresh", "c-rev", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL_ADDR]
    with EventDispatcher(bus.root / "dispatch.sqlite3", layout=isolated_env) as disp:
        disp.persist_intent(DispatchTarget(mid, LOCAL_ADDR, "codex_local", "wake", SENDER, "c-rev", 1, now, now + 3600), signal=False, now=now)
    # Revoke both codex peers via session-revocations.json.
    (bus.root / "session-revocations.json").write_text(json.dumps([LOCAL_ADDR, REMOTE_ADDR]), encoding="utf-8")
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "no_positive_local_proof" in json.loads(capsys.readouterr().out)["promotion_blockers"]

    # Also test revocation via session-policy.json.
    (bus.root / "session-revocations.json").unlink()
    pol = bus.session_policy()
    pol["revoked"] = [LOCAL_ADDR, REMOTE_ADDR]
    bus.write_session_policy(pol)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "no_positive_local_proof" in json.loads(capsys.readouterr().out)["promotion_blockers"]


def test_p1_4_and_p1_5_mid_probe_revocation_expiry_and_lock_free_writer(isolated_env: StorageLayout, monkeypatch: pytest.MonkeyPatch) -> None:
    """P1 #4 & P1 #5: probes run outside BEGIN IMMEDIATE; mid-probe revocation and proof expiry abort with ROLLBACK."""
    bus = _make_bus(isolated_env)
    host_id = resolve_local_host_id(isolated_env)
    configure_strict_codex_readiness(isolated_env, monkeypatch, local_addrs=[LOCAL_ADDR])
    # Seed DB first.
    with EventDispatcher(bus.root / "dispatch.sqlite3", layout=isolated_env) as disp:
        disp.set_route_mode("codex_local", "observe")

    # (a) Concurrent SQLite writer must succeed promptly while slow probe runs outside BEGIN IMMEDIATE.
    entered = threading.Event()
    release = threading.Event()
    writer_elapsed: list[float] = []

    def _slow_source(addr: str, _t: float) -> dict[str, Any]:
        entered.set()
        release.wait(timeout=2.0)
        return make_host_record(addr, "local", host_id, time.time()) if addr == LOCAL_ADDR else make_host_record(addr, "durable", "remote", time.time())

    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _slow_source)

    def _writer() -> None:
        assert entered.wait(timeout=2.0)
        t0 = time.monotonic()
        with sqlite3.connect(str(bus.root / "dispatch.sqlite3"), timeout=1.0) as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute("COMMIT")
        writer_elapsed.append(time.monotonic() - t0)
        release.set()

    wt = threading.Thread(target=_writer)
    wt.start()
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 0
    wt.join(timeout=2.0)
    assert writer_elapsed and writer_elapsed[0] < 0.2

    # (b) Mid-probe revocation aborts promotion cleanly.
    with EventDispatcher(bus.root / "dispatch.sqlite3", layout=isolated_env) as disp:
        disp.set_route_mode("codex_local", "observe")
    revoked_once = {"done": False}

    def _revoke_mid_probe(addr: str, _t: float) -> dict[str, Any]:
        if not revoked_once["done"]:
            revoked_once["done"] = True
            (bus.root / "session-revocations.json").write_text(json.dumps([LOCAL_ADDR, REMOTE_ADDR]), encoding="utf-8")
        return make_host_record(addr, "local", host_id, time.time())

    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _revoke_mid_probe)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    (bus.root / "session-revocations.json").unlink()

    # (c) 59.95s-old proof expiring during probe past 60s aborts promotion.
    def _expiring_source(addr: str, _t: float) -> dict[str, Any]:
        obs = time.time() - 59.95
        time.sleep(0.12)
        return make_host_record(addr, "local", host_id, obs)

    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _expiring_source)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    with sqlite3.connect(f"{(bus.root / 'dispatch.sqlite3').resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route='codex_local'").fetchone()[0] == "observe"


def test_p1_6_malformed_notify_and_fifo_secret_never_block_or_leak(isolated_env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """P1 #6: malformed notify.json, non-numeric timeout marker, and FIFO secret never block or echo markers."""
    isolated_env.config_dir.mkdir(parents=True, exist_ok=True)
    notify_path = isolated_env.config_dir / "notify.json"
    marker = "secret-timeout-marker-12345"

    # Malformed notify.json: valid JSON output, zero stderr/stdout prefix noise.
    notify_path.write_text("{not-json", encoding="utf-8")
    assert cli_main(["events", "readiness", "--json"]) == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert json.loads(captured.out)["routes"]["grok"]["authorized_submitter_ready"] is False

    # Non-numeric webhook_timeout marker: never echoed or raised.
    notify_path.write_text(json.dumps({"webhook_url": "https://example.invalid/hook", "webhook_timeout": marker}), encoding="utf-8")
    assert cli_main(["events", "routes"]) == 0
    out = capsys.readouterr().out
    assert marker not in out
    assert json.loads(out)[0]["route"] == "codex_local"
    assert GrokWebhookAdapter.from_notify_config({"webhook_url": "https://example.invalid/hook", "webhook_timeout": marker}).capabilities().authorized_submitter_ready is False

    # FIFO secret file must never block readiness, routes, or Codex promotion.
    fifo = tmp_path / "secret.fifo"
    os.mkfifo(fifo)
    notify_path.write_text(json.dumps({"webhook_url": "https://example.invalid/hook", "secret_file": str(fifo)}), encoding="utf-8")
    assert cli_main(["events", "readiness", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["routes"]["grok"]["authorized_submitter_ready"] is False
    assert GrokWebhookAdapter.from_notify_config({"webhook_url": "https://example.invalid/hook", "secret_file": str(fifo)}).capabilities().authorized_submitter_ready is False

    # Codex promotion still succeeds despite broken webhook config.
    _make_bus(isolated_env)
    configure_strict_codex_readiness(isolated_env, monkeypatch, local_addrs=[LOCAL_ADDR])
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 0


def test_p2_7_refused_cli_promotion_never_creates_or_mutates_db(isolated_env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """P2 #7 + D7: refused promotion leaves absent DB absent, 5-route DB with 5 routes, full WAL/DELETE DB byte-identical, zero pulses."""
    from fulcrum import events_store

    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    bus_root = isolated_env.state_dir / "bus-v1"
    bus_root.mkdir(parents=True, exist_ok=True)
    db_path = bus_root / "dispatch.sqlite3"
    assert not db_path.exists()
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert not db_path.exists() and pulses == []
    assert json.loads(capsys.readouterr().out)["error"] == "promotion_blocked"

    # Full 6-route + 1-dispatch closed WAL DB stays byte-identical with zero -wal/-shm files created.
    with EventDispatcher(db_path, layout=isolated_env) as disp:
        disp.persist_intent(DispatchTarget("00000000-0000-4000-8000-000000000077", LOCAL_ADDR, "codex_local", "wake", SENDER, "c-p27", 1, time.time(), time.time() + 3600), signal=False)
    for suf in ("-wal", "-shm"):
        assert not Path(f"{db_path}{suf}").exists()
    sha_wal = _db_sha(db_path)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    capsys.readouterr()
    assert _db_sha(db_path) == sha_wal and pulses == []
    assert not Path(f"{db_path}-wal").exists() and not Path(f"{db_path}-shm").exists()

    # Same full DB converted to DELETE journal stays DELETE and byte-identical on late refusal (D7).
    with sqlite3.connect(str(db_path)) as c:
        assert c.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower() == "delete"
        c.commit()
    sha_del = _db_sha(db_path)
    bus = _make_bus(isolated_env)
    host_id = resolve_local_host_id(isolated_env)
    configure_strict_codex_readiness(isolated_env, monkeypatch, local_addrs=[LOCAL_ADDR])
    def _revoke_mid(addr: str, _t: float) -> dict[str, Any]:
        (bus.root / "session-revocations.json").write_text(json.dumps([LOCAL_ADDR]), encoding="utf-8")
        return make_host_record(addr, "local", host_id, time.time())
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _revoke_mid)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "registry_changed" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert _db_sha(db_path) == sha_del and pulses == []
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("PRAGMA journal_mode").fetchone()[0].lower() == "delete"
    (bus.root / "session-revocations.json").unlink(missing_ok=True)

    # Partial 5-route DB stays exactly 5 routes.
    db_path.unlink()
    with sqlite3.connect(str(db_path)) as c:
        c.execute("CREATE TABLE routes (route TEXT PRIMARY KEY, mode TEXT NOT NULL, updated_at REAL NOT NULL)")
        for r in ("codex_local", "codex_remote", "agy_gui", "agy_cli", "grok"):
            c.execute("INSERT INTO routes VALUES (?, 'legacy', 1.0)", (r,))
        c.commit()
    sha_before = _db_sha(db_path)
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: None)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    capsys.readouterr()
    assert _db_sha(db_path) == sha_before and pulses == []
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT COUNT(*) FROM routes").fetchone()[0] == 5


def test_p2_8_unknown_route_and_codex_remote_wake_corruption(isolated_env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """P2 #8: unknown route fails closed; codex_remote checks wake_state_corrupt."""
    ok, blockers, _rep = verify_route_promotion_readiness(isolated_env, "unknown_route_xyz")
    assert ok is False and blockers == ["unknown_route"]
    bus = _make_bus(isolated_env)
    configure_strict_codex_readiness(isolated_env, monkeypatch, durable_addrs=[REMOTE_ADDR])
    (bus.root / "wake-dispatch.json").write_text("{corrupt", encoding="utf-8")
    ok_r, blockers_r, _rep_r = verify_route_promotion_readiness(isolated_env, "codex_remote")
    assert ok_r is False and "wake_state_corrupt" in blockers_r
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert "wake_state_corrupt" in json.loads(capsys.readouterr().out)["promotion_blockers"]


def test_p2_9_shared_codex_binary_resolution_whitespace_and_home(isolated_env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """P2 #9: FULCRUM_HOME != HOME and padded FULCRUM_CODEX_BIN resolve identically across readiness and wake."""
    fake_home = tmp_path / "real-home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))
    # Binary only in FULCRUM_HOME (not HOME) must be False in BOTH resolver and readiness.
    fulcrum_only_bin = isolated_env.home / ".local" / "bin" / "codex"
    fulcrum_only_bin.parent.mkdir(parents=True, exist_ok=True)
    fulcrum_only_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fulcrum_only_bin.chmod(0o700)
    assert is_codex_queue_transport_ready() is False
    assert resolve_codex_queue_config()[0] == fake_home / ".local" / "bin" / "codex"

    # Whitespace-padded FULCRUM_CODEX_BIN trims cleanly in both readiness and dispatch_codex.
    stub = tmp_path / "spaced-codex"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o700)
    monkeypatch.setenv("FULCRUM_CODEX_BIN", f"  {stub}  ")
    assert is_codex_queue_transport_ready() is True
    assert resolve_codex_queue_config()[0] == stub
    seen: list[Path] = []
    monkeypatch.setattr(wake, "queue_notice", lambda exe, *a, **kw: (seen.append(Path(exe)) or {"status": "queue-accepted"}))
    wake.dispatch_codex(LOCAL_ADDR, SENDER, "00000000-0000-4000-8000-000000000001")
    assert seen == [stub]


def test_p2_10_11_12_13_dispatcher_flag_sanitization_ro_dir_and_telemetry(isolated_env: StorageLayout, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """P2 #10, #11, #12, #13: honest source flag, closed enums, ro-dir safety, and semantic obs age."""
    bus = _make_bus(isolated_env)
    db_path = bus.root / "dispatch.sqlite3"
    default_clf = build_codex_classifier(isolated_env)
    assert default_clf(LOCAL_ADDR) == "unknown"
    with EventDispatcher(db_path, layout=isolated_env, codex_classifier=default_clf) as disp:
        snap = disp.metrics_snapshot()
        assert snap["codex_readiness"]["authoritative_source_ready"] is False
        assert snap["codex_readiness"]["failures"]["no_source"] == 1
        with pytest.raises(ValueError, match="outcome_reason_override"):
            disp.persist_intent(DispatchTarget("00000000-0000-4000-8000-000000000005", LOCAL_ADDR, "codex_local", "wake", SENDER, "c", 1, 1.0, 9999999999.0), outcome_reason_override=f"bad-{LOCAL_ADDR}")

    # Inject rogue UUID reason directly into SQLite -> metrics buckets to 'other' with zero UUID leak.
    with sqlite3.connect(str(db_path)) as c:
        c.execute(
            "INSERT INTO dispatches(message_id,recipient,route,event_type,sender,correlation_id,hop,state,outcome_reason,attempts,persisted_at,created_at_epoch,expires_at_epoch) "
            "VALUES ('00000000-0000-4000-8000-000000000006',?,'codex_local','wake',?,'c',1,'queued',?,0,1.0,1.0,9999999999.0)",
            (LOCAL_ADDR, SENDER, f"leak-{LOCAL_ADDR}"),
        )
        c.commit()
    assert cli_main(["events", "dispatch-metrics", "--db", str(db_path)]) == 0
    m_out = capsys.readouterr().out
    assert not UUID_RE.search(m_out)
    assert json.loads(m_out)["by_reason"].get("other") == 1

    # Closed-enum failure keys in CodexClassifierTelemetry.
    now = 1_700_000_000.0
    host_id = "caraxes"

    def _src(addr: str, _t: float) -> Any:
        if addr == LOCAL_ADDR:
            return make_host_record(addr, "local", host_id, now - 10.0)
        if addr == REMOTE_ADDR:
            # Contradictory record with newer timestamp (age 0) must NOT overwrite last_observation_age_s=10.0!
            return make_host_record(addr, "local", host_id, now, local_proof=True, durable_proof=True)
        if addr == "codex:33333333-3333-4333-8333-333333333333":
            raise TimeoutError("timed out")
        raise CodexHostUnavailableError("down")

    clf = build_codex_classifier(isolated_env, source=_src, expected_local_host_id=host_id, now_fn=lambda: now)
    assert clf(LOCAL_ADDR) == "local"
    assert clf(REMOTE_ADDR) == "ambiguous"
    assert clf("codex:33333333-3333-4333-8333-333333333333") == "ambiguous"
    assert clf("codex:44444444-4444-4444-8444-444444444444") == "unknown"
    tsnap = clf.telemetry_snapshot(now=now)
    assert tsnap["last_observation_age_s"] == 10.0
    assert tsnap["last_valid_proof_age_s"] == 10.0
    assert tsnap["failures"]["invalid_payload"] == 1
    assert tsnap["failures"]["timeout_or_pool"] == 1
    assert tsnap["failures"]["source_unavailable"] == 1

    # Read-only 0500 directory with closed WAL DB returns structured exit 1 without creating WAL/SHM.
    ro_dir = tmp_path / "ro-wal"
    ro_dir.mkdir()
    ro_db = ro_dir / "dispatch.sqlite3"
    with EventDispatcher(ro_db, layout=isolated_env):
        pass
    for suf in ("-wal", "-shm"):
        Path(f"{ro_db}{suf}").unlink(missing_ok=True)
    # In a writable 0700 dir, all three readers leave zero -wal/-shm files (D7).
    before_rw = sorted(p.name for p in ro_dir.iterdir())
    for sub in (["readiness", "--json"], ["routes"], ["dispatch-metrics"]):
        assert cli_main(["events", *sub, "--db", str(ro_db)]) == 0
        capsys.readouterr()
        assert sorted(p.name for p in ro_dir.iterdir()) == before_rw
    ro_dir.chmod(0o500)
    try:
        before_entries = sorted(p.name for p in ro_dir.iterdir())
        for sub in (["readiness", "--json"], ["routes"], ["dispatch-metrics"]):
            rc = cli_main(["events", *sub, "--db", str(ro_db)])
            out_ro = capsys.readouterr().out
            assert sorted(p.name for p in ro_dir.iterdir()) == before_entries
            if os.geteuid() != 0:
                assert rc == 1 and json.loads(out_ro)["error"] == "db_readonly_aux_unavailable"
    finally:
        ro_dir.chmod(0o700)


def test_textual_configuration_never_counts_as_transport(isolated_env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("FULCRUM_CODEX_REMOTE_ENDPOINT", "https://example.invalid/dot")
    monkeypatch.setenv("FULCRUM_AGY_SOCKET", str(tmp_path / "missing-gui.sock"))
    monkeypatch.setenv("FULCRUM_AGY_CLI_SOCKET", str(tmp_path / "missing-cli.sock"))
    monkeypatch.setenv("FULCRUM_CODEX_BIN", str(tmp_path / "missing-codex"))
    monkeypatch.setenv("FULCRUM_MEWIE_SOCKET", str(tmp_path / "missing-mewie.sock"))
    adapters = events_worker.build_live_adapters(isolated_env, notify_cfg={"webhook_url": "https://example.invalid/hook"})
    for r in ("codex_remote", "codex_local", "agy_gui", "agy_cli", "grok", "muse_mewie"):
        assert adapters[r].capabilities().authorized_submitter_ready is False
    gui_sock = tmp_path / "shared.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.bind(str(gui_sock))
        monkeypatch.setenv("FULCRUM_AGY_SOCKET", str(gui_sock))
        monkeypatch.setenv("FULCRUM_AGY_CLI_SOCKET", str(gui_sock))
        assert events_worker.build_live_adapters(isolated_env, notify_cfg={})["agy_cli"].capabilities().authorized_submitter_ready is False
    assert AgyGuiAdapter(socket_exists=lambda: True, forwarder=lambda _: AdapterResult("accepted")).capabilities().authorized_submitter_ready is True
    assert AgyCliAdapter(cli_endpoint="/tmp/x", sender=lambda *_: AdapterResult("accepted"), endpoint_ready=lambda: False).capabilities().authorized_submitter_ready is False
    assert MewieAdapter(socket_path=gui_sock, reader_active=lambda: True).capabilities().supports_status_probe is True
