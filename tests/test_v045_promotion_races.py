"""Deterministic Round-3 regression tests covering Codex review findings D1..D12."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_host, codex_promotion, codex_queue
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.codex_host import CodexClassifierTelemetry, build_codex_classifier, resolve_local_host_id
from fulcrum.codex_queue import is_codex_queue_transport_ready, resolve_codex_queue_config
from fulcrum.codex_readiness import evaluate_codex_readiness, verify_route_promotion_readiness
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import (
    AdapterResult,
    CodexDesktopAdapter,
    DispatchTarget,
    GrokWebhookAdapter,
    build_capabilities_matrix,
)
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import CLEAR_ENV_KEYS, configure_strict_codex_readiness, make_host_record

LOCAL = "codex:11111111-1111-4111-8111-111111111111"
REMOTE = "codex:22222222-2222-4222-8222-222222222222"
SENDER = "agy:99999999-9999-4999-8999-999999999999"


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StorageLayout:
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    for k in ("FULCRUM_STATE_DIR", "FULCRUM_NOTIFY_STATE_DIR", "FULCRUM_CONFIG_DIR", "FULCRUM_CODEX_POLICY", "FULCRUM_CODEX_BIN", *CLEAR_ENV_KEYS):
        monkeypatch.delenv(k, raising=False)
    return StorageLayout.resolve()


def _make_bus(layout: StorageLayout) -> Bus:
    bus = Bus(layout)
    for addr in (LOCAL, REMOTE, SENDER):
        bus.change(addr)
    return bus


def test_d1_concurrent_db_creation_never_unlinked_on_refusal(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D1: refused CLI promotion (codex_local and agy_gui) must never unlink a DB created concurrently."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    host_id = resolve_local_host_id(env)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    mid = "00000000-0000-4000-8000-000000000d01"
    entered = threading.Event()
    proceed = threading.Event()

    def _race_src(addr: str, _t: float) -> dict[str, Any]:
        if not entered.is_set():
            entered.set()
            assert proceed.wait(timeout=3.0)
            (bus.root / "session-revocations.json").write_text(json.dumps([LOCAL]), encoding="utf-8")
        return make_host_record(addr, "local", host_id, time.time())

    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _race_src)

    def _writer() -> None:
        assert entered.wait(timeout=3.0)
        with EventDispatcher(db_path, layout=env) as disp:
            disp.persist_intent(DispatchTarget(mid, LOCAL, "codex_local", "wake", SENDER, "cd1", 1, time.time(), time.time() + 3600), signal=False)
        proceed.set()

    wt = threading.Thread(target=_writer)
    wt.start()
    rc = cli_main(["events", "set-mode", "codex_local", "active", "--json"])
    wt.join(timeout=3.0)
    assert rc == 1 and db_path.exists()
    capsys.readouterr()
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT COUNT(*) FROM dispatches WHERE message_id = ?", (mid,)).fetchone()[0] == 1

    # Also verify non-Codex agy_gui concurrent creation + corrupt wake-dispatch.json never unlinks DB.
    db_path.unlink()
    for suf in ("-wal", "-shm"):
        Path(f"{db_path}{suf}").unlink(missing_ok=True)
    (bus.root / "session-revocations.json").unlink(missing_ok=True)
    with EventDispatcher(db_path, layout=env) as disp:
        disp.persist_intent(DispatchTarget("00000000-0000-4000-8000-000000000d02", SENDER, "agy_gui", "wake", LOCAL, "cd1g", 1, time.time(), time.time() + 3600), signal=False)
    (bus.root / "wake-dispatch.json").write_text("{corrupt", encoding="utf-8")
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert db_path.exists()
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT COUNT(*) FROM dispatches").fetchone()[0] == 1


def test_d2_dispatcher_binding_source_conflict_replaced_inode_and_closed(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """D2: mismatch between host_source and codex_classifier, replaced DB inode, and closed dispatcher all fail closed."""
    bus = _make_bus(env)
    src_a = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    src_b = lambda addr, _t: make_host_record(addr, "durable", "remote", time.time())  # noqa: E731
    clf_b = build_codex_classifier(env, source=src_b)
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))

    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src_a, codex_classifier=clf_b, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="host_source_conflict"):
            disp.set_route_mode("codex_local", "active")

    # Replaced DB file/inode after open must abort promotion with non_canonical_bus_db.
    disp_rep = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src_a, codex_policy="strict")
    try:
        old_dir = tmp_path / "old-bus-dir"
        bus.root.rename(old_dir)
        bus.root.mkdir(mode=0o700)
        for name in ("peers.json",):
            (bus.root / name).write_bytes((old_dir / name).read_bytes())
        with EventDispatcher(bus.root / "dispatch.sqlite3", layout=env):
            pass
        with pytest.raises(ValueError, match="non_canonical_bus_db"):
            disp_rep.set_route_mode("codex_local", "active")
        with sqlite3.connect(f"{(bus.root / 'dispatch.sqlite3').resolve().as_uri()}?mode=ro", uri=True) as ro:
            assert ro.execute("SELECT mode FROM routes WHERE route = 'codex_local'").fetchone()[0] == "legacy"
    finally:
        disp_rep.close()
        if (tmp_path / "old-bus-dir").exists():
            import shutil
            shutil.rmtree(bus.root, ignore_errors=True)
            (tmp_path / "old-bus-dir").rename(bus.root)

    # Closed dispatcher must reject set_route_mode without opening a CLI connection.
    disp_closed = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src_a, codex_policy="strict")
    disp_closed.close()
    with pytest.raises(ValueError, match="closed"):
        disp_closed.set_route_mode("codex_local", "active")


def test_d3_and_d4_precommit_expiry_revocation_candidate_arrival_and_revert_race(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D3 & D4: late revocation, proof expiry, same-peer new row, and concurrent revert all abort cleanly."""
    bus = _make_bus(env)
    host_id = resolve_local_host_id(env)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env) as disp:
        disp.set_route_mode("codex_local", "observe")

    # (a) Proof expiring between Phase 2 start and pre-COMMIT rolls back with stale_host_proof.
    orig_apply = codex_promotion.apply_route_promotion_plan_tx
    def _slow_apply(*a: Any, **kw: Any) -> int:
        res = orig_apply(*a, **kw)
        time.sleep(0.18)
        return res
    monkeypatch.setattr(codex_promotion, "apply_route_promotion_plan_tx", _slow_apply)
    exp_src = lambda addr, _t: make_host_record(addr, "local", host_id, time.time() - 59.9)  # noqa: E731
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: exp_src)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "stale_host_proof" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    monkeypatch.setattr(codex_promotion, "apply_route_promotion_plan_tx", orig_apply)

    # (b) Concurrent new row for an ALREADY-enrolled peer aborts with concurrent_candidate_arrival.
    inserted = {"done": False}
    def _insert_same_peer(addr: str, _t: float) -> dict[str, Any]:
        if not inserted["done"]:
            inserted["done"] = True
            with EventDispatcher(db_path, layout=env) as d2:
                d2.persist_intent(DispatchTarget("00000000-0000-4000-8000-000000000d41", LOCAL, "codex_local", "wake", SENDER, "cd4", 1, time.time(), time.time() + 3600), signal=False)
        return make_host_record(addr, "local", host_id, time.time())
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _insert_same_peer)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "concurrent_candidate_arrival" in json.loads(capsys.readouterr().out)["promotion_blockers"]

    # (c) Concurrent cli_events("revert", ...) during probe aborts promotion with route_mode_changed (never overwrites legacy).
    reverted = {"done": False}
    def _revert_mid_probe(addr: str, _t: float) -> dict[str, Any]:
        if not reverted["done"]:
            reverted["done"] = True
            assert cli_main(["events", "revert", "codex_local"]) == 0
            capsys.readouterr()
        return make_host_record(addr, "local", host_id, time.time())
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _revert_mid_probe)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "route_mode_changed" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'codex_local'").fetchone()[0] == "legacy"

    # (d) Source approval withdrawn mid-probe aborts promotion.
    calls = {"n": 0}
    real_src = lambda addr, _t: make_host_record(addr, "local", host_id, time.time())  # noqa: E731
    def _approve_once(_l: StorageLayout) -> Any:
        calls["n"] += 1
        return real_src if calls["n"] <= 1 else None
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", _approve_once)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "no_authoritative_host_source" in json.loads(capsys.readouterr().out)["promotion_blockers"]


def test_d5_divergent_notify_allows_revert_but_blocks_promotion(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D5: divergent notify.json overrides never block revert/downgrade, but block active promotion across all 4 keys."""
    bus = _make_bus(env)
    env.config_dir.mkdir(parents=True, exist_ok=True)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env) as disp:
        disp.set_route_mode("agy_gui", "active")
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])

    for key, val in (
        ("peers_file", str(tmp_path / "other-peers.json")),
        ("db", str(tmp_path / "other.sqlite3")),
        ("dispatch_db", str(tmp_path / "other-dispatch.sqlite3")),
        ("state_dir", str(tmp_path / "other-state")),
    ):
        (env.config_dir / "notify.json").write_text(json.dumps({key: val}), encoding="utf-8")
        rep = evaluate_codex_readiness(env)
        assert "non_canonical_bus_db" in rep["routes"]["codex_local"]["promotion_blockers"]
        assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
        assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
        assert cli_main(["events", "revert", "agy_gui"]) == 0
        capsys.readouterr()
        assert cli_main(["events", "set-mode", "agy_gui", "legacy"]) == 0
        capsys.readouterr()


def test_d6_d8_d9_d10_d11_d12_edge_cases(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D6, D8, D9, D10, D11, D12: bounded parsing, relative bin rejection, honest readiness, identity validation, closed matrix/telemetry, corrupt DB."""
    # D6: 401-digit webhook_timeout, unknown ~user secret_file, and NUL peers_file never crash.
    env.config_dir.mkdir(parents=True, exist_ok=True)
    huge_int = int("9" * 401)
    assert GrokWebhookAdapter.from_notify_config({"webhook_url": "https://example.invalid/hook", "webhook_timeout": huge_int}).capabilities().authorized_submitter_ready is False
    assert GrokWebhookAdapter.from_notify_config({"webhook_url": "https://example.invalid/hook", "secret_file": "~no_such_user_xyz/s"}).capabilities().authorized_submitter_ready is False
    (env.config_dir / "notify.json").write_text(json.dumps({"webhook_url": "https://example.invalid/hook", "webhook_timeout": huge_int, "peers_file": "a\x00b"}), encoding="utf-8")
    assert cli_main(["events", "readiness", "--json"]) == 0
    rep = json.loads(capsys.readouterr().out)
    assert rep["routes"]["grok"]["authorized_submitter_ready"] is False
    assert rep["canonical_context_ok"] is False
    (env.config_dir / "notify.json").unlink()

    # D8: relative FULCRUM_CODEX_BIN with separator is rejected by BOTH readiness and queue_notice.
    rel_bin = tmp_path / "stub-rel"
    rel_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    rel_bin.chmod(0o700)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("FULCRUM_CODEX_BIN", "./stub-rel")
    assert resolve_codex_queue_config()[0] is None
    assert is_codex_queue_transport_ready() is False
    assert codex_queue.queue_notice("./stub-rel", "00000000-0000-4000-8000-000000000001", "hi")["status"] == "launcher-unavailable"
    monkeypatch.delenv("FULCRUM_CODEX_BIN")

    # D9: injected unapproved source and strict override on transition_observe report promotion_ready=False; expiry during probe flips readiness False.
    bus = _make_bus(env)
    host_id = resolve_local_host_id(env)
    fake_src = lambda addr, _t: make_host_record(addr, "local", host_id, time.time())  # noqa: E731
    ok, blockers, r_sim = verify_route_promotion_readiness(env, "codex_local", host_source=fake_src, codex_policy="strict")
    assert ok is False and "no_authoritative_host_source" in blockers and "codex_policy_not_strict" in blockers
    assert r_sim["simulated_source"] is True and r_sim["authoritative_source_ready"] is False
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    def _expiring_probe(addr: str, _t: float) -> dict[str, Any]:
        obs = time.time() - 59.95
        time.sleep(0.12)
        return make_host_record(addr, "local", host_id, obs)
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _expiring_probe)
    ok_exp, blk_exp, _ = verify_route_promotion_readiness(env, "codex_local")
    assert ok_exp is False and "no_positive_local_proof" in blk_exp

    # D10: registry rejects unknown:.., invalid revocation entries, and unknown runtime names.
    peers_p = bus.root / "peers.json"
    orig_peers = json.loads(peers_p.read_text(encoding="utf-8"))
    peers_p.write_text(json.dumps({**orig_peers, "unknown:..": "a" * 64}), encoding="utf-8")
    assert evaluate_codex_readiness(env)["registry_corrupt"] is True
    peers_p.write_text(json.dumps(orig_peers), encoding="utf-8")
    (bus.root / "session-revocations.json").write_text(json.dumps(["invalid"]), encoding="utf-8")
    assert evaluate_codex_readiness(env)["registry_corrupt"] is True
    (bus.root / "session-revocations.json").unlink()
    (bus.root / "session-policy.json").write_text(json.dumps({"runtimes": {"bogus_rt": True}, "revoked": []}), encoding="utf-8")
    assert evaluate_codex_readiness(env)["registry_corrupt"] is True
    (bus.root / "session-policy.json").unlink()

    # D11: direct build_capabilities_matrix and CodexClassifierTelemetry sanitize free strings & invalid timestamps.
    rows = build_capabilities_matrix(
        {"codex_local": "LEAK_MODE"},
        codex_readiness={"routes": {"codex_local": {"promotion_blockers": ["LEAK_BLOCKER"]}}},
    )
    assert rows[0]["mode"] == "invalid" and rows[0]["promotion_blockers"] == ["promotion_blocked"]
    tel = CodexClassifierTelemetry()
    tel.record("local", latency_ms=1.0, observed_at_epoch=100.0, valid_proof_at_epoch=100.0)
    tel.record("ambiguous", failure="invalid_payload", observed_at_epoch=200.0, valid_proof_at_epoch=200.0)
    snap = tel.snapshot(now=210.0)
    assert snap["last_observation_age_s"] == 110.0 and snap["last_valid_proof_age_s"] == 110.0

    # D12: 800-byte non-SQLite file produces structured exit 1 db_corrupt_or_invalid across all 5 CLI paths (including revert).
    bad_db = bus.root / "dispatch.sqlite3"
    bad_db.write_bytes(b"X" * 800)
    for args in (
        ["events", "readiness", "--db", str(bad_db), "--json"],
        ["events", "routes", "--db", str(bad_db)],
        ["events", "dispatch-metrics", "--db", str(bad_db)],
        ["events", "set-mode", "codex_local", "active", "--db", str(bad_db), "--json"],
        ["events", "revert", "agy_gui", "--db", str(bad_db)],
    ):
        assert cli_main(args) == 1
        parsed = json.loads(capsys.readouterr().out)
        assert parsed.get("error") == "db_corrupt_or_invalid" or "db_corrupt_or_invalid" in parsed.get("promotion_blockers", [])


def test_d3_45k_rows_lock_free_reconciliation_does_not_starve_writers(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D3: reconciling 45,000 missing-envelope rows runs outside BEGIN IMMEDIATE without starving SQLite writers."""
    bus = _make_bus(env)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    db_path = bus.root / "dispatch.sqlite3"
    now = time.time()
    with EventDispatcher(db_path, layout=env) as disp:
        disp.set_route_mode("codex_local", "observe")
    with sqlite3.connect(str(db_path)) as c:
        c.executemany(
            "INSERT INTO dispatches(message_id, recipient, route, event_type, sender, correlation_id, hop, state, outcome_reason, attempts, persisted_at, created_at_epoch, expires_at_epoch) "
            "VALUES (?, ?, 'codex_local', 'wake', ?, 'c-45k', 1, 'queued', '', 0, ?, ?, ?)",
            [(f"00000000-0000-4000-8000-{i:012x}", LOCAL, SENDER, now, now, now + 3600.0) for i in range(45_000)],
        )
        c.commit()

    entered, release = threading.Event(), threading.Event()
    writer_elapsed: list[float] = []
    writer_errors: list[BaseException] = []
    orig_plan = codex_promotion.prepare_route_promotion_plan

    def _wrapped_plan(*a: Any, **kw: Any) -> Any:
        entered.set()
        res = orig_plan(*a, **kw)
        assert release.wait(timeout=3.0)
        return res

    monkeypatch.setattr(codex_promotion, "prepare_route_promotion_plan", _wrapped_plan)

    def _writer() -> None:
        try:
            assert entered.wait(timeout=3.0)
            t0 = time.monotonic()
            with sqlite3.connect(str(db_path), timeout=1.5) as wc:
                wc.execute("BEGIN IMMEDIATE")
                wc.execute("ROLLBACK")
            writer_elapsed.append(time.monotonic() - t0)
        except BaseException as exc:  # pragma: no cover - captured for assertion
            writer_errors.append(exc)
        finally:
            release.set()

    wt = threading.Thread(target=_writer)
    wt.start()
    rc = cli_main(["events", "set-mode", "codex_local", "active", "--json"])
    wt.join(timeout=5.0)
    out = json.loads(capsys.readouterr().out)
    assert writer_errors == [] and writer_elapsed and writer_elapsed[0] < 0.5
    assert rc == 0 and out["legacy_marked"] == 45_000
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'codex_local'").fetchone()[0] == "active"
        assert ro.execute("SELECT COUNT(*) FROM dispatches WHERE outcome_reason = 'legacy_owned'").fetchone()[0] == 45_000
