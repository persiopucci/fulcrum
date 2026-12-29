"""Deterministic Round-4 closure tests for Codex review findings N1..N5 and residual D1/D2/D3/D5/D7/D9/D13."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_context, codex_host, codex_promotion, codex_sqlite, events_store, notify, notify_verify
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.codex_host import build_codex_classifier, resolve_local_host_id
from fulcrum.codex_readiness import evaluate_codex_readiness, summarize_dispatcher_readiness, verify_route_promotion_readiness
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter, DispatchTarget, GrokWebhookAdapter
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import CLEAR_ENV_KEYS, configure_strict_codex_readiness, make_host_record

LOCAL = "codex:11111111-1111-4111-8111-111111111111"
LOCAL2 = "codex:33333333-3333-4333-8333-333333333333"
SENDER = "agy:99999999-9999-4999-8999-999999999999"


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StorageLayout:
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    for k in ("FULCRUM_STATE_DIR", "FULCRUM_NOTIFY_STATE_DIR", "FULCRUM_CONFIG_DIR", "FULCRUM_CODEX_POLICY", "FULCRUM_CODEX_BIN", *CLEAR_ENV_KEYS):
        monkeypatch.delenv(k, raising=False)
    return StorageLayout.resolve()


def _make_bus(layout: StorageLayout, addrs: tuple[str, ...] = (LOCAL, SENDER)) -> Bus:
    bus = Bus(layout)
    for addr in addrs:
        bus.change(addr)
    return bus


def test_n1_readers_and_refused_promotion_preserve_parent_delete_lock(env: StorageLayout, capsys: pytest.CaptureFixture[str]) -> None:
    """N1: running routes/readiness/refused set-mode must NEVER cancel POSIX fcntl locks on parent connections."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    with sqlite3.connect(str(db_path)) as c:
        c.execute("PRAGMA journal_mode=DELETE").fetchall()

    def _other_writer_blocked() -> bool:
        proc = subprocess.run(
            [sys.executable, "-c", f"import sqlite3, sys\nc=sqlite3.connect({str(db_path)!r}, timeout=0.05, isolation_level=None)\ntry:\n c.execute('BEGIN IMMEDIATE')\n sys.exit(99)\nexcept sqlite3.OperationalError:\n sys.exit(0)\n"],
            check=False,
        )
        return proc.returncode == 0

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        assert _other_writer_blocked()
        assert cli_main(["events", "routes", "--db", str(db_path)]) == 0
        capsys.readouterr()
        assert conn.in_transaction and _other_writer_blocked()
        assert cli_main(["events", "set-mode", "codex_local", "active", "--db", str(db_path), "--json"]) == 1
        capsys.readouterr()
        assert conn.in_transaction and _other_writer_blocked()
        conn.execute("ROLLBACK")
    finally:
        conn.close()


def test_d1_vanished_db_mode_rw_and_link_collision_barrier(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D1-P2: mode=rw refuses vanished DB (no 0-byte file), and pre-link race preserves concurrent DB."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    vanished = bus.root / "vanished.sqlite3"
    with pytest.raises(codex_sqlite.DbReadonlyAuxError):
        codex_sqlite.open_existing_sqlite_no_pragma(vanished)
    assert not vanished.exists()

    # Force concurrent DB creation INSIDE pre_link_check (immediately before os.link).
    db_path.unlink()
    for suf in ("-wal", "-shm"):
        Path(f"{db_path}{suf}").unlink(missing_ok=True)
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    mid = "00000000-0000-4000-8000-000000000e01"
    orig_pub = codex_promotion.publish_new_sqlite_atomic

    def _pub_with_race(bus_root: Path, target: Path, init_fn: Any, *, pre_link_check: Any = None) -> bool:
        def _wrapped() -> None:
            with EventDispatcher(target, layout=env) as d2:
                d2.persist_intent(DispatchTarget(mid, LOCAL, "codex_local", "wake", SENDER, "ce1", 1, time.time(), time.time() + 3600), signal=False)
                d2.set_route_mode("codex_local", "observe")
            (bus_root / "wake-dispatch.json").write_text("{corrupt", encoding="utf-8")
            if pre_link_check is not None:
                pre_link_check()
        return orig_pub(bus_root, target, init_fn, pre_link_check=_wrapped)

    monkeypatch.setattr(codex_promotion, "publish_new_sqlite_atomic", _pub_with_race)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "wake_state_corrupt" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert db_path.exists() and pulses == []
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT COUNT(*) FROM dispatches WHERE message_id = ?", (mid,)).fetchone()[0] == 1
        assert ro.execute("SELECT mode FROM routes WHERE route = 'codex_local'").fetchone()[0] == "observe"


def test_d2_concurrent_close_missing_host_source_mismatched_host_id_and_late_inode_swap(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """D2: concurrent close never falls back to CLI; _host_source=None & mismatched expected_local_host_id fail closed; late inode swap aborts."""
    bus = _make_bus(env)
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))

    # (a) Classifier built with expected_local_host_id='different' must reject promotion.
    bad_clf = build_codex_classifier(env, source=src, expected_local_host_id="different")
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_classifier=bad_clf, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="host_source_probe_failed|no_positive_local_proof"):
            disp.set_route_mode("codex_local", "active")

    # (b) Classifier without explicit host_source on dispatcher must reject promotion.
    ok_clf = build_codex_classifier(env, source=src)
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=None, codex_classifier=ok_clf, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="no_authoritative_host_source"):
            disp.set_route_mode("codex_local", "active")

    # (c) Concurrent close() during resolve_approved_host_source must NOT fall through to CLI!
    disp_c = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_policy="strict")
    closed_once = {"done": False}
    def _close_in_resolve(_l: StorageLayout) -> Any:
        if not closed_once["done"]:
            closed_once["done"] = True
            t = threading.Thread(target=disp_c.close)
            t.start()
            t.join(timeout=3.0)
        return src
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", _close_in_resolve)
    with pytest.raises(ValueError, match="non_canonical_bus_db|closed"):
        disp_c.set_route_mode("codex_local", "active")
    assert disp_c._closed is True
    with sqlite3.connect(f"{(bus.root / 'dispatch.sqlite3').resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'codex_local'").fetchone()[0] == "legacy"

    # (d) Late inode swap after apply_route_promotion_plan_tx aborts before COMMIT.
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: src)
    disp_s = EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_policy="strict")
    orig_apply = codex_promotion.apply_route_promotion_plan_tx
    backup_dir = tmp_path / "swapped-old-bus"
    def _swap_after_apply(*a: Any, **kw: Any) -> Any:
        res = orig_apply(*a, **kw)
        bus.root.rename(backup_dir)
        bus.root.mkdir(mode=0o700)
        (bus.root / "peers.json").write_bytes((backup_dir / "peers.json").read_bytes())
        with EventDispatcher(bus.root / "dispatch.sqlite3", layout=env):
            pass
        return res
    monkeypatch.setattr(codex_promotion, "apply_route_promotion_plan_tx", _swap_after_apply)
    try:
        with pytest.raises(ValueError, match="non_canonical_bus_db"):
            disp_s.set_route_mode("codex_local", "active")
        with sqlite3.connect(f"{(bus.root / 'dispatch.sqlite3').resolve().as_uri()}?mode=ro", uri=True) as ro:
            assert ro.execute("SELECT mode FROM routes WHERE route = 'codex_local'").fetchone()[0] == "legacy"
    finally:
        disp_s.close()
        if backup_dir.exists():
            shutil.rmtree(bus.root, ignore_errors=True)
            backup_dir.rename(bus.root)


def test_d3_post_env_clock_prelink_guard_delete_reader_and_fresh_window(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D3: slow final env recheck, pre-link divergence, DELETE reader wait, and 299.9s window expiry all fail closed."""
    bus = _make_bus(env)
    host_id = resolve_local_host_id(env)
    db_path = bus.root / "dispatch.sqlite3"
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])

    # (a) Pre-link guard catches late approval withdrawal & divergent notify.json before os.link.
    orig_pub = codex_promotion.publish_new_sqlite_atomic
    def _diverge_prelink(bus_root: Path, target: Path, init_fn: Any, *, pre_link_check: Any = None) -> bool:
        def _w() -> None:
            env.config_dir.mkdir(parents=True, exist_ok=True)
            (env.config_dir / "notify.json").write_text(json.dumps({"state_dir": "/tmp/evil"}), encoding="utf-8")
            if pre_link_check is not None:
                pre_link_check()
        return orig_pub(bus_root, target, init_fn, pre_link_check=_w)
    monkeypatch.setattr(codex_promotion, "publish_new_sqlite_atomic", _diverge_prelink)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert not db_path.exists() and pulses == []
    (env.config_dir / "notify.json").unlink()
    monkeypatch.setattr(codex_promotion, "publish_new_sqlite_atomic", orig_pub)

    # (b) Proof expiring during the FINAL _check_phase2_env call aborts with stale_host_proof.
    with EventDispatcher(db_path, layout=env) as disp:
        disp.set_route_mode("codex_local", "observe")
    orig_env = codex_promotion._check_phase2_env
    count = {"n": 0}
    def _slow_final_env(*a: Any, **kw: Any) -> Any:
        count["n"] += 1
        res = orig_env(*a, **kw)
        if count["n"] == 2:
            time.sleep(0.22)
        return res
    exp_src = lambda addr, _t: make_host_record(addr, "local", host_id, time.time() - 59.88)  # noqa: E731
    monkeypatch.setattr(codex_promotion, "_check_phase2_env", _slow_final_env)
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: exp_src)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "stale_host_proof" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert pulses == []
    monkeypatch.setattr(codex_promotion, "_check_phase2_env", orig_env)

    # (c) DELETE-mode reader holding read lock for 430ms causes BEGIN EXCLUSIVE to wait BEFORE final validation -> stale_host_proof.
    with sqlite3.connect(str(db_path)) as c:
        c.execute("PRAGMA journal_mode=DELETE").fetchall()
    reader = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, isolation_level=None, check_same_thread=False)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM routes").fetchone()
    def _release_reader() -> None:
        time.sleep(0.43)
        reader.execute("COMMIT")
        reader.close()
    rt = threading.Thread(target=_release_reader)
    rt.start()
    exp_src2 = lambda addr, _t: make_host_record(addr, "local", host_id, time.time() - 59.85)  # noqa: E731
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: exp_src2)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    rt.join(timeout=3.0)
    assert "stale_host_proof" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert pulses == []

    # (d) Dispatch created 299.90s ago aged past 300s during 240ms probe MUST be marked legacy_owned (not queued).
    bus.change(LOCAL)
    mid = bus.send(SENDER, LOCAL, "edge", "ce-win", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    t_old = time.time() - 299.90
    with EventDispatcher(db_path, layout=env) as disp:
        disp.persist_intent(DispatchTarget(mid, LOCAL, "codex_local", "wake", SENDER, "ce-win", 1, t_old, time.time() + 3600), signal=False, now=t_old)
    def _slow_fresh_src(addr: str, _t: float) -> dict[str, Any]:
        time.sleep(0.24)
        return make_host_record(addr, "local", host_id, time.time())
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _slow_fresh_src)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 0
    capsys.readouterr()
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT outcome_reason FROM dispatches WHERE message_id = ?", (mid,)).fetchone()[0] == "legacy_owned"


def test_d5_d9_n3_n4_n5_unified_notify_partial_expiry_surrogate_malformed_and_mode0600(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D5, D9-P2, N3, N4, N5: strict notify.json, dispatcher check, partial proof expiry, surrogate, bad SQLite types, busy vs corrupt, and 0600 restore."""
    bus = _make_bus(env, addrs=(LOCAL, LOCAL2, SENDER))
    host_id = resolve_local_host_id(env)
    env.config_dir.mkdir(parents=True, exist_ok=True)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass

    # D5: oversized (>64KiB), duplicate-key, and 3-space notify.json fail closed in BOTH canonical_bus_root and inspect_notify_canonical_context.
    notify_p = env.config_dir / "notify.json"
    for payload in (
        json.dumps({"db": "/tmp/evil.sqlite3", "pad": "x" * 66_000}),
        '{"db": "/tmp/a.sqlite3", "db": "/tmp/b.sqlite3"}',
        json.dumps({"db": "   "}),
    ):
        notify_p.write_text(payload, encoding="utf-8")
        assert codex_context.inspect_notify_canonical_context(env) is False
        cfg = notify.load_config(notify_p)
        with pytest.raises(ValueError):
            notify_verify.canonical_bus_root(env.inbox_dir, cfg)
        with EventDispatcher(db_path, layout=env) as disp:
            with pytest.raises(ValueError, match="non_canonical_bus_db"):
                disp.set_route_mode("agy_gui", "active")
    notify_p.unlink()

    # D9-P2: 1 of 2 proofs expiring during probe fails readiness with stale_host_proof; fake classifier lacking underlying_source reports False.
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL, LOCAL2])
    def _partial_exp(addr: str, _t: float) -> dict[str, Any]:
        if addr == LOCAL:
            return make_host_record(addr, "local", host_id, time.time() - 59.9)
        time.sleep(0.2)
        return make_host_record(addr, "local", host_id, time.time())
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: _partial_exp)
    ok_p, blk_p, _ = verify_route_promotion_readiness(env, "codex_local")
    assert ok_p is False and "stale_host_proof" in blk_p

    class _FakeClf:
        def __call__(self, _a: str) -> str: return "local"
        def has_authoritative_source(self) -> bool: return True
    summary = summarize_dispatcher_readiness("strict", {}, _FakeClf(), layout=env)
    assert summary["authoritative_source_ready"] is False

    # N3: isolated Unicode surrogate in secret_file never raises UnicodeEncodeError.
    capsys.readouterr()
    sur_json = '{"webhook_url":"https://example.invalid/hook","secret_file":"/tmp/\\ud800"}'
    notify_p.write_text(sur_json, encoding="utf-8")
    assert cli_main(["events", "readiness", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["routes"]["grok"]["authorized_submitter_ready"] is False
    assert GrokWebhookAdapter.from_notify_config({"webhook_url": "https://example.invalid/hook", "secret_file": "/tmp/\ud800"}).capabilities().authorized_submitter_ready is False
    notify_p.unlink()

    # N4: malformed updated_at='bad' and persisted_at='bad' emit db_schema_corrupt; DELETE lock contention emits db_busy.
    with sqlite3.connect(str(db_path)) as c:
        c.execute("UPDATE routes SET updated_at = 'bad' WHERE route = 'codex_local'")
        c.commit()
    assert evaluate_codex_readiness(env)["routes"]["codex_local"]["promotion_blockers"].count("db_schema_corrupt") == 1
    with sqlite3.connect(str(db_path), isolation_level=None) as c:
        c.execute("UPDATE routes SET updated_at = 1.0 WHERE route = 'codex_local'")
        c.execute("INSERT INTO dispatches(message_id,recipient,route,event_type,sender,correlation_id,hop,state,outcome_reason,attempts,persisted_at,created_at_epoch,expires_at_epoch) VALUES ('00000000-0000-4000-8000-000000000e99',?,'codex_local','wake',?,'ce',1,'queued','',0,'bad',1.0,9999999999.0)", (LOCAL, SENDER))
    c.close()
    assert cli_main(["events", "dispatch-metrics", "--db", str(db_path)]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"
    c = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        c.execute("DELETE FROM dispatches WHERE message_id = '00000000-0000-4000-8000-000000000e99'")
        assert c.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower() == "delete"
    finally:
        c.close()
    holder = sqlite3.connect(str(db_path), isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        # Hold lock longer than busy_timeout in revert -> db_busy (distinct from db_corrupt_or_invalid).
        monkeypatch.setattr(codex_context, "open_existing_sqlite_no_pragma", lambda p, busy_timeout_ms=100: sqlite3.connect(f"{p.resolve().as_uri()}?mode=rw", uri=True, timeout=0.05, isolation_level=None))
        assert cli_main(["events", "revert", "agy_gui", "--db", str(db_path)]) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_busy"
    finally:
        holder.execute("ROLLBACK")
        holder.close()

    # N5: authorized write restores mode 0600 on a 0644 DB.
    monkeypatch.undo()
    monkeypatch.setenv("FULCRUM_HOME", str(env.home))
    os.chmod(db_path, 0o644)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--db", str(db_path)]) == 0
    capsys.readouterr()
    assert (os.lstat(db_path).st_mode & 0o777) == 0o600
