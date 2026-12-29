"""Deterministic Round-5 closure tests for all Round-4 Codex review findings."""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_context, codex_host, codex_io, codex_promotion, codex_sqlite, events_store, notify, notify_verify
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.codex_host import build_codex_classifier, resolve_local_host_id
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter, DispatchTarget
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import CLEAR_ENV_KEYS, configure_strict_codex_readiness, make_host_record

LOCAL = "codex:11111111-1111-4111-8111-111111111111"
SENDER = "agy:99999999-9999-4999-8999-999999999999"


@pytest.fixture
def env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> StorageLayout:
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    for k in ("FULCRUM_STATE_DIR", "FULCRUM_NOTIFY_STATE_DIR", "FULCRUM_CONFIG_DIR", "FULCRUM_CODEX_POLICY", "FULCRUM_CODEX_BIN", *CLEAR_ENV_KEYS):
        monkeypatch.delenv(k, raising=False)
    return StorageLayout.resolve()


def _make_bus(layout: StorageLayout) -> Bus:
    bus = Bus(layout)
    for addr in (LOCAL, SENDER):
        bus.change(addr)
    return bus


def _other_writer_locked(db_path: Path) -> bool:
    code = (
        f"import sqlite3, sys\nc=sqlite3.connect({str(db_path)!r}, timeout=0.05, isolation_level=None)\n"
        "try:\n c.execute('BEGIN IMMEDIATE'); sys.exit(99)\n"
        "except sqlite3.OperationalError as exc:\n sys.exit(0 if 'locked' in str(exc).lower() else 98)\n"
    )
    return subprocess.run([sys.executable, "-c", code], check=False).returncode == 0


def test_n1_secret_alias_and_hardlinked_notify_preserve_delete_lock(env: StorageLayout, capsys: pytest.CaptureFixture[str]) -> None:
    """N1: secret_file pointing to DB and notify.json hardlinked to DB must NEVER cancel parent POSIX fcntl locks."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    with sqlite3.connect(str(db_path), isolation_level=None) as c:
        assert c.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower() == "delete"
    env.config_dir.mkdir(parents=True, exist_ok=True)
    notify_p = env.config_dir / "notify.json"
    notify_p.write_text(json.dumps({"webhook_url": "https://example.invalid/hook", "secret_file": str(db_path)}), encoding="utf-8")

    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        assert _other_writer_locked(db_path)
        for args in (
            ["events", "routes", "--db", str(db_path)],
            ["events", "readiness", "--db", str(db_path), "--json"],
            ["events", "dispatch-metrics", "--db", str(db_path)],
            ["events", "set-mode", "codex_local", "active", "--db", str(db_path), "--json"],
        ):
            rc = cli_main(args)
            capsys.readouterr()
            assert rc in (0, 1) and conn.in_transaction and _other_writer_locked(db_path)

        # Now hardlink notify.json directly to the active SQLite DB inode.
        notify_p.unlink()
        os.link(db_path, notify_p)
        assert cli_main(["events", "set-mode", "codex_local", "active", "--db", str(db_path), "--json"]) == 1
        assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
        assert conn.in_transaction and _other_writer_locked(db_path)
        conn.execute("ROLLBACK")
    finally:
        conn.close()
        notify_p.unlink(missing_ok=True)


def test_d2a_late_dir_swap_in_final_env_check_aborts_cli_and_dispatcher(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D2a: directory swap during final _check_phase2_env aborts BOTH CLI and EventDispatcher with zero pulses."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    orig_env = codex_promotion._check_phase2_env
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))

    for via_cli in (False, True):
        backup = tmp_path / f"swap-{via_cli}"
        calls = {"n": 0}
        def _swap_last(*a: Any, _calls: dict[str, int] = calls, _backup: Path = backup, **kw: Any) -> Any:
            _calls["n"] += 1
            res = orig_env(*a, **kw)
            if _calls["n"] == 2:
                bus.root.rename(_backup)
                bus.root.mkdir(mode=0o700)
                (bus.root / "peers.json").write_bytes((_backup / "peers.json").read_bytes())
                shutil.copyfile(_backup / "dispatch.sqlite3", bus.root / "dispatch.sqlite3")
                os.chmod(bus.root / "dispatch.sqlite3", 0o600)
            return res
        monkeypatch.setattr(codex_promotion, "_check_phase2_env", _swap_last)
        try:
            if via_cli:
                assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
                assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
            else:
                with EventDispatcher(db_path, adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_policy="strict") as disp:
                    with pytest.raises(ValueError, match="non_canonical_bus_db"):
                        disp.set_route_mode("codex_local", "active")
            for check_db in (db_path, backup / "dispatch.sqlite3"):
                with sqlite3.connect(f"{check_db.resolve().as_uri()}?mode=ro", uri=True) as ro:
                    assert ro.execute("SELECT mode FROM routes WHERE route = 'codex_local'").fetchone()[0] == "legacy"
            assert pulses == []
        finally:
            monkeypatch.setattr(codex_promotion, "_check_phase2_env", orig_env)
            if backup.exists():
                shutil.rmtree(bus.root, ignore_errors=True)
                backup.rename(bus.root)


def test_d2b_and_d9_dynamic_resolver_fake_classifier_and_summary(env: StorageLayout, monkeypatch: pytest.MonkeyPatch) -> None:
    """D2b/D9: A,A,B,A,A flip fails closed; fake probe_for_promotion rejected; metrics_snapshot rejects host_source=None."""
    bus = _make_bus(env)
    host_id = resolve_local_host_id(env)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    src_a = lambda addr, _t: make_host_record(addr, "none", "", time.time(), local_proof=False, durable_proof=False)  # noqa: E731
    src_b = lambda addr, _t: make_host_record(addr, "local", host_id, time.time())  # noqa: E731
    seq = iter([src_a, src_a, src_b, src_a, src_a])
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: next(seq, src_a))
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))
    clf_dyn = build_codex_classifier(env, source=None)
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src_a, codex_classifier=clf_dyn, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="host_source_conflict"):
            disp.set_route_mode("codex_local", "active")

    # Fake object supplying underlying_source() + forged probe_for_promotion() MUST be rejected.
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: src_b)
    fake_called = {"n": 0}
    class _ForgedClf:
        def __call__(self, _a: str) -> str: return "local"
        def underlying_source(self) -> Any: return src_b
        def probe_for_promotion(self, _a: str, **_kw: Any) -> Any:
            fake_called["n"] += 1
            return codex_host.ProbeVerdict("local", None, time.time(), time.time(), 1.0)
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src_b, codex_classifier=_ForgedClf(), codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="no_authoritative_host_source"):
            disp.set_route_mode("codex_local", "active")
        assert fake_called["n"] == 0
        assert disp.metrics_snapshot()["codex_readiness"]["authoritative_source_ready"] is False

    # D9: official bound classifier with host_source=None reports authoritative_source_ready=False in metrics_snapshot.
    bound_clf = build_codex_classifier(env, source=src_b)
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=None, codex_classifier=bound_clf, codex_policy="strict") as disp:
        assert disp.metrics_snapshot()["codex_readiness"]["authoritative_source_ready"] is False


def test_d3_trace_delay_on_update_routes_and_tight_max_age_s(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D3: 240ms delay on UPDATE routes aborts past 60s; classifier max_age_s=0.5 is enforced in Phase 2."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    host_id = resolve_local_host_id(env)
    with EventDispatcher(db_path, layout=env):
        pass
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    exp_src = lambda addr, _t: make_host_record(addr, "local", host_id, time.time() - 59.85)  # noqa: E731
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: exp_src)

    orig_open = codex_promotion.open_existing_sqlite_no_pragma
    trace_hits = {"n": 0}
    def _traced_open(p: Path, *, busy_timeout_ms: int = 5000) -> sqlite3.Connection:
        c = orig_open(p, busy_timeout_ms=busy_timeout_ms)
        def _trace(stmt: str) -> None:
            if stmt.startswith("UPDATE routes SET mode = 'active'"):
                trace_hits["n"] += 1
                time.sleep(0.24)
        c.set_trace_callback(_trace)
        return c
    monkeypatch.setattr(codex_promotion, "open_existing_sqlite_no_pragma", _traced_open)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert trace_hits["n"] == 1
    assert "stale_host_proof" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert pulses == []
    monkeypatch.setattr(codex_promotion, "open_existing_sqlite_no_pragma", orig_open)

    # Tight classifier max_age_s=0.5 with 0.35s proof and 240ms apply delay must abort.
    tight_src = lambda addr, _t: make_host_record(addr, "local", host_id, time.time() - 0.35)  # noqa: E731
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _l: tight_src)
    orig_apply = codex_promotion.apply_route_promotion_plan_tx
    monkeypatch.setattr(codex_promotion, "apply_route_promotion_plan_tx", lambda *a, **kw: (time.sleep(0.24), orig_apply(*a, **kw))[1])
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))
    tight_clf = build_codex_classifier(env, source=tight_src, max_age_s=0.5)
    with EventDispatcher(db_path, adapters={"codex_local": local_ok}, layout=env, host_source=tight_src, codex_classifier=tight_clf, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="stale_host_proof"):
            disp.set_route_mode("codex_local", "active")
    assert pulses == []


def test_d5_agy_prelink_post_reconcile_and_reserved_key(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D5: AGY enforces pre_link_check and post-reconcile notify.json checks; _invalid_notify_config rejected uniformly."""
    bus = _make_bus(env)
    env.config_dir.mkdir(parents=True, exist_ok=True)
    notify_p = env.config_dir / "notify.json"
    db_path = bus.root / "dispatch.sqlite3"
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)

    # Reserved key divergence closed across all loaders.
    notify_p.write_text('{"_invalid_notify_config": true}', encoding="utf-8")
    assert codex_context.inspect_notify_canonical_context(env) is False
    with pytest.raises(ValueError):
        notify_verify.canonical_bus_root(env.inbox_dir, notify.load_config(notify_p))
    capsys.readouterr()
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    notify_p.unlink()

    # AGY new-DB pre_link_check aborts publication when notify.json becomes invalid before os.link.
    orig_pub = codex_context.publish_new_sqlite_atomic
    def _corrupt_pre_link(br: Path, tgt: Path, init_fn: Any, *, pre_link_check: Any = None) -> bool:
        def _w() -> None:
            notify_p.write_text('{"db":"   "}', encoding="utf-8")
            if pre_link_check is not None:
                pre_link_check()
        return orig_pub(br, tgt, init_fn, pre_link_check=_w)
    monkeypatch.setattr(codex_context, "publish_new_sqlite_atomic", _corrupt_pre_link)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert not db_path.exists() and pulses == []
    notify_p.unlink()
    monkeypatch.setattr(codex_context, "publish_new_sqlite_atomic", orig_pub)

    # AGY existing-DB post-reconcile corruption rolls back on both CLI and EventDispatcher, while revert stays free.
    with EventDispatcher(db_path, layout=env):
        pass
    from fulcrum import codex_cutover, events
    orig_prom = codex_cutover.promote_route_to_active_tx
    def _corrupt_after_prom(*a: Any, **kw: Any) -> int:
        res = orig_prom(*a, **kw)
        notify_p.write_text('{"db":"   "}', encoding="utf-8")
        return res
    monkeypatch.setattr(codex_cutover, "promote_route_to_active_tx", _corrupt_after_prom)
    monkeypatch.setattr(events, "promote_route_to_active_tx", _corrupt_after_prom)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert pulses == []
    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "legacy"
    assert cli_main(["events", "revert", "agy_gui", "--json"]) == 0
    capsys.readouterr()
    notify_p.unlink(missing_ok=True)
    with EventDispatcher(db_path, layout=env) as disp:
        with pytest.raises(ValueError, match="non_canonical_bus_db"):
            disp.set_route_mode("agy_gui", "active")
    assert notify_p.exists()
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "legacy"


def test_d7_child_dir_fd_pinning_rejects_swap_with_zero_aux(env: StorageLayout, tmp_path: Path) -> None:
    """D7: live dir swap mid-open returns db_busy with ZERO -wal/-shm files created in replacement closed-WAL dir."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    # Prepare a closed-WAL replacement directory.
    repl_dir = tmp_path / "repl-bus"
    repl_dir.mkdir(mode=0o700)
    shutil.copyfile(db_path, repl_dir / "dispatch.sqlite3")
    rc = sqlite3.connect(str(repl_dir / "dispatch.sqlite3"))
    try:
        rc.execute("UPDATE routes SET mode = 'observe' WHERE route = 'agy_gui'")
        rc.commit()
        rc.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    finally:
        rc.close()
    for suf in ("-wal", "-shm"):
        assert not (repl_dir / f"dispatch.sqlite3{suf}").exists()

    # Keep a live writer on the original DB, then swap bus.root while child runs.
    writer = sqlite3.connect(str(db_path), isolation_level=None)
    orig_dir = tmp_path / "orig-bus-moved"
    try:
        writer.execute("BEGIN")
        swap_stmt = f'Path({json.dumps(str(db_path.parent))}).rename(Path({json.dumps(str(orig_dir))})); Path({json.dumps(str(repl_dir))}).rename(Path({json.dumps(str(db_path.parent))}))'
        script = (
            "import sys\nfrom pathlib import Path\nfrom fulcrum import codex_sqlite\n"
            "db = Path(sys.argv[1])\n"
            f"swap = {swap_stmt!r}\n"
            "old = 'if not _identity_ok_paths(dir_st.st_dev, dir_st.st_ino, st1.st_dev, st1.st_ino): sys.exit(13)'\n"
            "assert old in codex_sqlite._STAGE_HELPER\n"
            "codex_sqlite._STAGE_HELPER = codex_sqlite._STAGE_HELPER.replace(old, old + '\\n    ' + swap, 1)\n"
            "try:\n codex_sqlite.open_readonly_sqlite_no_aux(db); sys.exit(99)\n"
            "except codex_sqlite.DbBusyError:\n sys.exit(0)\n"
        )
        proc = subprocess.run([sys.executable, "-c", script, str(db_path)], check=False, capture_output=True)
        assert proc.returncode == 0, proc.stderr.decode()
        assert orig_dir.exists()
        assert not (bus.root / "dispatch.sqlite3-wal").exists()
        assert not (bus.root / "dispatch.sqlite3-shm").exists()
    finally:
        writer.close()
        if orig_dir.exists():
            shutil.rmtree(bus.root, ignore_errors=True)
            orig_dir.rename(bus.root)


def test_n4_n5_d4_and_bounded_transaction_lock(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """N4, N5, D4, Availability: row 1025 schema scan, missing col, strict AGY types, finite ms, chmod rollback, versionless drift, lock timeout."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    now = time.time()
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    with EventDispatcher(db_path, layout=env):
        pass

    # N4a: bad attempts on row 1,025 detected across ALL 3 readers with exit 1.
    with sqlite3.connect(str(db_path)) as c:
        c.executemany(
            "INSERT INTO dispatches(message_id,recipient,route,event_type,sender,correlation_id,hop,state,outcome_reason,attempts,persisted_at,created_at_epoch,expires_at_epoch) VALUES (?,?,'codex_local','wake',?,'c',1,'queued','',?,?,?,?)",
            [(f"00000000-0000-4000-8000-{i:012x}", LOCAL, SENDER, ("bad" if i == 1024 else 0), now, now, now + 3600) for i in range(1025)],
        )
        c.commit()
    for args in (["events", "readiness", "--db", str(db_path), "--json"], ["events", "routes", "--db", str(db_path)], ["events", "dispatch-metrics", "--db", str(db_path)]):
        assert cli_main(args) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"

    # N4b: isolated single-fault rows: attempt_started_at=1e308, +Inf (9e999), and attempts=1.5 -> db_schema_corrupt.
    for col_sql, val_sql in (("attempt_started_at", "1e308"), ("attempt_started_at", "9e999"), ("attempts", "1.5")):
        with sqlite3.connect(str(db_path)) as c:
            c.execute("DELETE FROM dispatches")
            c.execute(
                f"INSERT INTO dispatches(message_id,recipient,route,event_type,sender,correlation_id,hop,state,outcome_reason,attempts,persisted_at,created_at_epoch,expires_at_epoch,{col_sql}) "
                f"VALUES ('00000000-0000-4000-8000-000000000a01',?,'agy_gui','wake',?,'ca',1,'queued','',0,?,?,?,{val_sql})"
                if col_sql != "attempts"
                else f"INSERT INTO dispatches(message_id,recipient,route,event_type,sender,correlation_id,hop,state,outcome_reason,attempts,persisted_at,created_at_epoch,expires_at_epoch) "
                f"VALUES ('00000000-0000-4000-8000-000000000a01',?,'agy_gui','wake',?,'ca',1,'queued','',{val_sql},?,?,?)",
                (SENDER, SENDER, now, now, now + 3600),
            )
            c.commit()
        assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"
        assert cli_main(["events", "dispatch-metrics", "--db", str(db_path)]) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"

    # N4c: missing routes.updated_at column -> exit 1 db_schema_corrupt on readers.
    with sqlite3.connect(str(db_path)) as c:
        c.execute("DELETE FROM dispatches")
        c.execute("ALTER TABLE routes RENAME COLUMN updated_at TO updated_at_gone")
        c.commit()
    assert cli_main(["events", "routes", "--db", str(db_path)]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"
    with sqlite3.connect(str(db_path)) as c:
        c.execute("ALTER TABLE routes RENAME COLUMN updated_at_gone TO updated_at")
        c.commit()

    # N5: child _FCHMOD_HELPER failure (rc=11) rolls back AGY promotion before COMMIT; mode stays 0644 & legacy.
    os.chmod(db_path, 0o644)
    orig_run = subprocess.run
    def _deny_fchmod_child(cmd: Any, *a: Any, **kw: Any) -> Any:
        if isinstance(cmd, (list, tuple)) and len(cmd) >= 4 and cmd[3] == codex_io._FCHMOD_HELPER:
            return subprocess.CompletedProcess(cmd, 11)
        return orig_run(cmd, *a, **kw)
    monkeypatch.setattr(subprocess, "run", _deny_fchmod_child)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
    assert pulses == []
    assert (os.lstat(db_path).st_mode & 0o777) == 0o644
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "legacy"
    monkeypatch.setattr(subprocess, "run", orig_run)
    with EventDispatcher(db_path, layout=env) as disp:
        os.chmod(db_path, 0o644)
        disp.set_route_mode("agy_gui", "active")
    assert (os.lstat(db_path).st_mode & 0o777) == 0o600

    # D4: versionless SQL mutation of attempts/created_at_epoch between Phase 1 and Phase 2 aborts promotion.
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    mid = bus.send(SENDER, LOCAL, "d4", "cd4", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    with EventDispatcher(db_path, layout=env) as disp:
        disp.persist_intent(DispatchTarget(mid, LOCAL, "codex_local", "wake", SENDER, "cd4", 1, now, now + 3600), signal=False, now=now)
    orig_plan = codex_promotion.prepare_route_promotion_plan
    def _mutate_no_ver(*a: Any, **kw: Any) -> Any:
        res = orig_plan(*a, **kw)
        with sqlite3.connect(str(db_path)) as mc:
            mc.execute("UPDATE dispatches SET attempts = 1, created_at_epoch = 1.0 WHERE message_id = ?", (mid,))
            mc.commit()
        return res
    monkeypatch.setattr(codex_promotion, "prepare_route_promotion_plan", _mutate_no_ver)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "concurrent_candidate_arrival" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert pulses == []
    monkeypatch.setattr(codex_promotion, "prepare_route_promotion_plan", orig_plan)

    # Availability: held .transaction flock fails closed within timeout with db_busy.
    lock_fd = os.open(bus.root / ".transaction", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        t0 = time.monotonic()
        with pytest.raises(codex_sqlite.DbBusyError):
            with codex_sqlite.bounded_transaction(bus.root, timeout_s=0.12):
                pass
        assert time.monotonic() - t0 < 0.8
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
