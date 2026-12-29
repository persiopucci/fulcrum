"""Deterministic Round-8 closure tests covering every Round-7 Codex review finding (R7-01..R7-08)."""

from __future__ import annotations

from contextlib import closing
import json
import os
import shutil
import signal
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_context, codex_cutover, codex_guard, codex_host, codex_io, codex_promotion, events, events_revalidate, events_store
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.codex_host import build_codex_classifier
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import CLEAR_ENV_KEYS, configure_strict_codex_readiness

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


@pytest.mark.parametrize("route", ["agy_gui", "codex_local"])
@pytest.mark.parametrize("via_cli", [True, False])
def test_r7_01_ab_temporary_swap_during_open_all_four_combos(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], route: str, via_cli: bool) -> None:
    """R7-01: A -> B -> A swap during SQLite open rejects activation and keeps BOTH A and B legacy with 0 pulses."""
    bus = _make_bus(env)
    db_a = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_a, layout=env):
        pass
    dir_b = tmp_path / f"dir-b-{route}-{via_cli}"
    dir_a_tmp = tmp_path / f"dir-a-tmp-{route}-{via_cli}"
    shutil.copytree(bus.root, dir_b)
    db_b = dir_b / "dispatch.sqlite3"
    # Ensure distinct inode for B (copytree already creates new inode, verify explicitly).
    assert os.lstat(db_a).st_ino != os.lstat(db_b).st_ino
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL]) if route == "codex_local" else None
    swapped = {"done": False}

    def _ab_open(real_fn: Any, p: Path, *a: Any, **kw: Any) -> sqlite3.Connection:
        if not swapped["done"]:
            swapped["done"] = True
            bus.root.rename(dir_a_tmp)
            dir_b.rename(bus.root)
            try:
                conn = real_fn(p, *a, **kw)
            finally:
                bus.root.rename(dir_b)
                dir_a_tmp.rename(bus.root)
            return conn
        return real_fn(p, *a, **kw)

    if via_cli:
        if route == "agy_gui":
            orig = codex_context.open_existing_sqlite_no_pragma
            monkeypatch.setattr(codex_context, "open_existing_sqlite_no_pragma", lambda p, *a, **kw: _ab_open(orig, p, *a, **kw))
        else:
            orig = codex_promotion.open_existing_sqlite_no_pragma
            monkeypatch.setattr(codex_promotion, "open_existing_sqlite_no_pragma", lambda p, *a, **kw: _ab_open(orig, p, *a, **kw))
        assert cli_main(["events", "set-mode", route, "active", "--json"]) == 1
        assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    else:
        orig = events.open_private_sqlite
        monkeypatch.setattr(events, "open_private_sqlite", lambda p: _ab_open(orig, p))
        adapters = {"codex_local": CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))} if route == "codex_local" else {}
        kw_d: dict[str, Any] = {"adapters": adapters, "layout": env}
        if src is not None:
            kw_d.update(host_source=src, codex_policy="strict")
        with EventDispatcher(db_a, **kw_d) as disp:
            assert disp._db_identity_valid is False
            with pytest.raises(ValueError, match="non_canonical_bus_db"):
                disp.set_route_mode(route, "active")

    assert swapped["done"] is True and pulses == []
    for check_db in (db_a, db_b):
        with sqlite3.connect(f"{check_db.resolve().as_uri()}?mode=ro", uri=True) as ro:
            assert ro.execute("SELECT mode FROM routes WHERE route = ?", (route,)).fetchone()[0] == "legacy"


def test_r7_02_flock_helper_sigterm_aborts_promotion(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R7-02: killing the active _FLOCK_HELPER child mid-promotion aborts with db_busy, legacy preserved, 0 pulses."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    orig_snap = codex_cutover.snapshot_wake_dispatch_state
    state: dict[str, Any] = {"done": False, "ext_fd": None}
    import fcntl

    def _kill_helper(p: Path) -> Any:
        res = orig_snap(p)
        if not state["done"]:
            state["done"] = True
            procs = codex_io._active_flock_procs()
            assert len(procs) >= 1
            helper = procs[-1]
            assert helper.poll() is None
            ext_fd = os.open(bus.root / ".transaction", os.O_RDWR)
            with pytest.raises(BlockingIOError):
                fcntl.flock(ext_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            os.kill(helper.pid, signal.SIGTERM)
            helper.wait(timeout=2.0)
            fcntl.flock(ext_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            state["ext_fd"] = ext_fd
        return res

    monkeypatch.setattr(codex_cutover, "snapshot_wake_dispatch_state", _kill_helper)
    try:
        assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
        assert state["done"] is True
        assert json.loads(capsys.readouterr().out)["error"] == "db_busy"
        assert pulses == []
    finally:
        if state["ext_fd"] is not None:
            try: fcntl.flock(state["ext_fd"], fcntl.LOCK_UN)
            except OSError: pass
            os.close(state["ext_fd"])
    with sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "legacy"


def test_r7_03_agy_initial_db_publish_invalid_notify_in_pre_link(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R7-03: invalidating notify.json inside snapshot_wake_dispatch_state during initial AGY publish aborts."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    assert not db_path.exists()
    env.config_dir.mkdir(parents=True, exist_ok=True)
    notify_p = env.config_dir / "notify.json"
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    orig_snap = codex_guard.snapshot_wake_dispatch_state
    calls = {"n": 0}

    def _corrupt_in_pre_link(p: Path) -> Any:
        calls["n"] += 1
        res = orig_snap(p)
        if calls["n"] == 4:
            notify_p.write_text('{"db":"   "}', encoding="utf-8")
        return res

    monkeypatch.setattr(codex_guard, "snapshot_wake_dispatch_state", _corrupt_in_pre_link)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert calls["n"] >= 4
    assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert not db_path.exists() and pulses == []


def test_r7_04_corrupt_dispatch_row_never_blocks_revert_legacy_observe(env: StorageLayout, capsys: pytest.CaptureFixture[str]) -> None:
    """R7-04: BLOB in codex_local.sender must NOT block agy_gui revert, legacy, or observe."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    now = time.time()
    with EventDispatcher(db_path, layout=env):
        pass
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 0
    capsys.readouterr()
    with sqlite3.connect(str(db_path)) as c:
        c.execute(
            "INSERT INTO dispatches(message_id,recipient,route,event_type,sender,correlation_id,hop,state,outcome_reason,attempts,persisted_at,created_at_epoch,expires_at_epoch) "
            "VALUES ('00000000-0000-4000-8000-000000000e01',?,'codex_local','wake',X'00','ce',1,'queued','',0,?,?,?)",
            (LOCAL, now, now, now + 3600),
        )
        c.commit()
    for args, expected_mode in (
        (["events", "revert", "agy_gui", "--json"], "legacy"),
        (["events", "set-mode", "agy_gui", "observe", "--json"], "observe"),
        (["events", "set-mode", "agy_gui", "legacy", "--json"], "legacy"),
    ):
        with closing(sqlite3.connect(str(db_path))) as c:
            c.execute("UPDATE routes SET mode = 'active' WHERE route = 'agy_gui'")
            c.commit()
        assert cli_main(args) == 0
        assert json.loads(capsys.readouterr().out)["mode"] == expected_mode
    # Activating agy_gui MUST still fail closed with db_schema_corrupt.
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"
    # Dispatcher revert_route and set_route_mode observe/legacy all succeed starting from active.
    with EventDispatcher(db_path, layout=env) as disp:
        for action, exp_mode in (("observe", "observe"), ("legacy", "legacy"), ("revert", "legacy")):
            with closing(sqlite3.connect(str(db_path))) as c:
                c.execute("UPDATE routes SET mode = 'active' WHERE route = 'agy_gui'")
                c.commit()
            if action == "revert":
                disp.revert_route("agy_gui")
            else:
                disp.set_route_mode("agy_gui", action)
            assert disp.route_modes()["agy_gui"] == exp_mode


@pytest.mark.parametrize("route", ["agy_gui", "codex_local"])
def test_r7_05_constructor_chmod_swap_preserves_replacement_0644(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str) -> None:
    """R7-05: swap during EventDispatcher.__init__ chmod leaves replacement DB at 0644 and refuses activation."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL]) if route == "codex_local" else None
    backup = tmp_path / f"init-chmod-swap-{route}"
    os.chmod(db_path, 0o644)
    orig_fchmod = codex_io._fchmod_verified_inode
    swapped = {"done": False}

    def _swap_in_init(dfd: int, leaf: str, exp_dev: int, exp_ino: int, mode: int = 0o600) -> None:
        if leaf == db_path.name and mode == 0o600 and not swapped["done"]:
            swapped["done"] = True
            bus.root.rename(backup)
            bus.root.mkdir(mode=0o700)
            if (backup / "peers.json").exists():
                (bus.root / "peers.json").write_bytes((backup / "peers.json").read_bytes())
            shutil.copyfile(backup / "dispatch.sqlite3", bus.root / "dispatch.sqlite3")
            os.chmod(bus.root / "dispatch.sqlite3", 0o644)
        return orig_fchmod(dfd, leaf, exp_dev, exp_ino, mode)

    monkeypatch.setattr(codex_io, "_fchmod_verified_inode", _swap_in_init)
    try:
        adapters = {"codex_local": CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))} if route == "codex_local" else {}
        kw_d: dict[str, Any] = {"adapters": adapters, "layout": env}
        if src is not None:
            kw_d.update(host_source=src, codex_policy="strict")
        with EventDispatcher(db_path, **kw_d) as disp:
            assert swapped["done"] is True and disp._db_identity_valid is False
            with pytest.raises(ValueError, match="non_canonical_bus_db"):
                disp.set_route_mode(route, "active")
        assert (os.lstat(db_path).st_mode & 0o777) == 0o644
    finally:
        monkeypatch.setattr(codex_io, "_fchmod_verified_inode", orig_fchmod)
        if backup.exists():
            shutil.rmtree(bus.root, ignore_errors=True)
            backup.rename(bus.root)


def test_r7_06_existing_db_missing_tables_rejected_uniformly(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R7-06: existing SQLite missing any or all core tables rejected by readers, AGY, and Codex (CLI + Dispatcher)."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))
    tmpl = tmp_path / "r7-06-tmpl.sqlite3"
    shutil.copyfile(db_path, tmpl)

    for drops in (("routes",), ("dispatches",), ("observe_decisions",), ("dispatches", "routes", "observe_decisions")):
        for suf in ("", "-wal", "-shm"):
            Path(f"{db_path}{suf}").unlink(missing_ok=True)
        shutil.copyfile(tmpl, db_path)
        with closing(sqlite3.connect(str(db_path))) as c:
            for tbl in drops:
                c.execute(f"DROP TABLE {tbl}")
            c.commit()
        for args in (
            ["events", "routes", "--db", str(db_path)],
            ["events", "readiness", "--db", str(db_path), "--json"],
            ["events", "dispatch-metrics", "--db", str(db_path)],
            ["events", "set-mode", "agy_gui", "active", "--json"],
            ["events", "set-mode", "codex_local", "active", "--json"],
        ):
            assert cli_main(args) == 1
            assert json.loads(capsys.readouterr().out).get("error") == "db_schema_corrupt"
        with EventDispatcher(db_path, adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_policy="strict") as disp:
            assert disp._schema_valid_on_open is False
            with pytest.raises(codex_io.DbSchemaDataError):
                disp.set_route_mode("agy_gui", "active")
            with pytest.raises(ValueError, match="db_schema_corrupt"):
                disp.set_route_mode("codex_local", "active")
        with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
            names = {str(r[0]) for r in ro.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")}
            for tbl in drops:
                assert tbl not in names


def test_r7_07_and_r7_08_single_normalization_and_broker_busy_hardlink(env: StorageLayout, monkeypatch: pytest.MonkeyPatch) -> None:
    """R7-07/R8-06: normalize_* run once at build time even through promotion; R7-08: late .transaction hardlink keeps DELETE lock."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    calls = {"age": 0, "bytes": 0}
    orig_norm_age, orig_norm_bytes = codex_host.normalize_max_age_s, codex_host.normalize_max_bytes
    def _cnt_age(*a: Any, **kw: Any) -> Any:
        calls["age"] += 1; return orig_norm_age(*a, **kw)
    def _cnt_bytes(*a: Any, **kw: Any) -> Any:
        calls["bytes"] += 1; return orig_norm_bytes(*a, **kw)
    monkeypatch.setattr(codex_host, "normalize_max_age_s", _cnt_age)
    monkeypatch.setattr(codex_host, "normalize_max_bytes", _cnt_bytes)
    clf = build_codex_classifier(env, source=src, max_age_s=60.0, timeout_s=1.0, max_bytes=8192)
    assert calls == {"age": 2, "bytes": 1}
    assert clf(LOCAL) == "local"
    assert calls == {"age": 2, "bytes": 1}
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))
    with EventDispatcher(db_path, adapters={"codex_local": local_ok}, layout=env, codex_classifier=clf, host_source=src, codex_policy="strict") as disp:
        disp.set_route_mode("codex_local", "active")
    assert calls == {"age": 2, "bytes": 1}

    # R7-08: broker_transaction_busy with late .transaction hardlink swapped AFTER parent lstat preserves DELETE lock.
    with sqlite3.connect(str(db_path), isolation_level=None) as c:
        assert c.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower() == "delete"
    tx_lock = bus.root / ".transaction"
    tx_lock.unlink(missing_ok=True)
    tx_lock.touch()
    orig_lstat = os.lstat
    swapped_hl = {"done": False}
    def _late_link(p: Any, *a: Any, **kw: Any) -> Any:
        res = orig_lstat(p, *a, **kw)
        if Path(p) == tx_lock and not swapped_hl["done"]:
            swapped_hl["done"] = True
            tx_lock.unlink(missing_ok=True)
            os.link(db_path, tx_lock)
        return res
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        assert _other_writer_locked(db_path)
        monkeypatch.setattr(os, "lstat", _late_link)
        assert events_revalidate.broker_transaction_busy(bus.root) is True
        monkeypatch.setattr(os, "lstat", orig_lstat)
        assert swapped_hl["done"] is True
        assert conn.in_transaction and _other_writer_locked(db_path)
        conn.execute("ROLLBACK")
    finally:
        monkeypatch.setattr(os, "lstat", orig_lstat)
        conn.close()
        tx_lock.unlink(missing_ok=True)
