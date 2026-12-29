"""Deterministic Round-9 closure tests covering every Round-8 Codex review finding (R8-01..R8-07)."""

from __future__ import annotations

import errno
import fcntl
import json
import os
import resource
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_cutover, codex_host, codex_io, codex_locks, codex_promotion, codex_context, events, events_store
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter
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


@pytest.mark.parametrize("route", ["agy_gui", "codex_local"])
@pytest.mark.parametrize("via_cli", [True, False])
def test_r8_01_concurrent_fd_spoof_rejected_all_four_combos(
    env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    route: str, via_cli: bool,
) -> None:
    """R8-01: opening A with open(db_a, 'rb') while pUnused binds conn to B MUST fail across all 4 combos."""
    bus = _make_bus(env)
    db_a = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_a, layout=env):
        pass
    dir_b = tmp_path / f"dir-b-{route}-{via_cli}"
    dir_a_tmp = tmp_path / f"dir-a-tmp-{route}-{via_cli}"
    shutil.copytree(bus.root, dir_b)
    db_b = dir_b / "dispatch.sqlite3"
    assert os.lstat(db_a).st_ino != os.lstat(db_b).st_ino
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL]) if route == "codex_local" else None

    # Keep reader on B and park a second connection to B into SQLite's pUnused pool.
    reader_b = sqlite3.connect(str(db_b), isolation_level=None)
    reader_b.execute("BEGIN")
    reader_b.execute("SELECT COUNT(*) FROM routes").fetchone()
    parked = sqlite3.connect(str(db_b), isolation_level=None)
    parked.execute("SELECT COUNT(*) FROM routes").fetchone()
    parked.close()
    spoof_fds: list[int] = []
    swapped = {"done": False}

    def _spoof_open(real_fn: Any, p: Path, *a: Any, **kw: Any) -> sqlite3.Connection:
        if not swapped["done"]:
            swapped["done"] = True
            bus.root.rename(dir_a_tmp)
            dir_b.rename(bus.root)
            try:
                conn = real_fn(p, *a, **kw)
            finally:
                bus.root.rename(dir_b)
                dir_a_tmp.rename(bus.root)
            spoof_fds.append(os.open(db_a, os.O_RDONLY))
            return conn
        return real_fn(p, *a, **kw)

    try:
        if via_cli:
            if route == "agy_gui":
                orig = codex_context.open_existing_sqlite_no_pragma
                monkeypatch.setattr(codex_context, "open_existing_sqlite_no_pragma", lambda p, *a, **kw: _spoof_open(orig, p, *a, **kw))
            else:
                orig = codex_promotion.open_existing_sqlite_no_pragma
                monkeypatch.setattr(codex_promotion, "open_existing_sqlite_no_pragma", lambda p, *a, **kw: _spoof_open(orig, p, *a, **kw))
            assert cli_main(["events", "set-mode", route, "active", "--json"]) == 1
            assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
        else:
            orig = events.open_private_sqlite
            monkeypatch.setattr(events, "open_private_sqlite", lambda p: _spoof_open(orig, p))
            adapters = {"codex_local": CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))} if route == "codex_local" else {}
            kw_d: dict[str, Any] = {"adapters": adapters, "layout": env}
            if src is not None:
                kw_d.update(host_source=src, codex_policy="strict")
            with EventDispatcher(db_a, **kw_d) as disp:
                assert disp._db_identity_valid is False
                with pytest.raises(ValueError, match="non_canonical_bus_db"):
                    disp.set_route_mode(route, "active")
    finally:
        for fd in spoof_fds:
            os.close(fd)
        reader_b.close()

    assert swapped["done"] is True and pulses == []
    for check_db in (db_a, db_b):
        with closing(sqlite3.connect(f"{check_db.resolve().as_uri()}?mode=ro", uri=True)) as ro:
            assert ro.execute("SELECT mode FROM routes WHERE route = ?", (route,)).fetchone()[0] == "legacy"


def test_r8_02_dispatcher_and_cli_cooperative_lock_exclusion(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R8-02: Dispatcher AGY acquires cooperative locks; CLI rejects dir swap to locked B."""
    bus = _make_bus(env)
    db_a = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_a, layout=env):
        pass
    dir_b = tmp_path / "r8-02-b"
    shutil.copytree(bus.root, dir_b)
    for lp in (env.state_dir / ".transaction", bus.root / ".transaction", dir_b / ".transaction"):
        lp.touch()

    # 1. Dispatcher AGY blocks when state_dir/.transaction is locked externally.
    st_fd = os.open(env.state_dir / ".transaction", os.O_RDWR)
    fcntl.flock(st_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        with EventDispatcher(db_a, layout=env) as disp:
            with pytest.raises(codex_io.DbBusyError):
                disp.set_route_mode("agy_gui", "active")
    finally:
        fcntl.flock(st_fd, fcntl.LOCK_UN)
        os.close(st_fd)

    # 2. Swap A -> B INSIDE _FLOCK_HELPER after opening A/.transaction and before flock(fd), while B/.transaction is held (R9-06).
    b_fd = os.open(dir_b / ".transaction", os.O_RDWR)
    moved_a = tmp_path / "r8-02-a-moved"
    fcntl.flock(b_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    try:
        old_line = "fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)"
        assert old_line in codex_locks._FLOCK_HELPER
        swap_code = (
            f"from pathlib import Path; "
            f"not Path({str(moved_a)!r}).exists() and (Path({str(bus.root)!r}).rename(Path({str(moved_a)!r})), Path({str(dir_b)!r}).rename(Path({str(bus.root)!r})))"
        )
        orig_helper = codex_locks._FLOCK_HELPER
        monkeypatch.setattr(codex_locks, "_FLOCK_HELPER", orig_helper.replace(old_line, f"{swap_code}\n            {old_line}", 1))
        with pytest.raises(codex_io.DbBusyError):
            with codex_locks.bounded_transaction(bus.root, timeout_s=0.35):
                pytest.fail("should not acquire lock on swapped-away A while replacement B is locked")
        monkeypatch.setattr(codex_locks, "_FLOCK_HELPER", orig_helper)
        assert moved_a.exists()
        assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_busy"
    finally:
        if moved_a.exists():
            shutil.rmtree(bus.root, ignore_errors=True)
            moved_a.rename(bus.root)
        try: fcntl.flock(b_fd, fcntl.LOCK_UN)
        except OSError: pass
        os.close(b_fd)


def test_r8_03_sigterm_at_tx_exit_and_during_pulse(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R8-03: SIGTERM at Tx.__exit__ rolls back cleanly; SIGTERM during pulse emits exactly ONE success JSON."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)

    orig_exit = events_store.Tx.__exit__
    fired = {"done": False}
    def _kill_at_exit(self: Any, et: Any, ev: Any, tb: Any) -> Any:
        if not fired["done"] and et is None and self._begin_sql == "BEGIN EXCLUSIVE":
            fired["done"] = True
            proc = codex_io._active_flock_procs()[-1]
            os.kill(proc.pid, signal.SIGTERM)
            proc.wait(timeout=2.0)
        return orig_exit(self, et, ev, tb)

    monkeypatch.setattr(events_store.Tx, "__exit__", _kill_at_exit)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_busy"
    assert pulses == []
    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "legacy"

    # Initial publish: killing helper during pulse (after locks exit) yields exit 0 and ONE JSON.
    monkeypatch.setattr(events_store.Tx, "__exit__", orig_exit)
    for suf in ("", "-wal", "-shm"):
        Path(f"{db_path}{suf}").unlink(missing_ok=True)
    def _pulse_once(p: Path) -> None:
        pulses.append(p)
        assert codex_io._active_flock_procs() == []
    monkeypatch.setattr(events_store, "_pulse_events_wake", _pulse_once)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 0
    raw = capsys.readouterr().out.strip()
    assert json.loads(raw)["mode"] == "active"
    assert len(pulses) == 1


def test_r8_04_ping_runs_before_final_context_and_clock_checks(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R8-04: invalidating notify.json or expiring Codex proof during the final ping aborts cleanly."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    notify_p = env.config_dir / "notify.json"
    env.config_dir.mkdir(parents=True, exist_ok=True)
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)

    orig_ping = codex_locks.verify_bounded_transactions_alive
    def _corrupt_during_ping() -> None:
        orig_ping()
        notify_p.write_text('{"db":"   "}', encoding="utf-8")

    # 1. AGY initial DB publish
    monkeypatch.setattr(codex_io, "verify_bounded_transactions_alive", _corrupt_during_ping)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert not db_path.exists() and pulses == []
    notify_p.unlink(missing_ok=True)

    # 2. AGY existing DB
    with EventDispatcher(db_path, layout=env):
        pass
    monkeypatch.setattr(codex_cutover, "verify_bounded_transactions_alive", _corrupt_during_ping)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert pulses == []
    notify_p.unlink(missing_ok=True)

    # 3. Codex proof expiring during final ping (CLI missing DB, CLI existing DB, and Dispatcher)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    orig_prom_ping = codex_promotion.verify_bounded_transactions_alive
    clock = {"t": time.time()}
    def _expire_during_ping() -> None:
        orig_prom_ping()
        clock["t"] += 2.0
    base = clock["t"]
    host_id = codex_host.resolve_local_host_id(env)
    def _aged_src(addr: str, _timeout: float) -> dict[str, Any]:
        return make_host_record(addr, "local", host_id, base - 59.5)
    monkeypatch.setattr(codex_promotion, "verify_bounded_transactions_alive", _expire_during_ping)
    monkeypatch.setattr(codex_promotion, "_now_for_commit", lambda *_a, **_kw: clock["t"])
    monkeypatch.setattr(codex_promotion.codex_host, "resolve_approved_host_source", lambda _l: _aged_src)
    # 3a. Codex CLI initial DB publish (missing DB)
    for suf in ("", "-wal", "-shm"):
        Path(f"{db_path}{suf}").unlink(missing_ok=True)
    clock["t"] = base
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "stale_host_proof" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert not db_path.exists() and pulses == []
    # 3b. Codex CLI existing DB
    with EventDispatcher(db_path, layout=env):
        pass
    clock["t"] = base
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "stale_host_proof" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert pulses == []
    # 3c. Codex Dispatcher
    clock["t"] = base
    clf = codex_host.build_codex_classifier(env, source=_aged_src, max_age_s=60.0, timeout_s=1.0, max_bytes=8192, now_fn=lambda: base)
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))
    with EventDispatcher(db_path, adapters={"codex_local": local_ok}, layout=env, codex_classifier=clf, host_source=_aged_src, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="stale_host_proof"):
            disp.set_route_mode("codex_local", "active", now=base)


def test_r8_05_eio_lstat_and_revert_never_recreate_dropped_tables(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R8-05: transient EIO on constructor lstat and revert never recreate dropped core tables."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    with closing(sqlite3.connect(str(db_path))) as c:
        c.execute("DROP TABLE observe_decisions")
        c.commit()

    # Transient EIO on first os.lstat(db_path) in EventDispatcher.__init__.
    orig_lstat = os.lstat
    failed = {"done": False}
    def _eio_once(p: Any, *a: Any, **kw: Any) -> Any:
        if Path(p) == db_path and not failed["done"]:
            failed["done"] = True
            raise OSError(errno.EIO, "transient io")
        return orig_lstat(p, *a, **kw)
    monkeypatch.setattr(os, "lstat", _eio_once)
    with EventDispatcher(db_path, layout=env) as disp:
        assert failed["done"] is True and disp._schema_valid_on_open is False
    monkeypatch.setattr(os, "lstat", orig_lstat)

    # Revert via CLI and Dispatcher must succeed without recreating observe_decisions.
    assert cli_main(["events", "revert", "agy_gui", "--json"]) == 0
    capsys.readouterr()
    with EventDispatcher(db_path, layout=env) as disp:
        disp.revert_route("agy_gui")
    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
        tables = {str(r[0]) for r in ro.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert "observe_decisions" not in tables
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"


def test_r8_07_poll_above_1024_fds_and_mkstemp_enospc_json(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R8-07: select.poll works with fd >= 1024; ENOSPC in mkstemp returns structured JSON."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if hard >= 1200:
        # Run in a child so raising/filling fds does not disturb pytest itself.
        code = (
            "import os, resource, tempfile\nfrom pathlib import Path\nfrom fulcrum.codex_locks import bounded_transaction\n"
            "soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)\n"
            "resource.setrlimit(resource.RLIMIT_NOFILE, (min(2048, hard), hard))\n"
            "fds = []\ntry:\n"
            " while len(fds) < 1050: fds.append(os.open(os.devnull, os.O_RDONLY))\n"
            " assert max(fds) >= 1024\n"
            " with tempfile.TemporaryDirectory() as td:\n"
            "  with bounded_transaction(Path(td), timeout_s=1.0): pass\n"
            "finally:\n"
            " for fd in fds: os.close(fd)\n"
        )
        proc = subprocess.run([sys.executable, "-c", code], check=False, capture_output=True)
        assert proc.returncode == 0, proc.stderr.decode()
    else:
        pytest.skip(f"RLIMIT_NOFILE hard limit {hard} < 1200")

    def _enospc(*_a: Any, **_kw: Any) -> Any:
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(tempfile, "mkstemp", _enospc)
    # AGY initial publish ENOSPC -> structured JSON
    assert not db_path.exists()
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
    # Codex initial publish ENOSPC -> structured JSON
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
    assert not db_path.exists()
