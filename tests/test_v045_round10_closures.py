"""Deterministic Round-10 closure tests covering every Round-9 Codex review finding (R9-01..R9-06)."""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_context, codex_io, codex_promotion, events, events_store
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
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


@pytest.mark.parametrize("route", ["agy_gui", "codex_local"])
@pytest.mark.parametrize("via_cli", [True, False])
def test_r9_01_concurrent_writer_trace_sync_rejected_all_four_combos(
    env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    route: str, via_cli: bool,
) -> None:
    """R9-01: concurrent thread locking/rolling back A synced via set_trace_callback MUST NOT pass identity proof for B."""
    bus = _make_bus(env)
    db_a = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_a, layout=env):
        pass
    dir_b = tmp_path / f"r9-01-b-{route}-{via_cli}"
    dir_a_tmp = tmp_path / f"r9-01-a-{route}-{via_cli}"
    shutil.copytree(bus.root, dir_b)
    db_b = dir_b / "dispatch.sqlite3"
    assert os.lstat(db_a).st_ino != os.lstat(db_b).st_ino
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL]) if route == "codex_local" else None

    cmd_q: list[str] = []
    cmd_ev = threading.Event()
    done_ev = threading.Event()
    stop_ev = threading.Event()
    def _worker() -> None:
        other_a = sqlite3.connect(str(db_a), isolation_level=None, check_same_thread=False)
        try:
            while not stop_ev.is_set():
                if not cmd_ev.wait(timeout=0.05):
                    continue
                cmd_ev.clear()
                sql = cmd_q.pop(0) if cmd_q else ""
                if sql == "STOP":
                    break
                try:
                    other_a.execute(sql)
                except sqlite3.Error:
                    pass
                done_ev.set()
        finally:
            other_a.close()
    t = threading.Thread(target=_worker, daemon=True)
    t.start()

    swapped = {"done": False}
    def _sync(sql: str) -> None:
        if sql in ("BEGIN IMMEDIATE", "ROLLBACK"):
            done_ev.clear()
            cmd_q.append(sql)
            cmd_ev.set()
            done_ev.wait(timeout=2.0)

    def _race_open(real_fn: Any, p: Path, *a: Any, **kw: Any) -> sqlite3.Connection:
        if not swapped["done"]:
            swapped["done"] = True
            bus.root.rename(dir_a_tmp)
            dir_b.rename(bus.root)
            try:
                conn = real_fn(p, *a, **kw)
            finally:
                bus.root.rename(dir_b)
                dir_a_tmp.rename(bus.root)
            conn.set_trace_callback(_sync)
            return conn
        return real_fn(p, *a, **kw)

    try:
        if via_cli:
            if route == "agy_gui":
                orig = codex_context.open_existing_sqlite_no_pragma
                monkeypatch.setattr(codex_context, "open_existing_sqlite_no_pragma", lambda p, *a, **kw: _race_open(orig, p, *a, **kw))
            else:
                orig = codex_promotion.open_existing_sqlite_no_pragma
                monkeypatch.setattr(codex_promotion, "open_existing_sqlite_no_pragma", lambda p, *a, **kw: _race_open(orig, p, *a, **kw))
            assert cli_main(["events", "set-mode", route, "active", "--json"]) == 1
            assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
        else:
            orig = events.open_private_sqlite
            monkeypatch.setattr(events, "open_private_sqlite", lambda p: _race_open(orig, p))
            adapters = {"codex_local": CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))} if route == "codex_local" else {}
            kw_d: dict[str, Any] = {"adapters": adapters, "layout": env}
            if src is not None:
                kw_d.update(host_source=src, codex_policy="strict")
            with EventDispatcher(db_a, **kw_d) as disp:
                assert disp._db_identity_valid is False
                with pytest.raises(ValueError, match="non_canonical_bus_db"):
                    disp.set_route_mode(route, "active")
    finally:
        stop_ev.set()
        cmd_q.append("STOP")
        cmd_ev.set()
        t.join(timeout=2.0)

    assert swapped["done"] is True and pulses == []
    for check_db in (db_a, db_b):
        with closing(sqlite3.connect(f"{check_db.resolve().as_uri()}?mode=ro", uri=True)) as ro:
            assert ro.execute("SELECT mode FROM routes WHERE route = ?", (route,)).fetchone()[0] == "legacy"


def test_r9_02_invalid_identity_dispatcher_refuses_all_six_suspensions(
    env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """R9-02: Dispatcher with invalid identity refuses revert_route/observe/legacy on both routes; CLI revert still works."""
    bus = _make_bus(env)
    db_a = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_a, layout=env):
        pass
    with closing(sqlite3.connect(str(db_a))) as c:
        c.execute("UPDATE routes SET mode = 'active' WHERE route IN ('agy_gui', 'codex_local')")
        c.commit()
    dir_b = tmp_path / "r9-02-b"
    dir_a_tmp = tmp_path / "r9-02-a"
    shutil.copytree(bus.root, dir_b)
    db_b = dir_b / "dispatch.sqlite3"
    orig = events.open_private_sqlite
    swapped = {"done": False}
    def _swap_open(p: Path) -> sqlite3.Connection:
        if not swapped["done"]:
            swapped["done"] = True
            bus.root.rename(dir_a_tmp)
            dir_b.rename(bus.root)
            try:
                return orig(p)
            finally:
                bus.root.rename(dir_b)
                dir_a_tmp.rename(bus.root)
        return orig(p)
    monkeypatch.setattr(events, "open_private_sqlite", _swap_open)
    with EventDispatcher(db_a, layout=env) as disp:
        assert swapped["done"] is True and disp._db_identity_valid is False and disp._db_identity is None
        for route in ("agy_gui", "codex_local"):
            with pytest.raises(ValueError, match="non_canonical_bus_db"):
                disp.revert_route(route)
            for mode in ("observe", "legacy"):
                with pytest.raises(ValueError, match="non_canonical_bus_db"):
                    disp.set_route_mode(route, mode)
    for check_db in (db_a, db_b):
        with closing(sqlite3.connect(f"{check_db.resolve().as_uri()}?mode=ro", uri=True)) as ro:
            rows = dict(ro.execute("SELECT route, mode FROM routes WHERE route IN ('agy_gui', 'codex_local')").fetchall())
            assert rows == {"agy_gui": "active", "codex_local": "active"}
    # CLI revert opens and proves canonical A independently, leaving B active.
    assert cli_main(["events", "revert", "agy_gui", "--json"]) == 0
    capsys.readouterr()
    with closing(sqlite3.connect(f"{db_a.resolve().as_uri()}?mode=ro", uri=True)) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "legacy"
    with closing(sqlite3.connect(f"{db_b.resolve().as_uri()}?mode=ro", uri=True)) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "active"


@pytest.mark.parametrize("route", ["agy_gui", "codex_local"])
@pytest.mark.parametrize("variant", ["chmod_0644", "replace_zero"])
def test_r9_03_initial_publish_rejects_tmp_chmod_and_tmp_zero_byte_swap(
    env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
    route: str, variant: str,
) -> None:
    """R9-03: chmod 0644 or replacing .dispatch-init-*.sqlite3 with 0-byte during final ping aborts initial publish."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    assert not db_path.exists()
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    if route == "codex_local":
        configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    orig_ping = codex_io.verify_bounded_transactions_alive
    fired = {"done": False}
    def _tamper_tmp() -> None:
        orig_ping()
        if not fired["done"]:
            tmps = sorted(bus.root.glob(".dispatch-init-*.sqlite3"))
            assert tmps
            fired["done"] = True
            t = tmps[0]
            if variant == "chmod_0644":
                os.chmod(t, 0o644)
            else:
                t.unlink()
                t.write_bytes(b"")
                os.chmod(t, 0o600)
    monkeypatch.setattr(codex_io, "verify_bounded_transactions_alive", _tamper_tmp)
    monkeypatch.setattr(codex_promotion, "verify_bounded_transactions_alive", _tamper_tmp)
    assert cli_main(["events", "set-mode", route, "active", "--json"]) == 1
    assert fired["done"] is True
    assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
    assert not db_path.exists() and pulses == []


def test_r9_04_db_creating_dispatcher_never_recreates_dropped_tables(env: StorageLayout) -> None:
    """R9-04: open Dispatcher that created the DB never recreates dropped tables on legacy/observe/revert_route."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    assert not db_path.exists()
    with EventDispatcher(db_path, layout=env) as disp:
        disp.set_route_mode("agy_gui", "active")
        with closing(sqlite3.connect(str(db_path))) as c:
            c.executescript("DROP TABLE routes; DROP TABLE dispatches; DROP TABLE observe_decisions;")
            c.commit()
        for action in ("legacy", "observe", "revert"):
            with pytest.raises(codex_io.DbSchemaDataError):
                if action == "revert":
                    disp.revert_route("agy_gui")
                else:
                    disp.set_route_mode("agy_gui", action)
        with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
            tables = {str(r[0]) for r in ro.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")}
        assert tables == set()
        # Partial drop (only observe_decisions): revert succeeds without recreating observe_decisions.
        with closing(sqlite3.connect(str(db_path))) as c:
            c.execute("CREATE TABLE routes(route TEXT PRIMARY KEY, mode TEXT NOT NULL, updated_at REAL NOT NULL)")
            c.commit()
        disp.revert_route("agy_gui")
        with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
            tables = {str(r[0]) for r in ro.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")}
        assert tables == {"routes"}


@pytest.mark.parametrize("dropped", ["routes", "dispatches", "observe_decisions"])
def test_r9_05_db_appearing_after_enonet_never_recreates_dropped_table(
    env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, dropped: str,
) -> None:
    """R9-05: existing DB with dropped table appearing right after first lstat ENOENT is never treated as brand-new."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    staged = tmp_path / f"staged-{dropped}.sqlite3"
    with EventDispatcher(staged, layout=env):
        pass
    with closing(sqlite3.connect(str(staged))) as c:
        c.execute(f"DROP TABLE {dropped}")
        c.commit()
    assert not db_path.exists()
    orig_lstat = os.lstat
    injected = {"done": False}
    def _appear_after_enoent(p: Any, *a: Any, **kw: Any) -> Any:
        try:
            return orig_lstat(p, *a, **kw)
        except FileNotFoundError:
            if Path(p) == db_path and not injected["done"]:
                injected["done"] = True
                shutil.copyfile(staged, db_path)
                os.chmod(db_path, 0o600)
            raise
    monkeypatch.setattr(os, "lstat", _appear_after_enoent)
    with EventDispatcher(db_path, layout=env) as disp:
        assert injected["done"] is True
        assert disp._schema_valid_on_open is False
        with pytest.raises(codex_io.DbSchemaDataError):
            disp.set_route_mode("agy_gui", "active")
    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
        tables = {str(r[0]) for r in ro.execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")}
    assert dropped not in tables


def test_r10_p3_busy_timeout_zero_verify_inode_close_and_prep_early_return(
    env: StorageLayout, tmp_path: Path,
) -> None:
    """Round-11 P3 hardening: preserve busy_timeout=0, close conn on prove error, token=(False,None), dir_fd -wal reject."""
    from fulcrum import codex_sqlite
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    st = os.lstat(db_path)
    # P3-1: busy_timeout = 0 restored verbatim (not 50).
    with closing(sqlite3.connect(str(db_path), isolation_level=None)) as c0:
        c0.execute("PRAGMA busy_timeout = 0")
        assert codex_io.prove_sqlite_conn_identity(c0, db_path, (st.st_dev, st.st_ino)) is True
        assert int(c0.execute("PRAGMA busy_timeout").fetchone()[0]) == 0
    # P3-2: verify_sqlite_connect_inode closes conn when prove_sqlite_conn_identity raises DatabaseError.
    bad_db = tmp_path / "bad-p3.sqlite3"
    bad_db.write_bytes(b"X" * 800)
    bst = os.lstat(bad_db)
    holder: dict[str, sqlite3.Connection] = {}
    def _open_bad() -> sqlite3.Connection:
        conn = sqlite3.connect(str(bad_db), isolation_level=None)
        holder["conn"] = conn
        return conn
    with pytest.raises(sqlite3.DatabaseError):
        codex_io.verify_sqlite_connect_inode((bst.st_dev, bst.st_ino), _open_bad, db_path=bad_db)
    with pytest.raises(sqlite3.ProgrammingError):
        holder["conn"].execute("SELECT 1")
    # P3-4: open_private_db_prep early return (symlink) leaves token=(False, None), never None.
    sym = tmp_path / "sym.sqlite3"
    sym.symlink_to(db_path)
    codex_io.open_private_db_prep(sym)
    assert codex_io.consume_last_prep_token() == (False, None)
    # P3-3: publish_new_sqlite_atomic rejects pre-existing -wal sidecar next to temp file via dir_fd.
    target = bus.root / "p3-new.sqlite3"
    def _plant_wal() -> None:
        tmps = sorted(bus.root.glob(".dispatch-init-*.sqlite3"))
        assert tmps
        Path(f"{tmps[0]}-wal").write_bytes(b"")
    with pytest.raises(codex_io.DbReadonlyAuxError):
        codex_sqlite.publish_new_sqlite_atomic(bus.root, target, lambda c: c.execute("CREATE TABLE t(x)"), pre_link_check=_plant_wal)
    assert not target.exists()


def test_r11_r12_atomic_proc_fd_publish_and_baseexception_conn_close(
    env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str],
) -> None:
    """R11-01/R11-02/R12-01/R12-02: /proc/self/fd link is the single commit point; BaseException closes SQLite conns."""
    import errno
    from fulcrum import codex_sqlite

    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    assert not db_path.exists()
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    orig_link = os.link
    orig_stat = os.stat

    # (a1) Late tmp unlink+spoof right before os.link (nlink drops to 0) fails closed via ENOENT.
    def _unlink_spoof_before_link(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
        if str(src).startswith("/proc/self/fd/") and dst == db_path.name:
            tmps = sorted(bus.root.glob(".dispatch-init-*.sqlite3"))
            assert len(tmps) == 1
            tmps[0].unlink()
            tmps[0].write_bytes(b"EVIL")
        orig_link(src, dst, *a, **kw)

    monkeypatch.setattr(os, "link", _unlink_spoof_before_link)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
    assert not db_path.exists() and pulses == []
    for stale in bus.root.glob(".dispatch-init-*.sqlite3"):
        stale.unlink()

    # (a2) Even if tmp inode stays alive via side hardlink while tmp_path is replaced with b"EVIL", /proc/self/fd links real DB.
    side_keep = tmp_path / "r13-keep.sqlite3"
    def _swap_keep_before_link(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
        if str(src).startswith("/proc/self/fd/") and dst == db_path.name:
            tmps = sorted(bus.root.glob(".dispatch-init-*.sqlite3"))
            assert len(tmps) == 1
            orig_link(tmps[0], side_keep)
            tmps[0].unlink()
            tmps[0].write_bytes(b"EVIL")
        orig_link(src, dst, *a, **kw)

    monkeypatch.setattr(os, "link", _swap_keep_before_link)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 0
    capsys.readouterr()
    assert db_path.read_bytes()[:16] == b"SQLite format 3\x00" and len(pulses) == 1
    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "active"

    # (b1) Pre-commit EIO on os.link fails cleanly with no DB and no pulse.
    pulses.clear()
    for stale in bus.root.glob(".dispatch-init-*.sqlite3"):
        stale.unlink()
    db_path.unlink()
    for suf in ("-wal", "-shm"):
        Path(f"{db_path}{suf}").unlink(missing_ok=True)
    def _link_eio(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
        if str(src).startswith("/proc/self/fd/") and dst == db_path.name:
            raise OSError(errno.EIO, "pre-commit link EIO")
        orig_link(src, dst, *a, **kw)

    monkeypatch.setattr(os, "link", _link_eio)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
    assert not db_path.exists() and pulses == []

    # (b2) Post-commit EIO on os.stat(target_db.name, dir_fd=...) cannot fail or unlink the committed DB (R11-01).
    monkeypatch.setattr(os, "link", orig_link)
    def _target_stat_eio(path: Any, *a: Any, **kw: Any) -> os.stat_result:
        if path == db_path.name and kw.get("dir_fd") is not None:
            raise OSError(errno.EIO, "post-commit stat EIO")
        return orig_stat(path, *a, **kw)

    monkeypatch.setattr(os, "stat", _target_stat_eio)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 0
    capsys.readouterr()
    assert db_path.exists() and len(pulses) == 1

    # (c) Foreign inode at target_db + extra hardlink to temp + stat EIO preserves foreign inode untouched (R12-01).
    monkeypatch.setattr(os, "stat", orig_stat)
    db_path.unlink()
    for suf in ("-wal", "-shm"):
        Path(f"{db_path}{suf}").unlink(missing_ok=True)
    foreign_id_holder: dict[str, tuple[int, int]] = {}
    extra_tmp_link = tmp_path / "r13-extra-tmp.sqlite3"
    def _plant_foreign_and_link(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
        if str(src).startswith("/proc/self/fd/") and dst == db_path.name:
            tmps = sorted(bus.root.glob(".dispatch-init-*.sqlite3"))
            assert len(tmps) == 1
            orig_link(tmps[0], extra_tmp_link)
            db_path.write_bytes(b"FOREIGN-DB")
            fst = os.lstat(db_path)
            foreign_id_holder["id"] = (fst.st_dev, fst.st_ino)
        orig_link(src, dst, *a, **kw)
    monkeypatch.setattr(os, "link", _plant_foreign_and_link)
    monkeypatch.setattr(os, "stat", _target_stat_eio)
    assert codex_sqlite.publish_new_sqlite_atomic(
        bus.root, db_path, lambda c: c.execute("CREATE TABLE t(x)"),
    ) is False
    monkeypatch.setattr(os, "stat", orig_stat)
    monkeypatch.setattr(os, "link", orig_link)
    after_fst = os.lstat(db_path)
    assert (after_fst.st_dev, after_fst.st_ino) == foreign_id_holder["id"]
    assert db_path.read_bytes() == b"FOREIGN-DB"

    # (d) R11-02/R12-02: DbBusyError, DbReadonlyAuxError, and KeyboardInterrupt close conn in both open_existing and verify_inode.
    db_path.unlink()
    with EventDispatcher(db_path, layout=env):
        pass
    dst = os.lstat(db_path)
    orig_connect = sqlite3.connect
    for err_cls, msg in (
        (codex_io.DbBusyError, "busy"),
        (codex_io.DbReadonlyAuxError, "readonly"),
        (KeyboardInterrupt, "interrupted"),
    ):
        holder1: dict[str, sqlite3.Connection] = {}
        def _cap1(*a: Any, _h: dict[str, sqlite3.Connection] = holder1, **kw: Any) -> sqlite3.Connection:
            c = orig_connect(*a, **kw)
            _h["conn"] = c
            return c
        def _raise_err(*_a: Any, _cls: type[BaseException] = err_cls, _msg: str = msg, **_kw: Any) -> bool:
            raise _cls(_msg)
        monkeypatch.setattr(sqlite3, "connect", _cap1)
        monkeypatch.setattr(codex_sqlite, "prove_sqlite_conn_identity", _raise_err)
        with pytest.raises(err_cls):
            codex_sqlite.open_existing_sqlite_no_pragma(db_path, busy_timeout_ms=50)
        with pytest.raises(sqlite3.ProgrammingError):
            holder1["conn"].execute("SELECT 1")

        monkeypatch.setattr(sqlite3, "connect", orig_connect)
        monkeypatch.setattr(codex_io, "prove_sqlite_conn_identity", _raise_err)
        holder2: dict[str, sqlite3.Connection] = {}
        def _cap2(_h: dict[str, sqlite3.Connection] = holder2) -> sqlite3.Connection:
            c = orig_connect(str(db_path), isolation_level=None)
            _h["conn"] = c
            return c
        with pytest.raises(err_cls):
            codex_io.verify_sqlite_connect_inode((dst.st_dev, dst.st_ino), _cap2, db_path=db_path)
        with pytest.raises(sqlite3.ProgrammingError):
            holder2["conn"].execute("SELECT 1")

    # (e1) R13-01: simulated /proc/self/fd unavailability falls back via _check_tmp_ready + dir_fd link.
    monkeypatch.setattr(sqlite3, "connect", orig_connect)
    db_path.unlink()
    for suf in ("-wal", "-shm"):
        Path(f"{db_path}{suf}").unlink(missing_ok=True)
    proc_link_hits = {"n": 0}
    def _no_procfs_link(src: Any, dst: Any, *a: Any, **kw: Any) -> None:
        if str(src).startswith("/proc/self/fd/") and dst == db_path.name:
            proc_link_hits["n"] += 1
            raise FileNotFoundError(errno.ENOENT, "procfs unavailable")
        orig_link(src, dst, *a, **kw)
    monkeypatch.setattr(os, "link", _no_procfs_link)
    assert cli_main(["events", "set-mode", "agy_gui", "observe", "--json"]) == 0
    capsys.readouterr()
    assert proc_link_hits["n"] == 1 and db_path.exists()
    with closing(sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True)) as ro:
        assert ro.execute("SELECT mode FROM routes WHERE route = 'agy_gui'").fetchone()[0] == "observe"
    monkeypatch.setattr(os, "link", orig_link)

    # (e2) R13-02: KeyboardInterrupt during PRAGMA closes conn in _make_memory_ro and codex_guard.connect_ro.
    from fulcrum import codex_guard
    class _FailPragmaConn:
        def __init__(self, real: sqlite3.Connection) -> None:
            self._real = real
        def __setattr__(self, name: str, value: Any) -> None:
            if name == "_real":
                object.__setattr__(self, name, value)
            else:
                setattr(self._real, name, value)
        def execute(self, sql: str, *a: Any, **kw: Any) -> Any:
            if sql.lstrip().upper().startswith("PRAGMA"):
                raise KeyboardInterrupt("pragma interrupted")
            return self._real.execute(sql, *a, **kw)
        def close(self) -> None:
            self._real.close()

    holder3: dict[str, sqlite3.Connection] = {}
    def _cap3(*a: Any, **kw: Any) -> _FailPragmaConn:
        c = orig_connect(*a, **kw)
        holder3["conn"] = c
        return _FailPragmaConn(c)
    monkeypatch.setattr(sqlite3, "connect", _cap3)
    with pytest.raises(KeyboardInterrupt):
        codex_sqlite.open_readonly_sqlite_no_aux(tmp_path / "absent-r14.sqlite3")
    with pytest.raises(sqlite3.ProgrammingError):
        holder3["conn"].execute("SELECT 1")
    with pytest.raises(KeyboardInterrupt):
        codex_guard.connect_ro(db_path)
    with pytest.raises(sqlite3.ProgrammingError):
        holder3["conn"].execute("SELECT 1")
