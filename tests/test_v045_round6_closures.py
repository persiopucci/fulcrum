"""Deterministic Round-6 closure tests covering every Round-5 Codex review finding."""

from __future__ import annotations

import ctypes
import errno
import fcntl
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_cutover, codex_io, codex_promotion, codex_readiness, codex_sqlite, events, events_store, notify_verify
from fulcrum.bus import Bus
from fulcrum.cli import main as cli_main
from fulcrum.codex_host import build_codex_classifier
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter, DispatchTarget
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


def test_n1_policy_hardlink_toctou_and_dir_fd_custody(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """N1 & N1-additional: codex-policy.json hardlink, TOCTOU swap, and dir-to-symlink swap keep lock & custody."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    with sqlite3.connect(str(db_path), isolation_level=None) as c:
        assert c.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower() == "delete"
    env.config_dir.mkdir(parents=True, exist_ok=True)
    pol_p = env.config_dir / "codex-policy.json"
    os.link(db_path, pol_p)
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        assert _other_writer_locked(db_path)
        assert cli_main(["events", "routes", "--db", str(db_path)]) == 0
        capsys.readouterr()
        assert conn.in_transaction and _other_writer_locked(db_path)
        assert cli_main(["events", "set-mode", "codex_local", "active", "--db", str(db_path), "--json"]) == 1
        capsys.readouterr()
        assert conn.in_transaction and _other_writer_locked(db_path)
        conn.execute("ROLLBACK")
    finally:
        conn.close()
        pol_p.unlink(missing_ok=True)

    # Late swap of regular codex-policy.json to a hardlink to the DB right before _READ_BYTES_HELPER runs.
    pol_p.write_text('{"codex_policy":"strict"}', encoding="utf-8")
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    orig_sub_run = subprocess.run
    swapped_pol = {"done": False}
    def _late_link_policy(cmd: Any, *a: Any, **kw: Any) -> Any:
        if not swapped_pol["done"] and isinstance(cmd, (list, tuple)) and len(cmd) >= 5 and cmd[3] == codex_io._READ_BYTES_HELPER and str(pol_p) in str(cmd[4]):
            swapped_pol["done"] = True
            pol_p.unlink()
            os.link(db_path, pol_p)
        return orig_sub_run(cmd, *a, **kw)
    try:
        conn.execute("BEGIN IMMEDIATE")
        assert _other_writer_locked(db_path)
        monkeypatch.setattr(subprocess, "run", _late_link_policy)
        res = codex_io.read_bounded_bytes_safe(pol_p, max_bytes=4096)
        assert swapped_pol["done"] is True and res == (None, True, True)
        assert conn.in_transaction and _other_writer_locked(db_path)
        conn.execute("ROLLBACK")
    finally:
        monkeypatch.setattr(subprocess, "run", orig_sub_run)
        conn.close()
        pol_p.unlink(missing_ok=True)

    # N1-additional: swapping parent dir to symlink before child read MUST still return original dir inode data.
    orig_dir = tmp_path / "custody-orig"
    alt_dir = tmp_path / "custody-alt"
    orig_dir.mkdir()
    alt_dir.mkdir()
    f_orig = orig_dir / "item.json"
    f_alt = alt_dir / "item.json"
    f_orig.write_text('{"src":"orig"}', encoding="utf-8")
    f_alt.write_text('{"src":"alt"}', encoding="utf-8")
    os.link(f_orig, orig_dir / "item-link.json")
    orig_run = codex_sqlite.read_bounded_bytes_safe
    def _swap_before_read(p: Path, **kw: Any) -> Any:
        moved = tmp_path / "custody-moved"
        orig_dir.rename(moved)
        orig_dir.symlink_to(alt_dir, target_is_directory=True)
        return orig_run(p, **kw)
    monkeypatch.setattr(codex_sqlite, "read_bounded_bytes_safe", _swap_before_read)
    data = notify_verify._read_bounded_regular(f_orig, 4096, root=orig_dir)
    assert json.loads(data.decode("utf-8")) == {"src": "orig"}


@pytest.mark.parametrize("route", ["codex_local", "agy_gui"])
@pytest.mark.parametrize("via_cli", [True, False])
def test_d2a_n5_swap_inside_chmod_aborts_all_four_combos(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], route: str, via_cli: bool) -> None:
    """D2a & N5: directory swap at entry to os.chmod rolls back across codex_local/agy_gui x CLI/Dispatcher."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL]) if route == "codex_local" else None
    os.chmod(db_path, 0o644)
    backup = tmp_path / f"chmod-swap-{route}-{via_cli}"
    orig_fchmod = codex_io._fchmod_verified_inode
    swapped = {"done": False}
    def _swap_on_fchmod(dfd: int, leaf: str, exp_dev: int, exp_ino: int, mode: int = 0o600) -> None:
        if leaf == db_path.name and mode == 0o600 and not swapped["done"]:
            swapped["done"] = True
            bus.root.rename(backup)
            bus.root.mkdir(mode=0o700)
            if (backup / "peers.json").exists():
                (bus.root / "peers.json").write_bytes((backup / "peers.json").read_bytes())
            with EventDispatcher(bus.root / "dispatch.sqlite3", layout=env):
                pass
            os.chmod(bus.root / "dispatch.sqlite3", 0o644)
        return orig_fchmod(dfd, leaf, exp_dev, exp_ino, mode)
    try:
        if via_cli:
            monkeypatch.setattr(codex_io, "_fchmod_verified_inode", _swap_on_fchmod)
            assert cli_main(["events", "set-mode", route, "active", "--json"]) == 1
            assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
        else:
            adapters = {"codex_local": CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))} if route == "codex_local" else {}
            kw_d: dict[str, Any] = {"adapters": adapters, "layout": env}
            if src is not None:
                kw_d.update(host_source=src, codex_policy="strict")
            with EventDispatcher(db_path, **kw_d) as disp:
                os.chmod(db_path, 0o644)
                monkeypatch.setattr(codex_io, "_fchmod_verified_inode", _swap_on_fchmod)
                with pytest.raises(ValueError, match="non_canonical_bus_db"):
                    disp.set_route_mode(route, "active")
        assert swapped["done"] is True and pulses == []
        assert (os.lstat(db_path).st_mode & 0o777) == 0o644
        for check_db in (db_path, backup / "dispatch.sqlite3"):
            with sqlite3.connect(f"{check_db.resolve().as_uri()}?mode=ro", uri=True) as ro:
                assert ro.execute("SELECT mode FROM routes WHERE route = ?", (route,)).fetchone()[0] == "legacy"
    finally:
        monkeypatch.setattr(codex_io, "_fchmod_verified_inode", orig_fchmod)
        if backup.exists():
            shutil.rmtree(bus.root, ignore_errors=True)
            backup.rename(bus.root)


def test_d5_chmod_notify_invalidation_wake_drift_and_reserved_key_false(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """D5: notify.json invalidated inside chmod, wake receipt drift post-reconcile, and _invalid_notify_config=False."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    env.config_dir.mkdir(parents=True, exist_ok=True)
    notify_p = env.config_dir / "notify.json"
    with EventDispatcher(db_path, layout=env):
        pass
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)

    # _invalid_notify_config=False rejected directly by canonical_bus_root and _inspect_grok_ready (with valid secret control).
    secret_p = env.config_dir / "grok-webhook.secret"
    secret_p.write_text("test-secret", encoding="utf-8")
    with pytest.raises(ValueError):
        notify_verify.canonical_bus_root(env.inbox_dir, {"_invalid_notify_config": False})
    notify_p.write_text('{"webhook_url": "https://example.invalid/hook"}', encoding="utf-8")
    assert codex_readiness._inspect_grok_ready(env) is True
    notify_p.write_text('{"_invalid_notify_config": false, "webhook_url": "https://example.invalid/hook"}', encoding="utf-8")
    assert codex_readiness._inspect_grok_ready(env) is False
    notify_p.unlink()
    secret_p.unlink()

    # Invalidate notify.json INSIDE _fchmod_verified_inode on agy_gui and codex_local.
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    orig_fchmod = codex_io._fchmod_verified_inode
    for route in ("agy_gui", "codex_local"):
        os.chmod(db_path, 0o644)
        fired = {"done": False}
        def _corrupt_on_fchmod(dfd: int, leaf: str, exp_dev: int, exp_ino: int, mode: int = 0o600, _f: dict[str, bool] = fired) -> None:
            if leaf == db_path.name and mode == 0o600 and not _f["done"]:
                _f["done"] = True
                notify_p.write_text('{"db":"   "}', encoding="utf-8")
            return orig_fchmod(dfd, leaf, exp_dev, exp_ino, mode)
        monkeypatch.setattr(codex_io, "_fchmod_verified_inode", _corrupt_on_fchmod)
        assert cli_main(["events", "set-mode", route, "active", "--json"]) == 1
        assert fired["done"] is True and "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]
        assert pulses == []
        notify_p.unlink(missing_ok=True)
        monkeypatch.setattr(codex_io, "_fchmod_verified_inode", orig_fchmod)

    # New valid forwarded receipt appearing AFTER promote_route_to_active_tx aborts AGY with wake_state_changed.
    now = time.time()
    mid = "00000000-0000-4000-8000-000000000f01"
    receipt = {mid: {"to": f"agy:{mid}", "sender": SENDER, "correlation": "cw", "attempts": 1, "attempted_at": now, "finished_at": now, "status": "forwarded", "expires": now + 3600}}
    orig_prom = codex_cutover.promote_route_to_active_tx
    def _write_receipt_after(*a: Any, **kw: Any) -> int:
        res = orig_prom(*a, **kw)
        (bus.root / "wake-dispatch.json").write_text(json.dumps(receipt), encoding="utf-8")
        return res
    monkeypatch.setattr(codex_cutover, "promote_route_to_active_tx", _write_receipt_after)
    monkeypatch.setattr(events, "promote_route_to_active_tx", _write_receipt_after)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert "wake_state_changed" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    (bus.root / "wake-dispatch.json").unlink()
    with EventDispatcher(db_path, layout=env) as disp:
        with pytest.raises(ValueError, match="wake_state_changed"):
            disp.set_route_mode("agy_gui", "active")
    assert pulses == []


def test_d3_nan_and_non_positive_max_age_rejected_equally(env: StorageLayout, monkeypatch: pytest.MonkeyPatch) -> None:
    """D3: NaN, -Inf, -1.0, and 0.0 max_age_s fail closed in BOTH classifier and EventDispatcher promotion."""
    bus = _make_bus(env)
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))
    for bad_age in (float("nan"), float("-inf"), -1.0, 0.0):
        clf = build_codex_classifier(env, source=src, max_age_s=bad_age)
        assert clf(LOCAL) == "unknown"
        with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_classifier=clf, codex_policy="strict") as disp:
            with pytest.raises(ValueError, match="no_positive_local_proof"):
                disp.set_route_mode("codex_local", "active")


def test_d7_live_wal_swap_zero_inotify_and_combined_wal_cap(env: StorageLayout, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """D7: committed live-WAL swap produces zero inotify events in replacement dir; main+WAL > 64 MiB rejected."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    repl = tmp_path / "repl-closed-wal"
    repl.mkdir(mode=0o700)
    shutil.copyfile(db_path, repl / "dispatch.sqlite3")
    rc = sqlite3.connect(str(repl / "dispatch.sqlite3"))
    rc.execute("UPDATE routes SET mode = 'observe' WHERE route = 'agy_gui'")
    rc.commit()
    rc.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    rc.close()
    assert not (repl / "dispatch.sqlite3-wal").exists()

    # Keep a live WAL writer with uncheckpointed committed row and watch replacement dir via inotify.
    writer = sqlite3.connect(str(db_path), isolation_level=None)
    writer.execute("PRAGMA wal_autocheckpoint=0")
    writer.execute("UPDATE routes SET mode = 'observe' WHERE route = 'grok'")
    libc = ctypes.CDLL(None)
    ifd = libc.inotify_init1(os.O_NONBLOCK)
    assert libc.inotify_add_watch(ifd, os.fsencode(repl), 0x100 | 0x200) >= 0
    orig_moved = tmp_path / "orig-live-moved"
    try:
        swap_stmt = f'Path({json.dumps(str(bus.root))}).rename(Path({json.dumps(str(orig_moved))})); Path({json.dumps(str(repl))}).rename(Path({json.dumps(str(bus.root))}))'
        script = (
            "import sys\nfrom pathlib import Path\nfrom fulcrum import codex_sqlite\n"
            f"old = 'if not _identity_ok_paths(dir_st.st_dev, dir_st.st_ino, st1.st_dev, st1.st_ino): sys.exit(13)'\n"
            f"assert old in codex_sqlite._STAGE_HELPER\n"
            f"codex_sqlite._STAGE_HELPER = codex_sqlite._STAGE_HELPER.replace(old, old + '\\n    ' + {swap_stmt!r}, 1)\n"
            "try:\n codex_sqlite.open_readonly_sqlite_no_aux(Path(sys.argv[1])); sys.exit(99)\n"
            "except codex_sqlite.DbBusyError:\n sys.exit(0)\n"
        )
        proc = subprocess.run([sys.executable, "-c", script, str(db_path)], check=False, capture_output=True)
        assert proc.returncode == 0, proc.stderr.decode()
        assert orig_moved.exists()
        with pytest.raises(BlockingIOError):
            os.read(ifd, 8192)
    finally:
        os.close(ifd)
        writer.close()
        if orig_moved.exists():
            shutil.rmtree(bus.root, ignore_errors=True)
            orig_moved.rename(bus.root)

    # Combined main + WAL > 64 MiB rejected even when EACH file individually is below 64 MiB.
    big_wal = tmp_path / "big-wal-bus"
    big_wal.mkdir(mode=0o700)
    big_db = big_wal / "dispatch.sqlite3"
    bc = sqlite3.connect(str(big_db), isolation_level=None)
    bc.execute("PRAGMA journal_mode=WAL")
    bc.execute("PRAGMA wal_autocheckpoint=0")
    bc.execute("CREATE TABLE routes(route TEXT PRIMARY KEY, mode TEXT, updated_at REAL)")
    bc.execute("CREATE TABLE blob(b BLOB)")
    bc.execute("INSERT INTO blob VALUES (zeroblob(35000000))")
    bc.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
    bc.execute("INSERT INTO blob VALUES (zeroblob(35000000))")
    wal_size = Path(f"{big_db}-wal").stat().st_size
    db_size = big_db.stat().st_size
    assert db_size < 67_108_864 and wal_size < 67_108_864 and (db_size + wal_size) > 67_108_864
    try:
        assert cli_main(["events", "routes", "--db", str(big_db)]) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
    finally:
        bc.close()


def test_n4_remaining_cols_dropped_dispatches_and_mkdtemp_enospc(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """N4: bad replied_at/expect_reply/is_receipt/is_terminal_reply, dropped dispatches table, and ENOSPC JSON."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    now = time.time()
    with EventDispatcher(db_path, layout=env):
        pass
    for col, bad in (("replied_at", "'bad'"), ("expect_reply", "'x'"), ("is_receipt", "'x'"), ("is_terminal_reply", "'x'")):
        with sqlite3.connect(str(db_path)) as c:
            c.execute("DELETE FROM dispatches")
            c.execute(f"INSERT INTO dispatches(message_id,recipient,route,event_type,sender,correlation_id,hop,state,outcome_reason,attempts,persisted_at,created_at_epoch,expires_at_epoch,{col}) VALUES ('00000000-0000-4000-8000-000000000d01',?,'agy_gui','wake',?,'c',1,'queued','',0,?,?,?,{bad})", (SENDER, SENDER, now, now, now + 3600))
            c.commit()
        for args in (["events", "routes", "--db", str(db_path)], ["events", "readiness", "--db", str(db_path), "--json"], ["events", "dispatch-metrics", "--db", str(db_path)]):
            assert cli_main(args) == 1
            assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"
    with sqlite3.connect(str(db_path)) as c:
        c.execute("DROP TABLE dispatches")
        c.commit()
    for args in (["events", "routes", "--db", str(db_path)], ["events", "readiness", "--db", str(db_path), "--json"], ["events", "dispatch-metrics", "--db", str(db_path)]):
        assert cli_main(args) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_schema_corrupt"

    def _enospc(*_a: Any, **_kw: Any) -> str:
        raise OSError(errno.ENOSPC, "No space left on device")
    monkeypatch.setattr(tempfile, "mkdtemp", _enospc)
    assert cli_main(["events", "routes", "--db", str(db_path)]) == 1
    assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"


@pytest.mark.parametrize("field,sql_val", [("attempts", "1"), ("created_at_epoch", "1.0"), ("expires_at_epoch", "9999999998.0"), ("message_id", "'00000000-0000-4000-8000-000000000d99'"), ("persisted_at", "2.0")])
def test_d4_each_versionless_candidate_field_individually(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], field: str, sql_val: str) -> None:
    """D4: each of the 5 candidate attributes mutated without version bump aborts with concurrent_candidate_arrival."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    now = time.time()
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    mid = bus.send(SENDER, LOCAL, "d4", "cd4", ttl=3600, hop=1, broker_wake=True)["delivered"][LOCAL]
    with EventDispatcher(db_path, layout=env) as disp:
        disp.persist_intent(DispatchTarget(mid, LOCAL, "codex_local", "wake", SENDER, "cd4", 1, now, now + 3600), signal=False, now=now)
    orig_plan = codex_promotion.prepare_route_promotion_plan
    def _mutate_one(*a: Any, **kw: Any) -> Any:
        res = orig_plan(*a, **kw)
        with sqlite3.connect(str(db_path)) as mc:
            mc.execute(f"UPDATE dispatches SET {field} = {sql_val} WHERE message_id = ?", (mid,))
            mc.commit()
        return res
    monkeypatch.setattr(codex_promotion, "prepare_route_promotion_plan", _mutate_one)
    assert cli_main(["events", "set-mode", "codex_local", "active", "--json"]) == 1
    assert "concurrent_candidate_arrival" in json.loads(capsys.readouterr().out)["promotion_blockers"]
    assert pulses == []


def test_availability_cli_revert_and_set_mode_timeout_on_held_flock(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Availability: CLI revert and AGY set-mode fail closed with db_busy within timeout when .transaction is held."""
    bus = _make_bus(env)
    pulses: list[Path] = []
    monkeypatch.setattr(events_store, "_pulse_events_wake", pulses.append)
    lock_fd = os.open(bus.root / ".transaction", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        for args in (["events", "revert", "agy_gui", "--json"], ["events", "set-mode", "agy_gui", "active", "--json"]):
            t0 = time.monotonic()
            assert cli_main(args) == 1
            assert time.monotonic() - t0 < 4.0
            assert json.loads(capsys.readouterr().out)["error"] == "db_busy"
            assert pulses == []
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)
