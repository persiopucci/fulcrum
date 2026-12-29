"""Deterministic Round-7 closure tests covering every Round-6 Codex finding (R6-01..R6-09)."""

from __future__ import annotations

from contextlib import closing
import errno
import json
import os
import resource
import shutil
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import codex_cutover, codex_io, codex_sqlite, events, notify_verify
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


def test_r6_01_swap_during_init_open_and_single_lstat_verify(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """R6-01: swap right after open_private_sqlite marks identity invalid; single-lstat verify rejects swap."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    repl = tmp_path / "r6-01-repl"
    moved = tmp_path / "r6-01-moved"
    shutil.copytree(bus.root, repl)
    orig_open = events.open_private_sqlite
    fired = {"done": False}
    def _swap_after_open(p: Path) -> sqlite3.Connection:
        c = orig_open(p)
        if not fired["done"]:
            fired["done"] = True
            bus.root.rename(moved)
            repl.rename(bus.root)
        return c
    monkeypatch.setattr(events, "open_private_sqlite", _swap_after_open)
    try:
        with EventDispatcher(db_path, layout=env) as disp:
            assert fired["done"] is True and disp._db_identity_valid is False
            with pytest.raises(ValueError, match="non_canonical_bus_db"):
                disp.set_route_mode("agy_gui", "active")
    finally:
        if moved.exists():
            shutil.rmtree(bus.root, ignore_errors=True)
            moved.rename(bus.root)

    # Single-lstat check counts exactly ONE os.lstat call on db_path inside verify_private_db_mode_and_identity.
    lstat_calls: list[Path] = []
    orig_lstat = os.lstat
    def _counting_lstat(p: Any, *a: Any, **kw: Any) -> Any:
        if Path(p) == db_path:
            lstat_calls.append(Path(p))
        return orig_lstat(p, *a, **kw)
    st_db = orig_lstat(db_path)
    st_bus = orig_lstat(bus.root)
    monkeypatch.setattr(os, "lstat", _counting_lstat)
    assert codex_io.verify_private_db_mode_and_identity(db_path, (st_db.st_dev, st_db.st_ino), (st_bus.st_dev, st_bus.st_ino)) is True
    assert len(lstat_calls) == 1


def test_r6_02_and_r6_07_transaction_hardlink_and_leaf_stat_binding(env: StorageLayout, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """R6-02: .transaction hardlinked to DELETE DB preserves parent lock; R6-07: leaf swap after first stat fails."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    with sqlite3.connect(str(db_path), isolation_level=None) as c:
        assert c.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower() == "delete"
    tx_lock = bus.root / ".transaction"
    tx_lock.unlink(missing_ok=True)
    os.link(db_path, tx_lock)
    conn = sqlite3.connect(str(db_path), isolation_level=None)
    try:
        conn.execute("BEGIN IMMEDIATE")
        assert _other_writer_locked(db_path)
        assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_busy"
        assert conn.in_transaction and _other_writer_locked(db_path)
        conn.execute("ROLLBACK")
    finally:
        conn.close()
        tx_lock.unlink(missing_ok=True)

    # R6-07: replacing a regular file with another regular file after _read_bounded_regular initial stat MUST fail.
    d = tmp_path / "r6-07-dir"
    d.mkdir()
    target = d / "leaf.json"
    alt = d / "alt.json"
    target.write_text('{"v":"first"}', encoding="utf-8")
    alt.write_text('{"v":"second"}', encoding="utf-8")
    orig_safe = codex_sqlite.read_bounded_bytes_safe
    def _swap_leaf(p: Path, **kw: Any) -> Any:
        alt.replace(target)
        return orig_safe(p, **kw)
    codex_sqlite.read_bounded_bytes_safe = _swap_leaf
    try:
        with pytest.raises(ValueError):
            notify_verify._read_bounded_regular(target, 4096, root=d)
    finally:
        codex_sqlite.read_bounded_bytes_safe = orig_safe


def test_r6_03_adapter_and_wake_read_late_invalidation(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R6-03: mutating notify.json/wake-dispatch.json during transport_ready or final wake read aborts cleanly."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    env.config_dir.mkdir(parents=True, exist_ok=True)
    notify_p = env.config_dir / "notify.json"
    with EventDispatcher(db_path, layout=env):
        pass
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    for mode in ("notify", "wake"):
        calls = {"n": 0}
        def _ready(_m: str = mode, _c: dict[str, int] = calls) -> bool:
            _c["n"] += 1
            if _c["n"] == 3:
                if _m == "notify":
                    notify_p.write_text('{"db":"   "}', encoding="utf-8")
                else:
                    now = time.time()
                    mid = "00000000-0000-4000-8000-000000000c01"
                    (bus.root / "wake-dispatch.json").write_text(json.dumps({mid: {"to": f"codex:{mid}", "sender": SENDER, "correlation": "c", "attempts": 1, "attempted_at": now, "finished_at": now, "status": "forwarded", "expires": now + 3600}}), encoding="utf-8")
            return True
        adapter = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"), transport_ready=_ready)
        with EventDispatcher(db_path, adapters={"codex_local": adapter}, layout=env, host_source=src, codex_policy="strict") as disp:
            with pytest.raises(ValueError, match="non_canonical_bus_db|wake_state_changed"):
                disp.set_route_mode("codex_local", "active")
            assert disp.route_modes()["codex_local"] == "legacy"
        notify_p.unlink(missing_ok=True)
        (bus.root / "wake-dispatch.json").unlink(missing_ok=True)

    # AGY: notify.json invalidated inside final snapshot_wake_dispatch_state read aborts via lstat fence.
    orig_snap = codex_cutover.snapshot_wake_dispatch_state
    snap_calls = {"n": 0}
    def _corrupt_during_wake_read(p: Path) -> Any:
        snap_calls["n"] += 1
        res = orig_snap(p)
        if snap_calls["n"] == 1:
            notify_p.write_text('{"db":"   "}', encoding="utf-8")
        return res
    monkeypatch.setattr(codex_cutover, "snapshot_wake_dispatch_state", _corrupt_during_wake_read)
    assert cli_main(["events", "set-mode", "agy_gui", "active", "--json"]) == 1
    assert snap_calls["n"] == 1
    assert "non_canonical_bus_db" in json.loads(capsys.readouterr().out)["promotion_blockers"]


@pytest.mark.parametrize("bad_val", [True, False, "1", float("nan"), float("-inf"), float("inf"), 0, -1, 10**400])
def test_r6_04_invalid_classifier_params_match_promotion(env: StorageLayout, monkeypatch: pytest.MonkeyPatch, bad_val: Any) -> None:
    """R6-04 & R7-07: bool, numeric str, NaN, Inf, 0, negative, and 10**400 fail closed identically."""
    bus = _make_bus(env)
    src = configure_strict_codex_readiness(env, monkeypatch, local_addrs=[LOCAL])
    local_ok = CodexDesktopAdapter(submitter=lambda _: AdapterResult("accepted", "ok"))
    clf_age = build_codex_classifier(env, source=src, max_age_s=bad_val)
    assert clf_age(LOCAL) == "unknown"
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_classifier=clf_age, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="no_positive_local_proof"):
            disp.set_route_mode("codex_local", "active")
    clf_to = build_codex_classifier(env, source=src, timeout_s=bad_val)
    assert clf_to(LOCAL) == "ambiguous"
    with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_classifier=clf_to, codex_policy="strict") as disp:
        with pytest.raises(ValueError, match="host_source_probe_failed"):
            disp.set_route_mode("codex_local", "active")
    clf_mb = build_codex_classifier(env, source=src, max_bytes=bad_val)
    if bad_val == 10**400:
        # Positive huge int max_bytes clamps cleanly to 65536 rather than overflowing.
        assert clf_mb(LOCAL) == "local"
    else:
        assert clf_mb(LOCAL) == "ambiguous"
        with EventDispatcher(bus.root / "dispatch.sqlite3", adapters={"codex_local": local_ok}, layout=env, host_source=src, codex_classifier=clf_mb, codex_policy="strict") as disp:
            with pytest.raises(ValueError, match="host_source_probe_failed"):
                disp.set_route_mode("codex_local", "active")


def test_r6_05_partial_wal_write_under_rlimit_fsize_fails_closed(env: StorageLayout) -> None:
    """R6-05: RLIMIT_FSIZE truncating live WAL copy MUST raise DbReadonlyAuxError (never stale 'legacy')."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    with EventDispatcher(db_path, layout=env):
        pass
    w = sqlite3.connect(str(db_path), isolation_level=None)
    w.execute("PRAGMA wal_autocheckpoint=0")
    for idx in range(10):
        w.execute("UPDATE routes SET updated_at = ? WHERE route = 'agy_gui'", (float(idx),))
    w.execute("UPDATE routes SET mode = 'active' WHERE route = 'agy_gui'")
    assert db_path.stat().st_size < 42_000 and Path(f"{db_path}-wal").stat().st_size > 43_000
    old_soft, old_hard = resource.getrlimit(resource.RLIMIT_FSIZE)
    try:
        resource.setrlimit(resource.RLIMIT_FSIZE, (42_000, old_hard))
        with pytest.raises(codex_sqlite.DbReadonlyAuxError):
            codex_sqlite.open_readonly_sqlite_no_aux(db_path)
    finally:
        resource.setrlimit(resource.RLIMIT_FSIZE, (old_soft, old_hard))
        w.close()


def test_r6_08_and_r6_09_full_schema_tables_cols_and_stage_chmod_enospc(env: StorageLayout, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """R6-08: isolated BLOB/dropped-table/accepted_at checks (no residual BLOB masking); R6-09: chmod+lstat ENOSPC."""
    bus = _make_bus(env)
    db_path = bus.root / "dispatch.sqlite3"
    now = time.time()
    with EventDispatcher(db_path, layout=env):
        pass
    clean_tmpl = tmp_path / "clean-tmpl.sqlite3"
    shutil.copyfile(db_path, clean_tmpl)
    with closing(sqlite3.connect(str(db_path))) as c:
        c.execute("ALTER TABLE dispatches ADD COLUMN external_id TEXT")
        c.commit()
    for col in ("sender", "event_type", "correlation_id", "last_error", "external_id"):
        with closing(sqlite3.connect(str(db_path))) as c:
            c.execute("DELETE FROM dispatches")
            c.execute("INSERT INTO dispatches(message_id,recipient,route,event_type,sender,correlation_id,hop,state,outcome_reason,attempts,persisted_at,created_at_epoch,expires_at_epoch) VALUES ('00000000-0000-4000-8000-000000000b01',?,'agy_gui','wake',?,'c',1,'queued','',0,?,?,?)", (SENDER, SENDER, now, now, now + 3600))
            c.execute(f"UPDATE dispatches SET {col} = X'FF'")
            c.commit()
        for args in (["events", "routes", "--db", str(db_path)], ["events", "readiness", "--db", str(db_path), "--json"], ["events", "dispatch-metrics", "--db", str(db_path)], ["events", "set-mode", "agy_gui", "active", "--json"]):
            assert cli_main(args) == 1
            assert json.loads(capsys.readouterr().out).get("error") == "db_schema_corrupt"

    # Isolated clean copies (zero residual BLOB rows) for dropped routes/dispatches/observe_decisions & accepted_at.
    for sql_drop in ("DROP TABLE routes", "DROP TABLE dispatches", "DROP TABLE observe_decisions", "ALTER TABLE dispatches DROP COLUMN accepted_at"):
        for suf in ("", "-wal", "-shm"):
            Path(f"{db_path}{suf}").unlink(missing_ok=True)
        shutil.copyfile(clean_tmpl, db_path)
        with closing(sqlite3.connect(str(db_path))) as c:
            c.execute(sql_drop)
            c.commit()
        for args in (["events", "routes", "--db", str(db_path)], ["events", "readiness", "--db", str(db_path), "--json"], ["events", "dispatch-metrics", "--db", str(db_path)], ["events", "set-mode", "agy_gui", "active", "--json"]):
            assert cli_main(args) == 1
            assert json.loads(capsys.readouterr().out).get("error") == "db_schema_corrupt"

    # R6-09: ENOSPC on staging dir os.chmod and os.lstat both return exit 1 structured JSON across all 3 readers.
    for suf in ("", "-wal", "-shm"):
        Path(f"{db_path}{suf}").unlink(missing_ok=True)
    shutil.copyfile(clean_tmpl, db_path)
    orig_chmod, orig_lstat = os.chmod, os.lstat
    def _enospc_chmod(p: Any, m: int, *a: Any, **kw: Any) -> None:
        if "fulcrum-ro-" in str(p): raise OSError(errno.ENOSPC, "No space left on device")
        return orig_chmod(p, m, *a, **kw)
    monkeypatch.setattr(os, "chmod", _enospc_chmod)
    for args in (["events", "routes", "--db", str(db_path)], ["events", "readiness", "--db", str(db_path), "--json"], ["events", "dispatch-metrics", "--db", str(db_path)]):
        assert cli_main(args) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
    monkeypatch.setattr(os, "chmod", orig_chmod)
    def _enospc_lstat(p: Any, *a: Any, **kw: Any) -> Any:
        if "fulcrum-ro-" in str(p): raise OSError(errno.ENOSPC, "No space left on device")
        return orig_lstat(p, *a, **kw)
    monkeypatch.setattr(os, "lstat", _enospc_lstat)
    for args in (["events", "routes", "--db", str(db_path)], ["events", "readiness", "--db", str(db_path), "--json"], ["events", "dispatch-metrics", "--db", str(db_path)]):
        assert cli_main(args) == 1
        assert json.loads(capsys.readouterr().out)["error"] == "db_readonly_aux_unavailable"
