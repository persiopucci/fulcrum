"""Tests for Fulcrum v0.4.3 unconfirmed_accepted_count dispatch-metrics counter."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from fulcrum.cli import main as cli_main
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import DispatchTarget
from fulcrum.events_store import query_metrics_snapshot


def _uid(idx: int) -> str:
    return f"00000000-0000-4000-9000-{idx:012x}"


def _target(idx: int, *, created: float, expires: float) -> DispatchTarget:
    return DispatchTarget(
        message_id=_uid(idx),
        recipient="grok:sunny",
        route="grok",
        event_type="wake",
        sender="codex:00000000-0000-0000-0000-000000000001",
        correlation_id=f"corr-{idx}",
        hop=1,
        created_at_epoch=created,
        expires_at_epoch=expires,
    )


def _insert_accepted(
    disp: EventDispatcher,
    idx: int,
    *,
    created: float,
    accepted: float | None,
    expires: float,
    expect_reply: int = 1,
) -> None:
    assert disp.conn is not None
    tgt = _target(idx, created=created, expires=expires)
    disp.persist_intent(tgt, expect_reply=bool(expect_reply), now=created)
    disp.conn.execute(
        "UPDATE dispatches SET state = 'adapter_accepted', accepted_at = ? WHERE message_id = ?",
        (accepted, tgt.message_id),
    )


def test_empty_and_missing_db_return_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    missing_db = tmp_path / "missing.sqlite3"
    assert cli_main(["events", "dispatch-metrics", "--db", str(missing_db)]) == 0
    out_missing = json.loads(capsys.readouterr().out)
    assert out_missing["unconfirmed_accepted_count"] == 0

    empty_db = tmp_path / "empty.sqlite3"
    disp = EventDispatcher(empty_db)
    try:
        assert disp.metrics_snapshot(now=2000.0)["unconfirmed_accepted_count"] == 0
    finally:
        disp.close()
    assert cli_main(["events", "dispatch-metrics", "--db", str(empty_db)]) == 0
    out_empty = json.loads(capsys.readouterr().out)
    assert out_empty["unconfirmed_accepted_count"] == 0


def test_exact_120s_age_boundary(tmp_path: Path) -> None:
    db = tmp_path / "boundary.sqlite3"
    now = 5000.0
    disp = EventDispatcher(db)
    try:
        _insert_accepted(disp, 1, created=now - 200.0, accepted=now - 119.9, expires=now + 60.0)
        _insert_accepted(disp, 2, created=now - 200.0, accepted=now - 120.0, expires=now + 60.0)
        assert disp.metrics_snapshot(now=now)["unconfirmed_accepted_count"] == 0

        _insert_accepted(disp, 3, created=now - 200.0, accepted=now - 120.1, expires=now + 60.0)
        assert disp.metrics_snapshot(now=now)["unconfirmed_accepted_count"] == 1
    finally:
        disp.close()


def test_expired_adapter_accepted_excluded(tmp_path: Path) -> None:
    db = tmp_path / "expired.sqlite3"
    now = 6000.0
    disp = EventDispatcher(db)
    try:
        _insert_accepted(disp, 1, created=now - 500.0, accepted=now - 300.0, expires=now)
        _insert_accepted(disp, 2, created=now - 500.0, accepted=now - 300.0, expires=now - 1.0)
        assert disp.metrics_snapshot(now=now)["unconfirmed_accepted_count"] == 0
    finally:
        disp.close()


def test_null_accepted_at_falls_back_to_created_at(tmp_path: Path) -> None:
    db = tmp_path / "coalesce.sqlite3"
    now = 7000.0
    disp = EventDispatcher(db)
    try:
        _insert_accepted(disp, 1, created=now - 121.0, accepted=None, expires=now + 300.0)
        _insert_accepted(disp, 2, created=now - 119.0, accepted=None, expires=now + 300.0)
        assert disp.metrics_snapshot(now=now)["unconfirmed_accepted_count"] == 1
    finally:
        disp.close()


@pytest.mark.parametrize("transition", ["ack", "reply", "native_started"])
def test_terminal_and_started_transitions_clear_count(tmp_path: Path, transition: str) -> None:
    db = tmp_path / f"transition-{transition}.sqlite3"
    now = 8000.0
    disp = EventDispatcher(db)
    try:
        _insert_accepted(disp, 1, created=now - 300.0, accepted=now - 240.0, expires=now + 300.0, expect_reply=1)
        assert disp.metrics_snapshot(now=now)["unconfirmed_accepted_count"] == 1
        if transition == "ack":
            assert disp.record_ack(_uid(1), "grok:sunny", at=now) is True
        elif transition == "reply":
            assert disp.record_reply(_uid(1), "grok:sunny", at=now) is True
        else:
            assert disp.record_native_started(_uid(1), "grok:sunny", at=now) is True
        assert disp.metrics_snapshot(now=now)["unconfirmed_accepted_count"] == 0
    finally:
        disp.close()


def test_cli_matches_snapshot_and_rejects_invalid_thresholds(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    db = tmp_path / "cli.sqlite3"
    now = time.time()
    disp = EventDispatcher(db)
    try:
        _insert_accepted(disp, 1, created=now - 300.0, accepted=now - 240.0, expires=now + 600.0)
        _insert_accepted(disp, 2, created=now - 20.0, accepted=now - 10.0, expires=now + 600.0)
        snap = disp.metrics_snapshot(now=now)
        assert snap["unconfirmed_accepted_count"] == 1
        assert disp.conn is not None
        with pytest.raises(ValueError):
            query_metrics_snapshot(disp.conn, disp.route_modes(), 0, now=now, unconfirmed_after_s=-1.0)
        with pytest.raises(ValueError):
            query_metrics_snapshot(disp.conn, disp.route_modes(), 0, now=now, unconfirmed_after_s=float("nan"))
        with pytest.raises(ValueError):
            query_metrics_snapshot(disp.conn, disp.route_modes(), 0, now=float("inf"))
    finally:
        disp.close()

    assert cli_main(["events", "dispatch-metrics", "--db", str(db)]) == 0
    cli_snap = json.loads(capsys.readouterr().out)
    assert cli_snap["unconfirmed_accepted_count"] == snap["unconfirmed_accepted_count"] == 1

    ro = sqlite3.connect(f"{db.resolve().as_uri()}?mode=ro", uri=True)
    try:
        ro.row_factory = sqlite3.Row
        assert not ro.in_transaction
        assert query_metrics_snapshot(ro, {"grok": "active"}, 0, now=now)["unconfirmed_accepted_count"] == 1
        assert not ro.in_transaction
    finally:
        ro.close()
