"""Reproduce H-029 interleavings at adapter boundaries without clocks or live peers."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from fulcrum import events
from fulcrum.codex_guard import snapshot_wake_dispatch_state
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, DispatchTarget
from tests._codex_test_helpers import seed_route_mode_sql
from fulcrum.events_store import Tx

SENDER = "agy:00000000-0000-4000-8000-000000000099"


def _enqueue(disp: EventDispatcher, idx: int, route: str = "codex_local") -> DispatchTarget:
    mid = f"00000000-0000-4000-8000-{idx:012d}"
    recipient = f"{route.split('_')[0]}:{mid}"
    item = DispatchTarget(mid, recipient, route, "wake", SENDER, f"c-{idx}", 1, 100, 101)
    assert disp.persist_intent(item, now=100) == "queued"
    return item


class Collector:
    max_batch = 1

    def __init__(self, action):
        self.action = action
        self.seen = []

    def dispatch(self, item, batch=None):
        self.seen.extend(batch or [item])
        if len(self.seen) == 1:
            self.action()
        return AdapterResult("accepted")


@pytest.mark.parametrize("route", ["codex_local", "agy_gui", "agy_cli"])
@pytest.mark.parametrize("change", ["corrupt", "claimed", "unrelated"])
def test_p14_receipt_rechecked_at_each_effect(tmp_path: Path, route: str, change: str) -> None:
    receipt = tmp_path / "wake-dispatch.json"
    receipt.write_text("{}")

    def change_receipt():
        if change == "corrupt":
            receipt.write_text("{bad")
        elif change == "claimed":
            receipt.write_text(json.dumps({second.message_id: {
                "to": second.recipient, "sender": SENDER, "correlation": second.correlation_id,
                "attempts": 1, "attempted_at": 100, "finished_at": 100,
                "status": "queue-accepted", "expires": 101,
            }}))
            snap = snapshot_wake_dispatch_state(receipt)
            assert (second.message_id, second.recipient) in snap.claimed
        else:
            receipt.write_text("{ }")

    collector = Collector(change_receipt)
    with EventDispatcher(
        tmp_path / "dispatch.sqlite3", adapters={route: collector}, codex_classifier=lambda _: "local"
    ) as disp:
        seed_route_mode_sql(disp, route, "active")
        first, second = (_enqueue(disp, n, route) for n in (1, 2))
        assert disp.run_once(now=100) == 1
        assert collector.seen == [first]
        rec = disp.get_record(second.message_id, second.recipient)
        assert rec["lease_owner"] == "" and rec["attempts"] == 0
        if change == "unrelated":
            assert rec["state"] == "queued" and rec["outcome_reason"] == ""
            assert disp.run_once(now=100) == 1
            assert collector.seen == [first, second]
        else:
            expected = "codex_target_ambiguous" if change == "corrupt" and route == "codex_local" else "legacy_owned"
            assert rec["outcome_reason"] == expected
            assert disp.run_once(now=100) == 0


@pytest.mark.parametrize("route", ["codex_local", "grok"])
@pytest.mark.parametrize("change", ["ack", "revert", "recipient", "sender", "owner", "version", "expiry", "delay"])
def test_p22_recheck_each_effect(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, route: str, change: str) -> None:
    clock = 0
    revoked = set()
    monkeypatch.setattr(events, "time", SimpleNamespace(monotonic=lambda: clock))

    def interrupt():
        nonlocal clock
        if change == "ack":
            assert disp.record_ack(second.message_id, second.recipient, at=100)
        elif change == "revert":
            assert disp.revert_route(route, now=100)["reconciled_inflight"] == 2
        elif change in ("recipient", "sender"):
            revoked.add(getattr(second, change))
        elif change == "delay":
            clock = 1
        else:
            update = {
                "owner": "lease_owner='other'", "version": "ownership_version=ownership_version+1",
                "expiry": "expires_at_epoch=100",
            }[change]
            disp.conn.execute(f"UPDATE dispatches SET {update} WHERE message_id=?", (second.message_id,))

    collector = Collector(interrupt)
    with EventDispatcher(
        tmp_path / "dispatch.sqlite3", adapters={route: collector},
        is_revoked=revoked.__contains__, codex_classifier=lambda _: "local"
    ) as disp:
        seed_route_mode_sql(disp, route, "active", now=100)
        first, second = (_enqueue(disp, n, route) for n in (1, 2))
        assert disp.run_once(now=100) == 1
        assert collector.seen == [first]
        rec = disp.get_record(second.message_id, second.recipient)
        if change in ("recipient", "sender", "expiry", "delay"):
            assert rec["outcome_reason"] == ("expired" if change in ("expiry", "delay") else "revoked")
        elif change in ("owner", "version"):
            assert rec["state"] == "attempting"
            assert rec["lease_owner"] == ("other" if change == "owner" else "worker-1")
            assert rec["ownership_version"] == (2 if change == "version" else 1)
        elif change == "ack":
            assert rec["state"] == "acked"
        else:
            assert rec["outcome_reason"] == "uncertain"


@pytest.mark.parametrize("change", ["owner", "version"])
@pytest.mark.parametrize("outcome", [
    "accepted", "native_started", "ambiguous_outcome", "pre_send_failed", "refused", "unavailable"
])
def test_p22_stale_finalizer_cannot_write(tmp_path: Path, outcome: str, change: str) -> None:
    class Stale:
        def dispatch(self, item):
            update = "lease_owner='other'" if change == "owner" else "ownership_version=ownership_version+1"
            disp.conn.execute(f"UPDATE dispatches SET {update} WHERE message_id=?", (item.message_id,))
            return AdapterResult(outcome)

    with EventDispatcher(
        tmp_path / "dispatch.sqlite3", adapters={"codex_local": Stale()}, codex_classifier=lambda _: "local"
    ) as disp:
        seed_route_mode_sql(disp, "codex_local", "active")
        target = _enqueue(disp, 1)
        assert disp.run_once(now=100) == 1
        rec = disp.get_record(target.message_id, target.recipient)
        assert rec["state"] == "attempting" and rec["accepted_at"] is None
        assert rec["lease_owner"] == ("other" if change == "owner" else "worker-1")
        assert rec["ownership_version"] == (2 if change == "version" else 1)


def test_p22_expiry_after_writer_wait(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Advance the synthetic clock when BEGIN IMMEDIATE finally returns, after reservation."""
    clock = 0
    original = Tx.__enter__

    def delayed_enter(tx):
        nonlocal clock
        original(tx)
        if tx.conn.execute("SELECT 1 FROM dispatches WHERE state='attempting'").fetchone():
            clock = 1

    collector = Collector(lambda: None)
    with EventDispatcher(
        tmp_path / "dispatch.sqlite3", adapters={"codex_local": collector}, codex_classifier=lambda _: "local"
    ) as disp:
        seed_route_mode_sql(disp, "codex_local", "active")
        target = _enqueue(disp, 1)
        monkeypatch.setattr(events, "time", SimpleNamespace(monotonic=lambda: clock))
        monkeypatch.setattr(Tx, "__enter__", delayed_enter)
        assert disp.run_once(now=100) == 0
        assert not collector.seen
        assert disp.get_record(target.message_id, target.recipient)["outcome_reason"] == "expired"


@pytest.mark.parametrize("corruption", ["before_verify", "before_reserve", "after_reserve"])
def test_n2_grok_ignores_local_corruption(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, corruption: str) -> None:
    receipt = tmp_path / "wake-dispatch.json"
    collector = Collector(lambda: None)
    routes = ("agy_gui", "codex_local", "grok")
    with EventDispatcher(
        tmp_path / "dispatch.sqlite3", adapters=dict.fromkeys(routes, collector), codex_classifier=lambda _: "local"
    ) as disp:
        for route in routes:
            seed_route_mode_sql(disp, route, "active")
        agy, codex, grok = (_enqueue(disp, n, route) for n, route in enumerate(routes, 1))
        reserve = disp._reserve_batch

        def interrupt(*args, **kwargs):
            if corruption == "before_reserve":
                receipt.write_text("{bad")
            rows = reserve(*args, **kwargs)
            if corruption == "after_reserve":
                receipt.write_text("{bad")
            return rows

        if corruption == "before_verify":
            receipt.write_text("{bad")
        monkeypatch.setattr(disp, "_reserve_batch", interrupt)
        assert disp.run_once(now=100) == 1
        assert collector.seen == [grok]
        for item in (agy, codex):
            assert disp.get_record(item.message_id, item.recipient)["attempts"] == 0
        assert disp.get_record(grok.message_id, grok.recipient)["state"] == "adapter_accepted"
