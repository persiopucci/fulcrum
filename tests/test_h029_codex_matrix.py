"""Permanent 90-case H-029 matrix and codex_host unit tests (isolated fixtures)."""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum.broker import Router
from fulcrum.broker_events import recover_signed_inbox
from fulcrum.bus import Bus
from fulcrum.codex_host import CODEX_HOST_SCHEMA, CodexHostUnavailableError, build_codex_classifier
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import AdapterResult, CodexDesktopAdapter, CodexRemoteAdapter, DispatchTarget
from fulcrum.storage import StorageLayout
from tests._codex_test_helpers import seed_route_mode_sql
from fulcrum.wake import WakeQueue

LOCAL = "codex:00000000-0000-4000-8000-000000000011"
DURABLE = "codex:00000000-0000-4000-8000-000000000022"
UNKNOWN = "codex:00000000-0000-4000-8000-000000000033"
AMBIGUOUS = "codex:00000000-0000-4000-8000-000000000044"
SENDER = "agy:00000000-0000-4000-8000-000000000099"


class _Spy:
    def __init__(self, inner: Any, entries: list[tuple[str, str]]) -> None:
        self._inner = inner
        self.route_name = inner.route_name
        self._entries = entries

    def dispatch(self, item: DispatchTarget, batch: Any = None) -> AdapterResult:
        self._entries.append((item.recipient, item.message_id))
        return self._inner.dispatch(item, batch=batch)

    def probe_status(self, item: DispatchTarget):
        return self._inner.probe_status(item)

    def has_authorized_submitter(self) -> bool:
        fn = getattr(self._inner, "has_authorized_submitter", None)
        return bool(fn()) if callable(fn) else False


def _meta(addr: str, *, now: float = 1000.0, **over: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "schema": CODEX_HOST_SCHEMA,
        "address": addr,
        "session_id": addr.split(":", 1)[1],
        "origin": "codex-host-readonly-v1",
        "read_only": True,
        "observed_at_epoch": now,
        "host_kind": "local",
        "host_id": "caraxes-local-1",
        "local_proof": True,
        "durable_proof": False,
    }
    base.update(over)
    return base


def _setup_bus(tmp_path: Path) -> Bus:
    layout = StorageLayout.resolve(home=tmp_path)
    bus = Bus(layout)
    for addr in (SENDER, LOCAL, DURABLE, UNKNOWN, AMBIGUOUS):
        bus.change(addr)
    return bus


def _make_adapters(
    profile: str,
    local_calls: list[tuple[str, str]],
    remote_calls: list[tuple[str, str]],
    local_entries: list[tuple[str, str]],
    remote_entries: list[tuple[str, str]],
) -> dict[str, Any]:
    local_inner = CodexDesktopAdapter(
        submitter=lambda item: (local_calls.append((item.recipient, item.message_id)) or AdapterResult("accepted", "loc_ok"))
    )
    if profile == "durable_auth":
        remote_inner = CodexRemoteAdapter(
            authorized_endpoint="https://127.0.0.1:9/sim-auth",
            submitter=lambda _ep, item: (
                remote_calls.append((item.recipient, item.message_id)) or AdapterResult("accepted", "rem_ok")
            ),
        )
    elif profile == "durable_ep_only":
        remote_inner = CodexRemoteAdapter(authorized_endpoint="https://127.0.0.1:9/ep-only", submitter=None)
    elif profile == "durable_sub_only":
        remote_inner = CodexRemoteAdapter(
            authorized_endpoint=None,
            submitter=lambda _ep, item: (
                remote_calls.append((item.recipient, item.message_id)) or AdapterResult("accepted", "rem_ok")
            ),
        )
    else:
        remote_inner = CodexRemoteAdapter(authorized_endpoint=None, submitter=None)
    return {
        "codex_local": _Spy(local_inner, local_entries),
        "codex_remote": _Spy(remote_inner, remote_entries),
    }


def _profile_classifier(profile: str):
    if profile == "local":
        return lambda _a: "local"
    if profile in ("durable_none", "durable_auth"):
        return lambda _a: "durable"
    if profile == "unknown":
        return lambda _a: "unknown"
    return lambda _a: "ambiguous"


def _profile_target(profile: str) -> str:
    return {
        "local": LOCAL,
        "durable_none": DURABLE,
        "durable_auth": DURABLE,
        "unknown": UNKNOWN,
        "ambiguous": AMBIGUOUS,
    }[profile]


@pytest.mark.parametrize("local_mode", ["legacy", "observe", "active"])
@pytest.mark.parametrize("remote_mode", ["legacy", "observe", "active"])
@pytest.mark.parametrize("profile", ["local", "durable_none", "durable_auth", "unknown", "ambiguous"])
@pytest.mark.parametrize("order", ["queue_first", "worker_first"])
def test_h029_90_scenario_isolated_matrix(
    tmp_path: Path,
    local_mode: str,
    remote_mode: str,
    profile: str,
    order: str,
) -> None:
    """Permanent 3x3x5x2 matrix covering delivery, 2 reconstructions, recovery, and revert."""
    bus = _setup_bus(tmp_path)
    clf = _profile_classifier(profile)
    target = _profile_target(profile)
    legacy_calls: list[tuple[str, str]] = []
    worker_local_calls: list[tuple[str, str]] = []
    worker_remote_calls: list[tuple[str, str]] = []
    local_entries: list[tuple[str, str]] = []
    remote_entries: list[tuple[str, str]] = []

    def _fake_legacy(to: str, _s: str, mid: str) -> str:
        legacy_calls.append((to, mid))
        return "queue-accepted"

    router = Router(bus, codex_classifier=clf)
    router.wakes = WakeQueue(bus, dispatch=_fake_legacy, codex_classifier=clf)
    disp = router.events._dispatcher()
    disp._adapters.update(_make_adapters(profile, worker_local_calls, worker_remote_calls, local_entries, remote_entries))
    seed_route_mode_sql(disp, "codex_local", local_mode)
    seed_route_mode_sql(disp, "codex_remote", remote_mode)
    out = router.route(SENDER, {"action": "send", "to": target, "body": "matrix", "correlation": "c-m", "wake": True})
    mid = out["delivered"][target]
    router.events.close()

    # Two full reconstructions of Bus, WakeQueue, and EventDispatcher over the same files.
    for cycle in range(2):
        bus_r = Bus(bus.layout)
        wq_r = WakeQueue(bus_r, dispatch=_fake_legacy, codex_classifier=clf)
        disp_r = EventDispatcher(
            bus_r.root / "dispatch.sqlite3",
            adapters=_make_adapters(profile, worker_local_calls, worker_remote_calls, local_entries, remote_entries),
            is_revoked=lambda a, _b=bus_r: a in _b.revoked_addresses(),
            codex_classifier=clf,
        )
        try:
            recover_signed_inbox(bus_r, disp_r)
            if order == "queue_first":
                wq_r.recover()
                disp_r.run_once(worker_id=f"w-{cycle}")
            else:
                disp_r.run_once(worker_id=f"w-{cycle}")
                wq_r.recover()
            if cycle == 0:
                disp_r.revert_route("codex_remote")
                disp_r.revert_route("codex_local")
                wq_r.recover()
        finally:
            disp_r.close()

    # Verify single readable envelope & single SQLite row.
    assert len(bus.read(target, message_id=mid)) == 1
    disp_check = EventDispatcher(bus.root / "dispatch.sqlite3")
    try:
        rec = disp_check.get_record(mid, target)
    finally:
        disp_check.close()
    assert rec is not None

    triple = (len(legacy_calls), len(worker_local_calls), len(worker_remote_calls))
    if profile == "local":
        assert rec["route"] == "codex_local"
        if local_mode in ("legacy", "observe"):
            assert triple == (1, 0, 0)
            assert out["wake_status"] == "queue-accepted"
            assert local_entries == [] and remote_entries == []
        else:
            assert triple == (0, 1, 0)
            assert out["wake_status"] == "events-active"
            assert rec["state"] == "adapter_accepted"
            assert len(local_entries) == 1 and remote_entries == []
    elif profile == "durable_none":
        assert rec["route"] == "codex_remote"
        assert triple == (0, 0, 0)
        assert out["notification"] == "inbox"
        assert out["wake_status"] == "durable_no_submitter"
        assert rec["state"] == "persisted"
        assert rec["outcome_reason"] == "durable_no_submitter"
        assert local_entries == [] and remote_entries == []
    elif profile == "durable_auth":
        assert rec["route"] == "codex_remote"
        assert local_entries == []
        if remote_mode in ("legacy", "observe"):
            assert triple == (0, 0, 0)
            assert out["notification"] == "inbox"
            assert out["wake_status"] == "durable_remote_only"
            assert remote_entries == []
        else:
            assert triple == (0, 0, 1)
            assert out["wake_status"] == "events-active"
            assert rec["state"] == "adapter_accepted"
            assert len(remote_entries) == 1
    elif profile == "unknown":
        assert rec["route"] == "codex_remote"
        assert triple == (0, 0, 0)
        assert out["notification"] == "inbox"
        assert out["wake_status"] == "codex_target_unknown"
        assert rec["state"] == "persisted" and rec["outcome_reason"] == "codex_target_unknown"
        assert local_entries == [] and remote_entries == []
    else:
        assert rec["route"] == "codex_remote"
        assert triple == (0, 0, 0)
        assert out["notification"] == "inbox"
        assert out["wake_status"] == "codex_target_ambiguous"
        assert rec["state"] == "persisted" and rec["outcome_reason"] == "codex_target_ambiguous"
        assert local_entries == [] and remote_entries == []


@pytest.mark.parametrize("profile", ["durable_ep_only", "durable_sub_only"])
def test_remote_adapter_partial_capability_holds_with_zero_entries(tmp_path: Path, profile: str) -> None:
    bus = _setup_bus(tmp_path)
    clf = lambda _a: "durable"  # noqa: E731
    lc: list[tuple[str, str]] = []
    rc: list[tuple[str, str]] = []
    le: list[tuple[str, str]] = []
    re: list[tuple[str, str]] = []
    router = Router(bus, codex_classifier=clf)
    disp = router.events._dispatcher()
    disp._adapters.update(_make_adapters(profile, lc, rc, le, re))
    try:
        seed_route_mode_sql(disp, "codex_remote", "active")
        out = router.route(SENDER, {"action": "send", "to": DURABLE, "body": "partial", "correlation": "c-p", "wake": True})
        mid = out["delivered"][DURABLE]
        assert out["notification"] == "inbox"
        assert out["wake_status"] == "durable_no_submitter"
        disp.run_once(worker_id="w1")
        rec = disp.get_record(mid, DURABLE)
        assert rec is not None and rec["state"] == "persisted" and rec["outcome_reason"] == "durable_no_submitter"
        assert lc == [] and rc == [] and le == [] and re == []
    finally:
        router.events.close()


def test_remote_transient_unavailable_retries_after_positive_capability(tmp_path: Path) -> None:
    bus = _setup_bus(tmp_path)
    calls = 0

    def _flaky_remote(_ep: str, _item: DispatchTarget) -> AdapterResult:
        nonlocal calls
        calls += 1
        return AdapterResult("unavailable", "temp_down") if calls == 1 else AdapterResult("accepted", "rem_ok")

    clf = lambda _a: "durable"  # noqa: E731
    router = Router(bus, codex_classifier=clf)
    disp = router.events._dispatcher()
    disp.base_backoff_s = 0.01
    disp._adapters["codex_remote"] = CodexRemoteAdapter(
        authorized_endpoint="https://127.0.0.1:9/auth",
        submitter=_flaky_remote,
    )
    try:
        seed_route_mode_sql(disp, "codex_remote", "active")
        t0 = time.time()
        out = router.route(SENDER, {"action": "send", "to": DURABLE, "body": "flaky", "correlation": "c-fl", "wake": True})
        mid = out["delivered"][DURABLE]
        assert disp.run_once(worker_id="w1", now=t0) == 1
        rec1 = disp.get_record(mid, DURABLE)
        assert rec1 is not None and rec1["state"] == "queued" and rec1["outcome_reason"] == "unavailable"
        assert disp.run_once(worker_id="w1", now=t0 + 10.0) == 1
        rec2 = disp.get_record(mid, DURABLE)
        assert rec2 is not None and rec2["state"] == "adapter_accepted"
        assert calls == 2
    finally:
        router.events.close()


def test_build_codex_classifier_validation_and_timeout(tmp_path: Path) -> None:
    layout = StorageLayout.resolve(home=tmp_path)
    now = 1000.0

    # Absent approved source -> unknown.
    assert build_codex_classifier(layout, now_fn=lambda: now)(LOCAL) == "unknown"
    # Non-canonical address -> ambiguous.
    assert build_codex_classifier(layout, source=lambda a, _t: _meta(a, now=now), now_fn=lambda: now)("codex:peer") == "ambiguous"
    # Unavailable source -> unknown; None -> unknown.
    def _unavail(_a: str, _t: float) -> Any:
        raise CodexHostUnavailableError("offline")
    assert build_codex_classifier(layout, source=_unavail, now_fn=lambda: now)(LOCAL) == "unknown"
    assert build_codex_classifier(layout, source=lambda _a, _t: None, now_fn=lambda: now)(LOCAL) == "unknown"
    # Positive local and positive durable.
    assert build_codex_classifier(
        layout, source=lambda a, _t: _meta(a, now=now), expected_local_host_id="caraxes-local-1", now_fn=lambda: now
    )(LOCAL) == "local"
    assert build_codex_classifier(
        layout,
        source=lambda a, _t: _meta(a, now=now, host_kind="durable", host_id="dot-1", local_proof=False, durable_proof=True),
        expected_local_host_id="caraxes-local-1",
        now_fn=lambda: now,
    )(DURABLE) == "durable"
    # Stale metadata -> unknown.
    assert build_codex_classifier(
        layout,
        source=lambda a, _t: _meta(a, now=now - 120.0),
        expected_local_host_id="caraxes-local-1",
        max_age_s=60.0,
        now_fn=lambda: now,
    )(LOCAL) == "unknown"
    # Invalid / contradictory / unapproved / read_only=False / future / oversized / NaN -> ambiguous.
    bad_payloads: list[Any] = [
        _meta(DURABLE, now=now),  # wrong address
        _meta(LOCAL, now=now, session_id="00000000-0000-4000-8000-000000000099"),  # wrong session_id
        _meta(LOCAL, now=now, origin="untrusted"),  # unapproved origin
        _meta(LOCAL, now=now, read_only=False),  # not read-only
        _meta(LOCAL, now=now, extra=1),  # unknown field
        _meta(LOCAL, now=now + 60.0),  # future clock skew
        _meta(LOCAL, now=now, local_proof=True, durable_proof=True),  # contradiction
        _meta(LOCAL, now=now, host_kind="local", host_id="wrong-host"),  # expected host mismatch
        {"schema": CODEX_HOST_SCHEMA, "records": [_meta(LOCAL, now=now), _meta(LOCAL, now=now, host_kind="durable", host_id="d1", local_proof=False, durable_proof=True)]},
        json.dumps(_meta(LOCAL, now=now)).encode("utf-8") + b" " * 9000,  # oversized
        b'{"schema":"fulcrum.codex_host_metadata.v1","observed_at_epoch":NaN}',
        b"\xc3",
    ]
    for payload in bad_payloads:
        clf = build_codex_classifier(
            layout, source=lambda _a, _t, p=payload: p, expected_local_host_id="caraxes-local-1", max_bytes=4096, now_fn=lambda: now
        )
        assert clf(LOCAL) == "ambiguous", f"expected ambiguous for {payload!r}"
    # Exception -> ambiguous.
    def _boom(_a: str, _t: float) -> Any:
        raise RuntimeError("boom")
    assert build_codex_classifier(layout, source=_boom, now_fn=lambda: now)(LOCAL) == "ambiguous"
    # Real wall-clock timeout -> ambiguous.
    def _slow(a: str, _t: float) -> Any:
        time.sleep(0.25)
        return _meta(a, now=now)
    assert build_codex_classifier(layout, source=_slow, timeout_s=0.03, now_fn=lambda: now)(LOCAL) == "ambiguous"
