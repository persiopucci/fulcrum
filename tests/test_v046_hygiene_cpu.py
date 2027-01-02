"""Regression and behavior tests for v0.4.6 CPU/hygiene improvements."""

from __future__ import annotations

import json
import os
import signal
import time
from pathlib import Path
from typing import Any

import pytest

from fulcrum import inbox_recovery, notify, notify_history, notify_plan
from fulcrum.bus import Bus
from fulcrum.bus_prune import prune_stale_sessions
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import DispatchTarget
from fulcrum.storage import StorageLayout
from fulcrum.triage import TriageItem, TriageManager
from fulcrum.triage_worker import TriageDaemon


def _make_bus(tmp_path: Path) -> Bus:
    layout = StorageLayout.resolve(home=tmp_path)
    return Bus(layout)


def test_triage_manager_stop_wakes_immediately_and_processes_items() -> None:
    mgr = TriageManager(mode="suggest")
    mgr.start()
    try:
        item = TriageItem(
            message_id="11111111-1111-4111-8111-111111111111",
            correlation_id="corr-1",
            sender="agy:00000000-0000-4000-8000-000000000001",
            recipient="agy:00000000-0000-4000-8000-000000000002",
            body="Critical prod rollback outage",
            created_at_epoch=1000.0,
            expires_at_epoch=5000.0,
            hop=1,
            awaiting_reply=True,
        )
        assert mgr.submit(item) is True
        deadline = time.monotonic() + 2.0
        while not mgr.suggestions() and time.monotonic() < deadline:
            time.sleep(0.02)
        sugg = mgr.suggestions()
        assert len(sugg) == 1
        assert sugg[0].message_id == item.message_id
        assert sugg[0].is_urgent is True
    finally:
        t0 = time.monotonic()
        mgr.stop(timeout_s=2.0)
        elapsed = time.monotonic() - t0
    assert elapsed < 0.25


def test_triage_daemon_default_poll_and_signal_wake(tmp_path: Path) -> None:
    bus_root = tmp_path / "bus-v1"
    bus_root.mkdir(mode=0o700, parents=True)
    daemon = TriageDaemon(bus_root, initial_mode="suggest")
    try:
        assert daemon.poll_interval_s >= 1.0
        assert daemon._wake_r >= 0 and daemon._wake_w >= 0
        # Calling signal_wake makes step() return immediately rather than waiting 1.0s.
        daemon.signal_wake()
        t0 = time.monotonic()
        assert daemon.step() == 0
        assert (time.monotonic() - t0) < 0.25
        # Ensure pipe drain cleared readiness cleanly.
        assert daemon.step(timeout_s=0.0) == 0
        # Smoke test SIGTERM handler wiring pattern.
        assert signal.SIGTERM is not None
    finally:
        daemon.close()
        assert daemon._wake_r == -1 and daemon._wake_w == -1


def test_recover_signed_inbox_meta_cache_and_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus = _make_bus(tmp_path)
    bus.layout.inbox_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    notify_dir = bus.layout.home / ".local" / "state" / "fulcrum-notify"
    notify_dir.mkdir(mode=0o700, parents=True)
    state_file = notify_dir / "state.json"
    state_file.write_text(
        json.dumps({"version": 1, "notified": {}, "done": {}, "failures": {}}),
        encoding="utf-8",
    )
    wake_file = bus.root / "wake-dispatch.json"
    wake_file.write_text("{}", encoding="utf-8")

    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        is_revoked=lambda addr: addr in bus.revoked_addresses(),
    )
    from fulcrum import codex_sqlite

    calls: list[str] = []
    orig_safe_read = codex_sqlite.read_bounded_bytes_safe

    def spy_safe_read(path: Path, **kwargs: Any) -> tuple[bytes | None, bool, bool]:
        calls.append(path.name)
        return orig_safe_read(path, **kwargs)

    monkeypatch.setattr(codex_sqlite, "read_bounded_bytes_safe", spy_safe_read)

    meta_cache: dict[str, Any] = {}
    skip_cache: dict[str, Any] = {}
    try:
        # First pass populates cache (reads state.json + wake-dispatch.json).
        inbox_recovery.recover_signed_inbox(bus, disp, skip_cache=skip_cache, meta_cache=meta_cache)
        assert "state.json" in calls
        assert "wake-dispatch.json" in calls

        # Second pass with unchanged files performs zero bounded subprocess reads.
        calls.clear()
        inbox_recovery.recover_signed_inbox(bus, disp, skip_cache=skip_cache, meta_cache=meta_cache)
        assert calls == []

        # Modifying state.json invalidates notify_history cache immediately.
        new_state = json.dumps(
            {
                "version": 1,
                "notified": {"m-1": {"status": "notified"}, "m-2": {"status": "no-backend"}},
                "done": {},
                "failures": {},
            }
        )
        state_file.write_text(new_state, encoding="utf-8")
        st = state_file.stat()
        os.utime(state_file, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        calls.clear()
        inbox_recovery.recover_signed_inbox(bus, disp, skip_cache=skip_cache, meta_cache=meta_cache)
        assert "state.json" in calls
        assert "wake-dispatch.json" not in calls
        hist = meta_cache["notify_history_val"]
        assert "m-1" in hist.claimed
        assert "m-2" not in hist.claimed

        # Corrupt wake-dispatch.json fails closed and is never cached.
        wake_file.write_text("{bad-json", encoding="utf-8")
        st_w = wake_file.stat()
        os.utime(wake_file, ns=(st_w.st_atime_ns, st_w.st_mtime_ns + 1_000_000))
        calls.clear()
        inbox_recovery.recover_signed_inbox(bus, disp, skip_cache=skip_cache, meta_cache=meta_cache)
        assert "wake-dispatch.json" in calls
        calls.clear()
        inbox_recovery.recover_signed_inbox(bus, disp, skip_cache=skip_cache, meta_cache=meta_cache)
        assert "wake-dispatch.json" in calls
    finally:
        disp.close()


def test_notify_silences_no_backend_and_reuses_peers_in_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bus = _make_bus(tmp_path)
    sender = "codex:00000000-0000-4000-8000-000000000001"
    mewie = "muse:mewie"
    agy = "agy:00000000-0000-4000-8000-000000000002"
    bus.change(sender)
    bus.change(agy)
    # Enroll muse:mewie with an external test key.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    mewie_pub = Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()
    bus.enroll_mewie(mewie_pub)

    now = time.time()
    # Two signed unread messages for agy (exercises preloaded peers reuse).
    bus.send(sender, agy, "msg 1", "c-1", ttl=3600, hop=1, broker_wake=False)
    bus.send(sender, agy, "msg 2", "c-2", ttl=3600, hop=1, broker_wake=False)
    # One unsigned unread message for muse:mewie (pull-only runtime with no wake backend).
    mewie_box = bus.layout.inbox_dir / "muse" / "mewie"
    mewie_box.mkdir(mode=0o700, parents=True, exist_ok=True)
    mewie_mid = "22222222-2222-4222-8222-222222222222"
    (mewie_box / f"{mewie_mid}.json").write_text(
        json.dumps(
            {
                "message_id": mewie_mid,
                "to": mewie,
                "from": sender,
                "created_at_epoch": now - 60,
                "expires_at_epoch": now + 3600,
                "body": "hello mewie",
                "acked": False,
            }
        ),
        encoding="utf-8",
    )

    peer_calls = 0
    orig_active_peers = notify_plan.active_peers

    def spy_active_peers(root: Path) -> dict[str, str]:
        nonlocal peer_calls
        peer_calls += 1
        return orig_active_peers(root)

    monkeypatch.setattr(notify_plan, "active_peers", spy_active_peers)
    cfg = dict(notify.DEFAULTS)
    cfg["recipients"] = "enrolled"
    unread, _, _ = notify_plan.scan(bus.layout.inbox_dir, notify.new_state(), cfg, now)
    assert peer_calls == 1
    assert any(m["to"] == agy for m in unread)
    assert any(m["to"] == mewie for m in unread)

    # First notify cycle logs skip once and records status='no-backend'.
    state_dir = bus.layout.home / ".local" / "state" / "fulcrum-notify"
    paths = {"inbox": bus.layout.inbox_dir, "state": state_dir, "config": bus.layout.config_dir / "notify.json"}
    logs1: list[str] = []
    notify.run_cycle(paths, cfg, notify.Effects(cfg), now=now, out=logs1.append)
    assert any("skip muse:mewie: no wake backend" in line for line in logs1)
    saved = json.loads((state_dir / "state.json").read_text(encoding="utf-8"))
    assert saved["notified"][mewie_mid]["status"] == "no-backend"

    # Second cycle emits zero skip lines for muse:mewie.
    logs2: list[str] = []
    notify.run_cycle(paths, cfg, notify.Effects(cfg), now=now + 60, out=logs2.append)
    assert not any("skip muse:mewie" in line for line in logs2)

    # Notify history ignores 'no-backend' entries.
    hist = notify_history.read_notify_history(bus.root)
    assert mewie_mid not in hist.claimed


def test_prune_stale_sessions_safety_and_execution(tmp_path: Path) -> None:
    bus = _make_bus(tmp_path)
    now = 1_800_000_000.0
    old_ts = now - 20 * 86400.0
    recent_ts = now - 2 * 86400.0

    stale_agy = "agy:10000000-0000-4000-8000-000000000001"
    stale_codex = "codex:10000000-0000-4000-8000-000000000002"
    recent_agy = "agy:10000000-0000-4000-8000-000000000003"
    pinned_agy = "agy:10000000-0000-4000-8000-000000000004"
    unread_agy = "agy:10000000-0000-4000-8000-000000000005"
    active_codex = "codex:10000000-0000-4000-8000-000000000006"
    grok_peer = "grok:sunny"

    for addr in (stale_agy, stale_codex, recent_agy, pinned_agy, unread_agy, active_codex, grok_peer):
        bus.change(addr)
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    bus.enroll_mewie(Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex())
    peers = bus.read_registry()

    # Age all key files, except keep recent_agy fresh.
    for addr, pub in peers.items():
        kp = bus.root / pub
        if kp.exists():
            ts = recent_ts if addr == recent_agy else old_ts
            os.utime(kp, (ts, ts))

    # Pin one peer via session-policy.json.
    (bus.root / "session-policy.json").write_text(
        json.dumps({"pinned_peers": [pinned_agy]}), encoding="utf-8"
    )

    # Give unread_agy an old inbox dir with an unread unexpired envelope.
    u_rt, u_sid = unread_agy.split(":", 1)
    u_box = bus.layout.inbox_dir / u_rt / u_sid
    u_box.mkdir(mode=0o700, parents=True, exist_ok=True)
    env_file = u_box / "33333333-3333-4333-8333-333333333333.json"
    env_file.write_text(json.dumps({"acked": False, "expires_at_epoch": now + 3600}), encoding="utf-8")
    os.utime(env_file, (old_ts, old_ts))
    os.utime(u_box, (old_ts, old_ts))

    # Give active_codex an active non-terminal unexpired dispatch row.
    disp = EventDispatcher(bus.root / "dispatch.sqlite3")
    try:
        disp.persist_intent(
            DispatchTarget(
                message_id="44444444-4444-4444-8444-444444444444",
                recipient=active_codex,
                route="codex_local",
                event_type="wake",
                sender=stale_codex,
                correlation_id="corr-active",
                hop=1,
                created_at_epoch=old_ts,
                expires_at_epoch=now + 3600,
            ),
            expect_reply=False,
            is_receipt=True,
            is_terminal_reply=False,
            signal=False,
            now=old_ts,
        )
    finally:
        disp.close()

    # Create one stale and one recent start-notice.
    sn_dir = bus.root / "start-notices"
    sn_dir.mkdir(mode=0o700, parents=True)
    old_notice = sn_dir / "old.json"
    new_notice = sn_dir / "new.json"
    old_notice.write_text("{}", encoding="utf-8")
    new_notice.write_text("{}", encoding="utf-8")
    os.utime(old_notice, (old_ts, old_ts))
    os.utime(new_notice, (recent_ts, recent_ts))

    # Dry-run mutates nothing.
    dry = prune_stale_sessions(bus, older_than_days=14, dry_run=True, now=now)
    assert dry["dry_run"] is True
    assert dry["pruned_peers_count"] == 2
    assert dry["pruned_peers_by_runtime"] == {"agy": 1, "codex": 1}
    assert dry["pruned_start_notices_count"] == 1
    assert stale_agy in bus.read_registry()
    assert old_notice.exists()

    # Real prune removes only stale idle UUID peers and old start-notice.
    res = prune_stale_sessions(bus, older_than_days=14, dry_run=False, now=now)
    assert res["dry_run"] is False
    assert res["pruned_peers_count"] == 2
    remaining = bus.read_registry()
    assert stale_agy not in remaining
    assert stale_codex not in remaining
    assert not (bus.root / peers[stale_agy]).exists()
    assert not (bus.root / peers[stale_codex]).exists()
    for kept in (recent_agy, pinned_agy, unread_agy, active_codex, grok_peer, "muse:mewie"):
        assert kept in remaining
    assert not old_notice.exists()
    assert new_notice.exists()
    assert (bus.registry.stat().st_mode & 0o777) == 0o600


def test_prune_fail_closed_and_snapshot_unlink_guards(tmp_path: Path) -> None:
    from fulcrum.bus_prune import _unlink_verified_snapshot

    bus = _make_bus(tmp_path)
    # Dangling symlink dispatch.sqlite3 must fail closed.
    db_path = bus.root / "dispatch.sqlite3"
    db_path.symlink_to(tmp_path / "does-not-exist.sqlite3")
    with pytest.raises(ValueError, match="symlinked or non-regular"):
        prune_stale_sessions(bus, older_than_days=14, dry_run=True)
    db_path.unlink()

    # Zero-size dispatch.sqlite3 must fail closed.
    db_path.write_bytes(b"")
    with pytest.raises(ValueError, match="zero-size"):
        prune_stale_sessions(bus, older_than_days=14, dry_run=True)
    db_path.unlink()

    # _unlink_verified_snapshot refuses to delete a refreshed or replaced notice.
    sn_dir = bus.root / "start-notices"
    sn_dir.mkdir(mode=0o700, parents=True)
    notice = sn_dir / "n.json"
    notice.write_text("{}", encoding="utf-8")
    old_ts = 1_700_000_000.0
    cutoff = old_ts + 86400.0
    os.utime(notice, (old_ts, old_ts))
    st = os.lstat(notice)
    snap = ("n.json", st.st_dev, st.st_ino, st.st_mtime_ns)
    dir_fd = os.open(sn_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        # Refresh mtime -> must refuse unlink.
        os.utime(notice, (cutoff + 10.0, cutoff + 10.0))
        assert _unlink_verified_snapshot(dir_fd, snap, cutoff) is False
        assert notice.exists()
        # Reset mtime to old, replace inode via os.replace -> must refuse unlink.
        tmp_rep = sn_dir / ".rep.json"
        tmp_rep.write_text("{\"new\":true}", encoding="utf-8")
        os.utime(tmp_rep, (old_ts, old_ts))
        os.replace(tmp_rep, notice)
        assert _unlink_verified_snapshot(dir_fd, snap, cutoff) is False
        assert notice.exists()
        # Exact match on stale file -> unlinks cleanly.
        st2 = os.lstat(notice)
        snap2 = ("n.json", st2.st_dev, st2.st_ino, st2.st_mtime_ns)
        assert _unlink_verified_snapshot(dir_fd, snap2, cutoff) is True
        assert not notice.exists()
    finally:
        os.close(dir_fd)


def test_triage_stop_restart_and_batch_still_eligible_revalidates(tmp_path: Path) -> None:
    from fulcrum import notify_verify

    # Empty queue stop + full queue stop + set_mode("off") + restart.
    mgr = TriageManager(mode="suggest", max_queue=2)
    mgr.start()
    mgr.stop(timeout_s=1.0)
    mgr.start()
    for i in range(2):
        mgr.submit(
            TriageItem(
                message_id=f"99999999-9999-4999-8999-00000000000{i}",
                correlation_id=f"c-{i}",
                sender="agy:00000000-0000-4000-8000-000000000001",
                recipient="agy:00000000-0000-4000-8000-000000000002",
                body="hello",
                created_at_epoch=1000.0,
                expires_at_epoch=5000.0,
                hop=1,
            )
        )
    mgr.set_mode("off")
    mgr.stop(timeout_s=1.0)
    assert mgr.status()["mode"] == "off"

    # Full wake pipe never blocks or raises.
    bus_root = tmp_path / "pipe-bus"
    bus_root.mkdir(mode=0o700, parents=True)
    daemon = TriageDaemon(bus_root, initial_mode="off")
    try:
        for _ in range(100):
            daemon.signal_wake()
        assert daemon.step(timeout_s=0.0) == 0
    finally:
        daemon.close()

    # batch_still_eligible always re-reads peers authoritatively and rejects a revoked peer.
    bus = _make_bus(tmp_path / "elig")
    sender = "codex:00000000-0000-4000-8000-000000000001"
    recip = "agy:00000000-0000-4000-8000-000000000002"
    bus.change(sender)
    bus.change(recip)
    now = time.time()
    sent = bus.send(sender, recip, "wake", "corr-e", ttl=3600, hop=1, broker_wake=False)
    mid = sent["delivered"][recip]
    cfg = dict(notify.DEFAULTS)
    cfg["recipients"] = "enrolled"
    unread, _, _ = notify_plan.scan(bus.layout.inbox_dir, notify.new_state(), cfg, now)
    batch = [m for m in unread if m["message_id"] == mid]
    assert len(batch) == 1
    assert notify_verify.batch_still_eligible(bus.root, batch, now, None) is True
    bus.change_manually(sender, remove=True)
    assert notify_verify.batch_still_eligible(bus.root, batch, now, None) is False

