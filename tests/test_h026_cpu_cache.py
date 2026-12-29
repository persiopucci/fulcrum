"""Unit tests for H-026 idle-CPU recovery caches (wake.py and broker_events.py)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from fulcrum.broker_events import recover_signed_inbox
from fulcrum.bus import Bus
from fulcrum.events import EventDispatcher
from fulcrum.events_adapters import DispatchTarget
from fulcrum.storage import StorageLayout
from fulcrum.wake import WakeQueue


def _make_env(tmp_path: Path) -> tuple[Bus, EventDispatcher, str, str]:
    layout = StorageLayout.resolve(home=tmp_path)
    bus = Bus(layout)
    sender = "codex:00000000-0000-4000-8000-000000000001"
    recipient = "codex:00000000-0000-4000-8000-000000000002"
    bus.change(sender)
    bus.change(recipient)
    disp = EventDispatcher(
        bus.root / "dispatch.sqlite3",
        is_revoked=lambda addr: addr in bus.revoked_addresses(),
    )
    disp.set_route_mode("codex_local", "observe")
    return bus, disp, sender, recipient


def test_wake_recover_skips_settled_boxes_and_detects_new_message(tmp_path: Path) -> None:
    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        read_calls: list[str] = []
        orig_read = bus.read

        def counting_read(addr, *args, **kwargs):
            read_calls.append(addr)
            return orig_read(addr, *args, **kwargs)

        bus.read = counting_read  # type: ignore[method-assign]
        dispatched: list[str] = []
        wq = WakeQueue(bus, dispatch=lambda to, _s, mid: (dispatched.append(mid) or "forwarded"))

        # First pass warms cache (empty boxes are never read at all).
        wq.recover()
        assert read_calls == []

        # Deliver a broker-owned wake message -> cache must miss and dispatch once
        # (recover() reads box once, attempt() verifies message_id once).
        res = bus.send(sender, recipient, "hello", "corr-1", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][recipient]
        wq.recover()
        assert dispatched == [mid]
        assert read_calls == [recipient, recipient]

        # Idle pass with unchanged box -> zero extra reads and zero duplicate dispatches.
        read_calls.clear()
        wq.recover()
        assert read_calls == []
        assert dispatched == [mid]

        # New message arrives -> cache invalidates and dispatches new message only
        # (1 box read + 1 attempt check for mid [already forwarded] + 1 for mid2).
        res2 = bus.send(sender, recipient, "hello 2", "corr-2", ttl=3600, hop=1, broker_wake=True)
        mid2 = res2["delivered"][recipient]
        wq.recover()
        assert dispatched == [mid, mid2]
        assert read_calls == [recipient, recipient, recipient]

        # Next idle pass -> zero extra reads again.
        read_calls.clear()
        wq.recover()
        assert read_calls == []
        assert dispatched == [mid, mid2]
    finally:
        disp.close()


def test_wake_recover_retry_entry_bypasses_cache(tmp_path: Path) -> None:
    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        attempts = 0

        def flaky_dispatch(_to: str, _s: str, _mid: str) -> str:
            nonlocal attempts
            attempts += 1
            return "unavailable" if attempts == 1 else "forwarded"

        res = bus.send(sender, recipient, "retry me", "corr-r", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][recipient]
        wq = WakeQueue(bus, dispatch=flaky_dispatch)
        wq.recover()
        assert attempts == 1
        assert recipient not in wq._settled_box_cache

        # Force retry due immediately.
        state = wq.state()
        state[mid]["due"] = time.time() - 1.0
        wq.path.write_text(json.dumps(state), encoding="utf-8")
        wq.recover()
        assert attempts == 2
    finally:
        disp.close()


def test_wake_recover_prunes_revoked_peer(tmp_path: Path) -> None:
    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        res = bus.send(sender, recipient, "secret", "corr-sec", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][recipient]
        disp.persist_intent(
            DispatchTarget(
                message_id=mid,
                recipient=recipient,
                route="codex_local",
                event_type="wake",
                sender=sender,
                correlation_id="corr-sec",
                hop=1,
                created_at_epoch=time.time(),
                expires_at_epoch=time.time() + 3600,
            ),
            expect_reply=False,
            is_receipt=True,
            is_terminal_reply=False,
            signal=False,
        )
        wq = WakeQueue(bus, dispatch=lambda *_: "forwarded")
        wq.recover()
        assert recipient in wq._settled_box_cache

        # Revoke recipient -> cache entry must be purged.
        bus.change_manually(recipient, remove=True)
        wq.recover()
        assert recipient not in wq._settled_box_cache
    finally:
        disp.close()


def test_recover_signed_inbox_skip_cache_invalidation(tmp_path: Path) -> None:
    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        # Send one message that expires immediately and one malformed JSON file.
        res = bus.send(sender, recipient, "exp", "corr-exp", ttl=1, hop=1, broker_wake=False)
        exp_mid = res["delivered"][recipient]
        rt, sid = recipient.split(":", 1)
        box = bus.layout.inbox_dir / rt / sid
        bad_file = box / "00000000-0000-4000-8000-999999999999.json"
        bad_file.write_text("{not-json", encoding="utf-8")

        skip_cache: dict = {}
        # Wait for expiry.
        time.sleep(1.1)
        assert recover_signed_inbox(bus, disp, skip_cache=skip_cache) == 0
        exp_path = str(box / f"{exp_mid}.json")
        assert exp_path in skip_cache
        assert str(bad_file) in skip_cache

        # A valid unread signed envelope added to the box must be recovered immediately.
        good = bus.send(sender, recipient, "fresh", "corr-good", ttl=3600, hop=1, broker_wake=True)
        good_mid = good["delivered"][recipient]
        good_path = box / f"{good_mid}.json"
        assert recover_signed_inbox(bus, disp, skip_cache=skip_cache) == 1
        assert str(good_path) not in skip_cache

        # Touch/replace bad_file (change inode via replace) -> invalidated and rechecked.
        old_entry = skip_cache[str(bad_file)]
        tmp_rep = box / "tmp.json"
        tmp_rep.write_text("{still-bad", encoding="utf-8")
        os.replace(tmp_rep, bad_file)
        assert recover_signed_inbox(bus, disp, skip_cache=skip_cache) == 0
        assert skip_cache[str(bad_file)][0] != old_entry[0]

        # Delete bad_file -> pruned from skip_cache.
        bad_file.unlink()
        recover_signed_inbox(bus, disp, skip_cache=skip_cache)
        assert str(bad_file) not in skip_cache

        # Enrolling a new peer changes peers_digest -> forces recheck of cached files.
        third = "codex:00000000-0000-4000-8000-000000000003"
        old_exp = skip_cache[exp_path]
        bus.change(third)
        recover_signed_inbox(bus, disp, skip_cache=skip_cache)
        assert skip_cache[exp_path][0][5] != old_exp[0][5]
    finally:
        disp.close()


def test_recover_signed_inbox_review_fixes(tmp_path: Path, monkeypatch) -> None:
    from fulcrum import inbox_recovery

    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        rt, sid = recipient.split(":", 1)
        box = bus.layout.inbox_dir / rt / sid
        box.mkdir(parents=True, exist_ok=True)
        bad_file = box / "00000000-0000-4000-8000-888888888888.json"
        bad_file.write_text("{bad", encoding="utf-8")

        skip_cache: dict = {}
        # 1. Transient OSError during envelope read must NOT be negative-cached.
        orig_read = inbox_recovery.read_envelope

        def flaky_read(inbox: Path, path: Path):
            if path == bad_file:
                raise PermissionError("temporary EACCES")
            return orig_read(inbox, path)

        monkeypatch.setattr(inbox_recovery, "read_envelope", flaky_read)
        recover_signed_inbox(bus, disp, skip_cache=skip_cache)
        assert str(bad_file) not in skip_cache

        # Once readable, malformed JSON gets cached.
        monkeypatch.setattr(inbox_recovery, "read_envelope", orig_read)
        recover_signed_inbox(bus, disp, skip_cache=skip_cache)
        assert str(bad_file) in skip_cache

        # 2. Hard cache-size bound enforced during insertion (not just cleared before scan).
        for idx in range(5):
            (box / f"00000000-0000-4000-8000-77777777770{idx}.json").write_text("{x", encoding="utf-8")
        monkeypatch.setattr(inbox_recovery, "MAX_SKIP_CACHE_ENTRIES", 3)
        bounded_cache: dict = {}
        recover_signed_inbox(bus, disp, skip_cache=bounded_cache)
        assert len(bounded_cache) <= 3

        # 3. Ack removal invalidates cached acked envelope immediately.
        res = bus.send(sender, recipient, "acked-msg", "corr-ack", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][recipient]
        bus.read(recipient, ack=mid)
        ack_path = bus.root / "acks" / rt / sid / f"{mid}.json"
        assert ack_path.is_file()
        env_path = box / f"{mid}.json"
        # Also simulate raw['acked'] False so removal of signed ACK file triggers reconsideration.
        raw_env = json.loads(env_path.read_text(encoding="utf-8"))
        raw_env["acked"] = False
        env_path.write_text(json.dumps(raw_env), encoding="utf-8")

        monkeypatch.setattr(inbox_recovery, "MAX_SKIP_CACHE_ENTRIES", 8192)
        ack_cache: dict = {}
        assert recover_signed_inbox(bus, disp, skip_cache=ack_cache) == 0
        assert str(env_path) in ack_cache
        ack_path.unlink()
        assert recover_signed_inbox(bus, disp, skip_cache=ack_cache) == 1
    finally:
        disp.close()


def test_wake_recover_invalidates_on_sender_key_change(tmp_path: Path) -> None:
    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        res = bus.send(sender, recipient, "sender-key", "corr-sk", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][recipient]
        disp.persist_intent(
            DispatchTarget(
                message_id=mid,
                recipient=recipient,
                route="codex_local",
                event_type="wake",
                sender=sender,
                correlation_id="corr-sk",
                hop=1,
                created_at_epoch=time.time(),
                expires_at_epoch=time.time() + 3600,
            ),
            expect_reply=False,
            is_receipt=True,
            is_terminal_reply=False,
            signal=False,
        )
        wq = WakeQueue(bus, dispatch=lambda *_: "forwarded")
        wq.recover()
        assert recipient in wq._settled_box_cache
        old_digest = wq._settled_box_cache[recipient][0]

        # Enrolling/rotating another peer changes peers_digest -> cache invalidates immediately.
        third = "codex:00000000-0000-4000-8000-000000000009"
        bus.change(third)
        wq.recover()
        assert wq._settled_box_cache[recipient][0] != old_digest
    finally:
        disp.close()


def test_recover_signed_inbox_mtime_restored_invalidates_via_ctime(tmp_path: Path) -> None:
    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        rt, sid = recipient.split(":", 1)
        box = bus.layout.inbox_dir / rt / sid
        res = bus.send(sender, recipient, "valid1", "corr-ct", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][recipient]
        env_path = box / f"{mid}.json"
        valid_bytes = env_path.read_bytes()
        orig_st = env_path.stat()

        # Overwrite with same-length invalid bytes, preserving mtime via os.utime.
        invalid_bytes = b" " * len(valid_bytes)
        env_path.write_bytes(invalid_bytes)
        os.utime(env_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))

        skip_cache: dict = {}
        assert recover_signed_inbox(bus, disp, skip_cache=skip_cache) == 0
        assert str(env_path) in skip_cache

        # Restore valid bytes and same mtime -> ctime_ns changed, so cache MUST invalidate.
        time.sleep(0.005)
        env_path.write_bytes(valid_bytes)
        os.utime(env_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
        assert recover_signed_inbox(bus, disp, skip_cache=skip_cache) == 1
    finally:
        disp.close()


def test_v041_premerge_review_regressions(tmp_path: Path, monkeypatch) -> None:
    from fulcrum import inbox_recovery, wake

    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        rt, sid = recipient.split(":", 1)
        box = bus.layout.inbox_dir / rt / sid
        box.mkdir(parents=True, exist_ok=True)

        # 1. Invalid UTF-8 .json file must NOT crash recover_signed_inbox().
        non_utf8 = box / "00000000-0000-4000-8000-666666666666.json"
        non_utf8.write_bytes(b"\xff\xfe\xfd{invalid")
        skip_cache: dict = {}
        assert recover_signed_inbox(bus, disp, skip_cache=skip_cache) == 0
        assert str(non_utf8) in skip_cache
        # A subsequent valid envelope in the same box is still recovered cleanly.
        res_ok = bus.send(sender, recipient, "after-utf8", "corr-u8", ttl=3600, hop=1, broker_wake=True)
        assert res_ok["delivered"][recipient]
        assert recover_signed_inbox(bus, disp, skip_cache=skip_cache) == 1

        # 2. Transient OSError during ACK stat() must NOT poison skip_cache with None.
        res_ack = bus.send(sender, recipient, "ack-flaky", "corr-af", ttl=3600, hop=1, broker_wake=True)
        mid_ack = res_ack["delivered"][recipient]
        bus.read(recipient, ack=mid_ack)
        ack_path = bus.root / "acks" / rt / sid / f"{mid_ack}.json"
        env_path = box / f"{mid_ack}.json"
        raw_env = json.loads(env_path.read_text(encoding="utf-8"))
        raw_env["acked"] = False
        env_path.write_text(json.dumps(raw_env), encoding="utf-8")

        orig_ack_fp = inbox_recovery._ack_fingerprint
        monkeypatch.setattr(inbox_recovery, "_ack_fingerprint", lambda *_args: None)
        flaky_cache: dict = {}
        assert recover_signed_inbox(bus, disp, skip_cache=flaky_cache) == 0
        assert str(env_path) not in flaky_cache

        monkeypatch.setattr(inbox_recovery, "_ack_fingerprint", orig_ack_fp)
        ack_path.unlink()
        assert recover_signed_inbox(bus, disp, skip_cache=flaky_cache) == 1

        # 3. Clock moving backward invalidates cached expired decision immediately.
        res_exp = bus.send(sender, recipient, "clock-back", "corr-cb", ttl=60, hop=1, broker_wake=True)
        exp_mid = res_exp["delivered"][recipient]
        exp_path = box / f"{exp_mid}.json"
        now_val = time.time()
        clock_cache: dict = {}
        assert recover_signed_inbox(bus, disp, now=now_val + 3600.0, skip_cache=clock_cache) == 0
        assert str(exp_path) in clock_cache
        assert recover_signed_inbox(bus, disp, now=now_val + 1.0, skip_cache=clock_cache) == 1

        # 4. SAFETY_RESCAN_SECONDS forces rescan even with unchanged files.
        monkeypatch.setattr(inbox_recovery, "SAFETY_RESCAN_SECONDS", 0.0)
        orig_read = inbox_recovery.read_envelope
        reads = 0

        def count_reads(inbox: Path, path: Path):
            nonlocal reads
            if path == non_utf8:
                reads += 1
            return orig_read(inbox, path)

        monkeypatch.setattr(inbox_recovery, "read_envelope", count_reads)
        recover_signed_inbox(bus, disp, skip_cache=skip_cache)
        recover_signed_inbox(bus, disp, skip_cache=skip_cache)
        assert reads >= 2
        monkeypatch.setattr(inbox_recovery, "read_envelope", orig_read)

        # 5. WakeQueue._box_fingerprint returns fixed-size SHA-256 digest and enforces cache cap.
        wq = WakeQueue(bus, dispatch=lambda *_: "forwarded")
        fp = wq._box_fingerprint(recipient)
        assert isinstance(fp, str) and len(fp) == 64
        monkeypatch.setattr(wake, "MAX_SETTLED_BOX_CACHE_ENTRIES", 1)
        for i in range(3):
            wq._put_settled_box(f"codex:00000000-0000-4000-8000-00000000010{i}", ("d", "", 0.0))
        assert len(wq._settled_box_cache) == 1
        monkeypatch.setattr(wake, "MAX_SETTLED_BOX_CACHE_ENTRIES", 8192)

        # 6. WakeQueue SAFETY_RESCAN_SECONDS forces rescan.
        bus_reads: list[str] = []
        orig_bus_read = bus.read
        bus.read = lambda addr, *a, **kw: (bus_reads.append(addr), orig_bus_read(addr, *a, **kw))[1]  # type: ignore[method-assign]
        monkeypatch.setattr(wake, "SAFETY_RESCAN_SECONDS", 300.0)
        wq2 = WakeQueue(bus, dispatch=lambda *_: "forwarded")
        wq2.recover()
        bus_reads.clear()
        wq2.recover()
        assert bus_reads == []
        monkeypatch.setattr(wake, "SAFETY_RESCAN_SECONDS", 0.0)
        wq2.recover()
        assert recipient in bus_reads
    finally:
        disp.close()


def test_wake_recover_rearm_and_ctime_invalidation(tmp_path: Path) -> None:
    bus, disp, sender, recipient = _make_env(tmp_path)
    try:
        rt, sid = recipient.split(":", 1)
        box = bus.layout.inbox_dir / rt / sid
        res = bus.send(sender, recipient, "rearm-me", "corr-rearm", ttl=3600, hop=1, broker_wake=True)
        mid = res["delivered"][recipient]
        env_path = box / f"{mid}.json"
        orig_st = env_path.stat()
        valid_bytes = env_path.read_bytes()

        # Simulate rejected wake so it settles into cache, then rearm_locked() must bypass cache.
        calls = 0

        def reject_then_forward(_to: str, _s: str, _mid: str) -> str:
            nonlocal calls
            calls += 1
            return "queue-rejected" if calls == 1 else "forwarded"

        wq = WakeQueue(bus, dispatch=reject_then_forward)
        wq.recover()
        assert calls == 1
        assert recipient in wq._settled_box_cache

        wq.rearm_locked(sender, mid)
        wq.recover()
        assert calls == 2

        # _box_fingerprint must change when content changes with mtime preserved via ctime_ns.
        fp_before = wq._box_fingerprint(recipient)
        time.sleep(0.005)
        env_path.write_bytes(b" " * len(valid_bytes))
        os.utime(env_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
        fp_after = wq._box_fingerprint(recipient)
        assert fp_after != fp_before
        env_path.write_bytes(valid_bytes)
        os.utime(env_path, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
    finally:
        disp.close()
