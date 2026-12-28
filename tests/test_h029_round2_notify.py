"""H-029 round 2, notifier ownership boundaries."""

import json
import sqlite3
import time

import pytest

from fulcrum import notify
from fulcrum.bus import Bus
from fulcrum.codex_cutover import acquire_notify_wake_reservation
from fulcrum.storage import StorageLayout

SENDER = "agy:00000000-0000-4000-8000-000000000099"
LOCAL = "codex:00000000-0000-4000-8000-000000000011"
SECOND = "codex:00000000-0000-4000-8000-000000000022"


@pytest.fixture
def signed(tmp_path, monkeypatch):
    monkeypatch.setenv("FULCRUM_HOME", str(tmp_path))
    monkeypatch.setenv("FULCRUM_STATE_DIR", str(tmp_path / "state"))
    monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.delenv("FULCRUM_NOTIFY_STATE_DIR", raising=False)
    monkeypatch.setattr(notify, "build_codex_classifier", lambda _: lambda addr: "local")
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")
    bus = Bus(StorageLayout.resolve())
    for addr in (SENDER, LOCAL, SECOND):
        bus.change(addr)
    mid = bus.send(SENDER, LOCAL, "wake", "cor", ttl=3600, hop=1)["delivered"][LOCAL]
    paths = notify.default_paths()
    cfg = dict(notify.DEFAULTS, recipients="all", agent_grace_seconds=0, agent_cooldown_seconds=0)
    return bus, mid, paths, cfg


def _row(bus, mid):
    db = bus.root / "dispatch.sqlite3"
    if not db.exists():
        return None
    conn = sqlite3.connect(db)
    try:
        return conn.execute("SELECT lease_owner, accepted_at FROM dispatches WHERE message_id=?", (mid,)).fetchone()
    finally:
        conn.close()


class Collector:
    def __init__(self):
        self.calls = []

    def wake_codex(self, addr, text):
        self.calls.append(addr)
        return True


@pytest.mark.parametrize("key", ["peers_file", "db", "state_dir", "state"])
def test_p13_divergent_notifier_paths(signed, tmp_path, key):
    bus, mid, paths, cfg = signed
    foreign = tmp_path / "other" / "bus-v1"
    foreign.mkdir(parents=True)
    (foreign / "peers.json").write_bytes(bus.registry.read_bytes())
    if key == "state":
        paths[key] = foreign.parent / "notify-state"
    else:
        cfg[key] = str({"peers_file": foreign / "peers.json", "db": foreign / "dispatch.sqlite3",
                        "state_dir": foreign.parent}[key])
    fx = Collector()
    with pytest.raises(ValueError):
        notify.run_cycle(paths, cfg, fx)
    assert fx.calls == []
    assert not paths["state"].exists()
    assert not (foreign / "dispatch.sqlite3").exists()
    assert _row(bus, mid) is None


@pytest.mark.parametrize("kwargs", [{}, {"codex_policy": None, "codex_classifier": None},
                                     {"codex_policy": "transition_observe", "codex_classifier": None}])
def test_p24_direct_reservation_requires_classifier(signed, kwargs):
    bus, mid, paths, cfg = signed
    now = time.time()
    result = acquire_notify_wake_reservation(
        bus.root / "dispatch.sqlite3", message_id=mid, recipient=LOCAL,
        route="codex_local", sender=SENDER, correlation_id="cor", created_at_epoch=now,
        expires_at_epoch=now + 3600, attempts=1, now=now, **kwargs,
    )
    assert result == ("codex_target_unknown", False)
    assert _row(bus, mid) is None


@pytest.mark.parametrize("change", ["body", "sender", "recipient", "rotation", "ack", "hop", "signature"])
def test_n1_invalid_envelope_never_claimed(signed, change):
    bus, mid, paths, cfg = signed
    path = paths["inbox"] / "codex" / LOCAL.split(":")[1] / f"{mid}.json"
    original = path.read_bytes()
    frame = json.loads(original)
    if change in ("body", "signature"):
        frame[change] = "altered"
        path.write_text(json.dumps(frame))
    elif change in ("sender", "recipient"):
        bus.write_revocations([SENDER if change == "sender" else LOCAL])
    elif change == "rotation":
        peers = bus.peers()
        peers[LOCAL] = peers[SECOND]
        bus.registry.write_text(json.dumps(peers))
    elif change == "ack":
        ack = bus.root / "acks" / "codex" / LOCAL.split(":")[1] / path.name
        ack.parent.mkdir(parents=True)
        ack.write_text("{}")
    else:
        path.unlink()
        mid = bus.send(SENDER, LOCAL, "too far", "cor", ttl=3600, hop=5)["delivered"][LOCAL]
    fx = Collector()
    notify.run_cycle(paths, cfg, fx)
    assert fx.calls == []
    assert _row(bus, mid) is None
    if change == "body":
        path.write_bytes(original)
        notify.run_cycle(paths, cfg, fx)
        assert fx.calls == [LOCAL]
        assert _row(bus, mid)[0] == "notify:accepted"


@pytest.mark.parametrize("change", ["corrupt", "digest", "claim", "revoke"])
def test_p14_post_reservation_revalidation(signed, monkeypatch, change):
    bus, mid, paths, cfg = signed
    original = notify.acquire_notify_wake_reservation

    def mutate(*args, **kwargs):
        result = original(*args, **kwargs)
        assert result == ("reserved", True)
        if change == "revoke":
            bus.write_revocations([SENDER])
        else:
            receipt = {mid: dict(to=LOCAL, sender=SENDER, correlation="cor", status="queue-accepted",
                                 attempts=1, expires=4102444800, attempted_at=1, finished_at=2)}
            data = {"corrupt": "{bad", "digest": "{ }", "claim": json.dumps(receipt)}[change]
            (bus.root / "wake-dispatch.json").write_text(data)
        return result

    monkeypatch.setattr(notify, "acquire_notify_wake_reservation", mutate)
    fx = Collector()
    notify.run_cycle(paths, cfg, fx)
    assert fx.calls == []
    assert _row(bus, mid)[1] is None
    if change == "digest":
        monkeypatch.setattr(notify, "acquire_notify_wake_reservation", original)
        notify.run_cycle(paths, cfg, fx)
        assert fx.calls == [LOCAL]


def test_p14_mid_batch_receipt_change(signed):
    bus, _, paths, cfg = signed
    mid = bus.send(SENDER, SECOND, "wake", "cor2", ttl=3600, hop=1)["delivered"][SECOND]

    class Mutating(Collector):
        def wake_codex(self, addr, text):
            (bus.root / "wake-dispatch.json").write_text("{ }")
            return super().wake_codex(addr, text)

    fx = Mutating()
    notify.run_cycle(paths, cfg, fx)
    assert fx.calls == [LOCAL]
    assert _row(bus, mid) is None or _row(bus, mid)[1] is None
    notify.run_cycle(paths, cfg, fx)
    assert fx.calls == [LOCAL, SECOND]


def test_n1_revocation_during_effect_cannot_record_accepted(signed):
    bus, mid, paths, cfg = signed

    class Revoking(Collector):
        def wake_codex(self, addr, text):
            bus.write_revocations([LOCAL])
            return super().wake_codex(addr, text)

    fx = Revoking()
    notify.run_cycle(paths, cfg, fx)
    assert fx.calls == [LOCAL]
    assert _row(bus, mid) == ("notify:uncertain", None)
    bus.write_revocations([])
    notify.run_cycle(paths, cfg, fx)
    assert fx.calls == [LOCAL]


@pytest.mark.parametrize("file", ["lock", "state.json"])
def test_notifier_rejects_symlinked_private_state(signed, tmp_path, file):
    bus, mid, paths, cfg = signed
    paths["state"].mkdir(parents=True)
    (paths["state"] / file).symlink_to(tmp_path / "other")
    fx = Collector()
    with pytest.raises(ValueError, match="symlink"):
        notify.run_cycle(paths, cfg, fx)
    assert fx.calls == [] and _row(bus, mid) is None
    assert not (tmp_path / "other").exists()
