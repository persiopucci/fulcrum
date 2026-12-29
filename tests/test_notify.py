"""Tests for the deterministic inbox notifier (fulcrum.notify)."""

from __future__ import annotations

import hashlib
import hmac
import json
import pytest
import fcntl
import os
from unittest.mock import MagicMock
from pathlib import Path

from fulcrum import notify

NOW = 1_800_000_000.0
SECRET = b"a" * 64


class FakeEffects(notify.Effects):
    def __init__(self, cfg, status=200):
        super().__init__(cfg)
        self.status = status
        self.posts: list[dict] = []
        self.wakes: list[tuple[str, str]] = []

    def post_webhook(self, payload, now):
        self.posts.append(payload)
        return self.status

    def wake_codex(self, addr, text):
        self.wakes.append((addr, text))
        return True



def _env(inbox: Path, to: str, mid: str, sender="codex:aaaa", age=10.0, acked=False, mtype="note", expires=None):
    runtime, sid = to.split(":", 1)
    box = inbox / runtime / sid
    box.mkdir(parents=True, exist_ok=True)
    (box / f"{mid}.json").write_text(
        json.dumps(
            {
                "message_id": mid,
                "created_at": "2026-01-01T00:00:00Z",
                "created_at_epoch": NOW - age,
                "expires_at_epoch": expires,
                "from": {"address": sender},
                "to": to,
                "type": mtype,
                "correlation_id": "c1",
                "body": "x" * 500,
                "acked": acked,
            }
        )
    )


def _setup(tmp_path: Path, **over):
    cfg = {**notify.DEFAULTS, "recipients": "all", "webhook_url": "https://example.invalid/notify", **over}
    paths = {"inbox": tmp_path / "inbox", "state": tmp_path / "notify-state", "config": tmp_path / "c.json"}
    return paths, cfg, FakeEffects(cfg)


def _init(paths, cfg, fx):
    notify.run_cycle(paths, cfg, fx, now=NOW - 100000, out=lambda m: None)  # empty first cycle
    fx.posts.clear()
    fx.wakes.clear()


def test_enrolled_grok_recipient_is_eligible_without_second_allowlist(tmp_path: Path) -> None:
    peers = tmp_path / "bus-v1" / "peers.json"
    peers.parent.mkdir()
    peers.write_text(json.dumps({"grok:approved-bot": "public-key"}))
    paths, cfg, fx = _setup(tmp_path, recipients="enrolled", peers_file=str(peers))
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:approved-bot", "approved")
    _env(paths["inbox"], "grok:unknown-bot", "unknown")
    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda _: None)
    assert [message["message_id"] for message in fx.posts[0]["messages"]] == ["approved"]


def test_previously_skipped_message_eligible_after_restriction_is_removed(tmp_path: Path, capsys) -> None:
    paths, cfg, fx = _setup(tmp_path, grok_names=["different-bot"])
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:approved-bot", "approved")
    state_file = paths["state"] / "state.json"
    state = json.loads(state_file.read_text())
    state["notified"]["approved"] = {"status": "skipped", "at": NOW, "to": "grok:approved-bot"}
    state_file.write_text(json.dumps(state))

    paths["config"].write_text(json.dumps(cfg))
    notify.main(["--status", "--config", str(paths["config"]), "--inbox-dir", str(paths["inbox"]),
                 "--state-dir", str(paths["state"])])
    status = json.loads(capsys.readouterr().out)
    assert status["excluded_by_grok_names"] == {"grok:approved-bot": 1}
    assert json.loads(state_file.read_text()) == state
    result = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda _: None)
    assert result["excluded_by_grok_names"] == status["excluded_by_grok_names"]
    assert not fx.posts
    cfg["grok_names"] = None
    notify.run_cycle(paths, cfg, fx, now=NOW + 60, out=lambda _: None)
    notify.run_cycle(paths, cfg, fx, now=NOW + 120, out=lambda _: None)
    assert len(fx.posts) == 1
    assert fx.posts[0]["messages"][0]["message_id"] == "approved"


def test_quiet_message_stays_unread_without_wake(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:recipient", "quiet")
    envelope = paths["inbox"] / "grok" / "recipient" / "quiet.json"
    payload = json.loads(envelope.read_text())
    payload["notification_policy"] = "quiet"
    envelope.write_text(json.dumps(payload))
    _env(paths["inbox"], "grok:recipient", "normal")

    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda _: None)
    assert [message["message_id"] for message in fx.posts[0]["messages"]] == ["normal"]
    assert not json.loads(envelope.read_text())["acked"]


def test_queued_broadcast_never_wakes_or_reminds_any_provider(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path, agent_grace_seconds=0, agent_cooldown_seconds=0)
    _init(paths, cfg, fx)
    for runtime in ("grok", "codex", "agy"):
        sid = "00000000-0000-0000-0000-000000000001"
        _env(paths["inbox"], f"{runtime}:{sid}", runtime)
        path = paths["inbox"] / runtime / sid / f"{runtime}.json"
        path.write_text(json.dumps(dict(json.loads(path.read_text()), notification_policy="queue")))
    for now in (NOW, NOW + 86400):
        notify.run_cycle(paths, cfg, fx, now=now, out=lambda _: None)
    assert not fx.posts and not fx.wakes
    assert not json.loads((paths["state"] / "state.json").read_text())["notified"]


def test_status_exposes_missing_receiver_without_leaking_the_url(tmp_path, capsys):
    paths, cfg, fx = _setup(tmp_path, webhook_url="")
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:recipient", "due")
    args = ["--status", "--config", str(paths["config"]), "--inbox-dir", str(paths["inbox"]),
            "--state-dir", str(paths["state"])]
    for url in ("", "https://example.invalid/private-receiver"):
        paths["config"].write_text(json.dumps(dict(cfg, webhook_url=url)))
        assert notify.main(args) == 0
        output = capsys.readouterr().out
        result = json.loads(output)
        assert result["webhook_configured"] is bool(url) and result["grok_due"] == 1
        assert "private-receiver" not in output
    assert not fx.posts


def test_absent_grok_webhook_leaves_message_pending(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path, webhook_url="")
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:approved-bot", "approved")
    messages = []
    notify.run_cycle(paths, cfg, fx, now=NOW, out=messages.append)
    assert not fx.posts
    assert any("1 messages pending" in message for message in messages)
    cfg["webhook_url"] = "https://example.invalid/notify"
    notify.run_cycle(paths, cfg, fx, now=NOW + 60, out=lambda _: None)
    assert fx.posts[0]["messages"][0]["preview"] == ""


def test_signature_matches_stripe_style_hmac() -> None:
    body = b'{"a":1}'
    header = notify.sign(SECRET, body, 1700000000)
    mac = hmac.new(SECRET, b"1700000000." + body, hashlib.sha256).hexdigest()
    assert header == f"t=1700000000,v1={mac}"


@pytest.mark.parametrize("url", ["http://example.invalid", "https:///x", "https://host:bad",
                                 "https://user@example.invalid", "file:///tmp/input"])
def test_invalid_webhook_before_signing(url):
    with pytest.raises(notify.WebhookNotSent, match="HTTPS"):
        notify.Effects({"webhook_url": url}).post_webhook({}, 1)


def test_webhook_post_is_signed_and_json(tmp_path: Path, monkeypatch) -> None:
    opener = MagicMock()
    opener.open.return_value.__enter__.return_value.status = 202
    monkeypatch.setattr(notify.urllib.request, "build_opener", lambda handler: opener)
    secret = tmp_path / "s"
    secret.write_bytes(SECRET)
    cfg = dict(notify.DEFAULTS, webhook_url="https://example.invalid/x", secret_file=str(secret))
    status = notify.Effects(cfg).post_webhook({"source": "fulcrum-notify", "messages": []}, 1700000000)
    request = opener.open.call_args.args[0]
    headers = {k.lower(): v for k, v in request.header_items()}
    seen = dict(raw=request.data, sig=headers["x-fulcrum-signature"], ct=headers["content-type"])
    assert status == 202 and seen["ct"] == "application/json"
    t, v1 = (p.split("=", 1)[1] for p in seen["sig"].split(","))
    assert t == "1700000000"
    assert v1 == hmac.new(SECRET, t.encode() + b"." + seen["raw"], hashlib.sha256).hexdigest()
    assert json.loads(seen["raw"])["source"] == "fulcrum-notify"


def test_dedupe_one_post_per_message(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path, preview_chars=200)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-charlie", "m1")
    s1 = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    s2 = notify.run_cycle(paths, cfg, fx, now=NOW + 60, out=lambda m: None)
    assert s1["notified"] == 1 and s2["notified"] == 0
    assert len(fx.posts) == 1
    assert fx.posts[0]["messages"][0]["preview"] == "x" * 200


def test_nothing_new_sends_nothing(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    assert fx.posts == [] and fx.wakes == []


def test_batching_single_post_for_all_grok_recipients(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-charlie", "a")
    _env(paths["inbox"], "grok:fixture-charlie", "b")
    _env(paths["inbox"], "grok:fixture-delta", "c")
    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    assert len(fx.posts) == 1
    assert sorted(m["message_id"] for m in fx.posts[0]["messages"]) == ["a", "b", "c"]


def _stub_local_codex_source(monkeypatch, addr: str = "codex:00000000-0000-0000-0000-000000000001") -> None:
    import time

    from fulcrum import codex_host

    def _source(queried: str, _timeout_s: float):
        if queried != addr:
            return None
        return {
            "schema": codex_host.CODEX_HOST_SCHEMA,
            "address": queried,
            "origin": "codex-host-readonly-v1",
            "read_only": True,
            "observed_at_epoch": time.time(),
            "host_kind": "local",
            "host_id": "caraxes-fixture",
            "local_proof": True,
            "durable_proof": False,
        }

    monkeypatch.setenv("FULCRUM_LOCAL_HOST_ID", "caraxes-fixture")
    monkeypatch.setattr(codex_host, "resolve_approved_host_source", lambda _layout: _source)


def test_codex_wake_batched_per_recipient_with_senders(tmp_path: Path, monkeypatch) -> None:
    _stub_local_codex_source(monkeypatch)
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    cid = "00000000-0000-0000-0000-000000000001"
    _env(paths["inbox"], f"codex:{cid}", "a", sender="grok:fixture-delta", age=900)
    _env(paths["inbox"], f"codex:{cid}", "b", sender="grok:fixture-bravo", age=900)
    result = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    assert result["wakes"][f"codex:{cid}"] == "queue-accepted"
    assert len(fx.wakes) == 1 and fx.posts == []
    text = fx.wakes[0][1]
    assert "2 unread Fulcrum message(s)" in text and "grok:fixture-bravo, grok:fixture-delta" in text
    assert f"fulcrum inbox read --session codex:{cid} --unread --json" in text


def test_agent_grace_defers_fresh_codex_messages(tmp_path: Path, monkeypatch) -> None:
    _stub_local_codex_source(monkeypatch)
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "codex:00000000-0000-0000-0000-000000000001", "a", age=30)
    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    assert fx.wakes == []
    notify.run_cycle(paths, cfg, fx, now=NOW + 700, out=lambda m: None)
    assert len(fx.wakes) == 1


def test_skips_self_acked_and_expired(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-alpha", "self", sender="grok:fixture-alpha")
    _env(paths["inbox"], "grok:fixture-alpha", "acked", acked=True)
    _env(paths["inbox"], "grok:fixture-alpha", "old", expires=NOW - 1)
    s = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    assert s["notified"] == 0 and fx.posts == []


def test_first_run_seeds_old_and_notifies_recent(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _env(paths["inbox"], "grok:fixture-alpha", "old", age=3 * 3600)
    _env(paths["inbox"], "grok:fixture-alpha", "recent", age=600)
    s = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    assert s["seeded"] == 1 and s["notified"] == 1
    assert [m["message_id"] for m in fx.posts[0]["messages"]] == ["recent"]
    notify.run_cycle(paths, cfg, fx, now=NOW + 60, out=lambda m: None)
    assert len(fx.posts) == 1  # seeded message is never announced


def test_reminder_once_after_six_hours_and_configurable(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-delta", "m", age=10)
    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    notify.run_cycle(paths, cfg, fx, now=NOW + 3600, out=lambda m: None)
    assert len(fx.posts) == 1
    s = notify.run_cycle(paths, cfg, fx, now=NOW + 6 * 3600 + 1, out=lambda m: None)
    assert s["reminded"] == 1 and fx.posts[1]["messages"][0]["reminder"] is True
    notify.run_cycle(paths, cfg, fx, now=NOW + 20 * 3600, out=lambda m: None)
    assert len(fx.posts) == 2  # at most once
    paths2, cfg2, fx2 = _setup(tmp_path / "b", reminder_seconds=0)
    _init(paths2, cfg2, fx2)
    _env(paths2["inbox"], "grok:fixture-delta", "m", age=10)
    notify.run_cycle(paths2, cfg2, fx2, now=NOW, out=lambda m: None)
    notify.run_cycle(paths2, cfg2, fx2, now=NOW + 99 * 3600, out=lambda m: None)
    assert len(fx2.posts) == 1


def test_webhook_failure_retries_with_backoff(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    fx.status = 429
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-delta", "m")
    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    notify.run_cycle(paths, cfg, fx, now=NOW + 10, out=lambda m: None)
    assert len(fx.posts) == 1  # backoff holds the second attempt
    fx.status = 200
    s = notify.run_cycle(paths, cfg, fx, now=NOW + 40, out=lambda m: None)
    assert s["notified"] == 1 and len(fx.posts) == 2


def test_dry_run_has_no_side_effects(tmp_path: Path, monkeypatch) -> None:
    _stub_local_codex_source(monkeypatch)
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-delta", "m")
    _env(paths["inbox"], "codex:00000000-0000-0000-0000-000000000001", "n", age=1500)
    before = (paths["state"] / "state.json").read_text()
    lines: list[str] = []
    notify.run_cycle(paths, cfg, fx, now=NOW, dry_run=True, out=lines.append)
    assert fx.posts == [] and fx.wakes == []
    assert (paths["state"] / "state.json").read_text() == before
    assert any(l.startswith("DRY-RUN webhook") for l in lines) and any("DRY-RUN wake codex:" in l for l in lines)


def test_concurrent_run_is_skipped_by_lock(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-delta", "m")
    fd = os.open(paths["state"] / "lock", os.O_RDWR)
    fcntl.flock(fd, fcntl.LOCK_EX)
    try:
        s = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    finally:
        os.close(fd)
    assert s["busy"] is True and fx.posts == []


def test_only_enrolled_recipients_are_announced(tmp_path: Path) -> None:
    peers = tmp_path / "bus-v1" / "peers.json"
    peers.parent.mkdir()
    peers.write_text(json.dumps({"grok:fixture-delta": "00"}))
    paths, cfg, fx = _setup(tmp_path, recipients="enrolled", peers_file=str(peers))
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-delta", "a")
    _env(paths["inbox"], "grok:fixture-charlie", "b")
    s = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    assert [m["message_id"] for m in fx.posts[0]["messages"]] == ["a"] and s["unenrolled"] == 1
    peers.write_text(json.dumps({"grok:fixture-delta": "00", "grok:fixture-charlie": "00"}))
    notify.run_cycle(paths, cfg, fx, now=NOW + 60, out=lambda m: None)
    assert [m["message_id"] for m in fx.posts[1]["messages"]] == ["b"]  # enrolling later announces it


def test_cooldown_batches_late_messages_for_busy_agent(tmp_path: Path, monkeypatch) -> None:
    _stub_local_codex_source(monkeypatch)
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    addr = "codex:00000000-0000-0000-0000-000000000001"
    _env(paths["inbox"], addr, "a", age=900)
    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda m: None)
    _env(paths["inbox"], addr, "b", age=900 - 300)  # arrives later, already past the grace window
    notify.run_cycle(paths, cfg, fx, now=NOW + 60, out=lambda m: None)
    assert len(fx.wakes) == 1  # cooldown: no second wake while the first one is still being drained
    notify.run_cycle(paths, cfg, fx, now=NOW + 1900, out=lambda m: None)
    assert len(fx.wakes) == 2 and "1 unread Fulcrum message(s)" in fx.wakes[1][1]


def test_bounded_retry_per_id_and_explicit_recovery(tmp_path):
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    fx.status = 429
    _env(paths["inbox"], "grok:fixture-alpha", "stale")
    for t in (0, 30, 90, 200, 500):
        notify.run_cycle(paths, cfg, fx, now=NOW+t)
    assert len(fx.posts) == 3
    assert notify.load_state(paths["state"]/"state.json")["failures"]["stale"]["status"] == "exhausted"
    _env(paths["inbox"], "grok:fixture-alpha", "fresh")
    fx.status = 200
    notify.run_cycle(paths, cfg, fx, now=NOW+501)
    assert [m["message_id"] for m in fx.posts[-1]["messages"]] == ["fresh"]
    assert notify.main(["--state-dir", str(paths["state"]), "--retry", "stale"]) == 0
    notify.run_cycle(paths, cfg, fx, now=NOW+502)
    assert [m["message_id"] for m in fx.posts[-1]["messages"]] == ["stale"]
    assert not notify.load_state(paths["state"]/"state.json")["failures"]


def test_webhook_retry_after_proven_local_failure(tmp_path, monkeypatch):
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-alpha", "pending")

    def not_sent(*_):
        raise notify.WebhookNotSent("signing file unavailable")

    original = fx.post_webhook
    monkeypatch.setattr(fx, "post_webhook", not_sent)
    notify.run_cycle(paths, cfg, fx, now=NOW)
    assert notify.load_state(paths["state"] / "state.json")["failures"]["pending"]["status"] == "retry"
    monkeypatch.setattr(fx, "post_webhook", original)
    notify.run_cycle(paths, cfg, fx, now=NOW + 31)
    assert len(fx.posts) == 1


def test_server_error_does_not_replay_possible_dispatch(tmp_path):
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    fx.status = 503
    _env(paths["inbox"], "grok:fixture-alpha", "pending")
    notify.run_cycle(paths, cfg, fx, now=NOW)
    notify.run_cycle(paths, cfg, fx, now=NOW + 120)
    assert len(fx.posts) == 1
    assert notify.load_state(paths["state"] / "state.json")["failures"]["pending"]["status"] == "uncertain"


def test_ambiguous_webhook_and_queue_stop_without_ack(tmp_path, monkeypatch):
    _stub_local_codex_source(monkeypatch)
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    fx.status = None
    fx.wake_codex = lambda *a: False
    _env(paths["inbox"], "grok:fixture-alpha", "x")
    _env(paths["inbox"], "codex:00000000-0000-0000-0000-000000000001", "y", age=900)
    for t in (0, 120, 86400):
        result = notify.run_cycle(paths, cfg, fx, now=NOW+t)
        assert result["notified"] == 0
    assert len(fx.posts) == 1
    state = notify.load_state(paths["state"]/"state.json")
    assert not state["notified"] and not state["done"]
    assert set(state["failures"]) == {"x", "y"}
    assert all(f["status"] == "uncertain" for f in state["failures"].values())
    _env(paths["inbox"], "grok:fixture-alpha", "x", acked=True)
    notify.run_cycle(paths, cfg, fx, now=NOW+86401)
    assert "x" not in notify.load_state(paths["state"]/"state.json")["failures"]


def test_crash_during_post_does_not_replay(tmp_path):
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-alpha", "pending")
    def crash(*args):
        raise InterruptedErrorForTest
    class InterruptedErrorForTest(Exception):
        pass
    fx.post_webhook = crash
    try:
        notify.run_cycle(paths, cfg, fx, now=NOW)
    except InterruptedErrorForTest:
        pass
    else:
        raise AssertionError("expected simulated crash")
    fx = FakeEffects(cfg)
    notify.run_cycle(paths, cfg, fx, now=NOW+900)
    assert not fx.posts


def test_damaged_state_never_replays(tmp_path):
    import pytest
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-alpha", "old")
    (paths["state"] / "state.json").write_text("{")
    with pytest.raises(ValueError):
        notify.run_cycle(paths, cfg, fx, now=NOW)
    assert not fx.posts



def test_legacy_antigravity_message_is_logged_without_claiming_a_wake(tmp_path):
    paths, cfg, fx = _setup(tmp_path, agy_wake="sidecar")
    _init(paths, cfg, fx)
    target = "agy:00000000-0000-0000-0000-000000000002"
    _env(paths["inbox"], target, "legacy", age=900)
    result = notify.run_cycle(paths, cfg, fx, now=NOW)
    assert result["wakes"][target] == "logged-only"
    assert result["notified"] == 0
    assert not fx.wakes and not fx.posts


def test_notifier_install_preserves_existing_link(tmp_path):
    import subprocess
    original = tmp_path / "existing"
    original.write_text("original")
    binary = tmp_path / ".local/bin/fulcrum-notify"
    binary.parent.mkdir(parents=True)
    binary.symlink_to(original)
    script = Path(__file__).resolve().parents[1] / "contrib/install-notify.sh"
    result = subprocess.run(["bash", str(script)], env=dict(os.environ, HOME=str(tmp_path)),
                            capture_output=True, text=True)
    assert result.returncode != 0 and "Already exists" in result.stderr
    assert binary.is_symlink() and original.read_text() == "original"


def test_mixed_batch_isolates_invalid_envelopes_without_loop(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _init(paths, cfg, fx)
    _env(paths["inbox"], "grok:fixture-alpha", "valid-1")
    box = paths["inbox"] / "grok" / "fixture-alpha"
    (box / "mismatched.json").write_text(
        json.dumps(
            {
                "message_id": "different-id",
                "created_at": "2026-01-01T00:00:00Z",
                "created_at_epoch": NOW - 5,
                "expires_at_epoch": None,
                "from": {"address": "codex:aaaa"},
                "to": "grok:fixture-alpha",
                "type": "note",
                "body": "mismatch",
                "acked": False,
            }
        )
    )
    (box / "bad-exp.json").write_text(
        json.dumps(
            {
                "message_id": "bad-exp",
                "created_at": "2026-01-01T00:00:00Z",
                "created_at_epoch": NOW - 5,
                "expires_at_epoch": "not-a-number",
                "from": {"address": "codex:aaaa"},
                "to": "grok:fixture-alpha",
                "type": "note",
                "body": "bad-exp",
                "acked": False,
            }
        )
    )
    (box / "nan-created.json").write_text('{"message_id":"nan-created","created_at_epoch":NaN,"to":"grok:fixture-alpha"}')

    s1 = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda _m: None)
    s2 = notify.run_cycle(paths, cfg, fx, now=NOW + 60, out=lambda _m: None)
    assert s1["notified"] == 1 and s2["notified"] == 0
    assert len(fx.posts) == 1
    assert [m["message_id"] for m in fx.posts[0]["messages"]] == ["valid-1"]


def test_enrolled_addresses_respects_revocations_xdg_and_null_peers(tmp_path: Path, monkeypatch) -> None:
    xdg_state = tmp_path / "xdg-state"
    xdg_config = tmp_path / "xdg-cfg"
    monkeypatch.delenv("FULCRUM_HOME", raising=False)
    monkeypatch.delenv("FULCRUM_STATE_DIR", raising=False)
    monkeypatch.delenv("FULCRUM_CONFIG_DIR", raising=False)
    monkeypatch.delenv("FULCRUM_NOTIFY_STATE_DIR", raising=False)
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg_state))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_config))
    dp = notify.default_paths()
    assert dp["inbox"] == xdg_state / "fulcrum" / "inbox"
    assert dp["state"] == xdg_state / "fulcrum-notify"
    assert dp["config"] == xdg_config / "fulcrum" / "notify.json"

    custom_cfg = tmp_path / "custom-cfg"
    monkeypatch.setenv("FULCRUM_CONFIG_DIR", str(custom_cfg))
    assert notify.default_paths()["config"] == custom_cfg / "notify.json"

    bus_dir = tmp_path / "state" / "bus-v1"
    bus_dir.mkdir(parents=True)
    inbox = tmp_path / "state" / "inbox"
    (bus_dir / "peers.json").write_text(json.dumps({"grok:active": "11", "grok:revoked": "22", "grok:polrev": "33"}))
    (bus_dir / "session-revocations.json").write_text(json.dumps(["grok:revoked"]))
    (bus_dir / "session-policy.json").write_text(json.dumps({"revoked": ["grok:polrev"]}))

    paths = {"inbox": inbox, "state": tmp_path / "notify-state", "config": tmp_path / "c.json"}
    cfg = {**notify.DEFAULTS, "recipients": "enrolled", "webhook_url": "https://example.invalid/notify"}
    fx = FakeEffects(cfg)
    _init(paths, cfg, fx)
    _env(inbox, "grok:active", "m-ok")
    _env(inbox, "grok:revoked", "m-rev")
    _env(inbox, "grok:polrev", "m-pol")
    notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda _m: None)
    assert [m["message_id"] for m in fx.posts[0]["messages"]] == ["m-ok"]

    (bus_dir / "peers.json").write_text("null")
    assert notify.enrolled_addresses(cfg, inbox=inbox) == set()


def test_first_cycle_crash_persists_initialized_and_retry_handles_lock(tmp_path: Path) -> None:
    paths, cfg, fx = _setup(tmp_path)
    _env(paths["inbox"], "grok:fixture-alpha", "fresh-1", age=60)

    def boom(*_args):
        raise RuntimeError("simulated network interruption")

    fx.post_webhook = boom
    with pytest.raises(RuntimeError, match="simulated"):
        notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda _m: None)

    saved = notify.load_state(paths["state"] / "state.json")
    assert saved["initialized"] is True
    assert saved["failures"]["fresh-1"]["status"] == "uncertain"

    fx2 = FakeEffects(cfg)
    s_next = notify.run_cycle(paths, cfg, fx2, now=NOW + 60, out=lambda _m: None)
    assert s_next["first_run"] is False and fx2.posts == []

    lock_fd = os.open(paths["state"] / "lock", os.O_CREAT | os.O_RDWR, 0o600)
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    try:
        rc = notify.main(["--state-dir", str(paths["state"]), "--retry", "fresh-1"])
        assert rc == 1
    finally:
        os.close(lock_fd)

    missing_state = tmp_path / "missing-notify-state"
    with pytest.raises(SystemExit):
        notify.main(["--state-dir", str(missing_state), "--retry", "nonexistent"])
    assert (missing_state.stat().st_mode & 0o777) == 0o700
    assert ((missing_state / "lock").stat().st_mode & 0o777) == 0o600


def test_notify_fails_closed_for_codex_without_approved_host_source(tmp_path: Path, monkeypatch, capsys) -> None:
    monkeypatch.setenv("FULCRUM_CODEX_POLICY", "strict")
    paths, cfg, fx = _setup(tmp_path / "strict")
    _init(paths, cfg, fx)
    cid = "codex:00000000-0000-0000-0000-000000000001"
    _env(paths["inbox"], cid, "m-codex", age=900)
    _env(paths["inbox"], "codex:peer", "m-nonuuid", age=900)
    _env(paths["inbox"], "grok:fixture-alpha", "m-grok", age=10)
    paths["config"].write_text(json.dumps(cfg))
    assert notify.main(["--status", "--config", str(paths["config"]), "--inbox-dir", str(paths["inbox"]),
                        "--state-dir", str(paths["state"])]) == 0
    status = json.loads(capsys.readouterr().out)
    assert status["excluded_by_codex_guard"] == {cid: 1, "codex:peer": 1}
    assert status["grok_due"] == 1
    result = notify.run_cycle(paths, cfg, fx, now=NOW, out=lambda _: None)
    assert result["excluded_by_codex_guard"] == {cid: 1, "codex:peer": 1}
    assert result["wakes"] == {}
    assert fx.wakes == []
    assert [m["message_id"] for m in fx.posts[0]["messages"]] == ["m-grok"]

    # Default transition_observe allows legacy/observe wakes for canonical UUIDs while excluding non-UUID targets.
    monkeypatch.delenv("FULCRUM_CODEX_POLICY", raising=False)
    t_paths, t_cfg, t_fx = _setup(tmp_path / "transition")
    _init(t_paths, t_cfg, t_fx)
    _env(t_paths["inbox"], cid, "m-codex-t", age=900)
    _env(t_paths["inbox"], "codex:peer", "m-nonuuid-t", age=900)
    t_result = notify.run_cycle(t_paths, t_cfg, t_fx, now=NOW, out=lambda _: None)
    assert t_result["excluded_by_codex_guard"] == {"codex:peer": 1}
    assert t_result["wakes"] == {cid: "queue-accepted"}
    assert [addr for addr, _ in t_fx.wakes] == [cid]
