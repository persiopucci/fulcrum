"""Deterministic Fulcrum inbox notifier. No LLM, stdlib only.

Polls every `<state>/inbox/<runtime>/<session>/*.json` envelope (read-only), finds unread
messages that were not announced yet and wakes each recipient once:

* grok:<name>   -> one signed HTTPS POST per cycle (a routine fans it out; every POST costs a run)
* codex:<uuid>  -> `codex queue --thread <uuid> --message ...` (same call the session bus uses)
* agy:<uuid>    -> handled by the broker; legacy envelopes are logged only

Run it from a timer: `python3 -m fulcrum.notify`. Nothing is sent when nothing is new.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import hmac
import http.client
import json
import os
import socket
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fulcrum.broker_events import read_route_modes_ro
from fulcrum.codex_cutover import (
    acquire_notify_wake_reservation,
    finalize_notify_wake_reservation,
    mark_notify_wake_rearmed,
)
from fulcrum.codex_guard import _WAKE_UUID_RE, _reject_duplicate_keys, classify_codex_target, freeze_codex_conflict_db
from fulcrum.codex_host import build_codex_classifier, resolve_codex_policy
from fulcrum.codex_queue import queue_notice
from fulcrum.notify_plan import (
    DEFAULTS,
    enrolled_addresses,
    log,
    plan,
    scan,
    wake_text,
    webhook_payload,
)
from fulcrum.notify_verify import _read_bounded_regular, batch_still_eligible, canonical_bus_root, validate_notify_state
from fulcrum.storage import StorageLayout

__all__ = [
    "DEFAULTS",
    "Effects",
    "NoWebhookRedirect",
    "WebhookNotSent",
    "default_paths",
    "enrolled_addresses",
    "load_config",
    "load_state",
    "log",
    "main",
    "new_state",
    "plan",
    "run_cycle",
    "scan",
    "sign",
    "wake_text",
    "webhook_payload",
]


# ---------------------------------------------------------------- helpers


def sign(key: bytes, body: bytes, t: int) -> str:
    """Stripe-style header value: t=<unix>,v1=<hex HMAC-SHA256 of '<t>.<raw body>'>."""
    mac = hmac.new(key, str(t).encode() + b"." + body, hashlib.sha256).hexdigest()
    return f"t={t},v1={mac}"


def default_paths() -> dict[str, Path]:
    layout = StorageLayout.resolve()
    notify_state = os.environ.get("FULCRUM_NOTIFY_STATE_DIR")
    if notify_state:
        state_dir = Path(notify_state).expanduser()
    elif os.environ.get("XDG_STATE_HOME") and not os.environ.get("FULCRUM_HOME"):
        state_dir = Path(os.environ["XDG_STATE_HOME"]).expanduser() / "fulcrum-notify"
    else:
        state_dir = layout.home / ".local" / "state" / "fulcrum-notify"
    return {"inbox": layout.inbox_dir, "state": state_dir, "config": layout.config_dir / "notify.json"}


def load_config(path: Path | None) -> dict[str, Any]:
    from fulcrum.codex_context import MAX_NOTIFY_BYTES, read_bounded_json

    cfg = dict(DEFAULTS)
    if path is None:
        return cfg
    decoded, exists, corrupt, _raw = read_bounded_json(path, max_bytes=MAX_NOTIFY_BYTES)
    if not exists:
        return cfg
    if corrupt or not isinstance(decoded, dict) or "_invalid_notify_config" in decoded:
        log(f"config invalid ({path.name}): rejected by bounded loader")
        cfg["_invalid_notify_config"] = True
        return cfg
    cfg.update(decoded)
    return cfg


def _atomic_write(path: Path, text: str) -> None:
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def new_state() -> dict[str, Any]:
    return {"version": 1, "initialized": False, "notified": {}, "done": {}, "backoff": {}, "last_wake": {}, "failures": {}}


def load_state(path: Path) -> dict[str, Any]:
    try:
        raw = _read_bounded_regular(path, 16 * 1024 * 1024)
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
        if isinstance(data, dict) and data.get("version") == 1:
            for key, default in new_state().items():
                data.setdefault(key, default)
            return data
    except FileNotFoundError:
        return new_state()
    raise ValueError("Unsupported notification state; refusing to replay messages")


# ---------------------------------------------------------------- effects


class WebhookNotSent(Exception):
    """The notifier could not make a webhook request."""


class NoWebhookRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Effects:
    """Side effects, isolated so tests can replace them."""

    def __init__(self, cfg: dict[str, Any]):
        self.cfg = cfg

    def post_webhook(self, payload: dict[str, Any], now: int) -> int | None:
        try:
            endpoint = urlsplit(self.cfg["webhook_url"])
            if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username is not None
                    or endpoint.fragment or endpoint.port == 0):
                raise ValueError
        except (TypeError, ValueError, AttributeError) as exc:
            raise WebhookNotSent("HTTPS webhook required") from exc
        try:
            secret_cfg = self.cfg.get("secret_file")
            secret_path = (
                StorageLayout.resolve().config_dir / "grok-webhook.secret"
                if not secret_cfg or secret_cfg == DEFAULTS["secret_file"]
                else Path(secret_cfg).expanduser()
            )
            key = secret_path.read_bytes()
        except OSError as exc:
            raise WebhookNotSent("signing file unavailable") from exc
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        req = urllib.request.Request(
            self.cfg["webhook_url"],
            data=body,
            method="POST",
            headers={
                "Content-Type": "application/json",
                "X-Fulcrum-Signature": sign(key, body, now),
                "User-Agent": "fulcrum-notify/1",
            },
        )
        try:
            opener = urllib.request.build_opener(NoWebhookRedirect())
            with opener.open(req, timeout=self.cfg["webhook_timeout"]) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code
        except urllib.error.URLError as exc:
            if isinstance(exc.reason, (socket.gaierror, ConnectionRefusedError)):
                raise WebhookNotSent(type(exc.reason).__name__) from exc
            return None
        except (OSError, http.client.HTTPException):
            return None

    def wake_codex(self, addr: str, text: str) -> bool:
        if self.cfg["codex_wake"] != "queue":
            return False
        result = queue_notice(
            self.cfg["codex_bin"], addr.split(":", 1)[1], text,
            socket_path=self.cfg["codex_socket"], timeout=20,
        )
        log(json.dumps(dict(event="codex_queue", to=addr, **result)))
        return result["status"] == "queue-accepted"


def _layout_for_paths(paths: dict[str, Path], cfg: dict[str, Any]) -> StorageLayout:
    root = canonical_bus_root(paths["inbox"], cfg)
    return StorageLayout.resolve(config_dir=paths["config"].parent, state_dir=root.parent)


def _claim_initial_signed(
    dispatch_db: Path,
    batch: list[dict[str, Any]],
    state: dict[str, Any],
    now: float,
    *,
    codex_classifier: Callable[[str], str] | None = None,
    codex_policy: str = "strict",
) -> list[dict[str, Any]]:
    claimed: list[dict[str, Any]] = []
    modes = read_route_modes_ro(dispatch_db)
    for m in batch:
        mid = str(m["message_id"])
        to = str(m["to"])
        if m.get("type") != "bus.v1" or m.get("reminder"):
            claimed.append(m)
            continue
        if not _WAKE_UUID_RE.fullmatch(mid):
            continue
        route = "codex_local" if to.startswith("codex:") else ("grok" if to.startswith("grok:") else "")
        if not route:
            claimed.append(m)
            continue
        freeze_conflict = False
        if to.startswith("codex:"):
            kind = classify_codex_target(to, codex_classifier=codex_classifier)
            allow_trans_unknown = (
                kind == "unknown"
                and codex_policy == "transition_observe"
                and modes.get("codex_local", "legacy") in ("legacy", "observe")
            )
            if kind != "local" and not allow_trans_unknown:
                if kind in ("durable", "ambiguous"):
                    freeze_codex_conflict_db(dispatch_db, mid, to)
                continue
            freeze_conflict = kind == "local"
        attempts = int(state["failures"].get(mid, {}).get("attempts", 0)) + 1
        exp = m.get("expires_at_epoch")
        exp_val = float(exp) if isinstance(exp, (int, float)) and not isinstance(exp, bool) else (now + 604800.0)
        _st, ok = acquire_notify_wake_reservation(
            dispatch_db,
            message_id=mid,
            recipient=to,
            route=route,
            sender=str(m.get("from") or "unknown:peer"),
            correlation_id=str(m.get("correlation_id") or mid),
            created_at_epoch=float(m.get("created_epoch") or now),
            expires_at_epoch=exp_val,
            attempts=attempts,
            now=now,
            should_freeze_route_conflict=freeze_conflict,
            codex_classifier=codex_classifier if to.startswith("codex:") else None,
            codex_policy=codex_policy if to.startswith("codex:") else None,
        )
        if ok:
            claimed.append(m)
    return claimed


def _finalize_initial_signed(dispatch_db: Path, batch: list[dict[str, Any]], status: str, now: float) -> None:
    for m in batch:
        mid = str(m["message_id"])
        if m.get("reminder") or m.get("type") != "bus.v1" or not _WAKE_UUID_RE.fullmatch(mid):
            continue
        finalize_notify_wake_reservation(dispatch_db, mid, str(m["to"]), status, now=now)


def run_cycle(
    paths: dict[str, Path],
    cfg: dict[str, Any],
    effects: Effects,
    *,
    now: float | None = None,
    dry_run: bool = False,
    out: Callable[[str], None] = log,
) -> dict[str, Any]:
    live = now is None
    now = time.time() if now is None else now
    layout = _layout_for_paths(paths, cfg)
    root = layout.state_dir / "bus-v1"
    dispatch_db = root / "dispatch.sqlite3"
    summary: dict[str, Any] = {"notified": 0, "reminded": 0, "seeded": 0, "webhook_status": None, "wakes": {}, "busy": False}
    state_dir = paths["state"]
    validate_notify_state(root, state_dir)
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_fd = os.open(state_dir / "lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            summary["busy"] = True
            return summary
        state_file = state_dir / "state.json"
        state = load_state(state_file)
        unread, finished, seen = scan(paths["inbox"], state, cfg, now)
        classifier = build_codex_classifier(layout)
        codex_policy = resolve_codex_policy(layout)
        decision = plan(
            unread, state, cfg, now, inbox=paths["inbox"], codex_classifier=classifier, codex_policy=codex_policy
        )
        by_to = decision["by_to"]
        summary["excluded_by_grok_names"] = decision["excluded_by_grok_names"]
        summary["excluded_by_active_events"] = decision["excluded_by_active_events"]
        summary["excluded_by_codex_guard"] = decision["excluded_by_codex_guard"]
        if dry_run:
            for address, count in decision["excluded_by_grok_names"].items():
                out(f"DRY-RUN excluded by grok_names: {address} ({count} pending)")
        changed = False
        dirty = lambda: not dry_run  # noqa: E731

        def reserve(batch: list[dict[str, Any]], digest: str | None = None) -> bool:
            previous = state["failures"].copy()
            # A crash after dispatch must not replay an ambiguous delivery.
            for m in batch:
                mid = m["message_id"]
                attempts = state["failures"].get(mid, {}).get("attempts", 0) + 1
                state["failures"][mid] = dict(to=m["to"], attempts=attempts, status="uncertain", at=now)
            _atomic_write(state_file, json.dumps(state, sort_keys=True) + "\n")

            if batch_still_eligible(root, batch, time.time() if live else now, digest):
                return True
            # No call was made. Restore any prior backoff and permit a fresh reservation.
            state["failures"] = previous
            _atomic_write(state_file, json.dumps(state, sort_keys=True) + "\n")
            _finalize_initial_signed(dispatch_db, batch, "retry", now)
            return False

        def failed(m, retryable):
            rec = state["failures"][m["message_id"]]
            if retryable and rec["attempts"] < 3:
                delay = min(cfg["backoff_max_seconds"], 30 * 2 ** (rec["attempts"] - 1))
                rec.update(status="retry", until=now + delay)
            elif retryable:
                rec["status"] = "exhausted"
            out(f"delivery {m['message_id']} {rec['status']} attempt={rec['attempts']}")

        for mid in list(state["failures"]):
            if mid in finished or mid not in seen:
                del state["failures"][mid]
                changed = True

        for mid, _reason in finished.items():
            state["done"][mid] = now
            state["notified"].pop(mid, None)
            changed = True
        for mid in [m for m in state["notified"] if m not in seen]:
            del state["notified"][mid]  # envelope pruned from disk
            changed = True

        for msg in decision["seeded"]:
            state["notified"][msg["message_id"]] = {"to": msg["to"], "at": now, "status": "seeded"}
            summary["seeded"] += 1
            changed = True
        if dirty() and not state["initialized"]:
            state["initialized"] = True
            changed = True

        # --- Grok: one POST for all Grok recipients
        grok_msgs = [
            msg for addr, msgs in sorted(by_to.items()) if addr.startswith("grok:")
            for msg in msgs
        ]
        if grok_msgs:
            payload = webhook_payload(grok_msgs)
            if dry_run:
                out("DRY-RUN webhook POST " + json.dumps(payload, ensure_ascii=False))
            elif not cfg["webhook_url"]:
                out(f"Grok webhook is not configured; {len(grok_msgs)} messages pending")
            else:
                grok_msgs = _claim_initial_signed(dispatch_db, grok_msgs, state, now, codex_classifier=classifier, codex_policy=codex_policy)
                if grok_msgs and reserve(grok_msgs):
                    payload = webhook_payload(grok_msgs)
                    not_sent = False
                    try:
                        status = effects.post_webhook(payload, int(now))
                    except WebhookNotSent as exc:
                        out(f"webhook not sent: {exc}")
                        not_sent = True
                        status = None
                    except OSError as exc:
                        out(f"webhook not sent: {exc.__class__.__name__}")
                        status = None
                    summary["webhook_status"] = status
                    if status is not None and 200 <= status < 300:
                        for m in grok_msgs:
                            _mark(state, m, now, "notified")
                            summary["reminded" if m["reminder"] else "notified"] += 1
                        _finalize_initial_signed(dispatch_db, grok_msgs, "notified", now)
                        out(f"webhook {status}: {len(grok_msgs)} msg to {sorted({m['to'] for m in grok_msgs})}")
                    else:
                        for m in grok_msgs:
                            failed(m, not_sent or status == 429)
                            _finalize_initial_signed(dispatch_db, [m], state["failures"][m["message_id"]]["status"], now)
                    changed = True

        # --- Codex / AGY: one wake per recipient
        for addr, msgs in sorted(by_to.items()):
            runtime = addr.split(":", 1)[0]
            if runtime not in ("codex", "agy"):
                if runtime != "grok":
                    out(f"skip {addr}: no wake backend for runtime '{runtime}'")
                    if dirty():
                        for m in msgs:
                            _mark(state, m, now, "no-backend")
                        changed = True
                continue
            text = wake_text(addr, msgs)
            if dry_run:
                mode = cfg["codex_wake"] if runtime == "codex" else "log"
                out(f"DRY-RUN wake {addr} ({runtime}, mode={mode}): {text}")
                continue
            if runtime == "agy" or cfg["codex_wake"] == "log":
                wake_outcome = "logged-only"
            else:
                msgs = _claim_initial_signed(dispatch_db, msgs, state, now, codex_classifier=classifier, codex_policy=codex_policy)
                if not msgs:
                    continue
                text = wake_text(addr, msgs)
                if not reserve(msgs, decision["wake_digest"]):
                    continue
                ok = effects.wake_codex(addr, text)
                wake_outcome = "queue-accepted" if ok else "wake-failed"
                if ok:
                    state["last_wake"][addr] = now
                _finalize_initial_signed(dispatch_db, msgs, "queue-accepted" if ok else "uncertain", now)
            summary["wakes"][addr] = wake_outcome
            out(f"wake {addr}: {wake_outcome} ({len(msgs)} msg)")
            for m in msgs:
                if wake_outcome == "wake-failed":
                    failed(m, False)
                    continue
                _mark(state, m, now, wake_outcome)
                if wake_outcome == "queue-accepted":
                    summary["reminded" if m["reminder"] else "notified"] += 1
            changed = True

        # prune old done markers whose files are gone
        cutoff = now - cfg["done_retention_seconds"]
        for mid in [m for m, ts in state["done"].items() if ts < cutoff and m not in seen]:
            del state["done"][mid]
            changed = True

        if dirty():
            if not state["initialized"]:
                state["initialized"] = True
                changed = True
            if changed:
                _atomic_write(state_file, json.dumps(state, indent=1, sort_keys=True) + "\n")
        summary["first_run"] = decision["first_run"]
        summary["unread_total"] = len(unread)
        summary["unenrolled"] = decision["unenrolled"]
        return summary
    finally:
        os.close(lock_fd)


def _mark(state: dict[str, Any], msg: dict[str, Any], now: float, status: str) -> None:
    state["failures"].pop(msg["message_id"], None)
    entry = state["notified"].get(msg["message_id"])
    if msg.get("reminder") and entry:
        entry["reminded_at"] = now
    else:
        state["notified"][msg["message_id"]] = {"to": msg["to"], "at": now, "status": status}


# ---------------------------------------------------------------- cli


def main(argv: list[str] | None = None) -> int:
    paths = default_paths()
    ap = argparse.ArgumentParser(prog="fulcrum-notify", description="Wake agents that have unread Fulcrum messages (no LLM).")
    ap.add_argument("--dry-run", action="store_true", help="print what would be sent; no POST, no wake, no state write")
    ap.add_argument("--retry", metavar="ID", help="rearm a stopped notification for the next cycle after checking delivery")
    ap.add_argument("--status", action="store_true", help="print addresses, unread counts and tracked state, then exit")
    ap.add_argument("--inbox-dir", type=Path, default=paths["inbox"])
    ap.add_argument("--state-dir", type=Path, default=paths["state"])
    ap.add_argument("--config", type=Path, default=paths["config"])
    args = ap.parse_args(argv)
    cfg = load_config(args.config)
    paths = {"inbox": args.inbox_dir, "state": args.state_dir, "config": args.config}
    try:
        root = canonical_bus_root(paths["inbox"], cfg)
        if not args.retry or _WAKE_UUID_RE.fullmatch(args.retry):
            validate_notify_state(root, paths["state"])
    except ValueError as exc:
        ap.error(str(exc))
    if args.retry:
        if args.status or args.dry_run:
            ap.error("--retry cannot be combined with --status or --dry-run")
        paths["state"].mkdir(mode=0o700, parents=True, exist_ok=True)
        if paths["state"].stat().st_mode & 0o777 != 0o700:
            paths["state"].chmod(0o700)
        lock_fd = os.open(paths["state"] / "lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            os.fchmod(lock_fd, 0o600)
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                log("notifier state is busy; retry after the active cycle finishes")
                return 1
            path = paths["state"] / "state.json"
            state = load_state(path)
            rec = state["failures"].get(args.retry)
            if not rec or rec["status"] not in ("uncertain", "exhausted"):
                ap.error("no stopped notification matches this ID")
            del state["failures"][args.retry]
            _atomic_write(path, json.dumps(state, sort_keys=True) + "\n")
            if _WAKE_UUID_RE.fullmatch(args.retry):
                mark_notify_wake_rearmed(root / "dispatch.sqlite3", args.retry)
        finally:
            os.close(lock_fd)
        return 0
    if args.status:
        state = load_state(paths["state"] / "state.json")
        now = time.time()
        unread, _, _ = scan(paths["inbox"], new_state(), cfg, now)
        layout = _layout_for_paths(paths, cfg)
        classifier = build_codex_classifier(layout)
        decision = plan(
            unread,
            state,
            cfg,
            now,
            inbox=paths["inbox"],
            codex_classifier=classifier,
            codex_policy=resolve_codex_policy(layout),
        )
        boxes = sorted(
            f"{r.name}:{b.name}" for r in paths["inbox"].iterdir() if r.is_dir() for b in r.iterdir() if b.is_dir()
        ) if paths["inbox"].is_dir() else []
        counts: dict[str, int] = {}
        for m in unread:
            counts[m["to"]] = counts.get(m["to"], 0) + 1
        grok_due = sum(len(batch) for addr, batch in decision["by_to"].items() if addr.startswith("grok:"))
        print(json.dumps({"addresses": boxes, "unread": counts, "initialized": state["initialized"],
                          "webhook_configured": bool(cfg["webhook_url"]), "grok_due": grok_due,
                          "excluded_by_grok_names": decision["excluded_by_grok_names"],
                          "excluded_by_active_events": decision["excluded_by_active_events"],
                          "excluded_by_codex_guard": decision["excluded_by_codex_guard"],
                          "failures": state["failures"], "tracked": len(state["notified"]), "done": len(state["done"])}, indent=1))
        return 0
    summary = run_cycle(paths, cfg, Effects(cfg), dry_run=args.dry_run)
    if summary["busy"]:
        return 0
    if args.dry_run or summary["notified"] or summary["reminded"] or summary["seeded"]:
        log(f"cycle: notified={summary['notified']} reminded={summary['reminded']} seeded={summary['seeded']} first_run={summary.get('first_run')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
