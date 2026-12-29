"""Out-of-process Fulcrum v0.3.0 event dispatch worker with live route adapters."""

from __future__ import annotations

import argparse
import fcntl
import os
import signal
import socket
import sys
import threading
from pathlib import Path
from typing import Any

from fulcrum.broker_events import EVENTS_WAKE_SOCKET, recover_signed_inbox
from fulcrum.codex_cutover import validate_canonical_bus_db
from fulcrum.codex_host import build_codex_classifier, resolve_codex_policy
from fulcrum.events import EventDispatcher, run_cli_events
from fulcrum.events_adapters import (
    AdapterResult,
    AgyCliAdapter,
    AgyGuiAdapter,
    CodexDesktopAdapter,
    CodexRemoteAdapter,
    DispatchTarget,
    GrokWebhookAdapter,
    MewieAdapter,
    RouteAdapter,
)
from fulcrum.notify import load_config
from fulcrum.notify_verify import canonical_bus_root
from fulcrum.storage import StorageLayout, ensure_private_dir


def _map_agy_outcome(raw: str) -> AdapterResult:
    if raw == "forwarded":
        return AdapterResult(outcome="accepted", reason="agy_forwarded")
    if raw in ("unavailable", "unconfigured"):
        return AdapterResult(outcome="pre_send_failed", reason=raw)
    if raw == "uncertain":
        return AdapterResult(outcome="ambiguous_outcome", reason="agy_uncertain")
    return AdapterResult(outcome="refused", reason=raw)


def _map_codex_outcome(result: Any) -> AdapterResult:
    if not isinstance(result, dict):
        return AdapterResult(outcome="unavailable", reason=str(result or "codex_unavailable"))
    status = str(result.get("status") or "codex_unknown")
    if status == "queue-accepted":
        return AdapterResult(outcome="accepted", reason="codex_queue_accepted")
    if status == "timeout":
        return AdapterResult(outcome="ambiguous_outcome", reason="codex_timeout")
    if status in ("queue-rejected", "session-unresolved"):
        return AdapterResult(outcome="refused", reason=status)
    return AdapterResult(outcome="unavailable", reason=status)


def build_live_adapters(
    layout: StorageLayout,
    *,
    notify_cfg: dict[str, Any] | None = None,
) -> dict[str, RouteAdapter]:
    """Wire route adapters to live local/configured Fulcrum transports."""
    from fulcrum.wake import dispatch_antigravity, dispatch_codex

    cfg = notify_cfg if notify_cfg is not None else load_config(layout.config_dir / "notify.json")
    codex_lock = threading.Lock()

    def _agy_socket_ready() -> bool:
        raw = os.environ.get("FULCRUM_AGY_SOCKET", "").strip()
        if not raw:
            return False
        try:
            return Path(raw).expanduser().is_socket()
        except OSError:
            return False

    def _agy_forward(item: DispatchTarget) -> AdapterResult:
        return _map_agy_outcome(
            dispatch_antigravity(item.recipient, item.sender, item.message_id, gemini_root=layout.home / ".gemini")
        )

    def _agy_cli_forward(ep: str, item: DispatchTarget) -> AdapterResult:
        return _map_agy_outcome(
            dispatch_antigravity(item.recipient, item.sender, item.message_id, explicit_endpoint=ep)
        )

    def _codex_submit(item: DispatchTarget) -> AdapterResult:
        if not codex_lock.acquire(blocking=False):
            return AdapterResult(outcome="unavailable", reason="launcher-busy")
        try:
            return _map_codex_outcome(dispatch_codex(item.recipient, item.sender, item.message_id))
        finally:
            codex_lock.release()

    def _codex_local_ready() -> bool:
        raw_bin = os.environ.get("FULCRUM_CODEX_BIN", "").strip()
        codex_bin = Path(raw_bin or (layout.home / ".local" / "bin" / "codex")).expanduser()
        try:
            if not (codex_bin.is_file() and os.access(codex_bin, os.X_OK)):
                return False
        except OSError:
            return False
        sock_raw = os.environ.get("FULCRUM_CODEX_SOCKET", "").strip()
        if os.environ.get("FULCRUM_CODEX_RESUME") == "1" and not sock_raw:
            return False
        if sock_raw:
            sock_path = Path(sock_raw).expanduser()
            try:
                if not sock_path.is_absolute() or not sock_path.is_socket():
                    return False
            except OSError:
                return False
        return True

    def _agy_cli_ready() -> bool:
        if not cli_ep:
            return False
        gui_raw = os.environ.get("FULCRUM_AGY_SOCKET", "").strip()
        try:
            ep_path = Path(cli_ep).expanduser()
            if not ep_path.is_absolute() or not ep_path.is_socket():
                return False
            if gui_raw and ep_path.resolve() == Path(gui_raw).expanduser().resolve():
                return False
            return True
        except (OSError, RuntimeError):
            return False

    cli_ep = os.environ.get("FULCRUM_AGY_CLI_SOCKET", "").strip() or None
    remote_ep = os.environ.get("FULCRUM_CODEX_REMOTE_ENDPOINT", "").strip() or None
    mewie_sock = Path(os.environ.get("FULCRUM_MEWIE_SOCKET", "/run/fulcrum/mewie.sock")).expanduser()

    return {
        "agy_gui": AgyGuiAdapter(socket_exists=_agy_socket_ready, forwarder=_agy_forward),
        "agy_cli": AgyCliAdapter(
            cli_endpoint=cli_ep,
            sender=_agy_cli_forward if cli_ep else None,
            endpoint_ready=_agy_cli_ready,
        ),
        "codex_local": CodexDesktopAdapter(submitter=_codex_submit, transport_ready=_codex_local_ready),
        "codex_remote": CodexRemoteAdapter(authorized_endpoint=remote_ep),
        "grok": GrokWebhookAdapter.from_notify_config(cfg, secret_dir=layout.config_dir, max_batch=8),
        "muse_mewie": MewieAdapter(socket_path=mewie_sock, reader_active=None),
    }


def _open_wake_dgram_socket(sock_path: Path) -> socket.socket:
    ensure_private_dir(sock_path.parent)
    if sock_path.is_socket() or sock_path.exists() or sock_path.is_symlink():
        sock_path.unlink()
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    prev_umask = os.umask(0o077)
    try:
        sock.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        sock.setblocking(False)
        return sock
    except Exception:
        sock.close()
        raise
    finally:
        os.umask(prev_umask)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fulcrum-events",
        description="Run the out-of-process Fulcrum event-driven dispatch worker.",
    )
    parser.add_argument("--once", action="store_true", help="Reconcile inbox and execute one dispatch cycle.")
    parser.add_argument("--status", action="store_true", help="Print read-only dispatch metrics and exit.")
    parser.add_argument("--db", default=None, help="Optional dispatch SQLite DB path.")
    parser.add_argument("--config", type=Path, default=None, help="Optional notify.json path.")
    parser.add_argument("--safety-interval", type=float, default=15.0, help="Reconciliation interval in seconds.")
    args = parser.parse_args(argv)

    layout = StorageLayout.resolve()
    if args.status:
        return run_cli_events("dispatch-metrics", layout, db_path=args.db)

    from fulcrum.bus import Bus

    bus = Bus(layout)
    db_path = Path(args.db) if args.db else (bus.root / "dispatch.sqlite3")
    cfg_path = args.config if args.config is not None else (layout.config_dir / "notify.json")
    cfg = load_config(cfg_path)
    try:
        root = canonical_bus_root(layout.inbox_dir, cfg)
        db_path = validate_canonical_bus_db(root, db_path)
    except ValueError as exc:
        print(f"fulcrum-events: {exc}", file=sys.stderr, flush=True)
        return 2
    adapters = build_live_adapters(layout, notify_cfg=cfg)

    lock_path = bus.root / "events-worker.lock"
    ensure_private_dir(bus.root)
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    wake_sock: socket.socket | None = None
    disp: EventDispatcher | None = None
    stop = threading.Event()

    def _on_signal(_signum: int, _frame: Any) -> None:
        stop.set()
        if disp is not None:
            disp.signal_wake()

    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        wake_path = bus.root / EVENTS_WAKE_SOCKET
        wake_sock = _open_wake_dgram_socket(wake_path)
        disp = EventDispatcher(
            db_path,
            adapters=adapters,
            is_revoked=lambda addr: addr in bus.revoked_addresses(),
            safety_reconcile_s=max(0.5, float(args.safety_interval)),
            legacy_inbox_dir=layout.inbox_dir,
            extra_wake_fd=wake_sock.fileno(),
            codex_classifier=build_codex_classifier(layout),
            codex_policy=resolve_codex_policy(layout),
        )
        old_int = signal.signal(signal.SIGINT, _on_signal)
        old_term = signal.signal(signal.SIGTERM, _on_signal)
        try:
            skip_cache: dict[str, Any] = {}
            while not stop.is_set():
                recover_signed_inbox(bus, disp, skip_cache=skip_cache)
                while not stop.is_set() and disp.run_once(worker_id=f"events-{os.getpid()}", max_batch=64) > 0:
                    pass
                if args.once or stop.is_set():
                    return 0
                disp.wait_for_work()
            return 0
        finally:
            signal.signal(signal.SIGINT, old_int)
            signal.signal(signal.SIGTERM, old_term)
    finally:
        if disp is not None:
            disp.close()
        if wake_sock is not None:
            wake_sock.close()
            try:
                (bus.root / EVENTS_WAKE_SOCKET).unlink(missing_ok=True)
            except OSError:
                pass
        os.close(lock_fd)


if __name__ == "__main__":
    raise SystemExit(main())
