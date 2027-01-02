"""Out-of-process optional triage daemon and control CLI for Fulcrum v0.4.0."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import select
import signal
import socket
import struct
import threading
from pathlib import Path
from typing import Any

from fulcrum.storage import StorageLayout, ensure_private_dir
from fulcrum.triage import RuleTriageBackend, TriageBackend, TriageItem, TriageManager, TriageMode, _coerce_finite_float
from fulcrum.triage_arc import ArcTriageBackend, LoopbackArcClient

TRIAGE_CTL_SOCKET = "triage-ctl.sock"
TRIAGE_FEED_SOCKET = "triage-feed.sock"
_MAX_CTL_BYTES = 16384
_MAX_FEED_BYTES = 8192
_ALLOWED_FEED_KEYS = frozenset(
    {
        "message_id",
        "correlation_id",
        "sender",
        "recipient",
        "body",
        "created_at_epoch",
        "expires_at_epoch",
        "hop",
        "awaiting_reply",
    }
)


def _bind_unix_socket(sock_path: Path, sock_type: int, *, rcvbuf: int = 0) -> socket.socket:
    ensure_private_dir(sock_path.parent)
    if sock_path.is_socket() or sock_path.exists() or sock_path.is_symlink():
        sock_path.unlink()
    sock = socket.socket(socket.AF_UNIX, sock_type)
    prev_umask = os.umask(0o077)
    try:
        if rcvbuf > 0:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        sock.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        sock.setblocking(False)
        return sock
    except Exception:
        sock.close()
        raise
    finally:
        os.umask(prev_umask)


def _parse_feed_item(raw: bytes) -> TriageItem | None:
    if not raw or len(raw) > _MAX_FEED_BYTES:
        return None
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    if not isinstance(data, dict) or not set(data.keys()) <= _ALLOWED_FEED_KEYS:
        return None
    if not _ALLOWED_FEED_KEYS <= set(data.keys()):
        return None
    mid = data["message_id"]
    corr = data["correlation_id"]
    sender = data["sender"]
    rec = data["recipient"]
    body = data["body"]
    created = data["created_at_epoch"]
    expires = data["expires_at_epoch"]
    hop = data["hop"]
    awaiting = data["awaiting_reply"]
    if not all(isinstance(v, str) for v in (mid, corr, sender, rec, body)):
        return None
    if isinstance(hop, bool) or not isinstance(hop, int) or not isinstance(awaiting, bool):
        return None
    if not isinstance(created, (int, float)) or not isinstance(expires, (int, float)):
        return None
    try:
        created_f = _coerce_finite_float(created, "created_at_epoch")
        expires_f = _coerce_finite_float(expires, "expires_at_epoch")
    except ValueError:
        return None
    if not mid.strip() or len(mid) > 128 or len(corr) > 128 or len(sender) > 128 or len(rec) > 128:
        return None
    return TriageItem(
        message_id=mid.strip(),
        correlation_id=corr.strip(),
        sender=sender,
        recipient=rec,
        body=body[:2048],
        created_at_epoch=created_f,
        expires_at_epoch=expires_f,
        hop=hop,
        awaiting_reply=awaiting,
    )


class TriageDaemon:
    """Isolated out-of-process triage daemon listening on AF_UNIX sockets only."""

    def __init__(
        self,
        bus_root: Path,
        *,
        backend: TriageBackend | None = None,
        initial_mode: TriageMode = "off",
        max_queue: int = 256,
        poll_interval_s: float = 1.0,
    ) -> None:
        self.bus_root = bus_root
        is_arc = isinstance(backend, ArcTriageBackend)
        self.manager = TriageManager(
            backend or RuleTriageBackend(),
            mode=initial_mode,
            max_queue=max(512, max_queue) if is_arc else max_queue,
            coalesce_s=0.25 if is_arc else 0.0,
            inter_batch_s=0.15 if is_arc else 0.0,
        )
        self.poll_interval_s = max(0.01, float(poll_interval_s))
        self.ctl_path = bus_root / TRIAGE_CTL_SOCKET
        self.feed_path = bus_root / TRIAGE_FEED_SOCKET
        self._closed = False
        self._ctl_sock: socket.socket | None = None
        self._feed_sock: socket.socket | None = None
        self._wake_r: int = -1
        self._wake_w: int = -1
        try:
            self._wake_r, self._wake_w = os.pipe()
            os.set_blocking(self._wake_r, False)
            os.set_blocking(self._wake_w, False)
            self._ctl_sock = _bind_unix_socket(self.ctl_path, socket.SOCK_STREAM)
            self._ctl_sock.listen(16)
            if initial_mode != "off":
                self._feed_sock = _bind_unix_socket(self.feed_path, socket.SOCK_DGRAM, rcvbuf=262144)
            else:
                self.feed_path.unlink(missing_ok=True)
            self.manager.start()
        except Exception:
            self.close()
            raise

    def signal_wake(self) -> None:
        """Wake the blocking select() loop immediately (safe from signal handlers)."""
        fd = self._wake_w
        if fd < 0:
            return
        try:
            os.write(fd, b"\x01")
        except (BlockingIOError, OSError):
            pass

    def _sync_feed_socket(self, mode: TriageMode) -> None:
        if mode == "off":
            if self._feed_sock is not None:
                try:
                    self._feed_sock.close()
                except OSError:
                    pass
                self._feed_sock = None
            try:
                self.feed_path.unlink(missing_ok=True)
            except OSError:
                pass
        elif self._feed_sock is None:
            self._feed_sock = _bind_unix_socket(self.feed_path, socket.SOCK_DGRAM, rcvbuf=262144)

    def _handle_ctl(self, conn: socket.socket) -> None:
        conn.settimeout(2.0)
        try:
            if hasattr(socket, "SO_PEERCRED"):
                uid = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
                if uid != os.getuid():
                    return
            buf = b""
            while b"\n" not in buf and len(buf) <= _MAX_CTL_BYTES:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                buf += chunk
            if not buf or len(buf) > _MAX_CTL_BYTES:
                resp: dict[str, Any] = {"ok": False, "error": "invalid_request"}
            else:
                req = json.loads(buf.split(b"\n", 1)[0].decode("utf-8"))
                cmd = req.get("cmd") if isinstance(req, dict) else None
                if cmd == "status":
                    resp = {"ok": True, "running": True, **self.manager.status()}
                elif cmd == "set-mode":
                    new_mode = req.get("mode")
                    if new_mode not in ("off", "observe", "suggest"):
                        resp = {"ok": False, "error": "invalid_mode"}
                    else:
                        self.manager.set_mode(new_mode)
                        self._sync_feed_socket(new_mode)
                        resp = {"ok": True, "running": True, **self.manager.status()}
                elif cmd == "suggestions":
                    resp = {
                        "ok": True,
                        "running": True,
                        "mode": self.manager.mode(),
                        "suggestions": [r.__dict__ for r in self.manager.suggestions()],
                    }
                else:
                    resp = {"ok": False, "error": "unknown_command"}
            conn.sendall(json.dumps(resp, separators=(",", ":")).encode("utf-8") + b"\n")
        except (OSError, ValueError, TypeError, struct.error):
            return
        finally:
            conn.close()

    def step(self, *, timeout_s: float | None = None) -> int:
        """Accept control commands, ingest buffered feed datagrams, and process one batch."""
        assert self._ctl_sock is not None
        watch: list[Any] = [self._ctl_sock]
        if self._feed_sock is not None:
            watch.append(self._feed_sock)
        if self._wake_r >= 0:
            watch.append(self._wake_r)
        rlist, _, _ = select.select(watch, [], [], self.poll_interval_s if timeout_s is None else timeout_s)
        if self._wake_r >= 0 and self._wake_r in rlist:
            while True:
                try:
                    data = os.read(self._wake_r, 64)
                    if not data:
                        break
                except (BlockingIOError, OSError):
                    break
        if self._ctl_sock in rlist:
            while True:
                try:
                    conn, _ = self._ctl_sock.accept()
                except BlockingIOError:
                    break
                self._handle_ctl(conn)
        ingested = 0
        if self._feed_sock is not None and self._feed_sock in rlist:
            for _ in range(128):
                try:
                    raw = self._feed_sock.recv(_MAX_FEED_BYTES + 1)
                except BlockingIOError:
                    break
                except OSError:
                    break
                item = _parse_feed_item(raw)
                if item is not None and self.manager.submit(item):
                    ingested += 1
        return ingested

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._sync_feed_socket("off")
        self.manager.stop()
        if self._ctl_sock is not None:
            try:
                self._ctl_sock.close()
            except OSError:
                pass
            self._ctl_sock = None
        try:
            self.ctl_path.unlink(missing_ok=True)
        except OSError:
            pass
        for attr in ("_wake_r", "_wake_w"):
            fd = getattr(self, attr, -1)
            if fd >= 0:
                setattr(self, attr, -1)
                try:
                    os.close(fd)
                except OSError:
                    pass


def query_triage_ctl(bus_root: Path, req: dict[str, Any], *, timeout_s: float = 5.0) -> dict[str, Any]:
    """Query the local out-of-process triage daemon over AF_UNIX stream socket (fail closed)."""
    sock_path = bus_root / TRIAGE_CTL_SOCKET
    if not sock_path.is_socket():
        return {"ok": False, "running": False, "mode": "off", "error": "daemon_not_running"}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_s)
        try:
            sock.connect(str(sock_path))
            sock.sendall(json.dumps(req, separators=(",", ":")).encode("utf-8") + b"\n")
            data = b""
            while b"\n" not in data and len(data) <= 1048576:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                data += chunk
            if not data:
                return {"ok": False, "running": False, "mode": "off", "error": "empty_response"}
            out = json.loads(data.split(b"\n", 1)[0].decode("utf-8"))
            if isinstance(out, dict):
                return out
        except (OSError, ValueError):
            return {"ok": False, "running": False, "mode": "off", "error": "daemon_unreachable"}
    return {"ok": False, "running": False, "mode": "off", "error": "invalid_response"}


def register_triage_parser(subparsers: Any) -> None:
    """Register `fulcrum triage` control subcommands."""
    p_tr = subparsers.add_parser("triage", help="Inspect and control optional out-of-process v0.4.0 local triage.")
    tr_sub = p_tr.add_subparsers(dest="triage_cmd", required=True)
    for name in ("status", "suggestions"):
        sp = tr_sub.add_parser(name)
        sp.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_set = tr_sub.add_parser("set-mode", help="Hot-switch triage mode (off|observe|suggest) without restarting broker.")
    p_set.add_argument("mode", choices=("off", "observe", "suggest"))
    p_set.add_argument("--json", action="store_true", help="Emit JSON output.")


def cli_triage(args: argparse.Namespace, layout: StorageLayout) -> int:
    """Handle `fulcrum triage status|set-mode|suggestions`."""
    bus_root = layout.state_dir / "bus-v1"
    cmd = args.triage_cmd
    if cmd == "status":
        res = query_triage_ctl(bus_root, {"cmd": "status"})
        if not res.get("running"):
            res = {
                "ok": True,
                "running": False,
                "mode": "off",
                "backend": "inactive",
                "queued": 0,
                "processed": 0,
                "dropped_overflow": 0,
                "empty_queue_calls": 0,
                "breaker_open": False,
                "consecutive_failures": 0,
                "persisted_text_bytes": 0,
                "persisted_vector_bytes": 0,
            }
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    if cmd == "set-mode":
        res = query_triage_ctl(bus_root, {"cmd": "set-mode", "mode": args.mode})
        if not res.get("running") and args.mode == "off":
            out = {"ok": True, "running": False, "mode": "off"}
            print(json.dumps(out, indent=2, sort_keys=True))
            return 0
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0 if res.get("ok") else 1
    if cmd == "suggestions":
        res = query_triage_ctl(bus_root, {"cmd": "suggestions"})
        if not res.get("running"):
            res = {"ok": True, "running": False, "mode": "off", "suggestions": []}
        print(json.dumps(res, indent=2, sort_keys=True))
        return 0
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fulcrum-triage",
        description="Run the isolated optional Fulcrum v0.4.0 local triage worker.",
    )
    parser.add_argument("--mode", choices=("off", "observe", "suggest"), default="off")
    parser.add_argument("--backend", choices=("rules", "arc"), default="rules")
    parser.add_argument("--once", action="store_true", help="Run one control/ingest pass and exit.")
    parser.add_argument("--rerank-threshold", type=float, default=0.02281)
    parser.add_argument("--similarity-threshold", type=float, default=0.78)
    args = parser.parse_args(argv)
    rerank_t = _coerce_finite_float(args.rerank_threshold, "rerank_threshold")
    sim_t = _coerce_finite_float(args.similarity_threshold, "similarity_threshold")
    if not (0.0 < rerank_t <= 1.0) or not (0.0 < sim_t <= 1.0):
        raise ValueError("Thresholds must fall within (0.0, 1.0]")

    try:
        os.nice(10)
    except OSError:
        pass
    layout = StorageLayout.resolve()
    bus_root = layout.state_dir / "bus-v1"
    ensure_private_dir(bus_root)
    lock_fd = os.open(bus_root / "triage-worker.lock", os.O_CREAT | os.O_RDWR, 0o600)
    backend: TriageBackend = (
        ArcTriageBackend(
            LoopbackArcClient(),
            rerank_threshold=rerank_t,
            similarity_threshold=sim_t,
        )
        if args.backend == "arc"
        else RuleTriageBackend()
    )
    daemon: TriageDaemon | None = None
    stop = threading.Event()

    def _on_sig(_signum: int, _frame: Any) -> None:
        stop.set()
        if daemon is not None:
            daemon.signal_wake()

    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return 0
        daemon = TriageDaemon(bus_root, backend=backend, initial_mode=args.mode)
        old_int = signal.signal(signal.SIGINT, _on_sig)
        old_term = signal.signal(signal.SIGTERM, _on_sig)
        try:
            daemon.step(timeout_s=0.0 if args.once else None)
            if args.once:
                return 0
            while not stop.is_set():
                daemon.step()
            return 0
        finally:
            signal.signal(signal.SIGINT, old_int)
            signal.signal(signal.SIGTERM, old_term)
    finally:
        if daemon is not None:
            daemon.close()
        os.close(lock_fd)


if __name__ == "__main__":
    raise SystemExit(main())
