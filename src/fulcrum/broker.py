"""Local conversation broker. The shared Linux account remains a trust boundary."""

import argparse
import collections
import json
import os
import re
import secrets
import socket
import socketserver
import sqlite3
import struct
import sys
import threading
import time
import uuid

from typing import Any

from fulcrum.broker_events import BrokerEventsBridge
from fulcrum.codex_host import build_codex_classifier, resolve_codex_policy
from fulcrum.core.identity import _classify_process, _proc_info_linux
from fulcrum.core.inbox import _write_envelope
from fulcrum.storage import ensure_private_dir, write_private_text
from fulcrum.bus import (
    MEWIE,
    SESSION_UUID,
    Bus,
    StorageLayout,
    _require_cryptography,
    broker_wake_target,
    canonical,
    encode,
    parse_address,
    reply_id,
    verify_delivery,
)
from fulcrum.wake import WakeQueue

InvalidSignature: type[BaseException]
Ed25519PublicKey: Any
try:
    from cryptography.exceptions import InvalidSignature as _CryptoInvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey as _CryptoEd25519PublicKey

    InvalidSignature = _CryptoInvalidSignature
    Ed25519PublicKey = _CryptoEd25519PublicKey
except ModuleNotFoundError:
    InvalidSignature = Exception
    Ed25519PublicKey = None

MAX = 65536


def receive(stream):
    line = stream.readline(MAX + 1)
    if not line.endswith(b"\n") or len(line) > MAX:
        raise ValueError("Bad packet")
    return json.loads(line)


def request(bus, address, command):
    try:
        return _request_once(bus, address, command)
    except ValueError as exc:
        if command["action"] != "read" or str(exc) != "Bad packet":
            raise
    # A read has no effect to replay. A send or acknowledgment may already have committed.
    return _request_once(bus, address, command)


def _request_once(bus, address, command):
    _require_cryptography()
    key = bus.authenticate(address)
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(45)
        sock.connect(str(bus.root / "broker.sock"))
        with sock.makefile("rb") as reader:
            challenge = receive(reader)["challenge"]
            data = dict(address=address, command=command, challenge=challenge)
            sock.sendall(encode([data, key.sign(encode(data)).hex()]) + b"\n")
            raw = reader.readline(8388608 + 1)
            if len(raw) > 8388608:
                raise ValueError("Broker response exceeded 8 MiB frame limit")
            if not raw.endswith(b"\n"):
                raise ValueError("Bad packet")
            response = json.loads(raw)
            if "error" in response:
                raise ValueError(response["error"])
            return response["result"]


def runtime_of(pid):
    seen = set()
    for _ in range(24):
        if pid is None or pid <= 1 or pid in seen:
            break
        seen.add(pid)
        ppid, comm, cmdline = _proc_info_linux(pid)
        rt, _ = _classify_process(comm, cmdline)
        if rt in {"codex", "grok", "agy"}:
            return rt
        pid = ppid
    raise ValueError("No supported runtime found. Use a direct bot shell.")


def verify(peers, runtime, challenge, packet):
    _require_cryptography()
    data, proof = packet
    addr = canonical(data["address"])
    if data["challenge"] != challenge or addr.split(":")[0] != runtime:
        raise ValueError("Invalid session binding")
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(peers[addr])).verify(
        bytes.fromhex(proof), encode(data)
    )
    return addr, data["command"]


class Router:
    def __init__(self, bus, *, codex_classifier=None, codex_policy=None, remote_submitter_ready=None):
        _require_cryptography()
        self.bus = bus
        self.lock = threading.Lock()
        self.traffic = collections.defaultdict(collections.deque)
        self.state = bus.root / "routing.json"
        self.codex_classifier = codex_classifier
        self.codex_policy = (
            ("strict" if codex_policy not in ("transition_observe", "strict") else codex_policy)
            if codex_policy is not None
            else ("strict" if codex_classifier is not None else resolve_codex_policy(bus.layout))
        )
        self.wakes = WakeQueue(bus, codex_classifier=codex_classifier, codex_policy=self.codex_policy)
        self.events = BrokerEventsBridge(bus, codex_classifier=codex_classifier, codex_policy=self.codex_policy, remote_submitter_ready=remote_submitter_ready)

    def _sync_reply_hop(self, corr, hop, now):
        state = json.loads(self.state.read_text()) if self.state.exists() else {}
        state = {k: v for k, v in state.items() if v["expires"] > now}
        thread = state.get(corr, dict(hop=0, expires=now + 2592000))
        if hop > thread["hop"]:
            thread["hop"] = hop
            thread["expires"] = now + 2592000
            state[corr] = thread
            write_private_text(self.state, json.dumps(state))

    def _dispatch_wake(self, addr, target, corr, result, *, decisions=None):
        if result["notification_policy"] == "wake":
            message_id = result["delivered"][target]
            if decisions is not None and target in decisions:
                decision = decisions[target]
            else:
                try:
                    decision = self.events.resolve_wake_decision(target, message_id)
                except sqlite3.Error:
                    result["notification"] = "events-error"
                    result["wake_status"] = "events-error"
                    return result
            if decision is None:
                result["notification"] = "inbox"
            elif decision.guard_reason in ("durable_no_submitter", "events-handled") or decision.codex_kind == "ambiguous":
                result["notification"] = "inbox"
                result["wake_status"] = decision.guard_reason
            elif decision.codex_kind == "unknown" and decision.guard_reason is not None:
                result["notification"] = "inbox"
                result["wake_status"] = decision.guard_reason
            elif decision.mode == "active":
                result["notification"] = "events-queued"
                result["wake_status"] = "events-active"
            elif decision.guard_reason is not None:
                result["notification"] = "inbox"
                result["wake_status"] = decision.guard_reason
            elif broker_wake_target(target):
                try:
                    status, _ = self.wakes.attempt(
                        target,
                        message_id,
                        _trusted_local=(decision.route == "codex_local" and decision.codex_kind == "local"),
                    )
                except sqlite3.Error:
                    result["notification"] = "events-error"
                    result["wake_status"] = "events-error"
                    return result
                result["notification"] = status if status in {"forwarded", "queue-accepted"} else "inbox"
                result["wake_status"] = status
            else:
                result["notification"] = "inbox"
            print(json.dumps(dict(event="wake_dispatch", sender=addr, to=target, message_id=message_id, correlation=corr, notification=result["notification"])), flush=True)
        return result

    def _validate_external(self, addr, cmd, signer):
        peers = self.bus.peers()
        if addr not in peers:
            raise ValueError("Revoked")
        if signer is None or signer.public != peers[addr]:
            raise ValueError("External identity changed")
        from fulcrum.mewie import validate_command
        validate_command(cmd)
        return peers

    def _route_external_ack(self, addr, cmd, signer):
        with self.lock, self.bus.layout.transaction(self.bus.root), self.bus.layout.transaction(self.bus.layout.inbox_dir):
            peers = self._validate_external(addr, cmd, signer)
            ack_id = cmd["id"]
            if not isinstance(ack_id, str) or not SESSION_UUID.fullmatch(ack_id):
                raise ValueError("No valid message matches")
            rt, sid = parse_address(addr)
            path = self.bus.layout.inbox_dir / rt / sid / f"{ack_id}.json"
            try:
                item = json.loads(path.read_text())
                frame = verify_delivery(item, addr, ack_id, peers)
                if frame["recipient_identity"] != peers[addr] or frame["expires_at_epoch"] <= time.time():
                    raise ValueError("No valid message matches")
            except (FileNotFoundError, KeyError, InvalidSignature, TypeError, ValueError, OSError, OverflowError) as exc:
                raise ValueError("No valid message matches") from exc
            existing = self.bus.acknowledgment(addr, addr, ack_id)
            if existing:
                acked_at = existing["receipt"]["acknowledged_at"]
                if not item.get("acked") or item.get("acked_at") != acked_at:
                    item.update(acked=True, acked_at=acked_at)
                    _write_envelope(path, item)
                self.events.on_ack(addr, ack_id)
                return {"acked": ack_id}
            acknowledged_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            receipt = self.bus.build_ack_receipt(frame, acknowledged_at)

        sig_hex = signer.sign(encode(receipt)).hex()

        with self.lock, self.bus.layout.transaction(self.bus.root), self.bus.layout.transaction(self.bus.layout.inbox_dir):
            peers = self.bus.peers()
            if addr not in peers or peers[addr] != signer.public:
                raise ValueError("Revoked")
            try:
                item = json.loads(path.read_text())
                frame = verify_delivery(item, addr, ack_id, peers)
                if (
                    frame["recipient_identity"] != peers[addr]
                    or frame["expires_at_epoch"] <= time.time()
                    or (frame["from"]["address"], frame["recipient_identity"], frame["correlation_id"])
                    != (receipt["sender"], receipt["recipient_identity"], receipt["correlation_id"])
                ):
                    raise ValueError("No valid message matches")
            except (FileNotFoundError, KeyError, InvalidSignature, TypeError, ValueError, OSError, OverflowError) as exc:
                raise ValueError("No valid message matches") from exc
            existing = self.bus.acknowledgment(addr, addr, ack_id)
            if existing:
                final_at = existing["receipt"]["acknowledged_at"]
            else:
                self.bus.write_ack_receipt(addr, ack_id, receipt, sig_hex)
                final_at = acknowledged_at
            item.update(acked=True, acked_at=final_at)
            _write_envelope(path, item)
            self.events.on_ack(addr, ack_id)
            return {"acked": ack_id}

    def _route_external_send(self, addr, cmd, signer):
        with self.lock, self.bus.layout.transaction(self.bus.root):
            peers = self._validate_external(addr, cmd, signer)
            action = cmd["action"]
            if cmd.get("to") == "all":
                raise ValueError("Direct messages only")
            parent = None
            if action == "reply":
                parent, previous = self.bus.prepare_reply(addr, cmd["id"], cmd["body"], signer=signer)
                target = parent["from"]["address"]
                corr = parent["correlation_id"]
                if previous:
                    self._sync_reply_hop(corr, previous["hop"], time.time())
                    return dict(
                        correlation=corr, delivered={target: previous["message_id"]}, hop=previous["hop"],
                        notification_policy="wake", duplicate=True,
                    )
            else:
                target = canonical(cmd["to"])
                raw_corr = cmd.get("correlation")
                corr = secrets.token_hex(16) if raw_corr is None else raw_corr
            if not isinstance(corr, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", corr):
                raise ValueError("Bad correlation")
            if target not in peers:
                raise ValueError("Unapproved destination")
            now = time.time()
            state = json.loads(self.state.read_text()) if self.state.exists() else {}
            state = {k: v for k, v in state.items() if v["expires"] > now}
            thread = state.get(corr, dict(hop=0, expires=now + 2592000))
            if parent:
                thread["hop"] = max(thread["hop"], parent["hop"])
            if thread["hop"] >= 4:
                raise ValueError("Conversation hop limit")
            window = self.traffic[addr]
            while window and window[0] < now - 60:
                window.popleft()
            if len(window) + 1 > 24:
                raise ValueError("Rate limit")
            ttl = cmd.get("ttl", 604800)
            if type(ttl) is not int or not isinstance(cmd["body"], str) or not cmd["body"].strip() or len(cmd["body"].encode()) > 16384 or not 1 <= ttl <= 2592000:
                raise ValueError("Bad payload")
            mid = reply_id(parent["message_id"]) if parent else str(uuid.uuid4())
            frame = self.bus.build_frame(
                addr, target, target, cmd["body"], corr, ttl, peers,
                now=now, message_id=mid, hop=thread["hop"] + 1, broker_wake=True,
                in_reply_to=parent["message_id"] if parent else None,
            )

        sig_hex = signer.sign(encode(frame)).hex()

        with self.lock, self.bus.layout.transaction(self.bus.root), self.bus.layout.transaction(self.bus.layout.inbox_dir):
            peers = self.bus.peers()
            if addr not in peers or peers[addr] != signer.public:
                raise ValueError("Revoked")
            if target not in peers or peers[target] != frame["recipient_identity"]:
                raise ValueError("Unapproved destination")
            commit_now = time.time()
            if frame["expires_at_epoch"] <= commit_now:
                raise ValueError("Message expired before commit")
            parent_now = None
            if action == "reply":
                parent_now, previous_now = self.bus.prepare_reply(
                    addr, cmd["id"], cmd["body"], signer=signer, _locked=True,
                )
                if previous_now:
                    self._sync_reply_hop(corr, previous_now["hop"], commit_now)
                    return dict(
                        correlation=corr, delivered={target: previous_now["message_id"]}, hop=previous_now["hop"],
                        notification_policy="wake", duplicate=True,
                    )
            state = json.loads(self.state.read_text()) if self.state.exists() else {}
            state = {k: v for k, v in state.items() if v["expires"] > commit_now}
            thread = state.get(corr, dict(hop=0, expires=commit_now + 2592000))
            if parent_now:
                thread["hop"] = max(thread["hop"], parent_now["hop"])
            if thread["hop"] >= 4:
                raise ValueError("Conversation hop limit")
            if frame["hop"] != thread["hop"] + 1:
                raise ValueError("Concurrent conversation update")
            window = self.traffic[addr]
            while window and window[0] < commit_now - 60:
                window.popleft()
            if len(window) + 1 > 24:
                raise ValueError("Rate limit")
            rt, sid = parse_address(target)
            box = self.bus.layout.inbox_dir / rt / sid
            ensure_private_dir(box.parent)
            ensure_private_dir(box)
            env_path = box / (frame["message_id"] + ".json")
            if env_path.exists():
                raise ValueError("Reply already exists")
            _write_envelope(env_path, dict(frame, signature=sig_hex, acked=False, acked_at=None))
            thread["hop"] = frame["hop"]
            thread["expires"] = commit_now + 2592000
            state[corr] = thread
            write_private_text(self.state, json.dumps(state))
            window.append(commit_now)
            result = dict(
                correlation=corr,
                delivered={target: frame["message_id"]},
                notification_policy=frame["notification_policy"],
                hop=frame["hop"],
            )
            decision = self.events.on_delivery(
                addr, target, frame["message_id"], corr, frame["hop"],
                frame["created_at_epoch"], frame["expires_at_epoch"],
                notification_policy=frame["notification_policy"],
                is_reply=(parent is not None), parent_id=(parent["message_id"] if parent else None), body=cmd["body"],
            )
            decisions = {target: decision}
            print(json.dumps(dict(sender=addr, to=target, **result)), flush=True)
        return self._dispatch_wake(addr, target, corr, result, decisions=decisions)

    def route(self, addr, cmd, *, signer=None):
        if isinstance(cmd, dict) and addr == MEWIE and cmd.get("action") in ("ack", "send", "reply"):
            if cmd["action"] == "ack":
                return self._route_external_ack(addr, cmd, signer)
            return self._route_external_send(addr, cmd, signer)
        with self.lock, self.bus.layout.transaction(self.bus.root):
            if addr not in self.bus.peers():
                raise ValueError("Revoked")
            action = cmd["action"]
            if addr == MEWIE:
                if signer is None or signer.public != self.bus.peers()[addr]:
                    raise ValueError("External identity changed")
                from fulcrum.mewie import validate_command
                validate_command(cmd)
                if action == "bind":
                    return dict(bound=addr)
                if cmd.get("to") == "all":
                    raise ValueError("Direct messages only")
            if addr.startswith("grok:"):
                cmd = cmd.copy()
                digest = cmd.pop("binding", "")
                if not re.fullmatch("[0-9a-f]{64}", digest):
                    raise ValueError("Missing conversation binding")
                path = self.bus.root / "grok-bindings.json"
                bindings = json.loads(path.read_text()) if path.exists() else {}
                if action == "bind":
                    if digest not in bindings and addr not in bindings.values():
                        bindings[digest] = addr
                        write_private_text(path, json.dumps(bindings))
                    if bindings.get(digest) != addr:
                        raise ValueError("Conversation already bound or address in use")
                    return dict(bound=addr)
                if bindings.get(digest) != addr:
                    raise ValueError("Unpaired Grok conversation")
            if action == "peers":
                return sorted(self.bus.peers())
            if action == "read":
                if not set(cmd) <= {"action", "history", "limit", "after"}:
                    raise ValueError("Unsupported command or routing override")
                history = cmd.get("history", False)
                if not isinstance(history, bool):
                    raise ValueError("history must be a boolean")
                return self.bus.read(
                    addr,
                    history=history,
                    limit=cmd.get("limit"),
                    after=cmd.get("after"),
                    signer=signer,
                )
            if action == "ack":
                if set(cmd) != {"action", "id"}:
                    raise ValueError("Unsupported command or routing override")
                ack_id = cmd["id"]
                if not isinstance(ack_id, str) or not SESSION_UUID.fullmatch(ack_id):
                    raise ValueError("No valid message matches")
                acked = self.bus.read(addr, ack=ack_id, message_id=ack_id, signer=signer)
                self.events.on_ack(addr, ack_id)
                return acked
            if action == "ack-receipt":
                return self.bus.acknowledgment(addr, canonical(cmd["recipient"]), cmd["id"])
            if action == "wake-retry":
                if cmd.get("confirmed_not_forwarded") is not True:
                    raise ValueError("Confirm the original notification was not forwarded")
                return self.wakes.rearm_locked(addr, cmd["id"])
            if action == "wake-status":
                receipt = self.wakes.state().get(cmd["id"])
                if receipt and addr in (receipt["sender"], receipt["to"]):
                    delivery = self.bus.original_delivery(addr, receipt["to"], cmd["id"])
                    if not delivery or (delivery[0], delivery[2]) != (receipt["sender"], receipt["correlation"]):
                        return None
                    ack = self.bus.acknowledgment(addr, receipt["to"], cmd["id"])
                    return dict(receipt, acknowledged=ack is not None)
                return None
            parent = None
            if action == "reply" and not set(cmd) - {"action", "id", "body", "ttl", "wake"}:
                parent, previous = self.bus.prepare_reply(addr, cmd["id"], cmd["body"], signer=signer)
                target = parent["from"]["address"]
                corr = parent["correlation_id"]
                if previous:
                    self._sync_reply_hop(corr, previous["hop"], time.time())
                    return dict(
                        correlation=corr, delivered={target: previous["message_id"]}, hop=previous["hop"],
                        notification_policy="wake", duplicate=True,
                    )
            elif action == "send" and not set(cmd) - {"action", "to", "body", "correlation", "ttl", "wake"}:
                target = cmd["to"]
                raw_corr = cmd.get("correlation")
                corr = secrets.token_hex(16) if raw_corr is None else raw_corr
            else:
                raise ValueError("Unsupported command or routing override")
            if not isinstance(corr, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,128}", corr):
                raise ValueError("Bad correlation")
            requested_wake = cmd.get("wake")
            if requested_wake is not None and type(requested_wake) is not bool:
                raise ValueError("Invalid wake preference")
            now = time.time()
            state = json.loads(self.state.read_text()) if self.state.exists() else {}
            state = {k: v for k, v in state.items() if v["expires"] > now}
            thread = state.get(corr, dict(hop=0, expires=now + 2592000))
            if parent:
                thread["hop"] = max(thread["hop"], parent["hop"])
            if thread["hop"] >= 4:
                raise ValueError("Conversation hop limit")
            # A queue-only broadcast can consume the entire window, even in large directories.
            capacity = 24
            count = min(capacity, max(1, len(self.bus.peers()) - 1)) if target == "all" else 1
            window = self.traffic[addr]
            while window and window[0] < now - 60:
                window.popleft()
            if len(window) + count > capacity:
                raise ValueError("Rate limit")
            ttl = cmd.get("ttl", 604800)
            if type(ttl) is not int or not isinstance(cmd["body"], str):
                raise ValueError("Bad payload")
            # Older clients send wake=False even when the user omitted the flag.
            result = self.bus.send(
                addr, target, cmd["body"], corr, ttl, hop=thread["hop"] + 1, broker_wake=True,
                in_reply_to=parent["message_id"] if parent else None, signer=signer,
            )
            thread["hop"] += 1
            thread["expires"] = now + 2592000
            state[corr] = thread

            write_private_text(self.state, json.dumps(state))
            window.extend([now] * count)
            result["hop"] = thread["hop"]
            decisions = {}
            for rec, mid in result["delivered"].items():
                decisions[rec] = self.events.on_delivery(
                    addr, rec, mid, corr, result["hop"], now, now + ttl,
                    notification_policy=result["notification_policy"],
                    is_reply=(parent is not None), parent_id=(parent["message_id"] if parent else None), body=cmd["body"],
                )
            print(json.dumps(dict(sender=addr, to=target, **result)), flush=True)
        return self._dispatch_wake(addr, target, corr, result, decisions=decisions)


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(5)
        try:
            pid, uid, _ = struct.unpack(
                "3i",
                self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12),
            )
            if uid != os.getuid():
                return
            nonce = secrets.token_hex(32)
            self.wfile.write(encode(dict(challenge=nonce)) + b"\n")
            packet = receive(self.rfile)
            router = self.server.router
            addr, cmd = verify(router.bus.peers(), runtime_of(pid), nonce, packet)
            reply = dict(result=router.route(addr, cmd))
        except (KeyError, InvalidSignature, TypeError, AttributeError, IndexError):
            reply = {"error": "Authentication or request rejected"}
        except sqlite3.Error:
            reply = {"error": "Dispatch state unavailable"}
        except ValueError as exc:
            reply = {"error": str(exc)[:140]}
        except OSError:
            return
        try:
            self.wfile.write(encode(reply) + b"\n")
        except OSError:
            pass


class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    _require_cryptography()
    os.umask(0o077)
    bus = Bus(StorageLayout.resolve())
    socket_path = bus.root / "broker.sock"
    if socket_path.is_socket():
        with socket.socket(socket.AF_UNIX) as probe:
            try:
                probe.connect(str(socket_path))
            except ConnectionRefusedError:
                socket_path.unlink()
            else:
                sys.exit("Already running")
    with Server(str(socket_path), Handler) as server:
        classifier = build_codex_classifier(bus.layout)
        server.router = Router(bus, codex_classifier=classifier, codex_policy=resolve_codex_policy(bus.layout))
        stop = threading.Event()
        worker = threading.Thread(target=server.router.wakes.run, args=(stop,), daemon=True)
        from fulcrum.mewie import SOCKET as MEWIE_SOCKET, start_listener
        extra = None
        if os.getenv("FULCRUM_MEWIE") == "1":
            try:
                extra = start_listener(server.router)
            except (OSError, KeyError, ValueError):
                print("Mewie listener unavailable. Check runtime permissions.", file=sys.stderr, flush=True)
        worker.start()
        try:
            server.serve_forever()
        finally:
            stop.set()
            server.router.events.close()
            if extra:
                extra.shutdown()
                extra.server_close()
                try:
                    MEWIE_SOCKET.unlink(missing_ok=True)
                except OSError:
                    pass


if __name__ == "__main__":
    main()
