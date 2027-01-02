"""Local authenticated conversations over Fulcrum inboxes. Trust boundary: OS user."""

import argparse
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
import uuid

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )
    _CRYPTO_AVAILABLE = True
except ModuleNotFoundError:
    InvalidSignature = Exception
    Ed25519PrivateKey = None
    Ed25519PublicKey = None
    _CRYPTO_AVAILABLE = False

from fulcrum.core.identity import detect_runtime, parse_address
from fulcrum.core.inbox import _write_envelope
from fulcrum.desktop import desktop_instance, pending_start
from fulcrum.storage import StorageLayout, ensure_private_dir, write_private_text


def _require_cryptography():
    if not _CRYPTO_AVAILABLE:
        raise SystemExit("Install fulcrum-agents[bus] (cryptography>=40) to use the signed bus.")


MEWIE = "muse:mewie"


def canonical(address):
    result = ":".join(parse_address(address))
    if result != address or result.startswith("human:"):
        raise ValueError("Use a canonical bot address")
    if result.startswith("muse:") and result != MEWIE:
        raise ValueError("Unknown Muse address")
    return result


def encode(data):
    return json.dumps(
        data, sort_keys=True, separators=(",", ":"), allow_nan=False
    ).encode()


def verify_delivery(item, recipient, message_id, peers):
    """Validate the immutable envelope, independent of expiry and current recipient access."""
    _require_cryptography()
    if not isinstance(item, dict) or item.get("type") != "bus.v1":
        raise ValueError("Unexpected envelope type")
    frame = {k: v for k, v in item.items() if k not in ("signature", "acked", "acked_at")}
    if frame["to"] != recipient or frame["message_id"] != message_id:
        raise ValueError("Mismatched delivery")
    public = peers[frame["from"]["address"]]
    Ed25519PublicKey.from_public_bytes(bytes.fromhex(public)).verify(
        bytes.fromhex(item["signature"]), encode(frame)
    )
    return frame


def identify(identity, requested):
    if identity.verified and identity.address:
        if requested and requested != identity.address:
            raise ValueError("Session mismatch")
        return canonical(identity.address)
    if (
        identity.shared_host
        and identity.address
        and (not requested or requested == identity.address)
    ):
        return canonical(identity.address)
    raise ValueError("Missing runtime identity or shared host address")


START_EVENTS = {
    "codex": ("hook_event_name", "session_id"),
    "agy": ("hookEventName", "conversationId"),
}
SESSION_UUID = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}")


def reply_id(request_id):
    return str(uuid.uuid5(uuid.UUID(request_id), "fulcrum.bus.reply.v1"))


def notification_policy(sender, target):
    """Only direct messages between distinct peers request a wake."""
    return "queue" if target in ("all", sender) else "wake"


def broker_wake_target(address):
    runtime, _, session = address.partition(":")
    return runtime in {"agy", "codex"} and bool(SESSION_UUID.fullmatch(session))


def codex_rollout_matches(pid, session):
    """Check kernel metadata only. Never open the transcript or accept a name from the hook."""
    if not sys.platform.startswith("linux") or not isinstance(pid, int) or pid <= 1:
        return False
    process = Path("/proc") / str(pid)
    try:
        executable = (Path.home() / ".local/bin/codex").resolve(strict=True)
        if (process / "exe").resolve(strict=True) != executable or process.stat().st_uid != os.getuid():
            return False
        root = (Path.home() / ".codex/sessions").resolve(strict=True)
        return single_open_rollout(process / "fd", root, session)
    except (OSError, RuntimeError):
        return False


def single_open_rollout(descriptors, root, session):
    """A shared process with ambiguous session ownership cannot establish identity."""
    matches = set()
    for fd in descriptors.iterdir():
        try:
            path = fd.readlink()
        except FileNotFoundError:
            continue
        if not path.is_absolute() or not path.is_relative_to(root) or not path.name.startswith("rollout-"):
            continue
        if not path.name.endswith("-" + session + ".jsonl") or not fd.samefile(path):
            return False
        matches.add(path)
    return len(matches) == 1


def startup_address(identity, event):
    """Resolve a native SessionStart event within the original runtime process tree."""
    fields = START_EVENTS.get(identity.runtime)
    if identity.pid is None or fields is None:
        raise ValueError("SessionStart is supported only in native Codex and Antigravity hooks")
    if not isinstance(event, dict):
        raise ValueError("Invalid native SessionStart event")
    event_field, session_field = fields
    session = event.get(session_field)
    if (
        event.get(event_field) != "SessionStart"
        or not isinstance(session, str)
        or not SESSION_UUID.fullmatch(session)
    ):
        raise ValueError("Invalid native SessionStart event")
    address = canonical(f"{identity.runtime}:{session}")
    if (
        identity.runtime == "codex" and identity.session_id is None and not identity.shared_host
        and identity.error == "No session ID env var set for codex" and codex_rollout_matches(identity.pid, session)
    ):
        return address
    return identify(identity, address)


def confirm(prompt):
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        raise OSError("Desktop approval is unavailable without a graphical session")
    subprocess.run(
        [
            "/usr/bin/zenity",
            "--question",
            "--default-cancel",
            "--timeout=90",
            "--title=Fulcrum",
            "--text=" + prompt,
        ],
        check=True,
    )


class Bus:
    _supports_peers_arg = True

    def __init__(self, layout):
        _require_cryptography()
        self.layout = layout
        self.root = layout.state_dir / "bus-v1"
        ensure_private_dir(self.root)
        self.registry = self.root / "peers.json"

    def read_registry(self):
        return json.loads(self.registry.read_text()) if self.registry.exists() else {}

    def peers(self):
        revoked = self.revoked_addresses()
        return {addr: key for addr, key in self.read_registry().items() if addr not in revoked}

    def change(self, address, remove=False):
        address = canonical(address)
        peers = self.read_registry()
        old_public = None
        if remove:
            old_public = peers.pop(address)
            path = self.root / "grok-bindings.json"
            if path.exists():
                bindings = json.loads(path.read_text())
                write_private_text(
                    path,
                    json.dumps({k: v for k, v in bindings.items() if v != address}),
                )
        elif address == MEWIE:
            raise ValueError("Use external public enrollment")
        elif address not in peers:
            key = Ed25519PrivateKey.generate()
            public = key.public_key().public_bytes_raw().hex()
            write_private_text(self.root / public, key.private_bytes_raw().hex())
            peers[address] = public
        write_private_text(self.registry, json.dumps(peers, sort_keys=True))
        if remove and old_public and old_public not in peers.values():
            (self.root / old_public).unlink(missing_ok=True)

    def enroll_mewie(self, public):
        if not re.fullmatch("[0-9a-f]{64}", public):
            raise ValueError("Invalid public identity")
        with self.layout.transaction(self.root):
            peers = self.read_registry()
            if MEWIE in self.revoked_addresses() or peers.get(MEWIE, public) != public:
                raise ValueError("Revoked or conflicting identity")
            if (public in peers.values() and MEWIE not in peers) or (self.root / public).exists():
                raise ValueError("Identity must be external and unique")
            peers[MEWIE] = public
            write_private_text(self.registry, json.dumps(peers, sort_keys=True))

    def session_policy(self):
        path = self.root / "session-policy.json"
        if path.exists():
            return json.loads(path.read_text())
        return {"runtimes": {}, "revoked": []}

    def revoked_addresses(self, policy=None):
        policy = self.session_policy() if policy is None else policy
        path = self.root / "session-revocations.json"
        try:
            persistent = json.loads(path.read_text())
        except FileNotFoundError:
            persistent = []
        return set(policy.get("revoked", [])) | set(persistent)

    def write_revocations(self, addresses):
        write_private_text(self.root / "session-revocations.json", json.dumps(sorted(addresses)))

    def write_session_policy(self, policy):
        write_private_text(self.root / "session-policy.json", json.dumps(policy, sort_keys=True))

    def set_session_approval(self, runtime, approved):
        with self.layout.transaction(self.root):
            policy = self.session_policy()
            policy["runtimes"][runtime] = approved
            self.write_session_policy(policy)

    def change_manually(self, address, remove):
        with self.layout.transaction(self.root):
            policy = self.session_policy()
            revoked = self.revoked_addresses(policy)
            registered = address in self.read_registry()
            if remove:
                if not registered:
                    raise ValueError("Address is not enrolled")
                revoked.add(address)
                self.write_revocations(revoked)
                self.change(address, remove=True)
            else:
                if registered and address in revoked:
                    self.change(address, remove=True)
                self.change(address)
                if address in revoked:
                    if policy.get("revoked"):
                        self.write_revocations(revoked)
                        policy["revoked"] = []
                        self.write_session_policy(policy)
                    revoked.remove(address)
                    self.write_revocations(revoked)

    def register_session_start(self, address):
        runtime, _ = parse_address(address)
        approval_scope = self.root / ("approve-" + runtime)
        ensure_private_dir(approval_scope)
        with self.layout.transaction(approval_scope):
            policy = self.session_policy()
            if address in self.revoked_addresses(policy):
                return {"status": "revoked"}
            if address in self.peers():
                return {"status": "already-enrolled", "address": address}
            if runtime not in policy["runtimes"]:
                try:
                    confirm(f"Authorize automatic Fulcrum enrollment for future native {runtime} sessions on this account?")
                except OSError:
                    return {"status": "approval-unavailable"}
                except subprocess.CalledProcessError as exc:
                    self.set_session_approval(runtime, False if exc.returncode == 1 else None)
                else:
                    self.set_session_approval(runtime, True)
            with self.layout.transaction(self.root):
                policy = self.session_policy()
                if address in self.revoked_addresses(policy):
                    return {"status": "revoked"}
                approval = policy["runtimes"].get(runtime)
                if approval is None:
                    return {"status": "approval-pending"}
                if not approval:
                    return {"status": "not-approved"}
                self.change(address)
                return {"status": "enrolled", "address": address}

    def authenticate(self, address):
        if address == MEWIE:
            raise ValueError("External signer required")
        public = self.peers().get(canonical(address))
        if not public:
            raise ValueError("Not enrolled. Request first human confirmation.")
        key = Ed25519PrivateKey.from_private_bytes(
            bytes.fromhex((self.root / public).read_text())
        )
        if key.public_key().public_bytes_raw().hex() != public:
            raise ValueError("Identity binding failed")
        return key

    def prepare_reply(self, address, message_id, body, *, signer=None, _locked=False):
        """Resolve an authenticated direct request under the broker transaction."""
        messages = self.read(address, history=True, message_id=message_id, signer=signer, _locked=_locked)
        if not messages or messages[0].get("notification_policy") != "wake":
            raise ValueError("No valid direct request")
        request = messages[0]
        target = request["from"]["address"]
        if target == address or request.get("transport") != "broker-v2":
            raise ValueError("No valid direct request")
        # The signed reverse envelope survives a crash before routing.json is updated.
        mid = reply_id(message_id)
        runtime, session = parse_address(target)
        path = self.layout.inbox_dir / runtime / session / (mid + ".json")
        try:
            item = json.loads(path.read_text())
        except FileNotFoundError:
            return request, None
        peers = self.peers()
        frame = verify_delivery(item, target, mid, peers)
        if (
            frame["from"]["address"] != address or frame.get("in_reply_to") != message_id
            or frame["recipient_identity"] != peers[target] or frame["body"] != body
            or frame["correlation_id"] != request["correlation_id"]
        ):
            raise ValueError("A different reply already exists")
        return request, frame

    def build_frame(
        self,
        sender,
        recipient,
        target,
        body,
        correlation,
        ttl,
        peers,
        *,
        now=None,
        message_id=None,
        hop=None,
        broker_wake=False,
        in_reply_to=None,
    ):
        now = time.time() if now is None else now
        mid = message_id or (reply_id(in_reply_to) if in_reply_to else str(uuid.uuid4()))
        rt, session = parse_address(sender)
        frame = dict(
            schema_version=1,
            message_id=mid,
            created_at_epoch=now,
            created_at=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            expires_at_epoch=now + ttl,
            to=recipient,
            type="bus.v1",
            recipient_identity=peers[recipient],
            correlation_id=correlation,
            payload_is_data=True,
            delegated_authority=False,
            body=body,
        )
        frame["from"] = dict(
            address=sender,
            runtime=rt,
            session_id=session,
            verified=False,
            shared_host=True,
        )
        if hop is not None:
            frame.update(hop=hop, max_hops=4, transport="broker-v2")
        if in_reply_to:
            frame["in_reply_to"] = in_reply_to
        frame["notification_policy"] = notification_policy(sender, target)
        if frame["notification_policy"] == "wake" and broker_wake and broker_wake_target(recipient):
            frame["wake_owner"] = "broker"
            frame["ack_policy"] = "signed-v1"
        if recipient == MEWIE:
            frame["ack_policy"] = "signed-v1"
        return frame

    def send(
        self, sender, target, body, correlation=None, ttl=604800, *, hop=None, broker_wake=False, in_reply_to=None, signer=None
    ):
        key = signer if sender == MEWIE and signer else self.authenticate(sender)
        peers = self.peers()
        if target != "all" and canonical(target) not in peers:
            raise ValueError("Unapproved destination")
        if not body.strip() or len(body.encode()) > 16384 or not 1 <= ttl <= 2592000:
            raise ValueError("Invalid body or TTL")
        recipients = sorted(set(peers) - {sender}) if target == "all" else [target]
        correlation = correlation or str(uuid.uuid4())
        receipts = {}
        with self.layout.transaction(self.layout.inbox_dir):
            for recipient in recipients:
                runtime, sid = parse_address(recipient)
                box = self.layout.inbox_dir / runtime / sid
                ensure_private_dir(box.parent)
                ensure_private_dir(box)
                mid = reply_id(in_reply_to) if in_reply_to else str(uuid.uuid4())
                if in_reply_to and (box / (mid + ".json")).exists():
                    raise ValueError("Reply already exists")
                frame = self.build_frame(
                    sender, recipient, target, body, correlation, ttl, peers,
                    message_id=mid, hop=hop, broker_wake=broker_wake, in_reply_to=in_reply_to,
                )
                signature = key.sign(encode(frame)).hex()
                _write_envelope(
                    box / (mid + ".json"),
                    dict(frame, signature=signature, acked=False, acked_at=None),
                )
                receipts[recipient] = mid
        return dict(correlation=correlation, delivered=receipts, notification_policy=notification_policy(sender, target))

    def original_delivery(self, requester, recipient, message_id):
        """Verify historical evidence without authorizing new traffic or exposing a body."""
        if not SESSION_UUID.fullmatch(message_id):
            return None
        runtime, session = parse_address(recipient)
        path = self.layout.inbox_dir / runtime / session / (message_id + ".json")
        try:
            peers = self.peers()
            frame = verify_delivery(json.loads(path.read_text()), recipient, message_id, peers)
            sender = frame["from"]["address"]
            if requester != sender and (requester != recipient or peers.get(recipient) != frame["recipient_identity"]):
                return None
            return sender, frame["recipient_identity"], frame["correlation_id"]
        except (OSError, KeyError, ValueError, TypeError, InvalidSignature):
            return None

    def acknowledgment(self, requester, recipient, message_id):
        """Check both signatures so a replacement identity cannot inherit a receipt."""
        if not SESSION_UUID.fullmatch(message_id):
            return None
        runtime, session = parse_address(recipient)
        path = self.root / "acks" / runtime / session / (message_id + ".json")
        try:
            record = json.loads(path.read_text())
            frame = record["receipt"]
            if not isinstance(frame, dict) or not isinstance(frame.get("acknowledged_at"), str):
                return None
            if (frame["type"], frame["recipient"], frame["message_id"]) != ("bus.ack.v1", recipient, message_id):
                return None
            delivery = self.original_delivery(requester, recipient, message_id)
            if delivery != (frame["sender"], frame["recipient_identity"], frame["correlation_id"]):
                return None
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(frame["recipient_identity"])).verify(
                bytes.fromhex(record["signature"]), encode(frame)
            )
            return record
        except (OSError, KeyError, ValueError, TypeError, InvalidSignature):
            return None

    def build_ack_receipt(self, frame, acknowledged_at):
        return dict(
            type="bus.ack.v1",
            message_id=frame["message_id"],
            correlation_id=frame["correlation_id"],
            sender=frame["from"]["address"],
            recipient=frame["to"],
            recipient_identity=frame["recipient_identity"],
            acknowledged_at=acknowledged_at,
        )

    def write_ack_receipt(self, address, message_id, receipt, signature_hex):
        runtime, session = parse_address(address)
        box = self.root / "acks" / runtime / session
        for directory in (box.parent.parent, box.parent, box):
            ensure_private_dir(directory)
        record = dict(receipt=receipt, signature=signature_hex)
        write_private_text(box / (message_id + ".json"), json.dumps(record))

    def record_acknowledgment(self, key, frame, acknowledged_at):
        address = frame["to"]
        message_id = frame["message_id"]
        if self.acknowledgment(address, address, message_id):
            return
        receipt = self.build_ack_receipt(frame, acknowledged_at)
        self.write_ack_receipt(address, message_id, receipt, key.sign(encode(receipt)).hex())

    def read(
        self,
        address,
        ack=None,
        history=False,
        message_id=None,
        *,
        limit=None,
        after=None,
        signer=None,
        _locked=False,
        _peers=None,
    ):
        key = signer if address == MEWIE and signer else self.authenticate(address)
        peers = self.peers() if _peers is None else _peers
        rt, sid = parse_address(address)
        box = self.layout.inbox_dir / rt / sid
        result = []
        if limit is not None:
            if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
                raise ValueError("limit must be a positive integer")
        if after is not None:
            if not isinstance(after, str) or not SESSION_UUID.fullmatch(after):
                raise ValueError("after must be a valid message UUID")
        if ack is not None:
            if not isinstance(ack, str) or not SESSION_UUID.fullmatch(ack):
                raise ValueError("No valid message matches")
            if message_id is not None and message_id != ack:
                raise ValueError("No valid message matches")
            message_id = ack
        if message_id is not None and not SESSION_UUID.fullmatch(message_id):
            return result
        after_cursor: tuple[float, str] | None = None
        lock_ctx = nullcontext() if _locked else self.layout.transaction(self.layout.inbox_dir)
        with lock_ctx:
            paths = (box / (message_id + ".json"),) if message_id else box.glob("*.json")
            for path in paths:
                try:
                    item = json.loads(path.read_text())
                    frame = verify_delivery(item, address, path.stem, peers)
                    if frame["recipient_identity"] != peers[address]:
                        continue
                except (
                    KeyError,
                    InvalidSignature,
                    TypeError,
                    ValueError,
                    OSError,
                    OverflowError,
                ):
                    continue
                if after is not None and frame["message_id"] == after:
                    after_cursor = (float(frame["created_at_epoch"]), str(frame["message_id"]))
                if frame["expires_at_epoch"] <= time.time():
                    continue
                # Only new broker wakes opt in. Older clients may have acknowledged
                # earlier deliveries before the bus supported signed receipts.
                signed = frame.get("ack_policy") == "signed-v1"
                receipt = None
                if signed and (ack == path.stem or (not history and ack is None)):
                    receipt = self.acknowledgment(address, address, path.stem)
                if ack == path.stem:
                    previous = receipt["receipt"]["acknowledged_at"] if receipt else None
                    acknowledged_at = previous or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    if SESSION_UUID.fullmatch(frame["message_id"]):
                        self.record_acknowledgment(key, frame, acknowledged_at)
                    item.update(acked=True, acked_at=acknowledged_at)
                    _write_envelope(path, item)
                    return {"acked": ack}
                acknowledged = receipt is not None if signed else item.get("acked")
                if history or not acknowledged:
                    result.append(frame)
        if ack is not None:
            raise ValueError("No valid message matches")
        ordered = sorted(result, key=lambda f: (float(f["created_at_epoch"]), str(f["message_id"])))
        if after is not None:
            if after_cursor is None:
                raise ValueError("Unknown pagination cursor")
            ordered = [
                f for f in ordered if (float(f["created_at_epoch"]), str(f["message_id"])) > after_cursor
            ]
        if limit is not None:
            ordered = ordered[:limit]
        return ordered


def grok_binding(bus, identity, requested, action):
    """Pin a shared GUI conversation independently of its per-call request ID."""
    session = os.getenv("CURSOR_CONVERSATION_ID", "").strip()
    if not identity.shared_host or not session or len(session) > 256:
        raise ValueError("Run in the original Grok conversation shell")
    digest = hashlib.sha256(("fulcrum-grok-v1:" + session).encode()).hexdigest()
    path = bus.root / "grok-bindings.json"
    bindings = json.loads(path.read_text()) if path.exists() else {}
    address = bindings.get(digest)
    if action == "bind" and not address:
        address = requested
    if (
        not address
        or not address.startswith("grok:")
        or (requested and requested != address)
    ):
        raise ValueError("Unpaired or mismatched Grok conversation")
    return canonical(address), digest


def runtime_status(bus, runtime):
    """Show enrollment policy independently of last start and wake readiness."""
    decisions = bus.session_policy()["runtimes"]
    status = "binding-required" if runtime == "grok" else "unconfigured"
    if runtime in decisions and runtime != "grok":
        status = {True: "allowed", False: "denied", None: "pending"}[decisions[runtime]]
    path = bus.root / ("last-start-" + runtime + ".json")
    try:
        last = json.loads(path.read_text())
        last = {k: last[k] for k in ("at", "status", "reason") if k in last}
    except FileNotFoundError:
        last = None
    result = {"runtime": runtime, "automatic_enrollment": status, "last_start": last}
    if status == "pending":
        result["resume"] = f"fulcrum-bus runtime-approval {runtime} allow"
    return result


def record_start(bus, runtime, status, reason=None):
    observation = {"status": status, "at": int(time.time())}
    if reason:
        observation["reason"] = reason
    path = bus.root / ("last-start-" + runtime + ".json")
    write_private_text(path, json.dumps(observation))


def confirm_desktop_start(bus, identity):
    """Accept only the native command's own verified address, never a supplied session."""
    sid = identity.session_id
    if (identity.runtime != "codex" or identity.shared_host or not identity.verified
            or not isinstance(sid, str) or not SESSION_UUID.fullmatch(sid)):
        raise ValueError("A verified Codex Desktop terminal is required")
    instance = desktop_instance(identity.pid)
    if not instance or not pending_start(bus, instance, sid, "check"):
        raise ValueError("No matching live Desktop start")
    context = finish_start(bus, identify(identity, None))
    if context is None or identity.address not in bus.peers():
        raise ValueError("Desktop registration was not approved")
    pending_start(bus, instance, sid, "remove")
    return {"status": "connected", "first_notice": bool(context)}


def start_hook(bus, identity, event, expected_runtime=None):
    """Return client-specific context once, after the broker authenticates this session."""
    runtime = expected_runtime or identity.runtime
    if runtime not in START_EVENTS:
        raise ValueError("Unsupported startup runtime")

    def record(status, reason=None):
        record_start(bus, runtime, status, reason)

    try:
        if runtime != identity.runtime:
            raise ValueError("Unexpected startup runtime")
        address = startup_address(identity, event)
    except ValueError as exc:
        if identity.runtime != runtime or identity.pid is None:
            reason = "runtime-mismatch"
        elif str(exc) == "Invalid native SessionStart event":
            reason = "invalid-event"
        elif not identity.address:
            reason = "session-id-missing"
        elif str(exc) == "Session mismatch":
            reason = "session-id-mismatch"
        else:
            reason = "unverified-process"
        if (reason == "session-id-missing" and runtime == "codex" and not identity.shared_host
                and identity.session_id is None and identity.error == "No session ID env var set for codex"):
            instance = desktop_instance(identity.pid)
            if instance and isinstance(event, dict) and isinstance(event.get("session_id"), str):
                sid = event["session_id"]
                address = canonical("codex:" + sid)
                if address in bus.revoked_addresses():
                    record("revoked")
                    return {}
                if bus.session_policy()["runtimes"].get(runtime) is False:
                    record("not-approved")
                    return {}
                pending_start(bus, instance, sid, "add")
                record("awaiting-terminal")
                message = (
                    "Fulcrum registration pending. Run fulcrum-bus confirm-start in this session's "
                    "native terminal before replying. Do not pass an ID or change the environment. "
                    "Confirm registration briefly only if status is connected and first_notice is true. "
                    "This does not test automatic wake."
                )
                return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": message}}
        record("identity-unverified", reason)
        raise
    return finish_start(bus, address) or {}


def finish_start(bus, address):
    from fulcrum.broker import request

    runtime, _ = parse_address(address)

    def record(status):
        record_start(bus, runtime, status)

    result = bus.register_session_start(address)
    if result["status"] not in ("enrolled", "already-enrolled"):
        record(result["status"])
        return None
    expected = bus.peers().get(address)
    try:
        if address not in request(bus, address, {"action": "peers"}):
            raise ValueError("Session unavailable on broker")
    except (ValueError, OSError):
        record("broker-unconfirmed")
        raise

    if not claim_start_notice(bus, address, expected):
        return {}
    message = (
        "Fulcrum bus registration verified. Confirm registration briefly in the user's language "
        "in your first response. Automatic wake has not been tested by this check."
    )
    if runtime == "codex":
        return {"hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": message}}
    return {"injectSteps": [{"systemMessage": {"systemMessage": message}}]}


def claim_start_notice(bus, address, expected):
    """Claim one first response notice after the broker verifies the original session."""
    runtime, _ = parse_address(address)
    with bus.layout.transaction(bus.root):
        recipient = bus.peers().get(address)
        if not recipient or recipient != expected:
            record_start(bus, runtime, "revoked")
            raise ValueError("Session revoked during startup")
        record_start(bus, runtime, "connected")
        notices = bus.root / "start-notices"
        ensure_private_dir(notices)
        # A re-enrolled identity gets its own first-turn notification.
        marker = notices / hashlib.sha256(encode([address, recipient])).hexdigest()
        if marker.exists():
            return False
        write_private_text(marker, str(int(time.time())))
        return True


def confirm_grok_start(bus, identity):
    """Only the original, previously approved Grok conversation may reconnect."""
    from fulcrum.broker import request

    if identity.runtime != "grok":
        raise ValueError("Grok Bot required")
    address, binding = grok_binding(bus, identity, None, "confirm-start")
    expected = bus.peers().get(address)
    if address not in request(bus, address, {"action": "peers", "binding": binding}):
        raise ValueError("Unconfirmed Grok binding")
    return {"status": "connected", "first_notice": claim_start_notice(bus, address, expected)}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--session", help="Shared GUI address")
    actions = parser.add_subparsers(dest="action", required=True)
    for name in ("enroll", "revoke"):
        actions.add_parser(name).add_argument("address")
    start = actions.add_parser("session-start", help="Enroll the session identified by a native startup event")
    start.add_argument("--runtime", choices=sorted(START_EVENTS), help="Require this native runtime")
    actions.add_parser("confirm-start", help="Confirm a pending Desktop start or an existing Grok conversation binding")
    runtime_check = actions.add_parser("runtime-status", help="Inspect enrollment and the latest native startup")
    runtime_check.add_argument("runtime", choices=sorted([*START_EVENTS, "grok"]))
    runtime_approval = actions.add_parser("runtime-approval", help="Manage future automatic enrollment")
    runtime_approval.add_argument("runtime", choices=sorted(START_EVENTS))
    runtime_approval.add_argument("decision", choices=("allow", "deny"))
    actions.add_parser("peers")
    prune = actions.add_parser("prune", help="Prune stale ephemeral agy/codex UUID peers and old start-notices")
    prune.add_argument("--older-than-days", type=int, default=14, help="Age threshold in days (default: 14)")
    prune.add_argument("--dry-run", action="store_true", help="Report what would be pruned without modifying state")
    actions.add_parser("bind")
    read_parser = actions.add_parser("read")
    read_parser.add_argument("--history", action="store_true")
    read_parser.add_argument("--limit", type=int, default=None, help="Maximum messages to return")
    read_parser.add_argument("--after", default=None, help="Return messages strictly after this message UUID")
    actions.add_parser("ack").add_argument("id")
    ack_receipt = actions.add_parser("ack-receipt", help="Read a recipient's signed acknowledgment")
    ack_receipt.add_argument("recipient")
    ack_receipt.add_argument("id")
    actions.add_parser("wake-status", help="Read a message wake receipt").add_argument("id")
    rearm = actions.add_parser("wake-retry", help="Rearm a confirmed unsuccessful broker wake")
    rearm.add_argument("id")
    rearm.add_argument("--confirmed-not-forwarded", action="store_true", required=True)
    reply = actions.add_parser("reply", help="Respond once to a signed direct message")
    reply.add_argument("id")
    reply.add_argument("body")
    reply.add_argument("--ttl", type=int, default=604800)
    reply.add_argument("--wake", action="store_true", help="Replies always request a wake")
    send = actions.add_parser("send")
    send.add_argument("to")
    send.add_argument("body")
    send.add_argument("--correlation")
    send.add_argument("--ttl", type=int, default=604800)
    send.add_argument("--wake", action="store_true", help="Direct messages always wake. Broadcasts always queue.")
    args = parser.parse_args()
    _require_cryptography()
    bus = Bus(StorageLayout.resolve())
    if args.action in ("enroll", "revoke"):
        address = canonical(args.address)
        if args.action == "enroll":
            if address == MEWIE:
                raise ValueError("Use external public enrollment")
            if address in bus.peers():
                print("Already enrolled")
                return
        elif address not in bus.read_registry():
            raise ValueError("Address is not enrolled")
        operation = "Authorize" if args.action == "enroll" else "Revoke"
        confirm(f"{operation} {address} in the Fulcrum conversation bus?")
        bus.change_manually(address, args.action == "revoke")
        return
    if args.action == "runtime-status":
        print(json.dumps(runtime_status(bus, args.runtime)))
        return
    if args.action == "prune":
        from fulcrum.bus_prune import prune_stale_sessions

        result = prune_stale_sessions(bus, older_than_days=args.older_than_days, dry_run=args.dry_run)
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    if args.action == "runtime-approval":
        confirm(f"{args.decision.title()} automatic Fulcrum enrollment for future native {args.runtime} sessions?")
        scope = bus.root / ("approve-" + args.runtime)
        ensure_private_dir(scope)
        with bus.layout.transaction(scope):
            bus.set_session_approval(args.runtime, args.decision == "allow")
        return
    identity = detect_runtime()
    if args.action == "confirm-start":
        if args.session is not None:
            raise ValueError("Startup confirmation cannot select an address")
        confirm_start = confirm_grok_start if identity.runtime == "grok" else confirm_desktop_start
        print(json.dumps(confirm_start(bus, identity)))
        return
    if args.action == "session-start":
        print(json.dumps(start_hook(bus, identity, json.load(sys.stdin), args.runtime)))
        return
    binding = None
    if identity.runtime == "grok":
        address, binding = grok_binding(bus, identity, args.session, args.action)
    else:
        address = identify(identity, args.session)
    from fulcrum.broker import request

    command = vars(args).copy()
    command.pop("session")
    if binding:
        command["binding"] = binding
    result = request(bus, address, command)
    if binding and args.action == "bind" and result.get("bound") == address:
        result.update(confirm_grok_start(bus, identity))
    print(json.dumps(result, ensure_ascii=False))


def cli():
    try:
        main()
    except (KeyError, ValueError, OSError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))


if __name__ == "__main__":
    cli()
