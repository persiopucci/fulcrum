"""Route-specific dispatch adapters and capabilities matrix for Fulcrum v0.3.0."""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import os
import socket
import ssl
import stat
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, Protocol
from urllib.parse import urlsplit

from fulcrum.codex_context import KNOWN_PROMOTION_BLOCKERS, parse_bounded_timeout, safe_expand_path

VALID_ROUTES: tuple[str, ...] = (
    "codex_local",
    "codex_remote",
    "agy_gui",
    "agy_cli",
    "grok",
    "muse_mewie",
)
_VALID_MODES: frozenset[str] = frozenset({"legacy", "observe", "active"})


def route_for_address(address: str, *, is_remote: bool = False, agy_mode: str = "gui") -> str:
    """Resolve canonical Fulcrum route name for a target session address (fail closed)."""
    if ":" not in address:
        raise ValueError(f"Invalid session address {address!r}")
    runtime = address.split(":", 1)[0].strip().lower()
    if runtime == "codex":
        return "codex_remote" if is_remote else "codex_local"
    if runtime == "agy":
        if agy_mode == "cli":
            return "agy_cli"
        if agy_mode == "gui":
            return "agy_gui"
        raise ValueError(f"Unsupported agy_mode {agy_mode!r}")
    if runtime == "grok":
        return "grok"
    if runtime == "muse":
        return "muse_mewie"
    raise ValueError(f"Unsupported runtime {runtime!r}")


AdapterOutcome = Literal[
    "accepted",
    "native_started",
    "pre_send_failed",
    "ambiguous_outcome",
    "refused",
    "unavailable",
]


@dataclass(frozen=True)
class DispatchTarget:
    """Minimal post-persistence dispatch metadata passed to adapters."""

    message_id: str
    recipient: str
    route: str
    event_type: str
    sender: str
    correlation_id: str
    hop: int
    created_at_epoch: float
    expires_at_epoch: float


@dataclass(frozen=True)
class AdapterResult:
    """Explicit outcome returned by a route adapter."""

    outcome: AdapterOutcome
    reason: str = ""
    external_id: str | None = None
    batch_ms: float = 0.0
    network_ms: float = 0.0
    native_started_at: float | None = None


class RouteAdapter(Protocol):
    """Protocol implemented by deterministic per-route notification adapters."""

    route_name: str

    def dispatch(
        self,
        item: DispatchTarget,
        batch: Sequence[DispatchTarget] | None = None,
    ) -> AdapterResult: ...

    def probe_status(self, item: DispatchTarget) -> AdapterOutcome | None: ...


@dataclass(frozen=True)
class AdapterCapabilities:
    """Side-effect-free readiness capabilities declared by a route adapter."""

    route: str
    authorized_submitter_ready: bool
    pull_only: bool
    supports_status_probe: bool


def _safe_bool(fn: Callable[[], object]) -> bool:
    try:
        return bool(fn())
    except Exception:
        return False


def _has_real_remote_submitter(adapter: Any) -> bool:
    cur, seen = adapter, set()
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        check = getattr(cur, "has_authorized_submitter", None)
        if callable(check):
            return bool(check())
        cur = getattr(cur, "_inner", None)
    return False


def resolve_adapter_capabilities(route: str, adapter: Any | None) -> AdapterCapabilities:
    """Return route-bound capabilities for adapter, failing closed on mismatch or absence."""
    pull_default = route in ("codex_remote", "agy_cli", "muse_mewie")
    if adapter is None or getattr(adapter, "route_name", None) != route:
        return AdapterCapabilities(route, False, pull_default, False)
    cap_fn = getattr(adapter, "capabilities", None)
    if callable(cap_fn):
        res = cap_fn()
        if isinstance(res, AdapterCapabilities) and res.route == route:
            if route == "codex_remote" and not _has_real_remote_submitter(adapter):
                return AdapterCapabilities(route, False, True, False)
            return res
    return AdapterCapabilities(route, False, pull_default, False)


class CodexDesktopAdapter:
    """Local Codex Desktop route distinguishing busy sessions from native turn starts."""

    route_name = "codex_local"

    def __init__(
        self,
        session_probe: Callable[[str], str] | None = None,
        submitter: Callable[[DispatchTarget], AdapterResult] | None = None,
        transport_ready: Callable[[], bool] | None = None,
    ) -> None:
        self._session_probe = session_probe
        self._submitter = submitter
        self._transport_ready = transport_ready

    def capabilities(self) -> AdapterCapabilities:
        ready = callable(self._submitter) and (True if self._transport_ready is None else _safe_bool(self._transport_ready))
        return AdapterCapabilities(self.route_name, ready, False, False)

    def dispatch(self, item: DispatchTarget, batch: Sequence[DispatchTarget] | None = None) -> AdapterResult:
        if self._session_probe is not None:
            state = self._session_probe(item.recipient)
            if state == "busy":
                return AdapterResult(outcome="unavailable", reason="session_busy")
            if state not in ("idle", "unknown"):
                return AdapterResult(outcome="unavailable", reason=f"session_{state}")
        if self._submitter is None:
            return AdapterResult(outcome="unavailable", reason="no_codex_desktop_adapter")
        return self._submitter(item)

    def probe_status(self, item: DispatchTarget) -> AdapterOutcome | None:
        return None


class CodexRemoteAdapter:
    """Remote durable Codex route: fails closed unless an explicit endpoint is configured."""

    route_name = "codex_remote"

    def __init__(
        self,
        authorized_endpoint: str | None = None,
        submitter: Callable[[str, DispatchTarget], AdapterResult] | None = None,
    ) -> None:
        self._endpoint = authorized_endpoint.strip() if authorized_endpoint else ""
        self._submitter = submitter

    def has_authorized_submitter(self) -> bool:
        """Return True iff both an authorized endpoint and callable submitter are configured."""
        return bool(self._endpoint and callable(self._submitter))

    def capabilities(self) -> AdapterCapabilities:
        ready = self.has_authorized_submitter()
        return AdapterCapabilities(self.route_name, ready, not ready, False)

    def dispatch(self, item: DispatchTarget, batch: Sequence[DispatchTarget] | None = None) -> AdapterResult:
        if not self._endpoint or self._submitter is None:
            return AdapterResult("unavailable", "no_authorized_remote_endpoint")
        return self._submitter(self._endpoint, item)
    def probe_status(self, item: DispatchTarget) -> AdapterOutcome | None: return None


class AgyGuiAdapter:
    """Antigravity GUI route forwarding to the local UI sidecar without assuming reply."""

    route_name = "agy_gui"

    def __init__(
        self,
        socket_exists: Callable[[], bool] | None = None,
        forwarder: Callable[[DispatchTarget], AdapterResult] | None = None,
    ) -> None:
        self._socket_exists = socket_exists
        self._forwarder = forwarder

    def capabilities(self) -> AdapterCapabilities:
        sock_ok = True if self._socket_exists is None else _safe_bool(self._socket_exists)
        return AdapterCapabilities(self.route_name, bool(callable(self._forwarder) and sock_ok), False, False)

    def dispatch(self, item: DispatchTarget, batch: Sequence[DispatchTarget] | None = None) -> AdapterResult:
        if self._socket_exists is not None and not self._socket_exists():
            return AdapterResult(outcome="pre_send_failed", reason="agy_sidecar_socket_missing")
        if self._forwarder is None:
            return AdapterResult(outcome="unavailable", reason="no_agy_gui_forwarder")
        return self._forwarder(item)

    def probe_status(self, item: DispatchTarget) -> AdapterOutcome | None:
        # Socket state cannot disprove a prior in-flight write; never induce blind resends.
        return None


class AgyCliAdapter:
    """Antigravity CLI route: keeps separate enrollment and never redirects to GUI."""

    route_name = "agy_cli"

    def __init__(
        self,
        cli_endpoint: str | None = None,
        sender: Callable[[str, DispatchTarget], AdapterResult] | None = None,
        endpoint_ready: Callable[[], bool] | None = None,
    ) -> None:
        self._endpoint = cli_endpoint.strip() if cli_endpoint else ""
        self._sender = sender
        self._endpoint_ready = endpoint_ready

    def capabilities(self) -> AdapterCapabilities:
        ep_ok = True if self._endpoint_ready is None else _safe_bool(self._endpoint_ready)
        ready = bool(self._endpoint and callable(self._sender) and ep_ok)
        return AdapterCapabilities(self.route_name, ready, not ready, False)

    def dispatch(self, item: DispatchTarget, batch: Sequence[DispatchTarget] | None = None) -> AdapterResult:
        if not self._endpoint or self._sender is None:
            return AdapterResult(outcome="unavailable", reason="no_cli_endpoint_inbox_only")
        return self._sender(self._endpoint, item)

    def probe_status(self, item: DispatchTarget) -> AdapterOutcome | None:
        return None


def _parse_positive_timeout(raw: Any, default: float = 10.0) -> float | None:
    return parse_bounded_timeout(raw, default=default, max_s=3600.0)


def _read_bounded_secret(path: Path) -> bytes | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not (stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 4096):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(4097)
        return raw if (0 < len(raw) <= 4096) else None
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


class GrokWebhookAdapter:
    """Event-driven Grok webhook route with bounded micro-batching and HMAC signing."""

    route_name = "grok"

    def __init__(
        self,
        host: str = "",
        port: int = 443,
        path: str = "/webhook",
        *,
        use_tls: bool = True,
        secret: bytes | None = None,
        timeout_s: float = 5.0,
        max_batch: int = 8,
        wire_format: Literal["events_v1", "notify_v1"] = "events_v1",
        grok_names: Sequence[str] | None = None,
        transport: Callable[[str, bytes, dict[str, str], float], int] | None = None,
    ) -> None:
        self._host = host.strip()
        self._port = int(port)
        self._path = path if path.startswith("/") else f"/{path}"
        self._use_tls = use_tls
        self._secret = secret
        self._timeout_s = max(0.2, float(timeout_s))
        self.max_batch = max(1, min(64, int(max_batch)))
        if wire_format not in ("events_v1", "notify_v1"):
            raise ValueError(f"Unsupported wire_format {wire_format!r}")
        self._wire_format = wire_format
        self._grok_names = set(grok_names) if grok_names is not None else None
        self._transport = transport

    def is_eligible(self, item: DispatchTarget) -> bool:
        """Return whether item recipient matches configured grok_names allowlist."""
        if self._grok_names is None:
            return True
        return item.recipient.partition(":")[2] in self._grok_names

    def capabilities(self) -> AdapterCapabilities:
        tls_or_loop = callable(self._transport) or self._use_tls or self._host.lower() in ("127.0.0.1", "localhost", "::1")
        ready = bool((self._host or callable(self._transport)) and tls_or_loop and self._secret is not None and len(self._secret) > 0)
        return AdapterCapabilities(self.route_name, ready, False, False)

    @classmethod
    def from_notify_config(
        cls,
        cfg: dict[str, Any],
        *,
        secret_dir: Path | None = None,
        max_batch: int = 8,
    ) -> GrokWebhookAdapter:
        """Build adapter matching fulcrum-notify HTTPS/Stripe-style receiver settings without exposing secrets."""
        grok_names = list(cfg["grok_names"]) if isinstance(cfg.get("grok_names"), list) else None
        parsed_to = _parse_positive_timeout(cfg.get("webhook_timeout"), 10.0)
        if parsed_to is None:
            return cls(host="", wire_format="notify_v1", grok_names=grok_names, timeout_s=10.0, max_batch=max_batch)
        timeout_s = parsed_to
        raw_url = str(cfg.get("webhook_url") or "").strip()
        if not raw_url:
            return cls(host="", wire_format="notify_v1", grok_names=grok_names, timeout_s=timeout_s, max_batch=max_batch)
        try:
            endpoint = urlsplit(raw_url)
            host = (endpoint.hostname or "").strip()
            loopback = host.lower() in ("127.0.0.1", "localhost", "::1")
            if (endpoint.scheme != "https" and not (endpoint.scheme == "http" and loopback)) or not host or endpoint.username is not None or endpoint.fragment or endpoint.port == 0:
                raise ValueError("Invalid webhook endpoint")
            port, path = int(endpoint.port or (443 if endpoint.scheme == "https" else 80)), (endpoint.path or "/") + (f"?{endpoint.query}" if endpoint.query else "")
        except (TypeError, ValueError, AttributeError):
            return cls(host="", wire_format="notify_v1", grok_names=grok_names, timeout_s=timeout_s, max_batch=max_batch)

        secret_cfg_raw = cfg.get("secret_file")
        if secret_cfg_raw is not None and not isinstance(secret_cfg_raw, str):
            return cls(host="", wire_format="notify_v1", grok_names=grok_names, timeout_s=timeout_s, max_batch=max_batch)
        secret_cfg = (secret_cfg_raw or "").strip()
        if (not secret_cfg or secret_cfg == "~/.config/fulcrum/grok-webhook.secret") and secret_dir is not None:
            secret_path: Path | None = secret_dir / "grok-webhook.secret"
        elif secret_cfg:
            secret_path = safe_expand_path(secret_cfg)
        else:
            secret_path = Path.home() / ".config" / "fulcrum" / "grok-webhook.secret"
        if secret_path is None:
            return cls(host="", wire_format="notify_v1", grok_names=grok_names, timeout_s=timeout_s, max_batch=max_batch)
        return cls(host=host, port=port, path=path, use_tls=(endpoint.scheme == "https"), secret=_read_bounded_secret(secret_path), timeout_s=timeout_s, max_batch=max_batch, wire_format="notify_v1", grok_names=grok_names)

    def dispatch(self, item: DispatchTarget, batch: Sequence[DispatchTarget] | None = None) -> AdapterResult:
        if not self._host and self._transport is None:
            return AdapterResult(outcome="pre_send_failed", reason="webhook_not_configured")
        if self._transport is None and not self._use_tls and self._host not in ("127.0.0.1", "localhost", "::1"):
            return AdapterResult(outcome="refused", reason="plaintext_non_loopback_forbidden")
        if self._secret is None or len(self._secret) == 0:
            return AdapterResult(outcome="pre_send_failed", reason="webhook_secret_missing")

        t0 = time.monotonic()
        items = list(batch[: self.max_batch]) if batch else [item]
        if self._grok_names is not None:
            items = [ev for ev in items if ev.recipient.partition(":")[2] in self._grok_names]
            if not items:
                return AdapterResult(outcome="refused", reason="excluded_by_grok_names")
        try:
            if self._wire_format == "notify_v1":
                payload = json.dumps(
                    {
                        "source": "fulcrum-notify",
                        "messages": [
                            {
                                "to": ev.recipient,
                                "message_id": ev.message_id,
                                "from": ev.sender,
                                "type": "bus.v1",
                                "correlation_id": ev.correlation_id,
                                "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ev.created_at_epoch)),
                                "preview": "",
                            }
                            for ev in items
                        ],
                    },
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
            else:
                payload = json.dumps(
                    {
                        "type": "fulcrum.wake.batch.v1",
                        "count": len(items),
                        "events": [
                            {
                                "message_id": ev.message_id,
                                "to": ev.recipient,
                                "sender": ev.sender,
                                "correlation_id": ev.correlation_id,
                                "hop": ev.hop,
                                "created_at_epoch": ev.created_at_epoch,
                                "expires_at_epoch": ev.expires_at_epoch,
                            }
                            for ev in items
                        ],
                    },
                    separators=(",", ":"),
                    sort_keys=True,
                    allow_nan=False,
                ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            return AdapterResult(outcome="refused", reason=f"invalid_payload:{type(exc).__name__}")

        if self._wire_format == "notify_v1":
            ts_int = int(time.time())
            mac = hmac.new(self._secret, f"{ts_int}.".encode("ascii") + payload, hashlib.sha256).hexdigest()
            headers = {
                "Content-Type": "application/json",
                "X-Fulcrum-Signature": f"t={ts_int},v1={mac}",
                "User-Agent": "fulcrum-notify/1",
            }
        else:
            sig = hmac.new(self._secret, payload, hashlib.sha256).hexdigest()
            headers = {"Content-Type": "application/json", "X-Fulcrum-Signature": f"sha256={sig}"}
        batch_ms = (time.monotonic() - t0) * 1000.0
        net_start = time.monotonic()
        deadline = net_start + self._timeout_s
        try:
            if self._transport is not None:
                status = self._transport(self._path, payload, headers, self._timeout_s)
            else:
                status = self._post_http(payload, headers, deadline)
        except (socket.gaierror, ConnectionRefusedError, ssl.SSLError) as exc:
            network_ms = (time.monotonic() - net_start) * 1000.0
            return AdapterResult(
                outcome="pre_send_failed",
                reason=f"webhook_connect_failed:{type(exc).__name__}",
                batch_ms=round(batch_ms, 3),
                network_ms=round(network_ms, 3),
            )
        except _ConnectTimeoutError as exc:
            network_ms = (time.monotonic() - net_start) * 1000.0
            return AdapterResult(
                outcome="pre_send_failed",
                reason=f"webhook_connect_timeout:{exc}",
                batch_ms=round(batch_ms, 3),
                network_ms=round(network_ms, 3),
            )
        except (OSError, http.client.HTTPException) as exc:
            network_ms = (time.monotonic() - net_start) * 1000.0
            return AdapterResult(
                outcome="ambiguous_outcome",
                reason=f"webhook_io_uncertain:{type(exc).__name__}",
                batch_ms=round(batch_ms, 3),
                network_ms=round(network_ms, 3),
            )

        network_ms = (time.monotonic() - net_start) * 1000.0
        if 200 <= status < 300:
            return AdapterResult(
                outcome="accepted",
                reason="http_2xx_webhook_accepted",
                batch_ms=round(batch_ms, 3),
                network_ms=round(network_ms, 3),
            )
        if 400 <= status < 500 and status != 429:
            return AdapterResult(
                outcome="refused",
                reason=f"http_{status}",
                batch_ms=round(batch_ms, 3),
                network_ms=round(network_ms, 3),
            )
        return AdapterResult(
            outcome="ambiguous_outcome",
            reason=f"http_{status}_uncertain",
            batch_ms=round(batch_ms, 3),
            network_ms=round(network_ms, 3),
        )

    def _post_http(self, payload: bytes, headers: dict[str, str], deadline: float) -> int:
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise _ConnectTimeoutError("deadline_before_connect")
        conn_cls = http.client.HTTPSConnection if self._use_tls else http.client.HTTPConnection
        kwargs: dict[str, Any] = {"timeout": rem, **({"context": ssl.create_default_context()} if self._use_tls else {})}
        conn = conn_cls(self._host, self._port, **kwargs)
        try:
            try:
                conn.connect()
            except TimeoutError as exc:
                raise _ConnectTimeoutError("connect_timeout") from exc
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise _ConnectTimeoutError("deadline_after_connect")
            if conn.sock is not None:
                conn.sock.settimeout(rem)
            conn.request("POST", self._path, body=payload, headers=headers)
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("deadline_before_response")
            if conn.sock is not None:
                conn.sock.settimeout(rem)
            resp = conn.getresponse()
            resp.read(4096)
            return int(resp.status)
        finally:
            conn.close()

    def probe_status(self, item: DispatchTarget) -> AdapterOutcome | None:
        return None


class _ConnectTimeoutError(Exception):
    """Raised when connection setup fails or expires before request bytes are written."""


class MewieAdapter:
    """MuseGadget Mewie route: pull-only socket with zero auto-reprovision or serial probing."""

    route_name = "muse_mewie"

    def __init__(
        self,
        socket_path: Path | None = None,
        reader_active: Callable[[], bool] | None = None,
    ) -> None:
        self._socket_path = socket_path
        self._reader_active = reader_active

    def capabilities(self) -> AdapterCapabilities:
        sock_ok = _safe_bool(lambda: self._socket_path is not None and self._socket_path.is_socket())
        reader_ok = bool(callable(self._reader_active) and _safe_bool(self._reader_active))
        return AdapterCapabilities(self.route_name, bool(sock_ok and reader_ok), not reader_ok, callable(self._reader_active))

    def dispatch(self, item: DispatchTarget, batch: Sequence[DispatchTarget] | None = None) -> AdapterResult:
        if self._socket_path is not None and not self._socket_path.exists():
            return AdapterResult(outcome="pre_send_failed", reason="mewie_socket_absent")
        if self._reader_active is not None and self._reader_active():
            return AdapterResult(outcome="accepted", reason="mewie_reader_notified")
        return AdapterResult(outcome="unavailable", reason="mewie_pull_only_waiting")

    def probe_status(self, item: DispatchTarget) -> AdapterOutcome | None:
        return "accepted" if (self._reader_active is not None and self._reader_active()) else None


def build_capabilities_matrix(
    route_modes: dict[str, str],
    simulated_proven: dict[str, bool] | None = None,
    real_proven: dict[str, bool] | None = None,
    *,
    adapters: dict[str, Any] | None = None,
    codex_readiness: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Return per-route capability rows keeping simulated, real, and readiness evidence separate."""
    sim, real = simulated_proven or {}, real_proven or {}
    r_routes = codex_readiness.get("routes", {}) if isinstance(codex_readiness, dict) else {}
    src_ready_global = bool(codex_readiness.get("authoritative_source_ready", False)) if isinstance(codex_readiness, dict) else False
    rows: list[dict[str, Any]] = []
    for route in VALID_ROUTES:
        is_real = bool(real.get(route, False))
        caps = resolve_adapter_capabilities(route, adapters.get(route) if adapters is not None else None)
        r_info = r_routes.get(route, {}) if isinstance(r_routes, dict) else {}
        is_codex = route in ("codex_local", "codex_remote")
        raw_mode = route_modes.get(route, "legacy")
        safe_mode = raw_mode if (isinstance(raw_mode, str) and raw_mode in _VALID_MODES) else "invalid"
        raw_blockers = r_info.get("promotion_blockers", []) if isinstance(r_info, dict) else []
        blockers: list[str] = []
        if isinstance(raw_blockers, (list, tuple)):
            for b in raw_blockers:
                sb = b if (isinstance(b, str) and b in KNOWN_PROMOTION_BLOCKERS) else "promotion_blocked"
                if sb not in blockers:
                    blockers.append(sb)
        rows.append({"route": route, "mode": safe_mode, "simulated_verified": bool(sim.get(route, False)), "real_verified": is_real, "status": "verified" if is_real else "limited", "authorized_submitter_ready": bool(r_info.get("authorized_submitter_ready", caps.authorized_submitter_ready)) if isinstance(r_info, dict) else caps.authorized_submitter_ready, "pull_only": bool(r_info.get("pull_only", caps.pull_only)) if isinstance(r_info, dict) else caps.pull_only, "supports_status_probe": bool(r_info.get("supports_status_probe", caps.supports_status_probe)) if isinstance(r_info, dict) else caps.supports_status_probe, "authoritative_source_ready": bool(r_info.get("authoritative_source_ready", src_ready_global)) if is_codex else True, "promotion_ready": bool(r_info.get("promotion_ready", not blockers)) if isinstance(r_info, dict) and r_info else False, "promotion_blockers": blockers})
    return rows
