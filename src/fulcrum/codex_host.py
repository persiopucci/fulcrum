"""Shared read-only Codex host metadata classifier factory (fail closed)."""

from __future__ import annotations

import json
import math
import os
import re
import socket
import stat
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from fulcrum.codex_guard import CodexTargetKind
from fulcrum.events_metrics import percentile
from fulcrum.storage import StorageLayout

CodexPolicy = Literal["transition_observe", "strict"]
VALID_CODEX_POLICIES: frozenset[str] = frozenset({"transition_observe", "strict"})
_MAX_POLICY_BYTES = 4096

CANONICAL_CODEX_ADDR_RE = re.compile(r"^codex:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$")
CODEX_HOST_SCHEMA = "fulcrum.codex_host_metadata.v1"
APPROVED_DEFAULT_ORIGINS: frozenset[str] = frozenset({"codex-host-readonly-v1"})
_ALLOWED_RECORD_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "address",
        "session_id",
        "origin",
        "read_only",
        "observed_at_epoch",
        "host_kind",
        "host_id",
        "local_proof",
        "durable_proof",
    }
)
_ALLOWED_ENVELOPE_KEYS: frozenset[str] = frozenset({"schema", "records"})
_VALID_HOST_KINDS: frozenset[str] = frozenset({"local", "durable", "unknown", "none"})
_MAX_FUTURE_SKEW_S = 5.0
_MAX_TIMESTAMP = 1e15

CodexHostSource = Callable[[str, float], bytes | str | Mapping[str, Any] | None]


class CodexHostUnavailableError(Exception):
    """Raised when a read-only host metadata source is unreachable without a response."""


@dataclass(frozen=True)
class CodexHostRecord:
    """Validated immutable read-only metadata observation for one Codex session."""

    address: str
    origin: str
    observed_at_epoch: float
    host_kind: str
    host_id: str
    local_proof: bool
    durable_proof: bool


def resolve_codex_policy(layout: StorageLayout | None = None) -> CodexPolicy:
    """Resolve explicit Codex classification policy (transition_observe default in v0.4.4, strict opt-in)."""
    env_val = os.environ.get("FULCRUM_CODEX_POLICY", "").strip()
    if env_val:
        return env_val if env_val in VALID_CODEX_POLICIES else "strict"  # type: ignore[return-value]
    if layout is not None:
        cfg_path = layout.config_dir / "codex-policy.json"
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(cfg_path, flags)
        except FileNotFoundError:
            return "transition_observe"
        except OSError:
            return "strict"
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return "strict"
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw = fh.read(_MAX_POLICY_BYTES + 1)
        except OSError:
            return "strict"
        finally:
            if fd >= 0:
                os.close(fd)
        if len(raw) > _MAX_POLICY_BYTES:
            return "strict"
        try:
            parsed = _strict_loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError, RecursionError):
            return "strict"
        if not isinstance(parsed, Mapping) or set(parsed.keys()) != {"codex_policy"}:
            return "strict"
        val = parsed.get("codex_policy")
        if isinstance(val, str) and val in VALID_CODEX_POLICIES:
            return val  # type: ignore[return-value]
        return "strict"
    return "transition_observe"


def resolve_local_host_id(layout: StorageLayout | None = None) -> str:
    """Return trusted local host identifier from explicit env override or local hostname."""
    _ = layout
    env_host = os.environ.get("FULCRUM_LOCAL_HOST_ID", "").strip()
    if env_host:
        return env_host
    try:
        return socket.gethostname().strip()
    except OSError:
        return ""


def resolve_approved_host_source(layout: StorageLayout) -> CodexHostSource | None:
    """Return an approved read-only host metadata source for layout, or None.

    No static session map, rollout heuristic, archive lookup, or remote-control
    config probe is performed here. Until an authoritative broker-accessible
    read-only source is approved and wired, this returns None so every Codex
    target fails closed as 'unknown'.
    """
    _ = layout
    return None


def _is_finite_ts(value: object) -> bool:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    try:
        num = float(value)
    except OverflowError:
        return False
    return math.isfinite(num) and 0.0 < num <= _MAX_TIMESTAMP


def _parse_single_record(
    raw: object,
    *,
    queried_address: str,
    approved_origins: frozenset[str],
    now: float,
) -> CodexHostRecord | None:
    if not isinstance(raw, Mapping):
        return None
    if not (set(raw.keys()) <= _ALLOWED_RECORD_KEYS):
        return None
    if raw.get("schema") != CODEX_HOST_SCHEMA:
        return None
    if raw.get("read_only") is not True:
        return None
    addr = raw.get("address")
    if not isinstance(addr, str) or addr != queried_address:
        return None
    expected_sid = queried_address.split(":", 1)[1]
    if "session_id" in raw:
        sid = raw.get("session_id")
        if not isinstance(sid, str) or sid != expected_sid:
            return None
    origin = raw.get("origin")
    if not isinstance(origin, str) or not origin or origin not in approved_origins:
        return None
    observed_raw = raw.get("observed_at_epoch")
    if not _is_finite_ts(observed_raw):
        return None
    observed_at = float(observed_raw)  # type: ignore[arg-type]
    if observed_at > now + _MAX_FUTURE_SKEW_S:
        return None
    host_kind = raw.get("host_kind")
    if not isinstance(host_kind, str) or host_kind not in _VALID_HOST_KINDS:
        return None
    host_id = raw.get("host_id", "")
    if not isinstance(host_id, str):
        return None
    local_proof = raw.get("local_proof", False)
    durable_proof = raw.get("durable_proof", False)
    if not isinstance(local_proof, bool) or not isinstance(durable_proof, bool):
        return None
    return CodexHostRecord(
        address=addr,
        origin=origin,
        observed_at_epoch=observed_at,
        host_kind=host_kind,
        host_id=host_id.strip(),
        local_proof=local_proof,
        durable_proof=durable_proof,
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _strict_loads(text: str) -> object:
    return json.loads(
        text,
        object_pairs_hook=_reject_duplicate_keys,
        parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("non-finite JSON constant")),
    )


def _decode_payload(raw: bytes | str | Mapping[str, Any], *, max_bytes: int) -> object:
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise ValueError("host metadata payload exceeds max_bytes")
        return _strict_loads(raw.decode("utf-8"))
    if isinstance(raw, str):
        if len(raw.encode("utf-8")) > max_bytes:
            raise ValueError("host metadata payload exceeds max_bytes")
        return _strict_loads(raw)
    if isinstance(raw, Mapping):
        encoder = json.JSONEncoder(separators=(",", ":"), allow_nan=False)
        chunks: list[bytes] = []
        total = 0
        for part in encoder.iterencode(raw):
            b = part.encode("utf-8")
            total += len(b)
            if total > max_bytes:
                raise ValueError("host metadata payload exceeds max_bytes")
            chunks.append(b)
        return _strict_loads(b"".join(chunks).decode("utf-8"))
    raise ValueError("unsupported host metadata payload type")


def _evaluate_record(
    rec: CodexHostRecord,
    *,
    now: float,
    max_age_s: float,
    expected_local_host_id: str | None,
) -> tuple[CodexTargetKind, bool]:
    """Return (kind, is_stale) for a single structurally valid CodexHostRecord."""
    if rec.local_proof and rec.durable_proof:
        return "ambiguous", False
    if rec.host_kind == "local" and rec.durable_proof:
        return "ambiguous", False
    if rec.host_kind == "durable" and rec.local_proof:
        return "ambiguous", False
    if rec.host_kind in ("none", "unknown") and (rec.local_proof or rec.durable_proof):
        return "ambiguous", False
    if (
        expected_local_host_id
        and rec.host_kind == "durable"
        and rec.host_id
        and rec.host_id == expected_local_host_id
    ):
        return "ambiguous", False
    if rec.host_kind == "local":
        if not expected_local_host_id:
            return "ambiguous", False
        if rec.host_id and rec.host_id != expected_local_host_id:
            return "ambiguous", False

    is_stale = (now - rec.observed_at_epoch) > max_age_s
    if is_stale:
        return "unknown", True

    if rec.host_kind == "local" and rec.local_proof and not rec.durable_proof and rec.host_id:
        return "local", False
    if rec.host_kind == "durable" and rec.durable_proof and not rec.local_proof and rec.host_id:
        return "durable", False
    return "unknown", False


def _classify_payload(
    payload: bytes | str | Mapping[str, Any],
    *,
    address: str,
    max_bytes: int,
    max_age_s: float,
    approved_origins: frozenset[str],
    expected_local_host_id: str | None,
    now: float,
) -> tuple[CodexTargetKind, str | None, float | None]:
    try:
        decoded = _decode_payload(payload, max_bytes=max_bytes)
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        return "ambiguous", "invalid_payload", None
    if not isinstance(decoded, Mapping):
        return "ambiguous", "invalid_payload", None

    raw_records: list[object]
    if "records" in decoded:
        if not (set(decoded.keys()) <= _ALLOWED_ENVELOPE_KEYS) or decoded.get("schema") != CODEX_HOST_SCHEMA:
            return "ambiguous", "invalid_payload", None
        items = decoded.get("records")
        if not isinstance(items, list):
            return "ambiguous", "invalid_payload", None
        if not items:
            return "unknown", None, None
        raw_records = items
    else:
        raw_records = [decoded]

    parsed_records: list[CodexHostRecord] = []
    for item in raw_records:
        rec = _parse_single_record(
            item,
            queried_address=address,
            approved_origins=approved_origins,
            now=now,
        )
        if rec is None:
            return "ambiguous", "invalid_payload", None
        parsed_records.append(rec)

    fresh_positive: set[CodexTargetKind] = set()
    fresh_host_ids_by_kind: dict[CodexTargetKind, set[str]] = {}
    saw_stale = False
    latest_obs: float | None = None
    for rec in parsed_records:
        if latest_obs is None or rec.observed_at_epoch > latest_obs:
            latest_obs = rec.observed_at_epoch
        kind, is_stale = _evaluate_record(
            rec,
            now=now,
            max_age_s=max_age_s,
            expected_local_host_id=expected_local_host_id,
        )
        if is_stale:
            saw_stale = True
        if kind == "ambiguous":
            return "ambiguous", "invalid_payload", latest_obs
        if kind in ("local", "durable"):
            fresh_positive.add(kind)
            fresh_host_ids_by_kind.setdefault(kind, set()).add(rec.host_id)

    if len(fresh_positive) > 1:
        return "ambiguous", None, latest_obs
    if len(fresh_positive) == 1:
        chosen = next(iter(fresh_positive))
        if len(fresh_host_ids_by_kind.get(chosen, set())) > 1:
            return "ambiguous", None, latest_obs
        return chosen, ("stale_observation" if saw_stale else None), latest_obs
    return "unknown", ("stale_observation" if saw_stale else None), latest_obs


_MAX_INFLIGHT_PROBES = 4


class _BoundedSourceRunner:
    """Runs read-only source probes on capped daemon threads with real wall-clock timeout."""

    def __init__(self, timeout_s: float, *, max_inflight: int = _MAX_INFLIGHT_PROBES) -> None:
        self._timeout_s = max(0.01, min(5.0, float(timeout_s)))
        self._max_inflight = max(1, int(max_inflight))
        self._lock = threading.Lock()
        self._inflight = 0

    def call(
        self,
        source: CodexHostSource,
        address: str,
    ) -> tuple[bool, bytes | str | Mapping[str, Any] | None, Exception | None]:
        with self._lock:
            if self._inflight >= self._max_inflight:
                return False, None, TimeoutError("host metadata probe pool saturated")
            self._inflight += 1

        done = threading.Event()
        outcome: list[tuple[bytes | str | Mapping[str, Any] | None, Exception | None]] = []

        def _worker() -> None:
            try:
                outcome.append((source(address, self._timeout_s), None))
            except Exception as exc:
                outcome.append((None, exc))
            finally:
                with self._lock:
                    self._inflight -= 1
                done.set()

        try:
            thread = threading.Thread(target=_worker, name="codex-host-ro", daemon=True)
            thread.start()
        except Exception as exc:
            with self._lock:
                self._inflight -= 1
            return False, None, exc

        if not done.wait(timeout=self._timeout_s):
            return False, None, TimeoutError("host metadata probe timed out")
        payload, err = outcome[0]
        return True, payload, err


class CodexClassifierTelemetry:
    """Thread-safe aggregate classifier telemetry without personal or session identifiers."""

    def __init__(self, *, max_samples: int = 256) -> None:
        self._lock = threading.Lock()
        self._coverage: dict[str, int] = {"local": 0, "durable": 0, "unknown": 0, "ambiguous": 0}
        self._failures: dict[str, int] = {
            "no_source": 0,
            "timeout_or_pool": 0,
            "source_unavailable": 0,
            "source_error": 0,
            "invalid_payload": 0,
            "stale_observation": 0,
        }
        self._latencies_ms: deque[float] = deque(maxlen=max(1, int(max_samples)))
        self._last_observed_at_epoch: float | None = None

    def record(
        self,
        kind: CodexTargetKind,
        *,
        failure: str | None = None,
        latency_ms: float | None = None,
        observed_at_epoch: float | None = None,
    ) -> None:
        with self._lock:
            self._coverage[kind] = self._coverage.get(kind, 0) + 1
            if failure is not None:
                self._failures[failure] = self._failures.get(failure, 0) + 1
            if latency_ms is not None and math.isfinite(latency_ms) and latency_ms >= 0.0:
                self._latencies_ms.append(latency_ms)
            if observed_at_epoch is not None and math.isfinite(observed_at_epoch) and observed_at_epoch > 0.0:
                if self._last_observed_at_epoch is None or observed_at_epoch > self._last_observed_at_epoch:
                    self._last_observed_at_epoch = observed_at_epoch

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            samples = sorted(self._latencies_ms)
            last_obs = self._last_observed_at_epoch
            coverage = dict(self._coverage)
            failures = dict(self._failures)
        age_s: float | None = None
        if last_obs is not None and math.isfinite(ts):
            age_s = round(max(0.0, ts - last_obs), 3)
        return {
            "class_coverage": coverage,
            "failures": failures,
            "last_observation_age_s": age_s,
            "probe_latency_ms": {
                "samples": len(samples),
                "p50": percentile(samples, 50),
                "p95": percentile(samples, 95),
            },
        }


class CodexClassifierFn(Protocol):
    def __call__(self, address: str) -> CodexTargetKind: ...
    def telemetry_snapshot(self, *, now: float | None = None) -> dict[str, Any]: ...


class _BoundCodexClassifier:
    """Callable wrapper exposing aggregate telemetry_snapshot alongside classification."""

    def __init__(
        self,
        fn: Callable[[str], CodexTargetKind],
        telemetry: CodexClassifierTelemetry,
    ) -> None:
        self._fn = fn
        self._telemetry = telemetry

    def __call__(self, address: str) -> CodexTargetKind:
        return self._fn(address)

    def telemetry_snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        return self._telemetry.snapshot(now=now)


def build_codex_classifier(
    layout: StorageLayout,
    *,
    source: CodexHostSource | None = None,
    timeout_s: float = 1.0,
    max_age_s: float = 60.0,
    max_bytes: int = 8192,
    approved_origins: frozenset[str] = APPROVED_DEFAULT_ORIGINS,
    expected_local_host_id: str | None = None,
    now_fn: Callable[[], float] = time.time,
) -> CodexClassifierFn:
    """Build a fail-closed read-only Codex target classifier for the given StorageLayout."""
    bounded_max_bytes = max(128, min(65536, int(max_bytes)))
    bounded_max_age = max(0.0, float(max_age_s))
    origins = frozenset(approved_origins)
    runner = _BoundedSourceRunner(timeout_s)
    telemetry = CodexClassifierTelemetry()

    def _classify(address: str) -> CodexTargetKind:
        if not isinstance(address, str) or not CANONICAL_CODEX_ADDR_RE.fullmatch(address):
            telemetry.record("ambiguous", failure="invalid_payload")
            return "ambiguous"
        active_source = source if source is not None else resolve_approved_host_source(layout)
        if active_source is None:
            telemetry.record("unknown", failure="no_source")
            return "unknown"
        t0_ns = time.perf_counter_ns()
        completed, payload, exc = runner.call(active_source, address)
        elapsed_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
        if not completed:
            telemetry.record("ambiguous", failure="timeout_or_pool", latency_ms=elapsed_ms)
            return "ambiguous"
        if exc is not None:
            if isinstance(exc, CodexHostUnavailableError):
                telemetry.record("unknown", failure="source_unavailable", latency_ms=elapsed_ms)
                return "unknown"
            telemetry.record("ambiguous", failure="source_error", latency_ms=elapsed_ms)
            return "ambiguous"
        if payload is None:
            telemetry.record("unknown", latency_ms=elapsed_ms)
            return "unknown"
        try:
            now = float(now_fn())
        except Exception:
            telemetry.record("ambiguous", failure="source_error", latency_ms=elapsed_ms)
            return "ambiguous"
        if not math.isfinite(now):
            telemetry.record("ambiguous", failure="source_error", latency_ms=elapsed_ms)
            return "ambiguous"
        trusted_host_id = (
            expected_local_host_id.strip()
            if isinstance(expected_local_host_id, str)
            else resolve_local_host_id(layout)
        )
        kind, failure, observed_at = _classify_payload(
            payload,
            address=address,
            max_bytes=bounded_max_bytes,
            max_age_s=bounded_max_age,
            approved_origins=origins,
            expected_local_host_id=trusted_host_id,
            now=now,
        )
        telemetry.record(kind, failure=failure, latency_ms=elapsed_ms, observed_at_epoch=observed_at)
        return kind

    return _BoundCodexClassifier(_classify, telemetry)
