"""Shared read-only Codex host metadata classifier factory (fail closed)."""

from __future__ import annotations

import json
import math
import os
import re
import socket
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


def _read_policy_file_status(layout: StorageLayout | None) -> tuple[CodexPolicy | None, str | None]:
    if layout is None:
        return None, None
    from fulcrum.codex_sqlite import read_bounded_bytes_safe
    raw, exists, invalid = read_bounded_bytes_safe(layout.config_dir / "codex-policy.json", max_bytes=_MAX_POLICY_BYTES, reject_sqlite_magic=True)
    if not exists:
        return None, None
    if invalid or raw is None:
        return None, "codex_policy_invalid"
    try:
        parsed = _strict_loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        return None, "codex_policy_invalid"
    if not isinstance(parsed, Mapping) or set(parsed.keys()) != {"codex_policy"}:
        return None, "codex_policy_invalid"
    val = parsed.get("codex_policy")
    return (val, None) if (isinstance(val, str) and val in VALID_CODEX_POLICIES) else (None, "codex_policy_invalid")  # type: ignore[return-value]


def inspect_codex_policy_status(layout: StorageLayout | None = None) -> tuple[CodexPolicy, str | None]:
    """Return (effective_policy, policy_issue) distinguishing explicit strict vs error fallback."""
    env_present = "FULCRUM_CODEX_POLICY" in os.environ
    env_val: CodexPolicy | None = None
    if env_present:
        stripped = os.environ["FULCRUM_CODEX_POLICY"].strip()
        if not stripped or stripped not in VALID_CODEX_POLICIES:
            return "strict", "codex_policy_invalid"
        env_val = stripped  # type: ignore[assignment]
    file_val, file_issue = _read_policy_file_status(layout)
    if file_issue is not None:
        return "strict", file_issue
    if env_val is not None and file_val is not None and env_val != file_val:
        return "strict", "codex_policy_conflict"
    if env_val is not None:
        return env_val, None
    if file_val is not None:
        return file_val, None
    return "transition_observe", None


def resolve_codex_policy(layout: StorageLayout | None = None) -> CodexPolicy:
    """Resolve explicit Codex classification policy (transition_observe default in v0.4.4, strict opt-in)."""
    policy, _issue = inspect_codex_policy_status(layout)
    return policy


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
) -> tuple[CodexTargetKind, str | None, float | None, float | None]:
    try:
        decoded = _decode_payload(payload, max_bytes=max_bytes)
    except (OSError, ValueError, TypeError, UnicodeError, RecursionError, OverflowError):
        return "ambiguous", "invalid_payload", None, None
    if not isinstance(decoded, Mapping):
        return "ambiguous", "invalid_payload", None, None

    raw_records: list[object]
    if "records" in decoded:
        if not (set(decoded.keys()) <= _ALLOWED_ENVELOPE_KEYS) or decoded.get("schema") != CODEX_HOST_SCHEMA:
            return "ambiguous", "invalid_payload", None, None
        items = decoded.get("records")
        if not isinstance(items, list):
            return "ambiguous", "invalid_payload", None, None
        if not items:
            return "unknown", None, None, None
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
            return "ambiguous", "invalid_payload", None, None
        parsed_records.append(rec)

    fresh_positive: set[CodexTargetKind] = set()
    fresh_host_ids_by_kind: dict[CodexTargetKind, set[str]] = {}
    fresh_obs_by_kind: dict[CodexTargetKind, float] = {}
    saw_stale = False
    latest_obs: float | None = None
    for rec in parsed_records:
        kind, is_stale = _evaluate_record(
            rec,
            now=now,
            max_age_s=max_age_s,
            expected_local_host_id=expected_local_host_id,
        )
        if kind == "ambiguous":
            return "ambiguous", "invalid_payload", None, None
        if is_stale:
            saw_stale = True
        if latest_obs is None or rec.observed_at_epoch > latest_obs:
            latest_obs = rec.observed_at_epoch
        if kind in ("local", "durable"):
            fresh_positive.add(kind)
            fresh_host_ids_by_kind.setdefault(kind, set()).add(rec.host_id)
            prev = fresh_obs_by_kind.get(kind)
            if prev is None or rec.observed_at_epoch > prev:
                fresh_obs_by_kind[kind] = rec.observed_at_epoch

    if len(fresh_positive) > 1:
        return "ambiguous", None, None, None
    if len(fresh_positive) == 1:
        chosen = next(iter(fresh_positive))
        if len(fresh_host_ids_by_kind.get(chosen, set())) > 1:
            return "ambiguous", None, None, None
        return chosen, ("stale_observation" if saw_stale else None), latest_obs, fresh_obs_by_kind.get(chosen)
    return "unknown", ("stale_observation" if saw_stale else None), latest_obs, None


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


_VALID_TARGET_KINDS: frozenset[str] = frozenset({"local", "durable", "unknown", "ambiguous"})
_VALID_FAILURE_KEYS: frozenset[str] = frozenset(
    {"no_source", "timeout_or_pool", "source_unavailable", "source_error", "invalid_payload", "stale_observation"}
)


class CodexClassifierTelemetry:
    """Thread-safe aggregate classifier telemetry without personal or session identifiers."""

    def __init__(self, *, max_samples: int = 256) -> None:
        self._lock = threading.Lock()
        self._coverage: dict[str, int] = {k: 0 for k in ("local", "durable", "unknown", "ambiguous")}
        self._failures: dict[str, int] = {k: 0 for k in sorted(_VALID_FAILURE_KEYS)}
        self._latencies_ms: deque[float] = deque(maxlen=max(1, int(max_samples)))
        self._last_observed_at_epoch: float | None = None
        self._last_valid_proof_at_epoch: float | None = None

    def record(self, kind: CodexTargetKind, *, failure: str | None = None, latency_ms: float | None = None, observed_at_epoch: float | None = None, valid_proof_at_epoch: float | None = None) -> None:
        safe_kind = kind if kind in _VALID_TARGET_KINDS else "ambiguous"
        safe_failure = None if failure is None else (failure if failure in _VALID_FAILURE_KEYS else "source_error")
        with self._lock:
            self._coverage[safe_kind] += 1
            if safe_failure is not None:
                self._failures[safe_failure] += 1
            if latency_ms is not None and math.isfinite(latency_ms) and latency_ms >= 0.0:
                self._latencies_ms.append(latency_ms)
            if (
                safe_kind in ("local", "durable", "unknown")
                and safe_failure in (None, "stale_observation")
                and observed_at_epoch is not None
                and math.isfinite(observed_at_epoch)
                and observed_at_epoch > 0.0
                and (self._last_observed_at_epoch is None or observed_at_epoch > self._last_observed_at_epoch)
            ):
                self._last_observed_at_epoch = observed_at_epoch
            if (
                safe_kind in ("local", "durable")
                and safe_failure is None
                and valid_proof_at_epoch is not None
                and math.isfinite(valid_proof_at_epoch)
                and valid_proof_at_epoch > 0.0
                and (self._last_valid_proof_at_epoch is None or valid_proof_at_epoch > self._last_valid_proof_at_epoch)
            ):
                self._last_valid_proof_at_epoch = valid_proof_at_epoch

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        ts = time.time() if now is None else float(now)
        with self._lock:
            samples, last_obs, last_proof = sorted(self._latencies_ms), self._last_observed_at_epoch, self._last_valid_proof_at_epoch
            coverage, failures = dict(self._coverage), dict(self._failures)
        age_s = round(max(0.0, ts - last_obs), 3) if (last_obs is not None and math.isfinite(ts)) else None
        proof_age_s = round(max(0.0, ts - last_proof), 3) if (last_proof is not None and math.isfinite(ts)) else None
        return {"class_coverage": coverage, "failures": failures, "last_observation_age_s": age_s, "last_valid_proof_age_s": proof_age_s, "probe_latency_ms": {"samples": len(samples), "p50": percentile(samples, 50), "p95": percentile(samples, 95)}}


@dataclass(frozen=True)
class ProbeVerdict:
    """Detailed single-target host classification verdict used by telemetry and two-phase cutover."""

    kind: CodexTargetKind
    failure: str | None
    valid_obs_epoch: float | None
    valid_proof_epoch: float | None
    latency_ms: float | None


class CodexClassifierFn(Protocol):
    def __call__(self, address: str) -> CodexTargetKind: ...
    def telemetry_snapshot(self, *, now: float | None = None) -> dict[str, Any]: ...
    def has_authoritative_source(self) -> bool: ...
    def underlying_source(self) -> CodexHostSource | None: ...


@dataclass(frozen=True)
class ClassifierConfig:
    """Immutable normalized probe parameters bound to an official _BoundCodexClassifier."""
    timeout_s: float | None
    max_age_s: float | None
    max_bytes: int | None
    approved_origins: frozenset[str]
    expected_local_host_id: str | None


class _BoundCodexClassifier:
    """Callable wrapper exposing aggregate telemetry, immutable normalized config, and source binding."""
    def __init__(self, fn: Callable[[str], CodexTargetKind], telemetry: CodexClassifierTelemetry, source_getter: Callable[[], CodexHostSource | None], layout: StorageLayout, *, source: CodexHostSource | None = None, timeout_s: object = 1.0, max_age_s: object = 60.0, max_bytes: object = 8192, origins: frozenset[str] = APPROVED_DEFAULT_ORIGINS, expected_local_host_id: str | None = None) -> None:
        self._fn, self._telemetry, self._source_getter, self._layout, self._fixed_source = fn, telemetry, source_getter, layout, source
        self._config = ClassifierConfig(normalize_timeout_s(timeout_s), normalize_max_age_s(max_age_s), normalize_max_bytes(max_bytes), origins, expected_local_host_id)
    def __call__(self, address: str) -> CodexTargetKind: return self._fn(address)
    def telemetry_snapshot(self, *, now: float | None = None) -> dict[str, Any]: return self._telemetry.snapshot(now=now)
    def config(self) -> ClassifierConfig: return self._config
    def underlying_source(self) -> CodexHostSource | None: return self._fixed_source if self._fixed_source is not None else self._source_getter()
    def has_callable_source(self) -> bool: return callable(self.underlying_source())
    def has_authoritative_source(self) -> bool:
        src, approved = self.underlying_source(), resolve_approved_host_source(self._layout)
        return bool(callable(src) and approved is not None and src is approved)


def resolve_bound_dispatcher_source(
    layout: StorageLayout, clf: Any, explicit_host_source: CodexHostSource | None,
) -> tuple[CodexHostSource | None, ClassifierConfig | None, str | None]:
    """Verify official classifier type and exact identity across approved, classifier, and explicit sources."""
    approved = resolve_approved_host_source(layout)
    if approved is None or explicit_host_source is None or not callable(explicit_host_source) or not isinstance(clf, _BoundCodexClassifier):
        return None, None, "no_authoritative_host_source"
    clf_src = clf._fixed_source if clf._fixed_source is not None else clf.underlying_source()
    if clf_src is None or not callable(clf_src):
        return None, None, "no_authoritative_host_source"
    if clf_src is not approved or explicit_host_source is not approved:
        return None, None, "host_source_conflict"
    return approved, clf.config(), None


def normalize_max_age_s(raw: object, *, cap_s: float | None = None) -> float | None:
    """Return a finite positive max_age_s (optionally capped by cap_s), else None (D3)."""
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        return None
    val = float(raw)
    if not math.isfinite(val) or val <= 0.0:
        return None
    return min(val, cap_s) if cap_s is not None else val


def normalize_timeout_s(raw: object) -> float | None:
    """Return a finite positive timeout_s, else None."""
    return normalize_max_age_s(raw)


def normalize_max_bytes(raw: object) -> int | None:
    """Return a clamped positive int max_bytes (rejecting bools/non-ints), else None (R6-04)."""
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        return None
    return max(128, min(65536, raw))


def probe_codex_target_detailed(
    layout: StorageLayout, address: str, *, source: CodexHostSource | None = None,
    timeout_s: object = 1.0, max_age_s: object = 60.0, max_bytes: object = 8192,
    approved_origins: frozenset[str] = APPROVED_DEFAULT_ORIGINS,
    expected_local_host_id: str | None = None, now_fn: Callable[[], float] = time.time,
    runner: _BoundedSourceRunner | None = None,
) -> ProbeVerdict:
    """Probe one Codex target address fail-closed and return structured verdict + proof timestamp."""
    if not isinstance(address, str) or not CANONICAL_CODEX_ADDR_RE.fullmatch(address):
        return ProbeVerdict("ambiguous", "invalid_payload", None, None, None)
    active_source = source if source is not None else resolve_approved_host_source(layout)
    if active_source is None:
        return ProbeVerdict("unknown", "no_source", None, None, None)
    norm_bytes = normalize_max_bytes(max_bytes)
    if norm_bytes is None:
        return ProbeVerdict("ambiguous", "invalid_payload", None, None, 0.0)
    norm_age = normalize_max_age_s(max_age_s)
    if norm_age is None:
        return ProbeVerdict("unknown", "stale_observation", None, None, 0.0)
    norm_to = normalize_timeout_s(timeout_s)
    if norm_to is None:
        return ProbeVerdict("ambiguous", "timeout_or_pool", None, None, 0.0)
    active_runner = runner if runner is not None else _BoundedSourceRunner(norm_to)
    t0_ns = time.perf_counter_ns()
    completed, payload, exc = active_runner.call(active_source, address)
    elapsed_ms = (time.perf_counter_ns() - t0_ns) / 1_000_000.0
    if not completed:
        return ProbeVerdict("ambiguous", "timeout_or_pool", None, None, elapsed_ms)
    if exc is not None:
        return ProbeVerdict("unknown", "source_unavailable", None, None, elapsed_ms) if isinstance(exc, CodexHostUnavailableError) else ProbeVerdict("ambiguous", "timeout_or_pool" if isinstance(exc, TimeoutError) else "source_error", None, None, elapsed_ms)
    if payload is None:
        return ProbeVerdict("unknown", None, None, None, elapsed_ms)
    try:
        now = float(now_fn())
    except Exception:
        return ProbeVerdict("ambiguous", "source_error", None, None, elapsed_ms)
    if not math.isfinite(now):
        return ProbeVerdict("ambiguous", "source_error", None, None, elapsed_ms)
    trusted_host_id = expected_local_host_id.strip() if isinstance(expected_local_host_id, str) else resolve_local_host_id(layout)
    kind, failure, valid_obs, valid_proof = _classify_payload(payload, address=address, max_bytes=norm_bytes, max_age_s=norm_age, approved_origins=frozenset(approved_origins), expected_local_host_id=trusted_host_id, now=now)
    return ProbeVerdict(kind, failure, valid_obs, valid_proof, elapsed_ms)


def build_codex_classifier(
    layout: StorageLayout, *, source: CodexHostSource | None = None,
    timeout_s: object = 1.0, max_age_s: object = 60.0, max_bytes: object = 8192,
    approved_origins: frozenset[str] = APPROVED_DEFAULT_ORIGINS,
    expected_local_host_id: str | None = None, now_fn: Callable[[], float] = time.time,
) -> CodexClassifierFn:
    """Build a fail-closed read-only Codex target classifier for the given StorageLayout."""
    norm_to = normalize_timeout_s(timeout_s)
    origins, runner, telemetry = frozenset(approved_origins), _BoundedSourceRunner(norm_to if norm_to is not None else 0.05), CodexClassifierTelemetry()
    _get_source: Callable[[], CodexHostSource | None] = (lambda: source if source is not None else resolve_approved_host_source(layout))
    def _classify(address: str) -> CodexTargetKind:
        v = probe_codex_target_detailed(layout, address, source=source, timeout_s=timeout_s, max_age_s=max_age_s, max_bytes=max_bytes, approved_origins=origins, expected_local_host_id=expected_local_host_id, now_fn=now_fn, runner=runner)
        telemetry.record(v.kind, failure=v.failure, latency_ms=v.latency_ms, observed_at_epoch=v.valid_obs_epoch, valid_proof_at_epoch=v.valid_proof_epoch)
        return v.kind
    return _BoundCodexClassifier(_classify, telemetry, _get_source, layout, source=source, timeout_s=timeout_s, max_age_s=max_age_s, max_bytes=max_bytes, origins=origins, expected_local_host_id=expected_local_host_id)
