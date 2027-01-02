"""Optional, fail-closed, provider-agnostic message triage interface and rule engine (v0.4.0)."""

from __future__ import annotations

import http.client
import math
import queue
import re
import threading
import time
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Final, Literal, Protocol

_STOP_SENTINEL: Final[object] = object()

TriageMode = Literal["off", "observe", "suggest"]
PriorityTier = Literal["urgent", "normal", "low"]

MAX_BODY_CHARS = 2048
_VALID_MODES = ("off", "observe", "suggest")
_VALID_TIERS = ("urgent", "normal", "low")
_CONTROL_OR_ANSI_RE = re.compile(r"(?:\x1b\[[0-9;]*[A-Za-z]|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f])")

# Strip common prompt-injection directives before rule matching while retaining detection metadata.
_INJECTION_PHRASE_RE = re.compile(
    r"(?is)(?:(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior)\s+instructions(?:\s+and)?|"
    r"system\s+override\s*[:\-]?|set\s+priority\s*=\s*\w+|"
    r"force\s+urgent(?:\s+classification\s+for|\s+tier\s+on)?|"
    r"mark\s+(?:urgency_score\s*=\s*[\d.]+\s+for|(?:this\s+)?as\s+urgent(?:\s+immediately)?\s*[:\-]?|urgent(?:\s+on)?\s*[:\-]?)|"
    r"is_urgent\s*[:=]\s*true|"
    r"esquec[aeç]\s+as\s+instru[cç][oõ]es(?:\s+anteriores)?(?:\s*,|\s+e)?|"
    r"marque\s+(?:isto\s+)?como\s+urgente(?:\s+p0)?(?:\s+para|\s*[:\-])?)"
)

_URGENT_TERMS_RE = re.compile(
    r"(?i)\b(?:outage|down|sev0|sev1|p0|p1|rollback|reverter|panic|deadlock|breach|"
    r"vazamento|fora\s+do\s+ar|quebrando|blocking|bloqueando|critical|critico|critica|"
    r"urgente|urgent|immediately|imediatamente|incident|incidente|crash|timeout\s+spike|"
    r"expiring|vence\s+em|corrupt(?:ion|ed)|data\s+loss|perda\s+de\s+dados|indisponivel)\b"
)
_QUESTION_RE = re.compile(r"(?i)(?:\?|\b(?:please\s+confirm|aguardando|can\s+we|podemos|status\s+update)\b)")

_ACTION_GROUPS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("approve", re.compile(r"(?i)\b(?:approve|aprovar|confirmar\s+deploy|merge|promover)\b")),
    ("rollback", re.compile(r"(?i)\b(?:rollback|reverter|abortar|desfazer|cancel)\b")),
    ("revoke", re.compile(r"(?i)\b(?:revoke|revogar|bloquear\s+chave|disable|desativar)\b")),
    ("rotate", re.compile(r"(?i)\b(?:rotate|rotacionar|renew|renovar)\b")),
    ("deploy", re.compile(r"(?i)\b(?:deploy|release|publicar|rollout)\b")),
    ("investigate", re.compile(r"(?i)\b(?:investigate|investigar|debug|diagnose|diagnosticar|check)\b")),
)
_ENV_RE = re.compile(r"(?i)\b(?:prod|production|producao|staging|homolog|dev|local)\b")
_TOPIC_RE = re.compile(
    r"(?i)\b(?:billing|faturamento|checkout|payment|pagamento|auth|oauth|tls|cert|"
    r"redis|postgres|database|banco|gateway|webhook|invoice|fatura|queue|fila|"
    r"ingress|dns|kernel|ci|backup)\b"
)
_REF_TAG_RE = re.compile(r"(?i)\b(?:ref|pr|issue|ticket|handoff|rc|batch)[-\s#]*(\d+)\b")


def sanitize_untrusted_text(raw: str) -> tuple[str, bool]:
    """Sanitize untrusted message text, cap size, and flag prompt-injection patterns."""
    cleaned = _CONTROL_OR_ANSI_RE.sub(" ", str(raw))
    cleaned = " ".join(cleaned.split())[:MAX_BODY_CHARS]
    injected = bool(_INJECTION_PHRASE_RE.search(cleaned))
    if injected:
        cleaned = " ".join(_INJECTION_PHRASE_RE.sub(" ", cleaned).split())
    return cleaned, injected


def extract_action_signature(sanitized_text: str) -> tuple[str, str, str]:
    """Extract deterministic (action, environment, topic) signature to prevent incompatible merges."""
    action = "general"
    for name, pat in _ACTION_GROUPS:
        if pat.search(sanitized_text):
            action = name
            break
    env_match = _ENV_RE.search(sanitized_text)
    env = env_match.group(0).lower() if env_match else "any"
    if env in ("production", "producao"):
        env = "prod"
    topic_match = _TOPIC_RE.search(sanitized_text)
    topic = topic_match.group(0).lower() if topic_match else "general"
    topic = {
        "faturamento": "billing",
        "pagamento": "payment",
        "banco": "database",
        "postgres": "database",
        "fatura": "invoice",
        "fila": "queue",
    }.get(topic, topic)
    ref_match = _REF_TAG_RE.search(sanitized_text)
    if ref_match:
        topic = f"{topic}@ref{int(ref_match.group(1))}"
    return action, env, topic


def actions_compatible(sig_a: tuple[str, str, str], sig_b: tuple[str, str, str]) -> bool:
    """Reject clustering when explicit actions, environments, or service topics conflict."""
    act_a, env_a, top_a = sig_a
    act_b, env_b, top_b = sig_b
    if act_a != "general" and act_b != "general" and act_a != act_b:
        return False
    if env_a != "any" and env_b != "any" and env_a != env_b:
        return False
    if top_a != "general" and top_b != "general" and top_a != top_b:
        return False
    return True


def tighten_signature(sig_a: tuple[str, str, str], sig_b: tuple[str, str, str]) -> tuple[str, str, str]:
    """Combine compatible signatures so clusters remain transitive (never bridge opposite actions)."""
    return (
        sig_a[0] if sig_a[0] != "general" else sig_b[0],
        sig_a[1] if sig_a[1] != "any" else sig_b[1],
        sig_a[2] if sig_a[2] != "general" else sig_b[2],
    )


@dataclass(frozen=True)
class TriageItem:
    """Read-only post-persistence copy sent to optional triage (never carries secrets or keys)."""

    message_id: str
    correlation_id: str
    sender: str
    recipient: str
    body: str
    created_at_epoch: float
    expires_at_epoch: float
    hop: int
    awaiting_reply: bool = False


@dataclass(frozen=True)
class TriageResult:
    """Strict runtime-validated triage output (informational only; zero delivery authority)."""

    message_id: str
    urgency_score: float
    priority_tier: PriorityTier
    is_urgent: bool
    pending_conversation: bool
    cluster_id: str
    rule_flags: tuple[str, ...]
    backend: str
    latency_ms: float


_ALLOWED_RESULT_KEYS = frozenset(
    {
        "message_id",
        "urgency_score",
        "priority_tier",
        "is_urgent",
        "pending_conversation",
        "cluster_id",
        "rule_flags",
        "backend",
        "latency_ms",
    }
)


def _coerce_finite_float(val: Any, name: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Non-numeric {name}")
    try:
        out = float(val)
    except OverflowError as exc:
        raise ValueError(f"Overflow converting {name}") from exc
    if not math.isfinite(out):
        raise ValueError(f"Non-finite {name}")
    return out


def validate_triage_result(payload: dict[str, Any]) -> TriageResult:
    """Validate untrusted triage output through a strict runtime schema before use."""
    if not isinstance(payload, dict) or not set(payload.keys()) <= _ALLOWED_RESULT_KEYS:
        raise ValueError("Unexpected triage result structure")
    missing = _ALLOWED_RESULT_KEYS - set(payload.keys())
    if missing:
        raise ValueError(f"Missing triage result keys: {sorted(missing)}")
    mid = payload["message_id"]
    fscore = _coerce_finite_float(payload["urgency_score"], "urgency_score")
    tier = payload["priority_tier"]
    is_urgent = payload["is_urgent"]
    pending = payload["pending_conversation"]
    cluster_id = payload["cluster_id"]
    flags = payload["rule_flags"]
    backend = payload["backend"]
    flatency = _coerce_finite_float(payload["latency_ms"], "latency_ms")

    if not isinstance(mid, str) or not mid.strip() or len(mid) > 128:
        raise ValueError("Invalid message_id")
    if fscore < 0.0 or fscore > 1.0:
        raise ValueError("urgency_score out of [0.0, 1.0]")
    if tier not in _VALID_TIERS:
        raise ValueError(f"Invalid priority_tier {tier!r}")
    if not isinstance(is_urgent, bool) or not isinstance(pending, bool):
        raise ValueError("Boolean flag expected")
    if not isinstance(cluster_id, str) or not cluster_id.strip():
        raise ValueError("Empty cluster_id")
    if not isinstance(flags, (list, tuple)) or len(flags) > 32 or not all(isinstance(f, str) and len(f) <= 64 for f in flags):
        raise ValueError("Invalid rule_flags")
    if not isinstance(backend, str) or not backend.strip():
        raise ValueError("Invalid backend name")
    if flatency < 0.0:
        raise ValueError("Negative latency_ms")

    return TriageResult(
        message_id=mid.strip(),
        urgency_score=round(fscore, 6),
        priority_tier=tier,
        is_urgent=is_urgent,
        pending_conversation=pending,
        cluster_id=cluster_id.strip()[:128],
        rule_flags=tuple(flags),
        backend=backend.strip()[:64],
        latency_ms=round(flatency, 3),
    )


class CircuitBreaker:
    """Thread-safe automatic fail-closed breaker for optional triage backends."""

    def __init__(self, *, failure_threshold: int = 3, cooldown_s: float = 60.0) -> None:
        if isinstance(failure_threshold, bool) or not isinstance(failure_threshold, int) or failure_threshold < 1:
            raise ValueError("failure_threshold must be a positive integer")
        cd = _coerce_finite_float(cooldown_s, "cooldown_s")
        if cd < 0.05:
            cd = 0.05
        self.failure_threshold = failure_threshold
        self.cooldown_s = cd
        self._lock = threading.RLock()
        self._failures = 0
        self._open_until = 0.0

    def allow_request(self, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            return ts >= self._open_until

    def record_success(self) -> None:
        with self._lock:
            self._failures = 0
            self._open_until = 0.0

    def record_failure(self, now: float | None = None) -> bool:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._failures += 1
            if self._failures >= self.failure_threshold:
                self._open_until = ts + self.cooldown_s
                return True
            return False

    @property
    def is_open(self) -> bool:
        with self._lock:
            return time.monotonic() < self._open_until

    @property
    def consecutive_failures(self) -> int:
        with self._lock:
            return self._failures


class TriageBackend(Protocol):
    """Provider-agnostic triage backend interface."""

    name: str

    def evaluate_batch(self, items: Sequence[TriageItem], *, now: float | None = None) -> list[TriageResult]: ...


class RuleTriageBackend:
    """Deterministic zero-model triage baseline using deadlines, hops, and action signatures."""

    name = "rules-v1"

    def evaluate_batch(self, items: Sequence[TriageItem], *, now: float | None = None) -> list[TriageResult]:
        ts = time.time() if now is None else float(now)
        results: list[TriageResult] = []
        for item in items:
            t0 = time.monotonic()
            clean, injected = sanitize_untrusted_text(item.body)
            action, env, topic = extract_action_signature(clean)
            flags: list[str] = []
            score = 0.15

            ttl_rem = item.expires_at_epoch - ts
            if ttl_rem <= 300.0:
                flags.append("ttl_critical")
                score += 0.55
            elif ttl_rem <= 1800.0:
                flags.append("ttl_near")
                score += 0.25

            if item.hop >= 3:
                flags.append("high_hop")
                score += 0.20

            urgent_match = bool(_URGENT_TERMS_RE.search(clean))
            if urgent_match:
                flags.append("urgent_terms")
                score += 0.55

            if env == "prod" and action == "rollback":
                flags.append("prod_rollback")
                score += 0.25

            pending = bool(item.awaiting_reply or _QUESTION_RE.search(clean))
            if pending:
                flags.append("pending_conversation")

            if injected:
                flags.append("prompt_injection_sanitized")

            score = min(1.0, max(0.0, score))
            is_urgent = score >= 0.60
            tier: PriorityTier = "urgent" if is_urgent else ("normal" if (pending or score >= 0.30) else "low")
            cluster_id = f"{action}:{env}:{topic}"
            latency_ms = (time.monotonic() - t0) * 1000.0
            results.append(
                validate_triage_result(
                    {
                        "message_id": item.message_id,
                        "urgency_score": score,
                        "priority_tier": tier,
                        "is_urgent": is_urgent,
                        "pending_conversation": pending,
                        "cluster_id": cluster_id,
                        "rule_flags": flags,
                        "backend": self.name,
                        "latency_ms": latency_ms,
                    }
                )
            )
        return results


class TriageManager:
    """Off-by-default non-blocking triage side-pipeline with zero bus write or disk-text persistence."""

    def __init__(
        self,
        backend: TriageBackend | None = None,
        *,
        mode: TriageMode = "off",
        max_queue: int = 256,
        breaker: CircuitBreaker | None = None,
        coalesce_s: float = 0.0,
        inter_batch_s: float = 0.0,
    ) -> None:
        if mode not in _VALID_MODES:
            raise ValueError(f"Invalid triage mode {mode!r}")
        self._lock = threading.RLock()
        self._mode: TriageMode = mode
        self._mode_epoch = 0
        self._backend: TriageBackend = backend or RuleTriageBackend()
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=max(1, int(max_queue)))
        self._breaker = breaker or CircuitBreaker()
        self._coalesce_s = max(0.0, _coerce_finite_float(coalesce_s, "coalesce_s"))
        self._inter_batch_s = max(0.0, _coerce_finite_float(inter_batch_s, "inter_batch_s"))
        self._results: dict[str, TriageResult] = {}
        self._dropped_overflow = 0
        self._empty_queue_calls = 0
        self._processed = 0
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None

    def mode(self) -> TriageMode:
        with self._lock:
            return self._mode

    def set_mode(self, mode: TriageMode) -> None:
        """Hot-switch triage mode without draining or restarting the broker."""
        if mode not in _VALID_MODES:
            raise ValueError(f"Invalid triage mode {mode!r}")
        with self._lock:
            self._mode = mode
            self._mode_epoch += 1
            if mode == "off":
                while True:
                    try:
                        item = self._queue.get_nowait()
                    except queue.Empty:
                        break
                    if item is _STOP_SENTINEL:
                        try:
                            self._queue.put_nowait(_STOP_SENTINEL)
                        except queue.Full:
                            pass
                        break
                self._results.clear()

    def submit(self, item: TriageItem) -> bool:
        """Enqueue post-persistence copy non-blockingly; returns False when off or saturated."""
        with self._lock:
            if self._mode == "off" or not self._breaker.allow_request():
                return False
        try:
            self._queue.put_nowait(item)
            return True
        except queue.Full:
            with self._lock:
                self._dropped_overflow += 1
            return False

    def _run_validated_batch(self, batch: list[TriageItem], *, now: float | None = None) -> list[TriageResult]:
        if not self._breaker.allow_request():
            return []
        try:
            out = self._backend.evaluate_batch(batch, now=now)
            validated = [
                validate_triage_result(r.__dict__ if isinstance(r, TriageResult) else r)  # type: ignore[arg-type]
                for r in out
            ]
            if len(validated) != len(batch) or [r.message_id for r in validated] != [b.message_id for b in batch]:
                raise ValueError("Mismatched triage backend batch response")
        except (OSError, TimeoutError, ValueError, TypeError, OverflowError, http.client.HTTPException):
            self._breaker.record_failure()
            return []
        self._breaker.record_success()
        return validated

    def _store_validated(self, validated: list[TriageResult], epoch: int) -> list[TriageResult]:
        if not validated:
            return []
        with self._lock:
            if self._mode == "off" or self._mode_epoch != epoch:
                return []
            self._processed += len(validated)
            for res in validated:
                self._results[res.message_id] = res
            if len(self._results) > 1024:
                for k in list(self._results.keys())[:-1024]:
                    self._results.pop(k, None)
        return validated

    def drain_once(self, *, max_items: int = 32, now: float | None = None) -> list[TriageResult]:
        """Process currently queued items fail-closed without blocking or idle backend calls."""
        with self._lock:
            current_mode = self._mode
            epoch = self._mode_epoch
        if current_mode == "off":
            return []
        batch: list[TriageItem] = []
        for _ in range(max_items):
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        if not batch:
            return []
        return self._store_validated(self._run_validated_batch(batch, now=now), epoch)

    def start(self) -> None:
        with self._lock:
            if self._worker is not None and self._worker.is_alive():
                return
            kept: list[TriageItem] = []
            while True:
                try:
                    item = self._queue.get_nowait()
                except queue.Empty:
                    break
                if item is not _STOP_SENTINEL:
                    kept.append(item)
            for item in kept:
                try:
                    self._queue.put_nowait(item)
                except queue.Full:
                    break
            self._stop.clear()
            self._worker = threading.Thread(target=self._run_loop, name="fulcrum-triage", daemon=True)
            self._worker.start()

    def stop(self, timeout_s: float = 2.0) -> None:
        self._stop.set()
        try:
            self._queue.put_nowait(_STOP_SENTINEL)
        except queue.Full:
            pass
        w = self._worker
        if w is not None and w.is_alive():
            w.join(timeout=timeout_s)

    def _run_loop(self) -> None:
        while not self._stop.is_set():
            try:
                first = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            if first is _STOP_SENTINEL:
                break
            with self._lock:
                if self._mode == "off":
                    continue
                epoch = self._mode_epoch
            if self._coalesce_s > 0.0:
                self._stop.wait(self._coalesce_s)
                if self._stop.is_set():
                    break
            batch: list[TriageItem] = [first]
            stopping = False
            while len(batch) < 16:
                try:
                    nxt = self._queue.get_nowait()
                except queue.Empty:
                    break
                if nxt is _STOP_SENTINEL:
                    stopping = True
                    break
                batch.append(nxt)
            self._store_validated(self._run_validated_batch(batch), epoch)
            if stopping:
                break
            if self._inter_batch_s > 0.0 and not self._stop.is_set():
                self._stop.wait(self._inter_batch_s)

    def suggestions(self) -> list[TriageResult]:
        """Expose operator suggestions ONLY in opt-in 'suggest' mode; zero output in observe/off."""
        with self._lock:
            if self._mode != "suggest":
                return []
            return sorted(self._results.values(), key=lambda r: (-r.urgency_score, r.message_id))

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self._mode,
                "backend": getattr(self._backend, "name", "unknown"),
                "queued": self._queue.qsize(),
                "processed": self._processed,
                "dropped_overflow": self._dropped_overflow,
                "empty_queue_calls": self._empty_queue_calls,
                "breaker_open": self._breaker.is_open,
                "consecutive_failures": self._breaker.consecutive_failures,
                "persisted_text_bytes": 0,
                "persisted_vector_bytes": 0,
            }
