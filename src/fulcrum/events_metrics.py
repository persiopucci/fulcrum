"""SQL-side dispatch metrics aggregation and empty snapshot helpers."""

from __future__ import annotations

import math
import sqlite3
import time
from typing import Any

from fulcrum.codex_sqlite import DbSchemaDataError, parse_sqlite_float, parse_sqlite_int, validate_db_schema_and_types
from fulcrum.events_adapters import VALID_ROUTES

KNOWN_STATES: frozenset[str] = frozenset(
    {"persisted", "queued", "attempting", "adapter_accepted", "native_started", "acked", "replied"}
)
KNOWN_OUTCOME_REASONS: frozenset[str] = frozenset(
    {
        "suppressed_silent",
        "max_hops",
        "expired",
        "revoked",
        "pre_send_failed",
        "unavailable",
        "max_attempts",
        "uncertain",
        "uncertain_exhausted",
        "refused",
        "legacy_owned",
        "codex_target_unknown",
        "codex_target_ambiguous",
        "durable_no_submitter",
    }
)
_VALID_MODES: frozenset[str] = frozenset({"legacy", "observe", "active"})


def _sanitize_route_modes(route_modes: dict[str, str]) -> dict[str, str]:
    return {
        r: (route_modes[r] if route_modes.get(r) in _VALID_MODES else "invalid")
        for r in VALID_ROUTES
    }


def percentile(sorted_vals: list[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    idx = max(0, min(len(sorted_vals) - 1, int((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 3)


def empty_metrics_snapshot(
    default_modes: dict[str, str],
    *,
    codex_readiness: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return zeroed dispatch-metrics payload when no dispatch DB exists yet."""
    snap: dict[str, Any] = {
        "total": 0,
        "by_state": {},
        "by_reason": {},
        "backlog_count": 0,
        "expired_in_observe": 0,
        "expired_in_legacy": 0,
        "unconfirmed_accepted_count": 0,
        "max_queue_age_s": 0.0,
        "empty_queue_ai_calls": 0,
        "routes": _sanitize_route_modes(default_modes),
        "stage_latency_ms": {
            k: {"samples": 0, "p50": None, "p95": None}
            for k in ("persist_to_attempt", "batch", "network", "native_start", "ack")
        },
    }
    if codex_readiness is not None:
        snap["codex_readiness"] = codex_readiness
    return snap


def query_metrics_snapshot(
    conn: sqlite3.Connection,
    route_modes: dict[str, str],
    empty_queue_ai_calls: int,
    *,
    now: float | None = None,
    unconfirmed_after_s: float = 120.0,
    codex_readiness: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compute SQL-side telemetry without exposing message bodies, secrets, or tokens."""
    ts = time.time() if now is None else float(now)
    after_s = float(unconfirmed_after_s)
    if not math.isfinite(ts) or not math.isfinite(after_s) or after_s < 0.0:
        raise ValueError("now and unconfirmed_after_s must be finite with unconfirmed_after_s >= 0")
    started_tx = not conn.in_transaction
    if started_tx:
        conn.execute("BEGIN")
    try:
        snap = _query_metrics_snapshot_in_tx(conn, route_modes, empty_queue_ai_calls, ts, after_s)
        if codex_readiness is not None:
            snap["codex_readiness"] = codex_readiness
        return snap
    finally:
        if started_tx and conn.in_transaction:
            conn.execute("COMMIT")


def _finite_ms(val: float) -> float:
    if not math.isfinite(val):
        raise DbSchemaDataError("non_finite_metric")
    return val


def _query_metrics_snapshot_in_tx(
    conn: sqlite3.Connection,
    route_modes: dict[str, str],
    empty_queue_ai_calls: int,
    ts: float,
    after_s: float,
) -> dict[str, Any]:
    validate_db_schema_and_types(conn)
    by_state: dict[str, int] = {}
    for r in conn.execute("SELECT state, COUNT(*) AS cnt FROM dispatches GROUP BY state"):
        raw_state = str(r["state"])
        key = raw_state if raw_state in KNOWN_STATES else "other"
        by_state[key] = by_state.get(key, 0) + int(r["cnt"])
    by_reason: dict[str, int] = {}
    for r in conn.execute("SELECT outcome_reason, COUNT(*) AS cnt FROM dispatches WHERE outcome_reason != '' GROUP BY outcome_reason"):
        raw_reason = str(r["outcome_reason"])
        key = raw_reason if raw_reason in KNOWN_OUTCOME_REASONS else "other"
        by_reason[key] = by_reason.get(key, 0) + int(r["cnt"])
    backlog_count, oldest, expired_in_observe, expired_in_legacy = 0, None, 0, 0
    for r in conn.execute(
        "SELECT route, SUM(CASE WHEN expires_at_epoch > ? THEN 1 ELSE 0 END) AS live_cnt, "
        "MIN(CASE WHEN expires_at_epoch > ? THEN persisted_at ELSE NULL END) AS live_oldest, "
        "SUM(CASE WHEN expires_at_epoch <= ? THEN 1 ELSE 0 END) AS exp_cnt "
        "FROM dispatches WHERE state IN ('persisted', 'queued') "
        "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable', 'uncertain') GROUP BY route",
        (ts, ts, ts),
    ):
        backlog_count += parse_sqlite_int(r["live_cnt"] or 0)
        if r["live_oldest"] is not None:
            row_oldest_f = parse_sqlite_float(r["live_oldest"])
            oldest = row_oldest_f if oldest is None else min(oldest, row_oldest_f)
        rmode = route_modes.get(str(r["route"]), "legacy")
        exp_cnt = parse_sqlite_int(r["exp_cnt"] or 0)
        if rmode == "observe":
            expired_in_observe += exp_cnt
        elif rmode == "legacy":
            expired_in_legacy += exp_cnt
    unconfirmed_row = conn.execute(
        "SELECT COUNT(*) AS cnt FROM dispatches WHERE state = 'adapter_accepted' "
        "AND expires_at_epoch > ? AND (? - COALESCE(accepted_at, created_at_epoch)) > ?",
        (ts, ts, after_s),
    ).fetchone()
    unconfirmed_accepted_count = parse_sqlite_int(unconfirmed_row["cnt"] or 0) if unconfirmed_row is not None else 0
    max_queue_age_s = round(_finite_ms(max(0.0, ts - oldest)), 3) if oldest is not None else 0.0
    p_to_a, batch_vals, net_vals, start_vals, ack_vals = [], [], [], [], []
    for r in conn.execute(
        "SELECT persisted_at, attempt_started_at, batch_ms, network_ms, native_started_at, acked_at "
        "FROM dispatches WHERE attempt_started_at IS NOT NULL OR native_started_at IS NOT NULL OR acked_at IS NOT NULL"
    ):
        if r["attempt_started_at"] is not None:
            p_to_a.append(_finite_ms(max(0.0, (parse_sqlite_float(r["attempt_started_at"]) - parse_sqlite_float(r["persisted_at"])) * 1000.0)))
        if r["batch_ms"] is not None:
            batch_vals.append(_finite_ms(parse_sqlite_float(r["batch_ms"])))
        if r["network_ms"] is not None:
            net_vals.append(_finite_ms(parse_sqlite_float(r["network_ms"])))
        if r["native_started_at"] is not None:
            start_vals.append(_finite_ms(max(0.0, (parse_sqlite_float(r["native_started_at"]) - parse_sqlite_float(r["persisted_at"])) * 1000.0)))
        if r["acked_at"] is not None:
            ack_vals.append(_finite_ms(max(0.0, (parse_sqlite_float(r["acked_at"]) - parse_sqlite_float(r["persisted_at"])) * 1000.0)))
    for lst in (p_to_a, batch_vals, net_vals, start_vals, ack_vals):
        lst.sort()
    return {
        "total": sum(by_state.values()),
        "by_state": by_state,
        "by_reason": by_reason,
        "backlog_count": backlog_count,
        "expired_in_observe": expired_in_observe,
        "expired_in_legacy": expired_in_legacy,
        "unconfirmed_accepted_count": unconfirmed_accepted_count,
        "max_queue_age_s": max_queue_age_s,
        "empty_queue_ai_calls": empty_queue_ai_calls,
        "routes": _sanitize_route_modes(route_modes),
        "stage_latency_ms": {
            "persist_to_attempt": {"samples": len(p_to_a), "p50": percentile(p_to_a, 50), "p95": percentile(p_to_a, 95)},
            "batch": {"samples": len(batch_vals), "p50": percentile(batch_vals, 50), "p95": percentile(batch_vals, 95)},
            "network": {"samples": len(net_vals), "p50": percentile(net_vals, 50), "p95": percentile(net_vals, 95)},
            "native_start": {"samples": len(start_vals), "p50": percentile(start_vals, 50), "p95": percentile(start_vals, 95)},
            "ack": {"samples": len(ack_vals), "p50": percentile(ack_vals, 50), "p95": percentile(ack_vals, 95)},
        },
    }
