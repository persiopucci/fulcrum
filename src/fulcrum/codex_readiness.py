"""Side-effect-free Codex readiness telemetry and fail-closed promotion gate (v0.4.5)."""

from __future__ import annotations

import json
import math
import os
import sqlite3
import stat
import time
from collections.abc import Callable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from fulcrum import codex_host
from fulcrum.codex_guard import snapshot_wake_dispatch_state
from fulcrum.codex_host import (
    CANONICAL_CODEX_ADDR_RE,
    VALID_CODEX_POLICIES,
    CodexHostSource,
    build_codex_classifier,
    resolve_codex_policy,
)
from fulcrum.events_adapters import VALID_ROUTES, resolve_adapter_capabilities
from fulcrum.events_revalidate import WAKE_RECEIPT_ROUTES
from fulcrum.storage import StorageLayout

_MAX_JSON_BYTES = 1_048_576
_GUARD_REASONS: tuple[str, ...] = ("codex_target_unknown", "codex_target_ambiguous", "durable_no_submitter")
_PROBE_ERROR_KEYS: tuple[str, ...] = (
    "timeout_or_pool",
    "source_unavailable",
    "source_error",
    "invalid_payload",
    "probe_cap_exceeded",
)
_EMPTY_COVERAGE: dict[str, int] = {"local": 0, "durable": 0, "unknown": 0, "ambiguous": 0}
_EMPTY_FAILURES: dict[str, int] = {
    "no_source": 0,
    "timeout_or_pool": 0,
    "source_unavailable": 0,
    "source_error": 0,
    "invalid_payload": 0,
    "stale_observation": 0,
    "probe_cap_exceeded": 0,
    "registry_corrupt": 0,
    "wake_state_corrupt": 0,
}


def default_readiness_summary(
    *,
    effective_policy: str = "transition_observe",
    authoritative_source_ready: bool = False,
    local_submitter_ready: bool = False,
    remote_submitter_ready: bool = False,
) -> dict[str, Any]:
    """Return a minimal privacy-safe Codex readiness summary without IDs or paths."""
    return {
        "effective_policy": effective_policy if effective_policy in VALID_CODEX_POLICIES else "strict",
        "authoritative_source_ready": bool(authoritative_source_ready),
        "authorized_submitter_ready": {
            "codex_local": bool(local_submitter_ready),
            "codex_remote": bool(remote_submitter_ready),
        },
        "class_coverage": dict(_EMPTY_COVERAGE),
        "failures": dict(_EMPTY_FAILURES),
        "last_observation_age_s": None,
        "probe_latency_ms": {"samples": 0, "p50": None, "p95": None},
    }


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _read_bounded_json(path: Path, *, max_bytes: int = _MAX_JSON_BYTES) -> tuple[object | None, bool, bool]:
    """Return (decoded_or_none, exists, corrupt) via non-following bounded read."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, False, False
    except OSError:
        return None, True, True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, True, True
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(max_bytes + 1)
    except OSError:
        return None, True, True
    finally:
        if fd >= 0:
            os.close(fd)
    if len(raw) > max_bytes:
        return None, True, True
    try:
        decoded = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("non-finite JSON constant")),
        )
    except (ValueError, UnicodeError, RecursionError):
        return None, True, True
    return decoded, True, False


def _load_active_codex_peers(bus_root: Path) -> tuple[list[str], bool]:
    """Load canonical active non-revoked codex:<uuid> addresses; never expose them in output."""
    peers_raw, peers_exists, peers_corrupt = _read_bounded_json(bus_root / "peers.json")
    if peers_corrupt:
        return [], True
    if not peers_exists:
        return [], False
    if not isinstance(peers_raw, Mapping):
        return [], True

    revoked: set[str] = set()
    pol_raw, pol_exists, pol_corrupt = _read_bounded_json(bus_root / "session-policy.json")
    if pol_corrupt:
        return [], True
    if pol_exists:
        if not isinstance(pol_raw, Mapping):
            return [], True
        pol_rev = pol_raw.get("revoked", [])
        if not isinstance(pol_rev, list) or not all(isinstance(x, str) for x in pol_rev):
            return [], True
        revoked.update(pol_rev)

    rev_raw, rev_exists, rev_corrupt = _read_bounded_json(bus_root / "session-revocations.json")
    if rev_corrupt:
        return [], True
    if rev_exists:
        if not isinstance(rev_raw, list) or not all(isinstance(x, str) for x in rev_raw):
            return [], True
        revoked.update(rev_raw)

    active: list[str] = []
    for addr, pub in peers_raw.items():
        if not isinstance(addr, str) or not isinstance(pub, str):
            return [], True
        if addr in revoked:
            continue
        if CANONICAL_CODEX_ADDR_RE.fullmatch(addr):
            active.append(addr)
    return sorted(set(active)), False


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (name,),
    ).fetchone()
    return row is not None


def _read_db_context(
    conn: sqlite3.Connection,
    ts: float,
    *,
    fresh_window_s: float = 300.0,
) -> tuple[dict[str, str], dict[str, int], dict[str, int], list[str]]:
    modes = {r: "legacy" for r in VALID_ROUTES}
    guard_holds = {r: 0 for r in _GUARD_REASONS}
    reconcilable = {r: 0 for r in VALID_ROUTES}
    fresh_codex_addrs: list[str] = []
    if _table_exists(conn, "routes"):
        for row in conn.execute("SELECT route, mode FROM routes"):
            rname, rmode = str(row[0]), str(row[1])
            if rname in modes:
                modes[rname] = rmode
    if _table_exists(conn, "dispatches"):
        for row in conn.execute(
            "SELECT outcome_reason, COUNT(*) FROM dispatches "
            "WHERE outcome_reason IN ('codex_target_unknown', 'codex_target_ambiguous', 'durable_no_submitter') "
            "GROUP BY outcome_reason"
        ):
            reason = str(row[0])
            if reason in guard_holds:
                guard_holds[reason] = int(row[1])
        for row in conn.execute(
            "SELECT route, COUNT(*) FROM dispatches "
            "WHERE state IN ('persisted', 'queued') "
            "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') "
            "AND lease_owner = '' GROUP BY route"
        ):
            rname = str(row[0])
            if rname in reconcilable:
                reconcilable[rname] = int(row[1])
        seen: set[str] = set()
        for row in conn.execute(
            "SELECT DISTINCT recipient FROM dispatches "
            "WHERE route IN ('codex_local', 'codex_remote') "
            "AND state IN ('persisted', 'queued') "
            "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') "
            "AND lease_owner = '' AND attempts = 0 AND expires_at_epoch > ? "
            "AND (? - MIN(persisted_at, created_at_epoch)) <= ? "
            "LIMIT 512",
            (ts, ts, float(fresh_window_s)),
        ):
            addr = str(row[0])
            if CANONICAL_CODEX_ADDR_RE.fullmatch(addr) and addr not in seen:
                seen.add(addr)
                fresh_codex_addrs.append(addr)
    return modes, guard_holds, reconcilable, sorted(fresh_codex_addrs)


def _open_ro_sqlite(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
    conn.execute("PRAGMA query_only = ON;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.row_factory = sqlite3.Row
    return conn


def _compute_blockers(
    route: str,
    *,
    effective_policy: str,
    authoritative_source_ready: bool,
    authorized_submitter_ready: bool,
    registry_corrupt: bool,
    wake_state_corrupt: bool,
    probe_failed: bool,
    local_positive_count: int,
) -> list[str]:
    blockers: list[str] = []
    if route == "codex_local":
        if effective_policy != "strict":
            blockers.append("codex_policy_not_strict")
        if not authoritative_source_ready:
            blockers.append("no_authoritative_host_source")
        if not authorized_submitter_ready:
            blockers.append("no_authorized_local_submitter")
        if registry_corrupt:
            blockers.append("registry_corrupt")
        if wake_state_corrupt:
            blockers.append("wake_state_corrupt")
        if probe_failed:
            blockers.append("host_source_probe_failed")
        if local_positive_count < 1:
            blockers.append("no_positive_local_proof")
        return blockers
    if route == "codex_remote":
        if effective_policy != "strict":
            blockers.append("codex_policy_not_strict")
        if not authoritative_source_ready:
            blockers.append("no_authoritative_host_source")
        if not authorized_submitter_ready:
            blockers.append("no_authorized_remote_submitter")
        if registry_corrupt:
            blockers.append("registry_corrupt")
        if probe_failed:
            blockers.append("host_source_probe_failed")
        return blockers
    if route in WAKE_RECEIPT_ROUTES and wake_state_corrupt:
        blockers.append("wake_state_corrupt")
    return blockers


def evaluate_codex_readiness(
    layout: StorageLayout,
    *,
    conn: sqlite3.Connection | None = None,
    db_path: Path | None = None,
    adapters: Mapping[str, Any] | None = None,
    host_source: CodexHostSource | None = None,
    use_default_source: bool = True,
    codex_policy: str | None = None,
    now: float | None = None,
    max_probe_targets: int = 256,
) -> dict[str, Any]:
    """Evaluate aggregate Codex readiness and per-route promotion blockers without IDs or writes."""
    ts = time.time() if now is None else float(now)
    if not math.isfinite(ts):
        ts = time.time()
    effective_policy = (
        (codex_policy if codex_policy in VALID_CODEX_POLICIES else "strict")
        if codex_policy is not None
        else resolve_codex_policy(layout)
    )
    active_source = (
        host_source
        if (not use_default_source or host_source is not None)
        else codex_host.resolve_approved_host_source(layout)
    )
    source_ready = callable(active_source)
    bus_root = layout.state_dir / "bus-v1"
    target_db = Path(db_path) if db_path is not None else (bus_root / "dispatch.sqlite3")
    if adapters is None:
        from fulcrum.events_worker import build_live_adapters

        resolved_adapters: Mapping[str, Any] = build_live_adapters(layout)
    else:
        resolved_adapters = adapters

    wake_snap = snapshot_wake_dispatch_state(bus_root / "wake-dispatch.json")
    peer_addrs, registry_corrupt = _load_active_codex_peers(bus_root)

    if conn is not None:
        modes, guard_holds, reconcilable, fresh_addrs = _read_db_context(conn, ts)
    elif target_db.exists() and target_db.stat().st_size > 0:
        with closing(_open_ro_sqlite(target_db)) as ro_conn:
            ro_conn.execute("BEGIN")
            modes, guard_holds, reconcilable, fresh_addrs = _read_db_context(ro_conn, ts)
    else:
        modes = {r: "legacy" for r in VALID_ROUTES}
        guard_holds = {r: 0 for r in _GUARD_REASONS}
        reconcilable = {r: 0 for r in VALID_ROUTES}
        fresh_addrs = []

    all_targets = sorted(set(peer_addrs) | set(fresh_addrs))
    cap = max(1, int(max_probe_targets))
    probe_cap_exceeded = len(all_targets) > cap
    probe_targets = all_targets[:cap]

    classifier = build_codex_classifier(layout, source=active_source, now_fn=lambda: ts)
    for addr in probe_targets:
        classifier(addr)
    telemetry = classifier.telemetry_snapshot(now=ts)
    coverage = dict(_EMPTY_COVERAGE)
    for k, v in telemetry.get("class_coverage", {}).items():
        if k in coverage:
            coverage[k] = int(v)
    failures = dict(_EMPTY_FAILURES)
    for k, v in telemetry.get("failures", {}).items():
        if k in failures:
            failures[k] = int(v)
    failures["probe_cap_exceeded"] = 1 if probe_cap_exceeded else 0
    failures["registry_corrupt"] = 1 if registry_corrupt else 0
    failures["wake_state_corrupt"] = 1 if wake_snap.corrupt else 0
    probe_failed = any(failures[k] > 0 for k in _PROBE_ERROR_KEYS)

    routes_out: dict[str, dict[str, Any]] = {}
    for route in VALID_ROUTES:
        caps = resolve_adapter_capabilities(route, resolved_adapters.get(route))
        is_codex = route in ("codex_local", "codex_remote")
        blockers = _compute_blockers(
            route,
            effective_policy=effective_policy,
            authoritative_source_ready=source_ready if is_codex else True,
            authorized_submitter_ready=caps.authorized_submitter_ready,
            registry_corrupt=registry_corrupt,
            wake_state_corrupt=wake_snap.corrupt,
            probe_failed=probe_failed,
            local_positive_count=coverage["local"],
        )
        routes_out[route] = {
            "mode": modes.get(route, "legacy"),
            "authoritative_source_ready": source_ready if is_codex else True,
            "authorized_submitter_ready": caps.authorized_submitter_ready,
            "pull_only": caps.pull_only,
            "supports_status_probe": caps.supports_status_probe,
            "reconcilable_candidates": reconcilable.get(route, 0),
            "promotion_ready": len(blockers) == 0,
            "promotion_blockers": blockers,
        }

    return {
        "effective_policy": effective_policy,
        "authoritative_source_ready": source_ready,
        "authorized_submitter_ready": {
            "codex_local": routes_out["codex_local"]["authorized_submitter_ready"],
            "codex_remote": routes_out["codex_remote"]["authorized_submitter_ready"],
        },
        "registry_corrupt": registry_corrupt,
        "wake_state_corrupt": wake_snap.corrupt,
        "probe_target_count": len(probe_targets),
        "class_coverage": coverage,
        "failures": failures,
        "guard_holds": guard_holds,
        "last_observation_age_s": telemetry.get("last_observation_age_s"),
        "probe_latency_ms": telemetry.get("probe_latency_ms", {"samples": 0, "p50": None, "p95": None}),
        "routes": routes_out,
    }


def summarize_dispatcher_readiness(
    codex_policy: str,
    adapters: Mapping[str, Any],
    codex_classifier: Callable[[str], str] | None,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Build privacy-safe readiness summary from in-process EventDispatcher state."""
    local_caps = resolve_adapter_capabilities("codex_local", adapters.get("codex_local"))
    remote_caps = resolve_adapter_capabilities("codex_remote", adapters.get("codex_remote"))
    summary = default_readiness_summary(
        effective_policy=codex_policy,
        authoritative_source_ready=callable(codex_classifier),
        local_submitter_ready=local_caps.authorized_submitter_ready,
        remote_submitter_ready=remote_caps.authorized_submitter_ready,
    )
    snap_fn = getattr(codex_classifier, "telemetry_snapshot", None) if codex_classifier is not None else None
    if callable(snap_fn):
        snap = snap_fn(now=now)
        if isinstance(snap, dict):
            cov = dict(_EMPTY_COVERAGE)
            for k, v in snap.get("class_coverage", {}).items():
                if k in cov:
                    cov[k] = int(v)
            fails = dict(_EMPTY_FAILURES)
            for k, v in snap.get("failures", {}).items():
                if k in fails:
                    fails[k] = int(v)
            summary["class_coverage"] = cov
            summary["failures"] = fails
            summary["last_observation_age_s"] = snap.get("last_observation_age_s")
            summary["probe_latency_ms"] = snap.get("probe_latency_ms", {"samples": 0, "p50": None, "p95": None})
    return summary


def verify_route_promotion_readiness(
    layout: StorageLayout,
    route: str,
    *,
    conn: sqlite3.Connection | None = None,
    db_path: Path | None = None,
    adapters: Mapping[str, Any] | None = None,
    host_source: CodexHostSource | None = None,
    use_default_source: bool = True,
    codex_policy: str | None = None,
    now: float | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Return (promotion_ready, blockers, full_readiness_report) for one route."""
    report = evaluate_codex_readiness(
        layout,
        conn=conn,
        db_path=db_path,
        adapters=adapters,
        host_source=host_source,
        use_default_source=use_default_source,
        codex_policy=codex_policy,
        now=now,
    )
    info = report.get("routes", {}).get(route, {})
    blockers = list(info.get("promotion_blockers", [])) if isinstance(info, dict) else ["unknown_route"]
    return (len(blockers) == 0), blockers, report
