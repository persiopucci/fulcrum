"""Side-effect-free Codex readiness telemetry and fail-closed capability inspection (v0.4.5)."""

from __future__ import annotations

import math
import os
import sqlite3
import stat
import time
from collections.abc import Callable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fulcrum import codex_host
from fulcrum.codex_context import (
    MAX_NOTIFY_BYTES, DbBusyError, DbCorruptOrInvalidError, DbReadonlyAuxError, DbSchemaDataError,
    RegistrySnapshot, classify_sqlite_error, inspect_notify_canonical_context, load_registry_snapshot,
    open_readonly_sqlite_no_aux, parse_bounded_timeout, parse_sqlite_float, parse_sqlite_int,
    read_bounded_bytes, read_bounded_json, safe_expand_path, safe_resolve_path,
)
from fulcrum.codex_guard import snapshot_wake_dispatch_state
from fulcrum.codex_host import (
    CANONICAL_CODEX_ADDR_RE, VALID_CODEX_POLICIES, CodexClassifierTelemetry,
    CodexHostSource, ProbeVerdict, inspect_codex_policy_status, probe_codex_target_detailed,
)
from fulcrum.codex_queue import is_codex_queue_transport_ready
from fulcrum.events_adapters import VALID_ROUTES, AdapterCapabilities, resolve_adapter_capabilities
from fulcrum.events_revalidate import WAKE_RECEIPT_ROUTES
from fulcrum.storage import StorageLayout

_MAX_AGE_S = 60.0
_VALID_MODES: frozenset[str] = frozenset({"legacy", "observe", "active"})
_GUARD_REASONS: tuple[str, ...] = ("codex_target_unknown", "codex_target_ambiguous", "durable_no_submitter")
_VALID_COVERAGE_KEYS: tuple[str, ...] = ("local", "durable", "unknown", "ambiguous")
_VALID_FAILURE_KEYS: tuple[str, ...] = (
    "no_source", "timeout_or_pool", "source_unavailable", "source_error", "invalid_payload",
    "stale_observation", "probe_cap_exceeded", "registry_corrupt", "wake_state_corrupt",
    "db_schema_corrupt", "db_corrupt_or_invalid", "db_busy", "db_readonly_aux_unavailable",
)
_PROBE_ERROR_KEYS: tuple[str, ...] = ("timeout_or_pool", "source_unavailable", "source_error", "invalid_payload", "probe_cap_exceeded")
_EXTERNAL_FAILURE_KEYS: frozenset[str] = frozenset(
    {"probe_cap_exceeded", "registry_corrupt", "wake_state_corrupt", "db_schema_corrupt", "db_corrupt_or_invalid", "db_busy", "db_readonly_aux_unavailable"}
)

_read_bounded_bytes = read_bounded_bytes
_read_bounded_json = read_bounded_json
_open_ro_sqlite = open_readonly_sqlite_no_aux

__all__ = [
    "RegistrySnapshot", "default_readiness_summary", "evaluate_codex_readiness",
    "inspect_live_route_capabilities", "inspect_notify_canonical_context",
    "inspect_notify_peers_file_override", "inspect_route_capability",
    "load_registry_snapshot", "summarize_dispatcher_readiness", "verify_route_promotion_readiness",
]


def default_readiness_summary(
    *, effective_policy: str = "transition_observe", policy_issue: str | None = None,
    authoritative_source_ready: bool = False, local_submitter_ready: bool = False, remote_submitter_ready: bool = False,
) -> dict[str, Any]:
    """Return a minimal privacy-safe Codex readiness summary without IDs or paths."""
    return {
        "effective_policy": effective_policy if effective_policy in VALID_CODEX_POLICIES else "strict",
        "policy_issue": policy_issue if policy_issue in ("codex_policy_invalid", "codex_policy_conflict") else None,
        "authoritative_source_ready": bool(authoritative_source_ready),
        "authorized_submitter_ready": {"codex_local": bool(local_submitter_ready), "codex_remote": bool(remote_submitter_ready)},
        "class_coverage": {k: 0 for k in _VALID_COVERAGE_KEYS},
        "failures": {k: 0 for k in _VALID_FAILURE_KEYS},
        "last_observation_age_s": None, "last_valid_proof_age_s": None,
        "probe_latency_ms": {"samples": 0, "p50": None, "p95": None},
    }


def _stat_socket(raw_path: str | None) -> bool:
    p = safe_expand_path(raw_path)
    if p is None or not p.is_absolute():
        return False
    try:
        return stat.S_ISSOCK(os.stat(p).st_mode)
    except OSError:
        return False


def _inspect_grok_ready(layout: StorageLayout) -> bool:
    cfg_raw, exists, corrupt, _b = read_bounded_json(layout.config_dir / "notify.json", max_bytes=MAX_NOTIFY_BYTES)
    if corrupt or not exists or not isinstance(cfg_raw, Mapping):
        return False
    raw_url = cfg_raw.get("webhook_url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False
    if parse_bounded_timeout(cfg_raw.get("webhook_timeout"), default=10.0, max_s=3600.0) is None:
        return False
    try:
        ep = urlsplit(raw_url.strip())
        host = (ep.hostname or "").strip().lower()
        loopback = host in ("127.0.0.1", "localhost", "::1")
        if (ep.scheme != "https" and not (ep.scheme == "http" and loopback)) or not host or ep.username is not None or ep.fragment or ep.port == 0:
            return False
    except (TypeError, ValueError, AttributeError):
        return False
    secret_cfg = cfg_raw.get("secret_file")
    if secret_cfg is None or (isinstance(secret_cfg, str) and (not secret_cfg.strip() or secret_cfg.strip() == "~/.config/fulcrum/grok-webhook.secret")):
        secret_path: Path | None = layout.config_dir / "grok-webhook.secret"
    else:
        secret_path = safe_expand_path(secret_cfg)
    if secret_path is None:
        return False
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(secret_path, flags)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        return stat.S_ISREG(st.st_mode) and 0 < st.st_size <= 4096
    except OSError:
        return False
    finally:
        os.close(fd)


def inspect_notify_peers_file_override(layout: StorageLayout) -> tuple[Path | None, bool]:
    """Read optional notify.json peers_file safely without loading secrets or throwing."""
    cfg_raw, exists, corrupt, _b = read_bounded_json(layout.config_dir / "notify.json", max_bytes=MAX_NOTIFY_BYTES)
    if not exists or corrupt or not isinstance(cfg_raw, Mapping):
        return None, False
    raw_peers = cfg_raw.get("peers_file")
    if raw_peers is None or (isinstance(raw_peers, str) and not raw_peers.strip()):
        return None, False
    resolved = safe_resolve_path(raw_peers)
    return (resolved, False) if resolved is not None else (None, True)


def inspect_route_capability(layout: StorageLayout, route: str) -> AdapterCapabilities:
    """Inspect a single route's transport readiness without touching unrelated transports."""
    if route == "codex_local":
        return AdapterCapabilities("codex_local", is_codex_queue_transport_ready(), False, False)
    if route == "codex_remote":
        return AdapterCapabilities("codex_remote", False, True, False)
    if route == "agy_gui":
        return AdapterCapabilities("agy_gui", _stat_socket(os.environ.get("FULCRUM_AGY_SOCKET", "").strip() or None), False, False)
    if route == "agy_cli":
        gui_raw = os.environ.get("FULCRUM_AGY_SOCKET", "").strip() or None
        cli_raw = os.environ.get("FULCRUM_AGY_CLI_SOCKET", "").strip() or None
        cli_ok = False
        if cli_raw and _stat_socket(cli_raw):
            cli_res = safe_resolve_path(cli_raw)
            gui_res = safe_resolve_path(gui_raw) if gui_raw else None
            cli_ok = cli_res is not None and (gui_raw is None or (gui_res is not None and cli_res != gui_res))
        return AdapterCapabilities("agy_cli", cli_ok, not cli_ok, False)
    if route == "grok":
        return AdapterCapabilities("grok", _inspect_grok_ready(layout), False, False)
    return AdapterCapabilities("muse_mewie", False, True, False)


def inspect_live_route_capabilities(layout: StorageLayout) -> dict[str, AdapterCapabilities]:
    """Inspect route readiness without constructing transport objects, reading secrets, or blocking on FIFOs."""
    return {route: inspect_route_capability(layout, route) for route in VALID_ROUTES}


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


def _read_db_context(
    conn: sqlite3.Connection, ts: float, *, fresh_window_s: float = 300.0,
) -> tuple[dict[str, str], dict[str, int], dict[str, int], list[str], bool]:
    modes = {r: "legacy" for r in VALID_ROUTES}
    guard_holds = {r: 0 for r in _GUARD_REASONS}
    reconcilable = {r: 0 for r in VALID_ROUTES}
    fresh_codex_addrs: list[str] = []
    schema_corrupt = False
    if _table_exists(conn, "routes"):
        for row in conn.execute("SELECT route, mode, updated_at FROM routes"):
            rname, rmode = str(row[0]), str(row[1])
            try:
                parse_sqlite_float(row[2])
            except DbSchemaDataError:
                schema_corrupt = True
            if rname not in modes or rmode not in _VALID_MODES:
                schema_corrupt = True
                continue
            modes[rname] = rmode
    if _table_exists(conn, "dispatches"):
        for row in conn.execute(
            "SELECT outcome_reason, COUNT(*) FROM dispatches "
            "WHERE outcome_reason IN ('codex_target_unknown', 'codex_target_ambiguous', 'durable_no_submitter') "
            "GROUP BY outcome_reason"
        ):
            reason = str(row[0])
            if reason in guard_holds:
                guard_holds[reason] = parse_sqlite_int(row[1])
        for row in conn.execute(
            "SELECT route, COUNT(*) FROM dispatches WHERE state IN ('persisted', 'queued') "
            "AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') AND lease_owner = '' GROUP BY route"
        ):
            rname = str(row[0])
            if rname in reconcilable:
                reconcilable[rname] = parse_sqlite_int(row[1])
        for row in conn.execute("SELECT persisted_at, created_at_epoch, expires_at_epoch, attempts FROM dispatches LIMIT 1024"):
            try:
                parse_sqlite_float(row[0]); parse_sqlite_float(row[1]); parse_sqlite_float(row[2]); parse_sqlite_int(row[3])
            except DbSchemaDataError:
                schema_corrupt = True
                break
        seen: set[str] = set()
        for row in conn.execute(
            "SELECT DISTINCT recipient FROM dispatches WHERE route IN ('codex_local', 'codex_remote') "
            "AND state IN ('persisted', 'queued') AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') "
            "AND lease_owner = '' AND attempts = 0 AND expires_at_epoch > ? "
            "AND (? - MIN(persisted_at, created_at_epoch)) <= ? LIMIT 512",
            (ts, ts, float(fresh_window_s)),
        ):
            addr = str(row[0])
            if CANONICAL_CODEX_ADDR_RE.fullmatch(addr) and addr not in seen:
                seen.add(addr)
                fresh_codex_addrs.append(addr)
    return modes, guard_holds, reconcilable, sorted(fresh_codex_addrs), schema_corrupt


def _compute_blockers(
    route: str, *, canonical_ok: bool, layout_policy: str, layout_policy_issue: str | None,
    effective_policy: str, policy_issue: str | None, source_blocker: str | None,
    authorized_submitter_ready: bool, registry_corrupt: bool, wake_state_corrupt: bool,
    db_schema_corrupt: bool, db_corrupt: bool, db_busy: bool, db_readonly_error: bool,
    probe_failed: bool, positive_proof_expired: bool, local_positive_count: int,
) -> list[str]:
    blockers: list[str] = []
    if not canonical_ok:
        blockers.append("non_canonical_bus_db")
    if route in WAKE_RECEIPT_ROUTES and wake_state_corrupt:
        blockers.append("wake_state_corrupt")
    if db_busy:
        blockers.append("db_busy")
    if db_corrupt:
        blockers.append("db_corrupt_or_invalid")
    if db_schema_corrupt:
        blockers.append("db_schema_corrupt")
    if db_readonly_error:
        blockers.append("db_readonly_aux_unavailable")
    if route in ("codex_local", "codex_remote"):
        pol_err = layout_policy_issue or policy_issue
        if pol_err is not None:
            blockers.append(pol_err)
        elif layout_policy != "strict" or effective_policy != "strict":
            blockers.append("codex_policy_not_strict")
        if source_blocker is not None:
            blockers.append(source_blocker)
        if not authorized_submitter_ready:
            blockers.append("no_authorized_local_submitter" if route == "codex_local" else "no_authorized_remote_submitter")
        if registry_corrupt:
            blockers.append("registry_corrupt")
        if probe_failed:
            blockers.append("host_source_probe_failed")
        if positive_proof_expired:
            blockers.append("stale_host_proof")
        if route == "codex_local" and local_positive_count < 1:
            blockers.append("no_positive_local_proof")
    return blockers


def _resolve_caps_map(layout: StorageLayout, adapters: Mapping[str, Any] | None) -> dict[str, AdapterCapabilities]:
    return inspect_live_route_capabilities(layout) if adapters is None else {r: resolve_adapter_capabilities(r, adapters.get(r)) for r in VALID_ROUTES}


def _record_verdicts_at_end(verdicts: list[tuple[bool, ProbeVerdict]], end_ts: float) -> tuple[dict[str, Any], dict[str, Any], bool]:
    peer_tel, pend_tel, any_pos_expired = CodexClassifierTelemetry(), CodexClassifierTelemetry(), False
    for is_peer, v in verdicts:
        target_tel = peer_tel if is_peer else pend_tel
        if v.kind in ("local", "durable") and (v.valid_proof_epoch is None or (end_ts - v.valid_proof_epoch) > _MAX_AGE_S):
            any_pos_expired = True
            target_tel.record("unknown", failure="stale_observation", latency_ms=v.latency_ms, observed_at_epoch=v.valid_obs_epoch, valid_proof_at_epoch=None)
        else:
            target_tel.record(v.kind, failure=v.failure, latency_ms=v.latency_ms, observed_at_epoch=v.valid_obs_epoch, valid_proof_at_epoch=v.valid_proof_epoch)
    return peer_tel.snapshot(now=end_ts), pend_tel.snapshot(now=end_ts), any_pos_expired


def _finite_float_or_none(val: Any) -> float | None:
    return float(val) if isinstance(val, (int, float)) and not isinstance(val, bool) and math.isfinite(float(val)) else None


def evaluate_codex_readiness(
    layout: StorageLayout, *, conn: sqlite3.Connection | None = None, db_path: Path | None = None,
    adapters: Mapping[str, Any] | None = None, host_source: CodexHostSource | None = None,
    use_default_source: bool = True, codex_policy: str | None = None, now: float | None = None,
    max_probe_targets: int = 256, total_budget_s: float = 3.0, per_probe_timeout_s: float = 1.0,
) -> dict[str, Any]:
    """Evaluate aggregate Codex readiness and per-route promotion blockers without IDs or writes."""
    has_fixed_now = now is not None and math.isfinite(float(now))
    base_ts = float(now) if has_fixed_now else time.time()  # type: ignore[arg-type]
    t0_mono = time.monotonic()

    layout_policy, layout_policy_issue = inspect_codex_policy_status(layout)
    policy_issue = layout_policy_issue
    if codex_policy is not None:
        if codex_policy not in VALID_CODEX_POLICIES:
            effective_policy, policy_issue = "strict", "codex_policy_invalid"
        else:
            effective_policy = codex_policy
            if policy_issue is None and codex_policy != layout_policy and ("FULCRUM_CODEX_POLICY" in os.environ or (layout.config_dir / "codex-policy.json").exists()):
                policy_issue = "codex_policy_conflict"
    else:
        effective_policy = layout_policy

    approved_source = codex_host.resolve_approved_host_source(layout)
    active_source = host_source if (not use_default_source or host_source is not None) else approved_source
    source_callable = callable(active_source)
    simulated_source = bool(source_callable and (approved_source is None or active_source is not approved_source))
    authoritative_source_ready = bool(source_callable and approved_source is not None and active_source is approved_source)
    source_blocker = None if authoritative_source_ready else ("host_source_conflict" if (source_callable and approved_source is not None) else "no_authoritative_host_source")

    bus_root = layout.state_dir / "bus-v1"
    target_db = Path(db_path) if db_path is not None else (bus_root / "dispatch.sqlite3")
    canonical_ok = inspect_notify_canonical_context(layout)
    if db_path is not None:
        from fulcrum.codex_cutover import validate_canonical_bus_db
        try:
            validate_canonical_bus_db(bus_root, target_db)
        except ValueError:
            canonical_ok = False

    caps_map = _resolve_caps_map(layout, adapters)
    wake_snap = snapshot_wake_dispatch_state(bus_root / "wake-dispatch.json")
    reg_snap = load_registry_snapshot(bus_root)

    db_readonly_error = db_corrupt = db_busy = schema_corrupt = False
    modes = {r: "legacy" for r in VALID_ROUTES}
    guard_holds = {r: 0 for r in _GUARD_REASONS}
    reconcilable = {r: 0 for r in VALID_ROUTES}
    fresh_addrs: list[str] = []
    if conn is not None:
        try:
            modes, guard_holds, reconcilable, fresh_addrs, schema_corrupt = _read_db_context(conn, base_ts)
        except DbSchemaDataError:
            schema_corrupt = True
        except sqlite3.DatabaseError as exc:
            code = classify_sqlite_error(exc)
            db_busy, db_corrupt = (code == "db_busy"), (code != "db_busy")
    else:
        try:
            with closing(open_readonly_sqlite_no_aux(target_db)) as ro_conn:
                ro_conn.execute("BEGIN")
                modes, guard_holds, reconcilable, fresh_addrs, schema_corrupt = _read_db_context(ro_conn, base_ts)
        except DbBusyError:
            db_busy = True
        except DbSchemaDataError:
            schema_corrupt = True
        except DbCorruptOrInvalidError:
            db_corrupt = True
        except DbReadonlyAuxError:
            db_readonly_error = True
        except sqlite3.DatabaseError as exc:
            code = classify_sqlite_error(exc)
            db_busy, db_corrupt = (code == "db_busy"), (code != "db_busy")

    peer_set = set(reg_snap.active_codex_peers)
    all_targets = sorted(peer_set | set(fresh_addrs))
    cap = max(1, int(max_probe_targets))
    probe_cap_exceeded, probe_targets = len(all_targets) > cap, all_targets[:cap]

    collected: list[tuple[bool, ProbeVerdict]] = []
    deadline = time.monotonic() + max(0.05, float(total_budget_s))
    budget_exhausted = False
    for addr in probe_targets:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            budget_exhausted = True
            collected.append((addr in peer_set, ProbeVerdict("ambiguous", "timeout_or_pool", None, None, None)))
            break
        v = probe_codex_target_detailed(
            layout, addr, source=active_source, timeout_s=min(float(per_probe_timeout_s), rem),
            max_age_s=_MAX_AGE_S, now_fn=(lambda: base_ts) if has_fixed_now else time.time,
        )
        collected.append((addr in peer_set, v))

    end_ts = (base_ts + max(0.0, time.monotonic() - t0_mono)) if has_fixed_now else time.time()
    peer_tel, pend_tel, any_pos_expired = _record_verdicts_at_end(collected, end_ts)
    coverage = {k: int(peer_tel.get("class_coverage", {}).get(k, 0)) for k in _VALID_COVERAGE_KEYS}
    failures = {k: int(peer_tel.get("failures", {}).get(k, 0)) + int(pend_tel.get("failures", {}).get(k, 0)) for k in _VALID_FAILURE_KEYS if k not in _EXTERNAL_FAILURE_KEYS}
    failures.update(
        probe_cap_exceeded=1 if probe_cap_exceeded else 0, registry_corrupt=1 if reg_snap.corrupt else 0,
        wake_state_corrupt=1 if wake_snap.corrupt else 0, db_schema_corrupt=1 if schema_corrupt else 0,
        db_corrupt_or_invalid=1 if db_corrupt else 0, db_busy=1 if db_busy else 0,
        db_readonly_aux_unavailable=1 if db_readonly_error else 0,
    )
    probe_failed = budget_exhausted or any(failures[k] > 0 for k in _PROBE_ERROR_KEYS)

    routes_out: dict[str, dict[str, Any]] = {}
    for route in VALID_ROUTES:
        caps, is_codex = caps_map[route], route in ("codex_local", "codex_remote")
        blockers = _compute_blockers(
            route, canonical_ok=canonical_ok, layout_policy=layout_policy, layout_policy_issue=layout_policy_issue,
            effective_policy=effective_policy, policy_issue=policy_issue,
            source_blocker=source_blocker if is_codex else None, authorized_submitter_ready=caps.authorized_submitter_ready,
            registry_corrupt=reg_snap.corrupt, wake_state_corrupt=wake_snap.corrupt,
            db_schema_corrupt=schema_corrupt, db_corrupt=db_corrupt, db_busy=db_busy,
            db_readonly_error=db_readonly_error, probe_failed=probe_failed,
            positive_proof_expired=any_pos_expired, local_positive_count=coverage["local"],
        )
        routes_out[route] = {
            "mode": modes.get(route, "legacy"),
            "authoritative_source_ready": authoritative_source_ready if is_codex else True,
            "simulated_source": simulated_source if is_codex else False,
            "authorized_submitter_ready": caps.authorized_submitter_ready,
            "pull_only": caps.pull_only, "supports_status_probe": caps.supports_status_probe,
            "reconcilable_candidates": reconcilable.get(route, 0),
            "promotion_ready": len(blockers) == 0, "promotion_blockers": blockers,
        }

    return {
        "effective_policy": effective_policy, "policy_issue": policy_issue, "canonical_context_ok": canonical_ok,
        "authoritative_source_ready": authoritative_source_ready, "source_callable": source_callable,
        "simulated_source": simulated_source,
        "authorized_submitter_ready": {r: routes_out[r]["authorized_submitter_ready"] for r in ("codex_local", "codex_remote")},
        "registry_corrupt": reg_snap.corrupt, "wake_state_corrupt": wake_snap.corrupt,
        "db_schema_corrupt": schema_corrupt, "db_corrupt_or_invalid": db_corrupt,
        "probe_target_count": len(probe_targets), "class_coverage": coverage, "failures": failures,
        "guard_holds": guard_holds, "last_observation_age_s": peer_tel.get("last_observation_age_s"),
        "last_valid_proof_age_s": peer_tel.get("last_valid_proof_age_s"),
        "probe_latency_ms": peer_tel.get("probe_latency_ms", {"samples": 0, "p50": None, "p95": None}),
        "routes": routes_out,
    }


def summarize_dispatcher_readiness(
    codex_policy: str, adapters: Mapping[str, Any], codex_classifier: Callable[[str], str] | None, *,
    layout: StorageLayout | None = None, host_source: CodexHostSource | None = None, now: float | None = None,
) -> dict[str, Any]:
    """Build privacy-safe readiness summary from in-process EventDispatcher state."""
    local_caps = resolve_adapter_capabilities("codex_local", adapters.get("codex_local"))
    remote_caps = resolve_adapter_capabilities("codex_remote", adapters.get("codex_remote"))
    src_ready = False
    if codex_classifier is not None and layout is not None:
        get_src_fn = getattr(codex_classifier, "underlying_source", None)
        if callable(get_src_fn):
            approved = codex_host.resolve_approved_host_source(layout)
            clf_src = get_src_fn()
            src_ready = bool(approved is not None and clf_src is approved and (host_source is None or host_source is approved))
    summary = default_readiness_summary(
        effective_policy=codex_policy, authoritative_source_ready=src_ready,
        local_submitter_ready=local_caps.authorized_submitter_ready, remote_submitter_ready=remote_caps.authorized_submitter_ready,
    )
    snap_fn = getattr(codex_classifier, "telemetry_snapshot", None) if codex_classifier is not None else None
    snap = snap_fn(now=now) if callable(snap_fn) else None
    if isinstance(snap, dict):
        raw_cov = snap.get("class_coverage", {})
        if isinstance(raw_cov, Mapping):
            summary["class_coverage"] = {k: (max(0, int(raw_cov[k])) if isinstance(raw_cov.get(k), int) and not isinstance(raw_cov.get(k), bool) else 0) for k in _VALID_COVERAGE_KEYS}
        raw_fails = snap.get("failures", {})
        if isinstance(raw_fails, Mapping):
            summary["failures"] = {k: (max(0, int(raw_fails[k])) if isinstance(raw_fails.get(k), int) and not isinstance(raw_fails.get(k), bool) else 0) for k in _VALID_FAILURE_KEYS}
        summary["last_observation_age_s"] = _finite_float_or_none(snap.get("last_observation_age_s"))
        summary["last_valid_proof_age_s"] = _finite_float_or_none(snap.get("last_valid_proof_age_s"))
        lat = snap.get("probe_latency_ms")
        if isinstance(lat, Mapping):
            summary["probe_latency_ms"] = {
                "samples": int(lat["samples"]) if isinstance(lat.get("samples"), int) and not isinstance(lat.get("samples"), bool) else 0,
                "p50": _finite_float_or_none(lat.get("p50")), "p95": _finite_float_or_none(lat.get("p95")),
            }
    return summary


def verify_route_promotion_readiness(
    layout: StorageLayout, route: str, *, conn: sqlite3.Connection | None = None, db_path: Path | None = None,
    adapters: Mapping[str, Any] | None = None, host_source: CodexHostSource | None = None,
    use_default_source: bool = True, codex_policy: str | None = None, now: float | None = None,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Return (promotion_ready, blockers, full_readiness_report) for one known route."""
    report = evaluate_codex_readiness(
        layout, conn=conn, db_path=db_path, adapters=adapters, host_source=host_source,
        use_default_source=use_default_source, codex_policy=codex_policy, now=now,
    )
    if route not in VALID_ROUTES:
        return False, ["unknown_route"], report
    info = report.get("routes", {}).get(route)
    if not isinstance(info, dict) or not isinstance(info.get("promotion_ready"), bool):
        return False, ["unknown_route"], report
    blockers = list(info.get("promotion_blockers", []))
    return (info["promotion_ready"] is True and not blockers), blockers, report
