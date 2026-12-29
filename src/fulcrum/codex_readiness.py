"""Side-effect-free Codex readiness telemetry and fail-closed capability inspection (v0.4.5)."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
import time
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from fulcrum import codex_host
from fulcrum.codex_guard import snapshot_wake_dispatch_state
from fulcrum.codex_host import (
    CANONICAL_CODEX_ADDR_RE,
    VALID_CODEX_POLICIES,
    CodexHostSource,
    build_codex_classifier,
    inspect_codex_policy_status,
)
from fulcrum.codex_queue import is_codex_queue_transport_ready
from fulcrum.events_adapters import VALID_ROUTES, AdapterCapabilities, resolve_adapter_capabilities
from fulcrum.events_revalidate import WAKE_RECEIPT_ROUTES
from fulcrum.storage import StorageLayout

_MAX_JSON_BYTES = 1_048_576
_MAX_NOTIFY_BYTES = 65_536
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_CANON_ADDR_RE = re.compile(r"^[a-z0-9_]+:[A-Za-z0-9._-]+$")
_VALID_MODES: frozenset[str] = frozenset({"legacy", "observe", "active"})
_GUARD_REASONS: tuple[str, ...] = ("codex_target_unknown", "codex_target_ambiguous", "durable_no_submitter")
_VALID_COVERAGE_KEYS: tuple[str, ...] = ("local", "durable", "unknown", "ambiguous")
_VALID_FAILURE_KEYS: tuple[str, ...] = ("no_source", "timeout_or_pool", "source_unavailable", "source_error", "invalid_payload", "stale_observation", "probe_cap_exceeded", "registry_corrupt", "wake_state_corrupt", "db_schema_corrupt", "db_readonly_aux_unavailable")
_PROBE_ERROR_KEYS: tuple[str, ...] = ("timeout_or_pool", "source_unavailable", "source_error", "invalid_payload", "probe_cap_exceeded")


@dataclass(frozen=True)
class RegistrySnapshot:
    """Validated immutable snapshot of peers, policy, and revocations with combined digest."""

    active_codex_peers: tuple[str, ...]
    revoked_addresses: frozenset[str]
    corrupt: bool
    digest: str


def default_readiness_summary(*, effective_policy: str = "transition_observe", policy_issue: str | None = None, authoritative_source_ready: bool = False, local_submitter_ready: bool = False, remote_submitter_ready: bool = False) -> dict[str, Any]:
    """Return a minimal privacy-safe Codex readiness summary without IDs or paths."""
    return {"effective_policy": effective_policy if effective_policy in VALID_CODEX_POLICIES else "strict", "policy_issue": policy_issue if policy_issue in ("codex_policy_invalid", "codex_policy_conflict") else None, "authoritative_source_ready": bool(authoritative_source_ready), "authorized_submitter_ready": {"codex_local": bool(local_submitter_ready), "codex_remote": bool(remote_submitter_ready)}, "class_coverage": {k: 0 for k in _VALID_COVERAGE_KEYS}, "failures": {k: 0 for k in _VALID_FAILURE_KEYS}, "last_observation_age_s": None, "last_valid_proof_age_s": None, "probe_latency_ms": {"samples": 0, "p50": None, "p95": None}}


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _read_bounded_bytes(path: Path, *, max_bytes: int = _MAX_JSON_BYTES) -> tuple[bytes | None, bool, bool]:
    """Return (raw_bytes_or_none, exists, invalid) using non-following non-blocking open."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return None, False, False
    except OSError:
        return None, True, True
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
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
    return raw, True, False


def _read_bounded_json(path: Path, *, max_bytes: int = _MAX_JSON_BYTES) -> tuple[object | None, bool, bool, bytes | None]:
    """Return (decoded_or_none, exists, corrupt, raw_bytes_or_none)."""
    raw, exists, invalid = _read_bounded_bytes(path, max_bytes=max_bytes)
    if invalid:
        return None, exists, True, None
    if not exists or raw is None:
        return None, False, False, None
    try:
        decoded = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda _c: (_ for _ in ()).throw(ValueError("non-finite JSON constant")),
        )
    except (ValueError, UnicodeError, RecursionError):
        return None, True, True, raw
    return decoded, True, False, raw


def _is_valid_peer_addr(addr: str) -> bool:
    if not _CANON_ADDR_RE.fullmatch(addr) or addr.startswith("human:"):
        return False
    if addr.startswith("muse:") and addr != "muse:mewie":
        return False
    if addr.startswith("codex:") and not CANONICAL_CODEX_ADDR_RE.fullmatch(addr):
        return False
    return True


def load_registry_snapshot(bus_root: Path) -> RegistrySnapshot:
    """Validate peers.json, session-policy.json, and session-revocations.json independently."""
    peers_raw, peers_exists, peers_corrupt, peers_bytes = _read_bounded_json(bus_root / "peers.json")
    pol_raw, pol_exists, pol_corrupt, pol_bytes = _read_bounded_json(bus_root / "session-policy.json")
    rev_raw, rev_exists, rev_corrupt, rev_bytes = _read_bounded_json(bus_root / "session-revocations.json")

    hasher = hashlib.sha256()
    for tag, exists, corrupt, raw in (
        (b"peers:", peers_exists, peers_corrupt, peers_bytes),
        (b"policy:", pol_exists, pol_corrupt, pol_bytes),
        (b"rev:", rev_exists, rev_corrupt, rev_bytes),
    ):
        hasher.update(tag)
        if corrupt:
            hasher.update(b"CORRUPT")
        elif not exists or raw is None:
            hasher.update(b"MISSING")
        else:
            hasher.update(hashlib.sha256(raw).digest())
    digest = hasher.hexdigest()

    if peers_corrupt or pol_corrupt or rev_corrupt:
        return RegistrySnapshot((), frozenset(), True, digest)

    revoked: set[str] = set()
    if pol_exists:
        if not isinstance(pol_raw, Mapping) or not (set(pol_raw.keys()) <= {"runtimes", "revoked"}):
            return RegistrySnapshot((), frozenset(), True, digest)
        runtimes = pol_raw.get("runtimes", {})
        if not isinstance(runtimes, Mapping) or not all(
            isinstance(k, str) and (v is None or isinstance(v, bool)) for k, v in runtimes.items()
        ):
            return RegistrySnapshot((), frozenset(), True, digest)
        pol_rev = pol_raw.get("revoked", [])
        if not isinstance(pol_rev, list) or not all(isinstance(x, str) for x in pol_rev):
            return RegistrySnapshot((), frozenset(), True, digest)
        revoked.update(pol_rev)

    if rev_exists:
        if not isinstance(rev_raw, list) or not all(isinstance(x, str) for x in rev_raw):
            return RegistrySnapshot((), frozenset(), True, digest)
        revoked.update(rev_raw)

    active: list[str] = []
    if peers_exists:
        if not isinstance(peers_raw, Mapping):
            return RegistrySnapshot((), frozenset(revoked), True, digest)
        for addr, pub in peers_raw.items():
            if not isinstance(addr, str) or not isinstance(pub, str):
                return RegistrySnapshot((), frozenset(revoked), True, digest)
            if not _is_valid_peer_addr(addr) or not _HEX64_RE.fullmatch(pub):
                return RegistrySnapshot((), frozenset(revoked), True, digest)
            if addr not in revoked and CANONICAL_CODEX_ADDR_RE.fullmatch(addr):
                active.append(addr)

    return RegistrySnapshot(tuple(sorted(set(active))), frozenset(revoked), False, digest)


def _stat_socket(raw_path: str | None) -> bool:
    if not raw_path:
        return False
    try:
        p = Path(raw_path).expanduser()
        return p.is_absolute() and stat.S_ISSOCK(os.stat(p).st_mode)
    except OSError:
        return False


def _inspect_grok_ready(layout: StorageLayout) -> bool:
    cfg_raw, exists, corrupt, _b = _read_bounded_json(layout.config_dir / "notify.json", max_bytes=_MAX_NOTIFY_BYTES)
    if corrupt or not exists or not isinstance(cfg_raw, Mapping):
        return False
    raw_url = cfg_raw.get("webhook_url")
    if not isinstance(raw_url, str) or not raw_url.strip():
        return False
    raw_timeout = cfg_raw.get("webhook_timeout")
    if raw_timeout is not None:
        if isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
            return False
        if not math.isfinite(float(raw_timeout)) or float(raw_timeout) <= 0:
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
        secret_path = layout.config_dir / "grok-webhook.secret"
    elif isinstance(secret_cfg, str):
        secret_path = Path(secret_cfg.strip()).expanduser()
    else:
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
    cfg_raw, exists, corrupt, _b = _read_bounded_json(layout.config_dir / "notify.json", max_bytes=_MAX_NOTIFY_BYTES)
    if not exists:
        return None, False
    if corrupt or not isinstance(cfg_raw, Mapping):
        return None, False
    raw_peers = cfg_raw.get("peers_file")
    if raw_peers is None or (isinstance(raw_peers, str) and not raw_peers.strip()):
        return None, False
    if not isinstance(raw_peers, str):
        return None, True
    try:
        return Path(raw_peers.strip()).expanduser().resolve(), False
    except (OSError, RuntimeError):
        return None, True


def inspect_live_route_capabilities(layout: StorageLayout) -> dict[str, AdapterCapabilities]:
    """Inspect route readiness without constructing transport objects, reading secrets, or blocking on FIFOs."""
    gui_raw = os.environ.get("FULCRUM_AGY_SOCKET", "").strip() or None
    cli_raw = os.environ.get("FULCRUM_AGY_CLI_SOCKET", "").strip() or None
    cli_ok = False
    if cli_raw and _stat_socket(cli_raw):
        try:
            cli_ok = not (gui_raw and Path(cli_raw).expanduser().resolve() == Path(gui_raw).expanduser().resolve())
        except (OSError, RuntimeError):
            cli_ok = False
    return {
        "codex_local": AdapterCapabilities("codex_local", is_codex_queue_transport_ready(), False, False),
        "codex_remote": AdapterCapabilities("codex_remote", False, True, False),
        "agy_gui": AdapterCapabilities("agy_gui", _stat_socket(gui_raw), False, False),
        "agy_cli": AdapterCapabilities("agy_cli", cli_ok, not cli_ok, False),
        "grok": AdapterCapabilities("grok", _inspect_grok_ready(layout), False, False),
        "muse_mewie": AdapterCapabilities("muse_mewie", False, True, False),
    }


def _table_exists(conn: sqlite3.Connection, name: str) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?", (name,)).fetchone() is not None


def _read_db_context(
    conn: sqlite3.Connection,
    ts: float,
    *,
    fresh_window_s: float = 300.0,
) -> tuple[dict[str, str], dict[str, int], dict[str, int], list[str], bool]:
    modes = {r: "legacy" for r in VALID_ROUTES}
    guard_holds = {r: 0 for r in _GUARD_REASONS}
    reconcilable = {r: 0 for r in VALID_ROUTES}
    fresh_codex_addrs: list[str] = []
    schema_corrupt = False
    if _table_exists(conn, "routes"):
        for row in conn.execute("SELECT route, mode FROM routes"):
            rname, rmode = str(row[0]), str(row[1])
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
            "AND (? - MIN(persisted_at, created_at_epoch)) <= ? LIMIT 512",
            (ts, ts, float(fresh_window_s)),
        ):
            addr = str(row[0])
            if CANONICAL_CODEX_ADDR_RE.fullmatch(addr) and addr not in seen:
                seen.add(addr)
                fresh_codex_addrs.append(addr)
    return modes, guard_holds, reconcilable, sorted(fresh_codex_addrs), schema_corrupt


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
    policy_issue: str | None,
    authoritative_source_ready: bool,
    authorized_submitter_ready: bool,
    registry_corrupt: bool,
    wake_state_corrupt: bool,
    db_schema_corrupt: bool,
    db_readonly_error: bool,
    probe_failed: bool,
    local_positive_count: int,
) -> list[str]:
    blockers: list[str] = []
    if route in WAKE_RECEIPT_ROUTES and wake_state_corrupt:
        blockers.append("wake_state_corrupt")
    if db_schema_corrupt:
        blockers.append("db_schema_corrupt")
    if db_readonly_error:
        blockers.append("db_readonly_aux_unavailable")
    if route in ("codex_local", "codex_remote"):
        if policy_issue is not None:
            blockers.append(policy_issue)
        elif effective_policy != "strict":
            blockers.append("codex_policy_not_strict")
        if not authoritative_source_ready:
            blockers.append("no_authoritative_host_source")
        if not authorized_submitter_ready:
            blockers.append("no_authorized_local_submitter" if route == "codex_local" else "no_authorized_remote_submitter")
        if registry_corrupt:
            blockers.append("registry_corrupt")
        if probe_failed:
            blockers.append("host_source_probe_failed")
        if route == "codex_local" and local_positive_count < 1:
            blockers.append("no_positive_local_proof")
    return blockers


def _resolve_caps_map(layout: StorageLayout, adapters: Mapping[str, Any] | None) -> dict[str, AdapterCapabilities]:
    if adapters is None:
        return inspect_live_route_capabilities(layout)
    return {r: resolve_adapter_capabilities(r, adapters.get(r)) for r in VALID_ROUTES}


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
    layout_policy, policy_issue = inspect_codex_policy_status(layout)
    if codex_policy is not None:
        if codex_policy not in VALID_CODEX_POLICIES:
            effective_policy, policy_issue = "strict", "codex_policy_invalid"
        else:
            effective_policy = codex_policy
            if policy_issue is None and codex_policy != layout_policy and ("FULCRUM_CODEX_POLICY" in os.environ or (layout.config_dir / "codex-policy.json").exists()):
                policy_issue = "codex_policy_conflict"
    else:
        effective_policy = layout_policy

    active_source = host_source if (not use_default_source or host_source is not None) else codex_host.resolve_approved_host_source(layout)
    source_ready = callable(active_source)
    bus_root = layout.state_dir / "bus-v1"
    target_db = Path(db_path) if db_path is not None else (bus_root / "dispatch.sqlite3")
    caps_map = _resolve_caps_map(layout, adapters)
    wake_snap = snapshot_wake_dispatch_state(bus_root / "wake-dispatch.json")
    reg_snap = load_registry_snapshot(bus_root)

    db_readonly_error = False
    if conn is not None:
        modes, guard_holds, reconcilable, fresh_addrs, schema_corrupt = _read_db_context(conn, ts)
    else:
        modes = {r: "legacy" for r in VALID_ROUTES}
        guard_holds = {r: 0 for r in _GUARD_REASONS}
        reconcilable = {r: 0 for r in VALID_ROUTES}
        fresh_addrs, schema_corrupt = [], False
        try:
            st = os.lstat(target_db)
        except FileNotFoundError:
            st = None
        except OSError:
            st = None
            db_readonly_error = True
        if st is not None:
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                db_readonly_error = True
            elif st.st_size > 0:
                try:
                    with closing(_open_ro_sqlite(target_db)) as ro_conn:
                        ro_conn.execute("BEGIN")
                        modes, guard_holds, reconcilable, fresh_addrs, schema_corrupt = _read_db_context(ro_conn, ts)
                except sqlite3.OperationalError:
                    db_readonly_error = True

    peer_set = set(reg_snap.active_codex_peers)
    all_targets = sorted(peer_set | set(fresh_addrs))
    cap = max(1, int(max_probe_targets))
    probe_cap_exceeded = len(all_targets) > cap
    probe_targets = all_targets[:cap]

    # Active enrolled peers determine class_coverage; DB-only pending rows are checked for probe errors only.
    peer_clf = build_codex_classifier(layout, source=active_source, now_fn=lambda: ts)
    for addr in probe_targets:
        if addr in peer_set:
            peer_clf(addr)
    pending_clf = build_codex_classifier(layout, source=active_source, now_fn=lambda: ts)
    for addr in probe_targets:
        if addr not in peer_set:
            pending_clf(addr)

    peer_tel = peer_clf.telemetry_snapshot(now=ts)
    pend_tel = pending_clf.telemetry_snapshot(now=ts)
    coverage = {k: int(peer_tel.get("class_coverage", {}).get(k, 0)) for k in _VALID_COVERAGE_KEYS}
    failures = {
        k: int(peer_tel.get("failures", {}).get(k, 0)) + int(pend_tel.get("failures", {}).get(k, 0))
        for k in _VALID_FAILURE_KEYS
        if k not in ("probe_cap_exceeded", "registry_corrupt", "wake_state_corrupt", "db_schema_corrupt", "db_readonly_aux_unavailable")
    }
    failures["probe_cap_exceeded"] = 1 if probe_cap_exceeded else 0
    failures["registry_corrupt"] = 1 if reg_snap.corrupt else 0
    failures["wake_state_corrupt"] = 1 if wake_snap.corrupt else 0
    failures["db_schema_corrupt"] = 1 if schema_corrupt else 0
    failures["db_readonly_aux_unavailable"] = 1 if db_readonly_error else 0
    probe_failed = any(failures[k] > 0 for k in _PROBE_ERROR_KEYS)

    routes_out: dict[str, dict[str, Any]] = {}
    for route in VALID_ROUTES:
        caps = caps_map[route]
        is_codex = route in ("codex_local", "codex_remote")
        blockers = _compute_blockers(
            route,
            effective_policy=effective_policy,
            policy_issue=policy_issue,
            authoritative_source_ready=source_ready if is_codex else True,
            authorized_submitter_ready=caps.authorized_submitter_ready,
            registry_corrupt=reg_snap.corrupt,
            wake_state_corrupt=wake_snap.corrupt,
            db_schema_corrupt=schema_corrupt,
            db_readonly_error=db_readonly_error,
            probe_failed=probe_failed,
            local_positive_count=coverage["local"],
        )
        routes_out[route] = {"mode": modes.get(route, "legacy"), "authoritative_source_ready": source_ready if is_codex else True, "authorized_submitter_ready": caps.authorized_submitter_ready, "pull_only": caps.pull_only, "supports_status_probe": caps.supports_status_probe, "reconcilable_candidates": reconcilable.get(route, 0), "promotion_ready": len(blockers) == 0, "promotion_blockers": blockers}

    return {"effective_policy": effective_policy, "policy_issue": policy_issue, "authoritative_source_ready": source_ready, "authorized_submitter_ready": {"codex_local": routes_out["codex_local"]["authorized_submitter_ready"], "codex_remote": routes_out["codex_remote"]["authorized_submitter_ready"]}, "registry_corrupt": reg_snap.corrupt, "wake_state_corrupt": wake_snap.corrupt, "db_schema_corrupt": schema_corrupt, "probe_target_count": len(probe_targets), "class_coverage": coverage, "failures": failures, "guard_holds": guard_holds, "last_observation_age_s": peer_tel.get("last_observation_age_s"), "last_valid_proof_age_s": peer_tel.get("last_valid_proof_age_s"), "probe_latency_ms": peer_tel.get("probe_latency_ms", {"samples": 0, "p50": None, "p95": None}), "routes": routes_out}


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
    has_src_fn = getattr(codex_classifier, "has_authoritative_source", None) if codex_classifier is not None else None
    src_ready = bool(has_src_fn()) if callable(has_src_fn) else False
    summary = default_readiness_summary(
        effective_policy=codex_policy,
        authoritative_source_ready=src_ready,
        local_submitter_ready=local_caps.authorized_submitter_ready,
        remote_submitter_ready=remote_caps.authorized_submitter_ready,
    )
    snap_fn = getattr(codex_classifier, "telemetry_snapshot", None) if codex_classifier is not None else None
    if callable(snap_fn):
        snap = snap_fn(now=now)
        if isinstance(snap, dict):
            raw_cov = snap.get("class_coverage", {})
            if isinstance(raw_cov, Mapping):
                summary["class_coverage"] = {k: max(0, int(raw_cov.get(k, 0))) for k in _VALID_COVERAGE_KEYS if isinstance(raw_cov.get(k, 0), int) and not isinstance(raw_cov.get(k, 0), bool)}
                for k in _VALID_COVERAGE_KEYS:
                    summary["class_coverage"].setdefault(k, 0)
            raw_fails = snap.get("failures", {})
            if isinstance(raw_fails, Mapping):
                summary["failures"] = {k: (max(0, int(raw_fails.get(k, 0))) if isinstance(raw_fails.get(k, 0), int) and not isinstance(raw_fails.get(k, 0), bool) else 0) for k in _VALID_FAILURE_KEYS}
            age = snap.get("last_observation_age_s")
            summary["last_observation_age_s"] = float(age) if isinstance(age, (int, float)) and not isinstance(age, bool) and math.isfinite(float(age)) else None
            p_age = snap.get("last_valid_proof_age_s")
            summary["last_valid_proof_age_s"] = float(p_age) if isinstance(p_age, (int, float)) and not isinstance(p_age, bool) and math.isfinite(float(p_age)) else None
            lat = snap.get("probe_latency_ms")
            if isinstance(lat, Mapping):
                summary["probe_latency_ms"] = {
                    "samples": int(lat["samples"]) if isinstance(lat.get("samples"), int) and not isinstance(lat.get("samples"), bool) else 0,
                    "p50": float(lat["p50"]) if isinstance(lat.get("p50"), (int, float)) and not isinstance(lat.get("p50"), bool) and math.isfinite(float(lat["p50"])) else None,
                    "p95": float(lat["p95"]) if isinstance(lat.get("p95"), (int, float)) and not isinstance(lat.get("p95"), bool) and math.isfinite(float(lat["p95"])) else None,
                }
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
    """Return (promotion_ready, blockers, full_readiness_report) for one known route."""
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
    if route not in VALID_ROUTES:
        return False, ["unknown_route"], report
    info = report.get("routes", {}).get(route)
    if not isinstance(info, dict) or not isinstance(info.get("promotion_ready"), bool):
        return False, ["unknown_route"], report
    blockers = list(info.get("promotion_blockers", []))
    return (info["promotion_ready"] is True and not blockers), blockers, report
