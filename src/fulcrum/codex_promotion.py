"""Two-phase lock-free probing and atomic Codex route promotion (v0.4.5)."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import threading
import time
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from fulcrum import codex_host
from fulcrum.codex_cutover import promote_route_to_active_tx, validate_canonical_bus_db
from fulcrum.codex_guard import snapshot_wake_dispatch_state
from fulcrum.codex_host import (
    CodexHostSource,
    ProbeVerdict,
    inspect_codex_policy_status,
    probe_codex_target_detailed,
)
from fulcrum.codex_readiness import (
    _open_ro_sqlite,
    _read_bounded_bytes,
    _read_db_context,
    inspect_live_route_capabilities,
    inspect_notify_peers_file_override,
    load_registry_snapshot,
)
from fulcrum.events_adapters import resolve_adapter_capabilities
from fulcrum.events_store import Tx, ensure_schema_in_tx, open_private_sqlite
from fulcrum.storage import StorageLayout

_MAX_AGE_S = 60.0
_HARD_PROBE_FAILURES: frozenset[str] = frozenset(
    {"timeout_or_pool", "source_unavailable", "source_error", "invalid_payload"}
)


class _PromotionAbortedError(Exception):
    def __init__(self, blockers: list[str]) -> None:
        super().__init__(", ".join(blockers))
        self.blockers = blockers


def _policy_file_digest(layout: StorageLayout) -> str:
    raw, exists, invalid = _read_bounded_bytes(layout.config_dir / "codex-policy.json", max_bytes=4096)
    if invalid:
        return "INVALID"
    if not exists or raw is None:
        return "MISSING"
    return hashlib.sha256(raw).hexdigest()


def _check_canonical_binding(layout: StorageLayout, db_path: Path) -> tuple[Path | None, list[str]]:
    bus_root = layout.state_dir / "bus-v1"
    try:
        canonical_db = validate_canonical_bus_db(bus_root, db_path)
    except ValueError:
        return None, ["non_canonical_bus_db"]
    peers_override, bad_override = inspect_notify_peers_file_override(layout)
    if bad_override:
        return None, ["non_canonical_bus_db"]
    if peers_override is not None:
        try:
            expected_peers = (bus_root / "peers.json").resolve()
            if peers_override != expected_peers:
                return None, ["non_canonical_bus_db"]
        except (OSError, RuntimeError):
            return None, ["non_canonical_bus_db"]
    return canonical_db, []


def _check_policy_consistency(
    layout: StorageLayout,
    *,
    explicit_policy: str | None = None,
    explicit_policy_valid: bool = True,
) -> tuple[list[str], str | None, str]:
    layout_policy, layout_issue = inspect_codex_policy_status(layout)
    env_raw = os.environ.get("FULCRUM_CODEX_POLICY")
    file_digest = _policy_file_digest(layout)
    blockers: list[str] = []
    if not explicit_policy_valid:
        blockers.append("codex_policy_invalid")
    elif layout_issue is not None:
        blockers.append(layout_issue)
    elif layout_policy != "strict":
        blockers.append("codex_policy_not_strict")
    elif explicit_policy is not None and explicit_policy != "strict":
        blockers.append("codex_policy_not_strict")
    return blockers, env_raw, file_digest


def _probe_targets_outside_tx(
    layout: StorageLayout,
    source: CodexHostSource,
    targets: list[str],
    *,
    base_ts: float,
    total_budget_s: float,
    per_probe_timeout_s: float,
) -> tuple[dict[str, ProbeVerdict], list[str]]:
    verdicts: dict[str, ProbeVerdict] = {}
    deadline = time.monotonic() + max(0.05, float(total_budget_s))
    for addr in targets:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return verdicts, ["host_source_probe_failed"]
        v = probe_codex_target_detailed(
            layout,
            addr,
            source=source,
            timeout_s=min(float(per_probe_timeout_s), rem),
            max_age_s=_MAX_AGE_S,
            now_fn=lambda: base_ts,
        )
        verdicts[addr] = v
        if v.failure in _HARD_PROBE_FAILURES:
            return verdicts, ["host_source_probe_failed"]
    return verdicts, []


def _adapter_ready_for_route(
    layout: StorageLayout,
    route: str,
    adapters: Mapping[str, Any] | None,
) -> bool:
    if adapters is None:
        return inspect_live_route_capabilities(layout)[route].authorized_submitter_ready
    return resolve_adapter_capabilities(route, adapters.get(route)).authorized_submitter_ready


def _validate_and_commit_tx(
    conn: sqlite3.Connection,
    lock: threading.RLock,
    layout: StorageLayout,
    route: str,
    canonical_db: Path,
    *,
    adapters: Mapping[str, Any] | None,
    explicit_policy: str | None,
    explicit_policy_valid: bool,
    reg_before_digest: str,
    wake_before_digest: str,
    env_before: str | None,
    policy_digest_before: str,
    verdicts: dict[str, ProbeVerdict],
    base_ts: float,
    t0_mono: float,
    has_fixed_now: bool,
) -> int:
    bus_root = layout.state_dir / "bus-v1"
    with Tx(conn, lock):
        ensure_schema_in_tx(conn)
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
        if "ownership_version" not in cols:
            conn.execute("ALTER TABLE dispatches ADD COLUMN ownership_version INTEGER NOT NULL DEFAULT 0")
        for rname in ("codex_local", "codex_remote", "agy_gui", "agy_cli", "grok", "muse_mewie"):
            conn.execute(
                "INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)",
                (rname, base_ts),
            )
        commit_ts = (base_ts + max(0.0, time.monotonic() - t0_mono)) if has_fixed_now else time.time()

        pol_blockers, env_after, pol_digest_after = _check_policy_consistency(
            layout, explicit_policy=explicit_policy, explicit_policy_valid=explicit_policy_valid
        )
        if pol_blockers:
            raise _PromotionAbortedError(pol_blockers)
        if env_after != env_before or pol_digest_after != policy_digest_before:
            raise _PromotionAbortedError(["codex_policy_changed"])

        reg_after = load_registry_snapshot(bus_root)
        if reg_after.corrupt or reg_after.digest != reg_before_digest:
            raise _PromotionAbortedError(["registry_corrupt" if reg_after.corrupt else "registry_changed"])

        wake_after = snapshot_wake_dispatch_state(bus_root / "wake-dispatch.json")
        if wake_after.corrupt or wake_after.digest != wake_before_digest:
            raise _PromotionAbortedError(["wake_state_corrupt" if wake_after.corrupt else "wake_state_changed"])

        if not _adapter_ready_for_route(layout, route, adapters):
            raise _PromotionAbortedError(
                ["no_authorized_local_submitter" if route == "codex_local" else "no_authorized_remote_submitter"]
            )

        effective_kinds: dict[str, str] = {}
        for addr, v in verdicts.items():
            if v.kind in ("local", "durable") and (
                v.valid_proof_epoch is None or (commit_ts - v.valid_proof_epoch) > _MAX_AGE_S
            ):
                effective_kinds[addr] = "unknown"
            else:
                effective_kinds[addr] = v.kind

        if route == "codex_local":
            if not any(effective_kinds.get(a) == "local" for a in reg_after.active_codex_peers):
                raise _PromotionAbortedError(["no_positive_local_proof"])

        _modes, _gh, _rec, fresh_after, schema_corrupt = _read_db_context(conn, commit_ts)
        if schema_corrupt:
            raise _PromotionAbortedError(["db_schema_corrupt"])
        if any(a not in effective_kinds for a in fresh_after):
            raise _PromotionAbortedError(["concurrent_candidate_arrival"])

        try:
            legacy_marked = promote_route_to_active_tx(
                conn,
                route,
                commit_ts,
                db_path=canonical_db,
                verified_codex_kinds=effective_kinds,
                active_codex_peers=frozenset(reg_after.active_codex_peers),
                revoked_addresses=reg_after.revoked_addresses,
            )
        except ValueError as exc:
            raise _PromotionAbortedError(["wake_state_corrupt" if "wake-dispatch" in str(exc) else "promotion_blocked"]) from exc

        conn.execute(
            "INSERT INTO routes(route, mode, updated_at) VALUES (?, 'active', ?) "
            "ON CONFLICT(route) DO UPDATE SET mode = excluded.mode, updated_at = excluded.updated_at",
            (route, commit_ts),
        )
        return legacy_marked


def _promote_two_phase(
    layout: StorageLayout,
    route: str,
    db_path: Path,
    *,
    conn: sqlite3.Connection | None,
    lock: threading.RLock | None,
    adapters: Mapping[str, Any] | None,
    host_source: CodexHostSource | None,
    explicit_policy: str | None,
    explicit_policy_valid: bool,
    now: float | None,
    extra_blockers: list[str] | None = None,
    max_probe_targets: int = 256,
    total_budget_s: float = 3.0,
    per_probe_timeout_s: float = 1.0,
) -> tuple[bool, list[str], int]:
    if route not in ("codex_local", "codex_remote"):
        return False, ["unknown_route"], 0
    canonical_db, bind_blockers = _check_canonical_binding(layout, db_path)
    if bind_blockers or canonical_db is None:
        return False, bind_blockers or ["non_canonical_bus_db"], 0

    blockers, env_before, pol_digest_before = _check_policy_consistency(
        layout, explicit_policy=explicit_policy, explicit_policy_valid=explicit_policy_valid
    )
    if extra_blockers:
        blockers.extend(b for b in extra_blockers if b not in blockers)
    if (host_source is None or not callable(host_source)) and "no_authoritative_host_source" not in blockers:
        blockers.append("no_authoritative_host_source")
    if not _adapter_ready_for_route(layout, route, adapters):
        blockers.append("no_authorized_local_submitter" if route == "codex_local" else "no_authorized_remote_submitter")

    bus_root = layout.state_dir / "bus-v1"
    reg_before = load_registry_snapshot(bus_root)
    if reg_before.corrupt:
        blockers.append("registry_corrupt")
    wake_before = snapshot_wake_dispatch_state(bus_root / "wake-dispatch.json")
    if wake_before.corrupt:
        blockers.append("wake_state_corrupt")

    has_fixed_now = now is not None
    base_ts = time.time() if now is None else float(now)
    t0_mono = time.monotonic()

    fresh_db_addrs: list[str] = []
    if canonical_db.exists() and canonical_db.stat().st_size > 0:
        try:
            with closing(_open_ro_sqlite(canonical_db)) as ro_conn:
                ro_conn.execute("BEGIN")
                _m, _gh, _rec, fresh_db_addrs, schema_corrupt = _read_db_context(ro_conn, base_ts)
                if schema_corrupt:
                    blockers.append("db_schema_corrupt")
        except sqlite3.OperationalError:
            blockers.append("db_readonly_aux_unavailable")

    unique_targets = sorted(set(reg_before.active_codex_peers) | set(fresh_db_addrs))
    if len(unique_targets) > max(1, int(max_probe_targets)):
        blockers.append("host_source_probe_failed")
    if blockers:
        return False, blockers, 0

    assert host_source is not None
    verdicts, probe_blockers = _probe_targets_outside_tx(
        layout,
        host_source,
        unique_targets,
        base_ts=base_ts,
        total_budget_s=total_budget_s,
        per_probe_timeout_s=per_probe_timeout_s,
    )
    if probe_blockers:
        return False, probe_blockers, 0
    if route == "codex_local" and not any(verdicts.get(a) is not None and verdicts[a].kind == "local" for a in reg_before.active_codex_peers):
        return False, ["no_positive_local_proof"], 0

    if conn is not None and lock is not None:
        try:
            legacy_marked = _validate_and_commit_tx(
                conn,
                lock,
                layout,
                route,
                canonical_db,
                adapters=adapters,
                explicit_policy=explicit_policy,
                explicit_policy_valid=explicit_policy_valid,
                reg_before_digest=reg_before.digest,
                wake_before_digest=wake_before.digest,
                env_before=env_before,
                policy_digest_before=pol_digest_before,
                verdicts=verdicts,
                base_ts=base_ts,
                t0_mono=t0_mono,
                has_fixed_now=has_fixed_now,
            )
            return True, [], legacy_marked
        except _PromotionAbortedError as exc:
            return False, exc.blockers, 0

    existed_before = canonical_db.exists()
    w_conn = open_private_sqlite(canonical_db)
    w_lock = threading.RLock()
    try:
        legacy_marked = _validate_and_commit_tx(
            w_conn,
            w_lock,
            layout,
            route,
            canonical_db,
            adapters=adapters,
            explicit_policy=explicit_policy,
            explicit_policy_valid=explicit_policy_valid,
            reg_before_digest=reg_before.digest,
            wake_before_digest=wake_before.digest,
            env_before=env_before,
            policy_digest_before=pol_digest_before,
            verdicts=verdicts,
            base_ts=base_ts,
            t0_mono=t0_mono,
            has_fixed_now=has_fixed_now,
        )
        return True, [], legacy_marked
    except _PromotionAbortedError as exc:
        w_conn.close()
        if not existed_before:
            for suffix in ("", "-wal", "-shm"):
                try:
                    Path(f"{canonical_db}{suffix}").unlink(missing_ok=True)
                except OSError:
                    pass
        return False, exc.blockers, 0
    finally:
        try:
            w_conn.close()
        except sqlite3.Error:
            pass


def promote_codex_route_cli(
    layout: StorageLayout,
    route: str,
    db_path: Path,
    *,
    now: float | None = None,
) -> tuple[bool, list[str], int]:
    """Promote a Codex route via CLI with zero writes when blocked."""
    return _promote_two_phase(
        layout,
        route,
        db_path,
        conn=None,
        lock=None,
        adapters=None,
        host_source=codex_host.resolve_approved_host_source(layout),
        explicit_policy=None,
        explicit_policy_valid=True,
        now=now,
    )


def promote_codex_route_dispatcher(
    disp: Any,
    route: str,
    *,
    now: float | None = None,
) -> int:
    """Promote a Codex route on EventDispatcher with mandatory readiness and two-phase verification."""
    layout: StorageLayout = disp._layout
    src_getter = getattr(disp._codex_classifier, "underlying_source", None) if disp._codex_classifier is not None else None
    source: CodexHostSource | None = disp._host_source if disp._host_source is not None else (src_getter() if callable(src_getter) else None)
    approved_src = codex_host.resolve_approved_host_source(layout)
    extra: list[str] = []
    if approved_src is None or source is None:
        extra.append("no_authoritative_host_source")
    elif source is not approved_src:
        extra.append("host_source_conflict")
    ok, blockers, legacy_marked = _promote_two_phase(
        layout,
        route,
        disp.db_path,
        conn=disp.conn,
        lock=disp._lock,
        adapters=disp._adapters,
        host_source=source,
        explicit_policy=disp._explicit_codex_policy_arg,
        explicit_policy_valid=disp._codex_policy_valid,
        now=now,
        extra_blockers=extra,
    )
    if not ok:
        raise ValueError(f"Cannot promote {route!r} to active: {', '.join(blockers)}")
    return legacy_marked
