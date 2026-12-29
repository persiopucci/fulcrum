"""Two-phase lock-free probing and atomic Codex route promotion (v0.4.5)."""

from __future__ import annotations

import hashlib
import os
import sqlite3
import stat
import threading
import time
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fulcrum import codex_host
from fulcrum.codex_context import (
    DbCorruptOrInvalidError, DbReadonlyAuxError, inspect_notify_canonical_context,
    inspect_sqlite_file_header, load_registry_snapshot, open_existing_sqlite_no_pragma,
    open_readonly_sqlite_no_aux, publish_new_sqlite_atomic, read_bounded_bytes,
)
from fulcrum.codex_cutover import (
    PreparedPromotionPlan, apply_route_promotion_plan_tx,
    prepare_route_promotion_plan, validate_canonical_bus_db,
)
from fulcrum.codex_guard import snapshot_wake_dispatch_state
from fulcrum.codex_host import (
    CodexHostSource, ProbeVerdict, inspect_codex_policy_status, probe_codex_target_detailed,
)
from fulcrum.codex_readiness import _read_db_context, _table_exists, inspect_route_capability
from fulcrum.events_adapters import VALID_ROUTES, resolve_adapter_capabilities
from fulcrum.events_store import Tx, ensure_schema_in_tx
from fulcrum.storage import StorageLayout, ensure_private_dir

_MAX_AGE_S = 60.0
_HARD_PROBE_FAILURES: frozenset[str] = frozenset({"timeout_or_pool", "source_unavailable", "source_error", "invalid_payload"})


class _PromotionAbortedError(Exception):
    def __init__(self, blockers: list[str]) -> None:
        super().__init__(", ".join(blockers))
        self.blockers = blockers


@dataclass(frozen=True)
class _Phase2Ctx:
    host_source: CodexHostSource
    adapters: Mapping[str, Any] | None
    explicit_policy: str | None
    explicit_policy_valid: bool
    reg_before_digest: str
    wake_before_digest: str
    env_before: str | None
    policy_digest_before: str


def _policy_file_digest(layout: StorageLayout) -> str:
    raw, exists, invalid = read_bounded_bytes(layout.config_dir / "codex-policy.json", max_bytes=4096)
    return "INVALID" if invalid else ("MISSING" if (not exists or raw is None) else hashlib.sha256(raw).hexdigest())


def _check_canonical_binding(layout: StorageLayout, db_path: Path) -> tuple[Path | None, list[str]]:
    try:
        canonical_db = validate_canonical_bus_db(layout.state_dir / "bus-v1", db_path)
    except ValueError:
        return None, ["non_canonical_bus_db"]
    return (canonical_db, []) if inspect_notify_canonical_context(layout) else (None, ["non_canonical_bus_db"])


def _check_policy_consistency(
    layout: StorageLayout, *, explicit_policy: str | None = None, explicit_policy_valid: bool = True,
) -> tuple[list[str], str | None, str]:
    layout_policy, layout_issue = inspect_codex_policy_status(layout)
    env_raw, file_digest = os.environ.get("FULCRUM_CODEX_POLICY"), _policy_file_digest(layout)
    blockers: list[str] = []
    if not explicit_policy_valid:
        blockers.append("codex_policy_invalid")
    elif layout_issue is not None:
        blockers.append(layout_issue)
    elif layout_policy != "strict" or (explicit_policy is not None and explicit_policy != "strict"):
        blockers.append("codex_policy_not_strict")
    return blockers, env_raw, file_digest


def _probe_targets_outside_tx(
    layout: StorageLayout, source: CodexHostSource, targets: list[str], *,
    base_ts: float, t0_mono: float, has_fixed_now: bool, total_budget_s: float, per_probe_timeout_s: float,
) -> tuple[dict[str, ProbeVerdict], list[str]]:
    verdicts: dict[str, ProbeVerdict] = {}
    deadline = time.monotonic() + max(0.05, float(total_budget_s))
    for addr in targets:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return verdicts, ["host_source_probe_failed"]
        v = probe_codex_target_detailed(
            layout, addr, source=source, timeout_s=min(float(per_probe_timeout_s), rem),
            max_age_s=_MAX_AGE_S, now_fn=lambda: _now_for_commit(base_ts, t0_mono, has_fixed_now),
        )
        verdicts[addr] = v
        if v.failure in _HARD_PROBE_FAILURES:
            return verdicts, ["host_source_probe_failed"]
    return verdicts, []


def _adapter_ready_for_route(layout: StorageLayout, route: str, adapters: Mapping[str, Any] | None) -> bool:
    return (
        inspect_route_capability(layout, route).authorized_submitter_ready
        if adapters is None
        else resolve_adapter_capabilities(route, adapters.get(route)).authorized_submitter_ready
    )


def _read_route_and_candidates(
    conn: sqlite3.Connection, route: str,
) -> tuple[tuple[str, float] | None, list[dict[str, Any]], dict[int, tuple[int, str, str, str]]]:
    prior_route_state: tuple[str, float] | None = None
    if _table_exists(conn, "routes"):
        rrow = conn.execute("SELECT mode, updated_at FROM routes WHERE route = ?", (route,)).fetchone()
        if rrow is not None:
            prior_route_state = (str(rrow[0]), float(rrow[1]))
    candidate_rows: list[dict[str, Any]] = []
    prior_candidates: dict[int, tuple[int, str, str, str]] = {}
    if _table_exists(conn, "dispatches"):
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
        own_expr = "ownership_version" if "ownership_version" in cols else "0 AS ownership_version"
        rows = conn.execute(
            f"SELECT id, message_id, recipient, state, outcome_reason, attempts, persisted_at, "
            f"created_at_epoch, expires_at_epoch, {own_expr} FROM dispatches "
            f"WHERE route = ? AND state IN ('persisted', 'queued') "
            f"AND outcome_reason IN ('', 'pre_send_failed', 'unavailable') AND lease_owner = ''",
            (route,),
        ).fetchall()
        for row in rows:
            rid, own_ver = int(row["id"]), int(row["ownership_version"])
            rstate, rreason, rrec = str(row["state"]), str(row["outcome_reason"]), str(row["recipient"])
            candidate_rows.append({
                "id": rid, "message_id": str(row["message_id"]), "recipient": rrec, "state": rstate,
                "outcome_reason": rreason, "attempts": int(row["attempts"]),
                "persisted_at": float(row["persisted_at"]), "created_at_epoch": float(row["created_at_epoch"]),
                "expires_at_epoch": float(row["expires_at_epoch"]), "ownership_version": own_ver,
            })
            prior_candidates[rid] = (own_ver, rstate, rreason, rrec)
    return prior_route_state, candidate_rows, prior_candidates


def _compute_effective_kinds(verdicts: dict[str, ProbeVerdict], ts: float) -> tuple[dict[str, str], bool]:
    effective: dict[str, str] = {}
    any_expired = False
    for addr, v in verdicts.items():
        if v.kind in ("local", "durable") and (v.valid_proof_epoch is None or (ts - v.valid_proof_epoch) > _MAX_AGE_S):
            effective[addr], any_expired = "unknown", True
        else:
            effective[addr] = v.kind
    return effective, any_expired


def _now_for_commit(base_ts: float, t0_mono: float, has_fixed_now: bool) -> float:
    return (base_ts + max(0.0, time.monotonic() - t0_mono)) if has_fixed_now else time.time()


def _verify_db_identity(canonical_db: Path, expected_identity: tuple[int, int]) -> bool:
    try:
        st = os.lstat(canonical_db)
    except OSError:
        return False
    return not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) == expected_identity


def _check_phase2_env(layout: StorageLayout, route: str, bus_root: Path, ctx: _Phase2Ctx) -> tuple[Any, Any]:
    if not inspect_notify_canonical_context(layout):
        raise _PromotionAbortedError(["non_canonical_bus_db"])
    approved_now = codex_host.resolve_approved_host_source(layout)
    if approved_now is None:
        raise _PromotionAbortedError(["no_authoritative_host_source"])
    if approved_now is not ctx.host_source:
        raise _PromotionAbortedError(["host_source_conflict"])
    pol_blockers, env_after, pol_digest_after = _check_policy_consistency(
        layout, explicit_policy=ctx.explicit_policy, explicit_policy_valid=ctx.explicit_policy_valid
    )
    if pol_blockers:
        raise _PromotionAbortedError(pol_blockers)
    if env_after != ctx.env_before or pol_digest_after != ctx.policy_digest_before:
        raise _PromotionAbortedError(["codex_policy_changed"])
    reg_after = load_registry_snapshot(bus_root)
    if reg_after.corrupt or reg_after.digest != ctx.reg_before_digest:
        raise _PromotionAbortedError(["registry_corrupt" if reg_after.corrupt else "registry_changed"])
    wake_after = snapshot_wake_dispatch_state(bus_root / "wake-dispatch.json")
    if wake_after.corrupt or wake_after.digest != ctx.wake_before_digest:
        raise _PromotionAbortedError(["wake_state_corrupt" if wake_after.corrupt else "wake_state_changed"])
    if not _adapter_ready_for_route(layout, route, ctx.adapters):
        raise _PromotionAbortedError(["no_authorized_local_submitter" if route == "codex_local" else "no_authorized_remote_submitter"])
    return reg_after, wake_after


def _check_proofs_fresh(route: str, verdicts: dict[str, ProbeVerdict], reg_snap: Any, ts: float) -> dict[str, str]:
    effective_kinds, any_expired = _compute_effective_kinds(verdicts, ts)
    if any_expired:
        raise _PromotionAbortedError(["stale_host_proof"])
    if route == "codex_local" and not any(effective_kinds.get(a) == "local" for a in reg_snap.active_codex_peers):
        raise _PromotionAbortedError(["no_positive_local_proof"])
    return effective_kinds


def _commit_existing_db_tx(
    conn: sqlite3.Connection, lock: threading.RLock, layout: StorageLayout, route: str,
    bus_root: Path, canonical_db: Path, *, expected_db_identity: tuple[int, int] | None,
    ctx: _Phase2Ctx, verdicts: dict[str, ProbeVerdict], plan: PreparedPromotionPlan,
    base_ts: float, t0_mono: float, has_fixed_now: bool,
) -> int:
    with Tx(conn, lock):
        if expected_db_identity is not None and not _verify_db_identity(canonical_db, expected_db_identity):
            raise _PromotionAbortedError(["non_canonical_bus_db"])
        commit_ts = _now_for_commit(base_ts, t0_mono, has_fixed_now)
        reg_after, wake_after = _check_phase2_env(layout, route, bus_root, ctx)
        effective_kinds = _check_proofs_fresh(route, verdicts, reg_after, commit_ts)
        _modes, _gh, _rec, fresh_after, schema_corrupt = _read_db_context(conn, commit_ts)
        if schema_corrupt:
            raise _PromotionAbortedError(["db_schema_corrupt"])
        cur_route_state, _cur_rows, cur_candidates = _read_route_and_candidates(conn, route)
        if cur_route_state != plan.prior_route_state:
            raise _PromotionAbortedError(["route_mode_changed"])
        if cur_candidates != plan.prior_candidates or any(a not in effective_kinds for a in fresh_after):
            raise _PromotionAbortedError(["concurrent_candidate_arrival"])
        ensure_schema_in_tx(conn)
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(dispatches)").fetchall()}
        if "ownership_version" not in cols:
            conn.execute("ALTER TABLE dispatches ADD COLUMN ownership_version INTEGER NOT NULL DEFAULT 0")
        for rname in VALID_ROUTES:
            conn.execute("INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)", (rname, commit_ts))
        try:
            legacy_marked = apply_route_promotion_plan_tx(
                conn, route, commit_ts, bus_root=bus_root, plan=plan, verified_codex_kinds=effective_kinds,
                active_codex_peers=frozenset(reg_after.active_codex_peers),
                revoked_addresses=reg_after.revoked_addresses, wake_claimed=wake_after.claimed,
            )
        except ValueError as exc:
            raise _PromotionAbortedError(["concurrent_candidate_arrival"]) from exc

        # Recheck clock, approved source, canonical context, and proof validity immediately before COMMIT.
        final_ts = _now_for_commit(base_ts, t0_mono, has_fixed_now)
        reg_final, _wake_final = _check_phase2_env(layout, route, bus_root, ctx)
        _check_proofs_fresh(route, verdicts, reg_final, final_ts)
        if plan.prior_route_state is not None:
            cur = conn.execute(
                "UPDATE routes SET mode = 'active', updated_at = ? WHERE route = ? AND mode = ? AND updated_at = ?",
                (final_ts, route, plan.prior_route_state[0], plan.prior_route_state[1]),
            )
        else:
            cur = conn.execute("UPDATE routes SET mode = 'active', updated_at = ? WHERE route = ? AND mode = 'legacy'", (final_ts, route))
        if cur.rowcount != 1:
            raise _PromotionAbortedError(["route_mode_changed"])
        return legacy_marked


def _promote_two_phase(
    layout: StorageLayout, route: str, db_path: Path, *,
    conn: sqlite3.Connection | None, lock: threading.RLock | None,
    expected_db_identity: tuple[int, int] | None, adapters: Mapping[str, Any] | None,
    host_source: CodexHostSource | None, explicit_policy: str | None,
    explicit_policy_valid: bool, now: float | None, extra_blockers: list[str] | None = None,
    max_probe_targets: int = 256, total_budget_s: float = 3.0, per_probe_timeout_s: float = 1.0,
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
    if conn is None:
        try:
            inspect_sqlite_file_header(canonical_db)
        except DbCorruptOrInvalidError:
            blockers.append("db_corrupt_or_invalid")
        except DbReadonlyAuxError:
            blockers.append("db_readonly_aux_unavailable")
    if blockers:
        return False, blockers, 0

    has_fixed_now, base_ts, t0_mono = now is not None, (time.time() if now is None else float(now)), time.monotonic()
    try:
        if conn is not None and lock is not None:
            with lock:
                _m, _gh, _rec, fresh_db_addrs, schema_corrupt = _read_db_context(conn, base_ts)
                if schema_corrupt:
                    return False, ["db_schema_corrupt"], 0
                prior_route_state, candidate_rows, _pc = _read_route_and_candidates(conn, route)
        else:
            with closing(open_readonly_sqlite_no_aux(canonical_db)) as ro_conn:
                ro_conn.execute("BEGIN")
                _m, _gh, _rec, fresh_db_addrs, schema_corrupt = _read_db_context(ro_conn, base_ts)
                if schema_corrupt:
                    return False, ["db_schema_corrupt"], 0
                prior_route_state, candidate_rows, _pc = _read_route_and_candidates(ro_conn, route)
    except (DbCorruptOrInvalidError, sqlite3.DatabaseError):
        return False, ["db_corrupt_or_invalid"], 0
    except DbReadonlyAuxError:
        return False, ["db_readonly_aux_unavailable"], 0

    unique_targets = sorted(set(reg_before.active_codex_peers) | set(fresh_db_addrs))
    if len(unique_targets) > max(1, int(max_probe_targets)):
        return False, ["host_source_probe_failed"], 0
    assert host_source is not None
    verdicts, probe_blockers = _probe_targets_outside_tx(
        layout, host_source, unique_targets, base_ts=base_ts, t0_mono=t0_mono, has_fixed_now=has_fixed_now,
        total_budget_s=total_budget_s, per_probe_timeout_s=per_probe_timeout_s,
    )
    if probe_blockers:
        return False, probe_blockers, 0
    if route == "codex_local" and not any(verdicts.get(a) is not None and verdicts[a].kind == "local" for a in reg_before.active_codex_peers):
        return False, ["no_positive_local_proof"], 0

    plan = prepare_route_promotion_plan(
        bus_root, route, base_ts, prior_route_state=prior_route_state,
        candidate_rows=candidate_rows, wake_claimed=wake_before.claimed,
    )
    p2_ctx = _Phase2Ctx(
        host_source=host_source, adapters=adapters, explicit_policy=explicit_policy,
        explicit_policy_valid=explicit_policy_valid, reg_before_digest=reg_before.digest,
        wake_before_digest=wake_before.digest, env_before=env_before, policy_digest_before=pol_digest_before,
    )
    if conn is not None and lock is not None:
        try:
            with layout.transaction(bus_root):
                legacy_marked = _commit_existing_db_tx(conn, lock, layout, route, bus_root, canonical_db, expected_db_identity=expected_db_identity, ctx=p2_ctx, verdicts=verdicts, plan=plan, base_ts=base_ts, t0_mono=t0_mono, has_fixed_now=has_fixed_now)
            return True, [], legacy_marked
        except _PromotionAbortedError as exc:
            return False, exc.blockers, 0
        except sqlite3.DatabaseError:
            return False, ["db_corrupt_or_invalid"], 0

    if not bus_root.exists():
        ensure_private_dir(bus_root)
    with layout.transaction(bus_root):
        if not canonical_db.exists():
            try:
                commit_ts = _now_for_commit(base_ts, t0_mono, has_fixed_now)
                reg_after, _wake_after = _check_phase2_env(layout, route, bus_root, p2_ctx)
                _check_proofs_fresh(route, verdicts, reg_after, commit_ts)
                if plan.prior_route_state is not None or plan.prior_candidates:
                    raise _PromotionAbortedError(["concurrent_candidate_arrival"])

                def _init_new_db(new_conn: sqlite3.Connection) -> None:
                    with Tx(new_conn):
                        ensure_schema_in_tx(new_conn)
                        for rname in VALID_ROUTES:
                            new_conn.execute("INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)", (rname, commit_ts))
                        new_conn.execute("UPDATE routes SET mode = 'active', updated_at = ? WHERE route = ?", (commit_ts, route))

                if publish_new_sqlite_atomic(bus_root, canonical_db, _init_new_db):
                    return True, [], 0
            except _PromotionAbortedError as exc:
                return False, exc.blockers, 0
            except sqlite3.DatabaseError:
                return False, ["db_corrupt_or_invalid"], 0
        try:
            w_conn = open_existing_sqlite_no_pragma(canonical_db)
        except DbCorruptOrInvalidError:
            return False, ["db_corrupt_or_invalid"], 0
        except DbReadonlyAuxError:
            return False, ["db_readonly_aux_unavailable"], 0
        try:
            legacy_marked = _commit_existing_db_tx(w_conn, threading.RLock(), layout, route, bus_root, canonical_db, expected_db_identity=None, ctx=p2_ctx, verdicts=verdicts, plan=plan, base_ts=base_ts, t0_mono=t0_mono, has_fixed_now=has_fixed_now)
            return True, [], legacy_marked
        except _PromotionAbortedError as exc:
            return False, exc.blockers, 0
        except sqlite3.DatabaseError:
            return False, ["db_corrupt_or_invalid"], 0
        finally:
            try: w_conn.close()
            except sqlite3.Error: pass


def promote_codex_route_cli(layout: StorageLayout, route: str, db_path: Path, *, now: float | None = None) -> tuple[bool, list[str], int]:
    """Promote a Codex route via CLI with zero writes when blocked."""
    return _promote_two_phase(
        layout, route, db_path, conn=None, lock=None, expected_db_identity=None, adapters=None,
        host_source=codex_host.resolve_approved_host_source(layout), explicit_policy=None,
        explicit_policy_valid=True, now=now,
    )


def promote_codex_route_dispatcher(disp: Any, route: str, *, now: float | None = None) -> int:
    """Promote a Codex route on an open EventDispatcher with bound source and DB identity."""
    if getattr(disp, "_closed", False) or getattr(disp, "conn", None) is None:
        raise ValueError("EventDispatcher is closed")
    layout: StorageLayout = disp._layout
    clf = disp._codex_classifier
    src_getter = getattr(clf, "underlying_source", None) if clf is not None else None
    clf_source: CodexHostSource | None = src_getter() if callable(src_getter) else None
    explicit_source: CodexHostSource | None = disp._host_source
    approved_src = codex_host.resolve_approved_host_source(layout)
    extra: list[str] = []
    source: CodexHostSource | None = clf_source if clf_source is not None else explicit_source
    if approved_src is None or clf_source is None:
        extra.append("no_authoritative_host_source")
    elif clf_source is not approved_src or (explicit_source is not None and explicit_source is not clf_source):
        extra.append("host_source_conflict")
    ok, blockers, legacy_marked = _promote_two_phase(
        layout, route, disp.db_path, conn=disp.conn, lock=disp._lock,
        expected_db_identity=getattr(disp, "_db_identity", None), adapters=disp._adapters,
        host_source=source, explicit_policy=disp._explicit_codex_policy_arg,
        explicit_policy_valid=disp._codex_policy_valid, now=now, extra_blockers=extra,
    )
    if not ok:
        raise ValueError(f"Cannot promote {route!r} to active: {', '.join(blockers)}")
    return legacy_marked
