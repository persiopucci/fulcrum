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
    DbBusyError, DbCorruptOrInvalidError, DbIdentityMismatchError, DbReadonlyAuxError,
    DbSchemaDataError, classify_sqlite_error, enforce_private_db_mode,
    inspect_notify_canonical_context, load_registry_snapshot, open_existing_sqlite_no_pragma,
    open_readonly_sqlite_no_aux, parse_sqlite_float, parse_sqlite_int,
    publish_new_sqlite_atomic, read_bounded_bytes, verify_private_db_mode_and_identity,
)
from fulcrum.codex_cutover import (
    PreparedPromotionPlan, apply_route_promotion_plan_tx,
    prepare_route_promotion_plan, validate_canonical_bus_db,
)
from fulcrum.codex_guard import snapshot_wake_dispatch_state
from fulcrum.codex_host import (
    APPROVED_DEFAULT_ORIGINS, ClassifierConfig, CodexHostSource, ProbeVerdict,
    inspect_codex_policy_status,
)
from fulcrum.codex_io import capture_sqlite_open_identities, cooperative_bus_locks, lstat_file_sig, verify_bounded_transactions_alive
from fulcrum.codex_readiness import _read_db_context, _table_exists, inspect_route_capability
from fulcrum.events_adapters import VALID_ROUTES, resolve_adapter_capabilities
from fulcrum.events_store import Tx, ensure_schema_in_tx
from fulcrum.storage import StorageLayout, ensure_private_dir

_MAX_AGE_S = 60.0
_HARD_PROBE_FAILURES: frozenset[str] = frozenset({"timeout_or_pool", "source_unavailable", "source_error", "invalid_payload"})
_CandidateTuple = tuple[int, str, str, str, str, int, float, float, float]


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
    effective_max_age_s: float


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
    base_ts: float, t0_mono: float, has_fixed_now: bool, total_budget_s: float,
    per_probe_timeout_s: float, effective_max_age_s: float, clf_cfg: ClassifierConfig | None,
) -> tuple[dict[str, ProbeVerdict], list[str]]:
    verdicts: dict[str, ProbeVerdict] = {}
    deadline = time.monotonic() + max(0.05, float(total_budget_s))
    origins = clf_cfg.approved_origins if clf_cfg is not None else APPROVED_DEFAULT_ORIGINS
    max_bytes = clf_cfg.max_bytes if (clf_cfg is not None and clf_cfg.max_bytes is not None) else 8192
    exp_host_id = clf_cfg.expected_local_host_id if clf_cfg is not None else None
    cfg_timeout = clf_cfg.timeout_s if (clf_cfg is not None and clf_cfg.timeout_s is not None) else per_probe_timeout_s
    for addr in targets:
        approved_pre = codex_host.resolve_approved_host_source(layout)
        if approved_pre is None:
            return verdicts, ["no_authoritative_host_source"]
        if approved_pre is not source:
            return verdicts, ["host_source_conflict"]
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            return verdicts, ["host_source_probe_failed"]
        now_fn = lambda: _now_for_commit(base_ts, t0_mono, has_fixed_now)  # noqa: E731
        eff_to = min(float(per_probe_timeout_s), float(cfg_timeout), rem)
        eff_cfg = ClassifierConfig(eff_to, effective_max_age_s, max_bytes, origins, exp_host_id)
        v = codex_host._probe_with_config(layout, addr, source=source, cfg=eff_cfg, now_fn=now_fn, runner=None)
        approved_post = codex_host.resolve_approved_host_source(layout)
        if approved_post is None:
            return verdicts, ["no_authoritative_host_source"]
        if approved_post is not source:
            return verdicts, ["host_source_conflict"]
        verdicts[addr] = v
        if v.failure in _HARD_PROBE_FAILURES:
            return verdicts, ["host_source_probe_failed"]
    return verdicts, []


def _adapter_ready_for_route(layout: StorageLayout, route: str, adapters: Mapping[str, Any] | None) -> bool:
    return inspect_route_capability(layout, route).authorized_submitter_ready if adapters is None else resolve_adapter_capabilities(route, adapters.get(route)).authorized_submitter_ready


def _read_route_and_candidates(
    conn: sqlite3.Connection, route: str,
) -> tuple[tuple[str, float] | None, list[dict[str, Any]], dict[int, _CandidateTuple]]:
    prior_route_state: tuple[str, float] | None = None
    if _table_exists(conn, "routes"):
        rrow = conn.execute("SELECT mode, updated_at FROM routes WHERE route = ?", (route,)).fetchone()
        if rrow is not None:
            prior_route_state = (str(rrow[0]), parse_sqlite_float(rrow[1]))
    candidate_rows: list[dict[str, Any]] = []
    prior_candidates: dict[int, _CandidateTuple] = {}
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
            rid, own_ver = parse_sqlite_int(row["id"]), parse_sqlite_int(row["ownership_version"])
            rstate, rreason, rrec, rmid = str(row["state"]), str(row["outcome_reason"]), str(row["recipient"]), str(row["message_id"])
            attempts = parse_sqlite_int(row["attempts"])
            persisted_at = parse_sqlite_float(row["persisted_at"])
            created_at = parse_sqlite_float(row["created_at_epoch"])
            expires_at = parse_sqlite_float(row["expires_at_epoch"])
            candidate_rows.append({
                "id": rid, "message_id": rmid, "recipient": rrec, "state": rstate,
                "outcome_reason": rreason, "attempts": attempts, "persisted_at": persisted_at,
                "created_at_epoch": created_at, "expires_at_epoch": expires_at, "ownership_version": own_ver,
            })
            prior_candidates[rid] = (own_ver, rstate, rreason, rrec, rmid, attempts, persisted_at, created_at, expires_at)
    return prior_route_state, candidate_rows, prior_candidates


def _compute_effective_kinds(verdicts: dict[str, ProbeVerdict], ts: float, *, max_age_s: float) -> tuple[dict[str, str], bool]:
    effective: dict[str, str] = {}
    any_expired = False
    for addr, v in verdicts.items():
        if v.kind in ("local", "durable") and (v.valid_proof_epoch is None or (ts - v.valid_proof_epoch) > max_age_s):
            effective[addr], any_expired = "unknown", True
        else:
            effective[addr] = v.kind
    return effective, any_expired


def _now_for_commit(base_ts: float, t0_mono: float, has_fixed_now: bool) -> float:
    return (base_ts + max(0.0, time.monotonic() - t0_mono)) if has_fixed_now else time.time()


def _stat_id(path: Path, *, is_dir: bool = False) -> tuple[int, int] | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return None
    if is_dir and not stat.S_ISDIR(st.st_mode):
        return None
    if not is_dir and not stat.S_ISREG(st.st_mode):
        return None
    return (st.st_dev, st.st_ino)


def _verify_bus_identity(bus_root: Path, expected_bus_id: tuple[int, int] | None) -> bool:
    if expected_bus_id is None:
        return True
    return _stat_id(bus_root, is_dir=True) == expected_bus_id


def _verify_identities(canonical_db: Path, expected_db_id: tuple[int, int] | None, expected_bus_id: tuple[int, int] | None) -> bool:
    if expected_db_id is None or expected_bus_id is None:
        return False
    return _stat_id(canonical_db) == expected_db_id and _stat_id(canonical_db.parent, is_dir=True) == expected_bus_id


def _check_phase2_env(layout: StorageLayout, route: str, bus_root: Path, ctx: _Phase2Ctx) -> tuple[Any, Any]:
    # Run external/adapter callbacks FIRST, then bracket all authoritative reads with a pure lstat fence (R6-03).
    if not _adapter_ready_for_route(layout, route, ctx.adapters):
        raise _PromotionAbortedError(["no_authorized_local_submitter" if route == "codex_local" else "no_authorized_remote_submitter"])
    approved_now = codex_host.resolve_approved_host_source(layout)
    if approved_now is None:
        raise _PromotionAbortedError(["no_authoritative_host_source"])
    if approved_now is not ctx.host_source:
        raise _PromotionAbortedError(["host_source_conflict"])
    notify_p, pol_p = layout.config_dir / "notify.json", layout.config_dir / "codex-policy.json"
    reg_paths = (bus_root / "peers.json", bus_root / "session-policy.json", bus_root / "session-revocations.json")
    wake_p = bus_root / "wake-dispatch.json"
    s_notify, s_pol, s_wake = lstat_file_sig(notify_p), lstat_file_sig(pol_p), lstat_file_sig(wake_p)
    s_reg = tuple(lstat_file_sig(p) for p in reg_paths)
    if not inspect_notify_canonical_context(layout):
        raise _PromotionAbortedError(["non_canonical_bus_db"])
    pol_blockers, env_after, pol_digest_after = _check_policy_consistency(layout, explicit_policy=ctx.explicit_policy, explicit_policy_valid=ctx.explicit_policy_valid)
    if pol_blockers:
        raise _PromotionAbortedError(pol_blockers)
    if env_after != ctx.env_before or pol_digest_after != ctx.policy_digest_before:
        raise _PromotionAbortedError(["codex_policy_changed"])
    reg_after = load_registry_snapshot(bus_root)
    if reg_after.corrupt or reg_after.digest != ctx.reg_before_digest:
        raise _PromotionAbortedError(["registry_corrupt" if reg_after.corrupt else "registry_changed"])
    wake_after = snapshot_wake_dispatch_state(wake_p)
    if wake_after.corrupt or wake_after.digest != ctx.wake_before_digest:
        raise _PromotionAbortedError(["wake_state_corrupt" if wake_after.corrupt else "wake_state_changed"])
    if codex_host.resolve_approved_host_source(layout) is not ctx.host_source:
        raise _PromotionAbortedError(["host_source_conflict"])
    if lstat_file_sig(notify_p) != s_notify:
        raise _PromotionAbortedError(["non_canonical_bus_db"])
    if lstat_file_sig(pol_p) != s_pol:
        raise _PromotionAbortedError(["codex_policy_changed"])
    if tuple(lstat_file_sig(p) for p in reg_paths) != s_reg:
        raise _PromotionAbortedError(["registry_changed"])
    if lstat_file_sig(wake_p) != s_wake:
        raise _PromotionAbortedError(["wake_state_changed"])
    return reg_after, wake_after


def _check_proofs_fresh(route: str, verdicts: dict[str, ProbeVerdict], reg_snap: Any, ts: float, *, max_age_s: float) -> dict[str, str]:
    effective_kinds, any_expired = _compute_effective_kinds(verdicts, ts, max_age_s=max_age_s)
    if any_expired:
        raise _PromotionAbortedError(["stale_host_proof"])
    if route == "codex_local" and not any(effective_kinds.get(a) == "local" for a in reg_snap.active_codex_peers):
        raise _PromotionAbortedError(["no_positive_local_proof"])
    return effective_kinds


def _commit_existing_db_tx(
    conn: sqlite3.Connection, lock: threading.RLock, layout: StorageLayout, route: str,
    bus_root: Path, canonical_db: Path, *, disp: Any | None,
    expected_db_identity: tuple[int, int], expected_bus_identity: tuple[int, int],
    ctx: _Phase2Ctx, verdicts: dict[str, ProbeVerdict], plan: PreparedPromotionPlan,
    base_ts: float, t0_mono: float, has_fixed_now: bool,
) -> int:
    with Tx(conn, lock, exclusive=True, require_locks=True):
        if disp is not None and (getattr(disp, "_closed", False) or getattr(disp, "conn", None) is not conn):
            raise _PromotionAbortedError(["non_canonical_bus_db"])
        if not _verify_identities(canonical_db, expected_db_identity, expected_bus_identity):
            raise _PromotionAbortedError(["non_canonical_bus_db"])
        reg_after, wake_after = _check_phase2_env(layout, route, bus_root, ctx)
        commit_ts = _now_for_commit(base_ts, t0_mono, has_fixed_now)
        effective_kinds = _check_proofs_fresh(route, verdicts, reg_after, commit_ts, max_age_s=ctx.effective_max_age_s)
        _modes, _gh, _rec, fresh_after, schema_corrupt = _read_db_context(conn, commit_ts, require_core_tables=True)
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
            legacy_marked, queued_fresh = apply_route_promotion_plan_tx(
                conn, route, commit_ts, bus_root=bus_root, plan=plan, verified_codex_kinds=effective_kinds,
                active_codex_peers=frozenset(reg_after.active_codex_peers),
                revoked_addresses=reg_after.revoked_addresses, wake_claimed=wake_after.claimed,
            )
        except ValueError as exc:
            raise _PromotionAbortedError(["concurrent_candidate_arrival"]) from exc

        # Execute ALL SQL writes FIRST; loop until zero SQL runs after final clock/identity/mode/proof checks (D2a, D3, N5).
        if plan.prior_route_state is not None:
            cur = conn.execute("UPDATE routes SET mode = 'active', updated_at = ? WHERE route = ? AND mode = ? AND updated_at = ?", (commit_ts, route, plan.prior_route_state[0], plan.prior_route_state[1]))
        else:
            cur = conn.execute("UPDATE routes SET mode = 'active', updated_at = ? WHERE route = ? AND mode = 'legacy'", (commit_ts, route))
        if cur.rowcount != 1:
            raise _PromotionAbortedError(["route_mode_changed"])

        while True:
            if not _verify_identities(canonical_db, expected_db_identity, expected_bus_identity):
                raise _PromotionAbortedError(["non_canonical_bus_db"])
            verify_bounded_transactions_alive()
            try:
                enforce_private_db_mode(canonical_db, expected_db_id=expected_db_identity, expected_bus_id=expected_bus_identity)
            except DbIdentityMismatchError as exc:
                raise _PromotionAbortedError(["non_canonical_bus_db"]) from exc
            except DbReadonlyAuxError as exc:
                raise _PromotionAbortedError(["db_readonly_aux_unavailable"]) from exc
            reg_final, _wake_final = _check_phase2_env(layout, route, bus_root, ctx)
            if disp is not None and (getattr(disp, "_closed", False) or getattr(disp, "conn", None) is not conn):
                raise _PromotionAbortedError(["non_canonical_bus_db"])
            if not verify_private_db_mode_and_identity(canonical_db, expected_db_identity, expected_bus_identity):
                raise _PromotionAbortedError(["non_canonical_bus_db"])
            final_ts = _now_for_commit(base_ts, t0_mono, has_fixed_now)
            _check_proofs_fresh(route, verdicts, reg_final, final_ts, max_age_s=ctx.effective_max_age_s)
            late_aged = [(rid,) for rid, min_ts, exp_ts, _m, _r in queued_fresh if exp_ts <= final_ts or (final_ts - min_ts) > plan.fresh_window_s]
            if not late_aged:
                return legacy_marked
            demoted_ids = {rid for (rid,) in late_aged}
            conn.executemany("UPDATE dispatches SET state = 'persisted', outcome_reason = 'legacy_owned', next_retry_at = NULL WHERE id = ? AND lease_owner = ''", late_aged)
            legacy_marked += len(late_aged)
            queued_fresh = [item for item in queued_fresh if item[0] not in demoted_ids]


def _promote_two_phase(
    layout: StorageLayout, route: str, db_path: Path, *,
    disp: Any | None, conn: sqlite3.Connection | None, lock: threading.RLock | None,
    expected_db_identity: tuple[int, int] | None, expected_bus_identity: tuple[int, int] | None,
    adapters: Mapping[str, Any] | None, host_source: CodexHostSource | None,
    clf_cfg: ClassifierConfig | None, explicit_policy: str | None,
    explicit_policy_valid: bool, now: float | None, extra_blockers: list[str] | None = None,
    max_probe_targets: int = 256, total_budget_s: float = 3.0, per_probe_timeout_s: float = 1.0,
) -> tuple[bool, list[str], int]:
    if route not in ("codex_local", "codex_remote"):
        return False, ["unknown_route"], 0
    canonical_db, bind_blockers = _check_canonical_binding(layout, db_path)
    if bind_blockers or canonical_db is None:
        return False, bind_blockers or ["non_canonical_bus_db"], 0
    blockers, env_before, pol_digest_before = _check_policy_consistency(layout, explicit_policy=explicit_policy, explicit_policy_valid=explicit_policy_valid)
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
    norm_age = (min(clf_cfg.max_age_s, _MAX_AGE_S) if clf_cfg.max_age_s is not None else None) if clf_cfg is not None else _MAX_AGE_S
    norm_to = clf_cfg.timeout_s if clf_cfg is not None else per_probe_timeout_s
    norm_bytes = clf_cfg.max_bytes if clf_cfg is not None else 8192
    if norm_age is None:
        blockers.append("no_positive_local_proof")
    if norm_to is None or norm_bytes is None:
        blockers.append("host_source_probe_failed")
    effective_max_age_s = norm_age if norm_age is not None else _MAX_AGE_S
    if blockers:
        return False, blockers, 0

    has_fixed_now, base_ts, t0_mono = now is not None, (time.time() if now is None else float(now)), time.monotonic()
    phase1_bus_id = _stat_id(bus_root, is_dir=True) if disp is None else expected_bus_identity
    phase1_db_id = _stat_id(canonical_db) if disp is None else expected_db_identity
    try:
        if disp is not None:
            assert conn is not None and lock is not None
            disp_conn: sqlite3.Connection = conn
            with lock:
                if getattr(disp, "_closed", False) or getattr(disp, "conn", None) is not disp_conn:
                    return False, ["non_canonical_bus_db"], 0
                _m, _gh, _rec, fresh_db_addrs, schema_corrupt = _read_db_context(disp_conn, base_ts, require_core_tables=True)
                if schema_corrupt:
                    return False, ["db_schema_corrupt"], 0
                prior_route_state, candidate_rows, _pc = _read_route_and_candidates(disp_conn, route)
        else:
            try:
                _dst = os.lstat(canonical_db)
                has_existing_db = stat.S_ISREG(_dst.st_mode) and _dst.st_size > 0
            except OSError:
                has_existing_db = False
            with closing(open_readonly_sqlite_no_aux(canonical_db)) as ro_conn:
                ro_conn.execute("BEGIN")
                _m, _gh, _rec, fresh_db_addrs, schema_corrupt = _read_db_context(ro_conn, base_ts, require_core_tables=has_existing_db)
                if schema_corrupt:
                    return False, ["db_schema_corrupt"], 0
                prior_route_state, candidate_rows, _pc = _read_route_and_candidates(ro_conn, route)
    except DbBusyError:
        return False, ["db_busy"], 0
    except DbSchemaDataError:
        return False, ["db_schema_corrupt"], 0
    except DbCorruptOrInvalidError:
        return False, ["db_corrupt_or_invalid"], 0
    except DbReadonlyAuxError:
        return False, ["db_readonly_aux_unavailable"], 0
    except sqlite3.DatabaseError as exc:
        return False, [classify_sqlite_error(exc)], 0

    unique_targets = sorted(set(reg_before.active_codex_peers) | set(fresh_db_addrs))
    if len(unique_targets) > max(1, int(max_probe_targets)):
        return False, ["host_source_probe_failed"], 0
    assert host_source is not None
    verdicts, probe_blockers = _probe_targets_outside_tx(
        layout, host_source, unique_targets, base_ts=base_ts, t0_mono=t0_mono,
        has_fixed_now=has_fixed_now, total_budget_s=total_budget_s,
        per_probe_timeout_s=per_probe_timeout_s, effective_max_age_s=effective_max_age_s, clf_cfg=clf_cfg,
    )
    if probe_blockers:
        return False, probe_blockers, 0
    if route == "codex_local" and not any(verdicts.get(a) is not None and verdicts[a].kind == "local" for a in reg_before.active_codex_peers):
        return False, ["no_positive_local_proof"], 0

    plan = prepare_route_promotion_plan(bus_root, route, base_ts, prior_route_state=prior_route_state, candidate_rows=candidate_rows, wake_claimed=wake_before.claimed)
    p2_ctx = _Phase2Ctx(
        host_source=host_source, adapters=adapters, explicit_policy=explicit_policy,
        explicit_policy_valid=explicit_policy_valid, reg_before_digest=reg_before.digest,
        wake_before_digest=wake_before.digest, env_before=env_before, policy_digest_before=pol_digest_before,
        effective_max_age_s=effective_max_age_s,
    )
    if disp is not None:
        assert conn is not None and lock is not None
        if expected_db_identity is None or expected_bus_identity is None:
            return False, ["non_canonical_bus_db"], 0
        try:
            with cooperative_bus_locks(layout.state_dir, bus_root):
                legacy_marked = _commit_existing_db_tx(conn, lock, layout, route, bus_root, canonical_db, disp=disp, expected_db_identity=expected_db_identity, expected_bus_identity=expected_bus_identity, ctx=p2_ctx, verdicts=verdicts, plan=plan, base_ts=base_ts, t0_mono=t0_mono, has_fixed_now=has_fixed_now)
            return True, [], legacy_marked
        except DbBusyError:
            return False, ["db_busy"], 0
        except _PromotionAbortedError as exc:
            return False, exc.blockers, 0
        except DbSchemaDataError:
            return False, ["db_schema_corrupt"], 0
        except DbReadonlyAuxError:
            return False, ["db_readonly_aux_unavailable"], 0
        except sqlite3.DatabaseError as exc:
            return False, [classify_sqlite_error(exc)], 0

    if not bus_root.exists():
        ensure_private_dir(bus_root)
    try:
        with cooperative_bus_locks(layout.state_dir, bus_root):
            cur_bus_id = _stat_id(bus_root, is_dir=True)
            if cur_bus_id is None or (phase1_bus_id is not None and cur_bus_id != phase1_bus_id):
                return False, ["non_canonical_bus_db"], 0
            try:
                os.lstat(canonical_db)
                canonical_exists = True
            except FileNotFoundError:
                canonical_exists = False
            except OSError:
                return False, ["db_readonly_aux_unavailable"], 0
            if not canonical_exists:
                if phase1_db_id is not None or plan.prior_route_state is not None or plan.prior_candidates:
                    return False, ["non_canonical_bus_db"], 0
                try:
                    reg_after, _wake_after = _check_phase2_env(layout, route, bus_root, p2_ctx)
                    commit_ts = _now_for_commit(base_ts, t0_mono, has_fixed_now)
                    _check_proofs_fresh(route, verdicts, reg_after, commit_ts, max_age_s=effective_max_age_s)

                    def _init_new_db(new_conn: sqlite3.Connection) -> None:
                        with Tx(new_conn, exclusive=True, require_locks=True):
                            ensure_schema_in_tx(new_conn)
                            for rname in VALID_ROUTES:
                                new_conn.execute("INSERT OR IGNORE INTO routes(route, mode, updated_at) VALUES (?, 'legacy', ?)", (rname, commit_ts))
                            new_conn.execute("UPDATE routes SET mode = 'active', updated_at = ? WHERE route = ?", (commit_ts, route))

                    def _pre_link_guard() -> None:
                        verify_bounded_transactions_alive()
                        if not _verify_bus_identity(bus_root, cur_bus_id):
                            raise _PromotionAbortedError(["non_canonical_bus_db"])
                        reg_link, _w = _check_phase2_env(layout, route, bus_root, p2_ctx)
                        _check_proofs_fresh(route, verdicts, reg_link, _now_for_commit(base_ts, t0_mono, has_fixed_now), max_age_s=effective_max_age_s)

                    if publish_new_sqlite_atomic(bus_root, canonical_db, _init_new_db, pre_link_check=_pre_link_guard):
                        return True, [], 0
                except _PromotionAbortedError as exc:
                    return False, exc.blockers, 0
                except DbBusyError:
                    return False, ["db_busy"], 0
                except DbSchemaDataError:
                    return False, ["db_schema_corrupt"], 0
                except DbCorruptOrInvalidError:
                    return False, ["db_corrupt_or_invalid"], 0
                except DbReadonlyAuxError:
                    return False, ["db_readonly_aux_unavailable"], 0
                except sqlite3.DatabaseError as exc:
                    return False, [classify_sqlite_error(exc)], 0
            cur_db_id = _stat_id(canonical_db)
            if cur_db_id is None or (phase1_db_id is not None and cur_db_id != phase1_db_id):
                return False, ["non_canonical_bus_db"], 0
            try:
                w_conn, opened_db_id, opened_bus_id, open_valid = capture_sqlite_open_identities(canonical_db, lambda p: open_existing_sqlite_no_pragma(p, busy_timeout_ms=2500))
            except DbBusyError:
                return False, ["db_busy"], 0
            except DbSchemaDataError:
                return False, ["db_schema_corrupt"], 0
            except DbCorruptOrInvalidError:
                return False, ["db_corrupt_or_invalid"], 0
            except DbIdentityMismatchError:
                return False, ["non_canonical_bus_db"], 0
            except DbReadonlyAuxError:
                return False, ["db_readonly_aux_unavailable"], 0
            except sqlite3.DatabaseError as exc:
                return False, [classify_sqlite_error(exc)], 0
            if not open_valid or opened_db_id != cur_db_id or opened_bus_id != cur_bus_id:
                try: w_conn.close()
                except sqlite3.Error: pass
                return False, ["non_canonical_bus_db"], 0
            try:
                if not _verify_identities(canonical_db, cur_db_id, cur_bus_id):
                    return False, ["non_canonical_bus_db"], 0
                legacy_marked = _commit_existing_db_tx(w_conn, threading.RLock(), layout, route, bus_root, canonical_db, disp=None, expected_db_identity=cur_db_id, expected_bus_identity=cur_bus_id, ctx=p2_ctx, verdicts=verdicts, plan=plan, base_ts=base_ts, t0_mono=t0_mono, has_fixed_now=has_fixed_now)
                return True, [], legacy_marked
            except _PromotionAbortedError as exc:
                return False, exc.blockers, 0
            except DbSchemaDataError:
                return False, ["db_schema_corrupt"], 0
            except sqlite3.DatabaseError as exc:
                return False, [classify_sqlite_error(exc)], 0
            finally:
                try: w_conn.close()
                except sqlite3.Error: pass
    except DbBusyError:
        return False, ["db_busy"], 0


def promote_codex_route_cli(layout: StorageLayout, route: str, db_path: Path, *, now: float | None = None) -> tuple[bool, list[str], int]:
    """Promote a Codex route via CLI with zero writes when blocked."""
    return _promote_two_phase(
        layout, route, db_path, disp=None, conn=None, lock=None, expected_db_identity=None, expected_bus_identity=None,
        adapters=None, host_source=codex_host.resolve_approved_host_source(layout), clf_cfg=None,
        explicit_policy=None, explicit_policy_valid=True, now=now,
    )


def promote_codex_route_dispatcher(disp: Any, route: str, *, now: float | None = None) -> int:
    """Promote a Codex route on an open EventDispatcher with bound conn, official classifier, source, and inode."""
    with disp._lock:
        if getattr(disp, "_closed", False) or getattr(disp, "conn", None) is None:
            raise ValueError("EventDispatcher is closed")
        conn: sqlite3.Connection = disp.conn
        expected_db_id = getattr(disp, "_db_identity", None)
        expected_bus_id = getattr(disp, "_bus_root_identity", None)
        clf = disp._codex_classifier
        explicit_source: CodexHostSource | None = disp._host_source
    layout: StorageLayout = disp._layout
    bound_src, clf_cfg, bound_err = codex_host.resolve_bound_dispatcher_source(layout, clf, explicit_source)
    extra = [bound_err] if bound_err is not None else []
    if not getattr(disp, "_schema_valid_on_open", True):
        extra.append("db_schema_corrupt")
    ok, blockers, legacy_marked = _promote_two_phase(
        layout, route, disp.db_path, disp=disp, conn=conn, lock=disp._lock,
        expected_db_identity=expected_db_id, expected_bus_identity=expected_bus_id,
        adapters=disp._adapters, host_source=bound_src, clf_cfg=clf_cfg,
        explicit_policy=disp._explicit_codex_policy_arg, explicit_policy_valid=disp._codex_policy_valid,
        now=now, extra_blockers=extra,
    )
    if not ok:
        raise ValueError(f"Cannot promote {route!r} to active: {', '.join(blockers)}")
    return legacy_marked
