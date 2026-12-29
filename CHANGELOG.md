# Fulcrum 0.4.5

- Add privacy-safe, side-effect-free Codex readiness telemetry (`src/fulcrum/codex_sqlite.py`, `src/fulcrum/codex_context.py`, `src/fulcrum/codex_readiness.py`, `CodexClassifierTelemetry` in `src/fulcrum/codex_host.py`, shared CLI resolution rejecting relative separator paths in `src/fulcrum/codex_queue.py`, and route-bound `AdapterCapabilities` with closed-enum matrix sanitization in `src/fulcrum/events_adapters.py`) exposed through `fulcrum events readiness`, `fulcrum events routes`, and `fulcrum events dispatch-metrics` with metadata-only `lstat` secret checks, lock-safe bounded reads avoiding parent POSIX `fcntl` lock loss on hardlinks or aliases, isolated Python 3.10+ child-process `dir_fd`-pinned read-only SQLite snapshots (up to `64 MiB`, returning `db_readonly_aux_unavailable` above cap, zero `-wal`/`-shm` creation even under directory swaps, zero `immutable=1`), Unicode surrogate rejection, full-table SQLite column/type validation, finite derived JSON metrics (`allow_nan=False`), and exit `1` diagnostics distinguishing `db_busy`, `db_corrupt_or_invalid`, `db_schema_corrupt`, and `db_readonly_aux_unavailable`.
- Enforce mandatory fail-closed promotion verification on both `fulcrum events set-mode codex_local|codex_remote active` and `EventDispatcher.set_route_mode` via two-phase lock-free probing and reconciliation planning outside `BEGIN EXCLUSIVE` (`src/fulcrum/codex_promotion.py`, `src/fulcrum/codex_cutover.py`), coordinated commits under monotonic-bounded `bounded_transaction` directory locks (`db_busy` on timeout), exclusive hard-link DB publication with pre-link revalidation and `mode=rw` existing-DB opening (never creating empty files or unlinking shared targets; Phase-2 writes may map transient `-wal`/`-shm` while preserving main DB hash on rollback), official `_BoundCodexClassifier` verification with captured approved source and `min(60s, max_age_s)` proof expiry, full 9-tuple candidate drift checks, unified `pre_link_check` and post-reconciliation guards across Codex and non-Codex routes (including rejecting reserved `_invalid_notify_config` in `notify.json`, without blocking `revert` or downgrades), strict pre-commit `0600` permission enforcement across CLI and dispatcher, and zero SQL statements after the final identity/mode/proof/clock check before `COMMIT`.
- Preserve `resolve_approved_host_source(layout) -> None` and `CodexRemoteAdapter` `pull-only` behavior (`submitter=None`) with zero schema migrations or new daemons.

# Fulcrum 0.4.4

- Integrate fail-closed Codex host metadata classification (`fulcrum.codex_host.build_codex_classifier`) across broker, event worker, and notifier with explicit policy selection (`transition_observe` default preserving legacy/observe local wakes without labeling `unknown` as `local`, vs `strict` via `FULCRUM_CODEX_POLICY` or `codex-policy.json`).
- Unify persistent `(message_id, recipient, event_type='wake')` ownership across `WakeQueue`, `EventDispatcher`, and initial signed `bus.v1` `fulcrum-notify` wakes (`codex_ownership.py`, `codex_cutover.py`), enforcing atomic conflict resolution on persistence, canonical `bus-v1/dispatch.sqlite3` validation, recursive duplicate-key rejection and digest binding on `wake-dispatch.json`, pre-increment `attempts` capping, fresh unowned promotion reconciliation, and pre-effect expiry/revocation/state revalidation.
- Extract dispatch metrics aggregation into `src/fulcrum/events_metrics.py` so every touched module stays below 600 lines and resolve optional `cryptography` typing cleanly in `src/fulcrum/broker.py`.

# Fulcrum 0.4.3

- Expose `unconfirmed_accepted_count` in `query_metrics_snapshot()`, `EventDispatcher.metrics_snapshot()`, and `fulcrum events dispatch-metrics` (`src/fulcrum/events_store.py`, `tests/test_v043_unconfirmed_metrics.py`) to count unexpired `adapter_accepted` rows older than `120s` within a consistent read-only SQLite snapshot.

# Fulcrum 0.4.2

- Expose `expired_in_observe` and `expired_in_legacy` TTL-expired pending queue counters in `EventDispatcher.metrics_snapshot()` and `fulcrum events dispatch-metrics` (`src/fulcrum/events_store.py`, `tests/test_v030_events.py`) to distinguish live `backlog_count` from expired non-active rows.

# Fulcrum 0.4.1

- Add bounded idle recovery skip caches in `WakeQueue.recover()` (`src/fulcrum/wake.py`, `src/fulcrum/bus.py`) and `recover_signed_inbox()` (`src/fulcrum/broker_events.py`, `src/fulcrum/events_worker.py`) to avoid repeated inbox reads and Ed25519 verification when nothing has changed.
- Invalidate cache entries on inbox entry `(mtime_ns, ctime_ns, size, ino)` changes, `peers_digest` changes, and external ACK receipt changes, backed by a 5-minute safety rescan (`tests/test_h026_cpu_cache.py`).

# Fulcrum 0.4.0

- Add optional, off-by-default out-of-process local triage (`fulcrum.triage`, `fulcrum.triage_arc`, and `fulcrum.triage_worker`) with `off`, `observe`, and opt-in `suggest` modes, automatic fail-closed circuit breaking, zero bus delivery or revocation authority, and zero persistence of message text or embeddings.
- Support deterministic zero-model rules (`rules-v1`) alongside loopback-only OpenAI-compatible embedding/reranking (`arc-qwen-v1`) isolated from `fulcrum-broker` over `AF_UNIX` (`triage-feed.sock` and `triage-ctl.sock`).
- Add `fulcrum-triage` service CLI (`contrib/systemd/fulcrum-triage.service`) and `fulcrum triage status|set-mode|suggestions` controls for hot-disabling without restarting the broker.

# Fulcrum 0.3.0

- Add SQLite WAL event-driven dispatch engine (`fulcrum.events`, `fulcrum.events_store`, `fulcrum.events_adapters`, and `fulcrum.broker_events`) with persist-before-signal guarantees, seven explicit lifecycle states, atomic per-route leases, FIFO conversation ordering, round-robin fairness, and zero-blind-resend `uncertain` reconciliation.
- Wire `Router`, `WakeQueue`, `fulcrum-notify`, and the out-of-process `fulcrum-events` worker (`contrib/systemd/fulcrum-events.service`) for zero-overlap per-route cutover (`legacy`, `observe`, and `active`), Stripe-style `X-Fulcrum-Signature` (`t=<unix>,v1=<hmac>`) Grok micro-batches, and signed inbox reconciliation.
- Support `--limit` and `--after` cursor pagination in `fulcrum-bus read` while preserving `v0.2.x` signed envelope and receipt formats.
- Add `fulcrum events dispatch-metrics`, `routes`, `set-mode`, and `revert` commands for read-only telemetry and per-route rollback.

# Fulcrum 0.2.1

- Preserve signed `bus.v1` envelopes and historical acknowledgments during `fulcrum heal` while reporting planned unsigned inbox pruning in `--dry-run`.
- Enforce a strict monotonic external signing deadline in Mewie, collect external signatures outside the broker and inbox locks, and revalidate peers and state before committing.
- Harden `fulcrum-notify` against malformed envelope timestamps, mismatched `message_id` filenames, interrupted revocations, XDG/config path overrides, and first-cycle or `--retry` locking races.
- Reject empty or malformed `ack` IDs, validate non-object `SessionStart` inputs, isolate `WakeQueue.recover()` failures per peer, align broker process detection with Node-hosted Codex, double-fork scope lock watchdogs, and harden `client.c`, `trace.py`, `sidecar_gate.py`, and core-only wheel CLI errors.
- Bound MCP `stdio` header lines (`8 KiB`) and frame bodies (`16 MiB`), detect truncated EOF frames, preserve framed `-32700` parse errors, and configure `[tool.ruff]` (`py310`) checks.

# Fulcrum 0.2.0

- Resolve handoffs by ID or topic across the CLI and MCP. Ambiguous requests return choices.
- Add an optional Linux broker with Ed25519 signatures, direct replies, signed receipts, revocation, delivery tracing and bounded retries.
- Support Codex and Antigravity session enrollment and previously paired Grok Bot conversations.
- Add the opt-in Mewie adapter for a separate MuseGadget account, with a restricted socket and local signing.

## Transport limits

| Client | Delivery and wake behavior |
| --- | --- |
| Codex local | Queue acceptance is distinct from a started turn. |
| Codex remote | No automatic routing to a durable host. |
| Antigravity desktop | Requires the configured local notification adapter. |
| Antigravity CLI | Enrollment works. No CLI wake adapter is bundled. |
| Grok Bot | Requires binding and a configured webhook for notification. Automatic startup is unverified. |
| Mewie | Reads when called. No automatic wake. |

Broadcasts queue silently. Use signed receipts to confirm handling. The broker assumes cooperative local processes. See the [session bus](docs/session-bus.md) and [Mewie](docs/mewie.md) guides for installation and trust boundaries.
