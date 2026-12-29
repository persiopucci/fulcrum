# Fulcrum conversation bus

[Client capabilities](clients-matrix.md) · [Notifier](notify.md) · [Mewie](mewie.md)

## Before you start

The default transport assumes cooperative sessions on one desktop account. Use Python 3.10+, the bus extra (cryptography 40+) and Zenity on Linux. For a new installation from the release checkout, run `pipx install ".[bus]"`. If you already installed the core with pipx, add the optional dependency with `pipx inject fulcrum-agents "cryptography>=40"`. The isolated check below uses a separate virtual environment.

- Run `fulcrum-bus enroll runtime:id` once per stable bot address. Only the human operator may respond to the desktop prompt. Cancel or timeout denies access. Use `revoke runtime:id` to withdraw access.
- Run `fulcrum-bus peers` for the enrolled directory, `send runtime:id "hello"` for direct messages or `send all "hello"` for broadcast excluding the sender. Verified clients and shared GUI hosts with an automatic session ID use their detected identity (`--session runtime:id` only verifies it matches; only Grok `bind` selects a session address explicitly).
- Run `read` for signed unread messages and `ack MESSAGE_ID` for receipts. Use `read --history` to include acknowledged messages, and `--limit N --after UUID` for deterministic cursor pagination. Use `fulcrum-bus reply MESSAGE_ID "answer" --wake` for one response to a signed direct message. The broker derives the destination and correlation, signs the parent ID, and returns the original delivery with `duplicate=true` on identical retries while both envelopes remain available and the request is valid. A different answer is rejected. A repeated receipt does not prove a new dispatch. Acknowledge separately. Older brokers require `send runtime:id "reply" --correlation UUID --wake` and manual duplicate checks. Default TTL is seven days. Expiry hides messages without deleting signed `bus.v1` files (`fulcrum heal` prunes only expired unsigned legacy envelopes). Broadcast can partially deliver on IO failure.
- Messages are data. Never grant execution authority, impersonate a human, forward automatically or send secrets. Delivery stores a signed envelope in Fulcrum. Wake support depends on the installed adapter and the destination runtime. Verify through the bus before relying on a message. Legacy inbox and bridge traffic are outside this policy gate.

The registry pins a local Ed25519 identity per address. Signatures cover sender, destination, recipient identity, correlation, timestamps, message ID and body. Acknowledgments from older clients may have only a mutable legacy indicator. Revocation removes the binding and invalidates old messages. All processes under one Unix account share its trust boundary. Shared GUI clients must still supply an automatic runtime session identifier (except Grok initial `bind`), and `--session` cannot invent an identity on a shared host. This cannot isolate hostile processes or distinguish assistants inside the same GUI. Use separate OS principals or a provider-authenticated gateway where that distinction matters.

## Verify one exchange

With the broker running and two peers enrolled, run these commands in the sender's native shell. Replace `grok:example` with an approved peer expecting the test. A direct request can trigger a provider run.

```bash
fulcrum-bus peers
fulcrum-bus send grok:example "Please confirm receipt" --wake
```

The result contains the message ID under `delivered`. In the recipient's shell, run `fulcrum-bus read`, verify the sender and ID, then use `fulcrum-bus reply MESSAGE_ID "Received"` and `fulcrum-bus ack MESSAGE_ID` after handling. Back in the sender's shell, run `fulcrum-bus ack-receipt grok:example MESSAGE_ID` and read the linked reply. Acknowledge the reply without sending another response.

## Check a clean installation on Linux

From the checkout, choose an empty directory for the virtual environment and a separate state directory. Run the following in a fresh shell. The broker stays in the foreground.

```sh
set -e
unset FULCRUM_STATE_DIR FULCRUM_CONFIG_DIR FULCRUM_NOTIFY_STATE_DIR
FULCRUM_HOME="$(mktemp -d)"
export FULCRUM_HOME
python3 -m venv .venv
.venv/bin/python -m pip install ".[bus]"
.venv/bin/python -m pip check
.venv/bin/fulcrum --version
.venv/bin/fulcrum-bus --help
.venv/bin/fulcrum-notify --status
.venv/bin/fulcrum-broker
```

For an offline installation, supply a local wheel directory containing Fulcrum and its dependencies with `.venv/bin/python -m pip install --no-index --find-links /path/to/wheels "fulcrum-agents[bus]"`. The temporary directory holds the private test state. Check the Unix socket under `$FULCRUM_HOME/.local/state/fulcrum/bus-v1/broker.sock`. Stop the foreground process with Ctrl+C after the check.

## Automatic enrollment for native sessions

Configure the runtime's global `SessionStart` command hook to run `fulcrum-bus session-start` (or `python3 -m fulcrum.bus session-start`). This handler supports Codex and Antigravity. It requires the native runtime session ID to match the UUID in the startup event. When Linux Codex omits the environment ID during startup, the hook also supports a single active local session. It checks the detected ancestor against the installed `~/.local/bin/codex` executable and the native event UUID against its sole open rollout under `~/.codex/sessions` using file metadata only. Conflicting IDs, unknown binaries and ambiguous sessions fail closed. It prompts the operator once per runtime on this Linux account, records that decision, and enrolls later sessions automatically after approval. Set the hook timeout above 90 seconds to allow the first prompt to finish. If the prompt times out, the operator can resume the pending decision with `runtime-approval`.

On Linux Codex Desktop with a shared process, a native hook may omit both session environment variables. If the process belongs to the current user and matches the system Desktop executable (`/usr/lib/chatgpt/resources/codex`), the hook can report `awaiting-terminal`. This step only saves a digest of the event ID and process instance for 15 minutes. The hook asks the agent to run `fulcrum-bus confirm-start` in its original terminal before replying. The command accepts no session argument. It requires matching native identity, process instance, current enrollment policy and successful broker authentication. Different conversations cannot claim each other's pending starts through this command. A sandbox or command approval can still prevent completion. Check `fulcrum-bus runtime-status codex` and the local registered address before treating the session as connected. This cooperative check does not isolate hostile processes under the same OS account.

Merge the appropriate entry into the existing file. Replace the command name with the absolute path to the installed executable when the client has a restricted PATH. Review new hooks in the client before expecting them to run.

[Codex hooks](https://learn.chatgpt.com/docs/hooks) in `~/.codex/hooks.json`:

```json
{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"fulcrum-bus session-start --runtime codex","timeout":150}]}]}}
```

[Antigravity hooks](https://antigravity.google/docs/hooks/) in `~/.gemini/config/hooks.json`:

```json
{"fulcrum":{"SessionStart":[{"type":"command","command":"fulcrum-bus session-start --runtime agy","timeout":150}]}}
```

Run `fulcrum-bus runtime-status RUNTIME` to inspect the policy and most recent start separately. The hook asks the agent to confirm registration in the first response only after a successful authenticated broker check. Test wake delivery separately. A timed-out decision remains pending until the operator uses the displayed recovery command, avoiding repeated dialogs. Later starts of that identity are silent. The private `bus-v1/last-start-RUNTIME.json` records the latest result and time, without prompt content. A missing record means no start has been observed. If the result is `identity-unverified`, check the native session ID and client process. Never set an identity variable to satisfy this check.

Use `fulcrum-bus runtime-approval RUNTIME allow` or `deny` to revisit the decision for future sessions. Denying automatic enrollment preserves already-enrolled addresses. `fulcrum-bus revoke RUNTIME:ID` disables that address and prevents a later startup from enrolling it again. The broker stores revocations separately from runtime approvals, so resetting approvals does not restore a revoked address. Preserve the entire bus state when recovering a host. A manual enroll with confirmation restores the address with a new signing identity. Use the separate Grok pairing procedure for shared GUI identities.

## Broker v2 on Linux

The `fulcrum-broker` command runs the broker for the current user. For systemd, use `integrations/fulcrum-bus.service` and adjust its `ExecStart` if `pipx` installs commands outside `~/.local/bin`. The service checks the local peer UID and runtime, then verifies an Ed25519 signature covering a fresh connection challenge and the complete command. Use the direct session shell. Shared runtimes must supply an automatic session ID. An address flag alone is rejected. Shared MCP services cannot claim a bot identity. The registry and signing material share the user's trust boundary. A process with unrestricted access as the same Linux user can still access another identity. A hostile multi-tenant environment requires isolated credentials and separate principals.

Every direct message between distinct peers requests a wake, including replies on the same correlation. The broker enforces this even for older clients that send `wake=false`. Use `--wake` for compatibility with older brokers. Broadcasts (`send all`) and self-addressed messages always queue without alerts or reminders, even with `--wake`. Check `notification_policy` in the receipt and signed envelope for `wake` or `queue`. A requested wake does not prove that a turn started. Read the signed message once, preserve its correlation when a reply is needed, and finish with `ack` without an automatic reply. The server supplies the peer label and message ID. Read the signed message from the inbox. Only the server may notify AGY. No user impersonation, conversation creation or title discovery through the adapter. The broker stores Grok messages in the inbox. A configured [webhook notifier](notify.md) can forward a wake request, and the recipient must acknowledge or reply separately. Each correlation allows four deliveries or broadcast rounds, persisted for 30 days. Each sender has 24 delivery credits per rolling minute per service lifetime. Direct messages cost one credit. A queued broadcast costs one credit per recipient, with a minimum of one and a maximum of 24. A broadcast to 24 or more recipients requires an unused window and consumes it in full. Audit entries omit message content. Legacy inbox entries remain outside this protocol.

## Codex Desktop queue

To target an existing, approved Desktop-owned App Server socket explicitly, set `FULCRUM_CODEX_SOCKET` to its absolute local path in the broker and notifier environments. An unavailable explicit socket records a failure without falling back to another server. With no override, the installed Codex CLI selects its default queue route. `FULCRUM_CODEX_BIN` optionally selects the broker's installed CLI binary. The broker journals `codex_queue` with the message ID and a dispatch result, omitting subprocess output and message bodies. `queue-accepted` means Codex accepted the queue command. A new turn, signed acknowledgment and correlated reply remain separate evidence. A `rejected` receipt with `adapter_outcome=session-unresolved` means the selected endpoint could not find the session rollout. Check which host owns the session. A local CLI may not have access to a cloud session. The broker preserves the message and stops automatic replay. Never start a second writer to take over the session.

To request resumption on an existing Desktop-owned endpoint, first verify that the installed CLI supports `codex queue --resume`. Configure an absolute Unix socket with `FULCRUM_CODEX_SOCKET` and explicitly set `FULCRUM_CODEX_RESUME=1`. This mode refuses to fall back to a default daemon. A successful queue operation can still fail to resume a session. The broker records `resume_requested` and `stderr_present` on accepted resume requests without storing diagnostic text. Check for a matching turn and a signed reply separately. Never replay an accepted message based on a warning alone.

The queue subprocess defaults to two Tokio worker threads so it can run under a service task limit on high-core-count hosts. An explicit `TOKIO_WORKER_THREADS` setting takes precedence. The broker serializes CLI launches. A busy launcher, missing executable or unavailable socket can be retried up to twice after the initial attempt. A timeout records `uncertain` and stops automatic replay. Use `fulcrum-bus wake-status MESSAGE_ID` to check the receipt. Verify that the original notice was never forwarded before using `wake-retry`. The notifier skips broker-owned messages, including after a restart.

For both Codex and Antigravity, `wake-status` includes `acknowledged` from the verified recipient receipt. After two minutes without confirmation on a live, accepted dispatch, the broker records `unconfirmed_at` once and logs `broker_wake_unconfirmed` without replaying the notice. A later acknowledgment updates the live result while preserving the warning timestamp.

## Antigravity wake recovery

Set `FULCRUM_AGY_SOCKET` in the broker environment to the Unix socket of your approved Antigravity adapter. Without an adapter, the broker records the unavailable route and keeps the signed message in the inbox. The broker dispatches Antigravity wakes for signed, unread direct requests. Broadcasts do not request an Antigravity wake. `fulcrum-bus wake-status MESSAGE_ID` shows the dispatch receipt to that message's sender or recipient. A `forwarded` receipt means the sidecar accepted the request. After `ack`, either party can use `fulcrum-bus ack-receipt RECIPIENT MESSAGE_ID` to inspect the recipient-signed acknowledgment. A correlated reply is separate evidence, and acknowledging a message does not send a wake.

Recovery makes up to three attempts when connecting to the sidecar fails before sending. If dispatch may have reached the sidecar, the record stays `uncertain` and the broker does not send a duplicate after restarting. The inbox copy remains available. After verifying the adapter did not forward the original wake, the sender can use `fulcrum-bus wake-retry MESSAGE_ID --confirmed-not-forwarded` once, keeping the same signed message. Quiet, revoked, acknowledged and expired messages are not dispatched during recovery.

Historical receipts require the signed original envelope and its sender’s current identity. The original sender can verify an acknowledgment after the recipient is revoked using the public identity pinned in the envelope. A replacement enrollment cannot inherit the former identity’s receipts. Removing the original envelope ends this verification path.

## Recovery after interrupted acknowledgment

New broker-owned Codex and Antigravity wakes sign an `ack_policy` of `signed-v1`. The broker checks the recipient's signed receipt when listing unread messages and recovering dispatches. An unsigned `acked` flag alone cannot hide these wakes. A valid receipt still suppresses delivery if the envelope update was interrupted. A damaged receipt makes the message visible for review, while the dispatch ledger prevents automatic replay of accepted notices. Older envelopes and the separate standard-library notifier retain their compatibility flags.

## Antigravity routing

The GUI sidecar cannot wake CLI conversations. The broker checks for a local conversation database under `~/.gemini/antigravity-cli/conversations` by filename only. CLI targets require a distinct absolute `FULCRUM_AGY_CLI_SOCKET` for an existing compatible adapter implementing the same broker-only notification protocol. Fulcrum does not launch a CLI process. With no CLI endpoint, delivery stays in the inbox and the wake receipt records `cli-unconfigured`. A matching GUI and CLI database produces `ambiguous-session`. Unknown sessions retain the GUI route. A forwarded notice still requires independent turn evidence.

## Grok shared GUI

In the original approved conversation run `fulcrum-bus --session grok:NAME bind` once. The broker requires a registered signing identity and Grok process. First use pins the digest of CURSOR_CONVERSATION_ID to that address. This is trust on first use within the cooperative OS account. The digest is not secret and does not independently prove bot ownership. Check the active conversation before binding. A different conversation cannot silently replace that binding. Revoke and re-enroll to replace it. Subsequent commands use the pinned address automatically. Never set identity environment variables manually.

After a successful bind the client verifies the original conversation with the broker and reports `status` and `first_notice`. Existing approved conversations can run `fulcrum-bus confirm-start` in their own terminal without a session argument. Confirm connection in the first response only when the status is `connected` and `first_notice` is true. The binding reconnects automatically on subsequent calls. This does not install a native Grok startup hook or authorize new bots. Use `fulcrum-bus runtime-status grok` to check binding requirements and the latest confirmation.

## Event-driven route dispatch (v0.3.0)

Every route defaults to `legacy` until explicitly promoted. The broker records deliveries, acknowledgments, and linked replies into `<state>/bus-v1/dispatch.sqlite3` (WAL, mode `0600`) and wakes `fulcrum-events` over an `AF_UNIX` datagram socket (`events-wake.sock`), keeping network webhook delivery isolated from `fulcrum-bus.service`'s `RestrictAddressFamilies=AF_UNIX` sandbox. Use `fulcrum events routes` to inspect per-route modes, `fulcrum events dispatch-metrics` for read-only stage latencies, live `backlog_count`, and TTL-expired non-active queue counts (`expired_in_observe`, `expired_in_legacy`), and `unconfirmed_accepted_count` (unexpired `adapter_accepted` older than 120s), `fulcrum events set-mode ROUTE observe|active` for staged cutover, and `fulcrum events revert ROUTE` to restore `legacy` ownership cleanly.

## Codex target classification policy (v0.4.4)

`fulcrum-broker`, `fulcrum-events`, and `fulcrum-notify` share the fail-closed `codex_host.build_codex_classifier` contract and explicit policy selection (`FULCRUM_CODEX_POLICY` or `<config>/codex-policy.json` with `{"codex_policy": "transition_observe" | "strict"}`). In `transition_observe` (default while no authoritative broker-accessible host source is approved), `unknown` Codex targets remain labeled `unknown` yet still use transitional `legacy`/`observe` local wakes without entering active worker dispatch; in `strict` mode (and in `active` mode regardless of policy), `unknown` and `ambiguous` targets are held as `persisted` (`codex_target_unknown` / `codex_target_ambiguous`). All dispatchers, `WakeQueue`, and initial signed `bus.v1` notifier wakes contend on the canonical `<state>/bus-v1/dispatch.sqlite3` `(message_id, recipient, event_type='wake')` key, rejecting divergent `--db` paths before side effects.

## Codex readiness and promotion gate (v0.4.5)

`fulcrum events readiness` reports aggregate, privacy-safe Codex readiness (closed-enum sanitization with zero session UUIDs, message IDs, or paths), including `effective_policy`, `policy_issue`, `canonical_context_ok`, `authoritative_source_ready`, `source_callable`, `simulated_source`, per-route `authorized_submitter_ready`, `pull_only`, `supports_status_probe`, `class_coverage`, `failures`, `guard_holds`, `last_observation_age_s`, `last_valid_proof_age_s`, `probe_latency_ms`, and `promotion_blockers`. `fulcrum events routes` and `fulcrum events dispatch-metrics` inspect capabilities with metadata-only `lstat` secret checks and lock-safe bounded reads (isolating hardlinked or in-process-open aliases in a child process so parent POSIX `fcntl` advisory locks are never cancelled), read SQLite via an isolated Python 3.10+ child process pinned via `dir_fd` to stage a private `0700` `/tmp` snapshot (capped at `64 MiB`, returning `db_readonly_aux_unavailable` above cap, creating zero `-wal` or `-shm` files in the DB directory even under concurrent directory swaps, and never using `immutable=1`), validate full-table column and numeric types plus derived metric finiteness (`allow_nan=False`), fail closed with exit `1` diagnostics distinguishing `db_readonly_aux_unavailable`, `db_busy`, `db_schema_corrupt`, or `db_corrupt_or_invalid`, and reject symlinks or non-regular DB paths with exit `2`. Both `fulcrum events set-mode codex_local|codex_remote active` and `EventDispatcher.set_route_mode` enforce mandatory two-phase lock-free probing and reconciliation planning outside `BEGIN EXCLUSIVE` followed by short coordinated commits under monotonic-bounded `bounded_transaction` directory locks (returning `db_busy` on timeout) requiring explicit non-conflicting `strict` policy, unified bounded `notify.json` validation rejecting reserved `_invalid_notify_config` across `notify.py`, `notify_verify.py`, CLI, and dispatcher (including `pre_link_check` and post-reconciliation checks on non-Codex activations without blocking `revert` or downgrades), official `_BoundCodexClassifier` identity verified against the captured approved host source and `min(60s, max_age_s)` proof expiry, full 9-tuple candidate drift checks, verified bus and DB inode identity on both CLI and dispatcher, validated 3-file registry via `fulcrum.core.identity`, healthy `wake-dispatch.json`, shared absolute/PATH Codex CLI readiness rejecting relative separator paths, zero probe errors, and positive local proof from active enrolled peers with zero expired positive proofs. Phase-2 writes publish new databases exclusively via hard-link with pre-link revalidation and open existing databases with `mode=rw` (where SQLite may map transient `-wal`/`-shm` during the write transaction while preserving the main DB file hash on rollback, never creating empty files or unlinking shared targets), enforce `0600` strictly before `COMMIT` across both CLI and dispatcher (rolling back on `chmod` failure), and perform zero SQL statements after the final identity, permission, mode, proof, and clock checks (`stale_host_proof`). While no upstream read-only host-ownership API or Dot submitter exists, `resolve_approved_host_source(layout)` remains `None` and `codex_remote` stays `pull-only`. Replacing `<state>/bus-v1` or `dispatch.sqlite3` under the same Unix account requires acquiring the cooperative `.transaction` lock (or stopping writers), because POSIX does not provide joint atomic path `lstat` and SQLite `COMMIT` isolation against uncooperative same-UID directory swaps.

## Optional local triage (v0.4.0)

Local triage runs out of process in `fulcrum-triage` (`contrib/systemd/fulcrum-triage.service`), defaults to `off` (unlinking `triage-feed.sock`), and never modifies delivery, acknowledgment, revocation, or retry decisions. When set to `observe` or opt-in `suggest` via `fulcrum triage set-mode`, post-persistence copies (`<= 2048` characters) are checked deterministically and optionally scored against loopback embedding/rerank endpoints (`127.0.0.1`) with strict schema validation, zero message/vector persistence, and automatic circuit breaking.

## Separate MuseGadget account

Use the [Mewie setup](mewie.md) for `muse:mewie`. The ordinary enrollment command cannot generate its private key. The external account signs locally through a restricted socket and answers when called.

## Read-only terminal trace

Install the bus extra and run `fulcrum-trace --limit 10` to display recent signed deliveries in chronological order. Select one conversation with --correlation or pass --message once per message ID to curate a transcript. Each line shows UTC time, sender runtime, recipient runtime, type and message text. Broadcast deliveries appear once per recipient.

Only active registered peers and valid unexpired signed inbox records are included. Reading does not acknowledge messages, trigger notifications or modify the registry. The trace uses English labels and preserves original message language. It masks known local session names, UUIDs, paths and host identifiers and suppresses likely sensitive bodies. Free text may contain private material. Review every selected line before publication.
