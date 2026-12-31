# HexCore Protocol v1 Specification (`hexcore-protocol`)

- **Status:** Accepted r5 (three cold-context audits resolved; see Appendix A; r5 corrects §7.2 field names to match v0 and §10 field order)
- **Owner:** `HexCore`
- **Consumers:** `MoiricDev/Milieu` (`milieu-bridge`, `milieu-gateway`); M5 retired in-tree `hexcore attach`, `surface-tui`, `surface-web`, `hexcore-ui`, and the interim HTTP/WebAuthn surface to `MoiricDev/Milieu` (`HexCore` daemon is UDS-only)
- **Supersedes:** the unversioned ("v0") UDS JSON-lines protocol in `adapters/surface-http/src/server.rs` (`dispatch_uds_json_line`) and the `wire` module in `crates/hexcore-ports/src/surface.rs`, as of `develop@1404c41`

The key words MUST, MUST NOT, SHOULD, and MAY are normative.

## 1. Purpose, Boundary, and Trust Model

The `HexCore` daemon is the only process that holds durable session truth, evaluates policy, calls models, and runs tool workloads. Interface processes drive and observe it through this protocol.

**Authority rule.** Only the daemon decides, records, and executes. A client may submit requests, and may resolve a parked action only by naming the exact park (`expected_seq`) and the exact digest of the arguments it approves (§7.3). No field can widen an approval beyond what it names. In particular, there is no free-text channel that grants session-wide approval.

**Trust model (owner decision, 2026-12-20).** v1 has **no passkey or WebAuthn gating**. Human approvals are bound to digest and park, but are not cryptographically attested. Every process running as the daemon's UID is trusted to approve. The protection is:

- the same-UID socket (§3);
- digest binding to the exact arguments (§8.5);
- the single-winner rule (§7.3).

Which actions park at all is decided by `PolicyGate` and the session posture, not by this protocol. As of M5, the legacy in-tree UI, TCP/HTTP, and WebAuthn crates/routes (`hexcore-ui`, `surface-tui`, `surface-web`, and HTTP/WebAuthn modules on `surface-http`) are deleted and retired to `MoiricDev/Milieu`; the `HexCore` daemon is strictly UDS-only (`hexcore-protocol` v1) (§12).

**Non-goals for v1:**

- non-loopback transport;
- encryption;
- multi-user tenancy;
- provider configuration;
- server-push subscriptions;
- concurrent sessions (§6.1);
- message-visibility changes.

## 2. Crate Contract

1. `hexcore-protocol` lives at `crates/hexcore-protocol`.
2. It is `#![no_std]` + `extern crate alloc` and `#![forbid(unsafe_code)]`, with **zero** dependencies.
3. It contains its own minimal JSON value type, parser and encoder, and its own SHA-256 (used only to recompute the §8.5 digest). The SHA-256 is tested against the FIPS 180-4 `abc` and empty-string vectors.
4. It MUST compile for `wasm32-unknown-unknown`.
5. Conversion between kernel ledger types and protocol types lives in `hexcore-ports` or `hexcore-runtime`, never in `hexcore-protocol`.

## 3. Transport

| Property | Requirement |
| --- | --- |
| Socket | Unix stream socket at `$XDG_RUNTIME_DIR/hexcore/daemon.sock`. If `XDG_RUNTIME_DIR` is unset the daemon fails with a clear error. The v0 `/tmp/hexcore-$USER` fallback is removed. |
| Directory | The daemon creates the parent directory with mode `0700`. If it already exists, the daemon verifies that it is owned by the effective UID and has no group/other permission bits, and otherwise fails. The socket is created inside this verified directory and then set to `0600`. Because the directory is already private, there is no exposure window and no `umask` change is needed. |
| Single instance | Before touching the socket, the daemon takes a non-blocking exclusive `flock` on `daemon.lock` in the same directory. If the lock is held it fails with "daemon already running". It removes a stale socket file only while holding the lock. |
| Path length | Daemon and clients reject socket paths whose byte length is ≥ 108 before `bind`/`connect`. The error names the path and its length. |
| Peer check | For each accepted connection the daemon reads `SO_PEERCRED` and closes without response if the peer UID is not the daemon's effective UID. `adapters/surface-http` changes from `#![forbid(unsafe_code)]` to `#![deny(unsafe_code)]`, with one `#[allow(unsafe_code)]` module that hand-declares `getsockopt` (no new dependency; precedent: `adapters/sandbox`). |
| Framing | UTF-8, one compact JSON object per line, `\n`-terminated. |
| Line limits | Request lines ≤ 1 MiB; response lines ≤ 8 MiB. On a request line > 1 MiB the daemon stops reading at 1 MiB + 1 byte, writes `{"ok":false,"error":{"code":"line_too_long"}}` verbatim (pre-parse transport abort, without `"v"` or `"id"`), and closes. (The v1 codec `ErrorEnvelope` type for `line_too_long` still encodes `"v":1,"id":null` per §4.1.) |
| Ordering | Persistent connection. Requests on one connection are processed strictly in order, with exactly one response line per request, written in request order. |
| Timeouts | The daemon MAY close a connection idle for ≥ 300 s. Time inside a `poll_deltas` wait is not idle. |
| Mixing | M5 removed v0 compatibility per §11, so the daemon is strictly v1-only. Unparseable JSON returns `bad_json` with `"id":null` and keeps the connection open. Any valid JSON object missing `"v"` (including on line 1) receives v1 `bad_request` (carrying the request's valid `id` or `null`) instead of latching a v0 mode. A valid JSON object with `"v"` != `1` returns `unsupported_version` with `server_major:1` and closes. |
| Detach | Closing a connection MUST NOT cancel, pause, or alter any turn. Only `abort_turn` cancels. |

## 4. Envelope and Scalars

### 4.1 Request and response

```json
{"v":1,"id":7,"op":"<op>", "...": "fields"}
{"v":1,"id":7,"ok":true, "...": "result"}
{"v":1,"id":7,"ok":false,"error":{"code":"<code>","detail":"<text>", "...": "structured fields"}}
```

- `v` is the envelope major. If it is present and not `1`, the daemon replies `unsupported_version` and closes. `hello.major` (§5) is checked the same way.
- `id` is a client-chosen integer in `0..=2^53−1`. A request with a missing, non-integral, or out-of-range `id` gets `bad_request` with `"id":null`.
- Unparseable JSON gets `bad_json` with `"id":null`, and the connection stays open.
- Decoders ignore unknown fields.
- Missing required fields, invalid syntactic/enum values, or violated conditional presence invariants produce `bad_request` at **decode time** before work-item routing or deduplication (for example: `new_turn.workflow?` outside the canonical 5 values, `compact_zone2.target_pct` outside `1..=100`, empty `switch_model.model_id`, non-canonical §7.2 `set_posture.posture`, `resolve_park.approved = true` without non-null `approved_digest` and `scope`, or `evidence_published` with `exit.signal` and `admission = checked`). v1 has **no implicit defaults**: a field is optional only where this spec marks it `?`.

### 4.2 Scalars

| Kind | Encoding |
| --- | --- |
| `u128` ids (`work_item_id`, `request_id`) | Decimal string. Encoders emit strings. Decoders reject JSON numbers (`bad_request`). |
| `u64` ids and counters (`seq`, `accepted_seq`, `turn_id`, `event_id`, `tool_call_id`, `id`) | JSON integer ≤ 2^53 − 1 |
| 32-byte digests & `stream_epoch` | Strict lowercase hex (`[0-9a-f]{64}` for 32-byte digests; `[0-9a-f]{32}` for `stream_epoch`). Encoders emit lowercase hex; decoders MUST NOT trim whitespace and MUST reject uppercase `A..=F` or non-hex characters (`bad_request`). |
| Timestamps | `*_ms` = Unix epoch milliseconds |
| Optional fields (`?`) | Omitted or `null`, treated identically |

### 4.3 Error codes (closed set)

| Code | Meaning | Structured fields |
| --- | --- | --- |
| `bad_json` | Line is not JSON | |
| `bad_request` | Missing or invalid field, op before `hello`, duplicate `hello`, mixed-mode line | |
| `unknown_op` | Op not defined in §5–§7 | |
| `unsupported_version` | Major mismatch | `server_major` |
| `line_too_long` | §3 | |
| `unknown_work_item` | No such work item | |
| `inactive_work_item` | Work item exists but is not the active session (§6.1) | `active_work_item_id` |
| `invalid_cursor` | `since_seq > head_seq` | `head_seq` |
| `stream_epoch_changed` | Cursor from an earlier daemon run (§8.1) | `stream_epoch` |
| `queue_full` | Inbox lane at capacity | `lane`, `capacity` |
| `turn_in_progress` | `new_turn` while a turn is active | |
| `no_active_turn` | `steer` with no active turn | |
| `empty_payload` | Empty `text` | |
| `not_parked` | `resolve_park` when no turn is parked, or `turn_id` mismatch | |
| `stale_park` | `expected_seq` is not the current park's `seq` | `current_park_seq?` |
| `park_expired` | Approval of a park past `expires_ms` | |
| `digest_mismatch` | `approved_digest` does not equal the park's digest | |
| `internal` | Unexpected server failure | |

`detail` is optional, JSON-escaped, and MUST NOT contain secrets or file contents. Clients branch only on `code` and structured fields.

**v0 mapping.** The v0 `SubmissionError` variants map as follows:

| v0 variant | v1 code |
| --- | --- |
| `queue_full` | `queue_full` |
| `turn_in_progress` | `turn_in_progress` |
| `no_active_turn_for_steer` | `no_active_turn` |
| `empty_payload` | `empty_payload` |
| `invalid_park_resolution` | `not_parked` |
| `Transport` | `internal` |

## 5. Handshake

The first v1 request MUST be `hello`. A second `hello` on the same connection gets `bad_request`.

```json
{"v":1,"id":1,"op":"hello","major":1,"minor":0,"client_kind":"milieu-bridge","caps":["soft_interrupt"]}
{"v":1,"id":1,"ok":true,"client_id":"c-3f9a","server_major":1,"server_minor":0,"stream_epoch":"9a41…","server_caps":["soft_interrupt"],"active_work_item_id":"1","head_seq":{"1":118}}
```

- **`client_id`:** opaque and unique among live connections. The daemon attaches it to every submission received on that connection.
- **`stream_epoch`:** 32 lowercase hex characters, random per daemon start (§8.1).
- **`head_seq`:** maps each known `work_item_id` (decimal-string key) to its head event `seq`.
- **Caps:** the daemon MUST NOT send a capability-gated event (§8.3) to a client that did not list that cap.

## 6. Query Operations

### 6.1 Session model (v1: one active session)

The daemon has exactly one **active** work item at a time.

- `session_new`, `session_switch` and `session_fork` (§7.2) change it. Their `control_applied` event carries `active_work_item_id`.
- Submissions and `poll_deltas` naming a non-active work item get `inactive_work_item`.
- `list_sessions`, `session_info` and `snapshot` work for any known work item.
- **At startup** the active work item is the one recorded as active in the session store at shutdown, or the most recently active one if none is recorded.
- **Switching while parked** is allowed. The park stays persisted on its work item, unchanged. When a client switches back, the daemon re-emits that park as a fresh `turn_parked` event (new `seq`) on the now-active item, and only then can it be resolved.

Concurrent active sessions are deferred to v1.1.

- **`list_sessions`** takes `{}` and returns `"sessions":[SessionInfo]`, sorted by `last_activity_ms` descending.
- **`session_info`** takes `{"work_item_id"}` and returns `"session":SessionInfo`.

`SessionInfo` fields:

| Field | Type |
| --- | --- |
| `work_item_id` | u128 string |
| `name` | string |
| `model_id` | string |
| `active` | bool |
| `turn_status` | `idle \| active \| parked \| sealed \| interrupted` |
| `created_ms`, `last_activity_ms` | integer |
| `parked_seq?` | `seq` of the current `turn_parked` |

### 6.2 `list_models`

Takes `{}` and returns `{"models":[{"model_id","display_name","context_window"}],"active_model_id"}`. Clients MUST NOT hard-code model identifiers.

### 6.3 `poll_deltas`

Request: `{"work_item_id","since_seq","stream_epoch","max_batch","wait_ms"?}`. The daemon evaluates these steps in order:

1. If the work item is not active, return `inactive_work_item`.
2. If `stream_epoch` differs from the daemon's, return `stream_epoch_changed`. The client must call `snapshot`.
3. Clamp `max_batch` to `1..=256` and `wait_ms` to `0..=25000`. If `wait_ms` is absent, the call does not wait.
4. If `since_seq > head_seq`, return `invalid_cursor`.
5. If event `since_seq + 1` has been evicted, return `{"kind":"snapshot_required","earliest_retained_seq","head_seq"}`.
6. Otherwise return `{"kind":"events","head_seq","events":[SequencedEvent]}` with events `seq > since_seq` in ascending order. If none are available, wait up to `wait_ms` for one.

### 6.4 `snapshot`

Request: `{"work_item_id"}`. Result:

```json
{"snapshot_seq":140,"stream_epoch":"…","work_item_id":"1","turn_status":"parked","active_head":57,
 "visible_records":[VisibleRecord],
 "in_flight":{"turn_id":12,"text":"…","reasoning":"…"},
 "parked":{ "...": "the full current turn_parked event, including seq" } }
```

- `snapshot_seq` is the head event `seq` when the snapshot was taken. Resume with `poll_deltas(since_seq = snapshot_seq)`.
- `active_head` is nullable (`u64 | null`) and is **always emitted explicitly as `null`** when absent (never omitted).
- `in_flight?` is present **if and only if** `turn_status` ∈ `active | parked`, with shape `{"turn_id","text","reasoning?"}` holding the active turn's accumulated provisional text (and optional reasoning) up to `snapshot_seq`, **after applying any `retract`** (on daemon restart while parked, if pre-park delta buffers were not persisted separately, `snapshot.in_flight` holds `{"turn_id":<parked_turn_id>,"text":""}` so the `iff` invariant remains strictly true; omitted when `turn_status` ∈ `idle | sealed | interrupted`).
- `parked?` is the complete current `turn_parked` event (§8.2), so a client resuming after eviction or restart can display the park and resolve it.
- `VisibleRecord` = `{id, seq, parent_id?, turn_id?, kind, ...}`.
  - `id` and `seq` are **ledger** identifiers, a separate namespace from event `seq`.
  - `kind` ∈ `user_message | steer_injected | assistant_message | tool_call_proposed | tool_call_settled | compaction_summary`.
  - The per-kind fields are those `encode_surface_record` emits on `develop@1404c41`, frozen by vectors.
  - Only `EventVisibility::Surface` records on the active branch are included.

## 7. Submissions

### 7.1 `submit`

Request: `{"op":"submit","submission":{"request_id","work_item_id","kind":{"type":…}}}`.

Result: `{"request_id","accepted_seq","lane"}`.

- `accepted_seq` is the per-work-item **submission** counter, a separate namespace from event `seq`.
- `lane` ∈ `immediate | steer | followup | control`.

| `kind.type` | Fields |
| --- | --- |
| `new_turn` | `text`, `workflow?` ∈ `generalist \| planning \| research \| engineering \| bounded_rsi` |
| `steer` | `text` |
| `followup` | `text` |
| `abort_turn` | `turn_id` |
| `fork_session` | `from_event` |
| `control` | `command` (§7.2) |
| `resolve_park` | §7.3 |

**Idempotency.** Only **accepted** submissions are deduplicated.

- The daemon writes `SubmissionRecorded{request_id, turn_id?, accepted_seq, lane}` (`"sub_accepted"` WAL frame) to the session WAL for **every** accepted kind, and reloads it on startup (keeping `SessionEvent::SubmissionAccepted` unchanged in `hexcore-kernel` for backward kernel WAL compatibility).
- A repeated `request_id` that was accepted returns its original result. The window is at least the last 1,024 accepted ids per work item.
- A rejected submission is not recorded, so the client may retry it with the same `request_id`.

### 7.2 `control` commands (all fields required unless marked `?`)

The command object is tagged by `"op"`, and field names are identical to v0 (`surface.rs` `encode_control_command`). Only the silent defaults are removed, and posture aliases are rejected.

| `command.op` | Fields |
| --- | --- |
| `session_new` / `session_switch` | `name` |
| `session_fork` | `name`, `from_event?` |
| `compact_zone2` | `target_pct` (1–100) |
| `switch_model` | `model_id` (non-empty) |
| `set_reasoning` | `effort` |
| `set_posture` | `posture` ∈ canonical posture strings (`EditPosture` wire names, e.g. `no-bars`; aliases such as `nobars` are rejected with `bad_request`), `confirmed_nobars` (bool; when `posture` is `no-bars` and this is `false`, the daemon refuses the change exactly as v0 does) |
| `set_phase` | `phase` |
| `pin_fact` | `pin_kind`, `value` |
| `undo_turn` | (none) |

### 7.3 `resolve_park`

```json
{"type":"resolve_park","turn_id":12,"expected_seq":140,"approved":true,"approved_digest":"<hex64>","scope":"once","note":null}
```

Fields: `turn_id`, `expected_seq` and `approved` are always required. When `approved = true`, non-null `approved_digest` (64 lowercase hex characters) and `scope` (`once | session_writes | session_net`) are required and validated at decode time (`bad_request`, §4.1); otherwise they are ignored. `note?` is display text only.

**Routing and dedup order.** Runtime evaluation checks `unknown_work_item` -> `inactive_work_item` -> accepted-submission dedup (§7.1, returning the cached original receipt if matched) -> steps 1–7 below under the session lock.

The daemon evaluates steps 1–7 **synchronously inside `submit`, under the session lock, before replying**. It returns the first failing check, and if all pass, changes park state atomically.

1. A turn is parked and its id equals `turn_id`. Otherwise `not_parked`.
2. `expected_seq` equals the `seq` of the current `turn_parked`. Otherwise `stale_park`.
3. If `approved = false`, reject the park and reply `ok`. No digest or expiry check applies (precedes step 4).
4. If `expires_ms` is set and has passed, return `park_expired`.
5. `approved_digest` equals the park's `approval.digest` (otherwise `digest_mismatch`). The v0 fallback that substituted the server's own digest is removed.
6. Apply `scope`:
   - `once` approves this call only;
   - `session_writes` is valid only when the parked tool is a workspace-write tool, and `session_net` only when it is a network tool. The class is derived from the tool name exactly as v0 does (`crates/hexcore-runtime/src/session/park.rs`). A mismatch gets `bad_request`.
   - A valid session scope approves this call **and** sets the matching session auto-approval flag. That is the explicit replacement for v0's free-text `note:"session"` channel.
   - Session flags are restored on restart by replaying `ParkResolved` records.
7. Write the resolution to the session WAL **before** replying `ok`.

`note?` has no effect.

Because the checks and the state change happen atomically under one lock, two clients resolving the same park get exactly one `ok`. Every other client gets `stale_park` or `not_parked`.

**Automatic expiry.** When a park with `expires_ms` expires, the daemon emits `turn_stopped{reason:"park_expired"}` and then `turn_done{stop_reason:"park_expired"}`. If background expiry reaps the park before a pending `resolve_park(approved:true)` acquires the session lock, `resolve_park` returns `not_parked`; otherwise step 4 returns `park_expired` and triggers the expiry events.

**Restart.** Parks persist across restarts. At startup the daemon re-emits a fresh `turn_parked` event (new `stream_epoch` and `seq`) for the persisted park of the **active** work item only. Parks on other work items are re-emitted when a client switches to them (§6.1). Clients use the new `seq` as `expected_seq`.

**Park reasons.** v1 daemons park only for human confirmation (`HumanConfirm`). A persisted park with any other reason (`ChildAgent`, `ExternalSignal`) is rejected at load with a startup error naming the work item.

### 7.4 Device administration ops (retired to `milieu-gateway` in M5; codecs preserved)

- Wire codecs preserved in `hexcore-protocol` (`crates/hexcore-protocol/vectors/codec/device_admin.json`) for §11 compatibility:
  - `mint_pair` `{}` <-> `{"code","expires_ms"}`;
  - `list_devices` `{}` <-> `{"devices":[{"subject","label"}]}` (strictly `"subject"` and `"label"`);
  - `revoke_device` `{"subject"}` <-> `{"revoked":bool}`.
- **M5 server retirement:** Once HTTP pairing moved to `MoiricDev/Milieu` (`milieu-gateway`) and HTTP/pairing state was deleted from `HexCore`, daemon-side `mint_pair`, `list_devices`, and `revoke_device` handlers are retired; the UDS daemon returns `unknown_op` with detail citing retirement to `milieu-gateway`.

## 8. Events

### 8.1 Envelope and sequence numbers

`SequencedEvent` = `{"seq","work_item_id","type":"<tag>", ...payload}`.

- Within one `stream_epoch`, `seq` is strictly increasing per work item and contiguous from the first retained event to `head_seq`. All clients receive the same events in the same order. The only per-client substitution is the capability placeholder in §8.3.
- The ring lives in memory. A restart starts a new `stream_epoch` and MAY restart `seq` at 1.
- Delivery is at-least-once, so clients deduplicate by `(stream_epoch, seq)`.

### 8.2 Event types

**Unchanged from v0** (same fields): `turn_started`, `reasoning_delta`, `text_delta`, `tool_progress`, `workflow_progress`, `backpressure_notice`.

**Removed for v1 connections:** `turn_finished`, replaced by `turn_done`.

**Changed or new:**

| Type | Fields | Rule |
| --- | --- | --- |
| `control_applied` | v0 fields + `active_work_item_id` (placed after `reasoning_effort?`) | |
| `tool_call_card` | v0 fields + `truncated?: {"spilled_ref","omitted_bytes"}` | `spilled_ref` is an opaque daemon handle, never a host path |
| `runtime_telemetry` | v0 fields; `turn_cost_uusd?` | Omitted when pricing is unknown; never `0` for unknown |
| `turn_parked` | `turn_id`, `reason_summary`, `expires_ms?`, `approval` (required) | `approval` = `{"tool_name","rule_id","canonical_args_json","confirm_prompt","target_path?","unified_diff?","command_preview?","digest"}`. Replaces v0's top-level `prompt_digest` and optional `approval`. |
| `evidence_published` | v0 fields + `admission` + `exit?` | `admission` ∈ `checked \| assumed \| trusted_from_cache \| external`. `exit` = `{"code":i32}` or `{"signal":i32}`. A signal death MUST NOT have `admission = checked`. |
| `retract` | `turn_id`, `to_seq` | Withdraws `text_delta`/`reasoning_delta` of `turn_id` with `seq > to_seq` |
| `turn_stopped` | `turn_id`, `reason` ∈ `aborted \| error \| budget \| shutdown \| park_expired` | Emitted immediately before `turn_done` **if and only if** `stop_reason` ∈ `aborted \| error \| budget \| shutdown \| park_expired`, with `reason` equal to `stop_reason`. It is not emitted for `completed` or `park_rejected`. |
| `turn_done` | `turn_id`, `success`, `stop_reason` ∈ `completed \| aborted \| error \| budget \| shutdown \| park_rejected \| park_expired`, `pending_soft_interrupts` (u32), `status` ∈ `sealed \| interrupted` | Exactly once per `turn_started`. `success == true` iff `stop_reason == completed`. `status` is `sealed` for `completed \| park_rejected` and `interrupted` for `aborted \| error \| budget \| shutdown \| park_expired`. `pending_soft_interrupts` counts steers that arrived after the turn's cutoff and will apply to the next turn. |
| `soft_interrupt` | `source` ∈ `user_steer \| file_activity \| budget`, `client_id?`, `note` | Capability `soft_interrupt` |
| `latent_memory` | `gdn_state_bytes` (u64), `hola_active_slots` (u32), `hlpt_shared_kv_bytes` (u64), `loop_dedup_pruned_tokens` (u64), `engram_hit_bps` (u16 `<= 10000`), `conformal_wealth_q16` (u64), `ville_alarm` (bool), `loop_kl_shift_q16?` (`u32 \| null`), `council_jsd_q16?` (`u32 \| null`) | Integer-only latent memory and Gate-0 conformal / Lag-1 loop-shift telemetry (`CAP_LATENT_MEMORY = "latent_memory"`). |

### 8.3 Capability gating

`soft_interrupt` is the only gated event in v1. For a client that did not list it, the daemon sends `{"seq","work_item_id","type":"gated"}` in its place, so that `seq` stays contiguous. `retract` is mandatory and every v1 client MUST apply it.

### 8.4 Provisional text

`text_delta` and `reasoning_delta` are provisional until the turn's `turn_done`. Clients SHOULD render them as provisional, MUST apply `retract`, and resume active text from `snapshot.in_flight`.

### 8.5 Approval digest

`approval.digest` is the kernel's existing confirm digest. `approved_digest` is checked against it (`crates/hexcore-kernel/src/step.rs`), and it is computed by `compute_confirm_prompt_digest` (`crates/hexcore-runtime/src/session/park.rs`):

```text
SHA-256( "hexcore.confirm.v1" 0x00 rule_id 0x00 tool_name 0x00 canonical_args_json 0x00 confirm_prompt )
```

- The inputs are byte-exact UTF-8.
- `canonical_args_json` is the model's argument string exactly as the daemon will execute it. It is **not** re-canonicalized JSON, and clients MUST NOT re-canonicalize it.
- `target_path`, `unified_diff` and `command_preview` are display-only and outside the digest. A client recomputes the digest from the four inputs to confirm that what it shows matches what it approves.

## 9. Security Properties

1. Same-UID peer check, private `0700` directory, `0600` socket, single-instance lock, no `/tmp` fallback (§3).
2. No event carries credentials, environment values, or secrets.
3. Approvals commit to the exact arguments (§8.5) and the current park (§7.3). There is no server-side digest fallback and no hidden session-approval channel.
4. Exactly one resolution wins (§7.3).
5. Detach never cancels (§3).
6. v1 does not defend against a malicious process running as the daemon's UID. That process can already read and write HexCore's state files. This is accepted by owner decision (§1).

## 10. Conformance

1. **Codec vectors** live in `crates/hexcore-protocol/vectors/codec/*.json` as `{"cases":[{"name","json","expect":"roundtrip"|"reject","error_code?","canonical?"}]}`.
   - `roundtrip` means `encode(decode(json))` equals `canonical`, or equals `json` when `canonical` is absent, byte for byte.
   - Cases with unknown fields supply `canonical`.
   - **Encoder output format is normative and defined by the vectors:**
     - object keys appear in the order shown in the vectors;
     - no whitespace;
     - integers are plain decimal;
     - strings are escaped exactly as `hexcore_kernel::json::push_json_escaped` does today (`\"`, `\\`, `\n`, `\r`, `\t`, other U+0000–U+001F as lowercase `\u00xx`, everything else raw);
     - optional fields that are absent are omitted, not written as `null`.
     - For fields carried over unchanged from v0, key order follows the v0 encoders on `develop@1404c41`.
2. **Scenario tests** live in `vectors/scenarios/*.json`. They run against the **real daemon** built with the fake model adapter (`adapters/llm-fake`). Steps are directives: `connect{conn}`, `send{conn, line}`, `expect{conn, line_or_pattern}`, `close{conn}`, `restart_daemon`, `concurrent{steps}`. Required scenarios include:
   - an over-long line;
   - an op before `hello`;
   - mixed v0/v1 lines (historical M1 transition oracle in `vectors/scenarios/mixed_v0_v1_lines.json`; M5 v1-only daemon rejects all unversioned lines with `bad_request`);
   - `stream_epoch_changed` after restart;
   - two concurrent `resolve_park` (exactly one `ok`);
   - park expiry;
   - restart re-emitting `turn_parked`;
   - detach mid-turn (the turn completes);
   - single-instance refusal.
3. **Digest vectors** in `vectors/digest.json` give `rule_id`, `tool_name`, `canonical_args_json`, `confirm_prompt` and the expected hex digest, including non-ASCII and control-character cases.
4. All vector paths are **verifier** paths (`Trust-Boundary: verifier`) and are never changed in the same commit as codec or daemon code.
5. Every message kind in §5–§8 and every error code in §4.3 has at least one codec case.
6. Milieu CI replays `codec/` and `digest.json`, pinned by git revision.

## 11. Versioning and v0 Removal

- New optional fields, new gated events and new ops bump `minor`. Removals, renames, type or meaning changes, and optional→required changes bump `major` and need a new vector set.
- **v0 removal status (completed in M5):** v0 compatibility and all in-tree legacy surfaces (`hexcore attach`, `surface-tui`, `surface-web`, `hexcore-ui`, and HTTP/WebAuthn routes on `surface-http`) are deleted. Enforced by an `xtask` UDS-only and v0-marker ratchet across all `crates/` and `adapters/` verifying zero occurrences of `"submission_json"`, `"mode":` in delta batches, flat `"error":"<code>"` strings, `TcpListener`, `PairingAuth`, or `webauthn`.

## 12. Known v0 Deviations Fixed by v1

| v0 behavior (`develop@1404c41`) | Location | v1 rule |
| --- | --- | --- |
| Unbounded UDS `read_line`; 30 s read timeout | `adapters/surface-http/src/server.rs` `handle_unix_client` | §3 |
| `{e:?}` interpolated into JSON unescaped | `server.rs` `dispatch_uds_json_line` | §4.3 |
| Missing or invalid `work_item_id` defaults to `1` | `server.rs` `parse_work_item_field` | §4.1 |
| u128 ids accepted as JSON numbers | `surface.rs` `decode_u128_field` | §4.2 |
| No peer-UID check; `0700` only on new dir; `0600` after `bind`; `/tmp` fallback; live socket unlinked without lock | `server.rs` socket setup | §3 |
| Missing `ControlCommand` fields silently defaulted; posture aliases accepted | `surface.rs` `decode_control_command`; `hexcore-ports/src/containment.rs` | §7.2 |
| `resolve_park` without digest falls back to the server's digest | `crates/hexcore-runtime/src/surface_driver.rs` | §7.3 step 5 |
| Parked-state and `turn_id` checked synchronously, but digest and expiry checked asynchronously after `submit` returns | `surface.rs` `BoundedSurfaceQueue::submit`; `surface_driver.rs`; `hexcore-kernel/src/step.rs` | §7.3 fully synchronous |
| Expiry checked only on approve; no automatic expiry event | `step.rs` | §7.3 |
| `note:"session"` (any case) grants session-wide write/network approval | `crates/hexcore-runtime/src/session/park.rs` | §7.3 explicit `scope`; `note` inert |
| `turn_parked.approval` optional; digest is a separate `prompt_digest` | `surface.rs` | §8.2 |
| `turn_cost_uusd: u64` | `surface.rs` | §8.2 optional |
| Dedup lost on restart for non-`new_turn` kinds: the kernel replays `SubmissionAccepted` only for `new_turn` and reuses ledger `seq` as `accepted_seq`, while the surface queue's dedup map and `next_sub_seq` live in memory | `surface.rs`; `hexcore-kernel/src/step.rs`, `ledger.rs` | §7.1 |
| `submission_json` string; flat `kind` tags; `DeltaBatch.mode`; flat error strings | `server.rs`, `surface.rs` `wire` | see shape map below |

**v0 → v1 shape map:**

- v0 `{"op":"submit","submission_json":"<string>"}` becomes v1 `{"op":"submit","submission":{…,"kind":{"type":…}}}`.
- v0 `{"mode":…}` becomes v1 `{"kind":…}`.
- v0 `{"ok":false,"error":"queue_full","lane":…,"capacity":…}` becomes v1 `{"ok":false,"error":{"code":"queue_full","lane":…,"capacity":…}}`.

**HTTP surface (retired in M5).** The interim TCP/HTTP/SSE surface (`/api/v1/submit`, `/api/v1/events`, pairing, and WebAuthn routes) has been deleted from `HexCore` and replaced by `MoiricDev/Milieu` (`milieu-gateway`). The `HexCore` daemon serves strictly same-UID UDS (`hexcore-protocol` v1).

## 13. Kernel and Runtime Changes Required

1. Park state records its `turn_parked` event `seq`. `resolve_park` validation (§7.3 steps 1–7) moves into `submit` under the session lock.
2. Automatic park expiry emits `turn_stopped` + `turn_done`. The persisted park checkpoint additionally stores `rule_id` and `confirm_prompt` (today it stores only `tool_name`, `args_json`, `prompt_digest` and `expires_at_ms`), so a re-emitted `turn_parked` carries every `approval` field. The runtime fills all `approval` fields for every park. Persisted parks of non-`HumanConfirm` reasons are rejected at load (§7.3).
3. `SessionEvent::SubmissionAccepted{request_id, turn_id}` remains unchanged in `hexcore-kernel` for backward kernel WAL compatibility, while v1 deduplication and park resolutions persist via `SessionEvent::SubmissionRecorded{request_id, turn_id, accepted_seq, lane}` and `SessionEvent::ParkResolved{turn_id, approved, scope}` carried in dedicated `"sub_accepted"` and `"park_resolved"` WAL frames (`adapters/memory/src/ledger_wal.rs`) and replayed into the dedup map and session flags at startup.
4. The session-approval path keyed on `note` is replaced by `resolve_park.scope`.
5. The runtime emits `retract`, `turn_stopped`, `turn_done`, `soft_interrupt`, `snapshot.in_flight`, `snapshot.parked`, and `control_applied.active_work_item_id`.
6. Deferred to v1.1: concurrent sessions, message visibility (needs a kernel visibility variant), and `subscribe`.

## Appendix A: Audit Disposition

**Pass 1 (F1–F23):**

| Finding | Disposition |
| --- | --- |
| F1 digest authority | Kernel confirm digest over the exact arguments (§8.5) |
| F2 passkey selection | Moot: no passkey gating (owner decision, §1) |
| F3 `no_bars` | Plain control in v1; interim HTTP surface retired to `milieu-gateway` in M5 (§12) |
| F4 async validation | Synchronous (§7.3) |
| F5 per-client buffering | Removed; `retract` mandatory (§8.3) |
| F6 in-flight text | `snapshot.in_flight` (§6.4) |
| F7 visibility | Deferred (§13.6) |
| F8 escaping | Moot: the digest is over raw bytes |
| F9 `SO_PEERCRED` | Hand-declared extern shim (§3) |
| F10 duplicate result | Idempotent accepted results (§7.1) |
| F11 vectors | Codec / scenario / digest split (§10) |
| F12 external reference | In-repo removal criterion (§11) |
| F13–F18 | §12 |
| F19 | Expanded error set |
| F20–F21 | Moot (no passkey in v1) |
| F22 | Specified throughout |
| F23 | §2.3 |

**Pass 2 (G1–G16):**

| Finding | Disposition |
| --- | --- |
| G1 `note` session grant | Explicit `scope`; `note` inert (§7.3) |
| G2 enrollment downgrade | Moot under the no-passkey decision; same-UID trust stated (§1, §9.6) |
| G3 posture aliases | Canonical strings only (§7.2) |
| G4 TCB path set | Moot for the protocol; belongs to `hexcore-exec` |
| G5 park resume | `snapshot.parked` + restart re-emit (§6.4, §7.3) |
| G6 expiry order | After the reject branch; auto-expiry events; `expires_ms?` (§7.3) |
| G7 idempotency | Accepted-only, every kind recorded (§7.1, §13.3) |
| G8 shim placement | `deny` + one allowed module; no `umask` (§3) |
| G9 HTTP surface | Interim in M1; retired to `MoiricDev/Milieu` (`milieu-gateway`) in M5 (§12) |
| G10 multi-session | One active session; `inactive_work_item` (§6.1) |
| G11 testability | Real-daemon scenario directives (§10.2) |
| G12–G13 | Moot (no `warrant_challenge`) |
| G14 grep | v0-only markers (§11) |
| G15 code claims | Corrected in §12 and §8.5 |
| G16 version, `in_flight`, single instance | §4.1, §6.4, §3 |

**Pass 3 (H1–H9):**

| Finding | Disposition |
| --- | --- |
| H1 park checkpoint lacks digest inputs | Checkpoint persists `rule_id` and `confirm_prompt` (§13.2) |
| H2 parks on non-active items | Startup active item; re-emit only for active; switch-back re-emits (§6.1, §7.3) |
| H3 conditional fields | `approved_digest?`, `scope?` (§7.3) |
| H4 scope not tied to tool class | Class check; flags replayed from `ParkResolved` (§7.3) |
| H5 `turn_stopped` rule | Exact iff-list (§8.2) |
| H6 dedup order | Dedup before validation (§7.3) |
| H7 non-human park reasons | Rejected at load (§7.3) |
| H8 false dedup claim | §12 row reworded |
| H9 `mint_pair`, `Transport` | Device admin ops retired to `milieu-gateway` in M5 (§7.4); `Transport` mapped to `internal` |
