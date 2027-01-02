# Sans-I/O Hexagonal Architecture for HexCore

HexCore is a Rust `1.100.1` microkernel for autonomous agent execution. It models every agent invocation as a lease-fenced, event-sourced unit of work driven by a pure Sans-I/O state machine at the center of a hexagonal dependency graph. External surfaces, storage engines, memory arenas, policy evaluators, WebAssembly (WASM) script sandboxes, operating-system (OS) kernel containment, and multi-agent topologies sit outside the core behind explicit port traits and reversible capability seams.

This specification translates the upstream synthesis in [00-rust-native-agentic-harness-synthesis.md](../research/00-rust-native-agentic-harness-synthesis.md) into enforceable crate boundaries, type-level invariants, and failure contracts.

## Scope and Epistemic Status

Two epistemic regimes govern this document:

- **Upstream empirical claims (unverified locally).** Vendor and practitioner figures from the research synthesis motivate specific mechanisms, including OpenAI's reported ARC-AGI-3 solve-rate jump from 13.3% to 38.3% via trace retention and compaction, NVIDIA's reported 82.2% SWE-bench Verified and 86.8% CyberGym L1 results with pass-by-reference objects, AWS Strands' reported 28% to 77% benchmark cost reduction via output truncation and caching, Pi's documented 13,000-to-18,000-token Model Context Protocol (MCP) upfront schema tax and roughly 40% codemode plumbing reduction, DeepSeek's 30,000-to-50,000-token reasoning-chain growth over six tool calls, and Rivet Actor profiles (~72 kilobytes active memory, zero sleeping memory, ~12 ms wake latency). HexCore treats these numbers as hypotheses to test under local workloads rather than established properties of HexCore itself.
- **Normative HexCore invariants (locally falsifiable).** Dependency directions, effect closure inside the core crate, state-machine transition rules, proof-token preconditions, and crash-recovery guarantees belong to HexCore. Every architectural claim in this document must map to a deterministic compiler check, lint rule, property test, or benchmark receipt before graduation.

HexCore explicitly excludes built-in prompt templates, hardcoded subagent hierarchies, and framework-coupled tool catalogs from its kernel. As foundation models absorb capabilities once supplied by external scaffolding, prompt assembly, compaction heuristics, and multi-agent topologies must swap cleanly without altering the core transition loop.

## The Sans-I/O Law and Effect Closure

In a Sans-I/O design, the domain core performs zero input or output. It never touches the filesystem, network sockets, system clocks, environment variables, pseudo-random generators, standard output, or asynchronous executors. Instead, an outer imperative driver feeds immutable `CoreInput` values into a synchronous state transition and executes the returned `EffectCommand` list on the core's behalf:

```text
Driver / Adapter  --[ CoreInput ]-->  hexcore-kernel::step(&mut CoreState, CoreInput)
Driver / Adapter  <--[ StepOutcome + Vec<EffectCommand> ]--
```

Enforcing effect closure inside `hexcore-kernel` buys three structural properties for an agentic harness:

- **Deterministic replay without token re-billing.** Every state change derives solely from the sequence of `SessionEvent` records and `CoreInput` messages. Replaying a crash log reconstructs identical context projections and pending tool claims without calling an upstream language model again.
- **Zero-cost in-process verification.** Property tests and fuzzers can drive thousands of mid-stream cancellations, lease expirations, steering interruptions, and compaction boundary transitions in microseconds with simulated clocks and deterministic faults.
- **Hard containment of probabilistic reasoning.** The model's probabilistic output enters the kernel only as parsed data (`CoreInput::ModelDelta` or `CoreInput::ToolIntent`) and cannot invoke OS primitives directly because no ambient I/O symbols exist inside the core crate.

### Failure Condition for Effect Leakage

Any direct or transitive dependency from `hexcore-kernel` onto `std::fs`, `std::net`, `std::process`, `std::time::SystemTime`, `std::time::Instant`, `std::env`, or an async runtime crate (`tokio`, `async-std`, `smol`) breaks effect closure. Workspace continuous integration (`cargo xtask arch`) must fail the build via two complementary checks: a crate-graph analyzer verifying zero forbidden crate edges, and a Clippy disallowed-path policy applied to `hexcore-kernel` with seeded violation fixtures proving the lint actually fires.

## Hexagonal Topology and Crate Dependency Graph

All Rust dependencies point strictly inward toward `hexcore-kernel`. Outer rings know inner traits and domain types; inner rings never import or name outer adapters.

```mermaid
flowchart LR
    cli["hexcore-cli (Thin Binary)"] --> root["hexcore-runtime (Composition Root)"]
    root --> app["hexcore-app (Pure Sans-I/O App)"]
    root --> surf["adapters/surface-http (UDS v1 -> Milieu)"]
    root --> store["Adapters: Memory, Arena, Workspace"]
    root --> sup["Adapters: Sandbox, Verification, Topology"]
    root --> llm["Adapters: llm-acumen, llm-fake, llm-openai-compat"]

    surf --> proto["hexcore-protocol (Zero-Dep Wire v1)"]
    app --> proto
    app --> ports["hexcore-ports (Driving & Driven Seams)"]
    store --> ports
    sup --> ports
    llm --> ports

    ports --> core["hexcore-kernel (Pure Sans-I/O Kernel)"]
    core --> signet["signet-kernel (Allowlisted Foundation)"]
```

### Concentric Crate Boundaries

- **Pure Core (`hexcore-kernel`).** Compiles with `#![no_std]` plus `alloc`, `#![forbid(unsafe_code)]`, zero workspace dependencies, and external dependencies restricted to allowlisted zero-dependency `#![no_std]` foundation crates (`signet-kernel` in `PURITY.toml`). Owns the `WorkItem -> Turn -> Step -> Attempt` hierarchy, the branchable `SessionEvent` tree ledger, the nine-phase step state machine, the Three-Zone Stratified Context projector, Dual-Horizon Reasoning Hygiene, the provider-anchored Token Meter, the intervention precedence lattice (`Deny > Confirm > Guide > Transform > Proceed`), and zero-sized type (ZST) proof definitions (`ActiveLeaseProof`, `RuntimeGatedProof`, `SandboxConfinedProof`).
- **Wire Protocol (`hexcore-protocol`).** Compiles with `#![no_std]` plus `alloc`, `#![forbid(unsafe_code)]`, and zero dependencies. Owns the canonical UDS v1 request/response/event types, strict JSON codecs, and SHA-256 confirmation digest contracts consumed by both `HexCore` and external `MoiricDev/Milieu` clients.
- **Ports and Tripartite Seams (`hexcore-ports`).** Depends only on `hexcore-kernel` with `#![no_std]` plus `alloc` and `#![forbid(unsafe_code)]`. Defines driving ports (`SubmissionPort`, `EventStreamPort`) and driven ports (`ModelStreamPort`, `LedgerStorePort`, `ArenaSpillPort`, `PolicyGatePort`, `ScriptSandboxPort`, `OsSandboxPort`, `MemoryGraphPort`, `OrchestrationTopologyPort`). Implements Cordis-style Tripartite Seams linking each *Service Definition* trait, *Service Provider* adapter, and *Model-Facing Consumer* descriptor through reversible registration handles.
- **Pure Application Layer (`hexcore-app`).** Depends only on `hexcore-kernel`, `hexcore-ports`, and `hexcore-protocol` with `#![no_std]`, `#![forbid(unsafe_code)]`, and zero ambient I/O. Owns deterministic capability descriptors, catalog resolution, and pure workflow state helpers.
- **Driving Adapters (Surfaces).** `adapters/surface-http` exposes a private `0600` same-UID Unix Domain Socket (`SO_PEERCRED` + `daemon.lock` `flock`) speaking `hexcore-protocol` v1 (`docs/specs/hexcore-protocol-v1.md`) to external `MoiricDev/Milieu` TUI, Web, and Mobile surfaces, alongside one-shot `hexcore run` invocations. Legacy in-tree UI crates (`hexcore-ui`, `surface-tui`, `surface-web`) were retired in M5; `ci`, `mcp`, and `rpc` driving surfaces remain unwired (`exit 2`, `not_run`).
- **Driven Adapters (Persistence and Arenas).** Implement append-only JSONL or SQLite event stores, the Pass-by-Reference Host Handle Arena backed by Rust `1.100.x` custom `Allocator` quotas, and the private session-hashed Spill store for bulky payloads exceeding the ~1,500-token inline threshold.
- **Driven Adapters (Policy, Script Sandbox, and Split-Trust Supervisor).** Implement Linux OS kernel confinement (Bubblewrap, Landlock, and `seccomp-bpf`) and anonymous OS pipes today; declarative external policy engines (Cedar/Dogwood), zero-syscall WASM script sandboxes (QuickJS-WASM / Monty), macOS Seatbelt and Windows restricted tokens, and the out-of-sandbox Layer 7 (L7) egress credential-substitution proxy are **planned** targets tracked in [02-delivery-sequence.md](02-delivery-sequence.md).
- **Driven Adapters (Opt-In Topologies and Verification).** Implement offline adversarial verification (`adapters/verification`) and the single-thread `SessionDriver` loop today; shared-context Planner/Executor splits, public-board Swarm coordination, and milestone-rotated Teamwork campaigns are **planned** `OrchestrationTopologyPort` adapters.
- **Composition Root (`hexcore-runtime`).** Wires concrete adapters to ports inside a single link-time-optimized (LTO) binary, executes pre-main OS sandbox re-execution where required, and runs the asynchronous event driver around the synchronous `hexcore-kernel` state machine.

## Canonical Nine-Phase Sans-I/O Execution Lifecycle

Every discrete `Step` advances through nine deterministic phases. The pure core maintains the phase cursor and emits `EffectCommand` descriptors; the outer runtime executes each external operation and feeds the result back as a `CoreInput` event.

```mermaid
sequenceDiagram
    participant Surface as Surface Adapter
    participant Driver as Runtime Driver
    participant Core as hexcore-kernel
    participant Ledger as Ledger & Arena Adapter
    participant Gate as Intervention Gate
    participant Exec as Supervisor / Sandbox

    Surface->>Driver: Submission (request_id, Turn / Steer / FollowUp)
    Driver->>Core: CoreInput::Submit(submission)
    Core-->>Driver: Effect::VerifyLeaseAndDedup + Effect::CompactIfNeeded
    Driver->>Ledger: Claim single-writer lease & check request_id
    Ledger-->>Driver: LeaseClaimed(ActiveLeaseProof token)
    Driver->>Core: CoreInput::LeaseReady + TokenBudget
    Core-->>Driver: Effect::ProjectContext & RunBeforeModelHooks
    Driver->>Core: CoreInput::PreModelCleared
    Core-->>Driver: Effect::StreamModel(StratifiedPayload)
    Driver->>Exec: Stream normalized inference deltas
    Exec-->>Driver: CoreInput::ModelDelta(reasoning, visible, tool_call)
    Core-->>Driver: Effect::EvaluateIntervention(concrete_args)
    Driver->>Gate: Deny > Confirm > Guide > Transform > Proceed
    alt Requires human Confirm or child agent
        Gate-->>Driver: ConfirmPending
        Driver->>Core: CoreInput::ParkTurn(checkpoint)
        Core-->>Driver: Effect::PersistParkedAndReleaseWorker
    else Proceed / Transform
        Gate-->>Driver: RuntimeGatedProof
        Driver->>Exec: Run in WASM or OS Sandbox (zero secrets)
        Exec-->>Driver: CoreInput::ToolResult(raw_output)
        Core-->>Driver: Effect::SplitOutput(UI, Arena/Spill) + AfterHooks + SealStep
    end
```

### Phase Contracts and Failure Behavior

| Phase | Core Input / Trigger | Core State Transition & Invariant | Emitted Effect or Failure Behavior |
| :--- | :--- | :--- | :--- |
| **1. Deduplicate and Fence Lease** | `Submission` with `request_id` | Rejects duplicate `request_id` below committed watermark; validates single-writer lease and binds `ActiveLeaseProof` inside a `DropGuard`. | Emits `PersistLeaseClaim`; discards stale redeliveries idempotently without re-running tools or model calls. |
| **2. Audit Token Pressure** | `TokenBudgetSnapshot` | Evaluates `pressureTokens` plus shadow-priced deltas against soft (80% to 85%) and hard (90%) watermarks. | Emits `ScheduleAsyncCompaction` at soft threshold; forces synchronous summary splice or world-state rollover at 90%, failing closed rather than dispatching unbudgeted history. |
| **3. Derive Stratified Context** | `CompactionState` | Projects Three-Zone payload from append-only `SessionEvent` tree with Dual-Horizon Reasoning Hygiene. | Produces immutable prefix, append-only derived turns, cache breakpoint marker, and volatile tail; zero historical mutation. |
| **4. Forward Pre-Model Waterfall** | `ContextReady` | Advances `BeforeModelCall` hooks and fast authorization predicates in registration order. | Any `Deny` verdict short-circuits immediately before model invocation and triggers LIFO `DropGuard` unwind. |
| **5. Stream Dual-Channel Inference** | `ModelStreamDelta` | Accumulates `reasoning_content` and visible output into separate buffers; tracks per-attempt IDs. | Transient network faults log non-surface attempt audit entries; user abort marks partial surface prefix `interrupted`. |
| **6. Gate Concrete Arguments** | `ToolCallIntent` or WASM host bridge call | Serializes resolved concrete JSON literals through `Deny > Confirm > Guide > Transform > Proceed`. | Mints `RuntimeGatedProof` on `Proceed` or `Transform`; merges `Guide` verdicts into feedback; blocks execution on `Deny`. |
| **7. Park or Dispatch Sandboxed** | `InterventionVerdict` | Writes pre-execution intent claim before external side effects begin. | `Confirm` or subagent wait emits `ParkTurn` and drops resident threads to zero; approved calls dispatch to WASM or OS sandbox via anonymous pipes. |
| **8. Split Tool Outputs** | `ToolExecutionResult` | Splits payload: rich visuals go to Event Queue; outputs above ~1,500 tokens move to Host Arena or Spill store leaving bounded head/tail previews and opaque handle IDs. | Unwinds `AfterToolCall` hooks in reverse registration order even on timeout or cancellation. |
| **9. Verify, Seal, and Reclaim** | `InboxCheck` and completion signal | Checks for *Steer* (cancels remaining queued sibling tools) vs. *Follow-up*; runs stop-hook or `floor(log2(b))` verification gates if claiming completion. | On acceptance: commits step atomically, calls `DropGuard::dismiss`, downgrades write lock for readers, folds intra-turn `reasoning_content` out of future cross-turn views, and bulk-resets the ephemeral Step arena. |

## Resolution of the Five Structural Tensions

HexCore resolves five recurring conflicts observed across existing agent harnesses without sacrificing core simplicity.

### 1. Core Minimalism vs. Plugin Modularity

Embedding opinionated planners, subagent graphs, and large tool catalogs in the kernel wastes context and couples unrelated lifecycles. Hardcoding compaction, session storage, or sandbox backends forces forks when workflows change. HexCore keeps `hexcore-kernel` an immutable queue spine communicating over bounded Submission and Event ports, while placing every replaceable capability behind Cordis-style **Tripartite Seams** (*Service Definition*, *Service Provider*, *Model-Facing Consumer*) whose registrations return tracked `DropGuard` handles for deterministic LIFO teardown.

### 2. Pass-by-Reference Code-as-Action vs. Zero-Trust Isolation

Keeping intermediate datasets as live host objects reduces JSON round-trips, yet executing model-written code in-process destroys trust boundaries. HexCore stores bulky outputs inside a quota-bounded **Host Handle Arena** (`Arc`-shared custom `Allocator`), exposing only typed handle IDs and bounded head/tail previews to the model. Multi-step model scripts run inside a zero-syscall **WASM Script Sandbox** lacking filesystem, network, and environment APIs. Every inner host call resolves concrete runtime JSON literals through the `Deny > Confirm > Guide > Transform > Proceed` gate before minting `RuntimeGatedProof`, while raw secrets stay outside every sandbox inside the Split-Trust Supervisor's L7 egress proxy.

### 3. Monotonic Prefix Caching vs. Dynamic Context and Reasoning Traces

Provider KV-cache reuse requires byte-identical prompt prefixes across turns, yet long runs accumulate volatile state, and reasoning models require intra-turn `reasoning_content` passback to avoid HTTP 400 errors or silent confabulation across tool steps. HexCore projects every inference call from the event log across three ordered zones:

```text
[ Zone 1: Immutable Session Prefix ]
  System identity + initial sandbox posture + <= 32 KiB cascaded AGENTS.md
  + deterministically sorted core tools + deferred MCP namespace digests
-------------------------------------------------------------------------------
[ Zone 2: Append-Only Derived Event Surface ]
  Committed turns + bounded Arena/Spill previews (~1,500-token inline cap)
  + verbatim intra-turn reasoning_content (folded once the turn seals)
==================== PROVIDER CACHE BREAKPOINT MARKER =========================
[ Zone 3: Post-Cache Volatile Tail ]
  Surfaced Knowledge Graph edges + permission/cwd deltas + checklists +
  Steering feedback + remaining token-headroom telemetry
```

Because Zone 3 sits after the cache breakpoint marker, dynamic knowledge-graph recalls and steering messages never invalidate cached prefixes in Zones 1 and 2. Dual-watermark compaction runs asynchronously at 80% to 85% usable input (persisting a lease-locked compaction node so subsequent turns update in place) and clamps at 90% via mid-turn summary splicing or world-state rollover.

### 4. Interactive Fluidity vs. Durable Discrete Units of Work

Terminal users expect instant token streaming, tree branching, and mid-turn steering; backend runners require crash recovery, idempotency, and zero idle memory during approvals. HexCore treats the **append-only tree-structured `SessionEvent` ledger** as the single source of truth, decomposed into `WorkItem (Session Tree) -> Turn (Milestone) -> Step (Discrete Unit of Work) -> Attempt (Lease-Guarded Run)`. Client requests carry idempotency keys and enter either as a *New Turn*, a *Steer* (claimed immediately after the active tool settles, cancelling queued siblings), or a *Follow-up* (queued until turn end). Pending `Confirm` gates or child delegations checkpoint state and park the turn with zero resident threads until resumed under a new single-writer lease.

### 5. Single-Agent Transparency vs. Multi-Agent Scale

Small tasks degrade when hidden behind opaque subagents, whereas 80-file refactors or stubborn concurrency bugs overwhelm a single context window. HexCore defaults to a transparent single-thread loop and elevates multi-agent coordination into opt-in `OrchestrationTopologyPort` adapters:

1. **Single-Thread Loop.** Direct four-primitive surface (`read`, `write`, `edit`, `shell` or WASM script mode) with progressive skill disclosure.
2. **Dual-Model Planner/Executor.** Shares one context while routing routine edits to a fast executor model and reserving frontier inference for planning and recovery triggers.
3. **Horizontal Swarm.** Non-coding coordinator assigns non-overlapping file ownership or isolated Git worktrees to parallel workers communicating on an append-only public message board, with idle peers sleeping at zero token cost.
4. **Milestone Teamwork.** Rotates the orchestrator to a fresh successor instance between milestones seeded only from structured artifacts, gating completion through independent Critic, Challenger, and Anti-Mocking Auditor checks whose retry budget halves on each rejection to bound rounds within `floor(log2(b))`.

## Rust 1.100.1 Language-Level Invariants

HexCore targets Rust `1.100.1` (2024 edition) to enforce runtime contracts at compile time using standard library primitives rather than external macro frameworks.

### Universal Never Type (`!`) Across Fallible and Infallible Seams

Networked model gateways and sandboxed tools can fail or park, whereas pure event projections and token counters cannot fail. Stabilized `!` in generic positions allows one `CapabilitySeam` trait to express both without dead error branches:

```rust
pub trait CapabilitySeam<Req> {
    type Ok;
    type Err;
    fn invoke(&mut self, req: Req) -> Result<Self::Ok, Self::Err>;
}

// Infallible projection seam: compiler eliminates retry and rollback paths.
pub struct TranscriptProjector;
impl CapabilitySeam<EventSlice> for TranscriptProjector {
    type Ok = StratifiedPrompt;
    type Err = !;
    fn invoke(&mut self, slice: EventSlice) -> Result<Self::Ok, !> { /* ... */ }
}
```

### Bounded Pass-by-Reference Arenas via `Allocator`

Stabilized `core::alloc::Allocator` with `Box::new_in`, `Vec::new_in`, and `Arc` allocator support enforces deterministic per-step memory ceilings inside the Host Handle Arena:

```rust
pub struct HandlePayload<T, A: Allocator> {
    handle_id: HandleId,
    data: Box<T, A>,
}
```

When a step attempts to materialize a payload exceeding its byte quota, the arena allocator returns `AllocError`, allowing the runtime to surface a structured budget error to the model or spill to disk rather than exhausting host memory. When the step seals, the ephemeral step arena resets in constant time, alongside `size_of_val_raw` and `Layout::for_value_raw` (`1.99.0`) accounting for unsized buffers.

### Transactional Rollback and Reversible Seams via `DropGuard`

Stabilized `DropGuard` with `dismiss` ties both Cordis-style reversible capability registrations and discrete step claims to lexical and async-drop lifetimes:

```rust
let claim_guard = DropGuard::new(staged_claim, |claim| claim.rollback_lifo());
// ... execute phase 7-8 ...
let committed = DropGuard::dismiss(claim_guard); // Disarms rollback only at atomic step seal
```

If a task cancels on user steering, hits a hook timeout, or fails verification, `DropGuard` executes cleanup in strict LIFO order without orphaned listeners or dangling leases.

### Unconstructible ZST Proof Tokens

Security boundaries rely on private zero-sized proof tokens (`ActiveLeaseProof`, `RuntimeGatedProof`, `SandboxConfinedProof`) constructed exclusively inside the verifying boundary module:

```rust
pub mod gate {
    pub struct RuntimeGatedProof { _private: () }

    pub fn evaluate_concrete_args(args: &ResolvedJson) -> GateDecision<RuntimeGatedProof> {
        // Evaluates Deny > Confirm > Guide > Transform > Proceed on concrete values
        todo!()
    }
}

pub trait OsSandboxPort {
    fn spawn_confined(
        &mut self,
        cmd: SandboxCommand,
        _lease: &ActiveLeaseProof,
        _gate: RuntimeGatedProof,
    ) -> Result<ChildOutput, SandboxError>;
}
```

No WASM script bridge or MCP adapter can call `spawn_confined` without first obtaining a concrete `RuntimeGatedProof` from the runtime-value gate, converting the static AST blindspot into a compile-time error. Additional Rust `1.85` through `1.99` stdlib features support the outer planes: trait-object supertrait upcasting (`1.86.0`) for spatial seam directories, anonymous OS pipes (`1.87.0`) for shell-free subprocess streaming, `RwLockWriteGuard::downgrade` for concurrent reader projections after atomic step commits, and Cargo `min-publish-age` cooldowns plus default unused-dependency lints (`1.100.0`) for supply-chain hardening.

## Five Day-Zero Anti-Patterns and Enforcement Controls

| Anti-Pattern | Failure Mechanism | HexCore Enforcement Control |
| :--- | :--- | :--- |
| **Upfront full MCP schema loading** | Burns 13,000 to 18,000 tokens before session start and pollutes tool selection. | Zone 1 permits only compact deferred MCP namespace digests; full schemas load on demand or via WASM script mode. |
| **Static-only inspection of generated scripts** | Fails when scripts concatenate paths, commands, or URLs dynamically inside loops. | Every inner WASM host bridge call blocks until concrete JSON literals pass the runtime gate to mint `RuntimeGatedProof`. |
| **Treating approval prompts as sandbox boundaries** | Prompt injection or headless CI runs bypass interactive confirmation dialogs. | OS kernel containment (Bubblewrap/Landlock/`seccomp-bpf`, Seatbelt, restricted tokens) and out-of-sandbox secret custody are mandatory; execution refuses if sandboxing fails. |
| **Dropping intra-turn `reasoning_content` or encrypting local logs** | Dropping thinking mid-tool-loop triggers HTTP 400 or confabulation; ciphertext logs block local audits. | Dual-Horizon Hygiene keeps intra-turn thinking verbatim and folds it at turn seal; local event ledgers store plaintext audit records without secrets. |
| **Shared-worktree parallel swarms without anti-mocking checks** | Workers overwrite sibling edits and declare success on mocked or skipped tests. | Swarms bind exclusive file paths or isolated Git worktrees; Teamwork rotates orchestrators per milestone and requires terminal-output proof from the Anti-Mocking Auditor. |

## Verification, Fitness Functions, and Evidence Model

Architecture claims in HexCore remain provisional until backed by reproducible repository evidence using a five-state vocabulary (`passed`, `failed`, `not_run`, `skipped`, `inconclusive`) in which `not_run` is never silently treated as `passed`:

- **Dependency and Effect Closure Gate (`cargo xtask arch`).** Parses `cargo metadata` to assert inward-only crate edges and compiles `hexcore-kernel` under the ambient-effect Clippy deny list, paired with a negative fixture crate proving disallowed I/O paths trigger build failures.
- **Deterministic Replay Property Suite.** Feeds recorded `SessionEvent` logs and adversarial `Steer` / crash fault schedules into `hexcore-kernel::step`, verifying identical output states and idempotent `request_id` deduplication.
- **Containment Boundary Fixtures.** Exercises dynamic path concatenation inside the WASM sandbox to verify runtime-value denial, tests secret-directory read denial inside the OS sandbox, and verifies zero raw credentials exist in sandbox process environments.
- **Milestone Delivery Traceability.** Implementation phases, Epics, and sequenced issues are tracked in [02-delivery-sequence.md](02-delivery-sequence.md).

## Sovereign Remote Mesh Streaming and Named Profiles

Default zero-dependency sovereign builds of `hexcore` connect directly to local or private encrypted mesh `Acumen` endpoints without enabling external HTTP or TLS crates (`--features cloud-openai` remains strictly optional for public cloud providers).

### Authenticated Mesh HTTP Transport (`ProviderPreset::Acumen`)

- **Zero-dependency transport:** `adapters/llm-acumen` speaks HTTP/1.1 strictly over `std::net::TcpStream` with zero external HTTP dependencies and sets `TCP_NODELAY` (`stream.set_nodelay(true)`) immediately after connect to eliminate 40 ms Nagle / Delayed-ACK stalls on incremental token bursts.
- **Fail-closed endpoint allowlist:** `AcumenTransportMode::AuthenticatedMeshHttp` refuses wildcard bind targets (`0.0.0.0`, `[::]`), embedded URL credentials, non-`http://` schemes, LAN RFC 1918 ranges (`192.168.0.0/16`), RFC 6598 CGNAT (`100.64.0.0/10`), retired `*.ts.net` domains, and public internet addresses over plaintext HTTP. Permitted targets are loopback (`127.0.0.1`, `[::1]`, `localhost`) and `Nomos` (`wg-nomos`) private encrypted WireGuard mesh networks (`fc00::/7` IPv6 ULA covering `fd4e:6f6d:6f73::/48`, `10.77.0.0/24` point-to-point WireGuard link, and `*.nomos.internal` / `*.mesh.mosoti.dev` mesh hostnames). Hostnames (`localhost`, `*.nomos.internal`, `*.mesh.mosoti.dev`) are resolved before connecting and every selected `SocketAddr` IP is verified against the loopback or private mesh allowlist prior to `TcpStream::connect`.
- **Zeroizing credential custody:** `ProviderPreset::Acumen` resolves `ACUMEN_API_KEY` exclusively from the process environment or owner-only (`0600`) `credentials.env` into a zeroizing `SecretLeaseMaterial` bearer header. Credentials are never accepted on CLI `argv` and any secret key (`api_key`, `bearer_token`, `token`, `secret`, `acumen_api_key`) in `config.toml` is rejected fail-closed.

### Incremental Line-by-Line SSE Streaming and Edge Telemetry

- **Zero EOF buffering:** Both `stream_chat` callbacks and `ModelStreamPort` / `DeliberativeStreamPort` iterators read SSE `data: ...` frames incrementally from `BufReader<TcpStream>` (supporting both raw `text/event-stream` and `Transfer-Encoding: chunked` framing), emitting each delta immediately upon arrival before server EOF or subsequent chunks.
- **Edge telemetry and UTF-8 integrity:** Response headers (`X-Acumen-*`) and SSE usage/edge metadata populate `AcumenEdgeMetadata` (`draft_tau_micro`, `capsule_epoch`, `gpu_nvml_uj`, `cpu_rapl_uj`, `utf8_fffd_count`). Wire bytes are decoded with strict UTF-8 validation and replacement characters (`U+FFFD`) are counted explicitly so clean streams satisfy `utf8_fffd_count == 0`.
- **Edge health verification (`AcumenClient::edge_status` and `acumen_status`).** Queries `GET /health` and `GET /v1/edge/status` over `AcumenClient` with bounded reads and strict RFC 8259 JSON decoding (rejecting `null`, duplicate keys, negative zero, float overflow/underflow, and arithmetic overflow) to verify 3-pipe VRAM/RAM/NVMe health (`>= 256 MiB` VRAM headroom when `serving`; `0 MiB` VRAM when `idle_parked`), active `SkillCapsule` epoch, speculative draft acceptance length ($\bar{\tau} \ge 1.0$ when `serving`), and dual-rail GPU NVML + CPU RAPL energy per turn.

### Non-Destructive Named Profiles (`[profiles.<name>]`)

- `config.toml` preserves top-level defaults (`provider`, `model`, `base_url`, `service_tier`, `spot_fallback`, `max_tokens`, `max_retries`, `show_reasoning`) untouched alongside `[profiles.<name>]` sections managed through `hexcore config profile <list|show|use|set|remove>`.
- Passing `--profile <name>` on `hexcore run` or `hexcore daemon` selects the named profile without mutating top-level defaults and prevents cross-provider `model` or `base_url` inheritance when a profile switches providers.
- All CLI input, config, and credential reads enforce hard byte ceilings (`ulimit -v 524288` safe), lossless `u64` decoding, and canonical flag/numeric parsing (`exit 2` on invalid input, `0 B` `stderr` on clean machine pipes).

## Headless UDS Daemon Boundary and MoE `E_ext` Escalation

### Post-Milieu Headless Daemon Cutover (`adapters/surface-http`)

- **Strict daemon vs. console separation.** Legacy in-tree UI crates (`hexcore-ui`, `adapters/surface-tui`, `adapters/surface-web`) and interim HTTP/WebAuthn routes were retired in M5. `HexCore` owns headless session truth, policy enforcement, execution, and the private `0600` UDS v1 contract (`crates/hexcore-protocol`, `adapters/surface-http`), while external `MoiricDev/Milieu` (`milieu` TUI and `milieu-gateway` Web/Mobile surfaces) connects over UDS without holding durable session truth.
- **Durable daemon capabilities exposed over UDS v1.**
  - Multi-session `WalLedgerStore` controls (`session_new`, `session_switch`, `session_fork`, `undo_turn`, `pin_fact`).
  - Automatic `80% -> <= 45%` `Zone 2` rolling context compaction pinning Zone 1 system prompt, active files, and verified `WarrantedFacts` (`warranted_facts_lost_on_compaction == 0`).
  - Operating posture and workflow switching (`set_posture`, `set_phase`, `workflow`) plus model/reasoning controls (`list_models`, `switch_model`, `set_reasoning`).
  - Live `Realms` canon integration via `web_verify_fact` and opt-in `realms_query` respecting `Private` vs. `Public` visibility boundaries.

### MoE `E_ext -> DeepSeek-1214` Escalation and One-Shot `--profile` Dispatch

- **SSE `event: moe_escalate` contract.** `adapters/llm-acumen` parses named `event: moe_escalate` SSE frames carrying `{layer, score_bps, band, posture, recommended_model}` into `ModelStreamDelta::MoeEscalate(MoeEscalationSignal)` without buffering to EOF.
- **Three configurable escalation postures.** `auto_escalate` (immediate prefill handoff to `DeepSeek-1214`), `confirm_escalate` (operator confirmation before cloud dispatch), and `two_band_hysteresis` (local execution below `tau_low`, immediate escalation at/above `tau_high`, local draft + warrant fallback in `[tau_low, tau_high)`), paired with an explicit `1214-spot` teacher capture hook for verified resolutions.
- **One-shot shorthand `--profile` dispatch.** Invoking `hexcore --profile <name> "<prompt>"` (or other valid run flags preceding a shorthand prompt) dispatches directly to `parse_run` and exits `0` on clean completion.

## Confined `hexagent` Home, Sovereign Shell Toolbelt, and Platonic Reasoning

### Confined `hexagent` Home Fallback (`--repo` Omitted)

- **Zero-strip Zone 1 invariant.** `PersistentSession::open` never strips workspace tools when `--repo` is omitted (only `NeurosymbolicArm::GROUNDED_TRANSDUCER` suppresses Zone 1 tools).
- **Automatic confined home binding.** When no `--repo` is supplied, `hexcore` resolves and bootstraps the Confined Agent Home at `/home/hexagent` (falling back deterministically to `$XDG_DATA_HOME/hexagent` or `$HOME/.local/share/hexagent` when unprivileged, or explicit `HEXCORE_AGENT_HOME` when non-operator) pre-populated with `workspace/`, `playbooks/`, `tools/` (Self-Tooling Forge), and `vault/` (`0700`).
- **Hard operator secret isolation.** `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`, `bwrap --unshare-all --clearenv --seccomp`, and Tier 0 `WorkspacePolicyEvaluator` enforce `0` read bytes and fail-closed `Denied` / `ENOENT` on operator SSH directories (`$HOME/.ssh`), keyrings, `credentials.env`, `/etc/shadow`, and cloud metadata endpoints.
- **Declarative bootstrap.** `hexcore home {init,status,bootstrap-spec}` and `assets/nix/hexagent-home.nix` provide pure-Rust and NixOS/`systemd-tmpfiles` provisioning without `.sh` or `.py` scripts.

### Sovereign Agent Shell and 13-Tool Core Grounding Toolbelt

- **Canonical 13-tool core (`<= 12 KiB` Zone 1 budget).** Every default session registers `find_files`, `read_file`, `read_batch`, `arena_slice`, `ast_outline`, `grep_search`, `edit_file`, `write_file`, `diff_status`, `shell_exec`, `cargo_verify`, `verify_probe`, and `web_verify_fact`. Opt-in capability packs (`ToolbeltProfile`: Forge, Cloud, Sovereign Planes including `realms_query`/`hephaestus_status`/`fabric_signals`/`acumen_status`/`moirai_route`, and Profiling) expand the toolbelt up to 27 tools (`<= 22 KiB`) when `--full-tools` or mode/context defaults select them, while preserving dispatch compatibility for legacy aliases such as `read_slice` and `patch_apply`.
- **Confined persistent `shell_exec` and `ExecutionReceipt`s.** `OsSandboxPort::spawn_confined_shell` maintains per-session `cwd_rel` and sanitized non-secret environment overrides inside `bwrap` namespace + `seccomp` + POSIX `setrlimit` bounds (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NOFILE`, `RLIMIT_NPROC`), defaulting to read-only `--ro-bind` mounts unless `--allow-write` or interactive approval grants writable execution. Every `shell_exec` and `cargo_verify` invocation emits a cryptographic `ExecutionReceipt { cmd, exit_code, stdout_sha256, duration_ms, trace_id }` wired into `EpistemicBlackboard` `WarrantedFact`s.
- **Digest-bound approval gate.** In daemon sessions without `--allow-write`, mutating tools (`edit_file`, `write_file`, writable `shell_exec`) and unapproved HTTPS fetches park with `ConfirmPending` and emit `EventPayload::TurnParked` carrying a SHA-256 approval digest over exact tool arguments; clients resolve parks synchronously via `resolve_park` with scope `once`, `session_writes`, or `session_net`.

### Mode-Aware Grounded Prompts, Platonic Reasoning (`arXiv:2611.41696`), and `--improve`

- **Grounded mode prompts.** `--mode chat`, `--mode research`, and `--mode engineer` select mode-aware grounded system prompts matched to the active `ToolbeltProfile`.
- **Platonic Reasoning (`arXiv:2611.41696`) & Warrant Abstention.** Research posture and `moirai_route` separate invariant formal constraints, metrics, and `ExecutionReceipt`s from surface model dialect for lossless `Clotho` <-> `Lachesis` <-> `Atropos` (`deepseek-v4p1-flash-1214`) handoffs, enforcing an orthogonal-residual warrant abstention gate (`residual_ratio > tau_warrant` -> `Indeterminate` fallback to full-text handoff).
- **Bounded self-improvement (`--improve <plane|repo>`).** Activates `OperatingPosture::Engineer` + `WorkflowKind::BoundedRsi` and dispatches a grounded plan-edit-verify-receipt loop.

## Boundary-Matched Packet & Transport Engineering

`HexCore` matches each physical link to the minimal transport that eliminates head-of-line blocking, double serialization, and ambient privilege without introducing CRDTs or heavy codegen inside `hexcore-kernel`:

- **Boundary A — Host-Local Worker <-> Supervisor (`adapters/llm-ipc`, optional `local-ipc` feature, `#![forbid(unsafe_code)]`).**
  - Uses `AF_UNIX` `SOCK_SEQPACKET` via safe `rustix` wrappers for discrete kernel-framed `16`-byte binary header packets (`HXIP` v1), eliminating double SSE/JSON parsing across local hops.
  - Authenticates connecting peers via `SO_PEERCRED` (`effective_uid` match + worktree capability token mapping to `WorktreeRole`).
  - Passes prompt blobs `> 16 KiB` zero-copy on Linux via `memfd_create(ALLOW_SEALING | CLOEXEC)` sealed with `F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL` over `SCM_RIGHTS` (verifying seals on receive before mapping/reading), with automatic chunked `SEQPACKET` fallback on non-Linux targets.
  - Telemetry hot path uses a safe `#[repr(align(64))]` cache-line-padded SPSC ring (`adapters/telemetry-fabrico11y/src/spsc_ring.rs`) with atomic drop-on-full counting (`dropped_facts_count`).
- **Boundary B — Cross-Node Mesh & Remote UI (`adapters/transport-quic`, optional `mesh-quic` feature, `#![forbid(unsafe_code)]`).**
  - Wraps Sans-I/O `quinn-proto = "=0.11.19"` (incorporating the `RUSTSEC-2026-0524` fix) with Cubic congestion control default and zero ambient OS sockets or clocks.
  - Partitions traffic across four explicit classes: `Urgency 0` preemptive bidirectional control stream (`CancelWorktree`, `CircuitBreakerAbort`, `PolicyGate` warrants), `Urgency 1` per-turn unidirectional delta streams preventing cross-turn HoL stalls, `Urgency 4` `1 KiB` `blake3` Merkle-chunk verified CAS streaming (`bao_cas`), and RFC 9221 unreliable `DATAGRAM` pulses.
  - Enforces a compile-time typestate guard (`ZeroRtt` vs. `OneRttConfirmed`) rejecting non-idempotent mutating commands prior to `HandshakeConfirmed`, and uses RFC 9000 connection migration for Wi-Fi-to-cellular failover.
- **Boundary C — Outbound Cloud Inference Egress (`adapters/llm-openai-compat`, optional `cloud-openai` feature).**
  - Isolates `ureq` TLS keep-alive connections into three separate `SplitEgressPool` agents (`ControlPlane`, `InteractiveStream`, `BulkAndCompaction`), giving each class independent kernel TCP sockets (`cwnd` / `RCV.WND`) so large compaction or embedding uploads never stall latency-critical preflight or probe calls.
  - Bounds `OpenAiSseStream` `BufReader` (`64 KiB`) and pending delta queue (`<= 256 KiB`) to push L4 receive-window backpressure upstream rather than buffering unbounded reasoning traces in proxy RAM.
  - Keeps runtime timeouts, retry backoff bounds, Drex/embedding model slugs, and optional `gzip` request compression (`flate2`, disabled by default until verified live) strictly in validated `config.toml` fields with zero hardcoded magic literals.
  - Tags unverified vendor endpoints explicitly with `UNVERIFIED_CONTRACT` (`FW-RESPONSES-01`, `FW-DEPLOYMENT-02`, `UC-FW-05`) behind the pure `#![no_std]` `InferenceProbePort`.
  - Streams `POST /embeddings` responses through a two-pass atomic validator directly into caller-allocated `&mut [f32]` slabs indexed by strict integer `data[i].index` (`0` intermediate `Vec<Vec<f32>>` allocations), failing closed on slab length mismatches, non-finite values, or bad/duplicate/missing indices while leaving `out_slab` untouched on error.

