# Security Policy

## Scope and Trust Boundaries

HexCore isolates untrusted model reasoning and tool execution behind explicit physical and compile-time boundaries:

### Enforced Boundaries Today

1. **Zero-secret kernel and OS tool sandboxes.** Raw API keys, bearer tokens, and signing credentials never enter `hexcore-kernel` or the OS tool sandbox environment (`bwrap --clearenv`). Credentials load from owner-only (`0600`) `credentials.env` or host environment variables into zeroizing `SecretLeaseMaterial` buffers at the outer adapter edge.
2. **Concrete runtime-value gating.** Every tool invocation evaluates resolved runtime JSON arguments through the `Deny > Confirm > Guide > Transform > Proceed` lattice before minting an unforgeable `RuntimeGatedProof` token. Static abstract-syntax-tree (AST) inspection alone is never treated as a security boundary.
3. **Linux deny-by-default kernel confinement.** Subprocess tools run under Linux OS confinement (`openat2` beneath-root resolution, Bubblewrap, Landlock, and `seccomp-bpf`) with `.git` and credential directories locked read-only or denied, and execution fails closed if sandboxing cannot initialize. Same-UID `0600` Unix Domain Sockets (`SO_PEERCRED` + `daemon.lock` `flock`) isolate the resident daemon.
4. **Plaintext local auditability.** Local event logs and Write-Ahead Log (WAL) files remain inspectable in plaintext without secret-bearing payloads so local audits do not depend on server-encrypted blobs.

### Planned Boundaries (Not Yet Shipped)

- **WebAssembly (WASM) script sandbox and external Layer 7 (L7) egress proxy.** Zero-syscall WASM script execution with concrete host-bridge gating and an out-of-sandbox split-trust L7 credential-substitution proxy remain planned isolation layers.
- **Cross-platform confinement and external MCP isolation.** macOS Seatbelt, Windows restricted tokens, and external Model Context Protocol (MCP) server subprocess confinement remain planned targets.

## Reporting a Vulnerability

Please report suspected vulnerabilities privately to `@kmosoti` via GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) rather than opening a public issue. Include:

- Affected component or boundary (`hexcore-kernel`, `hexcore-protocol`, port contract, `adapters/surface-http` UDS boundary, or `adapters/sandbox`).
- Minimal reproduction inputs or proof-of-concept trace.
- Observed failure vs. expected containment invariant.

Reports are acknowledged within 72 hours. Fixes land with regression fixtures before public disclosure.
