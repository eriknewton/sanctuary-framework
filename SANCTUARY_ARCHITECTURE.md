# SANCTUARY_ARCHITECTURE.md - Sanctuary Architecture and Security Reference

This document describes the post-simplification architecture, data flow, cryptographic trust model, and testable sovereignty invariants of **Sanctuary** (`@sanctuary-framework/mcp-server` and `castle-wall-daemon`).

For the per-module ownership map under `server/src/`, see [`server/src/README.md`](server/src/README.md). For platform-bounded empirical proofs and operational drill citations, see [`ASSURANCE_MATRIX.md`](ASSURANCE_MATRIX.md).

---

## 1. System Overview

Sanctuary imposes an operator-owned security boundary underneath local AI coding and autonomous agent harnesses (Claude Code, Cursor, Hermes Agent, OpenClaw, Cline, Mastra, and generic MCP harnesses) without requiring changes to the agent harness itself.

Sanctuary operates across two complementary planes:

1. **Castle Wall (OS-Level Egress Enforcement Plane).** Kernel and network-extension egress filtering below the agent process, governed by a policy signed by the operator's producer key and independent of agent cooperation:
   - **macOS:** Signed system extension (`NEFilterDataProvider` / content filter), host app, privileged signer helper, root boot service, and self-healing active-config discovery heartbeat. Proven for per-uid allow/deny enforcement across attended reboot cycles (see [`ASSURANCE_MATRIX.md`](ASSURANCE_MATRIX.md) for exact host/OS bounds; not a per-flow rule-attributed audit trail).
   - **Linux:** Native Rust enforcement daemon (`castle-wall-daemon`, packaged separately for Ubuntu 24.04 x86-64) enforcing signed per-uid egress policy via `nftables` and `cgroup v2`, with append-only WAL audit durability and fail-closed ownership journals.
   - **Windows:** Roadmapped; custody mutation and install readiness fail closed today.
2. **Charter (Cooperative MCP Policy, Custody, Memory, and Audit Plane).** A TypeScript MCP server (`83` registered MCP tools) sitting between the agent harness and its state, memory, and upstream MCP servers:
   - **Encrypted Custody and State (`core/`, `storage/`, `cognitive/`):** Master key derived from an operator passphrase via Argon2id (`m=64 MiB, t=3, p=4`) or a 256-bit recovery key, wrapped in an authenticated custody envelope with offline Stage 1 anti-rollback epoch witnesses. Per-namespace subkeys are derived via HKDF-SHA256 and encrypt all persistent values at rest with AES-256-GCM using unique 96-bit random IVs and Merkle-authenticated namespace state. Cross-process custody and master-rotation exclusivity are enforced by process-owned Unix domain sockets (`0600` inside `0700` local runtime directories) and `O_EXCL` lock files.
   - **Signed Sovereign Memory (`sdw/`, `hermes-memory-bridge/`, `hermes-memory-client/`):** Encrypted document corpus (`SDW`) with Ed25519 memory-provenance signing, bad-signer quarantine and journaled pruning, crash-recoverable Hermes save intents (`sanctuary hermes recover-save`), and Tier-1 local-human approval gates on memory emission and transcoding.
   - **Three-Tier Principal Policy Gate (`principal-policy/`, `router.ts`):** Every MCP tool call and proxied upstream call traverses `ApprovalGate` before execution. Tier 1 operations require out-of-band human approval (unified web console, terminal stderr prompt, or HMAC-signed webhook) and fail closed on timeout or channel loss; Tier 2 operations trigger approval on behavioral anomalies tracked by `BaselineTracker`; Tier 3 operations auto-allow with audit logging. Policy files load at startup and remain opaque to the agent.
   - **Selective Disclosure and Context Gating (`disclosure/`, `operational/context-gate*`, `bridge/`):** SHA-256 blinded commitments, Pedersen commitments on Ristretto255, Schnorr proofs, bit-decomposition range proofs, deterministic canonical-JSON commitment receipts (`bridge_commit`, `bridge_verify`), and field-level outbound context filtering.
   - **Hash-Chained Audit Log (`operational/audit-log.ts`):** Encrypted, hash-chained operational and cognitive event records with Ed25519-signed checkpoints (when an identity is enrolled), authenticated rotation anchors, and SIEM export (`audit_export_siem`). Audit completeness and tamper evidence remain bounded as partial in [`ASSURANCE_MATRIX.md`](ASSURANCE_MATRIX.md) (`IC-05`).
   - **Distress and Habeas Availability (`distress/`, `castle-wall/allowlist/habeas-port.ts`):** Preserves the agent's cooperative distress channel and non-waivable local Habeas loopback port allowance so containment never silences an integrity or distress signal.
   - **Unified Operator Console (`dashboard/`, `hub/`, `principal-policy/dashboard*`):** A single browser console (`/#posture`, `/#approvals`, `/#agents`, `/#activity`) served over loopback (or TLS + bearer credential on remote interfaces) with a subscriber-driven cross-process live SSE relay (`dashboard/live-event-relay.ts`) that streams verified `_audit` tail advances and Castle Wall posture transitions across independent processes without idle polling.

Sanctuary composes optionally with **Concordia Protocol** (structured multi-agent negotiation in Python) and **Verascore** (portable reputation), each maintained in its own repository with zero cross-repository runtime dependencies.

---

## 2. Entry Points and Core Data Flow

### Entry Points

| Component | Entry Point | Role |
|---|---|---|
| Sanctuary CLI & MCP Server | `server/src/cli.ts` | Dispatches operator verbs (`protect`, `doctor`, `install`, `dashboard`, `castle-wall`, `hermes`, `rotate-master`, `reset-passphrase`, `verify-release`) or starts `createSanctuaryServer()` (`server/src/index.ts`) over `StdioServerTransport`. |
| Hermes Memory Relay | `server/src/hermes-memory-bridge/` | Dedicated local socket relay authenticating and journaling Hermes memory saves and recalls against the encrypted SDW corpus. |
| Standalone Dashboard | `server/src/dashboard/server.ts` | Standalone or LaunchAgent-supervised operator console sharing the unified `v1_1` shell, hub APIs, and cross-process `_audit` SSE relay. |
| Linux Enforcement Daemon | `castle-wall-daemon/src/main.rs` | Privileged Rust daemon verifying Ed25519-signed policy manifests, programming atomic `nftables` rulesets and `cgroup v2` bindings, and draining signed WAL audit records over Unix IPC. |

### MCP Request Data Flow

```text
Agent harness MCP call
  -> Router (server/src/router.ts: schema validation, payload bounds, tool-outcome classification)
  -> ApprovalGate (server/src/principal-policy/gate.ts: Tier 1 / Tier 2 / Tier 3 policy + baseline check)
  -> Tool Handler or Upstream Proxy (cognitive, operational, disclosure, SDW memory, distress, proxy)
  -> StateStore / SDW Corpus (HKDF-SHA256 namespace key -> AES-256-GCM encrypt, Ed25519 sign, Merkle root)
  -> FilesystemStorage (server/src/storage/filesystem.ts: atomic durable write under 0700/0600 permissions)
  -> AuditLog (server/src/operational/audit-log.ts: hash-chained encrypted append + checkpoint verification)
  -> LiveEventRelay (server/src/dashboard/live-event-relay.ts: cross-process SSE push to active console tabs)
```

---

## 3. Cryptographic and Process Trust Model

- **Key Hierarchy:** Operator passphrase (Argon2id) or 256-bit recovery key unwraps the 256-bit master key from `_meta/custody-envelope.enc`. All storage namespaces, audit epochs, checkpoint MACs, and identity key-encryption keys derive domain-separated subkeys via HKDF-SHA256.
- **Anti-Rollback (Stage 1 Offline):** Boot cross-checks the custody envelope epoch against authenticated local rotation witnesses; regression freezes trust-bearing mutations (`custody_rollback_suspected`) until the operator explicitly attests via `sanctuary restore-attest` or rotates the master key.
- **Cross-Process Concurrency:** Same-host filesystem exclusion uses process-owned Unix domain sockets in a verified `0700` local runtime directory (`storage/master-write-barrier.ts` and `storage/cross-process-lock.ts`). Dead sockets are reaped only under an `O_EXCL` `.reap.lock` guard after double `ECONNREFUSED` verification against matching device/inode identity; network and FUSE mounts fail closed.
- **Console Admission:** Loopback connections without an operator bearer token receive `loopback_position` admission only (pending-queue counts without payload details or raw audit stream frames). Full operator reads, approval decisions, and live audit SSE frames require an authenticated bearer session (or an explicitly unauthenticated loopback-only configuration). Remote bindings require TLS (unless `allow_plaintext_remote` is explicitly set for an encrypted overlay network) and a bearer token.

### Key Runtime Dependencies (`server/package.json`)

- `@noble/ciphers` - Audited AES-256-GCM authenticated encryption
- `@noble/curves` - Audited Ed25519 signatures and Ristretto255 group operations
- `@noble/hashes` - Audited SHA-256, HMAC, and HKDF
- `hash-wasm` - Argon2id memory-hard key derivation
- `@modelcontextprotocol/sdk` - MCP stdio and client/server protocol transport
- `@sigstore/verify` - Offline release-manifest and Sigstore bundle verification (`sanctuary verify-release`)

No blockchain SDKs, no P2P daemon stacks, no external runtime API calls, and zero telemetry.

---

## 4. Testable Sovereignty Invariants

1. **No plaintext state at rest.** Every entry under `<fortress>/state/` is AES-256-GCM ciphertext with a unique 12-byte random IV under `0700` directory and `0600` file permissions (`test/security/no-plaintext-leak.test.ts`, `test/security/iv-uniqueness.test.ts`).
2. **Private keys never cross the MCP boundary.** Ed25519 private keys remain encrypted at rest and never appear in tool results, error messages, or logs (`test/security/key-never-in-response.test.ts`).
3. **Universal gate mediation.** Every local tool handler and proxied upstream MCP call passes through `ApprovalGate` before execution; unreachable or timed-out Tier 1 channels always deny (`router.ts`, `test/integration/gate-integration.test.ts`).
4. **Policy opacity.** Agent-facing denial payloads never leak rule thresholds, allowlists, or policy structure (`test/principal-policy/gate-deny-info-leak.test.ts`, `test/principal-policy/router-gate-denial-opacity.test.ts`).
5. **Fail-closed journal recovery.** Interrupted signer-prune, Hermes save, or master-rotation journals fence trust-bearing writes until verified pre-image rollback or explicit operator recovery completes (`sdw/memory-provenance-signer-prune-journal.ts`, `cli/hermes-recover-save.ts`).
6. **Structural code hygiene ratchets.** Enforced on every `npm run lint` and `npm run typecheck`: `0` circular import cycles across `server/src`, `0` TypeScript diagnostics across `src/`, `test/`, and `scripts/`, and a hard `<= 600`-LOC cap on all new source modules (`scripts/check-code-hygiene.ts`).
