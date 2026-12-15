# Sanctuary Roadmap

Sanctuary installs two security boundaries under an AI agent running on an operator's machine: an operating-system egress firewall the agent cannot opt out of (**Castle Wall**), and an encrypted custody, policy-approval, and hash-chained audit substrate for MCP tool calls and memory (**Charter**).

This roadmap states what Sanctuary ships today with its exact verification bounds, what is next on the `1.9.x` engineering path, and what sits on the longer-term horizon. Detailed release history lives in [`CHANGELOG.md`](CHANGELOG.md). Every trust claim traces to a row in the [Sanctuary Assurance Matrix](ASSURANCE_MATRIX.md) and carries that row's platform, evidence, and gap limits.

Last updated: 2026-12-15. Freshness is enforced in CI: feature pull requests update this file (or carry `roadmap-exempt`), edits to this file advance the date above, and a weekly workflow checks for unreflected feature merges (`.github/workflows/roadmap-freshness.yml`).

---

## Architecture: Castle Wall and Charter

- **Castle Wall (OS-imposed perimeter).** Kernel and system-extension egress filtering below the agent process, scoped to a dedicated OS user account per protected agent under a policy signed by the operator. Traffic to destinations outside the signed policy is dropped by the operating system regardless of prompt injection, tool misuse, or non-cooperation by the agent.
- **Charter (cooperative MCP and custody substrate).** Operator-held Ed25519 signing identity (Argon2id passphrase unlock, per-purpose HKDF subkeys), AES-256-GCM encrypted local state and signed memory at rest, three-tier Principal Policy approval gates with behavioral baseline tracking, secret and prompt-injection screening on mediated calls, and a hash-chained audit trail with signed checkpoints.

---

## Shipped today (`v1.9.0`, npm `latest`)

### 1. One-command harness protection and verified release lifecycle

- **`sanctuary protect` (alias `wrap`).** Wraps Claude Code, Cursor, Hermes, OpenClaw, Cline, Mastra (fixture-tested only; no live Mastra-agent drill recorded), or custom MCP configs (`--wrap <path>`). Backs up existing harness configuration, enrolls passphrase custody in the macOS Keychain or Linux Secret Service, stages private recovery material outside agent reach, and rewrites MCP server entries behind Sanctuary's policy gate (`--passphrase-stdin` supports scripted setup). Wrapping is tested on representative harness paths and remains `partial` in the Assurance Matrix.
- **Agent-guided cold install (`sanctuary install --profile <memory|full> --harness <name> --json`).** Resumable observed-state planner for a local shell-capable agent that pauses at explicit human boundaries for Apple system-extension consent, exact privileged commands, and private recovery-key custody. Fresh-machine end-to-end acceptance remains pending.
- **Cryptographic release verification (`sanctuary verify-release --target <dir>`).** Verifies an installed copy of `@sanctuary-framework/mcp-server` offline against Sigstore npm provenance, Sanctuary's pinned Ed25519 release manifest, and exact archive file contents (bounded as `partial` in the Assurance Matrix; excludes `node_modules` and external npm bin shims).
- **Clean removal (`sanctuary uninstall`).** Removes the enforcement footprint while preserving fortress state, credentials, recovery material, and the audit log by default (`sanctuary protect --unwrap` restores harness config backups; install-and-removal drill evidence remains unproven).

### 2. Castle Wall OS egress enforcement (macOS and Ubuntu 24.04)

- **macOS (`proven` within row bounds).** Developer-ID-signed and notarized `Sanctuary-CastleWall.app` Network Extension, root boot-survival LaunchDaemon, automatic liveness-canary provisioning on `protect`, user-session `install-watch` observer, and exclusive-egress loopback gate primitives. Drill-proven per-uid allow/deny enforcement surviving five attended reboot cycles ([allow/deny](docs/audit/castle-wall-macos-allow-deny-drill-2026-06-11.md), [full scope](docs/audit/castle-wall-macos-fullscope-redrill-2026-06-20.md), [boot survival](docs/audit/castle-wall-macos-boot-survival-redrill-2026-06-22.md)). Current bound: one host and one macOS version drilled; does not yet emit a producer-signed per-rule, per-flow audit trail.
- **Linux (`proven` on Ubuntu 24.04 x86-64 only).** Separate [Castle Wall Linux 0.1.0-1](https://github.com/eriknewton/sanctuary-framework/releases/tag/castle-wall-linux-0.1.0-1) package (netfilter / NFQUEUE per-account enforcement), drill-proven across three fresh Ubuntu 24.04 x86-64 servers and five reboots per server with independent two-reviewer adjudication ([2026-10-04 drill](docs/audit/castle-wall-linux-install-grade-drill-2026-10-04.md)). Current bound: checksum-verified pre-release artifact; fault-injection witnesses, real-agent harness drills, DNS/DoH/DoT hostname attribution, upgrade/removal drills, and other distributions or architectures remain unproven.

### 3. Encrypted custody, signed Hermes/SDW memory, and hash-chained audit

- **Operator-rooted keys and encrypted state.** Argon2id master-key derivation, HKDF purpose subkeys, AES-256-GCM state encryption at rest (`proven (tests)`), anti-rollback restore attestation (`sanctuary restore-attest`), writer-verified state reads (`state_disclose_unattributed` for Tier 1 owner recovery of unattributed legacy entries), and hybrid Ed25519 + ML-DSA (FIPS 204) signature support on the crypto-agility path. Host compromise and data transmitted to inference providers are outside the stored-state confidentiality guarantee.
- **Hermes and Sovereign Data Warehouse (SDW) memory protection.** Dedicated encrypted memory bridge for Hermes (`protect --hermes-memory`, owner CLI inspection/deletion verbs `memory-report`, `memory-show`, `memory-delete`, and read-only `#evidence` metadata timeline on the dashboard that never serves passage plaintext) plus SDW working-state, query-history, and document-corpus stores with secret-blocking write gates and Tier 1 `sdw_export` / `sdw_import`.
- **Tamper-evident audit chain and offline evidence snapshots.** Hash-chained, encrypted `_audit` records with signed identity checkpoints, concurrent checkpoint verification caching, offline `sanctuary audit-chain repair-plan`, and signed `sanctuary export-evidence` / `export-evidence-trust` snapshots (including split operator/daemon store statements). On-host audit completeness and tamper evidence remain `partial` in the Assurance Matrix (**IC-05**) pending captured drill closure.

### 4. Three-tier Principal Policy gates and local operator console

- **Principal Policy (`~/.sanctuary/principal-policy.yaml`).** Frozen at server startup and concealed from denial responses: Tier 1 (mandatory human approval), Tier 2 (behavioral anomaly baseline triggers), and Tier 3 (explicitly allowlisted, audit-logged). Unclassified tools fail closed to Tier 1.
- **Persistent local operator console (`sanctuary dashboard install-service`).** Loopback web console (`127.0.0.1:3501`) with restart-persistent operator token, confirmed per-agent protection badges, grouped blocked-destination **Inspect** drawer (kernel drop basis, matched rule ID, protocol, IP, UID, PID), durable approval queue/history, and live Hermes memory evidence.
- **Credential surrogacy foundation (Slice 1a).** `sanctuary secrets surrogate` (`add`, `list`, `remove`, `unlock`, `lock`, `status`, `events`) binds secrets to a dedicated helper under zeroed core-dump limits so agent environments hold placeholders rather than raw credentials.

---

## Coming next (`1.9.x`)

1. **Operator console UX and workflow clarity.** Streamlining the Overview, Enforcement, Evidence, and Policies views from live operator usage on macOS so posture readings, blocked-connection explanations, and policy edits require zero guesswork.
2. **Producer-signed, per-flow rule-attributed wall audit.** Wiring end-to-end producer signing and `castle-wall audit-verify` drills on signed macOS hardware (plus emission-stall watchdog drills) to upgrade wall evidence from aggregate allow/deny counts to unforgeable per-decision audit records.
3. **Local audit-chain tamper-evidence and same-account containment hardening.** Closing remaining on-host audit-chain tamper-evidence gaps (**IC-05**) with captured drills, and hardening cooperative same-account containment residuals (**CR-1806A**).
4. **Linux Castle Wall expansion.** Signed release/apt distribution for the Linux package, real-agent harness drills on Ubuntu 24.04, fault-injection witnesses, DNS/hostname attribution, and second-distribution coverage.
5. **Credential surrogacy slices 1b, 2, and password-manager unlock.** Per-agent egress-gate placeholder substitution bound strictly to the authorized destination host (forward proxy + non-pinned TLS termination, drilled across reboots), followed by 1Password CLI/SDK vault binding and macOS Touch ID helper unlock.

---

## Horizon

Items acknowledged as natural extensions of the local containment substrate, sequenced strictly behind `1.9.x` enforcement and UX maturity:

- **Castle Wall on Windows.** Windows Filtering Platform (WFP) per-account backend, held to the same captured multi-reboot drill bar as macOS and Ubuntu 24.04 before any public enforcement claim moves, alongside crash-recoverable Windows cross-process custody locking.
- **Hardware-backed key custody.** Apple Secure Enclave and Linux TPM 2.0 master-key custody options so local key material cannot be extracted as a portable file.
- **Inbound network blocklist composition.** Optional inbound connection filtering on top of the outbound Castle Wall using operator-local blocklists.

---

## Non-dependency posture and contributing

Sanctuary is a standalone local security substrate with zero required external service dependencies. Optional integrations with [Concordia Protocol](https://github.com/eriknewton/concordia) (structured commitment receipts) and [Verascore](https://github.com/eriknewton/verascore) (portable reputation attestations) remain off by default, and neither repository imports Sanctuary.

Bug reports, threat-modeling reviews, and small fixes land via GitHub issues and pull requests; larger changes start from a short design brief approved by the maintainer. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).

Maintainer: Erik Newton.
