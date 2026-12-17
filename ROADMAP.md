# Sanctuary Roadmap

Sanctuary installs two security boundaries under an AI agent running on an operator's machine: an operating-system egress firewall the agent cannot opt out of (**Castle Wall**), and an encrypted custody, policy-approval, and hash-chained audit substrate for MCP tool calls and memory (**Charter**).

This roadmap states what Sanctuary ships today with its exact verification bounds, what is next on the `1.9.x` engineering path, and what sits on the longer-term horizon. Detailed release history lives in [`CHANGELOG.md`](CHANGELOG.md). Every trust claim traces to a row in the [Sanctuary Assurance Matrix](ASSURANCE_MATRIX.md) and carries that row's platform, evidence, and gap limits.

Last updated: 2026-12-17. Freshness is enforced in CI: feature pull requests update this file (or carry `roadmap-exempt`), edits to this file advance the date above, and a weekly workflow checks for unreflected feature merges (`.github/workflows/roadmap-freshness.yml`).

---

## Architecture: Castle Wall and Charter

- **Castle Wall (OS-imposed perimeter).** Kernel and system-extension egress filtering below the agent process, scoped to a dedicated OS user account per protected agent under a policy signed by the operator. Proven within the Assurance Matrix bounds on macOS (Dev-ID-signed Network Extension; one host and one OS version; not an audited per-rule, per-flow trail) and on Ubuntu 24.04 x86-64 only (through the separate [Castle Wall Linux 0.1.0-1](https://github.com/eriknewton/sanctuary-framework/releases/tag/castle-wall-linux-0.1.0-1) pre-release package, not the npm package); roadmapped on Windows, where nothing enforces today.
- **Charter (cooperative MCP and custody substrate).** Operator-held Ed25519 signing identity (Argon2id passphrase unlock, per-purpose HKDF subkeys), AES-256-GCM encrypted local state and signed memory at rest, three-tier Principal Policy approval gates with behavioral baseline tracking, and a hash-chained audit trail with signed checkpoints (`partial` in the Assurance Matrix, **IC-05**).

---

## Shipped today (`v1.9.1`, npm `latest`)

### 1. One-command harness protection and verified release lifecycle

- **`sanctuary protect` (alias `wrap`).** Wraps Claude Code, Cursor, Hermes, OpenClaw, Cline, Mastra (fixture-tested only; no live Mastra-agent drill recorded), or custom MCP configs (`--wrap <path>`). Backs up existing harness configuration, enrolls passphrase custody in the macOS Keychain or Linux Secret Service, stages private recovery material outside the fortress and omits it from agent transcripts (pending operator private custody), and rewrites MCP server entries behind Sanctuary's policy gate (`--passphrase-stdin` supports scripted setup). Wrapping is tested on representative harness paths and remains `partial` in the Assurance Matrix. Windows can open an already-enveloped fortress for authenticated custody read with an available credential, while custody creation, migration, rekey, reset, and `restore-attest` remain unavailable until a crash-recoverable cross-process lock is implemented; install readiness stays fail-closed.
- **Agent-guided cold install (`sanctuary install --profile <memory|full> --harness <name> --json`).** Resumable observed-state planner for a local shell-capable agent that pauses at explicit human boundaries for Apple system-extension consent, exact privileged commands, and private recovery-key custody. Fresh-machine end-to-end acceptance remains pending.
- **Cryptographic release verification (`sanctuary verify-release --target <dir>`).** Fetches the four published records for a version from `registry.npmjs.org` and GitHub Releases over HTTPS (failing closed on any network failure), verifies Sigstore npm provenance offline against a committed trusted root and the release manifest against Sanctuary's pinned Ed25519 key, and compares every installed file against the signed archive (requires Node.js `^22.22.2`, `^24.15.0`, or `>=26.0.0`; bounded as `partial` in the Assurance Matrix; run from an already-trusted copy; excludes `node_modules`, file modes, and external npm bin launchers).
- **Clean removal (`sanctuary uninstall`).** Removes the enforcement footprint while preserving fortress state, credentials, recovery material, and the audit log by default (`sanctuary protect --unwrap` restores harness config backups; no Assurance Matrix row cites a captured install-and-removal drill, so what `uninstall` preserves and removes remains unproven).

### 2. Castle Wall OS egress enforcement (macOS and Ubuntu 24.04)

- **macOS (`proven` within row bounds).** Developer-ID-signed and notarized `Sanctuary-CastleWall.app` Network Extension, root boot-survival LaunchDaemon, automatic liveness-canary provisioning on `protect`, and user-session `install-watch` observer. Drill-proven per-uid allow/deny enforcement surviving five attended reboot cycles ([allow/deny](docs/audit/castle-wall-macos-allow-deny-drill-2026-06-11.md), [full scope](docs/audit/castle-wall-macos-fullscope-redrill-2026-06-20.md), [boot survival](docs/audit/castle-wall-macos-boot-survival-redrill-2026-06-22.md)). Current bound: one host and one macOS version drilled; does not yet emit a producer-signed per-rule, per-flow audit trail.
- **Linux (`proven` on Ubuntu 24.04 x86-64 only).** Separate [Castle Wall Linux 0.1.0-1](https://github.com/eriknewton/sanctuary-framework/releases/tag/castle-wall-linux-0.1.0-1) package (netfilter / NFQUEUE per-account enforcement, not part of the npm package), drill-proven across three fresh Ubuntu 24.04 x86-64 servers and five reboots per server with independent two-reviewer adjudication ([2026-10-04 drill](docs/audit/castle-wall-linux-install-grade-drill-2026-10-04.md)). Current bound: checksum-verified pre-release artifact; fault-injection witnesses, real-agent harness drills, DNS/DoH/DoT hostname attribution, upgrade/removal drills, and every other distribution or architecture remain unproven.

### 3. Encrypted custody, signed Hermes/SDW memory, and hash-chained audit

- **Operator-rooted keys and encrypted state.** Argon2id master-key derivation, HKDF purpose subkeys, AES-256-GCM state encryption at rest (`proven (tests)`), anti-rollback restore attestation (`sanctuary restore-attest`; complete rollback resistance remains `partial`), and writer-verified state reads (`state_disclose_unattributed` provides Tier 1 owner recovery for unattributed legacy entries in ordinary user namespaces). Hybrid Ed25519 + ML-DSA (FIPS 204) primitives are implemented in `crypto-suite-registry`, while operational hybrid signing across fortress records remains roadmapped. Hardware-backed custody and host-compromise confidentiality are unproven, and inference providers receive the data sent to them.
- **Hermes and Sovereign Data Warehouse (SDW) memory protection.** Dedicated encrypted memory bridge for Hermes (`protect --hermes-memory`, owner CLI inspection/deletion verbs `memory-report`, `memory-show`, `memory-delete`, and read-only `#evidence` Agent Memory timeline on the dashboard with operator-authenticated passage inspection via `GET /api/posture/hermes-memory/passage` that decrypts and verifies Ed25519 provenance without mutating vault bytes; attended real-Mac acceptance on a live Hermes install remains pending) plus SDW working-state, query-history, and document-corpus stores with secret-blocking write gates and non-relaxable Tier 1 `sdw_export` / `sdw_import` (`sdw_import` requires a transactional backend and refuses on the shipped filesystem fortress today; post-export deletion is not yet shipped).
- **Tamper-evident audit chain and offline verification verbs.** Hash-chained, encrypted `_audit` records with signed identity checkpoints, concurrent checkpoint verification caching, offline `sanctuary audit-chain verify`, `sanctuary audit-chain export`, and `sanctuary audit-chain repair-plan` CLI verbs, and decrypted `audit_export_siem` exports. On-host audit completeness and tamper evidence remain `partial` in the Assurance Matrix (**IC-05**) pending captured drill closure.

### 4. Three-tier Principal Policy gates and local operator console

- **Principal Policy (`~/.sanctuary/principal-policy.yaml`).** Frozen at server startup and concealed from denial responses: Tier 1 (mandatory human approval), Tier 2 (behavioral anomaly baseline triggers; flags configured deviations and does not establish whether an agent is compromised), and Tier 3 (explicitly allowlisted, audit-logged). Unclassified tools fail closed to Tier 1. Approval gating is proven by software tests, with no installed operator-surface approval drill recorded yet.
- **Persistent local operator console (`sanctuary dashboard`, plus `sanctuary dashboard install-service` on macOS non-root user sessions).** Shipped in `v1.9.0` and refined in `v1.9.1`: loopback web console (`127.0.0.1:3501`) with restart-persistent operator token via the macOS login service, macOS per-agent protection readings that stay green while the armed Castle Wall extension is actively enforcing (carrying their evidence timestamp and distinguishing uncommissioned `Canary: Not provisioned` hosts from degraded enforcement), grouped blocked-destination **Inspect** drawer displaying recorded wall block metadata (on macOS, diagnostic UI over per-uid allow/deny events rather than a producer-signed per-rule, per-flow audit trail), live approval queue with durable decision history, and Agent Memory timeline with operator-authenticated passage inspection. Attended real-Mac login/restart and live-install acceptance runs remain pending across these console surfaces.
- **Credential surrogacy (Slices 1a, 1b-i, and 1b-ii, macOS, `partial`).** `sanctuary secrets surrogate` (`add`, `list`, `remove`, `unlock`, `lock`, `status`, `events`), helper arming under zeroed core-dump limits, and forward-mode egress-gate placeholder substitution, outbound SDK telemetry-header stripping (`x-stainless-*`, `x-client-*`, `x-telemetry-*`, `x-sdk-version`, `x-goog-api-client`, `anthropic-client-*`, `openai-client-*`) and SDK `User-Agent` normalization, fail-closed outbound Secret-Floor screening over unswapped targets, headers, and bounded identity-coded request bodies, misroute refusal, helper-state degrade, and single-response echo scanning are built and test-proven on macOS. Bounded as `partial` in the Assurance Matrix pending the real-secret macOS reboot drill: `CONNECT` tunnels do not swap placeholders, transformed or later-response values remain outside detection, per-request gate events log to the root-readable gate log rather than the audit chain, and Linux has no surrogate path today.

---

## Coming next (`1.9.x`)

1. **Operator console UX and workflow clarity.** Streamlining the Overview, Enforcement, Evidence, and Policies views from live operator usage on macOS (plus closing attended Mac login/restart and Hermes acceptance drills) so posture readings, blocked-connection explanations, and policy edits require zero guesswork.
2. **Producer-signed, per-flow rule-attributed wall audit.** Wiring end-to-end producer signing, emission-stall watchdog drills, and `castle-wall audit-verify` drills on signed macOS hardware (alongside signed-host drills for the built exclusive-egress loopback gate) to upgrade wall evidence from aggregate allow/deny counts to unforgeable per-decision audit records.
3. **Local audit-chain tamper-evidence, MCP boundary screening, and Path B microVM containment.** Closing remaining on-host audit-chain tamper-evidence gaps (**IC-05**) with captured drills, hardening cooperative same-account containment residuals (**CR-1806A**) alongside captured signed-guest operational drills for the software-tested Path B NIC-less macOS `Virtualization.framework` microVM launcher and Ed25519-signed-policy `virtio-vsock` host gate (`sanctuary castle-wall microvm serve-gate`, [`docs/castle-wall-macos-microvm.md`](docs/castle-wall-macos-microvm.md)), and screening MCP-proxied tool results with heuristic prompt-injection labels (bounded to MCP-proxied calls; content a harness fetches directly outside MCP is not mediated).
4. **Linux Castle Wall expansion.** Signed release/apt distribution for the Linux package, real-agent harness drills on Ubuntu 24.04, fault-injection witnesses, DNS/hostname attribution, and second-distribution coverage.
5. **Credential surrogacy drill, Slice 2 TLS termination, and password-manager unlock.** Capturing the armed macOS real-secret and reboot drill over the built forward-mode surrogate gate, adding Slice 2 non-pinned TLS termination for clients with hardcoded `https://`, and wiring 1Password CLI/SDK vault binding plus macOS Touch ID helper unlock.

---

## Horizon

Items acknowledged as natural extensions of the local containment substrate, sequenced strictly behind `1.9.x` enforcement and UX maturity:

- **Castle Wall on Windows.** Windows Filtering Platform (WFP) per-account backend, held to the same captured multi-reboot drill bar as macOS and Ubuntu 24.04 before any public enforcement claim moves, alongside crash-recoverable Windows cross-process custody locking to unlock Windows custody creation and mutation.
- **Hardware-backed key custody and operational post-quantum signing.** Apple Secure Enclave and Linux TPM 2.0 master-key custody options, plus wiring the `crypto-suite-registry` hybrid Ed25519 + ML-DSA (FIPS 204) primitives into operational fortress and checkpoint signing.
- **Inbound network blocklist composition.** Optional inbound connection filtering on top of the outbound Castle Wall using operator-local blocklists.

---

## Non-dependency posture and contributing

Sanctuary is a standalone local security substrate with zero required external service dependencies. Optional external protocols such as [Concordia Protocol](https://github.com/eriknewton/concordia-protocol) (structured commitment receipts) and [Verascore](https://github.com/eriknewton/verascore) (portable reputation attestations) live in their own repositories; neither is required by Sanctuary, and neither repository imports Sanctuary.

Bug reports, threat-modeling reviews, and small fixes land via GitHub issues and pull requests; larger changes start from a short design brief approved by the maintainer. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).

Maintainer: Erik Newton.
