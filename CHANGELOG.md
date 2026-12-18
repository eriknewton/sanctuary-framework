# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/).

## [Unreleased]

### Next Castle Wall Linux package (not in 0.1.0-1)

- `sanctuary-linux policy-install`, `start` and `enable` refuse a policy whose `scope.agent_ids` entries are not the confined `uid-<agent uid>` form for the installed agent uid. An install carrying another form must re-sign its policy with the `uid-<uid>` form and reinstall it; `start` and `enable` refuse until then.

### `@sanctuary-framework/quickstart` 0.2.0 (separate npm package, not in this release)

- `@sanctuary-framework/quickstart` 0.2.0: publishing is opt-in. In a terminal it shows the destination and the exact request body and asks `[y/N]` (default No); `--publish` publishes without asking, `--no-publish` never publishes, and a run without a terminal does not publish unless `--publish` is given. The local identity exists before the publish decision in every case. A saved identity in `~/.sanctuary/quickstart-identity.json` is reused and never rewritten; `--new-identity` mints a fresh one after copying the old file to a backup.

## [1.9.2] - 2026-12-18

Stable release on npm's `latest` channel (`@sanctuary-framework/mcp-server@1.9.2`), promoting the Path B NIC-less Apple Silicon `Virtualization.framework` microVM containment lane to `proven` within its Assurance Matrix bounds, shipping operational post-quantum hybrid `Ed25519 + ML-DSA-87` (`ed25519+ml-dsa-87-v1`) primary fortress identities, dual-signed rotation, hybrid audit checkpoints, and `IC-05` `signed_checkpoint_high_water` verification (`partial`), adding zero-CA loopback `*_BASE_URL` Credential Surrogate routing (`partial` on macOS), and recording the clean-Mac `v1.9.1` release verification audit record. No claim goes beyond the bounded rows of the [Assurance Matrix](ASSURANCE_MATRIX.md).

### Path B NIC-less Apple Silicon microVM containment (`proven` within row bounds)

- **Signed operator-policy `serve-gate`, `"connect_egress"` TCP tunneling, and `N=3` Apple Silicon operational drill.** Added `sanctuary castle-wall microvm serve-gate` bound to an Ed25519-signed `active_policy.v1` manifest (monotonic `manifest_version` and high-water restart floor, fail-closed durable JSONL critical audit sink, and `"connect_egress"` pinned-IP TCP tunneling), `scripts/build-path-b-guest-bundle.sh` (timestamp-normalized Alpine `v3.21` `linux-virt` `arm64` guest bundle builder, producing the SHA-256-pinned `6.12.120-0-virt` guest bundle used in the drill), static Rust `sanctuary-microvm-init` PID 1 and `sanctuary-jail --profile plugin-v1` (`AF_VSOCK`, `AF_INET`, `AF_INET6`, `AF_NETLINK`, and `AF_PACKET` denied with `EPERM`), and the `N=3` cold-boot Apple Silicon Mac mini (`Apple M4`, macOS `26.6.2`, `uid=501`, zero `sudo`, zero System Extension) operational drill (`docs/audit/castle-wall-macos-path-b-microvm-drill-2026-12-17.md`). Bounded by Row 24 of the Assurance Matrix: ad-hoc-entitled CLI `CastleWallMicroVMLauncher` not yet bundled in the notarized macOS `.app`, single M4 macOS `26.6.2` host and pinned guest bundle, operator-pinned guest `initramfs`/`rootfs` required for inner `sanctuary-jail` execution (`pinned_guest_image_required`) with same-UID host processes inside the operator's host trust boundary, and probe workload without multi-hour live-harness or host-reboot soak.

### Post-quantum hybrid `Ed25519 + ML-DSA-87` signing and `IC-05` audit-chain verification (`partial`)

- **CNSA 2.0 / FIPS 204 hybrid identities, dual-signed rotation, and hybrid audit checkpoints.** Added operational `ed25519+ml-dsa-87-v1` primary fortress identities (`sanctuary identity create --suite ed25519+ml-dsa-87-v1` or `--pq`), classical-to-hybrid and dual-signed hybrid-to-hybrid rotation (`sanctuary identity rotate` and MCP `identity_rotate` on existing hybrid identities), master-key rotation re-wrapping of `encrypted_pq_private_key`, suite-bound hybrid audit checkpoints (`signature_suite` inside the signed preimage), chain-embedded `signed_checkpoint_high_water` anti-replay commitments bound under MAC-authenticated `__head_anchor`, offline `sanctuary audit-chain verify --pq-public-key`, and the captured 203-entry, 3-checkpoint Apple Silicon macOS CLI tamper drill across 5 negative tamper cases (`docs/audit/audit-chain-pqc-tamper-drill-2026-12-17.md`, **IC-05**). Audit-chain tamper evidence remains `partial` in the Assurance Matrix for off-host whole-store erasure or rollback, pre-entry tail truncation, uncheckpointed offline tails without custody MAC, and multi-chain split-daemon exports (**IC-05-DG**), and non-checkpoint fortress records remain classical Ed25519.

### Zero-CA loopback `BASE_URL` Credential Surrogate routing and release verification (`partial`)

- **Zero-CA loopback `*_BASE_URL` routing (`partial` on macOS).** Added `/__sanctuary_upstream/t/<gen>.<secret>/<host>/<path>` (plus `h` header fallback and dot-segment traversal rejection) and automatic `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `OPENROUTER_BASE_URL`, `GEMINI_BASE_URL`, and `GOOGLE_GEMINI_BASE_URL` wrapper exports so unmodified frontier SDKs route over plain loopback HTTP without custom TLS CA trust while receiving placeholder substitution, SDK telemetry-header stripping, and fail-closed Secret-Floor and Gazetteer screening before upstream HTTPS relay (bounded as `partial` pending the real-secret macOS reboot drill; `CONNECT` tunnels do not swap placeholders, and no public product-copy claim ships until that drill is captured).
- **Clean-Mac `v1.9.1` release verification record.** Recorded end-to-end `sanctuary verify-release` and `Sanctuary-CastleWall.app.zip` (`62328f0a1b1a2e3dc38c60b21a44c9c1b906a1e6e92c4bd06b8b23e76d8a7dc5`) verification on Apple Silicon macOS (`docs/audit/verify-release-macos-2026-12-17.md`).

## [1.9.1] - 2026-12-16

Stable release on npm's `latest` channel (`@sanctuary-framework/mcp-server@1.9.1`), streamlining the local operator console, adding operator-authenticated Agent Memory passage inspection, adding forward-mode Credential Surrogate outbound SDK telemetry-header stripping and fail-closed Secret-Floor body screening, landing the software-tested Path B NIC-less macOS `Virtualization.framework` microVM containment lane, and aligning public site and Assurance Matrix documentation with shipped scope. No claim goes beyond the bounded rows of the [Assurance Matrix](ASSURANCE_MATRIX.md).

### Commitments changed

- C-08 (correction): narrowed from the retired `sanctuary exit` unified exit bundle to the shipped separate export paths (`sanctuary audit-chain export`, `state_export`, and `sdw_export`), backed by `State envelope integrity / default verify-on-read` and `Tamper-evident audit chain`.

### Operator console, idle-wall liveness, and Agent Memory passage inspection

- **Console surface cleanup and `producer-reverify` memoization.** Removed retired tabs and unwired rows (`Machines`, `Ownerless`, `At risk`, unwired `Enforcement` rows, `Query privacy`, `All time`, and `deployment/mode: unavailable` chips), moved the Theme toggle into Settings, surfaced unwrapped harnesses detected on disk so `Agents` counts reconcile, and cached Ed25519 `producer-reverify` results by record digest so warm `/api/posture/home` reads avoid redundant signature verification across multi-thousand-checkpoint audit chains.
- **Idle-wall protection liveness and Agent Memory inspect drawer.** Preserved green `Protected` status while the armed Castle Wall extension is actively enforcing during idle agent periods (displaying the last evidence timestamp and neutral `Canary: Not provisioned` status on uncommissioned hosts), generalized the Evidence memory section to **Agent Memory**, and added operator-bearer-authenticated read-only passage decryption and Ed25519 provenance verification (`GET /api/posture/hermes-memory/passage`, deriving canonical `fortressIdFromStoragePath`) so clicking a stored memory row displays its passage text without mutating vault bytes.

### Credential Surrogate, Path B microVM lane, and runtime hygiene

- **Forward-mode Credential Surrogate outbound hygiene (`partial` on macOS).** Added SDK telemetry-header stripping (`x-stainless-*`, `x-client-*`, `x-telemetry-*`, `x-sdk-version`, `x-goog-api-client`, `anthropic-client-*`, `openai-client-*`, preserving functional protocol and routing headers such as `anthropic-version`, `anthropic-beta`, `openai-beta`, `openai-organization`, and `openai-project`), SDK `User-Agent` normalization, and fail-closed Secret-Floor (`SECRETS_FLOOR_VERSION = 2026-12-15.ym-olympus-v2.1`) and Gazetteer screening on unswapped targets, headers, and bounded identity-coded JSON request bodies routed through the local Credential Surrogate.
- **Path B NIC-less macOS microVM containment software lane (`partial`).** Added the `Virtualization.framework` NIC-less Linux microVM launcher, single host `virtio-vsock` gate, and guest `seccomp-deny-AF_VSOCK` plan (`docs/castle-wall-macos-microvm.md`); bounded as `partial` in the Assurance Matrix pending production Castle Wall daemon boot wiring, signed operator-policy loading into `MicrovmHostGateServer`, and captured on-hardware macOS operational drills with a signed guest image.
- **Runtime and documentation hygiene.** Decomposed `operational/audit-log.ts` into focused `operational/audit/*` submodules, fixed Linux `dash` `ulimit -c 0` `RLIMIT_CORE` `EINVAL` handling in process containment, recorded the clean-Mac `1.9.0` `verify-release` audit record (`docs/audit/verify-release-macos-2026-12-15.md`), and pruned retired tombstones from `ASSURANCE_MATRIX.md`, `docs/.well-known/product-facts.json`, and `sanctuaryprotocol.ai`.

## [1.9.0] - 2026-12-14

Stable release on npm's `latest` channel (`@sanctuary-framework/mcp-server@1.9.0`), promoting the 1.9.0 release-candidate line (`rc.1` through `rc.6`) together with post-`rc.6` macOS custody, liveness-canary, Hermes re-homing, and operator-console stabilization. No claim goes beyond the bounded rows of the [Assurance Matrix](ASSURANCE_MATRIX.md).

### Stabilization since 1.9.0-rc.6

- **macOS active-config symlink custody and automatic liveness canary provisioning.** Resolved Darwin `/tmp` to `/private/tmp` system-symlink handling in `O_NOFOLLOW` active-config custody, added automatic macOS Castle Wall liveness-canary provisioning during `sanctuary protect` when root custody is available, and updated Dashboard liveness badges to distinguish `Canary: Not provisioned` from enforcement degradation.
- **Re-homed Hermes configuration path rewriting.** `sanctuary protect --hermes` now rewrites moved operator-home credential paths inside `.hermes/config.yaml` (and reverses them on rollback, preserving conflict copies and rollback error accounting) under descriptor-verified directory and file custody.
- **Calm operator console Overview and blocked-connection Inspector.** Added 16-way concurrent reads, per-pass signer-key memoization, and byte-hash signature verification caching for audit checkpoints so 10,000+ checkpoint stores complete within the posture digest budget without 10-second Overview flashing; patched ticking relative timestamps in place without scroll resets; grouped duplicate blocked destinations with attempt counts and an **Inspect** drawer showing `0 bytes` kernel pre-handshake drop basis, matched rule ID, protocol, resolved IP, origin UID, and process PID; folded secondary repeat and partial-24h rotated-log tables into accordions; and added an explicit **Refresh protection check** action in the posture seal popover.

## [1.9.0-rc.6] - 2026-12-13

Pre-release on npm's `next` channel; the stable `latest` channel stays at 1.8.4 until 1.9.0 ships. Consolidates the operator console onto one unified surface, adds a read-only Hermes memory save and recall activity view on the Evidence page, keeps the standalone macOS dashboard running as a login service with durable approval history, shows each enrolled agent as confirmed protected or with a specific reason why confirmation is unavailable, simplifies the runtime and custody lock implementation while dropping 19 external runtime dependencies and upgrading `tar` to 8.1.7, and carries privilege-boundary, approval-handling, and macOS wall transport hardening. No signed macOS app is attached to this preview yet; the v1.8.4 app does not pair with it. CI and test-only changes carry no notes line. Everything else in the rc.5, rc.4, rc.3, rc.2 and rc.1 notes below still applies.

### Operator console and Hermes memory evidence

- **Hermes memory activity on the Evidence page.** `/posture/evidence` and `#evidence` on the unified console include an operator-authenticated, read-only Hermes memory section (`GET /api/posture/hermes-memory`) showing up to the 50 newest save, recall, refused-save, unsettled-save, and owner-delete events across dedicated Hermes memory fortresses. Bridge admissions are paired against durable corpus key presence without reading or serving saved passage text. Attended real-Mac acceptance on a live Hermes install remains pending.
- **Confirmed agent protection or a named reason.** Agents enrolled with `protect` appear in the dashboard, a locked-down agent stays shown as locked down, and Overview and the Agents page show confirmed macOS protection with its evidence time while enforcement evidence is current, or state a specific reason confirmation is unavailable. Confirmation expires when the evidence does.
- **Blocked outbound traffic on Overview.** Overview shows blocked outbound connections counted today and the newest blocked destinations from the last hour, with times and separate repeat reports. Retained records can supply these counts, with their available time range stated on the page.
- **Persistent macOS dashboard service and durable approval history.** `sanctuary dashboard install-service` keeps the standalone dashboard at one loopback address on a Mac with an operator token that survives restarts, `sanctuary dashboard unlock` opens a locked service, and approvals history survives restarts with distinct labels for human and automatic decisions and unverified history marked clearly. Attended Mac login and restart acceptance remains pending.
- **Unified trust-anchor comparison and quieter steady refreshes.** With the boot service installed, the dashboard makes the same trust-anchor comparison as `status`, Overview stays visible while refreshing and identifies feeds unavailable in standalone mode, unchanged reads no longer add harness-scan audit entries, and audit checks finish sooner on large logs.

### Runtime simplification, locks, and dependencies

- **Leaner runtime and direct Unix socket custody locks.** Removed unused experimental and preview modules from the server package, reduced direct runtime npm dependencies to 12 packages (upgrading `tar` to 8.1.7 and refreshing `ws` and `cross-spawn`), and replaced subprocess lock helpers with direct process-owned Unix domain socket locks and cross-process live SSE audit notifications.
- **Full lock waiting budget under contention.** Local lock acquisition, key-rotation barriers, and abandoned-lock cleanup use their full configured waiting time on busy machines instead of refusing early, and a second `sanctuary protect` keeps the agent's dedicated account.

### Security

- Privilege-boundary, approval handling, and macOS wall transport hardening; a notice with affected and fixed versions follows under the coordinated-disclosure terms in SECURITY.md.

## [1.9.0-rc.5] - 2026-12-03

Pre-release on npm's `next` channel; the stable `latest` channel stays at 1.8.4 until 1.9.0 ships. Adds Castle Wall health reporting on macOS, which changes what `castle-wall status` exits with on macOS and Linux, requires an established producer profile (including a mounted `/proc`) on Linux, adds two evidence export commands and `sanctuary verify-release`, lets an operator bind each agent session to an identity and gives the agent one fixed refusal while the cause goes to the operator, lets an agent hand a summary task to the local model with the result shown only to the operator, publishes the commitments ledger, improves `protect --hermes-memory` compatibility with Hermes-generated configuration, makes Hermes memory save ordinary Telegram messages by default with owner tools to report, show and delete what was saved, and carries groundwork merged since rc.4 that cannot be enabled in this release. No signed macOS app is attached to this preview yet; the v1.8.4 app does not pair with it. CI and test-only changes carry no notes line. Everything else in the rc.4, rc.3, rc.2 and rc.1 notes below still applies.

### Castle Wall health reporting: exit codes change (macOS and Linux)

- **`castle-wall status` and `castle-wall full-status` now exit 0 only when wall evidence is fresh and complete.** A running daemon alone no longer exits 0. Both commands exit 3 when the wall reads degraded or its evidence is near expiry (for example after a recent restart or an audit lock recovery), and exit 1 in every other case. **In rc.5, expect exit 1 from both commands on every install.** Commissioning is an attended step with no shipped command yet, and no signed app is attached, so no rc.5 install can reach a healthy reading. The Linux change is in the Linux section below. `install-full --preflight` checks for a stable Node path before any change.
- **New `castle-wall liveness-status`.** It reports wall, agent and coverage separately from stored evidence. Doctor and `sanctuary status` take their wall, agent and coverage readings from the same evaluator, and the dashboard and posture pages show English badges whose readings expire when evidence stops. `sanctuary doctor` reports a failing check, and exits 1, on a Mac whose full daemon has started recording and whose wall does not read OK.
- **New wall observer (macOS).** `castle-wall install-watch` installs it and `castle-wall uninstall-watch` removes it. Installing it does not commission the wall. On an install with no liveness configuration, which is every fresh rc.5 install because no shipped command writes one, `install-watch` stages no canary and exits 5. After commissioning, the canary needs two commands run as root, which the CLI prints. Missing monitoring reads the wall DOWN, while an agent that is not monitored reads UNMONITORED.
- **The full daemon reports its own audit lock recoveries.** It records audit write-lock recoveries it observes in its own process, and the wall reads degraded for the history window after one. A recovery that ends the daemon is reported as a recent restart. The daemon also maintains `liveness/daemon.json.publisher` alongside its stored liveness record.
- **Scheduled checkpoints on an installed full wall use the signer client the wall already resolved**, and the install preflight reports its path. This is not yet drilled on an installed service.
- The optional Telegram liveness probe bounds the full request sequence and response size and validates reply fields.

### macOS Castle Wall daemon and extension

- **The macOS daemon keeps its discovery file current while it runs.** It renews the record the content-filter extension uses to find it every six hours, so a daemon that has run for days stays discoverable after macOS's routine cleanup of temporary files. One daemon per machine is the supported setup.
- **The macOS extension accepts the wall's signed policy updates from a current daemon.** It checks each update exactly as the daemon sent it, refuses a signed field it does not know by name, and refuses an update older than the policy in force, which keeps enforcing. That last check holds across a restart while the extension's saved copy of the policy is intact. This change is in the extension, which reaches a Mac only in a signed macOS app; none is attached to rc.5.

### Linux: `castle-wall status` exits 1, and startup needs an established producer profile

- **On Linux, `castle-wall status` now exits 1 where it exited 0 before**, because wall health reporting is macOS-only and reads unsupported elsewhere.
- **On Linux, `sanctuary wrap`, `sanctuary protect` and `castle-wall daemon` refuse to start when the producer profile cannot be established**: `/proc` not mounted, an untrusted or unreadable system path, or business enrollment evidence present. The profile is selected before any path is prepared, and installed business signing is not enabled in this release. `protect --hermes-memory` is not affected.

### Hermes memory

- **`protect --hermes-memory` improves compatibility with Hermes-generated configuration.**
- **Hermes chats on Telegram now save to memory by default.** With `protect --hermes-memory` installed, the Sanctuary memory provider saves the user's plain text from each completed turn of a Telegram chat as a tagged passage in the operator's own encrypted memory. A turn is skipped whole when it ends in a question mark, when it begins with a square bracket or carries text Hermes added (quoted replies, attachment and voice-note summaries, tool output), or when it is too large to save in one piece. Messages sent in one quick burst arrive as one turn, so a fact followed at once by a question ending in a question mark is not saved. A forwarded message and a caption typed with an image are saved as plain text. The provider tells the agent when an earlier save may not have completed. Sessions on other platforms save only through `remember`, as before. This behavior has not yet passed an attended acceptance check on a live Hermes install.
- **New owner tools: `sanctuary hermes memory-report`, `memory-show` and `memory-delete`.** Run at the Mac with the Hermes memory relay stopped, they report what the memory bridge recorded, show saved passages and delete one passage after a typed confirmation. The closing line gives the command to start the relay only when the audit record the command read is verified and complete and no earlier delete is unresolved. After a delete that cannot be confirmed, it says to leave the relay stopped. These tools have not yet passed an attended acceptance check on a live Hermes install.
- Hermes memory recall reads up to four passages ahead, within fixed per-call bounds, so recall over a large memory spends less time waiting on storage. It returns the same answer as before and writes nothing.
- **`sanctuary hermes recover-save` can open the fortress with the Mac's own credential.** Run at the Mac without `--passphrase`, `SANCTUARY_PASSPHRASE` or `SANCTUARY_RECOVERY_KEY`, it opens the fortress with that Mac's keychain item or stored passphrase, and refuses a recovery key offered beside one of those. Over SSH it never asks the keychain: give one of the three sources, and a recovery key is used as given.

### New commands

- **`sanctuary export-evidence`** exports an evidence snapshot from a named fortress and writes the pack public key and a receipt to separate files. It verifies the snapshot before delivery and again after writing it, and that verification decides whether the export succeeds; macOS and SELinux file labels do not fail it. **`sanctuary export-evidence-trust`** writes the public trust descriptor from an exported pack and that key file. A pack whose manifest declares extensions has the signing roles of each declaration checked against a fixed registry, and is refused when a declaration claims a role the registry does not allow it. Both run when invoked; there is no enable switch. The recipient verifier is private and not published, and rc.5 does not install `verify-evidence-pack` or `check-evidence-pack-artifact`. No attended acceptance check on a live install covers these commands yet.
- **`sanctuary export-evidence` works only against a fortress that has already been set up.** Pointed at any other path, it stops with a clear message before it writes anything, starts the server, opens the credential store or unlocks the fortress.
- On a host whose audit store is split across the operator and daemon stores, `sanctuary export-evidence` exports a signed operator statement in place of the single-chain snapshot: one audit file for each chain that has exported rows, a census of the source objects it read and the operator's own control checks, recorded as operator testimony. Hosts with an unsplit store export exactly as before. A complete, valid statement verifies as PASS; incomplete evidence can produce PARTIAL, and invalid or damaged evidence FAIL. PASS here means the statement meets the operator-statement contract: the daemon chain's checkpoints are unsigned and the control checks are the operator's own testimony. No attended acceptance check covers the split-store statement yet.
- **New `sanctuary verify-release --target <dir>`** checks that an installed copy of `@sanctuary-framework/mcp-server` is exactly the published release: its npm provenance, a release manifest signed by Sanctuary's pinned release key, and a comparison of the installed files' contents and normalized names with the release archive, excluding top-level `node_modules` and unlisted `.DS_Store` files. It accepts a version only when that version's GitHub release carries a release manifest signed by the pinned key and its npm provenance names Sanctuary's release workflow, dispatched by hand from `main` on a GitHub-hosted runner; any other release refuses. When you run it, it fetches four records for the version from registry.npmjs.org and the GitHub release, and any network failure is a refusal. Exit 0 means verified; every refusal exits 3 and prints its reason. It needs Node ^22.22.2, ^24.15.0 or >=26.0.0, and on any other Node it names the range it needs and the version it found. Its Assurance Matrix row is `partial`: run it from a copy you already trust, and it does not check dependencies under `node_modules`, npm's external bin launchers, file modes, changes made by a concurrent writer while it runs, or a malicious change to the release workflow itself.

### Agent sessions: identity, refusals and the agent's own history

- **A server now knows which identity its session acts as.** Name one with `SANCTUARY_SESSION_IDENTITY_ID` at launch, or run `sanctuary session-binding enable` so that a server on a fortress with exactly one identity binds to it by default (`disable` and `status` are the other subcommands). `sanctuary doctor` and `sanctuary status` say how a server started now would be bound, or why it would not be, and `init` and `wrap` print the enable command when they leave default binding off. A server already running when you disable default binding stays bound until it exits.
- **Writes from a session bound by default to the only identity are stored as unattributed.** `state_write`, `sanctuary_remember` and a compound remember step work in such a session. Each write is marked `unattributed`, never gains operator trust, and stays with the fortress at exit unless an operator consent release covers it. A write whose origin cannot be established is refused, nothing is stored, and the operator sees the cause. A session named by the launch variable records its writes as the agent's; a session with no binding configured still records its writes as the operator's.
- **A session with no identity says so.** `sanctuary_who_am_i`, `sanctuary_capabilities` and `sanctuary_active_protections` answer in such a session instead of refusing, and the connect-time instructions say how the session was bound. The events cursor, audit search and compound tools refuse in such a session before any approval request is raised. The descriptions of `sanctuary_who_am_i`, `sanctuary_capabilities`, `sanctuary_active_protections` and `sanctuary_compound_execute` changed; tool names, input schemas and `tools/list` order did not.
- **One refusal for the agent, the cause for the operator.** After tool-name and schema checks, refusals the router classifies reach the agent as the same fixed result, whatever caused them, and the server instructions tell the agent what a refusal means. The operator gets a bounded record of the cause for refusals from the cooperative tools, the primitive tools, reputation import and the proxy. ERC-8004 registry refusals give the agent one closed set of reasons. Audit readback never returns these records to the agent. Timing and retention under sustained pressure are outside this change.
- **An agent sees its own audit history by each call's outcome.** A call's audit rows reach an agent only once that call has succeeded, in monitor, search, events, SIEM export, the broker audit query and signed reputation evidence, and counts are taken after that rule. An events cursor pages through what was visible when it was opened, without repeats, and rows no longer retained or visible are skipped; open cursors are capped in number and expire. Export, verification and completeness paths still read every stored row.
- **`sanctuary_help` tells a write from a read.** It names the tool that fits a free-text intent, routes delete and export requests to operator review, and never gives runnable write guidance for a request it cannot read with confidence. Its input now has a maximum length.
- **A namespace a save used is remembered across processes.** After a successful `sanctuary_remember`, its namespace is recorded at once, so a fresh process on the same fortress, or a second server sharing it, knows it. A failed record write does not change the save's response; it is retried and reported to the operator. A compound remember step does not yet record its namespace, so a later process asks for approval for it again.

### Local summary jobs

- **An agent can hand a summary task to the local model, and only the operator sees the result.** The new `sanctuary_local_task` tool, with `kind: "summarize"`, takes up to 32 record references and an instruction. The job runs in a separate worker process against a model on the operator's own machine, reached over loopback only. The agent gets the same acknowledgement for every accepted call and never receives the summary. Read results with `sanctuary results` or on the new dashboard pages, which need a dashboard token, and read the private operator log with `sanctuary local log`. If the worker cannot start, the tool answers every valid call that reaches its handler with a fixed unavailable response, and the reason shows on the operator status page.
- `sanctuary_local_task` joins the default `tier3_always_allow` list. Existing policy files inherit this default when loaded; an explicit Tier 1 listing still requires approval.
- `monitor_health.storage_bytes` counts only namespaces that hold ordinary data, so it reads lower on an existing fortress, and the call refuses when an ordinary-data directory under the state root cannot be read. Agent export discovery skips the local job stores.

### Other changes

- Identity creation and import (`identity_create`, `identity_import`, `sanctuary_bootstrap` and the CLI) refuse a label that starts with the reserved `k1-role:` prefix, and `identity_sign` refuses payloads in the reserved role-signing, evidence-snapshot and evidence split-statement domains. Identities already stored load as before.
- The memory provenance signer-prune tool reports storage, audit and finalization failures with accurate deletion status.
- The `manifest` tool reports lower grades for six properties: `S1.1_participant_held_keys`, `S1.3_integrity_verification`, `S1.4_selective_state_sharing`, `S1.5_state_portability` and `S4.2_participant_owned` change from `full` to `partial`, and `S4.5_sybil_resistance` changes from `basic` to `documented`. Its limitations text is rewritten to match. MCP tool descriptions are aligned with their handlers; tool names and input schemas are unchanged.
- Darwin directory-capability worker errors, for existing operations as well as new ones, keep nested `errors` and `cause` across the worker boundary and drop a non-string `code` or `kind`.

### Commitments and Assurance Matrix

- Added [COMMITMENTS.md](COMMITMENTS.md), the list of promises Sanctuary makes to the people who run it. Each promise states its evidence, where it is enforced, where it holds and what it does not cover, and lists an Assurance Matrix row and a check you can run where one exists. A change to a promise now needs a labelled pull request, a line under "Commitments changed" below, and a preview release at least seven days before the stable release, except a correction that narrows a promise to the truth, which does not wait; see [GOVERNANCE.md](GOVERNANCE.md).
- Commitment C-02 names `sanctuary verify-release` as the install check from the first release that includes it; the script check stays the way to verify releases published before it.
- The Assurance Matrix now reads `proven (tests)` for the 13 rows whose proof is automated tests, pull requests or source code alone. A bare `proven` now always means the row cites a captured drill, and the matrix guard refuses a bare `proven` row without one. The machine-readable copies follow the matrix: the 13 rows carry `"status": "proven (tests)"` in `docs/assurance-matrix.json`, and they now appear in the `bounds` list of `docs/.well-known/product-facts.json`.
- The Assurance Matrix adds a `partial` row for no unrequested network contact, citing the [2026-11-20 zero-outbound drill record](docs/audit/zero-outbound-linux-drill-2026-11-20.md): on one Linux host, in Docker, Sanctuary 1.8.4 made no connection outside the install, an update check the user asked for, and npm registry contact before the first server answer in `npx` sessions. It shows that Sanctuary did not connect, not that it cannot.

### Commitments changed

- C-01: added. Sanctuary does not update itself.
- C-02: added. Every 1.8 release carries a signature you can check yourself.
- C-03: added. In a recorded drill, Sanctuary made no network connection you did not ask for (observed on one Linux host for version 1.8.4 only; the limits are in COMMITMENTS.md).
- C-04: added. Your keys are created on your machine, and no copy is sent to us.
- C-05: added. What Sanctuary stores is encrypted, and a tampered entry fails to open.
- C-06: added. Actions you require approval for wait for you, and are refused if you cannot be reached.
- C-07: added. Sanctuary keeps a tamper-evident record of what it did, and you can check that record.
- C-08: added. You can take your data and leave.
- C-09: added. On Ubuntu 24.04, an agent in its own account reaches only the destinations your signed policy allows.
- C-10: added. On macOS, an agent in its own account is blocked from destinations your signed policy does not allow, including after restarts you attend.
- C-11: added. An agent confined by Castle Wall cannot rewrite its own network rules.
- C-12: added. Sanctuary's tools never return your private keys.

### Security

- Network request handling hardening; a notice with affected and fixed versions follows under the coordinated-disclosure terms in SECURITY.md.

### Groundwork (cannot be enabled in this release)

- A strict storage and audit foundation: separate strict storage methods under a required namespace lock, descriptor-bound barriers and audit promise checks. Receipt, retention-pin and seal integration remains deferred. Owner-mode strict writes into a missing directory refuse with the typed `strict_directory_missing` code.
- An isolated per-role record-signing contract and an encrypted key provider. Daemon boot, application writers and readers, the Mac and pack adapters, and installed acceptance remain pending.
- Linux business signing contracts and a signing worker ship inside the npm package (the worker as `dist/k1/signing-worker.cjs`). No command reaches them, and they are not enableable in this release. A durable delivery path for signed business records is also present and is not enableable in this release.
- Native Linux business services are in the repository and built in CI, in no published package, and are not enableable in this release. The raw producer key constructor is excluded from release builds.
- Evidence pack: extension payload handlers are not included. A private offline verifier candidate comes with recipient instructions and a synthetic second-Mac drill procedure. The candidate's build checks the packed tarball's exact contents, and the verifier refuses to run from a package marked non-release or whose classification cannot be established.

### Capability bounds

- No attended drill has yet shown a healthy wall reading on a commissioned Mac, so rc.5 claims no drilled healthy reading from `castle-wall status`, `full-status` or `liveness-status`.
- The proven macOS enforcement row in the Assurance Matrix is unchanged by the health reporting work.
- The agent session and local summary job changes have no Assurance Matrix row; they are behavior changes, not capability claims.

## [1.9.0-rc.4] - 2026-11-07

Pre-release on npm's `next` channel; the stable `latest` channel stays at 1.8.4 until 1.9.0 ships. Makes shutdown and error reporting more dependable across the CLI, the dashboard, `sanctuary protect` and Hermes save recovery, and carries the Castle Wall and posture work merged since rc.3. No signed macOS app is attached to this preview yet; the v1.8.4 app does not pair with it. CI and test-only changes carry no notes line. Everything else in the rc.3, rc.2 and rc.1 notes below still applies.

### Shutdown and error reporting

- **A command that cannot release the fortress says so.** If a command cannot release the fortress cleanly when it finishes, it prints "Fortress custody could not be released cleanly; any work the command already reported as complete was committed." followed by the error detail, and exits with status 1. Every other failure keeps its existing message.
- **A fatal dashboard unlock failure ends with a nonzero exit.** When an unlock on a parked dashboard fails in a way that requires shutdown, the dashboard stops and exits with a nonzero status, even if the stop itself fails. A wrong credential still leaves the dashboard parked for another try. If cleanup fails during an unlock, the dashboard prints "Sanctuary Dashboard: cleanup failed." and refuses further unlocks until it is restarted. A stop that a signal started leaves the exit status to the signal handler.
- **`sanctuary protect` shows its reason first.** When protect has started the dashboard and then refuses or fails, the refusal or error message is printed before the dashboard shuts down, so the reason stays on screen while shutdown finishes.

### Hermes memory

- **Save recovery reports a cleanup failure as one.** When `sanctuary hermes recover-save` held the fortress, changed nothing, and the release then fails, it prints the custody release sentence above instead of the refusal for a live bridge. If the command refused for its own reason first, that refusal is printed, followed by the custody release sentence. The exit status is 1 in both cases. After an `--apply` action has begun, its existing messages are unchanged.
- **Save recovery proceeds after a crashed holder in one run.** When a process that held the fortress has exited and left its lock behind, `recover-save` cleans the lock up once and continues, instead of refusing the first time. A live holder is still refused at once.
- **Custody refusals carry a typed local diagnostic.** A recovery refused for exclusive custody also records a typed in-process diagnostic for code running in the same process. Nothing leaves the process.

### Castle Wall and posture

- **Repeated admitted flows are summarized (macOS).** Castle Wall counts repeated admitted flow decisions in fixed-size informational summaries and reports pending audit loss through heartbeat and stop diagnostics. Admission memory lasts for one consumer lifetime; restart restores the last durable primary position, so a previously counted fresh sequence can be admitted again.
- **The posture page and `sanctuary_active_protections` share one observation path.** Identity and Encrypted vault use observed runtime evidence and stay unknown when it is unavailable.
- **Castle Wall stop has one budget.** The daemon stop uses a twelve-second shared budget, with a sixteen-second CLI exit backstop and closed flow admission during teardown.

### Other

- The MCP SDK dependency is updated to 1.32.2, with other minor and patch dependency updates.

### Security

- Fortress custody and shutdown hardening; a notice with affected and fixed versions follows under the coordinated-disclosure terms in SECURITY.md.

### Capability bounds

- In `sanctuary hermes recover-save`, the message can be less specific than either failure alone when two happen together. A recovery step that fails and is then followed by a release failure prints only the recovery step's message. A custody check that fails as the command finishes is described as a release failure, even when the release itself succeeded. The exit status is 1 in both cases, and no failure reads as success.
- Release failures while a server starts (the MCP server, the broker server or `sanctuary dashboard`) still print the general start-failure message, with the full error detail, and exit with status 1.

## [1.9.0-rc.3] - 2026-11-05

Pre-release on npm's `next` channel; the stable `latest` channel stays at 1.8.4 until 1.9.0 ships. Adds the wall reliability, Hermes memory, console and warehouse work merged since rc.2. No signed macOS app is attached to this preview yet; the v1.8.4 app does not pair with it.

### Wall reliability (macOS Castle Wall and the audit log)

- **System traffic is summarized, not logged flow by flow (macOS).** The Castle Wall daemon counts root-owned flows and writes one summary record per audit heartbeat instead of one record per flow. Agent flows are recorded exactly as before, and root traffic feeds no liveness, posture or armed-banner evidence.
- **The full daemon can run under launchd (macOS).** `sanctuary castle-wall install-full`, `uninstall-full`, `full-status` and `reset-full` manage the full Castle Wall daemon as a user-session LaunchAgent. launchd restarts it after a crash, and a crash-loop counter stops automatic restarts once the daemon keeps failing, so a broken configuration cannot spin forever. All four commands need an attended terminal; `uninstall-full` and `reset-full` also need `--yes`; running two of them at once is unsupported. No restart or reboot drill is recorded for this path yet, so rc.3 claims no drilled restart behavior, and the proven macOS enforcement row in the Assurance Matrix is unchanged by it.
- **Audit appends cost less on a large log.** Each append lists the log once by name instead of inspecting every file, retention pruning keeps a small margin below the cap, and pruning advances one authenticated step at a time within a bounded episode. Measured on Linux, an append on a log of one hundred thousand entries went from seconds to a fraction of a second. Entry encryption, the chain and the anchor formats are unchanged.
- **Flushes are durability barriers.** A hot-path audit flush returns only after the entries it covers are on disk, checkpoint work is spread across flushes, and when several writers share one log a writer does not re-checkpoint what another writer already covered. Checkpoint verification reads several checkpoint bodies at once under a fixed module-wide concurrency while still deciding in checkpoint order. The tamper-evident audit chain row stays `partial` in the Assurance Matrix.
- **Audit locks and writers are stricter.** Recovering the audit write lock after its holder dies requires proof that the holder is gone; a lock that cannot be proven gone is left in place and reported for operator recovery. Audit chains admit a writer by the role it declares and by who owns the chain's directory, and diagnostic readers (`doctor`, the Castle Wall observe and safe-mode paths, the evidence-pack readers) leave lock files as they found them. Lock teardown belongs to the holder that still has the lock. Lock recovery is tested on Linux; the macOS runtime check is still owed.
- **Audit discovery states its outcome.** Opening an audit log reports a typed outcome before it allocates a sequence number. An unknown state stops for operator investigation; an authenticated empty suffix continues from its current sealed boundary. Full verification and hold-deadline limits are unchanged.
- **`sanctuary castle-wall` exits cleanly.** The command ends with its own exit code.

### Hermes memory

- **Saving to your own memory does not prompt.** An agent's save into its own memory (`memory_insert`, `sanctuary_remember`) runs without an approval prompt under the default policy within a bounded save allowance; beyond it an ordinary Tier 2 approval is requested, and the approval card says why in plain words. The save allowance is shared across processes and restarts. Every save is audited with the saving agent named when its identity is known and marked unknown otherwise, and the dashboard's Evidence page shows attempts apart from completed saves. Deletion, export, ingest, emit, provenance, signing and policy-reading operations still ask. Set `memory_save_approval: always` in the principal policy to prompt on every save. Sovereign memory custody stays `partial` (Rung 1 candidate) in the Assurance Matrix; confirming the default on a real wrapped agent is the operator's remaining acceptance step.
- **Hermes can use Sanctuary for memory.** Two Hermes plugins ship in `hermes-plugin/`: a memory provider that saves and recalls through the Sanctuary memory bridge, and a tools plugin that exposes the bridge's tools to the agent. The bridge's second tool catalog serves seven tools: own-memory saves run without a prompt within the allowance, `memory_recall` returns a bounded context of matching saved passages with per-call scan work bounded after the key listing, `sign_statement` and `export_memory` answer that they are not available yet, `protection_rules` is refused, and every refusal is an ordinary tool result. Real Hermes is driven through save, cold recall and teardown in an acceptance test on Linux and macOS; installed acceptance on a real operator host is still owed, so the roadmap does not yet say Hermes runs on Sanctuary by default.
- **One command installs it.** `sanctuary protect --hermes-memory` sets Hermes to save and recall memory through the Sanctuary memory plugin, turns Hermes's built-in memory off and removes the Sanctuary MCP server entry from its config, so memory has one path. `sanctuary protect --hermes-memory --unwrap` reverts those changes and keeps edits the operator made to the Hermes config in the meantime. The installer is safe to interrupt and to run twice.
- **Recover an unfinished save.** If a Hermes memory save is cut short, the bridge refuses to start until the save is recovered, and startup prints the one sentence that says what to run. `sanctuary hermes recover-save --fortress <dir>` reports what it found and changes nothing; with `--apply` it rolls back an unpublished save or keeps a verified one, clears the save intent and writes an audit entry. It refuses when the save cannot be classified or the bridge is still running against that fortress, and it is safe to repeat.

### Dashboard and posture

- **Approval cards say what is asked, how long is left and why a decision missed.** With the dashboard as the approval channel, a held request shows a short bounded preview of what is asked (how many bytes, which namespace or identity, and for a memory the text it would save), shown on the operator's dashboard only. A countdown follows the server's deadline and the controls disable when it runs out; a late click gets a plain answer: expired, already decided, or no longer exists. Tier 1 consent is two readable steps. After a server restart the live stream reconnects with a bounded backoff, and the page says the server restarted only when it did. The agent sees nothing new, and denials still give no reason. Live refresh stays `partial` in the Assurance Matrix.
- **The posture home stays up when one source is slow.** Each panel runs under its own time budget. A panel that misses its budget shows its last known value marked stale, or an honest "unavailable" with the reason, while the rest of the page stays current; a stale panel never renders green, and an unavailable agents roster reads Unknown rather than zero. Audit-chain re-verification reuses results for entries whose bytes have not changed. At ten thousand audit entries the audit-reading panels are measured fresh on macOS; on Linux they can miss their budget and show stale, which is tracked separately.
- **Every protection layer is listed.** `sanctuary_active_protections` and the posture home list every protection layer as on, off, not built or unknown, each with the evidence it rests on. On comes only from a current observation from an existing producer; policy intent and enabled flags never earn it. Missing, stale or unverified evidence reads unknown with the reason, and the tool and the page share one layer inventory and one set of evidence rules. The page passes fewer observations than the tool today, so a layer can read unknown on the page while the tool reads on; input parity lands in a later release.
- **A refused lockdown lift says why (macOS).** When an approved lockdown lift is refused, the dashboard shows a short reason from a fixed list instead of a generic failure. A lift is refused on any platform where stopping an agent is unsupported, matching the stop, and a refused lift leaves the stop snapshot and the agent's locked-down status untouched. Per-agent network stop stays `partial` in the Assurance Matrix.
- **Blocked-egress records are ready for their card; the card stays empty.** Castle Wall blocked-egress records now carry a bounded destination and the producer's verification state, a verified record vouches only for the fields the producer signed, and the inbox's blocked-egress store is capped per origin, deduplicated and expiring. No shipped path writes these records to the inbox yet, so the blocked-egress card stays empty, as do the privacy and recovery cards; budget-warning cards stay empty for the reason given in the rc.2 notes.

### Sovereign Data Warehouse

- **Write-journal groundwork.** The record format, signing contract, generation guards and ordered admission for the warehouse write journal are defined and tested. Nothing in production calls them yet, so no warehouse behavior changes in this release; the journal engine is a later slice.
- **A refused import leaves a row.** An SDW import refused for an empty or non-string source key reference now leaves a denial row in the audit log, like the other refusals the import handler makes before approval.

### Security

- Audit record integrity hardening; a notice with affected and fixed versions follows under the coordinated-disclosure terms in SECURITY.md.


## [1.9.0-rc.2] - 2026-10-27

Pre-release on npm's `next` channel; the stable `latest` channel stays at 1.8.4 until 1.9.0 ships. Adds the dashboard work merged since rc.1.

### Added

- Hub inbox and agent status changes now publish dashboard stream updates.
- The hub inbox projects budget warnings and agent errors from the local agent registry when the registry carries them; no shipped producer writes budget caps or error status yet, and blocked egress, privacy events and recovery prompts stay empty until their producers carry a witness the card may claim.
- Dashboard exports containing encrypted state include a re-key key shown once, in the approving dashboard; a lost response means a new export.
- On macOS, the operator can restore a locked-down agent's network access from the dashboard through Tier 1 approval.
- The dashboard also refetches its inbox and agent data about once a minute while its live stream is open and the tab is visible.

### Changed

- The MCP SDK dependency is updated to 1.32.0.

### Fixed

- A lockdown-lift refusal names a missing snapshot only when the snapshot is missing.
- Hub inbox reads refresh persisted agents and reconcile complete registry pages, and concierge context represents unknown item ages as null.
- A second approval of the same agent's lockdown lift is refused while the first is running or after it has restored the agent, so one approval set lifts once; a lift that fails leaves the agent locked down and a later approval can try again.
- `audit-chain verify` no longer PASSes an export with unsigned `type: "checkpoint"` records, and keyed verification with no checkpoint records now FAILs. On a fortress with a single audit chain, `doctor` reports honestly unsigned checkpoints as the existing `WARN audit chain` instead of an integrity FAIL; its identity check is unchanged.
- Dashboard approval cards and decision labels read in plain language; operator token entry, the findings count and scroll position are consistent, and an empty feedback row stays quiet.
- Runs with the `CI` environment variable set no longer open the dashboard in a browser.

## [1.9.0-rc.1] - 2026-10-21

Pre-release on npm's `next` channel; the stable `latest` channel stays at 1.8.4 until 1.9.0 ships. This release carries the unpublished 1.8.5 changes and the 1.8.6 pre-release fixes (their own sections below) and everything merged to `main` since 1.8.4. No claim here goes beyond the bounded rows of the [Assurance Matrix](ASSURANCE_MATRIX.md), and changes with no matrix row are behavior changes, not new capability claims; the one row whose status changed since 1.8.4 is the Linux row, and only for the separately published Linux package (see Linux).

### Added

- `sanctuary protect --passphrase-stdin` reads the fortress passphrase from piped input, so a script or an installing agent can finish setup without a terminal prompt. It refuses empty input, an interactive terminal, and use together with `--passphrase`, `--unwrap` or `--dry-run`.
- `sanctuary_help` answers an installing agent's evaluation questions ("should I install this", "what does this protect", "what are the bounds", "which platforms", "how do I verify", "how do I uninstall") by naming the read-only posture tool that answers each one, or `sanctuary doctor --json` and `sanctuary uninstall` where no tool does. The server's instructions now carry a short bounds paragraph copied from the README, and every tool whose default tier is Tier 1 says so in its description. No tool name or input schema changed.
- `sanctuary-linux-policy-sign`, a new command in the package, signs Linux Castle Wall policies on an operator workstation. See the Linux section.
- `docs/assurance-matrix.json` and `docs/.well-known/product-facts.json`: machine-readable copies of the Assurance Matrix and the README's install facts, generated from those files and checked in CI so neither says more than its source.
- `audit_export_siem` accepts two more formats, `ecs` (Elastic Common Schema) and `xdm` (raw Cortex XDR events with `sanctuary_*` keys for an XDM dataset), built from the same redacted, caller-scoped audit view as the existing `cef` and `ocsf` output, which is unchanged. Field-mapping references for both are in the repository under `integrations/siem/`; no ingest pipeline or detection rule ships with them.

### Changed

- Privacy default: from 1.9.0, `reputation_publish` (publishing a signed sovereignty report to Verascore) always requires operator approval, including on installs whose `~/.sanctuary/principal-policy.yaml` lists it under `tier3_always_allow`. Sanctuary itself wrote that line at first setup, so it is not treated as an operator choice. No migration step is needed: the policy file loads unchanged and the approval applies on the next start. The tool's name, schema and signing behavior are unchanged.
- The install planner (`sanctuary install --json`) reports whether a usable Tier 1 approval path exists (`tier1_approval`), where the staged recovery file is (`staged_recovery_file`), and whether the vault is provisioned (`vault_provision`). Memory installs require a usable Tier 1 approval channel before they report completion; dashboard approval requires an explicit operator bearer.
- Default `init` provisions only the fortress-local vault and leaves the machine-wide Castle Wall trust anchor alone; that anchor changes only through an explicit, confirmed `sanctuary castle-wall re-pin`. `doctor`, `status`, the dashboard and the MCP health and attestation tools report whether a vault has completed that step, and an unreadable record reads as not walled. `--no-pin` and `SANCTUARY_INIT_NO_PIN` are still accepted and do nothing.
- On macOS, the installer uses the command line bundled in the verified signed app for memory and full profiles, and refuses an app whose runtime is inconsistent.
- A busy dashboard port no longer stops the MCP server. The server starts and serves its tools, and every operation that needs approval is refused in that session with the usual generic denial. One stderr line and one audit record name the port.
- The dashboard starts without waiting on optional requests, loads each panel on its own, and shows a panel with no live data source as unavailable rather than as empty or failed. In standalone mode it labels the panels it does not serve. The dashboard fonts ship inside the package.
- The command-line forms of `memory_ingest`, `memory_emit`, `memory_transcode` and `memory_transcode_restore` apply the same vault owner rule as the MCP server. On a fresh store the owner is recorded only after the operator approves. They require the wrapped agent's `SANCTUARY_AGENT_ID` and accept only the default `--owner-ref`, and command-line memory ingest works on a fresh store.
- Memory handles from `sanctuary_remember` persist across server restarts.
- A refused `protect` exits non-zero with a message that names the next step, including when an explicit `--provision-local-intelligence` request cannot be honored or a staged recovery file cannot be used. A deferred `protect` exit keeps the original failure.
- The macOS headless host app refuses `--ttl` and `--no-ttl`. The arm lease lifetime is set only through `sanctuary castle-wall enable`, which sends it in the signed daemon lease.
- `init` says "this machine" rather than "this Mac" on other operating systems, and the package builds outside a git checkout.
- The signed model catalog adds `qwen3.5:9b` to the mid tier (catalog version 2), and the on-disk model check accepts that model's Ollama manifest.
- Dependency updates, including `@modelcontextprotocol/sdk` 1.31.0 and `@noble/post-quantum` 0.7.1 (signatures and key formats unchanged).

### Fixed

- Full exports and checkpoints include every exportable durable namespace (reserved internal namespaces are not exported), including from a freshly started process, and exit bundles find namespaces the same way storage does.
- State import and checkpoint restore check version floors before writing anything, and accept entries signed before an identity rotation; an entry whose rotation chain does not verify is still refused. The export and exit guarantee as a whole stays `partial` in the Assurance Matrix.
- An interrupted restore, or an interrupted master-key rotation (`rotate-master --resume`), completes on the next retry. A custody write commits its envelope and sentinel together, so an interrupted write leaves the old pair or the new pair, never one of each.
- A confirmed `castle-wall re-pin` and `castle-wall provision-pin` open the fortress through the same custody resolver as `protect`, `export-passphrase` and the install planner, and `protect` hands the pin step no credential in arguments or environment.
- A dashboard launch session follows the dashboard's own same-origin reads. Live Tier 1 approvals appear on the dashboard overview for a generic wrap.
- Restoring the macOS operator agent reloads its existing launch file without rewriting it, and leaves the agent stopped with a reported problem when the file no longer matches what was saved.
- Fortress custody repair leaves files with more than one name untouched and reports them as skipped, so an incomplete repair never reads as clean.
- The wrapped agent account creates its own harness log directory.
- The rotation-in-progress refusal names only commands that exist.
- Signed provenance fields in the vault are verified before content classification and are not classified as content.
- Storage worker start-up tolerates a bounded load.
- When another Sanctuary process for the same user removes an unused custody-lock scaffold while this one is setting one up, setup retries a bounded number of times instead of failing with a raw file-not-found error.

### Security

- Ed25519 verification through the shared identity verifier uses a strict profile: a wrong-length signature, a non-canonical encoding, a small-order point, or a point outside the prime-order subgroup is refused, in the public key and in the signature commitment. The Castle Wall policy parser applies the same point checks.
- A state export approved at the Tier 1 gate runs on the namespace set fixed when approval was requested. The approval is bound to the call's arguments, used once, and expires.
- Refusals for an unrecognized command-line option, argument or subcommand never print the text that was typed, apart from a single-letter short flag.
- Each namespace name resolves to exactly one directory under the state root, and storage operations check stored names before they change anything; a name this version cannot address is refused.
- Exit-bundle artifacts and memory-archive bundle files are read through one bounded reader that checks the declared size and a per-file cap before a full read, and refuses symlinks and other non-regular files.
- The Castle Wall daemon bounds the flow and approval work it holds when storage stalls or approvals back up, and the dashboard's read routes end at a deadline with one request in flight per route.
- The harness log directory is checked through a no-follow handle before its ownership or mode is changed.

### Dashboard

The dashboard is now a console. These are behavior changes with no Assurance Matrix row. On the new screens, a value the server does not serve reads Unknown or Not evaluated with its reason, never zero, and served values show their age.

- **Layout.** Dark by default, keeping a stored light choice. A top bar carries the machine and agent scope, search over what the page has loaded, the count of approvals waiting, Lock down, and Talk as a side panel. A rail reaches Overview, Approvals, Agents, Machines, Enforcement, Findings, Evidence and Policies, with Integrations and Settings under Configure. The older dashboard and posture pages use the same colors and bundled typefaces. Agent controls read Lock down and Remove protection.
- **Overview.** Tiles for the Castle Wall arm state, approvals waiting, open Sentinel findings, the audit chain check, and how many detected agents have protection requested. Blocked and allowed outbound connection counts appear only beside a current, passing audit chain check, over a window the server shows it read in full; otherwise they read Not evaluated with the reason. With no agents yet, a first-run path names the detected harnesses that have no protection.
- **Approvals.** One queue of held Tier 1 and Tier 2 operations, filtered by state, agent, tier and category, with a drawer that says what the request does, why it is held and where the decision is recorded. A Tier 1 approval takes two steps, Allow once and then Confirm. Allow always is offered for Tier 2 only when the policy engine answers, and adds a standing rule after the operator confirms. Every decision, single or batch, ends in one result kept until cleared: taken only when the server confirms the request resolved, refused with the server's reason, or unconfirmed. While a decision is being sent, decision controls on every screen are paused.
- **Agents, Machines, Findings, Policies and Evidence.** Agents is an inventory with a detail page for each agent, including its configured reach; an agent counts as protected only with current per-agent enforcement evidence. Machines and the Fleet Switcher check each machine saved in the browser and say Online, Not healthy, or Unknown when it gives no clear answer within 3 seconds, which is never shown as down. Findings and Policies page through served data. Evidence reads the audit log with layer, agent, event, result and start-date filters, and states the server's own chain verification verdict.
- **Talk.** A background refresh no longer overwrites a draft. Moving between the side panel and the full page keeps the draft and any send in progress. A reader scrolled up in the history keeps their place when a reply arrives. A display error after a message is posted is reported as a display problem, not a failed send.

### Linux

The Linux wall ships as a separate package, [Castle Wall Linux 0.1.0-1](https://github.com/eriknewton/sanctuary-framework/releases/tag/castle-wall-linux-0.1.0-1). This release's command line signs policies in the `uid-<uid>` scope form that package accepts (tested, not drilled) and provides its upgrade command. The proven claim is one distribution and architecture (Ubuntu 24.04, x86-64), literal addresses only, a checksum-verified package with no signature or apt repository yet, and no real agent harness tested.

- Linux. The Assurance Matrix row "Egress enforcement: Linux (Castle Wall Phase 1)" moves from `not_implemented` to `proven`, narrowed to exactly this claim: On Ubuntu 24.04 (x86-64), a fresh install of the shipped package enforces a signed operator policy per user account: blocked destinations stay blocked and allowed ones connect, through five reboots, on three fresh servers, with the evidence checked by two independent reviewers. Evidence: the [2026-10-04 drill record](docs/audit/castle-wall-linux-install-grade-drill-2026-10-04.md). **Bounds:** unattended reboot survival is not claimed; fault injection, other distributions and CPU architectures, DNS and hostname rules, and a real agent harness are not covered. The proven package is published byte for byte as the GitHub pre-release [Castle Wall Linux 0.1.0-1](https://github.com/eriknewton/sanctuary-framework/releases/tag/castle-wall-linux-0.1.0-1) (SHA-256 `0be0eedb7a3ba3f217a3e580b8d893b884d16291a10e79eb28ece3ac86ef8f5b`), verified by checksum only: no signature and no apt repository yet.
- Linux only. The signed agent-origin descriptor no longer accepts two uid values that name no single principal on a Linux host: the conventional `kernel.overflowuid` (65534) and the invalid-uid sentinel (4294967295), for either `agent_uid` or `gate_uid`. The publisher refuses to mint such a descriptor, and the Linux daemon refuses to load one, reading its own host's configured `kernel.overflowuid` rather than assuming the conventional value. **Upgrade bound:** a manifest already signed with either value in either field will not load on the new Linux daemon. Reissue it through the publisher, which now refuses the value at signing time. Manifests that bind ordinary mapped uids, including 65533, 65535 and 100000, are unaffected. Before the 2026-10-04 install-grade drill, Linux Castle Wall enforcement was still `not_implemented` publicly; this descriptor change was not the proof.
- Linux only. The Linux policy signer in this package (`sanctuary-linux-policy-sign`) refuses rules that use the macOS-only `uids` scope axis, and any `scope.agent_ids` entry other than `uid-<agent uid>` for the agent uid it signs for.
- Linux only. The install and upgrade path now has two complete routes with a fixed order, and it asks the new daemon binary whether this host will admit the installed manifest before anything is stopped or replaced. Route one: preflight with the new binary, stop the unit, disarm with the old binary, replace the binary, start. Route two: preflight with the new binary, stop the unit, replace the binary, reboot, which is that route's start boundary and the reason it has no start step. **Upgrade bound:** copying a new binary over the installed path and restarting skips the preflight and the disarm, and the wall's Linux net then covers every uid on the host rather than the agent's own, until the next reboot. `sanctuary doctor` on Linux reports what the daemon's preflight verb answers for the installed manifest, verbatim. Before the 2026-10-04 install-grade drill, Linux Castle Wall enforcement was still `not_implemented` publicly; this upgrade path was not the proof.
- Linux only. `sanctuary castle-wall upgrade-linux --route disarm|reboot --candidate ABSOLUTE_PATH` now exposes those fixed routes to an already provisioned root service from a trusted installed CLI. It derives the fortress identity from the fixed root-owned systemd EnvironmentFile, checks the effective unit, stages and preflights the candidate before stopping the service, then aborts on a failed step with manual recovery information. The operator must invoke a root-owned, non-writable installed CLI/package and Node interpreter under a sanitized environment; the command does not provide first installation. A successful reboot command reports a request, not a completed boot or healthy daemon. Before the 2026-10-04 install-grade drill, Linux enforcement was still `not_implemented` publicly; this upgrade command was not the proof.

## [1.8.6] - pre-releases only (never stable)

Pre-releases rc.1 to rc.5 on `next` only; superseded by 1.9.0-rc.1, which carries these fixes. One first-install fix on top of v1.8.5. No new capability; the capability bounds in the v1.8.4 notes stand. v1.8.5 was tagged and built but not published.

### Fixed

- The dashboard, whether started directly or by the install contract's `protect` step, opens a fortress with the custody factor `init` enrolled in the OS keyring. Both the MCP server boot and the dashboard boot now resolve their credential through one shared path: an explicit passphrase, the environment passphrase, the environment recovery key, then the enrolled keyring factor and the stored passphrase, each checked against the fortress before use; a boot never mints a credential. A refusal names exactly the sources that are accepted.
- The boot credential resolver no longer lets a keyring custody item that no envelope can verify shadow a valid stored passphrase on a fortress created before custody envelopes; the item is reported as present but unverifiable and the stored passphrase opens the fortress. The keyring factor a boot receives is cleared from memory across its whole lifetime, including a failed read between resolution and establishment.

## [1.8.5] - 2026-09-08

Setup fixes for a first install on a personal Mac. No new capability; the capability bounds in the v1.8.4 notes stand.

### Fixed

- `protect`, `export-passphrase`, the agent-guided install planner and the launched server resolve the fortress credential through one shared path: an explicit passphrase, then the environment passphrase, then the environment recovery key, then the custody factor `init` enrolled in the OS keyring, then the machine-local stored passphrase. The next step the install planner prints now works on a fortress `init` just created, and a custody error names exactly the sources that are accepted. A new passphrase is minted only for a fortress with no custody state at all.
- `init` writes the recovery key to the documented staging directory beside the fortress by default, never inside it, and refuses any destination that resolves inside the fortress. A destination the operator names is written into a directory that is owned by the operator, is not a symlink and is not group- or world-writable; only Sanctuary's own staging directory has its permissions tightened.
- `init` writes the default principal policy, so a fresh fortress passes `doctor`; `doctor`, `init`, the agents CLI and the runtime all read that policy through the same no-follow, regular-file-only read, and a symlink or other non-regular entry at the policy path is refused rather than followed.
- On a host with a pre-existing global Castle Wall pin, `init` adopts the pin only when it agrees byte-for-byte with the installed app, bypasses it only when both the app and the system extension are observed absent, and otherwise stops with the exact remedy. "Recovery key verified" and "complete" are printed only after the step they describe.
- A failed `init` keeps the recovery file it announced, removes only what the run wrote, and prints one consistent next step, including a retry that works. A fortress directory named like the recovery staging directory is refused up front with the remedy, before anything is minted.
- The `--json` install plan reports the staged recovery file observation alongside the action it selected; the agent-guided install contract documents all three values.
- `rotate-master --help` describes the recovery destination the command actually uses.

## [1.8.4] - 2026-09-05

v1.8.3 was tagged but never published. This release carries every 1.8.3 change listed below and adds one custody fix.

### Fixed

- The machine-local passphrase fallback file now survives a change in the host's resolved hostname (for example `.local` versus `.localdomain` after a reboot); a file written under an earlier derivation keeps opening, and is migrated on the first read by a caller that is allowed to write and whose re-wrap succeeds. Read-only callers read the value and leave the file as it is.


## [1.8.3] - 2026-09-05

v1.8.2 was tagged but never published. This release carries every 1.8.2 change listed below and adds one release-process fix.

### Fixed

- **Release coverage checks credit each fixture to the assurance row it proves.** The fixtures behind the release coverage report now name their correct Assurance Matrix rows, fixture registration refuses two different claims under one row number, and the ordinary test suite checks that every proven row has a passing fixture. Product runtime, fixture bodies and assurance claims are unchanged.

## [1.8.2] - 2026-09-04

### Changed

- **Local concierge responses use a longer generation window and complete after their outcome is recorded.**
- **Local-intelligence setup shows signed model-manifest verification before consent and download.** The operator can see which manifest was verified before approving the model pull.

### Fixed

- Headless `init` and Protect stage recovery material outside the fortress and show only its location.
- A failed Castle Wall daemon start no longer implies that an existing wall is unarmed.
- Idle MCP sessions close their own listeners when the harness disconnects or requests shutdown.
- A briefly indeterminate custody-lock owner is checked again within the existing timeout; uncertain ownership still refuses access.

### Bounds

Ollama is installed by the operator. Light assurance compares the runtime-reported model digest with the signed manifest at the documented checkpoints. Automatic discovery of newer signed manifests is unavailable.

## [1.8.1] - 2026-09-04

### Fixed

- **Local intelligence setup completes its own model download on a machine that has never run Ollama.** The model pull streams progress from the runtime instead of running under a fixed request timeout, so a multi-gigabyte download finishes rather than being cut off part-way; it is bounded by a stall deadline and an overall ceiling, with per-line and whole-response byte caps, and only the runtime's own completion signal counts as a finished pull. Any error, stall, or truncated response refuses and commits nothing. Setup prints the download's progress as it goes, and recognizes a host where Ollama is present but has no models yet, so it shows the plan and asks for consent instead of stopping early. A model directory that is unreadable, not owned by the operator, writable by others, or one an operator named explicitly that does not exist, is still refused, and the directory is re-checked in full after the download before anything is recorded.
- **Local-intelligence integrity is checked at every startup.** Sanctuary verifies its stored local-intelligence configuration as part of coming up, on every fortress, whichever approval channel the operator has chosen; previously this check ran only under the dashboard channel. A fortress whose stored local-model state does not verify, or cannot be read, now refuses to start with a message naming the condition and the `sanctuary intelligence config-reset` recovery command, rather than starting quietly with local intelligence switched off. A fortress that never armed local intelligence starts as before.
- **The concierge answers questions on an active fortress, and the prompt it builds is bounded.** Asking the concierge about a busy fortress could be refused before any model was contacted, because the briefing Sanctuary compiles from its own records was measured as if an outside caller had sent it. The briefing is now compiled in two parts: the instructions Sanctuary writes for itself, and the fortress records, which are screened as untrusted like any other input. The record half is capped, so how much of the prompt a stored record can occupy is Sanctuary's decision rather than the writer's. Injection, evasion, and the hard size ceiling still apply to every character. A prompt held back by screening is reported and audited as a screening decision, not as a provider outage.
- **Local intelligence is set up only when asked.** A `sanctuary protect` or `sanctuary init` run with no terminal and no `--provision-local-intelligence` flag leaves local intelligence alone: it reads no configuration, records nothing, and marks no surface degraded; it prints one line saying how to opt in. Passing the flag on a machine with no terminal still refuses out loud.
- **The armed state is visible.** `sanctuary intelligence diagnose` reports whether the fortress is armed, which signed model manifest version it verified, which model each surface is bound to and the digests behind those bindings, in both the human and `--json` views, using the same classification the running system uses. When the record cannot be verified, cannot be read, or the fortress credential is not available on this machine, it says which, and names the command that clears it where one exists. Setting local intelligence up confirms on screen that the signed manifest verified against the pinned catalog key and names the model it armed. `sanctuary concierge status` reports the model actually bound once a fortress is armed.

### Bounds (unchanged)

Ollama is installed by the operator on every platform; light assurance verifies the runtime-reported digest against the signed manifest at the documented checkpoints; there is no network discovery of newer signed manifests.

## [1.8.0] - 2026-09-04

### Added

- **The local-intelligence provisioning ceremony verifies a Sanctuary-signed model manifest shipped inside the package before any model pull.** `sanctuary init --provision-local-intelligence` and `sanctuary protect ... --provision-local-intelligence` now read the signed model manifest packaged with the release, check it against a model-catalog signing key pinned in the build (a dedicated key, separate from the release-signing key), a byte cap, a strict parser, and a build-time byte pin, and refuse with a named, audited reason if it is missing, oversized, malformed, altered, or signed by any other key. Stated precisely: the byte pin defends against an altered manifest file inside an otherwise intact package, the signature defends against a manifest signed by any other key, and only the package's own release provenance (the signed release manifest) defends against a package whose code has itself been rewritten. The first manifest lists the default models for the 8, 16, and 32 GiB hardware bands with their exact Ollama registry digests. Bounds: there is no network discovery of newer manifests yet (an operator may supply a newer Sanctuary-signed manifest by path with `--model-manifest <path>`, verified identically); light assurance verifies the digest Ollama reports, not every model byte on disk; Ollama is installed by the operator on every platform in this release (automatic runtime installation is not available yet), and pulling the tier model with `ollama pull` first is the reliable path; the ceremony then verifies the present model against the signed manifest and arms. See `docs/local-intelligence.md`.
- **`sanctuary intelligence config-reset` recovers a fortress whose local-intelligence config record has become unreadable.** A record that no longer decrypts or parses, or that was written by a newer Sanctuary, now fails every local-intelligence config write with a typed error naming this verb (reads keep booting on defaults). The verb requires an interactive terminal and a typed confirmation with no bypass flag, unlocks the fortress with write intent, refuses any readable record (armed or legacy) and any Q5 integrity refusal, copies the unreadable record's raw bytes to an owner-only timestamped sidecar in the fortress's `_intelligence` state directory, removes the record, and audits the quarantine. Operator choices and API keys inside the unreadable record are not recovered. Runbook: `server/docs/cli-operator-verbs.md`.

### Fixed

- **Rung 1 memory reads are hands-free by default.** `memory_get` and `memory_search` are Tier 3 under the default policy, so the documented restart acceptance step (store a marker, restart, read it back with no secret typed) completes with no approval prompt. The vault is one operator-owned memory scope shared by every agent connected to the fortress; the one-owner guard refuses a second distinct wrapped identity where an identity resolver is wired, and per-agent memory isolation is not yet implemented. `memory_search` is bounded at the tool boundary: 10 results by default and at most 500 (a larger `limit` is clamped), a non-empty needle of at most 8192 bytes, and a tag filter that must be a valid SDW identifier; every refusal is audited. `memory_insert`, `memory_delete`, `memory_list`, `memory_count`, and every plaintext-crossing memory verb stay Tier 1. Capability bound: master-key rotation does not yet cover the memory namespaces; while memory records are present, rotation refuses at preflight and changes nothing, and no shipped procedure yet rotates a fortress that holds memory records.
- **Rung 1 fresh-host custody is recovery-first and fail-closed.** Exact-fortress stored credentials support hands-free local memory reads after restart, and copied fortresses can enroll a new host through the hidden recovery-key ceremony without replacing the master. The reset menu is renumbered recovery-first (recovery-key, then shares, then guardian) with destructive nuke last. Plaintext memory ingest, emit, transcode, transcode restore, and memory/archive export and import remain behind non-relaxable local-human Tier-1 approval. Rung 1 ships as a candidate: before relying on a host for daily use, confirm restart persistence on that host: store a memory, restart, and read it back with no secret typed.
  - The master write barrier degrades to read-only, instead of throwing, when its per-invoker coordinates cannot be resolved for an environmental reason: a non-owner invoking uid (a root daemon or a `sudo`-run verb on an operator fortress), a network/FUSE/exFAT or other unsupported filesystem, or looser-than-0700 `_meta` permissions. An existing fortress on one of those hosts keeps opening for reads; its first master-derived write fails closed with the cause's remediation instead of the process refusing to boot at all.
  - The MCP server now resolves the exact-fortress stored credential (OS keyring, or custody key) read-only at boot when neither `SANCTUARY_PASSPHRASE` nor `SANCTUARY_RECOVERY_KEY` is set, so a host whose passphrase `protect` already stored can boot hands-free; removing the stored credential still fails the boot closed rather than minting a fresh master over existing state. The same exact-fortress stored-credential fallback (argv/stdin/env credentials tried first, then the OS keyring) now backs every memory verb and never generates a credential.
  - `sanctuary reset-passphrase --mode recovery-key` gained `--allow-machine-local-passphrase`: an explicit opt-in to store the freshly enrolled passphrase in the machine-local encrypted fallback file when the host has no OS keyring. Off by default, the rekey fails closed rather than land a passphrase in a machine-bound file with no operator-held copy; opting in prints a loud downgrade warning, and the recovery key remains the durable custody factor either way.
  - An interrupted `reset-passphrase --mode recovery-key` leaves an authenticated rekey journal in place. Master rotation now refuses while that journal exists, naming the exact heal step (re-run the same recovery-key rekey, which resumes and clears the journal) instead of the generic unrecognized-record refusal.
  - A legacy encrypted passphrase fallback file (the prior dirname-derived AAD format) is still read; on the next authenticated success it is upgraded in place to the current identity-derived AAD format.
  - `castle-wall provision-pin` no longer mints a passphrase. It now reads an existing stored credential only, and refuses with a named remedy when none is found, rather than generating custody as a side effect of pinning.
  - `restore-attest` gained `--recovery-key-prompt`: attest with the human-held recovery key, read from a hidden interactive-terminal prompt, instead of the passphrase, for the second-host / lost-passphrase case. It requires a real terminal and never accepts the key from argv, env, or a pipe.
  - On Windows, every memory verb and memory/archive export or import fails closed with a remediation-bearing error ("a local OS approval dialog is unavailable on this platform") before the custody envelope is ever opened, because the reviewed local-human Tier-1 approval dialog is macOS-only. Windows remains scoped to authenticated custody-envelope read only.

- **A fortress that re-exports imported reputation now carries forward a signed record of the keys it verified, so a third fortress can still verify it.** Before this change, a fortress that imported another fortress's reputation and then re-exported (a second hop) had no way to prove those foreign attestations' signer keys, so a receiving fortress reported them unverifiable and refused import even though every hop had individually verified. Exports now include a signed `known_signers` table under a new, additive manifest version that always carries it; the original manifest version never does, so an existing bundle verifies unchanged and an older verifier refuses a new export cleanly through its own existing unknown-version handling rather than misreading it. The table only ever states that a given key derives a given DID: it is never treated as proof that a signer was independently verified by anyone but the fortress that is currently vouching for it, and a table that cannot be trusted (malformed, incorrectly signed, or naming a signer it should never name) fails the whole verification and import outright rather than degrading silently. A signer key retired for a disclosed-compromise reason is never carried forward by this table without the same explicit operator opt-in the rest of exit already requires for compromised keys, and the table's own storage is capped rather than allowed to grow without bound.
- **Sovereign Data Warehouse vault export and import are on the shipped MCP catalog.** `sdw_export` and `sdw_import` were built and tested but never registered by the production server, so no shipped surface could export the vault despite the project rule that persisted agent output be inspectable and exportable. Both are registered by the composition root as non-relaxable Tier 1 (a hand-authored policy listing them under Tier 3 is corrected at load and classified Tier 1 at the gate). Export writes a signed, still-encrypted bundle into a fresh per-export directory under the fortress's own `sdw-exports/` (an operator-directed archive, never a carriage path). Containment bound: the write refuses a symlink anywhere on the validated path, rechecks the directory's identity immediately before the file is opened and immediately after it is renamed, and unlinks what it wrote on any change; a swap that lands inside the window between a recheck and the next filesystem call is not detected (Node exposes no directory-relative open or rename). Import is all-or-nothing only on a backend with a storage transaction, and the shipped filesystem fortress has none, so `sdw_import` refuses on it today, before any approval prompt; only a bundle this fortress exported (`source_key_ref: this-fortress`) can be re-imported; the raw `identity_sign` tool refuses payloads carrying the SDW export manifest, state-envelope, audit-event, receipt and audit-checkpoint signing domains. Post-export deletion (`sdw_export_delete`) is NOT shipped: it needs a backend-wide serialization boundary that does not exist yet.
- **IC-16: one wrapped agent now owns a fortress's SDW memory across server processes.** The first identified wrapped agent to touch a fresh, empty SDW atomically creates a master-MAC-authenticated owner pin; every memory, memory-file, provenance, migration, signer-maintenance, export, and import route authenticates that same durable pin before touching the shared scope. A second process with another wrapped identity is refused on its first call. Filesystem first-claim uses an atomic no-overwrite publish, and owner transfer uses a genuine lock-serialized compare-and-replace rather than the unsafe read-compare-rename prototype. Existing unpinned SDW data is never inherited by whichever process arrives first: it refuses until the operator stops Sanctuary and runs the interactive `sanctuary sdw-owner claim`; transfers are also interactive, name the exact current and new identities, and compare-and-replace the exact authenticated record. `sanctuary doctor` reports missing, invalid, mismatched, and locally-unmatched pins. The cooperative-mode identity remains the wrap-written harness configuration value; this closes distinct correctly wrapped cross-process isolation, not an agent that can rewrite and relaunch another harness's entire MCP configuration.
- **`sdw_memory_provenance` reports passages admitted by a memory archive import.** A passage that arrived through a cross-fortress memory archive import now reports `verified` with its origin-trust tier (foreign for a signed-memory archive, legacy-unattested for a V1 archive) and the transfer lineage reference named by the import that admitted it. The tool had returned a generic denial for every such passage while `memory_get` read it back and the underlying provenance verified. The tool binds the foreign origin to the local passage through the admission record this fortress signed at import time (the origin digest it commits to, the local passage id it names, and the lineage reference it carries); the passage-id check is not loosened, and a companion presented for a passage it does not describe is still refused. Locally authored passages report exactly what they reported before.
- **Successful `sdw_memory_provenance` reads are audited.** Each read appends one durable record (passage id and whether it was found, never the body) before the answer is returned; a downed audit sink denies rather than answers unlogged.

- `sanctuary audit-chain verify --no-strict` exits 10 when verification completes with findings, while clean verification exits 0 and strict findings exit 1. The JSON report remains `FAIL` whenever findings are present.
- `sanctuary doctor` warns when an audit chain has unsigned checkpoints and no verified checkpoint signatures.

## [1.7.2] - 2026-07-27

Patch release: fixes the release pipeline so the signed macOS Castle Wall app can actually launch. No server-side code changes.

The CI-built macOS app attached to v1.7.0 and v1.7.1 was signed and notarized but could not launch on any Mac. The binaries claim restricted entitlements (system extension install plus the NetworkExtension content filter provider), and macOS AMFI refuses to spawn a restricted-entitlement binary whose bundle carries no embedded provisioning profile. The local operator build embedded two profiles (one in the outer app, one in the nested system extension bundle) from files on the build machine; the CI workflow had no copy of either, and the build script's missing-profile branch only warned and continued. Signing, notarization, stapling, and spctl all pass on such a bundle, so nothing in the pipeline caught it.

### Release pipeline

- **The provisioning profiles are committed to the repo (`castle-wall-macos/signing/`) and embedded in CI builds before signing.** A provisioning profile is not a secret: it ships inside every distributed app and cannot sign anything. The build script now resolves profiles from an explicit override, the operator's local copy, or the repo copies, and a missing profile is a hard build failure in wrapped mode instead of a warning, because the output could never launch (#1035).
- **Fail-closed launchability assertions run before notarization.** A new `verify-embedded-profiles.sh` asserts that both embedded profile placements exist, that every restricted entitlement the signed binaries claim is covered by the embedded profile's grant, and that `codesign --verify --deep --strict` passes; each failure names exactly what is missing. The release workflow and the local wrapped build both run it (#1035).
- **A launch smoke test runs on the CI runner after signing and stapling.** It direct-executes the host binary under a watchdog and fails loudly on a signal death or exec refusal (the AMFI kill measured on the v1.7.1 asset is an instant SIGKILL, exit 137). The test proves the shipped bundle spawns and executes application code on a stock macOS runner; it does not prove filter enforcement, system extension activation, or a GUI launch (#1035).



Patch release: completes the exclusive-egress gate path that shipped in v1.7.0, the first signed and notarized macOS release. No new capability.

The v1.7.0 tag was cut before three gate-path fixes landed. As tagged, an unmodified agent harness could not reach the exclusive-egress gate (reaching it required a bespoke token header that no stock HTTP client sends), and a gate-daemon plist healed at boot did not take effect until the NEXT boot, because launchd had already loaded the stale job. v1.7.1 carries the reachability fix (#1024) and both boot fixes (#1027, #994), so the gate path is usable by stock proxy-honoring agents and a healed plist takes effect in the boot that healed it. Claim bound: the bootout-before-bootstrap ordering and the combined heal-then-take-effect sequence are unit-proven against the launchd seams; the hardware reboot re-drill of the combined behavior is still pending, so the same-boot self-heal is not claimed proven on real hardware yet.

### Fixed

- **Exclusive-egress gate is reachable by proxy-env-honoring harnesses.** The gate now accepts standard HTTP Basic proxy credentials whose password carries the existing generation-bound token payload, and the release wrapper exports HTTP(S)_PROXY/http(s)_proxy only at exec time after the release barrier and token checks pass. Clients that ignore proxy environment variables still cannot use this path; this does not add transparent interception (#1024).
- **Exclusive-egress proxy credential residual is documented.** The wrapper delivers the per-generation proxy credential through the agent harness environment, so agent-side tooling that dumps its own environment can expose it in harness logs; credentials rotate per generation and remain uid-bound at the gate. `NO_PROXY` remains unset because pf confinement already blocks direct loopback for the confined uid; setting it would change the denial path, not restore loopback introspection (#1024).
- **Boot path boots out a stale loaded gate-daemon job before bootstrapping, so a healed plist can take effect in the SAME boot.** A 12-cold-reboot hardware drill showed the plist self-heal writing the healed file to disk on every stale-plist boot (5/5) while the gate daemon still started on none of them (0/5): launchd had already loaded the stale job, so a raw `bootstrap` no-opped and `kickstart` relaunched the cached stale argv. Both the gate and the sibling peer-resolver boot paths now route through the shared bootout, settle-to-unloaded, bootstrap, kickstart chokepoint; an already-running healthy daemon is pre-checked and left alone; and a gate-daemon bootstrap failure is a HARD parked outcome folded into the release-barrier verify, never a logged-and-released one (#1027).
- **Boot self-heals a stale pre-#986 gate-daemon plist.** A host armed on a pre-#986 build carries a gate-daemon plist with a non-absolute `node` interpreter that fails on every boot and previously required a manual repair. The boot supervisor now re-renders the plist with the boot daemon's own absolute interpreter path through the same builder the install path uses, atomically and fail-safe: a write failure is logged and audited, and the release barrier still parks fail-closed (#994). Combined with #1027 the heal is intended to take effect in the same boot; that combined behavior is unit-proven, with the hardware re-drill pending.
- **Observe/learn promotion now reaches live enforcement (#1031).** Promote publishes rules into the same `policy/egress/rules/` source the enforcement daemons read (the ratified Option A convention), scoped to the current routing mode (gate-uid under exclusive routing, with rewrite on mode change and an operator-gated rescope path for orphaned rules), serialized against provisioning by a shared cross-process writer lock, and guaranteed to carry exactly one genuine habeas distress lane so a fresh promote composes on Linux. Five review rounds with an independent second-family gate at each; the on-hardware promote-then-reach drill (an agent-side CONNECT through the gate after re-arm) is still owed before any reach claim widens.
- **Honest `promote` copy: promoted observe/learn rules do not yet reach live enforcement.** The promote success message and help text claimed promoted rules take effect immediately, but promote currently writes to a rule source the enforcement daemons never read, so approved destinations stay denied (fail-closed). The CLI copy and the ROADMAP entry now state that defect plainly until the enforcement wiring lands (#1030).
- **Release-barrier refusals are observable.** A refused release records why, so a parked agent is diagnosable instead of silently held (#1025).
- **Exclusive-egress oracle refresh now fails closed loudly on hung refreshes.** The root supervisor bounds a refresh attempt, invalidates known tokens at timeout, caps abandoned work, and guards the oracle write path so a late abandoned attempt cannot mint a live token. A permanently abandoned probe can still cap later attempts; it now surfaces as stuck and denies by token expiry instead of silently preserving freshness (#1023).
- **Harness park verification waits for launchd to settle.** Repair/unprotect park verification reuses the shared stopped-settle loop and refuses fail-closed with measured elapsed time and sample count when the harness remains running or launchd status is untrustworthy. The `--stand-down-agent` flag is now required to acknowledge that repair and unprotect stop/disable the agent harness (#1023).
- **Castle Wall daemon collision messages show a real pid when available.** The already-running message interpolates the active-config pid, or says `pid unavailable` when the socket-only guard has no pid, and no longer emits the literal `<pid>` placeholder (#1023).
- **Mesh split-brain is raised on a policy refused as a replay, not only on one applied** (#1022).
- **One exported chokepoint for wrap's PyYAML interpreter resolution.** Refusals name what was probed, and a doctor check shares the same matcher so the check cannot drift from the behavior it checks (#1020).

### Release pipeline

- **Notary credentials are validated against Apple in preflight, before any build step** (#1018).
- **The publish signing gate fails closed.** The step whose name falsely reported signing as skipped is deleted, and a fail-closed probe runs before the irreversible `npm publish` (#1019).

### CI

- Playwright container image is derived from `server/package.json` instead of hand-pinned (#1029); two timing flakes are fixed at the cause, not with bigger timeouts (#1021); GitHub Actions bumps: checkout 7 (#970), setup-node 7 (#971), setup-python 7 (#1026), rust-toolchain (#972).

### Dependencies

- Server: minor-patch group, 7 updates (#1017), body-parser (#985), hono (#1009), fast-uri (#1001), brace-expansion (#982), postcss (#1011). Menubar: serde_with (#941), quinn-proto (#1010).

## [1.7.0] - 2026-07-26

Minor release. Roughly three and a half weeks of feature, hardening, and fix work since v1.6.1 (2026-07-01). The additions are backward-compatible and the new enforcement mechanisms fail closed. This section groups the work; per-PR detail is in the git history from the v1.6.1 tag through the v1.7.0 tag.

Two headlines. First, this is the first release whose macOS app artifact is signed and notarized: the release pipeline names a missing Apple credential instead of dying inside Keychain (#1008) and notarizes before zipping (#1015). Second, the unified-protect exclusive-egress path lands end to end in code: one protect flow can provision a confined agent account, arm a per-uid pf-anchored exclusive route through a dedicated gate process, hold the agent parked behind a release barrier until the gate verifies, and tear down per agent through a registry.

Known limit, fixed in v1.7.1: this tag predates the gate-reachability fix (#1024) and the boot fixes (#1027, #994). As tagged, an unmodified agent harness cannot reach the exclusive gate, and a gate-daemon plist healed at boot takes effect only on the next boot. See [1.7.1].

### Added

- **Exclusive-egress gate (unified-protect Slice 5).** A locked multi-uid pf-anchor registry (#935), a gate-port generation state machine with a bind-first helper (#938), the gate as its own trusted computing base with a dedicated `sanctuary-gate` uid, fail-closed client auth, and a root liveness oracle (#943), exclusive routing composition with gate-lane byte-identity (#948), a release barrier that holds the agent parked behind a parked LaunchDaemon, a root hold file, and exec-wrapper verification (#957), arming wired into the provision flow (#959), per-agent unprotect through the registry with a sole-agent invariant and an all-verb provision lock (#961), an exclusive-egress posture object rendered coarse-only on every surface (#947), and the unified-protect enforcement core underneath it: loopback gate, pf confinement, peer-id, policy parity (#854).
- **Castle Wall confined-agent provisioning and observe/learn.** Signed per-uid allow-list egress provisioning that refuses to arm fail-closed (#905), agent-account auto-provisioning folded into one protect flow (#893, #901, #903), configure-origin folded into enable for a one-command arm (#892), observe/learn allow-list v1 with deny-and-record and a human-gated promote (#897), and two-confined-uid classification with a rule-scope axis (#930).
- **Castle Wall audit and export rail.** Slice M macOS audit-producer authenticity: producer-key mint and publish, full-mode daemon signing, and an `audit-verify` CLI (#927), a signing watchdog that makes a silent per-flow audit-emission stall loud (#946), an emission-liveness watchdog detecting decided-versus-emitted divergence (#960), an operator-side enforcement-event exporter with a frozen public event schema (#907), and a streaming consumer with a durable cursor, config loader, and CLI verb (#911).
- **File grant.** Box-local read-only governed file-grant v1 (#896), a cross-uid read-scope enforcement primitive built on an inode-scoped ACL plus an agent-uid readability probe (#917), and reachability plus fortress-traverse boundary hardening from drill F1 (#925).
- **Evidence pack v0.1-preview.** Slices 1 through 4, honesty-swept (#933), then hardened by repeated honesty-chokepoint waves: daemon-store disclosure at every census-presenting render site (#939), egress-legend re-truing (#937), dry-bar close-outs (#942), honest merged-census arithmetic (#953), retention determinability (#954), usable-figures honesty (#958), census/coverage consistency and manifest serialization (#962), attested-window counting and read-failure sanitization (#966), and unjustified-claim chokepoints (#969).
- **Fleet and entitlement.** Operator add-machine enrollment with node-count capacity binding (#894), signed compliance-attestation export with offline verify (#895), an offline Ed25519 fleet-entitlement scaffold that fails closed to community (#859), paid-tier license issuance CLI with a v2 signed schema and tamper-evident ledger (#868), ledger anti-rollback anchor and issuer-key pin (#871), downgrade UX with a signed revocation list and an operator-visible downgrade log (#890), node-count enforced on the daemon federation roster (fleet control plane PR-B), and a persisted, rehydrated node roster (#888).
- **Dashboard and UI.** One paper/ink token system shared across every web surface (#963), a posture-first landing with nav reorder (#964), an evidence spine on existing data: denominators, freshness, evidence links (#965), unified login and fleet switcher on the same design (#850), a read-only fail-closed fleet-roster panel (#861), and slice 1 of a PWA mobile companion, phone as an approval surface (#992).
- **Privacy and query anonymity.** Tier B PII rewrite wired into the live substrate path (#996), the privacy-filter tier-2 surface pinned local-only (#997), and zero unrequested outbound by default with the update check made opt-in (#869).
- **Substrate and wrap.** A second bundled blocklist plugin with a registry-pinned-key loader chokepoint (#865), a Hermes-YAML parse-parity guard that refuses if the sidecar is down (#864), and surface-scoped wrap-meta and backups with non-destructive meta removal and an orphan-guard on all rollbacks (#848).
- **Docs and positioning.** North-star positioning applied across the public surface (#998, #1000), machine-resident-factor custody-bootstrap posture (#993), the "Residency Is Not Custody" blog piece (#923), a habeas honest-limit section (#874), a standards compliance-evidence crosswalk (#876, #878), and a configure-origin step in the macOS arm runbook (#877).

### Security

- **Audit stores split by writer.** The fortress audit store is split into a root daemon chain and an operator chain (#929), extended to the checkpoint namespace (#945), with atomic lock acquire and inode-verified staleness break (#944), inode-verified lock release, clock-skew-safe staleness, and temp GC (#950), a reload-drop chain marker with an O(1) in-lock tail scan (#922), and an authenticated, head-clamped enforcement-export cursor (#952).
- **Evidence binding.** Every protection claim is bound to the subject of its evidence (#976), digest subjects are bound to posture evidence (#978), audit attribution is verified before projecting agents (#979), and Linux canonical subjects are bound with the operator baseline mirrored in the Rust verifier (#980, #981).
- **Cross-language canonicalization parity.** The sysext manifest canonicalizer is byte-parity with the Node signer, closing a drill-found silent reject of every egress manifest (#915), unsafe-integer canonicalization is rejected fail-closed (#924), uncanonicalizable audit events settle as rejections rather than looping (#926), and adversarial cross-language parity vectors pin the contract (#921).
- **Daemon robustness.** Egress policy reload can no longer hang the daemon (#912), derived DNS allow is scoped to the host's active resolver set (#914), the daemon heartbeat no longer clobbers the operator TTL so the dead-man auto-disarm fires (#885, contract pinned in #887), enable refuses without an agent-origin descriptor (#883, #884), a signer-helper boot-readiness preflight runs before arming (#882), and launchctl calls are bounded with no destructive same-fortress rebootstrap (#904).
- **Federation and recovery hardening.** Fail-closed guardian Recovery Cascade covering quorum-reuse, envelope-confusion, and malformed rosters (#858), atomic guardian-requirement mutation with a deleted-sync-state fail-closed latch (#856), an external anti-rollback anchor and audit-witnessed floor for the guardian disable-gate (#867), forged reputation imports rejected with aggregates-only and tier-weight tamper-proofing (#862), fail-closed workload host-attestation and undeclared-finding seal origin-auth (#863), and attestation badge green positively earned with no false-green on signal drop (#866).
- **Surface hardening.** An initial-url SSRF gate in httpGetText with strict base64url manifest decode (#870), console 500 responses no longer leak internal error detail (#872), and wrapped-install upgrade advice carries a semver-shape guard (#873).
- **Structural guards.** Template literals are tokenized in comment stripping so the em-dash and attribution guards cannot be fooled (#1004), and the test-baseline guard scopes its fail-above demand to server/ commits and installs where git actually runs the hook (#967).

### Fixed

- **The exclusive-egress drill wave.** Drill-found fixes on the install-and-arm path: native dscl attribute-prefix parsing (#977), hold-dir chokepoint and parked-install stand-down (#968), stale exclusive-routing-marker self-heal and gate-daemon crash surfacing on arm timeout (#983), an absolute node interpreter pinned in the gate-daemon argv (#986), Hermes config-parity python resolved by PyYAML importability (#987), the oracle refresh loop starting, and loudly reporting when it cannot start, on an empty boot registry (#988, #991), confined-agent peer uid resolved via a privileged resolver (#1003), a confined Hermes that can start, re-arm, and restore the agent's grants on a refused arm (#1006), a mode-independent pre-mutation residue gate (#1012), the pf enable reference bound to a boot session and to our own anchor (#1013), and the fortress named in every passphrase resolution, with a test failing closed when it resolves the operator's own (#1014).
- **Castle Wall accuracy.** Honest drain-fault basis and heartbeat/producer-signing comment accuracy (#984), watermarked exactly-once observe-fold idempotency (#931), Linux daemon FLAT-shape egress folds (#934), promote preserving signed operator-baseline and agent-origin descriptors (#899), the daemon subcommand honoring `--fortress` (#900), and provision-pin no longer clobbering the signer-owned global pin (#898).
- **Install and tooling.** Quickstart clean-install build unbroken (#936), the vite-node script runner pinned, removing a phantom dependency (#949), staging-record validation with fleet-deps dedup (#956), and test de-flakes across castle-wall, dashboard, and federation suites (#891, #920, #928, #989).

### Dependencies

- Grouped minor-patch bumps across server, quickstart, and menubar (#844, #845, #879, #913).

## [1.6.1] - 2026-07-01

Patch release: the install path works again, and the first-run experience tells the truth. No new capability.

The headline fix: `npx @sanctuary-framework/mcp-server` had been broken since v1.4.0 ("could not determine executable to run") because the package declared no bin matching its unscoped name. This release restores the bare-npx form, makes `sanctuary protect`/`wrap` write a version-pinned MCP entry into harness configs (no more dead entries at harness restart, no drift to whatever `latest` becomes), and adds a CI gate that packs the real publish tarball and proves both invocation forms resolve so this class of breakage cannot ship again.

### Fixed

- **Bare `npx @sanctuary-framework/mcp-server` resolves again.** Added the `mcp-server` bin entry npm needs for scoped-package basename resolution; broken v1.4.0 through v1.6.0 (#846).
- **Wrap writes a pinned, working MCP entry.** Harness configs now get `npx -y -p @sanctuary-framework/mcp-server@<version> sanctuary` instead of the unpinned bare form, so the entry works at harness restart and does not drift across releases; the update notice also suggests the exact announced version instead of `@latest` (#846).
- **MCP stdio stdout purity.** An audit-log notice that could print to stdout on the stdio boot path now goes to stderr, keeping the JSON-RPC channel clean; a new test pins stdout purity (#843).
- **Pristine unwrap survives failed and interrupted wraps.** The wrap metadata that `--unwrap` uses to restore your original config is now written only after every wrapped surface verifies, with full rollback of all surfaces if any step fails, a fallback metadata write if a rollback itself fails, and loud, explicit guidance in the residual corner cases instead of silent state (#843).

### Changed

- **The "protected" banner is evidence-gated.** The wrap flow's protection banner now requires a real, fresh, signature-gated Castle Wall enforcement verdict (the same standard as the dashboard) and fails closed on any probe error; first-run copy no longer overstates what a fresh wrap provides (#843).

### CI

- **Install-path gate.** A new workflow packs the publish tarball and asserts the bare npx form, the pinned wrap form, and every declared bin all resolve (#846).

## [1.6.0] - 2026-07-01

Minor release. The published `latest` channel is at 1.5.0, which predates the single-surface concierge dashboard, the dashboard status-honesty hardening, and a set of honest install-time messaging fixes. This release brings `latest` back in line with `main`. The feature weight is a semver minor bump: the additions are backward-compatible and the honesty fixes remove overclaims rather than add capability. Per-PR detail is in the git history from the v1.5.0 tag through `main`.

The headline is the concierge dashboard: the conversational concierge is now the single default surface an operator sees, with posture folded to a `/posture` view and a dedicated Verify nav item. Alongside it, the dashboard status surface is hardened so the sovereignty score and the layer cards reflect a real enforcement verdict and never show green on mere config presence. The release also ships honest install-time messaging for the setup flow and for the Hermes wrap path, and a Castle Wall arming runbook for macOS. The macOS Castle Wall bounds are unchanged: per-uid allow/deny plus boot-survival plus WAN-containment are proven; there is no per-flow rule-attributed audit trail.

### Added

- **Single-surface concierge dashboard.** The v1.1 conversational concierge is now the single default dashboard surface: the conversational spine, a click-to-clear approvals queue, and an agent switcher (#830), promoted to the default with posture folded to a `/posture` view and a Verify nav item (#832).
- **Model-choice privacy note in setup.** The CLI setup flow now surfaces the model-choice privacy tradeoff so an operator can see it at configure time (#829).

### Changed

- **Dashboard is now conversational-first.** The default surface is the concierge; the posture home moves to `/posture` and verification gets its own nav item rather than being the landing view (#832).

### Hardened

- **Dashboard status never shows green on config presence.** The `/api/sovereignty` score and the layer cards now reflect a real enforcement verdict, not the presence of a config file, so the dashboard cannot report green when Castle Wall is not actually enforcing (#828).

### Docs & Fixes

- **Honest Hermes first-run messaging.** The Hermes wrap path gives honest first-run messaging when `~/.hermes/config.yaml` already exists, instead of implying a fresh setup (#836).
- **Honest Castle Wall fresh-wrap messaging plus a macOS arm runbook.** Fresh-wrap messaging no longer shows a spurious re-pin nag, and a new macOS arming runbook plus status and deploy doc currency ship alongside it (#834).
- **Version and macOS-capability currency.** README, ROADMAP, and quickstart are brought to current version and honest macOS capability bounds (#833).
- **Changelog honesty and artifact cleanup.** A signed-self-update overclaim is corrected and stray Codex artifacts are removed (#827); a dead `intelligence configure` reference in the CLI is fixed (#829).

## [1.5.0] - 2026-06-30

Minor release. Roughly two weeks and a large body of feature, hardening, and fix work since the v1.4.0 tag (2026-06-15). The feature weight is a semver minor bump: the additions are backward-compatible and the new enforcement mechanisms ship default-off and fail-closed. This section groups the work; per-PR detail is in the git history from the v1.4.0 tag through `main`.

The headline since 1.4.0 is the signed operator policy-distribution rail that pushes a signed policy across a fleet of machines, a remote operator console with a fleet switcher and honest per-node policy-version and drift reporting, a consolidation of every approval-bearing route behind a single fail-closed authentication chokepoint, a competitor-readiness hardening wave (config-downgrade and anti-rollback gates anchored to a custody MAC, plus a fail-closed signed-update verifier that is built but not yet wired into the live update path), and live PII scrubbing on the query-anonymity surface. Two real daemon out-of-memory paths on large audit logs were closed.

### Added

- **Signed operator policy-distribution rail.** An operator can publish a signed policy that propagates across federated machines: the slice-1 distribution rail (#789), policy-push cursor-less signed-payload reconstruction fixes caught on the stock CLI (#792, #794), real per-node policy version and drift surfaced in the fleet console (#793), a fleet-wide sync-health rollup with honest distribution status (#788), and verified compromise-root joiner-adopt (#802, gated HALT pending custody-core review).
- **Remote operator console and fleet switcher.** A remote operator console with a fleet switcher for managing multiple machines from one surface (#375), plus Slice 2 park-not-exit with a user-domain launchd LaunchAgent (#724).
- **Optional M-of-N guardian sign-off on the revoke and kill path.** A default-off, fail-closed gate that can require a threshold of guardian signatures before a federation revoke or kill action proceeds (#824). Correction, 2026-08-07: this quorum gate cannot currently be enabled on a shipped fortress; the single-operator revoke path is what runs. Do not rely on guardian quorum for revoke or kill. Open defect: **IC-10**.
- **Live PII scrubbing on the query-anonymity surface.** Tier-B live PII redaction wired through a real redactor behind an auth-gated route (#819), plus Slice-1.5 connection-reuse hygiene that closes a connection-fingerprint leak (#815).
- **Optional ERC-8004 on-chain registry confirmation.** An off-by-default, egress-gated recognition path that can confirm an agent against an on-chain registry (#803).
- **NIST AI RMF 1.0 compliance crosswalk.** A NIST AI Risk Management Framework crosswalk extending the existing EU AI Act compliance pack (#769).

### Security

- **One fail-closed authentication chokepoint for every approval-bearing route.** Tier-1 approval authentication is consolidated to a single bearer-only `requireToken` chokepoint that never places a token in served HTML (#800), extended to custody-mutation routes (#801), operational-mutation routes (#806), and the console, anomaly, and policy routes (#816), with second-angle sibling gaps closed across templates and init auth, config-posture coverage, and the approval aggregator default-deny (#808).
- **Generic 401 with no auth oracle, and default-deny on non-GET mutations.** The dashboard returns a generic 401 that does not reveal whether authentication or authorization failed, and gates non-GET mutations default-deny; this closed a real live hole where a consent-config mutation was released by loopback auto-auth without the operator bearer (#823).
- **Competitor-readiness hardening wave.** A fail-closed signed-release-manifest verifier for the self-update advisory (#818): the verifier mechanism is built and rejects any unsigned, wrong-key, or tampered manifest, but it is NOT yet wired into the live update path and ships behind a placeholder key, so the live update advisory is not yet signature-gated (the signed path stays disabled until a real release key is pinned). Plus a config-downgrade gate rebuilt on a custody-MAC anchor, replacing an earlier unsigned baseline (#805); mesh anti-rollback and activator-downgrade gates (#804); and a config-baseline deletion-replay close-out anchored to a boot-anchored monotonic witness (#817, gated HALT pending custody-core review).
- **Exfiltration hardening of the default API allowlist.** Messaging channels are dropped from the default API allowlist so the out-of-the-box posture does not permit them (#820).
- **Multi-agent SDW isolation guard.** A guard intended to block multi-agent Sovereign Data Workspace memory use until per-agent custody isolation lands (#822). Correction, 2026-08-07: the original process-local guard did not hold across two agents sharing one host. Correction, 2026-09-01: the Unreleased durable one-owner-per-fortress binding closes that distinct correctly wrapped cross-process case; the cooperative harness-config rewrite bound remains explicit.

### Fixed

- **Two real daemon out-of-memory paths on large audit logs.** The full-mode daemon in-memory-array leak that triggered an out-of-memory after about seven minutes is bounded (#821), and the audit-chain reload amplification that re-materialized the whole decrypted chain per verification tick is replaced with a streaming verified-chain pass that releases each entry (#825).
- **Honest fleet and federation reporting.** A federation banner and drift null-guard corrected from adversarial-sweep findings (#795), and a cursor-null federation path that still returned 403 (#794).
- **Dependency and tooling refresh.** Upgrade to Vite 8 and Vitest 4 clearing dev-tooling audit advisories (#814), a `ws` override clearing the runtime memory-exhaustion advisory (#813), and the server-minor-patch dependency group (#798), alongside several CI test-stability fixes (#810, #811, #812, #790).

## [1.4.0] - 2026-06-15

Minor release. The published `latest` (1.3.3, 2026-05-26) is roughly three weeks behind `main`, which has accumulated a large body of feature, hardening, and fix work since the v1.3.2 git tag. This release brings `latest` back in line with `main` and reconciles the version story: there is no separate v1.3.3 git tag, and the feature weight here is a semver minor bump.

The headline since 1.3.3 is the macOS Castle Wall enforcement proof, a wave of Sentinel and audit-surface hardening that closes agent-facing policy-inference and self-attestation leaks, the agent-native cooperative surface, the Sovereign Data Workspace storage spine, federation v1 plumbing, signed transparency checkpoints with opt-in external-anchoring scaffolding, and the operator custody and distress-channel mechanisms. This section groups the work; per-PR detail is in the git history from the v1.3.2 tag through `main`.

### Added

- **Castle Wall macOS: per-uid allow/deny egress-enforcement demonstration.** The signed system extension and content-filter provider now have a clean allow/deny demo captured on a real host (Mini1, macOS Tahoe 26.5.1, system extension v716; drill 2026-06-11). Agent egress to a non-allowlisted address is blocked, agent egress to an allowlisted hostname is allowed, and operator egress is unaffected, across armed cycles with graceful disarm and dead-man fail-open. This promotes the macOS egress row in `ASSURANCE_MATRIX.md` from `partial` to `proven`. Supporting work: IP/CIDR rule matcher with auto-derived scoped DNS allow (#464), headless arm/disarm verbs `sanctuary castle-wall enable|disable` routed through LaunchServices for Tahoe (#448, #462), provider-side dead-man lease for wedge-proof headless disarm (#471), live content-filter state in `sanctuary castle-wall status` (#456), operator-differential baseline-allow with a signed descriptor (#374), and an operator override plus `audit-findings` verb for a broken audit chain (#461).
- **Castle Wall macOS hostile-guest containment (Apple Containerization box).** The trusted launcher applies seccomp-deny-AF_VSOCK inner-confinement to uncooperative plugins; the vminitd escape reproduced without the jail is shut with it (drill N=3/3, 2026-06-09). A static-binary jail-delivery path for python-less guest images is built and unit/CI-verified but has not yet run its own box drill (#443, #441, #439, #376). This is one inner-confinement layer, not full plugin isolation.
- **Agent-native cooperative surface.** A safety base (gate verify-mode, preflight, opaque-handle ownership) plus a cooperative surface of verbs, help, introspection, compound operations, events, and audit search for agents operating their own fortress (#417, #419).
- **Sovereign Data Workspace (SDW).** Storage spine with an enforced write gate that cannot persist secrets, Phase 2 stores (working-state, query-history, document-corpus), blind plaintext query-history timestamping, provenance-derived taint propagation, and a memory-backend adapter contract (#420, #421, #449, #440, #438, #484). Current correction: approval-bound vault export/import is not shipped because `createSdwTools` has no production caller, so persisted SDW agent output is not exportable despite AGENTS.md MUST-NEVER #2. Open defect: **IC-15**.
- **Federation v1 foundation.** A `/v1` node skeleton with session ceremony, enable/disable/status verbs, durable operator attestations, agent protect/unprotect endpoints, node sync plumbing, and a cross-machine sync plus identity-portability demo (#445, #457, #465, #466, #507).
- **Verifiable transparency checkpoints.** Signed enforcement-evidence checkpoints with a standalone offline verifier (#451). The `proven` row in `ASSURANCE_MATRIX.md` covers the format and verifier properties only; that row records no hosted transparency log and no external anchoring as part of the proven claim, and publishing remains a manual operator action. An opt-in external-anchoring path to Sigstore Rekor (salted-hash-only, fail-loud) and auditor-side anchor verification are present in code (#487, #489) but are not part of the proven trust claim.
- **Operator custody and recovery.** One-master-per-fortress establishment with a two-factor floor and no silent lockout-key generators, journaled two-phase master rotation that re-keys the whole fortress under an epoch-scoped audit chain, and anti-rollback epoch anchoring with a Rekor counter-floor cross-check (#496, #501, #506, #512).
- **Habeas distress channel.** A reserved guaranteed-egress distress port with a local listener and a CLI verb, with Linux conflict-gate parity. The operator-trust limit is documented honestly: the writ is filed with the jailer (#497, #500, #503).
- **Anomaly detectors (Sentinels).** Credential-use-sequence and cross-agent-distribution detectors, a time-of-day-conditioned baseline detector, and root-cause hints derived from feature contributions (#483, #490, #495).
- **Operator and workload mechanisms.** Wave 1.5 operator CLI verbs (`doctor`, `completion`, audit search, generate-systemd), a split-process Tier-A supervised protect mode, undeclared-workload detection (live versus declared), host attestation with a registry projection, a plugin vendor-contract surface, a sovereignty-posture dashboard home, and an exit-machinery slice for memory-class minting under explicit consent (#433, #509, #513, #514, #508, #505, #515).

### Security

- **Agent-facing audit redaction inverted from denylist to allowlist.** Agent-facing audit, read, and search surfaces now expose only an explicit allowlist of fields, closing several policy-inference and self-attestation leaks that a denylist had let through (#573, #570).
- **Sentinel re-tiering closes self-attestation and policy-inference leaks.** `compliance_generate_eu_ai_act_bundle` and `audit_export_siem` move from Tier-3 to Tier-1 (operator approval required), and policy-read tools require approval, closing agent self-approval and policy-leak paths (#577, #575, #413, #414, #416, #418).
- **Approval-path hardening.** Approval decisions require an operator token even on loopback auto-auth, legacy dashboard approval buttons POST through the token gate, and redirect-inbox approval is bound to the request args to close an amplification path (#525, #526, #521).
- **At-rest and crypto hardening.** The state version-anchor is authenticated against in-place tampering, audit-log rotation is authenticated with a MAC'd checkpoint, keychain writes deliver the secret via stdin rather than argv, underscore-prefixed namespaces are treated as internal-only, derived namespace keys are zeroed on eviction, and secure-delete passes are fsynced (#394, #396, #392, #393, #522).
- **Audit producer authenticity.** Audit readers re-verify the producer signature rather than trusting a marker, with Linux daemon enforcement-event signing and producer-key provisioning (#517, #518, #520, #437).
- **Boundary and transport hardening.** Bridge verify/attest authentication with canonicalization byte-parity, did:web SSRF defense-in-depth, mesh counter monotonicity that fails closed on rollback, recursive nested-field context-gate filtering, and dependency CVE patches (#412, #434, #409, #388, #524, #519).

### Fixed

- **Castle Wall macOS operability.** A re-encoded-rule-bytes digest mismatch that could cut the operator on Tahoe is fixed by digesting the delivered rule bytes (#479); the system-extension update path now version-stamps and re-activates on launch (#480); the build fails loud if the sysext bundle is unnotarized (#481); IPC reconnect, fortress-coherent pinned-key paths, provider dispatch, and connection preservation are repaired (#367, #368, #369, #459); and the headless arm/disarm dead-man lever survives a flaky post-change verify (#467, #469).
- **Exit and migration.** Exit-bundle re-key happens under envelope custody with no credentials travelling and fail-closed import (#499), `--import-state` is rejected without source credentials (#382), and `sanctuary wrap` does read-both/write-new migration for legacy on-disk filenames (#446).
- **Wrap install-path hardening.** The Claude Code allowlist install sink is re-hardened against symlink redirection, and a Hermes `config.yaml` MCP-injection path plus a non-write-free `--dry-run` are fixed (#492, #493).
- **Reputation and policy.** Reputation tiers resolve by DID rather than instance ID and fail closed on non-finite metrics and unknown tiers (#383, #390); anomaly baselines commit only on approval to prevent poisoning (#411); and secrets are redacted from the approval context (#384).

### Changed

- **Vocabulary and layer-naming cleanup.** The deprecated `cocoon` internals and CLI alias are retired with a repo-wide vocabulary gate, and the L1-L4 layer numbering is dropped in favor of the named layers (#444, #458, #510).
- **Concordia sidecar bumped to 0.6.0** with the composition version pin updated (#566).

### Docs

- **Professionalization and onboarding.** A `server/src` module map, a frozen-surface reorg manifest, documentation conventions with a forward rule, sharpened MCP tool descriptions for the AI-agent audience, and pre-outreach repo hygiene (`SECURITY.md`, badges, SBOM, coverage tooling) (#529, #535, #538, #539, #579).
- **Honest-state doc reconciliation.** The macOS egress assurance row moved to `proven` with the 2026-06-11 drill evidence in-repo (#486), stale ROADMAP and architecture numbers were refreshed, and the habeas operator-trust limit is stated plainly.

Full release notes: [docs/releases/v1.4.0.md](docs/releases/v1.4.0.md).

## [1.3.3] - 2026-05-26

Castle Wall macOS Phase 2.5 retail UX + Track 4A IPC integration + Track 4A.2 sysext socket-path discovery. The macOS host app gains agent detection (Track 1 AgentDetector covers OpenClaw, Claude Desktop, Claude Code, Codex CLI, Hermes, Cursor, Cline), a tabbed protect/unprotect UI (Track 2), first-run welcome screen with batch protect (Track 3), plain-English activity log (Track 4B), and vocabulary normalization to `protected` across CLI + dashboard surfaces (Track 4C). Track 4A wires the Castle Wall server-side IPC daemon into `sanctuary wrap` startup so the daemon binds its UDS socket fortress-scoped, with three new CLI verbs (`sanctuary castle-wall reload`, `audit-dump`, `approve`) and auto-bootstrap of `provision-pin` at `sanctuary init`. Track 4A.2 closes the path-agreement gap between daemon and sysext via a shared discovery file at `/tmp/sanctuary-castle-active.json` with atomic-write semantics and PID-liveness checks on both sides.

Operationalizing the end-to-end IPC round-trip requires a fresh sysext bundle build + deploy to operator machines so the sysext-side Swift discovery code becomes active. The npm package ships the daemon-side discovery code immediately.

PRs: [#361](https://github.com/eriknewton/sanctuary-framework/pull/361) (Tracks 1-3 + 4B + 4C), [#362](https://github.com/eriknewton/sanctuary-framework/pull/362) (Track 4A integration), [#364](https://github.com/eriknewton/sanctuary-framework/pull/364) (Track 4A.2 sysext discovery).

Full release notes: [docs/releases/v1.3.3.md](docs/releases/v1.3.3.md).

## [1.3.2] - 2026-05-22

Patch release. Closes the v1.3.1 Mini1 drill findings: F-1.3.1-N-001 (P0 audit-chain seq-duplication race under concurrent writes), F-1.3.1-N-004 (P0 MCP read tools refused to run on a fortress with audit integrity findings), plus F-GA-3, F-GA-4, F-GA-6, F-GA-8, F-GA-9, F-GA-10/11/12, F-1.3.1-N-002, F-1.3.1-N-005, F-1.3.1-N-006. The audit chain now holds under concurrent dashboard + CLI write load, and a fortress whose chain has accumulated integrity findings remains introspectable through read-class MCP tools.

Full release notes: [docs/releases/v1.3.2.md](docs/releases/v1.3.2.md).

## [1.3.1] - 2026-05-22

Autonomous patch cascade closing five v1.3.0 GA Mini1 drill findings: F-GA-1 (P0 destructive `--fortress` quarantine), F-GA-2 (subcommand `--help` SANCTUARY_PASSPHRASE requirement), F-GA-3 (per-subcommand help, partial at 2 of 10 subcommands), F-GA-5 (Tier 1 OOB approval accepting stdin-piped `y`), F-GA-7 (import-exit-bundle silent state-skip warning). Released via OIDC Trusted Publishing.

## [1.3.0] - 2026-05-22

v1.3.0 GA: the Castle Architecture ships. Real Castle Layer 1 enforcement on Linux and macOS, four-layer architecture (Castle Wall + Sentinels + Cooperative MCP + Concordia/Verascore receipts and reputation), Mantle install-time substrate binding, synthetic-coverage harness with gate_a_green across 17 of 20 assurance rows. (Correction, 2026-08-07: read "on Linux and macOS" as macOS only. v1.3.0 did not ship Linux kernel enforcement, and Linux was never a production enforcement baseline for this release. Open defect: **IC-02, IC-03, IC-04**.)

Full release notes: [docs/releases/v1.3.0-ga.md](docs/releases/v1.3.0-ga.md).

## [1.3.0-rc.2] - 2026-05-17

Second opt-in preview on npm `next`. Default `npm install` continues pulling v1.2.17 on `latest`. The substrate trust surface is materially tighter than rc.1: 4 ASSURANCE_MATRIX rows promoted or strengthened across the 2026-05-16 cascade (8 PRs merged to main).

### Castle Wall

No functional change since rc.1. Phase 1 Linux and macOS enforcement surfaces remain the production baseline. (Correction, 2026-08-07: only the macOS surface enforced. Linux was never a production enforcement baseline for this release. Open defect: **IC-02, IC-03, IC-04**.)

### Charter (cooperative MCP, substrate trust path)

- **Audit chain: external standalone verifier shipped.** `audit-chain-verify.ts` imports only `@noble/curves`, `@noble/hashes`, and Node `fs`. External verification no longer depends on server runtime. PR #290.
- **State envelope: migration drill across legacy + schema-2 + rollback paths.** Representative legacy entries auto-migrate on first verified read when local writer identity is available. PR #296.
- **Query anonymity: provider-matrix privacy drill (84 cases) promotes the row to proven.** Next-proof-needed reduced to drill-on-add discipline. PR #291.
- **Identity signing: tool-registry raw-signing guard prevents regression on the Tier 1 `identity_sign` surface.** PR #292.
- **parseFrame: MAX_FRAME_BYTES cap closes a DoS surface; ParseStep API tightened.** PR #289.
- **Subscriber: pre-handshake gating closes a registration-window race.** PR #293.
- **Finding RRR: identity-overwrite guard prevents principal-id displacement on concurrent registration.** PR #294.

### Mantle

Phase 2 docs sweep landed (vocabulary and architecture refs). Phase 3 archive markers still pending, tracked separately.

### Heralds

No change. Concordia v0.5.1 on PyPI; v0.6 predicate primitive on Concordia main. v0.6.0 PyPI cut tracked separately.

### Infrastructure and hygiene

- wrap-cli `_audit` ENOTEMPTY cleanup race closed.
- Linux baseline-guard pre-existing failure resolved as side-effect.
- Test baseline bumped 4641 to 4760 post-cascade.

### Notes

This is an opt-in preview, not the v1.3.0 GA cut. v1.3.0 GA remains gated on a 2-week RC soak with no critical findings. npm publish for this RC must use `--tag next`.

## [1.3.0-rc.1] - 2026-05-13

Preview release for the Castle Architecture stack. This RC moves the v1.3 line onto the npm `next` channel while keeping npm `latest` on the v1.2 stable line. Operators can install the preview with `npm install @sanctuary-framework/mcp-server@next`; default installs continue to resolve to the latest v1.2.x stable.

### Castle Layer 1 enforcement

- **Castle Wall Linux Phase 1 remains the production enforcement baseline.** The Linux packet-filtering path is the current real Layer 1 enforcement surface for wrapped agents. (Correction, 2026-08-07: it never was. Linux Phase 1 was not live enforcement in this RC and was not a production enforcement baseline. Open defect: **IC-02, IC-03, IC-04**.)
- **Castle Wall macOS Phase 1 joins the RC window.** PR #219 adds the macOS packet-filter path so Phase 1 enforcement has a production-grade macOS surface in the v1.3 preview channel.

### Castle Layer 2 observation

- **WP-V1.3-1 Sentinel Baseline Pack is structurally complete.** Phi-1 through Phi-5 ship the sentinel framework, encrypted finding store, opt-in catalog, egress-volume watcher, credential-usage watcher, cross-agent-chatter watcher, suspicious-tool-call detector, and anomaly-trigger meta-sentinel.
- **WP-V1.3-2 Anomaly Detection Pipeline is at 5 of N.** Chi-1 through Chi-5 ship local classifier state, rolling baselines, operator registration UX, activity and sequence extractors, and the audit-event-class distribution drift detector with categorical PSI attribution.

### Castle Layer 3 cooperative MCP

- **WP-V1.3-3 Coordination Handoff Visualization is structurally complete.** Omega-1 through Omega-3 ship the handoff graph, dashboard visualization, and operator-facing drill-through for coordination state.
- **WP-V1.3-4 Unified Inbox Bridge is at 2 of N.** Psi-1 and Psi-2 aggregate approvals, sentinel findings, blocked egress, privacy events, budget warnings, recovery prompts, and agent errors into one operator stream, with producer wiring and encrypted at-rest persistence.
- **WP-V1.3-9 Concierge Depth is structurally complete.** Tau-1 through Tau-5 ship memory, multi-turn context, dynamic coordination context, grammar-aware rendering, and current-agent awareness for the operator concierge.
- **WP-V1.3-10 Cross-Harness Approval Inbox is structurally complete.** Upsilon-1 through Upsilon-4 ship cross-harness approval aggregation and resolution paths for wrapped-agent approval surfaces.

### Castle Layer 3 authoring and safety

- **WP-V1.3-5 Honeypot Authoring is at 4 of N.** Pi-1 through Pi-4 ship typed trap authoring, deterministic compilation, fortress-local persistence, and concrete `http_endpoint`, `filesystem`, `tool_call`, and credential trap classes.
- **WP-V1.3-6 English-Authored Policy Gates is structurally complete.** Xi-1 through Xi-3 ship compile-then-activate policy artifacts, activation lifecycle, and pre-activation conflict detection.
- **WP-V1.3-7 Auto-Trigger Ladder + Threshold Calibration is structurally complete.** Nu-1 through Nu-3 ship threshold storage, encrypted ladder state, dashboard calibration, action-class registry surface, and operator-driven auto-promotion criteria. The preview keeps promotion explicit and operator accepted.

### v1.x principle-closing work

- **WP-V1.x-QUERY-LAYER-ANONYMITY is structurally complete.** Rho-1 through Rho-3 close Principle 4 across Tier A header stripping and Tier B basic plus smart-mode PII rewriting, including the operator-side reverse-mapping memo.
- **WP-V1.x-RECOGNITION-LAYER is at 4 of N on Path C.** did:web builds 1 through 4 ship issuance, resolution, publication scaffold, exit-bundle integration, fortress-config auto-inclusion, and key rotation.

### Infrastructure and hardening

- **Sigma hardening waves are included.** The RC carries the test-discipline, console-discipline, port-discipline, concurrency-discipline, and hardening work that stabilized the v1.2 to v1.3 cascade.
- **Concordia v0.5.1 integration is included.** The preview carries RFC 8785 canonicalization, `mandate_verification`, and `DISPUTE_RESOLVED` composition semantics through the Herald layer.

### Notes

This is an opt-in preview, not the v1.3.0 GA cut. v1.3.0 GA remains gated on RC soak plus the coordinator's remaining work-package closeout criteria. npm publish for this RC must use `--tag next`; Erik owns the publish step because npm web-based 2FA binds the approval window to his foreground terminal.

## [1.2.17] - 2026-05-13

Patch release shipping the iteration-15 cascade since v1.2.16. **WP-V1.3-4 Unified Approval Inbox Bridge advances to 2 of N** with Psi-2 producer wiring plus at-rest inbox persistence. **WP-V1.3-2 Anomaly Detection Pipeline advances to 5 of N** with Chi-5 audit-event class distribution drift detection. **WP-V1.3-5 Honeypot Authoring advances to 4 of N** with Pi-4 credential honeypot traps. **WP-V1.3-7 Auto-Trigger Ladder + Threshold Calibration gains operator-facing action-class wiring** with Nu-2 dashboard calibration and action registry surfaces on top of the v1.2.16 structural closure. v1.3.0-rc.1 is cleared to cut immediately after v1.2.17 ships.

### v1.3 preview, WP-V1.3-4 Unified Approval Inbox Bridge (1 of N to 2 of N)

- **Psi-2 WP-V1.3-4 inbox bridge producer wiring plus at-rest persistence.** Adds `UnifiedInboxStore` with HKDF-AES-GCM encryption and AAD bound to `fortress_id|inbox_id`, optional durable storage for `UnifiedInboxBridge`, boot rehydration, retention pruning, and multi-fortress isolation. Five producer adapters now feed the unified inbox from Castle Wall blocked egress, Rho daily privacy aggregation, budget threshold warnings, recovery prompts, and wrapped-agent errors. Eleven new regression tests cover encryption round-trip, AAD tamper rejection, restart rehydration, retention prune, fortress isolation, and all five producer classes. PR #223.

### v1.3 preview, WP-V1.3-2 Anomaly Detection Pipeline (4 of N to 5 of N)

- **Chi-5 WP-V1.3-2 audit-event class distribution drift detector.** Adds detector-local categorical PSI classifier id `audit-event-class-distribution:psi`, deliberately collision-safe with Chi-2's generic PSI classifier. The detector supports 7-day audit-history baseline priming, online warmup fallback, and top-class drift attribution so operators can see which audit event classes drove a finding. Eighteen new regression tests cover detector registration, priming, warmup, PSI computation, attribution, threshold alerting, deterministic tie-breaking, fortress isolation, no-state-mutation-on-finding, and castle-walking purity. PR #221.

### v1.3 preview, WP-V1.3-5 Honeypot Authoring (3 of N to 4 of N)

- **Pi-4 WP-V1.3-5 credential honeypot trap class.** Adds operator-authored fake credentials that can surface through `secret_broker`, `env_var_export`, and `config_file` emission paths. Use-attempt detection emits both a read finding and a use finding through the existing Castle Wall `egress_blocked` audit path, while plausible 401/403 responses avoid disclosing honeypot status. The trap class remains server-local and introduces no new outbound allow path. PR #222.

### v1.3 preview, WP-V1.3-7 Auto-Trigger Ladder + Threshold Calibration wiring

- **Nu-2 WP-V1.3-7 action-class registry plus dashboard calibration wiring.** Adds the registry surface for three named action classes, `block_egress`, `auto_deny_tool`, and `throttle_agent`, and exposes the auto-trigger ladder calibration view in the existing v1.1 dashboard route. The action classes ship as forward-compatible contract IDs; enforcement bodies remain reserved for Castle Wall macOS Phase 1 and subsequent enforcement work. WP-V1.3-7 structural closure shipped in v1.2.16 through Nu-1 foundation plus Nu-3 auto-promotion criteria, and Nu-2 adds the operator-facing wiring on top. PR #224.

### Notes

v1.3.0-rc.1 is cleared to cut immediately after v1.2.17 ships; the release engineering prompt lives at `Review/Sanctuary/V1.3.0_RC1_Release_Engineering_Spawn_Prompt_2026-05-13.md`. npm publish remains Erik-owned because npm web-based 2FA binds browser approval to his foreground terminal context.

## [1.2.16] - 2026-05-09

Patch release shipping the iteration-14 cascade since v1.2.15. **WP-V1.x-QUERY-LAYER-ANONYMITY STRUCTURALLY COMPLETE** (Rho-3 Tier B smart mode: intent classifier, reverse-mapping memo, and concierge render-time mapping ship; with Rho-1 Tier A header strip in v1.2.12 plus Rho-2 Tier B basic in v1.2.15, Principle 4 (Opacity at the query layer) is now closed end-to-end, both tiers shipped). **WP-V1.3-6 English-Authored Policy Gates advances to 3 of N** (Xi-3 pre-activation conflict detection). **WP-V1.3-7 Auto-Trigger Ladder + Threshold Calibration advances to 3 of N** (Nu-3 auto-promotion criteria plus calibration recommendations, operator-driven, never autonomous). **WP-V1.3-5 Honeypot Authoring advances to 3 of N** (Pi-3 tool-call honeypot class completes the http_endpoint plus filesystem plus tool_call trio). **WP-V1.x-RECOGNITION-LAYER advances again** with did:web build 4 key rotation, a production-credibility step toward did:web operating as a real recognition surface across rotations. The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA continues to wait on remaining Chi-N anomaly-pipeline builds in WP-V1.3-2.

### v1.x, WP-V1.x-QUERY-LAYER-ANONYMITY STRUCTURALLY COMPLETE

- **Rho-3 WP-V1.x-QUERY-LAYER-ANONYMITY Tier B smart mode (CLOSES Principle 4 (Opacity at the query layer) end-to-end with Tier A plus Tier B both shipped).** Rho-1 closed Principle 4 at the foundation level via Tier A header strip default-on. Rho-2 added Tier B basic PII rewrite. Rho-3 lands Tier B smart mode and structurally completes the work package. Smart mode adds three capabilities. (1) Intent classifier at `server/src/query-anonymity/intent-classifier.ts` invokes `SubstrateSelector.invokeClassify()` on the existing `privacy-filter-tier-2` surface to decide which PII classes a given query intent requires preserved versus anonymized; classifier failure or low confidence falls back to anonymize-all so the privacy-preserving choice is also the failure-safe choice. (2) Smart-mode rewriter at `server/src/query-anonymity/smart-rewriter.ts` combines Rho-2 PII detection with intent-based class preservation; placeholders are emitted with deterministic shape so concierge can map them back at render time. (3) Per-query encrypted reverse-mapping memo at `server/src/query-anonymity/reverse-mapping-store.ts` uses HKDF plus AES-GCM with AAD bound to `fortressPath` plus `query_id`, so the operator sees responses with original terms restored even though the substrate never saw the originals; if the reverse map cannot be read, the concierge surface fails soft with an inline notice instead of leaking placeholders. `smart_mode_enabled` is added to the existing Tier B `PiiConfigStore` and implies effective Tier B while keeping the basic toggle independently operator-visible. Four Rho-3 audit events ship: `query_anonymity_intent_classified`, `query_anonymity_smart_rewrite_applied`, `query_anonymity_smart_mode_fallback`, `query_anonymity_reverse_mapping_used`. 18 new smart-mode regression tests. Why this matters: per the Sovereignty Stack Assessment 2026-05-10, no comparator surveyed ships query-layer anonymity at strength; smart mode (with operator-side reverse mapping so the UX does not degrade) is the visible end of that genuinely novel surface. PR #215.

### v1.3 preview, WP-V1.3-6 English-Authored Policy Gates (2 of N to 3 of N)

- **Xi-3 WP-V1.3-6 policy conflict detection.** Builds on Xi-1 compile-then-activate foundation and Xi-2 activation lifecycle. Xi-3 adds pre-activation gating that surfaces conflicts between compiled policy artifacts before they take effect, so operators cannot quietly activate a policy whose rules contradict another already-active policy. Conflict detection runs structurally at activation time, separate from authoring, preserving the additive-only invariant on the existing policy surface; operator decides whether to resolve, override, or rescind. PR #216.

### v1.3 preview, WP-V1.3-7 Auto-Trigger Ladder + Threshold Calibration (2 of N to 3 of N)

- **Nu-3 WP-V1.3-7 auto-promotion criteria plus calibration recommendations.** Builds on Nu-1 foundation (threshold configuration store, 3-rung action ladder, encrypted at-rest store with AAD bound per fortress). Nu-3 adds a 60-second scheduled `CalibrationSuggester.tick()` that evaluates rule history and emits `auto_trigger_recommendation_generated` events with a reject cool-down. Load-bearing invariant preserved structurally and tested: `tick()` never calls `promoteRule()` or `demoteRule()`; the only path that changes a rung is `acceptRecommendation()`, reached through explicit operator routes or CLI accept. Promotion is operator-driven, never autonomous, even when the recommendation is high-confidence. PR #217.

### v1.3 preview, WP-V1.3-5 Honeypot Authoring (2 of N to 3 of N)

- **Pi-3 WP-V1.3-5 tool-call honeypot class.** Builds on Pi-1 foundation (typed trap definitions, deterministic compilation, fortress-local storage) and Pi-2 filesystem trap class plus fortress-config persistence. Pi-3 adds the third concrete trap class, tool-call, completing the http_endpoint plus filesystem plus tool_call trio so the deception surface covers the three behavior shapes a compromised agent is most likely to exhibit when probing for valuable state. Authoring stays separate from enforcement (Pi-1 invariant preserved); trap class is additive to the existing Honeypot Authoring surface and respects the no-outbound-by-default rule. PR #214.

### v1.x, WP-V1.x-RECOGNITION-LAYER Path C build 4: key rotation

- **did:web Path C build 4: key rotation.** Build 1 (#190 in v1.2.11) shipped issuance, resolution, and publication scaffold; build 2 (#203 in v1.2.14) wired did:web through exit bundles; build 3 (#210 in v1.2.15) made fortress-config inclusion automatic. Build 4 advances the production-credibility surface by adding key rotation, so an operator who needs to rotate a did:web identity key can do so without breaking the recognition surface mid-flight. did:web continues to operate without trusting Sanctuary as an intermediary; rotation flows through DNS plus TLS plus HTTPS at the operator's authority host, and the receiving regime verifies the new key the same way it verified the original. PR #218.

### Notes

Test baseline floor: 4368, reflecting the iteration-14 cascade over the v1.2.15 floor of 4249. Two PRs in this cascade documented cascade-math overcount in their bodies as a transparency note rather than a regression. Rho-3 projected delta against base 4249 in isolation was +68 (4317); on top of merged Pi-3 plus Nu-3 plus Xi-3 (floor 4302), actual passing count was 4347, so the Rho-3 floor was set to 4347 to match observed reality (+23 gap reflects overlapping new-test surfaces, not test regression). did:web build 4 projected delta against 4249 in isolation was +71 (4320); on top of merged Pi-3 plus Nu-3 plus Xi-3 plus Rho-3 (floor 4347), projected floor was 4418 but actual passing count was 4368, so the floor was set to 4368 (+50 gap reflects the same cascade-math overcount class). No test regressions; full suite passes clean at 4368 on the v1.2.16 release commit. npm latest before this cut is whatever Erik most recently published; v1.2.16 is queued behind any earlier patches awaiting OTP and publish remains Erik-owned because OTP is required.

## [1.2.15] - 2026-05-09

Patch release shipping the iteration-12 and iteration-13 cascade since v1.2.14. **WP-V1.3-5 Honeypot Authoring OPENED and advanced** (Pi-1 foundation plus Pi-2 filesystem trap class and fortress-config persistence). **WP-V1.3-6 English-Authored Policy Gates OPENED end-to-end** (Xi-1 compile-then-activate foundation plus Xi-2 activation lifecycle closes the Xi-1 compile-then-activate scope). **WP-V1.3-7 Auto-Trigger Ladder + Threshold Calibration OPENED** (Nu-1 foundation). **WP-V1.x-RECOGNITION-LAYER advanced again** with did:web build 3 fortress-config auto-inclusion. **WP-V1.x-QUERY-LAYER-ANONYMITY OPENED + Principle 4 closed at the foundation level** by Rho-1 in v1.2.12 and now advances with Rho-2 Tier B basic PII rewrite; smart mode Rho-3 remains queued for iteration-14. After this release, all 9 of 9 v1.3 work packages are at minimum foundation level on main, with v1.3.0-rc.1 timing left to Erik.

### v1.3 preview, WP-V1.3 work-package openings

- **Pi-1 WP-V1.3-5 Honeypot Authoring foundation (OPENS WP-V1.3-5).** Adds the honeypot authoring core: typed trap definitions, deterministic compilation, operator-safe validation, and fortress-local storage primitives for deception surfaces that lure unsafe agent behavior without creating outbound dependencies. The foundation is additive and keeps enforcement separate from authoring so later builds can wire concrete trap classes and activation. PR #208.
- **Xi-1 WP-V1.3-6 English-Authored Policy Gates foundation (OPENS WP-V1.3-6).** Introduces the compile-then-activate path for English-authored operator policy: policy text compiles into structured gate artifacts before runtime enforcement, preserving the operator-readable source while giving Sanctuary a deterministic activation target. Xi-2 in this release closes the first compile-then-activate lifecycle scope. PR #206.
- **Nu-1 WP-V1.3-7 Auto-Trigger Ladder + Threshold Calibration foundation (OPENS WP-V1.3-7).** Opens the final v1.3 work package with the threshold configuration store and ladder foundation needed for calibrated automatic escalation. The build establishes the storage and calibration baseline that later Nu builds can surface through dashboard controls and real actions. PR #207.

### v1.3 preview, WP-V1.3 deepening

- **Xi-2 WP-V1.3-6 policy activation lifecycle.** Completes the first end-to-end path for English-authored policy gates by closing Xi-1's compile-then-activate scope: compiled policy artifacts can move through an activation lifecycle rather than remaining static compile output. This makes WP-V1.3-6 OPENED end-to-end in the preview surface while remaining additive to existing policy behavior. PR #209.
- **Pi-2 WP-V1.3-5 honeypot filesystem trap class + persistence.** Advances Honeypot Authoring beyond foundation with a filesystem trap class, fortress-config persistence, and selector boot wiring. Trap definitions now persist through fortress configuration instead of living only as authored in-memory objects, giving WP-V1.3-5 its first concrete trap class and durable operator configuration path. PR #212.

### v1.x principle-closing work

- **did:web Path C build 3: fortress-config auto-inclusion.** Advances WP-V1.x-RECOGNITION-LAYER by making did:web inclusion automatic from fortress configuration. Build 1 created the issuance/resolution/publication scaffold and build 2 carried did:web through exit bundles; build 3 removes another manual operator step by allowing configured did:web identity to flow into the relevant portability path by default. PR #210.
- **Rho-2 WP-V1.x-QUERY-LAYER-ANONYMITY Tier B basic PII rewrite.** Advances the query-anonymity work package after Rho-1 opened it and closed Principle 4 at the foundation level. Rho-2 adds the basic Tier B rewrite shape for PII-bearing query content, moving beyond header stripping while keeping the smarter mode explicitly deferred to Rho-3 in iteration-14. PR #211.

### Notes

Test baseline floor: 4249, reflecting the iteration-13 cascade over the v1.2.14 floor. npm latest before this cut is v1.2.14; v1.2.15 is the only new npm publish queued and publish remains Erik-owned because OTP is required.

## [1.2.14] - 2026-05-09

Patch release shipping the iteration-11 cascade since v1.2.13. One OPENS, one loop-close, one advancement. **WP-V1.3-4 Unified Approval Inbox Bridge OPENED** (Psi-1 brings the full set of operator-attention surfaces (sentinel findings, approvals, blocked egress, privacy events, budget warnings, recovery prompts, agent errors) into one stream). **WP-V1.x-RECOGNITION-LAYER Path C build 2 closes the Recognition + Portability loop at the exit-bundle layer** (did:web build 2 wires did:web identifiers into exit bundles so the receiving regime resolves bundle origin via DNS + TLS + HTTPS without trusting Sanctuary as intermediary; transparency note: this PR's binary already shipped in v1.2.13 due to a merge-order interaction with #204; CHANGELOG documents the source PR for attribution). **WP-V1.3-2 Anomaly Detection Pipeline advances from 3/N to 4/N** (Chi-4 adds cross-agent-timing + tool-call-sequence feature extractors; the catalog auto-lights up against Chi-3's UX). The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until WP-V1.3-2 ships its remaining Chi-N builds plus WP-V1.3-7.

### v1.3 preview, WP-V1.3-4 Unified Approval Inbox Bridge OPENED

- **Psi-1 WP-V1.3-4 unified approval inbox bridge foundation (OPENS WP-V1.3-4).** Upsilon-1 shipped the `ApprovalAggregator` covering approvals + (later) sentinel findings; Psi-1 extends the bridge to cover the FULL set of operator-attention surfaces in one stream the operator already checks. New `UnifiedInboxBridge` is an in-memory per-fortress aggregator with seven typed ingest methods that normalize per-source domain events into a stable `UnifiedInboxEntry` shape and dedupe by `(source_class, source_event_id)`: `ingestApproval` (Upsilon-1 ApprovalAggregator entry), `ingestSentinelFinding` (Phi-N finding-store entry), `ingestBlockedEgress` (Castle Wall block decision), `ingestPrivacyEvent` (Rho-1 query-anonymity, per-day aggregation), `ingestBudgetWarning` (call-governor / budget-gate threshold), `ingestRecoveryPrompt` (recovery flow prompt), `ingestAgentError` (filtered agent-side error). Per-class ingest methods take normalized inputs (not domain types), so the bridge stays decoupled from Upsilon-1 / Phi-N / Rho-1 churn. Severity escalation rules baked in: `blocked_egress` `fail_closed` / `lockdown_active` -> `critical`; `budget_warning` >= 1.0 used_fraction -> `critical`, >= 0.8 -> `alert`, < 0.8 -> `warn`; `agent_error` `agent_still_active=false` -> `critical`; `privacy_event` `filter_denied` -> `alert`, `headers_stripped_summary` -> `info`. Four HTTP routes mounted under `/api/inbox/unified/*` via the existing `authMiddleware`: `GET /api/inbox/unified` (list with filters), `GET /api/inbox/unified/stream` (SSE: ingest + resolve), `GET /api/inbox/unified/:inbox_id` (full detail), `POST /api/inbox/unified/:inbox_id/resolve` (operator marks resolved). Filters: `source_class`, `severity`, `since`, `include_resolved`, `limit`. CTO call inline: spawn prompt called for three routes (list, detail, stream); Psi-1 also ships POST resolve since it is structurally part of the bridge surface and the dashboard SPA needs it to close the operator loop. Three new audit ops: `unified_inbox_entry_aggregated` (fires on every successful ingest), `unified_inbox_entry_resolved` (fires when operator resolves), `unified_inbox_entry_deduped` (fires when a duplicate ingest hits). Castle-walking: no new outbound surface; reads server-local domain events only; resolve is operator-action observability with audit emission. PR #200.

### v1.x, WP-V1.x-RECOGNITION-LAYER Path C build 2: CLOSES Recognition + Portability loop at exit-bundle layer

- **did:web build 2: exit-bundle integration (closes Recognition + Portability loop at the exit-bundle layer).** Build 1 (#190 in v1.2.11) shipped issuance + resolution + publication scaffold for did:web. Build 2 wires did:web into the existing portability artifact (exit bundle) so the receiving regime resolves the bundle's origin via DNS + TLS + HTTPS without trusting Sanctuary as intermediary. Operator flow: source side runs `sanctuary exit export --out bundle --did-web=did:web:alice.example.com:fortress:abc123:agent:default --did-web-authority-host=alice.example.com`; receiver runs `sanctuary exit import bundle --activate --did-web-allowed-host=alice.example.com` (or `--skip-did-web-verify` for explicit-opt-out degraded confidence). Manifest extension: `ExitBundleIdentityBinding` gains optional `did_web?` field of shape `{ identifier, authority_host, published_at? }`, present only when the operator explicitly supplies the binding at export time; the signed manifest body covers the field by construction (lives inside `ExitBundleManifestBody`), so an attacker who substituted the pointer without re-signing the body would be rejected at the existing manifest-signature gate. Export path: `exportExitBundle` accepts optional `didWeb` opt; on present binding, validates two structural rules (identifier parses; authority_host matches parsed host) and embeds. Pubkey match is the import-side verifier's job: receiving regime confirms operator's claimed `fortress_master_pubkey` matches the resolved DID Document. Import path emits three audit operations with three outcomes: `exit_bundle_did_web_export_included` (export side), `exit_bundle_did_web_import_verified` (import side, with outcome enum: `success` / `mismatch` / `resolution_failure` / `skipped`), `exit_bundle_did_web_authority_host` (import side, captures operator-visible host). Outcomes: `success` (DID Document fetched + pubkey matched; import proceeds with recognition-layer confidence); `mismatch` (resolver fetched a DID Document whose pubkey did not match the manifest's claimed key; import FAILS with `ExitBundleImportError` code `did_web_mismatch`); `resolution_failure` (`host_not_allowed` / `fetch_failed` / `timeout` / `not_found` / `invalid_json`; import proceeds with a warning in `result.warnings`; operator can re-run with allowed-host set or skip-flag). **Transparency deviation: this PR's binary already shipped in v1.2.13** because it merged to main between the iteration-10 cascade and the v1.2.13 release-PR squash; GitHub's squash-merge of the v1.2.13 release PR auto-rebased onto this commit, so #203's source diff rode along in v1.2.13's tag binary even though that release's CHANGELOG documented only iteration-10. v1.2.14 documents the source PR here for attribution; binary contents on the v1.2.14 tag are the same as v1.2.13 with respect to this PR. PR #203.

### v1.3 preview, WP-V1.3-2 Anomaly Detection Pipeline (3/N to 4/N)

- **Chi-4 WP-V1.3-2 cross-agent-timing + tool-call-sequence feature extractors.** Builds on Chi-1 foundation + Chi-2 drift-detection classifiers + Chi-3 operator UX. Adds two new feature extractors that catch anomaly classes the per-agent-activity extractor cannot see. cross-agent-timing surfaces per-(agent-pair) co-fire rate, inter-event time distribution (p50 / p99), and Pearson correlation strength over 5-minute buckets, catching lockstep / co-firing patterns that look normal individually but are anomalous in their CORRELATION. tool-call-sequence surfaces per-agent distinct-tools-used, max sequence length, 3-gram Shannon entropy, and 2-gram repeat-pattern score over a 5-minute sliding window, catching data-exfiltration-shaped repeats and unusual orderings that look normal in per-feature COUNTS but are anomalous in their SEQUENCE. New modules at `server/src/anomaly-detection/feature-extractors/cross-agent-timing.ts` (pure function `extractCrossAgentTiming`, `CO_FIRE_WINDOW_MS = 60s`, `CORRELATION_BUCKET_MS = 5min`, Pearson coefficient handles both positive and negative correlation, operator-meaningful drift in either direction) and `server/src/anomaly-detection/feature-extractors/tool-call-sequence.ts` (pure function `extractToolCallSequence`, `SEQUENCE_WINDOW_MS = 5min`, reads `proxy_call:*` audit entries, mirrors per-agent-activity extractor's tool-call attribution; idle agents skipped). Two new detector classes at `detectors/cross-agent-timing-detector.ts` + `detectors/tool-call-sequence-detector.ts`, both extend `AnomalyDetector` (Chi-1 base, Chi-2 multi-classifier shape) + use `RollingBaselineClassifier` as the primary classifier; operator can attach Chi-2's CUSUM and PSI classifiers via `addClassifier()` to catch mean-shift and distribution-shape drifts in the same feature stream. Predict-then-observe invariant preserved per classifier (Chi-1 + Chi-2 invariant). Forward-compat catalog at `detectors/index.ts`: new `ANOMALY_DETECTOR_CATALOG` registers per-agent-activity (Chi-1) + cross-agent-timing (Chi-4) + tool-call-sequence (Chi-4). Mirrors Phi-1's `PHI1_BASELINE_CATALOG` shape. Chi-3's CLI + dashboard subscription UX consumes this catalog directly; the new detectors light up in operator UX automatically. CTO call inline: Chi-3's catalog file (`anomaly-catalog.ts`) and Chi-4's catalog file (`detectors/index.ts`) coexist on main; reconciliation into a single canonical catalog is a v1.4+ housekeeping pass once the surface stabilizes. Castle-walking: no new outbound surface; pure statistical math; no LLM call; ML training stays on operator's machine. PR #202.

### Notes

Test baseline floor: 4085 (Linux CI), reflecting the iteration-11 cascade over the v1.2.13 official iteration-10 floor of 4034 (did:web build 2 +16 already in v1.2.13 binary, Chi-4 +17, Psi-1 +18). The on-main floor at v1.2.13 tag was 4050 because of the did:web build 2 carry-along; the iteration-11-only delta against that 4050 floor is +35 (Chi-4 + Psi-1).

## [1.2.13] - 2026-05-09

Patch release shipping the iteration-10 cascade since v1.2.12. Three closures in one cascade. **WP-V1.3-3 Coordination Handoff Visualization STRUCTURALLY COMPLETE** (Omega-3 workflow-state visualization closes; multi-handoff workflows are now an operator-visible first-class object). **WP-V1.3-2 Anomaly Detection Pipeline advances from 2/N to 3/N** (Chi-3 anomaly subscription UX + drift visualization closes Chi-1's deferred operator-UX scope; the operator finally has a CLI + HTTP surface to subscribe detectors, inspect drift findings, and read per-agent classifier state). **Sigma-7 closes the structural EADDRINUSE pattern Sigma-6 did not fully cover** (a randomPort handed to a constructor that calls `.listen()` internally; Sigma-6's scanner only saw syntactic `.listen()` call sites). With WP-V1.3-3 complete, four of nine v1.3 work packages are now structurally complete (WP-V1.3-1 Sentinels, WP-V1.3-3 Coordination Viz, WP-V1.3-9 Concierge Depth, WP-V1.3-10 Cross-Harness Approval Inbox). The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until WP-V1.3-2 ships its remaining builds (Chi-4+ additional feature extractors) plus WP-V1.3-7.

### v1.3 preview, WP-V1.3-3 Coordination Handoff Visualization STRUCTURALLY COMPLETE

- **Omega-3 WP-V1.3-3 workflow-state visualization (CLOSES WP-V1.3-3).** Third and final Coordination Handoff Visualization build. Omega-1 (#191) shipped the chronological handoff log; Omega-2 (#196) shipped the per-handoff context-transfer breakdown; Omega-3 lifts isolated handoff events into multi-handoff WORKFLOWS so the operator finally sees the shape of a multi-agent collaboration as a single object: who started it, who participated, how recently it was active, and whether it is still in progress, stalled, or done. Two new modules. (1) `server/src/coordination/workflow-grouper.ts`: pure functions `groupHandoffsIntoWorkflows`, `determineWorkflowState`, `workflowIdFromRoot`. Grouping path 1 (explicit `workflow_link`) primary; grouping path 2 (heuristic 5-minute window + shared-agent chain) fallback. State enum: `completed | stalled | in_progress | unknown`. (2) `server/src/coordination/workflow-state-tracker.ts`: stateful diff observer that emits `WorkflowStateChange` records as the list-route handler observes transitions; per-fortress scoped. Surface extensions: three new audit ops on `COORDINATION_VIEW_AUDIT_OPS` (`operator_workflow_view_opened` for the list route, `operator_workflow_drilled` for the detail route, `coordination_workflow_state_changed` for server-side observation), three new HTTP routes on the existing `/api/coordination/*` surface (`GET /api/coordination/workflows` for the chronological list, `GET /api/coordination/workflows/:workflow_id` for the detail, `GET /api/coordination/workflows/stream` for SSE). `dashboard.setHandoffLog()` accepts optional `workflowStateTracker` and `contextTransfer` fields; the dispatch path forwards them through to `handleCoordinationRoute`. Server-boot wiring at `index.ts` constructs a per-fortress `WorkflowStateTracker` alongside the existing `HandoffLog` + `HandoffEventBridge`. CTO call inline (documented in workflow-grouper.ts header): the spawn prompt's literal heuristic reads "same source-target pair within 5 minutes," but the strict-pair rule would split multi-hop chains like `Cline -> OpenClaw -> Cursor` into separate workflows, defeating the WP-V1.3-3 acceptance gate's example. Shipped heuristic chains handoffs that share at least one agent (sender or recipient) within the 5-minute window; same posture as Phi-3 cross-agent-chatter watcher's connectivity heuristic. Castle-walking: no new outbound surface; reads server-local audit log only; no LLM call (purely operator-eyes view). PR #199.

### v1.3 preview, WP-V1.3-2 Anomaly Detection Pipeline (2/N to 3/N)

- **Chi-3 WP-V1.3-2 anomaly subscription UX + drift visualization (closes Chi-1's deferred operator-UX scope).** Chi-1 shipped the anomaly detection pipeline foundation (`AnomalyDetector` framework + rolling-baseline classifier + dispatcher) and explicitly deferred operator-visible registration UI; Chi-2 added CUSUM + PSI classifiers; Chi-3 closes that deferred scope. The operator now has a CLI + HTTP surface to subscribe detectors, inspect drift findings, and read per-agent classifier state. Five new surfaces. (1) Catalog at `server/src/anomaly-detection/anomaly-catalog.ts` ships `ANOMALY_CATALOG` (mirrors Phi-1 `PHI1_BASELINE_CATALOG` pattern). One entry today: per-agent-activity x rolling-baseline. Chi-2's CUSUM + PSI add additional entries once that classifier surface lands; UX automatically lights up against them. (2) HTTP routes at `server/src/anomaly-detection/anomaly-routes.ts` mounted under `/api/anomaly/*` with the existing `authMiddleware` (loopback auto-auth + bearer-token gating). Seven routes: `GET /api/anomaly/detectors` (catalog + VIEW_OPENED audit), `GET /api/anomaly/subscribed` (dispatcher's detector list), `POST /api/anomaly/:detector/subscribe?classifier=<id>`, `DELETE /api/anomaly/:detector/subscribe?classifier=<id>`, `GET /api/anomaly/findings` (narrowed to `anomaly:*` prefix), `GET /api/anomaly/findings/:id` (+ FINDING_DRILLED audit), `GET /api/anomaly/classifier-state` (per-agent training snapshot). The eighth route from the spawn prompt (SSE findings stream) is deferred to a follow-up SPA build (drift flag D2). (3) CLI at `server/src/cli/anomaly.ts` ships six subcommands mirroring the Phi-1 `sanctuary sentinel` pattern exactly: `anomaly detectors list`, `anomaly list-subscribed`, `anomaly subscribe <detector> --classifier <id>`, `anomaly unsubscribe <detector> --classifier <id>`, `anomaly findings [--since --severity --detector-id --agent-id --limit]`, `anomaly findings show <finding-id>`, `anomaly classifier-state <detector> --classifier <id>`. Subscriptions persist to `<storage>/anomaly-subscriptions.json` (sibling of `sentinel-subscriptions.json`). Server boot reads the file to populate the dispatcher. (4) Subscription store at `server/src/anomaly-detection/anomaly-subscription-store.ts`: file-based, version-stamped, deduping. Matches sentinel subscription-store shape. (5) Two new Chi-3 audit ops emitted by the routes for operator-action observability. Castle-walking: no new outbound surface; reads server-local data only; CLI never opens an outbound socket. PR #197.

### Test infrastructure hardening (Sigma-7 closes the structural pattern Sigma-6 did not fully cover)

- **Sigma-7 port-discipline extension to api.test.ts + full server/test audit.** Iteration-8's Omega-1 CI run hit a new EADDRINUSE flake on `test/dashboard/api.test.ts:port 35292`. Same structural class as the 9 to 10 incidents Sigma-6 closed on `dashboard.test.ts`, different file. Sigma-6's scanner missed it because `api.test.ts` has no syntactic `.listen()` call in its own text: the port is passed into a constructor (`startDashboardServer({ port: randomPort() })`) that calls `.listen()` internally. Sigma-7 ports the `api.test.ts` case to the canonical helpers, audits the full `server/test` tree for the same class of offender, fixes all five files found, and extends the regression gate so the pattern can't silently re-appear. Six files defined a local `randomPort()` helper and handed the port to a constructor or factory that called `.listen()` internally: `test/dashboard/api.test.ts` (Omega-1 flake source; fixed via `port: 0` ephemeral so the SUT does NOT bake the port in; Sigma-6 rule option 1, the structurally correct pattern, collision-proof by construction); `test/dashboard-standalone-v010-4.test.ts` (4 sites), `test/dashboard-standalone-v010-5.test.ts` (1 helper, 1 site), `test/dashboard-standalone-v010-6.test.ts` (1 helper, 1 site), `test/security/dashboard-no-query-token.test.ts` (1 site) all use `DashboardApprovalChannel`, which bakes the port into selfOrigin and one-click session URLs (Sigma-6 rule option 2: `bindWithRetry(async () => { const port = randomTestPort(); ... })`); `test/security/sec-002-auto-deny-hardcoded.test.ts` (6 sites; previously whitelisted with a `// port-discipline: ignore` comment that referenced a deferred v1.x housekeeping follow-up; Sigma-7 closes that follow-up via two-port allocation receiver + webhook callback coordinated via a single bindWithRetry wrap with teardown of partial state on inner-throw; also fixed the silent-receiver helper to handle the listen 'error' event explicitly so EADDRINUSE propagates as a rejected promise instead of hanging forever). Scanner extension at `server/scripts/test-port-discipline.ts` now detects the constructor / factory port-passing pattern in addition to the syntactic `.listen()` shape Sigma-6 covered. Iteration-7 + iteration-8 + iteration-9 already shipped without the `SKIP_TEST_BASELINE` escape hatch under Sigma-6; Sigma-7 hardens the floor structurally so the next iteration's flake class is also one the scanner catches at PR-time, not at production CI. PR #201.

### Notes

Test baseline floor: 4034 (Linux CI), reflecting the iteration-10 cascade over the v1.2.12 floor of 3994 (Sigma-7 +0 net, Chi-3 +24, Omega-3 +16).

## [1.2.12] - 2026-05-09

Patch release shipping the iteration-9 cascade since v1.2.11. Three OPENS-and-advancements in one cascade. **WP-V1.x-QUERY-LAYER-ANONYMITY OPENED + Principle 4 (Opacity at the query layer) closed at the foundation level** (Rho-1 Tier A header strip default-on; per the Sovereignty Stack Assessment 2026-05-10, no comparator surveyed ships query-layer anonymity at strength). **WP-V1.3-2 Anomaly Detection Pipeline advances from 1/N to 2/N** (Chi-2 adds CUSUM and PSI drift-detection classifiers alongside Chi-1's rolling baseline). **WP-V1.3-3 Coordination Handoff Visualization advances from 1/N to 2/N** (Omega-2 adds per-handoff transferred-vs-withheld context-transfer breakdown to Omega-1's chronological log). The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until WP-V1.3-2 ships its remaining builds (Chi-3 operator-visible registration UI, Chi-4+ additional feature extractors), WP-V1.3-3 ships its remaining builds (Omega-3 workflow-state visualization), plus WP-V1.3-7.

### v1.x, WP-V1.x-QUERY-LAYER-ANONYMITY OPENED

- **Rho-1 WP-V1.x-QUERY-LAYER-ANONYMITY foundation + Tier A header strip default-on (OPENS WP-V1.x-QUERY-LAYER-ANONYMITY; CLOSES Principle 4 (Opacity at the query layer) at the foundation level).** Sanctuary becomes the first sovereignty stack to ship structural query-layer anonymity at default-on. Per the Sovereignty Stack Assessment 2026-05-10: no comparator surveyed (SSI stacks, personal data stores, decentralized social, confidential computing) ships query-layer anonymity at strength; this is genuinely novel ground. Tier A strips fingerprintable HTTP headers from every outbound substrate-selector call, structurally unconditional, no operator-side opt-out at v1.x. Three pure capabilities at `server/src/query-anonymity/header-strip.ts`. (1) `stripHeaders(headers)` returns `{ stripped, removed }` where `removed[]` is the per-header audit trail with reason classification. (2) `createAnonymizedFetch(baseFetch, onAudit?)` wraps a fetch-compatible function so every wrapped call strips headers, defeats undici defaults (`User-Agent` + `Accept-Language` forced to empty strings if caller did not set them), and fires the audit callback with the per-call summary. The substrate selector wires this in once at construction; substrate clients receive the wrapped fetch transparently. Bypass requires editing the selector constructor; no runtime knob. (3) `detectPiiInHeaders(headers, { hostname? })` is the zero-PII ship-gate helper, detecting four PII classes (email, IPv4/IPv6, hostname, system-locale); regression test asserts a real wrapped-fetch end-to-end call leaks zero PII through to the base fetch even when the caller leaked all four classes upstream. Strip list at v1.x covers `user-agent`, `sec-ch-ua{,-mobile,-platform,-platform-version,-arch,-bitness,-model,-full-version-list}`, `accept-language`, `referer`, `referrer-policy`, `origin`, `via`, `forwarded`, `x-forwarded-for`, `x-real-ip`, `x-client-ip`, `dnt`, `sec-gpc`. Required-preserved list (per substrate auth contracts) covers `authorization`, `content-type`, `content-length`, `host`, `accept`, `x-api-key` (Anthropic), `anthropic-version`, `anthropic-beta`, `openai-organization`, `x-stainless-package-version`, `x-goog-api-key`, `x-goog-user-project`. `server/src/intelligence/selector.ts` constructor wraps `cfg.fetchImpl` (or `globalThis.fetch`) with `createAnonymizedFetch`; the audit callback appends a `query_anonymity_headers_stripped` L2 entry per call with `url`, `method`, `stripped_count`, `removed[]`, and `required_preserved[]`. Every substrate client (Ollama, Venice, Frontier) receives the wrapped fetch transparently, so the Tier A invariant cannot be bypassed without editing constructor wiring. New CLI surface ships query-anonymity diagnostics; new HTTP routes at `/api/query-anonymity/*` (auth-gated via existing operator middleware) expose the strip list, recent strip events, and Tier B status. Tier B (PII payload rewrite) opt-in pending Erik review; Tier A (header strip) ships default-on. New work-package doc at `server/docs/query-anonymity-tiers.md` covers the threat model, tier definitions, and v1.x scope. 24 new regression tests at `server/test/query-anonymity/header-strip.test.ts` cover the strip list, PII detection across all four classes, real wrapped-fetch end-to-end invariant, required-preserved boundary, undici-default defeat, and audit-callback fan-out. Castle-walking: no new outbound surface (this PR REDUCES the per-call header surface). PR #193.

### v1.3 preview, WP-V1.3-2 Anomaly Detection Pipeline (1/N to 2/N)

- **Chi-2 WP-V1.3-2 CUSUM and PSI drift-detection classifiers.** Chi-1 shipped the anomaly-detection pipeline foundation with a single rolling-baseline (Welford) classifier and explicitly deferred real drift detection. Chi-2 closes that deferral with two well-established classifiers. CUSUM (Cumulative Sum, `classifiers/cusum.ts`) tracks per-feature C+ / C- accumulators with `k`-sigma slack and `h`-sigma decision threshold; detects mean shifts that single-sample tests miss. Welford running mean + variance under the hood; CUSUM accumulators reset on sign change via `max(0, ...)` clip. Default `k=0.5` sigma, `h=5` sigma; score = `max(C+, C-) / (h*sigma)`; score >= 1 maps to `info` severity, escalating with continued drift. PSI (Population Stability Index, `classifiers/psi.ts`) does per-feature quantile-bin distribution comparison; detects shape shifts (bimodality, heavy tails) even when the mean has barely moved. Two-phase lifecycle: warmup builds the training set + locks quantile bin boundaries; operational accumulates a rolling current window. Industry-standard thresholds (stable < 0.1, warn 0.1 to 0.25, alert >= 0.25) mapped to Chi-1's severity ladder via piecewise-linear scaling so PSI=0.1 maps to score 3 (warn) and PSI=0.25 maps to score 6 (alert). Multi-classifier-per-detector framework: `AnomalyDetector` base class gains `addClassifier()`, `removeClassifier()`, `listClassifierIds()`, `getAllClassifiers()`; `evaluate()` iterates over every attached classifier and each independently decides absorb-vs-emit (predict-then-observe per classifier; Chi-1 invariant preserved). Dispatcher gains `addClassifierToDetector()` / `removeClassifierFromDetector()` helpers that build a fresh `ClassifierStateStore` per classifier from the fortress context. Four new audit operations: `anomaly_classifier_subscribed`, `anomaly_classifier_unsubscribed`, `anomaly_cusum_drift_detected`, `anomaly_psi_distribution_shift_detected`. CUSUM / PSI specific events fire in addition to the generic `anomaly_finding_emitted` so operators can filter the audit log per classifier without walking finding details. 19 new regression tests at `server/test/anomaly-detection/cusum-and-psi.test.ts`. PR #195.

### v1.3 preview, WP-V1.3-3 Coordination Handoff Visualization (1/N to 2/N)

- **Omega-2 WP-V1.3-3 per-handoff context-transfer breakdown.** Builds on Omega-1's `HandoffEntry` foundation. For each handoff, decomposes what context was TRANSFERRED to the receiving agent vs what was WITHHELD; surfaces in the per-handoff detail route as `context_transfer_breakdown` alongside the existing `entry` + `source_audit_entry` payload. Backward-compatible (Omega-1 callers that ignore the field still work). Why this matters: per-handoff context-transfer breakdown makes Castle Layer 3 cooperative-MCP integrity legible at the operator UX layer; the operator needs to know which context crossed the boundary for each handoff. New module `server/src/coordination/context-transfer-extractor.ts`. Shape: `ContextTransferBreakdown { handoff_entry_id, transferred: ContextItem[], withheld: ContextItem[], source: 'structured' | 'composition' | 'heuristic' | 'llm-assist', confidence: 0..1 }`; `ContextItem { category: 'memory' | 'credentials' | 'plans' | 'outputs' | 'audit-refs' | 'other', summary (truncated 240 chars), size_hint: 'minimal' | 'small' | 'medium' | 'large' }`. Four resolution paths in fixed order: Path A (structured) for explicit `transferred` / `withheld` fields in audit details (confidence 1.0; today never fires from current Tau-3 emissions, scaffolded for future Tau-X explicit emission); Path B (composition) for `composition_completed` receipt-references decomposition (confidence 0.9; today never fires from HandoffLog queries because composition events are mesh-only, same finding as Phi-3 + Omega-1, but extractor handles direct details); Path C (heuristic) is the common path at v1.3 Omega-2, deriving transferred from cross_harness_approval policy_rule_id (`state_export` to outputs, `broker_secret` to credentials) or from `v1.1_local_handoff` `new_status` + `reason_class` (confidence 0.5 with category match, 0.3 fallback); LLM-assist (optional) routes through the substrate selector's `sentinel-scoring` surface for low-confidence Path C results, degrading silent on substrate failure (confidence 0.6 on success >=0.4). HTTP route extension: `GET /api/coordination/handoffs/:entry_id` response gains `context_transfer_breakdown` field; new audit event `operator_handoff_context_transfer_decoded` fires per breakdown produced. CTO call inline: LLM-assist routes through `sentinel-scoring` substrate surface (closest sibling Castle Layer 2 observability concern); a dedicated `coordination` `Surface` union expansion is a v1.4+ refinement once this surface accumulates real production traffic. 17 new regression tests at `server/test/coordination/context-transfer-extractor.test.ts`. PR #196.

### Notes

Test baseline floor: 3994 (Linux CI), reflecting the iteration-9 cascade over the v1.2.11 floor of 3934 (Omega-2 +17, Chi-2 +19, Rho-1 +24).

## [1.2.11] - 2026-05-09

Patch release shipping the iteration-8 cascade since v1.2.10: the read-only operator-facing Coordination view opens a new v1.3 work package, and the recognition arm of v1.x Principle 5 opens at the foundation level via did:web. Two OPENS in one cascade. **WP-V1.3-3 Coordination Handoff Visualization OPENED** (Omega-1). **WP-V1.x-RECOGNITION-LAYER Path C primary OPENED** (did:web foundation), closing Principle 5 (Recognition + Portability) recognition arm at the foundation level. The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until WP-V1.3-2 ships its remaining builds (Chi-2 drift detection, Chi-3 operator-visible registration UI, Chi-4+ additional feature extractors), WP-V1.3-3 ships its remaining builds (Omega-2 per-handoff context-transfer breakdown, Omega-3 workflow-state visualization), plus WP-V1.3-7.

### v1.3 preview, WP-V1.3-3 Coordination Handoff Visualization OPENED

- **Omega-1 WP-V1.3-3 coordination handoff visualization foundation (OPENS WP-V1.3-3).** Operator-visible read-only Coordination view: chronological handoff log + per-handoff context-transfer summary + audit-event drill-down. Sibling to the existing Sentinels and Approval Inbox views. Why this matters: operators running multiple wrapped agents need to SEE what their agents are doing together, and handoffs between agents are the most important state transitions; without visibility, operators cannot audit the multi-agent workflow OR diagnose where work stalled. Seven new surfaces. (1) `HandoffLog` at `server/src/coordination/handoff-log.ts` reads the existing audit log for the handoff-shape event classes and normalizes into `HandoffEntry`; API is `query(opts)` for chronological newest-first list with since/until/agent_id/limit filters and `getEntry(entry_id)` for full detail with the source audit payload; stable per-fortress entry_id derived deterministically from the audit_event_id (SHA-256, 32 hex chars) so the same audit entry always maps to the same id across server restarts. (2) Audit-event union covers `v1.1_local_handoff` (Tau-3 in-process coordination, explicit sender + recipient agent ids) and `cross_harness_approval_aggregated` (Upsilon-1 cross-harness aggregator, modeled as wrapped-agent to synthetic operator pair); `composition_completed` is documented as out of scope at v1.3 because composition events are mesh-only signed envelopes and do not flow through the audit log today (same finding as Phi-3 cross-agent-chatter watcher; module doc notes the extension point). (3) Three HTTP routes at `server/src/coordination/handoff-routes.ts`: `GET /api/coordination/handoffs` (chronological list, filtered), `GET /api/coordination/handoffs/stream` (SSE live updates), `GET /api/coordination/handoffs/:entry_id` (full detail); all auth-gated via the existing operator middleware shared with sentinels + approval-inbox surfaces. (4) `HandoffEventBridge` in-process subscriber pattern that lets the SSE stream receive new entries without coupling `HandoffLog` to a transport; Phi-1 sentinel-dispatcher pattern mirrored. (5) Two new operator-action audit events: `operator_coordination_view_opened` (fires on the list route), `operator_handoff_entry_drilled` (fires on the detail route); observability-only, no operator decision authority added. (6) Dashboard wiring: `setHandoffLog({ handoffLog, eventBridge, auditLog, operatorId })` on the dashboard; dispatch entry point routes `/api/coordination/*` through `handleCoordinationRoute` when bound; mirrors `setSentinelDispatcher` pattern from Phi-1. (7) Server-boot wiring at `index.ts` constructs `HandoffLog` + `HandoffEventBridge` per fortress and binds them to the dashboard. Castle-walking: no new outbound surface, reads server-local audit log only, no LLM call (purely operator-eyes view), no new operator attack surface introduced. 16 new regression tests at `server/test/coordination/handoff-log.test.ts`. PR #191.

### v1.x, WP-V1.x-RECOGNITION-LAYER Path C primary OPENED

- **did:web foundation (OPENS WP-V1.x-RECOGNITION-LAYER recognition arm; CLOSES Principle 5 recognition arm at the foundation level).** The smallest-buildable surface for sovereign agent recognition built against the open web's existing DNS + TLS trust chain. Sanctuary now ships portable did:web identifiers backed by operator-controlled HTTPS + the fortress's existing Ed25519 keys; no third-party trust roots, no centralized registries, no foreign issuers. Path C primary per the v1.x recognition-layer roadmap; Path A (KERI) and Path B (centralized DID method) are not on the critical path. Three pure capabilities at `server/src/recognition/did-web.ts`. (1) `issueDidWeb(opts)` generates a W3C-DID-Core-conformant did:web identifier bound to a fortress's existing Ed25519 public key in two shapes per spec: fortress-level `did:web:<host>` and agent-scoped `did:web:<host>:fortress:<fid>:agent:<alabel>`; DID Document uses JsonWebKey2020 + Ed25519 OKP JWK for the verificationMethod, with authentication + assertionMethod both referencing `<did>#key-1`. The DNS + TLS chain on `authority_host` IS the trust root. (2) `resolveDidWeb(did, opts)` performs HTTPS fetch + JSON parse + verificationMethod sanity check + optional expected-key match; Castle-walking enforcement semantics: `opts.allowed_hosts` is the opt-in surface, an empty allowlist returns `host_not_allowed` synchronously without ever opening a socket, and the operator's Castle Wall egress filter enforces the same allowlist at the kernel level. (3) `publishDidWebDocument(identifier)` is a pure function returning the canonical JSON artifact + the URL the operator must serve from their own HTTPS host; spec-mandated paths are `/.well-known/did.json` (fortress-level) or `/fortress/<fid>/agent/<alabel>/did.json` (agent-scoped); Sanctuary does not operate the HTTPS server (publication is the operator's own infrastructure choice). Plus `parseDidWeb`, `didToUrl`, `deriveDidWebFromPrivateKey`, and `DID_WEB_AUDIT_OPS` constants (`did_web_issued`, `did_web_resolved`, `did_web_published`) for downstream emitters. New CLI surface at `server/src/cli/did-web.ts` plus dispatch in `server/src/cli.ts` ships two foundation verbs: `sanctuary did-web issue --authority-host <host> [--agent-label <label>]` decrypts the fortress identity, generates the did:web identifier + DID Document, persists both at `<storage>/recognition/did-web.json` and `<storage>/recognition/did.json` (the publication artifact), and prints the URL the operator must serve at + the SHA-256; `sanctuary did-web show [--json]` reads the previously persisted record and exits non-zero if none issued. CLI never opens an outbound socket; the opt-in to did:web is the operator's choice to run `issue --authority-host`. Subsequent builds (key rotation, multi-key, verification middleware, one-click publish) layer on top. 25 new regression tests across issuance (7), publication (4), resolution (8), did-to-URL mapping (4), and multi-fortress isolation + audit ops (2). Castle-walking: foundation surface emits zero outbound network calls; resolution opt-in proven structurally via the empty-allowlist refusal path; recognition happens on the operator's own DNS + TLS posture. PR #190.

### Notes

Test baseline floor: 3934 (Linux CI), reflecting the iteration-8 cascade over the v1.2.10 floor of 3893 (Omega-1 +16, did:web foundation +25; the two branches each rebased onto the v1.2.10 floor 3893 before landing).

## [1.2.10] - 2026-05-09

Patch release shipping the iteration-7 cascade since v1.2.9: the fifth and final Castle Layer 2 sentinel closes the Sentinel Baseline Pack, a sibling statistical-drift surface opens the Anomaly Detection Pipeline, and a test-discipline omnibus structurally resolves the two flake classes that had been blocking clean merges across iterations 2 through 6 of the v1.3 cascade. **WP-V1.3-1 Sentinel Baseline Pack STRUCTURALLY COMPLETE** (Phi-5). **WP-V1.3-2 Anomaly Detection Pipeline OPENED** (Chi-1). The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until WP-V1.3-2 ships its remaining builds (Chi-2 drift detection, Chi-3 operator-visible registration UI, Chi-4+ additional feature extractors), plus WP-V1.3-7.

### v1.3 preview, WP-V1.3-1 Castle Layer 2 Sentinel Baseline Pack STRUCTURALLY COMPLETE

- **Phi-5 WP-V1.3-1 anomaly-trigger meta-sentinel (CLOSES WP-V1.3-1).** Fifth and final baseline Castle Layer 2 sentinel; distinct from Phi-1 through Phi-4 in that it reads the per-fortress `SentinelFindingStore` (not the audit log directly) to detect patterns across the four first-order sentinels' findings. Three triggers with distinct severity classes: (A) compound, at least two distinct sentinel-IDs fired warn or alert on the same `agent_id` within the last 24h, fires alert per affected agent; (B) fortress count spike, 24h count of all findings exceeded mean + 3 sigma (warn) or + 6 sigma (alert) of the rolling 7-day baseline; (C) novel combo, the set of distinct sentinel-IDs that fired in the current 24h window has not appeared in any prior baseline window, fires info. New module `server/src/sentinel/sentinels/anomaly-trigger.ts` extends the Phi-1 `Sentinel` base. `details.trigger` carries a stable `AnomalyTriggerClass` enum (`compound | count_spike | novel_combo`) so dashboard consumers branch on cause without parsing the rest of the payload. `evidence_audit_ids` slot is reused to carry contributing first-order finding-IDs (not raw audit-log entries) so operators drill from a second-order finding into the contributing first-order findings. Framework change: `SentinelContext.findingStore` added as an optional field; `SentinelDispatcher.subscribeSentinel()` auto-populates it; Phi-5's `subscribe()` rejects a context that does not carry the field so a misconfigured wiring fails loudly at subscribe time. First-order sentinels (Phi-1 through Phi-4) ignore the field; their existing contexts continue to compile. Self-bootstrapping guard: Phi-5 filters out its own prior findings from the input set so meta-findings cannot re-fire the compound trigger. `PHI1_BASELINE_CATALOG` is now closed at exactly 5 entries; the catalog assertion locks the count. Castle-walking: no new outbound surface; finding store is server-local, encrypted at rest under the fortress master key, AAD-bound to finding-IDs. 18 new regression tests at `server/test/sentinel/anomaly-trigger.test.ts`. PR #187.

### v1.3 preview, WP-V1.3-2 Anomaly Detection Pipeline OPENED

- **Chi-1 WP-V1.3-2 anomaly detection pipeline foundation (OPENS WP-V1.3-2).** Sibling to the rule-based Sentinel Baseline Pack: where Sentinels surface known-shape anomalies, the Anomaly Detection Pipeline learns each agent's normal pattern locally and surfaces statistical drift. Castle Layer 2 placement (no enforcement, no blocking, no outbound network); findings flow through the existing Phi-1 finding-store + audit-log + dashboard pipeline without parallel infrastructure. Seven new surfaces: (1) pipeline foundation at `server/src/anomaly-detection/types.ts` plus `anomaly-pipeline.ts` defining `FeatureVector`, `AnomalyClassifier` interface, abstract `AnomalyDetector` with default predict-then-observe `evaluate()` loop, `AnomalyContext` read-only deps, `AnomalyFinding` type alias of `SentinelFinding`, and `severityFromAnomalyScore()` (1 sigma info, 3 sigma warn, 6 sigma alert, sub-1 sigma silent); (2) `ClassifierStateStore` with AES-256-GCM at-rest encryption, HKDF-derived per-fortress key, AAD-bound to `(classifier_id, agent_id)` (cross-fortress reads return null; HKDF info string `l2-anomaly-classifier-state-v1`); (3) `RollingBaselineClassifier` using Welford's online algorithm for per-(agent, feature) running mean + variance, Mahalanobis-like score under independent-feature assumption, per-feature contributions in `explanation`, min-samples warmup gate default 7, stddev floor 0.5 (explicitly simple-statistical foundation; ML pipelines such as one-class SVM, isolation forest, autoencoders deferred to Chi-2+); (4) `PerAgentActivityExtractor` deriving five numeric features per agent from the rolling 24h audit log (`tool_call_count`, `egress_call_count`, `credential_use_count`, `audit_event_count`, `recent_receipt_count`); (5) `PerAgentActivityDetector` composing the extractor + classifier and inheriting the default evaluate loop; (6) `AnomalyPipelineDispatcher` per-fortress 60s tick with finding routing to `SentinelFindingStore` + audit log + in-process listeners and six new audit ops (`anomaly_detector_registered`, `anomaly_detector_unregistered`, `anomaly_finding_emitted`, `anomaly_evaluation_failed`, `anomaly_training_completed`, `anomaly_training_failed`); (7) server-boot wiring at `index.ts` constructing the dispatcher parallel to the sentinel dispatcher (detectors NOT auto-registered; operator-visible registration UI ships in Chi-3). Sovereignty invariants: ML training stays on the operator's machine, never centrally aggregated, never aggregated across fortresses; classifier state per-fortress encrypted at rest; substrate selector NOT exercised at v1.3 Chi-1 (statistical-only). CTO call surfaced inline: evaluate loop is predict-then-observe (with conditional observe), not observe-then-predict, so outliers are not absorbed into the baseline and future predictions stay anchored to the pre-drift mean until the operator decides whether the new pattern is intended. 19 new regression tests at `server/test/anomaly-detection/anomaly-pipeline.test.ts`. PR #189.

### Test infrastructure hardening (first release shipping the flake-resistant harness)

- **Sigma-6 test-discipline omnibus (port discipline + perf-bound stabilization).** Structurally closes the two recurring test-infrastructure flake classes that had together blocked clean merges across iterations 2 through 6 of the v1.3 build cascade: the `dashboard.test.ts` EADDRINUSE port-collision flake (approximately 9 to 10 prior incidents, each costing a `gh run rerun --failed`), and the D5 + SEC-031 perf-bound flakes (approximately 50% of recent commits, which had forced `SKIP_TEST_BASELINE=1` overrides in Phi-4 and the v1.2.9 release commit). Part A, port discipline: `dashboard.test.ts` refactored so all three `beforeEach` blocks wrap port acquisition plus `dashboard.start()` in `bindWithRetry` from `server/test/util/port-collision-retry.ts` (established pattern already used by `webhook.test.ts`; retries on EADDRINUSE with a fresh random port). New regression scanner at `server/scripts/test-port-discipline.ts` detects hardcoded port literals in `.listen()` calls and variable-port `.listen()` in files that do not use `bindWithRetry`; supports an inline whitelist annotation that takes the form `// port-discipline: ignore` followed by the reason. 7 self-tests at `server/test/scripts/test-port-discipline.test.ts` plus a repo-level scan. Discipline doc at `server/docs/test-port-discipline.md`. Part B, perf-bound test discipline: `production-pipeline.test.ts` A6 D5 perf bounds widened (p50 from 1ms to 5ms; p99 from 5ms to 50ms) with `{ retry: 3 }` added, calibrated isolated p99 of 0.5ms remains documented at `server/docs/perf-calibration.md`, widened bound still catches order-of-magnitude regressions; `injection-detector.test.ts` SEC-031 ReDoS-resistance bound widened from 2000ms to 10000ms with `{ retry: 3 }` added (the property guards "does not hang for tens of seconds"; regression detection unimpaired). New discipline doc at `server/docs/test-concurrency-discipline.md` covers the `{ retry }` heuristic, the "generous bound" pattern, and explicit anti-patterns. Repo-level scan surfaced and resolved three call sites (one fixed via `bindWithRetry`, two whitelisted with annotations). v1.2.10 is the first release shipping with the flake-resistant test harness; future iterations no longer need the `SKIP_TEST_BASELINE=1` escape hatch under concurrent vitest load. PR #188.

### Notes

Test baseline floor: 3893 (Linux CI), reflecting the iteration-7 cascade over the v1.2.9 floor of 3849 (Sigma-6 +7, Phi-5 +18, Chi-1 +19, with the three branches each rebasing onto the v1.2.8/9 floor 3849 before landing).

## [1.2.9] - 2026-05-09

Patch release shipping the iteration-6 cascade since v1.2.8: three new baseline sentinels join the Castle Layer 2 observation surface. WP-V1.3-1 Sentinel Baseline Pack progresses from 1/5 to 4/5; the Phi-5 anomaly-trigger meta-sentinel closes the work package in v1.2.10. All three sentinels are inward-facing only, opt-in via `sanctuary sentinel subscribe`, and surface findings through the existing unified inbox plus dashboard. Castle Layer 1 enforcement contract unchanged; Castle Layer 2 observation surface expanded. The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until the remaining WP-V1.3-1 build (Phi-5), plus WP-V1.3-2 and WP-V1.3-7, ship.

### v1.3 preview, WP-V1.3-1 Castle Layer 2 expansion (1/5 to 4/5)

- **Phi-2 WP-V1.3-1 credential-usage watcher.** Second of five baseline sentinels. Detects two anomaly classes around how a wrapped agent consumes broker-issued credentials. Rate-spike path: per (agent, secret) pair, the count of credential reads in the past 24h exceeds the rolling 7-day baseline by +3 sigma (warn) or +6 sigma (alert). New-pair path: an agent uses two secrets together within a 24h window for the first time; one unfamiliar pair fires warn, three or more in one window escalate to alert. Algorithm walks the last 8 days of L3 broker audit entries (`broker_secret_read` plus `broker_token_issued` successes only), groups by `details.agent` and `details.secret`, buckets into 24h windows, and computes per-pair baselines plus per-agent pair-set deltas. Warmup gating mirrors Phi-1 (pre-baseline period is silent). Registered into `PHI1_BASELINE_CATALOG` so the CLI auto-picks up the new id. Multi-fortress isolation preserved by Phi-1's context-scoping pattern; no new outbound surface, reads server-local audit log only. 16 new regression tests at `server/test/sentinel/credential-usage-watcher.test.ts` covering rate-spike (warmup, +3 sigma warn, +6 sigma alert, normal silence, per-(agent,secret) independence, both ops counted, failures ignored), new-pair (warmup, familiar-pair silence, one new pair to warn, three or more new pairs to alert, two or more distinct secrets required), multi-fortress isolation, and Phi-1 catalog plus registry integration. PR #184.

- **Phi-3 WP-V1.3-1 cross-agent-chatter watcher.** Third of five baseline sentinels. Detects unusual inter-agent communication patterns: per-pair rate spikes against a rolling 7-day baseline, new-partner appearances, and multi-new-partner escalation (lateral-movement shape). Audit-log signal sources unioned by this watcher: `v1.1_local_handoff` (Tau-3 in-process coordination, the canonical inter-agent signal with explicit sender plus recipient agent ids), and `cross_harness_approval_aggregated` plus `cross_harness_approval_resolved` (Upsilon-1 cross-harness aggregator, which models wrapped-agent to operator chatter as a pair where the recipient is a synthetic `operator` node). Severity rules: per-pair rate fires warn at +3 sigma over baseline mean, alert at +6 sigma, pre-baseline (less than 7 days history) is silent, baseline establishment emits one info finding per pair. New-partner: a single new partner for a source agent that has a prior graph fires warn, three or more new partners for the same source in one 24h window escalate to alert. Out of scope at v1.3 Phi-3: `composition_*` events are mesh-only signed envelopes that do not flow through the audit log today and are invisible to this watcher (when composition wires its emissions through `auditLog.append`, the union extends to cover them); `federation_peer_register` and similar are trust-topology events, not active messaging, and are intentionally excluded. Self-loop (sender equals recipient) drops, malformed details ignored. Castle-walking: no outbound surface; reads server-local audit log only. 15 new regression tests at `server/test/sentinel/cross-agent-chatter-watcher.test.ts`. PR #185.

- **Phi-4 WP-V1.3-1 suspicious-tool-call detector (LLM-assist).** Fourth of five baseline sentinels. Surfaces tool calls whose argument shape, call frequency, or permission combination looks unusual against the fortress's recent history. Three rule-based layers plus optional LLM-assist via the substrate selector. Layer A signature patterns: truncation burst, URL-encoded blob, base64 chunk, shell metacharacters, novel arg-key signature. Layer B frequency anomaly: per-tool 24h vs. 7-day baseline, +3 sigma warn / +6 sigma alert (mirrors Phi-1 thresholds), 7-window warmup gate. Layer C permission-combination novelty: 1h task buckets, sorted tool-name set, warn on first novel combination, alert on two or more novel combinations within 24h. LLM-assist fallback: ambiguous Layer A matches (lone base64 chunks) escalate to `selector.invokeClassify` on the sentinel-scoring surface; suspicious plus confidence at or above 0.5 fires the finding; benign or substrate failure suppresses (degrade-silent). Wires into `PHI1_BASELINE_CATALOG` as a new operator-opt-in entry. Castle-walking: no outbound network surface; the substrate selector respects no-outbound-by-default. All findings carry contributing audit-entry tuples in `evidence_audit_ids`. Sentinels remain Castle Layer 2 (observation), not Castle Layer 1 (enforcement). 19 new regression tests at `server/test/sentinel/suspicious-tool-call-detector.test.ts`. PR #183.

### Notes

Test baseline floor: 3849 (Linux CI), reflecting the iteration-6 cascade over the v1.2.8 floor of 3799 (Phi-2 +16, Phi-3 +15, Phi-4 +19).

## [1.2.8] - 2026-05-09

Patch release shipping the iteration-5 cascade since v1.2.7: a TypeScript console.* hygiene sweep with a CI regression gate, the opening of Castle Layer 2 sentinel observation, and the closing build of WP-V1.3-9 Conversational Sovereignty Depth. The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until the remaining v1.3 work packages (WP-V1.3-1 Phi-2 through Phi-5, plus WP-V1.3-2 and WP-V1.3-7) ship.

### TypeScript source hygiene + CI gate

- **Sigma-5 (full-sweep #97): TypeScript console.* hygiene sweep + check-no-raw-console gate.** All 165 production-code `console.*` call sites in `server/src/` are now annotated with `// SAFETY:` comments naming the channel-contract role at each site (CLI subcommand stdout/stderr or server-runtime warning to stderr). New parser-aware TypeScript gate `server/scripts/check-no-raw-console.ts` (entry point) and `server/scripts/check-no-raw-console.lib.ts` (lexer + scan + walk-back) mirror the shape of Sigma-3's Rust stdout-discipline gate, applied via a single-pass lexer that handles double/single/template-literal strings, `${...}` interpolation, and JSDoc block comments. Browser-side `console.*` calls embedded in HTML template literals (`server/src/principal-policy/dashboard-html.ts`, `server/src/cocoon/fortress-view.ts`, 11 calls total) are excluded automatically by the lexer's template-literal stripping. 24 self-tests at `server/test/scripts/check-no-raw-console.test.ts` plus a real-tree integration check; wired into the CI workflow as a new "Console-discipline gate" step. Annotation-only, no runtime behavior change. The sweep does not migrate `console.*` to a structured logger; introducing one is a coordinator-scope decision that touches configuration, dashboard, and audit-log surfaces. Both Sigma-3 and Sigma-5 follow the same shape: discipline floor first, mechanical migration later. New framework doc at `server/docs/logging-discipline.md`. PR #178.

### v1.3 preview, WP-V1.3-1 Sentinel Baseline Pack OPENS (Castle Layer 2 anchor)

- **Phi-1 WP-V1.3-1 Sentinel framework + egress-volume watcher (OPENS WP-V1.3-1).** First build of the WP-V1.3-1 Sentinel Baseline Pack, which is the Castle Layer 2 anchor. Phi-1 ships the framework plus the first sentinel (egress-volume) so the architectural foundation is tested with a real watcher before the four remaining baseline sentinels (Phi-2 through Phi-5) scale on top. Castle-walking principle: Castle Layer 1 (Castle Wall) blocks unauthorized egress at the kernel boundary, and Castle Layer 2 (Sentinels) observes server-local data only and surfaces anomalies before the next request gets blocked. The two layers are complementary; Layer 2 buys time for operator review or Castle Layer 3 (Cooperative MCP) negotiation. New surfaces: (1) sentinel framework primitives (`SentinelContext` read-only deps, `SentinelFinding` info/warn/alert, abstract `Sentinel` base) at `server/src/sentinel/sentinel.ts`. (2) `SentinelRegistry` per-fortress catalog with opt-in subscriptions, idempotent subscribe/unsubscribe. (3) `SentinelDispatcher` 60s-default tick, finding routing to encrypted finding store plus audit log plus in-process listeners, per-sentinel failure isolation (`sentinel_evaluation_failed` audit, dispatcher continues). (4) `SentinelFindingStore` with AES-256-GCM at-rest encryption, HKDF subkey from fortress master, AAD-bound to `finding_id` (cross-fortress reads return null), 30-day default retention. (5) `EgressVolumeWatcher` reads `proxy_call:*` audit entries over the past 8 days, computes per-server 24h windows, fires once-per-server info on baseline establishment, warn at +3 sigma over baseline, alert at +6 sigma; pre-baseline period is silent. (6) HTTP routes `/api/sentinels/*` (auth-gated via existing `authMiddleware`): list catalog, list subscribed, POST/DELETE subscribe, GET findings stream with severity/sentinel-id/agent-id filters. (7) CLI `sanctuary sentinel`: list, list-subscribed, subscribe, unsubscribe, findings (`--since`/`--severity`/`--sentinel-id`/`--agent-id`/`--limit`); subscription state persisted at `<storage>/sentinel-subscriptions.json` so the running server picks up changes on next boot. (8) Server boot integration: `index.ts` constructs the dispatcher plus finding store, registers the Phi-1 catalog, re-subscribes from persisted state, starts the auto-tick; `dashboard.ts` mounts the sentinel routes additively in front of the v1.1 hub and legacy surfaces. (9) Four new audit operations: `sentinel_subscribed`, `sentinel_unsubscribed`, `sentinel_finding_emitted`, `sentinel_evaluation_failed`. 28 new regression tests at `server/test/sentinel/sentinel-framework.test.ts`. Castle-walking: server-local data only, no new outbound surface, encryption boundary held. PR #180.

### v1.3 preview, WP-V1.3-9 Conversational Sovereignty Depth STRUCTURALLY COMPLETE

- **WP-V1.3-9 Tau-5 agent-context awareness (CLOSES WP-V1.3-9).** Final build of the WP-V1.3-9 sequence (Tau-1 #164, Tau-2 #166, Tau-3 #171, Tau-4 #176). Ships criterion (e): the concierge knows which wrapped agents the operator runs, their templates, current work, recent audit-log activity, recent commitment chains, and recent Verascore deltas. The substrate prompt grows a "Current agent state" section between the Tau-3 dynamic-context fold and the Tau-2 prior-conversation fold, and a fresh thread can open with a proactive starter instead of a blinking cursor. New module `server/src/chat/agent-context-cache.ts`: per-fortress in-memory cache `AgentContextCache` with refresh, read, observeChanges, start/stop; pure derivation helpers `buildSnapshot`, `formatCurrentAgentStateSection` (urgency-ordered prune at 400-token cap), `generateProactiveStarter` (4-class trigger enum: `stuck_agent`, `pending_approvals`, `open_findings`, `all_idle`). `OperatorChatService` gains `conciergeAgentContextCache` and `conciergeAgentStateBudget` deps. `sendConcierge` folds the agent-state section into the substrate prompt and emits `agent_context_snapshot_count` on `operator_concierge_chat`. New `getProactiveStarter()` method surfaces the starter once per fresh thread, allocates a `thread_id` via the existing Tau-1 memory store, and emits the new `operator_concierge_proactive_suggestion_offered` audit event with `trigger` plus `triggered_agents_count`; starter text is intentionally not carried, trigger enum plus count are sufficient for dashboard grouping and keep fortress-internal agent ids off the audit surface. Per-thread guard prevents re-fire within the same thread; `resetConciergeMemoryThread`, `delete`, and session-TTL rotation clear the guard. Castle-walking: no new outbound surface, server-local data only, optional Verascore delta source is caller-supplied (non-dependency held), fail-soft on every axis. 28 new regression tests (17 cache unit tests, 11 service-level integration tests). With Tau-5 landed, memory plus multi-turn plus dynamic context plus grammar plus agent-context awareness are all shipped; the concierge is a real conversational sovereignty surface, not a static FAQ. PR #179.

### Operator-facing docs

- **README and ROADMAP seven-principles paragraph.** Adds two new v1.x work packages closing Principle 4 (Opacity at query layer) and Principle 5 (Recognition + portability) of the v3 sovereignty framework. Removes KERI from the critical path; Path C primary is did:web. README updated to reference the seven principles with exact wording from v3 thesis section 1. Docs-only, no code or test surface change. PR #181.

### Notes

Test baseline floor: 3799 (Linux CI), reflecting the iteration-5 cascade over the v1.2.7 floor of 3743 (Sigma-5 +0, Phi-1 +28, Tau-5 +28).

## [1.2.7] - 2026-05-09

Patch release shipping the iteration-4 cascade since v1.2.6: a perf-calibration harness that closes a long-running CI flake class, the structural completion of WP-V1.3-10 cross-harness approval inbox via the mobile companion preview hook, and the fourth build of WP-V1.3-9 concierge query handling. The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until WP-V1.3-9 fully ships (Tau-5 closes the remaining query-handling piece in a future iteration).

### Performance and housekeeping

- **Sigma-4 (v1.0.2 backlog item (e)): D5 perf calibration with best-of-8-of-10 batches harness.** The gate-check perf test in `server/test/composition/production-pipeline.test.ts` (A6 default-off invariant, "gate-check alone") previously asserted p99 < 5ms over a single 1000-iteration sample, which made it sensitive to one-off GC or scheduler hiccups. That single-sample sensitivity caused four PR-CI flakes in the prior weeks (Tau-1, Upsilon-1, Tau-3, Upsilon-3). Calibration on Apple Silicon (Darwin arm64, Node v24.14.0) across 40 batches in 4 conditions (cold idle, warmed idle, re-run idle, 2x background CPU spinners) measured p50 0.23 to 0.25ms (stdev 0.003ms, very stable) and p99 0.40 to 0.74ms across all conditions, with one loaded-batch max at 5.31ms. The harness now runs 10 outer batches of 1000 inner iterations each and takes the best 8 of the 10 per-batch p50/p99 numbers (dropping the 2 worst). Numerical bounds (p50 < 1ms, p99 < 5ms) preserved; ~9x local headroom under best-of-8 while still trapping pathological 10x-or-worse regressions. New methodology doc at `server/docs/perf-calibration.md` (observed distributions, recalibration procedure, audit trail) plus a calibration runner at `server/scripts/calibrate-d5-perf.ts`. 20 sequential local runs of the test now pass with zero flakes. Closes v1.0.2 backlog item (e). PR #173.

### v1.3 preview, WP-V1.3-10 STRUCTURALLY COMPLETE

- **WP-V1.3-10 Upsilon-4 mobile companion preview hook (CLOSES WP-V1.3-10).** Final build of the WP-V1.3-10 sequence (Upsilon-1 #162, Upsilon-2 #168, Upsilon-3 #172). Lays the consumer-side primitives that v1.4 mobile companion will reuse over the existing federation transport: v1.3 ships desktop-only; v1.4 mobile reads the same aggregator over the same wire. Three additive surfaces. (1) Sync API: `GET /api/approval-inbox/sync?since_revision=N&limit=M` returns an added / changed / removed delta plus the current revision; `GET /api/approval-inbox/revision` returns the current revision int for cheap presence checks. The aggregator gains a monotonic revision counter that bumps on ingest, resolve, expire, and delete; each entry stamps `created_at_revision` and `last_modified_revision`. (2) `PushTriggerRegistry`: in-process subscription plus signed-webhook subscription. Webhooks are opt-in only (default zero registered, no outbound), HMAC-SHA256 signed with a per-fortress secret, reusing the signing shape from the existing approval-channel webhook surface so operator tooling verifies push notifications with the same code. (3) Federation event-class: `cross_harness_approval_` added to `RESERVED_EVENT_TYPE_PREFIXES` so v0.1 emitters drop these and v1.4 mobile-fortress consumers can subscribe; a mocked v1.4 mobile-consumer test verifies the in-process bridge shape. 20 new regression tests cover sync delta semantics (added / changed / removed / multi-page), revision endpoint behavior, push trigger firing on aggregated transitions only, webhook signing plus zero-default plus secret-not-in-`listWebhooks`, federation reservation, multi-fortress isolation, and the HTTP route round-trip. Castle-walking: webhooks remain opt-in only (no-outbound-by-default holds). PR #175.

### v1.3 preview deepening (additive, non-breaking)

- **WP-V1.3-9 Tau-4 operator-query grammar (preview).** Build 4 of 5 in WP-V1.3-9 (Tau-1 #164, Tau-2 #166, Tau-3 #171). Layers a structured operator-query grammar on top of the dynamic-context router from Tau-3: time ranges, agent names, event types, and a free-form intent residual extract from the operator's query before the substrate call, so fetchers receive structured hints alongside the query and the substrate sees the most relevant data slice. New module `server/src/chat/concierge-query-grammar.ts` exports pure functions `parseQuery`, `parseQueryWithLlmAssist`, `auditSafeSummary`, `structuredFallbackMenu`, `isLowConfidence`, plus a curated canonical audit-event-class enumeration and synonym map. The optional LLM-assist fallback is fail-soft and filters completions against the closed enum. Router (`concierge-context-router`): `CategoryMatch` carries the parsed query, `ContextFetchers` signatures accept an optional `FetcherHints` second argument (back-compat with Tau-3 zero-arg / one-arg fetchers), `foldContext` threads parsed grammar through to fetchers, and `classifyQuery` prefers parser-extracted agent names over the local single-name extractor. Service (`operator-chat-service`): new `conciergeAgentRegistry` and `conciergeGrammarLlmAssist` deps; grammar runs unconditionally before the substrate call so the audit emission carries a parse on every chat event. New `parsed_grammar` field on `OperatorConciergeChatPayload` is the audit-safe projection (`intent_phrase` stripped per the safe-metadata invariant). Castle-walking: no new outbound surface (LLM-assist routes through the substrate selector at the existing concierge surface), encryption boundary held, fail-soft on every axis (low-confidence parses surface a structured fallback menu, never a silent drop). Tau-5 (agent-context awareness) closes WP-V1.3-9 in a future iteration. PR #176.

### Notes

Test baseline floor: 3743 (Linux CI), reflecting the iteration-4 cascade over the v1.2.6 floor of 3689 (Sigma-4 +0, Upsilon-4 +20, Tau-4 +34).

## [1.2.6] - 2026-05-09

Patch release shipping the iteration-3 cascade since v1.2.5: a Rust source-hygiene sweep with a CI regression gate, plus the third build of two v1.3 preview surfaces (concierge dynamic context injection and approval inbox provenance, persistence, and replay). The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until WP-V1.3-9 and WP-V1.3-10 fully ship.

### Rust source hygiene + CI gate

- **Sigma-3 (full-sweep #98): println/eprintln hygiene + check-stdout-discipline gate.** All 21 raw `println!`/`eprintln!` sites in `castle-wall-daemon/src/` are now annotated with `// SAFETY:` comments naming the operator-output channel contract at each site (CLI `--help`, argv parse-error reporting, daemon startup banner before the audit channel comes up, refuse-to-start error, boot-and-exit info, shutdown error, and clean-exit lines that operators and CI smoke harnesses scrape). New parser-aware Python gate `castle-wall-daemon/scripts/check-stdout-discipline.py` mirrors the panic-discipline gate's shape (test-mod skip, string/comment scrubbing, 20-line lookback) but uses the distinct uppercase `SAFETY:` marker so the two domains stay separately auditable; 20 self-tests plus a real-tree integration check, wired into the Castle Wall Linux CI workflow before `cargo check`. Annotation-only, no runtime behavior change. PR #170.

### v1.3 preview deepening (additive, non-breaking)

Both surfaces below are build 3 of their respective work packages. New routes, audit events, and CLI verbs are additive; full v1.3 GA waits until the remaining WP-V1.3-9 and WP-V1.3-10 builds ship.

- **WP-V1.3-9 Tau-3 concierge dynamic context injection (preview).** Build 3 of 5 in WP-V1.3-9. Each operator turn now routes the query through a keyword classifier across 8 categories (`templates`, `agent_state`, `agent_activity`, `audit_log`, `sentinel_findings`, `anomaly_alerts`, `recent_receipts`, `verascore_deltas`) and folds the matching live data into the substrate context between the static Sanctuary reference and the Tau-2 prior-turns fold. The optional LLM-assist classifier routes through the substrate selector at the concierge surface, sharing the operator's substrate choice; Castle Wall enforces against any deviation. Failed category lookups emit a per-category `operator_concierge_context_fetcher_failed` audit event and drop cleanly; the user-facing query is never broken by a context-assembly failure. New module `server/src/chat/concierge-context-router.ts`. `OperatorChatService` consumes the router via two new optional deps (`conciergeContextFetchers`, `conciergeContextLlmAssist`). `OperatorConciergeChatPayload` gains optional `dynamic_context_categories`; payloads built against the Tau-2 shape still parse. Dashboard wiring ships real fetchers for `templates`, `agent_state`, `agent_activity`, `audit_log`, `recent_receipts`; placeholders for `sentinel_findings`, `anomaly_alerts`, `verascore_deltas` pending v1.3+ source wiring. PR #171.

- **WP-V1.3-10 Upsilon-3 approval inbox provenance, persistence, and replay (preview).** Build 3 of 4 in WP-V1.3-10. Closes (c) provenance enrichment and (d) persistence-with-replay UX from the v1.3 scope-lock revision. New `AggregatorPayloadStore` (`server/src/principal-policy/aggregator-store.ts`) provides at-rest encrypted persistence of full request payloads keyed by `aggregator_id`, mirroring the Tau-1 `ConciergeMemoryStore` pattern: HKDF subkey `l2-approval-aggregator-payload-v1` of fortress master, AES-256-GCM with AAD bound to `aggregator_id`, default 30-day retention, operator-tunable, stored under reserved namespace `_approval_aggregator_payloads`. The Upsilon-1 in-memory map remains in front; the new store is the persistent backing layer so payloads survive a server restart. `AggregatedApproval` shape extended with `enforcement_chain`, capturing the Castle Architecture layer traversal (l1 wall, l2 sentinel + cooperative MCP, l3 disclosure, l4 reputation) that led to this approval; default resolver populates a single l2 step (`approval_required:operation`) so existing deployments get a populated chain without code changes. When the Castle Wall ships (Phase 1, post-v1.2), its kernel-filter observer can plug a richer chain via `resolveEnforcementChain`. Three new replay routes: `GET /api/approval-inbox/:aggregator_id/audit-trail`, `GET /api/approval-inbox/:aggregator_id/payload`, `GET /api/approval-inbox/history?status=...&since=...&limit=...`. All three share the existing `authMiddleware` (loopback auto-auth + bearer-token gating); no new outbound network surface, Castle Wall egress filter still binds. Three new audit ops: `cross_harness_approval_payload_decrypted`, `cross_harness_approval_audit_trail_viewed`, `cross_harness_approval_replayed`. PR #172.

### Notes

Test baseline floor: 3689 (Linux CI), reflecting the iteration-3 cascade over the v1.2.5 floor of 3634 (Sigma-3 +0, Upsilon-3 +20, Tau-3 +35).

## [1.2.5] - 2026-05-09

Patch release shipping the iteration-2 cascade since v1.2.4: substrate hardening wave 6 plus the second build of two v1.3 preview surfaces (concierge multi-turn coherence and cross-harness approval redirect). The v1.3 preview routes remain additive and non-breaking; v1.3.0 GA waits until WP-V1.3-9 and WP-V1.3-10 fully ship.

### Substrate hardening (wave 6)

Wave 6 (PR #167) closes 5 next full-sweep findings:

- **#64 (P2):** broker per-secret-name mutex serializes concurrent add, rotate, and delete calls on the same name, preventing the keychain find-then-add race from producing duplicate or lost entries. Four regression tests cover add+add, rotate+rotate, add+rotate, plus a parallelism check on distinct names.
- **#78 (P2):** `importExitBundle` now wraps the re-key path in try/catch; on failure every successfully imported state entry plus every staged artifact is removed via `opts.storage.delete()`. The thrown `ExitBundleImportError` carries the `REKEY_FAILED_AND_CLEANED` code with cleanup counts in the message. New `exit_bundle_rekey_failed_cleanup` audit operation records the rollback.
- **#86 (P3):** `openBroker` fires `Broker.pruneExpiredTokens` on the cocoon-unlock initialization path so each unlock cycle drops stale token bindings before any operator interaction.
- **#88 (P3):** `attestation/failure-catalog.ts` gains an `assertCatalogInvariantsAtImport` guard that throws `FailureCatalogInvariantError` if the closed-enum row count, uniqueness, `degrade_decision`, or `affected_layers` invariants drift.
- **#90 (P3):** new `handshake/audit.ts` exposes session-lifecycle audit hooks (`handshake_initiated`, `handshake_completed`, `handshake_failed`, `handshake_aborted`) wired into every `handshake_initiate`, `respond`, `complete`, and `status` transition. New `handshake_abort` tool exposes the aborted lifecycle to operators.

### v1.3 preview deepening (additive, non-breaking)

Both surfaces below are build 2 of their respective work packages. New routes, audit events, and CLI verbs are additive; full v1.3 GA waits until the remaining WP-V1.3-9 and WP-V1.3-10 builds ship.

- **WP-V1.3-9 Tau-2 concierge multi-turn coherence (preview).** Build 2 of 5 in WP-V1.3-9. The concierge now reads prior turns of the active session via the Tau-1 memory store, applies a 24-hour freshness filter and a 10-turn sliding window, then folds the kept turns into the substrate context as a structured `## Prior conversation` section with explicit `OPERATOR:` and `CONCIERGE:` line boundaries. Token-budget pruning (default ~500 tokens, ~4 chars per token proxy) drops oldest turns first when over budget; the static Sanctuary reference and fortress-state sections are not subject to the budget cap. Active-session TTL (default 24h) allocates a fresh `thread_id` after a quiet period. Graceful degradation on memory read failure: a corrupted bundle, decryption failure, schema mismatch, oversize bundle, or storage IO failure drops the fold to single-turn for the round and emits a new `operator_concierge_memory_read_failed` audit event with a stable `failure_reason` enum (`decrypt_failed`, `schema_mismatch`, `oversize_bundle`, `io_failed`, `unknown`). The user-facing query always proceeds. `OperatorConciergeChatPayload` now carries optional `thread_id`, `turn_index`, and `prior_turns_folded` fields; payloads built against the Tau-1 shape still parse. PR #166.

- **WP-V1.3-10 Upsilon-2 cross-harness approval redirect (preview).** Build 2 of 4 in WP-V1.3-10. New `AggregatorBackedChannel` wraps the underlying `ApprovalChannel` and routes Tier 1/2 approval resolutions through the Upsilon-1 aggregator's resolve API, so operator decisions via the unified inbox can drive gate outcomes. Two modes: `replace` bypasses the underlying channel and awaits the aggregator decision (falls closed at `policy.approval_channel.timeout_seconds`); `notify` races the underlying channel and the aggregator, first decision wins (operator-friendly fallback for harnesses that cannot fully suppress their local approval prompt). Per-fortress config in `principal-policy.yaml` under `approval_redirect.{enabled, mode}`, default disabled. New CLI: `sanctuary agents config <tenant> --approval-redirect=<bool> [--approval-redirect-mode=<replace|notify>]`. `agents show` reflects the persisted state. `sanctuary agent` (singular) is wired as an alias to the existing `sanctuary agents` dispatcher. Per-agent overrides are reserved as schema-stable stub fields under `approval_redirect.per_agent` for v1.4 multi-agent fortresses, when gate signature propagation lands. PR #168.

### Notes

Test baseline floor: 3634 (Linux CI), reflecting the iteration-2 cascade over the v1.2.4 floor of 3568 (Sigma-2 +17, Tau-2 +17, Upsilon-2 +32).

## [1.2.4] - 2026-05-09

Patch release bundling 8 PRs merged to main since v1.2.3: Castle Wall macOS Phase 1 expansion, a panic-discipline CI gate, a Mini1 drill fix, two more substrate-hardening waves, a docs hygiene sweep, and v1.3 preview surfaces (concierge memory layer + cross-harness approval inbox). The v1.3 preview routes are additive and non-breaking; v1.3.0 GA waits until WP-V1.3-1/2/7/9/10 all ship.

### Castle Wall expansion

- **macOS Phase 1: packet filter + manifest sync (Alpha-2).** The system extension now consults a manifest snapshot received via IPC, evaluates new flows against an allowlist (deny > allow > prompt > default-deny), caches outcomes per (sourceAppIdentifier, destination, port) in a 1024-entry LRU, and emits `flow_decision_recorded` + `flow_pending_approval` notifications back to Sanctuary main. Refuse-to-load on extension-start IPC failure; fail-closed on mid-flight IPC drop with no cached manifest. PR #156.
- **Panic-discipline CI gate (full-sweep #58 finalization).** A parser-aware Python gate at `castle-wall-daemon/scripts/check-panic-discipline.py` walks `#[cfg(test)]` mod blocks (skipped) and asserts every remaining `unwrap`/`expect` in production code carries a `// Safety:` annotation in the prior 20 lines. 23 self-tests + a real-tree integration check; wired into the Castle Wall Linux CI workflow before `cargo check`. PR #157.

### Operator-facing fixes

- **Drill finding XXX (P1): malformed-policy validation errors surface to the operator.** `loadPrincipalPolicy()` previously swallowed all read/parse/validation errors and silently substituted `DEFAULT_POLICY`, defeating PR #144's validation intent. The loader now distinguishes ENOENT (generate default, unchanged) from parse/validation/IO errors (throws `MalformedPrincipalPolicyError` with operator-friendly message naming the file path and reason). Three caller sites (`createSanctuaryServer`, `executeExitCommand`, `startStandaloneDashboard`) wrap the load and exit nonzero with the error printed to stderr. PR #159.

### Substrate hardening (waves 4 + 5)

Wave 4 (PR #160) closes 7 full-sweep findings:

- **#75:** reset-history marker idempotent consumption via `.consumed` sentinel.
- **#81:** capability-bit forward-compat comment with spec §10.2 cross-reference.
- **#82:** cocoon-binding AAD epoch comment for the v1.4+ crypto-agility sprint.
- **#84:** `AgentCard` `per_day_max` zero-cap rejected at policy-load validation.
- **#89:** SHR canonicalization NFC Unicode normalization before signing.
- **#93:** Key 13 guardian-threshold doc clarification (v1.0.x only).
- **#95:** `NodeRoster` defensive capability-bit check on add (defense-in-depth).

Wave 5 (PR #163) closes 7 more:

- **#74:** Castle Wall daemon WAL replay rejects entries whose `prior_sha256_hex` is not exactly 64 lowercase hex chars before any chain comparison runs (new `WalError::MalformedPriorHash`).
- **#76:** Castle Wall daemon `AuditRingBuffer` eviction preserves critical events (audit truncate, key wrap, recovery, panic) under saturation; only metric-class events drop.
- **#77:** exit-bundle conflict report surfaces specific failure causes (`identity_signature_invalid`, `reputation_bundle_signature_invalid`, `reputation_attestation_signature_invalid`, `reputation_unverifiable_attestations`) instead of collapsing to `other`.
- **#80:** federation protocol v0.1 spec §10.6 makes the implicit emit/receive symmetry contract for reserved namespaces explicit.
- **#83, #87, #94:** additional small substrate cleanups; see PR #163 for full detail.

### Docs hygiene

- **Retired-claims sweep:** the last "OpenMLS" reference in federation-protocol §4.1 (WP-MVP-7 chat description) removed. Post-sweep grep for MLS, RFC 9420, UBAI, Universal Basic AI, and DIF MCP-I returns zero hits in scope.
- **Cross-reference sweep:** all relative `.md` links across operator-facing documentation verified; zero broken references.
- **Em-dash drift sweep:** em-dashes replaced with commas, semicolons, colons, periods, or parentheses across 25 files per the no-em-dash rule. Code blocks and design-refs CSS/HTML/JSX left intact.

PR #161. 25 files changed, 373 insertions, 373 deletions, zero test surface change.

### v1.3 preview (additive, non-breaking)

The two surfaces below are PR 1 of 5 and PR 1 of 4 respectively for their work packages. New routes and audit events are additive; full v1.3 GA waits until the remaining WPs ship.

- **WP-V1.3-9 Tau-1 concierge memory layer foundation (preview).** Per-fortress, encrypted-at-rest, cocoon-bound concierge conversation thread persistence with operator-tunable retention. AES-256-GCM at-rest encryption keyed via HKDF subkey of the fortress master (info string `concierge-memory-store-v1`), AAD-bound to per-thread `thread_id`. Multi-thread enumeration via storage-prefix scan. Per-thread async lock serializes `appendTurn` calls; turn-id monotonicity preserved under concurrent callers within one process. Retention via per-turn `retention_until` (default 30 days). Wired dual-write into `operator-chat-service.sendConcierge`: each operator + concierge turn pair persists to BOTH the existing v1.2 single-thread chat store AND the new multi-thread memory store. Memory persistence failures do not break the round-trip. New `OperatorChatService` methods (`listConciergeMemoryThreads`, `readConciergeMemoryThread`, `deleteConciergeMemoryThread`) and HTTP routes under `/api/hub/chat/concierge/threads*`. Tau-2 will wire the read-side context-fold into the substrate selector. PR #164.
- **WP-V1.3-10 Upsilon-1 cross-harness approval inbox aggregator (preview).** Unified inbox routing. New `ApprovalAggregator` module subscribes to the existing `ApprovalGate` lifecycle, persists per-fortress approval records under the encrypted `_approval_aggregator` namespace, and exposes a query + decision surface at `/api/approval-inbox/*`. Dedupes against `(source_harness, source_agent_id, audit_log_entry_id)`. Tracks five lifecycle states (pending, approved, denied, timeout, expired). Stale-pending entries lazily transition to `expired` on next `list()`. Three additive audit events (`cross_harness_approval_aggregated`, `cross_harness_approval_resolved`, `cross_harness_approval_deduped`). Optional `hub_inbox_item_id` cross-link is read-side metadata; hub inbox surface is unchanged. Listener exceptions are swallowed so a broken aggregator never blocks a real approval flow. PR #162.

### Notes

Test baseline floor: 3568 (Linux CI), unchanged on `main` since wave 5 landed.

## v1.2.3 - Substrate Hardening Wave (2026-05-11)

Bundles 9 substrate fixes shipped across PRs #140-#147. No public MCP tool surface or agent-card schema changes; operators upgrading from v1.2.2 see only the security and friction fixes below. v1.2.2 was deprecated on npm with the bundled-context template path bug; v1.2.3 supersedes both v1.2.1 and v1.2.2.

### Operator-facing fixes

- **Finding RRR (P2): exit import refuses identity overwrite without explicit opt-in.** `sanctuary exit import --activate --yes` now refuses identity overwrite when the target fortress has a different active identity, unless `--force-rebind` is passed. PR #141.
- **Finding SSS (P2): concierge has Sanctuary domain context.** Castle Architecture, channel templates, policy slots, and key concepts are injected into the concierge system prompt so operators get correct answers about Sanctuary itself. PR #140.
- **CLI friction cluster.** `sanctuary identity show` is a real subcommand. `reset-passphrase --fortress` accepts the flag. `agents list --fortress <path>` scopes correctly. `exit import` fails fast on missing or invalid bundle before requiring a passphrase. PR #142.

### Security hardening

- **Gate denial info-leak (full-sweep #48, P1).** Agent-visible deny responses use a generic vocabulary; rich reason codes route to the encrypted audit log only. Closes a Castle Layer 3 cooperative-MCP fingerprinting attack surface. PR #147.

### Cryptographic and protocol hardening

- **Handshake `verifyCompletion()` checks `protocol_version`** (full-sweep #51). PR #143.
- **Handshake `generateNonce()` asserts entropy length** (full-sweep #69). PR #143.
- **Attestation `deriveActionBadge()` handles `time_of_action_state === 'offline'` explicitly** instead of falling through (full-sweep #71). PR #143.
- **Crypto and network dependencies pinned to exact versions** on both `server/package.json` (15 deps) and `castle-wall-daemon/Cargo.toml` (4 deps). Closes a supply-chain attack surface (full-sweep #40). PR #145.

### Multi-tenancy and operator routing

- **Keychain service-name resolution uses canonical path comparison** (full-sweep #59), with the suffix extended from 12 to 16 hex chars and a legacy 12-hex fallback for backward compatibility (full-sweep #62). PR #146.
- **`discoverTenants()` no longer admits a `default` subdirectory as a colliding tenant** (full-sweep #44). PR #144.
- **`validatePolicy()` rejects user policies missing required keys** (`tier1_always_approve`, `approval_channel`) instead of silently substituting defaults (full-sweep #68). PR #144.

### Build hygiene

- **`npm test` builds dist/ before running.** Fixes a pre-existing fresh-worktree ENOENT in `template-list-tarball.test.ts` (housekeeping 26). PR #145.

### Notes

Test baseline floor: 3465 (Linux CI), unchanged from main HEAD.

## v1.2.2 - Template Path Hotfix (2026-05-11)

Hotfix for bundled template resolution. v1.2.1 shipped with a path bug where `sanctuary template list` (and any template operation) threw `TemplateValidationError` because esbuild's bundle resolves `import.meta.url` to `dist/cli.js`, placing the template search at `dist/<name>` instead of `dist/templates/<name>`. This patch fixes `resolveTemplatesDir()` to detect the bundled context and look under `dist/templates/`. v1.2.1 is deprecated on npm.

### Fixed

- **Template path resolution in esbuild bundle.** `resolveTemplatesDir()` now handles three contexts: source (ts), compiled unbundled, and compiled bundled (esbuild). The bundled case checks `dist/templates/` as a subdirectory when templates are not found directly under `thisDir`.

## v1.2.1 - Mini1 Drill Fixes (2026-05-11)

Patch release shipping 8 fixes from the 2026-05-08 Mini1 acceptance drill. Also corrects the v1.2.0 publish drift: the 1.2.0 npm binary was cut from a SHA 6 hours before PR #134 (exit-bundle hardening) merged, so the published binary did not contain that work. 1.2.1 publishes from current main post-merge.

### Fixed

- **Templates packaging (HHH, P0).** `dist/templates/` now ships in the npm artifact; `sanctuary template list` no longer throws.
- **Force-rebind shipping (JJJ + QQQ, P0).** PR #134's `--force-rebind` flag and `exit_bundle_force_rebind` audit event are now present in the published binary.
- **Strict argv on `sanctuary wrap` (EEE).** Unknown positionals and flags now error with "Did you mean?" suggestions instead of silently auto-detecting.
- **Passphrase-required error (FFF).** Unset `SANCTUARY_PASSPHRASE` against a healthy fortress now reports "passphrase required" instead of "corrupted installation."
- **Plaintext passphrase backup opt-in (GGG).** `wrap` no longer writes a plaintext backup file by default; `--write-passphrase-backup <path>` is the explicit opt-in.
- **Intelligence health in wrap banner (III).** Intelligence-substrate failures surface in the wrap success banner instead of silently leaving L2 reported as healthy. New `sanctuary intelligence diagnose` subcommand prints substrate config and last error.
- **Default identity at wrap time (NNN).** `sanctuary wrap` now creates a default Ed25519 signing identity at fortress init; `sanctuary exit export` works immediately post-wrap.
- **Hard-fail on missing manifest (PPP).** `sanctuary exit verify` and `sanctuary exit import` now hard-fail with `InvalidExitBundleError` on missing `manifest.json` instead of soft-failing with `verified: false`.

## v1.2.0 - Substrate-only Release (2026-05-03)

First minor release after v1.1.x. Castle Architecture is now canonical. The dashboard ships a concierge surface so an operator can talk directly to Sanctuary itself, routed through a per-surface substrate selector. Direct-agent chat has been removed; operators talk to wrapped agents in the agent's native harness. A Tauri-based menubar companion lands as the foundation for Sprint Piece 1, and a Playwright headless-browser harness now exercises the SPA end-to-end.

### Architecture

- **Castle Architecture is canonical.** Four enforcement layers documented in RFC-0003: Castle Wall (OS-level egress filtering, planned), Sentinels (observation, planned), The Charter (Cooperative MCP, this release), The Heralds (cryptographic receipts and reputation). README v3 and ROADMAP v3 reflect the new framing.

### Added

- **Concierge chat surface.** Operators can now talk directly to Sanctuary itself (not to wrapped agents), routed through the substrate selector. Replaces the half-built advisory text input from v1.1.7's main panel.
- **Substrate selector.** Per-surface choice across six routing categories (concierge, gate advisor, sentinel scoring, gate explanation, privacy filter, template suggestion). Substrates: local Ollama, Venice, frontier-with-filter, hybrid.
- **Intelligence sidebar.** New dashboard panel for substrate selection, key paste, and bulk apply-to-all-surfaces.
- **Dashboard topbar version pill.** Static `v1.2.0` pill in the dashboard topbar so operators can verify the running binary at a glance (Finding CCC).
- **Tauri menubar companion.** Sprint Piece 1 foundation: tray icon, popover, OS notifications on Tier 1 events. macOS first; Linux + Windows in subsequent sprints.
- **Playwright headless-browser e2e harness.** SPA-level operator-path verification. Closes the v1.1.7 known follow-up for browser-side rendering coverage.

### Changed

- **Dashboard defaults to the operator concierge view.** Replaces the v1.1 landing card.
- **Chat history auto-scrolls to the latest message** while preserving operator scroll-up position (Finding DDD).
- **Status truth-telling.** Per-surface badges reflect recent runtime failures, not just key-validation health.
- **Bulk apply-to-all-surfaces affordance** on the Intelligence panel; per-surface configuration is no longer required for the common case.

### Removed

- **Direct-agent chat surface.** Operators talk to wrapped agents in the agent's native harness, not in the Sanctuary dashboard. Click-on-agent in the dashboard now opens an inspect pane (pending approvals, recent activity, policy, identity, timeline).
- **Autonomous wake mechanism (F10) and wrapped-agent reply hook (F9).** No longer scoped; both were tied to the direct-agent chat surface that has been removed.

### Fixed

- **Venice substrate default model bumped from the deprecated `llama-3.1-70b` to `llama-3.3-70b`** (Finding TT).
- **Venice key validation now checks model existence in addition to auth** (Finding TT).
- **Per-surface recent-failures ring buffer clears on substrate change, bulk apply, and key re-save** (Finding ZZ).
- **`VENICE_DEFAULT_MODEL` environment override path now produces a visible runtime failure as documented** (Finding YY).
- **Concierge chat input no longer loses text selection on poll-driven re-renders** (Finding UU).

### Security

- **No-outbound-by-default architecture rule.** Sanctuary initiates no network connection except to operator-configured substrate endpoints. Outbound channels are explicit operator opt-in with operator-chosen endpoints.
- **Substrate-selector composition rule.** Every Sanctuary-side LLM call routes through the substrate selector. Single source of truth; no hardcoded LLM clients.

### Deprecated

- **`--dev-dist` flag is no longer required for v1.2+.** Operators install via standard `npx @sanctuary-framework/mcp-server@latest`. Sunset target: v1.3.

### Migration

Operators upgrading from v1.1.7 should expect: dashboard layout has changed (Concierge view replaces the prior landing card; Intelligence sidebar is new); direct-agent chat is gone (use the agent's harness); per-agent click in the dashboard opens an inspect pane instead of a chat surface.

## v1.1.7 - Dashboard UX Hotfix (2026-04-27)

Hotfix release. Closes three dashboard UX findings (CC, DD, EE) surfaced during the v1.1.6 acceptance drill. Pure SPA + CSS + routing; no server-side logic, no policy-engine touches, no hub-API changes. Strict superset of v1.1.6; operators on v1.1.6 should upgrade.

### Fixed

- **Dashboard root path now serves the v1.1 SPA (Finding CC).** Loading `/` and `/dashboard` against the standalone dashboard or the wrap-spawned dashboard now serves the v1.1 SPA. The legacy v1.0 dashboard moves to `/v1.0` (preserved for back-compat); the v1.1 SPA also remains reachable at `/v1.1`. Operators following the wrap-printed URL land on v1.1 directly.
- **v1.1 Agents widget row layout fixed (Finding DD).** Agent ID + status pill no longer overlap action buttons (Pause / Resume / Restart / Lockdown / Unwrap). Always-stacked row: head row contains glyph + agent ID + status pill; second row contains action buttons. Renders correctly at 800 / 1280 / 1440 / 1920 widths without media queries.
- **v1.1 Dashboard main panel rewritten (Finding EE).** Replaced the half-built `Suggestion to concierge` advisory text input with a "What you can do today" summary card listing the six nav targets (Agents, Policy, Privacy, Coordination, Health, Exit drill) with one-line operator-action descriptors. The half-built chat affordance is retired; direct chat with the concierge ships in v1.2.

### Added

- **Z empty-state regression-canary.** Static guard on the empty-state code path plus populated-API smoke ensures the Agents-page empty-state copy never appears against a fortress with at least one wrapped harness. The SPA bundles the empty-state string as a JS literal regardless of which branch renders, so the canary tests the structural invariant rather than the rendered HTML.
- **CC + DD + EE regression suites.** 13 net new platform-agnostic tests across the route-swap, agents-widget layout, welcome-card render, and empty-state canary. `.test-baseline` floor 2870 → 2883.
- **Pre-promote tarball-smoke iter6.** `scripts/published-tarball-smoke-2026-04-26.sh` now exercises route shape (`/` and `/dashboard` return v1.1 SPA markers; `/v1.0` returns legacy markers; `/v1.1` retains back-compat) and EE chat-removal (no `Suggestion to concierge` string in any served HTML). Combined with prior iterations, smoke now exercises ten operator-path findings (V, W, X, Y, Z, AA, BB, CC, DD, EE).

### Known follow-ups

- **Headless-browser smoke gate (Playwright).** Stage 3 of the v1.1.6 multi-stage Codex spawn prompt at `Review/Sanctuary/V1.1.6_Codex_Multi_Stage_2026-04-27.md` retargets to a fresh weekly budget; the v1.1.7 server-side DOM-shape assertions cover the structural invariants but not full browser-side rendering.
- **Spawn-prompt template fix.** Step 1.5 grep pattern needs a template-literal URL match (e.g. backtick + `${...}/`) to catch route assertions that build URLs via template literals; v1.1.7 build thread surfaced 6 test files using template literals that the literal-string grep missed.
- **v1.2 work packages.** WP-V1.2-1 mobile companion, WP-V1.2-2 channel-template binding flow, WP-V1.2-3 unified inbox bridge, WP-V1.2-4 operator-initiated coordination handoff. The deferred operator-facing surfaces from the original v1.1 acceptance drill (Phase 2 + Phase 3.3) ship as these work packages. Scope brief at `Review/Sanctuary/V1.2_Scope_Brief_2026-04-27.md`.

## v1.1.6 - Hotfix (2026-04-27)

Hotfix release. Closes the v1.1.5 release-blocker (Finding BB from operator-path audit Pass A) at the dashboard live-refresh layer. Strict superset of v1.1.5; operators on v1.1.5 should upgrade.

### Fixed

- **Standalone dashboard now reflects new `wrap --no-dashboard` writes without restart (Finding BB).** v1.1.5 added write-side persistence in `wrap` and boot-time rehydration in `buildV11Bindings()`, but the documented operator-clean flow (`sanctuary dashboard &` first, then `sanctuary wrap --<harness> --no-dashboard` per harness) did not work because the standalone dashboard's `InMemoryLocalAgentRegistry` was seeded once at boot and never re-read the persisted `state/_hub/local-agents.json` file. The hotfix wires an on-read refresh into the hub service: `GET /api/hub/agents` now re-reads the persisted file via the existing best-effort persistence module before responding. The `InMemoryLocalAgentRegistry` class is byte-stable; the refresh sits at the service layer for smallest change scope. Tests + mutation paths that don't need persistence continue to use the registry directly. Operators can now run `sanctuary dashboard &` once, then `sanctuary wrap --<harness> --no-dashboard` per harness, and the running dashboard reflects each new wrap on next page load.

### Added

- **BB regression suite.** Three tests at `server/test/hub/hub-v1.1.test.ts` covering: (a) operator-clean flow simulation (build empty registry, write record to disk, call list, assert record appears); (b) multi-record merge after dashboard boot; (c) idempotency on repeated list calls.
- **Pre-promote tarball-smoke iter5.** `scripts/published-tarball-smoke-2026-04-26.sh` now exercises the operator-clean flow: start `sanctuary dashboard &`, wait for boot, run `wrap --no-dashboard` against fresh fortress, curl `/api/hub/agents`, assert non-empty. Iter5 specifically locks in BB live-refresh behavior. The smoke now exercises seven operator-path findings (V, W, X, Y, Z, AA, BB).

### Known follow-ups

- **Headless-browser smoke gate (Playwright).** Continues to be the structural fix that catches V/X/Y/BB-class bugs pre-publish on every PR. Multi-stage Codex spawn prompt at `Review/Sanctuary/V1.1.6_Codex_Multi_Stage_2026-04-27.md` Stage 3 retargets to a fresh weekly budget. Queued as v1.1.x housekeeping.
- **v1.2 scope brief shipped.** Four work packages (mobile companion, channel-template binding, unified approval inbox bridge, operator-facing coordination handoff) at `Review/Sanctuary/V1.2_Scope_Brief_2026-04-27.md`. v1.1 publicly reframes as "Local Sovereignty Harness Foundation"; the operator-path surfaces from the original v1.1 acceptance drill ship in v1.2.
- **Drill resumption doc revision.** Phase 2 (channel-template binding) and Phase 3.3 (operator-facing coordination handoff) deferred to v1.2 acceptance criteria. Phase 3.1-3.2 narrowed to legacy ApprovalGate verification. Phase 4 reset-history expectation removed; passphrase recovery + audit resumption preserved. Coordinator handles the wiki edits separately.
- File watcher option for live local-agent registry refresh (instead of on-read re-read) remains a v1.1.x housekeeping option if per-request file-read overhead becomes measurable.

## v1.1.5 - Hotfix (2026-04-27)

Hotfix release. Closes the v1.1.4 release-blockers (Findings Z + AA from Mini1 drill arrest at Phase 1.3). Strict superset of v1.1.4; operators on v1.1.4 should upgrade.

### Fixed

- **`sanctuary wrap` now populates the v1.1 dashboard Agents view (Finding Z).** wrap was modifying the harness's MCP config but not writing any fortress-side agent record. The dashboard's `/api/hub/agents` endpoint correctly returned an empty array because the in-memory `InMemoryLocalAgentRegistry` was constructed empty at boot and wrap had nothing to populate it from. The hotfix introduces a hub-layer persistence helper at `server/src/hub/agent-registry-persistence.ts` that writes `LocalAgentRecord` entries to `<storagePath>/state/_hub/local-agents.json` (atomic write via `.tmp` rename, mode `0600`). `runWrap` upserts a record after harness-config verification; `buildV11Bindings()` rehydrates the in-memory registry from disk on dashboard boot. The L1 identity layer remains lazy-init by design (created on first cocoon-unlock); the new hub-layer registry is a separate v1.1 surface that does not cross the L1 boundary. Standalone `sanctuary dashboard` now logs `Local agents loaded: N` alongside the existing `Identities loaded: N` line so the operator-visible signal is symmetric across wrap-emitted and standalone dashboards.

- **`sanctuary wrap` accepts `--no-dashboard` flag (Finding AA).** Each `sanctuary wrap --<harness>` invocation previously spawned its own dashboard server bound to a fresh port. Operators wrapping multiple harnesses against the same fortress accumulated multiple dashboard URLs pointing at the same data. The hotfix adds a `--no-dashboard` flag that skips dashboard spawn (no port bind, no auth-token print, no browser auto-open) while preserving Z's persistence write. The recommended operator-clean flow is now `sanctuary dashboard &` once, then `sanctuary wrap --<harness> --no-dashboard` per harness, producing a single persistent dashboard with all wrapped harnesses visible. Default behavior (no flag) is preserved for backward compatibility.

### Added

- **Hub-layer agent registry persistence module.** `server/src/hub/agent-registry-persistence.ts` provides atomic write and best-effort read for `LocalAgentRecord` entries persisted under `<storagePath>/state/_hub/local-agents.json`. The v1.1.5 record shape is `{ harness, model_provider: { vendor: "unknown" }, identity_id, fortress_id, wrap_timestamp, sanctuary_version, policy_id }` with `vendor: "unknown"` as the v1.1.5-default placeholder pending model-detection work and `policy_id` left unbound at wrap time. v1.2 data-plane work will extend the schema; Phase 2 channel-shape binding flows separately and is the natural binding point for `policy_id`.

- **Z and AA regression suites.** 33 platform-agnostic tests added (19 covering wrap-to-registry write, multi-harness shared-fortress, idempotent re-wrap, and `/api/hub/agents` non-empty assertion; 14 covering `--no-dashboard` flag behavior, default preservation, and standalone-dashboard-plus-no-dashboard combined flow).

- **Pre-promote tarball-smoke script extended to four iterations.** `scripts/published-tarball-smoke-2026-04-26.sh` now exercises (iter1) env-supplied passphrase with no disclosure, (iter2) generated passphrase with disclosure, (iter3) `--no-dashboard` flag, (iter4) standalone dashboard plus `--no-dashboard` wraps producing single-dashboard multi-harness flow. Iter1 and iter2 also gained `/api/hub/agents` non-empty assertion. Smoke now exercises six operator-path findings (V, W, X, Y, Z, AA).

### Known follow-ups

- **Auto-detect existing dashboard (AA option (a)).** The `--no-dashboard` flag is the v1.1.5 fix; auto-detect via per-fortress lockfile or PID check is a stronger long-term shape, queued as v1.1.x housekeeping.
- **Real `model_provider` detection.** v1.1.5 ships `vendor: "unknown"` placeholder. Real detection requires runtime handshake from the spawned MCP child or harness-specific introspection; queued for v1.1.x housekeeping or v1.2 data-plane work.
- **`policy_id` auto-binding.** Wrap leaves `policy_id` unbound. Phase 2 channel-shape binding flows separately; if a default policy slot should be auto-bound at wrap time, that is a separate spawn cycle.
- **Headless-browser smoke gate (Playwright).** Drill report continues to argue for a release gate that exercises the actual operator path end-to-end. Queued as v1.1.x housekeeping; the comprehensive Codex-targeted spawn prompt at `Review/Sanctuary/V1.1.4_Codex_Comprehensive_Spawn_Prompt_2026-04-27.md` retargets to a follow-up release.
- **Drill resumption doc edits.** Coordinator handles the `@1.1.4` to `@1.1.5` repin post-merge, plus reframing the standalone-dashboard acceptance criterion (`Local agents loaded: N` rather than `Identities loaded: N`, with explanation of the hub-vs-L1 layer split), adding the `--no-dashboard` flow note, and removing any `/api/hub/feed` references (drill-side probe error; SPA uses `/api/hub/activity`).
- Workflow `version` strict-string-compare and Node 20 to 24 actions cohort bump remain in v1.1.x housekeeping wave A.

## v1.1.4 - Hotfix (2026-04-27)

Hotfix release. Closes the v1.1.3 release-blocker (v1.1 dashboard SPA bootstrap crashed on HTML-entity-encoded JSON config, Finding Y) at the dashboard rendering surface. Strict superset of v1.1.3; operators on v1.1.3 should upgrade.

### Fixed

- **v1.1 dashboard SPA bootstrap crash on HTML-entity-encoded JSON config (Finding Y).** The v1.1 dashboard's `<script id="dashboard-config" type="application/json">` block was rendered through `escHtml()`, which encoded the JSON's `"` characters as `&quot;` entities. HTML parsers treat `<script>` tags as RAWTEXT, where character references are NOT decoded, so the SPA's bootstrap `JSON.parse(cfgEl.textContent)` failed on the first `&` with `SyntaxError: JSON Parse error: Unrecognized token '&'`. The dashboard stayed on "Loading dashboard." indefinitely with zero XHR/fetch requests issued; every `/v1.1` page on every wrap-emitted dashboard was dead on arrival in browsers even though `curl /v1.1` returned a valid 200. The hotfix replaces `${escHtml(config)}` at `server/src/dashboard/v1_1/html.ts` with `${config}` where `config` is built via `JSON.stringify({...}).replace(/</g, "\\u003c")`. The `<` unicode-escape prevents any future config value containing `</script>` from prematurely closing the script block; `JSON.stringify` already handles all other escaping. The narrow `escHtml()` helper is unchanged, preserving correct behavior for HTML attribute and text contexts elsewhere in the file.

### Added

- **Server-side regression suite for dashboard-config emission.** Five tests at `server/test/dashboard/v1_1/config-emission.test.ts` cover: `JSON.parse` round-trip on the served HTML, key and value preservation through the substitution, negative assertion on `&quot;` (locks in the fix), `</script>` injection guard via `<`, and default-option fallback. No headless-browser dependency; catches Y's class on every test run.
- **Pre-promote tarball-smoke script extended with dashboard-config-parse assertion.** `scripts/published-tarball-smoke-2026-04-26.sh` now curls `/v1.1`, extracts the dashboard-config block, and pipes through `node JSON.parse` with typeof checks. This trust-failure class is now structurally impossible to ship past local smoke. Combined with the v1.1.3 case-3 disclosure assertions and v1.1.2 dashboard-route + fortress-persistence assertions, the smoke now exercises all four most-recent operator-path findings (V, W, X, Y).

### Known follow-ups

- **Headless-browser smoke gate (Playwright).** The drill report argues for a release gate that exercises the actual operator path end-to-end; the v1.1.4 server-side parse assertion catches Y class but not all browser-side bugs. Queued as v1.1.x housekeeping; the comprehensive spawn prompt at `Review/Sanctuary/V1.1.4_Codex_Comprehensive_Spawn_Prompt_2026-04-27.md` retargets cleanly to a follow-up release.
- **`/api/hub/templates` mount.** Wire-not-mount; v1.1 SPA does not currently call (uses client-side mirror). Queued as focused spawn prompt when Phase 2 channel-shape binding actually exercises it.
- **`/api/exit-bundle/status` design pass.** No-handler; needs status state machine, persistence, and progress signals from `exportExitBundle`. Queued for Phase 4 exit-drill needs.
- **Drill probe correction:** `/api/hub/feed` was a drill-side probe error; the SPA uses `/api/hub/activity` (mounted, returning 200). Drill resumption doc repinned by coordinator post-merge to reflect the correct endpoint.
- **CHANGELOG insert pattern:** the v1.1.4 release script inlines the head/tail splice pattern instead of the BSD-awk multi-line pattern that silently dropped the v1.1.3 entry. The reusable helper at `scripts/release-changelog-insert.sh` ships in v1.1.x housekeeping wave A.
- Workflow `version` strict-string-compare and Node 20 to 24 actions cohort bump remain in v1.1.x housekeeping wave A.

## v1.1.3 - Hotfix (2026-04-26)

Hotfix release. Closes the v1.1.2 release-blocker (`sanctuary wrap` against a fresh canonical fortress did not disclose the generated passphrase, Finding X) on the wrap path. Mirror of the Finding U fix from v1.1.2 onto the wrap-fresh-fortress code path. Strict superset of v1.1.2; operators on v1.1.2 should upgrade.

### Fixed

- **Generated passphrase silently persisted on wrap-fresh-fortress (Finding X).** When the operator ran `sanctuary wrap --claude-code` against a fresh `~/.sanctuary` without setting `SANCTUARY_PASSPHRASE` and without `--passphrase`, Sanctuary generated a passphrase, persisted it to the keychain or fallback file, and never told the operator. Host loss plus keychain loss meant fortress loss with no off-host backup. The hotfix wires `runWrap` to call a new `disclosePassphrase()` helper when `passphraseSource === "generated"` (case 3 only). Cases where the operator supplies the passphrase via the `--passphrase` flag (case 1) or `SANCTUARY_PASSPHRASE` environment variable (case 2) correctly skip disclosure since the operator already holds the secret. Disclosure shape mirrors `init`'s recovery-key disclosure from v1.1.2: full passphrase in stderr banner, plaintext to `<fortress>/passphrase-backup.txt` at mode `0600` with off-host stash instructions, single-issuance (never overwrites an existing file).

### Added

- **Wrap-fresh-fortress passphrase-disclosure regression suite.** Eight tests at `server/test/cocoon/wrap-recovery-key-disclosure.test.ts` cover all three passphrase-source paths: case 3 (generated) asserts banner plus file plus single-issuance; case 2 (env) asserts no banner plus no file; case 1 (`--passphrase`) asserts no banner plus no file. Negative assertions on cases 1 and 2 lock in the no-disclosure behavior so a future change cannot accidentally start writing plaintext passphrases on automated runs.

- **Pre-promote tarball-smoke script extended with two iterations.** `scripts/published-tarball-smoke-2026-04-26.sh` now runs iter1 with `SANCTUARY_PASSPHRASE` env (asserts no disclosure) and iter2 without env (asserts disclosure). Cross-platform octal-mode helper added for macOS and Linux stat compatibility. This trust-failure class is now structurally impossible to ship past local smoke.

### Internal

- Extracted shared `discloseSecret()` helper from `discloseRecoveryKey()`. Public API of `discloseRecoveryKey()` is byte-stable. New `disclosePassphrase()` and `PassphraseConfirmation*Error` exports.

### Known follow-ups

- Smoke iter2 hangs on macOS keychain ACL prompt for the npm-spawned node binary on a developer Mac. Linux CI runs it cleanly. Filed as v1.1.x housekeeping: either pre-grant macOS keychain access at iter2 setup or skip iter2 on macOS and rely on Linux CI for case-3 coverage.
- Drill resumption doc to be repinned to `@1.1.3` in newton-wiki, with case-2 vs case-3 framing added (env-supplied passphrase means the operator already holds the secret; case-3 generated path triggers the banner plus file).
- Coordination route handler `/api/coordination/*` and `publishV11Event` SSE producer extension remain in v1.1.x housekeeping (carried from v1.1.2).
- Workflow `version` strict-string-compare and Node.js 20 actions cohort bump remain in v1.1.x housekeeping.

## v1.1.2 - Hotfix (2026-04-26)

Hotfix release. Closes the v1.1.1 release-blocker (v1.1 dashboard, hub API, and `/api/identities` alias absent on the dashboard the operator hits during `sanctuary wrap`, Finding V) and persists the operator-supplied fortress path across harness restarts (Finding W). Strict superset of v1.1.1; operators on v1.1.1 should upgrade.

### Fixed

- **v1.1 routes absent on wrap-emitted dashboard (Finding V).** v1.1.1 mounted v1.1 dispatch on `principal-policy/dashboard.ts` (the standalone and MCP-server-boot dashboard) but missed the third dashboard caller. `cocoon/cli.ts:runWrap` starts `dashboard/server.ts` (the legacy operator dashboard the wrap-emitted URL hits). Operators following the documented wrap flow saw `/v1.1`, `/api/hub/*`, and `/api/identities` return 404 against the published binary. The hotfix extracts a shared dispatch helper at `server/src/dashboard/v1_1/dispatch.ts`, plumbs it into both dashboard servers, and wires the v1.1 bindings on the wrap-auto dashboard with a real master-key-derived `AuditLog` so the activity feed reads from the actual audit log instead of a stub.

- **`sanctuary wrap --fortress <path>` not persisted to harness config (Finding W).** v1.1.1 honored the flag for the in-process operator dashboard but never wrote `SANCTUARY_FORTRESS_PATH` into the rewritten `~/.claude.json` env block. On harness restart, the spawned MCP server fell back to the default fortress location, silently breaking isolation. The hotfix persists the env var into the rewritten config when `--fortress` is set or `SANCTUARY_FORTRESS_PATH` is in the parent process env. The MCP server boot path also now promotes `SANCTUARY_FORTRESS_PATH` to `SANCTUARY_STORAGE_PATH` early in `cli.ts`, mirroring the existing wrap-time promotion at `cocoon/cli.ts:128-129`, so the persisted env reaches config resolution.

### Added

- **Pre-promote tarball smoke test.** `scripts/published-tarball-smoke-2026-04-26.sh` runs `npm pack` plus install-from-tarball plus curls `/v1.1`, `/api/hub/agents`, `/api/identities` against the actual to-be-published binary, then asserts `SANCTUARY_FORTRESS_PATH` is persisted in a test `.claude.json`. Discipline gap PR #82 demonstrated does not yet exist in CI; for v1.1.2 the operator runs locally pre-promote. Future work: wire into a release-engineering workflow.

- **Wrap-auto dashboard regression smoke suite.** Seven tests at `server/test/wrap/v1_1-routes-smoke.test.ts` boot the actual wrap-auto dashboard (not the standalone path that already had v1.1 routes) and curl every v1.1 endpoint plus the persistence assertion. Locks in the wiring at the entry point operators actually hit.

### Known follow-ups

- Coordination route handler `/api/coordination/*` and `publishV11Event` SSE producer extension remain in v1.1.x housekeeping (carried from v1.1.1 known follow-ups).
- Workflow `version` strict-string-compare (must pass `1.1.0` not `v1.1.0`) is v1.1.x housekeeping; one-line YAML edit in `.github/workflows/publish-on-tag.yml`.
- Node.js 20 actions cohort bump (`actions/checkout@v4`, `actions/setup-node@v4`, `actions/setup-python@v5`) before 2026-09-16 deadline.

## v1.1.1 - Hotfix (2026-04-26)

Hotfix release. Closes the v1.1.0 release-blocker (recovery key truncated on display, Finding U), wires the v1.1 dashboard, hub API, and exit bundle endpoints into the entry-point servers, and lands the fortress isolation flags that v1.1.0 advertised but silently ignored. Strict superset of v1.1.0; operators on v1.1.0 should upgrade.

### Fixed

- **Recovery key disclosure (Finding U).** v1.1.0 printed the recovery key truncated with a literal `...` and never persisted the plaintext anywhere, so any operator following the documented init flow ended up with an unrecoverable fortress on principal loss. The fix prints the full key in a dynamically-sized banner, writes the plaintext to `<fortress>/recovery-key.txt` mode 0600 with explicit "move off-host immediately" instructions (single-issuance, never overwritten on subsequent runs), and adds an interactive confirmation prompt on TTY callers (bypass via `--no-confirm` for CI, launchd, systemd). The MCP server stdio first-run path is non-interactive by definition (the host harness owns stdin) and discloses via banner plus file only.

- **`sanctuary wrap --fortress <path>` ignored (Finding T).** v1.1.0 silently ignored the `--fortress` flag, found the existing harness config, and updated the singleton at `~/.sanctuary` regardless. The flag is now respected end-to-end. Honors the `SANCTUARY_FORTRESS_PATH` env var as a secondary mechanism (lower priority than the flag, higher priority than the legacy `SANCTUARY_STORAGE_PATH`).

- **Re-wrap reports "0 MCP servers" (Finding B).** When the only existing entry was Sanctuary's own canonical wrap, re-wrap reported `MCP servers found: 0` because the canonical entry filters out before counting (so it doesn't get double-wrapped). Operators saw a "0" count next to a clearly-wrapped fortress and concluded wrap had nothing to do. The CLI now reports counts honestly: `MCP servers found: 1 Sanctuary entry (existing), N other servers` with proper pluralization.

- **`dashboard-standalone-v010-4.test.ts` developer-machine flake.** The test now overrides `HOME` during execution so it does not read from the developer's real `~/.sanctuary` directory. CI was unaffected (fresh runners). Developers running `npm test` locally on machines with a real wrapped fortress at `~/.sanctuary/default/` no longer see a spurious test-isolation failure.

### Added

- **`sanctuary init` subcommand.** New lightweight command that creates a fresh fortress at a chosen path without wrapping any agent harness. The drill needed this primitive to satisfy "stand up a side-by-side isolated fortress" guardrails (Finding S); v1.1.0 had no working primitive for that workflow because typing `sanctuary init` fell through to the stdio MCP server boot. Honors `--fortress <path>`, `--force` (overwrite a non-empty directory), `--no-confirm`, `SANCTUARY_FORTRESS_PATH`, and `SANCTUARY_STORAGE_PATH` (precedence: flag, FORTRESS env, STORAGE env, default `~/.sanctuary`). The first-run banner uses the same disclosure surface as `wrap` and the standalone dashboard.

- **v1.1 server route wiring.** v1.1.0 shipped the v1.1 module suite (dashboard, hub API, exit bundle endpoints, coordination endpoints) but no entry-point server imported them, so operators saw only the legacy v1.0 surface after install. The hotfix mounts v1.1 additively at `/v1.1` (legacy stays at `/`) on both `dashboard-standalone.ts` and the embedded `principal-policy/dashboard.ts`. Hub API at `/api/hub/*` (agents, inbox, fortress exit-bundle, policy and budget summaries, activity feed). Activity feed reads from the real audit log; agent registry, inbox sources, and policy / budget summaries start empty and light up as v1.2 wires their data planes. Agent controller surfaces a typed capability error rather than lying about pause / unwrap / lockdown. Default-route flip from `/` to `/v1.1` is deferred to v1.2.

- **`/api/identities` back-compat alias (Finding E).** Returns the same response shape as `/api/hub/agents` so existing operator scripts targeting the pre-v1.1 endpoint name keep working through the upgrade. Preserves query-string filters. Same auth contract as the hub API.

### Known follow-ups

- Coordination route handler `/api/coordination/*` is queued in v1.1.x housekeeping. The `LocalCoordinator` class is fully tested but operator-facing routes are not yet built.
- `publishV11Event` SSE producer extension is queued in v1.1.x housekeeping. Hub events do not yet fan out to `/api/stream` consumers in real time. Correction, 2026-08-07: this entry said "the dashboard polls instead", and nothing polls. `publishV11Event` does not exist in the tree, the declared `inbox` and `agent_status` SSE events are never broadcast, and the polling fallback is gated on an `EventSource` construction failure that no shipped path triggers. The dashboard shows stale data until the operator reloads. Open defect: **IC-12**.
- Pre-existing CLI em-dash sweep in `server/src/cli.ts` continues as v1.0.2 (k); some sites already swept in PR #76 and PR #80, residual sites tracked separately.

## v1.1.0: Local Sovereignty Harness (2026-04-25)

Sanctuary v1.1 ships the complete Local Sovereignty Harness for running and governing AI agents on operator-owned hardware. v1.1.0 is the first stable release on the 1.x line and the first that pilots can install to `latest` for production use. v1.0.0 GA tag is intentionally skipped (1.0.0-rc.2 was the precursor; 1.1.0 is a strict superset).

The release adds four new pillars on top of v0.10.6 / v1.0.0-rc.2: query privacy enforcement, an operator hub API, internal agent coordination with signed handoffs, and durable portable exit bundles with a standalone verifier. A v1.1 sovereignty dashboard renders the four pillars as a single operator control surface. A harness compatibility matrix locks in v1.0/v1.1 wrap behavior for OpenClaw, Hermes, Claude Code, Cursor, Cline, and generic MCP. An acceptance drill suite covers the four pillars end-to-end against real fortresses. A pre-tag security wave closes three Sanctuary-invariant violations, runtime-validates the Sanctuary-Concordia bridge boundary, and adds a permanent canonical-JSON parity test guarding the bridge contract.

### Added

- **v1.1 contracts** (PR #67): scope-lock contract types under `server/src/contracts/v1.1/` covering privacy events, hub events, local agent records, handoff records, and exit bundle manifest body. Every signed shape pins `signature_scheme: "ed25519-v1"` inside the signed bytes (substitution-resistance invariant). The contracts are the shared spine the rest of v1.1 builds against.

- **Query privacy core** (PR #69): `LocalPrivacyEngine` at `server/src/l2-operational/privacy-core.ts` with `filterOutbound` and `rehydrateResponse`. Recursive bounded sensitive-span detection. Fortress-keyed HMAC content hashes via HKDF info string `sanctuary-v1.1-privacy-content-hmac`. Encrypted placeholder vault. Five destination categories (`inference`, `tool-api`, `logging`, `analytics`, `peer-agent`, `custom`). Five-kind audit-payload union (`allowed`, `filtered`, `denied`, `error`, `rehydrated`). Fail-closed semantics with explicit operator overrides.

- **Remote-bound privacy enforcement** (PR #71): proxy router chokepoint at `server/src/proxy/proxy-router.ts` Step 3.5 routes every outbound proxied tool call through the privacy engine. Activation-gated on hub policy resolver wiring; production behavior unchanged until operator binds a privacy policy. Fourteen magic-string-wire-byte tests confirm the chokepoint runs on the production code path.

- **Operator hub API** (PR #73): eleven routes under `/api/hub/` covering unified inbox (six discriminated-union event kinds: approval-pending, blocked egress, privacy event, budget warning, recovery prompt, agent error), local agent registry (list, get, status snapshot), agent control (pause / resume / restart / unwrap / lockdown / change template / change policy), policy summaries, budget summaries, and the activity feed (read-side projection over the audit chain). Tier 1 control actions (`unwrap`, `lockdown`, `policy_change`) defer to the inbox via `enqueueTier1ControlAction` and only fire the controller call after the operator approves the inbox item (operator-confirms-twice). Defense-in-depth cross-fortress rejection at both router (`rejectCrossFortressParams`) and service (`assertLocalOnlyFilter`) layers.

- **Internal agent coordination** (PR #72): five-state local handoff lifecycle (`created -> accepted -> completed`, with branches `accepted -> denied`, `accepted -> failed`, `created -> denied`) under `server/src/coordination/`. Two-layer signing: Layer 1 handoff record signed by the sender agent's identity key; Layer 2 audit payload signed by the actor (sender / recipient / policy-gate). Every signature uses `Omit<…, "signature">` typing on the input so the signature field is structurally absent during canonicalization. Optional policy gate adapter for capability-based handoff filtering. Non-Concordia-dependency invariant guarded by a structural import-graph test.

- **Exit bundle and verifier** (PR #70): durable signed export of fortress state, identity, audit history, policy set, reputation attestations, and placeholder vault metadata under `server/src/exit/`. Manifest format `SANCTUARY_EXIT_BUNDLE_V1` with eight path-safety rules enforced at write and verify. Standalone verifier CLI (`sanctuary exit verify`) runs out-of-process; the dashboard displays the verifier command, never invokes it in-process (the cross-process trust boundary is part of the sovereignty story). Re-key on import via `sourcePassphrase` flow; default `conflictResolution: "skip"` blocks silent overwrite.

- **Harness compatibility matrix** (PR #74): formal `server/docs/harness-compatibility-matrix.md` plus 21 fixtures and smoke tests covering OpenClaw, Hermes, Claude Code, Cursor, Cline, and generic MCP wrap behavior. Documents the lazy-init pattern: `sanctuary wrap` configures the harness adapter and persists the passphrase but does NOT create the Ed25519 identity or audit-log genesis; those happen on first cocoon-unlock when the master key derives.

- **Sovereignty Dashboard v1.1** (PR #75): server-rendered HTML with embedded ES module client at `server/src/dashboard/v1_1/`. Renders unified inbox (six event kinds with capability-gated actions), local agent registry, activity feed, privacy panel (safe-metadata-only render of `PrivacyAuditPayload`), exit drill wizard (six steps mapping to backend operations, verifier displayed as CLI command not invoked in-process), Tier 1 approval flow rendered honestly (no optimistic flips). SSE-driven live updates via `/api/stream`. Out-of-scope screens hidden from sidebar nav: federation (v1.3), composition (v1.4+ adapter), full recovery management (v1.2+).

- **Fortress-level Tier 1 endpoints** (PR #77): `POST /api/hub/fortress/lockdown` and `POST /api/hub/fortress/exit-bundle/export`. Each creates a single inbox item; on operator approval the handler iterates per-agent (lockdown) or runs `exportExitBundle()` once at fortress scope (export). Routing-layer sentinel alias maps the dashboard's `/api/hub/agents/all/lockdown` and `/api/hub/agents/all/exit-bundle/export` call paths to the canonical `/fortress/*` handlers. Closes Dashboard Backend Binding Addendum §8.1. Correction, 2026-08-07: fortress lockdown does not currently gate any write, egress, or tool call, and its status surface is display-only. Do not rely on lockdown as an enforcement control. Open defect: **IC-11**.

- **v1.1 acceptance drill suite** (PR #78): four drills under `server/test/drills/` mirroring the four acceptance pillars:
  - `v1.1-privacy-drill.test.ts`: outbound query containing PII, secrets, project, and client identifiers is filtered, audited safely (no raw spans in the audit payload), and rehydrated only when policy permits. Fail-closed sub-drill verifies missing-policy denial, oversized-payload denial, and operator-override permit-with-audit-trail.
  - `v1.1-coordination-drill.test.ts`: two-agent local handoff completes propose -> accept -> complete with verified Layer 1 record signatures and Layer 2 audit-payload signatures at every stage. Policy-gate sub-drill verifies deny short-circuits handoff creation. Non-Concordia-dependency sub-drill carries the structural import-graph crawl so the invariant cannot regress under acceptance review.
  - `v1.1-hub-drill.test.ts`: pause + resume run synchronously; fortress-wide Tier 1 lockdown via `/api/hub/fortress/lockdown` returns 202 + inbox item, defers controller invocation, and lands the lockdown only after the operator approves via the inbox (operator-confirms-twice). Privacy event surfaces under `category=privacy` in the activity feed; cross-fortress query parameter rejected with `HubLocalOnlyError` 422; unauthenticated request rejected with 401.
  - `v1.1-exit-drill.test.ts`: source fortress with state, reputation, and audit history exports a SANCTUARY_EXIT_BUNDLE_V1 via the Tier 1 hub fortress endpoint; the operator-facing `sanctuary exit verify` CLI passes; tampering one byte fails with a non-zero exit code; injecting `..` in an artifact path fails with `failure_class: "artifact_path_unsafe"`; a fresh destination fortress imports + re-keys; re-import without explicit overwrite refuses to overwrite previously-imported state.

- **Cross-language canonical-JSON parity test** (PR #80, fix #18): new test at `server/test/integration/canonical-json-parity.test.ts` plus `sidecars/concordia/test-canonical-parity.py`. Twenty-four fixtures cover nesting, key ordering, integers, Unicode (Greek, CJK, emoji), escape sequences, null vs absent, signed-event shapes, and sort stability. Asserts byte-identical output between TypeScript `canonicalize()` and Python `canonical_json`. The test is the permanent guard on the Sanctuary-Concordia bridge contract that CLAUDE.md flags as Known Complexity #1 (highest-risk interop surface). All 24 fixtures parity-clean on first execution.

- **Runtime shape validation on Sanctuary-Concordia bridge** (PR #80, fixes #1 + #8): new helper at `server/src/composition/assert-shape.ts` with runtime validators for sidecar JSON-RPC responses (`packConcordiaReceipt`, `verifyConcordiaReceipt`, `verifyMandate`). Malformed `receipt_id` (non-string), `signature` (null), missing fields, and extra fields all throw `SidecarResponseShapeError` before the result reaches L3/L4 commit-and-sign. The seven `agent-contract/schema.ts` validator paths refactored from `as unknown as AgentCardX` casts to explicit object literals; manual field guards above the cast are preserved, but the cast that bypassed tsc narrowing is gone.

### Changed

- **Privacy filter fail-closed default** (PR #80, fix #2). `fail_mode` default changed from `"fallback"` to `"closed"` in BOTH `server/src/config.ts` `defaultConfig()` and `server/src/l2-operational/context-gate-tools.ts:68`. Operators on default config now get fail-closed semantics on OPF subprocess failure; explicit opt-in required for graceful-fallback behavior. **Behavior change.** Operators relying on the previous default need to set `fail_mode: "fallback"` explicitly if they want it. Closes Sanctuary Invariant #5 violation surfaced by the Quality Report.

- **Denial messages redacted at gate boundary** (PR #80, fix #3). `server/src/principal-policy/gate.ts` redaction implemented at the single GateResult return site. Agent-facing denials now read `Tier ${tier} operation requires approval` instead of the previous detailed reasons that included `frequency_spike_multiplier`, `callRate`, `avgRate`, and bulk-read thresholds. The audit log STILL captures detailed reasons for the operator and the approval channel (which the operator authenticates to). Future denial paths inherit redaction automatically. Closes Sanctuary Invariant #7 violation (agent enumeration of policy thresholds).

- **Config structural validation before cast** (PR #80, fix #4). `assertSanctuaryConfigShape()` runs after `deepMerge()` and validates required object keys before the `as unknown as SanctuaryConfig` cast at `server/src/config.ts:407`. A malformed config file with missing required sections or wrong-typed values throws with a helpful error instead of passing silently into runtime.

- **Privacy filter LRU-bounded caches** (PR #80, fix #9). The `cache: Map<string, PlaceholderRecord>` and `pathCache: Map<string, FieldPathRecord>` at `server/src/l2-operational/privacy-filter.ts` now use a bounded LRU (insertion-order Map eviction, 5000 entries each). Long-lived sessions can no longer accumulate unbounded cache entries.

- **Signed-event-stream explicit close and heartbeat reaper** (PR #80, fix #14). `server/src/console/signed-event-stream.ts` adds a `close(clientId)` method that explicitly clears the keepalive interval and removes listeners, plus a heartbeat-timeout reaper that closes clients whose Response object has missed three consecutive keepalives (~75s at the 25s keepalive interval). Network-partitioned clients no longer leak intervals + listeners until garbage collection.

- **10MB cap on OPF subprocess JSON output** (PR #80, fix #6). `server/src/l2-operational/privacy-filter-runner.ts:119` checks `Buffer.byteLength(stdout, "utf8") > OPF_STDOUT_MAX_BYTES` before `JSON.parse`. A misbehaving OPF process can no longer exhaust memory by emitting unbounded JSON before timeout. Mirrors the sidecar JSON-RPC 10MB cap pattern from PR #49.

- **v1.0.2 (j) `export_approval_audit_id` plumbing** (PR #78). `HubServiceDeps.fortressExportBundle` now accepts an optional `approvalAuditId` argument; the hub passes the inbox item id when it invokes the callback after a fortress-scope Tier 1 approval lands. `ExportExitBundleOptions` carries an optional `exportApprovalAuditId` that, when present, becomes the manifest's `export_approval_audit_id` field and the L1 `exit_bundle_export` audit entry's `approval_id`. The manifest now ties one-to-one to the operator's actual Tier 1 inbox approval rather than an internally-generated `exit-export-${Date.now()}` id. Backwards-compatible: existing zero-arg callbacks and existing `exportExitBundle()` callers continue to work.

- **v1.0.2 (l) README identity/audit drift fix** (PR #76). README install verification block split into post-wrap (dashboard responding, passphrase backed up) and post-first-unlock (identities loaded, audit log initialized) phases with an explanatory paragraph. Wrap configures; first-unlock initializes. Operators running the verification immediately after `sanctuary wrap` no longer see false negatives.

- **v1.0.2 (k) CLI em-dash sweep** (PR #76 + PR #80). All user-facing CLI strings in `server/src/cli.ts`, `server/src/cocoon/cli.ts`, `server/src/update-check.ts`, `server/src/index.ts`, and `plugin/README.md` swept of em-dashes per the no-em-dash rule. Replaced with periods, commas, colons, or semicolons per context. New CI-time test gate at `server/test/cli/no-em-dash-in-cli.test.ts` prevents regression.

- **`@noble/ciphers` patch bump** (PR #80, fix #12). 2.1.1 -> 2.2.0. Patch release; no breaking changes. v1 -> v2 migrations for `@noble/curves` and `@noble/hashes` deliberately deferred to the v1.4+ Crypto Agility Sprint.

### Fixed

- **v1.0.2 (a) Reset-history continuity** (PR #68). When a post-reset fortress spins up via `sanctuary wrap`, the lazy-init path on first cocoon-unlock reads the `.reset-history.log` marker written by `sanctuary reset-passphrase --nuke` and emits a signed `recovered-from-reset` audit entry hashing the prior marker into the new chain genesis. Closes the continuity gap between nuked and rebuilt fortress audit chains.

- **Activity-feed categorizer routes `fortress_lockdown_engaged` to `lifecycle`** (PR #79). The categorizer at `server/src/hub/activity-feed.ts` now uses an extracted `LIFECYCLE_VERBS` constant and routes `fortress_*`-prefixed operations through it. `fortress_lockdown_engaged`, `fortress_lockdown_lifted`, and `fortress_unwrap_engaged` all return `category: "lifecycle"` per the dashboard binding addendum §1.2. `fortress_exit_bundle_exported` correctly falls through (it is not a lifecycle event).

- **Per-agent Tier 1 lockdown approve handler emits lifecycle activity** (PR #79). `server/src/hub/hub-service.ts:267-300` now appends `agent_lockdown_engaged` (and `agent_unwrap_engaged` for the parallel path) to the audit log on successful per-agent Tier 1 approval. The per-agent path now mirrors the fortress-scope handler that PR #77 shipped.

- **CHANGELOG.md `v0.9.0-rc.3 (unreleased, in progress)` orphan section** (PR #80, fix #11). Removed; the rc.3 work shipped under `v0.9.0` final and the placeholder no longer represented unfinished work.

- **Stray empty `main` file at repo root** (PR #80, fix #16). Deleted. Predated the v1.1 audit window (introduced at v0.5.6 commit `0daa8eb`).

- **Twenty-eight regex named-group non-null assertions** (PR #80, fix #15). `server/src/policy-engine/compiler-fixture.ts` replaced `m.groups!.X` patterns with safe per-block guards (`const g = m.groups; if (!g) continue;`). No happy-path behavior change; strictly safer if a future regex edit drops a required named group.

### Verified (no fix required, drill confirms property holds)

- **v1.0.2 (i) Import overwrite-refusal.** Default `conflictResolution` is `"skip"`. Re-importing the same bundle on a destination without explicit `conflictResolution: "overwrite"` reports state conflicts and skips the import; previously-imported state is not silently overwritten. Drill at `v1.1-exit-drill.test.ts` verifies via second-import call.

- **v1.0.2 (h) Re-key cleanup.** Re-key occurs in memory inside `rekeyState()`; source-key-encrypted ciphertext is never persisted on the destination fortress. Source-key blobs live only inside the operator-owned bundle directory. Drill verifies by enumerating destination namespaces post-import and asserting none match staged-import or rekey-temp patterns.

- **Sanctuary-Concordia bridge canonical-JSON parity.** Cross-language parity test at `server/test/integration/canonical-json-parity.test.ts` confirms TypeScript `canonicalize()` and Python `canonical_json` produce byte-identical output across 24 fixtures spanning nesting, key ordering, Unicode, integer/float boundaries, null vs absent, and signed-event shapes. The bridge contract holds end-to-end.

### Deferred (out of v1.1 scope)

- **v1.4+ Crypto Agility Sprint**: bundled next-generation messaging-layer-security plus ML-DSA / ML-KEM-768 hybrid primitives. The `@noble/curves` and `@noble/hashes` v1 -> v2 majors gate on this sprint.
- **v1.2 Mobile Operator Companion**: phone as approval surface, inbox, and emergency brake. Not a full mobile runtime.
- **v1.3 Public Federation**: cross-operator discovery, messaging, and reputation.
- **v1.4+ Key 17 sovereign-signer adapter** for x402 / Agentic.Market payments. Sanctuary signs Identity + x402 requests + AP2 mandates; Verascore signs Reputation + Validation; x402 wallets stay Coinbase-custodial.
- **v1.4+ EU AI Act compliance generator** (operator-facing tool, not a Sanctuary-binding obligation).
- **v1.4+ MSP / Fleet Operator Console** for service providers running agents on behalf of clients.
- **v1.4+ Agent Vault composition adapter** for external-stack signing.

### Notes

- **v1.0.0 GA tag intentionally skipped.** v1.0.0-rc.2 was the precursor to v1.1.0; the v1.1 wave is a strict superset of the v1.0 functionality. Pilots install over the top via `npm install -g @sanctuary-framework/mcp-server@1.1.0`. Existing fortresses unlock cleanly under the same passphrase; v1.0 -> v1.1 schema migration happens on first dashboard open via the lazy-init pattern.
- **`next` dist-tag removed at release.** v1.0.0-rc.2 stops being installable via `npm install ...@next` at v1.1.0 ship. The `next` label re-spawns when v1.2 pre-release work begins.
- **Backwards compatible with v0.10.6.** Existing wrapped agents continue to function; the v1.1 dashboard renders the same agent registry plus the new privacy / coordination / exit / hub surfaces.
- **Composition with Concordia and Verascore remains default-off and external** per the non-dependency principle. Sanctuary never requires Concordia, and vice versa. Verascore never requires either at runtime.
- **Pilot operators on this version do NOT have remote-bound privacy enforcement active until they bind a privacy policy.** The proxy chokepoint shipped in PR #71; activation gates on the operator's hub policy resolver wiring (which lands at policy-creation time per the operator's choice).
- **Quality Report 2026-04-25** sweep produced 21 fix items; 14 landed in PR #80 pre-tag wave; 7 deferred to v1.1.x backlog.

## v1.0.0-rc.2 (2026-04-23)

Scope-alignment back-out. rc.1 shipped named-agent runtime templates (`x-miner`, `github-miner`) that drifted from Scope Lock §11's channel-orthogonal template archetypes. Sanctuary governs harnesses; operators bring runtimes. See `Wiki/decisions/sanctuary-does-not-ship-sub-agent-runtimes.md` for the rule and rationale.

### Removed

- `server/src/templates/x-miner/` and `server/src/templates/github-miner/` directories, registry entries, and the `x-miner-sla.test.ts` acceptance test that asserted on them.
- Console hardcoded provider mapping for the removed templates (`server/public/console/console.js`).
- README references to the removed templates (archetype table row, narrative copy, CLI scaffold example).

### Changed

- `template init` now rejects orphan `agent_id`. If no wrapped harness exists for the given agent_id, the command exits non-zero with a `sanctuary wrap` pointer. The HTTP dashboard API at `POST /api/templates/:name/init` returns `400 {"error":"orphan_agent_id"}` with the same pointer. Channel-shape governance templates bind to already-wrapped harnesses; authoring a policy artifact for nothing was the runtime-drift surface this rc closed.
- v1.0 acceptance drill Phase 2 rewritten around channel-shape binding to wrapped harnesses (`read-outputs-only` bound to OpenClaw, `bidirectional-sync` bound to Claude Code, plus an orphan-reject demonstration). Observation log rows and post-drill write-up updated to the new roster. Drill script lives in the coordinator workspace at `Review/Sanctuary/V1.0_Acceptance_Drill_Script_2026-04-23.md` (v2.3).
- `server/test/mesh/policy-update-flow.test.ts` renamed its arbitrary `agent_id` string literal from `"x-miner"` to `"governed-harness-a"` so the test name and the naming-discipline gate agree post-back-out. The test itself is unchanged; it never exercised the deleted template.

### Housekeeping

- `.test-baseline` Linux floor adjusted to match the rc.2 test surface (deletion of the x-miner SLA suite plus addition of orphan-handling coverage). The bump lands in a separate scoped commit so the baseline-guard audit trail stays clean.
- `NPM_TOKEN` repo secret required for automated publish on tag push for rc.2 and later. Setup notes in `server/docs/RELEASE.md`.

### Not changed

- rc.1 stays published under npm `next`. rc.2 supersedes cleanly under `next`. Promotion to `latest` gates on the v1.0 acceptance drill clearing on rc.2, not on this PR.

## v1.0.0-rc.1 (2026-04-23)

First release candidate for the v1.0 line. Bundles the v1.0 MVP sprint
(WP-MVP-1 through WP-MVP-11 plus follow-ups, 26 PRs merged between
v0.10.6 and `5a73ba4`) with five intrinsic defects surfaced by the
2026-04-23 acceptance drill on Mini1.

### Fixed (drill blockers)

- **Finding A. Wrap inserts Sanctuary on empty Claude Code config.**
  Pre-v1.0 wrap exited non-zero when `~/.claude/settings.json` existed
  but had no `mcpServers` key (the first-install default), forcing
  operators to seed an unrelated placeholder before wrap would proceed.
  The empty-servers exit gate is gone; `cli.ts` now bootstraps a fresh
  config at the platform's canonical path when none exists for an
  explicitly-hinted platform (`--claude-code`, `--cursor`, `--cline`,
  `--openclaw`, `--hermes`), and re-wrap detection moved off the
  Sanctuary-filtered servers list onto a new `rawConfigContainsSanctuary`
  helper that inspects the raw config directly.
- **Finding B. Exact-match Sanctuary filter (config-reader.ts).**
  `extractServers` used a case-insensitive substring match on
  "sanctuary" to skip the canonical entry that wrap installs, which
  silently dropped operator-installed siblings like `sanctuary-helper`
  or `my-sanctuary-fork` and made every re-wrap of an already-wrapped
  config exit non-zero with "no MCP servers configured". Tightened to
  an exact lowercase match across all four adapter platforms
  (claude-code, cursor, hermes, cline). Stacked-entry prevention is
  preserved; sibling preservation is restored; combined with Finding A,
  re-wrap is now idempotent with an informative
  "Sanctuary already wrapped: updating the existing Sanctuary entry"
  message.
- **Finding C. Probe `~/.claude.json` for Claude Code MCP config.**
  Modern Claude Code writes its MCP config to `~/.claude.json` (the
  file `claude mcp add` updates). Added it as the FIRST entry in
  `getPlatformPaths()["claude-code"]`. Probe order is preference order:
  `~/.claude.json` → `~/.claude/settings.json` (legacy) →
  `~/.config/claude-code/settings.json` (XDG sibling). Bootstrap
  (Finding A) creates one at the canonical path when neither legacy nor
  modern config is present.
- **Finding I. Linkify the L4 claim CTA on the dashboard.** The L4
  panel rendered "Claim your profile at verascore.ai" as plain text;
  operators who treated it as an instruction had to manually retype the
  URL. Wrapped the entire CTA phrase in an anchor pointing at
  `https://www.verascore.ai` (the apex 307-redirects, so the www host
  is canonical) with `target="_blank" rel="noopener noreferrer"`.

### Added (release pipeline)

- **Finding N. `.github/workflows/publish-on-tag.yml`.** Closes the
  release-pipeline gap that let 26 PRs land on main without ever
  tagging or publishing. Fires on any version tag push matching
  `v[0-9]+.[0-9]+.[0-9]+` and pre-release variants. Verifies that the
  tag's version string matches `server/package.json`, runs typecheck +
  tests + build, then publishes to npm under the `next` dist-tag for
  pre-releases (so `npx @sanctuary-framework/mcp-server` keeps
  resolving to stable). The v1.0.0-rc.1 tag itself is published
  manually from MBA; this workflow takes over for rc.2 onward.

### v1.0 MVP sprint (rolled into rc.1)

The eleven work packages of the MVP sprint, in scope-lock order:

- **WP-MVP-1.** Fortress Modes v1.0 (#44): Tier 1 Private / Tier 2
  Federated / Tier 3 Interop hooks. Follow-ups: Hermes wrap adapter
  (#52, Tier B), Cline wrap adapter (#53, Layer 1).
- **WP-MVP-2.** Operator Console v1.0 (#38, #46): browser-primary HTML
  reference surface, six views, persistent attestation header.
- **WP-MVP-3.** Federation Protocol v0.1 foundation (#29):
  trust-root, signed-event envelope, audit-batch, hard-gate
  walkthrough. Follow-ups: lifecycle orchestrator (#30), libp2p wire
  adapter (#34), failure-mode operator surfaces + recovery cascade
  (#36), three-mode acceptance drill §12.1-§12.7 (#35), §12.8 + §12.9
  closeout (#37).
- **WP-MVP-4.** Agent Contract v0.1 implementation (#33).
- **WP-MVP-5.** Policy Engine v0.1 (#31): four canonical slots,
  deterministic compile, signed gates.
- **WP-MVP-6.** Egress Controls + Spend Budgets + Retention Windows
  v1.0 (#39).
- **WP-MVP-7.** Chat v1.0 (#42): libp2p transport with per-epoch
  AES-256-GCM forward-secret encryption.
- **WP-MVP-8.** Recovery Flows v1.0 (#40), Recovery Cascade v1.0 (#45):
  guardian threshold + DMswitch + multi-principal.
- **WP-MVP-9.** Attestation UX v1.0 (#43): three-layer badge surface,
  failure-mode catalog, degrade-not-destroy.
- **WP-MVP-10.** Concordia + Verascore Optional Composition v1.0
  (#47): opt-in, default-off, real Concordia v0.4.0 Python sidecar via
  JSON-RPC 2.0 over stdio. Hardening: composition v1.0 hardening (#49,
  size cap + hash pin + HKDF sidecar key), production-caller surface
  tightening (#50, HKDF default + `emitForCommitment`), commitment-
  boundary → propose → emit production pipeline (#51).
- **WP-MVP-11.** Template Library Starter Set v1.0 (#41), Console
  Scaffolding UI + X-Miner + GitHub-Miner + 10-min SLA (#48).

Other landed work in the rc.1 window: README rewrite against
rearticulation brief (#32, operator-sovereign hero, non-dependency,
dead-claim purge); README rewrite for agent-mediated install (#54).

### Notes

- **Acceptance gate (Scope Lock §6) status:** drill ran against the
  stale v0.10.6 binary and paused mid-Phase 1 once the binary mismatch
  was confirmed. Re-run against the published rc.1 is the next step;
  findings D, E, H, J, K, L, M from the drill are flagged for
  re-verification (they may resolve as stale-binary artifacts or
  persist as separate issues).
- **Out of scope for rc.1 (carried forward):** v1.x crypto agility
  sprint (group-messaging upgrade plus post-quantum hybrid primitives;
  v1.0 chat ships forward-secret per-epoch AES-256-GCM, not the
  upgraded protocol); v1.x MSP / Fleet Operator Console; v1.x native
  mobile interface; v1.x x402 / Agentic.Market sovereign-signer adapter
  (Key 17); v1.x EU AI Act compliance pack.
- The drill script itself has independent drift (findings F, G:
  keychain service-name suffix, audit-log path/format) that the
  coordinator (MBA thread) owns; build-thread scope is the five
  intrinsic code defects only.

## v0.10.6 (2026-04-20)

### Fixed
- **Standalone dashboard reload-loop on a fresh browser tab under loopback auto-auth.** Field signal: Mini1 on v0.10.5 confirmed the SSE URL fix (`/api/events` → `/events`) landed cleanly. Every documented endpoint returns real data (`/events` streams, `/api/sovereignty-profile` = 200, `/api/proxy/servers` = 200). But the UI still did not render. Mac Mini devtools Network capture (Web Inspector, preserve-log ON) showed the real shape: dozens of identical ~82.91 KB `127.0.0.1` document requests stacked at page-open, zero `fetch(...)` or `EventSource(...)` traffic. A tight client-side reload loop before any data-fetch fires.
- Root cause: `initialize()` in `server/src/principal-policy/dashboard-html.ts` gated on `sessionStorage.authToken` with `if (!AUTH_TOKEN) { redirectToLogin(); return; }` (line 2909). On a fresh tab at `127.0.0.1:PORT/`, `sessionStorage` is always empty, so `AUTH_TOKEN === ''` and `redirectToLogin()` fires, setting `window.location.href = '/'`. The server serves the dashboard HTML (not the login page) because `isAuthenticated()` recognizes loopback callers under `_autoAuthLocalhost` (`dashboard.ts:458`). Same URL, same server, same auto-auth → HTML served again → JS runs again → still empty sessionStorage → redirect again. **Infinite.**
- Server-side loopback auto-auth, no client-side mirror. The fix adds a `loopbackAutoAuth: boolean` option to `generateDashboardHTML`, emits `const LOOPBACK_AUTH = <bool>;` alongside `AUTH_TOKEN` at template boot, and changes the init gate to `if (!AUTH_TOKEN && !LOOPBACK_AUTH)`. `dashboard.setAutoAuthLocalhost()` now regenerates the cached HTML since the flag is decided after construction.

### Added
- Regression test (`test/dashboard-standalone-v010-6.test.ts`, 4 tests) that exercises the browser init path the v0.10.5 test gap missed. Boots a real dashboard against a real seeded tenant, fetches the served HTML, asserts `LOOPBACK_AUTH = true` is embedded, and executes the actual init gate against stubbed browser globals (empty `sessionStorage`, recording `window.location.href` assignments) to prove no redirect fires. Includes the flip-side assertion: with `loopbackAutoAuth=false` and empty sessionStorage, the gate MUST still redirect to the login page (remote-deployment guard).
- All 4 tests fail on v0.10.5 HEAD (`dcfa4c8`) and pass after the patch; both directions verified before merge.

### Notes
- Test-coverage gap, not test-correctness bug: v0.10.5's `dashboard-standalone-v010-5.test.ts` regex-extracted URLs from the served HTML and HTTP-requested each. All routes returned non-4xx, correct. But Node has no `sessionStorage`, so the test never exercised the client-side `initialize()` path where empty sessionStorage triggered the redirect before any fetch fired. v0.10.6 closes this by executing the gate against realistic inputs, not just asserting route mounting.
- Fix shape chosen: server-baked flag mirror, rejecting the alternative "remove the init gate entirely and let per-fetch 401 handlers drive redirects." Gate-removal would create a brief window where several parallel fetches each 401 and each queue a redirect before the first `location.href = '/'` navigation takes effect, noisy in devtools logs and harder to reason about than the explicit flag. The flag shape is also consistent with how the rest of the codebase mirrors server-side decisions (timeout, server version, API base) into inline template constants.
- `.test-baseline` floor raised from 1664 → 1668 (+4 regression tests). Linux-CI-safe floor; macOS reports 1704.

## v0.10.5 (2026-04-19)

### Fixed
- **Standalone dashboard panels stuck on "Loading…" even after v0.10.4 loaded identities.** Field signal: Mini1 on v0.10.4 reported `Identities loaded: 8` (the v0.10.4 acceptance) but every panel in the browser stayed empty and the status bar flashed blue in a retry loop. Root cause: the dashboard HTML's SSE setup pointed `EventSource` at `/api/events`, but Stack A's server mounts SSE at `/events` (server/src/principal-policy/dashboard.ts:688). Every dashboard boot from v0.10.0 through v0.10.4 sent EventSource into a 404 retry loop. The same code also passed `{ headers: { Authorization: ... } }` to the EventSource constructor, which the standard browser API silently drops. Auth has to travel as a cookie or `?session=` query param for SSE.
- The fix is a minimum-change edit: change the URL from `/api/events` to `/events`, drop the broken headers option. The fortress-view dashboard (server/src/cocoon/fortress-view.ts) already does it this way; this commit brings the standard dashboard into line.

### Added
- Regression test (`test/dashboard-standalone-v010-5.test.ts`, 3 tests) that boots a real dashboard against a real seeded tenant, fetches the served HTML, regex-extracts every fetch + EventSource target, then HTTP-requests each one against the running server. **No route table is mocked.** The test fails on v0.10.4 HEAD with `EventSource -> /api/events returned 404` and passes after the patch. Same anti-pattern guard the v0.10.4 regression test established for identity loading, applied to the data-surface contract.

### Notes
- v0.10.5 closes the route-table mismatch only. The Stack A vs Stack B architectural question (the standalone dashboard mounts the older "Principal Dashboard" stack from `server/src/principal-policy/`, while a newer "Protection Dashboard" stack in `server/src/dashboard/` is documented but not mounted) is **out of scope** here per the spawn prompt's hard-stop rule, and remains an open coordinator-level question.
- Mini1's three `curl` 404s on `/api/health`, `/api/snapshot`, and `/api/agents` were Stack B routes, correct behaviour for what's actually running, unrelated to the panel-population failure. Documented in the PR audit trail.
- `.test-baseline` floor raised from 1661 → 1664 (+3 regression tests). Linux-CI-safe floor; macOS reports 1700.

## v0.10.4 (2026-04-19)

### Fixed
- **Standalone dashboard could not boot on a real multi-tenant install.** v0.10.2 shipped a fix that passed CI but did not land in the field. Mini1 saw `Identities loaded: 0` through v0.10.1 → v0.10.2 → v0.10.3. Root cause: the keychain entry per storage path (sha256-derived suffix) was correct, but the dashboard's default-root boot path could not reach the per-tenant entries, and its regression test mocked a wrong schema (one entry per identity, which is not how Sanctuary stores anything).
- `sanctuary dashboard` against a default root with orphan identity files and no resolvable passphrase now refuses with an actionable error that names the storage path and lists the wrapped tenants discoverable on the host. Pre-fix it threw "Provide SANCTUARY_PASSPHRASE" with no further context.
- `sanctuary dashboard` against a clean default root that has no Sanctuary state but other wrapped tenants now refuses to fresh-install a recovery key over the default root. Pre-fix this obscured the real tenants.
- `Encrypted identities found but NONE loaded` warning banner rewritten: removed the misleading `SANCTUARY_PASSPHRASE=<your-passphrase>` fix-hint, surfaced other discoverable tenants, and pointed at the new keychain-schema doc.

### Added
- `sanctuary dashboard --tenant <name>` flag: resolves a tenant by the human-readable name printed by `sanctuary agents`, sets the per-tenant storage path internally, and looks up the matching Keychain item. The multi-tenant-safe boot path operators need.
- `server/docs/keychain-schema.md`: canonical reference for how Sanctuary stores per-tenant passphrases (macOS Keychain entries, encrypted fallback files), the Argon2id key-derivation flow, the per-purpose HKDF subkeys, the multi-tenant directory layout, and diagnostic recipes.
- Regression test (`test/dashboard-standalone-v010-4.test.ts`) that builds real identity .enc files via the production `IdentityManager` + AES-256-GCM path and persists per-tenant passphrases via `persistUserProvidedPassphrase` exactly the way `sanctuary wrap` does. No keychain shape is mocked. The tests fail without this patch.

### Internal
- `discoverableSubTenants(currentStoragePath)` and `renderTenantDiscoveryHint(tenants)` exported from `dashboard-standalone` so the multi-tenant guidance text is unit-testable and reusable from other boot paths.
- `.test-baseline` floor raised from 1654 → 1661 (+7 regression tests; macOS run reports 1697 passed, but the floor stays Linux-CI-safe per the v0.10.0 rc.2 handoff finding that ~23 darwin-only tests skew MBA-side counts).

## v0.10.3 (2026-04-19)

### Changed
- README hero rewritten for clarity: replaces "Security, privacy, and control for your AI agent." with "Your agent. Your machine. Your keys." and a concrete subhead naming the three things Sanctuary ships (encrypted memory, approval dashboard, portable cryptographic identity).
- New "Why this matters" section earns the "sovereignty" framing after the value prop lands, rather than leading with the abstraction.
- npm package description rewritten to match the new hero. "Your agent, your machine, your keys, an MCP server that adds encrypted state, approval gates, and a portable identity to any AI agent." (previous copy trained readers to mis-file the project as security architecture.)

No code changes. Messaging-clarity patch only.

## v0.9.0-rc.2 (2026-04-17)

### Security
- **SEC-061**: Removed `--passphrase` flag from rewritten agent config (was persisting passphrase as plaintext in argv)
- **SEC-062**: Fallback passphrase file now distinguishes NOT_FOUND vs UNREADABLE; never auto-regenerates on decrypt failure

### Added
- `PassphraseUnreadableError` with remediation steps for failed decryption
- `persistUserProvidedPassphrase()`: one-time passphrase setter that routes to Keychain/fallback

## v0.9.0-rc.1 (2026-04-16)

### Added
- **Sovereignty Dashboard**: unified single-page "you are protected" view with SSE live updates, approval gate integration, and auto-open in browser
- **`sanctuary wrap`**: one-command agent wrapping (replaces the 6-step manual setup)
- macOS Keychain integration for passphrase storage
- Dashboard screenshots in GitHub Release

### Changed
- Dropped "Cocoon" from all user-facing surfaces (deprecated alias retained)
- `sanctuary` CLI bin alias added

## v0.8.0 (2026-04-14)

### Added
- EU AI Act compliance artifact generator (Annex III classifier, delta mode, Verascore publish hook, PDF writer)
- `memory_attest` tool (Ed25519 signed content hash attestation)
- Test baseline hardening (pre-commit hook, CI workflow, branch protection runbook)
- `identity_set_primary` tool with persistent primary identity tracking

### Changed
- SIEM export reclassified to Tier 3

## v0.7.0

- Removed `sanctuary/` prefix from all 67 tool names (fixes OpenClaw double-mangling)
- SIEM CEF/OCSF export (`audit_export_siem` tool)
- Context gate `"*"` wildcard bypass
- Cocoon CLI, config-reader, Fortress View, tier-classifier
- 1071 tests passing

---

## [0.8.0] - unreleased: EU AI Act Compliance Artifact Generator (detailed)

### Added: Phase 2

- **Annex III classification helper (Deliverable 1).** New module
  `server/src/compliance/eu_ai_act/annex_iii.ts` with a structured
  catalog of all 8 Annex III high-risk categories (18 sub-points
  total) under Regulation (EU) 2024/1689. Each category carries
  verbatim regulation text with `[...]` elisions (same citation
  discipline as `coverage_matrix.ts`) and a keyword catalog with
  coarse discrete weights (1.0 / 0.6 / 0.3).

  `classifyAgentDescription(text)` produces zero or more candidate
  categories with a `rule_based_confidence` score (sum of matched
  keyword weights clamped to `[0, 1]`). The confidence field is
  deliberately named `rule_based_confidence`, not `confidence` or
  `probability`, so downstream consumers cannot mistake the
  classifier for a machine-learning model. Classifier is exposed
  as a standalone MCP tool `compliance_eu_ai_act_annex_iii_classify`
  (Tier 3) and also auto-included as bundle document 07
  (`07_annex_iii_classification.md`).

- **Delta mode (Deliverable 2).** Optional
  `delta_from_bundle_path` parameter on
  `compliance_generate_eu_ai_act_bundle`, plus `--delta-from <path>`
  CLI flag. When supplied, the generator loads the prior bundle's
  manifest, compares coverage rows, and emits `08_delta.md` listing
  regulation_version changes, matrix_version changes, rows added,
  rows removed, and rows changed (with explicit `from → to`
  rendering for coverage flag and evidence_emitter changes). Doc 08
  is itself hashed and Ed25519-signed into the final manifest.

  Delta failure never fails bundle generation: unreadable path,
  malformed manifest, missing files, and fetch errors are all
  captured as warnings and the bundle lands locally unchanged.

- **Verascore publish hook (Deliverable 3).** Optional
  `publish_to_verascore: boolean` parameter on the bundle generator,
  plus `--publish-to-verascore` and `--verascore-url` CLI flags.
  When enabled, POSTs the signed manifest (not the document bodies)
  to Verascore after the bundle is fully built. Reuses the exact
  wire format, signing path, and SSRF allow-list of the existing
  `reputation_publish` tool: no second signing pipeline, no new
  cryptography.

  **Non-dependency principle enforced at every layer:** HTTPS
  required, hostname allow-list (verascore.ai, www.verascore.ai,
  api.verascore.ai), validation failures short-circuit before
  fetch, network errors and non-2xx responses captured in a
  `publish_result` field. Sanctuary bundle generation NEVER
  requires Verascore to be online; the publish is a pure side
  effect at the very end of generation.

- **PDF render (Deliverable 4).** Optional `--pdf` CLI flag that
  writes a single `bundle.pdf` alongside the Markdown files using
  a hand-rolled minimal PDF writer at
  `server/src/compliance/eu_ai_act/pdf.ts`. **No new runtime
  dependency.** The writer produces a valid PDF-1.4 byte stream
  with a correct catalog, pages tree, content streams, and xref
  table, using the Courier and Courier-Bold standard PDF Type1
  fonts (no font embedding, no AFM metric tables). Output is clean
  monospace typography with a cover page, per-document page breaks,
  and a footer on every page showing the manifest SHA-256
  identifier prefix and page numbering.

  The PDF is explicitly NOT cryptographically signed. Integrity
  verification remains with the Markdown files and the JSON
  manifest. The PDF is a human-readable render of those already-
  signed artifacts. macOS `file(1)` confirms the output is a
  valid "PDF document, version 1.4" and real PDF readers can open
  the example at `examples/eu_ai_act_bundle_example/bundle.pdf`.

### Fixed: Phase 2

- **PDF footer overlay: truncate digest to 16 hex, ASCII separator, width guard.** The Phase 2 Deliverable 4 footer drew the left "Sanctuary EU AI Act Compliance Bundle · Manifest SHA-256: <48 hex>..." string and the right "Page N of M" label at the same Y baseline, overlapping on Letter-sized pages. Fixed by (a) truncating the footer digest prefix from 48 to 16 hex characters (64 bits, still collision-resistant for visual verification), (b) replacing the `·` middle-dot separator with a plain ASCII pipe `|` so the character substitution table doesn't garble it, and (c) adding an `assertFooterFits` width guard + `MIN_FOOTER_GUTTER = 24pt` constant that throws a recognisable error if left-footer width + right-label width + gutter exceeds the available column width. The guard is exported so the regression test can invoke it directly with pathological dimensions. The example HR bundle regenerated under `GENERATE_EXAMPLE=1` remains byte-stable across runs; only `bundle.pdf` changed relative to the pre-fix state (Markdown and JSON files are untouched). +4 tests on the PDF writer.

### Changed: Phase 2

- **Example bundle is now byte-stable across regenerations.** The
  Phase 1 example fixture used real randomness in three places
  (private key generation, encryption IV, timestamps), causing the
  committed example files to drift from regenerated output. Phase 2
  fixes this with a test-file-local `buildDeterministicIdentity()`
  helper that uses a fixed 32-byte private key seed, a fixed IV
  for AES-GCM, and `vi.useFakeTimers` + `vi.setSystemTime` to
  freeze the clock during the example generation. No production
  code changes. The fixture uses `@noble/curves/ed25519` and
  `@noble/ciphers/aes.js` directly (both already dependencies).
  Verified byte-stable across two consecutive `GENERATE_EXAMPLE=1`
  runs.

- **Bundle document count 6 → 7 (+1 optional).** Bundles now always
  include `07_annex_iii_classification.md` as a content document;
  `08_delta.md` is conditional on `delta_from_bundle_path`;
  `bundle.pdf` is conditional on `--pdf`. The Phase 1 test
  assertion "exactly 6 Markdown documents" is updated to "exactly
  7 Markdown documents and a manifest" for the default bundle.

### Added: Phase 1

- **EU AI Act Compliance Artifact Generator.** New Sanctuary subsystem
  under `server/src/compliance/eu_ai_act/` that generates a signed
  bundle of technical compliance documents from a live Sanctuary
  runtime, aligned to Regulation (EU) 2024/1689.
  - Coverage matrix v1 (`coverage_matrix.ts`): 46 rows mapping
    Sanctuary primitives to Annex IV §1–§9, Article 12, Article 13,
    Article 14, Article 15, Article 19(1), and Article 26. Honest
    coverage distribution: **5 full rows** (11%, machine-verifiable
    with zero enterprise input), **24 partial rows** (52%, structured
    evidence plus enterprise context), and **17 manual-only rows**
    (37%, enterprise-authored). Every "full" row individually verified
    against v0.7.0 source on 2026-04-10; see per-row `review_notes`
    for verification findings and corrections applied.
  - Six Markdown templates covering Annex IV technical documentation
    (per Article 11), Article 26 deployer log, Article 12 automatic
    record-keeping, risk management summary (Article 9), human
    oversight statement (Article 14), and cryptographic attestations.
    Each template uses verbatim regulation quotes with `[...]`
    elisions and emits explicit `[MANUAL INPUT REQUIRED: hint]`
    markers where the enterprise must supply business context.
  - Hand-rolled minimal template engine (`templates/render.ts`, ~60
    lines) with `{{ var }}` and `{{ var | hint }}` grammar. Zero new
    runtime dependencies.
  - Bundle generator (`generator.ts`) that walks the matrix, renders
    each document, computes SHA-256 (lowercase hex for auditor
    compatibility with `sha256sum`), and signs every file with the
    provider's primary Ed25519 identity via the existing
    `core/identity.ts` sign primitive. Canonical JSON signing for
    the manifest.
  - New MCP tool `compliance_generate_eu_ai_act_bundle` registered
    under Tier 3 (auto-allow, read-only) in the default Principal
    Policy.
  - New CLI subcommand `sanctuary-mcp-server compliance eu-ai-act
    <agent-did>` with flags for deployment context, reporting
    period, and output directory.
  - Example bundle under `examples/eu_ai_act_bundle_example/`: a
    fictional Fortune 2000 enterprise deploying a high-risk Annex
    III §4 HR screening agent. Byte-stable across regeneration via
    the new `generated_at_override` input field. Verified end-to-end
    with `shasum -a 256`; every digest matches the manifest exactly.
  - Documentation at `docs/compliance/eu_ai_act_bundle.md` (usage
    guide) and `docs/compliance/eu_ai_act_coverage_matrix_v1.md`
    (auto-generated from the matrix TypeScript data).
  - 81 new tests across render, coverage matrix schema invariants,
    and end-to-end bundle generation (including signature
    verification against the signer's public key).

### Changed

- **`SanctuaryServer` interface extended** with optional-usage
  `identityManager`, `masterKey`, `auditLog`, and `policy` fields so
  embedding callers (notably the compliance CLI subcommand) can
  reuse the existing `createSanctuaryServer` path without
  duplicating dependency wiring. Non-breaking for existing consumers
  that only use `server` and `config`.

### Fixed

- **`principal-policy/loader.ts` closing `],` absorbed into line
  comment.** A recent memory_attest commit had the closing bracket
  of `tier3_always_allow` tucked onto the same line as a `//`
  comment, absorbing it into the comment and leaving the array
  unclosed. This silently broke esbuild parse for 10 test files,
  dropping the baseline from 1113 to 1015 passing. Fixed in commit
  `3bc5cc6`. Baseline restored to 1113; after the compliance
  generator tests the new baseline is 1193+.

- **Three pre-existing `TS6133` unused-import errors** in
  `src/cocoon/cli.ts`, `src/cocoon/config-reader.ts`, and
  `src/l1-cognitive/memory-attest.ts`. Removed during the session
  that built the compliance generator, because the new
  interim-stopgap test-baseline rule in `Sanctuary/CLAUDE.md`
  requires a clean typecheck before every commit. Commit `d175b23`.

### Documentation

- **`Sanctuary/CLAUDE.md` commit discipline stopgap** (commit
  `e99174f`). Every commit to Sanctuary main must run
  `npm run typecheck && npm test` against a clean working tree
  before staging; block the commit if either fails. Interim
  instruction-layer defense until a pre-commit hook lands in a
  follow-up session per `docs/audit/test-baseline-hardening-plan.md`.

- **`docs/audit/` directory established** as the canonical home for
  long-lived audit-class artifacts (postmortems, hardening plans,
  incident reports). Inaugural artifacts: the commit `4ac95830`
  postmortem and the test baseline hardening plan. Commit `eead299`.

## [0.6.1] - 2026-04-04: Security remediation pass

### Security

- **DELTA-01: domain separation in `sanctuary_sign_challenge`.** Tool now
  requires a `purpose` argument and signs
  `"sanctuary-sign-challenge-v1" || 0x00 || purpose || 0x00 || nonce`
  instead of raw nonce bytes. Raw-nonce signatures no longer verify;
  cross-purpose signatures do not verify. Prevents signature replay
  across verifiers.
- **DELTA-05: handshake auto-publish now signs its payload.** The
  outbound Verascore envelope carries body.signature (Ed25519 over
  JSON.stringify(data)) plus body.publicKey so /api/publish can
  verify it end-to-end.
- **DELTA-04: handshake auto-publish defaults to false.** When
  enabled, the published envelope strips counterparty-identifying
  fields (counterparty_signed_by → "redacted") until explicit consent
  is wired through.
- **DELTA-08: `sanctuary_link_to_human` redacts target email.** Tool
  response now returns only `***@domain`; a compromised agent cannot
  read back which address it emailed.
- **DELTA-17: principal-policy tier alignment test.** New test
  asserts that sanctuary_bootstrap/export_identity_bundle are Tier 1,
  link_to_human/sign_challenge are Tier 2 (anomaly-gated), and
  policy_status is Tier 3. Guards against future drift.

## [0.6.0] - 2026-04-04

### Added

- **Quickstart package** (`@sanctuary-framework/quickstart@0.1.0`): zero-dep
  `npx` CLI that generates an Ed25519 identity, writes `~/.sanctuary/quickstart-identity.json`
  (0600), and publishes a self-attested SHR to Verascore in under 60 seconds.
  E2E tested against a local node:http mock.
- **5 new MCP tools** (brings total to 72+):
  - `sanctuary/bootstrap`: one-shot setup (identity + bundle + quickstart JSON)
  - `sanctuary/policy_status`: report current Principal Policy state
  - `sanctuary/export_identity_bundle`: portable identity export
  - `sanctuary/link_to_human`: bind an agent identity to a human principal
  - `sanctuary/sign_challenge`: sign a Verascore claim nonce with the agent key
- **Post-handshake auto-publish hook**: `handshake_respond` POSTs a handshake
  attestation envelope to Verascore `/api/publish` after a successful response.
  Gated by `config.verascore.auto_publish_handshakes` (default true). HTTPS-only.
  Failures are audit-logged but non-blocking.
- **Docs**: `server/docs/OWASP.md` (OWASP LLM Top-10 mapping) and
  `server/docs/DID.md` (did:key method and identity bundle format).
- Integration test `server/test/integration/auto-publish-handshake.test.ts`
  exercising auto-publish against a real local HTTP mock.

### Changed

- Server version bumped to `0.6.0`.

## [0.4.2] - 2026-04-01

### Fixed

- **sovereignty_audit blocked on existing installations**: The v0.4.1 fix added `sovereignty_audit` to `DEFAULT_POLICY.tier3_always_allow`, but existing installations already had a `principal-policy.yaml` on disk from v0.3.1 that was loaded instead. The policy loader now **merges** default tier3 entries into user policy files, so new read-only tools from upgrades are automatically permitted without requiring operators to edit their policy file. This is upgrade-safe: user customizations are preserved and defaults are additive.

## [0.4.1] - 2026-04-01

### Fixed

- **Critical: Packaging bug**. `dist/cli.js` contained a wrong require path for `package.json` in the dashboard module, causing the MCP server to crash silently on startup and expose zero tools through OpenClaw. Root cause: `src/principal-policy/dashboard.ts` used a separate `createRequire` with a path that resolved differently in the bundle vs source. Fix: import version from `config.ts` instead of duplicating the require.
- **sovereignty_audit permission gate**: The audit tool was documented as Tier 3 (auto-allow) but was never added to the `tier3_always_allow` list, causing it to default to Tier 1 (require approval) per SEC-011. Now correctly classified as Tier 3 alongside `shr_generate` and `monitor_health`.
- **Missing Tier 3 classifications**: `shr_gateway_export`, `bridge_commit`, `bridge_verify`, and `bridge_attest` were also missing from `tier3_always_allow`. All read-only or outbound-only tools now correctly auto-allow.

### Changed

- `SANCTUARY_VERSION` is now exported from `config.ts` for use by other modules, eliminating duplicate `createRequire` calls.

## [0.4.0] - 2026-04-01

### Added

- **Decommissioning Certificate**: Policy framework for decommission operations (Tier 1, requires approval). Tool implementation deferred to v0.5.0.
- **L2 Hardening Path**: 2 new tools (`sanctuary/l2_hardening_status`, `sanctuary/l2_verify_isolation`). Checks process isolation (container/VM/sandbox), memory protection (ASLR, canaries, Argon2id), filesystem permissions, runtime integrity. New "Hardened" tier between Degraded and Full.
- **SHR Gateway Export**: 1 new tool (`sanctuary/shr_gateway_export`). Transforms SHR into authorization context for Ping Identity Agent Gateway or other identity providers with trust levels and capability signals.
- **Context Gating**: 5 tools for field-level context filtering with policy templates (`context_gate_set_policy`, `context_gate_filter`, `context_gate_apply_template`, `context_gate_list_policies`, `context_gate_recommend`).
- **Concordia Bridge**: 3 tools for optional composition with Concordia Protocol (`bridge_commit`, `bridge_verify`, `bridge_attest`).
- **Hermes Integration**: adapter and examples for Hermes agent framework.
- **LangChain Integration**: adapter using official `langchain-mcp-adapters`.
- **CrewAI Integration**: adapter using native `mcps` field.
- **Incident class mapping** in sovereignty audit: 5 real-world incidents (Meta Sev 1, OpenClaw CVE flood, context leakage, inbox deletion, Claude Code leak) mapped to sovereignty gaps.
- **NIST CAISI mapping** in SHR spec (Section 9): maps NIST's five security dimensions to SHR coverage.

### Changed

- L3 ZK proofs repositioned: existing Schnorr + range proofs via Fiat-Shamir ARE genuine ZK proofs. "Commitment-only" label was a categorization error.
- Dashboard rate limiting: sliding-window per-IP (120 req/min general, 20 req/min decisions).
- `reputation_export` moved from Tier 3 to Tier 1.
- Version dynamically read from package.json (resolves issue #6).
- Validation added for `withhold-all` and `service-mediated` config values (resolves issue #4).
- Tool surface increased from 46 to 54 tools.

### Fixed

- Issue #6: Version mismatch between package.json and reported version.
- Issue #4: Dead config values (`withhold-all`, `service-mediated`) accepted without validation.
- Issue #3: Tier asymmetry. `reputation_export` now correctly at Tier 1.
- Issue #2: Dashboard had no rate limiting.
- TypeScript strict-mode compilation errors preventing npm publish.

### Security

- SEC-025: Case-insensitive context gate pattern matching.
- SEC-026: Logging-strict template allow list now enforced (removed dead code).
- SEC-027: Size limits for context objects and policy rules.

### Migration from v0.3.1

**No breaking changes to the MCP tool interface.** All v0.3.1 tools remain available with the same names and parameters.

The Concordia Bridge tools are **additive**: they provide optional composition with Concordia Protocol but do not replace any existing tools.

**Critical upgrade step:** After updating the npm package, your MCP host (OpenClaw, Claude Code, etc.) must restart its gateway to re-enumerate the tool surface. A stale gateway registration may show only a subset of tools.

See `docs/MIGRATION_v0.3_to_v0.4.md` for detailed upgrade instructions.

---

## [0.3.1] - 2026-03-29

### Added

- Sovereignty audit tool with security gap analysis and incident class mapping
- SHR (Sovereignty Health Report) generation and verification tools
- Handshake protocol (initiate, respond, complete, status)
- Federation MCP-to-MCP tools
- SHR v1.0 spec published to `docs/SHR_SPEC.md`
- Installation section with OpenClaw and Claude Code setup instructions
- LangChain integration reference with examples
- GitHub Pages blog at sanctuaryprotocol.ai

### Changed

- Author attribution updated from CIMC to Erik Newton across all public-facing docs (per mandatory attribution rule)
- Tool count updated to 46 in all documentation

### Fixed

- GitHub issue #2: Dashboard rate limiting (20–120 req/min sliding window)
- GitHub issue #3: `reputation_export` tier asymmetry
- GitHub issue #4: Dead config values validation
- GitHub issue #6: Version mismatch dynamic resolution

### Security

- Security review findings: all PASS (resolved Critical and High findings before merge)
- SEC-ADDENDUM conditions resolved
- StderrApprovalChannel unused config parameter prefixed with underscore

---

## [0.3.0] - 2026-03-25

### Added

- Principal Policy Framework: govern agent autonomy and delegation across four sovereignty layers
- Bootstrap Escrow and Guarantee tools: secure initial credential exchange
- L2 Context Gating foundations: field-level filtering and obfuscation policies
- Policy templates for enterprise patterns (logging-strict, export-blocked, minimal-context)

---

## [0.2.0] - 2026-03-20

### Added

- Initial L1–L4 tool surface (core 46 tools across four sovereignty layers)
  - **L1 Cognitive Sovereignty:** ED25519 identity, SHR generation, reputation export
  - **L2 Operational Isolation:** state encryption, audit logging, context gating
  - **L3 Selective Disclosure:** cryptographic proofs (Schnorr, range proofs), ZK gates
  - **L4 Verifiable Reputation:** federation handshake, cross-domain trust
- Ed25519 identity management (key generation, recovery, rotation)
- Encrypted state operations (AES-256-GCM)
- Reputation system with tier-based verification (Unverified, Self-Attested, Verified-Degraded, Verified-Full)
- MCP tool schema with 54 tools across all layers
- Comprehensive test suite (484 tests)
- Apache-2.0 license for code, CC-BY-4.0 for spec

---

## Release Versioning

- **0.2.x:** Initial foundation (L1–L4 core, identity, reputation)
- **0.3.x:** Audit, federation, integration (sovereignty audit, SHR spec, handshake, integrations)
- **0.4.x:** Lifecycle, hardening, composition (decommissioning, L2 hardening, gateway export, context gating)
- **0.5.x–0.6.x:** Quickstart, bootstrap, SIEM, framework integrations
- **0.7.x:** Tool name cleanup, Cocoon CLI
- **0.8.x:** EU AI Act compliance, test baseline hardening
- **0.9.x:** Sovereignty Dashboard, one-command wrap, security hardening, deep-audit polish
