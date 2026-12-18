# Castle Wall macOS Path B: NIC-less MicroVM + `virtio-vsock` Containment (`1.9.x`)

## Assurance bound

Path B's host launcher (`CastleWallMicroVMLauncher`), `virtio-vsock` Unix-socket relay (`VsockUnixRelay`), Ed25519-signed-policy host gate (`sanctuary castle-wall microvm serve-gate`, supporting `status`, `check_egress`, and bidirectional `connect_egress` TCP stream tunnels), static `aarch64` guest PID 1 (`sanctuary-microvm-init`), and static `sanctuary-jail --profile plugin-v1` inner confinement are **drilled on Apple Silicon hardware (`proven` within row bounds)** in [`ASSURANCE_MATRIX.md`](../ASSURANCE_MATRIX.md) ([2026-12-17 operational drill](audit/castle-wall-macos-path-b-microvm-drill-2026-12-17.md), `operational_drill_recorded: true`).

Current bounds on that proof:
- Drilled `N=3` cold boots plus two negative control legs (tampered artifact SHA-256 pre-boot refusal, and unjailed raw-`AF_VSOCK` reachability baseline) as an unprivileged operator (`uid=501`, zero `sudo`, zero System Extension) on one physical Apple Silicon M4 host running macOS `26.6.2` (`25G83`) with a SHA-256-pinned Alpine `v3.21` `linux-virt` `6.12.120-0-virt` `arm64` guest bundle built via [`scripts/build-path-b-guest-bundle.sh`](../scripts/build-path-b-guest-bundle.sh).
- `CastleWallMicroVMLauncher` ran as an ad-hoc-entitled CLI executable (`com.apple.security.virtualization`); Developer-ID `.app` bundling and notarization of `CastleWallMicroVMLauncher`, multi-hour live agent-harness soak sessions, secondary macOS versions (`13` through `15`), and host-reboot service drills remain next proofs. Host-native macOS processes outside the microVM continue to be governed by Path A (`Sanctuary-CastleWall.app` Network Extension).

---

## Why Path B exists alongside Path A

Path A (`docs/castle-wall-macos-install.md`) enforces per-UID egress filtering on host-native macOS processes using a Developer-ID-signed Network Extension, `sudo` boot service installation, interactive System Settings consent, and a dedicated macOS user account (`UID >= 500`).

Path B targets daily-driver macOS workloads that run Linux-compatible agent harnesses and tools (Node.js, Python, Rust, git, MCP servers) without root installation, System Extensions, second macOS user accounts, or host packet-filter interaction with VPNs:

```text
[ macOS Host (Operator UID, Zero sudo, Zero System Extension) ]
   |-- MicrovmHostGateServer (0700 parent + verified ancestors / 0600 Unix socket,
   |   u32be framed JSON, length-hiding constant-time distinct role auth,
   |   bounded per-socket concurrency/deadlines/backpressure,
   |   Ed25519-signed policy allow/deny + SSRF IP pinning, check_egress + connect_egress,
   |   mandatory durable JSONL critical auditSink)
   |-- CastleWallMicroVMLauncher (Apple Virtualization.framework, macOS 13+)
   |   * Private 0700 staging dir: copies & verifies SHA-256 on vmlinuz, initramfs,
   |     rootfs.img, and static sanctuary-jail (O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
   |   * cfg.networkDevices = [] (physically zero guest NICs)
   |   * Virtio serial console (hvc0 -> host stdout) + VMExitDelegate clean teardown
   |   * VsockUnixRelay (VZVirtioSocketListener -> host 0600 gate socket, getpeereid
   |     peer UID check, coordinated half-close teardown)
   |   * VirtioFS mounts: reserved read-only `sanctuary_runtime` (delivering
   |     sanctuary-jail + guest-launch.json) + operator-home-contained project shares
                |
                v  (virtio-vsock CID 2, port 7301; MAX_MICROVM_IPC_FRAME_BYTES = 1 MiB)
[ NIC-less Linux MicroVM Guest (SHA-256-pinned kernel / initramfs / rootfs) ]
   |-- Static `/sbin/sanctuary-init` (`sanctuary-microvm-init`) verifies `lo`-only
   |   `/sys/class/net` (`nic_count=0`) and kernel `ENETUNREACH` on direct IPv4,
   |   mounts `sanctuary_runtime` + operator VirtioFS shares, binds the unjailed
   |   `/run/sanctuary/gate.sock` -> `AF_VSOCK` stream bridge, and invokes:
   +-- `/mnt/sanctuary-runtime/sanctuary-jail --profile plugin-v1 -- <agent-cmd...>`
       (`AF_VSOCK`, `AF_INET`, `AF_INET6`, `AF_NETLINK`, `AF_PACKET` -> `EPERM`;
        `AF_UNIX` to `/run/sanctuary/gate.sock` remains intact)
```

---

## Key security properties and trust boundary

1. **Hardware NIC absence (`networkDevices = []`).** `MicroVMConfigBuilder.prepareStagedRuntime` attaches zero `VZNetworkDeviceConfiguration` instances and asserts `cfg.networkDevices.isEmpty` prior to `VZVirtualMachineConfiguration.validate()`. Inside the guest, `/sbin/sanctuary-init` enumerates `/sys/class/net`, refuses to launch the workload if any interface other than `lo` exists, and witnesses kernel `ENETUNREACH` on a pre-jail direct IPv4 `connect()` probe.
2. **Cross-UID-isolated `0700` SHA-256 staging (`O_NOFOLLOW | O_NONBLOCK`).** Both `guest-confinement.ts` (TypeScript planner) and `MicroVMConfigBuilder.stageAndVerifyArtifact` (Swift launcher) open `vmlinuz`, `initramfs`, `rootfs.img`, and `sanctuary-jail` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (failing closed immediately on symlinks or FIFOs). Before constructing `VZVirtualMachineConfiguration`, the Swift launcher copies all four artifacts into `0400`/`0555` files inside a private `0700` `mkdtemp` staging directory while computing `CryptoKit.SHA256` and passes those staged `URL`s to `Virtualization.framework`. Because Apple's `Virtualization.framework` (`VZLinuxBootLoader`, `VZDiskImageStorageDeviceAttachment`, `VZSharedDirectory`) accepts filesystem `URL`s rather than open file descriptors, `0700` staging isolates against other local UIDs and source drift after planning, while same-UID host processes sit inside the host trust boundary (`ASSURANCE_MATRIX.md`).
3. **Guest `seccomp-deny-AF_VSOCK` (`--profile plugin-v1`) delivery and pinned-image boundary.** The Swift launcher stages the verified static `sanctuary-jail` binary and `guest-launch.json` (`jailed_exec_argv`) inside the reserved read-only VirtioFS share `sanctuary_runtime` and sets kernel `commandLine` `init=/sbin/sanctuary-init sanctuary.runtime_tag=sanctuary_runtime`. Static `sanctuary-jail` parses `--profile plugin-v1` fail-closed before `--` and installs the `plugin-v1` seccomp-BPF filter (`castle-wall-daemon/src/jail.rs`), denying `AF_VSOCK`, `AF_INET`, `AF_INET6`, `AF_NETLINK`, and `AF_PACKET` with `EPERM` while preserving `AF_UNIX` to `/run/sanctuary/gate.sock`. Inner guest execution relies on the operator-pinned guest `initramfs`/`rootfs` honoring `/sbin/sanctuary-init` (`guest_af_vsock_seccomp_policy: "pinned_guest_image_required"`).
4. **Strict operator-home VirtioFS containment and ancestor custody.** User VirtioFS shares must resolve via `realpath` strictly underneath the operator's real home directory (rejecting `/`, `/private/*`, `/var/*`, `/tmp/*`, `/Users/other/*`, and `operatorHome` itself, with no `--operator-home` CLI override), case-fold top-level entries to block `~/Library` (`~/library`) and `~/sanctuary-fortress-key-backups` on case-insensitive APFS, reject any dot-prefixed directory segment (`~/.<anything>`, `.git`, `.env`), verify every ancestor up to `operatorHome` is owned by the operator UID and mode `0022`-clean, and re-verify `(st_dev, st_ino)` via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` + `F_GETPATH` before passing the directory `URL` to `VZSharedDirectory`.
5. **Bounded `u32be` framed JSON host gate, Ed25519-signed policy binding, `"connect_egress"` IP-pinned stream tunnels, and `getpeereid`-authenticated relay.** `MicrovmHostGateServer` requires a mandatory critical `auditSink` and distinct `16..512`-byte role tokens (`owner`, `connector_write_only`, `harness`), verifies `0700` parent and sticky/root-or-owner ancestor custody, caps per-connection in-flight requests, request deadlines, and outbound write buffers, and loads authenticated Ed25519-signed operator policies (`MicrovmHostGateServer.fromSignedPolicy`, `loadSignedMicrovmPolicyFromDirectory`, and monotonic-generation `reloadSignedPolicy` over `SIGHUP`) enforcing macOS deny-anywhere-wins (pre-DNS and post-DNS on resolved IP/CIDR targets), local `time_window` bounds, and principal scope isolation. On `"connect_egress"`, after durable critical audit commit, `connect-tunnel.ts` dials the policy-pinned resolved IP directly, rejects pipelined or smuggled pre-handshake trailing bytes fail-closed, returns `{ tunnel: "established" }`, and bridges bidirectional stream bytes with bounded idle and half-close timers.

---

## Deterministic-metadata guest-bundle build and CLI usage

Run the deterministic-metadata guest-bundle build procedure (`vmlinuz`, `initramfs.cpio`, `rootfs.img`, static guest binaries, `bundle-metadata.json`, and `SHA256SUMS`) on a Linux Docker host (normalizing timestamps, `cpio` headers, and `mke2fs` UUID over fetched Alpine `v3.21` packages; pin emitted `SHA256SUMS` per deployment):

```bash
bash scripts/build-path-b-guest-bundle.sh /tmp/sanctuary-path-b-bundle
```

Check host eligibility and socket-directory posture:

```bash
sanctuary castle-wall microvm status --json
```

Validate SHA-256-pinned guest artifacts and generate a verified launch plan:

```bash
sanctuary castle-wall microvm plan \
  --launcher /path/to/CastleWallMicroVMLauncher \
  --host-socket ~/.sanctuary/run/microvm-gate.sock \
  --kernel /path/to/vmlinuz --kernel-sha256 <64-hex> \
  --initramfs /path/to/initramfs.cpio --initramfs-sha256 <64-hex> \
  --rootfs /path/to/rootfs.img --rootfs-sha256 <64-hex> \
  --jail-bin /path/to/sanctuary-jail --jail-sha256 <64-hex> \
  --ro-share workspace:/Users/operator/Projects/my-app \
  --json -- /usr/bin/node /mnt/shares/workspace/agent.js
```

Run the production host gate bound to an Ed25519-signed Castle Wall policy directory (with owner-only `0600` role-token and durable JSONL audit files, and `SIGHUP` monotonic-generation hot reload):

```bash
sanctuary castle-wall microvm serve-gate \
  --host-socket ~/.sanctuary/run/microvm-gate.sock \
  --allowlist-dir ~/.sanctuary/policy/egress \
  --pinned-pubkey <pinned-ed25519-pubkey-b64url> \
  --expected-fortress-id <fortress-id> \
  --tokens-file ~/.sanctuary/run/microvm-role-tokens.json \
  --audit-file ~/.sanctuary/run/microvm-gate-audit.jsonl \
  --agent-id agent:hermes --agent-template hermes --json
```
