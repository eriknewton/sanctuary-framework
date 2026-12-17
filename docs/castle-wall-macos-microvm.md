# Castle Wall macOS Path B: NIC-less MicroVM + `virtio-vsock` Containment (`1.9.x`)

## Assurance bound

Path B's host launcher, `virtio-vsock` Unix-socket relay, length-prefixed JSON host gate, and launch-plan validator are **built and software-test-proven** in `1.9.x` (`castle-wall-macos/Sources/CastleWallMicroVM`, `server/src/castle-wall/microvm`, `sanctuary castle-wall microvm`). No captured multi-boot operational drill on a signed macOS host with a pinned guest Linux image is recorded in [`ASSURANCE_MATRIX.md`](../ASSURANCE_MATRIX.md) yet (`operational_drill_recorded: false`), so Sanctuary's public macOS egress enforcement proof continues to rest on Path A (`Sanctuary-CastleWall.app` System Extension) until the Path B operational drill lands under `docs/audit/`.

---

## Why Path B exists alongside Path A

Path A (`docs/castle-wall-macos-install.md`) enforces per-UID egress filtering on host-native macOS processes using a Developer-ID-signed Network Extension, `sudo` boot service installation, interactive System Settings consent, and a dedicated macOS user account (`UID >= 500`).

Path B targets daily-driver macOS workloads that run Linux-compatible agent harnesses and tools (Node.js, Python, Rust, git, MCP servers) without root installation, System Extensions, second macOS user accounts, or host packet-filter interaction with VPNs:

```text
[ macOS Host (Operator UID, Zero sudo, Zero System Extension) ]
   |-- MicrovmHostGateServer (0700 parent + verified ancestors / 0600 Unix socket,
   |   u32be framed JSON, length-hiding constant-time distinct role auth,
   |   bounded per-socket concurrency/deadlines/backpressure,
   |   decideEgressProxyConnect allowlist + SSRF guard, mandatory critical auditSink)
   |-- CastleWallMicroVMLauncher (Apple Virtualization.framework, macOS 13+)
   |   * Private 0700 staging dir: copies & verifies SHA-256 on vmlinuz, initramfs,
   |     rootfs.img, and static sanctuary-jail (O_RDONLY | O_NOFOLLOW | O_NONBLOCK)
   |   * cfg.networkDevices = [] (physically zero guest NICs)
   |   * VsockUnixRelay (VZVirtioSocketListener -> host 0600 gate socket, getpeereid
   |     peer UID check, coordinated half-close teardown)
   |   * VirtioFS mounts: reserved read-only `sanctuary_runtime` (delivering
   |     sanctuary-jail + guest-launch.json) + operator-home-contained project shares
                |
                v  (virtio-vsock CID 2, port 7301; MAX_MICROVM_IPC_FRAME_BYTES = 1 MiB)
[ NIC-less Linux MicroVM Guest (SHA-256-pinned kernel / initramfs / rootfs) ]
   |-- Pinned guest `/sbin/sanctuary-init` mounts `sanctuary_runtime`, starts the
   |   guest mediator bridge (AF_VSOCK -> /run/sanctuary/gate.sock), and invokes:
   +-- `/mnt/sanctuary-runtime/sanctuary-jail --profile plugin-v1 -- <agent-cmd...>`
       (when honored by the pinned guest init: AF_VSOCK, AF_NETLINK, AF_PACKET -> EPERM)
```

---

## Key security properties and trust boundary (software-tested)

1. **Hardware NIC absence (`networkDevices = []`).** `MicroVMConfigBuilder.prepareStagedRuntime` attaches zero `VZNetworkDeviceConfiguration` instances and asserts `cfg.networkDevices.isEmpty` prior to `VZVirtualMachineConfiguration.validate()`. Direct off-box IP connections inside the guest have no virtual NIC in the Linux kernel (`ENETUNREACH`).
2. **Cross-UID-isolated `0700` SHA-256 staging (`O_NOFOLLOW | O_NONBLOCK`).** Both `guest-confinement.ts` (TypeScript planner) and `MicroVMConfigBuilder.stageAndVerifyArtifact` (Swift launcher) open `vmlinuz`, `initramfs`, `rootfs.img`, and `sanctuary-jail` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (failing closed immediately on symlinks or FIFOs). Before constructing `VZVirtualMachineConfiguration`, the Swift launcher copies all four artifacts into `0400`/`0555` files inside a private `0700` `mkdtemp` staging directory while computing `CryptoKit.SHA256` and passes those staged `URL`s to `Virtualization.framework`. Because Apple's `Virtualization.framework` (`VZLinuxBootLoader`, `VZDiskImageStorageDeviceAttachment`, `VZSharedDirectory`) accepts filesystem `URL`s rather than open file descriptors, `0700` staging isolates against other local UIDs and source drift after planning, while same-UID host processes sit inside the host trust boundary (`ASSURANCE_MATRIX.md`).
3. **Guest `seccomp-deny-AF_VSOCK` delivery and pinned-image boundary.** The Swift launcher stages the verified static `sanctuary-jail` binary and `guest-launch.json` (`jailed_exec_argv`) inside the reserved read-only VirtioFS share `sanctuary_runtime` and sets kernel `commandLine` `init=/sbin/sanctuary-init sanctuary.runtime_tag=sanctuary_runtime`. Inner guest execution of `sanctuary-jail --profile plugin-v1` (`castle-wall-daemon/src/jail.rs`, blocking `AF_VSOCK`, `AF_NETLINK`, and `AF_PACKET` while keeping `AF_UNIX` intact) relies on the operator-pinned guest `initramfs`/`rootfs` honoring `/sbin/sanctuary-init`; the host gate does not claim unverified runtime attestation of guest seccomp state (`guest_af_vsock_seccomp_policy: "pinned_guest_image_required"`).
4. **Strict operator-home VirtioFS containment and ancestor custody.** User VirtioFS shares must resolve via `realpath` strictly underneath the operator's real home directory (rejecting `/`, `/private/*`, `/var/*`, `/tmp/*`, `/Users/other/*`, and `operatorHome` itself, with no `--operator-home` CLI override), case-fold top-level entries to block `~/Library` (`~/library`) and `~/sanctuary-fortress-key-backups` on case-insensitive APFS, reject any dot-prefixed directory segment (`~/.<anything>`, `.git`, `.env`), verify every ancestor up to `operatorHome` is owned by the operator UID and mode `0022`-clean, and re-verify `(st_dev, st_ino)` via `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` + `F_GETPATH` before passing the directory `URL` to `VZSharedDirectory`.
5. **Bounded `u32be` framed JSON host gate, Ed25519-signed policy binding, and `getpeereid`-authenticated relay.** `MicrovmHostGateServer` requires a mandatory critical `auditSink` and distinct `16..512`-byte role tokens (`owner`, `connector_write_only`, `harness`), verifies `0700` parent and sticky/root-or-owner ancestor custody, caps per-connection in-flight requests, request deadlines, and outbound write buffers, and supports authenticated Ed25519-signed operator-policy loading (`MicrovmHostGateServer.fromSignedPolicy`, `loadSignedMicrovmPolicyFromDirectory`, and monotonic generation `reloadSignedPolicy` over `SIGHUP`) enforcing macOS deny-anywhere-wins (both pre-DNS and post-DNS on resolved IP/CIDR targets), local `time_window` bounds, and principal scope isolation. `VsockUnixRelay` authenticates the connected host socket peer UID via `getpeereid` and tears down both directions on host close so silent guests cannot exhaust relay slots.

---

## CLI verification and launch-plan generation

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
  --json -- /usr/bin/node /workspace/agent.js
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
