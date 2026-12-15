# Castle Wall macOS Path B: NIC-less MicroVM + `virtio-vsock` Containment (`1.9.x`)

## Assurance bound

Path B is **built and software-test-proven** in `1.9.x` (`castle-wall-macos/Sources/CastleWallMicroVM`, `server/src/castle-wall/microvm`, `sanctuary castle-wall microvm`). No captured multi-boot operational drill on a signed macOS host is recorded in [`ASSURANCE_MATRIX.md`](../ASSURANCE_MATRIX.md) yet (`operational_drill_recorded: false`), so Sanctuary's public macOS egress enforcement proof continues to rest on Path A (`Sanctuary-CastleWall.app` System Extension) until the Path B operational drill lands under `docs/audit/`.

---

## Why Path B exists alongside Path A

Path A (`docs/castle-wall-macos-install.md`) enforces per-UID egress filtering on host-native macOS processes using a Developer-ID-signed Network Extension, `sudo` boot service installation, interactive System Settings consent, and a dedicated macOS user account (`UID >= 500`).

Path B targets daily-driver macOS workloads that run Linux-compatible agent harnesses and tools (Node.js, Python, Rust, git, MCP servers) without root installation, System Extensions, second macOS user accounts, or host packet-filter interaction with VPNs:

```text
[ macOS Host (Operator UID, Zero sudo, Zero System Extension) ]
   |-- MicrovmHostGateServer (0700 dir / 0600 Unix socket, u32be framed JSON,
   |   constant-time role auth, decideEgressProxyConnect allowlist + SSRF guard,
   |   critical audit sink)
   |-- CastleWallMicroVMLauncher (Apple Virtualization.framework, macOS 13+)
   |   * cfg.networkDevices = [] (physically zero guest NICs)
   |   * VsockUnixRelay (VZVirtioSocketListener -> host 0600 gate socket)
   |   * Scoped VirtioFS mounts (refuses ~, ~/.sanctuary, ~/.ssh, ~/Library, symlinks)
                |
                v  (virtio-vsock CID 2, port 7301; MAX_MICROVM_IPC_FRAME_BYTES = 1 MiB)
[ NIC-less Linux MicroVM Guest ]
   |-- Guest mediator bridge (sole AF_VSOCK client -> /run/sanctuary/gate.sock)
   +-- Untrusted agent / plugins under `/sbin/sanctuary-jail --profile plugin-v1`
       (`seccomp-deny-AF_VSOCK`: AF_VSOCK, AF_NETLINK, AF_PACKET -> EPERM; AF_UNIX intact)
```

---

## Key security properties (software-tested)

1. **Hardware NIC absence (`networkDevices = []`).** `MicroVMConfigBuilder` attaches zero `VZNetworkDeviceConfiguration` instances and asserts `cfg.networkDevices.isEmpty` prior to `VZVirtualMachineConfiguration.validate()`. Direct off-box IP connections inside the guest fail at the Linux kernel (`ENETUNREACH`).
2. **Inner guest `seccomp-deny-AF_VSOCK` isolation.** To prevent untrusted plugins or sub-processes inside the Linux guest from bypassing guest-side mediation or probing raw host `AF_VSOCK` ports (the escape class documented in `ASSURANCE_MATRIX.md` row 32), `buildGuestConfinementSpec` wraps guest agent execution in Sanctuary's static `sanctuary-jail --profile plugin-v1` (`castle-wall-daemon/src/jail.rs`), blocking `AF_VSOCK` (`40`), `AF_NETLINK` (`16`), and `AF_PACKET` (`17`) while preserving `AF_UNIX` to `/run/sanctuary/gate.sock`.
3. **`O_NOFOLLOW` + pinned SHA-256 boot artifacts and VirtioFS boundaries.** Both `CastleWallMicroVM` (Swift) and `guest-confinement.ts` (TypeScript) open `vmlinuz`, `initramfs`, `rootfs.img`, and `sanctuary-jail` with `O_RDONLY | O_NOFOLLOW`, verify SHA-256 digests on the opened descriptor, and reject VirtioFS mounts targeting `/`, system trees, the operator home root, `~/.sanctuary`, `~/.ssh`, `~/Library`, or symlinks.
4. **Shared `u32be` framed JSON wire contract.** `server/src/castle-wall/microvm/framing.ts` implements the 4-byte big-endian length-prefixed JSON protocol (`MAX_MICROVM_IPC_FRAME_BYTES = 1_048_576` checked on the 4-byte header before body allocation), constant-time per-role bearer authentication (`owner`, `connector_write_only`, `harness`), and fail-closed `decideEgressProxyConnect` + critical audit verification.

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
