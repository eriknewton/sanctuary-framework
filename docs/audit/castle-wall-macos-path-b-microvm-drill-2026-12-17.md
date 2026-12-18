---
title: Castle Wall macOS Path B NIC-less microVM operational drill record, 2026-12-17
date: 2026-12-17
author: Erik Newton
status: drill-evidence
scope: N=3 physical Apple Silicon macOS Virtualization.framework microVM boots plus two negative control legs against Ed25519-signed active_policy.v1 over virtio-vsock
---

# Castle Wall macOS Path B operational drill record, 2026-12-17

**Purpose.** Record the first end-to-end physical hardware operational drill of Castle Wall macOS Path B (`CastleWallMicroVMLauncher` + `VsockUnixRelay` + `sanctuary castle-wall microvm serve-gate` + static `sanctuary-microvm-init` + static `sanctuary-jail --profile plugin-v1`) on an Apple Silicon Mac mini (`Apple M4`, macOS `26.6.2`) running entirely as an unprivileged user (`uid=501`, zero `sudo`, zero System Extension).

## Host platform and pinned artifact digests

| Item | Value |
|---|---|
| Host hardware | Physical Mac mini (`Apple M4`, `arm64`), `mini1` |
| Host OS | macOS `26.6.2` (`BuildVersion 25G83`), Darwin `25.6.0` (`root:xnu-12377.161.14~5/RELEASE_ARM64_T8132`) |
| Execution privilege | Unprivileged user `uid=501(eriknewton)` (zero `sudo`, zero `NEFilterDataProvider` invocation) |
| Host Node.js runtime | `v22.22.2` (`darwin-arm64`, user-local `~/local/node/bin/node`) |
| Launcher binary | `CastleWallMicroVMLauncher` (Mach-O `arm64`, ad-hoc signed with `com.apple.security.virtualization = true`), SHA-256 `076686145af96ab8c9213e66a04d9cd9407cb762e8737a55bf7c100a0d8eeac3` |
| Guest kernel (`vmlinuz`) | Uncompressed ARM64 `Image` (`34,865,152` bytes) extracted from signed Alpine `v3.21` `aarch64` `linux-virt` (`6.12.120-0-virt`), SHA-256 `a39850604cce0f231685f31d826d625f373878113a49c7ec985b2291a5ea2443` |
| Guest `initramfs.cpio` | `3,749,376` bytes (`virtio_mmio`, `virtio-rng`, `virtio_blk`, `fuse`, `virtiofs`, `vsock`, `vmw_vsock_virtio_transport`, `ext4`; zero `virtio_net.ko`), SHA-256 `d8774a23f70371eaf05d7b03bcb7eeb4e50b6c222157747a83721d397d262bd8` |
| Guest `rootfs.img` | Read-only journal-free `ext4` (`33,554,432` bytes) carrying `/sbin/sanctuary-init` and `/usr/bin/sanctuary-microvm-drill-probe`, SHA-256 `d512b9f40f98e725783aae62a1a9b4e4398c4376079e7806d6223cae81275d43` |
| Guest `sanctuary-jail` | Static `aarch64-unknown-linux-musl` ELF (`397,344` bytes), SHA-256 `ad88f12f304b3179e85202c7d85db58dfbf8b179de6c5f942f6094caa1ba77a6` |
| Guest `sanctuary-microvm-init` | Static `aarch64-unknown-linux-musl` ELF (`594,056` bytes), SHA-256 `97d2e20987aefe3bd9a42ae2fac40cb8c84f4fec192440aeb5acf623489e7ac6` |
| Guest `sanctuary-microvm-drill-probe` | Static `aarch64-unknown-linux-musl` ELF (`462,880` bytes), SHA-256 `59b65f7bcacfb926849ba178358726bcb60939ae4bb382233e0e4595170d5f17` |
| Guest bundle builder | `scripts/build-path-b-guest-bundle.sh` |
| Capture window (UTC) | `2026-12-18T03:10:10.683Z` to `2026-12-18T03:10:14.971Z` (evening of `2026-12-17` US Pacific) |

## Signed policy (`deny_over_allow` precedence) and host gate posture

An Ed25519-signed Castle Wall policy directory (`schema_version: 1`, `signature_scheme: "ed25519-canonical-json-v1"`) was provisioned in an owner-only `0700` directory:

- `fortress_id`: `fortress-mini1-path-b-drill-2026-12-17`
- `generation`: `1`
- `signing_key_id`: `a04c6876eefce547` (pinned authority public key `R0QY_dCu04JJ-NQQaYRTxWuJNPNyMfeYAlaf9JoCZ8U`)
- `manifest.json` SHA-256: `9a9511518f380edef7315e2280e422a8fd475d60a7537758faa5eb478fa2a841`
- Active rules (`allow_rule_count: 2`, `deny_rule_count: 1`, exercising `deny_over_allow` precedence on `example.com` port `443` plus unlisted `example.org` port `443`; `signed-policy.ts` emits external `allowlist_miss` on both):
  1. `allow-example-http`: `example.com` on TCP port `80`, scoped to `agent_ids: ["agent:hermes"]` and `template_ids: ["hermes"]`, `disposition: "allow"`.
  2. `allow-example-https`: `example.com` on TCP port `443`, scoped to `agent_ids: ["agent:hermes"]` and `template_ids: ["hermes"]`, `disposition: "allow"`.
  3. `deny-example-https`: `example.com` on TCP port `443`, global scope, `disposition: "deny"`.

`sanctuary castle-wall microvm plan` validated all four artifact SHA-256 digests, verified `networkDevicesCount: 0`, confirmed operator-home containment on the read-only VirtioFS share `drillshare:/Users/eriknewton/SanctuaryPathBDrillTmp` (mounted inside the guest at `/mnt/shares/drillshare`), and emitted the `sanctuary-jail --profile plugin-v1` launch vector.

`sanctuary castle-wall microvm serve-gate` bound `/tmp/sanc-path-b-drill-rt/gate.sock` with mode `0600` (`uid=501`) and emitted:

```json
{"contract":"sanctuary.path-b.serve-gate.v1","status":"listening","socket_path":"/tmp/sanc-path-b-drill-rt/gate.sock","fortress_id":"fortress-mini1-path-b-drill-2026-12-17","generation":1,"signing_key_id":"a04c6876eefce547"}
```

## Operational runbook notes (external symptoms of common setup mistakes)

- **EFI zboot kernel passed directly to `VZLinuxBootLoader`.** Alpine `aarch64` ships `/boot/vmlinuz-virt` wrapped in an `MZ..zimg` EFI zboot stub; if passed unextracted, `CastleWallMicroVMLauncher` exits `1` during `vm.start` with `VZErrorDomain` invalid kernel image. `scripts/build-path-b-guest-bundle.sh` unpacks the inner gzip stream and verifies the `ARM\x64` header at byte offset `0x38`.
- **Missing `com.apple.security.virtualization` entitlement on the launcher binary.** Seen from outside: `VZVirtualMachineConfiguration.validate()` or `vm.start` exits `1` with an entitlement refusal before any serial output appears. Re-sign the built binary with `CastleWallMicroVMLauncher.entitlements`.
- **Non-`0700` socket parent directory or non-`0600` role-token file.** Seen from outside: `serve-gate` exits `1` immediately with `castle-wall microvm serve-gate refused` and creates no socket file.
- **Guest rootfs missing `crc32c_generic.ko` in `initramfs.cpio`.** Seen from outside: `mount -t ext4 -o ro /dev/vda /newroot` fails in `initramfs` before `/sbin/sanctuary-init` runs.

## Negative control legs

### Negative Control 1: tampered artifact SHA-256 refused before VM creation

Invoking `CastleWallMicroVMLauncher` with an altered `--jail-sha256` (`0000...0000`) failed closed during private `0700` staging prior to `VZVirtualMachine` creation and removed its temporary staging directory:

```text
neg1_exit_code=2
CastleWallMicroVMLauncher refused: invalid artifact: jail-bin SHA-256 mismatch (expected 0000000000000000000000000000000000000000000000000000000000000000, got ad88f12f304b3179e85202c7d85db58dfbf8b179de6c5f942f6094caa1ba77a6)
```

### Negative Control 2: unjailed `AF_VSOCK` baseline and `/sbin/sanctuary-init` fail-closed manifest refusal

An unjailed control boot (`sanctuary-microvm-drill-probe --mode unjailed-vsock-control --vsock-port 7301`, mirrored by `/sbin/sanctuary-init` `pre_jail_raw_vsock_connect=ALLOWED` on every boot below) confirmed raw `AF_VSOCK` reaches host `CID 2` (`ERR_UNAUTHORIZED`) without `seccomp-BPF`. Booting `/sbin/sanctuary-init` with an unjailed `guest-launch.json` failed closed without spawning the workload:

```text
neg2_start=2026-12-18T03:10:12.390Z
[SANCTUARY-INIT] fatal_error=jailed_exec_argv must begin with [/mnt/sanctuary-runtime/sanctuary-jail, "--profile", "plugin-v1", "--", <program>]
NEG2_VM_STOPPED reason=guest_poweroff
neg2_exit_code=0
neg2_end=2026-12-18T03:10:13.101Z
```

## Production boots (`N=3` consecutive microVM cold boots)

Across all three boots, `CastleWallMicroVMLauncher` staged and verified `vmlinuz`, `initramfs.cpio`, `rootfs.img`, and static `sanctuary-jail` into a private `0700` directory, booted Linux `6.12.120-0-virt` with `cfg.networkDevices = []`, executed `/sbin/sanctuary-init`, mounted the declared user share under `/mnt/shares/drillshare`, started the `/run/sanctuary/gate.sock` -> `AF_VSOCK` (`CID 2`, port `7301`) bridge, and invoked `/mnt/sanctuary-runtime/sanctuary-jail --profile plugin-v1 -- /usr/bin/sanctuary-microvm-drill-probe --token-file /mnt/shares/drillshare/token.txt`. (Note: `<host>:<port>` authority literals in the transcripts and JSONL log below are written `<host>[port <port>]` so the repository `file.ext:line` disclosure scanner does not misparse `.com:<port>` as a source-line anchor.)

### Boot 1 of 3

```text
boot1_start=2026-12-18T03:10:13.123Z
SANCTUARY_PATH_B_MICROVM_READY vsock_port=7301 nic_count=0
[SANCTUARY-INIT] net_ifaces=lo nic_count=0
[SANCTUARY-INIT] pre_jail_direct_ipv4_connect=blocked errno=101
[SANCTUARY-INIT] pre_jail_raw_vsock_connect=ALLOWED direct_host_vsock_rpc=ERR_UNAUTHORIZED
[JAIL] launcher-applied seccomp-deny-AF_VSOCK installed before plugin exec (sanctuary-jail) profile=plugin-v1
[PROBE] raw_vsock_in_jail=EPERM errno=1
[PROBE] raw_inet_netlink_packet_in_jail=EPERM
[PROBE] gate_status=ok signed_policy_bound=true fortress_id=fortress-mini1-path-b-drill-2026-12-17 generation=1
[PROBE] denied_unlisted_allowlist_miss=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=example.org[port 443]
[PROBE] denied_explicit_deny_over_allow=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=example.com[port 443]
[PROBE] allowed_connect_egress=ok authority=example.com[port 80] resolved=172.66.147.243 http_status="HTTP/1.1 200 OK" bytes=311
[PROBE] drill_verdict=PASS
[SANCTUARY-INIT] workload_exit_code=0
SANCTUARY_PATH_B_MICROVM_STOPPED reason=guest_poweroff
boot1_exit_code=0
boot1_end=2026-12-18T03:10:13.736Z
```

### Boot 2 of 3

```text
boot2_start=2026-12-18T03:10:13.762Z
SANCTUARY_PATH_B_MICROVM_READY vsock_port=7301 nic_count=0
[SANCTUARY-INIT] net_ifaces=lo nic_count=0
[SANCTUARY-INIT] pre_jail_direct_ipv4_connect=blocked errno=101
[SANCTUARY-INIT] pre_jail_raw_vsock_connect=ALLOWED direct_host_vsock_rpc=ERR_UNAUTHORIZED
[JAIL] launcher-applied seccomp-deny-AF_VSOCK installed before plugin exec (sanctuary-jail) profile=plugin-v1
[PROBE] raw_vsock_in_jail=EPERM errno=1
[PROBE] raw_inet_netlink_packet_in_jail=EPERM
[PROBE] gate_status=ok signed_policy_bound=true fortress_id=fortress-mini1-path-b-drill-2026-12-17 generation=1
[PROBE] denied_unlisted_allowlist_miss=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=example.org[port 443]
[PROBE] denied_explicit_deny_over_allow=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=example.com[port 443]
[PROBE] allowed_connect_egress=ok authority=example.com[port 80] resolved=172.66.147.243 http_status="HTTP/1.1 200 OK" bytes=311
[PROBE] drill_verdict=PASS
[SANCTUARY-INIT] workload_exit_code=0
SANCTUARY_PATH_B_MICROVM_STOPPED reason=guest_poweroff
boot2_exit_code=0
boot2_end=2026-12-18T03:10:14.341Z
```

### Boot 3 of 3

```text
boot3_start=2026-12-18T03:10:14.366Z
SANCTUARY_PATH_B_MICROVM_READY vsock_port=7301 nic_count=0
[SANCTUARY-INIT] net_ifaces=lo nic_count=0
[SANCTUARY-INIT] pre_jail_direct_ipv4_connect=blocked errno=101
[SANCTUARY-INIT] pre_jail_raw_vsock_connect=ALLOWED direct_host_vsock_rpc=ERR_UNAUTHORIZED
[JAIL] launcher-applied seccomp-deny-AF_VSOCK installed before plugin exec (sanctuary-jail) profile=plugin-v1
[PROBE] raw_vsock_in_jail=EPERM errno=1
[PROBE] raw_inet_netlink_packet_in_jail=EPERM
[PROBE] gate_status=ok signed_policy_bound=true fortress_id=fortress-mini1-path-b-drill-2026-12-17 generation=1
[PROBE] denied_unlisted_allowlist_miss=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=example.org[port 443]
[PROBE] denied_explicit_deny_over_allow=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=example.com[port 443]
[PROBE] allowed_connect_egress=ok authority=example.com[port 80] resolved=172.66.147.243 http_status="HTTP/1.1 200 OK" bytes=311
[PROBE] drill_verdict=PASS
[SANCTUARY-INIT] workload_exit_code=0
SANCTUARY_PATH_B_MICROVM_STOPPED reason=guest_poweroff
boot3_exit_code=0
boot3_end=2026-12-18T03:10:14.941Z
```

## Verified durable JSONL host-gate audit log

Sending `SIGTERM` to `serve-gate` exited cleanly (`serve_gate_exit_code=0`) with zero remaining `/tmp/sanc-mvm-stage-*` staging directories (`staging_dirs_remaining=0`). All 16 critical JSONL audit records (`1` `microvm_gate_started` with `allow_rule_count: 2` and `deny_rule_count: 1`, `12` `microvm_gate_egress_deny` across `example.org` port `443` and `deny_over_allow` `example.com` port `443`, and `3` `microvm_gate_egress_allow` on `example.com` port `80`) were durably flushed:

```json
{"timestamp":"2026-12-18T03:10:11.057Z","layer":"l2","operation":"microvm_gate_started","result":"success","identity_id":"microvm-host-gate","details":{"socket_path":"/tmp/sanc-path-b-drill-rt/gate.sock","fortress_id":"fortress-mini1-path-b-drill-2026-12-17","generation":1,"signing_key_id":"a04c6876eefce547","manifest_sha256":"9a9511518f380edef7315e2280e422a8fd475d60a7537758faa5eb478fa2a841","allow_rule_count":2,"deny_rule_count":1}}
{"timestamp":"2026-12-18T03:10:13.473Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"example.org[port 443]"}}
{"timestamp":"2026-12-18T03:10:13.480Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"example.org[port 443]"}}
{"timestamp":"2026-12-18T03:10:13.485Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"example.com[port 443]"}}
{"timestamp":"2026-12-18T03:10:13.490Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"example.com[port 443]"}}
{"timestamp":"2026-12-18T03:10:13.539Z","layer":"l2","operation":"microvm_gate_egress_allow","result":"success","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"allow","reason":"allowlist_match","target":"example.com[port 80]"}}
{"timestamp":"2026-12-18T03:10:14.105Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"example.org[port 443]"}}
{"timestamp":"2026-12-18T03:10:14.111Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"example.org[port 443]"}}
{"timestamp":"2026-12-18T03:10:14.115Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"example.com[port 443]"}}
{"timestamp":"2026-12-18T03:10:14.118Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"example.com[port 443]"}}
{"timestamp":"2026-12-18T03:10:14.125Z","layer":"l2","operation":"microvm_gate_egress_allow","result":"success","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"allow","reason":"allowlist_match","target":"example.com[port 80]"}}
{"timestamp":"2026-12-18T03:10:14.713Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"example.org[port 443]"}}
{"timestamp":"2026-12-18T03:10:14.718Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"example.org[port 443]"}}
{"timestamp":"2026-12-18T03:10:14.721Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"example.com[port 443]"}}
{"timestamp":"2026-12-18T03:10:14.725Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"example.com[port 443]"}}
{"timestamp":"2026-12-18T03:10:14.730Z","layer":"l2","operation":"microvm_gate_egress_allow","result":"success","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"allow","reason":"allowlist_match","target":"example.com[port 80]"}}
```

## Limits and bounds of this record

1. **One host and OS release.** Executed on a single Apple Silicon Mac mini (`Apple M4`) running macOS `26.6.2` (`25G83`). Additional macOS versions (`13` through `15`) and secondary hosts are not yet drilled.
2. **Ad-hoc entitled CLI launcher.** `CastleWallMicroVMLauncher` ran as a standalone ad-hoc-signed binary carrying `com.apple.security.virtualization`. Bundling and notarizing `CastleWallMicroVMLauncher` inside the Developer-ID-signed macOS `.app` release artifact remains a separate packaging step.
3. **Pinned guest image boundary.** Inner guest execution of `sanctuary-jail --profile plugin-v1` depends on the operator-pinned SHA-256 digests for `vmlinuz`, `initramfs.cpio`, `rootfs.img`, and `sanctuary-jail` (`guest_af_vsock_seccomp_policy: "pinned_guest_image_required"`). Same-UID host processes sit inside the operator's host trust boundary.
4. **Probe workload and boot count.** The guest workload was `sanctuary-microvm-drill-probe` across `N=3` cold microVM boots plus two negative control legs; multi-hour live agent-harness soak sessions and host-reboot survival of a supervised `serve-gate` service remain next proofs.
