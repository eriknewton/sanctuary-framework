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
| Launcher binary | `CastleWallMicroVMLauncher` (Mach-O `arm64`, ad-hoc signed with `com.apple.security.virtualization = true`), SHA-256 `1b7117edd3bd5a8350e298a799bd099d025d4164fcfb0622e06f2765d3b92dae` |
| Guest kernel (`vmlinuz`) | Uncompressed ARM64 `Image` (`34,865,152` bytes) extracted from signed Alpine `v3.21` `aarch64` `linux-virt` (`6.12.120-0-virt`), SHA-256 `a39850604cce0f231685f31d826d625f373878113a49c7ec985b2291a5ea2443` |
| Guest `initramfs.cpio` | `3,749,376` bytes (`virtio_mmio`, `virtio-rng`, `virtio_blk`, `fuse`, `virtiofs`, `vsock`, `vmw_vsock_virtio_transport`, `ext4`; zero `virtio_net.ko`), SHA-256 `47ece3ea02722361342ca0e23d2604d495fab505e3023a2c93795f6c9ea57114` |
| Guest `rootfs.img` | Read-only journal-free `ext4` (`33,554,432` bytes) carrying `/sbin/sanctuary-init` and `/usr/bin/sanctuary-microvm-drill-probe`, SHA-256 `a6b7e102b72d28ee9799f707424832707c2ecdf53c689183c3efad0fdbd192ec` |
| Guest `sanctuary-jail` | Static `aarch64-unknown-linux-musl` ELF (`397,344` bytes), SHA-256 `ad88f12f304b3179e85202c7d85db58dfbf8b179de6c5f942f6094caa1ba77a6` |
| Guest `sanctuary-microvm-init` | Static `aarch64-unknown-linux-musl` ELF (`594,056` bytes), SHA-256 `e4c30f585a97800da1258c168cc7ac2e2fc410c09ae0bd5f2432ab2654118299` |
| Guest `sanctuary-microvm-drill-probe` | Static `aarch64-unknown-linux-musl` ELF (`462,880` bytes), SHA-256 `7048558abc2aefbcb8901eef61deff5ca7165f948f7871a99f6e4cad8aac7498` |
| Guest bundle builder | `scripts/build-path-b-guest-bundle.sh` |
| Capture window (UTC) | `2026-12-18T01:05:15Z` to `2026-12-18T01:05:20Z` (evening of `2026-12-17` US Pacific) |

## Signed policy and host gate posture

An Ed25519-signed Castle Wall policy directory (`schema_version: 1`, `signature_scheme: "ed25519-canonical-json-v1"`) was provisioned in an owner-only `0700` directory:

- `fortress_id`: `fortress-mini1-path-b-drill-2026-12-17`
- `generation`: `1`
- `signing_key_id`: `4e6b718c675d8b9f` (pinned authority public key `uCRjxuLAcLme0VHdhT0HA4f9qY6yszp7mUL47Op2zgI`)
- `manifest.json` SHA-256: `90ac332bf52581521ba726fc091c13619070776284a832b6f4e659011912878e`
- Active rules:
  1. `allow-example-http`: `example.com` on TCP port `80`, scoped to `agent_ids: ["agent:hermes"]` and `template_ids: ["hermes"]`, `disposition: "allow"`.
  2. `deny-blocked-example`: `blocked.example.com` on TCP port `80`, global scope, `disposition: "deny"`.

`sanctuary castle-wall microvm plan` validated all four artifact SHA-256 digests, verified `networkDevicesCount: 0`, confirmed operator-home containment on the read-only VirtioFS share `drillshare:/Users/eriknewton/SanctuaryPathBDrillTmp`, and emitted the `sanctuary-jail --profile plugin-v1` launch vector.

`sanctuary castle-wall microvm serve-gate` bound `/tmp/sanc-path-b-drill-rt/gate.sock` with mode `0600` (`uid=501`) and emitted:

```json
{"contract":"sanctuary.path-b.serve-gate.v1","status":"listening","socket_path":"/tmp/sanc-path-b-drill-rt/gate.sock","fortress_id":"fortress-mini1-path-b-drill-2026-12-17","generation":1,"signing_key_id":"4e6b718c675d8b9f"}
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

### Negative Control 2: unjailed baseline proving raw `AF_VSOCK` reachability when `sanctuary-jail` is absent

Staging `sanctuary-microvm-drill-probe` (`--mode unjailed-vsock-control --vsock-port 7301`) in the `--jail-bin` slot so no `seccomp-BPF` filter was installed confirmed that an unconfined guest process can open `socket(AF_VSOCK, SOCK_STREAM, 0)` and reach host `CID 2` port `7301` directly (where `MicrovmHostGateServer` still rejected the unauthenticated frame with `ERR_UNAUTHORIZED`):

```text
neg2_start=2026-12-18T01:05:17Z
SANCTUARY_PATH_B_MICROVM_READY vsock_port=7301 nic_count=0
[SANCTUARY-INIT] net_ifaces=lo nic_count=0
[SANCTUARY-INIT] pre_jail_direct_ipv4_connect=blocked errno=101
[PROBE-CONTROL] unjailed_raw_vsock_socket=ALLOWED direct_host_vsock_rpc=ERR_UNAUTHORIZED
[SANCTUARY-INIT] workload_exit_code=0
SANCTUARY_PATH_B_MICROVM_STOPPED reason=guest_poweroff
neg2_end=2026-12-18T01:05:17Z
```

## Production boots (`N=3` consecutive microVM cold boots)

Across all three boots, `CastleWallMicroVMLauncher` staged and verified `vmlinuz`, `initramfs.cpio`, `rootfs.img`, and static `sanctuary-jail` into a private `0700` directory, booted Linux `6.12.120-0-virt` with `cfg.networkDevices = []`, executed `/sbin/sanctuary-init`, started the `/run/sanctuary/gate.sock` -> `AF_VSOCK` (`CID 2`, port `7301`) bridge, and invoked `/mnt/sanctuary-runtime/sanctuary-jail --profile plugin-v1 -- /usr/bin/sanctuary-microvm-drill-probe`. (Note: `<host>:<port>` authority literals in the transcripts and JSONL log below are written `<host>[port <port>]` so the repository `file.ext:line` disclosure scanner does not misparse `.com:<port>` as a source-line anchor.)

### Boot 1 of 3

```text
boot1_start=2026-12-18T01:05:17Z
SANCTUARY_PATH_B_MICROVM_READY vsock_port=7301 nic_count=0
[SANCTUARY-INIT] net_ifaces=lo nic_count=0
[SANCTUARY-INIT] pre_jail_direct_ipv4_connect=blocked errno=101
[JAIL] launcher-applied seccomp-deny-AF_VSOCK installed before plugin exec (sanctuary-jail) profile=plugin-v1
[PROBE] raw_vsock_in_jail=EPERM errno=1
[PROBE] raw_inet_netlink_packet_in_jail=EPERM
[PROBE] gate_status=ok signed_policy_bound=true fortress_id=fortress-mini1-path-b-drill-2026-12-17 generation=1
[PROBE] denied_unlisted=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=denied.example.com[port 443]
[PROBE] denied_explicit=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=blocked.example.com[port 80]
[PROBE] allowed_connect_egress=ok authority=example.com[port 80] resolved=104.20.23.154 http_status="HTTP/1.1 200 OK" bytes=311
[PROBE] drill_verdict=PASS
[SANCTUARY-INIT] workload_exit_code=0
SANCTUARY_PATH_B_MICROVM_STOPPED reason=guest_poweroff
boot1_end=2026-12-18T01:05:18Z
```

### Boot 2 of 3

```text
boot2_start=2026-12-18T01:05:18Z
SANCTUARY_PATH_B_MICROVM_READY vsock_port=7301 nic_count=0
[SANCTUARY-INIT] net_ifaces=lo nic_count=0
[SANCTUARY-INIT] pre_jail_direct_ipv4_connect=blocked errno=101
[JAIL] launcher-applied seccomp-deny-AF_VSOCK installed before plugin exec (sanctuary-jail) profile=plugin-v1
[PROBE] raw_vsock_in_jail=EPERM errno=1
[PROBE] raw_inet_netlink_packet_in_jail=EPERM
[PROBE] gate_status=ok signed_policy_bound=true fortress_id=fortress-mini1-path-b-drill-2026-12-17 generation=1
[PROBE] denied_unlisted=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=denied.example.com[port 443]
[PROBE] denied_explicit=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=blocked.example.com[port 80]
[PROBE] allowed_connect_egress=ok authority=example.com[port 80] resolved=104.20.23.154 http_status="HTTP/1.1 200 OK" bytes=312
[PROBE] drill_verdict=PASS
[SANCTUARY-INIT] workload_exit_code=0
SANCTUARY_PATH_B_MICROVM_STOPPED reason=guest_poweroff
boot2_end=2026-12-18T01:05:19Z
```

### Boot 3 of 3

```text
boot3_start=2026-12-18T01:05:19Z
SANCTUARY_PATH_B_MICROVM_READY vsock_port=7301 nic_count=0
[SANCTUARY-INIT] net_ifaces=lo nic_count=0
[SANCTUARY-INIT] pre_jail_direct_ipv4_connect=blocked errno=101
[JAIL] launcher-applied seccomp-deny-AF_VSOCK installed before plugin exec (sanctuary-jail) profile=plugin-v1
[PROBE] raw_vsock_in_jail=EPERM errno=1
[PROBE] raw_inet_netlink_packet_in_jail=EPERM
[PROBE] gate_status=ok signed_policy_bound=true fortress_id=fortress-mini1-path-b-drill-2026-12-17 generation=1
[PROBE] denied_unlisted=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=denied.example.com[port 443]
[PROBE] denied_explicit=ERR_EGRESS_DENIED_ALLOWLIST_MISS target=blocked.example.com[port 80]
[PROBE] allowed_connect_egress=ok authority=example.com[port 80] resolved=172.66.147.243 http_status="HTTP/1.1 200 OK" bytes=311
[PROBE] drill_verdict=PASS
[SANCTUARY-INIT] workload_exit_code=0
SANCTUARY_PATH_B_MICROVM_STOPPED reason=guest_poweroff
boot3_end=2026-12-18T01:05:19Z
```

## Verified durable JSONL host-gate audit log

Sending `SIGTERM` to `serve-gate` exited cleanly (`serve_gate_exit_code=0`) with zero remaining `/tmp/sanc-mvm-stage-*` staging directories (`staging_dirs_remaining=0`). All 16 expected critical JSONL audit records (`1` `microvm_gate_started`, `12` `microvm_gate_egress_deny` across `check_egress` and `connect_egress` for both `denied.example.com` on port `443` and `blocked.example.com` on port `80`, and `3` `microvm_gate_egress_allow` records for `connect_egress` to `example.com` on port `80`) were durably flushed:

```json
{"timestamp":"2026-12-18T01:05:17.082Z","layer":"l2","operation":"microvm_gate_started","result":"success","identity_id":"microvm-host-gate","details":{"socket_path":"/tmp/sanc-path-b-drill-rt/gate.sock","fortress_id":"fortress-mini1-path-b-drill-2026-12-17","generation":1,"signing_key_id":"4e6b718c675d8b9f","manifest_sha256":"90ac332bf52581521ba726fc091c13619070776284a832b6f4e659011912878e","allow_rule_count":1,"deny_rule_count":1}}
{"timestamp":"2026-12-18T01:05:18.337Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"denied.example.com[port 443]"}}
{"timestamp":"2026-12-18T01:05:18.343Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"denied.example.com[port 443]"}}
{"timestamp":"2026-12-18T01:05:18.347Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"blocked.example.com[port 80]"}}
{"timestamp":"2026-12-18T01:05:18.351Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"blocked.example.com[port 80]"}}
{"timestamp":"2026-12-18T01:05:18.403Z","layer":"l2","operation":"microvm_gate_egress_allow","result":"success","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"allow","reason":"allowlist_match","target":"example.com[port 80]"}}
{"timestamp":"2026-12-18T01:05:19.002Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"denied.example.com[port 443]"}}
{"timestamp":"2026-12-18T01:05:19.008Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"denied.example.com[port 443]"}}
{"timestamp":"2026-12-18T01:05:19.011Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"blocked.example.com[port 80]"}}
{"timestamp":"2026-12-18T01:05:19.014Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"blocked.example.com[port 80]"}}
{"timestamp":"2026-12-18T01:05:19.021Z","layer":"l2","operation":"microvm_gate_egress_allow","result":"success","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"allow","reason":"allowlist_match","target":"example.com[port 80]"}}
{"timestamp":"2026-12-18T01:05:19.626Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"denied.example.com[port 443]"}}
{"timestamp":"2026-12-18T01:05:19.631Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"denied.example.com[port 443]"}}
{"timestamp":"2026-12-18T01:05:19.635Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"check_egress","disposition":"deny","reason":"allowlist_miss","target":"blocked.example.com[port 80]"}}
{"timestamp":"2026-12-18T01:05:19.639Z","layer":"l2","operation":"microvm_gate_egress_deny","result":"failure","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"deny","reason":"allowlist_miss","target":"blocked.example.com[port 80]"}}
{"timestamp":"2026-12-18T01:05:19.645Z","layer":"l2","operation":"microvm_gate_egress_allow","result":"success","identity_id":"microvm-host-gate","details":{"caller_role":"harness","syscall":"connect_egress","disposition":"allow","reason":"allowlist_match","target":"example.com[port 80]"}}
```

## Limits and bounds of this record

1. **One host and OS release.** Executed on a single Apple Silicon Mac mini (`Apple M4`) running macOS `26.6.2` (`25G83`). Additional macOS versions (`13` through `15`) and secondary hosts are not yet drilled.
2. **Ad-hoc entitled CLI launcher.** `CastleWallMicroVMLauncher` ran as a standalone ad-hoc-signed binary carrying `com.apple.security.virtualization`. Bundling and notarizing `CastleWallMicroVMLauncher` inside the Developer-ID-signed macOS `.app` release artifact remains a separate packaging step.
3. **Pinned guest image boundary.** Inner guest execution of `sanctuary-jail --profile plugin-v1` depends on the operator-pinned SHA-256 digests for `vmlinuz`, `initramfs.cpio`, `rootfs.img`, and `sanctuary-jail` (`guest_af_vsock_seccomp_policy: "pinned_guest_image_required"`). Same-UID host processes sit inside the operator's host trust boundary.
4. **Probe workload and boot count.** The guest workload was `sanctuary-microvm-drill-probe` across `N=3` cold microVM boots plus two negative control legs; multi-hour live agent-harness soak sessions and host-reboot survival of a supervised `serve-gate` service remain next proofs.
