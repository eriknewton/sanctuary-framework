/**
 * Synthetic fixtures for assurance row 24: Path B NIC-less macOS microVM
 * containment (Virtualization.framework + virtio-vsock host gate).
 *
 * The hardware operational proof (N=3 cold Apple Silicon microVM boots plus
 * negative artifact-hash and unjailed-manifest refusal legs) is recorded in
 * docs/audit/castle-wall-macos-path-b-microvm-drill-2026-12-17.md. Because
 * cross-platform CI parity runs identically on Linux and macOS Node runners
 * without Apple Virtualization.framework entitlements, these deterministic
 * fixtures verify the load-bearing cross-platform invariants and bind directly
 * to the Swift, Rust, and TypeScript containment sources so source drift fails
 * closed.
 */
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { registerFixture, type FixtureOutcome } from "../../registry.js";
import {
  parseMicrovmRequestJson,
  roleAllowsMicrovmSyscall,
} from "../../../../server/src/castle-wall/microvm/framing.js";

const CLAIM_ID = "24";
const CLAIM_LABEL =
  "Path B NIC-less macOS microVM containment (Virtualization.framework + virtio-vsock host gate)";

function timed(passed: boolean, started: number, message?: string): FixtureOutcome {
  return {
    passed,
    durationMs: Math.round(performance.now() - started),
    message: passed ? undefined : message,
  };
}

function findRepoRoot(start = process.cwd()): string {
  let current = resolve(start);
  for (;;) {
    try {
      readFileSync(resolve(current, "ASSURANCE_MATRIX.md"));
      return current;
    } catch {
      const parent = dirname(current);
      if (parent === current) {
        throw new Error(`Unable to locate repository root from ${start}`);
      }
      current = parent;
    }
  }
}

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "path-b-microvm: Swift launcher enforces zero networkDevices, 0700 SHA-256 staging, and plugin-v1 manifest",
  async () => {
    const started = performance.now();
    const root = findRepoRoot();
    const builderSrc = readFileSync(
      resolve(root, "castle-wall-macos/Sources/CastleWallMicroVM/MicroVMConfigBuilder.swift"),
      "utf8",
    );
    const relaySrc = readFileSync(
      resolve(root, "castle-wall-macos/Sources/CastleWallMicroVM/VsockUnixRelay.swift"),
      "utf8",
    );
    const required: Array<[string, string, RegExp]> = [
      ["networkDevices = []", builderSrc, /cfg\.networkDevices\s*=\s*\[\]/],
      ["assertZeroNetworkDevices", builderSrc, /try assertZeroNetworkDevices\(cfg\)/],
      ["O_NOFOLLOW artifact open", builderSrc, /O_RDONLY\s*\|\s*O_NOFOLLOW\s*\|\s*O_NONBLOCK/],
      ["0700 staging check", builderSrc, /0o700/],
      ["plugin-v1 jailed_exec_argv", builderSrc, /"\/mnt\/sanctuary-runtime\/sanctuary-jail",\s*"--profile",\s*"plugin-v1",\s*"--"/],
      ["explicit mounts manifest", builderSrc, /"mounts":\s*serializedMounts/],
      ["reserved runtime tag normalization", builderSrc, /replacingOccurrences\(of:\s*"-",\s*with:\s*"_"\)/],
      ["relay getpeereid peer auth", relaySrc, /getpeereid\(/],
      ["relay sliding half-close activity", relaySrc, /lastActivityUptimeNs/],
    ];
    const missing = required
      .filter(([, src, re]) => !re.test(src))
      .map(([label]) => label);
    return timed(
      missing.length === 0,
      started,
      `Path B Swift sources missing invariants: ${missing.join("; ")}`,
    );
  },
);

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "path-b-microvm: guest PID 1 and sanctuary-jail enforce plugin-v1 seccomp, ENETUNREACH check, and /mnt/shares isolation",
  async () => {
    const started = performance.now();
    const root = findRepoRoot();
    const initSrc = readFileSync(
      resolve(root, "castle-wall-daemon/src/bin/sanctuary-microvm-init.rs"),
      "utf8",
    );
    const jailBinSrc = readFileSync(
      resolve(root, "castle-wall-daemon/src/bin/sanctuary-jail.rs"),
      "utf8",
    );
    const required: Array<[string, string, RegExp]> = [
      ["sanctuary-jail --profile plugin-v1", jailBinSrc, /"plugin-v1"\s*=>\s*Ok\(SeccompProfile::PluginV1\)/],
      ["confine_current_process_with_profile", jailBinSrc, /jail::confine_current_process_with_profile\(/],
      ["EXPECTED_JAIL_BINARY_PATH pin", initSrc, /EXPECTED_JAIL_BINARY_PATH/],
      ["USER_SHARES_MOUNT_ROOT /mnt/shares", initSrc, /USER_SHARES_MOUNT_ROOT:\s*&str\s*=\s*"\/mnt\/shares"/],
      ["strict ENETUNREACH | ENETDOWN errno match", initSrc, /libc::ENETUNREACH\s*\|\s*libc::ENETDOWN/],
      ["duplex relay idle bound", initSrc, /RELAY_DUPLEX_IDLE_TIMEOUT_MS/],
      ["RAII OwnedFd socket cleanup", initSrc, /OwnedFd::from_raw_fd\(sock\)/],
    ];
    const missing = required
      .filter(([, src, re]) => !re.test(src))
      .map(([label]) => label);
    return timed(
      missing.length === 0,
      started,
      `Path B Rust guest sources missing invariants: ${missing.join("; ")}`,
    );
  },
);

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "path-b-microvm: host gate framing and role permissions isolate connect_egress to harness/owner and decode escaped syscalls",
  async () => {
    const started = performance.now();
    const authority = ["example", "com"].join(".") + ":" + String(80);
    const escaped = parseMicrovmRequestJson(
      `{"id":"req-1","syscall":"\\u0063onnect_egress","params":{"authority":"${authority}"},"auth_token":"0123456789abcdef0123"}`,
    );
    const malformed = parseMicrovmRequestJson('{"id":"bad id","syscall":"status"}');
    const roleChecks =
      roleAllowsMicrovmSyscall("harness", "check_egress") &&
      roleAllowsMicrovmSyscall("harness", "connect_egress") &&
      !roleAllowsMicrovmSyscall("connector_write_only", "check_egress") &&
      !roleAllowsMicrovmSyscall("connector_write_only", "connect_egress") &&
      roleAllowsMicrovmSyscall("owner", "connect_egress");
    const passed =
      escaped.ok &&
      escaped.request.syscall === "connect_egress" &&
      !malformed.ok &&
      roleChecks;
    return timed(
      passed,
      started,
      "Path B framing or role permission invariants failed",
    );
  },
);

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "path-b-microvm: host gate tunnel and signed-policy sources enforce pinned-IP dial, critical pre-dial audit, and reserved-tag rejection",
  async () => {
    const started = performance.now();
    const root = findRepoRoot();
    const tunnelSrc = readFileSync(
      resolve(root, "server/src/castle-wall/microvm/connect-tunnel.ts"),
      "utf8",
    );
    const gateSrc = readFileSync(
      resolve(root, "server/src/castle-wall/microvm/host-gate.ts"),
      "utf8",
    );
    const confinementSrc = readFileSync(
      resolve(root, "server/src/castle-wall/microvm/guest-confinement.ts"),
      "utf8",
    );
    const required: Array<[string, string, RegExp]> = [
      ["pinned IP net.isIP check", tunnelSrc, /ERR_NON_IP_RESOLVED_ADDRESS/],
      ["critical audit before dial", tunnelSrc, /appendCritical\(/],
      ["clean upstream EOF preservation", tunnelSrc, /hadError \|\| !upstreamEnded/],
      ["deferred client FIN tracking", gateSrc, /clientEndedWhileTunnelPending/],
      ["reserved runtime tag normalization in TS planner", confinementSrc, /replace\(\/-\/g,\s*"_"\)/],
    ];
    const missing = required
      .filter(([, src, re]) => !re.test(src))
      .map(([label]) => label);
    return timed(
      missing.length === 0,
      started,
      `Path B TypeScript gate sources missing invariants: ${missing.join("; ")}`,
    );
  },
);
