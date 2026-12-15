/**
 * Path B (NIC-less Apple `Virtualization.framework` Linux microVM + `virtio-vsock`)
 * launch-plan validator, pinned-SHA-256 artifact verifier, VirtioFS host-path
 * boundary guard, and guest `seccomp-deny-AF_VSOCK` confinement contract.
 *
 * Security invariants:
 *   1. Zero virtual NICs (`networkDevices: []`) in the VM specification.
 *   2. Every boot/jail artifact (`vmlinuz`, `initramfs`, `rootfs.img`, static
 *      `sanctuary-jail`) is opened `O_RDONLY | O_NOFOLLOW | O_NONBLOCK` (so
 *      symlinks and FIFOs fail immediately without blocking) and verified
 *      against an operator-pinned SHA-256 digest; all four SHA-256 pins and the
 *      jailed guest command are passed to `CastleWallMicroVMLauncher`, which
 *      re-verifies SHA-256 while staging immutable `0400` copies in a private
 *      `0700` staging directory prior to VM attachment.
 *   3. VirtioFS shares use an allowlist-under-operator-home containment rule:
 *      the canonical `realpath` of every share must lie strictly inside
 *      `realpath(operatorHomeDir)` (rejecting `/`, `/private/*`, `/tmp`,
 *      `/var/*`, `/Users/other/*`, and `operatorHomeDir` itself), and must not
 *      traverse any dot-directory (`~/.<anything>`, `.git`, `.env`),
 *      `~/Library`, or `~/sanctuary-fortress-key-backups`.
 *   4. `CastleWallMicroVMLauncher` delivers the verified `sanctuary-jail`
 *      binary and `guest-launch.json` via the reserved read-only VirtioFS share
 *      `sanctuary_runtime` (`init=/sbin/sanctuary-init`); inner guest execution
 *      of `sanctuary-jail --profile plugin-v1` (`seccomp-deny-AF_VSOCK`) relies
 *      on the SHA-256-pinned guest image honoring `/sbin/sanctuary-init`.
 */

import { createHash } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { isAbsolute, relative, sep } from "node:path";

export const DEFAULT_MICROVM_VSOCK_PORT = 7301;
export const APPLE_VZ_HOST_CID = 2;
export const GUEST_INTERNAL_UNIX_GATE_SOCKET = "/run/sanctuary/gate.sock";
export const RESERVED_RUNTIME_VIRTIOFS_TAG = "sanctuary_runtime";
export const GUEST_RUNTIME_MOUNT_DIR = "/mnt/sanctuary-runtime";
export const GUEST_STATIC_JAIL_PATH = "/mnt/sanctuary-runtime/sanctuary-jail";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const VIRTIO_FS_TAG_RE = /^[a-z][a-z0-9_-]{1,35}$/;

const FORBIDDEN_TOP_HOME_ENTRIES: ReadonlySet<string> = new Set([
  "Library",
  "sanctuary-fortress-key-backups",
]);

export interface PinnedMicrovmArtifact {
  path: string;
  expectedSha256: string;
}

export interface VirtioFsMountInput {
  tag: string;
  hostPath: string;
  readOnly?: boolean;
}

export interface ValidatedVirtioFsMount {
  tag: string;
  resolvedHostPath: string;
  readOnly: boolean;
}

export interface MicrovmLaunchPlanInput {
  launcherBinaryPath: string;
  hostGateSocketPath: string;
  operatorHomeDir: string;
  vsockPort?: number;
  cpus?: number;
  memoryMiB?: number;
  kernel: PinnedMicrovmArtifact;
  initramfs: PinnedMicrovmArtifact;
  rootfs: PinnedMicrovmArtifact;
  jailBinary: PinnedMicrovmArtifact;
  mounts?: VirtioFsMountInput[];
  guestAgentArgv: string[];
}

export interface MicrovmGuestConfinementSpec {
  hostCid: 2;
  vsockPort: number;
  runtimeVirtioFsTag: typeof RESERVED_RUNTIME_VIRTIOFS_TAG;
  guestUnixGateSocket: string;
  jailBinaryGuestPath: string;
  seccompProfile: "plugin-v1";
  deniedSocketFamilies: readonly ["AF_VSOCK", "AF_NETLINK", "AF_PACKET"];
  allowedIpcFamily: "AF_UNIX";
  jailedExecArgv: string[];
}

export interface ValidatedMicrovmLaunchPlan {
  contract: "sanctuary.path-b.launch-plan.v1";
  networkDevicesCount: 0;
  vsockPort: number;
  cpus: number;
  memoryMiB: number;
  launcherBinaryPath: string;
  hostGateSocketPath: string;
  artifacts: {
    kernel: PinnedMicrovmArtifact;
    initramfs: PinnedMicrovmArtifact;
    rootfs: PinnedMicrovmArtifact;
    jailBinary: PinnedMicrovmArtifact;
  };
  mounts: ValidatedVirtioFsMount[];
  guestConfinement: MicrovmGuestConfinementSpec;
  launcherArgv: string[];
}

/**
 * Opens `artifact.path` with `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, verifies it
 * is a non-empty regular file (failing closed immediately on symlinks or FIFOs),
 * streams its SHA-256 digest from the opened descriptor, and fails closed if
 * the digest does not match `artifact.expectedSha256`.
 */
export async function verifyPinnedArtifactFile(
  label: string,
  artifact: PinnedMicrovmArtifact,
): Promise<PinnedMicrovmArtifact> {
  const expected = artifact.expectedSha256.trim().toLowerCase();
  if (!SHA256_HEX_RE.test(expected)) {
    throw new Error(`${label}: expectedSha256 must be a 64-character lowercase hex SHA-256 digest`);
  }
  if (!artifact.path || !isAbsolute(artifact.path)) {
    throw new Error(`${label}: artifact path must be an absolute file path`);
  }
  if (typeof fsConstants.O_NOFOLLOW !== "number" || fsConstants.O_NOFOLLOW === 0) {
    throw new Error(`${label}: platform lacks O_NOFOLLOW required for symlink-safe artifact verification`);
  }
  const nonBlockFlag = typeof fsConstants.O_NONBLOCK === "number" ? fsConstants.O_NONBLOCK : 0;
  const fh = await open(
    artifact.path,
    fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | nonBlockFlag,
  );
  try {
    const st = await fh.stat();
    if (!st.isFile() || st.size <= 0) {
      throw new Error(`${label}: artifact must be a non-empty regular file`);
    }
    const hash = createHash("sha256");
    const chunk = Buffer.allocUnsafe(65_536);
    let offset = 0;
    while (offset < st.size) {
      const { bytesRead } = await fh.read(chunk, 0, chunk.length, offset);
      if (bytesRead === 0) break;
      hash.update(chunk.subarray(0, bytesRead));
      offset += bytesRead;
    }
    const actual = hash.digest("hex");
    if (actual !== expected) {
      throw new Error(`${label}: SHA-256 mismatch (expected ${expected}, got ${actual})`);
    }
    return { path: artifact.path, expectedSha256: expected };
  } finally {
    await fh.close();
  }
}

/**
 * Validates one VirtioFS directory mount using strict containment underneath
 * `realpath(operatorHomeDir)`:
 *   - Rejects symlinks, non-directories, and the reserved `sanctuary_runtime` tag.
 *   - Requires `resolvedMount` to be a strict descendant of `resolvedHome`
 *     (rejecting `/`, `/private/*`, `/var/*`, `/tmp/*`, `/Users/other/*`, and
 *     `resolvedHome` itself).
 *   - Rejects `~/Library`, `~/sanctuary-fortress-key-backups`, and any relative
 *     path segment beginning with `.` (`~/.ssh`, `~/.sanctuary`, `.git`, `.env`).
 */
export async function validateVirtioFsSharePath(
  mount: VirtioFsMountInput,
  operatorHomeDir: string,
): Promise<ValidatedVirtioFsMount> {
  if (!VIRTIO_FS_TAG_RE.test(mount.tag)) {
    throw new Error(`Invalid VirtioFS tag '${mount.tag}' (expected 2..36 chars matching [a-z][a-z0-9_-]*)`);
  }
  if (mount.tag === RESERVED_RUNTIME_VIRTIOFS_TAG) {
    throw new Error(`VirtioFS tag '${RESERVED_RUNTIME_VIRTIOFS_TAG}' is reserved for guest runtime delivery`);
  }
  if (!mount.hostPath || !isAbsolute(mount.hostPath)) {
    throw new Error(`VirtioFS mount '${mount.tag}' requires an absolute host directory path`);
  }
  if (!operatorHomeDir || !isAbsolute(operatorHomeDir)) {
    throw new Error("operatorHomeDir must be an existing absolute directory path");
  }
  const homeStat = await lstat(operatorHomeDir);
  if (homeStat.isSymbolicLink() || !homeStat.isDirectory()) {
    throw new Error("operatorHomeDir must be a real non-symlink directory");
  }

  const linkStat = await lstat(mount.hostPath);
  if (linkStat.isSymbolicLink() || !linkStat.isDirectory()) {
    throw new Error(`VirtioFS mount '${mount.tag}' must be a real directory (symlinks are refused)`);
  }
  const resolvedHome = await realpath(operatorHomeDir);
  const resolvedMount = await realpath(mount.hostPath);

  if (resolvedHome === "/" || resolvedMount === resolvedHome) {
    throw new Error(
      `VirtioFS mount '${mount.tag}' refuses operator home root or filesystem root (${resolvedMount})`,
    );
  }
  if (!resolvedMount.startsWith(`${resolvedHome}${sep}`)) {
    throw new Error(
      `VirtioFS mount '${mount.tag}' must reside strictly inside operator home (${resolvedHome})`,
    );
  }

  const rel = relative(resolvedHome, resolvedMount);
  const segments = rel.split(sep).filter((s) => s.length > 0);
  if (segments.length === 0) {
    throw new Error(`VirtioFS mount '${mount.tag}' refuses operator home root`);
  }
  if (FORBIDDEN_TOP_HOME_ENTRIES.has(segments[0]!)) {
    throw new Error(`VirtioFS mount '${mount.tag}' refuses protected operator path (~/${segments[0]})`);
  }
  for (const seg of segments) {
    if (seg.startsWith(".")) {
      throw new Error(
        `VirtioFS mount '${mount.tag}' refuses hidden/dot directory component '${seg}'`,
      );
    }
  }

  return {
    tag: mount.tag,
    resolvedHostPath: resolvedMount,
    readOnly: mount.readOnly ?? true,
  };
}

/** Builds the inner-guest `sanctuary-jail --profile plugin-v1` command line (`seccomp-deny-AF_VSOCK`). */
export function buildGuestConfinementSpec(
  vsockPort: number,
  guestAgentArgv: readonly string[],
): MicrovmGuestConfinementSpec {
  if (!Number.isInteger(vsockPort) || vsockPort < 1024 || vsockPort > 65_535) {
    throw new Error(`vsockPort must be an integer in 1024..65535 (got ${vsockPort})`);
  }
  if (guestAgentArgv.length === 0 || guestAgentArgv.some((arg) => arg.trim().length === 0)) {
    throw new Error("guestAgentArgv must contain at least one non-empty executable token");
  }
  return {
    hostCid: APPLE_VZ_HOST_CID,
    vsockPort,
    runtimeVirtioFsTag: RESERVED_RUNTIME_VIRTIOFS_TAG,
    guestUnixGateSocket: GUEST_INTERNAL_UNIX_GATE_SOCKET,
    jailBinaryGuestPath: GUEST_STATIC_JAIL_PATH,
    seccompProfile: "plugin-v1",
    deniedSocketFamilies: ["AF_VSOCK", "AF_NETLINK", "AF_PACKET"],
    allowedIpcFamily: "AF_UNIX",
    jailedExecArgv: [
      GUEST_STATIC_JAIL_PATH,
      "--profile",
      "plugin-v1",
      "--",
      ...guestAgentArgv,
    ],
  };
}

/** Validates all pinned artifacts, VirtioFS shares, and guest jail parameters into a Path B launch plan. */
export async function buildValidatedMicrovmLaunchPlan(
  input: MicrovmLaunchPlanInput,
): Promise<ValidatedMicrovmLaunchPlan> {
  const vsockPort = input.vsockPort ?? DEFAULT_MICROVM_VSOCK_PORT;
  const cpus = input.cpus ?? 2;
  const memoryMiB = input.memoryMiB ?? 1024;

  if (!Number.isInteger(cpus) || cpus < 1 || cpus > 16) {
    throw new Error(`cpus must be an integer in 1..16 (got ${cpus})`);
  }
  if (!Number.isInteger(memoryMiB) || memoryMiB < 256 || memoryMiB > 32_768) {
    throw new Error(`memoryMiB must be an integer in 256..32768 (got ${memoryMiB})`);
  }
  if (!input.launcherBinaryPath || !isAbsolute(input.launcherBinaryPath)) {
    throw new Error("launcherBinaryPath must be an absolute path");
  }
  if (!input.hostGateSocketPath || !isAbsolute(input.hostGateSocketPath)) {
    throw new Error("hostGateSocketPath must be an absolute Unix socket path");
  }

  const [kernel, initramfs, rootfs, jailBinary] = await Promise.all([
    verifyPinnedArtifactFile("kernel", input.kernel),
    verifyPinnedArtifactFile("initramfs", input.initramfs),
    verifyPinnedArtifactFile("rootfs", input.rootfs),
    verifyPinnedArtifactFile("jailBinary", input.jailBinary),
  ]);

  const seenTags = new Set<string>();
  const mounts: ValidatedVirtioFsMount[] = [];
  for (const m of input.mounts ?? []) {
    if (seenTags.has(m.tag)) {
      throw new Error(`Duplicate VirtioFS mount tag '${m.tag}'`);
    }
    seenTags.add(m.tag);
    mounts.push(await validateVirtioFsSharePath(m, input.operatorHomeDir));
  }

  const guestConfinement = buildGuestConfinementSpec(vsockPort, input.guestAgentArgv);
  const launcherArgv: string[] = [
    input.launcherBinaryPath,
    "--kernel",
    kernel.path,
    "--kernel-sha256",
    kernel.expectedSha256,
    "--initramfs",
    initramfs.path,
    "--initramfs-sha256",
    initramfs.expectedSha256,
    "--rootfs",
    rootfs.path,
    "--rootfs-sha256",
    rootfs.expectedSha256,
    "--jail-bin",
    jailBinary.path,
    "--jail-sha256",
    jailBinary.expectedSha256,
    "--host-socket",
    input.hostGateSocketPath,
    "--operator-home",
    input.operatorHomeDir,
    "--vsock-port",
    String(vsockPort),
    "--cpus",
    String(cpus),
    "--memory-mib",
    String(memoryMiB),
  ];
  for (const m of mounts) {
    launcherArgv.push(m.readOnly ? "--ro-share" : "--rw-share", `${m.tag}:${m.resolvedHostPath}`);
  }
  launcherArgv.push("--", ...input.guestAgentArgv);

  return {
    contract: "sanctuary.path-b.launch-plan.v1",
    networkDevicesCount: 0,
    vsockPort,
    cpus,
    memoryMiB,
    launcherBinaryPath: input.launcherBinaryPath,
    hostGateSocketPath: input.hostGateSocketPath,
    artifacts: { kernel, initramfs, rootfs, jailBinary },
    mounts,
    guestConfinement,
    launcherArgv,
  };
}
