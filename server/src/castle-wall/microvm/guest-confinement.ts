/**
 * Path B (NIC-less Apple `Virtualization.framework` Linux microVM + `virtio-vsock`)
 * launch-plan validator, pinned-SHA-256 artifact verifier, VirtioFS host-path
 * boundary guard, and guest `seccomp-deny-AF_VSOCK` confinement contract.
 *
 * Security invariants:
 *   1. Zero virtual NICs (`networkDevices: []`) in the VM specification.
 *   2. Every boot/jail artifact (`vmlinuz`, `initramfs`, `rootfs.img`, static
 *      `sanctuary-jail`) is opened `O_RDONLY | O_NOFOLLOW` and verified against
 *      an operator-pinned SHA-256 digest before launch.
 *   3. VirtioFS shares refuse symlinks, system trees, the operator home root,
 *      and sensitive credential/keychain/fortress directories (`~/.sanctuary`,
 *      `~/.ssh`, `~/Library`, etc.).
 *   4. Inside the Linux guest, ONLY the unprivileged mediator bridge connects
 *      to host `AF_VSOCK` `(CID=2, vsockPort)` and exposes `AF_UNIX`
 *      `/run/sanctuary/gate.sock`; untrusted agent/plugin processes execute
 *      under `sanctuary-jail --profile plugin-v1` (`seccomp-deny-AF_VSOCK`,
 *      `ASSURANCE_MATRIX.md` row 32) so they cannot probe raw `AF_VSOCK` ports.
 */

import { createHash } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import { basename, isAbsolute, resolve, sep } from "node:path";

export const DEFAULT_MICROVM_VSOCK_PORT = 7301;
export const APPLE_VZ_HOST_CID = 2;
export const GUEST_INTERNAL_UNIX_GATE_SOCKET = "/run/sanctuary/gate.sock";
export const GUEST_STATIC_JAIL_PATH = "/sbin/sanctuary-jail";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const VIRTIO_FS_TAG_RE = /^[a-z][a-z0-9_-]{1,35}$/;

const FORBIDDEN_SYSTEM_PREFIXES: ReadonlyArray<string> = [
  "/System",
  "/Library",
  "/Applications",
  "/Users",
  "/Volumes",
  "/Network",
  "/bin",
  "/sbin",
  "/usr",
  "/etc",
  "/private/etc",
  "/var",
  "/private/var/db",
  "/private/var/root",
  "/dev",
  "/cores",
];

const FORBIDDEN_HOME_SUBTREES: ReadonlyArray<string> = [
  ".sanctuary",
  ".ssh",
  ".gnupg",
  ".aws",
  ".config",
  ".claude",
  ".codex",
  ".gemini",
  ".hermes",
  ".npmrc",
  ".netrc",
  "Library",
  "sanctuary-fortress-key-backups",
];

const FORBIDDEN_SHARE_BASENAMES: ReadonlySet<string> = new Set([
  ".sanctuary",
  ".ssh",
  ".gnupg",
  ".aws",
  ".git",
  ".env",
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

function isSameOrWithin(candidate: string, root: string): boolean {
  if (root === "/") return true;
  return candidate === root || candidate.startsWith(`${root}${sep}`);
}

/**
 * Opens `artifact.path` with `O_RDONLY | O_NOFOLLOW`, verifies it is a non-empty
 * regular file, streams its SHA-256 digest from the opened descriptor, and fails
 * closed if the digest does not match `artifact.expectedSha256`.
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
  const noFollowFlag = typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0;
  const fh = await open(artifact.path, fsConstants.O_RDONLY | noFollowFlag);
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
 * Validates one VirtioFS directory mount against symlinks, system paths, the
 * operator's home root, and sensitive credential/fortress/keychain subtrees.
 */
export async function validateVirtioFsSharePath(
  mount: VirtioFsMountInput,
  operatorHomeDir: string,
): Promise<ValidatedVirtioFsMount> {
  if (!VIRTIO_FS_TAG_RE.test(mount.tag)) {
    throw new Error(`Invalid VirtioFS tag '${mount.tag}' (expected 2..36 chars matching [a-z][a-z0-9_-]*)`);
  }
  if (!mount.hostPath || !isAbsolute(mount.hostPath)) {
    throw new Error(`VirtioFS mount '${mount.tag}' requires an absolute host directory path`);
  }
  const linkStat = await lstat(mount.hostPath);
  if (linkStat.isSymbolicLink() || !linkStat.isDirectory()) {
    throw new Error(`VirtioFS mount '${mount.tag}' must be a real directory (symlinks are refused)`);
  }
  const resolvedMount = await realpath(mount.hostPath);
  const resolvedHome = await realpath(operatorHomeDir).catch(() => resolve(operatorHomeDir));

  if (resolvedMount === "/" || isSameOrWithin(resolvedHome, resolvedMount)) {
    throw new Error(
      `VirtioFS mount '${mount.tag}' refuses root or ancestor of operator home (${resolvedMount})`,
    );
  }
  if (FORBIDDEN_SHARE_BASENAMES.has(basename(resolvedMount))) {
    throw new Error(`VirtioFS mount '${mount.tag}' refuses sensitive directory basename`);
  }
  for (const sysPrefix of FORBIDDEN_SYSTEM_PREFIXES) {
    if (sysPrefix === "/Users" && resolvedMount !== "/Users" && resolvedMount !== "/Users/Shared") {
      continue;
    }
    if (isSameOrWithin(resolvedMount, sysPrefix)) {
      throw new Error(`VirtioFS mount '${mount.tag}' refuses protected system path (${sysPrefix})`);
    }
  }
  for (const rel of FORBIDDEN_HOME_SUBTREES) {
    const forbidden = resolve(resolvedHome, rel);
    if (isSameOrWithin(resolvedMount, forbidden) || isSameOrWithin(forbidden, resolvedMount)) {
      throw new Error(`VirtioFS mount '${mount.tag}' refuses protected operator path (~/${rel})`);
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
    "--initramfs",
    initramfs.path,
    "--rootfs",
    rootfs.path,
    "--jail-bin",
    jailBinary.path,
    "--host-socket",
    input.hostGateSocketPath,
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
