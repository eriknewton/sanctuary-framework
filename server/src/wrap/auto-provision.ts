import { ensureAccountHomeEntry } from "../storage/operator-fs-home.js";
import { withAccountFilesystemRuntime } from "../storage/operator-fs-runtime.js";
import { fingerprintTree, movedTreePath, findMovedTrees } from "../storage/operator-fs-tree.js";
import { transferTree, transferFingerprint, transferTarPath, openRootBackupParent, ROOT_REHOME_BACKUP_DIRECTORY, type TreeTransferDependencies } from "../storage/operator-fs-transfer.js";
import { IncompleteBackupError, createTreeBackup, restoreTreeBackup, backupFingerprint, requireBackupPath, prepareBackupDirectory, removeTreeBackup, REHOME_RECORD_SUFFIX, REHOME_ARCHIVE_SUFFIX } from "../storage/operator-fs-backup.js";
/**
 * Auto-provision Step 2 (Build 1): the `sanctuary protect` CLI-facing
 * wrapper around `castle-wall/provision`'s pure orchestration.
 *
 * This module is the ONLY place in the codebase that wires the pure
 * `runProvisionFlow` sequencing (castle-wall/provision/orchestrate.ts) to
 * REAL side effects: real fs ops, real `dscl`/`sysadminctl` invocations
 * (drill-only -- never exercised by CI or by unit tests, only by an
 * Erik-present console ceremony on real hardware), the real
 * `egress-gate/harness-daemon.ts` daemon install, and the real shipped
 * `castle-wall enable --agent-uid` arm path (`runEnable` /
 * `cli/castle-wall.ts`, step 1, reused unchanged).
 *
 * Wired into `wrap/cli.ts`'s `runWrap` for the Hermes + darwin case only
 * (v1 scope, D1/D2 resolved): called after the Hermes config is wrapped and
 * the agent record is persisted, before the final success banner, so a
 * declined/skipped/non-TTY provisioning run still lets the cooperative wrap
 * complete and print its own honest banner (fix H4).
 *
 * SECURITY: this module is intentionally thin. It does not itself decide
 * WHETHER to provision (`castle-wall/provision/detect.ts` decides that) or
 * HOW the sequence is ordered (`orchestrate.ts` decides that); it only
 * supplies the real implementations of each injected step. If a step here
 * needs a privileged operation, it is written to fail closed on any error
 * rather than degrade to a less-secure fallback, matching AGENTS.md
 * invariant #5.
 */

import { platform as osPlatform } from "node:os";
import { execFile, spawn, type ChildProcess, type SpawnOptions } from "node:child_process";
import { promisify } from "node:util";
import { constants as fsConstants, unlinkSync } from "node:fs";
import { randomUUID } from "node:crypto";
import {
  mkdir,
  rename,
  copyFile,
  chmod,
  access,
  lstat,
  readFile,
  readlink,
  symlink,
  rm,
  cp,
  realpath,
  readdir,
  writeFile,
  open,
} from "node:fs/promises";
import { basename, dirname, join, normalize as normalizePath, relative, resolve as pathResolve, sep } from "node:path";
import { resolve as dnsResolve } from "node:dns/promises";

import {
  detectProvisionNeed,
  deriveAgentAccountName,
  hermesRehomeAdapter,
  planRehome,
  executeRehomePlan,
  RehomeExecutionError,
  restoreRehomeSteps,
  resolveHermesGatewayArgv,
  realHarnessArgvOps,
  runProvisionFlow,
  resolvePolicyDaemonAction,
  withProvisionLock,
  PROVISION_LOCK_PATH,
  ProvisionLockHeldError,
  hermesOperatorTwinDescriptor,
  standDownOperatorTwinLaunchAgent,
  restoreOperatorTwinStandDown,
  type ProvisionLockOps,
  type DisarmNePreferenceOutcome,
  type ProvisionFlowOps,
  type ProvisionFlowOutcome,
  type RehomeStepResult,
  type EndpointProbeTarget,
  type PolicyDaemonAction,
  type OperatorTwinStandDownOps,
  type OperatorTwinStandDownSnapshot,
  HERMES_ENDPOINT_SET,
  publishProvisionedEgressRules,
  readEgressRulesFromDisk,
  verifyProvisionedEgressStatically,
  snapshotProvisionedEgressRules,
  restoreProvisionedEgressRules,
  type ProvisionedEgressRuleFile,
  buildAgentEgressProbeSpecs,
  buildAgentEgressReport,
  asUidTlsProbeArgv,
  asUidProbeReachableDecision,
  parseHighestAssignedUidFromDsclList,
  parseDsclOutputWithNoUnparsedResidue,
  parseServiceAccountIsHidden,
  AccountUidEnumerationError,
  type AgentEgressVerifyReport,
  verifyTelegramAgentLivenessFromFortress,
  type TelegramLivenessProbeAuditSink,
} from "../castle-wall/provision/index.js";
import { resolveCastleWallSocketPath } from "../castle-wall/runtime/socket-path.js";
import {
  AGENT_HARNESS_DAEMON_PLIST_PATH,
  planCoarseHarnessDaemonInstall,
  installAgentHarnessDaemon,
  uninstallAgentHarnessDaemon,
  agentHarnessDaemonStatus,
  setAgentHarnessJobDisabled,
  type HarnessDaemonOps,
  type HarnessLaunchSpec,
} from "../egress-gate/harness-daemon.js";
import {
  planParkedHarnessInstall,
  executeParkedHarnessInstall,
  projectRevertToRestoreReport,
  revertParkedHarnessInstall,
  type HarnessStandDownSnapshot,
  type ParkedInstallRevertOps,
} from "../egress-gate/release-barrier.js";
import {
  createInstallExclusiveEgressOps,
  createRepairExclusiveEgressOps,
  createUnprotectExclusiveEgressOps,
  ensureAgentHarnessHoldDir,
  clearExclusiveRoutingResidueWithoutAccount,
  observeAgentConfinementProduction,
  reconcileStaleExclusiveRoutingProduction,
  type ExclusiveEgressWiringInput,
  type ExclusiveRoutingResidueTeardown,
} from "../egress-gate/arming-wiring.js";
import { deriveGateAccountName } from "../egress-gate/gate-account.js";
import { resolveGateDaemonArgvPrefix } from "../egress-gate/gate-daemon.js";
import {
  EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE,
  EGRESS_GATE_REPAIR_WITH_STAND_DOWN_COMMAND,
  EGRESS_GATE_STAND_DOWN_EFFECT,
  EGRESS_GATE_UNPROTECT_WITH_STAND_DOWN_ADVICE,
  EGRESS_GATE_UNPROTECT_WITH_STAND_DOWN_COMMAND,
} from "../egress-gate/operator-advice.js";
// FIX G2: the no-account teardown's refusal states the exit at the FILE level,
// so it names the two real surfaces that carry per-uid confinement.
import { EGRESS_GATE_DAEMON_LABEL_PREFIX } from "../egress-gate/gate-daemon.js";
import { PF_ANCHOR_REGISTRY_PATH } from "../egress-gate/anchor-registry.js";
import {
  runEgressGateRepair,
  type ExclusiveEgressArmOps,
  type EgressGateRepairOutcome,
} from "../castle-wall/provision/exclusive-arm.js";
import { runEgressGateUnprotect, type EgressGateUnprotectOutcome } from "../castle-wall/provision/exclusive-unprotect.js";
import {
  normalizeFortressCustody,
  resolveSudoIdentityDecision,
  type NormalizeFortressCustodyInput,
  type NormalizeFortressCustodyOutcome,
} from "../castle-wall/provision/fortress-custody.js";
import {
  chownCreatedDirChain,
  openDirectoryCustodyWithinBase,
  verifyDirectoryCustodyWithinBase,
} from "../storage/custody-fs.js";
// these records are parsed out of `dscl` subprocess output, so their fields
// are not established by any schema; diagnostics go through the untrusted-
// diagnostic chokepoint (STATE-STORE-ERRMSG-INTERP-01).
import { describeUntrusted } from "../errors/index.js";
import { stripTrailingSlashes } from "../strings.js";
import { resolveHarnessDaemonLogDir } from "./harness-log-dir.js";
import { operatorChange, filesystemOperator, isPrivilegedFilesystemParent } from "../storage/operator-fs.js";

export { resolveHarnessDaemonLogDir } from "./harness-log-dir.js";

const execFileAsync = promisify(execFile);

const PROVISION_CEILING = 500;
const NEW_ACCOUNT_HOME_BASE = "/var/sanctuary-agents";

/** Budget for polling the policy-daemon socket to become reachable after install-boot (Bug B). */
const POLICY_DAEMON_SOCKET_BUDGET_MS = 10_000;
export const LAUNCHCTL_TIMEOUT_MS = 15_000;
export const LAUNCHCTL_KILL_SIGNAL = "SIGKILL";
// 1 = one directory entry names the operator plist; extra links fail restore verification.
const OPERATOR_TWIN_PLIST_SINGLE_LINK_COUNT = 1;
// Chosen 64 KiB ceiling: generated LaunchAgent plists are small, and restore/stand-down only need one bounded snapshot read.
export const OPERATOR_TWIN_PLIST_MAX_BYTES = 64 * 1024;

export class HarnessLogDirectoryCustodyError extends Error {
  constructor(harnessLogDir: string, message?: string) {
    super(
      message ??
        `${harnessLogDir} must be a real directory owned by the dedicated agent account; move it aside or remove it, then re-run protect.`,
    );
    this.name = "HarnessLogDirectoryCustodyError";
  }
}

const HARNESS_LOG_DIR_MODE = 0o700;
const HARNESS_LOG_DIR_MODE_MASK = 0o7777;
// 0o022 = group-write plus other-write; the dedicated account home may keep any group, but not writable group/other bits.
const GROUP_OR_OTHER_WRITE_MASK = 0o022;
// 1 = the minimum directory link count APFS and POSIX filesystems report for a live directory.
const MIN_DIRECTORY_NLINK_SANITY = 1;
// 5 seconds bounds a local /bin/mkdir helper without making a wedged child stall protect.
const HARNESS_LOG_MKDIR_TIMEOUT_MS = 5_000;
// The mode string must match HARNESS_LOG_DIR_MODE; /bin/mkdir -m accepts octal text.
const HARNESS_LOG_DIR_MODE_ARG = HARNESS_LOG_DIR_MODE.toString(8);
const HARNESS_LOG_MKDIR_ENV = Object.freeze({ PATH: "/usr/bin:/bin" });

export interface HarnessLogDirectoryStats {
  dev: number;
  ino: number;
  uid: number;
  gid: number;
  mode: number;
  nlink: number;
  isDirectory(): boolean;
  isSymbolicLink(): boolean;
}

export interface HarnessLogDirectoryOps {
  lstat(path: string): Promise<HarnessLogDirectoryStats>;
  createDirectoryAsAgent(path: string, uid: number, gid: number): Promise<void>;
}

function harnessLogCustodyError(harnessLogDir: string): HarnessLogDirectoryCustodyError {
  return new HarnessLogDirectoryCustodyError(harnessLogDir);
}

function harnessLogParentCustodyError(parentDir: string): HarnessLogDirectoryCustodyError {
  return new HarnessLogDirectoryCustodyError(
    parentDir,
    `${parentDir} must be a real directory owned by the dedicated agent account and not writable by group or others; fix its ownership and mode, then re-run protect.`,
  );
}

function harnessLogDirectoryMode(stats: HarnessLogDirectoryStats): number {
  return stats.mode & HARNESS_LOG_DIR_MODE_MASK;
}

function assertHarnessLogDirectoryShape(
  harnessLogDir: string,
  stats: HarnessLogDirectoryStats,
): void {
  if (!stats.isDirectory() || stats.isSymbolicLink() || stats.nlink < MIN_DIRECTORY_NLINK_SANITY) {
    throw harnessLogCustodyError(harnessLogDir);
  }
}

function assertHarnessLogDirectoryParentCustody(
  parentDir: string,
  stats: HarnessLogDirectoryStats,
  uid: number,
): void {
  try {
    assertHarnessLogDirectoryShape(parentDir, stats);
  } catch {
    throw harnessLogParentCustodyError(parentDir);
  }
  if (stats.uid !== uid || (harnessLogDirectoryMode(stats) & GROUP_OR_OTHER_WRITE_MASK) !== 0) {
    throw harnessLogParentCustodyError(parentDir);
  }
}

function assertHarnessLogDirectoryAgentCustody(
  harnessLogDir: string,
  stats: HarnessLogDirectoryStats,
  uid: number,
): void {
  assertHarnessLogDirectoryShape(harnessLogDir, stats);
  if (stats.uid !== uid) {
    throw harnessLogCustodyError(harnessLogDir);
  }
}

function spawnMkdirOptions(uid: number, gid: number): SpawnOptions {
  return {
    env: HARNESS_LOG_MKDIR_ENV,
    shell: false,
    stdio: ["ignore", "ignore", "ignore"],
    // uid and gid are always passed so the child never inherits the caller's privileged group.
    uid,
    gid,
  };
}

export function createHarnessLogDirectoryAsAgent(
  path: string,
  uid: number,
  gid: number,
  spawnImpl: typeof spawn = spawn,
): Promise<void> {
  const options = spawnMkdirOptions(uid, gid);
  return new Promise((resolve, reject) => {
    let settled = false;
    let rejectAfterClose = false;
    let child: ChildProcess | undefined;
    const finishReject = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(harnessLogCustodyError(path));
    };
    const finishResolve = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve();
    };
    const childNeverStarted = (): boolean => {
      const processHandle = (child as (ChildProcess & { _handle?: unknown }) | undefined)?._handle;
      return child?.pid === undefined || processHandle === null;
    };
    const failAfterChildClose = () => {
      if (settled || rejectAfterClose) return;
      rejectAfterClose = true;
      if (child === undefined) {
        finishReject();
        return;
      }
      if (childNeverStarted()) {
        finishReject();
        return;
      }
      child.kill(LAUNCHCTL_KILL_SIGNAL);
    };
    const timer = setTimeout(failAfterChildClose, HARNESS_LOG_MKDIR_TIMEOUT_MS);
    try {
      child = spawnImpl("/bin/mkdir", ["-m", HARNESS_LOG_DIR_MODE_ARG, "--", path], options);
    } catch {
      finishReject();
      return;
    }
    child.on("error", failAfterChildClose);
    child.on("close", (code) => {
      if (settled) return;
      if (rejectAfterClose) {
        finishReject();
        return;
      }
      if (code === 0) {
        finishResolve();
      } else {
        finishReject();
      }
    });
  });
}

export async function ensureHarnessDaemonLogDir(
  harnessLogDir: string,
  uid: number,
  gid: number,
  ops: HarnessLogDirectoryOps = {
    lstat,
    createDirectoryAsAgent: createHarnessLogDirectoryAsAgent,
  },
): Promise<void> {
  const parent = dirname(harnessLogDir);
  let parentStats: HarnessLogDirectoryStats;
  try {
    parentStats = await ops.lstat(parent);
  } catch {
    throw harnessLogParentCustodyError(parent);
  }
  // The parent check pins the helper to the dedicated account home shape before root delegates creation.
  assertHarnessLogDirectoryParentCustody(parent, parentStats, uid);

  let stats: HarnessLogDirectoryStats | undefined;
  try {
    stats = await ops.lstat(harnessLogDir);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw harnessLogCustodyError(harnessLogDir);
    }
  }

  if (stats === undefined) {
    try {
      // Root delegates creation to the agent account and does not repair names inside the agent-owned home.
      await ops.createDirectoryAsAgent(harnessLogDir, uid, gid);
    } catch {
      throw harnessLogCustodyError(harnessLogDir);
    }
  }
  try {
    stats = await ops.lstat(harnessLogDir);
  } catch {
    throw harnessLogCustodyError(harnessLogDir);
  }
  // Acceptance is limited to real-directory shape plus agent uid ownership: the agent owns this directory and can change mode, group, or entries after protect returns, so root-side mode/group checks here would not be a durable control.
  assertHarnessLogDirectoryAgentCustody(harnessLogDir, stats, uid);
}

/**
 * Bug B (consistency): resolve the fortress path whose Castle Wall the
 * auto-provision flow ensures a policy daemon for AND arms. This flow ONLY runs
 * under `sudo sanctuary protect --hermes`, and under sudo `resolveStoragePath`/
 * `os.homedir()` resolve to ROOT (`/var/root/.sanctuary`), never the operator's
 * fortress -- the R2 trap. So this resolves sudo-aware exactly like install-boot
 * does: `SANCTUARY_STORAGE_PATH` if the operator set it, else the operator's own
 * `<operatorHome>/.sanctuary`. The SAME value is passed to `ensurePolicyDaemon`,
 * `arm --fortress`, and `disarm --fortress`, so all three target one fortress
 * end to end and a non-default fortress is never probed at the default socket.
 *
 * The default home must match refuseLinkedOperatorProvisionFortress in wrap/auto-provision.ts.
 * Exported (fix chokepoint) so the unit suite can prove the sudo-aware
 * resolution (operator home, never `/var/root`) and the env override directly.
 */
export function resolveWallFortressPath(
  env: { SANCTUARY_STORAGE_PATH?: string },
  operatorHome: string,
): string {
  const override = env.SANCTUARY_STORAGE_PATH;
  if (override !== undefined && override.length > 0) {
    return override;
  }
  return `${stripTrailingSlashes(operatorHome)}/.sanctuary`;
}

type OperatorTwinPlistReadResult =
  | { ok: true; content: string }
  | { ok: false; absent: boolean; problem: string };

type OperatorTwinPlistStats = {
  isFile(): boolean;
  uid: number;
  nlink: number;
  size: number;
};

type OperatorTwinPlistReadOps = {
  statFile?: (handle: Awaited<ReturnType<typeof open>>) => Promise<OperatorTwinPlistStats>;
};

async function readOperatorTwinPlistNoFollow(
  path: string,
  operatorUid: number,
  problemLabel: "restore_problem" | "stand_down_problem",
  ops: OperatorTwinPlistReadOps = {},
): Promise<OperatorTwinPlistReadResult> {
  const problem = (message: string) => `${problemLabel}: ${message}`;
  const noFollow =
    typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : undefined;
  if (noFollow === undefined) {
    return {
      ok: false,
      absent: false,
      problem: problem("this platform cannot no-follow verify the operator plist"),
    };
  }
  const nonBlock = typeof fsConstants.O_NONBLOCK === "number" ? fsConstants.O_NONBLOCK : 0;
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    // Restore reloads the existing plist only after a no-follow check that it still matches the snapshot; it does not create, replace or remove that file.
    handle = await open(path, fsConstants.O_RDONLY | noFollow | nonBlock);
    // Owner acceptance is decided from the opened descriptor's stat; tests inject this seam to model uid-0 ownership without host custody changes.
    const stats = await (ops.statFile ?? ((opened) => opened.stat()))(handle);
    if (!stats.isFile()) {
      return { ok: false, absent: false, problem: problem("operator plist is not a regular file") };
    }
    if (stats.uid !== operatorUid && stats.uid !== 0) {
      return {
        ok: false,
        absent: false,
        problem: problem("operator plist is not owned by the operator uid or root"),
      };
    }
    if (stats.nlink !== OPERATOR_TWIN_PLIST_SINGLE_LINK_COUNT) {
      return {
        ok: false,
        absent: false,
        problem: problem("operator plist must have exactly one directory entry"),
      };
    }
    if (stats.size > OPERATOR_TWIN_PLIST_MAX_BYTES) {
      return { ok: false, absent: false, problem: problem("operator plist exceeds the snapshot read bound") };
    }
    const buffer = Buffer.alloc(stats.size);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    const oneExtraByte = Buffer.alloc(1);
    const extra = await handle.read(oneExtraByte, 0, oneExtraByte.length, offset);
    if (extra.bytesRead > 0) {
      return { ok: false, absent: false, problem: problem("operator plist changed while being read") };
    }
    return { ok: true, content: buffer.subarray(0, offset).toString("utf8") };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return { ok: false, absent: true, problem: problem("operator plist is absent") };
    }
    return {
      ok: false,
      absent: false,
      problem: problem(`could not no-follow verify operator plist: ${describeUntrusted(err)}`),
    };
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

export async function readOperatorTwinPlistSnapshotForStandDown(
  path: string,
  operatorUid: number,
): Promise<string | undefined> {
  const read = await readOperatorTwinPlistNoFollow(path, operatorUid, "stand_down_problem");
  if (read.ok) return read.content;
  if (read.absent) return undefined;
  throw new Error(read.problem);
}

export async function verifyOperatorTwinPlistForRestore(
  path: string,
  expectedContent: string,
  operatorUid: number,
  ops: OperatorTwinPlistReadOps = {},
): Promise<{ ok: true } | { ok: false; problem: string }> {
  const read = await readOperatorTwinPlistNoFollow(path, operatorUid, "restore_problem", ops);
  if (!read.ok) return { ok: false, problem: read.problem };
  if (read.content !== expectedContent) {
    return { ok: false, problem: "restore_problem: operator plist bytes changed before restore" };
  }
  return { ok: true };
}

export function operatorTwinStandDownOpsForProvision(input: {
  consoleOwnerUid: number;
  runLaunchctl?: OperatorTwinStandDownOps["runLaunchctl"];
  sleepMs?: OperatorTwinStandDownOps["sleepMs"];
  notify?: OperatorTwinStandDownOps["notify"];
}): OperatorTwinStandDownOps {
  return {
    readFile: async (path) => {
      return await readOperatorTwinPlistSnapshotForStandDown(path, input.consoleOwnerUid);
    },
    verifyPlistForRestore: verifyOperatorTwinPlistForRestore,
    runLaunchctl: input.runLaunchctl ?? ((args) => runLaunchctlWithTimeout(args)),
    sleepMs: input.sleepMs ?? ((ms) => new Promise<void>((resolve) => setTimeout(resolve, ms))),
    notify: input.notify ?? (() => undefined),
  };
}

/**
 * Poll a daemon socket until `probe` answers, or a bounded budget elapses
 * (Bug B). After install-boot proves a STABLE pid, the policy daemon still needs
 * a moment to bind its Unix socket; poll (not sleep-then-check-once) so a fast
 * bind returns promptly and a never-binding daemon fails closed at the budget.
 * Never throws (the probe itself is fail-closed).
 */
async function pollSocketReachable(
  socketPath: string,
  probe: (socketPath: string) => Promise<boolean>,
  budgetMs: number,
): Promise<boolean> {
  const deadline = Date.now() + budgetMs;
  for (;;) {
    if (await probe(socketPath)) {
      return true;
    }
    if (Date.now() >= deadline) {
      return false;
    }
    await new Promise((resolveSleep) => setTimeout(resolveSleep, 250));
  }
}

// FIX R1 (BLOCKER, 2026-07-07 fix-round 2): the real endpoint hosts Hermes
// needs to reach, so `preArmEndpoints`/`postArmEndpoints` below supply a
// non-empty, meaningful probe list instead of `[]`. `verify.ts`'s fail-closed
// empty-list guard means an empty list here would abort/disarm every real
// run, so this list must stay accurate as Hermes' real dependencies.
//
// Re-gate 1 (commit 636f6051) found the PRIOR probe overclaimed: it ran a
// root TCP connect and called that "the re-homed agent can reach this
// endpoint" -- a root socket connecting proves nothing about what the new,
// unprivileged uid can reach, because this whole module runs in-process
// inside the ROOT `sanctuary protect` process (no setuid/seteuid/launchctl
// asuser boundary crosses before the probe runs). The fix is HONESTY, not a
// weaker check: this module now only claims what root can actually prove
// from here -- (1) the hostname resolves via DNS (name resolution does not
// depend on the calling uid, so this is a true statement about ANY caller,
// not an overclaim), and (2) each moved credential is genuinely present and
// readable BY THE TARGET UID (checked via `stat`, not assumed via a root
// `access()` call -- see `credentialReadableAsUidDecision` below). Proving that the
// re-homed agent, running AS the new uid, actually reaches these hosts
// end-to-end is the Erik-present drill's job, never this module's.
// ONE LIST, TWO CONSUMERS (confined-agent egress design, section 3.1): the
// DNS-probe host list is DERIVED from the same `HarnessEndpointSet` the
// rule-provisioning step publishes signed allow rules from
// (`castle-wall/provision/egress.ts`), so the granted set and the probed set
// can never drift. MED-1: the previous hand-maintained copy of this list
// carried `www.googleapis.com`, Google's SHARED multi-API gateway; the
// endpoint set now declares the PER-SERVICE Google hosts instead (Gmail,
// Calendar, OAuth) -- see HERMES_ENDPOINT_SET for the honesty notes.
const HERMES_ENDPOINT_HOSTS: ReadonlyArray<{ name: string; host: string }> = Object.freeze(
  HERMES_ENDPOINT_SET.endpoints.map(({ name, host }) => ({ name, host })),
);

/**
 * DNS-resolves-only reachability probe for one hostname (fix R1). This is
 * deliberately NOT a TCP connect: a TCP connect made by this (root) process
 * proves nothing about whether the re-homed agent, running as a DIFFERENT
 * (unprivileged) uid, can reach the same host -- a root socket is not
 * uid-scoped and would silently overclaim end-to-end reachability. DNS
 * resolution is not uid-scoped either, so it makes no false claim: it only
 * confirms the hostname is resolvable from this host/network right now,
 * which is a real (if narrow) precondition for the agent reaching it later.
 * Fail-closed: any resolution error (including timeout) resolves false,
 * never throws.
 */
export function dnsResolvesProbe(host: string): () => Promise<boolean> {
  return async () => {
    try {
      const addresses = await dnsResolve(host);
      return addresses.length > 0;
    } catch {
      return false;
    }
  };
}

/**
 * FIX G1 (HIGH, 2026-07-07 re-gate 3 / fix-round 3): pure decision logic
 * behind the `disarm` op's exit-code check (chokepoint seam, mirroring the
 * existing R1/R2 pattern of exporting the pure decision behind a real-ops
 * closure so the unit suite can drive every branch directly). `runDisable`
 * (`cli/castle-wall.js`) RETURNS a numeric exit code on failure -- it does
 * NOT throw -- exactly like `runEnable`, which `arm` above already checks
 * via `code === 0`. Before this fix, `disarm`'s closure discarded the
 * returned code entirely, so a FAILED disable resolved WITHOUT throwing;
 * `orchestrate.ts`'s post-arm rollback only routes to the loud
 * `armed-rollback-failed` outcome when `ops.disarm()` THROWS, so a silently-
 * swallowed failure instead fell through to `armed-then-rolled-back`
 * ("only enforcement came down, agent still runs") while the wall could
 * STILL BE ARMED -- a falsely-green drill, exactly the outcome the re-gate
 * exists to catch. Returns the `Error` to throw on a nonzero code, or
 * `undefined` on success (code 0) -- never throws itself, so it stays a
 * pure value-in/value-out decision the caller chooses to throw.
 */
export function disarmExitCodeDecision(code: number): Error | undefined {
  return code === 0 ? undefined : new Error(`castle-wall disable exited ${code}`);
}

/** Throws iff {@link disarmExitCodeDecision} decides the exit code is a failure. */
function throwIfDisarmFailed(code: number): void {
  const err = disarmExitCodeDecision(code);
  if (err !== undefined) {
    throw err;
  }
}

/**
 * Pure decision logic behind "is this moved credential path readable by the
 * target uid" (fix R1 chokepoint seam): given a `stat` result (or `undefined`
 * for ENOENT) and the target uid, decide whether the credential counts as
 * present-and-readable. Exported so the real-ops unit-test suite can drive
 * every branch (ENOENT, owner match, group/other read bits, owner mismatch
 * with no read bits) without touching a real filesystem.
 *
 * Fail-closed semantics:
 *   - `undefined` (ENOENT: the path does not exist) -> `false`. This is a
 *     deliberate tightening from the pre-fix-round-2 probe, which treated an
 *     ABSENT moved credential as "reachable" -- exactly the F7/R1 symptom
 *     this probe exists to catch. A credential that was supposed to move but
 *     did not must fail the probe, not pass it.
 *   - the single applicable POSIX permission class (owner if the uid matches,
 *     else group if the gid matches, else other) has its read bit set ->
 *     readable. The class is resolved FIRST and only that class's bits are
 *     consulted: POSIX makes the first matching class authoritative (a group
 *     member does not additionally inherit "other" bits), so this never falls
 *     through from a group match with the group-read bit clear into the
 *     world-readable check. Production custody always chowns to the target
 *     uid, so the owner-match branch is the one that actually fires
 *     post-re-home; the group/other branches exist so the seam is honest
 *     about what POSIX permission bits actually allow.
 *   - FIX (round 5, item a): a DIRECTORY-shaped credential (e.g.
 *     `.hermes/google-mcp-creds/`, `.workspace-mcp/cli-tokens/`) additionally
 *     requires the EXECUTE/traverse bit of the applicable class. A directory
 *     with the read bit but not the execute bit (e.g. mode 0600) is only
 *     listable-if-you-can-enter; the agent CANNOT enter it to open the
 *     credential files inside, so a read-only directory must fail the probe.
 *     Files need read alone; dirs need read AND execute.
 *   - anything else -> `false`.
 */
export function credentialReadableAsUidDecision(
  statResult: { uid: number; gid: number; mode: number; isDirectory?: boolean } | undefined,
  targetUid: number,
  targetGid?: number,
): boolean {
  if (statResult === undefined) {
    return false;
  }
  const { uid, gid, mode, isDirectory } = statResult;
  const cls = applicablePermClass({ uid, gid }, targetUid, targetGid);
  if ((mode & cls.read) === 0) {
    return false;
  }
  // FIX (round 5, item a): a directory the agent cannot traverse (no execute
  // bit for its class) cannot yield its contents even though its read bit is
  // set -- fail closed. Files are readable on the read bit alone.
  if (isDirectory === true) {
    return (mode & cls.exec) !== 0;
  }
  return true;
}

/**
 * Resolve the single applicable POSIX permission-bit pair (read + execute)
 * for `targetUid`/`targetGid` against a file owned by `uid`/`gid`. Owner ->
 * group -> other, first match wins (a group member never additionally
 * inherits "other" bits). Shared by {@link credentialReadableAsUidDecision}
 * and {@link pathTraversableByUidDecision} so both agree on which class
 * governs.
 */
function applicablePermClass(
  owner: { uid: number; gid: number },
  targetUid: number,
  targetGid?: number,
): { read: number; exec: number } {
  if (owner.uid === targetUid) {
    return { read: 0o400, exec: 0o100 };
  }
  if (targetGid !== undefined && owner.gid === targetGid) {
    return { read: 0o040, exec: 0o010 };
  }
  return { read: 0o004, exec: 0o001 };
}

/**
 * FIX (round 5, item N1): pure decision for "can the target uid TRAVERSE
 * (enter) this directory" -- the execute bit of its applicable POSIX class.
 * A root `stat()` of a deep credential leaf bypasses ancestor DAC, so the
 * readable-by-uid probe would otherwise go green over a re-home whose
 * intermediate directories the agent cannot actually enter (e.g. a root-owned
 * 0700 `.hermes/` the agent has no execute bit on). Exported so the seam can
 * drive every class/bit combination directly.
 */
export function pathTraversableByUidDecision(
  statResult: { uid: number; gid: number; mode: number } | undefined,
  targetUid: number,
  targetGid?: number,
): boolean {
  if (statResult === undefined) {
    return false;
  }
  const cls = applicablePermClass(statResult, targetUid, targetGid);
  return (statResult.mode & cls.exec) !== 0;
}

/**
 * "Moved credential file is present and readable by the target (re-homed
 * agent's) uid" probe (fix R1, replaces the fix-round-1 `access()`-based
 * probe). Uses `stat` (not `access`, which as root would report every file
 * "accessible" regardless of mode -- root bypasses the permission bits
 * `access()` would otherwise check) so the decision is driven by the actual
 * owner/mode bits via `credentialReadableAsUidDecision`, never by root's own
 * unrestricted read capability. ENOENT resolves `false` (fail-closed: an
 * absent moved credential is exactly the F7 symptom this probe backstops,
 * never a silent pass).
 */
function credentialReadableProbe(
  path: string,
  targetUid: number,
  targetGid?: number,
  traverseFrom?: string,
): () => Promise<boolean> {
  return async () => {
    try {
      // FIX (round 5, item N1): before trusting the leaf's own owner/mode
      // bits, confirm the target uid can TRAVERSE every ancestor directory
      // from `traverseFrom` down to the leaf's parent. This process runs as
      // ROOT, and root's `stat()` bypasses ancestor DAC, so without this walk
      // a root-owned non-traversable intermediate dir (the exact shape
      // `move()`'s recursive mkdir creates) would let verify go green over a
      // re-home the agent cannot actually reach.
      if (traverseFrom !== undefined) {
        const traversable = await ancestorsTraversableByUid(path, traverseFrom, targetUid, targetGid);
        if (!traversable) {
          return false;
        }
      }
      // FIX (round 5 / R2-4): lstat (no-follow) the leaf and fail closed if
      // it is a symlink. A re-homed credential must be a REAL file/dir
      // physically resident on the dedicated account -- if the leaf is a
      // symlink, `move`'s `rename` relocated only the LINK and the secret
      // data still lives at the (operator-owned, or now-dangling) target the
      // agent cannot read. A root `stat` would FOLLOW the link and report the
      // target's bits, greening verify over a re-home that never actually
      // moved the secret onto the isolated account. lstat === stat for a real
      // file/dir, so this only tightens the symlink case.
      const st = await lstat(path);
      if (st.isSymbolicLink()) {
        return false;
      }
      const leafOk = credentialReadableAsUidDecision(
        { uid: st.uid, gid: st.gid, mode: st.mode, isDirectory: st.isDirectory() },
        targetUid,
        targetGid,
      );
      if (!leafOk) {
        return false;
      }
      // FIX (round 5 / R6-1): for a DIRECTORY credential, the leaf's own bits
      // are not enough -- the SECRET lives in the files INSIDE it. R2-4 only
      // rejected a symlink AT the leaf; a directory whose inner secret file is
      // a symlink out of the moved tree (e.g. `google-mcp-creds/token.json` ->
      // an operator-owned file) still passed, so verify greenlit an
      // armed-but-bricked re-home the agent uid cannot actually read. Recurse:
      // reject any inner symlink (its data did not physically move onto the
      // account) and require every inner file readable + every inner dir
      // traversable by the target uid.
      if (st.isDirectory()) {
        return directoryTreeReadableByUid(path, targetUid, targetGid);
      }
      return true;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "ENOENT") {
        // Fail-closed (fix R1): the fix-round-1 probe treated ENOENT as
        // "reachable" (true), which fail-opened on the exact defect it was
        // meant to backstop -- a credential that should have moved but did
        // not. An absent credential is never a pass.
        return false;
      }
      // Any other stat error (permission denied on a parent directory, etc.)
      // is fail-closed the same way: unknown state is never a pass.
      return false;
    }
  };
}

/**
 * FIX (round 5 / R6-1): recursively confirm every entry inside a moved
 * DIRECTORY credential is readable BY THE TARGET UID and physically present on
 * the isolated account. Fail-closed (no-follow) on: any stat/readdir error, ANY
 * symbolic link (its data lives outside the moved tree the agent cannot read --
 * the R2-4 rationale one level down), an inner directory the target uid cannot
 * traverse, or an inner regular file it cannot read. Exported so the seam can
 * drive the inner-symlink case directly.
 */
export async function directoryTreeReadableByUid(
  dir: string,
  targetUid: number,
  targetGid?: number,
): Promise<boolean> {
  const { readdir } = await import("node:fs/promises");
  const { join } = await import("node:path");
  let entries: string[];
  try {
    entries = await readdir(dir);
  } catch {
    return false;
  }
  for (const name of entries) {
    const child = join(dir, name);
    let st;
    try {
      st = await lstat(child);
    } catch {
      return false;
    }
    if (st.isSymbolicLink()) {
      return false;
    }
    const bits = { uid: st.uid, gid: st.gid, mode: st.mode, isDirectory: st.isDirectory() };
    if (!credentialReadableAsUidDecision(bits, targetUid, targetGid)) {
      return false;
    }
    if (st.isDirectory() && !(await directoryTreeReadableByUid(child, targetUid, targetGid))) {
      return false;
    }
  }
  return true;
}

/**
 * FIX (round 5, item N1): every directory from `traverseFrom` down to the
 * leaf's PARENT (inclusive) must be enterable by the target uid, or the agent
 * cannot open the credential even though root can `stat()` it. `lstat` (no
 * follow) is used so a symlink smuggled in as an ancestor is treated as a
 * non-directory and fails closed rather than being silently followed out of
 * the account home. Exported so the seam can drive the ancestor-walk directly.
 * Returns false (fail-closed) on any stat error, a non-directory ancestor, a
 * leaf that is not under `traverseFrom`, or any ancestor the target uid cannot
 * traverse.
 */
export async function ancestorsTraversableByUid(
  leafPath: string,
  traverseFrom: string,
  targetUid: number,
  targetGid?: number,
): Promise<boolean> {
  const parent = dirname(leafPath);
  const rel = relative(traverseFrom, parent);
  // A leaf outside `traverseFrom` (rel starts with "..") is not something we
  // can reason about -- fail closed rather than skip the check.
  if (rel.startsWith("..")) {
    return false;
  }
  const segments = rel.length === 0 ? [] : rel.split(sep);
  const chain: string[] = [traverseFrom];
  let current = traverseFrom;
  for (const seg of segments) {
    current = `${current}/${seg}`;
    chain.push(current);
  }
  for (const dir of chain) {
    let st;
    try {
      st = await lstat(dir);
    } catch {
      return false;
    }
    if (!st.isDirectory()) {
      return false;
    }
    if (!pathTraversableByUidDecision({ uid: st.uid, gid: st.gid, mode: st.mode }, targetUid, targetGid)) {
      return false;
    }
  }
  return true;
}

/**
 * FIX G5 (MEDIUM, 2026-07-07 re-gate 3 / fix-round 3): every moved-credential
 * dest-relative path the Hermes re-home adapter actually moves (fix-round 2's
 * `HERMES_ENDPOINT_HOSTS`/probe list checked ONLY `.hermes/.env`, while the
 * doc comments above claimed "each moved credential present-and-readable").
 * `auth.json`, `config.yaml`, the Google OAuth credentials, and the
 * workspace-mcp tokens could be moved-but-unreadable-by-uid while DNS +
 * `.env` still passed, so verify went green over a broken re-home. Derived
 * DIRECTLY from `hermesRehomeAdapter.pathsToRehome`'s `isSecret` entries
 * (rather than a second, hand-maintained list) so this can never silently
 * drift out of sync with what re-home actually moves; the adapter takes an
 * `operatorHome` argument only to build its (unused here) `sourcePath`, so
 * an empty string is passed and only `destRelativePath` is read.
 *
 * Exported (fix chokepoint, 2026-07-07 re-gate 3) so the real-ops unit suite
 * can assert this list stays in lockstep with `hermesRehomeAdapter` and
 * covers every secret path, not just `.env`.
 */
export function allHermesCredentialDestPaths(): string[] {
  return hermesRehomeAdapter
    .pathsToRehome("")
    .filter((entry) => entry.isSecret)
    .map((entry) => entry.destRelativePath);
}

/**
 * FIX F-ALREADYDEDICATED (HIGH, Mini1 confined-Hermes drill 2026-07-26): the
 * credential set the pre-arm/post-arm verify must probe, resolved for BOTH
 * provisioning paths rather than only the fresh one.
 *
 * R6-5 threaded the ACTUALLY-MOVED set through the fresh path so a legitimate
 * partial Hermes install (no Google Workspace MCP, no OAuth login) could arm.
 * The alreadyDedicated path -- every SECOND and later `protect` run -- left it
 * `undefined` and fell back to `allHermesCredentialDestPaths()`, the full
 * static adapter list. On hardware that meant the first arm succeeded and
 * every re-run refused at verify-before-arm on four credentials the install
 * had never had (`.hermes/auth.json`, `.google_workspace_mcp/credentials`,
 * `.workspace-mcp/cli-tokens`, `.hermes/google-mcp-creds`), printing a remedy
 * the operator could not act on. That is what left the exclusive-egress gate
 * unarmable.
 *
 * The fix keeps the invariant and does NOT widen the check: re-home did not
 * run on this path, so "what was actually moved" is recovered by OBSERVING the
 * account instead of assuming a list. Every adapter secret path that is
 * PRESENT on the account is probed for readable-by-agent-uid exactly as
 * before, so a moved-but-unreadable credential still fails closed; only paths
 * that are genuinely absent are dropped. Presence is checked NO-FOLLOW, so a
 * dangling symlink at a credential path counts as present and is probed (and
 * fails) rather than silently vanishing from the verified set. An account with
 * NO credential present returns `[]`, which the R7-2 guard in
 * {@link hermesEndpointProbes} turns into a synthetic always-false probe --
 * arming over an agent with nothing to confine stays refused.
 */
export async function resolveCredentialDestPathsToVerify(input: {
  /** The `moved` + `isSecret` dest paths this run re-homed, or undefined when re-home did not run. */
  movedThisRun: string[] | undefined;
  newAccountHome: string;
  /** No-follow presence check (production: `pathExistsNoFollow`). */
  existsNoFollow: (path: string) => Promise<boolean>;
}): Promise<string[]> {
  if (input.movedThisRun !== undefined) return input.movedThisRun;
  const accountBase = stripTrailingSlashes(input.newAccountHome);
  const observed: string[] = [];
  for (const destRelativePath of allHermesCredentialDestPaths()) {
    if (await input.existsNoFollow(`${accountBase}/${destRelativePath}`)) {
      observed.push(destRelativePath);
    }
  }
  return observed;
}

/**
 * Build the real, injected pre-arm/post-arm endpoint probe list for Hermes.
 * Exported (fix chokepoint, 2026-07-07 re-gate 3) so the real-ops unit suite
 * can drive the FULL probe list (DNS hosts + every credential path) against
 * a real disposable tmpdir and assert an unreadable non-.env credential
 * fails the aggregate verify, not just `.hermes/.env`.
 */
export function hermesEndpointProbes(
  newAccountHome: string,
  targetUid: number,
  targetGid: number,
  credentialDestPaths?: string[],
): EndpointProbeTarget[] {
  const targets: EndpointProbeTarget[] = HERMES_ENDPOINT_HOSTS.map(({ name, host }) => ({
    name: `${name} (DNS-resolves)`,
    probe: dnsResolvesProbe(host),
  }));
  // FIX G5: probe EVERY moved credential path for readable-by-target-uid,
  // not just `.hermes/.env` -- fail-closed if any is unreadable, so a
  // broken re-home of a non-.env credential can no longer sail through
  // verify while only the .env probe was checked.
  //
  // FIX (round 5, item N1): the probe walks every ancestor from the
  // account-home BASE (`dirname(newAccountHome)`) down to each credential,
  // requiring the target uid can traverse each one -- so a root-owned,
  // non-traversable intermediate directory fails the probe instead of
  // sailing through on root's ancestor-bypassing `stat()`.
  //
  // FIX (round 5, item R6-5): probe the credentials re-home ACTUALLY moved,
  // not the full static adapter list. A legitimate partial Hermes install
  // (e.g. no Google Workspace MCP, so `google-mcp-creds`/`cli-tokens`/
  // `credentials` are `skipped-absent`) would otherwise fail verify on the
  // absent-credential probes and could NEVER arm. `credentialDestPaths` is
  // the `moved` set threaded from the re-home results.
  //
  // FIX F-ALREADYDEDICATED: PRODUCTION NOW ALWAYS SUPPLIES A MEASURED SET --
  // `resolveCredentialDestPathsToVerify` observes the account on the
  // alreadyDedicated path, so the `?? allHermesCredentialDestPaths()` fallback
  // below is a defensive last resort for a caller with no knowledge at all,
  // not a live path. It WAS live, and it is why every second `protect` run
  // refused on credentials the install had never had.
  const destPaths = credentialDestPaths ?? allHermesCredentialDestPaths();
  const traverseFrom = dirname(newAccountHome);
  for (const destRelativePath of destPaths) {
    targets.push({
      name: `moved credential present + readable by agent uid (${destRelativePath})`,
      probe: credentialReadableProbe(`${newAccountHome}/${destRelativePath}`, targetUid, targetGid, traverseFrom),
    });
  }
  // FIX (round 5 / R7-2): a FRESH provision that re-homed ZERO secrets (an
  // EXPLICIT empty moved-set -- distinct from `undefined`, the alreadyDedicated
  // path that falls back to the full adapter set above) must NOT arm with a
  // vacuous credential gate. The R6-5 `?? full` fallback does not catch this,
  // because `[] ?? full` is `[]` (an empty array is not nullish), so the loop
  // above would add zero credential probes and verify would pass on the DNS
  // probes alone -- arming over an agent with no secrets to confine. Push a
  // synthetic fail-closed probe so verify aborts instead (a Hermes install
  // with none of its secret files present is not a valid armed state).
  if (credentialDestPaths !== undefined && credentialDestPaths.length === 0) {
    targets.push({
      name: "no credential was re-homed onto the account (nothing to confine)",
      probe: async () => false,
    });
  }
  return targets;
}

/**
 * FIX R1: fail-closed wrapper around `hermesEndpointProbes` for the
 * (should-never-happen) case where the target agent uid/gid has not been
 * resolved yet when the orchestrator calls `preArmEndpoints`/
 * `postArmEndpoints`. Returning `[]` here would trigger `verify.ts`'s own
 * fail-closed empty-list guard (abort/fast-disarm), which is the correct
 * outcome -- silently falling back to the CONSOLE owner's uid would instead
 * make the credential-readable probe check the WRONG identity and could
 * fail-open by reporting "readable" against an identity nothing was actually
 * re-homed to.
 */
function resolveEndpointProbes(
  newAccountHome: string,
  targetUidGid: { uid: number; gid: number } | undefined,
  movedCredentialDestPaths?: string[],
): EndpointProbeTarget[] {
  if (targetUidGid === undefined) {
    return [];
  }
  // FIX (round 5 / R6-5): pass the credentials re-home actually moved (or
  // undefined on the alreadyDedicated path, where the full adapter set is the
  // right expectation).
  return hermesEndpointProbes(newAccountHome, targetUidGid.uid, targetUidGid.gid, movedCredentialDestPaths);
}

/**
 * FIX R2 (HIGH, 2026-07-07 fix-round 2): the operator's resolved identity
 * when this process is running under `sudo` (which it must be, given the
 * root check just above every call site of this type). Under sudo,
 * `os.homedir()`/`os.userInfo()` report ROOT (`/var/root`, uid/gid 0), not
 * the operator who typed `sudo sanctuary protect --hermes` -- see
 * `resolveSudoIdentityDecision` below for the pure decision logic this
 * wraps.
 */
export interface OperatorIdentity {
  uid: number;
  gid: number;
  home: string;
}

// `resolveSudoIdentityDecision` (the R2/G4 sudo-identity chokepoint) moved
// VERBATIM to `../castle-wall/provision/fortress-custody.ts` so the custody
// repair verb + normalize chokepoint (which the CLI layers call) can share
// the SAME fail-closed resolution without an import cycle (cli ->
// wrap/auto-provision would cycle through wrap/preflight -> cli). Re-exported
// here for the historical import sites (wrap/preflight + tests).
export { resolveSudoIdentityDecision };

/**
 * Resolve the operator's identity + home directory, sudo-aware (fix R2).
 * Fails closed (returns `undefined`) if `SUDO_UID`/`SUDO_GID` are absent or
 * malformed, or if the operator's home directory cannot be looked up via
 * `dscl` -- callers must refuse to proceed rather than fall back to root's
 * own `homedir()`/`userInfo()`.
 */
async function resolveOperatorIdentity(): Promise<OperatorIdentity | undefined> {
  const sudoIdentity = resolveSudoIdentityDecision(process.env);
  if (sudoIdentity === undefined) {
    return undefined;
  }
  // Prefer resolving the home directory by NAME via dscl (matches the
  // established pattern in cli/castle-wall-boot.ts's `deriveOperatorHome`);
  // SUDO_USER may be absent on some invocations even when SUDO_UID/GID are
  // set, so fall back to looking the account up by uid.
  const home = await lookupHomeDirectory(sudoIdentity.user, sudoIdentity.uid);
  if (home === undefined) {
    return undefined;
  }
  return { uid: sudoIdentity.uid, gid: sudoIdentity.gid, home };
}

const DSCL_SEARCH_UNIQUE_ID_RECORD_LINE_RE = /^(.+?)\s+UniqueID\s*=\s*(.*)$/;
const DSCL_UNIQUE_ID_VALUE_RE = /^(?:"(-?\d+)"|(-?\d+))$/;

interface DsclSearchAccountRecord {
  readonly accountName: string;
  readonly uid: number;
}

function parseDsclSearchUidValue(rawValue: string): number | undefined {
  const match = DSCL_UNIQUE_ID_VALUE_RE.exec(rawValue);
  if (match === null) return undefined;
  const uid = Number(match[1] ?? match[2]);
  return Number.isSafeInteger(uid) ? uid : undefined;
}

function parseDsclSearchAccountRecordAt(
  lines: readonly string[],
  lineIndex: number,
): { readonly value: DsclSearchAccountRecord; readonly nextLineIndex: number } | undefined {
  const line = lines[lineIndex]!;
  if (/^\s/.test(line)) return undefined;
  const match = DSCL_SEARCH_UNIQUE_ID_RECORD_LINE_RE.exec(line);
  if (match === null) return undefined;
  const accountName = match[1]!.trimEnd();
  if (accountName.length === 0) return undefined;

  const rawValue = match[2]!.trim();
  const sameLineUid = parseDsclSearchUidValue(rawValue);
  if (sameLineUid !== undefined) {
    return { value: { accountName, uid: sameLineUid }, nextLineIndex: lineIndex + 1 };
  }
  if (rawValue !== "(") return undefined;

  const values: string[] = [];
  let cursor = lineIndex + 1;
  while (cursor < lines.length) {
    const trimmed = lines[cursor]!.trim();
    cursor += 1;
    if (trimmed.length === 0) continue;
    if (trimmed === ")") {
      if (values.length !== 1) return undefined;
      const uid = parseDsclSearchUidValue(values[0]!);
      if (uid === undefined) return undefined;
      return { value: { accountName, uid }, nextLineIndex: cursor };
    }
    values.push(trimmed);
  }
  return undefined;
}

/**
 * Parse the record names out of `dscl . -search /Users UniqueID <n>` output.
 * The parser uses the shared no-residue dscl discipline: unparsed output is not
 * evidence of absence, so non-empty unfamiliar lines throw instead of returning
 * an empty holder list.
 */
export function parseDsclSearchAccountNames(stdout: string, searchedUid: number): string[] {
  if (!Number.isSafeInteger(searchedUid)) {
    throw new AccountUidEnumerationError(
      `Refusing to trust dscl . -search /Users UniqueID <uid>: searched uid must be a safe integer ` +
        `(got ${String(searchedUid)}).`,
    );
  }
  const records = parseDsclOutputWithNoUnparsedResidue(
    stdout,
    `dscl . -search /Users UniqueID ${searchedUid}`,
    parseDsclSearchAccountRecordAt,
  );
  for (const record of records) {
    if (record.uid !== searchedUid) {
      throw new AccountUidEnumerationError(
        `Refusing to trust dscl . -search /Users UniqueID ${searchedUid}: record ` +
          `${JSON.stringify(record.accountName)} reported UniqueID=${describeUntrusted(record.uid)}, expected ${searchedUid}. ` +
          `Search output must prove the requested name-to-uid binding.`,
      );
    }
  }
  return records.map((record) => record.accountName);
}

/** Look up a NFSHomeDirectory by account name (preferred) or uid, via dscl. Fail-closed: any error or unparsed output resolves undefined. */
async function lookupHomeDirectory(user: string | undefined, uid: number): Promise<string | undefined> {
  try {
    if (user !== undefined) {
      const { stdout } = await execFileAsync("/usr/bin/dscl", [".", "-read", `/Users/${user}`, "NFSHomeDirectory"]);
      const match = /NFSHomeDirectory:\s*(\S+)/.exec(stdout);
      if (match) return match[1];
    }
    const { stdout: searchOut } = await execFileAsync("/usr/bin/dscl", [
      ".",
      "-search",
      "/Users",
      "UniqueID",
      String(uid),
    ]);
    // FIX (round 5, item N4): parse the parenthesized dscl -search output
    // shape (the pre-fix same-line-digits regex never matched it).
    const [accountName] = parseDsclSearchAccountNames(searchOut, uid);
    if (accountName === undefined) return undefined;
    const { stdout } = await execFileAsync("/usr/bin/dscl", [
      ".",
      "-read",
      `/Users/${accountName}`,
      "NFSHomeDirectory",
    ]);
    const match = /NFSHomeDirectory:\s*(\S+)/.exec(stdout);
    return match?.[1];
  } catch {
    return undefined;
  }
}

/** Options threaded in from `runWrap` for the Hermes v1 auto-provision call. */
export interface RunAutoProvisionForWrapOptions {
  /** Whether this run's stdin is a TTY (privileged sub-steps refuse otherwise, fix H4). */
  isTty: boolean;
  /** `--provision-agent-account[=name]` pre-answer (fix L2: pre-answers the CHOICE only). Undefined = not passed. */
  preAnsweredProvision?: boolean;
  /** Explicit operator delegation from `protect --agent-guided`; allows the
   * printed plan to continue on a non-TTY while root/sudo remains required. */
  agentGuided?: boolean;
  /** Absolute path to the running Sanctuary CLI binary for install-boot's LaunchDaemon argv. */
  cliBinary?: string;
  /** Print function for operator-facing output (defaults to console.error, matching the rest of wrap/cli.ts's stderr convention). */
  print?: (line: string) => void;
  /** Optional already-unlocked audit sink for the liveness probe cycle. */
  auditLog?: TelegramLivenessProbeAuditSink;
  /** Stop the wrap-started transient Castle Wall daemon before installing the persistent boot service. */
  stopTransientCastleWallDaemon?: () => Promise<void>;
  /**
   * Called immediately before the provisioning orchestrator's first privileged
   * write. Returning false aborts before account/re-home/Castle Wall mutation.
   */
  beforeFirstMutation?: () => boolean | Promise<boolean>;
  /** Override for `process.getuid` (tests only; production leaves this undefined). */
  getuid?: () => number;
  /** Override for the resolved operator identity (tests only; production leaves this undefined and resolves via SUDO_UID/GID/USER). */
  resolveOperatorIdentity?: () => Promise<OperatorIdentity | undefined>;
  /**
   * Override for the end-of-flow custody-normalize chokepoint (tests only;
   * production leaves this undefined and uses {@link normalizeFortressCustody}).
   */
  normalizeFortressCustody?: (
    input: NormalizeFortressCustodyInput,
  ) => Promise<NormalizeFortressCustodyOutcome>;
  /**
   * Unified Protect Slice 5 S5-6: fine-grained (exclusive-egress) mode. The
   * harness is PARK-installed (S5-5 barrier form) and the exclusive-egress
   * arming stage (gate generation + release barrier) runs after the coarse
   * stages prove live. Off by default (coarse drill-proven path unchanged).
   */
  exclusiveEgress?: boolean;
  /**
   * Explicitly allow re-home to move a source over an occupied destination.
   * The destination is first preserved as a dated sibling and restored on any
   * later abort. Unset/false refuses dual source+destination presence before
   * backup or move.
   */
  overwriteDestination?: boolean;
}

/**
 * Result surfaced back to `runWrap` so it can fold a short status line into
 * its own success banner without ever claiming "protected" on anything less
 * than the existing armed-evidence honesty gate.
 */
export interface AutoProvisionSummary {
  ran: boolean;
  /** Set when provisioning threw after it may have changed the machine; its outcome is unknown. Must match wrap/cli.ts. */
  provisionThrew?: true;
  outcome?: ProvisionFlowOutcome;
  custodyNormalize?: NormalizeFortressCustodyOutcome;
}

export function policyDaemonInstallBootArgs(
  fortressPath: string,
  _cliBinary?: string,
): string[] {
  // install-boot snapshots the verified runtime embedded in the signed app.
  // `--binary` is deliberately retired and parseBootArgs rejects it, so the
  // auto-provision path must never forward the running CLI path here.
  return ["--fortress", fortressPath];
}

// `resolveGateDaemonArgvPrefix` moved to `../egress-gate/gate-daemon.ts` so the
// boot self-heal (`startExclusiveEgressBootSupervisor`) can share the SAME
// chokepoint without an import cycle (wrap -> egress-gate/arming-wiring ->
// wrap). Imported above and re-exported here for the historical import site
// (tests + external callers import it from this module).
export { resolveGateDaemonArgvPrefix };

export interface AutoProvisionPolicyDaemonSignals {
  socketReachable: boolean;
  diskForThisFortress: boolean;
  readyForThisFortress: boolean;
  plistPresent: boolean;
  loadedState: { loaded: boolean; fortressPath: string | null };
  fortressPath: string;
}

export function resolvePolicyDaemonActionForAutoProvision(
  signals: AutoProvisionPolicyDaemonSignals,
): PolicyDaemonAction {
  const loadedForThisFortress =
    signals.loadedState.loaded && signals.loadedState.fortressPath === pathResolve(signals.fortressPath);
  const forThisFortress =
    signals.diskForThisFortress && (!signals.loadedState.loaded || loadedForThisFortress);
  const forAnyFortress = signals.plistPresent || signals.loadedState.loaded;
  return resolvePolicyDaemonAction({
    socketReachable: signals.socketReachable,
    bootServiceForThisFortress: forThisFortress,
    bootServiceReadyForThisFortress: signals.readyForThisFortress,
    bootServiceLoadedForThisFortress: signals.diskForThisFortress && loadedForThisFortress,
    bootServiceForAnyFortress: forAnyFortress,
  });
}

/** Refuse a linked fortress at the start of each privileged account entry point. */
export async function refuseLinkedProvisionFortress(path: string): Promise<void> {
  let entry;
  try { entry = await lstat(path); }
  catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return; throw new Error(`Nothing has changed. Fortress check failed at ${path}: ${(error as Error).message}`, { cause: error }); }
  // Privileged provision entry points cannot reach custody locking through a linked fortress.
  if (entry.isSymbolicLink()) throw new Error(`Nothing has changed. Linked fortress refused at ${path}; use its real directory before running under sudo.`);
}

/** Check the default operator fortress before the outer wrap flow can bootstrap config. */
export async function refuseLinkedOperatorProvisionFortress(resolveIdentity: () => Promise<OperatorIdentity | undefined> = resolveOperatorIdentity): Promise<void> {
  let operator;
  try { operator = await resolveIdentity(); }
  catch (error) { throw new Error(`Nothing has changed. Operator fortress check failed: ${(error as Error).message}`, { cause: error }); }
  // A privileged default must use the resolved operator home, never root's home as a substitute.
  if (!operator) throw new Error("Nothing has changed. Could not determine the operator account under sudo. Run from an interactive operator shell, not a raw root shell.");
  // The default home must match resolveWallFortressPath in wrap/auto-provision.ts.
  await refuseLinkedProvisionFortress(resolveWallFortressPath(process.env, operator.home));
}

/** Run the privileged account flow after its read-only fortress check. */
export async function runAutoProvisionForWrap(
  options: RunAutoProvisionForWrapOptions,
): Promise<AutoProvisionSummary> {
  if (osPlatform() !== "darwin") {
    return { ran: false };
  }

  // SAFETY: stderr is the operator-facing CLI channel for this subcommand;
  // this is only the default when no `print` override is supplied (the
  // production `runWrap` caller always supplies one). Never used to print
  // secrets or key material.
  const print = options.print ?? ((line: string) => console.error(line));
  const agentId = "hermes";
  const accountName = deriveAgentAccountName(agentId);
  const newAccountHome = `${NEW_ACCOUNT_HOME_BASE}/${accountName}`;

  // Privileged-path root check (matches the established pattern in
  // cli/castle-wall.ts's `setup-shared-dir` / `install-boot`: privileged
  // subcommands check `getuid?.() !== 0` up front and instruct the operator
  // to re-run with sudo, rather than let a root-only fs/exec op fail with a
  // raw, confusing EACCES deep in the flow). `sanctuary protect` itself runs
  // fine as the operator; only the PRIVILEGED sub-steps (create account,
  // re-home, install daemon, arm) need root. Checking here -- before the
  // plan-and-print / confirm ceremony, and BEFORE the operator-identity
  // resolution below (which only makes sense once we know we are actually
  // running as root under sudo) -- gives the operator the correct
  // instruction immediately instead of a failure after they have already
  // said yes.
  const getuid = options.getuid ?? process.getuid?.bind(process);
  if (getuid?.() !== 0) {
    print(
      "Provisioning a dedicated agent account requires root. Re-run: sudo sanctuary protect --hermes",
    );
    return {
      ran: true,
      outcome: {
        kind: "aborted",
        // Must match NO_CHANGE_ABORT_STAGES in wrap/cli.ts: this abort returns before any change, so a prior account binding survives it.
        stage: "root-check",
        reason: "auto-provisioning requires root; re-run with sudo.",
        rolledBack: false,
        // FIX (round 5 / R3-2): nothing was created or moved, so the CLI must
        // NOT print a "restore of your re-homed files FAILED / do not re-run"
        // alarm -- this is the common no-sudo first attempt.
        rehomeAttempted: false,
      },
    };
  }

  // FIX R2 (HIGH, 2026-07-07 fix-round 2): this flow only ever runs under
  // `sudo sanctuary protect --hermes` (just confirmed above). Under sudo,
  // `os.homedir()`/`os.userInfo()` report ROOT (`/var/root`, 0/0), not the
  // operator who typed the command. Resolve the operator's real identity
  // from SUDO_UID/SUDO_GID/SUDO_USER (or fail closed) BEFORE this function
  // does anything else that depends on "whose home directory" or "whose
  // uid/gid" -- re-home source resolution and F3 custody handback both
  // depend on this being right, not on root's own identity.
  const resolveIdentity = options.resolveOperatorIdentity ?? resolveOperatorIdentity;
  const operatorIdentity = await resolveIdentity();
  if (operatorIdentity === undefined) {
    print(
      "Could not determine the operator account under sudo (SUDO_UID/SUDO_GID unset or unresolvable). " +
        "Run via 'sudo sanctuary protect --hermes' from an interactive operator shell, not a raw root shell.",
    );
    return {
      ran: true,
      outcome: {
        kind: "aborted",
        // Must match NO_CHANGE_ABORT_STAGES in wrap/cli.ts: this abort returns before any change, so a prior account binding survives it.
        stage: "root-check",
        reason: "could not resolve the operator's identity under sudo; refusing to provision.",
        rolledBack: false,
        // FIX (round 5 / R3-2): nothing created or moved -> neutral CLI frame.
        rehomeAttempted: false,
      },
    };
  }
  const operatorHome = operatorIdentity.home;
  const consoleOwnerUid = operatorIdentity.uid;
  const consoleOwnerGid = operatorIdentity.gid;
  // Bug B: the fortress whose Castle Wall this flow ensures + arms. Resolved
  // sudo-aware (operator home, never root's /var/root) and threaded identically
  // into ensurePolicyDaemon, arm --fortress, and disarm --fortress.
  const wallFortressPath = resolveWallFortressPath(process.env, operatorHome);
  await refuseLinkedProvisionFortress(wallFortressPath);
  const harnessConfiguredUid = await readHarnessConfiguredUid();
  const runningAgentUid = await readRunningHermesGatewayUid();
  // FIX F6 (HIGH, Codex second family, 2026-07-07 fix-round): the resolved
  // uid alone is NOT enough to trust "already dedicated" -- a stale prior
  // service account, or Hermes running at some other non-console uid with
  // the wall disabled, used to satisfy the ceiling/console-owner test and
  // short-circuit this ENTIRE function to a bare "already dedicated" return
  // BEFORE runProvisionFlow ever ran daemon-install/verify/uid-gate/arm.
  // That short-circuit is now removed: this function ALWAYS calls
  // runProvisionFlow, and the orchestrator itself (not this caller) decides
  // whether to skip create+rehome based on a VERIFIED account shape.
  const candidateUid = harnessConfiguredUid ?? runningAgentUid;
  const accountShapeVerdict =
    candidateUid !== undefined && candidateUid >= PROVISION_CEILING && candidateUid !== consoleOwnerUid
      ? await resolveAccountShapeVerdict(accountName, candidateUid)
      : undefined;
  // Caller-supplied excluded uids are a backstop for live identities observed
  // outside the dscl uid lookup. A stale harness-config uid may be free after
  // account deletion; the direct uid observation in planAndCreateAccount settles
  // that instead of treating configured state as known-live.
  const excludedAgentAccountUids = [
    consoleOwnerUid,
    ...(runningAgentUid !== undefined ? [runningAgentUid] : []),
  ];
  const detectResult = detectProvisionNeed({
    harnessConfiguredUid,
    runningAgentUid,
    consoleOwnerUid,
    ceiling: PROVISION_CEILING,
    accountShapeVerdict,
  });

  // FIX R1: `preArmEndpoints`/`postArmEndpoints` are nullary in
  // `ProvisionFlowOps` (the orchestrator calls them with no arguments), but
  // the credential-readable-by-uid probe needs to know the TARGET uid/gid to
  // check readability against. `installHarnessDaemon(uid)` is called by the
  // orchestrator on EVERY path (fresh-provision and already-dedicated alike)
  // strictly before either endpoint-probe call (steps 6 -> 7/10), so it is
  // the correct, always-populated capture point. `resolvedAgentUidGid`
  // starts undefined and is set exactly once per run.
  let resolvedAgentUidGid: { uid: number; gid: number } | undefined;
  // FIX (round 5 / R6-5): the dest-relative paths re-home ACTUALLY moved this
  // run (moved + isSecret entries). Threaded into the endpoint probes so a
  // legitimately-absent (skipped-absent) credential is never probed.
  //
  // FIX F-ALREADYDEDICATED: this is now "the credential set to verify", not
  // "the set this run moved". On the alreadyDedicated path re-home does not
  // run, so `installHarnessDaemon` (which runs on EVERY path, strictly before
  // either probe call) resolves it by OBSERVING the account instead of leaving
  // it undefined and falling back to the full static adapter list.
  let credentialDestPathsToVerify: string[] | undefined;
  // FIX F-REVOKE: the harness's provisioned egress rule FILES exactly as they
  // were before this run published over them. Captured once, in
  // `provisionEgress`, and the sole source of truth for what an abort must
  // restore. `undefined` means the capture never ran (no publish happened), and
  // the restore op refuses rather than inventing a pre-run state.
  let preRunProvisionedEgressRules: ProvisionedEgressRuleFile[] | undefined;
  // S5-6: the REAL harness LAUNCH captured at parked-install time (the release
  // barrier's argv-digest source AND the environment every later plist
  // re-render needs -- FIX F-HARNESSENV). Set exactly once, only in exclusive
  // mode.
  let capturedHarnessLaunch: HarnessLaunchSpec | undefined;
  // Drill-D2 fix-round (2026-07-18): what the harness looked like BEFORE the
  // parked install stood it down -- prior plist bytes + prior installed/running
  // state. The material `restoreStoodDownHarness` needs to put the operator's
  // agent back on any abort. Set exactly once, only in exclusive mode, only
  // when a parked install actually ran.
  let harnessStandDownSnapshot: HarnessStandDownSnapshot | undefined;
  // F-GATEWAY-TWIN: the per-user operator LaunchAgent superseded by this run.
  // Distinct from `harnessStandDownSnapshot`, which is the SYSTEM LaunchDaemon.
  let operatorTwinStandDownSnapshot: OperatorTwinStandDownSnapshot | undefined;

  // The ONE best-effort CLI audit closure for this flow's fortress. Hoisted
  // out of `buildExclusiveWiringInput` so the mode-independent residue gate
  // below can audit through the same sink WITHOUT constructing the exclusive
  // wiring input (which throws before the parked install has resolved a uid,
  // and which must not be a precondition for a coarse run).
  const castleWallAuditBestEffort = async (
    operation: string,
    details: Record<string, unknown>,
  ): Promise<void> => {
    try {
      const { appendCastleWallCliAuditBestEffort } = await import("../cli/castle-wall.js");
      await appendCastleWallCliAuditBestEffort(
        operation,
        { source: "sanctuary-protect", ...details },
        wallFortressPath,
        process.env,
        process.stderr,
      );
    } catch {
      // Best-effort by contract.
    }
  };

  // S5-6: the exclusive-egress arming stage's production wiring. Built
  // LAZILY: the agent uid + harness argv are only known after the parked
  // install ran, and the stage is only ever invoked after it (orchestrate
  // asserts the parked form first). A call before that state exists is a
  // contract violation and throws (fail-closed; the orchestrator maps it to
  // the degrade-loud outcome, which leaves the agent parked).
  const buildExclusiveWiringInput = (): ExclusiveEgressWiringInput => {
    if (resolvedAgentUidGid === undefined || capturedHarnessLaunch === undefined) {
      throw new Error(
        "exclusive-egress stage invoked before the parked harness install resolved the agent uid/launch (contract violation)",
      );
    }
    const reloadPolicy = async (): Promise<{ ok: boolean; error?: string }> => {
      const { requestPolicyReload } = await import("../cli/castle-wall.js");
      const result = await requestPolicyReload(wallFortressPath, "darwin");
      return result.ok ? { ok: true } : { ok: false, error: result.error };
    };
    return {
      agentId,
      agentUid: resolvedAgentUidGid.uid,
      agentAccount: accountName,
      fortressPath: wallFortressPath,
      harnessLaunch: capturedHarnessLaunch,
      harnessLogDir: resolveHarnessDaemonLogDir(newAccountHome),
      agentTemplate: agentId,
      gateDaemonArgvPrefix: resolveGateDaemonArgvPrefix(options.cliBinary),
      excludeUids: [consoleOwnerUid],
      gateAccountCeiling: PROVISION_CEILING,
      gateHomeDirectory: `${NEW_ACCOUNT_HOME_BASE}/${deriveGateAccountName(agentId)}`,
      reloadPolicy,
      publishProvisionedRules: async (routing) => {
        const published = await publishProvisionedEgressRules({
          fortressPath: wallFortressPath,
          endpointSet: HERMES_ENDPOINT_SET,
          // Must match publishManifest in egress-gate/arming-wiring.ts: exclusive reload follows all generation files.
          reloadPolicy: routing.mode === "exclusive" ? async () => ({ ok: true }) : reloadPolicy,
          routing,
        });
        return published.ok
          ? { ok: true as const, ruleIds: published.ruleIds }
          : { ok: false as const, error: published.error };
      },
      audit: castleWallAuditBestEffort,
      print,
      accountOps: realAccountProvisionOps(),
    };
  };
  let cachedExclusiveOps: ExclusiveEgressArmOps | undefined;
  const lazyExclusiveOps = (): ExclusiveEgressArmOps => {
    cachedExclusiveOps ??= createInstallExclusiveEgressOps(buildExclusiveWiringInput());
    return cachedExclusiveOps;
  };
  const exclusiveEgressOps: ExclusiveEgressArmOps | undefined =
    options.exclusiveEgress === true
      ? {
          bringUpGeneration: () => lazyExclusiveOps().bringUpGeneration(),
          runReleaseSequence: (committed) => lazyExclusiveOps().runReleaseSequence(committed),
          restoreCoarseComposition: (reason) => lazyExclusiveOps().restoreCoarseComposition(reason),
          startHarnessCoarse: () => lazyExclusiveOps().startHarnessCoarse(),
          assessHarnessParked: () => lazyExclusiveOps().assessHarnessParked(),
          audit: (operation, details) => lazyExclusiveOps().audit(operation, details),
          print,
        }
      : undefined;

  const ops: ProvisionFlowOps = {
    confirm: (promptText) => confirmOnTty(promptText),
    print,
    beforeFirstMutation: options.beforeFirstMutation,
    createAccount: async () => {
      const { planAndCreateAccount } = await import("../castle-wall/provision/account.js");
      // FIX F7: bind the account's home to the re-home target at create
      // time, so the confined harness resolves ~/.hermes to where the
      // secrets actually get moved.
      return planAndCreateAccount(
        {
          accountName,
          ceiling: PROVISION_CEILING,
          homeDirectory: newAccountHome,
          excludedUids: excludedAgentAccountUids,
        },
        realAccountProvisionOps(),
      );
    },
    rehome: async (uid, gid) => {
      resolvedAgentUidGid = { uid, gid };
      // FIX (round 5, item N1): the shared agent-home BASE
      // (`/var/sanctuary-agents`) must be root-owned and world-TRAVERSABLE
      // (0711) so each dedicated agent can reach its own home, but never
      // listable/writable by non-root. Normalize it BEFORE the moves --
      // `move()`'s recursive mkdir would otherwise create it 0700 root-owned,
      // leaving the agent unable to even traverse into its own home.
      await transferTarPath();
      try {
        await operatorChange({ op: "inspectOwner", path: newAccountHome, base: newAccountHome, uid, excludeDataVault: true }, { uid, gid });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      await mkdir(NEW_ACCOUNT_HOME_BASE, { recursive: true, mode: 0o711 });
      const homeBase = await open(NEW_ACCOUNT_HOME_BASE, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_DIRECTORY);
      try {
        const held = await homeBase.stat();
        if (!held.isDirectory() || held.uid !== 0) throw new Error(`Account base custody refused at ${NEW_ACCOUNT_HOME_BASE}`);
        await homeBase.chmod(0o711);
      } finally { await homeBase.close(); }
      const rehomeOps = realRehomeOps({ home: newAccountHome, uid, gid });
      const staleRuntimeConflictPath = await moveAsideStaleHermesRuntimeDestination(
        operatorHome,
        newAccountHome,
        { uid, gid },
      );
      if (staleRuntimeConflictPath !== undefined) {
        print(`Moved stale Hermes runtime destination aside at ${staleRuntimeConflictPath}.`);
      }
      const plan = planRehome(hermesRehomeAdapter, { operatorHome, newAccountHome });
      const results = await executeRehomePlan(
        plan,
        rehomeOps,
        { uid, gid },
        { overwriteDestination: options.overwriteDestination === true },
      );
      const perStepExcludedPaths = results.flatMap((r) => r.chownExcludedPaths ?? []);
      if (perStepExcludedPaths.length > 0) {
        print(`Excluded macOS data-vault path(s) during per-path re-home ownership: ${perStepExcludedPaths.join(", ")}.`);
      }
      // The account's helper verifies the completed home and reports data-vault exclusions without changing ownership.
      try {
        const chownReport = await rehomeOps.chown(newAccountHome, uid, gid);
        if (chownReport.excludedPaths.length > 0) {
          print(`Excluded macOS data-vault path(s) during account-home ownership repair: ${chownReport.excludedPaths.join(", ")}.`);
        }
      } catch (err) {
        // The moves ALREADY succeeded by now; a failure chowning the home
        // tree must NOT discard the moved results (the orchestrator's
        // `safeRestore` needs them to reverse the move). Re-throw as a
        // RehomeExecutionError carrying the completed `results`, exactly like
        // executeRehomePlan's own mid-loop throw (the G3 straddling-entry
        // pattern) -- otherwise a plain throw here would reach the
        // orchestrator as an empty-partialResults abort and strand the moved
        // secrets under the new account with nothing restored.
        throw new RehomeExecutionError(err instanceof Error ? err.message : String(err), results, { cause: err });
      }
      // FIX (round 5 / R6-5): capture exactly the secret credentials that
      // MOVED (never skipped-absent), so the endpoint probes verify only what
      // this run actually placed on the account -- a partial-credential
      // install (some sources legitimately absent) can still arm.
      credentialDestPathsToVerify = results
        .filter((r) => (r.status === "moved" || r.status === "destination-authoritative") && r.entry.isSecret)
        .map((r) => r.entry.destRelativePath);
      return { plan, results };
    },
    installHarnessDaemon: async (uid) => {
      // FIX R1: capture the target uid/gid here so the endpoint probes below can
      // check credential-readable-by-uid honestly instead of guessing. The gid is
      // still passed to spawned helpers as a process credential, but macOS may
      // assign the account a different primary group and new directories can
      // inherit their parent's group, so group is not the acceptance boundary.
      resolvedAgentUidGid ??= { uid, gid: uid };
      // FIX F-ALREADYDEDICATED: resolve the credential set the verify will
      // probe on EVERY path. On the fresh path `rehome` already set it (step 5
      // precedes this step 6), including the deliberate EMPTY set the R7-2
      // guard fails closed on -- `undefined` here means, and only means, that
      // re-home did not run, i.e. the alreadyDedicated path. Observe the
      // account rather than assuming the full static adapter list.
      credentialDestPathsToVerify = await resolveCredentialDestPathsToVerify({
        movedThisRun: credentialDestPathsToVerify,
        newAccountHome,
        existsNoFollow: pathExistsNoFollow,
      });
      // FIX (round 5 / R7-1, R8-1): report the honest daemon-presence signals
      // and NEVER throw -- return a discriminated result so the orchestrator's
      // teardown decision keys on "did this attempt stand the daemon up" for
      // both success and failure. Capture the pre-install status FIRST.
      const daemonOps = realHarnessDaemonOps();
      let before: { known: boolean; installed: boolean };
      try {
        before = await agentHarnessDaemonStatus(daemonOps);
      } catch {
        // Status probe itself failed: preserve any possible pre-existing daemon.
        // A fresh install cannot be proven when launchd state is unknown.
        before = { known: false, installed: false };
      }
      try {
        // FIX F-INTERP: resolve the interpreter by what the AGENT uid can
        // actually execute (never by `pathExists` on a system python), so the
        // installed plist cannot pair a system interpreter with a foreign-ABI
        // venv and crash-loop before launchd sees a stable pid.
        const resolved = await resolveHermesGatewayArgv(realHarnessArgvOps(), {
          agentHome: newAccountHome,
          agentUid: uid,
          operatorHome,
        });
        const harnessLogDir = resolveHarnessDaemonLogDir(newAccountHome);
        await ensureHarnessDaemonLogDir(harnessLogDir, uid, uid);
        if (options.exclusiveEgress === true) {
          // S5-6 fine-grained mode: the S5-5 PARKED install. The plist is the
          // barrier form (Disabled + RunAtLoad=false + wrapper argv), the job
          // is launchctl-disabled, any stale hold file is removed, and
          // NOTHING is bootstrapped: the release barrier starts the agent
          // strictly after the gate generation commits. The REAL harness argv
          // is captured for the barrier's argv-digest.
          capturedHarnessLaunch = resolved.launch;
          const plan = planParkedHarnessInstall({
            agentAccount: accountName,
            agentUid: uid,
            harnessLaunch: resolved.launch,
            fortressPath: process.env.SANCTUARY_STORAGE_PATH,
            logDir: harnessLogDir,
          });
          const snapshot = await executeParkedHarnessInstall(plan, {
            // Fix-round 2 (2026-07-18): the SAME revert ops the outcome
            // chokepoint uses, handed to the install itself so a failure
            // AFTER it has mutated undoes its own work before the error
            // leaves. Previously the snapshot reached this scope only on the
            // success path, so the one assertion that fired on Mini1 stood the
            // agent down and destroyed the record of how to restore it.
            ...realParkedInstallRevertOps(daemonOps),
            // Drill D1: the wrapper lands in the root-owned hold dir, which
            // nothing else in a first-ever install creates. `ensureHoldDir` is
            // the production ensure the release sequence's hold-file write
            // also uses, so both writers agree on one root-owned 0755 dir.
            ensureHoldDir: ensureAgentHarnessHoldDir,
            // Drill-D2 fix-round: the SNAPSHOT source. The install is about to
            // overwrite the singleton harness plist; without capturing the
            // prior bytes first there is nothing to restore an aborted run to.
            readFile: async (path) => {
              try {
                return await readFile(path, "utf8");
              } catch (err) {
                if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
                throw err;
              }
            },
            writeFile: daemonOps.writeFile,
            removeFile: daemonOps.removeFile,
            runLaunchctl: daemonOps.runLaunchctl,
            harnessStatus: () => agentHarnessDaemonStatus(daemonOps),
            // Drill D2: the parked install stands down an already-running
            // harness. Stopping the operator's live agent is never silent.
            notify: (message) => print(message),
          });
          // Drill-D2 fix-round: hold the snapshot so an abort ANYWHERE
          // downstream can put the operator's agent back exactly as it was.
          // Reported to the orchestrator as `harnessStoodDown`, which -- unlike
          // `bootstrappedThisRun: false` -- does not claim the pre-existing job
          // was left alone.
          harnessStandDownSnapshot = snapshot;
          return {
            ok: true as const,
            bootstrappedThisRun: false,
            parked: true,
            harnessStoodDown: snapshot.preexistingJobModified,
          };
        }
        const plan = planCoarseHarnessDaemonInstall({
          agentAccount: accountName,
          harnessLaunch: resolved.launch,
          fortressPath: process.env.SANCTUARY_STORAGE_PATH,
          logDir: harnessLogDir,
        });
        await installAgentHarnessDaemon(plan, daemonOps);
        return { ok: true as const, bootstrappedThisRun: before.known && !before.installed };
      } catch (err) {
        return {
          ok: false as const,
          error: (err as Error).message,
          daemonPreexisted: before.installed || !before.known,
        };
      }
    },
    // FIX (round 5, item N3): tear the harness daemon back down on a
    // post-install abort. `installHarnessDaemon` bootstraps a LIVE root
    // LaunchDaemon (it runs `launchctl bootstrap system <plist>`); before
    // this op, the orchestrator's post-install abort branches restored the
    // re-home but left that daemon running under the dedicated account while
    // reporting a clean rollback. Reuses the shipped fail-loud uninstaller.
    uninstallHarnessDaemon: async () => {
      await uninstallAgentHarnessDaemon(realHarnessDaemonOps());
    },
    // Drill-D2 fix-round: put a harness THIS run stood down back the way it
    // was. Distinct from `uninstallHarnessDaemon`, which destroys a daemon
    // this run CREATED -- here the job pre-existed, so the remedy is restore,
    // never removal. Called from the orchestrator's single outcome chokepoint.
    restoreStoodDownHarness: async () => {
      const snapshot = harnessStandDownSnapshot;
      if (snapshot === undefined) {
        // Nothing was stood down, so nothing is owed. Said in the shape the
        // orchestrator's wording keys on: no restart was needed, none happened.
        return { restored: true, wasRunning: false, harnessRestarted: false, problems: [] };
      }
      // Fix-round 2 (2026-07-18): pass the OBSERVED verdict straight through.
      // This used to be `result.errors.length === 0` -- a statement about how
      // quietly the revert failed. `revertParkedHarnessInstall` now derives
      // `restored` from post-restore state (plist back AND the job running
      // again, or never running), so a stopped agent can no longer be reported
      // as restored. `harnessRestarted` reaches the operator-facing wording
      // instead of being discarded here.
      //
      // FIX-ROUND 6 (2026-07-19): this used to be a hand-rolled object literal
      // listing four of the five fields, and the one it omitted was the
      // OBSERVED run-state claim -- the eleventh instance of the subsystem's
      // one defect. The projection is now a single shared function next to the
      // type it projects, so the claim cannot be dropped by a caller who did
      // not know it was there.
      return projectRevertToRestoreReport(
        await revertParkedHarnessInstall(snapshot, realParkedInstallRevertOps(realHarnessDaemonOps())),
      );
    },
    // Bug B (the one-flow gap): ensure a reachable Castle Wall POLICY daemon for
    // the target fortress BEFORE arming. Arming with no policy daemon deny-all-
    // locks the box, so on a box with no wall for this fortress the flow would
    // otherwise roll back at the arm's own refuse gate. This op stands the
    // policy daemon up (or refuses to swap a different fortress's wall) so arm
    // can proceed -- it NEVER arms the filter itself, and NEVER leaves the box
    // filter-on/daemon-down. The boot service is a SINGLETON (one launchd label,
    // one plist, per machine), which is exactly why "a boot service exists for a
    // DIFFERENT fortress" must REFUSE rather than swap.
    ensurePolicyDaemon: async (fortressPath) => {
      const socketPath = resolveCastleWallSocketPath({ platform: "darwin", fortressPath }).path;
      const { defaultDaemonProbe } = await import("../cli/castle-wall.js");
      const {
        runInstallBoot,
        bootServiceInstalled,
        bootServiceLoadState,
        bootServicePlistPresent,
        bootServiceReady,
        CASTLE_WALL_BOOT_PLIST_PATH,
      } = await import("../cli/castle-wall-boot.js");
      // 1. Probe the SAME socket the arm probes, then inspect the SINGLETON
      //    boot-service state. Bug D: a transient/manual daemon can answer the
      //    socket NOW while no persistent boot service exists, and the arm's
      //    reboot-survival guard correctly refuses that state. So reachability
      //    is necessary but not sufficient; the no-op case requires BOTH a
      //    reachable socket and a matching boot service for this fortress.
      //    `bootServiceInstalled(plist, fortress)` confirms a well-formed unit
      //    targets THIS fortress; `bootServiceLoadState` confirms the singleton
      //    launchd label is loaded for THIS fortress; `bootServiceReady`
      //    additionally confirms a stable pid. A matching-but-stopped plist must
      //    restart, not no-op. A matching loaded service whose socket already
      //    answers must NOT be destructively booted out just because the stable
      //    sample window missed. The occupancy check treats either a singleton
      //    plist path OR a loaded singleton launchd label as "some wall exists."
      //    If that state is unverifiable, treat it as a conflict rather than
      //    silently overwriting unknown wall state.
      const socketReachable = await defaultDaemonProbe(socketPath);
      const [diskForThisFortress, readyForThisFortress, plistPresent] = await Promise.all([
        bootServiceInstalled(CASTLE_WALL_BOOT_PLIST_PATH, fortressPath),
        bootServiceReady(CASTLE_WALL_BOOT_PLIST_PATH, fortressPath),
        bootServicePlistPresent(CASTLE_WALL_BOOT_PLIST_PATH),
      ]);
      const loadedState = bootServiceLoadState();
      const action = resolvePolicyDaemonActionForAutoProvision({
        socketReachable,
        diskForThisFortress,
        readyForThisFortress,
        plistPresent,
        loadedState,
        fortressPath,
      });
      if (action === "noop") {
        return { ok: true as const, freshlyInstalled: false };
      }
      if (action === "refuse-conflict") {
        // Single wall per machine: DO NOT silently stand the machine's existing
        // wall down. Refuse and let the flow roll back its prior steps.
        return {
          ok: false as const,
          freshlyInstalled: false,
          error:
            `a Castle Wall boot service already exists for a different or unverifiable fortress; one machine runs one wall -- ` +
            `arming ${fortressPath} would replace it. Stand the existing wall down first ` +
            `('sudo sanctuary castle-wall disable' then 'sudo sanctuary castle-wall uninstall-boot --yes'), then re-run.`,
        };
      }
      // "install-fresh" and "restart-existing" both drive install-boot for THIS
      // fortress: it stands one up from nothing AND is idempotent (re-bootstraps
      // a stopped unit that already matches). `freshlyInstalled` is true ONLY
      // when NO wall existed before this run, so an abort tears down exactly
      // what this run created and never a pre-existing wall.
      const freshlyInstalled = action === "install-fresh";
      try {
        await options.stopTransientCastleWallDaemon?.();
      } catch (err) {
        return {
          ok: false as const,
          freshlyInstalled: false,
          error:
            `could not stop the transient Castle Wall daemon before installing the persistent boot service: ` +
            `${err instanceof Error ? err.message : String(err)}`,
        };
      }
      const code = await runInstallBoot(
        policyDaemonInstallBootArgs(fortressPath),
        { env: process.env },
      );
      if (code !== 0) {
        // install-boot boots out its own crash-looping unit on a start failure,
        // so on a fresh box nothing is normally left live; `freshlyInstalled` is
        // still reported so the orchestrator's teardown is belt-and-suspenders
        // if a unit somehow lingers.
        return {
          ok: false as const,
          freshlyInstalled,
          error:
            `could not ${freshlyInstalled ? "install" : "restart"} the Castle Wall policy daemon for ${fortressPath} ` +
            `(install-boot exited ${code}); not arming (arming with no policy daemon would deny-all-lock this machine).`,
        };
      }
      if (!(await bootServiceReady(CASTLE_WALL_BOOT_PLIST_PATH, fortressPath))) {
        return {
          ok: false as const,
          freshlyInstalled,
          error:
            `install-boot exited 0 for ${fortressPath}, but no matching ready persistent Castle Wall boot service ` +
            `is installed; not arming (the arm reboot-survival guard would refuse, and arming without it ` +
            `would reintroduce the F1 boot-cut).`,
        };
      }
      // install-boot certified a STABLE pid; the daemon still needs a moment to
      // bind its socket. Poll (bounded) until it actually answers before
      // declaring the daemon ready -- fail-closed if it never does.
      const reachable = await pollSocketReachable(socketPath, defaultDaemonProbe, POLICY_DAEMON_SOCKET_BUDGET_MS);
      if (!reachable) {
        return {
          ok: false as const,
          freshlyInstalled,
          error:
            `the Castle Wall policy daemon for ${fortressPath} was ${freshlyInstalled ? "installed" : "restarted"} ` +
            `but its socket (${socketPath}) never became reachable within ` +
            `${Math.round(POLICY_DAEMON_SOCKET_BUDGET_MS / 1000)}s; not arming (fail-closed).`,
        };
      }
      return { ok: true as const, freshlyInstalled };
    },
    // Bug B: tear the FRESHLY-INSTALLED singleton boot (policy) service back
    // down on an abort after a fresh install (bootout + remove the plist),
    // restoring the prior "no wall" state. Only ever invoked by the orchestrator
    // when ensurePolicyDaemon reported `freshlyInstalled:true`; never for a
    // pre-existing wall. `--yes` confirms the (safe here: filter NOT armed)
    // removal. Fail-loud: a nonzero exit throws so the orchestrator surfaces it.
    teardownPolicyDaemon: async () => {
      const { runUninstallBoot } = await import("../cli/castle-wall-boot.js");
      const code = await runUninstallBoot(["--yes", "--fortress", wallFortressPath], { env: process.env });
      if (code !== 0) {
        throw new Error(`castle-wall uninstall-boot exited ${code}`);
      }
    },
    // Confined-agent egress (design section 5 layer 1): publish the Hermes
    // endpoint set as provenance-tagged signed allow rules through the
    // reachable policy daemon's pinned-signer reload path, then STATICALLY
    // verify each declared endpoint evaluates to an allow against the rules
    // READ BACK from the persisted signing source (never in-memory intent),
    // plus the #380 derived-DNS presence. Fail-closed: any publish, reload,
    // or verify failure returns ok:false and the orchestrator aborts before
    // arm.
    provisionEgress: async () => {
      const { requestPolicyReload } = await import("../cli/castle-wall.js");
      const reloadPolicy = async () => {
        const result = await requestPolicyReload(wallFortressPath, "darwin");
        return result.ok ? { ok: true as const } : { ok: false as const, error: result.error };
      };
      // FIX F-REVOKE: capture the harness's EXISTING signed grants before this
      // run publishes over them, so an abort can put them back instead of
      // revoking a previous successful run's rules and strangling a live
      // agent. Fail CLOSED if the capture is impossible: without it the only
      // available rollback would be the blanket scrub that caused the defect.
      try {
        preRunProvisionedEgressRules = await snapshotProvisionedEgressRules(wallFortressPath, agentId);
      } catch (err) {
        return {
          ok: false as const,
          error:
            `the agent's existing egress allow rules could not be captured before publishing ` +
            `(${(err as Error).message}); refusing to provision, because a failed run could not then be ` +
            `rolled back without revoking grants this run did not create.`,
        };
      }
      const published = await publishProvisionedEgressRules({
        fortressPath: wallFortressPath,
        endpointSet: HERMES_ENDPOINT_SET,
        reloadPolicy,
      });
      if (!published.ok) {
        return { ok: false as const, error: published.error };
      }
      let staticVerify;
      try {
        const persistedRules = await readEgressRulesFromDisk(wallFortressPath);
        // Same resolver enumeration the daemon signs with (a fresh
        // scutil --dns read on macOS, empty on failure): the static verify
        // must judge the derived DNS rule against the resolver set the
        // host's queries actually go to (2026-07-12 drill bug: Tailscale
        // MagicDNS was the live resolver but absent from the daemon's stale
        // dns.getServers() snapshot).
        const { collectSystemResolvers } = await import(
          "../castle-wall/runtime/system-resolvers.js"
        );
        staticVerify = verifyProvisionedEgressStatically(
          persistedRules,
          HERMES_ENDPOINT_SET,
          await collectSystemResolvers(),
          new Date().toISOString(),
        );
      } catch (err) {
        return {
          ok: false as const,
          error: `static egress verification could not read back the persisted ruleset: ${(err as Error).message}`,
        };
      }
      if (!staticVerify.ok) {
        const failed = staticVerify.checks.filter((c) => !c.allowed).map((c) => c.name);
        return {
          ok: false as const,
          error:
            `static egress verification failed: ` +
            (failed.length > 0 ? `no allow match for ${failed.join(", ")}; ` : "") +
            (staticVerify.dnsRulePresent
              ? ""
              : "the scoped DNS allow (#380) could not be derived (resolver set unknown or no hostname allows)"),
          checks: staticVerify.checks,
          dnsRulePresent: staticVerify.dnsRulePresent,
        };
      }
      return {
        ok: true as const,
        ruleIds: published.ruleIds,
        checks: staticVerify.checks,
        dnsRulePresent: staticVerify.dnsRulePresent,
      };
    },
    // FIX F-REVOKE: put the harness's provisioned rules back to the state the
    // pre-publish capture observed (verified read-back), then propagate to a
    // still-running daemon. On a FIRST run the capture is empty, so this is
    // exactly the old scrub -- no orphan grants on a failed run. On a re-run it
    // additionally keeps a previously-armed agent's grants alive, instead of
    // revoking six signed allow rules the run never published and reporting a
    // clean rollback.
    restoreProvisionedEgressToPreRunState: async () => {
      if (preRunProvisionedEgressRules === undefined) {
        // Contract violation: the orchestrator only calls this after
        // provisionEgress ran, and provisionEgress fails closed when it
        // cannot capture. Refuse rather than guess at a pre-run state.
        return {
          restored: false,
          reloadOk: false,
          problems: [
            "no pre-publish capture of the agent's egress rules exists, so their pre-run state is unknown; " +
              "nothing was changed",
          ],
        };
      }
      const { requestPolicyReload } = await import("../cli/castle-wall.js");
      const result = await restoreProvisionedEgressRules({
        fortressPath: wallFortressPath,
        harnessId: agentId,
        snapshot: preRunProvisionedEgressRules,
        reloadPolicy: async () => {
          const reloaded = await requestPolicyReload(wallFortressPath, "darwin");
          return reloaded.ok ? { ok: true as const } : { ok: false as const, error: reloaded.error };
        },
      });
      return { restored: result.restored, reloadOk: result.reloadOk, problems: result.problems };
    },
    // Post-arm as-uid egress verification (design section 5): spawn a probe
    // process under the AGENT uid (`sudo -n -u '#<uid>'`; the wall and the
    // classifier key on the REAL uid) that completes a TCP+TLS connect to
    // each declared endpoint through the ARMED wall, plus the non-listed
    // negative control which must stay BLOCKED. Fail-closed: a spawn error,
    // nonzero exit, or timeout reads as blocked, and an empty declared set
    // fails the report outright (F1 parity).
    verifyAgentEgressAfterArm: async (uid) => runAgentEgressProbesAsUid(uid, execFileAsync),
    // Egress audit records (distinct LOCAL operation strings) through the
    // same best-effort CLI audit path the arm/disarm records use. Never
    // throws: an audit-write failure must not mask the outcome it records.
    auditEgress: async (operation, details) => {
      try {
        const { appendCastleWallCliAuditBestEffort } = await import("../cli/castle-wall.js");
        await appendCastleWallCliAuditBestEffort(
          operation,
          { source: "sanctuary-protect", ...details },
          wallFortressPath,
          process.env,
          process.stderr,
        );
      } catch {
        // Best-effort by contract (the helper itself already warns; this
        // catch covers the dynamic import failing).
      }
    },
    // F-GATEWAY-TWIN: after the armed as-uid egress evidence succeeds, stop
    // the operator-uid LaunchAgent this run supersedes before any liveness
    // outcome is reported. The helper snapshots plist bytes + launchd state
    // and verifies the job is actually gone after disable -> bootout.
    standDownOperatorTwin: async () => {
      const descriptor = hermesOperatorTwinDescriptor({
        operatorHome,
        operatorUid: consoleOwnerUid,
      });
      try {
        const snapshot = await standDownOperatorTwinLaunchAgent(
          descriptor,
          operatorTwinStandDownOpsForProvision({
            consoleOwnerUid,
            notify: (message) => print(message),
          }),
        );
        operatorTwinStandDownSnapshot = snapshot;
        return { ok: true as const, snapshot };
      } catch (err) {
        return { ok: false as const, error: err instanceof Error ? err.message : String(err) };
      }
    },
    restoreOperatorTwinStandDown: async (snapshot) => {
      const restored = await restoreOperatorTwinStandDown(snapshot, {
        verifyPlistForRestore: verifyOperatorTwinPlistForRestore,
        runLaunchctl: (args) => runLaunchctlWithTimeout(args),
        sleepMs: (ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
        notify: (message) => print(message),
      });
      if (snapshot === operatorTwinStandDownSnapshot) {
        operatorTwinStandDownSnapshot = undefined;
      }
      return restored;
    },
    verifyAgentLivenessAfterStandDown: async () =>
      verifyTelegramAgentLivenessFromFortress({
        fortressPath: wallFortressPath,
        expectedOwnerUid: consoleOwnerUid,
        ...(options.auditLog ? { audit: options.auditLog } : {}),
        auditIdentityId: agentId,
      }),
    // FIX R1 (BLOCKER, fix-round 2): honest, fail-closed probe list -- see
    // `hermesEndpointProbes` above. `resolvedAgentUidGid` is always set by
    // `installHarnessDaemon` before this is called (steps 6 -> 7); if it is
    // somehow still undefined, fail closed to an unreachable synthetic probe
    // rather than defaulting to the CONSOLE owner's uid, which would silently
    // check readability against the wrong identity.
    // FIX F-COARSE-AFTER-EXCLUSIVE (honesty half): the real observation behind
    // the refused-run enforcement sentence. Reads the committed egress-gate
    // registry + this fortress's exclusive-routing marker; never throws, and
    // an unreadable surface reports UNKNOWN rather than "nothing is confined".
    observeAgentConfinement: () => observeAgentConfinementProduction(wallFortressPath),
    // FIX F-COARSE-AFTER-EXCLUSIVE (class half): wired UNCONDITIONALLY, not
    // under `options.exclusiveEgress === true`. The self-heal used to be
    // reachable only through `exclusiveEgressOps` above, so the plain coarse
    // run that hit the defect could not run it. Deliberately calls the
    // production reconcile DIRECTLY rather than through
    // `buildExclusiveWiringInput`, which throws before the parked install has
    // resolved a uid -- this gate runs before any of that.
    reconcileExclusiveRoutingResidue: (armTargetUid, intent) =>
      reconcileStaleExclusiveRoutingProduction({
        agentUid: armTargetUid,
        intent,
        fortressPath: wallFortressPath,
        audit: castleWallAuditBestEffort,
        print,
      }),
    // FIX G3 (re-gate, 2026-07-26): the residue gate's fallback subject. The
    // detect probe resolves a uid only from a RUNNING gateway process in v1, so
    // without this a host whose agent is merely stopped got the unknown-subject
    // refusal -- whose remedy is a full destructive teardown -- on a fortress
    // that is perfectly healthy. `lookupAccountUid` returns `undefined` when the
    // account genuinely does not exist, which is exactly the state the
    // unknown-subject sentence is written for.
    lookupDedicatedAccountUid: async () => realAccountProvisionOps().lookupAccountUid(accountName),
    preArmEndpoints: () => resolveEndpointProbes(newAccountHome, resolvedAgentUidGid, credentialDestPathsToVerify),
    checkUidExistence: async (uid) => {
      const { checkUidExistenceBeforeArm } = await import("../castle-wall/provision/uid-gate.js");
      return checkUidExistenceBeforeArm(accountName, uid, realUidExistenceOps());
    },
    arm: async (uid, ceiling) => {
      const { runEnable } = await import("../cli/castle-wall.js");
      // Bug B (consistency): target the SAME fortress the flow provisioned +
      // ensured a policy daemon for. Without `--fortress`, runEnable resolves
      // via resolveStoragePath(env), which under sudo is root's /var/root
      // fortress -- so a non-default fortress would be probed at the WRONG
      // socket and the arm's own daemon-reachability gate would refuse.
      const code = await runEnable([
        "--fortress",
        wallFortressPath,
        `--agent-uid=${uid}`,
        `--ceiling=${ceiling}`,
        "--no-ttl",
      ]);
      return code === 0 ? { ok: true } : { ok: false, error: `castle-wall enable exited ${code}` };
    },
    postArmEndpoints: () => resolveEndpointProbes(newAccountHome, resolvedAgentUidGid, credentialDestPathsToVerify),
    // FIX G1 (HIGH, 2026-07-07 re-gate 3 / fix-round 3): see
    // `disarmExitCodeDecision` above for the full rationale -- `runDisable`
    // returns (does not throw) a nonzero code on failure, and this closure
    // must throw in that case so `orchestrate.ts`'s already-wired catch
    // routes it to `armed-rollback-failed` instead of silently falling
    // through to `armed-then-rolled-back`.
    disarm: async () => {
      const { runDisable } = await import("../cli/castle-wall.js");
      // Bug B (consistency): disarm the SAME fortress the arm targeted (see the
      // arm op above) so the fast post-arm rollback lever cannot miss the wall
      // it just armed on a non-default fortress.
      //
      // Bug B P1/B round-2: capture the disable outcome alongside the exit
      // code. Only `corroborated_off` is observed-off evidence; a
      // save-accepted-but-inconclusive disable remains a rollback result, not a
      // protection claim.
      let nePreferenceOutcome: DisarmNePreferenceOutcome | undefined;
      const code = await runDisable(["--fortress", wallFortressPath], {
        onDisableNePreferenceOutcome: (outcome) => {
          nePreferenceOutcome = outcome;
        },
      });
      throwIfDisarmFailed(code);
      if (nePreferenceOutcome === undefined) {
        throw new Error("castle-wall disable did not report an NE preference outcome");
      }
      return { nePreferenceOutcome };
    },
    restoreRehome: async (results: RehomeStepResult[]) => {
      // FIX F2/F3 (2026-07-07 fix-round): thread the OPERATOR's uid/gid
      // (the console-session owner this whole flow is provisioning away
      // from) so restored secrets are handed back with correct custody, and
      // report what ACTUALLY restored rather than assuming success.
      // FIX R2 (HIGH, fix-round 2): under sudo, `consoleOwnerUid`/
      // `consoleOwnerGid` (below) are resolved from the SUDO-aware operator
      // identity, not the raw root identity `userInfo()` would otherwise
      // report -- see the `operatorIdentity` resolution above.
      if (!resolvedAgentUidGid) throw new Error("Rollback account identity is unresolved");
      const restoreResult = await restoreRehomeSteps(results, realRehomeOps({ home: newAccountHome, ...resolvedAgentUidGid }), {
        uid: consoleOwnerUid,
        gid: consoleOwnerGid,
      });
      return {
        fullyRestored: restoreResult.fullyRestored,
        restoredCount: restoreResult.steps.filter((s) => s.status === "restored").length,
        attemptedCount: restoreResult.steps.filter((s) => s.status !== "skipped-absent").length,
        backupPaths: results.filter((r) => r.backupPath !== undefined).map((r) => r.backupPath!),
        // FIX (round 5 / R5-2): surface R6 conflict paths (recreated-source
        // restores) so the orchestrator/CLI report "recovered data is safe at
        // <conflictPath>; reconcile manually" instead of a false "restore
        // FAILED / overwrite from the stale backup".
        conflictPaths: restoreResult.steps
          .filter((s) => s.status === "conflict" && s.conflictPath !== undefined)
          .map((s) => s.conflictPath!),
        // FIX (round 5 / R6-2): the GENUINELY-failed source paths (status
        // "failed", distinct from a safe "conflict"), so the CLI keeps the
        // loud manual-recovery frame even when conflicts also occur.
        failedPaths: restoreResult.steps.filter((s) => s.status === "failed").map((s) => s.sourcePath),
        // restoreErrors must match safeRestore in castle-wall/provision/orchestrate.ts.
        restoreErrors: restoreResult.steps.flatMap(step => step.error ? [`${step.sourcePath}: ${step.error}`] : []),
      };
    },
  };

  return withAccountFilesystemRuntime(operatorIdentity, async () => {
  // Every source is inspected before the flow may stop an agent or create an account.
  await verifyRehomeSourceCustody(hermesRehomeAdapter.pathsToRehome(operatorHome).map(entry => entry.sourcePath), operatorChange, hermesRehomeAdapter.pathsToRehome(operatorHome).map(entry => join(newAccountHome, entry.destRelativePath)));
  const outcome = await withProvisionLock(PROVISION_LOCK_PATH, realLockOps(), () =>
    runProvisionFlow(
      {
        agentId,
        accountName,
        ceiling: PROVISION_CEILING,
        detectResult,
        isTty: options.isTty,
        preAnsweredProvision: options.preAnsweredProvision,
        agentGuided: options.agentGuided === true,
        fortressPath: wallFortressPath,
        // Confined-agent egress: the SAME endpoint set the provisioning +
        // probes consume, threaded for the Tier-1 confirm plan-print.
        harnessEndpoints: HERMES_ENDPOINT_SET,
        // S5-6: fine-grained (exclusive-egress) mode -- parked install +
        // exclusive arming stage after the coarse stages prove live.
        fineGrainedDeclared: options.exclusiveEgress === true,
      },
      { ...ops, ...(exclusiveEgressOps !== undefined ? { exclusiveEgress: exclusiveEgressOps } : {}) },
    ),
  );

  return finishProvisionOutcomeWithCustodyNormalize({
    outcome,
    wallFortressPath,
    operator: { uid: operatorIdentity.uid, gid: operatorIdentity.gid },
    print,
    normalize: options.normalizeFortressCustody,
  });
  });
}

/**
 * Custody-normalize chokepoint tail for the protect flow (fortress-ownership
 * spec 2026-07-30 §4(a2)(1), amendment 2): the flow runs with euid 0 and
 * touches the fortress (daemon install, lease writes, arm audit), so ANY
 * outcome -- including an abort after partial mutation -- can leave
 * root-owned entries behind (the Mini2 root-owned `~/.sanctuary` root
 * cause). Hand every root-owned entry back to the resolved operator before
 * the summary is returned; same semantics as `sudo sanctuary castle-wall
 * repair-custody`, loud on failure, never flow-fatal. Exported so the unit
 * suite can prove the production tail normalizes on every outcome kind
 * without driving the root-only provisioning flow end to end.
 */
export async function finishProvisionOutcomeWithCustodyNormalize(input: {
  outcome: ProvisionFlowOutcome;
  wallFortressPath: string;
  operator: { uid: number; gid: number };
  print: (line: string) => void;
  normalize?: (
    normalizeInput: NormalizeFortressCustodyInput,
  ) => Promise<NormalizeFortressCustodyOutcome>;
}): Promise<AutoProvisionSummary> {
  const normalize = input.normalize ?? normalizeFortressCustody;
  const custodyNormalize = await normalize({
    fortressPath: input.wallFortressPath,
    operator: input.operator,
    log: input.print,
  });
  return { ran: true, outcome: input.outcome, custodyNormalize };
}

// ── Real op implementations (drill-only side effects; never exercised by CI) ──

/** Tuning + test seams for {@link runAgentEgressProbesAsUid}. */
export interface AgentEgressProbeOptions {
  /**
   * MED-3 (PR-905 review): max attempts for a POSITIVE-reachability probe
   * before declaring it failed. A single transient network flake against one
   * of the real endpoints must NOT roll back the whole provision, so the
   * reachability checks get a bounded retry. Default 3.
   */
  reachableAttempts?: number;
  /** Backoff between reachability retries (ms). Default 500. */
  backoffMs?: number;
  /** Sleep seam (tests inject a no-op so retries add no wall-clock delay). */
  sleep?: (ms: number) => Promise<void>;
}

/**
 * Run the post-arm as-uid egress probes (confined-agent egress design,
 * section 5): for each declared Hermes endpoint plus the negative control,
 * spawn `sudo -n -u '#<uid>' curl https://<host>:<port>/` and decide
 * reachability from the exit code (0 = reachable; anything else, including a
 * spawn failure, = blocked/unverified -- fail-closed). This whole module
 * runs as ROOT under `sudo sanctuary protect`, so `sudo -u` genuinely
 * changes the REAL uid the wall keys on; `-n` (non-interactive) means a
 * sudoers surprise fails loudly instead of hanging on a prompt. Exported for
 * the unit suite, which drives it with an injected execFile and never spawns
 * real processes.
 *
 * MED-3 (PR-905 review) asymmetric retry: the POSITIVE reachability checks
 * are flake-prone (one transient network blip against a real endpoint should
 * not brick the provision), so each gets a bounded retry (default 3 attempts,
 * short backoff). The NEGATIVE control (a non-listed host must be BLOCKED) is
 * a SECURITY assertion and is single-shot, NEVER retried: one reachable
 * observation of the negative control is a real confinement failure, and
 * retrying could only mask it.
 */
export async function runAgentEgressProbesAsUid(
  uid: number,
  execFileFn: (
    file: string,
    args: string[],
  ) => Promise<{ stdout: string; stderr: string }>,
  options: AgentEgressProbeOptions = {},
): Promise<AgentEgressVerifyReport> {
  const reachableAttempts = Math.max(1, options.reachableAttempts ?? 3);
  const backoffMs = options.backoffMs ?? 500;
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const specs = buildAgentEgressProbeSpecs(HERMES_ENDPOINT_SET);
  const observed: boolean[] = [];
  for (const spec of specs) {
    const { file, args } = asUidTlsProbeArgv(uid, spec.host, spec.port);
    // MED-3: retry ONLY the flake-prone positive-reachability checks; the
    // negative control (expected "blocked") stays single-shot so a security
    // failure is never retried away.
    const attempts = spec.expected === "reachable" ? reachableAttempts : 1;
    let reachable = false;
    for (let attempt = 1; attempt <= attempts; attempt += 1) {
      try {
        await execFileFn(file, args);
        // execFile resolves only on exit code 0.
        reachable = asUidProbeReachableDecision(0);
        break;
      } catch {
        // Nonzero exit, signal death, or spawn failure: blocked/unverified.
        reachable = false;
      }
      if (attempt < attempts) {
        await sleep(backoffMs);
      }
    }
    observed.push(reachable);
  }
  return buildAgentEgressReport(specs, observed);
}

async function pathExists(path: string): Promise<boolean> {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

let lastRehomeTimestampMs = 0;

function formatRehomeTimestamp(date = new Date()): string {
  const requestedMs = date.getTime();
  const timestampMs = requestedMs <= lastRehomeTimestampMs ? lastRehomeTimestampMs + 1 : requestedMs;
  lastRehomeTimestampMs = timestampMs;
  return new Date(timestampMs).toISOString().replace(/[-:.]/g, "");
}

async function hashPathNoFollow(path: string): Promise<{ algorithm: "sha256"; value: string }> {
  const fingerprint = isPrivilegedFilesystemParent()
    ? await transferFingerprint(path, dirname(path), filesystemOperator(path))
    : await fingerprintTree(path);
  return { algorithm: "sha256", value: fingerprint.legacy };
}

interface ParsedVersionedBackup {
  path: string;
  name: string;
  timestamp: string;
  hashPrefix: string;
}

async function listVersionedBackupsForSource(backupRoot: string, sourcePath: string): Promise<ParsedVersionedBackup[]> {
  const rootedStem = `${backupRoot}${sourcePath}.bak-`;
  const dir = dirname(rootedStem);
  const prefix = basename(rootedStem);
  let entries: string[];
  try {
    const guards = isPrivilegedFilesystemParent() ? await openRootBackupParent(rootedStem) : [];
    try { entries = await readdir(dir); }
    finally { await Promise.all(guards.map(handle => handle.close())); }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
    throw err;
  }
  const parsed: ParsedVersionedBackup[] = [];
  for (const entry of entries) {
    const name = entry.endsWith(REHOME_RECORD_SUFFIX) ? entry.slice(0, -REHOME_RECORD_SUFFIX.length) + REHOME_ARCHIVE_SUFFIX : entry;
    if (!name.startsWith(prefix) || parsed.some(item => item.name === name)) continue;
    const storedName = name.endsWith(REHOME_ARCHIVE_SUFFIX) ? name.slice(0, -REHOME_ARCHIVE_SUFFIX.length) : name;
    const suffix = storedName.slice(prefix.length);
    const match = /^(\d{8}T\d{9}Z)-([a-f0-9]{16})$/.exec(suffix);
    if (match === null) continue;
    parsed.push({ path: join(dir, name), name, timestamp: match[1]!, hashPrefix: match[2]! });
  }
  return parsed;
}

const REHOME_BACKUP_MAX_PER_SOURCE = 10;

async function findContentAddressedBackup(
  backupRoot: string,
  sourcePath: string,
  sourceHash: string,
  comparison?: string,
): Promise<string | undefined> {
  const hashPrefix = sourceHash.slice(0, 16);
  const candidates = await listVersionedBackupsForSource(backupRoot, sourcePath);
  for (const candidate of candidates.filter((entry) => entry.hashPrefix === hashPrefix)) {
    try {
      const stored = isPrivilegedFilesystemParent() ? await backupFingerprint(candidate.path, backupRoot) : undefined;
      const candidateHash = stored ? { value: stored.legacy } : await hashPathNoFollow(candidate.path);
      if (candidateHash.value === sourceHash && (comparison === undefined || stored?.comparison === comparison)) {
        return candidate.path;
      }
    } catch {
      // A corrupt/unreadable same-prefix candidate is not dedupe evidence.
    }
  }
  return undefined;
}

async function enforceVersionedBackupRetention(backupRoot: string, sourcePath: string, currentPath?: string): Promise<void> {
  let entries: ParsedVersionedBackup[];
  try { entries = await listVersionedBackupsForSource(backupRoot, sourcePath); }
  catch (error) { process.stderr.write(`Kept backups for ${sourcePath}; retention listing failed: ${(error as Error).message}\n`); return; }
  const retentionKeys = new Map<string, string>();
  if (isPrivilegedFilesystemParent()) {
    const valid: ParsedVersionedBackup[] = [];
    for (const entry of entries) {
      if (!entry.path.endsWith(REHOME_ARCHIVE_SUFFIX)) {
        process.stderr.write(`Kept released-layout backup at ${entry.path}\n`);
        continue;
      }
      try { retentionKeys.set(entry.path, (await backupFingerprint(entry.path, backupRoot)).comparison); valid.push(entry); }
      catch (error) {
        // Only observed missing records or mismatched bytes authorize incomplete-pair removal.
        if (error instanceof IncompleteBackupError && currentPath && entry.name < basename(currentPath)) {
          try { await removeTreeBackup(entry.path); process.stderr.write(`Removed incomplete older backup pair at ${entry.path}\n`); }
          catch { process.stderr.write(`Could not remove incomplete older backup pair at ${entry.path}\n`); }
        } else process.stderr.write(`Kept backup at ${entry.path}: ${(error as Error).message}\n`);
      }
    }
    entries = valid;
  }
  const oldestFirst = [...entries].sort((a, b) => a.name.localeCompare(b.name));
  const newestFirst = [...entries].sort((a, b) => b.name.localeCompare(a.name));
  const keep = new Set<string>();
  const seenHashes = new Set<string>();
  const keepDistinctHash = (entry: { path: string; hashPrefix: string }): boolean => {
    const key = retentionKeys.get(entry.path) ?? entry.hashPrefix;
    if (seenHashes.has(key) || seenHashes.size >= REHOME_BACKUP_MAX_PER_SOURCE) return false;
    keep.add(entry.path);
    seenHashes.add(key);
    return true;
  };
  for (const entry of oldestFirst) {
    if (keepDistinctHash(entry)) break;
  }
  for (const entry of newestFirst) {
    keepDistinctHash(entry);
  }
  const toRemove = entries.filter((entry) => !keep.has(entry.path));
  for (const entry of toRemove) {
    try {
      await removeTreeBackup(entry.path);
    } catch (err) {
      process.stderr.write(`Kept backup at ${entry.path}; retention removal failed: ${(err as Error).message}\n`);
    }
  }
}

function rehomeProvenancePath(backupRoot: string, destPath: string): string {
  return `${backupRoot}/.provenance${destPath}.json`;
}

async function writeJsonRootOnly(path: string, value: unknown): Promise<void> {
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const tmp = `${path}.tmp-${process.pid}-${randomUUID()}`;
  await writeFile(tmp, `${JSON.stringify(value, null, 2)}\n`, { mode: 0o600 });
  await rename(tmp, path);
  await chmod(path, 0o600);
}

async function findUniqueDatedBackupRootPath(backupRoot: string, originalPath: string, label: string, suffix = ""): Promise<string> {
  const base = `${backupRoot}/.${label}${originalPath}.${label}-${formatRehomeTimestamp()}`;
  if (!(await pathExistsNoFollow(`${base}${suffix}`))) return `${base}${suffix}`;
  const MAX_SUFFIX = 1000;
  for (let i = 1; i <= MAX_SUFFIX; i++) {
    const candidate = `${base}.${i}${suffix}`;
    if (!(await pathExistsNoFollow(candidate))) return candidate;
  }
  throw new Error(
    `could not find a free dated root-only ${label} path for ${originalPath} after ${MAX_SUFFIX} attempts; refusing to overwrite`,
  );
}

async function openTransferParent(path: string, rejectWritableParent = false) {
  let parent = dirname(pathResolve(path));
  // Only fixed macOS system aliases may be resolved before checking every operator path component.
  if (process.platform === "darwin") {
    for (const alias of ["/var", "/tmp", "/etc"]) {
      if (parent === alias || parent.startsWith(`${alias}/`)) {
        parent = join(await realpath(alias), relative(alias, parent));
        break;
      }
    }
  }
  return openDirectoryCustodyWithinBase(parent, "/", {
    ...(rejectWritableParent ? { mode: { rejectGroupOrOtherWrite: true } } : {}),
  });
}

async function restoreBackupCopyNoFollow(backupPath: string, targetPath: string): Promise<boolean> {
  // This compatibility implementation is exclusively for ordinary non-root callers.
  if (isPrivilegedFilesystemParent()) throw new Error(`Non-root restore required at ${targetPath}`);
  let metadata;
  try { metadata = await lstat(backupPath); } catch { return false; }
  await mkdir(dirname(targetPath), { recursive: true, mode: 0o700 });
  if (metadata.isSymbolicLink()) await symlink(await readlink(backupPath), targetPath);
  else if (metadata.isDirectory()) await cp(backupPath, targetPath, { recursive: true });
  else await copyFile(backupPath, targetPath);
  return pathExistsNoFollow(targetPath);
}

/** Paths for the non-secret Hermes runtime tree that may be left behind by an aborted dedicated-account run. */
export function hermesRuntimeRehomePaths(
  operatorHome: string,
  newAccountHome: string,
): { sourcePath: string; destPath: string } {
  const operatorBase = stripTrailingSlashes(operatorHome);
  const accountBase = stripTrailingSlashes(newAccountHome);
  return {
    sourcePath: `${operatorBase}/.hermes/hermes-agent`,
    destPath: `${accountBase}/.hermes/hermes-agent`,
  };
}

/**
 * Retry cleanup for the Hermes runtime code tree only. If a previous aborted
 * run left a duplicate non-secret runtime at the dedicated-account
 * destination while the operator source is also present, move the stale
 * destination aside before `rename(source, dest)`.
 */
export async function moveAsideStaleHermesRuntimeDestination(
  operatorHome: string,
  newAccountHome: string,
  expectedUidGid: { uid: number; gid: number },
): Promise<string | undefined> {
  const { sourcePath, destPath } = hermesRuntimeRehomePaths(operatorHome, newAccountHome);
  if (!(await pathExists(sourcePath))) {
    return undefined;
  }
  await verifyRehomeDestinationHomeCustody(newAccountHome, expectedUidGid);
  if (isPrivilegedFilesystemParent()) {
    if (!(await pathExistsNoFollow(destPath))) return undefined;
    const ops = realRehomeOps({ home: newAccountHome, ...expectedUidGid });
    await ops.verifyDestinationHomeCustody(newAccountHome, expectedUidGid);
    return (await ops.displaceDestination(destPath)).displacedPath;
  }
  const destParent = dirname(destPath);
  if (!(await pathExistsNoFollow(destParent))) {
    return undefined;
  }
  const parentGuard = await openDirectoryCustodyWithinBase(destParent, newAccountHome, {
    uid: expectedUidGid.uid,
    mode: { rejectGroupOrOtherWrite: true },
    verifyEveryComponent: true,
  });
  try {
    await parentGuard.revalidate();
    if (!(await pathExistsNoFollow(destPath))) {
      return undefined;
    }
    await parentGuard.revalidate();
    const conflictPath = await findUniqueConflictPath(destPath);
    await parentGuard.revalidate();
    await rename(destPath, conflictPath);
    return conflictPath;
  } finally {
    await parentGuard.close();
  }
}

async function ensureDedicatedHome(home: string, owner: { uid: number; gid: number }): Promise<void> {
  await ensureAccountHomeEntry(home, owner, NEW_ACCOUNT_HOME_BASE);
}

export async function verifyRehomeDestinationHomeCustody(
  newAccountHome: string,
  expectedUidGid: { uid: number; gid: number },
): Promise<void> {
  try {
    await verifyDirectoryCustodyWithinBase(newAccountHome, dirname(newAccountHome), {
      uid: expectedUidGid.uid,
      mode: { rejectGroupOrOtherWrite: true },
      allowMissingLeaf: true,
    });
    if (isPrivilegedFilesystemParent()) {
      try {
        await operatorChange({ op: "inspectOwner", path: newAccountHome, base: newAccountHome, uid: expectedUidGid.uid, excludeDataVault: true }, expectedUidGid);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(
      `account home custody precheck failed for ${newAccountHome}: ${detail}. ` +
        `Inspect ${newAccountHome} and its ancestors under ${dirname(newAccountHome)} before re-running; ` +
        `a pre-existing account home must be a real directory owned by uid ${expectedUidGid.uid} and not group/other-writable, or be absent.`,
      { cause: err },
    );
  }
}

/**
 * FIX (round 5, item b): no-follow existence check. `access()`/`stat()`
 * FOLLOW symlinks, so a DANGLING symlink (a symlink whose target does not
 * exist) reads as "does not exist" -- which let `findUniqueConflictPath` and
 * the restore-conflict guard treat a symlink-occupied path as free and then
 * clobber the symlink with a rename/copy. `lstat` does NOT follow the final
 * component, so ANY name present at `path` (a real file/dir, a live symlink,
 * or a dangling symlink) counts as occupied. Fail-closed: a name we cannot
 * even `lstat` for any reason other than ENOENT is treated as present (never
 * assume a path is free on an ambiguous error before we overwrite it).
 */
async function pathExistsNoFollow(path: string): Promise<boolean> {
  try {
    await lstat(path);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

async function readHarnessConfiguredUid(): Promise<number | undefined> {
  // No configured uid is fabricated; a stopped existing account still goes through account lookup and home custody.
  return undefined;
}

async function readRunningHermesGatewayUid(): Promise<number | undefined> {
  try {
    const { stdout } = await execFileAsync("/bin/ps", ["-axo", "uid,command"]);
    const line = stdout.split("\n").find((l) => l.includes("hermes_cli.main gateway"));
    if (!line) return undefined;
    const match = /^\s*(\d+)/.exec(line);
    return match ? Number(match[1]) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * FIX F6 (HIGH, Codex second family, 2026-07-07 fix-round): verify that the
 * account at `candidateUid` is GENUINELY the expected `sanctuary-<agentId>`
 * dedicated service account, not merely some other non-console uid >=
 * ceiling (a stale prior service account, or any other daemon/service
 * account happens to satisfy the uid test). Checks, ALL of which must hold:
 *   - the account NAME at this uid is exactly `expectedAccountName`
 *     (`sanctuary-<agentId>`), read via `dscl . -search /Users UniqueID` so
 *     the name<->uid binding comes from the directory service, not assumed;
 *   - `IsHidden` is truthy (`1`, `YES`, or `TRUE`; macOS uses `YES` on
 *     some of its own hidden accounts);
 *   - the login shell is `/usr/bin/false` (no-login shape).
 * Any dscl failure, any missing field, or any mismatch resolves
 * `"indeterminate"`/`"not-dedicated"` -- fail-closed, never `"verified-dedicated"`
 * on an ambiguous read.
 */
async function resolveAccountShapeVerdict(
  expectedAccountName: string,
  candidateUid: number,
): Promise<"verified-dedicated" | "not-dedicated" | "indeterminate"> {
  try {
    const { stdout: searchOut } = await execFileAsync("/usr/bin/dscl", [
      ".",
      "-search",
      "/Users",
      "UniqueID",
      String(candidateUid),
    ]);
    // FIX (round 5, item N4): dscl -search emits the parenthesized multi-line
    // form (`<name>\t\tUniqueID = (\n  <uid>\n)`); the pre-fix same-line-digit
    // regex never matched it, so this verdict ALWAYS fell to "not-dedicated"
    // and the alreadyDedicated fast-path could never confirm a genuinely
    // dedicated account. Parse the real shape and require the expected account
    // name to be among the matched records.
    const searchedNames = parseDsclSearchAccountNames(searchOut, candidateUid);
    if (!searchedNames.includes(expectedAccountName)) {
      return "not-dedicated";
    }
    const { stdout: hiddenOut } = await execFileAsync("/usr/bin/dscl", [
      ".",
      "-read",
      `/Users/${expectedAccountName}`,
      "IsHidden",
    ]);
    const hiddenValue = dsclAttributeValueLineRegExp("IsHidden").exec(hiddenOut)?.[1]?.trim();
    if (parseServiceAccountIsHidden(hiddenValue) !== true) {
      return "not-dedicated";
    }
    const { stdout: shellOut } = await execFileAsync("/usr/bin/dscl", [
      ".",
      "-read",
      `/Users/${expectedAccountName}`,
      "UserShell",
    ]);
    if (!/UserShell:\s*\/usr\/bin\/false/.test(shellOut)) {
      return "not-dedicated";
    }
    return "verified-dedicated";
  } catch {
    // Fail-closed: any probe error is indeterminate, never verified.
    return "indeterminate";
  }
}

async function confirmOnTty(promptText: string): Promise<boolean> {
  const readline = await import("node:readline/promises");
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question(promptText);
    return /^y(es)?$/i.test(answer.trim());
  } finally {
    rl.close();
  }
}

export async function canonicalizeHomeDirectory(
  rawPath: string,
  realpathFn: (path: string) => Promise<string> = realpath,
): Promise<string> {
  const normalized = normalizePath(rawPath);
  const trimmed = normalized === "/" ? normalized : stripTrailingSlashes(normalized);
  const pendingSegments: string[] = [];
  let cursor = trimmed;
  while (true) {
    try {
      const resolvedPrefix = await realpathFn(cursor);
      const combined = pendingSegments.length === 0 ? resolvedPrefix : join(resolvedPrefix, ...pendingSegments);
      const normalizedCombined = normalizePath(combined);
      return normalizedCombined === "/" ? normalizedCombined : stripTrailingSlashes(normalizedCombined);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code !== "ENOENT" && code !== "ENOTDIR") throw err;
      const parent = dirname(cursor);
      if (parent === cursor) throw err;
      pendingSegments.unshift(basename(cursor));
      cursor = parent;
    }
  }
}

export interface DsclReadResult {
  readonly code: number;
  readonly stdout: string;
  readonly stderr: string;
  readonly execErrorCode?: string;
}

export type DsclRecordReadDecision = "present" | "record-absent" | "unknown";

export type DsclAttributeReadDecision =
  | { readonly kind: "value"; readonly value: string }
  | { readonly kind: "attribute-absent" }
  | { readonly kind: "record-absent" }
  | { readonly kind: "unknown"; readonly diagnostic: string };

const DSCL_STDIO_MAXBUFFER_ERROR = "ERR_CHILD_PROCESS_STDIO_MAXBUFFER";
const DSCL_DIAGNOSTIC_MAX_CHARS = 512;
const DSCL_RECORD_NOT_FOUND_RE = /eDSRecordNotFound|DS Error:\s*-14136|Invalid Path/i;
const DSCL_NO_SUCH_KEY_RE = /^No such key:\s*([A-Za-z_][A-Za-z0-9_-]*)\b/i;
const DSCL_ATTRIBUTE_LINE_RE = /^(?:dsAttrTypeNative:)?([A-Za-z_][A-Za-z0-9_-]*):(?:\s|$)/;

function dsclRawDiagnostic(result: Pick<DsclReadResult, "stdout" | "stderr">): string {
  return [result.stderr, result.stdout]
    .filter((part) => part.trim().length > 0)
    .join("\n")
    .trim();
}

function dsclDiagnosticLines(result: Pick<DsclReadResult, "stdout" | "stderr">): string[] {
  return dsclRawDiagnostic(result)
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function allDsclDiagnosticLinesMatch(
  result: Pick<DsclReadResult, "stdout" | "stderr">,
  predicate: (line: string) => boolean,
): boolean {
  const lines = dsclDiagnosticLines(result);
  return lines.length > 0 && lines.every(predicate);
}

function boundedDsclDiagnostic(summary: string): string {
  if (summary.length <= DSCL_DIAGNOSTIC_MAX_CHARS) return summary;
  return `${summary.slice(0, DSCL_DIAGNOSTIC_MAX_CHARS - "...<truncated>".length)}...<truncated>`;
}

function summarizeDsclNames(names: ReadonlySet<string>): string {
  const sorted = [...names].sort((a, b) => a.localeCompare(b));
  const shown = sorted.slice(0, 8);
  return shown.join(", ") + (sorted.length > shown.length ? `, +${sorted.length - shown.length} more` : "");
}

function summarizeDsclStream(label: "stdout" | "stderr", content: string): string | undefined {
  const lines = content
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  if (lines.length === 0) return undefined;

  const attributeNames = new Set<string>();
  const missingAttributeNames = new Set<string>();
  let recordNotFoundLines = 0;
  let unclassifiedLines = 0;

  for (const line of lines) {
    const noSuchKey = DSCL_NO_SUCH_KEY_RE.exec(line);
    if (noSuchKey !== null) {
      missingAttributeNames.add(noSuchKey[1]!);
      continue;
    }
    if (DSCL_RECORD_NOT_FOUND_RE.test(line)) {
      recordNotFoundLines += 1;
      continue;
    }
    const attribute = DSCL_ATTRIBUTE_LINE_RE.exec(line);
    if (attribute !== null) {
      attributeNames.add(attribute[1]!);
      continue;
    }
    unclassifiedLines += 1;
  }

  const parts = [
    `${label}: ${Buffer.byteLength(content, "utf8")} bytes`,
    `${lines.length} line${lines.length === 1 ? "" : "s"}`,
  ];
  if (attributeNames.size > 0) parts.push(`attributes=[${summarizeDsclNames(attributeNames)}]`);
  if (missingAttributeNames.size > 0) {
    parts.push(`missing-attributes=[${summarizeDsclNames(missingAttributeNames)}]`);
  }
  if (recordNotFoundLines > 0) parts.push(`record-not-found-lines=${recordNotFoundLines}`);
  if (unclassifiedLines > 0) parts.push(`unclassified-lines=${unclassifiedLines}`);
  return parts.join(", ");
}

export function dsclDiagnostic(result: DsclReadResult): string {
  const parts = [
    result.execErrorCode !== undefined ? `exec-error=${result.execErrorCode}` : undefined,
    summarizeDsclStream("stderr", result.stderr),
    summarizeDsclStream("stdout", result.stdout),
  ].filter((part): part is string => part !== undefined && part.length > 0);
  return boundedDsclDiagnostic(parts.join("; "));
}

function escapeRegExpLiteral(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function dsclAttributeValueLineRegExp(attribute: string): RegExp {
  return new RegExp(`^(?:dsAttrTypeNative:)?${escapeRegExpLiteral(attribute)}:\\s*(.*)$`, "m");
}

export function decideDsclRecordRead(result: DsclReadResult): DsclRecordReadDecision {
  // Test-only retained: production existence probes read explicit attributes.
  if (result.code === 0) return "present";
  if (result.execErrorCode === DSCL_STDIO_MAXBUFFER_ERROR) return "unknown";
  if (result.execErrorCode !== undefined) return "unknown";
  return allDsclDiagnosticLinesMatch(result, (line) => DSCL_RECORD_NOT_FOUND_RE.test(line))
    ? "record-absent"
    : "unknown";
}

export function decideDsclAttributeRead(
  attribute: "UniqueID" | "NFSHomeDirectory" | "IsHidden" | "UserShell",
  result: DsclReadResult,
): DsclAttributeReadDecision {
  if (result.code !== 0) {
    if (result.execErrorCode === DSCL_STDIO_MAXBUFFER_ERROR) {
      return { kind: "unknown", diagnostic: dsclDiagnostic(result) };
    }
    if (result.execErrorCode !== undefined) {
      return { kind: "unknown", diagnostic: dsclDiagnostic(result) };
    }
    return allDsclDiagnosticLinesMatch(result, (line) => DSCL_RECORD_NOT_FOUND_RE.test(line))
      ? { kind: "record-absent" }
      : { kind: "unknown", diagnostic: dsclDiagnostic(result) };
  }
  const match = dsclAttributeValueLineRegExp(attribute).exec(result.stdout);
  if (match !== null) return { kind: "value", value: match[1]!.trim() };
  if (
    result.stdout.trim().length === 0 &&
    allDsclDiagnosticLinesMatch(result, (line) => DSCL_NO_SUCH_KEY_RE.test(line))
  ) {
    return { kind: "attribute-absent" };
  }
  return { kind: "unknown", diagnostic: dsclDiagnostic(result) };
}

export function realAccountProvisionOps() {
  const dsclReadResult = async (args: readonly string[]): Promise<DsclReadResult> => {
    try {
      const { stdout, stderr } = await execFileAsync("/usr/bin/dscl", [...args]);
      return { code: 0, stdout, stderr };
    } catch (err) {
      const e = err as { code?: unknown; stdout?: unknown; stderr?: unknown; message?: unknown };
      return {
        code: typeof e.code === "number" ? e.code : 1,
        ...(typeof e.code === "string" ? { execErrorCode: e.code } : {}),
        stdout: typeof e.stdout === "string" ? e.stdout : "",
        stderr:
          typeof e.stderr === "string"
            ? e.stderr
            : typeof e.message === "string"
              ? e.message
              : "",
      };
    }
  };
  const recordExists = async (accountName: string): Promise<boolean> => {
    const result = await dsclReadResult([".", "-read", `/Users/${accountName}`, "UniqueID"]);
    const decision = decideDsclAttributeRead("UniqueID", result);
    if (decision.kind === "value" || decision.kind === "attribute-absent") return true;
    if (decision.kind === "record-absent") return false;
    throw new Error(
      `dscl could not determine whether ${accountName} exists (${decision.diagnostic || "no diagnostic"})`,
    );
  };
  const readAttribute = async (
    accountName: string,
    attribute: "UniqueID" | "NFSHomeDirectory" | "IsHidden" | "UserShell",
  ): Promise<{ kind: "value"; value: string } | { kind: "attribute-absent" } | { kind: "record-absent" }> => {
    const result = await dsclReadResult([".", "-read", `/Users/${accountName}`, attribute]);
    const decision = decideDsclAttributeRead(attribute, result);
    if (decision.kind !== "unknown") return decision;
    throw new Error(
      `dscl could not read ${attribute} for ${accountName} (${decision.diagnostic || "no diagnostic"})`,
    );
  };
  const readExistingAttribute = async (
    accountName: string,
    attribute: "UniqueID" | "NFSHomeDirectory" | "IsHidden" | "UserShell",
  ): Promise<string | undefined> => {
    const read = await readAttribute(accountName, attribute);
    if (read.kind === "value") return read.value;
    if (read.kind === "attribute-absent") return undefined;
    throw new Error(`directory-service record "${accountName}" disappeared while reading ${attribute}`);
  };
  const readExistingUid = async (accountName: string): Promise<number> => {
    const uidText = await readExistingAttribute(accountName, "UniqueID");
    if (uidText === undefined) {
      throw new Error(
        `directory-service record "${accountName}" exists but UniqueID is missing; refusing to treat it as absent`,
      );
    }
    const uid = Number(uidText);
    if (!Number.isSafeInteger(uid) || uid <= 0) {
      throw new Error(`dscl returned an invalid UniqueID for ${accountName}: ${uidText}`);
    }
    return uid;
  };
  return {
    lookupAccountUid: async (accountName: string): Promise<number | undefined> => {
      if (!(await recordExists(accountName))) return undefined;
      return readExistingUid(accountName);
    },
    canonicalizeHomeDirectory,
    highestAssignedUid: async (): Promise<number> => {
      const { stdout } = await execFileAsync("/usr/bin/dscl", [".", "-list", "/Users", "UniqueID"]);
      return parseHighestAssignedUidFromDsclList(stdout, PROVISION_CEILING - 1);
    },
    lookupAccountNamesByUid: async (uid: number): Promise<readonly string[]> => {
      if (!Number.isSafeInteger(uid)) {
        throw new Error(`uid must be a safe integer for direct lookup (got ${String(uid)})`);
      }
      const result = await dsclReadResult([".", "-search", "/Users", "UniqueID", String(uid)]);
      if (result.code !== 0) {
        throw new Error(`dscl could not search accounts by uid ${uid} (${dsclDiagnostic(result)})`);
      }
      return parseDsclSearchAccountNames(result.stdout, uid);
    },
    lookupAccountRecord: async (
      accountName: string,
    ): Promise<{ uid: number; homeDirectory?: string; isHidden?: boolean; userShell?: string } | undefined> => {
      if (!(await recordExists(accountName))) return undefined;
      const uid = await readExistingUid(accountName);
      const homeDirectory = await readExistingAttribute(accountName, "NFSHomeDirectory");
      const hiddenText = await readExistingAttribute(accountName, "IsHidden");
      const userShell = await readExistingAttribute(accountName, "UserShell");
      const parsedHidden = parseServiceAccountIsHidden(hiddenText);
      return {
        uid,
        ...(homeDirectory !== undefined ? { homeDirectory } : {}),
        ...(parsedHidden !== undefined ? { isHidden: parsedHidden } : {}),
        ...(userShell !== undefined ? { userShell } : {}),
      };
    },
    createUser: async (
      accountName: string,
      uid: number,
      comment: string | undefined,
      homeDirectory: string,
    ): Promise<void> => {
      // Drill-only: real account creation happens exclusively in an
      // Erik-present console ceremony on real hardware. This build never
      // invokes this path in CI or in any automated run; it exists so the
      // production ops object satisfies the AccountProvisionOps interface
      // for the orchestration to call end to end during the drill.
      //
      // FIX F7 + S5 drill D4: `-home` is the primary directory-service writer
      // for NFSHomeDirectory. A redundant post-create `dscl -create
      // NFSHomeDirectory` remains only a plausible, unproven D4 suspect; a
      // hardware capture showing sysadminctl's read-back plus the redundant
      // write failure would confirm it. Post-create hardening now runs through
      // `hardenCreatedUser`, inside the observed recovery envelope.
      await execFileAsync("/usr/sbin/sysadminctl", [
        "-addUser",
        accountName,
        "-UID",
        String(uid),
        "-shell",
        "/usr/bin/false",
        "-home",
        homeDirectory,
        ...(comment ? ["-fullName", comment] : []),
      ]);
    },
    hardenCreatedUser: async (accountName: string): Promise<void> => {
      await execFileAsync("/usr/bin/dscl", [".", "-create", `/Users/${accountName}`, "IsHidden", "1"]);
    },
  };
}

/**
 * FIX G2 (HIGH, 2026-07-07 re-gate 3 / fix-round 3): find a conflict-sibling
 * path that does NOT already exist, trying `${sourcePath}.restored-conflict`
 * first, then `.restored-conflict.1`, `.restored-conflict.2`, ... . The R6
 * fix (fix-round 2) stopped `restore` from overwriting a RECREATED
 * `sourcePath`, but the conflict-sibling target it restored into
 * (`${sourcePath}.restored-conflict`) was itself unguarded: a PRE-EXISTING
 * conflict sibling (left over from a prior aborted run, or planted by the
 * operator/some other process) was silently clobbered by the rename/copy --
 * the exact R6 defect, one path over, while still reporting a "handled
 * safely" `{ restored: false, conflictPath }` outcome. Bounded at 1000
 * suffixes (fail-closed: this is a real-ops path, not a place to spin
 * forever on a pathological directory full of stale conflict files).
 *
 * FIX (round 5, item b): existence is checked with {@link pathExistsNoFollow}
 * (`lstat`, no symlink follow), not `access()`. A DANGLING symlink at the
 * conflict target otherwise read as "free" under `access()` and got clobbered
 * by the rename/copy -- the exact G2 defect, one indirection over. Any
 * symlink at a candidate path (live or dangling) now counts as occupied, so
 * the moved data lands on a genuinely free name and never destroys a symlink
 * an operator or prior run left behind.
 */
async function findUniqueConflictPath(sourcePath: string): Promise<string> {
  const base = `${sourcePath}.restored-conflict`;
  if (!(await pathExistsNoFollow(base))) {
    return base;
  }
  const MAX_SUFFIX = 1000;
  for (let i = 1; i <= MAX_SUFFIX; i++) {
    const candidate = `${base}.${i}`;
    if (!(await pathExistsNoFollow(candidate))) {
      return candidate;
    }
  }
  throw new Error(
    `could not find a free conflict-sibling path for ${sourcePath} after ${MAX_SUFFIX} attempts; refusing to overwrite`,
  );
}

/**
 * Recursively chmod a file or directory tree (files 0600, dirs 0700),
 * matching custody mode for both shapes.
 *
 * FIX (round 5, item N2): symlink-safe. The pre-fix helper used `stat`
 * (follows symlinks) and `readdir` on a path that could itself be a
 * symlink-to-directory, so a symlink smuggled into a moved/restored secret
 * tree let a ROOT chmod escape the tree and alter an arbitrary operator file,
 * or recurse through the link's target. Now every entry is `lstat`'d first:
 * a symlink is SKIPPED entirely (its own permission bits are irrelevant on
 * Linux and must never be dereferenced), and recursion only descends into a
 * REAL directory, never a symlink-to-directory.
 */
async function chmodRecursive(path: string): Promise<void> {
  const st = await lstat(path);
  if (st.isSymbolicLink()) {
    // Never chmod a symlink's target, never recurse through it.
    return;
  }
  if (st.isDirectory()) {
    await chmod(path, 0o700);
    const { readdir } = await import("node:fs/promises");
    const { join } = await import("node:path");
    const entries = await readdir(path);
    for (const entry of entries) {
      await chmodRecursive(join(path, entry));
    }
  } else {
    await chmod(path, 0o600);
  }
}

/** Data-vault exclusions must match excludedDataVault in storage/operator-fs-tree.ts. */
function isMacosTccDataVaultPath(path: string): boolean {
  const normalized = path.replace(/\\/g, "/");
  return (
    normalized.endsWith("/Library/Caches/com.apple.containermanagerd") ||
    normalized.includes("/Library/Caches/com.apple.containermanagerd/")
  );
}

function shouldExcludeChownPath(path: string, err?: unknown): boolean {
  if (!isMacosTccDataVaultPath(path)) return false;
  if (err === undefined) return true;
  const code = (err as NodeJS.ErrnoException).code;
  return code === undefined || code === "EPERM" || code === "EACCES" || code === "ENOENT";
}

async function chownRecursive(path: string, uid: number, gid: number): Promise<{ excludedPaths: string[] }> {
  if (isPrivilegedFilesystemParent()) throw new Error(`Non-root ownership operation required at ${path}`);
  const excludedPaths: string[] = [];
  await chownRecursiveInner(path, uid, gid, excludedPaths);
  return { excludedPaths };
}

async function chownRecursiveInner(path: string, uid: number, gid: number, excludedPaths: string[]): Promise<void> {
  if (shouldExcludeChownPath(path)) { excludedPaths.push(path); return; }
  const operator = filesystemOperator(path);
  const parent = await openTransferParent(path);
  try {
    let handle;
    try { handle = await open(path, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ELOOP" || shouldExcludeChownPath(path, error)) { excludedPaths.push(path); return; }
      throw error;
    }
    try {
      const metadata = await handle.stat();
      // Ownership transfer acts only on the opened expected-owner inode; regular files must have one name.
      if (![0, operator.uid, uid].includes(metadata.uid) || (!metadata.isDirectory() && !(metadata.isFile() && metadata.nlink === 1))) throw new Error(`Custody transfer refused at ${path}: unexpected owner, file type or link count (uid ${metadata.uid}, links ${metadata.nlink}, mode ${(metadata.mode & 0o7777).toString(8)}); inspect custody and restore the expected owner and a single-name regular file or directory before retrying`);
      await parent.revalidate();
      await handle.chown(uid, gid);
      if (metadata.isDirectory()) {
        for (const entry of await readdir(path)) await chownRecursiveInner(join(path, entry), uid, gid, excludedPaths);
      }
    } finally { await handle.close(); }
  } finally { await parent.close(); }
}

/** Inspect prospective sources using their owner before any provisioning change. */
async function verifyRehomeSourceCustody(paths: string[], change = operatorChange, destinations: string[] = []): Promise<void> {
  try {
  for (const [index, path] of paths.entries()) {
    const destination = destinations[index];
    if (!destination) continue;
    const destinationPresent = await pathExistsNoFollow(destination);
    for (const original of [path, destination]) {
      const leftovers = await findMovedTrees(original);
      if (!leftovers.length) continue;
      // An empty destination cannot choose between earlier contents and a new run.
      if (!destinationPresent) throw new Error(`Nothing has changed. Leftover at ${leftovers.join(", ")} beside ${original}; destination ${destination} is empty. Rename it back to ${original} or remove it, then run again.`);
      process.stderr.write(`Leftover at ${leftovers.join(", ")} beside ${original}; destination ${destination} exists. Continuing without changing the leftover.\n`);
    }
  }
  for (const path of paths) {
    const owner = filesystemOperator(path);
    try { await change({ op: "inspectOwner", path, base: dirname(path), uid: owner.uid }, owner); }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
  }
  } catch (error) {
    throw new Error(`Nothing has changed. Pre-change home check refused: ${(error as Error).message}`, { cause: error });
  }
}

/** Rehome and restore operations with a temporary backup override for non-root tests. */
export function realRehomeOps(declaredAccount: { home: string; uid: number; gid: number }, opts?: { backupRoot?: string; transferDependencies?: TreeTransferDependencies }) {
  const backupRoot = opts?.backupRoot ?? ROOT_REHOME_BACKUP_DIRECTORY;
  const requireRootBackup = (path = backupRoot): void => {
    if (isPrivilegedFilesystemParent()) requireBackupPath(backupRoot, path);
  };
  const requireDedicatedPath = (path: string): void => {
    if (!isPrivilegedFilesystemParent()) return;
    if (!declaredAccount || !pathResolve(declaredAccount.home).startsWith(`${NEW_ACCOUNT_HOME_BASE}/`) || (pathResolve(path) !== pathResolve(declaredAccount.home) && !pathResolve(path).startsWith(`${pathResolve(declaredAccount.home)}/`))) throw new Error(`Dedicated account custody is unresolved at ${path}`);
  };
  const accountFor = (path: string) => {
    requireDedicatedPath(path);
    if (!declaredAccount) throw new Error(`Rehome account identity is unresolved at ${path}`);
    return declaredAccount;
  };
  const hashPath = async (path: string): Promise<{ algorithm: "sha256"; value: string }> => {
    if (!isPrivilegedFilesystemParent()) return hashPathNoFollow(path);
    if (pathResolve(path).startsWith(`${pathResolve(backupRoot)}/`)) return { algorithm: "sha256", value: (await backupFingerprint(path, backupRoot)).legacy };
    const accountPath = declaredAccount && (pathResolve(path) === pathResolve(declaredAccount.home) || pathResolve(path).startsWith(`${pathResolve(declaredAccount.home)}/`));
    const owner = accountPath ? declaredAccount! : filesystemOperator(path);
    const base = accountPath ? declaredAccount!.home : dirname(path);
    return { algorithm: "sha256", value: (await transferFingerprint(path, base, owner, opts?.transferDependencies)).legacy };
  };
  const restoreBackup = async (backupPath: string, target: string): Promise<boolean> => {
    if (!isPrivilegedFilesystemParent()) return restoreBackupCopyNoFollow(backupPath, target);
    requireRootBackup(backupPath);
    return restoreTreeBackup(backupPath, target, backupRoot, filesystemOperator(target), dirname(target), opts?.transferDependencies);
  };
  const change = opts?.transferDependencies?.change ?? operatorChange;
  return {
    verifySourceCustody: (paths: string[], destinations?: string[]) => verifyRehomeSourceCustody(paths, change, destinations),
    verifyDestinationHomeCustody: async (
      newAccountHome: string,
      expectedUidGid: { uid: number; gid: number },
    ): Promise<void> => {
      await verifyRehomeDestinationHomeCustody(newAccountHome, expectedUidGid);

    },
    prepareDestinationParentCustody: async (
      destPath: string,
      newAccountHome: string,
      expectedUidGid: { uid: number; gid: number },
    ) => {

      requireDedicatedPath(destPath);
      const parent = dirname(destPath);
      try {
        if (isPrivilegedFilesystemParent()) {
          await transferTarPath();
          await ensureDedicatedHome(newAccountHome, expectedUidGid);
          await operatorChange({ op: "mkdir", path: parent, base: newAccountHome, mode: 0o700 }, expectedUidGid);
          return await openDirectoryCustodyWithinBase(parent, newAccountHome, { uid: expectedUidGid.uid, mode: { rejectGroupOrOtherWrite: true }, verifyEveryComponent: true });
        }
        const firstCreated = await mkdir(parent, { recursive: true, mode: 0o700 });
        if (firstCreated !== undefined) {
          await chownCreatedDirChain(firstCreated, parent, expectedUidGid);
        }
        return await openDirectoryCustodyWithinBase(parent, newAccountHome, {
          uid: expectedUidGid.uid,
          mode: { rejectGroupOrOtherWrite: true },
          verifyEveryComponent: true,
        });
      } catch (err) {
        const detail = err instanceof Error ? err.message : String(err);
        throw new Error(
          `destination parent custody check failed for ${destPath}: ${detail}. ` +
            `Refusing to move a re-homed secret unless every directory from ${newAccountHome} ` +
            `through ${parent} is a real uid ${expectedUidGid.uid} directory with no group/other write bit.`,
          { cause: err },
        );
      }
    },
    pathExists,
    pathExistsNoFollow,
    hashPath,
    readDestinationProvenance: async (sourcePath: string, destPath: string) => {
      const provenancePath = rehomeProvenancePath(backupRoot, destPath);
      let parsed: unknown;
      try {
        if (isPrivilegedFilesystemParent()) {
          const guards = await openRootBackupParent(provenancePath);
          try {
            const record = await open(provenancePath, fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW | fsConstants.O_NONBLOCK);
            try {
              const held = await record.stat();
              if (!held.isFile() || held.uid !== 0 || held.nlink !== 1 || (held.mode & 0o7777) !== 0o600) throw new Error(`Provenance custody refused at ${provenancePath}`);
              parsed = JSON.parse(await record.readFile("utf8"));
            } finally { await record.close(); }
          } finally { await Promise.all(guards.map(handle => handle.close())); }
        } else parsed = JSON.parse(await readFile(provenancePath, "utf8"));
      } catch {
        return undefined;
      }
      if (parsed === null || typeof parsed !== "object") return undefined;
      const record = parsed as Record<string, unknown>;
      const destHash = record.dest_hash;
      if (destHash === null || typeof destHash !== "object") return undefined;
      const hashRecord = destHash as Record<string, unknown>;
      if (
        record.schema_version !== 1 ||
        record.source_path !== sourcePath ||
        record.dest_path !== destPath ||
        hashRecord.algorithm !== "sha256" ||
        typeof hashRecord.value !== "string" ||
        typeof record.recorded_at !== "string"
      ) {
        return undefined;
      }
      return {
        schemaVersion: 1 as const,
        sourcePath,
        destPath,
        destHash: { algorithm: "sha256" as const, value: hashRecord.value },
        recordedAt: record.recorded_at,
      };
    },
    recordDestinationProvenance: async (sourcePath: string, destPath: string): Promise<void> => {
      requireRootBackup();
      if (isPrivilegedFilesystemParent()) await prepareBackupDirectory(backupRoot);
      const destHash = await hashPath(destPath);
      await writeJsonRootOnly(rehomeProvenancePath(backupRoot, destPath), {
        schema_version: 1,
        source_path: sourcePath,
        dest_path: destPath,
        dest_hash: destHash,
        recorded_at: new Date().toISOString(),
      });
    },
    clearDestinationProvenance: async (_sourcePath: string, destPath: string): Promise<void> => {
      requireRootBackup();
      if (isPrivilegedFilesystemParent()) await prepareBackupDirectory(backupRoot);
      await rm(rehomeProvenancePath(backupRoot, destPath), { force: true });
    },
    displaceDestination: async (destPath: string, recorded?: (path: string) => void): Promise<{ displacedPath: string }> => {
      requireRootBackup();
      requireDedicatedPath(destPath);
      if (isPrivilegedFilesystemParent()) await transferTarPath();
      if (isPrivilegedFilesystemParent()) await prepareBackupDirectory(backupRoot);
      const displacedPath = await findUniqueDatedBackupRootPath(backupRoot, destPath, "displaced", isPrivilegedFilesystemParent() ? REHOME_ARCHIVE_SUFFIX : "");
      if (isPrivilegedFilesystemParent()) {
        const account = accountFor(destPath);
        const leftover = movedTreePath(destPath);
        await change({ op: "rename", path: destPath, base: account.home, destination: leftover, destinationBase: account.home }, account);
        try { await createTreeBackup(leftover, displacedPath, backupRoot, account, account.home, opts?.transferDependencies); }
        catch (error) {
          try { await change({ op: "rename", path: leftover, base: account.home, destination: destPath, destinationBase: account.home }, account); }
          catch (restoreError) { throw new Error(`Archive did not complete; destination remains at ${leftover}; restoring its name failed: ${(restoreError as Error).message}; archive failure: ${(error as Error).message}`, { cause: restoreError }); }
          throw error;
        }
        // A completed archive is recorded before removing its renamed account tree.
        recorded?.(displacedPath);
        try { await change({ op: "remove", path: leftover, base: account.home, recursive: true, force: false }, account); }
        catch (error) { throw new Error(`Destination archived at ${displacedPath}; list with sudo /usr/bin/tar -tf '${displacedPath.replace(/'/g, "'\\''")}'; cleanup failed; leftover at ${leftover}: ${(error as Error).message}`, { cause: error }); }
      } else {
        await mkdir(dirname(displacedPath), { recursive: true, mode: 0o700 });
        await rename(destPath, displacedPath);
      }
      return { displacedPath };
    },
    restoreDisplacedDestination: async (
      displacedPath: string,
      destPath: string,
    ): Promise<{ restored: boolean; conflictPath?: string }> => {
      requireRootBackup(displacedPath);
      requireDedicatedPath(destPath);
      if (isPrivilegedFilesystemParent()) {
        const account = accountFor(destPath);
        if (await pathExistsNoFollow(destPath)) return { restored: false, conflictPath: displacedPath };
        const restored = await restoreTreeBackup(displacedPath, destPath, backupRoot, account, account.home, opts?.transferDependencies);
        if (restored) await removeTreeBackup(displacedPath);
        return { restored };
      }
      if (!(await pathExistsNoFollow(displacedPath))) return { restored: false };
      await mkdir(dirname(destPath), { recursive: true, mode: 0o700 });
      if (await pathExistsNoFollow(destPath)) {
        return { restored: false, conflictPath: displacedPath };
      }
      await rename(displacedPath, destPath);
      return { restored: await pathExistsNoFollow(destPath) };
    },
    backup: async (path: string): Promise<{ backupPath: string }> => {
      requireRootBackup();
      if (isPrivilegedFilesystemParent()) await transferTarPath();
      // Fix M4: the pre-re-home secrets backup MUST be root-only (0600 for
      // files, 0700 for directories) -- NEVER an operator-readable plaintext
      // copy whose mode is left to whatever the process umask happens to
      // produce (AGENTS.md invariant #6). `copyFile` does not accept a mode
      // argument, so the mode is set explicitly with `chmod` immediately
      // after the copy, closing the umask-dependent window.
      const sourceHash = await hashPath(path);
      const comparison = isPrivilegedFilesystemParent() ? (await transferFingerprint(path, dirname(path), filesystemOperator(path), opts?.transferDependencies)).comparison : undefined;
      if (isPrivilegedFilesystemParent()) await prepareBackupDirectory(backupRoot);
      const existing = await findContentAddressedBackup(backupRoot, path, sourceHash.value, comparison);
      if (existing !== undefined) {
        await enforceVersionedBackupRetention(backupRoot, path);
        return { backupPath: existing };
      }
      const backupPath = `${backupRoot}${path}.bak-${formatRehomeTimestamp()}-${sourceHash.value.slice(0, 16)}${isPrivilegedFilesystemParent() ? REHOME_ARCHIVE_SUFFIX : ""}`;
      if (isPrivilegedFilesystemParent()) {
        await createTreeBackup(path, backupPath, backupRoot, filesystemOperator(path), dirname(path), opts?.transferDependencies);
        await enforceVersionedBackupRetention(backupRoot, path, backupPath);
        return { backupPath };
      }
      await mkdir(dirname(backupPath), { recursive: true, mode: 0o700 });
      if (await pathExistsNoFollow(backupPath)) {
        throw new Error(`versioned re-home backup path already exists, refusing to overwrite: ${backupPath}`);
      }
      // FIX (round 5 / R3-1): decide the shape by `lstat` (no-follow), not
      // `stat`. A symlinked secret must be backed up as the LINK itself, never
      // dereferenced -- otherwise `stat` reports a symlink-to-directory as a
      // directory and the recursive copy below would follow it into
      // operator-owned space (and `cp` with dereference:false would instead
      // produce a data-less symlink "backup"). This matches the PR's pervasive
      // lstat/no-follow symlink posture (N2, R2-1, R2-4).
      const st = await lstat(path);
      if (st.isSymbolicLink()) {
        // Preserve the link faithfully (target string only); a symlinked
        // credential is rejected at verify (R2-4) and reverse-moved as the
        // original link on abort (R2-1), so this backup only needs to restore
        // the link if destPath is ever gone. No chmod: a symlink's own mode is
        // irrelevant and must never be dereferenced.
        await symlink(await readlink(path), backupPath);
      } else if (st.isDirectory()) {
        // FIX F2 (2026-07-07 fix-round): the M4 custody copy for a
        // directory-shaped secret (e.g. `.hermes/google-mcp-creds/`,
        // `.workspace-mcp/cli-tokens/`) must be a REAL recursive copy, not
        // an empty placeholder directory -- an empty backup is not a backup.
        //
        // FIX (round 5 / R3-1): `cp`'s `mode` option is a COPYFILE_* copy-flag
        // bitmask constrained to 0-7, NOT a permission mode -- passing 0o700
        // (448) threw `ERR_OUT_OF_RANGE` synchronously before any bytes copied,
        // so the directory-backup branch was dead on every supported Node and
        // no real directory backup was ever produced. The mode is set by the
        // `chmodRecursive` immediately below (dirs 0700 / files 0600), which is
        // the documented M4 "explicit chmod after copy" intent, so the invalid
        // `mode` argument is simply dropped.
        await cp(path, backupPath, { recursive: true });
        await chmodRecursive(backupPath);
      } else {
        await copyFile(path, backupPath);
        await chmod(backupPath, 0o600);
      }
      await enforceVersionedBackupRetention(backupRoot, path);
      return { backupPath };
    },
    removeSourceDuplicate: async (path: string, recorded?: () => void): Promise<void> => {
      const owner = filesystemOperator(path);
      const leftover = movedTreePath(path);
      await change({ op: "rename", path, base: dirname(path), destination: leftover, destinationBase: dirname(path) }, owner);
      recorded?.();
      try { await change({ op: "remove", path: leftover, base: dirname(path), recursive: true, force: false }, owner); }
      catch (error) { throw new Error(`Duplicate moved aside; cleanup failed; leftover at ${leftover}: ${(error as Error).message}`, { cause: error }); }
    },
    restoreSourceDuplicate: async (
      backupPath: string,
      sourcePath: string,
    ): Promise<{ restored: boolean; conflictPath?: string }> => {
      if (await pathExistsNoFollow(sourcePath)) {
        const conflictPath = await findUniqueConflictPath(sourcePath);
        const restoredToConflict = await restoreBackup(backupPath, conflictPath);
        return restoredToConflict ? { restored: false, conflictPath } : { restored: false };
      }
      const restored = await restoreBackup(backupPath, sourcePath);
      return { restored };
    },
    move: async (
      sourcePath: string,
      destPath: string,
      destinationParentGuard?: { revalidate(): Promise<void> },
      recorded?: (leftover: string) => void,
    ): Promise<void> => {
      requireDedicatedPath(destPath);
      await destinationParentGuard?.revalidate();
      if (isPrivilegedFilesystemParent()) {
        const account = accountFor(destPath);
        await transferTree(sourcePath, destPath, filesystemOperator(sourcePath), account, dirname(sourcePath), account.home, true, opts?.transferDependencies, recorded);
      } else {
        if (destinationParentGuard === undefined) await mkdir(dirname(destPath), { recursive: true, mode: 0o700 });
        await rename(sourcePath, destPath);
      }
    },
    chown: async (path: string, uid: number, gid: number): Promise<{ excludedPaths: string[] }> => {
      if (isPrivilegedFilesystemParent()) {
        // Account-created contents need only a read-only ownership check, never a root ownership walk.
        return await operatorChange({ op: "inspectOwner", path, base: declaredAccount && (pathResolve(path) === pathResolve(declaredAccount.home) || pathResolve(path).startsWith(`${pathResolve(declaredAccount.home)}/`)) ? declaredAccount.home : dirname(path), uid, excludeDataVault: true }, { uid, gid }) as { excludedPaths: string[] };
      }
      return chownRecursive(path, uid, gid);
    },
    /**
     * FIX F2 (2026-07-07 fix-round): restore is a REVERSE-MOVE of `destPath`
     * (where `move`'s `rename` actually put the data) back to `sourcePath` --
     * correct for files AND directories, closing the defect where
     * `copyFile` on a directory threw and the M4 backup (previously an
     * empty placeholder dir) could not stand in for it either. Falls back
     * to the M4 backup copy ONLY if `destPath` itself is already gone
     * (e.g. a prior partial rollback already moved it), so a legitimate
     * custody copy is never left unused when it is the only remaining copy.
     * Reports whether data actually ended up at `sourcePath` -- never
     * assumes success.
     *
     * FIX R6 (HIGH, 2026-07-07 fix-round 2): `rename(destPath, sourcePath)`
     * SILENTLY overwrites a FILE that already exists at `sourcePath` -- if
     * the operator (or some other process) recreated a file at the original
     * path while it was re-homed, the prior code clobbered it without
     * warning and then reported a clean `restored: true`, because
     * `pathExists(sourcePath)` is trivially true after ANY successful
     * rename, overwrite or not. (A recreated DIRECTORY at `sourcePath` used
     * to fail loud via `rename`'s ENOTEMPTY instead of overwriting, which
     * was an acceptable stopgap; the fix below now handles files AND
     * directories the same, consistent way instead of relying on that
     * incidental ENOTEMPTY behavior.) The fix checks `sourcePath` for a
     * conflict BEFORE the rename and, on conflict, restores to a
     * `.restored-conflict` sibling path instead of overwriting -- the
     * operator's recreated data is never destroyed, and the caller can see
     * from the returned `conflictPath` that this needs manual reconciliation.
     *
     * FIX G2 (HIGH, 2026-07-07 re-gate 3 / fix-round 3): the R6 conflict-
     * sibling TARGET (`${sourcePath}.restored-conflict`) was itself
     * unguarded -- a PRE-EXISTING file at that exact path (a prior aborted
     * run's conflict copy, or anything else living there) was silently
     * overwritten by the rename/copy below, the exact R6 defect one path
     * over, while still reporting a "handled safely" outcome. Both the
     * rename branch and the backup-copy fallback branch now resolve a
     * UNIQUE, does-not-yet-exist conflict path via
     * {@link findUniqueConflictPath} before writing, so a pre-existing
     * conflict sibling is never clobbered either.
     */
    restore: async (
      destPath: string,
      sourcePath: string,
      backupPath?: string,
    ): Promise<{ restored: boolean; conflictPath?: string }> => {
      // FIX (round 5 / R2-1): no-follow. `pathExists` (access) FOLLOWS a
      // symlink, so a re-homed credential that is a DANGLING symlink at
      // destPath (a relative dotfile symlink whose target no longer resolves
      // once `rename`'d onto the agent home) read as "does not exist", the
      // F2 reverse-move was skipped, the symlink was stranded under the agent
      // home, and the backup-copy fallback restored a PLAIN FILE over the
      // operator's original symlink while reporting a clean restore. lstat
      // (no-follow) sees the moved name so the reverse-move faithfully
      // restores the original link. round-5(b) converted the sibling/conflict
      // checks; this destExists check was the one it missed.
      requireDedicatedPath(destPath);
      const destExists = await pathExistsNoFollow(destPath);
      if (isPrivilegedFilesystemParent()) await transferTarPath();
      await operatorChange({ op: "mkdir", path: dirname(sourcePath), base: dirname(sourcePath), mode: 0o700 }, filesystemOperator(sourcePath));
      if (destExists) {
        // FIX (round 5, item b): no-follow check -- a symlink recreated at
        // sourcePath (dangling or live) is a conflict, never a "free" path we
        // silently overwrite by following it elsewhere.
        const sourceConflict = await pathExistsNoFollow(sourcePath);
        if (sourceConflict) {
          // FIX R6: never overwrite operator data that was recreated at the
          // original path while it was re-homed. Restore the moved data to a
          // conflict path alongside it instead, and report the conflict
          // (never a bare "restored: true") so the caller surfaces loud
          // manual-recovery guidance.
          // FIX G2: the conflict path itself must not already be occupied.
          const conflictPath = await findUniqueConflictPath(sourcePath);
          if (isPrivilegedFilesystemParent()) {
            if (!declaredAccount) throw new Error(`Restore source owner is unresolved at ${destPath}`);
            await transferTree(destPath, conflictPath, declaredAccount, filesystemOperator(conflictPath), declaredAccount.home, dirname(conflictPath), true, opts?.transferDependencies);
          } else await rename(destPath, conflictPath);
          return { restored: false, conflictPath };
        }
        if (isPrivilegedFilesystemParent()) {
          if (!declaredAccount) throw new Error(`Restore source owner is unresolved at ${destPath}`);
          await transferTree(destPath, sourcePath, declaredAccount, filesystemOperator(sourcePath), declaredAccount.home, dirname(sourcePath), true, opts?.transferDependencies);
        } else await rename(destPath, sourcePath);
        // FIX (round 5 / R2-1): no-follow. The restore succeeds when a NAME
        // lands at sourcePath (the reverse-move/copy completed); whether a
        // restored symlink's target resolves is the operator's home's concern,
        // not restore's. `pathExists` (follow) would report a faithfully
        // restored-but-relative symlink as `restored: false`.
        return { restored: await pathExistsNoFollow(sourcePath) };
      }
      // destPath is already gone (unusual: implies a partial rollback
      // already ran). Fall back to the RECORDED M4 backup copy, if this path
      // had one. Build 2 F-8: never recompute a latest-wins `.bak` path here;
      // versioned backup correctness depends on the writer's returned
      // `backupPath` being threaded through this real restore path.
      if (backupPath === undefined) return { restored: false };
      const restoreBackupTo = async (target: string): Promise<void> => {
        if (!(await restoreBackup(backupPath, target))) throw new Error(`Restore source is unavailable at ${backupPath}`);
      };
      const sourceConflict = await pathExistsNoFollow(sourcePath);
      if (sourceConflict) {
        // Same conflict guard for the backup-copy fallback: never overwrite a
        // recreated source (FIX R6) nor a pre-existing conflict sibling
        // (FIX G2) -- restore the backup to a fresh conflict path instead.
        const conflictPath = await findUniqueConflictPath(sourcePath);
        await restoreBackupTo(conflictPath);
        return { restored: false, conflictPath };
      }
      await restoreBackupTo(sourcePath);
      // FIX (round 5 / R2-1): no-follow -- the restore succeeds when a NAME
      // lands at sourcePath (the copy/link completed); whether a restored
      // symlink's target resolves is the operator's home's concern.
      return { restored: await pathExistsNoFollow(sourcePath) };
    },
    /** Fix F3: hand custody of a restored secret back to the operator. */
    restoreCustody: async (path: string, operatorUid: number, operatorGid: number): Promise<void> => {
      if (isPrivilegedFilesystemParent()) {
        await operatorChange({ op: "inspectOwner", path, base: dirname(path), uid: operatorUid }, { uid: operatorUid, gid: operatorGid });
        return;
      }
      await chownRecursive(path, operatorUid, operatorGid);
      await operatorChange({ op: "tighten", path, base: dirname(path) }, { uid: operatorUid, gid: operatorGid });
    },
  };
}

function realUidExistenceOps() {
  return {
    lookupAccountUid: async (accountName: string): Promise<number | undefined> => {
      try {
        const { stdout } = await execFileAsync("/usr/bin/id", ["-u", accountName]);
        const uid = Number(stdout.trim());
        return Number.isSafeInteger(uid) ? uid : undefined;
      } catch {
        return undefined;
      }
    },
  };
}

type BoundedLaunchctlExecFile = (
  file: string,
  args: string[],
  options: { timeout: number; killSignal: NodeJS.Signals },
) => Promise<{ stdout: string; stderr: string }>;

export async function runLaunchctlWithTimeout(
  args: readonly string[],
  execFileFn: BoundedLaunchctlExecFile = execFileAsync as BoundedLaunchctlExecFile,
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileFn("/bin/launchctl", [...args], {
      timeout: LAUNCHCTL_TIMEOUT_MS,
      killSignal: LAUNCHCTL_KILL_SIGNAL,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: unknown; stdout?: string; stderr?: string; message?: string };
    const code = typeof e.code === "number" ? e.code : 1;
    const errorText = typeof e.code === "string" ? `${e.code}: ${e.message ?? String(err)}` : String(err);
    return { code, stdout: e.stdout ?? "", stderr: [e.stderr ?? "", errorText].filter(Boolean).join("\n") };
  }
}

function realHarnessDaemonOps(): HarnessDaemonOps {
  return {
    writeFile: async (path, content, mode) => {
      const { writeFile } = await import("node:fs/promises");
      await writeFile(path, content, { mode });
    },
    readFile: async (path) => {
      const { readFile } = await import("node:fs/promises");
      try {
        return await readFile(path, "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
        throw err;
      }
    },
    removeFile: async (path) => {
      const { unlink } = await import("node:fs/promises");
      await unlink(path).catch((err) => {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      });
    },
    runLaunchctl: async (args) => {
      return runLaunchctlWithTimeout(args);
    },
    sleepMs: (ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
  };
}

/**
 * THE ONE production recovery routine for a parked install (fix-round 2,
 * 2026-07-18). Used in BOTH places the stand-down can need undoing:
 *
 *   1. inside `executeParkedHarnessInstall`, when the install itself fails
 *      after mutating (the Mini1 path -- the snapshot never leaves the
 *      function, so the revert cannot live outside it); and
 *   2. at the orchestrator's outcome chokepoint, when a LATER stage refuses.
 *
 * One routine, so the two paths cannot drift into disagreeing about what
 * "restored" means. `restoreRunningHarness` is deliberately the same
 * enable + coarse-install pair the S5-6 degrade path (`startHarnessCoarse`)
 * uses, and `installAgentHarnessDaemon` refuses unless launchd reports a
 * STABLE running pid FOR THE UNIT IT JUST WROTE -- since fix-round 3 it boots
 * out and re-bootstraps whenever the bytes differ from what is on disk, so the
 * pid it observes cannot be the barrier job the stand-down replaced. That is
 * what makes its resolving an OBSERVATION that the agent is back up, rather
 * than merely a request that it should be.
 */
function realParkedInstallRevertOps(daemonOps: HarnessDaemonOps): ParkedInstallRevertOps {
  return {
    restoreRunningHarness: async (plistContent) => {
      await setAgentHarnessJobDisabled(daemonOps, false);
      await installAgentHarnessDaemon(
        {
          plistPath: AGENT_HARNESS_DAEMON_PLIST_PATH,
          plistContent,
          bootstrapArgs: ["bootstrap", "system", AGENT_HARNESS_DAEMON_PLIST_PATH],
        },
        daemonOps,
      );
    },
    setJobDisabled: async (disabled) => {
      await setAgentHarnessJobDisabled(daemonOps, disabled);
    },
    ensureHoldDir: ensureAgentHarnessHoldDir,
    writeFile: daemonOps.writeFile,
    readFile: daemonOps.readFile,
    removeFile: daemonOps.removeFile,
    // Fix-round 5 (2026-07-19): the revert's run-state claim. Deliberately the
    // PLAIN status read, not the stable-pid refinement `probeHarnessRunning`
    // uses -- `assessHarnessParked` disqualifies a park on ANY pid, so a
    // stability downgrade cannot change its verdict and would only nest a
    // second settle loop inside the chokepoint's.
    harnessStatus: () => agentHarnessDaemonStatus(daemonOps),
  };
}

// FIX (N1-4, harden-loop): `handleProcessShutdownSignal` (wrap/cli.ts) now
// calls `process.exit()` once its REGISTERED shutdown cleanups finish, but
// nothing registers a cleanup that releases the provision lock -- and
// `withProvisionLock`'s `finally` release (lockfile.ts) never runs because
// `process.exit()` unwinds past it, not through it. A SIGINT/SIGTERM during
// provisioning (account create, secret re-home, pf arm, release-barrier
// sequence -- all mid-flow, all awaiting) therefore stranded
// `/var/run/sanctuary-provision.lock` permanently: every subsequent
// `protect --exclusive-egress`, `--repair-egress-gate`, and
// `--unprotect-egress-gate` (which takes the SAME lock via
// `withUnprotectLock` -> `withProvisionLock`) throws `ProvisionLockHeldError`
// until an operator manually deletes the file or reboots -- removing the
// product's own recovery verb after a half-armed exclusive gate. Node's
// `exit` event fires synchronously even when `process.exit()` is called
// mid-flight (no async work survives it, matching the same limitation the
// standalone-dashboard exit-cleanup fallback documents), so a plain
// `unlinkSync` registered here closes the gap without any new async
// cleanup-registration plumbing (which would need to reach across from this
// module into wrap/cli.ts's shutdown-cleanup registry and risk a circular
// import: cli.ts already imports FROM this module).
function realLockOps() {
  let heldLockPath: string | undefined;
  let exitFallbackInstalled = false;

  function installExitFallback(): void {
    if (exitFallbackInstalled) return;
    exitFallbackInstalled = true;
    process.on("exit", () => {
      if (heldLockPath === undefined) return;
      try {
        unlinkSync(heldLockPath);
      } catch {
        /* best-effort: an exit-time fallback must not throw past `exit` */
      }
    });
  }

  return {
    acquire: async (lockPath: string): Promise<void> => {
      const { open } = await import("node:fs/promises");
      const handle = await open(lockPath, "wx");
      await handle.close();
      heldLockPath = lockPath;
      installExitFallback();
    },
    release: async (lockPath: string): Promise<void> => {
      const { unlink } = await import("node:fs/promises");
      await unlink(lockPath).catch((err) => {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      });
      if (heldLockPath === lockPath) heldLockPath = undefined;
    },
  };
}

/** Exposed for the CLI `unprovision`/rollback surface (reuses this module's real ops). */
export async function uninstallAutoProvisionedHarnessDaemon(): Promise<void> {
  await uninstallAgentHarnessDaemon(realHarnessDaemonOps());
}

// ── S5-6/S5-7: the `--repair-egress-gate` / `--unprotect-egress-gate` CLI runners ──

/**
 * The shared production {@link ExclusiveEgressWiringInput} for the Hermes
 * exclusive-egress CLI verbs (repair + unprotect): one construction so the
 * two runners can never drift on gate-daemon argv, endpoint set, audit
 * plumbing, or account ops. `auditSource` distinguishes the verbs in the
 * audit trail.
 */
export function buildHermesExclusiveCliWiring(input: {
  agentUid: number;
  accountName: string;
  newAccountHome: string;
  wallFortressPath: string;
  /**
   * FIX F-HARNESSENV: the resolved harness launch (argv + environment), or
   * `undefined` when the re-homed runtime could not be resolved. `undefined`
   * IS the S5-7 MED-1 condition, so it now drives the plist-removal park
   * directly instead of a separate `parkPlistFallbackRemoval` boolean that a
   * caller had to remember to set in lockstep with a placeholder argv.
   */
  harnessLaunch?: HarnessLaunchSpec;
  operatorUid: number;
  auditSource: string;
  print: (line: string) => void;
  accountOps: ReturnType<typeof realAccountProvisionOps>;
  cliBinary?: string;
}): ExclusiveEgressWiringInput {
  const agentId = "hermes";
  const reloadPolicy = async (): Promise<{ ok: boolean; error?: string }> => {
    const { requestPolicyReload } = await import("../cli/castle-wall.js");
    const result = await requestPolicyReload(input.wallFortressPath, "darwin");
    return result.ok ? { ok: true } : { ok: false, error: result.error };
  };
  return {
    agentId,
    agentUid: input.agentUid,
    agentAccount: input.accountName,
    fortressPath: input.wallFortressPath,
    ...(input.harnessLaunch !== undefined ? { harnessLaunch: input.harnessLaunch } : {}),
    harnessLogDir: resolveHarnessDaemonLogDir(input.newAccountHome),
    agentTemplate: agentId,
    gateDaemonArgvPrefix: resolveGateDaemonArgvPrefix(input.cliBinary),
    excludeUids: [input.operatorUid],
    gateAccountCeiling: PROVISION_CEILING,
    gateHomeDirectory: `${NEW_ACCOUNT_HOME_BASE}/${deriveGateAccountName(agentId)}`,
    reloadPolicy,
    publishProvisionedRules: async (routing) => {
      const published = await publishProvisionedEgressRules({
        fortressPath: input.wallFortressPath,
        endpointSet: HERMES_ENDPOINT_SET,
        // Must match publishManifest in egress-gate/arming-wiring.ts: exclusive reload follows all generation files.
        reloadPolicy: routing.mode === "exclusive" ? async () => ({ ok: true }) : reloadPolicy,
        routing,
      });
      return published.ok
        ? { ok: true as const, ruleIds: published.ruleIds }
        : { ok: false as const, error: published.error };
    },
    audit: async (operation, details) => {
      try {
        const { appendCastleWallCliAuditBestEffort } = await import("../cli/castle-wall.js");
        await appendCastleWallCliAuditBestEffort(
          operation,
          { source: input.auditSource, ...details },
          input.wallFortressPath,
          process.env,
          process.stderr,
        );
      } catch {
        // Best-effort by contract.
      }
    },
    print: input.print,
    accountOps: input.accountOps,
  };
}

/**
 * FIX F-COARSE-AFTER-EXCLUSIVE: the ONE place a failed repair's routing-mode
 * consequence is put into words, derived from the outcome field the sequence
 * SET from what it actually did (or failed to do) -- never from the code path
 * the reader happens to be standing in. Exported so the sentence is asserted
 * directly rather than only through the CLI runner (which is darwin/root-gated).
 */
export function describeRepairCoarseComposition(
  composition: "restored" | "not-attempted" | "exclusive-left",
  restoreError?: string,
): string {
  switch (composition) {
    case "not-attempted":
      // The failure preceded the bring-up, so this run never put the fortress
      // into exclusive composition. Say nothing about a mode we did not touch.
      return "";
    case "restored":
      return (
        " The fortress was returned to COARSE routing composition (audited), so the plain " +
        "'sudo sanctuary protect --hermes' path works again."
      );
    case "exclusive-left":
      return (
        " WARNING: this run left the fortress in EXCLUSIVE routing composition and could NOT restore " +
        `coarse (${restoreError ?? "no detail"}). While it stays that way, a plain ` +
        "'sudo sanctuary protect --hermes' will be REFUSED by the composition invariant, and a confined " +
        `agent may be reaching nothing. Clear it with: ${EGRESS_GATE_UNPROTECT_WITH_STAND_DOWN_ADVICE}`
      );
  }
}

export function describeStandDownAgentForCli(
  verb: "--repair-egress-gate" | "--unprotect-egress-gate",
): string {
  const command =
    verb === "--repair-egress-gate"
      ? EGRESS_GATE_REPAIR_WITH_STAND_DOWN_COMMAND
      : EGRESS_GATE_UNPROTECT_WITH_STAND_DOWN_COMMAND;
  return (
    `${command}: acknowledged operator opt-in to stop and disable the agent ` +
    "harness, then wait for launchd to settle it stopped before continuing."
  );
}

export function ensureStandDownAgentAcknowledgedForCli(
  standDownAgent: boolean | undefined,
  print: (line: string) => void,
  verb: "--repair-egress-gate" | "--unprotect-egress-gate",
): boolean {
  if (standDownAgent === true) return true;
  const command =
    verb === "--repair-egress-gate"
      ? EGRESS_GATE_REPAIR_WITH_STAND_DOWN_COMMAND
      : EGRESS_GATE_UNPROTECT_WITH_STAND_DOWN_COMMAND;
  print(
    `${verb} ${EGRESS_GATE_STAND_DOWN_EFFECT} before changing exclusive-egress state. ` +
      `This is not the silent default: re-run with ${command} to acknowledge the stop and proceed.`,
  );
  return false;
}

function withExplicitStandDownAgent<T extends { parkHarness(): Promise<void> }>(
  ops: T,
  print: (line: string) => void,
  verb: "--repair-egress-gate" | "--unprotect-egress-gate",
): T {
  return {
    ...ops,
    parkHarness: async (): Promise<void> => {
      print(describeStandDownAgentForCli(verb));
      await ops.parkHarness();
    },
  };
}

/**
 * S5-7 fix-round-3: run the repair sequence under the exclusive provision lock
 * (the SAME `PROVISION_LOCK_PATH` single source the arm/unprotect CLI runners
 * take), so arm, repair, and unprotect are genuinely mutually exclusive. Repair
 * MUTATES the registry (addOrUpdate re-arm + release-barrier bootstrap); without
 * the lock a concurrent `--repair-egress-gate` could re-arm / re-bootstrap a uid
 * while an in-flight unprotect tears that same uid's gate, credential, and
 * policy down (or vice versa) -- the residual race both adversarial families
 * flagged. Returns the repair outcome when the lock was free, or
 * `{ locked: false }` (fail-closed, NOTHING mutated -- the refusal is already
 * printed) when another provisioning run holds it.
 *
 * NO SELF-DEADLOCK: the repair sub-ops self-lock on the REGISTRY lock
 * (`PF_ANCHOR_REGISTRY_LOCK_PATH`) and the per-uid GENERATION lock, both DISTINCT
 * paths from `PROVISION_LOCK_PATH`; nothing inside `runEgressGateRepair`
 * re-acquires this path. The lock releases in `withProvisionLock`'s `finally` on
 * every throw. Only the interactive CLI runner takes this wrap (matching where
 * arm/unprotect take it); no single-threaded boot path repairs, so nothing is
 * wedged. Extracted with an injectable `lockOps` (production default
 * {@link realLockOps}) so the concurrency behavior is host-free unit-testable --
 * the CLI runner itself is darwin/root-gated over real account ops.
 */
export async function runEgressGateRepairUnderProvisionLock(
  runRepair: () => Promise<EgressGateRepairOutcome>,
  print: (line: string) => void,
  lockOps: ProvisionLockOps = realLockOps(),
): Promise<{ locked: true; outcome: EgressGateRepairOutcome } | { locked: false }> {
  try {
    const outcome = await withProvisionLock(PROVISION_LOCK_PATH, lockOps, runRepair);
    return { locked: true, outcome };
  } catch (err) {
    if (err instanceof ProvisionLockHeldError) {
      // SAFETY: stderr is the operator-facing CLI channel; a fixed, safe string
      // plus the lock error message (a lock-path only, no secrets).
      print(
        `Repair refused: another 'sanctuary protect' provisioning run is already in progress ` +
          `(${(err as Error).message}); this run made NO changes. If a protect process is actually running, wait for it to finish; ` +
          `if not, remove the stale lock file named above and re-run.`,
      );
      return { locked: false };
    }
    throw err;
  }
}

/**
 * Run the exclusive-egress repair sequence for the already-provisioned
 * fine-grained Hermes agent (Unified Protect Slice 5 S5-6, design MED-7).
 * Drift-guard first (foreign transient pf rules REFUSE without the
 * interactive override), then recover -> bring-up -> release barrier. The whole
 * sequence runs under the exclusive provision lock
 * ({@link runEgressGateRepairUnderProvisionLock}), so a concurrent arm or
 * unprotect cannot race the registry mutation. Returns a process exit code
 * (0 = repaired; 2 = refused/failed -- the agent stays parked or coarse-only,
 * loudly).
 */
export async function runEgressGateRepairForCli(options: {
  isTty: boolean;
  overrideTransientPfRules: boolean;
  standDownAgent?: boolean;
  print?: (line: string) => void;
  cliBinary?: string;
  getuid?: () => number;
  resolveOperatorIdentity?: () => Promise<OperatorIdentity | undefined>;
  beforeFirstMutation?: () => boolean | Promise<boolean>;
}): Promise<number> {
  // SAFETY: stderr is the operator-facing CLI channel for this subcommand;
  // this is only the default when no `print` override is supplied (the CLI
  // caller always supplies one). Never used to print secrets or key material.
  const print = options.print ?? ((line: string) => console.error(`  ${line}`));
  if (!ensureStandDownAgentAcknowledgedForCli(options.standDownAgent, print, "--repair-egress-gate")) {
    return 2;
  }
  if (osPlatform() !== "darwin") {
    print("--repair-egress-gate is macOS-only (the pf/launchd exclusive-egress stack).");
    return 2;
  }
  const getuid = options.getuid ?? process.getuid?.bind(process);
  if (getuid?.() !== 0) {
    print(
      `Repairing the exclusive-egress gate requires root. Re-run: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
    );
    return 2;
  }
  const resolveIdentity = options.resolveOperatorIdentity ?? resolveOperatorIdentity;
  const operatorIdentity = await resolveIdentity();
  if (operatorIdentity === undefined) {
    print("Could not determine the operator account under sudo (SUDO_UID/SUDO_GID unset); refusing to repair.");
    return 2;
  }
  const wallFortressPath = resolveWallFortressPath(process.env, operatorIdentity.home);
  await refuseLinkedProvisionFortress(wallFortressPath);
  const agentId = "hermes";
  const accountName = deriveAgentAccountName(agentId);
  const newAccountHome = `${NEW_ACCOUNT_HOME_BASE}/${accountName}`;
  const accountOps = realAccountProvisionOps();
  const agentUid = await accountOps.lookupAccountUid(accountName);
  if (agentUid === undefined || agentUid === null) {
    // FIX F3 (adversarial review, 2026-07-26): this used to point at
    // `--hermes --exclusive-egress`, which is precisely the command the
    // exclusive-routing residue gate refuses when a marker survives the
    // account. Repair -> provision -> refused -> repair was a closed loop with
    // a manual `rm` as its only exit. The residue teardown lives on the
    // unprotect verb (it is a teardown, not a repair), so name that instead.
    print(
      `No dedicated agent account "${accountName}" exists; nothing to repair. ` +
        "If this fortress still carries leftover exclusive-egress state from an interrupted arm, " +
        `clear it with: ${EGRESS_GATE_UNPROTECT_WITH_STAND_DOWN_ADVICE}. ` +
        "Otherwise provision first: sudo sanctuary protect --hermes --exclusive-egress",
    );
    return 2;
  }
  let harnessLaunch: HarnessLaunchSpec;
  try {
    const resolved = await resolveHermesGatewayArgv(realHarnessArgvOps(), {
      agentHome: newAccountHome,
      agentUid,
      operatorHome: operatorIdentity.home,
    });
    harnessLaunch = resolved.launch;
  } catch (err) {
    print(`Could not resolve the harness argv for the repair (${(err as Error).message}); refusing.`);
    return 2;
  }
  const wiring = buildHermesExclusiveCliWiring({
    agentUid,
    accountName,
    newAccountHome,
    wallFortressPath,
    harnessLaunch,
    operatorUid: operatorIdentity.uid,
    auditSource: "sanctuary-protect-repair",
    print,
    accountOps,
    ...(options.cliBinary !== undefined ? { cliBinary: options.cliBinary } : {}),
  });
  // CONCURRENCY (S5-7 fix-round-3): run the WHOLE repair sequence under the
  // SAME exclusive provision lock the arm (`runProvisionFlow`, above) and
  // unprotect (`withUnprotectLock`) paths take, so arm, repair, and unprotect
  // are genuinely mutually exclusive. See {@link runEgressGateRepairUnderProvisionLock}
  // for the rationale and the no-self-deadlock argument.
  if (options.beforeFirstMutation !== undefined && !(await options.beforeFirstMutation())) {
    print("Repair did not start because shutdown is already in flight; no exclusive-egress changes were made.");
    return 2;
  }
  const locked = await withAccountFilesystemRuntime(operatorIdentity, () => runEgressGateRepairUnderProvisionLock(
    () =>
      runEgressGateRepair(
        { agentUid, isTty: options.isTty, overrideTransientPfRules: options.overrideTransientPfRules },
        withExplicitStandDownAgent(createRepairExclusiveEgressOps(wiring), print, "--repair-egress-gate"),
      ),
    print,
  ));
  if (!locked.locked) {
    // Fail-closed: another arm/repair/unprotect run holds the provision lock, so
    // the repair sequence NEVER ran and this run mutated NOTHING (the helper
    // already printed the loud refusal).
    return 2;
  }
  const outcome = locked.outcome;
  switch (outcome.kind) {
    case "repaired":
      print(`Exclusive-egress gate repaired: generation ${outcome.generationId} live; the agent harness was released.`);
      return 0;
    case "repaired-repark-failed":
      print(
        `Exclusive-egress gate repaired (generation ${outcome.generationId}) BUT the boot-state re-park failed ` +
          `(${outcome.reparkError}); the next boot could auto-start the agent before the gate re-arms. Re-run the repair.`,
      );
      return 2;
    case "refused-foreign-transient-rules":
    case "refused-non-tty-override":
    case "refused-diff-unavailable":
      // The repair sequence already printed the specific refusal + guidance.
      return 2;
    case "repair-failed":
      // BLOCKER-3 honesty, tightened by fix-round-2 HIGH-2: claim PARKED only
      // when the FULL persistent parked posture was verified (not running +
      // launchd job disabled + hold file absent + parked plist); otherwise
      // enumerate exactly which checks failed -- the agent may be startable
      // now or at the next boot (stale release material).
      print(
        `Exclusive-egress repair FAILED at ${outcome.stage}: ${outcome.reason}. ` +
          (outcome.parkedStateVerified
            ? "The agent harness remains PARKED (verified: not running, job disabled, hold file absent, " +
              "parked plist on disk; fail-closed). Investigate, then re-run the repair."
            : "WARNING: the agent's parked state could NOT be fully verified -- it may be startable now " +
              `or at the next boot. Failed checks: ${outcome.parkedStateProblems.join("; ") || "no probe detail"}. ` +
              "Investigate immediately.") +
          // FIX F-COARSE-AFTER-EXCLUSIVE: say what the fortress's ROUTING
          // COMPOSITION was left in. Pre-fix a failed repair said only
          // "re-run the repair" while having left the host in a mode that
          // refuses the plain coarse arm, with no product path named.
          describeRepairCoarseComposition(outcome.coarseComposition, outcome.coarseRestoreError),
      );
      return 2;
  }
}

/**
 * THE operator sentence + exit code for the NO-ACCOUNT exclusive-routing
 * residue teardown (`--unprotect-egress-gate` on a fortress whose dedicated
 * agent account is gone). Exported so the mapping verdict -> sentence is
 * asserted directly rather than only through the CLI runner, which is
 * darwin/root-gated.
 *
 * FIX G2 (re-gate, 2026-07-26): the `refused` branch used to end at "Re-create
 * the dedicated agent account", which names NO product verb: there is no
 * command that creates the account without provisioning, and provisioning is
 * refused by the same residue gate that sends the operator here. That restored
 * the closed loop one state over. The exit is now stated at the FILE level,
 * which is available in every state, plus the verb that finishes the job once
 * an account exists.
 *
 * FIX G5 (re-gate, 2026-07-26): `partial` exists because a teardown that
 * stopped part way must not render under the "Nothing was changed" frame that
 * `refused` owns.
 */
export function describeNoAccountResidueTeardown(
  accountName: string,
  teardown: ExclusiveRoutingResidueTeardown,
): { line: string; code: number } {
  switch (teardown.kind) {
    case "no-residue":
      return {
        code: 2,
        line:
          `No dedicated agent account "${accountName}" exists and this fortress carries no ` +
          "exclusive-routing state; nothing to unprotect. " +
          "(Account removal is a separate, operator-present step and is never bundled here.)",
      };
    case "cleared":
      return {
        code: 0,
        line:
          `No dedicated agent account "${accountName}" exists, but this fortress still carried ` +
          `leftover exclusive-egress state, and it has been CLEARED: ${teardown.detail}. ` +
          "The fortress is back on coarse composition; provisioning can now run.",
      };
    case "refused":
      return {
        code: 2,
        line:
          `No dedicated agent account "${accountName}" exists, and the exclusive-egress state on ` +
          `this fortress is NOT residue: ${teardown.reason}. Nothing was changed (removing the ` +
          "routing marker alone would leave the pf anchor and any gate daemon armed for that uid). " +
          "To finish the teardown, either re-create the dedicated agent account and re-run this " +
          "command, which then runs the full account-present teardown (park, gate surfaces, " +
          "registry entry, pf anchor, gate daemon), or remove the confinement for that uid " +
          `directly: the S5-1 anchor registry at ${PF_ANCHOR_REGISTRY_PATH} and the gate daemon ` +
          `plist at /Library/LaunchDaemons/${EGRESS_GATE_DAEMON_LABEL_PREFIX}.<uid>.plist both name ` +
          `the uid, and '${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_COMMAND}' (${EGRESS_GATE_STAND_DOWN_EFFECT}) recovers an interrupted arm ` +
          "once an account exists.",
      };
    case "partial":
      return {
        code: 2,
        line:
          `No dedicated agent account "${accountName}" exists, and the teardown of this fortress's ` +
          `leftover exclusive-egress state FAILED part way: ${teardown.reason}. This run DID ` +
          `remove ${teardown.removed.length === 0 ? "nothing" : teardown.removed.join(" and ")}, so ` +
          "the fortress is in a mixed state. Fix the cause named above and re-run this command; it " +
          "is idempotent and will finish the removal.",
      };
  }
}

/**
 * Run the S5-7 per-agent exclusive-egress UNPROTECT for the provisioned
 * fine-grained Hermes agent (Unified Protect Slice 5 S5-7): verified
 * persistent park -> generation recovery -> gate daemon down -> credential +
 * oracle-token teardown -> provisioned-rule scrub -> policy surfaces off ->
 * registry remove (union re-render preserving every remaining confined uid;
 * the anchor is flushed ONLY when the last agent leaves). Returns a process
 * exit code (0 = unprotected; 2 = failed -- remaining protection intact, the
 * agent stays parked, loudly). Idempotent: a re-run after any failure
 * converges.
 *
 * SCOPE (matches the design's S5-7 row): the exclusive-egress teardown only.
 * It does NOT delete the agent/gate service accounts (Erik-present, separate
 * build by standing decision) and does NOT disarm the coarse wall or restore
 * re-homed files (the unprovision flow owns those).
 */
export async function runEgressGateUnprotectForCli(options: {
  print?: (line: string) => void;
  cliBinary?: string;
  standDownAgent?: boolean;
  getuid?: () => number;
  resolveOperatorIdentity?: () => Promise<OperatorIdentity | undefined>;
  beforeFirstMutation?: () => boolean | Promise<boolean>;
}): Promise<number> {
  // SAFETY: stderr is the operator-facing CLI channel for this subcommand;
  // this is only the default when no `print` override is supplied (the CLI
  // caller always supplies one). Never used to print secrets or key material.
  const print = options.print ?? ((line: string) => console.error(`  ${line}`));
  if (!ensureStandDownAgentAcknowledgedForCli(options.standDownAgent, print, "--unprotect-egress-gate")) {
    return 2;
  }
  if (osPlatform() !== "darwin") {
    print("--unprotect-egress-gate is macOS-only (the pf/launchd exclusive-egress stack).");
    return 2;
  }
  const getuid = options.getuid ?? process.getuid?.bind(process);
  if (getuid?.() !== 0) {
    print(
      `Removing the exclusive-egress gate requires root. Re-run: ${EGRESS_GATE_UNPROTECT_WITH_STAND_DOWN_ADVICE}`,
    );
    return 2;
  }
  const resolveIdentity = options.resolveOperatorIdentity ?? resolveOperatorIdentity;
  const operatorIdentity = await resolveIdentity();
  if (operatorIdentity === undefined) {
    print("Could not determine the operator account under sudo (SUDO_UID/SUDO_GID unset); refusing to unprotect.");
    return 2;
  }
  const wallFortressPath = resolveWallFortressPath(process.env, operatorIdentity.home);
  await refuseLinkedProvisionFortress(wallFortressPath);
  const accountName = deriveAgentAccountName("hermes");
  const newAccountHome = `${NEW_ACCOUNT_HOME_BASE}/${accountName}`;
  const accountOps = realAccountProvisionOps();
  const agentUid = await accountOps.lookupAccountUid(accountName);
  if (agentUid === undefined || agentUid === null) {
    if (options.beforeFirstMutation !== undefined && !(await options.beforeFirstMutation())) {
      print("Unprotect did not start because shutdown is already in flight; no exclusive-egress changes were made.");
      return 2;
    }
    // FIX F3 (adversarial review, 2026-07-26): "nothing to unprotect" was FALSE
    // whenever the account went away while the fortress kept its
    // exclusive-routing files (a drill teardown, a restored fortress, an
    // unprotect that died between parking the harness and removing the marker).
    // In that state the provision run is refused by the residue gate, repair
    // exits 2, and this verb exited 2 -- a closed loop whose only exit was an
    // undocumented manual `rm`. The residue teardown makes this verb TRUE, and
    // it is the verb the gate's refusal sentence names.
    const teardown = await clearExclusiveRoutingResidueWithoutAccount({
      fortressPath: wallFortressPath,
      audit: async (operation, details) => {
        try {
          const { appendCastleWallCliAuditBestEffort } = await import("../cli/castle-wall.js");
          await appendCastleWallCliAuditBestEffort(
            operation,
            { source: "sanctuary-protect-unprotect", ...details },
            wallFortressPath,
            process.env,
            process.stderr,
          );
        } catch {
          // Best-effort by contract.
        }
      },
      print,
    });
    const rendered = describeNoAccountResidueTeardown(accountName, teardown);
    print(rendered.line);
    return rendered.code;
  }
  // MED-1 (teardown wedge on a damaged install): argv resolution needs the
  // re-homed Hermes runtime tree (runtime files + system python + venv). If it
  // was damaged or deleted, REFUSING here would wedge the unprotect verb
  // permanently while pf rules + the registry entry + the gate daemon + the
  // credential all persist -- a fail-closed dead-end with no recovery path. The
  // argv is only needed to RE-RENDER the parked plist; an ABSENT plist is
  // equally unbootable (and `verifyHarnessParkedPersistent` accepts it), so we
  // fall back to a plist-REMOVAL park and still complete the teardown.
  //
  // FIX F-HARNESSENV: the pre-fix code invented a `/usr/bin/false` PLACEHOLDER
  // argv here purely to keep the parked-plan renderer from throwing, and set a
  // separate `parkPlistFallbackRemoval` boolean beside it. Two fields, one
  // condition, and the placeholder was also what the parked-form COMPARISON
  // rendered against. An UNRESOLVED launch is now simply `undefined`, and the
  // removal disposition is derived from it downstream.
  let harnessLaunch: HarnessLaunchSpec | undefined;
  try {
    const resolved = await resolveHermesGatewayArgv(realHarnessArgvOps(), {
      agentHome: newAccountHome,
      agentUid,
      operatorHome: operatorIdentity.home,
    });
    harnessLaunch = resolved.launch;
  } catch (err) {
    print(
      `Could not resolve the harness argv for the unprotect (${(err as Error).message}); ` +
        "falling back to a plist-removal park -- the harness will be left unbootable (no parked plist) and " +
        "the teardown will still complete. (The re-homed Hermes runtime tree looks damaged or removed.)",
    );
    harnessLaunch = undefined;
  }
  const wiring = buildHermesExclusiveCliWiring({
    agentUid,
    accountName,
    newAccountHome,
    wallFortressPath,
    ...(harnessLaunch !== undefined ? { harnessLaunch } : {}),
    operatorUid: operatorIdentity.uid,
    auditSource: "sanctuary-protect-unprotect",
    print,
    accountOps,
    ...(options.cliBinary !== undefined ? { cliBinary: options.cliBinary } : {}),
  });
  if (options.beforeFirstMutation !== undefined && !(await options.beforeFirstMutation())) {
    print("Unprotect did not start because shutdown is already in flight; no exclusive-egress changes were made.");
    return 2;
  }
  const outcome = await withAccountFilesystemRuntime(operatorIdentity, () => runEgressGateUnprotect(
    { agentUid },
    withExplicitStandDownAgent(createUnprotectExclusiveEgressOps(wiring), print, "--unprotect-egress-gate"),
  ));
  return renderEgressGateUnprotectOutcome(outcome, agentUid, print);
}

/** Report completed teardown separately from any account-owned folder it could not empty. */
export function renderEgressGateUnprotectOutcome(outcome: EgressGateUnprotectOutcome, agentUid: number, print: (line: string) => void): number {
  switch (outcome.kind) {
    case "unprotected":
      print(
        outcome.flushed
          ? `Exclusive-egress protection removed for uid ${agentUid}; no confined agents remain (pf anchor flushed).`
          : `Exclusive-egress protection removed for uid ${agentUid}; ${outcome.remainingUids.length} confined ` +
              "agent(s) remain with confinement re-verified live.",
      );
      // LOW-2 (UX honesty): unprotect removes the exclusive-egress GATE and
      // parks the harness DOWN -- it does NOT re-release the agent to run under
      // the coarse wall. The harness stays parked/unbootable until it is
      // explicitly re-provisioned or the operator releases it. (Account removal
      // and coarse-wall disarm are separate, operator-present steps.)
      print(
        "The agent harness is left PARKED (down / unbootable), not running coarse -- re-provision or " +
          "release it explicitly to bring it back up.",
      );
      // runtimeLeftoverPath must match runUnprotectSequenceLocked in castle-wall/provision/exclusive-unprotect.ts.
      if (outcome.runtimeLeftoverPath) print(`Teardown completed; the missing gate account left a folder at ${outcome.runtimeLeftoverPath}.`);
      if (outcome.registryDirty) {
        print(
          "NOTE: the registry still carries a repair-owed marker (posture stays non-green). " +
            `Run: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
        );
        return 2;
      }
      return outcome.runtimeLeftoverPath ? 2 : 0;
    case "unprotect-failed":
      print(
        `Exclusive-egress unprotect FAILED at ${outcome.stage}: ${outcome.reason}. ` +
          "Remaining protection is INTACT (fail-closed). " +
          (outcome.parkedStateVerified
            ? "The agent harness is PARKED (verified: not running, job disabled, hold file absent, " +
              "parked plist on disk). Investigate, then re-run the unprotect."
            : "WARNING: the agent's parked state could NOT be fully verified -- it may be startable now " +
              `or at the next boot. Failed checks: ${outcome.parkedStateProblems.join("; ") || "no probe detail"}. ` +
              "Investigate immediately."),
      );
      return 2;
    case "unprotect-refused":
      // Fail-closed refusal (S5-7 fix-round-2): the sole-exclusive-agent
      // invariant did not hold, the committed registry could not be read, or
      // another provisioning run held the lock. NOTHING was torn down.
      print(
        `Exclusive-egress unprotect REFUSED (nothing torn down; every surface INTACT): ${outcome.reason}.` +
          (outcome.conflictingUids.length > 0
            ? " Per-agent unprotect of a shared-fortress/harness config is not supported until the " +
              "multi-agent teardown lands."
            : ""),
      );
      return 2;
  }
}
