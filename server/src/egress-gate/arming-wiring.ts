// A diagnostic record has at most sixteen short fields; sixteen KiB leaves encoding headroom.
export const HARNESS_REFUSAL_MAX_BYTES = 16 * 1024;
import { operatorChange, filesystemOperator } from "../storage/operator-fs.js";
/**
 * Root-supervisor PRODUCTION WIRING for the exclusive-egress stack (Unified
 * Protect Slice 5 S5-6). This module maps the pure S5-1..S5-5 libraries onto
 * real side effects for the three callers that now exist:
 *
 *   1. INSTALL (`sudo sanctuary protect --hermes --exclusive-egress`, via
 *      `wrap/auto-provision.ts` -> `runProvisionFlow`'s exclusive stage):
 *      {@link createInstallExclusiveEgressOps}.
 *   2. REPAIR (`sudo sanctuary protect --repair-egress-gate --stand-down-agent`):
 *      {@link createRepairExclusiveEgressOps} (+ the MED-7 drift guard).
 *   3. BOOT (the root Castle Wall policy daemon):
 *      {@link startExclusiveEgressBootSupervisor} -- re-arm -> gate-verify ->
 *      recommit/hold per the S5-5 persistent-park contract, plus the ongoing
 *      oracle freshness-token refresh loop the gate's per-CONNECT liveness
 *      depends on.
 *
 * It also provides the S5-P posture PRODUCER
 * ({@link createExclusiveEgressPostureProducer}) that the dashboard binds via
 * `setExclusiveEgressPostureProvider` -- retiring S5-P's "no live producer"
 * staging disclosure.
 *
 * NAMED DEVIATION (bind-first handoff): G1 binds the ephemeral port in THIS
 * root process (`bindEphemeralGatePort`) so no pf/manifest rule ever names an
 * unowned port; after G5 the placeholder is released and the gate DAEMON
 * (running as the non-root gate uid) rebinds the committed port. The
 * release-to-rebind window is closed FAIL-CLOSED, not prevented: the S5-5
 * barrier's `verifyGate` re-verifies the listener's pid/uid (lsof) and the
 * committed generation before any unpark, so a squatter on the port parks the
 * agent (amber) rather than receiving agent traffic. The only party pf allows
 * to CONNECT to the port is the agent uid, which is parked until the verify
 * passes.
 *
 * HONESTY BOUNDS: everything here is the WIRED production path; the composed
 * fused flow is S5-DRILL-owed (Erik-present, Mini1) and no capability claim
 * advances until that drill captures evidence.
 */

import { execFile } from "node:child_process";
import { promisify } from "node:util";
import {
  generateKeyPairSync,
  createPrivateKey,
  createPublicKey,
  type KeyObject,
} from "node:crypto";
import { readFileCustody, writeFileCustody } from "../storage/custody-fs.js";
import { chmod, chown, lstat, mkdir, open, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import { dirname, join, normalize as normalizePath } from "node:path";

import {
  PfAnchorRegistry,
  createFsRegistryStore,
  type PfAnchorQuarantineRepairResult,
} from "./anchor-registry.js";
import type { PfLivenessResult } from "./pf-anchor.js";
import { assessHarnessParked } from "./parked-claim.js";
import {
  GenerationCoordinator,
  bindEphemeralGatePort,
  createFsGenerationStagingStore,
  evaluateGenerationMatch,
  resolveCommittedGeneration,
  type GateBinding,
} from "./generation.js";
import { PF_COMMAND_TIMEOUT_MS, createExecFilePfRunner, checkPfAnchorLiveness } from "./pf-anchor.js";
import { readBootSessionUuid } from "./pf-enable-state.js";
import {
  GateLivenessOracle,
  createFsLivenessOracleOps,
  GATE_LIVENESS_DIR,
  gateLivenessTokenPath,
} from "./liveness-oracle.js";
import {
  createFsGateCredentialAuthority,
  gateCredentialAcceptPath,
  gateCredentialTokenPath,
  gateSurrogatePlaceholderPath,
} from "./gate-credential.js";
import { deriveGateAccountName, planAndCreateGateAccount } from "./gate-account.js";
import {
  AGENT_HARNESS_DAEMON_LABEL,
  AGENT_HARNESS_DAEMON_PLIST_PATH,
  agentHarnessDaemonStatus,
  agentHarnessDaemonStableRunning,
  awaitHarnessStoppedVia,
  installAgentHarnessDaemon,
  launchctlBootoutWasInProgress,
  launchctlBootoutWasNotLoaded,
  launchctlPrintWasNotLoaded,
  planCoarseHarnessDaemonInstall,
  readAgentHarnessJobDisabledOverride,
  setAgentHarnessJobDisabled,
  type HarnessDaemonOps,
  type HarnessDaemonStatus,
  type HarnessStopSettleResult,
  type HarnessLaunchSpec,
} from "./harness-daemon.js";
import {
  AGENT_HARNESS_HOLD_DIR,
  holdFileNameForUid,
  holdFilePathForUid,
  planParkedHarnessInstall,
  parseReleaseWrapperRefusalRecord,
  releaseRefusalRecordPath,
  renderHarnessReleaseHoldFile,
  runReleaseBarrierSequence,
  writeIntoHoldDir,
  type CommittedGenerationIdentity,
  type HoldDirWriteOps,
  type ReleaseBarrierOps,
  type ReleaseBarrierOutcome,
} from "./release-barrier.js";
import {
  GATE_ORACLE_PUBLIC_KEY_PATH,
  buildGateDaemonPlistContent,
  egressGateDaemonLabel,
  egressGateDaemonLogPaths,
  egressGateDaemonPlistPath,
  egressGatePolicyConfigPath,
  egressGateRulesConfigPath,
  egressGateRuntimeStatePath,
  egressGateRuntimeUidDirPath,
  gateDaemonLogDirForHome,
  parseEgressGateRuntimeState,
  readEgressGateRuntimeStateText,
  resolveGateDaemonArgvPrefix,
  type EgressGateRuntimeState,
} from "./gate-daemon.js";
import {
  peerResolverDaemonLabel,
  peerResolverDaemonPlistPath,
  renderPeerResolverDaemonPlist,
} from "./peer-resolver-daemon.js";
import { diffTransientPfRules } from "./drift-guard.js";
import { ensureExclusiveEgressRuntimeFs } from "./runtime-fs-plan.js";
import {
  surrogateBindingsPath,
  surrogateDestinationsPath,
  surrogateHelperDaemonLabel,
  surrogateHelperDaemonPlistPath,
  renderSurrogateHelperDaemonPlist,
} from "./surrogate-helper-daemon.js";
import {
  SURROGATE_BINDINGS_FILE_KIND,
  readSurrogateArtifactGeneration,
  renderSurrogateBindingsFile,
  renderSurrogateDestinationsFile,
  renderSurrogatePlaceholderFile,
} from "../credential-surrogate/artifacts.js";
import type { MintedSurrogateBinding } from "../credential-surrogate/binding.js";
import { MAX_SURROGATE_BINDINGS_PER_HOST } from "../credential-surrogate/constants.js";
import { mintSurrogatePlaceholder } from "../credential-surrogate/placeholder.js";
import { findSurrogateGrantConflicts } from "../disclosure/broker/policy.js";
import {
  loadBrokerGrantsClassified,
  loadSurrogatePolicyDocument,
} from "../disclosure/broker/open.js";
import {
  buildExclusiveEgressPosture,
  summarizeExclusiveEgressStatus,
  failedExclusiveEgressStatus,
  type ExclusiveEgressStatus,
} from "./posture.js";
import { EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE } from "./operator-advice.js";
import { verifyLivenessToken } from "./liveness-oracle.js";
import {
  exclusiveRoutingMarkerPath,
  loadExclusiveRoutingMarker,
  renderExclusiveRoutingMarker,
  type ExclusiveRoutingMarker,
} from "../castle-wall/allowlist/routing-marker.js";
import {
  EXCLUSIVE_EGRESS_GATE_FILENAME,
} from "../castle-wall/allowlist/gate-derivation.js";
import { composeExclusiveRoutingRules } from "../castle-wall/allowlist/exclusive-routing.js";
import type {
  ExclusiveEgressArmOps,
  ExclusiveGenerationIdentity,
  ExclusiveRoutingResidue,
} from "../castle-wall/provision/exclusive-arm.js";
import {
  runBootExclusiveEgressRelease,
  EXCLUSIVE_ROUTING_STALE_MARKER_RECONCILED_AUDIT_OP,
  type BootReleaseResult,
} from "../castle-wall/provision/exclusive-arm.js";
import type { EgressGateUnprotectOps } from "../castle-wall/provision/exclusive-unprotect.js";
import {
  PROVISION_LOCK_PATH,
  withProvisionLock,
  type ProvisionLockOps,
} from "../castle-wall/provision/lockfile.js";
import { stripTrailingSlashes } from "../strings.js";

const execFileAsync = promisify(execFile);

/** Root-only private half of the supervisor oracle key. */
export const GATE_ORACLE_PRIVATE_KEY_PATH = `${GATE_LIVENESS_DIR}/supervisor-oracle-key.pem`;

const LAUNCHCTL_TIMEOUT_MS = 15_000;
const GATE_RUNTIME_WAIT_BUDGET_MS = 15_000;
const GATE_RUNTIME_WAIT_INTERVAL_MS = 250;
export const GATE_ACCOUNT_HOME_BASE = "/var/sanctuary-agents";
const GATE_ACCOUNT_HOME_BASE_RESOLVED = "/private/var/sanctuary-agents";
const ORACLE_REFRESH_SKIP_WARN_THRESHOLD = 3;
const ORACLE_REFRESH_STUCK_THRESHOLD = 6;
// HONEST BOUND: per-uid scaling is a conservative estimate against the prior
// ~350 ms/uid review measurement; it is a tuning guard, not drilled evidence.
const ORACLE_REFRESH_PER_UID_TIMEOUT_MS = 500;
const ORACLE_REFRESH_DEFAULT_TIMEOUT_MS = PF_COMMAND_TIMEOUT_MS + ORACLE_REFRESH_PER_UID_TIMEOUT_MS;

/** Real O_EXCL lock ops (the shipped provision-lock discipline). */
export function fsLockOps(): ProvisionLockOps {
  return {
    async acquire(lockPath: string): Promise<void> {
      const { open } = await import("node:fs/promises");
      const handle = await open(lockPath, "wx");
      await handle.close();
    },
    async release(lockPath: string): Promise<void> {
      const { unlink } = await import("node:fs/promises");
      await unlink(lockPath).catch((err) => {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
      });
    },
  };
}

/** The production S5-1 registry (fs store + O_EXCL lock + execFile pfctl). */
export function createProductionAnchorRegistry(): PfAnchorRegistry {
  return new PfAnchorRegistry({
    store: createFsRegistryStore(),
    lock: fsLockOps(),
    runner: createExecFilePfRunner(),
  });
}

/**
 * Load-or-create the supervisor oracle Ed25519 keypair: private half
 * root-only 0600, public half 0644 at {@link GATE_ORACLE_PUBLIC_KEY_PATH}
 * (the gate daemon pins it). Idempotent.
 */
export async function ensureSupervisorOracleKeys(): Promise<{
  privateKey: KeyObject;
  publicKey: KeyObject;
}> {
  // EXPLICIT mode (fix-round BLOCKER-2 class): 0711 so the non-root gate uid
  // can traverse to its token + the 0644 public key (mkdir's mode argument is
  // umask-masked and silent on a pre-existing dir). Loud on failure: keys the
  // gate cannot reach are a guaranteed all-deny.
  await mkdir(GATE_LIVENESS_DIR, { recursive: true, mode: 0o711 });
  const { chmod } = await import("node:fs/promises");
  await chmod(GATE_LIVENESS_DIR, 0o711);
  try {
    const pem = await readFile(GATE_ORACLE_PRIVATE_KEY_PATH, "utf8");
    const privateKey = createPrivateKey(pem);
    const publicKey = createPublicKey({ key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(), format: "pem" });
    // Re-assert the public half (a missing/garbled pub file must self-heal:
    // the gate pins THIS file). ATOMIC tmp+rename (fix-round-2 LOW-8): the
    // running gate daemon re-reads this pinned key; an in-place write leaves
    // a partial-PEM window in which every gate verify fails.
    await atomicRootWrite(
      GATE_ORACLE_PUBLIC_KEY_PATH,
      publicKey.export({ type: "spki", format: "pem" }).toString(),
      0o644,
    );
    return { privateKey, publicKey };
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") throw err;
  }
  const pair = generateKeyPairSync("ed25519");
  await atomicRootWrite(
    GATE_ORACLE_PRIVATE_KEY_PATH,
    pair.privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    0o600,
  );
  await atomicRootWrite(
    GATE_ORACLE_PUBLIC_KEY_PATH,
    pair.publicKey.export({ type: "spki", format: "pem" }).toString(),
    0o644,
  );
  return { privateKey: pair.privateKey, publicKey: pair.publicKey };
}

/** Build the production oracle over the pfctl probe (root-side). */
export function createProductionOracle(privateKey: KeyObject, gateUid: number): GateLivenessOracle {
  const runner = createExecFilePfRunner();
  return new GateLivenessOracle(
    privateKey,
    createFsLivenessOracleOps({
      gateUid,
      probe: ({ agentUid, gatePort }) =>
        checkPfAnchorLiveness(runner, { agent_uid: agentUid, gate_port: gatePort }),
    }),
  );
}

/**
 * Tolerance for comparing the gate's self-reported start epoch against the
 * kernel's (`ps -o lstart=`, 1s resolution, plus Date.now()/uptime jitter).
 * A recycled pid would need to land within this window AND on the same port
 * with the same uid to fool the check.
 */
export const PID_START_TOLERANCE_MS = 10_000;

/**
 * Discriminated port-owner verdict (fix-round-2 MED-4): a failed owner check
 * names WHICH check failed (listener/pid/uid/pid_start token/lstart parse)
 * so a persistent park/degrade on a real host is diagnosable from the log,
 * not a bare boolean.
 */
export type PortOwnerVerdict = { ok: true } | { ok: false; reason: string };

/**
 * lsof-backed loopback TCP port-owner check (TCP-only by construction: the
 * whole exclusive-egress stack is 127.0.0.1 TCP). The listener on `port`
 * must be the expected pid, and -- when supplied -- the expected uid and the
 * expected `pid_start` token (`<pid>-<startEpochMs>`, the gate runtime
 * state's pid-reuse defense, fix-round finding: the stored token was
 * previously never enforced). The start-time check reads the kernel's
 * process start via `ps -p <pid> -o lstart=` -- ALWAYS under `LC_ALL=C`
 * (fix-round-2 MED-4: sudo inherits the operator's locale, and a
 * French/German `lstart` string gives `Date.parse` NaN, persistently
 * bricking the owner check on non-English hosts) -- and requires it within
 * {@link PID_START_TOLERANCE_MS} of the token's epoch. Fail-closed: any
 * lookup/parse failure or mismatch is NOT owner-verified, with the failing
 * check named in the verdict.
 */
export async function verifyLoopbackTcpPortOwner(input: {
  port: number;
  expectedPid: number;
  expectedUid?: number;
  /** The runtime state's `pid_start` token (`<pid>-<startEpochMs>`). */
  expectedPidStart?: string;
  execFileFn?: typeof execFileAsync;
}): Promise<PortOwnerVerdict> {
  const run = input.execFileFn ?? execFileAsync;
  try {
    const { stdout } = await run("lsof", [
      "-nP",
      `-iTCP:${input.port}`,
      "-sTCP:LISTEN",
      "-Fpu",
    ]);
    let pid: number | undefined;
    let uid: number | undefined;
    for (const line of stdout.split("\n")) {
      if (line.startsWith("p")) pid = Number(line.slice(1));
      if (line.startsWith("u")) uid = Number(line.slice(1));
      if (pid !== undefined && uid !== undefined) break;
    }
    if (pid !== input.expectedPid) {
      return {
        ok: false,
        reason: `pid check failed: listener pid ${pid === undefined ? "absent" : pid} != expected pid ${input.expectedPid}`,
      };
    }
    if (input.expectedUid !== undefined && uid !== input.expectedUid) {
      return {
        ok: false,
        reason: `uid check failed: listener uid ${uid === undefined ? "absent" : uid} != expected uid ${input.expectedUid}`,
      };
    }
    if (input.expectedPidStart !== undefined) {
      const m = /^(\d+)-(\d+)$/.exec(input.expectedPidStart);
      if (m === null) {
        // Malformed token: never owner-verified.
        return { ok: false, reason: `pid_start token check failed: token ${JSON.stringify(input.expectedPidStart)} is malformed` };
      }
      if (Number(m[1]) !== input.expectedPid) {
        return { ok: false, reason: `pid_start token check failed: token names pid ${m[1]}, expected pid ${input.expectedPid}` };
      }
      const expectedStartMs = Number(m[2]);
      // LC_ALL=C pins the lstart format Date.parse understands (MED-4).
      const { stdout: lstartOut } = await run(
        "ps",
        ["-p", String(input.expectedPid), "-o", "lstart="],
        { env: { ...process.env, LC_ALL: "C" } },
      );
      const lstart = lstartOut.trim();
      if (lstart.length === 0) {
        return { ok: false, reason: `pid_start check failed: ps returned no start time for pid ${input.expectedPid} (process gone?)` };
      }
      const actualStartMs = Date.parse(lstart);
      if (!Number.isFinite(actualStartMs)) {
        return { ok: false, reason: `pid_start-parse check failed: ps lstart ${JSON.stringify(lstart)} is not parseable` };
      }
      if (Math.abs(actualStartMs - expectedStartMs) > PID_START_TOLERANCE_MS) {
        return {
          ok: false,
          reason:
            `pid_start check failed: kernel start time differs from the token by ` +
            `${Math.abs(actualStartMs - expectedStartMs)}ms (> ${PID_START_TOLERANCE_MS}ms tolerance; possible pid reuse)`,
        };
      }
    }
    return { ok: true };
  } catch (err) {
    // No listener / lsof or ps failure: not owner-verified (fail-closed).
    return { ok: false, reason: `listener lookup failed: ${(err as Error).message}` };
  }
}

async function runLaunchctl(args: readonly string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync("launchctl", [...args], {
      timeout: LAUNCHCTL_TIMEOUT_MS,
    });
    return { code: 0, stdout, stderr };
  } catch (err) {
    const e = err as { code?: number; stdout?: string; stderr?: string; message?: string };
    return {
      code: typeof e.code === "number" ? e.code : 1,
      stdout: e.stdout ?? "",
      stderr: e.stderr ?? (e.message ?? ""),
    };
  }
}

function realHarnessOps(): HarnessDaemonOps {
  return {
    async writeFile(path, content, mode): Promise<void> {
      await writeFile(path, content, { mode });
    },
    async readFile(path): Promise<string | undefined> {
      try {
        return await readFile(path, "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
        throw err;
      }
    },
    async removeFile(path): Promise<void> {
      await rm(path, { force: true });
    },
    runLaunchctl,
  };
}

/**
 * PRODUCTION hold-directory ensure (drill D1, 2026-07-18). Fed to
 * {@link writeIntoHoldDir}, which is the only route into the root-owned hold
 * dir; never called directly by a writer. The policy (and the reasoning for
 * each step) lives in {@link applyRootOwnedDirEnsure}; this is the thin
 * production binding of real filesystem calls to it.
 */
export async function ensureAgentHarnessHoldDir(path: string, mode: number): Promise<void> {
  await applyRootOwnedDirEnsure(path, mode, realRootDirEnsureOps());
}

/**
 * The injected surface {@link applyRootOwnedDirEnsure} runs over. Exists so the
 * ensure POLICY -- including the `chown(0,0)` and the symlink refusal, neither
 * of which a non-root test process can exercise against the real filesystem --
 * is asserted directly instead of being trusted. (The pre-fix real-filesystem
 * test substituted a hand-written ensure that dropped the chown entirely, so
 * deleting that line from production changed no test.)
 */
export interface RootOwnedDirEnsureOps {
  mkdir(path: string): Promise<void>;
  /** `lstat`, NOT `stat`: the point is to see a symlink rather than follow it. */
  lstatKind(path: string): Promise<"dir" | "symlink" | "other">;
  chown(path: string, uid: number, gid: number): Promise<void>;
  chmod(path: string, mode: number): Promise<void>;
}

function realRootDirEnsureOps(): RootOwnedDirEnsureOps {
  return {
    async mkdir(path): Promise<void> {
      await mkdir(path, { recursive: true });
    },
    async lstatKind(path): Promise<"dir" | "symlink" | "other"> {
      const st = await lstat(path);
      if (st.isSymbolicLink()) return "symlink";
      return st.isDirectory() ? "dir" : "other";
    },
    async chown(path, uid, gid): Promise<void> {
      await chown(path, uid, gid);
    },
    async chmod(path, mode): Promise<void> {
      await chmod(path, mode);
    },
  };
}

/**
 * Ensure a root-owned runtime directory AND its immediate parent exist as real
 * root-owned directories with an explicit mode.
 *
 * `mkdir`'s `mode` argument is umask-masked, so the mode is applied by an
 * EXPLICIT `chmod` afterwards (which also heals a directory an older build, or
 * a hand-repair, left at the wrong mode). Ownership is re-asserted to
 * root:wheel for the same reason. Every failure THROWS -- the previous
 * `mkdir(...).catch(() => undefined)` would have let a broken layout through to
 * a write that then failed with a less legible error.
 *
 * SYMLINK REFUSAL (Codex lens, empirically demonstrated 2026-07-18):
 * `mkdir(p,{recursive:true})` SUCCEEDS when `p` is a symlink to a directory,
 * and the subsequent `chmod(p, mode)` then changes the TARGET's mode while
 * `lstat(p)` still reports a symlink. This code runs as root, so applying
 * `chown(0,0)`/`chmod` through an attacker-shaped link, or writing release
 * material into wherever it points, is not something to leave to the
 * root-ownership of `/var/db`. An `lstat` after the mkdir refuses anything
 * that is not a real directory, BEFORE any ownership or mode is applied.
 *
 * PARENT INCLUDED (Claude lens): on a first-ever install this call is what
 * creates `/var/db/sanctuary` itself, and only the leaf was chmodded -- so the
 * parent was left at `0777 & ~umask` and, under a hardened umask, the agent uid
 * could not traverse to its own hold file. The runtime-FS plan healed it later,
 * an ordering dependency nothing pinned. The parent is now ensured here, by the
 * same code, at the same mode.
 */
export async function applyRootOwnedDirEnsure(
  path: string,
  mode: number,
  ops: RootOwnedDirEnsureOps,
): Promise<void> {
  const parent = dirname(path);
  // The parent is ensured first (mkdir -p would create it implicitly anyway;
  // doing it explicitly is what lets us assert its shape and mode too). Guard
  // against a degenerate path whose parent is itself.
  const targets = parent === path || parent === "/" ? [path] : [parent, path];
  for (const target of targets) {
    await ops.mkdir(target);
    const kind = await ops.lstatKind(target);
    if (kind !== "dir") {
      throw new Error(
        `refusing to use ${target} as a root-owned runtime directory: it is a ${kind}, not a real directory. ` +
          "Remove it and re-run (root-owned installer state is never applied through a symlink).",
      );
    }
    await ops.chown(target, 0, 0);
    await ops.chmod(target, mode);
  }
}

/**
 * The production {@link HoldDirWriteOps} pair: ensure the root-owned hold dir,
 * then write the file atomically as root. Shared by the parked install
 * (`wrap/auto-provision.ts`) and the release sequence's hold-file write below,
 * so both writers into that directory use the SAME ensure.
 */
export function realHoldDirWriteOps(): HoldDirWriteOps {
  return {
    ensureHoldDir: ensureAgentHarnessHoldDir,
    writeFile: atomicRootWrite,
  };
}

/** Install and repair publish complete files through descriptor custody. */
export async function atomicRootWrite(path: string, content: string, mode: number, fortressBase?: string): Promise<void> {
  if (fortressBase !== undefined) {
    await operatorChange({ op: "write", path, data: content, options: { mode, fortressBase } }, filesystemOperator(path));
  } else await writeFileCustody(path, content, { mode, createParent: false, systemOwned: true });
}

/** Everything the install/repair wiring needs to know about one agent. */
export interface ExclusiveEgressWiringInput {
  agentId: string;
  agentUid: number;
  agentAccount: string;
  /** The operator fortress the wall + manifest belong to. */
  fortressPath: string;
  /**
   * The REAL harness launch (the S5-5 wrapper digest source): argv AND the
   * environment that argv needs, as ONE inseparable value.
   *
   * FIX F-HARNESSENV: this was `harnessArgv: string[]`, and all FOUR plist
   * writers below rendered from it with no environment at all, so the plist
   * the agent was released under started the gateway with no `PYTHONPATH`.
   * Carrying a {@link HarnessLaunchSpec} makes that shape unrepresentable: a
   * writer has no bare argv to render from, and the spec cannot exist without
   * a validated environment.
   *
   * `undefined` means the harness argv could NOT be resolved (the re-homed
   * runtime tree is damaged or gone). Only the S5-7 unprotect path tolerates
   * that, and it is exactly the condition that switches its park to
   * plist-REMOVAL (absent === unbootable). It replaces the former separate
   * `parkPlistFallbackRemoval` boolean, which was a second field that could
   * disagree with this one -- and which forced the caller to invent a
   * `/usr/bin/false` placeholder argv it then never wrote.
   */
  harnessLaunch?: HarnessLaunchSpec;
  /** Harness daemon log dir (agent-writable). */
  harnessLogDir: string;
  /** The confined agent's template identity (e.g. "hermes"), for the S5-4 marker. */
  agentTemplate: string;
  /** The sanctuary CLI argv prefix used to spawn the gate daemon entrypoint. */
  gateDaemonArgvPrefix: string[];
  /** Operator/console uids the gate account must never collide with. */
  excludeUids: number[];
  /** Uid ceiling for the gate service account (the shipped arm-time ceiling). */
  gateAccountCeiling: number;
  /** The gate service account's home directory (a dir it owns; never the agent's). */
  gateHomeDirectory: string;
  /** Trigger the policy daemon's manifest reload (the shipped pinned-signer path). */
  reloadPolicy(): Promise<{ ok: boolean; error?: string }>;
  /** Republish rules; exclusive publication defers reload until the generation files are complete. */
  publishProvisionedRules(routing: { mode: "coarse" } | { mode: "exclusive"; gate_uid: number }): Promise<
    { ok: true; ruleIds: string[] } | { ok: false; error: string }
  >;
  /** Best-effort audit (distinct local ops; never throws). */
  audit(operation: string, details: Record<string, unknown>): Promise<void>;
  print(line: string): void;
  /** Account-provision ops (the shipped sysadminctl/dscl real ops). */
  accountOps: Parameters<typeof planAndCreateGateAccount>[1];
  /**
   * TEST-ONLY seam; production omits. Injecting `barrierOps` bypasses the
   * gate-account/oracle bring-up so the release sequence (and its fix-round-4
   * P1 captured-generation guard) is exercisable host-free.
   */
  internals?: {
    barrierOps?: ReleaseBarrierOps;
  };
}

interface BringUpState {
  gateUid: number;
  gateAccountName: string;
  publicationRefused?: boolean;
}

/** Injected filesystem surface for the gate account home/log layout. */
export interface GateAccountHomeLayoutOps {
  mkdir(path: string): Promise<void>;
  ensureFile(path: string, mode: number): Promise<void>;
  chown(path: string, uid: number, gid: number): Promise<void>;
  chmod(path: string, mode: number): Promise<void>;
  lstat(path: string): Promise<{
    isDirectory(): boolean;
    isFile(): boolean;
    isSymbolicLink(): boolean;
    uid: number;
    gid: number;
    mode: number;
  }>;
}

function realGateAccountHomeLayoutOps(): GateAccountHomeLayoutOps {
  return {
    async mkdir(path: string): Promise<void> {
      try {
        await mkdir(path, { recursive: true });
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "EEXIST") throw err;
      }
    },
    async ensureFile(path: string, mode: number): Promise<void> {
      const handle = await open(path, "wx", mode);
      await handle.close();
    },
    chown,
    chmod,
    lstat,
  };
}

function normalizeLayoutPath(path: string): string {
  const normalized = normalizePath(path);
  if (normalized === "/") return normalized;
  return stripTrailingSlashes(normalized);
}

function assertGateHomeUnderFixedBase(gateHomeDirectory: string): void {
  const parent = normalizeLayoutPath(dirname(gateHomeDirectory));
  if (parent !== GATE_ACCOUNT_HOME_BASE && parent !== GATE_ACCOUNT_HOME_BASE_RESOLVED) {
    throw new Error(
      `refusing to prepare gate account home ${gateHomeDirectory}: parent ${parent} is outside ` +
        `${GATE_ACCOUNT_HOME_BASE}`,
    );
  }
}

async function lstatIfExists(
  ops: GateAccountHomeLayoutOps,
  path: string,
): Promise<Awaited<ReturnType<GateAccountHomeLayoutOps["lstat"]>> | undefined> {
  try {
    return await ops.lstat(path);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw err;
  }
}

/**
 * Ensure the gate account's own home, log directory, and launchd stdout/stderr
 * log files exist and are writable by the gate uid before the LaunchDaemon
 * plist is rendered.
 *
 * The parent base is fixed and root-owned/traversable; the home and `logs`
 * child are gate-owned 0700, and the log files are gate-owned 0600. Each step
 * is lstat'd after chown/chmod so success is an observation of the final
 * state, not a claim from calls returning.
 */
export async function ensureGateAccountHomeLayout(
  input: { agentUid: number; gateAccount: string; gateUid: number; gateHomeDirectory: string },
  ops: GateAccountHomeLayoutOps = realGateAccountHomeLayoutOps(),
): Promise<{ logDir: string }> {
  assertGateHomeUnderFixedBase(input.gateHomeDirectory);
  const logDir = gateDaemonLogDirForHome({
    gateAccount: input.gateAccount,
    gateHomeDirectory: input.gateHomeDirectory,
  });
  const dirTargets = [
    { path: dirname(input.gateHomeDirectory), uid: 0, gid: 0, mode: 0o711, label: "gate home parent" },
    { path: input.gateHomeDirectory, uid: input.gateUid, gid: input.gateUid, mode: 0o700, label: "gate home" },
    { path: logDir, uid: input.gateUid, gid: input.gateUid, mode: 0o700, label: "gate log dir" },
  ];
  for (const target of dirTargets) {
    await ops.mkdir(target.path);
    const before = await ops.lstat(target.path);
    if (!before.isDirectory()) {
      throw new Error(
        `refusing to use ${target.path} as ${target.label}: it is a ` +
          `${before.isSymbolicLink() ? "symlink" : "non-directory"}, not a real directory`,
      );
    }
    await ops.chown(target.path, target.uid, target.gid);
    await ops.chmod(target.path, target.mode);
    const after = await ops.lstat(target.path);
    const mode = after.mode & 0o777;
    if (!after.isDirectory() || after.uid !== target.uid || mode !== target.mode) {
      throw new Error(
        `gate account home layout did not verify for ${target.path}: observed ` +
          `${after.isDirectory() ? "directory" : after.isSymbolicLink() ? "symlink" : "non-directory"} ` +
          `uid=${after.uid} mode=${mode.toString(8)}, expected uid=${target.uid} mode=${target.mode.toString(8)}`,
      );
    }
  }
  const logPaths = egressGateDaemonLogPaths({
    agentUid: input.agentUid,
    gateAccount: input.gateAccount,
    gateHomeDirectory: input.gateHomeDirectory,
  });
  const fileTargets = [
    { path: logPaths.stdoutPath, uid: input.gateUid, gid: input.gateUid, mode: 0o600, label: "gate stdout log file" },
    { path: logPaths.stderrPath, uid: input.gateUid, gid: input.gateUid, mode: 0o600, label: "gate stderr log file" },
  ];
  for (const target of fileTargets) {
    const before = await lstatIfExists(ops, target.path);
    if (before === undefined) {
      await ops.ensureFile(target.path, target.mode);
    } else if (!before.isFile()) {
      throw new Error(
        `refusing to use ${target.path} as ${target.label}: it is a ` +
          `${before.isSymbolicLink() ? "symlink" : "non-file"}, not a real file`,
      );
    }
    await ops.chown(target.path, target.uid, target.gid);
    await ops.chmod(target.path, target.mode);
    const after = await ops.lstat(target.path);
    const mode = after.mode & 0o777;
    if (!after.isFile() || after.uid !== target.uid || mode !== target.mode) {
      throw new Error(
        `gate account home layout did not verify for ${target.path}: observed ` +
          `${after.isFile() ? "file" : after.isSymbolicLink() ? "symlink" : "non-file"} ` +
          `uid=${after.uid} mode=${mode.toString(8)}, expected uid=${target.uid} mode=${target.mode.toString(8)}`,
      );
    }
  }
  return { logDir };
}

/**
 * The full production bring-up: gate account -> generation G1-G5 (placeholder
 * bind, lsof owner check, registry pf arm, gate-readable config publish +
 * gate policy + exclusive marker + manifest reload, commit) -> credential
 * mint -> gate daemon install + bootstrap -> runtime-state + owner verify ->
 * first oracle refresh. Throws on ANY failure (the generation machine's own
 * recovery has already tombstoned the pf pass by then).
 */
async function productionBringUp(
  input: ExclusiveEgressWiringInput,
  state: BringUpState,
  oracle: GateLivenessOracle,
): Promise<ExclusiveGenerationIdentity> {
  // FIRST (fix-round BLOCKER-1 + BLOCKER-2): assert the runtime filesystem
  // layout -- the gate-uid-owned per-uid runtime subdir, the 0711 traversal
  // modes on gate-cred/gate-liveness, 0755 on the parents -- with explicit
  // chown/chmod as root, BEFORE any config publish, credential mint, or gate
  // bootstrap. Throws on failure (no arming over a broken layout).
  await ensureExclusiveEgressRuntimeFs({ agentUid: input.agentUid, gateUid: state.gateUid });
  const registry = createProductionAnchorRegistry();
  let lastBinding: GateBinding | null = null;

  const coordinator = new GenerationCoordinator({
    bind: async (request) => {
      const binding = await bindEphemeralGatePort();
      lastBinding = binding;
      void request;
      return binding;
    },
    // Placeholder-bind owner check (G2): pid-only by design -- the in-process
    // placeholder's pidStart token is the NON-AUTHORITATIVE `pid-<pid>` form
    // (see bindEphemeralGatePort); the authoritative pid_start enforcement
    // applies to the GATE DAEMON's runtime state below and in verifyGate.
    verifyOwner: async ({ port, pid }) =>
      (await verifyLoopbackTcpPortOwner({ port, expectedPid: pid })).ok,
    registry: {
      armEntry: async (entry) => {
        await registry.addOrUpdate({
          agent_uid: entry.agent_uid,
          gate_port: entry.gate_port,
          fortress_path: entry.fortress_path,
          generation_id: entry.generation_id,
        });
      },
      tombstone: async (agentUid, fallback) => {
        await registry.tombstone(agentUid, fallback);
      },
      readEntry: async (agentUid) => {
        const { entries } = await registry.list();
        return entries.find((e) => e.agent_uid === agentUid) ?? null;
      },
      // Fix-round-5 P1: the persisted floor covering repair-discarded
      // generations; bring-up must allocate strictly above it.
      readGenerationFloor: async () => (await registry.list()).generationFloor,
    },
    // Must match publishProvisionedRules in wrap/auto-provision.ts: its exclusive callback writes without reloading.
    publishManifest: async (gen) => {
      // A publication refusal remains latched through arm and repair recovery until a new invocation.
      state.publicationRefused = true;
      // (a) Re-scope the provisioned endpoint rules to the GATE principal
      // (the S5-4 routing model; scope moves off the agent).
      const published = await input.publishProvisionedRules({
        mode: "exclusive",
        gate_uid: state.gateUid,
      });
      if (!published.ok) {
        throw new Error(`exclusive re-scope publish failed: ${published.error}`);
      }
      // (b) The generation-bearing gate policy file (G4 contract: the policy
      // carries port + generation) into the fortress for the signing daemon...
      const policyDoc = JSON.stringify(
        { agent_uid: gen.agent_uid, gate_port: gen.gate_port, generation_id: gen.generation_id },
        null,
        2,
      );
      const fortressPolicyPath = join(
        input.fortressPath,
        "policy",
        "egress",
        EXCLUSIVE_EGRESS_GATE_FILENAME,
      );
      await atomicRootWrite(fortressPolicyPath, policyDoc, 0o600, input.fortressPath);
      // (c) ...and the gate-readable runtime copies (policy + rules) for the
      // non-root gate daemon, which cannot read the operator fortress. The
      // runtime dir layout (modes + per-uid gate-owned subdir) was asserted
      // by ensureExclusiveEgressRuntimeFs at the top of the bring-up.
      await atomicRootWrite(egressGatePolicyConfigPath(gen.agent_uid), policyDoc, 0o644);
      const { readEgressRulesFromDisk } = await import("../castle-wall/provision/egress.js");
      const rules = await readEgressRulesFromDisk(input.fortressPath);
      await atomicRootWrite(egressGateRulesConfigPath(gen.agent_uid), JSON.stringify(rules), 0o644);
      // (d) The exclusive-routing marker: from here the signing daemon
      // composes through the S5-4 exclusive composition (compose-time
      // assertion = fail-closed chokepoint on every reload).
      await atomicRootWrite(
        exclusiveRoutingMarkerPath(input.fortressPath),
        renderExclusiveRoutingMarker({
          agent_uid: gen.agent_uid,
          gate_uid: state.gateUid,
          agent_id: input.agentId,
          agent_template: input.agentTemplate,
        }),
        0o600,
        input.fortressPath,
      );
      state.publicationRefused = false;
      // (e) Reload: the daemon re-composes (exclusive assertion runs), re-signs,
      // broadcasts. A reload failure fails the G4 transition (recovery
      // tombstones the staged pass; never a half-published generation).
      const reload = await input.reloadPolicy();
      if (!reload.ok) {
        throw new Error(`policy reload after exclusive publish failed: ${reload.error ?? "unknown"}`);
      }
    },
    staging: createFsGenerationStagingStore(),
    lock: fsLockOps(),
  });

  const committed = await coordinator.bringUp({
    agent_uid: input.agentUid,
    fortress_path: input.fortressPath,
  });

  // Mint the generation-bound bearer credential BEFORE the gate daemon comes
  // up (accept-state precedes any CONNECT) and BEFORE unpark (design M5).
  const credAuthority = createFsGateCredentialAuthority({ gateUid: state.gateUid });
  await credAuthority.mint({ agentUid: input.agentUid, generationId: committed.generation_id });

  // Credential surrogacy (design 3.2, 3.4.1): mint the generation's
  // placeholders IMMEDIATELY after the bearer mint, from the SAME `committed`
  // generation, and install the helper BEFORE the resolver and gate reloads
  // below, so the query socket exists before the gate serves its first
  // request. This is the ONLY mint site in the tree.
  //
  // Both branches are teardown-complete. A fortress that HAD bindings and no
  // longer does must not leave a root helper running for an agent whose policy
  // no longer authorizes it, so the no-bindings branch boots the helper out and
  // deletes its plist and all three artifacts rather than simply not writing
  // them. Every failure here THROWS and the bring-up fails closed, the same as
  // a resolver reload failure.
  const surrogatePlan = await resolveSurrogateBringUpPlan({
    agentId: input.agentId,
    storagePath: input.fortressPath,
    generationId: committed.generation_id,
  });
  if (surrogatePlan.kind === "install") {
    await installSurrogateHelperForBringUp({
      agentUid: input.agentUid,
      gateUid: state.gateUid,
      operatorUid: surrogatePlan.operatorUid,
      generationId: committed.generation_id,
      bindings: surrogatePlan.bindings,
      fortressPath: input.fortressPath,
      gateDaemonArgvPrefix: input.gateDaemonArgvPrefix,
    });
  } else {
    await removeSurrogateHelperForAgent({
      agentUid: input.agentUid,
      context: "bring-up with no surrogate bindings",
    });
  }

  // 2026-07-24 S5-3 fix (Option 1): install + (re)load the PRIVILEGED
  // peer-resolver daemon (root) BEFORE the gate daemon starts serving, so the
  // gate's peer lookups have somewhere to dial from its very first CONNECT.
  // Shares the gate daemon's reload chokepoint below
  // ({@link reloadLaunchdDaemonForBringUp}), one daemon per confined agent
  // (see `peer-resolver-daemon.ts`).
  //
  // Fix-round BLOCKER (2026-07-24): `--gate-port=${committed.gate_port}` is
  // baked into THIS plist's argv from the SAME `committed` generation that
  // published the gate's own policy (`gen.gate_port` above) -- root-written,
  // never derived from anything the (unprivileged) gate daemon says over the
  // resolver socket.
  //
  // Fix-round-2 BLOCKER (2026-07-24 re-gate): the RELOAD must actually replace
  // the loaded launchd job -- a plain `bootstrap` of an already-loaded label
  // does NOT swap in the rewritten argv, and a plain `kickstart` (no `-k`)
  // does NOT restart an already-running process, so a port change on
  // repair/rotation would otherwise leave the RUNNING resolver on its OLD
  // `--gate-port` (the earlier "kickstart restarts ... in lockstep" claim was
  // false). `reloadPeerResolverDaemonForBringUp` boots the old job OUT first,
  // THEN bootstraps the rewritten plist + kickstarts, guaranteeing the new
  // argv is loaded on every bring-up. The v2 matched-port-in-response client
  // reject is the fail-closed backstop. FIX (hardware drill 2026-07-27,
  // `drill-994-boot-selfheal`): a mere reboot does NOT get a free pass on
  // this reasoning -- `bootstrapPeerResolverDaemonForBoot` used to assume the
  // on-disk plist is unchanged and skip the bootout, but a boot-time plist
  // self-heal can rewrite the file the SAME boot launchd already loaded the
  // stale copy from (measured 0/5 on real hardware). The boot path now routes
  // through this SAME bootout-first chokepoint, so whatever is on disk at
  // call time is what launchd actually starts, in the SAME boot.
  const resolverPlistPath = peerResolverDaemonPlistPath(input.agentUid);
  await writeFile(
    resolverPlistPath,
    renderPeerResolverDaemonPlist({
      agentUid: input.agentUid,
      programArguments: [
        ...input.gateDaemonArgvPrefix,
        "castle-wall",
        "peer-resolver-daemon",
        `--agent-uid=${input.agentUid}`,
        `--gate-uid=${state.gateUid}`,
        `--gate-port=${committed.gate_port}`,
      ],
      fortressPath: input.fortressPath,
    }),
    { mode: 0o644 },
  );
  await reloadPeerResolverDaemonForBringUp({ agentUid: input.agentUid, resolverPlistPath });

  // Hand the committed port from the root placeholder to the gate daemon:
  // release, install the gate daemon plist, RELOAD (force-replace the running
  // process), then wait for the runtime state naming EXACTLY this
  // {port, generation} and verify the listener's owner (fail-closed: any
  // mismatch throws; the S5-5 barrier will ALSO re-verify before unpark).
  if (lastBinding !== null) {
    await (lastBinding as GateBinding).release();
  }
  const label = egressGateDaemonLabel(input.agentUid);
  // ONE builder shared with the boot self-heal (buildGateDaemonPlistContent):
  // it unifies the SUBCOMMAND SUFFIX + plist RENDER (byte-identical to the prior
  // inline render; guarded by test). It does NOT unify the interpreter PREFIX --
  // install passes the persisted `--binary` (input.gateDaemonArgvPrefix), boot
  // re-derives from the live process; both go through resolveGateDaemonArgvPrefix
  // so argv[0] is always absolute, but the two prefixes are resolved
  // independently by design (see buildGateDaemonPlistContent).
  const { plistPath, plistContent } = buildGateDaemonPlistContent({
    agentUid: input.agentUid,
    gateAccount: state.gateAccountName,
    gateHomeDirectory: input.gateHomeDirectory,
    gateDaemonArgvPrefix: input.gateDaemonArgvPrefix,
    fortressPath: input.fortressPath,
  });
  // Atomic tmp+rename (PR #994 review LOW-2): the gate plist is a final path
  // launchd re-reads, so write it the same way this function writes its other
  // daemon-read finals (policy/rules/marker above) and the boot self-heal
  // below -- launchd never sees a torn file, and a failed write leaves the old
  // plist intact (the barrier parks fail-closed).
  await atomicRootWrite(plistPath, plistContent, 0o644);
  // FIX-ROUND-4 BLOCKER (2026-07-25, hardware-proven N=2). The gate plist argv
  // is unchanged (`--agent-uid` only; the gate reads its port/generation from
  // committed state), so on a repair/rotation the OLD gate daemon is still
  // loaded+running. A raw `bootstrap` no-ops ("already bootstrapped") and a
  // raw `kickstart` (no `-k`) no-ops (already running), so the gate kept
  // serving the OLD committed generation while pf confined the agent to the
  // NEW port -> the agent was strangled. Route through the SAME
  // bootout->settle->bootstrap->kickstart chokepoint the peer-resolver reload
  // uses, so the running gate is force-replaced and re-reads the new committed
  // generation. Fail CLOSED: if the old gate will not settle/reap, this THROWS
  // rather than arm over an unproven-reaped gate. (Post-settle, an
  // `already bootstrapped` / `Bootstrap failed: 5: Input/output error`
  // bootstrap result is a real failure, not a benign no-op: the boot path
  // used to tolerate that shape when it bootstrapped without a bootout
  // first, but the boot path now routes through this SAME chokepoint --
  // see {@link reloadLaunchdDaemonForBringUp}'s doc -- so there is no
  // remaining caller of this function that still has that tolerance.)
  await reloadLaunchdDaemonForBringUp({ label, plistPath });
  // Change 2: hand waitForGateRuntime this gate daemon's own stderr log path so
  // a timeout surfaces the daemon's REAL exit reason (bind/spawn failure)
  // instead of a bare "runtime state never appeared". Deriving the path reuses
  // the exact account + home the plist above was rendered with, so it is
  // proven-valid by the time we get here.
  const gateStderrPath = egressGateDaemonLogPaths({
    agentUid: input.agentUid,
    gateAccount: state.gateAccountName,
    gateHomeDirectory: input.gateHomeDirectory,
  }).stderrPath;
  const runtime = await waitForGateRuntime(input.agentUid, committed.generation_id, committed.gate_port, {
    gateDaemonStderrPath: gateStderrPath,
  });
  const owner = await verifyLoopbackTcpPortOwner({
    port: committed.gate_port,
    expectedPid: runtime.pid,
    expectedUid: state.gateUid,
    expectedPidStart: runtime.pid_start,
  });
  if (!owner.ok) {
    throw new Error(
      `gate daemon owner check failed: the listener on port ${committed.gate_port} is not the gate ` +
        `daemon pid ${runtime.pid} under uid ${state.gateUid} (${owner.reason}; refusing to proceed toward release)`,
    );
  }
  // First oracle refresh: publish the signed freshness token so the gate's
  // per-CONNECT verify has a live-bound verdict from the first CONNECT.
  const token = await oracle.refresh({
    agentUid: input.agentUid,
    gatePort: committed.gate_port,
    generationId: committed.generation_id,
  });
  if (token === null) {
    throw new Error("first oracle refresh reported the pf anchor NOT live; refusing to proceed toward release");
  }
  return {
    generation_id: committed.generation_id,
    agent_uid: committed.agent_uid,
    gate_port: committed.gate_port,
  };
}

/** Change 2: max bytes of the gate-daemon stderr log folded into an arm-timeout error. */
export const GATE_DAEMON_STDERR_TAIL_MAX_BYTES = 2048;
/** Change 2: max lines of that tail (whichever bound trips first). */
export const GATE_DAEMON_STDERR_TAIL_MAX_LINES = 20;

/**
 * Read a BOUNDED tail of a file: at most `maxBytes` from the END, via a single
 * open+stat+positional read so a huge/rotated log can never be slurped whole
 * into memory. Throws (ENOENT/EACCES/...) on an unreadable path -- the caller
 * classifies. `truncated` is true when bytes before the window were dropped.
 */
async function readBoundedFileTail(
  path: string,
  maxBytes: number,
): Promise<{ text: string; truncated: boolean }> {
  const handle = await open(path, "r");
  try {
    const { size } = await handle.stat();
    const start = size > maxBytes ? size - maxBytes : 0;
    const length = size - start;
    if (length <= 0) return { text: "", truncated: false };
    const buf = Buffer.alloc(length);
    // Respect the ACTUAL bytes read: a truncation/rotation between stat and read
    // can return fewer bytes, and decoding the zero-filled tail would emit
    // trailing NUL padding into the surfaced diagnostics.
    const { bytesRead } = await handle.read(buf, 0, length, start);
    return { text: buf.subarray(0, bytesRead).toString("utf8"), truncated: start > 0 };
  } finally {
    await handle.close();
  }
}

/**
 * Scrub the one secret shape that could conceivably reach a log file -- a PEM
 * private-key block -- before a stderr tail is folded into a user-facing error
 * (non-negotiable invariant 6: private keys never appear in any log/error/
 * diagnostic). In practice the gate daemon never logs key material (it only
 * PINS the oracle PUBLIC key and writes bind/policy/`[egress-gate]`-event
 * diagnostics), so this is defense-in-depth for a future log line, not a live
 * leak; it stays surgical (PEM blocks only) so real diagnostics survive intact.
 *
 * ACCEPTED RESIDUAL (re-gate 2026-07-22, consciously NOT fixed): a MARKERLESS
 * base64 fragment -- a PEM whose BEGIN fell more than {@link
 * GATE_DAEMON_STDERR_TAIL_MAX_BYTES} before EOF AND whose END is not yet in the
 * tail window -- is not scrubbed (no BEGIN/END marker survives in the tail to
 * anchor on). We accept it because (a) the gate daemon logs no key material
 * (verified by three review lenses), so this is defense-in-depth for a
 * hypothetical future log line, not a live leak, and (b) a broad "redact any
 * long base64 run" heuristic would risk swallowing the very bind/startup
 * diagnostics Change 2 exists to surface, defeating the feature. This is a
 * considered limitation, not an oversight; do NOT add a base64 heuristic here.
 */
function redactSecretsFromLogTail(text: string): string {
  // (a) Complete PEM private-key blocks.
  let out = text.replace(
    /-----BEGIN[^-]*PRIVATE KEY-----[\s\S]*?-----END[^-]*PRIVATE KEY-----/g,
    "[REDACTED PEM PRIVATE-KEY BLOCK]",
  );
  // (b) A DANGLING END with no preceding BEGIN: the byte-tail cut can start
  // MID-key (its BEGIN fell before the 2KB window), leaving a bare base64 body
  // that ends in an END marker. Redact from the tail start through that END.
  const endMatch = /-----END[^-]*PRIVATE KEY-----/.exec(out);
  if (endMatch !== null && !/-----BEGIN[^-]*PRIVATE KEY-----/.test(out.slice(0, endMatch.index))) {
    out = "[REDACTED PARTIAL PEM PRIVATE-KEY BLOCK]" + out.slice(endMatch.index + endMatch[0].length);
  }
  // (c) A DANGLING BEGIN with no END after it (a truncated key write): the body
  // from the BEGIN to the tail end is secret. (Any complete block was already
  // consumed by (a), so a surviving BEGIN has no matching END.)
  out = out.replace(
    /-----BEGIN[^-]*PRIVATE KEY-----[\s\S]*$/g,
    "[REDACTED PARTIAL PEM PRIVATE-KEY BLOCK]",
  );
  return out;
}

/**
 * Build a BOUNDED, secret-scrubbed diagnostic block naming the gate daemon's
 * stderr log and (when readable) a size-/line-capped tail of it, for folding
 * into a {@link waitForGateRuntime} TIMEOUT error (Change 2). This is the
 * honest replacement for the multi-session "runtime state never appeared"
 * phantom hunt: the daemon's ACTUAL exit reason (a port bind failure, a
 * launchd spawn failure, a stale-dist/stale-marker confound) is written ONLY
 * to this stderr log (`egress-gate-<uid>.err.log`), which the arm otherwise
 * never read -- so every such failure looked identical and got misread as a
 * missing directory.
 *
 * NEVER throws and NEVER unbounded: an absent log says so (the daemon likely
 * never started), an unreadable log says so, and a huge log is read only at
 * its byte tail then capped to {@link GATE_DAEMON_STDERR_TAIL_MAX_LINES} lines.
 * The returned string begins with a leading space and is safe to append.
 */
export async function describeGateDaemonStderrTail(
  stderrPath: string,
  deps?: { readTail?: (path: string, maxBytes: number) => Promise<{ text: string; truncated: boolean }> },
): Promise<string> {
  const readTail = deps?.readTail ?? readBoundedFileTail;
  let tail: { text: string; truncated: boolean };
  try {
    tail = await readTail(stderrPath, GATE_DAEMON_STDERR_TAIL_MAX_BYTES);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      return (
        ` The gate daemon's stderr log (${stderrPath}) is not present -- the daemon likely never ` +
        "started (e.g. a launchd spawn failure), so it wrote no diagnostics."
      );
    }
    return ` The gate daemon's stderr log (${stderrPath}) could not be read: ${(err as Error).message}.`;
  }
  const scrubbed = redactSecretsFromLogTail(tail.text);
  const lines = scrubbed.split("\n");
  // Drop a trailing empty line from a final newline so the line cap counts real
  // content lines, then keep at most the last N.
  if (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  if (lines.length === 0) {
    return ` The gate daemon's stderr log (${stderrPath}) is present but empty; no diagnostics were written.`;
  }
  const lineTruncated = lines.length > GATE_DAEMON_STDERR_TAIL_MAX_LINES;
  const kept = lineTruncated ? lines.slice(lines.length - GATE_DAEMON_STDERR_TAIL_MAX_LINES) : lines;
  const truncatedNote = tail.truncated || lineTruncated ? " (tail truncated)" : "";
  return (
    ` The gate daemon's stderr log (${stderrPath}) tail${truncatedNote} follows -- this is the ` +
    `daemon's real exit reason:\n${kept.join("\n")}`
  );
}

/**
 * Poll for the gate daemon's runtime-state file to name EXACTLY the committed
 * {generation, port, uid}, up to a 15s budget. Returns the parsed state on a
 * match; on TIMEOUT it throws (fail-closed: the caller never proceeds toward
 * release without a verified runtime state). Change 2 (2026-07-22): when a
 * `gateDaemonStderrPath` is supplied, the timeout error also carries a
 * bounded, secret-scrubbed tail of the daemon's stderr log -- the daemon's
 * REAL exit reason, which the arm previously never read. Exported for the
 * seam-driven tests of that timeout path; production callers are
 * {@link productionBringUp} (install) and {@link bootstrapGateDaemonForBoot}.
 */
export async function waitForGateRuntime(
  agentUid: number,
  generationId: number,
  gatePort: number,
  deps?: {
    readState?: (agentUid: number) => Promise<string>;
    budgetMs?: number;
    intervalMs?: number;
    /**
     * Change 2 (diagnosability): on TIMEOUT, fold a bounded, secret-scrubbed
     * tail of THIS gate-daemon stderr log into the thrown error, so the
     * daemon's real exit reason surfaces instead of a bare "runtime state
     * never appeared". Absent = today's behavior. Pure addition to the error
     * path -- the 15s budget, the poll, and the success return are untouched.
     */
    gateDaemonStderrPath?: string;
    /** TEST SEAM for the tail describer (production uses the real bounded read). */
    describeStderrTail?: (path: string) => Promise<string>;
  },
): Promise<EgressGateRuntimeState> {
  const budgetMs = deps?.budgetMs ?? GATE_RUNTIME_WAIT_BUDGET_MS;
  const intervalMs = deps?.intervalMs ?? GATE_RUNTIME_WAIT_INTERVAL_MS;
  const path = egressGateRuntimeStatePath(agentUid);
  const readState = deps?.readState ?? (async (uid: number): Promise<string> => readEgressGateRuntimeStateText(uid));
  const deadline = Date.now() + budgetMs;
  let lastError: string | undefined;
  for (;;) {
    try {
      const text = await readState(agentUid);
      const state = parseEgressGateRuntimeState(text, path);
      if (state.generation_id === generationId && state.gate_port === gatePort && state.agent_uid === agentUid) {
        return state;
      }
      lastError = `runtime state names generation ${state.generation_id} port ${state.gate_port}, expected ${generationId}/${gatePort}`;
    } catch (err) {
      lastError = (err as Error).message;
    }
    if (Date.now() >= deadline) break;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  // Change 2: fold the gate daemon's own stderr tail into the timeout error.
  // Gathering diagnostics must NEVER convert the timeout into a different
  // failure, so it is bounded (readBoundedFileTail) and caught: an absent /
  // unreadable log is named in the message, never swallowed and never fatal.
  let diagnostics = "";
  if (deps?.gateDaemonStderrPath !== undefined) {
    const describe = deps.describeStderrTail ?? describeGateDaemonStderrTail;
    try {
      diagnostics = await describe(deps.gateDaemonStderrPath);
    } catch (err) {
      diagnostics = ` (could not gather gate-daemon stderr diagnostics: ${(err as Error).message})`;
    }
  }
  throw new Error(
    `gate daemon did not publish a matching runtime state within ${budgetMs}ms: ${lastError ?? "runtime state never appeared"}.${diagnostics}`,
  );
}

/**
 * Bootstrap + kickstart one agent's gate daemon LaunchDaemon and (when a
 * committed identity is known) wait for its runtime state (fix-round H2: the
 * gate plist is `RunAtLoad=false`, so WITHOUT this step nothing starts the
 * gate after a reboot and `verifyGate` parks the agent forever). Mirrors the
 * install path's bootstrap sequence in {@link productionBringUp}. Throws on
 * failure; the boot caller logs loudly and lets the barrier's `verifyGate`
 * produce the honest parked outcome.
 *
 * FIX (hardware drill 2026-07-27, `drill-994-boot-selfheal`): this used to
 * issue a raw `bootstrap` + `kickstart` and TOLERATE "already bootstrapped".
 * That tolerance is exactly the defect a stale-plist self-heal exposed: by
 * the time the boot supervisor runs, launchd has ALREADY loaded whatever
 * plist was on disk when it scanned `/Library/LaunchDaemons` at boot, so a
 * self-heal that rewrites the file on disk during this SAME boot is invisible
 * to launchd until the NEXT boot -- `bootstrap` no-ops on the already-loaded
 * (stale) job and `kickstart` relaunches the cached stale argv, measured
 * 0/5 on real hardware. This now routes through the SAME
 * {@link reloadLaunchdDaemonForBringUp} chokepoint the install/repair path
 * uses (bootout the possibly-stale loaded job -> settle until proven
 * not-running -> bootstrap the CURRENT on-disk plist -> kickstart), so
 * whatever is on disk at the moment this runs is what launchd actually
 * starts, in the SAME boot. The bootout is NOT unconditional (fix below);
 * a not-loaded bootout (first-ever boot, nothing to boot out) is tolerated
 * by the chokepoint itself either way.
 *
 * FIX (harden-loop 2026-07-27, PR #1027 review finding): the chokepoint
 * reload only fires when a PRE-CHECK proves the label is NOT already
 * running. `startExclusiveEgressBootSupervisor` is not boot-only in
 * practice -- its LaunchDaemon runs `KeepAlive=true` + `ThrottleInterval=5`
 * (`castle-wall-boot.ts`), so a crash restarts it against an already-armed,
 * already-serving gate, and `sanctuary protect`'s "restart-existing"
 * auto-provision branch bootout+bootstraps the SAME label before re-running
 * this supervisor. At a genuine cold boot the RunAtLoad=false job is loaded
 * but never started (no pid), so the pre-check reports not-running and the
 * bootout->settle->bootstrap->kickstart sequence still runs exactly as
 * `drill-994-boot-selfheal` requires, picking up a same-boot self-heal. On a
 * LIVE re-entry the pre-check proves the label already running -- the only
 * way it could be is because THIS chokepoint already brought it up earlier
 * against the on-disk plist at that time -- so the reload is skipped
 * entirely rather than bootout-ing a daemon that may be holding open client
 * connections (e.g. a CONNECT tunnel `http.Server.close()` cannot force
 * shut). The runtime-state wait below still runs regardless, so a running
 * process that turns out to serve a stale generation is caught fail-closed
 * (`waitForGateRuntime` times out and the barrier parks), never silently
 * trusted.
 */
export async function bootstrapGateDaemonForBoot(input: {
  agentUid: number;
  /** The committed identity to await, or null to skip the runtime wait. */
  expected: { generationId: number; gatePort: number } | null;
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  readState?: (agentUid: number) => Promise<string>;
  waitBudgetMs?: number;
  waitIntervalMs?: number;
  /**
   * Change 2 (boot-path parity): the gate daemon's stderr log path, so a
   * boot-time gate-runtime timeout surfaces the daemon's real exit reason too
   * (the install path derives + passes the same). Optional; absent = bare
   * timeout, today's behavior.
   */
  gateDaemonStderrPath?: string;
  /** TEST-ONLY: replaces the reload chokepoint's bootout-settle sleep. */
  sleepMs?: (ms: number) => Promise<void>;
}): Promise<void> {
  const run = input.runLaunchctlFn ?? runLaunchctl;
  const label = egressGateDaemonLabel(input.agentUid);
  const plistPath = egressGateDaemonPlistPath(input.agentUid);
  // Pre-check (fix above): only force the bootout-first reload when the
  // label is NOT already known-running. `known: false` (untrustworthy
  // readback) falls through to the full reload -- exactly today's
  // unconditional behavior -- rather than risking a skip over unverifiable
  // state.
  const preCheck = await launchdDaemonStatusByLabel(run, label);
  if (preCheck.running !== true) {
    await reloadLaunchdDaemonForBringUp({
      label,
      plistPath,
      runLaunchctlFn: run,
      ...(input.sleepMs !== undefined ? { sleepMs: input.sleepMs } : {}),
    });
  }
  if (input.expected !== null) {
    await waitForGateRuntime(input.agentUid, input.expected.generationId, input.expected.gatePort, {
      ...(input.readState !== undefined ? { readState: input.readState } : {}),
      ...(input.waitBudgetMs !== undefined ? { budgetMs: input.waitBudgetMs } : {}),
      ...(input.waitIntervalMs !== undefined ? { intervalMs: input.waitIntervalMs } : {}),
      ...(input.gateDaemonStderrPath !== undefined ? { gateDaemonStderrPath: input.gateDaemonStderrPath } : {}),
    });
  }
}

/**
 * Bootstrap + kickstart one agent's PEER-RESOLVER daemon LaunchDaemon
 * (2026-07-24 S5-3 fix). Same H2 rationale as {@link bootstrapGateDaemonForBoot}
 * -- `RunAtLoad=false`, so without this nothing re-starts the privileged
 * resolver after a reboot, and every CONNECT would deny again exactly as the
 * Mini1 drill found. No runtime-state file to wait for (the resolver
 * publishes nothing; the gate's own `waitForGateRuntime` is the boot
 * sequence's readiness gate). Throws on failure; the boot caller logs loudly
 * and lets the barrier's `verifyGate` produce the honest parked outcome (a
 * gate that cannot resolve peers denies fail-closed, it does not silently
 * degrade).
 *
 * FIX (hardware drill 2026-07-27, `drill-994-boot-selfheal`): identical shape
 * and identical defect as {@link bootstrapGateDaemonForBoot} -- a raw
 * `bootstrap` + `kickstart` that tolerates "already bootstrapped" never
 * re-reads a plist launchd already loaded from disk at boot. Routed through
 * the same {@link reloadLaunchdDaemonForBringUp} chokepoint for the same
 * reason; see that function's fix note. This is a chokepoint fix, not a
 * one-site patch -- a sibling left on the old shape would still strangle the
 * resolver (and therefore every gated CONNECT) for a whole boot.
 *
 * FIX (harden-loop 2026-07-27, PR #1027 review finding): same live-re-entry
 * pre-check as {@link bootstrapGateDaemonForBoot} -- see that function's fix
 * note for the full rationale (the safe-mode boot daemon's `KeepAlive=true`
 * crash-restart and `protect`'s "restart-existing" branch both re-run this
 * against an already-armed agent). Skipping the reload when the resolver
 * label is already known-running is safe here even without a runtime-state
 * re-verification step: the resolver carries no per-generation identity of
 * its own (it answers a generic uid/pid-for-loopback-port query), and the
 * gate's own generation check (`evaluateGenerationMatch` /
 * `peer-resolver-protocol.ts`'s matched-port-in-response reject) is what
 * actually binds a CONNECT to the committed generation.
 */
export async function bootstrapPeerResolverDaemonForBoot(input: {
  agentUid: number;
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  /** TEST-ONLY: replaces the reload chokepoint's bootout-settle sleep. */
  sleepMs?: (ms: number) => Promise<void>;
}): Promise<void> {
  const run = input.runLaunchctlFn ?? runLaunchctl;
  const label = peerResolverDaemonLabel(input.agentUid);
  const plistPath = peerResolverDaemonPlistPath(input.agentUid);
  const preCheck = await launchdDaemonStatusByLabel(run, label);
  if (preCheck.running === true) {
    return;
  }
  await reloadLaunchdDaemonForBringUp({
    label,
    plistPath,
    runLaunchctlFn: run,
    ...(input.sleepMs !== undefined ? { sleepMs: input.sleepMs } : {}),
  });
}

// ---------------------------------------------------------------------------
// Credential surrogacy: the helper daemon as a member of the arming twin
// (design 3.4.1). Every path that starts, reloads, verifies or removes the
// GATE does the same to the helper, because a root process holding credential
// values for an agent whose gate is down is unaccounted-for privilege, the
// same M5 reasoning `restoreCoarseCompositionProduction` step 0b applies to
// the peer resolver.
// ---------------------------------------------------------------------------

/**
 * Where the surrogate and broker policy documents live for one agent.
 *
 * The fortress path IS the broker's storage path (`brokerPolicyPath` and
 * `surrogatePolicyPath` both join onto it), so arming reads the exact file the
 * operator's `secrets surrogate add` wrote and the exact file `openBroker`
 * refuses against. Overridable only so the arming tests can point at a temp
 * fortress; production never passes it.
 */
export interface SurrogatePolicySource {
  storagePath: string;
}

/** What {@link resolveSurrogateBringUpPlan} decided for one agent. */
export type SurrogateBringUpPlan =
  | { kind: "none" }
  | { kind: "install"; bindings: MintedSurrogateBinding[]; operatorUid: number };

/**
 * Parse both policies, refuse to arm on a conflict or a cap breach, and mint
 * one placeholder per binding for THIS committed generation.
 *
 * THIS IS THE ONE MINT SITE (design 3.2). The boot supervisor, the release
 * barrier and `commitGeneration` all read placeholders that already exist and
 * never call {@link mintSurrogatePlaceholder}: a second mint site would hand
 * the agent a placeholder the helper's table has never heard of, and the gate
 * would answer `unknown_placeholder` for a value the operator had just
 * unlocked.
 *
 * REFUSALS ARE ARMING FAILURES, not degradations. A present-and-broken policy
 * file, a binding whose secret also carries a broker `read` or `rotate` grant,
 * or a host over {@link MAX_SURROGATE_BINDINGS_PER_HOST} all throw, and the
 * bring-up fails closed exactly as a resolver reload failure does. An ABSENT
 * file is the normal case and yields `none`; the ENOENT split is the loader's
 * (`loadSurrogatePolicyDocument`), not re-implemented here.
 *
 * The refusal text carries a fixed failure class and never the parser's own
 * message, because that message is derived from a document that names secrets.
 */
export async function resolveSurrogateBringUpPlan(input: {
  agentId: string;
  storagePath: string;
  generationId: number;
  /** Injected only by tests; production reads the fortress directory owner. */
  statFn?: (path: string) => Promise<{ uid: number }>;
}): Promise<SurrogateBringUpPlan> {
  const loaded = await loadSurrogatePolicyDocument(input.storagePath);
  if (loaded.outcome === "failed") {
    throw new Error(
      `surrogate policy present and unusable (${loaded.failureClass}); refusing to arm. ` +
        "Arming over an unreadable binding table would start a helper whose view of which " +
        "credential may be spent where is not the operator's.",
    );
  }
  if (loaded.outcome === "absent") return { kind: "none" };

  // The per-HOST cap, enforced here because this is the only place that sees
  // every agent's bindings at once, and under the provision lock the bring-up
  // already holds. The parser owns the per-AGENT cap; both are stated in
  // `credential-surrogate/constants.ts` with their derivations.
  if (loaded.document.bindings.length > MAX_SURROGATE_BINDINGS_PER_HOST) {
    throw new Error(
      `surrogate policy declares ${loaded.document.bindings.length} bindings, over the host ceiling ` +
        `of ${MAX_SURROGATE_BINDINGS_PER_HOST}; refusing to arm.`,
    );
  }

  const grants = await loadBrokerGrantsClassified(input.storagePath);
  if (grants.outcome === "failed") {
    throw new Error(
      "broker policy present and unusable; refusing to arm with surrogate bindings. " +
        "The conflict check below cannot run without the grant list, and arming without it " +
        "would be arming without knowing whether a bound secret is also reachable by token.",
    );
  }
  const conflicts = findSurrogateGrantConflicts(
    loaded.document.bindings,
    grants.outcome === "loaded" ? grants.grants : [],
  );
  if (conflicts.length > 0) {
    // The names ARE the conflict and are already in both policy files this
    // operator wrote; nothing about a VALUE is disclosed by naming them.
    throw new Error(
      `refusing to arm: ${conflicts.length} secret(s) are bound as surrogates AND carry a broker ` +
        `read or rotate grant (${conflicts.join(", ")}). Remove one or the other.`,
    );
  }

  const mine = loaded.document.bindings.filter((b) => b.agent === input.agentId);
  if (mine.length === 0) return { kind: "none" };

  // Ordinals are assigned HERE, dense from 0 in policy order, and are what
  // every gate event names instead of a secret name or an env name. They are
  // stable only within one generation, which is why the artifacts all carry
  // the generation in their header.
  const bindings: MintedSurrogateBinding[] = mine.map((binding, index) => ({
    ...binding,
    ordinal: index,
    placeholder: mintSurrogatePlaceholder(),
  }));

  const statFn = input.statFn ?? (async (path: string) => stat(path));
  const operatorUid = (await statFn(input.storagePath)).uid;
  return { kind: "install", bindings, operatorUid };
}

/** Injected file side effects for the surrogate bring-up (production is root). */
export interface SurrogateArmingFsOps {
  writeFileAs(path: string, content: string, uid: number, mode: number): Promise<void>;
  removeFile(path: string): Promise<void>;
}

function createRealSurrogateArmingFsOps(): SurrogateArmingFsOps {
  return {
    async writeFileAs(path: string, content: string, uid: number, mode: number): Promise<void> {
      // Atomic tmp+rename with the FINAL mode on the tmp file, then chown, then
      // a re-chmod: the same order `writeFileCustody` uses and for the same
      // reason. The file must never exist, even for an instant, at a mode or an
      // owner wider than its final one, because two of these three files are
      // readable by a principal that must not see the other two.
      const tmp = `${path}.tmp-${process.pid}-${Date.now()}`;
      await writeFile(tmp, content, { mode });
      try {
        await chmod(tmp, mode);
        await chown(tmp, uid, 0);
        await rename(tmp, path);
      } catch (err) {
        await rm(tmp, { force: true }).catch(() => undefined);
        throw err;
      }
    },
    async removeFile(path: string): Promise<void> {
      await rm(path, { force: true });
    },
  };
}

/**
 * The three artifact paths for one agent, in one place, so every teardown path
 * below removes the same set. A path this function forgets is a file that
 * survives an unprotect.
 */
export function surrogateArtifactPaths(agentUid: number): {
  placeholders: string;
  bindings: string;
  destinations: string;
  plist: string;
} {
  return {
    placeholders: gateSurrogatePlaceholderPath(agentUid),
    bindings: surrogateBindingsPath(agentUid),
    destinations: surrogateDestinationsPath(agentUid),
    plist: surrogateHelperDaemonPlistPath(agentUid),
  };
}

/**
 * Boot out the helper for one agent and delete its plist and all three
 * artifacts. Used by the no-bindings branch of the bring-up and by both
 * teardown paths.
 *
 * `throwOnBootoutFailure` is the difference between the two callers, stated
 * rather than inferred: the bring-up's no-bindings branch and the teardowns
 * all throw (a helper that will not stop is unaccounted-for privilege), and
 * nothing here tolerates a failure silently. A not-loaded bootout is success
 * on every path.
 */
export async function removeSurrogateHelperForAgent(input: {
  agentUid: number;
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  fsOps?: SurrogateArmingFsOps;
  context: string;
}): Promise<void> {
  const launchctl = input.runLaunchctlFn ?? runLaunchctl;
  const fs = input.fsOps ?? createRealSurrogateArmingFsOps();
  const label = surrogateHelperDaemonLabel(input.agentUid);
  const bootout = await launchctl(["bootout", `system/${label}`]);
  if (bootout.code !== 0 && !launchctlBootoutWasNotLoaded(bootout)) {
    throw new Error(
      `${input.context}: could not stop the surrogate helper daemon (launchctl bootout exited ` +
        `${bootout.code}: ${bootout.stderr.trim()}); refusing to continue with a root process that ` +
        "may still be holding credential values",
    );
  }
  const paths = surrogateArtifactPaths(input.agentUid);
  await fs.removeFile(paths.plist);
  await fs.removeFile(paths.bindings);
  await fs.removeFile(paths.destinations);
  await fs.removeFile(paths.placeholders);
}

/**
 * Write the three artifacts, render the helper plist and RELOAD the helper.
 *
 * ORDER (design 3.4.1, and it is load-bearing): the helper reload happens
 * BEFORE the resolver reload and therefore before the gate reload, so the
 * query socket exists before the gate serves its first request. A gate that
 * dialed a socket the helper had not created yet would deny with
 * `surrogate-helper-unavailable` for the whole window, which reads to an
 * operator as a policy that is not in force.
 *
 * WRITE ORDER inside the step: bindings (root) first, then destinations (gate
 * uid), then the agent's placeholder file LAST. The placeholder file is the
 * only one the agent can read, and a placeholder the agent holds before the
 * helper's table knows it is a placeholder that resolves to nothing.
 *
 * A reload failure THROWS. The bring-up then fails closed exactly as a
 * resolver reload failure does; a half-armed surrogate path is never left
 * running.
 */
export async function installSurrogateHelperForBringUp(input: {
  agentUid: number;
  gateUid: number;
  operatorUid: number;
  generationId: number;
  bindings: readonly MintedSurrogateBinding[];
  fortressPath: string;
  gateDaemonArgvPrefix: string[];
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  fsOps?: SurrogateArmingFsOps;
  sleepMs?: (ms: number) => Promise<void>;
}): Promise<void> {
  const fs = input.fsOps ?? createRealSurrogateArmingFsOps();
  const paths = surrogateArtifactPaths(input.agentUid);
  // Root 0600: the helper and root at release commit are the only readers, and
  // this is the file that names which credential is spent where.
  await fs.writeFileAs(
    paths.bindings,
    renderSurrogateBindingsFile(input.generationId, input.bindings),
    0,
    0o600,
  );
  // Gate uid 0600: the gate is entitled to the destination set and to nothing
  // else in the table (design 3.2, finding A2-S2). The agent uid cannot open
  // it, so the agent cannot read its own credential-use map.
  await fs.writeFileAs(
    paths.destinations,
    renderSurrogateDestinationsFile(input.generationId, input.bindings),
    input.gateUid,
    0o600,
  );
  // Agent uid 0600, beside the bearer `.token` and for the same reason: the
  // release wrapper reads it as the agent. Names and placeholders only.
  await fs.writeFileAs(
    paths.placeholders,
    renderSurrogatePlaceholderFile(input.generationId, input.bindings),
    input.agentUid,
    0o600,
  );

  const plistContent = renderSurrogateHelperDaemonPlist({
    agentUid: input.agentUid,
    gateUid: input.gateUid,
    operatorUid: input.operatorUid,
    generation: input.generationId,
    programArguments: [
      ...input.gateDaemonArgvPrefix,
      "castle-wall",
      "surrogate-helper-daemon",
      `--agent-uid=${input.agentUid}`,
      `--gate-uid=${input.gateUid}`,
      `--operator-uid=${input.operatorUid}`,
      `--generation=${input.generationId}`,
    ],
    fortressPath: input.fortressPath,
  });
  // Root 0644, through the SAME injected surface as the three artifacts rather
  // than through `atomicRootWrite`. Two reasons, both load-bearing: the plist is
  // the fourth file this step owns and a teardown that forgot it would leave
  // launchd able to restart a helper whose table is gone, so it belongs in the
  // one list; and routing it here is what makes the whole step reachable by a
  // wired-consumer test (rule 4) without writing into /Library on a real host.
  // `writeFileAs` with uid 0 is `atomicRootWrite` plus an explicit chown to
  // root, which is a no-op for a file root just created.
  await fs.writeFileAs(paths.plist, plistContent, 0, 0o644);
  await reloadLaunchdDaemonForBringUp({
    label: surrogateHelperDaemonLabel(input.agentUid),
    plistPath: paths.plist,
    ...(input.runLaunchctlFn !== undefined ? { runLaunchctlFn: input.runLaunchctlFn } : {}),
    ...(input.sleepMs !== undefined ? { sleepMs: input.sleepMs } : {}),
  });
}

/**
 * Boot-path bootstrap for the surrogate helper, the peer resolver's shape
 * ({@link bootstrapPeerResolverDaemonForBoot}) with one extra pre-condition.
 *
 * ONLY when `gate-surrogate/<uid>.bindings` exists. An agent with no bindings
 * has no helper to start, and bootstrapping a label whose plist is absent
 * would turn "this agent never used surrogacy" into a loud boot failure.
 *
 * The boot path NEVER MINTS. The on-disk plist and the on-disk bindings still
 * carry the registry's committed generation, so argv and file agree and the
 * helper's own generation check passes; a helper started here holds no values
 * and starts LOCKED, because a reboot is exactly the event that must lose
 * every unlocked value.
 */
export async function bootstrapSurrogateHelperDaemonForBoot(input: {
  agentUid: number;
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  /** TEST-ONLY: replaces the reload chokepoint's bootout-settle sleep. */
  sleepMs?: (ms: number) => Promise<void>;
  /** TEST-ONLY: replaces the bindings-file existence probe. */
  bindingsPresent?: (path: string) => Promise<boolean>;
}): Promise<void> {
  const bindingsPath = surrogateBindingsPath(input.agentUid);
  const present =
    input.bindingsPresent !== undefined
      ? await input.bindingsPresent(bindingsPath)
      : await stat(bindingsPath).then(
          () => true,
          () => false,
        );
  if (!present) return;
  const run = input.runLaunchctlFn ?? runLaunchctl;
  const label = surrogateHelperDaemonLabel(input.agentUid);
  const preCheck = await launchdDaemonStatusByLabel(run, label);
  if (preCheck.running === true) {
    return;
  }
  await reloadLaunchdDaemonForBringUp({
    label,
    plistPath: surrogateHelperDaemonPlistPath(input.agentUid),
    runLaunchctlFn: run,
    ...(input.sleepMs !== undefined ? { sleepMs: input.sleepMs } : {}),
  });
}

/**
 * The release-commit VERIFY step (design 3.4.1, release-commit row). Reads the
 * bindings file's header generation AS ROOT and throws when it differs from the
 * generation being committed.
 *
 * This is a verify, not a regeneration: it never mints and never rewrites the
 * file. A mismatch means the helper on this host is serving a table from a
 * generation that is no longer current, and the barrier maps the throw to a
 * loud park. The release wrapper's own check over the AGENT-readable
 * placeholder file (design 3.2) is the second, independent layer; this one runs
 * as root over the file the agent cannot read, so the two cannot be defeated by
 * the same tampering.
 *
 * An absent file is success: an agent with no bindings commits normally.
 */
export async function verifySurrogateBindingsGenerationForCommit(input: {
  agentUid: number;
  generationId: number;
  readBindingsHeader?: (path: string) => Promise<string | null>;
}): Promise<void> {
  const path = surrogateBindingsPath(input.agentUid);
  const read =
    input.readBindingsHeader ??
    (async (p: string): Promise<string | null> => {
      try {
        return await readFile(p, "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return null;
        throw err;
      }
    });
  const text = await read(path);
  if (text === null) return;
  let onDisk: number;
  try {
    onDisk = readSurrogateArtifactGeneration(text, SURROGATE_BINDINGS_FILE_KIND);
  } catch {
    throw new Error(
      `surrogate binding table for uid ${input.agentUid} is unreadable; refusing to release. ` +
        "A helper may be serving a table nobody can account for.",
    );
  }
  if (onDisk !== input.generationId) {
    throw new Error(
      `surrogate binding table for uid ${input.agentUid} names generation ${onDisk}, but generation ` +
        `${input.generationId} is being committed; refusing to release. Re-arm to rebuild it.`,
    );
  }
}

/**
 * {@link agentHarnessDaemonStatus}'s `launchctl print` parse, generalized to
 * an arbitrary label and an injected `run` function (fix-round 3,
 * 2026-07-24; label-neutralized fix-round 4, 2026-07-25). Both the
 * peer-resolver reload AND the gate-daemon reload (via
 * {@link reloadLaunchdDaemonForBringUp}) need the SAME running/not-running
 * settle read the harness teardown uses -- through `runLaunchctlFn` (this
 * module's test seam) rather than `HarnessDaemonOps`, and against an arbitrary
 * `system/<label>` rather than the fixed harness label.
 */
async function launchdDaemonStatusByLabel(
  run: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>,
  label: string,
): Promise<HarnessDaemonStatus> {
  let result: { code: number; stdout: string; stderr: string };
  try {
    result = await run(["print", `system/${label}`]);
  } catch {
    return { known: false, installed: false, running: false };
  }
  if (result.code !== 0) {
    return launchctlPrintWasNotLoaded(result)
      ? { known: true, installed: false, running: false }
      : { known: false, installed: false, running: false };
  }
  const pidMatch = /^\s*pid\s*=\s*(\d+)\s*$/m.exec(result.stdout);
  if (pidMatch) {
    return { known: true, installed: true, running: true, pid: Number(pidMatch[1]) };
  }
  return { known: true, installed: true, running: false };
}

/**
 * (RE)LOAD one agent's privileged launchd daemon during a production bring-up
 * (install / repair / rotation), where the on-disk plist has just been
 * REWRITTEN. THE SHARED CHOKEPOINT for the S5 daemon-reload class: both the
 * peer-resolver reload ({@link reloadPeerResolverDaemonForBringUp}) and the
 * gate-daemon reload (in {@link productionBringUp}) route through here, so a
 * third daemon can never reintroduce the reap-race / stale-argv class this
 * function's history is a record of.
 *
 * FIX-ROUND-2 BLOCKER (2026-07-24 re-gate). The reload must actually REPLACE
 * the loaded launchd job definition. A plain `launchctl bootstrap` of an
 * ALREADY-bootstrapped label does NOT swap in the rewritten plist's argv, and
 * a plain `launchctl kickstart` (no `-k`) does NOT restart an already-running
 * process. So after a repair/rotation that changes the gate port, the RUNNING
 * daemon would keep its OLD committed generation and serve a stale port -- the
 * peer-resolver fail-open the re-gate caught, and (fix-round 4, 2026-07-25) the
 * hardware-proven gate-daemon strangle: `--repair-egress-gate` rotated the pf
 * anchor + resolver to a fresh port but the raw `bootstrap+kickstart` below
 * no-op'd on the still-running gate, so pf confined the agent to a port
 * nothing served. The fix: `bootout` the old job FIRST, THEN bootstrap the
 * rewritten plist + kickstart, so the new process is guaranteed to come up and
 * re-read the new committed generation on EVERY bring-up.
 *
 * FIX-ROUND-3 (2026-07-24 THIRD re-gate, both lenses, SOUND-WITH-FIXES). The
 * round-2 fix above tolerated a not-loaded bootout and then went STRAIGHT to
 * bootstrap -- exactly the shape `uninstallAgentHarnessDaemon` had before ITS
 * own fix-round 2/3 (`harness-daemon.ts:406-427`): a bootout's accepted exit
 * does not prove the OLD process is reaped, so a plain bootstrap of a
 * still-loaded label no-ops (the running job keeps its stale argv) while
 * reporting success (F2, the reap race). Separately, a TRANSIENT EINPROGRESS
 * bootout (the stop was accepted and is still running down) matched neither
 * tolerance and threw, spuriously aborting a bring-up that would have settled
 * a moment later (F1). This mirrors the harness teardown's SAME two-part fix:
 * tolerate EINPROGRESS same as not-loaded, then SETTLE via
 * `launchctl print` (reusing {@link awaitHarnessStoppedVia}, the harness
 * module's own settle loop, against {@link launchdDaemonStatusByLabel}) BEFORE
 * bootstrapping, and fail closed -- refuse the bring-up -- if the old job
 * will not settle. Refusing to arm over a daemon that cannot be proven
 * reloaded is correct: an armed-but-stale daemon would strangle the agent,
 * and refusing to arm is a louder, more recoverable failure than that.
 *
 * Once the settle loop has PROVEN the label unloaded, a bootstrap that
 * reports "already loaded" is no longer a legitimate no-op -- it means the
 * print readback was wrong, so it is treated as an error like any other
 * bootstrap failure. Post-settle, an IO error (`Bootstrap failed: 5:
 * Input/output error`) is a real failure too, not the benign already-loaded
 * race the raw boot-time callers used to tolerate.
 *
 * FIX (hardware drill 2026-07-27, `drill-994-boot-selfheal`): the BOOT paths
 * ({@link bootstrapPeerResolverDaemonForBoot}, {@link bootstrapGateDaemonForBoot})
 * used to deliberately NOT bootout-first, on the reasoning that a reboot
 * re-launches from the CURRENT on-disk plist and nothing rewrites it there,
 * so argv could not drift. A boot-time plist self-heal breaks that premise:
 * launchd scans and loads every `/Library/LaunchDaemons` plist at boot
 * BEFORE the boot supervisor runs, so a self-heal that rewrites the file
 * during this same boot is loading a job launchd has already bootstrapped
 * from the STALE prior content -- the raw `bootstrap` no-ops (tolerated as
 * "already bootstrapped") and `kickstart` relaunches the cached stale argv,
 * measured 0/5 on real hardware (the healed file took effect only on the
 * NEXT boot). Both boot paths now route through this SAME chokepoint, so
 * whatever is on disk at the moment they run is what launchd actually
 * starts, in the SAME boot.
 *
 * REVISED (harden-loop 2026-07-27, PR #1027 review finding): the paragraph
 * above originally called the bootout here "unconditional... cheap even
 * when something was running", reasoning that RunAtLoad=false means nothing
 * does meaningful work between launchd's boot-time load and this call. That
 * is true only at a genuine cold boot. `startExclusiveEgressBootSupervisor`
 * is not boot-only in practice: its LaunchDaemon runs `KeepAlive=true` +
 * `ThrottleInterval=5`, so a crash restarts it against an already-armed,
 * already-serving gate holding real client connections, and `protect`'s
 * "restart-existing" auto-provision branch re-runs it the same way. Bouncing
 * a live gate daemon there can strand an in-flight CONNECT tunnel long
 * enough that the post-bootout settle read (this function, below) still
 * sees it running and throws, aborting the bring-up entirely. The two boot
 * callers now pre-check `known-running` before calling into this chokepoint
 * and skip the whole reload when it is already up (see their doc comments);
 * this function itself stays unconditional, because ITS other callers
 * (`productionBringUp`, `reloadPeerResolverDaemonForBringUp`) call it only
 * right after rewriting the plist, where an unconditional force-reload is
 * the whole point.
 */
export async function reloadLaunchdDaemonForBringUp(input: {
  label: string;
  plistPath: string;
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  sleepMs?: (ms: number) => Promise<void>;
}): Promise<void> {
  const run = input.runLaunchctlFn ?? runLaunchctl;
  const label = input.label;
  // Force the loaded job definition to be replaced: bootout the old one
  // FIRST. A not-loaded bootout (clean first install, nothing running yet)
  // is success, and an EINPROGRESS bootout (the stop was accepted and is
  // still running down) is not a failure either -- the settle loop below
  // waits it out rather than throwing on a transient in-flight stop.
  const bootout = await run(["bootout", `system/${label}`]);
  if (bootout.code !== 0 && !launchctlBootoutWasNotLoaded(bootout) && !launchctlBootoutWasInProgress(bootout)) {
    throw new Error(`launchctl bootout ${label} exited ${bootout.code}: ${bootout.stderr.trim()}`);
  }
  // SETTLE BEFORE BOOTSTRAP: a tolerated bootout does not prove the old
  // process is reaped (the exact lesson `uninstallAgentHarnessDaemon` learned
  // on Mini1; see `harness-daemon.ts:406-427`). Re-sample `launchctl print`
  // until the job is proven UNLOADED (not merely not-running) BEFORE
  // bootstrapping, so bootstrap loads the NEW argv instead of no-op'ing on
  // "already loaded".
  //
  // FIX (harden-loop review, 2026-07-27): `awaitHarnessStoppedVia`'s shared
  // `stillAlive` predicate settles as soon as `running` goes false, but
  // `launchdDaemonStatusByLabel` can report the job installed yet without a
  // running process -- STILL LOADED, just between processes (a bootout that
  // returned EINPROGRESS can reap the pid before launchd finishes
  // deregistering the job). Settling on that transient reading and
  // proceeding straight to bootstrap would either no-op on "already
  // bootstrapped" (silently keeping the stale argv, the exact defect this
  // chokepoint exists to prevent) or, post-settle, throw on that same
  // "already loaded" result -- parking a boot the untouched pre-chokepoint
  // callers would have tolerated. Feed `installed` back into the shared
  // settle loop as still-alive so it keeps sampling (bounded by the same
  // `HARNESS_STOP_SETTLE_SAMPLES`) until the label is genuinely gone, then
  // make the fail-closed decision on the real last-observed status.
  let lastStatus: HarnessDaemonStatus = { known: false, installed: false, running: false };
  await awaitHarnessStoppedVia(async () => {
    lastStatus = await launchdDaemonStatusByLabel(run, label);
    // Still-alive means loaded OR running: the settle loop must not stop on
    // an installed-but-processless read.
    return { ...lastStatus, running: lastStatus.installed || lastStatus.running };
  }, input.sleepMs);
  const after = lastStatus;
  if (!after.known) {
    throw new Error(
      `launchctl print system/${label} did not return a trustworthy status after bootout; refusing to bring up ` +
        "the daemon against unknown launchd state (the OLD daemon may still be serving a stale gate generation)",
    );
  }
  if (after.running || after.installed) {
    throw new Error(
      `system/${label} is STILL ${after.running ? "RUNNING" : "LOADED"} after bootout; refusing to bring up ` +
        "the daemon rather than arm the agent over a daemon that may still serve the OLD gate generation",
    );
  }
  // Proven unloaded: an "already loaded"-shaped bootstrap result here would
  // contradict the readback above, so it is no longer a tolerated no-op --
  // treat any bootstrap failure as an error.
  const bootstrap = await run(["bootstrap", "system", input.plistPath]);
  if (bootstrap.code !== 0) {
    throw new Error(`launchctl bootstrap ${label} exited ${bootstrap.code}: ${bootstrap.stderr.trim()}`);
  }
  const kick = await run(["kickstart", `system/${label}`]);
  if (kick.code !== 0) {
    throw new Error(`launchctl kickstart ${label} exited ${kick.code}: ${kick.stderr.trim()}`);
  }
}

/**
 * (RE)LOAD one agent's PEER-RESOLVER daemon during a production bring-up. Thin
 * wrapper over the shared {@link reloadLaunchdDaemonForBringUp} chokepoint
 * (fix-round 4, 2026-07-25): the resolver plist has just been REWRITTEN with a
 * possibly-new `--gate-port` argv, so the reload must force-replace the running
 * job. The v2 matched-port-in-response client reject
 * (`peer-resolver-protocol.ts`) is the FAIL-CLOSED backstop if a reload is ever
 * missed. See the chokepoint's doc for the full round-2/3 rationale.
 */
export async function reloadPeerResolverDaemonForBringUp(input: {
  agentUid: number;
  resolverPlistPath: string;
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  sleepMs?: (ms: number) => Promise<void>;
}): Promise<void> {
  await reloadLaunchdDaemonForBringUp({
    label: peerResolverDaemonLabel(input.agentUid),
    plistPath: input.resolverPlistPath,
    runLaunchctlFn: input.runLaunchctlFn,
    sleepMs: input.sleepMs,
  });
}

/**
 * The production S5-5 barrier ops for one agent. `rearm` distinguishes the
 * install path (pf armed at G3: no-op ok) from the boot path (re-assert the
 * registry union).
 *
 * REGISTRY READS ARE QUARANTINE-AWARE (fix-round-3 MED-3): every registry
 * read here routes through `listQuarantined`, so ONE malformed sibling entry
 * no longer throws this uid's whole release into the outer catch
 * (park-not-verified with no ops verified). The valid uid proceeds through
 * the barrier's own fail-closed machinery (a quarantine forces `dirty`, so
 * gate-verify still refuses to RELEASE until repair), and each quarantined
 * sibling is reported loudly via `print`.
 */
export function createProductionReleaseBarrierOps(input: {
  agentUid: number;
  agentAccount: string;
  /** FIX F-HARNESSENV: argv + environment as one value; see {@link HarnessLaunchSpec}. */
  harnessLaunch: HarnessLaunchSpec;
  fortressPath: string;
  harnessLogDir: string;
  gateUid: number;
  oracle: GateLivenessOracle;
  rearm: "install-noop" | "boot-rearm";
  /** Loud sink for quarantined-sibling findings (fix-round-3 MED-3). */
  print?: (line: string) => void;
  /** TEST-ONLY seams; production omits (real fs registry + pfctl probe). */
  internals?: {
    registry?: PfAnchorRegistry;
    probeAnchorLiveness?: (policy: { agent_uid: number; gate_port: number }) => Promise<PfLivenessResult>;
    /**
     * Fix-round 2 (2026-07-18): a seam for the launchd verbs this factory
     * issues, so the not-loaded tolerance below can be tested against the
     * shapes a clean host actually produces. It existed only as an untestable
     * closure over the module-level runner, which is how it kept its own
     * divergent regex through the F4 "one predicate" fix.
     */
    runLaunchctl?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  };
}): ReleaseBarrierOps {
  const registry = input.internals?.registry ?? createProductionAnchorRegistry();
  const probeAnchorLiveness =
    input.internals?.probeAnchorLiveness ??
    ((policy: { agent_uid: number; gate_port: number }): Promise<PfLivenessResult> =>
      checkPfAnchorLiveness(createExecFilePfRunner(), policy));
  const print = input.print ?? ((): void => undefined);
  const launchctl = input.internals?.runLaunchctl ?? runLaunchctl;
  const staging = createFsGenerationStagingStore();
  const harnessOps = realHarnessOps();
  const holdPath = holdFilePathForUid(input.agentUid);

  /**
   * One quarantine-aware registry snapshot (fix-round-3 MED-3): valid entries
   * + the registry-level dirty bit stay usable; every quarantined sibling is
   * individually loud. Structural corruption still throws (nothing salvageable).
   */
  async function listQuarantineAware(context: string): Promise<{
    entries: { agent_uid: number; gate_port: number; fortress_path: string; generation_id?: number; tombstone?: boolean }[];
    dirty: boolean;
    quarantined: { index: number; reason: string }[];
  }> {
    const listed = await registry.listQuarantined();
    for (const q of listed.quarantined) {
      print(
        `[castle-wall] release barrier (uid ${input.agentUid}, ${context}): registry entry #${q.index} ` +
          `is malformed and QUARANTINED (${q.reason}); uid ${input.agentUid}'s valid entry proceeds ` +
          `through the barrier's own fail-closed checks; repair is owed: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
      );
    }
    return listed;
  }

  async function writePlist(expectedGenerationId: number, expectedGatePort = 0): Promise<void> {
    const plan = planParkedHarnessInstall({
      agentAccount: input.agentAccount,
      agentUid: input.agentUid,
      harnessLaunch: input.harnessLaunch,
      fortressPath: input.fortressPath,
      logDir: input.harnessLogDir,
      expectedGenerationId,
      expectedGatePort,
    });
    await writeFile(plan.plistPath, plan.plistContent, { mode: 0o644 });
  }

  // Resolve the committed identity from ONE registry listing (fix-round-2
  // LOW-7: readCommitted + a second registry.list() in verifyGate was a
  // read/re-read TOCTOU with a non-null assertion on the re-read).
  async function readCommittedFrom(listed: {
    entries: { agent_uid: number; gate_port: number; generation_id?: number; tombstone?: boolean }[];
    dirty: boolean;
  }): Promise<CommittedGenerationIdentity | null> {
    const entry = listed.entries.find((e) => e.agent_uid === input.agentUid) ?? null;
    const stagingRecord = await staging.load(input.agentUid);
    const committed = resolveCommittedGeneration({
      entry,
      stagingRecordPresent: stagingRecord !== null,
      registryDirty: listed.dirty,
    });
    if (committed.committedGenerationId === undefined || entry === null) return null;
    return { generation_id: committed.committedGenerationId, agent_uid: input.agentUid, gate_port: entry.gate_port };
  }

  async function readCommitted(): Promise<CommittedGenerationIdentity | null> {
    return readCommittedFrom(await listQuarantineAware("commit-generation"));
  }

  // The barrier's launchd surface, bound to THIS sequence's launchctl runner
  // so the enable/disable readback (fix-round 3) uses the same one the rest of
  // the sequence does.
  const barrierHarnessOps: HarnessDaemonOps = { ...realHarnessOps(), runLaunchctl: launchctl };

  return {
    async disableJob(): Promise<void> {
      // Routed through `setAgentHarnessJobDisabled` (fix-round 3, 2026-07-19)
      // rather than checking the exit code here: that function re-reads
      // launchd's persistent override database, so `jobDisabled: true` in a
      // parked outcome is an observation. This site was a hand-rolled second
      // copy that only saw the exit code.
      await setAgentHarnessJobDisabled(barrierHarnessOps, true);
    },
    async enableJob(): Promise<void> {
      await setAgentHarnessJobDisabled(barrierHarnessOps, false);
    },
    async bootstrapJob(): Promise<void> {
      const plistPath = `/Library/LaunchDaemons/${AGENT_HARNESS_DAEMON_LABEL}.plist`;
      const b = await launchctl(["bootstrap", "system", plistPath]);
      if (b.code !== 0 && !/already bootstrapped/i.test(b.stderr)) {
        throw new Error(`launchctl bootstrap exited ${b.code}: ${b.stderr.trim()}`);
      }
      const k = await launchctl(["kickstart", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
      if (k.code !== 0) throw new Error(`launchctl kickstart exited ${k.code}: ${k.stderr.trim()}`);
    },
    async bootoutJob(): Promise<void> {
      const r = await launchctl(["bootout", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
      // FIX-ROUND 2 (2026-07-18): the ONE shared predicate, not a second
      // hand-maintained regex. This site was the last production bootout still
      // carrying its own narrow list (stderr-only, `No such process` /
      // `Could not find`), which is precisely the divergence the F4 "one
      // predicate" fix existed to end -- and it is reachable from the newly
      // reachable release sequence's reassert-parked and bootstrap-cleanup
      // steps, where a clean host reporting a not-loaded shape this regex does
      // not know would refuse the fine-grained arm for no reason.
      // FIX-ROUND 3 (2026-07-19): the predicate's safety argument -- "no caller
      // relies on it alone; every one re-reads `launchctl print` afterwards and
      // refuses if the job is still running" -- is now TRUE of this caller.
      // `runReleaseBarrierSequence`'s reassert-parked stage performs that
      // authoritative settled re-read before it proceeds to `rearmAnchor`; the
      // abort-cleanup call sites are followed by a fail-closed parked outcome.
      if (!launchctlBootoutWasNotLoaded(r)) {
        throw new Error(`launchctl bootout exited ${r.code}: ${r.stderr.trim()}`);
      }
    },
    async removeHoldFile(): Promise<void> {
      await rm(holdPath, { force: true });
      // READ BACK (fix-round 3, 2026-07-19). `holdFileRemoved: true` in a
      // parked outcome told the operator the release material is gone; it used
      // to mean only that `rm` did not throw. The hold file is what the S5-5
      // wrapper consults to decide whether to exec, so a stale one surviving a
      // park is the fail-open direction.
      try {
        await readFile(holdPath, "utf8");
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return;
        throw new Error(`could not confirm the release hold file ${holdPath} is gone: ${(err as Error).message}`, {
          cause: err,
        });
      }
      throw new Error(`the release hold file ${holdPath} is STILL PRESENT after removal`);
    },
    async writeHoldFile(record): Promise<void> {
      // Drill D1: routed through the single hold-dir chokepoint, which ensures
      // the directory root-owned 0755 and composes the file path itself, never
      // a local mkdir. The old local `mkdir(...).catch(() => undefined)` is
      // exactly the split-responsibility the chokepoint retires.
      await writeIntoHoldDir(
        realHoldDirWriteOps(),
        AGENT_HARNESS_HOLD_DIR,
        holdFileNameForUid(input.agentUid),
        renderHarnessReleaseHoldFile(record),
        0o644,
      );
    },
    // ONE reader for the whole subsystem (`pf-enable-state.ts`). The release
    // barrier's hold-file binding and the pf enable reference's binding must
    // never disagree about which boot this is; two local sysctl shims is how
    // that disagreement would arrive.
    bootSessionUuid: readBootSessionUuid,
    async rearmAnchor(): Promise<{ ok: true } | { ok: false; reason: string }> {
      if (input.rearm === "install-noop") return { ok: true };
      try {
        // Quarantine-aware read (fix-round-3 MED-3): a malformed SIBLING
        // entry no longer throws this uid's rearm into a bare failure.
        const listed = await listQuarantineAware("rearm-anchor");
        const entry = listed.entries.find((e) => e.agent_uid === input.agentUid);
        if (entry === undefined) {
          return { ok: false, reason: `no registry entry for uid ${input.agentUid}` };
        }
        if (listed.quarantined.length > 0) {
          // A quarantined sibling means the FULL committed union cannot be
          // read, and every registry MUTATION refuses a partially-valid
          // baseline by design (re-rendering a partial union could DROP the
          // quarantined uid's live block rules from the anchor -- fail-open).
          // So instead of re-arming, VERIFY this uid's rules are live
          // AS-ARMED: live means there is nothing to re-arm for this uid and
          // the release proceeds to gate-verify (which still refuses over
          // the dirty registry until repair); not-live fails LOUD -- never a
          // partial union re-render.
          const live = await probeAnchorLiveness({ agent_uid: entry.agent_uid, gate_port: entry.gate_port });
          if (live.live) return { ok: true };
          return {
            ok: false,
            reason:
              `uid ${input.agentUid}'s pf anchor rules are not live (${live.reasons.join("; ")}) and a ` +
              `quarantined registry entry (#${listed.quarantined.map((q) => q.index).join(", #")}) blocks a ` +
              "safe union re-arm (a partial re-render could drop the quarantined uid's block rules); " +
              `repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
          };
        }
        // Re-assert the committed union (idempotent add/update re-renders +
        // re-loads + re-verifies per-uid liveness through the locked registry).
        await registry.addOrUpdate(entry);
        return { ok: true };
      } catch (err) {
        return { ok: false, reason: (err as Error).message };
      }
    },
    async verifyGate(): Promise<
      { ok: true; observed: CommittedGenerationIdentity } | { ok: false; reasons: string[] }
    > {
      const reasons: string[] = [];
      // ONE registry snapshot for the whole verify (fix-round-2 LOW-7),
      // quarantine-aware (fix-round-3 MED-3): a malformed sibling entry is
      // loud + this uid's verify proceeds; the quarantine forces `dirty`,
      // which the check below turns into an honest parked reason.
      const listed = await listQuarantineAware("gate-verify");
      const { dirty } = listed;
      const entry = listed.entries.find((e) => e.agent_uid === input.agentUid) ?? null;
      const committed = await readCommittedFrom(listed);
      if (committed === null || entry === null) {
        return { ok: false, reasons: ["no committed generation (registry empty/dirty/staging in flight)"] };
      }
      // Gate runtime + owner.
      let runtime: EgressGateRuntimeState;
      try {
        const path = egressGateRuntimeStatePath(input.agentUid);
        runtime = parseEgressGateRuntimeState(await readEgressGateRuntimeStateText(input.agentUid, input.gateUid), path);
      } catch (err) {
        return { ok: false, reasons: [`gate runtime state unreadable: ${(err as Error).message}`] };
      }
      const match = evaluateGenerationMatch({
        committedGenerationId: committed.generation_id,
        committedPort: entry.gate_port,
        pfPassPort: entry.tombstone === true ? undefined : entry.gate_port,
        manifestPort: runtime.gate_port,
        manifestGenerationId: runtime.generation_id,
      });
      if (!match.serve) reasons.push(...match.reasons);
      if (dirty) reasons.push("registry is dirty (needs repair)");
      const owner = await verifyLoopbackTcpPortOwner({
        port: entry.gate_port,
        expectedPid: runtime.pid,
        expectedUid: input.gateUid,
        expectedPidStart: runtime.pid_start,
      });
      if (!owner.ok) {
        reasons.push(`gate port ${entry.gate_port} listener is not the gate daemon (${owner.reason})`);
      }
      // Fresh oracle probe: the pf union must be LIVE right now (and this
      // publishes/refreshes the signed token the gate verifies per-CONNECT).
      try {
        const token = await input.oracle.refresh({
          agentUid: input.agentUid,
          gatePort: entry.gate_port,
          generationId: committed.generation_id,
        });
        if (token === null) reasons.push("pf anchor liveness probe reported NOT live");
      } catch (err) {
        reasons.push(`oracle refresh failed: ${(err as Error).message}`);
      }
      if (reasons.length > 0) return { ok: false, reasons };
      return { ok: true, observed: committed };
    },
    async commitGeneration(): Promise<CommittedGenerationIdentity> {
      // Install path: G5 already committed by the coordinator strictly before
      // this sequence; boot path: the committed generation persisted. Either
      // way the commit this release binds to is the REGISTRY's committed
      // generation, resolved through the S5-2 resolver (staging/dirty aware).
      const committed = await readCommitted();
      if (committed === null) {
        throw new Error(`no committed generation for uid ${input.agentUid}; refusing to release`);
      }
      // Credential surrogacy (design 3.4.1, release-commit row): VERIFY, never
      // allocate. If a binding table exists for this uid, its header must name
      // the generation being committed; a throw here is mapped to a loud park
      // by the barrier. This runs as root over the file the agent cannot read,
      // so it is independent of the wrapper's own check over the agent-readable
      // placeholder file.
      await verifySurrogateBindingsGenerationForCommit({
        agentUid: input.agentUid,
        generationId: committed.generation_id,
      });
      return committed;
    },
    async writeReleasedPlist(committed): Promise<void> {
      await writePlist(committed.generation_id, committed.gate_port);
    },
    async restoreParkedPlist(): Promise<void> {
      await writePlist(0);
    },
    async readWrapperRefusalRecord() {
      const recordPath = releaseRefusalRecordPath(input.harnessLogDir);
      try {
        return {
          status: "present" as const,
          record: parseReleaseWrapperRefusalRecord(await readFileCustody(recordPath, { encoding: "utf8", uid: input.agentUid, maxBytes: HARNESS_REFUSAL_MAX_BYTES })),
        };
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code === "ENOENT") return { status: "absent" as const };
        return {
          status: "unreadable" as const,
          reason: `could not read wrapper refusal record ${recordPath}: ${(err as Error).message}`,
        };
      }
    },
    async harnessStatus(): Promise<HarnessDaemonStatus> {
      const status = await agentHarnessDaemonStatus(harnessOps);
      if (!status.known || !status.running) return status;
      const stable = await agentHarnessDaemonStableRunning(harnessOps);
      return { ...status, running: stable };
    },
  };
}

/**
 * Build the install-time {@link ExclusiveEgressArmOps} (the object
 * `runProvisionFlow`'s exclusive stage consumes). Provisions the gate service
 * account on first use inside `bringUpGeneration` (fail-closed: no account,
 * no generation).
 */
export function createInstallExclusiveEgressOps(input: ExclusiveEgressWiringInput): ExclusiveEgressArmOps {
  let state: BringUpState | null = null;
  let oracle: GateLivenessOracle | null = null;
  // FIX F-HARNESSENV: the install/repair paths RELEASE and RE-RENDER the
  // harness plist, so an unresolved launch is a contract violation here (only
  // the S5-7 unprotect path, which REMOVES the plist, tolerates it). Fail
  // closed at the point of use, naming the condition.
  const requireLaunch = (what: string): HarnessLaunchSpec => {
    if (input.harnessLaunch === undefined) {
      throw new Error(
        `${what} requires a resolved harness launch (argv + environment) for uid ${input.agentUid}, ` +
          "but the re-homed harness runtime could not be resolved; refusing to render a harness plist " +
          "without the environment the interpreter needs.",
      );
    }
    return input.harnessLaunch;
  };

  async function ensureState(): Promise<{ state: BringUpState; oracle: GateLivenessOracle }> {
    if (state !== null && oracle !== null) return { state, oracle };
    const account = await planAndCreateGateAccount(
      {
        agentId: input.agentId,
        agentUid: input.agentUid,
        excludeUids: input.excludeUids,
        ceiling: input.gateAccountCeiling,
        homeDirectory: input.gateHomeDirectory,
      },
      input.accountOps,
    );
    input.print(`Observed gate account ${account.accountName}: ${account.observed}.`);
    await input.audit("exclusive_egress_gate_account_observed", {
      agent_id: input.agentId,
      agent_uid: input.agentUid,
      gate_account: account.accountName,
      gate_uid: account.uid,
      observed: account.observed,
    });
    await ensureGateAccountHomeLayout({
      agentUid: input.agentUid,
      gateAccount: account.accountName,
      gateUid: account.uid,
      gateHomeDirectory: input.gateHomeDirectory,
    });
    const keys = await ensureSupervisorOracleKeys();
    state = { gateUid: account.uid, gateAccountName: account.accountName };
    oracle = createProductionOracle(keys.privateKey, account.uid);
    return { state, oracle };
  }

  return {
    async bringUpGeneration(): Promise<ExclusiveGenerationIdentity> {
      if (state?.publicationRefused) throw new Error(`Publication was refused at ${input.fortressPath}; resolve the reported write refusal and retry in a new invocation`);
      const { state: s, oracle: o } = await ensureState();
      return productionBringUp(input, s, o);
    },
    async runReleaseSequence(committed): Promise<ReleaseBarrierOutcome> {
      let barrierOps: ReleaseBarrierOps;
      if (input.internals?.barrierOps !== undefined) {
        barrierOps = input.internals.barrierOps;
      } else {
        const { state: s, oracle: o } = await ensureState();
        barrierOps = createProductionReleaseBarrierOps({
          agentUid: committed.agent_uid,
          agentAccount: input.agentAccount,
          harnessLaunch: requireLaunch("the exclusive-egress release sequence"),
          fortressPath: input.fortressPath,
          harnessLogDir: input.harnessLogDir,
          gateUid: s.gateUid,
          oracle: o,
          rearm: "install-noop",
          print: input.print,
        });
      }
      // Fix-round-4 P1: bind the release to the generation THIS RUN brought
      // up, exactly like the boot path's fix-round-3 MED-4 guard. The barrier
      // ops' `commitGeneration` re-reads the registry and would bind to
      // whatever generation is CURRENT -- under a concurrent repair/install
      // for the same uid, run A would release run B's generation with A's
      // stale context (gate uid, oracle, argv) while A's caller audits and
      // reports A's generation id. A mismatch THROWS, which the barrier maps
      // to a loud fail-closed park at commit-generation (agent stays parked).
      const guardedOps: ReleaseBarrierOps = {
        ...barrierOps,
        commitGeneration: async (): Promise<CommittedGenerationIdentity> => {
          const observed = await barrierOps.commitGeneration();
          if (observed.generation_id !== committed.generation_id || observed.gate_port !== committed.gate_port) {
            throw new Error(
              `registry changed during release for uid ${input.agentUid}: this run brought up committed ` +
                `generation ${committed.generation_id} on gate port ${committed.gate_port} but the registry now ` +
                `commits generation ${observed.generation_id} on gate port ${observed.gate_port} ` +
                "(a concurrent install/repair advanced it); refusing to " +
                "release a generation this run did not bring up; the agent stays parked fail-closed " +
                "-- re-run the repair",
            );
          }
          return observed;
        },
      };
      return runReleaseBarrierSequence(
        {
          agentUid: input.agentUid,
          harnessLabel: AGENT_HARNESS_DAEMON_LABEL,
          harnessArgv: requireLaunch("the exclusive-egress release sequence").programArguments,
        },
        guardedOps,
      );
    },
    async restoreCoarseComposition(reason): Promise<void> {
      if (state?.publicationRefused) throw new Error(`Publication was refused at ${input.fortressPath}; no policy reload is permitted in this invocation`);
      await restoreCoarseCompositionProduction(input, reason);
    },
    async startHarnessCoarse(): Promise<void> {
      // The degrade path re-renders the PLAIN (RunAtLoad/KeepAlive) plist and
      // brings the harness up through the shipped coarse install path
      // (bootstrap + stable-pid verify), after re-enabling the job the park
      // disabled.
      //
      // FIX F-HARNESSENV: this rendered the plain plist from the bare argv with
      // NO environment, so the very restore that is supposed to put the agent
      // back the way it was produced a plist the agent could not start under
      // ("coarse harness start failed" in the drill). It now goes through
      // `planCoarseHarnessDaemonInstall`, which derives argv AND environment
      // from the one launch spec.
      const harnessOps = realHarnessOps();
      const plan = planCoarseHarnessDaemonInstall({
        agentAccount: input.agentAccount,
        harnessLaunch: requireLaunch("the degraded coarse harness restore"),
        fortressPath: input.fortressPath,
        logDir: input.harnessLogDir,
      });
      await setAgentHarnessJobDisabled(harnessOps, false);
      await installAgentHarnessDaemon(plan, harnessOps);
    },
    async assessHarnessParked() {
      // THE chokepoint (fix-round 4). Pid-strict: `assessHarnessParked`
      // disqualifies a park on ANY pid, so a crash-looping survivor reads as
      // ALIVE, not as parked.
      //
      // FIX-ROUND 5 (the gate's LOW-5, confirmed real): this used to refine
      // `running` with `agentHarnessDaemonStableRunning` -- up to 30 samples
      // at 500ms -- INSIDE `assessHarnessParked`'s own 20-sample settle loop.
      // Over a live harness (the case this probe exists for) that nesting cost
      // roughly 15-25s per abort, held under the provision lock. Removed, not
      // merely bounded. `probeHarnessRunning` keeps the stable-pid bar, which
      // is the right bar for "did it come up?" and the wrong one for "is it
      // gone?".
      //
      // FIX-ROUND 6 (the gate's Finding 3): round 5 justified this removal by
      // claiming it "CANNOT change the verdict", and that argument was WRONG.
      // For a status that is KNOWN and reports RUNNING with NO pid, the old
      // wiring downgraded the running flag and the claim came back `parked`;
      // this one returns `alive`, because `assessHarnessParked` keys on
      // `running || pid !== undefined`. The verdict does change -- in the
      // FAIL-CLOSED direction, which is why the removal stands. The honest
      // statement is "it can only move a claim AWAY from parked", not "it
      // cannot move a claim". Reachability was checked separately: the two
      // sites that branch on `claim.state` both use their own unmodified
      // probes, so no decision reads this one.
      const harnessOps = realHarnessOps();
      return assessHarnessParked({
        probe: {
          harnessStatus: (): Promise<HarnessDaemonStatus> => agentHarnessDaemonStatus(harnessOps),
        },
      });
    },
    audit: input.audit,
    print: input.print,
  };
}

/**
 * DEGRADE-LOUD manifest restore (the S5-4 coarse-only path): stop the gate
 * DAEMON first (fix-round M5: a live gate must never keep serving over
 * surfaces this function is about to tear down, and a failed stop THROWS
 * loudly rather than being swallowed), then remove the exclusive marker +
 * gate policy, republish the endpoint rules agent-scoped, verify the coarse
 * composition residue-free + emit the REQUIRED
 * `exclusive_routing_coarse_fallback` audit, tear the remaining gate
 * surfaces down (registry entry, credential, oracle token), reload. Throws
 * on failure (the caller keeps the agent parked, loudly).
 */
export async function restoreCoarseCompositionProduction(
  input: ExclusiveEgressWiringInput,
  reason: string,
  /** TEST SEAM: launchctl/rm recorders (production always uses the real ops). */
  deps?: {
    runLaunchctl?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
    removeFile?: (path: string) => Promise<void>;
  },
): Promise<void> {
  const launchctl = deps?.runLaunchctl ?? runLaunchctl;
  const removeFile = deps?.removeFile ?? (async (path: string): Promise<void> => removeWallPath(path, input.fortressPath, true));
  // 0. GATE DAEMON DOWN FIRST (fix-round M5). A "no such process"/not-found
  // bootout is success (nothing was running); any OTHER failure throws --
  // tearing down the credential/registry/config under a still-serving gate
  // would leave a live-but-unaccounted-for daemon, and swallowing that was
  // the exact reviewed defect. The caller keeps the agent parked, loudly.
  const bootout = await launchctl(["bootout", `system/${egressGateDaemonLabel(input.agentUid)}`]);
  if (bootout.code !== 0 && !launchctlBootoutWasNotLoaded(bootout)) {
    throw new Error(
      `coarse restore: could not stop the egress-gate daemon (launchctl bootout exited ${bootout.code}: ` +
        `${bootout.stderr.trim()}); refusing to tear down the gate surfaces under a possibly-live gate`,
    );
  }
  // 0b. The PRIVILEGED peer-resolver daemon down too (2026-07-24 S5-3 fix):
  // it holds no gate-serving surface itself, but leaving a root process live
  // for an agent whose gate just stopped is unaccounted-for privilege, the
  // same M5 reasoning as step 0. A not-loaded bootout is success.
  const resolverBootout = await launchctl(["bootout", `system/${peerResolverDaemonLabel(input.agentUid)}`]);
  if (resolverBootout.code !== 0 && !launchctlBootoutWasNotLoaded(resolverBootout)) {
    throw new Error(
      `coarse restore: could not stop the peer-resolver daemon (launchctl bootout exited ${resolverBootout.code}: ` +
        `${resolverBootout.stderr.trim()}); refusing to tear down the gate surfaces under a possibly-live root resolver`,
    );
  }
  // 0c. The SURROGATE HELPER down too (credential surrogacy, design 3.4.1):
  // it is a root process holding credential VALUES in memory for an agent
  // whose gate just stopped, which is the sharpest case of the step 0b
  // reasoning, not a softer one. A failure other than not-loaded THROWS. Its
  // plist and artifacts come off at step 3, after the surfaces above.
  const surrogateBootout = await launchctl(["bootout", `system/${surrogateHelperDaemonLabel(input.agentUid)}`]);
  if (surrogateBootout.code !== 0 && !launchctlBootoutWasNotLoaded(surrogateBootout)) {
    throw new Error(
      `coarse restore: could not stop the surrogate helper daemon (launchctl bootout exited ` +
        `${surrogateBootout.code}: ${surrogateBootout.stderr.trim()}); refusing to tear down the gate ` +
        "surfaces under a root process that may still be holding credential values",
    );
  }
  // 1. Marker + gate policy OFF next: from the next compose the daemon is in
  // plain coarse mode (gate-scoped rules briefly compose coarse -- the agent
  // has no direct allows in that window, which is the safe direction).
  await removeFile(exclusiveRoutingMarkerPath(input.fortressPath));
  await removeFile(join(input.fortressPath, "policy", "egress", EXCLUSIVE_EGRESS_GATE_FILENAME));
  // 2. Registry entry off (un-confine the agent's loopback from the dead gate
  // port; flush only fires when the last uid leaves) + token/credential off.
  const registry = createProductionAnchorRegistry();
  const { entries } = await registry.list();
  if (entries.some((e) => e.agent_uid === input.agentUid)) {
    await registry.remove(input.agentUid);
  }
  const keys = await ensureSupervisorOracleKeys();
  const gateAccountName = deriveGateAccountName(input.agentId);
  // Best-effort uid resolution for teardown surfaces that need the gate uid;
  // a missing account means nothing to tear down on those surfaces.
  let gateUid: number | undefined;
  try {
    const found = await input.accountOps.lookupAccountUid(gateAccountName);
    gateUid = found ?? undefined;
  } catch {
    gateUid = undefined;
  }
  if (gateUid !== undefined) {
    const oracle = createProductionOracle(keys.privateKey, gateUid);
    await oracle.invalidate(input.agentUid);
    await createFsGateCredentialAuthority({ gateUid }).revoke(input.agentUid);
  }
  // 3. Plist + config copies + the per-uid runtime dir off (daemon already
  // stopped in step 0), including the peer-resolver plist (daemon already
  // stopped in step 0b).
  await removeFile(egressGateDaemonPlistPath(input.agentUid));
  await removeFile(peerResolverDaemonPlistPath(input.agentUid));
  await removeFile(egressGatePolicyConfigPath(input.agentUid));
  await removeFile(egressGateRulesConfigPath(input.agentUid));
  await removeFile(egressGateRuntimeUidDirPath(input.agentUid));
  // The surrogate helper plist and all three artifacts (helper already stopped
  // in step 0c). Leaving the agent-readable placeholder file behind would let
  // a degraded agent start with env names pointing at placeholders no helper
  // will ever resolve; leaving the bindings file behind would let the next
  // boot supervisor bootstrap a helper for a policy no longer in force.
  {
    const surrogatePaths = surrogateArtifactPaths(input.agentUid);
    await removeFile(surrogatePaths.plist);
    await removeFile(surrogatePaths.bindings);
    await removeFile(surrogatePaths.destinations);
    await removeFile(surrogatePaths.placeholders);
  }
  // 4. Republish the endpoint rules AGENT-scoped (coarse) + reload.
  const published = await input.publishProvisionedRules({ mode: "coarse" });
  if (!published.ok) {
    throw new Error(`coarse republish failed: ${published.error}`);
  }
  // 5. Verify + AUDIT through the S5-4 coarse-only composition (residue check
  // + the REQUIRED exclusive_routing_coarse_fallback audit record). The
  // compose here is a verification pass over the read-back rules -- the
  // daemon's own signed compose is the enforced one; both consume the same
  // persisted rule files.
  const { readEgressRulesFromDisk } = await import("../castle-wall/provision/egress.js");
  const { collectSystemResolvers } = await import("../castle-wall/runtime/system-resolvers.js");
  const rules = await readEgressRulesFromDisk(input.fortressPath);
  await composeExclusiveRoutingRules({
    base: {
      operatorRules: rules,
      resolvers: await collectSystemResolvers(),
      createdAt: new Date().toISOString(),
    },
    routing: {
      mode: "coarse-only",
      agent_uid: input.agentUid,
      reason,
      audit: async (record) => {
        await input.audit(record.operation, {
          reason: record.reason,
          agent_uid: record.agent_uid,
          coarse_provisioned_rule_ids: record.coarse_provisioned_rule_ids,
        });
      },
    },
  });
}

/**
 * FIX F-COARSE-AFTER-EXCLUSIVE (honesty half): OBSERVE the host's current
 * per-agent egress confinement -- the committed S5-1 registry set plus the
 * fortress's exclusive-routing marker. This is the production probe behind
 * `ProvisionFlowOps.observeAgentConfinement`, and it exists so a refused
 * provisioning run can describe the HOST rather than its own control flow.
 *
 * NEVER THROWS, and NEVER reports "nothing" for a host it could not read: an
 * unreadable registry or an unreadable/malformed marker returns
 * `{ known: false, reason }`, because collapsing "could not look" into
 * "nothing is armed" is exactly the defect this fix exists to close.
 *
 * SCOPE, stated: this observes the per-uid EGRESS GATE layer (pf anchor
 * registry + routing marker). It deliberately makes no claim about the macOS
 * content-filter layer, which has its own status verb -- so the sentence it
 * feeds says "no per-agent egress confinement was observed", never "the wall
 * is off".
 */
export async function observeAgentConfinementProduction(
  fortressPath: string,
  deps?: {
    registry?: Pick<PfAnchorRegistry, "list">;
    loadMarker?: (fortressPath: string) => Promise<{ agent_uid: number } | null>;
  },
): Promise<
  | { known: true; confinedUids: number[]; exclusiveRoutingMarkerPresent: boolean }
  | { known: false; reason: string }
> {
  const registry = deps?.registry ?? createProductionAnchorRegistry();
  const loadMarker = deps?.loadMarker ?? loadExclusiveRoutingMarker;
  let confinedUids: number[];
  try {
    const { entries } = await registry.list();
    confinedUids = entries.filter((e) => e.tombstone !== true).map((e) => e.agent_uid);
  } catch (err) {
    return { known: false, reason: `the egress-gate registry could not be read: ${(err as Error).message}` };
  }
  let exclusiveRoutingMarkerPresent: boolean;
  try {
    exclusiveRoutingMarkerPresent = (await loadMarker(fortressPath)) !== null;
  } catch (err) {
    // A PRESENT-but-malformed marker throws by design (the daemon must never
    // guess a routing mode). Unknown, not absent.
    return {
      known: false,
      reason: `the fortress exclusive-routing marker could not be read: ${(err as Error).message}`,
    };
  }
  return { known: true, confinedUids, exclusiveRoutingMarkerPresent };
}

/**
 * D8 self-heal (2026-07-22): remove an ORPHANED exclusive-routing marker a
 * hard-interrupted prior arm left on disk, so the next run's coarse
 * publish+reload does not wedge on the composition invariant (see the op
 * doc-comment on `ProvisionFlowOps.reconcileExclusiveRoutingResidue`, the
 * mode-independent pre-mutation gate that is this function's ONE caller).
 *
 * The removal is the EXACT pair {@link restoreCoarseCompositionProduction}
 * uses (marker + gate policy file), so the on-disk effect of a self-heal is
 * byte-identical to a clean coarse restore's marker teardown -- there is no
 * second, divergent removal path to keep in sync.
 *
 * LIVENESS is judged CONSERVATIVELY (invariant 2, fail toward confinement).
 * The marker is removed ONLY when EVERY guard shows no live confinement:
 *
 *   0. The marker's declared `agent_uid` equals the ARM TARGET (`input.agentUid`).
 *      A marker for a different uid is judged against the wrong subject (another
 *      uid may be live), so a mismatch KEEPS it fail-closed -- no cross-uid
 *      reconcile.
 *   1. The S5-1 registry is CLEAN for this uid: not `dirty`, no quarantined
 *      entries, and no committed/mid-bring-up entry for the uid. A `dirty` or
 *      quarantined registry is an uncertain S5-1 state (a generation staged but
 *      not committed forces `dirty`), and a generation the coordinator armed at
 *      G3 (present in `entries`) reads as potentially-live -- either KEEPS the
 *      marker (the repair verb, not this preflight, recovers such state).
 *   2. No gate daemon serving the recorded port. A present runtime-state file
 *      that does not owner-verify is UNCERTAIN (KEEP); and even with the runtime
 *      state ABSENT, a surviving gate-daemon PLIST is UNCERTAIN (launchd could
 *      restart the gate -- a partial teardown TOCTOU), so "no gate serving"
 *      requires NO runtime state AND NO plist.
 *
 * Any uncertainty (cross-uid marker, UNKNOWN subject uid, dirty/quarantined
 * registry, unreadable/unparseable runtime state, a surviving plist, an owner
 * check that cannot confirm) KEEPS the marker. A malformed MARKER throws (the
 * load contract): the caller must abort rather than arm over an unreadable
 * mode. Idempotent: a second run finds the marker gone and is a no-op.
 *
 * FIX F-COARSE-AFTER-EXCLUSIVE (class half, 2026-07-26): `input.agentUid` is
 * now `number | undefined`, because this reconcile is called from the
 * MODE-INDEPENDENT, PRE-MUTATION residue gate in `runProvisionFlow` -- a
 * point at which a fresh-provision run has not resolved (or created) an agent
 * uid at all. `undefined` is the honest "no subject to scope this marker to",
 * and it takes the SAME fail-closed branch as a cross-uid mismatch (guard 0):
 * KEEP, with a reason the caller turns into a refusal. It is never treated as
 * a wildcard match.
 *
 * FIX F1 (adversarial review, 2026-07-26): `input.intent` splits the JUDGEMENT
 * from the irreversible REMOVAL. `"observe"` reads every dimension and reports
 * `orphaned` WITHOUT touching the fortress; `"clear"` re-reads them all and
 * removes only if they still prove orphaned. The gate calls `"observe"` before
 * the operator confirm (so a doomed run is refused before anyone is asked) and
 * `"clear"` only after the confirm has said yes -- this file's own rule at the
 * confirm ("a step that cannot be undone runs only after every step that can
 * still say no has said yes"). `"clear"` deliberately RE-PROBES rather than
 * trusting the observation: the confirm prompt is operator think-time, and
 * removing a marker whose confinement came live in that window would be a
 * de-confinement.
 */
export async function reconcileStaleExclusiveRoutingProduction(
  input: Pick<ExclusiveEgressWiringInput, "fortressPath" | "audit" | "print"> & {
    /**
     * The uid this run has resolved as the agent's run-as identity, or
     * `undefined` when none is resolved yet. Only a marker declaring THIS uid
     * is ever judged orphaned; see guard 0.
     */
    agentUid: number | undefined;
    /**
     * `"observe"` = judge only, never write. `"clear"` = judge and remove a
     * provably-orphaned marker. Both run the SAME guards; they differ only in
     * whether the orphaned verdict is acted on.
     */
    intent: "observe" | "clear";
  },
  /** TEST SEAMS: registry/marker/runtime/owner/plist/rm recorders (production uses the real ops). */
  deps?: {
    loadMarker?: (fortressPath: string) => Promise<ExclusiveRoutingMarker | null>;
    listRegistry?: () => Promise<{
      entries: { agent_uid: number }[];
      dirty: boolean;
      quarantined: { index: number; reason: string }[];
    }>;
    readRuntimeState?: (agentUid: number) => Promise<string>;
    verifyPortOwner?: typeof verifyLoopbackTcpPortOwner;
    /** True when the gate daemon plist for the uid exists (fail-closed to true on an ambiguous stat). */
    plistExists?: (agentUid: number) => Promise<boolean>;
    removeFile?: (path: string) => Promise<void>;
  },
): Promise<ExclusiveRoutingResidue> {
  const loadMarker = deps?.loadMarker ?? loadExclusiveRoutingMarker;
  const listRegistry =
    deps?.listRegistry ??
    (async (): Promise<{
      entries: { agent_uid: number }[];
      dirty: boolean;
      quarantined: { index: number; reason: string }[];
    }> => createProductionAnchorRegistry().listQuarantined());
  const readRuntimeState =
    deps?.readRuntimeState ??
    (async (uid: number): Promise<string> => readEgressGateRuntimeStateText(uid));
  const verifyPortOwner = deps?.verifyPortOwner ?? verifyLoopbackTcpPortOwner;
  const plistExists = deps?.plistExists ?? defaultGateDaemonPlistExists;
  const removeFile = deps?.removeFile ?? (async (path: string): Promise<void> => removeWallPath(path, input.fortressPath));

  // A malformed marker THROWS here (loadExclusiveRoutingMarker's fail-closed
  // contract); we deliberately do NOT catch it -- arming over an unreadable
  // routing mode is exactly what the marker exists to prevent.
  const marker = await loadMarker(input.fortressPath);
  if (marker === null) {
    // Absent === coarse mode; nothing to reconcile (also the idempotent path).
    return { kind: "clear" };
  }

  // Guard 0 (BLOCKER, fail-closed): scope every liveness judgement to THIS arm.
  // A marker declaring a different uid must not be judged orphaned against the
  // wrong subject while that other uid may be live. An UNKNOWN subject
  // (`undefined`, the pre-mutation gate on a run that has not resolved a uid)
  // takes the same branch: no subject means no scoped judgement, and a
  // wildcard would be exactly the cross-uid reconcile this guard forbids.
  if (input.agentUid === undefined) {
    return {
      kind: "kept-unknown-subject",
      markerAgentUid: marker.agent_uid,
      reason:
        `a marker for agent uid ${marker.agent_uid} is present, but this run has not resolved an ` +
        "agent uid to scope it against; refusing to reconcile a marker for an unknown subject " +
        "(fail toward confinement)",
    };
  }
  if (marker.agent_uid !== input.agentUid) {
    return {
      kind: "kept-uncertain",
      reason:
        `marker declares agent uid ${marker.agent_uid} != arm target ${input.agentUid}; ` +
        "refusing to reconcile a cross-uid marker (fail toward confinement)",
    };
  }

  // Dimension 1 (primary, per the root-cause): an uncertain S5-1 state (dirty
  // or quarantined) OR any registry entry for the uid -- committed or a G3
  // generation not yet committed at G5 -- means confinement may be live. KEEP.
  const registry = await listRegistry();
  if (registry.dirty || registry.quarantined.length > 0) {
    return {
      kind: "kept-uncertain",
      reason:
        `the S5-1 anchor registry is in an uncertain state (dirty=${registry.dirty}, ` +
        `quarantined=${registry.quarantined.length}); keeping the marker fail-closed until repair`,
    };
  }
  const registryEntryPresent = registry.entries.some((e) => e.agent_uid === marker.agent_uid);

  // Dimension 2: a gate daemon serving (or a plist that could restart one) keeps
  // the marker too; only a positively-absent gate is "not serving". "yes" is an
  // owner-verified LIVE listener; "uncertain" is exactly what its name says.
  //
  // FIX G7 (re-gate, 2026-07-26): the registry check used to RETURN `kept-live`
  // before this probe ever ran. But a registry entry is a RECORD, and by its own
  // reason string it covers a "mid-bring-up" generation -- i.e. possibly the
  // interrupted arm this whole gate is about. `kept-live`'s operator sentence
  // offers "nothing needs doing", which is the wrong advice for a wedged host.
  // So the ONLY thing that earns `kept-live` now is the owner-verified live
  // listener, which is an OBSERVATION; the registry entry is probed alongside it
  // and, without a live listener, reports as the uncertainty it is. The healthy
  // armed host still gets `kept-live` (it has both), so nothing was lost.
  const gate = await probeRecordedGateServing(marker, { readRuntimeState, verifyPortOwner, plistExists });
  if (gate.serving === "yes") {
    return {
      kind: "kept-live",
      reason:
        `gate liveness for uid ${marker.agent_uid} is yes (${gate.detail})` +
        (registryEntryPresent ? `, and the S5-1 anchor registry has an entry for that uid` : "") +
        "; keeping the marker",
    };
  }
  if (registryEntryPresent) {
    return {
      kind: "kept-uncertain",
      reason:
        `the S5-1 anchor registry still has an entry for uid ${marker.agent_uid} (committed or ` +
        `mid-bring-up) and no live gate listener was verified (${gate.detail}); the marker may ` +
        "reflect live confinement or an interrupted arm, keeping it (repair, not reconcile, " +
        "recovers a mid-bring-up generation)",
    };
  }
  if (gate.serving !== "no") {
    return {
      kind: "kept-uncertain",
      reason: `gate liveness for uid ${marker.agent_uid} is ${gate.serving} (${gate.detail}); keeping the marker`,
    };
  }

  // PROVABLY ORPHANED: no registry entry AND no serving gate.
  const detail =
    `no S5-1 registry entry and no serving gate for uid ${marker.agent_uid} (${gate.detail}); ` +
    "an interrupted prior arm left this exclusive-routing marker orphaned";
  if (input.intent === "observe") {
    // FIX F1: judgement only. The caller has not yet passed every step that can
    // still say no, so nothing on the fortress is touched -- not the files, not
    // the audit log, not even the operator narration.
    return { kind: "orphaned", detail };
  }

  // Remove the marker + gate policy with the EXACT pair
  // restoreCoarseCompositionProduction uses, audit LOUD (invariant 3).
  //
  // FIX G5 (re-gate, 2026-07-26): the audit is written BEFORE the first removal
  // and each removal is TRACKED. The pre-fix order was remove, remove, audit,
  // so a marker removal that succeeded followed by a gate-policy removal that
  // threw (EPERM/EROFS/EIO, an immutable flag, a read-only remount mid-run)
  // left BOTH no audit record (invariant 3 broken) and a caller rendering "no
  // Castle Wall change was made by this run" over a fortress that had just been
  // put back on coarse composition. The throw is now a verdict that carries
  // what was in fact removed.
  await input.audit(EXCLUSIVE_ROUTING_STALE_MARKER_RECONCILED_AUDIT_OP, {
    agent_uid: marker.agent_uid,
    marker_agent_uid: marker.agent_uid,
    marker_gate_uid: marker.gate_uid,
    reason: `${detail} -- removing the marker + gate policy so the arm can proceed`,
  });
  const removal = await removeExclusiveRoutingResiduePair(input.fortressPath, removeFile);
  if (!removal.ok) return { kind: "removal-failed", detail: removal.detail, removed: removal.removed };
  input.print(
    `Reconciled a stale exclusive-routing marker for uid ${marker.agent_uid} (no live confinement present).`,
  );
  return { kind: "reconciled", detail };
}

/**
 * Remove the exclusive-routing marker + gate policy pair, TRACKING what was
 * actually deleted so a part-way failure can be reported as what it is rather
 * than propagating a throw over which a caller renders "nothing changed"
 * (FIX G5, re-gate 2026-07-26). The pair and its order match
 * `restoreCoarseCompositionProduction`.
 */
async function removeExclusiveRoutingResiduePair(
  fortressPath: string,
  removeFile: (path: string) => Promise<void>,
): Promise<{ ok: true; removed: string[] } | { ok: false; detail: string; removed: string[] }> {
  const pair: readonly (readonly [string, string])[] = [
    ["the exclusive-routing marker", exclusiveRoutingMarkerPath(fortressPath)],
    ["the exclusive-egress gate policy file", join(fortressPath, "policy", "egress", EXCLUSIVE_EGRESS_GATE_FILENAME)],
  ];
  const removed: string[] = [];
  for (const [label, path] of pair) {
    try {
      await removeFile(path);
    } catch (err) {
      return {
        ok: false,
        detail: `removing ${label} (${path}) failed: ${(err as Error).message}`,
        removed,
      };
    }
    removed.push(`${label} (${path})`);
  }
  return { ok: true, removed };
}

/** What {@link clearExclusiveRoutingResidueWithoutAccount} found and did. */
export type ExclusiveRoutingResidueTeardown =
  /** No marker on disk: there is genuinely nothing to tear down. */
  | { kind: "no-residue" }
  /** Leftover exclusive-routing state was removed. */
  | { kind: "cleared"; detail: string }
  /** A marker is present but is NOT residue (confinement for its uid looks live). Nothing changed. */
  | { kind: "refused"; reason: string }
  /**
   * FIX G5 (re-gate, 2026-07-26): the teardown ran and FAILED PART WAY.
   * `removed` names what it did delete. Distinct from `refused`, whose whole
   * operator sentence is built on "nothing was changed".
   */
  | { kind: "partial"; reason: string; removed: string[] };

/**
 * FIX F3 (adversarial review, 2026-07-26): clear leftover exclusive-routing
 * state on a fortress whose DEDICATED AGENT ACCOUNT NO LONGER EXISTS.
 *
 * THE DEFECT THIS CLOSES. `--unprotect-egress-gate` and `--repair-egress-gate`
 * both resolve their subject with `lookupAccountUid("_sanctuary-hermes")`. When
 * a drill teardown, an operator cleanup, or an unprotect that died between
 * parking the harness and removing the marker takes the account away while the
 * fortress keeps its files, BOTH verbs exited 2 without touching anything --
 * and repair pointed at the very provision command the residue gate refuses.
 * That was a closed loop whose only exit was an undocumented manual `rm`. The
 * residue gate's `kept-unknown-subject` refusal names `--unprotect-egress-gate`
 * as the way out, so this function is what makes that sentence TRUE.
 *
 * WHY THIS IS NOT A RELAXATION OF GUARD 0. Guard 0 refuses to judge a marker
 * against the WRONG subject. Here the subject is the marker's OWN declared
 * `agent_uid`, and the judgement is still the full orphan proof: registry clean
 * for that uid, no gate runtime state, no gate daemon plist. A marker whose uid
 * still has a committed registry entry or a serving gate is REFUSED, not
 * removed -- removing it alone would leave the pf anchor armed while the daemon
 * started composing coarse. The provision-flow gate's `undefined`-subject guard
 * is untouched; this is a different caller, with a subject, and an explicit
 * operator teardown request behind it.
 *
 * FIX G1 (re-gate, 2026-07-26): an UNREADABLE marker is NO LONGER removed on an
 * inference. The pre-fix code reasoned "with no account there is nothing running
 * at the uid it names" and deleted the pair, but `loadExclusiveRoutingMarker`
 * returns `null` ONLY on ENOENT and THROWS on every other read failure -- EACCES,
 * EIO, EISDIR, ELOOP, a root-squashed network fortress, a storage path pointing
 * at a half-mounted volume. In every one of those the marker's `agent_uid` is
 * present and VALID; it simply was not read. Deleting it then created exactly the
 * hazard the readable branch names as its reason to refuse: an interrupted arm's
 * pf anchor, S5-1 registry entry and launchd-restartable gate daemon survive
 * while the fortress goes back to coarse composition, and the next arm sails
 * through the residue gate (marker absent -> `clear`) straight over them.
 * "Could not look" must never authorise a destructive action. The uid-free half
 * of the orphan proof costs one read: if the S5-1 anchor registry is provably
 * CLEAN and EMPTY then no per-uid confinement exists for any uid, so whatever
 * uid the unreadable marker names cannot be confined either, and only then is
 * the removal proved rather than guessed.
 */
export async function clearExclusiveRoutingResidueWithoutAccount(
  input: Pick<ExclusiveEgressWiringInput, "fortressPath" | "audit" | "print">,
  /** TEST SEAMS: marker load, the registry probe, the scoped reconcile, and the file remover. */
  deps?: {
    loadMarker?: (fortressPath: string) => Promise<ExclusiveRoutingMarker | null>;
    reconcile?: (agentUid: number) => Promise<ExclusiveRoutingResidue>;
    removeFile?: (path: string) => Promise<void>;
    /** FIX G1: the uid-free half of the orphan proof, used when the marker cannot be read. */
    listRegistry?: () => Promise<{
      entries: { agent_uid: number }[];
      dirty: boolean;
      quarantined: { index: number; reason: string }[];
    }>;
  },
): Promise<ExclusiveRoutingResidueTeardown> {
  const loadMarker = deps?.loadMarker ?? loadExclusiveRoutingMarker;
  const removeFile = deps?.removeFile ?? (async (path: string): Promise<void> => removeWallPath(path, input.fortressPath));
  const listRegistry =
    deps?.listRegistry ??
    (async (): Promise<{
      entries: { agent_uid: number }[];
      dirty: boolean;
      quarantined: { index: number; reason: string }[];
    }> => createProductionAnchorRegistry().listQuarantined());
  const reconcile =
    deps?.reconcile ??
    ((agentUid: number): Promise<ExclusiveRoutingResidue> =>
      reconcileStaleExclusiveRoutingProduction({ ...input, agentUid, intent: "clear" }));

  let marker: ExclusiveRoutingMarker | null;
  try {
    marker = await loadMarker(input.fortressPath);
  } catch (err) {
    return clearUnreadableExclusiveRoutingResidue(input, `${(err as Error).message}`, {
      listRegistry,
      removeFile,
    });
  }
  if (marker === null) return { kind: "no-residue" };

  // FIX G4 (re-gate, 2026-07-26): `loadMarker` was guarded and this call was
  // not, so a malformed anchor registry (`PfAnchorRegistryStateError`), a marker
  // corrupted between the outer load and the inner one, or a non-ENOENT
  // `removeFile` failure escaped this function as an unhandled rejection --
  // `wrap/cli.ts` awaits the exit code with no try/catch. Before this delta the
  // branch was `print(...); return 2;` and could not throw at all.
  let residue: ExclusiveRoutingResidue;
  try {
    residue = await reconcile(marker.agent_uid);
  } catch (err) {
    return {
      kind: "refused",
      reason:
        `the exclusive-egress residue check for uid ${marker.agent_uid} could not complete ` +
        `(${(err as Error).message}), so nothing on this fortress could be proved to be residue`,
    };
  }
  switch (residue.kind) {
    case "reconciled":
      return { kind: "cleared", detail: residue.detail };
    case "clear":
      // Raced: something removed the marker between the load and the reconcile.
      // The postcondition the operator asked for holds either way.
      return { kind: "cleared", detail: "the marker was already gone when the teardown ran" };
    case "kept-live":
    case "kept-uncertain":
    case "kept-unknown-subject":
      return { kind: "refused", reason: residue.reason };
    case "removal-failed":
      // FIX G5: the removal half ran and stopped part way. Say so; do NOT let
      // this render under a "nothing was changed" frame.
      return { kind: "partial", reason: residue.detail, removed: residue.removed };
    case "orphaned":
    case "unreadable":
      // Unreachable with `intent: "clear"` and a marker-derived subject; keep
      // the branch total rather than letting a future kind fall through silently.
      return { kind: "refused", reason: `the residue reconcile returned an unexpected verdict (${residue.kind})` };
  }
}

/**
 * FIX G1: the UNREADABLE-marker half of {@link clearExclusiveRoutingResidueWithoutAccount}.
 * Removal here requires a positive orphan proof; a proof that cannot be
 * established is a REFUSAL, never a removal.
 */
async function clearUnreadableExclusiveRoutingResidue(
  input: Pick<ExclusiveEgressWiringInput, "fortressPath" | "audit" | "print">,
  loadErrorMessage: string,
  deps: {
    listRegistry: () => Promise<{
      entries: { agent_uid: number }[];
      dirty: boolean;
      quarantined: { index: number; reason: string }[];
    }>;
    removeFile: (path: string) => Promise<void>;
  },
): Promise<ExclusiveRoutingResidueTeardown> {
  const detail = `the exclusive-routing marker could not be read (${loadErrorMessage})`;
  let registry: { entries: { agent_uid: number }[]; dirty: boolean; quarantined: { index: number; reason: string }[] };
  try {
    registry = await deps.listRegistry();
  } catch (err) {
    return {
      kind: "refused",
      reason:
        `${detail}, and the S5-1 anchor registry could not be read either ` +
        `(${(err as Error).message}), so nothing here could be proved orphaned. Removing the marker ` +
        "on that basis would be a guess, and a wrong guess de-confines a live agent",
    };
  }
  if (registry.dirty || registry.quarantined.length > 0 || registry.entries.length > 0) {
    return {
      kind: "refused",
      reason:
        `${detail}, so no uid could be read from it -- and the S5-1 anchor registry is NOT provably ` +
        `empty (entries=${registry.entries.length}, dirty=${registry.dirty}, ` +
        `quarantined=${registry.quarantined.length}), so per-uid confinement exists and the ` +
        "unreadable marker may name it. Removing the marker alone would leave the pf anchor and any " +
        "gate daemon armed for that uid while the signing daemon went back to composing coarse",
    };
  }

  const proof =
    "the S5-1 anchor registry is clean, has nothing quarantined, and holds NO entries at all, so no " +
    "per-uid confinement exists for any uid and the marker cannot be naming a live one";
  await input.audit(EXCLUSIVE_ROUTING_STALE_MARKER_RECONCILED_AUDIT_OP, {
    agent_uid: null,
    reason: `${detail}; ${proof}; removing the marker + gate policy as residue`,
  });
  const removal = await removeExclusiveRoutingResiduePair(input.fortressPath, deps.removeFile);
  if (!removal.ok) return { kind: "partial", reason: removal.detail, removed: removal.removed };
  return {
    kind: "cleared",
    detail:
      `${detail}, so no uid could be read from it, but ${proof}. The marker and gate policy files ` +
      "were removed; no registry entry, pf anchor, or gate daemon was touched",
  };
}

/**
 * Does the gate daemon plist for a uid exist? Used to close a partial-teardown
 * TOCTOU: a registry entry can be removed while the gate daemon PLIST survives,
 * and launchd can restart the gate from it. ENOENT === absent; any other stat
 * error is treated as PRESENT (fail-closed: we could not confirm absence).
 */
async function defaultGateDaemonPlistExists(agentUid: number): Promise<boolean> {
  try {
    await lstat(egressGateDaemonPlistPath(agentUid));
    return true;
  } catch (err) {
    // ENOENT === provably absent; ANY other stat error means we could not
    // confirm absence, so fail closed to "present" (KEEP the marker). This is
    // an expression, not a `true` literal, precisely because it is a
    // documented-bound (not observed) claim; the observed claim is the
    // lstat-success branch above (see `arming-wiring.gate-plist-exists`).
    return (err as NodeJS.ErrnoException).code !== "ENOENT";
  }
}

/**
 * Is a gate daemon actually SERVING the port the recorded runtime state names?
 * "yes" = an owner-verified live listener (KEEP the marker); "no" = NO runtime
 * state AND NO surviving gate-daemon plist, i.e. no gate at all (a removal
 * candidate); "uncertain" = a runtime state exists but could not be confirmed
 * live, OR the runtime state is absent but the plist survives (launchd could
 * restart the gate) -- both KEEP, fail toward confinement. The gate uid comes
 * from the MARKER (the runtime state does not carry it), so a listener under a
 * different uid on the recorded port is not this agent's gate serving.
 */
async function probeRecordedGateServing(
  marker: ExclusiveRoutingMarker,
  deps: {
    readRuntimeState: (agentUid: number) => Promise<string>;
    verifyPortOwner: typeof verifyLoopbackTcpPortOwner;
    plistExists: (agentUid: number) => Promise<boolean>;
  },
): Promise<{ serving: "yes" | "no" | "uncertain"; detail: string }> {
  let text: string;
  try {
    text = await deps.readRuntimeState(marker.agent_uid);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code === "ENOENT") {
      // Runtime state absent -- but a surviving plist means launchd can restart
      // the gate (partial teardown TOCTOU), so "no" requires BOTH absent.
      if (await deps.plistExists(marker.agent_uid)) {
        return {
          serving: "uncertain",
          detail: "no gate runtime-state file, but the gate daemon plist is present (launchd could restart the gate)",
        };
      }
      return { serving: "no", detail: "no gate runtime-state file and no gate daemon plist present" };
    }
    return { serving: "uncertain", detail: `gate runtime state unreadable: ${(err as Error).message}` };
  }
  let state: EgressGateRuntimeState;
  try {
    state = parseEgressGateRuntimeState(text, egressGateRuntimeStatePath(marker.agent_uid));
  } catch (err) {
    return { serving: "uncertain", detail: `gate runtime state unparseable: ${(err as Error).message}` };
  }
  if (state.agent_uid !== marker.agent_uid) {
    return {
      serving: "uncertain",
      detail: `runtime state names uid ${state.agent_uid} but the marker names ${marker.agent_uid}`,
    };
  }
  const owner = await deps.verifyPortOwner({
    port: state.gate_port,
    expectedPid: state.pid,
    expectedUid: marker.gate_uid,
    expectedPidStart: state.pid_start,
  });
  if (owner.ok) {
    return {
      serving: "yes",
      detail: `gate daemon pid ${state.pid} owns port ${state.gate_port} under gate uid ${marker.gate_uid}`,
    };
  }
  return {
    serving: "uncertain",
    detail: `recorded gate on port ${state.gate_port} did not owner-verify (${owner.reason})`,
  };
}

/** What the persistent-park helpers need to know about the agent. */
export interface PersistentParkContext {
  agentUid: number;
  agentAccount: string;
  /**
   * FIX F-HARNESSENV: the parked-plist RESTORE and the parked-form COMPARISON
   * both render from this, so it carries the environment with the argv.
   *
   * `undefined` === the harness launch could not be resolved (damaged re-homed
   * runtime). The park then cannot RESTORE a parked plist, so the parked
   * posture is instead "the plist is ABSENT" (absent === unbootable), which is
   * exactly the S5-7 MED-1 fallback. Encoding it here rather than in a
   * separate boolean means the disposition can never disagree with whether a
   * launch actually exists.
   */
  harnessLaunch?: HarnessLaunchSpec;
  fortressPath: string;
  harnessLogDir: string;
}

/** TEST-ONLY dep seams for the persistent-park helpers; production omits. */
export interface PersistentParkDeps {
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  writeFileFn?: (path: string, content: string, mode: number) => Promise<void>;
  removeFileFn?: (path: string) => Promise<void>;
  readFileFn?: (path: string) => Promise<string>;
  sleepMs?: (ms: number) => Promise<void>;
}

/**
 * Check launchd's PERSISTENT override database for the harness job's
 * disabled state (`launchctl print-disabled system`). A `launchctl disable`
 * whose override write silently did not take effect leaves the job
 * bootable at the next boot, so "disabled" must be read back, not assumed
 * (fix-round-2 HIGH-2). Fail-closed: an unreadable override db or an absent
 * / enabled entry is NOT disabled-verified.
 */
export async function verifyHarnessJobDisabled(
  runLaunchctlFn: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }> = runLaunchctl,
): Promise<{ ok: true } | { ok: false; reason: string }> {
  // ONE parser for the override table (fix-round 3, 2026-07-19): this used to
  // carry its own copy of the `print-disabled` regex, and
  // `setAgentHarnessJobDisabled`'s new readback would have been a second one.
  const override = await readAgentHarnessJobDisabledOverride({
    ...realHarnessOps(),
    runLaunchctl: runLaunchctlFn,
  });
  if (!override.known) return { ok: false, reason: override.reason };
  if (override.disabled) return { ok: true };
  return {
    ok: false,
    reason: `launchd's override database does not show ${AGENT_HARNESS_DAEMON_LABEL} disabled (the job can boot at next reboot)`,
  };
}

function describeHarnessStopObservation(settled: HarnessStopSettleResult): string {
  if (settled.samples === 1) {
    return `sampling once with no settle wait (elapsed ${settled.elapsedMs} ms)`;
  }
  return `waiting ${settled.elapsedMs} ms across ${settled.samples} samples`;
}

/**
 * Verify the FULL persistent parked posture for the harness (fix-round-2
 * HIGH-2): (a) the job has no running pid, (b) the job is disabled in
 * launchd's persistent override db, (c) the per-uid hold file is ABSENT,
 * and (d) the on-disk plist is the PARKED barrier form (or absent -- no
 * unit at all is unbootable). A stopped-but-releasable harness (enable
 * override on, released plist + hold file still on disk) fails this check:
 * it can boot at the next reboot. Never throws; every failed check is one
 * enumerated problem.
 */
export async function verifyHarnessParkedPersistent(
  ctx: PersistentParkContext,
  deps: PersistentParkDeps = {},
): Promise<{ ok: true } | { ok: false; problems: string[] }> {
  const launchctlFn = deps.runLaunchctlFn ?? runLaunchctl;
  const readFileFn = deps.readFileFn ?? (async (path: string): Promise<string> => readFile(path, "utf8"));
  const harnessOps: HarnessDaemonOps = {
    ...realHarnessOps(),
    runLaunchctl: launchctlFn,
    ...(deps.sleepMs !== undefined ? { sleepMs: deps.sleepMs } : {}),
  };
  const problems: string[] = [];
  // (a) Not running.
  try {
    const settled = await awaitHarnessStoppedVia(() => agentHarnessDaemonStatus(harnessOps), deps.sleepMs);
    const status = settled.status;
    const observation = describeHarnessStopObservation(settled);
    if (!status.known) {
      problems.push(
        `launchctl did not return a trustworthy harness status (${observation})`,
      );
    } else if (status.running) {
      problems.push(
        `the harness job is still RUNNING after ${observation} (pid ${status.pid ?? "unknown"})`,
      );
    } else if (status.pid !== undefined) {
      problems.push(
        `the harness job still reports pid ${status.pid} after ${observation}`,
      );
    }
  } catch (err) {
    problems.push(`status probe errored: ${(err as Error).message}`);
  }
  // (b) Persistently disabled.
  const disabled = await verifyHarnessJobDisabled(launchctlFn);
  if (!disabled.ok) problems.push(disabled.reason);
  // (c) Hold file absent (stale release material).
  const holdPath = holdFilePathForUid(ctx.agentUid);
  try {
    await readFileFn(holdPath);
    problems.push(`the release hold file ${holdPath} is still present (stale release material)`);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      problems.push(`could not check the release hold file ${holdPath}: ${(err as Error).message}`);
    }
  }
  // (d) Parked plist form (a released plist embeds a real generation id the
  // wrapper would accept; an ABSENT plist is unbootable, which is fine).
  //
  // FIX F-HARNESSENV: with NO resolved launch there is no parked form to
  // compare against -- the pre-fix code compared against a form rendered from
  // a `/usr/bin/false` PLACEHOLDER argv, which could only ever "match" a plist
  // nobody would write. The honest check in that case is the one the MED-1
  // fallback actually establishes: the plist must be ABSENT.
  if (ctx.harnessLaunch === undefined) {
    try {
      await readFileFn(AGENT_HARNESS_DAEMON_PLIST_PATH);
      problems.push(
        `the harness plist ${AGENT_HARNESS_DAEMON_PLIST_PATH} is still present, but the harness launch ` +
          "could not be resolved, so the parked barrier form cannot be rendered or verified; on this " +
          "path the parked posture REQUIRES the plist to be absent (absent === unbootable)",
      );
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
        problems.push(
          `could not check the harness plist ${AGENT_HARNESS_DAEMON_PLIST_PATH}: ${(err as Error).message}`,
        );
      }
    }
    return problems.length === 0 ? { ok: true } : { ok: false, problems };
  }
  const plan = planParkedHarnessInstall({
    agentAccount: ctx.agentAccount,
    agentUid: ctx.agentUid,
    harnessLaunch: ctx.harnessLaunch,
    fortressPath: ctx.fortressPath,
    logDir: ctx.harnessLogDir,
  });
  try {
    const onDisk = await readFileFn(plan.plistPath);
    if (onDisk !== plan.plistContent) {
      problems.push(
        `the harness plist ${plan.plistPath} is not the parked barrier form (possible released-plist residue)`,
      );
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      problems.push(`could not check the harness plist ${plan.plistPath}: ${(err as Error).message}`);
    }
  }
  return problems.length === 0 ? { ok: true } : { ok: false, problems };
}

/**
 * PARK the harness into the FULL persistent parked state (fix-round-2
 * HIGH-2; supersedes the fix-round BLOCKER-3 bootout+disable-only park):
 * bootout (not-running is success) + persistent disable + hold-file removal
 * + parked-plist restore, EACH result captured, then verify the whole
 * posture via {@link verifyHarnessParkedPersistent}. Throws with every
 * failed step enumerated unless the full parked state is verified -- a
 * "parked" claim that leaves stale release material bootable at the next
 * reboot was the exact reviewed defect.
 */
export async function parkHarnessPersistently(
  ctx: PersistentParkContext,
  deps: PersistentParkDeps = {},
): Promise<void> {
  const launchctlFn = deps.runLaunchctlFn ?? runLaunchctl;
  const writeFileFn =
    deps.writeFileFn ?? (async (path: string, content: string, mode: number): Promise<void> => writeFile(path, content, { mode }));
  const removeFileFn = deps.removeFileFn ?? (async (path: string): Promise<void> => rm(path, { force: true }));
  const problems: string[] = [];
  // ORDER: `disable` FIRST, then `bootout` -- identical to
  // `executeParkedHarnessInstall`'s stand-down and for the same reason. The
  // harness plist carries KeepAlive, so booting out an ENABLED job leaves a
  // window in which launchd can restart it underneath us; disabling first
  // closes that window. (Fix-round 2026-07-18: this helper and its unprotect
  // sibling did bootout-then-disable, so the codebase stated two different
  // orders for the same invariant. Neither gate lens proved the window
  // observable here -- both helpers re-verify the full parked posture
  // afterwards -- but one invariant gets one order.)
  const disable = await launchctlFn(["disable", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
  if (disable.code !== 0) {
    problems.push(`launchctl disable exited ${disable.code}: ${disable.stderr.trim()}`);
  }
  const bootout = await launchctlFn(["bootout", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
  if (bootout.code !== 0 && !launchctlBootoutWasNotLoaded(bootout)) {
    problems.push(`launchctl bootout exited ${bootout.code}: ${bootout.stderr.trim()}`);
  }
  try {
    await removeFileFn(holdFilePathForUid(ctx.agentUid));
  } catch (err) {
    problems.push(`hold-file removal failed: ${(err as Error).message}`);
  }
  try {
    if (ctx.harnessLaunch === undefined) {
      // FIX F-HARNESSENV: no resolved launch === no renderable parked form.
      // This helper's contract is RESTORE, so it fails loudly rather than
      // writing a placeholder-argv plist; `parkHarnessForUnprotect` owns the
      // MED-1 removal disposition for exactly this condition.
      throw new Error(
        "the harness launch (argv + environment) could not be resolved, so the parked barrier plist " +
          "cannot be re-rendered; use the plist-removal park (absent === unbootable) instead",
      );
    }
    const plan = planParkedHarnessInstall({
      agentAccount: ctx.agentAccount,
      agentUid: ctx.agentUid,
      harnessLaunch: ctx.harnessLaunch,
      fortressPath: ctx.fortressPath,
      logDir: ctx.harnessLogDir,
    });
    await writeFileFn(plan.plistPath, plan.plistContent, 0o644);
  } catch (err) {
    problems.push(`parked-plist restore failed: ${(err as Error).message}`);
  }
  const verified = await verifyHarnessParkedPersistent(ctx, deps);
  if (!verified.ok) problems.push(...verified.problems);
  if (problems.length > 0) {
    throw new Error(`park not verified: ${problems.join("; ")}`);
  }
}

/**
 * Recover any in-flight (uncommitted) generation for one uid through the
 * production S5-2 coordinator: real registry, real staging store, real
 * owner-check, per-uid O_EXCL lock. Shared by the repair verb and the S5-7
 * unprotect sequence (recover() never allocates or publishes; the manifest
 * publisher throws by construction).
 */
async function productionRecoverGeneration(agentUid: number): Promise<void> {
  const registry = createProductionAnchorRegistry();
  const coordinator = new GenerationCoordinator({
    bind: async () => bindEphemeralGatePort(),
    verifyOwner: async ({ port, pid }) =>
      (await verifyLoopbackTcpPortOwner({ port, expectedPid: pid })).ok,
    registry: {
      armEntry: async (entry) => {
        await registry.addOrUpdate({
          agent_uid: entry.agent_uid,
          gate_port: entry.gate_port,
          fortress_path: entry.fortress_path,
          generation_id: entry.generation_id,
        });
      },
      tombstone: async (uid, fallback) => {
        await registry.tombstone(uid, fallback);
      },
      readEntry: async (uid) => {
        const { entries } = await registry.list();
        return entries.find((e) => e.agent_uid === uid) ?? null;
      },
      // Fix-round-5 P1: the persisted floor covering repair-discarded
      // generations (recover() never allocates, but the adapter stays
      // complete and consistent with the install-path adapter).
      readGenerationFloor: async () => (await registry.list()).generationFloor,
    },
    publishManifest: async () => {
      throw new Error("recover() must never publish a manifest");
    },
    staging: createFsGenerationStagingStore(),
    lock: fsLockOps(),
  });
  await coordinator.recover(agentUid);
}

/**
 * Repair ops (`--repair-egress-gate`): drift guard + verified PERSISTENT
 * harness park (fix-round BLOCKER-3 + fix-round-2 HIGH-2) + recover +
 * bring-up + release.
 */
export function createRepairExclusiveEgressOps(input: ExclusiveEgressWiringInput): {
  diffTransientPfRules(): Promise<{ foreign: string[] }>;
  parkHarness(): Promise<void>;
  verifyParkedPersistent(): Promise<{ ok: true } | { ok: false; problems: string[] }>;
  repairQuarantinedRegistry(): Promise<PfAnchorQuarantineRepairResult>;
  recoverGeneration(): Promise<void>;
  bringUpGeneration(): Promise<ExclusiveGenerationIdentity>;
  runReleaseSequence(committed: ExclusiveGenerationIdentity): Promise<ReleaseBarrierOutcome>;
  restoreCoarseComposition(reason: string): Promise<void>;
  audit(operation: string, details: Record<string, unknown>): Promise<void>;
  print(line: string): void;
} {
  const install = createInstallExclusiveEgressOps(input);
  const parkCtx: PersistentParkContext = {
    agentUid: input.agentUid,
    agentAccount: input.agentAccount,
    ...(input.harnessLaunch !== undefined ? { harnessLaunch: input.harnessLaunch } : {}),
    fortressPath: input.fortressPath,
    harnessLogDir: input.harnessLogDir,
  };
  return {
    async diffTransientPfRules(): Promise<{ foreign: string[] }> {
      const diff = await diffTransientPfRules(createExecFilePfRunner());
      return { foreign: diff.foreign };
    },
    parkHarness: () => parkHarnessPersistently(parkCtx),
    verifyParkedPersistent: () => verifyHarnessParkedPersistent(parkCtx),
    async repairQuarantinedRegistry(): Promise<PfAnchorQuarantineRepairResult> {
      // Fix-round-4 P2: the coded recovery path for a quarantined committed
      // entry. Every OTHER registry mutation in the repair sequence enters
      // through `normalizeState`, which throws on the malformed entry -- so
      // this must run FIRST or the documented repair verb can never rewrite
      // anything (host-wide token denial until manual surgery).
      return createProductionAnchorRegistry().repairQuarantined();
    },
    recoverGeneration: () => productionRecoverGeneration(input.agentUid),
    bringUpGeneration: () => install.bringUpGeneration(),
    runReleaseSequence: (committed) => install.runReleaseSequence(committed),
    // FIX F-COARSE-AFTER-EXCLUSIVE: the SAME audited coarse-only restore the
    // arm path's degrade-loud already used. The repair verb simply never had
    // it, which is why a failed repair stranded the fortress in exclusive
    // routing composition and made the next plain coarse arm refuse.
    restoreCoarseComposition: (reason) => install.restoreCoarseComposition(reason),
    audit: input.audit,
    print: input.print,
  };
}

/**
 * How the S5-7 park disposes of the harness plist. Because step 0 asserts the
 * leaving uid is the SOLE exclusive agent (no sibling behind the host-singleton
 * label), the park always fully tears the label down; only the plist byte-state
 * differs:
 *  - `restore`: rewrite the parked barrier plist (the normal path -- the
 *    harness argv is available, so the parked form is re-rendered on disk).
 *  - `remove`: DELETE the plist (the argv-unavailable fallback, MED-1). An
 *    ABSENT plist is unbootable, which {@link verifyHarnessParkedPersistent}
 *    already accepts, so the unprotect can still complete its teardown when the
 *    re-homed harness runtime tree (the argv source) was damaged or deleted --
 *    instead of wedging permanently while pf rules + the registry entry + the
 *    gate daemon + credentials all persist with no recovery path.
 */
export type UnprotectParkPlistDisposition = "restore" | "remove";

/**
 * Verified persistent park for the S5-7 unprotect sequence. Because the leaving
 * uid is the sole exclusive agent (step 0 invariant), the host-singleton
 * harness label ({@link AGENT_HARNESS_DAEMON_LABEL}) + its plist
 * ({@link AGENT_HARNESS_DAEMON_PLIST_PATH}) belong to it alone, so the full
 * S5-5 verified park applies:
 *  - `restore`: delegate to {@link parkHarnessPersistently} (bootout + disable
 *    + hold-file removal + parked-plist RESTORE, verified) -- the exact,
 *    well-covered S5-5 path, unchanged.
 *  - `remove`: bootout + disable + hold-file removal + parked-plist REMOVAL
 *    (absent === unbootable), then the same {@link verifyHarnessParkedPersistent}
 *    posture (which accepts an absent plist).
 */
async function parkHarnessForUnprotect(
  ctx: PersistentParkContext,
  plistDisposition: UnprotectParkPlistDisposition,
  deps: PersistentParkDeps = {},
): Promise<void> {
  // Normal restore disposition == the exact S5-5 verified park; delegate so
  // that well-covered path is unchanged.
  if (plistDisposition === "restore") {
    await parkHarnessPersistently(ctx, deps);
    return;
  }
  // argv-unavailable fallback (MED-1): full label teardown + REMOVE the plist.
  const launchctlFn = deps.runLaunchctlFn ?? runLaunchctl;
  const removeFileFn = deps.removeFileFn ?? (async (path: string): Promise<void> => rm(path, { force: true }));
  const problems: string[] = [];
  // Same disable-then-bootout order as `parkHarnessPersistently` above; see
  // the ordering note there.
  const disable = await launchctlFn(["disable", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
  if (disable.code !== 0) {
    problems.push(`launchctl disable exited ${disable.code}: ${disable.stderr.trim()}`);
  }
  const bootout = await launchctlFn(["bootout", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
  if (bootout.code !== 0 && !launchctlBootoutWasNotLoaded(bootout)) {
    problems.push(`launchctl bootout exited ${bootout.code}: ${bootout.stderr.trim()}`);
  }
  try {
    await removeFileFn(holdFilePathForUid(ctx.agentUid));
  } catch (err) {
    problems.push(`hold-file removal failed: ${(err as Error).message}`);
  }
  try {
    await removeFileFn(AGENT_HARNESS_DAEMON_PLIST_PATH);
  } catch (err) {
    problems.push(`parked-plist removal failed: ${(err as Error).message}`);
  }
  const verified = await verifyHarnessParkedPersistent(ctx, deps);
  if (!verified.ok) problems.push(...verified.problems);
  if (problems.length > 0) {
    throw new Error(`park not verified: ${problems.join("; ")}`);
  }
}

/** TEST-ONLY dep seams for {@link createUnprotectExclusiveEgressOps}; production omits. */
export interface UnprotectWiringDeps {
  runLaunchctl?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  removeFile?: (path: string) => Promise<void>;
  registry?: PfAnchorRegistry;
  recoverGeneration?: (agentUid: number) => Promise<void>;
  parkDeps?: PersistentParkDeps;
  scrubRules?: () => Promise<{ removedRuleIds: string[]; reloadOk: boolean }>;
  /** Injected provision-lock ops (production: the real O_EXCL {@link fsLockOps}). */
  lockOps?: ProvisionLockOps;
}

/**
 * Production ops for the S5-7 per-agent unprotect sequence
 * (`runEgressGateUnprotect`, `castle-wall/provision/exclusive-unprotect.ts`).
 * Maps each injected op onto the real primitive:
 *
 *  - lock: `withUnprotectLock` -> `withProvisionLock(PROVISION_LOCK_PATH, ...)`,
 *    the SAME O_EXCL lock the arm/repair paths take, held around the WHOLE
 *    sequence (S5-7 fix-round-2 HIGH-1) so a concurrent `protect --exclusive-egress`
 *    cannot commit a sibling between the invariant assertion and the teardown.
 *  - invariant: `assertSoleUserInvariant` reads the committed non-tombstone
 *    registry set (under the lock) and refuses when ANY other committed entry
 *    shares the leaving uid's fortress OR harness. The registry entry does not
 *    record a harness id and v1 provisions a single harness (Hermes), so the
 *    fail-closed reading is that ANY other committed non-tombstone entry is a
 *    shared-fortress/harness sibling -- the ONLY reachable v1 state is exactly
 *    one exclusive agent, and a second exclusive install overwrites the first's
 *    single-uid marker. An unreadable registry THROWS (the sequence refuses).
 *  - park/verify: the full S5-5 verified persistent park (bootout + persistent
 *    disable + hold-file removal + parked-plist restore-or-remove, read back).
 *    Because the invariant proved the leaving uid is the sole exclusive agent,
 *    the host-singleton harness label + plist belong to it alone, so the whole
 *    label is torn down (no sibling branch). See {@link parkHarnessForUnprotect}.
 *  - policy surfaces: every surface goes -- the per-uid gate daemon plist /
 *    config copies / runtime dir AND the fortress exclusive-routing marker +
 *    gate policy file (the leaving uid is the sole user; no retention branch).
 *  - manifest scrub: `scrubProvisionedEgressRules` removes the LEAVING harness's
 *    `provisioned-<harnessId>-*` rules; runs BEFORE the routing-marker removal so
 *    a crash + external reload composes marker-present-no-rules (blocked,
 *    fail-closed) rather than marker-gone-rules-present (agent-scoped, fail-open).
 *  - recover: the shared production S5-2 recovery (staging record resolved
 *    per the crash table; a tombstoned dead generation keeps its id in the
 *    registry entry so the final remove folds it into the persisted floor).
 *  - gate daemon: `launchctl bootout` -- not-found is success, any other
 *    failure THROWS (S5-6 M5: never tear down surfaces under a live gate).
 *  - credential/oracle: DIRECT single-source path removals
 *    ({@link gateCredentialAcceptPath}/{@link gateCredentialTokenPath}/
 *    {@link gateLivenessTokenPath}) -- deliberately NOT through a constructed
 *    authority/oracle, so revocation works even when the gate service
 *    account or oracle keys are already gone (idempotent re-run after a
 *    partial teardown).
 *  - registry: the production S5-1 locked registry `remove()` (union re-render,
 *    per-remaining-tombstone liveness, flush when empty, generation floor folded).
 */
export function createUnprotectExclusiveEgressOps(
  input: ExclusiveEgressWiringInput,
  deps: UnprotectWiringDeps = {},
): EgressGateUnprotectOps {
  const launchctl = deps.runLaunchctl ?? runLaunchctl;
  const removeFile =
    deps.removeFile ?? (async (path: string): Promise<void> => removeWallPath(path, input.fortressPath, true));
  const registry = deps.registry ?? createProductionAnchorRegistry();
  const lockOps = deps.lockOps ?? fsLockOps();
  const parkDeps = deps.parkDeps ?? {};
  // FIX F-HARNESSENV: DERIVED, never a second field that can disagree. The
  // MED-1 fallback exists for exactly one condition -- the harness launch could
  // not be resolved -- so that condition IS the disposition.
  const plistDisposition: UnprotectParkPlistDisposition =
    input.harnessLaunch === undefined ? "remove" : "restore";
  const parkCtx: PersistentParkContext = {
    agentUid: input.agentUid,
    agentAccount: input.agentAccount,
    ...(input.harnessLaunch !== undefined ? { harnessLaunch: input.harnessLaunch } : {}),
    fortressPath: input.fortressPath,
    harnessLogDir: input.harnessLogDir,
  };
  return {
    withUnprotectLock: <T>(fn: () => Promise<T>): Promise<T> =>
      withProvisionLock(PROVISION_LOCK_PATH, lockOps, fn),
    async assertSoleUserInvariant(): Promise<{ ok: true } | { ok: false; conflictingUids: number[] }> {
      // Read the COMMITTED non-tombstone set (an unreadable registry throws ->
      // the sequence refuses fail-closed). Any OTHER committed non-tombstone
      // entry is a shared-fortress/harness sibling this per-agent teardown
      // cannot safely dismantle: the routing marker names ONE uid, the gate
      // policy file is fortress-keyed, and the scrub is harness-keyed, and the
      // registry carries no per-entry harness id (v1 is single-harness). So the
      // fail-closed invariant is exactly "no other committed non-tombstone uid."
      const { entries } = await registry.list();
      const conflictingUids = entries
        .filter((e) => e.agent_uid !== input.agentUid && e.tombstone !== true)
        .map((e) => e.agent_uid);
      return conflictingUids.length === 0 ? { ok: true } : { ok: false, conflictingUids };
    },
    parkHarness: async (): Promise<void> => {
      await parkHarnessForUnprotect(parkCtx, plistDisposition, parkDeps);
    },
    verifyParkedPersistent: async (): Promise<{ ok: true } | { ok: false; problems: string[] }> =>
      verifyHarnessParkedPersistent(parkCtx, parkDeps),
    recoverGeneration: () => (deps.recoverGeneration ?? productionRecoverGeneration)(input.agentUid),
    async bootoutGateDaemon(): Promise<void> {
      // Gate daemon FIRST (unchanged order/error shape -- callers/tests key
      // off this exact failure message), then the PRIVILEGED peer-resolver
      // daemon (2026-07-24 S5-3 fix): leaving a root process live for an
      // agent whose gate just stopped is unaccounted-for privilege, the same
      // M5 reasoning `restoreCoarseCompositionProduction` applies.
      const label = egressGateDaemonLabel(input.agentUid);
      const bootout = await launchctl(["bootout", `system/${label}`]);
      if (bootout.code !== 0 && !launchctlBootoutWasNotLoaded(bootout)) {
        throw new Error(`launchctl bootout ${label} exited ${bootout.code}: ${bootout.stderr.trim()}`);
      }
      const resolverLabel = peerResolverDaemonLabel(input.agentUid);
      const resolverBootout = await launchctl(["bootout", `system/${resolverLabel}`]);
      if (resolverBootout.code !== 0 && !launchctlBootoutWasNotLoaded(resolverBootout)) {
        throw new Error(
          `launchctl bootout ${resolverLabel} exited ${resolverBootout.code}: ${resolverBootout.stderr.trim()}`,
        );
      }
      // Then the SURROGATE HELPER, after the resolver and with the same throw
      // (credential surrogacy, design 3.4.1): a root process still holding
      // credential values for an agent being unprotected is the unaccounted-for
      // privilege this whole ordering exists to prevent.
      const surrogateLabel = surrogateHelperDaemonLabel(input.agentUid);
      const surrogateBootout = await launchctl(["bootout", `system/${surrogateLabel}`]);
      if (surrogateBootout.code !== 0 && !launchctlBootoutWasNotLoaded(surrogateBootout)) {
        throw new Error(
          `launchctl bootout ${surrogateLabel} exited ${surrogateBootout.code}: ${surrogateBootout.stderr.trim()}`,
        );
      }
    },
    async invalidateOracleToken(): Promise<void> {
      await removeFile(gateLivenessTokenPath(input.agentUid));
    },
    async revokeCredential(): Promise<void> {
      await removeFile(gateCredentialAcceptPath(input.agentUid));
      await removeFile(gateCredentialTokenPath(input.agentUid));
      // The agent-readable surrogate placeholder file is a credential surface
      // in the same sense the bearer token is (it is what the release wrapper
      // exports into the harness environment), so it is revoked here rather
      // than with the gate surfaces below.
      await removeFile(gateSurrogatePlaceholderPath(input.agentUid));
    },
    async removeGateSurfaces(): Promise<void> {
      // The leaving uid is the sole exclusive agent (step 0 invariant), so
      // every surface is torn down. PER-UID surfaces (the gate + resolver
      // daemons were already booted out, step 3):
      await removeFile(egressGateDaemonPlistPath(input.agentUid));
      await removeFile(peerResolverDaemonPlistPath(input.agentUid));
      await removeFile(egressGatePolicyConfigPath(input.agentUid));
      await removeFile(egressGateRulesConfigPath(input.agentUid));
      await removeFile(egressGateRuntimeUidDirPath(input.agentUid));
      // The surrogate helper plist and its two root/gate-owned artifacts (the
      // agent-readable placeholder file went with the credential above).
      await removeFile(surrogateHelperDaemonPlistPath(input.agentUid));
      await removeFile(surrogateBindingsPath(input.agentUid));
      await removeFile(surrogateDestinationsPath(input.agentUid));
      // Fortress exclusive-routing marker + gate policy file (single-uid /
      // fortress-keyed; safe to remove because no sibling shares them).
      await removeFile(exclusiveRoutingMarkerPath(input.fortressPath));
      await removeFile(join(input.fortressPath, "policy", "egress", EXCLUSIVE_EGRESS_GATE_FILENAME));
    },
    async scrubProvisionedRules(): Promise<{ removedRuleIds: string[]; reloadOk: boolean }> {
      if (deps.scrubRules !== undefined) return deps.scrubRules();
      const { scrubProvisionedEgressRules } = await import("../castle-wall/provision/egress.js");
      const result = await scrubProvisionedEgressRules({
        fortressPath: input.fortressPath,
        harnessId: input.agentId,
        reloadPolicy: () => input.reloadPolicy(),
      });
      return { removedRuleIds: result.removedRuleIds, reloadOk: result.reloadOk };
    },
    async removeRegistryEntry(): Promise<{ remainingUids: number[]; flushed: boolean; dirty: boolean }> {
      const result = await registry.remove(input.agentUid);
      return {
        remainingUids: result.committed.map((e) => e.agent_uid),
        flushed: result.committed.length === 0,
        dirty: result.dirty,
      };
    },
    audit: input.audit,
    print: input.print,
  };
}

// ---------------------------------------------------------------------------
// Boot supervisor (called by the root Castle Wall policy daemon)
// ---------------------------------------------------------------------------

/** Handle for the boot supervisor's ongoing oracle refresh loop. */
export interface ExclusiveEgressBootSupervisorHandle {
  results: BootReleaseResult[];
  stopOracleLoop(): void;
}

/** Registry entry shape the supervisor consumes (S5-1 + additive S5-2 fields). */
export interface BootRegistryEntry {
  agent_uid: number;
  gate_port: number;
  fortress_path: string;
  generation_id?: number;
  tombstone?: boolean;
}

/**
 * The honest v1-scope park reason for a non-Hermes confined agent (fix-round
 * M6: the prior "marker/account missing" wording misdescribed a deliberate
 * scope bound as a fault). Exported so the CLI resolver and the tests share
 * one string.
 */
export const NON_HERMES_BOOT_PARK_REASON =
  "v1 releases only Hermes; other confined agents stay parked by design.";

/** Discriminated boot-agent resolution (fix-round H1: never a bare null). */
export type BootAgentResolution =
  | {
      kind: "ok";
      agentAccount: string;
      /** FIX F-HARNESSENV: argv + environment as one value; see {@link HarnessLaunchSpec}. */
      harnessLaunch: HarnessLaunchSpec;
      harnessLogDir: string;
      gateAccount: string;
      gateHomeDirectory: string;
      gateUid: number;
    }
  | { kind: "unresolvable"; reason: string };

/**
 * A committed registry entry that failed per-entry validation and was
 * QUARANTINED by the read layer (fix-round-2 MED-6): identified by its
 * position so the operator can find and repair it; its agent's gate keeps
 * denying (fail-closed) while other agents keep refreshing.
 */
export interface QuarantinedBootRegistryEntry {
  index: number;
  reason: string;
}

/** A boot-supervisor registry read: usable entries + quarantined findings. */
export interface BootRegistryListing {
  entries: BootRegistryEntry[];
  quarantined: QuarantinedBootRegistryEntry[];
  /**
   * Registry-level needs-repair bit (fix-round-3 HIGH-2): true on a
   * quarantined entry, a journaled pending set, an explicit dirty marker, or
   * a missing enable token. While dirty, the live pf anchor may DIVERGE from
   * the committed union, and the per-uid liveness probe behind the oracle
   * refresh cannot rule out EXTRA permissive rules -- so the refresh loop
   * WITHHOLDS freshness tokens (the gate denies within one TTL, fail-closed)
   * instead of re-signing liveness nobody can verify.
   */
  dirty: boolean;
}

/**
 * TEST-ONLY seams for {@link startExclusiveEgressBootSupervisor}. Production
 * callers omit this entirely (real registry, launchctl, barrier, oracle).
 * Kept in one bag so the production call sites stay obviously seam-free.
 */
export interface ExclusiveEgressBootSupervisorInternals {
  listRegistryEntries?: () => Promise<BootRegistryListing>;
  ensureKeys?: () => Promise<{ privateKey: KeyObject; publicKey: KeyObject }>;
  runLaunchctlFn?: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  runBarrier?: typeof runReleaseBarrierSequence;
  createBarrierOps?: typeof createProductionReleaseBarrierOps;
  createOracle?: (privateKey: KeyObject, gateUid: number) => Pick<GateLivenessOracle, "refresh">;
  removeLivenessToken?: (agentUid: number) => Promise<void>;
  removeHoldFile?: (agentUid: number) => Promise<void>;
  readRuntimeState?: (agentUid: number) => Promise<string>;
  gateWaitBudgetMs?: number;
  gateWaitIntervalMs?: number;
  /**
   * TEST-ONLY: replaces the reload chokepoint's bootout-settle sleep for both
   * the peer-resolver and gate-daemon boot bootstraps (fix: `bootstrapGateDaemonForBoot` /
   * `bootstrapPeerResolverDaemonForBoot` now route through
   * `reloadLaunchdDaemonForBringUp`, whose settle loop sleeps between
   * `launchctl print` samples). Absent = production's real timer.
   */
  gateReloadSleepMs?: (ms: number) => Promise<void>;
  /**
   * TEST-ONLY: replaces the surrogate helper's bindings-file existence probe,
   * so the boot-path tests can say "this uid has bindings" without a file
   * under a root-owned path. Absent = production's real `stat`.
   */
  surrogateBindingsPresent?: (path: string) => Promise<boolean>;
  loadMarker?: (fortressPath: string) => Promise<{ agent_uid: number; gate_uid: number } | null>;
  ensureRuntimeFs?: (input: { agentUid: number; gateUid: number }) => Promise<void>;
  ensureGateHomeLayout?: (input: {
    agentUid: number;
    gateAccount: string;
    gateUid: number;
    gateHomeDirectory: string;
  }) => Promise<{ logDir: string }>;
  /** TEST-ONLY: bound a hung oracle-refresh attempt faster than production. */
  oracleRefreshTimeoutMs?: number;
  /** TEST-ONLY: scale the whole-pass refresh timeout for multi-uid fleets. */
  oracleRefreshPerUidTimeoutMs?: number;
  /** TEST-ONLY: make the stuck-transition threshold deterministic and fast. */
  oracleRefreshStuckThreshold?: number;
  /** Boot gate-plist self-heal writer (default: atomic root write, 0o644). */
  writeGateDaemonPlist?: (plistPath: string, plistContent: string) => Promise<void>;
}

/**
 * Reassert the parked state for an agent whose release CONTEXT could not be
 * resolved (fix-round H1: the pre-fix code reported a SYNTHETIC "parked"
 * with no ops run at all -- a crash-left enable override or hold file could
 * boot the harness while the log said PARKED). Without the harness argv /
 * account we cannot re-render the parked plist, but the ops we CAN run are
 * sufficient to hold the park: bootout stops any live job, the disable
 * override keeps launchd from bootstrapping it at boot, and removing the
 * hold file makes the exec wrapper refuse even a mistakenly-started job.
 *
 * SHARED-LABEL GUARD (fix-round-2 HIGH-3): the harness LaunchDaemon label
 * ({@link AGENT_HARNESS_DAEMON_LABEL}) is a HOST SINGLETON, so bootout /
 * disable act on whichever uid's harness currently owns it. When ANOTHER
 * registry entry resolved for release, running them here would kill that
 * uid's just-released (or about-to-be-released) harness while the log blames
 * this uid. In that case the caller passes `sharedLabelOpsAllowed: false`:
 * only the strictly PER-UID op (this uid's hold-file removal) runs -- which
 * alone holds this uid's park, because the exec wrapper refuses any start
 * without a matching hold file -- and the skip is reported honestly
 * (`sharedLabelOpsSkipped`, `jobDisabled: false`).
 *
 * Every failure is reported loudly in the returned flags/errors -- never a
 * clean "parked" that nobody verified.
 */
async function reassertParkedWithoutContext(input: {
  agentUid: number;
  runLaunchctlFn: (args: readonly string[]) => Promise<{ code: number; stdout: string; stderr: string }>;
  removeHoldFile: (agentUid: number) => Promise<void>;
  /** False when another uid resolved for release on the shared label (HIGH-3). */
  sharedLabelOpsAllowed: boolean;
}): Promise<{
  holdFileRemoved: boolean;
  jobDisabled: boolean;
  sharedLabelOpsSkipped: boolean;
  cleanupErrors: string[];
}> {
  const errors: string[] = [];
  if (input.sharedLabelOpsAllowed) {
    const bootout = await input.runLaunchctlFn(["bootout", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
    if (bootout.code !== 0 && !launchctlBootoutWasNotLoaded(bootout)) {
      errors.push(`bootout failed: launchctl exited ${bootout.code}: ${bootout.stderr.trim()}`);
    }
  }
  let holdFileRemoved = false;
  try {
    await input.removeHoldFile(input.agentUid);
    holdFileRemoved = true;
  } catch (err) {
    errors.push(`hold-file removal failed: ${(err as Error).message}`);
  }
  let jobDisabled = false;
  if (input.sharedLabelOpsAllowed) {
    const disable = await input.runLaunchctlFn(["disable", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
    if (disable.code === 0) {
      jobDisabled = true;
    } else {
      errors.push(`disable failed: launchctl exited ${disable.code}: ${disable.stderr.trim()}`);
    }
  }
  return {
    holdFileRemoved,
    jobDisabled,
    sharedLabelOpsSkipped: !input.sharedLabelOpsAllowed,
    cleanupErrors: errors,
  };
}

/**
 * The boot daemon's exclusive-egress supervisor: for every fortress with an
 * exclusive-routing marker + registry entry, assert the runtime fs layout,
 * BOOTSTRAP the per-uid gate daemon (fix-round H2: its plist is
 * `RunAtLoad=false`, so the boot path must start it before `verifyGate` can
 * ever pass), then run the S5-5 boot release sequence (re-arm ->
 * gate-verify -> recommit/hold -> enable+bootstrap -> re-park) -- and keep
 * the oracle freshness-token loop running. NEVER throws.
 *
 * THE REFRESH LOOP RE-SCANS THE REGISTRY EVERY TICK (fix-round H3): the
 * install CLI's own oracle refresh dies when the CLI exits, so the
 * PERSISTENT cadence for install-provisioned agents lives HERE, in the
 * always-running root policy daemon. A successful install requires a live
 * policy-daemon reload (fail-closed), so any agent that armed exclusively
 * has this daemon running; its next tick (<= refreshIntervalMs) picks the
 * new registry entry up and keeps the token fresh. HONEST RESIDUAL (stated
 * loudly): the cadence lives in the boot-safe-mode policy daemon's process;
 * if an operator runs a fortress with NO castle-wall policy daemon resident,
 * tokens expire within the TTL and the gate denies everything -- fail-closed
 * non-functional, repairable by starting the daemon; drill-owed.
 *
 * Boot wiring detail: the harness argv + agent account are recovered from the
 * registry entry's fortress + the parked plist contract via the injected
 * resolver, because the boot daemon has no wrap context. An UNRESOLVABLE
 * agent (no marker, non-Hermes, OR a THROWING resolver -- fix-round-2
 * BLOCKER-1) is still parked FOR REAL via
 * {@link reassertParkedWithoutContext} -- never a synthetic unverified
 * "parked" report (fix-round H1).
 *
 * ORDERING (fix-round-2 HIGH-3): ALL entries are resolved BEFORE any side
 * effect, every contextless re-park runs BEFORE any release, and the
 * host-singleton harness label is booted out / disabled by a contextless
 * re-park ONLY when no entry resolved for release -- a stale unresolvable
 * entry must never kill another uid's just-released harness (with the log
 * blaming the wrong uid). A failure BEFORE the re-park/release loop
 * (supervisor oracle keys unavailable) yields the LOUD `park-not-verified`
 * outcome per agent, never a synthetic PARKED.
 */
export async function startExclusiveEgressBootSupervisor(input: {
  /** Resolve per-agent release context from the registry entry. */
  resolveAgent: (entry: { agent_uid: number; fortress_path: string }) => Promise<BootAgentResolution>;
  audit: (operation: string, details: Record<string, unknown>) => Promise<void>;
  print: (line: string) => void;
  /** Oracle refresh cadence (default: half the token TTL). */
  refreshIntervalMs?: number;
  /** TEST-ONLY seams; production omits. */
  internals?: ExclusiveEgressBootSupervisorInternals;
}): Promise<ExclusiveEgressBootSupervisorHandle> {
  const internals = input.internals ?? {};
  const listEntries =
    internals.listRegistryEntries ??
    (async (): Promise<BootRegistryListing> => {
      // Per-entry quarantine (fix-round-2 MED-6): one malformed committed
      // entry must not stop the boot release / oracle refresh for every
      // OTHER agent (a wholesale-throwing read was a mass egress denial
      // within one token TTL). Structural corruption still throws.
      const listed = await createProductionAnchorRegistry().listQuarantined();
      return { entries: listed.entries, quarantined: listed.quarantined, dirty: listed.dirty };
    });
  const launchctlFn = internals.runLaunchctlFn ?? runLaunchctl;
  const runBarrier = internals.runBarrier ?? runReleaseBarrierSequence;
  const createBarrierOps = internals.createBarrierOps ?? createProductionReleaseBarrierOps;
  const createOracle =
    internals.createOracle ??
    ((privateKey: KeyObject, gateUid: number): Pick<GateLivenessOracle, "refresh"> =>
      createProductionOracle(privateKey, gateUid));
  const removeHold =
    internals.removeHoldFile ?? (async (uid: number): Promise<void> => rm(holdFilePathForUid(uid), { force: true }));
  const loadMarker =
    internals.loadMarker ??
    (async (fortressPath: string): Promise<{ agent_uid: number; gate_uid: number } | null> =>
      loadExclusiveRoutingMarker(fortressPath));
  const ensureRuntimeFs = internals.ensureRuntimeFs ?? ensureExclusiveEgressRuntimeFs;
  const ensureGateHomeLayout = internals.ensureGateHomeLayout ?? ensureGateAccountHomeLayout;
  const writeGateDaemonPlist =
    internals.writeGateDaemonPlist ??
    (async (plistPath: string, plistContent: string): Promise<void> =>
      atomicRootWrite(plistPath, plistContent, 0o644));

  let listing: BootRegistryListing;
  try {
    listing = await listEntries();
  } catch (err) {
    // HONESTY (fix-round-2 BLOCKER-1 class): an unreadable registry means NO
    // re-park op ran here; agents remain in their PERSISTED parked posture
    // (hold files + launchd disable overrides survive boots) but nothing was
    // re-verified this boot -- never claim a verified park.
    input.print(
      `[castle-wall] boot: exclusive-egress registry unreadable (${(err as Error).message}); ` +
        "NO boot release or re-park ran; confined agents remain in their persisted parked state, " +
        `which was NOT re-verified this boot. Repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
    );
    return { results: [], stopOracleLoop: () => undefined };
  }
  const entries = listing.entries;
  for (const q of listing.quarantined) {
    input.print(
      `[castle-wall] boot: registry entry #${q.index} is malformed and QUARANTINED (${q.reason}); ` +
        "its agent gets no boot release and its gate denies (fail-closed); repair is owed. " +
        `Other agents proceed. Repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
    );
  }
  // NOTE (fix 2026-07-23): do NOT early-return on an empty registry. The
  // persistent oracle refresh loop below RE-SCANS the registry every tick and
  // is the only thing that keeps a confined agent's short-TTL liveness token
  // fresh; the gate denies every CONNECT the moment that token expires. If the
  // boot daemon starts with an EMPTY registry (a fresh boot with no prior
  // confined agent, or any start after the registry was emptied by an unprotect)
  // and we returned here, NO loop would exist -- so an agent armed LATER (its
  // arm mints exactly ONE token) would never get a refresh, its token would
  // expire within one TTL, and its gate would fail-closed-deny ALL egress,
  // confining the agent into non-functionality until the daemon next restarts
  // with a non-empty registry. Fall through instead: the boot-release phase is a
  // no-op over the empty entry set (runBootExclusiveEgressRelease([]) -> []) and
  // the refresh loop starts and picks up any subsequently-armed agent. Proven by
  // the 2026-07-23 S5 positive-through-gate drill (RESULTS in
  // Review/Sanctuary/drill-evidence-2026-07-23/): daemon kickstarted on an empty
  // registry, then armed -> gate 503 liveness_refused deterministically.

  // PHASE 1 (fix-round-2 HIGH-3): resolve EVERY entry before any side
  // effect, so contextless re-parks can be ordered strictly before any
  // release and the shared-label guard knows whether any uid will release.
  // A THROWING resolver (missing Hermes runtime etc.) routes into the same
  // contextless re-park path as a null resolution (fix-round-2 BLOCKER-1).
  const resolutions = new Map<number, BootAgentResolution>();
  for (const entry of entries) {
    let resolution: BootAgentResolution;
    try {
      resolution = await input.resolveAgent({ agent_uid: entry.agent_uid, fortress_path: entry.fortress_path });
    } catch (err) {
      resolution = {
        kind: "unresolvable",
        reason: `release-context resolver threw: ${(err as Error).message}`,
      };
    }
    resolutions.set(entry.agent_uid, resolution);
  }
  const resolvedUids = entries
    .filter((e) => resolutions.get(e.agent_uid)!.kind === "ok")
    .map((e) => e.agent_uid);

  let keys: { privateKey: KeyObject; publicKey: KeyObject };
  try {
    keys = internals.ensureKeys !== undefined ? await internals.ensureKeys() : await ensureSupervisorOracleKeys();
  } catch (err) {
    // PRE-LOOP failure (fix-round-2 BLOCKER-1): no re-park or release op ran
    // for ANY agent, so the honest outcome is the LOUD `park-not-verified`
    // kind per agent -- never a synthetic PARKED nobody verified.
    const reason =
      `boot supervisor failed before any re-park/release op ran ` +
      `(supervisor oracle keys unavailable: ${(err as Error).message}); the parked state was NOT verified`;
    const results: BootReleaseResult[] = [];
    for (const entry of entries) {
      input.print(
        `[castle-wall] boot: uid ${entry.agent_uid} ${reason}; treat the agent as possibly ` +
          `startable and intervene manually. Repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
      );
      await input.audit("exclusive_egress_boot_release", {
        agent_uid: entry.agent_uid,
        outcome: "park-not-verified",
        reason,
      });
      results.push({ agent_uid: entry.agent_uid, outcome: { kind: "park-not-verified", reason } });
    }
    // HONESTY (2026-07-23 follow-up to the empty-registry fall-through above):
    // with an EMPTY registry the per-entry loop emits nothing, yet the oracle
    // refresh loop ALSO cannot start here (it needs these keys). The
    // fall-through this function now relies on promises that a later-armed agent
    // is picked up by that loop -- a promise BROKEN when the keys are
    // unavailable. Returning a silent no-op would hide it, so say it loudly: an
    // agent armed after this boot would otherwise hit the exact 503
    // liveness_refused the fall-through was meant to prevent, with no signal why.
    if (entries.length === 0) {
      input.print(
        `[castle-wall] boot: supervisor oracle keys unavailable (${(err as Error).message}); ` +
          "the exclusive-egress liveness refresh loop did NOT start. The registry is empty now, so no " +
          "confined agent exists yet, but any agent armed after this boot will NOT get its liveness token refreshed " +
          "and its gate will deny ALL egress within one token TTL. " +
          `Repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
      );
      await input.audit("exclusive_egress_boot_release", {
        outcome: "oracle-loop-not-started",
        reason: `supervisor oracle keys unavailable: ${(err as Error).message}`,
      });
    }
    return { results, stopOracleLoop: () => undefined };
  }
  // Gate-uid cache for the refresh loop (seeded by the boot release, extended
  // by marker reads for agents armed after boot).
  const gateUids = new Map<number, number>();

  // PHASE 2 ORDERING (fix-round-2 HIGH-3): every UNRESOLVABLE entry's
  // contextless re-park runs BEFORE any resolvable entry's release, so a
  // stale entry can never act on the shared harness label after another
  // uid's harness was released on it.
  const orderedAgents = [
    ...entries.filter((e) => resolutions.get(e.agent_uid)!.kind !== "ok"),
    ...entries.filter((e) => resolutions.get(e.agent_uid)!.kind === "ok"),
  ].map((e) => ({ agent_uid: e.agent_uid }));

  const results = await runBootExclusiveEgressRelease(
    orderedAgents,
    {
      releaseAgent: async (agentUid): Promise<ReleaseBarrierOutcome> => {
        const entry = entries.find((e) => e.agent_uid === agentUid)!;
        const resolution = resolutions.get(agentUid)!;
        if (resolution.kind === "unresolvable") {
          // Fix-round H1: park FOR REAL (bootout + hold-file removal +
          // disable) and report the ACTUAL results, never a synthetic parked.
          // Fix-round-2 HIGH-3: the shared-label ops (bootout/disable of the
          // host-singleton harness label) run ONLY when no other uid resolved
          // for release; the per-uid hold-file removal alone holds this uid's
          // park (the exec wrapper refuses without a matching hold file).
          const reassert = await reassertParkedWithoutContext({
            agentUid,
            runLaunchctlFn: launchctlFn,
            removeHoldFile: removeHold,
            sharedLabelOpsAllowed: resolvedUids.length === 0,
          });
          if (reassert.sharedLabelOpsSkipped) {
            input.print(
              `[castle-wall] boot: uid ${agentUid} is unresolvable; its per-uid hold file was removed ` +
                `(the exec wrapper refuses any start without it), but bootout/disable of the shared ` +
                `harness label ${AGENT_HARNESS_DAEMON_LABEL} were SKIPPED because uid(s) ` +
                `${resolvedUids.join(", ")} resolved for release on that same host-singleton label.`,
            );
            // Fix-round-3 HIGH-1: with bootout withheld, NOTHING above stopped
            // a harness already running from stale launchd state -- hold-file
            // removal blocks only the NEXT start (the exec wrapper), never a
            // live process. The verification is the shared chokepoint below;
            // this branch only records that the stronger stop was withheld.
            // The probe runs BEFORE any resolved uid's release (phase-2
            // ordering), so a running job here is stale state by construction,
            // not a fresh release.
          }
          if (reassert.cleanupErrors.length > 0) {
            input.print(
              `[castle-wall] boot: uid ${agentUid} could NOT be fully re-parked while unresolvable ` +
                `(${reassert.cleanupErrors.join("; ")}); treat the agent as possibly startable and intervene manually.`,
            );
          }
          // Fix-round-4: the contextless re-park was the SEVENTH site claiming
          // "parked" from control flow -- it returned a clean parked outcome
          // whenever `reassertParkedWithoutContext` resolved, and its one probe
          // (the shared-label-skipped branch above) was a SINGLE unsettled
          // sample that ignored `pid` when `running` was downgraded. Both are
          // now the shared chokepoint: settled, pid-strict, unknown-fails-
          // closed. A non-parked claim on this path throws, which
          // `runBootExclusiveEgressRelease` maps to the DISTINCT loud
          // `park-not-verified` -- never a PARKED report over a live process.
          const claim = await assessHarnessParked({
            probe: {
              harnessStatus: async () =>
                agentHarnessDaemonStatus({ ...realHarnessOps(), runLaunchctl: launchctlFn }),
            },
          });
          if (claim.state !== "parked") {
            throw new Error(
              `uid ${agentUid} re-park NOT verified for the shared harness job ` +
                `${AGENT_HARNESS_DAEMON_LABEL}: ` +
                (claim.state === "alive" ? claim.observed : claim.unobserved) +
                (reassert.sharedLabelOpsSkipped
                  ? ` while bootout/disable were withheld (uid(s) ${resolvedUids.join(", ")} resolved for ` +
                    "release on that host-singleton label); the hold file was removed so the exec wrapper " +
                    "refuses any NEW start, but a process already running from stale launchd state was NOT " +
                    "stopped"
                  : "; the re-park ops resolved but the job did not settle stopped") +
                "; intervene manually",
            );
          }
          return {
            kind: "parked",
            stage: "reassert-parked",
            reason: resolution.reason,
            holdFileRemoved: reassert.holdFileRemoved,
            jobDisabled: reassert.jobDisabled,
            cleanupErrors: reassert.cleanupErrors,
            parkedClaim: claim,
          };
        }
        const ctx = resolution;
        gateUids.set(agentUid, ctx.gateUid);
        // Re-assert the runtime fs layout (idempotent; heals drift and
        // pre-plan installs). A failure is loud but NOT terminal here: the
        // barrier's verifyGate will produce the honest parked outcome.
        try {
          await ensureRuntimeFs({ agentUid, gateUid: ctx.gateUid });
        } catch (err) {
          input.print(`[castle-wall] boot: uid ${agentUid} runtime-fs assert failed: ${(err as Error).message}`);
        }
        let gateHomeLayoutFailure: string | undefined;
        // Fix-round (second-family re-gate, 2026-07-27): a gate daemon reload
        // that reports "STILL RUNNING after bootout" (a stale process that
        // may still serve the OLD gate generation) is caught below, but the
        // catch used to only LOG it and fall through to `runBarrier` with
        // production `verifyGate` unaware anything failed. If the stale
        // process's runtime state, owner, generation and pf liveness all
        // still look healthy, `verifyGate` can report an ok verdict and the
        // barrier releases -- a fail-OPEN over an unproven launchd state.
        // Mirrors `gateHomeLayoutFailure` immediately below: capture the
        // failure here and fold it into the SAME `verifyGate` override so a
        // gate-daemon-bootstrap failure is a HARD parked outcome, never left
        // for later verification to maybe notice.
        let gateDaemonBootstrapFailure: string | undefined;
        try {
          await ensureGateHomeLayout({
            agentUid,
            gateAccount: ctx.gateAccount,
            gateUid: ctx.gateUid,
            gateHomeDirectory: ctx.gateHomeDirectory,
          });
        } catch (err) {
          const reason = (err as Error).message;
          gateHomeLayoutFailure = reason;
          input.print(
            `[castle-wall] boot: uid ${agentUid} gate account home layout assert failed: ${reason}; ` +
              "the release barrier will refuse release and park fail-closed. " +
              `Repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
          );
          try {
            await input.audit("exclusive_egress_gate_home_layout_failed", {
              agent_uid: agentUid,
              gate_account: ctx.gateAccount,
              gate_uid: ctx.gateUid,
              gate_home_directory: ctx.gateHomeDirectory,
              reason,
              barrier_continues_fail_closed: true,
            });
          } catch (auditErr) {
            input.print(
              `[castle-wall] boot: uid ${agentUid} could not record gate home layout failure audit ` +
                `(${(auditErr as Error).message}); the release barrier will still verify and park fail-closed`,
            );
          }
        }
        // BOOT SELF-HEAL (2026-07-23): re-render + atomically overwrite THIS
        // agent's gate-daemon plist with an ABSOLUTE-interpreter argv BEFORE
        // bootstrapping it. A host armed on a pre-#986 dist wrote a bare
        // `node` / `/usr/bin/env node` argv into this on-disk plist;
        // `bootstrapGateDaemonForBoot` only relaunches the EXISTING plist and
        // builds no argv, so without this the boot daemon relaunches the broken
        // interpreter every reboot (`env: node: No such file or directory`) ->
        // the gate never publishes runtime state -> the barrier parks the agent
        // forever, and the only remedy is a manual `--repair-egress-gate`. At
        // boot `process.execPath` is THIS (absolute) boot daemon's node, so
        // `resolveGateDaemonArgvPrefix()` (no persisted --binary here) yields an
        // absolute prefix, and `renderEgressGateDaemonPlist` throws unless argv[0]
        // is absolute (fail-closed backstop). The interpreter PREFIX is re-derived
        // HERE from the live boot process -- NOT unified with the install prefix
        // by the shared builder (that only unifies the suffix + render); this
        // independent re-derivation is the #986 property: the healed argv[0] is
        // whatever absolute node is CURRENTLY running the boot daemon, so it
        // self-corrects across a node upgrade. UNCONDITIONAL + idempotent:
        // rewriting an already-correct plist is a no-op in effect; rewriting a
        // stale one heals it. (LOW-1, accepted: argv[0]=process.execPath is at
        // PARITY with the install path via the shared builder -- if it is a
        // versioned Homebrew Cellar node path, a later `brew upgrade node` can
        // re-brick it, but fail-CLOSED (parked, never open); the boot daemon's
        // own PATH-robust mitigation is out of scope for this fix.) Never disrupt
        // boot: any failure is LOUD and audited and we STILL run the gate-daemon
        // reload below (the release barrier verifies + parks fail-closed on its
        // own), mirroring the gate-home-layout handling above. Post-#1027
        // composition: the reload below is the bootout->settle->bootstrap->
        // kickstart chokepoint, so the plist healed HERE is what launchd
        // actually loads in the SAME boot -- and if the self-heal failed and
        // the stale argv cannot publish runtime state,
        // `bootstrapGateDaemonForBoot` throws and the barrier parks HARD via
        // `gateDaemonBootstrapFailure`.
        try {
          const { plistPath, plistContent } = buildGateDaemonPlistContent({
            agentUid,
            gateAccount: ctx.gateAccount,
            gateHomeDirectory: ctx.gateHomeDirectory,
            gateDaemonArgvPrefix: resolveGateDaemonArgvPrefix(),
            fortressPath: entry.fortress_path,
          });
          await writeGateDaemonPlist(plistPath, plistContent);
        } catch (err) {
          const reason = (err as Error).message;
          input.print(
            `[castle-wall] boot: uid ${agentUid} gate plist self-heal failed (${reason}); ` +
              "the release barrier will verify and park fail-closed. " +
              `Repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
          );
          try {
            await input.audit("exclusive_egress_gate_plist_self_heal_failed", {
              agent_uid: agentUid,
              gate_account: ctx.gateAccount,
              gate_uid: ctx.gateUid,
              gate_home_directory: ctx.gateHomeDirectory,
              reason,
              barrier_continues_fail_closed: true,
            });
          } catch (auditErr) {
            input.print(
              `[castle-wall] boot: uid ${agentUid} could not record gate plist self-heal failure audit ` +
                `(${(auditErr as Error).message}); the release barrier will still verify and park fail-closed`,
            );
          }
        }
        // 2026-07-24 S5-3 fix: START the PRIVILEGED peer-resolver daemon
        // FIRST (same RunAtLoad=false H2 rationale, one daemon per confined
        // agent, `bootstrapPeerResolverDaemonForBoot`). A bootstrap failure
        // here logs loudly and still lets the gate daemon start below and the
        // barrier verify: a gate with no reachable resolver denies every
        // CONNECT fail-closed (peer_unresolved), the honest degraded outcome,
        // never a crash and never a silent widen.
        try {
          await bootstrapPeerResolverDaemonForBoot({
            agentUid,
            runLaunchctlFn: launchctlFn,
            ...(internals.gateReloadSleepMs !== undefined ? { sleepMs: internals.gateReloadSleepMs } : {}),
          });
        } catch (err) {
          input.print(
            `[castle-wall] boot: uid ${agentUid} peer-resolver daemon bootstrap failed (${(err as Error).message}); ` +
              "the gate will deny CONNECTs fail-closed (peer_unresolved) until this is repaired.",
          );
        }
        // Credential surrogacy (design 3.4.1, boot row): the surrogate helper
        // goes up BETWEEN the resolver and the gate, and only when this uid
        // has a binding table on disk. It starts LOCKED: a reboot is exactly
        // the event that must lose every unlocked value, and the boot path
        // never mints, so the plist argv and the file header still name the
        // registry's committed generation and the helper's own check passes.
        // A bootstrap failure LOGS and CONTINUES, the resolver precedent above:
        // surrogate requests then deny 503 surrogate-helper-unavailable while
        // CONNECT egress is unaffected, which is the honest degraded outcome.
        try {
          await bootstrapSurrogateHelperDaemonForBoot({
            agentUid,
            runLaunchctlFn: launchctlFn,
            ...(internals.gateReloadSleepMs !== undefined ? { sleepMs: internals.gateReloadSleepMs } : {}),
            ...(internals.surrogateBindingsPresent !== undefined
              ? { bindingsPresent: internals.surrogateBindingsPresent }
              : {}),
          });
        } catch (err) {
          input.print(
            `[castle-wall] boot: uid ${agentUid} surrogate helper daemon bootstrap failed ` +
              `(${(err as Error).message}); surrogate requests will deny fail-closed until this is ` +
              "repaired. CONNECT egress is unaffected.",
          );
        }
        // Fix-round H2: START the gate daemon (RunAtLoad=false by contract;
        // nothing else starts it after a reboot), then let the barrier verify
        // it. A bootstrap failure logs loudly and still runs the barrier,
        // which parks the agent through its own fail-closed machinery.
        try {
          const expected =
            entry.tombstone !== true &&
            typeof entry.generation_id === "number" &&
            Number.isInteger(entry.generation_id) &&
            entry.generation_id > 0
              ? { generationId: entry.generation_id, gatePort: entry.gate_port }
              : null;
          // Change 2 (boot-path parity): derive the gate daemon stderr path the
          // same way the install path does, so a boot-time gate-runtime timeout
          // surfaces the daemon's real exit reason. Deriving must never disrupt
          // the boot path (it stays resilient), so an ill-formed account/home
          // just yields no path.
          let bootGateStderrPath: string | undefined;
          try {
            bootGateStderrPath = egressGateDaemonLogPaths({
              agentUid,
              gateAccount: ctx.gateAccount,
              gateHomeDirectory: ctx.gateHomeDirectory,
            }).stderrPath;
          } catch {
            bootGateStderrPath = undefined;
          }
          await bootstrapGateDaemonForBoot({
            agentUid,
            expected,
            runLaunchctlFn: launchctlFn,
            ...(internals.readRuntimeState !== undefined ? { readState: internals.readRuntimeState } : {}),
            ...(internals.gateWaitBudgetMs !== undefined ? { waitBudgetMs: internals.gateWaitBudgetMs } : {}),
            ...(internals.gateWaitIntervalMs !== undefined ? { waitIntervalMs: internals.gateWaitIntervalMs } : {}),
            ...(bootGateStderrPath !== undefined ? { gateDaemonStderrPath: bootGateStderrPath } : {}),
            ...(internals.gateReloadSleepMs !== undefined ? { sleepMs: internals.gateReloadSleepMs } : {}),
          });
        } catch (err) {
          const reason = (err as Error).message;
          gateDaemonBootstrapFailure = reason;
          input.print(
            `[castle-wall] boot: uid ${agentUid} gate daemon bootstrap failed (${reason}); ` +
              "the release barrier will refuse release and park fail-closed. " +
              `Repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE}`,
          );
          try {
            await input.audit("exclusive_egress_gate_daemon_bootstrap_failed", {
              agent_uid: agentUid,
              gate_account: ctx.gateAccount,
              gate_uid: ctx.gateUid,
              reason,
              barrier_continues_fail_closed: true,
            });
          } catch (auditErr) {
            input.print(
              `[castle-wall] boot: uid ${agentUid} could not record gate daemon bootstrap failure audit ` +
                `(${(auditErr as Error).message}); the release barrier will still verify and park fail-closed`,
            );
          }
        }
        const oracle = createOracle(keys.privateKey, ctx.gateUid);
        const barrierOps = createBarrierOps({
          agentUid,
          agentAccount: ctx.agentAccount,
          harnessLaunch: ctx.harnessLaunch,
          fortressPath: entry.fortress_path,
          harnessLogDir: ctx.harnessLogDir,
          gateUid: ctx.gateUid,
          oracle: oracle as GateLivenessOracle,
          rearm: "boot-rearm",
          print: input.print,
        });
        const releaseBarrierOps: ReleaseBarrierOps =
          gateHomeLayoutFailure === undefined && gateDaemonBootstrapFailure === undefined
            ? barrierOps
            : {
                ...barrierOps,
                verifyGate: async () => {
                  const gate = await barrierOps.verifyGate();
                  const forcedReasons: string[] = [];
                  if (gateHomeLayoutFailure !== undefined) {
                    forcedReasons.push(
                      `gate account home layout assertion failed before release: ${gateHomeLayoutFailure}`,
                    );
                  }
                  if (gateDaemonBootstrapFailure !== undefined) {
                    forcedReasons.push(
                      `gate daemon bootstrap/reload failed before release: ${gateDaemonBootstrapFailure} ` +
                        "(unproven launchd state -- refusing to trust a stale gate process even if it " +
                        "otherwise verifies)",
                    );
                  }
                  return {
                    ok: false,
                    reasons: [...forcedReasons, ...(gate.ok ? [] : gate.reasons)],
                  };
                },
              };
        // Fix-round-3 MED-4: the release context (fortressPath, harnessArgv,
        // gateUid) was resolved from THIS registry entry in phase 1. Between
        // that resolution and the barrier's release, a concurrent repair or
        // install for the same uid can commit a NEW generation -- the barrier
        // would then verify the new generation while releasing with the STALE
        // resolved context. Capture the entry's committed generation at
        // resolution time and re-check it at the commit step (immediately
        // before any release surface is written): a mismatch THROWS, which
        // the barrier maps to a loud fail-closed park at commit-generation.
        const resolvedGenerationId = entry.generation_id;
        const resolvedGatePort = entry.gate_port;
        const guardedOps: ReleaseBarrierOps = {
          ...releaseBarrierOps,
          commitGeneration: async (): Promise<CommittedGenerationIdentity> => {
            const committed = await releaseBarrierOps.commitGeneration();
            if (committed.generation_id !== resolvedGenerationId || committed.gate_port !== resolvedGatePort) {
              throw new Error(
                `registry changed during boot release for uid ${agentUid}: resolution captured committed ` +
                  `generation ${resolvedGenerationId ?? "none"} on gate port ${resolvedGatePort} but the registry ` +
                  `now commits generation ${committed.generation_id} on gate port ${committed.gate_port} ` +
                  "(a concurrent install/repair advanced it); the resolved " +
                  "release context may be stale; parking fail-closed -- re-run the boot release or repair",
              );
            }
            return committed;
          },
        };
        return runBarrier(
          { agentUid, harnessLabel: AGENT_HARNESS_DAEMON_LABEL, harnessArgv: ctx.harnessLaunch.programArguments },
          guardedOps,
        );
      },
      audit: input.audit,
      print: input.print,
    },
  );

  // Ongoing oracle refresh (TTL-fresh liveness), fix-round H3: RE-SCAN the
  // registry every tick so agents armed AFTER boot (the install CLI path,
  // whose own refresh dies with the CLI process) are picked up within one
  // interval. A refresh failure removes the token (fail-closed: the gate
  // denies) and is logged; the loop keeps trying (self-healing posture).
  //
  // RE-ENTRANCY GUARD (fix-round-2 MED-5): the tick body is async; on a slow
  // host (hung pfctl, slow disk) overlapping ticks would pile up concurrent
  // registry reads + pfctl probes. A tick is SKIPPED while the previous one
  // is still running; consecutive skips are counted and warned loudly at a
  // threshold (tokens may expire -> gates deny, fail-closed but visible).
  //
  // LOG DISCIPLINE (fix-round-2 MED-6): "registry unreadable" and
  // per-quarantined-entry findings are WARN-ONCE (re-armed on recovery),
  // never a 1-per-second flood that buries the signal.
  //
  // DIRTY REGISTRY WITHHOLDS TOKENS (fix-round-3 HIGH-2): while the registry
  // reads dirty (quarantined entry, pending journal, explicit dirty marker,
  // missing enable token), the anchor may diverge from the committed union
  // in ways the per-uid liveness probe cannot see, so the loop withholds
  // EVERY freshness token (gates deny within one TTL, fail-closed) and
  // warns once per uid until the registry is clean again.
  const interval = input.refreshIntervalMs ?? 1_000;
  const refreshBaseTimeoutMs = internals.oracleRefreshTimeoutMs ?? Math.max(ORACLE_REFRESH_DEFAULT_TIMEOUT_MS, interval * 5);
  const refreshPerUidTimeoutMs = internals.oracleRefreshPerUidTimeoutMs ?? ORACLE_REFRESH_PER_UID_TIMEOUT_MS;
  const refreshStuckThreshold = internals.oracleRefreshStuckThreshold ?? ORACLE_REFRESH_STUCK_THRESHOLD;
  const removeLivenessToken =
    internals.removeLivenessToken ?? (async (uid: number): Promise<void> => rm(gateLivenessTokenPath(uid), { force: true }));
  const warnedUids = new Set<number>();
  const warnedQuarantined = new Set<string>();
  const warnedDirtyUids = new Set<number>();
  const warnedUnusableGenerationUids = new Set<number>();
  let warnedRegistryUnreadable = false;
  let activeRefresh: { id: number; timeout: ReturnType<typeof setTimeout> } | null = null;
  let refreshAttemptId = 0;
  let consecutiveRefreshMisses = 0;
  let refreshStuck = false;
  let knownRefreshUids = new Set<number>(
    entries.filter((entry) => entry.tombstone !== true).map((entry) => entry.agent_uid),
  );

  const currentRefreshTimeoutMs = (): number =>
    refreshBaseTimeoutMs + Math.max(0, knownRefreshUids.size - 1) * refreshPerUidTimeoutMs;
  const rememberRefreshUids = (currentEntries: BootRegistryEntry[]): void => {
    knownRefreshUids = new Set(
      currentEntries.filter((entry) => entry.tombstone !== true).map((entry) => entry.agent_uid),
    );
  };
  const invalidateKnownRefreshTokens = (condition: string): void => {
    for (const uid of knownRefreshUids) {
      void removeLivenessToken(uid).catch((err) => {
        input.print(
          `[castle-wall] oracle refresh: token invalidation failed for uid ${uid} after ${condition}: ` +
            `${(err as Error).message}; any prior token can survive only until its TTL (fail-closed)`,
        );
      });
    }
  };
  const recordRefreshMiss = (condition: string, timeoutMs: number = currentRefreshTimeoutMs()): void => {
    consecutiveRefreshMisses += 1;
    const reason =
      `oracle refresh stuck: ${consecutiveRefreshMisses} consecutive timed-out/skipped tick(s); ` +
      `latest condition: ${condition}; could not observe fresh registry/pf liveness inside ` +
      `${timeoutMs} ms, so no freshness token is being minted (fail-closed)`;
    if (consecutiveRefreshMisses >= refreshStuckThreshold) {
      if (!refreshStuck) {
        refreshStuck = true;
        input.print(`[castle-wall] oracle refresh STUCK: ${reason}`);
      }
      return;
    }
    if (consecutiveRefreshMisses % ORACLE_REFRESH_SKIP_WARN_THRESHOLD === 0) {
      input.print(
        `[castle-wall] oracle refresh: ${condition}; ${consecutiveRefreshMisses} ` +
          "consecutive refresh miss(es) (slow host, unreadable registry, or hung pfctl probe); " +
          "tokens may expire within the TTL and gates then deny (fail-closed)",
      );
    }
  };
  const clearRefreshMisses = (): void => {
    if (refreshStuck) {
      input.print("[castle-wall] oracle refresh: stuck condition cleared; refresh completed within the timeout");
    }
    consecutiveRefreshMisses = 0;
    refreshStuck = false;
  };
  const timer = setInterval(() => {
    if (activeRefresh !== null) {
      recordRefreshMiss("previous refresh still running; skipped this tick");
      return;
    }
    const attemptId = ++refreshAttemptId;
    const attemptTimeoutMs = currentRefreshTimeoutMs();
    const isCurrentAttempt = (): boolean => activeRefresh?.id === attemptId;
    const timeout = setTimeout(() => {
      if (!isCurrentAttempt()) return;
      activeRefresh = null;
      invalidateKnownRefreshTokens(`refresh attempt ${attemptId} timed out`);
      recordRefreshMiss(`refresh attempt timed out after ${attemptTimeoutMs} ms and was abandoned`, attemptTimeoutMs);
    }, attemptTimeoutMs);
    timeout.unref();
    activeRefresh = { id: attemptId, timeout };
    let attemptedObservation = false;
    let completedObservation = false;
    let missedCondition: string | null = null;
    void (async (): Promise<void> => {
      let current: BootRegistryListing;
      try {
        current = await listEntries();
      } catch (err) {
        if (!isCurrentAttempt()) return;
        missedCondition = `registry unreadable (${(err as Error).message})`;
        if (!warnedRegistryUnreadable) {
          warnedRegistryUnreadable = true;
          input.print(
            `[castle-wall] oracle refresh: registry unreadable (${(err as Error).message}); gates deny ` +
              "within one TTL (fail-closed); this warning is suppressed until the registry recovers",
          );
        }
        return;
      }
      if (!isCurrentAttempt()) return;
      rememberRefreshUids(current.entries);
      if (warnedRegistryUnreadable) {
        warnedRegistryUnreadable = false;
        input.print("[castle-wall] oracle refresh: registry readable again; refresh resumed");
      }
      for (const q of current.quarantined) {
        const key = `${q.index}:${q.reason}`;
        if (!warnedQuarantined.has(key)) {
          warnedQuarantined.add(key);
          input.print(
            `[castle-wall] oracle refresh: registry entry #${q.index} is malformed and QUARANTINED ` +
              `(${q.reason}); its agent gets no token refresh and its gate denies (fail-closed); ` +
              "the quarantine marks the registry DIRTY, so every entry's token is withheld until " +
              "repair; repair is owed (warn-once)",
          );
        }
      }
      // Fix-round-3 HIGH-2: while the registry is DIRTY (quarantined entry,
      // journaled pending set, explicit dirty marker, or missing enable
      // token) the live anchor may diverge from the committed union, and the
      // per-uid liveness probe behind oracle.refresh checks only that THIS
      // uid's rules are present -- it cannot rule out EXTRA permissive rules
      // on a dirty anchor. WITHHOLD every token: the previous one expires
      // within one TTL and the gate denies (fail-closed), matching the
      // release barrier, which also refuses to release over a dirty
      // registry. Warn-once per uid; re-armed when the registry is clean.
      if (current.dirty) {
        missedCondition = "registry dirty; withholding tokens until repair";
        for (const entry of current.entries) {
          if (!warnedDirtyUids.has(entry.agent_uid)) {
            warnedDirtyUids.add(entry.agent_uid);
            input.print(
              `[castle-wall] oracle refresh: registry is DIRTY (needs repair), so the freshness token ` +
                `for uid ${entry.agent_uid} is WITHHELD; its gate denies within one TTL (fail-closed: ` +
                "per-uid liveness cannot rule out extra permissive rules on a dirty anchor); " +
                `repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE} (warn-once until the registry is clean)`,
            );
          }
        }
        return;
      }
      if (warnedDirtyUids.size > 0) {
        warnedDirtyUids.clear();
        input.print("[castle-wall] oracle refresh: registry is clean again; token refresh resumed");
      }
      for (const entry of current.entries) {
        if (entry.tombstone === true) continue;
        attemptedObservation = true;
        const generationId = entry.generation_id;
        if (typeof generationId !== "number" || !Number.isInteger(generationId) || generationId <= 0) {
          missedCondition ??= `entry for uid ${entry.agent_uid} has no usable generation_id`;
          if (!warnedUnusableGenerationUids.has(entry.agent_uid)) {
            warnedUnusableGenerationUids.add(entry.agent_uid);
            input.print(
              `[castle-wall] oracle refresh: entry for uid ${entry.agent_uid} has no usable generation_id; ` +
                `its gate denies within one TTL (fail-closed); repair: ${EGRESS_GATE_REPAIR_WITH_STAND_DOWN_ADVICE} ` +
                "(warn-once)",
            );
          }
          continue;
        }
        let gateUid = gateUids.get(entry.agent_uid);
        if (gateUid === undefined) {
          try {
            const marker = await loadMarker(entry.fortress_path);
            if (!isCurrentAttempt()) return;
            if (marker === null || marker.agent_uid !== entry.agent_uid) {
              missedCondition ??= `no exclusive-routing marker resolved a gate uid for uid ${entry.agent_uid}`;
              if (!warnedUids.has(entry.agent_uid)) {
                warnedUids.add(entry.agent_uid);
                input.print(
                  `[castle-wall] oracle refresh: no exclusive-routing marker resolves a gate uid for uid ${entry.agent_uid}; its gate denies within one TTL (fail-closed)`,
                );
              }
              continue;
            }
            gateUid = marker.gate_uid;
            gateUids.set(entry.agent_uid, gateUid);
          } catch (err) {
            if (!isCurrentAttempt()) return;
            missedCondition ??= `marker read failed for uid ${entry.agent_uid} (${(err as Error).message})`;
            if (!warnedUids.has(entry.agent_uid)) {
              warnedUids.add(entry.agent_uid);
              input.print(
                `[castle-wall] oracle refresh: marker read failed for uid ${entry.agent_uid} (${(err as Error).message}); its gate denies within one TTL (fail-closed)`,
              );
            }
            continue;
          }
        }
        try {
          const oracle = createOracle(keys.privateKey, gateUid);
          await oracle.refresh(
            {
              agentUid: entry.agent_uid,
              gatePort: entry.gate_port,
              generationId,
            },
            { shouldApply: () => (isCurrentAttempt() ? true : "skip") },
          );
          if (!isCurrentAttempt()) return;
          completedObservation = true;
        } catch (err) {
          if (!isCurrentAttempt()) return;
          missedCondition ??= `oracle refresh failed for uid ${entry.agent_uid} (${(err as Error).message})`;
          input.print(
            `[castle-wall] oracle refresh failed for uid ${entry.agent_uid}: ${(err as Error).message} (gate denies until it recovers)`,
          );
        }
      }
    })()
      .catch((err) => {
        if (!isCurrentAttempt()) return;
        missedCondition = `unexpected refresh failure (${(err as Error).message})`;
        input.print(
          `[castle-wall] oracle refresh: unexpected refresh failure (${(err as Error).message}); ` +
            "no freshness token was minted for that tick (fail-closed)",
        );
      })
      .finally(() => {
        if (!isCurrentAttempt()) return;
        clearTimeout(timeout);
        activeRefresh = null;
        if (missedCondition === null && (completedObservation || !attemptedObservation)) {
          clearRefreshMisses();
          return;
        }
        recordRefreshMiss(
          missedCondition ?? "refresh completed without any usable liveness observation",
          attemptTimeoutMs,
        );
      });
  }, interval);
  timer.unref();
  return {
    results,
    stopOracleLoop: (): void => {
      clearInterval(timer);
      if (activeRefresh !== null) {
        clearTimeout(activeRefresh.timeout);
        activeRefresh = null;
      }
    },
  };
}

// ---------------------------------------------------------------------------
// S5-P posture producer (retires the "no live producer" disclosure)
// ---------------------------------------------------------------------------

/**
 * Build the exclusive-egress posture PROVIDER the dashboard binds via
 * `setExclusiveEgressPostureProvider`. Reads the REAL surfaces per call:
 * the exclusive-routing marker (fine-grained intent), the S5-1 registry
 * (+dirty), the S5-2 staging store, the gate runtime state, the oracle token
 * (verified against the pinned public key -- the gate's own fail-closed
 * verdict), and the injected coarse-wall-armed probe. FAIL-CLOSED: a read
 * failure THROWS; the dashboard's shared resolver maps a throwing provider to
 * `failedExclusiveEgressStatus` (caps green). Returns null when no
 * fine-grained agent was ever provisioned (marker absent + registry empty).
 */
export function createExclusiveEgressPostureProducer(input: {
  fortressPath: string;
  /** The same coarse-wall evidence surface the caller already trusts. */
  coarseWallArmed: () => Promise<boolean>;
}, deps: {
  registry?: Pick<PfAnchorRegistry, "list">;
} = {}): () => Promise<ExclusiveEgressStatus | null> {
  return async (): Promise<ExclusiveEgressStatus | null> => {
    const marker = await loadExclusiveRoutingMarker(input.fortressPath).catch((err) => {
      // A malformed marker is a fail-closed cap, not a null.
      throw err instanceof Error ? err : new Error(String(err));
    });
    const registry = deps.registry ?? createProductionAnchorRegistry();
    const listed = await registry.list();
    const entries = listed.entries;
    const dirty = listed.dirty;
    if (marker === null && entries.length === 0) {
      return null;
    }
    const staging = createFsGenerationStagingStore();
    const coarseArmed = await input.coarseWallArmed();
    const publicKey: KeyObject | null = await readFile(GATE_ORACLE_PUBLIC_KEY_PATH, "utf8")
      .then((pem) => createPublicKey(pem))
      .catch(() => null);

    const uids = new Set<number>(entries.map((e) => e.agent_uid));
    if (marker !== null) uids.add(marker.agent_uid);
    const agents = [];
    for (const uid of uids) {
      const entry = entries.find((e) => e.agent_uid === uid) ?? null;
      const stagingRecord = await staging.load(uid).catch(() => null);
      const runtimeStatePath = egressGateRuntimeStatePath(uid);
      const runtime: EgressGateRuntimeState | null = await readEgressGateRuntimeStateText(uid)
        .then((text) => parseEgressGateRuntimeState(text, runtimeStatePath))
        .catch(() => null);
      // The oracle token IS the pf-liveness verdict (the gate's own check).
      let pfLiveness: { live: false | true; reasons: string[] } = {
        live: false,
        reasons: ["oracle public key unavailable"],
      };
      if (publicKey !== null) {
        const raw: string | null = await readFile(join(GATE_LIVENESS_DIR, `${uid}.token`), "utf8").catch(
          () => null,
        );
        const committed = resolveCommittedGeneration({
          entry,
          stagingRecordPresent: stagingRecord !== null,
          registryDirty: dirty,
        });
        pfLiveness = verifyLivenessToken({
          raw,
          publicKey,
          binding: {
            agentUid: uid,
            gatePort: entry?.gate_port ?? 0,
            generationId: committed.committedGenerationId ?? 0,
          },
          now: Date.now(),
        });
      }
      // Owner check with the full evidence available to posture: expected
      // gate uid from the marker (the registry entry carries no gate uid) and
      // the runtime state's pid_start token (pid-reuse defense, fix-round:
      // previously stored but never enforced). The verdict's reason feeds the
      // posture reasons for diagnosability (fix-round-2 MED-4).
      const ownerVerdict: PortOwnerVerdict =
        runtime === null
          ? { ok: false, reason: "gate runtime state absent" }
          : await verifyLoopbackTcpPortOwner({
              port: runtime.gate_port,
              expectedPid: runtime.pid,
              ...(marker !== null && marker.agent_uid === uid ? { expectedUid: marker.gate_uid } : {}),
              expectedPidStart: runtime.pid_start,
            });
      agents.push(
        buildExclusiveEgressPosture({
          agent_uid: uid,
          fine_grained_declared: marker !== null && marker.agent_uid === uid ? true : entry !== null,
          coarse_wall_armed: coarseArmed,
          registry_entry: entry,
          staging_record_present: stagingRecord !== null,
          registry_dirty: dirty,
          pf_pass_port: entry !== null && entry.tombstone !== true ? entry.gate_port : undefined,
          manifest: runtime !== null ? { gate_port: runtime.gate_port, generation_id: runtime.generation_id } : null,
          pf_liveness: pfLiveness,
          gate_process: {
            up: runtime !== null,
            port_owner_verified: ownerVerdict.ok,
            reasons:
              runtime === null
                ? ["gate runtime state absent"]
                : ownerVerdict.ok
                  ? []
                  : [ownerVerdict.reason],
          },
        }),
      );
    }
    return summarizeExclusiveEgressStatus(agents);
  };
}

// Re-exported so wiring callers do not need a second import site.
export { failedExclusiveEgressStatus };


async function removeWallPath(path: string, fortressPath: string, recursive = false): Promise<void> {
  const boundary = normalizePath(fortressPath);
  if (normalizePath(path).startsWith(`${boundary}/`)) {
    await operatorChange({ op: "remove", path, base: boundary, recursive, force: true }, filesystemOperator(path));
    return;
  }
  // System teardown is confined to launchd definitions and Sanctuary's system runtime.
  if (!normalizePath(path).startsWith("/Library/LaunchDaemons/") && !normalizePath(path).startsWith("/var/db/sanctuary/")) throw new Error(`System wall removal refused at ${path}: no declared system destination`);
  await rm(path, { force: true, recursive });
}
