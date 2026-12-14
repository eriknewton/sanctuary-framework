/**
 * Automatic and CLI-driven macOS Castle Wall liveness canary + watch observer
 * provisioning (`sudo sanctuary castle-wall install-canary` / `uninstall-canary`,
 * and invoked automatically under `PROVISION_LOCK_PATH` when `sudo sanctuary protect`
 * arms a dedicated macOS agent account).
 *
 * Security & CR-1806B custody invariants:
 * - Root never reads back a staged plist from operator-writable storage before
 *   installing `/Library/LaunchDaemons/ai.sanctuaryprotocol.castle-wall.canary.plist`.
 *   Instead, root validates the account name + bidirectional UID mapping, renders
 *   the deterministic plist bytes in memory via `generateCanaryPlist`, writes
 *   `CANARY_INSTALLED_PLIST_PATH` directly under `systemOwned: true` (`0o644`,
 *   `0:0` via `prepareTemp`), and verifies `0:0:644` ownership/mode before
 *   bootstrapping launchd.
 * - All operator-owned files (`<fortress>/liveness/`, `config.json`, staged
 *   `canary.plist`, and `<operatorHome>/Library/LaunchAgents/<observer>.plist`)
 *   are created exclusively through `operatorChange` and `writeFileCustody`
 *   bound to the non-root operator identity (`SUDO_UID`/`SUDO_GID`).
 */
import { isAbsolute, join } from "node:path";
import type { Writable } from "node:stream";
import {
  CANARY_LABEL,
  CONFIG_RECORD_FILE,
  LIVENESS_DIRECTORY,
  LIVENESS_SCHEMA_VERSION,
  OBSERVER_LABEL,
} from "../castle-wall/liveness/constants.js";
import {
  CANARY_INSTALLED_PLIST_PATH,
  CANARY_STAGED_PLIST_NAME,
  canaryAccountNameValid,
  generateCanaryPlist,
  generateWatchAgentPlist,
  systemJobNotFound,
  watchAgentLaunchAgentWellFormed,
} from "../castle-wall/liveness/launchd-plists.js";
import { parseConfigRecord } from "../castle-wall/liveness/schema.js";
import {
  normalizeFortressCustody,
  resolveSudoIdentityDecision,
  type NormalizeFortressCustodyInput,
  type NormalizeFortressCustodyOutcome,
} from "../castle-wall/provision/fortress-custody.js";
import { resolveStoragePath } from "../paths.js";
import { writeFileCustody } from "../storage/custody-fs.js";
import { operatorChange, type OperatorIdentity } from "../storage/operator-fs.js";
import { readOperatorFile } from "../storage/operator-read.js";
import { consumeFlagValue } from "./argv.js";
import { defaultExecFile, deriveOperatorHome, type ExecFileResult } from "./castle-wall-boot.js";
import { LAUNCHCTL_PRINT_SERVICE_NOT_FOUND_STATUS } from "./castle-wall-full-agent.js";
import { resolveStableRuntime, type StableRuntimeResult } from "./stable-runtime-path.js";

const DEFAULT_LAUNCHD_LEEWAY_S = 5;
const SAFE_NAME_RE = /^[a-zA-Z0-9._-]+$/;

export type CanaryExecFn = (cmd: string, args: string[]) => ExecFileResult | Promise<ExecFileResult>;

export interface ProvisionMacosWallCanaryInput {
  fortressPath: string;
  operator: OperatorIdentity & { home?: string };
  agentUid: number;
  accountName?: string;
  execPath?: string;
  cliPath?: string;
  installedCanaryPlistPath?: string;
  expectedSystemParentUid?: number;
  stableRuntime?: (opts: { execPath: string; cliPath: string; operatorUid: number }) => StableRuntimeResult;
  execCommand?: CanaryExecFn;
  print?: (line: string) => void;
}

export interface ProvisionMacosWallCanaryResult {
  canaryInstalled: boolean;
  observerPlistWritten: boolean;
  observerBootstrapped: boolean;
  accountName: string;
}

async function resolveBidirectionalAgentAccount(
  agentUid: number,
  providedName: string | undefined,
  execCommand: CanaryExecFn,
): Promise<string> {
  if (!Number.isInteger(agentUid) || agentUid <= 0) {
    throw new Error(`invalid agent uid (${String(agentUid)}); agent_uid must be a positive non-root integer`);
  }
  const byUid = await execCommand("/usr/bin/id", ["-un", String(agentUid)]);
  const resolvedName = byUid.code === 0 ? byUid.stdout.trim() : "";
  const candidate = providedName ?? resolvedName;
  if (!canaryAccountNameValid(candidate)) {
    throw new Error(`agent account name for uid ${agentUid} is missing or invalid`);
  }
  if (resolvedName !== candidate) {
    throw new Error(`agent account mismatch for uid ${agentUid}: expected "${candidate}", resolved "${resolvedName}"`);
  }
  const byName = await execCommand("/usr/bin/id", ["-u", candidate]);
  if (byName.code !== 0 || byName.stdout.trim() !== String(agentUid)) {
    throw new Error(`reverse uid lookup for "${candidate}" did not match uid ${agentUid}`);
  }
  return candidate;
}

async function resolveOperatorHomeFromIdentity(
  operatorUid: number,
  sudoUser: string | undefined,
  execCommand: CanaryExecFn,
): Promise<string | undefined> {
  let candidateUser = sudoUser && SAFE_NAME_RE.test(sudoUser) ? sudoUser : undefined;
  if (!candidateUser && Number.isInteger(operatorUid) && operatorUid > 0) {
    const res = await execCommand("/usr/bin/id", ["-un", String(operatorUid)]);
    const name = res.code === 0 ? res.stdout.trim() : "";
    if (SAFE_NAME_RE.test(name)) candidateUser = name;
  }
  if (!candidateUser) return undefined;
  const dscl = await execCommand("dscl", [".", "-read", `/Users/${candidateUser}`, "NFSHomeDirectory"]);
  if (dscl.code !== 0) return deriveOperatorHome(candidateUser, (c, a) => defaultExecFile(c, a)) ?? undefined;
  const match = /NFSHomeDirectory:\s*(\S+)/.exec(dscl.stdout);
  return match?.[1];
}

async function readExistingConfigObject(
  configPath: string,
  operator: OperatorIdentity,
): Promise<Record<string, unknown>> {
  let raw: string;
  try {
    raw = await readOperatorFile(configPath, "utf8", operator);
  } catch (error) {
    if ((error as NodeJS.ErrnoException)?.code === "ENOENT") return {};
    throw new Error(
      `could not read existing liveness config.json (${error instanceof Error ? error.message : String(error)})`,
      { cause: error },
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new Error("existing liveness config.json contains invalid JSON; refusing to overwrite", { cause: error });
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("existing liveness config.json is not a JSON object; refusing to overwrite");
  }
  return { ...(parsed as Record<string, unknown>) };
}

export async function provisionMacosWallCanary(
  input: ProvisionMacosWallCanaryInput,
): Promise<ProvisionMacosWallCanaryResult> {
  const { fortressPath, operator, agentUid } = input;
  const execCommand = input.execCommand ?? defaultExecFile;
  if (!isAbsolute(fortressPath)) throw new Error("fortressPath must be an absolute path");
  if (!Number.isInteger(operator.uid) || operator.uid <= 0) {
    throw new Error("operator uid must be a non-root positive integer");
  }
  if (agentUid === operator.uid) {
    throw new Error("agent_uid and operator uid must differ for canary enforcement");
  }
  const operatorHome = operator.home;
  if (!operatorHome || !isAbsolute(operatorHome)) {
    throw new Error("operator home directory is required and must be an absolute path to install the watch observer");
  }

  // Preflight stable runtime and observer plist BEFORE installing or starting the root canary LaunchDaemon,
  // so an unresolvable runtime never leaves a loaded canary producing drops with no observer.
  const runtime = (input.stableRuntime ?? resolveStableRuntime)({
    execPath: input.execPath ?? process.execPath,
    cliPath: input.cliPath ?? process.argv[1] ?? "",
    operatorUid: operator.uid,
  });
  if (!runtime.ok) {
    throw new Error(`observer runtime preflight refused: ${runtime.reason}`);
  }
  const watchPlist = generateWatchAgentPlist([
    runtime.node,
    runtime.cli,
    "castle-wall",
    "run-watch",
    "--fortress",
    fortressPath,
    "--launch-agent",
  ]);
  if (!watchAgentLaunchAgentWellFormed(watchPlist)) {
    throw new Error("generated observer LaunchAgent plist failed validation");
  }

  const accountName = await resolveBidirectionalAgentAccount(agentUid, input.accountName, execCommand);
  const owner: OperatorIdentity = { uid: operator.uid, gid: operator.gid };
  const livenessDir = join(fortressPath, LIVENESS_DIRECTORY);
  await operatorChange({ op: "mkdir", path: livenessDir, base: fortressPath, mode: 0o700 }, owner);

  const configPath = join(livenessDir, CONFIG_RECORD_FILE);
  const prior = await readExistingConfigObject(configPath, owner);
  const priorCommissioning =
    prior.commissioning !== null && typeof prior.commissioning === "object" && !Array.isArray(prior.commissioning)
      ? (prior.commissioning as Record<string, unknown>)
      : {};
  const nextConfig: Record<string, unknown> = {
    ...prior,
    schema_version: LIVENESS_SCHEMA_VERSION,
    record: "config",
    agent_uid: agentUid,
    launchd_leeway_s:
      typeof prior.launchd_leeway_s === "number" && Number.isInteger(prior.launchd_leeway_s) && prior.launchd_leeway_s >= 0
        ? prior.launchd_leeway_s
        : DEFAULT_LAUNCHD_LEEWAY_S,
    commissioning: {
      ...priorCommissioning,
      wall: true,
    },
  };
  const checked = parseConfigRecord(nextConfig);
  if (!checked.ok || checked.wallInvalid.length > 0) {
    throw new Error(`liveness config.json failed schema validation (${checked.ok ? checked.wallInvalid.join(", ") : checked.failures.join(", ")})`);
  }

  const canaryPlist = generateCanaryPlist(accountName);
  await writeFileCustody(join(livenessDir, CANARY_STAGED_PLIST_NAME), canaryPlist, {
    owner,
    ownerBase: fortressPath,
    fortressBase: fortressPath,
    mode: 0o600,
    createParent: false,
  });

  const installedPlistPath = input.installedCanaryPlistPath ?? CANARY_INSTALLED_PLIST_PATH;
  const expectedSystemUid = input.expectedSystemParentUid ?? 0;
  await writeFileCustody(installedPlistPath, canaryPlist, {
    systemOwned: true,
    mode: 0o644,
    createParent: false,
    parent: { uid: expectedSystemUid, mode: { rejectGroupOrOtherWrite: true } },
    prepareTemp: async (tempPath) => {
      if (expectedSystemUid === 0) {
        const chowned = await execCommand("/usr/sbin/chown", ["0:0", tempPath]);
        if (chowned.code !== 0) {
          throw new Error(`chown 0:0 failed on canary staging file: ${chowned.stderr.trim()}`);
        }
      }
    },
  });

  if (expectedSystemUid === 0) {
    const statRes = await execCommand("/usr/bin/stat", ["-f", "%u:%g:%Lp", installedPlistPath]);
    if (statRes.code !== 0 || statRes.stdout.trim() !== "0:0:644") {
      await execCommand("/bin/rm", ["-f", installedPlistPath]);
      throw new Error(`installed canary plist ownership/mode verification failed (got "${statRes.stdout.trim()}")`);
    }
  }

  await execCommand("/bin/launchctl", ["bootout", `system/${CANARY_LABEL}`]);
  const bootCanary = await execCommand("/bin/launchctl", ["bootstrap", "system", installedPlistPath]);
  if (bootCanary.code !== 0) {
    await execCommand("/bin/rm", ["-f", installedPlistPath]);
    throw new Error(`launchctl bootstrap system ${installedPlistPath} failed: ${bootCanary.stderr.trim()}`);
  }

  const agentsParent = join(operatorHome, "Library");
  const launchAgentsDir = join(agentsParent, "LaunchAgents");
  const watchPlistPath = join(launchAgentsDir, `${OBSERVER_LABEL}.plist`);
  let observerBootstrapped = false;
  try {
    await operatorChange({ op: "mkdir", path: agentsParent, base: operatorHome, mode: 0o700 }, owner);
    await operatorChange({ op: "mkdir", path: launchAgentsDir, base: operatorHome, mode: 0o755 }, owner);
    await writeFileCustody(watchPlistPath, watchPlist, {
      owner,
      ownerBase: operatorHome,
      fortressBase: operatorHome,
      mode: 0o644,
      createParent: false,
    });
    await execCommand("/bin/launchctl", ["bootout", `gui/${operator.uid}/${OBSERVER_LABEL}`]);
    const bootWatch = await execCommand("/bin/launchctl", ["bootstrap", `gui/${operator.uid}`, watchPlistPath]);
    if (bootWatch.code === 0) {
      observerBootstrapped = true;
    } else {
      const domainProbe = await execCommand("/bin/launchctl", ["print", `gui/${operator.uid}`]);
      const domainText = `${domainProbe.stdout}\n${domainProbe.stderr}`;
      const noGuiSession = domainProbe.code !== 0 && /Could not find domain/i.test(domainText);
      if (!noGuiSession) {
        throw new Error(`launchctl bootstrap gui/${operator.uid} ${watchPlistPath} failed: ${bootWatch.stderr.trim()}`);
      }
    }
  } catch (error) {
    await execCommand("/bin/launchctl", ["bootout", `system/${CANARY_LABEL}`]);
    await execCommand("/bin/rm", ["-f", installedPlistPath]);
    throw error;
  }

  // Persist commissioning.wall: true LAST so an earlier install/bootstrap failure never leaves a false commissioned record.
  await writeFileCustody(configPath, `${JSON.stringify(nextConfig, null, 2)}\n`, {
    owner,
    ownerBase: fortressPath,
    fortressBase: fortressPath,
    mode: 0o600,
    createParent: false,
  });

  input.print?.(
    `Castle Wall liveness canary installed (${CANARY_LABEL} as ${accountName}; observer ${
      observerBootstrapped ? "running" : "staged for next GUI login (no active Aqua session)"
    }).`,
  );
  return { canaryInstalled: true, observerPlistWritten: true, observerBootstrapped, accountName };
}

export interface TeardownMacosWallCanaryInput {
  fortressPath: string;
  operator: OperatorIdentity & { home?: string };
  installedCanaryPlistPath?: string;
  execCommand?: CanaryExecFn;
}

export async function teardownMacosWallCanary(input: TeardownMacosWallCanaryInput): Promise<void> {
  const { fortressPath, operator } = input;
  const execCommand = input.execCommand ?? defaultExecFile;
  const installedPlistPath = input.installedCanaryPlistPath ?? CANARY_INSTALLED_PLIST_PATH;
  if (!isAbsolute(installedPlistPath)) throw new Error("installedCanaryPlistPath must be an absolute path");
  const problems: string[] = [];

  await execCommand("/bin/launchctl", ["bootout", `system/${CANARY_LABEL}`]);
  const sysPrint = await execCommand("/bin/launchctl", ["print", `system/${CANARY_LABEL}`]);
  if (!systemJobNotFound(sysPrint, CANARY_LABEL)) {
    problems.push(`system canary job (${CANARY_LABEL}) was not confirmed unloaded`);
  }

  const rmRes = await execCommand("/bin/rm", ["-f", installedPlistPath]);
  const absentRes = await execCommand("/bin/test", ["!", "-e", installedPlistPath]);
  if (rmRes.code !== 0 || absentRes.code !== 0) {
    problems.push(`installed canary plist (${installedPlistPath}) was not confirmed removed`);
  }

  if (Number.isInteger(operator.uid) && operator.uid > 0) {
    await execCommand("/bin/launchctl", ["bootout", `gui/${operator.uid}/${OBSERVER_LABEL}`]);
    const guiPrint = await execCommand("/bin/launchctl", ["print", `gui/${operator.uid}/${OBSERVER_LABEL}`]);
    const guiCombined = `${guiPrint.stdout}\n${guiPrint.stderr}`;
    const guiUnloaded =
      guiPrint.code === LAUNCHCTL_PRINT_SERVICE_NOT_FOUND_STATUS &&
      !/^[^\n]*=\s*\{\s*$/m.test(guiCombined) &&
      (/Could not find service/i.test(guiCombined) || /Could not find domain/i.test(guiCombined));
    if (!guiUnloaded) {
      problems.push(`observer LaunchAgent (${OBSERVER_LABEL}) was not confirmed unloaded`);
    }
    const owner: OperatorIdentity = { uid: operator.uid, gid: operator.gid };
    try {
      await operatorChange(
        { op: "unlink", path: join(fortressPath, LIVENESS_DIRECTORY, CANARY_STAGED_PLIST_NAME), base: fortressPath, missingOk: true },
        owner,
      );
    } catch (error) {
      problems.push(`staged canary plist unlink failed (${error instanceof Error ? error.message : String(error)})`);
    }
    if (operator.home && isAbsolute(operator.home)) {
      try {
        await operatorChange(
          { op: "unlink", path: join(operator.home, "Library", "LaunchAgents", `${OBSERVER_LABEL}.plist`), base: operator.home, missingOk: true },
          owner,
        );
      } catch (error) {
        problems.push(`observer LaunchAgent plist unlink failed (${error instanceof Error ? error.message : String(error)})`);
      }
    } else {
      problems.push("operator home directory could not be resolved to remove observer LaunchAgent plist");
    }
  }

  if (problems.length > 0) {
    throw new Error(problems.join("; "));
  }
}

async function inferAgentUidFromFortress(fortressPath: string, operator: OperatorIdentity): Promise<number | undefined> {
  // Prefer the armed Castle Wall lease and daemon records before operator config.json.
  for (const rel of [
    "castle-wall-lease.json",
    join(LIVENESS_DIRECTORY, "daemon.json"),
    join(LIVENESS_DIRECTORY, CONFIG_RECORD_FILE),
  ]) {
    try {
      const parsed = JSON.parse(await readOperatorFile(join(fortressPath, rel), "utf8", operator)) as Record<string, unknown>;
      const direct = parsed.agent_uid ?? parsed.agentUid;
      if (typeof direct === "number" && Number.isInteger(direct) && direct > 0) return direct;
      const subject = parsed.subject as Record<string, unknown> | undefined;
      if (subject && typeof subject.agent_uid === "number" && Number.isInteger(subject.agent_uid) && subject.agent_uid > 0) {
        return subject.agent_uid;
      }
    } catch {
      // Try next record.
    }
  }
  return undefined;
}

export interface CanaryCliContext {
  out?: Writable;
  err?: Writable;
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  getuid?: () => number;
  execCommand?: CanaryExecFn;
  installedCanaryPlistPath?: string;
  expectedSystemParentUid?: number;
  operatorHome?: string;
  stableRuntime?: ProvisionMacosWallCanaryInput["stableRuntime"];
  normalizeFortressCustody?: (input: NormalizeFortressCustodyInput) => Promise<NormalizeFortressCustodyOutcome>;
}

export async function runInstallCanaryCli(argv: string[] = [], ctx: CanaryCliContext = {}): Promise<number> {
  const out = ctx.out ?? process.stdout;
  const err = ctx.err ?? process.stderr;
  const env = ctx.env ?? process.env;
  const platform = ctx.platform ?? process.platform;
  const euid = (ctx.getuid ?? process.getuid?.bind(process))?.() ?? -1;
  const execCommand = ctx.execCommand ?? defaultExecFile;

  if (platform !== "darwin") {
    err.write("install-canary refused: macOS only.\n");
    return 1;
  }
  if (euid !== 0) {
    err.write("install-canary must run with sudo: sudo sanctuary castle-wall install-canary --fortress <path>\n");
    return 1;
  }
  const sudoOp = resolveSudoIdentityDecision(env);
  if (!sudoOp) {
    err.write("install-canary refused: could not resolve non-root SUDO_UID/SUDO_GID; run via sudo, not a raw root shell.\n");
    return 1;
  }

  const fFlag = consumeFlagValue(argv, "--fortress");
  if (fFlag.error) { err.write(`install-canary: ${fFlag.error}\n`); return 2; }
  const uFlag = consumeFlagValue(fFlag.argv, "--agent-uid");
  if (uFlag.error) { err.write(`install-canary: ${uFlag.error}\n`); return 2; }
  if (uFlag.argv.length > 0) { err.write("install-canary: unknown argument\n"); return 2; }

  const operatorHome = ctx.operatorHome ?? (await resolveOperatorHomeFromIdentity(sudoOp.uid, env.SUDO_USER, execCommand));
  const fortressPath = fFlag.value ?? (operatorHome ? join(operatorHome, ".sanctuary") : resolveStoragePath(env));
  if (!isAbsolute(fortressPath)) { err.write("install-canary: --fortress must be an absolute path\n"); return 2; }

  let agentUid: number | undefined;
  if (uFlag.value !== undefined) {
    const parsed = Number.parseInt(uFlag.value, 10);
    if (!Number.isInteger(parsed) || parsed <= 0 || String(parsed) !== uFlag.value) {
      err.write("install-canary: --agent-uid must be a positive integer\n");
      return 2;
    }
    agentUid = parsed;
  } else {
    agentUid = await inferAgentUidFromFortress(fortressPath, sudoOp);
  }
  if (agentUid === undefined) {
    err.write("install-canary: could not infer agent_uid from fortress; pass --agent-uid <uid>\n");
    return 2;
  }

  try {
    await provisionMacosWallCanary({
      fortressPath,
      operator: { uid: sudoOp.uid, gid: sudoOp.gid, ...(operatorHome ? { home: operatorHome } : {}) },
      agentUid,
      installedCanaryPlistPath: ctx.installedCanaryPlistPath,
      expectedSystemParentUid: ctx.expectedSystemParentUid,
      stableRuntime: ctx.stableRuntime,
      execCommand,
      print: (line) => { out.write(`${line}\n`); },
    });
    return 0;
  } catch (error) {
    err.write(`install-canary failed: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  } finally {
    await (ctx.normalizeFortressCustody ?? normalizeFortressCustody)({
      fortressPath,
      operator: { uid: sudoOp.uid, gid: sudoOp.gid },
      log: (line) => { err.write(`${line}\n`); },
    }).catch(() => undefined);
  }
}

export async function runUninstallCanaryCli(argv: string[] = [], ctx: CanaryCliContext = {}): Promise<number> {
  const out = ctx.out ?? process.stdout;
  const err = ctx.err ?? process.stderr;
  const env = ctx.env ?? process.env;
  const platform = ctx.platform ?? process.platform;
  const euid = (ctx.getuid ?? process.getuid?.bind(process))?.() ?? -1;
  const execCommand = ctx.execCommand ?? defaultExecFile;

  if (platform !== "darwin") { err.write("uninstall-canary refused: macOS only.\n"); return 1; }
  if (euid !== 0) {
    err.write("uninstall-canary must run with sudo: sudo sanctuary castle-wall uninstall-canary --fortress <path>\n");
    return 1;
  }
  const sudoOp = resolveSudoIdentityDecision(env);
  if (!sudoOp) {
    err.write("uninstall-canary refused: could not resolve non-root SUDO_UID/SUDO_GID; run via sudo.\n");
    return 1;
  }
  const fFlag = consumeFlagValue(argv, "--fortress");
  if (fFlag.error) { err.write(`uninstall-canary: ${fFlag.error}\n`); return 2; }
  if (fFlag.argv.length > 0) { err.write("uninstall-canary: unknown argument\n"); return 2; }

  const operatorHome = ctx.operatorHome ?? (await resolveOperatorHomeFromIdentity(sudoOp.uid, env.SUDO_USER, execCommand));
  const fortressPath = fFlag.value ?? (operatorHome ? join(operatorHome, ".sanctuary") : resolveStoragePath(env));
  if (!isAbsolute(fortressPath)) { err.write("uninstall-canary: --fortress must be an absolute path\n"); return 2; }

  try {
    await teardownMacosWallCanary({
      fortressPath,
      operator: { uid: sudoOp.uid, gid: sudoOp.gid, ...(operatorHome ? { home: operatorHome } : {}) },
      installedCanaryPlistPath: ctx.installedCanaryPlistPath,
      execCommand,
    });
    out.write("Castle Wall liveness canary and watch observer removed.\n");
    return 0;
  } catch (error) {
    err.write(`uninstall-canary failed: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }
}
