import { DEFAULT_HTTP_SHUTDOWN_GRACE_MS } from "../http/server-lifecycle.js";
// Resolver precedence must match resolveSignerClientPath in server/src/cli/castle-wall-signer-client-path.ts.
import { resolveSignerClientPath, type SignerClientPathContext } from "./castle-wall-signer-client-path.js";
/** Attended installation and observation of the operator-user full daemon. */
import * as fs from "node:fs";
import { spawnSync } from "node:child_process";
import { homedir, userInfo } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import type { Writable } from "node:stream";
import { resolveStoragePath } from "../paths.js";
import { observeStoredPassphrase } from "../wrap/passphrase.js";
import { consumeFlagValue } from "./argv.js";
import {
  evaluateFortressLiveness,
  formatLivenessLines,
  wallOnlyStatusExit,
  type LivenessReaderContext,
} from "./castle-wall-liveness-status.js";
import {
  resolveStableRuntime,
  STABLE_RUNTIME_REFUSAL_EXIT_CODE,
  type StableRuntimeResult,
} from "./stable-runtime-path.js";
import {
  CASTLE_WALL_BOOT_LABEL,
  FORBIDDEN_PLIST_ENV,
} from "./castle-wall-boot.js";
import {
  FullAgentStateStore,
  FULL_AGENT_THROTTLE_INTERVAL_S,
  FULL_AGENT_START_TO_ARMED_BUDGET_S,
} from "./castle-wall-full-agent-state.js";
export { FULL_AGENT_THROTTLE_INTERVAL_S } from "./castle-wall-full-agent-state.js";

// must match FULL_AGENT_LABEL in server/reorg-surface-manifest.md.
export const FULL_AGENT_LABEL = "ai.sanctuaryprotocol.castle-wall.full";
const MS_PER_SECOND = 1000; // Milliseconds in one second.
// launchctl print exits 113 with empty stdout for a label launchd does not hold (captured 2026-11-03 on macOS 26.6.2: stderr "Could not find service ... in domain for user gui: 501"); the Mini2 drill re-verifies it.
export const LAUNCHCTL_PRINT_SERVICE_NOT_FOUND_STATUS = 113;
const LAUNCHD_PID = 1; // macOS launchd is the system's initial process.
const LAUNCHCTL_TIMEOUT_MS = 10 * MS_PER_SECOND; // One local launchctl request budget.
const STABLE_SAMPLE_INTERVAL_MS = MS_PER_SECOND;
/** Distinguish incomplete rollback from success (0), ordinary failure (1) and usage refusal (2). Must match WATCH_EXIT_ROLLBACK_INCOMPLETE in server/src/cli/castle-wall-watch.ts. */
// Must match DASHBOARD_ROLLBACK_INCOMPLETE in dashboard-service.ts.
export const FULL_AGENT_ROLLBACK_INCOMPLETE_EXIT_CODE = 3;
const PROGRAM_ARGUMENT_COUNT = 7; // Interpreter, CLI, group, verb, fortress flag, fortress path, supervision flag.
// must match FULL_AGENT_THROTTLE_INTERVAL_S derivation in server/src/cli/castle-wall-full-agent-state.ts.
// Observe one full sample interval beyond the restart throttle.
const STABLE_WINDOW_MS = FULL_AGENT_THROTTLE_INTERVAL_S * MS_PER_SECOND + STABLE_SAMPLE_INTERVAL_MS;

function escapeXml(value: string): string {
  return value.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&apos;");
}
function unescapeXml(value: string): string {
  return value.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
}
function assertSafeText(value: string): void {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f\x7f]/.test(value)) throw new Error("Control characters are not allowed in LaunchAgent values.");
}

/** Render only the fixed full-daemon command, with PATH as its sole environment entry. */
export function generateFullAgentPlist(programArguments: readonly string[]): string {
  // must match --launch-agent consumption in runDaemon in server/src/cli/castle-wall.ts.
  if (programArguments.length !== PROGRAM_ARGUMENT_COUNT || programArguments[2] !== "castle-wall" || programArguments[3] !== "daemon" || programArguments[4] !== "--fortress" || programArguments[6] !== "--launch-agent") {
    throw new Error("Full LaunchAgent arguments must identify the supervised full daemon.");
  }
  for (const argument of programArguments) assertSafeText(argument);
  const [node, cli] = programArguments;
  const fortress = programArguments[5]!;
  if (!node || !cli || !isAbsolute(node) || !isAbsolute(cli) || !isAbsolute(fortress)) {
    throw new Error("Full LaunchAgent executable, CLI and fortress paths must be absolute.");
  }
  const environment = [["PATH", [...new Set([dirname(node), "/usr/bin", "/bin", "/usr/sbin", "/sbin"])].join(":")]];
  for (const [key, value] of environment) {
    if (key !== "PATH" || FORBIDDEN_PLIST_ENV.includes(key!)) throw new Error("Forbidden LaunchAgent environment name.");
    assertSafeText(value!);
  }
  // Must match CASTLE_WALL_STOP_DEADLINE_MS and CASTLE_WALL_STOP_EXIT_DEADLINE_MS in castle-wall/constants.ts: the plist sets no ExitTimeOut, so launchd's default 20-second window applies and STOP < EXIT < that window.
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key>
\t<string>${FULL_AGENT_LABEL}</string>
\t<key>ProgramArguments</key>
\t<array>
${programArguments.map(argument => `\t\t<string>${escapeXml(argument)}</string>`).join("\n")}
\t</array>
\t<key>RunAtLoad</key>
\t<true/>
\t<key>KeepAlive</key>
\t<dict>
\t\t<key>SuccessfulExit</key>
\t\t<false/>
\t</dict>
\t<key>ThrottleInterval</key>
\t<integer>${FULL_AGENT_THROTTLE_INTERVAL_S}</integer>
\t<key>LimitLoadToSessionType</key>
\t<string>Aqua</string>
\t<key>EnvironmentVariables</key>
\t<dict>
\t\t<key>PATH</key>
\t\t<string>${escapeXml(environment[0]![1]!)}</string>
\t</dict>
\t<key>StandardOutPath</key>
\t<string>${escapeXml(join(fortress, "logs", "castle-wall-full.log"))}</string>
\t<key>StandardErrorPath</key>
\t<string>${escapeXml(join(fortress, "logs", "castle-wall-full.err.log"))}</string>
\t<key>WorkingDirectory</key>
\t<string>/</string>
</dict>
</plist>
`;
}

/** Read the argument vector from a validated installer plist. */
export function plistProgramArguments(contents: string): string[] {
  const array = /<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(contents)?.[1] ?? "";
  return [...array.matchAll(/<string>([\s\S]*?)<\/string>/g)].map(match => unescapeXml(match[1]!));
}

/** Accept exactly the renderer's fixed contract, rejecting duplicate or additional keys too. */
export function fullAgentLaunchAgentWellFormed(contents: string): boolean {
  if (FORBIDDEN_PLIST_ENV.some(name => contents.includes(name))) return false;
  const args = plistProgramArguments(contents);
  try { return generateFullAgentPlist(args) === contents; }
  catch { return false; }
}

/** Preserve normal exit, signal termination and spawn failure as separate observations. */
export interface FullAgentExecResult {
  code: number | null;
  stdout: string;
  stderr: string;
  signal?: NodeJS.Signals | null;
  error?: Error;
}
type AgentFs = Pick<typeof fs, "mkdirSync" | "writeFileSync" | "openSync" | "closeSync" | "fchmodSync" | "unlinkSync" | "realpathSync" | "readFileSync">;
export interface FullAgentCommandContext extends SignerClientPathContext {
  out?: Writable;
  err?: Writable;
  env?: NodeJS.ProcessEnv;
  home?: string;
  /** INTERNAL/TEST: signer discovery's account home; defaults to userInfo().homedir. */
  signerAccountHome?: string;
  platform?: NodeJS.Platform;
  euid?: number;
  isTTY?: boolean;
  cliPath?: string;
  execPath?: string;
  fs?: AgentFs;
  execFileFn?: (command: string, args: string[]) => FullAgentExecResult;
  observePassphrase?: typeof observeStoredPassphrase;
  sleep?: (ms: number) => Promise<void>;
  stateStore?: (fortress: string) => FullAgentStateStore;
  /** INTERNAL/TEST: stable runtime selection; defaults to the Homebrew candidate list and the real filesystem. */
  stableRuntime?: (running: { execPath: string; cliPath: string; operatorUid: number }) => StableRuntimeResult;
  /** INTERNAL/TEST: the shared liveness reader's injected clock, boot provider and filesystem for `full-status`. */
  liveness?: LivenessReaderContext;
}

/** Run stable runtime selection steps one to four against the running interpreter and CLI. */
function stableRuntimeFor(ctx: AgentContext, input: FullAgentCommandContext): StableRuntimeResult {
  const running = { execPath: input.execPath ?? process.execPath, cliPath: input.cliPath ?? process.argv[1]!, operatorUid: ctx.uid };
  return (input.stableRuntime ?? resolveStableRuntime)(running);
}

/** Bounded launchctl runner shared by per-user service commands. */
export function launchctl(command: string, args: string[]): FullAgentExecResult {
  const result = spawnSync(command, args, { encoding: "utf8", timeout: LAUNCHCTL_TIMEOUT_MS });
  return { code: result.status, signal: result.signal, error: result.error, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}
function context(argv: string[], input: FullAgentCommandContext) {
  const fortress = consumeFlagValue(argv, "--fortress");
  if (fortress.error) throw new Error(fortress.error);
  const env = input.env ?? process.env;
  const home = input.home ?? homedir();
  const uid = input.euid ?? process.geteuid!();
  const requestedFortress = fortress.value ?? resolveStoragePath(env, home);
  if (!isAbsolute(requestedFortress)) throw new Error("Full LaunchAgent fortress path must be absolute.");
  const fortressPath = resolve(requestedFortress);
  return {
    out: input.out ?? process.stdout,
    err: input.err ?? process.stderr,
    home, uid, fortressPath,
    platform: input.platform ?? process.platform,
    isTTY: input.isTTY ?? process.stdin.isTTY === true,
    io: input.fs ?? fs,
    exec: input.execFileFn ?? launchctl,
    sleep: input.sleep ?? ((ms: number) => new Promise<void>(resolveWait => setTimeout(resolveWait, ms))),
    target: `gui/${uid}/${FULL_AGENT_LABEL}`,
    domain: `gui/${uid}`,
    plist: join(home, "Library", "LaunchAgents", `${FULL_AGENT_LABEL}.plist`),
    state: (input.stateStore ?? (path => new FullAgentStateStore(path)))(fortressPath),
  };
}
type AgentContext = ReturnType<typeof context>;
function refuseUnsupported(ctx: AgentContext): boolean {
  if (ctx.platform !== "darwin" || ctx.uid === 0) {
    ctx.err.write("Full daemon LaunchAgent commands require a non-root macOS operator session.\n");
    return true;
  }
  return false;
}
/** Interpret only service-level fields and the service's own arguments block. */
export function parseFullAgentPrint(stdout: string): { valid: boolean; pid: number | null; arguments: string[]; lastExit?: string; lastExitReason?: string } {
  const blocks: string[] = [];
  const args: string[] = [];
  let pid: number | null = null;
  let pidFields = 0;
  let lastExit: string | undefined;
  let lastExitReason: string | undefined;
  let argumentBlocks = 0;
  let state_CLOSED = false;
  // Only depth-1 service fields describe this job; nested dictionaries and argument text cannot establish a running pid.
  for (const raw of stdout.split("\n")) {
    const line = raw.trim();
    if (!line) continue;
    if (state_CLOSED) return { valid: false, pid: null, arguments: [] };
    if (line === "}") {
      if (blocks.length === 0) return { valid: false, pid: null, arguments: [] };
      blocks.pop();
      if (blocks.length === 0) state_CLOSED = true;
      continue;
    }
    if (blocks.length === 2 && blocks[1] === "arguments") {
      const argument = line.replace(/^\d+\s*=\s*/, "");
      if (argument.startsWith('"')) {
        try {
          const decoded: unknown = JSON.parse(argument);
          if (typeof decoded !== "string") return { valid: false, pid: null, arguments: [] };
          args.push(decoded);
        } catch { return { valid: false, pid: null, arguments: [] }; }
      } else args.push(argument);
      continue;
    }
    const opening = /^(.*?)\s*=\s*\{$/.exec(line);
    if (opening) {
      const name = opening[1]!;
      if (blocks.length === 1 && name === "arguments") argumentBlocks++;
      blocks.push(name);
      continue;
    }
    if (blocks.length === 1) {
      const exit = /^last exit (?:code|status)\s*=\s*(-?\d+|\(never exited\))$/.exec(line);
      if (exit) lastExit = exit[1]!.replace(/[()]/g, "");
      const reason = /^last exit reason\s*=\s*(.+)$/.exec(line);
      if (reason && lastExitReason === undefined) lastExitReason = reason[1];
      const field = /^pid\s*=\s*(.*)$/.exec(line);
      if (field) {
        pidFields++;
        const value = /^\d+$/.test(field[1]!) ? Number(field[1]) : NaN;
        pid = Number.isSafeInteger(value) && value > 0 ? value : null;
      }
    }
  }
  if (!state_CLOSED || blocks.length !== 0) return { valid: false, pid: null, arguments: [] };
  return { valid: true, pid: pidFields === 1 && argumentBlocks === 1 ? pid : null, arguments: argumentBlocks === 1 ? args : [], ...(lastExit === undefined ? {} : { lastExit }), ...(lastExitReason === undefined ? {} : { lastExitReason }) };
}

export type FullAgentPrint =
  | { state: "state_LOADED"; pid: number | null; arguments: string[]; lastExit?: string; lastExitReason?: string }
  | { state: "state_UNLOADED" }
  | { state: "state_INDETERMINATE"; spawnFailure: boolean };

export function observeJob(exec: NonNullable<FullAgentCommandContext["execFileFn"]>, target: string): FullAgentPrint {
  let printed: FullAgentExecResult;
  try { printed = exec("launchctl", ["print", target]); }
  catch { return { state: "state_INDETERMINATE", spawnFailure: true }; }
  // Only a normal not-found exit without a service block establishes absence; payload phrases carry no lifecycle authority.
  if (!printed.error && !printed.signal && printed.code === LAUNCHCTL_PRINT_SERVICE_NOT_FOUND_STATUS &&
      !/^[^\n]*=\s*\{\s*$/m.test(printed.stdout)) return { state: "state_UNLOADED" };
  const parsed = parseFullAgentPrint(printed.stdout);
  if (!printed.error && !printed.signal && printed.code === 0 && parsed.valid) {
    return { state: "state_LOADED", pid: parsed.pid, arguments: parsed.arguments, ...(parsed.lastExit === undefined ? {} : { lastExit: parsed.lastExit }), ...(parsed.lastExitReason === undefined ? {} : { lastExitReason: parsed.lastExitReason }) };
  }
  return { state: "state_INDETERMINATE", spawnFailure: !!printed.error };
}

/** Refuse counter access unless launchd identifies this process as the full label's instance. */
export function fullAgentAdmissionRefusal(ppid: number, pid: number, uid: number, exec = launchctl): string | null {
  if (ppid !== LAUNCHD_PID) return "--launch-agent requires a launchd-spawned process (parent pid 1).";
  const printed = observeJob(exec, `gui/${uid}/${FULL_AGENT_LABEL}`);
  if (printed.state === "state_INDETERMINATE") {
    return printed.spawnFailure ? "--launch-agent launchctl spawn failure (INDETERMINATE)." : "--launch-agent launchctl print is INDETERMINATE.";
  }
  if (printed.state !== "state_LOADED" || printed.pid === null) return "--launch-agent launchd record has no pid.";
  // PID 1 parentage is shared by every reparented process; only launchd's own record of this label's pid identifies the supervised instance.
  if (printed.pid !== pid) return "--launch-agent launchd record has a different pid.";
  return null;
}

function loadedPid(ctx: AgentContext): number | null {
  const printed = observeJob(ctx.exec, ctx.target);
  if (printed.state === "state_INDETERMINATE") throw new Error("Full LaunchAgent job state is INDETERMINATE.");
  return printed.state === "state_LOADED" ? printed.pid : null;
}

type BoundJob = { state: "state_LOADED"; pid: number | null } | { state: "state_UNLOADED"; plistAbsent: boolean };
function boundJob(ctx: AgentContext, allowUnloaded = false): BoundJob | null {
  const printed = observeJob(ctx.exec, ctx.target);
  if (printed.state === "state_INDETERMINATE") {
    ctx.err.write("Full LaunchAgent job state is INDETERMINATE.\n");
    return null;
  }
  let plist: string;
  try { plist = ctx.io.readFileSync(ctx.plist, "utf8"); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    // Without an installed identity, only confirmed absence permits clearing the requested fortress without bootstrap.
    if (allowUnloaded && printed.state === "state_UNLOADED") return { state: "state_UNLOADED", plistAbsent: true };
    ctx.err.write("Full LaunchAgent plist is absent.\n");
    return null;
  }
  if (!fullAgentLaunchAgentWellFormed(plist)) {
    ctx.err.write("Full LaunchAgent plist is malformed.\n");
    return null;
  }
  const fortressArgument = (args: string[]): string | undefined => {
    // cli-argv-indexof-allowed: searches launchd ProgramArguments read from the plist and launchctl print, not CLI argv tokens.
    const index = args.indexOf("--fortress"), last = args.lastIndexOf("--fortress");
    return index >= 0 && last === index ? args[index + 1] : undefined;
  };
  const canonical = (path: string): string => {
    try { return ctx.io.realpathSync(path); } catch { return path; }
  };
  const installedFortress = fortressArgument(plistProgramArguments(plist))!;
  if (canonical(installedFortress) !== canonical(ctx.fortressPath)) {
    ctx.err.write("the installed full LaunchAgent serves a different fortress\n");
    return null;
  }
  // A loaded job binds both identities; an unloaded reset binds the installed identity before bootstrap.
  if (printed.state === "state_UNLOADED") {
    if (allowUnloaded) return { state: "state_UNLOADED", plistAbsent: false };
    ctx.err.write("Full LaunchAgent job is UNLOADED.\n");
    return null;
  }
  const loadedFortress = fortressArgument(printed.arguments);
  if (!loadedFortress || !isAbsolute(loadedFortress)) {
    ctx.err.write("Full LaunchAgent fortress binding is unavailable.\n");
    return null;
  }
  if (canonical(installedFortress) !== canonical(loadedFortress)) {
    ctx.err.write("the installed full LaunchAgent serves a different fortress\n");
    return null;
  }
  return { state: "state_LOADED", pid: printed.pid };
}

function removePlist(ctx: AgentContext): void {
  try { ctx.io.unlinkSync(ctx.plist); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
}

// Must match DEFAULT_HTTP_SHUTDOWN_GRACE_MS in http/server-lifecycle.ts: allow one additional close grace for process teardown.
const UNLOAD_BUDGET_MS = DEFAULT_HTTP_SHUTDOWN_GRACE_MS * 2;

/** Confirm observed absence after bootout, including a draining HTTP stream. */
export async function state_CONFIRM_UNLOADED(ctx: Pick<AgentContext, "exec" | "target" | "sleep">): Promise<boolean> {
  // The observed state, not the bootout exit code, authorizes artifact removal.
  for (let elapsed = 0; elapsed <= UNLOAD_BUDGET_MS; elapsed += STABLE_SAMPLE_INTERVAL_MS) {
    const printed = observeJob(ctx.exec, ctx.target);
    if (printed.state === "state_INDETERMINATE") throw new Error("Full LaunchAgent job state is INDETERMINATE; unload refused.");
    if (printed.state === "state_UNLOADED") return true;
    if (elapsed < UNLOAD_BUDGET_MS) await ctx.sleep(STABLE_SAMPLE_INTERVAL_MS);
  }
  return false;
}

async function rollbackInstall(ctx: AgentContext): Promise<boolean> {
  try {
    const printed = observeJob(ctx.exec, ctx.target);
    if (printed.state !== "state_UNLOADED") ctx.exec("launchctl", ["bootout", ctx.target]);
    return await state_CONFIRM_UNLOADED(ctx);
  } finally { removePlist(ctx); }
}

async function stablePid(ctx: AgentContext, sleep: (ms: number) => Promise<void>): Promise<number | null> {
  const budget = FULL_AGENT_START_TO_ARMED_BUDGET_S * MS_PER_SECOND + STABLE_WINDOW_MS;
  let pid: number | null = null;
  let stableMs = 0;
  for (let elapsed = 0; elapsed <= budget; elapsed += STABLE_SAMPLE_INTERVAL_MS) {
    const observed = loadedPid(ctx);
    if (pid !== null && observed !== pid) return null;
    if (observed !== null) {
      if (pid === null) pid = observed;
      else stableMs += STABLE_SAMPLE_INTERVAL_MS;
      if (stableMs >= STABLE_WINDOW_MS) return pid;
    }
    if (elapsed < budget) await sleep(STABLE_SAMPLE_INTERVAL_MS);
  }
  return null;
}

/** Resolve the installed signing client before credentials or installation side effects. */
async function state_PREFLIGHT_SIGNER(ctx: AgentContext, input: FullAgentCommandContext): Promise<string | undefined> {
  if ((input.env ?? process.env).SANCTUARY_CASTLE_SIGNER_CLIENT !== undefined) {
    ctx.out.write("install-full: the installed service does not inherit SANCTUARY_CASTLE_SIGNER_CLIENT; the check used discovery.\n");
  }
  // The plist supplies only PATH and does not copy installer-only overrides, so discovery uses the service account's password-database home.
  const signer = await resolveSignerClientPath({ HOME: input.signerAccountHome ?? userInfo().homedir }, ctx.platform, {
    signerClientCandidates: input.signerClientCandidates,
    fileExistsFn: input.fileExistsFn,
    getuid: input.getuid,
  });
  // An unresolved client cannot support scheduled signing, so refuse before credential access or installation.
  if (!signer) ctx.err.write("install-full preflight refused: signer client unavailable; install or approve the Castle Wall host app.\n");
  return signer;
}

/** Install after an attended credential preflight; a stable positive pid is required for success. */
export async function runInstallFull(argv: string[] = [], input: FullAgentCommandContext = {}): Promise<number> {
  const err = input.err ?? process.stderr;
  let rollback: AgentContext | undefined;
  try {
    // state_PREFLIGHT: no host mutation precedes session, job and credential checks.
    const ctx = context(argv, input);
    if (refuseUnsupported(ctx)) return 1;
    // state_PREFLIGHT_ONLY: --preflight validates paths and mutates nothing, so it skips the TTY, boot daemon and loaded-job checks.
    if (argv.includes("--preflight")) {
      const preflight = stableRuntimeFor(ctx, input);
      if (!preflight.ok) { err.write(`install-full preflight refused: ${preflight.reason}\n`); return STABLE_RUNTIME_REFUSAL_EXIT_CODE; }
      const signer = await state_PREFLIGHT_SIGNER(ctx, input);
      // A successful preflight must identify the client required for scheduled signing.
      if (!signer) return STABLE_RUNTIME_REFUSAL_EXIT_CODE;
      ctx.out.write(`install-full preflight valid: node=${preflight.node} cli=${preflight.cli}\n`);
      ctx.out.write(`install-full checkpoint signer: ${signer}\n`);
      return 0;
    }
    if (!ctx.isTTY) { err.write("install-full requires an attended TTY session.\n"); return 2; }
    // The stable runtime is validated before any job refusal, credential read or write, so a refusal never reaches the credential.
    const runtime = stableRuntimeFor(ctx, input);
    if (!runtime.ok) { err.write(`install-full refused an unstable runtime: ${runtime.reason}\n`); return STABLE_RUNTIME_REFUSAL_EXIT_CODE; }
    const signer = await state_PREFLIGHT_SIGNER(ctx, input);
    // Installation must not reach credentials or host mutation without a resolved checkpoint signer.
    if (!signer) return STABLE_RUNTIME_REFUSAL_EXIT_CODE;
    ctx.out.write(`install-full checkpoint signer: ${signer}\n`);
    const bootJob = observeJob(ctx.exec, `system/${CASTLE_WALL_BOOT_LABEL}`);
    if (bootJob.state === "state_INDETERMINATE") throw new Error("Safe-mode boot daemon job state is INDETERMINATE.");
    if (bootJob.state === "state_LOADED") {
      err.write(`The safe-mode boot daemon is loaded. Run 'sudo launchctl bootout system/${CASTLE_WALL_BOOT_LABEL}' before install-full.\n`);
      return 1;
    }
    const fullJob = observeJob(ctx.exec, ctx.target);
    if (fullJob.state === "state_INDETERMINATE") throw new Error("Full LaunchAgent job state is INDETERMINATE.");
    if (fullJob.state === "state_LOADED") {
      err.write("already installed; run uninstall-full first\n");
      return 1;
    }
    const credential = await (input.observePassphrase ?? observeStoredPassphrase)({
      storagePath: ctx.fortressPath, home: ctx.home, readOnly: true, platformOverride: "darwin",
    });
    if (credential.status !== "found") { err.write("No stored credential is available for this fortress.\n"); return 1; }
    // The lexical stable paths are saved, never a Cellar realpath that the next upgrade deletes.
    const plist = generateFullAgentPlist([runtime.node, runtime.cli, "castle-wall", "daemon", "--fortress", ctx.fortressPath, "--launch-agent"]);
    if (!fullAgentLaunchAgentWellFormed(plist)) throw new Error("Full LaunchAgent validation failed.");
    // state_INSTALL: any failure after opening the plist enters rollback.
    ctx.io.mkdirSync(dirname(ctx.plist), { recursive: true });
    ctx.io.mkdirSync(join(ctx.fortressPath, "logs"), { recursive: true, mode: 0o700 });
    // The authorized destination is the plist itself; a symlink must not redirect this configuration write.
    const fd = ctx.io.openSync(ctx.plist, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | fs.constants.O_NOFOLLOW, 0o644);
    rollback = ctx;
    try {
      ctx.io.writeFileSync(fd, plist);
      ctx.io.fchmodSync(fd, 0o644);
    } finally { ctx.io.closeSync(fd); }
    const bootstrapped = ctx.exec("launchctl", ["bootstrap", ctx.domain, ctx.plist]);
    if (bootstrapped.code !== 0) throw new Error("Full LaunchAgent bootstrap failed.");
    // state_ARM: success requires a stable positive service-level pid.
    const pid = await stablePid(ctx, ctx.sleep);
    if (pid === null) throw new Error("Full LaunchAgent did not maintain a stable running pid; inspect full-status and its logs.");
    // Selection step five: the rendered and loaded arguments must name the validated lexical paths.
    const loaded = observeJob(ctx.exec, ctx.target);
    const rendered = plistProgramArguments(plist);
    if (loaded.state !== "state_LOADED" || loaded.arguments[0] !== runtime.node || loaded.arguments[1] !== runtime.cli ||
        rendered[0] !== runtime.node || rendered[1] !== runtime.cli) {
      throw new Error("Full LaunchAgent arguments do not name the validated stable runtime.");
    }
    ctx.out.write(`Full LaunchAgent installed; running pid=${pid}.\n`);
    rollback = undefined;
    return 0;
  } catch (error) {
    // state_ROLLBACK: only confirmed unload may return the ordinary failure status.
    if (rollback) {
      let state_UNLOADED = false;
      try { state_UNLOADED = await rollbackInstall(rollback); }
      catch (error) { err.write(`Full LaunchAgent rollback failed: ${error instanceof Error ? error.message : String(error)}\n`); }
      if (!state_UNLOADED) {
        err.write("rollback incomplete: the job was not confirmed unloaded or its plist was not removed; run full-status, then uninstall-full\n");
        return FULL_AGENT_ROLLBACK_INCOMPLETE_EXIT_CODE;
      }
    }
    err.write(`install-full failed: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }
}

/** Remove the user job and plist only after explicit --yes consent. */
export async function runUninstallFull(argv: string[] = [], input: FullAgentCommandContext = {}): Promise<number> {
  const err = input.err ?? process.stderr;
  if (!argv.includes("--yes")) { err.write("uninstall-full requires --yes.\n"); return 2; }
  try {
    const ctx = context(argv, input);
    if (refuseUnsupported(ctx)) return 1;
    ctx.exec("launchctl", ["bootout", ctx.target]);
    if (!await state_CONFIRM_UNLOADED(ctx)) { err.write("Full LaunchAgent bootout failed; its plist was retained.\n"); return 1; }
    removePlist(ctx);
    ctx.out.write("Full LaunchAgent uninstalled.\n");
    return 0;
  } catch (error) { err.write(`uninstall-full failed: ${error instanceof Error ? error.message : String(error)}\n`); return 1; }
}

/** Report both persistent admission state and an observed positive launchd pid. */
export async function runFullStatus(argv: string[] = [], input: FullAgentCommandContext = {}): Promise<number> {
  const err = input.err ?? process.stderr;
  try {
    const ctx = context(argv, input);
    if (refuseUnsupported(ctx)) return 1;
    const printed = boundJob(ctx);
    if (!printed) return 1;
    const state = ctx.state.read();
    const pid = printed.state === "state_LOADED" ? printed.pid : null;
    ctx.out.write(`Full LaunchAgent state=${state?.state ?? "state_ABSENT"} charges=${state?.charges_ms.length ?? 0} pid=${pid ?? "none"}\n`);
    // A running pid is supervision evidence only; the exit is the shared evaluator's wall verdict. Exit codes must match the exit constants in server/src/castle-wall/liveness/constants.ts.
    const envelope = await evaluateFortressLiveness(ctx.fortressPath, { ...input.liveness, platform: ctx.platform });
    ctx.out.write(formatLivenessLines(envelope));
    return wallOnlyStatusExit(envelope);
  } catch { err.write("Full LaunchAgent state is unavailable; inspect its counter and logs.\n"); return 1; }
}

/** Clear stopped accounting only in an attended --yes session, then ask launchd to start it. */
export async function runResetFull(argv: string[] = [], input: FullAgentCommandContext = {}): Promise<number> {
  const err = input.err ?? process.stderr;
  if (!argv.includes("--yes")) { err.write("reset-full requires --yes.\n"); return 2; }
  try {
    const ctx = context(argv, input);
    if (refuseUnsupported(ctx)) return 1;
    if (!ctx.isTTY) { err.write("reset-full requires an attended TTY session.\n"); return 2; }
    // state_BIND: verify the installed identity when present; absence permits unloaded recovery only.
    const state_BOUND = boundJob(ctx, true);
    if (!state_BOUND) return 1;
    if (state_BOUND.state === "state_LOADED") ctx.exec("launchctl", ["bootout", ctx.target]);
    // The unloaded observation is a snapshot. Two operator lifecycle commands run at once (reset, install or uninstall) are unsupported: they can stop the wall or erase every crash charge recorded since the other command started the job, including a fresh latch. Admission requires launchd's own pid for this label, so they do not admit a second daemon writer provided launchd keeps a booted-out job's record until its process exits; the Mini2 drill verifies that premise.
    if (!await state_CONFIRM_UNLOADED(ctx)) {
      err.write("Full LaunchAgent is still loaded; counter reset refused.\n");
      return 1;
    }
    // state_CLEAR: no record content is trusted on the attended recovery path.
    ctx.state.reset();
    if (state_BOUND.state === "state_UNLOADED" && state_BOUND.plistAbsent) {
      ctx.out.write(`Counter reset at ${ctx.state.directory}. No full LaunchAgent is installed; run install-full to start it.\n`);
      return 0;
    }
    // state_BOOTSTRAP: only the cleared, unloaded label may start again.
    const result = ctx.exec("launchctl", ["bootstrap", ctx.domain, ctx.plist]);
    if (result.code !== 0) { err.write("Counter reset, but full LaunchAgent bootstrap failed.\n"); return 1; }
    ctx.out.write("Full LaunchAgent counter reset; start requested.\n");
    return 0;
  } catch (error) { err.write(`reset-full failed: ${error instanceof Error ? error.message : String(error)}\n`); return 1; }
}
