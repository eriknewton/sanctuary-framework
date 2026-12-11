import { CrossProcessLockError, withPathLock, resolveAuditGuardRuntimeRoot, auditGuardDarwinUserTempDir } from "../storage/cross-process-lock.js";
import { loadPrincipalPolicy, MalformedPrincipalPolicyError } from "../principal-policy/loader.js";
/** Install, observe, rotate and remove the operator's standalone macOS dashboard service. */
import * as fs from "node:fs";
import { createServer } from "node:net";
import { Writable } from "node:stream";
import { userInfo } from "node:os";
import { Agent, request as httpRequest } from "node:http";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { defaultConfig, mergeFileConfig, applyConfigEnvOverrides, validateConfig } from "../config.js";
import { resolveStoragePath } from "../paths.js";
import { FilesystemStorage } from "../storage/filesystem.js";
import { readCustodyEnvelope } from "../core/master-custody.js";
import { consumeFlagValue } from "./argv.js";
import { DASHBOARD_SERVICE_VERBS, type DashboardServiceVerb } from "./subcommands.js";
import { generateDashboardLaunchAgentPlist, dashboardLaunchAgentWellFormed, DASHBOARD_LAUNCHAGENT_LABEL } from "./dashboard-launchagent.js";
import { launchctl, observeJob, state_CONFIRM_UNLOADED, plistProgramArguments, type FullAgentCommandContext } from "./castle-wall-full-agent.js";
import { resolveStableRuntime } from "./stable-runtime-path.js";
import { writeAtomic } from "./castle-wall-watch.js";
import { dashboardCredentialPath, mintDashboardToken, readDashboardCredential, writeDashboardCredential } from "./dashboard-credential.js";
import { dashboardServiceStatePath, readDashboardServiceState, dashboardTokenUsable, DASHBOARD_SERVICE_REFUSALS } from "./dashboard-service-state.js";
import { promptHiddenLine } from "./hidden-prompt.js";

const SECOND_MS = 1000;
const PROBE_TIMEOUT_MS = 2 * SECOND_MS; // One loopback request may consume at most two seconds.
const START_ATTEMPTS = 3 * 60; // Three minutes covers cold audit loading and attended keychain startup.
const PROGRESS_INTERVAL_MS = 15 * SECOND_MS; // Report each fifteen-second wall-clock interval.
export const START_WINDOW_MS = START_ATTEMPTS * SECOND_MS; // The same three-minute budget also bounds slow probes.
const INITIAL_PID_WINDOW_MS = 10 * SECOND_MS; // launchd has ten seconds to assign the first pid.
const UNLOCK_CONFIRM_WINDOW_MS = 10 * SECOND_MS; // Allow ten seconds for post-unlock work to publish readiness.
const MAX_HTTP_BYTES = 16 * 1024; // Bound health and unlock response memory to sixteen KiB.
/** Must match FULL_AGENT_ROLLBACK_INCOMPLETE_EXIT_CODE in castle-wall-full-agent.ts. */
export const DASHBOARD_ROLLBACK_INCOMPLETE = 3;

/** Host seams match the existing full-agent installer; tokens stay within memory and the terminal. */
export interface DashboardServiceContext extends Pick<FullAgentCommandContext, "out" | "err" | "env" | "home" | "platform" | "euid" | "execFileFn" | "sleep" | "stableRuntime" | "execPath" | "cliPath"> {
  isTTY?: boolean;
  /** Source of the promoted environment selection, supplied by the CLI entry point. */
  fortressSource?: "--fortress";
  /** Test host socket root; production resolves the environment-free per-user OS root. */
  lockRuntimeRoot?: string;
  /** Filesystem seam used by transaction fault tests. */
  fs?: typeof fs;
  /** Hidden prompts are used only after proving the installed listener. */
  readOperatorToken?: () => Promise<string>;
  readUnlockCredential?: () => Promise<string>;
  /** Clock seam for bounded startup and progress reports. */
  now?: () => number;
  /** Password database seam for sudo uninstall, never environment HOME. */
  lookupAccount?: (uid: number) => { home: string; name: string } | undefined;
}

/** Each verb refuses unknown flags and documents the shared exit contract. */
export function dashboardServiceHelp(verb: DashboardServiceVerb): string {
  const purpose = {
    "install-service": "Install once; retain a valid existing credential. Requires an initialized fortress and stable installed runtime. auto and TLS are refused; failed startup keeps logs with content and prints their paths.",
    "service-status": "Report installation, running and locked state, address, fortress, credential state and last exit. A saved token not yet in force requires install-service; unsupported auto or TLS settings must be corrected.",
    "uninstall-service": "Unload and remove the plist and operator credential. Preserve fortress data, logs and the inert .d lock folder beside the plist. Safe to repeat.",
    "unlock": "Prove the service identity, then prompt without echo for the operator token and passphrase. Use --recovery for a recovery key.",
    "rotate-token": "Apply the token configured in sanctuary.json, or print and save a new token; restart and verify the loaded service. No old token is required. auto and dashboard.tls are refused without restarting the service.",
  }[verb];
  return `sanctuary dashboard ${verb}\n${purpose}\nUsage: sanctuary dashboard ${verb} [--fortress <absolute path>] [--port <port>] [--host 127.0.0.1]${verb === "unlock" ? " [--recovery]" : ""}${verb === "install-service" || verb === "rotate-token" ? " [--allow-token-output]" : ""}\n--allow-token-output explicitly permits the one-time token on redirected stdout.\n--help, -h: show this help. macOS non-root operator sessions only.\nExit codes: 0 success (status: installed, running and answering); 1 failure or unsupported host; 2 invalid usage; 3 rollback incomplete; 78 unstable runtime.\n`;
}

function parse(argv: string[]) {
  let rest = argv;
  const values: Record<string, string | undefined> = {};
  for (const flag of ["--fortress", "--port", "--host"]) {
    const parsed = consumeFlagValue(rest, flag);
    if (parsed.error) throw new Error(parsed.error);
    rest = parsed.argv;
    values[flag] = parsed.value;
  }
  if (rest.some(flag => !["--help", "-h", "--allow-token-output", "--recovery"].includes(flag))) throw new Error("Unknown dashboard service argument.");
  return { values, help: rest.includes("--help") || rest.includes("-h"), recovery: rest.includes("--recovery"), tokenOutput: rest.includes("--allow-token-output") };
}

async function request(port: number, token?: string, unlockBody?: Record<string, string>): Promise<{ status: number; body: Record<string, unknown> }> {
  // Must match the GET /api/pending handler in principal-policy/dashboard.ts: this operator-only read creates no session.
  const endpoint = unlockBody ? "/api/unlock" : token === undefined ? "/api/health" : "/api/pending";
  return new Promise((done, reject) => {
    // Operator and custody credentials must go directly to loopback, regardless of shell proxy settings.
    const agent = new Agent({ keepAlive: false, proxyEnv: {} });
    const req = httpRequest({ hostname: "127.0.0.1", port, path: endpoint, agent,
      method: unlockBody ? "POST" : "GET",
      headers: token === undefined ? {} : { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      signal: AbortSignal.timeout(unlockBody ? START_WINDOW_MS : PROBE_TIMEOUT_MS),
    }, response => {
      if (token !== undefined && !unlockBody) {
        // The status alone proves the token; a long approval list must not make a valid token look refused.
        done({ status: response.statusCode ?? 0, body: {} });
        response.on("error", () => undefined);
        response.destroy();
        agent.destroy();
        return;
      }
      let bytes = Buffer.alloc(0);
      response.on("data", (chunk: Buffer) => {
        // A foreign listener cannot make this local probe retain an unbounded response.
        if (bytes.length + chunk.length > MAX_HTTP_BYTES) {
          req.destroy(new Error("Dashboard response exceeds its bound."));
          return;
        }
        bytes = Buffer.concat([bytes, chunk]);
      });
      response.on("error", reject);
      response.on("end", () => {
        agent.destroy();
        try { done({ status: response.statusCode ?? 0, body: JSON.parse(bytes.toString("utf8")) as Record<string, unknown> }); }
        catch { reject(new Error("Dashboard returned invalid status metadata.")); }
      });
    });
    req.on("error", () => {
      agent.destroy();
      reject(new Error("Dashboard direct loopback request failed."));
    });
    req.end(unlockBody ? JSON.stringify(unlockBody) : undefined);
  });
}

async function portFree(port: number): Promise<boolean> {
  const server = createServer();
  try {
    return await new Promise<boolean>(resolveProbe => {
      server.once("error", () => resolveProbe(false));
      server.listen(port, "127.0.0.1", () => resolveProbe(true));
    });
  } finally { if (server.listening) await new Promise<void>((done, reject) => server.close(error => error ? reject(error) : done())); }
}

function readOptional(path: string, io = fs): string | undefined {
  const unsafe = () => new Error("Service configuration is unsafe or exceeds its size bound.");
  let fd: number;
  // The checks and the read use one descriptor, so the file that was checked is the file that is read.
  try { fd = io.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    if (code === "ENOENT") return undefined;
    throw code === "ELOOP" ? unsafe() : error;
  }
  try {
    if (!io.fstatSync(fd).isFile()) throw unsafe();
    const bytes = Buffer.alloc(MAX_HTTP_BYTES + 1); // One overflow byte detects a file over the bound, including growth during the read.
    let length = 0;
    while (length < bytes.length) {
      const count = io.readSync(fd, bytes, length, bytes.length - length, null);
      if (count === 0) break;
      length += count;
    }
    if (length > MAX_HTTP_BYTES) throw unsafe();
    return bytes.toString("utf8", 0, length);
  } finally { io.closeSync(fd); }
}

interface Target {
  input: DashboardServiceContext;
  io: typeof fs;
  out: NodeJS.WritableStream;
  err: NodeJS.WritableStream;
  uid: number;
  home: string;
  fortress: string;
  port: number;
  plistPath: string;
  existingPlist?: string;
  expectedArgs?: string[];
  config: ReturnType<typeof defaultConfig>;
  configError?: string;
  flags: ReturnType<typeof parse>;
  exec: NonNullable<DashboardServiceContext["execFileFn"]>;
  sleep: NonNullable<DashboardServiceContext["sleep"]>;
  now: () => number;
  domain: string;
  target: string;
  job: () => ReturnType<typeof observeJob>;
}

function resolveTarget(input: DashboardServiceContext, flags: ReturnType<typeof parse>, verb: DashboardServiceVerb): Target {
  const io = input.fs ?? fs;
  const uid = input.euid ?? process.geteuid!();
  const home = input.home ?? userInfo().homedir;
  const env = input.env ?? process.env;
  const plistPath = join(home, "Library", "LaunchAgents", `${DASHBOARD_LAUNCHAGENT_LABEL}.plist`);
  const existingPlist = readOptional(plistPath, io);
  if (existingPlist !== undefined && !dashboardLaunchAgentWellFormed(existingPlist)) throw new Error("Installed dashboard plist is malformed; it was retained.");
  const expectedArgs = existingPlist === undefined ? undefined : plistProgramArguments(existingPlist);
  const installedFortress = consumeFlagValue(expectedArgs ?? [], "--fortress").value;
  // Must match runStandaloneDashboard in cli.ts: a promoted top-level --fortress retains its source label.
  const localFortress = flags.values["--fortress"];
  const environmentFortress = env.SANCTUARY_STORAGE_PATH || undefined;
  const environmentSource = input.fortressSource ?? "SANCTUARY_STORAGE_PATH";
  // Both explicit selections must name one identity before any service effect or prompt.
  if (localFortress && environmentFortress && resolve(localFortress) !== resolve(environmentFortress)) throw new Error(`Dashboard fortress selections conflict: --fortress ${JSON.stringify(localFortress)}; ${environmentSource} ${JSON.stringify(environmentFortress)}. Nothing was changed.`);
  const selectedFortress = localFortress ?? environmentFortress;
  const requested = selectedFortress ?? installedFortress ?? resolveStoragePath(env, home);
  if (!isAbsolute(requested)) throw new Error(`Dashboard service fortress from ${localFortress !== undefined ? "--fortress" : environmentFortress !== undefined ? environmentSource : "installed plist or default"} must be an absolute path.`);
  const fortress = resolve(requested);
  // An explicit selection must agree with the installed identity before any service effect or prompt.
  if (installedFortress && fortress !== resolve(installedFortress)) throw new Error(`Dashboard fortress mismatch: selected ${JSON.stringify(fortress)}; installed ${JSON.stringify(resolve(installedFortress))}. Nothing was changed; select the installed fortress.`);
  let config = defaultConfig();
  let configError: string | undefined;
  if (verb !== "uninstall-service" && verb !== "unlock") {
    try {
      const configText = readOptional(join(fortress, "sanctuary.json"), io);
      if (configText !== undefined) config = mergeFileConfig(config, JSON.parse(configText));
      // Status describes the installed process, so caller-only environment settings cannot select its credential or listener.
      if (verb !== "service-status") {
        // launchd does not inherit a caller's token environment, so only a file can configure a persistent raw token.
        if (env.SANCTUARY_DASHBOARD_AUTH_TOKEN && !config.dashboard.auth_token) throw new Error("environment-only token");
        const serviceEnv = { ...env };
        delete serviceEnv.SANCTUARY_DASHBOARD_AUTH_TOKEN;
        applyConfigEnvOverrides(config, serviceEnv);
      }
      validateConfig(config);
    } catch {
      const message = "Dashboard configuration is invalid or its token exists only in the environment. Set dashboard.auth_token in sanctuary.json; launchd cannot inherit an environment-only token.";
      if (verb === "service-status") configError = "Cannot read valid dashboard configuration from sanctuary.json; correct the file and retry.";
      else throw new Error(message);
    }
  }
  const portText = flags.values["--port"] ?? consumeFlagValue(expectedArgs ?? [], "--port").value;
  const port = portText === undefined ? config.dashboard.port : (/^\d+$/.test(portText) ? Number(portText) : NaN);
  const MAX_PORT = 2 ** 16 - 1; // TCP ports are unsigned sixteen-bit integers; zero is not a pinned port.
  if (!Number.isInteger(port) || port < 1 || port > MAX_PORT) throw new Error("Dashboard service requires a valid explicit TCP port.");
  if ((flags.values["--host"] ?? config.dashboard.host) !== "127.0.0.1") throw new Error("Dashboard service requires loopback 127.0.0.1; remote binding is refused.");
  const exec = input.execFileFn ?? launchctl;
  const domain = `gui/${uid}`;
  const target = `${domain}/${DASHBOARD_LAUNCHAGENT_LABEL}`;
  const ctx: Target = { input, io, uid, home, fortress, port, plistPath, existingPlist, expectedArgs, config, configError, flags, exec, domain, target, now: input.now ?? (() => performance.now()),
    out: input.out ?? process.stdout, err: input.err ?? process.stderr,
    sleep: input.sleep ?? (ms => new Promise<void>(done => setTimeout(done, ms))), job: () => observeJob(exec, target) };
  // The disk unit must name this fortress and listener before a lifecycle operation may affect it.
  if (expectedArgs && JSON.stringify(expectedArgs) !== JSON.stringify(argsFor(ctx, expectedArgs[0]!, expectedArgs[1]!))) throw new Error("Installed dashboard serves a different fortress or port; specify its installed settings.");
  return ctx;
}

// Must match startStandaloneDashboard in dashboard-standalone.ts: installed arguments must satisfy managed startup admission.
function argsFor(ctx: Target, node: string, cli: string): string[] {
  return [node, cli, "dashboard", "--service-managed", "--fortress", ctx.fortress, "--port", String(ctx.port), "--host", "127.0.0.1", "--allow-park", "--no-open"];
}

function boundJob(ctx: Target) {
  const loaded = ctx.job();
  if (loaded.state === "state_INDETERMINATE") throw new Error("Dashboard launchctl state is indeterminate.");
  // A loaded peer cannot be stopped or restarted on the strength of a shared label alone.
  if (loaded.state === "state_LOADED" && (!ctx.expectedArgs || JSON.stringify(loaded.arguments) !== JSON.stringify(ctx.expectedArgs))) throw new Error("Loaded dashboard does not match the installed service; nothing was changed.");
  return loaded;
}

function command(ctx: Target, args: string[]): void {
  const result = ctx.exec("launchctl", args);
  if (result.code !== 0 || result.error || result.signal) throw new Error("launchctl operation failed; inspect service-status.");
}

async function healthy(ctx: Target, current = ctx.job()) {
  if (current.state !== "state_LOADED" || !current.pid || JSON.stringify(current.arguments) !== JSON.stringify(ctx.expectedArgs)) return undefined;
  const state = readDashboardServiceState(ctx.fortress, ctx.uid);
  if (!state || state.reason || state.stopping || state.pid !== current.pid) return undefined;
  try {
    const response = await request(ctx.port);
    // The launchd pid, owner-only record and HTTP instance jointly prove this listener; same-user file forgery is out of scope.
    if (response.status === 200 && response.body.ok === true && response.body.mode === "principal-policy" && response.body.instance === state.instance) {
      // The instance is public, so a process that took the port of a stopping service could repeat it: the service must still be alive and not stopping after the answer.
      const now = ctx.job();
      const after = readDashboardServiceState(ctx.fortress, ctx.uid);
      if (now.state === "state_LOADED" && now.pid === state.pid && after && !after.stopping && after.instance === state.instance) return after;
    }
  } catch { /* The listener has not proved its identity. */ }
  return undefined;
}

async function waitHealthy(ctx: Target, accept: (state: NonNullable<ReturnType<typeof readDashboardServiceState>>) => boolean = () => true, before?: ReturnType<typeof readDashboardServiceState>, oldPid?: number) {
  const started = ctx.now();
  const deadline = started + START_WINDOW_MS;
  let nextProgress = started + PROGRESS_INTERVAL_MS;
  let sawPid = false;
  let absentSince: number | undefined;
  let unreadable = false;
  for (let attempt = 0; attempt < START_ATTEMPTS && ctx.now() < deadline; attempt++) {
    const job = ctx.job();
    const state = await healthy(ctx, job);
    if (state && accept(state)) return state;
    const record = readDashboardServiceState(ctx.fortress, ctx.uid);
    // Only a newly published refusal or a pid observed since this request establishes a stopped start.
    if (record?.reason && record.instance !== before?.instance) throw new Error(DASHBOARD_SERVICE_REFUSALS[record.reason]);
    unreadable = job.state === "state_INDETERMINATE";
    // An unreadable sample proves neither exit nor arrival, so only readable samples advance pid state.
    if (!unreadable) {
      const pid = job.state === "state_LOADED" ? job.pid : undefined;
      if (sawPid && !pid) throw new Error("Dashboard service stopped before becoming ready; inspect service-status.");
      // The pid launchd reported before the request cannot count as a newly started process.
      if (pid && pid !== oldPid) sawPid = true;
      // The window starts at the first readable answer without a pid, so one slow launchctl call cannot use it up.
      if (!sawPid && !pid) absentSince ??= ctx.now();
      if (!sawPid && !pid && absentSince !== undefined && ctx.now() - absentSince >= INITIAL_PID_WINDOW_MS) throw new Error("Dashboard service did not start within ten seconds; inspect service-status and the dashboard log.");
    }
    if (ctx.now() >= nextProgress) {
      ctx.out.write("Waiting for the dashboard to finish starting...\n");
      nextProgress = ctx.now() + PROGRESS_INTERVAL_MS;
    }
    await ctx.sleep(SECOND_MS);
  }
  if (unreadable) throw new Error("Dashboard launchctl state could not be read within three minutes; inspect service-status.");
  throw new Error("Dashboard did not become running and answer from this fortress within three minutes.");
}

async function credentialInForce(ctx: Target, state: NonNullable<ReturnType<typeof readDashboardServiceState>>, plaintext = ctx.config.dashboard.auth_token): Promise<boolean> {
  const credential = plaintext ? undefined : readDashboardCredential(ctx.fortress, ctx.uid, ctx.io);
  // Must match savedCredentialFingerprint in cli/dashboard-service-state.ts: the live process attests to this exact saved digest.
  const accepted = plaintext ? (await request(ctx.port, plaintext)).status === 200
    : !!credential && state.credentialSource === "saved" && state.savedCredentialFingerprint === credential.savedDigestFingerprint();
  // Every success requires positive credential evidence and a refused fresh bearer from the same listener.
  return accepted && (await request(ctx.port, mintDashboardToken())).status === 401;
}

function requireExistingCredential(ctx: Target): void {
  if (!ctx.config.dashboard.auth_token && !readDashboardCredential(ctx.fortress, ctx.uid, ctx.io)) throw new Error(DASHBOARD_SERVICE_REFUSALS["credential-missing"]);
}

async function restartService(ctx: Target, token?: string) {
  const loaded = boundJob(ctx);
  const before = readDashboardServiceState(ctx.fortress, ctx.uid);
  command(ctx, loaded.state === "state_LOADED" ? ["kickstart", "-k", ctx.target] : ["bootstrap", ctx.domain, ctx.plistPath]);
  const state = await waitHealthy(ctx, state => state.pid !== (loaded.state === "state_LOADED" ? loaded.pid : undefined) && state.instance !== before?.instance, before, loaded.state === "state_LOADED" ? loaded.pid ?? undefined : undefined);
  // A restart must prove the new process's credential before reporting a completed change.
  if (!await credentialInForce(ctx, state, token)) throw new Error("Dashboard credential restart verification failed; inspect service-status.");
  return state;
}

function lockGuidance(locked: boolean): string {
  return locked ? "running but LOCKED; run sanctuary dashboard unlock" : "running and unlocked";
}

async function serviceStatus(ctx: Target): Promise<number> {
  const loaded = boundJob(ctx);
  const state = await healthy(ctx);
  const record = readDashboardServiceState(ctx.fortress, ctx.uid);
  let credential = record?.credentialSource === "configured" ? "configured in sanctuary.json" : "absent";
  if (credential === "absent") {
    try { if (readDashboardCredential(ctx.fortress, ctx.uid, ctx.io)) credential = "saved one-way credential"; }
    catch { credential = "configured but unreadable or unsafe"; }
  }
  ctx.out.write(`Dashboard: ${ctx.existingPlist === undefined ? "not installed" : "installed"}; ${state ? lockGuidance(state.locked) : loaded.state === "state_LOADED" && loaded.pid ? "running; HTTP not verified" : "not running"}.\nAddress: http://127.0.0.1:${ctx.port}\nFortress: ${ctx.fortress}\nCredential: ${credential}\nLast exit: ${loaded.state === "state_LOADED" ? loaded.lastExit ?? "not reported" : "not loaded"}\n`);
  if (loaded.state === "state_LOADED" && loaded.lastExitReason) ctx.out.write(`Last exit reason: ${loaded.lastExitReason}\n`);
  if (record?.reason) ctx.out.write(`Reason: ${record.reason}. ${DASHBOARD_SERVICE_REFUSALS[record.reason]}\n`);
  if (ctx.existingPlist && !state && !record?.reason) ctx.out.write(`No recorded reason; inspect ${join(ctx.fortress, "logs", "dashboard.err.log")}.\n`);
  if (ctx.configError) throw new Error(ctx.configError);
  await servicePreflight(ctx);
  if (ctx.existingPlist && state) {
    requireExistingCredential(ctx);
    if (!await credentialInForce(ctx, state)) {
      ctx.out.write(ctx.config.dashboard.auth_token ? "the token in sanctuary.json is not in force yet; run sanctuary dashboard install-service or sanctuary dashboard rotate-token.\n" : "the saved token is not in force yet; run sanctuary dashboard install-service.\n");
      return 1;
    }
    return 0;
  }
  if (ctx.existingPlist) requireExistingCredential(ctx);
  return 1;
}

async function unlockService(ctx: Target): Promise<number> {
  const before = await healthy(ctx);
  // Neither the operator bearer nor custody material may be sent before the installed listener proves its identity.
  if (!before) throw new Error("Dashboard health could not be verified; no unlock credential was sent.");
  if (!before.locked) {
    ctx.out.write("Dashboard is already unlocked.\n");
    return 0;
  }
  const token = await (ctx.input.readOperatorToken ?? (() => promptHiddenLine(process.stdin, "Operator token (hidden)", { err: ctx.err })))();
  const secret = await (ctx.input.readUnlockCredential ?? (() => promptHiddenLine(process.stdin, ctx.flags.recovery ? "Recovery key (hidden)" : "Passphrase (hidden)", { err: ctx.err })))();
  const current = await healthy(ctx);
  // Recheck after attended prompts because the listener could have restarted while the operator typed.
  if (!current || current.instance !== before.instance) throw new Error("Dashboard health changed; no unlock credential was sent.");
  const response = await request(ctx.port, token, ctx.flags.recovery ? { recovery_key: secret } : { passphrase: secret });
  // Must match handleUnlockRequest in principal-policy/dashboard.ts: failures reveal no custody detail.
  if (response.status !== 200 && response.status !== 409) throw new Error("Unlock failed");
  const deadline = ctx.now() + UNLOCK_CONFIRM_WINDOW_MS;
  let confirmed = false;
  for (let elapsed = 0; elapsed <= UNLOCK_CONFIRM_WINDOW_MS && ctx.now() <= deadline; elapsed += SECOND_MS) {
    const after = await healthy(ctx);
    if (after && after.instance !== before.instance) break;
    if (after && !after.locked) {
      confirmed = true;
      break;
    }
    if (elapsed < UNLOCK_CONFIRM_WINDOW_MS) await ctx.sleep(SECOND_MS);
  }
  if (!confirmed) throw new Error("Dashboard unlock was not confirmed; inspect service-status.");
  ctx.out.write(response.status === 409 ? "Dashboard was already unlocked; this passphrase was not checked.\n" : "Dashboard unlocked.\n");
  return 0;
}

async function unload(ctx: Target): Promise<void> {
  if (boundJob(ctx).state === "state_LOADED") ctx.exec("launchctl", ["bootout", ctx.target]);
  // Only observed absence authorizes deleting credentials after a draining dashboard.
  try {
    if (await state_CONFIRM_UNLOADED(ctx)) return;
  } catch { /* Translate the shared observer's wording for this command. */ }
  throw new Error("Dashboard unload was not confirmed; files retained. Run sanctuary dashboard service-status, then try uninstall-service again.");
}

function unlink(ctx: Target, path: string): void {
  try { ctx.io.unlinkSync(path); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
}

async function uninstallService(ctx: Target): Promise<number> {
  await unload(ctx);
  for (const path of [ctx.plistPath, dashboardCredentialPath(ctx.fortress), dashboardServiceStatePath(ctx.fortress)]) unlink(ctx, path);
  try { ctx.io.rmdirSync(dirname(dashboardCredentialPath(ctx.fortress))); }
  catch (error) { if (!["ENOENT", "ENOTEMPTY"].includes((error as NodeJS.ErrnoException).code ?? "")) throw error; }
  ctx.out.write("Dashboard service removed; fortress data and logs retained.\n");
  return 0;
}

function checkTokenOutput(ctx: Target): void {
  if (!(ctx.input.isTTY ?? process.stdout.isTTY === true) && !ctx.flags.tokenOutput) throw new Error("Refusing token output to non-terminal stdout; use --allow-token-output explicitly.");
}

async function printToken(ctx: Target, token: string): Promise<void> {
  await new Promise<void>((done, reject) => ctx.out.write(`Operator token: ${token}\n`, error => error ? reject(new Error("Token output failed; credential unchanged.")) : done()));
}

async function rotateToken(ctx: Target): Promise<number> {
  await servicePreflight(ctx);
  if (!ctx.existingPlist) throw new Error("Install the dashboard service before rotating its token.");
  let parent: fs.Stats;
  try { parent = ctx.io.lstatSync(dirname(dashboardCredentialPath(ctx.fortress))); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") throw new Error("The dashboard-service folder is missing. Run sanctuary dashboard uninstall-service, then sanctuary dashboard install-service to repair it.", { cause: error });
    throw error;
  }
  if (!parent.isDirectory() || parent.uid !== ctx.uid || (parent.mode & 0o7777) !== 0o700) throw new Error("Dashboard credential directory is unsafe; restore its owner and permissions.");
  if (ctx.config.dashboard.auth_token) {
    const state = await restartService(ctx, ctx.config.dashboard.auth_token);
    ctx.out.write(`the service now uses the token in sanctuary.json; edit dashboard.auth_token in that file before changing it again. ${lockGuidance(state.locked)}.\n`);
    return 0;
  }
  const loaded = boundJob(ctx);
  checkTokenOutput(ctx);
  const token = mintDashboardToken();
  await printToken(ctx, token);
  let state: Awaited<ReturnType<typeof restartService>> | undefined;
  try {
    writeDashboardCredential(ctx.fortress, token, ctx.io);
    if (loaded.state === "state_LOADED") state = await restartService(ctx, token);
  } catch {
    throw new Error("The printed token may now be the valid one. Keep it; rotate-token can be run again. Inspect service-status.");
  }
  ctx.out.write(`Dashboard token rotated.${state ? ` ${lockGuidance(state.locked)}.` : ""}\n`);
  return 0;
}

/** Install owns one bounded transaction; other verbs never enter its rollback path. */
class InstallRollback {
  private readonly paths: string[] = [];
  private readonly dirs: string[] = [];
  private readonly logs = new Set<string>();
  private accepted = false;
  private readonly hadState: boolean;
  constructor(private readonly ctx: Target) {
    this.hadState = ctx.io.existsSync(dashboardServiceStatePath(ctx.fortress));
  }
  created(path: string): void { this.paths.push(path); }
  createdLog(path: string): void { this.created(path); this.logs.add(path); }
  bootstrapped(): void { this.accepted = true; }
  ensureDir(path: string, mode?: number): void {
    const { io, uid } = this.ctx;
    if (io.existsSync(path)) {
      const st = io.lstatSync(path);
      if (!st.isDirectory() || (mode !== undefined && (st.uid !== uid || (st.mode & 0o7777) !== mode))) throw new Error("Service directory has unsafe ownership, mode or type.");
      return;
    }
    this.ensureDir(dirname(path));
    io.mkdirSync(path, { mode: mode ?? 0o700 });
    this.dirs.push(path);
  }
  async undo(): Promise<boolean> {
    const ctx = this.ctx;
    try {
      // A refused bootstrap never authorizes bootout of a job started by someone else.
      if (this.accepted) {
        await unload(ctx);
        // The accepted child owns this new record; observe its publication before tracking removal.
        if (!this.hadState && ctx.io.existsSync(dashboardServiceStatePath(ctx.fortress))) this.created(dashboardServiceStatePath(ctx.fortress));
      }
      for (const path of this.paths.reverse()) {
        // Startup output remains available to the operator even when this installation is rolled back.
        if (this.logs.has(path) && ctx.io.lstatSync(path).size > 0) continue;
        unlink(ctx, path);
      }
      for (const path of this.dirs.reverse()) {
        // Only the directory holding retained startup logs may remain after a complete rollback.
        if ([...this.logs].some(log => dirname(log) === path && ctx.io.existsSync(log))) continue;
        ctx.io.rmdirSync(path);
      }
      // A foreign publication is retained, but its residue still requires operator inspection.
      return ctx.existingPlist !== undefined || !ctx.io.existsSync(ctx.plistPath);
    } catch { return false; }
  }
}

/** Refuse every setting that startStandaloneDashboard in dashboard-standalone.ts refuses permanently, before a running service is changed. */
async function servicePreflight(ctx: Target) {
  const token = ctx.config.dashboard.auth_token;
  if (token === "auto") throw new Error(DASHBOARD_SERVICE_REFUSALS["token-auto"]);
  if (token && !dashboardTokenUsable(token)) throw new Error(DASHBOARD_SERVICE_REFUSALS["token-unusable"]);
  if (ctx.config.dashboard.tls) throw new Error(DASHBOARD_SERVICE_REFUSALS["tls-configured"]);
  try { return await loadPrincipalPolicy(ctx.fortress, { persistMissingDefault: false }); }
  catch (error) {
    // Must match the policy load in dashboard-standalone.ts: only malformed contents are a permanent refusal.
    if (error instanceof MalformedPrincipalPolicyError && error.cause === undefined) throw new Error(DASHBOARD_SERVICE_REFUSALS["policy-invalid"], { cause: error });
    throw error;
  }
}

async function installService(ctx: Target): Promise<number> {
  // state_PREFLIGHT: all non-mutating admission checks precede the transaction.
  const st = ctx.io.lstatSync(ctx.fortress);
  if (!st.isDirectory() || st.uid !== ctx.uid || (st.mode & 0o022) !== 0) throw new Error("Fortress must be an operator-owned directory without group or other write access.");
  const policy = await servicePreflight(ctx);
  const configured = !!ctx.config.dashboard.auth_token;
  const credential = configured ? undefined : readDashboardCredential(ctx.fortress, ctx.uid, ctx.io);
  const loaded = boundJob(ctx);
  // A standalone listener cannot serve the MCP process's in-memory approval channel.
  if (ctx.port === ctx.config.dashboard.port && (ctx.config.dashboard.enabled || policy.approval_channel.type === "dashboard")) throw new Error("This fortress's MCP server uses this dashboard port through its config or approval policy. Select a different service --port.");
  const already = await healthy(ctx);
  if (ctx.existingPlist) requireExistingCredential(ctx);
  if (ctx.existingPlist && already && !await credentialInForce(ctx, already)) {
    const state = await restartService(ctx, ctx.config.dashboard.auth_token);
    const credentialNotice = configured ? "the service now uses the token in sanctuary.json" : "the saved credential now applies";
    ctx.out.write(`Dashboard service ${lockGuidance(state.locked)}; ${credentialNotice}.\n`);
    return 0;
  }
  if (ctx.existingPlist && (configured || credential) && already) {
    ctx.out.write(`Dashboard service is already installed, ${lockGuidance(already.locked)}; nothing changed.\n`);
    return 0;
  }
  const runtime = (ctx.input.stableRuntime ?? resolveStableRuntime)({ execPath: ctx.input.execPath ?? process.execPath, cliPath: ctx.input.cliPath ?? process.argv[1]!, operatorUid: ctx.uid });
  if (!runtime.ok) {
    ctx.err.write(`Dashboard runtime refused: ${runtime.reason}\n`);
    return 78;
  }
  if (!await readCustodyEnvelope(new FilesystemStorage(join(ctx.fortress, "state")))) throw new Error("Initialize this fortress before installing the dashboard service.");
  if (!await portFree(ctx.port)) throw new Error("Dashboard port is held by another process; no service was installed.");
  if (!configured && !credential) checkTokenOutput(ctx);
  ctx.expectedArgs = argsFor(ctx, runtime.node, runtime.cli);
  const plist = generateDashboardLaunchAgentPlist({ programArguments: ctx.expectedArgs, fortressPath: ctx.fortress, nodeBinDir: dirname(runtime.node), extraEnv: [["HOME", ctx.home]] });
  if (!dashboardLaunchAgentWellFormed(plist)) throw new Error("Generated dashboard plist failed validation.");
  if (ctx.existingPlist !== undefined && ctx.existingPlist !== plist) throw new Error("Existing dashboard plist differs; uninstall it before changing its runtime.");
  if (loaded.state === "state_LOADED") {
    if (loaded.pid) throw new Error("Dashboard is loaded but unhealthy; inspect service-status before changing it.");
    const state = await restartService(ctx, ctx.config.dashboard.auth_token);
    ctx.out.write(`Dashboard service ${lockGuidance(state.locked)}.\n`);
    return 0;
  }
  const rollback = new InstallRollback(ctx);
  const before = readDashboardServiceState(ctx.fortress, ctx.uid);
  let newToken: string | undefined;
  const errorLog = join(ctx.fortress, "logs", "dashboard.err.log");
  // A failed earlier install leaves its log; only text written after this point can explain this attempt.
  const logStart = ctx.io.lstatSync(errorLog, { throwIfNoEntry: false })?.size ?? 0;
  try {
    // state_CREDENTIAL: publish only a token already disclosed to the attended operator.
    rollback.ensureDir(dirname(dashboardCredentialPath(ctx.fortress)), 0o700);
    if (configured) ctx.out.write("The configured token in sanctuary.json applies; no token was minted.\n");
    else if (!credential) {
      const token = mintDashboardToken();
      newToken = token;
      await printToken(ctx, token);
      writeDashboardCredential(ctx.fortress, token, ctx.io, () => rollback.created(dashboardCredentialPath(ctx.fortress)));
    }
    // state_FILES: track each artifact only after this run has published it.
    rollback.ensureDir(join(ctx.fortress, "logs"), 0o700);
    for (const name of ["dashboard.log", "dashboard.err.log"]) {
      const path = join(ctx.fortress, "logs", name);
      let fd: number | undefined;
      // Exclusive creation decides whether this run owns the log; an existing entry of any kind is judged below.
      try { fd = ctx.io.openSync(path, "wx", 0o600); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error; }
      if (fd !== undefined) {
        rollback.createdLog(path);
        ctx.io.closeSync(fd);
      }
      const log = ctx.io.lstatSync(path);
      if (!log.isFile() || log.uid !== ctx.uid || (log.mode & 0o7777) !== 0o600) throw new Error("Dashboard log must be an owner-owned regular 0600 file.");
    }
    rollback.ensureDir(dirname(ctx.plistPath));
    if (!ctx.existingPlist) writeAtomic(ctx.io, ctx.plistPath, plist, 0o644, () => rollback.created(ctx.plistPath));
    // state_BOOTSTRAP: rollback may unload only after launchd accepts our request.
    command(ctx, ["bootstrap", ctx.domain, ctx.plistPath]);
    rollback.bootstrapped();
    // state_PROVE: readiness binds launchd, owner-only metadata and the listener instance.
    const state = await waitHealthy(ctx, () => true, before);
    const token = ctx.config.dashboard.auth_token ?? newToken;
    // Every completed install proves the credential in force, including a saved digest with no plaintext bearer.
    if (!await credentialInForce(ctx, state, token)) throw new Error("Dashboard credential is not in force; inspect service-status and retry install-service.");
    ctx.out.write(`Dashboard service installed and answering at http://127.0.0.1:${ctx.port}; ${lockGuidance(state.locked)}.\n`);
    return 0;
  } catch (error) {
    const diagnostic = startupDiagnostic(ctx, before, logStart);
    if (diagnostic) ctx.err.write(`${diagnostic}\n`);
    const undone = await rollback.undo();
    for (const name of ["dashboard.log", "dashboard.err.log"]) {
      const path = join(ctx.fortress, "logs", name);
      try { if (ctx.io.lstatSync(path).size > 0) ctx.err.write(`Inspect dashboard startup log: ${path}.\n`); }
      catch { /* No retained log exists to inspect. */ }
    }
    if (!undone) {
      ctx.err.write(`${error instanceof Error ? error.message : "Dashboard startup failed."}\n`);
      ctx.err.write("Rollback incomplete; created files retained where needed. Inspect service-status.\n");
      return DASHBOARD_ROLLBACK_INCOMPLETE;
    }
    ctx.err.write("Rolled back the installation artifacts created by this run.\n");
    throw error;
  }
}

function startupDiagnostic(ctx: Target, before: ReturnType<typeof readDashboardServiceState>, logStart: number): string | undefined {
  const record = readDashboardServiceState(ctx.fortress, ctx.uid);
  // Only a record published since this request may explain this attempt.
  if (record?.reason && record.instance !== before?.instance) return DASHBOARD_SERVICE_REFUSALS[record.reason];
  try {
    const path = join(ctx.fortress, "logs", "dashboard.err.log");
    // Nonblocking open lets unsafe file types reach the inode check without waiting for a writer.
    const fd = ctx.io.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    try {
      const st = ctx.io.fstatSync(fd);
      if (!st.isFile() || st.uid !== ctx.uid || (st.mode & 0o7777) !== 0o600) return undefined;
      // A smaller file was emptied by the service's own size bound, so all of it is new.
      const fresh = st.size >= logStart ? st.size - logStart : st.size;
      const bytes = Buffer.alloc(Math.min(fresh, MAX_HTTP_BYTES));
      ctx.io.readSync(fd, bytes, 0, bytes.length, st.size - bytes.length);
      const lines = bytes.toString("utf8").trim().split("\n").slice(-10); // Ten recent lines keep the terminal diagnostic bounded.
      // Only fixed public messages are safe to repeat from logs that can contain arbitrary credential-bearing errors.
      const safe = new Set<string>(Object.values(DASHBOARD_SERVICE_REFUSALS));
      const tail = lines.filter(Boolean).map(line => safe.has(line) ? line : "[diagnostic line redacted]").join("\n");
      return lines.some(line => safe.has(line)) ? `Recent dashboard.err.log lines (other text redacted):\n${tail}` : undefined;
    } finally { ctx.io.closeSync(fd); }
  } catch { return undefined; }
}

function lockFailure(error: unknown): Error {
  return new Error(`The dashboard lock could not be taken: ${error instanceof Error ? error.message : "runtime directory unavailable"}. Check the user runtime directory and retry in your login session.`);
}

/** Dispatch public verbs, serializing mutations with the repository's process-owned lock. */
export async function runDashboardServiceCommand(verb: DashboardServiceVerb, argv: string[], input: DashboardServiceContext = {}): Promise<number> {
  const err = input.err ?? process.stderr;
  const uid = input.euid ?? process.geteuid?.() ?? 0;
  // Host admission precedes all file access, including lock creation.
  if ((input.platform ?? process.platform) !== "darwin" || uid === 0) {
    err.write("Dashboard service commands require a non-root macOS operator session.\n");
    return 1;
  }
  let flags: ReturnType<typeof parse>;
  try {
    flags = parse(argv);
    if (flags.tokenOutput && verb !== "install-service" && verb !== "rotate-token") throw new Error();
    if (flags.recovery && verb !== "unlock") throw new Error();
  } catch (error) {
    err.write(`Invalid dashboard service arguments${error instanceof Error && error.message ? `: ${error.message}` : "."} Use --help.\n`);
    return 2;
  }
  if (flags.help) {
    (input.out ?? process.stdout).write(dashboardServiceHelp(verb));
    return 0;
  }
  const run = async () => {
    const ctx = resolveTarget(input, flags, verb);
    switch (verb) {
      case "service-status": return serviceStatus(ctx);
      case "unlock": return unlockService(ctx);
      case "install-service": return installService(ctx);
      case "uninstall-service": return uninstallService(ctx);
      case "rotate-token": return rotateToken(ctx);
    }
  };
  try {
    if (verb === "service-status" || verb === "unlock") return await run();
    // The account database home keeps every shell on the same lock beside its plist, independently of environment paths.
    const home = input.home ?? userInfo().homedir;
    // Must match fixture in test/cli/dashboard-service.test.ts: both identity and socket roots must ignore environment overrides.
    const lockRoot = join(home, "Library", "LaunchAgents", ".d");
    let runtimeRoot: string;
    try {
      const host = input.platform ?? process.platform;
      // Only the socket uses the OS root; account-name length and shell settings must not split the lock.
      runtimeRoot = input.lockRuntimeRoot ?? resolveAuditGuardRuntimeRoot(uid, host, host === "darwin" ? await auditGuardDarwinUserTempDir() : undefined);
    } catch (error) {
      throw lockFailure(error);
    }
    // The command's own outcome survives a failed release: a completed token change must never read as a lock that was not taken.
    const done: { outcome?: { code: number } | { error: unknown } } = {};
    try {
      await withPathLock(lockRoot, "lifecycle", async () => {
        try { done.outcome = { code: await run() }; }
        catch (error) { done.outcome = { error }; }
      }, { kernelBacked: true, scaffold: false, timeoutMs: 0, runtimeRoot });
    } catch (error) {
      if (!done.outcome) throw error instanceof CrossProcessLockError && error.kind === "contention" ? error : lockFailure(error);
      err.write("The dashboard lock could not be released cleanly; a later dashboard command clears it.\n");
    }
    if (!done.outcome) throw new Error("Dashboard service operation did not run.");
    if ("error" in done.outcome) throw done.outcome.error;
    return done.outcome.code;
  } catch (error) {
    err.write(`${error instanceof CrossProcessLockError && error.kind === "contention" ? "Another dashboard command is running; try again." : error instanceof Error ? error.message : "Dashboard service operation failed."}\n`);
    return 1;
  }
}

/** True only for the registered public verbs; must match DASHBOARD_SERVICE_VERBS in subcommands.ts. */
export function isDashboardServiceVerb(value: string | undefined): value is DashboardServiceVerb {
  return DASHBOARD_SERVICE_VERBS.some(verb => verb === value);
}

/** Evidence-based result for the dashboard row of sanctuary uninstall. */
export type DashboardRemoval =
  | { state: "absent" }
  | { state: "removed" }
  | { state: "other-fortress"; fortress: string }
  | { state: "cannot-remove"; nextStep: string };

/** Inspect operator-owned installation evidence before requiring a GUI session or non-root uid. */
export async function removeDashboardForUninstall(fortress: string, input: DashboardServiceContext = {}): Promise<DashboardRemoval> {
  const io = input.fs ?? fs;
  const env = input.env ?? process.env;
  const uid = input.euid ?? process.geteuid?.() ?? 0;
  const exec = input.execFileFn ?? launchctl;
  // General uninstall must use the same account home as direct dashboard lifecycle commands.
  let home = input.home ?? userInfo().homedir;
  let account = "the installing user";
  if (uid === 0) {
    const sudoUid = /^\d+$/.test(env.SUDO_UID ?? "") ? Number(env.SUDO_UID) : undefined;
    // Under sudo, only the password database identifies the operator's home; environment HOME is never evidence.
    const lookup = input.lookupAccount ?? ((id: number) => {
      const result = exec("/usr/bin/dscacheutil", ["-q", "user", "-a", "uid", String(id)]);
      const foundUid = /^uid:\s*(\d+)$/m.exec(result.stdout)?.[1];
      const foundHome = /^dir:\s*(.+)$/m.exec(result.stdout)?.[1];
      const name = /^name:\s*(.+)$/m.exec(result.stdout)?.[1];
      return result.code === 0 && foundUid === String(id) && foundHome && isAbsolute(foundHome) && name ? { home: foundHome, name } : undefined;
    });
    const found = sudoUid && sudoUid > 0 ? lookup(sudoUid) : undefined;
    home = found?.home ?? "";
    account = found?.name ?? account;
  }
  const exists = (path: string) => {
    try {
      io.lstatSync(path);
      return true;
    }
    catch (error) { return (error as NodeJS.ErrnoException).code !== "ENOENT"; }
  };
  const plistPath = home ? join(home, "Library", "LaunchAgents", `${DASHBOARD_LAUNCHAGENT_LABEL}.plist`) : undefined;
  const hasPlist = plistPath !== undefined && exists(plistPath);
  const hasCredentialDirectory = exists(dirname(dashboardCredentialPath(fortress)));
  // No installation evidence means no residue, regardless of uid or launchctl availability.
  if (!hasPlist && !hasCredentialDirectory) return { state: "absent" };
  const nextStep = `Run sanctuary dashboard uninstall-service --fortress ${JSON.stringify(fortress)} as ${account}.`;
  try {
    if (hasPlist) {
      const plist = readOptional(plistPath!, io);
      if (!plist || !dashboardLaunchAgentWellFormed(plist)) return { state: "cannot-remove", nextStep };
      const installed = consumeFlagValue(plistProgramArguments(plist), "--fortress").value;
      if (installed && resolve(installed) !== resolve(fortress)) return { state: "other-fortress", fortress: installed };
    }
    if (uid === 0) return { state: "cannot-remove", nextStep };
    let reason = "";
    // General uninstall must retain the same refusal explanation even when its caller silences command output.
    const err = new Writable({ write(chunk, _encoding, done) { reason += String(chunk); done(); } });
    const code = await runDashboardServiceCommand("uninstall-service", ["--fortress", fortress], { ...input, home, err });
    return code === 0 ? { state: "removed" } : { state: "cannot-remove", nextStep: `${reason.trim()} ${nextStep}`.trim() };
  } catch (error) { return { state: "cannot-remove", nextStep: `${error instanceof Error ? error.message : "Dashboard removal failed."} ${nextStep}` }; }
}
