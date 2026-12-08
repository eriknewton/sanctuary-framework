/** Install, observe, rotate and remove the operator's standalone macOS dashboard service. */
import * as fs from "node:fs";
import { createServer } from "node:net";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { defaultConfig, mergeFileConfig, applyConfigEnvOverrides, validateConfig } from "../config.js";
import { resolveStoragePath } from "../paths.js";
import { FilesystemStorage } from "../storage/filesystem.js";
import { readCustodyEnvelope } from "../core/master-custody.js";
import { consumeFlagValue } from "./argv.js";
import { DASHBOARD_SERVICE_VERBS, type DashboardServiceVerb } from "./subcommands.js";
import { generateDashboardLaunchAgentPlist, dashboardLaunchAgentWellFormed, DASHBOARD_LAUNCHAGENT_LABEL } from "./dashboard-launchagent.js";
import { launchctl, observeJob, plistProgramArguments, type FullAgentCommandContext } from "./castle-wall-full-agent.js";
import { resolveStableRuntime } from "./stable-runtime-path.js";
import { writeAtomic } from "./castle-wall-watch.js";
import { dashboardCredentialPath, mintDashboardToken, readDashboardCredential, writeDashboardCredential } from "./dashboard-credential.js";
import { dashboardServiceStatePath, readDashboardServiceState } from "./dashboard-service-state.js";
import { promptHiddenLine } from "./hidden-prompt.js";

const SECOND_MS = 1000;
const PROBE_TIMEOUT_MS = 2 * SECOND_MS; // One loopback request may consume at most two seconds.
const START_ATTEMPTS = 30; // Thirty one-second polls allow module loading and one throttle interval.
const MAX_HTTP_BYTES = 16 * 1024; // Health and session responses are small fixed-shape metadata.
/** Must match FULL_AGENT_ROLLBACK_INCOMPLETE_EXIT_CODE in castle-wall-full-agent.ts. */
export const DASHBOARD_ROLLBACK_INCOMPLETE = 3;

/** Host seams match the existing full-agent installer; tokens stay within memory and the terminal. */
export interface DashboardServiceContext extends Pick<FullAgentCommandContext, "out" | "err" | "env" | "home" | "platform" | "euid" | "execFileFn" | "sleep" | "stableRuntime" | "execPath" | "cliPath"> {
  isTTY?: boolean;
  /** Filesystem seam used by transaction fault tests. */
  fs?: typeof fs;
  /** Hidden current-token prompt for live HTTP revocation verification. */
  readCurrentToken?: () => Promise<string>;
}

/** Each verb refuses unknown flags and documents the shared exit contract. */
export function dashboardServiceHelp(verb: DashboardServiceVerb): string {
  const purpose = {
    "install-service": "Install once; retain a valid existing credential. Requires an initialized fortress and stable installed runtime.",
    "service-status": "Report installation, running and locked state, address, fortress, credential state and last exit.",
    "uninstall-service": "Unload and remove the plist and operator credential. Preserve fortress data and logs. Safe to repeat.",
    "rotate-token": "Print a new token, atomically replace its hash, restart a loaded service and verify revocation over HTTP. Prompts for the current token when loaded.",
  }[verb];
  return `sanctuary dashboard ${verb}\n${purpose}\nUsage: sanctuary dashboard ${verb} [--fortress <absolute path>] [--port <port>] [--host 127.0.0.1]${verb === "install-service" || verb === "rotate-token" ? " [--allow-token-output]" : ""}\n--allow-token-output explicitly permits the one-time token on redirected stdout.\n--help, -h: show this help. macOS non-root operator sessions only.\nExit codes: 0 success (status: installed, running and answering); 1 failure or unsupported host; 2 invalid usage; 3 rollback incomplete; 78 unstable runtime.\n`;
}

function parse(argv: string[]) {
  let rest = argv;
  const values: Record<string, string | undefined> = {};
  for (const flag of ["--fortress", "--port", "--host"]) {
    const parsed = consumeFlagValue(rest, flag);
    if (parsed.error) throw new Error(parsed.error);
    rest = parsed.argv; values[flag] = parsed.value;
  }
  if (rest.some(flag => !["--help", "-h", "--allow-token-output"].includes(flag))) throw new Error("Unknown dashboard service argument.");
  return { values, help: rest.includes("--help") || rest.includes("-h"), tokenOutput: rest.includes("--allow-token-output") };
}

async function request(port: number, token?: string): Promise<{ status: number; body: Record<string, unknown> }> {
  const endpoint = token === undefined ? "/api/health" : "/auth/session";
  const response = await fetch(`http://127.0.0.1:${port}${endpoint}`, {
    method: token === undefined ? "GET" : "POST",
    headers: token === undefined ? {} : { Authorization: `Bearer ${token}` },
    signal: AbortSignal.timeout(PROBE_TIMEOUT_MS), redirect: "error",
  });
  const reader = response.body?.getReader();
  let bytes = Buffer.alloc(0);
  try {
    if (reader) for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      // A foreign listener cannot make this local probe retain an unbounded response.
      if (bytes.length + chunk.value.length > MAX_HTTP_BYTES) throw new Error("Dashboard response exceeds its bound.");
      bytes = Buffer.concat([bytes, chunk.value]);
    }
  } finally { await reader?.cancel(); }
  try { return { status: response.status, body: JSON.parse(bytes.toString("utf8")) as Record<string, unknown> }; }
  catch (cause) { throw new Error("Dashboard returned invalid status metadata.", { cause }); }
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
  try {
    const info = io.lstatSync(path);
    if (!info.isFile() || info.size > MAX_HTTP_BYTES) throw new Error("Service configuration is unsafe or exceeds its size bound.");
    return io.readFileSync(path, "utf8");
  } catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw error; }
}

/** Dispatch the real dashboard service CLI using injected OS boundaries only. */
export async function runDashboardServiceCommand(verb: DashboardServiceVerb, argv: string[], input: DashboardServiceContext = {}): Promise<number> {
  const io = input.fs ?? fs;
  const out = input.out ?? process.stdout, err = input.err ?? process.stderr;
  const platform = input.platform ?? process.platform, uid = input.euid ?? process.geteuid?.() ?? 0;
  // No filesystem access or mutation precedes the platform and effective-user refusal.
  if (platform !== "darwin" || uid === 0) { err.write("Dashboard service commands require a non-root macOS operator session.\n"); return 1; }
  let flags: ReturnType<typeof parse>;
  try { flags = parse(argv); }
  catch { err.write("Invalid dashboard service arguments. Use --help.\n"); return 2; }
  if (flags.tokenOutput && verb !== "install-service" && verb !== "rotate-token") { err.write("--allow-token-output is valid only for install-service and rotate-token.\n"); return 2; }
  if (flags.help) { out.write(dashboardServiceHelp(verb)); return 0; }
  const created: string[] = [], createdDirs: string[] = [];
  let bootstrapAttempted = false;
  const exec = input.execFileFn ?? launchctl;
  const sleep = input.sleep ?? ((ms: number) => new Promise<void>(done => setTimeout(done, ms)));
  const domain = `gui/${uid}`, target = `${domain}/${DASHBOARD_LAUNCHAGENT_LABEL}`;
  const home = input.home ?? homedir(), env = input.env ?? process.env;
  const plistPath = join(home, "Library", "LaunchAgents", `${DASHBOARD_LAUNCHAGENT_LABEL}.plist`);
  const job = () => observeJob(exec, target);
  const command = (args: string[]) => {
    const result = exec("launchctl", args);
    if (result.code !== 0 || result.error || result.signal) throw new Error("launchctl operation failed; inspect service-status.");
  };
  try {
    const existingPlist = readOptional(plistPath, io);
    if (existingPlist !== undefined && !dashboardLaunchAgentWellFormed(existingPlist)) throw new Error("Installed dashboard plist is malformed; it was retained.");
    const installedArgs = existingPlist === undefined ? [] : plistProgramArguments(existingPlist);
    const installedFortress = consumeFlagValue(installedArgs, "--fortress").value;
    const installedPort = consumeFlagValue(installedArgs, "--port").value;
    const requested = flags.values["--fortress"] ?? installedFortress ?? resolveStoragePath(env, home);
    if (!isAbsolute(requested)) throw new Error("Dashboard service fortress must be an absolute path.");
    const fortress = resolve(requested);
    let config = defaultConfig();
    // Status and removal need only the installed unit, never token-bearing configuration.
    if (verb === "install-service" || verb === "rotate-token") {
      const configText = readOptional(join(fortress, "sanctuary.json"), io);
      try {
        if (configText !== undefined) config = mergeFileConfig(config, JSON.parse(configText));
        applyConfigEnvOverrides(config, env); validateConfig(config);
      } catch (cause) { throw new Error("Dashboard configuration is invalid; service unchanged.", { cause }); }
    }
    const portText = flags.values["--port"] ?? installedPort;
    const port = portText === undefined ? config.dashboard.port : (/^\d+$/.test(portText) ? Number(portText) : NaN);
    const MAX_PORT = 2 ** 16 - 1; // TCP ports are unsigned sixteen-bit integers; zero is not a pinned port.
    if (!Number.isInteger(port) || port < 1 || port > MAX_PORT) throw new Error("Dashboard service requires a valid explicit TCP port.");
    if ((flags.values["--host"] ?? config.dashboard.host) !== "127.0.0.1") throw new Error("Dashboard service requires loopback 127.0.0.1; remote binding is refused.");
    const loaded = job();
    if (loaded.state === "state_INDETERMINATE") throw new Error("Dashboard launchctl state is indeterminate.");
    const argsFor = (node: string, cli: string) => [node, cli, "dashboard", "--service-managed", "--fortress", fortress, "--port", String(port), "--host", "127.0.0.1", "--allow-park", "--no-open"];
    let expectedArgs: string[] | undefined;
    if (existingPlist !== undefined) {
      if (!dashboardLaunchAgentWellFormed(existingPlist)) throw new Error("Installed dashboard plist is malformed; it was retained.");
      expectedArgs = plistProgramArguments(existingPlist);
      // The loaded job and disk unit must name this exact fortress and listener before this command may affect them.
      if (JSON.stringify(expectedArgs) !== JSON.stringify(argsFor(expectedArgs[0]!, expectedArgs[1]!))) throw new Error("Installed dashboard serves a different fortress or port; specify its installed settings.");
    }
    if (loaded.state === "state_LOADED" && (!expectedArgs || JSON.stringify(loaded.arguments) !== JSON.stringify(expectedArgs))) throw new Error("Loaded dashboard does not match the installed service; nothing was changed.");
    const healthy = async () => {
      const current = job();
      if (current.state !== "state_LOADED" || !current.pid || JSON.stringify(current.arguments) !== JSON.stringify(expectedArgs)) return undefined;
      const state = readDashboardServiceState(fortress, uid);
      if (!state || state.pid !== current.pid) return undefined;
      try {
        const response = await request(port);
        // A launchd PID alone cannot establish which process and fortress answered this listener.
        if (response.status === 200 && response.body.ok === true && response.body.mode === "principal-policy" && response.body.instance === state.instance) return state;
      } catch { /* the status remains not answering */ }
      return undefined;
    };
    if (verb === "service-status") {
      const state = await healthy();
      let credential = "absent";
      try { if (readDashboardCredential(fortress, uid, io)) credential = "configured"; }
      catch { credential = "configured but unreadable or unsafe"; }
      out.write(`Dashboard: ${existingPlist === undefined ? "not installed" : "installed"}; ${loaded.state === "state_LOADED" && loaded.pid ? "running" : "not running"}; ${state ? (state.locked ? "locked" : "unlocked") : "lock state unknown"}.\nAddress: http://127.0.0.1:${port}\nFortress: ${fortress}\nCredential: ${credential}\nLast exit: ${loaded.state === "state_LOADED" ? loaded.lastExit ?? "not reported" : "not loaded"}\nHTTP: ${state ? "answering from this service" : "not verified"}\n`);
      return existingPlist && state ? 0 : 1;
    }
    if (verb === "uninstall-service") {
      if (loaded.state === "state_LOADED") command(["bootout", target]);
      // Never remove credentials while a job whose lifecycle is unknown might still be serving them.
      if (job().state !== "state_UNLOADED") throw new Error("Dashboard unload was not confirmed; files retained.");
      for (const path of [plistPath, dashboardCredentialPath(fortress), dashboardServiceStatePath(fortress)]) {
        try { io.unlinkSync(path); } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
      }
      try { io.rmdirSync(dirname(dashboardCredentialPath(fortress))); } catch (error) { if (!["ENOENT", "ENOTEMPTY"].includes((error as NodeJS.ErrnoException).code ?? "")) throw error; }
      out.write("Dashboard service removed; fortress data and logs retained.\n"); return 0;
    }
    const fortressStat = io.lstatSync(fortress);
    if (!fortressStat.isDirectory() || fortressStat.uid !== uid || (fortressStat.mode & 0o022) !== 0) throw new Error("Fortress must be an operator-owned directory without group or other write access.");
    const credential = readDashboardCredential(fortress, uid, io);
    if (verb === "install-service" && existingPlist && credential && await healthy()) { out.write("Dashboard service is already installed, running and answering; nothing changed.\n"); return 0; }
    if (!(input.isTTY ?? process.stdout.isTTY === true) && !flags.tokenOutput && (verb === "rotate-token" || !credential)) throw new Error("Refusing token output to non-terminal stdout; use --allow-token-output explicitly.");
    // A configured raw token keeps precedence; rotation cannot silently change its configuration.
    if (config.dashboard.auth_token) throw new Error("Service installation and rotation require no explicit dashboard.auth_token or token environment override. Existing dashboard starts retain their configured-token behavior.");
    if (verb === "rotate-token") {
      if (!credential || !existingPlist) throw new Error("Install the dashboard service before rotating its token.");
      let oldToken: string | undefined;
      if (loaded.state === "state_LOADED") {
        oldToken = await (input.readCurrentToken ?? (() => promptHiddenLine(process.stdin, "Current operator token (hidden)", { err })))();
        if (!credential.matches(oldToken) || (await request(port, oldToken)).status !== 200) throw new Error("Current operator token verification failed; nothing changed.");
      }
      const token = mintDashboardToken();
      // Printing before publication leaves a known old or new token after interruption at any later step.
      await new Promise<void>((done, reject) => out.write(`Operator token: ${token}\n`, error => error ? reject(new Error("Token output failed; credential unchanged.")) : done()));
      writeDashboardCredential(fortress, token, io);
      if (loaded.state === "state_LOADED") {
        command(["kickstart", "-k", target]);
        let verified = false;
        for (let attempt = 0; attempt < START_ATTEMPTS; attempt++) {
          const state = await healthy();
          if (state && state.pid !== loaded.pid) {
            if ((await request(port, token)).status === 200 && (await request(port, oldToken!)).status === 401) { verified = true; break; }
          }
          await sleep(SECOND_MS);
        }
        if (!verified) throw new Error("Rotation was published but restart verification failed. Retain the printed token and inspect service-status.");
      }
      out.write("Dashboard token rotated.\n"); return 0;
    }
    const runtime = (input.stableRuntime ?? resolveStableRuntime)({ execPath: input.execPath ?? process.execPath, cliPath: input.cliPath ?? process.argv[1]!, operatorUid: uid });
    if (!runtime.ok) { err.write(`Dashboard runtime refused: ${runtime.reason}\n`); return 78; }
    if (!await readCustodyEnvelope(new FilesystemStorage(join(fortress, "state")))) throw new Error("Initialize this fortress before installing the dashboard service.");
    if (loaded.state === "state_LOADED") throw new Error("Dashboard is loaded but unhealthy; inspect service-status before changing it.");
    if (!await portFree(port)) throw new Error("Dashboard port is held by another process; no service was installed.");
    expectedArgs = argsFor(runtime.node, runtime.cli);
    const plist = generateDashboardLaunchAgentPlist({ programArguments: expectedArgs, fortressPath: fortress, nodeBinDir: dirname(runtime.node), extraEnv: [["HOME", home]] });
    if (!dashboardLaunchAgentWellFormed(plist)) throw new Error("Generated dashboard plist failed validation.");
    if (existingPlist !== undefined && existingPlist !== plist) throw new Error("Existing dashboard plist differs; uninstall it before changing its runtime.");
    const ensureDir = (path: string, mode?: number) => {
      if (io.existsSync(path)) {
        const st = io.lstatSync(path);
        if (!st.isDirectory() || (mode !== undefined && (st.uid !== uid || (st.mode & 0o7777) !== mode))) throw new Error("Service directory has unsafe ownership, mode or type.");
        return;
      }
      ensureDir(dirname(path)); io.mkdirSync(path, { mode: mode ?? 0o700 }); createdDirs.push(path);
    };
    ensureDir(dirname(dashboardCredentialPath(fortress)), 0o700);
    if (!credential) {
      const token = mintDashboardToken();
      await new Promise<void>((done, reject) => out.write(`Operator token: ${token}\n`, error => error ? reject(new Error("Token output failed; no credential was written.")) : done()));
      created.push(dashboardCredentialPath(fortress)); writeDashboardCredential(fortress, token, io);
    }
    ensureDir(join(fortress, "logs"), 0o700);
    for (const name of ["dashboard.log", "dashboard.err.log"]) {
      const path = join(fortress, "logs", name);
      if (!io.existsSync(path)) { const fd = io.openSync(path, "wx", 0o600); io.closeSync(fd); created.push(path); }
      const st = io.lstatSync(path);
      if (!st.isFile() || st.uid !== uid || (st.mode & 0o7777) !== 0o600) throw new Error("Dashboard log must be an owner-owned regular 0600 file.");
    }
    ensureDir(dirname(plistPath));
    if (!existingPlist) { created.push(plistPath); writeAtomic(io, plistPath, plist); }
    if (!io.existsSync(dashboardServiceStatePath(fortress))) created.push(dashboardServiceStatePath(fortress));
    bootstrapAttempted = true; command(["bootstrap", domain, plistPath]);
    for (let attempt = 0; attempt < START_ATTEMPTS; attempt++) {
      if (await healthy()) { out.write(`Dashboard service installed and answering at http://127.0.0.1:${port}.\n`); return 0; }
      await sleep(SECOND_MS);
    }
    throw new Error("Dashboard did not become running and answer from this fortress.");
  } catch (error) {
    let rollbackFailed = false;
    if (bootstrapAttempted) {
      try { if (job().state !== "state_UNLOADED") command(["bootout", target]); if (job().state !== "state_UNLOADED") rollbackFailed = true; }
      catch { rollbackFailed = true; }
    }
    // Only files and directories created by this invocation are eligible for rollback.
    if (!rollbackFailed) {
      for (const path of created.reverse()) try { io.unlinkSync(path); } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") rollbackFailed = true; }
      for (const path of createdDirs.reverse()) try { io.rmdirSync(path); } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") rollbackFailed = true; }
    }
    // Never echo launchctl output or token-bearing configuration values into an error.
    err.write(`${error instanceof Error && !error.message.includes("token:") ? error.message : "Dashboard service operation failed."}\n`);
    if (rollbackFailed) { err.write("Rollback incomplete; created files retained where needed. Inspect service-status.\n"); return DASHBOARD_ROLLBACK_INCOMPLETE; }
    if (created.length || createdDirs.length || bootstrapAttempted) err.write("Rolled back the installation artifacts created by this run.\n");
    return 1;
  }
}

/** True only for the four registered public verbs; must match DASHBOARD_SERVICE_VERBS in subcommands.ts. */
export function isDashboardServiceVerb(value: string | undefined): value is DashboardServiceVerb {
  return DASHBOARD_SERVICE_VERBS.some(verb => verb === value);
}
