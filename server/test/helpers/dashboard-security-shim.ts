import * as fs from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { strict as assert } from "node:assert";
import * as cp from "node:child_process";
export type { ChildProcess } from "node:child_process";

// Must match processObserver in src/dashboard/trust-anchor-observer.ts: descendants can only select the inert observation.
function fixtureChildEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  return { ...env, SANCTUARY_DASHBOARD_TEST_OBSERVER: "1" };
}

let launchFence: ReturnType<typeof dashboardSecurityShim> & { home: string } | undefined;
function fencedEnvironment(): NodeJS.ProcessEnv {
  if (!launchFence) {
    const root = fs.mkdtempSync(join(tmpdir(), "dashboard-launch-fence-"));
    launchFence = { ...dashboardSecurityShim(root), home: root };
    process.once("exit", () => fs.rmSync(root, { recursive: true, force: true }));
  }
  // A fixture home and the shim defaults keep parent credentials outside children that omit env.
  return launchFence.env({ HOME: launchFence.home, USERPROFILE: launchFence.home });
}

/** Every launcher starts with the shim fence, even when the caller supplies only stdio. */
function isolatedLaunch<T extends (...args: any[]) => any>(launch: T): T {
  // A plain wrapper keeps promisify on this call path instead of inheriting a built-in custom launcher.
  return function(this: unknown, ...args: Parameters<T>) {
    const index = args.findIndex(value => value && typeof value === "object" && !Array.isArray(value));
    const options = args[index];
    assert.ok(options, "Fixture launch requires options");
    const fenced = fencedEnvironment();
    // Caller overrides retain the observer and preload even when the browser witness clears runner markers.
    const env = fixtureChildEnv({ ...fenced, ...options.env });
    env.NODE_OPTIONS = `${fenced.NODE_OPTIONS} ${options.env?.NODE_OPTIONS ?? ""}`;
    args[index] = { ...options, env };
    return Reflect.apply(launch, this, args);
  } as T;
}
export const spawn = isolatedLaunch(cp.spawn);
export const spawnSync = isolatedLaunch(cp.spawnSync);
export const fork = isolatedLaunch(cp.fork);
export const execFile = isolatedLaunch(cp.execFile);
// The child refuses an unfenced launch before the executable argument can be used.
const selectionProbe = `
const { strict: assert } = require("node:assert");
assert.ok(process.env.NODE_OPTIONS?.includes("audit-security.cjs"), "Fixture preload is required");
assert.equal(process.env.SANCTUARY_DASHBOARD_TEST_OBSERVER, "1");
// 44 is errSecItemNotFound modulo 256, matching the fixture executable below.
assert.equal(require("node:child_process").spawnSync(process.argv[1], []).status, 44);
`;
/** Audit executable selection using the same fenced launch as every CLI descendant. */
export const securitySelectionProbe = isolatedLaunch((options: cp.SpawnSyncOptions) =>
  cp.spawnSync(process.execPath, ["-e", selectionProbe, "security"], { ...options, encoding: "utf8" }));

/** Fence CLI descendants from credential stores and browser launchers, and audit executable selection. */
export function dashboardSecurityShim(root: string) {
  const bin = join(root, "bin");
  fs.mkdirSync(bin, { mode: 0o700 });
  const executable = join(bin, "security");
  const linuxKeyring = join(bin, "secret-tool");
  fs.writeFileSync(linuxKeyring, "#!/bin/sh\nexit 44\n", { mode: 0o700 });
  const calls = join(root, "security-calls");
  const attempts = join(root, "security-attempts");
  const browserCalls = join(root, "browser-calls");
  for (const path of [calls, attempts, browserCalls]) fs.writeFileSync(path, "", { mode: 0o600 });
  const shellPath = (value: string) => "\'" + value.replaceAll("\'", "\'\"\'\"\'") + "\'";
  // Exit 44 is the shell status for macOS errSecItemNotFound (-25300 modulo 256).
  fs.writeFileSync(executable, `#!/bin/sh\nprintf "%s\\n" "$0" >> ${shellPath(calls)}\nexit 44\n`, { mode: 0o700 });
  for (const name of ["open", "xdg-open"]) fs.writeFileSync(join(bin, name), `#!/bin/sh\nprintf "%s\\n" "$0" >> ${shellPath(browserCalls)}\nexit 0\n`, { mode: 0o700 });
  const preload = join(root, "audit-security.cjs");
  fs.writeFileSync(preload, `
const cp = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");
const { syncBuiltinESMExports } = require("node:module");
for (const name of ["spawn", "spawnSync", "execFile", "execFileSync"]) {
  const original = cp[name];
  cp[name] = function(file, ...args) {
    if (["security", "secret-tool"].includes(path.basename(file))) {
      const options = args.find(value => value && typeof value === "object" && !Array.isArray(value));
      const env = options?.env ?? process.env;
      const selected = file.includes("/") ? path.resolve(file) : (env.PATH ?? "").split(path.delimiter).map(dir => path.join(dir, file)).find(candidate => fs.existsSync(candidate));
      fs.appendFileSync(${JSON.stringify(attempts)}, String(selected) + "\\n");
      // An unexpected executable is recorded but never allowed to access the operator's keychain.
      file = path.join(${JSON.stringify(bin)}, path.basename(file));
    }
    return original.call(this, file, ...args);
  };
}
syncBuiltinESMExports();
`, { mode: 0o600 });
  return {
    // Must match processObserver in src/dashboard/trust-anchor-observer.ts: every descendant selects the fixture observation.
    env: (env: NodeJS.ProcessEnv): NodeJS.ProcessEnv => fixtureChildEnv({ ...env, VITEST: Object.hasOwn(env, "VITEST") ? env.VITEST : "true", TMPDIR: env.TMPDIR ?? process.env.TMPDIR ?? root, SANCTUARY_CUSTODY_LOCK_ROOT: env.SANCTUARY_CUSTODY_LOCK_ROOT ?? process.env.SANCTUARY_CUSTODY_LOCK_ROOT, PATH: `${bin}:${env.PATH ?? process.env.PATH ?? "/usr/bin:/bin"}`, NODE_OPTIONS: `${env.NODE_OPTIONS ?? ""} --require=${preload}` }),
    check: () => {
      for (const call of fs.readFileSync(attempts, "utf8").split("\n").filter(Boolean)) assert.ok([executable, linuxKeyring].includes(call), "security executable must resolve to the fixture shim");
      for (const call of fs.readFileSync(calls, "utf8").split("\n").filter(Boolean)) assert.equal(call, executable);
    },
  };
}
