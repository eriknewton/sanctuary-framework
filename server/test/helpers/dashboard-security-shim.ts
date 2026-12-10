import * as fs from "node:fs";
import { join } from "node:path";
import { expect } from "vitest";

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
    env: (env: NodeJS.ProcessEnv): NodeJS.ProcessEnv => ({ ...env, VITEST: "true", CI: "1", SANCTUARY_DASHBOARD_AUTO_OPEN: "false", TMPDIR: env.TMPDIR ?? process.env.TMPDIR ?? root, SANCTUARY_CUSTODY_LOCK_ROOT: env.SANCTUARY_CUSTODY_LOCK_ROOT ?? process.env.SANCTUARY_CUSTODY_LOCK_ROOT, PATH: `${bin}:${env.PATH ?? process.env.PATH ?? "/usr/bin:/bin"}`, NODE_OPTIONS: `${env.NODE_OPTIONS ?? ""} --require=${preload}` }),
    check: () => {
      for (const call of fs.readFileSync(attempts, "utf8").split("\n").filter(Boolean)) expect([executable, linuxKeyring], "security executable must resolve to the fixture shim").toContain(call);
      for (const call of fs.readFileSync(calls, "utf8").split("\n").filter(Boolean)) expect(call).toBe(executable);
    },
  };
}
