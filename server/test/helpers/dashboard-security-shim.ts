import * as fs from "node:fs";
import { join } from "node:path";
import { expect } from "vitest";

/** Fence every real CLI descendant from the operator's keychain, including on macOS. */
export function dashboardSecurityShim(root: string) {
  const bin = join(root, "bin");
  fs.mkdirSync(bin, { mode: 0o700 });
  const executable = join(bin, "security");
  const calls = join(root, "security-calls");
  fs.writeFileSync(calls, "", { mode: 0o600 });
  // Exit 44 is the shell status for macOS errSecItemNotFound (-25300 modulo 256).
  fs.writeFileSync(executable, '#!/bin/sh\nprintf "%s\\n" "$0" >> "$SANCTUARY_TEST_SECURITY_CALLS"\nexit 44\n', { mode: 0o700 });
  return {
    env: (env: NodeJS.ProcessEnv): NodeJS.ProcessEnv => ({ ...env, PATH: `${bin}:${env.PATH ?? process.env.PATH ?? "/usr/bin:/bin"}`, SANCTUARY_TEST_SECURITY_CALLS: calls }),
    check: () => {
      for (const call of fs.readFileSync(calls, "utf8").split("\n").filter(Boolean)) expect(call).toBe(executable);
    },
  };
}
