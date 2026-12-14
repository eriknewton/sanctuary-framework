import { mkdtemp, mkdir, open, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  CANARY_LABEL,
  CONFIG_RECORD_FILE,
  LIVENESS_DIRECTORY,
  OBSERVER_LABEL,
} from "../../src/castle-wall/liveness/constants.js";
import { canaryPlistSha256 } from "../../src/castle-wall/liveness/launchd-plists.js";
import { parseConfigRecord } from "../../src/castle-wall/liveness/schema.js";
import {
  provisionMacosWallCanary,
  runInstallCanaryCli,
  runUninstallCanaryCli,
  teardownMacosWallCanary,
} from "../../src/cli/castle-wall-canary.js";
import { createHash } from "node:crypto";

let root: string;
let fortressPath: string;
let operatorHome: string;
let systemDaemonsDir: string;

async function readChecked(target: string): Promise<{ text: string; mode: number }> {
  const handle = await open(target, "r", 0o600);
  try {
    const info = await handle.stat();
    return { text: await handle.readFile("utf8"), mode: info.mode & 0o777 };
  } finally {
    await handle.close();
  }
}

beforeEach(async () => {
  root = await mkdtemp("/tmp/cw-canary-");
  fortressPath = join(root, "fortress");
  operatorHome = join(root, "home");
  systemDaemonsDir = join(root, "LaunchDaemons");
  await mkdir(fortressPath, { mode: 0o700 });
  await mkdir(operatorHome, { mode: 0o700 });
  await mkdir(systemDaemonsDir, { mode: 0o755 });
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

describe("provisionMacosWallCanary", () => {
  it("provisions liveness/config.json, system canary plist, and operator watch LaunchAgent in one flow", async () => {
    const uid = process.getuid?.() ?? 501;
    const gid = process.getgid?.() ?? 20;
    const agentUid = uid + 1;
    const installedCanaryPlistPath = join(systemDaemonsDir, `${CANARY_LABEL}.plist`);
    const calls: Array<[string, string[]]> = [];

    const result = await provisionMacosWallCanary({
      fortressPath,
      operator: { uid, gid, home: operatorHome },
      agentUid,
      accountName: "sanctuary-hermes",
      installedCanaryPlistPath,
      expectedSystemParentUid: uid,
      stableRuntime: () => ({
        ok: true,
        node: "/opt/homebrew/opt/node/bin/node",
        cli: "/opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server/dist/cli.js",
        nodeVersion: "v24.22.3",
      }),
      execCommand: (cmd, args) => {
        calls.push([cmd, args]);
        if (cmd === "/usr/bin/id" && args[0] === "-un") return { code: 0, stdout: "sanctuary-hermes\n", stderr: "" };
        if (cmd === "/usr/bin/id" && args[0] === "-u") return { code: 0, stdout: `${agentUid}\n`, stderr: "" };
        return { code: 0, stdout: "", stderr: "" };
      },
    });

    expect(result).toEqual({
      canaryInstalled: true,
      observerPlistWritten: true,
      observerBootstrapped: true,
      accountName: "sanctuary-hermes",
    });

    const cfg = await readChecked(join(fortressPath, LIVENESS_DIRECTORY, CONFIG_RECORD_FILE));
    expect(cfg.mode).toBe(0o600);
    const parsed = parseConfigRecord(JSON.parse(cfg.text));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.wallInvalid).toEqual([]);
      expect(parsed.value.agent_uid).toBe(agentUid);
      expect(parsed.value.commissioning.wall).toBe(true);
      expect(parsed.value.launchd_leeway_ms).toBe(5000);
    }

    const installed = await readChecked(installedCanaryPlistPath);
    expect(installed.mode).toBe(0o644);
    expect(createHash("sha256").update(installed.text).digest("hex")).toBe(canaryPlistSha256("sanctuary-hermes"));

    const watchPlist = await readChecked(join(operatorHome, "Library", "LaunchAgents", `${OBSERVER_LABEL}.plist`));
    expect(watchPlist.mode).toBe(0o644);
    expect(watchPlist.text).toContain(OBSERVER_LABEL);
    expect(watchPlist.text).toContain("run-watch");

    expect(calls).toContainEqual(["/bin/launchctl", ["bootstrap", "system", installedCanaryPlistPath]]);
    expect(calls).toContainEqual([
      "/bin/launchctl",
      ["bootstrap", `gui/${uid}`, join(operatorHome, "Library", "LaunchAgents", `${OBSERVER_LABEL}.plist`)],
    ]);

    await teardownMacosWallCanary({
      fortressPath,
      operator: { uid, gid, home: operatorHome },
      installedCanaryPlistPath,
      execCommand: (cmd, args) => {
        calls.push([cmd, args]);
        if (cmd === "/bin/launchctl" && args[0] === "print" && args[1] === `system/${CANARY_LABEL}`) {
          return { code: 113, stdout: "", stderr: `Could not find service "${CANARY_LABEL}" in domain for system\n` };
        }
        if (cmd === "/bin/launchctl" && args[0] === "print" && args[1] === `gui/${uid}/${OBSERVER_LABEL}`) {
          return { code: 113, stdout: "", stderr: `Could not find service "${OBSERVER_LABEL}" in domain\n` };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    expect(calls).toContainEqual(["/bin/launchctl", ["bootout", `system/${CANARY_LABEL}`]]);
    expect(calls).toContainEqual(["/bin/rm", ["-f", installedCanaryPlistPath]]);
  });

  it("preserves pre-existing agent commissioning fields in config.json and refuses operator==agent uid", async () => {
    const uid = process.getuid?.() ?? 501;
    const gid = process.getgid?.() ?? 20;
    const agentUid = uid + 2;
    const livenessDir = join(fortressPath, LIVENESS_DIRECTORY);
    await mkdir(livenessDir, { mode: 0o700 });
    await writeFile(
      join(livenessDir, CONFIG_RECORD_FILE),
      JSON.stringify({
        schema_version: 1,
        record: "config",
        agent_uid: agentUid,
        launchd_leeway_s: 8,
        poll_backoff_cap_s: 30,
        commissioning: { wall: false, agent: false, alert_drill: true },
      }),
      { mode: 0o600 },
    );

    await expect(
      provisionMacosWallCanary({
        fortressPath,
        operator: { uid, gid, home: operatorHome },
        agentUid: uid,
        stableRuntime: () => ({
          ok: true,
          node: "/opt/homebrew/opt/node/bin/node",
          cli: "/opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server/dist/cli.js",
          nodeVersion: "v24.22.3",
        }),
        execCommand: () => ({ code: 0, stdout: "", stderr: "" }),
      }),
    ).rejects.toThrow(/must differ/);

    await provisionMacosWallCanary({
      fortressPath,
      operator: { uid, gid, home: operatorHome },
      agentUid,
      installedCanaryPlistPath: join(systemDaemonsDir, `${CANARY_LABEL}.plist`),
      expectedSystemParentUid: uid,
      stableRuntime: () => ({
        ok: true,
        node: "/opt/homebrew/opt/node/bin/node",
        cli: "/opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server/dist/cli.js",
        nodeVersion: "v24.22.3",
      }),
      execCommand: (cmd, args) => {
        if (cmd === "/usr/bin/id" && args[0] === "-un") return { code: 0, stdout: "sanctuary-agent\n", stderr: "" };
        if (cmd === "/usr/bin/id" && args[0] === "-u") return { code: 0, stdout: `${agentUid}\n`, stderr: "" };
        return { code: 0, stdout: "", stderr: "" };
      },
    });
    const updated = JSON.parse((await readChecked(join(livenessDir, CONFIG_RECORD_FILE))).text);
    expect(updated.launchd_leeway_s).toBe(8);
    expect(updated.poll_backoff_cap_s).toBe(30);
    expect(updated.commissioning).toEqual({ wall: true, agent: false, alert_drill: true });

    await writeFile(join(livenessDir, CONFIG_RECORD_FILE), "{corrupt-json", { mode: 0o600 });
    await expect(
      provisionMacosWallCanary({
        fortressPath,
        operator: { uid, gid, home: operatorHome },
        agentUid,
        installedCanaryPlistPath: join(systemDaemonsDir, `${CANARY_LABEL}.plist`),
        expectedSystemParentUid: uid,
        stableRuntime: () => ({
          ok: true,
          node: "/opt/homebrew/opt/node/bin/node",
          cli: "/opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server/dist/cli.js",
          nodeVersion: "v24.22.3",
        }),
        execCommand: (cmd, args) => {
          if (cmd === "/usr/bin/id" && args[0] === "-un") return { code: 0, stdout: "sanctuary-agent\n", stderr: "" };
          if (cmd === "/usr/bin/id" && args[0] === "-u") return { code: 0, stdout: `${agentUid}\n`, stderr: "" };
          return { code: 0, stdout: "", stderr: "" };
        },
      }),
    ).rejects.toThrow(/invalid JSON; refusing to overwrite/);
    expect((await readChecked(join(livenessDir, CONFIG_RECORD_FILE))).text).toBe("{corrupt-json");
  });

  it("infers agent_uid from daemon.json in runInstallCanaryCli and enforces sudo root preflight", async () => {
    const uid = process.getuid?.() ?? 501;
    const gid = process.getgid?.() ?? 20;
    const agentUid = uid + 3;
    const livenessDir = join(fortressPath, LIVENESS_DIRECTORY);
    await mkdir(livenessDir, { mode: 0o700 });
    await writeFile(
      join(livenessDir, "daemon.json"),
      JSON.stringify({ subject: { agent_uid: agentUid } }),
      { mode: 0o600 },
    );

    const nonRootErr = new PassThrough();
    expect(
      await runInstallCanaryCli(["--fortress", fortressPath], {
        platform: "darwin",
        getuid: () => uid,
        err: nonRootErr,
      }),
    ).toBe(1);

    const out = new PassThrough();
    const err = new PassThrough();
    const code = await runInstallCanaryCli(["--fortress", fortressPath], {
      platform: "darwin",
      getuid: () => 0,
      env: { SUDO_UID: String(uid), SUDO_GID: String(gid), SUDO_USER: "operator" },
      operatorHome,
      installedCanaryPlistPath: join(systemDaemonsDir, `${CANARY_LABEL}.plist`),
      expectedSystemParentUid: uid,
      stableRuntime: () => ({
        ok: true,
        node: "/opt/homebrew/opt/node/bin/node",
        cli: "/opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server/dist/cli.js",
        nodeVersion: "v24.22.3",
      }),
      normalizeFortressCustody: async () => ({
        status: "clean",
        repaired: [],
        skips: [],
        vanished: [],
        changedAfterOperation: [],
        failed: [],
      }),
      execCommand: (cmd, args) => {
        if (cmd === "/usr/bin/id" && args[0] === "-un") return { code: 0, stdout: "sanctuary-hermes\n", stderr: "" };
        if (cmd === "/usr/bin/id" && args[0] === "-u") return { code: 0, stdout: `${agentUid}\n`, stderr: "" };
        return { code: 0, stdout: "", stderr: "" };
      },
      out,
      err,
    });
    expect(code).toBe(0);

    const failedOut = new PassThrough();
    const failedErr = new PassThrough();
    const failedUninstallCode = await runUninstallCanaryCli(["--fortress", fortressPath], {
      platform: "darwin",
      getuid: () => 0,
      env: { SUDO_UID: String(uid), SUDO_GID: String(gid), SUDO_USER: "operator" },
      operatorHome,
      installedCanaryPlistPath: join(systemDaemonsDir, `${CANARY_LABEL}.plist`),
      execCommand: () => ({ code: 1, stdout: "", stderr: "injected failure" }),
      out: failedOut,
      err: failedErr,
    });
    expect(failedUninstallCode).toBe(1);
    expect(failedOut.read()?.toString() ?? "").not.toContain("removed");
    expect(failedErr.read()?.toString() ?? "").toContain("uninstall-canary failed:");

    const uninstallCode = await runUninstallCanaryCli(["--fortress", fortressPath], {
      platform: "darwin",
      getuid: () => 0,
      env: { SUDO_UID: String(uid), SUDO_GID: String(gid), SUDO_USER: "operator" },
      operatorHome,
      installedCanaryPlistPath: join(systemDaemonsDir, `${CANARY_LABEL}.plist`),
      execCommand: (cmd, args) => {
        if (cmd === "/bin/launchctl" && args[0] === "print" && args[1] === `system/${CANARY_LABEL}`) {
          return { code: 113, stdout: "", stderr: `Could not find service "${CANARY_LABEL}" in domain for system\n` };
        }
        if (cmd === "/bin/launchctl" && args[0] === "print" && args[1] === `gui/${uid}/${OBSERVER_LABEL}`) {
          return { code: 113, stdout: "", stderr: `Could not find service "${OBSERVER_LABEL}" in domain\n` };
        }
        return { code: 0, stdout: "", stderr: "" };
      },
      out,
      err,
    });
    expect(uninstallCode).toBe(0);
  });
});
