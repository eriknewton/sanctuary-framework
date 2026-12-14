import { mkdtemp, mkdir, rm, symlink, writeFile, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  hermesRehomeAdapter,
  rewriteRehomedHermesConfigOnDisk,
  rewriteRehomedHermesConfigPaths,
  rewriteRestoredHermesConfigStep,
} from "../../../src/castle-wall/provision/index.js";

describe("Hermes config.yaml path rewriting during account re-home", () => {
  const tempDirs: string[] = [];
  afterEach(async () => {
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop()!;
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rewrites moved operator-home paths (including YAML flow lists) while preserving external and archive prefix paths", () => {
    const sample = [
      "mcp_servers:",
      "  google-workspace:",
      "    command: /Users/operator/src/google_workspace_mcp/.venv/bin/python",
      "    unmoved_hermes_child: /Users/operator/.hermes/custom-mcp/server.py",
      "    bare_hermes_root: /Users/operator/.hermes",
      "    archive_ref: /Volumes/archive/Users/operator/.hermes/config.yaml",
      "    args:",
      "    - /Users/operator/src/google_workspace_mcp/main.py",
      "    flow_list: [/Users/operator/.google_workspace_mcp/credentials, /Users/operator/.workspace-mcp/cli-tokens]",
      "    env:",
      "      WORKSPACE_MCP_CREDENTIALS_DIR: /Users/operator/.hermes/google-mcp-creds",
      "      ALT_CREDS: \"/Users/operator/.google_workspace_mcp/credentials\"",
      "      CLI_TOKENS: '/Users/operator/.workspace-mcp/cli-tokens'",
    ].join("\n");

    const forward = rewriteRehomedHermesConfigPaths(
      sample,
      "/Users/operator",
      "/var/sanctuary-agents/sanctuary-hermes",
      hermesRehomeAdapter,
    );
    expect(forward.changed).toBe(true);
    expect(forward.text).toContain("command: /Users/operator/src/google_workspace_mcp/.venv/bin/python");
    expect(forward.text).toContain("unmoved_hermes_child: /Users/operator/.hermes/custom-mcp/server.py");
    expect(forward.text).toContain("bare_hermes_root: /var/sanctuary-agents/sanctuary-hermes/.hermes");
    expect(forward.text).toContain("archive_ref: /Volumes/archive/Users/operator/.hermes/config.yaml");
    expect(forward.text).toContain("- /Users/operator/src/google_workspace_mcp/main.py");
    expect(forward.text).toContain(
      "flow_list: [/var/sanctuary-agents/sanctuary-hermes/.google_workspace_mcp/credentials, /var/sanctuary-agents/sanctuary-hermes/.workspace-mcp/cli-tokens]",
    );
    expect(forward.text).toContain(
      "WORKSPACE_MCP_CREDENTIALS_DIR: /var/sanctuary-agents/sanctuary-hermes/.hermes/google-mcp-creds",
    );
    expect(forward.text).toContain(
      'ALT_CREDS: "/var/sanctuary-agents/sanctuary-hermes/.google_workspace_mcp/credentials"',
    );
    expect(forward.text).toContain(
      "CLI_TOKENS: '/var/sanctuary-agents/sanctuary-hermes/.workspace-mcp/cli-tokens'",
    );

    const reversed = rewriteRehomedHermesConfigPaths(
      forward.text,
      "/var/sanctuary-agents/sanctuary-hermes",
      "/Users/operator",
      hermesRehomeAdapter,
    );
    expect(reversed.changed).toBe(true);
    expect(reversed.text).toBe(sample);
  });

  it("updates config.yaml atomically with 0600 mode, refuses leaf or parent symlinks, and handles rollback conflict paths", async () => {
    const root = await mkdtemp(join(tmpdir(), "hermes-cfg-rehome-"));
    tempDirs.push(root);
    const uid = process.getuid?.() ?? 0;
    const gid = process.getgid?.() ?? 0;
    const agentHome = join(root, "sanctuary-hermes");
    await mkdir(join(agentHome, ".hermes"), { recursive: true, mode: 0o700 });
    const cfgPath = join(agentHome, ".hermes", "config.yaml");
    await writeFile(
      cfgPath,
      "env:\n  WORKSPACE_MCP_CREDENTIALS_DIR: /Users/op/.hermes/google-mcp-creds\n",
      { mode: 0o600 },
    );

    const updated = await rewriteRehomedHermesConfigOnDisk({
      targetHome: agentHome,
      fromHome: "/Users/op",
      toHome: agentHome,
      expectedUid: uid,
      expectedGid: gid,
      adapter: hermesRehomeAdapter,
    });
    expect(updated).toBe(true);
    const after = await readFile(cfgPath, "utf8");
    expect(after).toContain(`WORKSPACE_MCP_CREDENTIALS_DIR: ${agentHome}/.hermes/google-mcp-creds`);
    expect((await stat(cfgPath)).mode & 0o777).toBe(0o600);

    // Leaf symlink refusal.
    const symlinkHome = join(root, "symlink-leaf");
    await mkdir(join(symlinkHome, ".hermes"), { recursive: true, mode: 0o700 });
    await symlink(cfgPath, join(symlinkHome, ".hermes", "config.yaml"));
    await expect(
      rewriteRehomedHermesConfigOnDisk({
        targetHome: symlinkHome,
        fromHome: "/Users/op",
        toHome: symlinkHome,
        expectedUid: uid,
        expectedGid: gid,
        adapter: hermesRehomeAdapter,
      }),
    ).rejects.toThrow();

    // Parent .hermes directory symlink refusal.
    const symlinkParentHome = join(root, "symlink-parent");
    await mkdir(symlinkParentHome, { recursive: true, mode: 0o700 });
    await symlink(join(agentHome, ".hermes"), join(symlinkParentHome, ".hermes"));
    await expect(
      rewriteRehomedHermesConfigOnDisk({
        targetHome: symlinkParentHome,
        fromHome: "/Users/op",
        toHome: symlinkParentHome,
        expectedUid: uid,
        expectedGid: gid,
        adapter: hermesRehomeAdapter,
      }),
    ).rejects.toThrow();

    // Rollback conflict-path targeting: leaves recreated config untouched and rewrites conflictPath.
    const opHome = join(root, "op-home");
    await mkdir(join(opHome, ".hermes"), { recursive: true, mode: 0o700 });
    const recreatedCfg = join(opHome, ".hermes", "config.yaml");
    const conflictCfg = join(opHome, ".hermes", "config.yaml.conflict-1");
    await writeFile(recreatedCfg, "recreated: keep-untouched\n", { mode: 0o600 });
    await writeFile(
      conflictCfg,
      `env:\n  WORKSPACE_MCP_CREDENTIALS_DIR: ${agentHome}/.hermes/google-mcp-creds\n`,
      { mode: 0o600 },
    );

    const cfgEntry = hermesRehomeAdapter.pathsToRehome(opHome).find((e) => e.destRelativePath === ".hermes/config.yaml")!;
    const conflictReverse = await rewriteRestoredHermesConfigStep({
      steps: [{ entry: cfgEntry, sourcePath: recreatedCfg, status: "conflict", conflictPath: conflictCfg }],
      operatorHome: opHome,
      newAccountHome: agentHome,
      operatorUid: uid,
      operatorGid: gid,
      adapter: hermesRehomeAdapter,
    });
    expect(conflictReverse).toEqual({ ok: true });
    expect(await readFile(recreatedCfg, "utf8")).toBe("recreated: keep-untouched\n");
    expect(await readFile(conflictCfg, "utf8")).toContain(`WORKSPACE_MCP_CREDENTIALS_DIR: ${opHome}/.hermes/google-mcp-creds`);
  });
});
