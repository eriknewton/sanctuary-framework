import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { filesystemChanges, inventoryFailures, PENDING, ROOT_ENTRIES } from "./operator-filesystem-inventory.js";

describe("root entry point filesystem disposition", () => {
  it("requires every remaining filesystem change to have a current disposition", () => {
    const changes = filesystemChanges(fileURLToPath(new URL("../../src/", import.meta.url)));
    expect(inventoryFailures(changes)).toEqual([]);
  });
  it("refuses a new unclassified module", () => {
    expect(inventoryFailures(new Map([["new-module.ts", ["writeFile(path, data)"]]]), {}, {})).toEqual(["Unclassified filesystem change: new-module.ts"]);
  });
  it("refuses a completed PENDING entry", () => {
    expect(inventoryFailures(new Map(), { "completed.ts": "Later stage" }, {})).toEqual(["PENDING has no filesystem change: completed.ts"]);
  });
});

it("both production exclusive publishers defer reload until generation publication", () => {
  const source = readFileSync(new URL("../../src/wrap/auto-provision.ts", import.meta.url), "utf8");
  // The install and repair publishers must match publishManifest in egress-gate/arming-wiring.ts.
  const publishers = [...source.matchAll(/publishProvisionedRules: async \(routing\) => \{([\s\S]*?)return published.ok/g)];
  expect(publishers.map(match => match[1]?.includes('reloadPolicy: routing.mode === "exclusive" ? async () => ({ ok: true }) : reloadPolicy'))).toEqual([true, true]);
});


it("refuses an unreviewed call inside a classified module", () => {
  expect(inventoryFailures(new Map([["storage/custody-fs.ts", ["writeFile(unreviewed, data)"]]]), {}, { "storage/custody-fs.ts": "Reviewed executor" })).toEqual(["Unreviewed filesystem change: storage/custody-fs.ts"]);
});

it("classifies every root entry without deferred modules", () => { expect(Object.keys(PENDING)).toEqual([]); });

it.each(["rm", "/bin/mv", "cp", "ln", "chmod", "chown", "mkdir", "install", "ditto", "tar", "setfacl"])("classifies a started %s as a filesystem change", async command => {
  const { mkdtemp, mkdir, writeFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const root = await mkdtemp(join(tmpdir(), "inv-"));
  try {
    await mkdir(join(root, "wrap"));
    await writeFile(join(root, "wrap", "cli.ts"), `import { execFile as run } from "node:child_process"; run(${JSON.stringify(command)}, []);`);
    const changes = filesystemChanges(root);
    expect(changes.get("wrap/cli.ts")).toHaveLength(1);
    expect(inventoryFailures(changes, {}, {})).toEqual(["Unclassified filesystem change: wrap/cli.ts"]);
  } finally { await rm(root, { recursive: true, force: true }); }
});


it("classifies namespace starters and their aliases as filesystem changes", async () => {
  const { mkdtemp, mkdir, writeFile, rm } = await import("node:fs/promises");
  const { tmpdir } = await import("node:os");
  const { join } = await import("node:path");
  const root = await mkdtemp(join(tmpdir(), "inv-"));
  const forms = [
    'child.exec("/bin/rm -- fixture")',
    'child.execSync("/bin/chmod -- fixture")',
    'child.spawn("/bin/mv", [])',
    'child.execFile("/usr/bin/tar", [])',
    'const first = child.spawn; const run = first; run("cp", [])',
  ];
  try {
    await mkdir(join(root, "wrap"));
    for (const form of forms) {
      await writeFile(join(root, "wrap", "cli.ts"), `import * as child from "node:child_process"; ${form};`);
      const changes = filesystemChanges(root);
      expect(changes.get("wrap/cli.ts"), form).toHaveLength(1);
      expect(inventoryFailures(changes, {}, {})).toEqual(["Unclassified filesystem change: wrap/cli.ts"]);
    }
  } finally { await rm(root, { recursive: true, force: true }); }
});

it("uninstall traversal classifies its dashboard and watch filesystem consumers", () => {
  expect(ROOT_ENTRIES).toContain("cli/uninstall.ts");
  const changes = filesystemChanges(fileURLToPath(new URL("../../src/", import.meta.url)));
  for (const name of ["cli/dashboard-service.ts", "cli/dashboard-service-state.ts", "cli/castle-wall-watch.ts", "cli/castle-wall-watch-collectors.ts"]) expect(changes.has(name)).toBe(true);
  expect(inventoryFailures(changes)).toEqual([]);
});
