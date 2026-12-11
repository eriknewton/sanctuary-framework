import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { filesystemChanges, inventoryFailures, PENDING } from "./operator-filesystem-inventory.js";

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
