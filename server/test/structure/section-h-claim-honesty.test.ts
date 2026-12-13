// fail-before-exempt: simplification: Wave 1A feature museum excision
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const REPO_ROOT = join(fileURLToPath(import.meta.url), "..", "..", "..", "..");

function read(relativeToRepoRoot: string): string {
  return readFileSync(join(REPO_ROOT, relativeToRepoRoot), "utf8");
}

describe("Section-H enforcement claim hygiene", () => {
  it("keeps approval aggregator audit op names in a side-effect-free catalog", () => {
    const ops = read("server/src/principal-policy/approval-aggregator-ops.ts");
    const aggregator = read("server/src/principal-policy/approval-aggregator.ts");

    expect(ops).toContain("export const APPROVAL_AGGREGATOR_AUDIT_OPS");
    expect(ops).toContain('RESOLVED: "cross_harness_approval_resolved"');
    expect(aggregator).toContain(
      'import { APPROVAL_AGGREGATOR_AUDIT_OPS } from "./approval-aggregator-ops.js";'
    );
    expect(aggregator).toContain(
      'export { APPROVAL_AGGREGATOR_AUDIT_OPS } from "./approval-aggregator-ops.js";'
    );
  });
});
