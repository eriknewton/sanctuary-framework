/**
 * Shared reader for "which workflow jobs run the full server test suite".
 *
 * Every job that runs the suite needs the same fixtures provisioned first (the
 * root-owned signer interpreter, the Hermes YAML parser). Those fixtures were
 * hand-mirrored into ci.yml and test-baseline-guard.yml and missed in
 * publish-on-tag.yml twice, so the structure tests that check them derive the
 * job set from one parser here instead of each keeping its own copy.
 */
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { load as loadYaml } from "js-yaml";

export const repoRoot = join(fileURLToPath(import.meta.url), "..", "..", "..", "..");
export const workflowsDir = join(repoRoot, ".github", "workflows");

// The full suite is npm's `test` script however it is spelled: `npm test`, the
// `t`/`tst` aliases, `npm run test`, `npm run-script test`, with any options
// before it (`npm --prefix server test`). `npm run test:<x>` targets a named
// subset and is not the suite. Over-matching only adds a job to the exact-set
// assertions in the tests, which then fail until the job is reviewed and listed.
export const SUITE_COMMAND = /(?:^|[\s;&|(])npm\b[^;&|#]*?\s(?:(?:run|run-script)\s+)?(?:test|tst|t)(?=$|[\s;&|)])/;

export type Step = {
  name?: unknown;
  run?: unknown;
  if?: unknown;
  uses?: unknown;
  with?: Record<string, unknown>;
  "continue-on-error"?: unknown;
  shell?: unknown;
  "working-directory"?: unknown;
};
export type Workflow = { defaults?: unknown; jobs?: Record<string, { defaults?: unknown; steps?: Step[] }> };

/** The executable lines of a step's run script: comment and blank lines removed. */
export function commandLines(step: Step): string[] {
  if (typeof step.run !== "string") return [];
  return step.run.split("\n").map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#"));
}

/** Index of the first step in a job that runs the full suite, or -1. */
export function suiteStepIndex(steps: Step[]): number {
  return steps.findIndex((s) => commandLines(s).some((l) => SUITE_COMMAND.test(l)));
}

/** Every workflow file under .github/workflows, parsed. */
export function loadWorkflows(): Array<{ file: string; source: string; workflow: Workflow }> {
  return readdirSync(workflowsDir)
    .filter((f) => f.endsWith(".yml") || f.endsWith(".yaml"))
    .map((file) => {
      const source = readFileSync(join(workflowsDir, file), "utf8");
      return { file, source, workflow: ((loadYaml(source) ?? {}) as Workflow) };
    });
}
