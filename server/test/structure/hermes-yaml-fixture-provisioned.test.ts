/**
 * Every workflow job that runs the full server test suite must install the
 * Hermes YAML parser fixtures first: the system python3-yaml package and the
 * hash-pinned PyYAML for the bare python3 on PATH.
 *
 * Without them the Hermes real-parser tests skip rather than fail, so a job
 * that forgets them still goes green with less coverage than the merge gate.
 * publish-on-tag.yml shipped that way through 1.9.0-rc.5 while ci.yml and
 * test-baseline-guard.yml had both steps. This test derives the suite-running
 * jobs from the parsed workflows and requires both steps, in order, before the
 * suite step of the same job.
 */
import { describe, expect, it } from "vitest";
import { load as loadYaml } from "js-yaml";
import { commandLines, loadWorkflows, suiteStepIndex, type Step, type Workflow } from "./workflow-suite-jobs";

// Must match the "Install the system Hermes YAML parser fixture" step in ci.yml,
// test-baseline-guard.yml and publish-on-tag.yml.
const APT_ACTION = "./.github/actions/apt-install-resilient";
const APT_PACKAGE = "python3-yaml";
// Must match the "Pin the full-suite Python YAML fixture" step in the same three workflows.
const PIN_INSTALL = "python3 -m pip install --only-binary=:all: --require-hashes -r scripts/ci/hermes-parity-requirements.txt";
const PIN_PROBE = 'python3 -c "import yaml"';
const SECRET_SERVICE_ACTION = "./.github/actions/setup-linux-secret-service";

type Audit = { job: string; apt: boolean; pin: boolean; pinAfterSecretService: boolean };

/** Every suite-running job in one workflow, with whether each fixture step precedes the suite. */
export function auditWorkflow(workflow: Workflow): Audit[] {
  const results: Audit[] = [];
  for (const [job, body] of Object.entries(workflow.jobs ?? {})) {
    const steps: Step[] = body?.steps ?? [];
    const suiteAt = suiteStepIndex(steps);
    if (suiteAt < 0) continue;
    const before = steps.slice(0, suiteAt);
    // A fixture step counts only when unconditional, so a step condition cannot skip it.
    const apt = before.some((s) => s.if === undefined && s.uses === APT_ACTION
      && typeof s.with?.packages === "string" && s.with.packages.split(/\s+/).includes(APT_PACKAGE));
    const pinAt = before.findIndex((s) => s.if === undefined
      && commandLines(s).includes(PIN_PROBE)
      && commandLines(s).includes(PIN_INSTALL));
    // The Secret Service action prepends its own venv to PATH, so a pin installed before it
    // lands in a python3 the suite no longer runs.
    const secretAt = before.findIndex((s) => s.uses === SECRET_SERVICE_ACTION);
    results.push({ job, apt, pin: pinAt >= 0, pinAfterSecretService: pinAt >= 0 && pinAt > secretAt });
  }
  return results;
}

const audited = loadWorkflows().flatMap(({ file, workflow }) => auditWorkflow(workflow).map((r) => ({ file, ...r })));

describe("Hermes YAML parser fixtures are installed before every server suite run", () => {
  it("the suite-running jobs are exactly the known set (a new one must be added here deliberately)", () => {
    expect(audited.map((r) => `${r.file}#${r.job}`).sort()).toEqual([
      "ci.yml#test",
      "publish-on-tag.yml#build-release",
      "test-baseline-guard.yml#test-baseline-guard",
    ]);
  });

  for (const r of audited) {
    it(`${r.file} job ${r.job} installs python3-yaml and pins PyYAML after Secret Service, before the suite`, () => {
      expect({ apt: r.apt, pin: r.pin, pinAfterSecretService: r.pinAfterSecretService })
        .toEqual({ apt: true, pin: true, pinAfterSecretService: true });
    });
  }

  // Negative fixtures: shapes that must not count as provisioned.
  const apt = `      - uses: ${APT_ACTION}\n        with:\n          packages: ${APT_PACKAGE}\n`;
  const secret = `      - uses: ${SECRET_SERVICE_ACTION}\n`;
  const pin = `      - run: |\n          ${PIN_INSTALL}\n          ${PIN_PROBE}\n`;
  const suite = `      - run: npm test\n`;
  const job = (body: string) => auditWorkflow((loadYaml(`jobs:\n  t:\n    steps:\n${body}`) ?? {}) as Workflow)[0];
  const fixtures: Array<[string, string, Omit<Audit, "job">]> = [
    ["both fixtures in order", apt + secret + pin + suite, { apt: true, pin: true, pinAfterSecretService: true }],
    ["no fixtures at all", suite, { apt: false, pin: false, pinAfterSecretService: false }],
    ["pin installed before Secret Service", apt + pin + secret + suite, { apt: true, pin: true, pinAfterSecretService: false }],
    ["fixtures after the suite", suite + apt + secret + pin, { apt: false, pin: false, pinAfterSecretService: false }],
    ["apt step skipped by a condition", `      - if: false\n        uses: ${APT_ACTION}\n        with:\n          packages: ${APT_PACKAGE}\n` + secret + pin + suite,
      { apt: false, pin: true, pinAfterSecretService: true }],
    ["pin commented out", apt + secret + `      - run: |\n          # ${PIN_INSTALL}\n          ${PIN_PROBE}\n` + suite,
      { apt: true, pin: false, pinAfterSecretService: false }],
    ["apt installs a different package", `      - uses: ${APT_ACTION}\n        with:\n          packages: python3-yaml-dev\n` + secret + pin + suite,
      { apt: false, pin: true, pinAfterSecretService: true }],
  ];
  for (const [label, body, expected] of fixtures) {
    it(`audit fixture: ${label}`, () => {
      const { job: _job, ...rest } = job(body);
      expect(rest).toEqual(expected);
    });
  }
});
