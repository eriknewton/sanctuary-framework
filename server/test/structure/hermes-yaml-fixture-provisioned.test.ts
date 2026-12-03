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
// Must match the "Pin the full-suite Python YAML fixture" step in the same three workflows: the
// step's whole executable body is these three lines, so no shell control flow can skip them.
const PIN_BODY = [
  'scripts/ci/retry-with-timeout.sh "pip install (Hermes parser fixture, hash-pinned)" -- \\',
  "python3 -m pip install --only-binary=:all: --require-hashes -r scripts/ci/hermes-parity-requirements.txt",
  'python3 -c "import yaml"',
];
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
    // A fixture step counts only when it cannot be skipped, ignored or run in a non-executing shell:
    // no step condition, no continue-on-error (a failed install would pass while the parser cases
    // skip), and no step `shell:` or workflow/job `defaults` (`bash -n {0}` checks syntax only).
    const noShellDefaults = workflow.defaults === undefined && body?.defaults === undefined;
    const enforced = (s: Step) => noShellDefaults && s.if === undefined
      && s["continue-on-error"] === undefined && s.shell === undefined;
    // Every package token must be a plain Debian package name: an option such as --download-only
    // would be forwarded to apt-get and fetch the package without installing it.
    const plainPackages = (v: unknown) => typeof v === "string"
      && v.trim().split(/\s+/).every((t) => /^[a-z0-9][a-z0-9.+-]*$/.test(t));
    const apt = before.some((s) => enforced(s) && s.uses === APT_ACTION && plainPackages(s.with?.packages)
      && String(s.with?.packages).split(/\s+/).includes(APT_PACKAGE));
    // The pin's whole executable body must be exactly PIN_BODY, as the signer-interpreter check does
    // for its command: a matching line inside `if false`, a heredoc, or after `exit 0` does not count.
    const isPin = (s: Step) => enforced(s) && JSON.stringify(commandLines(s)) === JSON.stringify(PIN_BODY);
    // Every Secret Service step prepends its own venv to PATH, conditional or not (a later one may run
    // when an earlier one is skipped), so the pin must follow the LAST one before the suite.
    let lastSecretAt = -1;
    before.forEach((s, i) => { if (s.uses === SECRET_SERVICE_ACTION) lastSecretAt = i; });
    // Residual (accepted 2026-12-03, review r2): this guard checks the provisioning steps, not every
    // PATH change inside the suite step itself; a suite body that builds and activates a fresh venv
    // before `npm test` would still read as provisioned. No workflow does that; a reviewer of a
    // suite-step edit is the check, and an in-suite PyYAML canary would be the structural fix.
    const pinAt = before.findIndex(isPin);
    const pinAfterSecret = before.findIndex((s, i) => i > lastSecretAt && isPin(s));
    results.push({ job, apt, pin: pinAt >= 0, pinAfterSecretService: pinAfterSecret >= 0 });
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
  const pinLines = PIN_BODY.map((l) => `          ${l}\n`).join("");
  const pin = `      - run: |\n${pinLines}`;
  const suite = `      - run: npm test\n`;
  const job = (body: string) => auditWorkflow((loadYaml(`jobs:\n  t:\n    steps:\n${body}`) ?? {}) as Workflow)[0];
  const fixtures: Array<[string, string, Omit<Audit, "job">]> = [
    ["both fixtures in order", apt + secret + pin + suite, { apt: true, pin: true, pinAfterSecretService: true }],
    ["no fixtures at all", suite, { apt: false, pin: false, pinAfterSecretService: false }],
    ["pin installed before Secret Service", apt + pin + secret + suite, { apt: true, pin: true, pinAfterSecretService: false }],
    ["fixtures after the suite", suite + apt + secret + pin, { apt: false, pin: false, pinAfterSecretService: false }],
    ["apt step skipped by a condition", `      - if: false\n        uses: ${APT_ACTION}\n        with:\n          packages: ${APT_PACKAGE}\n` + secret + pin + suite,
      { apt: false, pin: true, pinAfterSecretService: true }],
    ["pin commented out", apt + secret + `      - run: |\n          # ${PIN_BODY[1]}\n          ${PIN_BODY[2]}\n` + suite,
      { apt: true, pin: false, pinAfterSecretService: false }],
    ["pin wrapped in if false", apt + secret + `      - run: |\n          if false; then\n${pinLines}          fi\n` + suite,
      { apt: true, pin: false, pinAfterSecretService: false }],
    ["pin inside a quoted heredoc", apt + secret + `      - run: |\n          cat <<'EOF'\n${pinLines}          EOF\n` + suite,
      { apt: true, pin: false, pinAfterSecretService: false }],
    ["pin after an early exit", apt + secret + `      - run: |\n          exit 0\n${pinLines}` + suite,
      { apt: true, pin: false, pinAfterSecretService: false }],
    ["pin allowed to fail", apt + secret + `      - continue-on-error: true\n        run: |\n${pinLines}` + suite,
      { apt: true, pin: false, pinAfterSecretService: false }],
    ["pin run under a syntax-only shell", apt + secret + `      - shell: bash -n {0}\n        run: |\n${pinLines}` + suite,
      { apt: true, pin: false, pinAfterSecretService: false }],
    ["apt package list carrying an apt option", `      - uses: ${APT_ACTION}\n        with:\n          packages: python3-yaml --download-only\n` + secret + pin + suite,
      { apt: false, pin: true, pinAfterSecretService: true }],
    ["skipped Secret Service, pin, then a real Secret Service", apt + `      - if: false\n        uses: ${SECRET_SERVICE_ACTION}\n` + pin + secret + suite,
      { apt: true, pin: true, pinAfterSecretService: false }],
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
