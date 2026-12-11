// fail-before-exempt: this file checks the release workflow's Node pin, which changes with it; it reads no server source.
/** Structural security gate for the manual npm release workflow. */
import { describe, expect, it } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import { load as loadYaml } from "js-yaml";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = join(fileURLToPath(import.meta.url), "..", "..", "..", "..");
const workflow = readFileSync(join(repoRoot, ".github", "workflows", "publish-on-tag.yml"), "utf8");

function job(name: string): string {
  const names = ["validate-intent", "build-release", "sign-release", "stage-release", "publish-release", "finalize-release"];
  const position = names.indexOf(name);
  if (position < 0) throw new Error(`unknown job ${name}`);
  const startMarker = `\n  ${name}:\n`;
  const start = workflow.indexOf(startMarker);
  if (start < 0) throw new Error(`job ${name} not found`);
  const nextName = names[position + 1];
  const end = nextName ? workflow.indexOf(`\n  ${nextName}:\n`, start + startMarker.length) : workflow.length;
  return workflow.slice(start + startMarker.length, end);
}

function occurrences(source: string, needle: string): number {
  return source.split(needle).length - 1;
}

function runBodies(source: string): string[] {
  const lines = source.split("\n");
  const bodies: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    const match = /^ {8}run:\s*(.*)$/.exec(lines[i]);
    if (!match) continue;
    const body = [match[1]];
    while (i + 1 < lines.length && (lines[i + 1].trim() === "" || /^ {10}/.test(lines[i + 1]))) {
      body.push(lines[++i]);
    }
    bodies.push(body.join("\n"));
  }
  return bodies;
}

describe("publish workflow trust zones", () => {
  const validate = job("validate-intent");
  const build = job("build-release");
  const sign = job("sign-release");
  const stage = job("stage-release");
  const publish = job("publish-release");
  const finalize = job("finalize-release");

  it("parses all six real jobs (anti-vacuity)", () => {
    expect(validate).toContain("Validate version shape without source code");
    expect(build).toContain("Pack once");
    expect(sign).toContain("Sign artifact and prove pinned-key custody");
    expect(stage).toContain("stage private GitHub release");
    expect(publish).toContain("Publish or verify already-published exact tarball");
    expect(finalize).toContain("make signed GitHub release visible");
  });

  it("orders the trust zones through explicit needs edges", () => {
    expect(build).toContain("needs: validate-intent");
    expect(sign).toContain("needs: build-release");
    expect(stage).toContain("needs: [build-release, sign-release]");
    expect(publish).toContain("needs: [build-release, sign-release, stage-release]");
    expect(finalize).toContain("needs: [build-release, publish-release]");
  });

  it("resolves source only through the exact immutable tag namespace", () => {
    expect(build).toContain("ref: refs/tags/v${{ inputs.version }}");
    expect(build).not.toContain("ref: v${{ inputs.version }}");
    expect(build).toContain("persist-credentials: false");
    expect(build).toContain("Checkout executing workflow pin surface");
    expect(build).toContain("ref: ${{ github.workflow_sha }}");
    expect(build).toContain("path: trusted-workflow");
  });

  it("maps the signing secret exactly once and only in the isolated signer", () => {
    expect(occurrences(workflow, "secrets.RELEASE_SIGNING_KEY")).toBe(1);
    expect(sign).toContain("RELEASE_SIGNING_KEY: ${{ secrets.RELEASE_SIGNING_KEY }}");
    for (const zone of [validate, build, stage, publish, finalize]) {
      expect(zone).not.toContain("RELEASE_SIGNING_KEY");
    }
    expect(sign).not.toMatch(/\bnpm\s+(?:ci|install|exec|run)\b/);
    expect(sign).not.toMatch(/\bpip(?:3)?\s+install\b/);
    expect(sign).not.toContain("uses: ./");
    expect(sign).toContain("persist-credentials: false");
    expect(sign).toContain("scripts/release-artifact-lib.mjs\n            scripts/sign-release-artifact.mjs\n            scripts/verify-release-artifact.mjs");
    expect(sign).toContain("sparse-checkout-cone-mode: false");
    expect(sign).not.toContain("sparse-checkout: scripts\n");
    expect(sign).toContain("Use pinned Node.js for isolated signing");
    expect(sign).toContain("node-version: 24.24.0");
  });

  it("never combines repository-write and npm-OIDC authority", () => {
    for (const zone of [validate, build, sign, stage, publish, finalize]) {
      expect(zone.includes("contents: write") && zone.includes("id-token: write")).toBe(false);
    }
    expect(stage).toContain("contents: write");
    expect(finalize).toContain("contents: write");
    expect(publish).toContain("id-token: write");
    expect(publish).toContain("contents: read");
  });

  it("packs once, then signs and repeatedly verifies the named artifact", () => {
    expect(occurrences(workflow, "npm pack")).toBe(1);
    expect(sign).toContain("sign-release-artifact.mjs");
    expect(occurrences(workflow, "verify-release-artifact.mjs")).toBeGreaterThanOrEqual(5);
    const exactTarball = 'release/sanctuary-framework-mcp-server-${RELEASE_VERSION}.tgz';
    expect(sign).toContain(exactTarball);
    expect(stage).toContain(exactTarball);
    expect(publish).toContain(exactTarball);
    expect(workflow).not.toMatch(/needs\.build-release\.outputs\.(?:tarball|version|dist_tag)/);
    expect(occurrences(workflow, "needs.build-release.outputs.source_sha")).toBe(2);
  });

  it("stages privately before npm and finalizes only after npm", () => {
    expect(stage).toMatch(/gh release create "\$TAG" --draft .*--verify-tag/);
    expect(stage).toContain('--target "$SOURCE_SHA"');
    expect(stage).toContain("release/release-manifest.json");
    expect(stage).toContain('release/sanctuary-framework-mcp-server-${RELEASE_VERSION}.tgz');
    expect(finalize).toContain("gh release edit \"$TAG\" --draft=false");
    expect(finalize).toContain("gh release edit \"$TAG\" --draft=false --latest");
    expect(stage).toContain("expected_assets=");
    expect(stage).toContain("became public while assets were being staged");
    expect(stage).toContain("Use pinned Node.js for staged artifact verification");
    expect(stage).toContain("node-version: 24.24.0");
    expect(finalize).toContain("expected_assets=");
    expect(finalize).toContain("gh release download \"$TAG\"");
    expect(finalize).toContain("Use pinned Node.js for final artifact verification");
    expect(finalize).toContain("node-version: 24.24.0");
    expect(finalize).toContain("node scripts/verify-release-artifact.mjs");
    expect(finalize.indexOf("verify-release-artifact.mjs")).toBeLessThan(finalize.indexOf("gh release edit"));
  });

  it("checks out only the trusted verifier and runs no package lifecycle scripts in the OIDC publisher", () => {
    expect(publish).toContain("actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1");
    expect(publish).toContain("ref: ${{ github.workflow_sha }}");
    expect(publish).toContain("persist-credentials: false");
    expect(publish).toContain("scripts/release-artifact-lib.mjs\n            scripts/verify-release-artifact.mjs");
    expect(publish).not.toContain("release/verify-release-artifact.mjs");
    expect(publish).not.toContain("uses: ./");
    expect(publish).toContain("--ignore-scripts");
    expect(publish).toContain("--provenance");
    expect(publish.indexOf("verify-release-artifact.mjs")).toBeLessThan(publish.indexOf("npm publish"));
    expect(occurrences(publish, "npm publish")).toBe(1);
    // The publish argument must be an explicit relative path (./...): a bare "dir/file.tgz"
    // is parsed by npm as a GitHub owner/repo shorthand and turns into a git fetch.
    expect(publish).toMatch(/tarball="\.\/release\/sanctuary-framework-mcp-server-\$\{RELEASE_VERSION\}\.tgz"/);
  });

  it("supports both failed-job and all-job reruns without changing artifact identity", () => {
    expect(workflow).not.toContain("github.run_attempt");
    expect(occurrences(workflow, "name: unsigned-release-${{ github.run_id }}")).toBe(2);
    expect(occurrences(workflow, "name: signed-release-${{ github.run_id }}")).toBe(3);
    expect(occurrences(workflow, "overwrite: true")).toBe(2);
  });

  it("does not interpolate dispatch or build output data into a run script", () => {
    const bodies = runBodies(workflow);
    const rawRunKeys = workflow.match(/^\s*run:\s*/gm) ?? [];
    // Exact count is deliberate: adding or removing a shell step requires this
    // security inventory to move with it, so parser coverage cannot drift.
    // 22 = 20 prior steps + the root-owned signer interpreter provisioning step + the Hermes
    // PyYAML pin step (neither interpolates any data).
    expect(bodies).toHaveLength(22);
    expect(rawRunKeys).toHaveLength(22);
    expect(bodies).toHaveLength(rawRunKeys.length);
    for (const body of bodies) {
      // Shell expressions are categorically forbidden. This covers direct
      // inputs, github.event.inputs aliases, future event payload aliases, and
      // untrusted outputs without maintaining an attacker-controlled allowlist.
      expect(body).not.toContain("${{");
    }
    expect(validate).toContain('[[ "$RELEASE_VERSION" =~');
  });

  it("pins the hosted runner and release Node runtime", () => {
    expect(workflow).not.toContain("runs-on: ubuntu-latest");
    expect(occurrences(workflow, "runs-on: ubuntu-24.04")).toBe(6);
    expect(occurrences(workflow, "node-version: 24.24.0")).toBe(6);
  });

  it("gates workflow/client release-key parity before signing", () => {
    expect(build).toContain("npm run check:release-key-parity");
    expect(build.indexOf("Release trust checks before dependency execution")).toBeLessThan(build.indexOf("Install dependencies"));
    expect(build).toContain("executing workflow key differs from tagged product key");
    expect(build).toContain("matches.length!==1");
    expect(build).toContain("node trusted-workflow/scripts/check-release-action-pins.mjs --workflows-dir trusted-workflow/.github/workflows");
  });

  it("binds staging and finalization to the exact commit built from the tag", () => {
    expect(build).toContain('echo "sha=$(git rev-parse HEAD)"');
    expect(stage).toContain("SOURCE_SHA: ${{ needs.build-release.outputs.source_sha }}");
    expect(finalize).toContain("SOURCE_SHA: ${{ needs.build-release.outputs.source_sha }}");
    expect(workflow).not.toContain("git ls-remote");
    expect(occurrences(stage, 'gh api "repos/${GH_REPO}/git/ref/tags/${TAG}"')).toBe(2);
    expect(occurrences(finalize, 'gh api "repos/${GH_REPO}/git/ref/tags/${TAG}"')).toBe(2);
    expect(stage).toContain('gh api "repos/${GH_REPO}/git/tags/${resolved}"');
    expect(stage).toContain('gh api "repos/${GH_REPO}/git/tags/${post_stage_sha}"');
    expect(finalize).toContain('gh api "repos/${GH_REPO}/git/tags/${resolved}"');
    expect(finalize).toContain('gh api "repos/${GH_REPO}/git/tags/${final_sha}"');
    expect(occurrences(workflow, '[[ "$object_type" == commit')).toBe(4);
    expect(occurrences(workflow, "::error::GitHub API failed")).toBe(8);
    expect(stage).toContain("moved while the draft release was being staged");
    expect(finalize).toContain('[[ "$final_sha" == "$SOURCE_SHA" ]]');
  });
});

// Release credentials are environment secrets of `release` (approval required;
// main and v* tags only). Must match the `environment: release` lines in
// publish-on-tag.yml and castle-wall-macos-release.yml and the environment
// section of .github/RELEASING.md.
//
// The classifier parses YAML rather than slicing text: a comment after `jobs:`,
// an unusual indent or a bracketed secret name must not hide a credential read
// from this gate. Anything it cannot classify counts as a credential read, so a
// new shape fails here instead of passing silently.

type Mapping = Record<string, unknown>;

function isMapping(value: unknown): value is Mapping {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function strings(value: unknown, out: string[] = []): string[] {
  if (typeof value === "string") out.push(value);
  else if (Array.isArray(value)) for (const item of value) strings(item, out);
  else if (isMapping(value)) for (const [key, item] of Object.entries(value)) {
    out.push(key);
    strings(item, out);
  }
  return out;
}

// Every `${{ }}` expression body in a string, found the way GitHub's runner
// finds them: `}}` inside a single-quoted literal (where `''` is an escaped
// quote) does not close the expression. An expression left open runs to the end
// of the string, so a malformed one is still scanned rather than skipped.
function expressionBodies(text: string): string[] {
  const bodies: string[] = [];
  let at = text.indexOf("${{");
  while (at >= 0) {
    let i = at + 3;
    let inString = false;
    while (i < text.length) {
      if (inString) {
        if (text[i] === "'" && text[i + 1] === "'") i += 2;
        else if (text[i] === "'") { inString = false; i++; }
        else i++;
      } else if (text[i] === "'") { inString = true; i++; }
      else if (text[i] === "}" && text[i + 1] === "}") break;
      else i++;
    }
    bodies.push(text.slice(at + 3, i));
    at = text.indexOf("${{", i + 2);
  }
  return bodies;
}

// True when any expression names `secrets` other than as the per-run
// GITHUB_TOKEN (dot or bracket form, any case or spacing).
function readsReleaseSecret(value: unknown): boolean {
  const tokenRef = /\bsecrets\s*(?:\.\s*GITHUB_TOKEN\b|\[\s*['"]GITHUB_TOKEN['"]\s*\])/gi;
  for (const text of strings(value)) {
    for (const body of expressionBodies(text)) {
      if (/\bsecrets\b/i.test(body.replace(tokenRef, ""))) return true;
    }
  }
  return false;
}

// GitHub matches workflow keywords and permission values without regard to
// case, so every lookup here does too; `Permissions: WRITE-ALL` must not hide.
function field(map: Mapping, name: string): unknown {
  for (const [key, value] of Object.entries(map)) {
    if (key.toLowerCase() === name) return value;
  }
  return undefined;
}

function environmentName(job: Mapping): string | undefined {
  const env = field(job, "environment");
  if (typeof env === "string") return env;
  if (isMapping(env)) {
    const name = field(env, "name");
    if (typeof name === "string") return name;
  }
  return undefined;
}

// Whether a permissions value grants id-token: write. Only the known-safe shapes
// read as "no": `read-all`, or a mapping whose every value is read, write or
// none and whose id-token (if present) is read or none; an empty mapping `{}`
// therefore reads as "no". Anything else, including an empty string or a null
// value, counts as a grant (fail closed). `undefined` means "no
// block here" and is decided by the caller.
const PERMISSION_LEVELS = new Set(["read", "write", "none"]);
function grantsIdToken(perms: unknown): boolean {
  if (typeof perms === "string") return perms.toLowerCase() !== "read-all";
  if (!isMapping(perms)) return true;
  for (const value of Object.values(perms)) {
    if (typeof value !== "string" || !PERMISSION_LEVELS.has(value.toLowerCase())) return true;
  }
  const idToken = field(perms, "id-token");
  return typeof idToken === "string" && idToken.toLowerCase() === "write";
}

interface CredentialScan {
  jobs: Map<string, Mapping>;
  workflowLevelRead: boolean;
  credentialJobs: string[];
  oidcJobs: string[];
}

function scanWorkflow(source: string): CredentialScan {
  const doc = loadYaml(source);
  if (!isMapping(doc)) throw new Error("workflow is not a mapping");
  const jobsField = field(doc, "jobs");
  if (!isMapping(jobsField)) throw new Error("workflow has no jobs mapping");
  const jobs = new Map<string, Mapping>();
  for (const [name, job] of Object.entries(jobsField)) {
    if (!isMapping(job)) throw new Error(`job ${name} is not a mapping`);
    jobs.set(name, job);
  }
  const workflowLevel = Object.fromEntries(Object.entries(doc).filter(([key]) => key.toLowerCase() !== "jobs"));
  // A job with no permissions block inherits the workflow's, and `write-all`
  // at either level includes id-token: write.
  const workflowPerms = field(doc, "permissions");
  const workflowOidc = workflowPerms !== undefined && grantsIdToken(workflowPerms);
  const credentialJobs: string[] = [];
  const oidcJobs: string[] = [];
  for (const [name, job] of jobs) {
    // A reusable-workflow call passes secrets through its `secrets` key
    // (`inherit` or a map), which is a credential read whatever it names.
    if (readsReleaseSecret(job) || field(job, "secrets") !== undefined) credentialJobs.push(name);
    const perms = field(job, "permissions");
    if (perms === undefined ? workflowOidc : grantsIdToken(perms)) oidcJobs.push(name);
  }
  return { jobs, workflowLevelRead: readsReleaseSecret(workflowLevel), credentialJobs, oidcJobs };
}

describe("release credential classifier catches every known way to read a secret", () => {
  const cases: Array<[string, string]> = [
    ["comment after jobs:", "on: push\njobs: # helper\n  h:\n    runs-on: x\n    steps:\n      - run: echo ${{ secrets.RELEASE_SIGNING_KEY }}\n"],
    ["bracket form", "on: push\njobs:\n  h:\n    runs-on: x\n    steps:\n      - run: echo ${{ secrets['RELEASE_SIGNING_KEY'] }}\n"],
    ["toJSON of all secrets", "on: push\njobs:\n  h:\n    runs-on: x\n    steps:\n      - run: echo '${{ toJSON(secrets) }}'\n"],
    ["reusable workflow inherit", "on: push\njobs:\n  h:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n"],
    ["four-space indent", "on: push\njobs:\n    h:\n        runs-on: x\n        env:\n            K: ${{ secrets.APPLE_TEAM_ID }}\n        steps:\n            - run: echo\n"],
  ];
  for (const [label, source] of cases) {
    it(`flags a job that reads a secret: ${label}`, () => {
      expect(scanWorkflow(source).credentialJobs).toEqual(["h"]);
    });
  }

  it("flags a secret read hidden behind }} inside a quoted literal, in a job and at workflow level", () => {
    const expr = "${{ '}}' && secrets.RELEASE_SIGNING_KEY }}";
    expect(scanWorkflow(`on: push\njobs:\n  h:\n    runs-on: x\n    env:\n      K: "${expr}"\n    steps:\n      - run: echo\n`).credentialJobs).toEqual(["h"]);
    expect(scanWorkflow(`on: push\nenv:\n  K: "${expr}"\njobs:\n  h:\n    runs-on: x\n    steps:\n      - run: echo\n`).workflowLevelRead).toBe(true);
    expect(scanWorkflow("on: push\njobs:\n  h:\n    runs-on: x\n    steps:\n      - run: echo ${{ 'it''s }}' && secrets.APPLE_TEAM_ID }}\n").credentialJobs).toEqual(["h"]);
  });

  it("counts OIDC inherited from workflow-level write-all, and honors a job-level override", () => {
    const base = "on: push\npermissions: write-all\njobs:\n  inherits:\n    runs-on: x\n    steps:\n      - run: echo\n  overrides:\n    runs-on: x\n    permissions:\n      contents: read\n    steps:\n      - run: echo\n";
    expect(scanWorkflow(base).oidcJobs).toEqual(["inherits"]);
    const mapping = base.replace("permissions: write-all", "permissions:\n  id-token: write");
    expect(scanWorkflow(mapping).oidcJobs).toEqual(["inherits"]);
  });

  it("reads keywords and permission values without regard to case", () => {
    expect(scanWorkflow("on: push\nPermissions: WRITE-ALL\njobs:\n  h:\n    runs-on: x\n    steps:\n      - run: echo\n").oidcJobs).toEqual(["h"]);
    expect(scanWorkflow("on: push\njobs:\n  h:\n    runs-on: x\n    permissions:\n      ID-TOKEN: Write\n    steps:\n      - run: echo\n").oidcJobs).toEqual(["h"]);
    expect(scanWorkflow("on: push\njobs:\n  h:\n    uses: ./.github/workflows/x.yml\n    Secrets: inherit\n").credentialJobs).toEqual(["h"]);
    expect(scanWorkflow("on: push\njobs:\n  h:\n    runs-on: x\n    permissions: read-all\n    steps:\n      - run: echo\n").oidcJobs).toEqual([]);
  });

  it("treats any unrecognized permissions shape as an OIDC grant", () => {
    const job = (perms: string) => `on: push\njobs:\n  h:\n    runs-on: x\n    permissions:${perms}\n    steps:\n      - run: echo\n`;
    for (const perms of ["", ' ""', " write-al", "\n      id-token: unexpected", "\n      contents: [write]", " [read-all]"]) {
      expect(scanWorkflow(job(perms)).oidcJobs, JSON.stringify(perms)).toEqual(["h"]);
    }
    for (const perms of [" {}", " read-all", "\n      contents: read\n      id-token: none", "\n      id-token: read"]) {
      expect(scanWorkflow(job(perms)).oidcJobs, JSON.stringify(perms)).toEqual([]);
    }
  });

  it("flags a secret read at workflow level, which every job inherits", () => {
    const scan = scanWorkflow("on: push\nenv:\n  K: ${{ secrets.NPM_TOKEN }}\njobs:\n  h:\n    runs-on: x\n    steps:\n      - run: echo\n");
    expect(scan.workflowLevelRead).toBe(true);
  });

  it("does not flag the per-run GITHUB_TOKEN or the word secrets in plain text", () => {
    const scan = scanWorkflow("on: push\njobs:\n  h:\n    runs-on: x\n    steps:\n      - run: echo no secrets here ${{ secrets.GITHUB_TOKEN }}\n");
    expect(scan.credentialJobs).toEqual([]);
  });
});

describe("release credentials stay inside the release environment", () => {
  const workflowsDir = join(repoRoot, ".github", "workflows");
  // Every workflow file, so a new job that reads a release secret outside the
  // environment fails here rather than only in review (full set, not a sample).
  const files = readdirSync(workflowsDir).filter((f) => /\.ya?ml$/.test(f)).sort();
  const scans = new Map(files.map((f) => [f, scanWorkflow(readFileSync(join(workflowsDir, f), "utf8"))]));
  const credentialJobs = [...scans].flatMap(([file, scan]) => scan.credentialJobs.map((name) => `${file}#${name}`));

  it("finds the two jobs that read a release secret (anti-vacuity)", () => {
    expect(credentialJobs.sort()).toEqual([
      "castle-wall-macos-release.yml#build-sign-notarize",
      "publish-on-tag.yml#sign-release",
    ]);
  });

  it("reads no secret at workflow level in any workflow", () => {
    expect([...scans].filter(([, scan]) => scan.workflowLevelRead).map(([file]) => file)).toEqual([]);
  });

  it("runs every job that reads a release secret in the release environment", () => {
    for (const id of credentialJobs) {
      const [file, name] = id.split("#");
      expect(environmentName(scans.get(file)!.jobs.get(name)!), id).toBe("release");
    }
  });

  // npm's trusted-publisher entry binds this workflow file and the environment,
  // not a job id, so publish-release must be the only job here that can mint an
  // OIDC token.
  it("gives an OIDC token to publish-release alone, in the release environment", () => {
    const scan = scans.get("publish-on-tag.yml")!;
    expect(scan.oidcJobs).toEqual(["publish-release"]);
    expect(environmentName(scan.jobs.get("publish-release")!)).toBe("release");
  });
});
