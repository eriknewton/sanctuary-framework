/**
 * End-to-end fixture tests for the shipped `.githooks/pre-push` floor rules
 * (Rule (a): passing count vs. the pushed commit's own `.test-baseline`;
 * Rule (b), round 3 correction: the pushed floor vs. the PREVIOUS floor for
 * the ref being updated, read from git's own pre-push stdin remote SHA -
 * never from a local `origin/main` that may be stale), the commit-binding
 * check (including the `^{commit}` peel that lets an annotated tag pointing
 * at HEAD bind), the untracked-file check across both vitest include roots,
 * and the skip-worktree refusal.
 *
 * These invoke the REAL shipped hook file as a subprocess against a
 * throwaway git repo fixture (never the developer's own repo) with a
 * controlled pre-push stdin line and a fake `origin` remote (a
 * `git clone --bare` of the same fixture, so `git fetch origin main` works
 * fully offline). The 15-to-19-minute real `npm test` is replaced with
 * `SANCTUARY_PREPUSH_TEST_CMD`, an env var the hook honors ONLY for this
 * purpose (see the invariant comment at its call site in
 * .githooks/pre-push) - it is never read as meaningful by CI or an
 * operator's real push.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { scrubGitRedirectEnv } from "../setup/git-env-scrub.js";
import { fileURLToPath } from "node:url";

const HOOK_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  ".githooks",
  "pre-push",
);

const REAL_GATE2B_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "scripts",
  "gate2b-check.sh",
);

const REAL_PARSE_VITEST_SUMMARY_PATH = resolve(
  dirname(fileURLToPath(import.meta.url)),
  "..",
  "..",
  "..",
  "scripts",
  "parse-vitest-summary.sh",
);

const ZERO_SHA = "0".repeat(40);
const UNRESOLVABLE_SHA = "1234567890abcdef1234567890abcdef12345678";

// Isolation: never let git commands wander into a real repo (see
// install-hooks.test.ts's "real git worktree" test for the incident this
// mirrors) and never touch the operator's global git config.
function gitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  // The keychain chokepoint refuses inside any child that inherits VITEST;
  // test/wrap/keychain-exec-guard.test.ts requires every spawned env to carry it.
  env.VITEST = process.env.VITEST ?? "true";
  // One list: scripts/git-redirect-env-keys.json via test/setup/git-env-scrub.ts.
  scrubGitRedirectEnv(env);
  env.GIT_CONFIG_GLOBAL = "/dev/null";
  env.GIT_CONFIG_SYSTEM = "/dev/null";
  return env;
}

function git(args: string[], cwd: string, env = gitEnv()): string {
  return execFileSync("git", args, { cwd, encoding: "utf8", env }).trim();
}

/**
 * Build a two-commit fixture repo: commit1 (pushed to a bare `origin` as
 * `main`, carrying `baselineMain`) and commit2 (the local HEAD, unpushed,
 * carrying `baselineHead`). Both commits carry the fixed gate2b machinery
 * (the real shipped `scripts/gate2b-check.sh` plus a trivial fixture
 * `count-vitest-test-files.mjs` stub that always reports 3 files, and a
 * `server/package.json` whose "test" script matches gate2b's supported
 * invocation) so a push that reaches the test-run step can complete
 * end-to-end without a real vitest install.
 */
function buildRepo(opts: {
  // A string carries a count past Number.MAX_SAFE_INTEGER exactly.
  baselineMain: number | string;
  baselineHead: number | string;
}): { repoDir: string; originDir: string; mainSha: string; headSha: string } {
  const tmpRoot = fs.mkdtempSync(
    path.join(os.tmpdir(), "sanctuary-prepush-fixture-"),
  );
  const originDir = path.join(tmpRoot, "origin.git");
  const repoDir = path.join(tmpRoot, "repo");
  fs.mkdirSync(repoDir, { recursive: true });

  git(["init", "--quiet", "-b", "main"], repoDir);
  git(["config", "--local", "user.email", "test@example.com"], repoDir);
  git(["config", "--local", "user.name", "Test"], repoDir);

  fs.mkdirSync(path.join(repoDir, "scripts"), { recursive: true });
  fs.mkdirSync(path.join(repoDir, "server", "scripts"), { recursive: true });
  fs.copyFileSync(
    REAL_GATE2B_PATH,
    path.join(repoDir, "scripts", "gate2b-check.sh"),
  );
  fs.copyFileSync(
    REAL_PARSE_VITEST_SUMMARY_PATH,
    path.join(repoDir, "scripts", "parse-vitest-summary.sh"),
  );
  fs.writeFileSync(
    path.join(repoDir, "server", "scripts", "count-vitest-test-files.mjs"),
    "process.stdout.write('3\\n');\n",
    "utf8",
  );
  fs.writeFileSync(
    path.join(repoDir, "server", "package.json"),
    JSON.stringify({ scripts: { test: "vitest run" } }, null, 2),
    "utf8",
  );
  fs.writeFileSync(path.join(repoDir, "f.txt"), "v1\n", "utf8");
  fs.writeFileSync(
    path.join(repoDir, ".test-baseline"),
    `${opts.baselineMain}\n`,
    "utf8",
  );
  git(["add", "-A"], repoDir);
  git(["commit", "--quiet", "--no-verify", "-m", "c1"], repoDir);
  const mainSha = git(["rev-parse", "HEAD"], repoDir);

  // Publish commit1 to a bare origin BEFORE commit2, so origin's tip is
  // exactly commit1 - the "previous tip" this file's Rule (b) tests probe.
  execFileSync("git", ["clone", "--quiet", "--bare", repoDir, originDir], {
    env: { ...gitEnv(), VITEST: process.env.VITEST ?? "true" },
  });
  git(["remote", "add", "origin", originDir], repoDir);

  fs.writeFileSync(
    path.join(repoDir, ".test-baseline"),
    `${opts.baselineHead}\n`,
    "utf8",
  );
  // Always touch a second file too, so commit2 is non-empty even when
  // baselineHead equals baselineMain (an equal-floor fixture would
  // otherwise leave nothing to commit).
  fs.writeFileSync(path.join(repoDir, "f.txt"), "v2\n", "utf8");
  git(["add", "-A"], repoDir);
  git(["commit", "--quiet", "--no-verify", "-m", "c2"], repoDir);
  const headSha = git(["rev-parse", "HEAD"], repoDir);

  return { repoDir, originDir, mainSha, headSha };
}

/** Stub `npm test` output that satisfies gate2b (3 files) and Rule (a) (50 passed). */
const ACCEPTED_TEST_STUB =
  "printf 'Test Files  3 passed (3)\\nTests  50 passed (50)\\n'";

function runHook(
  repoDir: string,
  stdinLine: string,
  extraEnv: NodeJS.ProcessEnv = {},
): { status: number | null; stdout: string; stderr: string } {
  // git invokes the hook as `pre-push <remote-name> <remote-url>`; the hook reads $1.
  const result = spawnSync("bash", [HOOK_PATH, "origin", "origin"], {
    cwd: repoDir,
    input: stdinLine,
    encoding: "utf8",
    env: {
      ...gitEnv(),
      VITEST: process.env.VITEST ?? "true",
      SANCTUARY_PREPUSH_TEST_CMD: ACCEPTED_TEST_STUB,
      ...extraEnv,
    },
  });
  return {
    status: result.status,
    stdout: result.stdout ?? "",
    stderr: result.stderr ?? "",
  };
}

describe(".githooks/pre-push floor rules (end-to-end fixture)", () => {
  let cleanupDirs: string[] = [];

  beforeEach(() => {
    cleanupDirs = [];
  });

  afterEach(() => {
    for (const dir of cleanupDirs) {
      fs.rmSync(path.dirname(dir), { recursive: true, force: true });
    }
  });

  function track(repoDir: string) {
    cleanupDirs.push(repoDir);
  }

  it("(i) refuses a pushed floor lower than the live remote tip's floor, naming both numbers", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 10,
      baselineHead: 5,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("BELOW THE PREVIOUS FLOOR");
    expect(stderr).toContain("10");
    expect(stderr).toContain("5");
  });

  it("(ii) accepts a pushed floor equal to the live remote tip's floor", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 10,
      baselineHead: 10,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).toBe(0);
    expect(stderr).toContain("All baseline-guard checks passed");
  });

  it("(iii) refuses when the remote SHA does not resolve locally, with the fetch message", () => {
    const { repoDir, headSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${UNRESOLVABLE_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("is not available locally");
    expect(stderr).toContain(UNRESOLVABLE_SHA);
    expect(stderr).toContain("git fetch origin main");
  });

  it("(iv) refuses a new ref with a lowered floor versus freshly fetched origin/main", () => {
    const { repoDir, headSha } = buildRepo({ baselineMain: 10, baselineHead: 5 });
    track(repoDir);

    const stdin = `refs/heads/feature ${headSha} refs/heads/feature ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("BELOW THE PREVIOUS FLOOR");
    expect(stderr).toContain("freshly fetched main of remote 'origin'");
    expect(stderr).toContain("10");
    expect(stderr).toContain("5");
  });

  it("(v) refuses an untracked test file under server/, naming it", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 10,
      baselineHead: 10,
    });
    track(repoDir);
    fs.mkdirSync(path.join(repoDir, "server", "test"), { recursive: true });
    fs.writeFileSync(
      path.join(repoDir, "server", "test", "zz.test.ts"),
      "// untracked\n",
      "utf8",
    );

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("UNCOMMITTED OR UNTRACKED CHANGES");
    expect(stderr).toContain("server/test/zz.test.ts");
  });

  it("(vi) refuses a skip-worktree entry under server/", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 10,
      baselineHead: 10,
    });
    track(repoDir);
    git(["update-index", "--skip-worktree", "server/package.json"], repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("skip-worktree OR assume-unchanged");
    expect(stderr).toContain("server/package.json");
  });

  it("(vii) accepts an annotated tag whose commit is HEAD, through the ^{commit} peel", () => {
    const { repoDir, headSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    git(
      ["tag", "-a", "v1.0.0", "-m", "release", headSha],
      repoDir,
    );
    const tagSha = git(["rev-parse", "v1.0.0"], repoDir);
    // The tag object's own SHA must differ from the commit SHA it points at
    // for this test to actually exercise the peel (a raw string compare
    // would otherwise pass by accident).
    expect(tagSha).not.toBe(headSha);

    const stdin = `refs/tags/v1.0.0 ${tagSha} refs/tags/v1.0.0 ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).toBe(0);
    expect(stderr).toContain("All baseline-guard checks passed");
  });

  // A suite stub that refuses the push if it runs: an allowed push proves the suite was skipped, and
  // "suite ran" in stderr proves a fall-through case reached the suite rather than an earlier refusal.
  const REFUSING_TEST_STUB = "printf 'suite ran\\n' >&2; exit 1";
  const SHORTCUT_LOG = "New-tag-only push";
  const fetchMain = (repoDir: string) => git(["fetch", "--quiet", "origin", "main:refs/remotes/origin/main"], repoDir);

  it("(xxi) a new tag on a commit already on origin/main skips the suite", () => {
    const { repoDir, mainSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    fetchMain(repoDir);
    git(["tag", "-a", "v1.0.0", "-m", "release", mainSha], repoDir);
    const tagSha = git(["rev-parse", "v1.0.0"], repoDir);

    const stdin = `refs/tags/v1.0.0 ${tagSha} refs/tags/v1.0.0 ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(status).toBe(0);
    expect(stderr).toContain(SHORTCUT_LOG);
    expect(stderr).not.toContain("suite ran");
  });

  it("(xxii) a new tag on a commit origin/main does not carry runs the suite", () => {
    const { repoDir, headSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    fetchMain(repoDir);
    git(["tag", "-a", "v1.0.0", "-m", "release", headSha], repoDir);
    const tagSha = git(["rev-parse", "v1.0.0"], repoDir);

    const stdin = `refs/tags/v1.0.0 ${tagSha} refs/tags/v1.0.0 ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(status).not.toBe(0);
    expect(stderr).not.toContain(SHORTCUT_LOG);
    expect(stderr).toContain("suite ran");
  });

  it("(xxiii) a tag pushed together with a branch runs the suite", () => {
    const { repoDir, mainSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    fetchMain(repoDir);
    // HEAD on the tagged commit, so commit binding passes and only the shortcut decides.
    git(["checkout", "--quiet", "--detach", mainSha], repoDir);
    git(["tag", "v1.0.0", mainSha], repoDir);

    const stdin = `refs/tags/v1.0.0 ${mainSha} refs/tags/v1.0.0 ${ZERO_SHA}\n`
      + `refs/heads/side ${mainSha} refs/heads/side ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(status).not.toBe(0);
    expect(stderr).not.toContain(SHORTCUT_LOG);
    expect(stderr).toContain("suite ran");
  });

  it("(xxiv) a new tag with no origin/main tracking ref runs the suite", () => {
    const { repoDir, mainSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    git(["checkout", "--quiet", "--detach", mainSha], repoDir);
    git(["tag", "v1.0.0", mainSha], repoDir);

    const stdin = `refs/tags/v1.0.0 ${mainSha} refs/tags/v1.0.0 ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(status).not.toBe(0);
    expect(stderr).not.toContain(SHORTCUT_LOG);
    expect(stderr).toContain("suite ran");
  });

  it("(xxv) a tag pushed onto a remote branch name never takes the tag shortcut", () => {
    const { repoDir, mainSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    fetchMain(repoDir);
    git(["checkout", "--quiet", "--detach", mainSha], repoDir);
    git(["tag", "v1.0.0", mainSha], repoDir);

    // A zero remote SHA, so only the remote-name check (not the new-tag check) can refuse the shortcut.
    const stdin = `refs/tags/v1.0.0 ${mainSha} refs/heads/new ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(status).not.toBe(0);
    expect(stderr).not.toContain(SHORTCUT_LOG);
    expect(stderr).toContain("suite ran");
  });

  it("(xxvi) moving an existing remote tag to a lower floor is refused by the previous-floor rule", () => {
    // The remote tag names headSha (floor 20); the push moves it back to mainSha (floor 10).
    const { repoDir, mainSha, headSha } = buildRepo({ baselineMain: 10, baselineHead: 20 });
    track(repoDir);
    fetchMain(repoDir);
    git(["checkout", "--quiet", "--detach", mainSha], repoDir);
    git(["tag", "v1.0.0", mainSha], repoDir);

    const stdin = `refs/tags/v1.0.0 ${mainSha} refs/tags/v1.0.0 ${headSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(status).not.toBe(0);
    expect(stderr).not.toContain(SHORTCUT_LOG);
    expect(stderr).toContain("BELOW THE PREVIOUS FLOOR");
  });

  it("(xxvi-b) moving an existing remote tag at an equal floor still runs the suite", () => {
    const { repoDir, mainSha, headSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    fetchMain(repoDir);
    git(["checkout", "--quiet", "--detach", mainSha], repoDir);
    git(["tag", "v1.0.0", mainSha], repoDir);

    const stdin = `refs/tags/v1.0.0 ${mainSha} refs/tags/v1.0.0 ${headSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(status).not.toBe(0);
    expect(stderr).not.toContain(SHORTCUT_LOG);
    expect(stderr).toContain("suite ran");
  });

  it("(xxvi-c) a new tag pushed with a branch deletion never takes the tag shortcut", () => {
    const { repoDir, mainSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    fetchMain(repoDir);
    git(["checkout", "--quiet", "--detach", mainSha], repoDir);
    git(["tag", "v1.0.0", mainSha], repoDir);

    const stdin = `refs/tags/v1.0.0 ${mainSha} refs/tags/v1.0.0 ${ZERO_SHA}\n`
      + `(delete) ${ZERO_SHA} refs/heads/old ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(status).not.toBe(0);
    expect(stderr).not.toContain(SHORTCUT_LOG);
    expect(stderr).toContain("suite ran");
  });

  it("(xxvii) a commit reachable from origin/main only through a merge's second parent runs the suite", () => {
    const { repoDir, mainSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);
    git(["checkout", "--quiet", "--detach", mainSha], repoDir);
    fs.writeFileSync(path.join(repoDir, "side.txt"), "side\n", "utf8");
    git(["add", "side.txt"], repoDir);
    git(["commit", "--quiet", "--no-verify", "-m", "side"], repoDir);
    const sideSha = git(["rev-parse", "HEAD"], repoDir);
    git(["checkout", "--quiet", "--detach", mainSha], repoDir);
    git(["merge", "--quiet", "--no-ff", "--no-verify", "-m", "merge side", sideSha], repoDir);
    const mergeSha = git(["rev-parse", "HEAD"], repoDir);
    git(["push", "--quiet", "--no-verify", "origin", `${mergeSha}:refs/heads/main`], repoDir);
    fetchMain(repoDir);
    git(["checkout", "--quiet", "--detach", sideSha], repoDir);
    git(["tag", "v1.0.0", sideSha], repoDir);

    const stdin = `refs/tags/v1.0.0 ${sideSha} refs/tags/v1.0.0 ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin, { SANCTUARY_PREPUSH_TEST_CMD: REFUSING_TEST_STUB });

    expect(git(["merge-base", "--is-ancestor", sideSha, "refs/remotes/origin/main"], repoDir)).toBe("");
    expect(status).not.toBe(0);
    expect(stderr).not.toContain(SHORTCUT_LOG);
    expect(stderr).toContain("suite ran");
  });

  it("(ix) refuses when the suite passes fewer tests than the pushed commit's own floor (rule a)", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 10,
      baselineHead: 10,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, {
      SANCTUARY_PREPUSH_TEST_CMD: ACCEPTED_TEST_STUB.replace("Tests  50 passed (50)", "Tests  4 passed (4)"),
    });

    expect(status).not.toBe(0);
    expect(stderr).toContain("TEST BASELINE REGRESSION");
  });

  // Ledger L14a: vitest can color its summary with no TTY (observed under the
  // build box's job runner, 2026-10-09). The Tests line below is the byte
  // layout captured there (dim label, bold-green count, dim separator, yellow
  // skipped, gray total), with only the numbers changed; the escapes sit
  // between "Tests" and the number, so an unstripped parse finds nothing.
  const COLORED_TEST_STUB =
    "printf '\\033[2m Test Files \\033[22m \\033[1m\\033[32m3 passed\\033[39m\\033[22m\\033[90m (3)\\033[39m\\n" +
    "\\033[2m      Tests \\033[22m \\033[1m\\033[32m50 passed\\033[39m\\033[22m\\033[2m | \\033[22m\\033[33m1 skipped\\033[39m\\033[90m (51)\\033[39m\\n'";

  it("(x) parses an ANSI-colored vitest summary and allows the push (L14a)", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 50,
      baselineHead: 50,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, {
      SANCTUARY_PREPUSH_TEST_CMD: COLORED_TEST_STUB,
    });

    expect(stderr).toContain("50 tests passed (baseline: 50)");
    expect(stderr).toContain("All baseline-guard checks passed");
    expect(status).toBe(0);
  });

  it("(xi) an unparseable passing count blocks the push with a named message, never silently (L14a)", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 10,
      baselineHead: 10,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, {
      SANCTUARY_PREPUSH_TEST_CMD: "printf 'Test Files  3 passed (3)\\n'",
    });

    expect(status).not.toBe(0);
    expect(stderr).toContain("Could not parse passing-test count from vitest output");
    expect(stderr).toContain("Tests <N> passed");
  });

  it("(xii) a second summary-shaped line in test output blocks the push instead of choosing the count (L14a)", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 50,
      baselineHead: 50,
    });
    track(repoDir);

    // Test stdout printing a colored look-alike at the floor before vitest's
    // real (lower) summary: after the ANSI strip both lines parse, so the
    // hook must refuse the ambiguity rather than take either one.
    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, {
      SANCTUARY_PREPUSH_TEST_CMD:
        "printf '\\033[2m      Tests \\033[22m \\033[1m\\033[32m50 passed\\033[39m\\033[22m\\n" +
        "Test Files  3 passed (3)\\n      Tests  4 passed (4)\\n'",
    });

    expect(status).not.toBe(0);
    expect(stderr).toContain("expected exactly one");
    expect(stderr).not.toContain("All baseline-guard checks passed");
  });

  it("(xiii) two summary counts on one physical line block the push instead of choosing the first count", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 50,
      baselineHead: 50,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, {
      SANCTUARY_PREPUSH_TEST_CMD:
        "printf 'Test Files  3 passed (3)\\n      Tests  50 passed (50)      Tests  4 passed (4)\\n'",
    });

    expect(status).not.toBe(0);
    expect(stderr).toContain("count-shaped matches");
    expect(stderr).toContain("expected exactly one");
    expect(stderr).not.toContain("All baseline-guard checks passed");
  });

  // 2^64 + 50 and 2^64 + 5: 20-digit floors that signed 64-bit bash
  // arithmetic wraps to 50 and 5. The hook compares counts as digit strings
  // through the shared compare_counts, so neither wraps.
  const FLOOR_WRAPS_TO_50 = "18446744073709551666";
  const FLOOR_WRAPS_TO_5 = "18446744073709551621";

  it("(xiv) a 7-digit passing count equal to a 7-digit floor allows the push", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 1234567,
      baselineHead: 1234567,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin, {
      SANCTUARY_PREPUSH_TEST_CMD: ACCEPTED_TEST_STUB.replace(
        "Tests  50 passed (50)",
        "Tests  1234567 passed (1234567)",
      ),
    });

    expect(stderr).toContain("1234567 tests passed (baseline: 1234567)");
    expect(stderr).toContain("All baseline-guard checks passed");
    expect(status).toBe(0);
  });

  it("(xv) a passing count below a 20-digit floor is a regression, never a wrapped pass", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: FLOOR_WRAPS_TO_50,
      baselineHead: FLOOR_WRAPS_TO_50,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("TEST BASELINE REGRESSION");
    expect(stderr).toContain("(too long to subtract exactly)");
    expect(stderr).not.toContain("All baseline-guard checks passed");
  });

  it("(xvi) lowering a 20-digit previous floor is refused, never a wrapped pass", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: FLOOR_WRAPS_TO_5,
      baselineHead: 10,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("PUSHED .test-baseline IS BELOW THE PREVIOUS FLOOR");
  });

  // The floor file's raw bytes are validated, never whitespace-stripped first:
  // stripping would join these into a valid-looking floor nobody wrote.
  it.each([
    ["(xvii) an embedded newline", "123\n4567"],
    ["(xviii) an embedded space", "123 4567"],
    ["(xix) CRLF", "50\r"],
  ])("%s in the pushed .test-baseline blocks the push", (_label, rawFloor) => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: 50,
      baselineHead: rawFloor,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("is not a single canonical integer");
    expect(stderr).not.toContain("All baseline-guard checks passed");
  });

  it("(xx) a CRLF previous floor is refused as unreadable, never normalized", () => {
    const { repoDir, headSha, mainSha } = buildRepo({
      baselineMain: "50\r",
      baselineHead: 50,
    });
    track(repoDir);

    const stdin = `refs/heads/main ${headSha} refs/heads/main ${mainSha}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain(".test-baseline is unreadable");
  });

  it("(viii) refuses a local SHA that is not HEAD's commit", () => {
    const { repoDir, mainSha } = buildRepo({ baselineMain: 10, baselineHead: 10 });
    track(repoDir);

    // mainSha is commit1, HEAD is commit2 - a straightforward non-HEAD push.
    const stdin = `refs/heads/main ${mainSha} refs/heads/main ${ZERO_SHA}\n`;
    const { status, stderr } = runHook(repoDir, stdin);

    expect(status).not.toBe(0);
    expect(stderr).toContain("PUSHED REF DOES NOT MATCH THE CHECKED-OUT COMMIT");
  });
});
