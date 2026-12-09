import { createHash } from "node:crypto";
import { createServer, type AddressInfo } from "node:net";
import {
  chmod,
  rm,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  stat,
  writeFile,
} from "node:fs/promises";
import { spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { spawnSync } from "node:child_process";
import { symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, relative, resolve, sep } from "node:path";

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  DEMO_AGENT_PLATFORMS,
  DEMO_DIRECTORY_MODE,
  DEMO_LABEL_PREFIX,
  DEMO_PID_FILE_BASENAME,
  createDemoRoot,
  type SeedDemoFortressOptions,
  DEMO_APPROVALS_SEEDED_OPERATION,
  DEMO_TIER1_OPERATION,
  DEMO_TIER2_OPERATION,
  demoTempParent,
  loadOrCreateDemoTokenFile,
  seedDemoFortress,
  seededItemsForDemo,
} from "../../scripts/demo/seed-fortress-lib.js";
import { KERNEL_SOCKET_PATH_MAX_BYTES } from "../../src/storage/cross-process-lock.js";
import { buildLocalAgentRecord } from "../../src/wrap/cli.js";
import * as masterCustody from "../../src/core/master-custody.js";
import { getFreePort } from "../helpers/free-port.js";

const PASSPHRASE = "demo fixture passphrase with enough entropy for tests";
const DEMO_NOW_ISO = "2026-10-14T12:00:00.000Z";
const AGENT_READ_LIMIT = 10;
const SENTINEL_FINDINGS_READ_LIMIT = 10;
const AUDIT_READ_LIMIT = 100;
// 24 = BARRIER_READER_PREFIX_HEX_CHARS and 24 random hex chars in src/storage/cross-process-lock.ts.
const CUSTODY_READER_PREFIX_HEX_CHARS = 24;
const CUSTODY_READER_RANDOM_HEX_CHARS = 24;
const CUSTODY_READER_SEPARATOR = ".reader-";
const CUSTODY_READER_SOCKET_SUFFIX = ".sock";
const FILE_MODE_BITS = 0o777;
const OPERATOR_TOKEN_FILE_MODE = 0o600;
// 10_000 ms gives the real CLI seed time to boot on a build box or Mac.
const CLI_READY_TIMEOUT_MS = 10_000;
// 5_000 ms bounds child teardown so a failed CLI test cannot leak a server.
const CLI_EXIT_TIMEOUT_MS = 5_000;
// Must match HOLD_FOR_SIGNAL_ENV and HOLD_FOR_SIGNAL_LINE in server/scripts/demo/seed-fortress.ts.
const DEMO_SEED_HOLD_ENV = "SANCTUARY_DEMO_SEED_HOLD_FOR_SIGNAL";
const DEMO_SEED_HOLD_LINE = /^Demo seeding is holding for a signal\.$/m;
// 0o500 = owner read and search without write, so entries inside the directory cannot be unlinked.
const LOCKED_DIRECTORY_MODE = 0o500;

interface PathSnapshotEntry {
  kind: "dir" | "file";
  size: number;
  sha256?: string;
}

const envBeforeFile = { ...process.env };
interface CliRun {
  child: ChildProcessWithoutNullStreams;
  stdout: string;
  stderr: string;
  exit: Promise<{ code: number | null; signal: NodeJS.Signals | null }>;
  closed: boolean;
  home?: string;
}

let roots: Set<string>;
let children: CliRun[];
let stops: Array<() => Promise<void>>;
let servers: Array<ReturnType<typeof createServer>>;
let cleanupPromise: Promise<void> | undefined;

beforeEach(() => {
  roots = new Set();
  children = [];
  stops = [];
  servers = [];
  cleanupPromise = undefined;
});

function restoreEnvKey(key: string, value: string | undefined): void {
  if (value === undefined) delete process.env[key];
  else process.env[key] = value;
}

function cleanupOwned(): Promise<void> {
  cleanupPromise ??= (async () => {
    const errors: unknown[] = [];
    try {
      for (const run of children) {
        try {
          if (!run.closed) run.child.kill("SIGKILL");
          await run.exit;
        } catch (error) { errors.push(error); }
      }
      for (const stop of stops) {
        try { await stop(); } catch (error) { errors.push(error); }
      }
      for (const server of servers) {
        try { if (server.listening) await closeServer(server); } catch (error) { errors.push(error); }
      }
    } finally {
      try {
        // Children and servers are reaped first, even when an assertion or timeout interrupted the test.
        for (const root of roots) {
          try {
            await rm(root, { recursive: true, force: true });
            expect(await pathExists(root), `owned root removed: ${root}`).toBe(false);
          } catch (error) { errors.push(error); }
        }
      } finally {
        for (const key of ["HOME", "SANCTUARY_STORAGE_PATH", "SANCTUARY_DASHBOARD_AUTO_OPEN", "SANCTUARY_PASSPHRASE", "SANCTUARY_CUSTODY_LOCK_ROOT"]) {
          restoreEnvKey(key, envBeforeFile[key]);
        }
        vi.restoreAllMocks();
      }
    }
    if (errors.length) throw errors[0];
  })();
  return cleanupPromise;
}

afterEach(cleanupOwned);

function ownedDemoRoot(): string {
  const home = createDemoRoot();
  roots.add(home);
  return home;
}

// The shared cleanup owns the restore, registered before the directory exists, so a timeout that runs afterEach
// before a test's finally still makes the owned root removable; a restore only in a finally would run after the
// memoized removal had already failed.
async function lockOwnedDirectory(path: string): Promise<void> {
  // The restore must stay the first statement, before mkdir, writeFile and the locking chmod, because a timeout
  // between creating and locking the directory must still find the restore in the shared cleanup.
  stops.push(() => chmod(path, DEMO_DIRECTORY_MODE).catch(() => undefined));
  await mkdir(path);
  await writeFile(join(path, "pinned"), "held open by a read-only parent\n");
  await chmod(path, LOCKED_DIRECTORY_MODE);
}

function seedOwned(home: string, options: SeedDemoFortressOptions) {
  const pending = seedDemoFortress(home, options);
  // Register before awaiting: afterEach also owns resources produced by a late seed completion.
  stops.push(async () => {
    const seeded = await pending.catch(() => undefined);
    await seeded?.stop();
  });
  return pending;
}

async function snapshotTree(root: string): Promise<Record<string, PathSnapshotEntry>> {
  const out: Record<string, PathSnapshotEntry> = {};
  async function walk(dir: string): Promise<void> {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      const key = relative(root, path);
      if (entry.isDirectory()) {
        out[key] = { kind: "dir", size: 0 };
        await walk(path);
      } else if (entry.isFile()) {
        const bytes = await readFile(path);
        out[key] = {
          kind: "file",
          size: bytes.length,
          sha256: createHash("sha256").update(bytes).digest("hex"),
        };
      }
    }
  }
  await walk(root);
  return out;
}

async function makeFakeOperatorHome(): Promise<string> {
  const fakeHome = await mkdtemp(join(tmpdir(), "sanctuary-demo-fake-home-"));
  roots.add(fakeHome);
  const fakeSanctuary = join(fakeHome, ".sanctuary", "state");
  await mkdir(fakeSanctuary, { recursive: true });
  await writeFile(
    join(fakeSanctuary, "operator-owned.txt"),
    "operator home must stay unchanged\n",
  );
  return fakeHome;
}

async function getJson(baseUrl: string, path: string, token: string): Promise<unknown> {
  const response = await fetch(`${baseUrl}${path}`, {
    headers: { Authorization: `Bearer ${token}` },
  });
  expect(response.status, `${path} status`).toBe(200);
  return response.json();
}

function dataRecord(payload: unknown): Record<string, unknown> {
  expect(payload).toBeTruthy();
  expect(typeof payload).toBe("object");
  return payload as Record<string, unknown>;
}

function assertUnder(root: string, candidate: string): void {
  const resolvedRoot = resolve(root);
  const resolvedCandidate = resolve(candidate);
  expect(
    resolvedCandidate === resolvedRoot ||
      resolvedCandidate.startsWith(`${resolvedRoot}${sep}`),
  ).toBe(true);
}

async function bindPort(port: number): Promise<ReturnType<typeof createServer>> {
  const server = createServer();
  servers.push(server);
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    // port-discipline: ignore - binds the exact port the demo used to prove stop released it; a fresh port proves nothing
    server.listen(port, "127.0.0.1", () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  });
  return server;
}

// Holds an OS-assigned port open so a child told to use it fails to start its dashboard.
async function occupyEphemeralPort(): Promise<number> {
  const server = createServer();
  servers.push(server);
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  });
  return (server.address() as AddressInfo).port;
}

function statusCell(status: "seeded" | "not_available"): string {
  return status === "seeded" ? "Seeded" : "Not available on this fixture";
}

function readmeCell(cell: string): string {
  return cell.replace(/`/g, "").trim();
}

function parseSeededItemRows(readme: string): Map<string, string[]> {
  const rows = new Map<string, string[]>();
  for (const line of readme.split("\n")) {
    if (!line.startsWith("| ") || line.includes("---") || line.includes("Seeded item")) {
      continue;
    }
    const cells = line
      .split("|")
      .slice(1, -1)
      .map(readmeCell);
    rows.set(cells[0] ?? "", cells);
  }
  return rows;
}

// Reads a file's permission bits and contents through one handle, so both describe the same file.
async function readModeAndText(path: string): Promise<{ mode: number; text: string }> {
  const handle = await open(path, "r");
  try {
    return { mode: (await handle.stat()).mode & FILE_MODE_BITS, text: await handle.readFile("utf8") };
  } finally {
    await handle.close();
  }
}

async function pathExists(path: string): Promise<boolean> {
  return (await stat(path).catch(() => null)) !== null;
}

async function spawnCli(args: string[], extraEnv: Record<string, string> = {}): Promise<CliRun> {
  const fakeHome = await makeFakeOperatorHome();
  const child = spawn(process.execPath, ["--import", "tsx", "scripts/demo/seed-fortress.ts", ...args], {
    cwd: process.cwd(),
    env: {
      ...process.env,
      HOME: fakeHome,
      SANCTUARY_STORAGE_PATH: join(fakeHome, "storage"),
      SANCTUARY_CUSTODY_LOCK_ROOT: join(fakeHome, "c"),
      SANCTUARY_DASHBOARD_AUTO_OPEN: "false",
      SANCTUARY_PASSPHRASE: PASSPHRASE,
      ...extraEnv,
    },
  });
  const run: CliRun = {
    child, stdout: "", stderr: "", closed: false,
    exit: Promise.resolve({ code: null, signal: null }),
  };
  children.push(run);
  run.exit = new Promise((resolveExit, rejectExit) => {
    child.once("error", rejectExit);
    child.once("close", (code, signal) => {
      run.closed = true;
      resolveExit({ code, signal });
    });
  });
  // A spawn failure is observed by the waiter and teardown, never an unhandled rejection.
  void run.exit.catch(() => undefined);
  child.stdout.on("data", (chunk) => {
    run.stdout += String(chunk);
    const home = run.stdout.match(/^Demo HOME: (.+)$/m)?.[1];
    if (home) {
      run.home = home;
      roots.add(home);
    }
  });
  child.stderr.on("data", (chunk) => { run.stderr += String(chunk); });
  return run;
}

async function waitForOutput(run: CliRun, pattern: RegExp): Promise<void> {
  await new Promise<void>((resolveReady, rejectReady) => {
    const finish = (error?: Error) => {
      clearTimeout(timeout);
      run.child.stdout.off("data", check);
      run.child.off("close", closed);
      if (error) rejectReady(error);
      else resolveReady();
    };
    const check = () => { if (pattern.test(run.stdout)) finish(); };
    const closed = () => finish(new Error(`CLI exited before expected output: ${run.stderr}`));
    const timeout = setTimeout(() => finish(new Error(`CLI output timed out: ${run.stderr}`)), CLI_READY_TIMEOUT_MS);
    run.child.stdout.on("data", check);
    run.child.once("close", closed);
    if (run.closed) closed();
    else check();
  });
}

async function waitForExit(run: CliRun) {
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      run.exit,
      new Promise<never>((_, rejectExit) => {
        timeout = setTimeout(() => {
          run.child.kill("SIGKILL");
          rejectExit(new Error("CLI child did not exit in time"));
        }, CLI_EXIT_TIMEOUT_MS);
      }),
    ]);
  } finally {
    clearTimeout(timeout);
    if (run.child.killed) await run.exit;
  }
}

// Must match the startup banner in DashboardApprovalChannel's listen callback in
// server/src/principal-policy/dashboard.ts: every dashboard prints its URL line, then one hint line showing
// the token's first and last four characters.
const DASHBOARD_TOKEN_HINT_CHARS = 4;
const DASHBOARD_URL_LINE = /^  Sanctuary Principal Dashboard: http:\/\/127\.0\.0\.1:[0-9]+$/;

function assertNoTokenOutput(token: string, run: CliRun, dashboardStarted: boolean): void {
  // Every longer substring contains a four-character window, so these checks cover all lengths >= 4.
  const minimumSubstringLength = 4;
  expect(token.length).toBeGreaterThan(2 * DASHBOARD_TOKEN_HINT_CHARS + minimumSubstringLength);
  const hintLine = `  Auth token: ${token.slice(0, DASHBOARD_TOKEN_HINT_CHARS)}...${token.slice(-DASHBOARD_TOKEN_HINT_CHARS)}`;
  const stderrLines = run.stderr.split("\n");
  // Only the dashboard's own standard hint line, directly under its URL line, is set aside, and only once.
  const hintIndexes = stderrLines.flatMap((line, index) =>
    line === hintLine && index > 0 && DASHBOARD_URL_LINE.test(stderrLines[index - 1]!) ? [index] : []);
  expect(hintIndexes).toHaveLength(dashboardStarted ? 1 : 0);
  if (dashboardStarted) {
    const shown = stderrLines[hintIndexes[0]!]!;
    expect(shown.includes(token.slice(DASHBOARD_TOKEN_HINT_CHARS, -DASHBOARD_TOKEN_HINT_CHARS))).toBe(false);
  }
  const stderrElsewhere = stderrLines.filter((_, index) => !hintIndexes.includes(index)).join("\n");
  // The CLI's own output is all of stdout plus stderr outside that one line; neither carries a token window.
  expect(run.stdout).not.toContain("Auth token");
  for (let index = 0; index <= token.length - minimumSubstringLength; index++) {
    const fragment = token.slice(index, index + minimumSubstringLength);
    expect(run.stdout.includes(fragment), "stdout contains no token fragment").toBe(false);
    expect(stderrElsewhere.includes(fragment), "stderr outside the dashboard hint line contains no token fragment").toBe(false);
  }
}

async function closeServer(server: ReturnType<typeof createServer>): Promise<void> {
  await new Promise<void>((resolveClose, rejectClose) => {
    server.close((error) => {
      if (error) rejectClose(error);
      else resolveClose();
    });
  });
}

describe("seedDemoFortress", () => {
  it("seeds a temp-only demo fortress through server read paths", async () => {
    const fakeHome = await makeFakeOperatorHome();
    const fakeHomeBefore = await snapshotTree(fakeHome);
    process.env.HOME = fakeHome;
    const port = await getFreePort();
    const home = ownedDemoRoot();
    try {
    const seeded = await seedOwned(home, {
      passphrase: PASSPHRASE,
      port,
      startDashboard: true,
      removeOnStop: true,
      now: () => new Date(DEMO_NOW_ISO),
    });

      assertUnder(demoTempParent(), seeded.home);
      assertUnder(seeded.home, seeded.storagePath);
      expect(seeded.storagePath.endsWith(`${sep}demo-fortress`)).toBe(true);
      expect(process.env.SANCTUARY_CUSTODY_LOCK_ROOT).toBeTruthy();
      assertUnder(seeded.home, process.env.SANCTUARY_CUSTODY_LOCK_ROOT!);
      const longestCustodySocketPath = join(
        process.env.SANCTUARY_CUSTODY_LOCK_ROOT!,
        `${"a".repeat(CUSTODY_READER_PREFIX_HEX_CHARS)}${CUSTODY_READER_SEPARATOR}${"b".repeat(CUSTODY_READER_RANDOM_HEX_CHARS)}${CUSTODY_READER_SOCKET_SUFFIX}`,
      );
      expect(Buffer.byteLength(longestCustodySocketPath)).toBeLessThanOrEqual(
        KERNEL_SOCKET_PATH_MAX_BYTES,
      );
      assertUnder(seeded.home, seeded.authTokenPath);
      const tokenFile = await readModeAndText(seeded.authTokenPath);
      expect(tokenFile.mode).toBe(OPERATOR_TOKEN_FILE_MODE);
      expect(tokenFile.text.trim()).toBe(seeded.authToken);

      const agentsPayload = dataRecord(
        await getJson(
          seeded.apiBaseUrl,
          `/api/hub/agents?limit=${AGENT_READ_LIMIT}`,
          seeded.authToken,
        ),
      );
      const agentsData = dataRecord(agentsPayload.data);
      const agents = agentsData.agents as Array<Record<string, unknown>>;
      expect(agents.map((agent) => agent.agent_id).sort()).toEqual(
        seeded.agentIds.slice().sort(),
      );
      const expectedByAgentId = new Map(
        DEMO_AGENT_PLATFORMS.map((platform) => {
          const record = buildLocalAgentRecord({
            storagePath: seeded.storagePath,
            platform,
          });
          return [record.agent_id, record] as const;
        }),
      );
      for (const agent of agents) {
        const expected = expectedByAgentId.get(String(agent.agent_id));
        expect(expected).toBeDefined();
        expect(agent.status).toBe(expected?.status);
        // The hub serves a control only where its executor can run it (projectAgentCapabilities in
        // src/hub/hub-service.ts). Must match CastleWallAgentController.supports in
        // src/dashboard/v1_1/castle-wall-agent-controller.ts: pause, resume, restart and unwrap have no executor, and
        // lockdown follows its stored flag.
        expect(agent.capabilities).toEqual({
          ...expected?.capabilities,
          can_pause: false,
          can_resume: false,
          can_restart: false,
          can_unwrap: false,
        });
        expect(agent.protection_subject).toBeUndefined();
        expect(dataRecord(agent.budget_summary).daily).toBeUndefined();
        expect(dataRecord(agent.budget_summary).monthly).toBeUndefined();
      }

      const pending = (await getJson(
        seeded.apiBaseUrl,
        "/api/pending",
        seeded.authToken,
      )) as Array<Record<string, unknown>>;
      expect(pending).toHaveLength(2);
      expect(pending.map((item) => item.operation).sort()).toEqual([
        DEMO_TIER1_OPERATION,
        DEMO_TIER2_OPERATION,
      ]);

      const findingsPayload = dataRecord(
        await getJson(
          seeded.apiBaseUrl,
          `/api/sentinels/findings?limit=${SENTINEL_FINDINGS_READ_LIMIT}`,
          seeded.authToken,
        ),
      );
      const findingsData = dataRecord(findingsPayload.data);
      const findings = findingsData.findings as Array<Record<string, unknown>>;
      expect(findings).toHaveLength(1);
      expect(findings[0]?.finding_id).toBe(seeded.findingId);
      expect(findings[0]?.evidence_audit_ids).toEqual([]);

      const auditPayload = dataRecord(
        await getJson(
          seeded.apiBaseUrl,
          `/api/audit-log?limit=${AUDIT_READ_LIMIT}`,
          seeded.authToken,
        ),
      );
      const entries = auditPayload.entries as Array<Record<string, unknown>>;
      expect(entries.some((entry) => entry.operation === "demo_agent_registered")).toBe(true);
      expect(
        entries.some((entry) => entry.operation === "sentinel_finding_emitted"),
      ).toBe(true);
      expect(
        entries.some((entry) => entry.operation === "demo_audit_chain_verified"),
      ).toBe(false);

      const snapshot = dataRecord(
        await getJson(seeded.apiBaseUrl, "/api/snapshot", seeded.authToken),
      );
      expect((snapshot.pending_approvals as unknown[]).length).toBe(2);

      const status = await fetch(`${seeded.apiBaseUrl}/api/status`, {
        headers: { Authorization: `Bearer ${seeded.authToken}` },
      });
      expect(status.status).toBe(200);
      const events = await fetch(`${seeded.apiBaseUrl}/events`, {
        headers: { Authorization: `Bearer ${seeded.authToken}` },
      });
      expect(events.status).toBe(200);
      await events.body?.cancel();

      const html = await fetch(`${seeded.apiBaseUrl}/v1.1`, {
        headers: { Authorization: `Bearer ${seeded.authToken}` },
      });
      const servedLabel = (await html.text()).match(/data-fortress-id="([^"]+)"/)?.[1];
      expect(servedLabel).toBe(seeded.fortressId);
      expect(servedLabel?.startsWith(DEMO_LABEL_PREFIX)).toBe(true);

      const items = seeded.seededItems;
      expect(items).toEqual(seededItemsForDemo());
      expect(items.some((item) => item.item.includes("audit chain"))).toBe(false);
      expect(
        items
          .filter((item) => item.status === "not_available")
          .map((item) => item.item)
          .sort(),
      ).toEqual(["blocked egress event", "locked-down agent"]);
      const readme = await readFile(
        new URL("../../scripts/demo/README.md", import.meta.url),
        "utf8",
      );
      const readmeRows = parseSeededItemRows(readme);
      for (const item of items) {
        expect(readmeRows.get(item.item)).toEqual([
          item.item,
          item.producedBy,
          item.readPath,
          statusCell(item.status),
        ]);
      }
      await seeded.stop();
      expect(await pathExists(home)).toBe(false);
      expect(process.env.HOME).toBe(fakeHome);
      expect(await snapshotTree(fakeHome)).toEqual(fakeHomeBefore);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(home)).toBe(false);
  });

  it("restores environment and removes the minted root when master establishment fails", async () => {
    const fakeHome = await makeFakeOperatorHome();
    const fakeHomeBefore = await snapshotTree(fakeHome);
    const home = ownedDemoRoot();
    process.env.HOME = fakeHome;
    const port = await getFreePort();
    const originalError = new Error("synthetic master establishment failure");
    const establishSpy = vi
      .spyOn(masterCustody, "establishMaster")
      .mockImplementationOnce(async () => {
        throw originalError;
      });

    try {
      await expect(
        seedOwned(home, {
          passphrase: PASSPHRASE,
          port,
          startDashboard: true,
          removeOnStop: true,
          now: () => new Date(DEMO_NOW_ISO),
        }),
      ).rejects.toBe(originalError);

      expect(process.env.HOME).toBe(fakeHome);
      expect(process.env.SANCTUARY_STORAGE_PATH).toBe(
        envBeforeFile.SANCTUARY_STORAGE_PATH,
      );
      expect(process.env.SANCTUARY_DASHBOARD_AUTO_OPEN).toBe(
        envBeforeFile.SANCTUARY_DASHBOARD_AUTO_OPEN,
      );
      expect(process.env.SANCTUARY_PASSPHRASE).toBe(
        envBeforeFile.SANCTUARY_PASSPHRASE,
      );
      expect(process.env.SANCTUARY_CUSTODY_LOCK_ROOT).toBe(
        envBeforeFile.SANCTUARY_CUSTODY_LOCK_ROOT,
      );
      expect(await snapshotTree(fakeHome)).toEqual(fakeHomeBefore);
      expect(await pathExists(home)).toBe(false);
      const probe = await bindPort(port);
      expect(probe.listening).toBe(true);
    } finally {
      establishSpy.mockRestore();
      await cleanupOwned();
    }
    expect(await pathExists(home)).toBe(false);
  });

  it("writes a mode-0600 operator token file and prints no token fragment outside the dashboard's standard hint line", async () => {
    const run = await spawnCli(["--port", String(await getFreePort())]);
    try {
      await waitForOutput(run, /^Teardown: /m);
      const tokenPath = run.stdout.match(/^Operator token file: (.+)$/m)![1];
      const tokenFile = await readModeAndText(tokenPath);
      const token = tokenFile.text.trim();
      expect(tokenFile.mode).toBe(OPERATOR_TOKEN_FILE_MODE);
      expect(run.stdout).toContain("Paste the token from that file");
      run.child.kill("SIGTERM");
      expect(await waitForExit(run)).toEqual({ code: 0, signal: null });
      assertNoTokenOutput(token, run, true);
      expect(await pathExists(run.home!)).toBe(false);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(run.home!)).toBe(false);
  });

  it("returns an empty private root before any seeding write", async () => {
    const home = ownedDemoRoot();
    try {
      expect(await readdir(home)).toEqual([]);
      expect((await stat(home)).mode & FILE_MODE_BITS).toBe(DEMO_DIRECTORY_MODE);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(home)).toBe(false);
  });

  it.each(["SIGINT", "SIGTERM"] as const)("owns root cleanup when %s arrives at the first root announcement", async (signal) => {
    const run = await spawnCli(["--port", String(await getFreePort())]);
    try {
      await waitForOutput(run, /^Demo HOME: /m);
      run.child.kill(signal);
      const exit = await waitForExit(run);
      const interrupted = run.stderr.includes(`Demo seeding was interrupted by ${signal}.`);
      expect(run.stderr).toMatch(/Demo (seeding was interrupted by SIG(INT|TERM)|stopped after ready)\./);
      // POSIX interruption codes are 128 + SIGINT (2) or SIGTERM (15).
      expect(exit).toEqual({ code: interrupted ? 128 + (signal === "SIGINT" ? 2 : 15) : 0, signal: null });
      expect(await pathExists(run.home!)).toBe(false);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(run.home!)).toBe(false);
  });

  it.each(["SIGINT", "SIGTERM"] as const)("exits with the interruption code and removes the root when %s arrives during seeding", async (signal) => {
    const run = await spawnCli(["--port", String(await getFreePort())], { [DEMO_SEED_HOLD_ENV]: "1" });
    try {
      await waitForOutput(run, DEMO_SEED_HOLD_LINE);
      run.child.kill(signal);
      // POSIX interruption codes are 128 + SIGINT (2) or SIGTERM (15).
      expect(await waitForExit(run)).toEqual({ code: 128 + (signal === "SIGINT" ? 2 : 15), signal: null });
      expect(run.stderr).toContain(`Demo seeding was interrupted by ${signal}.`);
      expect(run.stderr).not.toContain("Demo stopped after ready.");
      expect(run.stdout).not.toContain("Dashboard URL:");
      expect(await pathExists(run.home!)).toBe(false);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(run.home!)).toBe(false);
  });

  it("keeps an interrupted root only when --keep is explicit", async () => {
    const run = await spawnCli(["--port", String(await getFreePort()), "--keep"], { [DEMO_SEED_HOLD_ENV]: "1" });
    try {
      await waitForOutput(run, DEMO_SEED_HOLD_LINE);
      run.child.kill("SIGINT");
      // POSIX interruption code: 128 + SIGINT (2).
      expect(await waitForExit(run)).toEqual({ code: 128 + 2, signal: null });
      expect(run.stderr).toContain("Demo seeding was interrupted by SIGINT.");
      expect(await pathExists(run.home!)).toBe(true);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(run.home!)).toBe(false);
  });

  // uid 0 ignores directory write bits, so a root that cannot be removed cannot be built when running as root.
  it.skipIf(process.getuid?.() === 0)("reports a root it cannot remove and keeps the interruption exit code", async () => {
    const run = await spawnCli(["--port", String(await getFreePort())], { [DEMO_SEED_HOLD_ENV]: "1" });
    try {
      await waitForOutput(run, DEMO_SEED_HOLD_LINE);
      await lockOwnedDirectory(join(run.home!, "locked"));
      run.child.kill("SIGINT");
      // POSIX interruption code: 128 + SIGINT (2).
      expect(await waitForExit(run)).toEqual({ code: 128 + 2, signal: null });
      expect(run.stderr).toContain("Demo seeding was interrupted by SIGINT.");
      expect(run.stderr).toContain(`Could not remove demo root ${run.home}: `);
      expect(await pathExists(run.home!)).toBe(true);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(run.home!)).toBe(false);
  });

  // fail-before-exempt: pins registration before mkdir, so it passes on the base; moving stops.push after mkdir
  // is the planted helper change that turns it red when the missing parent makes mkdir reject.
  it("registers the locked-directory restore before mkdir can fail", async () => {
    const root = ownedDemoRoot();
    const stopsBefore = stops.length;
    const restoresPerDirectory = 1; // Each locked directory needs one restore in the shared cleanup.
    await expect(lockOwnedDirectory(join(root, "missing-parent", "locked"))).rejects.toMatchObject({ code: "ENOENT" });
    // A failed creation must leave its restore registered so interruption cannot outrun cleanup ownership.
    expect(stops).toHaveLength(stopsBefore + restoresPerDirectory);
  });

  // fail-before-exempt: pins the locked-directory restore's place in the shared cleanup, so it passes on the base by
  // construction; its witness is a planted change that removes the restore from the shared cleanup and turns it red.
  // Removing the locking chmod must also turn the removal precondition red, preventing a vacuous cleanup pass.
  it.skipIf(process.getuid?.() === 0)("the shared cleanup restores a locked directory before it removes the owned root", async () => {
    const root = ownedDemoRoot();
    await lockOwnedDirectory(join(root, "locked"));
    // Cleanup proves restoration only if this runner enforces the directory write bits before the restore runs.
    const removalError = await rm(join(root, "locked", "pinned")).then(
      () => undefined,
      (error: unknown) => error,
    );
    expect(
      removalError,
      "lock precondition failed: the runner ignores directory write bits or the locking chmod is missing",
    ).toMatchObject({ code: "EACCES" });
    await cleanupOwned();
    expect(await pathExists(root)).toBe(false);
  });

  it("refuses teardown while the recorded demo pid is live and permits it after exit", async () => {
    const run = await spawnCli(["--port", String(await getFreePort()), "--keep"]);
    try {
      await waitForOutput(run, /^Teardown: /m);
      const pidPath = join(run.home!, DEMO_PID_FILE_BASENAME);
      const pidFile = await readModeAndText(pidPath);
      expect(pidFile.mode).toBe(OPERATOR_TOKEN_FILE_MODE);
      expect(pidFile.text.trim()).toBe(String(run.child.pid));
      const tokenPath = run.stdout.match(/^Operator token file: (.+)$/m)![1];
      const token = (await readFile(tokenPath, "utf8")).trim();
      const refused = await spawnCli(["--teardown", run.home!]);
      expect((await waitForExit(refused)).code).toBe(1);
      expect(refused.stderr.trim().split("\n")).toEqual([`refusing to teardown live demo pid ${run.child.pid}: ${run.home}`]);
      assertNoTokenOutput(token, refused, false);
      expect(await pathExists(run.home!)).toBe(true);
      run.child.kill("SIGINT");
      expect(await waitForExit(run)).toEqual({ code: 0, signal: null });
      expect(await pathExists(run.home!)).toBe(true);
      const removed = await spawnCli(["--teardown", run.home!]);
      expect(await waitForExit(removed)).toEqual({ code: 0, signal: null });
      expect(await pathExists(run.home!)).toBe(false);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(run.home!)).toBe(false);
  });

  it("permits teardown of a stopped root without a pid file", async () => {
    const home = ownedDemoRoot();
    try {
      const run = await spawnCli(["--teardown", home]);
      expect(await waitForExit(run)).toEqual({ code: 0, signal: null });
      expect(await pathExists(home)).toBe(false);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(home)).toBe(false);
  });

  it("refuses teardown of a root whose pid file is not a pid and leaves it intact", async () => {
    const home = ownedDemoRoot();
    await writeFile(join(home, DEMO_PID_FILE_BASENAME), "not-a-pid\n");
    try {
      const run = await spawnCli(["--teardown", home]);
      expect(await waitForExit(run)).toEqual({ code: 1, signal: null });
      expect(run.stderr).toContain("refusing to teardown demo root with invalid pid: ");
      expect(await pathExists(join(home, DEMO_PID_FILE_BASENAME))).toBe(true);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(home)).toBe(false);
  });

  it("refuses teardown of a temp directory the seeder did not name", async () => {
    const foreign = await mkdtemp(join(demoTempParent(), "sanctuary-demo-foreign-"));
    roots.add(foreign);
    try {
      const run = await spawnCli(["--teardown", foreign]);
      expect(await waitForExit(run)).toEqual({ code: 1, signal: null });
      expect(run.stderr.trim()).toBe("refusing to teardown a path not created by the demo seeder");
      expect(await pathExists(foreign)).toBe(true);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(foreign)).toBe(false);
  });

  it("refuses teardown of a demo-named directory nested inside a demo root", async () => {
    const home = ownedDemoRoot();
    const nested = join(home, "sdf-nested");
    await mkdir(nested);
    try {
      const run = await spawnCli(["--teardown", nested]);
      expect(await waitForExit(run)).toEqual({ code: 1, signal: null });
      expect(run.stderr.trim()).toBe("refusing to teardown a path not created by the demo seeder");
      expect(await pathExists(nested)).toBe(true);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(home)).toBe(false);
  });

  it.each([[["--teardown"]], [["--teardown", "--keep"]]])("refuses %j without a path and starts no demo", async (args) => {
    const run = await spawnCli(args);
    try {
      expect(await waitForExit(run)).toEqual({ code: 1, signal: null });
      expect(run.stderr).toContain("--teardown needs the demo root path.");
      expect(run.stdout).not.toContain("Demo HOME:");
      expect(run.home).toBeUndefined();
    } finally {
      await cleanupOwned();
    }
  });

  it.each([false, true])("owns root cleanup on dashboard startup error (keep=%s)", async (keep) => {
    const port = await occupyEphemeralPort();
    const run = await spawnCli(["--port", String(port), ...(keep ? ["--keep"] : [])]);
    try {
      await waitForOutput(run, /^Demo HOME: /m);
      expect(await waitForExit(run)).toEqual({ code: 1, signal: null });
      expect(run.stdout).not.toContain("Dashboard URL:");
      expect(await pathExists(run.home!)).toBe(keep);
    } finally {
      await cleanupOwned();
    }
    expect(await pathExists(run.home!)).toBe(false);
  });
});

// Must match the operation and layer of the gate's decision row (gate.ts requestApproval) and the "Sentinels"
// label for l2 in EVIDENCE_LAYER_NAMES in server/src/dashboard/v1_1/client.ts.
const GATE_DECISION_LAYER = "l2";
const CHARTER_LAYER = "l3";
// The gate writes its row after the hold is released; 100 polls 50 ms apart bound the wait at 5 seconds.
const AUDIT_POLL_ATTEMPTS = 100;
const AUDIT_POLL_INTERVAL_MS = 50;
// A reset includes one stop and one seeded start; 60 s bounds it on a loaded build box.
const RESET_TIMEOUT_MS = 60_000;
// Two resets plus teardown within one test.
const RESET_TEST_TIMEOUT_MS = 3 * RESET_TIMEOUT_MS;
// Enough simultaneous first runs that an unserialized create would hand out different tokens.
const CONCURRENT_FIRST_RUNS = 8;
// Group and other read bits, which a reused token file must not carry.
const GROUP_OTHER_READABLE_MODE = 0o644;
// 22 = base64url length of 16 random bytes with no padding, the minted demo token.
const MINTED_TOKEN_PATTERN = /^[A-Za-z0-9_-]{22}$/;
// Must match the state file names in server/scripts/demo/reset.sh.
const RESET_TOKEN_FILE = "operator-token";
// Three lines: pid, ps lstart, demo root.
const RESET_INSTANCE_FILE = "demo-instance";
// A start time no live process can have, for the pid-reuse record.
const IMPOSSIBLE_LSTART = "Thu Jan  1 00:00:00 1970";

async function recordedRoot(stateDir: string): Promise<string> {
  const [, , root] = (await readFile(join(stateDir, RESET_INSTANCE_FILE), "utf8")).split("\n");
  expect(root).toBeTruthy();
  return root!;
}

function liveStartTime(pid: number): string {
  const out = spawnSync("ps", ["-o", "lstart=", "-p", String(pid)], { encoding: "utf8" });
  return out.stdout.trim().split(/\s+/).join(" ");
}

// A live process whose command line contains "seed-fortress" but which this test, not reset.sh, launched.
function spawnImpostor(): number {
  const child = spawn(process.execPath, ["-e", "setInterval(() => {}, 1000)", "seed-fortress"], { stdio: "ignore" });
  const pid = child.pid!;
  stops.push(async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = new Promise((resolveExit) => child.once("exit", resolveExit));
      child.kill("SIGKILL");
      await exited;
    }
  });
  return pid;
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

interface InboxCard {
  item_id: string;
  kind: string;
  tier?: string;
  resolved: boolean;
  agent_id?: string;
  approval_audit_id?: string;
  decision_history?: { source: string; decided_by: string };
  display_template_id: string;
}

async function hubInbox(baseUrl: string, token: string): Promise<InboxCard[]> {
  const payload = dataRecord(await getJson(baseUrl, "/api/hub/inbox", token));
  return dataRecord(payload.data).items as InboxCard[];
}

async function auditEntries(baseUrl: string, token: string): Promise<Array<Record<string, unknown>>> {
  const payload = dataRecord(await getJson(baseUrl, `/api/audit-log?limit=${AUDIT_READ_LIMIT}`, token));
  return payload.entries as Array<Record<string, unknown>>;
}

async function scratchDir(prefix: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  roots.add(dir);
  return dir;
}

interface ResetRun { code: number | null; stdout: string; stderr: string }

// Signals a whole process group, then waits for it to empty; SIGTERM first so a seeder removes its own root.
async function stopProcessGroup(pgid: number): Promise<void> {
  try { process.kill(-pgid, "SIGTERM"); } catch { return; }
  for (let attempt = 0; attempt < AUDIT_POLL_ATTEMPTS; attempt++) {
    try { process.kill(-pgid, 0); } catch { return; }
    await new Promise((resolveDelay) => setTimeout(resolveDelay, AUDIT_POLL_INTERVAL_MS));
  }
  try { process.kill(-pgid, "SIGKILL"); } catch { return; }
  // A SIGKILL is only a request: the group is reaped when the bounded wait sees it gone, or the cleanup fails.
  for (let attempt = 0; attempt < AUDIT_POLL_ATTEMPTS; attempt++) {
    try { process.kill(-pgid, 0); } catch { return; }
    await new Promise((resolveDelay) => setTimeout(resolveDelay, AUDIT_POLL_INTERVAL_MS));
  }
  throw new Error(`process group ${pgid} survived SIGKILL`);
}

async function runReset(env: NodeJS.ProcessEnv, bashArgs: string[] = []): Promise<ResetRun> {
  // Its own process group: the nohup'd demo inherits it, so the cleanup registered below, before
  // anything is awaited, reaps the demo too, whether reset fails, throws, times out or succeeds.
  const child = spawn("bash", [...bashArgs, "scripts/demo/reset.sh"], { cwd: process.cwd(), env, detached: true });
  const pgid = child.pid!;
  stops.push(() => stopProcessGroup(pgid));
  let stdout = "";
  let stderr = "";
  child.stdout.on("data", (chunk) => { stdout += String(chunk); });
  child.stderr.on("data", (chunk) => { stderr += String(chunk); });
  let timeout: ReturnType<typeof setTimeout> | undefined;
  try {
    const code = await Promise.race([
      new Promise<number | null>((resolveExit, rejectExit) => {
        child.once("error", rejectExit);
        child.once("close", (exitCode) => resolveExit(exitCode));
      }),
      new Promise<never>((_, rejectExit) => {
        timeout = setTimeout(() => {
          void stopProcessGroup(pgid);
          rejectExit(new Error(`reset did not finish in time: ${stderr}`));
        }, RESET_TIMEOUT_MS);
      }),
    ]);
    return { code, stdout, stderr };
  } finally {
    clearTimeout(timeout);
  }
}

// Stops a demo started in the background by reset.sh, through the pid file it recorded, and waits for the exit.
function stopRecordedDemo(root: string): () => Promise<void> {
  return async () => {
    const pidText = await readFile(join(root, DEMO_PID_FILE_BASENAME), "utf8").catch(() => undefined);
    if (pidText === undefined) return;
    const pid = Number(pidText.trim());
    try { process.kill(pid, "SIGTERM"); } catch { return; }
    for (let attempt = 0; attempt < AUDIT_POLL_ATTEMPTS; attempt++) {
      try { process.kill(pid, 0); } catch { return; }
      await new Promise((resolveDelay) => setTimeout(resolveDelay, AUDIT_POLL_INTERVAL_MS));
    }
    process.kill(pid, "SIGKILL");
  };
}

describe("seeded approvals go through the real gate", () => {
  it("names the requesting agent on each card and records a decision only as the gate's own audit entry", async () => {
    process.env.HOME = await makeFakeOperatorHome();
    const seeded = await seedOwned(ownedDemoRoot(), {
      passphrase: PASSPHRASE,
      port: await getFreePort(),
      startDashboard: true,
      removeOnStop: true,
    });
    const open = (await hubInbox(seeded.apiBaseUrl, seeded.authToken)).filter(
      (card) => card.kind === "approval_pending" && !card.resolved,
    );
    expect(open).toHaveLength(2);
    const tier1 = open.find((card) => card.display_template_id === "approval_pending.tier1.state_export");
    const tier2 = open.find((card) => card.display_template_id === "approval_pending.tier2.other");
    expect(tier1?.agent_id).toBe(seeded.agentIds[0]);
    expect(tier2?.agent_id).toBe(seeded.agentIds[1]);
    expect(tier2?.tier).toBe("tier2");

    // Nothing is recorded as decided before the operator decides.
    const before = await auditEntries(seeded.apiBaseUrl, seeded.authToken);
    expect(before.some((entry) => String(entry.operation).startsWith("gate_"))).toBe(false);
    expect(before.filter((entry) => entry.layer === CHARTER_LAYER).map((entry) => entry.operation)).toEqual([
      DEMO_APPROVALS_SEEDED_OPERATION,
    ]);

    const approved = await fetch(
      `${seeded.apiBaseUrl}/api/hub/inbox/${encodeURIComponent(tier1!.item_id)}/approve`,
      {
        method: "POST",
        headers: { Authorization: `Bearer ${seeded.authToken}`, "Content-Type": "application/json" },
        body: "{}",
      },
    );
    expect(approved.status).toBe(200);

    let decision: Record<string, unknown> | undefined;
    for (let attempt = 0; attempt < AUDIT_POLL_ATTEMPTS && !decision; attempt++) {
      decision = (await auditEntries(seeded.apiBaseUrl, seeded.authToken)).find(
        (entry) => entry.operation === `gate_approve:${DEMO_TIER1_OPERATION}`,
      );
      if (!decision) await new Promise((resolveDelay) => setTimeout(resolveDelay, AUDIT_POLL_INTERVAL_MS));
    }
    expect(decision?.layer).toBe(GATE_DECISION_LAYER);
    expect(decision?.details).toMatchObject({ tier: 1, decided_by: "human" });

    const after = await auditEntries(seeded.apiBaseUrl, seeded.authToken);
    // The fixture writes no decision of its own: every entry about the export is the gate's single row.
    expect(
      after.filter((entry) => String(entry.operation).includes(DEMO_TIER1_OPERATION)).map((entry) => entry.operation),
    ).toEqual([`gate_approve:${DEMO_TIER1_OPERATION}`]);
    expect(after.filter((entry) => entry.layer === CHARTER_LAYER).map((entry) => entry.operation)).toEqual([
      DEMO_APPROVALS_SEEDED_OPERATION,
    ]);

    const decided = (await hubInbox(seeded.apiBaseUrl, seeded.authToken)).find(
      (card) => card.resolved && card.approval_audit_id === tier1!.approval_audit_id,
    );
    expect(tier1?.approval_audit_id).toEqual(expect.any(String));
    expect(decided?.resolved).toBe(true);
    // Durable history exposes only facts carried by the audit row, which has no requesting-agent field.
    expect(decided?.agent_id).toBeUndefined();
    expect(decided?.decision_history).toMatchObject({ source: "verified", decided_by: "human" });
  });
});

describe("stable demo token file", () => {
  it("mints a mode-0600 token file once and reuses it afterwards", async () => {
    const path = join(await scratchDir("sanctuary-demo-token-"), "operator-token");
    const first = await loadOrCreateDemoTokenFile(path);
    expect(first.reused).toBe(false);
    expect(first.token).toMatch(MINTED_TOKEN_PATTERN);
    const file = await readModeAndText(path);
    expect(file.mode).toBe(OPERATOR_TOKEN_FILE_MODE);
    expect(file.text.trim()).toBe(first.token);
    expect(await loadOrCreateDemoTokenFile(path)).toEqual({ token: first.token, reused: true });
  });

  it("gives every concurrent first run the one published token and leaves no temp files", async () => {
    const dir = await scratchDir("sanctuary-demo-token-");
    const path = join(dir, "operator-token");
    const runs = await Promise.all(Array.from({ length: CONCURRENT_FIRST_RUNS }, () => loadOrCreateDemoTokenFile(path)));
    const tokens = new Set(runs.map((run) => run.token));
    expect(tokens.size).toBe(1);
    expect(runs.filter((run) => !run.reused)).toHaveLength(1);
    const file = await readModeAndText(path);
    expect(file.mode).toBe(OPERATOR_TOKEN_FILE_MODE);
    expect(file.text.trim()).toBe(runs[0]!.token);
    expect(await readdir(dir)).toEqual(["operator-token"]);
  });

  it("refuses an existing empty token file rather than writing into it", async () => {
    const path = join(await scratchDir("sanctuary-demo-token-"), "operator-token");
    await writeFile(path, "", { mode: OPERATOR_TOKEN_FILE_MODE });
    await expect(loadOrCreateDemoTokenFile(path)).rejects.toThrow(/does not hold a demo token/);
    expect(await readFile(path, "utf8")).toBe("");
  });

  it.skipIf(typeof process.getuid === "function" && process.getuid() === 0)(
    "reuses a valid token in a directory this user cannot write",
    async () => {
      const dir = await scratchDir("sanctuary-demo-token-");
      const path = join(dir, "operator-token");
      const { token } = await loadOrCreateDemoTokenFile(path);
      await chmod(dir, 0o500); // 0o500 = owner read and search, no write: a temp file cannot be created here
      try {
        await expect(loadOrCreateDemoTokenFile(path)).resolves.toEqual({ token, reused: true });
      } finally {
        await chmod(dir, 0o700); // owner read, write and search again, so scratch cleanup can remove it
      }
    },
  );

  it("refuses a token file readable by group or others", async () => {
    const path = join(await scratchDir("sanctuary-demo-token-"), "operator-token");
    const { token } = await loadOrCreateDemoTokenFile(path);
    await chmod(path, GROUP_OTHER_READABLE_MODE);
    const error = await loadOrCreateDemoTokenFile(path).then(() => undefined, (err: Error) => err);
    expect(error?.message).toMatch(/readable by group or others/);
    expect(error?.message).not.toContain(token);
  });

  it("refuses a symlink at the token path, even to a valid token, without echoing it", async () => {
    const dir = await scratchDir("sanctuary-demo-token-");
    const target = join(dir, "real-token");
    const { token } = await loadOrCreateDemoTokenFile(target);
    const link = join(dir, "operator-token");
    await symlink(target, link);
    const error = await loadOrCreateDemoTokenFile(link).then(() => undefined, (err: Error) => err);
    expect(error?.message).toMatch(/not a regular file/);
    expect(error?.message).not.toContain(token);
  });

  it("refuses a dangling symlink at the token path and creates nothing through it", async () => {
    const dir = await scratchDir("sanctuary-demo-token-");
    const target = join(dir, "would-be-created");
    const link = join(dir, "operator-token");
    await symlink(target, link);
    await expect(loadOrCreateDemoTokenFile(link)).rejects.toThrow(/not a regular file/);
    expect(await pathExists(target)).toBe(false);
  });

  it("refuses a FIFO at the token path without blocking", async () => {
    const path = join(await scratchDir("sanctuary-demo-token-"), "operator-token");
    expect(spawnSync("mkfifo", ["-m", "600", path]).status).toBe(0);
    await expect(loadOrCreateDemoTokenFile(path)).rejects.toThrow(/not a regular file/);
  });

  it.each([
    ["text that is not a token", "not a demo token at all\n"],
    ["a token shorter than a minted one", "abc123\n"],
  ])("refuses a file holding %s without echoing it", async (_label, contents) => {
    const path = join(await scratchDir("sanctuary-demo-token-"), "operator-token");
    await writeFile(path, contents, { mode: OPERATOR_TOKEN_FILE_MODE });
    const error = await loadOrCreateDemoTokenFile(path).then(() => undefined, (err: Error) => err);
    expect(error?.message).toMatch(/does not hold a demo token/);
    expect(error?.message).not.toContain(contents.trim());
  });

  it("serves the reused token from --token-file and prints only its path", async () => {
    const path = join(await scratchDir("sanctuary-demo-token-"), "operator-token");
    const { token } = await loadOrCreateDemoTokenFile(path);
    const run = await spawnCli(["--port", String(await getFreePort()), "--token-file", path]);
    try {
      await waitForOutput(run, /^Teardown: /m);
      expect(run.stdout).toContain(`Stable token file (reused): ${path}`);
      const apiBase = run.stdout.match(/^API base URL: (.+)$/m)![1]!;
      const pending = await fetch(`${apiBase}/api/pending`, { headers: { Authorization: `Bearer ${token}` } });
      expect(pending.status).toBe(200);
      await pending.body?.cancel();
      run.child.kill("SIGTERM");
      expect(await waitForExit(run)).toEqual({ code: 0, signal: null });
      assertNoTokenOutput(token, run, true);
      // The stable file outlives the demo root.
      expect((await readFile(path, "utf8")).trim()).toBe(token);
    } finally {
      await cleanupOwned();
    }
  });

  it.each([[["--token-file"]], [["--token-file", "--keep"]]])("refuses %j without a path and starts no demo", async (args) => {
    const run = await spawnCli(args);
    try {
      expect(await waitForExit(run)).toEqual({ code: 1, signal: null });
      expect(run.stderr).toContain("--token-file needs a path.");
      expect(run.stdout).not.toContain("Demo HOME:");
    } finally {
      await cleanupOwned();
    }
  });
});

describe("one-command demo reset", () => {
  it("stops the demo it started and restarts with the same token", async () => {
    const stateDir = await scratchDir("sanctuary-demo-reset-");
    const port = await getFreePort();
    const env = {
      ...process.env,
      HOME: await makeFakeOperatorHome(),
      SANCTUARY_DEMO_STATE_DIR: stateDir,
      SANCTUARY_DEMO_PORT: String(port),
      SANCTUARY_DEMO_PASSPHRASE: PASSPHRASE,
    };
    const apiBase = `http://127.0.0.1:${port}`;
    try {
      const first = await runReset(env);
      expect(first.code, first.stderr).toBe(0);
      const firstRoot = await recordedRoot(stateDir);
      roots.add(firstRoot);
      stops.push(stopRecordedDemo(firstRoot));
      const tokenFile = await readModeAndText(join(stateDir, RESET_TOKEN_FILE));
      expect(tokenFile.mode).toBe(OPERATOR_TOKEN_FILE_MODE);
      const token = tokenFile.text.trim();
      const before = await fetch(`${apiBase}/api/pending`, { headers: { Authorization: `Bearer ${token}` } });
      expect(before.status).toBe(200);
      await before.body?.cancel();

      const second = await runReset(env);
      expect(second.code, second.stderr).toBe(0);
      const secondRoot = await recordedRoot(stateDir);
      roots.add(secondRoot);
      stops.push(stopRecordedDemo(secondRoot));
      expect(secondRoot).not.toBe(firstRoot);
      // The previous demo removed its own root when the reset stopped it.
      expect(await pathExists(firstRoot)).toBe(false);
      expect((await readFile(join(stateDir, RESET_TOKEN_FILE), "utf8")).trim()).toBe(token);
      const after = await fetch(`${apiBase}/api/pending`, { headers: { Authorization: `Bearer ${token}` } });
      expect(after.status).toBe(200);
      await after.body?.cancel();
      for (const output of [first.stdout, second.stdout]) {
        expect(output).toContain(`Dashboard: ${apiBase}/v1.1`);
        expect(output).not.toContain(token);
      }
    } finally {
      await cleanupOwned();
    }
  }, RESET_TEST_TIMEOUT_MS);
});

describe("demo reset proves it launched the process before signalling it", () => {
  it.each(["a start time that differs", "a demo root that names a different pid"])(
    "refuses a recorded pid now held by another seed-fortress process with %s",
    async (variant) => {
      const stateDir = await scratchDir("sanctuary-demo-reset-");
      const root = await scratchDir("sanctuary-demo-reset-root-");
      const impostor = spawnImpostor();
      const lstart = variant === "a start time that differs" ? IMPOSSIBLE_LSTART : liveStartTime(impostor);
      // The root's own pid file names the impostor only in the start-time variant.
      const rootPid = variant === "a start time that differs" ? impostor : impostor + 1;
      await writeFile(join(root, DEMO_PID_FILE_BASENAME), `${rootPid}\n`, { mode: OPERATOR_TOKEN_FILE_MODE });
      const instancePath = join(stateDir, RESET_INSTANCE_FILE);
      await writeFile(instancePath, `${impostor}\n${lstart}\n${root}\n`, { mode: OPERATOR_TOKEN_FILE_MODE });
      try {
        const run = await runReset({
          ...process.env,
          HOME: await makeFakeOperatorHome(),
          SANCTUARY_DEMO_STATE_DIR: stateDir,
          SANCTUARY_DEMO_PORT: String(await getFreePort()),
          SANCTUARY_DEMO_PASSPHRASE: PASSPHRASE,
        });
        expect(run.code).toBe(1);
        expect(run.stderr).toContain(`Refusing to stop pid ${impostor}`);
        expect(run.stderr).toContain(`kill -TERM ${impostor}`);
        expect(run.stdout).not.toContain("Demo ready.");
        expect(isAlive(impostor)).toBe(true);
        // The record is kept so nothing is forgotten about the refused process.
        expect(await pathExists(instancePath)).toBe(true);
      } finally {
        await cleanupOwned();
      }
    },
    RESET_TIMEOUT_MS,
  );

  it("keeps its record when the previous demo root cannot be removed", async () => {
    const stateDir = await scratchDir("sanctuary-demo-reset-");
    // Not a seeder-named root under the temp parent, so the guarded teardown refuses it.
    const root = await scratchDir("sanctuary-demo-reset-root-");
    const exited = spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.pid))"], { encoding: "utf8" });
    const deadPid = Number(exited.stdout);
    expect(isAlive(deadPid)).toBe(false);
    const instancePath = join(stateDir, RESET_INSTANCE_FILE);
    await writeFile(instancePath, `${deadPid}\n${IMPOSSIBLE_LSTART}\n${root}\n`, { mode: OPERATOR_TOKEN_FILE_MODE });
    try {
      const run = await runReset({
        ...process.env,
        HOME: await makeFakeOperatorHome(),
        SANCTUARY_DEMO_STATE_DIR: stateDir,
        SANCTUARY_DEMO_PORT: String(await getFreePort()),
        SANCTUARY_DEMO_PASSPHRASE: PASSPHRASE,
      });
      expect(run.code).toBe(1);
      expect(run.stderr).toContain(`Could not remove the previous demo root ${root}`);
      expect(await pathExists(root)).toBe(true);
      expect(await pathExists(instancePath)).toBe(true);
      expect(run.stdout).not.toContain("Demo ready.");
    } finally {
      await cleanupOwned();
    }
  }, RESET_TIMEOUT_MS);
});

// PATH shims that stand in for the seeder, so the reset's startup arms run deterministically.
async function startupShims(mode: "never-ready" | "never-ready-pid-reused"): Promise<{ dir: string; pidFile: string }> {
  const dir = await scratchDir("sanctuary-demo-shim-");
  const pidFile = join(dir, "child.pid");
  const which = (name: string) => spawnSync("sh", ["-c", `command -v ${name}`], { encoding: "utf8" }).stdout.trim();
  const realSleep = which("sleep");
  const realPs = which("ps");
  // The "seeder" records its pid and stays up without ever logging readiness.
  await writeFile(join(dir, "node"), `#!/bin/sh\necho $$ > '${pidFile}'\nexec '${realSleep}' 300\n`, { mode: 0o700 });
  // Polls return at once, so the thirty-second ready wait elapses in well under a second.
  await writeFile(join(dir, "sleep"), "#!/bin/sh\nexit 0\n", { mode: 0o700 });
  if (mode === "never-ready-pid-reused") {
    // The first ps call (at launch) is real; later ones report another start time, as a reused pid would.
    const count = join(dir, "ps-count");
    await writeFile(join(dir, "ps"), `#!/bin/sh\nif [ -f '${count}' ]; then echo '${IMPOSSIBLE_LSTART}'; exit 0; fi\n: > '${count}'\nexec '${realPs}' "$@"\n`, { mode: 0o700 });
  }
  return { dir, pidFile };
}

async function readPid(path: string): Promise<number> {
  return Number((await readFile(path, "utf8")).trim());
}

describe("demo reset never signals a startup child it cannot prove is its own", () => {
  it("signals nothing when the new demo exits before it is ready", async () => {
    const stateDir = await scratchDir("sanctuary-demo-reset-");
    // The seeder cannot bind a held port, so it exits during startup.
    const port = await occupyEphemeralPort();
    const run = await runReset({
      ...process.env,
      HOME: await makeFakeOperatorHome(),
      SANCTUARY_DEMO_STATE_DIR: stateDir,
      SANCTUARY_DEMO_PORT: String(port),
      SANCTUARY_DEMO_PASSPHRASE: PASSPHRASE,
    }, ["-x"]);
    expect(run.code).toBe(1);
    expect(run.stderr).toContain("The demo process exited before it was ready.");
    // The trace shows every command run: no signal reached the freed pid, which may now be anything.
    expect(run.stderr).not.toMatch(/^\++ kill -TERM/m);
    expect(await pathExists(join(stateDir, RESET_INSTANCE_FILE))).toBe(false);
  }, RESET_TIMEOUT_MS);

  it("stops a timed-out demo only while its start time still matches the launch", async () => {
    const stateDir = await scratchDir("sanctuary-demo-reset-");
    const shims = await startupShims("never-ready");
    const run = await runReset({
      ...process.env,
      PATH: `${shims.dir}:${process.env.PATH ?? ""}`,
      HOME: await makeFakeOperatorHome(),
      SANCTUARY_DEMO_STATE_DIR: stateDir,
      SANCTUARY_DEMO_PORT: String(await getFreePort()),
    });
    const pid = await readPid(shims.pidFile);
    expect(run.code).toBe(1);
    expect(run.stderr).toContain(`Stopped the demo process (pid ${pid}) this script launched.`);
    for (let attempt = 0; attempt < AUDIT_POLL_ATTEMPTS && isAlive(pid); attempt++) {
      await new Promise((resolveDelay) => setTimeout(resolveDelay, AUDIT_POLL_INTERVAL_MS));
    }
    expect(isAlive(pid)).toBe(false);
  }, RESET_TIMEOUT_MS);

  it("refuses to signal a timed-out pid whose start time changed since launch", async () => {
    const stateDir = await scratchDir("sanctuary-demo-reset-");
    const shims = await startupShims("never-ready-pid-reused");
    const run = await runReset({
      ...process.env,
      PATH: `${shims.dir}:${process.env.PATH ?? ""}`,
      HOME: await makeFakeOperatorHome(),
      SANCTUARY_DEMO_STATE_DIR: stateDir,
      SANCTUARY_DEMO_PORT: String(await getFreePort()),
    });
    const pid = await readPid(shims.pidFile);
    expect(run.code).toBe(1);
    expect(run.stderr).toContain(`Refusing to stop pid ${pid}`);
    expect(run.stderr).toContain(`kill -TERM ${pid}`);
    // Still alive: the reset left it alone. The process-group cleanup registered by runReset reaps it.
    expect(isAlive(pid)).toBe(true);
  }, RESET_TIMEOUT_MS);
});

describe("demo reset refuses a temp parent it could not record", () => {
  it.each([["TMPDIR", "\n"], ["TMP", "\r"], ["TEMP", "\n"]])(
    "refuses to start when %s contains a line break",
    async (name, lineBreak) => {
      const stateDir = await scratchDir("sanctuary-demo-reset-");
      const run = await runReset({
        ...process.env,
        [name]: `${tmpdir()}${lineBreak}elsewhere`,
        HOME: await makeFakeOperatorHome(),
        SANCTUARY_DEMO_STATE_DIR: stateDir,
        SANCTUARY_DEMO_PORT: String(await getFreePort()),
        SANCTUARY_DEMO_PASSPHRASE: PASSPHRASE,
      });
      expect(run.code).toBe(1);
      expect(run.stderr).toContain(`Refusing to start: ${name} contains a line break`);
      // Nothing was launched: no log was opened and no demo recorded.
      expect(await pathExists(join(stateDir, "demo.log"))).toBe(false);
      expect(await pathExists(join(stateDir, RESET_INSTANCE_FILE))).toBe(false);
      expect(run.stdout).not.toContain("Demo ready.");
    },
    RESET_TIMEOUT_MS,
  );
});
