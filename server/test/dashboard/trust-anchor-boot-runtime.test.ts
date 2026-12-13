import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createHash } from "node:crypto";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import { promisify } from "node:util";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import * as fs from "node:fs/promises";
import * as childProcess from "node:child_process";
import * as anchor from "../../src/cli/castle-wall-trust-anchor.js";
import { bootServiceInstalled, CASTLE_WALL_BOOT_PLIST_PATH, renderBootLaunchDaemonPlist } from "../../src/cli/castle-wall-boot.js";
import { CASTLE_WALL_BOOT_RUNTIME_DIR, CASTLE_WALL_PROTECTED_DIR } from "../../src/cli/castle-wall-boot-runtime.js";
import { ED25519_PUBLIC_KEY_BYTES } from "../../src/core/crypto-suite-registry.js";
import { createTrustAnchorObserver } from "../../src/dashboard/trust-anchor-observer.js";

vi.mock("node:fs/promises", async importOriginal => {
  const actual = await importOriginal<typeof fs>();
  return { ...actual, lstat: vi.fn(), open: vi.fn(), stat: vi.fn() };
});
vi.mock("node:child_process", async importOriginal => {
  const actual = await importOriginal<typeof childProcess>();
  const { promisify } = await import("node:util");
  return { ...actual, spawn: vi.fn(), execFile: Object.assign(vi.fn(), { [promisify.custom]: vi.fn() }) };
});

const PIN = Buffer.alloc(ED25519_PUBLIC_KEY_BYTES, 1); // Public fixture bytes, never a real machine pin.
const SIGNER_BYTES = Buffer.from("fixture signed client");
const digest = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");
const signer = join(CASTLE_WALL_BOOT_RUNTIME_DIR, `signer-client-${digest(SIGNER_BYTES)}`);
const NODE_BYTES = Buffer.from("fixture node");
const CLI_BYTES = Buffer.from("fixture daemon");
const node = join(CASTLE_WALL_BOOT_RUNTIME_DIR, `node-${digest(NODE_BYTES)}`);
const cli = join(CASTLE_WALL_BOOT_RUNTIME_DIR, `cli-${digest(CLI_BYTES)}.js`);
const parents = ["/Library/Application Support", CASTLE_WALL_PROTECTED_DIR, CASTLE_WALL_BOOT_RUNTIME_DIR];
const steps = [...parents, signer];
const app = "/Applications/Sanctuary-CastleWall.app/Contents/MacOS/castle-wall-signer-client";
const codesign = vi.mocked(promisify(childProcess.execFile));
let directory: string;
let userOwned: string | undefined;
const fixturePath = (path: string) => join(directory, path);

beforeEach(async () => {
  vi.resetAllMocks();
  userOwned = undefined;
  const actual = await vi.importActual<typeof fs>("node:fs/promises");
  directory = await actual.mkdtemp(join(tmpdir(), "anchor-runtime-"));
  // Filesystem operations stay inside the fixture while the production resolver sees only its fixed machine paths.
  vi.mocked(fs.lstat).mockImplementation(async path => {
    const stats = await actual.lstat(fixturePath(String(path)));
    stats.uid = String(path) === userOwned ? 501 : 0; // Model macOS operator uid 501 versus POSIX root without chown or elevation.
    return stats;
  });
  vi.mocked(fs.open).mockImplementation(async (path, flags, mode) => {
    const handle = await actual.open(fixturePath(String(path)), flags, mode);
    const stat = handle.stat.bind(handle);
    vi.spyOn(handle, "stat").mockImplementation(async () => {
      const stats = await stat();
      stats.uid = String(path) === userOwned ? 501 : 0; // Descriptor ownership must agree with the fixture pathname ownership.
      return stats;
    });
    return handle;
  });
  vi.mocked(fs.stat).mockImplementation(async path => {
    const stats = await actual.stat(fixturePath(String(path)));
    stats.uid = 0;
    return stats;
  });
  await actual.mkdir(fixturePath(CASTLE_WALL_BOOT_RUNTIME_DIR), { recursive: true });
  await actual.mkdir(fixturePath(dirname(CASTLE_WALL_BOOT_PLIST_PATH)), { recursive: true });
  await actual.writeFile(fixturePath(node), NODE_BYTES, { mode: 0o555 }); // Match the installed executable's read/execute-only mode.
  await actual.writeFile(fixturePath(cli), CLI_BYTES, { mode: 0o444 }); // Match the installed JavaScript snapshot's read-only mode.
  await actual.writeFile(fixturePath(signer), SIGNER_BYTES, { mode: 0o555 });
  await actual.writeFile(fixturePath(CASTLE_WALL_BOOT_PLIST_PATH), renderBootLaunchDaemonPlist({
    programArguments: [node, cli, "castle-wall", "daemon", "--safe-mode", "--launchd"],
    fortressPath: directory, signerClientPath: signer,
  }));
  await actual.mkdir(fixturePath(dirname(app)), { recursive: true });
  await actual.writeFile(fixturePath(app), "tempting fallback", { mode: 0o555 });
  codesign.mockResolvedValue({ stdout: "", stderr: "" });
  vi.mocked(childProcess.spawn).mockImplementation(() => {
    const child = Object.assign(new EventEmitter(), { stdin: new PassThrough(), stdout: new PassThrough(), stderr: new PassThrough(), kill: vi.fn() });
    queueMicrotask(() => { child.stdout.write(PIN.toString("base64url")); child.emit("close", 0); });
    return child as unknown as ReturnType<typeof childProcess.spawn>;
  });
});
afterEach(async () => {
  vi.restoreAllMocks();
  const actual = await vi.importActual<typeof fs>("node:fs/promises");
  await actual.rm(directory, { recursive: true, force: true });
});

async function observe() {
  const query = vi.spyOn(anchor, "observeTrustAnchor");
  const read = createTrustAnchorObserver({ platform: "darwin", env: { HOME: directory, SANCTUARY_CASTLE_SIGNER_CLIENT: app },
    signerClientPath: app, signerClientCandidates: [app], globalPinReader: async () => PIN });
  expect(read()).toBe("unknown");
  await query.mock.results[0]!.value;
  return read();
}
async function refused() {
  expect(await observe()).toBe("unknown");
  expect(childProcess.spawn).not.toHaveBeenCalled();
}

describe("dashboard installed boot-runtime evidence", () => {
  it("runs only the service-selected signer after custody, digest and signature verification", async () => {
    expect(await observe()).toBe("consistent");
    expect(childProcess.spawn).toHaveBeenCalledExactlyOnceWith(signer, ["get-pubkey"], expect.any(Object));
    expect(codesign).toHaveBeenCalledExactlyOnceWith("/usr/bin/codesign", ["--verify", "--strict",
      '--requirement=anchor apple generic and certificate leaf[subject.OU] = "YFQSWQ9BJN" and identifier "ai.sanctuaryprotocol.macos.castle-wall.signer-client"', signer],
    expect.objectContaining({ timeout: anchor.TRUST_ANCHOR_QUERY_TIMEOUT_MS, killSignal: "SIGKILL" }));
    for (const step of steps) expect(fs.lstat).toHaveBeenCalledWith(step);
    expect(fs.stat).not.toHaveBeenCalled();
    expect(codesign.mock.invocationCallOrder[0]).toBeLessThan(vi.mocked(childProcess.spawn).mock.invocationCallOrder[0]!);
  });
  it("never opens the node or CLI snapshots and reads the signer once per query", async () => {
    expect(await observe()).toBe("consistent");
    const touched = [...vi.mocked(fs.open).mock.calls, ...vi.mocked(fs.lstat).mock.calls].map(([path]) => String(path));
    // The dashboard never runs these snapshots, so reading or hashing them is pure cost (the bundled node is over 100 MB).
    expect(touched).not.toContain(node);
    expect(touched).not.toContain(cli);
    // One read means one hash, in the check that guards the run.
    expect(vi.mocked(fs.open).mock.calls.filter(([path]) => String(path) === signer)).toHaveLength(1);
  });
  it("status inspection still verifies the node and CLI snapshots exactly as before", async () => {
    expect(await bootServiceInstalled()).toBe(true);
    const opened = vi.mocked(fs.open).mock.calls.map(([path]) => String(path));
    expect(opened).toContain(node);
    expect(opened).toContain(cli);
    await fs.chmod(fixturePath(node), 0o755); // Permit fixture replacement, then restore the required executable mode.
    await fs.writeFile(fixturePath(node), "wrong contents");
    await fs.chmod(fixturePath(node), 0o555);
    expect(await bootServiceInstalled()).toBe(false);
  });
  it("no boot service reads unknown even with an available Applications client", async () => {
    await fs.rm(fixturePath(CASTLE_WALL_BOOT_PLIST_PATH));
    await refused();
  });
  it("no boot runtime reads unknown even with an available Applications client", async () => {
    await fs.rm(fixturePath(CASTLE_WALL_BOOT_RUNTIME_DIR), { recursive: true });
    await refused();
  });
  it.each(steps)("a user-owned step reads unknown: %s", async step => {
    userOwned = step;
    await refused();
  });
  it.each(steps)("a group-writable step reads unknown: %s", async step => {
    await fs.chmod(fixturePath(step), 0o775); // Add group write to otherwise traversable fixture custody.
    await refused();
  });
  it.each(steps)("an other-writable step reads unknown: %s", async step => {
    await fs.chmod(fixturePath(step), 0o757); // Add other write independently of the group-write case.
    await refused();
  });
  it.each(steps)("a link at any custody step reads unknown: %s", async step => {
    const target = `${fixturePath(step)}-target`;
    await fs.rename(fixturePath(step), target);
    await fs.symlink(target, fixturePath(step));
    await refused();
  });
  it("a digest mismatch reads unknown", async () => {
    await fs.chmod(fixturePath(signer), 0o755); // Permit fixture replacement, then restore the required executable mode.
    await fs.writeFile(fixturePath(signer), "wrong contents");
    await fs.chmod(fixturePath(signer), 0o555);
    await refused();
  });
  it("a failed signer signature reads unknown", async () => {
    codesign.mockRejectedValue(new Error("designated requirement failed"));
    await refused();
  });
  it("an operator-owned service definition cannot select dashboard evidence", async () => {
    userOwned = CASTLE_WALL_BOOT_PLIST_PATH;
    await refused();
  });
});
