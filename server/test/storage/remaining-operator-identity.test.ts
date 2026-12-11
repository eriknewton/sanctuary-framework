import * as filesystem from "node:fs/promises";
import { EventEmitter } from "node:events";
import { mkdtemp, mkdir, readFile, rm, writeFile, symlink, link, lstat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";

vi.mock("node:fs/promises", async original => ({ ...await original<typeof import("node:fs/promises")>() }));
const calls = vi.hoisted(() => ({ fork: vi.fn() }));
vi.mock("node:child_process", async original => ({ ...await original<typeof import("node:child_process")>(), fork: calls.fork }));
import { closeOperatorFilesystem } from "../../src/storage/operator-fs.js";
import { FilesystemManifestStorage } from "../../src/cli/castle-wall-observe.js";
import { PosixFileGrantFsOps } from "../../src/file-grant/fs-ops.js";
import { writeTenantRuntime, RUNTIME_FILE_NAME } from "../../src/cli/agents/runtime.js";
import { loadOrCreateBrokerProducerSigner, resolveBrokerProducerPubKeyPath, resolveBrokerProducerPrivKeyPath } from "../../src/broker-mcp/producer-signature.js";
import { createFsGateCredentialAuthority } from "../../src/egress-gate/gate-credential.js";
import { realRehomeOps } from "../../src/wrap/auto-provision.js";
import { writeFileCustody } from "../../src/storage/custody-fs.js";

const operator = { uid: process.getuid!(), gid: process.getgid!() };
const foreignUid = operator.uid + 1;
const roots: string[] = [];
async function fixture(): Promise<string> { const root = await mkdtemp(join(tmpdir(), "ci-")); roots.push(root); return root; }
function rootIdentity() {
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  vi.stubEnv("SUDO_UID", String(operator.uid)); vi.stubEnv("SUDO_GID", String(operator.gid));
  const worker = Object.assign(new EventEmitter(), {
    connected: true, ref: vi.fn(), unref: vi.fn(), channel: { ref: vi.fn(), unref: vi.fn() },
    disconnect: () => worker.emit("exit", 0),
    send: vi.fn((request, callback) => { callback(null); queueMicrotask(() => worker.emit("message", { id: request.id, ok: false, error: { message: "fixture custody refusal" } })); }),
  });
  calls.fork.mockReturnValue(worker);
  return worker;
}
afterEach(async () => {
  await closeOperatorFilesystem(); vi.restoreAllMocks(); vi.unstubAllEnvs(); calls.fork.mockReset();
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

const shapes = ["linked leaf", "linked parent", "multiple names", "unexpected owner"] as const;
for (const kind of ["record", "credential", "export", "file grant", "observe promotion"] as const) {
  it.each(shapes)(`${kind} changes leave parent-process files unchanged with %s`, async shape => {
    const fixtureRoot = await fixture(); const root = join(fixtureRoot, "fortress"); await mkdir(root); const outside = join(fixtureRoot, "outside"); await writeFile(outside, "prior");
    const target = kind === "observe promotion" ? join(root, "policy", "egress", "rules", "rule.json") : kind === "file grant" ? join(root, "grants", "agent", "entry") : kind === "credential" ? resolveBrokerProducerPubKeyPath(root) : kind === "record" ? join(root, RUNTIME_FILE_NAME) : join(root, "target");
    await mkdir(dirname(target), { recursive: true, mode: 0o700 });
    if (shape === "linked leaf") await symlink(outside, target);
    else if (shape === "multiple names") await link(outside, target);
    else await writeFile(target, "prior");
    if (shape === "linked parent") { await filesystem.rename(dirname(target), `${dirname(target)}-real`); await symlink(`${dirname(target)}-real`, dirname(target)); }
    if (kind === "credential") { const key = resolveBrokerProducerPrivKeyPath(root); await mkdir(dirname(key), { recursive: true }); await writeFile(key, Buffer.alloc(32, 1)); }
    const before = await lstat(target);
    if (shape === "unexpected owner") {
      const original = filesystem.lstat;
      vi.spyOn(filesystem, "lstat").mockImplementation(async (...args: Parameters<typeof original>) => {
        const info = await original(...args); if (String(args[0]) === target) Object.assign(info, { uid: foreignUid }); return info;
      });
    }
    const worker = rootIdentity();
    const parentMkdir = vi.spyOn(filesystem, "mkdir");
    const parentWrite = vi.spyOn(filesystem, "writeFile");
    const action = kind === "observe promotion" ? new FilesystemManifestStorage(join(root, "policy", "egress")).writeRule("rule.json", Buffer.from("next"))
      : kind === "file grant" ? new PosixFileGrantFsOps(root).place(outside, "agent/entry")
      : kind === "record" ? writeTenantRuntime(root, {} as never)
      : kind === "credential" ? loadOrCreateBrokerProducerSigner(root)
      : writeFileCustody(target, "next", { mode: 0o600, fortressBase: root });
    await action.catch(() => undefined);
    expect(worker.send).toHaveBeenCalled();
    expect(parentMkdir).not.toHaveBeenCalled(); expect(parentWrite).not.toHaveBeenCalled();
    expect(calls.fork).toHaveBeenCalledWith(expect.any(String), [String(operator.uid), String(operator.gid)], expect.objectContaining({ uid: operator.uid, gid: operator.gid, cwd: "/" }));
    expect(await readFile(outside, "utf8")).toBe("prior"); expect((await lstat(target)).ino).toBe(before.ino);
  });
}

it.each(shapes)("gate credential overrides refuse root before publication with %s", async shape => {
  const root = await fixture(); const path = join(root, "cred"); const original = join(root, "prior"); await writeFile(original, "prior");
  if (shape === "linked parent") await symlink(root, path); else await mkdir(path);
  const leaf = join(path, "501.accept");
  if (shape === "linked leaf") await symlink(original, leaf); else if (shape === "multiple names") await link(original, leaf); else await writeFile(leaf, "prior");
  rootIdentity();
  expect(() => createFsGateCredentialAuthority({ gateUid: operator.uid, dir: path })).toThrow("Root system custody refused");
  expect(await readFile(original, "utf8")).toBe("prior"); expect(await readFile(leaf, "utf8")).toBe("prior");
});

it.each(shapes)("an existing agent home is inspected by its account with %s", async shape => {
  const root = await fixture(); const home = join(root, "existing-home"); await mkdir(home); const prior = join(root, "prior"); await writeFile(prior, "prior");
  const path = join(home, "record");
  if (shape === "linked leaf") await symlink(prior, path); else if (shape === "multiple names") await link(prior, path); else await writeFile(path, "prior");
  let transferHome = home;
  if (shape === "linked parent") { transferHome = join(root, "home-alias", "record"); await symlink(home, join(root, "home-alias")); }
  if (shape === "unexpected owner") {
    const sample = filesystem.lstat;
    vi.spyOn(filesystem, "lstat").mockImplementation(async (...args: Parameters<typeof sample>) => {
      const held = await sample(...args); return String(args[0]) === path ? Object.assign(held, { uid: foreignUid }) : held;
    });
  }
  const worker = rootIdentity();
  const parentOpen = vi.spyOn(filesystem, "open"); const parentChown = vi.spyOn(filesystem, "chown");
  await expect(realRehomeOps({ home: root, ...operator }, { backupRoot: root }).chown(transferHome, operator.uid, operator.gid)).rejects.toThrow("fixture custody refusal");
  expect(worker.send).toHaveBeenCalledWith(expect.objectContaining({ change: expect.objectContaining({ op: "inspectOwner", path: transferHome, uid: operator.uid }) }), expect.any(Function));
  expect(calls.fork).toHaveBeenCalledWith(expect.any(String), [String(operator.uid), String(operator.gid)], expect.objectContaining(operator));
  expect(parentOpen).not.toHaveBeenCalled(); expect(parentChown).not.toHaveBeenCalled();
  expect(await readFile(prior, "utf8")).toBe("prior"); expect(await readFile(path, "utf8")).toBe("prior");
});

it("liveness publication uses the declared daemon owner without sudo variables", async () => {
  const { LivenessRecordPublisher } = await import("../../src/castle-wall/liveness/record-store.js");
  const root = await fixture(); const worker = rootIdentity(); vi.stubEnv("SUDO_UID", ""); vi.stubEnv("SUDO_GID", "");
  const publisher = new LivenessRecordPublisher({ fortressPath: root, fileName: "daemon.json", instance: "fixture", bootId: "boot", instanceStartedUptimeMs: 1, operatorUid: operator.uid, operator });
  await expect(publisher.publish({ record: "fixture" })).rejects.toThrow("fixture custody refusal");
  expect(worker.send).toHaveBeenCalled(); expect(publisher.stats()).toEqual({ published: 0, failures: 1 });
  expect(calls.fork).toHaveBeenCalledWith(expect.any(String), [String(operator.uid), String(operator.gid)], expect.objectContaining(operator));
});

it("file-grant publication stops after helper cleanup refusal", async () => {
  const root = await fixture(); const source = join(root, "source"); await writeFile(source, "prior");
  const worker = rootIdentity();
  worker.send.mockImplementation((request, callback) => {
    callback(null);
    queueMicrotask(() => worker.emit("message", request.change.op === "mkdir"
      ? { id: request.id, ok: true }
      : { id: request.id, ok: false, error: { message: "fixture cleanup refusal" } }));
  });
  await expect(new PosixFileGrantFsOps(root).place(source, "agent/entry")).rejects.toThrow("fixture cleanup refusal");
  expect(worker.send.mock.calls.map(([request]) => request.change.op)).toEqual(["mkdir", "mkdir", "remove"]);
  expect(await readFile(source, "utf8")).toBe("prior");
});

it("root configuration publication retains helper custody for storage aliases", async () => {
  const { saveConfig } = await import("../../src/config.js");
  const root = await fixture(); const home = join(root, "fortress"); await mkdir(home);
  const alias = join(root, "alias"); await symlink(home, alias);
  const path = join(home, "sanctuary.json"); await writeFile(path, "prior");
  const worker = rootIdentity(); const parentWrite = vi.spyOn(filesystem, "writeFile");
  await expect(saveConfig({ storage_path: alias } as never)).rejects.toThrow("fixture custody refusal");
  expect(worker.send).toHaveBeenCalledWith(expect.objectContaining({ change: expect.objectContaining({ op: "write", options: expect.objectContaining({ fortressBase: alias }) }) }), expect.any(Function));
  expect(parentWrite).not.toHaveBeenCalled(); expect(await readFile(path, "utf8")).toBe("prior");
});

it.each(shapes)("anchor staging retains system custody with an operator temp directory containing %s", async shape => {
  const { diffTransientPfRules } = await import("../../src/egress-gate/drift-guard.js");
  const root = await fixture(); const temp = join(root, "temp"); await mkdir(temp); const prior = join(root, "prior"); await writeFile(prior, "prior"); const leaf = join(temp, "expected-main.conf");
  if (shape === "linked leaf") await symlink(prior, leaf); else if (shape === "multiple names") await link(prior, leaf); else await writeFile(leaf, "prior");
  if (shape === "linked parent") { await filesystem.rename(temp, `${temp}-real`); await symlink(`${temp}-real`, temp); }
  const config = join(root, "pf.conf"); await writeFile(config, "");
  rootIdentity(); vi.stubEnv("TMPDIR", temp);
  const staging = vi.spyOn(filesystem, "mkdtemp").mockRejectedValue(new Error("fixture system staging refusal"));
  const runner = { run: vi.fn(async () => ({ code: 0, stdout: "", stderr: "" })) };
  await expect(diffTransientPfRules(runner, { mainConfPath: config })).rejects.toThrow("fixture system staging refusal");
  expect(staging).toHaveBeenCalledWith("/var/run/sanctuary-pf-diff-");
  expect(runner.run.mock.calls).toEqual([["pfctl", ["-sr"]]]);
  expect(await readFile(prior, "utf8")).toBe("prior"); expect(await readFile(leaf, "utf8")).toBe("prior");
});
