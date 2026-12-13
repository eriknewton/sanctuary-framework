import { spawn } from "node:child_process";
import * as fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ root: "", changes: [] as { change: any; identity: any }[], processes: [] as any[], beforeChange: undefined as undefined | ((change: any) => Promise<void>) }));
const BACKUPS = "/var/root/.sanctuary-rehome-backups";
const ACCOUNT = "/var/sanctuary-agents/fixture";
const owner = { uid: process.getuid!(), gid: process.getgid!() };
const account = { uid: owner.uid + 1, gid: owner.gid + 1 }; // Distinct declared account credentials.
const readUtf8 = (file: string) => fs.readFile(file, "utf8");
function mapped(path: unknown): any {
  if (typeof path !== "string") return path;
  if (path.startsWith(BACKUPS)) return join(state.root, "backups") + path.slice(BACKUPS.length);
  if (path === "/var/sanctuary-agents") return state.root;
  if (path.startsWith(ACCOUNT)) return join(state.root, "account") + path.slice(ACCOUNT.length);
  return path;
}
vi.mock("node:fs/promises", async original => {
  const real = await original<typeof import("node:fs/promises")>();
  const result: Record<string, any> = { ...real };
  for (const name of ["mkdir", "rm", "lstat", "readFile", "readdir", "chmod", "writeFile", "access"] as const) result[name] = (path: any, ...args: any[]) => (real[name] as any)(mapped(path), ...args);
  for (const name of ["stat", "lstat"] as const) result[name] = async (path: string, ...args: any[]) => {
    const sample = await (real[name] as any)(mapped(path), ...args);
    if (path.startsWith(ACCOUNT)) sample.uid = account.uid;
    if (path === "/var/sanctuary-agents" || path.startsWith(BACKUPS) && sample.isDirectory()) sample.uid = 0;
    return sample;
  };
  result.rename = (from: string, to: string) => real.rename(mapped(from), mapped(to));
  result.open = async (path: any, ...args: any[]) => {
    const handle = await (real.open as any)(mapped(path), ...args);
    if (String(path).startsWith(BACKUPS) || String(path).startsWith(ACCOUNT) || path === "/var/sanctuary-agents") {
      const sample = await handle.stat();
      if (sample.isDirectory()) {
        const stat = handle.stat.bind(handle);
        handle.stat = async (...values: any[]) => Object.assign(await stat(...values), { uid: String(path).startsWith(ACCOUNT) ? account.uid : 0 });
      }
    }
    return handle;
  };
  return result;
});
vi.mock("../../src/storage/operator-fs.js", async original => {
  const real = await original<typeof import("../../src/storage/operator-fs.js")>();
  return { ...real, isPrivilegedFilesystemParent: () => true, filesystemOperator: () => ({ uid: process.getuid!(), gid: process.getgid!() }), operatorChange: async (change: any, identity: any) => {
    state.changes.push({ change, identity });
    await state.beforeChange?.(change);
    const translated = { ...change, path: mapped(change.path), ...(change.base ? { base: mapped(change.base) } : {}), ...(change.destination ? { destination: mapped(change.destination), destinationBase: mapped(change.destinationBase) } : {}) };
    if (change.op === "inspectOwner") translated.uid = process.getuid!();
    const { performOperatorChange } = await import("../../src/storage/operator-fs-operations.js");
    return performOperatorChange(translated);
  } };
});
import { realRehomeOps } from "../../src/wrap/auto-provision.js";
import { executeRehomePlan, restoreRehomeSteps, type RehomePlan } from "../../src/castle-wall/provision/rehome.js";
import { backupRecordPath, backupFingerprint, restoreTreeBackup } from "../../src/storage/operator-fs-backup.js";
import { fingerprintTree, movedTreePath } from "../../src/storage/operator-fs-tree.js";

beforeEach(async () => {
  state.root = await fs.mkdtemp(join(tmpdir(), "rp-"));
  state.changes = []; state.processes = []; state.beforeChange = undefined;
  await fs.mkdir(join(state.root, "account"), { mode: 0o700 });
  await fs.mkdir(join(state.root, "backups"), { mode: 0o700 });
});
afterEach(async () => { await fs.rm(state.root, { recursive: true, force: true }); });
function operations() {
  return realRehomeOps({ home: ACCOUNT, ...account }, { transferDependencies: { start: (file, args, options) => {
    state.processes.push({ file, args, options });
    return spawn(file, args.map(mapped), { ...options, ...owner });
  } } });
}
async function setup() {
  const source = join(state.root, "source"); const destination = `${ACCOUNT}/destination`;
  await fs.writeFile(source, "original", { mode: 0o755 });
  const ops = operations(); await ops.verifyDestinationHomeCustody(ACCOUNT, account);
  return { source, destination, ops };
}

it("production move and later restore start tar with the two declared owners", async () => {
  const { source, destination, ops } = await setup();
  const before = await fingerprintTree(source);
  const { backupPath } = await ops.backup(source);
  await ops.move(source, destination);
  expect(await fingerprintTree(mapped(destination))).toEqual(before);
  expect(await ops.restore(destination, source, backupPath)).toEqual({ restored: true });
  expect(await fingerprintTree(source)).toEqual(before);
  expect(state.processes.map(call => call.options.uid)).toEqual([owner.uid, owner.uid, owner.uid, account.uid, account.uid, owner.uid]);
  expect(state.changes.filter(entry => entry.change.op === "remove" && entry.change.path === destination).every(entry => entry.identity.uid === account.uid)).toBe(true);
  expect((await fs.readdir(join(state.root, "account")))).toEqual([]);
});

it("production rollback restores to a free conflict path and preserves a recreated source", async () => {
  const { source, destination, ops } = await setup();
  await ops.move(source, destination);
  await fs.writeFile(source, "recreated");
  await fs.writeFile(`${source}.restored-conflict`, "earlier");
  const result = await ops.restore(destination, source);
  expect(result.restored).toBe(false);
  expect(result.conflictPath).toBe(`${source}.restored-conflict.1`);
  expect(await fs.readFile(result.conflictPath!, "utf8")).toBe("original");
  expect(await fs.readFile(source, "utf8")).toBe("recreated");
  expect(await fs.readFile(`${source}.restored-conflict`, "utf8")).toBe("earlier");
  expect(await fs.readdir(join(state.root, "account"))).toEqual([]);
});

it("production displacement stores one archive and puts the account tree back", async () => {
  const { destination, ops } = await setup();
  await fs.writeFile(destination, "prior destination", { mode: 0o700 });
  const before = await fingerprintTree(mapped(destination));
  const { displacedPath } = await ops.displaceDestination(destination);
  expect((await fs.stat(mapped(displacedPath))).isFile()).toBe(true);
  expect((await fs.stat(mapped(displacedPath))).mode & 0o777).toBe(0o600);
  expect(await fs.readdir(join(state.root, "account"))).toEqual([]);
  expect(await ops.restoreDisplacedDestination(displacedPath, destination)).toEqual({ restored: true });
  expect(await fingerprintTree(mapped(destination))).toEqual(before);
  expect(state.processes.map(call => call.options.uid)).toEqual([account.uid, account.uid, account.uid]);
});

it("production displacement restore preserves an occupied account destination", async () => {
  const { destination, ops } = await setup();
  await fs.writeFile(destination, "prior destination");
  const { displacedPath } = await ops.displaceDestination(destination);
  await fs.writeFile(destination, "recreated");
  expect(await ops.restoreDisplacedDestination(displacedPath, destination)).toEqual({ restored: false, conflictPath: displacedPath });
  expect(await fs.readFile(destination, "utf8")).toBe("recreated");
  expect((await fs.stat(mapped(displacedPath))).isFile()).toBe(true);
});

it("production restore falls back to its recorded archive when the account copy is absent", async () => {
  const { source, destination, ops } = await setup();
  const { backupPath } = await ops.backup(source);
  await fs.rm(source);
  expect(await ops.restore(destination, source, backupPath)).toEqual({ restored: true });
  expect(await fs.readFile(source, "utf8")).toBe("original");
  expect((await fs.stat(source)).mode & 0o777).toBe(0o755);
});

it("production source-duplicate restore retains both an occupied source and its backup", async () => {
  const { source, ops } = await setup();
  const { backupPath } = await ops.backup(source);
  await fs.writeFile(source, "recreated");
  const result = await ops.restoreSourceDuplicate(backupPath, source);
  expect(result).toEqual({ restored: false, conflictPath: `${source}.restored-conflict` });
  expect(await fs.readFile(source, "utf8")).toBe("recreated");
  expect(await fs.readFile(result.conflictPath!, "utf8")).toBe("original");
  expect((await fs.stat(mapped(backupPath))).isFile()).toBe(true);
});

it("the production plan carries completed moves into rollback after a later step fails", async () => {
  const { source, destination, ops } = await setup();
  const nextSource = join(state.root, "next"); await fs.writeFile(nextSource, "next original");
  const plan: RehomePlan = { harnessId: "fixture", newAccountHome: ACCOUNT, requiresInteractiveReconsent: false, steps: [
    { entry: { sourcePath: source, destRelativePath: "destination", isSecret: true }, destPath: destination },
    { entry: { sourcePath: nextSource, destRelativePath: "next", isSecret: true }, destPath: `${ACCOUNT}/next` },
  ] };
  const realMove = ops.move;
  ops.move = async (...args) => {
    if (args[0] === nextSource) throw new Error("later move refused");
    return realMove(...args);
  };
  let failure: any;
  try { await executeRehomePlan(plan, ops, account); } catch (error) { failure = error; }
  expect(failure.message).toContain("later move refused");
  expect(failure.partialResults.some((result: any) => result.status === "moved")).toBe(true);
  const restored = await restoreRehomeSteps(failure.partialResults, operations(), owner);
  expect(restored.fullyRestored).toBe(true);
  expect(await fs.readFile(source, "utf8")).toBe("original");
  expect(await fs.readFile(nextSource, "utf8")).toBe("next original");
  expect(await fs.readdir(join(state.root, "account"))).toEqual([]);
});

it("backup reuse requires matching regular-file modes as well as the legacy digest", async () => {
  const { source, ops } = await setup();
  const first = await ops.backup(source);
  await fs.chmod(source, 0o600);
  const second = await ops.backup(source);
  expect(second.backupPath).not.toBe(first.backupPath);
  expect((await fs.stat(mapped(first.backupPath))).isFile()).toBe(true);
  expect((await fs.stat(mapped(second.backupPath))).isFile()).toBe(true);
  await fs.rm(source);
  expect(await ops.restoreSourceDuplicate(second.backupPath, source)).toEqual({ restored: true });
  expect((await fs.stat(source)).mode & 0o777).toBe(0o600);
});


it.each(["backup", "displacement", "restore"])("production %s requires system tar before any change", async operation => {
  const { source, destination, ops } = await setup();
  await fs.writeFile(destination, "account original");
  state.changes = []; state.processes = [];
  const original = fs.open;
  const probe = vi.spyOn(fs, "open").mockImplementation(async (...args: Parameters<typeof original>) => {
    if (String(args[0]) === "/usr/bin/tar" || String(args[0]) === "/usr/bin/bsdtar") throw Object.assign(new Error("system tar unavailable"), { code: "ENOENT" });
    return original(...args);
  });
  try {
    const action = operation === "backup" ? ops.backup(source) : operation === "displacement" ? ops.displaceDestination(destination) : ops.restore(destination, join(state.root, "absent", "source"));
    await expect(action).rejects.toThrow("system tar unavailable");
    expect(state.changes).toEqual([]); expect(state.processes).toEqual([]);
    expect(await fs.readdir(state.root)).toEqual(["account", "backups", "source"]);
    expect(await fs.readdir(join(state.root, "backups"))).toEqual([]);
    expect(await fs.readFile(source, "utf8")).toBe("original");
    expect(await fs.readFile(destination, "utf8")).toBe("account original");
  } finally { probe.mockRestore(); }
});

function singlePlan(source: string, destination: string): RehomePlan {
  return { harnessId: "fixture", newAccountHome: ACCOUNT, requiresInteractiveReconsent: false, steps: [
    { entry: { sourcePath: source, destRelativePath: "destination", isSecret: true }, destPath: destination },
  ] };
}

it("a refused rename records no move and a second run uses the whole source", async () => {
  const { source, destination, ops } = await setup();
  state.beforeChange = async change => { if (change.op === "rename" && change.path === source) throw new Error("rename refused"); };
  let failure: any;
  try { await executeRehomePlan(singlePlan(source, destination), ops, account); } catch (error) { failure = error; }
  expect(failure.message).toContain("rename refused");
  expect(failure.partialResults).toEqual([]);
  expect(await fs.readFile(source, "utf8")).toBe("original");
  await expect(fs.stat(destination)).rejects.toMatchObject({ code: "ENOENT" });
  state.beforeChange = undefined;
  await executeRehomePlan(singlePlan(source, destination), operations(), account);
  expect(await readUtf8(destination)).toBe("original");
});

it("partial cleanup is recorded and rollback restores the complete original name", async () => {
  const { source, destination, ops } = await setup();
  await fs.rm(source); await fs.mkdir(source);
  await fs.writeFile(join(source, "first"), "first"); await fs.writeFile(join(source, "second"), "second");
  const before = await fingerprintTree(source);
  let leftover = "";
  state.beforeChange = async change => {
    if (change.op === "remove" && change.path.includes(".sanctuary-moved-")) {
      leftover = change.path;
      await fs.rm(join(leftover, "first"));
      throw new Error("cleanup interrupted");
    }
  };
  let failure: any;
  try { await executeRehomePlan(singlePlan(source, destination), ops, account); } catch (error) { failure = error; }
  expect(failure.message).toContain(`leftover at ${leftover}`);
  expect(failure.partialResults).toHaveLength(1);
  expect(failure.partialResults[0].status).toBe("moved");
  expect(failure.partialResults[0].leftoverPath).toBe(leftover);
  await expect(fs.stat(source)).rejects.toMatchObject({ code: "ENOENT" });
  state.beforeChange = undefined;
  const absentRun = await executeRehomePlan(singlePlan(source, destination), operations(), account);
  expect(absentRun[0].status).toBe("skipped-absent");
  expect((await restoreRehomeSteps(failure.partialResults, operations(), owner)).fullyRestored).toBe(true);
  expect(await fingerprintTree(source)).toEqual(before);
  expect(await fs.readFile(join(leftover, "second"), "utf8")).toBe("second");
  await expect(executeRehomePlan(singlePlan(source, destination), operations(), account)).rejects.toThrow(`Leftover at ${leftover}`);
  expect(await fingerprintTree(source)).toEqual(before);
  expect(await fs.readFile(join(leftover, "second"), "utf8")).toBe("second");
  await fs.rm(leftover, { recursive: true });
  await executeRehomePlan(singlePlan(source, destination), operations(), account);
  expect(await fingerprintTree(mapped(destination))).toEqual(before);
});

it("rollback with fresh operations restores both the moved and displaced entries", async () => {
  const { source, destination, ops } = await setup();
  await fs.writeFile(destination, "prior destination");
  const results = await executeRehomePlan(singlePlan(source, destination), ops, account, { overwriteDestination: true });
  expect((await restoreRehomeSteps(results, operations(), owner)).fullyRestored).toBe(true);
  expect(await fs.readFile(source, "utf8")).toBe("original");
  expect(await fs.readFile(destination, "utf8")).toBe("prior destination");
});

it.each(["archive", "cleanup"])("displacement %s failure keeps the destination recoverable", async phase => {
  const { source, destination, ops } = await setup();
  await fs.writeFile(destination, "prior destination");
  let leftover = "";
  state.beforeChange = async change => {
    if (phase === "archive" && change.op === "fingerprint" && change.path.includes(".sanctuary-moved-")) throw new Error("archive refused");
    if (phase === "cleanup" && change.op === "remove" && change.path.includes(".sanctuary-moved-")) {
      leftover = change.path;
      throw new Error("cleanup refused");
    }
  };
  let failure: any;
  try { await executeRehomePlan(singlePlan(source, destination), ops, account, { overwriteDestination: true }); } catch (error) { failure = error; }
  expect(failure.message).toContain(`${phase} refused`);
  state.beforeChange = undefined;
  if (phase === "archive") expect(failure.partialResults).toEqual([]);
  else {
    expect(failure.partialResults[0].status).toBe("destination-displaced");
    expect(failure.message).toContain(`leftover at ${leftover}`);
    expect((await restoreRehomeSteps(failure.partialResults, operations(), owner)).fullyRestored).toBe(true);
  }
  expect(await fs.readFile(source, "utf8")).toBe("original");
  expect(await fs.readFile(destination, "utf8")).toBe("prior destination");
});

it.each(["tar only", "record only", "short tar", "changed byte", "unreadable pair"])("%s is neither reused nor restored and permits a new backup", async kind => {
  const { source, ops } = await setup();
  const { backupPath } = await ops.backup(source);
  const record = backupRecordPath(backupPath);
  if (kind === "tar only") await fs.rm(record);
  if (kind === "record only") await fs.rm(backupPath);
  if (kind === "short tar") { const handle = await fs.open(backupPath, "r+"); try { await handle.truncate(1); } finally { await handle.close(); } }
  if (kind === "changed byte") { const handle = await fs.open(backupPath, "r+"); try { await handle.write(Buffer.from([1]), 0, 1, 0); } finally { await handle.close(); } }
  if (kind === "unreadable pair") { await fs.chmod(backupPath, 0); await fs.chmod(record, 0); }
  await expect(backupFingerprint(backupPath, BACKUPS)).rejects.toThrow();
  await expect(restoreTreeBackup(backupPath, join(state.root, "restore"), BACKUPS, owner, state.root)).rejects.toThrow();
  const next = await ops.backup(source);
  expect(next.backupPath).not.toBe(backupPath);
  expect(await backupFingerprint(next.backupPath, BACKUPS)).toEqual(await fingerprintTree(source));
});

it.each(["normal", "Library/Caches/com.apple.containermanagerd"])("a source under %s with another owner refuses before any plan change and names the owners and manual entry handling", async folder => {
  const { source, destination, ops } = await setup();
  await fs.rm(source); await fs.mkdir(source);
  await fs.mkdir(join(source, folder), { recursive: true });
  const first = join(source, folder, "first"); const second = join(source, folder, "second");
  await fs.writeFile(first, "first"); await fs.writeFile(second, "second");
  const original = fs.lstat;
  const probe = vi.spyOn(fs, "lstat").mockImplementation(async (...args: Parameters<typeof original>) => {
    const held = await original(...args);
    return [first, second].includes(String(args[0])) ? Object.assign(held, { uid: account.uid }) : held;
  });
  state.changes = []; state.processes = [];
  try {
    await expect(executeRehomePlan(singlePlan(source, destination), ops, account)).rejects.toThrow(`Account home refused: 2 entries have another owner; expected uid ${owner.uid}`);
    expect(state.changes.every(entry => entry.change.op === "inspectOwner")).toBe(true);
    expect(state.processes).toEqual([]);
    expect(await fs.readdir(join(state.root, "backups"))).toEqual([]);
  } finally { probe.mockRestore(); }
  await executeRehomePlan(singlePlan(source, destination), operations(), account);
  expect(await fs.readFile(join(destination, folder, "first"), "utf8")).toBe("first");
});

it("account ownership verification uses the full home boundary", async () => {
  const ops = operations();
  const paths = [ACCOUNT, `${ACCOUNT}/entry`, `${ACCOUNT}-neighbor/entry`];
  const original = (await import("../../src/storage/operator-fs.js")).operatorChange;
  const module = await import("../../src/storage/operator-fs.js");
  const probe = vi.spyOn(module, "operatorChange").mockResolvedValue({ excludedPaths: [] });
  try {
    for (const path of paths) await ops.chown(path, account.uid, account.gid);
    expect(probe.mock.calls.map(([change]) => "base" in change ? change.base : undefined)).toEqual([ACCOUNT, ACCOUNT, `${ACCOUNT}-neighbor`]);
  } finally { probe.mockRestore(); }
  expect(module.operatorChange).toBe(original);
});


it.each(["source", "destination"])("a second run preserves an interruption immediately after the %s rename", async side => {
  const { source, destination, ops } = await setup();
  if (side === "destination") await fs.writeFile(destination, "earlier account bytes");
  let leftover = ""; let ended = false;
  state.beforeChange = async change => {
    if (ended) throw new Error("run ended");
    const original = side === "source" ? source : destination;
    if (change.op === "rename" && change.path === original) {
      leftover = change.destination;
      await fs.rename(change.path, change.destination); ended = true;
      throw new Error("run ended after rename");
    }
  };
  await expect(executeRehomePlan(singlePlan(source, destination), ops, account, { overwriteDestination: true })).rejects.toThrow("run ended");
  const bytes = await fs.readFile(leftover);
  expect(bytes.toString()).toBe(side === "source" ? "original" : "earlier account bytes");
  state.beforeChange = undefined;
  const print = vi.spyOn(process.stderr, "write").mockReturnValue(true);
  try {
    if (side === "source") {
      expect((await executeRehomePlan(singlePlan(source, destination), operations(), account))[0].status).toBe("skipped-absent");
      expect(print).toHaveBeenCalledWith(expect.stringContaining(`Leftover at ${leftover}`));
      await fs.rm(destination);
    }
    await expect(executeRehomePlan(singlePlan(source, destination), operations(), account)).rejects.toThrow(`Leftover at ${leftover}`);
    expect(await fs.readFile(leftover)).toEqual(bytes);
  } finally { print.mockRestore(); }
});

it.each(["source", "destination"])("a %s leftover is reported and kept beside an occupied destination", async side => {
  const { source, destination } = await setup();
  await fs.writeFile(destination, "original");
  const leftover = movedTreePath(side === "source" ? source : destination);
  await fs.writeFile(leftover, "earlier bytes");
  const print = vi.spyOn(process.stderr, "write").mockReturnValue(true);
  try {
    await operations().verifySourceCustody([source], [destination]);
    expect(print).toHaveBeenCalledWith(expect.stringContaining(`Leftover at ${leftover}`));
    expect(await fs.readFile(leftover, "utf8")).toBe("earlier bytes");
  } finally { print.mockRestore(); }
});

it.each(["missing record", "length", "hash", "transient read", "released file", "released tree", "released link"])("retention handles %s and commits a new backup", async kind => {
  const { source, ops } = await setup();
  let { backupPath: earlier } = await ops.backup(source);
  if (kind === "missing record") await fs.rm(backupRecordPath(earlier));
  if (kind === "length" || kind === "hash") {
    const record = JSON.parse(await fs.readFile(backupRecordPath(earlier), "utf8"));
    if (kind === "length") record.length++;
    else record.sha256 = "0".repeat(64); // Full SHA-256 hexadecimal width.
    await fs.writeFile(backupRecordPath(earlier), JSON.stringify(record));
  }
  if (kind.startsWith("released")) {
    await fs.rm(backupRecordPath(earlier)); await fs.rm(earlier);
    earlier = earlier.replace(/\.rehome\.tar$/, "");
    if (kind === "released file") await fs.writeFile(earlier, "earlier bytes");
    if (kind === "released tree") { await fs.mkdir(earlier); await fs.writeFile(join(earlier, "data"), "earlier bytes"); }
    if (kind === "released link") { const real = await vi.importActual<typeof fs>("node:fs/promises"); await real.symlink("stored-target", mapped(earlier)); }
  }
  const original = fs.open;
  const read = vi.spyOn(fs, "open").mockImplementation(async (...args: Parameters<typeof original>) => {
    if (kind === "transient read" && String(args[0]) === earlier) throw Object.assign(new Error("temporary read failure"), { code: "EIO" });
    return original(...args);
  });
  const print = vi.spyOn(process.stderr, "write").mockReturnValue(true);
  try {
    const next = await ops.backup(source);
    expect(next.backupPath).not.toBe(earlier);
    expect(await backupFingerprint(next.backupPath, BACKUPS)).toEqual(await fingerprintTree(source));
    if (["missing record", "length", "hash"].includes(kind)) {
      await expect(fs.lstat(earlier)).rejects.toMatchObject({ code: "ENOENT" });
      expect(print).toHaveBeenCalledWith(expect.stringContaining(`Removed incomplete older backup pair at ${earlier}`));
    } else {
      expect(await fs.lstat(earlier)).toBeDefined();
      expect(print).toHaveBeenCalledWith(expect.stringContaining(`Kept ${kind.startsWith("released") ? "released-layout backup" : "backup"} at ${earlier}`));
    }
  } finally { read.mockRestore(); print.mockRestore(); }
});


it("a pre-change read failure reports that nothing changed", async () => {
  const { source, destination, ops } = await setup();
  state.beforeChange = async change => { if (change.op === "inspectOwner") throw new Error("temporary source read failure"); };
  await expect(executeRehomePlan(singlePlan(source, destination), ops, account)).rejects.toThrow("Nothing has changed. Pre-change home check refused: temporary source read failure");
  expect(await fs.readFile(source, "utf8")).toBe("original");
  await expect(fs.lstat(destination)).rejects.toMatchObject({ code: "ENOENT" });
  expect(state.processes).toEqual([]);
});
