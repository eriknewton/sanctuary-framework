import { spawn } from "node:child_process";
import { chmod, link, lstat, mkdir, mkdtemp, readFile, readlink, readdir, rename, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { operatorChange } from "../../src/storage/operator-fs.js";
import { fingerprintTree, removeTreeWithProgress } from "../../src/storage/operator-fs-tree.js";
import { transferTree, type TreeTransferDependencies } from "../../src/storage/operator-fs-transfer.js";

const SYSTEM_TAR = process.platform === "darwin" ? "/usr/bin/bsdtar" : "/usr/bin/tar";
const BSD_TAR = process.env.REHOME_TEST_BSDTAR ?? (process.platform === "darwin" ? "/usr/bin/bsdtar" : undefined);
const owner = { uid: process.getuid!(), gid: process.getgid!() };
const roots: string[] = [];
const LARGE_BYTES = 9 * 1024 * 1024; // Exceeds the eight MiB acceptance threshold.
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "tr-"));
  roots.push(root);
  return { root, source: join(root, "source"), destination: join(root, "destination") };
}
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });
async function run(f: Awaited<ReturnType<typeof fixture>>, dependencies: TreeTransferDependencies = {}, remove = true) {
  return transferTree(f.source, f.destination, owner, owner, f.root, f.root, remove, dependencies);
}
async function remains(f: Awaited<ReturnType<typeof fixture>>) {
  expect(await readFile(f.source, "utf8")).toBe("original");
  expect(await readdir(f.root)).toEqual([basename(f.source)]);
}

async function hermesTree(source: string) {
    await mkdir(source, { mode: 0o700 });
    await mkdir(join(source, "empty"));
    await mkdir(join(source, "private"), { mode: 0o700 });
    await writeFile(join(source, "executable"), "runtime", { mode: 0o755 });
    await link(join(source, "executable"), join(source, "second-name"));
    await writeFile(join(source, "-name"), "dash");
    await writeFile(join(source, "line\nbreak"), "newline");
    await writeFile(join(source, "large"), Buffer.alloc(LARGE_BYTES, "a"));
    await symlink("/absolute/python", join(source, "absolute"));
    await symlink("../executable", join(source, "private", "relative"));
}

describe("account tree transfer", () => {
  it("preserves a Hermes runtime tree through the real tar pair", async () => {
    const f = await fixture();
    await hermesTree(f.source);
    const before = await fingerprintTree(f.source);
    await run(f);
    expect(await fingerprintTree(f.destination)).toEqual(before);
    expect((await lstat(join(f.destination, "executable"))).mode & 0o777).toBe(0o755);
    expect((await lstat(join(f.destination, "private"))).mode & 0o777).toBe(0o700);
    expect((await lstat(join(f.destination, "executable"))).ino).toBe((await lstat(join(f.destination, "second-name"))).ino);
    expect(await readlink(join(f.destination, "absolute"))).toBe("/absolute/python");
    expect(await readlink(join(f.destination, "private", "relative"))).toBe("../executable");
    expect(await readdir(f.root)).toEqual(["destination"]);
  });
  it("moves a single file through the real tar pair", async () => {
    const f = await fixture();
    await writeFile(f.source, "original", { mode: 0o600 });
    await run(f);
    expect(await readFile(f.destination, "utf8")).toBe("original");
    expect(await readdir(f.root)).toEqual(["destination"]);
  });
  it("preserves a top-level link through the real tar pair", async () => {
    const f = await fixture();
    await symlink("../relative-target", f.source);
    await run(f);
    expect(await readlink(f.destination)).toBe("../relative-target");
    expect(await readdir(f.root)).toEqual(["destination"]);
  });
  it("starts each tar with its declared account and a minimal environment", async () => {
    const f = await fixture();
    await writeFile(f.source, "original");
    const sourceOwner = { uid: 501, gid: 20 }; // Distinct declared macOS fixture identities.
    const accountOwner = { uid: 502, gid: 21 };
    const calls: { args: string[]; options: Parameters<typeof spawn>[2] }[] = [];
    await transferTree(f.source, f.destination, sourceOwner, accountOwner, f.root, f.root, true, {
      change: (change, identity) => operatorChange(change.op === "inspectOwner" ? { ...change, uid: owner.uid } : change, identity),
      start: (file, args, options) => {
        expect(file).toBe(SYSTEM_TAR);
        calls.push({ args, options });
        return spawn(file, args, { ...options, ...owner });
      },
    });
    expect(calls).toHaveLength(2);
    for (const [index, identity] of [sourceOwner, accountOwner].entries()) {
      expect(calls[index]!.options).toMatchObject({ ...identity, cwd: "/", detached: true, env: { PATH: "/usr/bin:/bin", LANG: "C", LC_ALL: "C", COPYFILE_DISABLE: "1" } });
      expect(Object.keys(calls[index]!.options!.env!)).toHaveLength(4);
      expect(calls[index]!.args).toContain("-C");
      expect(calls[index]!.args).toContain("--");
    }
    expect(calls[0]!.args.slice(calls[0]!.args.indexOf("--") + 1)).toEqual([basename(f.source)]);
  });
  it.each(["reader", "extractor"])("a failed %s leaves the source and removes staging", async side => {
    const f = await fixture();
    await writeFile(f.source, "original");
    await expect(run(f, {
      start: (file, args, options) => {
        const selected = (args[0] === "-cf") === (side === "reader");
        if (!selected) return spawn(file, args, options);
        const script = side === "reader"
          ? 'const {spawn}=require("node:child_process");const c=spawn(process.argv[1],process.argv.slice(2),{stdio:"inherit"});c.on("exit",()=>process.exit(1));'
          : 'process.stdin.once("data",()=>process.exit(1));';
        return spawn(process.execPath, ["-e", script, file, ...args], options);
      },
    })).rejects.toThrow(/transfer/);
    await remains(f);
  });
  it("a stalled pair exits before the source is returned intact", async () => {
    const f = await fixture();
    await writeFile(f.source, "original");
    const children: ReturnType<typeof spawn>[] = [];
    const stallMs = 50; // A short injected inactivity interval.
    await expect(run(f, { stallMs, start: (file, args, options) => {
      const child = args[0] === "-cf" ? spawn(process.execPath, ["-e", "setInterval(()=>{},1000)"], options) : spawn(file, args, options);
      children.push(child);
      return child;
    } })).rejects.toThrow("stalled");
    expect(children.every(child => child.exitCode !== null || child.signalCode !== null)).toBe(true);
    await remains(f);
  });
  it.each(["mode", "link", "bytes"])("a changed copied %s refuses before source removal", async kind => {
    const f = await fixture();
    if (kind === "link") await symlink("original", f.source);
    else await writeFile(f.source, "original", { mode: 0o700 });
    await expect(run(f, { change: async (change, identity) => {
      if (change.op === "fingerprint" && change.path.includes(".rehome-")) {
        if (kind === "mode") await chmod(change.path, 0o600);
        if (kind === "bytes") await writeFile(change.path, "changed");
        if (kind === "link") { await rm(change.path); await symlink("changed", change.path); }
      }
      return operatorChange(change, identity);
    } })).rejects.toThrow("comparison refused");
    if (kind === "link") expect(await readlink(f.source)).toBe("original");
    else expect(await readFile(f.source, "utf8")).toBe("original");
    expect(await readdir(f.root)).toEqual(["source"]);
  });
  it("a source changed during the copy refuses publication", async () => {
    const f = await fixture();
    await writeFile(f.source, "original");
    let samples = 0;
    await expect(run(f, { change: async (change, identity) => {
      if (change.op === "fingerprint" && change.path === f.source && ++samples === 2) await writeFile(f.source, "updated");
      return operatorChange(change, identity);
    } })).rejects.toThrow("comparison refused");
    expect(await readFile(f.source, "utf8")).toBe("updated");
    expect(await readdir(f.root)).toEqual(["source"]);
  });
  it("a destination appearing before publication remains intact", async () => {
    const f = await fixture();
    await writeFile(f.source, "original");
    await expect(run(f, { change: async (change, identity) => {
      if (change.op === "publishTree") await writeFile(f.destination, "existing");
      return operatorChange(change, identity);
    } })).rejects.toThrow("destination exists");
    expect(await readFile(f.source, "utf8")).toBe("original");
    expect(await readFile(f.destination, "utf8")).toBe("existing");
    expect((await readdir(f.root)).sort()).toEqual(["destination", "source"]);
  });
});

it("a nonzero reader exit refuses after a successful extractor", async () => {
  const f = await fixture();
  await writeFile(f.source, "original");
  let readerClosed: (() => void) | undefined;
  let extractorClosed = false;
  await expect(run(f, { start: (file, args, options) => {
    const child = spawn(file, args, options);
    if (args[0] === "-cf") {
      const emit = child.emit.bind(child);
      child.emit = (event: string | symbol, ...values: unknown[]) => {
        if (event !== "close") return emit(event, ...values);
        readerClosed = () => { emit("close", 1, null); }; // A completed byte stream with an unsuccessful reader status.
        if (extractorClosed) readerClosed();
        return true;
      };
    } else child.once("close", code => {
      expect(code).toBe(0);
      extractorClosed = true;
      readerClosed?.();
    });
    return child;
  } })).rejects.toThrow("process failed");
  expect(extractorClosed).toBe(true);
  await remains(f);
});

it("a root reader outside its own backup folder refuses before either process starts", async () => {
  const f = await fixture();
  await writeFile(f.source, "original");
  const { transferTarPair } = await import("../../src/storage/operator-fs-transfer.js");
  let starts = 0;
  await expect(transferTarPair(f.source, f.destination, { uid: 0, gid: 0 }, owner, { start: (file, args, options) => {
    starts++;
    return spawn(file, args, { ...options, ...owner });
  } })).rejects.toThrow("outside its own backup folder");
  expect(starts).toBe(0);
  await remains(f);
});

it("a long progressing archive uses inactivity rather than total elapsed time", async () => {
  const f = await fixture();
  await writeFile(f.source, "original");
  const stallMs = 500; // Progress arrives several times per inactivity interval.
  const pauseMs = 100;
  const chunks = 12; // The byte stream lasts longer than two inactivity intervals.
  const startedAt = Date.now();
  await run(f, { stallMs, start: (file, args, options) => {
    if (args[0] !== "-cf") return spawn(file, args, options);
    const script = `const {spawnSync}=require('node:child_process'); const data=spawnSync(process.argv[1],process.argv.slice(2)).stdout; let offset=0; const width=Math.ceil(data.length/${chunks}); const timer=setInterval(()=>{process.stdout.write(data.subarray(offset,offset+width));offset+=width;if(offset>=data.length)clearInterval(timer)},${pauseMs});`;
    return spawn(process.execPath, ["-e", script, file, ...args], options);
  } });
  expect(Date.now() - startedAt).toBeGreaterThan(stallMs);
  expect(await readFile(f.destination, "utf8")).toBe("original");
});

it("provenance hashing retains the earlier byte encoding", async () => {
  const f = await fixture();
  await mkdir(f.source);
  await writeFile(join(f.source, "a"), "original", { mode: 0o700 });
  await symlink("a", join(f.source, "b"));
  const { createHash } = await import("node:crypto");
  const expected = createHash("sha256").update("dir\0.\0file\0./a\0original\0symlink\0./b\0a\0").digest("hex");
  const before = await fingerprintTree(f.source);
  expect(before.legacy).toBe(expected);
  await chmod(join(f.source, "a"), 0o600);
  const after = await fingerprintTree(f.source);
  expect(after.legacy).toBe(expected);
  expect(after.comparison).not.toBe(before.comparison);
});

it("source removal follows both comparisons and successful publication", async () => {
  const f = await fixture();
  await writeFile(f.source, "original");
  const events: string[] = [];
  await run(f, { change: async (change, identity) => {
    if (change.op === "fingerprint") events.push(change.path === f.source ? "source" : "copy");
    if (change.op === "publishTree") events.push("publish");
    if (change.op === "rename" && change.path === f.source) {
      expect(events.filter(event => event === "source")).toHaveLength(2);
      expect(events).toContain("copy");
      expect(events.at(-1)).toBe("publish");
      expect(await readFile(f.destination, "utf8")).toBe("original");
    }
    return operatorChange(change, identity);
  } });
});

it("a refused source rename leaves its original and removes the copied destination", async () => {
  const f = await fixture(); await writeFile(f.source, "original");
  await expect(run(f, { change: async (change, identity) => {
    if (change.op === "rename" && change.path === f.source) throw new Error("source rename refused");
    return operatorChange(change, identity);
  } })).rejects.toThrow("source rename refused");
  await remains(f);
});

it.skipIf(!BSD_TAR)("bsdtar preserves the complete Hermes runtime tree", async () => {
  const f = await fixture(); await hermesTree(f.source);
  const before = await fingerprintTree(f.source);
  await run(f, { start: (_file, args, options) => spawn(BSD_TAR!, args, { ...options, env: { ...options.env, ...(process.env.REHOME_TEST_LIBRARY_PATH ? { LD_LIBRARY_PATH: process.env.REHOME_TEST_LIBRARY_PATH } : {}) } }) });
  expect(await fingerprintTree(f.destination)).toEqual(before);
  expect((await lstat(join(f.destination, "executable"))).ino).toBe((await lstat(join(f.destination, "second-name"))).ino);
  expect(await readdir(f.root)).toEqual(["destination"]);
});


it.each(["whole source", "lost reply", "absent names", "replaced source", "failed check", "leftover check fails"])("rename recovery preserves the complete bytes with %s", async state => {
  const f = await fixture(); await writeFile(f.source, "original");
  let leftover = ""; let failed = false;
  const recorded = vi.fn();
  const action = transferTree(f.source, f.destination, owner, owner, f.root, f.root, true, { change: async (change, identity) => {
    expect(identity).toEqual(owner);
    if (failed && state === "failed check" && change.op === "entryIdentity") throw new Error("entry read unavailable");
    if (failed && state === "leftover check fails" && change.op === "entryIdentity" && change.path === leftover) throw new Error("leftover read unavailable");
    if (change.op === "rename" && change.path === f.source) {
      leftover = change.destination;
      if (state === "lost reply" || state === "leftover check fails") await rename(f.source, leftover);
      if (state === "absent names") await rm(f.source);
      if (state === "replaced source") { await rename(f.source, leftover); await writeFile(f.source, "replacement"); }
      failed = true; throw new Error("rename response unavailable");
    }
    return operatorChange(change, identity);
  } }, recorded);
  if (state === "lost reply") {
    await expect(action).resolves.toBeUndefined();
    expect(recorded).toHaveBeenCalledWith(leftover);
    await expect(lstat(leftover)).rejects.toMatchObject({ code: "ENOENT" });
  } else {
    await expect(action).rejects.toThrow(state === "whole source" ? `complete source remains at ${f.source}` : `complete destination remains at ${f.destination}`);
  }
  if (state === "whole source") {
    expect(await readFile(f.source)).toEqual(Buffer.from("original"));
    await expect(lstat(f.destination)).rejects.toMatchObject({ code: "ENOENT" });
  } else expect(await readFile(f.destination)).toEqual(Buffer.from("original"));
  if (state === "replaced source") {
    expect(await readFile(f.source)).toEqual(Buffer.from("replacement"));
    expect(await readFile(leftover)).toEqual(Buffer.from("original"));
  }
  if (state === "failed check") expect(await readFile(f.source)).toEqual(Buffer.from("original"));
  if (state === "absent names" || state === "leftover check fails") expect(recorded).toHaveBeenCalledWith(leftover);
  if (state === "leftover check fails") {
    expect(await readFile(leftover)).toEqual(Buffer.from("original"));
    await expect(lstat(f.source)).rejects.toMatchObject({ code: "ENOENT" });
  }
  if (["whole source", "replaced source", "failed check"].includes(state)) expect(recorded).not.toHaveBeenCalled();
});

it("removal unlinks a socket, fifo, mode-000 file and link and empties an owned read-only folder", async () => {
  const { createServer } = await import("node:net");
  const { execFileSync } = await import("node:child_process");
  const f = await fixture(); await mkdir(f.source);
  const target = join(f.root, "target"); await writeFile(target, "target bytes");
  await writeFile(join(f.source, "closed"), "stored bytes", { mode: 0 });
  await symlink(target, join(f.source, "link"));
  await mkdir(join(f.source, "readonly")); await writeFile(join(f.source, "readonly", "data"), "data"); await chmod(join(f.source, "readonly"), 0o500);
  execFileSync("mkfifo", [join(f.source, "fifo")]);
  const server = createServer(); await new Promise<void>(resolve => server.listen(join(f.source, "socket"), resolve));
  try { await removeTreeWithProgress(f.source, false); }
  finally { await new Promise<void>(resolve => server.close(() => resolve())); }
  await expect(lstat(f.source)).rejects.toMatchObject({ code: "ENOENT" });
  expect(await readFile(target, "utf8")).toBe("target bytes");
});

it("a home with a socket, fifo and read-only folder moves its stored bytes and names skipped entries", async () => {
  const { createServer } = await import("node:net");
  const { execFileSync } = await import("node:child_process");
  const f = await fixture(); await mkdir(f.source);
  await mkdir(join(f.source, "readonly")); await writeFile(join(f.source, "readonly", "data"), "data"); await chmod(join(f.source, "readonly"), 0o500);
  execFileSync("mkfifo", [join(f.source, "fifo")]);
  const server = createServer(); await new Promise<void>(resolve => server.listen(join(f.source, "socket"), resolve));
  const print = vi.spyOn(process.stderr, "write").mockReturnValue(true);
  try {
    await run(f);
    for (const name of ["socket", "fifo"]) expect(print).toHaveBeenCalledWith(expect.stringContaining(`Skipped socket or fifo at ${join(f.source, name)}`));
  } finally { await new Promise<void>(resolve => server.close(() => resolve())); print.mockRestore(); }
  await expect(lstat(f.source)).rejects.toMatchObject({ code: "ENOENT" });
  expect(await readFile(join(f.destination, "readonly", "data"), "utf8")).toBe("data");
  await expect(lstat(join(f.destination, "fifo"))).rejects.toMatchObject({ code: "ENOENT" });
  await expect(lstat(join(f.destination, "socket"))).rejects.toMatchObject({ code: "ENOENT" });
  await chmod(join(f.destination, "readonly"), 0o700);
});

it("an unreadable stored file leaves its source whole when copying cannot start", async () => {
  const f = await fixture(); await writeFile(f.source, "complete stored bytes", { mode: 0 });
  await expect(run(f)).rejects.toMatchObject({ code: "EACCES" });
  await expect(lstat(f.destination)).rejects.toMatchObject({ code: "ENOENT" });
  await chmod(f.source, 0o600);
  expect(await readFile(f.source)).toEqual(Buffer.from("complete stored bytes"));
});


it("failed destination cleanup after a refused rename names the whole source and incomplete destination", async () => {
  const f = await fixture(); await mkdir(f.source);
  await writeFile(join(f.source, "first"), "first bytes");
  await writeFile(join(f.source, "second"), "second bytes");
  const recorded = vi.fn();
  const action = transferTree(f.source, f.destination, owner, owner, f.root, f.root, true, { change: async (change, identity) => {
    if (change.op === "rename" && change.path === f.source) throw new Error("rename unavailable");
    if (change.op === "remove" && change.path === f.destination) {
      await rm(join(f.destination, "first"));
      throw new Error("cleanup unavailable");
    }
    return operatorChange(change, identity);
  } }, recorded);
  await expect(action).rejects.toThrow(`complete source remains at ${f.source}; destination cleanup incomplete at ${f.destination}; cleanup failed: cleanup unavailable`);
  expect(await readFile(join(f.source, "first"))).toEqual(Buffer.from("first bytes"));
  expect(await readFile(join(f.source, "second"))).toEqual(Buffer.from("second bytes"));
  expect(await readFile(join(f.destination, "second"))).toEqual(Buffer.from("second bytes"));
  expect(await readdir(f.destination)).toEqual(["second"]);
  expect(recorded).not.toHaveBeenCalled();
});
