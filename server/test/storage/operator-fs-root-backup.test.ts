import { spawn } from "node:child_process";
import * as filesystem from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ root: "", uid: 0, mode: 0o700 }));
const BACKUPS = "/var/root/.sanctuary-rehome-backups";
const owner = { uid: process.getuid!(), gid: process.getgid!() };
function mapped(path: unknown): any { return typeof path === "string" && path.startsWith(BACKUPS) ? state.root + path.slice(BACKUPS.length) : path; }
vi.mock("node:fs/promises", async original => {
  const real = await original<typeof import("node:fs/promises")>();
  return { ...real,
    lstat: (path: any, ...args: any[]) => (real.lstat as any)(mapped(path), ...args),
    readdir: (path: any, ...args: any[]) => (real.readdir as any)(mapped(path), ...args),
    readlink: (path: any, ...args: any[]) => (real.readlink as any)(mapped(path), ...args),
    open: async (path: any, ...args: any[]) => {
      const handle = await (real.open as any)(mapped(path), ...args);
      if (String(path).startsWith(BACKUPS)) {
        const realStat = handle.stat.bind(handle);
        handle.stat = async (...options: any[]) => {
          const sample = await realStat(...options);
          if (sample.isDirectory()) Object.assign(sample, { uid: state.uid, mode: (sample.mode & ~0o777) | state.mode });
          return sample;
        };
      }
      return handle;
    },
  };
});
import { transferTree } from "../../src/storage/operator-fs-transfer.js";
import { fingerprintTree } from "../../src/storage/operator-fs-tree.js";

afterEach(async () => { if (state.root) await filesystem.rm(state.root, { recursive: true, force: true }); state.root = ""; state.uid = 0; state.mode = 0o700; });
async function fixture() {
  state.root = await filesystem.mkdtemp(join(tmpdir(), "rb-"));
  await filesystem.mkdir(join(state.root, "older"), { mode: 0o700 });
  await filesystem.writeFile(join(state.root, "older", "file"), "stored", { mode: 0o600 });
  return { source: `${BACKUPS}/older`, destination: join(state.root, "restored") };
}

it("a root reader starts only within the checked private backup folder and extracts as the operator", async () => {
  const f = await fixture(); const starts: any[] = [];
  const before = await fingerprintTree(join(state.root, "older"));
  await transferTree(f.source, f.destination, { uid: 0, gid: 0 }, owner, BACKUPS, state.root, false, {
    start: (file, args, options) => { starts.push({ file, args, options }); return spawn(file, args.map(mapped), { ...options, ...owner }); },
  });
  expect(starts).toHaveLength(2);
  expect(starts[0]).toMatchObject({ file: process.platform === "darwin" ? "/usr/bin/bsdtar" : "/usr/bin/tar", options: { uid: 0, gid: 0, cwd: "/" } });
  expect(starts[0].args).toEqual(["-cf", "-", "-C", BACKUPS, "--", "older"]);
  expect(starts[1].options).toMatchObject(owner);
  expect(await fingerprintTree(f.destination)).toEqual(before);
  expect(await fingerprintTree(join(state.root, "older"))).toEqual(before);
});

it.each(["owner", "mode"])("root backup %s custody refuses before a process or destination starts", async kind => {
  const f = await fixture();
  if (kind === "owner") state.uid = owner.uid;
  else state.mode = 0o755;
  const start = vi.fn(spawn);
  await expect(transferTree(f.source, f.destination, { uid: 0, gid: 0 }, owner, BACKUPS, state.root, false, { start })).rejects.toThrow("custody refused");
  expect(start).not.toHaveBeenCalled();
  expect(await filesystem.readdir(state.root)).toEqual(["older"]);
  expect(await filesystem.readFile(join(state.root, "older", "file"), "utf8")).toBe("stored");
});
