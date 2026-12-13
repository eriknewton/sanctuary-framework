import { spawn } from "node:child_process";
import { mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { Header } from "tar";
import { afterEach, expect, it } from "vitest";
import { pipeTreeArchive } from "../../src/storage/operator-fs-transfer.js";

const TAR_BLOCK_BYTES = 512;
const TAR_END_BLOCKS = 2;
const BSD_TAR = process.env.REHOME_TEST_BSDTAR ?? (process.platform === "darwin" ? "/usr/bin/bsdtar" : undefined);
const owner = { uid: process.getuid!(), gid: process.getgid!() };
const roots: string[] = [];
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });
function archive(entries: { path: string; linkpath?: string; type?: "File" | "SymbolicLink"; data?: string }[]): Buffer {
  const parts: Buffer[] = [];
  for (const entry of entries) {
    const data = Buffer.from(entry.data ?? "");
    const header = new Header({ path: entry.path, mode: 0o600, type: entry.type ?? "File", linkpath: entry.linkpath, size: data.length });
    header.encode(); parts.push(Buffer.from(header.block!), data);
    if (data.length % TAR_BLOCK_BYTES) parts.push(Buffer.alloc(TAR_BLOCK_BYTES - data.length % TAR_BLOCK_BYTES));
  }
  parts.push(Buffer.alloc(TAR_BLOCK_BYTES * TAR_END_BLOCKS));
  return Buffer.concat(parts);
}
for (const engine of ["system", "bsdtar"] as const) {
  it.skipIf(engine === "bsdtar" && !BSD_TAR).each(["absolute name", "parent name", "link then child"])(`${engine} extraction keeps %s within its private staging directory`, async kind => {
    const root = await mkdtemp(join(tmpdir(), "tn-")); roots.push(root);
    const stage = join(root, "stage"); const outside = join(root, "outside");
    await mkdir(stage); await mkdir(outside); await writeFile(join(outside, "retained"), "original");
    const target = join(outside, "new-entry");
    const entries = kind === "absolute name" ? [{ path: target, data: "fixture" }]
      : kind === "parent name" ? [{ path: "../outside/new-entry", data: "fixture" }]
      : [{ path: "link", type: "SymbolicLink" as const, linkpath: outside }, { path: "link/new-entry", data: "fixture" }];
    const dependencies = { start: (file: string, args: string[], options: import("node:child_process").SpawnOptions) => spawn(engine === "bsdtar" ? BSD_TAR! : file, args, { ...options, env: { ...options.env, ...(engine === "bsdtar" && process.env.REHOME_TEST_LIBRARY_PATH ? { LD_LIBRARY_PATH: process.env.REHOME_TEST_LIBRARY_PATH } : {}) } }) };
    await pipeTreeArchive({ stream: Readable.from([archive([{ path: "valid", data: "fixture" }])]), label: "valid fixture" }, stage, owner, dependencies);
    expect(await readFile(join(stage, "valid"), "utf8")).toBe("fixture");
    const outcome = await pipeTreeArchive({ stream: Readable.from([archive(entries)]), label: "stored fixture" }, stage, owner, dependencies).then(() => "complete", () => "refused");
    expect(await readFile(join(outside, "retained"), "utf8")).toBe("original");
    expect(await readdir(outside)).toEqual(["retained"]);
    if (kind !== "absolute name") expect(outcome).toBe("refused");
  });
}
