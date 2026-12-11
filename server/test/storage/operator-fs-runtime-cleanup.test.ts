import { mkdtemp, lstat, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import * as tree from "../../src/storage/operator-fs-tree.js";
import { performOperatorChange } from "../../src/storage/operator-fs-operations.js";

vi.mock("../../src/storage/operator-fs-tree.js", async original => ({ ...await original<typeof import("../../src/storage/operator-fs-tree.js")>() }));

it.each(["success", "failure"])("partial runtime cleanup %s preserves the original preparation error", async outcome => {
  const source = await mkdtemp(join(tmpdir(), "pc-"));
  await writeFile(join(source, "bytes"), "source bytes");
  let directory = "";
  const realRemove = tree.removeTreeWithProgress;
  const cleanup = vi.spyOn(tree, "removeTreeWithProgress").mockImplementation(async (path, force, progress) => {
    directory = path;
    if (outcome === "failure") throw new Error("cleanup unavailable");
    await realRemove(path, force, progress);
  });
  const warning = vi.spyOn(console, "warn").mockImplementation(() => {});
  try {
    await expect(performOperatorChange({ op: "prepareRuntime", path: source, worker: process.execPath, copyNode: true, copyWorker: false })).rejects.toThrow(`Runtime copy requires a regular file at ${source}`);
    expect(cleanup).toHaveBeenCalledOnce();
    expect(await readFile(join(source, "bytes"))).toEqual(Buffer.from("source bytes"));
    if (outcome === "failure") {
      expect(warning).toHaveBeenCalledWith(`Warning: runtime copy remains at ${directory}: cleanup unavailable`);
      expect((await lstat(directory)).uid).toBe(process.getuid!());
      expect(await readdir(directory)).toEqual(["bin"]);
    } else {
      expect(warning).not.toHaveBeenCalled();
      await expect(lstat(directory)).rejects.toMatchObject({ code: "ENOENT" });
    }
  } finally {
    cleanup.mockRestore(); warning.mockRestore();
    if (directory) await rm(directory, { recursive: true, force: true });
    await rm(source, { recursive: true, force: true });
  }
});
