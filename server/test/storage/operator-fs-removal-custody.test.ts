import * as fs from "node:fs/promises";
import { constants } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { removeTreeWithProgress } from "../../src/storage/operator-fs-tree.js";

vi.mock("node:fs/promises", async original => ({ ...await original<typeof import("node:fs/promises")>() }));

it.each(["dev", "ino", "uid"] as const)("directory removal refuses a changed descriptor %s and preserves the whole tree", async field => {
  const root = await fs.mkdtemp(join(tmpdir(), "rc-"));
  await fs.writeFile(join(root, "bytes"), "whole bytes");
  const realOpen = fs.open;
  const changed = vi.fn(); const closed = vi.fn();
  const opened = vi.spyOn(fs, "open").mockImplementation(async (path, flags, mode) => {
    expect(path).toBe(root);
    expect(flags).toBe(constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
    const handle = await realOpen(path, flags, mode);
    const sample = await handle.stat();
    sample[field]++; // A distinct device, inode, or owner from the inspected entry.
    handle.stat = (async () => sample) as typeof handle.stat;
    const chmod = handle.chmod.bind(handle); const close = handle.close.bind(handle);
    handle.chmod = async mode => { changed(mode); await chmod(mode); };
    handle.close = async () => { closed(); await close(); };
    return handle;
  });
  try {
    await expect(removeTreeWithProgress(root, false)).rejects.toThrow(`Tree removal custody changed at ${root}`);
    expect(changed).not.toHaveBeenCalled();
    expect(closed).toHaveBeenCalledOnce();
    expect(await fs.readdir(root)).toEqual(["bytes"]);
    expect(await fs.readFile(join(root, "bytes"))).toEqual(Buffer.from("whole bytes"));
  } finally { opened.mockRestore(); await fs.rm(root, { recursive: true, force: true }); }
});
