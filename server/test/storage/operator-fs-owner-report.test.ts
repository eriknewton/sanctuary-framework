import * as fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
vi.mock("node:fs/promises", async original => ({ ...await original<typeof import("node:fs/promises")>() }));
import { inspectTreeOwner } from "../../src/storage/operator-fs-tree.js";

it.each([1, 20, 23])("foreign-owner reporting names up to twenty of %s entries without ownership commands", async count => {
  const root = await fs.mkdtemp(join(tmpdir(), "ow-"));
  const uid = process.getuid!();
  const other = uid + 1; // Distinct owner supplied by the metadata seam.
  for (let index = 0; index < count; index++) await fs.writeFile(join(root, `entry-${String(index).padStart(2, "0")}`), "bytes");
  const original = fs.lstat;
  const sample = vi.spyOn(fs, "lstat").mockImplementation(async (...args: Parameters<typeof original>) => {
    const stat = await original(...args);
    return String(args[0]) === root ? stat : Object.assign(stat, { uid: other, nlink: String(args[0]).endsWith("00") ? 2 : 1 });
  });
  try {
    let message = "";
    try { await inspectTreeOwner(root, uid); } catch (error) { message = (error as Error).message; }
    // The inspector also runs after publication; the pre-change caller supplies its own phase message.
    expect(message).not.toContain("Nothing has changed.");
    expect(message).not.toMatch(/chown/i);
    expect(message).toContain("Stop the agent, then move or remove these entries yourself; do not change the owner of the whole folder.");
    const listed = message.split("\n").filter(line => line.includes(": owner uid"));
    expect(listed).toHaveLength(Math.min(count, 20));
    expect(listed[0]).toBe(`${join(root, "entry-00")}: owner uid ${other}, more than one name: yes`);
    if (count > 1) expect(listed[1]).toContain(`owner uid ${other}, more than one name: no`);
    expect(message).toContain(`${Math.max(0, count - 20)} more entries.`);
  } finally { sample.mockRestore(); await fs.rm(root, { recursive: true, force: true }); }
});

it("foreign-owned unreadable directory emits formatted report without EACCES crash or false multi-name flag", async () => {
  const root = await fs.mkdtemp(join(tmpdir(), "ow-"));
  const uid = process.getuid!();
  const other = uid + 1;
  const foreignDir = join(root, "foreign-dir");
  await fs.mkdir(foreignDir, { mode: 0o700 });
  const originalLstat = fs.lstat;
  const originalReaddir = fs.readdir;
  const lstatSpy = vi.spyOn(fs, "lstat").mockImplementation(async (...args: Parameters<typeof originalLstat>) => {
    const stat = await originalLstat(...args);
    return String(args[0]) === foreignDir ? Object.assign(stat, { uid: other, nlink: 2 }) : stat;
  });
  const readdirSpy = vi.spyOn(fs, "readdir").mockImplementation((async (...args: Parameters<typeof originalReaddir>) => {
    if (String(args[0]) === foreignDir) throw Object.assign(new Error("permission denied"), { code: "EACCES" });
    return originalReaddir(...args);
  }) as typeof originalReaddir);
  try {
    let message = "";
    try { await inspectTreeOwner(root, uid); } catch (error) { message = (error as Error).message; }
    expect(message).toContain(`${foreignDir}: owner uid ${other}, more than one name: no`);
    expect(message).toContain("0 more entries.");
  } finally {
    lstatSpy.mockRestore();
    readdirSpy.mockRestore();
    await fs.rm(root, { recursive: true, force: true });
  }
});
