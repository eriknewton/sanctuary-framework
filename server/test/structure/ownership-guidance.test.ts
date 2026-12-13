import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { expect, it } from "vitest";

it("server guidance never prints a recursive ownership change", async () => {
  const root = fileURLToPath(new URL("../../src", import.meta.url));
  const failures: string[] = [];
  async function visit(folder: string): Promise<void> {
    for (const entry of await readdir(folder, { withFileTypes: true })) {
      const path = join(folder, entry.name);
      if (entry.isDirectory()) await visit(path);
      else if (entry.isFile()) {
        const source = await readFile(path, "utf8");
        if (/\bchown\s+[^\n]*(?:-[a-zA-Z]*R[a-zA-Z]*\b|--recursive\b)/.test(source)) failures.push(path);
      }
    }
  }
  await visit(root);
  expect(failures).toEqual([]);
  // writeBootToken changes one newly created root token, without recursive arguments.
  expect(await readFile(join(root, "castle-wall/boot/boot-token.ts"), "utf8")).toContain('opts.chownFn!("chown", ["root:wheel", tempPath])');
  // runSetupSharedDir changes only the system custody directory entry, without recursive arguments.
  expect(await readFile(join(root, "cli/castle-wall.ts"), "utf8")).toContain('execSyncFn(`chown root:wheel ${dir}`)');
});
