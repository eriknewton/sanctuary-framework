import { mkdtemp, mkdir, readFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import { loadConfig, saveConfig } from "../../src/config.js";
import { prepareFortressDirectoryCustody } from "../../src/storage/custody-fs.js";
import { withPathLock } from "../../src/storage/cross-process-lock.js";
const roots: string[] = [];
afterEach(async () => { vi.restoreAllMocks(); vi.unstubAllEnvs(); for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "linked-fortress-"));
  roots.push(root);
  const actual = join(root, "actual");
  const alias = join(root, "alias");
  await mkdir(actual);
  await symlink(actual, alias);
  return { actual, alias };
}
it("ordinary linked fortress setup, config save and lock use the resolved folder", async () => {
  const { actual, alias } = await fixture();
  vi.stubEnv("SANCTUARY_STORAGE_PATH", alias);
  await prepareFortressDirectoryCustody(alias, join(alias, "state"));
  const configPath = join(alias, "sanctuary.json");
  const config = await loadConfig(configPath);
  config.storage_path = alias;
  await withPathLock(alias, "config.lock", async () => { await saveConfig(config, configPath); });
  expect(JSON.parse(await readFile(join(actual, "sanctuary.json"), "utf8")).storage_path).toBe(alias);
  await expect(readFile(join(actual, "config.lock"))).rejects.toMatchObject({ code: "ENOENT" });
});
it("root refuses the linked fortress before preparing directories", async () => {
  const { actual, alias } = await fixture();
  const operator = { uid: process.getuid!(), gid: process.getgid!() };
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  await expect(prepareFortressDirectoryCustody(alias, join(alias, "state"), true, 0o700, operator)).rejects.toThrow("symbolic link");
  await expect(readFile(join(actual, "state"))).rejects.toMatchObject({ code: "ENOENT" });
});
