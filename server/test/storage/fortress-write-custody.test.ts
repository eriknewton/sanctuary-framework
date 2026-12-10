// Fortress publication keeps linked entries and their targets unchanged.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest"; // Fixture observations follow completed custody writes.
import * as fs from "node:fs/promises"; // Fixture observations follow completed custody writes.
import * as syncFs from "node:fs"; // Fixture observations follow completed custody writes.
import { constants } from "node:fs"; // Fixture observations follow completed custody writes.
import { basename, dirname, join } from "node:path"; // Fixture observations follow completed custody writes.
import { tmpdir } from "node:os"; // Fixture observations follow completed custody writes.
import { randomBytes } from "node:crypto"; // Fixture observations follow completed custody writes.
import { writePersistedLocalAgents, localAgentsFilePath } from "../../src/hub/agent-registry-persistence.js"; // Fixture observations follow completed custody writes.
import { atomicRootWrite } from "../../src/egress-gate/arming-wiring.js"; // Fixture observations follow completed custody writes.
import { buildProvisionedEgressRules, egressRulesDir, HERMES_ENDPOINT_SET, publishProvisionedEgressRules, restoreProvisionedEgressRules } from "../../src/castle-wall/provision/egress.js"; // Fixture observations follow completed custody writes.
import { canonicalize } from "../../src/mesh/canonical-json.js"; // Fixture observations follow completed custody writes.
import { CUSTODY_ATOMIC_WRITE_NONCE_BYTES, prepareFortressDirectoryCustody } from "../../src/storage/custody-fs.js"; // Fixture observations follow completed custody writes.

vi.mock("node:fs/promises", async importOriginal => ({ ...await importOriginal<typeof fs>(), open: vi.fn((...args: Parameters<typeof fs.open>) => fsOriginal.open(...args)), chmod: vi.fn((...args: Parameters<typeof fs.chmod>) => fsOriginal.chmod(...args)) })); // Fixture observations follow completed custody writes.
vi.mock("node:fs", async importOriginal => ({ ...await importOriginal<typeof syncFs>(), chmodSync: vi.fn((...args: Parameters<typeof syncFs.chmodSync>) => syncOriginal.chmodSync(...args)) })); // Fixture observations follow completed custody writes.
vi.mock("node:crypto", async importOriginal => ({ ...await importOriginal<typeof import("node:crypto")>(), randomBytes: vi.fn() })); // Fixture observations follow completed custody writes.
const fsOriginal = await vi.importActual<typeof fs>("node:fs/promises"); // Fixture observations follow completed custody writes.
const syncOriginal = await vi.importActual<typeof syncFs>("node:fs"); // Fixture observations follow completed custody writes.
const PRIVATE_FILE = 0o600; // Owner read and write only.
const PRIVATE_DIR = 0o700; // Owner read, write and traversal only.
const PERMISSION_BITS = 0o777; // The three POSIX permission triplets.
const FIXED_TIME = Date.parse("2026-12-10T00:00:00Z"); // Fixture observations follow completed custody writes.
const NOW = new Date(FIXED_TIME).toISOString(); // Fixture observations follow completed custody writes.
const endpointSet = { ...HERMES_ENDPOINT_SET, endpoints: HERMES_ENDPOINT_SET.endpoints.slice(0, 1) }; // One rule isolates publication.
const rule = buildProvisionedEgressRules(endpointSet, NOW)[0]!; // Fixture observations follow completed custody writes.
const sites = ["roster", "publish", "restore", "arming"] as const; // Fixture observations follow completed custody writes.
let base: string; // Fixture observations follow completed custody writes.
let fortress: string; // Fixture observations follow completed custody writes.
let target: string; // Fixture observations follow completed custody writes.
let euid: ReturnType<typeof vi.spyOn>; // Fixture observations follow completed custody writes.
function pathFor(site: typeof sites[number]): string { // Fixture observations follow completed custody writes.
  if (site === "roster") return localAgentsFilePath(fortress); // Fixture observations follow completed custody writes.
  if (site === "arming") return join(fortress, "policy", "egress", "exclusive-routing.json"); // Fixture observations follow completed custody writes.
  return join(egressRulesDir(fortress), `${rule.id}.json`); // Fixture observations follow completed custody writes.
} // Fixture observations follow completed custody writes.
async function write(site: typeof sites[number]): Promise<void> { // Fixture observations follow completed custody writes.
  if (site === "roster") return writePersistedLocalAgents(fortress, []); // Fixture observations follow completed custody writes.
  if (site === "arming") return atomicRootWrite(pathFor(site), "marker bytes", PRIVATE_FILE, fortress); // Fixture observations follow completed custody writes.
  if (site === "publish") { // Fixture observations follow completed custody writes.
    const result = await publishProvisionedEgressRules({ fortressPath: fortress, endpointSet, reloadPolicy: async () => ({ ok: true }), now: () => new Date(FIXED_TIME) }); // Fixture observations follow completed custody writes.
    if (!result.ok) throw new Error(result.error); // Fixture observations follow completed custody writes.
  } else { // Fixture observations follow completed custody writes.
    const result = await restoreProvisionedEgressRules({ fortressPath: fortress, harnessId: endpointSet.harnessId, snapshot: [{ filename: basename(pathFor(site)), content: canonicalize(rule) }] }); // Fixture observations follow completed custody writes.
    if (!result.restored) throw new Error(result.problems.join("; ")); // Fixture observations follow completed custody writes.
  } // Fixture observations follow completed custody writes.
} // Fixture observations follow completed custody writes.
beforeEach(async () => { // Fixture observations follow completed custody writes.
  base = await fs.mkdtemp(join(tmpdir(), "fortress-write-custody-")); // Fixture observations follow completed custody writes.
  fortress = join(base, "fortress"); // Fixture observations follow completed custody writes.
  target = join(base, "unchanged"); // Fixture observations follow completed custody writes.
  await fs.mkdir(fortress, { mode: PRIVATE_DIR }); // Fixture observations follow completed custody writes.
  await fs.writeFile(target, "unchanged", { mode: PRIVATE_FILE }); // Fixture observations follow completed custody writes.
  vi.mocked(randomBytes).mockImplementation(((size: number) => Buffer.alloc(size)) as typeof randomBytes); // Fixture observations follow completed custody writes.
  euid = vi.spyOn(process, "geteuid").mockReturnValue(0); // Zero simulates the root branch without changing credentials.
  vi.spyOn(Date, "now").mockReturnValue(FIXED_TIME); // Fixture observations follow completed custody writes.
  vi.mocked(syncFs.chmodSync).mockClear(); // Fixture observations follow completed custody writes.
  vi.mocked(fs.chmod).mockClear(); // Fixture observations follow completed custody writes.
  vi.mocked(fs.open).mockClear(); // Fixture observations follow completed custody writes.
}); // Fixture observations follow completed custody writes.
afterEach(async () => { vi.restoreAllMocks(); await fs.rm(base, { recursive: true, force: true }); }); // Fixture observations follow completed custody writes.
describe.each(sites)("%s fortress custody publication", site => { // Fixture observations follow completed custody writes.
  it.each(["temp", "final", "ancestor"] as const)("leaves a linked %s path untouched with a named refusal", async kind => { // Fixture observations follow completed custody writes.
    const path = pathFor(site); // Fixture observations follow completed custody writes.
    await fs.mkdir(dirname(path), { recursive: true, mode: PRIVATE_DIR }); // Fixture observations follow completed custody writes.
    const before = await fs.stat(target); // Fixture observations follow completed custody writes.
    if (kind === "final") await fs.symlink(target, path); // Fixture observations follow completed custody writes.
    if (kind === "temp") { // Fixture observations follow completed custody writes.
      const nonce = Buffer.alloc(CUSTODY_ATOMIC_WRITE_NONCE_BYTES).toString("hex"); // Fixture observations follow completed custody writes.
      await fs.symlink(target, join(dirname(path), `.${basename(path)}.${process.pid}.${nonce}.tmp`)); // Fixture observations follow completed custody writes.
      await fs.symlink(target, `${path}.tmp`); // Fixture observations follow completed custody writes.
      await fs.symlink(target, `${path}.tmp-${process.pid}-${Date.now()}`); // Fixture observations follow completed custody writes.
    } // Fixture observations follow completed custody writes.
    if (kind === "ancestor") { // Fixture observations follow completed custody writes.
      const real = join(base, "real-directory"); // Fixture observations follow completed custody writes.
      await fs.rename(dirname(path), real); // Fixture observations follow completed custody writes.
      await fs.symlink(real, dirname(path)); // Fixture observations follow completed custody writes.
      await fs.writeFile(join(real, "unchanged.json"), "unchanged", { mode: PRIVATE_FILE }); // Fixture observations follow completed custody writes.
    } // Fixture observations follow completed custody writes.
    await expect(write(site)).rejects.toThrow(kind === "ancestor" ? "directory_symlink_rejected" : "symlink_rejected"); // Fixture observations follow completed custody writes.
    expect(await fs.readFile(target, "utf8")).toBe("unchanged"); // Fixture observations follow completed custody writes.
    expect((await fs.stat(target)).mode).toBe(before.mode); // Fixture observations follow completed custody writes.
    if (kind === "ancestor") expect(await fs.readdir(join(base, "real-directory"))).toEqual(["unchanged.json"]); // Fixture observations follow completed custody writes.
  }); // Fixture observations follow completed custody writes.
  it.each(["root", "operator"] as const)("keeps the normal bytes and mode for %s without path chmod", async identity => { // Fixture observations follow completed custody writes.
    if (identity === "operator") euid.mockReturnValue(process.getuid!()); // Fixture observations follow completed custody writes.
    await write(site); // Fixture observations follow completed custody writes.
    const expected = site === "roster" ? `${JSON.stringify({ version: "1.1", agents: [] }, null, 2)}\n` : site === "arming" ? "marker bytes" : canonicalize(rule); // Fixture observations follow completed custody writes.
    expect(await fs.readFile(pathFor(site), "utf8")).toBe(expected); // Fixture observations follow completed custody writes.
    expect((await fs.stat(pathFor(site))).mode & PERMISSION_BITS).toBe(PRIVATE_FILE); // Fixture observations follow completed custody writes.
    expect(vi.mocked(syncFs.chmodSync)).not.toHaveBeenCalled(); // Fixture observations follow completed custody writes.
    expect(vi.mocked(fs.chmod)).not.toHaveBeenCalled(); // Fixture observations follow completed custody writes.
    const staged = vi.mocked(fs.open).mock.calls.find(([path]) => String(path).endsWith(".tmp")); // Fixture observations follow completed custody writes.
    expect(staged).toBeDefined(); // Fixture observations follow completed custody writes.
    const flags = Number(staged![1]); // Fixture observations follow completed custody writes.
    expect(flags & constants.O_EXCL).toBe(constants.O_EXCL); // Fixture observations follow completed custody writes.
    expect(flags & constants.O_NOFOLLOW).toBe(constants.O_NOFOLLOW); // Fixture observations follow completed custody writes.
    expect((await fs.stat(pathFor(site))).uid).toBe(process.getuid!()); // Fixture observations follow completed custody writes.
  }); // Fixture observations follow completed custody writes.
}); // Fixture observations follow completed custody writes.
it("refuses a group writable ancestor before creating descendants", async () => { // Fixture observations follow completed custody writes.
  await fs.chmod(fortress, 0o770); // Owner and group permissions distinguish the rejected write bit.
  await expect(prepareFortressDirectoryCustody(fortress, join(fortress, "missing"))).rejects.toMatchObject({ code: "directory_mode_rejected" }); // Fixture observations follow completed custody writes.
  expect(await fs.readdir(fortress)).toEqual([]); // Fixture observations follow completed custody writes.
}); // Fixture observations follow completed custody writes.
it("refuses a foreign ancestor before creating descendants", async () => { // Fixture observations follow completed custody writes.
  const original = await fs.stat(fortress); // Fixture observations follow completed custody writes.
  const spy = vi.spyOn(fs, "lstat").mockResolvedValue({ ...original, uid: original.uid + 1, isDirectory: () => true, isSymbolicLink: () => false } as Awaited<ReturnType<typeof fs.lstat>>); // The adjacent uid is distinct from the operator.
  vi.stubEnv("SUDO_UID", String(original.uid)); // Fixture observations follow completed custody writes.
  try { await expect(prepareFortressDirectoryCustody(fortress, join(fortress, "missing"))).rejects.toMatchObject({ code: "directory_uid_rejected" }); } // Fixture observations follow completed custody writes.
  finally { spy.mockRestore(); vi.unstubAllEnvs(); } // Fixture observations follow completed custody writes.
  expect(await fs.readdir(fortress)).toEqual([]); // Fixture observations follow completed custody writes.
}); // Fixture observations follow completed custody writes.

it.each(["publish", "restore"] as const)("%s retains an existing regular file's metadata", async site => { // Fixture observations follow completed custody writes.
  const path = pathFor(site); // Fixture observations follow completed custody writes.
  await fs.mkdir(dirname(path), { recursive: true, mode: PRIVATE_DIR }); // Fixture observations follow completed custody writes.
  const priorMode = 0o640; // Owner read/write and group read preserve the former in-place write contract.
  await fs.writeFile(path, "prior", { mode: priorMode }); // Fixture observations follow completed custody writes.
  const before = await fs.stat(path); // Fixture observations follow completed custody writes.
  await write(site); // Fixture observations follow completed custody writes.
  const after = await fs.stat(path); // Fixture observations follow completed custody writes.
  expect(after.mode & PERMISSION_BITS).toBe(before.mode & PERMISSION_BITS); // Fixture observations follow completed custody writes.
  expect([after.uid, after.gid]).toEqual([before.uid, before.gid]); // Fixture observations follow completed custody writes.
  expect(await fs.readFile(path, "utf8")).toBe(canonicalize(rule)); // Fixture observations follow completed custody writes.
}); // Fixture observations follow completed custody writes.
