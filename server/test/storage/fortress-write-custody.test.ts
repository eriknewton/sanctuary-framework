// Fortress publication keeps linked entries and their targets unchanged.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs/promises";
import * as syncFs from "node:fs";
import { constants } from "node:fs";
import { basename, dirname, join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { writePersistedLocalAgents, localAgentsFilePath } from "../../src/hub/agent-registry-persistence.js";
import { atomicRootWrite } from "../../src/egress-gate/arming-wiring.js";
import { buildProvisionedEgressRules, egressRulesDir, HERMES_ENDPOINT_SET, publishProvisionedEgressRules, restoreProvisionedEgressRules } from "../../src/castle-wall/provision/egress.js";
import { canonicalize } from "../../src/core/canonical-json.js";
import { CUSTODY_ATOMIC_WRITE_NONCE_BYTES, prepareFortressDirectoryCustody } from "../../src/storage/custody-fs.js";

vi.mock("node:fs/promises", async importOriginal => ({ ...await importOriginal<typeof fs>(), open: vi.fn((...args: Parameters<typeof fs.open>) => fsOriginal.open(...args)), chmod: vi.fn((...args: Parameters<typeof fs.chmod>) => fsOriginal.chmod(...args)) }));
vi.mock("node:fs", async importOriginal => ({ ...await importOriginal<typeof syncFs>(), chmodSync: vi.fn((...args: Parameters<typeof syncFs.chmodSync>) => syncOriginal.chmodSync(...args)) }));
vi.mock("node:crypto", async importOriginal => ({ ...await importOriginal<typeof import("node:crypto")>(), randomBytes: vi.fn() }));
const fsOriginal = await vi.importActual<typeof fs>("node:fs/promises");
const syncOriginal = await vi.importActual<typeof syncFs>("node:fs");
const PRIVATE_FILE = 0o600; // Owner read and write only.
const readUtf8 = (file: string) => fs.readFile(file, "utf8");
const PRIVATE_DIR = 0o700; // Owner read, write and traversal only.
const PERMISSION_BITS = 0o777; // The three POSIX permission triplets.
const FIXED_TIME = Date.parse("2026-12-10T00:00:00Z");
const NOW = new Date(FIXED_TIME).toISOString();
const endpointSet = { ...HERMES_ENDPOINT_SET, endpoints: HERMES_ENDPOINT_SET.endpoints.slice(0, 1) }; // One rule isolates publication.
const rule = buildProvisionedEgressRules(endpointSet, NOW)[0]!;
const sites = ["roster", "publish", "restore", "arming"] as const;
let base: string;
let fortress: string;
let target: string;
let euid: ReturnType<typeof vi.spyOn>;
// The executor seam runs with the simulated operator identity; operator-fs.test.ts checks the parent transport independently.
vi.mock("../../src/storage/operator-fs-parent.js", async importOriginal => {
  const actual = await importOriginal<typeof import("../../src/storage/operator-fs-parent.js")>();
  return { ...actual, dispatchOperatorChange: vi.fn(async (change) => {
    const previous = process.geteuid!();
    euid.mockReturnValue(process.getuid!());
    try {
      const { performOperatorChange } = await import("../../src/storage/operator-fs-operations.js");
      return await performOperatorChange(change);
    }
    finally { euid.mockReturnValue(previous); }
  }) };
});
function pathFor(site: typeof sites[number]): string {
  if (site === "roster") return localAgentsFilePath(fortress);
  if (site === "arming") return join(fortress, "policy", "egress", "exclusive-routing.json");
  return join(egressRulesDir(fortress), `${rule.id}.json`);
}
async function write(site: typeof sites[number]): Promise<void> {
  if (site === "roster") return writePersistedLocalAgents(fortress, []);
  if (site === "arming") return atomicRootWrite(pathFor(site), "marker bytes", PRIVATE_FILE, fortress);
  if (site === "publish") {
    const result = await publishProvisionedEgressRules({ fortressPath: fortress, endpointSet, reloadPolicy: async () => ({ ok: true }), now: () => new Date(FIXED_TIME) });
    if (!result.ok) throw new Error(result.error);
  } else {
    const result = await restoreProvisionedEgressRules({ fortressPath: fortress, harnessId: endpointSet.harnessId, snapshot: [{ filename: basename(pathFor(site)), content: canonicalize(rule) }] });
    if (!result.restored) throw new Error(result.problems.join("; "));
  }
}
beforeEach(async () => {
  base = await fs.mkdtemp(join(tmpdir(), "fortress-write-custody-"));
  fortress = join(base, "fortress");
  target = join(base, "unchanged");
  await fs.mkdir(fortress, { mode: PRIVATE_DIR });
  await fs.writeFile(target, "unchanged", { mode: PRIVATE_FILE });
  vi.mocked(randomBytes).mockImplementation(((size: number) => Buffer.alloc(size)) as typeof randomBytes);
  euid = vi.spyOn(process, "geteuid").mockReturnValue(0); // Zero simulates the root branch without changing credentials.
  vi.stubEnv("SUDO_UID", String(process.getuid!()));
  vi.stubEnv("SUDO_GID", String(process.getgid!()));
  vi.spyOn(Date, "now").mockReturnValue(FIXED_TIME);
  vi.mocked(syncFs.chmodSync).mockClear();
  vi.mocked(fs.chmod).mockClear();
  vi.mocked(fs.open).mockClear();
});
afterEach(async () => { vi.restoreAllMocks(); vi.unstubAllEnvs(); await fs.rm(base, { recursive: true, force: true }); });
describe.each(sites)("%s fortress custody publication", site => {
  it.each(["temp", "final", "ancestor"] as const)("leaves a linked %s path untouched with a named refusal", async kind => {
    const path = pathFor(site);
    await fs.mkdir(dirname(path), { recursive: true, mode: PRIVATE_DIR });
    const before = await fs.stat(target);
    if (kind === "final") await fs.symlink(target, path);
    if (kind === "temp") {
      const nonce = Buffer.alloc(CUSTODY_ATOMIC_WRITE_NONCE_BYTES).toString("hex");
      await fs.symlink(target, join(dirname(path), `.${basename(path)}.${process.pid}.${nonce}.tmp`));
      await fs.symlink(target, `${path}.tmp`);
      await fs.symlink(target, `${path}.tmp-${process.pid}-${Date.now()}`);
    }
    if (kind === "ancestor") {
      const real = join(base, "real-directory");
      await fs.rename(dirname(path), real);
      await fs.symlink(real, dirname(path));
      await fs.writeFile(join(real, "unchanged.json"), "unchanged", { mode: PRIVATE_FILE });
    }
    await expect(write(site)).rejects.toThrow(kind === "ancestor" ? "directory_symlink_rejected" : "symlink_rejected");
    expect(await readUtf8(target)).toBe("unchanged");
    expect((await fs.stat(target)).mode).toBe(before.mode);
    if (kind === "ancestor") expect(await fs.readdir(join(base, "real-directory"))).toEqual(["unchanged.json"]);
  });
  it.each(["root", "operator"] as const)("keeps the normal bytes and mode for %s without path chmod", async identity => {
    if (identity === "operator") euid.mockReturnValue(process.getuid!());
    await write(site);
    const expected = site === "roster" ? `${JSON.stringify({ version: "1.1", agents: [] }, null, 2)}\n` : site === "arming" ? "marker bytes" : canonicalize(rule);
    expect(await fs.readFile(pathFor(site), "utf8")).toBe(expected);
    expect((await fs.stat(pathFor(site))).mode & PERMISSION_BITS).toBe(PRIVATE_FILE);
    expect(vi.mocked(syncFs.chmodSync)).not.toHaveBeenCalled();
    expect(vi.mocked(fs.chmod)).not.toHaveBeenCalled();
    const staged = vi.mocked(fs.open).mock.calls.find(([path]) => String(path).endsWith(".tmp"));
    expect(staged).toBeDefined();
    const flags = Number(staged![1]);
    expect(flags & constants.O_EXCL).toBe(constants.O_EXCL);
    expect(flags & constants.O_NOFOLLOW).toBe(constants.O_NOFOLLOW);
    expect((await fs.stat(pathFor(site))).uid).toBe(process.getuid!());
  });
});
it("refuses a group writable ancestor before creating descendants", async () => {
  await fs.chmod(fortress, 0o770); // Owner and group permissions distinguish the rejected write bit.
  await expect(prepareFortressDirectoryCustody(fortress, join(fortress, "missing"))).rejects.toMatchObject({ code: "directory_mode_rejected" });
  expect(await fs.readdir(fortress)).toEqual([]);
});
it("refuses a foreign ancestor before creating descendants", async () => {
  const original = await fs.stat(fortress);
  const spy = vi.spyOn(fs, "lstat").mockResolvedValue({ ...original, uid: original.uid + 1, isDirectory: () => true, isSymbolicLink: () => false } as Awaited<ReturnType<typeof fs.lstat>>); // The adjacent uid is distinct from the operator.
  vi.stubEnv("SUDO_UID", String(original.uid));
  try { await expect(prepareFortressDirectoryCustody(fortress, join(fortress, "missing"))).rejects.toMatchObject({ code: "directory_uid_rejected" }); }
  finally { spy.mockRestore(); vi.unstubAllEnvs(); }
  expect(await fs.readdir(fortress)).toEqual([]);
});

it.each(["publish", "restore"] as const)("%s applies declared metadata to a replacement", async site => {
  const path = pathFor(site);
  await fs.mkdir(dirname(path), { recursive: true, mode: PRIVATE_DIR });
  const priorMode = 0o640; // Owner read/write and group read differ from the declared private mode.
  await fs.writeFile(path, "prior", { mode: priorMode });
  const before = await fs.stat(path);
  await write(site);
  const after = await fs.stat(path);
  expect(after.mode & PERMISSION_BITS).toBe(PRIVATE_FILE);
  expect([after.uid, after.gid]).toEqual([before.uid, before.gid]);
  expect(await readUtf8(path)).toBe(canonicalize(rule));
});

it("a rule write refusal stops before reload", async () => {
  const path = pathFor("publish");
  await fs.mkdir(dirname(path), { recursive: true, mode: PRIVATE_DIR });
  await fs.symlink(target, path);
  const reloadPolicy = vi.fn(async () => ({ ok: true }));
  const result = await publishProvisionedEgressRules({ fortressPath: fortress, endpointSet, reloadPolicy });
  expect(result.ok).toBe(false);
  expect(reloadPolicy).not.toHaveBeenCalled();
  expect(await fs.readFile(target, "utf8")).toBe("unchanged");
});
