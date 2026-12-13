import * as filesystem from "node:fs/promises";
import { mkdtemp, mkdir, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";
import { runWrap } from "../../src/wrap/cli.js";
import { refuseLinkedOperatorProvisionFortress, refuseLinkedProvisionFortress, runAutoProvisionForWrap, runEgressGateRepairForCli, runEgressGateUnprotectForCli } from "../../src/wrap/auto-provision.js";

vi.mock("node:fs/promises", async original => {
  const real = await original<typeof import("node:fs/promises")>();
  return { ...real, lstat: vi.fn(real.lstat) };
});

const homes = vi.hoisted(() => ({ root: "" }));
vi.mock("node:os", async original => {
  const real = await original<typeof import("node:os")>();
  return { ...real, platform: () => "darwin", homedir: () => homes.root || real.homedir() };
});

it.each(["protect", "repair", "unprotect"])("privileged %s refuses a linked fortress before account or daemon work", async command => {
  const root = await mkdtemp(join(tmpdir(), "lf-"));
  const actual = join(root, "actual"); const alias = join(root, "alias");
  await mkdir(actual); await writeFile(join(actual, "bytes"), "preserved"); await symlink(actual, alias);
  vi.stubEnv("SANCTUARY_STORAGE_PATH", alias);
  const beforeFirstMutation = vi.fn();
  const options = { isTty: false, getuid: () => 0, standDownAgent: true, overrideTransientPfRules: false, beforeFirstMutation, resolveOperatorIdentity: async () => ({ uid: process.getuid!(), gid: process.getgid!(), home: root, username: "fixture" }) };
  try {
    const action = command === "protect" ? runAutoProvisionForWrap(options) : command === "repair" ? runEgressGateRepairForCli(options) : runEgressGateUnprotectForCli(options);
    await expect(action).rejects.toThrow(`Nothing has changed. Linked fortress refused at ${alias}`);
    expect(beforeFirstMutation).not.toHaveBeenCalled();
    expect(await readdir(actual)).toEqual(["bytes"]);
    expect(await readFile(join(actual, "bytes"), "utf8")).toBe("preserved");
  } finally { vi.unstubAllEnvs(); await rm(root, { recursive: true, force: true }); }
});

it.each(["present", "absent"])("a %s real fortress passes the privileged pre-change link check", async state => {
  const root = await mkdtemp(join(tmpdir(), "lf-"));
  try { await expect(refuseLinkedProvisionFortress(state === "present" ? root : join(root, "absent"))).resolves.toBeUndefined(); }
  finally { await rm(root, { recursive: true, force: true }); }
});


it("the privileged wrap entry refuses before config bootstrap and credential work", async () => {
  const root = await mkdtemp(join(tmpdir(), "lf-"));
  const actual = join(root, "actual"); const alias = join(root, "alias");
  await mkdir(actual); await symlink(actual, alias);
  const uid = vi.spyOn(process, "getuid").mockReturnValue(0);
  try {
    await expect(runWrap({ fortress: alias, hermes: true })).rejects.toThrow(`Nothing has changed. Linked fortress refused at ${alias}`);
    expect(await readdir(actual)).toEqual([]);
  } finally { uid.mockRestore(); await rm(root, { recursive: true, force: true }); }
});


it("a fortress read failure refuses with the pre-change message", async () => {
  const root = await mkdtemp(join(tmpdir(), "lf-"));
  const read = vi.mocked(filesystem.lstat).mockRejectedValueOnce(Object.assign(new Error("read unavailable"), { code: "EIO" }));
  try {
    await expect(refuseLinkedProvisionFortress(root)).rejects.toThrow("Nothing has changed. Fortress check failed");
    expect(await readdir(root)).toEqual([]);
  } finally { read.mockReset(); await rm(root, { recursive: true, force: true }); }
});


it("default sudo wrap checks the operator fortress before bootstrap even when root's fortress is absent", async () => {
  const root = await mkdtemp(join(tmpdir(), "df-"));
  const operatorHome = join(root, "operator"); const rootHome = join(root, "root"); const actual = join(root, "actual");
  await mkdir(operatorHome); await mkdir(rootHome); await mkdir(actual);
  const alias = join(operatorHome, ".sanctuary"); await symlink(actual, alias);
  const identity = { uid: process.getuid!(), gid: process.getgid!(), home: operatorHome };
  homes.root = rootHome;
  vi.stubEnv("SANCTUARY_STORAGE_PATH", undefined); vi.stubEnv("SANCTUARY_FORTRESS_PATH", undefined);
  const uid = vi.spyOn(process, "getuid").mockReturnValue(0);
  const lookup = vi.fn(async () => identity);
  try {
    await expect(runWrap({ hermes: true }, { resolveProvisionOperatorIdentity: lookup })).rejects.toThrow(`Nothing has changed. Linked fortress refused at ${alias}`);
    expect(lookup).toHaveBeenCalledOnce();
    expect(await readdir(rootHome)).toEqual([]);
    expect(await readdir(operatorHome)).toEqual([".sanctuary"]);
    expect(await readdir(actual)).toEqual([]);
  } finally { uid.mockRestore(); homes.root = ""; vi.unstubAllEnvs(); await rm(root, { recursive: true, force: true }); }
});

it.each(["present", "absent"])("a %s default operator fortress passes the early sudo check", async state => {
  const home = await mkdtemp(join(tmpdir(), "df-"));
  vi.stubEnv("SANCTUARY_STORAGE_PATH", undefined);
  try {
    if (state === "present") await mkdir(join(home, ".sanctuary"));
    await expect(refuseLinkedOperatorProvisionFortress(async () => ({ uid: process.getuid!(), gid: process.getgid!(), home }))).resolves.toBeUndefined();
    expect(await readdir(home)).toEqual(state === "present" ? [".sanctuary"] : []);
  } finally { vi.unstubAllEnvs(); await rm(home, { recursive: true, force: true }); }
});

it.each(["absent", "unreadable"])("an %s operator identity refuses the default sudo check before changes", async state => {
  await expect(refuseLinkedOperatorProvisionFortress(async () => {
    if (state === "unreadable") throw new Error("operator lookup unavailable");
    return undefined;
  })).rejects.toThrow(state === "absent" ? "Nothing has changed. Could not determine the operator account under sudo" : "Nothing has changed. Operator fortress check failed: operator lookup unavailable");
});


it("the default operator lookup fixture is refused outside the test runner before lookup or changes", async () => {
  const root = await mkdtemp(join(tmpdir(), "df-"));
  homes.root = root;
  vi.stubEnv("SANCTUARY_STORAGE_PATH", undefined); vi.stubEnv("SANCTUARY_FORTRESS_PATH", undefined);
  vi.stubEnv("VITEST", undefined); vi.stubEnv("NODE_ENV", "production");
  const uid = vi.spyOn(process, "getuid").mockReturnValue(0);
  const lookup = vi.fn(async () => undefined);
  try {
    await expect(runWrap({ hermes: true }, { resolveProvisionOperatorIdentity: lookup })).rejects.toThrow("resolveProvisionOperatorIdentity is test-only and is disabled outside the test runner");
    expect(lookup).not.toHaveBeenCalled();
    expect(await readdir(root)).toEqual([]);
  } finally { uid.mockRestore(); homes.root = ""; vi.unstubAllEnvs(); await rm(root, { recursive: true, force: true }); }
});

it("the memory-only route retains its root refusal without an operator fortress lookup", async () => {
  const root = await mkdtemp(join(tmpdir(), "df-"));
  homes.root = root;
  vi.stubEnv("SANCTUARY_STORAGE_PATH", undefined); vi.stubEnv("SANCTUARY_FORTRESS_PATH", undefined);
  vi.stubEnv("HOME", root); vi.stubEnv("HERMES_HOME", join(root, ".hermes"));
  const uid = vi.spyOn(process, "geteuid").mockReturnValue(0);
  const lookup = vi.fn(async () => undefined);
  try {
    await expect(runWrap({ hermesMemory: true }, { resolveProvisionOperatorIdentity: lookup })).rejects.toThrow("run this as the account that runs Hermes");
    expect(lookup).not.toHaveBeenCalled();
    expect(await readdir(root)).toEqual([]);
  } finally { uid.mockRestore(); homes.root = ""; vi.unstubAllEnvs(); await rm(root, { recursive: true, force: true }); }
});

it("refuses trailing-slash symlinked fortress paths and symlinked intermediate parent components", async () => {
  const root = await mkdtemp(join(tmpdir(), "lf-"));
  const actual = join(root, "actual");
  const alias = join(root, "alias");
  await mkdir(actual);
  await symlink(actual, alias);
  try {
    await expect(refuseLinkedProvisionFortress(`${alias}/`)).rejects.toThrow(`Nothing has changed. Linked fortress refused at ${alias}`);
    await expect(refuseLinkedProvisionFortress(join(alias, ".sanctuary"))).rejects.toThrow("Nothing has changed. Linked fortress refused");
    await expect(refuseLinkedProvisionFortress(`${alias}/../actual`)).rejects.toThrow("Nothing has changed. Linked fortress refused");
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
