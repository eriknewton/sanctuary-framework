import { spawn } from "node:child_process";
import { chmod, mkdir, mkdtemp, readFile, readdir, readlink, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it } from "vitest";
import { createTreeBackup, restoreTreeBackup, backupFingerprint, backupRecordPath, REHOME_ARCHIVE_SUFFIX } from "../../src/storage/operator-fs-backup.js";
import { fingerprintTree } from "../../src/storage/operator-fs-tree.js";
import { transferTree } from "../../src/storage/operator-fs-transfer.js";

const owner = { uid: process.getuid!(), gid: process.getgid!() };
const roots: string[] = [];
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "bk-")); roots.push(root);
  const backups = join(root, "backups"); await mkdir(backups, { mode: 0o700 });
  return { root, backups, source: join(root, "source"), destination: join(root, "destination"), archive: join(backups, `stored${REHOME_ARCHIVE_SUFFIX}`) };
}
afterEach(async () => { for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });

it.each(["tree", "file", "link"])("one private archive restores a %s with its recorded comparison", async kind => {
  const f = await fixture();
  if (kind === "tree") { await mkdir(f.source); await writeFile(join(f.source, "run"), "runtime", { mode: 0o755 }); await symlink("run", join(f.source, "link")); }
  else if (kind === "file") await writeFile(f.source, "original", { mode: 0o700 });
  else await symlink("../original", f.source);
  const before = await fingerprintTree(f.source);
  await createTreeBackup(f.source, f.archive, f.backups, owner, f.root);
  expect((await stat(f.archive)).isFile()).toBe(true);
  expect((await stat(f.archive)).mode & 0o777).toBe(0o600);
  expect(await readdir(f.backups)).toEqual(["stored.rehome.json", `stored${REHOME_ARCHIVE_SUFFIX}`]);
  expect(await backupFingerprint(f.archive, f.backups)).toEqual(before);
  expect(await restoreTreeBackup(f.archive, f.destination, f.backups, owner, f.root)).toBe(true);
  expect(await fingerprintTree(f.destination)).toEqual(before);
  expect(await fingerprintTree(f.source)).toEqual(before);
  expect((await readdir(f.root)).sort()).toEqual(["backups", "destination", "source"]);
});

it.each(["tree", "file", "link"])("a %s in the older backup layout restores its stored modes", async kind => {
  const f = await fixture();
  f.archive = join(f.backups, "older-stored");
  if (kind === "tree") { await mkdir(f.archive, { mode: 0o700 }); await writeFile(join(f.archive, "stored"), "original", { mode: 0o600 }); }
  else if (kind === "file") await writeFile(f.archive, "original", { mode: 0o600 });
  else await symlink("../original", f.archive);
  const before = await fingerprintTree(f.archive);
  expect(await restoreTreeBackup(f.archive, f.destination, f.backups, owner, f.root)).toBe(true);
  expect(await fingerprintTree(f.destination)).toEqual(before);
  expect(await fingerprintTree(f.archive)).toEqual(before);
});

it("a failed backup reader preserves the source and leaves no archive or staging", async () => {
  const f = await fixture(); await writeFile(f.source, "original");
  await expect(createTreeBackup(f.source, f.archive, f.backups, owner, f.root, {
    start: (file, args, options) => args[0] === "-cf"
      ? spawn(process.execPath, ["-e", 'process.stdout.write("incomplete");process.exitCode=1;'], options)
      : spawn(file, args, options),
  })).rejects.toThrow("transfer");
  expect(await readdir(f.backups)).toEqual([]);
  expect(await readdir(f.root)).toEqual(["backups", "source"]);
  expect(await readFile(f.source, "utf8")).toBe("original");
});

it("a backup with changed source contents refuses and removes its new archive", async () => {
  const f = await fixture(); await writeFile(f.source, "original");
  const { operatorChange } = await import("../../src/storage/operator-fs.js");
  let samples = 0;
  await expect(createTreeBackup(f.source, f.archive, f.backups, owner, f.root, { change: async (change, identity) => {
    if (change.op === "fingerprint" && change.path === f.source && ++samples === 2) await writeFile(f.source, "updated");
    return operatorChange(change, identity);
  } })).rejects.toThrow("comparison refused");
  expect(await readFile(f.source, "utf8")).toBe("updated");
  expect(await readdir(f.backups)).toEqual([]);
  expect(await readdir(f.root)).toEqual(["backups", "source"]);
});

it("a later failure restores the transferred executable to the operator", async () => {
  const f = await fixture(); await writeFile(f.source, "runtime", { mode: 0o755 });
  await createTreeBackup(f.source, f.archive, f.backups, owner, f.root);
  await transferTree(f.source, f.destination, owner, owner, f.root, f.root, true);
  await transferTree(f.destination, f.source, owner, owner, f.root, f.root, true);
  expect(await readFile(f.source, "utf8")).toBe("runtime");
  expect((await stat(f.source)).mode & 0o777).toBe(0o755);
  expect(await readdir(f.root)).toEqual(["backups", "source"]);
});

it("restoring to a conflict name preserves the recreated original", async () => {
  const f = await fixture(); await writeFile(f.source, "original");
  await createTreeBackup(f.source, f.archive, f.backups, owner, f.root);
  await writeFile(f.source, "recreated");
  const conflict = `${f.source}.restored-conflict`;
  await restoreTreeBackup(f.archive, conflict, f.backups, owner, f.root);
  expect(await readFile(conflict, "utf8")).toBe("original");
  expect(await readFile(f.source, "utf8")).toBe("recreated");
});

it("a displaced account tree can be put back from its archive", async () => {
  const f = await fixture(); await symlink("../runtime", f.destination);
  await createTreeBackup(f.destination, f.archive, f.backups, owner, f.root);
  await rm(f.destination);
  await restoreTreeBackup(f.archive, f.destination, f.backups, owner, f.root);
  expect(await readlink(f.destination)).toBe("../runtime");
  expect(await readdir(f.root)).toEqual(["backups", "destination"]);
});

it("a new archive with non-private permissions refuses without a destination", async () => {
  const f = await fixture(); await writeFile(f.source, "original");
  await createTreeBackup(f.source, f.archive, f.backups, owner, f.root);
  await chmod(f.archive, 0o644);
  await expect(restoreTreeBackup(f.archive, f.destination, f.backups, owner, f.root)).rejects.toThrow("custody refused");
  expect(await readFile(f.source, "utf8")).toBe("original");
  expect(await readdir(f.root)).toEqual(["backups", "source"]);
});


it("an older stored file retains archive-like contents as file bytes", async () => {
  const f = await fixture(); const old = join(f.backups, "older-file");
  const content = "SANCTUARY-REHOME-ARCHIVE-1\nordinary stored file";
  await writeFile(old, content, { mode: 0o600 });
  const before = await fingerprintTree(old);
  expect(await backupFingerprint(old, f.backups)).toEqual(before);
  expect(await restoreTreeBackup(old, f.destination, f.backups, owner, f.root)).toBe(true);
  expect(await readFile(f.destination, "utf8")).toBe(content);
  expect(await fingerprintTree(old)).toEqual(before);
});

it("a short stored tar refuses without a destination", async () => {
  const f = await fixture(); await writeFile(f.source, "original", { mode: 0o700 });
  await createTreeBackup(f.source, f.archive, f.backups, owner, f.root);
  await writeFile(f.archive, "incomplete archive", { mode: 0o600 });
  await expect(backupFingerprint(f.archive, f.backups)).rejects.toThrow("archive bytes refused");
  await expect(restoreTreeBackup(f.archive, f.destination, f.backups, owner, f.root)).rejects.toThrow("archive bytes refused");
  expect(await readdir(f.root)).toEqual(["backups", "source"]);
  expect(await readFile(f.source, "utf8")).toBe("original");
  expect(await readFile(f.archive, "utf8")).toBe("incomplete archive");
});


it("invalid archive metadata is reported without its bytes", async () => {
  const f = await fixture(); await writeFile(f.source, "original");
  await createTreeBackup(f.source, f.archive, f.backups, owner, f.root);
  await writeFile(backupRecordPath(f.archive), "private fixture metadata", { mode: 0o600 });
  await expect(backupFingerprint(f.archive, f.backups)).rejects.toThrow(/^Stored archive metadata is invalid$/);
  await expect(restoreTreeBackup(f.archive, f.destination, f.backups, owner, f.root)).rejects.toThrow(/^Stored archive metadata is invalid$/);
  expect(await readdir(f.root)).toEqual(["backups", "source"]);
  expect(await readFile(f.source, "utf8")).toBe("original");
});

it("the record appears only after both comparisons and the stored tar opens with system tar", async () => {
  const f = await fixture(); await writeFile(f.source, "original");
  const { operatorChange } = await import("../../src/storage/operator-fs.js");
  let comparisons = 0;
  await createTreeBackup(f.source, f.archive, f.backups, owner, f.root, { change: async (change, identity) => {
    if (change.op === "fingerprint") {
      comparisons++;
      await expect(readFile(backupRecordPath(f.archive))).rejects.toMatchObject({ code: "ENOENT" });
    }
    return operatorChange(change, identity);
  } });
  expect(comparisons).toBe(3); // Source before, extracted tree, source after.
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  expect((await promisify(execFile)("/usr/bin/tar", ["-tf", f.archive])).stdout.trim()).toBe("source");
});
