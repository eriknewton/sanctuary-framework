// fail-before-exempt: refactor: Wave 4C burn down frozen TypeScript test diagnostics
import { describe, expect, it } from "vitest";
import { mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import type { Stats } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";

import {
  REPAIR_CUSTODY_EXIT_ALREADY_CLEAN,
  REPAIR_CUSTODY_EXIT_CHANGED,
  REPAIR_CUSTODY_EXIT_FAILED,
  REPAIR_CUSTODY_EXIT_REFUSED,
  parseRepairCustodyArgs,
  runRepairCustody,
  type RepairCustodyContext,
} from "../../src/cli/castle-wall-custody.js";
import {
  CUSTODY_REPAIR_MANIFEST_KIND,
  parseCustodyRepairManifest,
  type FortressCustodyFsOps,
} from "../../src/castle-wall/provision/fortress-custody.js";

class CaptureStream extends Writable {
  chunks: string[] = [];
  override _write(chunk: unknown, _encoding: BufferEncoding, callback: (error?: Error | null) => void): void {
    this.chunks.push(String(chunk));
    callback();
  }
  text(): string {
    return this.chunks.join("");
  }
}

interface FakeNode {
  type: "dir" | "file" | "socket" | "symlink" | "other";
  uid: number;
  gid: number;
  mode: number;
  ino: number; nlink?: number;
}

function fakeStats(node: FakeNode): Stats {
  return {
    isDirectory: () => node.type === "dir",
    isFile: () => node.type === "file",
    isSocket: () => node.type === "socket",
    isSymbolicLink: () => node.type === "symlink",
    uid: node.uid,
    gid: node.gid,
    mode: node.mode,
    dev: 1,
    ino: node.ino, nlink: node.nlink ?? 1,
  } as unknown as Stats;
}

function enoent(): NodeJS.ErrnoException {
  const err = new Error("ENOENT") as NodeJS.ErrnoException;
  err.code = "ENOENT";
  return err;
}

function makeFakeOps(
  nodes: Record<string, FakeNode>,
  children: Record<string, string[]>,
): { ops: FortressCustodyFsOps; nodes: Map<string, FakeNode> } {
  const nodeMap = new Map(Object.entries(nodes));
  const childMap = new Map(Object.entries(children));
  return {
    nodes: nodeMap,
    ops: {
      lstat: async (path) => {
        const node = nodeMap.get(path);
        if (node === undefined) throw enoent();
        return fakeStats(node);
      },
      readdir: async (path) => {
        if (!nodeMap.has(path)) throw enoent();
        return childMap.get(path) ?? [];
      },
      lchown: async (path, uid, gid) => {
        const node = nodeMap.get(path);
        if (node === undefined) throw enoent();
        node.uid = uid;
        node.gid = gid;
      },
      chmod: async (path, mode) => {
        const node = nodeMap.get(path);
        if (node === undefined) throw enoent();
        node.mode = mode;
      },
      open: async (path) => {
        const node = nodeMap.get(path);
        if (node === undefined) throw enoent();
        return {
          stat: async () => fakeStats(node),
          chown: async (uid: number, gid: number) => {
            node.uid = uid;
            node.gid = gid;
          },
          chmod: async (mode: number) => {
            node.mode = mode;
          },
          close: async () => undefined,
        };
      },
    },
  };
}

function rootOwnedFortress(): { ops: FortressCustodyFsOps; nodes: Map<string, FakeNode> } {
  return makeFakeOps(
    {
      "/Users/mini2/.sanctuary": { type: "dir", uid: 0, gid: 20, mode: 0o700, ino: 1 },
      "/Users/mini2/.sanctuary/castle.sock": { type: "socket", uid: 501, gid: 20, mode: 0o600, ino: 2 },
      "/Users/mini2/.sanctuary/state": { type: "dir", uid: 0, gid: 20, mode: 0o700, ino: 3 },
      "/Users/mini2/.sanctuary/state/owned.enc": { type: "file", uid: 0, gid: 20, mode: 0o600, ino: 5 },
      "/Users/mini2/.sanctuary/state/other.enc": { type: "file", uid: 502, gid: 20, mode: 0o600, ino: 4 },
    },
    {
      "/Users/mini2/.sanctuary": ["castle.sock", "state"],
      "/Users/mini2/.sanctuary/state": ["other.enc", "owned.enc"],
    },
  );
}

const SUDO_ENV = { SUDO_UID: "501", SUDO_GID: "20", SUDO_USER: "mini2" };

function baseCtx(
  fake: { ops: FortressCustodyFsOps },
  manifestDir: string,
  overrides: Partial<Omit<RepairCustodyContext, "out" | "err">> = {},
): RepairCustodyContext & {
  out: CaptureStream;
  err: CaptureStream;
  auditOps: { operation: string; details: Record<string, unknown> }[];
} {
  const out = new CaptureStream();
  const err = new CaptureStream();
  const auditOps: { operation: string; details: Record<string, unknown> }[] = [];
  return {
    out,
    err,
    auditOps,
    env: { ...SUDO_ENV },
    platform: "darwin",
    getuid: () => 0,
    fsOps: fake.ops,
    manifestDir,
    lookupOperatorHome: async () => "/Users/mini2",
    // Tests cannot mint a root-owned manifest, so the provenance stat is
    // seamed to report the shape a real root-written manifest has.
    statManifest: async () => ({
      isFile: () => true,
      isSymbolicLink: () => false,
      uid: 0,
      mode: 0o100600,
    }),
    // The production reader re-verifies root ownership on its OWN descriptor
    // (closing the stat-then-read race); a test cannot mint a root-owned
    // file, so the read is seamed while the provenance checks above stay
    // asserted through `statManifest`.
    readManifestFile: async (path: string) => readFile(path, "utf8"),
    appendAudit: async (operation, details) => {
      auditOps.push({ operation, details });
    },
    ...overrides,
  };
}

function withOpenStatNlink(
  fake: { ops: FortressCustodyFsOps },
  path: string,
  nlink: number,
): void {
  const originalOpen = fake.ops.open.bind(fake.ops);
  fake.ops.open = async (openedPath, flags) => {
    const handle = await originalOpen(openedPath, flags);
    if (openedPath !== path) return handle;
    return {
      ...handle,
      stat: async () =>
        ({
          ...(await handle.stat()),
          nlink,
        }) as Stats,
    };
  };
}

describe("castle-wall repair-custody", () => {
  it("refuses when not running as root", async () => {
    const fake = rootOwnedFortress();
    const ctx = baseCtx(fake, "/unused", { getuid: () => 501 });
    const code = await runRepairCustody([], ctx);
    expect(code).toBe(REPAIR_CUSTODY_EXIT_REFUSED);
    expect(ctx.err.text()).toContain("sudo sanctuary castle-wall repair-custody");
    // Refusal means untouched: still root-owned.
    expect(fake.nodes.get("/Users/mini2/.sanctuary")!.uid).toBe(0);
  });

  it("refuses a root sudo shell (SUDO_UID=0; the G4 chokepoint)", async () => {
    const fake = rootOwnedFortress();
    const ctx = baseCtx(fake, "/unused", {
      env: { SUDO_UID: "0", SUDO_GID: "0", SUDO_USER: "root" },
    });
    const code = await runRepairCustody([], ctx);
    expect(code).toBe(REPAIR_CUSTODY_EXIT_REFUSED);
    expect(ctx.err.text()).toContain("refusing to repair");
    expect(fake.nodes.get("/Users/mini2/.sanctuary")!.uid).toBe(0);
  });

  it("refuses on non-darwin", async () => {
    const fake = rootOwnedFortress();
    const ctx = baseCtx(fake, "/unused", { platform: "linux" });
    expect(await runRepairCustody([], ctx)).toBe(REPAIR_CUSTODY_EXIT_REFUSED);
  });

  it("repairs a root-owned fortress: manifest first, chown to operator, skip foreign uid, exit 0", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = rootOwnedFortress();
      const ctx = baseCtx(fake, manifestDir);
      const code = await runRepairCustody([], ctx);
      expect(code).toBe(REPAIR_CUSTODY_EXIT_CHANGED);

      // Observe-first: the manifest exists and records the PRE-repair (root) state.
      const files = await readdir(manifestDir);
      expect(files).toHaveLength(1);
      const { readFile } = await import("node:fs/promises");
      const manifest = parseCustodyRepairManifest(
        await readFile(join(manifestDir, files[0]!), "utf8"),
      );
      expect(manifest?.kind).toBe(CUSTODY_REPAIR_MANIFEST_KIND);
      expect(manifest?.entries.find((entry) => entry.path === ".")?.uid).toBe(0);

      // Descriptor repairs hand back the directories and regular file; the operator socket and foreign file stay unchanged.
      expect(fake.nodes.get("/Users/mini2/.sanctuary")!.uid).toBe(501);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/castle.sock")!.uid).toBe(501);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/state/owned.enc")!.uid).toBe(501);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/state/other.enc")!.uid).toBe(502);
      expect(ctx.out.text()).toContain("state/other.enc is owned by uid 502");
      expect(ctx.out.text()).toContain("Rollback");

      // CLI-mutator audit rule: the repair writes a metadata-only audit entry.
      expect(ctx.auditOps).toHaveLength(1);
      expect(ctx.auditOps[0]!.operation).toBe("fortress_custody_repaired");
      expect(ctx.auditOps[0]!.details).toMatchObject({
        repaired: 3,
        skipped_foreign_owner: 1,
        operator_uid: 501,
      });
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("second run is a no-op that still writes a NEW manifest (idempotence + versioning)", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = rootOwnedFortress();
      expect(await runRepairCustody([], baseCtx(fake, manifestDir))).toBe(
        REPAIR_CUSTODY_EXIT_CHANGED,
      );
      const ctx2 = baseCtx(fake, manifestDir);
      expect(await runRepairCustody([], ctx2)).toBe(REPAIR_CUSTODY_EXIT_ALREADY_CLEAN);
      // The fixture carries a foreign-owned entry, so the run must NOT claim
      // "every entry is operator-owned" (gate round 3 MED overclaim); it
      // states exactly what it did and did not touch.
      expect(ctx2.out.text()).toContain("Nothing to repair");
      expect(ctx2.out.text()).toContain("left untouched");
      expect(ctx2.out.text()).not.toContain("Already clean");
      // Two manifests side by side; nothing clobbered.
      expect(await readdir(manifestDir)).toHaveLength(2);
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("never mutates when the manifest cannot be written (observe-first is a hard precondition)", async () => {
    const fake = rootOwnedFortress();
    const ctx = baseCtx(fake, "/unused", {
      writeManifest: async () => {
        throw new Error("disk full");
      },
    });
    const code = await runRepairCustody([], ctx);
    expect(code).toBe(REPAIR_CUSTODY_EXIT_REFUSED);
    expect(ctx.err.text()).toContain("nothing was mutated");
    expect(fake.nodes.get("/Users/mini2/.sanctuary")!.uid).toBe(0);
  });

  it("reports already-clean when no fortress exists", async () => {
    const fake = makeFakeOps({}, {});
    const ctx = baseCtx(fake, "/unused");
    const code = await runRepairCustody([], ctx);
    expect(code).toBe(REPAIR_CUSTODY_EXIT_ALREADY_CLEAN);
    expect(ctx.out.text()).toContain("No fortress exists");
  });

  it("notes vanished entries without failing (live daemon churn)", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = rootOwnedFortress();
      // Listed but deleted before lstat: transient daemon lock file.
      const originalReaddir = fake.ops.readdir.bind(fake.ops);
      fake.ops.readdir = async (path: string) =>
        path === "/Users/mini2/.sanctuary"
          ? [...(await originalReaddir(path)), "transient.lock"]
          : originalReaddir(path);
      const ctx = baseCtx(fake, manifestDir);
      const code = await runRepairCustody([], ctx);
      expect(code).toBe(REPAIR_CUSTODY_EXIT_CHANGED);
      expect(ctx.out.text()).toContain("transient.lock vanished mid-walk");
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("rollback replays the recorded ownership exactly (round trip)", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = rootOwnedFortress();
      expect(await runRepairCustody([], baseCtx(fake, manifestDir))).toBe(
        REPAIR_CUSTODY_EXIT_CHANGED,
      );
      expect(fake.nodes.get("/Users/mini2/.sanctuary")!.uid).toBe(501);
      const files = await readdir(manifestDir);
      const manifestPath = join(manifestDir, files[0]!);

      const ctx = baseCtx(fake, manifestDir);
      const code = await runRepairCustody(["--rollback", manifestPath], ctx);
      expect(code).toBe(REPAIR_CUSTODY_EXIT_CHANGED);
      expect(fake.nodes.get("/Users/mini2/.sanctuary")!.uid).toBe(0);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/castle.sock")!.uid).toBe(501);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/state/owned.enc")!.uid).toBe(0);

      // Rolling back again: nothing to restore.
      const ctx2 = baseCtx(fake, manifestDir);
      expect(await runRepairCustody(["--rollback", manifestPath], ctx2)).toBe(
        REPAIR_CUSTODY_EXIT_ALREADY_CLEAN,
      );
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("rollback exits failed when an entry changed identity instead of reporting a clean no-op", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = rootOwnedFortress();
      expect(await runRepairCustody([], baseCtx(fake, manifestDir))).toBe(
        REPAIR_CUSTODY_EXIT_CHANGED,
      );
      const files = await readdir(manifestDir);
      const manifestPath = join(manifestDir, files[0]!);
      fake.nodes.get("/Users/mini2/.sanctuary/state")!.type = "symlink";

      const ctx = baseCtx(fake, manifestDir);
      const code = await runRepairCustody(["--rollback", manifestPath], ctx);

      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(ctx.out.text()).toContain("state changed identity");
      expect(ctx.err.text()).toContain("Rollback incomplete");
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("rollback exits failed and leaves a multi-name entry untouched", async () => {
    const dir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const manifestPath = join(dir, "custody-x.json");
      await writeFile(
        manifestPath,
        JSON.stringify({
          version: 1,
          kind: CUSTODY_REPAIR_MANIFEST_KIND,
          generated_at: "2026-10-12T00:00:00.000Z",
          fortress_path: "/Users/mini2/.sanctuary",
          operator: { uid: 501, gid: 20 },
          entries: [
            { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
            { path: "restore.enc", type: "file", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
          ],
          vanished: [],
        }),
      );
      const fake = makeFakeOps(
        {
          "/Users/mini2/.sanctuary": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
          "/Users/mini2/.sanctuary/restore.enc": {
            type: "file",
            uid: 501,
            gid: 20,
            mode: 0o600,
            ino: 2,
            nlink: 1,
          },
        },
        { "/Users/mini2/.sanctuary": ["restore.enc"] },
      );
      withOpenStatNlink(fake, "/Users/mini2/.sanctuary/restore.enc", 2);

      const ctx = baseCtx(fake, dir);
      const code = await runRepairCustody(["--rollback", manifestPath], ctx);

      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/restore.enc")!.uid).toBe(501);
      expect(ctx.out.text()).toContain("fortress entry restore.enc has more than one name");
      expect(ctx.out.text()).not.toContain("repair-custody");
      expect(ctx.err.text()).toContain("Rollback incomplete");
      expect(ctx.out.text()).not.toContain("Rollback complete");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("rollback leaves unsupported socket ownership unchanged", async () => {
    const dir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const manifestPath = join(dir, "custody-x.json");
      await writeFile(
        manifestPath,
        JSON.stringify({
          version: 1,
          kind: CUSTODY_REPAIR_MANIFEST_KIND,
          generated_at: "2026-10-12T00:00:00.000Z",
          fortress_path: "/Users/mini2/.sanctuary",
          operator: { uid: 501, gid: 20 },
          entries: [
            { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
            { path: "castle.sock", type: "socket", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
          ],
          vanished: [],
        }),
      );
      const fake = makeFakeOps(
        {
          "/Users/mini2/.sanctuary": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
          "/Users/mini2/.sanctuary/castle.sock": {
            type: "socket",
            uid: 501,
            gid: 20,
            mode: 0o600,
            ino: 2,
            nlink: 1,
          },
        },
        { "/Users/mini2/.sanctuary": ["castle.sock"] },
      );
      let afterRestore = false;
      const originalLstat = fake.ops.lstat.bind(fake.ops);
      const originalLchown = fake.ops.lchown.bind(fake.ops);
      fake.ops.lchown = async (path, uid, gid) => {
        await originalLchown(path, uid, gid);
        if (path === "/Users/mini2/.sanctuary/castle.sock") afterRestore = true;
      };
      fake.ops.lstat = async (path) => {
        const stats = await originalLstat(path);
        if (path === "/Users/mini2/.sanctuary/castle.sock" && afterRestore) {
          return { ...stats, nlink: 2 } as Stats;
        }
        return stats;
      };
      const ctx = baseCtx(fake, dir);

      const code = await runRepairCustody(["--rollback", manifestPath], ctx);

      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(ctx.out.text()).toContain(
        "fortress entry castle.sock has an unsupported filesystem type and was left untouched",
      );
      expect(ctx.err.text()).toContain("Rollback incomplete: 1 entry could not be restored");
      expect(afterRestore).toBe(false);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/castle.sock")!.uid).toBe(501);
      expect(ctx.auditOps[0]?.details).toMatchObject({ changed_after_operation: 0 });
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("repair leaves unsupported socket ownership unchanged and audits refusal", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = makeFakeOps(
        {
          "/Users/mini2/.sanctuary": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
          "/Users/mini2/.sanctuary/castle.sock": {
            type: "socket",
            uid: 0,
            gid: 20,
            mode: 0o600,
            ino: 2,
            nlink: 1,
          },
        },
        { "/Users/mini2/.sanctuary": ["castle.sock"] },
      );
      let afterRepair = false;
      const originalLstat = fake.ops.lstat.bind(fake.ops);
      const originalLchown = fake.ops.lchown.bind(fake.ops);
      fake.ops.lchown = async (path, uid, gid) => {
        await originalLchown(path, uid, gid);
        if (path === "/Users/mini2/.sanctuary/castle.sock") afterRepair = true;
      };
      fake.ops.lstat = async (path) => {
        const stats = await originalLstat(path);
        if (path === "/Users/mini2/.sanctuary/castle.sock" && afterRepair) {
          return { ...stats, nlink: 2 } as Stats;
        }
        return stats;
      };
      const ctx = baseCtx(fake, manifestDir);

      const code = await runRepairCustody([], ctx);

      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(ctx.out.text()).toContain(
        "fortress entry castle.sock has an unsupported filesystem type and was left untouched",
      );
      expect(ctx.err.text()).toContain("1 entry was left untouched");
      expect(afterRepair).toBe(false);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/castle.sock")!.uid).toBe(0);
      expect(ctx.out.text()).not.toContain("Repaired 1 entries");
      expect(ctx.auditOps[0]?.details).toMatchObject({ skipped_unsupported_type: 1 });
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("post-audit repair leaves unsupported socket ownership unchanged", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = makeFakeOps(
        {
          "/Users/mini2/.sanctuary": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
          "/Users/mini2/.sanctuary/ok.enc": {
            type: "file",
            uid: 0,
            gid: 20,
            mode: 0o600,
            ino: 2,
            nlink: 1,
          },
        },
        { "/Users/mini2/.sanctuary": ["ok.enc"] },
      );
      let auditSocketAfterRepair = false;
      const originalLstat = fake.ops.lstat.bind(fake.ops);
      const originalLchown = fake.ops.lchown.bind(fake.ops);
      fake.ops.lchown = async (path, uid, gid) => {
        await originalLchown(path, uid, gid);
        if (path === "/Users/mini2/.sanctuary/audit.sock") auditSocketAfterRepair = true;
      };
      fake.ops.lstat = async (path) => {
        const stats = await originalLstat(path);
        if (path === "/Users/mini2/.sanctuary/audit.sock" && auditSocketAfterRepair) {
          return { ...stats, nlink: 2 } as Stats;
        }
        return stats;
      };
      const ctx = baseCtx(fake, manifestDir);
      ctx.appendAudit = async (operation, details) => {
        ctx.auditOps.push({ operation, details });
        fake.nodes.set("/Users/mini2/.sanctuary/audit.sock", {
          type: "socket",
          uid: 0,
          gid: 20,
          mode: 0o600,
          ino: 3,
          nlink: 1,
        });
      };
      const originalReaddir = fake.ops.readdir.bind(fake.ops);
      fake.ops.readdir = async (path) => {
        const names = await originalReaddir(path);
        if (path === "/Users/mini2/.sanctuary" && fake.nodes.has(`${path}/audit.sock`)) {
          return [...new Set([...names, "audit.sock"])];
        }
        return names;
      };

      const code = await runRepairCustody([], ctx);

      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(ctx.out.text()).toContain(
        "fortress entry audit.sock has an unsupported filesystem type and was left untouched",
      );
      expect(ctx.err.text()).toContain("post-audit custody sweep");
      expect(auditSocketAfterRepair).toBe(false);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/audit.sock")!.uid).toBe(0);
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("refuses a rollback manifest recorded for a different fortress", async () => {
    const dir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const manifestPath = join(dir, "custody-x.json");
      await writeFile(
        manifestPath,
        JSON.stringify({
          version: 1,
          kind: CUSTODY_REPAIR_MANIFEST_KIND,
          generated_at: "2026-07-30T00:00:00.000Z",
          fortress_path: "/Users/somebody-else/.sanctuary",
          operator: { uid: 501, gid: 20 },
          entries: [],
          vanished: [],
        }),
      );
      const fake = rootOwnedFortress();
      const ctx = baseCtx(fake, dir);
      expect(await runRepairCustody(["--rollback", manifestPath], ctx)).toBe(
        REPAIR_CUSTODY_EXIT_REFUSED,
      );
      expect(ctx.err.text()).toContain("this run targets");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("refuses an invalid rollback manifest", async () => {
    const dir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const manifestPath = join(dir, "bad.json");
      await writeFile(manifestPath, JSON.stringify({ nope: true }));
      const fake = rootOwnedFortress();
      const ctx = baseCtx(fake, dir);
      expect(await runRepairCustody(["--rollback", manifestPath], ctx)).toBe(
        REPAIR_CUSTODY_EXIT_REFUSED,
      );
      expect(ctx.err.text()).toContain("not a valid");
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("exits failed when an entry cannot be repaired, and names the rollback path", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = rootOwnedFortress();
      const originalOpen = fake.ops.open.bind(fake.ops);
      fake.ops.open = async (path: string, flags: number) => {
        if (path.endsWith("/state")) throw new Error("EPERM: nope");
        return originalOpen(path, flags);
      };
      const ctx = baseCtx(fake, manifestDir);
      const code = await runRepairCustody([], ctx);
      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(ctx.err.text()).toContain("--rollback");
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("parses its own args and rejects unknown ones", async () => {
    expect(parseRepairCustodyArgs(["--fortress", "/f"])).toEqual({ fortress: "/f" });
    expect(parseRepairCustodyArgs(["--fortress=/scratch"])).toEqual({
      fortress: "/scratch",
    });
    expect(parseRepairCustodyArgs(["--fortress"]).error).toBe(
      "--fortress requires a value",
    );
    expect(parseRepairCustodyArgs(["--rollback", "/m.json"])).toEqual({ rollback: "/m.json" });
    expect(parseRepairCustodyArgs(["--bogus"]).unknown).toBe("--bogus");
    const fake = rootOwnedFortress();
    const ctx = baseCtx(fake, "/unused");
    expect(await runRepairCustody(["--bogus"], ctx)).toBe(REPAIR_CUSTODY_EXIT_REFUSED);
  });

  it("refuses a trailing fortress flag before repairing the ambient fortress", async () => {
    const fake = rootOwnedFortress();
    const ctx = baseCtx(fake, "/unused");
    const code = await runRepairCustody(["--fortress"], ctx);

    expect(code).toBe(REPAIR_CUSTODY_EXIT_REFUSED);
    expect(ctx.err.text()).toContain("--fortress requires a value");
    expect(fake.nodes.get("/Users/mini2/.sanctuary")!.uid).toBe(0);
  });

  it("REFUSES a rollback manifest from outside the root-owned manifest directory (gate BLOCKER-2)", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    const attackerDir = await mkdtemp(join(tmpdir(), "attacker-"));
    try {
      const attackerManifest = join(attackerDir, "evil.json");
      await writeFile(
        attackerManifest,
        JSON.stringify({
          version: 1,
          kind: CUSTODY_REPAIR_MANIFEST_KIND,
          generated_at: "2026-07-31T00:00:00.000Z",
          fortress_path: "/Users/mini2/.sanctuary",
          operator: { uid: 501, gid: 20 },
          entries: [
            { path: "payload", type: "file", uid: 0, gid: 0, mode: 0o4755, dev: 1, ino: 9 },
          ],
          vanished: [],
        }),
      );
      const fake = rootOwnedFortress();
      const ctx = baseCtx(fake, manifestDir);
      expect(await runRepairCustody(["--rollback", attackerManifest], ctx)).toBe(
        REPAIR_CUSTODY_EXIT_REFUSED,
      );
      expect(ctx.err.text()).toContain("not inside the root-owned manifest directory");
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
      await rm(attackerDir, { recursive: true, force: true });
    }
  });

  it("REFUSES a non-root-owned or world-writable manifest, and one carrying setuid bits", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const manifestPath = join(manifestDir, "custody-x.json");
      const cleanManifest = {
        version: 1,
        kind: CUSTODY_REPAIR_MANIFEST_KIND,
        generated_at: "2026-07-31T00:00:00.000Z",
        fortress_path: "/Users/mini2/.sanctuary",
        operator: { uid: 501, gid: 20 },
        entries: [
          { path: ".", type: "dir", uid: 0, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        ],
        vanished: [],
      };
      await writeFile(manifestPath, JSON.stringify(cleanManifest));

      // (a) manifest not owned by root.
      const fake = rootOwnedFortress();
      const notRoot = baseCtx(fake, manifestDir, {
        statManifest: async () => ({
          isFile: () => true,
          isSymbolicLink: () => false,
          uid: 501,
          mode: 0o100600,
        }),
      });
      expect(await runRepairCustody(["--rollback", manifestPath], notRoot)).toBe(
        REPAIR_CUSTODY_EXIT_REFUSED,
      );
      expect(notRoot.err.text()).toContain("not root");

      // (b) group/world-writable manifest.
      const writable = baseCtx(fake, manifestDir, {
        statManifest: async () => ({
          isFile: () => true,
          isSymbolicLink: () => false,
          uid: 0,
          mode: 0o100666,
        }),
      });
      expect(await runRepairCustody(["--rollback", manifestPath], writable)).toBe(
        REPAIR_CUSTODY_EXIT_REFUSED,
      );
      expect(writable.err.text()).toContain("world-writable");

      // (c) a root-owned manifest that records setuid bits is still refused.
      await writeFile(
        manifestPath,
        JSON.stringify({
          ...cleanManifest,
          entries: [
            ...cleanManifest.entries,
            { path: "bin", type: "file", uid: 0, gid: 0, mode: 0o4755, dev: 1, ino: 2 },
          ],
        }),
      );
      const setuid = baseCtx(fake, manifestDir);
      expect(await runRepairCustody(["--rollback", manifestPath], setuid)).toBe(
        REPAIR_CUSTODY_EXIT_REFUSED,
      );
      expect(setuid.err.text()).toContain("setuid/setgid/sticky");
      // Nothing was touched on any of the three refusals.
      expect(fake.nodes.get("/Users/mini2/.sanctuary")!.uid).toBe(0);
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("exits FAILED (not success) when every planned repair was skipped by an identity change (gate LOW)", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = rootOwnedFortress();
      const ctx = baseCtx(fake, manifestDir);
      // Every planned entry changes inode between observe and apply.
      const originalOpen = fake.ops.open.bind(fake.ops);
      let planned = false;
      fake.ops.open = async (path: string, flags: number) => {
        const handle = await originalOpen(path, flags);
        if (path === "/Users/mini2/.sanctuary" && planned) {
          return { ...handle, stat: async () => ({ ...(await handle.stat()), ino: 9999 }) };
        }
        planned = true;
        return handle;
      };
      const code = await runRepairCustody([], ctx);
      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(ctx.err.text()).toContain("Repair incomplete");
      expect(ctx.err.text()).toContain("changed identity");
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("reports and leaves a regular entry with more than one name untouched", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = makeFakeOps(
        {
          "/Users/mini2/.sanctuary": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
          "/Users/mini2/.sanctuary/multi.enc": {
            type: "file",
            uid: 0,
            gid: 20,
            mode: 0o640,
            ino: 2,
            nlink: 2,
          },
        },
        { "/Users/mini2/.sanctuary": ["multi.enc"] },
      );
      const ctx = baseCtx(fake, manifestDir);

      const code = await runRepairCustody([], ctx);

      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/multi.enc")!.uid).toBe(0);
      expect(fake.nodes.get("/Users/mini2/.sanctuary/multi.enc")!.mode).toBe(0o640);
      expect(ctx.out.text()).toContain(
        "fortress entry multi.enc has more than one name and was left untouched",
      );
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("exits failed when an operator-owned unsupported entry is present", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = makeFakeOps(
        {
          "/Users/mini2/.sanctuary": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
          "/Users/mini2/.sanctuary/node": {
            type: "other",
            uid: 501,
            gid: 20,
            mode: 0o600,
            ino: 2,
          },
        },
        { "/Users/mini2/.sanctuary": ["node"] },
      );
      const ctx = baseCtx(fake, manifestDir);

      const code = await runRepairCustody([], ctx);

      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(ctx.out.text()).toContain("unsupported filesystem type");
      expect(ctx.out.text()).toContain("Inspect it with sudo");
      expect(ctx.err.text()).toContain("Repair incomplete");
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("hands back audit state created during a skipped forward run", async () => {
    const manifestDir = await mkdtemp(join(tmpdir(), "repair-manifests-"));
    try {
      const fake = makeFakeOps(
        {
          "/Users/mini2/.sanctuary": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
          "/Users/mini2/.sanctuary/state": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 2 },
          "/Users/mini2/.sanctuary/state/multi.enc": {
            type: "file",
            uid: 0,
            gid: 20,
            mode: 0o600,
            ino: 3,
            nlink: 2,
          },
        },
        {
          "/Users/mini2/.sanctuary": ["state"],
          "/Users/mini2/.sanctuary/state": ["multi.enc"],
        },
      );
      const ctx = baseCtx(fake, manifestDir);
      ctx.appendAudit = async (operation, details) => {
        ctx.auditOps.push({ operation, details });
        fake.nodes.set("/Users/mini2/.sanctuary/state/audit.json", {
          type: "file",
          uid: 0,
          gid: 20,
          mode: 0o600,
          ino: 4,
          nlink: 1,
        });
      };
      const originalReaddir = fake.ops.readdir.bind(fake.ops);
      fake.ops.readdir = async (path) => {
        const names = await originalReaddir(path);
        if (path === "/Users/mini2/.sanctuary/state" && fake.nodes.has(`${path}/audit.json`)) {
          return [...new Set([...names, "audit.json"])];
        }
        return names;
      };

      const code = await runRepairCustody([], ctx);

      expect(code).toBe(REPAIR_CUSTODY_EXIT_FAILED);
      expect(ctx.auditOps[0]?.details).toMatchObject({ skipped_multiple_names: 1 });
      expect(fake.nodes.get("/Users/mini2/.sanctuary/state/audit.json")!.uid).toBe(501);
    } finally {
      await rm(manifestDir, { recursive: true, force: true });
    }
  });

  it("requires --fortress when the operator home cannot be resolved", async () => {
    const fake = rootOwnedFortress();
    const ctx = baseCtx(fake, "/unused", {
      lookupOperatorHome: async () => undefined,
    });
    const code = await runRepairCustody([], ctx);
    expect(code).toBe(REPAIR_CUSTODY_EXIT_REFUSED);
    expect(ctx.err.text()).toContain("--fortress");
  });
});
