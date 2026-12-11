import { describe, expect, it } from "vitest";
import { mkdir, mkdtemp, readFile, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { constants as fsConstants, type Stats } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  applyCustodyRollback,
  applyFortressCustodyRepairs,
  CUSTODY_REPAIR_MANIFEST_KIND,
  FortressCustodyBaseError,
  isSafeManifestRelPath,
  manifestCarriesPrivilegeBits,
  normalizeFortressCustody,
  parseCustodyRepairManifest,
  planFortressCustodyRepairs,
  realFortressCustodyFsOps,
  resolveSudoIdentityDecision,
  verifyFortressCustodyBase,
  walkFortressCustody,
  writeCustodyRepairManifest,
  type CustodyRepairManifest,
  type FortressCustodyEntry,
  type FortressCustodyFsOps,
} from "../../../src/castle-wall/provision/fortress-custody.js";

// ── Fake filesystem for uid-sensitive branches (tests cannot mint root-owned
//    files without root, so ownership states are simulated through the seam). ──

interface FakeNode {
  type: "dir" | "file" | "socket" | "symlink" | "other";
  uid: number;
  gid: number;
  mode: number;
  ino: number;
  nlink?: number;
}

function fakeStats(node: FakeNode): Stats {
  return {
    isDirectory: () => node.type === "dir",
    isFile: () => node.type === "file",
    isSocket: () => node.type === "socket",
    isSymbolicLink: () => node.type === "symlink",
    uid: node.uid,
    gid: node.gid,
    mode: node.mode | (node.type === "dir" ? 0o040000 : 0),
    dev: 1,
    ino: node.ino,
    nlink: node.nlink ?? 1,
  } as unknown as Stats;
}

interface FakeFs {
  ops: FortressCustodyFsOps;
  nodes: Map<string, FakeNode>;
  children: Map<string, string[]>;
  lchowns: { path: string; uid: number; gid: number }[];
  chmods: { path: string; mode: number }[];
  fchowns: { path: string; uid: number; gid: number }[];
  fchmods: { path: string; mode: number }[];
}

function enoent(): NodeJS.ErrnoException {
  const err = new Error("ENOENT") as NodeJS.ErrnoException;
  err.code = "ENOENT";
  return err;
}

function makeFakeFs(
  nodes: Record<string, FakeNode>,
  children: Record<string, string[]>,
): FakeFs {
  const nodeMap = new Map(Object.entries(nodes));
  const childMap = new Map(Object.entries(children));
  const fake: FakeFs = {
    nodes: nodeMap,
    children: childMap,
    lchowns: [],
    chmods: [],
    fchowns: [],
    fchmods: [],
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
        fake.lchowns.push({ path, uid, gid });
        node.uid = uid;
        node.gid = gid;
      },
      chmod: async (path, mode) => {
        const node = nodeMap.get(path);
        if (node === undefined) throw enoent();
        fake.chmods.push({ path, mode });
        node.mode = mode;
      },
      // The fake HONORS O_NOFOLLOW / O_DIRECTORY: a mock that opened a
      // symlinked ancestor happily could not represent the very condition
      // the ancestor guard exists to catch.
      open: async (path, flags) => {
        const node = nodeMap.get(path);
        if (node === undefined) throw enoent();
        const noFollow =
          typeof fsConstants.O_NOFOLLOW === "number" &&
          (flags & fsConstants.O_NOFOLLOW) !== 0;
        const dirOnly =
          typeof fsConstants.O_DIRECTORY === "number" &&
          (flags & fsConstants.O_DIRECTORY) !== 0;
        if (noFollow && node.type === "symlink") {
          const err = new Error("ELOOP: symbolic link") as NodeJS.ErrnoException;
          err.code = "ELOOP";
          throw err;
        }
        if (dirOnly && node.type !== "dir") {
          const err = new Error("ENOTDIR: not a directory") as NodeJS.ErrnoException;
          err.code = "ENOTDIR";
          throw err;
        }
        return {
          path,
          stat: async () => fakeStats(node),
          chown: async (uid: number, gid: number) => {
            fake.fchowns.push({ path, uid, gid });
            node.uid = uid;
            node.gid = gid;
          },
          chmod: async (mode: number) => {
            fake.fchmods.push({ path, mode });
            node.mode = mode;
          },
          close: async () => undefined,
        };
      },
    },
  };
  return fake;
}

function withOpenStatNlink(fake: FakeFs, path: string, nlink: number): void {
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

/** The Mini2 shape: root-owned fortress, root-owned socket + key file, one operator file, one foreign file. */
function mini2Fixture(): FakeFs {
  return makeFakeFs(
    {
      "/f": { type: "dir", uid: 0, gid: 20, mode: 0o700, ino: 1 },
      "/f/castle.sock": { type: "socket", uid: 0, gid: 20, mode: 0o600, ino: 2 },
      "/f/castle-pinned-pubkey.bin": { type: "file", uid: 0, gid: 20, mode: 0o644, ino: 3 },
      "/f/state": { type: "dir", uid: 0, gid: 20, mode: 0o700, ino: 4 },
      "/f/state/mine.enc": { type: "file", uid: 501, gid: 20, mode: 0o600, ino: 5 },
      "/f/state/foreign.enc": { type: "file", uid: 502, gid: 20, mode: 0o600, ino: 6 },
    },
    {
      "/f": ["castle.sock", "castle-pinned-pubkey.bin", "state"],
      "/f/state": ["mine.enc", "foreign.enc"],
    },
  );
}

const OPERATOR = { uid: 501, gid: 20 };

describe("fortress-custody: base verify", () => {
  it("requires an operator-owned 0700 non-root fortress root", async () => {
    const ok = makeFakeFs(
      { "/f": { type: "dir", uid: OPERATOR.uid, gid: OPERATOR.gid, mode: 0o700, ino: 1 } },
      { "/f": [] },
    );
    await expect(
      verifyFortressCustodyBase({ fortressPath: "/f", operatorUid: OPERATOR.uid, ops: ok.ops }),
    ).resolves.toBeUndefined();

    for (const [node, reason] of [
      [{ type: "dir" as const, uid: 0, gid: 0, mode: 0o700, ino: 2 }, "root_owned"],
      [{ type: "dir" as const, uid: OPERATOR.uid, gid: OPERATOR.gid, mode: 0o755, ino: 3 }, "mode_mismatch"],
    ] as const) {
      const fake = makeFakeFs({ "/f": node }, { "/f": [] });
      await expect(
        verifyFortressCustodyBase({ fortressPath: "/f", operatorUid: OPERATOR.uid, ops: fake.ops }),
      ).rejects.toSatisfy((err: unknown) => {
        expect(err).toBeInstanceOf(FortressCustodyBaseError);
        expect((err as Error).message).toBe("fortress_custody_invalid");
        expect((err as FortressCustodyBaseError).reason).toBe(reason);
        return true;
      });
    }
  });
});

describe("fortress-custody: walk", () => {
  it("walks a real temp tree, records relative paths + modes, and never descends through symlinks", async () => {
    const outside = await mkdtemp(join(tmpdir(), "custody-outside-"));
    const root = await mkdtemp(join(tmpdir(), "custody-walk-"));
    try {
      await writeFile(join(outside, "secret.txt"), "outside", { mode: 0o600 });
      await mkdir(join(root, "sub"), { mode: 0o700 });
      await writeFile(join(root, "sub", "a.enc"), "a", { mode: 0o600 });
      await symlink(outside, join(root, "escape"));

      const walk = await walkFortressCustody(root);
      const paths = walk.entries.map((entry) => entry.path);
      expect(paths).toContain(".");
      expect(paths).toContain("sub");
      expect(paths).toContain("sub/a.enc");
      expect(paths).toContain("escape");
      // The symlinked dir is recorded as a SYMLINK and never entered: nothing
      // outside the fortress appears in the walk.
      expect(walk.entries.find((entry) => entry.path === "escape")?.type).toBe("symlink");
      expect(paths.some((path) => path.includes("secret.txt"))).toBe(false);
      expect(walk.vanished).toEqual([]);
    } finally {
      await rm(root, { recursive: true, force: true });
      await rm(outside, { recursive: true, force: true });
    }
  });

  it("treats a mid-walk vanished entry as a note, not a failure", async () => {
    const fake = mini2Fixture();
    // Listed but gone by lstat time (live root daemon deleting a lock file).
    fake.children.get("/f")!.push("transient.lock");
    const walk = await walkFortressCustody("/f", fake.ops);
    expect(walk.vanished).toEqual(["transient.lock"]);
    expect(walk.entries).toHaveLength(6);
  });

  it("refuses a symlinked fortress root", async () => {
    const fake = makeFakeFs(
      { "/f": { type: "symlink", uid: 501, gid: 20, mode: 0o755, ino: 1 } },
      {},
    );
    await expect(walkFortressCustody("/f", fake.ops)).rejects.toThrow(
      /not a plain directory/,
    );
  });
});

describe("fortress-custody: plan", () => {
  it("plans chown for root-owned entries only, skips foreign uids, leaves operator entries alone", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const actionPaths = plan.actions.map((action) => action.entry.path).sort();
    expect(actionPaths).toEqual([".", "castle-pinned-pubkey.bin", "castle.sock", "state"]);
    for (const action of plan.actions) {
      expect(action.chownTo).toEqual(OPERATOR);
    }
    expect(plan.skips).toEqual([
      { path: "state/foreign.enc", uid: 502, gid: 20, reason: "foreign_owner" },
    ]);
  });

  it("restores the fortress-dir 0700 but only REPORTS a deviant castle.sock mode (gate round 3)", () => {
    const entries: FortressCustodyEntry[] = [
      { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o755, dev: 1, ino: 1 },
      { path: "castle.sock", type: "socket", uid: 501, gid: 20, mode: 0o666, dev: 1, ino: 2 },
      { path: "ok.enc", type: "file", uid: 501, gid: 20, mode: 0o644, dev: 1, ino: 3 },
    ];
    const plan = planFortressCustodyRepairs(entries, OPERATOR);
    // The fortress dir is openable, so its mode is restored through an fd.
    expect(plan.actions).toHaveLength(1);
    expect(plan.actions.find((a) => a.entry.path === ".")?.chmodTo).toBe(0o700);
    // A socket cannot be opened, so restoring its mode could only be a
    // PATHNAME chmod -- a root chmod primitive under a final-component
    // symlink swap. It is reported instead, never repaired.
    expect(plan.actions.some((a) => a.entry.path === "castle.sock")).toBe(false);
    expect(plan.socketModeDeviations).toEqual([{ path: "castle.sock", mode: 0o666 }]);
    // A non-canonical mode on an ordinary operator-owned file is NOT touched.
    expect(plan.actions.some((a) => a.entry.path === "ok.enc")).toBe(false);
  });

  it("completed descriptor repairs are idempotent and a socket remains unrepaired", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    await applyFortressCustodyRepairs("/f", plan, fake.ops);

    const secondWalk = await walkFortressCustody("/f", fake.ops);
    const secondPlan = planFortressCustodyRepairs(secondWalk.entries, OPERATOR);
    expect(secondPlan.actions.map(action => action.entry.path)).toEqual(["castle.sock"]);
    // The foreign-uid skip persists across runs (still reported, still untouched).
    expect(secondPlan.skips).toHaveLength(1);
  });
});

describe("fortress-custody: apply", () => {
  it("chowns root-owned entries to the operator and leaves the foreign file untouched", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.repaired.sort()).toEqual([
      ".",
      "castle-pinned-pubkey.bin",
      "state",
    ]);
    expect(applied.failed).toEqual([]);
    expect(fake.nodes.get("/f")!.uid).toBe(501);
    expect(fake.nodes.get("/f/castle.sock")!.uid).toBe(0);
    expect(fake.nodes.get("/f/state")!.uid).toBe(501);
    expect(fake.nodes.get("/f/state/foreign.enc")!.uid).toBe(502);
    // Socket custody requires service replacement.
    expect(fake.lchowns).toEqual([]);
    // Dirs/files went through the fd-pinned path.
    expect(fake.fchowns.some((c) => c.path === "/f/state")).toBe(true);
  });

  it("skips an entry whose identity changed between observe and apply (dev/ino pin)", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    // Swap the pinned-key file for a different inode (e.g. rewritten by the daemon).
    fake.nodes.get("/f/castle-pinned-pubkey.bin")!.ino = 999;
    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(applied.identityChanged).toEqual(["castle-pinned-pubkey.bin"]);
    expect(fake.nodes.get("/f/castle-pinned-pubkey.bin")!.uid).toBe(0);
  });

  it("treats an entry vanished before apply as a note, not a failure", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    fake.nodes.delete("/f/castle-pinned-pubkey.bin");
    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(applied.vanished).toEqual(["castle-pinned-pubkey.bin"]);
    expect(applied.failed).toEqual([]);
    expect(applied.repaired).toContain(".");
  });

  it("records a typed skip and leaves a regular entry with more than one name untouched", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/multi.enc": { type: "file", uid: 0, gid: 20, mode: 0o640, ino: 2, nlink: 2 },
      },
      { "/f": ["multi.enc"] },
    );
    const lines: string[] = [];

    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: OPERATOR,
      log: (line) => lines.push(line),
      ops: fake.ops,
    });

    expect(outcome.status).toBe("failed");
    expect(outcome.skips).toEqual([
      { path: "multi.enc", uid: 0, gid: 20, reason: "multiple_names" },
    ]);
    expect(fake.nodes.get("/f/multi.enc")!.uid).toBe(0);
    expect(fake.nodes.get("/f/multi.enc")!.mode).toBe(0o640);
    expect(fake.fchowns.some((call) => call.path === "/f/multi.enc")).toBe(false);
    expect(fake.fchmods.some((call) => call.path === "/f/multi.enc")).toBe(false);
    expect(lines.join("\n")).toContain(
      "fortress entry multi.enc has more than one name and was left untouched",
    );
  });

  it("refuses when an opened file gains another name after the observe walk", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/late.enc": { type: "file", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["late.enc"] },
    );
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    fake.nodes.get("/f/late.enc")!.nlink = 2;

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(applied.skipped).toEqual([
      { path: "late.enc", uid: 0, gid: 20, reason: "multiple_names" },
    ]);
    expect(fake.nodes.get("/f/late.enc")!.uid).toBe(0);
    expect(fake.fchowns.some((call) => call.path === "/f/late.enc")).toBe(false);
  });

  it("uses the opened descriptor link count for a regular entry skip", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/fd-owned.enc": { type: "file", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["fd-owned.enc"] },
    );
    withOpenStatNlink(fake, "/f/fd-owned.enc", 2);
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.skipped).toEqual([
      { path: "fd-owned.enc", uid: 0, gid: 20, reason: "multiple_names" },
    ]);
    expect(fake.nodes.get("/f/fd-owned.enc")!.uid).toBe(0);
    expect(fake.fchowns.some((call) => call.path === "/f/fd-owned.enc")).toBe(false);
  });

  it("does not use the path link count when the opened descriptor has one name", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/path-owned.enc": { type: "file", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 2 },
      },
      { "/f": ["path-owned.enc"] },
    );
    withOpenStatNlink(fake, "/f/path-owned.enc", 1);
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.skipped).toEqual([]);
    expect(applied.repaired).toContain("path-owned.enc");
    expect(fake.nodes.get("/f/path-owned.enc")!.uid).toBe(501);
  });

  it("socket custody stays unchanged: leaves a socket entry with more than one name untouched", async () => {
    const name = "sock";
    const path = `/f/${name}`;
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        [path]: { type: "socket", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 2 },
      },
      { "/f": [name] },
    );
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.repaired).toEqual([]);
    expect(applied.skipped).toEqual([{ path: name, uid: 0, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get(path)!.uid).toBe(0);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("refuses an unsupported entry type even when it has one name", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/node": { type: "other", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["node"] },
    );
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    expect(plan.skips).toEqual([
      { path: "node", uid: 0, gid: 20, reason: "unsupported_type" },
    ]);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.skipped).toEqual([]);
    expect(fake.nodes.get("/f/node")!.uid).toBe(0);
    expect(fake.lchowns.some((call) => call.path === "/f/node")).toBe(false);
  });

  it("socket custody stays unchanged: uses the final socket link count immediately before custody inspection", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let socketStats = 0;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    fake.ops.lstat = async (path) => {
      const stats = await originalLstat(path);
      if (path === "/f/sock") {
        socketStats += 1;
        if (socketStats > 2) {
          return { ...stats, nlink: 2 } as Stats;
        }
      }
      return stats;
    };
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.repaired).toEqual([]);
    expect(applied.skipped).toEqual([{ path: "sock", uid: 0, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(0);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: reports a socket link-count change observed after custody inspection without a pathname change", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let socketStats = 0;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    fake.ops.lstat = async (path) => {
      const stats = await originalLstat(path);
      if (path === "/f/sock") {
        socketStats += 1;
        if (socketStats > 3) {
          return { ...stats, nlink: 2 } as Stats;
        }
      }
      return stats;
    };
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.repaired).toEqual([]);
    expect(applied.skipped).toEqual([{ path: "sock", uid: 0, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(0);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: reports a socket that vanishes after custody inspection without a pathname change", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let afterRepair = false;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    const originalLchown = fake.ops.lchown.bind(fake.ops);
    fake.ops.lchown = async (path, uid, gid) => {
      await originalLchown(path, uid, gid);
      if (path === "/f/sock") afterRepair = true;
    };
    fake.ops.lstat = async (path) => {
      if (path === "/f/sock" && afterRepair) throw enoent();
      return originalLstat(path);
    };
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.repaired).toEqual([]);
    expect(applied.skipped).toEqual([{ path: "sock", uid: 0, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(0);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: reports a socket post-check error after custody inspection as root-inspection work", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let afterRepair = false;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    const originalLchown = fake.ops.lchown.bind(fake.ops);
    fake.ops.lchown = async (path, uid, gid) => {
      await originalLchown(path, uid, gid);
      if (path === "/f/sock") afterRepair = true;
    };
    fake.ops.lstat = async (path) => {
      if (path === "/f/sock" && afterRepair) {
        const err = new Error("post-check unavailable") as NodeJS.ErrnoException;
        err.code = "EIO";
        throw err;
      }
      return originalLstat(path);
    };
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.repaired).toEqual([]);
    expect(applied.skipped).toEqual([{ path: "sock", uid: 0, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(0);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: re-checks socket identity immediately before custody inspection", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let socketStats = 0;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    fake.ops.lstat = async (path) => {
      const stats = await originalLstat(path);
      if (path === "/f/sock") {
        socketStats += 1;
        if (socketStats > 2) {
          return { ...stats, ino: 99 } as Stats;
        }
      }
      return stats;
    };
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.repaired).toEqual([]);
    expect(applied.skipped).toEqual([{ path: "sock", uid: 0, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(0);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("still repairs a root-owned file with one name", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/single.enc": { type: "file", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["single.enc"] },
    );
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);

    expect(applied.repaired).toContain("single.enc");
    expect(fake.nodes.get("/f/single.enc")!.uid).toBe(501);
    expect(fake.fchowns.some((call) => call.path === "/f/single.enc")).toBe(true);
  });
});

describe("fortress-custody: ancestor containment (2026-07-31 gate BLOCKER-1)", () => {
  /** A nested tree so `state/` is a real ANCESTOR of the repaired entry. */
  function nestedFixture(): FakeFs {
    return makeFakeFs(
      {
        "/f": { type: "dir", uid: 0, gid: 20, mode: 0o700, ino: 1 },
        "/f/state": { type: "dir", uid: 0, gid: 20, mode: 0o700, ino: 2 },
        "/f/state/a.enc": { type: "file", uid: 0, gid: 20, mode: 0o600, ino: 3 },
      },
      { "/f": ["state"], "/f/state": ["a.enc"] },
    );
  }

  it("REFUSES to chown when an ancestor became a symlink between observe and apply", async () => {
    const fake = nestedFixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);

    // The observed ancestor must still be the same directory immediately before
    // the metadata change; final-component O_NOFOLLOW is not an ancestor proof.
    fake.nodes.set("/f/state", { type: "symlink", uid: 502, gid: 20, mode: 0o777, ino: 99 });

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(applied.identityChanged).toContain("state/a.enc (ancestor changed)");
    expect(applied.repaired).not.toContain("state/a.enc");
    // Nothing under the swapped ancestor was touched.
    expect(fake.fchowns.some((c) => c.path === "/f/state/a.enc")).toBe(false);
    expect(fake.nodes.get("/f/state/a.enc")!.uid).toBe(0);
  });

  it("REFUSES when an ancestor is replaced by a DIFFERENT directory (inode swap)", async () => {
    const fake = nestedFixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    // Same path, same type, different inode: a rename-over attack.
    fake.nodes.get("/f/state")!.ino = 4242;

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(applied.identityChanged).toContain("state/a.enc (ancestor changed)");
    expect(fake.nodes.get("/f/state/a.enc")!.uid).toBe(0);
  });

  it("REFUSES when the fortress ROOT itself is swapped under us", async () => {
    const fake = nestedFixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    fake.nodes.get("/f")!.ino = 777;

    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(applied.repaired).toEqual([]);
    expect(applied.identityChanged.length).toBeGreaterThan(0);
    expect(fake.fchowns).toEqual([]);
  });

  it("still repairs the whole nested tree when nothing is tampered with", async () => {
    const fake = nestedFixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(applied.repaired.sort()).toEqual([".", "state", "state/a.enc"]);
    expect(applied.identityChanged).toEqual([]);
    expect(fake.nodes.get("/f/state/a.enc")!.uid).toBe(501);
  });

  it("REFUSES when the path resolves to a different inode than the descriptor (two-sided check)", async () => {
    const fake = nestedFixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    // The descriptor sees the observed inode, but a fresh path resolution
    // sees something else: the close-out check must refuse.
    const realLstat = fake.ops.lstat.bind(fake.ops);
    let seen = 0;
    fake.ops.lstat = async (path: string) => {
      if (path === "/f/state/a.enc") {
        seen += 1;
        if (seen > 0) {
          return {
            ...(await realLstat(path)),
            isDirectory: () => false,
            isFile: () => true,
            isSocket: () => false,
            isSymbolicLink: () => false,
            dev: 1,
            ino: 31337,
          } as unknown as Stats;
        }
      }
      return realLstat(path);
    };
    const applied = await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(applied.identityChanged).toContain("state/a.enc");
    expect(fake.nodes.get("/f/state/a.enc")!.uid).toBe(0);
  });
});

describe("fortress-custody: manifest", () => {
  function manifestFixture(entries: FortressCustodyEntry[]): CustodyRepairManifest {
    return {
      version: 1,
      kind: CUSTODY_REPAIR_MANIFEST_KIND,
      generated_at: "2026-07-30T22:15:00.000Z",
      fortress_path: "/f",
      operator: OPERATOR,
      entries,
      vanished: [],
    };
  }

  it("writes a NEW manifest file per run and never clobbers an existing one", async () => {
    const dir = await mkdtemp(join(tmpdir(), "custody-manifest-"));
    try {
      const manifest = manifestFixture([
        { path: ".", type: "dir", uid: 0, gid: 20, mode: 0o700, dev: 1, ino: 1 },
      ]);
      const first = await writeCustodyRepairManifest(manifest, dir);
      const second = await writeCustodyRepairManifest(manifest, dir);
      expect(second).not.toBe(first);
      const files = await readdir(dir);
      expect(files).toHaveLength(2);
      // Both survive side by side; the first is byte-identical to what was written.
      const parsed = parseCustodyRepairManifest(await readFile(first, "utf8"));
      expect(parsed?.entries[0]?.uid).toBe(0);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("round-trips through parse and validates shape", () => {
    const manifest = manifestFixture([
      { path: "state/a.enc", type: "file", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
    ]);
    expect(parseCustodyRepairManifest(JSON.stringify(manifest))).not.toBeNull();
    expect(parseCustodyRepairManifest("not json")).toBeNull();
    expect(
      parseCustodyRepairManifest(JSON.stringify({ ...manifest, kind: "other" })),
    ).toBeNull();
    // Path traversal in a manifest is rejected outright.
    expect(
      parseCustodyRepairManifest(
        JSON.stringify(
          manifestFixture([
            { path: "../escape", type: "file", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 3 },
          ]),
        ),
      ),
    ).toBeNull();
  });

  it("rejects unsafe relative paths", () => {
    expect(isSafeManifestRelPath(".")).toBe(true);
    expect(isSafeManifestRelPath("state/a.enc")).toBe(true);
    expect(isSafeManifestRelPath("../x")).toBe(false);
    expect(isSafeManifestRelPath("a/../x")).toBe(false);
    expect(isSafeManifestRelPath("/abs")).toBe(false);
    expect(isSafeManifestRelPath("")).toBe(false);
    expect(isSafeManifestRelPath("a//b")).toBe(false);
  });
});

describe("fortress-custody: rollback", () => {
  it("replays recorded ownership and modes exactly (repair round-trip)", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const manifest: CustodyRepairManifest = {
      version: 1,
      kind: CUSTODY_REPAIR_MANIFEST_KIND,
      generated_at: "2026-07-30T22:15:00.000Z",
      fortress_path: "/f",
      operator: OPERATOR,
      entries: walk.entries,
      vanished: walk.vanished,
    };
    const plan = planFortressCustodyRepairs(walk.entries, OPERATOR);
    await applyFortressCustodyRepairs("/f", plan, fake.ops);
    expect(fake.nodes.get("/f")!.uid).toBe(501);

    const rollback = await applyCustodyRollback("/f", manifest, fake.ops);
    expect(rollback.failed).toEqual([]);
    // Every repaired entry went back to the recorded (root) ownership.
    expect(fake.nodes.get("/f")!.uid).toBe(0);
    expect(fake.nodes.get("/f/castle.sock")!.uid).toBe(0);
    expect(fake.nodes.get("/f/state")!.uid).toBe(0);
    // The untouched entries were not touched by rollback either.
    expect(rollback.repaired.sort()).toEqual([
      ".",
      "castle-pinned-pubkey.bin",
      "state",
    ]);
  });

  it("is a no-op when on-disk state already matches the manifest", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const manifest: CustodyRepairManifest = {
      version: 1,
      kind: CUSTODY_REPAIR_MANIFEST_KIND,
      generated_at: "2026-07-30T22:15:00.000Z",
      fortress_path: "/f",
      operator: OPERATOR,
      entries: walk.entries,
      vanished: [],
    };
    const rollback = await applyCustodyRollback("/f", manifest, fake.ops);
    expect(rollback.repaired).toEqual([]);
    expect(fake.lchowns).toEqual([]);
    expect(fake.chmods).toEqual([]);
  });

  it("replays metadata onto a same-type occupant whose inode changed by tmp rename", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const manifest: CustodyRepairManifest = {
      version: 1,
      kind: CUSTODY_REPAIR_MANIFEST_KIND,
      generated_at: "2026-07-30T22:15:00.000Z",
      fortress_path: "/f",
      operator: OPERATOR,
      entries: walk.entries,
      vanished: [],
    };
    const node = fake.nodes.get("/f/castle-pinned-pubkey.bin")!;
    node.uid = 501;
    node.mode = 0o600;
    node.ino = 31337;

    const rollback = await applyCustodyRollback("/f", manifest, fake.ops);

    expect(rollback.identityChanged).toEqual([]);
    expect(rollback.repaired).toContain("castle-pinned-pubkey.bin");
    expect(node.uid).toBe(0);
    expect(node.mode).toBe(0o644);
  });

  it("notes vanished entries and reports type changes instead of touching them", async () => {
    const fake = mini2Fixture();
    const walk = await walkFortressCustody("/f", fake.ops);
    const manifest: CustodyRepairManifest = {
      version: 1,
      kind: CUSTODY_REPAIR_MANIFEST_KIND,
      generated_at: "2026-07-30T22:15:00.000Z",
      fortress_path: "/f",
      operator: OPERATOR,
      entries: walk.entries,
      vanished: [],
    };
    fake.nodes.delete("/f/castle.sock");
    fake.nodes.get("/f/castle-pinned-pubkey.bin")!.type = "symlink";
    fake.nodes.get("/f/castle-pinned-pubkey.bin")!.uid = 501;
    const rollback = await applyCustodyRollback("/f", manifest, fake.ops);
    expect(rollback.vanished).toEqual(["castle.sock"]);
    expect(rollback.identityChanged).toEqual(["castle-pinned-pubkey.bin"]);
  });
});

describe("fortress-custody: rollback containment (2026-07-31 gate BLOCKER-2)", () => {
  function manifestOf(
    entries: FortressCustodyEntry[],
    fortressPath = "/f",
  ): CustodyRepairManifest {
    return {
      version: 1,
      kind: CUSTODY_REPAIR_MANIFEST_KIND,
      generated_at: "2026-07-31T00:00:00.000Z",
      fortress_path: fortressPath,
      operator: OPERATOR,
      entries,
      vanished: [],
    };
  }

  it("REFUSES when a symlinked parent cannot verify the rollback ancestor", async () => {
    // Rollback trusts only ancestor directories whose observed identity still
    // matches; a manifest entry under a changed parent is left untouched.
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/escape": { type: "symlink", uid: 501, gid: 20, mode: 0o777, ino: 2 },
        "/f/escape/payload": { type: "file", uid: 501, gid: 20, mode: 0o755, ino: 3 },
      },
      { "/f": ["escape"] },
    );
    const manifest = manifestOf([
      { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
      // The crafted entry claims the symlink is a plain directory.
      { path: "escape", type: "dir", uid: 501, gid: 20, mode: 0o755, dev: 1, ino: 2 },
      { path: "escape/payload", type: "file", uid: 0, gid: 0, mode: 0o4755, dev: 1, ino: 3 },
    ]);

    const result = await applyCustodyRollback("/f", manifest, fake.ops);

    expect(result.identityChanged).toContain("escape/payload (ancestor changed)");
    // The attacker's file was NEVER chowned to root and NEVER made setuid.
    expect(fake.nodes.get("/f/escape/payload")!.uid).toBe(501);
    expect(fake.nodes.get("/f/escape/payload")!.mode).toBe(0o755);
    expect(fake.lchowns.some((c) => c.path === "/f/escape/payload")).toBe(false);
    expect(fake.chmods.some((c) => c.path === "/f/escape/payload")).toBe(false);
  });

  it("detects setuid/setgid/sticky in a manifest so the CLI can refuse it wholesale", () => {
    expect(
      manifestCarriesPrivilegeBits(
        manifestOf([
          { path: "x", type: "file", uid: 0, gid: 0, mode: 0o4755, dev: 1, ino: 9 },
        ]),
      ),
    ).toBe(true);
    expect(
      manifestCarriesPrivilegeBits(
        manifestOf([
          { path: "x", type: "file", uid: 0, gid: 0, mode: 0o600, dev: 1, ino: 9 },
        ]),
      ),
    ).toBe(false);
  });

  it("masks applied modes to 0o777 so no rollback path can create a setuid file", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/bin": { type: "file", uid: 501, gid: 20, mode: 0o755, ino: 2 },
      },
      { "/f": ["bin"] },
    );
    await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "bin", type: "file", uid: 501, gid: 20, mode: 0o6755, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );
    expect(fake.nodes.get("/f/bin")!.mode).toBe(0o755);
    expect(fake.chmods.every((c) => (c.mode & 0o7000) === 0)).toBe(true);
  });

  it("applies file/dir rollback through an fd, never a pathname chmod (re-gate BLOCKER)", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/a.enc": { type: "file", uid: 501, gid: 20, mode: 0o644, ino: 2 },
      },
      { "/f": ["a.enc"] },
    );
    await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "a.enc", type: "file", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );
    // Ownership and mode were restored...
    expect(fake.nodes.get("/f/a.enc")!.uid).toBe(0);
    expect(fake.nodes.get("/f/a.enc")!.mode).toBe(0o600);
    // ...entirely through the DESCRIPTOR: a pathname chmod after an lstat is
    // the root chmod primitive the re-gate flagged, so there must be none.
    expect(fake.chmods).toEqual([]);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchmods.some((c) => c.path === "/f/a.enc")).toBe(true);
    expect(fake.fchowns.some((c) => c.path === "/f/a.enc")).toBe(true);
  });

  it("uses the opened descriptor link count for a regular rollback skip", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/restore.enc": { type: "file", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["restore.enc"] },
    );
    withOpenStatNlink(fake, "/f/restore.enc", 2);

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "restore.enc", type: "file", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.skipped).toEqual([
      { path: "restore.enc", uid: 501, gid: 20, reason: "multiple_names" },
    ]);
    expect(fake.nodes.get("/f/restore.enc")!.uid).toBe(501);
    expect(fake.fchowns.some((call) => call.path === "/f/restore.enc")).toBe(false);
  });

  it("does not use the path link count when rollback has a single-name descriptor", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/path-restore.enc": { type: "file", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 2 },
      },
      { "/f": ["path-restore.enc"] },
    );
    withOpenStatNlink(fake, "/f/path-restore.enc", 1);

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "path-restore.enc", type: "file", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.skipped).toEqual([]);
    expect(result.repaired).toContain("path-restore.enc");
    expect(fake.nodes.get("/f/path-restore.enc")!.uid).toBe(0);
  });

  it("socket custody stays unchanged: leaves a non-regular rollback entry with more than one name untouched", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 2 },
      },
      { "/f": ["sock"] },
    );

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "sock", type: "socket", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.repaired).toEqual([]);
    expect(result.skipped).toEqual([{ path: "sock", uid: 501, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(501);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: uses the final rollback socket link count immediately before custody inspection", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let socketStats = 0;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    fake.ops.lstat = async (path) => {
      const stats = await originalLstat(path);
      if (path === "/f/sock") {
        socketStats += 1;
        if (socketStats > 1) {
          return { ...stats, nlink: 2 } as Stats;
        }
      }
      return stats;
    };

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "sock", type: "socket", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.repaired).toEqual([]);
    expect(result.skipped).toEqual([{ path: "sock", uid: 501, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(501);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: reports a rollback socket link-count change observed after custody inspection without a pathname change", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let socketStats = 0;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    fake.ops.lstat = async (path) => {
      const stats = await originalLstat(path);
      if (path === "/f/sock") {
        socketStats += 1;
        if (socketStats > 2) {
          return { ...stats, nlink: 2 } as Stats;
        }
      }
      return stats;
    };

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "sock", type: "socket", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.repaired).toEqual([]);
    expect(result.skipped).toEqual([{ path: "sock", uid: 501, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(501);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: reports a rollback socket that vanishes after custody inspection without a pathname change", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let afterRepair = false;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    const originalLchown = fake.ops.lchown.bind(fake.ops);
    fake.ops.lchown = async (path, uid, gid) => {
      await originalLchown(path, uid, gid);
      if (path === "/f/sock") afterRepair = true;
    };
    fake.ops.lstat = async (path) => {
      if (path === "/f/sock" && afterRepair) throw enoent();
      return originalLstat(path);
    };

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "sock", type: "socket", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.repaired).toEqual([]);
    expect(result.skipped).toEqual([{ path: "sock", uid: 501, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(501);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: reports a rollback socket post-check error after custody inspection as root-inspection work", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let afterRepair = false;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    const originalLchown = fake.ops.lchown.bind(fake.ops);
    fake.ops.lchown = async (path, uid, gid) => {
      await originalLchown(path, uid, gid);
      if (path === "/f/sock") afterRepair = true;
    };
    fake.ops.lstat = async (path) => {
      if (path === "/f/sock" && afterRepair) {
        const err = new Error("post-check unavailable") as NodeJS.ErrnoException;
        err.code = "EIO";
        throw err;
      }
      return originalLstat(path);
    };

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "sock", type: "socket", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.repaired).toEqual([]);
    expect(result.skipped).toEqual([{ path: "sock", uid: 501, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(501);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("socket custody stays unchanged: re-checks rollback socket identity immediately before custody inspection", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let socketStats = 0;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    fake.ops.lstat = async (path) => {
      const stats = await originalLstat(path);
      if (path === "/f/sock") {
        socketStats += 1;
        if (socketStats > 1) {
          return { ...stats, ino: 99 } as Stats;
        }
      }
      return stats;
    };

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "sock", type: "socket", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.repaired).toEqual([]);
    expect(result.skipped).toEqual([{ path: "sock", uid: 501, gid: 20, reason: "unsupported_type" }]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(501);
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
  });

  it("refuses an unsupported rollback entry type even when it has one name", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/node": { type: "other", uid: 501, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["node"] },
    );

    const result = await applyCustodyRollback(
      "/f",
      manifestOf([
        { path: ".", type: "dir", uid: 501, gid: 20, mode: 0o700, dev: 1, ino: 1 },
        { path: "node", type: "other", uid: 0, gid: 20, mode: 0o600, dev: 1, ino: 2 },
      ]),
      fake.ops,
    );

    expect(result.skipped).toEqual([
      { path: "node", uid: 501, gid: 20, reason: "unsupported_type" },
    ]);
    expect(fake.nodes.get("/f/node")!.uid).toBe(501);
    expect(fake.lchowns.some((call) => call.path === "/f/node")).toBe(false);
  });

  it("REFUSES a symlinked fortress root (repair already did; rollback used to skip this)", async () => {
    const fake = makeFakeFs(
      { "/f": { type: "symlink", uid: 501, gid: 20, mode: 0o777, ino: 1 } },
      {},
    );
    await expect(
      applyCustodyRollback("/f", manifestOf([]), fake.ops),
    ).rejects.toThrow(/not a plain directory/);
  });
});

describe("fortress-custody: normalize chokepoint", () => {
  it("repairs openable entries and reports a remaining socket", async () => {
    const fake = mini2Fixture();
    const lines: string[] = [];
    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: OPERATOR,
      log: (line) => lines.push(line),
      ops: fake.ops,
    });
    expect(outcome.status).toBe("failed");
    expect(outcome.repaired).toHaveLength(3);
    expect(fake.nodes.get("/f")!.uid).toBe(501);
    expect(lines.join("\n")).not.toContain("Fortress custody normalized");
    expect(lines.join("\n")).toContain("state/foreign.enc");
  });

  it("fails when an operator-owned unsupported entry is present", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/node": { type: "other", uid: 501, gid: 20, mode: 0o600, ino: 2 },
      },
      { "/f": ["node"] },
    );
    const lines: string[] = [];

    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: OPERATOR,
      log: (line) => lines.push(line),
      ops: fake.ops,
    });

    expect(outcome.status).toBe("failed");
    expect(outcome.skips).toEqual([
      { path: "node", uid: 501, gid: 20, reason: "unsupported_type" },
    ]);
    expect(lines.join("\n")).toContain("Inspect it with sudo");
  });

  it("uses a sudo repair remedy without assuming the skip kind", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/ok.enc": { type: "file", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
        "/f/late.enc": { type: "file", uid: 0, gid: 20, mode: 0o640, ino: 3, nlink: 1 },
      },
      { "/f": ["ok.enc", "late.enc"] },
    );
    withOpenStatNlink(fake, "/f/late.enc", 2);
    const lines: string[] = [];

    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: OPERATOR,
      log: (line) => lines.push(line),
      ops: fake.ops,
    });

    expect(outcome.status).toBe("failed");
    expect(outcome.repaired).toContain("ok.enc");
    expect(outcome.skips).toEqual([
      { path: "late.enc", uid: 0, gid: 20, reason: "multiple_names" },
    ]);
    const text = lines.join("\n");
    expect(text).toContain("sudo sanctuary castle-wall repair-custody");
    expect(text).not.toContain("after removing the extra names");
  });

  it("reports repaired and untouched counts without a normalized success line on a failed outcome", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/ok.enc": { type: "file", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
        "/f/multi.enc": { type: "file", uid: 0, gid: 20, mode: 0o640, ino: 3, nlink: 2 },
      },
      { "/f": ["ok.enc", "multi.enc"] },
    );
    const lines: string[] = [];

    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: OPERATOR,
      log: (line) => lines.push(line),
      ops: fake.ops,
    });

    const log = lines.join("\n");
    expect(outcome.status).toBe("failed");
    expect(outcome.repaired).toEqual(["ok.enc"]);
    expect(outcome.skips).toEqual([
      { path: "multi.enc", uid: 0, gid: 20, reason: "multiple_names" },
    ]);
    expect(log).toContain("repaired 1");
    expect(log).toContain("left 1 entry untouched");
    expect(log).toContain(
      "Review the per-entry warning above, then run `sudo sanctuary castle-wall repair-custody`, or inspect as root.",
    );
    expect(log).not.toContain("Fortress custody normalized");
  });

  it("reports an unopenable socket without changing its ownership", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/sock": { type: "socket", uid: 0, gid: 20, mode: 0o600, ino: 2, nlink: 1 },
      },
      { "/f": ["sock"] },
    );
    let afterRepair = false;
    const originalLstat = fake.ops.lstat.bind(fake.ops);
    const originalLchown = fake.ops.lchown.bind(fake.ops);
    fake.ops.lchown = async (path, uid, gid) => {
      await originalLchown(path, uid, gid);
      if (path === "/f/sock") afterRepair = true;
    };
    fake.ops.lstat = async (path) => {
      const stats = await originalLstat(path);
      if (path === "/f/sock" && afterRepair) {
        return { ...stats, nlink: 2 } as Stats;
      }
      return stats;
    };
    const lines: string[] = [];

    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: OPERATOR,
      log: (line) => lines.push(line),
      ops: fake.ops,
    });

    const log = lines.join("\n");
    expect(outcome.status).toBe("failed");
    expect(outcome.failed).toEqual([]);
    expect(outcome.skips).toEqual([{ path: "sock", uid: 0, gid: 20, reason: "unsupported_type" }]);
    expect(fake.lchowns).toEqual([]);
    expect(fake.nodes.get("/f/sock")!.uid).toBe(0);
    expect(log).toContain("unsupported filesystem type");
    expect(log).not.toContain("finish the repair");
    expect(log).not.toContain("Fortress custody normalized");
  });

  it("is clean + quiet on an already-operator-owned fortress", async () => {
    const fake = makeFakeFs(
      {
        "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
        "/f/a.enc": { type: "file", uid: 501, gid: 20, mode: 0o600, ino: 2 },
      },
      { "/f": ["a.enc"] },
    );
    const lines: string[] = [];
    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: OPERATOR,
      log: (line) => lines.push(line),
      ops: fake.ops,
    });
    expect(outcome.status).toBe("clean");
    expect(lines).toEqual([]);
    expect(fake.lchowns).toEqual([]);
  });

  it("refuses a root operator identity (G4) without touching anything", async () => {
    const fake = mini2Fixture();
    const lines: string[] = [];
    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: { uid: 0, gid: 0 },
      log: (line) => lines.push(line),
      ops: fake.ops,
    });
    expect(outcome.status).toBe("refused");
    expect(fake.lchowns).toEqual([]);
    expect(fake.fchowns).toEqual([]);
    expect(lines.join("\n")).toContain("repair-custody");
  });

  it("reports no_fortress when the fortress does not exist", async () => {
    const outcome = await normalizeFortressCustody({
      fortressPath: "/does/not/exist",
      operator: OPERATOR,
      log: () => undefined,
      ops: makeFakeFs({}, {}).ops,
    });
    expect(outcome.status).toBe("no_fortress");
  });

  it("never throws: an unexpected walk failure becomes a loud failed outcome naming the repair verb", async () => {
    const fake = mini2Fixture();
    fake.ops.readdir = async () => {
      throw new Error("EIO: disk exploded");
    };
    const lines: string[] = [];
    const outcome = await normalizeFortressCustody({
      fortressPath: "/f",
      operator: OPERATOR,
      log: (line) => lines.push(line),
      ops: fake.ops,
    });
    expect(outcome.status).toBe("failed");
    expect(lines.join("\n")).toContain("repair-custody");
  });
});

describe("fortress-custody: sudo identity chokepoint (moved, re-exported)", () => {
  it("resolves a normal sudo context and refuses a root shell (G4)", () => {
    expect(
      resolveSudoIdentityDecision({ SUDO_UID: "501", SUDO_GID: "20", SUDO_USER: "mini2" }),
    ).toEqual({ uid: 501, gid: 20, user: "mini2" });
    expect(
      resolveSudoIdentityDecision({ SUDO_UID: "0", SUDO_GID: "0", SUDO_USER: "root" }),
    ).toBeUndefined();
    expect(resolveSudoIdentityDecision({})).toBeUndefined();
  });

  it("stays importable from the historical auto-provision surface", async () => {
    const autoProvision = await import("../../../src/wrap/auto-provision.js");
    expect(autoProvision.resolveSudoIdentityDecision).toBe(resolveSudoIdentityDecision);
  });
});

describe("fortress-custody: real ops smoke", () => {
  it("repairs modes on a real (operator-owned) tree end to end", async () => {
    const root = await mkdtemp(join(tmpdir(), "custody-real-"));
    try {
      await mkdir(join(root, "state"), { mode: 0o700 });
      await writeFile(join(root, "state", "a.enc"), "a", { mode: 0o600 });
      // Deviant top-level mode: the plan must restore 0700 even for an
      // operator-owned fortress.
      const { chmod } = await import("node:fs/promises");
      await chmod(root, 0o755);

      const ops = realFortressCustodyFsOps();
      const walk = await walkFortressCustody(root, ops);
      const uid = process.getuid?.() ?? 0;
      const gid = process.getgid?.() ?? 0;
      const plan = planFortressCustodyRepairs(walk.entries, { uid, gid });
      expect(plan.actions).toHaveLength(1);
      expect(plan.actions[0]?.chmodTo).toBe(0o700);
      const applied = await applyFortressCustodyRepairs(root, plan, ops);
      expect(applied.failed).toEqual([]);
      const after = await walkFortressCustody(root, ops);
      expect(after.entries.find((entry) => entry.path === ".")?.mode).toBe(0o700);
      // Second run: nothing left to do.
      expect(planFortressCustodyRepairs(after.entries, { uid, gid }).actions).toEqual([]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});


it("repair-custody restores private modes on operator subdirectories", async () => {
  const fake = makeFakeFs({
    "/f": { type: "dir", uid: 501, gid: 20, mode: 0o700, ino: 1 },
    "/f/state": { type: "dir", uid: 501, gid: 20, mode: 0o777, ino: 2 },
  }, { "/f": ["state"], "/f/state": [] });
  const observed = await walkFortressCustody("/f", fake.ops);
  const result = await applyFortressCustodyRepairs("/f", planFortressCustodyRepairs(observed.entries, OPERATOR), fake.ops);
  expect(result.repaired).toEqual(["state"]);
  expect(fake.nodes.get("/f/state")!.mode).toBe(0o700);
  expect(fake.lchowns).toEqual([]);
});
