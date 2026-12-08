import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { FILESYSTEM_LIST_STAT_CONCURRENCY, FilesystemStorage } from "../../src/storage/filesystem.js";

vi.mock("node:fs/promises", async (original) => {
  const actual = await original<typeof import("node:fs/promises")>();
  return { ...actual, stat: vi.fn(actual.stat), readdir: vi.fn(actual.readdir) };
});

// Must match FILESYSTEM_LIST_STAT_CONCURRENCY in src/storage/filesystem.ts.
const P = 16;
const COUNT = P * 3 + 1; // Three full windows plus one candidate that needs a refill.
const name = (index: number): string => `entry-${String(index).padStart(3, "0")}`;

let root: string;
let storage: FilesystemStorage;
let actual: typeof import("node:fs/promises");
beforeEach(async () => {
  actual = await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");
  root = await fs.mkdtemp(join(tmpdir(), "list-lookups-"));
  vi.stubEnv("HOME", root);
  storage = new FilesystemStorage(root);
  for (let index = 0; index < COUNT; index++) await storage.write("_audit", name(index), Buffer.from(String(index)));
});
afterEach(async () => {
  vi.mocked(fs.stat).mockReset();
  vi.mocked(fs.stat).mockImplementation(actual.stat as typeof fs.stat);
  vi.mocked(fs.readdir).mockReset();
  vi.mocked(fs.readdir).mockImplementation(actual.readdir as typeof fs.readdir);
  vi.unstubAllEnvs();
  await fs.rm(root, { recursive: true, force: true });
});

interface Held { file: string; release: () => void; fail: (error: Error) => void }
/** Hold every lookup under the audit folder until the test settles it. */
function holdLookups(): { started: () => number; held: Held[] } {
  const held: Held[] = [];
  let started = 0;
  vi.mocked(fs.stat).mockImplementation((async (...args: Parameters<typeof fs.stat>) => {
    const file = String(args[0]);
    if (!file.startsWith(join(root, "_audit") + "/")) return actual.stat(...args);
    started++;
    await new Promise<void>((resolve, reject) => { held.push({ file, release: resolve, fail: reject }); });
    return actual.stat(...args);
  }) as typeof fs.stat);
  return { started: () => started, held };
}

describe("file lookups of a listing", () => {
  it("keeps one window in flight and refills it one for one", async () => {
    expect(FILESYSTEM_LIST_STAT_CONCURRENCY).toBe(P);
    const lookups = holdLookups();
    const listing = storage.list("_audit");
    await vi.waitFor(() => expect(lookups.held).toHaveLength(P));
    let settled = 0;
    while (settled < COUNT) {
      lookups.held.shift()!.release();
      settled++;
      // Everything not yet settled is in flight, up to one window.
      await vi.waitFor(() => expect(lookups.started()).toBe(Math.min(COUNT, settled + P)));
      expect(lookups.held.length).toBeLessThanOrEqual(P);
    }
    expect((await listing).map(({ key }) => key)).toEqual(Array.from({ length: COUNT }, (_, index) => name(index)));
  });

  it("returns the same rows when each window settles in reverse", async () => {
    const expected = await storage.list("_audit");
    const lookups = holdLookups();
    const listing = storage.list("_audit");
    for (let left = COUNT; left > 0; left -= P) {
      await vi.waitFor(() => expect(lookups.held).toHaveLength(Math.min(left, P)));
      for (const lookup of lookups.held.splice(0).reverse()) lookup.release();
    }
    expect(await listing).toEqual(expected);
  });

  it("rejects with the failed lookup's error and starts no lookup after it", async () => {
    const lookups = holdLookups();
    const failure = Object.assign(new Error("lookup failed"), { code: "EIO" });
    const outcome = expect(storage.list("_audit")).rejects.toBe(failure);
    await vi.waitFor(() => expect(lookups.held).toHaveLength(P));
    lookups.held.shift()!.fail(failure);
    await outcome; // Every later lookup is still held: none of them may delay a failure that is already decided.
    // A late failure in the same window has no one left to tell and must not surface as unhandled.
    lookups.held.shift()!.fail(new Error("late"));
    for (const lookup of lookups.held.splice(0)) lookup.release();
    await new Promise((resolve) => setImmediate(resolve));
    expect(lookups.started()).toBe(P);
  });

  /** Directory order is the file system's own, so the competing-failure cases fix it. */
  function fixDirectoryOrder(files: string[]): void {
    vi.mocked(fs.readdir).mockImplementation((async () => files) as unknown as typeof fs.readdir);
  }
  const filesInOrder = (): string[] => Array.from({ length: COUNT }, (_, index) => `${name(index)}.enc`);
  const lookupOf = (lookups: { held: Held[] }, index: number): Held =>
    lookups.held.find(({ file }) => file.endsWith(`/${name(index)}.enc`))!;

  it("reports the first failure in directory order when a later lookup fails sooner", async () => {
    fixDirectoryOrder(filesInOrder());
    const lookups = holdLookups();
    const earlier = Object.assign(new Error("earlier file"), { code: "EIO" });
    const later = Object.assign(new Error("later file"), { code: "EACCES" });
    const outcome = expect(storage.list("_audit")).rejects.toBe(earlier);
    await vi.waitFor(() => expect(lookups.held).toHaveLength(P));
    lookupOf(lookups, P - 1).fail(later);
    await new Promise((resolve) => setImmediate(resolve));
    lookupOf(lookups, 2).fail(earlier);
    lookupOf(lookups, 0).release();
    lookupOf(lookups, 1).release();
    await outcome;
    for (const lookup of lookups.held) lookup.release();
    expect(lookups.started()).toBeLessThanOrEqual(P + 2); // The two rows before the failure each admit one more lookup.
  });

  it("reports a failed lookup before an undecodable name that follows it", async () => {
    const files = filesInOrder();
    files.splice(3, 0, "%zz.enc");
    fixDirectoryOrder(files);
    const lookups = holdLookups();
    const failure = Object.assign(new Error("lookup failed"), { code: "EIO" });
    const outcome = expect(storage.list("_audit")).rejects.toBe(failure);
    await vi.waitFor(() => expect(lookups.held).toHaveLength(3));
    lookupOf(lookups, 1).fail(failure);
    lookupOf(lookups, 0).release();
    await outcome;
    lookupOf(lookups, 2).release();
    expect(lookups.started()).toBe(3); // Nothing after the undecodable name is looked up.
  });

  it("reports an undecodable name when every lookup before it succeeds", async () => {
    const files = filesInOrder();
    files.splice(3, 0, "%zz.enc");
    fixDirectoryOrder(files);
    await expect(storage.list("_audit")).rejects.toThrow(/key/i);
  });
});
