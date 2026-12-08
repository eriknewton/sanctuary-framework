import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { FILESYSTEM_LIST_STAT_CONCURRENCY, FilesystemStorage } from "../../src/storage/filesystem.js";

vi.mock("node:fs/promises", async (original) => {
  const actual = await original<typeof import("node:fs/promises")>();
  return { ...actual, stat: vi.fn(actual.stat) };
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

  it("returns the same rows when lookups settle in reverse", async () => {
    const expected = await storage.list("_audit");
    const lookups = holdLookups();
    const listing = storage.list("_audit");
    for (let left = COUNT; left > 0; left--) {
      await vi.waitFor(() => expect(lookups.held).toHaveLength(Math.min(left, P)));
      lookups.held.pop()!.release();
    }
    expect(await listing).toEqual(expected);
  });

  it("rejects with the failed lookup's error and starts no lookup after it", async () => {
    const lookups = holdLookups();
    const failure = Object.assign(new Error("lookup failed"), { code: "EIO" });
    const listing = storage.list("_audit");
    const outcome = expect(listing).rejects.toBe(failure);
    await vi.waitFor(() => expect(lookups.held).toHaveLength(P));
    lookups.held.shift()!.fail(failure);
    await outcome;
    // A second late failure in the same window has no one left to tell and must not surface as unhandled.
    lookups.held.shift()!.fail(new Error("late"));
    for (const lookup of lookups.held.splice(0)) lookup.release();
    await new Promise((resolve) => setImmediate(resolve));
    expect(lookups.started()).toBe(P);
  });
});
