import { describe, expect, it, vi } from "vitest";
import * as fs from "node:fs";
import { join, resolve } from "node:path";
import { fortressOwnerLabel } from "../../src/paths.js";
import { createTempFortress } from "../helpers/temp-fortress.js";

vi.mock("node:fs", async importOriginal => {
  const original = await importOriginal<typeof import("node:fs")>();
  return { ...original, realpathSync: Object.assign(vi.fn(original.realpathSync), { native: vi.fn(original.realpathSync.native) }) };
});

describe("fortress owner real-path identity", () => {
  it("joins a symlinked storage path to its real directory", async () => {
    const f = await createTempFortress("owner");
    try {
      fs.mkdirSync(f.storagePath);
      const alias = join(f.home, "alias"); fs.symlinkSync(f.storagePath, alias);
      expect(fortressOwnerLabel(alias)).toBe(fortressOwnerLabel(f.storagePath));
    } finally { await f.cleanup(); }
  });
  it("joins macOS tmp aliases through the shared realpath resolver", () => {
    // Model macOS path resolution without accessing a directory outside the isolated job.
    const realpath = vi.spyOn(fs.realpathSync, "native").mockImplementation(path => String(path).replace(/^\/tmp(?=\/|$)/, "/private/tmp"));
    try { expect(fortressOwnerLabel("/tmp/fortress")).toBe(fortressOwnerLabel("/private/tmp/fortress")); }
    finally { realpath.mockRestore(); }
  });
  it("uses resolve only for a missing path and propagates other failures", () => {
    const realpath = vi.spyOn(fs.realpathSync, "native").mockImplementation(() => { throw Object.assign(new Error("fixture"), { code: "ENOENT" }); });
    try {
      expect(fortressOwnerLabel("missing")).toBe(`fortress:${resolve("missing")}`);
      realpath.mockImplementation(() => { throw Object.assign(new Error("fixture"), { code: "EACCES" }); });
      expect(() => fortressOwnerLabel("missing")).toThrow("fixture");
    } finally { realpath.mockRestore(); }
  });
});

it("uses native filesystem casing for owner identity", () => {
  const native = vi.spyOn(fs.realpathSync, "native").mockImplementation(() => "/Users/fixture");
  const lexical = vi.mocked(fs.realpathSync).mockImplementation(() => "/USERS/fixture");
  try { expect(fortressOwnerLabel("/USERS/fixture")).toBe("fortress:/Users/fixture"); }
  finally { native.mockRestore(); lexical.mockRestore(); }
});
