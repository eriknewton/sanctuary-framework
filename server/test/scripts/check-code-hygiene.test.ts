// fail-before-exempt: simplification: tests the new check-code-hygiene ratchet gate replacing promise-hygiene
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  evaluateCodeHygiene,
  MAX_NEW_FILE_LOC,
  type HygieneRatchetConfig,
} from "../../scripts/check-code-hygiene.js";

describe("check-code-hygiene ratchet gate", () => {
  const tempDirs: string[] = [];

  function makeFixture(): string {
    const dir = mkdtempSync(join(tmpdir(), "sanctuary-hygiene-test-"));
    tempDirs.push(dir);
    mkdirSync(join(dir, "src"), { recursive: true });
    return dir;
  }

  afterEach(() => {
    for (const d of tempDirs) {
      rmSync(d, { recursive: true, force: true });
    }
    tempDirs.length = 0;
  });

  const baseConfig: HygieneRatchetConfig = {
    maxNewFileLoc: MAX_NEW_FILE_LOC,
    maxImportCycles: 0,
    legacyFileCeilings: {
      "legacy-big.ts": 800,
    },
  };

  it("passes clean modular files and shrunken or deleted legacy files", () => {
    const dir = makeFixture();
    writeFileSync(join(dir, "src", "clean.ts"), "export const x = 1;\n");
    writeFileSync(join(dir, "src", "legacy-big.ts"), "export const y = 2;\n".repeat(650));

    const res = evaluateCodeHygiene(dir, baseConfig);
    expect(res.ok).toBe(true);
    expect(res.errors).toEqual([]);
  });

  it("fails when a new file exceeds 600 LOC or a legacy file grows past its ceiling", () => {
    const dir = makeFixture();
    writeFileSync(join(dir, "src", "bloated.ts"), "export const a = 1;\n".repeat(605));
    writeFileSync(join(dir, "src", "legacy-big.ts"), "export const b = 2;\n".repeat(805));

    const res = evaluateCodeHygiene(dir, baseConfig);
    expect(res.ok).toBe(false);
    expect(res.errors.some((e) => e.includes("src/bloated.ts"))).toBe(true);
    expect(res.errors.some((e) => e.includes("src/legacy-big.ts"))).toBe(true);
  });

  it("fails when a new circular import exceeds maxImportCycles", () => {
    const dir = makeFixture();
    writeFileSync(join(dir, "src", "a.ts"), 'import { b } from "./b.js";\nexport const a = b;\n');
    writeFileSync(join(dir, "src", "b.ts"), 'import { a } from "./a.js";\nexport const b = a;\n');

    const res = evaluateCodeHygiene(dir, baseConfig);
    expect(res.ok).toBe(false);
    expect(res.cycleCount).toBe(1);
    expect(res.errors.some((e) => e.includes("Import cycle count increased"))).toBe(true);
  });
});
