#!/usr/bin/env node
/**
 * Code Hygiene & Complexity Ratchet Gate (2026-12-12)
 *
 * Enforces investor-grade structural bounds on server/src during every `npm run lint`:
 *   1. File-size ceiling: no new code file under server/src/ may exceed
 *      MAX_NEW_FILE_LOC (600 lines). Legacy oversized files listed in
 *      scripts/code-hygiene-ratchet.json may shrink or be deleted freely without updating
 *      the JSON, and FAIL lint if any edit grows them past their recorded line ceiling.
 *   2. Import-cycle ceiling: live multi-file import cycle count in server/src must be
 *      <= maxImportCycles (monotonically ratcheting from 10 down to 0) with 0 self-imports.
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve } from "node:path";
import {
  allTsFiles,
  buildGraph,
  stronglyConnectedComponents,
} from "./check-import-cycles.lib.js";

export const MAX_NEW_FILE_LOC = 600;
const CHECKED_EXTS = new Set([".ts", ".tsx", ".js", ".mjs", ".cjs"]);

export interface HygieneRatchetConfig {
  maxNewFileLoc: number;
  maxImportCycles: number;
  legacyFileCeilings: Record<string, number>;
}

function walkCodeFiles(dir: string, acc: string[] = []): string[] {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkCodeFiles(full, acc);
    } else if (entry.isFile() && CHECKED_EXTS.has(extname(entry.name))) {
      acc.push(full);
    }
  }
  return acc;
}

export function countLines(filePath: string): number {
  const text = readFileSync(filePath, "utf8");
  if (text.length === 0) return 0;
  return text.split("\n").length;
}

export function evaluateCodeHygiene(
  serverDir: string,
  config: HygieneRatchetConfig,
): { ok: boolean; errors: string[]; cycleCount: number; checkedFiles: number } {
  const srcDir = resolve(serverDir, "src");
  const errors: string[] = [];

  if (!statSync(srcDir).isDirectory()) {
    return { ok: false, errors: [`Missing server/src directory: ${srcDir}`], cycleCount: 0, checkedFiles: 0 };
  }

  const files = walkCodeFiles(srcDir).sort();
  for (const fp of files) {
    const rel = relative(srcDir, fp).replaceAll("\\", "/");
    const loc = countLines(fp);
    const legacyCeiling = config.legacyFileCeilings[rel];
    const limit = legacyCeiling ?? config.maxNewFileLoc;
    if (loc > limit) {
      if (legacyCeiling !== undefined) {
        errors.push(
          `Legacy file grew past shrink-only ceiling: src/${rel} is ${loc} LOC (ceiling ${legacyCeiling} LOC). Split or shrink instead of adding lines.`,
        );
      } else {
        errors.push(
          `File exceeds ${config.maxNewFileLoc}-LOC hygiene cap: src/${rel} is ${loc} LOC. Decompose into focused modules <= ${config.maxNewFileLoc} LOC.`,
        );
      }
    }
  }

  const tsFiles = allTsFiles(srcDir);
  const graph = buildGraph(tsFiles, srcDir);
  if (graph.selfImports.length > 0) {
    for (const s of graph.selfImports) {
      errors.push(`Self-import detected: src/${relative(srcDir, s).replaceAll("\\", "/")}`);
    }
  }
  const cycles = stronglyConnectedComponents(graph).filter((c) => c.length > 1);
  if (cycles.length > config.maxImportCycles) {
    errors.push(
      `Import cycle count increased: found ${cycles.length} multi-file cycles in server/src (ratchet ceiling ${config.maxImportCycles}).`,
    );
  }

  return {
    ok: errors.length === 0,
    errors,
    cycleCount: cycles.length,
    checkedFiles: files.length,
  };
}

function main(): void {
  const scriptDir = import.meta.dirname ?? resolve(".");
  const serverDir = resolve(scriptDir, "..");
  const ratchetPath = resolve(scriptDir, "code-hygiene-ratchet.json");
  const config = JSON.parse(readFileSync(ratchetPath, "utf8")) as HygieneRatchetConfig;
  const result = evaluateCodeHygiene(serverDir, config);

  if (!result.ok) {
    // SAFETY: CLI lint gate stderr reporting.
    console.error("Code hygiene ratchet failed:");
    for (const err of result.errors) {
      // SAFETY: CLI lint gate stderr reporting.
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  // SAFETY: CLI lint gate stdout summary.
  console.log(
    `Code hygiene PASS (${result.checkedFiles} files checked; ${result.cycleCount}/${config.maxImportCycles} import cycles; max new file ${config.maxNewFileLoc} LOC).`,
  );
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(import.meta.filename ?? "")) {
  main();
}
