// fail-before-exempt: This round changes dependency placement and built artifacts, which the source-only rollback does not restore; both boundaries have recorded mutation witnesses.
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { isBuiltin } from "node:module";
import { dirname, join, resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

const SERVER = resolve(import.meta.dirname, "../..");
const manifest = JSON.parse(readFileSync(join(SERVER, "package.json"), "utf8"));
const lock = JSON.parse(readFileSync(join(SERVER, "package-lock.json"), "utf8"));
// Must match the development-only networking invariant in server/package.json.
const DEVELOPMENT_NETWORKING = /^(?:libp2p(?:\/|$)|@(?:libp2p|chainsafe|multiformats)\/|it-pipe$|it-length-prefixed$)/;
const SCAN_TIMEOUT_MS = 60_000; // One minute for all shipped bundles on shared CI hosts.

function imports(file: string): string[] {
  let source = readFileSync(file, "utf8");
  // Source fallback follows emitted imports, so erased type references do not become runtime dependencies.
  if (file.endsWith(".ts")) source = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ESNext }, fileName: file,
  }).outputText;
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const specs: string[] = [];
  function visit(node: ts.Node): void {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) specs.push(node.moduleSpecifier.text);
    if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
      (ts.isIdentifier(node.expression) && /^(?:__)?require$/.test(node.expression.text)))) {
      const argument = node.arguments[0];
      if (argument && ts.isStringLiteral(argument)) specs.push(argument.text);
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  return specs;
}

function sourceEntries(): string[] {
  const entries = new Set<string>();
  // Read the build configurations as data, including the independently bundled workers.
  for (const config of ["tsup.config.ts", "tsup.boot-runtime.config.ts"]) {
    const tree = ts.createSourceFile(config, readFileSync(join(SERVER, config), "utf8"), ts.ScriptTarget.Latest, true);
    function visit(node: ts.Node): void {
      if (ts.isStringLiteral(node) && /^src\/.*\.ts$/.test(node.text)) entries.add(join(SERVER, node.text));
      ts.forEachChild(node, visit);
    }
    visit(tree);
  }
  expect(entries.size).toBeGreaterThan(0);
  return [...entries];
}

function undeclaredImports(useDist: boolean): string[] {
  const dist = join(SERVER, "dist");
  const queue = useDist
    ? readdirSync(dist, { recursive: true }).filter(file => /\.(?:c|m)?js$/.test(String(file))).map(file => join(dist, String(file)))
    : sourceEntries();
  expect(queue.length).toBeGreaterThan(0);
  const seen = new Set<string>();
  const problems = new Set<string>();
  while (queue.length) {
    const file = queue.pop()!;
    if (seen.has(file)) continue;
    seen.add(file);
    for (const spec of imports(file)) {
      if (isBuiltin(spec)) continue;
      if (spec.startsWith(".")) {
        if (!useDist) {
          const target = resolve(dirname(file), spec);
          const resolved = [target.replace(/\.js$/, ".ts"), target, join(target, "index.ts")].find(existsSync);
          expect(resolved, `${file}: ${spec}`).toBeDefined();
          if (resolved && /\.(?:[cm]?js|ts)$/.test(resolved)) queue.push(resolved);
        }
        continue;
      }
      const packageName = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0]!; // Scoped names have two segments.
      // Must match tsup.config.ts: non-manifest transitive packages are bundled, not emitted as imports.
      if (!useDist && !DEVELOPMENT_NETWORKING.test(packageName) && !(packageName in manifest.dependencies) && !(packageName in manifest.devDependencies)
        && lock.packages[`node_modules/${packageName}`]) continue;
      // Shipped imports must be installable from the consumer's runtime dependency manifest.
      if (!(packageName in manifest.dependencies)) problems.add(`${file}: ${spec}`);
    }
  }
  return [...problems].sort();
}

it("keeps unused networking packages in development dependencies", () => {
  expect(Object.keys(manifest.dependencies).filter(name => DEVELOPMENT_NETWORKING.test(name))).toEqual([]);
});

it("declares every shipped package import as a runtime dependency", () => {
  expect(undeclaredImports(existsSync(join(SERVER, "dist")))).toEqual([]);
}, SCAN_TIMEOUT_MS);

it("declares the build entry source closure when dist is absent", () => {
  expect(undeclaredImports(false)).toEqual([]);
}, SCAN_TIMEOUT_MS);
