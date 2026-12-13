// fail-before-exempt: simplification: Wave 1B feature museum excision
// fail-before-exempt: This round changes dependency placement and built artifacts, which the source-only rollback does not restore; both boundaries have recorded mutation witnesses.
import { existsSync, readFileSync, readdirSync, mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { isBuiltin } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

const SERVER = resolve(import.meta.dirname, "../..");
const manifest = JSON.parse(readFileSync(join(SERVER, "package.json"), "utf8"));
// Must match the development-only networking invariant in server/package.json.
const DEVELOPMENT_NETWORKING = /^(?:libp2p(?:\/|$)|@(?:libp2p|chainsafe|multiformats)\/|it-pipe$|it-length-prefixed$)/;
const SCAN_TIMEOUT_MS = 60_000; // One minute for all shipped bundles on shared CI hosts.
const SHIPPED_CODE = /\.(?:[cm]?js|d\.[cm]?ts)$/;
const DECLARATION = /\.d\.[cm]?ts$/;
// Must match noExternal in server/tsup.config.ts; only these named bundles may omit a manifest entry.
const BUNDLED_PACKAGES = new Set(["@noble/curves", "@noble/hashes", "zod"]);
const COMPUTED_LOAD_ALLOWLIST = new Set([
  "cli.cjs: require('u' + 'rl')", // tsup's import.meta.url shim loads the Node builtin url.
  "directory-capability-worker.cjs: require('u' + 'rl')", // tsup's import.meta.url shim loads the Node builtin url.
  "index.cjs: require('u' + 'rl')", // tsup's import.meta.url shim loads the Node builtin url.
  "intelligence/index.cjs: require('u' + 'rl')", // tsup's import.meta.url shim loads the Node builtin url.
  "linux-policy-sign.cjs: require('u' + 'rl')", // tsup's import.meta.url shim loads the Node builtin url.
  "local-recompile-worker.cjs: require('u' + 'rl')", // tsup's import.meta.url shim loads the Node builtin url.
  "verify-transparency.cjs: require('u' + 'rl')", // tsup's import.meta.url shim loads the Node builtin url.
]);

function imports(file: string, source: string, keepTypes: boolean): { specs: string[]; computed: string[] } {
  // Declaration entry closures retain type references because consumers must resolve them too.
  if (!keepTypes && /\.[cm]?ts$/.test(file)) source = ts.transpileModule(source, {
    compilerOptions: { module: ts.ModuleKind.ESNext, target: ts.ScriptTarget.ESNext }, fileName: file,
  }).outputText;
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const specs: string[] = [];
  const computed: string[] = [];
  const factories = new Set(["createRequire"]);
  const loaders = new Set(["require", "__require"]);
  const nodes: ts.Node[] = [];
  function collect(node: ts.Node): void {
    nodes.push(node);
    if (ts.isImportSpecifier(node) && (node.propertyName ?? node.name).text === "createRequire") factories.add(node.name.text);
    ts.forEachChild(node, collect);
  }
  collect(tree);
  const unwrap = (expression: ts.Expression): ts.Expression =>
    ts.isParenthesizedExpression(expression) || ts.isAsExpression(expression) || ts.isNonNullExpression(expression)
      ? unwrap(expression.expression) : expression;
  function isFactory(expression: ts.Expression): boolean {
    const value = unwrap(expression);
    return (ts.isIdentifier(value) && factories.has(value.text)) ||
      (ts.isPropertyAccessExpression(value) && value.name.text === "createRequire") ||
      (ts.isElementAccessExpression(value) && ts.isStringLiteral(value.argumentExpression) && value.argumentExpression.text === "createRequire");
  }
  function isLoader(expression: ts.Expression): boolean {
    const value = unwrap(expression);
    return (ts.isIdentifier(value) && loaders.has(value.text)) ||
      (ts.isCallExpression(value) && isFactory(value.expression));
  }
  // Resolve local factory/loader aliases before examining calls, including aliases declared later in the file.
  let changed = true;
  while (changed) {
    changed = false;
    for (const node of nodes) {
      if (!ts.isVariableDeclaration(node) || !node.initializer) continue;
      if (ts.isObjectBindingPattern(node.name)) {
        for (const element of node.name.elements) {
          if (ts.isIdentifier(element.name) && (element.propertyName ?? element.name).getText(tree) === "createRequire" && !factories.has(element.name.text)) {
            factories.add(element.name.text);
            changed = true;
          }
        }
      } else if (ts.isIdentifier(node.name)) {
        for (const [names, matches] of [[factories, isFactory(node.initializer)], [loaders, isLoader(node.initializer)]] as const) {
          if (matches && !names.has(node.name.text)) {
            names.add(node.name.text);
            changed = true;
          }
        }
      }
    }
  }
  if (keepTypes) specs.push(...tree.typeReferenceDirectives.map(reference => reference.fileName));
  function visit(node: ts.Node): void {
    if ((ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier)) specs.push(node.moduleSpecifier.text);
    if (ts.isImportTypeNode(node) && ts.isLiteralTypeNode(node.argument) && ts.isStringLiteral(node.argument.literal)) specs.push(node.argument.literal.text);
    if (ts.isExternalModuleReference(node) && node.expression && ts.isStringLiteral(node.expression)) specs.push(node.expression.text);
    if (ts.isCallExpression(node) && (node.expression.kind === ts.SyntaxKind.ImportKeyword || isLoader(node.expression))) {
      const argument = node.arguments[0];
      if (argument && ts.isStringLiteral(argument)) specs.push(argument.text);
      // Every shipped load must have a statically checkable package name, including template literals.
      else computed.push(node.getText(tree));
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  return { specs, computed };
}

function sourceEntries(): { file: string; keepTypes: boolean }[] {
  const entries = new Map<string, boolean>();
  // Read the build configurations as data, including the independently bundled workers.
  for (const config of ["tsup.config.ts", "tsup.boot-runtime.config.ts"]) {
    const tree = ts.createSourceFile(config, readFileSync(join(SERVER, config), "utf8"), ts.ScriptTarget.Latest, true);
    // Must match dts and entry in server/tsup.config.ts: only its entry map emits declarations.
    const emitsTypes = tree.statements.some(statement => {
      return ts.isExportAssignment(statement) && ts.isCallExpression(statement.expression) && statement.expression.arguments.some(argument =>
        ts.isObjectLiteralExpression(argument) && argument.properties.some(property =>
          ts.isPropertyAssignment(property) && property.name.getText(tree) === "dts" && property.initializer.kind === ts.SyntaxKind.TrueKeyword));
    });
    function visit(node: ts.Node): void {
      if (ts.isStringLiteral(node) && /^src\/.*\.ts$/.test(node.text)) {
        const container = node.parent.parent.parent;
        const inEntryMap = ts.isPropertyAssignment(container) && container.name.getText(tree) === "entry";
        entries.set(join(SERVER, node.text), emitsTypes && inEntryMap);
      }
      ts.forEachChild(node, visit);
    }
    visit(tree);
  }
  expect(entries.size).toBeGreaterThan(0);
  return [...entries].map(([file, keepTypes]) => ({ file, keepTypes }));
}

function undeclaredImports(useDist: boolean, dist = join(SERVER, "dist")): string[] {
  const queue = useDist
    ? readdirSync(dist, { recursive: true }).filter(file => SHIPPED_CODE.test(String(file))).map(file => ({ file: join(dist, String(file)), keepTypes: DECLARATION.test(String(file)) }))
    : sourceEntries();
  expect(queue.length).toBeGreaterThan(0);
  const seen = new Set<string>();
  const problems = new Set<string>();
  while (queue.length) {
    const { file, keepTypes } = queue.pop()!;
    const key = `${file}:${keepTypes}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const scanned = imports(file, readFileSync(file, "utf8"), keepTypes);
    for (const call of scanned.computed) {
      // Only the exact built shim expressions above may bypass static package-name checking.
      if (!useDist || !COMPUTED_LOAD_ALLOWLIST.has(`${relative(dist, file)}: ${call}`)) problems.add(`${file}: computed load ${call}`);
    }
    for (const spec of scanned.specs) {
      if (isBuiltin(spec)) continue;
      if (spec.startsWith(".")) {
        if (!useDist) {
          const target = resolve(dirname(file), spec);
          const resolved = [target.replace(/\.([cm]?)js$/, ".$1ts"), target, join(target, "index.ts")].find(existsSync);
          expect(resolved, `${file}: ${spec}`).toBeDefined();
          if (resolved && /\.(?:[cm]?js|[cm]?ts)$/.test(resolved)) queue.push({ file: resolved, keepTypes });
        }
        continue;
      }
      const packageName = spec.startsWith("@") ? spec.split("/").slice(0, 2).join("/") : spec.split("/")[0]!; // Scoped names have two segments.
      if (BUNDLED_PACKAGES.has(packageName)) continue;
      // Shipped imports must be installable from the consumer's runtime dependency manifest.
      if (!(packageName in manifest.dependencies)) problems.add(`${file}: ${spec}`);
    }
  }
  return [...problems].sort();
}

it("excludes retired networking packages from the dependency manifest", () => {
  expect(Object.keys({ ...manifest.dependencies, ...manifest.devDependencies }).filter(name => DEVELOPMENT_NETWORKING.test(name))).toEqual([]);
});

it("pins the complete named bundle exemption set to the build configuration", () => {
  const tree = ts.createSourceFile("tsup.config.ts", readFileSync(join(SERVER, "tsup.config.ts"), "utf8"), ts.ScriptTarget.Latest, true);
  const bundled: string[] = [];
  function visit(node: ts.Node): void {
    if (ts.isPropertyAssignment(node) && node.name.getText(tree) === "noExternal" && ts.isArrayLiteralExpression(node.initializer)) {
      for (const item of node.initializer.elements) {
        expect(ts.isStringLiteral(item)).toBe(true);
        if (ts.isStringLiteral(item)) bundled.push(item.text);
      }
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  expect(bundled.sort()).toEqual([...BUNDLED_PACKAGES].sort());
});

it("declares every shipped package import as a runtime dependency", () => {
  expect(undeclaredImports(existsSync(join(SERVER, "dist")))).toEqual([]);
}, SCAN_TIMEOUT_MS);

it.each([".d.ts", ".d.cts", ".d.mts"])("checks all package reference forms in shipped %s files", extension => {
  const fixture = mkdtempSync(join(tmpdir(), "runtime-declarations-"));
  try {
    const file = join(fixture, `entry${extension}`);
    writeFileSync(file, [
      '/// <reference types="libp2p" />',
      'import type { PeerId } from "@libp2p/interface";',
      'export type { PrivateKey } from "@libp2p/crypto";',
      'type Transport = typeof import("@libp2p/tcp");',
    ].join("\n"));
    expect(undeclaredImports(true, fixture)).toEqual(
      ["@libp2p/crypto", "@libp2p/interface", "@libp2p/tcp", "libp2p"].map(name => `${file}: ${name}`),
    );
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

it.each([
  'import(name)', 'require(name)', '__require(name)', 'import(`libp2p`)', 'require(`libp2p`)', '__require(`libp2p`)',
  'createRequire(import.meta.url)(name)',
  'createRequire(import.meta.url)(`libp2p`)',
  'const load = createRequire(import.meta.url); load(name)',
  'const load = createRequire(import.meta.url); load(`libp2p`)',
  'import { createRequire as factory } from "node:module"; const load = factory(import.meta.url); load(name)',
  'import * as mod from "node:module"; mod.createRequire(import.meta.url)(name)',
  'const { createRequire: factory } = require("node:module"); const load = factory(import.meta.url); const alias = load; alias(name)',
])("rejects computed load: %s", source => {
  // One character past the last semicolon is the final call; an absent separator gives offset zero.
  expect(imports("entry.js", source, false).computed).toEqual([source.slice(source.lastIndexOf(";") + 1).trim()]);
});

it("checks literal createRequire loads and permits builtin imports", () => {
  expect(imports("entry.js", 'const load = createRequire(import.meta.url); load("libp2p"); import("node:fs");', false))
    .toEqual({ specs: ["libp2p", "node:fs"], computed: [] });
});

it("retains type-only source imports only for declaration entry closures", () => {
  const source = 'import type { PeerId } from "@libp2p/interface"; export type { PeerId };';
  expect(imports("entry.ts", source, true).specs).toEqual(["@libp2p/interface"]);
  expect(imports("entry.ts", source, false).specs).toEqual([]);
});

it.each(["@chainsafe/is-ip", "multiformats"])("refuses the transitive-only shipped package %s", name => {
  const fixture = mkdtempSync(join(tmpdir(), "runtime-dependencies-"));
  try {
    // A nested dist chunk must be checked even when only a relative import reaches it.
    mkdirSync(join(fixture, "chunks"));
    writeFileSync(join(fixture, "entry.js"), 'import "./chunks/entry.js";');
    const chunk = join(fixture, "chunks/entry.js");
    writeFileSync(chunk, `import "${name}";`);
    expect(undeclaredImports(true, fixture)).toEqual([`${chunk}: ${name}`]);
  } finally {
    rmSync(fixture, { recursive: true, force: true });
  }
});

it("declares the build entry source closure when dist is absent", () => {
  expect(undeclaredImports(false)).toEqual([]);
}, SCAN_TIMEOUT_MS);
