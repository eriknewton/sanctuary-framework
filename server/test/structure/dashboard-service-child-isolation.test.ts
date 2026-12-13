// fail-before-exempt: simplification: Wave 1A feature museum excision
// fail-before-exempt: Round 8 launcher inventory, computed-module admission and selector pins are fixture-only contracts.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import ts from "typescript";
import { expect, it, vi } from "vitest";
import { spawnSync } from "../helpers/dashboard-security-shim.js";
import { buildLocalAgentRecord } from "../../src/wrap/cli.js";
import { buildPostureAgentRows, DEFAULT_ENFORCEMENT_FRESHNESS_MS, type BuildPostureAgentRowsInput } from "../../src/principal-policy/posture.js";
import { deriveCastleWallProvision } from "../../src/castle-wall/provision-state.js";
import { DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS } from "../../src/castle-wall/runtime/enforcement-availability.js";

it("keeps the dashboard fixture observation in child environments", () => {
  const shim = readFileSync("test/helpers/dashboard-security-shim.ts", "utf8");
  const tree = ts.createSourceFile("shim.ts", shim, ts.ScriptTarget.Latest, true);
  const selector = tree.statements.find(node => ts.isFunctionDeclaration(node) && node.name?.text === "fixtureChildEnv");
  expect(selector && ts.isFunctionDeclaration(selector) && selector.body).toBeTruthy();
  if (!selector || !ts.isFunctionDeclaration(selector) || !selector.body) throw new Error("Fixture environment function is required");
  const returned = selector.body.statements.find(ts.isReturnStatement)?.expression;
  expect(returned && ts.isObjectLiteralExpression(returned)).toBe(true);
  if (!returned || !ts.isObjectLiteralExpression(returned)) throw new Error("Fixture environment object is required");
  const last = returned.properties.at(-1);
  expect(last && ts.isPropertyAssignment(last) && last.name.getText(tree) === "SANCTUARY_DASHBOARD_TEST_OBSERVER"
    && ts.isStringLiteral(last.initializer) && last.initializer.text === "1").toBe(true);
  expect(shim).toContain("const fenced = fencedEnvironment()");
  expect(shim).toContain("fixtureChildEnv({ ...fenced, ...options.env })");
  expect(shim).toContain("return launchFence.env({ HOME: launchFence.home, USERPROFILE: launchFence.home })");
  expect(shim).toContain("env.NODE_OPTIONS = `${fenced.NODE_OPTIONS} ${options.env?.NODE_OPTIONS ?? \"\"}`");
  expect(shim).toContain("env: (env: NodeJS.ProcessEnv): NodeJS.ProcessEnv => fixtureChildEnv(");
  expect(shim).toContain('VITEST: Object.hasOwn(env, "VITEST") ? env.VITEST : "true"');
  const serviceTest = readFileSync("test/cli/dashboard-service.test.ts", "utf8");
  expect(serviceTest).toContain("env: shim.env({ ...env, ...childEnv })");
  // Must match processObserver in src/dashboard/trust-anchor-observer.ts: the marker selects only an inert resolver.
  const observer = readFileSync("src/dashboard/trust-anchor-observer.ts", "utf8");
  const service = readFileSync("src/cli/dashboard-service.ts", "utf8");
  expect(service).toContain('localFortress !== undefined ? "--fortress" : environmentFortress !== undefined ? environmentSource');
  const keychain = readFileSync("src/wrap/keychain-exec.ts", "utf8");
  expect(keychain).toContain("Dashboard browser witnesses deliberately clear those markers");
  expect(keychain).toContain("test/helpers/dashboard-security-shim.ts");
  expect(observer).toContain('process.env.VITEST || process.env.SANCTUARY_DASHBOARD_TEST_OBSERVER === "1" ? () => "unknown" : createTrustAnchorObserver()');
  vi.stubEnv("SANCTUARY_PASSPHRASE", "fixture-parent-passphrase");
  try {
    const probe = spawnSync(process.execPath, ["-e", "process.stdout.write(String(process.env.SANCTUARY_PASSPHRASE))"], { encoding: "utf8" });
    expect(probe.status, probe.stderr).toBe(0);
    expect(probe.stdout).toBe("undefined");
  } finally { vi.unstubAllEnvs(); }
});

// The reviewed branch inventory stays meaningful after merge and in shallow CI checkouts.
const files = [
  "server/test/cli/argv-token-display.test.ts",
  "server/test/cli/helpers/run-cli.ts",
  "server/test/cli/castle-wall-headless-disarm.test.ts",
  "server/test/cli/dashboard-service.test.ts",
  "server/test/cli/uninstall.test.ts",
  "server/test/dashboard-service-auth.test.ts",
  "server/test/dashboard-service-compat.test.ts",
  "server/test/hub/fortress-tier1.test.ts",
  "server/test/hub/hub-v1.1.test.ts",
  "server/test/principal-policy/loader-malformed-validation.test.ts",
  "server/test/structure/dashboard-operator-credential.test.ts",
  "server/test/structure/dashboard-service-child-isolation.test.ts",
];

it.each(files)("keeps child launch imports in the shared shim for %s", file => {
  const source = readFileSync(resolve("..", file), "utf8");
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
  const failures: string[] = [];
  const loaders = new Set(["require", "createRequire"]);
  for (const node of tree.statements) {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && ["node:module", "module"].includes(node.moduleSpecifier.text)) {
      const bindings = node.importClause?.namedBindings;
      if (bindings && ts.isNamedImports(bindings)) for (const binding of bindings.elements) {
        if ((binding.propertyName ?? binding.name).text === "createRequire") loaders.add(binding.name.text);
      }
    }
  }
  const moduleLoader = (node: ts.Expression): boolean => node.kind === ts.SyntaxKind.ImportKeyword
    || ts.isIdentifier(node) && loaders.has(node.text)
    || ts.isPropertyAccessExpression(node) && ["require", "createRequire"].includes(node.name.text)
    || ts.isCallExpression(node) && moduleLoader(node.expression);
  function visit(node: ts.Node) {
    if (ts.isStringLiteral(node) && node.text.includes("child" + "_process")) failures.push(node.getText(tree));
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isCallExpression(node.initializer) && moduleLoader(node.initializer.expression)) loaders.add(node.name.text);
    if (ts.isCallExpression(node) && moduleLoader(node.expression)) {
      const argument = node.arguments[0];
      // Runtime module selection stays literal so the reviewed import inventory is exhaustive.
      if (!argument || !ts.isStringLiteral(argument) || argument.text.includes("child" + "_process")) failures.push(node.getText(tree));
    }
    ts.forEachChild(node, visit);
  }
  visit(tree);
  expect(failures, file).toEqual([]);
  // The second tripwire covers all parts of generated harness text too.
  const childProcessModule = "child" + "_process";
  expect(source, file).not.toContain(childProcessModule);
});


it("wraps every exported fixture launcher", async () => {
  const source = readFileSync("test/helpers/dashboard-security-shim.ts", "utf8");
  const tree = ts.createSourceFile("shim.ts", source, ts.ScriptTarget.Latest, true);
  const exportedFunctions = tree.statements.filter(node => ts.isFunctionDeclaration(node) && node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword));
  expect(exportedFunctions.map(node => (node as ts.FunctionDeclaration).name?.text)).toEqual(["dashboardSecurityShim"]);
  for (const statement of tree.statements) if (ts.isExportDeclaration(statement)) expect(statement.isTypeOnly).toBe(true);
  const launchers: string[] = [];
  for (const statement of tree.statements) {
    if (!ts.isVariableStatement(statement) || !statement.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.ExportKeyword)) continue;
    for (const declaration of statement.declarationList.declarations) {
      const init = declaration.initializer;
      expect(init && ts.isCallExpression(init) && init.expression.getText(tree) === "isolatedLaunch", declaration.name.getText(tree)).toBe(true);
      launchers.push(declaration.name.getText(tree));
    }
  }
  expect(launchers.sort()).toEqual(["execFile", "fork", "securitySelectionProbe", "spawn", "spawnSync"].sort());
  const helper = readFileSync("test/cli/helpers/run-cli.ts", "utf8");
  expect(helper).toContain('import { execFile } from "../../helpers/dashboard-security-shim.js"');
  expect(helper).toContain("execFile(command, argv, options,");
  vi.stubEnv("SANCTUARY_PASSPHRASE", "fixture-parent-passphrase");
  try {
    const { runCliRaw } = await import("../cli/helpers/run-cli.js");
    const result = await runCliRaw([], { command: process.execPath,
      prefixArgs: ["-e", "process.stdout.write(process.env.SANCTUARY_PASSPHRASE ?? 'absent')"] });
    expect(result.stdout).toBe("absent");
  } finally { vi.unstubAllEnvs(); }
});


it("keeps an otherwise confirmed agent row unprotected under the inert observer", async () => {
  const runnerMarker = process.env.VITEST;
  vi.stubEnv("VITEST", undefined);
  vi.stubEnv("SANCTUARY_DASHBOARD_TEST_OBSERVER", "1");
  try {
    const { dashboardTrustAnchorObserver } = await vi.importActual<typeof import("../../src/dashboard/trust-anchor-observer.js")>("../../src/dashboard/trust-anchor-observer.js?inert-row");
    const resolver = dashboardTrustAnchorObserver();
    expect(resolver()).toBe("unknown");
    vi.stubEnv("VITEST", runnerMarker);
    const now = Date.now(), at = new Date(now).toISOString();
    const subject = "fixture/uid-601"; // Fixture confined account, above the system band.
    const record = { ...buildLocalAgentRecord({ storagePath: "/fixture", platform: "claude-code" }), protection_subject: subject };
    const input: BuildPostureAgentRowsInput = { originMachine: "fixture", ownerIdentityId: record.identity_id, claimSubject: subject,
      enforcementRoster: [record], records: [record], now, observationCurrent: true, wall: {
        origin_machine: "fixture", platform: "macos", arm_state: "armed", evidence_basis: "fresh_enforcement_evidence",
        last_enforcement_evidence_at: at, freshness_window_ms: DEFAULT_ENFORCEMENT_FRESHNESS_MS,
        verdict_counts: { allowed: 0, blocked: 1, operator_decisions: 0 }, audit_integrity_ok: true,
        sealed_region_unverified_at_privilege: false, producer_authenticity: "producer_signed",
        agent_evidence: { subject, captured_at: at, signed: true, unsigned_seen: false, not_enforcing_at: null },
        enforcement_availability: { status: "live", reason: "ok", observed_at: at, signed_captured_at: at,
          freshness_window_ms: DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS, active_connection_count: 1 },
        castle_wall_provision: deriveCastleWallProvision({ trustAnchor: "consistent", armed: true }),
      } };
    expect(buildPostureAgentRows(input)[0].enforcement_active).toBe("active");
    input.wall!.castle_wall_provision = deriveCastleWallProvision({ trustAnchor: resolver(), armed: true });
    expect(buildPostureAgentRows(input)[0]).toMatchObject({ enforcement_active: "unknown", enforcement_reason: "vault_not_confirmed" });
  } finally { vi.unstubAllEnvs(); }
});
