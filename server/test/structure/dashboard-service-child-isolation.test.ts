// fail-before-exempt: fixture child launch inventory and observer selection are harness-only contracts.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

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
    && ts.isStringLiteral(last.initializer) && !!last.initializer.text).toBe(true);
  expect(shim).toContain("env: fixtureChildEnv(options.env ?? process.env)");
  expect(shim).toContain("env: (env: NodeJS.ProcessEnv): NodeJS.ProcessEnv => fixtureChildEnv(");
  expect(shim).toContain('VITEST: Object.hasOwn(env, "VITEST") ? env.VITEST : "true"');
  const serviceTest = readFileSync("test/cli/dashboard-service.test.ts", "utf8");
  expect(serviceTest).toContain("env: shim.env({ ...env, ...childEnv })");
  // Must match processObserver in src/dashboard/trust-anchor-observer.ts: the marker selects only an inert resolver.
  const observer = readFileSync("src/dashboard/trust-anchor-observer.ts", "utf8");
  expect(observer).toContain('process.env.VITEST || process.env.SANCTUARY_DASHBOARD_TEST_OBSERVER ? () => "unknown" : createTrustAnchorObserver()');
});

// The reviewed branch inventory stays meaningful after merge and in shallow CI checkouts.
const files = [
  "server/test/cli/argv-token-display.test.ts",
  "server/test/cli/castle-wall-headless-disarm.test.ts",
  "server/test/cli/dashboard-service.test.ts",
  "server/test/cli/uninstall.test.ts",
  "server/test/dashboard-service-auth.test.ts",
  "server/test/dashboard-service-compat.test.ts",
  "server/test/hub/fortress-tier1.test.ts",
  "server/test/hub/hub-v1.1.test.ts",
  "server/test/local-recompile/wired-consumer.test.ts",
  "server/test/principal-policy/loader-malformed-validation.test.ts",
  "server/test/structure/dashboard-operator-credential.test.ts",
  "server/test/structure/dashboard-service-child-isolation.test.ts",
];

it.each(files)("keeps child launch imports in the shared shim for %s", file => {
  const source = readFileSync(resolve("..", file), "utf8");
  // Checking the entire file includes every import form and every part of generated harness text.
  const childProcessModule = "child" + "_process";
  expect(source, file).not.toContain(childProcessModule);
});
