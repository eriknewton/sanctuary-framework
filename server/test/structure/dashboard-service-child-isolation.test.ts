// fail-before-exempt: fixture observer wiring and child environments only; production source removal does not undo test-harness changes.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

it("keeps the dashboard fixture observation in child environments", () => {
  const shim = readFileSync("test/helpers/dashboard-security-shim.ts", "utf8");
  // Must match processObserver in src/dashboard/trust-anchor-observer.ts: the marker selects an inert resolver before helper discovery.
  expect(shim).toContain('...env, VITEST: "true", CI: "1", SANCTUARY_DASHBOARD_AUTO_OPEN: "false"');
  const observer = readFileSync("src/dashboard/trust-anchor-observer.ts", "utf8");
  expect(observer).toContain('process.env.VITEST ? () => "unknown" : createTrustAnchorObserver()');
});

it("keeps every branch test child on a fixture environment", () => {
  const repo = resolve("..");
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
  let launches = 0;
  function inspect(file: string, source: string): void {
    const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
    const names = new Set<string>();
    for (const statement of tree.statements) {
      if (ts.isImportDeclaration(statement) && ts.isStringLiteral(statement.moduleSpecifier) && statement.moduleSpecifier.text === "node:child_process") {
        const bindings = statement.importClause?.namedBindings;
        if (bindings && ts.isNamedImports(bindings)) for (const item of bindings.elements) {
          if (["spawn", "spawnSync", "fork", "execFile", "execFileSync", "exec", "execSync"].includes((item.propertyName ?? item.name).text)) names.add(item.name.text);
        }
      }
    }
    const fixtureEnv = (node: ts.Node): boolean => {
      if (node.getText(tree) === "process.env") return true;
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.name.text === "env") return /(?:^|\.)shim$/.test(node.expression.expression.getText(tree));
      if (!ts.isObjectLiteralExpression(node)) return false;
      let safe = false;
      for (const property of node.properties) {
        if (ts.isSpreadAssignment(property)) safe = fixtureEnv(property.expression);
        else if (ts.isPropertyAssignment(property) && property.name.getText(tree) === "VITEST") safe = ts.isStringLiteral(property.initializer) && property.initializer.text === "true";
      }
      return safe;
    };
    const visit = (node: ts.Node): void => {
      if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && names.has(node.expression.text)) {
        launches++;
        const options = node.arguments.at(-1);
        const env = options && ts.isObjectLiteralExpression(options) ? options.properties.find(property => ts.isPropertyAssignment(property) && property.name.getText(tree) === "env") : undefined;
        expect(env && ts.isPropertyAssignment(env) && fixtureEnv(env.initializer), `${file}: ${node.expression.getText(tree)}`).toBe(true);
      }
      // Generated installer harnesses are executable test surface too.
      if (ts.isTemplateExpression(node) && node.getText(tree).includes('from "node:child_process"')) {
        inspect(file, node.head.text + node.templateSpans.map(span => "fixtureValue" + span.literal.text).join(""));
      }
      ts.forEachChild(node, visit);
    };
    visit(tree);
  }
  for (const file of files) inspect(file, readFileSync(resolve(repo, file), "utf8"));
  expect(launches).toBeGreaterThan(0);
});
