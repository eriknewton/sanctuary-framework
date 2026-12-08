/** Every presented operator bearer goes through the single credential verifier. */
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import ts from "typescript";
import { expect, it } from "vitest";

it("has no presented operator-token comparison outside OperatorCredential", () => {
  const root = resolve("src");
  const files: string[] = [];
  const comparisons = new Set<ts.SyntaxKind>([ts.SyntaxKind.EqualsEqualsToken, ts.SyntaxKind.EqualsEqualsEqualsToken, ts.SyntaxKind.ExclamationEqualsToken, ts.SyntaxKind.ExclamationEqualsEqualsToken]);
  const namesExpectedCredential = (node: ts.Node): boolean => {
    if (ts.isIdentifier(node) && ["authToken", "auth_token"].includes(node.text)) return true;
    if (ts.isPropertyAccessExpression(node) && node.expression.kind === ts.SyntaxKind.ThisKeyword && node.name.text === "credential") return true;
    return ts.forEachChild(node, namesExpectedCredential) === true;
  };
  function walk(path: string) { for (const item of readdirSync(path, { withFileTypes: true })) { const child = join(path, item.name); if (item.isDirectory()) walk(child); else if (child.endsWith(".ts")) files.push(child); } }
  walk(root);
  for (const file of files) {
    if (file.endsWith("/http/operator-credential.ts")) continue;
    const source = readFileSync(file, "utf8");
    // Parse call arguments, so splitting a comparison across lines cannot evade the census.
    if (/constantTimeEquals|timingSafeEqual|authToken|auth_token|credential/.test(source)) {
      const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true);
      const visit = (node: ts.Node): void => {
        if (ts.isCallExpression(node) && /(?:constantTimeEquals|timingSafeEqual)$/.test(node.expression.getText(tree))) {
          expect(node.arguments.map(arg => arg.getText(tree)).join(" "), file).not.toMatch(/authToken|auth_token|credential/);
        }
        if (ts.isBinaryExpression(node) && comparisons.has(node.operatorToken.kind) && namesExpectedCredential(node)) {
          const operands = [node.left, node.right];
          // Presence, raw-input type and the existing auto/empty sentinels select configuration; they do not authenticate a presented token.
          const configuration = operands.some(value => value.kind === ts.SyntaxKind.NullKeyword || ts.isIdentifier(value) && value.text === "undefined" || ts.isTypeOfExpression(value) || ts.isStringLiteral(value) && ["auto", ""].includes(value.text));
          expect(configuration, `${file}: ${node.getText(tree)}`).toBe(true);
        }
        ts.forEachChild(node, visit);
      };
      visit(tree);
    }
    expect(source, file).not.toMatch(/private authToken\s*:\s*string/);
  }
  const verifier = readFileSync(join(root, "http/operator-credential.ts"), "utf8");
  expect(verifier).toContain('createHash("sha256").update(presented)');
  expect(verifier).toContain("matches(presented: string): boolean");
});
