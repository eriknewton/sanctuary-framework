import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";

it("effective-identity sections have synchronous bodies and synchronous callback types", () => {
  const path = fileURLToPath(new URL("../../src/storage/operator-fs-parent.ts", import.meta.url));
  const source = ts.createSourceFile(path, readFileSync(path, "utf8"), ts.ScriptTarget.Latest, true);
  const failures: string[] = [];
  const visit = (node: ts.Node): void => {
    if (ts.isFunctionDeclaration(node) && node.body && node.body.getText(source).includes("process.seteuid")) {
      if (node.modifiers?.some(modifier => modifier.kind === ts.SyntaxKind.AsyncKeyword)) failures.push("asynchronous identity section");
      const body = (child: ts.Node): void => { if (ts.isAwaitExpression(child)) failures.push("identity section contains await"); ts.forEachChild(child, body); };
      body(node.body);
      expect(node.parameters.find(parameter => parameter.name.getText(source) === "action")?.type?.getText(source)).toBe("() => undefined");
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  expect(failures).toEqual([]);
  expect(readFileSync(new URL("../../src/storage/custody-fs.ts", import.meta.url), "utf8")).not.toContain("withOwnerEffectiveIdentity");
});
