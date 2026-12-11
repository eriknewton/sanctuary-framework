import { createHash } from "node:crypto";
import { REVIEWED_FILESYSTEM_CALLS } from "./operator-filesystem-reviewed-calls.js";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, normalize } from "node:path";
import { createRequire } from "node:module";
const ts = createRequire(import.meta.url)("typescript") as typeof import("typescript");

// These roots retain the predecessor inventory's scope and include the Stage A process entry points.
export const ROOT_ENTRIES = [
  "wrap/cli.ts", "wrap/auto-provision.ts", "cli/castle-wall.ts", "cli/castle-wall-custody.ts",
  "cli/castle-wall-observe.ts", "castle-wall/runtime/macos-daemon.ts", "egress-gate/arming-wiring.ts",
  "file-grant/fs-ops.ts", "hub/hub-service.ts", "storage/directory-capability-worker.ts", "storage/operator-fs-worker.ts",
  "cli/castle-wall-boot-daemon.ts",
];
const mutatorName = /^(?:writeFile|appendFile|mkdir|mkdtemp|chmod|chown|lchmod|lchown|rename|unlink|rm|rmdir|copyFile|cp|link|symlink|truncate|open|createWriteStream)(?:Sync)?$/;

/** Conservative call census: delegated filesystem methods remain visible until explicitly classified. */
export function filesystemChanges(root: string): Map<string, string[]> {
  const seen = new Set<string>();
  const changes = new Map<string, string[]>();
  function visit(file: string): void {
    if (seen.has(file)) return;
    seen.add(file);
    const full = join(root, file);
    if (!existsSync(full) || !file.endsWith(".ts")) return;
    const source = ts.createSourceFile(full, readFileSync(full, "utf8"), ts.ScriptTarget.Latest, true);
    const imports: string[] = [];
    const aliases = new Map<string, string>();
    const calls: string[] = [];
    function walk(node: import("typescript").Node): void {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && !node.importClause?.isTypeOnly) {
        const spec = node.moduleSpecifier.text;
        if (spec.startsWith(".")) imports.push(spec);
        if (/^(?:node:)?fs(?:\/promises)?$/.test(spec)) {
          const bindings = node.importClause?.namedBindings;
          if (bindings && ts.isNamedImports(bindings)) for (const entry of bindings.elements) {
            const original = (entry.propertyName ?? entry.name).text;
            if (mutatorName.test(original)) aliases.set(entry.name.text, original);
          }
        }
      }
      if (ts.isExportDeclaration(node) && !node.isTypeOnly && node.moduleSpecifier && ts.isStringLiteral(node.moduleSpecifier) && node.moduleSpecifier.text.startsWith(".")) imports.push(node.moduleSpecifier.text);
      if (ts.isCallExpression(node)) {
        const expression = node.expression;
        if (expression.kind === ts.SyntaxKind.ImportKeyword && node.arguments[0] && ts.isStringLiteral(node.arguments[0]) && node.arguments[0].text.startsWith(".")) imports.push(node.arguments[0].text);
        const name = ts.isIdentifier(expression) ? aliases.get(expression.text) : ts.isPropertyAccessExpression(expression) && mutatorName.test(expression.name.text) ? expression.name.text : undefined;
        const flags = node.arguments[1];
        const readOnlyOpen = name?.startsWith("open") && flags && (ts.isStringLiteral(flags) && ["r", "rs"].includes(flags.text) || flags.getText(source).includes("O_RDONLY") && !/O_CREAT|O_TRUNC|O_WRONLY|O_RDWR/.test(flags.getText(source)));
        if (name && !readOnlyOpen) calls.push(node.getText(source));
      }
      ts.forEachChild(node, walk);
    }
    walk(source);
    if (calls.length) changes.set(file, calls);
    for (const spec of imports) visit(normalize(join(dirname(file), spec)).replace(/\.js$/, ".ts"));
  }
  ROOT_ENTRIES.forEach(visit);
  return changes;
}

// PENDING entries must retain a filesystem change until their later-stage migration is complete.
export const PENDING: Record<string, string> = {
  "broker-mcp/producer-signature.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "castle-wall/liveness/record-store.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "castle-wall/runtime/business-durable-sink.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "cli/agents/runtime.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "cli/audit-chain-export.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "cli/castle-wall-observe.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "config.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "dashboard/v1_1/wiring.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "disclosure/broker/keychain-backend.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "distress/tools.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/drift-guard.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/gate-credential.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/gate-daemon.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/harness-daemon.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/liveness-oracle.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/peer-resolver-daemon.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/pf-anchor.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/release-barrier.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/runtime-fs-plan.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "egress-gate/surrogate-helper-daemon.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "exit/bundle.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "file-grant/fs-ops.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "transparency/emitter.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "wrap/claude-code-allowlist.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "wrap/hermes-posture.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
  "wrap/recovery-key-disclosure.ts": "Remaining filesystem operations require the Stage B or Stage C identity review.",
};

export const ALLOWLIST: Record<string, string> = {
  "storage/custody-lock-scaffold.ts": "Non-root executor for fortress scaffolds; root runtime scaffolds use checked private root-owned directories in /tmp or /run/user/0.",
  "storage/permissions.ts": "Non-root executor for the operator fortress; root dispatches the whole permission walk to the operator helper.",
  "castle-wall/provision/fortress-custody.ts": "Root manifests use /Library/Application Support/Sanctuary/custody-repair only; fortress custody normalization uses checked no-follow descriptors, with no pathname chown or chmod implementation.",
  "castle-wall/provision/rehome.ts": "Calls the descriptor-only custody transfer supplied by wrap/auto-provision.ts for the dedicated /var/sanctuary-agents account and operator restore.",
  "castle-wall/runtime/full-supervision-state.ts": "The operator LaunchAgent owns its supervision directory; construction refuses root before any write.",
  "castle-wall/runtime/macos-audit-producer-state.ts": "Root system path /var/root/Library/Application Support/Sanctuary/CastleWall/audit-producer-chain-state.json; other destinations use declared operator custody.",
  "castle-wall/runtime/macos-daemon.ts": "Root system paths /Library/Application Support/Sanctuary for global pins and active discovery; fortress paths use the existing fortress owner contract, other opens are read-only.",
  "cli/castle-wall-boot-runtime.ts": "Root boot-runtime snapshots under /Library/Application Support/Sanctuary/boot-runtime; staging and removal remain within that system custody.",
  "cli/castle-wall-boot.ts": "Root LaunchDaemon plist under /Library/LaunchDaemons; fortress socket removal uses the operator helper.",
  "cli/castle-wall-full-agent-state.ts": "Operator LaunchAgent supervision/full-agent.json; every mutating entry requires a non-root process.",
  "cli/castle-wall-full-agent.ts": "Operator LaunchAgent in the operator Library/LaunchAgents directory and fortress logs; command admission refuses root.",
  "cli/castle-wall.ts": "Only read-only opens and a non-root legacy public-key descriptor mode repair; all root fortress changes dispatch to the operator helper.",
  "egress-gate/arming-wiring.ts": "Root system paths /Library/LaunchDaemons, /var/run/sanctuary-provision.lock and /var/db/sanctuary; dedicated runtime account homes under /var/sanctuary-agents (the /private/var system alias on macOS); fortress removals use the operator helper.",
  "operational/audit-log.ts": "Non-root executor for operator fortress audit namespaces; root mkdir, lock publication, recovery and removal dispatch with the declared createOwner.",
  "storage/cross-process-lock.ts": "Root runtime rendezvous in root-owned /tmp or /run/user/0; target lock files and scaffolds dispatch to the operator helper; raw target operations require non-root.",
  "storage/custody-fs.ts": "Shared executor: root operator writes dispatch before mutation; declared root system paths /Library/Application Support/Sanctuary, /Library/LaunchDaemons and /var/db/sanctuary retain root writes, and custody transfer uses checked descriptors only.",
  "storage/filesystem.ts": "Non-root directory-capability executor for the operator fortress; root claims, deletion and held-directory work use operator workers; other opens are read-only.",
  "storage/fresh-fortress.ts": "Non-root directory-capability executor for fresh operator fortresses; mutating entry points refuse root.",
  "wrap/auto-provision.ts": "Root system /var/root/.sanctuary-rehome-backups, /var/run/sanctuary-provision.lock, /Library/LaunchDaemons and dedicated /var/sanctuary-agents homes; operator source removal and restore publication use the helper, custody transfer and root copy use checked descriptors.",
  "storage/directory-capability-worker.ts": "Non-root executor in a held operator directory; verifies declared real, effective and group identities before requests.",

  "castle-wall/liveness/read-status.ts": "Only read-only descriptor opens; callers supply O_RDONLY flags.",
  "castle-wall/liveness/surface-reader.ts": "Only read-only descriptor opens; callers supply O_RDONLY flags.",
  "intelligence/immune-disk-verifier.ts": "Only read-only descriptor opens; callers supply O_RDONLY flags.",
  "linux-business/profile-selection.ts": "Only read-only descriptor opens; callers supply O_RDONLY flags.",

  "storage/operator-fs-operations.ts": "The executor refuses root before every operation; root callers use the operator process.",
  "agent-native/denial-ledger.ts": "open is the in-memory circuit state transition, with no filesystem access.",
};

/** Every candidate has a disposition, and completed pending entries must be removed. */
export function inventoryFailures(changes: Map<string, string[]>, pending = PENDING, allowlist = ALLOWLIST): string[] {
  const failures: string[] = [];
  for (const file of changes.keys()) if (!pending[file] && !allowlist[file]) failures.push(`Unclassified filesystem change: ${file}`);
  for (const [file, calls] of changes) if (allowlist[file]) {
    for (const call of calls) if (!REVIEWED_FILESYSTEM_CALLS[file]?.includes(createHash("sha256").update(call.replace(/\s+/g, " ")).digest("hex"))) failures.push(`Unreviewed filesystem change: ${file}`);
  }
  for (const file of Object.keys(pending)) if (!changes.has(file)) failures.push(`PENDING has no filesystem change: ${file}`);
  return failures;
}
