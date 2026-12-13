import { createHash } from "node:crypto";
import { REVIEWED_FILESYSTEM_CALLS } from "./operator-filesystem-reviewed-calls.js";
import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join, normalize } from "node:path";
import { createRequire } from "node:module";
const ts = createRequire(import.meta.url)("typescript") as typeof import("typescript");

// These roots retain the predecessor inventory's scope and include the Stage A process entry points.
export const ROOT_ENTRIES = [
  "wrap/cli.ts", "wrap/auto-provision.ts", "cli/castle-wall.ts", "cli/castle-wall-custody.ts",
  "cli/castle-wall-observe.ts", "castle-wall/runtime/macos-daemon.ts", "egress-gate/arming-wiring.ts",
  "hub/hub-service.ts", "storage/directory-capability-worker.ts", "storage/operator-fs-worker.ts",
  "cli/castle-wall-boot-daemon.ts", "cli/uninstall.ts",
];
const fileTool = /^(?:rm|rmdir|mv|cp|ln|chmod|chown|chgrp|mkdir|install|ditto|tar|bsdtar|gtar|setfacl|touch|truncate|dd|rsync|tee|unlink)$/;
const processStarter = /^(?:exec|execSync|execFile|execFileSync|execFileAsync|spawn|spawnSync)$/;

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
    const starters = new Set<string>();
    const processModules = new Set<string>();
    const declarations = new Map<string, import("typescript").Expression>();
    function collect(node: import("typescript").Node): void {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && /^(?:node:)?child_process$/.test(node.moduleSpecifier.text)) {
        const bindings = node.importClause?.namedBindings;
        if (node.importClause?.name) processModules.add(node.importClause.name.text);
        if (bindings && ts.isNamespaceImport(bindings)) processModules.add(bindings.name.text);
        if (bindings && ts.isNamedImports(bindings)) for (const entry of bindings.elements) {
          if (processStarter.test((entry.propertyName ?? entry.name).text)) starters.add(entry.name.text);
        }
      }
      if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer) declarations.set(node.name.text, node.initializer);
      ts.forEachChild(node, collect);
    }
    collect(source);
    const isStarter = (value: import("typescript").Expression): boolean => ts.isIdentifier(value) && starters.has(value.text)
      || ts.isPropertyAccessExpression(value) && ts.isIdentifier(value.expression) && processModules.has(value.expression.text) && processStarter.test(value.name.text);
    let priorSize: number;
    do {
      priorSize = starters.size;
      for (const [name, value] of declarations) {
        if (isStarter(value) || ts.isCallExpression(value) && value.arguments.some(isStarter) || ts.isBinaryExpression(value) && isStarter(value.right)) starters.add(name);
      }
    } while (starters.size !== priorSize);
    function startedFileTool(node: import("typescript").CallExpression): boolean {
      const expression = node.expression;
      const name = ts.isIdentifier(expression) ? expression.text : ts.isPropertyAccessExpression(expression) ? expression.name.text : ts.isCallExpression(expression) && expression.arguments.some(arg => ts.isIdentifier(arg) && starters.has(arg.text)) ? "execFile" : "";
      if (!isStarter(expression) && !starters.has(name) && !/^(?:execFile|spawn)(?:Async|Sync|Fn|Impl)?$/.test(name)) return false;
      let command: import("typescript").Expression | undefined = node.arguments[0];
      const visited = new Set<string>();
      while (command && ts.isIdentifier(command) && declarations.has(command.text) && !visited.has(command.text)) {
        visited.add(command.text);
        command = declarations.get(command.text);
      }
      if (!command) return false;
      if (ts.isStringLiteral(command) || ts.isNoSubstitutionTemplateLiteral(command)) return fileTool.test(basename(command.text.trim().split(/\s+/)[0]!));
      // Dynamic executable selection also needs review because its possible file tools are not known here.
      return command.getText(source) !== "process.execPath";
    }
    function walk(node: import("typescript").Node): void {
      if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier) && !node.importClause?.isTypeOnly) {
        const spec = node.moduleSpecifier.text;
        if (spec.startsWith(".")) imports.push(spec);
        if (/^(?:node:)?fs(?:\/promises)?$/.test(spec)) {
          const bindings = node.importClause?.namedBindings;
        if (node.importClause?.name) processModules.add(node.importClause.name.text);
        if (bindings && ts.isNamespaceImport(bindings)) processModules.add(bindings.name.text);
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
        if (name && !readOnlyOpen || startedFileTool(node)) calls.push(node.getText(source));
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

// Stage C classifies every reachable filesystem change.
export const PENDING: Record<string, string> = {};

export const ALLOWLIST: Record<string, string> = {
  "cli/dashboard-service.ts": "Dashboard service mutations require non-root command admission; uninstall under root performs inspection only.",
  "cli/dashboard-service-state.ts": "Dashboard state mutation is reached only from non-root service operations; root uninstall inspection cannot remove operator state.",
  "cli/castle-wall-watch.ts": "Watch installation, removal and run entry points all refuse root before changing operator files.",
  "cli/castle-wall-watch-collectors.ts": "The dynamic starter selects closed read-only process and service inspection commands; file opens read collector input only.",
  "cli/castle-wall-trust-anchor.ts": "The dynamic executable is the installed signer-client identity query; it does not mutate account files.",
  "wrap/cli.ts": "The dynamic starter opens the operator browser; test execution refuses real browser launch. No filesystem tool is selected.",
  "wrap/hermes-yaml-parse-parity.ts": "The dynamic command runs the selected Python interpreter for a read-only YAML parity probe.",
  "castle-wall/provision/harness-argv.ts": "The dynamic command probes the declared account interpreter through its existing uid wrapper; it performs no filesystem mutation.",
  "wrap/keychain-exec.ts": "The dynamic command is the keychain CLI transport; tests inject the credential store and never start a real keychain command.",
  "operational/process-start-token.ts": "The dynamic executable is a process identity probe with bounded output; no file tool is selected.",
  "egress-gate/exec-runner.ts": "Shared process adapter for declared platform policy and service commands; file tool callers require their own reviewed entry.",
  "castle-wall/runtime/helper-signer.ts": "The dynamic executable is the declared signer client, with key custody owned by the separate signer service.",
  "cli/castle-wall-signer-helper.ts": "The dynamic executable is launchctl for the fixed signer helper service; no account-home file tool is selected.",
  "castle-wall/runtime/linux-daemon.ts": "The dynamic executable is systemctl for service inspection; it is not a filesystem tool.",
  "cli/stable-runtime-path.ts": "The dynamic executable is the chosen Node interpreter with --version, a read-only probe.",
  "wrap/preflight.ts": "The dynamic executor runs read-only platform, identity, listener and developer-tool probes.",
  "cli/doctor.ts": "The dynamic shell executor runs the doctor platform inspection commands; no account-home file mutation is selected.",
  "castle-wall/runtime/linux-upgrade-routes.ts": "The dynamic starter runs the fixed service upgrade lifecycle and daemon preflight, with system destinations supplied by the upgrade plan.",
  "cli/install.ts": "The dynamic executable selection probes installed runtime versions; no account-home file tool is selected.",

  "storage/operator-fs-transfer.ts": "System tar reader starts as source owner, except checked root-only backups; extractor always starts as destination account. Both use explicit minimal environments.",
  "storage/operator-fs-backup.ts": "Root writes only one private archive in its checked backup folder; account tar processes produce and verify the stream. Temporary test backup roots require non-root.",
  "wrap/hermes-posture.ts": "Hermes account configuration in its own home; runHermesPosture refuses real or effective root before any change.",
  "egress-gate/harness-daemon.ts": "The fixed agent harness plist in /Library/LaunchDaemons; filesystem calls are supplied by the root system writer.",
  "egress-gate/pf-anchor.ts": "Root staging directories are exclusively created beneath /var/run; non-root staging uses its own temporary directory.",
  "wrap/recovery-key-disclosure.ts": "Non-root recovery-file staging and directory descriptor mode repair; root creation, publication, cleanup and mode changes use the operator helper.",
  "castle-wall/liveness/record-store.ts": "Non-root liveness publisher executor; root mutations dispatch with the daemon fortress owner and reads use bounded checked descriptors.",
  "egress-gate/release-barrier.ts": "Root hold files and wrapper in /var/db/sanctuary/agent-harness and harness plist in /Library/LaunchDaemons; root hold-directory overrides refuse.",
  "egress-gate/gate-credential.ts": "Root system /var/db/sanctuary/gate-cred; individual files belong to the named gate or agent account and root directory overrides refuse.",
  "egress-gate/liveness-oracle.ts": "Root system /var/db/sanctuary/gate-liveness; token belongs to the named gate account and root directory overrides refuse.",
  "egress-gate/gate-daemon.ts": "Dedicated gate account runtime directory /var/db/sanctuary/gate-runtime/<agent uid>; runEgressGateDaemon refuses root before startup.",
  "egress-gate/peer-resolver-daemon.ts": "Root system /var/db/sanctuary/gate-peer-resolver; socket custody is assigned to the declared gate account and root directory overrides refuse.",
  "egress-gate/surrogate-helper-daemon.ts": "Root system /var/db/sanctuary/gate-surrogate; sockets use declared gate and operator identities and root directory overrides refuse.",
  "egress-gate/drift-guard.ts": "Root staging directories are exclusively created beneath /var/run; non-root staging uses its own temporary directory.",
  "egress-gate/runtime-fs-plan.ts": "Root system layout confined to /var/db/sanctuary, including the declared gate account runtime subdirectory.",
  "disclosure/broker/keychain-backend.ts": "The login account broker keychain directory; KeychainBackend construction refuses real or effective root.",
  "castle-wall/runtime/business-durable-sink.ts": "The non-root Business consumer private directory; createBusinessDurableSink refuses real or effective root before opening it.",
  "file-grant/fs-ops.ts": "Read-only source and ACL descriptors, plus non-root macOS ACL link operations; root grant-tree and ACL changes dispatch to the operator helper.",

  "storage/custody-lock-scaffold.ts": "Non-root executor for fortress scaffolds; root runtime scaffolds use checked private root-owned directories in /tmp or /run/user/0.",
  "storage/permissions.ts": "Non-root executor for the operator fortress; root dispatches the whole permission walk to the operator helper.",
  "castle-wall/provision/fortress-custody.ts": "Root manifests use /Library/Application Support/Sanctuary/custody-repair only; fortress custody normalization uses checked no-follow descriptors, with no pathname chown or chmod implementation.",
  "castle-wall/provision/rehome.ts": "Calls account-owned transfer and read-only ownership verification supplied by wrap/auto-provision.ts, including rollback.",
  "castle-wall/runtime/full-supervision-state.ts": "The operator LaunchAgent owns its supervision directory; construction refuses root before any write.",
  "castle-wall/runtime/macos-audit-producer-state.ts": "Root system path /var/root/Library/Application Support/Sanctuary/CastleWall/audit-producer-chain-state.json; other destinations use declared operator custody.",
  "castle-wall/runtime/macos-daemon.ts": "Root system paths /Library/Application Support/Sanctuary for global pins and active discovery; fortress paths use the existing fortress owner contract, other opens are read-only.",
  "cli/castle-wall-boot-runtime.ts": "Root boot-runtime snapshots under /Library/Application Support/Sanctuary/boot-runtime; ditto copies into that root-only snapshot hierarchy, and staging and removal remain there.",
  "cli/castle-wall-boot.ts": "Root LaunchDaemon plist under /Library/LaunchDaemons; fortress socket removal uses the operator helper.",
  "cli/castle-wall-full-agent-state.ts": "Operator LaunchAgent supervision/full-agent.json; every mutating entry requires a non-root process.",
  "cli/castle-wall-full-agent.ts": "Operator LaunchAgent in the operator Library/LaunchAgents directory and fortress logs; command admission refuses root.",
  "cli/castle-wall.ts": "Only read-only opens and a non-root legacy public-key descriptor mode repair; all root fortress changes dispatch to the operator helper.",
  "egress-gate/arming-wiring.ts": "Root system paths /Library/LaunchDaemons, /var/run/sanctuary-provision.lock and /var/db/sanctuary; only the gate home entry is created in its checked root-owned parent; every change inside the home and runtime state directory dispatches as the gate, and fortress removals dispatch as the operator.",
  "operational/audit-log.ts": "Non-root executor for operator fortress audit namespaces; root mkdir, lock publication, recovery and removal dispatch with the declared createOwner.",
  "storage/cross-process-lock.ts": "Root runtime rendezvous in root-owned /tmp or /run/user/0; target lock files and scaffolds dispatch to the operator helper; raw target operations require non-root.",
  "storage/lock-runtime.ts": "Root runtime rendezvous in checked private root-owned /tmp or /run/user/0; target directory creation dispatches to the operator helper.",
  "storage/master-write-barrier.ts": "Process-owned Unix domain socket listeners and guards inside the checked private invoking-uid runtime directory.",
  "storage/custody-fs.ts": "Shared executor: root operator writes dispatch before mutation; declared root system paths /Library/Application Support/Sanctuary, /Library/LaunchDaemons and /var/db/sanctuary retain root writes, and custody transfer uses checked descriptors only.",
  "storage/filesystem.ts": "Non-root directory-capability executor for the operator fortress; root claims, deletion and held-directory work use operator workers; other opens are read-only.",
  "storage/fresh-fortress.ts": "Non-root directory-capability executor for fresh operator fortresses; mutating entry points refuse root.",
  "wrap/auto-provision.ts": "Root system backup records, provision lock, LaunchDaemon plist and the account home entry in its checked root-owned base; the log mkdir child starts as its declared owner. All account tree operations dispatch by owner; legacy copy and ownership code requires non-root.",
  "storage/directory-capability-worker.ts": "Non-root executor in a held operator directory; verifies declared real, effective and group identities before requests.",

  "castle-wall/liveness/read-status.ts": "Only read-only descriptor opens; callers supply O_RDONLY flags.",
  "castle-wall/liveness/surface-reader.ts": "Only read-only descriptor opens; callers supply O_RDONLY flags.",
  "intelligence/immune-disk-verifier.ts": "Only read-only descriptor opens; callers supply O_RDONLY flags.",
  "linux-business/profile-selection.ts": "Only read-only descriptor opens; callers supply O_RDONLY flags.",

  "storage/operator-fs-home.ts": "Root creates only the home entry inside a checked root-owned parent and assigns that new opened directory to the account; existing homes are read-only checks.",
  "storage/operator-fs-runtime.ts": "Read-only descriptor checks of installed helper files; all executable copies and cleanup dispatch to the operator helper.",
  "storage/operator-fs-tree.ts": "Root may fingerprint its own checked backups; recursive removal refuses root and executes only in the account helper.",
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
