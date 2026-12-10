#!/usr/bin/env node
/**
 * Sanctuary MCP Server: CLI Entry Point
 *
 * Starts the Sanctuary MCP server and connects it to the appropriate transport.
 *
 * Usage:
 *   sanctuary-mcp-server                     # stdio transport (default)
 *   sanctuary-mcp-server dashboard            # standalone dashboard (persistent HTTP)
 *   sanctuary-mcp-server --dashboard          # enable principal dashboard alongside MCP
 *
 * Environment variables override CLI flags. See --help for full list.
 */

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createSanctuaryServer } from "./index.js";
import { CUSTODY_RELEASE_FAILURE_MESSAGE } from "./cli/custody-release-message.js";
import { installStdioShutdown } from "./cli/stdio-shutdown.js";
import { refuseMissingMcpChildFortressOrExit } from "./mcp-child-fortress-refusal.js";
import { checkForUpdate, checkForSignedUpdate } from "./update-check.js";
import { printFirstRunNoticeOnce } from "./first-run-notice.js";
import { assertSupportedNodeVersion } from "./cli/node-version.js";
import { extractTopLevelFortressFlag } from "./cli/top-level-fortress.js";
import { SUPERVISOR_KEY_FD_ENV } from "./supervisor/spawn-launcher.js";
import { createRequire } from "node:module";
import { basename } from "node:path";
import { argvTokenForDisplay, consumeFlagValue } from "./cli/argv.js";
export { TOP_LEVEL_SUBCOMMANDS } from "./cli/subcommands.js";

const require = createRequire(import.meta.url);
// Must match hermesPackageRootFromEntry in cli/hermes-memory.ts, which locates this same package.json's folder.
const { version: PKG_VERSION } = require("../package.json");

/**
 * Fallback exit deadline for the broker daemon's clean shutdown. If the
 * stand-down audit flush wedges on a storage backend that never settles, the
 * SIGTERM/SIGINT handler would otherwise hang forever (the signal listener
 * suppresses Node's default termination). The watchdog forces `process.exit(0)`
 * after this window so the daemon dies promptly instead of waiting for an OS
 * SIGKILL. Generous enough that a healthy flush always finishes first.
 */
const BROKER_SHUTDOWN_WATCHDOG_MS = 5000;

/**
 * Set once dispatch commits to starting a server (the broker server, the MCP
 * server, or the standalone dashboard). A rejection after that point is a start
 * failure, so the top-level handler keeps the start-failure message even when
 * the cause is a custody release failure. CLI commands, including protect and
 * wrap when they start a dashboard as part of their work, get the
 * committed-work line, which only claims work they already reported.
 */
let serverBootStarted = false;
let dashboardToStopOnFailure: { stop(): Promise<void> } | undefined;

async function main(): Promise<void> {
  // This facade dispatches before environment promotion, custody resolution, or ordinary boot.
  if (process.argv[2] === "hermes-memory-client") {
    try {
      const { hermesMemoryClientMain } = await import("./hermes-memory-client/index.js");
      const code = await hermesMemoryClientMain(process.argv.slice(3), PKG_VERSION);
      process.exit(code);
    } catch {
      // Fixed, content-free failure: import and startup failures cannot reach ordinary boot.
      process.exit(70);
    }
  }

  assertSupportedNodeVersion();

  // Parse CLI flags
  const invokedAs = basename(process.argv[1] ?? "");
  let args = process.argv.slice(2);
  if (
    invokedAs === "verify-exit-bundle" ||
    invokedAs === "import-exit-bundle"
  ) {
    args = [invokedAs, ...args];
  }

  if (args[0] === "hermes") {
    // The Hermes owner verbs dispatch here, before environment promotion, custody resolution or ordinary boot.
    const { hermesPackageRootFromEntry, runHermesMemory } = await import("./cli/hermes-memory.js");
    // Only recover-save goes to its own module; help, the owner verbs and an unknown command go to the owner
    // module, so a mistyped verb gets the hermes usage and the closing line, never recover-save's help.
    if (args[1] !== "recover-save") {
      // This module's own URL (src/cli.ts or dist/cli.js, one folder below the package root) locates the package.
      return drainAndExit(await runHermesMemory({ argv: args.slice(1), packageVersion: PKG_VERSION,
        packageRoot: hermesPackageRootFromEntry(import.meta.url), invokedEntry: process.argv[1] }));
    }
    const { runHermesRecoverSave } = await import("./cli/hermes-recover-save.js");
    return drainAndExit(await runHermesRecoverSave({ argv: args.slice(1) }));
  }

  if (args[0] === "hermes-memory-bridge") {
    if (args.length === 1 || args.slice(1).some((arg) => arg === "--help" || arg === "-h")) {
      process.stdout.write("Usage: sanctuary hermes-memory-bridge run --relay-fd <fd>\n");
      return drainAndExit(0);
    }
    const { hermesBridgeMain } = await import("./hermes-memory-bridge/index.js");
    const code = await hermesBridgeMain({
      argv: args.slice(1),
      env: process.env,
      stderr: process.stderr,
    });
    return drainAndExit(code);
  }

  // v1.3.3 fix (F-1.3.2-N-001): honor the top-level --fortress flag for
  // state I/O. Pre-fix, `sanctuary --fortress <path> <subcommand>`
  // silently ignored BOTH the flag and the subcommand (dispatch matched
  // on args[0]) and booted the MCP server against ~/.sanctuary. Honoring
  // means promoting the flag to SANCTUARY_STORAGE_PATH before any
  // dispatch or env promotion below; every state I/O path already honors
  // that variable end-to-end (config.ts). The operator-typed flag wins
  // over both env vars. A malformed flag fails loud instead of being
  // ignored ("never silently degrade").
  const fortressFlag = extractTopLevelFortressFlag(args);
  if (fortressFlag.error) {
    // SAFETY: stderr / stdout is the operator-facing CLI channel; no logger module is in scope yet.
    console.error(`sanctuary: ${fortressFlag.error}`);
    process.exit(1);
  }
  if (fortressFlag.fortressPath !== undefined) {
    process.env.SANCTUARY_STORAGE_PATH = fortressFlag.fortressPath;
    // Keep the operator-friendly alias coherent for subcommands and child
    // processes that read SANCTUARY_FORTRESS_PATH directly.
    process.env.SANCTUARY_FORTRESS_PATH = fortressFlag.fortressPath;
  }
  args = fortressFlag.args;

  if (await handleHelpEarly(args)) {
    process.exit(0);
  }
  let passphrase = process.env.SANCTUARY_PASSPHRASE;

  // Launch-path alias precedence must match sessionBindingLaunchEntries in cli/doctor.ts.
  //
  // v1.1.2 hotfix (Finding W): the MCP-server-boot path documents
  // SANCTUARY_FORTRESS_PATH as an operator-friendly alias for
  // SANCTUARY_STORAGE_PATH (see help text below) but pre-fix never
  // promoted the env var, so a fortress persisted via `sanctuary wrap
  // --fortress <path>` never reached resolveStoragePath() / config.ts on
  // harness restart. Promote here once, before any subcommand or boot
  // path reads either var. Idempotent on re-run; STORAGE_PATH wins when
  // both are set.
  if (
    process.env.SANCTUARY_FORTRESS_PATH &&
    !process.env.SANCTUARY_STORAGE_PATH
  ) {
    process.env.SANCTUARY_STORAGE_PATH = process.env.SANCTUARY_FORTRESS_PATH;
  }

  // Check for subcommands first
  if (args[0] === "dashboard") {
    serverBootStarted = true;
    await runStandaloneDashboard(args.slice(1), fortressFlag.fortressPath !== undefined);
    return;
  }

  if (args[0] === "install") {
    const { runInstallCommand } = await import("./cli/install.js");
    const code = await runInstallCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "protect" || args[0] === "wrap") {
    // Phase S1 supervisor handoff (codex R3-H1): when launched BY the
    // split-process supervisor, the transient master key arrives on an
    // inherited one-shot fd (never env/argv). Consume + close it at the
    // earliest point so it cannot linger for a same-uid `/proc/<pid>/fd` race,
    // and FAIL CLOSED in supervisor mode: never silently fall through to the
    // passphrase/keychain path. Threading the raw master into wrap custody
    // (`establishWrapCustody`) is the drill-gated last mile (S1 acceptance is
    // Erik-present on the signing host); until that lands, supervisor mode
    // refuses rather than running an unintended custody path.
    if (process.env[SUPERVISOR_KEY_FD_ENV] !== undefined) {
      const { readSupervisorTransientKey } = await import("./supervisor/spawn-launcher.js");
      let transientKey: Uint8Array | null = null;
      try {
        transientKey = readSupervisorTransientKey();
      } catch (err) {
        // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
        console.error(`\n  Sanctuary wrap: supervisor key handoff failed`);
        console.error(`  ${(err as Error).message}\n`);
        process.exit(2);
      }
      // Drain succeeded: zero our copy immediately (the master-unlock wiring is
      // the drill last mile; we do NOT proceed on a half-wired custody path).
      if (transientKey) transientKey.fill(0);
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error(
        `\n  Sanctuary wrap: supervised launch detected (${SUPERVISOR_KEY_FD_ENV}).` +
          `\n  Transient-key custody establishment is the Erik-present S1 acceptance` +
          `\n  drill's last mile and is not yet wired into wrap custody. Refusing to` +
          `\n  boot on a fallback credential path. (Build: split-process supervisor,` +
          `\n  socket auth, idempotency, and rotation guards are complete + tested.)\n`,
      );
      process.exit(2);
    }
    const {
      isWrapCliRefusal,
      parseWrapArgs,
      registerProcessShutdownCleanup,
      runWrap,
      wrapCliRefusalExitCode,
    } = await import("./wrap/cli.js");
    const opts = parseWrapArgs(args.slice(1));
    if (args[0] === "protect") opts.protectCommand = true;
    // Dashboard-fold PR-4 (ratified decision 1): inject the ONE main
    // dashboard's in-process starter. `runWrap` detects-and-reuses a live
    // main dashboard for the fortress and only calls this when none exists.
    // The closure lives HERE because wrap/cli must not import
    // dashboard-standalone itself (that edge would introduce a new import
    // cycle; see test/structure/import-cycle-baseline.test.ts).
    let ownedDashboard: { stop(): Promise<void> } | undefined;
    try {
      await runWrap(opts, {
        startOwnedDashboard: async ({ storagePath, port, passphrase }) => {
          const { startStandaloneDashboard } = await import(
            "./dashboard-standalone.js"
          );
          ownedDashboard = await startStandaloneDashboard({
            storagePath,
            port,
            ...(passphrase !== undefined ? { passphrase } : {}),
            // Fix round 1, F1 (ratified decision 2): a protect-started
            // dashboard must never sit tokenless-open on the folded read
            // routes. When no source configures dashboard.auth_token, the
            // boot mints one (and prints it as "Operator token:"); a
            // configured token always wins. Loopback auto-auth after unlock
            // keeps the browser UX.
            mintAuthTokenIfAbsent: true,
            // The host contract must match StandaloneDashboardOptions.processLifecycle in dashboard-standalone.ts.
            processLifecycle: { registerCleanup: registerProcessShutdownCleanup },
          });
          // The standalone boot binds exactly the requested loopback port (no
          // silent walk) and writes the tenant's runtime.json itself — the
          // single production writer.
          return { url: `http://127.0.0.1:${port}`, port };
        },
      });
    } catch (err) {
      const refusalExitCode = isWrapCliRefusal(err) ? wrapCliRefusalExitCode(err) : undefined;
      if (!isWrapCliRefusal(err)) {
        dashboardToStopOnFailure = ownedDashboard;
        throw err;
      }
      // Known protect/wrap refusals are operator outcomes, not MCP boot
      // failures; printing only the curated sentence keeps remedies visible
      // without exposing an irrelevant module stack.
      process.stderr.write(`\n  ${err.message}\n`);
      // The refusal must remain visible even if stopping the retained dashboard never settles.
      await ownedDashboard?.stop().catch(() => undefined);
      return drainAndExit(refusalExitCode!);
    }
    return;
  }

  if (args[0] === "uninstall") {
    const { runUninstallCommand } = await import("./cli/uninstall.js");
    const code = await runUninstallCommand({ argv: args.slice(1) });
    process.exit(code);
  }

  if (args[0] === "init") {
    const { parseInitArgs, runInit, printInitHelp } = await import(
      "./wrap/init.js"
    );
    try {
      const opts = parseInitArgs(args.slice(1));
      if (opts.helpRequested) {
        printInitHelp();
        process.exit(0);
      }
      await runInit(opts);
      process.exit(0);
    } catch (err) {
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand; print only the error message, never any recovery-key material.
      console.error(`\n  Sanctuary init failed: ${formatCliError(err)}\n`);
      process.exit(1);
    }
  }

  if (args[0] === "export-passphrase") {
    const { runExportPassphrase } = await import("./cli/export-passphrase.js");
    await runExportPassphrase(args.slice(1));
    return;
  }

  if (args[0] === "status") {
    const { runStatusCommand } = await import("./cli/status.js");
    const code = await runStatusCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "session-binding") {
    const { runSessionBindingCommand } = await import("./cli/session-binding.js");
    const code = await runSessionBindingCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "doctor") {
    const { runDoctorCommand } = await import("./cli/doctor.js");
    const code = await runDoctorCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "check-updates") {
    const { runCheckUpdatesCommand } = await import("./cli/check-updates.js");
    const code = await runCheckUpdatesCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "verify-release") {
    const { runVerifyReleaseCommand } = await import("./cli/verify-release.js");
    // cli.ts passes its own module URL: self mode checks the package this entry runs from.
    const code = await runVerifyReleaseCommand({ argv: args.slice(1), entryModuleUrl: import.meta.url });
    return drainAndExit(code);
  }

  if (args[0] === "completion") {
    const { runCompletionCommand } = await import("./cli/completion.js");
    const code = await runCompletionCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "audit") {
    const { runAuditCommand } = await import("./cli/audit.js");
    const code = await runAuditCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "distress") {
    const { runDistressCommand } = await import("./cli/distress.js");
    const code = await runDistressCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "cortex-export") {
    const { runCortexExportCommand } = await import("./cli/cortex-export.js");
    const code = await runCortexExportCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "generate") {
    const { runGenerateCommand } = await import("./cli/generate.js");
    const code = await runGenerateCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "deploy") {
    const { runDeployCommand } = await import("./cli/deploy.js");
    const code = await runDeployCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "compliance") {
    const { runCompliance } = await import(
      "./compliance/eu_ai_act/cli.js"
    );
    await runCompliance(args.slice(1));
    return;
  }

  if (args[0] === "export-evidence") {
    const { runSnapshotExportCommand } = await import("./evidence-pack/snapshot-export-cli.js");
    const argv = fortressFlag.fortressPath === undefined ? args.slice(1) : [...args.slice(1), "--fortress", fortressFlag.fortressPath];
    return drainAndExit(await runSnapshotExportCommand(argv));
  }

  if (args[0] === "export-evidence-trust") {
    const { runSnapshotTrustCommand } = await import("./evidence-pack/snapshot-trust-cli.js");
    return drainAndExit(await runSnapshotTrustCommand(args.slice(1)));
  }

  if (args[0] === "evidence-pack") {
    const { runEvidencePack } = await import("./evidence-pack/cli.js");
    await runEvidencePack(args.slice(1));
    return;
  }

  if (args[0] === "castle-wall") {
    const code = await runCastleWallCommand(args.slice(1));
    return drainAndExit(code);
  }

  if (args[0] === "secrets") {
    const { runSecretsCommand } = await import("./cli/secrets.js");
    const code = await runSecretsCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "template") {
    const { runTemplateCommand } = await import("./templates/cli.js");
    const code = await runTemplateCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "identity") {
    const { runIdentityCommand } = await import("./cli/identity.js");
    const code = await runIdentityCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "agents" || args[0] === "agent") {
    const { runAgentsCommand } = await import("./cli/agents/index.js");
    const code = await runAgentsCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "exit") {
    const { runExitCommand } = await import("./exit/index.js");
    const code = await runExitCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "federation") {
    const { runFederationCommand } = await import("./cli/federation.js");
    const code = await runFederationCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "file-grant") {
    const { runFileGrantCommand } = await import("./cli/file-grant.js");
    const code = await runFileGrantCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "checkpoint") {
    const { runCheckpointCommand } = await import("./cli/checkpoint.js");
    const code = await runCheckpointCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "results") {
    const { runResultsCommand } = await import("./cli/local-results.js");
    const code = await runResultsCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "local") {
    const { runLocalCommand } = await import("./cli/local-results.js");
    const code = await runLocalCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "memory_ingest") {
    const { runMemoryIngestCommand } = await import("./cli/memory-file.js");
    const code = await runMemoryIngestCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "memory_emit") {
    const { runMemoryEmitCommand } = await import("./cli/memory-file.js");
    const code = await runMemoryEmitCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "memory_transcode") {
    const { runMemoryTranscodeCommand } = await import("./cli/memory-file.js");
    const code = await runMemoryTranscodeCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "memory_transcode_restore") {
    const { runMemoryTranscodeRestoreCommand } = await import("./cli/memory-file.js");
    const code = await runMemoryTranscodeRestoreCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "memory_archive_export") {
    const { runMemoryArchiveExportCommand } = await import("./cli/memory-archive.js");
    const code = await runMemoryArchiveExportCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "memory_archive_import") {
    const { runMemoryArchiveImportCommand } = await import("./cli/memory-archive.js");
    const code = await runMemoryArchiveImportCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "memory_provenance_mark_bad_signer") {
    const { runMemoryProvenanceMarkBadSignerCommand } = await import("./cli/memory-archive.js");
    return drainAndExit(await runMemoryProvenanceMarkBadSignerCommand({ argv: args.slice(1) }));
  }

  if (args[0] === "memory_provenance_clear_bad_signer") {
    const { runMemoryProvenanceClearBadSignerCommand } = await import("./cli/memory-archive.js");
    return drainAndExit(await runMemoryProvenanceClearBadSignerCommand({ argv: args.slice(1) }));
  }

  if (args[0] === "memory_provenance_prune_signers") {
    const { runMemoryProvenancePruneSignersCommand } = await import("./cli/memory-archive.js");
    return drainAndExit(await runMemoryProvenancePruneSignersCommand({ argv: args.slice(1) }));
  }

  if (args[0] === "state_disclose_unattributed") {
    const { runStateDiscloseUnattributedCommand } = await import(
      "./cli/state-disclose.js"
    );
    const code = await runStateDiscloseUnattributedCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "license") {
    const { runLicenseCommand } = await import("./cli/license.js");
    const code = await runLicenseCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "liveness-probe") {
    const { runLivenessProbeCommand } = await import("./cli/liveness-probe.js");
    const code = await runLivenessProbeCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "fleet") {
    const { runFleetCommand } = await import("./cli/fleet.js");
    const code = await runFleetCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "plugin") {
    const { runPluginCommand } = await import("./cli/plugin.js");
    const code = await runPluginCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "nodes") {
    const { runNodesCommand } = await import("./cli/nodes.js");
    const code = await runNodesCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (
    args[0] === "verify-exit-bundle" ||
    args[0] === "import-exit-bundle"
  ) {
    const { runExitCommand } = await import("./exit/index.js");
    const code = await runExitCommand({ argv: args });
    return drainAndExit(code);
  }

  if (args[0] === "reset-passphrase") {
    const { runResetPassphraseCommand } = await import(
      "./cli/reset-passphrase.js"
    );
    const code = await runResetPassphraseCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "rotate-master") {
    const { runRotateMasterCommand } = await import(
      "./cli/rotate-master.js"
    );
    const code = await runRotateMasterCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "sdw-owner") {
    const { runSdwOwnerCommand } = await import("./cli/sdw-owner.js");
    const code = await runSdwOwnerCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "restore-attest") {
    const { runRestoreAttestCommand } = await import(
      "./cli/restore-attest.js"
    );
    const code = await runRestoreAttestCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "intelligence") {
    const { runIntelligenceCommand } = await import(
      "./cli/intelligence.js"
    );
    const code = await runIntelligenceCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "sentinel") {
    const { runSentinelCommand } = await import("./cli/sentinel.js");
    const code = await runSentinelCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "did-web") {
    const { runDidWebCommand } = await import("./cli/did-web.js");
    const code = await runDidWebCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "anomaly") {
    const { runAnomalyCommand } = await import("./cli/anomaly.js");
    const code = await runAnomalyCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "policy") {
    const { runPolicyCommand } = await import("./cli/policy.js");
    const code = await runPolicyCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "auto-trigger") {
    const { runAutoTriggerCommand } = await import("./cli/auto-trigger.js");
    const code = await runAutoTriggerCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "erc8004") {
    const { runErc8004Command } = await import("./cli/erc8004.js");
    const code = await runErc8004Command({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "inbox") {
    const { runInboxCommand } = await import("./cli/inbox.js");
    const code = await runInboxCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "task") {
    const { runTaskCommand } = await import("./cli/task.js");
    const code = await runTaskCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "concierge") {
    const { runConciergeCommand } = await import("./cli/concierge.js");
    const code = await runConciergeCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "transparency") {
    const { runTransparencyCommand } = await import("./cli/transparency.js");
    const code = await runTransparencyCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "verify-transparency") {
    const { runVerifyTransparencyCommand } = await import(
      "./cli/transparency.js"
    );
    const code = await runVerifyTransparencyCommand({ argv: args.slice(1) });
    return drainAndExit(code);
  }

  if (args[0] === "audit-chain") {
    const verb = args[1];
    const subArgs = args.slice(2);
    const wantsHelp = verb === "--help" || verb === "-h" ||
      subArgs.includes("--help") || subArgs.includes("-h");
    if (verb === "export") {
      if (wantsHelp) {
        // SAFETY: stderr / stdout is the operator-facing CLI channel; no logger module in scope.
        console.error(`sanctuary audit-chain export. Dump audit chain records to JSONL.

Usage: sanctuary audit-chain export [--output <path>] [--fortress <path>] [--operator-only]

Options:
  --output <path>        Write JSONL to file (default: stdout)
  --fortress <path>      Override fortress path
  --storage-path <path>  Override state directory
  --operator-only        Acknowledge an operator-chain-only export on a fortress
                         that has a root daemon audit chain (_audit-daemon).
                         Required there; the export otherwise fails closed rather
                         than silently omitting the daemon chain.
  --help, -h             Show this help

Examples:
  sanctuary audit-chain export
  sanctuary audit-chain export --output chain.jsonl --fortress ~/.sanctuary-work
`);
        process.exit(0);
      }
      const { parseExportArgs, runExport } = await import("./cli/audit-chain-export.js");
      const { fortressFlagRefusalText, FORTRESS_FLAG_USAGE_EXIT_CODE } = await import(
        "./cli/argv.js"
      );
      const opts = parseExportArgs(subArgs, process.env);
      // IC-30 fix-round finding #4: check the --fortress/--fortress-path
      // parse result HERE, before calling runExport, so this verb renders
      // the SAME canonical usage-error shape + exit code as every other
      // migrated verb. Without this check, the malformed-flag case fell
      // through to runExport's throw and then to this file's top-level
      // `main().catch(...)`, which prints an unrelated "Sanctuary MCP
      // Server failed to start" message and always exits 1. runExport
      // still throws on `args.error` too (defense in depth for any caller
      // that skips this check), so that fallback text is never actually
      // reached through the real CLI dispatch.
      if (opts.error !== undefined) {
        // SAFETY: stderr is the operator-facing CLI channel; no logger module in scope.
        console.error(fortressFlagRefusalText(opts.error));
        process.exit(FORTRESS_FLAG_USAGE_EXIT_CODE);
      }
      await runExport(opts);
      process.exit(0);
    } else if (verb === "verify") {
      if (wantsHelp) {
        // SAFETY: stderr / stdout is the operator-facing CLI channel; no logger module in scope.
        console.error(`sanctuary audit-chain verify. Verify an exported Sanctuary audit chain.

Usage: sanctuary audit-chain verify --input <path> [--public-key <key>] [--trust-embedded] [--no-strict]

Options:
  --input <path>         JSONL file to verify (required)
  --public-key <key>     Ed25519 public key for signature check (base64url)
  --trust-embedded       Verify checkpoint signatures against embedded keys.
                         Proves internal consistency only, not signer identity.
  --no-strict            Report FAIL findings and exit 10 after verification
  --storage-path <path>  Override state directory
  --help, -h             Show this help

Exit codes:
  0  verification passed
  1  strict verification found one or more findings
 10  --no-strict verification completed with one or more findings

Examples:
  sanctuary audit-chain verify --input chain.jsonl
  sanctuary audit-chain verify --input chain.jsonl --public-key AbCd...
`);
        process.exit(0);
      }
      const { parseVerifyArgs, runVerify } = await import("./cli/audit-chain-verify.js");
      const opts = parseVerifyArgs(subArgs, process.env);
      return drainAndExit(await runVerify(opts));
    } else if (verb === "repair-plan") {
      if (wantsHelp) {
        // SAFETY: stderr / stdout is the operator-facing CLI channel; no logger module in scope.
        console.error(`sanctuary audit-chain repair-plan. Describe a fortress's audit-chain state and what a repair would do.

Read-only. Changes nothing, decides nothing, and needs no authority. Runs
offline against the fortress directory, so it still works on a fortress whose
audit chain prevents the server from starting.

Usage: sanctuary audit-chain repair-plan [--fortress <path>] [--storage-path <path>]

Options:
  --fortress <path>      Fortress path (default: SANCTUARY_STORAGE_PATH, then
                         SANCTUARY_FORTRESS_PATH, then the home fortress)
  --storage-path <path>  Override the state directory
  --help, -h             Show this help

Exit codes:
  0  the chain verifies clean at this privilege; no repair applies
  1  the fortress state could not be read; NO verdict was produced
  2  usage error
  3  findings are present and fully readable here; a plan is printed
  4  part of the evidence was unreadable at this privilege, so the chain has
     NOT been shown to be damaged; re-read with more privilege

Examples:
  sanctuary audit-chain repair-plan
  sanctuary audit-chain repair-plan --fortress ~/.sanctuary-work
`);
        process.exit(0);
      }
      const { runAuditChainRepairPlan } = await import(
        "./cli/audit-chain-repair-plan.js"
      );
      return drainAndExit(await runAuditChainRepairPlan(subArgs));
    } else {
      // SAFETY: stderr / stdout is the operator-facing CLI channel; no logger module in scope.
      console.error(`Usage: sanctuary audit-chain <export|verify|repair-plan> [options]

Commands:
  export       Dump audit chain to JSONL (--output <path>, --storage-path <path>)
  verify       Verify a JSONL export  (--input <path>, --public-key <key>, --no-strict)
  repair-plan  Describe the chain's state and what a repair would do (read-only)
`);
      process.exit(wantsHelp ? 0 : 1);
    }
  }

  if (args[0] === "broker-server") {
    serverBootStarted = true;
    const { openBroker } = await import("./disclosure/broker/open.js");
    const { createBrokerMcpServer } = await import("./broker-mcp/broker-server.js");
    const { loadConfig } = await import("./config.js");
    const { fortressIdFromStoragePath } = await import("./dashboard/v1_1/wiring.js");
    const config = await loadConfig();
    const agentId = process.env.SANCTUARY_AGENT_ID ?? "mcp-host";
    const fortressId =
      process.env.SANCTUARY_FORTRESS_ID ?? fortressIdFromStoragePath(config.storage_path);
    const { broker, auditLog } = await openBroker();
    const server = createBrokerMcpServer(broker, {
      skill: process.env.SANCTUARY_BROKER_SKILL ?? process.env.SANCTUARY_SKILL_NAME ?? agentId,
      agentId,
      identityId: process.env.SANCTUARY_IDENTITY_ID ?? "sanctuary-broker",
      tenantId: process.env.SANCTUARY_TENANT_ID ?? config.storage_path,
      fortressId,
      audience: process.env.SANCTUARY_BROKER_AUDIENCE ?? "sanctuary-broker",
    });
    const { loadOrCreateBrokerProducerSigner } = await import(
      "./broker-mcp/producer-signature.js"
    );
    const producerSigner = await loadOrCreateBrokerProducerSigner(
      config.storage_path,
    );
    const transport = new StdioServerTransport();
    await server.connect(transport);

    // Observability (Option C): periodic process-liveness heartbeat for the
    // long-running broker daemon. A reader (principal-policy/feature-health.ts)
    // turns a MISSING heartbeat in a quiet window into an honest "broker daemon
    // silently died" alarm instead of `unknown`. HONEST SCOPE: this proves only
    // that this daemon PROCESS is alive, NOT that it would correctly mint/deny a
    // token and NOT that the keychain backend is reachable.
    const { startBrokerLivenessHeartbeat } = await import("./broker-mcp/liveness-heartbeat.js");
    const liveness = startBrokerLivenessHeartbeat({
      auditLog,
      fortressId,
      producerSigner,
    });

    // CRITICAL (the #657 false-RED lesson): a clean broker-server shutdown must
    // record an INTENTIONAL stand-down. Without it, every deliberate stop reads
    // as a silent death for the whole digest window. Wire it to SIGTERM / SIGINT
    // AND the transport/server close hook, then exit. `standDown()` is
    // idempotent, so overlapping triggers emit at most one stand-down.
    let shuttingDown = false;
    const shutdownBroker = (exit: boolean): void => {
      if (shuttingDown) return;
      shuttingDown = true;
      // Fire and forget: standDown() resolves even if the append/flush
      // *rejects* (fail toward the alarm), and process.exit owns the lifecycle
      // from here. But standDown() awaits auditLog.flush(), which awaits the
      // pending storage writes; a wedged backend that never SETTLES (neither
      // resolves nor rejects) would hang the flush, so the `.finally` never
      // fires. Installing a SIGTERM/SIGINT listener suppresses Node's default
      // termination, so without a fallback the daemon would hang on the signal
      // until the OS SIGKILLs it after its grace period. Arm a watchdog that
      // forces exit if the stand-down flush does not complete in time. It is
      // `.unref()`ed so it never keeps the event loop alive: a fast clean
      // stand-down still exits promptly via the `.finally` below.
      if (exit) {
        const watchdog = setTimeout(() => {
          // SAFETY: stderr is the operator-facing CLI channel; no logger in scope.
          console.error(
            "Sanctuary Secret Broker: stand-down flush did not complete in " +
            `${String(BROKER_SHUTDOWN_WATCHDOG_MS)}ms; forcing exit.`,
          );
          // Exit NON-ZERO on the watchdog path: a wedged stand-down flush is a
          // DEGRADED shutdown (the stand-down marker may not have been durably
          // written), not a clean one. Reporting it as exit 0 would tell a
          // process supervisor "clean exit" for what is really a storage wedge -
          // an overclaim on the very honesty surface this feature serves. The
          // clean `.finally` path below keeps exit 0.
          process.exit(1);
        }, BROKER_SHUTDOWN_WATCHDOG_MS);
        watchdog.unref();
        void liveness.standDown().finally(() => {
          clearTimeout(watchdog);
          process.exit(0);
        });
        return;
      }
      void liveness.standDown();
    };
    server.onclose = () => shutdownBroker(true);
    process.on("SIGTERM", () => shutdownBroker(true));
    process.on("SIGINT", () => shutdownBroker(true));

    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error("Sanctuary Secret Broker MCP server running (stdio)");
    return;
  }

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--dashboard") {
      process.env.SANCTUARY_DASHBOARD_ENABLED = "true";
    } else if (args[i] === "--allow-plaintext-remote") {
      process.env.SANCTUARY_DASHBOARD_ALLOW_PLAINTEXT_REMOTE = "true";
    } else if (args[i] === "--passphrase" && args[i + 1]) {
      // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
      console.error(
        `  Deprecation: --passphrase is deprecated and will be removed in v1.0.` +
        `\n  Use SANCTUARY_PASSPHRASE env var or \`sanctuary wrap\` (auto-Keychain) instead.`
      );
      passphrase = args[++i];
    } else if (args[i] === "--help" || args[i] === "-h") {
      printHelp();
      process.exit(0);
    } else if (args[i] === "--version" || args[i] === "-v") {
      // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
      console.log(`@sanctuary-framework/mcp-server ${PKG_VERSION}`);
      process.exit(0);
    }
  }

  serverBootStarted = true;
  await refuseMissingMcpChildFortressOrExit();

  const { server, config, cleanup } = await createSanctuaryServer({ passphrase });

  if (config.transport === "stdio") {
    const transport = new StdioServerTransport();
    await server.connect(transport);
    installStdioShutdown(server, cleanup);
    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error(`Sanctuary MCP Server v${config.version} running (stdio)`);
    console.error(`Storage: ${config.storage_path}`);
    console.error("Tools: all registered");

    // One-time zero-outbound-by-default notice (2026-07-05). Fire and
    // forget: fails open on any I/O error and never blocks startup.
    void printFirstRunNoticeOnce(config.storage_path);

    // Non-blocking update check. Fire and forget (checkForUpdate catches
    // all failures internally and never rejects).
    void checkForUpdate(PKG_VERSION);

    // Non-blocking AUTHENTICATED update check. Fetches the signed release
    // manifest from the GitHub Releases channel and verifies it against the
    // PINNED release-signing key, advising only on a verified newer version.
    // Inert (silent) while the pinned key is the all-zero placeholder; it
    // fails closed on any unsigned/wrong-key/tampered/absent manifest. Fire
    // and forget: it catches all failures internally and never rejects.
    void checkForSignedUpdate(PKG_VERSION);
  } else {
    // HTTP transport (future implementation)
    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error("HTTP transport not yet implemented. Use stdio.");
    process.exit(1);
  }
}

/**
 * Standalone Dashboard Mode
 *
 * Starts ONLY the dashboard HTTP server. No MCP server, no stdio transport.
 * This is designed for deployments where the MCP server runs via stdio (e.g.,
 * OpenClaw), but the dashboard needs to persist independently.
 *
 * The standalone dashboard:
 * - Reads from the same ~/.sanctuary/ storage as the MCP server
 * - Shows audit log history, policy status, and baseline profile
 * - Auto-opens in the default browser
 * - Stays alive as a persistent HTTP process (suitable for launchd/systemd)
 *
 * Limitation: Live SSE events (tool calls, injection alerts) require the
 * MCP server and dashboard to be in the same process. In standalone mode,
 * the dashboard shows historical data from the audit log. Live monitoring
 * requires running the dashboard alongside the MCP server (--dashboard flag).
 */
async function runStandaloneDashboard(args: string[], topLevelFortress = false): Promise<void> {
  const { isDashboardServiceVerb, runDashboardServiceCommand } = await import("./cli/dashboard-service.js");
  if (isDashboardServiceVerb(args[0])) {
    // Must match resolveTarget in cli/dashboard-service.ts: promotion preserves the command-line source.
    process.exitCode = await runDashboardServiceCommand(args[0], args.slice(1), topLevelFortress ? { fortressSource: "--fortress" } : {});
    return;
  }
  const serviceMode = args.includes("--service-managed");
  let storagePath: string | undefined;
  let noOpen = false;
  let passphrase = process.env.SANCTUARY_PASSPHRASE;
  let port: number | undefined;
  let host: string | undefined;
  let multi = false;
  let tenant: string | undefined;
  let noConfirm = false;
  let recoveryOut: string | undefined;
  let allowPlaintextRemote = false;
  let allowPark = false;

  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--passphrase" && args[i + 1]) {
      // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
      console.error(
        `  Deprecation: --passphrase is deprecated. Use SANCTUARY_PASSPHRASE env var instead.`
      );
      passphrase = args[++i];
    } else if (args[i] === "--port" && args[i + 1]) {
      port = parseInt(args[++i]!, 10);
    } else if (args[i] === "--host" && args[i + 1]) {
      host = args[++i];
    } else if (args[i] === "--multi") {
      multi = true;
    } else if (args[i] === "--tenant" && args[i + 1]) {
      tenant = args[++i];
    } else if (args[i] === "--no-confirm") {
      noConfirm = true;
    } else if (args[i] === "--allow-plaintext-remote") {
      allowPlaintextRemote = true;
    } else if (args[i] === "--recovery-out" && args[i + 1]) {
      recoveryOut = args[++i];
    } else if (args[i] === "--service-managed") {
      // Service mode is a non-secret boot marker, not authentication authority.
    } else if (args[i] === "--fortress" && args[i + 1] && serviceMode) {
      storagePath = args[++i];
    } else if (args[i] === "--no-open") {
      noOpen = true;
    } else if (args[i] === "--allow-park") {
      // Slice 2 (park-not-exit): opt-in. Set by the supervised LaunchAgent so
      // a locked-no-credential start boots PARKED (listener up, readiness
      // "locked", unlock door live) instead of throwing and crash-looping
      // under KeepAlive. Interactive `sanctuary dashboard` omits this and keeps
      // its loud remediation behavior.
      allowPark = true;
    } else if (args[i] === "--help" || args[i] === "-h") {
      printDashboardHelp();
      process.exit(0);
    }
  }

  // The installed argv always names the standalone approval dashboard, regardless of session defaults.
  if (serviceMode && multi) throw new Error("Dashboard service does not support --multi.");
  if (!serviceMode && (multi || process.env.SANCTUARY_MULTI_DASHBOARD === "true")) {
    const { startMultiDashboardServer } = await import(
      "./dashboard/multi-server.js"
    );
    const { loadConfig } = await import("./config.js");
    const config = await loadConfig();
    const envPort = process.env.SANCTUARY_MULTI_DASHBOARD_PORT;
    const resolvedPort =
      port ?? (envPort ? parseInt(envPort, 10) : undefined);
    const authToken =
      process.env.SANCTUARY_DASHBOARD_AUTH_TOKEN &&
      process.env.SANCTUARY_DASHBOARD_AUTH_TOKEN !== "auto"
        ? process.env.SANCTUARY_DASHBOARD_AUTH_TOKEN
        : undefined;
    const handle = await startMultiDashboardServer({
      ...(resolvedPort !== undefined ? { port: resolvedPort } : {}),
      ...(host !== undefined ? { host } : {}),
      ...(authToken !== undefined ? { authToken } : {}),
      allowPlaintextRemote:
        allowPlaintextRemote || config.dashboard.allow_plaintext_remote,
    });
    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error(
      `Sanctuary multi-agent dashboard running at ${handle.url} (press Ctrl+C to stop).`
    );
    const shutdown = () => {
      // Both settled paths exit, and the rejection handler consumes stop failures.
      void handle.stop().then(() => process.exit(0), () => process.exit(0));
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  if (serviceMode) {
    const { boundDashboardServiceLogs } = await import("./cli/dashboard-service-state.js");
    boundDashboardServiceLogs();
  }
  const { startStandaloneDashboard } = await import("./dashboard-standalone.js");

  const started = await startStandaloneDashboard({
    passphrase,
    port,
    host,
    ...(tenant !== undefined ? { tenant } : {}),
    ...(recoveryOut !== undefined ? { recoveryOut } : {}),
    ...(allowPlaintextRemote ? { allowPlaintextRemote } : {}),
    noConfirm,
    allowPark,
    serviceMode,
    storagePath,
    noOpen,
  });

  if (serviceMode && started.addrInUse()) {
    // A lost listener race is a terminal clean exit for the installed SuccessfulExit=false job.
    const { publishDashboardServiceRefusal } = await import("./cli/dashboard-service-state.js");
    if (storagePath) publishDashboardServiceRefusal(storagePath, "port-taken");
    // SAFETY: this fixed operator diagnostic contains no credential material.
    console.error("Dashboard service stopped because its port is occupied; inspect service-status.");
    return;
  }
  // Keep the process alive. The HTTP server is listening.
  // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
  console.error(`\nSanctuary Dashboard running (standalone mode). Press Ctrl+C to stop.\n`);

  // Graceful shutdown: `startStandaloneDashboard` (dashboard-standalone.ts)
  // already installed its own SIGINT/SIGTERM listeners before returning
  // (`registerStandaloneProcessCleanup` -> `handleStandaloneShutdownSignal`),
  // which awaits every registered cleanup (tenant-runtime unlink, distress
  // listener stop, baseline save) and then exits with 128+signal. Registering
  // a second, synchronous listener here raced it: Node invokes listeners in
  // registration order, so this handler's synchronous `process.exit(0)` ran
  // on the same tick as the async handler's first `await`, killing the
  // process before any cleanup completed and before the async handler's own
  // exit code was ever reached. Do not add a second listener here.
}

function printHelp(): void {
  // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
  console.log(`
@sanctuary-framework/mcp-server v${PKG_VERSION}

Sovereignty infrastructure for agents in the agentic economy.

Usage:
  sanctuary [options]                     # MCP server (stdio)
  sanctuary init [opts]                   # Create a fresh fortress
  sanctuary dashboard [opts]              # Standalone dashboard
  sanctuary status [opts]                 # Daemon status over the /v1 API
  sanctuary doctor [opts]                 # Local environment diagnostic
  sanctuary session-binding <cmd>         # Default binding for the next start
  sanctuary check-updates                 # Explicitly check for updates
  sanctuary verify-release [opts]         # Check an install against the signed release
  sanctuary completion <bash|zsh|fish>    # Emit shell completion
  sanctuary audit search [opts]           # Search local audit log
  sanctuary checkpoint <cmd> [opts]       # Local encrypted memory checkpoints
  sanctuary results <cmd> [opts]          # Local model task results
  sanctuary local log <cmd> [opts]        # Local task operator log
  sanctuary memory_ingest [opts]          # Mirror harness memory into SDW
  sanctuary memory_emit [opts]            # Emit harness memory from SDW
  sanctuary memory_archive_export [opts]  # Export one SDW archive through Exit V2
  sanctuary state_disclose_unattributed [opts]
                                          # Tier-1: disclose one entry whose writer cannot be established
  sanctuary memory_archive_import [opts]  # Import one SDW archive through Exit V2
  sanctuary memory_transcode [opts]       # Project memory into another harness format
  sanctuary memory_transcode_restore [opts] # Restore an exact transcode source archive
  sanctuary hermes-memory-client
  sanctuary hermes-memory-bridge run --relay-fd <fd>
                                          # Run the Hermes memory relay child
  sanctuary transparency <cmd> [opts]     # Signed enforcement checkpoints
  sanctuary verify-transparency [opts]    # Verify a checkpoint chain offline
  sanctuary generate systemd [opts]       # Emit systemd service unit
  sanctuary deploy operator-cloud plan    # Emit operator-cloud deploy skeleton
  sanctuary install [opts]                # Resumable agent-guided install plan
  sanctuary protect [opts]                 # Protect an agent in one command
  sanctuary wrap [opts]                   # (alias for protect)
  sanctuary uninstall [opts]              # Remove installed enforcement footprint; preserve operator data
  sanctuary export-passphrase             # Print this host's fortress credential

Options:
  --fortress <path>    Fortress directory for state I/O (default:
                       ~/.sanctuary). Wins over SANCTUARY_STORAGE_PATH
                       and SANCTUARY_FORTRESS_PATH. Place it before the
                       subcommand: sanctuary --fortress <path> <cmd>
  --dashboard          Enable the Principal Dashboard (web UI)
  --help, -h           Show this help
  --version, -v        Show version

Subcommands:
  init                 Create a fresh fortress at a chosen path. Pairs
                       with --fortress to keep multiple fortresses
                       isolated on one host.
                       Use "sanctuary init --help" for options.

  install              Emit one observed-state next action for a shell-capable
                       installing agent. Supports memory and full profiles;
                       never emits recovery secrets.
                       Use "sanctuary install --help" for options.

  protect              Protect an agent and start the dashboard in one command.
                       Opens the fortress with the custody factor already
                       enrolled on this host; generates a passphrase only for a
                       fortress that has no custody yet. Auto-opens the browser.
                       Use "sanctuary protect --help" for options.

  wrap                 (alias for protect)

  uninstall            Remove Sanctuary's installed enforcement footprint
                       while preserving fortress state and keys. Reports
                       residue that needs sudo, host app action, or reboot.
                       Use "sanctuary uninstall --help" for options.

  dashboard            Start the dashboard as a standalone HTTP server.
                       Reads from the same storage as the MCP server.
                       Use "sanctuary dashboard --help" for options.
                       Pass --multi to render the multi-tenant overview.

  status               Report daemon status (version, listener,
                       federation, identity, Castle Wall) over the
                       /v1 API. Use "sanctuary status --help" for options.

  doctor               Run read-only local health diagnostics.
                       Use "sanctuary doctor --help" for options.

  check-updates        Explicitly check npmjs.org / GitHub Releases for a
                       newer version, right now, regardless of the
                       zero-outbound default. Sanctuary makes no unrequested
                       outbound connection otherwise.
                       Use "sanctuary check-updates --help" for options.

  verify-release       Check an install of this package against the signed
                       release record (npm provenance and the release
                       manifest), file by file. Fetches only that version's
                       records, only when run. Use --target <dir> to check
                       another install from a copy you already trust.
                       Use "sanctuary verify-release --help" for options.

  completion           Emit shell completion for bash, zsh, or fish.

  audit                Search local audit history.
                       Use "sanctuary audit --help" for options.

  checkpoint           Create, list, show, prune, and restore local encrypted
                       memory checkpoints. Use "sanctuary checkpoint --help"
                       for options.

  memory_ingest        Manually mirror Claude Code or Codex memory files into the
                       encrypted SDW vault without touching the source dir.
                       Use "sanctuary memory_ingest --help" for options.

  memory_archive_export
                       Export one completed SDW archive through Exit V2 after
                       Tier-1 approval; a local OS dialog confirms key custody.
                       Use "sanctuary memory_archive_export --help" for options.

  memory_archive_import
                       Import one Exit V2 SDW archive after Tier-1 approval;
                       a local OS dialog reads hidden recovery material.
                       Use "sanctuary memory_archive_import --help" for options.

  memory_emit          Manually emit Claude Code or Codex memory files from the SDW
                       vault into an output dir. Existing files are refused.
                       Use "sanctuary memory_emit --help" for options.

  memory_transcode     Manually create a plaintext cross-harness projection plus
                       an encrypted exact-source recovery archive. This is not sync.
                       Use "sanctuary memory_transcode --help" for options.

  hermes               recover-save --fortress <dir> [--apply]: recover an unfinished save.
                       memory-report, memory-show, memory-delete: owner tools for the
                       Hermes fortress, run with the Hermes memory relay stopped.
                       Use "sanctuary hermes <command> --help" for options.

  hermes-memory-client
    Scoped memory client for the Hermes memory relay. Launched by Hermes.

  hermes-memory-bridge
                       Run the private Hermes memory bridge child on the inherited
                       relay fd. This command is launched by the relay supervisor.

  memory_transcode_restore
                       Restore exact source files from a completed encrypted
                       transcode archive. This is not sync.
                       Use "sanctuary memory_transcode_restore --help" for options.

  distress             Emit a distress signal through the reserved habeas
                       lane (operator test verb; same path the agent uses).
                       Use "sanctuary distress --help" for options.

  cortex-export        Export Castle Wall enforcement decisions to a security
                       console as a frozen metadata-only event stream (local by
                       default; outbound push is Tier-1 gated + pinned).
                       Use "sanctuary cortex-export --help" for options.

  transparency         Emit and export signed enforcement checkpoints
                       (verifiable evidence the wall is enforcing).
                       Use "sanctuary transparency --help" for options.

  verify-transparency  Verify an exported checkpoint chain offline, or
                       against the live audit log with --against-log.
                       Use "sanctuary verify-transparency --help" for options.

  generate             Emit local deployment templates.
                       Use "sanctuary generate --help" for options.

  deploy               Emit provider-neutral deployment skeletons.
                       Use "sanctuary deploy --help" for options.

  identity             Inspect the active identity (DID, public key).
                       Use "sanctuary identity --help" for options.

  template             Manage policy templates (list, init).
                       Use "sanctuary template --help" for options.

  agents               List / inspect tenants on a multi-agent host.
                       Use "sanctuary agents --help" for options.

  exit                 Export, verify, and import SANCTUARY_EXIT_BUNDLE_V1
                       bundles. Use "sanctuary exit --help" for options.

  export-passphrase    Print the credential this host holds for the fortress
                       to stdout after confirmation: the stored passphrase when
                       one unlocks this fortress, otherwise the enrolled
                       OS-keyring custody factor. Use this to back up.

  castle-wall          Inspect Castle Wall CLI commands.
                       Use "sanctuary castle-wall --help" for options.

  reset-passphrase     Recover a fortress whose passphrase has been lost
  rotate-master        Rotate the fortress master key (re-encrypts all data;
                       interactive-only; "sanctuary rotate-master --help")
  sdw-owner            Inspect, explicitly claim, or atomically transfer the
                       one-owner-per-fortress SDW binding.
                       or corrupted. Three modes: shares (M-of-N
                       reconstruction), guardian (federation quorum), or
                       nuke (destroys all state, fresh start).
                       Use "sanctuary reset-passphrase --help" for options.

Environment variables:
  SANCTUARY_STORAGE_PATH            State directory (default: ~/.sanctuary)
  SANCTUARY_SESSION_IDENTITY_ID  Identity this server's session acts as; overrides default binding
  SANCTUARY_FORTRESS_PATH           Operator-friendly alias for STORAGE_PATH
  SANCTUARY_PASSPHRASE              Key derivation passphrase
  SANCTUARY_RECOVERY_OUT            Init recovery-key plaintext output path
  SANCTUARY_DASHBOARD_ENABLED       "true" to enable dashboard
  SANCTUARY_DASHBOARD_PORT          Dashboard port (default: 3501)
  SANCTUARY_DASHBOARD_AUTH_TOKEN    Bearer token or "auto"
  SANCTUARY_DASHBOARD_ALLOW_PLAINTEXT_REMOTE
                                      "true" allows plaintext remote dashboard
  SANCTUARY_WEBHOOK_ENABLED         "true" to enable webhook approvals
  SANCTUARY_WEBHOOK_URL             Webhook target URL
  SANCTUARY_WEBHOOK_SECRET          HMAC-SHA256 shared secret
  SANCTUARY_UPDATE_CHECK            "1" to opt in to the startup update check
                                      and wrap's pinned-version registry probe.
                                      Sanctuary makes NO unrequested outbound
                                      connection by default (zero-outbound);
                                      run "sanctuary check-updates" any time
                                      to check on demand regardless of this
                                      setting.
  SANCTUARY_NO_UPDATE_CHECK         "1" is a back-compat alias that also keeps
                                      the above checks off (cannot force them
                                      on)

For more info: https://github.com/eriknewton/sanctuary-framework
`);
}

function printDashboardHelp(): void {
  // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
  console.log(`
@sanctuary-framework/mcp-server v${PKG_VERSION}. Standalone Dashboard.

Start the Principal Dashboard as a persistent HTTP server without running
the MCP server. Use this when the MCP server runs via stdio (e.g., OpenClaw)
and the dashboard needs to stay alive independently.

No credential has to be TYPED when this host already holds one for the
fortress: \`sanctuary init\` and \`sanctuary protect\` enrol an OS-keyring custody
factor and may store the fortress passphrase, and either of those opens it
hands-free. With no host-local credential, an existing fortress needs an
explicit \`--passphrase\` or SANCTUARY_PASSPHRASE or SANCTUARY_RECOVERY_KEY and
refuses to start without one. If you name a credential it is used as given.
The full order is:
\`--passphrase\`, then SANCTUARY_PASSPHRASE, then SANCTUARY_RECOVERY_KEY, then
the enrolled keyring custody factor, then the stored passphrase. Each
host-local candidate is checked against this fortress before it is used, so a
leftover credential from another install is skipped rather than tried and
failed. The MCP stdio server opens the same fortress the same way.

Usage:
  sanctuary-mcp-server dashboard [options]
  sanctuary dashboard install-service|service-status|uninstall-service|rotate-token|unlock [--help]

Options:
  --no-open           Do not open a browser on startup
  --port <port>        Dashboard port (default: from config or 3501; 3500 for --multi)
  --host <host>        Bind address (default: 127.0.0.1)
  --tenant <name>      Boot against a specific wrapped tenant by the name printed
                       by \`sanctuary agents\`. Resolves the per-tenant storage
                       path and keyring entries automatically. Use this on multi-
                       tenant hosts instead of guessing SANCTUARY_PASSPHRASE.
  --multi              Start the multi-agent overview instead of a single-tenant
                       dashboard. Does not decrypt any tenant state; scans every
                       tenant on the host and deep-links into per-tenant dashboards.
  --no-confirm         Skip the interactive recovery-key off-host-capture
                       confirmation on first run. Required for non-TTY callers
                       (CI, launchd, systemd). When set, an off-host escrow
                       target MUST exist (--recovery-out / SANCTUARY_RECOVERY_OUT,
                       or SANCTUARY_PASSPHRASE for OS-keyring escrow) or the boot
                       fails closed rather than leaving the key uncaptured.
  --recovery-out <path>
                       On a first-run mint, write the plaintext recovery key to
                       this exact path OUTSIDE the fortress directory (durable
                       off-host escrow). Also honors SANCTUARY_RECOVERY_OUT.
  --allow-plaintext-remote
                       Allow plaintext HTTP on non-loopback dashboard bindings
                       when a separate network layer already encrypts transport.
  --allow-park         Park (do not exit) on a locked-no-credential start
                       instead of failing loudly: bind the listener, report
                       readiness "locked", serve the in-process unlock door,
                       and stay up. Intended for the supervised LaunchAgent so
                       KeepAlive does not crash-loop a locked fortress. The
                       process does NOT auto-unlock; an operator unlocks once.
  --help, -h           Show this help

Environment variables:
  SANCTUARY_STORAGE_PATH            State directory (default: ~/.sanctuary)
  SANCTUARY_SESSION_IDENTITY_ID  Identity this server's session acts as; overrides default binding
  SANCTUARY_FORTRESS_PATH           Operator-friendly alias for STORAGE_PATH
  SANCTUARY_PASSPHRASE              Key derivation passphrase. Tried FIRST, and
                                    on its own: a credential you name here must
                                    fail loudly rather than be masked by a
                                    host-local factor. An empty value counts as
                                    not set.
  SANCTUARY_RECOVERY_KEY            Recovery key for existing installations.
                                    Tried after SANCTUARY_PASSPHRASE, same rule.
  SANCTUARY_RECOVERY_OUT            Off-host plaintext recovery-key path (first run)
  SANCTUARY_DASHBOARD_PORT          Dashboard port (default: 3501)
  SANCTUARY_DASHBOARD_AUTH_TOKEN    Bearer token or "auto"
  SANCTUARY_DASHBOARD_ALLOW_PLAINTEXT_REMOTE
                                      "true" allows plaintext remote dashboard
  SANCTUARY_MULTI_DASHBOARD         "true" to auto-enable multi-agent mode
  SANCTUARY_MULTI_DASHBOARD_PORT    Multi-agent dashboard port (default: 3500)
  SANCTUARY_AGENTS_EXTRA_PATHS      Colon-separated extra tenant storage paths

Note: In standalone mode, the dashboard shows audit log history and policy
status. Live SSE events (tool calls, injection alerts) are only available
when the dashboard runs alongside the MCP server (--dashboard flag).

Examples:
  # Start with default settings
  sanctuary-mcp-server dashboard

  # Start on a custom port
  sanctuary-mcp-server dashboard --port 8080

  # macOS: install the standalone dashboard at a stable address
  sanctuary dashboard install-service --fortress /absolute/fortress --port 3502
`);
}

async function handleHelpEarly(args: string[]): Promise<boolean> {
  if (!args.includes("--help") && !args.includes("-h")) {
    return false;
  }

  const command = args[0];
  if (!command || command === "--help" || command === "-h") {
    printHelp();
    return true;
  }

  switch (command) {
    case "dashboard": {
      const { isDashboardServiceVerb } = await import("./cli/dashboard-service.js");
      // Service help follows the verb parser so unsupported hosts and unknown flags remain refusals.
      if (isDashboardServiceVerb(args[1])) return false;
      printDashboardHelp();
      return true;
    }
    case "hermes-memory-bridge":
      process.stdout.write("Usage: sanctuary hermes-memory-bridge run --relay-fd <fd>\n");
      return true;
    case "install": {
      const { runInstallCommand } = await import("./cli/install.js");
      await runInstallCommand({ argv: ["--help"] });
      return true;
    }
    case "protect":
    case "wrap":
      printWrapHelpEarly();
      return true;
    case "init": {
      const { printInitHelp } = await import("./wrap/init.js");
      printInitHelp();
      return true;
    }
    case "agents":
    case "agent": {
      const { printAgentsHelp, printAgentsListHelp } = await import("./cli/agents/index.js");
      if (args[1] === "list") {
        printAgentsListHelp();
      } else {
        printAgentsHelp();
      }
      return true;
    }
    case "exit": {
      const { printExitExportHelp, printExitHelp } = await import("./exit/index.js");
      if (args[1] === "export") {
        printExitExportHelp();
      } else {
        printExitHelp();
      }
      return true;
    }
    case "verify-exit-bundle":
    case "import-exit-bundle": {
      const { printExitHelp } = await import("./exit/index.js");
      printExitHelp();
      return true;
    }
    case "export-passphrase": {
      const { printExportPassphraseHelp } = await import(
        "./cli/export-passphrase.js"
      );
      printExportPassphraseHelp();
      return true;
    }
    case "distress": {
      const { runDistressCommand } = await import("./cli/distress.js");
      await runDistressCommand({ argv: args.slice(1).concat("--help") });
      return true;
    }
    case "cortex-export": {
      const { runCortexExportCommand } = await import("./cli/cortex-export.js");
      await runCortexExportCommand({ argv: args.slice(1).concat("--help") });
      return true;
    }
    case "deploy": {
      const { runDeployCommand } = await import("./cli/deploy.js");
      await runDeployCommand({ argv: args.slice(1).concat("--help") });
      return true;
    }
    case "castle-wall":
      printCastleWallHelp();
      return true;
    case "uninstall": {
      const { runUninstallCommand } = await import("./cli/uninstall.js");
      await runUninstallCommand({ argv: args.slice(1).concat("--help") });
      return true;
    }
    default:
      return false;
  }
}

async function runCastleWallCommand(args: string[]): Promise<number> {
  const command = args[0];
  if (!command || command === "--help" || command === "-h") {
    printCastleWallHelp();
    return 0;
  }

  if (command === "provision-pin") {
    const { runProvisionPin } = await import("./cli/castle-wall.js");
    return runProvisionPin(args.slice(1));
  }

  if (command === "status") {
    const { runStatus } = await import("./cli/castle-wall.js");
    // O-07 (register): the trailing args (e.g. `--fortress <path>`) were
    // dropped here entirely -- unlike every other castle-wall verb below,
    // which forwards `args.slice(1)` -- so `castle-wall status --fortress
    // <path>` silently reported the DEFAULT fortress instead of the one
    // named. See runStatus's own doc for the fix.
    return runStatus(args.slice(1));
  }

  if (command === "enable") {
    const { runEnable } = await import("./cli/castle-wall.js");
    return runEnable(args.slice(1));
  }

  if (command === "disable") {
    const { runDisable } = await import("./cli/castle-wall.js");
    return runDisable(args.slice(1));
  }

  if (command === "setup-shared-dir") {
    const { runSetupSharedDir } = await import("./cli/castle-wall.js");
    return runSetupSharedDir();
  }

  if (command === "deploy-preflight") {
    const { runDeployPreflight } = await import("./cli/castle-wall.js");
    return runDeployPreflight(args.slice(1));
  }

  if (command === "upgrade-linux") {
    // Static CLI imports have already run. The trusted installed CLI/package
    // and absolute Node invocation are pre-execution operator prerequisites;
    // this refusal prevents loading the privileged handler from a checkout.
    if (process.platform !== "linux" || process.geteuid?.() !== 0 ||
        process.argv[1] !== "/usr/local/libexec/sanctuary/server/dist/cli.js" ||
        !process.execPath.startsWith("/") || process.env.NODE_OPTIONS !== undefined ||
        process.env.NODE_PATH !== undefined) {
      // SAFETY: stderr tells the operator why the privileged offline CLI refused to load.
      console.error("upgrade-linux requires Linux root and the trusted installed CLI under a sanitized absolute Node invocation");
      return 1;
    }
    const { runCastleWallLinuxUpgrade } = await import("./cli/castle-wall-linux-upgrade.js");
    return runCastleWallLinuxUpgrade(args.slice(1));
  }

  if (command === "reload") {
    const { runReload } = await import("./cli/castle-wall.js");
    return runReload(args.slice(1));
  }

  if (command === "audit-dump") {
    const { runAuditDump } = await import("./cli/castle-wall.js");
    return runAuditDump(args.slice(1));
  }

  if (command === "audit-verify") {
    const { runAuditVerify } = await import("./cli/castle-wall.js");
    return runAuditVerify(args.slice(1));
  }

  if (command === "audit-findings") {
    const { runAuditFindings } = await import("./cli/castle-wall.js");
    return runAuditFindings(args.slice(1));
  }

  if (command === "audit-store-status") {
    const { runAuditStoreStatus } = await import("./cli/castle-wall.js");
    return runAuditStoreStatus(args.slice(1));
  }

  if (command === "manifest-preflight") {
    const { runManifestPreflight } = await import("./cli/castle-wall-manifest-preflight.js");
    return runManifestPreflight(args.slice(1));
  }

  if (command === "approve") {
    const { runApprove } = await import("./cli/castle-wall.js");
    return runApprove(args.slice(1));
  }

  if (command === "configure-origin") {
    const { runConfigureOrigin } = await import("./cli/castle-wall.js");
    return runConfigureOrigin(args.slice(1));
  }

  if (command === "re-pin") {
    const { runRePin } = await import("./cli/castle-wall.js");
    return runRePin(args.slice(1));
  }

  if (command === "daemon") {
    const { runDaemon } = await import("./cli/castle-wall.js");
    return runDaemon(args.slice(1));
  }

  if (command === "install-full") {
    const { runInstallFull } = await import("./cli/castle-wall-full-agent.js");
    return runInstallFull(args.slice(1));
  }

  // The run-watch argv must match generateWatchAgentPlist in server/src/castle-wall/liveness/launchd-plists.ts.
  if (command === "install-watch") {
    const { runInstallWatch } = await import("./cli/castle-wall-watch.js");
    return runInstallWatch(args.slice(1));
  }

  if (command === "run-watch") {
    const { runRunWatch } = await import("./cli/castle-wall-watch.js");
    return runRunWatch(args.slice(1));
  }

  if (command === "uninstall-watch") {
    const { runUninstallWatch } = await import("./cli/castle-wall-watch.js");
    return runUninstallWatch(args.slice(1));
  }

  if (command === "uninstall-full") {
    const { runUninstallFull } = await import("./cli/castle-wall-full-agent.js");
    return runUninstallFull(args.slice(1));
  }

  if (command === "full-status") {
    const { runFullStatus } = await import("./cli/castle-wall-full-agent.js");
    return runFullStatus(args.slice(1));
  }

  if (command === "liveness-status") {
    const { runLivenessStatus } = await import("./cli/castle-wall-liveness-status.js");
    return runLivenessStatus(args.slice(1));
  }

  if (command === "reset-full") {
    const { runResetFull } = await import("./cli/castle-wall-full-agent.js");
    return runResetFull(args.slice(1));
  }

  if (command === "install-boot") {
    const { runInstallBoot } = await import("./cli/castle-wall-boot.js");
    return runInstallBoot(args.slice(1));
  }

  if (command === "uninstall-boot") {
    const { runUninstallBoot } = await import("./cli/castle-wall-boot.js");
    return runUninstallBoot(args.slice(1));
  }

  if (command === "provision-boot-token") {
    const { runProvisionBootToken } = await import("./cli/castle-wall-boot.js");
    return runProvisionBootToken(args.slice(1));
  }

  if (command === "repair-custody") {
    const { runRepairCustody } = await import("./cli/castle-wall-custody.js");
    return runRepairCustody(args.slice(1));
  }

  if (command === "signer-helper") {
    const sub = args[1];
    if (sub === "status" || sub === undefined) {
      const { runSignerHelperStatus } = await import("./cli/castle-wall-signer-helper.js");
      return runSignerHelperStatus(args.slice(2));
    }
    // SAFETY: stderr is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error(`Unknown signer-helper subcommand: ${argvTokenForDisplay(sub)}. Try: sanctuary castle-wall signer-helper status`);
    return 2;
  }

  if (command === "observe") {
    const { runObserveCommand } = await import("./cli/castle-wall-observe.js");
    return runObserveCommand({ argv: args.slice(1) });
  }

  if (command === "egress-gate-daemon") {
    // Unified Protect Slice 5 S5-6: the long-lived exclusive-egress gate
    // daemon entrypoint. Spawned by launchd under the dedicated
    // `sanctuary-gate-<agentId>` service uid (NEVER root, NEVER the agent);
    // reads its gate-readable config copies from /var/db/sanctuary/
    // gate-runtime, binds EXACTLY the committed gate port, and serves with
    // the S5-3 TCB wiring (oracle liveness probe + fail-closed client auth +
    // peer runner). A bind/config failure exits non-zero (the gate refuses
    // to serve rather than squat another port; posture reads amber).
    const uidArg = args.slice(1).find((a) => a.startsWith("--agent-uid="));
    const agentUid = uidArg !== undefined ? Number(uidArg.slice("--agent-uid=".length)) : NaN;
    if (!Number.isInteger(agentUid) || agentUid <= 0) {
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error("egress-gate-daemon requires --agent-uid=<positive integer>");
      return 2;
    }
    const { runEgressGateDaemon } = await import("./egress-gate/gate-daemon.js");
    try {
      const handle = await runEgressGateDaemon({ agentUid });
      const stop = async (): Promise<void> => {
        try {
          await handle.close();
        } finally {
          process.exit(0);
        }
      };
      process.on("SIGTERM", () => {
        void stop();
      });
      process.on("SIGINT", () => {
        void stop();
      });
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error(
        `[egress-gate] serving uid ${agentUid} on 127.0.0.1:${handle.gate.port} (generation ${handle.generationId})`,
      );
      // The gate server holds the event loop open; this promise never
      // resolves (shutdown exits via the signal handlers above).
      return await new Promise<number>(() => undefined);
    } catch (err) {
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error(`egress-gate daemon failed to start: ${(err as Error).message}`);
      return 1;
    }
  }

  if (command === "peer-resolver-daemon") {
    // 2026-07-24 S5-3 fix (Option 1): the PRIVILEGED root helper the gate
    // daemon dials to resolve a loopback CONNECT peer's uid (the gate daemon
    // itself stays unprivileged and cannot see a different uid's socket --
    // see `peer-resolver-daemon.ts`). Spawned by launchd as ROOT (no
    // UserName in its plist), one per confined agent, alongside that agent's
    // gate daemon.
    const args1 = args.slice(1);
    const uidArg = args1.find((a) => a.startsWith("--agent-uid="));
    const gateUidArg = args1.find((a) => a.startsWith("--gate-uid="));
    const gatePortArg = args1.find((a) => a.startsWith("--gate-port="));
    const agentUid = uidArg !== undefined ? Number(uidArg.slice("--agent-uid=".length)) : NaN;
    const gateUid = gateUidArg !== undefined ? Number(gateUidArg.slice("--gate-uid=".length)) : NaN;
    const gatePort = gatePortArg !== undefined ? Number(gatePortArg.slice("--gate-port=".length)) : NaN;
    if (!Number.isInteger(agentUid) || agentUid <= 0) {
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error("peer-resolver-daemon requires --agent-uid=<positive integer>");
      return 2;
    }
    if (!Number.isInteger(gateUid) || gateUid <= 0) {
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error("peer-resolver-daemon requires --gate-uid=<positive integer>");
      return 2;
    }
    // 2026-07-24 fix-round BLOCKER: the gate port MUST come from this
    // daemon's OWN root-written startup config (this argv, baked into the
    // plist at arming time), never from a wire request -- see
    // peer-resolver-daemon.ts's module header.
    if (!Number.isInteger(gatePort) || gatePort <= 0 || gatePort > 65535) {
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error("peer-resolver-daemon requires --gate-port=<valid TCP port>");
      return 2;
    }
    const { runPeerResolverDaemon } = await import("./egress-gate/peer-resolver-daemon.js");
    try {
      const handle = await runPeerResolverDaemon({ agentUid, gateUid, gatePort });
      const stop = async (): Promise<void> => {
        try {
          await handle.close();
        } finally {
          process.exit(0);
        }
      };
      process.on("SIGTERM", () => {
        void stop();
      });
      process.on("SIGINT", () => {
        void stop();
      });
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error(`[egress-gate-peer-resolver] serving uid ${agentUid} on ${handle.socketPath}`);
      // Holds the event loop open; shutdown exits via the signal handlers above.
      return await new Promise<number>(() => undefined);
    } catch (err) {
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      console.error(`peer-resolver daemon failed to start: ${(err as Error).message}`);
      return 1;
    }
  }

  if (command === "surrogate-helper-daemon") {
    // The ROOT per-agent credential-surrogate helper (design 3.4). It holds
    // bound credential values in memory only after an operator unlock, answers
    // the gate's value queries on one socket and the operator's unlock, lock and
    // status requests on another, and starts LOCKED every time. Spawned by
    // launchd as root, one per agent that has surrogate bindings, alongside that
    // agent's gate daemon and peer resolver.
    //
    // Every uid and the generation come from THIS argv, which root baked into
    // the plist at arming time (`renderSurrogateHelperDaemonPlist`), never from
    // anything a caller says over either socket. The parse and the refusals live
    // in `parseSurrogateHelperDaemonArgs`, so this verb adds no second grammar;
    // a refusal here exits non-zero and the gate then denies every surrogate
    // request rather than passing a placeholder through.
    const { runSurrogateHelperDaemonFromArgv } = await import(
      "./egress-gate/surrogate-helper-daemon.js"
    );
    try {
      const handle = await runSurrogateHelperDaemonFromArgv(args.slice(1));
      const stop = async (): Promise<void> => {
        try {
          // `close()` overwrites and drops every held value before either
          // socket goes away; see the handle's own comment.
          await handle.close();
        } finally {
          process.exit(0);
        }
      };
      process.on("SIGTERM", () => {
        void stop();
      });
      process.on("SIGINT", () => {
        void stop();
      });
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      // Socket paths and a binding COUNT only: never a secret name, an env name,
      // a placeholder or a value.
      console.error(
        `[surrogate-helper] serving ${handle.bindingCount} binding(s), locked, on ${handle.querySocketPath}`,
      );
      // Holds the event loop open; shutdown exits via the signal handlers above.
      return await new Promise<number>(() => undefined);
    } catch (err) {
      // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
      // The refusal classes this prints are fixed strings from
      // `SurrogateHelperStartError` and `SurrogateHelperArgvError`; neither
      // carries policy content or a value.
      console.error(`surrogate helper daemon failed to start: ${(err as Error).message}`);
      return 1;
    }
  }

  // SAFETY: stderr is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
  console.error(
    `Unknown subcommand: ${argvTokenForDisplay(command)}. Try: sanctuary castle-wall --help`
  );
  return 2;
}

function printCastleWallHelp(): void {
  // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
  console.log(`
  sanctuary castle-wall. Castle Wall command surface.

  Usage:
    sanctuary castle-wall <subcommand>
    sanctuary castle-wall [--help]

  Subcommands:
    provision-pin    Generate and pin the local Castle Wall keypair.
                     --fortress <path>  Target a specific fortress (defaults to
                                        SANCTUARY_FORTRESS_PATH / SANCTUARY_STORAGE_PATH).
    status           Show pinned-key fingerprint and sysext status.
    enable           Arm the content filter headlessly (macOS; SSH-safe after the one-time GUI consent).
                     Refuses without a reachable policy daemon; --force overrides.
                     --agent-uid=<uid> [--ceiling=<uid>]
                                      One-command arm: configure the agent-origin descriptor
                                      (same effect as 'configure-origin uid --agent-uid=<uid>')
                                      THEN arm, in a single command. --ceiling defaults to 500.
                                      The uid must be a plain positive integer AND >= the ceiling
                                      (root/0 and sub-ceiling uids are rejected; non-numeric values
                                      are never truncated). Explicit flag only - never auto-derived.
                                      Without --agent-uid, behavior is unchanged: enable still refuses
                                      to arm with no agent-origin descriptor already on disk unless
                                      --force (use 'configure-origin' first, or pass --agent-uid).
    disable          Disarm the content filter headlessly (macOS; unconditional dead-man lever).
    setup-shared-dir Create the privileged shared dir for the pinned key (run with sudo, macOS).
    deploy-preflight Check whether replacing the installed Castle Wall app would
                     leave the OS activated extension out of step (macOS).
                     CHECK ONLY: reads the incoming bundle's embedded extension
                     version and the OS activated record, changes nothing on
                     disk; copying the bundle stays with your own tooling.
                     --app <path>     Incoming .app bundle to check (required).
                     --dest <path>    Installed bundle the report names (defaults
                                      to /Applications/Sanctuary-CastleWall.app).
                     Exits 2 when the versions positively skew;
                     --allow-extension-skew accepts the skew and says what it
                     overrode.
    upgrade-linux    Offline replacement for an already provisioned fixed Linux
                     root service. Requires trusted installed CLI and root.
                     --route disarm|reboot --candidate ABSOLUTE_PATH
    reload           Reload policy in the running fortress daemon.
                     Exits 0 even when no daemon was reachable to reload (a
                     fresh fortress has nothing to reload; this is intentional).
                     --require-daemon  Exit non-zero instead when no daemon
                                       was reachable, so a script can tell
                                       "reloaded" apart from "nothing there".
    audit-dump       Emit Castle Wall audit events as JSONL. Read-only.
                     --by-rule        Roll recorded flows up per deciding rule:
                                      per-rule total + allow/deny/prompt split + sample flows.
                     --rule <id>      Show only flows the given rule decided
                                      (use --rule default-deny for flows that matched no rule).
                     Surfaces RECORDED per-flow rule attribution. It does NOT make the
                     audit trail tamper-evident: tamper-evidence (producer-signed audit
                     activation) is a separate capability, not yet active in production on Linux.
    audit-verify     Re-verify each enforcement entry's PRODUCER SIGNATURE against the
                     pinned audit-producer key and report verified / rejected / channel
                     counts. Read-only. This is the tamper-evidence reader: unlike
                     audit-dump it does NOT trust the cw_source marker; it cryptographically
                     re-verifies the signature, so a forged producer_signed entry is REJECTED.
                     With no published producer key it reports the honest channel-authenticated
                     floor and makes no per-producer claim. --json for machine output;
                     --since <dur>; --producer-pub-key <path> override.
    audit-findings   List audit-chain integrity findings for the fortress (read-only diagnostic).
    audit-store-status Report BOTH the operator and root-daemon audit chain verdicts (F2 Option A
                     writer-split), each honestly and separately; a daemon chain that exists but
                     is unreadable at this privilege reports as such, never as "verified". Read-only.
    manifest-preflight Read the persisted signed egress manifest and every validated referenced
                     rule body, reporting compatibility findings without changing policy. Read-only.
                     --fortress <path>  Target a specific fortress.
    approve          Approve a pending Castle Wall request.
    configure-origin Configure the agent-origin descriptor for origin-differential enforcement.
    re-pin           Migrate the trust anchor to the root signer helper's key (one-time, operator-approved).
    daemon           Start the enforcement daemon standalone (existing fortress key); foreground until Ctrl-C.
                     With --safe-mode, comes up from the boot token only (no master key) for the launchd boot service.
    provision-boot-token
                     Mint the software-protected boot token (root-owned 0600; run with sudo). Anti-brick
                     credential only, NOT the fortress passphrase. install-boot auto-provisions it; --rotate replaces.
    install-full     Install the user-session full daemon (macOS, attended TTY).
                     Do not run install-full, reset-full or uninstall-full concurrently.
                     --preflight  Check the Node and CLI paths are stable (no Homebrew Cellar
                                  path) and change nothing; exit 0 valid, 78 refused.
                     Missing app: "install-full preflight refused: signer client unavailable"; install or approve the host app. An unapproved helper can surface after arming as "signer helper unreachable" on a checkpoint tick.
    uninstall-full   Remove the user-session full daemon service (requires --yes).
    install-watch    Install the user-session liveness observer and stage the canary (macOS, as the
                     operator, never root). --fortress <path>. Exit 0 means the observer is loaded and
                     canary integrity passed in this run; it is an installer result, not a liveness
                     reading (read liveness with liveness-status). Exit 5: the canary is not installed
                     yet; it prints two commands to run as root, or says config.json must be
                     commissioned first. Exit 1 failed or refused, 3 rollback incomplete, 2 usage,
                     78 unstable Node or CLI path.
                     Failure mode: an install without -o root -g wheel reads fine in a listing and
                     fails integrity on every cycle as canary_unprovisioned.
    run-watch        Run the observer in the foreground until Ctrl-C (the LaunchAgent runs it with
                     --launch-agent, which prints nothing). --fortress <path>. Exit 0 on stop,
                     1 refused (root, a fortress owned by another user, or not macOS), 2 usage.
    uninstall-watch  Remove the observer LaunchAgent and the staged canary. --fortress <path>.
                     Exit 0 only when the canary file is absent and launchd reports it not found;
                     6 when the canary is still installed (it prints two commands to run as root);
                     1 when the canary state cannot be read or removal failed; 3 partial removal.
                     Failure mode: a canary left loaded after uninstall-watch keeps producing drops
                     that no observer reads.
    full-status      Show the full daemon restart state and running pid.
                     Exits 0 only when stored wall liveness evidence reads OK (3 for a wall
                     warning); a running pid alone exits 1. status exits the same way.
    liveness-status  Report wall, agent and coverage liveness from stored evidence. Read-only:
                     it never probes, repairs, renews or writes. --json prints one JSON object;
                     --fortress <absolute path> targets a fortress. Exit 0 wall OK, 1 wall down,
                     initializing or recovering, 3 wall TTL warning or degraded, 2 usage, 70 when
                     it cannot evaluate (including a read past the read deadline). Agent and
                     coverage never change the exit. Checks owner and mode bits only; ACL
                     verification is a commissioning step.
                     Agent census honesty bound:
                     - the census is not adversarial, and a hostile agent can trickle bytes to look alive;
                     - growth proves responses on one messaging-service connection of the gateway process, not update delivery (a 409 Conflict loop grows rx) and not handler or reply liveness; a sustained send burst on another connection can read alive while the updater is dead;
                     - only IPv4 polling connections are observed; netstat truncates IPv6 addresses, so a gateway polling over IPv6 reads down;
                     - the agent can kill or starve its canary, but cannot disable it or boot it out.
    reset-full       Unload and clear the full daemon counter, then start it if installed (TTY, --yes).
                     Do not run install-full, reset-full or uninstall-full concurrently.
    install-boot     Install the daemon as a launchd safe-mode boot service (run with sudo, macOS).
                     Options: --user <name> --fortress <path> --signer-client <path>
    uninstall-boot   Remove the launchd boot service (run with sudo, macOS; requires --yes). Does NOT disarm the filter.
    repair-custody   Hand a root-owned fortress back to the operator (run with sudo, macOS).
                     Observe-first: writes a timestamped manifest of every entry's uid/gid/mode
                     outside the fortress before changing anything; chowns root-owned entries only;
                     restores fortress 0700 / castle.sock 0600 where deviant; skips foreign-uid
                     entries. Idempotent. Exit codes: 0 changed, 3 already clean, 2 refused, 1 failed.
                     Options: --fortress <path>   --rollback <manifest> (replays recorded ownership)
    signer-helper status
                     Boot-readiness preflight for the root signer-helper LaunchDaemon: checks the
                     launchd job is loaded, the helper answers over XPC, its key matches the global
                     pin, and the custody directory is root-owned and not group/other-writable.
                     Exit 0 when ready, 1 otherwise. Does NOT prove reboot survival by itself; see
                     castle-wall-macos-boot-service.md for the required Erik-present reboot drill.
    observe start|status|candidates|promote|discard
                     Observe / Learn Allow-List v1: the wall stays armed and default-deny the
                     whole time; observe mode records denied novel destinations for review
                     instead of nagging per-flow. 'promote' is Tier-1 FORCED (requires the same
                     approval gate as state_export / key rotation) and is the ONLY verb that can
                     ever widen the live ruleset. Run 'sanctuary castle-wall observe --help' for
                     command-specific options.

  Options:
    --help, -h              Show this help
    --accept-broken-chain   (daemon, re-pin) Proceed past audit integrity findings,
                            recording an audited override entry first. Without it,
                            a fortress with findings fail-closes (default). Inspect
                            findings with 'sanctuary castle-wall audit-findings'.
`);
}

function printWrapHelpEarly(): void {
  // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
  console.log(`
  sanctuary protect. Protect any agent with Sanctuary.

  Usage:
    sanctuary protect --openclaw       Protect OpenClaw
    sanctuary protect --hermes         Protect Hermes Agent (NousResearch)
    sanctuary protect --hermes-memory  Install persistent Sanctuary memory for Hermes
    sanctuary protect --claude-code    Protect Claude Code
    sanctuary protect --cursor         Protect Cursor
    sanctuary protect --cline          Protect Cline (VS Code extension)
    sanctuary protect --mastra         Protect Mastra
    sanctuary protect --wrap <path>    Protect a specific MCP config file
    sanctuary protect --unwrap         Restore original config

  "sanctuary wrap" is a deprecated alias that still works.

  Options:
    --openclaw         Auto-detect and wrap OpenClaw
    --hermes           Auto-detect and wrap Hermes Agent
    --hermes-memory    Install memory plugins; --unwrap restores the original files
    --claude-code      Auto-detect and wrap Claude Code
    --cursor           Auto-detect and wrap Cursor
    --cline            Auto-detect and wrap Cline (VS Code extension)
    --mastra           Auto-detect and wrap Mastra
    --wrap <path>      Wrap a specific MCP config file
    --unwrap           Restore original config from backup
    --passphrase <p>   Override the stored passphrase (one-off)
    --passphrase-stdin Read the fortress passphrase from piped stdin
    --fortress <path>  Fortress directory (default: ~/.sanctuary). Honors
                       SANCTUARY_FORTRESS_PATH env var when the flag is
                       absent. Use to keep multiple fortresses isolated
                       on one host.
    --port <port>      Preferred dashboard port (default: 3501)
    --dashboard-port <port>
                       Preferred dashboard port (1024-65535). Overrides
                       SANCTUARY_DASHBOARD_PORT when both are set.
    --dry-run          Show what would happen without making changes
    --no-open          Do not auto-open the dashboard in a browser
    --no-dashboard     Do not spawn a per-call dashboard server. Wrap still
                       persists the agent record so a separately-running
                       \`sanctuary dashboard\` (or a later wrap) sees the
                       harness. Use this for the clean operator setup
                       (one persistent dashboard + many wraps).
    --dev-dist <path>  Dogfood path. Point the harness MCP entries at a
                       local Sanctuary build (\`node <path>\` instead of the
                       version-pinned npx registry entry). Required
                       when testing an unpublished branch; the published
                       version doesn't have new subcommands yet, and
                       npx pulls from the registry, not your checkout.
                       Pass the absolute path to dist/cli.js.
    --help, -h         Show this help

  What happens:
    1. Reads your agent's MCP config
    2. Opens the fortress with the credential this host already holds for it
       (the custody factor 'sanctuary init' enrolled, else a stored passphrase),
       and generates a passphrase only for a fortress with no custody yet
       (stored in Keychain on macOS, encrypted file elsewhere)
    3. Backs up and rewrites the config so calls route through Sanctuary
    4. Starts the Sovereignty Dashboard and opens it in your browser
    5. Every tool call is logged, scanned, and tier-gated
`);
}

/**
 * Drain stdout then exit. process.exit() can lose buffered writes when
 * stdout is a pipe or file redirect (e.g. `sanctuary task create --json > out.json`).
 * Writing an empty string and waiting for the callback ensures all prior
 * writes have been flushed to the OS before termination.
 */
function drainAndExit(code: number): void {
  if (!process.stdout.writable) {
    process.exit(code);
    return;
  }
  process.exitCode = code;
  process.stdout.write("", () => process.exit(code));
}

function formatCliError(err: unknown): string {
  if (err instanceof Error) {
    const name =
      err.name && err.name !== "Error" ? `${err.name}: ` : "";
    return `${name}${err.message}`;
  }
  return String(err);
}

async function isMasterSessionCleanupFailure(error: unknown): Promise<boolean> {
  const { MasterEstablishmentReleaseError } = await import("./core/master-custody.js");
  const { CrossProcessLockError } = await import("./storage/cross-process-lock.js");
  const seen = new Set<unknown>();
  const matches = (value: unknown): boolean => {
    if (seen.has(value)) return false;
    seen.add(value);
    if (value instanceof MasterEstablishmentReleaseError) return true;
    // A finalization aggregate also carries flush-only failures after a clean release, so only an actual release member counts.
    if (value instanceof AggregateError) return value.errors.some(matches);
    // The shared lock type also reports acquisition refusals, so these diagnostics must match releaseKernelLock in storage/cross-process-lock.ts
    // (pinned by test/structure/custody-release-diagnostic-parity.test.ts).
    return value instanceof CrossProcessLockError && (
      value.message === "custody lock listener close failed" ||
      value.message === "custody lock ownership validation failed" ||
      value.message === "custody lock bind identity is unknown" ||
      /^process-owned custody lock listener did not close within \d+ms$/.test(value.message)
    );
  };
  return matches(error);
}

async function classifiesAsCommandCleanupFailure(err: unknown): Promise<boolean> {
  if (serverBootStarted) return false;
  try {
    return await isMasterSessionCleanupFailure(err);
  } catch {
    // Classification is best effort: a fault here must never replace the original diagnostic or skip the nonzero exit.
    return false;
  }
}

/**
 * The module-scope dispatch of this entry point, exposed as a promise.
 *
 * Importing this module runs the CLI against `process.argv`, exactly as
 * `node dist/cli.js` does; that is unchanged and is what the bin entries rely
 * on. The promise is EXPORTED so an in-process test can await the dispatch of
 * an argv it set before importing: `process.argv` is the only input this
 * dispatcher takes, so a test that must prove a produced argv runs through the
 * REAL top-level dispatch (flag extraction, subcommand routing, dependency
 * wiring) has nothing else to await. Nothing in production reads it.
 */
export const cliEntryInvocation: Promise<void> = main().catch(async (err) => {
  if (process.argv.includes("--service-managed")) {
    const { DashboardServiceRefusal, publishDashboardServiceRefusal } = await import("./cli/dashboard-service-state.js");
    if (err instanceof DashboardServiceRefusal) {
      const fortress = consumeFlagValue(process.argv, "--fortress").value;
      if (fortress) publishDashboardServiceRefusal(fortress, err.reason);
      // SAFETY: classified service refusals contain only fixed operator guidance.
      console.error(err.message);
      // Only named operator-correctable refusals suppress SuccessfulExit=false restarts.
      await dashboardToStopOnFailure?.stop().catch(() => undefined);
      process.exit(0);
    }
    // Supervised errors must not serialize configuration or credential-bearing exception causes into launchd logs.
    const message = err instanceof Error && /^Dashboard (?:credential|service)\b/.test(err.message)
      ? err.message : "Dashboard service failed to start; verify fortress configuration and service-status.";
    // SAFETY: the supervised diagnostic is restricted to the safe prefixes above.
    console.error(message);
  } else if (await classifiesAsCommandCleanupFailure(err)) {
    // Must match CUSTODY_RELEASE_FAILURE_MESSAGE in cli/custody-release-message.ts.
    // SAFETY: this fixed operator line contains no credential, path, or internal identifier.
    console.error(CUSTODY_RELEASE_FAILURE_MESSAGE, err);
  } else {
    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error("Sanctuary MCP Server failed to start:", err);
  }
  // The error must remain visible even if stopping the retained dashboard never settles.
  await dashboardToStopOnFailure?.stop().catch(() => undefined);
  process.exit(1);
});
