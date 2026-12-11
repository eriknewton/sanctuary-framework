import { ConfigLoadError } from "./errors/config-error.js";
import { DashboardCredentialDamage, readDashboardCredential } from "./cli/dashboard-credential.js";
import { publishDashboardServiceState, markDashboardServiceStopping, dashboardTokenUsable, DashboardServiceRefusal } from "./cli/dashboard-service-state.js";
import { type OperatorCredentialInput } from "./http/operator-credential.js";
import { fortressOwnerLabel } from "./paths.js";
/**
 * Sanctuary MCP Server - Standalone Dashboard
 *
 * Starts the Principal Dashboard as a persistent HTTP server without
 * the MCP server or stdio transport. Designed for deployments where:
 *
 * - The MCP server is launched on-demand via stdio (e.g., OpenClaw)
 * - The dashboard needs to persist between MCP sessions
 * - A launchd/systemd service manages the dashboard lifecycle
 *
 * The standalone dashboard reads from the same ~/.sanctuary/ storage
 * as the MCP server, providing:
 * - Audit log history (encrypted, decrypted with master key)
 * - Policy status and configuration
 * - Baseline behavioral profile
 * - Authentication (same token/session model as co-located dashboard)
 *
 * Limitation: Live SSE events for tool calls and injection alerts are
 * NOT available in standalone mode - those require the dashboard and
 * MCP server to share a process. The standalone dashboard serves
 * historical data via the audit log API.
 */

import { ConstructionWork } from "./dashboard/construction-work.js";
import { mkdir } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { homedir } from "node:os";
import { isAbsolute, join } from "node:path";
import { loadConfig, SANCTUARY_VERSION } from "./config.js";
import { FilesystemStorage } from "./storage/filesystem.js";
import { AuditLog } from "./operational/audit-log.js";
import { recoverInterruptedExitImportsOrThrow } from "./exit/bundle.js";
import {
  consumeResetHistoryMarker,
  ResetHistoryMalformedError,
} from "./audit/reset-history.js";
import { loadPrincipalPolicy, MalformedPrincipalPolicyError } from "./principal-policy/loader.js";
import type { PrincipalPolicy } from "./principal-policy/types.js";
import { BaselineTracker } from "./principal-policy/baseline.js";
import { DashboardApprovalChannel } from "./principal-policy/dashboard.js";
import { derivePurposeKey } from "./core/key-derivation.js";
import {
  establishMaster,
  readCustodyEnvelope,
  readEnrolledFactors,
  buildActionableUnlockMessage,
  CustodyUnlockError,
  CustodyMigrationRefusedError,
  type EstablishMasterResult,
} from "./core/master-custody.js";
import { IdentityManager } from "./cognitive/tools.js";
import { StateStore } from "./cognitive/state-store.js";
import { createIdentity } from "./core/identity.js";
import { TaskService } from "./operational/task-coordination/index.js";
import type { HandshakeResult } from "./handshake/types.js";
import { SovereigntyProfileStore } from "./sovereignty-profile.js";
import { writeTenantRuntime, clearTenantRuntime } from "./cli/agents/runtime.js";
import { keychainServiceFor, readStoredPassphrase } from "./wrap/passphrase.js";
import { readKeychainCustodyKeyStatus } from "./wrap/keychain-custody.js";
import {
  custodyCredentialRefusal,
  ENROLLED_CUSTODY_FACTOR_LOCATION,
  firstOperatorSuppliedCredential,
  isOperatorSuppliedCredential,
  resolveHostLocalBootCredential,
  type CustodyCredentialReport,
} from "./wrap/custody-credential.js";
import {
  escrowBootRecoveryKey,
  BootRecoveryKeyEscrowRequiredError,
  BootRecoveryKeyCaptureDeclinedError,
} from "./wrap/boot-recovery-escrow.js";
import { detectCustodyFactorOrphan } from "./wrap/orphan-detection.js";
import {
  discoverTenants,
  findTenant,
  type DiscoveryOptions,
  type TenantDescriptor,
} from "./cli/agents/discovery.js";
import {
  buildV11Bindings,
  fortressIdFromStoragePath,
} from "./dashboard/v1_1/wiring.js";
import { readPersistedLocalAgents } from "./hub/agent-registry-persistence.js";
import { SubstrateSelector } from "./intelligence/selector.js";
// Boot refuses on every local-intelligence wiring failure; this names which
// condition refused it. MUST MATCH the use in `index.ts`.
import { describeIntelligenceBootFailure } from "./intelligence/policy-store.js";
import { installConsentGatedRedactor } from "./intelligence/privacy-tier2-redactor.js";
import { createCompiledContextRuntime } from "./compiled-context/runtime.js";
import { DistressInbox } from "./distress/inbox.js";
import { DistressListener } from "./distress/listener.js";
import {
  loadOrCreateLocalListenerSecret,
  DistressLocalSecretError,
} from "./distress/local-secret.js";
import { provisionOrLoadFederationTrustRoot, zeroRecordSecrets } from "./mesh/federation-trust-root-store.js";
import { loadFederationJoinerTrustRoot } from "./mesh/federation-joiner-trust-root-store.js";
import { provisionOrLoadOperatorCloudJoinedNode } from "./mesh/operator-cloud-joined-node-store.js";
import { federationRotateRootInProgress } from "./mesh/federation-rotate-root.js";
import { FederationSyncStateStore } from "./v1/federation-sync-state-store.js";
import { FederationReissueChallengeStore } from "./v1/federation-reissue-challenge-store.js";
import { OperatorAuthorizationSpentStore } from "./v1/operator-authorization-spent-store.js";
import {
  BootstrapNonceStore,
  createStandaloneJoinApprover,
} from "./mesh/lifecycle/index.js";

const STANDALONE_CLEANUP_FAILURE = "Sanctuary Dashboard: cleanup failed.";

function throwCleanupErrors(errors: unknown[]): void {
  if (errors.length === 1) throw errors[0];
  if (errors.length > 1) throw new AggregateError(errors, STANDALONE_CLEANUP_FAILURE);
}

async function collectCleanup(errors: unknown[], action: () => unknown): Promise<void> {
  try {
    await action();
  } catch (error) {
    errors.push(error);
  }
}

type StandaloneSession = {
  constructionWork: ConstructionWork;
  disposeFederation: () => Promise<void>;
  scrubFederationRecords: (() => void)[];
  custody: EstablishMasterResult;
  auditLog?: AuditLog;
  baseline?: BaselineTracker;
  saveBaseline: boolean;
  attached: boolean;
  distressListener?: DistressListener;
  clearRuntime?: () => Promise<void>;
  preserveRuntime: boolean;
  cleanup?: Promise<void>;
  exitCode?: 2;
  cancelEscrow?: () => void;
  releaseFailed?: boolean;
};

function finalizeStandaloneSession(session: StandaloneSession): Promise<void> {
  // The standalone owner retains each acquired session through its serving work and final persistence, then awaits release before stopping or abandoning that session.
  return session.cleanup ??= Promise.resolve().then(async () => {
    const errors: unknown[] = [];
    // Federation disposal precedes record scrubbing, final persistence and custody release.
    await collectCleanup(errors, session.disposeFederation);
    for (const scrub of session.scrubFederationRecords.splice(0)) await collectCleanup(errors, scrub);
    // Finalization drains best-effort construction work before the key is zeroed; task rejection is not a cleanup failure.
    await collectCleanup(errors, () => session.constructionWork.drain());
    await collectCleanup(errors, () => session.distressListener?.stop());
    if (!session.preserveRuntime) await collectCleanup(errors, () => session.clearRuntime?.());
    if (session.saveBaseline) await collectCleanup(errors, () => session.baseline?.save());
    await collectCleanup(errors, () => session.auditLog?.flush());
    session.custody.masterKey.fill(0);
    await collectCleanup(errors, async () => {
      try {
        await session.custody.masterWriteBarrier?.release();
      } catch (error) {
        session.releaseFailed = true;
        throw error;
      }
    });
    throwCleanupErrors(errors);
  });
}

type StandaloneProcessCleanup = () => void | Promise<void>;

const standaloneSignalCleanups = new Set<StandaloneProcessCleanup>();
const standaloneExitCleanups = new Set<StandaloneProcessCleanup>();
let standaloneProcessListenersInstalled = false;

// FIX (N1-1 corrected, 2026-07-27): same defect as server/src/wrap/cli.ts --
// every registered cleanup here starts an async operation (tenant-runtime
// unlink, distress-listener stop, baseline save) without awaiting it, so the
// synchronous `process.exit()` right after abandoned each one past its
// first `await`. Await every cleanup to completion (via `Promise.allSettled`
// so one failing cleanup cannot block the others) before returning.
async function runStandaloneSignalCleanups(): Promise<void> {
  standaloneExitCleanups.clear();
  while (standaloneSignalCleanups.size > 0) {
    const cleanups = [...standaloneSignalCleanups];
    standaloneSignalCleanups.clear();
    const outcomes = await Promise.allSettled(cleanups.map(async (cleanup) => {
      await cleanup();
    }));
    if (outcomes.some((outcome) => outcome.status === "rejected")) {
      // SAFETY: stderr is the operator-facing channel for standalone cleanup failure; the fixed string carries no state.
      console.error(STANDALONE_CLEANUP_FAILURE);
    }
  }
}

function runStandaloneExitCleanups(): void {
  const cleanups = [...standaloneExitCleanups];
  standaloneSignalCleanups.clear();
  standaloneExitCleanups.clear();
  // Node's `exit` event cannot await async work (the event loop stops
  // processing microtasks once shutdown begins), so this fires each
  // cleanup and intentionally does not wait for it -- same limitation the
  // doc comment above `handleStandaloneShutdownSignal` describes. The
  // SIGINT/SIGTERM path (`runStandaloneSignalCleanups`, above) is the one
  // that actually awaits.
  for (const cleanup of cleanups) void cleanup();
}

// FIX (N1-1, 2026-07-26): same defect as server/src/wrap/cli.ts -- a
// SIGINT/SIGTERM handler that only runs cleanups suppresses Node's default
// "exit on signal" behavior, so the standalone dashboard survived a plain
// `kill` and required `kill -9`. Exit explicitly with 128+signal after
// cleanups complete. The `exit` listener stays cleanup-only (calling
// `process.exit()` during the `exit` event has no effect).
const STANDALONE_SIGNAL_EXIT_CODE: Partial<Record<NodeJS.Signals, number>> = {
  SIGINT: 128 + 2,
  SIGTERM: 128 + 15,
};

// FIX (N1-1 second-signal, 2026-07-27): same defect as the matching latch in
// server/src/wrap/cli.ts -- `process.on` (not `once`) lets a repeat
// SIGINT/SIGTERM re-enter this handler while the first call is still
// mid-await on `runStandaloneSignalCleanups()`. Without a latch the second
// call sees the cleanup sets already drained and exits immediately,
// abandoning the first call's in-flight cleanups. Join the same in-flight
// run instead of starting a second, empty one.
let standaloneShutdownInFlight: Promise<void> | undefined;
let standaloneShutdownRepeatSignalCount = 0;
let standaloneShutdownRequestedSignal: NodeJS.Signals | undefined;
let standaloneShutdownExitIssued = false;
const STANDALONE_SHUTDOWN_REPEAT_SIGNAL_GRACE_MS = 1_000;

function waitForStandaloneShutdownGrace(
  promise: Promise<void>,
  ms: number,
): Promise<"settled" | "timeout"> {
  return new Promise((resolve) => {
    const timeout = setTimeout(() => resolve("timeout"), ms);
    void promise.finally(() => {
      clearTimeout(timeout);
      resolve("settled");
    });
  });
}

/** Exported for the seam: unit-test the exit code without sending real signals. */
export async function handleStandaloneShutdownSignal(
  signal: NodeJS.Signals,
): Promise<void> {
  if (standaloneShutdownExitIssued) return;
  standaloneShutdownRequestedSignal ??= signal;
  if (standaloneShutdownInFlight) {
    standaloneShutdownRepeatSignalCount += 1;
    const exitCode = STANDALONE_SIGNAL_EXIT_CODE[standaloneShutdownRequestedSignal] ?? 128;
    const result =
      standaloneShutdownRepeatSignalCount >= 2
        ? "timeout"
        : await waitForStandaloneShutdownGrace(
            standaloneShutdownInFlight,
            STANDALONE_SHUTDOWN_REPEAT_SIGNAL_GRACE_MS,
          );
    if (result === "timeout" && !standaloneShutdownExitIssued) {
      standaloneShutdownExitIssued = true;
      process.exit(exitCode);
    }
    return;
  }
  standaloneShutdownInFlight = runStandaloneSignalCleanups();
  try {
    await standaloneShutdownInFlight;
  } finally {
    standaloneShutdownInFlight = undefined;
    standaloneShutdownRepeatSignalCount = 0;
  }
  if (standaloneShutdownExitIssued) return;
  standaloneShutdownExitIssued = true;
  process.exit(STANDALONE_SIGNAL_EXIT_CODE[signal] ?? 128);
}

function installStandaloneProcessListeners(): void {
  if (standaloneProcessListenersInstalled) return;
  standaloneProcessListenersInstalled = true;
  process.on("SIGINT", handleStandaloneShutdownSignal);
  process.on("SIGTERM", handleStandaloneShutdownSignal);
  process.on("exit", runStandaloneExitCleanups);
}

function registerStandaloneProcessCleanup(
  cleanup: StandaloneProcessCleanup,
  options: { runOnExit?: boolean } = {},
): void {
  standaloneSignalCleanups.add(cleanup);
  if (options.runOnExit === true) {
    standaloneExitCleanups.add(cleanup);
  }
  installStandaloneProcessListeners();
}

export function __registerStandaloneProcessCleanupForTest(
  cleanup: StandaloneProcessCleanup,
  options: { runOnExit?: boolean } = {},
): void {
  assertStandaloneTestHookAllowed("__registerStandaloneProcessCleanupForTest");
  registerStandaloneProcessCleanup(cleanup, options);
}

export function __resetStandaloneShutdownStateForTest(): void {
  assertStandaloneTestHookAllowed("__resetStandaloneShutdownStateForTest");
  standaloneSignalCleanups.clear();
  standaloneExitCleanups.clear();
  standaloneShutdownInFlight = undefined;
  standaloneShutdownRepeatSignalCount = 0;
  standaloneShutdownRequestedSignal = undefined;
  standaloneShutdownExitIssued = false;
  process.removeListener("SIGINT", handleStandaloneShutdownSignal);
  process.removeListener("SIGTERM", handleStandaloneShutdownSignal);
  process.removeListener("exit", runStandaloneExitCleanups);
  standaloneProcessListenersInstalled = false;
}

function assertStandaloneTestHookAllowed(name: string): void {
  if (process.env.NODE_ENV === "test" || process.env.VITEST !== undefined) return;
  throw new Error(`${name} is test-only and is disabled outside the test runner.`);
}

export interface StandaloneDashboardOptions {
  /** Installed service: require the saved credential, suppress token output, and pin the listener. */
  serviceMode?: boolean;
  /** Disable browser opening for an unattended process. */
  noOpen?: boolean;
  // This contract must match the protect starter's processLifecycle in cli.ts.
  processLifecycle?: { registerCleanup(cleanup: () => Promise<void>): () => void };
  passphrase?: string;
  port?: number;
  host?: string;
  /**
   * Programmatic storage-path override for callers/tests that already resolved
   * the tenant and should not depend on mutable SANCTUARY_STORAGE_PATH process
   * state. CLI callers normally leave this unset and use config/env/--tenant.
   */
  storagePath?: string;
  /**
   * Programmatic dashboard-auth override. Same semantics as
   * config.dashboard.auth_token, but avoids process-env races in embedded
   * callers and tests.
   */
  authToken?: string;
  /**
   * Fix round 1, F1 (dashboard fold, ratified decision 2): when true and NO
   * auth token is configured by any source (options / env / sanctuary.json),
   * mint one exactly the way the `"auto"` sentinel does, so the folded read
   * routes never sit tokenless-open on a protect-started dashboard
   * (`checkAuth` fail-opens non-strict routes when `authToken` is unset).
   * A token configured by the operator ALWAYS wins — this never replaces
   * one. Set by the `sanctuary protect` ensure-and-reuse starter
   * (src/cli.ts); the manually-run `sanctuary dashboard` path leaves this
   * unset and keeps its pre-existing posture.
   */
  mintAuthTokenIfAbsent?: boolean;
  /**
   * TEST-ONLY. Bind port for the HABEAS local distress listener (127.0.0.1:8741
   * in production). Production callers leave this undefined so the listener
   * takes the fixed reserved port. Tests pass `0` so every parallel dashboard
   * instance gets its own ephemeral distress port and no two contend on the
   * fixed 8741 under parallel-suite load. Unlike the dashboard HTTP `port`, the
   * distress port is never baked into a URL, so an ephemeral bind is fully
   * transparent to the systems under test.
   */
  distressPort?: number;
  configPath?: string;
  /**
   * Resolve a tenant by the human-readable name printed by `sanctuary agents`
   * and boot against its storage path. Wins over `SANCTUARY_STORAGE_PATH`
   * because the operator typed it explicitly. Throws when no tenant matches.
   */
  tenant?: string;
  /**
   * Skip the interactive off-host-capture confirmation when the standalone
   * dashboard generates a fresh recovery key on first run. Required for non-TTY
   * (CI/launchd/systemd) callers. When set, an off-host escrow target MUST be
   * provided (recoveryOut / SANCTUARY_RECOVERY_OUT, or a passphrase for OS-keyring
   * escrow); otherwise the boot fails closed rather than leaving the key
   * uncaptured (the durable-fix posture: never co-locate the recovery key with
   * the fortress).
   */
  noConfirm?: boolean;
  /**
   * On a first-run mint, write the plaintext recovery key to this exact path
   * OUTSIDE the fortress directory (durable off-host escrow). Honors
   * SANCTUARY_RECOVERY_OUT when absent. Never written inside the fortress dir.
   */
  recoveryOut?: string;
  /**
   * Allow plaintext HTTP on non-loopback dashboard bindings. Default comes
   * from config.dashboard.allow_plaintext_remote, which defaults to false.
   */
  allowPlaintextRemote?: boolean;
  /**
   * Optional tenant-discovery scope override for tests. Production callers
   * leave this undefined so discovery still scans the real ~/.sanctuary root.
   */
  discoveryOptions?: DiscoveryOptions;
  /**
   * Slice 2 (park-not-exit): opt-in. When true AND a wrapped fortress exists
   * but NO credential was supplied by any source (option / env / keychain /
   * fallback-file), the dashboard boots PARKED instead of throwing: the HTTP
   * listener binds, `/api/health` answers, `/api/readiness` reports
   * `ready:"locked"`, the unlock door (`POST /api/unlock`) is live, and NO
   * protected state is constructed or served. The operator unlocks once
   * in-process (no restart) and the read surface lights up.
   *
   * Default OFF. Set ONLY by the supervised LaunchAgent path so an interactive
   * `sanctuary dashboard` keeps failing loudly with the remediation hint and a
   * human is never silently dropped into a parked-but-looks-fine state.
   *
   * Also makes EADDRINUSE a benign single-owner stand-down (clean exit 0)
   * rather than a fatal throw. Only KeepAlive SuccessfulExit=false suppresses
   * restart after exit zero; unconditional KeepAlive=true still restarts.
   */
  allowPark?: boolean;
  /**
   * TEST-ONLY. Injected fault that fires inside `wireUnlockedDeps` AFTER every
   * master-key-derived dependency has been constructed/loaded/saved but BEFORE
   * any of them is attached to the dashboard channel. Throwing from this hook
   * simulates a post-`establishMaster` wiring failure (e.g. a malformed
   * baseline) so a test can assert the atomic-wiring invariant: a failed unlock
   * leaves the dashboard CLEANLY PARKED (no deps attached, `/api/readiness`
   * `locked`, `/api/audit-log` empty, loopback auto-auth off). Production
   * callers never set this; it has no effect when undefined.
   */
  /** Test seam for the dashboard signed-availability platform gate. */
  __testEnforcementPlatform?: () => NodeJS.Platform;
  __testFaultAfterLoads?: () => void | Promise<void>;
  /**
   * TEST-ONLY seam: the exact-fortress stored-passphrase read the shared
   * host-local resolver performs at its `stored-passphrase` step. Defaults to
   * the real {@link readStoredPassphrase}, so production behaviour is
   * identical whether or not a caller passes this.
   *
   * MUST MATCH the same seam on the MCP stdio boot:
   * `__testReadStoredPassphrase` on `createSanctuaryServer` in `src/index.ts`.
   * The two boots exist to agree by construction, and a seam only one of them
   * has means a test can only ever pin one of them against a given host state.
   *
   * FAILURE MODE, from the outside: a test that reaches for the process-global
   * credential-store injection (`setKeychainExec`) instead of this option
   * re-points the chokepoint for every OTHER test in the same worker, and the
   * damage looks like unrelated custody flakes. Pass a reader here.
   */
  __testReadStoredPassphrase?: typeof readStoredPassphrase;
  /**
   * TEST-ONLY seam: the enrolled-custody-factor keyring read the shared
   * host-local resolver performs at its `enrolled-custody-key` step. Defaults
   * to the real {@link readKeychainCustodyKeyStatus}.
   *
   * This is the ONLY keyring read this boot path makes for the custody factor:
   * the refusal diagnostic below takes its reachability from the resolver's
   * report (`enrolledCustodyKeyItem`) rather than probing the item a second
   * time, so injecting here covers the diagnostic too and the two blocks
   * cannot disagree.
   *
   * MUST MATCH the same seam on the MCP stdio boot:
   * `__testReadKeychainCustody` on `createSanctuaryServer` in `src/index.ts`.
   */
  __testReadKeychainCustody?: typeof readKeychainCustodyKeyStatus;
}

/**
 * List the tenants visible on this host that the operator could boot against
 * other than the storage path the current process is already configured for.
 *
 * Returns an empty list when no tenants exist or when the current path is the
 * only thing on disk. Filters out the configured storage path itself so the
 * "did you mean?" hint never suggests the tenant the user is already pointed
 * at.
 *
 * `discoveryOptions` forwards to `discoverTenants()`. Production callers leave
 * it undefined so discovery scans the real `~/.sanctuary/`. Tests pass
 * `{ root, home }` overrides to isolate from the developer's home directory;
 * without that isolation, a developer machine that has run `sanctuary wrap`
 * for real would surface its own `~/.sanctuary/default/` tenant in test runs
 * and break assertions that expect the discovery scope to be empty.
 */
export async function discoverableSubTenants(
  currentStoragePath: string,
  discoveryOptions?: DiscoveryOptions
): Promise<TenantDescriptor[]> {
  let all: TenantDescriptor[];
  try {
    all = await discoverTenants(discoveryOptions);
  } catch {
    return [];
  }
  return all.filter((t) => t.storage_path !== currentStoragePath && t.initialized);
}

/**
 * Render the multi-tenant "did you mean?" message that v0.10.4 surfaces
 * instead of the misleading legacy "set SANCTUARY_PASSPHRASE" hint.
 *
 * Exported for unit tests; the wording is part of the contract - operators
 * have to be able to copy a remediation command out of it.
 */
export function renderTenantDiscoveryHint(tenants: TenantDescriptor[]): string {
  if (tenants.length === 0) {
    return (
      `No wrapped tenants discovered on this host.\n` +
      `Run \`sanctuary wrap\` to create one, or set SANCTUARY_STORAGE_PATH\n` +
      `if your tenant lives outside ~/.sanctuary/.`
    );
  }
  const lines = tenants.map((t) => {
    const runtime = t.runtime ? ` (running on :${t.runtime.dashboard_port})` : "";
    return `  • ${t.name}${runtime}\n      storage: ${t.storage_path}\n      keychain: ${t.keychain_service}`;
  });
  if (tenants.length === 1) {
    return (
      `Detected 1 wrapped tenant on this host:\n` +
      lines.join("\n") +
      `\n\nBoot the dashboard against it with:\n` +
      `  sanctuary dashboard --tenant ${tenants[0]!.name}\n`
    );
  }
  return (
    `Detected ${tenants.length} wrapped tenants on this host:\n` +
    lines.join("\n") +
    `\n\nPick one explicitly:\n` +
    `  sanctuary dashboard --tenant <name>\n\n` +
    `Or browse all of them in the multi-tenant overview (no decryption):\n` +
    `  sanctuary dashboard --multi\n`
  );
}

/**
 * Start the dashboard as a standalone HTTP server.
 *
 * Initializes storage, derives master key, loads policy and baseline,
 * then starts the dashboard HTTP server. Returns the dashboard instance
 * for testing/cleanup purposes.
 */
export async function startStandaloneDashboard(
  options: StandaloneDashboardOptions = {}
): Promise<DashboardApprovalChannel> {
  // Root admission must precede configuration loading, which may quarantine a malformed file.
  if (options.serviceMode && process.geteuid?.() === 0) throw new Error("Dashboard service refuses root.");
  // A hosted dashboard leaves signals to its host so each exit has one owner.
  if (!options.processLifecycle) installStandaloneProcessListeners();

  // Force dashboard enabled for this mode
  process.env.SANCTUARY_DASHBOARD_ENABLED = "true";

  if (options.tenant !== undefined && options.storagePath !== undefined) {
    throw new Error("startStandaloneDashboard: tenant and storagePath are mutually exclusive");
  }

  // 0. Resolve --tenant before loadConfig so the rest of the boot path picks
  //    up the per-tenant storage path. Operator-typed --tenant beats env var.
  if (options.tenant !== undefined) {
    const match = await findTenant(options.tenant, options.discoveryOptions);
    if (!match) {
      const available = await discoverTenants(options.discoveryOptions);
      const names = available.map((t) => t.name).join(", ") || "(none - run `sanctuary wrap`)";
      throw new Error(
        `Sanctuary Dashboard: --tenant "${options.tenant}" did not match any wrapped tenant.\n` +
          `Available tenants: ${names}\n` +
          `List details with \`sanctuary agents\`.`
      );
    }
    process.env.SANCTUARY_STORAGE_PATH = match.storage_path;
  }

  // A managed start can only open existing custody; reject before config quarantine or any storage creation.
  if (options.serviceMode && options.storagePath && !await readCustodyEnvelope(new FilesystemStorage(join(options.storagePath, "state")))) {
    throw new DashboardServiceRefusal("fortress-uninitialized");
  }

  // 1. Load configuration
  const config = await loadConfig(
    options.configPath ?? (
      options.storagePath !== undefined
        ? join(options.storagePath, "sanctuary.json")
        : undefined
    ),
    // Must match preserveFile in config.ts: supervised retries must keep refusing the same invalid file.
    { preserveFile: options.serviceMode },
  ).catch((error: unknown) => {
    if (options.serviceMode && error instanceof ConfigLoadError && error.classification !== "unreadable") throw new DashboardServiceRefusal("config-invalid");
    throw error;
  });
  if (options.storagePath !== undefined) {
    config.storage_path = options.storagePath;
  }
  if (options.authToken !== undefined) {
    config.dashboard.auth_token = options.authToken;
  }

  // Service admission precedes storage creation, so a missing credential cannot mint new state.
  let storedCredential: ReturnType<typeof readDashboardCredential>;
  // Saved service credentials cannot alter hand starts, protect, demo or MCP token behavior.
  if (options.serviceMode && !config.dashboard.auth_token) {
    try { storedCredential = readDashboardCredential(config.storage_path); }
    catch (error) {
      // Only proven damage is a permanent refusal; a transient read fault must remain restartable.
      if (error instanceof DashboardCredentialDamage) throw new DashboardServiceRefusal("credential-damaged");
      throw error;
    }
  }
  if (options.serviceMode) {
    // The managed listener is plain loopback HTTP; configured TLS belongs to an attended hand start.
    if (config.dashboard.tls) throw new DashboardServiceRefusal("tls-configured");
    // Must match argsFor in cli/dashboard-service.ts: managed startup requires the installed unattended loopback arguments.
    if (process.geteuid?.() === 0 || options.host !== "127.0.0.1" || !options.port || (!options.storagePath || !isAbsolute(options.storagePath)) || !options.allowPark || !options.noOpen) throw new Error("Dashboard service requires a non-root user, pinned fortress and port, loopback, --allow-park and --no-open.");
    // Missing service credentials are never replaced by a newly minted or disabled credential.
    if (!storedCredential && !config.dashboard.auth_token) throw new DashboardServiceRefusal("credential-missing");
    // Auto explicitly requests a fresh token on each boot and cannot supply a persistent service credential.
    if (config.dashboard.auth_token === "auto") throw new DashboardServiceRefusal("token-auto");
    // Must match servicePreflight in cli/dashboard-service.ts: the commands refuse the same settings before a restart.
    if (config.dashboard.auth_token && !dashboardTokenUsable(config.dashboard.auth_token)) throw new DashboardServiceRefusal("token-unusable");
  }

  // 2. Ensure storage directory exists
  await mkdir(config.storage_path, { recursive: true, mode: 0o700 });

  // 3. Initialize storage backend
  const storage = new FilesystemStorage(`${config.storage_path}/state`);

  // 4. Resolve the boot credential, then derive or load the master key.
  //
  // ORDER AND RULES ARE THE MCP STDIO BOOT'S, BY CONSTRUCTION: the operator
  // sources first (`options.passphrase`, `SANCTUARY_PASSPHRASE`,
  // `SANCTUARY_RECOVERY_KEY`) because a credential the operator named is an
  // instruction that must fail loudly rather than be masked by a host-local
  // factor; then the host-local sources through THE shared resolver
  // (`wrap/custody-credential.ts`), which verifies every candidate against
  // THIS fortress's envelope before returning it.
  //
  // WHY THIS PATH MUST CONSULT THE ENROLLED KEYRING CUSTODY FACTOR: `protect
  // --claude-code --agent-guided` spawns this dashboard (the starter closure
  // src/cli.ts injects over `startStandaloneDashboard`), and it hands over a
  // passphrase STRING only when the credential it resolved happens to be a
  // passphrase. On the documented new-user path `sanctuary init` enrolls an
  // OS-keyring custody factor and no passphrase, so `protect` opens the
  // fortress with 32 raw bytes and starts this boot with no credential at all.
  // Resolving here on the old private chain (explicit/env passphrase, then the
  // stored passphrase, then the recovery key) therefore refused the very
  // fortress that had just been opened, and the install contract's own next
  // action failed. One resolver, one order, one refusal text.
  //
  // WHY IT NEVER MINTS: `resolveHostLocalBootCredential` passes
  // `allowMint: false`. Creating custody over an existing envelope can only
  // ever produce a credential that does not open it (the A73 blocker); the
  // audited first run below is the one place this process creates custody, and
  // it is reached only when the fortress has no custody state at all.
  // THE supplied-credential predicate, shared with the MCP stdio boot and the
  // resolver's own operator-source loop (`wrap/custody-credential.ts`): an
  // empty value is not an instruction and falls through to the next source, so
  // `SANCTUARY_PASSPHRASE=""` reaches the host-local lookup here exactly as it
  // does there. Calling the shared predicate rather than re-testing truthiness
  // is what keeps the two boots from drifting apart again.
  const envRecoveryKey = isOperatorSuppliedCredential(
    process.env.SANCTUARY_RECOVERY_KEY,
  )
    ? process.env.SANCTUARY_RECOVERY_KEY
    : undefined;
  let passphrase = firstOperatorSuppliedCredential(
    options.passphrase,
    process.env.SANCTUARY_PASSPHRASE,
  );
  /**
   * WHICH credential opened this fortress, for the operator-facing diagnostics
   * below. `enrolled-custody-key` is a member because the OS-keyring custody
   * factor is a credential SOURCE, not a passphrase: leaving it out defaulted
   * the identity-decrypt warning to "the recovery key" and pointed the
   * operator at `SANCTUARY_PASSPHRASE`, neither of which had anything to do
   * with the boot that just happened. Every branch that resolves a credential
   * sets this; a source with no member here is a diagnostic that lies.
   */
  let passphraseSource:
    | "option"
    | "env"
    | "keychain"
    | "fallback-file"
    | "enrolled-custody-key"
    | null = null;
  /** The enrolled OS-keyring custody factor, when that is what opens this fortress. */
  let bootKeychainKey: Uint8Array | undefined;
  /**
   * The shared resolver's non-secret account of what it saw, kept so the
   * refusal below can carry the SAME accepted-sources listing the MCP boot and
   * `protect` print. Undefined when an operator source short-circuited the
   * host-local lookup.
   */
  let hostLocalReport: CustodyCredentialReport | undefined;
  /**
   * The dashboard OWNS the enrolled factor's bytes from the moment the
   * resolver hands them over, so the wipe covers that WHOLE lifetime: this
   * `try` opens at the resolution, not at establishment. Everything between
   * the two reads the fortress (the first-run probe, the park-eligibility
   * envelope read), and a transient read fault there is exactly the path that
   * left 32 bytes of key material live in a rejected boot (MUST-NEVER 6).
   * Nothing in here catches: the sole job of the enclosing block is the
   * `finally`, so every refusal, throw and park still surfaces unchanged, and
   * `custody` is still assigned on every path that leaves the block normally
   * (a parked boot sets it to null explicitly).
   */
  let custody: EstablishMasterResult | null;
  try {
    if (passphrase !== undefined) {
      // Which source it came from follows the same fall-through the predicate
      // above applies: an empty `--passphrase` is not the option's answer.
      passphraseSource = isOperatorSuppliedCredential(options.passphrase)
        ? "option"
        : "env";
    } else if (envRecoveryKey === undefined) {
      const resolved = await resolveHostLocalBootCredential({
        storage,
        storagePath: config.storage_path,
        // Defaults ARE the production readers, so this call is byte-identical to
        // the un-injected one unless a test supplies a seam. MUST MATCH the
        // injection `createSanctuaryServer` makes in `src/index.ts`
        // (`resolveHandsFreeBootCredential`): both boots hand the resolver the
        // same two readers under the same names, which is what lets one test
        // pin either boot against the same synthetic host state.
        readStored: options.__testReadStoredPassphrase ?? readStoredPassphrase,
        readCustodyKey:
          options.__testReadKeychainCustody ?? readKeychainCustodyKeyStatus,
      });
      if (resolved.kind === "passphrase") {
        passphrase = resolved.value;
        passphraseSource =
          resolved.provenance.displaySource === "keychain"
            ? "keychain"
            : "fallback-file";
        // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
        console.error(
          `Passphrase: loaded from ${resolved.provenance.location} (service ${keychainServiceFor(config.storage_path, homedir())})`
        );
      } else if (resolved.kind === "keychain-key") {
        bootKeychainKey = resolved.key;
        // Record the SOURCE even though no passphrase was read: the diagnostics
        // downstream name the credential that actually opened the fortress, and
        // an unset source there reads as "the recovery key".
        passphraseSource = "enrolled-custody-key";
        // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
        console.error(
          `Custody: opened with the ${resolved.provenance.location} for this fortress.`
        );
      } else if (resolved.kind === "fail-closed") {
        // Not thrown here: the refusal below still owes the operator the
        // actionable diagnostic (enrolled factors, keyring reachability, the
        // recovery command, tenant discovery), and `allowPark` may turn this
        // into a parked boot instead. Carry the report to that site.
        hostLocalReport = resolved.report;
        // A wrong-credential refusal needs all available sources read and rejected; any unreadable source may recover while parked.
        if (options.serviceMode && resolved.report.rejected.length > 0 && resolved.report.indeterminate.length === 0 && !resolved.report.integrityIndeterminate) throw new DashboardServiceRefusal("unlock-credential-wrong");
      }
      // resolved.kind === "virgin": no custody state at all; fall through to the
      // audited first run below.
    }

    // Unified custody path (core/master-custody.ts): envelope-first, legacy
    // markers migrated in place, first runs create the envelope. The dashboard
    // can no longer derive a different master than the MCP server or the
    // castle-wall CLI for the same fortress.
    //
    // v0.10.4 hints preserved: before failing against a tenant we cannot
    // unlock, surface discoverable sub-tenants - the common Mini1 failure mode
    // is `sanctuary dashboard` run against a default root while sub-tenants
    // hold their own keychain entries.
    const isFirstRun =
      (await readCustodyEnvelope(storage)) === null &&
      (await storage.read("_meta", "key-params")) === null &&
      (await storage.read("_meta", "recovery-key-hash")) === null;

    if (options.serviceMode && isFirstRun) throw new DashboardServiceRefusal("fortress-uninitialized");

    if (isFirstRun && !passphrase && !envRecoveryKey) {
      // v0.10.4: refuse to silently fresh-install over a host that already
      // has wrapped tenants. Pre-fix the dashboard would generate a brand-new
      // recovery key in the default root, which made the operator think they
      // had just lost access to N other tenants.
      const otherTenants = await discoverableSubTenants(
        config.storage_path,
        options.discoveryOptions,
      );
      if (otherTenants.length > 0) {
        throw new Error(
          `Sanctuary Dashboard: ${config.storage_path} has no Sanctuary state, but other wrapped tenants exist on this host.\n` +
          `Refusing to generate a new recovery key over the default root - that would obscure the existing tenants.\n\n` +
          renderTenantDiscoveryHint(otherTenants)
        );
      }
      // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
      console.error(
        "Warning: No existing Sanctuary data found. The standalone dashboard\n" +
        "is typically started after the MCP server has been run at least once.\n" +
        "Generating a new master key for this installation.\n"
      );
    }

    // Slice 2 (park-not-exit): does a wrapped fortress already exist on disk?
    // Park is allowed ONLY when there is a real envelope to unlock LATER (not on
    // a first run, which keeps today's warn/refuse behavior). Checked before the
    // establishMaster attempt so we can distinguish "credential missing for an
    // existing fortress" (park-eligible) from "first run, nothing here".
    const envelopeExists = (await readCustodyEnvelope(storage)) !== null;

    try {
      custody = await establishMaster({
        storage,
        ...(passphrase ? { passphrase } : {}),
        ...(bootKeychainKey ? { keychainKey: bootKeychainKey } : {}),
        ...(envRecoveryKey ? { recoveryKey: envRecoveryKey } : {}),
        // The standalone dashboard is a service boot, not a custody-setup
        // ceremony (no re-entry verification flow) - first runs here are the
        // audited degraded install mode, same as the MCP stdio boot. A fresh
        // recovery key (a wrap of the one true master) is minted and
        // disclosed below regardless of credential mode.
        firstRun: {
          installMode: options.noConfirm ? "headless" : "stdio-server",
          mintRecoveryKey: true,
        },
        storagePathHint: config.storage_path,
      });
    } catch (err) {
      if (err instanceof AggregateError) {
        // SAFETY: stderr is the operator-facing channel for standalone cleanup failure; the fixed string carries no state.
        console.error(STANDALONE_CLEANUP_FAILURE);
        throw err;
      }
      // A SUPPLIED credential that fails to verify stays fail-closed (no boot
      // with a wrong master - that silently splits state). Carry the v0.10.4
      // diagnostics in the error: the per-tenant Keychain service name and the
      // canonical schema doc, never a bare SANCTUARY_PASSPHRASE=<your-passphrase>
      // hint (misleading on multi-tenant hosts).
      //
      // NOTE: a supplied-but-wrong credential is NEVER park-eligible. Park is
      // strictly "a wrapped fortress is here, I do not hold the key yet"; a wrong
      // key is an operator error that must surface loudly, parked or not.
      if (
        (err instanceof CustodyUnlockError ||
          err instanceof CustodyMigrationRefusedError) &&
        // The enrolled custody factor counts as a supplied credential here: the
        // resolver VERIFIED it against this envelope, so a failure at
        // establishment is a fortress-integrity condition (a rotation landing
        // mid-boot), never "no credential". Treating it as missing would route
        // an operator to supply a key they already hold.
        (passphrase || envRecoveryKey || bootKeychainKey !== undefined)
      ) {
        if (options.serviceMode) throw new DashboardServiceRefusal("unlock-credential-wrong");
        throw new Error(
          `Sanctuary Dashboard: Encrypted identities found but NONE loaded - the supplied\n` +
          `credential does not unlock the fortress at ${config.storage_path}.\n` +
          `Refusing to start with a wrong master key (that would split state, not recover it).\n\n` +
          `This tenant's Keychain service: ${keychainServiceFor(config.storage_path, homedir())}\n` +
          `Retrieve the stored passphrase with:\n` +
          `  security find-generic-password -s ${keychainServiceFor(config.storage_path, homedir())} -w\n\n` +
          `See server/docs/keychain-schema.md for the keychain layout and recovery options.`,
          { cause: err }
        );
      }
      // Credential-missing for an EXISTING fortress. Slice 2: if park is enabled
      // (supervised LaunchAgent path) boot PARKED instead of throwing (the
      // KeepAlive crash-loop fix). Otherwise keep the ACTIONABLE diagnostic:
      // enrolled factors, OS keyring reachability, GUI-unlock steps, recovery
      // command, and tenant discovery hints. Never prints an on-disk key location.
      if (
        err instanceof CustodyUnlockError &&
        !passphrase &&
        !envRecoveryKey &&
        bootKeychainKey === undefined
      ) {
        if (options.allowPark && envelopeExists) {
          // custody stays null -> fall through to the park boot below.
          custody = null;
        } else {
          const factors = await readEnrolledFactors(storage);
          // Reachability comes from the resolver's OWN keyring read, not a second
          // probe. Two independent reads can disagree (an unlock, a transient
          // D-Bus fault, a keychain prompt answered between them), and this
          // refusal prints both blocks: an actionable block saying the custody
          // item is MISSING above an accepted-sources block saying that same
          // item was present is a contradiction an operator acts on wrongly.
          // Undefined only when the enrolled-custody-key source was never
          // consulted, in which case the actionable block simply omits the
          // keyring-state paragraph rather than guessing.
          const keychainReachability = factors.hasKeychainFactor
            ? hostLocalReport?.enrolledCustodyKeyItem
            : undefined;
          const actionable = buildActionableUnlockMessage({
            ...factors,
            ...(keychainReachability !== undefined ? { keychainReachability } : {}),
            storagePathHint: config.storage_path,
            keychainServiceHint: keychainServiceFor(config.storage_path, homedir()),
          });
          const otherTenants = await discoverableSubTenants(
            config.storage_path,
            options.discoveryOptions,
          );
          // MUST MATCH the refusal `protect`, `export-passphrase` and the MCP
          // stdio boot print: `custodyCredentialRefusal` in
          // `wrap/custody-credential.ts`. The operator and the release
          // acceptance kit read ONE listing of the sources that are tried, in
          // the order they are tried, whichever verb refused. `hostLocalReport`
          // is undefined only when an operator source short-circuited the
          // host-local lookup, and that case is handled by the branch above.
          const acceptedSources =
            hostLocalReport === undefined
              ? ""
              : `${custodyCredentialRefusal(hostLocalReport, config.storage_path).message}\n\n`;
          throw new Error(
            `Sanctuary Dashboard:\n${actionable}\n\n` +
            acceptedSources +
            (otherTenants.length > 0 ? renderTenantDiscoveryHint(otherTenants) + "\n" : "") +
            `See server/docs/keychain-schema.md for the keychain layout and recovery options.`,
            { cause: err }
          );
        }
      } else {
        throw err;
      }
    }
  } finally {
    // Zero the OS-keyring-derived factor whether establishment succeeded,
    // refused, parked, or was never reached because a fortress read faulted
    // first: no key material lingers past the operation that needed it
    // (MUST-NEVER 6). MUST MATCH the same zeroization in
    // `createSanctuaryServer` (src/index.ts), which holds the factor across a
    // window with no fortress reads in it and so wraps establishment alone.
    bootKeychainKey?.fill(0);
  }

  let session: StandaloneSession | undefined = custody ? {
    constructionWork: new ConstructionWork(),
    disposeFederation: async () => {}, scrubFederationRecords: [],
    custody, saveBaseline: false, attached: false, preserveRuntime: false,
  } : undefined;
  let policyExit = false;
  let stopping = false;
  let unlockAttempt: Promise<boolean> | undefined;
  let initialWiring: Promise<void> | undefined;
  let wiringFailed = false;
  let binding: Promise<void> | undefined;
  const cancellation = new AbortController();
  let signalStopped = false;
  const reportedCleanupErrors = new Set<unknown>();
  const reportCleanup = (error: unknown) => {
    if (reportedCleanupErrors.has(error)) return;
    reportedCleanupErrors.add(error);
    // SAFETY: stderr is the operator-facing channel for standalone cleanup failure; the fixed string carries no state.
    console.error(STANDALONE_CLEANUP_FAILURE);
  };
  const signalCleanup = async () => {
    signalStopped = true;
    // Process exit closes the terminal prompt while stop joins the session's owned work.
    session?.cancelEscrow?.();
    // Stop reports cleanup errors separately from any joined operation failure.
    await stop().catch(() => undefined);
  };
  let unregisterHostedCleanup: (() => void) | undefined;
  let stopPromise: Promise<void> | undefined;
  let stopChannel: (() => Promise<void>) | undefined;
  let sealFederation: (() => void) | undefined;
  const exitBookkeeping = () => {
    if (!session?.preserveRuntime) void session?.clearRuntime?.().catch(() => undefined);
  };
  const stop = (): Promise<void> => {
    stopping = true;
    // Stop seals federation admission before yielding to pending wiring.
    sealFederation?.();
    cancellation.abort();
    return stopPromise ??= Promise.resolve().then(async () => {
      standaloneExitCleanups.delete(exitBookkeeping);
      const errors: unknown[] = [];
      const cleanupErrors: unknown[] = [];
      try {
        // A pending bind must settle before closing its eventual listener.
        await binding?.catch(() => undefined);
        if (options.serviceMode) markDashboardServiceStopping(config.storage_path);
        // Closing admission and joining unlock run together because an HTTP unlock can be in flight.
        const channelClosed = collectCleanup(cleanupErrors, () => stopChannel?.());
        await collectCleanup(errors, () => unlockAttempt);
        await initialWiring;
        await channelClosed;
        if (session) await collectCleanup(cleanupErrors, () => finalizeStandaloneSession(session!));
        for (const error of cleanupErrors) reportCleanup(error);
        throwCleanupErrors([...new Set([...errors, ...cleanupErrors])]);
      } finally {
        // Signals must join this cached stop until all cleanup phases settle.
        standaloneSignalCleanups.delete(signalCleanup);
        unregisterHostedCleanup?.();
        if (options.processLifecycle) process.removeListener("exit", exitBookkeeping);
      }
    });
  };
  if (options.processLifecycle) {
    // Hosted registration precedes any await so signals can join stop during boot.
    unregisterHostedCleanup = options.processLifecycle.registerCleanup(signalCleanup);
    process.on("exit", exitBookkeeping);
  }

  try {
  // 6. Load principal policy (NO master key needed, safe in park too). This
  // is the one non-encrypted dep park constructs so the approval-channel
  // config (timeouts) is valid and the unlock/login UI can serve (Q1).
  let policy: PrincipalPolicy;
  try {
    // Must match persistMissingDefault in principal-policy/loader.ts: managed boot keeps missing defaults in memory for rollback.
    policy = await loadPrincipalPolicy(config.storage_path, { persistMissingDefault: !options.serviceMode });
    // Boot must not resume after stop has finalized the session.
    cancellation.signal.throwIfAborted();
  } catch (err) {
    if (err instanceof MalformedPrincipalPolicyError) {
      // Must match loadPrincipalPolicy in principal-policy/loader.ts: only malformed contents are a permanent refusal.
      if (options.serviceMode && err.cause === undefined) throw new DashboardServiceRefusal("policy-invalid");
      if (options.serviceMode) throw err;
      // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
      console.error(`\nSanctuary cannot start.\n${err.message}\n`);
      policyExit = true;
    }
    throw err;
  }

  // 7. Resolve dashboard config (no master key needed).
  const dashboardPort = options.port ?? config.dashboard.port;
  const dashboardHost = options.host ?? config.dashboard.host;

  let authToken: OperatorCredentialInput | undefined = config.dashboard.auth_token || storedCredential;
  let generatedParkAuthToken = false;
  if (
    authToken === "auto" ||
    (options.allowPark && !authToken) ||
    // Fix round 1, F1: the protect starter opts into a minted token when no
    // source configured one (see StandaloneDashboardOptions doc). Reuses the
    // exact "auto" mint + operator-token print machinery.
    (options.mintAuthTokenIfAbsent && !authToken)
  ) {
    authToken = randomBytes(32).toString("hex");
    generatedParkAuthToken = true;
  }

  // 8. Create the dashboard channel. Constructed BEFORE the master-key-derived
  // deps so the SAME instance can be used by both the unlocked boot path and
  // the parked boot path (which attaches the unlocked deps later, in-process).
  const dashboard = new DashboardApprovalChannel({
    enforcement_platform: options.__testEnforcementPlatform,
    port: dashboardPort,
    host: dashboardHost,
    timeout_seconds: policy.approval_channel.timeout_seconds,
    auth_token: authToken,
    tls: config.dashboard.tls,
    service_mode: options.serviceMode,
    auto_open: options.noOpen ? false : config.dashboard.auto_open ?? true, // Default to auto-open in standalone mode
    allow_plaintext_remote:
      options.allowPlaintextRemote ?? config.dashboard.allow_plaintext_remote,
  });
  stopChannel = dashboard.stop.bind(dashboard);
  sealFederation = () => dashboard.sealFederationWork();
  dashboard.stop = stop;
  if (!options.processLifecycle) {
    registerStandaloneProcessCleanup(signalCleanup);
    standaloneExitCleanups.add(exitBookkeeping);
  }
  dashboard.setStandaloneMode(true);

  // ── Slice 2: PARK BOOT (no master key) ──────────────────────────────────
  // A wrapped fortress is present but we hold no credential. Bind the listener,
  // serve the honest locked surface, register the in-process unlock door, and
  // STAY UP (no exit -> no KeepAlive crash-loop). NO master-key-derived deps
  // are constructed: no audit log, no identity manager, no baseline, no hub.
  // `/api/readiness` reports `ready:"locked"` for free (identityManager is
  // absent); every protected route hits its existing fail-closed empty path.
  if (custody === null) {
    dashboard.setParked(true);
    // Single-shot guard: serialize concurrent unlock attempts so a successful
    // unlock wires the deps EXACTLY once even if two authenticated requests
    // race (loopback bypasses the rate limit). The first attempt to reach a
    // verified master wins; later attempts that arrive while one is in flight
    // (or after success) are rejected without re-wiring.
    let unlockInFlightOrDone = false;
    dashboard.setUnlockHandler((credential) => {
      if (stopping || unlockInFlightOrDone) return Promise.resolve(false);
      unlockInFlightOrDone = true;
      unlockAttempt = (async () => {
        let unlockCustody: EstablishMasterResult;
        try {
          // Use the same custody derivation so deferred unlock has no weaker credential path.
          unlockCustody = await establishMaster({
            storage,
            ...("passphrase" in credential
              ? { passphrase: credential.passphrase }
              : { recoveryKey: credential.recoveryKey }),
            storagePathHint: config.storage_path,
          });
        } catch (error) {
          // Establishment aggregates its operation and release errors; retry requires completed cleanup.
          if (error instanceof AggregateError) {
            stopping = true;
            reportCleanup(error);
            throw error;
          } else {
            // A wrong credential leaves the channel parked without attaching dependencies.
            unlockInFlightOrDone = false;
          }
          return false;
        }
        const attemptSession: StandaloneSession = {
          constructionWork: new ConstructionWork(),
          disposeFederation: async () => {}, scrubFederationRecords: [],
          custody: unlockCustody, saveBaseline: false, attached: false, preserveRuntime: false,
        };
        session = attemptSession;
        try {
          if (!stopping) {
            await wireUnlockedDeps({
              dashboard, custody: unlockCustody, session: attemptSession, isStopping: () => stopping,
              storage, config, policy, options, dashboardHost, dashboardPort,
              passphrase: "passphrase" in credential ? credential.passphrase : undefined,
              passphraseSource: "passphrase" in credential ? "option" : null,
            });
          }
          if (stopping) return false;
          dashboard.setParked(false);
          if (options.serviceMode) publishDashboardServiceState(config.storage_path, false, config.dashboard.auth_token ? "configured" : "saved", storedCredential?.savedDigestFingerprint());
          return true;
        } catch (error) {
          if (attemptSession.attached || attemptSession.exitCode !== undefined) {
            // Fatal provisioning and committed routes require shutdown, never retry admission.
            // stop() joins this failing attempt, so it always rejects here; it has already reported any real cleanup failure, and the status must stay nonzero.
            void stop().catch(() => undefined).then(() => {
              process.exit(attemptSession.exitCode ?? 1); // General failure unless provisioning selected a status.
            });
            throw error;
          }
          try {
            await finalizeStandaloneSession(attemptSession);
          } catch (cleanupError) {
            stopping = true;
            reportCleanup(cleanupError);
            throw error;
          }
          // Retry requires completed disposal so partial wiring cannot become a serving session.
          session = undefined;
          unlockInFlightOrDone = false;
          return false;
        }
      })();
      // HTTP keeps its generic refusal while stop retains the attempt's rejected outcome.
      return unlockAttempt.catch(() => false);
    });

    binding = dashboard.start({ exitCleanOnAddrInUse: true });
    await binding;
    cancellation.signal.throwIfAborted();
    if (dashboard.addrInUse()) {
      // The installed service uses SuccessfulExit=false; a clean port-race exit stops it.
      // An unconditional KeepAlive=true job would restart even after exit zero.
      await stop();
      return dashboard;
    }

    if (options.serviceMode) publishDashboardServiceState(config.storage_path, true, config.dashboard.auth_token ? "configured" : "saved", storedCredential?.savedDigestFingerprint());
    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand.
    console.error(`Sanctuary Dashboard v${SANCTUARY_VERSION} (standalone mode, PARKED)`);
    console.error(`Storage: ${config.storage_path}`);
    console.error(`State: LOCKED (awaiting operator unlock; no master key held).`);
    console.error(`Listening: http://${dashboardHost}:${dashboardPort}`);
    if (!options.serviceMode && generatedParkAuthToken && typeof authToken === "string") {
      // SAFETY: stderr is the operator-facing CLI channel for this generated unlock token.
      console.error(`Operator token: ${authToken}`);
    }
    // SAFETY: stderr is the operator-facing CLI channel for parked-start guidance.
    console.error(
      `The read surface is dark until you unlock. The process will stay up\n` +
      `(parked) across restarts; it does NOT auto-unlock.`,
    );
    return dashboard;
  }

  const wiring = wireUnlockedDeps({
    dashboard, custody, session: session!, isStopping: () => stopping,
    storage, config, policy, options, dashboardHost, dashboardPort,
    passphrase, passphraseSource,
  });
  initialWiring = wiring.then(() => undefined, () => { wiringFailed = true; });
  await wiring;
  cancellation.signal.throwIfAborted();

  // Fix round 1, F3 (dashboard fold): `wireUnlockedDeps` above wrote this
  // tenant's runtime.json BEFORE the listener binds. If the bind FAILS
  // (EADDRINUSE from a foreign port owner, TLS refusal, ...), that record
  // survives with a LIVE pid pointing at a port we never served — and a
  // protect ensure-and-reuse pass could then bless the port's FOREIGN owner
  // as "the running dashboard" (its health probe answers, the pid is alive).
  // Clear the record at this one chokepoint before rethrowing, so a failed
  // boot leaves no live-looking runtime record behind. The park path is
  // untouched (it binds BEFORE any runtime write), and the allowPark
  // single-owner stand-down below is untouched: there the port's owner is a
  // SAME-tenant Sanctuary dashboard, so a surviving record that resolves to
  // it stays truthful.
  try {
    binding = dashboard.start({ exitCleanOnAddrInUse: !!options.allowPark });
    await binding;
  } catch (err) {
    try {
      await clearTenantRuntime(config.storage_path);
    } catch {
      /* best-effort: the bind failure below is the error that matters */
    }
    throw err;
  }
  if (options.allowPark && dashboard.addrInUse()) {
    // Stand-down must preserve the runtime record used by the port owner.
    session!.preserveRuntime = true;
    // A stop during the bind still rejects startup, but only after the owner's record is marked preserved.
    cancellation.signal.throwIfAborted();
    await stop();
    return dashboard;
  }
  // Outside the bind-failure catch, so cancellation never clears a runtime record this bind did not fail on.
  cancellation.signal.throwIfAborted();
  if (!options.serviceMode && generatedParkAuthToken && typeof authToken === "string") {
    // Fix round 1, F1: a minted token must reach the operator on the
    // UNLOCKED boot path too (the park path already prints it). Loopback
    // auto-auth keeps the browser one-click after unlock; this full token is
    // what the operator needs for the bearer-gated mutation routes.
    // SAFETY: stderr is the operator-facing CLI channel for this generated token.
    console.error(`Operator token: ${authToken}`);
  }
  if (options.serviceMode) publishDashboardServiceState(config.storage_path, false, config.dashboard.auth_token ? "configured" : "saved", storedCredential?.savedDigestFingerprint());
  return dashboard;
  } catch (error) {
    const errors: unknown[] = [error];
    try {
      await stop();
    } catch (cleanupError) {
      // An in-guard stop already carries its cleanup outcome; do not wrap it twice.
      if (cleanupError !== error) errors.push(cleanupError);
    }
    // A signal-started stop leaves the exit to the signal handler; settling here would reach the CLI's start-failure exit first.
    if (signalStopped) return await new Promise<never>(() => undefined);
    const exitCode = policyExit ? 1 : session?.exitCode;
    if (exitCode !== undefined) {
      process.exit(exitCode);
    }
    if (errors.length > 1) {
      throw new AggregateError(
        errors,
        wiringFailed && session?.releaseFailed
          ? "dashboard dependency wiring failed and its master-write barrier did not release cleanly"
          : STANDALONE_CLEANUP_FAILURE,
        { cause: error },
      );
    }
    throwCleanupErrors(errors);
    throw error;
  }
}

/**
 * Slice 2 (park-not-exit): build and attach all MASTER-KEY-DERIVED dependencies
 * to an already-constructed dashboard channel. Extracted verbatim from the
 * original `startStandaloneDashboard` post-master block so BOTH the
 * boot-with-credential path AND the in-process unlock-later path run the
 * IDENTICAL wiring. No custody logic lives here beyond the recovery-key
 * disclosure / custody-audit that the boot path already performed; this is a
 * mechanical move, not new custody behavior.
 *
 * After this resolves, the dashboard holds the identity manager (so
 * `/api/readiness` reports `serving`), the audit log, baseline, hub/v1.1
 * bindings, task service, distress inbox, and loopback auto-auth: exactly the
 * unlocked surface.
 */
async function wireUnlockedDeps(args: {
  dashboard: DashboardApprovalChannel;
  custody: EstablishMasterResult;
  session: StandaloneSession;
  isStopping: () => boolean;
  storage: FilesystemStorage;
  config: Awaited<ReturnType<typeof loadConfig>>;
  policy: PrincipalPolicy;
  options: StandaloneDashboardOptions;
  dashboardHost: string;
  dashboardPort: number;
  passphrase: string | undefined;
  /** MUST MATCH the `passphraseSource` union in `startStandaloneDashboard`. */
  passphraseSource:
    | "option"
    | "env"
    | "keychain"
    | "fallback-file"
    | "enrolled-custody-key"
    | null;
}): Promise<void> {
  const {
    dashboard,
    custody,
    session,
    isStopping,
    storage,
    config,
    policy,
    options,
    dashboardHost,
    dashboardPort,
    passphrase,
    passphraseSource,
  } = args;
  const masterKey = custody.masterKey;
  session.disposeFederation = () => dashboard.disposeFederation();
  // Retry opens federation admission after the prior attempt finishes disposal.
  await dashboard.beginFederationSession();

  // Durable off-host escrow for a freshly minted recovery key (the core fix).
  // The recovery key is NEVER written inside the fortress dir and NEVER printed
  // to stdout/stderr/log: it is disclosed ONLY on the controlling terminal
  // (/dev/tty) for the human to store in their password manager, and/or
  // escrowed to an explicit off-host target (--recovery-out / OS keyring). A
  // hard provisioning gate fails closed if non-interactive AND no escrow target
  // was provided, rather than silently leaving the key uncaptured.
  if (custody.mintedRecoveryKey) {
    try {
      const escrowOpts: Parameters<typeof escrowBootRecoveryKey>[0] = {
        recoveryKey: custody.mintedRecoveryKey,
        storagePath: config.storage_path,
        fortressId: fortressIdFromStoragePath(config.storage_path),
        // Durability comes from the controlling-terminal disclosure (the human
        // stores it in their password manager, confirmed interactively) and/or
        // an explicit off-host target (--recovery-out / SANCTUARY_RECOVERY_OUT).
        // When a passphrase is in play we ALSO escrow the recovery key to the
        // OS keyring (best-effort, read-back-verified) exactly as
        // `sanctuary init` does, giving a passphrase-provisioned fortress a
        // recoverable second factor. Under --no-confirm the gate then requires
        // one of those durable targets and fails closed otherwise.
        attemptKeychainEscrow: !!passphrase,
      };
      if (options.recoveryOut !== undefined) {
        escrowOpts.recoveryOut = options.recoveryOut;
      }
      if (options.noConfirm) escrowOpts.noConfirm = true;
      // Terminal confirmation need not finish to stop; no master-derived work may follow cancellation.
      const cancelled = new Promise<void>((resolve) => { session.cancelEscrow = resolve; });
      try {
        await Promise.race([escrowBootRecoveryKey(escrowOpts), cancelled]);
      } finally {
        delete session.cancelEscrow;
      }
      if (isStopping()) return;
    } catch (err) {
      if (
        err instanceof BootRecoveryKeyEscrowRequiredError ||
        err instanceof BootRecoveryKeyCaptureDeclinedError
      ) {
        // SAFETY: stderr is the operator-facing CLI channel for this subcommand.
        // The error message NEVER contains the recovery key itself.
        console.error(`\nSanctuary Dashboard: ${err.message}\n`);
        session.exitCode = 2;
      }
      throw err;
    }
  }

  // 5. Initialize audit log (for reading historical entries)
  const auditLog = new AuditLog(storage, masterKey);
  session.auditLog = auditLog;

  // G-2 (coordinator gate, 2026-08-22): roll back any exit-import left
  // interrupted by a prior hard kill on THIS fortress before the dashboard
  // reads or serves anything from storage. See index.ts's matching call
  // site for the full rationale (createSanctuaryServer, step 5b).
  await recoverInterruptedExitImportsOrThrow(storage, auditLog);

  // Unified Protect Slice 5 S5-6: bind the exclusive-egress posture PRODUCER
  // (the S5-P provider -- previously "no live producer exists"). Reads the
  // real root-supervised surfaces per call (exclusive-routing marker, S5-1
  // registry + dirty, S5-2 staging, gate runtime state, the oracle's signed
  // freshness token verified against the pinned public key). The coarse-wall
  // evidence probe is the SAME adjudicated-flow evidence surface the wrap
  // banner and feature-health already trust (never daemon self-report). A
  // provider throw is mapped to failedExclusiveEgressStatus by the
  // dashboard's shared fail-closed resolver (caps green, never silently
  // reads "no fine-grained agents"). darwin-only; elsewhere the provider
  // stays detached and every surface behaves exactly as before.
  if (process.platform === "darwin") {
    const { createExclusiveEgressPostureProducer } = await import(
      "./egress-gate/arming-wiring.js"
    );
    dashboard.setExclusiveEgressPostureProvider(
      createExclusiveEgressPostureProducer({
        fortressPath: config.storage_path,
        coarseWallArmed: async (): Promise<boolean> => {
          const { probeCoarseCastleWallEnforcementObserved } = await import("./wrap/cli.js");
          // The producer needs the coarse enforcement evidence only; protection
          // claims are resolved after this provider has produced the capped
          // verdict, avoiding recursion.
          return probeCoarseCastleWallEnforcementObserved(auditLog, config.storage_path);
        },
      }),
    );
  }

  // 5pre. Custody audit trail (mirrors the MCP server boot): record
  // envelope creation / migration / deferral - wrap types and install mode
  // only, never key material.
  if (custody.origin !== "envelope") {
    await auditLog.appendCritical({
      layer: "l2",
      operation:
        custody.origin === "first-run"
          ? "custody_envelope_created"
          : custody.origin === "legacy-deferred"
            ? "custody_migration_deferred"
            : "custody_legacy_migrated",
      identity_id: fortressIdFromStoragePath(config.storage_path),
      result: "success",
      details: custody.envelope
        ? {
            install_mode: custody.envelope.install_mode,
            wrap_types: custody.envelope.wraps.map((w) => w.type),
            verified_wraps: custody.envelope.wraps.filter((w) => w.verified)
              .length,
            origin: custody.origin,
            source: "dashboard-standalone",
          }
        : {
            origin: custody.origin,
            source: "dashboard-standalone",
            reason:
              "existing data could not be evidence-checked against this master; envelope not written",
          },
    });
  }

  // 5orphan. Custody-factor orphan detection (element 5): WARN before lockout.
  // Mirrors the MCP server boot path. Boot is NEVER refused on this signal
  // (F3); a locked/unreachable keyring is inconclusive and raises no alarm.
  try {
    const orphan = await detectCustodyFactorOrphan(storage, config.storage_path);
    if (orphan.verdict === "orphaned") {
      await auditLog.appendCritical({
        layer: "l2",
        operation: "custody_factor_orphan_detected",
        identity_id: fortressIdFromStoragePath(config.storage_path),
        result: "failure",
        details: {
          custody_service: orphan.custodyService,
          recovery_escrow: orphan.recoveryEscrow,
          source: "dashboard-standalone",
        },
      });
      // SAFETY: stderr is the operator-facing channel for boot diagnostics.
      console.error(`\nSanctuary Dashboard: ${orphan.message}\n`);
    }
  } catch (err) {
    console.error(
      "Sanctuary Dashboard: custody-factor orphan check could not complete: " +
        (err instanceof Error ? err.message : String(err))
    );
  }

  // 5a. Reset-history continuity (v1.0.2 item a). Same one-shot marker
  // consumption as the MCP server boot path (server/src/index.ts) so the
  // first fortress-unlock after `reset-passphrase --nuke` records continuity
  // regardless of whether that unlock is the MCP server or the standalone
  // dashboard.
  try {
    await consumeResetHistoryMarker({
      storagePath: config.storage_path,
      auditLog,
    });
  } catch (err) {
    if (err instanceof ResetHistoryMalformedError) {
      throw new Error(
        `Sanctuary Dashboard: ${err.message}\n` +
          `Refusing to start the dashboard while the reset-history marker is unreadable.`,
        { cause: err }
      );
    }
    throw err;
  }

  // 6. Baseline (master-key-derived; policy already loaded by the caller).
  const baseline = new BaselineTracker(storage, masterKey);
  session.baseline = baseline;
  await baseline.load();

  // 9. Initialize IdentityManager (reads existing identities from encrypted storage)
  const identityManager = new IdentityManager(storage, masterKey);
  const loadResult = await identityManager.load();

  // 10. Construct SHR generator options (enables /api/sovereignty and /api/shr)
  const shrOpts = { config, identityManager, masterKey };

  // 11. Empty handshake results - handshakes are in-memory per MCP session
  // and cannot be recovered in standalone mode.
  const handshakeResults = new Map<string, HandshakeResult>();

  // 11b. Initialize Sovereignty Profile store
  const profileStore = new SovereigntyProfileStore(storage, masterKey);
  await profileStore.load();

  // ── ATOMIC WIRING (custody fail-open fix) ────────────────────────────────
  // Slice 2 invariant: a parked dashboard holds NO master-key-derived deps and
  // serves NO protected state. The in-process unlock path therefore must be
  // all-or-nothing: if ANY load/save/construct below throws AFTER we have
  // attached even one dep, the dashboard would be HALF-UNLOCKED (it would lie
  // that it is parked via isParked() while `/api/readiness` serves and the
  // identity/audit/sovereignty routes hand back REAL decrypted state, and (if
  // the throw landed after the auto-auth attach) a co-resident loopback agent
  // could read it without the token). To make a failed unlock provably leave
  // the dashboard CLEANLY PARKED, every throwing await (construct, load, save,
  // writeTenantRuntime) runs FIRST, into local variables; the dashboard channel
  // is mutated ONLY in the synchronous, non-throwing ATTACH TAIL at the very
  // end. A failure anywhere above the tail throws BEFORE a single attach, so
  // nothing is attached and the dashboard stays parked. The caller's unlock
  // handler then fails closed (401) and releases its single-shot guard so a
  // legitimate retry still works.
  //
  // Build the dependency bundle as a local value; do NOT attach it yet.
  const deps = {
    policy,
    baseline,
    auditLog,
    identityManager,
    handshakeResults,
    shrOpts,
    sanctuaryConfig: config,
    profileStore,
    // Recognition panel (P5): storage for the local bridge-commitment list +
    // local attestation-store reputation evidence (counts, never a score).
    // Mirrors the embedded path (index.ts) so the standalone dashboard does
    // not silently degrade the committed-receipt count / reputation row to
    // the audit-event lower bound when composition is enabled.
    storage,
  } as const;
  // (setStandaloneMode(true) is already called on the channel by the caller.)

  // Federation Slice 3a: a federation rotate-root journal means the signing
  // master is mid-rotation. A half-rotated root must NEVER serve (fail closed):
  // skip loading ANY federation context so /v1/federation reports unprovisioned
  // until `sanctuary federation rotate-root --resume` completes the rotation.
  // The daemon still boots; the LIVE record (the OLD, valid root) is untouched.
  const federationRotating = await federationRotateRootInProgress(storage);
  if (federationRotating) {
    try {
      await auditLog.append(
        "l2",
        "federation_trust_root_load",
        "federation",
        { reason: "rotate_root_journal_present", action: "federation_held_off" },
        "failure",
      );
    } catch {
      // Fail closed regardless of audit durability.
    }
  }

  // Federation Slice 1: production boot is LOAD-ONLY. A persisted trust root
  // provisions /v1/federation/*; absence leaves federation honestly off.
  const federationRoot = federationRotating
    ? null
    : await provisionOrLoadFederationTrustRoot({
        storage,
        masterKey,
        mint: false,
        audit: async (event) => {
          try {
            await auditLog.append(
              "l2",
              event.operation,
              "federation",
              event.details,
              event.result,
            );
          } catch {
            // Federation remains fail-closed; dashboard boot should still report
            // provisioned:false rather than crash or mint a replacement root.
          }
        },
      });
  if (federationRoot !== null) {
    session.scrubFederationRecords.push(() => zeroRecordSecrets(federationRoot.record));
    if (isStopping()) return;
    // The real operator-approval gate for a LOCAL / sovereign_tee join. Model:
    // token-as-approval: the operator's live Tier-1 decision already happened at
    // the OPERATOR_SIGNED `authorize/init` that minted the bootstrap token, and
    // by the time this approver runs the ceremony has verified token signature +
    // fortress binding + expiry + node_mode + revocation + HKDF possession proof.
    // The approver ADDS the one control the ceremony lacks (single-use nonce
    // consumption, so a valid local join is NOT replayable for the token TTL),
    // denies operator_cloud (those route through the operator-cloud approver),
    // and fails closed on any missing / invalid input. It never auto-approves a
    // token-less or forged join. The nonce store is DURABLE (encrypted at rest
    // under the custody master), so a spent nonce survives a daemon restart and
    // a replay is denied for the whole token TTL even across a restart.
    // (createAutoApprove / createAutoDeny are tests-only and must never appear
    // here.)
    const nonceStore = BootstrapNonceStore.durableFromBoot(storage, masterKey);
    // Trust-root getters transfer owned copies so renewal may wipe them after signing.
    await dashboard.setFederationContext({
      ...federationRoot.context,
      approver: createStandaloneJoinApprover({
        pinned_master_pubkey: federationRoot.context.pinnedMasterPubkey,
        issuing_principal_cert: federationRoot.context.issuingPrincipalCert,
        getIssuingPrincipalPrivateKey:
          federationRoot.context.getIssuingPrincipalPrivateKey,
        getMasterPrivateKey: federationRoot.context.getMasterPrivateKey,
        nonceStore,
      }),
    }, "owned");
  } else if (!federationRotating) {
    // Federation Slice 3a: the JOINER half. A second machine that ran a real
    // join persists a NON-ISSUER joiner trust root; production boot loads it
    // (never mints; a joiner has no master to mint from) into a non-issuer
    // context with NO approver. This provisions /v1/federation reads and
    // /sync/peer (cert-chain verified) but structurally refuses issuance.
    // Issuer precedence: only attempted when no issuer root exists (Q3). A
    // malformed/tampered joiner record fails closed (load returns null) and
    // leaves federation honestly off; boot never crashes, never mints.
    // (Also skipped while a rotate-root journal exists: fail closed until resume.)
    const joinerRoot = await loadFederationJoinerTrustRoot({
      storage,
      masterKey,
      audit: async (event) => {
        try {
          await auditLog.append(
            "l2",
            event.operation,
            "federation",
            event.details,
            event.result,
          );
        } catch {
          // Federation remains fail-closed; dashboard boot reports
          // provisioned:false rather than crash or mint a replacement root.
        }
      },
    });
    if (joinerRoot !== null) {
      session.scrubFederationRecords.push(() => joinerRoot.record.local_node_private_key.fill(0));
      if (isStopping()) return;
      // No approver: a joiner is a non-issuer and cannot run the approval gate.
      await dashboard.setFederationContext(joinerRoot.context);
    } else {
      // Operator Cloud (Slice 3 boot-wire): the operator_cloud JOINED-NODE half.
      // A cloud node that completed a real operator_cloud join persists a
      // NON-ISSUER scoped-custody joined-node record; production boot loads it
      // (never mints; a cloud node has no master to mint from) into a non-issuer
      // operator_cloud context with NO approver. This provisions /v1/federation
      // reads + /sync/peer (cert-chain verified) but structurally refuses
      // issuance. Tried only when neither an issuer nor a local joiner root
      // loaded. A malformed/tampered/cross-operator record fails closed (load
      // returns null) and leaves federation honestly off; boot never crashes,
      // never mints. Honest trust boundary (Option A): the provider is in this
      // node's trust boundary until a TEE exists; the joined-node record carries
      // that disclosure verbatim. (Also skipped while a rotate-root journal
      // exists: fail closed until resume.)
      const operatorCloudNode = await provisionOrLoadOperatorCloudJoinedNode({
        storage,
        masterKey,
        audit: async (event) => {
          try {
            await auditLog.append(
              "l2",
              event.operation,
              "federation",
              event.details,
              event.result,
            );
          } catch {
            // Federation remains fail-closed; dashboard boot reports
            // provisioned:false rather than crash or mint a replacement record.
          }
        },
      });
      if (operatorCloudNode !== null) {
        if (isStopping()) return;
        // No approver: operator_cloud is structurally non-issuer and cannot run
        // the approval gate. The generalized non-issuer guard inside
        // setFederationContext re-asserts that this context carries no issuer
        // authority.
        await dashboard.setFederationContext(operatorCloudNode.context);
      }
    }
  }

  // M-10: wire the DURABLE OPERATOR_SIGNED authorization spent-set for every
  // unlocked dashboard, including the default non-federated single-node path.
  // This store is separate from federation sync state so protect/unprotect do
  // not require federation provisioning, while a durable write failure still
  // denies before any authorized effect.
  if (isStopping()) return;
  await dashboard.setOperatorAuthorizationSpentStore(
    OperatorAuthorizationSpentStore.durableFromBoot(storage, masterKey),
  );

  // Federation 3/3b P0: wire the DURABLE peer-sync security-state store and
  // rehydrate it whenever federation is provisioned (issuer OR joiner). This
  // makes the per-sender accepted high-water, the outbound high-water, and the
  // folded revocation projection survive a daemon restart, so a captured
  // envelope is rejected after restart and a revoked node stays revoked across
  // reboot (closing the standing forgotten-revocation weakness). A
  // present-but-corrupt record latches sync unavailable (fail closed) rather
  // than booting on empty anti-replay memory; an absent record (fresh fortress)
  // serves normally. Skipped while a rotate-root journal exists (federation is
  // held off) and when federation never provisioned. The store mirrors the #741
  // durable replay stores: AES-256-GCM under a custody-master purpose key.
  if (isStopping()) return;
  if (!federationRotating && dashboard.isFederationProvisioned()) {
    await dashboard.setFederationSyncStateStore(
      new FederationSyncStateStore({ storage, masterKey }),
    );
    if (isStopping()) return;
    await dashboard.setFederationReissueChallengeStore(
      FederationReissueChallengeStore.durableFromBoot(storage, masterKey),
    );
  }

  // v1.1.1 hotfix: light up the v1.1 dashboard at /v1.1 plus the operator
  // hub API at /api/hub/*. Legacy routes at / continue to serve. The
  // primary identity (if any) scopes the hub; an empty identity registry
  // falls back to a synthesized fortress-local label so the API surface
  // stays consistent across boots without any identity unlocked.
  const hubIdentityId =
    identityManager.getPrimaryIdentityId() ??
    fortressOwnerLabel(config.storage_path);
  const compiledContextRuntime = createCompiledContextRuntime({
    storage,
    masterKey,
    auditLog,
    fortressId: fortressIdFromStoragePath(config.storage_path),
    identityId: hubIdentityId,
  });
  // WP-V1.2-5: construct + load the Intelligence Substrate Selector against
  // the unlocked fortress so the v1.1 dashboard's Intelligence panel has
  // a live config to render. `load()` is also the local-intelligence load-
  // integrity checkpoint, so this entrypoint classifies the persisted record
  // exactly as `index.ts` does.
  //
  // Neither binding carries a "not configured" initial value any more, and
  // that is the point rather than a tidy-up: this block now either completes
  // or throws, so there is no third state in which the dashboard runs with a
  // selector-less binding. A `= false` seed here would be unreachable and
  // would read as though a degraded start were still possible.
  let intelligenceSelector: SubstrateSelector;
  // Rho-2.5: whether the consent-gated Tier B redactor was installed on
  // the selector below. Threaded into the v1.1 PII binding so the
  // /api/query-anonymity/pii route reports the truthful effective state.
  let tierBPiiRedactorInstalled: boolean;
  try {
    intelligenceSelector = new SubstrateSelector({
      storage,
      masterKey,
      auditLog,
      identityId: hubIdentityId,
      compiledContextScanner: compiledContextRuntime.scanner,
    });
    await intelligenceSelector.load();
    // Rho-2.5: install the consent-gated Tier B PII redactor via THE
    // shared chokepoint. fortressId matches the buildV11Bindings call
    // below so the route + the live scrub read the same encrypted config.
    tierBPiiRedactorInstalled = installConsentGatedRedactor({
      selector: intelligenceSelector,
      storage,
      masterKey,
      fortressId: fortressIdFromStoragePath(config.storage_path),
    });
  } catch (err) {
    // ALLOWLIST, not denylist, and the allowlist of degradable conditions is
    // empty: every failure of this block refuses startup, and the shared
    // classifier only names which condition refused. Degrading here would let
    // a dashboard come up with local intelligence quietly switched off. MUST
    // MATCH the same refusal in `index.ts`; the two entrypoints share one
    // fortress, so a record either entrypoint refuses must not be startable
    // through the other, and both read the classifier rather than each
    // deciding for itself.
    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error(`\nSanctuary cannot start.\n${describeIntelligenceBootFailure(err)}\n`);
    throw err;
  }
  const v11Bindings = buildV11Bindings({
    constructionWork: session.constructionWork,
    streamPublisher: {
      publishInbox: (frame) => dashboard.broadcastSSE("inbox", frame),
      publishAgentStatus: (snapshot) => dashboard.broadcastSSE("agent_status", snapshot),
    },
    identityId: hubIdentityId,
    fortressId: fortressIdFromStoragePath(config.storage_path),
    auditLog,
    // v1.1.5 (Finding Z): rehydrate the hub agent registry from
    // `<storagePath>/state/_hub/local-agents.json` so the standalone
    // dashboard surfaces wraps performed by prior `sanctuary wrap`
    // invocations against this same fortress.
    storagePath: config.storage_path,
    ...(intelligenceSelector ? { intelligenceSelector } : {}),
    // WP-V1.2-4: forward the storage backend + master key so
    // buildV11Bindings constructs the operator chat service. The
    // chat surfaces (concierge + direct-agent) depend on these for
    // encrypted at-rest persistence under the reserved `_chat`
    // namespace.
    storage,
    masterKey,
    identityManager,
    policy,
    config,
    sentinelFindingStore: compiledContextRuntime.findingStore,
    // Rho-2.5: report the truthful `effective_tier_b_enabled` on the
    // /api/query-anonymity/pii route.
    tierBPiiRedactorInstalled,
  });
  // NOTE: v11Bindings is attached in the synchronous ATTACH TAIL below, not
  // here; see the ATOMIC WIRING note. setTaskService (next block) mutates the
  // LOCAL hubService inside v11Bindings, not the dashboard channel, so it is
  // safe to run before the tail.

  // v1.3 cycle 2: wire TaskService into the hub so `sanctuary task`
  // CLI commands (which hit /api/hub/tasks/*) work in standalone mode.
  // TaskService needs a signing identity; if none exists yet (fresh
  // fortress from `sanctuary init` with no prior MCP session), create
  // a fortress-local identity so TaskService can function immediately.
  const idEncKey = derivePurposeKey(masterKey, "identity-encryption");
  let signingIdentity = identityManager.getDefault();
  if (!signingIdentity) {
    const { storedIdentity } = createIdentity(
      fortressOwnerLabel(config.storage_path),
      idEncKey,
      // ONE source of truth for the persisted `key_protection`: the custody
      // result that actually opened this fortress, exactly as the MCP stdio
      // boot uses it (`createSanctuaryServer` in src/index.ts reads
      // `custody.keyProtection` too). Deciding it here from whether a
      // passphrase string happened to be in scope recorded `recovery-key` for
      // an enrolled-OS-keyring boot, which `establishMaster` maps to
      // `passphrase` (`unwrapMaster` with a `keychainKey` in
      // core/master-custody.ts): the same fortress got a different label
      // depending on which boot path created the identity.
      custody.keyProtection,
    );
    await identityManager.save(storedIdentity);
    signingIdentity = storedIdentity;
  }
  const stateStore = new StateStore(storage, masterKey);
  {
    const { hubService } = v11Bindings;
    const taskService = new TaskService({
      stateStore,
      auditLog,
      fortressId: fortressIdFromStoragePath(config.storage_path),
      identityId: signingIdentity.identity_id,
      signingIdentity,
      identityEncryptionKey: idEncKey,
      enqueueReviewApproval: (task, actor) =>
        hubService.enqueueTaskReviewApproval(task, actor),
    });
    hubService.setTaskService(taskService);
  }

  // v0.10.2 - loopback auto-auth: the passphrase that unlocked at least
  // one identity above is strictly stronger than the dashboard bearer
  // token (which lives only in memory and is re-generated on restart).
  // Once terminal-side auth has succeeded, requiring the operator to paste
  // that same passphrase into a browser form on localhost is pure friction
  // and trains the wrong habit. Skip the login prompt for loopback callers
  // when (a) the dashboard binds a loopback interface AND (b) at least one
  // identity decrypted. Remote callers keep the bearer-token requirement.
  const hostIsLoopback =
    dashboardHost === "127.0.0.1" ||
    dashboardHost === "::1" ||
    dashboardHost === "localhost";
  // Decide the auto-auth posture now, but DO NOT attach it here; attaching
  // loopback auto-auth before the remaining throwing awaits (distress load,
  // writeTenantRuntime) is exactly the fail-open the atomic-wiring fix closes.
  // It is applied in the synchronous ATTACH TAIL below.
  const enableLoopbackAutoAuth = hostIsLoopback && loadResult.loaded > 0;

  // HABEAS PORT local distress lane. The standalone dashboard is the
  // long-lived operator process on the machine (launchd/systemd), so it is
  // where the local listener belongs - the MCP server is launched on-demand
  // via stdio and is not reliably up when an agent emits distress. The
  // listener binds 127.0.0.1:8741 (the reserved habeas port), authenticates
  // deliveries against an operator-uid-only secret, and persists received
  // signals to the encrypted, operator-readable distress inbox. The dashboard
  // surfaces that inbox read-only at /api/distress/* behind its existing auth.
  //
  // Everything here is additive and best-effort: a secret-mode error or a port
  // conflict logs loudly and leaves the dashboard running. The in-process
  // distress lane (stderr + audit, emitted server-side) is never affected.
  const distressInbox = new DistressInbox(storage, masterKey);
  await distressInbox.load();
  // distressInbox is attached in the synchronous ATTACH TAIL below (not here):
  // the writeTenantRuntime await further down can still throw, and attaching
  // the inbox before it would re-open the half-unlocked window.

  // NOTE: dashboard.start() is owned by the CALLER (startStandaloneDashboard /
  // the unlock handler). On the unlock-later path the listener is ALREADY bound
  // (parked), so this wiring just attaches the unlocked deps to the running
  // server. On the unlocked-boot path the caller starts immediately after.

  // Advertise this tenant's dashboard to `sanctuary agents` + multi-agent
  // aggregator. Best-effort, cleaned up on graceful shutdown.
  // This is the LAST throwing await before the synchronous ATTACH TAIL: if it
  // throws, NOTHING has been attached and the dashboard stays cleanly parked.
  session.clearRuntime = () => clearTenantRuntime(config.storage_path);
  await writeTenantRuntime(config.storage_path, {
    version: SANCTUARY_VERSION,
    pid: process.pid,
    started_at: new Date().toISOString(),
    dashboard_host: dashboardHost,
    dashboard_port: dashboardPort,
    ...(typeof config.webhook?.callback_port === "number"
      ? {
          webhook_callback_port: config.webhook.callback_port,
          webhook_callback_host: config.webhook.callback_host,
        }
      : {}),
    mode: "standalone",
  });

  // Test-only fault injection (never set by production callers). Fires here:
  // after every construct/load/save has SUCCEEDED but BEFORE any attach, so a
  // test can prove the atomic-wiring invariant: a post-establishMaster wiring
  // failure leaves the dashboard fully parked (no deps attached, auto-auth off).
  if (options.__testFaultAfterLoads) {
    await options.__testFaultAfterLoads();
  }

  // A stopping owner cannot attach dependencies that its finalizer is about to release.
  if (isStopping()) return;

  // ── ATTACH TAIL (synchronous, non-throwing) ──────────────────────────────
  // Every throwing await is above this line. From here on we only mutate the
  // dashboard channel with the fully-constructed, fully-loaded local values.
  // If control reaches this point the unlock is committed; there is no longer
  // any half-unlocked window. Order within the tail is irrelevant for safety
  // (none of these throw), but mirrors the historical sequence for clarity.
  // Must match observeProtections in protection-observations.ts: attach the TaskService consumer only after loads succeed.
  session.attached = true;
  dashboard.setDependencies({ ...deps, stateStore });
  dashboard.setV11Bindings(v11Bindings);
  dashboard.setDistressInbox(distressInbox);
  // Loopback reads retain the hand-start contract; approval details, decisions and unlock require the operator credential.
  if (enableLoopbackAutoAuth) {
    dashboard.setAutoAuthLocalhost(true);
  }
  // ── end ATTACH TAIL ──────────────────────────────────────────────────────

  // HABEAS PORT local distress listener: best-effort background service started
  // AFTER the attach tail. It does not attach to the dashboard (the inbox is the
  // attach, done above) and never throws out, so it cannot re-open a
  // half-unlocked window. A bad secret mode or port conflict logs and leaves the
  // dashboard fully unlocked; the in-process distress lane is unaffected.
  try {
    const localSecret = await loadOrCreateLocalListenerSecret(config.storage_path);
    const distressListener = new DistressListener({
      inbox: distressInbox,
      auditLog,
      localSecret,
      identityId: fortressIdFromStoragePath(config.storage_path),
      // undefined in production → the listener binds the fixed HABEAS port
      // (8741). Tests pass 0 for an ephemeral, contention-free bind.
      port: options.distressPort,
    });
    session.distressListener = distressListener;
    await distressListener.start();
  } catch (err) {
    // A bad secret mode (group/world-readable) or any setup failure must not
    // stop the dashboard; the in-process lane still holds.
    const detail =
      err instanceof DistressLocalSecretError
        ? err.message
        : err instanceof Error
          ? err.message
          : String(err);
    // SAFETY: stderr is the operator-facing console for this service boot.
    console.error(
      `[SANCTUARY DISTRESS] local listener not started: ${detail}\n` +
        `  The in-process distress lane (stderr + audit) is unaffected.`,
    );
  }

  // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
  console.error(`Sanctuary Dashboard v${SANCTUARY_VERSION} (standalone mode)`);
  console.error(`Storage: ${config.storage_path}`);
  console.error(`Identities loaded: ${loadResult.loaded}`);
  // v1.1.5 (Finding Z): surface the v1.1 hub-layer agent count alongside
  // the L1 identity count. The two layers describe different concerns:
  // L1 identities are master-key-derived Ed25519 keys created lazily on
  // first fortress-unlock; the hub agent registry tracks what `sanctuary
  // wrap` has registered. Both lines are valid; reading 0 on either is
  // not a failure mode, just a state of the fortress at boot.
  const persistedAgentsCount = readPersistedLocalAgents(
    config.storage_path,
  ).length;
  // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
  console.error(`Local agents loaded: ${persistedAgentsCount}`);
  console.error(`Listening: http://${dashboardHost}:${dashboardPort}`);

  // 9a. Warn loudly if encrypted identity files exist but none could be decrypted
  if (loadResult.total > 0 && loadResult.loaded === 0) {
    const service = keychainServiceFor(config.storage_path, homedir());
    // The label names the credential THIS boot opened the fortress with, which
    // is the only one the operator can act on. An enrolled OS-keyring custody
    // factor is not a passphrase, so it gets its own arm: without it this
    // chain fell through to "recovery key" and the paragraph below sent the
    // operator to `SANCTUARY_PASSPHRASE`, neither of which was in play.
    const sourceLabel =
      passphraseSource === "option"
        ? "--passphrase option"
        : passphraseSource === "env"
        ? "SANCTUARY_PASSPHRASE env var"
        : passphraseSource === "keychain"
        ? `${process.platform === "linux" ? "Linux Secret Service" : "macOS Keychain"} (service ${service})`
        : passphraseSource === "fallback-file"
        ? "encrypted fallback file"
        : passphraseSource === "enrolled-custody-key"
        ? `enrolled ${ENROLLED_CUSTODY_FACTOR_LOCATION} for this fortress`
        : "recovery key";
    // The keyring custody factor UNWRAPS the stored master; a passphrase or
    // recovery key DERIVES a wrapping key. Saying "derived from" for the
    // factor would misdescribe the custody model in the one message an
    // operator reads while diagnosing it.
    const sourceClause =
      passphraseSource === "enrolled-custody-key"
        ? `unwrapped by the ${sourceLabel}`
        : `derived from the ${sourceLabel}`;
    const otherTenants = await discoverableSubTenants(
      config.storage_path,
      options.discoveryOptions,
    );
    const hint =
      otherTenants.length > 0
        ? `\n     ${renderTenantDiscoveryHint(otherTenants).split("\n").join("\n     ")}\n`
        : "";
    // The remediation follows the source too: telling an operator whose boot
    // used the enrolled keyring factor to set `SANCTUARY_PASSPHRASE` names a
    // credential that had no part in this unlock, and enrolling a different
    // host-local factor cannot change which master the identity files were
    // encrypted under.
    const remediationParagraph =
      passphraseSource === "enrolled-custody-key"
        ? `     This boot opened the fortress with the enrolled\n` +
          `     ${ENROLLED_CUSTODY_FACTOR_LOCATION}, which unwraps THIS fortress's master.\n` +
          `     Identity files encrypted under a different master stay unreadable\n` +
          `     whichever host-local factor is enrolled here; they belong to the\n` +
          `     tenant whose own credential created them.\n`
        : `     Setting SANCTUARY_PASSPHRASE here will not help unless that value\n` +
          `     is the passphrase that originally encrypted the identity files at\n` +
          `     this storage path.\n`;
    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error(
      `\n  ⚠  WARNING: Encrypted identities found but NONE loaded\n` +
        `     ${loadResult.total} encrypted identity file(s) in ${config.storage_path}/state/_identities/\n` +
        `     0 could be decrypted with the master key ${sourceClause}.\n\n` +
        `     The dashboard will show empty panels. Each wrapped tenant has its\n` +
        `     own passphrase under its own per-tenant Keychain service\n` +
        `     (this tenant's service: ${service}) - there is no global master\n` +
        `     credential.\n` +
        remediationParagraph +
        hint +
        `\n     Diagnostic recipes: server/docs/keychain-schema.md\n` +
        `     Sanctuary will never auto-regenerate - that would permanently\n` +
        `     destroy the data encrypted under the prior key.\n`
    );
  } else if (loadResult.failed > 0) {
    // SAFETY: stderr / stdout is the operator-facing CLI channel for this subcommand; no logger module is in scope yet.
    console.error(
      `Warning: ${loadResult.failed} of ${loadResult.total} identity files could not be decrypted (possibly corrupted).`
    );
  }

  session.saveBaseline = true;
}
