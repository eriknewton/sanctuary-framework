import { activeConfigMissing, canonicalizeDarwinSystemTmpConfigPath, publishActiveConfigHeartbeat } from "./active-config-heartbeat.js";
import { CASTLE_WALL_STOP_DEADLINE_MS, FLOW_STOP_FINAL_RECORD_RESERVE_MS } from "../constants.js";
import { execFile } from "node:child_process";
import { resolveFortressCreateOwner } from "./fortress-create-owner.js";
export { resolveFortressCreateOwner };
import { createHash, randomBytes } from "node:crypto";
import { constants as fsConstants, statSync } from "node:fs";
import { mkdir, open, readdir, stat, unlink } from "node:fs/promises";
import { createConnection } from "node:net";
import { dirname, join, resolve as resolvePath } from "node:path";
import { promisify } from "node:util";

import { bytesToString, toBase64url } from "../../core/encoding.js";
import { decrypt, encrypt, type EncryptedPayload } from "../../core/encryption.js";
import type { AuditLog } from "../../operational/audit-log.js";
import type { AllowlistRule } from "../allowlist/schema.js";
import { validateRule } from "../allowlist/schema.js";
import {
  composeEffectiveRules,
  HABEAS_RULE_ID_PREFIX,
  isGenuineDerivedHabeasRule,
} from "../allowlist/habeas-port.js";
import { normalizeResolvers } from "../allowlist/dns-derivation.js";
import { composeExclusiveRoutingRules } from "../allowlist/exclusive-routing.js";
import { loadExclusiveRoutingMarker } from "../allowlist/routing-marker.js";
import { collectSystemResolvers } from "./system-resolvers.js";
import { readDistressConfig } from "../../distress/config.js";
import { validateAgentOrigin } from "../allowlist/agent-origin.js";
import {
  EXCLUSIVE_EGRESS_GATE_FILENAME,
  validateExclusiveEgressGatePolicy,
  type ExclusiveEgressGatePolicy,
} from "../allowlist/gate-derivation.js";
import { validateOperatorBaseline } from "../allowlist/operator-baseline.js";
import {
  EMISSION_STALL_AUDIT_OP,
  EMISSION_STALL_LOG_PREFIX,
  EMISSION_STALL_RECOVERED_AUDIT_OP,
  EmissionLivenessWatchdog,
  type EmissionRecoveryFinding,
  type EmissionStallFinding,
} from "../audit/emission-liveness.js";
import {
  castleWallSigningKeyId,
  verifyManifestSignature,
} from "../allowlist/parse.js";
import type { SignedManifest } from "../allowlist/manifest.js";
import type {
  ArmLeaseNotification,
  DecisionResponse,
  EnforcementAvailabilitySnapshot,
  PolicyReloadRequest,
  PolicyReloadResponse,
  PolicyReloadStage,
} from "../ipc/messages.js";
import {
  buildSignedManifest,
  localManifestSigner,
} from "./manifest-publisher.js";
import { HelperSignerClient, type ShimInvoker } from "./helper-signer.js";
import { writeGlobalPinIfUnestablished } from "../global-pin/index.js";
import {
  CASTLE_WALL_MACOS_AUDIT_PRODUCER_PUBKEY_PATH,
  CASTLE_WALL_MACOS_GLOBAL_PINNED_PUBKEY_DIR,
  resolveProducerPubKeyPath,
} from "./producer-signature.js";
import {
  isCustodyFsError,
  readFileCustody,
  readFileCustodyWithStats,
  writeFileCustody,
} from "../../storage/custody-fs.js";
import { MacOSFlowEventConsumer } from "./macos-flow-events.js";
import { buildChainAnchorSourceFromAuditLog } from "./audit-consumer.js";
import { seedMacOSAuditProducerStateFromLocalAnchor } from "./macos-audit-producer-state.js";
import { MacOSFlowIpcListener } from "./macos-ipc-listener.js";
import { protectionSubjectForUid, protectionSubjectFromAgentOrigin } from "../subject-binding.js";
import { hostname as osHostname, uptime as osUptime } from "node:os";
import { LivenessRecorder, type CanaryOriginSubjects, type PendingEvidenceCounts } from "../liveness/recorder.js";
import { observerHostId } from "../liveness/observer.js";
import { SECOND as LIVENESS_SECOND, COUNTER_MAX as LIVENESS_COUNTER_MAX } from "../liveness/constants.js";
import {
  CASTLE_WALL_ACTIVE_CONFIG_PATH,
  CASTLE_WALL_ACTIVE_CONFIG_LEGACY_PATH,
  resolveCastleWallSocketPath,
} from "./socket-path.js";
import {
  CASTLE_WALL_AUDIT_PROVENANCE_KEY,
  CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
  CASTLE_WALL_HEARTBEAT_OPERATION,
  CASTLE_WALL_ARM_LEASE_REVOKED_OPERATION,
  CASTLE_WALL_RELOAD_SIGN_DEADLINE_MS,
  CASTLE_WALL_RELOAD_BROADCAST_DEADLINE_MS,
  CASTLE_WALL_RELOAD_AUDIT_DEADLINE_MS,
} from "../constants.js";
import {
  EGRESS_PROBE_FAILED_AUDIT_OP,
  asUidTlsProbeArgv,
} from "../provision/egress.js";
import {
  ED25519_LEGACY_SEED_AND_PUBKEY_BYTES,
  ED25519_PRIVATE_KEY_BYTES,
  ED25519_PUBLIC_KEY_BYTES,
} from "../../core/crypto-suite-registry.js";
import { operatorChange, filesystemOperator, isPrivilegedFilesystemParent, type OperatorIdentity } from "../../storage/operator-fs.js";

const execFileAsync = promisify(execFile);

/**
 * A resolver transition is rare relative to the daemon's 5s lease heartbeat.
 * Thirty seconds bounds a post-login Tailscale/DHCP transition without turning
 * every heartbeat into a helper-signing round trip.
 */
const DEFAULT_RESOLVER_LIFECYCLE_REFRESH_INTERVAL_SECONDS = 30;

// 128 KiB / 1 KiB per approval = 128 entries. Two 128-character identifiers
// cost at most 512 UTF-16 bytes, leaving half for the map, record and TTL.
const PENDING_APPROVAL_MEMORY_BUDGET_BYTES = 128 * 1024;
const PENDING_APPROVAL_ENTRY_BUDGET_BYTES = 1024;
const MAX_PENDING_APPROVALS = PENDING_APPROVAL_MEMORY_BUDGET_BYTES / PENDING_APPROVAL_ENTRY_BUDGET_BYTES;
// Reserve three quarters of capacity for other subjects when one floods it.
const MAX_PENDING_APPROVALS_PER_AGENT = MAX_PENDING_APPROVALS / 4;
const MAX_PENDING_APPROVAL_ID_CHARACTERS = 128;
const DEFAULT_PENDING_APPROVAL_TIMEOUT_SECONDS = 30;

const CASTLE_PINNED_PUBKEY = "castle-pinned-pubkey.bin";
const CASTLE_PINNED_PRIVKEY = "castle-pinned-privkey.enc";
const CASTLE_GLOBAL_PINNED_PUBKEY_DIR = CASTLE_WALL_MACOS_GLOBAL_PINNED_PUBKEY_DIR;
const CASTLE_GLOBAL_PINNED_PUBKEY_PATH = `${CASTLE_GLOBAL_PINNED_PUBKEY_DIR}/${CASTLE_PINNED_PUBKEY}`;
const CASTLE_GLOBAL_AUDIT_PRODUCER_PUBKEY_PATH =
  CASTLE_WALL_MACOS_AUDIT_PRODUCER_PUBKEY_PATH;

/**
 * Signing handle used by the daemon. B2: the production default routes both
 * manifest and handshake-nonce signing through the root helper (`mode: "helper"`),
 * so no private key reaches this process. The local path (`mode: "local"`) is a
 * dev/test fallback gated behind an explicit flag; it must be OFF for the P1
 * key-non-extraction drill.
 */
export interface DaemonSigner {
  mode: "helper" | "local";
  signingKeyId: string;
  publicKey: Uint8Array;
  signManifest(canonicalBytes: Uint8Array): Promise<Uint8Array>;
  signNonce(nonce: Uint8Array): Promise<Uint8Array>;
}

export function formatCastleWallAlreadyRunningMessage(
  pid?: number | null,
  socketHolder?: string,
): string {
  const pidText =
    typeof pid === "number" && Number.isSafeInteger(pid) && pid > 0
      ? `PID ${pid}`
      : "pid unavailable";
  const holderText =
    socketHolder !== undefined && socketHolder.length > 0
      ? `; socket holder: ${socketHolder}`
      : "";
  return (
    `Castle Wall daemon already running for this fortress (${pidText}${holderText}). ` +
    "Multi-wrap-per-fortress is Phase 3. Stop the holding sanctuary protect/Castle Wall process, " +
    "or run 'sudo sanctuary castle-wall disable' if it is the boot wall, then retry."
  );
}

/**
 * Default cadence (seconds) of the periodic AUDIT liveness heartbeat
 * (observability Slice 2). Deliberately an AUDIT cadence (45s), an order of
 * magnitude slower than the 5s IPC arm-lease heartbeat, so a continuously-armed
 * wall writes a bounded number of heartbeat entries per hour and does not bloat
 * the audit chain. The reader's enforcement freshness window
 * (`DEFAULT_ENFORCEMENT_FRESHNESS_MS`, 10 min) is far wider than this, so a live
 * daemon always lands at least one heartbeat inside the window.
 */
export const CASTLE_WALL_DEFAULT_AUDIT_HEARTBEAT_INTERVAL_SECONDS = 45 as const;

/**
 * Default cadence (seconds) of the periodic as-agent-uid egress liveness
 * probe (confined-agent egress design MED-3, secondary signal): 6 hours.
 * Deliberately order-of-hours -- the probe spawns real as-uid processes and
 * makes real TLS connects; the PRIMARY runtime signal (the deny-spike
 * sentinel over already-recorded audit denials) carries the minutes-scale
 * latency, this probe only backstops endpoints the harness is not currently
 * calling at all.
 */
export const CASTLE_WALL_DEFAULT_AGENT_EGRESS_PROBE_INTERVAL_SECONDS = 21_600 as const;

/**
 * Age (seconds) after which macOS's periodic tmp cleaner may delete an untouched
 * file in /tmp: three days, the `daily_clean_tmps_days` default.
 */
const MACOS_TMP_CLEANER_AGE_SECONDS = 3 * 24 * 60 * 60;

/** Node's largest timer delay: a signed 32-bit millisecond count, 2^31 - 1. */
const NODE_MAX_TIMER_DELAY_MS = 2 ** 31 - 1;
/** Node clamps a timer delay below 1 ms up to 1 ms. */
const NODE_MIN_TIMER_DELAY_MS = 1;

/**
 * Default cadence (seconds) at which a running daemon rewrites its active-config
 * discovery file: one twelfth of the tmp cleaner's age (21,600 s, 6 hours), so
 * the file is renewed many times inside that age even when ticks are missed.
 * An operator-run daemon cannot write the root-owned protected path and writes
 * the /tmp fallback instead (`writeActiveConfig`). Failure mode this prevents:
 * the file was written once at start, the cleaner deleted it days later, and the
 * content-filter extension could no longer find its daemon, so it refused every
 * agent flow while the wall looked healthy.
 */
export const CASTLE_WALL_DEFAULT_ACTIVE_CONFIG_REFRESH_INTERVAL_SECONDS =
  MACOS_TMP_CLEANER_AGE_SECONDS / 12;

/**
 * Default cadence (seconds) of the Slice M emission-liveness watchdog tick
 * (the decided-vs-emitted divergence evaluation). The tick is a pure counter
 * comparison (no I/O unless a stall fires), so a seconds-scale cadence is
 * cheap; it just needs to be comfortably shorter than the watchdog's grace
 * window (default 60s) so a stall fires within roughly one grace window of
 * onset.
 */
export const CASTLE_WALL_DEFAULT_EMISSION_LIVENESS_TICK_SECONDS = 15 as const;

export const CASTLE_WALL_DEFAULT_LEASE_DELIVERY_CONTRADICTION_THRESHOLD = 6 as const;

function sanitizeLeaseDeliveryLogValue(value: string): string {
  let sanitized = "";
  for (const ch of value) {
    const code = ch.charCodeAt(0);
    if (!((code >= 0x00 && code <= 0x1f) || (code >= 0x7f && code <= 0x9f))) {
      sanitized += ch;
      continue;
    }
    switch (ch) {
      case "\n":
        sanitized += "\\n";
        break;
      case "\r":
        sanitized += "\\r";
        break;
      case "\t":
        sanitized += "\\t";
        break;
      default:
        sanitized += `\\x${code.toString(16).padStart(2, "0")}`;
    }
  }
  return sanitized;
}

/**
 * Resolve the as-agent-uid egress probe: the injected one (tests), else the
 * real `sudo -n -u '#<uid>' curl` probe IFF this daemon runs as root on
 * darwin (only root can genuinely change the real uid the wall keys on),
 * else undefined (timer stays off; a probe that cannot change uid would
 * report THIS process's reachability and alarm falsely).
 */
function resolveAgentEgressProbe(
  input: MacOSCastleWallDaemonInput,
): ((uid: number, host: string, port: number) => Promise<boolean>) | undefined {
  if (input.agentEgressProbe !== undefined) return input.agentEgressProbe;
  if ((input.platform ?? process.platform) !== "darwin") return undefined;
  if (typeof process.getuid !== "function" || process.getuid() !== 0) return undefined;
  return async (uid, host, port) => {
    const { file, args } = asUidTlsProbeArgv(uid, host, port);
    try {
      await execFileAsync(file, args);
      return true;
    } catch {
      return false;
    }
  };
}

/**
 * launchd label of the safe-mode boot daemon. Mirror of `CASTLE_WALL_BOOT_LABEL`
 * in `cli/castle-wall-boot.ts` — duplicated (not imported) to keep this runtime
 * module free of a dependency on the CLI layer. Used only to build the handoff
 * guidance when a full daemon collides with a live safe-mode boot daemon.
 */
const CASTLE_WALL_BOOT_LABEL_MIRROR = "ai.sanctuaryprotocol.castle-wall.daemon";

/**
 * #450 item 4: actionable, non-bricking handoff message for when a FULL operator
 * daemon tries to start while the root SAFE-MODE boot daemon is still live.
 * There is no automatic supersede (the operator daemon cannot stop a root
 * KeepAlive unit), so guide the operator to stand the boot daemon down. The box
 * stays protected in safe mode until they do.
 */
export function safeModeHandoffMessage(pid: number): string {
  return (
    `A Castle Wall SAFE-MODE boot daemon (PID ${pid}) is currently enforcing this fortress.\n` +
    "The full operator daemon does not automatically supersede the root boot daemon\n" +
    "(it is a launchd KeepAlive unit that an unprivileged daemon cannot stop). Stand it\n" +
    "down for this session, then start the full daemon again:\n" +
    `  sudo launchctl bootout system/${CASTLE_WALL_BOOT_LABEL_MIRROR}\n` +
    "The boot daemon returns automatically on the next reboot; the box stays protected\n" +
    "in safe mode until you hand off."
  );
}

export interface MacOSCastleWallDaemonInput {
  fortressPath: string;
  fortressId: string;
  masterKey: Uint8Array;
  auditLog: AuditLog;
  platform?: NodeJS.Platform;
  socketPath?: string;
  /**
   * Re-own the bound IPC socket to this uid (F1 #450 item 3). Set explicitly by
   * the SAFE-MODE boot daemon (which runs as root) to the operator/fortress-owner
   * uid so the operator CLI dead-man lever can reach the otherwise root-owned
   * socket.
   *
   * Slice M Layer-2 (2026-06-29): this is now OPTIONAL even for a root daemon. When
   * omitted and the daemon runs as root, the operator uid is AUTO-DERIVED from the
   * fortress dir owner (the uid the content-filter extension runs as) so the engage
   * path (`wrap`, which never passed this) re-owns the socket too and
   * audit-producer signing can engage. An explicit value is still honored verbatim.
   * See {@link resolveSocketReownUid} and
   * {@link MacOSFlowIpcListenerOptions.socketOwnerUid}.
   */
  socketOwnerUid?: number;
  /**
   * Which daemon role is starting (#450 item 4). Recorded in the active-config
   * `mode` marker so a colliding starter can give precise handoff guidance:
   * "safe" = the root safe-mode boot daemon; "full" (default) = the operator
   * login daemon. Purely advisory for messaging — it is not a trust signal.
   */
  daemonMode?: "safe" | "full";
  /**
   * Liveness telemetry boot and uptime source for the full daemon, read once
   * at start. Production passes `sysctl kern.bootsessionuuid` and
   * `os.uptime()`; when absent the record carries `boot_id: null`, which reads
   * time_untrusted, and uptime comes from `os.uptime()`.
   */
  livenessHostClock?: { bootId(): Promise<string | null>; uptimeMs(): number };
  activeConfigPath?: string;
  listenerFactory?: (options: MacOSCastleWallListenerOptions) => MacOSCastleWallListenerHandle;
  /**
   * Optional agent-origin descriptor (config / test fixture). When absent,
   * the daemon loads `policy/egress/agent-origin.json` from the fortress
   * directory. When BOTH are absent, the manifest omits the field and the
   * sysext classifies every flow as `.agent` (machine-wide default-deny).
   */
  agentOrigin?: unknown;
  /**
   * Optional operator-baseline descriptor (config / test fixture). When absent,
   * the daemon loads `policy/egress/operator-baseline.json` from the fortress.
   */
  operatorBaseline?: unknown;
  /**
   * Optional exclusive-egress gate policy (config / test fixture; Unified
   * Protect Slice 1). When absent, the daemon loads
   * `policy/egress/exclusive-egress-gate.json` from the fortress. When BOTH
   * are absent (or the candidate is malformed), the manifest carries no gate
   * allow rule (fail closed: no derived grant).
   */
  exclusiveEgressGate?: unknown;
  /**
   * Explicit signing handle. When provided it is used verbatim (tests inject a
   * fake). When absent the daemon builds one via the helper path (default) or
   * the local path (`localSign`).
   */
  signer?: DaemonSigner;
  /**
   * Force the LOCAL (dev/test) signing path: decrypt the on-disk private key
   * with the master key and sign in-process. Default is the helper path. The
   * P1 key-non-extraction drill REQUIRES this to be OFF (the proof is void if a
   * local key can sign). Also honored via env `SANCTUARY_CASTLE_LOCAL_SIGN=1`.
   */
  localSign?: boolean;
  /** Absolute path to the `castle-wall-signer-client` shim (helper path). */
  signerClientPath?: string;
  /** Override the shim runner (tests). */
  signerClientInvoke?: ShimInvoker;
  /**
   * Audit provenance label for filter lifecycle events (`filter_started` /
   * `filter_stopped`). Defaults to "sanctuary-wrap" (the wrap-coupled
   * bring-up). The launchd boot service passes "launchd-boot" so boot-time
   * policy delivery is distinguishable in the audit log (F1).
   */
  auditSource?: string;
  /**
   * Override the root-owned global pin path used for the F-A2-1 #4
   * defense-in-depth cross-check (helper mode). Defaults to the production
   * custody path; tests point it at a nonexistent temp path to isolate from any
   * pin installed on the build host.
   */
  globalPinnedPublicKeyPath?: string;
  /**
   * Root-helper-published macOS audit-producer public key. When present, the
   * daemon pins the macOS flow-event consumer to it and copies it to the
   * existing fortress producer-key reader path. Missing means the honest macOS
   * channel-authenticated floor remains in effect.
   */
  auditProducerPublicKeyPath?: string;
  /**
   * Root application-support cursor used by the macOS system extension's
   * audit producer. Undefined means the production root path is used only for a
   * real root-on-darwin daemon; null disables seeding; tests pass a temp path.
   */
  auditProducerStatePath?: string | null;
  /**
   * Provider-side dead-man lease. Undefined/null means durable arming
   * (--no-ttl); a positive number means the extension fails open after that
   * many seconds unless renewed by the authenticated daemon channel.
   */
  armLeaseTtlSeconds?: number | null;
  armLeaseHeartbeatIntervalSeconds?: number;
  /**
   * Injectable wall clock (epoch ms) for the dead-man TTL deadline. Defaults to
   * `Date.now`. Tests inject a controllable clock so the periodic heartbeat's
   * TTL-expiry fail-open can be asserted deterministically without a real sleep.
   */
  now?: () => number;
  /**
   * Interval (seconds) of the periodic AUDIT liveness heartbeat (observability
   * Slice 2). This is a SEPARATE, slower cadence than the ~5s IPC arm-lease
   * heartbeat above: the IPC lease is an in-memory broadcast (no audit write),
   * whereas this writes ONE `castle_wall_heartbeat` audit entry so a reader can
   * tell an alive-but-idle wall from one that silently died in a quiet window.
   * Audit cadence (default 45s), never the 5s IPC cadence, so the heartbeat does
   * not bloat the audit chain. Tests inject a small value for determinism.
   */
  auditHeartbeatIntervalSeconds?: number;
  /**
   * Interval (seconds) of the periodic AS-AGENT-UID egress liveness probe
   * (confined-agent egress design 2026-07-10, MED-3 secondary signal).
   * Order-of-hours by default (21600s = 6h): for each `provisioned-*` allow
   * rule in the loaded manifest (uid mode only), a probe process running as
   * the agent uid attempts a TLS connect; a failure appends an
   * `egress_probe_failed` audit entry that the agent-egress sentinel
   * surfaces as an operator alert. Tests inject a small value.
   */
  agentEgressProbeIntervalSeconds?: number;
  /**
   * Interval (seconds) at which the running daemon rewrites its active-config
   * discovery file (`CASTLE_WALL_DEFAULT_ACTIVE_CONFIG_REFRESH_INTERVAL_SECONDS`,
   * 6 hours, by default). Tests inject a small value.
   */
  activeConfigRefreshIntervalSeconds?: number;
  /**
   * Tests only: replaces the renewal write (default `refreshActiveConfig`) so a
   * test can hold a renewal mid-write and prove shutdown waits for it.
   */
  activeConfigRefreshForTest?: (
    configPath: string,
    config: ActiveCastleWallConfig,
    fenced: () => boolean,
  ) => Promise<unknown>;
  /**
   * Injected as-uid egress probe (tests; also the ONLY way the probe runs on
   * a non-root / non-darwin daemon). Resolve true iff a process running as
   * `uid` completes a TLS connect to `host:port`. When absent, a real
   * `sudo -n -u '#<uid>' curl` probe is used IFF this daemon runs as root on
   * darwin; otherwise the timer stays OFF (no false alarms from a probe that
   * cannot actually change uid).
   */
  agentEgressProbe?: (uid: number, host: string, port: number) => Promise<boolean>;
  /**
   * Grace window (ms) of the Slice M emission-liveness watchdog: how long
   * decisions may keep arriving with ZERO persisted enforcement emission
   * before the daemon fails loud (`audit_emission_stall` audit entry + a
   * greppable stderr line). Defaults to
   * {@link DEFAULT_EMISSION_STALL_GRACE_MS}. Tests inject a small value.
   */
  emissionStallGraceMs?: number;
  /**
   * Cadence (seconds) of the watchdog's divergence evaluation tick. Defaults
   * to {@link CASTLE_WALL_DEFAULT_EMISSION_LIVENESS_TICK_SECONDS}. Tests
   * inject a small value.
   */
  emissionLivenessTickSeconds?: number;
  /**
   * Number of consecutive verified extension availability reports that may
   * contradict the daemon's active arm-lease broadcast before the daemon
   * recycles that IPC connection through reconnect/resubscribe recovery.
   * Defaults to {@link CASTLE_WALL_DEFAULT_LEASE_DELIVERY_CONTRADICTION_THRESHOLD}.
   */
  leaseDeliveryContradictionThreshold?: number;
  /**
   * Backstop deadline (ms) for the compose+sign phase of a `policy_reload`
   * (drill-found hang guard, 2026-07-12). Bounds custody reads + compose + the
   * helper re-sign so the reload can NEVER exceed the client's request deadline
   * silently; on breach the reload returns a specific `ok:false` rather than
   * hanging. Defaults to {@link CASTLE_WALL_RELOAD_SIGN_DEADLINE_MS}. Tests
   * inject a small value to assert the bounded refusal deterministically.
   */
  reloadSignDeadlineMs?: number;
  /** Positive finite total stop budget; production uses CASTLE_WALL_STOP_DEADLINE_MS. */
  stopDeadlineMs?: number;
  /**
   * Backstop deadline (ms) for the broadcast phase of a `policy_reload`. Bounds
   * the manifest fan-out to sysext subscribers so a wedged subscriber write
   * cannot hang the reload. Defaults to
   * {@link CASTLE_WALL_RELOAD_BROADCAST_DEADLINE_MS}. Tests inject a small value.
   */
  reloadBroadcastDeadlineMs?: number;
  /**
   * Deadline (ms) for the fire-and-forget audit write that records a reload
   * outcome. The reload response never awaits this write. Defaults to
   * {@link CASTLE_WALL_RELOAD_AUDIT_DEADLINE_MS}. Tests inject a small value.
   */
  reloadAuditDeadlineMs?: number;
  /**
   * Test-only fault-injection seam (mirrors the existing `signerClientInvoke` /
   * `agentEgressProbe` / `now` injection seams). When present it is awaited at
   * the very TOP of the reload compose phase, BEFORE any fortress read or the
   * re-sign, so a test can prove the whole-body reload deadline bounds a stall
   * that occurs before the signer is ever reached (not only a signer hang).
   * Undefined in production.
   */
  reloadComposeHook?: () => Promise<void>;
  /**
   * Interval (seconds) for checking whether the host's active resolver SET has
   * changed since the last successful manifest publication. Default 30s keeps
   * a boot daemon from retaining a pre-login DNS snapshot without creating
   * signer churn on the normal unchanged path. Tests inject a short cadence.
   */
  resolverLifecycleRefreshIntervalSeconds?: number;
  /**
   * Test-only resolver reader. Production always uses the fresh, fail-closed
   * `scutil --dns` collector; this seam lets lifecycle tests model a late
   * MagicDNS arrival without consulting the build host's network state.
   */
  systemResolverProvider?: () => Promise<readonly unknown[]>;
}

export type MacOSCastleWallListenerOptions = ConstructorParameters<
  typeof MacOSFlowIpcListener
>[0];

export interface MacOSCastleWallListenerHandle {
  start(): Promise<void>;
  stop(): Promise<void>;
  broadcastManifestUpdate(): Promise<number>;
  broadcastDecisionResponse(response: DecisionResponse): Promise<number>;
  /**
   * `coalesce: true` marks a periodic-heartbeat emission the listener may
   * replace with a newer one while queued behind a slow signer; operator
   * arm/revoke and lifecycle emissions omit it and are never coalesced.
   */
  broadcastArmLease(
    lease: ArmLeaseNotification,
    opts?: { coalesce?: boolean },
  ): Promise<number>;
  recycleConnection(subscriberId: string, reason: string): boolean;
}

export interface MacOSCastleWallDaemonHandle {
  socketPath: string;
  reloadPolicy(): Promise<PolicyReloadResponse>;
  stop(): Promise<void>;
}

/** The composed + signed manifest state `loadManifestState` produces. */
export interface ManifestState {
  signed: SignedManifest;
  rules: AllowlistRule[];
}

export interface ActiveCastleWallConfig {
  socket_path: string;
  fortress_id: string;
  fortress_path?: string;
  pid: number;
  started_at: string;
  pinned_pubkey_sha256?: string;
  /** Daemon role marker (#450 item 4): "safe" boot daemon vs "full" login daemon. */
  mode?: "safe" | "full";
}

/**
 * Resolve the uid the bound IPC socket must be (re-)owned by so the macOS
 * content-filter extension (which runs as the LOGGED-IN OPERATOR uid, not root)
 * can connect to it.
 *
 * WHY this exists (Slice M Layer-2, drilled 2026-06-29, Erik-present): macOS
 * audit-producer signing never engaged because the extension's IPC dispatcher
 * could not CONNECT to the daemon's UDS control socket. When the daemon runs as
 * ROOT (the engage drill ran it as root), `net.Server.listen()` binds the socket
 * owned by `root` at mode 0600, and a non-root operator-uid extension gets EPERM
 * connecting to it (the host app, which shares the extension's IPCClient
 * connect+handshake code, handshook fine over an OPERATOR-owned socket; only the
 * root-owned 0600 socket blocked it). The fix is to re-own the socket to the
 * operator uid (the same user the extension runs as), which is the uid that
 * OWNS THE FORTRESS DIRECTORY (an operator-owned 0o700 dir). Mode stays 0600, so
 * root (the daemon + a root-running extension) still reaches it via superuser
 * bypass and no other local user can; we NEVER widen the socket.
 *
 * Resolution order:
 *   - An explicit `socketOwnerUid` (the safe-mode boot daemon already derives
 *     and passes it) wins verbatim, preserving that path's behavior.
 *   - Otherwise, only when the daemon is running as ROOT (`getuid() === 0`, i.e.
 *     the socket would otherwise be root-owned) AND the fortress-dir owner is a
 *     DIFFERENT uid than the daemon process, return that owner uid so the socket
 *     is re-owned to the operator. When owners already match (a same-uid operator
 *     daemon), or we are not root, return `undefined` (no re-own is needed).
 *   - On a stat failure, warn and return `undefined` (fail-soft: the daemon still
 *     comes up + enforces; the re-own is best-effort and the listener's own
 *     chown is likewise loud-but-non-fatal).
 *
 * Pure except for the optional `warn` sink, so the LOGIC (target uid / skip
 * conditions) is unit-testable without a root-owned socket on disk.
 */
export function resolveSocketReownUid(input: {
  socketOwnerUid?: number;
  fortressPath: string;
  /** Current process uid; defaults to `process.getuid?.()`. Injected by tests. */
  processUid?: number | undefined;
  /** Stat the fortress dir for its owner uid; defaults to `fs.statSync`. */
  statFortressUid?: (fortressPath: string) => number;
  /** Operator-facing warning sink (stderr by default). */
  warn?: (message: string) => void;
}): number | undefined {
  if (input.socketOwnerUid !== undefined) {
    return input.socketOwnerUid;
  }
  const processUid =
    input.processUid !== undefined ? input.processUid : process.getuid?.();
  // Only a root daemon binds a root-owned socket the operator-uid extension
  // cannot reach. A non-root (operator) daemon already binds an operator-owned
  // socket; leave ownership untouched.
  if (processUid !== 0) {
    return undefined;
  }
  let ownerUid: number;
  try {
    ownerUid = input.statFortressUid
      ? input.statFortressUid(input.fortressPath)
      : statSync(input.fortressPath).uid;
  } catch (err) {
    // SAFETY: daemon startup diagnostics are operator-facing stderr output.
    (input.warn ?? defaultDaemonWarn)(
      `[castle-wall] warning: could not resolve the fortress owner for ${input.fortressPath} ` +
        `(${err instanceof Error ? err.message : String(err)}); the content-filter extension may be ` +
        `unable to connect to the root-owned control socket and audit-producer signing may not engage.`,
    );
    return undefined;
  }
  // Owners already match (a same-uid daemon, e.g. an operator daemon that somehow
  // reached here as root over its own fortress): no re-own needed.
  if (ownerUid === processUid) {
    if (processUid === 0) {
      // Fortress-ownership spec 2026-07-30 §4(a2)(3): a ROOT-owned fortress
      // under a root daemon used to make the re-own a silent no-op by
      // construction (the #450 item 3 fix re-owns to the fortress owner, and
      // the fortress owner IS the bug). That state leaves the operator CLI
      // dead-man lever and the operator-uid extension unable to reach the
      // socket -- exactly as blind as a failed stat, so it gets the same loud
      // operator-facing warning instead of silence.
      (input.warn ?? defaultDaemonWarn)(
        `[castle-wall] warning: the fortress at ${input.fortressPath} is owned by root, ` +
          `so the IPC socket stays root-owned and the operator CLI (including the 'disable' dead-man lever) ` +
          `and the operator-uid extension may be unable to connect. ` +
          `Run 'sudo sanctuary castle-wall repair-custody' to hand the fortress back to the operator.`,
      );
    }
    return undefined;
  }
  return ownerUid;
}

function defaultDaemonWarn(message: string): void {
  // SAFETY: daemon startup diagnostics are operator-facing stderr output.
  console.error(message);
}

// `resolveFortressCreateOwner` moved VERBATIM to ./fortress-create-owner.ts
// (dependency-light module) so CLI entry points can import it without the
// full daemon module graph. Re-exported below for existing consumers.

async function openExistingDirectoryNoFollow(path: string): Promise<Awaited<ReturnType<typeof open>>> {
  return open(
    path,
    fsConstants.O_RDONLY |
      (typeof fsConstants.O_NOFOLLOW === "number" ? fsConstants.O_NOFOLLOW : 0) |
      (typeof fsConstants.O_DIRECTORY === "number" ? fsConstants.O_DIRECTORY : 0),
    0o600,
  );
}

export async function assertExistingDirectoryTreeNoFollow(base: string, leaf: string): Promise<void> {
  const resolvedBase = resolvePath(base);
  const resolvedLeaf = resolvePath(leaf);
  const components: string[] = [];
  let walk = resolvedLeaf;
  for (;;) {
    components.push(walk);
    if (walk === resolvedBase) break;
    const parent = dirname(walk);
    if (parent === walk) {
      throw new Error(
        `rules directory ${resolvedLeaf} is not inside fortress ${resolvedBase}`,
      );
    }
    walk = parent;
  }
  components.reverse();
  const handles: Array<Awaited<ReturnType<typeof open>>> = [];
  try {
    for (const component of components) {
      handles.push(await openExistingDirectoryNoFollow(component));
    }
  } finally {
    for (const handle of handles.reverse()) {
      await handle.close().catch(() => undefined);
    }
  }
}

export async function startMacOSCastleWallDaemon(
  input: MacOSCastleWallDaemonInput,
): Promise<MacOSCastleWallDaemonHandle> {
  // Validated first, before anything is started that would need cleanup.
  const activeConfigRefreshIntervalSeconds =
    input.activeConfigRefreshIntervalSeconds ??
    CASTLE_WALL_DEFAULT_ACTIVE_CONFIG_REFRESH_INTERVAL_SECONDS;
  // Node clamps a delay below 1 ms, a non-finite one, or one over its timer
  // limit to 1 ms, which would turn the renewal into a tight write loop;
  // refuse such a value.
  const activeConfigRefreshIntervalMs = activeConfigRefreshIntervalSeconds * 1000;
  if (
    !Number.isFinite(activeConfigRefreshIntervalMs) ||
    activeConfigRefreshIntervalMs < NODE_MIN_TIMER_DELAY_MS ||
    activeConfigRefreshIntervalMs > NODE_MAX_TIMER_DELAY_MS
  ) {
    throw new RangeError(
      `activeConfigRefreshIntervalSeconds must be at least ${NODE_MIN_TIMER_DELAY_MS / 1000} and no larger than ${NODE_MAX_TIMER_DELAY_MS / 1000}`,
    );
  }
  const socketPath =
    input.socketPath ??
    resolveCastleWallSocketPath({
      platform: input.platform ?? process.platform,
      fortressId: input.fortressId,
      fortressPath: input.fortressPath,
    }).path;
  const activeConfigPath = input.activeConfigPath ?? CASTLE_WALL_ACTIVE_CONFIG_PATH;
  // Legacy /tmp read-fallback only applies to the production default path, so a
  // test passing an explicit (hermetic) activeConfigPath is never perturbed by a
  // stray /tmp file from a real daemon.
  const legacyActiveConfigPath = input.activeConfigPath
    ? undefined
    : CASTLE_WALL_ACTIVE_CONFIG_LEGACY_PATH;

  const auditSource = input.auditSource ?? "sanctuary-wrap";
  const daemonMode: "safe" | "full" = input.daemonMode ?? "full";
  const reloadSignDeadlineMs =
    input.reloadSignDeadlineMs ?? CASTLE_WALL_RELOAD_SIGN_DEADLINE_MS;
  const reloadBroadcastDeadlineMs =
    input.reloadBroadcastDeadlineMs ?? CASTLE_WALL_RELOAD_BROADCAST_DEADLINE_MS;
  const reloadAuditDeadlineMs =
    input.reloadAuditDeadlineMs ?? CASTLE_WALL_RELOAD_AUDIT_DEADLINE_MS;

  // Slice M Layer-2: when the daemon runs as root the socket binds root-owned and
  // the operator-uid content-filter extension cannot connect (EPERM on a 0600 root
  // socket), so audit-producer signing never engages. Re-own to the fortress owner
  // (= the operator the extension runs as). An explicit `socketOwnerUid` (the
  // safe-mode boot daemon already supplies one) is honored verbatim; otherwise this
  // auto-derives it from the fortress dir so EVERY caller (notably `wrap`, which did
  // not pass one) is correct without per-caller patching. Mode stays 0600 and is
  // never widened. See {@link resolveSocketReownUid}.
  const socketOwnerUid = resolveSocketReownUid({
    ...(input.socketOwnerUid !== undefined
      ? { socketOwnerUid: input.socketOwnerUid }
      : {}),
    fortressPath: input.fortressPath,
  });

  // Fortress changes use the daemon's existing owner contract without relying on a sudo environment.
  const fortressCreateOwner = resolveFortressCreateOwner({
    fortressPath: input.fortressPath,
  });
  if (isPrivilegedFilesystemParent() && !fortressCreateOwner) throw new Error(`Fortress operator is unresolved at ${input.fortressPath}; repair-custody must establish the operator fortress owner before starting the daemon`);
  await assertActiveConfigNotOwnedByLiveProcess(activeConfigPath, legacyActiveConfigPath);
  await assertSocketNotOwnedByLiveProcess(socketPath, fortressCreateOwner);
  const rulesDir = join(input.fortressPath, "policy", "egress", "rules");
  if (process.getuid?.() === 0) {
    // No mkdirat/openat in Node: a root recursive mkdir under the operator
    // fortress can be redirected by a symlink swap. Root daemon startup
    // therefore requires the rules directory to already exist as real
    // directories; protect/repair-custody owns creating and normalizing it.
    await assertExistingDirectoryTreeNoFollow(input.fortressPath, rulesDir);
  } else {
    await mkdir(rulesDir, {
      recursive: true,
      mode: 0o700,
    });
  }

  const signer = input.signer ?? (await loadSigningKey(input));
  await writeSystemPinnedPublicKey(signer, input.globalPinnedPublicKeyPath, fortressCreateOwner);
  const auditProducerKey = await loadMacOSAuditProducerPublicKey(
    input.auditProducerPublicKeyPath ?? CASTLE_GLOBAL_AUDIT_PRODUCER_PUBKEY_PATH,
  );
  const chainAnchorSource = buildChainAnchorSourceFromAuditLog(input.auditLog);
  if (auditProducerKey !== null) {
    await publishFortressAuditProducerPublicKey(
      input.fortressPath,
      auditProducerKey.bytes,
      fortressCreateOwner,
    );
    const cursorSeed = await seedMacOSAuditProducerStateFromLocalAnchor({
      operator: fortressCreateOwner,
      chainAnchorSource,
      pinnedProducerKeyB64url: auditProducerKey.keyB64url,
      ...(input.auditProducerStatePath !== undefined
        ? { statePath: input.auditProducerStatePath }
        : {}),
    });
    if (cursorSeed.kind === "seeded") {
      // SAFETY: Castle Wall launchd diagnostics are operator-facing stderr.
      console.error(
        `[castle-wall] audit producer cursor seeded from verified local anchor state_path=${cursorSeed.statePath} previous_next_seq=${cursorSeed.previousNextSeq ?? "none"} next_seq=${cursorSeed.nextSeq} replaced_invalid_state=${cursorSeed.replacedInvalidState}`,
      );
    }
  }
  const pinnedPublicKeySha256 = sha256Hex(signer.publicKey);
  const agentOrigin = await resolveAgentOrigin(input.fortressPath, input.agentOrigin);
  const protectionClaimSubject =
    protectionSubjectFromAgentOrigin(input.fortressId, agentOrigin) ??
    input.fortressId;
  const operatorBaseline = await resolveOperatorBaseline(
    input.fortressPath,
    input.operatorBaseline,
  );
  const exclusiveEgressGate = await resolveExclusiveEgressGate(
    input.fortressPath,
    input.exclusiveEgressGate,
  );
  const resolverProvider = input.systemResolverProvider ?? (() =>
    collectSystemResolvers({
      onMacOSFailure(error) {
        // The collector returns [] so DNS is withdrawn fail-closed; this
        // separate operator signal makes a transient scutil failure visible
        // instead of looking indistinguishable from an intentionally empty set.
        // SAFETY: daemon stderr is the independent operator alarm channel.
        console.error(
          `[castle-wall] resolver lifecycle scutil read failed; publishing an empty fail-closed resolver set: ${
            error instanceof Error ? error.message : String(error)
          }`,
        );
      },
    }));
  const canonicalResolverSet = (resolvers: readonly unknown[]): string[] =>
    [...normalizeResolvers(resolvers)].sort();
  const sameResolverSet = (left: readonly string[], right: readonly string[]): boolean =>
    left.length === right.length && left.every((resolver, index) => resolver === right[index]);
  const readCurrentResolverSet = async (
    source: "startup" | "monitor" | "reload",
  ): Promise<readonly unknown[]> => {
    try {
      return await resolverProvider();
    } catch (err) {
      // A failed live read must withdraw, not retain, a stale DNS grant. The
      // stderr line is deliberately independent of audit availability so a
      // wedged audit store cannot hide this fail-closed transition.
      // SAFETY: daemon stderr is the independent operator alarm channel.
      console.error(
        `[castle-wall] resolver lifecycle ${source} read failed; using an empty resolver set and withdrawing any derived DNS grant: ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
      return [];
    }
  };
  const composeManifestForResolvers = async (
    resolvers: readonly unknown[],
    composition: {
      agentOrigin: unknown;
      operatorBaseline: unknown;
      exclusiveEgressGate: ExclusiveEgressGatePolicy | undefined;
    },
    onStage?: (stage: PolicyReloadStage) => void,
  ): Promise<ManifestState> =>
    loadManifestState({
      fortressPath: input.fortressPath,
      fortressId: input.fortressId,
      signer,
      agentOrigin: composition.agentOrigin,
      operatorBaseline: composition.operatorBaseline,
      exclusiveEgressGate: composition.exclusiveEgressGate,
      systemResolverProvider: async () => resolvers,
      ...(onStage ? { onReloadStage: onStage } : {}),
      ...(input.globalPinnedPublicKeyPath
        ? { globalPinnedPublicKeyPath: input.globalPinnedPublicKeyPath }
        : {}),
    });
  const startupResolvers = await readCurrentResolverSet("startup");
  // This tracks the resolver set represented by the local manifest snapshot,
  // not whether the last broadcast reached every subscriber. A manual reload
  // intentionally keeps its candidate locally installed after a broadcast
  // error, so the lifecycle comparator must follow that local snapshot.
  let installedManifestResolverSet = canonicalResolverSet(startupResolvers);
  let manifestState = await composeManifestForResolvers(startupResolvers, {
    agentOrigin,
    operatorBaseline,
    exclusiveEgressGate,
  });
  const pendingRequests = new Map<string, { deadline: number; agentId: string }>();
  const prunePendingRequests = (): void => {
    let expired = 0;
    for (const [requestId, { deadline }] of pendingRequests) {
      if (deadline <= nowMs()) {
        pendingRequests.delete(requestId);
        expired++;
      }
    }
    if (expired > 0) consumer.noteIngressDrop("approval_expired", expired);
  };
  const heartbeatIntervalSeconds = input.armLeaseHeartbeatIntervalSeconds ?? 5;
  let leaseHeartbeat: NodeJS.Timeout | undefined;
  const stopLeaseHeartbeat = (): void => {
    if (!leaseHeartbeat) return;
    clearInterval(leaseHeartbeat);
    leaseHeartbeat = undefined;
  };
  // Absolute epoch-ms deadline of the operator's active dead-man TTL, or null
  // for durable (--no-ttl) arming. The daemon ADOPTS this when an operator
  // arm-lease with a positive `ttl_seconds` arrives (onArmLease), and its
  // periodic heartbeat re-broadcasts the REMAINING seconds toward this fixed
  // deadline. Without it, each heartbeat rebuilt the lease from the static
  // `input.armLeaseTtlSeconds` (never set by any caller -> always null), which
  // erased the operator's TTL in the extension every heartbeat interval, so the
  // dead-man `ttl_expired` fail-open never fired (2026-07-05 Mini1 TTL-expiry
  // drill: armed `--ttl 90s`, still enforcing at t+160s). `nowMs` is injectable
  // so the fail-open deadline is testable without a wall-clock sleep.
  const stopDeadlineMs = input.stopDeadlineMs ?? CASTLE_WALL_STOP_DEADLINE_MS;
  if (!Number.isFinite(stopDeadlineMs) || stopDeadlineMs <= 0) throw new Error("stopDeadlineMs must be positive and finite");
  const nowMs = input.now ?? (() => Date.now());
  let operatorLeaseDeadlineMs: number | null =
    typeof input.armLeaseTtlSeconds === "number" && input.armLeaseTtlSeconds > 0
      ? nowMs() + input.armLeaseTtlSeconds * 1000
      : null;
  // Latched once the lease heartbeat has broadcast a fully-expired (0s) lease,
  // so the interval self-cancels even in the first-emit-already-expired edge.
  // A fresh operator arm (onArmLease) clears it to resume renewals.
  let leaseExpired = false;
  /**
   * Remaining whole seconds until the operator's dead-man deadline, or null for
   * durable arming. Returns 0 once the deadline has passed so the next heartbeat
   * broadcasts `ttl_seconds: 0`, which the Swift extension turns into an
   * immediate `ttl_expired` fail-open. Never negative. Rounds UP so a still-live
   * lease is never reported as already-expired by a sub-second rounding error
   * (the anti-spurious-disarm direction: a dead-man must never fire early on a
   * live/renewed lease).
   */
  const remainingLeaseSeconds = (): number | null => {
    if (operatorLeaseDeadlineMs === null) return null;
    const remainingMs = operatorLeaseDeadlineMs - nowMs();
    if (remainingMs <= 0) return 0;
    return Math.ceil(remainingMs / 1000);
  };
  // Restart the periodic lease heartbeat if it is not currently running. Used
  // when a fresh operator arm arrives AFTER a prior TTL expiry stopped the beat
  // (re-arm resumes renewals). Assigned once the emit loop is wired up below;
  // an operator arm can only arrive after `listener.start()`, by which point
  // this is set. A no-op before then.
  let restartLeaseHeartbeat: (() => void) | undefined;
  const auditHeartbeatIntervalSeconds =
    input.auditHeartbeatIntervalSeconds ??
    CASTLE_WALL_DEFAULT_AUDIT_HEARTBEAT_INTERVAL_SECONDS;
  let auditHeartbeat: NodeJS.Timeout | undefined;
  let auditHeartbeatInFlight: Promise<void> | undefined;
  const waitForAuditHeartbeatIdle = async (): Promise<void> => {
    const inFlight = auditHeartbeatInFlight;
    if (inFlight) await inFlight;
  };
  const stopAuditHeartbeat = (): void => {
    if (!auditHeartbeat) return;
    clearInterval(auditHeartbeat);
    auditHeartbeat = undefined;
  };
  // Restart the periodic audit liveness heartbeat if it is not currently
  // running. Used when a fresh operator arm arrives AFTER a prior revoke
  // stopped the beat (final fix-round MED: onArmLeaseRevoke calls
  // stopAuditHeartbeat, and without a restart the re-engaged watchdog's
  // snapshot would never publish again for the rest of the process life).
  // Assigned in the startup try-block below (it closes over
  // emitAuditHeartbeat); an operator arm can only arrive after
  // `listener.start()`, by which point this is set. A no-op before then.
  let restartAuditHeartbeat: (() => void) | undefined;
  /**
   * #912 MED-1 fix (drill-found, 2026-07-12): a dropped best-effort reload
   * audit write (`recordReloadOutcome`'s detached persist missing its
   * deadline, or the underlying write itself failing) used to surface ONLY on
   * daemon stderr; the reload still reported `ok:true`, and the drop was
   * never chain-visible. Each drop is now counted here and stamped as an
   * `audit_write_degraded_count` detail field onto the next successfully
   * appended `castle_wall_heartbeat` (or the shutdown `filter_stopped`), so
   * the loss becomes a tamper-evident chain entry within one heartbeat
   * interval. A LOCAL detail field on existing operations, not a new
   * operation or a widened enum. Reservation semantics (fix-round HIGH):
   * see {@link createAuditWriteDegradedCarry} for why carries reserve units
   * up front instead of subtracting after the append lands.
   *
   * HONEST BOUND (fix-round MED): the pending count is PROCESS-LOCAL. Once a
   * carry is appended the marker is durable in the chain, but a count that
   * has not yet been carried survives only until process exit: the residual
   * loss window is one heartbeat interval, or a crash/SIGKILL before the
   * next carry. This is availability-of-evidence in a crash window, not a
   * forgery path; the full-chain verification is unchanged.
   * DEBT(CASTLE-WALL-MACOS-DAEMON-PENDING-WINDOW): if a drill ever shows that window matters, persist the pending
   * count alongside the existing daemon state (the active-config /
   * fortress-path files) instead of building a retry queue.
   *
   * MEANING (fix-round LOW-3, deliberate): the counter records reload
   * outcome audit writes NOT CONFIRMED within the deadline, not writes
   * proven lost. A detached append that misses the deadline but lands late
   * still increments (fail-safe over-report; the operator investigates a
   * marker and finds the entry present, rather than a real loss going
   * unmarked).
   */
  const degradedCarry = createAuditWriteDegradedCarry();
  // Audit-write lock recovery already fails loud on stderr before this callback
  // fires. Count it here so the next `castle_wall_heartbeat` carries the same
  // `audit_write_degraded_count` marker used for dropped reload audit writes,
  // keeping the degradation visible in the tamper-evident chain without adding
  // a new audit operation or enum.
  let lastWriteLockRecoveryAtMs: number | null = null;
  let writeLockRecoverySink: ((atMs: number) => void) | null = null;
  input.auditLog.onWriteLockRecovery(() => {
    // Record the marker before fallible telemetry; sample each event so a clock failure cannot reuse an earlier recovery time.
    // With the installed exit fence, a hold-deadline lapse exits before this event: this count covers self-held stale
    // releases and unfenced compositions only; the fenced class reaches recent_restart through the restart charge.
    degradedCarry.record();
    lastWriteLockRecoveryAtMs = null;
    let atMs = Number.NaN;
    try { atMs = nowMs(); lastWriteLockRecoveryAtMs = atMs; } catch { /* The recorder retries with its own clock. */ }
    // Must match LivenessRecorderOptions.lockRecovery in liveness/recorder.ts: finite event time or NaN for a failed sample.
    try { writeLockRecoverySink?.(atMs); } catch { /* Telemetry cannot interrupt recovery. */ }
  });
  const agentEgressProbeIntervalSeconds =
    input.agentEgressProbeIntervalSeconds ??
    CASTLE_WALL_DEFAULT_AGENT_EGRESS_PROBE_INTERVAL_SECONDS;
  let agentEgressProbeTimer: NodeJS.Timeout | undefined;
  const stopAgentEgressProbeTimer = (): void => {
    if (!agentEgressProbeTimer) return;
    clearInterval(agentEgressProbeTimer);
    agentEgressProbeTimer = undefined;
  };

  let activeConfigRefreshTimer: NodeJS.Timeout | undefined;
  // The one renewal that may still be running. Cleanup waits for it, so a
  // renewal that completes late can never recreate a file shutdown removed.
  let activeConfigRefreshInFlight: Promise<void> = Promise.resolve();
  let activeConfigRefreshRunning = false;
  // Set once shutdown or a failed start begins, before any await. A renewal
  // re-reads it immediately before writing, so a renewal that was waiting when
  // shutdown began does not write.
  let activeConfigRefreshFenced = false;
  const stopActiveConfigRefreshTimer = (): void => {
    activeConfigRefreshFenced = true;
    if (!activeConfigRefreshTimer) return;
    clearInterval(activeConfigRefreshTimer);
    activeConfigRefreshTimer = undefined;
  };

  // Slice M emission-liveness watchdog (decided-vs-emitted divergence; the
  // honest #946 follow-up, root cause in
  // Review/Sanctuary/SliceM_Emission_Stall_RootCause_2026-07-17.md). The flow
  // consumer feeds it (receipts / emissions / rejections), the as-uid egress
  // probe feeds it (a daemon-initiated flow an armed wall must adjudicate),
  // and the tick timer below evaluates it. A stall fails LOUD: one greppable
  // stderr line plus one `audit_emission_stall` chain entry; recovery writes
  // the paired recovered entry. The callbacks must NEVER crash the daemon or
  // touch enforcement, and a failed stall-audit append must not mask the
  // alarm: the stderr line fires FIRST, unconditionally.
  const emissionLivenessTickSeconds =
    input.emissionLivenessTickSeconds ??
    CASTLE_WALL_DEFAULT_EMISSION_LIVENESS_TICK_SECONDS;
  // Fail-closed boundary validation (fix-round LOW): a 0/negative/NaN cadence
  // would either throw inside setInterval, silently clamp to a ~1ms busy
  // tick, or never tick; none of those is an acceptable failure mode for the
  // component whose job is detecting silent failure. Mirrors the watchdog's
  // own graceMs/minDecisions constructor validation.
  if (
    !Number.isFinite(emissionLivenessTickSeconds) ||
    emissionLivenessTickSeconds <= 0
  ) {
    throw new Error(
      `startMacOSCastleWallDaemon: emissionLivenessTickSeconds must be a positive finite number (got ${String(
        input.emissionLivenessTickSeconds,
      )})`,
    );
  }
  const leaseDeliveryContradictionThreshold =
    input.leaseDeliveryContradictionThreshold ??
    CASTLE_WALL_DEFAULT_LEASE_DELIVERY_CONTRADICTION_THRESHOLD;
  if (
    !Number.isFinite(leaseDeliveryContradictionThreshold) ||
    !Number.isInteger(leaseDeliveryContradictionThreshold) ||
    leaseDeliveryContradictionThreshold <= 0
  ) {
    throw new Error(
      `startMacOSCastleWallDaemon: leaseDeliveryContradictionThreshold must be a positive finite integer (got ${String(
        input.leaseDeliveryContradictionThreshold,
      )})`,
    );
  }
  let emissionLivenessTimer: NodeJS.Timeout | undefined;
  const stopEmissionLivenessTimer = (): void => {
    if (!emissionLivenessTimer) return;
    clearInterval(emissionLivenessTimer);
    emissionLivenessTimer = undefined;
  };
  // Whether the operator has REVOKED the arm lease (deliberate stand-down).
  // Gates exactly ONE decision feed, the as-uid egress probe below (the
  // receipt feed in the flow consumer is deliberately ungated, so receipts
  // landing in a revoked window still count into the watchdog's state; the
  // fresh-arm stand-down in onArmLease clears them before the tick resumes).
  // The revoke handler also stops the tick timer: a stood-down wall makes no
  // emission promise, so nothing observed after a revoke may mature into a
  // stall alarm (fix-round MED). A fresh operator arm clears it.
  let armLeaseRevoked = false;
  const leaseDeliveryContradictions = new Map<string, number>();
  let leaseDeliveryRecycles = 0;
  let listener: MacOSCastleWallListenerHandle | null = null;
  const requireListener = (): MacOSCastleWallListenerHandle => {
    if (listener === null) {
      throw new Error("Castle Wall listener is unavailable for manifest publication");
    }
    return listener;
  };
  const resolverLifecycleRefreshIntervalSeconds =
    input.resolverLifecycleRefreshIntervalSeconds ??
    DEFAULT_RESOLVER_LIFECYCLE_REFRESH_INTERVAL_SECONDS;
  if (
    !Number.isFinite(resolverLifecycleRefreshIntervalSeconds) ||
    resolverLifecycleRefreshIntervalSeconds <= 0
  ) {
    throw new Error(
      `startMacOSCastleWallDaemon: resolverLifecycleRefreshIntervalSeconds must be a positive finite number (got ${String(
        input.resolverLifecycleRefreshIntervalSeconds,
      )})`,
    );
  }
  let resolverLifecycleTimer: NodeJS.Timeout | undefined;
  let resolverLifecycleRefresh: Promise<void> | undefined;
  let daemonStopping = false;
  let stopBudgetLapsed = false;
  const stopResolverLifecycleTimer = (): void => {
    if (!resolverLifecycleTimer) return;
    clearInterval(resolverLifecycleTimer);
    resolverLifecycleTimer = undefined;
  };
  // All manifest writers share this tail. A monitor candidate must never
  // publish after a newer manual reload merely because its host read began
  // first; serialization covers compose, sign, and broadcast as one update.
  let manifestUpdateTail: Promise<void> = Promise.resolve();
  const serializeManifestUpdate = async <T>(operation: () => Promise<T>): Promise<T> => {
    const result = manifestUpdateTail.then(operation, operation);
    manifestUpdateTail = result.then(
      () => undefined,
      () => undefined,
    );
    return await result;
  };
  /**
   * Lease-delivery watchdog (mini2 finding, 2026-08-03): on 2026-08-01 the
   * daemon spent 2h09m broadcasting armed leases while the same connected
   * extension kept sending verified `heartbeat_stopped` reports, so the wall
   * was wrong-allow until chance reconnect. The clean-disconnect c26 shape is
   * explicitly OUT: no connection means no verified reports and no counting,
   * and the existing reconnect/resubscribe path already self-recovers it.
   */
  const noteVerifiedAvailabilityReport = (
    subscriberId: string,
    snapshot: EnforcementAvailabilitySnapshot,
  ): void => {
    try {
      const deliveringArmedLease =
        leaseHeartbeat !== undefined && !leaseExpired && !armLeaseRevoked;
      if (!deliveringArmedLease) {
        leaseDeliveryContradictions.delete(subscriberId);
        return;
      }
      if (
        snapshot.lease_reason !== "arm_lease_missing" &&
        snapshot.lease_reason !== "heartbeat_stopped"
      ) {
        leaseDeliveryContradictions.delete(subscriberId);
        return;
      }
      const consecutive =
        (leaseDeliveryContradictions.get(subscriberId) ?? 0) + 1;
      leaseDeliveryContradictions.set(subscriberId, consecutive);
      if (consecutive < leaseDeliveryContradictionThreshold) {
        return;
      }

      // `subscriberId` is generated as hex by the listener, and
      // `lease_reason` is enum-validated upstream; keep the same defensive
      // control-character escaping pattern used by the listener logs anyway.
      const safeSubscriber = sanitizeLeaseDeliveryLogValue(subscriberId);
      const safeReason = sanitizeLeaseDeliveryLogValue(snapshot.lease_reason);
      // SAFETY: the loud reason-coded operator line fires FIRST,
      // unconditionally, before the recycle (AGENTS.md constraint 5).
      console.error(
        `[castle-wall] LEASE-DELIVERY-WEDGE reason=lease_delivery_wedge subscriber=${safeSubscriber} lease_reason=${safeReason} consecutive=${consecutive} action=recycle_connection`,
      );
      const recycled =
        listener?.recycleConnection(subscriberId, "lease_delivery_wedge") ??
        false;
      if (recycled) {
        // Count ONLY actual recycles so the heartbeat's
        // `lease_delivery_recycles` field stays literally true (gate finding,
        // PR #1086): a wedge that fired after the connection was already gone
        // is fully diagnosable from the skipped line below without inflating
        // the recycle count.
        leaseDeliveryRecycles += 1;
      } else {
        // SAFETY: operator-facing stderr; the wedge fired but the connection
        // was already gone, which must stay diagnosable.
        console.error(
          `[castle-wall] LEASE-DELIVERY-WEDGE reason=lease_delivery_wedge subscriber=${safeSubscriber} lease_reason=${safeReason} consecutive=${consecutive} action=recycle_skipped_connection_gone`,
        );
      }
      leaseDeliveryContradictions.delete(subscriberId);
    } catch (err) {
      // SAFETY: the watchdog bounds a wrong-allow window but must never crash
      // the daemon or mutate enforcement on its own failure.
      console.error(
        `[castle-wall] LEASE-DELIVERY-WEDGE watchdog_error=${sanitizeLeaseDeliveryLogValue(
          err instanceof Error ? err.message : String(err),
        )}`,
      );
    }
  };
  // Idempotent starter so the tick timer can be resumed after a revoke
  // stopped it (mirror of restartLeaseHeartbeat). Defined here, first started
  // in the startup try-block below.
  const startEmissionLivenessTimer = (): void => {
    // A stop owns the timer lifecycle even when an earlier callback completes later.
    if (daemonStopping) return;
    if (emissionLivenessTimer) return;
    // Slice M emission-liveness tick: evaluate the decided-vs-emitted
    // divergence on a fixed cadence. Pure counter comparison; the loud
    // outputs live in the watchdog callbacks below. A throwing evaluation
    // must never take down enforcement, so the tick catches and reports.
    emissionLivenessTimer = setInterval(() => {
      try {
        emissionLivenessWatchdog.evaluate();
        // Publish after each evaluation, never awaited and never from an audit-append continuation, so a held sink cannot stop it.
        void livenessRecorder?.emissionTick();
      } catch (err) {
        // SAFETY: a throwing evaluate (e.g. a throwing onStall callback) must
        // never take down enforcement; surface it on the operator channel and
        // continue ticking.
        console.error(
          `${EMISSION_STALL_LOG_PREFIX} watchdog evaluation failed (non-fatal): ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    }, emissionLivenessTickSeconds * 1000);
    emissionLivenessTimer.unref();
  };
  const recordEmissionLivenessTransition = (
    operation:
      | typeof EMISSION_STALL_AUDIT_OP
      | typeof EMISSION_STALL_RECOVERED_AUDIT_OP,
    details: Record<string, unknown>,
    result: "success" | "failure",
  ): void => {
    void (async () => {
      await input.auditLog.append(
        "l1",
        operation,
        input.fortressId,
        {
          ...details,
          source: auditSource,
          // Provenance marker LAST, from constructed fields only (no
          // untrusted spread), mirroring the heartbeat / filter_stopped
          // pattern so the honest readers recognize daemon origin.
          [CASTLE_WALL_AUDIT_PROVENANCE_KEY]: CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
        },
        result,
      );
      await input.auditLog.flushDurable();
    })().catch((err: unknown) => {
      // SAFETY: never crash the daemon, never mask the alarm; the stderr line
      // has already fired before this append was attempted, so this is a
      // best-effort diagnostic for a failed audit write, not the alarm itself.
      console.error(
        `${EMISSION_STALL_LOG_PREFIX} ${operation} audit write failed (non-fatal; stderr line above is the alarm): ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    });
  };
  const emissionLivenessWatchdog = new EmissionLivenessWatchdog({
    now: nowMs,
    ...(input.emissionStallGraceMs !== undefined
      ? { graceMs: input.emissionStallGraceMs }
      : {}),
    onStall: (finding: EmissionStallFinding) => {
      // SAFETY: this stderr line IS the loud alarm the divergence detector
      // exists to raise; it fires unconditionally, before any audit write, so
      // a wedged/failing audit store can never suppress the operator signal.
      console.error(
        `${EMISSION_STALL_LOG_PREFIX} enforcement decisions continue but audit emission has STOPPED: decided_since_last_emission=${finding.decidedSinceLastEmission} decided_total=${finding.decidedTotal} emitted_total=${finding.emittedTotal} rejected_total=${finding.rejectedTotal} ms_since_last_emission=${finding.msSinceLastEmissionMs ?? "never"} sources=${JSON.stringify(finding.decidedBySource)}`,
      );
      recordEmissionLivenessTransition(
        EMISSION_STALL_AUDIT_OP,
        {
          decided_total: finding.decidedTotal,
          emitted_total: finding.emittedTotal,
          rejected_total: finding.rejectedTotal,
          decided_since_last_emission: finding.decidedSinceLastEmission,
          decided_by_source: finding.decidedBySource,
          ms_since_last_emission: finding.msSinceLastEmissionMs,
          ms_since_first_unemitted_decision:
            finding.msSinceFirstUnemittedDecisionMs,
        },
        "failure",
      );
    },
    onRecovery: (finding: EmissionRecoveryFinding) => {
      // SAFETY: recovery is operator-relevant state (the stall cleared), so it
      // uses the same stderr operator channel as the stall alarm above; it
      // fires before the paired recovered audit write.
      console.error(
        `${EMISSION_STALL_LOG_PREFIX} audit emission RECOVERED after ${finding.stallDurationMs}ms (decided_during_stall=${finding.decidedDuringStall})`,
      );
      recordEmissionLivenessTransition(
        EMISSION_STALL_RECOVERED_AUDIT_OP,
        {
          decided_total: finding.decidedTotal,
          emitted_total: finding.emittedTotal,
          rejected_total: finding.rejectedTotal,
          decided_during_stall: finding.decidedDuringStall,
          stall_duration_ms: finding.stallDurationMs,
        },
        "success",
      );
    },
  });

  // The full daemon's liveness recorder. It is independent telemetry: a failure here never disables enforcement or releases an audit lock.
  const livenessRecorder = daemonMode === "full"
    ? await createLivenessRecorder(input, fortressCreateOwner, () => manifestState.signed.manifest.agent_origin, nowMs, () => lastWriteLockRecoveryAtMs, listener => { writeLockRecoverySink = listener; })
    : null;
  const consumer = new MacOSFlowEventConsumer({
    manifestProvider: {
      currentSnapshot() {
        return {
          signed_manifest: manifestState.signed,
          rules: manifestState.rules,
        };
      },
    },
    approvalQueue: {
      async enqueue(input) {
        // Shutdown cannot admit requests after its pending-loss count is taken.
        if (daemonStopping) {
          consumer.noteIngressDrop("approval_shutdown");
          return false;
        }
        prunePendingRequests();
        if (input.requestId.length > MAX_PENDING_APPROVAL_ID_CHARACTERS ||
            input.agent.id.length > MAX_PENDING_APPROVAL_ID_CHARACTERS) {
          consumer.noteIngressDrop("approval_id_too_large");
          return false;
        }
        if (pendingRequests.has(input.requestId)) return false;
        let agentPending = 0;
        for (const entry of pendingRequests.values()) {
          if (entry.agentId === input.agent.id) agentPending++;
        }
        // Admission is synchronous and reject-new: retransmission cannot renew
        // an old request or evict another request's operator decision window.
        if (pendingRequests.size >= MAX_PENDING_APPROVALS || agentPending >= MAX_PENDING_APPROVALS_PER_AGENT) {
          consumer.noteIngressDrop("approval_capacity");
          return false;
        }
        pendingRequests.set(input.requestId, {
          agentId: input.agent.id,
          deadline: nowMs() + Math.min(
            input.expiresInSeconds,
            DEFAULT_PENDING_APPROVAL_TIMEOUT_SECONDS,
          ) * 1000,
        });
      },
    },
    // A flow's durability barrier must preserve the daemon's amortized checkpoint cadence.
    // This adapter must match the AuditSink interface in castle-wall/runtime/audit-consumer.ts.
    auditSink: {
      append: (...args) => {
        // A latched stop permits settlement of started writes, but no dependent audit transaction.
        if (stopBudgetLapsed) throw new Error("flow audit stop budget lapsed");
        return input.auditLog.append(...args);
      },
      flush: () => {
        // A late primary remains unconfirmed when its durability barrier could start another checkpoint.
        if (stopBudgetLapsed) throw new Error("flow audit stop budget lapsed");
        return input.auditLog.flushDurable();
      },
    },
    // Restore the producer-signed flow chain's anchor from the fortress's OWN
    // persisted audit log at startup (one-time old-basis migration included).
    // Same log instance the sink appends to — the anchor is recomputed from
    // entries this consumer persisted, never from the wire.
    chainAnchorSource,
    defaultApprovalTimeoutSeconds: DEFAULT_PENDING_APPROVAL_TIMEOUT_SECONDS,
    pinnedProducerKeyB64url: auditProducerKey?.keyB64url ?? null,
    fortressId: input.fortressId,
    emissionLiveness: livenessRecorder !== null ? livenessRecorder.bindEmissionNotes(emissionLivenessWatchdog) : emissionLivenessWatchdog,
    ...(livenessRecorder !== null ? { canarySlot: livenessRecorder.bindCanarySlot() } : {}),
    coalesceLiveFlows: true,
    now: nowMs,
    onVerifiedAvailabilityReport: noteVerifiedAvailabilityReport,
    // Per-connection watchdog state dies with the connection: without this, a
    // below-threshold contradiction count survived a clean disconnect and
    // fired early on a later connection reusing the id (gate-found, PR #1086).
    onSubscriberUnregistered: (subscriberId) => {
      leaseDeliveryContradictions.delete(subscriberId);
    },
  });
  if (livenessRecorder !== null) {
    livenessRecorder.bindPendingEvidence(() => pendingEvidenceCounts(consumer.getPendingEvidenceSnapshot()));
    livenessRecorder.bindEmissionTick(() => emissionLivenessWatchdog.snapshot());
    livenessRecorder.bindLeaseDeadline(() => operatorLeaseDeadlineMs);
    livenessRecorder.bindHeartbeatFlush();
  }

  const listenerOptions: MacOSCastleWallListenerOptions = {
    socketPath,
    ...(socketOwnerUid !== undefined ? { socketOwnerUid } : {}),
    ...(fortressCreateOwner !== undefined ? { operator: fortressCreateOwner } : {}),
    consumer,
    handshakeSigner: {
      fortressId: input.fortressId,
      signingKeyId: signer.signingKeyId,
      // B2: delegate nonce signing to the helper (or local dev path), symmetric
      // with manifest signing. Async — the listener awaits it.
      signNonce(nonce) {
        return signer.signNonce(nonce);
      },
    },
    // O-02: authenticate the arm-lease frames with the SAME fortress key the
    // extension already pins for the handshake + manifest. `signManifest` is
    // the helper's opaque-canonical-bytes signing mode; domain confusion with
    // a real manifest is structurally excluded because the lease's canonical
    // signed body carries `"type":"arm_lease"` and neither side's manifest
    // shape can decode/reconstruct to it (see `armLeaseSignedBody`).
    leaseSigner: {
      signingKeyId: signer.signingKeyId,
      signLeaseBody(canonicalBytes) {
        return signer.signManifest(canonicalBytes);
      },
    },
    adminHandler: {
      async reloadPolicy(request) {
        return reloadPolicy(request);
      },
      async handleDecision(response) {
        prunePendingRequests();
        if (!pendingRequests.has(response.request_id)) {
          return { ok: false, error: `no pending request matches ${response.request_id}` };
        }
        pendingRequests.delete(response.request_id);
        await listener!.broadcastDecisionResponse(response);
        await input.auditLog.append(
          "l1",
          "operator_decision",
          input.fortressId,
          {
            request_id: response.request_id,
            decision: response.decision,
            learn: response.learn,
            source: "castle-wall-cli",
            // NB: deliberately NOT stamped with the Castle Wall provenance
            // marker. An operator CLI decision is broadcast to the extension but
            // delivery/application is not confirmed here (broadcastDecisionResponse
            // can reach zero subscribers if the extension disconnected), so it is
            // not proof of live enforcement. The honest posture arms only from
            // real adjudicated flows (egress_allowed/egress_blocked via
            // flow_decision_recorded), never from an unacknowledged operator
            // decision. Marking this would be a false-green over-claim.
          },
          "success",
        );
        await input.auditLog.flushDurable();
        return { ok: true };
      },
    },
    onArmLease(lease) {
      // ADOPT the operator's dead-man TTL so the periodic heartbeat below
      // re-broadcasts the SAME deadline (decrementing remaining seconds) rather
      // than erasing it with a no-TTL renewal. A positive `ttl_seconds` anchors
      // a fresh deadline; null/absent (an explicit --no-ttl arm) clears any
      // prior deadline back to durable. Never EXTENDS an unrelated deadline: the
      // most recent operator arm is authoritative.
      operatorLeaseDeadlineMs =
        typeof lease.ttl_seconds === "number" && lease.ttl_seconds > 0
          ? nowMs() + lease.ttl_seconds * 1000
          : null;
      // A fresh arm clears any prior expiry latch and resumes renewals if a
      // previous TTL expiry had stopped the beat (re-arm after fail-open).
      leaseExpired = false;
      restartLeaseHeartbeat?.();
      // A fresh arm also re-engages the emission-liveness watchdog that a
      // prior revoke stood down (fix-round MED). Stand it down FIRST (final
      // fix-round HIGH): the receipt feed is deliberately not gated by the
      // revoke, so receipts landing DURING the revoked window (an in-flight
      // or draining sysext, validation-rejected or persist-failing
      // decisions) accumulate as an unemitted run whose grace anchor keeps
      // aging while the wall is intentionally stood down. Restarting the
      // tick with that stale run intact would mature it into a false
      // `audit_emission_stall` on the first post-re-arm tick; clearing it
      // here means only FRESH post-re-arm divergence can fire. Then clear
      // the revoke gate so the probe feed counts again, and resume the
      // divergence tick.
      emissionLivenessWatchdog.standDown();
      armLeaseRevoked = false;
      startEmissionLivenessTimer();
      // The revoke also stopped the audit liveness heartbeat; restart it so
      // the re-armed wall's liveness (and the re-engaged watchdog's snapshot
      // riding each beat) publishes again (final fix-round MED). Mirrors the
      // initial start: one immediate best-effort beat, then the interval.
      restartAuditHeartbeat?.();
    },
    async onArmLeaseRevoke() {
      stopLeaseHeartbeat();
      // A revoke ends the operator's dead-man window; drop the adopted deadline
      // so a later re-arm cannot inherit a stale expiry.
      operatorLeaseDeadlineMs = null;
      // A revoked arm-lease means the wall is no longer enforcing for this
      // operator; stop claiming liveness too so the reader does not see a fresh
      // heartbeat from a daemon that has been told to stand down.
      stopAuditHeartbeat();
      // Stand the emission-liveness watchdog down with the wall (fix-round
      // MED): a deliberately revoked wall makes no emission promise, so
      // decisions observed BEFORE the revoke must not mature into a stall
      // alarm after it (false-fire on an intentionally stood-down wall), and
      // the probe feed is gated off via `armLeaseRevoked` so probe attempts
      // on an unarmed wall are never counted as decisions. Timer stopped +
      // run cleared; a fresh operator arm (onArmLease) re-engages both.
      armLeaseRevoked = true;
      stopEmissionLivenessTimer();
      emissionLivenessWatchdog.standDown();
      // Observability Slice 2 (false-RED fix): RECORD the intentional stand-down.
      // Stopping the heartbeat without a recorded reason is indistinguishable
      // from a daemon that was KILLED mid-flight, so the silent-death reader
      // would raise a false `dead_no_heartbeat`/red alarm for the whole digest
      // window on a deliberately-revoked wall. A clean `stop()` already files
      // `filter_stopped`; a lease revoke must leave the same recognizable
      // "stood down on purpose" signal. Stamped with the SAME `cw_source` marker
      // the heartbeat carries (constructed fields only, marker LAST, no untrusted
      // spread), so the reader recognizes it on the heartbeat's trust basis. A
      // write failure must never crash the stand-down path; the reader fails
      // toward the alarm (a missing stand-down reads as silent death), so a
      // dropped marker is surfaced honestly rather than masked.
      try {
        await input.auditLog.append(
          "l1",
          CASTLE_WALL_ARM_LEASE_REVOKED_OPERATION,
          protectionClaimSubject,
          {
            socket_path: socketPath,
            source: auditSource,
            daemon_mode: daemonMode,
            fortress_id: input.fortressId,
            // Provenance marker LAST, from constructed fields only.
            [CASTLE_WALL_AUDIT_PROVENANCE_KEY]: CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
          },
          "success",
        );
        await input.auditLog.flush();
      } catch {
        // Intentional no-op: see comment above (fail toward the alarm).
      }
    },
  };
  listener = input.listenerFactory
    ? input.listenerFactory(listenerOptions)
    : new MacOSFlowIpcListener(listenerOptions);

  let activeConfigWritten = false;
  // The path active-config was actually written to (the protected path, or the
  // operator-writable fallback when the custody dir is root-owned). Cleanup must
  // target the SAME file, so we thread the resolved path rather than assume it.
  let writtenActiveConfigPath = activeConfigPath;
  // This instance's discovery record. Renewal, failed-start cleanup and stop()
  // all compare against this one object, start time included.
  const activeConfig: ActiveCastleWallConfig = {
    socket_path: socketPath,
    fortress_id: input.fortressId,
    fortress_path: input.fortressPath,
    pid: process.pid,
    started_at: new Date().toISOString(),
    pinned_pubkey_sha256: pinnedPublicKeySha256,
    mode: daemonMode,
  };
  try {
    await listener.start();
    writtenActiveConfigPath = await writeActiveConfig(
      activeConfigPath,
      activeConfig,
      legacyActiveConfigPath,
      fortressCreateOwner,
    );
    activeConfigWritten = true;
    await input.auditLog.append(
      "l1",
      "filter_started",
      protectionClaimSubject,
      { socket_path: socketPath, source: auditSource, fortress_id: input.fortressId },
      "success",
    );
    await input.auditLog.flush();
    const emitLease = async (): Promise<void> => {
      // Broadcast the REMAINING seconds of the operator's active dead-man TTL,
      // not the static `input.armLeaseTtlSeconds`. This is the fix for the
      // 2026-07-05 TTL-expiry gap: previously every heartbeat re-broadcast a
      // no-TTL lease (input.armLeaseTtlSeconds was never set by any caller), so
      // the extension's `leaseExpiresAt` was cleared every interval and the
      // dead-man never fired. Now the deadline stays fixed (heartbeat refreshes
      // liveness; remaining seconds count down toward the operator's arm+ttl
      // instant) and the Swift `ttl_expired` fail-open fires on schedule.
      const remaining = remainingLeaseSeconds();
      // `coalesce: true`: this is the periodic heartbeat — if a previous
      // heartbeat is still queued behind a slow root-helper signing round
      // trip, only the LATEST arm state matters, so the listener replaces the
      // queued payload instead of growing the emission chain (rule 12).
      await listener.broadcastArmLease(buildArmLease({
        armed: true,
        ttlSeconds: remaining,
        heartbeatIntervalSeconds,
      }), { coalesce: true }).catch(() => undefined);
      // Once the deadline has passed, we have broadcast `ttl_seconds: 0` (an
      // immediate fail-open in the extension). Stop the lease heartbeat so we do
      // not keep spamming a 0-TTL renewal; the wall has intentionally degraded
      // to the operator-armed fail-open. The audit liveness heartbeat is left
      // running (the daemon process itself is still alive and honest about it).
      // `leaseExpired` also covers the (test-only) case where the FIRST emit is
      // already expired: the interval is created just below, so a plain
      // stopLeaseHeartbeat() here would no-op against a not-yet-assigned handle;
      // the flag makes the next tick self-cancel.
      if (remaining === 0) {
        leaseExpired = true;
        stopLeaseHeartbeat();
      }
    };
    restartLeaseHeartbeat = (): void => {
      if (daemonStopping) return;
      if (leaseHeartbeat) return;
      leaseHeartbeat = setInterval(() => {
        if (leaseExpired) {
          stopLeaseHeartbeat();
          return;
        }
        void emitLease();
      }, heartbeatIntervalSeconds * 1000);
      leaseHeartbeat.unref();
    };
    await emitLease();
    restartLeaseHeartbeat();

    // The first manifest is composed from a fresh startup read. Thereafter,
    // poll only at the low lifecycle cadence and only re-sign when the
    // normalized SET changes (for example, post-login MagicDNS appearing).
    // This is intentionally separate from the 5s arm heartbeat: leases are
    // cheap liveness frames; a manifest refresh invokes the root signer.
    resolverLifecycleTimer = setInterval(() => {
      void refreshResolverLifecycle();
    }, resolverLifecycleRefreshIntervalSeconds * 1000);
    resolverLifecycleTimer.unref();

    // Observability Slice 2: periodic AUDIT liveness heartbeat. SEPARATE from the
    // IPC arm-lease heartbeat above (that is an in-memory broadcast; this writes
    // ONE audit entry). A reader turns a MISSING heartbeat in a quiet window into
    // an honest "the wall silently died" alarm instead of `unknown`.
    //
    // Provenance: stamped with the SAME `cw_source` marker the audit consumer
    // stamps on enforcement evidence (`egress_blocked`), built from constructed
    // fields only (no untrusted spread) and stamped LAST, so a forger cannot mint
    // a fake "I am alive" beat that out-ranks the marker.
    //
    // BASIS HONESTY: this is a DIRECT audit append, NOT routed through the signing
    // audit consumer, so a genuine beat is CHANNEL-basis (marker only, no producer
    // signature) on EVERY host, Linux included. The reader gates the heartbeat
    // with `livenessEntryCounts` (a genuine channel beat counts on a key-bearing
    // host; only a forged `producer_signed`-claiming beat with a bad signature is
    // dropped), so the silent-death alarm stays functional on Linux. It does NOT
    // require the stricter enforcement-evidence signature gate `egress_blocked`
    // uses (see `principal-policy/feature-health.ts`).
    //
    // HONESTY: a heartbeat proves the daemon is ALIVE, NOT that it adjudicated a
    // real flow, so the reader keeps it OUT of the green/armed determination.
    const emitAuditHeartbeat = async (): Promise<void> => {
      prunePendingRequests();
      void consumer.flushIngressDrops();
      void consumer.flushNonAgentFlowSummary();
      void consumer.flushCoalescedFlowSummaries();
      // RESERVATION carry (fix-round HIGH): take ownership of the pending
      // units synchronously BEFORE the append, so an overlapping beat (slow
      // append + short interval) reserves 0 and can never double-subtract
      // the same units. A drop recorded WHILE this write is in flight stays
      // pending for the next beat.
      const degradedCountThisBeat = degradedCarry.reserve();
      // Slice M fix-round HIGH: the emission-liveness watchdog is a detector
      // FOR silent failure, so its own liveness must be observable, not
      // assumed. Each heartbeat carries a compact watchdog snapshot on the
      // same provenance basis as `audit_write_degraded_count` (a LOCAL detail
      // field on the existing heartbeat operation, constructed fields only).
      // `last_evaluate_at_ms` is the tick timer's own pulse: a cleared /
      // never-started tick shows up as a null or stale value against the
      // advancing heartbeat timestamps instead of being invisible.
      const emissionLivenessSnapshot = emissionLivenessWatchdog.snapshot();
      const evidence = consumer.getPendingEvidenceSnapshot();
      try {
        await input.auditLog.append(
          "l1",
          CASTLE_WALL_HEARTBEAT_OPERATION,
          protectionClaimSubject,
          {
            socket_path: socketPath,
            source: auditSource,
            daemon_mode: daemonMode,
            fortress_id: input.fortressId,
            // #912 MED-1: a non-zero count means a reload outcome audit write
            // was not confirmed within its deadline (deadline or persist
            // failure) since the last successfully carried marker. See the
            // `degradedCarry` declaration above for the exact semantics.
            ...(degradedCountThisBeat > 0
              ? { audit_write_degraded_count: degradedCountThisBeat }
              : {}),
            ...(leaseDeliveryRecycles > 0
              ? { lease_delivery_recycles: leaseDeliveryRecycles }
              : {}),
            ingress_loss_pending: evidence.ingress_loss_pending,
            coalesced_pending: evidence.coalesced_pending,
            coalesced_counters_lower_bound: evidence.coalesced_counters_lower_bound,
            emission_liveness: {
              decided_total: emissionLivenessSnapshot.decidedTotal,
              emitted_total: emissionLivenessSnapshot.emittedTotal,
              decided_since_last_emission:
                emissionLivenessSnapshot.decidedSinceLastEmission,
              stalled: emissionLivenessSnapshot.stalled,
              last_evaluate_at_ms: emissionLivenessSnapshot.lastEvaluateAtMs,
            },
            // Provenance marker LAST, from constructed fields only (no untrusted
            // spread), mirroring the audit consumer's enforcement-evidence path.
            [CASTLE_WALL_AUDIT_PROVENANCE_KEY]: CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
          },
          "success",
        );
        // The successful flush time is recorded only after flushDurable resolves, never when the stop budget skipped it.
        if (livenessRecorder !== null) await livenessRecorder.flushHeartbeat(stopBudgetLapsed, () => input.auditLog.flushDurable());
        else if (!stopBudgetLapsed) await input.auditLog.flushDurable();
      } catch {
        // A heartbeat write failure must never crash the daemon or take down
        // enforcement. The reader's silent-death detection fails toward an
        // alarm (a MISSING heartbeat reads as fault), so a dropped beat is
        // surfaced honestly rather than masked. The reserved units go back
        // so the next beat retries carrying the same count.
        degradedCarry.restore(degradedCountThisBeat);
      }
    };
    const runAuditHeartbeat = (): Promise<void> => {
      if (daemonStopping) return Promise.resolve();
      if (auditHeartbeatInFlight) return auditHeartbeatInFlight;
      const heartbeat = emitAuditHeartbeat().finally(() => {
        if (auditHeartbeatInFlight === heartbeat) {
          auditHeartbeatInFlight = undefined;
        }
      });
      auditHeartbeatInFlight = heartbeat;
      return heartbeat;
    };
    const startAuditHeartbeatInterval = (): void => {
      auditHeartbeat = setInterval(() => {
        void runAuditHeartbeat();
      }, auditHeartbeatIntervalSeconds * 1000);
      auditHeartbeat.unref();
    };
    restartAuditHeartbeat = (): void => {
      if (daemonStopping) return;
      if (auditHeartbeat) return;
      // One immediate best-effort beat so the re-armed wall's liveness (and
      // the watchdog snapshot it carries) is visible without waiting a full
      // audit-cadence interval, mirroring the awaited first beat of the
      // initial start below. emitAuditHeartbeat handles its own write
      // failures, so nothing here can throw into the arm path.
      void runAuditHeartbeat();
      startAuditHeartbeatInterval();
    };
    // Slice M emission-liveness tick (definition next to
    // stopEmissionLivenessTimer above; restarted by a fresh operator arm
    // after a revoke stopped it).
    startEmissionLivenessTimer();
    await runAuditHeartbeat();
    startAuditHeartbeatInterval();

    // Confined-agent egress MED-3 (secondary signal): periodic AS-AGENT-UID
    // egress liveness probe over the provisioned-* allow rules in the loaded
    // manifest. Refuse-to-arm protects the ARM moment; this timer bounds
    // RUNTIME silent degradation (a rotated host, a harness update, a broken
    // path) to the probe interval: a failed probe appends one
    // `egress_probe_failed` audit entry (result: failure) that the
    // agent-egress sentinel raises as an operator alert. Observation only --
    // it never mutates policy or enforcement. The timer only runs when a
    // probe is available (injected, or root-on-darwin for the real
    // `sudo -u '#<uid>'` probe): a probe that cannot actually change uid
    // would report the DAEMON's reachability and alarm falsely.
    const agentEgressProbe = resolveAgentEgressProbe(input);
    if (agentEgressProbe !== undefined) {
      const emitAgentEgressProbe = async (): Promise<void> => {
        try {
          const origin = manifestState.signed.manifest.agent_origin;
          if (!origin || origin.mode !== "uid" || typeof origin.agent_uid !== "number") {
            return;
          }
          const provisioned = manifestState.rules.filter(
            (rule) => rule.disposition === "allow" && rule.id.startsWith("provisioned-"),
          );
          for (const rule of provisioned) {
            const hostAxis = rule.match.host;
            const host = Array.isArray(hostAxis) ? hostAxis[0] : hostAxis;
            if (typeof host !== "string" || host.length === 0) continue;
            const portAxis = rule.match.port;
            const port = Array.isArray(portAxis) ? portAxis[0] : portAxis;
            const destPort = typeof port === "number" ? port : 443;
            let reachable = false;
            try {
              reachable = await agentEgressProbe(origin.agent_uid, host, destPort);
            } catch {
              reachable = false;
            }
            // Slice M emission-liveness: an INFERRED decision signal, and an
            // honest accounting of what it proves. What the daemon observes
            // here is ONLY its own probe attempt and its connect outcome. It
            // does NOT observe a sysext verdict for this flow: no receipt is
            // matched to it, and a successful (allowed) probe is not
            // correlated with any paired audit entry here. Counting it as a
            // decision rests on an inference: while an operator arm is live
            // and a sysext subscriber is connected, a real as-agent-uid flow
            // SHOULD be adjudicated by the wall, so a sustained run of probe
            // attempts with ZERO emissions is divergence-shaped evidence.
            // That inference can be wrong exactly when the wall is not
            // actually filtering this flow, which is why this feed is gated
            // on the arm-lease state (below) and why it is NOT the owed
            // instrument from the root-cause doc section 6(b): that design
            // correlates each probe with the appearance of its OWN audit
            // entry and only it fires under every surviving hypothesis.
            // Gates: never counted after an operator revoke (a stood-down
            // wall adjudicates nothing on this operator's behalf; fix-round
            // MED), and never without a sysext subscriber (nothing on the
            // channel could emit, and the silent-death / provider_unbound
            // alarms own that state).
            if (!armLeaseRevoked && consumer.getStats().subscribers > 0) {
              emissionLivenessWatchdog.noteDecision("agent_egress_probe");
            }
            if (!reachable) {
              await input.auditLog.append(
                "l1",
                EGRESS_PROBE_FAILED_AUDIT_OP,
                input.fortressId,
                {
                  host,
                  port: destPort,
                  agent_uid: origin.agent_uid,
                  rule_id: rule.id,
                  source: auditSource,
                },
                "failure",
              );
              await input.auditLog.flushDurable();
            }
          }
        } catch {
          // The probe must never crash the daemon or take down enforcement;
          // a missed probe cycle is bounded by the next interval tick.
        }
      };
      agentEgressProbeTimer = setInterval(() => {
        void emitAgentEgressProbe();
      }, agentEgressProbeIntervalSeconds * 1000);
      agentEgressProbeTimer.unref();
    }
    // Check for deletion on each heartbeat; renew existing records only at the configured slower cadence.
    // Start last, skip overlapping ticks, and fence publication before shutdown cleanup.
    let lastConfigRefresh = Date.now();
    let refreshFailureReported = false;
    let foreignRecordReported = false;
    const refreshFenced = (): boolean => activeConfigRefreshFenced || daemonStopping;
    activeConfigRefreshTimer = setInterval(() => {
      // A tick that finds the previous renewal still running is skipped, never
      // queued, so a stalled write cannot build up a backlog of renewals.
      if (refreshFenced() || activeConfigRefreshRunning) return;
      activeConfigRefreshRunning = true;
      activeConfigRefreshInFlight = (async () => {
        try {
          if (Date.now() - lastConfigRefresh < activeConfigRefreshIntervalMs && !await activeConfigMissing(writtenActiveConfigPath)) return;
          if (!await socketHasLiveListener(socketPath)) return;
          const outcome = await (input.activeConfigRefreshForTest ?? ((path, config, fenced) => refreshActiveConfig(path, config, fenced, fortressCreateOwner)))(
            writtenActiveConfigPath,
            activeConfig,
            refreshFenced,
          );
          lastConfigRefresh = Date.now();
          refreshFailureReported = false;
          if (outcome === "left_foreign_record" && !foreignRecordReported) {
            foreignRecordReported = true;
            // SAFETY: daemon diagnostics are operator-facing stderr output.
            console.error(
              `[castle-wall] warning: the discovery file at ${writtenActiveConfigPath} names another daemon, so this daemon is no longer renewing it; the content-filter extension may not find this daemon.`,
            );
          } else if (outcome === "rewritten") {
            foreignRecordReported = false;
          }
        } catch (err) {
          if (!refreshFailureReported) {
            refreshFailureReported = true;
            // SAFETY: daemon diagnostics are operator-facing stderr output.
            console.error(
              `[castle-wall] warning: could not renew the discovery file at ${writtenActiveConfigPath} (${(err as NodeJS.ErrnoException)?.code ?? "error"}); retrying every ${activeConfigRefreshIntervalSeconds} s.`,
            );
          }
        } finally {
          activeConfigRefreshRunning = false;
        }
      })();
    }, Math.min(activeConfigRefreshIntervalMs, heartbeatIntervalSeconds * 1000));
    activeConfigRefreshTimer.unref();
  } catch (err) {
    // The renewal timer starts only after every step that can throw, so none is
    // running here; stopping it first is defence in depth.
    stopActiveConfigRefreshTimer();
    stopLeaseHeartbeat();
    stopResolverLifecycleTimer();
    stopAuditHeartbeat();
    await waitForAuditHeartbeatIdle();
    stopAgentEgressProbeTimer();
    stopEmissionLivenessTimer();
    if (activeConfigWritten) {
      await removeActiveConfigIfCurrent(writtenActiveConfigPath, activeConfig, fortressCreateOwner);
    }
    await listener.stop().catch(() => undefined);
    throw err;
  }

  /**
   * Record a reload outcome to the audit log BEST-EFFORT and FIRE-AND-FORGET.
   *
   * Drill-found root cause (Mini1 2026-07-12, second miss): the reload COMPLETED
   * the compose + sign + broadcast, but the response was gated behind
   * `auditLog.append` + `flush`. A slow / wedged / lock-contended audit write
   * therefore turned a successful reload into a client-visible generic timeout
   * AND swallowed the bounded refusal (the failure-audit in the old catch block
   * hung the same way, so no response was ever written). The audit write is
   * observability, not correctness: the manifest is already signed and
   * broadcast to the enforcing sysext. So the response path MUST NOT await it.
   * This runs it detached, under its own deadline so it can never leak a pending
   * operation, and never rejects into the caller.
   */
  function recordReloadOutcome(
    operation: "policy_loaded" | "policy_validation_failed",
    details: Record<string, unknown>,
    result: "success" | "failure",
    source: "castle-wall-reload" | "castle-wall-resolver-lifecycle" = "castle-wall-reload",
  ): void {
    void withReloadDeadline(
      (async () => {
        await input.auditLog.append(
          "l1",
          operation,
          input.fortressId,
          { ...details, source },
          result,
        );
        await input.auditLog.flushDurable();
      })(),
      reloadAuditDeadlineMs,
      `reload audit write (${operation}) did not complete within ${reloadAuditDeadlineMs}ms`,
    ).catch((err: unknown) => {
      // A dropped audit write must not be silent: count it so it becomes
      // chain-visible on the next successful carry (#912 MED-1; see the
      // `degradedCarry` declaration / `emitAuditHeartbeat` above).
      degradedCarry.record();
      // SAFETY: the reload itself never fails on this (the wall is already
      // armed with the new manifest); the immediate operator signal is
      // daemon stderr, and the chain marker above is the durable record.
      console.error(
        `[castle-wall] reload audit write (${operation}) failed (non-fatal): ${
          err instanceof Error ? err.message : String(err)
        }`,
      );
    });
  }

  async function resolveCurrentCompositionInputs(
    onStage?: (stage: PolicyReloadStage) => void,
  ): Promise<{
    agentOrigin: unknown;
    operatorBaseline: unknown;
    exclusiveEgressGate: ExclusiveEgressGatePolicy | undefined;
  }> {
    onStage?.("composition_inputs");
    return {
      agentOrigin: await resolveAgentOrigin(input.fortressPath, input.agentOrigin),
      operatorBaseline: await resolveOperatorBaseline(
        input.fortressPath,
        input.operatorBaseline,
      ),
      exclusiveEgressGate: await resolveExclusiveEgressGate(
        input.fortressPath,
        input.exclusiveEgressGate,
      ),
    };
  }

  /**
   * Compose, sign, and publish one new manifest under the single writer tail.
   * The candidate is complete before it replaces `manifestState`. Lifecycle
   * refresh opts into local rollback on a failed broadcast so an unchanged
   * resolver transition remains retryable; manual reload deliberately keeps
   * its established install-before-broadcast behavior. Neither policy makes
   * subscriber delivery globally atomic: a listener may have delivered a
   * candidate to some subscribers before reporting failure.
   */
  async function composeAndPublishManifestInWriter(input: {
    resolvers: readonly unknown[];
    beforeCompose?: () => Promise<void>;
    onStage?: (stage: PolicyReloadStage) => void;
    /** Lifecycle refresh retries an unbroadcast resolver transition; manual reload preserves prior semantics. */
    rollbackLocalStateOnBroadcastFailure: boolean;
  }): Promise<{ emittedSubscribers: number; manifest: ManifestState }> {
    if (daemonStopping) {
      throw new Error("Castle Wall daemon is stopping; refusing manifest publication");
    }
    const candidate = await withReloadDeadline(
      (async () => {
        input.onStage?.("composition_start");
        await input.beforeCompose?.();
        return await composeManifestForResolvers(
          input.resolvers,
          await resolveCurrentCompositionInputs(input.onStage),
          input.onStage,
        );
      })(),
      reloadSignDeadlineMs,
      `policy reload did not compose and sign within ${reloadSignDeadlineMs}ms (signer helper or fortress read stalled)`,
    );
    if (daemonStopping) {
      throw new Error("Castle Wall daemon stopped during manifest composition");
    }
    const previous = manifestState;
    const previousInstalledResolverSet = installedManifestResolverSet;
    manifestState = candidate;
    installedManifestResolverSet = canonicalResolverSet(input.resolvers);
    try {
      input.onStage?.("broadcast");
      const emittedSubscribers = await withReloadDeadline(
        requireListener().broadcastManifestUpdate(),
        reloadBroadcastDeadlineMs,
        `manifest broadcast did not complete within ${reloadBroadcastDeadlineMs}ms during policy reload`,
      );
      return { emittedSubscribers, manifest: candidate };
    } catch (err) {
      if (input.rollbackLocalStateOnBroadcastFailure) {
        manifestState = previous;
        installedManifestResolverSet = previousInstalledResolverSet;
      }
      throw err;
    }
  }

  async function readComposeAndPublishCurrentResolvers(input: {
    beforeCompose?: () => Promise<void>;
    onStage?: (stage: PolicyReloadStage) => void;
  }): Promise<{ emittedSubscribers: number; manifest: ManifestState }> {
    return await serializeManifestUpdate(async () => {
      // Read INSIDE the same writer tail as compose/sign/broadcast. Reading a
      // manual reload's resolver set before waiting for a monitor publication
      // would let that older snapshot publish after the newer one.
      input.onStage?.("resolver_read");
      const resolvers = await withReloadDeadline(
        readCurrentResolverSet("reload"),
        reloadSignDeadlineMs,
        `policy reload did not read resolvers within ${reloadSignDeadlineMs}ms`,
      );
      return await composeAndPublishManifestInWriter({
        resolvers,
        ...(input.beforeCompose ? { beforeCompose: input.beforeCompose } : {}),
        ...(input.onStage ? { onStage: input.onStage } : {}),
        rollbackLocalStateOnBroadcastFailure: false,
      });
    });
  }

  async function refreshResolverLifecycle(): Promise<void> {
    if (daemonStopping || resolverLifecycleRefresh !== undefined) return;
    const refresh = serializeManifestUpdate(async () => {
      if (daemonStopping) return;
      let observedResolvers: readonly unknown[];
      try {
        // Read under the writer tail too: a monitor snapshot cannot become
        // stale while queued behind a manual reload, nor can a later manual
        // snapshot be overtaken by a previously-read monitor value.
        observedResolvers = await withReloadDeadline(
          readCurrentResolverSet("monitor"),
          reloadSignDeadlineMs,
          `resolver lifecycle read did not complete within ${reloadSignDeadlineMs}ms`,
        );
      } catch (err) {
        // SAFETY: daemon stderr is the independent operator alarm channel.
        console.error(
          `[castle-wall] resolver lifecycle monitor failed before composition; retaining last-known-good manifest: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
        return;
      }
      const observedSet = canonicalResolverSet(observedResolvers);
      if (daemonStopping || sameResolverSet(observedSet, installedManifestResolverSet)) return;
      try {
        const published = await composeAndPublishManifestInWriter({
          resolvers: observedResolvers,
          rollbackLocalStateOnBroadcastFailure: true,
        });
        if (daemonStopping) {
          // A completed publication whose outcome row is skipped during stop contributes to the next degraded-write carry.
          degradedCarry.record();
          return;
        }
        recordReloadOutcome(
          "policy_loaded",
          {
            loaded_rule_count: published.manifest.rules.length,
            derived_rule_ids: published.manifest.rules
              .filter((rule) => rule.derived === true)
              .map((rule) => rule.id),
            emitted_subscribers: published.emittedSubscribers,
            resolver_lifecycle_refresh: true,
          },
          "success",
          "castle-wall-resolver-lifecycle",
        );
      } catch (err) {
        // A failed lifecycle publication restores both the local manifest and
        // its resolver fingerprint. The next low-rate tick therefore retries
        // the still-uninstalled transition; manual reload separately retains
        // its established local-install behavior after broadcast failure.
        // SAFETY: daemon stderr is the independent operator alarm channel.
        console.error(
          `[castle-wall] resolver lifecycle refresh failed; retaining last-known-good manifest: ${
            err instanceof Error ? err.message : String(err)
          }`,
        );
      }
    });
    resolverLifecycleRefresh = refresh;
    try {
      await refresh;
    } finally {
      if (resolverLifecycleRefresh === refresh) {
        resolverLifecycleRefresh = undefined;
      }
    }
  }

  async function reloadPolicy(
    request?: PolicyReloadRequest,
  ): Promise<PolicyReloadResponse> {
    const requestId = request?.request_id ?? randomBytes(16).toString("hex");
    const reloadStartedAt = Date.now();
    let failureStage: PolicyReloadStage = "publication_queue";
    let failureStageStartedAt = reloadStartedAt;
    const markStage = (stage: PolicyReloadStage): void => {
      failureStage = stage;
      failureStageStartedAt = Date.now();
    };
    // Preserve the last-known-good signature for the failure response BEFORE any
    // await, so a bounded refusal can be returned without touching (possibly
    // wedged) shared state.
    const lastKnownSignature = manifestState.signed.signature.signature_b64url;
    try {
      // Drill-found hang guard (Mini1 egress drill 2026-07-12): both the fresh
      // resolver read and compose/sign/broadcast stay bounded below the client
      // deadline. The shared serialized publication path keeps manual reload
      // and lifecycle refresh from publishing stale state over one another.
      const published = await readComposeAndPublishCurrentResolvers({
        ...(input.reloadComposeHook ? { beforeCompose: input.reloadComposeHook } : {}),
        onStage: markStage,
      });
      // Fire-and-forget: the response is returned WITHOUT awaiting the audit.
      recordReloadOutcome(
        "policy_loaded",
        {
          loaded_rule_count: published.manifest.rules.length,
          // Surface auto-derived rules (#380) so a derived grant is never
          // silently invisible in policy introspection.
          derived_rule_ids: published.manifest.rules
            .filter((rule) => rule.derived === true)
            .map((rule) => rule.id),
          emitted_subscribers: published.emittedSubscribers,
        },
        "success",
      );
      return {
        type: "policy_reload_response",
        request_id: requestId,
        ok: true,
        loaded_manifest_signature_b64url: published.manifest.signed.signature.signature_b64url,
        loaded_rule_count: published.manifest.rules.length,
      };
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      const failedAt = Date.now();
      const failureStageElapsedMs = Math.max(0, failedAt - failureStageStartedAt);
      const reloadElapsedMs = Math.max(0, failedAt - reloadStartedAt);
      // Fire-and-forget: a bounded refusal must reach the client even if the
      // audit log is the thing that is wedged.
      recordReloadOutcome(
        "policy_validation_failed",
        {
          error: message,
          failure_stage: failureStage,
          failure_stage_elapsed_ms: failureStageElapsedMs,
          reload_elapsed_ms: reloadElapsedMs,
        },
        "failure",
      );
      return {
        type: "policy_reload_response",
        request_id: requestId,
        ok: false,
        loaded_manifest_signature_b64url: lastKnownSignature,
        loaded_rule_count: manifestState.rules.length,
        error: message,
        failure_stage: failureStage,
        failure_stage_elapsed_ms: failureStageElapsedMs,
        reload_elapsed_ms: reloadElapsedMs,
      };
    }
  }

  const stopListener = listener;
  let stopPromise: Promise<void> | undefined;
  function stop(): Promise<void> {
    if (stopPromise) return stopPromise;
    let phase = "state_STOP_ADMISSION_CLOSED";
    let lapsed = false;
    let drainLapsed = false;
    let lapsePhase: string | undefined;
    let cutoffPhase: string | undefined;
    let hardPhase: string | undefined;
    daemonStopping = true;
    consumer.closeFlowAdmission();
    phase = "state_STOP_TIMERS";
    stopActiveConfigRefreshTimer(); stopLeaseHeartbeat(); stopResolverLifecycleTimer();
    stopAuditHeartbeat(); stopAgentEgressProbeTimer(); stopEmissionLivenessTimer();
    // With the tick stopped, retire liveness publication so a queued snapshot of this instance never lands after a successor's.
    livenessRecorder?.retire();
    if (pendingRequests.size > 0) consumer.noteIngressDrop("approval_shutdown", pendingRequests.size);
    pendingRequests.clear();
    // Cleanup initiation is guaranteed; an unsettled cleanup cannot be called complete.
    // A refresh still running finishes first, so it cannot recreate the file after removal.
    const cleanup = activeConfigRefreshInFlight.then(() =>
      removeActiveConfigIfCurrent(writtenActiveConfigPath, activeConfig, fortressCreateOwner),
    );
    void cleanup.catch(() => undefined);
    const began = performance.now();
    // One sixth scales the production final-record reserve to an injected budget; min keeps a longer injected budget from enlarging it and floor keeps the slice integral. Must match FLOW_STOP_FINAL_RECORD_RESERVE_MS in castle-wall/constants.ts.
    const finalRecordReserveMs = Math.min(FLOW_STOP_FINAL_RECORD_RESERVE_MS, Math.floor(stopDeadlineMs / 6));
    const drainCutoffMs = stopDeadlineMs - finalRecordReserveMs;
    let timer: ReturnType<typeof setTimeout>;
    let drainTimer: ReturnType<typeof setTimeout>;
    const fenceConsumer = () => {
      stopBudgetLapsed = true;
      consumer.lapseStopBudget();
    };
    const expired = new Promise<false>(resolve => {
      timer = setTimeout(() => {
        lapsed = true;
        hardPhase = phase;
        lapsePhase ??= phase;
        fenceConsumer();
        resolve(false);
      }, Math.max(0, stopDeadlineMs - (performance.now() - began)));
    });
    const drainExpired = new Promise<false>(resolve => {
      drainTimer = setTimeout(() => {
        cutoffPhase ??= phase;
        // Earlier stop phases may still be waiting; their admitted consumer work must also leave the final record its reserved time.
        fenceConsumer();
        resolve(false);
      }, Math.max(0, drainCutoffMs - (performance.now() - began)));
    });
    const step = async (state: string, work: () => Promise<unknown>): Promise<boolean> => {
      if (lapsed) return false;
      phase = state;
      // Must match withAuditWriteSettlement in operational/audit-log.ts: expiry never releases write reservations or charges.
      return Promise.race([Promise.resolve().then(work).then(() => !lapsed), expired]);
    };
    const drainStep = async (work: () => Promise<unknown>): Promise<void> => {
      if (lapsed || drainLapsed) return;
      const entryPhase = phase;
      const cutoffPassedOnEntry = performance.now() - began >= drainCutoffMs;
      phase = "state_STOP_DRAINS";
      const completed = performance.now() - began < drainCutoffMs && await Promise.race([
        Promise.resolve().then(work).then(() => true), drainExpired, expired,
      ]);
      if (!completed && !lapsed) {
        // Informational drains retain ownership while the final record keeps its reserved time.
        if (cutoffPassedOnEntry) cutoffPhase ??= entryPhase;
        drainLapsed = true;
        lapsePhase = phase;
        fenceConsumer();
      }
    };
    stopPromise = (async () => {
      try {
        if (!await step("state_STOP_RESOLVER_WAIT", async () => { await resolverLifecycleRefresh?.catch(() => undefined); })) return;
        if (!await step("state_STOP_HEARTBEAT_IDLE", waitForAuditHeartbeatIdle)) return;
        if (!await step("state_STOP_LEASE_STANDDOWN", () => stopListener.broadcastArmLease(buildArmLease({ armed: false, ttlSeconds: null, heartbeatIntervalSeconds })).catch(() => undefined))) return;
        // Renewals are already fenced. Finishing one in flight and removing this daemon's record while the listener still answers means that, while the file is present, no successor can pass its start check and publish before both land (missing-file bound: refreshActiveConfig). A removal error is held, not thrown here, so shutdown still closes the listener and writes the final record; state_STOP_CLEANUP reports it.
        if (!await step("state_STOP_DISCOVERY_CLEANUP", () => cleanup.catch(() => undefined))) return;
        if (!await step("state_STOP_LISTENER", () => stopListener.stop())) return;
        await drainStep(() => consumer.drainFlowAdmission());
        await drainStep(() => Promise.all([
          consumer.drainIngressDrops(() => !lapsed && !drainLapsed), consumer.drainCoalescedFlowSummaries(() => !lapsed && !drainLapsed), consumer.drainNonAgentFlowSummary(() => !lapsed && !drainLapsed),
        ]));
        if (lapsed) return;
        const degradedCountAtStop = degradedCarry.reserve();
        if (!await step("state_STOP_FINAL_RECORD", async () => {
          try {
            // Record the final marker so the silent-death reader recognizes this clean operator stop as an INTENTIONAL stand-down.
            await input.auditLog.append("l1", "filter_stopped", protectionClaimSubject, {
              socket_path: socketPath, source: auditSource, fortress_id: input.fortressId,
              ...(degradedCountAtStop > 0 ? { audit_write_degraded_count: degradedCountAtStop } : {}),
              [CASTLE_WALL_AUDIT_PROVENANCE_KEY]: CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
            }, "success");
          } catch (error) { degradedCarry.restore(degradedCountAtStop); throw error; }
        })) return;
        if (!await step("state_STOP_FINAL_RECORD", () => input.auditLog.flush())) return;
        // Already settled by state_STOP_DISCOVERY_CLEANUP; awaited again so completion is never claimed over an unsettled cleanup and a removal error is reported after shutdown finished.
        await step("state_STOP_CLEANUP", () => cleanup);
      } finally {
        clearTimeout(timer!);
        clearTimeout(drainTimer!);
        // stderr is the surface that does not depend on the failing sink; every stop exit reports pending evidence from one snapshot
        const evidence = consumer.getPendingEvidenceSnapshot();
        const { admission, ingress_loss_pending: loss, coalesced_pending: coalesced, non_agent: nonAgent } = evidence;
        if (lapsePhase || Object.values(loss.counts).some(count => count > 0) || coalesced.coalesced_evidence_pending > 0) {
          // SAFETY: the diagnostic contains bounded counters and a fixed stop-phase name, never flow payloads.
          // An already-started final record may settle late; final-phase hard expiry means unconfirmed completion.
          console.error(lapsePhase
            ? `[castle-wall] stop budget lapsed phase=${hardPhase ?? cutoffPhase ?? lapsePhase} lapse=${hardPhase ? "hard_expiry" : "drain_cutoff"} cutoff_state=${cutoffPhase ?? "none"} hard_state=${hardPhase ?? "none"} pending_loss=${JSON.stringify(loss)} pending_coalesced=${coalesced.coalesced_evidence_pending} coalesced_counters_lower_bound=${evidence.coalesced_counters_lower_bound} unadmitted=${admission.unadmitted} active=${admission.active} pending_non_agent=${JSON.stringify(nonAgent)}`
            : `[castle-wall] stop pending evidence phase=${lapsePhase ?? phase} pending_loss=${JSON.stringify(loss)} pending_coalesced=${coalesced.coalesced_evidence_pending} coalesced_counters_lower_bound=${evidence.coalesced_counters_lower_bound} unadmitted=${admission.unadmitted} active=${admission.active} pending_non_agent=${JSON.stringify(nonAgent)}`);
        } else if (evidence.non_agent_pending) {
          // SAFETY: non-agent evidence contains bounded aggregate counters, never flow payloads.
          console.error(`[castle-wall] non-agent flow summary not persisted at stop: ${JSON.stringify(nonAgent)}`);
        }
      }
    })();
    return stopPromise;
  }
  return { socketPath, reloadPolicy, stop };
}

function buildArmLease(input: {
  armed: boolean;
  ttlSeconds: number | null;
  heartbeatIntervalSeconds: number;
  revoked?: boolean;
}): ArmLeaseNotification {
  return {
    type: "arm_lease",
    armed: input.armed,
    ...(input.revoked === true ? { revoked: true } : {}),
    ttl_seconds: input.ttlSeconds,
    heartbeat_interval_seconds: input.heartbeatIntervalSeconds,
    updated_at: new Date().toISOString(),
  };
}

/**
 * Race `op` against a deadline. Resolves with `op`'s value when it settles
 * first; rejects with a specific-reason Error on timeout. The underlying `op`
 * is NOT cancelled (the helper-sign shim already self-terminates at its own
 * timeout, and a late-settling `op` is simply dropped): the point is that the
 * caller returns PROMPTLY with a specific reason rather than blocking until a
 * downstream client's own generic deadline fires. Fail-closed: a timeout is an
 * error, so a `reloadPolicy` that times out here returns `ok:false`, never a
 * silent partial success.
 */
/**
 * Pending degraded-audit-write counter with RESERVATION carry semantics
 * (#912 MED-1 follow-up, fix-round HIGH).
 *
 * `record()` counts one dropped (deadline-missed or persist-failed) audit
 * write. A carrier calls `reserve()` to take ownership of the units it will
 * stamp into a chain entry, BEFORE starting its append; on append failure it
 * calls `restore(units)` so the next carrier retries them. Because a reserve
 * synchronously zeroes the pending units, two overlapping carries can never
 * both snapshot and then both subtract the same units (the double-subtract
 * bug: two concurrent heartbeat carries of the same 1-unit snapshot drove the
 * counter to -1, and a LATER real drop incremented -1 to 0, so its marker
 * never emitted and the loss became chain-invisible again).
 *
 * The count is clamped at >= 0: with reservation semantics a negative value
 * is unreachable, so reaching one means the carry protocol was violated and
 * is reported loudly instead of silently corrupting later markers.
 *
 * Exported for direct unit-testing of the reservation and clamp invariants;
 * production code uses the single instance inside
 * {@link startMacOSCastleWallDaemon}.
 */
export interface AuditWriteDegradedCarry {
  /** Count one dropped audit write. */
  record(): void;
  /** Take ownership of all pending units (may be 0). Call BEFORE the append. */
  reserve(): number;
  /** Return reserved units after a FAILED carry so the next carrier retries them. */
  restore(units: number): void;
}

export function createAuditWriteDegradedCarry(): AuditWriteDegradedCarry {
  let pending = 0;
  const clamp = (): void => {
    if (pending >= 0) return;
    // SAFETY: an impossible negative counter is an invariant violation in the
    // carry protocol; report it loudly on daemon stderr rather than letting it
    // silently swallow the next real drop's marker.
    console.error(
      `[castle-wall] degraded-audit-write counter went negative (${pending}); clamping to 0 (carry-protocol invariant violation)`,
    );
    pending = 0;
  };
  return {
    record() {
      pending += 1;
    },
    reserve() {
      const units = pending;
      pending -= units;
      clamp();
      return units;
    },
    restore(units) {
      pending += units;
      clamp();
    },
  };
}

function withReloadDeadline<T>(
  op: Promise<T>,
  deadlineMs: number,
  timeoutReason: string,
): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      reject(new Error(timeoutReason));
    }, deadlineMs);
    timer.unref?.();
    op.then(
      (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        resolve(value);
      },
      (err: unknown) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(err instanceof Error ? err : new Error(String(err)));
      },
    );
  });
}

const AGENT_ORIGIN_FILENAME = "agent-origin.json";
const OPERATOR_BASELINE_FILENAME = "operator-baseline.json";

/**
 * Resolve the exclusive-egress gate policy (Unified Protect Slice 1): prefer
 * the explicit input, fall back to `policy/egress/exclusive-egress-gate.json`
 * in the fortress. BOTH branches run through
 * `validateExclusiveEgressGatePolicy`; a malformed candidate resolves to
 * `undefined` (fail closed: the manifest carries no gate allow rule, so no
 * derived grant is ever signed from bad bytes).
 */
async function resolveExclusiveEgressGate(
  fortressPath: string,
  explicitInput: unknown,
): Promise<ExclusiveEgressGatePolicy | undefined> {
  if (explicitInput !== undefined) {
    const validated = validateExclusiveEgressGatePolicy(explicitInput);
    if (validated === null) {
      // SAFETY: daemon startup diagnostics are operator-facing stderr output.
      console.warn(
        "[castle-wall] warning: explicit exclusive-egress gate policy is structurally invalid; ignoring (no gate rule derived)",
      );
      return undefined;
    }
    return validated;
  }
  const filePath = join(fortressPath, "policy", "egress", EXCLUSIVE_EGRESS_GATE_FILENAME);
  try {
    const raw = await readFileCustody(filePath, {
      encoding: "utf8",
      verifyPathIdentity: true,
    });
    const parsed = JSON.parse(raw) as unknown;
    const validated = validateExclusiveEgressGatePolicy(parsed);
    if (validated === null) {
      // SAFETY: daemon startup diagnostics are operator-facing stderr output.
      console.warn(
        `[castle-wall] warning: ${EXCLUSIVE_EGRESS_GATE_FILENAME} is structurally invalid; ignoring (no gate rule derived)`,
      );
      return undefined;
    }
    return validated;
  } catch (err) {
    const code = err instanceof Error && "code" in err
      ? (err as NodeJS.ErrnoException).code
      : undefined;
    if (code === "ENOENT") return undefined;
    throw err;
  }
}

/**
 * Resolve the agent-origin descriptor from config: prefer the explicit input,
 * fall back to `policy/egress/agent-origin.json` in the fortress. Returns
 * `undefined` when no descriptor is available (manifest omits the field =>
 * sysext classifies everything `.agent`).
 */
async function resolveAgentOrigin(
  fortressPath: string,
  explicitInput: unknown,
): Promise<unknown> {
  if (explicitInput !== undefined) {
    return explicitInput;
  }
  const filePath = join(fortressPath, "policy", "egress", AGENT_ORIGIN_FILENAME);
  try {
    const raw = await readFileCustody(filePath, {
      encoding: "utf8",
      verifyPathIdentity: true,
    });
    const parsed = JSON.parse(raw) as unknown;
    const validated = validateAgentOrigin(parsed);
    if (validated === null) {
      // SAFETY: daemon startup diagnostics are operator-facing stderr output.
      console.warn(
        `[castle-wall] warning: ${AGENT_ORIGIN_FILENAME} is structurally invalid; ignoring (classify-all-agent fallback)`,
      );
      return undefined;
    }
    return validated;
  } catch (err) {
    const code = err instanceof Error && "code" in err
      ? (err as NodeJS.ErrnoException).code
      : undefined;
    if (code === "ENOENT") return undefined;
    throw err;
  }
}

async function resolveOperatorBaseline(
  fortressPath: string,
  explicitInput: unknown,
): Promise<unknown> {
  if (explicitInput !== undefined) {
    return explicitInput;
  }
  const filePath = join(fortressPath, "policy", "egress", OPERATOR_BASELINE_FILENAME);
  try {
    const raw = await readFileCustody(filePath, {
      encoding: "utf8",
      mode: { rejectGroupOrOther: true },
      verifyPathIdentity: true,
    });
    const parsed = JSON.parse(raw) as unknown;
    const validated = validateOperatorBaseline(parsed);
    if (validated === null) {
      // SAFETY: daemon startup diagnostics are operator-facing stderr output.
      console.warn(
        `[castle-wall] warning: ${OPERATOR_BASELINE_FILENAME} is structurally invalid; ignoring`,
      );
      return undefined;
    }
    return validated;
  } catch (err) {
    const code = err instanceof Error && "code" in err
      ? (err as NodeJS.ErrnoException).code
      : undefined;
    if (code === "ENOENT") return undefined;
    if (isCustodyFsError(err) && err.code === "mode_rejected") {
      // SAFETY: daemon startup diagnostics are operator-facing stderr output.
      console.warn(
        `[castle-wall] warning: ${OPERATOR_BASELINE_FILENAME} must be mode 0600/0700-equivalent for non-owner bits; ignoring`,
      );
      return undefined;
    }
    throw err;
  }
}

/**
 * Build the daemon's signing handle. B2 default = helper path: the public key is
 * fetched from the root helper over the shim and signing is delegated to it, so
 * NO private key is read or decrypted in this process (P1, P3 — no passphrase
 * needed to sign). The local path (dev/test, explicit opt-in) preserves the old
 * decrypt-in-process behavior.
 */
async function loadSigningKey(input: MacOSCastleWallDaemonInput): Promise<DaemonSigner> {
  const localSign =
    input.localSign === true ||
    (input.localSign === undefined &&
      process.env.SANCTUARY_CASTLE_LOCAL_SIGN === "1");

  if (localSign) {
    return loadLocalSigningKey(input.fortressPath, input.masterKey);
  }

  const clientBinaryPath =
    input.signerClientPath ?? process.env.SANCTUARY_CASTLE_SIGNER_CLIENT;
  if (!clientBinaryPath && !input.signerClientInvoke) {
    // Fail-closed: helper signing is the default and we have no way to reach the
    // helper. Refuse rather than silently degrading to a local key.
    throw new Error(
      "Castle Wall helper signing is unavailable: set SANCTUARY_CASTLE_SIGNER_CLIENT to the signer-client shim path (or SANCTUARY_CASTLE_LOCAL_SIGN=1 for the dev local-sign path).",
    );
  }
  const client = new HelperSignerClient({
    clientBinaryPath: clientBinaryPath ?? "castle-wall-signer-client",
    ...(input.signerClientInvoke ? { invoke: input.signerClientInvoke } : {}),
  });
  const publicKey = await client.getPublicKey();
  if (publicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new Error(`Helper public key must be 32 bytes (found ${publicKey.length}).`);
  }
  return {
    mode: "helper",
    signingKeyId: castleWallSigningKeyId(publicKey),
    publicKey,
    signManifest: (bytes) => client.signManifest(bytes),
    signNonce: (nonce) => client.signNonce(nonce),
  };
}

/** Dev/test local-sign path: decrypt the on-disk private key with the master key. */
async function loadLocalSigningKey(
  fortressPath: string,
  masterKey: Uint8Array,
): Promise<DaemonSigner> {
  const publicKey = await readFileCustody(join(fortressPath, CASTLE_PINNED_PUBKEY), {
    verifyPathIdentity: true,
  });
  if (publicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new Error(`Pinned public key must be 32 bytes (found ${publicKey.length}).`);
  }
  let encryptedPrivateKey = JSON.parse(
    await readFileCustody(join(fortressPath, CASTLE_PINNED_PRIVKEY), {
      encoding: "utf8",
      verifyPathIdentity: true,
    }),
  ) as EncryptedPayload;
  const privateKey = decrypt(encryptedPrivateKey, masterKey);
  try {
    if (privateKey.length === ED25519_LEGACY_SEED_AND_PUBKEY_BYTES) {
      encryptedPrivateKey = encrypt(privateKey.slice(0, ED25519_PRIVATE_KEY_BYTES), masterKey);
    } else if (privateKey.length !== ED25519_PRIVATE_KEY_BYTES) {
      throw new Error(`Pinned private key must decrypt to 32 bytes (found ${privateKey.length}).`);
    }
  } finally {
    privateKey.fill(0);
  }
  const signer = localManifestSigner({
    signingKeyId: castleWallSigningKeyId(publicKey),
    encryptedPrivateKey,
    encryptionKey: masterKey,
  });
  return {
    mode: "local",
    signingKeyId: signer.signingKeyId,
    publicKey: new Uint8Array(publicKey),
    signManifest: async (bytes) => signer.sign(bytes),
    signNonce: async (nonce) => signer.sign(nonce),
  };
}

/**
 * Write the global trust-anchor pin. Under A2 the helper owns the pin file
 * (root:wheel 0644) and writes it during re-pin — so in helper mode the daemon
 * must NOT write it (it lacks root and would only EACCES). It is explicit, not a
 * silent warn. In the local dev/test path the daemon still best-effort writes it
 * so a developer box without the helper still has a readable pin.
 *
 * Fail-open fix (2026-07-07): the local-sign path previously rename-over-wrote
 * the pin unconditionally, so a root local-sign daemon would silently CLOBBER
 * an existing DIFFERING signer-owned pin (the same fail-open the provision-pin
 * path had, on a different path). It now routes through the shared
 * `writeGlobalPinIfUnestablished` chokepoint (read-and-compare before any
 * write), so an existing, differing pin is left intact at ANY euid. Only re-pin
 * (`helper-signer.ts installPin()`, NOT routed here) migrates an established
 * pin. `globalPinPath` mirrors the existing helper-mode cross-check seam so the
 * guard is testable without the real `/Library` path.
 *
 * NON-PRODUCTION (invariant, stated at the enforcement site): the write below
 * is reachable ONLY on the dev/test local-sign path (`signer.mode !== "helper"`,
 * i.e. SANCTUARY_CASTLE_LOCAL_SIGN=1 or an explicit `localSign: true`). Since
 * 2026-09-09 it is the ONLY caller of `writeGlobalPinIfUnestablished` anywhere
 * in the tree: `provision-pin` no longer publishes the machine-wide anchor, so
 * the sole production writer is the helper's `installPin()` behind the confirmed
 * `castle-wall re-pin` verb. Failure mode if this is ever reached in
 * production: a fortress-local key lands at the machine-wide path, the
 * signer-helper comparison reads BROKEN, and the boot daemon crash-loops
 * because it cannot sign a manifest the extension will accept.
 */
export async function writeSystemPinnedPublicKey(
  signer: DaemonSigner,
  globalPinPath: string = CASTLE_GLOBAL_PINNED_PUBKEY_PATH,
  operator?: OperatorIdentity,
): Promise<void> {
  if (signer.mode === "helper") {
    // SAFETY: daemon startup diagnostics are operator-facing stderr output.
    console.error(
      "[castle-wall] pin is owned by the root signer helper (A2); daemon does not write it.",
    );
    return;
  }
  try {
    await writeGlobalPinIfUnestablished(signer.publicKey, {
      path: globalPinPath,
      onRefuse: () =>
        // SAFETY: daemon startup diagnostics are operator-facing stderr output.
        console.warn(
          `[castle-wall] global pin ${globalPinPath} already exists with a different key owned by the root signer helper (A2); the local-sign daemon does not overwrite it. Run 'sanctuary castle-wall re-pin' to migrate the trust anchor to the signer helper.`,
        ),
      freshWrite: async (path, key) => {
        const systemPath = path === CASTLE_GLOBAL_PINNED_PUBKEY_PATH;
        if (systemPath) await mkdir(dirname(path), { recursive: true, mode: 0o755 });
        else await operatorChange({ op: "mkdir", path: dirname(path), base: dirname(path), mode: 0o755 }, operator ?? filesystemOperator(path));
        await writeFileCustody(path, key, {
          ...(systemPath ? { systemOwned: true as const } : { owner: operator ?? filesystemOperator(path), ownerBase: dirname(path), fortressBase: dirname(path) }),
          mode: 0o644,
          createParent: false,
        });
      },
    });
  } catch (error) {
    // SAFETY: daemon startup diagnostics are operator-facing stderr output.
    console.warn(
      `[castle-wall] warning: unable to write shared pinned public key at ${globalPinPath}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}

async function loadMacOSAuditProducerPublicKey(
  path: string,
): Promise<{ bytes: Uint8Array; keyB64url: string } | null> {
  let bytes: Uint8Array;
  try {
    bytes = new Uint8Array(
      await readFileCustody(path, { verifyPathIdentity: true }),
    );
  } catch (error) {
    const code =
      error && typeof error === "object" && "code" in error
        ? (error as NodeJS.ErrnoException).code
        : undefined;
    if (code === "ENOENT") {
      return null;
    }
    throw new Error(
      `Castle Wall macOS audit-producer key at ${path} is unreadable: ${
        error instanceof Error ? error.message : String(error)
      }`,
      { cause: error },
    );
  }
  if (bytes.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new Error(
      `Castle Wall macOS audit-producer key at ${path} is ${bytes.length} bytes (expected 32).`,
    );
  }
  return { bytes, keyB64url: toBase64url(bytes) };
}

async function publishFortressAuditProducerPublicKey(
  fortressPath: string,
  publicKey: Uint8Array,
  owner?: { uid: number; gid: number },
): Promise<void> {
  await writeFileCustody(resolveProducerPubKeyPath(fortressPath), publicKey, {
    fortressBase: fortressPath,
    mode: 0o644,
    createParent: true,
    // The fortress is the containment base for this owner-write.
    ...(owner !== undefined ? { owner, ownerBase: fortressPath } : {}),
  });
}

/**
 * F-A2-1 #4 defense-in-depth: in helper mode the ROOT-OWNED global pin on disk
 * MUST equal the live helper key. The daemon already verifies every manifest
 * against the helper's live `getPublicKey()`; this adds an independent
 * cross-check against the persisted trust anchor so a coordinated key+pin swap
 * — one that might fool either check alone — is still caught (fail closed).
 *
 * Only a root-owned pin is authoritative: a non-root-owned pin is ignored here
 * (the sysext's own owner-gate rejects it, F-A2-2), so this never false-positives
 * on a dev box where the global pin is operator-owned. A missing or unreadable
 * pin is also skipped — it is purely additive defense over the live-key check.
 */
/**
 * Pure trust decision for the F-A2-1 #4 cross-check. Extracted so the policy is
 * unit-testable without a root-owned file on disk:
 *   - no pin on disk            -> "skip"  (additive over the live-key check)
 *   - pin not root-owned        -> "skip"  (untrusted; the sysext gate rejects it)
 *   - root-owned, bytes equal   -> "match"
 *   - root-owned, bytes differ  -> "mismatch" (coordinated swap / stale pin)
 */
export function evaluateGlobalPinTrust(
  pin: { uid: number; bytes: Uint8Array } | null,
  liveKey: Uint8Array,
): "skip" | "match" | "mismatch" {
  if (!pin) return "skip";
  if (pin.uid !== 0) return "skip";
  const onDisk = Buffer.from(pin.bytes);
  const live = Buffer.from(liveKey);
  return onDisk.length === live.length && Buffer.compare(onDisk, live) === 0
    ? "match"
    : "mismatch";
}

async function assertGlobalPinMatchesLiveKey(
  livePublicKey: Uint8Array,
  pinPath: string,
): Promise<void> {
  let pin: { uid: number; bytes: Uint8Array } | null;
  try {
    const { data, stats } = await readFileCustodyWithStats(pinPath, {
      verifyPathIdentity: true,
    });
    pin = { uid: stats.uid, bytes: data };
  } catch {
    // absent / unreadable — additive check, skip
    return;
  }
  if (evaluateGlobalPinTrust(pin, livePublicKey) === "mismatch") {
    throw new Error(
      "Castle Wall trust-anchor mismatch: the root-owned global pin does not match the live signer helper key. Refusing to start; run 'sanctuary castle-wall re-pin' to re-establish the trust anchor.",
    );
  }
}

/**
 * THE manifest composer: read every rule file from the fortress's
 * `policy/egress/rules/` directory (the one true rule source -- promotion,
 * provisioning, and operator-authored rules all publish there), compose the
 * effective ruleset (habeas lanes, derived DNS, gate rule, and the
 * exclusive-routing assertion when the routing marker is present), and sign
 * the result. This is the daemon's ONLY manifest production path, for both
 * the initial load and every reload.
 *
 * Exported (2026-07-27) so the observe/promote enforcement-reach end-to-end
 * test can assert against the REAL composer the daemon runs, not a
 * test-local reimplementation of its read half -- the original defect
 * shipped precisely because the only round-trip test paired the promote
 * writer with the promote module's own reader while no enforcement path read
 * that location. Production callers remain inside this module.
 */
export async function loadManifestState(input: {
  fortressPath: string;
  fortressId: string;
  signer: DaemonSigner;
  agentOrigin?: unknown;
  operatorBaseline?: unknown;
  exclusiveEgressGate?: ExclusiveEgressGatePolicy | undefined;
  globalPinnedPublicKeyPath?: string;
  /**
   * Internal/test seam for one already-observed live resolver read. Production
   * callers omit it and therefore collect fresh `scutil --dns` state here.
   * A lifecycle refresh passes its just-read snapshot so comparison and signing
   * are about the same resolver set, never two racing host reads.
   */
  systemResolverProvider?: () => Promise<readonly unknown[]>;
  /** Optional bounded phase observer used only by manual reload diagnostics. */
  onReloadStage?: (stage: PolicyReloadStage) => void;
}): Promise<ManifestState> {
  // Defense-in-depth: cross-check the persisted root-owned pin against the live
  // helper key before trusting this signer to sign a manifest (F-A2-1 #4).
  if (input.signer.mode === "helper") {
    input.onReloadStage?.("pin_check");
    await assertGlobalPinMatchesLiveKey(
      input.signer.publicKey,
      input.globalPinnedPublicKeyPath ?? CASTLE_GLOBAL_PINNED_PUBKEY_PATH,
    );
  }
  const rulesDir = join(input.fortressPath, "policy", "egress", "rules");
  const rules: AllowlistRule[] = [];
  let filenames: string[] = [];
  try {
    input.onReloadStage?.("rule_enumeration");
    filenames = (await readdir(rulesDir)).filter((name) => name.endsWith(".json"));
  } catch (err) {
    const code = err instanceof Error && "code" in err
      ? (err as NodeJS.ErrnoException).code
      : undefined;
    if (code !== "ENOENT") throw err;
  }
  filenames.sort();
  // Keep one phase clock for the complete rule-file read phase; resetting it
  // per file would make a slow later read look like a fast phase completion.
  if (filenames.length > 0) input.onReloadStage?.("rule_read");
  for (const filename of filenames) {
    const raw = await readFileCustody(join(rulesDir, filename), {
      verifyPathIdentity: true,
    });
    const parsed = JSON.parse(bytesToString(raw)) as AllowlistRule;
    const issues = validateRule(parsed);
    if (issues.length > 0) {
      throw new Error(`rule ${filename} invalid: ${issues.join("; ")}`);
    }
    // Round-4 C2: the observe promote publishes the genuine derived habeas
    // lane INTO its signed manifest (the Linux daemon's composed-manifest
    // gate requires exactly one), which necessarily places the lane's rule
    // FILE in this directory (a manifest entry must resolve at
    // rules/<file> for the Rust loader). This composer derives its OWN
    // lanes and treats everything here as operator input, so a byte-GENUINE
    // lane file (the shipped exact-shape recognizer, never id-trust or the
    // `derived` flag) is skipped as the known cross-platform artifact --
    // semantically a dedup, never a widening: the injected lane is
    // identical. A file that merely CLAIMS a habeas id still flows through
    // and is rejected by the reserved-namespace firewall
    // (`findHabeasConflicts`), fail-closed, unchanged.
    if (parsed.id.startsWith(HABEAS_RULE_ID_PREFIX) && isGenuineDerivedHabeasRule(parsed)) {
      continue;
    }
    rules.push(parsed);
  }
  // Compose the effective ruleset: HABEAS PORT reserved distress rules are
  // ALWAYS injected (a conflicting operator ruleset throws — fail closed,
  // never a wall that can silence distress), then the scoped DNS allow
  // (#380) is derived when hostname allow-rules exist. The rule scopes to
  // the host's ACTIVE resolver set ONLY (collectSystemResolvers: on macOS a
  // fresh scutil --dns read, EMPTY on failure -- fail closed, never a grant
  // signed from this long-lived process's stale dns.getServers() snapshot;
  // the 2026-07-12 drill bug); absent when no hostname rules exist.
  input.onReloadStage?.("distress_read");
  const distressConfig = await readDistressConfig(input.fortressPath);
  input.onReloadStage?.("resolver_snapshot");
  const resolvers = await (input.systemResolverProvider ?? collectSystemResolvers)();
  // Unified Protect Slice 5 S5-6: the exclusive-routing MODE MARKER decides
  // which composition this manifest gets. Marker ABSENT = coarse (today's
  // path, byte-unchanged). Marker PRESENT = the S5-4 exclusive composition:
  // provisioned endpoint rules must be gate-scoped and the compose-time
  // assertion refuses ANY agent-reachable direct off-box allow -- a violation
  // THROWS here, so NO manifest is produced (fail-closed: no manifest, no
  // arm; never a silently-widened one). A present-but-malformed marker also
  // throws (loadExclusiveRoutingMarker's contract) rather than guessing a
  // mode. This makes the daemon -- the only real manifest producer -- the
  // chokepoint for the BLOCKER-1 routing property on every load AND reload.
  input.onReloadStage?.("routing_marker_read");
  const routingMarker = await loadExclusiveRoutingMarker(input.fortressPath);
  input.onReloadStage?.("rule_composition");
  let effectiveRules: AllowlistRule[];
  if (routingMarker !== null) {
    const composition = await composeExclusiveRoutingRules({
      base: {
        operatorRules: rules,
        resolvers,
        distressWebhook: distressConfig.webhook_target,
        exclusiveEgressGate: input.exclusiveEgressGate,
        createdAt: new Date().toISOString(),
      },
      routing: {
        mode: "exclusive",
        principals: {
          agent_uid: routingMarker.agent_uid,
          gate_uid: routingMarker.gate_uid,
          agent: {
            agent_id: routingMarker.agent_id,
            agent_template: routingMarker.agent_template,
          },
        },
      },
    });
    effectiveRules = composition.rules;
  } else {
    effectiveRules = composeEffectiveRules({
      operatorRules: rules,
      resolvers,
      distressWebhook: distressConfig.webhook_target,
      exclusiveEgressGate: input.exclusiveEgressGate,
      createdAt: new Date().toISOString(),
    });
  }
  input.onReloadStage?.("manifest_sign");
  const { signed } = await buildSignedManifest({
    fortressId: input.fortressId,
    issuedAt: new Date().toISOString(),
    rules: effectiveRules,
    signer: {
      signingKeyId: input.signer.signingKeyId,
      sign: (bytes) => input.signer.signManifest(bytes),
    },
    agentOrigin: input.agentOrigin,
    operatorBaseline: input.operatorBaseline,
  });
  input.onReloadStage?.("manifest_verify");
  const verifyResult = verifyManifestSignature(signed, input.signer.publicKey);
  if (!verifyResult.ok) {
    throw new Error(`manifest signature verification failed: ${verifyResult.error}`);
  }
  return { signed, rules: effectiveRules };
}

async function assertSocketNotOwnedByLiveProcess(socketPath: string, operator?: OperatorIdentity): Promise<void> {
  // A socket FILE existing is not proof of a live daemon. A non-graceful exit
  // (crash, `kill -9`, or a reboot — the SIGTERM cleanup that unlinks the
  // socket never runs) leaves a stale `castle.sock` behind, which would
  // otherwise wedge every subsequent start (notably the launchd auto-start
  // after a reboot). Decide on LIVENESS, not file-existence: a genuine daemon
  // accepts a connection; a stale socket refuses it. If no live process
  // answers, unlink the stale socket so the listener can rebind cleanly. The
  // companion active-config guard (`assertActiveConfigNotOwnedByLiveProcess`)
  // is already PID-liveness-aware; this brings the socket check in line.
  try {
    await stat(socketPath);
  } catch (err) {
    const code = err instanceof Error && "code" in err
      ? (err as NodeJS.ErrnoException).code
      : undefined;
    if (code === "ENOENT") return;
    throw err;
  }

  if (await socketHasLiveListener(socketPath)) {
    throw new Error(
      formatCastleWallAlreadyRunningMessage(undefined, await describeSocketHolder(socketPath)),
    );
  }

  await operatorChange({ op: "unlink", path: socketPath, base: dirname(socketPath), listenerProbeConfirmedStale: true, missingOk: true }, operator ?? filesystemOperator(socketPath)).catch((err: unknown) => {
    const code = err instanceof Error && "code" in err
      ? (err as NodeJS.ErrnoException).code
      : undefined;
    if (code !== "ENOENT") throw err;
  });
}

async function describeSocketHolder(socketPath: string): Promise<string | undefined> {
  const lsofPath = process.platform === "darwin" ? "/usr/sbin/lsof" : "lsof";
  try {
    const { stdout } = await execFileAsync(lsofPath, ["-nP", "-F", "pc", "--", socketPath], {
      timeout: 1000,
    });
    const holders: string[] = [];
    let pid: string | undefined;
    let command: string | undefined;
    const flush = (): void => {
      if (pid === undefined && command === undefined) return;
      holders.push(`${command ?? "process"}${pid !== undefined ? ` pid ${pid}` : ""}`);
      pid = undefined;
      command = undefined;
    };
    for (const line of stdout.split(/\r?\n/)) {
      if (line.startsWith("p")) {
        flush();
        pid = line.slice(1);
      } else if (line.startsWith("c")) {
        command = line.slice(1);
      }
    }
    flush();
    return holders.length > 0 ? holders.join(", ") : undefined;
  } catch {
    return "live listener accepted a connection, but lsof could not identify its pid/process";
  }
}

/**
 * Resolve true iff a live process is currently accepting connections on the
 * unix socket at `socketPath`. A successful connect proves a live listener; a
 * connection error (ECONNREFUSED on a stale socket, ENOTSOCK on a leftover
 * plain file, ENOENT on a vanished path) proves there is not one. The probe
 * is bounded by a short timeout so a wedged peer cannot hang startup.
 */
function socketHasLiveListener(socketPath: string): Promise<boolean> {
  return new Promise((resolve) => {
    let settled = false;
    const socket = createConnection({ path: socketPath });
    const finish = (alive: boolean): void => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(alive);
    };
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
    socket.setTimeout(1000, () => finish(false));
  });
}

async function assertActiveConfigNotOwnedByLiveProcess(
  configPath: string,
  legacyConfigPath?: string,
): Promise<void> {
  const config = await readActiveConfig(configPath, legacyConfigPath);
  if (!config) return;
  // Liveness must be AUTHORITATIVE, not pid-only. A bare pid is unreliable across
  // a reboot: low pids are frequently REUSED by unrelated processes early in boot,
  // so `isPidAlive` alone yields a FALSE collision that refuses the freshly-booted
  // daemon (2026-06-14 A1 rep-2: the recorded pid 541 was reassigned to a
  // DriverKit dext while NO daemon was actually running, so the safe-mode daemon
  // refused to start). Require BOTH the pid alive AND a live listener answering the
  // recorded socket — the same authoritative liveness signal
  // `assertSocketNotOwnedByLiveProcess` uses. With no live listener the config is
  // stale: ignore it and let this daemon take over (the socket guard below then
  // unlinks the stale socket). This also stops the item-4 handoff message from
  // firing on a stale-config false positive — it now fires only on a genuinely
  // live peer.
  if (isPidAlive(config.pid) && (await socketHasLiveListener(config.socket_path))) {
    // #450 item 4: distinguish "a root safe-mode boot daemon is holding this
    // fortress" (the login-handoff case) from a generic full-vs-full collision,
    // so the operator gets actionable stand-down guidance instead of the
    // misleading "Multi-wrap is Phase 3" message. Either way we REFUSE (never
    // orphan the live daemon) — the box stays protected meanwhile.
    if (config.mode === "safe") {
      throw new Error(safeModeHandoffMessage(config.pid));
    }
    throw new Error(formatCastleWallAlreadyRunningMessage(config.pid));
  }
}

/**
 * Write the active-config discovery file, returning the path actually written.
 *
 * A2/B2: under helper-as-signer the custody directory is root-owned, so the
 * operator-UID daemon CANNOT write its discovery file there (and must never
 * CREATE that directory operator-owned — F-A2-1). When the protected path is
 * unwritable (root-owned: EACCES/EPERM) or its directory does not exist yet
 * (ENOENT — only the helper creates it), fall back to the operator-writable
 * legacy discovery path. This is socket DISCOVERY only: the IPC handshake binds
 * the pinned key, and the sysext's fingerprint gate ignores any non-root-owned
 * active-config (F-A2-4), so a discovery file is not a trust gate.
 */
export async function writeActiveConfig(
  configPath: string,
  config: ActiveCastleWallConfig,
  fallbackPath?: string,
  operator?: OperatorIdentity,
): Promise<string> {
  // Never create the root-owned custody directory operator-owned (F-A2-1): only
  // the helper owns it. For test/dev paths outside that directory, create it.
  const createDir = dirname(configPath) !== CASTLE_GLOBAL_PINNED_PUBKEY_DIR;
  try {
    return await writeActiveConfigAt(configPath, config, createDir, operator);
  } catch (error) {
    const code =
      error instanceof Error && "code" in error
        ? (error as NodeJS.ErrnoException).code
        : undefined;
    if (
      fallbackPath &&
      (code === "EACCES" || code === "EPERM" || code === "EROFS" || code === "ENOENT")
    ) {
      // SAFETY: daemon startup diagnostics are operator-facing stderr output.
      console.error(
        `[castle-wall] custody dir is root-owned (A2); writing discovery active-config to ${fallbackPath} (${code}). Socket discovery only — the handshake binds the pinned key.`,
      );
      return await writeActiveConfigAt(fallbackPath, config, true, operator);
    }
    throw error;
  }
}

async function writeActiveConfigAt(configPath: string, config: ActiveCastleWallConfig, createDir: boolean, operator?: OperatorIdentity): Promise<string> {
  configPath = await canonicalizeDarwinSystemTmpConfigPath(configPath);
  if (createDir) await operatorChange({ op: "mkdir", path: dirname(configPath), base: dirname(configPath), mode: 0o755 }, operator ?? filesystemOperator(configPath));
  await writeFileCustody(configPath, `${JSON.stringify(config)}\n`, {
    ...(dirname(configPath) === CASTLE_GLOBAL_PINNED_PUBKEY_DIR
      ? { systemOwned: true as const }
      : { owner: operator ?? filesystemOperator(configPath), ownerBase: dirname(configPath), fortressBase: dirname(configPath) }),
    mode: 0o644,
    createParent: false,
  });
  return configPath;
}

/**
 * Rewrite a running daemon's discovery file when it is missing, malformed, or
 * still names this daemon (same pid, socket, fortress and start time); leave it
 * alone when it names another daemon. A filesystem or custody read error (for
 * example EACCES, or a symlink at the path) throws and writes nothing.
 * `fenced` is re-read immediately before the write, so a renewal that was
 * waiting when shutdown began writes nothing. Returns what it did. Like the
 * startup write, this is socket discovery only (see `writeActiveConfig`).
 *
 * Bound: one daemon per machine is the supported state, and the start check
 * that enforces it reads this file. While the file names this live daemon and
 * its listener answers, a second daemon's start check refuses. Shutdown fences
 * renewals first, then finishes any renewal in flight and removes this
 * daemon's record before it closes the listener. While the file is missing
 * (the tmp cleaner removed it), a second daemon can start, and one that
 * publishes inside this renewal's read-to-write gap is overwritten; its own
 * renewals then leave this daemon's record alone. Two daemons are running in
 * that case either way. Closing it needs an exclusion lock shared by startup
 * and renewal, recorded as a follow-up.
 */
export async function refreshActiveConfig(
  configPath: string,
  config: ActiveCastleWallConfig,
  fenced: () => boolean = () => false,
  operator?: OperatorIdentity,
): Promise<"rewritten" | "left_foreign_record" | "fenced"> {
  if (fenced()) return "fenced";
  const current = await readActiveConfig(configPath);
  if (
    current &&
    (current.pid !== config.pid ||
      current.socket_path !== config.socket_path ||
      current.fortress_id !== config.fortress_id ||
      current.started_at !== config.started_at)
  ) {
    return "left_foreign_record";
  }
  // Checked again after the read: shutdown may have begun while it was pending.
  if (fenced()) return "fenced";
  const createDir = dirname(configPath) !== CASTLE_GLOBAL_PINNED_PUBKEY_DIR;
  return publishActiveConfigHeartbeat(configPath, config, fenced, createDir, operator);
}

async function removeActiveConfigIfCurrent(configPath: string, own: ActiveCastleWallConfig, operator?: OperatorIdentity): Promise<void> {
  configPath = await canonicalizeDarwinSystemTmpConfigPath(configPath);
  const config = await readActiveConfig(configPath);
  // Same identity as refreshActiveConfig, start time included, so a successor's record is never deleted by late cleanup.
  if (config && config.pid === own.pid && config.socket_path === own.socket_path && config.fortress_id === own.fortress_id && config.started_at === own.started_at) {
    await (dirname(configPath) === CASTLE_GLOBAL_PINNED_PUBKEY_DIR
      ? unlink(configPath)
      : operatorChange({ op: "unlink", path: configPath, base: dirname(configPath), missingOk: true }, operator ?? filesystemOperator(configPath))).catch((err: unknown) => {
      const code = err instanceof Error && "code" in err ? (err as NodeJS.ErrnoException).code : undefined;
      if (code !== "ENOENT") throw err;
    });
  }
}

async function readActiveConfig(
  configPath: string,
  legacyConfigPath?: string,
): Promise<ActiveCastleWallConfig | null> {
  let raw: string;
  try {
    raw = await readFileCustody(configPath, {
      encoding: "utf8",
      verifyPathIdentity: true,
    });
  } catch (err) {
    const code = err instanceof Error && "code" in err
      ? (err as NodeJS.ErrnoException).code
      : undefined;
    if (code === "ENOENT") {
      // Migration: a daemon from before the active-config relocation may still
      // have its discovery file under the legacy /tmp path. Read it so a
      // half-migrated box still resolves liveness; writes only ever go to the
      // protected path.
      if (legacyConfigPath) return readActiveConfig(legacyConfigPath);
      return null;
    }
    throw err;
  }

  try {
    const parsed = JSON.parse(raw) as Partial<ActiveCastleWallConfig>;
    if (
      typeof parsed.socket_path !== "string" ||
      typeof parsed.fortress_id !== "string" ||
      typeof parsed.pid !== "number" ||
      !Number.isInteger(parsed.pid) ||
      typeof parsed.started_at !== "string"
    ) {
      return null;
    }
    if (
      parsed.pinned_pubkey_sha256 !== undefined &&
      typeof parsed.pinned_pubkey_sha256 !== "string"
    ) {
      return null;
    }
    // `mode` is advisory (#450 item 4): tolerate its absence (older daemons) and
    // ignore any value other than the two known roles.
    const mode = parsed.mode === "safe" || parsed.mode === "full" ? parsed.mode : undefined;
    return {
      socket_path: parsed.socket_path,
      fortress_id: parsed.fortress_id,
      ...(typeof parsed.fortress_path === "string"
        ? { fortress_path: parsed.fortress_path }
        : {}),
      pid: parsed.pid,
      started_at: parsed.started_at,
      ...(parsed.pinned_pubkey_sha256 !== undefined
        ? { pinned_pubkey_sha256: parsed.pinned_pubkey_sha256 }
        : {}),
      ...(mode !== undefined ? { mode } : {}),
    };
  } catch {
    return null;
  }
}

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = err instanceof Error && "code" in err
      ? (err as NodeJS.ErrnoException).code
      : undefined;
    return code === "EPERM";
  }
}

/** 8 random bytes (64 bits) name one daemon instance and its one publication temp file. */
const LIVENESS_INSTANCE_BYTES = 8;

/** Count pending evidence as two saturating integers for the liveness record. */
function pendingEvidenceCounts(evidence: { ingress_loss_pending: { counts: Record<string, number> }; coalesced_pending: { coalesced_evidence_pending?: unknown; pending_keys?: unknown } }): PendingEvidenceCounts {
  let ingressLossPending = 0;
  for (const count of Object.values(evidence.ingress_loss_pending.counts)) {
    ingressLossPending = Math.min(LIVENESS_COUNTER_MAX, ingressLossPending + (Number.isSafeInteger(count) && count > 0 ? count : 0));
  }
  const pending = evidence.coalesced_pending.coalesced_evidence_pending;
  const coalescedPending = typeof pending === "number" && Number.isSafeInteger(pending) && pending > 0 ? pending : 0;
  return { ingressLossPending, coalescedPending };
}

/**
 * Canary origin subjects from the loaded signed manifest, re-read per call so
 * a reload is honored. An absent origin or NAT mode reads as an unsupported
 * adapter.
 */
function canaryOriginFrom(fortressId: string, origin: { mode?: unknown; agent_uid?: unknown; gate_uid?: unknown } | undefined | null): CanaryOriginSubjects {
  if (!origin || origin.mode !== "uid" || typeof origin.agent_uid !== "number") {
    return { adapter: "unsupported", agentUid: null, gateUid: null, agentSubject: null, gateSubject: null };
  }
  const gateUid = typeof origin.gate_uid === "number" ? origin.gate_uid : null;
  return {
    adapter: "uid",
    agentUid: origin.agent_uid,
    gateUid,
    agentSubject: protectionSubjectForUid(fortressId, origin.agent_uid),
    gateSubject: gateUid === null ? null : protectionSubjectForUid(fortressId, gateUid),
  };
}

/** Build the full daemon's recorder; the boot identity is read once here. */
async function createLivenessRecorder(
  input: MacOSCastleWallDaemonInput,
  operator: { uid: number; gid: number } | undefined,
  agentOrigin: () => { mode?: unknown; agent_uid?: unknown; gate_uid?: unknown } | undefined | null,
  now: () => number,
  lastWriteLockRecoveryAtMs: () => number | null,
  subscribeWriteLockRecovery: (listener: (atMs: number) => void) => void,
): Promise<LivenessRecorder> {
  const uptimeMs = input.livenessHostClock?.uptimeMs ?? (() => Math.floor(osUptime() * LIVENESS_SECOND));
  // A failed boot read publishes boot_id null, which every reader takes as untrusted time.
  const bootId = await (input.livenessHostClock?.bootId() ?? Promise.resolve(null)).catch(() => null);
  return new LivenessRecorder({
    operator,
    fortressPath: input.fortressPath,
    subject: {
      fortress_id: input.fortressId,
      // Must match observerHostId in server/src/castle-wall/liveness/observer.ts so daemon and observer name the same host.
      host_id: observerHostId(osHostname()),
      platform: input.platform ?? process.platform,
      operator_uid: operator?.uid ?? process.getuid?.() ?? -1,
    },
    bootId,
    instanceStartedUptimeMs: uptimeMs(),
    uptimeMs,
    now,
    pid: process.pid,
    instance: randomBytes(LIVENESS_INSTANCE_BYTES).toString("hex"),
    origin: () => canaryOriginFrom(input.fortressId, agentOrigin()),
    // Must match LivenessRecorderOptions.lockRecovery in liveness/recorder.ts: seed before observing subsequent events.
    lockRecovery: {
      // Seed after the boot read so recoveries since the first subscription are not lost before recorder construction.
      count: input.auditLog.getWriteLockRecoveryCount(),
      lastAtMs: lastWriteLockRecoveryAtMs(),
      subscribe: subscribeWriteLockRecovery,
    },
  });
}
