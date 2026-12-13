import type { HermesMemoryDashboardReader } from "../hermes-memory-bridge/dashboard-activity-contract.js";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { ProtectionRuntimeSources } from "../agent-native/protection-observations.js";
import {
  type ResolvedEnforcementAvailability
} from "../castle-wall/runtime/enforcement-availability.js";
import {
  type ProducerKeyLoad
} from "../castle-wall/runtime/producer-signature.js";
import type { IdentityManager } from "../cognitive/tools.js";
import type { SanctuaryConfig } from "../config.js";
import { SANCTUARY_VERSION as PKG_VERSION } from "../config.js";
import { parseIsoInstantWithOffset } from "../core/time.js";
import {
  type AggregatorSources
} from "../dashboard/aggregator.js";
import { readDashboardAuditTail } from "../dashboard/audit-tail.js";
import { createLiveEventRelay } from "../dashboard/live-event-relay.js";
import {
  createDashboardReadFlightMap,
  type DashboardReadFlightMap
} from "../dashboard/read-response.js";
import { isRemoteDashboardBinding } from "../dashboard/remote-binding.js";
import { dashboardTrustAnchorObserver, type TrustAnchorResolver } from "../dashboard/trust-anchor-observer.js";
import {
  type V11Bindings
} from "../dashboard/v1_1/wiring.js";
import type { DistressInbox } from "../distress/inbox.js";
import { OperatorCredential } from "../http/operator-credential.js";
import {
  type CharterApprovalRecord
} from "../hub/charter-approval-bridge.js";
import type {
  AuditLog,
} from "../operational/audit-log.js";
import type { ClientManager } from "../proxy/client-manager.js";
import type { SovereigntyProfileStore } from "../sovereignty-profile.js";
import type { StorageBackend } from "../storage/interface.js";
import type { ApprovalAggregator } from "./approval-aggregator.js";
import type { ApprovalChannel } from "./approval-channel.js";
import type { BaselineTracker } from "./baseline.js";
import { APPROVAL_CLOSED_LIMIT, APPROVAL_CLOSED_TTL_MS, DashboardAuthAdmission, DashboardConfig, DashboardSession, DashboardStreamEvent, PendingRequest, RateLimitClass, RateLimitEntry, SESSION_TTL_LOCAL_MS, SESSION_TTL_REMOTE_MS, SSEClient, UnlockCredential } from "./dashboard-contracts.js";
import { charterApprovalRecord } from "./dashboard-event-projection.js";
import { generateLoginHTML } from "./dashboard-html.js";
import { DecisionAudit } from "./decision-audit.js";
import { FeatureFaultRaiser } from "./feature-fault-raise.js";
import { buildFeatureHealthPanel } from "./feature-health.js";
import { absentFleetRoster, type FleetRoster } from "./fleet-roster.js";
import { createPosturePanelStore } from "./panel-producer.js";
import {
  type ProducerKeyObservation
} from "./posture-routes.js";
import {
  createPostureStreamRegistry,
  type PostureStreamRegistry,
} from "./posture-stream.js";
import {
  type ExclusiveEgressStatus
} from "./posture.js";
import type { ApprovalRequest, ApprovalResponse, PrincipalPolicy } from "./types.js";
import type { UnifiedInboxBridge } from "./unified-inbox-bridge.js";
import type { UnifiedInboxPrefsStore } from "./unified-inbox-prefs-store.js";
import {
  UnifiedInboxRetentionPolicy,
  type UnifiedInboxRetentionPolicyStore,
} from "./unified-inbox-retention-policy.js";
export { APPROVAL_CLOSED_LIMIT, APPROVAL_CLOSED_TTL_MS, GuardianDisableGateRefusedError, type DashboardConfig, type UnlockCredential } from "./dashboard-contracts.js";
export { ipv6Slash64Prefix, isDashboardViewRoute, isFoldedOperatorReadRoute, isOperatorOnlyReadRoute } from "./dashboard-route-policy.js";
import { expireApproval, handleDecision, recordOwnedApproval, requestApproval, resolveApprovalDecision, sendDecision } from "./dashboard-approvals.js";
import { checkAuth, checkRateLimit, cleanupSessions, createSession, denyAuth, getRemoteAddr, hasOperatorBearer, isAuthenticated, isLoopbackAddr, parseCookie, pruneRateLimits, rateLimitKey, rateLimitPolicy, resolveAuthAdmission, validateSession } from "./dashboard-auth.js";
import type { DashboardContext } from "./dashboard-context.js";
import { buildFeatureHealthPanelForRaise, dispatchApprovalInbox, dispatchDistress, dispatchUnifiedInbox, dispatchV11, evaluateFeatureFaults } from "./dashboard-inbox.js";
import { openInBrowser, start, startHttpServer, stop, stopHttpServer } from "./dashboard-lifecycle.js";
import { countBridgeCommitments, dispatchPosture, dispatchRootPosture, ensureProducerKeyLoaded, livenessSource, resolveEnforcementAvailability, resolveExclusiveEgressPosture, resolveProtectionClaimSubject, resolveVaultProvisionClaimed } from "./dashboard-posture.js";
import { continueHandleRequest, handleRequest } from "./dashboard-dispatch.js";
import { handleLegacyRequest } from "./dashboard-legacy-routes.js";
import { handleSessionExchange, handleUnlockRequest } from "./dashboard-session.js";
import { handleProxyServers, handleProxyServersUpdate, handleSovereigntyProfileGet, handleSovereigntyProfileUpdate, serveFleetSwitcher } from "./dashboard-settings.js";
import { broadcastSSE, buildAggregatorSources, handleDashboardStream, handleSnapshot, handleSSE, pendingApprovalRedactionCount, redactDashboardStreamDataForAdmission, redactLegacySSEDataForAdmission } from "./dashboard-stream.js";
export class DashboardApprovalChannel implements ApprovalChannel {
  hermesMemoryReader?: HermesMemoryDashboardReader;
  private config: Omit<DashboardConfig, "auth_token">;
  private postureStreamRegistry: PostureStreamRegistry =
    createPostureStreamRegistry();
  private readonly panelStore = createPosturePanelStore();
  private readonly readFlightMap: DashboardReadFlightMap =
    createDashboardReadFlightMap();
  private pending: Map<string, PendingRequest> = new Map();
  private closedHolds = new Map<string, import("../hub/charter-approval-bridge.js").ClosedCharterApproval>();

  /** Must match CharterApprovalBridge.closed in hub/charter-approval-bridge.ts; lookup never reopens a hold. */
  closedApproval(id: string): import("../hub/charter-approval-bridge.js").ClosedCharterApproval | null {
    this.pruneClosedApprovals();
    return this.closedHolds.get(id) ?? null;
  }

  private pruneClosedApprovals(): void {
    // This scans every entry; rememberClosedApproval, the only writer, caps the map at APPROVAL_CLOSED_LIMIT (at most that many plus one during insertion).
    const cutoff = Date.now() - APPROVAL_CLOSED_TTL_MS;
    for (const [id, closed] of this.closedHolds) {
      if ((parseIsoInstantWithOffset(closed.decided_at) ?? 0) <= cutoff) this.closedHolds.delete(id);
    }
  }

  private rememberClosedApproval(id: string, decision: "approve" | "deny", decided_by: "timeout" | "human" | "shutdown", decided_at: string): void {
    this.pruneClosedApprovals();
    // expired_after_seconds is the configured approval budget, not measured elapsed time when a delayed callback runs.
    this.closedHolds.set(id, { decision, decided_by, decided_at, expired_after_seconds: this.config.timeout_seconds });
    // Oldest insertion is evicted; caller-driven closes can never grow this map past the fixed cap.
    while (this.closedHolds.size > APPROVAL_CLOSED_LIMIT) this.closedHolds.delete(this.closedHolds.keys().next().value!);
  }
  private sseClients: Map<SSEClient, DashboardAuthAdmission> = new Map();
  private dashboardStreamClients: Map<SSEClient, DashboardAuthAdmission> = new Map();
  private createLiveRelay = () => createLiveEventRelay({
    readAuditTail: (limit) => readDashboardAuditTail(this._parked ? null : this.auditLog, limit),
    onEvent: (event) => {
      for (const [client, admission] of this.dashboardStreamClients) {
        // A local agent shares loopback; only operator credentials permit raw audit content.
        if (admission === "loopback_position") continue;
        try { client.write(`event: live-relay\ndata: ${JSON.stringify(event)}\n\n`); }
        catch { /* Close handlers own subscription cleanup. */ }
      }
    },
  });
  private liveRelay = this.createLiveRelay();
  private httpServer:
    | ReturnType<typeof createHttpServer>
    | ReturnType<typeof createHttpsServer>
    | null = null;
  private startPromise: Promise<void> | null = null;
  private stopPromise: Promise<void> | null = null;
  private policy: PrincipalPolicy | null = null;
  private baseline: BaselineTracker | null = null;
  private auditLog: AuditLog | null = null;
  private identityManager: IdentityManager | null = null;
  private stateStore: ProtectionRuntimeSources["stateStore"];
  private responseScreen: ProtectionRuntimeSources["responseScreen"];
  private currentSessionBinding: ProtectionRuntimeSources["currentSessionBinding"];
  // Must match ProtectionRuntimeProvider in protection-observations.ts: resolve current objects on every use.
  private protectionRuntime = (): ProtectionRuntimeSources => ({
    identityManager: this.identityManager,
    stateStore: this.stateStore,
    responseScreen: this.responseScreen,
    currentSessionBinding: this.currentSessionBinding,
  });
  private storage: StorageBackend | null = null;
  private _sanctuaryConfig: SanctuaryConfig | null = null;
  private profileStore: SovereigntyProfileStore | null = null;
  private clientManager: ClientManager | null = null;
  private _producerKeyLoad: ProducerKeyLoad | undefined = undefined;
  private _postureKeyLoad: Promise<void> | undefined;
  // Timed-out request waiters are removed; the single key-load pair owns settlement.
  private readonly postureKeyLoadWaiters = new Set<(failed: boolean) => void>();
  private _producerKeyObservation: ProducerKeyObservation = "unknown";
  private loginHTML: string;
  private credential: OperatorCredential | undefined;
  private useTLS: boolean;
  private sessionTTLMs: number;
  private sessions: Map<string, DashboardSession> = new Map();
  private sessionCleanupTimer: ReturnType<typeof setInterval> | null = null;
  private rateLimits: Map<string, RateLimitEntry> = new Map();
  private _standaloneMode = false;
  private _autoAuthLocalhost = false;
  private v11Bindings: V11Bindings | null = null;
  private _exclusiveEgressPostureProvider:
    | (() => Promise<ExclusiveEgressStatus | null> | ExclusiveEgressStatus | null)
    | null = null;

  // ── Dashboard-fold PR-1: injected dependency overrides ────────────────
  // The wrap ("Protect") boot path resolves several read-only dependencies
  // from the at-rest fortress records because it runs no live federation
  // daemon (a disk-backed fleet-roster provider, the fortress producer-key
  // load, and the wrap enforcement-availability resolver). When `protect`
  // reuses/starts THIS server instead of spawning its own (PR-4), those
  // resolvers arrive through `setDependencies`. Absent (every current
  // production boot path), behavior is byte-identical to the pre-fold tree:
  // this server resolves each dependency exactly as before.
  private injectedFleetRoster:
    | (() => FleetRoster | Promise<FleetRoster>)
    | null = null;
  private injectedResolvePinnedProducerKey: (() => string | null) | null = null;
  private injectedProducerKeyExpectedButUnavailable = false;
  private injectedResolveEnforcementAvailability:
    | (() =>
      | Promise<ResolvedEnforcementAvailability>
      | ResolvedEnforcementAvailability)
    | null = null;

  private _parked = false;

  private unlockHandler: ((credential: UnlockCredential) => Promise<boolean>) | null = null;

  private approvalAggregator: ApprovalAggregator | null = null;

  private distressInbox: DistressInbox | null = null;
  private unifiedInboxBridge: UnifiedInboxBridge | null = null;
  private unifiedInboxRetentionPolicy: UnifiedInboxRetentionPolicy | null = null;
  private unifiedInboxRetentionPolicyStore: UnifiedInboxRetentionPolicyStore | null = null;
  private unifiedInboxPrefsStore: UnifiedInboxPrefsStore | null = null;
  private unifiedInboxFortressId: string | null = null;
  private unifiedInboxIdentityId: string | null = null;
  private featureFaultRaiser: FeatureFaultRaiser | null = null;

  private readonly resolveTrustAnchor: TrustAnchorResolver;

  constructor(config: DashboardConfig) {
    this.resolveTrustAnchor = dashboardTrustAnchorObserver();
    const { auth_token, ...publicConfig } = config;
    this.config = publicConfig;
    this.credential = OperatorCredential.from(auth_token);
    this.useTLS = !!(config.tls?.cert_path && config.tls?.key_path);
    // Localhost gets 24h sessions; remote/TLS gets 5min
    const isLocalhost = config.host === "127.0.0.1" || config.host === "localhost" || config.host === "::1";
    this.sessionTTLMs = isLocalhost ? SESSION_TTL_LOCAL_MS : SESSION_TTL_REMOTE_MS;
    this.loginHTML = generateLoginHTML({ serverVersion: PKG_VERSION });
    // SEC-012: Periodic cleanup of expired sessions (every 60s)
    this.sessionCleanupTimer = setInterval(() => this.cleanupSessions(), 60_000);
  }

  /**
   * Inject dependencies after construction.
   * Called from index.ts after all components are initialized.
   */
  setDependencies(deps: {
    policy: PrincipalPolicy;
    baseline: BaselineTracker;
    auditLog: AuditLog;
    identityManager?: IdentityManager;
    stateStore?: ProtectionRuntimeSources["stateStore"];
    responseScreen?: ProtectionRuntimeSources["responseScreen"];
    currentSessionBinding?: ProtectionRuntimeSources["currentSessionBinding"];
    sanctuaryConfig?: SanctuaryConfig;
    profileStore?: SovereigntyProfileStore;
    clientManager?: ClientManager;
    /** Storage backend for the Recognition panel (bridge list + reputation read). */
    storage?: StorageBackend;
    /**
     * Dashboard-fold PR-1: read-only fleet-roster provider injected by a
     * boot path that runs no live federation daemon (the wrap "Protect"
     * reuse path reads the at-rest fortress records per request). When set
     * it overrides the live federation-daemon roster for the posture fleet
     * panel. Strictly read-only; carries no key material.
     */
    fleetRoster?: () => FleetRoster | Promise<FleetRoster>;
    /**
     * Dashboard-fold PR-1: pinned-producer-key resolver injected by the wrap
     * boot path (resolved over the wrap fortress storage path via
     * `loadFortressProducerKey`). Overrides this server's own config-path
     * producer-key load. Pair with `producerKeyExpectedButUnavailable` for
     * the fail-honest unreadable case; never inject a weaker basis than the
     * consumer wrote with.
     */
    resolvePinnedProducerKey?: () => string | null;
    /** Fail-honest flag paired with `resolvePinnedProducerKey` (key expected but unreadable ⇒ amber, never green). */
    producerKeyExpectedButUnavailable?: boolean;
    /**
     * Dashboard-fold PR-1: enforcement-availability resolver injected by the
     * wrap boot path (`resolveWrapEnforcementAvailability` over the wrap
     * fortress storage path). Overrides the castle.sock query this server
     * performs itself.
     */
    resolveEnforcementAvailability?: () =>
      | Promise<ResolvedEnforcementAvailability>
      | ResolvedEnforcementAvailability;
  }): void {
    this.policy = deps.policy;
    this.baseline = deps.baseline;
    this.auditLog = deps.auditLog;
    if (deps.identityManager) this.identityManager = deps.identityManager;
    if (deps.stateStore) this.stateStore = deps.stateStore;
    if (deps.responseScreen) this.responseScreen = deps.responseScreen;
    if (deps.currentSessionBinding) this.currentSessionBinding = deps.currentSessionBinding;
    if (deps.storage) this.storage = deps.storage;
    if (deps.sanctuaryConfig) this._sanctuaryConfig = deps.sanctuaryConfig;
    if (deps.profileStore) this.profileStore = deps.profileStore;
    if (deps.clientManager) this.clientManager = deps.clientManager;
    if (deps.fleetRoster) this.injectedFleetRoster = deps.fleetRoster;
    if (deps.resolvePinnedProducerKey) {
      this.injectedResolvePinnedProducerKey = deps.resolvePinnedProducerKey;
      this.injectedProducerKeyExpectedButUnavailable =
        deps.producerKeyExpectedButUnavailable === true;
    }
    if (deps.resolveEnforcementAvailability) {
      this.injectedResolveEnforcementAvailability =
        deps.resolveEnforcementAvailability;
    }
  }

  /**
   * Mark this dashboard as running in standalone mode.
   * Exposed via /api/status so the frontend can show an appropriate banner.
   */
  setStandaloneMode(standalone: boolean): void {
    this._standaloneMode = standalone;
  }

  /**
   * Slice 2 (park-not-exit): mark whether this dashboard is parked (booted
   * without a master key under the supervised LaunchAgent). Internal flag;
   * does not change the readiness wire contract (`ready` is still derived from
   * the presence of the identity manager). Cleared by a successful unlock.
   */
  setParked(parked: boolean): void {
    this._parked = parked;
  }

  /** Slice 2: is this dashboard currently parked (locked, awaiting unlock)? */
  isParked(): boolean {
    return this._parked;
  }

  /**
   * Slice 2 (park-not-exit): register the in-process unlock handler. The
   * standalone boot path supplies a closure that re-runs `establishMaster`
   * with an operator-supplied credential and wires the unlocked deps. Once
   * set, `POST /api/unlock` is live. The endpoint REQUIRES the operator bearer
   * token even on loopback (custody carve-out); see `handleUnlockRequest`.
   *
   * Pass `null` to detach (tests / after a successful unlock if desired).
   */
  setUnlockHandler(
    handler: ((credential: UnlockCredential) => Promise<boolean>) | null,
  ): void {
    this.unlockHandler = handler;
  }

  /**
   * v1.1.1 hotfix: bind the v1.1 dashboard + hub API to this dashboard
   * instance. After binding, requests to `/v1.1` serve the v1.1 HTML and
   * requests under `/api/hub/*` route through the hub API. Legacy routes
   * at `/` and `/api/*` keep their pre-v1.1 behavior (additive mount).
   *
   * Pass `null` to detach the bindings (used by tests and during shutdown).
   */
  setV11Bindings(bindings: V11Bindings | null): void {
    const previous = this.v11Bindings;
    this.v11Bindings = bindings;
    // Detach the OUTGOING hub before attaching the incoming one. The bridge
    // hands a hub a live handle onto this channel's approval queue, including
    // the power to resolve a hold, so a hub that is no longer this channel's
    // v1.1 binding must not keep it: an unbind or a rebind is the operator
    // taking that surface away, and a caller who retained the old hub object
    // would otherwise still list and decide live holds through it. Skipped
    // when the same hub is being re-bound, where the reinstall below is the
    // whole operation.
    if (previous && previous.hubService !== bindings?.hubService) {
      previous.hubService.setCharterApprovalBridge(null);
    }
    // The v1.1 approvals surfaces read `GET /api/hub/inbox` and nothing else,
    // so the hub has to be told about the Charter queue this channel owns or
    // the Overview tile and the "Waiting on you" rail report an empty queue
    // while a tool call is blocked here. Binding at THIS site rather than in
    // each composition root is deliberate: every boot path that lights up the
    // v1.1 surface goes through `setV11Bindings`, so there is no second place
    // for a root to forget. Read-through, never copied: see
    // `hub/charter-approval-bridge.ts`.
    bindings?.hubService.setCharterApprovalBridge({
      list: (limit) => this.listCharterApprovals(limit),
      get: (approvalId) => this.getCharterApproval(approvalId),
      closed: (approvalId) => this.closedApproval(approvalId),
      resolve: (approvalId, decision, recording) =>
        this.resolveApprovalDecision(approvalId, decision, recording),
    });
  }

  /**
   * At most `limit` live Charter holds, as records. Shares its field selection
   * with `charterApprovalRecord` below, and through it with the
   * `pendingApprovals` block of `aggregatorSources` (same file) that
   * `GET /api/pending` serves, so the two approval readers cannot disagree
   * about what a hold is.
   *
   * The walk STOPS at `limit` rather than materializing the queue and slicing
   * it: `this.pending` is a Map whose size is agent-driven and bounded only in
   * TIME (every hold carries an approval timer and auto-denies on expiry;
   * admission has no count cap, register row
   * `defect.approval-queue-admission-has-no-count-cap`), and the caller is a
   * page render that will discard anything past its own page. A caller with no
   * page to render passes `Number.POSITIVE_INFINITY` and gets every live hold.
   */
  private listCharterApprovals(limit: number): CharterApprovalRecord[] {
    const out: CharterApprovalRecord[] = [];
    if (limit <= 0) return out;
    for (const pending of this.pending.values()) {
      out.push(charterApprovalRecord(pending));
      if (out.length >= limit) break;
    }
    return out;
  }

  /**
   * One live Charter hold by id. A Map key lookup, so an operator's approve or
   * deny click costs the same whether one hold is live or thousands are.
   */
  private getCharterApproval(approvalId: string): CharterApprovalRecord | null {
    const pending = this.pending.get(approvalId);
    return pending ? charterApprovalRecord(pending) : null;
  }

  /**
   * v1.3 WP-V1.3-10 Upsilon-1: bind the cross-harness approval inbox
   * aggregator. Once set, requests to `/api/approval-inbox/*` route
   * through `handleApprovalInboxRoute`. Pass `null` to detach (used by
   * tests + during shutdown).
   */
  setApprovalAggregator(aggregator: ApprovalAggregator | null): void {
    this.approvalAggregator = aggregator;
  }

  /**
   * HABEAS PORT: bind the distress inbox. Once set, requests to
   * `/api/distress/*` route through `handleDistressRoute` (read-only).
   * Pass `null` to detach.
   */
  setDistressInbox(inbox: DistressInbox | null): void {
    this.distressInbox = inbox;
  }

  setUnifiedInbox(opts: {
    bridge: UnifiedInboxBridge | null;
    retentionPolicy?: UnifiedInboxRetentionPolicy | null;
    retentionPolicyStore?: UnifiedInboxRetentionPolicyStore | null;
    prefsStore?: UnifiedInboxPrefsStore | null;
    fortressId?: string | null;
    identityId?: string | null;
  }): void {
    this.unifiedInboxBridge = opts.bridge;
    this.unifiedInboxRetentionPolicy =
      opts.retentionPolicy ?? new UnifiedInboxRetentionPolicy();
    this.unifiedInboxRetentionPolicyStore =
      opts.retentionPolicyStore ?? null;
    this.unifiedInboxPrefsStore = opts.prefsStore ?? null;
    this.unifiedInboxFortressId = opts.fortressId ?? null;
    this.unifiedInboxIdentityId = opts.identityId ?? null;
    // Wire the feature-health fault-raise driver onto the now-available inbox
    // bridge (the notification sink). Built once; it holds the prior panel so the
    // ON->OFF `feature_silently_off` transition can be computed across cycles.
    this.featureFaultRaiser = opts.bridge
      ? new FeatureFaultRaiser({
        bridge: opts.bridge,
        buildPanel: () => this.buildFeatureHealthPanelForRaise(),
      })
      : null;
  }

  private async buildFeatureHealthPanelForRaise(): Promise<
    Awaited<ReturnType<typeof buildFeatureHealthPanel>>
  > { return buildFeatureHealthPanelForRaise.call(this.asContext()); }

  async evaluateFeatureFaults(): Promise<void> { return evaluateFeatureFaults.call(this.asContext()); }

  private async dispatchApprovalInbox(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<boolean> { return dispatchApprovalInbox.call(this.asContext(), req, res); }

  private async dispatchDistress(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<boolean> { return dispatchDistress.call(this.asContext(), req, res); }

  private async dispatchUnifiedInbox(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<boolean> { return dispatchUnifiedInbox.call(this.asContext(), req, res); }

  private async dispatchV11(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
  ): Promise<boolean> { return dispatchV11.call(this.asContext(), req, res, url, method); }

  private async dispatchPosture(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
  ): Promise<boolean> { return dispatchPosture.call(this.asContext(), req, res, url, method); }

  private dispatchRootPosture(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
  ): boolean { return dispatchRootPosture.call(this.asContext(), req, res, url, method); }

  private async countBridgeCommitments(): Promise<number | undefined> { return countBridgeCommitments.call(this.asContext()); }

  private async ensureProducerKeyLoaded(): Promise<void> { return ensureProducerKeyLoaded.call(this.asContext()); }

  private async resolveVaultProvisionClaimed(): Promise<boolean> { return resolveVaultProvisionClaimed.call(this.asContext()); }

  private async resolveEnforcementAvailability() { return resolveEnforcementAvailability.call(this.asContext()); }

  private livenessSource() { return livenessSource.call(this.asContext()); }

  /**
   * Unified Protect Slice 5 S5-P: bind (or detach with `null`) the
   * exclusive-egress posture provider. The provider is produced by the
   * root-supervised provisioning/boot flow (S5-6: the arming-wiring posture
   * producer, bound by dashboard-standalone on darwin) and resolves the
   * per-agent exclusive-egress posture objects + wall-level summary. While
   * detached (today: no fine-grained agent is provisioned anywhere), every
   * posture surface behaves exactly as before. Once attached, the wall
   * posture, the feature-health panel, the hero shield, /v1/status, and the
   * CLI all apply the ONE aggregate-green capping rule through the canonical
   * builders. Detaching reverts to the unwired behavior.
   */
  setExclusiveEgressPostureProvider(
    provider:
      | (() => Promise<ExclusiveEgressStatus | null> | ExclusiveEgressStatus | null)
      | null,
  ): void {
    this._exclusiveEgressPostureProvider = provider;
  }

  private async resolveExclusiveEgressPosture(): Promise<ExclusiveEgressStatus | null> { return resolveExclusiveEgressPosture.call(this.asContext()); }

  private async resolveProtectionClaimSubject(requireCurrentRead = false): Promise<string | null> { return resolveProtectionClaimSubject.call(this.asContext(), requireCurrentRead); }

  /**
   * v0.10.2: enable (or disable) the loopback auto-auth fast path. See
   * {@link _autoAuthLocalhost} for the rationale and threat model. Callers
   * should gate this on both (a) the dashboard host being a loopback
   * interface and (b) the master-key unlock having succeeded against
   * on-disk state.
   */
  setAutoAuthLocalhost(enabled: boolean): void {
    this._autoAuthLocalhost = enabled;
  }

  /**
   * v0.10.2: is this request from a loopback interface? We treat the
   * standard IPv4/IPv6 loopback addresses plus the IPv4-mapped IPv6 form
   * as loopback so LAN clients never accidentally hit the unauthenticated
   * fast path even on hosts where the HTTP server binds 0.0.0.0.
   */
  private isLoopbackRequest(req: IncomingMessage): boolean {
    const addr = this.getRemoteAddr(req);
    return addr === "127.0.0.1" || addr === "::1" || addr === "localhost";
  }

  /**
   * C1: is this dashboard binding to a non-loopback interface?
   */
  private isRemoteBinding(): boolean {
    // Must match isRemoteDashboardBinding in ../dashboard/remote-binding.ts;
    // the single-tenant and multi-tenant bind guards share that helper.
    return isRemoteDashboardBinding(this.config.host);
  }

  private _addrInUse = false;

  /** Slice 2: did the last `start()` lose the single-owner race (EADDRINUSE)? */
  addrInUse(): boolean {
    return this._addrInUse;
  }

  async start(opts?: {
    exitCleanOnAddrInUse?: boolean;
    silentAddrInUse?: boolean;
  }): Promise<void> { return start.call(this.asContext(), opts); }

  private async startHttpServer(opts?: {
    exitCleanOnAddrInUse?: boolean;
    silentAddrInUse?: boolean;
  }): Promise<void> { return startHttpServer.call(this.asContext(), opts); }

  async stop(): Promise<void> { return stop.call(this.asContext()); }

  private async stopHttpServer(): Promise<void> { return stopHttpServer.call(this.asContext()); }

  async requestApproval(request: ApprovalRequest): Promise<ApprovalResponse> { return requestApproval.call(this.asContext(), request); }

  // Weak ownership follows pending request lifetime; completed holds do not retain request content.
  private readonly auditedRequests = new WeakSet<ApprovalRequest>();
  private readonly decisionAudit = new DecisionAudit();

  private async recordOwnedApproval(id: string, decision: "approve" | "deny", by: ApprovalResponse["decided_by"],
    recording?: (value: "recorded" | "pending" | "failed", attempt: string) => void,
  ): Promise<boolean> { return recordOwnedApproval.call(this.asContext(), id, decision, by, recording); }

  private denyAuth(res: ServerResponse): false { return denyAuth.call(this.asContext(), res); }

  private hasOperatorBearer(req: IncomingMessage): boolean { return hasOperatorBearer.call(this.asContext(), req); }

  private resolveAuthAdmission(
    req: IncomingMessage,
    url: URL,
    opts?: {
      requireToken?: boolean;
      allowSession?: boolean;
      denyLoopbackAutoAuth?: boolean;
    },
  ): DashboardAuthAdmission | null { return resolveAuthAdmission.call(this.asContext(), req, url, opts); }

  private checkAuth(
    req: IncomingMessage,
    url: URL,
    res: ServerResponse,
    opts?: {
      requireToken?: boolean;
      allowSession?: boolean;
      denyLoopbackAutoAuth?: boolean;
    },
  ): boolean { return checkAuth.call(this.asContext(), req, url, res, opts); }

  private isAuthenticated(req: IncomingMessage, url: URL): boolean { return isAuthenticated.call(this.asContext(), req, url); }

  private parseCookie(req: IncomingMessage, name: string): string | null { return parseCookie.call(this.asContext(), req, name); }

  private createSession(): string { return createSession.call(this.asContext()); }

  private validateSession(sessionId: string): boolean { return validateSession.call(this.asContext(), sessionId); }

  private cleanupSessions(): void { return cleanupSessions.call(this.asContext()); }

  private getRemoteAddr(req: IncomingMessage): string { return getRemoteAddr.call(this.asContext(), req); }

  private rateLimitKey(addr: string, aggregateIpv6: boolean): string { return rateLimitKey.call(this.asContext(), addr, aggregateIpv6); }

  private isLoopbackAddr(addr: string): boolean { return isLoopbackAddr.call(this.asContext(), addr); }

  private rateLimitPolicy(type: RateLimitClass): {
    limit: number;
    exemptLoopback: boolean;
    aggregateIpv6: boolean;
  } { return rateLimitPolicy.call(this.asContext(), type); }

  private checkRateLimit(
    req: IncomingMessage,
    res: ServerResponse,
    type: RateLimitClass
  ): boolean { return checkRateLimit.call(this.asContext(), req, res, type); }

  private pruneRateLimits(now: number): void { return pruneRateLimits.call(this.asContext(), now); }

  private handleRequest(req: IncomingMessage, res: ServerResponse): void { return handleRequest.call(this.asContext(), req, res); }

  private continueHandleRequest(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
    _origin: string | undefined,
    _selfOrigin: string,
  ): void { return continueHandleRequest.call(this.asContext(), req, res, url, method, _origin, _selfOrigin); }

  private handleLegacyRequest(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
  ): void { return handleLegacyRequest.call(this.asContext(), req, res, url, method); }

  private handleSessionExchange(req: IncomingMessage, res: ServerResponse): void { return handleSessionExchange.call(this.asContext(), req, res); }

  private handleUnlockRequest(req: IncomingMessage, res: ServerResponse): void { return handleUnlockRequest.call(this.asContext(), req, res); }

  private serveLoginPage(res: ServerResponse): void {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache, no-store",
    });
    res.end(this.loginHTML);
  }

  private serveDashboard(res: ServerResponse): void {
    res.writeHead(302, { Location: "/#approvals", "Cache-Control": "no-store" });
    res.end();
  }

  private serveFortressView(res: ServerResponse): void {
    res.writeHead(302, { Location: "/#posture", "Cache-Control": "no-store" });
    res.end();
  }

  /** Compatibility hook: Protect now uses the shared Sanctuary Console. */
  enableFortressView(upstreamServerCount: number): void {
    void upstreamServerCount;
  }

  /**
   * Broadcast a proxy call event to connected dashboards (Fortress View feed).
   */
  broadcastProxyCall(data: {
    tool: string;
    server: string;
    decision: string;
    reason?: string;
    tier?: number;
    timestamp: string;
  }): void {
    this.broadcastSSE("proxy-call", data);
  }

  private handleSSE(
    req: IncomingMessage,
    res: ServerResponse,
    authAdmission: DashboardAuthAdmission,
  ): void { return handleSSE.call(this.asContext(), req, res, authAdmission); }

  private handleDashboardStream(
    req: IncomingMessage,
    res: ServerResponse,
    authAdmission: DashboardAuthAdmission,
  ): void { return handleDashboardStream.call(this.asContext(), req, res, authAdmission); }

  private async buildAggregatorSources(): Promise<AggregatorSources> { return buildAggregatorSources.call(this.asContext()); }

  private handleSnapshot(
    res: ServerResponse,
    authAdmission: DashboardAuthAdmission,
  ): void { return handleSnapshot.call(this.asContext(), res, authAdmission); }

  private async handleStatus(res: ServerResponse): Promise<void> {
    const status: Record<string, unknown> = {
      castle_wall_liveness: await this.livenessSource().readProjection(),
      pending_count: this.pending.size,
      connected_clients: this.clientCount,
      standalone_mode: this._standaloneMode,
      decision_capable: !this._standaloneMode,
    };

    if (this.baseline) {
      status.baseline = this.baseline.getProfile();
    }
    if (this.policy) {
      status.policy = {
        version: this.policy.version,
        tier1_always_approve: this.policy.tier1_always_approve,
        tier2_anomaly: this.policy.tier2_anomaly,
        tier3_always_allow: this.policy.tier3_always_allow,
        approval_channel: {
          type: this.policy.approval_channel.type,
          timeout_seconds: this.policy.approval_channel.timeout_seconds,
          auto_deny: true, // SEC-002: hardcoded, not configurable
        },
        approval_redirect: {
          enabled: this.policy.approval_redirect?.enabled === true,
          mode: this.policy.approval_redirect?.mode === "notify" ? "notify" : "replace",
        },
      };
    }

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(status));
  }

  private handlePendingList(res: ServerResponse): void {
    const list = Array.from(this.pending.values()).map((p) => ({
      id: p.id,
      operation: p.request.operation,
      tier: p.request.tier,
      reason: p.request.reason,
      context: p.request.context,
      timestamp: p.request.timestamp,
      created_at: p.created_at,
    }));

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(list));
  }

  // ── Dashboard-fold PR-2: folded wrap-surface routes ─────────────────

  /** Write a JSON response with the wrap surface's no-store cache posture. */
  private writeFoldedJSON(
    res: ServerResponse,
    status: number,
    payload: unknown,
  ): void {
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    res.end(JSON.stringify(payload));
  }

  private async handleFleetRosterRead(res: ServerResponse): Promise<void> {
    try {
      const roster = this.injectedFleetRoster ? await this.injectedFleetRoster() : absentFleetRoster();
      this.writeFoldedJSON(res, 200, roster);
    } catch {
      this.writeFoldedJSON(res, 500, { error: "fleet_roster_failed" });
    }
  }

  private handleAuditLog(url: URL, res: ServerResponse): void {
    const limit = parseInt(url.searchParams.get("limit") ?? "50", 10);

    // Must match onEvidenceJsonExport in server/src/dashboard/v1_1/client.ts, which reads both shapes this
    // route serves: the AuditLog.query result object, or an empty array when there is no log or the query fails.
    // AuditLog.query is async, but for the dashboard we return what we can
    if (this.auditLog) {
      this.auditLog.query({ limit }).then((entries) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(entries));
      }).catch(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify([]));
      });
    } else {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([]));
    }
  }

  private expireApproval(id: string): void { return expireApproval.call(this.asContext(), id); }

  private resolveApprovalDecision(
    id: string,
    decision: "approve" | "deny",
    recording?: (value: "recorded" | "pending" | "failed", attempt: string) => void,
  ): boolean | Promise<boolean> { return resolveApprovalDecision.call(this.asContext(), id, decision, recording); }

  private handleDecision(id: string, decision: "approve" | "deny", res: ServerResponse): void { return handleDecision.call(this.asContext(), id, decision, res); }

  private async sendDecision(id: string, decision: "approve" | "deny", res: ServerResponse): Promise<void> { return sendDecision.call(this.asContext(), id, decision, res); }

  private handleIdentity(res: ServerResponse): void {
    if (!this.identityManager) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ identities: [], count: 0 }));
      return;
    }

    const identities = this.identityManager.listWithRotationCount();

    const primary = this.identityManager.getDefault();

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      identities,
      count: identities.length,
      primary_id: primary?.identity_id ?? null,
    }));
  }

  private handleSovereigntyProfileGet(res: ServerResponse): void { return handleSovereigntyProfileGet.call(this.asContext(), res); }

  private handleSovereigntyProfileUpdate(req: IncomingMessage, res: ServerResponse): void { return handleSovereigntyProfileUpdate.call(this.asContext(), req, res); }

  private handleProxyServers(res: ServerResponse): void { return handleProxyServers.call(this.asContext(), res); }

  private handleProxyServersUpdate(req: IncomingMessage, res: ServerResponse): void { return handleProxyServersUpdate.call(this.asContext(), req, res); }

  private serveFleetSwitcher(res: ServerResponse): void { return serveFleetSwitcher.call(this.asContext(), res); }

  broadcastSSE(event: string, data: unknown): void { return broadcastSSE.call(this.asContext(), event, data); }

  private pendingApprovalRedactionCount(): number { return pendingApprovalRedactionCount.call(this.asContext()); }

  private redactLegacySSEDataForAdmission(
    event: string,
    data: unknown,
    authAdmission: DashboardAuthAdmission,
  ): unknown { return redactLegacySSEDataForAdmission.call(this.asContext(), event, data, authAdmission); }

  private redactDashboardStreamDataForAdmission(
    dashboardEvent: DashboardStreamEvent,
    authAdmission: DashboardAuthAdmission,
  ): unknown { return redactDashboardStreamDataForAdmission.call(this.asContext(), dashboardEvent, authAdmission); }

  /**
   * Broadcast an audit entry to connected dashboards.
   * Called externally when audit events happen.
   */
  broadcastAuditEntry(entry: {
    timestamp: string;
    layer: string;
    operation: string;
    identity_id: string;
  }): void {
    this.broadcastSSE("audit-entry", entry);
  }

  /**
   * Broadcast a baseline update to connected dashboards.
   * Called externally after baseline changes.
   */
  broadcastBaselineUpdate(): void {
    if (this.baseline) {
      this.broadcastSSE("baseline-update", this.baseline.getProfile());
    }
  }

  /**
   * Broadcast a tool call event to connected dashboards.
   * Called from the gate or router when a tool is invoked.
   */
  broadcastToolCall(data: {
    tool: string;
    tier: number;
    allowed: boolean;
    timestamp: string;
  }): void {
    this.broadcastSSE("tool-call", data);
  }

  /**
   * Broadcast a context gate decision to connected dashboards.
   */
  broadcastContextGateDecision(data: {
    tool: string;
    fields_filtered: number;
    fields_total: number;
    action: string;
    timestamp: string;
  }): void {
    this.broadcastSSE("context-gate-decision", data);
  }

  /**
   * Broadcast current protection status to connected dashboards.
   */
  broadcastProtectionStatus(data: Record<string, unknown>): void {
    this.broadcastSSE("protection-status", data);
  }

  private openInBrowser(url: string): void { return openInBrowser.call(this.asContext(), url); }

  /**
   * Create a pre-authenticated URL for the dashboard.
   * Used by the sanctuary_dashboard_open tool and at startup.
   */
  createSessionUrl(): string {
    const sessionId = this.createSession();
    const protocol = this.useTLS ? "https" : "http";
    return `${protocol}://${this.config.host}:${this.config.port}/?session=${sessionId}`;
  }

  /**
   * Get the base URL for the dashboard.
   */
  getBaseUrl(): string {
    const protocol = this.useTLS ? "https" : "http";
    return `${protocol}://${this.config.host}:${this.config.port}`;
  }

  /** Get the number of pending requests */
  get pendingCount(): number {
    return this.pending.size;
  }

  /** Get the number of connected SSE clients */
  get clientCount(): number {
    return this.sseClients.size + this.dashboardStreamClients.size;
  }

  private helperContext: DashboardContext | null = null;
  private asContext(): DashboardContext {
    if (this.helperContext) return this.helperContext;
    // Accessor receivers are the helper facade; retain the channel receiver for its private state.
    // eslint-disable-next-line @typescript-eslint/no-this-alias
    const owner = this;
    this.helperContext = {
      get config() { return owner.config; }, set config(value) { owner.config = value; },
      get postureStreamRegistry() { return owner.postureStreamRegistry; }, set postureStreamRegistry(value) { owner.postureStreamRegistry = value; },
      get panelStore() { return owner.panelStore; },
      get readFlightMap() { return owner.readFlightMap; },
      get pending() { return owner.pending; }, set pending(value) { owner.pending = value; },
      get closedHolds() { return owner.closedHolds; }, set closedHolds(value) { owner.closedHolds = value; },
      get sseClients() { return owner.sseClients; }, set sseClients(value) { owner.sseClients = value; },
      get dashboardStreamClients() { return owner.dashboardStreamClients; }, set dashboardStreamClients(value) { owner.dashboardStreamClients = value; },
      get createLiveRelay() { return owner.createLiveRelay; },
      get liveRelay() { return owner.liveRelay; }, set liveRelay(value) { owner.liveRelay = value; },
      get httpServer() { return owner.httpServer; }, set httpServer(value) { owner.httpServer = value; },
      get startPromise() { return owner.startPromise; }, set startPromise(value) { owner.startPromise = value; },
      get stopPromise() { return owner.stopPromise; }, set stopPromise(value) { owner.stopPromise = value; },
      get policy() { return owner.policy; }, set policy(value) { owner.policy = value; },
      get baseline() { return owner.baseline; }, set baseline(value) { owner.baseline = value; },
      get auditLog() { return owner.auditLog; }, set auditLog(value) { owner.auditLog = value; },
      get identityManager() { return owner.identityManager; }, set identityManager(value) { owner.identityManager = value; },
      get stateStore() { return owner.stateStore; }, set stateStore(value) { owner.stateStore = value; },
      get responseScreen() { return owner.responseScreen; }, set responseScreen(value) { owner.responseScreen = value; },
      get currentSessionBinding() { return owner.currentSessionBinding; }, set currentSessionBinding(value) { owner.currentSessionBinding = value; },
      get protectionRuntime() { return owner.protectionRuntime; }, set protectionRuntime(value) { owner.protectionRuntime = value; },
      get storage() { return owner.storage; }, set storage(value) { owner.storage = value; },
      get _sanctuaryConfig() { return owner._sanctuaryConfig; }, set _sanctuaryConfig(value) { owner._sanctuaryConfig = value; },
      get profileStore() { return owner.profileStore; }, set profileStore(value) { owner.profileStore = value; },
      get clientManager() { return owner.clientManager; }, set clientManager(value) { owner.clientManager = value; },
      get _producerKeyLoad() { return owner._producerKeyLoad; }, set _producerKeyLoad(value) { owner._producerKeyLoad = value; },
      get _postureKeyLoad() { return owner._postureKeyLoad; }, set _postureKeyLoad(value) { owner._postureKeyLoad = value; },
      get postureKeyLoadWaiters() { return owner.postureKeyLoadWaiters; },
      get _producerKeyObservation() { return owner._producerKeyObservation; }, set _producerKeyObservation(value) { owner._producerKeyObservation = value; },
      get loginHTML() { return owner.loginHTML; }, set loginHTML(value) { owner.loginHTML = value; },
      get credential() { return owner.credential; }, set credential(value) { owner.credential = value; },
      get useTLS() { return owner.useTLS; }, set useTLS(value) { owner.useTLS = value; },
      get sessionTTLMs() { return owner.sessionTTLMs; }, set sessionTTLMs(value) { owner.sessionTTLMs = value; },
      get sessions() { return owner.sessions; }, set sessions(value) { owner.sessions = value; },
      get sessionCleanupTimer() { return owner.sessionCleanupTimer; }, set sessionCleanupTimer(value) { owner.sessionCleanupTimer = value; },
      get rateLimits() { return owner.rateLimits; }, set rateLimits(value) { owner.rateLimits = value; },
      get _standaloneMode() { return owner._standaloneMode; }, set _standaloneMode(value) { owner._standaloneMode = value; },
      get _autoAuthLocalhost() { return owner._autoAuthLocalhost; }, set _autoAuthLocalhost(value) { owner._autoAuthLocalhost = value; },
      get v11Bindings() { return owner.v11Bindings; }, set v11Bindings(value) { owner.v11Bindings = value; },
      get _exclusiveEgressPostureProvider() { return owner._exclusiveEgressPostureProvider; }, set _exclusiveEgressPostureProvider(value) { owner._exclusiveEgressPostureProvider = value; },
      get injectedFleetRoster() { return owner.injectedFleetRoster; }, set injectedFleetRoster(value) { owner.injectedFleetRoster = value; },
      get injectedResolvePinnedProducerKey() { return owner.injectedResolvePinnedProducerKey; }, set injectedResolvePinnedProducerKey(value) { owner.injectedResolvePinnedProducerKey = value; },
      get injectedProducerKeyExpectedButUnavailable() { return owner.injectedProducerKeyExpectedButUnavailable; }, set injectedProducerKeyExpectedButUnavailable(value) { owner.injectedProducerKeyExpectedButUnavailable = value; },
      get injectedResolveEnforcementAvailability() { return owner.injectedResolveEnforcementAvailability; }, set injectedResolveEnforcementAvailability(value) { owner.injectedResolveEnforcementAvailability = value; },
      get _parked() { return owner._parked; }, set _parked(value) { owner._parked = value; },
      get unlockHandler() { return owner.unlockHandler; }, set unlockHandler(value) { owner.unlockHandler = value; },
      get approvalAggregator() { return owner.approvalAggregator; }, set approvalAggregator(value) { owner.approvalAggregator = value; },
      get distressInbox() { return owner.distressInbox; }, set distressInbox(value) { owner.distressInbox = value; },
      get unifiedInboxBridge() { return owner.unifiedInboxBridge; }, set unifiedInboxBridge(value) { owner.unifiedInboxBridge = value; },
      get unifiedInboxRetentionPolicy() { return owner.unifiedInboxRetentionPolicy; }, set unifiedInboxRetentionPolicy(value) { owner.unifiedInboxRetentionPolicy = value; },
      get unifiedInboxRetentionPolicyStore() { return owner.unifiedInboxRetentionPolicyStore; }, set unifiedInboxRetentionPolicyStore(value) { owner.unifiedInboxRetentionPolicyStore = value; },
      get unifiedInboxPrefsStore() { return owner.unifiedInboxPrefsStore; }, set unifiedInboxPrefsStore(value) { owner.unifiedInboxPrefsStore = value; },
      get unifiedInboxFortressId() { return owner.unifiedInboxFortressId; }, set unifiedInboxFortressId(value) { owner.unifiedInboxFortressId = value; },
      get unifiedInboxIdentityId() { return owner.unifiedInboxIdentityId; }, set unifiedInboxIdentityId(value) { owner.unifiedInboxIdentityId = value; },
      get featureFaultRaiser() { return owner.featureFaultRaiser; }, set featureFaultRaiser(value) { owner.featureFaultRaiser = value; },
      get resolveTrustAnchor() { return owner.resolveTrustAnchor; },
      get _addrInUse() { return owner._addrInUse; }, set _addrInUse(value) { owner._addrInUse = value; },
      get auditedRequests() { return owner.auditedRequests; },
      get decisionAudit() { return owner.decisionAudit; },
      closedApproval: (...args) => owner.closedApproval(...args),
      pruneClosedApprovals: (...args) => owner.pruneClosedApprovals(...args),
      rememberClosedApproval: (...args) => owner.rememberClosedApproval(...args),
      setDependencies: (...args) => owner.setDependencies(...args),
      setStandaloneMode: (...args) => owner.setStandaloneMode(...args),
      setParked: (...args) => owner.setParked(...args),
      isParked: (...args) => owner.isParked(...args),
      setUnlockHandler: (...args) => owner.setUnlockHandler(...args),
      setV11Bindings: (...args) => owner.setV11Bindings(...args),
      listCharterApprovals: (...args) => owner.listCharterApprovals(...args),
      getCharterApproval: (...args) => owner.getCharterApproval(...args),
      setApprovalAggregator: (...args) => owner.setApprovalAggregator(...args),
      setDistressInbox: (...args) => owner.setDistressInbox(...args),
      setUnifiedInbox: (...args) => owner.setUnifiedInbox(...args),
      buildFeatureHealthPanelForRaise: (...args) => owner.buildFeatureHealthPanelForRaise(...args),
      evaluateFeatureFaults: (...args) => owner.evaluateFeatureFaults(...args),
      dispatchApprovalInbox: (...args) => owner.dispatchApprovalInbox(...args),
      dispatchDistress: (...args) => owner.dispatchDistress(...args),
      dispatchUnifiedInbox: (...args) => owner.dispatchUnifiedInbox(...args),
      dispatchV11: (...args) => owner.dispatchV11(...args),
      dispatchPosture: (...args) => owner.dispatchPosture(...args),
      dispatchRootPosture: (...args) => owner.dispatchRootPosture(...args),
      countBridgeCommitments: (...args) => owner.countBridgeCommitments(...args),
      ensureProducerKeyLoaded: (...args) => owner.ensureProducerKeyLoaded(...args),
      resolveVaultProvisionClaimed: (...args) => owner.resolveVaultProvisionClaimed(...args),
      resolveEnforcementAvailability: (...args) => owner.resolveEnforcementAvailability(...args),
      livenessSource: (...args) => owner.livenessSource(...args),
      setExclusiveEgressPostureProvider: (...args) => owner.setExclusiveEgressPostureProvider(...args),
      resolveExclusiveEgressPosture: (...args) => owner.resolveExclusiveEgressPosture(...args),
      resolveProtectionClaimSubject: (...args) => owner.resolveProtectionClaimSubject(...args),
      setAutoAuthLocalhost: (...args) => owner.setAutoAuthLocalhost(...args),
      isLoopbackRequest: (...args) => owner.isLoopbackRequest(...args),
      isRemoteBinding: (...args) => owner.isRemoteBinding(...args),
      addrInUse: (...args) => owner.addrInUse(...args),
      start: (...args) => owner.start(...args),
      startHttpServer: (...args) => owner.startHttpServer(...args),
      stop: (...args) => owner.stop(...args),
      stopHttpServer: (...args) => owner.stopHttpServer(...args),
      requestApproval: (...args) => owner.requestApproval(...args),
      recordOwnedApproval: (...args) => owner.recordOwnedApproval(...args),
      denyAuth: (...args) => owner.denyAuth(...args),
      hasOperatorBearer: (...args) => owner.hasOperatorBearer(...args),
      resolveAuthAdmission: (...args) => owner.resolveAuthAdmission(...args),
      checkAuth: (...args) => owner.checkAuth(...args),
      isAuthenticated: (...args) => owner.isAuthenticated(...args),
      parseCookie: (...args) => owner.parseCookie(...args),
      createSession: (...args) => owner.createSession(...args),
      validateSession: (...args) => owner.validateSession(...args),
      cleanupSessions: (...args) => owner.cleanupSessions(...args),
      getRemoteAddr: (...args) => owner.getRemoteAddr(...args),
      rateLimitKey: (...args) => owner.rateLimitKey(...args),
      isLoopbackAddr: (...args) => owner.isLoopbackAddr(...args),
      rateLimitPolicy: (...args) => owner.rateLimitPolicy(...args),
      checkRateLimit: (...args) => owner.checkRateLimit(...args),
      pruneRateLimits: (...args) => owner.pruneRateLimits(...args),
      handleRequest: (...args) => owner.handleRequest(...args),
      continueHandleRequest: (...args) => owner.continueHandleRequest(...args),
      handleLegacyRequest: (...args) => owner.handleLegacyRequest(...args),
      handleSessionExchange: (...args) => owner.handleSessionExchange(...args),
      handleUnlockRequest: (...args) => owner.handleUnlockRequest(...args),
      serveLoginPage: (...args) => owner.serveLoginPage(...args),
      serveDashboard: (...args) => owner.serveDashboard(...args),
      serveFortressView: (...args) => owner.serveFortressView(...args),
      enableFortressView: (...args) => owner.enableFortressView(...args),
      broadcastProxyCall: (...args) => owner.broadcastProxyCall(...args),
      handleSSE: (...args) => owner.handleSSE(...args),
      handleDashboardStream: (...args) => owner.handleDashboardStream(...args),
      buildAggregatorSources: (...args) => owner.buildAggregatorSources(...args),
      handleSnapshot: (...args) => owner.handleSnapshot(...args),
      handleStatus: (...args) => owner.handleStatus(...args),
      handlePendingList: (...args) => owner.handlePendingList(...args),
      writeFoldedJSON: (...args) => owner.writeFoldedJSON(...args),
      handleFleetRosterRead: (...args) => owner.handleFleetRosterRead(...args),
      handleAuditLog: (...args) => owner.handleAuditLog(...args),
      expireApproval: (...args) => owner.expireApproval(...args),
      resolveApprovalDecision: (...args) => owner.resolveApprovalDecision(...args),
      handleDecision: (...args) => owner.handleDecision(...args),
      sendDecision: (...args) => owner.sendDecision(...args),
      handleIdentity: (...args) => owner.handleIdentity(...args),
      handleSovereigntyProfileGet: (...args) => owner.handleSovereigntyProfileGet(...args),
      handleSovereigntyProfileUpdate: (...args) => owner.handleSovereigntyProfileUpdate(...args),
      handleProxyServers: (...args) => owner.handleProxyServers(...args),
      handleProxyServersUpdate: (...args) => owner.handleProxyServersUpdate(...args),
      serveFleetSwitcher: (...args) => owner.serveFleetSwitcher(...args),
      broadcastSSE: (...args) => owner.broadcastSSE(...args),
      pendingApprovalRedactionCount: (...args) => owner.pendingApprovalRedactionCount(...args),
      redactLegacySSEDataForAdmission: (...args) => owner.redactLegacySSEDataForAdmission(...args),
      redactDashboardStreamDataForAdmission: (...args) => owner.redactDashboardStreamDataForAdmission(...args),
      broadcastAuditEntry: (...args) => owner.broadcastAuditEntry(...args),
      broadcastBaselineUpdate: (...args) => owner.broadcastBaselineUpdate(...args),
      broadcastToolCall: (...args) => owner.broadcastToolCall(...args),
      broadcastContextGateDecision: (...args) => owner.broadcastContextGateDecision(...args),
      broadcastProtectionStatus: (...args) => owner.broadcastProtectionStatus(...args),
      openInBrowser: (...args) => owner.openInBrowser(...args),
      createSessionUrl: (...args) => owner.createSessionUrl(...args),
      getBaseUrl: (...args) => owner.getBaseUrl(...args),
      get pendingCount() { return owner.pendingCount; },
      get clientCount() { return owner.clientCount; },
    };
    return this.helperContext;
  }
}
