import type { HermesMemoryDashboardReader } from "../hermes-memory-bridge/dashboard-activity-contract.js";
import type { PosturePanelStore } from "./panel-producer.js";
import type { ClosedCharterApproval } from "../hub/charter-approval-bridge.js";
import type { LiveEventRelay } from "../dashboard/live-event-relay.js";
import type { LivenessSurfaceSource } from "../castle-wall/liveness/surface-reader.js";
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
import {
  type AggregatorSources
} from "../dashboard/aggregator.js";
import {
  type DashboardReadFlightMap
} from "../dashboard/read-response.js";
import { type TrustAnchorResolver } from "../dashboard/trust-anchor-observer.js";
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
import type { BaselineTracker } from "./baseline.js";
import { DashboardAuthAdmission, DashboardConfig, DashboardSession, DashboardStreamEvent, PendingRequest, RateLimitClass, RateLimitEntry, SSEClient, UnlockCredential } from "./dashboard-contracts.js";
import { DecisionAudit } from "./decision-audit.js";
import { FeatureFaultRaiser } from "./feature-fault-raise.js";
import { buildFeatureHealthPanel } from "./feature-health.js";
import { type FleetRoster } from "./fleet-roster.js";
import {
  type ProducerKeyObservation
} from "./posture-routes.js";
import {
  type PostureStreamRegistry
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

/** Internal ports shared by dashboard route helpers; the channel supplies live accessors. */
export interface DashboardContext {
  hermesMemoryReader?: HermesMemoryDashboardReader;
  config: Omit<DashboardConfig, "auth_token">;
  /**
   * Shared active-stream registry for the posture SSE live-refresh endpoint
   * (`/api/posture/stream`). One per server instance so the concurrency cap is
   * enforced across every open stream. Created eagerly (cheap) so the live
   * stream is available as soon as the dashboard serves the posture surface.
   */
  postureStreamRegistry: PostureStreamRegistry;
  panelStore: PosturePanelStore;
  readFlightMap: DashboardReadFlightMap;
  pending: Map<string, PendingRequest>;
  closedHolds: Map<string, ClosedCharterApproval>;
  sseClients: Map<SSEClient, DashboardAuthAdmission>;
  dashboardStreamClients: Map<SSEClient, DashboardAuthAdmission>;
  readonly createLiveRelay: () => LiveEventRelay;
  liveRelay: LiveEventRelay;
  httpServer: | ReturnType<typeof createHttpServer>
  | ReturnType<typeof createHttpsServer>
  | null;
  startPromise: Promise<void> | null;
  stopPromise: Promise<void> | null;
  policy: PrincipalPolicy | null;
  baseline: BaselineTracker | null;
  auditLog: AuditLog | null;
  identityManager: IdentityManager | null;
  stateStore: ProtectionRuntimeSources["stateStore"];
  responseScreen: ProtectionRuntimeSources["responseScreen"];
  currentSessionBinding: ProtectionRuntimeSources["currentSessionBinding"];
  protectionRuntime: () => ProtectionRuntimeSources;
  /**
   * Storage backend, injected for the Recognition panel (P5) so the dashboard
   * can list persisted Concordia-bridge commitments (`storage.list("_bridge")`)
   * and read the local attestation store for reputation EVIDENCE (counts, not a
   * score). Optional: when absent (standalone / un-wired), the Recognition panel
   * falls back to audit-event counts and a `null` (amber) reputation row. Never
   * used to fetch any external reputation score - there is no such path.
   */
  storage: StorageBackend | null;
  _sanctuaryConfig: SanctuaryConfig | null;
  profileStore: SovereigntyProfileStore | null;
  clientManager: ClientManager | null;
  /**
   * Cached read-side producer-key load result (Slice R + Slice P). `undefined` =
   * not yet loaded; otherwise a three-state {@link ProducerKeyLoad}:
   *   - `present`    → the loaded base64url key (cached permanently; the pinned
   *                    anchor is stable for a fortress).
   *   - `absent`     → no key file (channel basis, the honest macOS / pre-provision
   *                    default). NOT cached permanently: a later request re-checks
   *                    so a post-provision write is picked up (codex MEDIUM #4).
   *   - `unreadable` → a key is EXPECTED but could not be loaded; the reader fails
   *                    HONESTLY (degraded, never green) rather than dropping to the
   *                    channel basis. Also re-checked next request.
   * Loaded from the SAME canonical path the daemon publishes and the consumer
   * pins (`<storage_path>/policy/egress/audit-producer.pub`, via
   * `loadFortressProducerKey`), so the reader never uses a weaker basis than the
   * consumer wrote with (Slice P single-source contract).
   */
  _producerKeyLoad: ProducerKeyLoad | undefined;
  _postureKeyLoad: Promise<void> | undefined;
  postureKeyLoadWaiters: Set<(failed: boolean) => void>;
  _producerKeyObservation: ProducerKeyObservation;
  loginHTML: string;
  credential: OperatorCredential | undefined;
  useTLS: boolean;
  /** Session TTL: longer for localhost, shorter for remote */
  sessionTTLMs: number;
  /** SEC-012: Short-lived session store. Sessions replace URL query tokens. */
  sessions: Map<string, DashboardSession>;
  sessionCleanupTimer: ReturnType<typeof setInterval> | null;
  /** Rate limiting: per-IP request tracking */
  rateLimits: Map<string, RateLimitEntry>;
  /** Whether the dashboard is running in standalone mode (no MCP server) */
  _standaloneMode: boolean;
  /**
   * v0.10.2: when set, requests from loopback addresses (127.0.0.1 / ::1)
   * are treated as authenticated without requiring a Bearer token or
   * dashboard session cookie. Only the `startStandaloneDashboard` boot
   * path enables this, and ONLY after the supplied passphrase successfully
   * decrypts at least one stored identity - proving the caller already
   * holds the primary secret that protects every piece of Sanctuary state.
   *
   * Rationale: the dashboard auth token is a dashboard-access credential
   * layered on top of the master-key unlock. Once the operator has already
   * presented the passphrase on the command line (terminal-side auth), a
   * second login prompt in the auto-opened browser just trains users to
   * paste secrets into web forms - the exact habit Sanctuary exists to
   * discourage. Remote (non-loopback) callers still require the bearer
   * token, so this is a localhost-only ergonomics unlock, not a network
   * policy change.
   *
   * SCOPE LIMIT (loopback-no-autoauth-for-approvals): this unlock covers
   * read-only and local-dashboard convenience routes ONLY. It does NOT
   * cover the human-approval ACTION or operator-state mutation. Every
   * state-changing decision/mutation route always requires the operator
   * bearer token regardless of origin, even on loopback with auto-auth
   * enabled. The covered routes include:
   *   - POST `/api/approve/:id`, POST `/api/deny/:id` (legacy dashboard)
   *   - POST `/api/unlock`, `/api/sovereignty-profile`, `/api/proxy/servers`
   *   - POST `/api/hub/inbox/:id/{approve,deny}` (v1.1 hub inbox)
   *   - POST `/api/approval-inbox/:id/{approve,deny}` (cross-harness)
   *   - POST `/api/inbox/unified/:id/resolve` (unified inbox)
   * In the MCP threat model the wrapped agent is co-resident with the
   * operator and shares the loopback interface, so loopback origin is not
   * a proxy for operator identity; without this carve-out a co-resident
   * agent holding any loopback-HTTP primitive could self-approve its own
   * Tier-1 operation and defeat the human approval gate. The router-level
   * routes opt in via `authMiddleware(..., {requireToken:true})`; the
   * legacy dashboard routes pass `requireToken` to {@link checkAuth}.
   */
  _autoAuthLocalhost: boolean;
  /**
   * v1.1 routes (dashboard HTML at /v1.1, hub API at /api/hub/*) are
   * mounted additively when set. `/` is the posture shell; `/dashboard`
   * and `/v1.1` remain v1.1 SPA compatibility aliases.
   */
  v11Bindings: V11Bindings | null;
  /** S5-P exclusive-egress posture provider (S5-6's arming-wiring producer; null while detached). */
  _exclusiveEgressPostureProvider: | (() => Promise<ExclusiveEgressStatus | null> | ExclusiveEgressStatus | null)
  | null;
  /** Injected read-only fleet-roster provider; overrides the live federation-daemon roster when set. */
  injectedFleetRoster: | (() => FleetRoster | Promise<FleetRoster>)
  | null;
  /** Injected pinned-producer-key resolver; overrides the config-path producer-key load when set. */
  injectedResolvePinnedProducerKey: (() => string | null) | null;
  /** Injected fail-honest flag paired with the injected producer-key resolver. */
  injectedProducerKeyExpectedButUnavailable: boolean;
  /** Injected enforcement-availability resolver; overrides the castle.sock query when set. */
  injectedResolveEnforcementAvailability: | (() =>
    | Promise<ResolvedEnforcementAvailability>
    | ResolvedEnforcementAvailability)
  | null;
  /**
   * Slice 2 (park-not-exit): true when this dashboard booted WITHOUT a master
   * key under the supervised LaunchAgent path (`--allow-park`). A parked
   * dashboard binds the listener, answers `/api/health` (`ok:true`), reports
   * `/api/readiness` `ready:"locked"` (the identity manager is absent), serves
   * the unlock door, and serves NO protected state (no master-key-derived deps
   * are constructed). It is flipped to false by a successful in-process unlock.
   * Internal only: the wire contract for readiness stays exactly Slice 1b's
   * `ready:"locked"` whether parked or merely deps-detached.
   */
  _parked: boolean;
  /**
   * Slice 2 (park-not-exit): the in-process unlock handler. Set by the
   * standalone boot path (`setUnlockHandler`) when park is enabled. Given an
   * operator-supplied credential, it re-runs the SAME `establishMaster` the
   * boot path runs and wires the unlocked deps through `setDependencies` etc.
   * Returns `true` on a successful unlock (readiness flips to `serving`),
   * `false` on a credential that fails to unlock the fortress (the process
   * stays parked, fail-closed). It NEVER reveals which rule/tier failed
   * (invariant 7) and NEVER weakens establishMaster.
   *
   * CUSTODY: the unlock endpoint that calls this requires the operator bearer
   * token EVEN ON LOOPBACK (the strictest option, like the approval-decision
   * routes) so a co-resident agent sharing the loopback interface cannot
   * self-unlock the fortress. See `handleUnlockRequest`.
   */
  unlockHandler: ((credential: UnlockCredential) => Promise<boolean>) | null;
  /**
   * v1.3 WP-V1.3-10 Cross-Harness Approval Inbox aggregator. Mounted
   * additively at `/api/approval-inbox/*` when set. Legacy approval
   * routes at `/api/approvals/:id/(allow|deny)` continue to serve. The
   * aggregator is a passive subscriber to the gate; the routes here are
   * the operator-facing query / decision surface.
   */
  approvalAggregator: ApprovalAggregator | null;
  /**
   * HABEAS PORT distress inbox. Mounted additively at `/api/distress/*`
   * when set; read-only against the operator-readable distress inbox the
   * local listener (127.0.0.1:8741) populates. No write/delete surface.
   */
  distressInbox: DistressInbox | null;
  unifiedInboxBridge: UnifiedInboxBridge | null;
  unifiedInboxRetentionPolicy: UnifiedInboxRetentionPolicy | null;
  unifiedInboxRetentionPolicyStore: UnifiedInboxRetentionPolicyStore | null;
  unifiedInboxPrefsStore: UnifiedInboxPrefsStore | null;
  unifiedInboxFortressId: string | null;
  unifiedInboxIdentityId: string | null;
  /**
   * Feature-health fault-raise driver (observability Slice: OS-notification raise
   * path). Built lazily when the unified-inbox bridge is wired, it recomputes the
   * feature-health panel from the SAME integrity-judged audit read the posture
   * surface uses and raises the 3 ratified fault classes to the inbox bridge,
   * deduped + rate-limited. Display-only: it feeds NOTHING back into enforcement.
   * Ticked on the unified-inbox scheduler's cadence via `evaluateFeatureFaults`.
   */
  featureFaultRaiser: FeatureFaultRaiser | null;
  resolveTrustAnchor: TrustAnchorResolver;
  /**
   * Slice 2 (single-owner): set true when `start()` was asked to treat
   * EADDRINUSE as a benign "another owner holds the port" outcome and the
   * bind failed with EADDRINUSE. The supervised boot path checks this and
   * exits 0 (only KeepAlive SuccessfulExit=false suppresses a restart;
   * unconditional KeepAlive=true restarts even a successful exit). Never set on the interactive path,
   * which keeps the loud operator message and a real reject/throw.
   */
  _addrInUse: boolean;
  auditedRequests: WeakSet<ApprovalRequest>;
  decisionAudit: DecisionAudit;
  closedApproval(id: string): import("../hub/charter-approval-bridge.js").ClosedCharterApproval | null;
  pruneClosedApprovals(): void;
  rememberClosedApproval(id: string, decision: "approve" | "deny", decided_by: "timeout" | "human" | "shutdown", decided_at: string): void;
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
  }): void;
  setStandaloneMode(standalone: boolean): void;
  setParked(parked: boolean): void;
  isParked(): boolean;
  setUnlockHandler(handler: ((credential: UnlockCredential) => Promise<boolean>) | null): void;
  setV11Bindings(bindings: V11Bindings | null): void;
  listCharterApprovals(limit: number): CharterApprovalRecord[];
  getCharterApproval(approvalId: string): CharterApprovalRecord | null;
  setApprovalAggregator(aggregator: ApprovalAggregator | null): void;
  setDistressInbox(inbox: DistressInbox | null): void;
  setUnifiedInbox(opts: {
    bridge: UnifiedInboxBridge | null;
    retentionPolicy?: UnifiedInboxRetentionPolicy | null;
    retentionPolicyStore?: UnifiedInboxRetentionPolicyStore | null;
    prefsStore?: UnifiedInboxPrefsStore | null;
    fortressId?: string | null;
    identityId?: string | null;
  }): void;
  buildFeatureHealthPanelForRaise(): Promise<
    Awaited<ReturnType<typeof buildFeatureHealthPanel>>
  >;
  evaluateFeatureFaults(): Promise<void>;
  dispatchApprovalInbox(req: IncomingMessage, res: ServerResponse): Promise<boolean>;
  dispatchDistress(req: IncomingMessage, res: ServerResponse): Promise<boolean>;
  dispatchUnifiedInbox(req: IncomingMessage, res: ServerResponse): Promise<boolean>;
  dispatchV11(req: IncomingMessage, res: ServerResponse, url: URL, method: string): Promise<boolean>;
  dispatchPosture(req: IncomingMessage, res: ServerResponse, url: URL, method: string): Promise<boolean>;
  dispatchRootPosture(req: IncomingMessage, res: ServerResponse, url: URL, method: string): boolean;
  countBridgeCommitments(): Promise<number | undefined>;
  ensureProducerKeyLoaded(): Promise<void>;
  resolveVaultProvisionClaimed(): Promise<boolean>;
  resolveEnforcementAvailability(): Promise<ResolvedEnforcementAvailability>;
  livenessSource(): LivenessSurfaceSource;
  setExclusiveEgressPostureProvider(provider:
    | (() => Promise<ExclusiveEgressStatus | null> | ExclusiveEgressStatus | null)
    | null): void;
  resolveExclusiveEgressPosture(): Promise<ExclusiveEgressStatus | null>;
  resolveProtectionClaimSubject(requireCurrentRead?: boolean): Promise<string | null>;
  setAutoAuthLocalhost(enabled: boolean): void;
  isLoopbackRequest(req: IncomingMessage): boolean;
  isRemoteBinding(): boolean;
  addrInUse(): boolean;
  start(opts?: {
    exitCleanOnAddrInUse?: boolean;
    silentAddrInUse?: boolean;
  }): Promise<void>;
  startHttpServer(opts?: {
    exitCleanOnAddrInUse?: boolean;
    silentAddrInUse?: boolean;
  }): Promise<void>;
  stop(): Promise<void>;
  stopHttpServer(): Promise<void>;
  requestApproval(request: ApprovalRequest): Promise<ApprovalResponse>;
  recordOwnedApproval(id: string, decision: "approve" | "deny", by: ApprovalResponse["decided_by"], recording?: (value: "recorded" | "pending" | "failed", attempt: string) => void): Promise<boolean>;
  denyAuth(res: ServerResponse): false;
  hasOperatorBearer(req: IncomingMessage): boolean;
  resolveAuthAdmission(req: IncomingMessage, url: URL, opts?: {
    requireToken?: boolean;
    allowSession?: boolean;
    denyLoopbackAutoAuth?: boolean;
  }): DashboardAuthAdmission | null;
  checkAuth(req: IncomingMessage, url: URL, res: ServerResponse, opts?: {
    requireToken?: boolean;
    allowSession?: boolean;
    denyLoopbackAutoAuth?: boolean;
  }): boolean;
  isAuthenticated(req: IncomingMessage, url: URL): boolean;
  parseCookie(req: IncomingMessage, name: string): string | null;
  createSession(): string;
  validateSession(sessionId: string): boolean;
  cleanupSessions(): void;
  getRemoteAddr(req: IncomingMessage): string;
  rateLimitKey(addr: string, aggregateIpv6: boolean): string;
  isLoopbackAddr(addr: string): boolean;
  rateLimitPolicy(type: RateLimitClass): {
    limit: number;
    exemptLoopback: boolean;
    aggregateIpv6: boolean;
  };
  checkRateLimit(req: IncomingMessage, res: ServerResponse, type: RateLimitClass): boolean;
  pruneRateLimits(now: number): void;
  handleRequest(req: IncomingMessage, res: ServerResponse): void;
  continueHandleRequest(req: IncomingMessage, res: ServerResponse, url: URL, method: string, _origin: string | undefined, _selfOrigin: string): void;
  handleLegacyRequest(req: IncomingMessage, res: ServerResponse, url: URL, method: string): void;
  handleSessionExchange(req: IncomingMessage, res: ServerResponse): void;
  handleUnlockRequest(req: IncomingMessage, res: ServerResponse): void;
  serveLoginPage(res: ServerResponse): void;
  serveDashboard(res: ServerResponse): void;
  serveFortressView(res: ServerResponse): void;
  enableFortressView(upstreamServerCount: number): void;
  broadcastProxyCall(data: {
    tool: string;
    server: string;
    decision: string;
    reason?: string;
    tier?: number;
    timestamp: string;
  }): void;
  handleSSE(req: IncomingMessage, res: ServerResponse, authAdmission: DashboardAuthAdmission): void;
  handleDashboardStream(req: IncomingMessage, res: ServerResponse, authAdmission: DashboardAuthAdmission): void;
  buildAggregatorSources(): Promise<AggregatorSources>;
  handleSnapshot(res: ServerResponse, authAdmission: DashboardAuthAdmission): void;
  handleStatus(res: ServerResponse): Promise<void>;
  handlePendingList(res: ServerResponse): void;
  writeFoldedJSON(res: ServerResponse, status: number, payload: unknown): void;
  handleFleetRosterRead(res: ServerResponse): Promise<void>;
  handleAuditLog(url: URL, res: ServerResponse): void;
  expireApproval(id: string): void;
  resolveApprovalDecision(id: string, decision: "approve" | "deny", recording?: (value: "recorded" | "pending" | "failed", attempt: string) => void): boolean | Promise<boolean>;
  handleDecision(id: string, decision: "approve" | "deny", res: ServerResponse): void;
  sendDecision(id: string, decision: "approve" | "deny", res: ServerResponse): Promise<void>;
  handleIdentity(res: ServerResponse): void;
  handleSovereigntyProfileGet(res: ServerResponse): void;
  handleSovereigntyProfileUpdate(req: IncomingMessage, res: ServerResponse): void;
  handleProxyServers(res: ServerResponse): void;
  handleProxyServersUpdate(req: IncomingMessage, res: ServerResponse): void;
  serveFleetSwitcher(res: ServerResponse): void;
  broadcastSSE(event: string, data: unknown): void;
  pendingApprovalRedactionCount(): number;
  redactLegacySSEDataForAdmission(event: string, data: unknown, authAdmission: DashboardAuthAdmission): unknown;
  redactDashboardStreamDataForAdmission(dashboardEvent: DashboardStreamEvent, authAdmission: DashboardAuthAdmission): unknown;
  broadcastAuditEntry(entry: {
    timestamp: string;
    layer: string;
    operation: string;
    identity_id: string;
  }): void;
  broadcastBaselineUpdate(): void;
  broadcastToolCall(data: {
    tool: string;
    tier: number;
    allowed: boolean;
    timestamp: string;
  }): void;
  broadcastContextGateDecision(data: {
    tool: string;
    fields_filtered: number;
    fields_total: number;
    action: string;
    timestamp: string;
  }): void;
  broadcastProtectionStatus(data: Record<string, unknown>): void;
  openInBrowser(url: string): void;
  createSessionUrl(): string;
  getBaseUrl(): string;
  readonly pendingCount: number;
  readonly clientCount: number;
}
