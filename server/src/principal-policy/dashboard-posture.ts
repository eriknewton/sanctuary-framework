import { createHermesMemoryDashboardReader } from "../hermes-memory-bridge/dashboard-activity-reader.js";
import { isHermesMemoryPassageReadRoute, isHermesMemoryPostureReadRoute } from "../hermes-memory-bridge/dashboard-activity-contract.js";
import type { LivenessSurfaceSource } from "../castle-wall/liveness/surface-reader.js";
import { type IncomingMessage, type ServerResponse } from "node:http";
import { platform } from "node:os";
import { surfaceSourceFor } from "../castle-wall/liveness/surface-reader.js";
import { readPersistedCastleWallProvision } from "../castle-wall/provision-state.js";
import {
  DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
  queryMacOSEnforcementAvailability,
  type ResolvedEnforcementAvailability,
} from "../castle-wall/runtime/enforcement-availability.js";
import {
  loadFortressProducerKey,
  type ProducerKeyLoad
} from "../castle-wall/runtime/producer-signature.js";
import { resolveCastleWallSocketPath } from "../castle-wall/runtime/socket-path.js";
import { resolveProtectionSubjectFromFortressPath } from "../castle-wall/subject-binding.js";
import { livenessFortressId, productionHostClock } from "../cli/castle-wall-liveness-status.js";
import {
  respondWithBoundedDashboardRead
} from "../dashboard/read-response.js";
import {
  fortressIdFromStoragePath
} from "../dashboard/v1_1/wiring.js";
import { absentFleetRoster } from "./fleet-roster.js";
import { POSTURE_PRELUDE_BUDGET_MS } from "./panel-producer.js";
import { renderPostureHomeHTML } from "./posture-home-html.js";
import {
  buildHome,
  buildLockedAuditPostureUnavailableBody,
  handlePostureRoute,
  observeInjectedProducerKey,
  POSTURE_API_PREFIX,
  POSTURE_HOME_PATH,
  POSTURE_STREAM_PATH,
  reconcilePostureHomeJoiner,
  withPostureProducerKeys,
  type PostureRouteDeps
} from "./posture-routes.js";
import {
  failedExclusiveEgressStatus,
  type ExclusiveEgressStatus,
} from "./posture.js";
import { buildSovereigntyView } from "./sovereignty-view.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export async function dispatchPosture(this: DashboardContext, req: IncomingMessage, res: ServerResponse, url: URL, method: string): Promise<boolean> {
  if (isHermesMemoryPostureReadRoute(method, url.pathname)) {
    if (!this.credential) { this.denyAuth(res); return true; }
    if (isHermesMemoryPassageReadRoute(method, url.pathname) && !this.hasOperatorBearer(req)) {
      this.denyAuth(res);
      return true;
    }
    this.hermesMemoryReader ??= createHermesMemoryDashboardReader({
      ...this.config.hermes_memory_options,
      operatorStoragePath: () => {
        const configured = this.config.hermes_memory_options?.operatorStoragePath;
        return this._sanctuaryConfig?.storage_path ?? (typeof configured === "function" ? configured() : configured);
      },
    });
    return handlePostureRoute({ auditLog: null, originMachine: "local", hermesMemoryReader: this.hermesMemoryReader,
      livenessSource: this.livenessSource(), readFlightMap: this.readFlightMap, panelStore: this.panelStore, listAgents: () => [] }, req, res, url, method);
  }
  const originMachine =
    this.v11Bindings?.fortressId ??
    this.identityManager?.getPrimaryIdentityId() ??
    "local";
  const auditLog = this.auditLog ?? null;
  const buildDeps = async (): Promise<PostureRouteDeps> => {
    // Recognition precursor: resolve the composition render-gate flag via the
    // canonical resolver (default-off). The fortress config carries no composition
    // input today, so this resolves to the honest `false` default; when an input
    // is added later the same resolver picks it up without a shape change. This is
    // CONFIG, not evidence - the composition endpoint exposes only this boolean.
    const compositionEnabled =
      false;
    // Start ensureProducerKeyLoaded before withPostureProducerKeys on every request; cache reuse cannot suppress a repair check.
    // The load keeps admission until it settles; request timeouts retain no extra reactions on these loads.
    const startKeyLoad = () => {
      if (!this._postureKeyLoad) {
        this._postureKeyLoad = Promise.allSettled([
          () => this.ensureProducerKeyLoaded(),
        ].map(load => Promise.resolve().then(load))).then(loads => {
          if (loads.some(load => load.status === "rejected")) throw new Error("producer_key_load_failed");
        });
        const settle = (failed: boolean) => {
          this._postureKeyLoad = undefined;
          for (const finish of this.postureKeyLoadWaiters) finish(failed);
          this.postureKeyLoadWaiters.clear();
        };
        void this._postureKeyLoad.then(() => settle(false), () => settle(true));
      }
      return this._postureKeyLoad;
    };
    const keyLoad = startKeyLoad();
    const started = performance.now();
    const loadState = await new Promise<"settled" | "failed" | "timed_out">(resolve => {
      const finish = (failed: boolean) => {
        clearTimeout(timer);
        resolve(failed ? "failed" : "settled");
      };
      // POSTURE_PRELUDE_BUDGET_MS (aliased by POSTURE_PRODUCER_KEYS_BUDGET_MS in panel-producer.ts) bounds the current reload before capturing observations.
      // A reload completing after this budget reports unknown for this request, never the previous absence.
      const timer = setTimeout(() => {
        this.postureKeyLoadWaiters.delete(finish);
        resolve("timed_out");
      }, POSTURE_PRELUDE_BUDGET_MS);
      this.postureKeyLoadWaiters.add(finish);
    });
    const loadTimedOut = loadState === "timed_out" || performance.now() - started >= POSTURE_PRELUDE_BUDGET_MS;
    return {
      refreshStreamDeps: buildDeps,
      protectionRuntime: this.protectionRuntime,
      ...(loadTimedOut || loadState === "failed" ? {
        producerKeysStatus: {
          state: "unavailable" as const, completed_at: null, age_ms: null, budget_ms: POSTURE_PRELUDE_BUDGET_MS,
          reason: loadTimedOut ? "budget_exceeded" as const : "producer_failed" as const,
        }
      } : {}),
      auditLog,
      originMachine,
      readFlightMap: this.readFlightMap,
      panelStore: this.panelStore,
      livenessSource: this.livenessSource(),
      prepareProducerKeys: async () => {
        // This frame already observed the bounded current load; do not start another reload while shaping it.
        await keyLoad;
        return {
          brokerProducerKeyObservation: "absent",
          resolveBrokerPinnedProducerKey: () => null,
          resolvePinnedProducerKey: this.injectedResolvePinnedProducerKey ??
            (() => this._producerKeyLoad?.status === "present" ? this._producerKeyLoad.keyB64url : null),
          producerKeyObservation: this.injectedResolvePinnedProducerKey
            ? observeInjectedProducerKey(this.injectedResolvePinnedProducerKey, this.injectedProducerKeyExpectedButUnavailable) : this._producerKeyObservation,
        };
      },
      platform: (this.config.enforcement_platform ?? platform)(),
      ownerIdentityId: this.v11Bindings?.identityId,
      compositionEnabled,
      // Recognition panel (P5) impure sources, resolved lazily per request so
      // post-unlock wiring is observed. Both are LOCAL reads only: a count of
      // persisted bridge commitments, and the local attestation-store evidence
      // (COUNTS, never a score). They are only consulted when the route builds
      // the panel (composition-enabled); the panel is absent otherwise.
      countBridgeCommitments: () => this.countBridgeCommitments(),
      listAgents: () => this.v11Bindings?.hubService.listAgents() ?? [],
      listEnforcementRoster: () => this.v11Bindings?.hubService.listEnforcementRoster() ?? [],
      // Fleet federation is retired; absent is the default unless a local provider is injected.
      fleetRoster:
        this.injectedFleetRoster ?? (() => absentFleetRoster()),
      resolvePinnedProducerKey:
        this.injectedResolvePinnedProducerKey ??
        (() => (this._producerKeyLoad?.status === "present" ? this._producerKeyLoad.keyB64url : null)),
      // The retired broker has no producer; absence is known, not a failed key load.
      brokerProducerKeyObservation: "absent",
      resolveBrokerPinnedProducerKey: () => null,
      producerKeyObservation: loadTimedOut || loadState === "failed" ? "unknown" : this.injectedResolvePinnedProducerKey
        ? observeInjectedProducerKey(this.injectedResolvePinnedProducerKey, this.injectedProducerKeyExpectedButUnavailable)
        : this._producerKeyObservation,
      resolveProtectionClaimSubject: () =>
        this.resolveProtectionClaimSubject(true),
      resolveEnforcementAvailability:
        this.injectedResolveEnforcementAvailability ??
        (() => this.resolveEnforcementAvailability()),
      resolveVaultProvisionClaimed: () => this.resolveVaultProvisionClaimed(),
      resolveTrustAnchor: this.resolveTrustAnchor,
      // Wire the shared registry so the SSE live-refresh stream is available and
      // its concurrency cap is enforced server-wide. The stream reuses `buildHome`
      // (no new data, no new green paths) on a cadence plus a heartbeat.
      streamRegistry: this.postureStreamRegistry,
      // S5-P: the exclusive-egress posture provider (fail-closed resolve lives
      // in the route layer; this passes the raw provider through so post-wiring
      // is observed lazily per request). Null until S5-6 attaches a producer.
      ...(this._exclusiveEgressPostureProvider
        ? { exclusiveEgressPosture: this._exclusiveEgressPostureProvider }
        : {}),
    };
  };
  const sovereigntyView = url.pathname === "/api/sovereignty";
  if (method === "GET" && (sovereigntyView || url.pathname === `${POSTURE_API_PREFIX}/home`)) {
    if (auditLog === null) {
      res.writeHead(503, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify(buildLockedAuditPostureUnavailableBody(originMachine)));
      return true;
    }
    if (sovereigntyView) {
      return respondWithBoundedDashboardRead({
        route: "sovereignty", req, res, operation: "get_sovereignty",
        readFlights: this.readFlightMap,
        produce: async () => {
          const home = await buildHome(await buildDeps());
          return { status: 200, body: buildSovereigntyView(home.castle_wall, this._sanctuaryConfig !== null) };
        },
      });
    }
    return respondWithBoundedDashboardRead({
      route: "posture_home",
      req,
      res,
      operation: "get_posture_home",
      readFlights: this.readFlightMap,
      originMachine,
      reconciliation: { arrivalSequence: auditLog.currentInMemorySequence(), reconcile: reconcilePostureHomeJoiner },
      produce: async () => {
        // Observe the budgeted ensureProducerKeyLoaded pair before withPostureProducerKeys in buildHome.
        const deps = await buildDeps();
        const home = await buildHome(deps);
        return {
          status: 200,
          body: home,
        };
      },
    });
  }
  if (method === "GET" && url.pathname === POSTURE_STREAM_PATH) {
    // Stream admission and disconnect cleanup precede the bounded key wait, including the first frame.
    return handlePostureRoute({
      auditLog, originMachine, readFlightMap: this.readFlightMap, panelStore: this.panelStore,
      listAgents: () => this.v11Bindings?.hubService.listAgents() ?? [],
      streamRegistry: this.postureStreamRegistry, refreshStreamDeps: buildDeps,
      livenessSource: this.livenessSource(),
    }, req, res, url, method);
  }
  return handlePostureRoute(await withPostureProducerKeys(await buildDeps()), req, res, url, method);
}

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export function dispatchRootPosture(this: DashboardContext, req: IncomingMessage, res: ServerResponse, url: URL, method: string): boolean {
  // The SPA view routes whose static shell fetches its data client-side from
  // checkAuth-gated JSON routes: the posture shell (`/posture`) and the v1.1
  // dashboard SPA aliases (`/dashboard`, `/v1.1`). NOTE (default-flip): `/` is
  // NO LONGER a posture-shell path - it falls through to the v1.1 concierge.
  const isRoot = url.pathname === "/";
  // default-flip: when v1.1 bindings are wired (the production standalone
  // dashboard ALWAYS wires them), `/` serves the v1.1 concierge - so `/`
  // falls through to the v1.1 dispatch ladder and is treated here ONLY for the
  // remote-login affordance below. When v1.1 bindings are ABSENT (a degenerate
  // bare DashboardApprovalChannel, e.g. an isolated unit-test rig), there is
  // no concierge to fall through to, so `/` keeps serving the posture board
  // shell as the honest fallback rather than 404ing.
  const isRootServedAsShell = isRoot && !this.v11Bindings;
  const isPostureShellPath =
    url.pathname === POSTURE_HOME_PATH || isRootServedAsShell;
  const isV11SpaAlias =
    url.pathname === "/dashboard" ||
    url.pathname === "/v1.1" ||
    url.pathname === "/v1.1/";
  if (method !== "GET" || (!isPostureShellPath && !isV11SpaAlias && !isRoot)) {
    return false;
  }

  // C1 remote login affordance: these shells are STATIC pages that fetch
  // `/api/posture/*` (and the v1.1 hub API) client-side for every byte of
  // data, and those JSON routes stay behind checkAuth.
  //
  // On a LOOPBACK bind the static shell is served tokenless BY DESIGN (the
  // `/` == `/posture` one-surface contract): a local operator either has
  // loopback auto-auth after a terminal unlock, or pastes a token into the
  // shell's own client-side flow, so `/` must keep serving the shell. That
  // local contract is left exactly as-is.
  //
  // On a REMOTE (non-loopback) bind there is NO loopback auto-auth, so an
  // unauthenticated browser's every data fetch 401s and the shell renders
  // empty with NO way to enter a token (the drill defect). So ONLY for a
  // remote binding, when an auth token is required AND this caller is not yet
  // authenticated, serve the login page (the SAME page `/v1.0` already serves
  // for its unauthenticated branch) so the operator gets a token box. This is
  // purely a presentation affordance: it adds NO new auth path and weakens
  // nothing - the data routes still require a valid token; this only OFFERS
  // the login box instead of a blank shell. An already-authenticated remote
  // caller (`isAuthenticated` true: bearer/session/cookie) falls through to
  // the shell.
  if (
    this.isRemoteBinding() &&
    this.credential &&
    !this.isAuthenticated(req, url)
  ) {
    this.serveLoginPage(res);
    return true;
  }

  // Authenticated (or no-auth) case: only the posture shell is owned here.
  // The v1.1 SPA aliases keep their existing v1.1 HTML handler - fall through
  // to dispatchV11 unchanged so authenticated `/dashboard` + `/v1.1` behavior
  // does not change.
  if (!isPostureShellPath) {
    return false;
  }
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-cache",
  });
  res.end(renderPostureHomeHTML());
  return true;
}

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export async function countBridgeCommitments(this: DashboardContext): Promise<number | undefined> {
  if (!this.storage) return undefined;
  const entries = await this.storage.list("_bridge");
  return entries.length;
}

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export async function ensureProducerKeyLoaded(this: DashboardContext): Promise<void> {
  // Already loaded a real key → stable, never re-read.
  if (this._producerKeyLoad?.status === "present") return;
  const storagePath = this._sanctuaryConfig?.storage_path;
  if (typeof storagePath !== "string" || storagePath.length === 0) {
    // No configured path proves nothing about a pinned key; only ENOENT can establish absence.
    this._producerKeyLoad = undefined;
    this._producerKeyObservation = "unknown";
    return;
  }
  let load: ProducerKeyLoad;
  try {
    load = await loadFortressProducerKey(
      storagePath,
      this.config.producer_key_load_options,
    );
  } catch {
    // Defensive: loadFortressProducerKey already converts I/O failures into a
    // status, but never let an unexpected throw reach the request path.
    load = { status: "unreadable", reason: "producer_key_load_threw" };
  }
  // Only `present` is a permanent cache (the `status === "present"` guard
  // above short-circuits future loads). `unreadable` is stored so THIS request
  // fails honestly, and `absent` is stored as undefined - both are re-evaluated
  // on the next request. The named observation retains absence separately from the key cache, so a post-provision write (or a fixed permission) is
  // always picked up.
  this._producerKeyLoad = load.status === "absent" ? undefined : load;
  this._producerKeyObservation = load.status;
}

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export async function resolveVaultProvisionClaimed(this: DashboardContext): Promise<boolean> {
  const storagePath = this._sanctuaryConfig?.storage_path;
  if (typeof storagePath !== "string" || storagePath.length === 0) return false;
  const claim = await readPersistedCastleWallProvision(storagePath);
  return claim.state !== "absent";
}

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export async function resolveEnforcementAvailability(this: DashboardContext): Promise<ResolvedEnforcementAvailability> {
  if ((this.config.enforcement_platform ?? platform)() !== "darwin") {
    return {
      status: "undetermined" as const,
      reason: "not_macos",
      observed_at: null,
      freshness_window_ms: DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
      active_connection_count: 0,
    };
  }
  const storagePath = this._sanctuaryConfig?.storage_path;
  if (typeof storagePath !== "string" || storagePath.length === 0) {
    return {
      status: "undetermined" as const,
      reason: "storage_path_unavailable",
      observed_at: null,
      freshness_window_ms: DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
      active_connection_count: 0,
    };
  }
  const socketPath = resolveCastleWallSocketPath({
    platform: "darwin",
    fortressPath: storagePath,
  }).path;
  try {
    return await queryMacOSEnforcementAvailability(socketPath);
  } catch (error) {
    return {
      status: "undetermined" as const,
      reason: `availability_query_failed:${error instanceof Error ? error.message : String(error)
        }`,
      observed_at: null,
      freshness_window_ms: DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
      active_connection_count: 0,
    };
  }
}

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export function livenessSource(this: DashboardContext): LivenessSurfaceSource {
  const path = this._sanctuaryConfig?.storage_path ?? "";
  return surfaceSourceFor(this._sanctuaryConfig ?? this, path, livenessFortressId(path), productionHostClock);
}

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export async function resolveExclusiveEgressPosture(this: DashboardContext): Promise<ExclusiveEgressStatus | null> {
  const provider = this._exclusiveEgressPostureProvider;
  if (!provider) return null;
  try {
    return await provider();
  } catch (err) {
    return failedExclusiveEgressStatus(
      err instanceof Error ? err.message : String(err),
    );
  }
}

/** Channel-owned posture handler; admission and lifetime remain with the channel. */
export async function resolveProtectionClaimSubject(this: DashboardContext, requireCurrentRead = false): Promise<string | null> {
  const storagePath = this._sanctuaryConfig?.storage_path;
  if (storagePath === undefined || storagePath.length === 0) return null;
  const fortressId =
    this.v11Bindings?.fortressId ?? fortressIdFromStoragePath(storagePath);
  const observation = await resolveProtectionSubjectFromFortressPath(storagePath, fortressId);
  // The posture panel must distinguish a failed read from a successfully observed absent binding.
  if (requireCurrentRead && ["unreadable", "malformed_json", "invalid_descriptor"].includes(observation.status)) {
    throw new Error("Protection subject observation unavailable");
  }
  return observation.subject;
}
