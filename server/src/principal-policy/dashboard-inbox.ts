import { type IncomingMessage, type ServerResponse } from "node:http";
import { dispatchV11Request } from "../dashboard/v1_1/dispatch.js";
import {
  handleDistressRoute
} from "../distress/inbox-route.js";
import {
  handleApprovalInboxRoute
} from "./approval-aggregator-routes.js";
import { buildFeatureHealthPanel } from "./feature-health.js";
import {
  handleUnifiedInboxRoute
} from "./unified-inbox-routes.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned inbox handler; admission and lifetime remain with the channel. */
export async function buildFeatureHealthPanelForRaise(this: DashboardContext): Promise<
  Awaited<ReturnType<typeof buildFeatureHealthPanel>>
> {
  if (this.auditLog === null) {
    throw new Error("feature-health raise: audit log unavailable");
  }
  await this.ensureProducerKeyLoaded();
  const load = this._producerKeyLoad;
  const originMachine =
    this.v11Bindings?.fortressId ??
    this.identityManager?.getPrimaryIdentityId() ??
    "local";
  const auditLog = this.auditLog;
  // S5-P (codex MED fix): thread the SAME fail-closed exclusive-egress
  // snapshot every other feature-health consumer uses, so the fault-raise
  // panel's `castle_wall_egress` row agrees with the rendered dashboard row
  // (both compute `coarse_only` when the exclusive stack is down). This keeps
  // the raise path's transition memory consistent with what the operator
  // sees; `coarse_only` is not in the silent-off set, so it never spuriously
  // raises an OS notification (coarse-only stays loud on the surface, not a
  // notification - the ratified tight fault-class set is unchanged).
  const exclusiveEgress = await this.resolveExclusiveEgressPosture();
  const protectionClaimSubject = await this.resolveProtectionClaimSubject();
  const enforcementAvailability = await this.resolveEnforcementAvailability();
  return auditLog.runEagerReads(() =>
    buildFeatureHealthPanel({
      auditLog,
      originMachine,
      includePluginRows: true,
      platform: process.platform,
      enforcementAvailability,
      pinnedProducerKeyB64url:
        load?.status === "present" ? load.keyB64url : null,
      ...(load?.status === "unreadable"
        ? { producerKeyExpectedButUnavailable: true }
        : {}),
      ...(exclusiveEgress !== null ? { exclusiveEgress } : {}),
      protectionClaimSubject,
    }),
  );
}

/** Channel-owned inbox handler; admission and lifetime remain with the channel. */
export async function evaluateFeatureFaults(this: DashboardContext): Promise<void> {
  if (!this.featureFaultRaiser) return;
  await this.featureFaultRaiser.evaluate();
}

/** Channel-owned inbox handler; admission and lifetime remain with the channel. */
export async function dispatchApprovalInbox(this: DashboardContext, req: IncomingMessage, res: ServerResponse): Promise<boolean> {
  if (!this.approvalAggregator) return false;
  const method = (req.method ?? "GET").toUpperCase();
  if (method === "GET" || method === "HEAD") {
    const url = new URL(
      req.url ?? "/",
      `http://${req.headers.host || "localhost"}`,
    );
    if (
      !this.checkAuth(req, url, res, {
        allowSession: true,
        denyLoopbackAutoAuth: true,
      })
    ) {
      // checkAuth wrote the 401 itself. Return true so the caller does not
      // fall through to handleLegacyRequest and answer a second time.
      return true;
    }
  }
  return handleApprovalInboxRoute(
    {
      authConfig: {
        loopbackAutoAuth: this._autoAuthLocalhost,
        ...(this.credential !== undefined ? { authToken: this.credential } : {}),
      },
      aggregator: this.approvalAggregator,
      operatorId: this.identityManager?.getPrimaryIdentityId() ?? undefined,
    },
    req,
    res,
  );
}

/** Channel-owned inbox handler; admission and lifetime remain with the channel. */
export async function dispatchDistress(this: DashboardContext, req: IncomingMessage, res: ServerResponse): Promise<boolean> {
  if (!this.distressInbox) return false;
  // SECURITY (codex round-1 HIGH): authenticate through the dashboard's own
  // checkAuth - the SAME gate the `/api/audit-log` route uses, which already
  // serves every distress envelope. This honors bearer token AND the login
  // session cookie (the route-helper's authMiddleware checks neither cookie),
  // so the operator's browser works and a tokenless non-browser caller is
  // 401'd. checkAuth writes the 401 itself when it fails.
  const url = new URL(req.url ?? "/", `http://${req.headers.host || "localhost"}`);
  if (!this.checkAuth(req, url, res, { allowSession: true })) return true;
  return handleDistressRoute({ inbox: this.distressInbox }, req, res);
}

/** Channel-owned inbox handler; admission and lifetime remain with the channel. */
export async function dispatchUnifiedInbox(this: DashboardContext, req: IncomingMessage, res: ServerResponse): Promise<boolean> {
  if (!this.unifiedInboxBridge) return false;
  return handleUnifiedInboxRoute(
    {
      authConfig: {
        loopbackAutoAuth: this._autoAuthLocalhost,
        ...(this.credential !== undefined ? { authToken: this.credential } : {}),
      },
      bridge: this.unifiedInboxBridge,
      ...(this.unifiedInboxRetentionPolicy
        ? { retentionPolicy: this.unifiedInboxRetentionPolicy }
        : {}),
      ...(this.unifiedInboxRetentionPolicyStore
        ? { retentionPolicyStore: this.unifiedInboxRetentionPolicyStore }
        : {}),
      ...(this.unifiedInboxPrefsStore
        ? { prefsStore: this.unifiedInboxPrefsStore }
        : {}),
      readFlightMap: this.readFlightMap,
      ...(this.auditLog
        ? { auditLog: this.auditLog }
        : {}),
      ...(this.unifiedInboxIdentityId
        ? { identityId: this.unifiedInboxIdentityId }
        : {}),
      ...(this.unifiedInboxFortressId
        ? { fortressId: this.unifiedInboxFortressId }
        : {}),
    },
    req,
    res,
  );
}

/** Channel-owned inbox handler; admission and lifetime remain with the channel. */
export async function dispatchV11(this: DashboardContext, req: IncomingMessage, res: ServerResponse, url: URL, method: string): Promise<boolean> {
  if (!this.v11Bindings) return false;
  return dispatchV11Request(
    {
      bindings: this.v11Bindings,
      ...(this.credential !== undefined ? { authToken: this.credential } : {}),
      loopbackAutoAuth: this._autoAuthLocalhost,
    },
    req,
    res,
    url,
    method,
  );
}
