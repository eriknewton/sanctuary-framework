import { type IncomingMessage, type ServerResponse } from "node:http";
import { SANCTUARY_VERSION as PKG_VERSION } from "../config.js";
import {
  composeAggregatorSources,
  getProtectionSnapshot,
  redactPendingApprovalsForPositionOnly,
  redactPendingApprovalsFromSnapshotPayload,
  type AggregatorSources
} from "../dashboard/aggregator.js";
import {
  isHubApprovalPendingItem,
  pendingApprovalsRedactedMarker,
} from "../dashboard/pending-redaction.js";
import { logCaughtError } from "../http/error-envelope.js";
import { DASHBOARD_PROCESS_BOOT_ID, DashboardAuthAdmission, DashboardStreamEvent } from "./dashboard-contracts.js";
import { dashboardStreamEventForLegacyEvent } from "./dashboard-event-projection.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned stream handler; admission and lifetime remain with the channel. */
export function handleSSE(this: DashboardContext, req: IncomingMessage, res: ServerResponse, authAdmission: DashboardAuthAdmission): void {
  res.writeHead(200, {
    "Content-Type": "text/event-stream",
    "Cache-Control": "no-cache",
    "Connection": "keep-alive",
  });

  // Send initial state
  const initData: Record<string, unknown> = {};

  if (this.baseline) {
    initData.baseline = this.baseline.getProfile();
  }
  if (this.policy) {
    initData.policy = {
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

  // Send any current pending requests
  const pendingList = Array.from(this.pending.values()).map((p) => ({
    request_id: p.id,
    operation: p.request.operation,
    tier: p.request.tier,
    reason: p.request.reason,
    context: p.request.context,
    timestamp: p.request.timestamp,
  }));
  if (
    authAdmission === "loopback_position" &&
    pendingList.length > 0
  ) {
    initData.pending = [];
    Object.assign(initData, pendingApprovalsRedactedMarker(pendingList.length));
  } else if (pendingList.length > 0) {
    initData.pending = pendingList;
  }

  res.write(`event: init\ndata: ${JSON.stringify(initData)}\n\n`);

  this.sseClients.set(res, authAdmission);

  req.on("close", () => {
    this.sseClients.delete(res);
  });
}

/** Channel-owned stream handler; admission and lifetime remain with the channel. */
export function handleDashboardStream(this: DashboardContext, req: IncomingMessage, res: ServerResponse, authAdmission: DashboardAuthAdmission): void {
  this.buildAggregatorSources()
    .then((sources) => getProtectionSnapshot(sources))
    .then((snapshot) => {
      if (res.destroyed) return;
      res.writeHead(200, {
        "Content-Type": "text/event-stream",
        "Cache-Control": "no-cache, no-transform",
        "Connection": "keep-alive",
        "X-Accel-Buffering": "no",
      });
      const visibleSnapshot = authAdmission === "loopback_position"
        ? redactPendingApprovalsForPositionOnly(snapshot)
        : snapshot;
      res.write(`event: snapshot\ndata: ${JSON.stringify({ ...visibleSnapshot, server_boot_id: DASHBOARD_PROCESS_BOOT_ID })}\n\n`);

      this.dashboardStreamClients.set(res, authAdmission);
      const unsubscribeRelay = this.liveRelay.addSubscriber();
      const cleanup = (): void => {
        this.dashboardStreamClients.delete(res);
        unsubscribeRelay();
      };
      req.on("close", cleanup);
      res.on("close", cleanup);
      res.on("error", cleanup);
    })
    .catch((err) => {
      logCaughtError(
        err,
        { route: "/api/stream", operation: "dashboard_stream_snapshot" },
        { status: 500 },
      );
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "stream_failed" }));
      } else {
        res.end();
      }
    });
}

/** Channel-owned stream handler; admission and lifetime remain with the channel. */
export async function buildAggregatorSources(this: DashboardContext): Promise<AggregatorSources> {
  // Slice R + P: resolve the pinned producer key the SAME way dispatchPosture
  // does, so the dashboard hero shield arms the wall on the identical
  // cryptographic basis as /v1 G4. `present` → re-verify producer signatures
  // (a forged marker-only entry cannot arm green); `absent` → channel basis
  // (honest macOS / pre-provision); `unreadable` → fail honestly via
  // `producerKeyExpectedButUnavailable` (the shield goes amber, never green on
  // a weaker basis than the consumer wrote with).
  // Dashboard-fold PR-1: an injected producer-key resolver (setDependencies,
  // wrap-reuse path) overrides the config-path load; otherwise resolve the
  // key exactly as before. The injected pair preserves the fail-honest
  // contract: `producerKeyExpectedButUnavailable` forces amber, never green
  // on a weaker basis.
  let resolvePinnedProducerKey: () => string | null;
  let producerKeyExpectedButUnavailable: boolean;
  if (this.injectedResolvePinnedProducerKey) {
    resolvePinnedProducerKey = this.injectedResolvePinnedProducerKey;
    producerKeyExpectedButUnavailable =
      this.injectedProducerKeyExpectedButUnavailable;
  } else {
    await this.ensureProducerKeyLoaded();
    const load = this._producerKeyLoad;
    resolvePinnedProducerKey = () =>
      load?.status === "present" ? load.keyB64url : null;
    producerKeyExpectedButUnavailable = load?.status === "unreadable";
  }
  // Dashboard-fold PR-1: assembled by the ONE shared builder so this path
  // and the wrap-auto `startDashboard` path share identical include-or-omit
  // semantics. S5-P is unchanged: the hero shield gets the SAME fail-closed
  // exclusive-egress resolver every other surface uses, so the shield's wall
  // arm-state (via the ONE canonical shaper) caps green identically.
  return composeAggregatorSources({
    mode: this._standaloneMode ? "standalone" : "co-located",
    serverVersion: PKG_VERSION,
    platform: process.platform,
    identityManager: this.identityManager,
    protectionRuntime: this.protectionRuntime,
    auditLog: this.auditLog,
    baseline: this.baseline,
    policy: this.policy,
    clientManager: this.clientManager,
    resolvePinnedProducerKey,
    producerKeyExpectedButUnavailable,
    resolveExclusiveEgressPosture: () => this.resolveExclusiveEgressPosture(),
    resolveProtectionClaimSubject: () => this.resolveProtectionClaimSubject(),
    resolveEnforcementAvailability:
      this.injectedResolveEnforcementAvailability ??
      (() => this.resolveEnforcementAvailability()),
    resolveVaultProvisionClaimed: () => this.resolveVaultProvisionClaimed(),
    resolveTrustAnchor: this.resolveTrustAnchor,
    pendingApprovals: Array.from(this.pending.values()).map((p) => ({
      id: p.id,
      operation: p.request.operation,
      tier: p.request.tier,
      reason: p.request.reason,
      created_at: p.created_at,
    })),
  });
}

/** Channel-owned stream handler; admission and lifetime remain with the channel. */
export function handleSnapshot(this: DashboardContext, res: ServerResponse, authAdmission: DashboardAuthAdmission): void {
  const redactPendingApprovals = authAdmission === "loopback_position";
  this.buildAggregatorSources()
    .then((sources) => getProtectionSnapshot(sources))
    .then((snapshot) => {
      const visibleSnapshot = redactPendingApprovals
        ? redactPendingApprovalsForPositionOnly(snapshot)
        : snapshot;
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify(visibleSnapshot));
    })
    .catch((err) => {
      logCaughtError(
        err,
        { route: "/api/snapshot", operation: "get_snapshot" },
        { status: 500 },
      );
      if (!res.headersSent) {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: "snapshot_failed",
          })
        );
      }
    });
}

/** Channel-owned stream handler; admission and lifetime remain with the channel. */
export function broadcastSSE(this: DashboardContext, event: string, data: unknown): void {
  for (const [client, authAdmission] of this.sseClients) {
    const visibleData = this.redactLegacySSEDataForAdmission(
      event,
      data,
      authAdmission,
    );
    const message = `event: ${event}\ndata: ${JSON.stringify(visibleData)}\n\n`;
    try {
      client.write(message);
    } catch {
      this.sseClients.delete(client);
    }
  }

  const dashboardEvent = dashboardStreamEventForLegacyEvent(event, data);
  if (!dashboardEvent) return;
  for (const [client, authAdmission] of this.dashboardStreamClients) {
    const eventData = this.redactDashboardStreamDataForAdmission(
      dashboardEvent,
      authAdmission,
    );
    const dashboardMessage =
      `event: ${dashboardEvent.event}\ndata: ${JSON.stringify(eventData)}\n\n`;
    try {
      client.write(dashboardMessage);
    } catch {
      this.dashboardStreamClients.delete(client);
    }
  }
}

/** Channel-owned stream handler; admission and lifetime remain with the channel. */
export function pendingApprovalRedactionCount(this: DashboardContext): number {
  return Math.max(this.pending.size, 1);
}

/** Channel-owned stream handler; admission and lifetime remain with the channel. */
export function redactLegacySSEDataForAdmission(this: DashboardContext, event: string, data: unknown, authAdmission: DashboardAuthAdmission): unknown {
  if (authAdmission !== "loopback_position") return data;
  // The legacy /events loop carries the hub events too, so a position-only reader of /events must see exactly what
  // the /api/stream loop shows it; one arm serves both loops.
  if (event === "inbox" || event === "agent_status") {
    return this.redactDashboardStreamDataForAdmission({ event, data }, authAdmission);
  }
  if (event === "pending-request" || event === "request-resolved") {
    return pendingApprovalsRedactedMarker(this.pendingApprovalRedactionCount());
  }
  if (event === "snapshot") {
    return redactPendingApprovalsFromSnapshotPayload(data);
  }
  return data;
}

/** Channel-owned stream handler; admission and lifetime remain with the channel. */
export function redactDashboardStreamDataForAdmission(this: DashboardContext, dashboardEvent: DashboardStreamEvent, authAdmission: DashboardAuthAdmission): unknown {
  if (authAdmission !== "loopback_position") return dashboardEvent.data;
  switch (dashboardEvent.event) {
    case "snapshot":
      return redactPendingApprovalsFromSnapshotPayload(dashboardEvent.data);
    case "approval":
      return pendingApprovalsRedactedMarker(
        this.pendingApprovalRedactionCount(),
      );
    case "inbox":
      // Position-only admission sees approval traffic as a count marker. The marker is an invalidation the client
      // follows with a filtered refetch at once; a resolution frame must not announce a pending approval.
      return isHubApprovalPendingItem(dashboardEvent.data)
        ? pendingApprovalsRedactedMarker(
          (dashboardEvent.data as { resolved?: unknown }).resolved === true ? 0 : 1,
        )
        : dashboardEvent.data;
    default:
      return dashboardEvent.data;
  }
}
