import {
  type PendingApproval
} from "../dashboard/aggregator.js";
import {
  classifyHoldReason,
  type CharterApprovalRecord,
} from "../hub/charter-approval-bridge.js";
import { DashboardStreamEvent, PendingRequest } from "./dashboard-contracts.js";

/**
 * One live hold in the shape the hub's Charter approval bridge consumes.
 *
 * The ONE place the projection's field selection is written, so the bridge's
 * list read and its by-id read cannot drift into describing the same hold
 * differently. Header plus a STRUCTURED hold reason: never `context` and never
 * the free-text `reason`, because a hold's context is raw tool arguments, the
 * reason can quote an agent-chosen identifier, and an inbox card carries no
 * free-text member to put either in (see
 * `server/src/hub/charter-approval-bridge.ts`). `classifyHoldReason` reads both
 * here only to re-render the gate's own template and keep its code plus, at
 * most, one identifier as delimited data.
 */
export function charterApprovalRecord(pending: PendingRequest): CharterApprovalRecord {
  // Only the gate-stamped typed field is carried, never a `context` key: the
  // context is built by whichever caller raised the hold, while
  // `requesting_agent_id` has one writer (ApprovalGate.requestingAgentId).
  const requestingAgentId = pending.request.requesting_agent_id;
  return {
    id: pending.id,
    // Must match CharterApprovalRecord.approval_audit_id in hub/charter-approval-bridge.ts.
    ...(pending.request.approval_audit_id ? { approval_audit_id: pending.request.approval_audit_id } : {}),
    operation: pending.request.operation,
    tier: pending.request.tier,
    created_at: pending.created_at,
    // Must match CharterApprovalRecord and HubApprovalPendingItem.expires_at in hub/charter-approval-bridge.ts and contracts/v1.1/hub-events.ts.
    expires_at: pending.expires_at,
    // Must match ApprovalRequest.operator_preview in principal-policy/types.ts and CharterApprovalRecord in hub/charter-approval-bridge.ts.
    ...(pending.request.operator_preview ? { operator_preview: pending.request.operator_preview } : {}),
    ...(typeof requestingAgentId === "string" && requestingAgentId.length > 0
      ? { requesting_agent_id: requestingAgentId }
      : {}),
    hold_reason: classifyHoldReason({
      operation: pending.request.operation,
      reason: pending.request.reason,
      context: pending.request.context,
    }),
  };
}

export function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object"
    ? value as Record<string, unknown>
    : null;
}

export function dashboardApprovalFromPendingRequest(data: unknown): PendingApproval | null {
  const record = asRecord(data);
  if (!record) return null;
  const requestId = record.request_id;
  const operation = record.operation;
  const reason = record.reason;
  const timestamp = record.timestamp;
  const tier = record.tier;
  if (
    typeof requestId !== "string" ||
    typeof operation !== "string" ||
    typeof reason !== "string" ||
    typeof timestamp !== "string" ||
    (tier !== 1 && tier !== 2)
  ) {
    return null;
  }
  return {
    id: requestId,
    operation,
    tier,
    reason,
    created_at: timestamp,
  };
}

export function dashboardActivityFromAuditEntry(data: unknown): Record<string, unknown> | null {
  const record = asRecord(data);
  if (!record) return null;
  const timestamp = record.timestamp;
  const operation = record.operation;
  const identityId = record.identity_id;
  if (
    typeof timestamp !== "string" ||
    typeof operation !== "string" ||
    typeof identityId !== "string"
  ) {
    return null;
  }
  return {
    version: "1.1",
    entry_id: `audit:${timestamp}:${identityId}:${operation}`,
    emitted_at: timestamp,
    identity_id: identityId,
    category: "other",
    display_template_id: "activity.other",
    display_template_args: [{ kind: "identity_id", value: identityId }],
  };
}

export function dashboardStreamEventForLegacyEvent(
  event: string,
  data: unknown,
): DashboardStreamEvent | null {
  switch (event) {
    case "snapshot":
    case "activity":
    case "approval":
    case "inbox":
    case "agent_status":
      return { event, data };
    case "request-resolved": {
      const id = (data as { request_id?: unknown })?.request_id;
      // Closed attribution must match confirmApprovalClose in dashboard/v1_1/client.ts; a human close is not evidence of a timeout denial.
      const close = data as { decision?: unknown; decided_by?: unknown };
      return typeof id === "string" ? {
        event: "approval", data: {
          id, resolved: true,
          ...(close.decision === "approve" || close.decision === "deny" ? { decision: close.decision } : {}),
          ...(close.decided_by === "human" || close.decided_by === "timeout" ? { decided_by: close.decided_by } : {}),
        }
      } : null;
    }
    case "pending-request": {
      const approval = dashboardApprovalFromPendingRequest(data);
      return approval ? { event: "approval", data: approval } : null;
    }
    case "audit-entry": {
      const activity = dashboardActivityFromAuditEntry(data);
      return activity ? { event: "activity", data: activity } : null;
    }
    default:
      return null;
  }
}
