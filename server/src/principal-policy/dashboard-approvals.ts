import { randomBytes, randomUUID } from "node:crypto";
import { type ServerResponse } from "node:http";
import { parseIsoInstantWithOffset } from "../core/time.js";
import { PendingRequest } from "./dashboard-contracts.js";
import { DecisionNotAppliedError } from "./decision-audit.js";
import type { ApprovalRequest, ApprovalResponse } from "./types.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned approvals handler; admission and lifetime remain with the channel. */
export async function requestApproval(this: DashboardContext, request: ApprovalRequest): Promise<ApprovalResponse> {
  const id = randomBytes(8).toString("hex");

  // Also write to stderr as a fallback notification
  process.stderr.write(
    `[Sanctuary] Approval required: ${request.operation} (Tier ${request.tier}) - open dashboard to respond\n`
  );

  return new Promise<ApprovalResponse>((resolve) => {
    // Stamp before scheduling so timer delivery cannot precede the published deadline.
    const createdMs = Date.now();
    const created_at = new Date(createdMs).toISOString();
    const timer = setTimeout(() => this.expireApproval(id), this.config.timeout_seconds * 1000);
    // Store the pending request
    const pending: PendingRequest = {
      id,
      request,
      resolve,
      timer,
      created_at,
      expires_at: new Date(createdMs + this.config.timeout_seconds * 1000).toISOString(),
    };
    this.pending.set(id, pending);

    // Broadcast to all connected dashboards
    this.broadcastSSE("pending-request", {
      request_id: id,
      operation: request.operation,
      tier: request.tier,
      reason: request.reason,
      context: request.context,
      timestamp: request.timestamp,
    });
  });
}

/** Channel-owned approvals handler; admission and lifetime remain with the channel. */
export async function recordOwnedApproval(this: DashboardContext, id: string, decision: "approve" | "deny", by: ApprovalResponse["decided_by"], recording?: (value: "recorded" | "pending" | "failed", attempt: string) => void): Promise<boolean> {
  const pending = this.pending.get(id);
  if (!pending) return false;
  const auditId = pending.request.approval_audit_id!;
  const response: ApprovalResponse = { decision, decided_by: by, decided_at: new Date().toISOString() };
  // Must match decision details in principal-policy/gate.ts and enqueueAuditedTier1 in hub/hub-service.ts.
  const write = (attempt: string) => this.auditLog!.appendCritical({
    layer: "l2", operation: `gate_${decision}:${pending.request.operation}`,
    identity_id: "system", result: decision === "approve" ? "success" : "failure",
    details: {
      tier: pending.request.tier, decided_by: by, approval_audit_id: auditId,
      // Must match observationFromEntry in sentinel/sentinels/suspicious-tool-call-detector.ts: an operator's form is not a tool call.
      decision_source: "hub", decision_attempt_id: attempt
    }
  });
  const effect = async () => {
    // A timeout or another surface may have settled the hold while consent was recording.
    if (this.pending.get(id) !== pending) return false;
    clearTimeout(pending.timer);
    this.pending.delete(id);
    this.rememberClosedApproval(id, decision, by === "timeout" ? "timeout" : "human", response.decided_at);
    this.broadcastSSE("request-resolved", { request_id: id, decision, decided_by: by });
    pending.resolve(response);
    return true;
  };
  // Recording may outlast the hold, and its timer callback may be late: consent ends at the published deadline either way.
  const withinHold = () => Date.now() < (parseIsoInstantWithOffset(pending.expires_at) ?? 0);
  const service = this.v11Bindings?.hubService;
  const action = decision === "deny" ? "deny" : "other";
  try {
    if (service) return (await service.runOwnedDecision(auditId, action, write, effect, recording, withinHold)).value;
    if (decision === "deny") this.decisionAudit.refuse(auditId);
    const attempt = randomUUID();
    return (await this.decisionAudit.run(action, () => write(attempt), effect, {
      id: auditId, recording: value => recording?.(value, attempt), current: withinHold,
      notApplied: () => this.auditLog!.append("l2", "approval_not_applied", "system", { approval_audit_id: auditId, decision_attempt_id: attempt }),
    })).value;
  } catch (error) {
    // An approval that came too late also ends the hold: its caller gets the timeout refusal now, not when the timer arrives.
    if (decision === "approve" && this.pending.get(id) === pending && !withinHold()) this.expireApproval(id);
    throw error;
  }
}

/** Channel-owned approvals handler; admission and lifetime remain with the channel. */
export function expireApproval(this: DashboardContext, id: string): void {
  const owned = this.pending.get(id);
  if (owned && this.auditedRequests.has(owned.request)) {
    void this.recordOwnedApproval(id, "deny", "timeout").catch(() => { });
    return;
  }
  // This and resolveApprovalDecision are synchronous; deleting pending before resolve prevents their close paths from interleaving.
  const pending = this.pending.get(id);
  if (!pending) return;
  clearTimeout(pending.timer);
  this.pending.delete(id);
  const response: ApprovalResponse = { decision: "deny", decided_by: "timeout", decided_at: new Date().toISOString() };
  this.rememberClosedApproval(id, "deny", "timeout", response.decided_at);
  process.stderr.write(`[Sanctuary] Approval for ${pending.request.operation} expired after ${this.config.timeout_seconds}s and was denied\n`);
  this.broadcastSSE("request-resolved", { request_id: id, decision: "deny", decided_by: "timeout" });
  pending.resolve(response);
}

/** Channel-owned approvals handler; admission and lifetime remain with the channel. */
export function resolveApprovalDecision(this: DashboardContext, id: string, decision: "approve" | "deny", recording?: (value: "recorded" | "pending" | "failed", attempt: string) => void): boolean | Promise<boolean> {
  const pending = this.pending.get(id);
  if (!pending) return false;
  // Continuing paths: only a live pre-deadline hold may approve or deny as human; delayed timers never extend consent.
  if (Date.now() >= (parseIsoInstantWithOffset(pending.expires_at) ?? 0)) { this.expireApproval(id); return false; }

  if (this.auditedRequests.has(pending.request)) return this.recordOwnedApproval(id, decision, "human", recording);

  // Clear timeout
  clearTimeout(pending.timer);

  // Remove from pending
  this.pending.delete(id);

  // Create response
  const response: ApprovalResponse = {
    decision,
    decided_at: new Date().toISOString(),
    decided_by: "human",
  };

  this.rememberClosedApproval(id, decision, "human", response.decided_at);
  // Broadcast resolution to all dashboards
  this.broadcastSSE("request-resolved", {
    request_id: id,
    decision,
    decided_by: "human",
  });

  // Resolve the waiting promise (unblocks the tool call)
  pending.resolve(response);
  return true;
}

/** Channel-owned approvals handler; admission and lifetime remain with the channel. */
export function handleDecision(this: DashboardContext, id: string, decision: "approve" | "deny", res: ServerResponse): void {
  // The synchronous dispatcher transfers response ownership and consumes transport failures without leaking request data.
  void this.sendDecision(id, decision, res).catch(() => { if (!res.destroyed) res.destroy(); });
}

/** Channel-owned approvals handler; admission and lifetime remain with the channel. */
export async function sendDecision(this: DashboardContext, id: string, decision: "approve" | "deny", res: ServerResponse): Promise<void> {
  try {
    if (!await this.resolveApprovalDecision(id, decision)) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Request not found or already resolved" }));
      return;
    }

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ success: true, decision }));
  } catch (error) {
    // Only a grant that never reached its effect may say that nothing was changed; a duplicate names the earlier one.
    this.writeFoldedJSON(res, 409, {
      error: error instanceof DecisionNotAppliedError ? error.message
        : "The decision could not be completed. Reload to see its current state."
    });
  }
}
