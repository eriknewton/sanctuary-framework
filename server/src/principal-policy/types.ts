/**
 * Sanctuary MCP Server — Principal Policy Types
 *
 * Type definitions for the Principal Policy system.
 * The Principal Policy is the human-controlled, agent-immutable
 * configuration that gates operations through approval tiers.
 */

import type { HubApprovalPreviewArg } from "../contracts/v1.1/hub-events.js";

/** Tier 2 anomaly action: what to do when an anomaly is detected */
export type AnomalyAction = "approve" | "log" | "allow";

/** Tier 2 anomaly detection configuration */
export interface Tier2Config {
  /** Action when agent accesses a namespace it hasn't used before */
  new_namespace_access: AnomalyAction;
  /** Action when agent interacts with an unknown counterparty DID */
  new_counterparty: AnomalyAction;
  /** Tool call frequency multiplier that triggers anomaly */
  frequency_spike_multiplier: number;
  /** Maximum signing operations per minute before triggering */
  max_signs_per_minute: number;
  /** Reading more than N keys in a namespace within 60 seconds */
  bulk_read_threshold: number;
  /** Policy for first session when no baseline exists */
  first_session_policy: AnomalyAction;
}

/** Approval channel configuration */
export interface ApprovalChannelConfig {
  /**
   * Additive at-rest enum. Existing tokens stay byte-stable per
   * server/reorg-surface-manifest.md; `dashboard` only lets the policy name the
   * already-shipped DashboardApprovalChannel.
   */
  type: "stderr" | "webhook" | "callback" | "dashboard";
  timeout_seconds: number;
  /**
   * SEC-002: auto_deny is hardcoded to true and not configurable.
   * Timeout on any approval channel ALWAYS results in denial.
   * This field is retained for backward compatibility with existing
   * policy files but is ignored — timeout always denies.
   */
  auto_deny?: boolean;
  webhook_url?: string;
  webhook_secret?: string;
}

/**
 * WP-V1.3-10 Upsilon-2: cross-harness approval-redirect mode.
 *
 * `mode` selects how the underlying channel and the aggregator interact when
 * a Tier 1/2 approval fires for a wrapped agent:
 *
 *  - `replace`: the underlying channel is bypassed; the gate's
 *    `requestApproval()` blocks awaiting the operator's decision through
 *    the aggregator HTTP `approve`/`deny` routes (or any other surface that
 *    calls `aggregator.resolve()`). Default behavior when redirect is
 *    enabled.
 *  - `notify`: both the underlying channel AND the aggregator run; the
 *    first decision wins. Right shape for harnesses (e.g. Mastra) where
 *    full local-prompt suppression is not viable, so the operator still
 *    sees the prompt locally but ALSO can resolve from the unified inbox.
 *
 * `per_agent` is a stub for v1.4 multi-agent fortresses: a map of
 * `agent_id -> {enabled, mode}` overrides. v1.x ignores this field; the
 * fortress-level `enabled` + `mode` apply to every wrapped agent in the
 * fortress (which is currently single-agent in practice). v1.4 adds
 * agent-id propagation through the gate signature and consults this map.
 */
export interface ApprovalRedirectPerAgentOverride {
  enabled?: boolean;
  mode?: "replace" | "notify";
}

export interface ApprovalRedirectConfig {
  /** Master toggle. When false, redirect-mode is off across the fortress. */
  enabled: boolean;
  /** How the underlying channel and the aggregator coexist. */
  mode: "replace" | "notify";
  /**
   * Per-agent overrides. v1.x stub — populated entries are validated and
   * persisted but not enforced. Reserved for v1.4 multi-agent fortresses.
   */
  per_agent?: Record<string, ApprovalRedirectPerAgentOverride>;
}

/** Complete Principal Policy */
export interface PrincipalPolicy {
  /** Own-memory saves are silent unless the operator opts into insert approval. */
  memory_save_approval?: "never" | "always";
  version: number;
  /** Operations that always require human approval */
  tier1_always_approve: string[];
  /** Behavioral anomaly detection configuration */
  tier2_anomaly: Tier2Config;
  /** Operations that never require approval (audit only) */
  tier3_always_allow: string[];
  /** How approval requests reach the human */
  approval_channel: ApprovalChannelConfig;
  /**
   * WP-V1.3-9 Tau-1: operator-tunable retention window (days) for the
   * concierge memory store. Per-turn `retention_until` is stamped at
   * append time; fortress-unlock pruning drops expired turns. Default 30
   * days when absent; values <= 0 fall back to the default.
   */
  concierge_memory_retention_days?: number;
  /**
   * WP-V1.3-10 Upsilon-2: cross-harness approval-redirect mode. Optional;
   * defaults to `{ enabled: false, mode: "replace" }` (preserves legacy
   * behavior). Operator-toggled via `sanctuary agents config <tenant>
   * --approval-redirect=<bool>` or by editing principal-policy.yaml.
   */
  approval_redirect?: ApprovalRedirectConfig;
}

/** Approval request sent to the human */
export interface ApprovalRequest {
  /**
   * Gate-minted decision identity, available before the channel callback.
   * Must match requestApproval in gate.ts: non-enumerable and immutable, and
   * equal to the GateResult and critical decision audit identifier when settlement succeeds.
   * It is correlation only, never proof that approval or durability occurred.
   * Must match HubApprovalPendingItem.approval_audit_id in contracts/v1.1/hub-events.ts.
   * Optional for legacy requests constructed outside ApprovalGate. Channels that
   * forward the same request object retain it; spreading, cloning or serializing
   * the request drops it. Consumers requiring correlation must reject absence.
   */
  readonly approval_audit_id?: string;
  /** Must match HubApprovalPendingItem.operator_preview in contracts/v1.1/hub-events.ts and charterApprovalRecord in principal-policy/dashboard.ts; never agent response data. passage_excerpt must match gate.ts and dashboard/v1_1/client.ts; a request containing it exposes this property non-enumerably, only for explicit operator projection. */
  operator_preview?: HubApprovalPreviewArg[];
  operation: string;
  tier: 1 | 2;
  reason: string;
  context: Record<string, unknown>;
  timestamp: string;
  /**
   * Canonical hash of the normalized tool arguments
   * (`normalizedArgsHash` from agent-native/safety-base — the SAME
   * normalization the direct approval-proof envelope binds via
   * `normalized_args_hash`). Present whenever the gate has the raw args in
   * scope (every classified Tier-1/Tier-2 request). The redirect-inbox
   * match key and the aggregator dedup key both fold this in so two
   * same-operation, same-millisecond requests with DIFFERENT args resolve
   * to two distinct inbox cards and two distinct channel waiters — closing
   * the approval-amplification hole where one benign approval settled an
   * unrelated, never-displayed sibling request. A true re-delivery of the
   * SAME request (same op + same args) still produces an identical key, so
   * legitimate dedup is preserved. Absent on the rare argless escalation
   * paths (e.g. injection-escalate), in which case the key falls back to
   * the historic `<timestamp>:<operation>` form.
   */
  args_binding?: string;
  /**
   * The hub agent id of the agent this server process is configured for, in
   * the registry form `agent:<SANCTUARY_AGENT_ID>`: the requester of the held
   * call, never its target (the target is what the call's own arguments name).
   * Set only by `ApprovalGate`
   * from its server-set `currentAgentId` supplier (the wrap-time
   * `SANCTUARY_AGENT_ID` of this MCP server process, the same source the
   * router uses for `callerIdentity`), never from tool arguments or request
   * context. It is display attribution for operator cards, cooperative in the
   * same way the router's `callerIdentity` is: it names which wrapped process
   * asked, and it is not authority or evidence for any decision. Absent when
   * the process serves no wrapped agent or the hold was raised outside the gate.
   * Must match `requesting_agent_id` in
   * server/src/hub/charter-approval-bridge.ts (`CharterApprovalRecord`).
   */
  requesting_agent_id?: string;
}

/** Approval response from the human */
export interface ApprovalResponse {
  /** Whether the critical decision row landed before this result; pending protective writes say not_recorded. */
  decision_recording?: "recorded" | "not_recorded";
  decision: "approve" | "deny";
  decided_at: string;
  decided_by: "human" | "timeout" | "auto" | "stderr:non-interactive" | "channel_failure";
}

/** Result of the approval gate evaluation */
export interface GateResult {
  /** Whether the critical decision row landed before returning this refusal or grant. */
  decision_recording?: "recorded" | "not_recorded";
  allowed: boolean;
  tier: 1 | 2 | 3;
  reason: string;
  approval_required: boolean;
  approval_response?: ApprovalResponse;
  /**
   * Gate-minted identifier persisted on the matching Tier-1/Tier-2 decision
   * audit event. Callers bind this value into downstream signed artifacts;
   * caller-supplied correlation values are never approval provenance.
   */
  approval_audit_id?: string;
}

/** Behavioral baseline for anomaly detection */
export interface SessionProfile {
  /** Namespaces accessed (read or write) */
  known_namespaces: string[];
  /** Counterparty DIDs seen in reputation operations */
  known_counterparties: string[];
  /** Tool call counts per tool name (lifetime in session) */
  tool_call_counts: Record<string, number>;
  /** Whether this is the first session (no prior baseline) */
  is_first_session: boolean;
  /** Session start time */
  started_at: string;
  /** When the baseline was last saved */
  saved_at?: string;
}

/** Save audit operations whose displayed agent can differ from the signing session identity. */
export const MEMORY_SAVE_AUDIT_OPERATIONS: readonly string[] = Object.freeze([
  // state_write retains family membership for display parity; its current writer sets no details.agent_id.
  "state_write", "memory_insert", "sanctuary_remember", "sanctuary_remember_intent", "memory_insert_intent",
]);
// Must match evidenceAgent in dashboard/v1_1/client.ts and evidence_agent in operational/audit-log.ts.

/** Intent operations whose success records an attempt rather than a completed save. */
export const MEMORY_SAVE_INTENT_OPERATIONS: readonly string[] = Object.freeze(
  MEMORY_SAVE_AUDIT_OPERATIONS.filter(operation => operation.endsWith("_intent")),
);
// Must match the intent renderers in dashboard/v1_1/client.ts and principal-policy/posture-evidence-html.ts.
