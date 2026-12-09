import type { BlockedEgressAttribution } from "./blocked-egress.js";

/**
 * Sanctuary v1.1 Operator Hub Event Contracts
 *
 * Shared shapes for the unified inbox, the activity feed, and the per-agent
 * status panels. The operator hub API workstream (Prompt 5) emits these; the
 * dashboard UI workstream (Prompt 8) consumes them. v1.2 mobile companion
 * planning will evaluate these shapes when it scopes a phone surface, but
 * v1.1 does not commit to mobile compatibility. These contracts are
 * tuned for the local dashboard surface only.
 *
 * Local-only invariant:
 * Every event in this file describes activity inside a single fortress on a
 * single operator's machine. Cross-fortress, fleet, and public-federation
 * events are out of scope.
 *
 * Safe-metadata invariant:
 * No raw sensitive content in any field. Inbox cards may carry display titles
 * and subtitles, but those titles MUST be derived from policy templates and
 * MUST NOT contain raw query text, tool args, filenames, client names,
 * passphrases, or secrets.
 */

import type {
  HubAgentStatus,
  HubInboxKind,
  PrivacyDestinationCategory,
} from "./constants.js";

/**
 * Allowed value space for `display_template_args`. Only safe primitives plus
 * a small enumerated value set are permitted. Free-form strings ARE NOT
 * accepted; the dashboard rejects rendering on any value outside this union.
 *
 * The renderer treats every value as data to interpolate into a fixed
 * template registered under `template_id`, never as raw content. This
 * defends against secrets, query text, file paths, and client names leaking
 * into inbox cards via stringly-typed display fields.
 */
export type HubDisplayTemplateArg =
  | { kind: "agent_id"; value: string }
  | { kind: "identity_id"; value: string }
  | { kind: "policy_id"; value: string }
  | { kind: "channel_template_id"; value: string }
  | { kind: "destination_category"; value: PrivacyDestinationCategory }
  | { kind: "tier"; value: "tier1" | "tier2" | "tier3" }
  | { kind: "count"; value: number }
  | { kind: "iso8601"; value: string }
  | { kind: "duration_ms"; value: number }
  /**
   * The held call's operation name (the tool the gate classified, e.g.
   * `state_write`), never a tool argument. Written only by
   * `projectCharterApproval` in server/src/hub/charter-approval-bridge.ts from
   * the gate's `ApprovalRequest.operation`, so an `approval_pending.*.other`
   * card can say which operation is held instead of the catch-all category.
   */
  | { kind: "operation"; value: string };

/**
 * Common header on every v1.1 hub inbox item.
 *
 * Display rendering uses a `template_id` plus typed args, NOT free-form
 * strings. The dashboard owns the template registry; backends only emit the
 * id and the args. This makes secret-leakage into inbox copy structurally
 * impossible: a backend cannot smuggle raw query content into a card by
 * accident, because there is no free-text channel.
 */
export interface HubInboxItemHeader {
  /** v1.1 event-shape version. */
  version: "1.1";
  /** Stable inbox-item id. SHOULD reference an audit-chain id where applicable. */
  item_id: string;
  /** Inbox kind discriminator. */
  kind: HubInboxKind;
  /** ISO8601 timestamp the item was created. */
  created_at: string;
  /** Wrapped agent id this item refers to, if applicable. */
  agent_id?: string;
  /** Operator identity id. */
  identity_id: string;
  /**
   * Display template id. Resolved by the dashboard against a registered
   * template catalog; the catalog owns the actual render strings. Backends
   * MUST NOT emit raw display copy. Template id space is namespaced per
   * inbox kind, e.g., "approval_pending.tier1.export".
   */
  display_template_id: string;
  /**
   * Typed args interpolated into the template. Every value MUST be a
   * `HubDisplayTemplateArg` instance, no free-form strings. Renderers
   * reject any arg outside this union, which structurally blocks secret
   * leakage via inbox copy.
   */
  display_template_args: HubDisplayTemplateArg[];
  /** Whether the operator has resolved this inbox item. */
  resolved: boolean;
  /** ISO8601 timestamp of resolution, if resolved. */
  resolved_at?: string;
}

/** Two metadata fields plus one optional memory excerpt cover every closed preview operation; must match the producer bound in principal-policy/gate.ts and consumer in dashboard/v1_1/client.ts. */
export const HUB_APPROVAL_PREVIEW_MAX_FIELDS = 3;
/** 600 UTF-16 units are about eight lines of the card at its width; must match passage_excerpt in principal-policy/gate.ts and dashboard/v1_1/client.ts. */
// Must match RECALL_PASSAGE_MAX_UNITS in hermes-memory-bridge/recall.ts.
export const HUB_APPROVAL_PASSAGE_MAX_UNITS = 600;

/** Operator-only, closed preview arguments; must match buildOperatorPreview in principal-policy/gate.ts and approvalPreviewHtml in dashboard/v1_1/client.ts. */
export type HubApprovalPreviewArg =
  | { kind: "byte_count" | "item_count"; field: "memory" | "tags" | "payload"; value: number }
  // truncated must match the subject producer in principal-policy/gate.ts and approvalPreviewHtml in dashboard/v1_1/client.ts.
  | { kind: "subject"; field: "namespace" | "format" | "identity_id" | "type" | "destination_host"; value: string; truncated?: boolean }
  | { kind: "digest12"; field: "payload"; value: string }
  // passage_excerpt must match ApprovalRequest in principal-policy/types.ts, buildOperatorPreview in principal-policy/gate.ts and approvalPreviewHtml in dashboard/v1_1/client.ts.
  | { kind: "passage_excerpt"; field: "memory"; value: string; truncated: boolean };

/**
 * A pending Tier 1 or Tier 2 approval surfaced to the operator inbox.
 */
export interface HubApprovalPendingItem extends HubInboxItemHeader {
  kind: "approval_pending";
  /** Must match CharterApprovalRecord.expires_at in hub/charter-approval-bridge.ts and approvalExpired in dashboard/v1_1/client.ts. */
  expires_at?: string;
  /** Must match ApprovalRequest.operator_preview in principal-policy/types.ts and CharterApprovalRecord.operator_preview in hub/charter-approval-bridge.ts. */
  operator_preview?: HubApprovalPreviewArg[];
  /** Policy tier the underlying operation falls under. */
  tier: "tier1" | "tier2" | "unknown";
  /**
   * Must match DECISION_AUDIT_ORDER in principal-policy/decision-audit.ts.
   * Coarse operation category. Stable enum so the UI can group consistently;
   * does not reveal underlying tool args. Names align with the canonical
   * Tier 1 / Tier 2 sets in `server/src/principal-policy/loader.ts`. Names
   * NOT in the canonical loader (e.g., `exit_bundle_export`, `policy_change`,
   * `lockdown`, `unwrap`) are v1.1-new and MUST be added to the loader's
   * Tier 1 set in the same PR that lands their behavior. Drift is a release
   * blocker.
   */
  operation_category:
    | "state_export"
    | "state_import"
    | "state_delete"
    | "identity_rotate"
    | "reputation_export"
    | "reputation_import"
    | "sanctuary_export_identity_bundle"
    | "exit_bundle_export"
    | "exit_bundle_import"
    | "exit_bundle_rekey"
    | "policy_change"
    | "lockdown"
    // Must match HUB_TIER_1_AGENT_CONTROL_ACTIONS in hub/constants.ts and DEFAULT_POLICY in principal-policy/loader.ts.
    | "lockdown_lift"
    | "unwrap"
    | "other";
  /** ISO8601 deadline after which the request will be auto-denied if applicable. */
  deadline?: string;
  /**
   * Result fields surfaced after the Tier 1 handler runs. Empty until
   * resolution. Populated for fortress-scope `exit_bundle_export` so the
   * dashboard exit-drill page can advance the wizard from the inbox
   * resolution alone, without round-tripping through the activity feed.
   * Per-agent items leave it undefined. Producers MUST keep field values
   * to safe metadata only (paths and hex hashes); raw secrets MUST NOT
   * appear here.
   */
  resolution_payload?: {
    bundle_dir?: string;
    manifest_hash?: string;
    artifact_count?: number;
    /**
     * Number of encrypted state entries included in the bundle (0 when none).
     * Must match `HubFortressExportResult.state_entry_count` in
     * `hub/types.ts`. Present on `exit_bundle_export` items after approval.
     */
    state_entry_count?: number;
    /**
     * Non-fatal export advisories (e.g., audit-receipt truncation). Absent
     * when the export raised no warnings. Must match
     * `HubFortressExportResult.warnings` in `hub/types.ts`.
     */
    warnings?: string[];
    outcome?: "engaged" | "partial" | "failed" | "no_agents" | "restored";
    locked_count?: number;
    failed_count?: number;
    reason_code?: string;
    agent_uid?: number;
    revoked_rule_ids?: string[];
    // Must match HubAgentLockdownLiftControllerResult in hub/types.ts; snapshot paths are never included.
    restored_rule_ids?: string[];
    removed_rule_ids?: string[];
    residual_allow_count?: number;
    reload_confirmed?: boolean;
  };
  /**
   * Why the approval gate held this call, as STRUCTURED data: a reason code the
   * console turns into a sentence it writes itself, plus, for codes that name
   * one, the identifier the gate quoted (a namespace, a counterparty DID, a
   * proxied tool name). Set only on projected Charter holds, by
   * `projectCharterApproval` in server/src/hub/charter-approval-bridge.ts from
   * `classifyHoldReason`, which recognises the gate's reason only when it
   * re-renders byte-for-byte from the hold's own fields.
   *
   * The gate's free-text reason never reaches a card: an identifier can be
   * agent-chosen (a namespace may contain quotes and prose), so it travels only
   * as `subject`, which the console shows as delimited, escaped data and never
   * as part of a sentence. Served only to operator-authenticated reads (a
   * loopback-position read drops every approval item). It is OPERATOR copy;
   * the agent whose call was held still receives only the gate's generic denial
   * (AGENTS.md must-never #7).
   */
  hold_reason?: HubHoldReason;
  /**
   * True when the card's `operation` display arg was shortened to
   * CARD_OPERATION_MAX_CHARS (server/src/hub/charter-approval-bridge.ts). The
   * held operation is the tool name the gate classified, and a proxied or
   * uncategorised tool name is chosen upstream of this fortress, so the card
   * carries a bounded copy and says when it is not the whole name.
   */
  operation_truncated?: true;
  /**
   * The recorded approve/refuse decision. decision_history identifies its source
   * and deciding party; a decision alone must not imply human consent.
   * The gate's gate_approve:* / gate_deny:* audit row remains the record.
   */
  decision?: "approve" | "deny";
  /** Whether this hub-owned decision row landed, remains unsettled, or failed.
   * Must match approvalOutcomeLine in dashboard/v1_1/client.ts.
   */
  decision_recording?: "recorded" | "pending" | "failed";
  /** One attempt at deciding a hub-owned card. A card whose effect failed can be decided again under the same
   * approval_audit_id, so only this id links a card to its own audit row. Must match details.decision_attempt_id
   * in hub/hub-service.ts and principal-policy/dashboard.ts, and applyInboxPayload in dashboard/v1_1/client.ts.
   */
  decision_attempt_id?: string;
  /** Stable decision identity; must match ApprovalRequest.approval_audit_id in principal-policy/types.ts. */
  approval_audit_id?: string;
  /** Decision facts only, verified from this fortress's audit log or explicitly limited to this session.
   * Must match approvalDecisionLabel in dashboard/v1_1/client.ts and listInboxWithHistory in hub/hub-service.ts.
   */
  decision_history?: {
    source: "verified" | "session";
    decided_by: "human" | "timeout" | "auto" | "stderr:non-interactive" | "channel_failure" | "unknown";
    tier: number | null;
    /** A verified activity row for this approval id confirms the grant was abandoned before its effect. */
    not_applied?: true;
  };
}

/**
 * Reason codes for a held Charter call. Each code except `unrecognized` is one
 * reason template sent by server/src/principal-policy/gate.ts, including the
 * own-scope save allowance holds; must match
 * HOLD_REASON_TEMPLATES in server/src/hub/charter-approval-bridge.ts and
 * HOLD_REASON_SENTENCES in server/src/dashboard/v1_1/client.ts.
 */
export const HUB_HOLD_REASON_CODES = [
  "tier1_policy",
  "tier1_forced",
  "tier1_secret_waiver",
  "tier1_unclassified",
  "proxy_tier1",
  "first_session",
  "first_namespace_access",
  "first_counterparty",
  "signing_rate",
  "bulk_read",
  "frequency_spike",
  "injection_escalation",
  "memory_save_quota_reached",
  "memory_save_quota_unavailable",
  "unrecognized",
] as const;

export type HubHoldReasonCode = (typeof HUB_HOLD_REASON_CODES)[number];

export interface HubHoldReason {
  code: HubHoldReasonCode;
  /** True when the gate held a proxied tool call and prefixed its reason "Proxy: ". */
  via_proxy?: boolean;
  /**
   * The identifier the gate's reason quoted, for codes that name one. It can be
   * agent-chosen, so consumers render it only as delimited data, never inside
   * prose. Capped at HOLD_REASON_SUBJECT_MAX_CHARS in charter-approval-bridge.ts.
   */
  subject?: string;
  /** True when `subject` was shortened to the cap. */
  subject_truncated?: true;
}

/**
 * Outbound traffic was blocked by the egress policy or the privacy filter.
 */
export interface HubBlockedEgressItem extends HubInboxItemHeader {
  kind: "blocked_egress";
  /** Bounded host text for destination display, never a navigation target. */
  destination_host?: string;
  /** Bounded literal IP fallback when no valid host is available. */
  destination_ip?: string;
  /**
   * Verified covers signed host/IP, string agent_id, timestamp, signature-bound seq, and the consumer-derived subject only. Reason fields and other envelope data are unsigned; producer credibility is not operation success.
   * Legacy absence is unverified. Must match BlockedEgressAttribution in blocked-egress.ts.
   */
  attribution?: BlockedEgressAttribution;
  /**
   * Destination category. Same enum as the privacy filter so unified inbox,
   * privacy panel, and egress dashboards group consistently. Drift is a
   * release blocker.
   */
  destination_category: PrivacyDestinationCategory;
  /**
   * Why the egress was blocked. Coarse enum, not free text. Specific policy
   * rule names are NOT revealed.
   */
  block_reason_class:
    | "egress_policy_deny"
    | "budget_exceeded"
    | "privacy_fail_closed"
    | "privacy_deny_rule"
    | "lockdown_active"
    | "other";
}

/**
 * A privacy event surfaced to the inbox. References the underlying privacy
 * event id; the inbox card is a thin pointer, not a duplicate of the event.
 */
export interface HubPrivacyEventItem extends HubInboxItemHeader {
  kind: "privacy_event";
  /** Foreign key into the privacy-event chain. */
  privacy_event_id: string;
  /** Privacy event kind. */
  privacy_event_kind:
    | "filtered"
    | "allowed"
    | "denied"
    | "error"
    | "rehydrated";
}

/**
 * A budget threshold was crossed.
 */
export interface HubBudgetWarningItem extends HubInboxItemHeader {
  kind: "budget_warning";
  /** Budget bucket identifier (daily / monthly / per-agent / custom). */
  bucket: "daily" | "monthly" | "per_agent" | "custom";
  /** Soft-warn or hard-cap. Hard-cap usually requires operator unblock. */
  severity: "soft_warn" | "hard_cap";
  /** Percentage of budget used at event time. 0..1. */
  used_fraction: number;
}

/**
 * Recovery prompt. Operator should run a recovery flow (passphrase reset,
 * keychain rebind, exit drill, etc.).
 */
export interface HubRecoveryPromptItem extends HubInboxItemHeader {
  kind: "recovery_prompt";
  /** Coarse recovery class. */
  recovery_class:
    | "passphrase_reset"
    | "keychain_rebind"
    | "config_backup_restore"
    | "exit_drill"
    | "other";
}

/**
 * Agent reported an internal error.
 */
export interface HubAgentErrorItem extends HubInboxItemHeader {
  kind: "agent_error";
  /** Stable error code class. Implementation-specific catalog. */
  error_class: string;
  /** Whether the agent is still serving traffic after the error. */
  agent_still_active: boolean;
}

/**
 * Discriminated union of every v1.1 hub inbox item.
 */
export type HubInboxItem =
  | HubApprovalPendingItem
  | HubBlockedEgressItem
  | HubPrivacyEventItem
  | HubBudgetWarningItem
  | HubRecoveryPromptItem
  | HubAgentErrorItem;

/**
 * Activity feed entry. The feed is a flat stream backed by the audit chain;
 * inbox items often reference a feed entry, but feed entries are not always
 * inbox items.
 *
 * Activity feed entries are read-from-storage projections of audit-chain
 * entries. They are NOT signed envelopes themselves; integrity derives from
 * the underlying audit entry. Consumers that need to verify the feed entry
 * MUST resolve it to the source audit entry by `entry_id` and verify there.
 */
export interface HubActivityFeedEntry {
  version: "1.1";
  /** Audit-chain entry id. */
  entry_id: string;
  /** ISO8601 timestamp. */
  emitted_at: string;
  /** Wrapped agent id, if applicable. */
  agent_id?: string;
  /** Identity id. */
  identity_id: string;
  /** Stable category enum. */
  category:
    | "policy_decision"
    | "approval"
    | "denial"
    | "egress"
    | "privacy"
    | "handoff"
    | "lifecycle"
    | "config"
    | "other";
  /**
   * Display template id. Resolved by the dashboard against the activity-feed
   * template catalog. Backends MUST NOT emit raw summary text. The template
   * id plus typed args is the only legitimate channel.
   */
  display_template_id: string;
  /** Typed args. Same constraints as `HubInboxItemHeader.display_template_args`. */
  display_template_args: HubDisplayTemplateArg[];
  /**
   * Per-action attestation fragment for dashboard timeline rendering.
   *
   * Optional; absence means the row renders without a badge.
   *
   * `state` drives the `att-action` CSS class on the rendered badge.
   * `fragment` is a deterministic short hex string derived from the
   * audit-chain entry id; it gives operators a stable per-row visual hook
   * the same shape the Sprint Piece 2 attestation gallery shows.
   *
   * Important: the fragment is NOT a real per-event Ed25519 signature.
   * The audit chain itself is tamper-evident at the main-process boundary
   * (scope-lock §8); the fragment is the visible projection of the entry's
   * audit-chain identity. Real per-event signatures land post-v1.5+ in the
   * Crypto Agility Sprint.
   */
  attestation?: {
    state: "verified" | "degraded" | "unverified" | "neutral";
    fragment: string;
  };
}

/**
 * Per-agent status snapshot returned by the hub API. Mirrors the agent
 * registry record but is computed-on-read; it does not flow through the
 * audit chain by itself.
 */
export interface HubAgentStatusSnapshot {
  version: "1.1";
  agent_id: string;
  status: HubAgentStatus;
  /**
   * Reason class for the current status. Same enum as
   * `LocalAgentRecord.status_reason_class`. Stable, not free text. Present
   * only when status is `locked_down`, `error`, or `restarting`.
   */
  status_reason_class?:
    | "operator_lockdown"
    | "policy_breach"
    | "budget_hard_cap"
    | "harness_error"
    | "harness_unreachable"
    | "passphrase_required"
    | "config_drift"
    | "other";
  /** ISO8601 last-seen timestamp. */
  last_activity_at: string;
  /** Inbox-item ids currently unresolved against this agent. */
  open_inbox_item_ids: string[];
}

/**
 * Type guard for a hub inbox item with a specific kind.
 */
export function isHubInboxItemOfKind<K extends HubInboxItem["kind"]>(
  item: HubInboxItem,
  kind: K,
): item is Extract<HubInboxItem, { kind: K }> {
  return item.kind === kind;
}
