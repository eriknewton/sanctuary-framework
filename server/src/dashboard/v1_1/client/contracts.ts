/**
 * Sanctuary v1.1 Dashboard Embedded Client Script
 *
 * Returns the ES-module body as a string. The HTML shell embeds this
 * inside `<script type="module">`. Pattern matches the v1.0 dashboard.
 *
 * The client is plain TS-as-string with intentional minimal abstractions:
 * - `api(path, opts)` for hub API calls (with bearer-token + JSON body).
 * - `sse(url, handlers)` for the reconnect-and-restore SSE subscription.
 * - One `render*` function per route/region; all consume the same in-memory
 *   `state` object.
 * - State is module-local. NEVER persisted to localStorage. The sidebar
 *   collapse flag and operator-entered bearer token use sessionStorage only.
 *
 * NO localStorage writes. The one localStorage access is a read of the
 * Fleet Switcher's saved machine list (FLEET_STORAGE_KEY) for the Machines
 * screen; the Fleet Switcher page owns and writes that list. NO
 * operator-typed direct chat command at v1.1
 * (free text routes to the concierge as a UI-side suggestion engine).
 * NO verifier in-process (exit drill steps 4 + 5 display CLI commands;
 * they do NOT call the verifier from the dashboard process).
 *
 * Naming-discipline rule: no competitor names anywhere in operator-visible
 * strings.
 * No-em-dash rule: every operator-visible string here uses periods,
 * commas, colons, or parentheses.
 * UBAI-retirement rule: no Universal-Basic-AI surfaces.
 */
import { AGENT_CLOCK_FN_SOURCE, LIVENESS_SCHEDULE_FN_SOURCE } from "../../../principal-policy/posture-html-shared.js";
import { DEFAULT_ENFORCEMENT_FRESHNESS_MS, LIVENESS_BADGE_FN_SOURCE, type AgentEnforcementReason } from "../../../principal-policy/posture.js";


import { composeProtectionLayers } from "../../../agent-native/protection-layers.js";
import { HUB_APPROVAL_PASSAGE_MAX_UNITS, HUB_APPROVAL_PREVIEW_MAX_FIELDS } from "../../../contracts/v1.1/hub-events.js";
import { CARD_OPERATION_MAX_CHARS } from "../../../hub/charter-approval-bridge.js";
import { HUB_ACTIVITY_TEMPLATE_NAMESPACES } from "../../../hub/constants.js";
import type { AuditChainVerdictStatus } from "../../../operational/audit-log.js";
import { AUDIT_CHAIN_VERIFIED_MAX_AGE_MS, POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE } from "../../../principal-policy/posture-home-types.js";
import { MEMORY_SAVE_AUDIT_OPERATIONS, MEMORY_SAVE_INTENT_OPERATIONS } from "../../../principal-policy/types.js";
import { ACTIVITY_FALLBACK_TEMPLATE_BY_NAMESPACE } from "../templates.js";

/**
 * Returns the inline client script body. The HTML shell wraps this in
 * `<script type="module">` tags.
 *
 * Tests can import this string and assert the absence of forbidden
 * patterns (em-dashes, UBAI strings, MLS dead-claims, raw chat-command
 * POST paths, verifier function imports) using simple regex checks.
 */
export const LOCAL_CASTLE_WALL_SUBJECT_PLACEHOLDER =
  "__SANCTUARY_LOCAL_CASTLE_WALL_SUBJECT__";


// Must match DASHBOARD_MODE_NOT_SERVED_* in
// server/src/dashboard/standalone-mode-signal.ts. The embedded browser client
// cannot import server modules at runtime, so tests assert this pinned protocol
// tuple stays in full parity.
export const DASHBOARD_CLIENT_MODE_NOT_SERVED_STATUS = 200;
export const DASHBOARD_CLIENT_MODE_NOT_SERVED_ERROR =
  "dashboard_mode_not_served";
export const DASHBOARD_CLIENT_MODE_NOT_SERVED_MODE = "standalone";
export const DASHBOARD_CLIENT_MODE_NOT_SERVED_MESSAGE =
  "Not available in this dashboard mode.";

// Must cover AuditChainVerdictStatus in operational/audit-log.ts; the browser
// receives this typed map verbatim, and the wired test compares the whole union.
export const EVIDENCE_CHAIN_VERDICTS = {
  verified: { kind: "good", word: "CHAIN VERIFIED", summary: "Routine entries and any readable sealed region verified clean." },
  verified_suffix_only: { kind: "warn", word: "RECENT ENTRIES VERIFIED", summary: "Recent entries are verified. The sealed older region could not be verified at this privilege." },
  findings: { kind: "bad", word: "INTEGRITY FINDINGS", summary: "The server reported integrity findings." },
  key_unavailable: { kind: "unknown", word: "NOT VERIFIED", summary: "The audit key is not available, so the chain was not verified." },
} satisfies Record<AuditChainVerdictStatus, { kind: string; word: string; summary: string }>;

export const MS_PER_MINUTE = 60 * 1000;

// The operator's words for every reason the server can give for one agent's protection.
// Must match AGENT_ENFORCEMENT_REASONS in principal-policy/posture.ts; the type below refuses a missing or an extra key,
// and the wired test compares the whole served set. No row here is green: the "confirmed" row is what an expired
// confirmation says, because only agentVerdictNow may say PROTECTED, and only after it has checked the server's clock.
export const AGENT_ENFORCEMENT_WORDS = {
  confirmed: { word: "NOT CONFIRMED", sentence: "The last proof has expired. Waiting for a new one." },
  wall_not_enforcing: { word: "NOT PROTECTED", sentence: "The Castle Wall reports that it is not enforcing." },
  not_supported_on_platform: { word: "NOT CONFIRMED", sentence: "Per-agent proof is only available on a Mac." },
  agent_not_bound: { word: "NOT CONFIRMED", sentence: "This agent is not linked to the account the wall protects." },
  other_account: { word: "NOT CONFIRMED", sentence: "This agent runs under a different account from the one the wall protects." },
  shared_account: { word: "NOT CONFIRMED", sentence: "More than one agent shares this account, so the proof cannot be tied to this one." },
  owner_mismatch: { word: "NOT CONFIRMED", sentence: "This agent is enrolled under a different owner." },
  agent_state: { word: "NOT CONFIRMED", sentence: "This agent is paused, locked down, being removed or in an error state." },
  egress_not_confirmed: { word: "NOT CONFIRMED", sentence: "The agent's own network rules could not be confirmed." },
  observation_not_current: { word: "NOT CONFIRMED", sentence: "The last check is out of date." },
  live_report_future: { word: "NOT CONFIRMED", sentence: "The wall's report has a time in the future. Check this Mac's clock." },
  live_report_stale: { word: "NOT CONFIRMED", sentence: "The wall's last report is too old." },
  live_report_missing: { word: "NOT CONFIRMED", sentence: "The wall has not sent a signed report." },
  audit_not_verified: { word: "NOT CONFIRMED", sentence: "The record of what happened could not be verified." },
  evidence_not_signed: { word: "NOT CONFIRMED", sentence: "This agent's proof has no signature that could be checked." },
  // The window is the server's own evidence window, so the sentence cannot name a different one.
  no_recent_evidence: { word: "NOT CONFIRMED", sentence: `No signed proof for this agent in the last ${DEFAULT_ENFORCEMENT_FRESHNESS_MS / MS_PER_MINUTE} minutes.` },
  vault_not_confirmed: { word: "NOT CONFIRMED", sentence: "This vault is not confirmed on the Castle Wall." },
} satisfies Record<AgentEnforcementReason, { word: "NOT CONFIRMED" | "NOT PROTECTED"; sentence: string }>;


export { ACTIVITY_FALLBACK_TEMPLATE_BY_NAMESPACE, AGENT_CLOCK_FN_SOURCE, AUDIT_CHAIN_VERIFIED_MAX_AGE_MS, CARD_OPERATION_MAX_CHARS, composeProtectionLayers, HUB_ACTIVITY_TEMPLATE_NAMESPACES, HUB_APPROVAL_PASSAGE_MAX_UNITS, HUB_APPROVAL_PREVIEW_MAX_FIELDS, LIVENESS_BADGE_FN_SOURCE, LIVENESS_SCHEDULE_FN_SOURCE, MEMORY_SAVE_AUDIT_OPERATIONS, MEMORY_SAVE_INTENT_OPERATIONS, POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE };
