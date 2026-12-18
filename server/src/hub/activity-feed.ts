/**
 * Sanctuary v1.1. Operator Hub Activity Feed
 *
 * Projects audit-chain entries into `HubActivityFeedEntry` shape per
 * `server/src/contracts/v1.1/hub-events.ts`.
 *
 * Integrity model:
 * Activity feed entries are read-from-storage projections. They are NOT
 * signed envelopes themselves; integrity derives from the underlying audit
 * entry. Consumers that need to verify the feed entry MUST resolve to the
 * source audit entry by `entry_id` and verify there.
 *
 * Safe-metadata model:
 * Each entry carries `display_template_id` + typed `display_template_args`.
 * No raw audit `details` content crosses the API surface. The dashboard
 * resolves the template id against its catalog (Prompt 8).
 */

import { createHash } from "node:crypto";

import type { AuditEntry } from "../operational/audit-log.js";
import { parseIsoInstantWithOffset } from "../core/time.js";
import type { LocalAgentRecord } from "../contracts/v1.1/local-agent-records.js";
import type {
  HubActivityFeedEntry,
  HubDisplayTemplateArg,
} from "../contracts/v1.1/hub-events.js";
import {
  auditEntryAgentId,
  verifiedCastleWallAuditAttribution,
  type AuditAttributionOptions,
} from "../castle-wall/audit-attribution.js";
import { publicAgentIdForVerifiedAttribution } from "./agent-attribution.js";
import type { HubActivitySources } from "./types.js";
import {
  HUB_ACTIVITY_DEFAULT_LIMIT,
  HUB_ACTIVITY_MAX_LIMIT,
  HUB_ACTIVITY_TEMPLATE_NAMESPACES,
  HUB_ROSTER_ACTIVITY_OPERATIONS,
} from "./constants.js";

export type HubActivityCategory = HubActivityFeedEntry["category"];

interface ActivityFilter {
  /** ISO8601 lower bound (inclusive). */
  since?: string;
  /** Max entries to return. Defaults + clamps applied. */
  limit?: number;
  /** Restrict to one agent_id. */
  agent_id?: string;
  /** Restrict to one category. */
  category?: HubActivityCategory;
}

/**
 * Coarse audit-operation → activity category map. Operation names are
 * stable strings emitted by the various enforcement layers.
 *
 * Anything not classified maps to "other".
 *
 * Lifecycle bucket per dashboard binding addendum §1.2: covers
 * `wrap`, `unwrap`, `lockdown`, `pause`, `resume`, `restart`, plus
 * fortress-scope and per-agent suffixed forms emitted by the hub Tier 1
 * control handlers (e.g. `fortress_lockdown_engaged`,
 * `agent_lockdown_engaged`, `agent_policy_change_engaged`,
 * `fortress_lockdown_lifted`).
 */
const LIFECYCLE_VERBS = [
  "wrap",
  "unwrap",
  "lockdown",
  "pause",
  "resume",
  "restart",
] as const;

// Must match renderAgentTimeline in dashboard/v1_1/client.ts: a category is not evidence of an audit layer.
function categorizeOperation(
  layer: AuditEntry["layer"],
  operation: string,
): HubActivityCategory {
  const op = operation.toLowerCase();
  // Must match ACTIVITY_CATEGORIES_KEEPING_OWN_SENTENCE in dashboard/v1_1/templates.ts: a rule filing into a kept
  // category must keep its sentence true, so privacy accepts only privacy_event or privacy_ names; other records any audit event.
  if (op === "privacy_event" || op.startsWith("privacy_")) return "privacy";
  if (op.includes("approval") || op.includes("approved")) return "approval";
  if (
    op.includes("denied") ||
    op.endsWith("_deny") ||
    op === "policy_deny"
  ) {
    return "denial";
  }
  if (op.includes("egress") || op.includes("upstream_call")) return "egress";
  if (op.startsWith("handoff_") || op === "handoff") return "handoff";
  if ((LIFECYCLE_VERBS as readonly string[]).includes(op)) return "lifecycle";
  if (op.startsWith("agent_")) return "lifecycle";
  if (
    op.startsWith("fortress_") &&
    LIFECYCLE_VERBS.some((verb) => op.includes(verb))
  ) {
    return "lifecycle";
  }
  if (op.startsWith("policy_")) return "policy_decision";
  if (op.startsWith("config_") || op === "policy_change") return "config";
  if (layer === "l2") return "policy_decision";
  return "other";
}

/**
 * Map a category to its template namespace. The actual template id is
 * `<namespace>.<operation>` so the dashboard can scope display strings
 * per operation while keeping the namespace stable.
 */
function templateIdFor(
  category: HubActivityCategory,
  operation: string,
): string {
  const namespace = HUB_ACTIVITY_TEMPLATE_NAMESPACES[category];
  return `${namespace}.${operation}`;
}

// Must match HUB_ROSTER_ACTIVITY_OPERATIONS in hub/constants.ts, the one list its writer (HubService) also uses.
const HUB_ROSTER_OPERATIONS: ReadonlySet<string> = new Set(Object.values(HUB_ROSTER_ACTIVITY_OPERATIONS));

/**
 * The agent a hub-authored roster row is about, for its display sentence only. `details` is not attribution evidence,
 * so this never sets the entry's `agent_id` (attribution and the per-agent filter stay signature-gated). It is served
 * only for an operation on the closed roster list, written at layer l2 under this feed's own operator identity, which
 * HubService is the only writer of; any other row naming an agent only in its details stays on the diagnostic fallback.
 */
function hubRosterRowAgentId(
  entry: AuditEntry,
  operatorIdentityId: string,
): string | undefined {
  if (
    entry.layer !== "l2" ||
    entry.identity_id !== operatorIdentityId ||
    !HUB_ROSTER_OPERATIONS.has(entry.operation)
  ) {
    return undefined;
  }
  const agentId = (entry.details as Record<string, unknown> | undefined)?.agent_id;
  return typeof agentId === "string" && agentId.length > 0 ? agentId : undefined;
}

/**
 * Build the typed args array. Only safe-shape values are added; raw
 * `details` content is never copied into args except the one typed agent
 * id of a hub-authored roster row (hubRosterRowAgentId). The dashboard
 * renders the template using these typed args.
 */
function buildTemplateArgs(
  entry: AuditEntry,
  agentIdHint?: string,
  rosterRowAgentId?: string,
): HubDisplayTemplateArg[] {
  const args: HubDisplayTemplateArg[] = [
    { kind: "iso8601", value: entry.timestamp },
    { kind: "identity_id", value: entry.identity_id },
  ];
  // A verified subject always wins; a roster row's own agent id is used only when there is none.
  const agentId = agentIdHint ?? rosterRowAgentId;
  if (agentId) {
    args.push({ kind: "agent_id", value: agentId });
  }
  const details = entry.details as Record<string, unknown> | undefined;
  if (details) {
    const proposed = details.proposed_template;
    const current = details.current_template;
    if (typeof current === "string" && current.length > 0) {
      args.push({ kind: "channel_template_id", value: current });
    }
    if (typeof proposed === "string" && proposed.length > 0) {
      args.push({ kind: "policy_id", value: proposed });
    }
  }
  return args;
}

/**
 * Pull a safe `agent_id` hint out of the audit entry. Attribution is projected
 * only when the persisted producer signature re-verifies and the subject is
 * derived from the signed canonical body.
 */
function extractAgentIdHint(
  entry: AuditEntry,
  attribution: AuditAttributionOptions,
  localAgents: ReadonlyArray<LocalAgentRecord>,
): string | undefined {
  const verifiedSubject = auditEntryAgentId(entry, attribution);
  return verifiedSubject === null
    ? undefined
    : publicAgentIdForVerifiedAttribution(verifiedSubject, localAgents);
}

/**
 * Derive a short visible hex fragment from the audit-chain entry id.
 *
 * Shape is `<4hex>..<2hex>` (6 hex chars total) to match the Sprint Piece 2
 * attestation gallery example (`9c7d..2a`). Deterministic: same entry id
 * always derives the same fragment. NOT a per-event signature; the audit
 * chain itself is the integrity claim.
 */
function deriveAttestationFragment(entryId: string): string {
  const hash = createHash("sha256").update(entryId).digest("hex");
  return `${hash.slice(0, 4)}..${hash.slice(4, 6)}`;
}

function projectEntry(
  entry: AuditEntry,
  attribution: AuditAttributionOptions,
  localAgents: ReadonlyArray<LocalAgentRecord>,
  operatorIdentityId: string,
): HubActivityFeedEntry {
  const verified = verifiedCastleWallAuditAttribution(entry, attribution);
  const agentIdHint =
    verified === null
      ? extractAgentIdHint(entry, attribution, localAgents)
      : publicAgentIdForVerifiedAttribution(verified.agentId, localAgents);
  const category = categorizeOperation(entry.layer, entry.operation);
  const entryId = `${entry.timestamp}|${entry.operation}|${entry.identity_id}`;
  return {
    version: "1.1",
    entry_id: entryId,
    emitted_at: verified?.signedTimestamp ?? entry.timestamp,
    ...(agentIdHint ? { agent_id: agentIdHint } : {}),
    identity_id: entry.identity_id,
    category,
    display_template_id: templateIdFor(category, entry.operation),
    display_template_args: buildTemplateArgs(entry, agentIdHint, hubRosterRowAgentId(entry, operatorIdentityId)),
    attestation: {
      state: verified !== null ? "verified" : "degraded",
      fragment: deriveAttestationFragment(entryId),
    },
  };
}

async function resolveActivityAttribution(
  sources: HubActivitySources,
): Promise<AuditAttributionOptions> {
  if (sources.resolveAuditAttribution) {
    return sources.resolveAuditAttribution();
  }
  return {
    pinnedProducerKeyB64url: sources.pinnedProducerKeyB64url ?? null,
    subjectFortressId: sources.subjectFortressId ?? null,
  };
}

function listActivityLocalAgents(
  sources: HubActivitySources,
): ReadonlyArray<LocalAgentRecord> {
  return sources.listLocalAgents ? sources.listLocalAgents() : [];
}

/**
 * Pull a filtered, paginated activity feed projection from the audit log.
 */
export async function aggregateActivity(
  sources: HubActivitySources,
  filter: ActivityFilter = {},
): Promise<HubActivityFeedEntry[]> {
  const limit = Math.min(
    Math.max(0, filter.limit ?? HUB_ACTIVITY_DEFAULT_LIMIT),
    HUB_ACTIVITY_MAX_LIMIT,
  );

  // Pull a generous window from the audit log so post-projection filters
  // still leave enough rows to honor the requested limit.
  const queryResult = await sources.auditLog.query({
    limit: Math.max(limit * 4, limit),
    ...(filter.since !== undefined ? { since: filter.since } : {}),
  });
  const attribution = await resolveActivityAttribution(sources);
  const localAgents = listActivityLocalAgents(sources);

  const projected = queryResult.entries
    .filter(
      (e) =>
        e.identity_id === sources.identityId ||
        verifiedCastleWallAuditAttribution(e, attribution) !== null,
    )
    .map((entry) => projectEntry(entry, attribution, localAgents, sources.identityId));

  let filtered = projected;
  if (filter.since !== undefined) {
    const sinceMs = parseIsoInstantWithOffset(filter.since);
    filtered = filtered.filter((e) => {
      const emittedMs = parseIsoInstantWithOffset(e.emitted_at);
      return sinceMs !== undefined && emittedMs !== undefined
        ? emittedMs >= sinceMs
        : e.emitted_at >= filter.since!;
    });
  }
  if (filter.agent_id) {
    filtered = filtered.filter((e) => e.agent_id === filter.agent_id);
  }
  if (filter.category) {
    filtered = filtered.filter((e) => e.category === filter.category);
  }

  return filtered.slice(0, limit);
}
