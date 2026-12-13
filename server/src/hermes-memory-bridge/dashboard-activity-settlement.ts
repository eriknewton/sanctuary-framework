import { MEMORY_PASSAGE_DOCUMENT_PREFIX } from "../sdw/adapters/sdw-memory-backend.js";
import type { AuditEntry } from "../operational/audit-log.js";
import { documentKey, isSdwIdentifier } from "../sdw/grammar.js";
import { ID_GRAMMAR } from "./fortress-path.js";
import type { HermesMemoryActivityRow } from "./dashboard-activity-contract.js";

// Must match AuditForwarder in process-shell.ts and the owner verb audit operations in cli/hermes-memory.ts.
const BRIDGE = "hermes_memory_bridge", DELETE = "hermes_memory_owner_delete", RECOVER = "hermes_save_recovered";
const RECALL_IDS_LIMIT = 10; // The operator view shows at most ten passage identifiers per recall.
function corpusDocumentKey(value: unknown): string | null {
  if (!identifier(value)) return null;
  // Audit ids use mem.<owner>.<passage>; corpus keys add doc. via the shared storage grammar.
  return value.startsWith("doc.") ? value : documentKey(value);
}
function identifier(value: unknown): value is string { return typeof value === "string" && isSdwIdentifier(value); }

/** Pair the full retained chain in linear work before any display slice; never inspect corpus values. */
export function settleHermesMemoryActivity(entries: readonly AuditEntry[], fortressId: string,
  corpusKeys: Set<string>, unfinishedSave: boolean): HermesMemoryActivityRow[] {
  const relevant = entries.filter(e => e.operation === BRIDGE || e.operation === DELETE || e.operation === RECOVER);
  // Prefix metadata is indexed once, avoiding an events-times-corpus scan under repeated saves.
  const present = new Set(corpusKeys);
  for (const key of corpusKeys) for (let dot = key.indexOf("."); dot >= 0; dot = key.indexOf(".", dot + 1)) present.add(key.slice(0, dot));
  const holds = new Set<string>();
  let pending: { id: string; priorHold: boolean } | undefined;
  const identity = (d: Record<string, unknown>) => JSON.stringify([corpusDocumentKey(d.document_id), d.passage_id]);
  for (const entry of relevant) {
    if (entry.operation !== DELETE) continue;
    const d = entry.details ?? {}, id = identity(d);
    if (d.outcome === "intent") {
      pending = { id, priorHold: holds.has(id) };
      holds.add(id);
      continue;
    }
    if (d.outcome === "interrupted" || d.outcome === "failed_unrestored" || d.outcome === "indeterminate") holds.add(id);
    else if (d.outcome === "deleted") holds.delete(id);
    else if ((d.outcome === "not_attempted" || d.outcome === "failed_restored") && pending?.id === id && !pending.priorHold) {
      // A restored attempt settles its own intent, never an earlier unresolved delete.
      holds.delete(id);
    }
    pending = undefined;
  }
  const deleted = new Set<string>(), failures = new Map<string, "refused" | "unsettled">();
  let laterLatch = false, laterRecovery = false, malformedTerminal = false;
  const rows: HermesMemoryActivityRow[] = [];
  for (let index = relevant.length - 1; index >= 0; index--) {
    const entry = relevant[index]!, d = entry.details ?? {};
    if (entry.operation === DELETE) { if (d.outcome === "deleted") deleted.add(identity(d)); continue; }
    if (entry.operation === RECOVER) { laterRecovery = true; continue; }
    if (d.kind === "latch") { laterLatch = true; continue; }
    if (d.kind === "insert_refused" || d.kind === "insert_unconfirmed") {
      if (!identifier(d.entryId) || !identifier(d.passage_id)) malformedTerminal = true;
      else failures.set(JSON.stringify([d.entryId, d.passage_id]), d.kind === "insert_refused" ? "refused" : "unsettled");
      continue;
    }
    if (d.kind !== "insert_admitted" && d.kind !== "memory_recall") continue;
    const agent = typeof d.agent_id === "string" && d.agent_id.startsWith("agent:") && ID_GRAMMAR.test(d.agent_id.slice("agent:".length)) ? d.agent_id : "unknown";
    const base = { timestamp: Number.isFinite(Date.parse(entry.timestamp)) ? new Date(entry.timestamp).toISOString() : "",
      agent_id: agent, agent_label: "Hermes" as const, fortress_id: fortressId };
    if (d.kind === "memory_recall") {
      rows.push({ ...base, action: "recalled", settlement: "recorded", entry_id: null,
        passage_ids: Array.isArray(d.passage_ids) ? d.passage_ids.filter((id): id is string => typeof id === "string").slice(0, RECALL_IDS_LIMIT) : [] });
      continue;
    }
    const pair = JSON.stringify([d.entryId, d.passage_id]);
    // The bridge principal names the saving agent; its admission alone never proves durable corpus membership.
    const valid = identifier(d.entryId) && identifier(d.passage_id) && identifier(d.document_id) && agent !== "unknown" &&
      corpusDocumentKey(d.document_id) === documentKey(`${MEMORY_PASSAGE_DOCUMENT_PREFIX}.${agent.slice("agent:".length)}.${d.passage_id}`);
    const failure = failures.get(pair);
    const settlement = failure === "refused" ? "refused" : deleted.has(identity(d)) ? "deleted" :
      !valid || failure || laterLatch || laterRecovery || malformedTerminal || holds.has(identity(d)) || unfinishedSave || !present.has(corpusDocumentKey(d.document_id) ?? "") ? "unsettled" : "confirmed";
    rows.push({ ...base, settlement, action: settlement === "confirmed" ? "saved" : `save_${settlement}`,
      passage_ids: identifier(d.passage_id) ? [d.passage_id] : [], entry_id: identifier(d.entryId) ? d.entryId : null });
    // Entry numbers restart with a bridge process; a terminal belongs to the nearest preceding admission.
    failures.delete(pair);
  }
  return rows;
}
