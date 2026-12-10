import type { ProtectionSubjectLookup } from "./agent-attribution.js";
/**
 * Sanctuary v1.1. Local Agent Registry (in-memory implementation)
 *
 * Holds the authoritative `LocalAgentRecord` set for the hub API. The hub
 * does not invent records; it accepts an injected source. This module
 * provides the default in-memory implementation that wrap / unwrap /
 * lockdown / policy-bind callers can mutate.
 *
 * Persistence is intentionally out of scope here; v1.1 wraps persist their
 * own fortress-bound state; this registry is the live read-side projection
 * the hub serves to the dashboard. Persistent re-hydration is a v1.x
 * follow-up.
 *
 * Local-only invariant:
 * Every record describes an agent wrapped on this fortress. The registry
 * MUST NOT carry records sourced from other fortresses; the hub layer
 * blocks cross-fortress filters at the API surface.
 *
 * No-secret invariant:
 * Records carry policy ids, model ids, harness ids; not secrets. Adding
 * a record with a secret-shaped field is rejected.
 */

import type { HubAgentStatus } from "../contracts/v1.1/constants.js";
import type {
  LocalAgentRecord,
  LocalAgentRegistryFilter,
  LocalHarnessKind,
} from "../contracts/v1.1/local-agent-records.js";
import type { ChannelTemplateId } from "../policy-engine/constants.js";
import type { HubAgentRegistrySource, HubAgentRegistryChangeListener } from "./types.js";
import { HubConflictError, HubNotFoundError, HubValidationError } from "./errors.js";

const FORBIDDEN_RECORD_KEYS = new Set([
  "private_key",
  "passphrase",
  "recovery_seed",
  "secret",
  "api_key",
  "token",
  "auth_token",
  "bearer_token",
]);

/**
 * Reject records whose surface keys collide with the no-secret invariant.
 *
 * The whole-record shape is enforced by the contract type; this is a
 * defense-in-depth check that catches accidental backend authors stuffing
 * a stray field into the record before storing.
 */
function assertNoSecretFields(record: LocalAgentRecord): void {
  for (const key of Object.keys(record)) {
    if (FORBIDDEN_RECORD_KEYS.has(key.toLowerCase())) {
      throw new HubValidationError(
        `local agent record carries forbidden secret-shaped field: ${key}`,
      );
    }
  }
  // Provider block has its own narrow shape; check it too.
  for (const key of Object.keys(record.model_provider)) {
    if (FORBIDDEN_RECORD_KEYS.has(key.toLowerCase())) {
      throw new HubValidationError(
        `local agent record model_provider carries forbidden secret-shaped field: ${key}`,
      );
    }
  }
}

export class InMemoryLocalAgentRegistry implements HubAgentRegistrySource {
  private records: Map<string, LocalAgentRecord> = new Map();
  private subjects = new Map<string, Set<string>>();
  private subjectByAgent = new Map<string, string>();

  /** Must match HubAgentRegistrySource.lookupProtectionSubject in types.ts; no list or sort participates. */
  lookupProtectionSubject(subject: string): ProtectionSubjectLookup {
    const ids = this.subjects.get(subject);
    if (!ids?.size) return { kind: "none" };
    if (ids.size !== 1) return { kind: "ambiguous" };
    return { kind: "unique", record: this.records.get(ids.values().next().value!)! };
  }

  private removeSubject(agentId: string): void {
    const subject = this.subjectByAgent.get(agentId);
    if (subject === undefined) return;
    const ids = this.subjects.get(subject)!;
    ids.delete(agentId);
    if (!ids.size) this.subjects.delete(subject);
    this.subjectByAgent.delete(agentId);
  }

  private listener?: HubAgentRegistryChangeListener;
  private listenerErrors = 0;

  /** Count failed notifications without retaining records or exception details. */
  get listenerErrorCount(): number { return this.listenerErrors; }

  /** Attach the sole stream observer; disposal releases its reference. */
  subscribe(listener: HubAgentRegistryChangeListener): () => void {
    // A single owner bounds callback retention and synchronous work per mutation.
    if (this.listener) throw new HubConflictError("registry observer already attached");
    this.listener = listener;
    return () => { if (this.listener === listener) this.listener = undefined; };
  }

  private notify(agentId: string, record: LocalAgentRecord | null): void {
    try { this.listener?.(agentId, record); }
    catch {
      // Saturating accounting keeps delivery failures observable without blocking a committed mutation.
      this.listenerErrors = Math.min(Number.MAX_SAFE_INTEGER, this.listenerErrors + 1);
    }
  }

  constructor(seed?: LocalAgentRecord[]) {
    if (seed) {
      for (const r of seed) this.put(r);
    }
  }

  /**
   * Insert or replace a record. Used by `sanctuary wrap`-side code to
   * register a freshly wrapped agent.
   */
  put(record: LocalAgentRecord): void {
    assertNoSecretFields(record);
    const prior = this.records.get(record.agent_id);
    this.removeSubject(record.agent_id);
    if (record.protection_subject) {
      const ids = this.subjects.get(record.protection_subject) ?? new Set<string>();
      ids.add(record.agent_id);
      this.subjects.set(record.protection_subject, ids);
      this.subjectByAgent.set(record.agent_id, record.protection_subject);
    }
    this.records.set(record.agent_id, record);
    // Must match snapshotForRecord in hub-service.ts: unchanged persisted refreshes must not trigger refetch loops.
    // An identity change is a roster change for the hub's own view even when the snapshot fields stand still, so it
    // notifies too (the stream's identity guard in hub-service.ts announces or drops the id on it).
    if (!prior || prior.status !== record.status || prior.status_reason_class !== record.status_reason_class ||
        prior.last_activity_at !== record.last_activity_at || prior.identity_id !== record.identity_id) {
      this.notify(record.agent_id, record);
    }
  }

  /**
   * Remove a record entirely. Used after an approved unwrap completes.
   */
  remove(agentId: string): void {
    this.removeSubject(agentId);
    if (this.records.delete(agentId)) this.notify(agentId, null);
  }

  list(filter?: LocalAgentRegistryFilter): LocalAgentRecord[] {
    let entries = Array.from(this.records.values());

    if (filter?.identity_id) {
      entries = entries.filter((r) => r.identity_id === filter.identity_id);
    }
    if (filter?.harnesses && filter.harnesses.length > 0) {
      const allowed = new Set<LocalHarnessKind>(filter.harnesses);
      entries = entries.filter((r) => allowed.has(r.harness));
    }
    if (filter?.statuses && filter.statuses.length > 0) {
      const allowed = new Set<HubAgentStatus>(filter.statuses);
      entries = entries.filter((r) => allowed.has(r.status));
    }

    // Stable sort by agent_id so paginated results stay deterministic.
    entries.sort((a, b) => a.agent_id.localeCompare(b.agent_id));

    if (filter?.cursor) {
      const idx = entries.findIndex((r) => r.agent_id === filter.cursor);
      if (idx >= 0) entries = entries.slice(idx + 1);
    }

    if (filter?.limit !== undefined) {
      // Must match the over-fetch in HubService.listAgents (hub-service.ts), which hides ABSENT agents after paging.
      const limit = Math.max(0, Math.floor(filter.limit));
      entries = entries.slice(0, limit);
    }

    return entries;
  }

  get(agentId: string): LocalAgentRecord | null {
    return this.records.get(agentId) ?? null;
  }

  updateStatus(
    agentId: string,
    status: HubAgentStatus,
    statusReasonClass?: LocalAgentRecord["status_reason_class"],
  ): LocalAgentRecord {
    const prior = this.records.get(agentId);
    if (!prior) throw new HubNotFoundError(`agent ${agentId}`);
    const next: LocalAgentRecord = {
      ...prior,
      status,
      ...(statusReasonClass !== undefined
        ? { status_reason_class: statusReasonClass }
        : { status_reason_class: undefined }),
      last_activity_at: new Date().toISOString(),
    };
    // Strip the optional field if cleared, to keep the JSON tight.
    if (next.status_reason_class === undefined) {
      delete (next as { status_reason_class?: unknown }).status_reason_class;
    }
    this.records.set(agentId, next);
    this.notify(agentId, next);
    return next;
  }

  updatePolicyBinding(agentId: string, policyId: string): LocalAgentRecord {
    if (!policyId || typeof policyId !== "string") {
      throw new HubValidationError("policyId required");
    }
    const prior = this.records.get(agentId);
    if (!prior) throw new HubNotFoundError(`agent ${agentId}`);
    const next: LocalAgentRecord = {
      ...prior,
      policy_id: policyId,
      last_activity_at: new Date().toISOString(),
    };
    this.records.set(agentId, next);
    // Binding ids are absent from snapshotForRecord in hub-service.ts; only its activity timestamp can change here.
    if (prior.last_activity_at !== next.last_activity_at) this.notify(agentId, next);
    return next;
  }

  updateChannelTemplateBinding(
    agentId: string,
    templateId: ChannelTemplateId,
  ): LocalAgentRecord {
    const prior = this.records.get(agentId);
    if (!prior) throw new HubNotFoundError(`agent ${agentId}`);
    const next: LocalAgentRecord = {
      ...prior,
      channel_template_id: templateId,
      last_activity_at: new Date().toISOString(),
    };
    this.records.set(agentId, next);
    // Binding ids are absent from snapshotForRecord in hub-service.ts; only its activity timestamp can change here.
    if (prior.last_activity_at !== next.last_activity_at) this.notify(agentId, next);
    return next;
  }

  /**
   * Test/inspection helper. Not part of the source interface.
   */
  size(): number {
    return this.records.size;
  }
}
