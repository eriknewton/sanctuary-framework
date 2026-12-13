import { fortressOwnerLabel } from "../../paths.js";
/**
 * v1.1 Server Wiring (v1.1.1 hotfix; agent-registry persistence in v1.1.5)
 *
 * v1.1.0 shipped the v1.1 module suite (dashboard / hub API / exit bundle
 * endpoints / coordination) but no entry-point server imported any of it.
 * This module builds the canonical HubService construction the dashboard
 * entry points share so the routes light up at boot without forcing each
 * caller to know the deps shape.
 *
 * The wiring is deliberately minimal at v1.1.1:
 *
 *   - Local agent registry rehydrates from the required fortress
 *     `storagePath` (`<storagePath>/state/_hub/local-agents.json`),
 *     written by `sanctuary wrap` for each successfully wrapped harness.
 *     Real harness-discovery via `discoverTenants()` remains v1.2 work.
 *   - The hub inbox projects budget warnings and agent errors from the local
 *     agent registry when the registry carries them; no shipped producer writes
 *     budget caps or error status yet, and blocked egress, privacy events and
 *     recovery prompts stay empty until their producers carry a witness the card
 *     may claim. Live Tier 1 / 2
 *     approval holds do NOT arrive through these sources: the approval
 *     channel installs a read-through Charter bridge on the HubService in
 *     `DashboardApprovalChannel.setV11Bindings`, so an empty
 *     `listPendingApprovals` here does NOT mean an empty approvals rail.
 *   - Activity feed reads from the real audit log. This is the one source
 *     that's already complete in v1.1.0 and just needs to be plugged in.
 *   - Agent controller errors on runtime harness actions that v1.1 cannot
 *     honestly execute. Channel-template binding is registry-local in v1.2,
 *     so its controller hook is a no-op and HubService persists the binding
 *     after Tier 1 approval.
 */

import type { ConstructionWork } from "../construction-work.js";
import { createHash, } from "node:crypto";

import { type SanctuaryConfig } from "../../config.js";
import type { AuditLog } from "../../operational/audit-log.js";
import {
  type AuditAttributionOptionsResolver,
} from "../../castle-wall/audit-attribution.js";
import {
  loadFortressProducerKey,
  type ProducerKeyLoad,
} from "../../castle-wall/runtime/producer-signature.js";
import { IdentityManager } from "../../cognitive/tools.js";
import {
  HubService,
  InMemoryLocalAgentRegistry,
  createHubInboxSources,
} from "../../hub/index.js";
import {
  readPersistedLocalAgents,
  readPersistedLocalAgentsStrict,
  writePersistedLocalAgents,
} from "../../hub/agent-registry-persistence.js";
import {
  CastleWallAgentController,
  type CastleWallAgentControllerDeps,
} from "./castle-wall-agent-controller.js";
import type { PrincipalPolicy } from "../../principal-policy/types.js";
import type { StorageBackend } from "../../storage/interface.js";

export interface BuildV11BindingsInputs {
  // Ownership is required even without storage; must match ConstructionWork's settlement-only contract.
  constructionWork: ConstructionWork;
  /** Optional dashboard stream sink for hub mutations. */
  streamPublisher?: import("../../hub/index.js").HubStreamPublisher;
  /** Operator identity id this hub is scoped to. */
  identityId: string;
  /** Stable fortress id surfaced through the API + dashboard top bar. */
  fortressId: string;
  /** Underlying audit log; powers the activity feed projection. */
  auditLog: AuditLog;
  /**
   * Fortress storage root. The agent registry rehydrates
   * from `<storagePath>/state/_hub/local-agents.json` (best-effort; a
   * missing or unparseable file degrades to an empty registry rather
   * than failing construction). Required because the live Castle Wall
   * controller cannot safely mutate enforcement without a fortress path.
   */
  storagePath: string;
  /**
   * Test seam for the Castle Wall network stop. Production omits this and
   * uses the real stop actuator constructed by `CastleWallAgentController`.
   */
  stopAgentEgress?: CastleWallAgentControllerDeps["stopAgentEgress"];
  /** Test seam for network restoration; production uses the real lift actuator. */
  liftAgentEgressStop?: CastleWallAgentControllerDeps["liftAgentEgressStop"];
  /**
   * Fortress storage backend. Required to wire the v1.2 operator chat
   * surfaces (encrypted thread persistence under the reserved `_chat`
   * namespace). Omit at construction time if the caller wants the v1.1
   * hub surface only; chat routes return HubCapabilityError until the
   * service is wired.
   */
  storage?: StorageBackend;
  /**
   * Fortress master key. Required to wire the v1.2 operator chat
   * surfaces (HKDF-derived purpose key for encrypted thread storage).
   * Omit and the chat service is not constructed.
   */
  masterKey?: Uint8Array;
  /** Optional loaded identity manager for fortress-scope export wiring. */
  identityManager?: IdentityManager;
  /** Optional already-loaded principal policy for fortress-scope export. */
  policy?: PrincipalPolicy;
  /** Optional loaded config for fortress-scope export metadata. */
  config?: SanctuaryConfig;
  /**
   * Optional fixed Castle Wall producer public key for read-side audit
   * attribution. Production callers usually omit this and let the wiring load
   * from `storagePath`; tests can inject a deterministic key.
   */
  pinnedProducerKeyB64url?: string | null;
  /**
   * Optional live attribution resolver. When supplied it wins over the fixed
   * key/storage loader and lets an entry point share an already-loaded key cache.
   */
  resolveAuditAttribution?: AuditAttributionOptionsResolver;
  /**
   * Optional warning sink for producer-key load failures. Default is stderr via
   * `console.error`; tests can inject a no-op when exercising unreadable keys.
   */
  warnProducerKeyUnavailable?: (reason: string) => void;
}

export interface V11Bindings {
  hubService: HubService;
  identityId: string;
  fortressId: string;
  storagePath: string;
  masterKey?: Uint8Array;
}

function buildAuditAttributionResolver(
  inputs: BuildV11BindingsInputs,
): AuditAttributionOptionsResolver {
  if (inputs.resolveAuditAttribution) return inputs.resolveAuditAttribution;
  const staticKey = inputs.pinnedProducerKeyB64url ?? null;
  const subjectFortressId = inputs.fortressId;
  if (staticKey !== null) {
    return () => ({
      pinnedProducerKeyB64url: staticKey,
      subjectFortressId,
    });
  }

  const storagePath = inputs.storagePath;
  let cached: ProducerKeyLoad | undefined;
  let lastWarnedReason: string | null = null;
  const warn =
    inputs.warnProducerKeyUnavailable ??
    ((reason: string) => {
      // SAFETY: stderr is the only operator-visible channel available in this
      // sync wiring helper; no key material is printed, only the load status.
      // Visible fail-honest path: a present-but-unusable key means Castle Wall
      // agent attribution is deliberately omitted until the key can be read.
      console.error(
        `Warning: Castle Wall audit attribution unavailable (${reason}).`,
      );
    });

  return async () => {
    if (cached?.status === "present") {
      return {
        pinnedProducerKeyB64url: cached.keyB64url,
        subjectFortressId,
      };
    }
    let load: ProducerKeyLoad;
    try {
      load = await loadFortressProducerKey(storagePath);
    } catch {
      load = { status: "unreadable", reason: "producer_key_load_threw" };
    }
    if (load.status === "present") {
      cached = load;
      lastWarnedReason = null;
      return {
        pinnedProducerKeyB64url: load.keyB64url,
        subjectFortressId,
      };
    }
    if (load.status === "unreadable" && load.reason !== lastWarnedReason) {
      lastWarnedReason = load.reason;
      warn(load.reason);
    }
    return {
      pinnedProducerKeyB64url: null,
      subjectFortressId,
    };
  };
}

/**
 * Construct the v1.1 hub bindings the dashboard entry points share. Caller
 * keeps ownership of the returned `HubService`; pass it through to the
 * dashboard layer's `setV11Bindings` setter.
 */
export function buildV11Bindings(
  inputs: BuildV11BindingsInputs,
): V11Bindings {
  const storagePath = inputs.storagePath;
  // Must match fortressOwnerLabel in paths.ts: enrollment and both dashboard boots use one resolved path label.
  const ownLabel = fortressOwnerLabel(storagePath);
  const readPersisted = () => {
    const read = readPersistedLocalAgentsStrict(storagePath);
    // An unreadable roster cannot authorize a current protection observation or a destructive rewrite.
    if (read.status === "unreadable") throw new Error("Agent roster is unreadable");
    return (read.status === "ok" ? read.agents : []).map(record => {
      // Only this resolved fortress path may inherit the operator's authority.
      try {
        const own = typeof record.identity_id === "string" && record.identity_id.startsWith("fortress:") &&
          fortressOwnerLabel(record.identity_id.slice("fortress:".length)) === ownLabel;
        return own ? { ...record, identity_id: inputs.identityId } : record;
      } catch {
        // An unresolvable foreign owner cannot inherit this fortress or disable its other records.
        return record;
      }
    });
  };
  const writePersisted = (records: ReturnType<typeof readPersistedLocalAgents>) =>
    // Persist the stable fortress owner so a primary identity change cannot strand enrollment.
    writePersistedLocalAgents(storagePath, records.map(record => record.identity_id === inputs.identityId
      ? { ...record, identity_id: ownLabel } : record));
  // Startup must match refreshPersistedLocalAgents in hub/hub-service.ts, including duplicate refusal and its note:
  // the HubService constructor seeds this empty registry through that refresh before its stream observer attaches.
  const registry = new InMemoryLocalAgentRegistry();
  const resolveAuditAttribution = buildAuditAttributionResolver(inputs);

  const inboxSources = {
    ...createHubInboxSources({
      identityId: inputs.identityId,
      agentRegistry: registry,
    }),
    // Empty on purpose, and NOT the approvals surface: live Charter holds
    // reach the inbox through the read-through bridge the approval channel
    // installs (`HubService.setCharterApprovalBridge`). Filling this in with
    // the same holds would double-count them and copy queue-owned rows into
    // `HubInboxStore`, where a decided hold could not be removed.
    listPendingApprovals: () => [],
  };
  const policyBudgetSources = {
    listPolicySummaries: () => [],
    listBudgetSummaries: () => [],
  };

  const hubService = new HubService({
    streamPublisher: inputs.streamPublisher,
    identityId: inputs.identityId,
    fortressId: inputs.fortressId,
    agentRegistry: registry,
    readPersistedLocalAgents: readPersisted,
    writePersistedLocalAgents: writePersisted,
    storagePath: inputs.storagePath,
    inboxSources,
    activitySources: {
      auditLog: inputs.auditLog,
      identityId: inputs.identityId,
      subjectFortressId: inputs.fortressId,
      resolveAuditAttribution,
    },
    policyBudgetSources,
    agentController: new CastleWallAgentController({
      storagePath: inputs.storagePath,
      fortressPath: inputs.storagePath,
      fortressId: inputs.fortressId,
      auditLog: inputs.auditLog,
      now: () => new Date(),
      getAgentRecord: (agentId) => registry.get(agentId),
      ...(inputs.stopAgentEgress
        ? { stopAgentEgress: inputs.stopAgentEgress }
        : {}),
      ...(inputs.liftAgentEgressStop
        ? { liftAgentEgressStop: inputs.liftAgentEgressStop }
        : {}),
    }),
  });
  return {
    hubService,
    identityId: inputs.identityId,
    fortressId: inputs.fortressId,
    storagePath: inputs.storagePath,
    ...(inputs.masterKey !== undefined ? { masterKey: inputs.masterKey } : {}),
  };
}

export function fortressIdFromStoragePath(storagePath: string): string {
  const digest = createHash("sha256").update(storagePath).digest("hex");
  return `fortress-${digest.slice(0, 16)}`;
}
