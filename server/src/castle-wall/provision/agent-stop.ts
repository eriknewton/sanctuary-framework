import { writeFileCustody } from "../../storage/custody-fs.js";
import { operatorChange, filesystemOperator } from "../../storage/operator-fs.js";
/**
 * Per-agent network stop for Castle Wall confined agents.
 *
 * This is the first dashboard-originated enforcement mutation. The dashboard
 * still writes only operator-owned rule files; the root daemon remains the
 * signer and system-extension publisher.
 */

import { createHash } from "node:crypto";
import {
  readFile,
} from "node:fs/promises";
import { join } from "node:path";

import {
  egressRulesDir,
  restoreProvisionedEgressRules,
  scrubProvisionedEgressRules,
  snapshotProvisionedEgressRules,
  type PolicyReloadTrigger,
  type ProvisionedEgressRuleFile,
} from "./egress.js";
import { egressPolicyWriterLock } from "./lockfile.js";
import { loadExclusiveRoutingMarker } from "../allowlist/routing-marker.js";
import { validateAgentOrigin } from "../allowlist/agent-origin.js";
import { isAgentMatchableAllowRuleFile } from "../allowlist/agent-matchable.js";
import { resolveCastleWallSocketPath } from "../runtime/socket-path.js";
import {
  queryMacOSEnforcementAvailability,
  type ResolvedEnforcementAvailability,
} from "../runtime/enforcement-availability.js";
import { requestPolicyReload } from "../runtime/policy-reload-client.js";
import { protectionSubjectForUid } from "../subject-binding.js";

const SUPPORTED_AGENT_STOP_PLATFORM: NodeJS.Platform = "darwin";

export const AGENT_STOP_REASON_CODES = [
  "stop_unsupported_platform",
  "stop_agent_not_confined",
  "stop_uid_binding_mismatch",
  "stop_enforcement_not_verified",
  "stop_policy_writer_busy",
  "stop_residual_allow_rules",
  "stop_reload_unconfirmed",
  "stop_snapshot_missing",
] as const;

export type AgentStopReasonCode = (typeof AGENT_STOP_REASON_CODES)[number];

export class AgentEgressStopError extends Error {
  readonly reasonCode: AgentStopReasonCode;

  constructor(reasonCode: AgentStopReasonCode, message?: string) {
    super(message ?? reasonCode);
    this.reasonCode = reasonCode;
    this.name = "AgentEgressStopError";
  }
}

export interface StopAgentEgressObservation {
  outcome: "engaged" | "partial";
  agent_uid: number;
  revoked_rule_ids: string[];
  residual_allow_count: number;
  reload_confirmed: boolean;
  snapshot_path: string;
  reason_code?: AgentStopReasonCode;
}

export interface LiftAgentEgressStopObservation {
  restored_rule_ids: string[];
  removed_rule_ids: string[];
  reload_confirmed: boolean;
  snapshot_path: string;
}

export interface StopAgentEgressInput {
  agentId: string;
  protectionSubject?: string;
  fortressId: string;
  fortressPath: string;
  storagePath: string;
  platform?: NodeJS.Platform;
  now?: () => Date;
  queryEnforcement?: (
    socketPath: string,
  ) => Promise<ResolvedEnforcementAvailability>;
  reloadPolicy?: PolicyReloadTrigger;
  afterScrub?: () => Promise<void>;
}

export interface LiftAgentEgressStopInput {
  agentId: string;
  fortressPath: string;
  storagePath: string;
  /** Execution platform; defaults to the current process platform. */
  platform?: NodeJS.Platform;
  reloadPolicy?: PolicyReloadTrigger;
}

function stopSnapshotPath(storagePath: string, agentId: string): string {
  const digest = createHash("sha256").update(agentId).digest("hex").slice(0, 24);
  return join(storagePath, "state", "_hub", "stop-snapshots", `${digest}.json`);
}

function agentMatchableSelector(fortressPath: string) {
  const rulesDir = egressRulesDir(fortressPath);
  return (filename: string): Promise<boolean> =>
    isAgentMatchableAllowRuleFile(join(rulesDir, filename));
}

async function readAgentOriginUid(fortressPath: string): Promise<number> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(
      await readFile(
        join(fortressPath, "policy", "egress", "agent-origin.json"),
        "utf8",
      ),
    );
  } catch {
    throw new AgentEgressStopError("stop_agent_not_confined");
  }
  const origin = validateAgentOrigin(parsed);
  if (origin === null || origin.mode !== "uid") {
    throw new AgentEgressStopError("stop_agent_not_confined");
  }
  const agentUid = origin.agent_uid;
  if (typeof agentUid !== "number" || !Number.isInteger(agentUid)) {
    throw new AgentEgressStopError("stop_agent_not_confined");
  }
  return agentUid;
}

async function resolveConfinedUid(input: StopAgentEgressInput): Promise<number> {
  let marker;
  try {
    marker = await loadExclusiveRoutingMarker(input.fortressPath);
  } catch {
    throw new AgentEgressStopError("stop_agent_not_confined");
  }
  if (marker === null || marker.agent_id !== input.agentId) {
    throw new AgentEgressStopError("stop_agent_not_confined");
  }
  const agentOriginUid = await readAgentOriginUid(input.fortressPath);
  if (agentOriginUid !== marker.agent_uid) {
    throw new AgentEgressStopError("stop_uid_binding_mismatch");
  }
  const expectedSubject = protectionSubjectForUid(input.fortressId, marker.agent_uid);
  if (
    expectedSubject === null ||
    input.protectionSubject === undefined ||
    input.protectionSubject !== expectedSubject
  ) {
    throw new AgentEgressStopError("stop_uid_binding_mismatch");
  }
  return marker.agent_uid;
}

async function writeStopSnapshot(
  path: string,
  base: string,
  input: {
    agentId: string;
    agentUid: number;
    capturedAt: string;
    files: readonly ProvisionedEgressRuleFile[];
  },
): Promise<void> {
  await writeFileCustody(
    path,
    JSON.stringify(
      {
        version: 1,
        agent_id: input.agentId,
        agent_uid: input.agentUid,
        captured_at: input.capturedAt,
        files: input.files,
      },
      null,
      2,
    ),
    { mode: 0o600, fortressBase: base },
  );
}

async function readStopSnapshot(
  path: string,
): Promise<ReadonlyArray<ProvisionedEgressRuleFile>> {
  const parsed = JSON.parse(await readFile(path, "utf8")) as {
    files?: unknown;
  };
  if (!Array.isArray(parsed.files)) {
    throw new AgentEgressStopError("stop_agent_not_confined");
  }
  return parsed.files as ProvisionedEgressRuleFile[];
}

async function defaultReloadPolicy(
  fortressPath: string,
): Promise<{ ok: boolean; error?: string }> {
  return requestPolicyReload(fortressPath, "darwin");
}

async function verifyGreenEnforcement(input: StopAgentEgressInput): Promise<void> {
  const socketPath = resolveCastleWallSocketPath({
    platform: "darwin",
    fortressPath: input.fortressPath,
  }).path;
  const query = input.queryEnforcement ?? queryMacOSEnforcementAvailability;
  let resolved: ResolvedEnforcementAvailability;
  try {
    resolved = await query(socketPath);
  } catch (err) {
    throw new AgentEgressStopError(
      "stop_enforcement_not_verified",
      err instanceof Error ? err.message : String(err),
    );
  }
  // A stop reported without a verified-green enforcement probe would claim an
  // effect the kernel never applied.
  if (resolved.status !== "live") {
    throw new AgentEgressStopError(
      "stop_enforcement_not_verified",
      resolved.reason,
    );
  }
}

export async function stopAgentEgress(
  input: StopAgentEgressInput,
): Promise<StopAgentEgressObservation> {
  const platform = input.platform ?? process.platform;
  // A stop requires supported enforcement; must match the platform gate in liftAgentEgressStop in this file.
  if (platform !== SUPPORTED_AGENT_STOP_PLATFORM) {
    throw new AgentEgressStopError("stop_unsupported_platform");
  }
  const agentUid = await resolveConfinedUid(input);
  await verifyGreenEnforcement(input);

  let holderDescription = "";
  const lock = egressPolicyWriterLock(input.fortressPath, (holder) => {
    holderDescription = holder;
  });
  const release = await lock.acquire();
  if (release === null) {
    throw new AgentEgressStopError(
      "stop_policy_writer_busy",
      holderDescription,
    );
  }

  const select = agentMatchableSelector(input.fortressPath);
  const snapshotPath = stopSnapshotPath(input.storagePath, input.agentId);
  try {
    const snapshot = await snapshotProvisionedEgressRules(
      input.fortressPath,
      input.agentId,
      select,
    );
    await writeStopSnapshot(snapshotPath, input.storagePath, {
      agentId: input.agentId,
      agentUid,
      capturedAt: (input.now ?? (() => new Date()))().toISOString(),
      files: snapshot,
    });
    const scrubbed = await scrubProvisionedEgressRules({
      fortressPath: input.fortressPath,
      harnessId: input.agentId,
      select,
      lockAlreadyHeld: true,
    });
    if (input.afterScrub !== undefined) await input.afterScrub();
    const residual = await snapshotProvisionedEgressRules(
      input.fortressPath,
      input.agentId,
      select,
    );
    // The stop is a stop only if nothing the agent could match survives.
    if (residual.length !== 0) {
      await restoreProvisionedEgressRules({
        fortressPath: input.fortressPath,
        harnessId: input.agentId,
        snapshot,
        select,
        lockAlreadyHeld: true,
      });
      throw new AgentEgressStopError("stop_residual_allow_rules");
    }
    const reload = await (input.reloadPolicy ?? (() => defaultReloadPolicy(input.fortressPath)))();
    // An unconfirmed reload means the running filter is still serving the
    // prior composition, so this is partial, not success.
    if (!reload.ok) {
      return {
        outcome: "partial",
        agent_uid: agentUid,
        revoked_rule_ids: scrubbed.removedRuleIds,
        residual_allow_count: 0,
        reload_confirmed: false,
        snapshot_path: snapshotPath,
        reason_code: "stop_reload_unconfirmed",
      };
    }
    return {
      outcome: "engaged",
      agent_uid: agentUid,
      revoked_rule_ids: scrubbed.removedRuleIds,
      residual_allow_count: 0,
      reload_confirmed: true,
      snapshot_path: snapshotPath,
    };
  } finally {
    await release();
  }
}

export async function liftAgentEgressStop(
  input: LiftAgentEgressStopInput,
): Promise<LiftAgentEgressStopObservation> {
  const platform = input.platform ?? process.platform;
  // The lift may only reverse what a supported stop could have engaged, so it shares the stop's platform boundary.
  // This must match the platform gate in stopAgentEgress in this file.
  if (platform !== SUPPORTED_AGENT_STOP_PLATFORM) {
    throw new AgentEgressStopError("stop_unsupported_platform");
  }
  const select = agentMatchableSelector(input.fortressPath);
  const snapshotPath = stopSnapshotPath(input.storagePath, input.agentId);
  let snapshot: ReadonlyArray<ProvisionedEgressRuleFile>;
  try {
    snapshot = await readStopSnapshot(snapshotPath);
  } catch (err) {
    // The missing-snapshot reason is bound only to the snapshot path, never to other files the lift touches.
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      // stop_snapshot_missing must match the liftLockdown mapping in dashboard/v1_1/castle-wall-agent-controller.ts.
      throw new AgentEgressStopError("stop_snapshot_missing", "Stop snapshot is missing.");
    }
    throw err;
  }
  const result = await restoreProvisionedEgressRules({
    fortressPath: input.fortressPath,
    harnessId: input.agentId,
    snapshot,
    select,
    reloadPolicy: input.reloadPolicy ?? (() => defaultReloadPolicy(input.fortressPath)),
  });
  if (!result.restored) {
    throw new AgentEgressStopError(
      "stop_residual_allow_rules",
      result.problems.join("; "),
    );
  }
  if (result.reloadOk) {
    await operatorChange({ op: "unlink", path: snapshotPath, base: input.storagePath, missingOk: true }, filesystemOperator(snapshotPath));
  }
  return {
    restored_rule_ids: result.restoredRuleIds,
    removed_rule_ids: result.removedRuleIds,
    reload_confirmed: result.reloadOk,
    snapshot_path: snapshotPath,
  };
}
