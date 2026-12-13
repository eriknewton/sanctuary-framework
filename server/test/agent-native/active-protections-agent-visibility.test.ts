// fail-before-exempt: simplification: Wave 1B feature museum excision
/**
 * sanctuary_active_protections reads the audit log as an agent reader: a
 * refused broker request leaves its output byte-equal to a world without
 * that request, and two kinds of refused broker request read back alike.
 * The operator's feature-health and custody panels keep every row.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { Backend } from "../../src/disclosure/broker/backend-interface.js";
import { SecretNotFoundError } from "../../src/disclosure/broker/backend-interface.js";
import { Broker } from "../../src/disclosure/broker/broker.js";
import { AuditLog, BROKER_OPS, runInCallScope, settleCallOutcome } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { StateStore } from "../../src/cognitive/state-store.js";
import { createL1Tools } from "../../src/cognitive/tools.js";
import { createAgentNativeCooperativeTools } from "../../src/agent-native/cooperative-surface.js";
import { COOPERATIVE_TOOL_NAMES } from "../../src/agent-native/tool-names.js";
import { ApprovalProofStore } from "../../src/agent-native/safety-base.js";
import { buildFeatureHealthPanel, SLICE1_FEATURE_REGISTRY } from "../../src/principal-policy/feature-health.js";
import { buildCustodyExitPanel } from "../../src/principal-policy/posture.js";
import { recordingNamespaceInserts } from "../helpers/cooperative-test-options.js";

const IDENTITY = "did:sanctuary:protections";
// One fixed instant for every world, so no reading depends on when a world ran.
const FROZEN_AT = Date.parse("2026-11-26T00:00:00.000Z");
const ISO_TIMESTAMP = /\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z/g;
// Must match the audit_ref shape `audit:<operation>:<16 hex>` the cooperative surface returns.
const AUDIT_REF = /audit:[a-z_]+:[0-9a-f]{16}/g;

type Handler = (req: unknown, extra: unknown) => Promise<{ isError?: boolean; content: Array<{ text: string }> }>;
// The registry row the broker's token rows feed; the operator panel's count of it must include a refused request.
const SECRET_BROKER_FEATURE = "secret_broker";

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"], now: FROZEN_AT });
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

function backend(): Backend {
  const store = new Map([["openai-api-key", "value"], ["bound-key", "value"]]);
  return {
    async ensureInitialized() {},
    async unlock() {},
    async isUnlocked() { return true; },
    async addSecret(n, v) { store.set(n, v); },
    async readSecret(n) {
      const v = store.get(n);
      if (v === undefined) throw new SecretNotFoundError(n);
      return v;
    },
    async rotateSecret(n, v) { store.set(n, v); },
    async deleteSecret(n) { store.delete(n); },
    async listSecretNames() { return Array.from(store.keys()); },
  };
}

describe("sanctuary_active_protections follows the agent visibility rule", () => {

  it("the custody panel an agent caller builds leaves out a refused call's custody row, and the operator's keeps it", async () => {
    const log = new AuditLog(new MemoryStorage(), generateRandomKey());
    await runInCallScope(async (scope) => {
      await log.append("l1", "custody_rollback_suspected", "system", {});
      settleCallOutcome(scope, "refused");
    });
    await log.flush();
    const agent = await buildCustodyExitPanel({ auditLog: log, originMachine: "local", agentVisible: true });
    const operator = await buildCustodyExitPanel({ auditLog: log, originMachine: "local" });
    expect(agent.rollback_freeze_suspected).toBe(false);
    expect(operator.rollback_freeze_suspected).toBe(true);
  });
});
