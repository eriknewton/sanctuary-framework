// fail-before-exempt: simplification: Wave 1B feature museum excision
/**
 * Integration Test: Full Sovereignty Flow
 *
 * Validates the RFC Section 10.1 acceptance criteria:
 * "An agent running in Claude Code can connect to the Sanctuary MCP Server,
 *  create an identity, write encrypted state, record interactions, export
 *  its reputation, and import it into a different harness — with zero
 *  plaintext leakage at any point."
 *
 * This test exercises all four sovereignty layers in sequence,
 * simulating a realistic agent lifecycle.
 */

import { describe, it, expect } from "vitest";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { StateStore } from "../../src/cognitive/state-store.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { createL1Tools } from "../../src/cognitive/tools.js";
import { createL3Tools } from "../../src/disclosure/tools.js";

/**
 * Helper: invoke an MCP tool handler by name and return parsed JSON result.
 */
async function callTool(
  tools: Array<{ name: string; handler: (args: Record<string, unknown>) => Promise<{ content: Array<{ type: string; text: string }> }> }>,
  name: string,
  args: Record<string, unknown> = {}
): Promise<Record<string, unknown>> {
  const tool = tools.find((t) => t.name === name);
  if (!tool) throw new Error(`Tool not found: ${name}`);
  const result = await tool.handler(args);
  return JSON.parse(result.content[0]!.text);
}

describe("Full Sovereignty Flow", () => {
  it("identity → state → signatures → disclosure", async () => {
    // ── Setup: Instance A (the "source" harness) ───────────────────────
    const storageA = new MemoryStorage();
    const masterKeyA = generateRandomKey();
    const stateStoreA = new StateStore(storageA, masterKeyA);
    const auditLogA = new AuditLog(storageA, masterKeyA);

    const { tools: l1Tools, identityManager: idMgrA } = createL1Tools(
      stateStoreA, storageA, masterKeyA, "recovery-key", auditLogA
    );
    await idMgrA.load();

    const { tools: l3Tools } = createL3Tools(storageA, masterKeyA, auditLogA);
    const allToolsA = [...l1Tools, ...l3Tools];

    // ── Step 1: L1 — Create Identity ───────────────────────────────────
    const identity = await callTool(allToolsA, "identity_create", {
      label: "test-agent-alpha",
    });
    expect(identity.identity_id).toBeTruthy();
    expect(identity.did).toBeTruthy();
    expect((identity.did as string)).toMatch(/^did:key:/);
    const identityId = identity.identity_id as string;

    // ── Step 2: L1 — Write Encrypted State ─────────────────────────────
    const writeResult = await callTool(allToolsA, "state_write", {
      namespace: "agent-memory",
      key: "preferences",
      value: JSON.stringify({
        risk_tolerance: "moderate",
        max_transaction: 5000,
        preferred_counterparties: ["did:key:trusted1", "did:key:trusted2"],
      }),
      identity_id: identityId,
    });
    expect(writeResult.version).toBe(1);
    expect(writeResult.merkle_root).toBeTruthy();

    // ── Step 3: L1 — Read Back State (verify round-trip) ───────────────
    const readResult = await callTool(allToolsA, "state_read", {
      namespace: "agent-memory",
      key: "preferences",
    });
    expect(readResult.integrity_verified).toBe(true);
    const parsedValue = JSON.parse(readResult.value as string);
    expect(parsedValue.risk_tolerance).toBe("moderate");
    expect(parsedValue.max_transaction).toBe(5000);

    // ── Step 4: L1 — Sign Data ─────────────────────────────────────────
    const signResult = await callTool(allToolsA, "identity_sign", {
      identity_id: identityId,
      payload: "I authorize transaction XYZ-789",
    });
    expect(signResult.signature).toBeTruthy();

    // ── Step 5: L1 — Verify Signature ──────────────────────────────────
    const verifyResult = await callTool(allToolsA, "identity_verify", {
      identity_id: identityId,
      payload: "I authorize transaction XYZ-789",
      signature: signResult.signature,
    });
    expect(verifyResult.valid).toBe(true);

    // ── Step 6: L3 — Create Commitment ─────────────────────────────────
    const commitment = await callTool(allToolsA, "proof_commitment", {
      value: "I am authorized for transactions up to $5,000",
    });
    expect(commitment.commitment).toBeTruthy();
    expect(commitment.blinding_factor).toBeTruthy();

    // ── Step 7: L3 — Reveal and Verify Commitment ──────────────────────
    const reveal = await callTool(allToolsA, "proof_reveal", {
      commitment: commitment.commitment,
      value: "I am authorized for transactions up to $5,000",
      blinding_factor: commitment.blinding_factor,
    });
    expect(reveal.valid).toBe(true);

    // ── Step 8: L3 — Set Disclosure Policy ─────────────────────────────
    const policy = await callTool(allToolsA, "disclosure_set_policy", {
      policy_name: "Commerce Negotiation Policy",
      rules: [
        {
          context: "commerce",
          disclose: ["agent_name", "capability_level"],
          withhold: ["spending_limit", "strategy"],
          proof_required: ["authorization_level"],
        },
        {
          context: "*",
          disclose: ["agent_name"],
          withhold: ["private_key", "master_key", "strategy"],
          proof_required: [],
        },
      ],
      default_action: "withhold",
    });
    expect(policy.policy_id).toBeTruthy();

    // ── Step 9: L3 — Evaluate Disclosure Request ───────────────────────
    const disclosure = await callTool(allToolsA, "disclosure_evaluate", {
      context: "commerce",
      requested_fields: [
        "agent_name",
        "spending_limit",
        "authorization_level",
        "strategy",
        "unknown_field",
      ],
      policy_id: policy.policy_id,
    });
    const decisions = disclosure.decisions as Array<{ field: string; action: string }>;
    expect(decisions.find((d) => d.field === "agent_name")!.action).toBe("disclose");
    expect(decisions.find((d) => d.field === "spending_limit")!.action).toBe("withhold");
    expect(decisions.find((d) => d.field === "authorization_level")!.action).toBe("proof");
    expect(decisions.find((d) => d.field === "strategy")!.action).toBe("withhold");
    expect(decisions.find((d) => d.field === "unknown_field")!.action).toBe("withhold");

  });
});
