// fail-before-exempt: simplification: Wave 1B feature museum excision
/**
 * Integration Test: Multi-Identity Isolation
 *
 * Verifies that multiple identities within the same Sanctuary instance
 * maintain proper isolation:
 * - Each identity has unique keys
 * - State written by one identity is accessible but attributed correctly
 * - Signatures from one identity cannot be verified against another
 * - Reputation is correctly associated with the signing identity
 */

import { describe, it, expect } from "vitest";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { StateStore } from "../../src/cognitive/state-store.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { createL1Tools } from "../../src/cognitive/tools.js";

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

describe("Multi-Identity Isolation", () => {
  it("two identities have distinct keys, DIDs, and signatures", async () => {
    const storage = new MemoryStorage();
    const masterKey = generateRandomKey();
    const stateStore = new StateStore(storage, masterKey);
    const auditLog = new AuditLog(storage, masterKey);

    const { tools, identityManager } = createL1Tools(
      stateStore, storage, masterKey, "recovery-key", auditLog
    );
    await identityManager.load();

    // Create two distinct identities
    const alice = await callTool(tools, "identity_create", {
      label: "alice-agent",
    });
    const bob = await callTool(tools, "identity_create", {
      label: "bob-agent",
    });

    // Different IDs, keys, and DIDs
    expect(alice.identity_id).not.toBe(bob.identity_id);
    expect(alice.public_key).not.toBe(bob.public_key);
    expect(alice.did).not.toBe(bob.did);

    // Alice signs a message
    const aliceSig = await callTool(tools, "identity_sign", {
      identity_id: alice.identity_id,
      payload: "hello from alice",
    });

    // Verify with Alice's key: valid
    const aliceVerify = await callTool(tools, "identity_verify", {
      identity_id: alice.identity_id,
      payload: "hello from alice",
      signature: aliceSig.signature,
    });
    expect(aliceVerify.valid).toBe(true);

    // Verify with Bob's key: invalid (cross-identity rejection)
    const bobVerify = await callTool(tools, "identity_verify", {
      identity_id: bob.identity_id,
      payload: "hello from alice",
      signature: aliceSig.signature,
    });
    expect(bobVerify.valid).toBe(false);
  });

  it("identity list shows all created identities", async () => {
    const storage = new MemoryStorage();
    const masterKey = generateRandomKey();
    const stateStore = new StateStore(storage, masterKey);
    const auditLog = new AuditLog(storage, masterKey);

    const { tools, identityManager } = createL1Tools(
      stateStore, storage, masterKey, "recovery-key", auditLog
    );
    await identityManager.load();

    await callTool(tools, "identity_create", { label: "id-1" });
    await callTool(tools, "identity_create", { label: "id-2" });
    await callTool(tools, "identity_create", { label: "id-3" });

    const list = await callTool(tools, "identity_list", {});
    const identities = list.identities as Array<Record<string, unknown>>;
    expect(identities).toHaveLength(3);
    const labels = identities.map((i) => i.label);
    expect(labels).toContain("id-1");
    expect(labels).toContain("id-2");
    expect(labels).toContain("id-3");
  });
});
