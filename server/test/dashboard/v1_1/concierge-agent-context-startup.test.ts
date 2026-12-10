import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { buildV11Bindings } from "../construction-work-fixture.js";
import { createTempFortress } from "../../helpers/temp-fortress.js";
import { buildLocalAgentRecord } from "../../../src/wrap/cli.js";
import { writePersistedLocalAgents } from "../../../src/hub/agent-registry-persistence.js";
import { AuditLog } from "../../../src/operational/audit-log.js";
import { MemoryStorage } from "../../../src/storage/memory.js";

// Wired-consumer test (AGENTS rule 4): the production builder, not a stub cache, must give the concierge the agents
// already enrolled at boot. The registry starts empty and is seeded by the HubService constructor.
describe("concierge agent context at dashboard startup", () => {
  it("sees an agent enrolled before the dashboard started", async () => {
    const fortress = await createTempFortress("concierge-startup");
    try {
      const owned = buildLocalAgentRecord({ storagePath: fortress.storagePath, platform: "hermes" });
      await writePersistedLocalAgents(fortress.storagePath, [owned]); // Fixture observations follow completed custody writes.
      const auditLog = new AuditLog(new MemoryStorage(), randomBytes(32)); // AES-256 fixture key, no keychain.
      const bindings = await buildV11Bindings({
        identityId: "operator", fortressId: "fixture", storagePath: fortress.storagePath, auditLog,
        storage: new MemoryStorage(), masterKey: randomBytes(32), // AES-256 fixture key, in memory only.
      });
      expect(bindings.hubService.getAgent(owned.agent_id)).toMatchObject({ identity_id: "operator" });
      const chat = bindings.operatorChatService;
      expect(chat).toBeDefined();
      await chat!.sendConcierge("what are my agents doing");
      await auditLog.flush();
      const rows = (await auditLog.query({})).entries.filter(row => row.operation === "operator_concierge_chat");
      expect(rows).toHaveLength(1);
      // The count is the number of agents the concierge rendered into its "current agent state" section.
      expect(rows[0]?.details?.agent_context_snapshot_count).toBe(1);
    } finally { await fortress.cleanup(); }
  });
});
