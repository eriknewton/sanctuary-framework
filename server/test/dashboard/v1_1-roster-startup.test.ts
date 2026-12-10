import { describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { buildV11Bindings } from "./construction-work-fixture.js";
import { createTempFortress } from "../helpers/temp-fortress.js";
import { buildLocalAgentRecord } from "../../src/wrap/cli.js";
import { writePersistedLocalAgents } from "../../src/hub/agent-registry-persistence.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";

describe("dashboard startup roster projection", () => {
  it.each(["owned-first", "foreign-first"] as const)("puts no repeated id at startup in %s order and notes the episode once", async order => {
    const fortress = await createTempFortress("startup-roster");
    try {
      const owned = buildLocalAgentRecord({ storagePath: fortress.storagePath, platform: "hermes" });
      const foreign = { ...structuredClone(owned), identity_id: "fortress:/other" };
      const unique = { ...structuredClone(owned), agent_id: "unique" };
      await writePersistedLocalAgents(fortress.storagePath, [...(order === "owned-first" ? [owned, foreign] : [foreign, owned]), unique]); // Fixture observations follow completed custody writes.
      const auditLog = new AuditLog(new MemoryStorage(), randomBytes(32)); // AES-256 fixture key, no keychain.
      const { hubService } = await buildV11Bindings({ identityId: "operator", fortressId: "fixture", storagePath: fortress.storagePath, auditLog });
      // getAgent does not refresh, so these assertions inspect the actual startup projection.
      expect(hubService.getAgent(unique.agent_id)).toMatchObject({ identity_id: "operator" });
      await auditLog.flush();
      const notes = async () => (await auditLog.query({})).entries.filter(row => row.operation === "agent_roster_read_failed");
      expect(await notes()).toHaveLength(1);
      expect(hubService.listAgents().map(row => row.agent_id)).toEqual([unique.agent_id]);
      expect(() => hubService.listEnforcementRoster()).toThrow("Agent roster is incomplete");
      await auditLog.flush(); expect(await notes()).toHaveLength(1);
    } finally { await fortress.cleanup(); }
  });
});
