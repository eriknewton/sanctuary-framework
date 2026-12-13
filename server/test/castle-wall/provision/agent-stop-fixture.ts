import { CUSTODY_FS_RAW_NAME_GRAMMARS } from "../../../src/storage/custody-fs.js"; // Restore fixtures consume the shared custody staging grammar.
import * as fs from "node:fs/promises";
import { basename, dirname, join } from "node:path"; // Restore fixtures identify the custody staging entry within their temporary directory.
import { vi } from "vitest";
import { CASTLE_WALL_SCHEMA_VERSION_V1 } from "../../../src/castle-wall/constants.js";
import { stopAgentEgress } from "../../../src/castle-wall/provision/agent-stop.js";
import { egressRulesDir } from "../../../src/castle-wall/provision/egress.js";

// Snapshot restoration preserves file-specific refusal reasons. IC-11.
export async function stoppedAgentFixture(fortressPath: string, agentId: string) {
  const agentUid = 501; // First uid above the fixture's system uid ceiling.
  const gateUid = agentUid + 1;
  const fortressId = "fixture-fortress";
  const now = "2026-10-27T00:00:00.000Z";
  const rulesDir = egressRulesDir(fortressPath);
  await fs.mkdir(rulesDir, { recursive: true });
  await fs.writeFile(join(fortressPath, "policy", "egress", "exclusive-routing.json"), JSON.stringify({
    version: 1, mode: "exclusive", agent_uid: agentUid, gate_uid: gateUid,
    agent_id: agentId, agent_template: "hermes",
  }));
  await fs.writeFile(join(fortressPath, "policy", "egress", "agent-origin.json"), JSON.stringify({
    mode: "uid", agent_uid: agentUid, gate_uid: gateUid, system_uid_allow_ceiling: agentUid - 1,
  }));
  const rulePath = join(rulesDir, "agent-allow.json");
  await fs.writeFile(rulePath, JSON.stringify({
    id: "agent-allow", schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
    created_at: now, match: { host: ["api.example.test"], port: [443], protocol: "tcp" }, // HTTPS port.
    scope: { uids: [agentUid] }, disposition: "allow",
  }));
  const stopped = await stopAgentEgress({
    agentId, fortressId, fortressPath, storagePath: fortressPath,
    protectionSubject: `${fortressId}/uid-${agentUid}`, platform: "darwin",
    now: () => new Date(now),
    queryEnforcement: async () => ({
      status: "live", reason: "green", observed_at: now,
      freshness_window_ms: 30_000, // Thirty-second fixture probe window.
      active_connection_count: 0,
    }),
    reloadPolicy: async () => ({ ok: true }),
  });
  return { stopped, rulesDir, rulePath };
}

export function removeRulesBeforeRestoreWrite(rulesDir: string, rulePath: string): void {
  const open = fs.open; // The fixture preserves the real descriptor open after its scheduled directory loss.
  vi.spyOn(fs, "open").mockImplementation(async (path, flags, mode) => { // The restore refusal remains tied to the actual custody creation operation.
    // The shared staging grammar places directory loss at the actual custody creation boundary.
    if (dirname(String(path)) === rulesDir && CUSTODY_FS_RAW_NAME_GRAMMARS.custodyStaging.pattern.test(basename(String(path))) && basename(String(path)).includes(basename(rulePath))) { // Only this rule's staging entry triggers the scheduled directory loss.
      await fs.rm(rulesDir, { recursive: true, force: true }); // Restore must refuse when its verified publishing directory is absent at creation.
    } // The fixture preserves every other filesystem operation.
    return open(path, flags, mode); // Restore must observe the real descriptor creation result.
  }); // The original refusal assertions continue to observe the production writer.
}
