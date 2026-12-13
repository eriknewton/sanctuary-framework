// fail-before-exempt: simplification: Wave 1B feature museum excision
/**
 * SIM manifest honesty regression (audit S3, 2026-06-17 second-angle).
 *
 * The `manifest` tool emits the machine-readable Sanctuary Interface Manifest
 * (SIM) a peer agent or integrator reads to learn what this server delivers.
 * The honesty wave walked back two capability claims everywhere it found them:
 *   - secure deletion is best-effort overwrite, confidentiality rests on
 *     encryption (NOT a fully-realized right-to-deletion), and
 *   - reputation / SHR / attestation surfaces report "unknown" when telemetry
 *     is unavailable.
 * The manifest was not in the first audit's scope and still self-graded
 * S1.6_deletion_rights, S4.1_earned_reputation, and S4.7_trust_bootstrapping as
 * "full", with no backing "proven" ASSURANCE_MATRIX row. This guards that those
 * three grades are no longer the unqualified "full" the live tools were
 * corrected to stop claiming.
 * The 2026-11 walk-back also pins participant-held keys, integrity
 * verification, selective state sharing, state portability and participant
 * ownership to partial, and Sybil resistance to the existing documented level.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { createSanctuaryServer } from "../src/index.js";
import { MemoryStorage } from "../src/storage/memory.js";
import { createTempHome } from "./helpers/temp-fortress.js";

async function callServerTool(
  server: Awaited<ReturnType<typeof createSanctuaryServer>>["server"],
  name: string,
  args: Record<string, unknown> = {}
) {
  const handler = (
    server as unknown as { _requestHandlers: Map<string, Function> }
  )._requestHandlers.get("tools/call");
  if (!handler) throw new Error("tools/call handler not registered");
  return await handler(
    { method: "tools/call" as const, params: { name, arguments: args } },
    {}
  );
}

function parse(result: { content: Array<{ type: string; text: string }> }) {
  return JSON.parse(result.content[0]!.text);
}


// Fortress hermeticity: `createSanctuaryServer` boots the real server, and its
// step 20 writes the config unconditionally. With `HOME` left alone that write
// lands on the operator's own `~/.sanctuary/sanctuary.json` -- measured, not
// inferred: this file was one of five bisected as rewriting it on every suite
// run. Injecting `MemoryStorage` is not enough, because `config.storage_path`
// still comes from `defaultConfig()`'s `join(homedir(), ".sanctuary")`.
// Moving `HOME` redirects the mkdir, the permission tightening, and the config
// write onto a throwaway directory without changing anything under test.
// `saveConfig` now fails such a write closed under Vitest, so removing this
// isolation turns the leak into a loud failure rather than a silent one.
let fortressHome: Awaited<ReturnType<typeof createTempHome>>;

beforeEach(async () => {
  fortressHome = await createTempHome("sanctuary-manifest-grades");
});

afterEach(async () => {
  await fortressHome.cleanup();
});

describe("manifest honest grades (audit S3)", () => {
  it("does NOT self-grade walked-back capabilities as 'full'", async () => {
    const { server } = await createSanctuaryServer({
      storage: new MemoryStorage(),
      passphrase: "manifest-honest-grades-test",
    });
    const manifest = parse(await callServerTool(server, "manifest"));

    const l1 = manifest.layers.l1.properties;
    const l4 = manifest.layers.l4.properties;

    // The three walked-back grades must no longer be the unqualified "full".
    expect(l1["S1.6_deletion_rights"]).not.toBe("full");
    expect(l4["S4.1_earned_reputation"]).not.toBe("full");
    expect(l4["S4.7_trust_bootstrapping"]).not.toBe("full");

    // Deletion remains partial; retired reputation capabilities are absent.
    expect(l1["S1.6_deletion_rights"]).toBe("partial");
    expect(l4["S4.1_earned_reputation"]).toBe("not_implemented");
    expect(l4["S4.7_trust_bootstrapping"]).toBe("not_implemented");

    // Encryption is proven; the five 2026-11 walk-backs remain partial.
    expect(l1["S1.2_encryption_at_rest"]).toBe("full");
    expect(l1["S1.1_participant_held_keys"]).toBe("partial");
    expect(l1["S1.3_integrity_verification"]).toBe("partial");
    expect(l1["S1.4_selective_state_sharing"]).toBe("partial");
    expect(l1["S1.5_state_portability"]).toBe("partial");
    expect(l4["S4.2_participant_owned"]).toBe("not_implemented");
    expect(l4["S4.5_sybil_resistance"]).toBe("not_implemented");
  });
});
