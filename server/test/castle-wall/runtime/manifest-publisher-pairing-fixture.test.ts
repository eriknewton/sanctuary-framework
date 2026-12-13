// fail-before-exempt: simplification: Wave 1B feature museum excision
/**
 * Manifest publisher pairing fixture (TS half).
 *
 * The committed fixture under
 * `castle-wall-macos/Tests/CastleWallExtensionTests/Fixtures/manifest-publisher-pairing.json`
 * is the exact `manifest_updated` IPC body the daemon pushes, produced by the
 * real publisher, push builder and envelope renderer. The Swift half
 * (`ManifestPublisherPairingTests.swift`) proves the extension accepts those
 * bytes. This test regenerates the fixture in memory and requires byte
 * equality, so a publisher change that alters the signed shape (a new signed
 * field, a renamed key, a different generation encoding) fails here until the
 * fixture is regenerated with
 * `npx tsx scripts/gen-manifest-publisher-pairing-fixture.ts` and the Swift
 * suite is re-run against the new bytes.
 */
import { describe, expect, it } from "vitest";
import { readFile } from "node:fs/promises";
import { ed25519 } from "@noble/curves/ed25519";

import { canonicalize } from "../../../src/core/canonical-json.js";
import {
  MANIFEST_PAIRING_FIXTURE_PATH,
  PAIRING_GENERATION,
  PAIRING_ISSUED_AT,
  buildManifestPublisherPairingFixture,
} from "../../../scripts/gen-manifest-publisher-pairing-fixture.js";
import { parseIsoInstantWithOffset } from "../../../src/core/time.js";
import { CASTLE_WALL_IPC_NAMESPACE } from "../../../src/castle-wall/constants.js";

interface PairingFixture {
  test_public_key_b64url: string;
  expected_generation: number;
  expected_canonical_manifest_hex: string;
  ipc_envelope_body: string;
}

describe("castle-wall manifest publisher pairing fixture", () => {
  it("regenerating from the real publisher yields the committed bytes", async () => {
    const committed = await readFile(MANIFEST_PAIRING_FIXTURE_PATH, "utf8");
    const regenerated = await buildManifestPublisherPairingFixture();
    expect(regenerated).toBe(committed);
  });

  it("the committed envelope carries a signed generation the extension must accept", async () => {
    const fixture = JSON.parse(
      await readFile(MANIFEST_PAIRING_FIXTURE_PATH, "utf8"),
    ) as PairingFixture;
    const envelope = JSON.parse(fixture.ipc_envelope_body) as {
      method: string;
      params: {
        type: string;
        manifest: Record<string, unknown>;
        signature: { signature_b64url: string };
      };
    };
    expect(envelope.method).toBe(`${CASTLE_WALL_IPC_NAMESPACE}.manifest_updated`);
    expect(envelope.params.type).toBe("manifest_updated");
    expect(envelope.params.manifest.generation).toBe(PAIRING_GENERATION);
    expect(fixture.expected_generation).toBe(PAIRING_GENERATION);
    // The explicit generation equals the issued-at fallback the macOS daemon
    // path uses, so the fixture also stands for a publish without one.
    expect(parseIsoInstantWithOffset(PAIRING_ISSUED_AT)).toBe(PAIRING_GENERATION);

    // The signature covers the manifest exactly as it travels on the wire.
    const canonical = new TextEncoder().encode(canonicalize(envelope.params.manifest));
    expect(Buffer.from(canonical).toString("hex")).toBe(
      fixture.expected_canonical_manifest_hex,
    );
    const ok = ed25519.verify(
      Buffer.from(envelope.params.signature.signature_b64url, "base64url"),
      canonical,
      Buffer.from(fixture.test_public_key_b64url, "base64url"),
    );
    expect(ok).toBe(true);
  });
});
