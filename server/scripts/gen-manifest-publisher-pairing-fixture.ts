/**
 * Generate the manifest publisher pairing fixture: the exact `manifest_updated`
 * IPC body the daemon pushes to the macOS extension, produced by the REAL
 * publisher (`publishSignedManifest`), the REAL push builder
 * (`buildManifestUpdatedNotification`) and the REAL envelope renderer
 * (`renderIpcEnvelopeBody`). Nothing in the manifest is hand-built.
 *
 * Consumers (must stay in step with this generator):
 *   - `server/test/castle-wall/runtime/manifest-publisher-pairing-fixture.test.ts`
 *     regenerates in memory and asserts byte-equality with the committed file,
 *     so any publisher change that alters the signed shape fails CI until the
 *     fixture is regenerated AND the Swift suite is re-run against it.
 *   - `castle-wall-macos/Tests/CastleWallExtensionTests/ManifestPublisherPairingTests.swift`
 *     feeds the committed bytes through the extension verifier and the
 *     dispatcher's manifest-received path.
 *
 * Run from `server/`:
 *   npx tsx scripts/gen-manifest-publisher-pairing-fixture.ts
 *
 * The signing key is a fixed, test-only seed (never a real fortress key).
 */
import { createHash } from "node:crypto";
import { writeFile } from "node:fs/promises";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { ed25519 } from "@noble/curves/ed25519";

import { canonicalize } from "../src/mesh/canonical-json.js";
import { castleWallSigningKeyId } from "../src/castle-wall/allowlist/parse.js";
import type { AllowlistRule } from "../src/castle-wall/allowlist/schema.js";
import {
  publishSignedManifest,
  renderSignedManifest,
  type ManifestSigner,
  type ManifestStorage,
} from "../src/castle-wall/runtime/manifest-publisher.js";
import { buildManifestUpdatedNotification } from "../src/castle-wall/runtime/macos-flow-events.js";
import { renderIpcEnvelopeBody } from "../src/castle-wall/runtime/macos-ipc-listener.js";

const here = dirname(fileURLToPath(import.meta.url));

/** Committed fixture location, read by the Swift pairing tests. */
export const MANIFEST_PAIRING_FIXTURE_PATH = join(
  here,
  "../../castle-wall-macos/Tests/CastleWallExtensionTests/Fixtures/manifest-publisher-pairing.json",
);

/** Fixed issued-at stamp so the signed bytes are deterministic. */
export const PAIRING_ISSUED_AT = "2026-11-20T00:00:00.000Z";

/**
 * Explicit publication generation. 1795132800000 = Date.parse(PAIRING_ISSUED_AT),
 * the epoch-millisecond value the publisher derives when a caller omits the
 * generation (the macOS daemon path), so the fixture carries a realistic
 * magnitude above 2^32 and exercises the extension's 64-bit decode.
 */
export const PAIRING_GENERATION = 1795132800000;

// Fixed, test-only seed derived from a public label. Obviously synthetic.
const seed = Uint8Array.from(
  createHash("sha256").update("manifest-publisher-pairing-test-only").digest(),
);
const publicKey = ed25519.getPublicKey(seed);

const signer: ManifestSigner = {
  signingKeyId: castleWallSigningKeyId(publicKey),
  sign(canonicalBytes: Uint8Array): Uint8Array {
    return ed25519.sign(canonicalBytes, seed);
  },
};

// Rules covering the shapes the macOS evaluator consumes: a slash-bearing
// description (the canonicalization regression class), an agent-scoped host
// rule, a uid-scoped gate rule, and a resolver-scoped DNS rule over ip + port.
const rules: AllowlistRule[] = [
  {
    id: "allow-anthropic",
    schema_version: 1,
    created_at: "2026-11-20T00:00:00.000Z",
    description: "Allow Anthropic API over 443/tcp (agent-scoped)",
    match: { host: ["api.anthropic.com"], port: [443], protocol: "tcp" },
    scope: { agent_ids: ["coding-assistant-1"] },
    disposition: "allow",
  },
  {
    id: "gate-scoped-endpoint",
    schema_version: 1,
    created_at: "2026-11-20T00:00:00.000Z",
    description: "Endpoint reachable only from the gate uid",
    match: { host: ["gate-endpoint.example.com"], port: [443], protocol: "tcp" },
    scope: { uids: [601] },
    disposition: "allow",
  },
  {
    id: "resolver-dns",
    schema_version: 1,
    created_at: "2026-11-20T00:00:00.000Z",
    description: "DNS to the configured resolver only",
    match: { ip: ["192.0.2.53"], port: [53], protocol: "tcp+udp" },
    scope: {},
    disposition: "allow",
  },
];

const agentOrigin = {
  mode: "uid",
  agent_uid: 600,
  gate_uid: 601,
  system_uid_allow_ceiling: 500,
};

const operatorBaseline = {
  essentials: [
    {
      name: "operator-browser",
      signing_id: "com.example.operator.browser",
      team_id: "TEAM123456",
    },
  ],
};

/** In-memory storage: captures exactly what the publisher writes. */
class CapturingStorage implements ManifestStorage {
  readonly rules = new Map<string, Uint8Array>();
  manifestBytes: Uint8Array | null = null;
  async writeRule(filename: string, bytes: Uint8Array): Promise<void> {
    this.rules.set(filename, bytes);
  }
  async atomicRenameManifest(bytes: Uint8Array): Promise<void> {
    this.manifestBytes = bytes;
  }
  async listRules(): Promise<string[]> {
    return [...this.rules.keys()];
  }
  async removeRule(filename: string): Promise<void> {
    this.rules.delete(filename);
  }
}

/**
 * Build the fixture text. Pure apart from the deterministic signer, so the
 * vitest can regenerate it in memory and compare against the committed file.
 */
export async function buildManifestPublisherPairingFixture(): Promise<string> {
  const storage = new CapturingStorage();
  const { signed } = await publishSignedManifest(
    {
      fortressId: "fortress-pairing-test",
      issuedAt: PAIRING_ISSUED_AT,
      generation: PAIRING_GENERATION,
      rules,
      signer,
      agentOrigin,
      operatorBaseline,
    },
    storage,
  );
  // The bytes the publisher persisted are the same signed manifest the daemon
  // pushes; a divergence here would mean the fixture is not publisher output.
  const persisted = renderSignedManifest(signed);
  if (
    storage.manifestBytes === null ||
    Buffer.compare(Buffer.from(storage.manifestBytes), Buffer.from(persisted)) !== 0
  ) {
    throw new Error("publisher persisted bytes diverge from the signed manifest");
  }
  const notification = buildManifestUpdatedNotification({
    signed_manifest: signed,
    rules,
  });
  const ipcBody = renderIpcEnvelopeBody(notification);
  const canonicalManifest = Buffer.from(canonicalize(signed.manifest), "utf8");

  const fixture = {
    _comment:
      "Generated by server/scripts/gen-manifest-publisher-pairing-fixture.ts from the real manifest publisher, push builder and IPC envelope renderer with a fixed test-only key. Do not hand-edit; regenerate and re-run the Swift ManifestPublisherPairingTests.",
    test_public_key_b64url: Buffer.from(publicKey).toString("base64url"),
    expected_generation: PAIRING_GENERATION,
    expected_canonical_manifest_hex: canonicalManifest.toString("hex"),
    ipc_envelope_body: ipcBody,
  };
  return `${JSON.stringify(fixture, null, 2)}\n`;
}

const invokedDirectly = process.argv[1]?.endsWith(
  "/gen-manifest-publisher-pairing-fixture.ts",
);
if (invokedDirectly) {
  const text = await buildManifestPublisherPairingFixture();
  await writeFile(MANIFEST_PAIRING_FIXTURE_PATH, text, "utf8");
  console.log(`wrote ${MANIFEST_PAIRING_FIXTURE_PATH}`);
}
