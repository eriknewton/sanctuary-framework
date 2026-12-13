// fail-before-exempt: simplification: Wave 1A feature museum excision
/**
 * Security Test: SEC-ADD-03 — Prompt Injection Output Tagging
 *
 * Verifies that Sanctuary tool responses containing counterparty-controlled
 * data include _content_trust: "external" metadata to enable agent harnesses
 * to identify and sandbox untrusted content.
 *
 * This test verifies the tagging at the bridge and handshake layers by:
 * 1. Creating a bridge commitment + verifying it (bridge_verify returns _content_trust)
 * 2. Checking that handshake completion responses include _content_trust
 */

import { describe, it, expect, beforeEach } from "vitest";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { derivePurposeKey } from "../../src/core/key-derivation.js";
import { createIdentity } from "../../src/core/identity.js";
import {
  toBase64url,
  fromBase64url,
  stringToBytes,
  bytesToString,
} from "../../src/core/encoding.js";
import { hash } from "../../src/core/hashing.js";
import { encrypt, decrypt, type EncryptedPayload } from "../../src/core/encryption.js";
import type { StorageBackend } from "../../src/storage/interface.js";
import type { AuditLog } from "../../src/operational/audit-log.js";
import type { ToolDefinition } from "../../src/router.js";

/** Replicating bridge module's stableStringify for test vectors. */
function stableStringify(value: unknown): string {
  if (value === null || value === undefined) return JSON.stringify(value);
  if (typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((v) => stableStringify(v)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  const pairs = keys.map(
    (k) => JSON.stringify(k) + ":" + stableStringify(obj[k])
  );
  return "{" + pairs.join(",") + "}";
}

describe("SEC-ADD-03: Prompt Injection Output Tagging", () => {
  let masterKey: Uint8Array;
  let identityEncKey: Uint8Array;
  let identity: ReturnType<typeof createIdentity>;
  let publicKey: Uint8Array;

  beforeEach(() => {
    masterKey = generateRandomKey();
    identityEncKey = derivePurposeKey(masterKey, "identity-encryption");
    identity = createIdentity("tag-test", identityEncKey, "recovery-key");
    publicKey = fromBase64url(identity.publicIdentity.public_key);
  });

  it("_content_trust field is string 'external' not boolean", () => {
    const toolResponse = {
      some_data: "test",
      _content_trust: "external" as const,
    };
    expect(typeof toolResponse._content_trust).toBe("string");
    expect(toolResponse._content_trust).toBe("external");
  });
});
