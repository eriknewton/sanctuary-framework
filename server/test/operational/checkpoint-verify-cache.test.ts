import { describe, expect, it, vi } from "vitest";
import { AuditLog } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { createIdentity, sign } from "../../src/core/identity.js";
import { bytesToString, stringToBytes, toBase64url } from "../../src/core/encoding.js";
import { checkpointSigningBytes } from "../../src/audit/chain.js";

describe("checkpoint verification concurrency and byte-hash cache", () => {
  async function seedCheckpointedChain(checkpointCount: number) {
    const storage = new MemoryStorage();
    const masterKey = generateRandomKey();
    const identityEncKey = generateRandomKey();
    const kp = createIdentity("cp-signer", identityEncKey, "passphrase").storedIdentity;
    const signerCalls = { count: 0 };
    const resolver = vi.fn(async (kid: string) => {
      signerCalls.count++;
      return kid === kp.identity_id ? kp.public_key : undefined;
    });

    const writer = new AuditLog(storage, masterKey, {
      checkpointInterval: 2,
      checkpointSigner: async (payload) => ({
        signer_kid: kp.identity_id,
        public_key: kp.public_key,
        signature: toBase64url(sign(checkpointSigningBytes(payload), kp.encrypted_private_key, identityEncKey)),
      }),
      checkpointPublicKeyResolver: resolver,
    });

    for (let i = 0; i < checkpointCount * 2; i++) {
      await writer.appendCritical({
        layer: "l1",
        operation: `op_${i}`,
        identity_id: "agent:test",
        result: "success",
      });
    }

    const reader = new AuditLog(storage, masterKey, {
      checkpointPublicKeyResolver: resolver,
      eagerBytePassIntervalMs: 1,
    });
    return { storage, reader, resolver, kp };
  }

  it("memoizes signer resolution per pass, caches verified checkpoint signatures, and detects byte edits or key revocation", async () => {
    const { storage, reader, resolver } = await seedCheckpointedChain(6);
    resolver.mockClear();

    // Cold pass resolves the signer key once across all 6 checkpoints.
    const cold = await reader.query({});
    expect(cold.integrity_findings).toEqual([]);
    expect(resolver).toHaveBeenCalledTimes(1);

    // Warm pass still resolves current trust basis once per pass, and detects any same-length byte tamper.
    await new Promise((r) => setTimeout(r, 5));
    resolver.mockClear();
    const warm = await reader.query({});
    expect(warm.integrity_findings).toEqual([]);
    expect(resolver).toHaveBeenCalledTimes(1);

    // Same-length in-place byte tamper on a checkpoint signature fails closed immediately.
    const cpMetas = await storage.list("_audit_checkpoints", "audit-checkpoint-");
    expect(cpMetas.length).toBe(6);
    const targetKey = cpMetas[2]!.key;
    const raw = (await storage.read("_audit_checkpoints", targetKey))!;
    const parsed = JSON.parse(bytesToString(raw));
    const sigChars = String(parsed.signature).split("");
    sigChars[0] = sigChars[0] === "A" ? "B" : "A";
    parsed.signature = sigChars.join("");
    await storage.write("_audit_checkpoints", targetKey, stringToBytes(JSON.stringify(parsed)));

    await new Promise((r) => setTimeout(r, 5));
    const tampered = await reader.runAllowingIntegrityFindings(() => reader.query({}));
    expect(tampered.integrity_findings.some((f) => f.kind === "checkpoint_signature_mismatch")).toBe(true);

    // Restoring original bytes clears the finding; revoking the signer key immediately invalidates cached green.
    await storage.write("_audit_checkpoints", targetKey, raw);
    await new Promise((r) => setTimeout(r, 5));
    const restored = await reader.query({});
    expect(restored.integrity_findings).toEqual([]);

    await new Promise((r) => setTimeout(r, 5));
    resolver.mockImplementation(async () => undefined);
    const revoked = await reader.runAllowingIntegrityFindings(() => reader.query({}));
    expect(revoked.integrity_findings.length).toBeGreaterThan(0);
  });
});
