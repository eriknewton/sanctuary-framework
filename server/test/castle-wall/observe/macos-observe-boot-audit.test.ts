/**
 * macOS Castle Wall observe attribution, safe-mode boot-audit custody, and
 * fresh-fortress policy directory bootstrap tests.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { chmod, lstat, mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { Writable } from "node:stream";
import { ed25519 } from "@noble/curves/ed25519";

import { verifiedCastleWallAuditAttribution } from "../../../src/castle-wall/audit-attribution.js";
import { flowEventsFromAuditEntries } from "../../../src/castle-wall/observe/adapter.js";
import {
  inProcessRefreshLock,
  refreshCandidatesFromAudit,
} from "../../../src/castle-wall/observe/refresh.js";
import { candidateKey } from "../../../src/castle-wall/observe/types.js";
import {
  CASTLE_WALL_AUDIT_PROVENANCE_KEY,
  CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
  CASTLE_WALL_CHAIN_BASIS_DETAIL_KEY,
  CASTLE_WALL_CHAIN_BASIS_PRODUCER_SIGNED_BODY,
  CASTLE_WALL_CHAIN_PRIOR_UNCONSUMED_DETAIL_KEY,
  CASTLE_WALL_EVIDENCE_BASIS_DETAIL_KEY,
  CASTLE_WALL_EVIDENCE_BASIS_PRODUCER_SIGNED,
  CASTLE_WALL_PRODUCER_CAPTURED_AT_MS_DETAIL_KEY,
  CASTLE_WALL_PRODUCER_KID_DETAIL_KEY,
  CASTLE_WALL_PRODUCER_SIG_DETAIL_KEY,
  CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1,
  CASTLE_WALL_PRODUCER_SIGNED_CANONICAL_DETAIL_KEY,
  CASTLE_WALL_PRODUCER_SUBJECT_BINDING_DETAIL_KEY,
  CASTLE_WALL_PRODUCER_SUBJECT_BINDING_MACOS_AUDIT_TOKEN,
} from "../../../src/castle-wall/constants.js";
import {
  producerSigningBytes,
  resolveProducerPubKeyPath,
} from "../../../src/castle-wall/runtime/producer-signature.js";
import { runObserveCandidates } from "../../../src/cli/castle-wall-observe.js";
import { fortressIdFromStoragePath } from "../../../src/dashboard/v1_1/wiring.js";
import type { AuditEntry } from "../../../src/operational/audit-log.js";
import { IdentityManager } from "../../../src/cognitive/tools.js";
import { createIdentity } from "../../../src/core/identity.js";
import { derivePurposeKey } from "../../../src/core/key-derivation.js";
import { generateRandomKey } from "../../../src/core/random.js";
import { hashToString } from "../../../src/core/hashing.js";
import { stringToBytes, toBase64url } from "../../../src/core/encoding.js";
import { FilesystemStorage } from "../../../src/storage/filesystem.js";
import { refuseRootLeftover } from "../../../src/storage/operator-fs-operations.js";
import { assertExistingDirectoryTreeNoFollow } from "../../../src/castle-wall/runtime/macos-daemon.js";
import * as autoProvision from "../../../src/wrap/auto-provision.js";

vi.mock("../../../src/castle-wall/runtime/producer-signature.js", async (importOriginal) => {
  const actual = await importOriginal<
    typeof import("../../../src/castle-wall/runtime/producer-signature.js")
  >();
  return {
    ...actual,
    loadFortressProducerKey: (storagePath: string) =>
      actual.loadFortressProducerKey(storagePath, { platform: "linux" }),
  };
});

class Capture extends Writable {
  chunks: string[] = [];

  override _write(
    chunk: unknown,
    _enc: BufferEncoding,
    cb: (err?: Error | null) => void,
  ): void {
    this.chunks.push(String(chunk));
    cb();
  }

  text(): string {
    return this.chunks.join("");
  }
}

// Hardware-shaped 64-hex macOS audit_token_t encoding uid 502 (0x01f6 little-endian at euid/ruid slots).
const MACOS_AUDIT_TOKEN_UID_502 =
  "f5010000f601000014000000f6010000140000002e2a00001e9601008c018d00";

describe("macOS Castle Wall observe attribution, boot-audit custody, and policy bootstrap", () => {
  const tempDirs: string[] = [];

  afterEach(async () => {
    vi.restoreAllMocks();
    for (const dir of tempDirs.splice(0)) {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it("verifies and folds macOS producer-signed egress_blocked rows when persistence timestamp trails producer capture timestamp", () => {
    // provenance: synthetic (mirrors real macOS CastleWallExtension flat canonical JSON + AuditLog append latency)
    const producerPriv = ed25519.utils.randomPrivateKey();
    const producerPubB64 = toBase64url(ed25519.getPublicKey(producerPriv));
    const subjectFortressId = "fortress-6ed1fc5cda188dc0";
    const resolvedSubject = `${subjectFortressId}/uid-502`;
    const capturedAtMs = 1797629599478;
    const captureIso = "2026-12-18T21:33:19.479Z";
    const persistedIso = "2026-12-18T21:33:19.507Z";
    const seq = 8645014;
    const priorSha =
      "c29abc27d549fe309197211c3e76f0d0fa0f46eb6d7d8f9d771cb6b5877358eb";

    const signedDetails = {
      agent_id: MACOS_AUDIT_TOKEN_UID_502,
      agent_template: "unknown",
      decision: "drop",
      dest_host: "api.example.test",
      dest_ip: "203.0.113.10",
      dest_port: 443,
      dest_protocol: "tcp",
      enforcement: {
        lease_reason: "ok",
        lease_state: "live",
        manifest_signature_b64url:
          "-TJeWux4AuJCjAKzI3eRMnRtHBG68eIlQznz1bZKxI2vYT5J-IuB5SWHz9YzFRT9zRNqIRIKTaVG3INlwZAg",
        manifest_state: "applied",
        producer_claimed_at: "2026-12-18T21:33:19.478Z",
        protocol_version: 1,
        provider_bound: true,
        source: "macos_extension",
      },
      prior_sha256_hex: priorSha,
      rule_id: null,
      seq,
      source: "macos_extension",
    };

    const canonicalBody = JSON.stringify({
      details: signedDetails,
      identity_id: MACOS_AUDIT_TOKEN_UID_502,
      layer: "l1",
      operation: "egress_blocked",
      result: "blocked",
      timestamp: captureIso,
    });

    const sig = ed25519.sign(
      producerSigningBytes(canonicalBody, capturedAtMs, seq),
      producerPriv,
    );

    const persistedEntry: AuditEntry = {
      timestamp: persistedIso,
      layer: "l1",
      operation: "egress_blocked",
      identity_id: resolvedSubject,
      result: "failure",
      details: {
        ...signedDetails,
        [CASTLE_WALL_PRODUCER_SIG_DETAIL_KEY]: toBase64url(sig),
        [CASTLE_WALL_PRODUCER_KID_DETAIL_KEY]: CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1,
        [CASTLE_WALL_PRODUCER_SIGNED_CANONICAL_DETAIL_KEY]: canonicalBody,
        [CASTLE_WALL_PRODUCER_CAPTURED_AT_MS_DETAIL_KEY]: capturedAtMs,
        [CASTLE_WALL_PRODUCER_SUBJECT_BINDING_DETAIL_KEY]:
          CASTLE_WALL_PRODUCER_SUBJECT_BINDING_MACOS_AUDIT_TOKEN,
        [CASTLE_WALL_EVIDENCE_BASIS_DETAIL_KEY]:
          CASTLE_WALL_EVIDENCE_BASIS_PRODUCER_SIGNED,
        [CASTLE_WALL_CHAIN_BASIS_DETAIL_KEY]:
          CASTLE_WALL_CHAIN_BASIS_PRODUCER_SIGNED_BODY,
        [CASTLE_WALL_CHAIN_PRIOR_UNCONSUMED_DETAIL_KEY]: true,
        [CASTLE_WALL_AUDIT_PROVENANCE_KEY]: CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
      },
    };

    const attribution = verifiedCastleWallAuditAttribution(persistedEntry, {
      pinnedProducerKeyB64url: producerPubB64,
      subjectFortressId,
    });
    expect(attribution).not.toBeNull();
    expect(attribution?.agentId).toBe(resolvedSubject);
    expect(attribution?.signedTimestamp).toBe(captureIso);

    const flowEvents = flowEventsFromAuditEntries([persistedEntry], {
      pinnedProducerKeyB64url: producerPubB64,
      subjectFortressId,
    });
    expect(flowEvents).toHaveLength(1);
    expect(flowEvents[0]).toMatchObject({
      timestamp: captureIso,
      agent: { id: resolvedSubject, template: "unknown" },
      destination: {
        host: "api.example.test",
        ip: "203.0.113.10",
        port: 443,
        protocol: "tcp",
      },
      disposition: "denied",
      provenance: "macos",
    });

    // Stapling onto a tampered destination or malformed timestamp still fails closed.
    const tamperedHost: AuditEntry = {
      ...persistedEntry,
      details: {
        ...persistedEntry.details,
        dest_host: "forged.example.test",
      },
    };
    expect(
      verifiedCastleWallAuditAttribution(tamperedHost, {
        pinnedProducerKeyB64url: producerPubB64,
        subjectFortressId,
      }),
    ).toBeNull();

    const invalidPersistedTimestamp: AuditEntry = {
      ...persistedEntry,
      timestamp: "not-an-iso-timestamp",
    };
    expect(
      verifiedCastleWallAuditAttribution(invalidPersistedTimestamp, {
        pinnedProducerKeyB64url: producerPubB64,
        subjectFortressId,
      }),
    ).toBeNull();
  });

  it("uses producer-signed timestamp for review-horizon filtering so replaying an old signed envelope under a fresh persisted timestamp cannot resurrect a discarded candidate", async () => {
    const producerPriv = ed25519.utils.randomPrivateKey();
    const producerPubB64 = toBase64url(ed25519.getPublicKey(producerPriv));
    const subjectFortressId = "fortress-6ed1fc5cda188dc0";
    const subject = `${subjectFortressId}/uid-502`;
    const signedCaptureIso = "2026-01-01T00:00:00.000Z";
    const discardReviewedIso = "2026-06-01T00:00:00.000Z";
    const forgedPersistedIso = "2026-12-18T23:00:00.000Z";
    const capturedAtMs = Date.parse(signedCaptureIso);
    const seq = 1;
    const details = {
      agent_id: subject,
      agent_template: "unknown",
      dest_host: "api.example.test",
      dest_ip: "203.0.113.10",
      dest_port: 443,
      dest_protocol: "tcp",
      source: "macos_extension",
    };
    const canonicalBody = JSON.stringify({
      timestamp: signedCaptureIso,
      layer: "l1",
      operation: "egress_blocked",
      identity_id: subject,
      result: "blocked",
      details,
    });
    const sig = ed25519.sign(
      producerSigningBytes(canonicalBody, capturedAtMs, seq),
      producerPriv,
    );
    const replayedEntry: AuditEntry = {
      timestamp: forgedPersistedIso,
      layer: "l1",
      operation: "egress_blocked",
      identity_id: subject,
      result: "failure",
      details: {
        ...details,
        seq,
        [CASTLE_WALL_PRODUCER_SIG_DETAIL_KEY]: toBase64url(sig),
        [CASTLE_WALL_PRODUCER_KID_DETAIL_KEY]: CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1,
        [CASTLE_WALL_PRODUCER_SIGNED_CANONICAL_DETAIL_KEY]: canonicalBody,
        [CASTLE_WALL_PRODUCER_CAPTURED_AT_MS_DETAIL_KEY]: capturedAtMs,
        [CASTLE_WALL_EVIDENCE_BASIS_DETAIL_KEY]:
          CASTLE_WALL_EVIDENCE_BASIS_PRODUCER_SIGNED,
      },
    };

    const reviewKey = candidateKey({
      agent_template: "unknown",
      host: details.dest_host,
      ip: details.dest_ip,
      port: 443,
      protocol: "tcp",
    });
    let snapshotRows: readonly unknown[] = [];
    const outcome = await refreshCandidatesFromAudit({
      store: {
        getFoldWatermark: async () => null,
        setFoldWatermark: async () => {},
        mergeObservations: async () => {},
        replaceObservations: async () => {},
        removeCandidate: async () => {},
        listSourceStates: async () => ({ known: new Map(), quarantined: [] }),
        listCandidateReviews: async () => ({
          known: new Map([
            [
              reviewKey,
              {
                schema_version: "1.0" as const,
                candidate_key: reviewKey,
                reviewed_at: discardReviewedIso,
                action: "discard" as const,
              },
            ],
          ]),
          quarantined: [],
        }),
        listCandidates: async () => new Map(),
        putSourceState: async () => {},
        replaceCandidateSnapshot: async (rows) => {
          snapshotRows = rows;
        },
        putLastRefreshOutcome: async () => {},
      },
      auditLog: {
        streamVerifiedChain: async (consumer) => {
          await consumer.onEntry({
            sequence: 1,
            entry_hash: "synthetic",
            entry: replayedEntry,
          });
        },
      },
      readAllowlist: async () => ({ status: "ok", rules: [] }),
      lock: inProcessRefreshLock(),
      now: new Date("2026-12-18T23:01:00.000Z"),
      pinnedProducerKeyB64url: producerPubB64,
      subjectFortressId,
    });

    expect(outcome.status).toBe("refreshed");
    if (outcome.status === "refreshed") {
      expect(outcome.folded_events).toBe(0);
    }
    expect(snapshotRows).toHaveLength(0);
  });

  it("accepts operator-owned checkpoint files when a privileged safe-mode daemon passes expected operator uid", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-safe-mode-custody-"));
    tempDirs.push(dir);
    const anchorPath = join(dir, "__head_anchor.enc");
    await writeFile(anchorPath, "encrypted-anchor", { mode: 0o600 });
    const stats = await lstat(anchorPath);
    const operatorUid = stats.uid;
    expect(operatorUid).toBeGreaterThan(0);

    vi.spyOn(process, "getuid").mockReturnValue(0);
    vi.spyOn(process, "geteuid").mockReturnValue(0);

    await expect(
      refuseRootLeftover(anchorPath, false, false, operatorUid),
    ).resolves.toBeUndefined();

    await expect(
      refuseRootLeftover(anchorPath, false, false, operatorUid + 1),
    ).rejects.toThrow("restore operator ownership");
  });

  it("seeds <fortress>/policy/egress/rules via ensureFortressPolicyRulesDir so root daemon tree verification succeeds on a fresh directory", async () => {
    const fortressPath = await mkdtemp(join(tmpdir(), "cw-fresh-policy-dir-"));
    tempDirs.push(fortressPath);

    const ensureFn = (
      autoProvision as unknown as {
        ensureFortressPolicyRulesDir?: (path: string) => Promise<void>;
      }
    ).ensureFortressPolicyRulesDir;
    expect(typeof ensureFn).toBe("function");
    await ensureFn!(fortressPath);

    await expect(
      assertExistingDirectoryTreeNoFollow(
        fortressPath,
        join(fortressPath, "policy", "egress", "rules"),
      ),
    ).resolves.toBeUndefined();
  });

  it("marks boot-audit absent instead of read_failed when boot token is EACCES and no boot-audit segments exist, while failing closed with sudo guidance when segments exist", async () => {
    const fortressPath = await mkdtemp(join(tmpdir(), "cw-observe-eacces-"));
    tempDirs.push(fortressPath);

    const masterKey = generateRandomKey();
    const recoveryKey = toBase64url(masterKey);
    const storage = new FilesystemStorage(join(fortressPath, "state"));
    await storage.write("_meta", "recovery-key-hash", stringToBytes(hashToString(masterKey)));

    const identityEncKey = derivePurposeKey(masterKey, "identity-encryption");
    const manager = new IdentityManager(storage, masterKey);
    const { storedIdentity } = createIdentity("test-agent", identityEncKey, "passphrase");
    await manager.save(storedIdentity);

    const producerPriv = ed25519.utils.randomPrivateKey();
    await mkdir(join(fortressPath, "policy", "egress"), { recursive: true, mode: 0o700 });
    await writeFile(resolveProducerPubKeyPath(fortressPath), ed25519.getPublicKey(producerPriv));

    // Mode 0000 simulates an unreadable root-owned boot token for a non-root operator.
    const unreadableTokenPath = join(fortressPath, "unreadable-boot-token.bin");
    await writeFile(unreadableTokenPath, Buffer.alloc(32, 7), { mode: 0o000 });

    try {
      // Case 1: no boot-audit segments exist -> boot-audit is absent and candidates refresh completes.
      const outNoSeg = new Capture();
      const codeNoSeg = await runObserveCandidates(
        ["--json", "--fortress", fortressPath],
        {
          out: outNoSeg,
          err: new Capture(),
          bootTokenPath: unreadableTokenPath,
          env: { SANCTUARY_RECOVERY_KEY: recoveryKey },
        },
      );
      expect(codeNoSeg).toBe(0);
      const payloadNoSeg = JSON.parse(outNoSeg.text()) as {
        status: string;
        definitive_empty: boolean;
        source_reads: Array<{ source_id: string; status: string; reason?: string }>;
      };
      const bootNoSeg = payloadNoSeg.source_reads.find((s) => s.source_id === "boot-audit");
      expect(bootNoSeg?.status).toBe("absent");
      expect(payloadNoSeg.status).toBe("empty_verified");

      // Case 2: boot-audit segment directory exists -> fail closed as read_failed with actionable sudo hint.
      await mkdir(join(fortressPath, "boot-audit", "c58a5a6a0f364605"), {
        recursive: true,
        mode: 0o700,
      });
      const outWithSeg = new Capture();
      const codeWithSeg = await runObserveCandidates(
        ["--json", "--fortress", fortressPath],
        {
          out: outWithSeg,
          err: new Capture(),
          bootTokenPath: unreadableTokenPath,
          env: { SANCTUARY_RECOVERY_KEY: recoveryKey },
        },
      );
      expect(codeWithSeg).toBe(0);
      const payloadWithSeg = JSON.parse(outWithSeg.text()) as {
        status: string;
        definitive_empty: boolean;
        source_reads: Array<{ source_id: string; status: string; reason?: string }>;
      };
      const bootWithSeg = payloadWithSeg.source_reads.find((s) => s.source_id === "boot-audit");
      expect(bootWithSeg?.status).toBe("read_failed");
      expect(bootWithSeg?.reason).toContain("sudo");
      expect(payloadWithSeg.definitive_empty).toBe(false);

      // Case 3: unreadable boot-audit root directory itself also fails closed to structured read_failed.
      const bootAuditRoot = join(fortressPath, "boot-audit");
      await chmod(bootAuditRoot, 0o000);
      try {
        const outUnreadableDir = new Capture();
        const codeUnreadableDir = await runObserveCandidates(
          ["--json", "--fortress", fortressPath],
          {
            out: outUnreadableDir,
            err: new Capture(),
            bootTokenPath: unreadableTokenPath,
            env: { SANCTUARY_RECOVERY_KEY: recoveryKey },
          },
        );
        expect(codeUnreadableDir).toBe(0);
        const payloadUnreadableDir = JSON.parse(outUnreadableDir.text()) as {
          definitive_empty: boolean;
          source_reads: Array<{ source_id: string; status: string; reason?: string }>;
        };
        const bootUnreadableDir = payloadUnreadableDir.source_reads.find(
          (s) => s.source_id === "boot-audit",
        );
        expect(bootUnreadableDir?.status).toBe("read_failed");
        expect(bootUnreadableDir?.reason).toContain("sudo");
        expect(payloadUnreadableDir.definitive_empty).toBe(false);
      } finally {
        await chmod(bootAuditRoot, 0o700);
      }
    } finally {
      await rm(unreadableTokenPath, { force: true });
    }
  });
});
