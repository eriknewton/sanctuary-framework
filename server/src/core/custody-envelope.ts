import type { StorageBackend } from "../storage/interface.js";
import type { EncryptedPayload } from "./encryption.js";
import type { KeyDerivationParams } from "./key-derivation.js";
import { bytesToString } from "./encoding.js";
import { CUSTODY_ENVELOPE_KEY, CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY } from "./custody-markers.js";


// ── Envelope types ──────────────────────────────────────────────────

export type CustodyWrapType = "passphrase" | "recovery-key" | "keychain";


/**
 * How the fortress's custody was established. Anything other than
 * "interactive" is a degraded mode: it is recorded here, audited at
 * creation, and exempted from the two-factor floor — a *distinct, visible*
 * install path, never a silent relaxation of the interactive one (F6).
 */
export type CustodyInstallMode =
  | "interactive"
  | "headless"
  | "stdio-server"
  | "legacy-migrated";


export interface CustodyWrap {
  /**
   * Random per-wrap id, bound into the wrap's AEAD AAD so a wrap cannot be
   * duplicated or transplanted between envelopes without detection (the
   * envelope MAC covers the id list and ciphertext digests).
   */
  id: string;
  type: CustodyWrapType;
  /** AES-256-GCM wrap of the 32-byte master key. */
  payload: EncryptedPayload;
  /** Argon2id parameters — present only for passphrase wraps. */
  kdf?: KeyDerivationParams;
  /**
   * True when the factor has been verified end-to-end: round-trip for
   * passphrase/keychain wraps, operator re-entry for recovery-key wraps.
   * Only verified wraps count toward the two-factor floor.
   */
  verified: boolean;
  created_at: string;
}


export interface CustodyEnvelope {
  v: 1;
  install_mode: CustodyInstallMode;
  wraps: CustodyWrap[];
  created_at: string;
  /**
   * Anti-rollback epoch (Stage 1): the #501 master-rotation count, 0 at
   * creation. ADDITIVE and version-tolerant — absent reads as epoch 0 for
   * pre-Stage-1 fortresses. Bound into the envelope MAC ONLY WHEN PRESENT
   * (see envelopeCanonicalMetadata in master-custody.ts), so an existing fortress's MAC
   * does not change until it next acquires an epoch. A boot-time cross-check
   * (core/anti-rollback.ts) compares this against the on-disk witnesses; a
   * regression freezes trust-bearing writes (never bricks boot). See
   * {@link readEnvelopeEpoch}.
   */
  epoch?: number;
  /** Last rotation_id (or a creation nonce at epoch 0). Bound into the MAC
   * only when `epoch` is present. Advisory provenance for the operator. */
  epoch_id?: string;
  /**
   * HMAC-SHA256 over the envelope's policy-bearing metadata (install_mode,
   * wrap ids/types/verified flags, wrap-ciphertext digests, and the epoch
   * when present), keyed from HKDF(master, "custody-envelope-mac"). An
   * attacker with bare write access to `_meta` cannot flip install_mode or
   * verified flags, nor splice wraps in or out, nor lower the epoch, without
   * the master (codex finding H2/M2; anti-rollback Stage 1).
   */
  mac: string;
}


/**
 * The on-disk custody epoch for the anti-rollback cross-check (Stage 1).
 * Absent `epoch` reads as 0 — a pre-Stage-1 fortress is "epoch 0" and trips
 * nothing until a rotation or an explicit witness raises the floor. Reads the
 * persisted envelope directly so callers that only have a `StorageBackend`
 * (the boot detector) do not need the unwrapped envelope object.
 */
export async function readEnvelopeEpoch(
  storage: StorageBackend
): Promise<number> {
  // Read-only epoch inspection must never observe a half-committed custody pair.
  if (await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY) !== null) {
    throw new CustodyEnvelopeCommitJournalError("This read-only path found a pending custody pair and will not take the custody write lock or rewrite custody files.");
  }
  const envelope = await readCustodyEnvelope(storage);
  return envelopeEpochOf(envelope);
}


/** The epoch of a read envelope (absent → 0). */
export function envelopeEpochOf(envelope: CustodyEnvelope | null): number {
  if (!envelope || typeof envelope.epoch !== "number") return 0;
  return envelope.epoch;
}


const CUSTODY_INSTALL_MODES: ReadonlySet<string> = new Set([
  "interactive",
  "headless",
  "stdio-server",
  "legacy-migrated",
]);


/**
 * A prepared custody-pair record needs a write-capable recovery path, or is not
 * trustworthy enough to replay. Read-only callers refuse with this operator
 * action instead of taking the custody write lock behind their own contract.
 */
export class CustodyEnvelopeCommitJournalError extends Error {
  readonly kind: "read-only" | "unusable";

  constructor(
    detail: string,
    opts?: {
      kind?: "read-only" | "unusable";
      recoveryHint?: string;
    },
  ) {
    const recoveryHint =
      opts?.recoveryHint ??
      "Run a write-capable unlock or custody command once, then retry the read-only command.";
    super(
      "Sanctuary: a pending custody pair journal needs recovery before this " +
        "operation can continue.\n" +
        detail +
        "\n" +
        recoveryHint
    );
    this.name = "CustodyEnvelopeCommitJournalError";
    this.kind = opts?.kind ?? "read-only";
  }
}


// ── Envelope persistence ────────────────────────────────────────────

export async function readCustodyEnvelope(
  storage: StorageBackend,
  opts?: { envelopeKey?: string }
): Promise<CustodyEnvelope | null> {
  // A storage READ ERROR propagates (fail closed): treating an unreadable
  // envelope as "absent" let an attacker who could make the file unreadable
  // demote the fortress to floor-exempt legacy custody (codex round-2 H2).
  const raw = await storage.read(
    "_meta",
    opts?.envelopeKey ?? CUSTODY_ENVELOPE_KEY
  );
  if (!raw) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToString(raw));
  } catch {
    throw new Error(
      "Sanctuary: custody envelope exists but is unreadable (malformed JSON).\n" +
        "Refusing to start: regenerating custody state could orphan the data\n" +
        "encrypted under the current master. Restore _meta/custody-envelope from backup."
    );
  }
  const envelope = parsed as CustodyEnvelope;
  if (
    envelope === null ||
    typeof envelope !== "object" ||
    envelope.v !== 1 ||
    !Array.isArray(envelope.wraps) ||
    typeof envelope.mac !== "string" ||
    !CUSTODY_INSTALL_MODES.has(envelope.install_mode) ||
    // Anti-rollback Stage 1: when present, epoch must be a non-negative safe
    // integer and epoch_id a string — a malformed epoch fails closed (the MAC
    // would not verify anyway, but reject early so the boot detector never
    // sees a garbage epoch). Absent epoch is the pre-Stage-1 shape: allowed.
    (envelope.epoch !== undefined &&
      (typeof envelope.epoch !== "number" ||
        !Number.isSafeInteger(envelope.epoch) ||
        envelope.epoch < 0)) ||
    (envelope.epoch_id !== undefined && typeof envelope.epoch_id !== "string") ||
    envelope.wraps.some(
      (w) =>
        typeof w?.id !== "string" ||
        typeof w?.type !== "string" ||
        typeof w?.verified !== "boolean" ||
        typeof w?.payload !== "object"
    )
  ) {
    throw new Error(
      "Sanctuary: custody envelope exists but has an unsupported shape or version.\n" +
        "Refusing to start. Restore _meta/custody-envelope from backup or upgrade Sanctuary."
    );
  }
  return envelope;
}
