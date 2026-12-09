/** Expected operator credential. Request handlers compare presented tokens only through matches(). */
import { createHash, timingSafeEqual } from "node:crypto";
import { constantTimeEquals } from "./auth.js";

/** SHA-256 emits 256 bits, encoded as two hexadecimal characters per byte. */
export const OPERATOR_HASH_HEX_LENGTH = 256 / 8 * 2;
/** A generated operator token carries 256 independent random bits. */
export const OPERATOR_TOKEN_BYTES = 256 / 8;
const HINT_CHARS = 4; // Preserve the existing first-four plus last-four terminal hint.

/** A raw configured value or an already constructed expected credential at a compatibility boundary. */
export type OperatorCredentialInput = string | OperatorCredential;

/** One verifier for configured raw credentials and one-way service credentials. */
export class OperatorCredential {
  private constructor(private readonly raw: string | undefined, private readonly digest: Buffer | undefined) {}

  /** Preserve existing raw-token configuration, including its exact string comparison semantics. */
  static from(value: OperatorCredentialInput | undefined): OperatorCredential | undefined {
    return typeof value === "string" ? (value ? new OperatorCredential(value, undefined) : undefined) : value;
  }

  /** Construct from the strictly validated SHA-256 file contents, never from a presented token. */
  static fromHash(hex: string): OperatorCredential {
    // Exact encoding prevents a malformed persisted credential from turning into disabled authentication.
    if (hex.length !== OPERATOR_HASH_HEX_LENGTH || !/^[a-f0-9]+$/.test(hex)) throw new Error("Dashboard credential file is malformed or has the wrong length.");
    return new OperatorCredential(undefined, Buffer.from(hex, "hex"));
  }

  /** Authenticate a presented bearer; the stored digest itself is never a bearer credential. */
  matches(presented: string): boolean {
    if (this.raw !== undefined) return constantTimeEquals(presented, this.raw);
    // Hash the presented preimage, never compare a presented digest directly with the stored digest.
    return timingSafeEqual(createHash("sha256").update(presented).digest(), this.digest!);
  }

  /** Identify the loaded saved digest in owner-only service metadata without exposing the digest itself. */
  savedDigestFingerprint(): string | undefined {
    // Must match savedCredentialFingerprint in cli/dashboard-service-state.ts: hash the loaded binary SHA-256 digest, never a later file read.
    return this.digest === undefined ? undefined : createHash("sha256").update(this.digest).digest("hex");
  }

  /** Existing interactive hint; one-way credentials have no printable token fragment. */
  hint(): string | undefined {
    return this.raw === undefined ? undefined : this.raw.slice(0, HINT_CHARS) + "..." + this.raw.slice(-HINT_CHARS);
  }
}
