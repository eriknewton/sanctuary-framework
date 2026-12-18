/**
 * Length-prefixed JSON IPC framing (`u32` big-endian + strict `MAX_MICROVM_IPC_FRAME_BYTES`)
 * for Path B macOS microVM `virtio-vsock` <-> host gate communication.
 *
 * Wire-compatible with `yesmachines-ai/secret-machine` (`crates/ym-kernel/src/ipc.rs`):
 *   - 4-byte big-endian unsigned byte length `N` (`1 <= N <= 1_048_576`)
 *   - `N` bytes of UTF-8 JSON object (`IpcRequest` or `IpcResponse`)
 *
 * Security invariants:
 *   1. Length bounds are checked on the 4-byte header BEFORE allocating or
 *      buffering `N` body bytes, using an O(N) chunk queue so 1-byte fragments
 *      never cause quadratic copying.
 *   2. Bearer tokens compare in constant time over fixed-size (`4 + 512` byte)
 *      length-prefixed padded buffers hashed with SHA-256 before `timingSafeEqual`.
 *   3. Per-caller roles (`owner`, `connector_write_only`, `harness`) fail
 *      closed on unknown or unauthorized syscalls.
 */

import { createHash, timingSafeEqual } from "node:crypto";

/** Hard frame cap enforced BEFORE buffering or `JSON.parse` (matches `ym-kernel`). */
export const MAX_MICROVM_IPC_FRAME_BYTES = 1_048_576;

const HEADER_BYTES = 4;
const REQUEST_ID_RE = /^[\x21-\x7e]{1,128}$/;
const SYSCALL_NAME_RE = /^[a-z][a-z0-9_]{0,63}$/;
export const MIN_MICROVM_AUTH_TOKEN_BYTES = 16;
export const MAX_MICROVM_AUTH_TOKEN_BYTES = 512;

export type MicrovmCallerRole = "owner" | "connector_write_only" | "harness";

export interface MicrovmRoleTokens {
  owner?: string;
  connectorWriteOnly?: string;
  harness: string;
}

export interface MicrovmIpcRequest {
  id: string;
  syscall: string;
  params: Record<string, unknown>;
  auth_token?: string;
}

export interface MicrovmIpcResponse {
  id: string;
  ok: boolean;
  result: unknown | null;
  error_code: string | null;
}

export type MicrovmFrameErrorCode =
  | "ERR_EMPTY_FRAME"
  | "ERR_FRAME_TOO_LARGE"
  | "ERR_BUFFER_OVERFLOW"
  | "ERR_INVALID_JSON"
  | "ERR_INVALID_REQUEST";

const CONNECTOR_SYSCALLS: ReadonlySet<string> = new Set([
  "status",
  "commit_ingested_batch",
]);

const HARNESS_SYSCALLS: ReadonlySet<string> = new Set([
  "status",
  "check_egress",
  "connect_egress",
  "scoped_search_and_read",
  "folder_tree_counts",
  "invoke_model",
  "invoke_model_stream",
  "record_decision_trace",
]);

/** Returns true iff `role` is permitted to invoke `syscall` across the Path B boundary. */
export function roleAllowsMicrovmSyscall(role: MicrovmCallerRole, syscall: string): boolean {
  if (!SYSCALL_NAME_RE.test(syscall)) return false;
  switch (role) {
    case "owner":
      return true;
    case "connector_write_only":
      return CONNECTOR_SYSCALLS.has(syscall);
    case "harness":
      return HARNESS_SYSCALLS.has(syscall);
    default:
      return false;
  }
}

function fixedPaddedSha256(raw: Buffer): Buffer {
  const block = Buffer.alloc(HEADER_BYTES + MAX_MICROVM_AUTH_TOKEN_BYTES, 0);
  const clampedLen = Math.min(raw.length, MAX_MICROVM_AUTH_TOKEN_BYTES);
  block.writeUInt32BE(raw.length, 0);
  raw.copy(block, HEADER_BYTES, 0, clampedLen);
  return createHash("sha256").update(block).digest();
}

/**
 * Fixed-work, length-hiding constant-time token comparison. Pads both inputs to
 * `4 + 512` bytes before SHA-256 and `timingSafeEqual`.
 */
export function constantTimeTokenEquals(candidate: string, expected: string): boolean {
  const candidateBuf = Buffer.from(candidate, "utf8");
  const expectedBuf = Buffer.from(expected, "utf8");
  const candidateLenValid =
    candidateBuf.length > 0 && candidateBuf.length <= MAX_MICROVM_AUTH_TOKEN_BYTES;
  const expectedLenValid =
    expectedBuf.length > 0 && expectedBuf.length <= MAX_MICROVM_AUTH_TOKEN_BYTES;
  const digestA = fixedPaddedSha256(candidateBuf);
  const digestB = fixedPaddedSha256(expectedBuf);
  const digestsEqual = timingSafeEqual(digestA, digestB);
  return candidateLenValid && expectedLenValid && digestsEqual;
}

export function validateDistinctRoleTokens(tokens: MicrovmRoleTokens): void {
  const entries: Array<[MicrovmCallerRole, string]> = [["harness", tokens.harness]];
  if (tokens.connectorWriteOnly !== undefined) {
    entries.push(["connector_write_only", tokens.connectorWriteOnly]);
  }
  if (tokens.owner !== undefined) {
    entries.push(["owner", tokens.owner]);
  }
  for (const [role, value] of entries) {
    const byteLen = Buffer.byteLength(value ?? "", "utf8");
    if (
      typeof value !== "string" ||
      value.trim().length < MIN_MICROVM_AUTH_TOKEN_BYTES ||
      byteLen < MIN_MICROVM_AUTH_TOKEN_BYTES ||
      byteLen > MAX_MICROVM_AUTH_TOKEN_BYTES
    ) {
      throw new Error(
        `MicroVM host gate role '${role}' token must be ${MIN_MICROVM_AUTH_TOKEN_BYTES}..${MAX_MICROVM_AUTH_TOKEN_BYTES} UTF-8 bytes`,
      );
    }
  }
  for (let i = 0; i < entries.length; i++) {
    for (let j = i + 1; j < entries.length; j++) {
      if (constantTimeTokenEquals(entries[i]![1], entries[j]![1])) {
        throw new Error(
          `MicroVM host gate role tokens for '${entries[i]![0]}' and '${entries[j]![0]}' must be distinct`,
        );
      }
    }
  }
}

export function authenticateCallerRole(
  token: string | undefined,
  tokens: MicrovmRoleTokens,
): MicrovmCallerRole | null {
  if (typeof token !== "string" || token.length === 0) return null;
  const isOwner = tokens.owner ? constantTimeTokenEquals(token, tokens.owner) : false;
  const isConnector = tokens.connectorWriteOnly
    ? constantTimeTokenEquals(token, tokens.connectorWriteOnly)
    : false;
  const isHarness = constantTimeTokenEquals(token, tokens.harness);
  if (isOwner) return "owner";
  if (isConnector) return "connector_write_only";
  if (isHarness) return "harness";
  return null;
}

export function buildMicrovmSuccessResponse(id: string, result: unknown): MicrovmIpcResponse {
  return {
    id: REQUEST_ID_RE.test(id) ? id : "invalid",
    ok: true,
    result: result ?? null,
    error_code: null,
  };
}

export function buildMicrovmErrorResponse(id: string, errorCode: string): MicrovmIpcResponse {
  return {
    id: REQUEST_ID_RE.test(id) ? id : "invalid",
    ok: false,
    result: null,
    error_code: errorCode,
  };
}

/** Encodes a JSON-serializable payload into a u32be length-prefixed frame. */
export function encodeMicrovmFrame(
  payload: MicrovmIpcRequest | MicrovmIpcResponse,
  maxFrameBytes = MAX_MICROVM_IPC_FRAME_BYTES,
): Buffer {
  const body = Buffer.from(JSON.stringify(payload), "utf8");
  if (body.length === 0 || body.length > maxFrameBytes) {
    throw new RangeError(
      `MicroVM IPC frame byte length ${body.length} is outside 1..${maxFrameBytes}`,
    );
  }
  const out = Buffer.allocUnsafe(HEADER_BYTES + body.length);
  out.writeUInt32BE(body.length, 0);
  body.copy(out, HEADER_BYTES);
  return out;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** Strictly validates a decoded JSON object as a `MicrovmIpcRequest`. */
export function parseMicrovmRequestJson(
  rawJson: string,
): { ok: true; request: MicrovmIpcRequest } | { ok: false; id: string; code: MicrovmFrameErrorCode } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return { ok: false, id: "invalid", code: "ERR_INVALID_JSON" };
  }
  if (!isPlainRecord(parsed)) {
    return { ok: false, id: "invalid", code: "ERR_INVALID_REQUEST" };
  }
  const rawId = typeof parsed.id === "string" && REQUEST_ID_RE.test(parsed.id) ? parsed.id : "invalid";
  if (rawId === "invalid" || typeof parsed.syscall !== "string" || !SYSCALL_NAME_RE.test(parsed.syscall)) {
    return { ok: false, id: rawId, code: "ERR_INVALID_REQUEST" };
  }
  const params = parsed.params === undefined ? {} : parsed.params;
  if (!isPlainRecord(params)) {
    return { ok: false, id: rawId, code: "ERR_INVALID_REQUEST" };
  }
  if (parsed.auth_token !== undefined && parsed.auth_token !== null) {
    if (
      typeof parsed.auth_token !== "string" ||
      Buffer.byteLength(parsed.auth_token, "utf8") > MAX_MICROVM_AUTH_TOKEN_BYTES
    ) {
      return { ok: false, id: rawId, code: "ERR_INVALID_REQUEST" };
    }
    return {
      ok: true,
      request: { id: rawId, syscall: parsed.syscall, params, auth_token: parsed.auth_token },
    };
  }
  return { ok: true, request: { id: rawId, syscall: parsed.syscall, params } };
}

export type AccumulatorFeedOutcome =
  | { ok: true; frames: string[] }
  | { ok: false; code: MicrovmFrameErrorCode };

/**
 * O(N) streaming u32be frame accumulator. Stores incoming fragments without
 * concatenating on partial reads, peeks the 4-byte header across chunks to
 * reject `0` or `> maxFrameBytes` immediately, and materializes a contiguous
 * buffer only when a complete frame has arrived.
 */
export class MicrovmFrameAccumulator {
  private chunks: Buffer[] = [];
  private headOffset = 0;
  private totalBytes = 0;
  private readonly maxFrameBytes: number;
  private readonly maxBufferedBytes: number;

  constructor(maxFrameBytes = MAX_MICROVM_IPC_FRAME_BYTES) {
    this.maxFrameBytes = maxFrameBytes;
    this.maxBufferedBytes = maxFrameBytes + HEADER_BYTES;
  }

  /** Number of unconsumed trailing bytes currently buffered in this accumulator. */
  pendingBytes(): number {
    return this.totalBytes;
  }

  private reset(): void {
    this.chunks = [];
    this.headOffset = 0;
    this.totalBytes = 0;
  }

  private peekUInt32BE(): number {
    let b0 = 0;
    let b1 = 0;
    let b2 = 0;
    let b3 = 0;
    let copied = 0;
    let chunkIdx = 0;
    let pos = this.headOffset;
    while (copied < 4) {
      const c = this.chunks[chunkIdx]!;
      while (pos < c.length && copied < 4) {
        const byte = c[pos]!;
        if (copied === 0) b0 = byte;
        else if (copied === 1) b1 = byte;
        else if (copied === 2) b2 = byte;
        else b3 = byte;
        pos += 1;
        copied += 1;
      }
      chunkIdx += 1;
      pos = 0;
    }
    return ((b0 << 24) | (b1 << 16) | (b2 << 8) | b3) >>> 0;
  }

  private consumeBytes(count: number): Buffer {
    const out = Buffer.allocUnsafe(count);
    let written = 0;
    while (written < count) {
      const head = this.chunks[0]!;
      const avail = head.length - this.headOffset;
      const take = Math.min(avail, count - written);
      head.copy(out, written, this.headOffset, this.headOffset + take);
      written += take;
      this.headOffset += take;
      this.totalBytes -= take;
      if (this.headOffset >= head.length) {
        this.chunks.shift();
        this.headOffset = 0;
      }
    }
    return out;
  }

  feed(chunk: Buffer | Uint8Array): AccumulatorFeedOutcome {
    if (chunk.length === 0) return { ok: true, frames: [] };
    if (this.totalBytes + chunk.length > this.maxBufferedBytes * 2) {
      this.reset();
      return { ok: false, code: "ERR_BUFFER_OVERFLOW" };
    }
    // Copy slice so caller mutating a shared buffer never corrupts queued bytes.
    this.chunks.push(Buffer.from(chunk));
    this.totalBytes += chunk.length;

    const frames: string[] = [];
    while (this.totalBytes >= HEADER_BYTES) {
      const declaredLen = this.peekUInt32BE();
      if (declaredLen === 0) {
        this.reset();
        return { ok: false, code: "ERR_EMPTY_FRAME" };
      }
      if (declaredLen > this.maxFrameBytes) {
        this.reset();
        return { ok: false, code: "ERR_FRAME_TOO_LARGE" };
      }
      if (this.totalBytes < HEADER_BYTES + declaredLen) {
        break;
      }
      this.consumeBytes(HEADER_BYTES);
      const bodyBuf = this.consumeBytes(declaredLen);
      frames.push(bodyBuf.toString("utf8"));
    }

    if (this.totalBytes > this.maxBufferedBytes) {
      this.reset();
      return { ok: false, code: "ERR_BUFFER_OVERFLOW" };
    }
    return { ok: true, frames };
  }
}
