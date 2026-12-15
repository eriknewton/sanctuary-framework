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
 *      buffering `N` body bytes, so an adversarial guest sending `0xFFFFFFFF`
 *      is rejected immediately after 4 bytes.
 *   2. Bearer tokens compare in constant time over SHA-256 digests of
 *      length-prefixed byte buffers (`u32be(len) || utf8`) without branching on
 *      secret token length.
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
  }
}

function lengthPrefixedSha256(buf: Buffer): Buffer {
  const lenHdr = Buffer.allocUnsafe(4);
  lenHdr.writeUInt32BE(buf.length, 0);
  return createHash("sha256").update(lenHdr).update(buf).digest();
}

/**
 * Length-hiding constant-time token comparison. Hashes `u32be(len) || bytes`
 * on both inputs before `timingSafeEqual` so differing lengths do not leak
 * `expected.length` via short-circuit branching.
 */
export function constantTimeTokenEquals(candidate: string, expected: string): boolean {
  const candidateBuf = Buffer.from(candidate, "utf8");
  const expectedBuf = Buffer.from(expected, "utf8");
  const candidateLenValid =
    candidateBuf.length > 0 && candidateBuf.length <= MAX_MICROVM_AUTH_TOKEN_BYTES;
  const expectedLenValid =
    expectedBuf.length > 0 && expectedBuf.length <= MAX_MICROVM_AUTH_TOKEN_BYTES;
  const boundedCandidate =
    candidateBuf.length <= MAX_MICROVM_AUTH_TOKEN_BYTES
      ? candidateBuf
      : candidateBuf.subarray(0, MAX_MICROVM_AUTH_TOKEN_BYTES);
  const boundedExpected =
    expectedBuf.length <= MAX_MICROVM_AUTH_TOKEN_BYTES
      ? expectedBuf
      : expectedBuf.subarray(0, MAX_MICROVM_AUTH_TOKEN_BYTES);

  const digestA = lengthPrefixedSha256(boundedCandidate);
  const digestB = lengthPrefixedSha256(boundedExpected);
  const digestsEqual = timingSafeEqual(digestA, digestB);
  return candidateLenValid && expectedLenValid && digestsEqual;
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
 * Streaming u32be frame accumulator that rejects oversized length headers as
 * soon as 4 header bytes arrive, before buffering body bytes.
 */
export class MicrovmFrameAccumulator {
  private buf: Buffer = Buffer.alloc(0);
  private readonly maxFrameBytes: number;
  private readonly maxBufferedBytes: number;

  constructor(maxFrameBytes = MAX_MICROVM_IPC_FRAME_BYTES) {
    this.maxFrameBytes = maxFrameBytes;
    this.maxBufferedBytes = maxFrameBytes + HEADER_BYTES;
  }

  feed(chunk: Buffer | Uint8Array): AccumulatorFeedOutcome {
    if (chunk.length === 0) return { ok: true, frames: [] };
    if (this.buf.length + chunk.length > this.maxBufferedBytes * 2) {
      this.buf = Buffer.alloc(0);
      return { ok: false, code: "ERR_BUFFER_OVERFLOW" };
    }
    this.buf = this.buf.length === 0 ? Buffer.from(chunk) : Buffer.concat([this.buf, Buffer.from(chunk)]);

    const frames: string[] = [];
    while (this.buf.length >= HEADER_BYTES) {
      const declaredLen = this.buf.readUInt32BE(0);
      if (declaredLen === 0) {
        this.buf = Buffer.alloc(0);
        return { ok: false, code: "ERR_EMPTY_FRAME" };
      }
      if (declaredLen > this.maxFrameBytes) {
        this.buf = Buffer.alloc(0);
        return { ok: false, code: "ERR_FRAME_TOO_LARGE" };
      }
      if (this.buf.length < HEADER_BYTES + declaredLen) {
        break;
      }
      const frameText = this.buf.subarray(HEADER_BYTES, HEADER_BYTES + declaredLen).toString("utf8");
      frames.push(frameText);
      this.buf = this.buf.subarray(HEADER_BYTES + declaredLen);
    }

    if (this.buf.length > this.maxBufferedBytes) {
      this.buf = Buffer.alloc(0);
      return { ok: false, code: "ERR_BUFFER_OVERFLOW" };
    }
    return { ok: true, frames };
  }
}
