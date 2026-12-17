/**
 * Durable `datasync`-backed JSONL critical audit sink and `0600` role-token
 * reader for Path B `MicrovmHostGateServer`.
 *
 * Security invariants:
 *   1. Verifies `0700` owner-only parent directory and trusted ancestor chain up
 *      to `/`, binding the opened `O_NOFOLLOW` descriptor to the canonical parent
 *      `(dev, ino)` and single-link (`nlink === 1`) `0600` file.
 *   2. On open of a non-empty audit file, validates that the file terminates on a
 *      newline, parses every JSONL record fail-closed, verifies single-fortress and
 *      monotonic-generation history, and exposes `recoveredPolicyFloor` so process
 *      restarts cannot bypass live reload replay/equivocation checks.
 *   3. Enforces a fail-closed storage ceiling (`maxBytes`, default 64 MiB), loops
 *      `handle.write` until all UTF-8 bytes are written, calls `datasync()`, and
 *      latches the sink poisoned if any partial or unconfirmed write fails so a
 *      subsequent append can never concatenate onto a torn JSON prefix.
 */

import { constants as fsConstants } from "node:fs";
import { lstat, open, type FileHandle } from "node:fs/promises";
import { basename, dirname, isAbsolute, join } from "node:path";

import type { EgressAuditSink } from "../egress-proxy.js";
import type { AuditEntryInput } from "../../operational/audit-log.js";
import { readFileCustody } from "../../storage/custody-fs.js";
import type { MicrovmRoleTokens } from "./host-gate.js";
import { assertSecurePolicyDirectory } from "./signed-policy.js";

export const DEFAULT_MAX_MICROVM_AUDIT_BYTES = 64 * 1024 * 1024;

export interface MicrovmPersistedPolicyFloor {
  readonly fortressId: string;
  readonly generation: number;
  readonly manifestSha256: string;
}

export interface CreateDurableMicrovmAuditSinkOptions {
  maxBytes?: number;
}

export interface DurableMicrovmAuditSink extends EgressAuditSink {
  readonly recoveredPolicyFloor: MicrovmPersistedPolicyFloor | null;
  close(): Promise<void>;
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

function parseExistingAuditHistory(buf: Buffer): MicrovmPersistedPolicyFloor | null {
  if (buf.length === 0) return null;
  if (buf[buf.length - 1] !== 0x0a) {
    throw new Error("MicroVM audit file ends with an incomplete torn JSONL record");
  }
  const text = buf.toString("utf8");
  const lines = text.slice(0, -1).split("\n");
  let floor: MicrovmPersistedPolicyFloor | null = null;

  for (const line of lines) {
    if (line.length === 0) {
      throw new Error("MicroVM audit file contains an empty malformed JSONL line");
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(line);
    } catch {
      throw new Error("MicroVM audit file contains a malformed JSONL record");
    }
    if (!isPlainObject(parsed)) {
      throw new Error("MicroVM audit file record must be a JSON object");
    }
    const op = parsed.operation;
    const res = parsed.result;
    if (
      (op === "microvm_gate_started" || op === "microvm_gate_policy_reloaded") &&
      res === "success" &&
      isPlainObject(parsed.details)
    ) {
      const details = parsed.details;
      const fortressId = details.fortress_id;
      const generation = details.generation;
      const manifestSha256 = details.manifest_sha256;
      if (
        typeof fortressId !== "string" ||
        fortressId.trim().length === 0 ||
        typeof generation !== "number" ||
        !Number.isSafeInteger(generation) ||
        generation < 0 ||
        typeof manifestSha256 !== "string" ||
        manifestSha256.length === 0
      ) {
        throw new Error("MicroVM audit file contains a malformed policy checkpoint record");
      }
      if (floor !== null) {
        if (fortressId !== floor.fortressId) {
          throw new Error(
            `MicroVM audit file contains conflicting fortress_id history (${floor.fortressId} vs ${fortressId})`,
          );
        }
        if (generation < floor.generation) {
          throw new Error(
            `MicroVM audit file contains non-monotonic generation history (${generation} < ${floor.generation})`,
          );
        }
        if (generation === floor.generation && manifestSha256 !== floor.manifestSha256) {
          throw new Error(
            `MicroVM audit file contains equivocated manifest digest at generation ${generation}`,
          );
        }
      }
      floor = Object.freeze({ fortressId, generation, manifestSha256 });
    }
  }
  return floor;
}

export async function createDurableMicrovmJsonlAuditSink(
  auditFilePath: string,
  options: CreateDurableMicrovmAuditSinkOptions = {},
): Promise<DurableMicrovmAuditSink> {
  if (!auditFilePath || !isAbsolute(auditFilePath)) {
    throw new Error("MicroVM audit file path must be an absolute path");
  }
  const leafName = basename(auditFilePath);
  if (!leafName || leafName === "." || leafName === "..") {
    throw new Error("MicroVM audit file path must name a leaf file");
  }
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_MICROVM_AUDIT_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 512) {
    throw new Error("MicroVM audit maxBytes must be a safe integer >= 512");
  }

  const uid = typeof process.getuid === "function" ? process.getuid() : -1;
  const verifiedParent = await assertSecurePolicyDirectory(dirname(auditFilePath), true);
  const canonicalAuditPath = join(verifiedParent.canonicalDir, leafName);

  const openFlags =
    fsConstants.O_CREAT |
    fsConstants.O_APPEND |
    fsConstants.O_RDWR |
    (fsConstants.O_NOFOLLOW ?? 0) |
    (fsConstants.O_NONBLOCK ?? 0);
  const handle: FileHandle = await open(canonicalAuditPath, openFlags, 0o600);
  let currentBytes = 0;
  let recoveredPolicyFloor: MicrovmPersistedPolicyFloor | null = null;
  try {
    const [fileSt, parentAfterSt] = await Promise.all([
      handle.stat(),
      lstat(verifiedParent.canonicalDir),
    ]);
    if (
      parentAfterSt.isSymbolicLink() ||
      !parentAfterSt.isDirectory() ||
      parentAfterSt.dev !== verifiedParent.dev ||
      parentAfterSt.ino !== verifiedParent.ino
    ) {
      throw new Error("MicroVM audit parent directory changed during open");
    }
    if (
      !fileSt.isFile() ||
      fileSt.nlink !== 1 ||
      (uid >= 0 && fileSt.uid !== uid) ||
      (fileSt.mode & 0o077) !== 0
    ) {
      throw new Error("MicroVM audit file must be an unlinked-free regular 0600 file owned by current uid");
    }
    const initialSize = typeof fileSt.size === "number" && fileSt.size > 0 ? fileSt.size : 0;
    if (initialSize > maxBytes) {
      throw new Error(`MicroVM audit file exceeds storage ceiling (${initialSize} > ${maxBytes} bytes)`);
    }
    if (initialSize > 0) {
      const existingBuf = Buffer.alloc(initialSize);
      let readOffset = 0;
      while (readOffset < initialSize) {
        const { bytesRead } = await handle.read(
          existingBuf,
          readOffset,
          initialSize - readOffset,
          readOffset,
        );
        if (bytesRead <= 0) {
          throw new Error("Unexpected EOF while verifying existing MicroVM audit history");
        }
        readOffset += bytesRead;
      }
      recoveredPolicyFloor = parseExistingAuditHistory(existingBuf);
    }
    currentBytes = initialSize;
  } catch (err) {
    await handle.close().catch(() => undefined);
    throw err;
  }

  let closed = false;
  let poisonedError: Error | null = null;
  let writeQueue: Promise<void> = Promise.resolve();

  return {
    get recoveredPolicyFloor(): MicrovmPersistedPolicyFloor | null {
      return recoveredPolicyFloor;
    },
    async appendCritical(entry: AuditEntryInput): Promise<void> {
      const task = writeQueue.then(async () => {
        if (closed) {
          throw new Error("MicroVM audit sink is closed");
        }
        if (poisonedError) {
          throw poisonedError;
        }
        const buf = Buffer.from(
          `${JSON.stringify({ timestamp: new Date().toISOString(), ...entry })}\n`,
          "utf8",
        );
        if (currentBytes + buf.length > maxBytes) {
          throw new Error(
            `MicroVM audit file storage ceiling exceeded (${currentBytes + buf.length} > ${maxBytes} bytes)`,
          );
        }
        const recordStartOffset = currentBytes;
        let offset = 0;
        try {
          while (offset < buf.length) {
            const { bytesWritten } = await handle.write(buf, offset, buf.length - offset);
            if (bytesWritten <= 0) {
              throw new Error(`Incomplete critical audit write (${offset}/${buf.length} bytes)`);
            }
            offset += bytesWritten;
          }
          await handle.datasync();
          currentBytes = recordStartOffset + buf.length;
        } catch (err) {
          if (offset > 0) {
            if (typeof handle.truncate === "function") {
              await handle.truncate(recordStartOffset).catch(() => undefined);
            }
            poisonedError = new Error(
              "MicroVM audit sink latched failed-closed after partial or unconfirmed critical write",
              { cause: err },
            );
          }
          throw err;
        }
      });
      writeQueue = task.catch(() => undefined);
      await task;
    },
    async close(): Promise<void> {
      closed = true;
      await writeQueue;
      await handle.close();
    },
  };
}

export async function readMicrovmRoleTokensFile(tokensFilePath: string): Promise<MicrovmRoleTokens> {
  if (!tokensFilePath || !tokensFilePath.startsWith("/")) {
    throw new Error("--tokens-file must be an absolute path to an owner-only 0600 JSON file");
  }
  const leafName = basename(tokensFilePath);
  if (!leafName || leafName === "." || leafName === "..") {
    throw new Error("--tokens-file must name a regular leaf file");
  }
  const verifiedParent = await assertSecurePolicyDirectory(dirname(tokensFilePath), true);
  const canonicalTokensPath = join(verifiedParent.canonicalDir, leafName);
  const currentUid = typeof process.getuid === "function" ? process.getuid() : -1;
  const raw = await readFileCustody(canonicalTokensPath, {
    encoding: "utf8",
    maxBytes: 16_384,
    verifyPathIdentity: true,
    ...(currentUid >= 0 ? { uid: currentUid } : {}),
    mode: { rejectGroupOrOther: true },
    onDescriptorVerified: async ({ stats }) => {
      if (stats.nlink !== 1) {
        throw new Error("--tokens-file must have link count 1");
      }
      const parentAfter = await lstat(verifiedParent.canonicalDir);
      if (
        parentAfter.isSymbolicLink() ||
        !parentAfter.isDirectory() ||
        parentAfter.dev !== verifiedParent.dev ||
        parentAfter.ino !== verifiedParent.ino
      ) {
        throw new Error("--tokens-file parent directory changed during read");
      }
    },
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // Never propagate V8 SyntaxError text, which quotes raw credential bytes from the file.
    throw new Error("--tokens-file does not contain valid JSON");
  }
  if (!isPlainObject(parsed)) {
    throw new Error("--tokens-file must contain a JSON object");
  }
  for (const key of Object.keys(parsed)) {
    if (key !== "harness" && key !== "owner" && key !== "connectorWriteOnly") {
      throw new Error("--tokens-file contains an unrecognized role key");
    }
  }
  if (typeof parsed.harness !== "string") {
    throw new Error("--tokens-file must define a string 'harness' token");
  }
  if (parsed.owner !== undefined && typeof parsed.owner !== "string") {
    throw new Error("--tokens-file 'owner' token must be a string when present");
  }
  if (parsed.connectorWriteOnly !== undefined && typeof parsed.connectorWriteOnly !== "string") {
    throw new Error("--tokens-file 'connectorWriteOnly' token must be a string when present");
  }
  return {
    harness: parsed.harness,
    ...(parsed.owner !== undefined ? { owner: parsed.owner } : {}),
    ...(parsed.connectorWriteOnly !== undefined
      ? { connectorWriteOnly: parsed.connectorWriteOnly }
      : {}),
  };
}
