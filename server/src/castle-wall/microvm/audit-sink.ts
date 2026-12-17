/**
 * Durable `datasync`-backed JSONL critical audit sink for Path B `MicrovmHostGateServer`.
 *
 * Verifies `0700` owner-only parent directory and trusted ancestor chain up to `/`,
 * binds the opened `O_NOFOLLOW` descriptor to the canonical parent `(dev, ino)`
 * and single-link (`nlink === 1`) `0600` file, loops `handle.write` until all
 * UTF-8 record bytes are written (refusing short writes), and calls `datasync()`
 * before resolving `appendCritical`.
 */

import { constants as fsConstants } from "node:fs";
import { lstat, open, type FileHandle } from "node:fs/promises";
import { basename, dirname, isAbsolute, join } from "node:path";

import type { EgressAuditSink } from "../egress-proxy.js";
import type { AuditEntryInput } from "../../operational/audit-log.js";
import { assertSecurePolicyDirectory } from "./signed-policy.js";

export interface DurableMicrovmAuditSink extends EgressAuditSink {
  close(): Promise<void>;
}

export async function createDurableMicrovmJsonlAuditSink(
  auditFilePath: string,
): Promise<DurableMicrovmAuditSink> {
  if (!auditFilePath || !isAbsolute(auditFilePath)) {
    throw new Error("MicroVM audit file path must be an absolute path");
  }
  const leafName = basename(auditFilePath);
  if (!leafName || leafName === "." || leafName === "..") {
    throw new Error("MicroVM audit file path must name a leaf file");
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : -1;
  const verifiedParent = await assertSecurePolicyDirectory(dirname(auditFilePath), true);
  const canonicalAuditPath = join(verifiedParent.canonicalDir, leafName);

  const openFlags =
    fsConstants.O_CREAT |
    fsConstants.O_APPEND |
    fsConstants.O_WRONLY |
    (fsConstants.O_NOFOLLOW ?? 0) |
    (fsConstants.O_NONBLOCK ?? 0);
  const handle: FileHandle = await open(canonicalAuditPath, openFlags, 0o600);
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
  } catch (err) {
    await handle.close().catch(() => undefined);
    throw err;
  }

  let closed = false;
  let writeQueue: Promise<void> = Promise.resolve();

  return {
    async appendCritical(entry: AuditEntryInput): Promise<void> {
      const task = writeQueue.then(async () => {
        if (closed) {
          throw new Error("MicroVM audit sink is closed");
        }
        const buf = Buffer.from(
          `${JSON.stringify({ timestamp: new Date().toISOString(), ...entry })}\n`,
          "utf8",
        );
        let offset = 0;
        while (offset < buf.length) {
          const { bytesWritten } = await handle.write(buf, offset, buf.length - offset);
          if (bytesWritten <= 0) {
            throw new Error(`Incomplete critical audit write (${offset}/${buf.length} bytes)`);
          }
          offset += bytesWritten;
        }
        await handle.datasync();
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
