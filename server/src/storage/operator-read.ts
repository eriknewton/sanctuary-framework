import { readFile } from "node:fs/promises";
import { readFileCustody } from "./custody-fs.js";
import { filesystemOperator, isPrivilegedFilesystemParent, type OperatorIdentity } from "./operator-fs-parent.js";

/** Sixteen MiB bounds operator-authored configuration and record reads. */
export const OPERATOR_RECORD_MAX_BYTES = 16 * 1024 * 1024;

/** Read operator records through one bounded descriptor when called by a privileged parent. */
export function readOperatorFile(path: string, encoding?: undefined, operator?: OperatorIdentity): Promise<Buffer>;
export function readOperatorFile(path: string, encoding: BufferEncoding, operator?: OperatorIdentity): Promise<string>;
export async function readOperatorFile(path: string, encoding?: BufferEncoding, operator?: OperatorIdentity): Promise<Buffer | string> {
  if (!isPrivilegedFilesystemParent()) return encoding === undefined ? readFile(path) : readFile(path, encoding);
  const owner = operator ?? filesystemOperator(path);
  // The descriptor must name the declared operator's regular file before bounded bytes are consumed.
  if (encoding === undefined) return readFileCustody(path, { uid: owner.uid, maxBytes: OPERATOR_RECORD_MAX_BYTES });
  return readFileCustody(path, { encoding, uid: owner.uid, maxBytes: OPERATOR_RECORD_MAX_BYTES });
}
