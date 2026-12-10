/**
 * state_ARCHIVE: stream-parse the verified tarball into a map of regular-file
 * paths to sha256 and size. Nothing is written to disk and nothing from the
 * tarball is executed or required, so a hostile archive can only fail to
 * parse; there is no extraction for a path trick to escape from.
 *
 * `tar` (node-tar, npm's own parser) is imported here with `await import()`
 * only, inside the step.
 */

import { createHash, type Hash } from "node:crypto";
import { createGunzip } from "node:zlib";
import {
  ARCHIVE_PREFIX,
  MAX_ARCHIVE_ENTRIES,
  MAX_ARCHIVE_EXPANDED_BYTES,
  MAX_ARCHIVE_FILE_BYTES,
  MAX_ARCHIVE_PATH_LENGTH,
} from "./constants.js";
import type { Deadline } from "./deadline.js";
import { passed, type ArchiveEvidence, type ArchiveFile } from "./evidence.js";
import { nfc, simpleFold } from "./names.js";
import { refuse, withPath, type RefusalReason, type StepOutcome } from "./reasons.js";

/** The entry types the map accepts; npm packs only regular files. `OldFile` is the pre-POSIX regular-file type. */
const REGULAR_FILE_TYPES = new Set(["File", "OldFile"]);
const DIRECTORY_TYPE = "Directory";

/**
 * The map key for one archive path: exactly one leading `package/` removed,
 * NFC-normalized. Absolute paths, empty, `.` and `..` segments are refused, so
 * every key names one unambiguous location under the package root.
 */
export function archiveKey(rawPath: string, isDirectory: boolean): { ok: true; key: string } | { ok: false; reason: RefusalReason } {
  if (rawPath.length > MAX_ARCHIVE_PATH_LENGTH) return { ok: false, reason: "archive-oversize:path-length" };
  // Portable names must retain one interpretation on every supported host.
  if (rawPath.includes("\\") || /(?:^|\/)[a-z]:/i.test(rawPath)) return { ok: false, reason: "archive-invalid:non-portable-path" };
  // An absolute name cannot identify a file relative to the verified package root.
  if (rawPath.startsWith("/")) return { ok: false, reason: "archive-invalid:absolute-path" };
  // Every accepted path must belong to the package whose installed files are being compared.
  if (!rawPath.startsWith(ARCHIVE_PREFIX)) return { ok: false, reason: "archive-invalid:outside-package" };
  let rest = rawPath.slice(ARCHIVE_PREFIX.length);
  if (isDirectory && rest.endsWith("/")) rest = rest.slice(0, -1);
  if (isDirectory && rest === "") return { ok: true, key: "" };
  for (const segment of rest.split("/")) {
    // Parent segments must not redirect a package entry outside its declared location.
    if (segment === "..") return { ok: false, reason: "archive-invalid:dot-dot-segment" };
    if (segment === "" || segment === ".") return { ok: false, reason: "archive-invalid:empty-segment" };
  }
  return { ok: true, key: nfc(rest) };
}

function parentsOf(key: string): string[] {
  const parts = key.split("/");
  return parts.slice(1).map((_, index) => parts.slice(0, index + 1).join("/"));
}

/** Records entries and enforces duplicate, conflict and case-fold rules over files and every directory. */
class ArchiveMap {
  readonly files = new Map<string, ArchiveFile>();
  readonly directories = new Set<string>();
  readonly #explicitDirectories = new Set<string>();

  addDirectory(key: string, explicit: boolean): RefusalReason | null {
    if (key === "") return null;
    if (this.files.has(key)) return "archive-invalid:file-directory-conflict";
    if (explicit) {
      if (this.#explicitDirectories.has(key)) return "archive-invalid:duplicate";
      this.#explicitDirectories.add(key);
    }
    this.directories.add(key);
    for (const parent of parentsOf(key)) {
      if (this.files.has(parent)) return "archive-invalid:file-directory-conflict";
      this.directories.add(parent);
    }
    return null;
  }

  checkFile(key: string): RefusalReason | null {
    if (this.files.has(key)) return "archive-invalid:duplicate";
    if (this.directories.has(key)) return "archive-invalid:file-directory-conflict";
    for (const parent of parentsOf(key)) {
      if (this.files.has(parent)) return "archive-invalid:file-directory-conflict";
    }
    return null;
  }

  addFile(key: string, file: ArchiveFile): void {
    this.files.set(key, file);
    for (const parent of parentsOf(key)) this.directories.add(parent);
  }

  /** Two distinct keys, files or directories, that fold to one name would land on one path on a case-insensitive volume. */
  caseFoldCollision(): boolean {
    const seen = new Set<string>();
    for (const key of [...this.files.keys(), ...this.directories]) {
      const folded = simpleFold(key);
      if (seen.has(folded)) return true;
      seen.add(folded);
    }
    return false;
  }
}

interface TarEntry {
  type: string;
  path: string;
  size: number;
}

export async function state_ARCHIVE(tarball: Buffer, deadline: Deadline): Promise<StepOutcome<ArchiveEvidence>> {
  const { Parser } = await import("tar");
  const map = new ArchiveMap();
  return new Promise<StepOutcome<ArchiveEvidence>>(resolve => {
    let settled = false;
    let entries = 0;
    let expanded = 0;
    const gunzip = createGunzip();
    const finish = (outcome: StepOutcome<ArchiveEvidence>): void => {
      if (settled) return;
      settled = true;
      deadline.signal.removeEventListener("abort", onAbort);
      gunzip.destroy();
      resolve(outcome);
    };
    const fail = (reason: RefusalReason): void => finish(refuse(reason));
    const onAbort = (): void => fail("deadline-exceeded");

    const parser = new Parser({
      // Raw separators must reach archiveKey unchanged on every host before any path is accepted.
      platform: "posix",
      // Any warning must refuse the archive because skipping an entry would change the verified file set.
      onwarn: (code: string) => fail(`archive-invalid:${/^[A-Z_]{1,64}$/.test(code) ? code : "TAR_WARNING"}`),
    });
    let current: { key: string; hash: Hash; size: number; declaredSize: number; isDirectory: boolean } | undefined;
    let archiveEnded = false;
    const readEntry = (entry: TarEntry): void => {
      // Every new entry must follow completion of the previous entry.
      if (current || archiveEnded) return fail("archive-invalid:tar");
      if (deadline.expired()) return fail("deadline-exceeded");
      entries += 1;
      // The entry cap bounds bookkeeping for untrusted archive contents.
      if (entries > MAX_ARCHIVE_ENTRIES) return fail("archive-oversize:entry-count");
      const isDirectory = entry.type === DIRECTORY_TYPE;
      // Only directories and regular files can describe the installed package without following links.
      if (!isDirectory && !REGULAR_FILE_TYPES.has(entry.type)) return fail(withPath("archive-entry-type", entry.path));
      const keyed = archiveKey(entry.path, isDirectory);
      if (!keyed.ok) return fail(keyed.reason);
      if (isDirectory) {
        const problem = map.addDirectory(keyed.key, true);
        if (problem !== null) return fail(problem);
      }
      // Refuse an oversized file before reading its body to bound per-file verification work.
      if (entry.size > MAX_ARCHIVE_FILE_BYTES) return fail("archive-oversize:file-size");
      const problem = isDirectory ? null : map.checkFile(keyed.key);
      if (problem !== null) return fail(problem);
      current = { key: keyed.key, hash: createHash("sha256"), size: 0, declaredSize: entry.size, isDirectory };
    };
    const readEvents = (chunk?: Buffer): void => {
      try {
        // All parser operations share one refusal boundary, including input and completion.
        if (chunk) parser.push(chunk);
        else parser.end();
        while (!settled) {
          const event = parser.next();
          if (settled || event === undefined) return;
          if (event.type === "entry") {
            readEntry(event.entry);
          } else if (event.type === "body") {
            // Body bytes require an open entry and cannot exceed either size bound.
            if (!current || archiveEnded) return fail("archive-invalid:tar");
            current.size += event.data.length;
            if (current.size > MAX_ARCHIVE_FILE_BYTES) return fail("archive-oversize:file-size");
            if (current.size > current.declaredSize) return fail("archive-invalid:tar");
            current.hash.update(event.data);
          } else if (event.type === "entryEnd") {
            // A digest is evidence only after exactly the declared body has completed.
            if (!current || current.size !== current.declaredSize) return fail("archive-invalid:tar");
            if (!current.isDirectory) map.addFile(current.key, { sha256: current.hash.digest("hex"), size: current.size });
            current = undefined;
          } else if (event.type === "end") {
            // Completion cannot discard an entry whose digest has not been committed.
            if (current) return fail("archive-invalid:tar");
            archiveEnded = true;
          } else {
            // Unmodelled events cannot certify the complete installed file set.
            return fail("archive-invalid:tar");
          }
        }
      } catch {
        fail("archive-invalid:tar");
      }
    };

    gunzip.on("data", (chunk: Buffer) => {
      if (settled) return;
      expanded += chunk.length;
      // Counted on the gunzipped stream itself, so a small archive that inflates hugely stops at the cap.
      if (expanded > MAX_ARCHIVE_EXPANDED_BYTES) return fail("archive-oversize:expanded-bytes");
      const chunkStart = expanded - chunk.length;
      if (!archiveEnded) readEvents(chunk);
      // Only zero padding may follow the parser's end marker, including in later input chunks.
      if (!settled && archiveEnded && chunk.subarray(Math.max(0, parser.offset - chunkStart)).some(byte => byte !== 0)) {
        fail("archive-invalid:tar");
      }
    });
    gunzip.on("end", () => {
      if (settled) return;
      readEvents();
      if (settled) return;
      // Tar end markers cannot certify the enclosing gzip stream before its integrity checks finish.
      if (!archiveEnded) return fail("archive-invalid:tar");
      if (map.caseFoldCollision()) return fail("archive-invalid:case-fold-collision");
      finish(passed({ state: "state_ARCHIVE", files: map.files, directories: map.directories }));
    });
    gunzip.on("error", () => fail("archive-invalid:gzip"));

    deadline.signal.addEventListener("abort", onAbort, { once: true });
    if (deadline.expired()) return fail("deadline-exceeded");
    gunzip.end(tarball);
  });
}
