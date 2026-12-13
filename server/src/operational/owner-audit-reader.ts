import { AuditLog } from "./audit-log.js";
import type { ReadOnlyStorageGuard } from "../storage/read-only-guard.js";

/** Build the declared read-only audit reader every report, show and delete pre-check uses. */
export function createOwnerAuditReader(storage: ReadOnlyStorageGuard, masterKey: Uint8Array): AuditLog {
  // readOnly suppresses the load path's recovery batch and refuses the write lock; lenient keeps findings reportable.
  return new AuditLog(storage, masterKey, { readOnly: true, integrityMode: "lenient" });
}
