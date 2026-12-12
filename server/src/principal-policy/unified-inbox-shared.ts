/** Shared inbox contracts; the projection module owns the canonical parser and types. */
export {
  DEFAULT_UNIFIED_INBOX_RETENTION_DAYS,
  parseBlockedEgressAdmissionRecord,
} from "./blocked-egress-projection.js";
export type {
  UnifiedInboxSourceClass,
  UnifiedInboxSeverity,
  UnifiedInboxEntryState,
  UnifiedInboxEntry,
} from "./blocked-egress-projection.js";
