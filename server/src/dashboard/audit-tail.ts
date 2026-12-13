import { AuditIntegrityError, type AuditLog } from "../operational/audit-log.js";
import type { AuditTailSnapshot } from "./live-event-relay.js";

/** Read a bounded eager page with durable chain sequences, including cross-process appends. */
export async function readDashboardAuditTail(auditLog: AuditLog | null | undefined, limit: number): Promise<AuditTailSnapshot | "locked"> {
  if (!auditLog) return "locked";
  try {
    // The keyed eager read shares the audit verifier's bounded cache and disk-drift sentinel.
    // Sequence belongs to the verified envelope, never to an event's caller-supplied details.
    const page = await auditLog.runEagerReads(() => auditLog.query({ limit, with_sequences: true, include_outcome_markers: true }));
    return {
      entries: page.entries.flatMap((entry, index) => {
        const key = page.sequences?.[index];
        return key && "sequence" in key ? [{ ...entry, sequence: key.sequence }] : [];
      }),
      integrityFindings: page.integrity_findings,
    };
  } catch (error) {
    if (error instanceof AuditIntegrityError) return { entries: [], integrityFindings: [...error.findings] };
    // An unavailable/locked reader reveals no paths or state content to the transport.
    return "locked";
  }
}
