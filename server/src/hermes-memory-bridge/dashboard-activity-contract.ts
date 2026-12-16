/** Operator-only metadata route shared by both dashboard transports. */
export const POSTURE_HERMES_MEMORY_PATH = "/api/posture/hermes-memory";
/** Operator-only single-passage inspection route loaded strictly on operator click. */
export const POSTURE_HERMES_MEMORY_PASSAGE_PATH = "/api/posture/hermes-memory/passage";
/** Fifty newest events bound browser and response work, after full-chain settlement. */
export const HERMES_MEMORY_ROW_LIMIT = 50;
/** Closed metadata projection: passage words, digests and arbitrary audit details never leave the reader. */
export interface HermesMemoryActivityRow {
  timestamp: string;
  action: "saved" | "recalled" | "save_refused" | "save_deleted" | "save_unsettled";
  settlement: "confirmed" | "recorded" | "refused" | "deleted" | "unsettled";
  agent_id: string;
  agent_label: "Hermes";
  passage_ids: string[];
  entry_id: string | null;
  fortress_id: string;
}
/** An unavailable sibling makes the whole view unavailable, even when other vaults supplied rows. */
export interface HermesMemoryActivityResponse {
  status: "available" | "unavailable";
  reason?: string;
  chain_verdict: string | null;
  integrity_findings_count: number;
  truncated: boolean;
  total_events: number;
  vaults: Array<{ fortress_id: string; status: "available" | "unavailable"; reason?: string; chain_verdict: string | null }>;
  rows: HermesMemoryActivityRow[];
}
export interface HermesMemoryPassageInspectionResponse {
  status: "present" | "absent" | "indeterminate" | "unavailable";
  fortress_id: string;
  passage_id: string;
  reason?: string;
  text?: string;
  tags?: readonly string[];
  created_at?: string;
  byte_length?: number | null;
}
/** Persistent reader state contains only a negative custody latch and an in-flight promise. */
export interface HermesMemoryDashboardReader {
  read(opts?: { manualRetry?: boolean }): Promise<HermesMemoryActivityResponse>;
  inspectPassage?(opts: { fortressId: string; agentId: string; passageId: string }): Promise<HermesMemoryPassageInspectionResponse>;
}
/** Single-passage decryption route requires an explicit operator bearer token (never session/cookie). */
export function isHermesMemoryPassageReadRoute(method: string, path: string): boolean {
  return method === "GET" && path === POSTURE_HERMES_MEMORY_PASSAGE_PATH;
}
/** Only exact GET/HEAD reads are admitted by the operator credential gate. */
export function isHermesMemoryPostureReadRoute(method: string, path: string): boolean {
  if (isHermesMemoryPassageReadRoute(method, path)) return true;
  return (method === "GET" || method === "HEAD") && path === POSTURE_HERMES_MEMORY_PATH;
}
