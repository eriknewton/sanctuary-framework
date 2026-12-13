import type { PostureAgentRow } from "../../../../src/principal-policy/posture.js";

/**
 * The fields agentVerdict (principal-policy/posture.ts) serves on a confirmed agent row, for a proof captured at `at`
 * that the server lets stand until `at + lastsMs`. A response that carries one also needs `server_now`, as buildHome
 * (principal-policy/posture-routes.ts) always sends it: without the server's clock the page refuses green.
 */
export function confirmedProof(at: number, lastsMs: number) {
  return {
    status: "active", enforcement_active: "active", enforcement_reason: "confirmed",
    last_enforcement_evidence_at: new Date(at).toISOString(),
    // One millisecond under the exclusive deadline, as agentVerdict serves it.
    freshness_window_ms: lastsMs - 1, valid_until: new Date(at + lastsMs).toISOString(),
  } satisfies Partial<PostureAgentRow>;
}
