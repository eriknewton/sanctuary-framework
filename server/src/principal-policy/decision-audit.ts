import type { HubApprovalPendingItem } from "../contracts/v1.1/hub-events.js";

/** Every approval category must choose whether the critical decision row precedes its effect.
 * Must match operation_category in contracts/v1.1/hub-events.ts; the mapped type rejects missing actions.
 */
export const DECISION_AUDIT_ORDER = {
  state_export: "before", state_import: "before", state_delete: "before",
  identity_rotate: "before", reputation_export: "before", reputation_import: "before",
  sanctuary_export_identity_bundle: "before", exit_bundle_export: "before",
  exit_bundle_import: "before", exit_bundle_rekey: "before", policy_change: "before",
  lockdown: "alongside", lockdown_lift: "before", unwrap: "before", other: "before",
  deny: "alongside",
} as const satisfies Record<HubApprovalPendingItem["operation_category"] | "deny", "before" | "alongside">;

/** Run a decision with its critical write. Protection starts first; grants require durable consent.
 * A pending or rejected protective write reports not_recorded without delaying the effect.
 */
export async function runAuditedDecision<T>(
  action: keyof typeof DECISION_AUDIT_ORDER,
  write: () => Promise<unknown>,
  effect: () => Promise<T>,
): Promise<{ value: T; recording: "recorded" | "not_recorded" }> {
  if (DECISION_AUDIT_ORDER[action] === "before") {
    // Granting authority requires a durable decision before any effect starts.
    await write();
    return { value: await effect(), recording: "recorded" };
  }
  // Protection cannot depend on audit availability, including a write that never settles.
  const effectResult = effect();
  let recording: "recorded" | "not_recorded" = "not_recorded";
  // Both branches consume the write's settlement; no trailing failure can replace the effect's result.
  void Promise.resolve().then(write).then(() => { recording = "recorded"; }, () => {});
  return { value: await effectResult, recording };
}
