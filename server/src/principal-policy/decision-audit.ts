import type { HubApprovalPendingItem } from "../contracts/v1.1/hub-events.js";
import { HubConflictError } from "../hub/errors.js";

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

/** Protective acknowledgement wait: must match DASHBOARD_READ_DEADLINE_MS in dashboard/v1_1/client.ts, one fifth of five seconds. */
export const PROTECTIVE_RECORD_WAIT_MS = 5 * 1000 / 5;
/** Grant recording deadline: must match DASHBOARD_READ_DEADLINE_MS in dashboard/v1_1/client.ts, twice five seconds. */
export const GRANT_RECORD_DEADLINE_MS = 5 * 1000 * 2;
/** Per kind, so waiting grants can never use up the places of refusals and lockdowns: at most twice this many writes in all.
 * 64 is the next power of two above three displays of twenty decisions (60); settlement releases admission, never timeout. */
export const MAX_UNSETTLED_DECISIONS = 64;
type Recording = NonNullable<HubApprovalPendingItem["decision_recording"]>;
type Action = keyof typeof DECISION_AUDIT_ORDER;

/** Only explicitly owned protective entries may bypass durable consent, including for runtime-supplied names. */
export function isProtectiveDecision(action: string): boolean {
  // Prototype properties and missing future actions must require the row before the effect.
  return Object.hasOwn(DECISION_AUDIT_ORDER, action) && DECISION_AUDIT_ORDER[action as Action] === "alongside";
}

/** Fixed operator messages; must match the DecisionNotAppliedError projection in hub/api-router.ts. */
export const DECISION_NOT_APPLIED_MESSAGES = {
  recording: "The approval could not be recorded and nothing was changed.",
  abandoned: "This approval was abandoned and nothing was changed.",
  unsettled: "An earlier approval is still waiting for its audit row. You can refuse this card.",
} as const;

/** A grant never reached its effect; callers keep its card open and may allow a refusal. */
export class DecisionNotAppliedError extends HubConflictError {
  constructor(readonly reason: keyof typeof DECISION_NOT_APPLIED_MESSAGES = "recording") { super(DECISION_NOT_APPLIED_MESSAGES[reason]); }
}

interface GrantAttempt {
  abandoned: boolean;
  waiting: boolean;
  cancel(): void;
}
interface DecisionOptions {
  id: string;
  recording?(value: Recording): void;
  current?(): boolean;
  notApplied?(): Promise<unknown>;
}

/** One service bounds protective writes and grants, shared by hub cards and dashboard-owned holds. */
export class DecisionAudit {
  private protective = 0;
  // At most MAX_UNSETTLED_DECISIONS entries; a row's settlement evicts its entry even after timeout or refusal.
  private readonly grants = new Map<string, GrantAttempt>();

  /** Refuse duplicate grants until the earlier storage operation actually settles, even after its deadline. */
  assertGrantAvailable(id: string): void {
    if (this.grants.has(id)) throw new DecisionNotAppliedError("unsettled");
  }

  /** Cancel only a grant still waiting for its row; an effect already started keeps its normal completion semantics. */
  refuse(id: string): boolean {
    const attempt = this.grants.get(id);
    if (!attempt?.waiting) return false;
    attempt.cancel();
    return true;
  }

  /** Run protection first or bounded durable consent first, with late completion unable to restart abandoned work.
   *
   * Path                                      | Effect                    | Row/card
   * Own alongside entry, admitted             | starts before write       | settled value or pending after one second
   * Own alongside entry, pool full            | starts before admission   | failed, no write queued
   * Missing/prototype/non-alongside entry     | grant rules below         | never defaults to protection
   * Duplicate unsettled grant / full pool     | never starts              | no new write; card remains open
   * Grant row fails or ten-second deadline    | never starts              | card open; late row gets not-applied activity
   * Refusal while grant waits                 | grant never starts        | refusal starts immediately
   * Recorded grant, newer lockdown anywhere   | never starts              | not-applied activity; card open
   * Recorded grant, its hold has expired      | never starts              | not-applied activity; the hold is refused as timed out
   * Recorded grant, current intent/counter    | starts after final check  | handler completion closes card
   * Lift or task review prepared, newer lockdown | controller never starts | final check emits not-applied activity
   * Task transition already started          | completes                 | its own lifecycle row precedes the task write
   * Protective handler throws                | no retry inside this call | open card; its late row no longer updates that card
   * Started handler throws                   | no retry inside this call | open card, except started export closes failed
   * Late settlement of abandoned grant       | never starts              | activity only, admission released on settlement
   */
  async run<T>(action: string, write: () => Promise<unknown>, effect: (check: () => void) => Promise<T>, options: DecisionOptions): Promise<{ value: T; recording: Recording }> {
    if (isProtectiveDecision(action)) {
      // Protection starts before admission and storage so even a saturated or stuck writer cannot stop it.
      const effectResult = effect(() => {});
      let recording: Recording = "pending";
      // A failed effect leaves its card open for another decision; from then on this row says nothing about that card.
      let ownsCard = true;
      const update = (value: Recording) => { recording = value; if (ownsCard) options.recording?.(value); };
      const fail = () => {
        update("failed");
        // No request data or exception text belongs in the protective-write diagnostic.
        process.stderr.write("[Sanctuary] Protective decision audit write failed.\n");
      };
      let row: Promise<void> = Promise.resolve();
      if (this.protective >= MAX_UNSETTLED_DECISIONS) fail();
      else {
        this.protective++;
        update("pending");
        row = Promise.resolve().then(write).then(() => update("recorded"), fail)
          .finally(() => { this.protective--; });
      }
      const value = await effectResult.catch((error: unknown) => { ownsCard = false; throw error; });
      let timer: ReturnType<typeof setTimeout> | undefined;
      // A caller waits only after protection settles; later recording changes use the ordinary card notification path.
      await Promise.race([row, new Promise<void>(resolve => { timer = setTimeout(resolve, PROTECTIVE_RECORD_WAIT_MS); })])
        .finally(() => { clearTimeout(timer); });
      return { value, recording };
    }
    this.assertGrantAvailable(options.id);
    // A timeout never frees storage admission; repeated waves cannot accumulate an unbounded detached queue.
    if (this.grants.size >= MAX_UNSETTLED_DECISIONS) throw new DecisionNotAppliedError();
    let cancel!: () => void;
    const cancelled = new Promise<"abandoned">(resolve => { cancel = () => resolve("abandoned"); });
    const attempt: GrantAttempt = { abandoned: false, waiting: true, cancel: () => {
      // Cancelling ends the wait once: a second cancel would report a grant that no longer holds the card and free the refusal's own claim.
      attempt.abandoned = true; attempt.waiting = false; cancel();
    } };
    this.grants.set(options.id, attempt);
    let landed = false;
    let reported = false;
    const report = () => {
      if (!landed || !attempt.abandoned || reported) return;
      reported = true;
      // One observational activity row per abandoned landed grant; failure cannot restart or change the effect.
      void Promise.resolve().then(() => options.notApplied?.()).catch(() => {});
    };
    const row = Promise.resolve().then(write).then(() => {
      landed = true;
      report();
      return "recorded" as const;
    }, () => "failed" as const).finally(() => { this.grants.delete(options.id); });
    const deadlineAt = performance.now() + GRANT_RECORD_DEADLINE_MS;
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; attempt.cancel(); }, GRANT_RECORD_DEADLINE_MS);
    try {
      const state = await Promise.race([row, cancelled]);
      // A delayed timer callback cannot extend consent if storage settles first in the microtask queue.
      timedOut ||= performance.now() >= deadlineAt;
      // Continuing-path table: recorded + live intent + unchanged protective counter => effect;
      // failed row, deadline, refusal, or newer protection => no effect; late recorded row => activity only.
      if (state !== "recorded" || timedOut || attempt.abandoned || options.current?.() === false) {
        attempt.abandoned = true;
        report();
        throw new DecisionNotAppliedError(!timedOut && (state === "recorded" || state === "abandoned")
          ? "abandoned" : "recording");
      }
      // The deadline owns only row recording; a started handler keeps its existing completion behavior.
      clearTimeout(timer);
      attempt.waiting = false;
      options.recording?.("recorded");
      // No asynchronous boundary may separate the final intent/counter check above from starting the effect.
      const check = () => {
        // Recheck after any handler-local preparation awaits, immediately before its controller starts.
        if (attempt.abandoned || options.current?.() === false) {
          attempt.abandoned = true;
          report();
          throw new DecisionNotAppliedError("abandoned");
        }
      };
      return { value: await effect(check), recording: "recorded" };
    } finally { clearTimeout(timer); attempt.waiting = false; }
  }
}

/** Run an isolated decision; service consumers use their shared DecisionAudit to bound unsettled work. */
export function runAuditedDecision<T>(action: Action, write: () => Promise<unknown>, effect: () => Promise<T>) {
  return new DecisionAudit().run(action, write, effect, { id: "isolated" });
}
