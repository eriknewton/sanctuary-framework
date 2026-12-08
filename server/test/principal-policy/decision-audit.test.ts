import { expect, it, vi } from "vitest";
import { DecisionAudit, MAX_UNSETTLED_DECISIONS, GRANT_RECORD_DEADLINE_MS, runAuditedDecision } from "../../src/principal-policy/decision-audit.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { generateRandomKey } from "../../src/core/random.js";

it.each(["unknown_grant", "constructor"])("%s requires a row before an effect", async action => {
  const effect = vi.fn(async () => undefined);
  await expect(runAuditedDecision(action as Parameters<typeof runAuditedDecision>[0], async () => { throw new Error("storage unavailable"); }, effect)).rejects.toThrow("nothing was changed");
  expect(effect).not.toHaveBeenCalled();
});

it("never-answering storage admits at most 64 protective writes across repeated waves", async () => {
  const storage = new MemoryStorage();
  vi.spyOn(storage, "write").mockImplementation(() => new Promise(() => {}));
  const audit = new AuditLog(storage, generateRandomKey());
  const append = vi.spyOn(audit, "appendCritical");
  const decisions = new DecisionAudit();
  const effect = vi.fn(async () => undefined);
  const stderr = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
  vi.useFakeTimers();
  try {
    for (let wave = 0; wave < 2; wave++) {
      const answers = Array.from({ length: MAX_UNSETTLED_DECISIONS }, (_, i) => decisions.run("lockdown", () => audit.appendCritical({ layer: "l2", operation: "gate_approve:lockdown", identity_id: "system", result: "success" }), effect, { id: `${wave}:${i}` }));
      await vi.advanceTimersByTimeAsync(GRANT_RECORD_DEADLINE_MS);
      expect((await Promise.all(answers)).map(answer => answer.recording)).toEqual(Array(MAX_UNSETTLED_DECISIONS).fill(wave ? "failed" : "pending"));
      expect(append).toHaveBeenCalledTimes(MAX_UNSETTLED_DECISIONS);
      expect(effect).toHaveBeenCalledTimes(MAX_UNSETTLED_DECISIONS * (wave + 1));
    }
  } finally { vi.useRealTimers(); stderr.mockRestore(); }
});


it("a delayed deadline callback cannot admit a row that completed after ten seconds", async () => {
  const clock = vi.spyOn(performance, "now").mockReturnValue(0);
  const decisions = new DecisionAudit();
  let release!: () => void;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  const effect = vi.fn(async () => undefined);
  const answer = decisions.run("unwrap", () => barrier, effect, { id: "delayed-timer" });
  try {
    clock.mockReturnValue(GRANT_RECORD_DEADLINE_MS + 1); // One millisecond past the row deadline, without running its timer.
    release();
    await expect(answer).rejects.toThrow("could not be recorded and nothing was changed");
    expect(effect).not.toHaveBeenCalled();
  } finally { release(); clock.mockRestore(); }
});

it("grant timeouts retain bounded admission across waves until their rows settle", async () => {
  const decisions = new DecisionAudit();
  let release!: () => void;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  const write = vi.fn(() => barrier);
  const effect = vi.fn(async () => undefined);
  const notApplied = vi.fn(async () => undefined);
  vi.useFakeTimers();
  try {
    for (let wave = 0; wave < 2; wave++) {
      const answers = Array.from({ length: MAX_UNSETTLED_DECISIONS }, (_, i) =>
        decisions.run("unwrap", write, effect, { id: `${wave}:${i}`, notApplied }).catch((error: Error) => error.message));
      await vi.advanceTimersByTimeAsync(GRANT_RECORD_DEADLINE_MS);
      expect(await Promise.all(answers)).toEqual(Array(MAX_UNSETTLED_DECISIONS).fill("The approval could not be recorded and nothing was changed."));
      expect(write).toHaveBeenCalledTimes(MAX_UNSETTLED_DECISIONS);
      expect(effect).not.toHaveBeenCalled();
    }
    await expect(decisions.run("unwrap", write, effect, { id: "0:0" })).rejects.toThrow("An earlier approval is still waiting");
    release();
    await vi.advanceTimersByTimeAsync(0);
    expect(notApplied).toHaveBeenCalledTimes(MAX_UNSETTLED_DECISIONS);
    await decisions.run("unwrap", async () => undefined, effect, { id: "after-settlement" });
    expect(effect).toHaveBeenCalledTimes(1);
  } finally { release(); vi.useRealTimers(); }
});
