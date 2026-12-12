// fail-before-exempt: simplification: Wave 1A feature museum excision
import { expect, it } from "vitest";
import { ConstructionWork } from "../../src/dashboard/construction-work.js";
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((done) => { resolve = done; });
  return { promise, resolve };
}
it("construction ownership retains undefined rejection and has an idempotent drain", async () => {
    const owner = new ConstructionWork();
    const gate = deferred();
    owner.track(Promise.reject(undefined));
    owner.track(gate.promise);
    const first = owner.drain();
    expect(owner.drain()).toBe(first);
    gate.resolve();
    await expect(first).resolves.toBeUndefined();
    expect(() => owner.track(Promise.resolve())).toThrow("registration is sealed");
  });
