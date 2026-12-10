import { afterEach, expect, it, vi } from "vitest";
import { createPosturePanelStore, NO_PANEL_INPUTS, POSTURE_PANEL_REUSE_MS } from "../../src/principal-policy/panel-producer.js";
afterEach(() => vi.restoreAllMocks());
it("an injected wall clock cannot become the panel's default elapsed clock", async () => {
  let elapsed = 0, wall = Date.parse("2026-12-09T00:00:00Z");
  vi.spyOn(performance, "now").mockImplementation(() => elapsed);
  const store = createPosturePanelStore({ now: () => wall });
  const producer = vi.fn(() => "observation");
  await store.read("digest", 0, producer, NO_PANEL_INPUTS);
  elapsed = POSTURE_PANEL_REUSE_MS; wall -= POSTURE_PANEL_REUSE_MS;
  expect(store.snapshot("digest").status.age_ms).toBe(POSTURE_PANEL_REUSE_MS);
  await store.read("digest", 0, producer, NO_PANEL_INPUTS);
  expect(producer).toHaveBeenCalledTimes(2);
});
