import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { boot, page, SECOND } from "../../helpers/overview-standalone.js";
import { blockedFlow, producerPublicKey } from "../../helpers/blocked-flow.js";
import { resolveProducerPubKeyPath } from "../../../src/castle-wall/runtime/producer-signature.js";
import { fortressIdFromStoragePath } from "../../../src/dashboard/v1_1/wiring.js";
import { AuditLog } from "../../../src/operational/audit-log.js";

vi.mock("../../../src/castle-wall/runtime/producer-signature.js", async (original) => {
  const real = await original<typeof import("../../../src/castle-wall/runtime/producer-signature.js")>();
  return {
    ...real,
    loadFortressProducerKey: (path: string, options: Parameters<typeof real.loadFortressProducerKey>[1] = {}) =>
      real.loadFortressProducerKey(path, {
        ...options,
        macosProducerPubKeyPath: real.resolveProducerPubKeyPath(path),
      }),
  };
});

describe("Overview grouped blocked destinations, Inspect drawer, and seal Refresh action", () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllEnvs();
  });

  it("groups duplicate blocked destinations into one row with attempt count and opens the Inspect drawer", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime("2026-12-14T12:00:00Z");
    const h = await boot(async (storage, key, statePath) => {
      const fortress = dirname(statePath);
      const pinPath = resolveProducerPubKeyPath(fortress);
      await mkdir(dirname(pinPath), { recursive: true });
      await writeFile(pinPath, producerPublicKey);
      const audit = new AuditLog(storage, key);
      const flow = blockedFlow(audit, fortressIdFromStoragePath(fortress), false);
      for (let i = 0; i < 4; i++) {
        await flow.block("pypi.org", Date.now() - 4000, "151.101.0.223", 443);
      }
      await flow.block("mysentinelai.com", Date.now() - 2000, "104.21.10.5", 443);
      // Newer pypi.org block arrives after mysentinelai.com so pypi.org sorts above mysentinelai.com with its latest timestamp.
      await flow.block("pypi.org", Date.now() - 1000, "151.101.0.223", 443);
    });

    const p = await page(h.base);
    p.jump(SECOND);
    p.read("rerender()");
    const blockedPanel = () => p.main.innerHTML.match(/<section class="card blocked-hour">[\s\S]*?<\/section>/)?.[0] ?? "";

    // 6 total blocks grouped across 2 destinations instead of 6 duplicate rows.
    expect(blockedPanel()).toContain("6 blocks");
    expect(blockedPanel()).toContain("across 2 destinations");
    expect(blockedPanel()).toContain("&times;5");
    expect(blockedPanel()).toContain("mysentinelai.com:443");
    expect(blockedPanel().indexOf("pypi.org:443")).toBeLessThan(blockedPanel().indexOf("mysentinelai.com:443"));
    expect((blockedPanel().match(/data-action="toggle-block-inspect"/g) ?? []).length).toBe(2);

    // Open the Inspect drawer for mysentinelai.com:443 and verify kernel metadata + 0-bytes proof.
    p.read('state.posture.inspectedBlockDest = "mysentinelai.com:443"; renderMain();');
    expect(blockedPanel()).toContain("0 bytes");
    expect(blockedPanel()).toContain("No allow rule matched");
    expect(blockedPanel()).toContain("104.21.10.5");
    expect(blockedPanel()).toContain("Origin UID:");
    expect(blockedPanel()).toContain("501");
    expect(blockedPanel()).toContain("Process PID:");
    expect(blockedPanel()).toContain("123");
  });
});
