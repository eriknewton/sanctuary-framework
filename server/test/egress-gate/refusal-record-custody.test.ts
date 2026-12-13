import * as filesystem from "node:fs/promises";
import { mkdtemp, rm, writeFile, symlink, mkdir, link } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, expect, it, vi } from "vitest";
vi.mock("node:fs/promises", async original => ({ ...await original<typeof import("node:fs/promises")>() }));
import { createProductionReleaseBarrierOps, HARNESS_REFUSAL_MAX_BYTES } from "../../src/egress-gate/arming-wiring.js";
import { harnessLaunchSpec } from "../../src/egress-gate/harness-daemon.js";
import { releaseRefusalRecordPath, RELEASE_REFUSAL_RECORD_HEADER } from "../../src/egress-gate/release-barrier.js";

const ownerUid = process.getuid!();
const roots: string[] = [];
const valid = `${RELEASE_REFUSAL_RECORD_HEADER}\nreason=hold file absent\nexpected_generation=7\n`;
afterEach(async () => { vi.restoreAllMocks(); for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });
function reader(dir: string, uid = ownerUid) {
  return createProductionReleaseBarrierOps({ agentUid: uid, agentAccount: "sanctuary-hermes", harnessLaunch: harnessLaunchSpec({ programArguments: ["/fixture/hermes"], environment: { HOME: "/fixture/home", PYTHONPATH: "/fixture/home/lib" } }), fortressPath: dir, harnessLogDir: dir, gateUid: ownerUid, oracle: {} as never, rearm: "boot-rearm", internals: { registry: {} as never } });
}
async function fixture() { const dir = await mkdtemp(join(tmpdir(), "rr-")); roots.push(dir); return dir; }

it("a regular record of the expected owner is diagnostic evidence", async () => {
  const dir = await fixture(); await writeFile(releaseRefusalRecordPath(dir), valid); vi.spyOn(process, "geteuid").mockReturnValue(0);
  expect((await reader(dir).readWrapperRefusalRecord()).status).toBe("present");
});
it.each(["linked leaf", "directory", "unexpected owner", "oversized"] as const)("%s provides no refusal record", async shape => {
  const dir = await fixture(); const path = releaseRefusalRecordPath(dir);
  if (shape === "linked leaf") { const target = join(dir, "target"); await writeFile(target, valid); await symlink(target, path); }
  else if (shape === "directory") await mkdir(path);
  else await writeFile(path, shape === "oversized" ? valid + "\n".repeat(HARNESS_REFUSAL_MAX_BYTES) : valid);
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  expect((await reader(dir, shape === "unexpected owner" ? ownerUid + 1 : ownerUid).readWrapperRefusalRecord()).status).toBe("unreadable");
});
it("descriptor reads remain bounded when the regular file grows after its ownership check", async () => {
  const dir = await fixture(); const path = releaseRefusalRecordPath(dir); await writeFile(path, valid);
  const original = filesystem.open; let readBytes = 0;
  vi.spyOn(filesystem, "open").mockImplementation(async (...args: Parameters<typeof original>) => {
    const handle = await original(...args);
    if (String(args[0]) === path) {
      const stat = handle.stat.bind(handle); vi.spyOn(handle, "stat").mockImplementation(async () => { const info = await stat(); await writeFile(path, valid + "\n".repeat(HARNESS_REFUSAL_MAX_BYTES)); return info; });
      const read = handle.read.bind(handle); vi.spyOn(handle, "read").mockImplementation(async (...readArgs: Parameters<typeof read>) => { const result = await read(...readArgs); readBytes += result.bytesRead; return result; });
    }
    return handle;
  });
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  expect((await reader(dir).readWrapperRefusalRecord()).status).toBe("unreadable");
  expect(readBytes).toBeLessThanOrEqual(HARNESS_REFUSAL_MAX_BYTES + 1);
});
it("a linked parent or second name does not change the descriptor owner contract", async () => {
  const root = await fixture(); const dir = join(root, "logs"); await mkdir(dir); const path = releaseRefusalRecordPath(dir); await writeFile(path, valid);
  await link(path, join(dir, "second-name")); await symlink(dir, join(root, "logs-alias")); vi.spyOn(process, "geteuid").mockReturnValue(0);
  expect((await reader(join(root, "logs-alias"), ownerUid + 1).readWrapperRefusalRecord()).status).toBe("unreadable");
  expect((await reader(join(root, "logs-alias")).readWrapperRefusalRecord()).status).toBe("present");
});
