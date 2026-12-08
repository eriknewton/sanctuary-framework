/** Production boot, actual served page, and a page-only fake clock. */
import { expect, it, vi } from "vitest";
import { boot, page, ROUND, SECOND, setDetected } from "../helpers/overview-standalone.js";
import * as C from "../../src/castle-wall/constants.js";
import { STANDALONE_OPTIONAL_PANEL_PATHS } from "../../src/dashboard/standalone-mode-signal.js";
import { ed25519 } from "@noble/curves/ed25519";
import type { AuditLog } from "../../src/operational/audit-log.js";
import { producerSigningBytes } from "../../src/castle-wall/runtime/producer-signature.js";
it("serves no 5xx on full load and two steady rounds, renders mode absence, and refuses anonymous reads", async () => {
  const h = await boot(); const p = await page(h.base);
  await p.advance(ROUND); await p.advance(ROUND);
  expect(p.statuses.filter(row => row.status >= 500)).toEqual([]);
  for (const path of STANDALONE_OPTIONAL_PANEL_PATHS) {
    expect(p.statuses).toContainEqual({ path, status: 200 });
    expect(p.read(`sourceNotServed(${JSON.stringify(path)})`), path).toBe(true);
  }
  expect(p.main.innerHTML).toContain("Feed not part of this mode");
  expect(p.main.innerHTML).not.toContain("No open Sentinel findings");
  for (const path of new Set(p.calls)) {
    if (path === "/api/health") continue;
    const response = await fetch(h.base + path);
    expect(response.status, path).toBe(401);
  }
});

it("shows another AuditLog writer's block within thirty seconds without reload", async () => {
  const h = await boot(); const p = await page(h.base);
  expect(p.main.innerHTML).not.toContain("blocked.example");
  const captured = Date.now();
  const canonical = JSON.stringify({ timestamp: new Date(captured).toISOString(), layer: "l1", operation: "egress_blocked",
    identity_id: "fixture-agent", result: "blocked", details: { dest_host: "blocked.example", dest_port: 443 } });
  const signature = ed25519.sign(producerSigningBytes(canonical, captured, 1), ed25519.utils.randomPrivateKey());
  await h.audit.appendCritical({ layer: "l1", operation: "egress_blocked", identity_id: "fixture-agent", result: "failure",
    details: { seq: 1,
      [C.CASTLE_WALL_PRODUCER_SIG_DETAIL_KEY]: Buffer.from(signature).toString("base64url"),
      [C.CASTLE_WALL_PRODUCER_KID_DETAIL_KEY]: C.CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1,
      [C.CASTLE_WALL_PRODUCER_SIGNED_CANONICAL_DETAIL_KEY]: canonical,
      [C.CASTLE_WALL_PRODUCER_CAPTURED_AT_MS_DETAIL_KEY]: captured,
      [C.CASTLE_WALL_EVIDENCE_BASIS_DETAIL_KEY]: C.CASTLE_WALL_EVIDENCE_BASIS_PRODUCER_SIGNED,
      [C.CASTLE_WALL_PRODUCER_SUBJECT_BINDING_DETAIL_KEY]: C.CASTLE_WALL_PRODUCER_SUBJECT_BINDING_SIGNED_IDENTITY_ID,
      [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: C.CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
      destination: { host: "blocked.example", port: 443 } } });
  // The server's eager byte sentinel has a real two-second cadence, independent of page time.
  await new Promise(resolve => setTimeout(resolve, 2 * SECOND));
  await p.advance(ROUND);
  expect(p.main.innerHTML).toContain("blocked.example");
  expect(p.calls.filter(path => path === "/api/posture/home")).toHaveLength(2);
});

it("twenty idle steady rounds append no audit rows and a changed detected set appends once", async () => {
  const h = await boot(); const p = await page(h.base);
  const before = (await h.audit.query({ include_outcome_markers: true })).total;
  for (let round = 0; round < 20; round++) await p.advance(ROUND);
  expect((await h.audit.query({ include_outcome_markers: true })).total).toBe(before);
  const reader = (h.dashboard as unknown as { auditLog: AuditLog }).auditLog;
  const query = reader.query.bind(reader);
  vi.spyOn(reader, "query").mockImplementation(async options => {
    const result = await query(options);
    // Model an old scan row falling outside the bounded reader window, while retaining real verification.
    return options.operation_type === "posture_unwrapped_scan" ? { ...result, entries: [], total: 0 } : result;
  });
  await new Promise(resolve => setTimeout(resolve, 2 * SECOND));
  await p.advance(ROUND);
  expect((await h.audit.query({ operation_type: "posture_unwrapped_scan" })).total).toBe(1);
  setDetected(true);
  // Expire server panel reuse; the browser clock cannot change the production server's clock.
  await new Promise(resolve => setTimeout(resolve, 2 * SECOND));
  await p.advance(ROUND);
  expect((await h.audit.query({ operation_type: "posture_unwrapped_scan" })).total).toBe(2);
  await new Promise(resolve => setTimeout(resolve, 2 * SECOND));
  await p.advance(ROUND);
  expect((await h.audit.query({ operation_type: "posture_unwrapped_scan" })).total).toBe(2);
});

it("never stacks a slow home transport and performs no hidden steady reads", async () => {
  const h = await boot(); const p = await page(h.base);
  let release!: () => void; p.hold(new Promise(resolve => { release = resolve; }));
  try {
    await p.advance(ROUND, false); await p.advance(ROUND * 2, false);
    expect(p.calls.filter(path => path === "/api/posture/home")).toHaveLength(2);
    await p.read('retryPanel("/api/posture/home")');
    expect(p.calls.filter(path => path === "/api/posture/home")).toHaveLength(2);
    expect(p.peak.get("/api/posture/home")).toBe(1);
    p.visibility(true); const count = p.calls.length;
    await p.advance(ROUND * 2, false); expect(p.calls).toHaveLength(count);
  } finally { release(); p.hold(); await p.settle(); }
  expect(p.read('sourceRead("/api/posture/home").transportPending')).toBe(false);
  expect(p.read("liveUpdatesStopped")).toBe(false);
  expect(p.read("!!connectedStream")).toBe(true);
  p.visibility(false); const before = p.calls.filter(path => path === "/api/posture/home").length;
  await p.advance(0);
  expect({ count: p.calls.filter(path => path === "/api/posture/home").length, read: p.read('sourceRead("/api/posture/home")'), stopped: p.read("liveUpdatesStopped"), connected: p.read("!!connectedStream") }).toMatchObject({ count: before + 1 });
});

it("distinguishes unset fields from unreadable roster data without changing enforcement verdicts", async () => {
  const h = await boot(); const p = await page(h.base);
  expect(p.main.innerHTML).toContain("No budget set");
  expect(p.main.innerHTML).toContain("No template");
  expect(p.main.innerHTML).not.toContain("Unknown hosts");
  const service = (h.dashboard as unknown as { v11Bindings: { hubService: { listAgents: () => Array<{ identity_id: string }> } } }).v11Bindings.hubService;
  const rows = service.listAgents();
  // Missing owner cannot pass the real identity filter; exercise the client projection via the served route's input seam.
  const listing = vi.spyOn(service, "listAgents").mockReturnValue(rows.map(row => ({ ...row, identity_id: "" })));
  await p.advance(ROUND);
  expect(p.main.innerHTML).toContain("No owner set");
  expect(p.main.innerHTML).toContain(">UNKNOWN</span>");
  const incomplete = structuredClone(rows);
  incomplete.forEach(row => Reflect.deleteProperty(row, "budget_summary"));
  listing.mockReturnValue(incomplete);
  await p.advance(ROUND);
  expect(p.main.innerHTML).toContain("Budget could not be read");
  incomplete.forEach(row => Reflect.set(row, "budget_summary", { daily: null }));
  await p.advance(ROUND);
  expect(p.main.innerHTML).toContain("Budget could not be read");
  expect(p.main.innerHTML).not.toContain("No budget set");
  listing.mockImplementation(() => { throw new Error("fixture roster unreadable"); });
  await p.advance(ROUND);
  expect(p.main.innerHTML).toContain("Agent roster Unknown");
  expect(p.main.innerHTML).toContain("did not answer");
  expect(p.main.innerHTML).not.toContain("No budget set");
});

it("compares with the last recorded set after a standalone restart and coalesces concurrent scans", async () => {
  const first = await boot(); await page(first.base);
  expect((await first.audit.query({ operation_type: "posture_unwrapped_scan" })).total).toBe(1);
  await first.stop();
  const second = await boot(); await page(second.base);
  expect((await second.audit.query({ operation_type: "posture_unwrapped_scan" })).total).toBe(1);
  setDetected(true);
  const headers = { Authorization: "Bearer overview-fixture-token" };
  await Promise.all(["/api/posture/unwrapped", "/api/posture/home", "/api/posture/unwrapped"].map(async path => {
    const response = await fetch(second.base + path, { headers }); await response.text();
    expect(response.status).toBe(200);
  }));
  expect((await second.audit.query({ operation_type: "posture_unwrapped_scan" })).total).toBe(2);
});
