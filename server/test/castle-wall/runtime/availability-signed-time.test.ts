import { describe, expect, it } from "vitest";
import { EnforcementAvailabilityStore, DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS as WINDOW, verifyEnforcementAvailabilityReport, verifyFlowDecisionEnforcementCarriage } from "../../../src/castle-wall/runtime/enforcement-availability.js";
import { ENFORCEMENT_FUTURE_SKEW_MS as SKEW } from "../../../src/castle-wall/runtime/enforcement-time.js";
import { availabilitySnapshot, makeAvailabilityProducerKey, signAvailabilityReport } from "./availability-report-helper.js";
import { ed25519 } from "@noble/curves/ed25519";
import { producerSigningBytes, toBase64url } from "../../../src/castle-wall/runtime/producer-signature.js";
import type { FlowDecisionRecordedNotification } from "../../../src/castle-wall/ipc/messages.js";
const NOW = Date.parse("2026-12-08T00:00:00.000Z");

describe("availability signed and elapsed freshness", () => {
  it.each(["dedicated_report", "flow_carried"] as const)("uses signed time on %s", stream => {
    const key = makeAvailabilityProducerKey();
    const report = signAvailabilityReport({ privateKey: key.privateKey, visibleReport: availabilitySnapshot(), capturedAtUnixMs: NOW - WINDOW - 1 });
    let verified;
    if (stream === "dedicated_report") verified = verifyEnforcementAvailabilityReport({ notification: report, pinnedProducerKeyB64url: key.publicKeyB64url, fortressId: "fortress-test" });
    else {
      const producer = report.producer!;
      const body = JSON.parse(producer.event_canonical_json);
      body.operation = "egress_blocked"; body.result = "blocked"; body.details.source = "macos_extension";
      producer.event_canonical_json = JSON.stringify(body);
      producer.signature_b64url = toBase64url(ed25519.sign(producerSigningBytes(producer.event_canonical_json, producer.captured_at_unix_ms, producer.seq), key.privateKey));
      verified = verifyFlowDecisionEnforcementCarriage({ notification: { ...report, decision: "drop" } as unknown as FlowDecisionRecordedNotification, pinnedProducerKeyB64url: key.publicKeyB64url });
    }
    expect(verified.ok).toBe(true);
    if (!verified.ok) throw new Error(verified.reason);
    const store = new EnforcementAvailabilityStore({ now: () => NOW });
    store.recordValidReport("extension", verified.enforcement, NOW, verified.seq, stream, verified.capturedAtMs);
    expect(store.resolve()).toMatchObject({ status: "undetermined", reason: "stale_report" });
  });
  it("rejects a signature-covered time beyond the evidence skew", () => {
    const store = new EnforcementAvailabilityStore({ now: () => NOW });
    store.recordValidReport("extension", availabilitySnapshot(), NOW, 1, "dedicated_report", NOW + SKEW + 1);
    expect(store.resolve()).toMatchObject({ status: "undetermined", reason: "future_report" });
  });
  it("never renews an observation across backward and forward clock jumps", () => {
    let wall = NOW, elapsed = 0;
    const store = new EnforcementAvailabilityStore({ now: () => wall, monotonicNow: () => elapsed });
    store.recordValidReport("extension", availabilitySnapshot(), NOW, 1, "dedicated_report", NOW);
    elapsed = WINDOW / 2; wall = NOW - WINDOW / 2;
    expect(store.resolve().status).toBe("live");
    elapsed = WINDOW; wall = NOW;
    expect(store.resolve().reason).toBe("stale_report");
    wall -= WINDOW / 2;
    expect(store.resolve().status).toBe("undetermined");
  });
  it("holds each stream negative independently without merging replay floors", () => {
    let now = NOW;
    const store = new EnforcementAvailabilityStore({ now: () => now });
    store.recordValidReport("extension", availabilitySnapshot({ provider_bound: false }), NOW, 2, "flow_carried", NOW);
    now++;
    store.recordValidReport("extension", availabilitySnapshot(), now, 10, "dedicated_report", NOW - 1);
    expect(store.resolve().status).toBe("non_green");
    expect(store.lastProducerSeq("extension", "dedicated_report")).toBe(10);
    expect(store.lastProducerSeq("extension", "flow_carried")).toBe(2);
  });
  it("same-time signed updates cannot renew elapsed validity", () => {
    let elapsed = 0, now = NOW;
    const store = new EnforcementAvailabilityStore({ now: () => now, monotonicNow: () => elapsed });
    store.recordValidReport("extension", availabilitySnapshot(), now, 1, "dedicated_report", NOW);
    elapsed = WINDOW / 2; now -= WINDOW / 2;
    store.recordValidReport("extension", availabilitySnapshot({ provider_bound: false }), now, 2, "dedicated_report", NOW);
    expect(store.resolve().status).toBe("non_green");
    elapsed = WINDOW;
    expect(store.resolve().status).toBe("undetermined");
  });
});

it.each(["dedicated_report", "flow_carried"] as const)("accepts earlier negative from %s after a sixty-second rewind", stream => {
  let now = NOW;
  const store = new EnforcementAvailabilityStore({ now: () => now, monotonicNow: () => 0 });
  const other = stream === "dedicated_report" ? "flow_carried" : "dedicated_report";
  store.recordValidReport("extension", availabilitySnapshot(), now, 1, other, now);
  now -= SKEW; // The review schedule rewinds by the existing sixty-second skew allowance.
  store.recordValidReport("extension", availabilitySnapshot(), now, 1, stream, now);
  expect(store.resolve().signed_captured_at).toBe(new Date(now).toISOString());
  store.recordValidReport("extension", availabilitySnapshot({ provider_bound: false }), now, 2, stream, now);
  expect(store.resolve().status).toBe("non_green");
  expect(store.resolve().signed_captured_at).toBe(new Date(now).toISOString());
});

// Millisecond offsets reproduce the review schedule without making its signed ages stale.
it.each(["recover", "expire"])("holds A negative through B negative then B positive until A %s", action => {
  let now = NOW, elapsed = 0;
  const store = new EnforcementAvailabilityStore({ now: () => now, monotonicNow: () => elapsed });
  const negative = availabilitySnapshot({ provider_bound: false });
  store.recordValidReport("extension", negative, now, 1, "dedicated_report", NOW);
  store.recordValidReport("extension", negative, now, 1, "flow_carried", NOW - 100);
  store.recordValidReport("extension", availabilitySnapshot(), now, 2, "flow_carried", NOW - 50);
  expect(store.resolve().status).toBe("non_green");
  if (action === "recover") store.recordValidReport("extension", availabilitySnapshot(), now, 2, "dedicated_report", NOW - 200);
  else {
    elapsed = WINDOW; now += WINDOW;
    store.recordValidReport("extension", availabilitySnapshot(), now, 3, "flow_carried", now);
  }
  expect(store.resolve().status).toBe("live");
});
it("a late negative veto lasts at most its own window and never renews a positive", () => {
  let now = NOW, elapsed = 0;
  const store = new EnforcementAvailabilityStore({ now: () => now, monotonicNow: () => elapsed });
  store.recordValidReport("extension", availabilitySnapshot(), now, 1, "dedicated_report", now);
  elapsed = WINDOW / 2; now += elapsed;
  store.recordValidReport("extension", availabilitySnapshot({ provider_bound: false }), now, 1, "flow_carried", now);
  expect(store.resolve().status).toBe("non_green");
  elapsed += WINDOW; now += WINDOW;
  expect(store.resolve().status).toBe("undetermined");
});
it("recovers at the first positive on the stream that reported a wall restart", () => {
  const store = new EnforcementAvailabilityStore({ now: () => NOW });
  store.recordValidReport("extension", availabilitySnapshot(), NOW, 1, "dedicated_report", NOW);
  store.recordValidReport("extension", availabilitySnapshot({ provider_bound: false }), NOW, 1, "flow_carried", NOW);
  expect(store.resolve().status).toBe("non_green");
  store.recordValidReport("extension", availabilitySnapshot(), NOW, 2, "flow_carried", NOW);
  expect(store.resolve().status).toBe("live");
});
it.each([10 * 1000, 60 * 60 * 1000])("recovers within one report after a %s ms clock rewind", rewind => {
  let now = NOW, elapsed = 0;
  const store = new EnforcementAvailabilityStore({ now: () => now, monotonicNow: () => elapsed });
  store.recordValidReport("extension", availabilitySnapshot({ provider_bound: false }), now, 1, "dedicated_report", now);
  store.recordValidReport("extension", availabilitySnapshot(), now, 1, "flow_carried", now);
  now -= rewind;
  store.recordValidReport("extension", availabilitySnapshot(), now, 2, "dedicated_report", now);
  expect(store.resolve()).toMatchObject({ status: "live", signed_captured_at: new Date(now).toISOString(), freshness_window_ms: WINDOW });
  elapsed = WINDOW;
  expect(store.resolve().status).toBe("undetermined");
});
it("no delivery order or clock correction outlives the last positive's elapsed window", () => {
  for (const reversed of [false, true]) for (const rewind of [0, SKEW, SKEW * 60]) {
    let now = NOW, elapsed = 0;
    const store = new EnforcementAvailabilityStore({ now: () => now, monotonicNow: () => elapsed });
    const streams = ["dedicated_report", "flow_carried"] as const;
    for (const stream of reversed ? [...streams].reverse() : streams) {
      store.recordValidReport("extension", availabilitySnapshot(), now, 1, stream, now);
      now -= rewind;
    }
    elapsed = WINDOW;
    expect(store.resolve().status).not.toBe("live");
  }
});

it.each(["dedicated_report", "flow_carried"] as const)("never rewinds the %s replay floor after invalid input", stream => {
  const store = new EnforcementAvailabilityStore({ now: () => NOW, monotonicNow: () => 0 });
  // The review schedule uses positive 5, negative 6, invalid 1, then replays positive 5.
  const positiveSeq = 5, negativeSeq = positiveSeq + 1, invalidSeq = 1;
  store.recordValidReport("extension", availabilitySnapshot(), NOW, positiveSeq, stream, NOW);
  expect(store.resolve().status).toBe("live");
  store.recordValidReport("extension", availabilitySnapshot({ provider_bound: false }), NOW, negativeSeq, stream, NOW);
  store.recordInvalidReport("extension", "invalid_signature", invalidSeq, stream);
  store.recordValidReport("extension", availabilitySnapshot(), NOW, positiveSeq, stream, NOW);
  expect(store.resolve().status).toBe("non_green");
  expect(store.lastProducerSeq("extension", stream)).toBe(negativeSeq);
  store.recordInvalidReport("extension", "invalid_signature", negativeSeq + 1, stream);
  expect(store.lastProducerSeq("extension", stream)).toBe(negativeSeq + 1);
});
