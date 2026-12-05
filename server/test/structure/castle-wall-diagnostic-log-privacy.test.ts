/**
 * Castle Wall macOS diagnostic-log privacy pins.
 *
 * The macOS extension logs its audit-drop and transport-loss probes through
 * unified logging (`os.Logger`), which redacts every dynamic interpolation to
 * `<private>` unless the call site marks it `privacy: .public`. On a
 * production host that redaction erased the one field each probe exists to
 * carry, so a drill could count drops but never tell their causes apart.
 *
 * Only closed-set tokens may be public: case names, prefix classes and an
 * errno number. The full labels can carry free-form text (file-error
 * descriptions that name paths, framing errors that echo received bytes), and
 * the outcome label carries the matched rule id (AGENTS.md MUST-NEVER 7), so
 * those stay redacted. This file pins:
 *   1. every public annotation in the dispatcher, each to its reviewed probe
 *      line and expression (any other spelling or site fails);
 *   2. each probe's redacted fragments;
 *   3. the complete classifier tables;
 *   4. producer parity: every producer of a classified detail still starts
 *      with a pinned prefix, counted per site, so a reworded or added producer
 *      fails instead of silently falling to "other".
 *
 * Must match the comment above `signingErrorClass` in
 * `castle-wall-macos/Sources/CastleWallFilter/ExtensionDispatcher.swift`.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const MACOS = resolve(__dirname, "../../../castle-wall-macos/Sources");
const read = (relative: string) => readFileSync(resolve(MACOS, relative), "utf8");
const dispatcher = read("CastleWallFilter/ExtensionDispatcher.swift");
/** Source with `//` comments removed, so a stale copy of a literal in a comment never satisfies a parity count. */
const code = (source: string) => source.split("\n").map((line) => line.replace(/\/\/.*$/, "")).join("\n");
const signing = code(read("CastleWallFilter/AuditProducerSigning.swift"));
const signerService = code(read("CastleWallSigner/SignerService.swift"));
const ipcClient = code(read("CastleWallIPC/IPCClient.swift"));

/** Every reviewed public annotation: the probe text on its line and the expression it publishes. */
const PUBLIC_SITES: ReadonlyArray<readonly [probe: string, expression: string]> = [
  ["send failed: sendFailed", "ExtensionDispatcher.sendFailureClass(reason)"],
  ["path=disconnected-dispatcher", "String(describing: state)"],
  ["path=signing-failure", "Self.signingErrorClass(error)"],
  ["ExtensionDispatcher connected; trigger=", "trigger"],
  ["start failed: sendFailed", "Self.sendFailureClass(reason)"],
  ["path=availability-signing-failure", "trigger"],
  ["path=availability-signing-failure", "Self.signingErrorClass(error)"],
  ["transport dropped; scheduling reconnect", "Self.ipcErrorClass(error)"],
  ["reconnect scheduled in", "delayText"],
  // `reason` here is scheduleReconnect's parameter; every caller passes a literal or a closed-set composition.
  ["reconnect scheduled in", "reason"],
  ["verdict notifications while state=", "String(describing: state)"],
];

/** Fragments that must stay default-redacted on each probe line. */
const REDACTED: ReadonlyArray<readonly [probe: string, fragment: string]> = [
  ["path=signing-failure", "reason=\\(Self.signingErrorLabel(error))"],
  ["path=signing-failure", "outcome=\\(Self.outcomeLabel(outcome))"],
  ["path=availability-signing-failure", "reason=\\(Self.signingErrorLabel(error))"],
  ["path=disconnected-dispatcher", "outcome=\\(Self.outcomeLabel(outcome))"],
  ["transport dropped; scheduling reconnect", "reason=\\(String(describing: error))"],
  ["send failed: sendFailed", "reason=\\(reason)\""],
  ["start failed: sendFailed", "reason=\\(reason)\""],
];

const PROBES = [...new Set(PUBLIC_SITES.map(([probe]) => probe))];

/** Code lines, comments dropped. */
const codeLines = dispatcher.split("\n").filter((line) => !/^\s*\/\//.test(line));

function publicSites(): string[] {
  const sites: string[] = [];
  for (const line of codeLines) {
    const loose = line.match(/privacy\s*:\s*\.public/g)?.length ?? 0;
    if (loose === 0) continue;
    // Strict shape only: `\(<expression without backslash>, privacy: .public)`.
    const strict = [...line.matchAll(/\\\(([^\\\n]*?), privacy: \.public\)/g)].map((match) => match[1]!);
    // Any other spelling of a public annotation is unreviewed.
    expect(strict.length, `unrecognized public annotation: ${line.trim()}`).toBe(loose);
    const probes = PROBES.filter((probe) => line.includes(probe));
    expect(probes.length, `public annotation outside a reviewed probe: ${line.trim()}`).toBe(1);
    for (const expression of strict) sites.push(`${probes[0]} | ${expression}`);
  }
  return sites.sort();
}

/** `(prefix, token)` rows of a classifier table, in source order. */
function classifierRows(functionName: string): string[] {
  const start = dispatcher.indexOf(`static func ${functionName}(`);
  expect(start).toBeGreaterThanOrEqual(0);
  const body = dispatcher.slice(start, dispatcher.indexOf("\n    }\n", start));
  return [...body.matchAll(/\("([^"]+)", "([^"]+)"\)/g)].map((match) => `${match[1]} => ${match[2]}`);
}

const count = (source: string, needle: string) => source.split(needle).length - 1;

/**
 * `trigger` and `reason` are published as raw strings, so their value sets are
 * pinned at the callers: every call passes one of these literal forms, each
 * built only from literals and other pinned closed-set values.
 */
const CALLERS: Readonly<Record<string, readonly string[]>> = {
  "emitAvailabilityReport(trigger:": [
    'emitAvailabilityReport(trigger: "stop", providerBoundOverride: false)',
    'emitAvailabilityReport(trigger: "flow-decision")',
    'emitAvailabilityReport(trigger: "arm-lease")',
    'emitAvailabilityReport(trigger: "manifest-applied")',
    'emitAvailabilityReport(trigger: "connected")',
    'self?.emitAvailabilityReport(trigger: "timer")',
  ],
  "attemptStartAndSubscribe(trigger:": [
    'return await attemptStartAndSubscribe(trigger: "initial")',
    'private func attemptStartAndSubscribe(trigger: String) async -> Bool {',
    '_ = await self.attemptStartAndSubscribe(trigger: "retry")',
  ],
  "scheduleReconnect(reason:": [
    'scheduleReconnect(reason: "lazy-rebind (\\(reason))")',
    'scheduleReconnect(reason: "start failure (\\(trigger))")',
    'scheduleReconnect(reason: "transport dropped")',
    'private func scheduleReconnect(reason: String) {',
  ],
  "maybeLazyReconnect(reason:": [
    'maybeLazyReconnect(reason: "verdict-while-\\(String(describing: state))")',
    'private func maybeLazyReconnect(reason: String) {',
  ],
};

describe("castle-wall macOS diagnostic log privacy", () => {
  it("publishes exactly the reviewed annotations, each on its probe line", () => {
    expect(publicSites()).toEqual(PUBLIC_SITES.map(([probe, expression]) => `${probe} | ${expression}`).sort());
  });

  it("keeps each probe's detail redacted", () => {
    for (const [probe, fragment] of REDACTED) {
      const lines = codeLines.filter((line) => line.includes(probe));
      expect(lines.length, probe).toBeGreaterThan(0);
      for (const line of lines) expect(line).toContain(fragment);
    }
  });

  it("never publishes the outcome label, which carries the rule id", () => {
    const sites = codeLines.filter((line) => line.includes("Self.outcomeLabel(outcome)"));
    expect(sites.length).toBeGreaterThan(0);
    for (const line of sites) expect(line).not.toMatch(/outcomeLabel\(outcome\)\s*,\s*privacy/);
  });

  it("pins every caller that feeds a public trigger or reason", () => {
    for (const [call, expected] of Object.entries(CALLERS)) {
      const found = codeLines.filter((line) => line.includes(call)).map((line) => line.trim());
      expect(found, call).toEqual(expected);
    }
  });

  it("pins the complete classifier tables", () => {
    expect(classifierRows("signerUnavailableClass")).toEqual([
      "audit-producer sign reply did not arrive within => chain-watchdog-timeout",
      "audit producer sign call timed out => xpc-deadline",
      "audit producer helper unreachable => helper-unreachable",
      "audit producer helper proxy unavailable => proxy-unavailable",
      "empty payload => helper-empty-payload",
      "sign failed => helper-sign-failed",
    ]);
    expect(classifierRows("statePersistenceClass")).toEqual([
      "audit producer chain state could not be loaded => load",
      "audit producer chain state could not be saved => save",
      "audit producer chain state conflicts with in-memory cursor => conflict",
    ]);
  });

  it("keeps producer parity for state-persistence details", () => {
    // One enum declaration plus five producers, each starting with a pinned prefix.
    expect(count(signing, "statePersistenceFailed(")).toBe(1 + 5);
    expect(count(signing, "\"audit producer chain state could not be loaded")).toBe(3);
    expect(count(signing, "\"audit producer chain state could not be saved")).toBe(1);
    expect(count(signing, "\"audit producer chain state conflicts with in-memory cursor")).toBe(1);
  });

  it("keeps producer parity for signer-unavailable details", () => {
    // One enum declaration plus two producers: the chain watchdog literal and the XPC signer's reply.
    expect(count(signing, "signerUnavailable(")).toBe(1 + 2);
    expect(count(signing, "\"audit-producer sign reply did not arrive within")).toBe(1);
    // The XPC signer's own error strings: one deadline literal and two finishOnce literals.
    expect(count(signing, "\"audit producer sign call timed out")).toBe(1);
    expect(count(signing, "finishOnce(nil, \"")).toBe(2);
    expect(count(signing, "finishOnce(nil, \"audit producer helper unreachable")).toBe(1);
    expect(count(signing, "finishOnce(nil, \"audit producer helper proxy unavailable")).toBe(1);
    // The helper's sign() replies.
    const signBody = signerService.slice(signerService.indexOf("public func sign("), signerService.indexOf("public func publicKey("));
    expect([...signBody.matchAll(/reply\(nil, "([^"]+)"\)/g)].map((match) => match[1])).toEqual(["empty payload", "sign failed"]);
  });

  it("keeps producer parity for send-failure reasons", () => {
    // Literal producers in IPCClient.send, in source order; the last is an encoder error and classes as "other".
    expect([...ipcClient.matchAll(/\.sendFailed\("([^"\\]*)/g)].map((match) => match[1])).toEqual([
      "envelope body is not valid utf-8",
      "send() errno=",
      "short write: ",
      "",
    ]);
    for (const prefix of ["send() errno=", "short write:", "envelope body is not valid utf-8"]) {
      expect(dispatcher, prefix).toContain(`"${prefix}`);
    }
  });
});
