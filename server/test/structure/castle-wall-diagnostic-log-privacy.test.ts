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
 *   4. the published trigger and reason types: closed Swift enums, pinned
 *      case by case, so the compiler rejects any caller that passes free text;
 *   5. producer parity: every producer of a classified detail is bound by its
 *      call argument to a pinned prefix, so a reworded, added or non-literal
 *      producer fails instead of silently falling to "other".
 *
 * Must match the comment above `signingErrorClass` in
 * `castle-wall-macos/Sources/CastleWallFilter/ExtensionDispatcher.swift`.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const MACOS = resolve(__dirname, "../../../castle-wall-macos/Sources");
const read = (relative: string) => readFileSync(resolve(MACOS, relative), "utf8");
/**
 * Source with block and line comments removed, so a stale copy of a literal or
 * an annotation in a comment never satisfies a pin. Block comments are blanked
 * line for line, so line structure survives.
 */
const code = (source: string) =>
  source
    .replace(/\/\*[\s\S]*?\*\//g, (comment) => comment.replace(/[^\n]/g, " "))
    .split("\n")
    .map((line) => line.replace(/\/\/.*$/, ""))
    .join("\n");
const dispatcher = code(read("CastleWallFilter/ExtensionDispatcher.swift"));
const signing = code(read("CastleWallFilter/AuditProducerSigning.swift"));
const signerService = code(read("CastleWallSigner/SignerService.swift"));
const ipcClient = code(read("CastleWallIPC/IPCClient.swift"));

/** Every reviewed public annotation: the probe text on its line and the expression it publishes. */
const PUBLIC_SITES: ReadonlyArray<readonly [probe: string, expression: string]> = [
  ["send failed: sendFailed", "ExtensionDispatcher.sendFailureClass(reason)"],
  ["path=disconnected-dispatcher", "String(describing: state)"],
  ["path=signing-failure", "Self.signingErrorClass(error)"],
  ["ExtensionDispatcher connected; trigger=", "trigger.rawValue"],
  ["start failed: sendFailed", "Self.sendFailureClass(reason)"],
  ["path=availability-signing-failure", "trigger.rawValue"],
  ["path=availability-signing-failure", "Self.signingErrorClass(error)"],
  ["transport dropped; scheduling reconnect", "Self.ipcErrorClass(error)"],
  ["reconnect scheduled in", "delayText"],
  // `reason` here is scheduleReconnect's `ReconnectReason` parameter; `label` is its closed-set rendering.
  ["reconnect scheduled in", "reason.label"],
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

/** Code lines, comments already blanked. */
const codeLines = dispatcher.split("\n").filter((line) => line.trim() !== "");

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

/** Body of a Swift declaration that opens on `header`, through its matching close brace. */
function declarationBody(header: string): string[] {
  const start = dispatcher.indexOf(header);
  expect(start, header).toBeGreaterThanOrEqual(0);
  let depth = 0;
  for (let index = dispatcher.indexOf("{", start); index < dispatcher.length; index += 1) {
    if (dispatcher[index] === "{") depth += 1;
    if (dispatcher[index] === "}" && --depth === 0) {
      return dispatcher.slice(start, index + 1).split("\n").map((line) => line.trim()).filter((line) => line !== "");
    }
  }
  throw new Error(`unterminated declaration: ${header}`);
}

/**
 * The published `trigger` and `reason` values are closed by their types. Each
 * enum is pinned whole: a new case, a raw value change, or an associated value
 * that could carry free text fails here and goes back through review.
 */
const PUBLISHED_TYPES: Readonly<Record<string, readonly string[]>> = {
  "enum AvailabilityReportTrigger: String {": [
    "enum AvailabilityReportTrigger: String {",
    "case stop",
    'case flowDecision = "flow-decision"',
    'case armLease = "arm-lease"',
    'case manifestApplied = "manifest-applied"',
    "case connected",
    "case timer",
    "}",
  ],
  "enum StartTrigger: String {": [
    "enum StartTrigger: String {",
    "case initial",
    "case retry",
    "}",
  ],
  "enum ReconnectReason: Equatable {": [
    "enum ReconnectReason: Equatable {",
    "case lazyRebind(verdictWhile: ConnectionState)",
    "case startFailure(StartTrigger)",
    "case transportDropped",
    "var label: String {",
    "switch self {",
    'case .lazyRebind(let state): return "lazy-rebind (verdict-while-\\(String(describing: state)))"',
    'case .startFailure(let trigger): return "start failure (\\(trigger.rawValue))"',
    'case .transportDropped: return "transport dropped"',
    "}",
    "}",
    "}",
  ],
  // Interpolated by `String(describing:)` on public lines; must stay payload-free.
  "public enum ConnectionState: Equatable {": [
    "public enum ConnectionState: Equatable {",
    "case disconnected",
    "case handshaking",
    "case connected",
    "case retrying",
    "case deadChannel",
    "}",
  ],
};

/** The parameters whose values reach a public annotation, each typed by a pinned enum. */
const PUBLISHED_PARAMETERS = [
  "trigger: AvailabilityReportTrigger,",
  "private func attemptStartAndSubscribe(trigger: StartTrigger) async -> Bool {",
  "private func scheduleReconnect(reason: ReconnectReason) {",
];

/** Call arguments of `name(` in `source`: a leading string literal up to its first interpolation, or a bare identifier. */
function producerArguments(source: string, name: string): string[] {
  const pattern = new RegExp(`${name}\\(\\s*("[^"\\\\]*|[A-Za-z_][A-Za-z0-9_]*\\))`, "g");
  const found = [...source.matchAll(pattern)].map((match) => match[1]!);
  // Every occurrence must be one of the two recognized forms; anything else is unreviewed.
  expect(found.length, `unrecognized ${name} producer form`).toBe(count(source, `${name}(`));
  return found;
}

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

  it("closes every published trigger and reason by a pinned enum", () => {
    for (const [header, expected] of Object.entries(PUBLISHED_TYPES)) {
      expect(declarationBody(header), header).toEqual(expected);
    }
    for (const parameter of PUBLISHED_PARAMETERS) {
      expect(codeLines.filter((line) => line.includes(parameter)).length, parameter).toBe(1);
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
    // The enum declaration, then each producer's literal, in source order.
    expect(producerArguments(signing, "statePersistenceFailed")).toEqual([
      "String)",
      '"audit producer chain state could not be loaded: ',
      '"audit producer chain state conflicts with in-memory cursor at next_seq ',
      '"audit producer chain state could not be loaded: ',
      '"audit producer chain state could not be loaded: ',
      '"audit producer chain state could not be saved: ',
    ]);
  });

  it("keeps producer parity for signer-unavailable details", () => {
    // The enum declaration, the chain watchdog literal, and the XPC signer's reply text.
    expect(producerArguments(signing, "signerUnavailable")).toEqual([
      "String)",
      '"audit-producer sign reply did not arrive within ',
      "error)",
    ]);
    // That reply text comes only from `finishOnce`: three literals and the helper's own reply.
    const finishes = [...signing.matchAll(/finishOnce\(\s*(nil|signature)\s*,\s*("[^"\\]*|error\))/g)].map((match) => `${match[1]} ${match[2]}`);
    expect(finishes.length, "unrecognized finishOnce form").toBe(count(signing, "finishOnce("));
    expect(finishes).toEqual([
      'nil "audit producer sign call timed out; connection reclaimed',
      'nil "audit producer helper unreachable: ',
      'nil "audit producer helper proxy unavailable',
      "signature error)",
    ]);
    // The helper's sign() replies.
    const signBody = signerService.slice(signerService.indexOf("public func sign("), signerService.indexOf("public func publicKey("));
    expect([...signBody.matchAll(/reply\(nil, "([^"]+)"\)/g)].map((match) => match[1])).toEqual(["empty payload", "sign failed"]);
    expect(count(signBody, "reply("), "unrecognized helper reply form").toBe(3);
  });

  it("keeps producer parity for send-failure reasons", () => {
    // Every producer in IPCClient, in source order: the send() literals, then an
    // encoder error and a normalized foreign error, which both class as "other".
    const producers = [...ipcClient.matchAll(/\.sendFailed\(\s*("[^"\\]*|String\(describing: error\))/g)].map((match) => match[1]);
    expect(producers.length, "unrecognized sendFailed producer form").toBe(count(ipcClient, ".sendFailed(") - count(ipcClient, ".sendFailed(let "));
    expect(producers).toEqual([
      '"envelope body is not valid utf-8',
      '"send() errno=',
      '"short write: ',
      '"',
      "String(describing: error)",
    ]);
    for (const prefix of ["send() errno=", "short write:", "envelope body is not valid utf-8"]) {
      expect(dispatcher, prefix).toContain(`"${prefix}`);
    }
  });
});
