/**
 * Castle Wall macOS diagnostic-log privacy pins.
 *
 * The macOS extension logs its audit-drop and transport-loss probes through
 * unified logging (`os.Logger`), which redacts every dynamic string to
 * `<private>` unless the call site marks it `privacy: .public`. On a
 * production host that redaction erased the one field each probe exists to
 * carry, so a drill could count drops but never tell their causes apart.
 *
 * The dispatcher publishes a string only through `publicText`, whose
 * parameter is a Swift `StaticString`: the compiler accepts only a source
 * literal there, so no runtime detail (a path, received bytes, a rule id) can
 * reach a published field. This file pins the shape that makes that hold:
 *   1. every privacy annotation in the dispatcher, read from the raw source
 *      (comments included, so nothing can hide from the scan), is exactly
 *      `\(Self.publicText(<expression>), privacy: .public)` on a reviewed
 *      probe line, and no `OSLogPrivacy` value is named anywhere;
 *   2. `publicText` is defined once, takes `StaticString`, and is not
 *      overloaded anywhere in the macOS sources;
 *   3. each probe's free-form detail and the outcome label stay redacted;
 *   4. producer parity: every producer of a classified detail is bound by its
 *      call argument to a pinned prefix, so a reworded, added or non-literal
 *      producer fails instead of silently classing as "other" (a quality pin,
 *      not a privacy one: an unmatched detail still publishes a literal).
 *
 * Must match the comment above `publicText` in
 * `castle-wall-macos/Sources/CastleWallFilter/ExtensionDispatcher.swift`.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const MACOS = resolve(__dirname, "../../../castle-wall-macos/Sources");
const read = (relative: string) => readFileSync(resolve(MACOS, relative), "utf8");
const dispatcher = read("CastleWallFilter/ExtensionDispatcher.swift");
const signing = read("CastleWallFilter/AuditProducerSigning.swift");
const signerService = read("CastleWallSigner/SignerService.swift");
const ipcClient = read("CastleWallIPC/IPCClient.swift");
const dispatcherLines = dispatcher.split("\n");

function swiftSources(directory: string): string[] {
  return readdirSync(directory).flatMap((name) => {
    const path = join(directory, name);
    if (statSync(path).isDirectory()) return swiftSources(path);
    return name.endsWith(".swift") ? [path] : [];
  });
}

/** Every reviewed public annotation: the probe text on its line and the expression handed to `publicText`. */
const PUBLIC_SITES: ReadonlyArray<readonly [probe: string, expression: string]> = [
  ["send failed: sendFailed", "ExtensionDispatcher.sendFailureClass(reason)"],
  ["path=disconnected-dispatcher", "state.token"],
  ["path=signing-failure", "Self.signingErrorClass(error)"],
  ["ExtensionDispatcher connected; trigger=", "trigger.token"],
  ["start failed: sendFailed", "Self.sendFailureClass(reason)"],
  ["path=availability-signing-failure", "trigger.token"],
  ["path=availability-signing-failure", "Self.signingErrorClass(error)"],
  ["transport dropped; scheduling reconnect", "Self.ipcErrorClass(error)"],
  ["reconnect scheduled in", "reason.token"],
  ["verdict notifications while state=", "state.token"],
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
const PUBLIC_TEXT_SIGNATURE = "static func publicText(_ token: StaticString) -> String {";

/** `probe | expression` for every privacy annotation in the given raw source lines. */
function publicSites(lines: readonly string[] = dispatcherLines): string[] {
  const sites: string[] = [];
  for (const line of lines) {
    // Every `privacy` word and every `.public` member on the line counts, in
    // code, strings or comments alike, however the argument is spelled
    // (a comment between `privacy` and its colon is still valid Swift).
    const privacyWords = line.match(/(?<![-\w])privacy\b/g)?.length ?? 0;
    const publicMembers = line.match(/\.public\b/g)?.length ?? 0;
    if (privacyWords === 0 && publicMembers === 0) continue;
    const strict = [...line.matchAll(/\\\((?:Self|ExtensionDispatcher)\.publicText\(([^\\\n]*?)\), privacy: \.public\)/g)].map(
      (match) => match[1]!,
    );
    expect(strict.length, `privacy annotation not routed through publicText: ${line.trim()}`).toBe(privacyWords);
    expect(strict.length, `public member not inside a routed annotation: ${line.trim()}`).toBe(publicMembers);
    const probes = PROBES.filter((probe) => line.includes(probe));
    expect(probes.length, `public annotation outside a reviewed probe: ${line.trim()}`).toBe(1);
    for (const expression of strict) sites.push(`${probes[0]} | ${expression}`);
  }
  return sites.sort();
}

const count = (source: string, needle: string) => source.split(needle).length - 1;

/** Call arguments of `name(` in `source`: a leading string literal up to its first interpolation, or a bare identifier. */
function producerArguments(source: string, name: string): string[] {
  const pattern = new RegExp(`${name}\\(\\s*("[^"\\\\]*|[A-Za-z_][A-Za-z0-9_]*\\))`, "g");
  const found = [...source.matchAll(pattern)].map((match) => match[1]!);
  // Every occurrence, comments included, must be one of the two recognized forms.
  expect(found.length, `unrecognized ${name} producer form`).toBe(count(source, `${name}(`));
  return found;
}

describe("castle-wall macOS diagnostic log privacy", () => {
  it("routes every privacy annotation through publicText on a reviewed probe line", () => {
    expect(publicSites()).toEqual(PUBLIC_SITES.map(([probe, expression]) => `${probe} | ${expression}`).sort());
    // A privacy value held in a variable would escape the per-line scan.
    expect(dispatcher).not.toMatch(/OSLogPrivacy/);
  });

  it("rejects every reviewed spelling that would hide a public annotation", () => {
    // Each line is valid Swift that publishes runtime text; the scan must refuse it.
    const probe = 'CastleWallLog.ipc.notice("ExtensionDispatcher send failed: sendFailed ';
    const evasions = [
      `${probe}detail=\\(reason, privacy /* annotation */: .public)")`,
      `${probe}detail=\\(reason, privacy: .public)")`,
      `CastleWallLog.ipc.error("ipc://error \\(String(describing: error), privacy: .public)")`,
      `${probe}detail=\\(reason, privacy: p)")`,
      "let p: OSLogPrivacy = .public",
      // The continuation line of an annotation split across lines.
      "    privacy: .public)\")",
    ];
    for (const line of evasions) {
      expect(() => publicSites([line]), line).toThrow();
    }
  });

  it("keeps publicText a single StaticString-only function", () => {
    expect(count(dispatcher, PUBLIC_TEXT_SIGNATURE)).toBe(1);
    const start = dispatcher.indexOf(PUBLIC_TEXT_SIGNATURE);
    const body = dispatcher.slice(start, dispatcher.indexOf("\n    }\n", start));
    expect(body.split("\n").map((line) => line.trim())).toEqual([PUBLIC_TEXT_SIGNATURE, "return token.description"]);
    // No overload elsewhere could accept a runtime String under the same name.
    const definitions = swiftSources(MACOS).flatMap((path) =>
      readFileSync(path, "utf8")
        .split("\n")
        .filter((line) => /func\s+publicText\b/.test(line))
        .map((line) => line.trim()),
    );
    expect(definitions).toEqual([PUBLIC_TEXT_SIGNATURE]);
  });

  it("keeps each probe's detail redacted", () => {
    for (const [probe, fragment] of REDACTED) {
      const lines = dispatcherLines.filter((line) => line.includes(probe));
      expect(lines.length, probe).toBeGreaterThan(0);
      for (const line of lines) expect(line).toContain(fragment);
    }
  });

  it("never publishes the outcome label, which carries the rule id", () => {
    const sites = dispatcherLines.filter((line) => line.includes("Self.outcomeLabel(outcome)"));
    expect(sites.length).toBeGreaterThan(0);
    for (const line of sites) expect(line).not.toMatch(/outcomeLabel\(outcome\)\)?\s*,\s*privacy/);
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
    const finishes = [...signing.matchAll(/finishOnce\(\s*(nil|signature)\s*,\s*("[^"\\]*|error\))/g)].map(
      (match) => `${match[1]} ${match[2]}`,
    );
    expect(finishes.length, "unrecognized finishOnce form").toBe(count(signing, "finishOnce("));
    expect(finishes).toEqual([
      'nil "audit producer sign call timed out; connection reclaimed',
      'nil "audit producer helper unreachable: ',
      'nil "audit producer helper proxy unavailable',
      "signature error)",
    ]);
    // The helper's sign() replies: every reply is a literal error or the signature.
    const signBody = signerService.slice(signerService.indexOf("public func sign("), signerService.indexOf("public func publicKey("));
    const replies = [...signBody.matchAll(/reply\((nil, "[^"\\]*"|signature, nil)\)/g)].map((match) => match[1]);
    expect(replies.length, "unrecognized helper reply form").toBe(count(signBody, "reply("));
    expect(replies).toEqual(['nil, "empty payload"', "signature, nil", 'nil, "sign failed"']);
  });

  it("keeps producer parity for send-failure reasons", () => {
    // Every producer in IPCClient, in source order: the send() literals, then an
    // encoder error and a normalized foreign error, which both class as "other".
    const producers = [...ipcClient.matchAll(/\.sendFailed\(\s*("[^"\\]*|String\(describing: error\))/g)].map((match) => match[1]);
    expect(producers.length, "unrecognized sendFailed producer form").toBe(
      count(ipcClient, ".sendFailed(") - count(ipcClient, ".sendFailed(let "),
    );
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
