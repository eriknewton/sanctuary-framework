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
 *      overloaded anywhere in the macOS sources: every `publicText` token in
 *      every source file, read across line breaks, is that one definition, a
 *      reviewed call, or a backticked mention on a comment line; and every
 *      `StaticString` token is a type annotation (`: StaticString` or
 *      `-> StaticString`) or a comment mention, so no source can shadow or
 *      construct the type (sources are read with CR and CRLF normalized to
 *      LF, as the compiler sees line breaks);
 *   3. each probe's free-form detail and the outcome label stay redacted;
 *   4. producer parity: every producer of a classified detail is bound by its
 *      call argument to a pinned prefix, so a reworded, added or non-literal
 *      producer fails instead of silently classing as "other" (a quality pin,
 *      not a privacy one: an unmatched detail still publishes a literal).
 *
 * Scope: this guards against ordinary Swift publishing runtime text by
 * accident. It is a source scan, not a proof: an author who deliberately
 * reinterprets raw memory or writes a spelling no scan anticipates is caught
 * by code review, not here. The dispatcher bans the raw-memory and
 * unannotated-logging APIs outright so the scan's gaps cannot be reached by
 * the dispatcher's own code.
 *
 * Must match the comment above `publicText` in
 * `castle-wall-macos/Sources/CastleWallFilter/ExtensionDispatcher.swift`.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";

const MACOS = resolve(__dirname, "../../../castle-wall-macos/Sources");
// Swift ends a line, and a `//` comment, at CR, U+2028 and U+2029 as well as
// LF; normalize so
// every scan below sees the same line breaks the compiler does.
const normalize = (source: string) => source.replace(/\r\n?|\u2028|\u2029/g, "\n");
const readSource = (path: string) => normalize(readFileSync(path, "utf8"));
const read = (relative: string) => readSource(resolve(MACOS, relative));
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

/** The full line holding `index` in `source`. */
function lineAt(source: string, index: number): string {
  const start = source.lastIndexOf("\n", index - 1) + 1;
  const end = source.indexOf("\n", index);
  return source.slice(start, end === -1 ? source.length : end);
}

const isCommentMention = (source: string, index: number, token: string) =>
  source[index - 1] === "`" && source[index + token.length] === "`" && /^\s*\/\//.test(lineAt(source, index));

/**
 * Classify every `publicText` token in one whole source (never per line, so a
 * declaration split across lines is still seen). Returns the kinds found, in
 * order; anything unclassified throws.
 */
function publicTextTokens(source: string, label: string): string[] {
  const kinds: string[] = [];
  const definitionPrefix = PUBLIC_TEXT_SIGNATURE.slice(0, PUBLIC_TEXT_SIGNATURE.indexOf("publicText"));
  for (const match of source.matchAll(/\bpublicText\b/g)) {
    const at = match.index!;
    if (source.startsWith(PUBLIC_TEXT_SIGNATURE, at - definitionPrefix.length)) kinds.push("definition");
    else if (/\\\((?:Self|ExtensionDispatcher)\.$/.test(source.slice(Math.max(0, at - 24), at)) && source[at + "publicText".length] === "(") kinds.push("call");
    else if (isCommentMention(source, at, "publicText")) kinds.push("mention");
    else throw new Error(`unreviewed publicText token in ${label}: ${lineAt(source, at).trim()}`);
  }
  return kinds;
}

/** Every `StaticString` token must be a type annotation or a comment mention. */
function staticStringTokens(source: string, label: string): number {
  let annotations = 0;
  for (const match of source.matchAll(/\bStaticString\b/g)) {
    const at = match.index!;
    const before = source.slice(Math.max(0, at - 3), at);
    const after = source[at + "StaticString".length] ?? "";
    const rest = source.slice(at + "StaticString".length);
    if (/(?:: |-> )$/.test(before) && /[\s,)\]{]/.test(after) && !/^\s*[.(]/.test(rest)) annotations += 1;
    else if (!isCommentMention(source, at, "StaticString")) {
      throw new Error(`unreviewed StaticString token in ${label}: ${lineAt(source, at).trim()}`);
    }
  }
  return annotations;
}

/** Occurrences of `name(` in `source`, with any whitespace before the parenthesis (valid Swift). */
const calls = (source: string, name: string) => source.match(new RegExp(`\\b${name}\\s*\\(`, "g"))?.length ?? 0;

/** Call arguments of `name(` in `source`: a leading string literal up to its first interpolation, or a bare identifier. */
function producerArguments(source: string, name: string): string[] {
  // Whitespace may separate a name from its call parenthesis in Swift.
  const pattern = new RegExp(`\\b${name}\\s*\\(\\s*("[^"\\\\]*|[A-Za-z_][A-Za-z0-9_]*\\))`, "g");
  const found = [...source.matchAll(pattern)].map((match) => match[1]!);
  // Every occurrence, comments included, must be one of the two recognized forms.
  expect(found.length, `unrecognized ${name} producer form`).toBe(calls(source, name));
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
    // No overload elsewhere could accept a runtime String under the same name,
    // and no source can shadow StaticString or build one from runtime bytes.
    const definitions: string[] = [];
    for (const path of swiftSources(MACOS)) {
      const source = readSource(path);
      for (const kind of publicTextTokens(source, path)) if (kind === "definition") definitions.push(path);
      staticStringTokens(source, path);
    }
    expect(definitions).toEqual([resolve(MACOS, "CastleWallFilter/ExtensionDispatcher.swift")]);
    expect(staticStringTokens(dispatcher, "dispatcher")).toBeGreaterThan(0);
    // Raw memory access is how runtime bytes could be made to look like a
    // StaticString, and os_log/NSLog publish without a privacy annotation;
    // the dispatcher uses none of them.
    expect(dispatcher).not.toMatch(/\b(?:unsafe|Unsafe|withUnsafe)\w*|\.load\w*\s*\(|bindMemory|assumingMemoryBound|withMemoryRebound|\bos_log\w*|\bNSLog\w*|\bsyslog\b|%\{public\}/);
  });

  it("rejects every reviewed spelling that would overload publicText or shadow StaticString", () => {
    // Each source is valid Swift that would let runtime text through publicText; the scan must refuse it.
    const overloads = [
      "    static func\n    publicText(_ text: String) -> String { text }",
      "    static func `publicText`(_ text: String) -> String { text }",
      "    static let publicText: (String) -> String = { $0 }",
      "    func publicText(_ text: String) -> String { text }",
      "    let s = Self.publicText(runtime)",
    ];
    for (const source of overloads) {
      expect(() => publicTextTokens(source, "fixture"), source).toThrow();
    }
    const shadows = [
      "typealias StaticString = String",
      "struct\nStaticString: ExpressibleByStringLiteral {}",
      "extension StaticString {\n  init(runtime: String) { fatalError() }\n}",
      "final class Box<StaticString> {}",
      "let forged = unsafeBitCast(raw, to: StaticString.self)",
      "let forged = StaticString(_runtime)",
      "let forged = raw.loadUnaligned(as: StaticString .self)",
      // A CR ends a `//` comment in Swift, so the declaration after it is code.
      normalize("// note\rtypealias `StaticString` = String"),
      normalize("// note\u2028typealias `StaticString` = String"),
    ];
    for (const source of shadows) {
      expect(() => staticStringTokens(source, "fixture"), source).toThrow();
    }
    // The accepted forms still pass.
    expect(publicTextTokens(`    ${PUBLIC_TEXT_SIGNATURE}\n    // through \`publicText\`, x\n    "a=\\(Self.publicText(x), privacy: .public)"`, "ok")).toEqual([
      "definition",
      "mention",
      "call",
    ]);
    expect(staticStringTokens("func f(_ t: StaticString) -> StaticString {\n// a `StaticString` here", "ok")).toBe(2);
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

  it("counts a producer written with a space before its parenthesis", () => {
    const fixture = 'throw AuditProducerSigningError.statePersistenceFailed ("new persistence failure: \\(path)")';
    expect(producerArguments(fixture, "statePersistenceFailed")).toEqual(['"new persistence failure: ']);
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
    const finishes = [...signing.matchAll(/\bfinishOnce\s*\(\s*(nil|signature)\s*,\s*("[^"\\]*|error\))/g)].map(
      (match) => `${match[1]} ${match[2]}`,
    );
    expect(finishes.length, "unrecognized finishOnce form").toBe(calls(signing, "finishOnce"));
    expect(finishes).toEqual([
      'nil "audit producer sign call timed out; connection reclaimed',
      'nil "audit producer helper unreachable: ',
      'nil "audit producer helper proxy unavailable',
      "signature error)",
    ]);
    // The helper's sign() replies: every reply is a literal error or the signature.
    const signBody = signerService.slice(signerService.indexOf("public func sign("), signerService.indexOf("public func publicKey("));
    const replies = [...signBody.matchAll(/\breply\s*\((nil, "[^"\\]*"|signature, nil)\)/g)].map((match) => match[1]);
    expect(replies.length, "unrecognized helper reply form").toBe(calls(signBody, "reply"));
    expect(replies).toEqual(['nil, "empty payload"', "signature, nil", 'nil, "sign failed"']);
  });

  it("keeps producer parity for send-failure reasons", () => {
    // Every producer in IPCClient, in source order. Each named literal has its
    // own class in the dispatcher; the encoder error (the bare '"') and the
    // normalized foreign error both class as "other".
    const producers = [...ipcClient.matchAll(/\.sendFailed\s*\(\s*("[^"\\]*|String\(describing: error\))/g)].map((match) => match[1]);
    expect(producers.length, "unrecognized sendFailed producer form").toBe(
      (ipcClient.match(/\.sendFailed\s*\(/g)?.length ?? 0) - (ipcClient.match(/\.sendFailed\s*\(\s*let /g)?.length ?? 0),
    );
    expect(producers).toEqual([
      '"no transport-closed listener registered',
      '"envelope body is not valid utf-8',
      '"',
      '"send queue full: ',
      '"send queue full: ',
      '"short write: ',
      '"send() errno=',
      '"send queue full: frame of ',
      '"send stalled: ',
      '"send() errno=',
      '"send stalled: ',
      "String(describing: error)",
    ]);
    for (const prefix of [
      "send() errno=",
      "short write:",
      "envelope body is not valid utf-8",
      "send queue full:",
      "send stalled:",
      "no transport-closed listener registered",
    ]) {
      expect(dispatcher, prefix).toContain(`"${prefix}`);
    }
  });
});
