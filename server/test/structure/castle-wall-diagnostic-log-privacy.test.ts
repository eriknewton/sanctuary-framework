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
 * those stay redacted. This file pins three things:
 *   1. the exact set of public interpolations in the dispatcher (a new public
 *      field fails until it is reviewed and added here);
 *   2. each probe publishes its class token and keeps its detail redacted;
 *   3. every prefix the classifiers match still exists as a literal in the
 *      file that produces it, so a reworded error cannot silently fall to
 *      "other".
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
const signing = read("CastleWallFilter/AuditProducerSigning.swift");
const signerService = read("CastleWallSigner/SignerService.swift");
const ipcClient = read("CastleWallIPC/IPCClient.swift");

/** Every expression the dispatcher may interpolate with `privacy: .public`. */
const PUBLIC_EXPRESSIONS = [
  // The static send-error handler is a stored property, where Swift forbids `Self`.
  "ExtensionDispatcher.sendFailureClass(reason)",
  "Self.sendFailureClass(reason)",
  "String(describing: state)",
  "Self.signingErrorClass(error)",
  "trigger",
  "Self.ipcErrorClass(error)",
  "delayText",
  "reason",
].sort();

function publicExpressions(source: string): string[] {
  const found: string[] = [];
  const pattern = /\\\(([^\\\n]*?), privacy: \.public\)/g;
  for (const match of source.matchAll(pattern)) found.push(match[1]!);
  return found;
}

/** Probe text, the fragments that must be public on it, and those that must stay redacted. */
const PROBES: ReadonlyArray<{ probe: string; publicFragments: string[]; redactedFragments: string[] }> = [
  {
    probe: "path=signing-failure",
    publicFragments: ["reason_class=\\(Self.signingErrorClass(error), privacy: .public)"],
    redactedFragments: ["reason=\\(Self.signingErrorLabel(error))", "outcome=\\(Self.outcomeLabel(outcome))"],
  },
  {
    probe: "path=availability-signing-failure",
    publicFragments: [
      "trigger=\\(trigger, privacy: .public)",
      "reason_class=\\(Self.signingErrorClass(error), privacy: .public)",
    ],
    redactedFragments: ["reason=\\(Self.signingErrorLabel(error))"],
  },
  {
    probe: "path=disconnected-dispatcher",
    publicFragments: ["connection_state=\\(String(describing: state), privacy: .public)"],
    redactedFragments: ["outcome=\\(Self.outcomeLabel(outcome))"],
  },
  {
    probe: "transport dropped; scheduling reconnect",
    publicFragments: ["error_class=\\(Self.ipcErrorClass(error), privacy: .public)"],
    redactedFragments: ["reason=\\(String(describing: error))"],
  },
  {
    probe: "reconnect scheduled in",
    publicFragments: ["\\(delayText, privacy: .public)", "reason=\\(reason, privacy: .public)"],
    redactedFragments: [],
  },
  {
    probe: "verdict notifications while state=",
    publicFragments: ["state=\\(String(describing: state), privacy: .public)"],
    redactedFragments: [],
  },
  {
    probe: "send failed: sendFailed",
    publicFragments: ["reason_class=\\(ExtensionDispatcher.sendFailureClass(reason), privacy: .public)"],
    redactedFragments: ["reason=\\(reason)\""],
  },
  {
    probe: "start failed: sendFailed",
    publicFragments: ["reason_class=\\(Self.sendFailureClass(reason), privacy: .public)"],
    redactedFragments: ["reason=\\(reason)\""],
  },
  {
    probe: "ExtensionDispatcher connected; trigger=",
    publicFragments: ["trigger=\\(trigger, privacy: .public)"],
    redactedFragments: [],
  },
];

function linesWith(probe: string): string[] {
  return dispatcher.split("\n").filter((line) => line.includes(probe));
}

/** Prefixes a classifier function matches, read from its `classes` table. */
function classifierPrefixes(functionName: string): string[] {
  const start = dispatcher.indexOf(`static func ${functionName}(`);
  expect(start).toBeGreaterThanOrEqual(0);
  const body = dispatcher.slice(start, dispatcher.indexOf("\n    }\n", start));
  return [...body.matchAll(/\("([^"]+)", "[^"]+"\)/g)].map((match) => match[1]!);
}

describe("castle-wall macOS diagnostic log privacy", () => {
  it("publishes only the reviewed closed-set expressions", () => {
    expect([...new Set(publicExpressions(dispatcher))].sort()).toEqual(PUBLIC_EXPRESSIONS);
  });

  for (const { probe, publicFragments, redactedFragments } of PROBES) {
    it(`publishes the ${probe} class and keeps its detail redacted`, () => {
      const lines = linesWith(probe);
      // A probe that disappears would make the fragment checks vacuous.
      expect(lines.length).toBeGreaterThan(0);
      for (const line of lines) {
        for (const fragment of publicFragments) expect(line).toContain(fragment);
        for (const fragment of redactedFragments) expect(line).toContain(fragment);
      }
    });
  }

  it("never publishes the outcome label, which carries the rule id", () => {
    const sites = dispatcher.split("\n").filter((line) => line.includes("Self.outcomeLabel(outcome)"));
    expect(sites.length).toBeGreaterThan(0);
    for (const line of sites) {
      expect(line).not.toMatch(/outcomeLabel\(outcome\)\s*,\s*privacy:\s*\.public/);
    }
  });

  it("matches signer-unavailable prefixes that exist in their producers", () => {
    const prefixes = classifierPrefixes("signerUnavailableClass");
    expect(prefixes.length).toBeGreaterThan(0);
    for (const prefix of prefixes) {
      expect(signing.includes(`"${prefix}`) || signerService.includes(`"${prefix}`), prefix).toBe(true);
    }
  });

  it("matches state-persistence prefixes that exist in their producer", () => {
    const prefixes = classifierPrefixes("statePersistenceClass");
    expect(prefixes.length).toBeGreaterThan(0);
    for (const prefix of prefixes) expect(signing, prefix).toContain(`"${prefix}`);
  });

  it("matches send-failure prefixes that exist in IPCClient.send", () => {
    for (const prefix of ["send() errno=", "short write:", "envelope body is not valid utf-8"]) {
      expect(ipcClient, prefix).toContain(`"${prefix}`);
      expect(dispatcher, prefix).toContain(`"${prefix}`);
    }
  });
});
