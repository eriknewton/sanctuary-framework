/**
 * Castle Wall macOS diagnostic-label privacy pins.
 *
 * The macOS extension logs its audit-drop and transport-loss probes through
 * unified logging (`os.Logger`). Unified logging redacts every dynamic string
 * interpolation to `<private>` unless the call site marks it
 * `privacy: .public`. On a production host that redaction erased the one
 * field each probe exists to carry (which signing error, which trigger, which
 * transport error), so a drill could count drops but never tell their causes
 * apart.
 *
 * The labels pinned public here are key-material-free by construction
 * (`signingErrorLabel` and the transport-error descriptions name an error
 * class, never a payload or key). `outcomeLabel` is pinned the other way: it
 * carries the matched rule id, and policy shape stays redacted (AGENTS.md
 * MUST-NEVER 7).
 *
 * Must match the comment on `signingErrorLabel` in
 * `castle-wall-macos/Sources/CastleWallFilter/ExtensionDispatcher.swift`.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const DISPATCHER = resolve(
  __dirname,
  "../../../castle-wall-macos/Sources/CastleWallFilter/ExtensionDispatcher.swift",
);

const source = readFileSync(DISPATCHER, "utf8");

/** Each probe's prefix and the interpolations that must be public on it. */
const PUBLIC_PINS: ReadonlyArray<{ probe: string; fragments: readonly string[] }> = [
  {
    probe: "path=signing-failure",
    fragments: ["reason=\\(Self.signingErrorLabel(error), privacy: .public)"],
  },
  {
    probe: "path=availability-signing-failure",
    fragments: [
      "trigger=\\(trigger, privacy: .public)",
      "reason=\\(Self.signingErrorLabel(error), privacy: .public)",
    ],
  },
  {
    probe: "path=disconnected-dispatcher",
    fragments: ["connection_state=\\(String(describing: state), privacy: .public)"],
  },
  {
    probe: "transport dropped; scheduling reconnect",
    fragments: ["reason=\\(String(describing: error), privacy: .public)"],
  },
  {
    probe: "reconnect scheduled in",
    fragments: ["\\(delayText, privacy: .public)", "reason=\\(reason, privacy: .public)"],
  },
  {
    probe: "verdict notifications while state=",
    fragments: ["state=\\(String(describing: state), privacy: .public)"],
  },
  {
    probe: "send failed: sendFailed",
    fragments: ["reason=\\(reason, privacy: .public)"],
  },
];

/** Every source line that contains the probe text. */
function linesWith(probe: string): string[] {
  return source.split("\n").filter((line) => line.includes(probe));
}

describe("castle-wall macOS diagnostic log privacy", () => {
  for (const { probe, fragments } of PUBLIC_PINS) {
    it(`marks the ${probe} labels public`, () => {
      const lines = linesWith(probe);
      // A probe that disappears would make the fragment checks vacuous.
      expect(lines.length).toBeGreaterThan(0);
      for (const line of lines) {
        for (const fragment of fragments) {
          expect(line).toContain(fragment);
        }
      }
    });
  }

  it("keeps the outcome label, which carries the rule id, redacted", () => {
    const sites = source.split("\n").filter((line) => line.includes("Self.outcomeLabel(outcome)"));
    expect(sites.length).toBeGreaterThan(0);
    for (const line of sites) {
      expect(line).not.toMatch(/outcomeLabel\(outcome\)\s*,\s*privacy:\s*\.public/);
    }
  });
});
