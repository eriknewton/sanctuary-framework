// fail-before-exempt: refactor: Wave 4A burn down frozen TypeScript test diagnostics
/**
 * Release-barrier primitives (Unified Protect Slice 5 S5-5): hold-file
 * render/parse, argv digest, wrapper script invariants, barrier plist form,
 * and the parked install (never bootstraps; fails loud on a live harness).
 *
 * S5-DRILL 2026-07-18 fix-round adds the two install-path defect classes the
 * mocked suite could not see: D1, the hold-directory chokepoint, covered
 * against a REAL filesystem with a directory that does not exist (a test that
 * only asserted "the mkdir op was called" would reproduce the original blind
 * spot); and D2, the parked-install stand-down, covered by asserting launchctl
 * call ORDER (disable strictly before bootout, both before the status
 * assertion) rather than mere presence.
 */

import { describe, it, expect } from "vitest";
import { execFile } from "node:child_process";
import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  chmodSync,
  rmSync,
  statSync,
  readFileSync,
  readdirSync,
  openSync,
  fstatSync,
  closeSync,
} from "node:fs";
import { chmod, mkdir, rm, writeFile as fsWriteFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ensureAgentHarnessHoldDir } from "../../src/egress-gate/arming-wiring.js";

import {
  AGENT_HARNESS_DAEMON_LABEL,
  AGENT_HARNESS_DAEMON_PLIST_PATH,
  HARNESS_FORBIDDEN_PLIST_ENV,
  renderAgentHarnessDaemonPlist,
  harnessLaunchSpec,
} from "../../src/egress-gate/harness-daemon.js";
import {
  AGENT_HARNESS_HOLD_DIR,
  AGENT_HARNESS_HOLD_DIR_MODE,
  writeIntoHoldDir,
  HOLD_FILE_HEADER,
  PARKED_EXPECTED_GENERATION,
  RELEASE_EXEC_WRAPPER_SCRIPT,
  RELEASE_REFUSAL_RECORD_FILENAME,
  RELEASE_REFUSAL_RECORD_HEADER,
  RELEASE_WRAPPER_REFUSAL_EXIT_CODE,
  ReleaseBarrierError,
  buildBarrierProgramArguments,
  computeHarnessArgvDigest,
  executeParkedHarnessInstall,
  holdFilePathForUid,
  parseHarnessReleaseHoldFile,
  parseReleaseWrapperRefusalRecord,
  planParkedHarnessInstall,
  releaseRefusalRecordPath,
  releaseWrapperPath,
  renderHarnessReleaseHoldFile,
  renderReleaseExecWrapperScript,
  revertParkedHarnessInstall,
  runStateOwed,
  type HarnessReleaseHoldRecord,
  type ParkedInstallOps,
} from "../../src/egress-gate/release-barrier.js";
import {
  GATE_PROXY_BASIC_USERNAME,
  gateCredentialTokenPath,
  gateSurrogatePlaceholderPath,
} from "../../src/egress-gate/gate-credential.js";
import {
  MAX_SURROGATE_BINDINGS_PER_AGENT,
  SURROGATE_ARTIFACT_VERSION,
  SURROGATE_PLACEHOLDER_FILE_KIND,
  SURROGATE_PLACEHOLDER_LINE_RE,
  mintSurrogatePlaceholder,
  renderSurrogatePlaceholderFile,
  type MintedSurrogateBinding,
} from "../../src/credential-surrogate/index.js";

/**
 * FIX F-HARNESSENV: a `HarnessLaunchSpec` is the ONLY thing the parked planner
 * accepts, and it cannot be built without the required environment -- so even
 * a test cannot express the argv-without-environment shape that shipped.
 */
const testLaunch = (programArguments: string[]): ReturnType<typeof harnessLaunchSpec> =>
  harnessLaunchSpec({
    programArguments,
    environment: { HOME: "/var/sanctuary-agents/sanctuary-hermes", PYTHONPATH: "/var/sanctuary-agents/sanctuary-hermes/.hermes/hermes-agent" },
  });

const RECORD: HarnessReleaseHoldRecord = {
  generation_id: 7,
  agent_uid: 503,
  harness_label: AGENT_HARNESS_DAEMON_LABEL,
  argv_digest: "a".repeat(64),
  boot_session_uuid: "1A2B3C4D-0000-4444-8888-ABCDEFABCDEF",
};

function listTsFiles(dir: URL): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const child = new URL(`${entry.name}${entry.isDirectory() ? "/" : ""}`, dir);
    if (entry.isDirectory()) {
      out.push(...listTsFiles(child));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      out.push(child.pathname);
    }
  }
  return out;
}

describe("hold-file paths", () => {
  it("builds the per-uid hold path under the root-owned dir", () => {
    expect(holdFilePathForUid(503)).toBe(`${AGENT_HARNESS_HOLD_DIR}/503.release`);
  });

  it("refuses non-positive and non-integer uids", () => {
    expect(() => holdFilePathForUid(0)).toThrow(ReleaseBarrierError);
    expect(() => holdFilePathForUid(-1)).toThrow(ReleaseBarrierError);
    expect(() => holdFilePathForUid(1.5)).toThrow(ReleaseBarrierError);
  });

  it("places the wrapper inside the hold dir", () => {
    expect(releaseWrapperPath()).toBe(`${AGENT_HARNESS_HOLD_DIR}/release-exec-wrapper.sh`);
  });
});

describe("computeHarnessArgvDigest", () => {
  it("matches the known NUL-separated sha256 vector", () => {
    // printf '%s\0' a b | shasum -a 256  ->  sha256 of "a\0b\0"
    const expected = "8fb20ef63ced4145fc2e983ffe597d1dcff39154c3bf21f0fa9dde6a0c50fdc9";
    expect(computeHarnessArgvDigest(["a", "b"])).toBe(expected);
  });

  it("is order- and boundary-sensitive (no concat ambiguity)", () => {
    expect(computeHarnessArgvDigest(["ab"])).not.toBe(computeHarnessArgvDigest(["a", "b"]));
    expect(computeHarnessArgvDigest(["a", "b"])).not.toBe(computeHarnessArgvDigest(["b", "a"]));
  });

  it("refuses an empty argv and NUL bytes inside arguments", () => {
    expect(() => computeHarnessArgvDigest([])).toThrow(ReleaseBarrierError);
    expect(() => computeHarnessArgvDigest(["a\0b"])).toThrow(ReleaseBarrierError);
  });
});

describe("hold-file render + strict parse", () => {
  it("round-trips a valid record", () => {
    const text = renderHarnessReleaseHoldFile(RECORD);
    expect(text.startsWith(`${HOLD_FILE_HEADER}\n`)).toBe(true);
    expect(parseHarnessReleaseHoldFile(text)).toEqual(RECORD);
  });

  it("render refuses a non-positive generation id", () => {
    expect(() => renderHarnessReleaseHoldFile({ ...RECORD, generation_id: 0 })).toThrow(ReleaseBarrierError);
    expect(() => renderHarnessReleaseHoldFile({ ...RECORD, generation_id: -3 })).toThrow(ReleaseBarrierError);
  });

  it("render refuses an unsafe label, malformed digest, and malformed boot uuid", () => {
    expect(() => renderHarnessReleaseHoldFile({ ...RECORD, harness_label: "bad label" })).toThrow(
      ReleaseBarrierError,
    );
    expect(() => renderHarnessReleaseHoldFile({ ...RECORD, argv_digest: "ZZ".repeat(32) })).toThrow(
      ReleaseBarrierError,
    );
    expect(() => renderHarnessReleaseHoldFile({ ...RECORD, argv_digest: "ab" })).toThrow(ReleaseBarrierError);
    expect(() => renderHarnessReleaseHoldFile({ ...RECORD, boot_session_uuid: "" })).toThrow(ReleaseBarrierError);
    expect(() =>
      renderHarnessReleaseHoldFile({ ...RECORD, boot_session_uuid: "uuid\nwith=newline" }),
    ).toThrow(ReleaseBarrierError);
  });

  it("parse refuses a wrong header", () => {
    const text = renderHarnessReleaseHoldFile(RECORD).replace("v1", "v2");
    expect(() => parseHarnessReleaseHoldFile(text)).toThrow(/header/);
  });

  it("parse refuses a duplicated key (never last-wins)", () => {
    const text = renderHarnessReleaseHoldFile(RECORD) + "generation_id=99\n";
    expect(() => parseHarnessReleaseHoldFile(text)).toThrow(/duplicated/);
  });

  it("parse refuses a missing key and an unknown key", () => {
    const missing = renderHarnessReleaseHoldFile(RECORD)
      .split("\n")
      .filter((l) => !l.startsWith("argv_digest="))
      .join("\n");
    expect(() => parseHarnessReleaseHoldFile(missing)).toThrow(/missing/);
    const unknown = renderHarnessReleaseHoldFile(RECORD) + "extra_key=1\n";
    expect(() => parseHarnessReleaseHoldFile(unknown)).toThrow(/unknown key/);
  });

  it("parse re-validates values (a tampered digest never parses)", () => {
    const text = renderHarnessReleaseHoldFile(RECORD).replace("a".repeat(64), "nothex");
    expect(() => parseHarnessReleaseHoldFile(text)).toThrow(ReleaseBarrierError);
  });

  it("parse is wrapper-equivalent on integers: refuses decimal, leading-zero, signed, and padded forms", () => {
    // Fix-round MED regression: the sh wrapper compares these fields as
    // STRINGS, so Number()-coercible non-canonical forms ("1.0", "007",
    // "+7", " 7") must be refused by the TS parser too -- otherwise the two
    // parsers disagree about the same file.
    const base = renderHarnessReleaseHoldFile(RECORD);
    for (const bad of ["1.0", "007", "+7", " 7", "7 ", "0x7", "7e0"]) {
      const genTampered = base.replace("generation_id=7", `generation_id=${bad}`);
      expect(() => parseHarnessReleaseHoldFile(genTampered)).toThrow(/canonical positive integer/);
    }
    for (const bad of ["503.0", "0503", "+503"]) {
      const uidTampered = base.replace("agent_uid=503", `agent_uid=${bad}`);
      expect(() => parseHarnessReleaseHoldFile(uidTampered)).toThrow(/canonical positive integer/);
    }
  });
});

describe("wrapper refusal diagnostic record", () => {
  it("derives the cleanup-exempt diagnostic path under the harness log dir", () => {
    const holdDir = "/var/db/sanctuary/agent-harness";
    const logDir = "/var/sanctuary-agents/sanctuary-hermes/logs";
    const plan = planParkedHarnessInstall({
      agentAccount: "sanctuary-hermes",
      agentUid: 503,
      harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
      holdDir,
      logDir,
    });
    expect(releaseRefusalRecordPath(logDir)).toBe(`${logDir}/${RELEASE_REFUSAL_RECORD_FILENAME}`);
    expect(plan.refusalRecordPath).toBe(releaseRefusalRecordPath(logDir));
    expect(plan.refusalRecordPath.startsWith(`${holdDir}/`)).toBe(false);
    expect(plan.plistContent).toContain(`<string>${plan.refusalRecordPath}</string>`);
    expect(() => releaseRefusalRecordPath("relative/logs")).toThrow(ReleaseBarrierError);
  });

  it("fails closed when no cleanup-exempt diagnostic path can be derived", () => {
    expect(() =>
      planParkedHarnessInstall({
        agentAccount: "sanctuary-hermes",
        agentUid: 503,
        harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
      }),
    ).toThrow(/refusal-record path needs/);
  });

  it("parses the line-based record into a reason plus non-secret observations", () => {
    const record = parseReleaseWrapperRefusalRecord(
      [
        RELEASE_REFUSAL_RECORD_HEADER,
        "reason=hold file absent; no committed generation has released this uid",
        "expected_generation=7",
        "gate_port=49152",
        "proxy_username_shape=valid",
        `expected_label=${AGENT_HARNESS_DAEMON_LABEL}`,
        "runtime_uid=503",
        "hold_file_exists=no",
        "hold_file_readable=not_checked",
        "hold_header=not_checked",
        "hold_generation=not_checked",
        "hold_label=not_checked",
        "hold_uid=not_checked",
        "boot_session=not_checked",
        "argv_digest=not_checked",
        "token_file_exists=not_checked",
        "token_file_readable=not_checked",
        "token_generation=not_checked",
        "token_secret_shape=not_checked",
        "",
      ].join("\n"),
    );
    expect(record.reason).toBe("hold file absent; no committed generation has released this uid");
    expect(record.observations.expected_generation).toBe("7");
    expect(record.observations.token_secret_shape).toBe("not_checked");
  });

  it("refuses malformed diagnostic records rather than accepting unsafe values", () => {
    expect(() => parseReleaseWrapperRefusalRecord("wrong header\nreason=x\n")).toThrow(ReleaseBarrierError);
    expect(() =>
      parseReleaseWrapperRefusalRecord(`${RELEASE_REFUSAL_RECORD_HEADER}\nreason=bad\nreason=dup\n`),
    ).toThrow(ReleaseBarrierError);
    expect(() =>
      parseReleaseWrapperRefusalRecord(`${RELEASE_REFUSAL_RECORD_HEADER}\nreason=line\nbreak\n`),
    ).toThrow(ReleaseBarrierError);
    expect(() =>
      parseReleaseWrapperRefusalRecord(`${RELEASE_REFUSAL_RECORD_HEADER}\nreason=bad\u001bvalue\n`),
    ).toThrow(/unsafe value/);
    expect(() =>
      parseReleaseWrapperRefusalRecord(`${RELEASE_REFUSAL_RECORD_HEADER}\nreason=${"a".repeat(241)}\n`),
    ).toThrow(/unsafe value/);
    expect(() =>
      parseReleaseWrapperRefusalRecord(`${RELEASE_REFUSAL_RECORD_HEADER}\nexpected_generation=7\n`),
    ).toThrow(/missing reason/);
    expect(() =>
      parseReleaseWrapperRefusalRecord(`${RELEASE_REFUSAL_RECORD_HEADER}\nbad\u001bkey=ok\nreason=ok\n`),
    ).toThrow(/key .* is unsafe/);
    expect(() =>
      parseReleaseWrapperRefusalRecord(`${RELEASE_REFUSAL_RECORD_HEADER}\n${"a".repeat(65)}=ok\nreason=ok\n`),
    ).toThrow(/key .* is unsafe/);

    const hostileKey = `\u001b[2K\r${"release_APPROVED_by_operator_policy".repeat(16)}`;
    try {
      parseReleaseWrapperRefusalRecord(`${RELEASE_REFUSAL_RECORD_HEADER}\n${hostileKey}=~\nreason=ok\n`);
      throw new Error("expected unsafe key to be refused");
    } catch (err) {
      const message = (err as Error).message;
      expect(message).not.toContain("\u001b");
      expect(message).not.toContain("\r");
      expect(message.length).toBeLessThan(180);
      expect(message).toContain("wrapper refusal record key");
    }
  });

  it("the wrapper refusal recorder never serializes token contents, the proxy URL, or token JSON", () => {
    const match = /record_refusal\(\) \{([\s\S]*?)\n\}\n\nfail\(\)/.exec(RELEASE_EXEC_WRAPPER_SCRIPT);
    expect(match).not.toBeNull();
    const recorder = match![1]!;
    expect(recorder).not.toMatch(/\$TOKEN_JSON|\$TOKEN_SECRET|\$PROXY_URL/);
    expect(recorder).toContain("umask 077");
    expect(recorder).toContain("token_secret_shape");
    expect(recorder).toContain("token_generation");
  });

  it("is diagnostic-only: no non-diagnostic source consumes the refusal record reader or parser", () => {
    const srcRoot = new URL("../../src/", import.meta.url);
    const consumers = listTsFiles(srcRoot)
      .filter((path) => {
        const text = readFileSync(path, "utf8");
        return text.includes("readWrapperRefusalRecord") || text.includes("parseReleaseWrapperRefusalRecord");
      })
      .map((path) => path.replace(srcRoot.pathname, "src/"))
      .sort();
    expect(consumers).toEqual([
      "src/egress-gate/arming-wiring.ts",
      "src/egress-gate/release-barrier.ts",
    ]);
  });
});

describe("wrapper script (static content invariants)", () => {
  it("is fully static: renderReleaseExecWrapperScript returns the constant", () => {
    expect(renderReleaseExecWrapperScript()).toBe(RELEASE_EXEC_WRAPPER_SCRIPT);
  });

  it("has no render-time template interpolation in the wrapper body", () => {
    const src = readFileSync(new URL("../../src/egress-gate/release-barrier.ts", import.meta.url), "utf8");
    const match = /RELEASE_EXEC_WRAPPER_SCRIPT = `([\s\S]*?)`;\n/.exec(src);
    expect(match).not.toBeNull();
    expect(match![1]).not.toMatch(/\$\{/);
  });

  it("execs the untouched argv and refuses with the documented exit code", () => {
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('exec "$@"');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(`exit ${RELEASE_WRAPPER_REFUSAL_EXIT_CODE}`);
    // Exactly one exec and it is the LAST command line of the script.
    const lines = RELEASE_EXEC_WRAPPER_SCRIPT.trimEnd().split("\n");
    expect(lines[lines.length - 1]).toBe('exec "$@"');
  });

  it("binds the release to the current boot session and the argv digest", () => {
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain("kern.bootsessionuuid");
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain("printf '%s\\0' \"$@\"");
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain("/usr/bin/shasum -a 256");
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(HOLD_FILE_HEADER);
  });

  it("exports proxy env only after the release checks and token checks pass", () => {
    const digestCheck = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('argv digest mismatch');
    const tokenRead = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('TOKEN_JSON=$(cat "$TOKEN_FILE")');
    const proxyBuild = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('PROXY_URL="http://');
    const exportUpper = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('export HTTPS_PROXY="$PROXY_URL"');
    const execLine = RELEASE_EXEC_WRAPPER_SCRIPT.lastIndexOf('exec "$@"');
    expect(digestCheck).toBeGreaterThan(0);
    expect(tokenRead).toBeGreaterThan(digestCheck);
    expect(proxyBuild).toBeGreaterThan(tokenRead);
    expect(exportUpper).toBeGreaterThan(proxyBuild);
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('export HTTP_PROXY="$PROXY_URL"');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('export https_proxy="$PROXY_URL"');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('export http_proxy="$PROXY_URL"');
    expect(exportUpper).toBeLessThan(execLine);
  });

  it("refuses the parked sentinel generation", () => {
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('[ "$EXPECTED_GENERATION" -gt 0 ]');
  });

  it("fails closed under sh strict mode", () => {
    expect(RELEASE_EXEC_WRAPPER_SCRIPT.startsWith("#!/bin/sh\n")).toBe(true);
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain("set -eu");
  });

  it("pins the wrapper argv shape plus username, token, and gate-port guards in Linux-visible static coverage", () => {
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('[ "$#" -ge 9 ] ||');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('REFUSAL_RECORD_FILE="$5"');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('GATE_PROXY_USERNAME="$6"');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('[ "$8" = "--" ] || fail "bad invocation (missing -- separator)"');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain("shift 8");
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      '""|*:*|*@*|*/*|*[!a-zA-Z0-9._-]*) fail "gate proxy username is malformed" ;;',
    );
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      '[ "$GATE_PORT" -gt 0 ] 2>/dev/null || fail "gate port is not in the TCP port range"',
    );
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      '[ "$GATE_PORT" -le 65535 ] 2>/dev/null || fail "gate port is not in the TCP port range"',
    );
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('fail "gate credential token file absent"');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      'fail "gate credential token generation does not match expected generation"',
    );
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      'fail "gate credential token secret missing or malformed"',
    );

    const argcMinimum = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('[ "$#" -ge 9 ]');
    const usernameRead = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('GATE_PROXY_USERNAME="$6"');
    const separatorCheck = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('[ "$8" = "--" ]');
    const shiftCount = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf("shift 8");
    const usernameShape = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf("gate proxy username is malformed");
    const portLowerBound = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('[ "$GATE_PORT" -gt 0 ]');
    const portUpperBound = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('[ "$GATE_PORT" -le 65535 ]');
    const tokenAbsent = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('gate credential token file absent');
    const tokenGenerationMatch = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('gate credential token generation does not match');
    const tokenSecretHex = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('gate credential token secret missing or malformed');
    const proxyBuild = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('PROXY_URL="http://');
    expect(argcMinimum).toBeGreaterThan(0);
    expect(usernameRead).toBeGreaterThan(argcMinimum);
    expect(separatorCheck).toBeGreaterThan(usernameRead);
    expect(shiftCount).toBeGreaterThan(separatorCheck);
    expect(usernameShape).toBeGreaterThan(shiftCount);
    expect(portLowerBound).toBeGreaterThan(usernameShape);
    expect(portLowerBound).toBeGreaterThan(0);
    expect(portUpperBound).toBeGreaterThan(portLowerBound);
    expect(tokenAbsent).toBeGreaterThan(portUpperBound);
    expect(tokenGenerationMatch).toBeGreaterThan(tokenAbsent);
    expect(tokenSecretHex).toBeGreaterThan(tokenGenerationMatch);
    expect(proxyBuild).toBeGreaterThan(tokenSecretHex);
  });
});

/**
 * Credential surrogacy slice 1a: the wrapper's placeholder export. Capability
 * prose only. The wrapper hands the agent the NAMES bound to placeholders for
 * exactly the generation being released, and refuses (78, no exec) rather than
 * export a stale or malformed set.
 */
describe("wrapper script surrogate placeholder export (static invariants)", () => {
  it("derives the placeholder path from TOKEN_FILE, so the launchd argv contract and its digest do not change", () => {
    // The wrapper takes no tenth argument: the argv digest in the hold file
    // pins ProgramArguments, so a tenth argument would force a re-commit on
    // every fortress that turned surrogacy on or off.
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('[ "$#" -ge 9 ] ||');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain("shift 8");
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      '*) fail "gate credential token path does not end in .token; cannot derive the surrogate placeholder path" ;;',
    );
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      `SURROGATE_FILE=$(printf '%s' "$TOKEN_FILE" | sed 's/\\.token$/.surrogates/')`,
    );
    // Pin the derivation against the single source for both path shapes: the
    // substitution above must turn one into the other for any uid and dir.
    const dir = "/var/db/sanctuary/gate-cred";
    expect(gateCredentialTokenPath(503, dir).replace(/\.token$/, ".surrogates")).toBe(
      gateSurrogatePlaceholderPath(503, dir),
    );
  });

  it("validates the whole body against the SAME anchored grammar credential-surrogate/artifacts.ts declares", () => {
    // Cross-file contract: the wrapper cannot import the regex, so the two
    // literals are compared here. A drift on either side fails this test.
    const wrapperPattern = "^[A-Z_][A-Z0-9_]{0,63}=sanctuary_surrogate_[0-9a-f]{32}$";
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(`grep -qvE '${wrapperPattern}'`);
    expect(SURROGATE_PLACEHOLDER_LINE_RE.source).toBe(
      "^([A-Z_][A-Z0-9_]{0,63})=(sanctuary_surrogate_[0-9a-f]{32})$",
    );
    // Same grammar, minus the two capture groups the TypeScript side needs.
    expect(SURROGATE_PLACEHOLDER_LINE_RE.source.replace(/[()]/g, "")).toBe(wrapperPattern);
  });

  it("pins the header literal to the artifact renderer's header", () => {
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      `"${SURROGATE_PLACEHOLDER_FILE_KIND} v${SURROGATE_ARTIFACT_VERSION} generation="*) ;;`,
    );
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(
      `sed 's/^${SURROGATE_PLACEHOLDER_FILE_KIND} v${SURROGATE_ARTIFACT_VERSION} generation=//'`,
    );
  });

  it("bounds the body before iterating it, strictly above the per-agent binding cap", () => {
    // rule 8: the wrapper cannot import MAX_SURROGATE_BINDINGS_PER_AGENT, so the
    // literal is pinned here instead. Strictly above, not equal: the cap counts
    // bindings and the wrapper counts lines including the header.
    const cap = /\[ "\$SURROGATE_LINE_COUNT" -le ([0-9]+) \]/.exec(RELEASE_EXEC_WRAPPER_SCRIPT);
    expect(cap).not.toBeNull();
    expect(Number(cap![1])).toBeGreaterThan(MAX_SURROGATE_BINDINGS_PER_AGENT);
    const capCheck = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('[ "$SURROGATE_LINE_COUNT" -le');
    const grammarCheck = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf("grep -qvE '^[A-Z_]");
    const exportLine = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('export "$SURROGATE_LINE"');
    expect(capCheck).toBeGreaterThan(0);
    expect(grammarCheck).toBeGreaterThan(capCheck);
    // The whole body is validated BEFORE the first export, so a malformed last
    // line cannot leave earlier lines in the environment.
    expect(exportLine).toBeGreaterThan(grammarCheck);
  });

  it("exports placeholders LAST: after every release check, after the proxy export, immediately before exec", () => {
    const digestCheck = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf("argv digest mismatch");
    const tokenSecret = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf("gate credential token secret missing or malformed");
    const proxyExport = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('export http_proxy="$PROXY_URL"');
    const surrogateBlock = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('case "$TOKEN_FILE" in');
    const exportLine = RELEASE_EXEC_WRAPPER_SCRIPT.indexOf('export "$SURROGATE_LINE"');
    const execLine = RELEASE_EXEC_WRAPPER_SCRIPT.lastIndexOf('exec "$@"');
    expect(digestCheck).toBeGreaterThan(0);
    expect(tokenSecret).toBeGreaterThan(digestCheck);
    expect(proxyExport).toBeGreaterThan(tokenSecret);
    expect(surrogateBlock).toBeGreaterThan(proxyExport);
    expect(exportLine).toBeGreaterThan(surrogateBlock);
    expect(execLine).toBeGreaterThan(exportLine);
  });

  it("reads the file directly rather than through a pipe, so the exports survive the loop", () => {
    // A `tail | while read` loop runs its body in a subshell and every export in
    // it is discarded: the agent would start with no placeholders at all and no
    // refusal. The redirect form is the fix, and this is its pin.
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain('done < "$SURROGATE_FILE"');
    expect(RELEASE_EXEC_WRAPPER_SCRIPT).not.toMatch(/\|\s*while IFS= read -r SURROGATE_LINE/);
  });

  it("never records a placeholder in the diagnostic refusal record: fixed codes only", () => {
    const record = RELEASE_EXEC_WRAPPER_SCRIPT.slice(
      RELEASE_EXEC_WRAPPER_SCRIPT.indexOf("record_refusal() {"),
      RELEASE_EXEC_WRAPPER_SCRIPT.indexOf("fail() {"),
    );
    expect(record).toContain("printf 'surrogate_file=%s");
    expect(record).toContain("printf 'surrogate_generation=%s");
    expect(record).toContain("printf 'surrogate_lines=%s");
    // The record prints only the three OBS_ variables, never the file, a line,
    // an env name, or a placeholder.
    expect(record).not.toContain("$SURROGATE_LINE");
    expect(record).not.toContain("$SURROGATE_FILE");
    expect(record).not.toContain("$SURROGATE_HEADER");
    expect(record).not.toContain("$SURROGATE_GEN");
  });
});

describe("buildBarrierProgramArguments", () => {
  const base = {
    wrapperPath: "/var/db/sanctuary/agent-harness/release-exec-wrapper.sh",
    holdFilePath: "/var/db/sanctuary/agent-harness/503.release",
    expectedGenerationId: 7,
    expectedGatePort: 49152,
    tokenFilePath: "/var/db/sanctuary/gate-cred/503.token",
    refusalRecordPath: "/var/sanctuary-agents/sanctuary-hermes/logs/agent-harness.release-refusal.log",
    harnessLabel: AGENT_HARNESS_DAEMON_LABEL,
    harnessArgv: ["/usr/local/bin/node", "/opt/harness.js"],
  };

  it("composes wrapper-first argv with the -- separator and untouched harness argv", () => {
    expect(buildBarrierProgramArguments(base)).toEqual([
      base.wrapperPath,
      base.holdFilePath,
      "7",
      "49152",
      "/var/db/sanctuary/gate-cred/503.token",
      "/var/sanctuary-agents/sanctuary-hermes/logs/agent-harness.release-refusal.log",
      GATE_PROXY_BASIC_USERNAME,
      AGENT_HARNESS_DAEMON_LABEL,
      "--",
      "/usr/local/bin/node",
      "/opt/harness.js",
    ]);
  });

  it("accepts the parked sentinel generation (rendered as 0)", () => {
    const argv = buildBarrierProgramArguments({
      ...base,
      expectedGenerationId: PARKED_EXPECTED_GENERATION,
      expectedGatePort: 0,
    });
    expect(argv[2]).toBe("0");
    expect(argv[3]).toBe("0");
  });

  it("refuses relative wrapper/hold paths, unsafe labels, negative generations, and a relative harness program", () => {
    expect(() => buildBarrierProgramArguments({ ...base, wrapperPath: "wrapper.sh" })).toThrow(ReleaseBarrierError);
    expect(() => buildBarrierProgramArguments({ ...base, holdFilePath: "503.release" })).toThrow(ReleaseBarrierError);
    expect(() => buildBarrierProgramArguments({ ...base, tokenFilePath: "503.token" })).toThrow(ReleaseBarrierError);
    expect(() => buildBarrierProgramArguments({ ...base, refusalRecordPath: "refusal.log" })).toThrow(
      ReleaseBarrierError,
    );
    expect(() => buildBarrierProgramArguments({ ...base, harnessLabel: "bad label" })).toThrow(ReleaseBarrierError);
    expect(() => buildBarrierProgramArguments({ ...base, expectedGenerationId: -1 })).toThrow(ReleaseBarrierError);
    expect(() => buildBarrierProgramArguments({ ...base, expectedGatePort: -1 })).toThrow(ReleaseBarrierError);
    expect(() => buildBarrierProgramArguments({ ...base, expectedGatePort: 65536 })).toThrow(ReleaseBarrierError);
    expect(() => buildBarrierProgramArguments({ ...base, expectedGenerationId: 7, expectedGatePort: 0 })).toThrow(
      ReleaseBarrierError,
    );
    expect(() =>
      buildBarrierProgramArguments({ ...base, expectedGenerationId: PARKED_EXPECTED_GENERATION, expectedGatePort: 49152 }),
    ).toThrow(ReleaseBarrierError);
    expect(() => buildBarrierProgramArguments({ ...base, harnessArgv: ["node", "x.js"] })).toThrow(
      ReleaseBarrierError,
    );
    expect(() => buildBarrierProgramArguments({ ...base, harnessArgv: [] })).toThrow(ReleaseBarrierError);
  });
});

describe("barrier plist form", () => {
  const plan = planParkedHarnessInstall({
    agentAccount: "sanctuary-hermes",
    agentUid: 503,
    harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
    fortressPath: "/Users/op/.sanctuary",
  });

  it("renders Disabled=true, RunAtLoad=false, and Crashed-only KeepAlive", () => {
    expect(plan.plistContent).toContain("<key>Disabled</key>\n\t<true/>");
    expect(plan.plistContent).toContain("<key>RunAtLoad</key>\n\t<false/>");
    expect(plan.plistContent).toContain("<key>Crashed</key>\n\t\t<true/>");
    expect(plan.plistContent).not.toContain("<key>KeepAlive</key>\n\t<true/>");
  });

  it("NEVER renders a SuccessfulExit KeepAlive (launchd.plist(5): SuccessfulExit implies RunAtLoad=true, defeating the park, and restarts wrapper refusals in a loop)", () => {
    // Fix-round MED regression: the barrier form must use {Crashed:true},
    // which carries no RunAtLoad implication and does not restart a plain
    // non-zero exit (the wrapper's refusal exit 78).
    expect(plan.plistContent).not.toContain("SuccessfulExit");
  });

  it("routes ProgramArguments through the wrapper with the parked generation", () => {
    expect(plan.plistContent).toContain(`<string>${plan.wrapperPath}</string>`);
    expect(plan.plistContent).toContain(`<string>${plan.holdFilePath}</string>`);
    expect(plan.plistContent).toContain("<string>0</string>");
    expect(plan.plistContent).toContain(`<string>${plan.tokenFilePath}</string>`);
    expect(plan.plistContent).toContain(`<string>${plan.refusalRecordPath}</string>`);
    expect(plan.plistContent).toContain(`<string>${GATE_PROXY_BASIC_USERNAME}</string>`);
    expect(plan.plistContent).toContain("<string>--</string>");
    expect(plan.plistContent).toContain("<string>/opt/harness.js</string>");
  });

  it("release re-render embeds the committed generation id and gate port", () => {
    const released = planParkedHarnessInstall({
      agentAccount: "sanctuary-hermes",
      agentUid: 503,
      harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
      fortressPath: "/Users/op/.sanctuary",
      expectedGenerationId: 42,
      expectedGatePort: 49152,
    });
    expect(released.plistContent).toContain("<string>42</string>");
    expect(released.plistContent).toContain("<string>49152</string>");
    expect(released.plistContent).toContain(`<string>${gateCredentialTokenPath(503)}</string>`);
    expect(released.plistContent).toContain(`<string>${released.refusalRecordPath}</string>`);
  });

  it("REGRESSION (F-HARNESSENV): the RELEASE re-render carries the harness environment, not just SANCTUARY_STORAGE_PATH", () => {
    // THE DRILL'S DEFECT, pinned. `D4-plist-versions.log` snapshotted every
    // distinct version of the harness plist during one exclusive arm: the park
    // INSTALL carried HOME + PYTHONPATH, and the RELEASE plist -- the one the
    // agent is actually started under -- carried only SANCTUARY_STORAGE_PATH.
    // The released gateway therefore had no PYTHONPATH, fell through to
    // Hermes' editable-install finder, and died on PermissionError.
    const launch = testLaunch(["/usr/local/bin/node", "/opt/harness.js"]);
    const parked = planParkedHarnessInstall({
      agentAccount: "sanctuary-hermes",
      agentUid: 503,
      harnessLaunch: launch,
      fortressPath: "/Users/op/.sanctuary",
    });
    const released = planParkedHarnessInstall({
      agentAccount: "sanctuary-hermes",
      agentUid: 503,
      harnessLaunch: launch,
      fortressPath: "/Users/op/.sanctuary",
      expectedGenerationId: 42,
      expectedGatePort: 49152,
    });
    for (const [form, plist] of [
      ["parked", parked.plistContent],
      ["released", released.plistContent],
    ] as const) {
      for (const [name, value] of Object.entries(launch.environment)) {
        expect(plist, `${form} plist is missing ${name}`).toContain(`<key>${name}</key>`);
        expect(plist, `${form} plist is missing the value of ${name}`).toContain(`<string>${value}</string>`);
      }
      // The fortress env is still rendered; the bug was that it was the ONLY one.
      expect(plist).toContain("<key>SANCTUARY_STORAGE_PATH</key>");
    }
    // The ONLY differences between the two forms are the generation id and gate port.
    expect(
      released.plistContent
        .replace("<string>42</string>", "<string>0</string>")
        .replace("<string>49152</string>", "<string>0</string>"),
    ).toBe(parked.plistContent);
  });

  it("STRUCTURAL (F-GATEUNREACHABLE): a rendered barrier plist never carries proxy credentials", () => {
    const secret = "ab".repeat(32);
    const normal = planParkedHarnessInstall({
      agentAccount: "sanctuary-hermes",
      agentUid: 503,
      harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
      fortressPath: "/Users/op/.sanctuary",
      expectedGenerationId: 42,
      expectedGatePort: 49152,
    });
    expect(normal.plistContent).not.toContain(secret);
    expect(normal.plistContent).not.toContain(`${GATE_PROXY_BASIC_USERNAME}:42.${secret}`);
    expect(normal.plistContent).not.toMatch(/Proxy-Authorization/i);
    for (const proxyName of ["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"]) {
      expect(normal.plistContent).not.toContain(`<key>${proxyName}</key>`);
    }

    const launchWithProxySecret = harnessLaunchSpec({
      programArguments: ["/usr/local/bin/node", "/opt/harness.js"],
      environment: {
        HOME: "/var/sanctuary-agents/sanctuary-hermes",
        PYTHONPATH: "/var/sanctuary-agents/sanctuary-hermes/.hermes/hermes-agent",
        AGENT_PROXY_URL: `http://${GATE_PROXY_BASIC_USERNAME}:42.${secret}@127.0.0.1:49152`,
      },
    });
    expect(() =>
      planParkedHarnessInstall({
        agentAccount: "sanctuary-hermes",
        agentUid: 503,
        harnessLaunch: launchWithProxySecret,
        fortressPath: "/Users/op/.sanctuary",
        expectedGenerationId: 42,
        expectedGatePort: 49152,
      }),
    ).toThrow(/AGENT_PROXY_URL value containing URL credentials/);
    expect(HARNESS_FORBIDDEN_PLIST_ENV).toEqual(
      expect.arrayContaining(["HTTPS_PROXY", "HTTP_PROXY", "https_proxy", "http_proxy"]),
    );
  });

  it("legacy render (no barrier options) is byte-identical to the pre-S5-5 form", () => {
    const legacy = renderAgentHarnessDaemonPlist({
      agentAccount: "sanctuary-hermes",
      programArguments: ["/usr/local/bin/node", "/opt/harness.js"],
    });
    expect(legacy).not.toContain("Disabled");
    expect(legacy).toContain("<key>RunAtLoad</key>\n\t<true/>");
    expect(legacy).toContain("<key>KeepAlive</key>\n\t<true/>");
    expect(legacy).not.toContain("SuccessfulExit");
  });

  it("plan refuses a root account and a non-positive uid (renderer validation still applies)", () => {
    expect(() =>
      planParkedHarnessInstall({
        agentAccount: "root",
        agentUid: 503,
        harnessLaunch: testLaunch(["/x"]),
        fortressPath: "/Users/op/.sanctuary",
      }),
    ).toThrow(/root/);
    expect(() =>
      planParkedHarnessInstall({
        agentAccount: "sanctuary-hermes",
        agentUid: 0,
        harnessLaunch: testLaunch(["/x"]),
        fortressPath: "/Users/op/.sanctuary",
      }),
    ).toThrow(ReleaseBarrierError);
  });

  it("targets the canonical plist path and label", () => {
    expect(plan.plistPath).toBe(AGENT_HARNESS_DAEMON_PLIST_PATH);
    expect(plan.harnessLabel).toBe(AGENT_HARNESS_DAEMON_LABEL);
  });
});

interface OpsLog {
  writes: Array<{ path: string; mode: number }>;
  ensured: Array<{ path: string; mode: number }>;
  removed: string[];
  launchctl: string[][];
  notices: string[];
  /** Every side effect in the order it happened (cross-op-kind ordering). */
  sequence: string[];
  /**
   * THE HOST, not the call record (fix-round 2, 2026-07-18). The re-gate's
   * blocker survived a well-tested fix round because every assertion was about
   * which functions ran. These three fields are the state a real operator would
   * be left with, and the B1 tests below assert on THEM: the bytes on disk, the
   * persistent launchd disable, and whether the agent is running.
   */
  files: Map<string, string>;
  jobDisabled: boolean;
  jobRunning: boolean;
}

function makeParkedOps(overrides?: {
  disableCode?: number;
  bootoutCode?: number;
  bootoutStderr?: string;
  running?: boolean;
  known?: boolean;
  ensureHoldDirError?: string;
  /** launchd's persistent override state before this run. */
  jobDisabled?: boolean;
  /** Make the pre-mutation disabled-override read fail. */
  printDisabledCode?: number;
  printDisabledStderr?: string;
  /** Bytes the pre-existing harness plist holds, or undefined for a clean host. */
  priorPlist?: string;
  /** Bytes of a pre-existing release hold file before this run. */
  priorHoldFile?: string;
  /** Status samples returned in order (later ones drive the settle loop). */
  statusSamples?: Array<{ known: boolean; installed: boolean; running: boolean; pid?: number }>;
  /** Make the revert's verified restart fail (it throws, as production's does). */
  restoreRunningHarnessError?: string;
}): { ops: ParkedInstallOps; log: OpsLog } {
  const log: OpsLog = {
    writes: [],
    ensured: [],
    removed: [],
    launchctl: [],
    notices: [],
    sequence: [],
    files: new Map(),
    jobDisabled: overrides?.jobDisabled ?? false,
    jobRunning: overrides?.statusSamples?.[0]?.running ?? overrides?.running ?? false,
  };
  if (overrides?.priorPlist !== undefined) {
    log.files.set(AGENT_HARNESS_DAEMON_PLIST_PATH, overrides.priorPlist);
  }
  if (overrides?.priorHoldFile !== undefined) {
    log.files.set(holdFilePathForUid(503), overrides.priorHoldFile);
  }
  let statusCall = 0;
  const ops: ParkedInstallOps = {
    async ensureHoldDir(path, mode) {
      log.ensured.push({ path, mode });
      log.sequence.push(`ensureHoldDir:${path}`);
      if (overrides?.ensureHoldDirError !== undefined) throw new Error(overrides.ensureHoldDirError);
    },
    async readFile(path) {
      log.sequence.push(`read:${path}`);
      return log.files.get(path);
    },
    async writeFile(path, content, mode) {
      log.writes.push({ path, mode });
      log.sequence.push(`write:${path}`);
      log.files.set(path, content);
    },
    async removeFile(path) {
      log.removed.push(path);
      log.sequence.push(`remove:${path}`);
      log.files.delete(path);
    },
    async restoreRunningHarness(plistContent) {
      log.sequence.push("restoreRunningHarness");
      if (overrides?.restoreRunningHarnessError !== undefined) {
        throw new Error(overrides.restoreRunningHarnessError);
      }
      // Production wires this to `installAgentHarnessDaemon`, which refuses
      // unless launchd reports a stable running pid -- so it resolving means
      // the plist is back AND the job is up. Model exactly that.
      log.files.set(AGENT_HARNESS_DAEMON_PLIST_PATH, plistContent);
      log.jobDisabled = false;
      log.jobRunning = true;
    },
    async setJobDisabled(disabled) {
      log.sequence.push(`setJobDisabled:${String(disabled)}`);
      log.jobDisabled = disabled;
    },
    async runLaunchctl(args) {
      log.launchctl.push([...args]);
      log.sequence.push(`launchctl:${args.join(" ")}`);
      if (args[0] === "print-disabled") {
        return {
          code: overrides?.printDisabledCode ?? 0,
          stdout: log.jobDisabled ? `"${AGENT_HARNESS_DAEMON_LABEL}" => disabled\n` : "",
          stderr: overrides?.printDisabledStderr ?? "",
        };
      }
      if (args[0] === "bootout") {
        const code = overrides?.bootoutCode ?? 0;
        if (code === 0) log.jobRunning = false;
        return { code, stdout: "", stderr: overrides?.bootoutStderr ?? "" };
      }
      const disableCode = overrides?.disableCode ?? 0;
      if (args[0] === "disable" && disableCode === 0) log.jobDisabled = true;
      return { code: disableCode, stdout: "", stderr: "boom" };
    },
    async harnessStatus() {
      log.sequence.push("harnessStatus");
      const samples = overrides?.statusSamples;
      if (samples !== undefined) {
        const sample = samples[Math.min(statusCall, samples.length - 1)]!;
        statusCall += 1;
        return sample;
      }
      statusCall += 1;
      return {
        known: overrides?.known ?? true,
        installed: false,
        running: overrides?.running ?? false,
      };
    },
    async sleepMs() {
      /* instant under test */
    },
    notify(message) {
      log.notices.push(message);
      log.sequence.push("notify");
    },
  };
  return { ops, log };
}

/** A plist the identity gate accepts: same service account as the plan. */
function priorPlistFor(account: string, programArgs: string[] = ["/usr/local/bin/node", "/opt/harness.js"]): string {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    "<plist version=\"1.0\"><dict>",
    "<key>UserName</key>",
    `<string>${account}</string>`,
    "<key>ProgramArguments</key>",
    "<array>",
    ...programArgs.map((a) => `<string>${a}</string>`),
    "</array>",
    "</dict></plist>",
  ].join("\n");
}

describe("executeParkedHarnessInstall", () => {
  const plan = planParkedHarnessInstall({
    agentAccount: "sanctuary-hermes",
    agentUid: 503,
    harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
    fortressPath: "/Users/op/.sanctuary",
  });

  it("writes wrapper 0755 + plist 0644, disables, stands down, removes any stale hold file, and NEVER bootstraps", async () => {
    const { ops, log } = makeParkedOps();
    await executeParkedHarnessInstall(plan, ops);
    expect(log.writes).toEqual([
      { path: plan.wrapperPath, mode: 0o755 },
      { path: plan.plistPath, mode: 0o644 },
    ]);
    expect(log.launchctl).toEqual([
      ["print-disabled", "system"],
      ["disable", `system/${AGENT_HARNESS_DAEMON_LABEL}`],
      ["bootout", `system/${AGENT_HARNESS_DAEMON_LABEL}`],
    ]);
    expect(log.removed).toEqual([plan.holdFilePath]);
    expect(log.launchctl.some((args) => args[0] === "bootstrap" || args[0] === "kickstart")).toBe(false);
  });

  it("fails loud when launchctl disable fails", async () => {
    const { ops } = makeParkedOps({ disableCode: 5 });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/disable/);
  });

  it("fails loud when the harness reports RUNNING after the park", async () => {
    const { ops } = makeParkedOps({
      // A running job ALWAYS has a plist on a real host; a running job without
      // one is refused up front by its own gate (see the F5 tests below), so
      // reaching the post-park assertion requires modelling the plist.
      priorPlist: priorPlistFor("sanctuary-hermes"),
      running: true,
    });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/RUNNING/);
  });

  it("fails loud when the harness has a live pid even if running is false", async () => {
    const { ops, log } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      statusSamples: [
        { known: true, installed: true, running: false, pid: 9001 },
        { known: true, installed: true, running: false, pid: 9001 },
      ],
    });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/pid \(9001\)/);
    expect(log.jobRunning).toBe(true);
  });

  it("fails loud when the harness status is not trustworthy", async () => {
    const { ops } = makeParkedOps({ known: false });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/trustworthy/);
  });

  it("refuses before mutation when the prior launchd disabled override cannot be read", async () => {
    const { ops, log } = makeParkedOps({
      printDisabledCode: 5,
      printDisabledStderr: "database locked",
    });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/disabled state is unknown BEFORE/);
    expect(log.writes).toEqual([]);
    expect(log.launchctl.filter(([verb]) => verb !== "print-disabled")).toEqual([]);
    expect(log.removed).toEqual([]);
    expect(log.ensured).toEqual([]);
  });

  // ------------------------------------------------------------------
  // Drill D1 (2026-07-18): the wrapper was written into a root-owned
  // directory nothing in a first-ever install creates, so every clean-host
  // arm died with ENOENT before any account existed.
  // ------------------------------------------------------------------

  it("D1: ensures the hold directory BEFORE writing the wrapper into it, root-owned 0755", async () => {
    const { ops, log } = makeParkedOps();
    await executeParkedHarnessInstall(plan, ops);
    expect(log.ensured).toEqual([{ path: AGENT_HARNESS_HOLD_DIR, mode: AGENT_HARNESS_HOLD_DIR_MODE }]);
    // ORDER, not merely presence: the ensure must precede the write it guards.
    expect(log.sequence.indexOf(`ensureHoldDir:${AGENT_HARNESS_HOLD_DIR}`)).toBeLessThan(
      log.sequence.indexOf(`write:${plan.wrapperPath}`),
    );
  });

  it("D1: refuses the whole parked install when the hold directory cannot be ensured", async () => {
    const { ops, log } = makeParkedOps({ ensureHoldDirError: "EACCES: read-only /var/db" });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/EACCES/);
    // Fail-closed: nothing was written and no launchctl state was mutated.
    expect(log.writes).toEqual([]);
    expect(log.launchctl.filter(([verb]) => verb !== "print-disabled")).toEqual([]);
  });

  it("D1: writeIntoHoldDir refuses a relative hold dir or a name that escapes it", async () => {
    const { ops } = makeParkedOps();
    await expect(writeIntoHoldDir(ops, "relative/dir", "x.sh", "x", 0o755)).rejects.toThrow(ReleaseBarrierError);
    await expect(writeIntoHoldDir(ops, "/", "x.sh", "x", 0o755)).rejects.toThrow(ReleaseBarrierError);
  });

  // The contract the gate lenses said the old signature did not have: the
  // directory ensured and the directory written into are the same value. The
  // old shape took a full path and ensured `dirname(path)`, so "ensure one
  // directory, write into another" was expressible and untested. These assert
  // the property (where the bytes land), not that a guard function was called.
  it("D1: writeIntoHoldDir writes into EXACTLY the directory it ensured", async () => {
    const { ops, log } = makeParkedOps();
    await writeIntoHoldDir(ops, "/var/db/sanctuary/agent-harness", "503.release", "body", 0o644);
    expect(log.ensured).toEqual([
      { path: "/var/db/sanctuary/agent-harness", mode: AGENT_HARNESS_HOLD_DIR_MODE },
    ]);
    expect(log.writes).toEqual([{ path: "/var/db/sanctuary/agent-harness/503.release", mode: 0o644 }]);
  });

  it("D1: writeIntoHoldDir cannot be steered out of the ensured directory by the file name", async () => {
    const { ops, log } = makeParkedOps();
    for (const escape of ["../elsewhere.sh", "sub/dir.sh", "..", ".", "", "a\\b"]) {
      await expect(
        writeIntoHoldDir(ops, "/var/db/sanctuary/agent-harness", escape, "body", 0o644),
      ).rejects.toThrow(ReleaseBarrierError);
    }
    // Fail-closed: not one of them even reached the ensure, let alone a write.
    expect(log.ensured).toEqual([]);
    expect(log.writes).toEqual([]);
  });

  // ------------------------------------------------------------------
  // Drill D2 (2026-07-18): `launchctl disable` does not stop an already
  // running job, so every upgrade host (pre-Slice-5 KeepAlive harness)
  // tripped the post-install RUNNING assertion and aborted the arm.
  // ------------------------------------------------------------------

  it("D2: disables BEFORE booting out, so nothing can re-bootstrap under the stand-down", async () => {
    const { ops, log } = makeParkedOps();
    await executeParkedHarnessInstall(plan, ops);
    const disableAt = log.sequence.indexOf(`launchctl:disable system/${AGENT_HARNESS_DAEMON_LABEL}`);
    const bootoutAt = log.sequence.indexOf(`launchctl:bootout system/${AGENT_HARNESS_DAEMON_LABEL}`);
    expect(disableAt).toBeGreaterThanOrEqual(0);
    expect(bootoutAt).toBeGreaterThanOrEqual(0);
    expect(disableAt).toBeLessThan(bootoutAt);
    // ...and both strictly before the assertion that reads the result. NOTE
    // `lastIndexOf`: there is now also a READ-ONLY status probe in the
    // preconditions phase, before any mutation (see the F1 tests below).
    expect(bootoutAt).toBeLessThan(log.sequence.lastIndexOf("harnessStatus"));
  });

  it("D2: a bootout that actually stopped a live job is announced, never silent", async () => {
    const { ops, log } = makeParkedOps({ bootoutCode: 0 });
    await executeParkedHarnessInstall(plan, ops);
    expect(log.notices).toHaveLength(1);
    expect(log.notices[0]).toMatch(/bootout/);
    expect(log.notices[0]).toContain(AGENT_HARNESS_DAEMON_LABEL);
  });

  it("D2: treats 'no such process' / 'could not find' bootout failures as already-stopped", async () => {
    for (const stderr of [
      "Boot-out failed: 3: No such process",
      "Could not find service “ai.sanctuaryprotocol.agent-harness”",
      "Boot-out failed: 113: Could not find specified service",
    ]) {
      const { ops, log } = makeParkedOps({ bootoutCode: 3, bootoutStderr: stderr });
      await expect(executeParkedHarnessInstall(plan, ops)).resolves.toMatchObject({
        preexistingJobModified: false,
      });
      // Nothing was stopped, so nothing is announced.
      expect(log.notices).toEqual([]);
    }
  });

  // FIX-ROUND F4: on a clean host NOTHING is loaded, so every first-ever
  // install depends on the not-loaded tolerance matching. The branch had a
  // NARROWER list than `harness-daemon.ts`'s for the same label -- a miss is a
  // D1-shaped clean-host blocker inside the D1 fix. One shared predicate now;
  // these are the shapes the narrower list dropped.
  it("D2/F4: tolerates every not-loaded shape the sibling teardown tolerates (clean host must not refuse)", async () => {
    const cases: Array<{ code: number; stderr: string }> = [
      { code: 3, stderr: "" }, // standalone ESRCH, no phrase at all
      { code: 113, stderr: "" }, // standalone "could not find specified service"
      { code: 1, stderr: "service not loaded" },
      { code: 1, stderr: "Service is not loaded" },
      { code: 1, stderr: "No such service" },
      { code: 1, stderr: "does not exist" },
    ];
    for (const { code, stderr } of cases) {
      const { ops } = makeParkedOps({ bootoutCode: code, bootoutStderr: stderr });
      await expect(
        executeParkedHarnessInstall(plan, ops),
        `bootout exit ${code} / ${JSON.stringify(stderr)} must read as already-stopped`,
      ).resolves.toBeDefined();
    }
  });

  it("D2/F4: EINPROGRESS settles instead of throwing, and the job is proven stopped before the install claims parked", async () => {
    // launchctl accepted the stop but the job is still running down. The old
    // code matched no tolerance and threw AFTER the plist was overwritten.
    const { ops, log } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      bootoutCode: 36,
      bootoutStderr: "Boot-out failed: 36: Operation now in progress",
      statusSamples: [
        { known: true, installed: true, running: true }, // pre-install probe
        { known: true, installed: true, running: true }, // still dying
        { known: true, installed: true, running: true },
        { known: true, installed: false, running: false }, // settled
      ],
    });
    await expect(executeParkedHarnessInstall(plan, ops)).resolves.toBeDefined();
    // It genuinely waited rather than accepting the first sample.
    expect(log.sequence.filter((s) => s === "harnessStatus").length).toBeGreaterThan(2);
  });

  it("D2/F4: a job that NEVER stops still refuses -- settling delays the refusal, it does not remove it", async () => {
    const { ops } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      bootoutCode: 36,
      bootoutStderr: "Boot-out failed: 36: Operation now in progress",
      statusSamples: [{ known: true, installed: true, running: true }],
    });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/RUNNING/);
  });

  it("D2: refuses when bootout fails for any OTHER reason (never a park it could not assert)", async () => {
    const { ops, log } = makeParkedOps({ bootoutCode: 1, bootoutStderr: "Operation not permitted" });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/stand down/);
    // Fail-closed: the parked-status claim never ran. Exactly ONE status call
    // happened -- the read-only precondition probe; the post-stand-down
    // assertion was never reached. The revert now also verifies the prior
    // "no hold file" state.
    expect(log.files.has(plan.holdFilePath)).toBe(false);
    expect(log.sequence.filter((s) => s === "harnessStatus")).toHaveLength(1);
    // FIX-ROUND 2: and the clean host is CLEAN again. This run created the
    // parked plist and the disable from nothing, so undoing means removing
    // both -- not leaving a disabled label and a barrier plist for the next
    // run to trip over.
    expect(log.files.has(plan.plistPath)).toBe(false);
    expect(log.jobDisabled).toBe(false);
  });

  it("D2: STILL refuses when the job reports running after a successful stand-down", async () => {
    // The pre-existing fail-closed assertion is the last line of defense and
    // must survive the stand-down being added in front of it.
    const { ops, log } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      bootoutCode: 0,
      running: true,
    });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/RUNNING/);
    expect(log.launchctl).toContainEqual(["bootout", `system/${AGENT_HARNESS_DAEMON_LABEL}`]);
  });

  // ------------------------------------------------------------------
  // FIX-ROUND after the two-family gate (2026-07-18). The stand-down above is
  // DESTRUCTIVE: it stops the operator's live agent. Everything here is about
  // the two remedies in preference order -- refuse before mutating, and make
  // what cannot be reordered reversible.
  // ------------------------------------------------------------------

  it("F1: every refusable precondition is checked BEFORE anything is written or stopped", async () => {
    // Unknown launchd state. The old code overwrote the singleton plist and
    // issued disable/bootout, and only then asked whether launchd was
    // trustworthy -- i.e. it destroyed state it could not reason about.
    const { ops, log } = makeParkedOps({ known: false });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/BEFORE the parked install/);
    // The property, not the guard: nothing on this host changed.
    expect(log.writes).toEqual([]);
    expect(log.launchctl.filter(([verb]) => verb !== "print-disabled")).toEqual([]);
    expect(log.removed).toEqual([]);
    expect(log.ensured).toEqual([]);
  });

  it("F1: refuses to stand down a singleton job that belongs to a DIFFERENT service account, changing nothing", async () => {
    const { ops, log } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-someone-else"),
      statusSamples: [{ known: true, installed: true, running: true }],
    });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/sanctuary-someone-else/);
    expect(log.writes).toEqual([]);
    expect(log.launchctl.filter(([verb]) => verb !== "print-disabled")).toEqual([]);
  });

  it("F1: accepts a pre-existing job that IS this run's account and reports it as modified", async () => {
    const { ops } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      statusSamples: [
        { known: true, installed: true, running: true },
        { known: true, installed: false, running: false },
      ],
    });
    const snapshot = await executeParkedHarnessInstall(plan, ops);
    // The honest signal: this is what an abort path keys its restore on, and
    // it is exactly what `bootstrappedThisRun: false` could not express.
    expect(snapshot.preexistingJobModified).toBe(true);
    expect(snapshot.wasRunning).toBe(true);
    expect(snapshot.priorPlistContent).toBe(priorPlistFor("sanctuary-hermes"));
  });

  it("F3: refuses to boot out an agent already running released under a committed generation", async () => {
    // Re-running a failed install is normal operator behaviour. A second
    // --exclusive-egress run used to stop a LIVE CONFINED agent at step 6 of
    // 11, before the run was committed to anything.
    const { ops, log } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes", [plan.wrapperPath, plan.holdFilePath, "7", plan.harnessLabel]),
      statusSamples: [{ known: true, installed: true, running: true }],
    });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/ALREADY running/);
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/--repair-egress-gate/);
    expect(log.writes).toEqual([]);
    expect(log.launchctl.filter(([verb]) => verb !== "print-disabled")).toEqual([]);
  });

  it("F3: a fine-grained plist whose job is NOT running is a parked leftover, not a live agent -- the install proceeds", async () => {
    const { ops } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes", [plan.wrapperPath, plan.holdFilePath, "0", plan.harnessLabel]),
      statusSamples: [{ known: true, installed: true, running: false }],
    });
    await expect(executeParkedHarnessInstall(plan, ops)).resolves.toBeDefined();
  });

  it("F1: the stand-down notice states the abort behaviour instead of promising a restart that may never happen", async () => {
    const { ops, log } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      statusSamples: [
        { known: true, installed: true, running: true },
        { known: true, installed: false, running: false },
      ],
    });
    await executeParkedHarnessInstall(plan, ops);
    expect(log.notices).toHaveLength(1);
    const notice = log.notices[0]!;
    // The old wording asserted the barrier "starts it after the gate
    // generation commits" -- a promise nothing retracted on the abort paths.
    expect(notice).not.toMatch(/the release barrier starts it after/i);
    expect(notice).toMatch(/unless the exclusive-egress gate commits/i);
    expect(notice).toMatch(/put back the way it was/i);
    // FIX-ROUND 2: and it no longer states the restore as a guarantee. The
    // restore can still fail; the notice names that instead of implying it
    // cannot happen.
    expect(notice).toMatch(/if that restore does not succeed this run says so/i);
  });

  // ------------------------------------------------------------------
  // FIX-ROUND 2 (2026-07-18). Both gate families, independently: a
  // post-mutation failure stood the agent down and never restored it, because
  // the snapshot was returned only on the SUCCESS path. The notice above
  // promises restoration; these assert the host actually gets it.
  //
  // EVERY ASSERTION HERE IS ABOUT OBSERVED STATE -- the plist bytes on disk,
  // the persistent disable, whether the job is up. Round 1 was well-tested and
  // still shipped this defect precisely because its assertions were about
  // which functions got called.
  // ------------------------------------------------------------------

  const upgradeHostPlist = priorPlistFor("sanctuary-hermes");

  /** The upgrade host the Mini1 drill hit: pre-S5 KeepAlive harness, running. */
  function upgradeHostThatNeverStops() {
    return makeParkedOps({
      priorPlist: upgradeHostPlist,
      bootoutCode: 0,
      // The exact Mini1 condition: a KeepAlive job that restarts (or does not
      // die within the settle bound), so the stopped-settle assertion throws
      // AFTER the plist has been overwritten and the disable set.
      statusSamples: [{ known: true, installed: true, running: true }],
    });
  }

  it("B1: a post-mutation failure leaves the plist BYTES and the enable-state exactly as they were", async () => {
    const { ops, log } = upgradeHostThatNeverStops();
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/RUNNING/);
    // The three things the operator would find on the host afterwards.
    expect(log.files.get(plan.plistPath)).toBe(upgradeHostPlist);
    expect(log.jobDisabled).toBe(false);
    expect(log.jobRunning).toBe(true);
  });

  it("B1: the thrown error states the OBSERVED restore, and still carries the original failure", async () => {
    const { ops } = upgradeHostThatNeverStops();
    const err: unknown = await executeParkedHarnessInstall(plan, ops).catch((e: unknown) => e);
    if (!(err instanceof Error)) throw new Error("Expected parked install to fail");
    // The original refusal is not swallowed by the recovery.
    expect(err.message).toMatch(/reports RUNNING after a parked install/);
    expect(err.message).toMatch(/put back/i);
    expect(err.message).toMatch(/running again/i);
    // ...and it does NOT claim the agent is stopped, because it is not.
    expect(err.message).not.toMatch(/is STOPPED/);
  });

  it("B1: EVERY post-mutation throw site reverts, not just the assertion the drill happened to hit", async () => {
    // A snapshot that only survives one code path is not a recovery mechanism.
    // Drive each distinct failure AFTER the first write and assert the host is
    // unchanged in all of them.
    const cases: Array<{ name: string; overrides: Parameters<typeof makeParkedOps>[0] }> = [
      { name: "disable non-zero", overrides: { disableCode: 5 } },
      {
        name: "bootout unrecognized failure",
        overrides: { bootoutCode: 1, bootoutStderr: "Operation not permitted" },
      },
      {
        name: "status unknown after the park",
        overrides: {
          statusSamples: [
            { known: true, installed: true, running: true },
            { known: false, installed: false, running: false },
          ],
        },
      },
      {
        name: "job still running after the park",
        overrides: { statusSamples: [{ known: true, installed: true, running: true }] },
      },
    ];
    for (const { name, overrides } of cases) {
      const { ops, log } = makeParkedOps({ priorPlist: upgradeHostPlist, ...overrides });
      await expect(executeParkedHarnessInstall(plan, ops), name).rejects.toThrow();
      expect(log.files.get(plan.plistPath), `${name}: prior plist bytes`).toBe(upgradeHostPlist);
      expect(log.jobDisabled, `${name}: persistent disable`).toBe(false);
    }
  });

  it("B1: when the revert CANNOT restart the agent, the error says so and reports the OBSERVED run state", async () => {
    // The failure mode that must never be dressed up as a success.
    //
    // FIX-ROUND 5: this test used to demand the literal string "is STOPPED",
    // which is how the round-5 HIGH got pinned in place -- the ops it drives
    // model a harness that launchd reports RUNNING on every sample, so the
    // assertion it encoded was that the code claim the opposite of its own
    // ground truth. What must be true is that the restore failure is loud and
    // the run state is the one that was read.
    const { ops, log } = makeParkedOps({
      priorPlist: upgradeHostPlist,
      statusSamples: [{ known: true, installed: true, running: true }],
      restoreRunningHarnessError: "launchctl bootstrap exited 5: Input/output error",
    });
    const err: unknown = await executeParkedHarnessInstall(plan, ops).catch((e: unknown) => e);
    if (!(err instanceof Error)) throw new Error("Expected parked install to fail");
    expect(err.message).toMatch(/could NOT be put back/);
    expect(err.message).toMatch(/could NOT be restarted/);
    expect(err.message).toMatch(/The agent is RUNNING/);
    expect(err.message).not.toMatch(/is stopped/i);
    expect(err.message).toMatch(/sanctuary protect --hermes/);
    expect(err.message).not.toMatch(/put back: its previous plist is restored/);
    // The plist still goes back even though the restart did not, so the
    // operator is not left holding a barrier plist they cannot start.
    expect(log.files.get(plan.plistPath)).toBe(upgradeHostPlist);
  });

  it("B1: a clean-host post-mutation failure removes what THIS run created, and says so without claiming a rescue", async () => {
    const { ops, log } = makeParkedOps({ disableCode: 5 });
    const err: unknown = await executeParkedHarnessInstall(plan, ops).catch((e: unknown) => e);
    if (!(err instanceof Error)) throw new Error("Expected parked install to fail");
    expect(err.message).toMatch(/Nothing that existed before this run was modified/);
    expect(err.message).not.toMatch(/is STOPPED/);
    expect(log.files.has(plan.plistPath)).toBe(false);
    expect(log.jobDisabled).toBe(false);
  });

  it("F5: refuses a RUNNING job with no plist to restore it from -- a stand-down we could not undo", async () => {
    // Codex lens: launchd knows a running job, but nothing is at the plist
    // path. We can stop it and have nothing to start it with. The only
    // one-way door in this function, closed where closing it is free.
    const { ops, log } = makeParkedOps({
      statusSamples: [{ known: true, installed: true, running: true }],
    });
    await expect(executeParkedHarnessInstall(plan, ops)).rejects.toThrow(/could not undo|cannot undo/i);
    // Read-only refusal: the host is untouched.
    expect(log.writes).toEqual([]);
    expect(log.launchctl.filter(([verb]) => verb !== "print-disabled")).toEqual([]);
    expect(log.ensured).toEqual([]);
    expect(log.jobRunning).toBe(true);
  });

  it("F5: a job that is INSTALLED but not running with no plist is fine -- there is nothing to strand", async () => {
    const { ops } = makeParkedOps({
      statusSamples: [
        { known: true, installed: true, running: false },
        { known: true, installed: false, running: false },
      ],
    });
    await expect(executeParkedHarnessInstall(plan, ops)).resolves.toMatchObject({
      preexistingJobModified: true,
      wasRunning: false,
    });
  });
});

describe("revertParkedHarnessInstall (drill-D2 fix-round: the stand-down is reversible)", () => {
  interface RevertLog {
    restarted: string[];
    disableCleared: number;
    ensured: Array<{ path: string; mode: number }>;
    writes: Array<{ path: string; content: string }>;
    removed: string[];
    /** How many times the revert read the harness's launchd state. */
    statusCalls: number;
  }

  function makeRevertOps(overrides?: {
    restartError?: string;
    writeError?: string;
    /**
     * The launchd ground truth the revert's run-state probe reads (fix-round
     * 5). Default: a genuinely stopped harness. `livePid` models the D2 shape
     * -- a process that survived the stand-down and is alive on EVERY sample.
     */
    livePid?: number;
  }): {
    ops: Parameters<typeof revertParkedHarnessInstall>[1];
    log: RevertLog;
  } {
    const log: RevertLog = {
      restarted: [],
      disableCleared: 0,
      ensured: [],
      writes: [],
      removed: [],
      statusCalls: 0,
    };
    // Backed by a real map (fix-round 3, 2026-07-19): `plistRestored` is now
    // READ BACK from disk rather than inferred from `writeFile` resolving, so
    // ops that forget what they were told can no longer assert the claim.
    const disk = new Map<string, string>();
    return {
      log,
      ops: {
        async restoreRunningHarness(plistContent) {
          if (overrides?.restartError !== undefined) throw new Error(overrides.restartError);
          log.restarted.push(plistContent);
          disk.set(AGENT_HARNESS_DAEMON_PLIST_PATH, plistContent);
        },
        async setJobDisabled(disabled) {
          if (!disabled) log.disableCleared += 1;
        },
        async ensureHoldDir(path, mode) {
          log.ensured.push({ path, mode });
        },
        async writeFile(path, content) {
          if (overrides?.writeError !== undefined) throw new Error(overrides.writeError);
          log.writes.push({ path, content });
          disk.set(path, content);
        },
        async readFile(path) {
          return disk.get(path);
        },
        async removeFile(path) {
          log.removed.push(path);
          disk.delete(path);
        },
        async harnessStatus() {
          log.statusCalls += 1;
          return overrides?.livePid !== undefined
            ? { known: true, installed: true, running: true, pid: overrides.livePid }
            : { known: true, installed: true, running: false };
        },
        async sleepMs() {
          /* instant under test */
        },
      },
    };
  }

  const PRIOR = priorPlistFor("sanctuary-hermes");
  const runningSnapshot = {
    priorPlistContent: PRIOR,
    holdFilePath: holdFilePathForUid(503),
    disabledBefore: false,
    wasInstalled: true,
    wasRunning: true,
    preexistingJobModified: true,
    plistPath: AGENT_HARNESS_DAEMON_PLIST_PATH,
    harnessLabel: AGENT_HARNESS_DAEMON_LABEL,
  };

  // ROUND-3. `plistRestored` used to be set because `writeFile` resolved --
  // disclosed as an "honest bound", which both lenses said was the wrong
  // resolution for something the ops could simply read back. A resolved write
  // is not a read: a truncating writer, a full filesystem, or a path that is
  // not the file we think it is all resolve.
  it("R3: a write that RESOLVES but does not land reports plistRestored:false and restored:false", async () => {
    const log: RevertLog = {
      restarted: [],
      disableCleared: 0,
      ensured: [],
      writes: [],
      removed: [],
      statusCalls: 0,
    };
    const ops = {
      async restoreRunningHarness() {
        throw new Error("launchctl bootstrap exited 5");
      },
      async setJobDisabled(disabled: boolean) {
        if (!disabled) log.disableCleared += 1;
      },
      async ensureHoldDir() {},
      async writeFile(path: string, content: string) {
        // Resolves. Writes nothing.
        log.writes.push({ path, content });
      },
      async readFile() {
        return undefined;
      },
      async removeFile(path: string) {
        log.removed.push(path);
      },
      async harnessStatus() {
        log.statusCalls += 1;
        return { known: true, installed: true, running: false };
      },
      async sleepMs() {},
    };
    const result = await revertParkedHarnessInstall(runningSnapshot, ops);
    expect(result.plistRestored).toBe(false);
    expect(result.restored).toBe(false);
    expect(result.errors.join(" ")).toMatch(/does not match what was there before this run/);
  });

  it("R3: a clean-host revert whose removal silently leaves the file reports plistRestored:false", async () => {
    const ops = {
      async restoreRunningHarness() {},
      async setJobDisabled() {},
      async ensureHoldDir() {},
      async writeFile() {},
      async readFile() {
        return "<plist><!-- STILL HERE --></plist>";
      },
      async removeFile() {},
      async harnessStatus() {
        return { known: true, installed: false, running: false };
      },
      async sleepMs() {},
    };
    const result = await revertParkedHarnessInstall(
      { ...runningSnapshot, preexistingJobModified: false, wasRunning: false },
      ops,
    );
    expect(result.nothingToRevert).toBe(true);
    expect(result.plistRestored).toBe(false);
    expect(result.restored).toBe(false);
    expect(result.errors.join(" ")).toMatch(/STILL PRESENT after removing it/);
  });

  it("restores the operator's ORIGINAL plist bytes and restarts the agent that was running", async () => {
    const { ops, log } = makeRevertOps();
    const result = await revertParkedHarnessInstall(runningSnapshot, ops);
    expect(result).toMatchObject({ harnessRestarted: true, plistRestored: true, errors: [] });
    // The bytes that were there, not a re-rendered approximation of them.
    expect(log.restarted).toEqual([PRIOR]);
  });

  it("puts the plist back even when the RESTART fails, and says so rather than reporting success", async () => {
    const { ops, log } = makeRevertOps({ restartError: "launchctl bootstrap exited 5" });
    const result = await revertParkedHarnessInstall(runningSnapshot, ops);
    expect(result.harnessRestarted).toBe(false);
    expect(result.plistRestored).toBe(true);
    expect(result.errors.join(" ")).toMatch(/could NOT be restarted/);
    expect(log.writes).toEqual([{ path: AGENT_HARNESS_DAEMON_PLIST_PATH, content: PRIOR }]);
    // The park's PERSISTENT launchd disable is cleared, or the operator's own
    // recovery re-run would bootstrap a disabled label and fail.
    expect(log.disableCleared).toBeGreaterThan(0);
  });

  it("restores a pre-existing but STOPPED job's plist without starting something that was not running", async () => {
    const { ops, log } = makeRevertOps();
    const result = await revertParkedHarnessInstall(
      { ...runningSnapshot, wasRunning: false },
      ops,
    );
    expect(result.harnessRestarted).toBe(false);
    expect(log.restarted).toEqual([]);
    expect(log.writes).toEqual([{ path: AGENT_HARNESS_DAEMON_PLIST_PATH, content: PRIOR }]);
    expect(log.disableCleared).toBe(1);
  });

  it("regression: park then abort restores a prior launchd disabled override instead of enabling it", async () => {
    const parkPlan = planParkedHarnessInstall({
      agentAccount: "sanctuary-hermes",
      agentUid: 503,
      harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
      fortressPath: "/Users/op/.sanctuary",
    });
    const { ops, log } = makeParkedOps({
      jobDisabled: true,
      priorPlist: priorPlistFor("sanctuary-hermes"),
    });
    const snapshot = await executeParkedHarnessInstall(parkPlan, ops);
    expect(log.jobDisabled).toBe(true);

    const result = await revertParkedHarnessInstall(snapshot, ops);

    expect(result.restored).toBe(true);
    expect(log.jobDisabled).toBe(true);
  });

  it("regression: park then abort restores a prior hold file instead of destroying it", async () => {
    const parkPlan = planParkedHarnessInstall({
      agentAccount: "sanctuary-hermes",
      agentUid: 503,
      harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
      fortressPath: "/Users/op/.sanctuary",
    });
    const priorHold = [
      "sanctuary-agent-harness-release v1",
      "generation_id=7",
      "agent_uid=503",
      "harness_label=ai.sanctuaryprotocol.agent-harness",
      "argv_digest=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "boot_session_uuid=11111111-2222-3333-4444-555555555555",
    ].join("\n");
    const { ops, log } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      priorHoldFile: priorHold,
    });
    const snapshot = await executeParkedHarnessInstall(parkPlan, ops);
    expect(log.files.has(parkPlan.holdFilePath)).toBe(false);

    const result = await revertParkedHarnessInstall(snapshot, ops);

    expect(result.restored).toBe(true);
    expect(log.files.get(parkPlan.holdFilePath)).toBe(priorHold);
  });

  it("regression (restore ORDER): re-disables BEFORE writing back a prior hold file, so no window exists where an enabled job sees a release token", async () => {
    // The end-state tests above prove BOTH surfaces come back. They cannot see
    // the dangerous middle: a hold file present while the job is still ENABLED
    // is exactly the state that authorizes a confined agent to start. The code
    // orders this correctly today; this pins the order so a later refactor
    // cannot silently invert it.
    const parkPlan = planParkedHarnessInstall({
      agentAccount: "sanctuary-hermes",
      agentUid: 503,
      harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
      fortressPath: "/Users/op/.sanctuary",
    });
    const priorHold = [
      "sanctuary-agent-harness-release v1",
      "generation_id=7",
      "agent_uid=503",
      "harness_label=ai.sanctuaryprotocol.agent-harness",
      "argv_digest=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "boot_session_uuid=11111111-2222-3333-4444-555555555555",
    ].join("\n");
    const { ops, log } = makeParkedOps({
      jobDisabled: true,
      priorPlist: priorPlistFor("sanctuary-hermes"),
      priorHoldFile: priorHold,
    });
    const snapshot = await executeParkedHarnessInstall(parkPlan, ops);

    const result = await revertParkedHarnessInstall(snapshot, ops);
    expect(result.restored).toBe(true);

    const restoreSeq = log.sequence.slice(log.sequence.lastIndexOf("setJobDisabled:true"));
    expect(restoreSeq.length).toBeGreaterThan(0);
    const reDisableAt = log.sequence.lastIndexOf("setJobDisabled:true");
    const holdWriteAt = log.sequence.lastIndexOf(`write:${parkPlan.holdFilePath}`);
    expect(holdWriteAt).toBeGreaterThanOrEqual(0);
    expect(reDisableAt).toBeGreaterThanOrEqual(0);
    expect(reDisableAt).toBeLessThan(holdWriteAt);
    // and the end state is still correct
    expect(log.jobDisabled).toBe(true);
    expect(log.files.get(parkPlan.holdFilePath)).toBe(priorHold);
  });

  it("on a CLEAN host removes the parked plist this run created and clears its disable, leaving no residue", async () => {
    const { ops, log } = makeRevertOps();
    const result = await revertParkedHarnessInstall(
      {
        wasInstalled: false,
        wasRunning: false,
        preexistingJobModified: false,
        plistPath: AGENT_HARNESS_DAEMON_PLIST_PATH,
        holdFilePath: holdFilePathForUid(503),
        disabledBefore: false,
        harnessLabel: AGENT_HARNESS_DAEMON_LABEL,
      },
      ops,
    );
    expect(result.nothingToRevert).toBe(true);
    expect(log.removed).toEqual([AGENT_HARNESS_DAEMON_PLIST_PATH, holdFilePathForUid(503)]);
    expect(log.disableCleared).toBe(1);
    expect(log.restarted).toEqual([]);
  });

  it("NEVER throws: a revert runs on an already-failing path, so it reports problems instead of replacing the real error", async () => {
    const { ops } = makeRevertOps({ restartError: "boom", writeError: "EROFS" });
    const result = await revertParkedHarnessInstall(runningSnapshot, ops);
    expect(result.plistRestored).toBe(false);
    expect(result.errors.length).toBeGreaterThanOrEqual(2);
  });

  // ------------------------------------------------------------------
  // FIX-ROUND 2 (2026-07-18) -- B2, found independently by both lenses. The
  // production caller derived `restored` from `errors.length === 0`, which is a
  // statement about how QUIETLY the revert failed. `restored` is now derived
  // here, from observed state, and these are the two cases that separate the
  // two definitions.
  // ------------------------------------------------------------------

  it("B2: a job that was running and could NOT be restarted is NOT restored, however cleanly the plist went back", async () => {
    const { ops, log } = makeRevertOps({ restartError: "launchctl bootstrap exited 5" });
    const result = await revertParkedHarnessInstall(runningSnapshot, ops);
    // The plist genuinely IS back; that was never the question.
    expect(result.plistRestored).toBe(true);
    expect(log.writes).toEqual([{ path: AGENT_HARNESS_DAEMON_PLIST_PATH, content: PRIOR }]);
    // The verdict is about the AGENT, and the agent is down.
    expect(result.harnessRestarted).toBe(false);
    expect(result.wasRunning).toBe(true);
    expect(result.restored).toBe(false);
  });

  it("B2: a running job with NO captured prior plist reports a FAILED restore -- the exact silent case", async () => {
    // Both lenses constructed this: `wasRunning: true` with
    // `priorPlistContent: undefined` skips the restart branch rather than
    // failing it, so NOTHING throws and the error list stays empty. Under the
    // old rule that read as a successful restore while the operator's agent
    // sat stopped. (The install now refuses this host before mutating; the
    // revert must still be truthful about it -- defence in depth.)
    const { ops } = makeRevertOps();
    const result = await revertParkedHarnessInstall(
      { ...runningSnapshot, priorPlistContent: undefined },
      ops,
    );
    expect(result.harnessRestarted).toBe(false);
    expect(result.plistRestored).toBe(true);
    expect(result.restored).toBe(false);
    // Silence is not evidence: the absence of a complaint became a complaint.
    expect(result.errors.join(" ")).toMatch(/this run did not restart it/);
    expect(result.errors.join(" ")).toMatch(/no captured prior plist/);
    // FIX-ROUND 5: the run-state half of that sentence used to be "is STOPPED
    // now", derived from control flow. It is now the chokepoint's, from an
    // observation of the modelled launchd state (here: genuinely stopped).
    expect(result.runState?.claim.state).toBe("parked");
    // FIX-ROUND 6 (gate Finding 5): the sentence used to be appended to
    // `errors` AS WELL as opening the advice, so every renderer printed it
    // twice. The error now says what this run DID; the advice says what the
    // agent IS, exactly once.
    expect(result.errors.join(" ")).not.toContain(result.runState!.claim.sentence);
    expect(result.runState!.text).toContain(result.runState!.claim.sentence);
    // ...and the operator still gets their recovery step over an observed park.
    expect(result.runState!.text).toMatch(/to bring it back up/);
  });

  // ---------------------------------------------------------------- ROUND 5
  //
  // THE TENTH INSTANCE. The round-5 gate reproduced, end to end over a
  // modelled harness alive at pid 9001 on all 22 status calls, a message whose
  // cause clause said "the harness job reports RUNNING after a parked install"
  // and which then told the operator "The agent harness (...) is STOPPED.
  // Re-run 'sudo sanctuary protect --hermes' to bring it back up" -- advice
  // that loops the operator into re-running over a live agent.
  //
  // These tests assert on the RENDERED operator message and on the observed
  // claim, not on which functions were called.

  const r5Plan = planParkedHarnessInstall({
    agentAccount: "sanctuary-hermes",
    agentUid: 503,
    harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
    fortressPath: "/Users/op/.sanctuary",
  });

  it("R5: a revert that cannot restart a LIVE harness reports it RUNNING, never STOPPED", async () => {
    const { ops, log } = makeRevertOps({
      restartError: "launchctl bootstrap exited 5",
      livePid: 9001,
    });
    const result = await revertParkedHarnessInstall(runningSnapshot, ops);
    expect(result.restored).toBe(false);
    expect(result.harnessRestarted).toBe(false);
    // The claim is an OBSERVATION, and the observation disqualifies the park.
    expect(result.runState?.claim.state).toBe("alive");
    expect(result.runState?.claim.sentence).toContain("9001");
    // The live process was actually read, not assumed away.
    expect(log.statusCalls).toBeGreaterThan(0);
    // Nothing anywhere in this result says the agent is down, and nothing in
    // it TELLS THE OPERATOR TO BRING IT UP (fix-round 6: the imperative is the
    // half that survived five rounds of fixing the description).
    const rendered = `${result.errors.join(" ")} ${result.runState?.text ?? ""}`;
    expect(rendered).not.toMatch(/is stopped/i);
    expect(rendered).not.toMatch(/is parked/i);
    expect(rendered).not.toMatch(/to bring it back up/i);
    expect(rendered).toMatch(/Do NOT re-run/);
  });

  it("R5: the install's own abort over a live pid 9001 never says STOPPED and never says 'bring it back up'", async () => {
    // The gate's probe G5, as a test. launchd reports the job RUNNING at pid
    // 9001 on EVERY sample, so the park does not hold, the post-mutation
    // assertion fires, and the revert's restart fails too -- the full Mini1 D2
    // shape, which is the shape this whole branch exists to fix.
    const { ops } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      statusSamples: [{ known: true, installed: true, running: true, pid: 9001 }],
      restoreRunningHarnessError: "launchctl bootstrap exited 5",
    });
    const error = await executeParkedHarnessInstall(r5Plan, ops).then(
      () => undefined,
      (err: Error) => err,
    );
    expect(error, "the park must still refuse over a live harness").toBeDefined();
    const message = error!.message;

    // The cause clause is unchanged: the fail-closed assertion still fires.
    expect(message).toMatch(/reports RUNNING after a parked install/);
    // ...and the SAME message no longer contradicts it.
    expect(message, "the tenth instance: a STOPPED claim over a live pid").not.toMatch(/is stopped/i);
    expect(message).toContain("pid 9001");
    // The harmful imperative is gone: the operator is not sent to re-run over
    // a process that is up.
    expect(message).not.toMatch(/protect --hermes' to bring it back up/i);
    expect(message).toMatch(/Do NOT re-run/);
  });

  it("R5: over a harness that really did stop, the recovery advice is still given", async () => {
    // The other half of the fix: weakening the claim must not cost the
    // operator their recovery instruction when the park DID hold. 21 running
    // samples drive the install's own settle loop to its refusal; the revert's
    // probe then reads a genuinely stopped harness.
    const running = { known: true, installed: true, running: true, pid: 9001 };
    const { ops } = makeParkedOps({
      priorPlist: priorPlistFor("sanctuary-hermes"),
      statusSamples: [
        ...Array.from({ length: 21 }, () => running),
        { known: true, installed: true, running: false },
      ],
      restoreRunningHarnessError: "launchctl bootstrap exited 5",
    });
    const error = await executeParkedHarnessInstall(r5Plan, ops).then(
      () => undefined,
      (err: Error) => err,
    );
    expect(error).toBeDefined();
    const message = error!.message;
    expect(message).toMatch(/reports RUNNING after a parked install/);
    expect(message).toMatch(/The agent is PARKED \(not running\)/);
    expect(message).toMatch(/protect --hermes' to bring it back up/);
    expect(message).not.toMatch(/Do NOT re-run/);
  });

  it("R5: a run-state claim is present EXACTLY when the operator is owed one", async () => {
    // The invariant `standDownAdvice` relies on. Without it a future branch
    // could go silent here, which is the failure mode this subsystem keeps
    // reproducing.
    const cases: Array<{ name: string; snapshot: Parameters<typeof revertParkedHarnessInstall>[0]; restartError?: string }> = [
      { name: "restart failed over a live harness", snapshot: runningSnapshot, restartError: "boom" },
      { name: "no prior plist to restart from", snapshot: { ...runningSnapshot, priorPlistContent: undefined } },
      { name: "restart succeeded", snapshot: runningSnapshot },
      { name: "was not running", snapshot: { ...runningSnapshot, wasRunning: false } },
      {
        name: "clean host",
        snapshot: { ...runningSnapshot, wasRunning: false, preexistingJobModified: false },
      },
      // FIX-ROUND 6: the clean-host branch used to HARDCODE `wasRunning: false`
      // and so could never owe a claim, whatever it was handed. Production
      // cannot reach it with a running job, but an exported helper that
      // normalizes its input away is the shape that suppresses an owed probe.
      {
        name: "clean host handed a RUNNING snapshot (production-unreachable, still honest)",
        snapshot: { ...runningSnapshot, wasRunning: true, preexistingJobModified: false },
      },
    ];
    for (const { name, snapshot, restartError } of cases) {
      const { ops } = makeRevertOps(restartError === undefined ? {} : { restartError });
      const result = await revertParkedHarnessInstall(snapshot, ops);
      expect(
        result.runState !== undefined,
        `${name}: runState presence must match runStateOwed`,
      ).toBe(runStateOwed(result));
    }
  });

  it("B2: the restores that genuinely succeeded still report restored:true", async () => {
    const { ops } = makeRevertOps();
    // Was running, restart verified.
    await expect(revertParkedHarnessInstall(runningSnapshot, ops)).resolves.toMatchObject({
      restored: true,
      harnessRestarted: true,
      wasRunning: true,
    });
    // Was NOT running: correctly not restarted, and correctly restored.
    await expect(
      revertParkedHarnessInstall({ ...runningSnapshot, wasRunning: false }, ops),
    ).resolves.toMatchObject({ restored: true, harnessRestarted: false, wasRunning: false });
    // Clean host: nothing pre-existing to put back.
    await expect(
      revertParkedHarnessInstall(
        {
          wasInstalled: false,
          wasRunning: false,
          preexistingJobModified: false,
          plistPath: AGENT_HARNESS_DAEMON_PLIST_PATH,
          holdFilePath: holdFilePathForUid(503),
          disabledBefore: false,
          harnessLabel: AGENT_HARNESS_DAEMON_LABEL,
        },
        ops,
      ),
    ).resolves.toMatchObject({ restored: true, nothingToRevert: true });
  });
});

/**
 * Drill D1, REAL FILESYSTEM. The unit suite above proves the ops contract; it
 * would still have passed with a mocked `mkdir` that never ran. This exercises
 * the production ensure (`ensureAgentHarnessHoldDir`) against real `fs` with a
 * hold directory that DOES NOT EXIST -- the exact clean-host condition the
 * drill hit -- and asserts the wrapper file is on disk with the right mode
 * afterwards. Never touches /var/db; the hold dir is redirected into a tmpdir.
 *
 * `chown(0, 0)` is root-only, so the real ensure is used verbatim when the
 * suite runs as root and with the chown step relaxed otherwise; the mkdir +
 * explicit-chmod behavior under test is identical either way.
 */
describe("parked install against a REAL, NON-EXISTENT hold directory (drill D1)", () => {
  const runningAsRoot = typeof process.getuid === "function" && process.getuid() === 0;

  it("creates the missing hold directory and lands the wrapper 0755 inside it", async () => {
    const tmpRoot = mkdtempSync(join(tmpdir(), "s5-d1-holddir-"));
    try {
      // Deliberately NOT created: this is the clean-host state. Asserted by
      // statSync THROWING rather than by an existsSync probe -- a
      // check-then-use pair over a path we later write is the file-system
      // race shape (CodeQL js/file-system-race), even inside a private tmpdir.
      const holdDir = join(tmpRoot, "var", "db", "sanctuary", "agent-harness");
      expect(() => statSync(holdDir)).toThrow(/ENOENT/);

      const realPlan = planParkedHarnessInstall({
        agentAccount: "sanctuary-hermes",
        agentUid: 503,
        harnessLaunch: testLaunch(["/usr/local/bin/node", "/opt/harness.js"]),
        holdDir,
        logDir: join(tmpRoot, "logs"),
      });
      expect(realPlan.wrapperPath).toBe(join(holdDir, "release-exec-wrapper.sh"));

      const plistPath = join(tmpRoot, "agent-harness.plist");
      const launchctl: string[][] = [];
      await executeParkedHarnessInstall(
        { ...realPlan, plistPath },
        {
          ensureHoldDir: runningAsRoot
            ? ensureAgentHarnessHoldDir
            : async (path, mode) => {
                // Same shape as the production ensure minus the root-only
                // chown: mkdir -p (mode omitted, umask-masked) + EXPLICIT chmod.
                // The chown and the symlink refusal ARE covered, against the
                // production policy function, in the `applyRootOwnedDirEnsure`
                // suite in arming-wiring.test.ts -- this branch used to be the
                // only coverage, which meant deleting the production chown
                // changed no test.
                await mkdir(path, { recursive: true });
                await chmod(path, mode);
              },
          async readFile() {
            return undefined; // clean host: no pre-existing plist
          },
          async writeFile(path, content, mode) {
            await fsWriteFile(path, content, { mode });
            await chmod(path, mode);
          },
          async removeFile(path) {
            await rm(path, { force: true });
          },
          async runLaunchctl(args) {
            launchctl.push([...args]);
            return { code: 0, stdout: "", stderr: "" };
          },
          async harnessStatus() {
            return { known: true, installed: true, running: false };
          },
          async restoreRunningHarness() {
            throw new Error("Unexpected restore on clean-host install");
          },
          async setJobDisabled() {
            throw new Error("Unexpected revert on clean-host install");
          },
          notify() {
            /* captured by the unit suite; irrelevant here */
          },
        },
      );

      // The directory the drill found missing now exists, root-owned-shaped 0755.
      const holdDirStat = statSync(holdDir);
      expect(holdDirStat.isDirectory()).toBe(true);
      expect(holdDirStat.mode & 0o777).toBe(AGENT_HARNESS_HOLD_DIR_MODE);
      // ...and the wrapper is genuinely on disk inside it, executable. Mode
      // and content are read through ONE file descriptor (open -> fstat ->
      // read), so there is no path-resolved-twice window at all: separate
      // `statSync(p)` + `readFileSync(p)` calls are the check-then-use shape
      // CodeQL flags as js/file-system-race, and a single handle is the real
      // fix rather than a suppression. `openSync` throws if the install never
      // landed the wrapper, which is precisely the D1 failure mode.
      const wrapperFd = openSync(realPlan.wrapperPath, "r");
      try {
        const wrapperStat = fstatSync(wrapperFd);
        expect(wrapperStat.isFile()).toBe(true);
        expect(wrapperStat.mode & 0o777).toBe(0o755);
        expect(readFileSync(wrapperFd, "utf8")).toBe(RELEASE_EXEC_WRAPPER_SCRIPT);
      } finally {
        closeSync(wrapperFd);
      }
      expect(launchctl.map((a) => a[0])).toEqual(["print-disabled", "disable", "bootout"]);
    } finally {
      rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});

function runSh(args: string[]): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    execFile("/bin/sh", args, { timeout: 20_000, encoding: "utf8" }, (error, stdout, stderr) => {
      const code = error ? ((error as NodeJS.ErrnoException).code as unknown as number) : 0;
      resolve({ code: typeof code === "number" ? code : 127, stdout, stderr });
    });
  });
}

const TEST_BOOT_SESSION_UUID = "1A2B3C4D-0000-4444-8888-ABCDEFABCDEF";

function writeSha256SumShim(dir: string): string {
  const path = join(dir, "test-shasum");
  const code =
    'const crypto=require("node:crypto");' +
    "const chunks=[];" +
    'process.stdin.on("data",(c)=>chunks.push(c));' +
    'process.stdin.on("end",()=>process.stdout.write(crypto.createHash("sha256").update(Buffer.concat(chunks)).digest("hex")+"  -\\n"));';
  writeFileSync(path, `#!/bin/sh\nexec "${process.execPath}" -e '${code}' -- "$@"\n`);
  chmodSync(path, 0o755);
  return path;
}

function renderLinuxVisibleWrapperScript(shasumPath: string): string {
  const productionSysctl = "/usr/sbin/sysctl -n kern.bootsessionuuid";
  const testSysctl = `printf '%s\\n' '${TEST_BOOT_SESSION_UUID}'`;
  const productionShasum = "/usr/bin/shasum -a 256";
  const testShasum = `${shasumPath} -a 256`;
  expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(productionSysctl);
  expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain(productionShasum);
  const script = RELEASE_EXEC_WRAPPER_SCRIPT.replace(productionSysctl, testSysctl).replace(productionShasum, testShasum);
  expect(script.replace(testSysctl, productionSysctl).replace(testShasum, productionShasum)).toBe(
    RELEASE_EXEC_WRAPPER_SCRIPT,
  );
  return script;
}

describe("wrapper script live behavior (Linux-visible test copy)", () => {
  it("keeps the production wrapper on the real macOS commands while the test copy substitutes only those commands", () => {
    const dir = mkdtempSync(join(tmpdir(), "s5-5-wrapper-command-sub-"));
    try {
      const shasum = writeSha256SumShim(dir);
      const testScript = renderLinuxVisibleWrapperScript(shasum);
      expect(testScript).not.toContain("/usr/sbin/sysctl -n kern.bootsessionuuid");
      expect(testScript).not.toContain("/usr/bin/shasum -a 256");
      expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain("/usr/sbin/sysctl -n kern.bootsessionuuid");
      expect(RELEASE_EXEC_WRAPPER_SCRIPT).toContain("/usr/bin/shasum -a 256");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses (78) on absent hold file, wrong generation, wrong digest, stale boot session; releases on full match", async () => {
    const dir = mkdtempSync(join(tmpdir(), "s5-5-wrapper-"));
    try {
      const shasum = writeSha256SumShim(dir);
      const wrapper = join(dir, "release-exec-wrapper.sh");
      writeFileSync(wrapper, renderLinuxVisibleWrapperScript(shasum));
      chmodSync(wrapper, 0o755);
      const hold = join(dir, "503.release");
      const token = join(dir, "503.token");
      const refusal = join(dir, "agent-harness.release-refusal.log");

      const argv = ["/bin/sh", "-c", 'printf "%s\\n" "$HTTPS_PROXY" "$HTTP_PROXY" "$https_proxy" "$http_proxy"'];
      const digest = computeHarnessArgvDigest(argv);
      const uid = process.getuid ? process.getuid() : 0;
      const record: HarnessReleaseHoldRecord = {
        generation_id: 7,
        agent_uid: uid,
        harness_label: AGENT_HARNESS_DAEMON_LABEL,
        argv_digest: digest,
        boot_session_uuid: TEST_BOOT_SESSION_UUID,
      };
      const wrapperArgs = (gen: string) => [
        wrapper,
        hold,
        gen,
        "49152",
        token,
        refusal,
        GATE_PROXY_BASIC_USERNAME,
        AGENT_HARNESS_DAEMON_LABEL,
        "--",
        ...argv,
      ];
      const readRefusal = () => parseReleaseWrapperRefusalRecord(readFileSync(refusal, "utf8"));

      // Absent hold file: refuse.
      let r = await runSh(wrapperArgs("7"));
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("hold file absent");
      expect(readRefusal().reason).toBe("hold file absent; no committed generation has released this uid");
      expect(readRefusal().observations.hold_file_exists).toBe("no");

      // Parked sentinel generation: refuse even with a valid hold file.
      writeFileSync(hold, renderHarnessReleaseHoldFile(record));
      r = await runSh(wrapperArgs("0"));
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(readRefusal().reason).toContain("parked plist");

      // Generation mismatch (stale plist): refuse.
      r = await runSh(wrapperArgs("8"));
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("does not match expected generation");
      expect(readRefusal().observations.hold_generation).toBe("mismatch");

      // Digest mismatch (swapped argv): refuse.
      writeFileSync(
        hold,
        renderHarnessReleaseHoldFile({ ...record, argv_digest: computeHarnessArgvDigest(["/bin/echo", "other"]) }),
      );
      r = await runSh(wrapperArgs("7"));
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("argv digest mismatch");
      expect(readRefusal().observations.argv_digest).toBe("mismatch");

      // Stale boot session (hold file from a previous boot): refuse.
      writeFileSync(
        hold,
        renderHarnessReleaseHoldFile({ ...record, boot_session_uuid: "00000000-0000-4000-8000-000000000000" }),
      );
      r = await runSh(wrapperArgs("7"));
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("previous boot session");
      expect(readRefusal().observations.boot_session).toBe("mismatch");

      // Missing token: refuse instead of execing a credential-less agent.
      writeFileSync(hold, renderHarnessReleaseHoldFile(record));
      r = await runSh(wrapperArgs("7"));
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("gate credential token file absent");
      expect(readRefusal().observations.token_file_exists).toBe("no");

      // Stale token generation: refuse before exporting proxy env.
      writeFileSync(token, JSON.stringify({ version: 1, generation_id: 6, secret: "deadbeef" }));
      chmodSync(token, 0o600);
      r = await runSh(wrapperArgs("7"));
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("token generation does not match expected generation");
      expect(readRefusal().observations.token_generation).toBe("mismatch");
      expect(readFileSync(refusal, "utf8")).not.toContain("deadbeef");
      expect(readFileSync(refusal, "utf8")).not.toContain("127.0.0.1");

      // Full match: export proxy env and exec the harness argv.
      writeFileSync(token, JSON.stringify({ version: 1, generation_id: 7, secret: "deadbeef" }));
      chmodSync(token, 0o600);
      r = await runSh(wrapperArgs("7"));
      expect(r.code).toBe(0);
      expect(r.stdout.trim().split("\n")).toEqual(
        Array.from(
          { length: 4 },
          () => `http://${GATE_PROXY_BASIC_USERNAME}:7.deadbeef@127.0.0.1:49152`,
        ),
      );
      expect(() => readFileSync(refusal, "utf8")).toThrow(/ENOENT/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it("end to end: the PARKED plist's argv is refused, the re-rendered RELEASED plist's argv execs (fix-round HIGH regression)", async () => {
    // Pins the P1 finding: a release MUST re-render the plist with the
    // committed generation. The exact ProgramArguments a plist would hand
    // launchd are extracted from BOTH plist forms and run through the real
    // wrapper: the parked form (generation 0) must refuse even with a fully
    // valid hold file on disk; only the released re-render execs.
    const dir = mkdtempSync(join(tmpdir(), "s5-5-e2e-"));
    try {
      const shasum = writeSha256SumShim(dir);
      const harnessArgv = ["/bin/echo", "released-ok"];
      const agentUid = process.getuid ? process.getuid() : 0;
      const token = join(dir, `${agentUid}.token`);
      const refusalRecordPath = join(dir, "agent-harness.release-refusal.log");
      const planOptions = {
        agentAccount: "sanctuary-hermes",
        agentUid,
        harnessLaunch: testLaunch(harnessArgv),
        holdDir: dir,
        tokenFilePath: token,
        refusalRecordPath,
      };
      const parkedPlan = planParkedHarnessInstall(planOptions);
      const committedPlan = planParkedHarnessInstall({ ...planOptions, expectedGenerationId: 7, expectedGatePort: 49152 });

      // Install the wrapper exactly as executeParkedHarnessInstall would.
      writeFileSync(parkedPlan.wrapperPath, renderLinuxVisibleWrapperScript(shasum));
      chmodSync(parkedPlan.wrapperPath, 0o755);

      // A fully valid hold file for the committed generation is on disk.
      writeFileSync(
        parkedPlan.holdFilePath,
        renderHarnessReleaseHoldFile({
          generation_id: 7,
          agent_uid: agentUid,
          harness_label: AGENT_HARNESS_DAEMON_LABEL,
          argv_digest: computeHarnessArgvDigest(harnessArgv),
          boot_session_uuid: TEST_BOOT_SESSION_UUID,
        }),
      );
      writeFileSync(token, JSON.stringify({ version: 1, generation_id: 7, secret: "deadbeef" }));
      chmodSync(token, 0o600);

      const extractProgramArguments = (plist: string): string[] => {
        const block = /<key>ProgramArguments<\/key>\s*<array>([\s\S]*?)<\/array>/.exec(plist);
        expect(block).not.toBeNull();
        return [...block![1]!.matchAll(/<string>([\s\S]*?)<\/string>/g)].map((m) => m[1]!);
      };

      // Parked plist: wrapper refuses (generation 0) despite the valid hold file.
      const parkedArgv = extractProgramArguments(parkedPlan.plistContent);
      let r = await runSh(parkedArgv);
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("parked plist");

      // Released re-render: same wrapper, same hold file, execs the harness.
      const releasedArgv = extractProgramArguments(committedPlan.plistContent);
      r = await runSh(releasedArgv);
      expect(r.code).toBe(0);
      expect(r.stdout.trim()).toBe("released-ok");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);
});

/**
 * Credential surrogacy slice 1a: the wrapper's placeholder export, run for real.
 *
 * This is the pin the artifacts module's header names: the wrapper is executed
 * over a file the PRODUCTION renderer produced, so the renderer and the shell
 * grammar cannot drift apart without this failing. Placeholders are minted in
 * the test and never appear in any assertion message.
 */
describe("wrapper script surrogate placeholder export (live behavior, Linux-visible test copy)", () => {
  const ENV_A = "SANCTUARY_TEST_SURROGATE_A";
  const ENV_B = "SANCTUARY_TEST_SURROGATE_B";

  function minted(env: string, ordinal: number): MintedSurrogateBinding {
    return {
      secret: `test-secret-${ordinal}`,
      agent: "sanctuary-hermes",
      env,
      destinations: [{ host: "api.example.test", port: 443 }],
      header: "Authorization",
      placeholder: mintSurrogatePlaceholder(),
      ordinal,
    };
  }

  interface Harness {
    dir: string;
    surrogatePath: string;
    run: (generation: string) => Promise<{ code: number; stdout: string; stderr: string }>;
    refusal: () => ReturnType<typeof parseReleaseWrapperRefusalRecord>;
  }

  function withHarness(body: (h: Harness) => Promise<void>): () => Promise<void> {
    return async () => {
      const dir = mkdtempSync(join(tmpdir(), "surrogate-wrapper-"));
      try {
        const shasum = writeSha256SumShim(dir);
        const wrapper = join(dir, "release-exec-wrapper.sh");
        writeFileSync(wrapper, renderLinuxVisibleWrapperScript(shasum));
        chmodSync(wrapper, 0o755);

        const uid = process.getuid ? process.getuid() : 0;
        const hold = join(dir, `${uid}.release`);
        // The token path is what the wrapper derives the surrogate path FROM, so
        // both come from the production path helpers rather than from literals.
        const token = gateCredentialTokenPath(uid, dir);
        const surrogatePath = gateSurrogatePlaceholderPath(uid, dir);
        const refusalPath = join(dir, "agent-harness.release-refusal.log");

        // The released argv prints the two env names the placeholder file binds.
        // `unset` distinguishes "not exported" from "exported empty".
        const show = join(dir, "show-surrogate-env.sh");
        writeFileSync(
          show,
          `#!/bin/sh\nprintf 'A=%s\\n' "\${${ENV_A}-unset}"\nprintf 'B=%s\\n' "\${${ENV_B}-unset}"\n`,
        );
        chmodSync(show, 0o755);

        const argv = [show];
        writeFileSync(
          hold,
          renderHarnessReleaseHoldFile({
            generation_id: 7,
            agent_uid: uid,
            harness_label: AGENT_HARNESS_DAEMON_LABEL,
            argv_digest: computeHarnessArgvDigest(argv),
            boot_session_uuid: TEST_BOOT_SESSION_UUID,
          }),
        );
        writeFileSync(
          token,
          JSON.stringify({ version: 1, generation_id: 7, secret: "ab".repeat(32) }),
        );

        await body({
          dir,
          surrogatePath,
          run: (generation) =>
            runSh([
              wrapper,
              hold,
              generation,
              "49152",
              token,
              refusalPath,
              GATE_PROXY_BASIC_USERNAME,
              AGENT_HARNESS_DAEMON_LABEL,
              "--",
              ...argv,
            ]),
          refusal: () => parseReleaseWrapperRefusalRecord(readFileSync(refusalPath, "utf8")),
        });
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    };
  }

  it(
    "exports every placeholder in a file the PRODUCTION renderer produced, for the generation being released",
    withHarness(async (h) => {
      const bindings = [minted(ENV_A, 1), minted(ENV_B, 2)];
      writeFileSync(h.surrogatePath, renderSurrogatePlaceholderFile(7, bindings));

      const r = await h.run("7");
      expect(r.code).toBe(0);
      // Compared against the minted values, never printed into a message.
      expect(r.stdout.trim().split("\n")).toEqual([
        `A=${bindings[0]!.placeholder}`,
        `B=${bindings[1]!.placeholder}`,
      ]);
    }),
  );

  it(
    "exports NOTHING and still releases when no placeholder file exists (surrogacy is opt-in per fortress)",
    withHarness(async (h) => {
      const r = await h.run("7");
      expect(r.code).toBe(0);
      expect(r.stdout.trim().split("\n")).toEqual(["A=unset", "B=unset"]);
    }),
  );

  it(
    "refuses 78 on a placeholder file left behind by an earlier generation, and never execs",
    withHarness(async (h) => {
      // Rendered by the same production renderer, one generation stale: the
      // exact shape a bring-up that failed between artifacts would leave.
      writeFileSync(h.surrogatePath, renderSurrogatePlaceholderFile(6, [minted(ENV_A, 1)]));

      const r = await h.run("7");
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stdout).toBe("");
      expect(r.stderr).toContain("surrogate placeholder generation does not match expected generation");
      const record = h.refusal();
      expect(record.observations.surrogate_file).toBe("present");
      expect(record.observations.surrogate_generation).toBe("mismatch");
      expect(record.observations.surrogate_lines).toBe("not_checked");
    }),
  );

  it(
    "refuses 78 on a malformed body line and exports none of the well-formed lines beside it",
    withHarness(async (h) => {
      const good = minted(ENV_A, 1);
      const header = `${SURROGATE_PLACEHOLDER_FILE_KIND} v${SURROGATE_ARTIFACT_VERSION} generation=7`;
      // A well-formed line FIRST, then a value that is not a placeholder: the
      // all-or-nothing ordering is what this proves.
      writeFileSync(
        h.surrogatePath,
        `${header}\n${good.env}=${good.placeholder}\n${ENV_B}=not-a-placeholder\n`,
      );

      const r = await h.run("7");
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stdout).toBe("");
      expect(r.stderr).toContain("surrogate placeholder file has a malformed line");
      expect(h.refusal().observations.surrogate_lines).toBe("malformed");
    }),
  );

  it(
    "refuses 78 on a wrong header, a non-numeric generation, and a lowercase env name",
    withHarness(async (h) => {
      const good = minted(ENV_A, 1);
      const header = `${SURROGATE_PLACEHOLDER_FILE_KIND} v${SURROGATE_ARTIFACT_VERSION} generation=7`;

      writeFileSync(h.surrogatePath, `not-a-surrogate-file v1 generation=7\n`);
      let r = await h.run("7");
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("surrogate placeholder file header mismatch");
      expect(h.refusal().observations.surrogate_generation).toBe("malformed");

      writeFileSync(h.surrogatePath, `${SURROGATE_PLACEHOLDER_FILE_KIND} v${SURROGATE_ARTIFACT_VERSION} generation=07x\n`);
      r = await h.run("7");
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("surrogate placeholder generation missing or malformed");

      // Lower-case env name: the grammar is upper-case only, so a shell that
      // exported it would put a name in the environment root never authorized.
      writeFileSync(h.surrogatePath, `${header}\nlower_case=${good.placeholder}\n`);
      r = await h.run("7");
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("surrogate placeholder file has a malformed line");
    }),
  );

  it(
    "refuses 78 rather than iterate a body over the line cap (rule 8: the loop is bounded before it runs)",
    withHarness(async (h) => {
      const cap = Number(
        /\[ "\$SURROGATE_LINE_COUNT" -le ([0-9]+) \]/.exec(RELEASE_EXEC_WRAPPER_SCRIPT)![1],
      );
      const header = `${SURROGATE_PLACEHOLDER_FILE_KIND} v${SURROGATE_ARTIFACT_VERSION} generation=7`;
      // cap + 1 body lines, every one of them WELL FORMED: the refusal is the
      // bound alone, not a grammar failure.
      const body = Array.from(
        { length: cap + 1 },
        (_unused, i) => `${ENV_A}_${i}=${mintSurrogatePlaceholder()}`,
      );
      writeFileSync(h.surrogatePath, `${header}\n${body.map((l) => `${l}\n`).join("")}`);

      const r = await h.run("7");
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stdout).toBe("");
      expect(r.stderr).toContain("surrogate placeholder file exceeds the placeholder line cap");
      expect(h.refusal().observations.surrogate_lines).toBe("over_cap");
    }),
  );

  it(
    "refuses 78 when the placeholder path is a directory rather than a regular file",
    withHarness(async (h) => {
      mkdirSync(h.surrogatePath);
      const r = await h.run("7");
      expect(r.code).toBe(RELEASE_WRAPPER_REFUSAL_EXIT_CODE);
      expect(r.stderr).toContain("surrogate placeholder path is not a regular file");
      expect(h.refusal().observations.surrogate_file).toBe("not_regular");
    }),
  );

  it("auto-exports loopback *_BASE_URL and NO_PROXY for provider placeholder keys while preserving existing *_BASE_URL overrides", async () => {
    const dir = mkdtempSync(join(tmpdir(), "surrogate-baseurl-wrapper-"));
    try {
      const shasum = writeSha256SumShim(dir);
      const wrapper = join(dir, "release-exec-wrapper.sh");
      writeFileSync(wrapper, renderLinuxVisibleWrapperScript(shasum));
      chmodSync(wrapper, 0o755);

      const uid = process.getuid ? process.getuid() : 0;
      const hold = join(dir, `${uid}.release`);
      const token = gateCredentialTokenPath(uid, dir);
      const surrogatePath = gateSurrogatePlaceholderPath(uid, dir);
      const refusalPath = join(dir, "agent-harness.release-refusal.log");
      const show = join(dir, "show-base-urls.sh");
      writeFileSync(
        show,
        [
          "#!/bin/sh",
          'printf "ANTHROPIC=%s\\n" "${ANTHROPIC_BASE_URL-unset}"',
          'printf "OPENAI=%s\\n" "${OPENAI_BASE_URL-unset}"',
          'printf "OPENROUTER=%s\\n" "${OPENROUTER_BASE_URL-unset}"',
          'printf "GEMINI=%s\\n" "${GEMINI_BASE_URL-unset}"',
          'printf "GOOGLE_GEMINI=%s\\n" "${GOOGLE_GEMINI_BASE_URL-unset}"',
          'printf "NO_PROXY=%s\\n" "${NO_PROXY-unset}"',
          'printf "no_proxy=%s\\n" "${no_proxy-unset}"',
        ].join("\n") + "\n",
      );
      chmodSync(show, 0o755);

      const argv = [show];
      writeFileSync(
        hold,
        renderHarnessReleaseHoldFile({
          generation_id: 7,
          agent_uid: uid,
          harness_label: AGENT_HARNESS_DAEMON_LABEL,
          argv_digest: computeHarnessArgvDigest(argv),
          boot_session_uuid: TEST_BOOT_SESSION_UUID,
        }),
      );
      const secretHex = "ab".repeat(32);
      writeFileSync(
        token,
        JSON.stringify({ version: 1, generation_id: 7, secret: secretHex }),
      );
      const bindings = [
        minted("ANTHROPIC_API_KEY", 1),
        minted("OPENAI_API_KEY", 2),
        minted("OPENROUTER_API_KEY", 3),
        minted("GEMINI_API_KEY", 4),
      ];
      writeFileSync(surrogatePath, renderSurrogatePlaceholderFile(7, bindings));

      const r = await new Promise<{ code: number; stdout: string; stderr: string }>((resolveRun) => {
        execFile(
          "/bin/sh",
          [
            wrapper,
            hold,
            "7",
            "49152",
            token,
            refusalPath,
            GATE_PROXY_BASIC_USERNAME,
            AGENT_HARNESS_DAEMON_LABEL,
            "--",
            ...argv,
          ],
          {
            env: {
              PATH: process.env.PATH ?? "/usr/bin:/bin",
              OPENROUTER_BASE_URL: "https://custom-openrouter.internal/api/v1",
              NO_PROXY: "corp.local",
            },
          },
          (err, stdout, stderr) => {
            const exitCode =
              err && typeof (err as NodeJS.ErrnoException & { code?: number }).code === "number"
                ? ((err as unknown as { code: number }).code)
                : err
                  ? 1
                  : 0;
            resolveRun({ code: exitCode, stdout, stderr });
          },
        );
      });

      expect(r.code).toBe(0);
      const root = `http://127.0.0.1:49152/__sanctuary_upstream/t/7.${secretHex}`;
      expect(r.stdout.trim().split("\n")).toEqual([
        `ANTHROPIC=${root}/api.anthropic.com`,
        `OPENAI=${root}/api.openai.com/v1`,
        "OPENROUTER=https://custom-openrouter.internal/api/v1",
        `GEMINI=${root}/generativelanguage.googleapis.com`,
        `GOOGLE_GEMINI=${root}/generativelanguage.googleapis.com`,
        "NO_PROXY=corp.local,127.0.0.1,localhost",
        "no_proxy=127.0.0.1,localhost",
      ]);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
