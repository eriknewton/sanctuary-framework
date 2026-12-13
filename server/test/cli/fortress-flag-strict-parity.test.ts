// fail-before-exempt: simplification: Wave 1B feature museum excision
// fail-before-exempt: simplification: Wave 1A feature museum excision
/**
 * IC-30: strict-vs-permissive --fortress behavior parity, verb by verb.
 *
 * Before this fix, roughly half the fortress-scoped CLI verbs read
 * `--fortress` through `flagValue` (permissive: an empty `--fortress=`
 * value, a duplicate occurrence, or a dropped value that silently
 * swallowed the NEXT flag as its own value all passed through unchecked)
 * and the other half through `consumeFlagValue` (strict: all three
 * refuse). This file proves the migrated verbs now refuse the same way,
 * across the different code shapes the migration touched: plain env-var
 * promotion (identity, checkpoint), a hand-rolled multi-flag parser now
 * delegating per-flag (audit search), a sync parse-result object with an
 * `error` field consumed by an async runner (audit-chain export/repair,
 * license), a --fortress/--storage alias pair (restore-attest), and a
 * shared local `parseFlags` helper with --fortress pre-extracted
 * (transparency).
 *
 * `test/cli/fortress-flag-parser-unified.test.ts` is the source-level
 * full-set guard (no file may reintroduce the permissive parser for
 * --fortress); this file is the runtime-behavior companion, proving the
 * strict parser's refusal actually reaches the operator for a
 * representative cross-section of the migrated verbs. Each existing verb's
 * own test file (identity-show, audit-search, license,
 * audit-chain-repair-plan, etc.) already covers the happy path with a
 * well-formed `--fortress <path>`; that suite staying green after this
 * migration IS the "happy path unchanged" evidence, so it is not
 * duplicated here.
 *
 * IC-30 fix-round finding #4: refusal output used to diverge across verbs
 * (`Error: ...` vs `issue: ...` vs a raw unprefixed message; exit 1 vs 2),
 * and this file used to assert with `toContain`, which cannot enforce a
 * SHAPE (a substring check still passes if the prefix or exit code drifts,
 * as long as the core message text survives somewhere in the output).
 * Every assertion below is now EXACT (`toBe`/`toEqual`), built from the
 * SAME `fortressFlagRefusalText`/`FORTRESS_FLAG_USAGE_EXIT_CODE` exports
 * every migrated verb now renders through, so a future drift in either
 * fails here immediately, by construction, not by coincidence of a
 * substring still matching.
 *
 * IC-30 fix-round finding #1: `consumeFlagValue`'s split-form check widened
 * from rejecting only a `--`-prefixed next token to rejecting ANY
 * dash-leading one (`--fortress -h` used to consume `-h` as the path). A
 * representative sample below exercises that widened boundary end to end.
 *
 * IC-30 fix-round finding #3: `--fortress` and its alias
 * (`--storage`/`--fortress-path`) given TOGETHER in one invocation now
 * refuse instead of one silently winning. Covered per alias-pair shape
 * below (restore-attest's `--storage`, audit-chain-export's/
 * audit-chain-repair-plan's/intelligence's `--fortress-path`).
 */

import { describe, it, expect } from "vitest";
import { Writable } from "node:stream";
import {
  FORTRESS_FLAG_USAGE_EXIT_CODE,
  fortressFlagRefusalText,
  aliasConflictMessage,
} from "../../src/cli/argv.js";
import { runIdentityCommand } from "../../src/cli/identity.js";
import { runAuditCommand } from "../../src/cli/audit.js";
import {
  parseExportArgs,
  runExport as runAuditChainExport,
} from "../../src/cli/audit-chain-export.js";
import { parseRepairPlanArgs } from "../../src/cli/audit-chain-repair-plan.js";
import { runRestoreAttestCommand } from "../../src/cli/restore-attest.js";
import { runCli, CLI_SUBPROCESS_TEST_TIMEOUT_MS } from "./helpers/run-cli";

class StringWritable extends Writable {
  chunks: string[] = [];
  override _write(
    chunk: Buffer | string,
    _enc: BufferEncoding,
    cb: (err?: Error) => void
  ): void {
    this.chunks.push(typeof chunk === "string" ? chunk : chunk.toString("utf8"));
    cb();
  }
  get text(): string {
    return this.chunks.join("");
  }
}

function streams() {
  return { out: new StringWritable(), err: new StringWritable() };
}

const MISSING_VALUE = "--fortress requires a value";
const DUPLICATE = "--fortress may only be provided once";

/** Exact expected stderr line (with trailing newline) for a Writable-based verb. */
function expectedLine(message: string): string {
  return `${fortressFlagRefusalText(message)}\n`;
}

describe("IC-30: strict --fortress parity across migrated verbs", () => {
  describe("identity show (env-var promotion shape)", () => {
    it("refuses a missing value with the exact canonical shape", async () => {
      const { out, err } = streams();
      const code = await runIdentityCommand({ argv: ["show", "--fortress"], out, err });
      expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
      expect(err.text).toBe(expectedLine(MISSING_VALUE));
    });

    it("refuses a duplicate occurrence with the exact canonical shape", async () => {
      const { out, err } = streams();
      const code = await runIdentityCommand({
        argv: ["show", "--fortress", "/a", "--fortress", "/b"],
        out,
        err,
      });
      expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
      expect(err.text).toBe(expectedLine(DUPLICATE));
    });

    it("finding #1: refuses a dash-leading split-form value (not just a `--`-prefixed one)", async () => {
      // Not "-h": identity's own dispatcher treats a bare -h/--help as a
      // help request BEFORE cmdShow ever parses --fortress, which would
      // exercise the pre-existing help short-circuit instead of the
      // widened dash check this test targets. "-x" is not a recognized
      // flag anywhere in this dispatch, so it reaches consumeFlagValue.
      const { out, err } = streams();
      const code = await runIdentityCommand({ argv: ["show", "--fortress", "-x"], out, err });
      expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
      // The dash-leading refusal carries the equals-form escape hint so the
      // legitimate dash-leading path stays discoverable at the rejection.
      expect(err.text).toBe(
        expectedLine(
          `${MISSING_VALUE} (for a value beginning with "-", use the --fortress=<value> form)`,
        ),
      );
    });
  });

  describe("audit search (hand-rolled parser now delegating per-flag)", () => {
    it("refuses a missing value with the exact canonical shape", async () => {
      const { out, err } = streams();
      const code = await runAuditCommand({ argv: ["search", "--fortress"], out, err });
      expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
      expect(err.text).toBe(expectedLine(MISSING_VALUE));
    });

    it("refuses a duplicate occurrence, while --type still parses normally", async () => {
      const { out, err } = streams();
      const code = await runAuditCommand({
        argv: ["search", "--fortress", "/a", "--type", "x", "--fortress", "/b"],
        out,
        err,
      });
      expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
      expect(err.text).toBe(expectedLine(DUPLICATE));
    });
  });

  describe("audit-chain export (sync parse-result + async throw shape)", () => {
    it("parseExportArgs surfaces a missing value as .error; runExport still refuses (defense in depth)", async () => {
      const parsed = parseExportArgs(["--fortress"]);
      expect(parsed.error).toBe(MISSING_VALUE);
      await expect(runAuditChainExport(parsed)).rejects.toThrow(MISSING_VALUE);
    });

    it("parseExportArgs surfaces a duplicate occurrence as .error", async () => {
      const parsed = parseExportArgs(["--fortress", "/a", "--fortress", "/b"]);
      expect(parsed.error).toBe(DUPLICATE);
      await expect(runAuditChainExport(parsed)).rejects.toThrow(DUPLICATE);
    });

    it("finding #3: --fortress and --fortress-path together refuse instead of one silently winning", () => {
      const bothOrders = [
        ["--fortress", "/a", "--fortress-path", "/b"],
        ["--fortress-path", "/b", "--fortress", "/a"],
      ];
      for (const argv of bothOrders) {
        const parsed = parseExportArgs(argv);
        expect(parsed.error).toBe(aliasConflictMessage("--fortress", "--fortress-path"));
      }
    });

    it("still honors the --fortress-path alias alone and the well-formed happy path", () => {
      const parsed = parseExportArgs(["--fortress-path=/tmp/somewhere", "--operator-only"]);
      expect(parsed.error).toBeUndefined();
      expect(parsed.fortressPath).toBe("/tmp/somewhere");
      expect(parsed.operatorOnly).toBe(true);
    });

    it(
      "the real CLI dispatch (cli.ts) renders the canonical shape + exit code for a malformed --fortress, not the generic top-level 'failed to start' message",
      async () => {
        const { code, stdout, stderr } = await runCli(
          "audit-chain",
          "export",
          "--fortress",
        );
        expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
        expect(stdout).toBe("");
        expect(stderr).toBe(`${expectedLine(MISSING_VALUE)}`);
        expect(stderr).not.toContain("Sanctuary MCP Server failed to start");
      },
      CLI_SUBPROCESS_TEST_TIMEOUT_MS,
    );
  });

  describe("audit-chain repair-plan (sync Result<T, error> shape)", () => {
    it("refuses a missing value", () => {
      const result = parseRepairPlanArgs(["--fortress"], {});
      expect(result.args).toBeUndefined();
      expect(result.error).toBe(MISSING_VALUE);
    });

    it("refuses a duplicate occurrence", () => {
      const result = parseRepairPlanArgs(["--fortress", "/a", "--fortress", "/b"], {});
      expect(result.args).toBeUndefined();
      expect(result.error).toBe(DUPLICATE);
    });

    it("finding #3: --fortress and --fortress-path together refuse instead of one silently winning", () => {
      const bothOrders = [
        ["--fortress", "/a", "--fortress-path", "/b"],
        ["--fortress-path", "/b", "--fortress", "/a"],
      ];
      for (const argv of bothOrders) {
        const result = parseRepairPlanArgs(argv, {});
        expect(result.args).toBeUndefined();
        expect(result.error).toBe(aliasConflictMessage("--fortress", "--fortress-path"));
      }
    });
  });

  describe("restore-attest (--fortress/--storage alias shape)", () => {
    it("refuses a missing value with the exact canonical shape", async () => {
      const { out, err } = streams();
      const code = await runRestoreAttestCommand({ argv: ["--fortress"], out, err });
      expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
      expect(err.text).toBe(expectedLine(MISSING_VALUE));
    });

    it("refuses a duplicate --fortress occurrence with the exact canonical shape", async () => {
      const { out, err } = streams();
      const code = await runRestoreAttestCommand({
        argv: ["--fortress", "/a", "--fortress", "/b"],
        out,
        err,
      });
      expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
      expect(err.text).toBe(expectedLine(DUPLICATE));
    });

    it("refuses a duplicate --storage occurrence (the alias, checked independently)", async () => {
      const { out, err } = streams();
      const code = await runRestoreAttestCommand({
        argv: ["--storage", "/a", "--storage", "/b"],
        out,
        err,
      });
      expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
      expect(err.text).toBe(expectedLine("--storage may only be provided once"));
    });

    it("finding #3: --fortress and --storage TOGETHER refuse, in either order, instead of --storage silently winning", async () => {
      const bothOrders = [
        ["--fortress", "/a", "--storage", "/b"],
        ["--storage", "/b", "--fortress", "/a"],
      ];
      for (const argv of bothOrders) {
        const { out, err } = streams();
        const code = await runRestoreAttestCommand({ argv, out, err });
        expect(code).toBe(FORTRESS_FLAG_USAGE_EXIT_CODE);
        expect(err.text).toBe(
          expectedLine(aliasConflictMessage("--fortress", "--storage")),
        );
      }
    });

    it("now also accepts the --fortress=<path> equals form (previously rejected outright)", async () => {
      // Before this fix, restore-attest's hand-rolled parser matched ONLY
      // the bare `--fortress <path>` token form; `--fortress=<path>` fell
      // through to "Unknown flag". consumeFlagValue supports both forms,
      // which is exactly the "--fortress=value vs --fortress value can
      // diverge by verb family" defect this migration closes.
      const { out, err } = streams();
      const code = await runRestoreAttestCommand({
        argv: ["--fortress=/nonexistent/path/for/this/test", "--help"],
        out,
        err,
      });
      expect(err.text).not.toContain("Unknown flag");
      expect(code).toBe(0);
      expect(out.text).toContain("Usage: sanctuary restore-attest");
    });
  });
});
