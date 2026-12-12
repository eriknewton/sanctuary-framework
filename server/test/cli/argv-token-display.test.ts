// fail-before-exempt: simplification: Wave 1B feature museum excision
// fail-before-exempt: simplification: Wave 1A feature museum excision
/**
 * CLI refusals never print an unrecognized argv token.
 *
 * Every operator-facing refusal for an unrecognized flag, option, argument,
 * or subcommand renders the offending token through the one shared
 * formatter in src/cli/argv.ts (`argvTokenForDisplay`), and every
 * "unexpected error" refusal renders a caught value through
 * `caughtErrorForDisplay`. An unrecognized token prints as
 * `<argument not shown>` whatever its shape, because a value typed in the
 * wrong slot can look exactly like a long flag or a verb. The only token
 * printed is a single lowercase short flag.
 *
 * Scope. Covered: every refusal of an unrecognized or unexpected token in the
 * CLI modules (src/cli/**, src/cli.ts, every src/**\/cli.ts, and the offline
 * transparency verifier); every interpolation of a credential-named
 * identifier in any string form in those modules (template, `+`
 * concatenation with at least one literal operand, `format(...)` with a
 * literal format string); and the "unexpected error" lines in
 * cli/federation.ts and cli/nodes.ts. NOT covered: a generic catch block that
 * prints whatever message a callee threw (for example the exit verbs'
 * top-level catch, recorded in OUT_OF_SCOPE below), and string building the
 * census does not parse (`+=`, `.concat(...)`, `[...].join(...)`, a `+`
 * chain with no literal operand, or `format(...)` whose format string is not a
 * literal).
 *
 * Three layers, each over the full set:
 *   1. the formatter's own contract;
 *   2. a source census over every CLI module, parsed with the TypeScript
 *      compiler: every refusal-shaped template literal, `+` concatenation,
 *      and `format(...)` call must interpolate only a whole formatter call or
 *      an allowlisted non-token (every allowlist entry must still exist, and
 *      the formatter-site count is exact, so neither list can rot);
 *   3. a behavioral table that drives every reachable refusal path with a
 *      `--flag=VALUE` token, a dash-leading value, a value shaped like a long
 *      flag, and (in positional slots) a value shaped like a verb, asserts
 *      that a refusal was produced, and asserts no value appears in what the
 *      operator sees (stdout, stderr, injected streams, console, and every
 *      thrown message, string throw, and `cause` the top-level printer could
 *      render).
 */

import { mkdtempSync, readFileSync, readdirSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import { Writable } from "node:stream";
import ts from "typescript";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
  ARGV_TOKEN_NOT_SHOWN,
  argvTokenForDisplay,
  caughtErrorForDisplay,
  consumeFlagValue,
  consumeFlagValues,
} from "../../src/cli/argv.js";
import { CLI_SUBPROCESS_TEST_TIMEOUT_MS, runCli } from "./helpers/run-cli";

// Must match ARGV_TOKEN_NOT_SHOWN in src/cli/argv.ts.
const EXPECTED_NOT_SHOWN = "<argument not shown>";

// Value markers. MARK has no flag or verb shape; the other two are the shapes
// a real value can take: a hyphenated multi-word value typed after `--`, and a
// lowercase hex string (24 = 12 bytes, hex-encoded) in a verb slot.
const MARK = "Zq9VALUEmark";
const FLAG_SHAPED_MARK = "correct-horse-battery-staple";
const HEX_MARK = "deadbeef0123456789abcdef";
const MARKERS = [MARK, FLAG_SHAPED_MARK, HEX_MARK];

const FLAG_WITH_VALUE = `--zz-not-a-flag=${MARK}`;
const DASH_VALUE = `-${MARK}`;
const DOUBLE_DASH_VALUE = `--${MARK}`;
const FLAG_SHAPED_VALUE = `--${FLAG_SHAPED_MARK}`;
const POSITIONAL_VALUE = MARK;
const VERB_SHAPED_VALUE = HEX_MARK;
const FORTRESS_FLAG_WITH_VALUE = `--fortress-zz=${MARK}`;
const FORTRESS_DASH_VALUE = `--fortress${MARK}`;
const FORTRESS_FLAG_SHAPED_VALUE = `--fortress-${FLAG_SHAPED_MARK}`;

describe("argv token display formatter", () => {
  it("pins the placeholder text", () => {
    expect(ARGV_TOKEN_NOT_SHOWN).toBe(EXPECTED_NOT_SHOWN);
  });

  it("prints only a single lowercase short flag", () => {
    expect(argvTokenForDisplay("-h")).toBe("-h");
    expect(argvTokenForDisplay("-x")).toBe("-x");
  });

  it("never prints any other token, whatever its shape", () => {
    for (const token of [
      undefined,
      "",
      "-",
      "--",
      "-A",
      "-ab",
      "--name",
      `--output-file=${MARK}`,
      FLAG_WITH_VALUE,
      DASH_VALUE,
      DOUBLE_DASH_VALUE,
      FLAG_SHAPED_VALUE,
      `${FLAG_SHAPED_VALUE}=x`,
      POSITIONAL_VALUE,
      VERB_SHAPED_VALUE,
      FLAG_SHAPED_MARK,
      "frobnicate",
      "operator-cloud",
      "claude-code",
      "has space",
    ]) {
      expect(argvTokenForDisplay(token), String(token)).toBe(EXPECTED_NOT_SHOWN);
    }
  });

  it("renders a caught value as its error class name only", () => {
    expect(caughtErrorForDisplay(new TypeError(`bad ${MARK}`))).toBe("TypeError");
    expect(caughtErrorForDisplay(new Error(MARK))).toBe("Error");
    for (const shape of [FLAG_SHAPED_MARK, `${MARK}Error`, "Error", "TypeError"]) {
      const renamed = new Error("x");
      renamed.name = shape;
      expect(caughtErrorForDisplay(renamed), shape).toBe("Error");
      const renamedType = new TypeError("x");
      renamedType.name = shape;
      expect(caughtErrorForDisplay(renamedType), shape).toBe("TypeError");
    }
    class CalleeError extends Error {
      constructor() {
        super(MARK);
        this.name = `${MARK}Error`;
      }
    }
    expect(caughtErrorForDisplay(new CalleeError())).toBe("Error");
    expect(caughtErrorForDisplay({ name: `${MARK}Error`, message: MARK })).toBe("error");
    expect(caughtErrorForDisplay(MARK)).toBe("error");
    expect(caughtErrorForDisplay(undefined)).toBe("error");
  });

  it("consumeFlagValue and consumeFlagValues refusals name the flag, never the next token", () => {
    const cases: string[][] = [
      ["--fortress", DASH_VALUE],
      ["--fortress", FLAG_SHAPED_VALUE],
      ["--fortress", "a", "--fortress", MARK],
      ["--fortress="],
    ];
    for (const argv of cases) {
      const single = consumeFlagValue(argv, "--fortress");
      expect(single.error, argv.join(" ")).toBeDefined();
      const multi = consumeFlagValues(argv, "--fortress");
      for (const text of [single.error ?? "", multi.error ?? ""]) {
        for (const m of MARKERS) expect(text).not.toContain(m);
      }
    }
  });
});

// ── Source census ────────────────────────────────────────────────────

const SERVER_ROOT = join(import.meta.dirname, "..", "..");
const SRC = join(SERVER_ROOT, "src");

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir)) {
    const p = join(dir, entry);
    if (statSync(p).isDirectory()) out.push(...walk(p));
    else if (p.endsWith(".ts")) out.push(p);
  }
  return out;
}

/**
 * Every CLI module: src/cli/**, src/cli.ts, any src/**\/cli.ts, the offline verifier.
 * Must match the module list in the `argvTokenForDisplay` doc comment in src/cli/argv.ts.
 */
function cliSourceFiles(): string[] {
  return walk(SRC)
    .filter((p) => {
      const rel = relative(SRC, p);
      return (
        rel.startsWith("cli/") ||
        rel === "cli.ts" ||
        rel.endsWith("/cli.ts") ||
        rel === "transparency/offline-cli.ts"
      );
    })
    .sort();
}

const REFUSAL_KEYWORD = /\b(unknown|unrecognized|unexpected)\b/i;
/**
 * Interpolations named like credential or key material are checked in every
 * string form (template, `+` concatenation, `format(...)`), refusal keyword or
 * not: a value a credential-named variable holds must never reach a message
 * without a formatter or an allowlist reason.
 */
const CREDENTIAL_NAMED =
  /passphrase|password|passwd|recovery_?key|private_?key|secret|token|mnemonic|seed_?phrase|api_?key|bearer|key_?material/i;
const FORMATTERS = new Set(["argvTokenForDisplay", "caughtErrorForDisplay"]);
const FORMATTER_MAP = "unknown.map(argvTokenForDisplay).join(\" \")";

interface AllowEntry {
  reason: string;
  /** When set, the census must find exactly this many uses, so one entry cannot silently cover a second site. */
  count?: number;
}

/**
 * Interpolations the census accepts without a formatter: not an argv token,
 * or a lookup key the verb resolves against its own known set. Keyed
 * `<path relative to src>|<expression>`. Full-set: every entry must be
 * matched by the census, so a removed site removes its entry.
 */
const ALLOWLIST: Record<string, AllowEntry> = {
  "cli/agents/cli.ts|positional": { reason: "tenant lookup key named for `agents show`" },
  "cli/castle-wall.ts|reason": { reason: "probe outcome reason, not argv" },
  "cli/castle-wall.ts|report.state": { reason: "host app report field, not argv" },
  "cli/nodes.ts|HELP": { reason: "fixed help text" },
  "cli/plugin.ts|PLUGIN_HELP": { reason: "fixed help text" },
  "cli/secrets.ts|f.secret": {
    reason:
      "binding name already matched against the helper's served-name set before this line; values never enter this record",
  },
  "cli/agents/cli.ts|passphraseLabel(tenant)": {
    reason: "fixed status label for where a tenant's credential lives",
  },
  "cli/castle-wall.ts|error instanceof Error ? error.message : String(error)": {
    reason:
      "content-filter status line for a host-app probe the CLI spawns itself with no operator arguments; a status read, not a refusal of argv",
    count: 1,
  },
  "cli/reset-passphrase.ts|availability.recoveryKey.reason": { reason: "fixed availability reason text" },
  "cli/rotate-master.ts|opts.recoveryKey": {
    reason:
      "the newly minted recovery key, shown once to the operator on this terminal by design; not argv. Exactly one use: a second use of this expression is a new decision",
    count: 1,
  },
  "cli/secrets.ts|SURROGATE_BOUND_PORT": { reason: "numeric constant" },
  "cli/secrets.ts|f.reason": { reason: "fixed failure reason class" },
  "cli/secrets.ts|describeUnlockSettleCommands(f.agentUid)": {
    reason: "fixed command text built from a numeric uid",
  },
  "wrap/cli.ts|passphraseLocation": { reason: "where the credential is stored, never the value" },
  "cli/dashboard-service.ts|token": {
    reason: "one HTTP Authorization header and the shared attended one-time install/rotation output; never a refusal or service log",
    count: 2,
  },
  "cli/dashboard-request.ts|token": { reason: "Authorization request header, never printed", count: 1 },
  "cli/castle-wall-boot.ts|bootTokenPath": { reason: "file path of the boot token, not its bytes", count: 4 },
  "cli/castle-wall-observe.ts|tokenRead.length": { reason: "byte length, not content", count: 1 },
  "cli/castle-wall-observe.ts|tokenRead.mode.toString(8)": { reason: "file mode, not content", count: 1 },
  "cli/castle-wall.ts|tokenRead.length": { reason: "byte length, not content", count: 1 },
  "cli/castle-wall.ts|tokenRead.mode.toString(8)": { reason: "file mode, not content", count: 1 },
  "cli/castle-wall.ts|BOOT_TOKEN_LENGTH": { reason: "numeric constant", count: 1 },
  "cli/castle-wall.ts|ED25519_PRIVATE_KEY_BYTES": { reason: "numeric constant", count: 1 },
  "cli/secrets.ts|secret": {
    reason: "secret binding NAME (the operator's label for a stored value); values are never held in this variable",
    count: 22,
  },
  "cli/secrets.ts|b.secret": { reason: "binding NAME from the policy file", count: 2 },
  "wrap/cli.ts|String(i + 1)": { reason: "argv position, not the token" },
  "wrap/cli.ts|hint": { reason: "fixed known-flag suggestion" },
};

/**
 * Message sites this guard deliberately does NOT cover, recorded so the
 * scope stays truthful: a generic catch block that prints a callee's error
 * message is callee error text, not a refusal of an unrecognized token.
 * Keyed `<path relative to src>|<exact source text>`; each must still exist.
 */
const OUT_OF_SCOPE: Record<string, string> = {
};

interface CensusResult {
  violations: string[];
  allowlisted: Map<string, number>;
  formatterSites: string[];
}

/** Census over one parsed module; `rel` is its path relative to src. */
function censusModule(rel: string, source: string, result: CensusResult): void {
  const sf = ts.createSourceFile(rel, source, ts.ScriptTarget.Latest, true);
  const checked = new Set<ts.Node>();
  const where = (n: ts.Node): string =>
    `${rel}:${String(sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1)}`;

  const checkExpr = (expr: ts.Expression): void => {
    if (checked.has(expr)) return;
    checked.add(expr);
    // Whitespace-collapsed so a multi-line expression has a one-line allowlist key.
    const text = expr.getText(sf).replace(/\s+/g, " ");
    // The WHOLE interpolation must be the formatter call; a formatter call
    // inside a larger expression (`f(x) + x`) does not count.
    const isFormatterCall =
      ts.isCallExpression(expr) && ts.isIdentifier(expr.expression) && FORMATTERS.has(expr.expression.text);
    if (isFormatterCall || text === FORMATTER_MAP) {
      result.formatterSites.push(`${where(expr)} ${text}`);
      return;
    }
    if (ts.isStringLiteralLike(expr) || ts.isNumericLiteral(expr)) return;
    const key = `${rel}|${text}`;
    if (key in ALLOWLIST) {
      result.allowlisted.set(key, (result.allowlisted.get(key) ?? 0) + 1);
      return;
    }
    result.violations.push(`${where(expr)} interpolates ${text}`);
  };

  const staticText = (n: ts.Node): string | undefined => {
    if (ts.isStringLiteralLike(n)) return n.text;
    if (ts.isTemplateExpression(n)) {
      return n.head.text + n.templateSpans.map((sp) => sp.literal.text).join("");
    }
    return undefined;
  };

  const flattenPlus = (n: ts.Expression): ts.Expression[] => {
    const e = ts.isParenthesizedExpression(n) ? n.expression : n;
    if (ts.isBinaryExpression(e) && e.operatorToken.kind === ts.SyntaxKind.PlusToken) {
      return [...flattenPlus(e.left), ...flattenPlus(e.right)];
    }
    return [e];
  };

  /** True when an identifier inside the expression (not a string literal in it) is credential-named. */
  const credentialNamed = (expr: ts.Node): boolean => {
    let hit = false;
    const walkIds = (n: ts.Node): void => {
      if (hit) return;
      if (ts.isIdentifier(n) && CREDENTIAL_NAMED.test(n.text)) hit = true;
      else ts.forEachChild(n, walkIds);
    };
    walkIds(expr);
    return hit;
  };

  /** Checks every dynamic part when `all`, else only credential-named parts. */
  const checkParts = (parts: ts.Expression[], all: boolean): void => {
    for (const part of parts) {
      if (ts.isTemplateExpression(part)) {
        for (const sp of part.templateSpans) {
          if (all || credentialNamed(sp.expression)) checkExpr(sp.expression);
        }
      } else if (staticText(part) === undefined) {
        if (all || credentialNamed(part)) checkExpr(part);
      }
    }
  };

  const visit = (node: ts.Node): void => {
    if (ts.isTemplateExpression(node)) {
      checkParts(
        node.templateSpans.map((sp) => sp.expression),
        REFUSAL_KEYWORD.test(staticText(node)!),
      );
    } else if (
      ts.isBinaryExpression(node) &&
      node.operatorToken.kind === ts.SyntaxKind.PlusToken &&
      !(ts.isBinaryExpression(node.parent) && node.parent.operatorToken.kind === ts.SyntaxKind.PlusToken)
    ) {
      const parts = flattenPlus(node);
      if (parts.some((p) => staticText(p) !== undefined)) {
        const text = parts.map((p) => staticText(p) ?? "").join("");
        checkParts(parts, REFUSAL_KEYWORD.test(text));
      }
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf);
      const first = node.arguments[0];
      if (/(^|\.)format$/.test(callee) && first !== undefined && staticText(first) !== undefined) {
        checkParts([...node.arguments.slice(1)], REFUSAL_KEYWORD.test(staticText(first)!));
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
}

function runCensus(): CensusResult {
  const result: CensusResult = { violations: [], allowlisted: new Map(), formatterSites: [] };
  for (const file of cliSourceFiles()) censusModule(relative(SRC, file), readFileSync(file, "utf8"), result);
  return result;
}

// 33 = the 57 Wave 1A formatter sites minus 24 retired Wave 1B sites.
const EXPECTED_FORMATTER_SITES = 33;

describe("source census: refusal strings route argv tokens through the formatter", () => {
  const census = runCensus();

  it("every interpolation in a refusal string is a whole formatter call or allowlisted", () => {
    expect(census.violations).toEqual([]);
  });

  it("every allowlist entry is still in use, with its pinned use count where one is set", () => {
    expect([...census.allowlisted.keys()].sort()).toEqual(Object.keys(ALLOWLIST).sort());
    for (const [key, entry] of Object.entries(ALLOWLIST)) {
      if (entry.count !== undefined) expect(census.allowlisted.get(key), key).toBe(entry.count);
    }
  });

  it("the formatter-site count is exact", () => {
    expect(census.formatterSites.length, census.formatterSites.join("\n")).toBe(
      EXPECTED_FORMATTER_SITES,
    );
  });

  it("every recorded out-of-scope site still exists, so the stated scope stays accurate", () => {
    for (const key of Object.keys(OUT_OF_SCOPE)) {
      const sep = key.indexOf("|");
      const source = readFileSync(join(SRC, key.slice(0, sep)), "utf8");
      expect(source.includes(key.slice(sep + 1)), key).toBe(true);
    }
  });

  it("catches planted credential-named and refusal interpolations in every string form", () => {
    const planted = [
      'export const a = (passphrase: string) => "invalid passphrase: " + passphrase;',
      'import { format } from "node:util";\nexport const b = (recoveryKey: string) => format("invalid recovery key: %s", recoveryKey);',
      "export const c = (token: string) => `invalid token: ${token}`;",
      'export const d = (arg: string) => "Unknown option: " + arg;',
      "export const e = (arg: string) => `Unknown option:\n  ${arg}`;",
      "export const f = (arg: string) => `Unknown option: ${argvTokenForDisplay(arg) + arg}`;",
      'import util from "node:util";\nexport const g = (arg: string) => util.format("Unknown option: %s", arg);',
    ];
    for (const source of planted) {
      const probe: CensusResult = { violations: [], allowlisted: new Map(), formatterSites: [] };
      censusModule("planted/cli.ts", source, probe);
      expect(probe.violations.length, source).toBeGreaterThan(0);
    }
    const clean: CensusResult = { violations: [], allowlisted: new Map(), formatterSites: [] };
    censusModule(
      "planted/cli.ts",
      "export const h = (arg: string) => `Unknown option: ${argvTokenForDisplay(arg)}`;",
      clean,
    );
    expect(clean.violations).toEqual([]);
    expect(clean.formatterSites.length).toBe(1);
  });
});

// ── Behavioral table ─────────────────────────────────────────────────

class ExitSignal extends Error {}

function sink(): { stream: Writable; text: () => string } {
  let buf = "";
  const stream = new Writable({
    write(chunk, _enc, cb) {
      buf += String(chunk);
      cb();
    },
  });
  return { stream, text: () => buf };
}

interface Io {
  out: Writable;
  err: Writable;
  env: NodeJS.ProcessEnv;
}

let tempHome = "";

/** Every printable layer of a thrown value: message, string throw, and the cause chain. */
function thrownText(e: unknown, depth = 0): string {
  // 8 = a cause chain deeper than any this CLI builds; the cap only stops a cycle.
  if (depth > 8 || e === undefined || e === null) return "";
  if (e instanceof Error) {
    return `${e.name}: ${e.message}\n${String(e.stack ?? "")}\n${thrownText(e.cause, depth + 1)}`;
  }
  return `${String(e)}\n`;
}

/**
 * Runs one refusal path and returns everything an operator would see:
 * injected streams, console, raw process stdout/stderr, and every layer of
 * any thrown value (the top-level printer renders it).
 */
async function seen(run: (io: Io) => Promise<unknown> | unknown): Promise<string> {
  const out = sink();
  const err = sink();
  let captured = "";
  const collect = (...args: unknown[]): void => {
    captured += args.map((a) => (a instanceof Error ? thrownText(a) : String(a))).join(" ") + "\n";
  };
  const spies = [
    vi.spyOn(console, "error").mockImplementation(collect),
    vi.spyOn(console, "log").mockImplementation(collect),
    vi.spyOn(console, "warn").mockImplementation(collect),
    vi.spyOn(process.stdout, "write").mockImplementation(((chunk: unknown) => {
      captured += String(chunk);
      return true;
    }) as never),
    vi.spyOn(process.stderr, "write").mockImplementation(((chunk: unknown) => {
      captured += String(chunk);
      return true;
    }) as never),
    vi.spyOn(process, "exit").mockImplementation(((code?: number) => {
      throw new ExitSignal(`exit ${String(code)}`);
    }) as never),
  ];
  const env: NodeJS.ProcessEnv = {
    HOME: tempHome,
    SANCTUARY_STORAGE_PATH: join(tempHome, ".sanctuary"),
    PATH: process.env.PATH,
  };
  try {
    await run({ out: out.stream, err: err.stream, env });
  } catch (e) {
    if (!(e instanceof ExitSignal)) captured += thrownText(e);
  } finally {
    for (const s of spies) s.mockRestore();
  }
  return `${out.text()}${err.text()}${captured}`;
}

function expectRefusalWithoutValue(text: string, witness: string = EXPECTED_NOT_SHOWN): void {
  expect(text, "the path must produce a refusal").toContain(witness);
  for (const m of MARKERS) expect(text).not.toContain(m);
}

type Runner = (argv: string[], io: Io) => Promise<unknown> | unknown;

const io3 = (argv: string[], io: Io) => ({ argv, out: io.out, err: io.err, env: io.env });

/** Cases whose token sits where a subcommand, verb, target, or shell name belongs. */
const SUBCOMMAND_POSITION = / (subcommand|verb|target|action|shell)$/;

describe("behavioral table: castle-wall dispatchers in the built CLI", () => {
  for (const prefix of [["castle-wall"], ["castle-wall", "signer-helper"]]) {
    for (const token of [
      FLAG_WITH_VALUE,
      DASH_VALUE,
      FLAG_SHAPED_VALUE,
      POSITIONAL_VALUE,
      VERB_SHAPED_VALUE,
    ]) {
      it(
        `${prefix.join(" ")}: ${MARKERS.reduce((t, m) => t.replace(m, "<value>"), token)}`,
        async () => {
          const { output } = await runCli(...prefix, token);
          expectRefusalWithoutValue(output);
        },
        CLI_SUBPROCESS_TEST_TIMEOUT_MS,
      );
    }
  }
});
