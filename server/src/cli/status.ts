/**
 * `sanctuary status` — local dashboard status.
 *
 * Opens a local
 * bearer-authenticated request against the local daemon and renders
 * GET /api/status. Catalog contract (API Parity Catalog §4):
 *
 *   sanctuary status [--output json|yaml|table] [--verbose]
 *
 * Output includes pending approvals, connected clients, policy, baseline,
 * and Castle Wall liveness. Exit codes: 0 success; 1 user error / invalid args;
 * 2 daemon unavailable / system error; 3 auth failure (operator token refused); 4 not authorized / capability denied.
 */

import { Writable } from "node:stream";
import {
  dashboardRequest,
  DashboardRequestError,
  type DashboardRequestContext,
} from "./dashboard-request.js";

import { argvTokenForDisplay } from "./argv.js";

export interface StatusCommandArgs {
  argv: string[];
  out?: Writable;
  err?: Writable;
  /** Dashboard base URL override (tests); env SANCTUARY_DASHBOARD_URL also works. */
  dashboardUrl?: string;
}

type OutputMode = "table" | "json" | "yaml";

const HELP = `sanctuary status. Unified daemon status over the dashboard API.

Usage: sanctuary status [--output json|yaml|table] [--verbose]

Options:
  --output <mode>   Output format: table (default), json, yaml
  --verbose         Reserved; accepted for forward compatibility
  --help, -h        Show this help

Opens a bearer-authenticated request with the local Sanctuary daemon
(SANCTUARY_DASHBOARD_URL, default http://127.0.0.1:3502) and reports
pending approvals, connected clients, and Castle Wall liveness.

Exit codes:
  0  success
  1  invalid arguments
  2  daemon unavailable or system error
  3  auth failure (operator token refused)
  4  not authorized (capability denied)
`;

export async function runStatusCommand(args: StatusCommandArgs): Promise<number> {
  const out = args.out ?? process.stdout;
  const err = args.err ?? process.stderr;

  if (args.argv.includes("--help") || args.argv.includes("-h")) {
    out.write(HELP);
    return 0;
  }

  let output: OutputMode = "table";
  for (let i = 0; i < args.argv.length; i++) {
    const arg = args.argv[i]!;
    if (arg === "--output") {
      const value = args.argv[i + 1];
      if (value !== "json" && value !== "yaml" && value !== "table") {
        err.write(
          `sanctuary status: --output must be json, yaml, or table\nnext: run \`sanctuary status --help\`\n`,
        );
        return 1;
      }
      output = value;
      i++;
    } else if (arg.startsWith("--output=")) {
      const value = arg.slice("--output=".length);
      if (value !== "json" && value !== "yaml" && value !== "table") {
        err.write(
          `sanctuary status: --output must be json, yaml, or table\nnext: run \`sanctuary status --help\`\n`,
        );
        return 1;
      }
      output = value;
    } else if (arg === "--verbose") {
      // Reserved (catalog flag); full status is already the verbose view.
    } else {
      err.write(
        `sanctuary status: unknown option ${argvTokenForDisplay(arg)}\nnext: run \`sanctuary status --help\`\n`,
      );
      return 1;
    }
  }

  const ctx: DashboardRequestContext = {};
  if (args.dashboardUrl !== undefined) ctx.dashboardUrl = args.dashboardUrl;

  let status: Record<string, unknown>;
  try {
    status = (await dashboardRequest("/api/status", undefined, ctx)) as Record<string, unknown>;
  } catch (cause) {
    return renderFailure(cause, err);
  }

  if (output === "json") {
    out.write(`${JSON.stringify(status, null, 2)}\n`);
  } else if (output === "yaml") {
    out.write(toYaml(status));
  } else {
    out.write(renderTable(status));
  }
  return 0;
}

function renderFailure(cause: unknown, err: Writable): number {
  if (cause instanceof DashboardRequestError) {
    if (cause.kind === "auth") {
      const code = cause.status === 403 ? 4 : 3;
      err.write(
        `sanctuary status: ${code === 4 ? "capability denied for this client" : "operator token refused"}\n` +
          `next: check SANCTUARY_DASHBOARD_AUTH_TOKEN, then re-run \`sanctuary status\`\n`,
      );
      return code;
    }
    if (cause.kind === "not-implemented") {
      err.write(
        `sanctuary status: this daemon does not serve /api/status (upgrade or restart the dashboard)\n` +
          `next: restart the Sanctuary dashboard on a build that serves the dashboard API\n`,
      );
      return 2;
    }
    err.write(
      `sanctuary status: daemon unavailable\n` +
        `next: start the dashboard (\`sanctuary dashboard\`) or set SANCTUARY_DASHBOARD_URL\n` +
        `linux service: \`systemctl status sanctuary\`\n`,
    );
    return 2;
  }
  err.write(
    `sanctuary status: ${cause instanceof Error ? cause.message : String(cause)}\n`,
  );
  return 2;
}

/**
 * Render the default `sanctuary status` table (the human-readable output when no
 * `--output json|yaml` is given). Reads the `/api/status` document shape, including
 * the evidence-gated `castle_wall.arm_state` line. Exported so the status-command
 * tests can assert the rendered table values directly (e.g. the castle-wall line
 * reflects the honest arm-state, not a stale field); not part of the public CLI API.
 */
export function renderTable(status: Record<string, unknown>): string {
  const daemon = asRecord(status.daemon);
  const listener = asRecord(status.listener);

  const identity = asRecord(status.identity);
  const castleWall = asRecord(status.castle_wall);

  const lines = typeof status.standalone_mode === "boolean" ? [
    `Sanctuary daemon status`,
    `  mode:         ${status.standalone_mode ? "standalone" : "connected"}`,
    `  decisions:    ${status.decision_capable === true ? "available" : "unavailable"}`,
    `  pending:      ${str(status.pending_count)}`,
    `  clients:      ${str(status.connected_clients)}`,
  ] : [
    `Sanctuary daemon status`,
    `  ok:           ${status.ok === true ? "yes" : "no"}`,
    `  version:      ${str(status.version)}`,
    `  daemon:       ${str(daemon?.mode)}${daemon?.pid !== undefined ? ` (pid ${str(daemon.pid)})` : ""}`,
    `  listener:     ${str(listener?.host)}:${str(listener?.port)} (${listener?.tls === true ? "https" : "http"})`,
    `  identity:     ${identity ? `${str(identity.label)} (${str(identity.did)})` : "none"}`,
    `  castle wall:  ${str(castleWall?.arm_state)}`,
  ];
  // ADDITIVE line: the vault's OWN wall claim, from the same `/api/status`
  // document. `arm_state` above is unchanged. The line appears only when the
  // document carries the field (a fortress that predates the state omits it),
  // so this table is byte-identical for every such fortress. Must match the
  // value vocabulary in castle-wall/provision-state.ts.
  if (typeof castleWall?.castle_wall_provision === "string") {
    lines.push(`  vault on wall: ${castleWall.castle_wall_provision}`);
  }
  // S5-P (design section 6): the exclusive-egress posture is a first-class
  // status line on this surface whenever a fine-grained agent is provisioned.
  // `coarse_only` above is the DISTINCT non-green arm-state; this line carries
  // the mode + the why so the CLI never reduces the degrade to a bare token.
  const exclusive = asRecord(castleWall?.exclusive_egress);
  if (exclusive && exclusive.fine_grained_declared === true) {
    const live = exclusive.exclusive_egress_live === true;
    const mode = typeof exclusive.mode === "string" ? exclusive.mode : null;
    const reasons = Array.isArray(exclusive.reasons)
      ? exclusive.reasons.filter((r): r is string => typeof r === "string")
      : [];
    lines.push(
      `  exclusive egress: ${live ? "live" : `NOT live${mode ? ` (${mode})` : ""}`}` +
        (reasons.length > 0 ? ` - ${reasons.join("; ")}` : ""),
    );
  }
  const liveness = asRecord(status.castle_wall_liveness);
  if (liveness) {
    for (const component of ["wall", "agent", "coverage"]) {
      const verdict = asRecord(liveness[component]);
      const reasons = Array.isArray(verdict?.reasons) ? verdict.reasons.filter((reason): reason is string => typeof reason === "string") : [];
      lines.push(`  liveness ${component}: ${str(verdict?.state)}${reasons.length ? ` (${reasons.join(", ")})` : ""}`);
    }
  }
  return `${lines.join("\n")}\n`;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function str(value: unknown): string {
  if (value === undefined || value === null) return "unknown";
  return String(value);
}

/**
 * Minimal YAML rendering for plain JSON data (objects, arrays, scalars).
 * Sufficient for the /api/status document; no dependency added.
 */
export function toYaml(value: unknown, indent = 0): string {
  const pad = "  ".repeat(indent);
  if (value === null || value === undefined) return `${pad}null\n`;
  if (typeof value !== "object") return `${pad}${yamlScalar(value)}\n`;
  if (Array.isArray(value)) {
    if (value.length === 0) return `${pad}[]\n`;
    return value
      .map((item) => {
        if (typeof item === "object" && item !== null) {
          return `${pad}-\n${toYaml(item, indent + 1)}`;
        }
        return `${pad}- ${yamlScalar(item)}\n`;
      })
      .join("");
  }
  const entries = Object.entries(value as Record<string, unknown>);
  if (entries.length === 0) return `${pad}{}\n`;
  return entries
    .map(([key, item]) => {
      if (typeof item === "object" && item !== null) {
        const nested = toYaml(item, indent + 1);
        return `${pad}${key}:\n${nested}`;
      }
      return `${pad}${key}: ${yamlScalar(item)}\n`;
    })
    .join("");
}

function yamlScalar(value: unknown): string {
  if (value === null || value === undefined) return "null";
  if (typeof value === "string") {
    // Quote anything that could parse as a non-string or contains
    // structure characters.
    if (/^[A-Za-z0-9._/-]+$/.test(value) && !/^(true|false|null|~|[0-9.+-]+)$/i.test(value)) {
      return value;
    }
    return JSON.stringify(value);
  }
  return String(value);
}
