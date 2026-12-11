/**
 * Sanctuary Dashboard user-domain LaunchAgent (Slice 2, D2)
 *
 * Generates and validates the per-user macOS LaunchAgent that supervises the
 * standalone dashboard server. The dashboard install-service command writes
 * this unit into the operator's LaunchAgents directory. RunAtLoad starts it at
 * login; managed units restart after failure and stop retrying after a clean
 * port-conflict exit. The signed host-app bundle can also consume this format.
 *
 * This is the user-domain analogue of the root boot daemon in castle-wall-boot.ts.
 * A locked fortress parks with --allow-park while the operator unlocks in-process.
 * Plist environment values never contain an operator token or unlock secret.
 * The validator identifies this dashboard unit, rather than mere file presence.
 *
 * No em-dashes appear in this file (hyphens only).
 */

import { isAbsolute, join } from "node:path";
import { FORBIDDEN_PLIST_ENV } from "./castle-wall-boot.js";

/**
 * The LaunchAgent label (per Slice 2 spec). User session domain, NOT a
 * LaunchDaemon: the dashboard needs the user's unlock to function and must
 * never run as root.
 */
export const DASHBOARD_LAUNCHAGENT_LABEL = "ai.sanctuaryprotocol.dashboard";

/**
 * Canonical bundled path inside the signed host app that SMAppService reads.
 * Relative to the app bundle root; the Swift side resolves it against
 * `Bundle.main`.
 */
export const DASHBOARD_LAUNCHAGENT_BUNDLE_RELPATH = `Contents/Library/LaunchAgents/${DASHBOARD_LAUNCHAGENT_LABEL}.plist`;

const DASHBOARD_FORBIDDEN_ENV = [...FORBIDDEN_PLIST_ENV, "SANCTUARY_DASHBOARD_AUTH_TOKEN"];

const SAFE_NAME_RE = /^[a-zA-Z0-9._-]+$/;

function xmlEscape(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

function assertNoControlChars(value: string, what: string): void {
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1F\x7F]/.test(value)) {
    throw new Error(`${what} contains control characters; refusing to render plist.`);
  }
}

export interface DashboardLaunchAgentOptions {
  /**
   * Full argv the dashboard runs as, e.g.
   * ["/usr/local/bin/node", "/path/dist/cli.js", "dashboard", "--allow-park", "--no-open"].
   * First element must be an absolute path. The args MUST include `--allow-park`
   * (the park-not-exit opt-in that prevents the KeepAlive crash-loop on a
   * locked start).
   */
  programArguments: string[];
  /**
   * Optional absolute fortress path. Rendered as `SANCTUARY_STORAGE_PATH` in
   * the plist env. This is a PATH, not a secret, so it is safe to embed; it
   * pins the tenant the supervised dashboard boots against. Omit to inherit
   * the default `~/.sanctuary`.
   */
  fortressPath?: string;
  /** Absolute log directory. Defaults to <fortressPath>/logs when fortressPath is set. */
  logDir?: string;
  /**
   * Absolute directory of the Node interpreter (typically
   * `dirname(process.execPath)`), prepended to the agent's PATH so a
   * `#!/usr/bin/env node` shim resolves `node` under launchd's minimal PATH.
   * Same survival concern as the boot daemon. Omitted only when the program
   * path is already an absolute interpreter (dev/test).
   */
  nodeBinDir?: string;
  /**
   * Optional EXTRA non-secret env entries. Each name is checked against
   * FORBIDDEN_PLIST_ENV (the render throws if any forbidden name appears).
   * Use sparingly; the plist is world-readable.
   */
  extraEnv?: Array<[string, string]>;
}

/**
 * Render the user-domain dashboard LaunchAgent plist.
 *
 * Mirrors `castle-wall-boot.ts`'s daemon plist: `RunAtLoad=true`,
 * `KeepAlive` (failure-only for managed units), `ThrottleInterval=5` (the crash-loop dampener),
 * `StandardOutPath`/`StandardErrorPath`, `WorkingDirectory`. Fail-closed:
 * throws on a non-absolute program path, on a missing `--allow-park`, on a
 * forbidden env name, or on any control character.
 */
export function generateDashboardLaunchAgentPlist(
  opts: DashboardLaunchAgentOptions,
): string {
  if (opts.programArguments.length === 0) {
    throw new Error("programArguments must not be empty.");
  }
  const programPath = opts.programArguments[0]!;
  if (!isAbsolute(programPath)) {
    throw new Error(
      `LaunchAgent program path must be absolute (got: ${programPath}).`,
    );
  }
  // HARD CONSTRAINT (park-not-exit): the supervised dashboard MUST boot with
  // --allow-park, or a locked start exits and KeepAlive crash-loops. Refuse to
  // render a unit that would re-introduce the loop.
  if (!opts.programArguments.includes("--allow-park")) {
    throw new Error(
      "Dashboard LaunchAgent ProgramArguments must include --allow-park " +
        "(park-not-exit is required so a locked start does not crash-loop " +
        "under KeepAlive).",
    );
  }
  for (const arg of opts.programArguments) {
    assertNoControlChars(arg, "program argument");
  }

  if (opts.fortressPath !== undefined) {
    if (!isAbsolute(opts.fortressPath)) {
      throw new Error(
        `Fortress path must be absolute (got: ${opts.fortressPath}).`,
      );
    }
    assertNoControlChars(opts.fortressPath, "fortress path");
  }

  const logDir =
    opts.logDir ??
    (opts.fortressPath ? join(opts.fortressPath, "logs") : undefined);
  if (logDir !== undefined) {
    if (!isAbsolute(logDir)) {
      throw new Error(`Log dir must be absolute (got: ${logDir}).`);
    }
    assertNoControlChars(logDir, "log dir");
  }

  // PATH: prepend the interpreter dir (validated) so a CLI shim resolves node.
  const pathDirs = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];
  if (opts.nodeBinDir !== undefined) {
    if (!isAbsolute(opts.nodeBinDir)) {
      throw new Error(
        `node interpreter dir must be absolute (got: ${opts.nodeBinDir}).`,
      );
    }
    assertNoControlChars(opts.nodeBinDir, "node interpreter dir");
    if (!pathDirs.includes(opts.nodeBinDir)) {
      pathDirs.unshift(opts.nodeBinDir);
    }
  }

  const envEntries: Array<[string, string]> = [["PATH", pathDirs.join(":")]];
  if (opts.fortressPath !== undefined) {
    envEntries.push(["SANCTUARY_STORAGE_PATH", opts.fortressPath]);
  }
  for (const extra of opts.extraEnv ?? []) {
    envEntries.push(extra);
  }
  for (const [name, value] of envEntries) {
    if (DASHBOARD_FORBIDDEN_ENV.includes(name)) {
      throw new Error(
        `Refusing to embed ${name} in a world-readable LaunchAgent plist.`,
      );
    }
    if (!SAFE_NAME_RE.test(name)) {
      throw new Error(`Unsafe environment variable name: ${name}`);
    }
    assertNoControlChars(value, `environment value for ${name}`);
  }

  const argsXml = opts.programArguments
    .map((a) => `\t\t<string>${xmlEscape(a)}</string>`)
    .join("\n");
  const envXml = envEntries
    .map(
      ([k, v]) =>
        `\t\t<key>${xmlEscape(k)}</key>\n\t\t<string>${xmlEscape(v)}</string>`,
    )
    .join("\n");

  const resolvedLogDir = logDir ?? "/tmp";
  // Must match serviceMode port-race stand-down in dashboard-standalone.ts: exit zero stops this job.
  const keepAlive = opts.programArguments.includes("--service-managed")
    ? "<dict><key>SuccessfulExit</key><false/></dict>" : "<true/>";
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
\t<key>Label</key>
\t<string>${xmlEscape(DASHBOARD_LAUNCHAGENT_LABEL)}</string>
\t<key>ProgramArguments</key>
\t<array>
${argsXml}
\t</array>
\t<key>RunAtLoad</key>
\t<true/>
\t<key>KeepAlive</key>
\t${keepAlive}
\t<key>ThrottleInterval</key>
\t<integer>5</integer>
\t<key>EnvironmentVariables</key>
\t<dict>
${envXml}
\t</dict>
\t<key>StandardOutPath</key>
\t<string>${xmlEscape(join(resolvedLogDir, "dashboard.log"))}</string>
\t<key>StandardErrorPath</key>
\t<string>${xmlEscape(join(resolvedLogDir, "dashboard.err.log"))}</string>
\t<key>WorkingDirectory</key>
\t<string>/</string>
</dict>
</plist>
`;
}

/**
 * Validate that a string is a well-formed dashboard LaunchAgent plist: the
 * expected Label, `RunAtLoad=true`, a supported `KeepAlive` policy, a `--allow-park`
 * ProgramArguments entry, and NEITHER forbidden env name present. The
 * user-domain analogue of `bootServiceInstalled` (well-formed, not merely
 * present). Returns false on any deviation (fail-closed). String-based so it
 * works on a bundled plist read by the host app or by a test, with no
 * filesystem dependency.
 */
export function dashboardLaunchAgentWellFormed(contents: string): boolean {
  // Label must match exactly.
  const labelMatch = contents.match(
    /<key>\s*Label\s*<\/key>\s*<string>([\s\S]*?)<\/string>/,
  );
  if (!labelMatch || labelMatch[1] !== DASHBOARD_LAUNCHAGENT_LABEL) {
    return false;
  }
  // RunAtLoad=true (key immediately followed by <true/>).
  if (!/<key>\s*RunAtLoad\s*<\/key>\s*<true\s*\/>/.test(contents)) {
    return false;
  }
  // Both bundled and CLI-managed restart policies are accepted.
  if (!/<key>\s*KeepAlive\s*<\/key>\s*(?:<true\s*\/>|<dict><key>SuccessfulExit<\/key><false\/><\/dict>)/.test(contents)) {
    return false;
  }
  // --allow-park must be in the ProgramArguments.
  if (!/<string>\s*--allow-park\s*<\/string>/.test(contents)) {
    return false;
  }
  // Hard constraint: NEITHER forbidden env name may appear anywhere in the
  // plist (the world-readable-secret-leak guard).
  for (const forbidden of DASHBOARD_FORBIDDEN_ENV) {
    if (contents.includes(forbidden)) {
      return false;
    }
  }
  return true;
}
