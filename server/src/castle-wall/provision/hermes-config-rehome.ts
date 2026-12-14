import { basename, dirname, join, relative, resolve, sep } from "node:path";
import {
  isCustodyFsError,
  readFileCustody,
  verifyDirectoryCustodyWithinBase,
  writeFileCustody,
} from "../../storage/custody-fs.js";
import { isPrivilegedFilesystemParent } from "../../storage/operator-fs.js";
import type { AgentRehomeAdapter, RestoreStepOutcome } from "./rehome.js";

const MAX_HERMES_CONFIG_BYTES = 1024 * 1024;

function trimTrailingSlashes(p: string): string {
  return p.length > 1 ? p.replace(/\/+$/, "") : p;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Pure single-pass path rewrite for `.hermes/config.yaml` when re-homing between
 * `fromHome` (e.g. `/Users/operator`) and `toHome` (e.g. `/var/sanctuary-agents/sanctuary-hermes`).
 *
 * Rewrites exact occurrences of every re-homed entry path (`<fromHome>/<destRelativePath>`)
 * — ordered longest-first so narrower child paths match before prefixes — plus
 * `<fromHome>/.hermes`, requiring both a valid leading YAML scalar/token boundary and a
 * trailing token/path boundary so unrelated archive paths (`/Volumes/archive/Users/...`)
 * and external code paths (`<fromHome>/src/...`) are never touched.
 */
export function rewriteRehomedHermesConfigPaths(
  yamlText: string,
  fromHome: string,
  toHome: string,
  adapter: AgentRehomeAdapter,
): { text: string; changed: boolean } {
  const srcRoot = trimTrailingSlashes(fromHome);
  const dstRoot = trimTrailingSlashes(toHome);
  if (!srcRoot || !dstRoot || srcRoot === dstRoot) {
    return { text: yamlText, changed: false };
  }

  const replacements = new Map<string, string>();
  for (const entry of adapter.pathsToRehome(srcRoot)) {
    const from = `${srcRoot}/${entry.destRelativePath}`.replace(/\/+/g, "/");
    const to = `${dstRoot}/${entry.destRelativePath}`.replace(/\/+/g, "/");
    replacements.set(from, to);
  }
  const bareHermesFrom = `${srcRoot}/.hermes`;
  const bareHermesTo = `${dstRoot}/.hermes`;

  const orderedKeys = [...replacements.keys()].sort((a, b) => b.length - a.length);
  const entryAlternation = orderedKeys.map((k) => `${escapeRegExp(k)}(?=$|[\\s"'/#,\\]])`);
  const bareHermesClause = `${escapeRegExp(bareHermesFrom)}(?=$|[\\s"'#,\\]])`;
  const alternation = [...entryAlternation, bareHermesClause].join("|");
  const pattern = new RegExp(`(^|[\\s"'=:\\[,])(${alternation})`, "gm");
  const next = yamlText.replace(
    pattern,
    (_whole, prefix: string, matched: string) =>
      `${prefix}${matched === bareHermesFrom ? bareHermesTo : (replacements.get(matched) ?? matched)}`,
  );
  return { text: next, changed: next !== yamlText };
}

function isAbsentPathError(err: unknown): boolean {
  if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return true;
  if (isCustodyFsError(err) && err.code === "strict_directory_missing") return true;
  return false;
}

/**
 * Safely rewrite re-homed paths inside `<targetHome>/.hermes/config.yaml` (or an explicit
 * restored/conflict `configPath` within `targetHome`) using per-component `O_NOFOLLOW`
 * directory custody, strict target-UID verification (never accepting `uid === 0` for a
 * non-root target), and atomic temp-file + `fsync` + `rename` durability via `writeFileCustody`
 * (which executes inside the UID-dropped operator worker when invoked from a root parent).
 */
export async function rewriteRehomedHermesConfigOnDisk(options: {
  targetHome: string;
  configPath?: string;
  fromHome: string;
  toHome: string;
  expectedUid: number;
  expectedGid: number;
  adapter: AgentRehomeAdapter;
}): Promise<boolean> {
  const { expectedUid, expectedGid } = options;
  if (!Number.isSafeInteger(expectedUid) || !Number.isSafeInteger(expectedGid) || expectedUid < 0 || expectedGid < 0) {
    throw new Error(`Invalid target uid/gid (${expectedUid}:${expectedGid}) for Hermes config rewrite`);
  }
  if (isPrivilegedFilesystemParent() && (expectedUid <= 0 || expectedGid <= 0)) {
    throw new Error(`Refusing privileged Hermes config rewrite for root uid/gid (${expectedUid}:${expectedGid})`);
  }

  const resolvedHome = resolve(options.targetHome);
  const resolvedConfig = resolve(options.configPath ?? join(resolvedHome, ".hermes", "config.yaml"));
  const rel = relative(resolvedHome, resolvedConfig);
  if (!rel || rel === ".." || rel.startsWith(`..${sep}`) || !basename(resolvedConfig).startsWith("config.yaml")) {
    throw new Error(`Refusing Hermes config rewrite outside target home ${resolvedHome}: ${resolvedConfig}`);
  }

  const parentDir = dirname(resolvedConfig);
  try {
    await verifyDirectoryCustodyWithinBase(parentDir, resolvedHome, {
      uid: expectedUid,
      mode: { rejectGroupOrOtherWrite: true },
      verifyEveryComponent: true,
    });
  } catch (err) {
    if (isAbsentPathError(err)) return false;
    throw err;
  }

  let raw: string;
  try {
    raw = await readFileCustody(resolvedConfig, {
      encoding: "utf8",
      uid: expectedUid,
      maxBytes: MAX_HERMES_CONFIG_BYTES,
      verifyPathIdentity: true,
      parent: {
        uid: expectedUid,
        mode: { rejectGroupOrOtherWrite: true },
      },
    });
  } catch (err) {
    if (isAbsentPathError(err)) return false;
    throw err;
  }

  const { text, changed } = rewriteRehomedHermesConfigPaths(
    raw,
    options.fromHome,
    options.toHome,
    options.adapter,
  );
  if (!changed) return false;

  await writeFileCustody(resolvedConfig, Buffer.from(text, "utf8"), {
    mode: 0o600,
    createParent: false,
    owner: { uid: expectedUid, gid: expectedGid },
    ownerBase: resolvedHome,
    fortressBase: resolvedHome,
    strictDurability: true,
    strictDirectoryBase: resolvedHome,
  });
  return true;
}

/**
 * Reverse-rewrite `.hermes/config.yaml` during rollback (`restoreRehome`), targeting the
 * exact path where the recovered file actually landed (`sourcePath` on clean restore, or
 * `conflictPath` when `sourcePath` was recreated during provisioning) and surfacing any
 * rewrite failure so rollback never overclaims `fullyRestored: true`.
 */
export async function rewriteRestoredHermesConfigStep(options: {
  steps: readonly RestoreStepOutcome[];
  operatorHome: string;
  newAccountHome: string;
  operatorUid: number;
  operatorGid: number;
  adapter: AgentRehomeAdapter;
}): Promise<{ ok: true } | { ok: false; failedPath: string; wasRestoredStep: boolean; error: string }> {
  const step = options.steps.find((s) => s.entry.destRelativePath === ".hermes/config.yaml");
  if (!step || (step.status !== "restored" && step.status !== "conflict")) {
    return { ok: true };
  }
  const targetPath = step.status === "conflict" ? step.conflictPath : step.sourcePath;
  if (!targetPath) {
    return {
      ok: false,
      failedPath: step.sourcePath,
      wasRestoredStep: step.status === "restored",
      error: "restored Hermes config conflict step omitted conflictPath",
    };
  }
  try {
    await rewriteRehomedHermesConfigOnDisk({
      targetHome: options.operatorHome,
      configPath: targetPath,
      fromHome: options.newAccountHome,
      toHome: options.operatorHome,
      expectedUid: options.operatorUid,
      expectedGid: options.operatorGid,
      adapter: options.adapter,
    });
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      failedPath: targetPath,
      wasRestoredStep: step.status === "restored",
      error: (err as Error).message,
    };
  }
}
