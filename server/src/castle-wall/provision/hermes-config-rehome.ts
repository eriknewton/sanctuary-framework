import { constants as fsConstants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { join } from "node:path";
import type { AgentRehomeAdapter } from "./rehome.js";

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
 * `<fromHome>/.hermes`, without touching non-rehomed operator paths such as
 * `<fromHome>/src/google_workspace_mcp/...`.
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
  replacements.set(`${srcRoot}/.hermes`, `${dstRoot}/.hermes`);

  const orderedKeys = [...replacements.keys()].sort((a, b) => b.length - a.length);
  const alternation = orderedKeys.map(escapeRegExp).join("|");
  const pattern = new RegExp(`(${alternation})(?=$|[\\s"'/#])`, "gm");
  const next = yamlText.replace(pattern, (matched) => replacements.get(matched) ?? matched);
  return { text: next, changed: next !== yamlText };
}

async function assertRealOwnedDirectory(dirPath: string, expectedUid: number): Promise<boolean> {
  try {
    const st = await lstat(dirPath);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Refusing Hermes config path rewrite through non-directory: ${dirPath}`);
    }
    if (st.uid !== expectedUid && st.uid !== 0) {
      throw new Error(`Refusing Hermes config path rewrite under unexpected directory uid ${st.uid}: ${dirPath}`);
    }
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return false;
    throw err;
  }
}

/**
 * Safely rewrite re-homed paths inside `<targetHome>/.hermes/config.yaml` using
 * `lstat` parent checks, `O_NOFOLLOW`, and strict target-UID ownership verification.
 * No-op on `ENOENT` or when no re-homed paths appear in the file.
 */
export async function rewriteRehomedHermesConfigOnDisk(options: {
  targetHome: string;
  fromHome: string;
  toHome: string;
  expectedUid: number;
  expectedGid: number;
  adapter: AgentRehomeAdapter;
}): Promise<boolean> {
  if (!(await assertRealOwnedDirectory(options.targetHome, options.expectedUid))) return false;
  const hermesDir = join(options.targetHome, ".hermes");
  if (!(await assertRealOwnedDirectory(hermesDir, options.expectedUid))) return false;

  const configPath = join(hermesDir, "config.yaml");
  let fh;
  try {
    fh = await open(configPath, fsConstants.O_RDWR | fsConstants.O_NOFOLLOW);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") return false;
    throw err;
  }

  try {
    const st = await fh.stat();
    if (!st.isFile()) {
      throw new Error(`Refusing Hermes config path rewrite on non-regular file: ${configPath}`);
    }
    if (st.uid !== options.expectedUid && st.uid !== 0) {
      throw new Error(`Refusing Hermes config path rewrite on unexpected uid ${st.uid}: ${configPath}`);
    }
    const raw = await fh.readFile("utf8");
    const { text, changed } = rewriteRehomedHermesConfigPaths(
      raw,
      options.fromHome,
      options.toHome,
      options.adapter,
    );
    if (!changed) return false;
    const encoded = Buffer.from(text, "utf8");
    await fh.truncate(0);
    await fh.write(encoded, 0, encoded.length, 0);
    await fh.chmod(0o600);
    await fh.chown(options.expectedUid, options.expectedGid);
    await fh.sync();
    return true;
  } finally {
    await fh.close();
  }
}
