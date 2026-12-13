import { constants } from "node:fs";
import { open, realpath } from "node:fs/promises";
import { dirname, parse } from "node:path";
import { operatorChange, type OperatorIdentity } from "./operator-fs.js";
import { closeOperatorFilesystem, operatorFilesystemRuntimeSource, setOperatorFilesystemRuntime, probeOperatorFilesystemRuntime } from "./operator-fs-parent.js";

const OTHER_READ = 0o004;
const OTHER_EXECUTE = 0o001;

/** Check the complete resolved path for an account with no supplementary groups. */
export async function accountCanReachFile(path: string, executable: boolean): Promise<boolean> {
  path = await realpath(path);
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const held = await file.stat();
    const required = OTHER_READ | (executable ? OTHER_EXECUTE : 0);
    if (!held.isFile() || (held.mode & required) !== required) return false;
  } finally { await file.close(); }
  let cursor = dirname(path);
  for (;;) {
    const folder = await open(cursor, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
    try {
      // An account without groups needs other-execute on every containing directory.
      if (((await folder.stat()).mode & OTHER_EXECUTE) === 0) return false;
    } finally { await folder.close(); }
    if (cursor === parse(cursor).root) return true;
    cursor = dirname(cursor);
  }
}

export interface AccountRuntimeDependencies {
  source?: { node: string; worker: string; args: string[] };
  change?: typeof operatorChange;
  probe?: typeof probeOperatorFilesystemRuntime;
  warn?: (message: string) => void;
}

/** Prepare reachable helper files before invoking work, and remove operator copies on every outcome. */
export async function withAccountFilesystemRuntime<T>(operator: OperatorIdentity, action: () => Promise<T>, dependencies: AccountRuntimeDependencies = {}): Promise<T> {
  const change = dependencies.change ?? operatorChange;
  let directory: string | undefined;
  try {
    try {
      const source = dependencies.source ?? operatorFilesystemRuntimeSource();
      const node = await realpath(source.node);
      const worker = await realpath(source.worker);
      const copyNode = !await accountCanReachFile(node, true);
      const copyWorker = !await accountCanReachFile(worker, false);
      if (!copyNode && !copyWorker) {
        setOperatorFilesystemRuntime({ node, worker, args: source.args });
      } else {
        // Only the operator helper copies its executable code; root passes names and identities.
        const copied = await change({ op: "prepareRuntime", path: node, worker, copyNode, copyWorker }, operator) as { directory: string; node: string; worker: string };
        directory = copied.directory;
        setOperatorFilesystemRuntime({ ...copied, args: source.args });
      }
      // Startup evidence must precede every account creation and daemon stop.
      await (dependencies.probe ?? probeOperatorFilesystemRuntime)(operator);
    } catch (error) {
      throw new Error(`Nothing has changed. Account helper files are unavailable. Install Node and Sanctuary in an account-readable location under /usr/local, then retry: ${(error as Error).message}`, { cause: error });
    }
    return await action();
  } finally {
    setOperatorFilesystemRuntime(undefined);
    try {
      if (directory) await change({ op: "removeRuntime", path: directory }, operator);
    } catch (error) {
      // SAFETY: operator-facing runtime cleanup warning; carries only temporary path and error message, never secrets.
      (dependencies.warn ?? console.warn)(`Warning: runtime copy remains at ${directory}: ${(error as Error).message}`);
    } finally { await closeOperatorFilesystem(); }
  }
}
