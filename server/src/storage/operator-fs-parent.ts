import { fork, type ChildProcess } from "node:child_process";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import type { Socket } from "node:net";
import { resolveSudoIdentityDecision } from "../castle-wall/provision/fortress-custody.js";
import type { WriteFileCustodyOptions } from "./custody-fs-types.js";

/** Identity declared by the sudo resolver or the daemon's fortress owner contract. */
export interface OperatorIdentity { uid: number; gid: number }

/** Root invocation identity remains stable across legacy effective-identity sections. */
export function isPrivilegedFilesystemParent(): boolean {
  return process.getuid?.() === 0 || process.geteuid?.() === 0;
}

/** Resolve the current operator; an unresolved root invocation always refuses. */
export function filesystemOperator(path: string): OperatorIdentity {
  if (!isPrivilegedFilesystemParent()) return { uid: process.getuid?.() ?? 0, gid: process.getgid?.() ?? 0 };
  const operator = resolveSudoIdentityDecision(process.env);
  if (!operator) throw new Error(`Filesystem operator is unresolved at ${path}; run from a normal sudo session with SUDO_UID and SUDO_GID.`);
  return operator;
}

// Must match performOperatorChange in operator-fs-operations.ts and operator-fs-worker.ts.
export type OperatorChange =
  | { op: "ensureFile"; path: string; base: string; mode: number }
  | { op: "empty"; path: string; base: string; missingOk: boolean }
  | { op: "probeRuntime"; path: string }
  | { op: "prepareRuntime"; path: string; worker: string; copyNode: boolean; copyWorker: boolean }
  | { op: "removeRuntime"; path: string }
  | { op: "entryIdentity"; path: string; base: string }
  | { op: "fingerprint"; path: string; base: string }
  | { op: "inspectOwner"; path: string; base: string; uid: number; excludeDataVault?: boolean }
  | { op: "stage"; path: string; base: string }
  | { op: "publishTree"; path: string; base: string; destination: string; destinationBase: string }
  | { op: "write"; path: string; data: string | Uint8Array; options: WriteFileCustodyOptions }
  | { op: "fresh"; path: string; base: string; mode: number }
  | { op: "append"; path: string; base: string; data: string | Uint8Array; mode: number }
  | { op: "symlink"; path: string; base: string; source: string }
  | { op: "acl"; path: string; base: string; command: "chmod" | "setfacl"; args: string[]; timeoutMs: number }
  | { op: "writeDirect"; path: string; base: string; data: string | Uint8Array; mode: number }
  | { op: "mkdir"; path: string; base: string; mode: number }
  | { op: "unlink"; path: string; base: string; missingOk?: boolean; listenerProbeConfirmedStale?: boolean }
  | { op: "remove"; path: string; base: string; recursive: boolean; force: boolean }
  | { op: "rename"; path: string; base: string; destination: string; destinationBase: string }
  | { op: "link"; path: string; base: string; destination: string; destinationBase: string }
  | { op: "scaffold"; path: string; base: string; name: string }
  | { op: "tighten"; path: string; base: string }
  | { op: "mode"; path: string; base: string; mode: number }
  | { op: "exclusive"; path: string; base: string; data: string | Uint8Array; mode: number };

// Reply.progress must match the actual-work progress message in operator-fs-worker.ts.
interface Reply { id: number; ok: boolean; progress?: boolean; value?: unknown; error?: { message: string; code?: string } }
/** Shared dispatch token for the single-file boot runtime. */
export const OPERATOR_FILESYSTEM_WORKER_FLAG = "--operator-filesystem-worker";
let embeddedWorker: string | undefined;

/** Single-file boot bundles use their embedded worker entry instead of a sibling artifact. */
export function useEmbeddedOperatorFilesystemWorker(entry: string): void {
  if (sessions.size) throw new Error("Filesystem worker entry cannot change after startup");
  embeddedWorker = fileURLToPath(entry);
}

interface HelperRuntime { node: string; worker: string; args: string[] }
let preparedRuntime: HelperRuntime | undefined;

/** Select the installed closed worker bundle for account preflight. */
export function operatorFilesystemRuntimeSource(): HelperRuntime {
  // must match the closed operator-fs-worker.js build in tsup.config.ts.
  const worker = embeddedWorker ?? fileURLToPath(new URL(import.meta.url.endsWith(".ts") ? "../../dist/operator-fs-worker.js" : "./operator-fs-worker.js", import.meta.url));
  return { node: process.execPath, worker, args: embeddedWorker ? [OPERATOR_FILESYSTEM_WORKER_FLAG] : [] };
}

/** Account preflight owns this invocation-scoped runtime selection. */
export function setOperatorFilesystemRuntime(runtime: HelperRuntime | undefined): void { preparedRuntime = runtime; }

const UNKNOWN_EXIT_STATUS = "unknown";
/** A filesystem request has thirty seconds to complete before its helper is reaped. */
export const OPERATOR_REQUEST_TIMEOUT_MS = 30 * 1_000;
const MAX_INVOCATION_IDENTITIES = 3; // The operator, the dedicated agent account, and the gate account.
const sessions = new Map<string, ReturnType<typeof createSession>>();
function createSession(timeoutMs = OPERATOR_REQUEST_TIMEOUT_MS, probe = false) {
  let child: ChildProcess | undefined;
  let childIdentity: OperatorIdentity | undefined;
  let closing = false;
  let stoppingError: Error | undefined;
  let nextId = 0; // Request sequence starts before the first request.
  const HELPER_DIAGNOSTIC_CHARS = 4096; // A bounded startup diagnostic, four thousand ninety-six characters.
  const waiting = new Map<number, { resolve: (value: unknown) => void; reject: (error: Error) => void; timer: ReturnType<typeof setTimeout>; renew: () => void }>();

  function start(operator: OperatorIdentity): ChildProcess {
    if (closing) throw new Error("Filesystem helper is closing; retry after it exits");
    if (child) {
      if (childIdentity?.uid !== operator.uid || childIdentity.gid !== operator.gid) throw new Error("Filesystem helper operator changed during this invocation");
      return child;
    }
    const source = import.meta.url.endsWith(".ts");
    // Must match operator-fs-worker in tsup.config.ts; bundles place the worker beside the CLI.
    const worker = preparedRuntime?.worker ?? embeddedWorker ?? fileURLToPath(new URL(source ? "./operator-fs-worker.ts" : "./operator-fs-worker.js", import.meta.url));
    // Node's Unix spawn clears supplementary groups before setgid/setuid; the child verifies its complete identity before accepting work.
    // Must match assertOperatorIdentity in operator-fs-worker.ts.
    const started = fork(worker, [...(preparedRuntime?.args ?? (embeddedWorker ? [OPERATOR_FILESYSTEM_WORKER_FLAG] : [])), String(operator.uid), String(operator.gid)], {
      cwd: "/",
      // Terminal interrupts stay with the parent; closing IPC still ends this helper.
      detached: true,
      execPath: preparedRuntime?.node ?? process.execPath,
      uid: operator.uid,
      gid: operator.gid,
      execArgv: source && !preparedRuntime ? ["--import", createRequire(import.meta.url).resolve("tsx")] : [],
      env: { PATH: process.env.PATH, LANG: process.env.LANG },
      stdio: ["ignore", "ignore", "pipe", "ipc"],
      serialization: "advanced",
    });
    let diagnostic = "";
    started.stderr?.on("data", (chunk: Buffer) => { diagnostic = (diagnostic + chunk.toString()).slice(-HELPER_DIAGNOSTIC_CHARS); });
    // Diagnostics must not keep an otherwise idle invocation alive.
    (started.stderr as Socket | null)?.unref();
    child = started;
    childIdentity = operator;
    const reapHelper = (): void => {
      void close().catch(error => {
        process.stderr.write(`Filesystem helper cleanup failed: ${String(error)}\n`);
        process.exitCode = 1; // Generic unsuccessful process exit status.
      });
    };
    process.once("beforeExit", reapHelper);
    started.once("exit", () => process.off("beforeExit", reapHelper));
    const fail = (error: Error): void => {
      for (const pending of waiting.values()) { clearTimeout(pending.timer); pending.reject(error); }
      waiting.clear();
      if (child === started) { child = undefined; childIdentity = undefined; closing = false; stoppingError = undefined; }
    };
    started.on("message", (reply: Reply) => {
      if (stoppingError) return;
      const pending = waiting.get(reply.id);
      if (!pending) return;
      if (reply.progress) { pending.renew(); return; }
      clearTimeout(pending.timer);
      waiting.delete(reply.id);
      if (reply.ok) pending.resolve(reply.value);
      else pending.reject(Object.assign(new Error(reply.error?.message ?? "Filesystem helper refused"), { code: reply.error?.code }));
      if (waiting.size === 0) { started.unref(); started.channel?.unref(); }
    });
    const stop = (error: Error): void => {
      if (stoppingError) return;
      closing = true;
      stoppingError = error;
      // Refusal follows helper exit so no outstanding change can complete after it.
      started.ref();
      started.kill("SIGKILL");
    };
    started.on("error", error => {
      if (started.pid === undefined) fail(error);
      else stop(error);
    });
    started.on("exit", (code, signal) => fail(stoppingError ?? new Error(`Filesystem helper exited before completing the change (${code ?? signal ?? UNKNOWN_EXIT_STATUS}): ${diagnostic.trim()}`)));
    return started;
  }

  /** Internal privileged dispatch; ordinary callers use operatorChange in operator-fs.ts. */
  async function dispatch(change: OperatorChange, operator: OperatorIdentity): Promise<unknown> {
    if (!isPrivilegedFilesystemParent() && !probe) throw new Error("Filesystem helper dispatch requires a privileged parent");
    if (!operator || !Number.isSafeInteger(operator.uid) || !Number.isSafeInteger(operator.gid) || operator.uid <= 0 || operator.gid <= 0) {
      throw new Error(`Filesystem change refused at ${change.path}: a non-root operator uid and gid are required`);
    }
    const worker = start(operator);
    worker.ref();
    worker.channel?.ref();
    const id = ++nextId;
    return new Promise((resolve, reject) => {
      const timeout = (): void => {
        if (stoppingError) return;
        closing = true;
        stoppingError = new Error(`Filesystem helper request timed out at ${change.path}`);
        // Every waiter remains pending until exit confirms the helper can no longer publish.
        worker.ref();
        worker.kill("SIGKILL");
      };
      const pending = { resolve, reject, timer: setTimeout(timeout, timeoutMs), renew: (): void => {
        clearTimeout(pending.timer);
        pending.timer = setTimeout(timeout, timeoutMs);
      } };
      waiting.set(id, pending);
      worker.send({ id, change }, (error) => {
        if (error && !stoppingError) {
          closing = true;
          stoppingError = error;
          worker.kill("SIGKILL");
        }
      });
    });
  }

  /** Stop the invocation's helper and wait for its exit, including in test teardown. */
  async function close(): Promise<void> {
    const current = child;
    if (!current) return;
    // Reaping remains live until the helper exits, including from beforeExit.
    closing = true;
    current.ref();
    await new Promise<void>((resolve) => {
      current.once("exit", () => resolve());
      if (current.connected) current.disconnect();
      else current.kill("SIGKILL");
    });
  }

  return { dispatch, close };
}

/** Start the selected runtime once as the operator before any account work. */
export async function probeOperatorFilesystemRuntime(operator: OperatorIdentity, timeoutMs = OPERATOR_REQUEST_TIMEOUT_MS): Promise<void> {
  const session = createSession(timeoutMs, true);
  try { await session.dispatch({ op: "probeRuntime", path: preparedRuntime?.worker ?? operatorFilesystemRuntimeSource().worker }, operator); }
  finally { await session.close(); }
}

/** Dispatch independently to the operator or the declared account process. */
export async function dispatchOperatorChange(change: OperatorChange, operator: OperatorIdentity): Promise<unknown> {
  if (!operator || !Number.isSafeInteger(operator.uid) || !Number.isSafeInteger(operator.gid) || operator.uid <= 0 || operator.gid <= 0) throw new Error(`Filesystem change refused at ${change.path}: a non-root operator uid and gid are required`);
  const key = `${operator.uid}:${operator.gid}`;
  let session = sessions.get(key);
  if (!session) {
    // Only the operator, dedicated agent account, and gate account may participate in one invocation.
    if (sessions.size >= MAX_INVOCATION_IDENTITIES) throw new Error("Filesystem helper identity limit reached: operator, dedicated agent account, and gate account only");
    session = createSession();
    sessions.set(key, session);
  }
  return session.dispatch(change, operator);
}

/** Reap all declared identity processes before releasing invocation state. */
export async function closeOperatorFilesystem(): Promise<void> {
  await Promise.all([...sessions.values()].map(session => session.close()));
  sessions.clear();
  embeddedWorker = undefined;
  preparedRuntime = undefined;
}

/** Run a synchronous kernel bind or close under declared operator credentials. */
export function withOperatorIdentitySync(operator: OperatorIdentity, action: () => undefined): void {
  if (!isPrivilegedFilesystemParent()) { action(); return; }
  if (!operator || operator.uid <= 0 || operator.gid <= 0 || !process.seteuid || !process.setegid || !process.getgroups || !process.setgroups) throw new Error("Synchronous filesystem section requires a non-root operator and complete credential APIs");
  const uid = process.geteuid!();
  const gid = process.getegid!();
  const groups = process.getgroups();
  // No asynchronous continuation may outlive this credential section.
  try {
    process.setgroups([]);
    process.setegid(operator.gid);
    process.seteuid(operator.uid);
    action();
  } finally {
    process.seteuid(uid);
    process.setegid(gid);
    process.setgroups(groups);
  }
}
