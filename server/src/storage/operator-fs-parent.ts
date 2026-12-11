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
  | { op: "write"; path: string; data: string | Uint8Array; options: WriteFileCustodyOptions }
  | { op: "writeDirect"; path: string; base: string; data: string | Uint8Array; mode: number }
  | { op: "mkdir"; path: string; base: string; mode: number }
  | { op: "unlink"; path: string; base: string; missingOk?: boolean }
  | { op: "exclusive"; path: string; base: string; data: string; mode: number };

interface Reply { id: number; ok: boolean; value?: unknown; error?: { message: string; code?: string } }
/** Shared dispatch token for the single-file boot runtime. */
export const OPERATOR_FILESYSTEM_WORKER_FLAG = "--operator-filesystem-worker";
let embeddedWorker: string | undefined;

/** Single-file boot bundles use their embedded worker entry instead of a sibling artifact. */
export function useEmbeddedOperatorFilesystemWorker(entry: string): void {
  if (child) throw new Error("Filesystem worker entry cannot change after startup");
  embeddedWorker = fileURLToPath(entry);
}

let child: ChildProcess | undefined;
let childIdentity: OperatorIdentity | undefined;
let nextId = 0; // Request sequence starts before the first request.
const HELPER_DIAGNOSTIC_CHARS = 4096; // A bounded startup diagnostic, four thousand ninety-six characters.
const waiting = new Map<number, { resolve: (value: unknown) => void; reject: (error: Error) => void }>();

function start(operator: OperatorIdentity): ChildProcess {
  if (child) {
    if (childIdentity?.uid !== operator.uid || childIdentity.gid !== operator.gid) throw new Error("Filesystem helper operator changed during this invocation");
    return child;
  }
  const source = import.meta.url.endsWith(".ts");
  // Must match operator-fs-worker in tsup.config.ts; bundles place the worker beside the CLI.
  const worker = embeddedWorker ?? fileURLToPath(new URL(source ? "./operator-fs-worker.ts" : "./operator-fs-worker.js", import.meta.url));
  // Node's Unix spawn clears supplementary groups before setgid/setuid; the child verifies its complete identity before accepting work.
  // Must match assertOperatorIdentity in operator-fs-worker.ts.
  const started = fork(worker, [...(embeddedWorker ? [OPERATOR_FILESYSTEM_WORKER_FLAG] : []), String(operator.uid), String(operator.gid)], {
    uid: operator.uid,
    gid: operator.gid,
    execArgv: source ? ["--import", createRequire(import.meta.url).resolve("tsx")] : [],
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
    void closeOperatorFilesystem().catch(error => {
      process.stderr.write(`Filesystem helper cleanup failed: ${String(error)}\n`);
      process.exitCode = 1; // Generic unsuccessful process exit status.
    });
  };
  process.once("beforeExit", reapHelper);
  started.once("exit", () => process.off("beforeExit", reapHelper));
  const fail = (error: Error): void => {
    for (const pending of waiting.values()) pending.reject(error);
    waiting.clear();
    if (child === started) { child = undefined; childIdentity = undefined; }
  };
  started.on("message", (reply: Reply) => {
    const pending = waiting.get(reply.id);
    if (!pending) return;
    waiting.delete(reply.id);
    if (reply.ok) pending.resolve(reply.value);
    else pending.reject(Object.assign(new Error(reply.error?.message ?? "Filesystem helper refused"), { code: reply.error?.code }));
    if (waiting.size === 0) { started.unref(); started.channel?.unref(); }
  });
  started.on("error", fail);
  started.on("exit", () => fail(new Error(`Filesystem helper exited before completing the change: ${diagnostic.trim()}`)));
  return started;
}

/** Internal privileged dispatch; ordinary callers use operatorChange in operator-fs.ts. */
export async function dispatchOperatorChange(change: OperatorChange, operator: OperatorIdentity): Promise<unknown> {
  if (!isPrivilegedFilesystemParent()) throw new Error("Filesystem helper dispatch requires a privileged parent");
  if (!operator || !Number.isSafeInteger(operator.uid) || !Number.isSafeInteger(operator.gid) || operator.uid <= 0 || operator.gid <= 0) {
    throw new Error(`Filesystem change refused at ${change.path}: a non-root operator uid and gid are required`);
  }
  const worker = start(operator);
  worker.ref();
  worker.channel?.ref();
  const id = ++nextId;
  return new Promise((resolve, reject) => {
    waiting.set(id, { resolve, reject });
    worker.send({ id, change }, (error) => {
      if (error) { waiting.delete(id); reject(error); }
    });
  });
}

/** Stop the invocation's helper and wait for its exit, including in test teardown. */
export async function closeOperatorFilesystem(): Promise<void> {
  const current = child;
  embeddedWorker = undefined;
  if (!current) return;
  // Reaping remains live until the helper exits, including from beforeExit.
  current.ref();
  await new Promise<void>((resolve) => {
    current.once("exit", () => resolve());
    current.disconnect();
  });
}
