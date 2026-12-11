import { dirname, relative, resolve, sep } from "node:path";
import type { OperatorChange } from "./operator-fs-parent.js";

// Must match start in operator-fs-parent.ts: real and effective identities and the supplementary group set are checked before any request.
function assertOperatorIdentity(): void {
  const [uid, gid] = process.argv.slice(2).map(Number);
  if (!uid || !gid || process.getuid?.() !== uid || process.geteuid?.() !== uid || process.getgid?.() !== gid || process.getegid?.() !== gid || (process.getgroups === undefined || process.getgroups().some(group => group !== gid))) {
    throw new Error("Filesystem helper requires the declared operator identity and cleared supplementary groups");
  }
}
assertOperatorIdentity();
// Must match OperatorChange in operator-fs-parent.ts and performOperatorChange in operator-fs-operations.ts.
process.on("message", (request: { id: number; change: OperatorChange }) => {
  const run = async (): Promise<unknown> => {
    const { performOperatorChange, refuseRootLeftover } = await import("./operator-fs-operations.js");
    const change = request.change;
    if (change.op === "probeRuntime") return;
    if (change.op === "prepareRuntime" || change.op === "removeRuntime") return performOperatorChange(change);
    const base = change.op === "write" ? change.options.fortressBase ?? change.options.ownerBase ?? dirname(change.path) : change.base;
    if (/^\/(?:proc\/self\/fd|dev\/fd)\/\d+(?:\/|$)/.test(resolve(base))) throw new Error("Parent directory descriptors require their existing capability worker");
    const target = change.op === "mode" || change.op === "empty" || change.op === "mkdir" || change.op === "tighten" || change.op === "fresh" || change.op === "acl" ? change.path : dirname(change.path);
    let cursor = resolve(base);
    await refuseRootLeftover(cursor, change.op === "tighten");
    for (const part of relative(cursor, resolve(target)).split(sep).filter(Boolean)) {
      cursor = resolve(cursor, part);
      await refuseRootLeftover(cursor, change.op === "tighten");
    }
    await refuseRootLeftover(change.path, change.op === "tighten", change.op === "unlink" && change.listenerProbeConfirmedStale === true);
    const PROGRESS_INTERVAL_MS = 1_000; // At most one progress reply per second of actual tree work.
    let lastProgress = 0;
    // Must match Reply.progress in operator-fs-parent.ts; only actual tree work renews its idle deadline.
    return performOperatorChange(change, () => {
      const now = Date.now();
      if (now - lastProgress >= PROGRESS_INTERVAL_MS) {
        lastProgress = now;
        process.send?.({ id: request.id, ok: true, progress: true });
      }
    });
  };
  void run().then(
    value => process.send?.({ id: request.id, ok: true, value }),
    (error: Error & { code?: string }) => process.send?.({ id: request.id, ok: false, error: { message: `Filesystem change refused at ${request.change.path}: ${error.message}`, code: error.code } }),
  );
});
process.on("disconnect", () => process.exit(0));
