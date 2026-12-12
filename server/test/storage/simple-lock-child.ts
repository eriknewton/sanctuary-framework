// fail-before-exempt: simplification: Wave 2A replace 3627-LOC lock maze with clean socket+O_EXCL implementation
import { withPathLock, acquireMasterWriteBarrier, withExclusiveMasterRotationBarrier } from "../../src/storage/cross-process-lock.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { open, rm } from "node:fs/promises";
import { join } from "node:path";
const [mode, target] = process.argv.slice(2);
const released = new Promise<void>(resolve => process.once("message", () => resolve()));
try {
  if (mode === "race") {
    process.send!({ ready: true }); await released;
    for (let i = 0; i < 12; i++) {
      await withPathLock(target!, "lock", async () => {
        const sentinel = join(target!, "exclusive-witness");
        const held = await open(sentinel, "wx");
        try { await new Promise(resolve => setTimeout(resolve, 2)); }
        finally { await held.close(); await rm(sentinel); }
      }, { kernelBacked: true, retryMs: 1 });
    }
  } else if (mode === "kernel") {
    await withPathLock(target!, "lock", async () => { process.send!({ ready: true }); await released; }, {
      kernelBacked: true, __testAfterKernelSocketAcquired: path => { process.send!({ path }); },
    });
  } else if (mode === "reader") {
    const lease = await acquireMasterWriteBarrier(new FilesystemStorage(target!), "_meta", "rotation");
    try { process.send!({ ready: true, path: lease.socketPath }); await released; } finally { await lease.release(); }
  } else {
    await withExclusiveMasterRotationBarrier(new FilesystemStorage(target!), "_meta", "rotation", async () => {
      process.send!({ ready: true }); await released;
    });
  }
  process.disconnect?.();
} catch (error) { process.send?.({ error: String(error) }); process.exitCode = 1; process.disconnect?.(); }
