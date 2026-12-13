#!/usr/bin/env node

import { OPERATOR_FILESYSTEM_WORKER_FLAG, useEmbeddedOperatorFilesystemWorker } from "../storage/operator-fs.js";

// Must match start in storage/operator-fs-parent.ts; the installed boot runtime is a single self-contained file.
if (process.argv[2] === OPERATOR_FILESYSTEM_WORKER_FLAG) {
  process.argv.splice(2, 1); // Remove the dispatch token, retaining Node's executable and script arguments.
  await import("../storage/operator-fs-worker.js");
} else {
  const argv = process.argv.slice(2);
  if (
    argv[0] !== "castle-wall" ||
    argv[1] !== "daemon" ||
    !argv.slice(2).includes("--safe-mode") ||
    !argv.slice(2).includes("--launchd")
  ) {
    process.stderr.write(
      "This executable is restricted to Castle Wall launchd safe mode.\n",
    );
    process.exitCode = 2;
  } else {
    useEmbeddedOperatorFilesystemWorker(import.meta.url);
    const { runSafeModeDaemon } = await import("./castle-wall.js");
    process.exitCode = await runSafeModeDaemon(argv.slice(2));
  }
}
