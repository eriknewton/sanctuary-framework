/** Fresh standalone process for the durable-history restart witness; stdin EOF owns shutdown. */
import { installInMemoryKeychainStore } from "../../setup/keychain-memory-store.js";
import { startStandaloneDashboard } from "../../../src/dashboard-standalone.js";

installInMemoryKeychainStore();
const dashboard = await startStandaloneDashboard({ storagePath: process.argv[2], passphrase: process.env.SANCTUARY_PASSPHRASE,
  port: Number(process.argv[3]), distressPort: 0, host: "127.0.0.1", noConfirm: true,
  discoveryOptions: { root: process.argv[4], home: process.argv[4], env: {} } });
try {
  process.stdout.write(JSON.stringify({ ready: dashboard.getBaseUrl() }) + "\n");
  for await (const _chunk of process.stdin) { /* Parent EOF ends the serving lifetime. */ }
} finally {
  await dashboard.stop();
}
