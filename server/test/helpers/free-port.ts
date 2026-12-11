import { createServer } from "node:net";

// The OS gives listen(0) and outgoing connections ports from 32768 up on Linux and 49152 up on macOS.
// Staying below both means nothing but another getFreePort caller is handed a port from this range.
const FIRST_PORT = 20_000;
const PORT_LIMIT = 32_768; // Exclusive; the first Linux ephemeral port.
// One block per worker, two to the seventh: above any worker count in use, with 99 ports left for each.
const WORKER_BLOCKS = 128;
const PORTS_PER_WORKER = Math.floor((PORT_LIMIT - FIRST_PORT) / WORKER_BLOCKS);

// Two suite runs on one machine share pool ids, so each process starts at its own place in the block.
let offset = process.pid % PORTS_PER_WORKER;

function canBind(port: number): Promise<boolean> {
  return new Promise((resolve, reject) => {
    const probe = createServer();
    probe.once("error", (error: NodeJS.ErrnoException) => {
      if (error.code === "EADDRINUSE" || error.code === "EACCES") resolve(false);
      else reject(error);
    });
    probe.listen(port, "127.0.0.1", () => probe.close((error) => (error ? reject(error) : resolve(true))));
  });
}

/**
 * A loopback port the caller can bind later. The probe releases the port before
 * the caller binds it, so an OS-assigned port could be given to another test in
 * between and fail with EADDRINUSE. This port comes from a block outside the
 * OS-assigned range, held by this vitest worker and never repeated until the block is used up.
 */
export async function getFreePort(): Promise<number> {
  const worker = Number(process.env.VITEST_POOL_ID ?? 0);
  // Two workers in one block could both probe the same port before either binds it, so refuse instead of sharing.
  if (!Number.isInteger(worker) || worker < 0 || worker >= WORKER_BLOCKS) {
    throw new Error(`Test ports support vitest pool ids below ${WORKER_BLOCKS}; run with fewer workers`);
  }
  for (let tried = 0; tried < PORTS_PER_WORKER; tried += 1) {
    const port = FIRST_PORT + worker * PORTS_PER_WORKER + offset;
    offset = (offset + 1) % PORTS_PER_WORKER;
    if (await canBind(port)) return port;
  }
  throw new Error("No free test port in this worker's block");
}
