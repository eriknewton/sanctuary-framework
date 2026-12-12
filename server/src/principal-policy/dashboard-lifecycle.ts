import { exec } from "node:child_process";
import { randomBytes } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { platform } from "node:os";
import { OperatorCredential } from "../http/operator-credential.js";
import {
  attachPostListenHttpServerErrorLogger,
  cleanupFailedHttpServer,
  closeHttpServer,
  DEFAULT_HTTP_SHUTDOWN_GRACE_MS,
} from "../http/server-lifecycle.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned lifecycle handler; admission and lifetime remain with the channel. */
export async function start(this: DashboardContext, opts?: {
  exitCleanOnAddrInUse?: boolean;
  silentAddrInUse?: boolean;
}): Promise<void> {
  if (this.startPromise) return this.startPromise;
  if (this.httpServer) return;
  // Prime the shared observation without waiting so the first panel can use a completed startup query.
  this.resolveTrustAnchor();
  this._addrInUse = false;
  this.startPromise = this.startHttpServer(opts);
  try {
    await this.startPromise;
  } finally {
    this.startPromise = null;
  }
}

/** Channel-owned lifecycle handler; admission and lifetime remain with the channel. */
export async function startHttpServer(this: DashboardContext, opts?: {
  exitCleanOnAddrInUse?: boolean;
  silentAddrInUse?: boolean;
}): Promise<void> {
  // C1: enforce TLS for non-loopback bindings. Plaintext approve/deny
  // over the wire is a credential-theft vector. The operator can opt
  // out via allow_plaintext_remote for tailnet/VPN environments where
  // the network layer already encrypts.
  if (this.isRemoteBinding() && !this.useTLS && !this.config.allow_plaintext_remote) {
    throw new Error(
      `Sanctuary Dashboard: refusing to start on non-loopback interface ` +
      `${this.config.host} without TLS.\n\n` +
      `  Approve/deny decisions over plaintext HTTP expose the auth token\n` +
      `  and operator decisions to network observers.\n\n` +
      `  Options:\n` +
      `    1. Configure TLS: set dashboard.tls.cert_path + dashboard.tls.key_path\n` +
      `       (for Tailscale: tailscale cert <hostname>)\n` +
      `    2. Set dashboard.allow_plaintext_remote: true if the network\n` +
      `       layer already encrypts (e.g. Tailscale, WireGuard)\n` +
      `    3. Bind to 127.0.0.1 (localhost only)\n`
    );
  }

  // C1: enforce auth token for non-loopback bindings. Without a token,
  // anyone who can reach the interface can approve/deny agent operations.
  if (this.isRemoteBinding() && !this.credential) {
    this.credential = OperatorCredential.from(randomBytes(32).toString("hex"));
    process.stderr.write(
      `\n  C1: Non-loopback binding requires authentication.\n` +
      `  Auto-generated auth token (use this to connect from remote machines).\n\n`
    );
  }

  const handler = (req: IncomingMessage, res: ServerResponse) => this.handleRequest(req, res);

  let server;
  if (this.useTLS && this.config.tls) {
    const tlsOpts = {
      cert: await readFile(this.config.tls.cert_path),
      key: await readFile(this.config.tls.key_path),
    };
    server = createHttpsServer(tlsOpts, handler);
  } else {
    server = createHttpServer(handler);
  }
  this.httpServer = server;

  return new Promise((resolve, reject) => {

    const protocol = this.useTLS ? "https" : "http";
    const baseUrl = `${protocol}://${this.config.host}:${this.config.port}`;
    const onStartupError = (err: NodeJS.ErrnoException) => {
      void cleanupFailedHttpServer(server).finally(() => {
        if (this.httpServer === server) this.httpServer = null;
        if (err.code === "EADDRINUSE") {
          const port = this.config.port;
          // Slice 2 single-owner: on the supervised path, another owner already
          // holds the port (the LaunchAgent process, or a prior in-app spawn).
          // This is NOT a crash; resolve cleanly so the boot path can exit 0
          // and KeepAlive SuccessfulExit=false suppresses restart (unconditional
          // KeepAlive=true still restarts). At most one listener survives; EADDRINUSE
          // loses, quietly.
          if (opts?.exitCleanOnAddrInUse) {
            this._addrInUse = true;
            if (!opts?.silentAddrInUse) {
              process.stderr.write(
                `\n  Sanctuary Dashboard: port ${port} already owned by another ` +
                `instance; standing down (single-owner).\n\n`,
              );
            }
            resolve();
            return;
          }
          process.stderr.write(
            `\n  ╔══════════════════════════════════════════════════════════════╗\n` +
            `  ║  Port ${port} is already in use.                              ║\n` +
            `  ║                                                              ║\n` +
            `  ║  Another Sanctuary Dashboard may still be running.           ║\n` +
            `  ║  To fix: lsof -ti:${port} | xargs kill                        ║\n` +
            `  ║  Then restart the dashboard.                                 ║\n` +
            `  ╚══════════════════════════════════════════════════════════════╝\n\n`
          );
        }
        reject(err);
      });
    };
    server.once("error", onStartupError);

    server.listen(this.config.port, this.config.host, () => {
      server.off("error", onStartupError);
      attachPostListenHttpServerErrorLogger(
        server,
        "Sanctuary Principal Dashboard HTTP server",
      );
      // Generate a pre-authenticated one-click URL
      const sessionUrl = this.credential ? this.createSessionUrl() : baseUrl;

      // Print dashboard URL
      // Must match DASHBOARD_URL_LINE and DASHBOARD_TOKEN_HINT_CHARS in server/test/demo/seed-fortress.test.ts:
      // the URL line, then one hint line showing the token's first and last four characters.
      process.stderr.write(
        `\n  Sanctuary Principal Dashboard: ${baseUrl}\n`
      );
      const hint = this.config.service_mode ? undefined : this.credential?.hint();
      if (hint !== undefined) {
        process.stderr.write(
          `  Auth token: ${hint}\n`
        );
      }
      process.stderr.write(`\n`);

      // Auto-open in default browser (default: true for localhost)
      // Skip in test environments to avoid spawning browsers during CI/test runs
      const isTest = !!(process.env.VITEST || process.env.NODE_ENV === "test" || process.env.CI);
      const isLocalhost = this.config.host === "127.0.0.1" || this.config.host === "localhost" || this.config.host === "::1";
      const shouldAutoOpen = !isTest && (this.config.auto_open ?? isLocalhost);
      if (shouldAutoOpen) {
        this.openInBrowser(sessionUrl);
      }

      resolve();
    });
  });
}

/** Channel-owned lifecycle handler; admission and lifetime remain with the channel. */
export async function stop(this: DashboardContext): Promise<void> {
  if (this.stopPromise) return this.stopPromise;
  const closed = this.stopHttpServer();
  const quiesced = Promise.resolve();
  this.stopPromise = (async () => {
    try { await closed; } finally {
      await quiesced;
    }
  })();
  try {
    await this.stopPromise;
  } finally {
    this.stopPromise = null;
  }
}

/** Channel-owned lifecycle handler; admission and lifetime remain with the channel. */
export async function stopHttpServer(this: DashboardContext): Promise<void> {
  this.liveRelay.stop();
  // Shutdown denies pending requests and closes streams without a resolution frame; only human/timeout closes emit one.
  for (const [, pending] of this.pending) {
    clearTimeout(pending.timer);
    const decided_at = new Date().toISOString();
    this.rememberClosedApproval(pending.id, "deny", "shutdown", decided_at);
    pending.resolve({
      decision: "deny",
      decided_at,
      decided_by: "auto",
    });
  }
  this.pending.clear();

  // Close SSE connections
  for (const client of this.sseClients.keys()) {
    client.end();
  }
  this.sseClients.clear();
  for (const client of this.dashboardStreamClients.keys()) {
    client.end();
  }
  this.dashboardStreamClients.clear();

  // SEC-012: Clean up session state
  this.sessions.clear();
  if (this.sessionCleanupTimer) {
    clearInterval(this.sessionCleanupTimer);
    this.sessionCleanupTimer = null;
  }

  // Clean up rate limit tracking
  this.rateLimits.clear();

  // Close HTTP server and always re-arm a fresh relay in finally so a later restart stays live.
  try {
    if (this.httpServer) {
      const server = this.httpServer;
      this.httpServer = null;
      await closeHttpServer(server, {
        label: "Sanctuary Principal Dashboard HTTP server",
        graceMs:
          this.config.shutdown_grace_ms ?? DEFAULT_HTTP_SHUTDOWN_GRACE_MS,
      });
    }
  } finally {
    this.liveRelay = this.createLiveRelay();
  }
}

/** Channel-owned lifecycle handler; admission and lifetime remain with the channel. */
export function openInBrowser(this: DashboardContext, url: string): void {
  const os = platform();
  let cmd: string;
  if (os === "darwin") {
    cmd = `open "${url}"`;
  } else if (os === "win32") {
    cmd = `start "" "${url}"`;
  } else {
    cmd = `xdg-open "${url}"`;
  }
  exec(cmd, (err) => {
    if (err) {
      process.stderr.write(
        `  (Could not auto-open browser. Open the URL above manually.)\n\n`
      );
    }
  });
}
