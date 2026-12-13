// fail-before-exempt: simplification: Wave 3 wire cross-process live event relay into dashboard SSE
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { DashboardApprovalChannel } from "../../src/principal-policy/dashboard.js";
import { DEFAULT_POLICY } from "../../src/principal-policy/loader.js";
import { BaselineTracker } from "../../src/principal-policy/baseline.js";
import { describe, expect, it } from "vitest";
import { AuditLog } from "../../src/operational/audit-log.js";
import { generateRandomKey } from "../../src/core/random.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { startDashboardServer } from "../../src/dashboard/server.js";
import type { LiveDashboardEvent } from "../../src/dashboard/live-event-relay.js";

/** Consume real HTTP frames while keeping the reader cancellable on every failure path. */
function frames(reader: ReadableStreamDefaultReader<Uint8Array>) {
  let buffered = "";
  const decoder = new TextDecoder();
  return async (matches: (event: string, data: unknown) => boolean): Promise<unknown> => {
    for (;;) {
      const boundary = buffered.indexOf("\n\n");
      if (boundary >= 0) {
        const frame = buffered.slice(0, boundary);
        buffered = buffered.slice(boundary + 2);
        const event = /^event: (.+)$/m.exec(frame)?.[1];
        const json = /^data: (.+)$/m.exec(frame)?.[1];
        if (event && json) {
          const data: unknown = JSON.parse(json);
          if (matches(event, data)) return data;
        }
        continue;
      }
      const next = await reader.read();
      if (next.done) throw new Error("SSE ended before the expected event");
      buffered += decoder.decode(next.value, { stream: true });
    }
  };
}

describe("dashboard live relay HTTP wiring", () => {
  it.each(["standalone", "approval", "restarted approval"])("%s delivers an independent writer on the next poll and preserves snapshot frames", async kind => {
    const storage = new MemoryStorage();
    const key = generateRandomKey();
    // The HTTP reader and external writer share a storage backend, not append notifications or verifier state.
    const readerLog = new AuditLog(storage, key);
    const externalWriter = new AuditLog(storage, key);
    let server: { url: string; stop(): Promise<void> };
    if (kind === "standalone") {
      server = await startDashboardServer({
        port: 0, mode: "standalone", authToken: "operator-test-token", shutdownGraceMs: 1,
        sources: { mode: "standalone", server_version: "test", auditLog: readerLog },
      });
    } else {
      const channel = new DashboardApprovalChannel({ port: 0, host: "127.0.0.1", timeout_seconds: 30,
        auto_deny: true, auto_open: false, auth_token: "operator-test-token", shutdown_grace_ms: 1 });
      channel.setDependencies({ policy: DEFAULT_POLICY, baseline: new BaselineTracker(storage, key), auditLog: readerLog });
      try {
        await channel.start();
        if (kind === "restarted approval") { await channel.stop(); await channel.start(); }
        const listener = (channel as unknown as { httpServer: Server }).httpServer;
        server = { url: `http://127.0.0.1:${(listener.address() as AddressInfo).port}`, stop: () => channel.stop() };
      } catch (error) {
        await channel.stop();
        throw error;
      }
    }
    const abort = new AbortController();
    const deadline = setTimeout(() => abort.abort(), 5_000); // More than two production poll ticks; teardown always cancels it.
    let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
    try {
      const denied = await fetch(`${server.url}/api/stream`);
      expect(denied.status).toBe(401);
      const response = await fetch(`${server.url}/api/stream`, {
        headers: { Authorization: "Bearer operator-test-token" }, signal: abort.signal,
      });
      expect(response.headers.get("content-type")).toBe("text/event-stream");
      reader = response.body!.getReader();
      const next = frames(reader);
      await next(event => event === "snapshot");
      await next((event, data) => event === "live-relay" && (data as LiveDashboardEvent).type === "relay-state");
      const appendedAt = performance.now();
      await externalWriter.appendCritical({ layer: "l2", operation: "memory_save", identity_id: "external-writer", result: "success" });
      const event = await next((name, data) => name === "live-relay" && (data as LiveDashboardEvent).type === "audit-entry") as Extract<LiveDashboardEvent, { type: "audit-entry" }>;
      expect(event.entry.identity_id).toBe("external-writer");
      expect(event.category).toBe("memory");
      expect(event.sequence).toBeGreaterThan(0);
      // One 2s production tick, plus 1s of scheduling/HTTP slack; a second tick would miss this bound.
      expect(performance.now() - appendedAt).toBeLessThan(3_000);
    } finally {
      clearTimeout(deadline);
      await reader?.cancel().catch(() => undefined);
      abort.abort();
      await server.stop();
    }
  });
});
