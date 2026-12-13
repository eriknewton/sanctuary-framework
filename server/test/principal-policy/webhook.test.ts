// fail-before-exempt: refactor: Wave 4D burn down frozen TypeScript test diagnostics
/**
 * Sanctuary MCP Server — Webhook Approval Channel Tests
 *
 * Tests the WebhookApprovalChannel: outbound webhook delivery,
 * inbound callback handling, HMAC signatures, and timeout behavior.
 *
 * Strategy: We spin up a mock webhook receiver alongside the callback server,
 * so both sides of the flow are tested end-to-end.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { connect } from "node:net";
import {
  MAX_CALLBACK_BODY_BYTES,
  WebhookApprovalChannel,
  signPayload,
  verifySignature,
} from "../../src/principal-policy/webhook.js";
import type { ApprovalRequest } from "../../src/principal-policy/types.js";
import {
  bindWithRetry,
  randomTestPort,
} from "../util/port-collision-retry.js";

const WEBHOOK_SECRET = "test-webhook-secret-abc123";
const RAW_EXCHANGE_TIMEOUT_MS = 5000; // over twice the listener's two-second refusal linger
const DELIVERY_WAIT_MS = 2000; // well inside the five-second approval timeout of these fixtures
const DELIVERY_POLL_MS = 20;
const FILLER_BYTE = 0x78; // ASCII "x"; the content of an oversize body is irrelevant

// ── Mock Webhook Receiver ──────────────────────────────────────────────

interface ReceivedPayload {
  body: string;
  signature: string | undefined;
  requestId: string | undefined;
  parsed: Record<string, unknown>;
}

function createMockReceiver(port: number): {
  server: ReturnType<typeof createServer>;
  received: ReceivedPayload[];
  start: () => Promise<void>;
  stop: () => Promise<void>;
} {
  const received: ReceivedPayload[] = [];

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    let chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks).toString("utf-8");
      received.push({
        body,
        signature: req.headers["x-sanctuary-signature"] as string | undefined,
        requestId: req.headers["x-sanctuary-request-id"] as string | undefined,
        parsed: JSON.parse(body),
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true }));
    });
  });

  return {
    server,
    received,
    // start() must surface listen errors (e.g. EADDRINUSE) to its caller so
    // the bindWithRetry wrapper above can detect the collision and retry
    // with a fresh port. The pre-fix shape only registered a success
    // listener and would hang forever on EADDRINUSE.
    start: () =>
      new Promise((resolve, reject) => {
        const onError = (err: NodeJS.ErrnoException) => reject(err);
        server.once("error", onError);
        server.listen(port, "127.0.0.1", () => {
          server.removeListener("error", onError);
          resolve();
        });
      }),
    stop: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
      }),
  };
}

// ── Tests ───────────────────────────────────────────────────────────────

describe("Webhook Approval Channel", () => {
  // ── HMAC Signature Helpers ─────────────────────────────────────────

  describe("HMAC Signatures", () => {
    it("signPayload produces hex string", () => {
      const sig = signPayload('{"test":true}', "secret");
      expect(sig).toMatch(/^[a-f0-9]{64}$/);
    });

    it("verifySignature accepts valid signature", () => {
      const body = '{"operation":"state_export"}';
      const sig = signPayload(body, "mysecret");
      expect(verifySignature(body, sig, "mysecret")).toBe(true);
    });

    it("verifySignature rejects wrong signature", () => {
      const body = '{"operation":"state_export"}';
      const sig = signPayload(body, "mysecret");
      expect(verifySignature(body, sig, "wrongsecret")).toBe(false);
    });

    it("verifySignature rejects tampered body", () => {
      const body = '{"operation":"state_export"}';
      const sig = signPayload(body, "mysecret");
      expect(verifySignature('{"operation":"state_delete"}', sig, "mysecret")).toBe(false);
    });
  });

  // ── Webhook Delivery ──────────────────────────────────────────────

  describe("Webhook Delivery", () => {
    let webhook: WebhookApprovalChannel;
    let receiver: ReturnType<typeof createMockReceiver>;
    let receiverPort: number;
    let callbackPort: number;

    beforeEach(async () => {
      // Acquire both ports under bindWithRetry so an EADDRINUSE collision
      // on either listener triggers a clean retry with a fresh pair. The
      // setup tears down the receiver first if the webhook listener fails
      // so partial bindings do not leak file descriptors across attempts.
      const result = await bindWithRetry(async () => {
        const rp = randomTestPort();
        const cp = randomTestPort();
        const rec = createMockReceiver(rp);
        await rec.start();
        const wh = new WebhookApprovalChannel({
          webhook_url: `http://127.0.0.1:${rp}/webhook`,
          webhook_secret: WEBHOOK_SECRET,
          callback_port: cp,
          callback_host: "127.0.0.1",
          timeout_seconds: 2,
          auto_deny: true,
        });
        try {
          await wh.start();
        } catch (err) {
          await rec.stop();
          throw err;
        }
        return { rec, wh, rp, cp };
      });
      receiver = result.rec;
      webhook = result.wh;
      receiverPort = result.rp;
      callbackPort = result.cp;
    });

    afterEach(async () => {
      await webhook.stop();
      await receiver.stop();
    });

    const makeRequest = (): ApprovalRequest => ({
      operation: "state_export",
      tier: 1,
      reason: "Tier 1 operation requires approval",
      context: { namespace: "test" },
      timestamp: new Date().toISOString(),
    });

    it("POSTs approval request to webhook URL", async () => {
      const request = makeRequest();
      // Start approval (will timeout, but we just check the outbound)
      const approvalPromise = webhook.requestApproval(request);

      // Wait briefly for the outbound POST
      await new Promise((r) => setTimeout(r, 200));

      expect(receiver.received).toHaveLength(1);
      const payload = receiver.received[0];
      expect(payload.parsed.operation).toBe("state_export");
      expect(payload.parsed.tier).toBe(1);
      expect(payload.parsed.callback_url).toContain(`/webhook/respond/`);
      expect(payload.parsed.timeout_seconds).toBe(2);

      // Let it timeout
      await approvalPromise;
    }, 5000);

    it("signs outbound payload with HMAC-SHA256", async () => {
      const request = makeRequest();
      const approvalPromise = webhook.requestApproval(request);

      await new Promise((r) => setTimeout(r, 200));

      expect(receiver.received).toHaveLength(1);
      const payload = receiver.received[0];
      expect(payload.signature).toBeDefined();
      expect(
        verifySignature(payload.body, payload.signature!, WEBHOOK_SECRET)
      ).toBe(true);

      await approvalPromise;
    }, 5000);

    it("includes X-Sanctuary-Request-Id header", async () => {
      const request = makeRequest();
      const approvalPromise = webhook.requestApproval(request);

      await new Promise((r) => setTimeout(r, 200));

      expect(receiver.received[0].requestId).toBeDefined();
      expect(receiver.received[0].requestId).toBe(
        receiver.received[0].parsed.request_id
      );

      await approvalPromise;
    }, 5000);

    it("auto-denies on timeout", async () => {
      const request = makeRequest();
      const response = await webhook.requestApproval(request);
      expect(response.decision).toBe("deny");
      expect(response.decided_by).toBe("timeout");
    }, 5000);
  });

  // ── Callback Handling ─────────────────────────────────────────────

  describe("Callback Handling", () => {
    let webhook: WebhookApprovalChannel;
    let receiver: ReturnType<typeof createMockReceiver>;
    let receiverPort: number;
    let callbackPort: number;

    beforeEach(async () => {
      const result = await bindWithRetry(async () => {
        const rp = randomTestPort();
        const cp = randomTestPort();
        const rec = createMockReceiver(rp);
        await rec.start();
        const wh = new WebhookApprovalChannel({
          webhook_url: `http://127.0.0.1:${rp}/webhook`,
          webhook_secret: WEBHOOK_SECRET,
          callback_port: cp,
          callback_host: "127.0.0.1",
          timeout_seconds: 5,
          auto_deny: true,
        });
        try {
          await wh.start();
        } catch (err) {
          await rec.stop();
          throw err;
        }
        return { rec, wh, rp, cp };
      });
      receiver = result.rec;
      webhook = result.wh;
      receiverPort = result.rp;
      callbackPort = result.cp;
    });

    afterEach(async () => {
      await webhook.stop();
      await receiver.stop();
    });

    const makeRequest = (): ApprovalRequest => ({
      operation: "state_export",
      tier: 1,
      reason: "Test",
      context: {},
      timestamp: new Date().toISOString(),
    });

    async function sendCallback(
      requestId: string,
      decision: "approve" | "deny",
      secret: string = WEBHOOK_SECRET
    ): Promise<Response> {
      const body = JSON.stringify({ request_id: requestId, decision });
      const signature = signPayload(body, secret);
      return fetch(
        `http://127.0.0.1:${callbackPort}/webhook/respond/${requestId}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Sanctuary-Signature": signature,
          },
          body,
        }
      );
    }

    it("resolves approval on valid callback with approve", async () => {
      const request = makeRequest();
      const approvalPromise = webhook.requestApproval(request);

      // Wait for outbound delivery
      await new Promise((r) => setTimeout(r, 200));
      const requestId = receiver.received[0].parsed.request_id as string;

      // Send approve callback
      const res = await sendCallback(requestId, "approve");
      expect(res.status).toBe(200);

      const response = await approvalPromise;
      expect(response.decision).toBe("approve");
      expect(response.decided_by).toBe("human");
    });

    it("resolves approval on valid callback with deny", async () => {
      const request = makeRequest();
      const approvalPromise = webhook.requestApproval(request);

      await new Promise((r) => setTimeout(r, 200));
      const requestId = receiver.received[0].parsed.request_id as string;

      const res = await sendCallback(requestId, "deny");
      expect(res.status).toBe(200);

      const response = await approvalPromise;
      expect(response.decision).toBe("deny");
      expect(response.decided_by).toBe("human");
    });

    it("rejects callback with wrong signature", async () => {
      const request = makeRequest();
      const approvalPromise = webhook.requestApproval(request);

      await new Promise((r) => setTimeout(r, 200));
      const requestId = receiver.received[0].parsed.request_id as string;

      // Send with wrong secret
      const res = await sendCallback(requestId, "approve", "wrong-secret");
      expect(res.status).toBe(401);
      const data = await res.json() as { error: string };
      expect(data.error).toContain("Invalid signature");

      // Should still be pending (will timeout)
      expect(webhook.pendingCount).toBe(1);

      // Let it timeout
      const response = await approvalPromise;
      expect(response.decided_by).toBe("timeout");
    }, 10000);

    // Speaks HTTP over a raw socket so the test controls exactly which bytes are sent and
    // can leave the request unfinished; resolves with everything received once the peer closes.
    function rawExchange(head: string, bodyParts: Buffer[]): Promise<string> {
      return new Promise((resolve, reject) => {
        const socket = connect(callbackPort, "127.0.0.1");
        const received: Buffer[] = [];
        socket.setTimeout(RAW_EXCHANGE_TIMEOUT_MS, () => {
          socket.destroy();
          reject(new Error("the listener did not close the refused connection"));
        });
        socket.on("data", (chunk: Buffer) => received.push(chunk));
        socket.on("error", reject);
        socket.on("close", () => resolve(Buffer.concat(received).toString("utf-8")));
        socket.on("connect", () => {
          socket.write(head);
          for (const part of bodyParts) socket.write(part);
        });
      });
    }
    // A refusal is one complete HTTP response: a 413 status line, a body whose length matches
    // its Content-Length, the JSON error, and nothing after it.
    function expectSingleCompleteRefusal(response: string): void {
      const separator = response.indexOf("\r\n\r\n");
      expect(separator).toBeGreaterThan(0);
      const head = response.slice(0, separator);
      const body = response.slice(separator + "\r\n\r\n".length);
      expect(head.startsWith("HTTP/1.1 413 ")).toBe(true);
      const declared = /^content-length: (\d+)$/im.exec(head);
      expect(declared).not.toBeNull();
      expect(Buffer.byteLength(body)).toBe(Number(declared?.[1]));
      expect(JSON.parse(body)).toEqual({ error: "Payload too large" });
      expect(response.split("HTTP/1.1 ").length - 1).toBe(1);
    }
    async function firstDeliveredRequestId(): Promise<string> {
      // Outbound delivery is asynchronous; wait for it instead of assuming a fixed delay.
      const deadline = Date.now() + DELIVERY_WAIT_MS;
      while (receiver.received.length === 0 && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, DELIVERY_POLL_MS));
      }
      expect(receiver.received.length).toBeGreaterThan(0);
      return receiver.received[0].parsed.request_id as string;
    }
    const chunked = (bytes: Buffer): Buffer =>
      Buffer.concat([Buffer.from(`${bytes.length.toString(16)}\r\n`), bytes, Buffer.from("\r\n")]);

    it("refuses a callback on its declared length alone, then closes", async () => {
      const response = await rawExchange(
        `POST /webhook/respond/abc123 HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: ${MAX_CALLBACK_BODY_BYTES + 1}\r\n\r\n`,
        []
      );
      expectSingleCompleteRefusal(response);
    });

    it("refuses an unfinished callback one byte past the body cap, then closes", async () => {
      const response = await rawExchange(
        "POST /webhook/respond/abc123 HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n",
        [chunked(Buffer.alloc(MAX_CALLBACK_BODY_BYTES, FILLER_BYTE)), chunked(Buffer.alloc(1, FILLER_BYTE))]
      );
      expectSingleCompleteRefusal(response);
    });

    it("leaves a pending request untouched by a refused callback and still resolves it", async () => {
      const approvalPromise = webhook.requestApproval(makeRequest());
      const requestId = await firstDeliveredRequestId();

      const response = await rawExchange(
        `POST /webhook/respond/${requestId} HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n`,
        [chunked(Buffer.alloc(MAX_CALLBACK_BODY_BYTES, FILLER_BYTE)), chunked(Buffer.alloc(1, FILLER_BYTE))]
      );
      expectSingleCompleteRefusal(response);
      expect(webhook.pendingCount).toBe(1);

      const res = await sendCallback(requestId, "approve");
      expect(res.status).toBe(200);
      const decided = await approvalPromise;
      expect(decided.decision).toBe("approve");
    }, 10000);

    it("still checks the signature of a callback exactly at the body cap", async () => {
      const res = await fetch(`http://127.0.0.1:${callbackPort}/webhook/respond/abc123`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Sanctuary-Signature": "00" },
        body: "x".repeat(MAX_CALLBACK_BODY_BYTES),
      });
      expect(res.status).toBe(401);
    });

    it("rejects callback for non-existent request ID", async () => {
      const body = JSON.stringify({
        request_id: "nonexistent",
        decision: "approve",
      });
      const signature = signPayload(body, WEBHOOK_SECRET);
      const res = await fetch(
        `http://127.0.0.1:${callbackPort}/webhook/respond/nonexistent`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Sanctuary-Signature": signature,
          },
          body,
        }
      );
      expect(res.status).toBe(404);
    });

    it("rejects callback with mismatched request_id in body vs URL", async () => {
      const request = makeRequest();
      const approvalPromise = webhook.requestApproval(request);

      await new Promise((r) => setTimeout(r, 200));
      const requestId = receiver.received[0].parsed.request_id as string;

      // Send with wrong request_id in body
      const body = JSON.stringify({
        request_id: "different-id",
        decision: "approve",
      });
      const signature = signPayload(body, WEBHOOK_SECRET);
      const res = await fetch(
        `http://127.0.0.1:${callbackPort}/webhook/respond/${requestId}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Sanctuary-Signature": signature,
          },
          body,
        }
      );
      expect(res.status).toBe(400);

      const response = await approvalPromise;
      expect(response.decided_by).toBe("timeout");
    }, 10000);

    it("health endpoint returns status", async () => {
      const res = await fetch(
        `http://127.0.0.1:${callbackPort}/health`
      );
      expect(res.status).toBe(200);
      const data = await res.json() as { status: string; pending_count: number };
      expect(data.status).toBe("ok");
      expect(typeof data.pending_count).toBe("number");
    });
  });

  // ── SEC-002: auto_deny: false no longer auto-approves ────────────

  describe("SEC-002: auto_deny false is ignored", () => {
    let webhook: WebhookApprovalChannel;
    let receiver: ReturnType<typeof createMockReceiver>;
    let receiverPort: number;
    let callbackPort: number;

    beforeEach(async () => {
      const result = await bindWithRetry(async () => {
        const rp = randomTestPort();
        const cp = randomTestPort();
        const rec = createMockReceiver(rp);
        await rec.start();
        const wh = new WebhookApprovalChannel({
          webhook_url: `http://127.0.0.1:${rp}/webhook`,
          webhook_secret: WEBHOOK_SECRET,
          callback_port: cp,
          callback_host: "127.0.0.1",
          timeout_seconds: 1,
          auto_deny: false, // SEC-002: this is now ignored
        });
        try {
          await wh.start();
        } catch (err) {
          await rec.stop();
          throw err;
        }
        return { rec, wh, rp, cp };
      });
      receiver = result.rec;
      webhook = result.wh;
      receiverPort = result.rp;
      callbackPort = result.cp;
    });

    afterEach(async () => {
      await webhook.stop();
      await receiver.stop();
    });

    it("denies on timeout even when auto_deny is false (SEC-002)", async () => {
      const request: ApprovalRequest = {
        operation: "state_export",
        tier: 1,
        reason: "Test",
        context: {},
        timestamp: new Date().toISOString(),
      };
      const response = await webhook.requestApproval(request);
      expect(response.decision).toBe("deny");
      expect(response.decided_by).toBe("timeout");
    }, 5000);
  });

  // ── Cleanup ───────────────────────────────────────────────────────

  describe("Cleanup", () => {
    it("stop() resolves all pending as deny", async () => {
      const setup = await bindWithRetry(async () => {
        const rp = randomTestPort();
        const cp = randomTestPort();
        const rec = createMockReceiver(rp);
        await rec.start();
        const wh = new WebhookApprovalChannel({
          webhook_url: `http://127.0.0.1:${rp}/webhook`,
          webhook_secret: WEBHOOK_SECRET,
          callback_port: cp,
          callback_host: "127.0.0.1",
          timeout_seconds: 10,
          auto_deny: true,
        });
        try {
          await wh.start();
        } catch (err) {
          await rec.stop();
          throw err;
        }
        return { rec, wh };
      });
      const receiver = setup.rec;
      const webhook = setup.wh;

      const request: ApprovalRequest = {
        operation: "state_export",
        tier: 1,
        reason: "Test",
        context: {},
        timestamp: new Date().toISOString(),
      };
      const approvalPromise = webhook.requestApproval(request);

      // Wait for outbound
      await new Promise((r) => setTimeout(r, 200));
      expect(webhook.pendingCount).toBe(1);

      // Stop should resolve as deny
      await webhook.stop();
      const response = await approvalPromise;
      expect(response.decision).toBe("deny");
      expect(response.decided_by).toBe("auto");

      await receiver.stop();
    });
  });
});
