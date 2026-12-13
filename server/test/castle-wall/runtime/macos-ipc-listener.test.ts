// fail-before-exempt: refactor: Wave 4E burn down frozen TypeScript test diagnostics
// fail-before-exempt: call sites only pass the capturedAtUnixMs argument the signer now requires; no tested behavior changed.
/**
 * Castle Wall macOS IPC listener tests.
 *
 * Drives the UDS listener against a real `net.createConnection` client
 * that speaks the same JSON-RPC over LSP-framed wire format. No mocks at
 * the socket boundary; the listener binds a temp UDS path, accepts the
 * connection, sends its handshake_challenge, and the test asserts:
 *
 *   - Bind / unbind cleans up the socket file.
 *   - Every new connection receives a `handshake_challenge` frame.
 *   - `manifest_subscribe` from the extension produces an immediate
 *     `manifest_updated` emit back to that connection.
 *   - `flow_decision_recorded` dispatches into the consumer's audit
 *     sink (one entry per inbound head; same-key inbounds inside an open window are counted into a summary).
 *   - `flow_pending_approval` dispatches into the consumer's approval
 *     queue (one enqueue per inbound).
 *   - Re-bind on an existing socket path succeeds by unlinking the
 *     stale file (operator workflow: stop and restart the runtime).
 *   - Broadcast fans the current snapshot to every active connection.
 *   - Stats counters move under successful + malformed traffic.
 *   - Malformed frames (bad JSON, wrong jsonrpc, wrong namespace) are
 *     counted as rejected but do not crash the connection.
 *   - Subscriber unregister on socket close prevents leaks.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createConnection, type Socket } from "node:net";
import { mkdtemp, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519";

import { frame, parseFrame } from "../../../src/castle-wall/ipc/framing.js";
import { canonicalize } from "../../../src/core/canonical-json.js";
import type {
  ArmLeaseNotification,
  CastleWallMessage,
  FlowDecisionRecordedNotification,
  FlowPendingApprovalNotification,
  ManifestSubscribeRequest,
} from "../../../src/castle-wall/ipc/messages.js";
import {
  armLeaseSignedBody,
  MacOSFlowEventConsumer,
  MacOSFlowIpcListener,
  type AuditSink,
  type MacOSApprovalQueue,
  type MacOSLeaseSigner,
  type MacOSManifestProvider,
} from "../../../src/castle-wall/runtime/index.js";
import {
  toBase64url,
} from "../../../src/castle-wall/runtime/producer-signature.js";
import { protectionSubjectForUid } from "../../../src/castle-wall/subject-binding.js";
import type { AllowlistRule } from "../../../src/castle-wall/allowlist/schema.js";
import type { SignedManifest } from "../../../src/castle-wall/allowlist/manifest.js";
import {
  availabilitySnapshot,
  signAvailabilityReport,
} from "./availability-report-helper.js";

const FORTRESS_ID = "fortress-test";

const SAMPLE_RULE: AllowlistRule = {
  id: "rule-allow-anthropic",
  schema_version: 1,
  created_at: "2026-05-12T00:00:00Z",
  match: { host: "api.anthropic.com", port: 443, protocol: "tcp" },
  scope: { template_ids: ["coding-assistant"] },
  disposition: "allow",
};

interface AuditEntry {
  layer: "l1";
  operation: string;
  identityId: string;
  details?: Record<string, unknown>;
}

function makeAuditSink(): { sink: AuditSink; entries: AuditEntry[] } {
  const entries: AuditEntry[] = [];
  const sink: AuditSink = {
    append(layer, operation, identityId, details) {
      entries.push({ layer, operation, identityId, details });
    },
    async flush() {
      // no-op
    },
  };
  return { sink, entries };
}

function makeApprovalQueue(): {
  queue: MacOSApprovalQueue;
  enqueued: Array<{ requestId: string; agentId: string; destinationHost: string | null }>;
} {
  const enqueued: Array<{ requestId: string; agentId: string; destinationHost: string | null }> = [];
  const queue: MacOSApprovalQueue = {
    async enqueue(input) {
      enqueued.push({
        requestId: input.requestId,
        agentId: input.agent.id,
        destinationHost: input.destination.host ?? null,
      });
    },
  };
  return { queue, enqueued };
}

function subjectForUid(uid: number): string {
  const subject = protectionSubjectForUid(FORTRESS_ID, uid);
  if (subject === null) throw new Error("test subject could not be derived");
  return subject;
}

function auditTokenForRuid(uid: number): string {
  const vals = [
    0xffffffff,
    uid,
    uid,
    uid,
    uid,
    0x00000269,
    0x000186ae,
    0x00000566,
  ];
  return vals
    .map((value) => {
      const bytes = new Uint8Array(4);
      new DataView(bytes.buffer).setUint32(0, value >>> 0, true);
      return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    })
    .join("");
}

const AGENT_TEST_TOKEN = auditTokenForRuid(503);
const AGENT_TEST_SUBJECT = subjectForUid(503);
const AGENT_PENDING_TOKEN = auditTokenForRuid(504);
const AGENT_COUNTER_TOKEN = auditTokenForRuid(505);

function makeManifestProvider(rules: AllowlistRule[]): MacOSManifestProvider {
  return {
    currentSnapshot() {
      return {
        signed_manifest: makeSignedManifest(rules, "sig-test"),
        rules,
      };
    },
  };
}

function makeSignedManifest(rules: AllowlistRule[], signature: string): SignedManifest {
  return {
    manifest: {
      schema_version: 1,
      fortress_id: FORTRESS_ID,
      issued_at: "2026-05-14T00:00:00Z",
      rules: rules.map((rule) => ({
        rule_id: rule.id,
        file: `${rule.id}.json`,
        sha256: "0".repeat(64),
      })),
    },
    signature: {
      signature_scheme: "ed25519-v1",
      signing_key_id: "test-key",
      signature_b64url: signature,
    },
  };
}

function envelope(message: CastleWallMessage): Uint8Array {
  return frame(
    JSON.stringify({
      jsonrpc: "2.0",
      method: `castle-wall.${message.type}`,
      params: message,
    }),
  );
}

/**
 * Persistent buffer attached to a client socket. The single permanent
 * data listener accumulates inbound bytes into `bytes` regardless of
 * whether anyone is currently waiting on `nextMessage`. Detaching the
 * data listener between awaits would put the socket into paused mode
 * and risk dropping in-kernel buffered data, so the test fixture
 * keeps one listener for the lifetime of the connection.
 */
interface ClientBuffer {
  bytes: Uint8Array;
  /** Resolver queued by `nextMessage` waiting for the next frame. */
  pending: ((m: CastleWallMessage) => void) | null;
  /** Rejecter paired with `pending`. */
  pendingReject: ((err: Error) => void) | null;
}

function attachPersistentBuffer(socket: Socket): ClientBuffer {
  const buf: ClientBuffer = {
    bytes: new Uint8Array(0),
    pending: null,
    pendingReject: null,
  };
  const flush = (): void => {
    if (!buf.pending) return;
    const step = parseFrame(buf.bytes);
    if (step.kind === "need_more") return;
    if (step.kind === "error") {
      const reject = buf.pendingReject!;
      buf.pending = null;
      buf.pendingReject = null;
      reject(new Error(`framing error: ${step.reason}`));
      return;
    }
    buf.bytes = buf.bytes.slice(step.consumedBytes);
    const resolve = buf.pending;
    buf.pending = null;
    buf.pendingReject = null;
    try {
      const env = JSON.parse(step.body) as { params: CastleWallMessage };
      resolve(env.params);
    } catch (e) {
      // The resolver may synchronously install another waiter before throwing.
      (buf.pendingReject as ClientBuffer["pendingReject"])?.(e as Error);
    }
  };
  socket.on("data", (chunk: Buffer) => {
    const merged = new Uint8Array(buf.bytes.length + chunk.length);
    merged.set(buf.bytes, 0);
    merged.set(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.length), buf.bytes.length);
    buf.bytes = merged;
    flush();
  });
  socket.on("error", (err: Error) => {
    if (buf.pendingReject) {
      const reject = buf.pendingReject;
      buf.pending = null;
      buf.pendingReject = null;
      reject(err);
    }
  });
  return buf;
}

/** Wait for the next decoded inbound message on the client socket. */
async function nextMessage(buf: ClientBuffer): Promise<CastleWallMessage> {
  return await new Promise((resolve, reject) => {
    // Attempt synchronous parse off any buffered bytes first so callers
    // that did not race the data event still see the next frame.
    const step = parseFrame(buf.bytes);
    if (step.kind === "complete") {
      buf.bytes = buf.bytes.slice(step.consumedBytes);
      try {
        const env = JSON.parse(step.body) as { params: CastleWallMessage };
        resolve(env.params);
        return;
      } catch (e) {
        reject(e as Error);
        return;
      }
    }
    if (step.kind === "error") {
      reject(new Error(`framing error: ${step.reason}`));
      return;
    }
    if (buf.pending) {
      reject(new Error("only one nextMessage call may be pending at a time per buffer"));
      return;
    }
    buf.pending = resolve;
    buf.pendingReject = reject;
  });
}

interface Harness {
  socketPath: string;
  consumer: MacOSFlowEventConsumer;
  listener: MacOSFlowIpcListener;
  audit: { sink: AuditSink; entries: AuditEntry[] };
  approvals: ReturnType<typeof makeApprovalQueue>;
}

async function newHarness(
  rules: AllowlistRule[] = [SAMPLE_RULE],
  opts: {
    pinnedProducerKeyB64url?: string | null;
    leaseSigner?: MacOSLeaseSigner;
  } = {},
): Promise<Harness> {
  const dir = await mkdtemp(join(tmpdir(), "cw-macos-listener-"));
  const socketPath = join(dir, "castle.sock");
  const audit = makeAuditSink();
  const approvals = makeApprovalQueue();
  const consumer = new MacOSFlowEventConsumer({
    manifestProvider: makeManifestProvider(rules),
    approvalQueue: approvals.queue,
    auditSink: audit.sink,
    defaultApprovalTimeoutSeconds: 30,
    pinnedProducerKeyB64url: opts.pinnedProducerKeyB64url ?? null,
    fortressId: FORTRESS_ID,
  });
  const listener = new MacOSFlowIpcListener({
    socketPath,
    consumer,
    generateNonce: () => new Uint8Array(32),
    ...(opts.leaseSigner ? { leaseSigner: opts.leaseSigner } : {}),
  });
  await listener.start();
  return { socketPath, consumer, listener, audit, approvals };
}

async function connectClient(socketPath: string): Promise<{ socket: Socket; buf: ClientBuffer }> {
  const socket = createConnection(socketPath);
  await new Promise<void>((resolve, reject) => {
    socket.once("connect", () => resolve());
    socket.once("error", reject);
  });
  const buf = attachPersistentBuffer(socket);
  return { socket, buf };
}

async function tick(): Promise<void> {
  await new Promise<void>((resolve) => setImmediate(resolve));
}

async function availabilityRequest(
  socket: Socket,
  buf: ClientBuffer,
  requestId: string,
): Promise<CastleWallMessage> {
  socket.write(
    envelope({
      type: "enforcement_availability_request",
      request_id: requestId,
    }),
  );
  for (;;) {
    const msg = await nextMessage(buf);
    if (msg.type !== "handshake_challenge" && msg.type !== "handshake_response") {
      return msg;
    }
  }
}

describe("MacOSFlowIpcListener", () => {
  const tmpDirs: string[] = [];
  const liveListeners: MacOSFlowIpcListener[] = [];
  const liveSockets: Socket[] = [];

  afterEach(async () => {
    for (const s of liveSockets) {
      s.destroy();
    }
    liveSockets.length = 0;
    for (const l of liveListeners) {
      await l.stop().catch(() => undefined);
    }
    liveListeners.length = 0;
    for (const dir of tmpDirs) {
      await rm(dir, { recursive: true, force: true }).catch(() => undefined);
    }
    tmpDirs.length = 0;
  });

  function registerHarness(h: Harness): void {
    liveListeners.push(h.listener);
    tmpDirs.push(h.socketPath.replace(/\/castle\.sock$/, ""));
  }

  function track(socket: Socket): void {
    liveSockets.push(socket);
  }

  it("binds the UDS path and creates the socket file", async () => {
    const h = await newHarness();
    registerHarness(h);
    const info = await stat(h.socketPath);
    expect(info.isSocket()).toBe(true);
    expect(h.listener.getStats().isListening).toBe(true);
  });

  it("re-owns the socket to socketOwnerUid while keeping mode 0o600 (#450 item 3)", async () => {
    // The safe-mode boot daemon runs as root and would bind a root-owned
    // socket the operator CLI dead-man lever cannot reach. socketOwnerUid
    // re-owns it to the operator. We can only chown to a uid we are allowed to
    // (self, unless root), so assert the round-trip against the current uid.
    const selfUid = process.getuid?.();
    if (selfUid === undefined) return; // non-POSIX; nothing to assert
    const dir = await mkdtemp(join(tmpdir(), "cw-macos-listener-"));
    tmpDirs.push(dir);
    const socketPath = join(dir, "castle.sock");
    const audit = makeAuditSink();
    const approvals = makeApprovalQueue();
    const consumer = new MacOSFlowEventConsumer({
      manifestProvider: makeManifestProvider([SAMPLE_RULE]),
      approvalQueue: approvals.queue,
      auditSink: audit.sink,
      defaultApprovalTimeoutSeconds: 30,
    });
    const listener = new MacOSFlowIpcListener({
      socketPath,
      consumer,
      socketOwnerUid: selfUid,
    });
    liveListeners.push(listener);
    await listener.start();
    const info = await stat(socketPath);
    expect(info.uid).toBe(selfUid);
    // chown preserves the 0o600 set by the prior chmod (no widening).
    expect(info.mode & 0o777).toBe(0o600);
  });

  it("does not abort startup when the operator chown cannot apply (best-effort lever)", async () => {
    // A chown to a uid we cannot grant (an arbitrary other uid, as non-root)
    // fails — but the daemon must still come up enforcing; the GUI toggle is the
    // backstop. Skip if running as root (where the chown would actually succeed).
    const selfUid = process.getuid?.();
    if (selfUid === undefined || selfUid === 0) return;
    const dir = await mkdtemp(join(tmpdir(), "cw-macos-listener-"));
    tmpDirs.push(dir);
    const socketPath = join(dir, "castle.sock");
    const audit = makeAuditSink();
    const approvals = makeApprovalQueue();
    const consumer = new MacOSFlowEventConsumer({
      manifestProvider: makeManifestProvider([SAMPLE_RULE]),
      approvalQueue: approvals.queue,
      auditSink: audit.sink,
      defaultApprovalTimeoutSeconds: 30,
    });
    const listener = new MacOSFlowIpcListener({
      socketPath,
      consumer,
      socketOwnerUid: 1, // not grantable as a normal user
    });
    liveListeners.push(listener);
    // start() resolves (does not throw) and the socket is listening.
    await listener.start();
    expect(listener.getStats().isListening).toBe(true);
    const info = await stat(socketPath);
    expect(info.isSocket()).toBe(true);
  });

  it("sends a handshake_challenge to every new connection", async () => {
    const h = await newHarness();
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    const challenge = await nextMessage(buf);
    expect(challenge.type).toBe("handshake_challenge");
    expect((challenge as { type: string; nonce_b64url: string }).nonce_b64url).toBeTypeOf("string");
    expect(h.listener.getStats().handshakesSent).toBe(1);
    expect(h.listener.getStats().activeConnections).toBe(1);
  });

  it("enforcement_availability_request does not register the admin query socket as an extension", async () => {
    const privateKey = ed25519.utils.randomPrivateKey();
    const h = await newHarness([SAMPLE_RULE], {
      pinnedProducerKeyB64url: toBase64url(ed25519.getPublicKey(privateKey)),
    });
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    expect((await nextMessage(buf)).type).toBe("handshake_challenge");

    const response = await availabilityRequest(socket, buf, "avail-req-1");

    expect(response.type).toBe("enforcement_availability_response");
    if (response.type !== "enforcement_availability_response") {
      throw new Error("expected enforcement_availability_response");
    }
    expect(response.availability.status).toBe("undetermined");
    expect(response.availability.reason).toBe("no_extension_connection");
    expect(h.consumer.getStats().subscribers).toBe(0);
  });

  it("rejects an unsigned forged green availability report over castle.sock", async () => {
    const privateKey = ed25519.utils.randomPrivateKey();
    const h = await newHarness([SAMPLE_RULE], {
      pinnedProducerKeyB64url: toBase64url(ed25519.getPublicKey(privateKey)),
    });
    registerHarness(h);
    const ext = await connectClient(h.socketPath);
    const admin = await connectClient(h.socketPath);
    track(ext.socket);
    track(admin.socket);
    expect((await nextMessage(ext.buf)).type).toBe("handshake_challenge");
    expect((await nextMessage(admin.buf)).type).toBe("handshake_challenge");

    ext.socket.write(
      envelope({
        type: "enforcement_availability_report",
        enforcement: availabilitySnapshot(),
        producer: null,
      }),
    );
    await tick();

    const response = await availabilityRequest(admin.socket, admin.buf, "avail-req-2");
    expect(response.type).toBe("enforcement_availability_response");
    if (response.type !== "enforcement_availability_response") {
      throw new Error("expected enforcement_availability_response");
    }
    expect(response.availability.status).toBe("undetermined");
    expect(response.availability.reason).toBe("producer_signature_missing");
  });

  it("folds least-green across fresh extension connections and removes disconnected reports immediately", async () => {
    const privateKey = ed25519.utils.randomPrivateKey();
    const h = await newHarness([SAMPLE_RULE], {
      pinnedProducerKeyB64url: toBase64url(ed25519.getPublicKey(privateKey)),
    });
    registerHarness(h);
    const greenExt = await connectClient(h.socketPath);
    const unarmedExt = await connectClient(h.socketPath);
    const admin = await connectClient(h.socketPath);
    track(greenExt.socket);
    track(unarmedExt.socket);
    track(admin.socket);
    expect((await nextMessage(greenExt.buf)).type).toBe("handshake_challenge");
    expect((await nextMessage(unarmedExt.buf)).type).toBe("handshake_challenge");
    expect((await nextMessage(admin.buf)).type).toBe("handshake_challenge");

    greenExt.socket.write(
      envelope(
        signAvailabilityReport({
          visibleReport: availabilitySnapshot(),
          privateKey,
          capturedAtUnixMs: Date.now(),
          seq: 0,
        }),
      ),
    );
    unarmedExt.socket.write(
      envelope(
        signAvailabilityReport({
          visibleReport: availabilitySnapshot({
            lease_state: "unarmed",
            lease_reason: "not_armed",
          }),
          privateKey,
          capturedAtUnixMs: Date.now(),
          seq: 0,
        }),
      ),
    );
    await tick();

    const nonGreen = await availabilityRequest(admin.socket, admin.buf, "avail-req-3");
    expect(nonGreen.type).toBe("enforcement_availability_response");
    if (nonGreen.type !== "enforcement_availability_response") {
      throw new Error("expected enforcement_availability_response");
    }
    expect(nonGreen.availability.status).toBe("non_green");
    expect(nonGreen.availability.reason).toBe("lease:not_armed");

    unarmedExt.socket.destroy();
    await tick();
    await tick();

    const live = await availabilityRequest(admin.socket, admin.buf, "avail-req-4");
    expect(live.type).toBe("enforcement_availability_response");
    if (live.type !== "enforcement_availability_response") {
      throw new Error("expected enforcement_availability_response");
    }
    expect(live.availability.status).toBe("live");
    expect(live.availability.reason).toBe("ok");
  });

  it("sends a signed handshake_response when a signer is configured", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-macos-listener-"));
    tmpDirs.push(dir);
    const audit = makeAuditSink();
    const approvals = makeApprovalQueue();
    const consumer = new MacOSFlowEventConsumer({
      manifestProvider: makeManifestProvider([SAMPLE_RULE]),
      approvalQueue: approvals.queue,
      auditSink: audit.sink,
      defaultApprovalTimeoutSeconds: 30,
    });
    let signedNonce: Uint8Array | null = null;
    const listener = new MacOSFlowIpcListener({
      socketPath: join(dir, "castle.sock"),
      consumer,
      generateNonce: () => new Uint8Array(32).fill(0x5a),
      handshakeSigner: {
        fortressId: FORTRESS_ID,
        signingKeyId: "identity-v1",
        signNonce: (nonce) => {
          signedNonce = nonce;
          return new Uint8Array(64).fill(0x7b);
        },
      },
    });
    await listener.start();
    liveListeners.push(listener);

    const { socket, buf } = await connectClient(join(dir, "castle.sock"));
    track(socket);
    const challenge = await nextMessage(buf);
    const response = await nextMessage(buf);

    expect(challenge.type).toBe("handshake_challenge");
    expect(response).toMatchObject({
      type: "handshake_response",
      fortress_id: FORTRESS_ID,
      signing_key_id: "identity-v1",
    });
    expect((response as { nonce_signature_b64url: string }).nonce_signature_b64url).toBe(
      Buffer.from(new Uint8Array(64).fill(0x7b)).toString("base64url"),
    );
    expect(signedNonce).toEqual(new Uint8Array(32).fill(0x5a));
  });

  it("emits an immediate manifest_updated in response to manifest_subscribe", async () => {
    const h = await newHarness();
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    // Drain the handshake challenge before subscribing so the test
    // unambiguously waits for the manifest snapshot.
    await nextMessage(buf);

    const subscribe: ManifestSubscribeRequest = {
      type: "manifest_subscribe",
      request_id: "req-1",
    };
    socket.write(envelope(subscribe));

    const reply = await nextMessage(buf);
    expect(reply.type).toBe("manifest_updated");
    const updated = reply as {
      type: string;
      rules: AllowlistRule[];
      signature: { signature_b64url: string };
    };
    expect(updated.rules).toHaveLength(1);
    expect(updated.rules[0]?.id).toBe(SAMPLE_RULE.id);
    expect(updated.signature.signature_b64url).toBe("sig-test");
  });

  it("dispatches flow_decision_recorded into the consumer's audit sink", async () => {
    const h = await newHarness();
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    await nextMessage(buf);

    const notif: FlowDecisionRecordedNotification = {
      type: "flow_decision_recorded",
      decision: "drop",
      destination: {
        host: "evil.example.com",
        ip: "1.2.3.4",
        port: 443,
        protocol: "tcp",
        hostname_source: "sni",
        opaque: false,
      },
      agent: { id: AGENT_TEST_TOKEN, template: "coding-assistant" },
      matched_rule_id: null,
      recorded_at: "2026-05-12T13:00:00Z",
    };
    socket.write(envelope(notif));

    // Allow event-loop drain so the consumer side runs.
    await new Promise((r) => setTimeout(r, 50)); // Fifty milliseconds allows socket dispatch to settle.
    expect(h.audit.entries).toHaveLength(1);
    expect(h.audit.entries[0]?.operation).toBe("egress_blocked");
    expect(h.audit.entries[0]?.identityId).toBe(AGENT_TEST_SUBJECT);
    expect(h.listener.getStats().framesDecoded).toBeGreaterThanOrEqual(1);
  });

  it("dispatches flow_pending_approval into the consumer's approval queue", async () => {
    const h = await newHarness();
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    await nextMessage(buf);

    const notif: FlowPendingApprovalNotification = {
      type: "flow_pending_approval",
      request_id: "req-pending-1",
      surface: "egress",
      destination: {
        host: "unknown.example.com",
        ip: "5.6.7.8",
        port: 443,
        protocol: "tcp",
        hostname_source: "sni",
        opaque: false,
      },
      agent: { id: AGENT_PENDING_TOKEN, template: "coding-assistant" },
      expires_in_seconds: 60,
    };
    socket.write(envelope(notif));

    await new Promise((r) => setTimeout(r, 50)); // Fifty milliseconds allows socket dispatch to settle.
    expect(h.approvals.enqueued).toHaveLength(1);
    expect(h.approvals.enqueued[0]?.requestId).toBe("req-pending-1");
    expect(h.approvals.enqueued[0]?.agentId).toBe(AGENT_PENDING_TOKEN);
  });

  it("unregisters subscribers when the socket closes", async () => {
    const h = await newHarness();
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    await nextMessage(buf);
    expect(h.listener.getStats().activeConnections).toBe(1);

    socket.destroy();
    // Allow event-loop drain for the close event to fire.
    await new Promise((r) => setTimeout(r, 50)); // Fifty milliseconds allows socket dispatch to settle.
    expect(h.listener.getStats().activeConnections).toBe(0);
  });

  it("recycles a subscriber connection through socket close and counts it", async () => {
    const h = await newHarness();
    registerHarness(h);
    const registerSpy = vi.spyOn(h.consumer, "registerSubscriber");
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    await nextMessage(buf);
    socket.write(envelope({ type: "manifest_subscribe", request_id: "req-recycle" }));
    await nextMessage(buf);

    const subscriberId = registerSpy.mock.calls[0]?.[0]?.subscriberId;
    expect(subscriberId).toMatch(/^[0-9a-f]+$/);
    expect(h.listener.recycleConnection("missing-subscriber", "test")).toBe(false);
    expect(h.listener.getStats().connectionsRecycled).toBe(0);

    const closeObserved = new Promise<void>((resolve) => {
      socket.once("close", () => resolve());
    });
    expect(h.listener.recycleConnection(subscriberId!, "test_recycle")).toBe(true);
    await closeObserved;
    await tick();

    expect(h.listener.getStats().connectionsRecycled).toBe(1);
    expect(h.listener.getStats().activeConnections).toBe(0);
    expect(h.consumer.getStats().subscribers).toBe(0);
  });

  it("broadcastManifestUpdate fans out to every active subscriber", async () => {
    const h = await newHarness();
    registerHarness(h);
    // Two simultaneous connections; both subscribe.
    const { socket: socketA, buf: bufA } = await connectClient(h.socketPath);
    track(socketA);
    await nextMessage(bufA);
    socketA.write(envelope({ type: "manifest_subscribe", request_id: "req-a" }));
    await nextMessage(bufA);

    const { socket: socketB, buf: bufB } = await connectClient(h.socketPath);
    track(socketB);
    await nextMessage(bufB);
    socketB.write(envelope({ type: "manifest_subscribe", request_id: "req-b" }));
    await nextMessage(bufB);

    // Sanity check: both subscribers are registered before broadcast.
    expect(h.listener.getStats().activeConnections).toBe(2);
    expect(h.consumer.getStats().subscribers).toBe(2);
    const fanCount = await h.listener.broadcastManifestUpdate();
    expect(fanCount).toBe(2);
    // Each subscriber receives a follow-up manifest_updated.
    const broadcastA = await nextMessage(bufA);
    const broadcastB = await nextMessage(bufB);
    expect(broadcastA.type).toBe("manifest_updated");
    expect(broadcastB.type).toBe("manifest_updated");
  });

  it("re-binds successfully when a stale socket file exists at the path", async () => {
    const h = await newHarness();
    registerHarness(h);
    await h.listener.stop();

    // Recreate listener on the same path; should unlink the stale socket
    // file (if any) and bind cleanly.
    const audit = makeAuditSink();
    const approvals = makeApprovalQueue();
    const consumer2 = new MacOSFlowEventConsumer({
      manifestProvider: makeManifestProvider([SAMPLE_RULE]),
      approvalQueue: approvals.queue,
      auditSink: audit.sink,
      defaultApprovalTimeoutSeconds: 30,
    });
    const listener2 = new MacOSFlowIpcListener({
      socketPath: h.socketPath,
      consumer: consumer2,
      generateNonce: () => new Uint8Array(32),
    });
    await listener2.start();
    liveListeners.push(listener2);
    const info = await stat(h.socketPath);
    expect(info.isSocket()).toBe(true);
    expect(listener2.getStats().isListening).toBe(true);
  });

  it("rejects malformed frames without crashing the connection", async () => {
    const h = await newHarness();
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    await nextMessage(buf);

    // Write a syntactically valid LSP frame whose body is malformed JSON.
    socket.write(frame("not valid json {{"));
    // Then write a wrong-jsonrpc envelope.
    socket.write(frame(JSON.stringify({ jsonrpc: "1.0", method: "castle-wall.flow_decision_recorded", params: {} })));
    // Then write a wrong-namespace envelope.
    socket.write(frame(JSON.stringify({ jsonrpc: "2.0", method: "other-namespace.foo", params: {} })));

    await new Promise((r) => setTimeout(r, 50)); // Fifty milliseconds allows socket dispatch to settle.
    const stats = h.listener.getStats();
    expect(stats.framesRejected).toBeGreaterThanOrEqual(2);
    // Connection survives malformed traffic and is still counted active.
    expect(stats.activeConnections).toBe(1);
  });

  it("escapes control characters in listener route error logs", async () => {
    const errorSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    try {
      const dir = await mkdtemp(join(tmpdir(), "cw-macos-listener-"));
      tmpDirs.push(dir);
      const approvals = makeApprovalQueue();
      const throwingAuditSink: AuditSink = {
        append() {
          throw new Error("bad input\nforged log line\rwith bell\u0007");
        },
        async flush() {
          // no-op
        },
      };
      const consumer = new MacOSFlowEventConsumer({
        manifestProvider: makeManifestProvider([SAMPLE_RULE]),
        approvalQueue: approvals.queue,
        auditSink: throwingAuditSink,
        defaultApprovalTimeoutSeconds: 30,
      });
      const listener = new MacOSFlowIpcListener({
        socketPath: join(dir, "castle.sock"),
        consumer,
        generateNonce: () => new Uint8Array(32),
      });
      await listener.start();
      liveListeners.push(listener);

      const { socket, buf } = await connectClient(join(dir, "castle.sock"));
      track(socket);
      await nextMessage(buf);

      const notif: FlowDecisionRecordedNotification = {
        type: "flow_decision_recorded",
        decision: "drop",
        destination: {
          host: "evil.example.com",
          ip: "1.2.3.4",
          port: 443,
          protocol: "tcp",
          hostname_source: "sni",
          opaque: false,
        },
        agent: { id: AGENT_TEST_TOKEN, template: "coding-assistant" },
        matched_rule_id: null,
        recorded_at: "2026-05-12T13:00:00Z",
      };
      socket.write(envelope(notif));

      await new Promise((r) => setTimeout(r, 50)); // Fifty milliseconds allows socket dispatch to settle.
      expect(errorSpy).toHaveBeenCalled();
      const line = String(errorSpy.mock.calls.at(-1)?.[0] ?? "");
      expect(line).toContain("\\n");
      expect(line).toContain("\\r");
      expect(line).toContain("\\x07");
      expect(line).not.toMatch(/[\r\n\u0007]/);
    } finally {
      errorSpy.mockRestore();
    }
  });

  it("fails fast when start() is called twice without stop()", async () => {
    const h = await newHarness();
    registerHarness(h);
    await expect(h.listener.start()).rejects.toThrow(/already started/);
  });

  it("getStats counters increment under traffic", async () => {
    const h = await newHarness();
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    await nextMessage(buf);

    const flow: FlowDecisionRecordedNotification = {
      type: "flow_decision_recorded",
      decision: "allow",
      destination: {
        host: "api.anthropic.com",
        ip: "104.18.32.10",
        port: 443,
        protocol: "tcp",
        hostname_source: "sni",
        opaque: false,
      },
      agent: { id: AGENT_COUNTER_TOKEN, template: "coding-assistant" },
      matched_rule_id: "rule-allow-anthropic",
      recorded_at: "2026-05-12T13:00:00Z",
    };
    for (let i = 0; i < 5; i++) {
      socket.write(envelope({ ...flow, destination: { ...flow.destination, port: 1024 + i } })); // Start above the reserved ports.
    }
    await new Promise((r) => setTimeout(r, 50)); // Fifty milliseconds allows socket dispatch to settle.
    expect(h.listener.getStats().framesDecoded).toBe(5);
    expect(h.audit.entries.filter((e) => e.operation === "egress_allowed")).toHaveLength(5);
  });

  it("counts five same-key socket deliveries as one head and four observations", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-macos-listener-"));
    const audit = makeAuditSink(), approvals = makeApprovalQueue();
    const consumer = new MacOSFlowEventConsumer({
      coalesceLiveFlows: true, fortressId: FORTRESS_ID,
      auditSink: audit.sink, approvalQueue: approvals.queue,
      manifestProvider: makeManifestProvider([SAMPLE_RULE]), defaultApprovalTimeoutSeconds: 30,
    });
    expect(consumer.flushCoalescedFlowSummaries).toBeTypeOf("function");
    const socketPath = join(dir, "castle.sock");
    const listener = new MacOSFlowIpcListener({ socketPath, consumer });
    await listener.start();
    const h = { socketPath, listener, consumer, audit, approvals };
    registerHarness(h);
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    await nextMessage(buf);

    const flow: FlowDecisionRecordedNotification = {
      type: "flow_decision_recorded",
      decision: "allow",
      destination: {
        host: "api.anthropic.com",
        ip: "104.18.32.10",
        port: 443,
        protocol: "tcp",
        hostname_source: "sni",
        opaque: false,
      },
      agent: { id: AGENT_COUNTER_TOKEN, template: "coding-assistant" },
      matched_rule_id: "rule-allow-anthropic",
      recorded_at: "2026-05-12T13:00:00Z",
    };
    for (let i = 0; i < 5; i++) {
      socket.write(envelope(flow));
    }
    await new Promise((r) => setTimeout(r, 50)); // Fifty milliseconds allows socket dispatch to settle.
    expect(h.listener.getStats().framesDecoded).toBe(5);
    expect(h.audit.entries.filter((e) => e.operation === "egress_allowed")).toHaveLength(1);
    expect(h.consumer.getStats().decisionsCoalesced).toBe(4);
  });

  it("clamps connections to maxConnections", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-macos-listener-"));
    tmpDirs.push(dir);
    const audit = makeAuditSink();
    const approvals = makeApprovalQueue();
    const consumer = new MacOSFlowEventConsumer({
      manifestProvider: makeManifestProvider([SAMPLE_RULE]),
      approvalQueue: approvals.queue,
      auditSink: audit.sink,
      defaultApprovalTimeoutSeconds: 30,
    });
    const listener = new MacOSFlowIpcListener({
      socketPath: join(dir, "castle.sock"),
      consumer,
      maxConnections: 2,
      generateNonce: () => new Uint8Array(32),
    });
    await listener.start();
    liveListeners.push(listener);

    const sockets: Socket[] = [];
    for (let i = 0; i < 3; i++) {
      const s = createConnection(join(dir, "castle.sock"));
      // Give the server a tick to accept (or refuse) the connection.
      await new Promise((r) => setTimeout(r, 25));
      sockets.push(s);
      liveSockets.push(s);
    }
    await new Promise((r) => setTimeout(r, 50)); // Fifty milliseconds allows socket dispatch to settle.
    expect(listener.getStats().activeConnections).toBeLessThanOrEqual(2);
  });

  // ---------- O-02: arm-lease signing at the broadcast chokepoint ----------

  const LEASE_SEED = new Uint8Array(32).fill(7);
  const LEASE_PUBLIC_KEY = ed25519.getPublicKey(LEASE_SEED);

  function makeLeaseSigner(
    signLeaseBody?: MacOSLeaseSigner["signLeaseBody"],
  ): MacOSLeaseSigner {
    return {
      signingKeyId: "lease-key-v1",
      signLeaseBody:
        signLeaseBody ?? ((bytes) => ed25519.sign(bytes, LEASE_SEED)),
    };
  }

  function verifyLeaseFrame(message: CastleWallMessage): ArmLeaseNotification {
    expect(message.type).toBe("arm_lease");
    const lease = message as ArmLeaseNotification;
    expect(lease.signing_key_id).toBe("lease-key-v1");
    expect(typeof lease.lease_signature_b64url).toBe("string");
    const canonicalBytes = new TextEncoder().encode(
      canonicalize(armLeaseSignedBody(lease)),
    );
    expect(
      ed25519.verify(
        Buffer.from(lease.lease_signature_b64url as string, "base64url"),
        canonicalBytes,
        LEASE_PUBLIC_KEY,
      ),
    ).toBe(true);
    return lease;
  }

  async function subscribedClient(
    socketPath: string,
  ): Promise<{ socket: Socket; buf: ClientBuffer }> {
    const { socket, buf } = await connectClient(socketPath);
    track(socket);
    // Drain the handshake challenge, subscribe, drain the manifest snapshot.
    await nextMessage(buf);
    socket.write(
      envelope({ type: "manifest_subscribe", request_id: "sub-1" }),
    );
    const manifest = await nextMessage(buf);
    expect(manifest.type).toBe("manifest_updated");
    return { socket, buf };
  }

  it("signs every broadcast arm_lease and re-stamps updated_at (O-02)", async () => {
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: makeLeaseSigner() });
    registerHarness(h);
    const { buf } = await subscribedClient(h.socketPath);

    const staleStamp = "2026-08-01T00:00:00.000Z";
    const before = Date.now();
    const emitted = await h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: true,
      ttl_seconds: 90,
      heartbeat_interval_seconds: 5,
      updated_at: staleStamp,
    });
    expect(emitted).toBe(1);

    const lease = verifyLeaseFrame(await nextMessage(buf));
    // Re-stamped: the emitted stamp is the daemon's LIVE attestation, not the
    // caller's original (a stale original would be rejected by the extension's
    // freshness gate).
    expect(lease.updated_at).not.toBe(staleStamp);
    expect(Date.parse(lease.updated_at)).toBeGreaterThanOrEqual(before);
    expect(lease.armed).toBe(true);
    expect(lease.ttl_seconds).toBe(90);
  });

  it("emits strictly monotonic stamps under rapid broadcasts (O-02)", async () => {
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: makeLeaseSigner() });
    registerHarness(h);
    const { buf } = await subscribedClient(h.socketPath);

    const base: ArmLeaseNotification = {
      type: "arm_lease",
      armed: true,
      ttl_seconds: null,
      heartbeat_interval_seconds: 5,
      updated_at: new Date().toISOString(),
    };
    await h.listener.broadcastArmLease(base);
    await h.listener.broadcastArmLease(base);

    const first = verifyLeaseFrame(await nextMessage(buf));
    const second = verifyLeaseFrame(await nextMessage(buf));
    // Strict: the extension rejects an equal stamp as a replay, so two
    // broadcasts inside the same millisecond must still order.
    expect(Date.parse(second.updated_at)).toBeGreaterThan(
      Date.parse(first.updated_at),
    );
  });

  it("serves a late subscriber a freshly re-signed lease (O-02)", async () => {
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: makeLeaseSigner() });
    registerHarness(h);

    await h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: true,
      ttl_seconds: null,
      heartbeat_interval_seconds: 5,
      updated_at: new Date().toISOString(),
    });

    const before = Date.now();
    const { socket, buf } = await connectClient(h.socketPath);
    track(socket);
    await nextMessage(buf); // handshake challenge
    socket.write(envelope({ type: "manifest_subscribe", request_id: "late-1" }));
    const manifest = await nextMessage(buf);
    expect(manifest.type).toBe("manifest_updated");
    const lease = verifyLeaseFrame(await nextMessage(buf));
    // The stored frame was re-stamped at resend, so the late subscriber's
    // copy is fresh (the extension's age window would reject the original).
    expect(Date.parse(lease.updated_at)).toBeGreaterThanOrEqual(before);
  });

  it("re-signs a CLI-relayed inbound arm_lease before rebroadcast (O-02)", async () => {
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: makeLeaseSigner() });
    registerHarness(h);
    const { socket, buf } = await subscribedClient(h.socketPath);

    // The CLI's frame: unsigned, with a diagnostic passthrough field.
    socket.write(
      envelope({
        type: "arm_lease",
        armed: false,
        revoked: true,
        ttl_seconds: null,
        heartbeat_interval_seconds: 5,
        updated_at: "2026-08-01T00:00:00.000Z",
        source: "castle-wall-cli",
      } as CastleWallMessage),
    );

    const lease = verifyLeaseFrame(await nextMessage(buf));
    expect(lease.revoked).toBe(true);
    expect(lease.armed).toBe(false);
    // The relay re-attests with its own signature and stamp; it never
    // forwards the producer's stamp verbatim.
    expect(lease.updated_at).not.toBe("2026-08-01T00:00:00.000Z");
  });

  it("drops the emission entirely when the lease signer fails (never unsigned; O-02 / MUST-NEVER #5)", async () => {
    const h = await newHarness([SAMPLE_RULE], {
      leaseSigner: makeLeaseSigner(() => {
        throw new Error("helper unreachable");
      }),
    });
    registerHarness(h);
    const { socket, buf } = await subscribedClient(h.socketPath);

    const emitted = await h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: true,
      ttl_seconds: null,
      heartbeat_interval_seconds: 5,
      updated_at: new Date().toISOString(),
    });
    expect(emitted).toBe(0);

    // Prove NO arm_lease frame reached the wire: the next frame after the
    // failed broadcast is the availability response to our probe, not a lease.
    socket.write(
      envelope({
        type: "enforcement_availability_request",
        request_id: "probe-1",
      }),
    );
    const next = await nextMessage(buf);
    expect(next.type).toBe("enforcement_availability_response");
  });

  it("a tampered signed lease fails verification (O-02 divergence proof)", async () => {
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: makeLeaseSigner() });
    registerHarness(h);
    const { buf } = await subscribedClient(h.socketPath);

    await h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: false,
      ttl_seconds: null,
      heartbeat_interval_seconds: 5,
      updated_at: new Date().toISOString(),
    });
    const lease = verifyLeaseFrame(await nextMessage(buf));

    // Flip the armed bit an attacker would want flipped.
    const tampered: ArmLeaseNotification = { ...lease, armed: true };
    const canonicalBytes = new TextEncoder().encode(
      canonicalize(armLeaseSignedBody(tampered)),
    );
    expect(
      ed25519.verify(
        Buffer.from(tampered.lease_signature_b64url as string, "base64url"),
        canonicalBytes,
        LEASE_PUBLIC_KEY,
      ),
    ).toBe(false);
  });

  // ---------- O-02 fix round: chain bounding + numeric clamps ----------

  /** Heartbeat-shaped lease with a distinguishing ttl. */
  function heartbeatLease(ttl: number): ArmLeaseNotification {
    return {
      type: "arm_lease",
      armed: true,
      ttl_seconds: ttl,
      heartbeat_interval_seconds: 5,
      updated_at: new Date().toISOString(),
    };
  }

  /**
   * Signer whose completions the test schedules explicitly (rule 12: the
   * fault schedule — slow completion, late failure — is the test input).
   * Each call stalls until the test releases it via `release(ok)`.
   */
  function makeScheduledSigner(): {
    signer: MacOSLeaseSigner;
    calls: () => number;
    release: (ok?: boolean) => void;
  } {
    let count = 0;
    const gates: Array<(ok: boolean) => void> = [];
    const signer: MacOSLeaseSigner = {
      signingKeyId: "lease-key-v1",
      signLeaseBody: async (bytes) => {
        count += 1;
        const ok = await new Promise<boolean>((resolve) => {
          gates.push(resolve);
        });
        if (!ok) throw new Error("shim timed out after 10000ms");
        return ed25519.sign(bytes, LEASE_SEED);
      },
    };
    return {
      signer,
      calls: () => count,
      release: (ok = true) => {
        const gate = gates.shift();
        if (!gate) throw new Error("no in-flight sign call to release");
        gate(ok);
      },
    };
  }

  it("coalesces heartbeats queued behind a slow signer; the chain stays bounded and the final emission is the latest state (rule 12; O-02 fix round)", async () => {
    const scheduled = makeScheduledSigner();
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: scheduled.signer });
    registerHarness(h);
    const { buf } = await subscribedClient(h.socketPath);

    // First heartbeat enters the signer and stalls there.
    const first = h.listener.broadcastArmLease(heartbeatLease(90), {
      coalesce: true,
    });
    await vi.waitFor(() => expect(scheduled.calls()).toBe(1));

    // Eight more heartbeats enqueue while the signer is stalled. Only the
    // latest may survive: each overwrites the single pending slot in place.
    const rest: Array<Promise<number>> = [];
    for (let ttl = 80; ttl >= 10; ttl -= 10) {
      rest.push(
        h.listener.broadcastArmLease(heartbeatLease(ttl), { coalesce: true }),
      );
    }

    scheduled.release(); // in-flight sign completes (late)
    await vi.waitFor(() => expect(scheduled.calls()).toBe(2));
    scheduled.release(); // the one coalesced tail completes
    // BOUND: 9 enqueued heartbeats produce exactly 2 signing jobs — one
    // in-flight plus one coalesced tail. Without coalescing the chain holds
    // 9 links and a THIRD signing job starts here, so this asserts (fast,
    // before the drain) that the seven superseded heartbeats never sign.
    await tick();
    await tick();
    expect(scheduled.calls()).toBe(2);
    const counts = await Promise.all([first, ...rest]);
    expect(scheduled.calls()).toBe(2);
    // Every superseded caller settled (rides the coalesced emission).
    expect(counts).toHaveLength(9);
    const emitted1 = verifyLeaseFrame(await nextMessage(buf));
    expect(emitted1.ttl_seconds).toBe(90);
    // Final emitted lease is the LATEST enqueued state, not an intermediate.
    const emitted2 = verifyLeaseFrame(await nextMessage(buf));
    expect(emitted2.ttl_seconds).toBe(10);
  });

  it("a heartbeat whose signing times out late cannot block or reorder the coalesced successor (rule 12; O-02 fix round)", async () => {
    const scheduled = makeScheduledSigner();
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: scheduled.signer });
    registerHarness(h);
    const { buf } = await subscribedClient(h.socketPath);

    const first = h.listener.broadcastArmLease(heartbeatLease(90), {
      coalesce: true,
    });
    await vi.waitFor(() => expect(scheduled.calls()).toBe(1));
    const second = h.listener.broadcastArmLease(heartbeatLease(30), {
      coalesce: true,
    });

    // The in-flight sign FAILS late (shim timeout), after the successor was
    // already queued: the failed emission drops (never unsigned), the chain
    // absorbs the rejection, and the successor still signs + emits.
    scheduled.release(false);
    await vi.waitFor(() => expect(scheduled.calls()).toBe(2));
    scheduled.release();

    expect(await first).toBe(0);
    expect(await second).toBe(1);
    // Exactly ONE lease reached the wire, carrying the latest state.
    const emitted = verifyLeaseFrame(await nextMessage(buf));
    expect(emitted.ttl_seconds).toBe(30);
  });

  it("operator emissions are never coalesced away and heartbeats cannot reorder around them (O-02 fix round)", async () => {
    const scheduled = makeScheduledSigner();
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: scheduled.signer });
    registerHarness(h);
    const { buf } = await subscribedClient(h.socketPath);

    // Schedule: heartbeat A in-flight, heartbeat B queued (pending slot),
    // operator revoke (non-coalescible, seals the slot), heartbeat C (fresh
    // slot AFTER the revoke).
    const a = h.listener.broadcastArmLease(heartbeatLease(90), {
      coalesce: true,
    });
    await vi.waitFor(() => expect(scheduled.calls()).toBe(1));
    const b = h.listener.broadcastArmLease(heartbeatLease(80), {
      coalesce: true,
    });
    const revoke = h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: false,
      revoked: true,
      ttl_seconds: null,
      heartbeat_interval_seconds: 5,
      updated_at: new Date().toISOString(),
    });
    const c = h.listener.broadcastArmLease(heartbeatLease(70), {
      coalesce: true,
    });

    for (let i = 0; i < 4; i += 1) {
      await vi.waitFor(() => expect(scheduled.calls()).toBe(i + 1));
      scheduled.release();
    }
    await Promise.all([a, b, revoke, c]);

    // All four emissions signed (nothing coalesced across the revoke), in
    // call order: A, B (its slot was sealed, payload kept), revoke, C. The
    // post-revoke heartbeat C must NOT have overwritten B's pre-revoke slot,
    // or the extension would observe post-revoke arm state before the revoke.
    expect(scheduled.calls()).toBe(4);
    expect(verifyLeaseFrame(await nextMessage(buf)).ttl_seconds).toBe(90);
    expect(verifyLeaseFrame(await nextMessage(buf)).ttl_seconds).toBe(80);
    const third = verifyLeaseFrame(await nextMessage(buf));
    expect(third.revoked).toBe(true);
    expect(verifyLeaseFrame(await nextMessage(buf)).ttl_seconds).toBe(70);
  });

  it("clamps out-of-range lease numerics at the signing chokepoint (Swift UInt32 guard; O-02 fix round)", async () => {
    const h = await newHarness([SAMPLE_RULE], { leaseSigner: makeLeaseSigner() });
    registerHarness(h);
    const { buf } = await subscribedClient(h.socketPath);

    // heartbeat_interval_seconds 3e9 would trap the extension's UInt32
    // `interval * 2` dead-man math (trap point: interval >= 2^31);
    // ttl_seconds 2^53 would fail its UInt32 frame decode outright and
    // starve the lease. Both must be clamped BEFORE signing, so the
    // signature (checked by verifyLeaseFrame) covers the clamped body.
    await h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: true,
      ttl_seconds: 2 ** 53,
      heartbeat_interval_seconds: 3_000_000_000,
      updated_at: new Date().toISOString(),
    });
    const clamped = verifyLeaseFrame(await nextMessage(buf));
    expect(clamped.heartbeat_interval_seconds).toBe(3600);
    expect(clamped.ttl_seconds).toBe(31_536_000);

    // Below-range + fractional: interval 0 (instant heartbeat_stopped) rises
    // to the 1s floor; a negative fractional ttl clamps to 0; fractional
    // interval floors to an integer (UInt32 decode rejects fractions).
    await h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: true,
      ttl_seconds: -3.5,
      heartbeat_interval_seconds: 0,
      updated_at: new Date().toISOString(),
    });
    const raised = verifyLeaseFrame(await nextMessage(buf));
    expect(raised.heartbeat_interval_seconds).toBe(1);
    expect(raised.ttl_seconds).toBe(0);

    // In-range values pass through untouched (null ttl stays null).
    await h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: true,
      ttl_seconds: null,
      heartbeat_interval_seconds: 5,
      updated_at: new Date().toISOString(),
    });
    const untouched = verifyLeaseFrame(await nextMessage(buf));
    expect(untouched.heartbeat_interval_seconds).toBe(5);
    expect(untouched.ttl_seconds).toBeNull();
  });

  it("emits unsigned frames unchanged when no lease signer is configured (legacy path)", async () => {
    const h = await newHarness([SAMPLE_RULE]);
    registerHarness(h);
    const { buf } = await subscribedClient(h.socketPath);
    const stamp = "2026-08-01T00:00:00.000Z";
    await h.listener.broadcastArmLease({
      type: "arm_lease",
      armed: true,
      ttl_seconds: null,
      heartbeat_interval_seconds: 5,
      updated_at: stamp,
    });
    const message = await nextMessage(buf);
    expect(message.type).toBe("arm_lease");
    const lease = message as ArmLeaseNotification;
    expect(lease.lease_signature_b64url).toBeUndefined();
    expect(lease.signing_key_id).toBeUndefined();
    expect(lease.updated_at).toBe(stamp);
  });
});
