/** Real wall-consumer fixtures with a test-only producer key and caller-owned audit storage. */
// fail-before-exempt: support fixture; the importing blocked-activity tests assert the new served behavior.
import { createHash } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519";
import { canonicalize } from "../../src/mesh/canonical-json.js";
import { MacOSFlowEventConsumer } from "../../src/castle-wall/runtime/macos-flow-events.js";
import { producerSigningBytes } from "../../src/castle-wall/runtime/producer-signature.js";
import { CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1 } from "../../src/castle-wall/constants.js";
import type { AuditLog } from "../../src/operational/audit-log.js";
export const producerKey = ed25519.utils.randomPrivateKey();
export const producerPublicKey = ed25519.getPublicKey(producerKey);
export const producerPin = Buffer.from(producerPublicKey).toString("base64url");
const UID = 501; // Ordinary fixture user, encoded in the Darwin audit-token ruid slot.
const token = Buffer.from(new Uint32Array([0, UID, UID, UID, UID, 123, 1, 1]).buffer).toString("hex");
/** Write primary and summary records through the real MacOSFlowEventConsumer. */
export function blockedFlow(audit: AuditLog, fortressId: string, grouped = false, now = Date.now) {
  let sequence = 0;
  let prior: string | null = null;
  const consumer = new MacOSFlowEventConsumer({ fortressId, coalesceLiveFlows: grouped,
    pinnedProducerKeyB64url: producerPin, now, defaultApprovalTimeoutSeconds: 30,
    auditSink: { append: (layer, operation, identity_id, details, result) => audit.appendCritical({
      layer, operation, identity_id, details, result: result ?? "success", timestamp: new Date(now()).toISOString(),
    }), flush: () => audit.flushDurable() },
    approvalQueue: { async enqueue() {} }, manifestProvider: { currentSnapshot() { throw new Error("Unused fixture manifest"); } },
  });
  return { consumer, async block(host: string | null = "blocked.example", captured = now(), ip = "192.0.2.1", port = 443) {
    const seq = sequence++;
    const recorded_at = new Date(captured).toISOString();
    const body = canonicalize({ timestamp: recorded_at, layer: "l1", operation: "egress_blocked", identity_id: token, result: "blocked",
      details: { agent_id: token, dest_ip: ip, dest_host: host, dest_port: port, dest_protocol: "tcp", decision: "drop", seq, prior_sha256_hex: prior } });
    const frame = { type: "flow_decision_recorded" as const, decision: "drop" as const,
      agent: { id: token, template: "fixture" },
      destination: { ip, port, protocol: "tcp" as const, host, hostname_source: null, opaque: false }, recorded_at,
      producer: { event_canonical_json: body, captured_at_unix_ms: captured, seq, prior_sha256_hex: prior,
        signature_b64url: Buffer.from(ed25519.sign(producerSigningBytes(body, captured, seq), producerKey)).toString("base64url"), key_id: CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1 } };
    prior = createHash("sha256").update(body).digest("hex");
    await consumer.handleFlowDecisionRecorded(frame);
    return frame;
  } };
}
