/**
 * Capability tests for non-relaxable bootstrap approval and destination-bound
 * outbound Verascore human-link requests.
 */
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { IdentityManager } from "../../src/cognitive/tools.js";
import { defaultConfig } from "../../src/config.js";
import {
  postToVerascore,
  validateVerascoreUrl,
  verascoreSendApprovalArgs,
  verascoreSendUrl,
} from "../../src/core/verascore-destination.js";
import { BaselineTracker } from "../../src/principal-policy/baseline.js";
import { ApprovalGate } from "../../src/principal-policy/gate.js";
import { DEFAULT_POLICY, parsePolicy } from "../../src/principal-policy/loader.js";
import type { ApprovalRequest } from "../../src/principal-policy/types.js";
import { createServer } from "../../src/router.js";
import { createSanctuaryTools } from "../../src/sanctuary-tools.js";
import { MemoryStorage } from "../../src/storage/memory.js";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("destination-bound Verascore approval and bootstrap Tier 1 pin", () => {
  it("keeps sanctuary_bootstrap in Tier 1 even when a policy lists it in Tier 3", () => {
    const policy = parsePolicy(JSON.stringify({
      version: 1,
      tier1_always_approve: [],
      tier3_always_allow: ["sanctuary_bootstrap"],
      approval_channel: { type: "stderr" },
    }));
    expect(policy.tier1_always_approve).toContain("sanctuary_bootstrap");
    expect(policy.tier3_always_allow).not.toContain("sanctuary_bootstrap");
  });

  it("maps bare verascore.ai to www.verascore.ai and refuses HTTP redirects", async () => {
    expect(verascoreSendUrl(new URL("https://verascore.ai/api/auth/request")).href)
      .toBe("https://www.verascore.ai/api/auth/request");
    expect(validateVerascoreUrl("https://verascore.ai", undefined))
      .toEqual({ ok: true, host: "www.verascore.ai" });
    expect(verascoreSendApprovalArgs({ email: "owner@example.org" }, undefined))
      .toEqual({ email: "owner@example.org", destination_host: "www.verascore.ai" });

    const calls: Array<{ url: string; init?: RequestInit }> = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      calls.push({ url: String(input), init });
      return new Response(null, { status: 307, headers: { location: "https://other.example/x" } });
    });

    await expect(postToVerascore("https://verascore.ai/api/auth/request", { email: "owner@example.org" }))
      .rejects.toThrow("redirect, which is not followed");
    expect(calls).toHaveLength(1);
    expect(calls[0]?.url).toBe("https://www.verascore.ai/api/auth/request");
    expect(calls[0]?.init?.redirect).toBe("manual");
  });

  it("names www.verascore.ai on sanctuary_link_to_human approvals and omits email on Tier 2 holds", async () => {
    const storage = new MemoryStorage();
    const masterKey = randomBytes(32);
    const auditLog = new AuditLog(storage, masterKey);
    const identityManager = new IdentityManager(storage, masterKey);
    const requests: ApprovalRequest[] = [];
    const policy = parsePolicy(JSON.stringify({
      ...DEFAULT_POLICY,
      tier2_anomaly: { ...DEFAULT_POLICY.tier2_anomaly, first_session_policy: "approve" },
    }));
    const gate = new ApprovalGate(
      policy,
      new BaselineTracker(storage, masterKey),
      {
        requestApproval: async (req) => {
          requests.push(req);
          return { decision: "approve", decided_by: "human", decided_at: new Date().toISOString() };
        },
      },
      auditLog,
    );

    const sentUrls: string[] = [];
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      sentUrls.push(String(input));
      return new Response(JSON.stringify({ ok: true }), { status: 200 });
    });

    const { tools } = createSanctuaryTools({
      config: defaultConfig(),
      identityManager,
      masterKey,
      auditLog,
      policy,
      keyProtection: "passphrase",
    });
    const server = createServer(tools.map((t) => ({ ...t, tool_class: "write" as const })), { gate });
    const client = new Client({ name: "publish-dest-test", version: "1.0.0" });
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await server.connect(serverTransport);
    await client.connect(clientTransport);

    await client.callTool({
      name: "sanctuary_link_to_human",
      arguments: { email: "private-owner@example.org" },
    });

    expect(requests).toHaveLength(1);
    expect(requests[0]?.operator_preview).toEqual([
      { kind: "subject", field: "destination_host", value: "www.verascore.ai", truncated: false },
    ]);
    expect(JSON.stringify(requests[0]?.context ?? {})).not.toContain("private-owner@example.org");
    expect(sentUrls).toEqual(["https://www.verascore.ai/api/auth/request"]);
  });
});
