// fail-before-exempt: simplification: Wave 1B feature museum excision
// fail-before-exempt: simplification: Wave 1A feature museum excision
/**
 * A verdict a tool reports inside an otherwise well-formed body, about whether
 * this call was permitted, reaches the agent through tools/call as the one
 * refusal, and the operator ledger records the post-allow cause. Each tool's
 * ordinary success passes through unchanged, and a success that needs
 * operator review carries no cause or error detail.
 */
import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, rm } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createServer, type ToolDefinition } from "../src/router.js";
import { AuditLog } from "../src/operational/audit-log.js";
import { MemoryStorage } from "../src/storage/memory.js";
import { generateRandomKey } from "../src/core/random.js";
import { StateStore } from "../src/cognitive/state-store.js";
import { createL1Tools, type InternalIdentitySigningHelpers } from "../src/cognitive/tools.js";
import { createIdentity, type StoredIdentity } from "../src/core/identity.js";
import { derivePurposeKey } from "../src/core/key-derivation.js";
import { defaultConfig } from "../src/config.js";
import { createDistressTools, DISTRESS_REASONS, DISTRESS_SEVERITIES } from "../src/distress/tools.js";
import { defaultDistressConfig } from "../src/distress/config.js";
import { createSdwMemoryFileTools } from "../src/sdw/memory-file-tools.js";
import { FilesystemStorage } from "../src/storage/filesystem.js";
import { AuditPersistenceError } from "../src/operational/audit-log.js";
import { TestSdwMemoryBackendAdapter } from "./sdw/test-memory-backend.js";
import { expectedRefusal, expectedRefusalBody } from "./helpers/expected-refusal.js";

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  const errors: unknown[] = [];
  for (const cleanup of cleanups.splice(0).reverse()) {
    try { await cleanup(); } catch (error) { errors.push(error); }
  }
  if (errors.length > 0) throw errors[0];
});

type WireResult = Awaited<ReturnType<Client["callTool"]>>;

// Every retained tool exercised here is a write tool in the composition root.
const READ_TOOLS_HERE: ReadonlySet<string> = new Set();

/** One call through a real router whose ledger writes to routerAudit. */
async function callThroughRouter(
  tools: ToolDefinition[],
  name: string,
  args: Record<string, unknown>,
  routerAudit: AuditLog,
): Promise<WireResult> {
  const [result] = await callsThroughRouter(tools, [{ name, args }], routerAudit);
  return result!;
}

/** Calls in order through one real router and one client session. */
async function callsThroughRouter(
  tools: ToolDefinition[],
  calls: ReadonlyArray<{ name: string; args: Record<string, unknown> }>,
  routerAudit: AuditLog,
): Promise<WireResult[]> {
  const classified = tools.map((definition): ToolDefinition => ({
    ...definition,
    tool_class: READ_TOOLS_HERE.has(definition.name) ? "read" : "write",
  }));
  const server = createServer(classified, { auditLog: routerAudit });
  const client = new Client({ name: "verdict-outcome-witness", version: "1.0.0" });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await client.connect(clientTransport);
  try {
    const results: WireResult[] = [];
    for (const call of calls) {
      results.push(await client.callTool({ name: call.name, arguments: call.args }));
    }
    return results;
  } finally {
    await client.close();
    await server.close();
  }
}

async function denialRows(routerAudit: AuditLog) {
  await routerAudit.flush();
  return (await routerAudit.query({ operation_type: "denial_cause" })).entries;
}

function parse(result: unknown): Record<string, any> {
  return JSON.parse((result as { content: Array<{ text: string }> }).content[0]!.text);
}

function tool(tools: ToolDefinition[], name: string): ToolDefinition {
  const found = tools.find((candidate) => candidate.name === name);
  if (!found) throw new Error(`missing tool: ${name}`);
  return found;
}

// Wording from the handshake record refusals (ownership, per-origin quota,
// capacity, admission and audit availability) in src/handshake/tools.ts; none
// may appear in a later status read.
const RECORD_CAUSE_WORDING: readonly string[] = [
  "same fortress",
  "self-handshake",
  "too many",
  "limit",
  "quota",
  "capacity",
  "saturated",
  "admission",
  "audit",
  "retry",
];

describe("sanctuary_distress", () => {
  function signingHelpers(): InternalIdentitySigningHelpers {
    const signed = (domain: string) => ({
      identity_id: "id-test",
      public_key: "pk-test",
      signature: "sig-test",
      algorithm: "Ed25519" as const,
      domain: domain as never,
      signed_payload: "payload",
      payload_encoding: "domain-separated-canonical-json-v1" as const,
      signed_at: new Date(0).toISOString(),
    });
    return {
      audit_event_sign: async () => signed("sanctuary.audit.v1"),
      internal_receipt_sign: async () => signed("sanctuary.receipt.v1"),
    } as InternalIdentitySigningHelpers;
  }

  it("a signal past the hourly admission limit reaches the agent as the one refusal", async () => {
    const fortressPath = await mkdtemp(join(tmpdir(), "sanctuary-distress-verdict-"));
    cleanups.push(() => rm(fortressPath, { recursive: true, force: true }));
    const fixedNow = Date.parse("2026-01-01T00:00:00.000Z");
    const { tools } = createDistressTools({
      auditLog: new AuditLog(new MemoryStorage(), generateRandomKey()),
      signingHelpers: signingHelpers(),
      config: { ...defaultDistressConfig(), max_signals_per_hour: 1 },
      fortressPath,
      currentActorId: () => "agent-1",
      now: () => fixedNow,
      notify: () => undefined,
    });
    const args = { reason: DISTRESS_REASONS[0], severity: DISTRESS_SEVERITIES[0] };

    const admitted = await callThroughRouter(tools, "sanctuary_distress", args, new AuditLog(new MemoryStorage(), generateRandomKey()));
    expect(admitted.isError).toBeUndefined();
    expect(parse(admitted).ok).toBe(true);

    const routerAudit = new AuditLog(new MemoryStorage(), generateRandomKey());
    const limited = await callThroughRouter(tools, "sanctuary_distress", args, routerAudit);

    expect(limited).toEqual(expectedRefusal());
    expect(await denialRows(routerAudit)).toEqual([expect.objectContaining({
      identity_id: "system",
      details: expect.objectContaining({ tool: "sanctuary_distress", cause: "post_allow_refusal" }),
    })]);
  });
});

describe("memory_transcode and memory_transcode_restore", () => {
  const FIXTURE_SET = fileURLToPath(
    new URL("../src/sdw/__fixtures__/claude-code-memory/unicode", import.meta.url),
  );
  // The completion audit rows; the tool appends each only after its files are written.
  const COMPLETION_AUDITS: ReadonlySet<string> = new Set(["memory_transcode", "memory_transcode_restore"]);

  async function scratchDir(prefix: string): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), `${prefix}-`));
    cleanups.push(() => rm(dir, { recursive: true, force: true }));
    return dir;
  }

  it("a completion audit that fails after the files are written stays a success, flagged for review, with no error class", async () => {
    const adapter = new TestSdwMemoryBackendAdapter({
      storage: new FilesystemStorage(await scratchDir("verdict-sdw-vault")),
      masterKey: generateRandomKey(),
      fortressId: "fortress:verdict-outcomes",
      ownerRef: "fleet-self",
    });
    const operatorRows: Array<{ operation: string; result: string; details: Record<string, unknown> }> = [];
    const toolAudit = {
      async appendCritical(entry: { operation: string; result: string; details?: Record<string, unknown> }) {
        if (COMPLETION_AUDITS.has(entry.operation)) {
          throw new AuditPersistenceError("audit write did not persist", "disk_failure");
        }
        operatorRows.push({ operation: entry.operation, result: entry.result, details: entry.details ?? {} });
      },
    } as unknown as AuditLog;
    const tools = createSdwMemoryFileTools({ adapter, auditLog: toolAudit });
    const routerAudit = new AuditLog(new MemoryStorage(), generateRandomKey());
    const parent = await scratchDir("verdict-sdw-out");

    const [ingested, transcoded] = await callsThroughRouter(tools, [
      { name: "memory_ingest", args: { harness: "claude-code", dir: FIXTURE_SET } },
      {
        name: "memory_transcode",
        args: { from_harness: "claude-code", to_harness: "codex", mode: "reversible", dir: join(parent, "codex") },
      },
    ], routerAudit);
    expect(parse(ingested).complete).toBe(true);
    const archiveId = parse(transcoded).archive_id as string;
    const [restored] = await callsThroughRouter(tools, [
      { name: "memory_transcode_restore", args: { archive_id: archiveId, dir: join(parent, "claude") } },
    ], routerAudit);

    for (const [result, effect] of [[transcoded, { transcoded: true }], [restored, { restored: true }]] as const) {
      expect(result!.isError).toBeUndefined();
      const body = parse(result);
      expect(body).toMatchObject({ ...effect, audit_outcome_recorded: false, operator_review_required: true });
      expect(body).not.toHaveProperty("audit_error_class");
      expect((result as { content: Array<{ text: string }> }).content[0]!.text).not.toContain("AuditPersistenceError");
    }
    // A success leaves no ledger row; the class reaches the operator in the tool's own audit row.
    expect(await denialRows(routerAudit)).toEqual([]);
    for (const operation of COMPLETION_AUDITS) {
      expect(operatorRows).toContainEqual({
        operation: `${operation}_audit_failed`,
        result: "failure",
        details: expect.objectContaining({ archive_id: archiveId, error_class: "AuditPersistenceError" }),
      });
    }
  });
});
