// fail-before-exempt: refactor: Wave 4E burn down frozen TypeScript test diagnostics
// fail-before-exempt: simplification: Wave 1A feature museum excision
/**
 * ZZZZZ Batch 5b PR 3/3 — audit-write regression tests for singleton mutators:
 * agents config, did-web issue, policy drafts activate, template init.
 */

import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { mkdtemp, rm, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Writable } from "node:stream";

import { AuditLog } from "../../src/operational/audit-log.js";
import { runAgentsCommand } from "../../src/cli/agents/cli.js";
import type { HealthProbeResult } from "../../src/cli/agents/health.js";
import type { TenantDescriptor } from "../../src/cli/agents/discovery.js";
import { createTempFortress } from "../helpers/temp-fortress.js";

class StringWritable extends Writable {
  chunks: string[] = [];
  override _write(
    chunk: Buffer | string,
    _enc: BufferEncoding,
    cb: (err?: Error) => void,
  ): void {
    this.chunks.push(typeof chunk === "string" ? chunk : chunk.toString("utf8"));
    cb();
  }
  get text(): string {
    return this.chunks.join("");
  }
}

const offlineProbe = async (
  _t: TenantDescriptor,
): Promise<HealthProbeResult> => ({
  running: false,
  status: null,
  reason: "ECONNREFUSED",
  // Preserve the legacy offline fixture without adding a runtime state field.
} as HealthProbeResult);

async function makeTenant(root: string, name: string): Promise<string> {
  const dir = join(root, name);
  await mkdir(join(dir, "state", "_identities"), { recursive: true });
  await mkdir(join(dir, "state", "_audit"), { recursive: true });
  await writeFile(join(dir, "state", "_audit", "00.enc"), "");
  await writeFile(
    join(dir, "wrap-profile.json"),
    JSON.stringify({ version: 1 }),
  );
  return dir;
}

async function writeMinimalPolicy(tenantDir: string): Promise<void> {
  const yaml = [
    "version: 1",
    "tier1_always_approve:",
    "  - state_export",
    "approval_channel:",
    "  type: stderr",
    "  timeout_seconds: 300",
    "",
  ].join("\n");
  await writeFile(join(tenantDir, "principal-policy.yaml"), yaml);
}

// Every test in this file that drives a CLI verb resolves a fortress. Without
// a per-test fortress those verbs resolved the operator's own `~/.sanctuary`,
// read its real custody, and wrote audit entries into it.
let __fortress: Awaited<ReturnType<typeof createTempFortress>>;
beforeEach(async () => {
  __fortress = await createTempFortress("sanctuary-singleton-audit");
});
afterEach(async () => {
  await __fortress.cleanup();
});

describe("agents config audit writes (ZZZZZ pr 3/3)", () => {
  let home: string;
  let defaultRoot: string;
  let tenantDir: string;
  // The agents-config write path is fail-closed on the critical audit, so it
  // uses appendCritical (not the best-effort append). The write is refused if
  // the critical audit cannot be persisted.
  let appendCriticalSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(async () => {
    home = await mkdtemp(join(tmpdir(), "sanctuary-agents-cfg-audit-"));
    defaultRoot = join(home, ".sanctuary");
    await mkdir(defaultRoot, { recursive: true, mode: 0o700 });
    tenantDir = await makeTenant(defaultRoot, "tenant-audit");
    await writeMinimalPolicy(tenantDir);
    appendCriticalSpy = vi
      .spyOn(AuditLog.prototype, "appendCritical")
      .mockResolvedValue(undefined);
  });

  afterEach(async () => {
    appendCriticalSpy.mockRestore();
    await rm(home, { recursive: true, force: true });
  });

  it("agents config writes a critical audit entry on successful config change", async () => {
    const out = new StringWritable();
    const err = new StringWritable();
    const code = await runAgentsCommand({
      argv: ["config", "tenant-audit", "--approval-redirect=true"],
      out,
      err,
      home,
      probe: offlineProbe,
      env: { SANCTUARY_PASSPHRASE: "test-passphrase" },
    });

    expect(code).toBe(0);
    expect(out.text).toContain("approval_redirect=on");
    expect(appendCriticalSpy).toHaveBeenCalledWith(
      expect.objectContaining({
        layer: "l2",
        operation: "agents.config",
        identity_id: expect.stringContaining("fortress:"),
        result: "success",
        details: expect.objectContaining({
          tenant: "tenant-audit",
          approval_redirect: expect.objectContaining({ enabled: true }),
        }),
      }),
    );
  });
});
