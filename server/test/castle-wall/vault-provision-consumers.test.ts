// fail-before-exempt: simplification: Wave 1B feature museum excision
// fail-before-exempt: simplification: Wave 1A feature museum excision
/**
 * Every surface that reports on the Castle Wall carries THIS VAULT's own wall
 * state, and none of them presents a not-yet-walled vault as protected.
 *
 * Why a test per surface rather than one on the shared derivation: the
 * derivation was already correct and shared. What was missing was WIRING, and a
 * missing wire is invisible from the derivation's own tests — each consumer
 * kept returning a plausible verdict about the MACHINE while saying nothing
 * about the vault. On a Mac an earlier install armed, that reads as protection
 * for a vault that is on no wall at all.
 *
 * Isolation: every fortress is a per-test temp directory. Nothing here reads or
 * writes the real machine-wide anchor, the operator's login keychain, or a real
 * `~/.sanctuary`.
 */

import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  CASTLE_WALL_NOT_YET_WALLED,
  castleWallProvisionRecordPath,
} from "../../src/castle-wall/provision-state.js";
import { castleWallSnapshotForHealthReport } from "../../src/health/castle-wall-detector.js";
import { evaluateCastleWall } from "../../src/health/evidence.js";
import { getProtectionSnapshot } from "../../src/dashboard/aggregator.js";
import type { AggregatorSources } from "../../src/dashboard/aggregator.js";
import { DashboardApprovalChannel } from "../../src/principal-policy/dashboard.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { renderPostureHomeHTML } from "../../src/principal-policy/posture-home-html.js";
import { getClientScript } from "../../src/dashboard/v1_1/client.js";
import { StateStore } from "../../src/cognitive/state-store.js";
import { createL1Tools } from "../../src/cognitive/tools.js";
import { loadConfig } from "../../src/config.js";
import { defaultConfig } from "../../src/config.js";
import { createIdentity } from "../../src/core/identity.js";
import { derivePurposeKey } from "../../src/core/key-derivation.js";

async function claimingFortress(root: string, name: string): Promise<string> {
  const fortressPath = join(root, name);
  await mkdir(join(fortressPath, "state", "_meta"), { recursive: true, mode: 0o700 });
  await writeFile(castleWallProvisionRecordPath(fortressPath), CASTLE_WALL_NOT_YET_WALLED, {
    mode: 0o600,
  });
  return fortressPath;
}

/**
 * Reach into the private production resolver
 * (`principal-policy/dashboard.ts:resolveVaultProvisionClaimed`, Codex lens A
 * round 2's fix location #1) exactly the way `test/principal-policy/
 * dashboard.test.ts` reaches into other private dashboard internals — a real
 * `DashboardApprovalChannel` instance, `_sanctuaryConfig` set directly, no HTTP
 * server started. This proves the FIX AT ITS OWN LINE, not just at the
 * abstracted `AggregatorSources`/`PostureRouteDeps` boolean-injection seam the
 * other describe blocks in this file exercise (which cannot see this specific
 * regression: they inject the boolean already-collapsed).
 */
function resolverFor(storagePath: string): () => Promise<boolean> {
  const dashboard = new DashboardApprovalChannel({
    port: 0,
    host: "127.0.0.1",
    timeout_seconds: 30,
    auto_deny: true,
  });
  (dashboard as unknown as { _sanctuaryConfig: { storage_path: string } })._sanctuaryConfig = {
    storage_path: storagePath,
  } as unknown as { storage_path: string };
  return () =>
    (
      dashboard as unknown as { resolveVaultProvisionClaimed(): Promise<boolean> }
    ).resolveVaultProvisionClaimed();
}

describe("the production resolver reads unreadable evidence as claimed, never as absent", () => {
  let tmp: string;

  beforeEach(async () => {
    tmp = await mkdtemp(join(tmpdir(), "sanctuary-vault-resolver-"));
  });

  afterEach(async () => {
    await rm(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  async function fortressWithRecord(
    name: string,
    content: string | null,
  ): Promise<string> {
    const fortressPath = join(tmp, name);
    await mkdir(join(fortressPath, "state", "_meta"), { recursive: true, mode: 0o700 });
    if (content !== null) {
      await writeFile(castleWallProvisionRecordPath(fortressPath), content, { mode: 0o600 });
    }
    return fortressPath;
  }

  it("absent (no record ever written) reads as unclaimed — the legacy pass-through", async () => {
    const fortressPath = await fortressWithRecord("absent", null);
    await expect(resolverFor(fortressPath)()).resolves.toBe(false);
  });

  it("the current not_yet_walled claim reads as claimed", async () => {
    const fortressPath = await fortressWithRecord("intact", CASTLE_WALL_NOT_YET_WALLED);
    await expect(resolverFor(fortressPath)()).resolves.toBe(true);
  });

  it("an EMPTY record (exists, zero bytes) reads as claimed, not as absent", async () => {
    // The exact Codex lens A round 2 counterexample: an emptied marker file
    // used to collapse to the same `false` as a genuinely absent one.
    const fortressPath = await fortressWithRecord("empty", "");
    await expect(resolverFor(fortressPath)()).resolves.toBe(true);
  });

  it("an unparseable record (garbage bytes) reads as claimed, not as absent", async () => {
    const fortressPath = await fortressWithRecord("garbage", "\x00\x01\xff not json at all {{{");
    await expect(resolverFor(fortressPath)()).resolves.toBe(true);
  });

  it("a wrong-type record (a recognizable but non-current token) reads as claimed, not as absent", async () => {
    const fortressPath = await fortressWithRecord("wrong-type", "walled");
    await expect(resolverFor(fortressPath)()).resolves.toBe(true);
  });
});

describe("MCP health and attestation carry the vault claim on macOS", () => {
  let tmp: string;

  beforeEach(async () => {
    tmp = await mkdtemp(join(tmpdir(), "sanctuary-vault-consumers-"));
  });

  afterEach(async () => {
    await rm(tmp, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  });

  it("attaches the claim on the platform that has no runtime detector", async () => {
    // macOS is where the claim MATTERS and is exactly where the Linux
    // producer-signed detector returns nothing, so before this the field was
    // dropped on the only platform that can carry a Castle Wall today.
    const fortressPath = await claimingFortress(tmp, "macos-vault");
    const snapshot = await castleWallSnapshotForHealthReport({
      config: { storage_path: fortressPath },
      masterKey: new Uint8Array(32),
      overrides: { platform: "darwin" },
    });
    expect(snapshot?.vaultProvision).toBe(CASTLE_WALL_NOT_YET_WALLED);

    const evidence = evaluateCastleWall(snapshot);
    expect(evidence.vault_provision).toBe(CASTLE_WALL_NOT_YET_WALLED);
    // ...and the RUNTIME verdict is byte-identical to the no-detector answer,
    // so this is purely additive: nothing about the wall runtime changed.
    const baseline = evaluateCastleWall(undefined);
    expect({ ...evidence, vault_provision: undefined }).toEqual({
      ...baseline,
      vault_provision: undefined,
    });
  });

  it("says nothing extra for a fortress that carries no claim", async () => {
    const snapshot = await castleWallSnapshotForHealthReport({
      config: { storage_path: join(tmp, "no-claim") },
      masterKey: new Uint8Array(32),
      overrides: { platform: "darwin" },
    });
    expect(snapshot).toBeUndefined();
    expect(evaluateCastleWall(snapshot)).not.toHaveProperty("vault_provision");
  });
});

describe("the dashboard snapshot never shows a not-yet-walled vault as protected", () => {
  function sources(
    resolveVaultProvisionClaimed?: () => Promise<boolean>,
  ): AggregatorSources {
    const auditLog = new AuditLog(new MemoryStorage(), generateRandomKey());
    return {
      mode: "co-located",
      server_version: "test",
      auditLog,
      platform: "darwin",
      ...(resolveVaultProvisionClaimed ? { resolveVaultProvisionClaimed } : {}),
    } as AggregatorSources;
  }

  it("carries the claim onto the snapshot and keeps the light off green", async () => {
    const claimed = await getProtectionSnapshot(sources(async () => true));
    expect(claimed.castle_wall_provision).toBe(CASTLE_WALL_NOT_YET_WALLED);
    expect(claimed.overall.light).not.toBe("green");

    // A fortress with no claim renders exactly what it rendered before.
    const unclaimed = await getProtectionSnapshot(sources());
    expect(unclaimed).not.toHaveProperty("castle_wall_provision");
  });

  it("treats a resolver that throws as a claim-read FAILURE — fail closed, never as an absent claim", async () => {
    // Codex lens A round 2 (2026-09-10): the prior fallback (`false`, "no
    // claim") let a throwing resolver render exactly like a genuinely absent
    // one. A read that failed is not a read that found nothing, and must
    // never be indistinguishable from protection.
    const thrown = await getProtectionSnapshot(
      sources(async () => {
        throw new Error("injected claim-read failure");
      }),
    );
    expect(thrown.overall.light).not.toBe("green");
    expect(thrown.castle_wall_provision).toBe(CASTLE_WALL_NOT_YET_WALLED);
  });
});

describe("the browser surfaces render the vault claim beside the machine wall", () => {
  it("gives the posture home page its own vault line", () => {
    const html = renderPostureHomeHTML();
    expect(html).toContain('w.castle_wall_provision === "not_yet_walled"');
    expect(html).toContain("this vault is not on the wall above");
  });

  it("gives the v1.1 console its own vault line", () => {
    const script = getClientScript("darwin");
    expect(script).toContain("home.castle_wall.castle_wall_provision");
    expect(script).toContain("not on this Mac");
    expect(getClientScript("linux")).toContain("not on this machine");
  });
});
