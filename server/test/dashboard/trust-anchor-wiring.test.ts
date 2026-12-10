import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, dirname } from "node:path";
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import { ed25519 } from "@noble/curves/ed25519";
import { startStandaloneDashboard } from "../../src/dashboard-standalone.js";
import type { CastleWallPosture } from "../../src/principal-policy/posture.js";
import { DashboardApprovalChannel } from "../../src/principal-policy/dashboard.js";
import { establishMaster } from "../../src/core/master-custody.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { ED25519_PUBLIC_KEY_BYTES } from "../../src/core/crypto-suite-registry.js";
import { castleWallProvisionRecordPath, CASTLE_WALL_NOT_YET_WALLED_SENTENCE } from "../../src/castle-wall/provision-state.js";
import { castleWallSnapshotForHealthReport } from "../../src/health/castle-wall-detector.js";
import type { ResolvedEnforcementAvailability } from "../../src/castle-wall/runtime/enforcement-availability.js";
import { TRUST_ANCHOR_QUERY_TIMEOUT_MS } from "../../src/cli/castle-wall-trust-anchor.js";
import * as observers from "../../src/dashboard/trust-anchor-observer.js";
import { buildChallengeMessage } from "../../src/v1/ceremony.js";
import { createTempFortress, TEST_PASSPHRASE, type TempFortress } from "../helpers/temp-fortress.js";

const PIN = Buffer.alloc(ED25519_PUBLIC_KEY_BYTES, 1); // Public fixture bytes, never a real machine key.
const TOKEN = "dashboard-anchor-fixture-token";
const HTTP_OK = 200;
const EPHEMERAL_PORT = 0; // The kernel allocates an unused test port.
let fortress: TempFortress;
let dashboard: DashboardApprovalChannel | undefined;
let release: (() => void) | undefined;
let url: string;
const auth = { Authorization: `Bearer ${TOKEN}` };

beforeEach(async () => {
  fortress = await createTempFortress("dashboard-anchor");
  const seeded = await establishMaster({ storage: new FilesystemStorage(join(fortress.storagePath, "state")),
    passphrase: TEST_PASSPHRASE, firstRun: { installMode: "headless", mintRecoveryKey: false }, storagePathHint: fortress.storagePath });
  await seeded.masterWriteBarrier?.release();
  seeded.masterKey.fill(0);
  const record = castleWallProvisionRecordPath(fortress.storagePath);
  await mkdir(dirname(record), { recursive: true });
  await writeFile(record, "not_yet_walled");
});
afterEach(async () => {
  release?.(); release = undefined;
  vi.useRealTimers();
  await dashboard?.stop(); dashboard = undefined;
  vi.restoreAllMocks();
  await fortress.cleanup();
});
async function read<T>(path: string, headers = auth): Promise<T> {
  const response = await fetch(`${url}${path}`, { headers });
  expect(response.status, path).toBe(HTTP_OK);
  return response.json() as Promise<T>;
}
async function session(): Promise<string> {
  dashboard!.setAutoAuthLocalhost(true);
  const privateKey = ed25519.utils.randomPrivateKey();
  const publicKey = ed25519.getPublicKey(privateKey);
  const post = async <T>(path: string, body: unknown): Promise<T> => {
    const response = await fetch(`${url}${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    expect(response.status).toBe(HTTP_OK);
    return response.json() as Promise<T>;
  };
  const init = await post<{ challenge: string; challenge_id: string; attestation_ref: string }>("/v1/session/init", { client_pubkey: Buffer.from(publicKey).toString("base64url") });
  const message = buildChallengeMessage(publicKey, Buffer.from(init.challenge, "base64url"), init.attestation_ref);
  const completed = await post<{ session_token: string }>("/v1/session/complete", { challenge_id: init.challenge_id,
    client_signature: Buffer.from(ed25519.sign(message, privateKey)).toString("base64url") });
  return completed.session_token;
}

describe("standalone dashboard machine anchor wiring", () => {
  it.each([
    ["consistent", true, "walled"],
    ["broken", true, "not_yet_walled"],
    ["unprovisioned", true, "not_yet_walled"],
    ["unreadable", true, "not_yet_walled"],
    ["throws", true, "not_yet_walled"],
    ["slow", true, "not_yet_walled"],
    ["consistent", false, "not_yet_walled"],
  ] as const)("served surfaces: %s anchor, armed=%s", async (kind, armed, expected) => {
    const pinPath = join(fortress.home, "machine-pin");
    if (kind !== "unprovisioned") await writeFile(pinPath, kind === "unreadable" ? "truncated" : PIN);
    const pending = new Promise<void>(done => { release = done; });
    const invoke = vi.fn(async () => {
      if (kind === "throws") throw new Error("helper unreachable");
      if (kind === "slow") await pending;
      const key = kind === "broken" ? Buffer.alloc(ED25519_PUBLIC_KEY_BYTES, 2) : PIN;
      return { stdout: key.toString("base64url"), stderr: "", code: 0 };
    });
    const resolve = observers.createTrustAnchorObserver({ platform: "darwin", env: {}, signerClientCandidates: [],
      globalPinReader: () => readFile(pinPath), signerClientInvoke: invoke });
    const startupResolver = vi.fn(resolve);
    vi.spyOn(observers, "dashboardTrustAnchorObserver").mockReturnValue(startupResolver);
    if (kind === "slow") {
      vi.useFakeTimers();
      expect(resolve()).toBe("unknown");
      await vi.waitFor(() => expect(invoke).toHaveBeenCalledOnce());
      await vi.advanceTimersByTimeAsync(TRUST_ANCHOR_QUERY_TIMEOUT_MS);
      expect(resolve()).toBe("unknown");
      vi.useRealTimers();
    }
    dashboard = await startStandaloneDashboard({ storagePath: fortress.storagePath, passphrase: TEST_PASSPHRASE,
      host: "127.0.0.1", port: EPHEMERAL_PORT, distressPort: EPHEMERAL_PORT, authToken: TOKEN,
      discoveryOptions: { root: fortress.storagePath, home: fortress.home, env: {} } });
    const internals = dashboard as unknown as { httpServer: Server; resolveEnforcementAvailability: () => Promise<ResolvedEnforcementAvailability> };
    vi.spyOn(internals, "resolveEnforcementAvailability").mockResolvedValue({
      status: armed ? "live" : "non_green", reason: "fixture", observed_at: new Date().toISOString(),
      freshness_window_ms: observers.TRUST_ANCHOR_MAX_AGE_MS, active_connection_count: 1,
    });
    url = `http://127.0.0.1:${(internals.httpServer.address() as AddressInfo).port}`;

    expect(startupResolver).toHaveBeenCalled();
    if (kind === "consistent" || kind === "broken" || kind === "unprovisioned") {
      await vi.waitFor(() => expect(resolve()).toBe(kind));
    } else if (kind !== "unreadable") {
      await vi.waitFor(() => expect(invoke).toHaveBeenCalledOnce());
    }
    // Startup has already begun observation, so the first panel can use its completed result.
    const first = (await read<{ castle_wall: CastleWallPosture }>("/api/posture/home")).castle_wall;
    expect(first.castle_wall_provision).toBe(expected);
    const token = await session();
    const walls = [
      await read<CastleWallPosture>("/api/posture/castle-wall"),
      (await read<{ castle_wall: CastleWallPosture }>("/api/posture/home")).castle_wall,
      (await read<{ castle_wall: CastleWallPosture }>("/v1/status", { Authorization: `Bearer ${token}` })).castle_wall,
    ];
    for (const wall of walls) {
      expect(wall.castle_wall_provision).toBe(expected);
      expect(wall.arm_state === "armed").toBe(armed);
      if (expected === "walled") {
        expect(JSON.stringify(wall)).not.toContain(CASTLE_WALL_NOT_YET_WALLED_SENTENCE);
        expect(JSON.stringify(wall)).not.toContain("not_yet_walled");
      }
    }
    const snapshot = await read<{ castle_wall_provision: string }>("/api/snapshot");
    expect(snapshot.castle_wall_provision).toBe(expected);
    // Observation never rewrites the init note; every surface derives it from both live halves.
    expect(await readFile(castleWallProvisionRecordPath(fortress.storagePath), "utf8")).toBe("not_yet_walled");
    if (kind === "unprovisioned" || kind === "unreadable") expect(invoke).not.toHaveBeenCalled();
    else expect(invoke).toHaveBeenCalledOnce();
  });

  it("health detector passes the injected anchor but retains its unknown armed half", async () => {
    const resolver = vi.fn(() => "consistent" as const);
    const snapshot = await castleWallSnapshotForHealthReport({ config: { storage_path: fortress.storagePath },
      masterKey: PIN, overrides: { platform: "darwin" }, resolveTrustAnchor: resolver });
    expect(resolver).toHaveBeenCalledOnce();
    expect(snapshot?.vaultProvision).toBe("not_yet_walled");
  });
});
