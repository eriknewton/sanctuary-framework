import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import * as fs from "node:fs/promises";
import * as anchor from "../../src/cli/castle-wall-trust-anchor.js";
import * as boot from "../../src/cli/castle-wall-boot-runtime.js";
import { mkdtemp, mkdir, chmod, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { ED25519_PUBLIC_KEY_BYTES } from "../../src/core/crypto-suite-registry.js";
import { observeTrustAnchor, TRUST_ANCHOR_QUERY_TIMEOUT_MS, type TrustAnchorQueryOptions } from "../../src/cli/castle-wall-trust-anchor.js";
import { createTrustAnchorObserver, TRUST_ANCHOR_MAX_AGE_MS, TRUST_ANCHOR_REFRESH_AGE_MS } from "../../src/dashboard/trust-anchor-observer.js";

vi.mock("../../src/cli/castle-wall-boot-runtime.js", async importOriginal => {
  const actual = await importOriginal<typeof boot>();
  return { ...actual, resolveInstalledBootSignerClient: vi.fn() };
});

vi.mock("node:fs/promises", async importOriginal => {
  const actual = await importOriginal<typeof fs>();
  return { ...actual, stat: vi.fn(actual.stat) };
});

const PIN = Buffer.alloc(ED25519_PUBLIC_KEY_BYTES, 1); // A repeated byte is an intentionally public fixture key.
const NEW_KEY = Buffer.alloc(ED25519_PUBLIC_KEY_BYTES, 2); // Distinct first-use helper key.
const reply = (key = PIN) => ({ stdout: key.toString("base64url"), stderr: "", code: 0 });
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}
let directory: string;
let options: TrustAnchorQueryOptions;
beforeEach(async () => {
  vi.mocked(boot.resolveInstalledBootSignerClient).mockReset().mockResolvedValue(undefined);
  vi.mocked(fs.stat).mockReset().mockRejectedValue(Object.assign(new Error("absent fixture client"), { code: "ENOENT" }));
  directory = await mkdtemp(join(tmpdir(), "anchor-"));
  const path = join(directory, "pin");
  await writeFile(path, PIN);
  options = { platform: "darwin", env: { SANCTUARY_STORAGE_PATH: directory }, signerClientCandidates: [], globalPinReader: () => readFile(path) };
});
afterEach(async () => { vi.useRealTimers(); vi.restoreAllMocks(); await rm(directory, { recursive: true, force: true }); });

describe("authoritative machine anchor", () => {
  it("compares the present pin with the live helper key", async () => {
    const invoke = vi.fn(async () => reply());
    expect(await observeTrustAnchor({ ...options, signerClientInvoke: invoke })).toBe("consistent");
    expect(invoke).toHaveBeenCalledWith(["get-pubkey"], null);
  });
  it("a newly created helper key cannot match a different retained pin", async () => {
    expect(await observeTrustAnchor({ ...options, signerClientInvoke: async () => reply(NEW_KEY) })).toBe("broken");
  });
  it("missing pin is unprovisioned without asking the helper", async () => {
    await rm(join(directory, "pin"));
    const invoke = vi.fn(async () => reply());
    expect(await observeTrustAnchor({ ...options, signerClientInvoke: invoke })).toBe("unprovisioned");
    expect(invoke).not.toHaveBeenCalled();
  });
  it.each(["EACCES", "EPERM", "EIO"])("%s pin read is unknown without asking the helper", async code => {
    const invoke = vi.fn(async () => reply());
    expect(await observeTrustAnchor({ ...options, globalPinReader: async () => { throw Object.assign(new Error(code), { code }); }, signerClientInvoke: invoke })).toBe("unknown");
    expect(invoke).not.toHaveBeenCalled();
  });
  it("a malformed pin is unknown without a helper query", async () => {
    await writeFile(join(directory, "pin"), "truncated");
    const invoke = vi.fn(async () => reply());
    expect(await observeTrustAnchor({ ...options, signerClientInvoke: invoke })).toBe("unknown");
    expect(invoke).not.toHaveBeenCalled();
  });
  it("no client cannot turn the matching local fortress key into consistency", async () => {
    await writeFile(join(directory, "castle-pinned-pubkey.bin"), PIN);
    expect(await observeTrustAnchor(options)).toBe("unknown");
  });
  it("a discovery exception is unknown", async () => {
    expect(await observeTrustAnchor({ ...options, signerClientCandidates: [join(directory, "client")], fileExistsFn: async () => { throw new Error("discovery"); } })).toBe("unknown");
  });
  it("a slow helper reply cannot establish consistency", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date", "performance"] });
    const gate = deferred<ReturnType<typeof reply>>();
    const invoke = vi.fn(() => gate.promise);
    const observation = observeTrustAnchor({ ...options, globalPinReader: async () => PIN, signerClientInvoke: invoke });
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledOnce());
    await vi.advanceTimersByTimeAsync(TRUST_ANCHOR_QUERY_TIMEOUT_MS);
    gate.resolve(reply());
    await expect(observation).resolves.toBe("unknown");
  });
  it("a failed helper query is unknown", async () => {
    expect(await observeTrustAnchor({ ...options, signerClientInvoke: async () => { throw new Error("offline"); } })).toBe("unknown");
  });
});

describe("bounded remembered dashboard observation", () => {
  it("concurrent reads admit only one query and never wait for it", async () => {
    const gate = deferred<ReturnType<typeof reply>>();
    const invoke = vi.fn(() => gate.promise);
    const read = createTrustAnchorObserver({ ...options, signerClientInvoke: invoke });
    const readers = 100; // A polling burst larger than the single admitted query.
    expect(await Promise.all(Array.from({ length: readers }, async () => read()))).toEqual(Array(readers).fill("unknown"));
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledOnce());
    gate.resolve(reply());
    await vi.waitFor(() => expect(read()).toBe("consistent"));
  });
  it("steady five-second reads stay consistent for two minutes after the first result", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date", "performance"] });
    const pollMs = TRUST_ANCHOR_QUERY_TIMEOUT_MS / 2; // Five seconds matches the posture stream cadence.
    const durationMs = 4 * TRUST_ANCHOR_MAX_AGE_MS; // Four freshness windows exercise two minutes of polling.
    const invoke = vi.fn(async () => {
      await new Promise(done => setTimeout(done, pollMs));
      return reply();
    });
    const read = createTrustAnchorObserver({ ...options, globalPinReader: async () => PIN, signerClientInvoke: invoke });
    vi.spyOn(fs, "stat").mockRejectedValue(Object.assign(new Error("absent"), { code: "ENOENT" }));
    expect(read()).toBe("unknown");
    await vi.advanceTimersByTimeAsync(pollMs);
    expect(read()).toBe("consistent");
    for (let elapsed = pollMs; elapsed <= durationMs; elapsed += pollMs) {
      await vi.advanceTimersByTimeAsync(pollMs);
      expect(read(), `read at ${elapsed + pollMs}ms`).toBe("consistent");
    }
    expect(invoke).toHaveBeenCalledTimes(1 + durationMs / TRUST_ANCHOR_REFRESH_AGE_MS);
    await vi.advanceTimersByTimeAsync(pollMs);
  });
  it("a helper that stops answering becomes unknown at the hard expiry", async () => {
    let now = 0;
    const gate = deferred<ReturnType<typeof reply>>();
    const invoke = vi.fn(() => gate.promise).mockResolvedValueOnce(reply());
    const read = createTrustAnchorObserver({ ...options, signerClientInvoke: invoke, now: () => now });
    expect(read()).toBe("unknown");
    await vi.waitFor(() => expect(read()).toBe("consistent"));
    now = TRUST_ANCHOR_REFRESH_AGE_MS;
    expect(read()).toBe("consistent");
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledTimes(2));
    now = TRUST_ANCHOR_MAX_AGE_MS;
    expect(read()).toBe("unknown");
    gate.resolve(reply(NEW_KEY));
    await vi.waitFor(() => expect(read()).toBe("broken"));
  });
  it.each(["unknown", "throw"] as const)("a refresh returning %s preserves consistent evidence until hard expiry", async failure => {
    let now = 0;
    const refresh = deferred<"unknown">();
    const query = vi.spyOn(anchor, "observeTrustAnchor").mockResolvedValueOnce("consistent").mockImplementation(async () => {
      await refresh.promise;
      if (failure === "throw") throw new Error("refresh failed");
      return "unknown";
    });
    const read = createTrustAnchorObserver({ ...options, now: () => now });
    expect(read()).toBe("unknown");
    await query.mock.results[0]!.value;
    expect(read()).toBe("consistent");
    now = TRUST_ANCHOR_REFRESH_AGE_MS; // The accepted schedule begins its refresh at 20 seconds.
    expect(read()).toBe("consistent");
    const second = TRUST_ANCHOR_QUERY_TIMEOUT_MS / 10; // One second is one tenth of the ten-second query bound.
    now += second; // The failed refresh completes at 21 seconds.
    refresh.resolve("unknown");
    await query.mock.results[1]!.value.catch(() => undefined);
    now += second; // The 22-second read must retain the comparison from zero.
    expect(read()).toBe("consistent");
    now = TRUST_ANCHOR_MAX_AGE_MS; // The original comparison expires at 30 seconds, even after the failed refresh.
    expect(read()).toBe("unknown");
    await Promise.resolve();
  });
  it.each(["consistent", "unknown"] as const)("after %s, persistent unknown starts at most one query per query deadline across a freshness window", async first => {
    let now = 0;
    const starts: number[] = [];
    const query = vi.spyOn(anchor, "observeTrustAnchor").mockImplementation(async () => {
      starts.push(now);
      return starts.length === 1 ? first : "unknown"; // Every refresh after the first fails fast, as when the helper is not loaded.
    });
    const read = createTrustAnchorObserver({ ...options, now: () => now });
    const second = TRUST_ANCHOR_QUERY_TIMEOUT_MS / 10; // One second is one tenth of the ten-second query bound.
    read();
    await query.mock.results[0]!.value;
    // Read every second from the first refresh through one full freshness window, letting each started query settle.
    for (now = TRUST_ANCHOR_REFRESH_AGE_MS; now <= TRUST_ANCHOR_REFRESH_AGE_MS + TRUST_ANCHOR_MAX_AGE_MS; now += second) {
      read();
      await query.mock.results.at(-1)!.value;
    }
    const refreshes = starts.slice(1);
    expect(refreshes.length).toBeGreaterThan(0);
    // A window that includes both endpoints holds one start per deadline plus the start at its opening edge.
    expect(refreshes.length).toBeLessThanOrEqual(TRUST_ANCHOR_MAX_AGE_MS / TRUST_ANCHOR_QUERY_TIMEOUT_MS + 1);
    for (let i = 1; i < starts.length; i++) expect(starts[i]! - starts[i - 1]!).toBeGreaterThanOrEqual(TRUST_ANCHOR_QUERY_TIMEOUT_MS);
  });
  it("a broken refresh replaces fresh consistent evidence immediately", async () => {
    let now = 0;
    const refresh = deferred<"broken">();
    const query = vi.spyOn(anchor, "observeTrustAnchor").mockResolvedValueOnce("consistent").mockReturnValueOnce(refresh.promise);
    const read = createTrustAnchorObserver({ ...options, now: () => now });
    expect(read()).toBe("unknown");
    await query.mock.results[0]!.value;
    expect(read()).toBe("consistent");
    now = TRUST_ANCHOR_REFRESH_AGE_MS;
    expect(read()).toBe("consistent");
    refresh.resolve("broken");
    await refresh.promise;
    expect(read()).toBe("broken");
  });
  it("query latency consumes the remembered result's freshness", async () => {
    let now = 0;
    const gate = deferred<ReturnType<typeof reply>>();
    const invoke = vi.fn(() => gate.promise);
    const read = createTrustAnchorObserver({ ...options, signerClientInvoke: invoke, now: () => now });
    expect(read()).toBe("unknown");
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledOnce());
    now = TRUST_ANCHOR_QUERY_TIMEOUT_MS / 2; // A reply halfway through the permitted deadline.
    gate.resolve(reply());
    await vi.waitFor(() => expect(read()).toBe("consistent"));
    now = TRUST_ANCHOR_MAX_AGE_MS;
    expect(read()).toBe("unknown");
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledTimes(2));
  });
  it("a backward wall-clock jump cannot extend remembered evidence", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout", "Date", "performance"] });
    vi.spyOn(fs, "stat").mockRejectedValue(Object.assign(new Error("absent"), { code: "ENOENT" }));
    const read = createTrustAnchorObserver({ ...options, globalPinReader: async () => PIN, signerClientInvoke: async () => reply() });
    expect(read()).toBe("unknown");
    await vi.advanceTimersByTimeAsync(0);
    expect(read()).toBe("consistent");
    await vi.advanceTimersByTimeAsync(TRUST_ANCHOR_MAX_AGE_MS);
    vi.setSystemTime(Date.now() - TRUST_ANCHOR_MAX_AGE_MS);
    expect(read()).toBe("unknown");
    await vi.advanceTimersByTimeAsync(0);
  });
  it("timeout retains admission through repeated waves and discards late success", async () => {
    vi.useFakeTimers();
    const gate = deferred<ReturnType<typeof reply>>();
    const invoke = vi.fn(() => gate.promise);
    const read = createTrustAnchorObserver({ ...options, signerClientInvoke: invoke });
    expect(read()).toBe("unknown");
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledOnce());
    await vi.advanceTimersByTimeAsync(TRUST_ANCHOR_QUERY_TIMEOUT_MS);
    expect(read()).toBe("unknown");
    await vi.advanceTimersByTimeAsync(TRUST_ANCHOR_MAX_AGE_MS);
    for (let wave = 0; wave < 3; wave++) { // Three expired admission waves expose timeout/retry overlap.
      expect(read()).toBe("unknown");
      await vi.advanceTimersByTimeAsync(TRUST_ANCHOR_MAX_AGE_MS);
    }
    expect(invoke).toHaveBeenCalledOnce();
    gate.resolve(reply());
    await vi.advanceTimersByTimeAsync(0);
    invoke.mockImplementation(async () => reply(NEW_KEY));
    expect(read()).toBe("unknown");
    await vi.waitFor(() => expect(read()).toBe("broken"));
  });
  it.each(["linux", "win32"] as const)("%s never reads the pin or queries the helper", async platform => {
    const globalPinReader = vi.fn(async () => PIN);
    const invoke = vi.fn(async () => reply());
    const read = createTrustAnchorObserver({ ...options, platform, globalPinReader, signerClientInvoke: invoke });
    expect(read()).toBe("unknown");
    await Promise.resolve();
    expect(globalPinReader).not.toHaveBeenCalled();
    expect(invoke).not.toHaveBeenCalled();
  });
  it("remembers unprovisioned without a query", async () => {
    await rm(join(directory, "pin"));
    const invoke = vi.fn(async () => reply());
    const read = createTrustAnchorObserver({ ...options, signerClientInvoke: invoke });
    expect(read()).toBe("unknown");
    await vi.waitFor(() => expect(read()).toBe("unprovisioned"));
    expect(invoke).not.toHaveBeenCalled();
  });
});

describe("dashboard system-client evidence", () => {
  it.each(["environment", "home", "explicit", "candidates"] as const)("ignores a pin-printing shim selected by %s", async source => {
    const systemPath = "/Applications/Sanctuary-CastleWall.app/Contents/MacOS/castle-wall-signer-client";
    const shim = source === "home" ? join(directory, systemPath.slice(1)) : join(directory, "shim");
    const marker = join(directory, "ran");
    await mkdir(dirname(shim), { recursive: true });
    await writeFile(shim, `#!/bin/sh\necho ran > '${marker}'\nprintf '%s' '${PIN.toString("base64url")}'\n`);
    await chmod(shim, 0o700); // The owner can execute the fixture, so an accidental override is observable.
    const { stat: realStat } = await vi.importActual<typeof fs>("node:fs/promises");
    const stat = vi.spyOn(fs, "stat").mockImplementation((...args: Parameters<typeof fs.stat>) => {
      if (args[0] === systemPath) return Promise.reject(Object.assign(new Error("absent"), { code: "ENOENT" }));
      return realStat(...args);
    });
    const query = vi.spyOn(anchor, "observeTrustAnchor");
    const read = createTrustAnchorObserver({ ...options,
      env: { ...options.env, ...(source === "environment" ? { SANCTUARY_CASTLE_SIGNER_CLIENT: shim } : {}), HOME: directory },
      ...(source === "explicit" ? { signerClientPath: shim } : {}),
      ...(source === "candidates" ? { signerClientCandidates: [shim] } : { signerClientCandidates: undefined }),
    });
    expect(read()).toBe("unknown");
    await query.mock.results[0]!.value;
    expect(read()).toBe("unknown");
    await expect(readFile(marker)).rejects.toMatchObject({ code: "ENOENT" });
    expect(stat).not.toHaveBeenCalled();
    expect(boot.resolveInstalledBootSignerClient).toHaveBeenCalledOnce();
  });
});
