import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ED25519_PUBLIC_KEY_BYTES } from "../../src/core/crypto-suite-registry.js";
import { observeTrustAnchor, TRUST_ANCHOR_QUERY_TIMEOUT_MS, type TrustAnchorQueryOptions } from "../../src/cli/castle-wall-trust-anchor.js";
import { createTrustAnchorObserver, TRUST_ANCHOR_MAX_AGE_MS } from "../../src/dashboard/trust-anchor-observer.js";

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
  directory = await mkdtemp(join(tmpdir(), "anchor-"));
  const path = join(directory, "pin");
  await writeFile(path, PIN);
  options = { platform: "darwin", env: { SANCTUARY_STORAGE_PATH: directory }, signerClientCandidates: [], globalPinReader: () => readFile(path) };
});
afterEach(async () => { vi.useRealTimers(); await rm(directory, { recursive: true, force: true }); });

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
  it("expires a remembered result and returns unknown until its replacement arrives", async () => {
    let now = 0;
    const gate = deferred<ReturnType<typeof reply>>();
    const invoke = vi.fn(async () => reply()).mockImplementationOnce(async () => reply()).mockImplementationOnce(() => gate.promise);
    const read = createTrustAnchorObserver({ ...options, signerClientInvoke: invoke, now: () => now });
    expect(read()).toBe("unknown");
    await vi.waitFor(() => expect(read()).toBe("consistent"));
    now = TRUST_ANCHOR_MAX_AGE_MS;
    expect(read()).toBe("unknown");
    await vi.waitFor(() => expect(invoke).toHaveBeenCalledTimes(2));
    expect(read()).toBe("unknown");
    gate.resolve(reply(NEW_KEY));
    await vi.waitFor(() => expect(read()).toBe("broken"));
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
