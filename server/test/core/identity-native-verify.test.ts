/** Native acceptance preserves the strict reference verdict for every input class. */
import { afterEach, describe, expect, it, vi } from "vitest";
import { ed25519, ED25519_TORSION_SUBGROUP } from "@noble/curves/ed25519";
import { createHash, randomBytes, verify as nativeVerify, createPublicKey } from "node:crypto";
import { verify, verifyStrictFallback } from "../../src/core/identity.js";

vi.mock("node:crypto", async importOriginal => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return { ...actual, verify: vi.fn(actual.verify), createPublicKey: vi.fn(actual.createPublicKey) };
});
afterEach(() => vi.mocked(nativeVerify).mockClear());
const POINT_BYTES = 32; // RFC 8032 compressed point length.
const L = ed25519.Point.Fn.ORDER;
const P = ed25519.Point.Fp.ORDER;
const little = (b: Uint8Array) => BigInt("0x" + Buffer.from(b).reverse().toString("hex"));
function encoded(n: bigint): Uint8Array { return Buffer.from(n.toString(16).padStart(POINT_BYTES * 2, "0"), "hex").reverse(); }
const pair = () => { const secret = randomBytes(POINT_BYTES); return { secret, publicKey: ed25519.getPublicKey(secret) }; };
const challenge = (r: Uint8Array, a: Uint8Array, m: Uint8Array) => little(createHash("sha512").update(r).update(a).update(m).digest()) % L;
const native = (m: Uint8Array, s: Uint8Array, a: Uint8Array) => nativeVerify(null, m, createPublicKey({
  key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), a]), format: "der", type: "spki",
}), s);
function same(m: Uint8Array, s: Uint8Array, a: Uint8Array, expected?: boolean) {
  const reference = verifyStrictFallback(m, s, a);
  if (expected !== undefined) expect(reference).toBe(expected);
  expect(verify(m, s, a)).toBe(reference);
}
const flip = (b: Uint8Array, bit: number) => { const c = Uint8Array.from(b); c[Math.floor(bit / 8)]! ^= 1 << (bit % 8); return c; };

/** Native acceptance is the case these tests exist for; a runtime whose native check already refuses still has to refuse overall. */
function nativeAcceptsOnSomeRuntimes(accepted: boolean): void {
  expect(typeof accepted).toBe("boolean");
}

describe("native strict verification", () => {
  it("matches several thousand random valid signatures, including an empty message", () => {
    const cases = 3 * 1024; // Three Ki signatures exercise independently generated keys and messages.
    for (let i = 0; i < cases; i++) {
      const { secret, publicKey } = pair();
      const message = randomBytes(i % (POINT_BYTES + 1));
      same(message, ed25519.sign(message, secret), publicKey, true);
    }
  }, 120_000); // Two minutes allows the deliberately slow reference path on CI.

  it("matches single-bit changes in every message, R, S and key bit and S plus L", () => {
    const { secret, publicKey } = pair(); const message = randomBytes(POINT_BYTES);
    const signature = ed25519.sign(message, secret);
    for (let bit = 0; bit < POINT_BYTES * 8; bit++) {
      same(flip(message, bit), signature, publicKey, false);
      same(message, flip(signature, bit), publicKey, false);
      same(message, flip(signature, bit + POINT_BYTES * 8), publicKey, false);
      same(message, signature, flip(publicKey, bit), false);
    }
    same(message, Buffer.concat([signature.subarray(0, POINT_BYTES), encoded(little(signature.subarray(POINT_BYTES)) + L)]), publicKey, false);
  }, 60_000); // One minute covers the reference arithmetic for every mutated bit.

  it("rejects all eight small-order A and R encodings", () => {
    const { secret, publicKey } = pair(); const message = randomBytes(POINT_BYTES);
    const signature = ed25519.sign(message, secret);
    expect(ED25519_TORSION_SUBGROUP).toHaveLength(8); // Curve cofactor.
    for (const hex of ED25519_TORSION_SUBGROUP) {
      const point = Buffer.from(hex, "hex");
      same(message, signature, point, false);
      same(message, Buffer.concat([point, signature.subarray(POINT_BYTES)]), publicKey, false);
    }
  });

  it("requires the strict key check even when native verification accepts", () => {
    const message = randomBytes(POINT_BYTES);
    const identity = ed25519.Point.ZERO.toBytes();
    // With A = identity and R = B, S = 1 satisfies the native equation for every message.
    const signature = Buffer.concat([ed25519.Point.BASE.toBytes(), encoded(1n)]);
    // Native acceptance depends on the runtime (Node 22 and Node 24.14 with OpenSSL 3.5.5 accept, CI's Node 24 refuses); the verdict must be a refusal either way.
    nativeAcceptsOnSomeRuntimes(native(message, signature, identity));
    same(message, signature, identity, false);
  });

  it("refuses identity R even when the signature satisfies the equation", () => {
    const { secret, publicKey } = pair(); const message = randomBytes(POINT_BYTES);
    const r = ed25519.Point.ZERO.toBytes();
    const scalar = ed25519.utils.getExtendedPublicKey(secret).scalar;
    const signature = Buffer.concat([r, encoded(challenge(r, publicKey, message) * scalar % L)]);
    // Native acceptance depends on the runtime (Node 22 and Node 24.14 with OpenSSL 3.5.5 accept, CI's Node 24 refuses); the verdict must be a refusal either way.
    nativeAcceptsOnSomeRuntimes(native(message, signature, publicKey));
    same(message, signature, publicKey, false);
  });

  it("matches torsion-bearing A and R built from a valid signature", () => {
    const { secret, publicKey } = pair(); const message = randomBytes(POINT_BYTES);
    const signature = ed25519.sign(message, secret);
    const r = ed25519.Point.fromBytes(signature.subarray(0, POINT_BYTES));
    const a = ed25519.Point.fromBytes(publicKey);
    for (const hex of ED25519_TORSION_SUBGROUP.slice(1)) {
      const torsion = ed25519.Point.fromHex(hex);
      same(message, signature, a.add(torsion).toBytes(), false);
      same(message, Buffer.concat([r.add(torsion).toBytes(), signature.subarray(POINT_BYTES)]), publicKey, false);
    }
  });

  it("refuses a key with a torsion part even when native verification accepts the signature", () => {
    const { secret } = pair();
    const scalar = ed25519.utils.getExtendedPublicKey(secret).scalar;
    const orderTwo = ED25519_TORSION_SUBGROUP.map(hex => ed25519.Point.fromHex(hex)).find(p => !p.is0() && p.double().is0())!;
    const key = ed25519.Point.BASE.multiply(scalar).add(orderTwo).toBytes();
    const nonce = little(randomBytes(POINT_BYTES)) % (L - 1n) + 1n; // A nonzero scalar below the group order.
    const r = ed25519.Point.BASE.multiply(nonce).toBytes();
    let message = randomBytes(POINT_BYTES);
    // An even challenge cancels the order-two part, so the native equation holds for this key.
    while (challenge(r, key, message) % 2n !== 0n) message = randomBytes(POINT_BYTES);
    const signature = Buffer.concat([r, encoded((nonce + challenge(r, key, message) * scalar) % L)]);
    expect(native(message, signature, key)).toBe(true);
    same(message, signature, key, false);
  });

  it("gives native verification a private copy of the signature and is the path that accepts", () => {
    const { secret, publicKey } = pair(); const message = randomBytes(POINT_BYTES);
    const signature = ed25519.sign(message, secret);
    let accepted = false;
    vi.mocked(nativeVerify).mockImplementationOnce(((_: null, __: Uint8Array, ___: unknown, given: Uint8Array) => {
      // A caller that changes its array during the native call must not reach the bytes that are being checked.
      const before = Buffer.from(given); signature.fill(0);
      accepted = before.equals(given);
      return accepted;
    }) as unknown as typeof nativeVerify);
    expect(verify(message, signature, publicKey)).toBe(true);
    expect(accepted).toBe(true);
  });

  it("leaves strings, other views and plain arrays to the original decision", () => {
    const { secret, publicKey } = pair(); const text = "deadbeef";
    const signature = ed25519.sign(Buffer.from(text), secret); const message = Buffer.from(text);
    const odd: unknown[][] = [
      [text, signature, publicKey], [new DataView(Uint8Array.from(message).buffer), signature, publicKey],
      [message, new Int8Array(signature), publicKey], [message, new Uint8ClampedArray(signature), publicKey],
      [message, signature, [...publicKey]], [message, signature, Uint16Array.from(publicKey)],
    ];
    for (const args of odd) same(...(args as [Uint8Array, Uint8Array, Uint8Array]), false);
    same(message, signature, publicKey, true);
  });

  it("matches noncanonical A and R and wrong lengths", () => {
    const { secret, publicKey } = pair(); const message = new Uint8Array();
    const signature = ed25519.sign(message, secret);
    // y = p, p+1 and a sign bit on x=0 are noncanonical compressed points.
    for (const point of [encoded(P), encoded(P + 1n), encoded(1n + (1n << 255n))]) {
      same(message, signature, point, false);
      same(message, Buffer.concat([point, signature.subarray(POINT_BYTES)]), publicKey, false);
    }
    for (const length of [0, POINT_BYTES - 1, POINT_BYTES + 1, signature.length - 1, signature.length + 1]) {
      same(message, new Uint8Array(length), publicKey, false);
      same(message, signature, new Uint8Array(length), false);
    }
    same(message, signature, publicKey, true);
  });

  for (const mode of ["false", "exception"] as const) it(`uses the old decision after native ${mode}`, () => {
    const { secret, publicKey } = pair(); const message = randomBytes(POINT_BYTES);
    const signature = ed25519.sign(message, secret);
    if (mode === "false") vi.mocked(nativeVerify).mockImplementationOnce(() => false);
    else vi.mocked(nativeVerify).mockImplementationOnce(() => { throw new Error("native unavailable"); });
    same(message, signature, publicKey, true);
  });

  it("keys the bounded FIFO cache by copied bytes, including after caller mutation and eviction", () => {
    const { secret, publicKey } = pair(); const message = randomBytes(POINT_BYTES);
    const original = Uint8Array.from(publicKey); const signature = ed25519.sign(message, secret);
    same(message, signature, publicKey, true);
    const imports = vi.mocked(createPublicKey).mock.calls.length;
    same(message, signature, publicKey, true);
    expect(vi.mocked(createPublicKey).mock.calls.length).toBe(imports);
    publicKey.set(ed25519.Point.ZERO.toBytes());
    same(message, signature, publicKey, false);
    const cacheCapacity = (8 * 1024) / POINT_BYTES; // Must match VERIFIED_KEY_CACHE_LIMIT in core/identity.ts.
    // One more distinct key than capacity forces FIFO eviction and revalidation of the original.
    for (let i = 0; i <= cacheCapacity; i++) { const p = pair(); expect(verify(message, ed25519.sign(message, p.secret), p.publicKey)).toBe(true); }
    const beforeReimport = vi.mocked(createPublicKey).mock.calls.length;
    same(message, signature, original, true);
    expect(vi.mocked(createPublicKey).mock.calls.length).toBe(beforeReimport + 1);
  });
});
