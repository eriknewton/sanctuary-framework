/** Byte-stable canonical JSON shared by signing and release-manifest consumers. */

export class CanonicalJsonError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "MeshCanonicalJsonError";
  }
}

/**
 * Produce the canonical-JSON string for an arbitrary value.
 *
 * Accepts: null, boolean, finite number, string, array, plain object.
 * Rejects: undefined at the top level, NaN, Infinity, functions, symbols, BigInt,
 * class instances with non-JSON-representable methods.
 *
 * Objects: keys sorted, undefined values omitted (NOT serialized as null — they
 * are simply absent, matching JSON.stringify behavior but guaranteed stable).
 */
export function canonicalize(value: unknown): string {
  if (value === undefined) {
    throw new CanonicalJsonError(
      "canonicalize(): top-level undefined is not serializable"
    );
  }
  return encode(value, new Set<object>());
}

/** Encode a value to its canonical-JSON fragment. */
function encode(value: unknown, seen: Set<object>): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CanonicalJsonError(
        `canonicalize(): non-finite number (${String(value)}) is not serializable`
      );
    }
    // Fail-closed cross-language parity guard (mirrors the identical check
    // in server/src/bridge/bridge.ts stableStringify): a JS `number` is an
    // IEEE-754 float64 and cannot exactly represent integers beyond
    // Number.MAX_SAFE_INTEGER (2^53-1). Swift's JSONValue.integer(Int64)
    // case preserves full 64-bit precision, so an unsafe integer would
    // silently canonicalize to a DIFFERENT digit string on the Node side
    // than on the Swift side (e.g. Int64.max round-trips through
    // JSON.parse -> JSON.stringify as "9223372036854776000", not
    // "9223372036854775807") with no exception on either side -- exactly
    // the class of non-fail-closed cross-language divergence #915 was.
    // Reject rather than silently mangle; callers needing u64-scale values
    // must carry them as strings.
    if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
      throw new CanonicalJsonError(
        `canonicalize(): unsafe integer (${String(value)}) cannot be represented exactly as a JS number and would silently diverge from Swift's Int64 canonicalization. Use a string for integers outside JavaScript's safe range.`
      );
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "object") {
    // Track ancestors only: shared references are valid, cycles cannot be signed.
    if (seen.has(value)) throw new CanonicalJsonError("canonicalize(): circular reference");
    seen.add(value);
    try {
      return Array.isArray(value) ? encodeArray(value, seen) : encodeObject(value as Record<string, unknown>, seen);
    } finally { seen.delete(value); }
  }
  throw new CanonicalJsonError(
    `canonicalize(): unsupported type ${typeof value}`
  );
}

function encodeArray(arr: unknown[], seen: Set<object>): string {
  const parts: string[] = [];
  for (let i = 0; i < arr.length; i++) {
    const item = arr[i];
    if (item === undefined) {
      // RFC 8785 forbids undefined at any depth. Object encoding correctly
      // omits undefined values; array encoding must not silently coerce to
      // "null". A producer-side mistake would otherwise be signed and only
      // surface as a non-deterministic verification failure on the receiver.
      throw new CanonicalJsonError(
        `canonicalize(): undefined is not a valid JSON value at array index ${i}`
      );
    }
    parts.push(encode(item, seen));
  }
  return "[" + parts.join(",") + "]";
}

function encodeObject(obj: Record<string, unknown>, seen: Set<object>): string {
  // Undefined values are omitted; see rule above.
  const keys = Object.keys(obj)
    .filter((k) => obj[k] !== undefined)
    .sort();
  const parts: string[] = [];
  for (const k of keys) {
    parts.push(JSON.stringify(k) + ":" + encode(obj[k], seen));
  }
  return "{" + parts.join(",") + "}";
}

/** UTF-8 bytes of the canonical JSON, suitable for direct feeding to a signer or hasher. */
export function canonicalizeToBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalize(value));
}

/** Compatibility names for existing canonical JSON consumers. */
export { CanonicalJsonError as MeshCanonicalJsonError, canonicalize as canonicalJson };
