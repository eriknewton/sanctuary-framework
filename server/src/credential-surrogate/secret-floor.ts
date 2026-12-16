/**
 * Outbound SDK telemetry-header hygiene and deterministic fail-closed Secret Floor.
 *
 * Implements the joint Sanctuary + Yes Machines outbound query-privacy contract
 * (`SECRETS_FLOOR_VERSION = "2026-12-15.ym-olympus-v2.1"`):
 *   1. Strips SDK host-fingerprinting headers (`x-stainless-*`, `x-client-*`,
 *      `x-telemetry-*`, `x-goog-api-client`, `anthropic-client-*`, `openai-client-*`)
 *      and normalizes SDK `User-Agent` strings to `sanctuary-egress/1.9`, while
 *      preserving protocol and prompt-cache headers (`anthropic-version`,
 *      `anthropic-beta`, `openai-beta`, `openai-organization`, `openai-project`).
 *   2. Scans unswapped outbound request targets, headers, and bodies for raw
 *      private keys, structured cloud/frontier/VCS API tokens, signed JWTs,
 *      credential URLs, 12-to-24-word recovery phrases, and optional owner
 *      gazetteer identifiers, failing closed (`403`, never inline prompt rewriting)
 *      while allowing blind `sanctuary_surrogate_<hex>` and `ym_surrogate_<hex>` tokens.
 */

import type { IncomingHttpHeaders } from "node:http";

export const SECRETS_FLOOR_VERSION = "2026-12-15.ym-olympus-v2.1";
export const SURROGATE_NORMALIZED_USER_AGENT = "sanctuary-egress/1.9";

const TELEMETRY_EXACT_HEADERS = new Set([
  "x-sdk-version",
  "x-goog-api-client",
]);

const TELEMETRY_PREFIXES = [
  "x-stainless-",
  "x-client-",
  "x-telemetry-",
  "anthropic-client-",
  "openai-client-",
];

const SDK_USER_AGENT_RE =
  /^(?:Anthropic|OpenAI|AsyncAnthropic|AsyncOpenAI)\/(?:JS|Python|Node|Go|Ruby|Java)\b|^(?:claude-cli|claude-code|codex-cli|openai-node|openai-python|anthropic-sdk-[a-z0-9-]+|stainless-sdk)\b/i;

/** True when a lowercase HTTP header name carries SDK host/runtime telemetry. */
export function isSurrogateTelemetryHeader(lowerName: string): boolean {
  if (TELEMETRY_EXACT_HEADERS.has(lowerName)) return true;
  return TELEMETRY_PREFIXES.some((prefix) => lowerName.startsWith(prefix));
}

/** Normalizes fingerprinting SDK User-Agent strings; leaves generic/custom values intact. */
export function normalizeSurrogateUserAgent(value: string): string {
  return SDK_USER_AGENT_RE.test(value.trim()) ? SURROGATE_NORMALIZED_USER_AGENT : value;
}

/** True only when Content-Encoding is absent, empty, or strictly `identity`. */
export function isSurrogateIdentityContentEncoding(
  encoding: string | string[] | undefined,
): boolean {
  if (encoding === undefined) return true;
  if (typeof encoding !== "string") return false;
  const trimmed = encoding.trim();
  if (trimmed === "") return true;
  return trimmed
    .split(",")
    .every((coding) => coding.trim().toLowerCase() === "identity");
}

function percentDecodeOnce(raw: string): string {
  const normalized = raw.includes("+") ? raw.replace(/\+/g, " ") : raw;
  if (!normalized.includes("%")) return normalized;
  const bytes: number[] = [];
  for (let i = 0; i < normalized.length; i++) {
    if (
      normalized[i] === "%" &&
      i + 2 < normalized.length &&
      /^[0-9a-fA-F]{2}$/.test(normalized.slice(i + 1, i + 3))
    ) {
      bytes.push(Number.parseInt(normalized.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const utf8 = Buffer.from(normalized[i]!, "utf8");
      for (const b of utf8) bytes.push(b);
    }
  }
  return Buffer.from(bytes).toString("utf8");
}

/** Decodes bounded HTML entities and JSON ASCII escapes so encoded secrets cannot evade detection. */
export function canonicalizeOutboundSecretText(input: string): string {
  let out = input;
  if (out.includes("\\")) {
    out = out
      .replace(/\\n/g, "\n")
      .replace(/\\r/g, "\r")
      .replace(/\\t/g, "\t")
      .replace(/\\"/g, '"')
      .replace(/\\\//g, "/")
      .replace(/\\u([0-9a-fA-F]{4})/g, (full, hex: string) => {
        const cp = Number.parseInt(hex, 16);
        return cp >= 0x20 && !(cp >= 0xd800 && cp <= 0xdfff) ? String.fromCharCode(cp) : full;
      })
      .replace(/\\\\/g, "\\");
  }
  if (!out.includes("&")) return out;
  return out.replace(/&(?:#x([0-9a-fA-F]{1,6})|#([0-9]{1,7})|([A-Za-z]{2,8}));/g, (full, hex?: string, dec?: string, named?: string) => {
    if (hex !== undefined) {
      const cp = Number.parseInt(hex, 16);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    }
    if (dec !== undefined) {
      const cp = Number.parseInt(dec, 10);
      return cp > 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : full;
    }
    switch (named) {
      case "amp": return "&";
      case "lt": return "<";
      case "gt": return ">";
      case "quot": return '"';
      case "apos": return "'";
      case "Tab":
      case "tab": return "\t";
      case "NewLine": return "\n";
      case "colon": return ":";
      case "equals": return "=";
      default: return full;
    }
  });
}

const KNOWN_DOC_EXAMPLES = new Set([
  "AKIAIOSFODNN7EXAMPLE",
  "ASIAIOSFODNN7EXAMPLE",
]);

const PLACEHOLDER_EXACT = new Set([
  "changeme",
  "change_me",
  "change-me",
  "placeholder",
  "redacted",
  "example",
  "your_password_here",
  "your-password-here",
  "your_api_key_here",
  "your-api-key-here",
  "your_token_here",
  "your-token-here",
  "replace_me",
  "replace-me",
  "dummy_secret",
  "test_secret",
]);

const PLACEHOLDER_WORDS = new Set([
  "your", "api", "key", "secret", "token", "password", "passwd",
  "here", "example", "placeholder", "redacted", "dummy", "test",
]);

const ENV_VAR_PLACEHOLDER_RE = /^\$(?:\{[A-Z_][A-Z0-9_]{1,63}\}|[A-Z_][A-Z0-9_]{1,63})$/;

function isPlaceholderOrNonSecret(raw: string): boolean {
  const trimmed = raw.replace(/^["'`,;]+|["'`,;]+$/g, "");
  if (!trimmed) return true;
  if (KNOWN_DOC_EXAMPLES.has(trimmed)) return true;
  if (
    (trimmed.startsWith("<") && trimmed.endsWith(">")) ||
    ENV_VAR_PLACEHOLDER_RE.test(trimmed) ||
    trimmed.startsWith("process.env.") ||
    trimmed.startsWith("os.environ") ||
    trimmed.startsWith("std::env::")
  ) {
    return true;
  }
  const first = trimmed[0]!;
  let allSame = true;
  for (let i = 1; i < trimmed.length; i++) {
    if (trimmed[i] !== first) {
      allSame = false;
      break;
    }
  }
  if (allSame) return true;
  const lower = trimmed.toLowerCase();
  if (PLACEHOLDER_EXACT.has(lower)) return true;
  const parts = lower.split(/[_\-.*x]+/).filter(Boolean);
  return parts.length > 0 && parts.every((tok) => PLACEHOLDER_WORDS.has(tok));
}

const BLIND_SURROGATE_RE = /\b(?:sanctuary_surrogate_|ym_surrogate_)[0-9a-f]{32}\b/g;

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]{16,16384}?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----/;

const AGE_SECRET_KEY_RE = /\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b/i;

const API_KEY_TOKEN_RE =
  /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-proj-[A-Za-z0-9_-]{20,}|(?:sk|rk)_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{24,}|github_pat_[A-Za-z0-9_]{24,}|glpat-[A-Za-z0-9_-]{20,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35,}|xox[baprs]-[A-Za-z0-9-]{16,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|phak_[A-Za-z0-9_-]{20,}|sk-rp-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{24,}|npm_[A-Za-z0-9]{24,}|pypi-[A-Za-z0-9_-]{24,})\b/g;

const JWT_TOKEN_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.([A-Za-z0-9_-]{16,})\b/g;

const CREDENTIAL_URL_RE = /https?:\/\/[^\s/:@"']+:([^\s/@"']{8,})@[^\s/"']+/g;

const SIGNED_QUERY_URL_RE = /[?&](?:X-Amz-Signature|Signature)=([A-Za-z0-9%._+/=-]{24,})/g;

const SEED_PHRASE_RE =
  /\b(?:seed[ \t]+phrase|recovery[ \t]+(?:phrase|keyphrase)|backup[ \t]+keyphrase|mnemonic)[ \t]*[:=][ \t]*([a-z]{3,10}(?:[ \t]+[a-z]{3,10}){11,23})\b/i;

function matchesGazetteer(text: string, gazetteer?: readonly string[]): boolean {
  if (!gazetteer || gazetteer.length === 0) return false;
  const lower = text.toLowerCase();
  for (const rawEntry of gazetteer) {
    const token = rawEntry.trim().toLowerCase();
    if (token.length < 4) continue;
    let idx = lower.indexOf(token);
    while (idx !== -1) {
      const before = idx === 0 ? "" : lower[idx - 1]!;
      const after = idx + token.length >= lower.length ? "" : lower[idx + token.length]!;
      const wordBefore = /[a-z0-9]/.test(before) && /[a-z0-9]/.test(token[0]!);
      const wordAfter = /[a-z0-9]/.test(after) && /[a-z0-9]/.test(token[token.length - 1]!);
      if (!wordBefore && !wordAfter) return true;
      idx = lower.indexOf(token, idx + 1);
    }
  }
  return false;
}

function textHitsSecretFloor(rawText: string, gazetteer?: readonly string[]): boolean {
  if (!rawText) return false;
  const scrubbed = canonicalizeOutboundSecretText(rawText).replace(BLIND_SURROGATE_RE, "");
  if (PEM_PRIVATE_KEY_RE.test(scrubbed) || AGE_SECRET_KEY_RE.test(scrubbed)) return true;
  if (SEED_PHRASE_RE.test(scrubbed)) return true;
  for (const match of scrubbed.matchAll(API_KEY_TOKEN_RE)) {
    if (!isPlaceholderOrNonSecret(match[0])) return true;
  }
  for (const match of scrubbed.matchAll(JWT_TOKEN_RE)) {
    if (!isPlaceholderOrNonSecret(match[1]!)) return true;
  }
  for (const match of scrubbed.matchAll(CREDENTIAL_URL_RE)) {
    if (!isPlaceholderOrNonSecret(match[1]!)) return true;
  }
  for (const match of scrubbed.matchAll(SIGNED_QUERY_URL_RE)) {
    if (!isPlaceholderOrNonSecret(match[1]!)) return true;
  }
  return matchesGazetteer(scrubbed, gazetteer);
}

/** True when an outbound request body contains a raw secret or owner-gazetteer token. */
export function scanSurrogateOutboundSecrets(
  body: Buffer | string,
  gazetteer?: readonly string[],
): boolean {
  const text = typeof body === "string" ? body : body.toString("utf8");
  return textHitsSecretFloor(text, gazetteer);
}

/** Scans unswapped target path and client header names/values (excluding loopback proxy-authorization). */
export function scanSurrogateRequestSecrets(
  targetPath: string,
  headers: IncomingHttpHeaders,
  gazetteer?: readonly string[],
  rawHeaders?: readonly string[],
): boolean {
  if (textHitsSecretFloor(targetPath, gazetteer)) return true;
  const decodedOnce = percentDecodeOnce(targetPath);
  if (decodedOnce !== targetPath && textHitsSecretFloor(decodedOnce, gazetteer)) return true;
  const decodedTwice = percentDecodeOnce(decodedOnce);
  if (decodedTwice !== decodedOnce && textHitsSecretFloor(decodedTwice, gazetteer)) return true;
  if (rawHeaders) {
    for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
      const rawName = rawHeaders[i]!;
      const rawValue = rawHeaders[i + 1]!;
      if (rawName.toLowerCase() === "proxy-authorization") continue;
      if (textHitsSecretFloor(rawName, gazetteer) || textHitsSecretFloor(rawValue, gazetteer)) {
        return true;
      }
    }
  }
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (lower === "proxy-authorization") continue;
    if (textHitsSecretFloor(name, gazetteer)) return true;
    if (value === undefined) continue;
    for (const part of Array.isArray(value) ? value : [value]) {
      if (textHitsSecretFloor(part, gazetteer)) return true;
    }
  }
  return false;
}
