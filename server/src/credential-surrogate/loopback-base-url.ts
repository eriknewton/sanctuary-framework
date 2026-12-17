/**
 * Pure loopback `BASE_URL` target parsing and environment derivation for
 * forward-mode Credential Surrogacy (`/__sanctuary_upstream/...`).
 *
 * Stock frontier model SDKs (`@anthropic-ai/sdk`, `openai`, OpenRouter, Gemini)
 * issue HTTPS requests via WHATWG `fetch()` (`undici`), which ignores
 * `HTTPS_PROXY` by default and rejects proxy userinfo inside `BASE_URL`.
 * Pointing `*_BASE_URL` at `http://127.0.0.1:<gatePort>/__sanctuary_upstream/t/<gen>.<secret>/<host>[/<basePath>]`
 * routes unmodified SDKs through the local surrogate gate with zero custom CA
 * or TLS MITM, preserving two-factor gate client authentication (`peer.uid` +
 * generation-bound bearer token), placeholder swap, SDK telemetry stripping,
 * and fail-closed Secret-Floor inspection.
 */

import { isIP } from "node:net";

import { SURROGATE_BOUND_PORT, validateSurrogateHost } from "./binding.js";
import type { SurrogateForwardTarget } from "./forward.js";
import { isSurrogatePlaceholder } from "./placeholder.js";

export const SURROGATE_LOOPBACK_UPSTREAM_PREFIX = "/__sanctuary_upstream";
const MAX_LOOPBACK_RAW_URL_LENGTH = 16_384;
const GATE_AUTH_SCHEME_PREFIX = "Sanctuary-Gate ";

export interface SurrogateProviderBaseUrlSpec {
  readonly apiKeyEnvVars: readonly string[];
  readonly baseUrlEnvVars: readonly string[];
  readonly upstreamHost: string;
  readonly basePath: string;
}

/**
 * Canonical provider `*_API_KEY` -> `*_BASE_URL` mappings.
 * Must match the shell export block in `RELEASE_EXEC_WRAPPER_SCRIPT`
 * (`server/src/egress-gate/release-barrier.ts`).
 */
export const SURROGATE_PROVIDER_BASE_URL_SPECS: readonly SurrogateProviderBaseUrlSpec[] =
  Object.freeze([
    Object.freeze({
      apiKeyEnvVars: Object.freeze(["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"]),
      baseUrlEnvVars: Object.freeze(["ANTHROPIC_BASE_URL"]),
      upstreamHost: "api.anthropic.com",
      basePath: "",
    }),
    Object.freeze({
      apiKeyEnvVars: Object.freeze(["OPENAI_API_KEY"]),
      baseUrlEnvVars: Object.freeze(["OPENAI_BASE_URL"]),
      upstreamHost: "api.openai.com",
      basePath: "/v1",
    }),
    Object.freeze({
      apiKeyEnvVars: Object.freeze(["OPENROUTER_API_KEY"]),
      baseUrlEnvVars: Object.freeze(["OPENROUTER_BASE_URL"]),
      upstreamHost: "openrouter.ai",
      basePath: "/api/v1",
    }),
    Object.freeze({
      apiKeyEnvVars: Object.freeze(["GEMINI_API_KEY", "GOOGLE_API_KEY"]),
      baseUrlEnvVars: Object.freeze(["GEMINI_BASE_URL", "GOOGLE_GEMINI_BASE_URL"]),
      upstreamHost: "generativelanguage.googleapis.com",
      basePath: "",
    }),
  ]);

export type SurrogateLoopbackAuthExtraction =
  | { readonly kind: "not_loopback" }
  | { readonly kind: "header_only" }
  | { readonly kind: "path_credential"; readonly credentialHeader: string };

export interface ParsedSurrogateLoopbackUrl {
  readonly mode: "t" | "h";
  readonly target: SurrogateForwardTarget;
  readonly pathCredentialHeader?: string;
}

function stripOptionalLoopbackOrigin(
  rawUrl: string,
  expectedGatePort?: number,
): { readonly kind: "not_loopback" } | { readonly kind: "invalid" } | { readonly kind: "path"; readonly pathAndQuery: string } {
  if (rawUrl.length === 0 || rawUrl.length > MAX_LOOPBACK_RAW_URL_LENGTH) {
    return rawUrl.startsWith(SURROGATE_LOOPBACK_UPSTREAM_PREFIX)
      ? { kind: "invalid" }
      : { kind: "not_loopback" };
  }
  // Reject control bytes, whitespace, backslashes, and URL fragments before splitting.
  // eslint-disable-next-line no-control-regex
  if (/[\s\\\x00-\x1f\x7f#]/.test(rawUrl)) {
    return rawUrl.startsWith(SURROGATE_LOOPBACK_UPSTREAM_PREFIX) ||
      /^http:\/\/127\.0\.0\.1(?::|\/)/i.test(rawUrl)
      ? { kind: "invalid" }
      : { kind: "not_loopback" };
  }

  if (rawUrl.startsWith("/")) {
    if (
      rawUrl === SURROGATE_LOOPBACK_UPSTREAM_PREFIX ||
      rawUrl.startsWith(`${SURROGATE_LOOPBACK_UPSTREAM_PREFIX}/`) ||
      rawUrl.startsWith(`${SURROGATE_LOOPBACK_UPSTREAM_PREFIX}?`)
    ) {
      return { kind: "path", pathAndQuery: rawUrl };
    }
    return { kind: "not_loopback" };
  }

  const absMatch = /^http:\/\/127\.0\.0\.1(?::(\d+))?(\/.*)$/i.exec(rawUrl);
  if (!absMatch) {
    return { kind: "not_loopback" };
  }
  const portText = absMatch[1];
  const suffix = absMatch[2]!;
  if (
    suffix !== SURROGATE_LOOPBACK_UPSTREAM_PREFIX &&
    !suffix.startsWith(`${SURROGATE_LOOPBACK_UPSTREAM_PREFIX}/`) &&
    !suffix.startsWith(`${SURROGATE_LOOPBACK_UPSTREAM_PREFIX}?`)
  ) {
    return { kind: "invalid" };
  }
  if (portText !== undefined) {
    if (/^0\d/.test(portText)) return { kind: "invalid" };
    const portNum = Number(portText);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535) {
      return { kind: "invalid" };
    }
    if (expectedGatePort !== undefined && portNum !== expectedGatePort) {
      return { kind: "invalid" };
    }
  } else if (expectedGatePort !== undefined && expectedGatePort !== 80) {
    return { kind: "invalid" };
  }
  return { kind: "path", pathAndQuery: suffix };
}

/**
 * True when `rawUrl` begins as a loopback `/__sanctuary_upstream` request line
 * or absolute loopback URL.
 */
export function isSurrogateLoopbackRequestLine(line: string): boolean {
  return /^[A-Z]+ (?:\/__sanctuary_upstream(?:\/|\?|\s)|http:\/\/127\.0\.0\.1(?::\d+)?\/__sanctuary_upstream(?:\/|\?|\s))/i.test(
    line,
  );
}

/**
 * Extract the generation-bound bearer credential from `/__sanctuary_upstream/t/<token>/...`
 * during `state_AUTH` before target parsing runs.
 *
 * Any malformed `/t/` token segment produces a non-empty invalid `"Sanctuary-Gate "`
 * header string so `clientAuthorize` deterministically denies it with
 * `malformed_credential` (`403 client-denied`).
 */
export function extractSurrogateLoopbackPathAuth(
  rawUrl: string,
  expectedGatePort?: number,
): SurrogateLoopbackAuthExtraction {
  const stripped = stripOptionalLoopbackOrigin(rawUrl, expectedGatePort);
  if (stripped.kind === "not_loopback") {
    return { kind: "not_loopback" };
  }
  if (stripped.kind === "invalid") {
    // Keep invalid loopback shapes on header auth in state_AUTH so unauthenticated
    // probes still fail closed with 403 client-denied.
    return { kind: "header_only" };
  }
  const prefixWithSlash = `${SURROGATE_LOOPBACK_UPSTREAM_PREFIX}/`;
  if (!stripped.pathAndQuery.startsWith(prefixWithSlash)) {
    return { kind: "header_only" };
  }
  const afterPrefix = stripped.pathAndQuery.slice(prefixWithSlash.length);
  const qIdx = afterPrefix.indexOf("?");
  const pathOnly = qIdx >= 0 ? afterPrefix.slice(0, qIdx) : afterPrefix;
  if (pathOnly === "t" || pathOnly.startsWith("t/")) {
    const rest = pathOnly.length > 2 ? pathOnly.slice(2) : "";
    const slashIdx = rest.indexOf("/");
    const tokenSegment = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest;
    return {
      kind: "path_credential",
      credentialHeader: `${GATE_AUTH_SCHEME_PREFIX}${tokenSegment || "!"}`,
    };
  }
  return { kind: "header_only" };
}

function validateUpstreamDnsHost(rawHost: string): string | null {
  if (!rawHost || /[:@[\]%]/.test(rawHost)) return null;
  const host = rawHost.toLowerCase();
  if (validateSurrogateHost(host) !== null || isIP(host) !== 0) return null;
  // Reject numeric/octal/hex IPv4 aliases recognized by WHATWG URL parsers.
  try {
    if (isIP(new URL(`http://${host}`).hostname) !== 0) return null;
  } catch {
    return null;
  }
  return host;
}

function hasUnsafeUpstreamPathEncodingOrTraversal(pathname: string): boolean {
  if (!pathname.startsWith("/") || pathname.startsWith("//")) return true;
  if (/%00|%2f|%5c/i.test(pathname)) return true;
  for (const segment of pathname.split("/")) {
    if (segment.length === 0) continue;
    const normalized = segment.replace(/%2e/gi, ".");
    if (normalized === "." || normalized === "..") return true;
  }
  return false;
}

/**
 * Parse a loopback `/__sanctuary_upstream/<t|h>/...` URL into its canonical
 * upstream HTTPS target (`<host>:443` and stripped `<path>`), or `null` when
 * malformed. Returns `"not_loopback"` when `rawUrl` is not a loopback route.
 */
export function parseSurrogateLoopbackUrl(
  rawUrl: string,
  expectedGatePort?: number,
): ParsedSurrogateLoopbackUrl | "not_loopback" | null {
  const stripped = stripOptionalLoopbackOrigin(rawUrl, expectedGatePort);
  if (stripped.kind === "not_loopback") return "not_loopback";
  if (stripped.kind === "invalid") return null;

  const prefixWithSlash = `${SURROGATE_LOOPBACK_UPSTREAM_PREFIX}/`;
  if (!stripped.pathAndQuery.startsWith(prefixWithSlash)) {
    return null;
  }
  const afterPrefix = stripped.pathAndQuery.slice(prefixWithSlash.length);
  const qIdx = afterPrefix.indexOf("?");
  const pathPart = qIdx >= 0 ? afterPrefix.slice(0, qIdx) : afterPrefix;
  const queryPart = qIdx >= 0 ? afterPrefix.slice(qIdx) : "";

  let mode: "t" | "h";
  let pathCredentialHeader: string | undefined;
  let hostAndPath: string;

  if (pathPart.startsWith("t/")) {
    mode = "t";
    const afterMode = pathPart.slice(2);
    const tokenSlash = afterMode.indexOf("/");
    if (tokenSlash <= 0) return null;
    const tokenSegment = afterMode.slice(0, tokenSlash);
    if (!/^(?:0|[1-9]\d*)\.[0-9a-f]{16,128}$/.test(tokenSegment)) {
      return null;
    }
    pathCredentialHeader = `${GATE_AUTH_SCHEME_PREFIX}${tokenSegment}`;
    hostAndPath = afterMode.slice(tokenSlash + 1);
  } else if (pathPart.startsWith("h/")) {
    mode = "h";
    hostAndPath = pathPart.slice(2);
  } else {
    return null;
  }

  if (!hostAndPath) return null;
  const hostSlash = hostAndPath.indexOf("/");
  const rawHost = hostSlash >= 0 ? hostAndPath.slice(0, hostSlash) : hostAndPath;
  const rawUpstreamPath = hostSlash >= 0 ? hostAndPath.slice(hostSlash) : "/";
  const host = validateUpstreamDnsHost(rawHost);
  if (host === null || hasUnsafeUpstreamPathEncodingOrTraversal(rawUpstreamPath)) return null;

  return {
    mode,
    ...(pathCredentialHeader ? { pathCredentialHeader } : {}),
    target: {
      host,
      authority: `${host}:${SURROGATE_BOUND_PORT}`,
      path: `${rawUpstreamPath}${queryPart}`,
    },
  };
}

/**
 * Verify the HTTP `Host` header on a loopback `/__sanctuary_upstream` request
 * names the local `127.0.0.1` listener on `expectedGatePort`, preventing DNS-
 * rebinding or foreign-authority `Host` headers.
 */
export function reconcileSurrogateLoopbackHost(
  supplied: string | string[] | undefined,
  expectedGatePort?: number,
): boolean {
  if (typeof supplied !== "string") return false;
  if (expectedGatePort !== undefined) {
    if (supplied === `127.0.0.1:${expectedGatePort}`) return true;
    return expectedGatePort === 80 && supplied === "127.0.0.1";
  }
  const m = /^127\.0\.0\.1(?::([1-9]\d{0,4}))?$/.exec(supplied);
  if (!m) return false;
  if (m[1] === undefined) return true;
  const p = Number(m[1]);
  return Number.isInteger(p) && p >= 1 && p <= 65535;
}

/** Resolve the upstream authority for gate denial telemetry without leaking path tokens. */
export function resolveSurrogateForwardAuthorityForEvent(
  rawUrl: string,
  expectedGatePort?: number,
): string {
  const loopback = parseSurrogateLoopbackUrl(rawUrl, expectedGatePort);
  if (loopback !== "not_loopback") {
    return loopback?.target.authority ?? "";
  }
  return "";
}

export interface BuildSurrogateLoopbackBaseUrlInput {
  gatePort: number;
  upstreamHost: string;
  basePath?: string;
  gateCredentialToken?: {
    generation_id: number;
    secret: string;
  };
}

/**
 * Build a clean `http://127.0.0.1:<gatePort>/__sanctuary_upstream/<t|h>/...`
 * base URL suitable for `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`,
 * `OPENROUTER_BASE_URL`, or `GEMINI_BASE_URL`.
 */
export function buildSurrogateLoopbackBaseUrl(input: BuildSurrogateLoopbackBaseUrlInput): string {
  if (!Number.isInteger(input.gatePort) || input.gatePort < 1 || input.gatePort > 65535) {
    throw new Error(`Invalid surrogate gatePort: ${String(input.gatePort)}`);
  }
  const host = validateUpstreamDnsHost(input.upstreamHost);
  if (host === null) {
    throw new Error(`Invalid surrogate upstreamHost: ${input.upstreamHost}`);
  }
  let normalizedBasePath = "";
  if (input.basePath !== undefined && input.basePath !== "" && input.basePath !== "/") {
    if (
      // eslint-disable-next-line no-control-regex
      /[\s\\?#\x00-\x1f\x7f]/.test(input.basePath) ||
      hasUnsafeUpstreamPathEncodingOrTraversal(input.basePath)
    ) {
      throw new Error(`Invalid surrogate basePath: ${input.basePath}`);
    }
    normalizedBasePath = input.basePath.replace(/\/+$/, "");
  }
  if (input.gateCredentialToken !== undefined) {
    const { generation_id, secret } = input.gateCredentialToken;
    if (
      !Number.isSafeInteger(generation_id) ||
      generation_id < 0 ||
      !/^[0-9a-f]{16,128}$/.test(secret)
    ) {
      throw new Error("Invalid gateCredentialToken for surrogate loopback BASE_URL");
    }
    return `http://127.0.0.1:${input.gatePort}${SURROGATE_LOOPBACK_UPSTREAM_PREFIX}/t/${generation_id}.${secret}/${host}${normalizedBasePath}`;
  }
  return `http://127.0.0.1:${input.gatePort}${SURROGATE_LOOPBACK_UPSTREAM_PREFIX}/h/${host}${normalizedBasePath}`;
}

function appendLoopbackNoProxy(existing: string | undefined): string {
  const items = (existing ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
  for (const required of ["127.0.0.1", "localhost"]) {
    if (!items.includes(required)) {
      items.push(required);
    }
  }
  return items.join(",");
}

/**
 * Derive unset provider `*_BASE_URL` and `NO_PROXY` / `no_proxy` environment
 * additions for any provider `*_API_KEY` holding a valid `sanctuary_surrogate_*`
 * placeholder. Existing non-empty `*_BASE_URL` values are preserved.
 */
export function deriveSurrogateBaseUrlEnvironment(input: {
  env: Readonly<Record<string, string | undefined>>;
  gatePort: number;
  gateCredentialToken?: {
    generation_id: number;
    secret: string;
  };
}): Record<string, string> {
  const additions: Record<string, string> = {};
  let anyPlaceholderMatched = false;

  for (const spec of SURROGATE_PROVIDER_BASE_URL_SPECS) {
    const hasSurrogateKey = spec.apiKeyEnvVars.some((keyName) => {
      const val = input.env[keyName];
      return typeof val === "string" && isSurrogatePlaceholder(val);
    });
    if (!hasSurrogateKey) continue;
    anyPlaceholderMatched = true;
    const url = buildSurrogateLoopbackBaseUrl({
      gatePort: input.gatePort,
      upstreamHost: spec.upstreamHost,
      basePath: spec.basePath,
      ...(input.gateCredentialToken ? { gateCredentialToken: input.gateCredentialToken } : {}),
    });
    for (const baseUrlVar of spec.baseUrlEnvVars) {
      const current = input.env[baseUrlVar];
      if (current === undefined || current === "") {
        additions[baseUrlVar] = url;
      }
    }
  }

  if (anyPlaceholderMatched) {
    additions.NO_PROXY = appendLoopbackNoProxy(input.env.NO_PROXY);
    additions.no_proxy = appendLoopbackNoProxy(input.env.no_proxy);
  }
  return additions;
}
