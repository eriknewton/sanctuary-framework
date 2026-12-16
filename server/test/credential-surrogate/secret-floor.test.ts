/**
 * Unit tests for outbound SDK telemetry-header hygiene and fail-closed Secret Floor.
 */
import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import {
  SECRETS_FLOOR_VERSION,
  SURROGATE_NORMALIZED_USER_AGENT,
  SURROGATE_STATUS,
  buildSurrogateUpstreamHeaders,
  isSurrogateTelemetryHeader,
  mintSurrogatePlaceholder,
  normalizeSurrogateUserAgent,
  scanSurrogateOutboundSecrets,
  scanSurrogateRequestSecrets,
} from "../../src/credential-surrogate/index.js";

// Built at runtime from pieces so static secret scanners never flag test source.
const FAKE_ANTHROPIC = ["sk", "ant", "api03", "9qR4mK8vL2pX7nW1zT5yB3cF6hJ0dG4s"].join("-");
const FAKE_OPENAI = ["sk", "proj", "7mN2vB9xQ4wE8rT1yU6iO3pA5sD0fG8h"].join("-");
const FAKE_GH_PAT = "ghp_" + "A7b9C2d4E6f8G1h3J5k7L9m2N4p6Q8r0";
const FAKE_AWS_AKIA = "AKIA" + "9Q2W4E6R8T1Y3U5I";
const FAKE_STRIPE_LIVE = ["sk", "live", "4mN8bV2cX6zL9kJ3hG7fD1sA"].join("_");
const FAKE_JWT = [
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
  "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkFsaWNlIn0",
  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
].join(".");
const PRETTY_JWT = [
  Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" }, null, 2), "utf8").toString("base64url"),
  Buffer.from(JSON.stringify({ sub: "1234567890", role: "admin" }, null, 2), "utf8").toString("base64url"),
  "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
].join(".");
const FAKE_PEM = [
  ["-----BEGIN", "OPENSSH", "PRIVATE", "KEY-----"].join(" "),
  "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW",
  ["-----END", "OPENSSH", "PRIVATE", "KEY-----"].join(" "),
].join("\n");
const FAKE_AGE = "AGE-SECRET-KEY-1" + "QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7LQPZRY9X8GF2TVDW0S3JN54KHCE";

describe("SDK telemetry-header hygiene", () => {
  it("pins the joint Yes Machines Secret Floor version and 403 refusal status", () => {
    expect(SECRETS_FLOOR_VERSION).toBe("2026-12-15.ym-olympus-v2.1");
    expect(SURROGATE_STATUS.secret_floor_blocked).toEqual([403, "surrogate-secret-floor-blocked"]);
  });

  it("strips Stainless and SDK host-fingerprinting headers while preserving protocol headers", () => {
    const upstream = buildSurrogateUpstreamHeaders(
      {
        host: "api.anthropic.com",
        "content-length": "42",
        "x-api-key": "real-vault-key",
        "anthropic-version": "2023-06-01",
        "anthropic-beta": "prompt-caching-2024-07-31,interleaved-thinking-2025-05-14",
        "openai-beta": "assistants=v2",
        "openai-organization": "org-123",
        "openai-project": "proj-456",
        "content-type": "application/json",
        "user-agent": "Anthropic/JS 0.39.0",
        "x-stainless-lang": "js",
        "x-stainless-package-version": "0.39.0",
        "x-stainless-os": "MacOS",
        "x-stainless-arch": "arm64",
        "x-stainless-runtime": "node",
        "x-stainless-runtime-version": "v22.14.0",
        "x-client-os": "darwin",
        "x-client-version": "1.2.3",
        "x-client-session-id": "sess-999",
        "x-client-hostname": "macbook-air.local",
        "x-telemetry-id": "host-uuid",
        "x-goog-api-client": "gl-node/22.14.0",
        "anthropic-client-platform": "darwin-arm64",
        "openai-client-arch": "arm64",
      },
      "api.anthropic.com",
      42,
      true,
    );

    expect(upstream).toEqual({
      host: "api.anthropic.com",
      connection: "close",
      "content-length": 42,
      "accept-encoding": "identity",
      "x-api-key": "real-vault-key",
      "anthropic-version": "2023-06-01",
      "anthropic-beta": "prompt-caching-2024-07-31,interleaved-thinking-2025-05-14",
      "openai-beta": "assistants=v2",
      "openai-organization": "org-123",
      "openai-project": "proj-456",
      "content-type": "application/json",
      "user-agent": SURROGATE_NORMALIZED_USER_AGENT,
    });
  });

  it("normalizes known SDK/CLI User-Agent strings and preserves custom non-SDK values", () => {
    for (const ua of [
      "Anthropic/JS 0.39.0",
      "Anthropic/Python 0.45.1",
      "OpenAI/JS 4.85.0",
      "OpenAI/Python 1.63.0",
      "claude-cli/1.0.24",
      "codex-cli/0.169.0",
      "stainless-sdk/1.0",
    ]) {
      expect(normalizeSurrogateUserAgent(ua)).toBe(SURROGATE_NORMALIZED_USER_AGENT);
    }
    expect(normalizeSurrogateUserAgent("curl/8.7.1")).toBe("curl/8.7.1");
    expect(isSurrogateTelemetryHeader("anthropic-version")).toBe(false);
    expect(isSurrogateTelemetryHeader("x-stainless-os")).toBe(true);
  });
});

describe("fail-closed outbound Secret Floor", () => {
  it.each([
    ["PEM/OpenSSH private key", JSON.stringify({ prompt: `Here is the key:\n${FAKE_PEM}` })],
    ["AGE secret key", `backup key: ${FAKE_AGE}`],
    ["Anthropic API key", JSON.stringify({ messages: [{ role: "user", content: FAKE_ANTHROPIC }] })],
    ["OpenAI project key", `Authorization=${FAKE_OPENAI}`],
    ["GitHub PAT", `token: ${FAKE_GH_PAT}`],
    ["AWS access key ID", `aws_access_key_id = ${FAKE_AWS_AKIA}`],
    ["Stripe live secret key", `stripe=${FAKE_STRIPE_LIVE}`],
    ["Signed 3-part JWT", `Bearer ${FAKE_JWT}`],
    ["Pretty-printed JSON JWT segments", `Bearer ${PRETTY_JWT}`],
    ["Embedded basic-auth URL", "https://admin:Tr0ub4dorAnd3Elephant@db.internal.example/prod"],
    ["JSON slash-escaped basic-auth URL", `{"url":"https:\\/\\/admin:Tr0ub4dorAnd3Elephant@db.internal.example/prod"}`],
    ["Dollar-prefixed literal URL password", "https://admin:$Tr0ub4dorAnd3Elephant@db.internal.example/prod"],
    ["Presigned URL signature", "https://bucket.s3.amazonaws.com/key?X-Amz-Signature=9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c"],
    ["12-word recovery phrase", "seed phrase: abandon ability able about above absent absorb abstract absurd abuse access accident"],
    ["JSON quoted mnemonic phrase", `{"mnemonic":"abandon ability able about above absent absorb abstract absurd abuse access accident"}`],
    ["JSON unicode-escaped API key", `{"content":"\\u0073\\u006b-ant-api03-9qR4mK8vL2pX7nW1zT5yB3cF6hJ0dG4s"}`],
    ["Zero-width split API key", `{"content":"sk-ant-api03-\\u200b9qR4mK8vL2pX7nW1zT5yB3cF6hJ0dG4s"}`],
    ["HTML-entity obfuscated key", `&#x73;&#x6b;-ant-api03-9qR4mK8vL2pX7nW1zT5yB3cF6hJ0dG4s`],
    ["Double HTML-entity obfuscated key", `&amp;#x73;&amp;#x6b;-ant-api03-9qR4mK8vL2pX7nW1zT5yB3cF6hJ0dG4s`],
    ["Percent-encoded body API key", `%73%6b-ant-api03-${FAKE_ANTHROPIC.slice("sk-ant-api03-".length)}`],
  ])("blocks %s fail-closed", (_label, payload) => {
    expect(scanSurrogateOutboundSecrets(Buffer.from(payload, "utf8"))).toBe(true);
  });

  it("blocks unlabeled gzip-compressed binary bodies even without a Content-Encoding header", () => {
    const unlabeledGzip = gzipSync(Buffer.from(JSON.stringify({ secret: FAKE_ANTHROPIC }), "utf8"));
    expect(scanSurrogateOutboundSecrets(unlabeledGzip)).toBe(true);
  });

  it("allows blind surrogate placeholders, standard doc examples, placeholders, and normal code prompts", () => {
    const sanctuaryPlaceholder = mintSurrogatePlaceholder();
    const ymPlaceholder = "ym_surrogate_0123456789abcdef0123456789abcdef";
    const benignPayload = JSON.stringify({
      model: "claude-sonnet-4-6",
      messages: [
        {
          role: "user",
          content: [
            `Bound tokens: ${sanctuaryPlaceholder} and ${ymPlaceholder}`,
            "AWS doc example: AKIAIOSFODNN7EXAMPLE",
            "Env reference: const key = process.env.ANTHROPIC_API_KEY;",
            "Template: https://user:<YOUR_PASSWORD_HERE>@example.com/db",
            "Normal TypeScript diff: function add(a: number, b: number) { return a + b; }",
          ].join("\n"),
        },
      ],
    });
    expect(scanSurrogateOutboundSecrets(Buffer.from(benignPayload, "utf8"))).toBe(false);
  });

  it("enforces optional owner gazetteer tokens with word boundaries", () => {
    const gazetteer = ["ProjectNightfall", "941-555-0199"];
    expect(scanSurrogateOutboundSecrets("Summarize ProjectNightfall roadmap", gazetteer)).toBe(true);
    expect(scanSurrogateOutboundSecrets("Call 941-555-0199 tomorrow", gazetteer)).toBe(true);
    expect(scanSurrogateOutboundSecrets("Summarize general public roadmap", gazetteer)).toBe(false);
  });

  it("scans unswapped target paths and headers while ignoring loopback proxy-authorization", () => {
    const gateBearer = FAKE_GH_PAT;
    expect(
      scanSurrogateRequestSecrets("/v1/messages", {
        "proxy-authorization": `Bearer ${gateBearer}`,
        authorization: `Bearer ${mintSurrogatePlaceholder()}`,
      }),
    ).toBe(false);

    expect(
      scanSurrogateRequestSecrets(`/v1/messages?key=${FAKE_GH_PAT}`, {
        "proxy-authorization": "Bearer local-gate-token",
      }),
    ).toBe(true);

    // Percent-encoded and double-percent-encoded query secrets also trip fail-closed.
    const percentEncodedKey = `%73%6b-ant-api03-${FAKE_ANTHROPIC.slice("sk-ant-api03-".length)}`;
    expect(
      scanSurrogateRequestSecrets(`/v1/messages?key=${percentEncodedKey}`, {
        "proxy-authorization": "Bearer local-gate-token",
      }),
    ).toBe(true);
    const doublePercentEncodedKey = `%2573%256b-ant-api03-${FAKE_ANTHROPIC.slice("sk-ant-api03-".length)}`;
    expect(
      scanSurrogateRequestSecrets(`/v1/messages?key=${doublePercentEncodedKey}`, {
        "proxy-authorization": "Bearer local-gate-token",
      }),
    ).toBe(true);

    expect(
      scanSurrogateRequestSecrets("/v1/messages", {
        "proxy-authorization": "Bearer local-gate-token",
        "x-custom-leak": FAKE_ANTHROPIC,
      }),
    ).toBe(true);

    // Header names themselves are screened (both normalized and raw mixed-case names).
    expect(
      scanSurrogateRequestSecrets(
        "/v1/messages",
        { "proxy-authorization": "Bearer local-gate-token", [`x-leak-${FAKE_ANTHROPIC}`]: "1" },
      ),
    ).toBe(true);
    expect(
      scanSurrogateRequestSecrets(
        "/v1/messages",
        { "proxy-authorization": "Bearer local-gate-token" },
        undefined,
        ["X-Key-" + FAKE_AWS_AKIA, "1"],
      ),
    ).toBe(true);
  });
});
