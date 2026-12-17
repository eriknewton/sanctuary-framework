/**
 * Wired egress-gate forward tests for SDK telemetry stripping and fail-closed Secret Floor.
 */
import { randomBytes } from "node:crypto";
import net from "node:net";
import { gzipSync } from "node:zlib";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  SURROGATE_NORMALIZED_USER_AGENT,
  buildSurrogateLoopbackBaseUrl,
} from "../../src/credential-surrogate/index.js";
import type { SurrogateGateEvent, SurrogateUpstreamRequest } from "../../src/egress-gate/gate-server.js";
import {
  HOST,
  binding,
  clean,
  daemon,
  direct,
  directory,
  helper,
  raw,
  request,
  tlsUpstream,
} from "./surrogate-forward-fixture.js";

afterEach(clean);

const RAW_LEAKED_KEY = ["sk", "ant", "api03", "9qR4mK8vL2pX7nW1zT5yB3cF6hJ0dG4s"].join("-");

describe("wired surrogate outbound telemetry hygiene and secret-floor tripwire", () => {
  it("strips SDK telemetry headers and normalizes SDK User-Agent while preserving protocol headers and swapped credentials", async () => {
    const dir = await directory();
    const b = binding(1, "X-Api-Key");
    const h = await helper(dir, [b]);
    const vaultSecret = randomBytes(20).toString("hex");
    await h.unlock(b, vaultSecret);
    const upstream = await tlsUpstream(dir);
    const gate = await daemon(dir, { upstreamRequest: upstream.dial });

    const body = JSON.stringify({ model: "claude-sonnet-4-6", messages: [{ role: "user", content: "hello" }] });
    const extraHeaders = [
      `X-Api-Key: ${b.placeholder}`,
      "Anthropic-Version: 2023-06-01",
      "Anthropic-Beta: prompt-caching-2024-07-31",
      "Content-Type: application/json",
      "User-Agent: Anthropic/JS 0.39.0",
      "X-Stainless-OS: MacOS",
      "X-Stainless-Arch: arm64",
      "X-Stainless-Runtime: node",
      "X-Stainless-Runtime-Version: v22.14.0",
      "X-Client-Platform: darwin",
      `Content-Length: ${Buffer.byteLength(body)}`,
    ].join("\r\n") + "\r\n";

    const response = await raw(gate.port, request(gate.header, extraHeaders) + body);
    expect(response).toContain("200 OK");
    expect(upstream.received).toHaveLength(1);

    const received = upstream.received[0]!;
    expect(received.headers["x-api-key"]).toBe(vaultSecret);
    expect(received.headers["anthropic-version"]).toBe("2023-06-01");
    expect(received.headers["anthropic-beta"]).toBe("prompt-caching-2024-07-31");
    expect(received.headers["user-agent"]).toBe(SURROGATE_NORMALIZED_USER_AGENT);
    expect(received.headers["x-stainless-os"]).toBeUndefined();
    expect(received.headers["x-stainless-arch"]).toBeUndefined();
    expect(received.headers["x-stainless-runtime"]).toBeUndefined();
    expect(received.headers["x-stainless-runtime-version"]).toBeUndefined();
    expect(received.headers["x-client-platform"]).toBeUndefined();
    expect(received.body.toString("utf8")).toBe(body);
  });

  it("blocks a leaked raw secret in the request body with 403 before dialing upstream TLS and records no secret in events", async () => {
    const dir = await directory();
    const b = binding();
    const h = await helper(dir, [b]);
    const vaultSecret = randomBytes(20).toString("hex");
    await h.unlock(b, vaultSecret);
    const dial = vi.fn<SurrogateUpstreamRequest>(() => {
      throw new Error("upstream must never be dialed when Secret Floor trips");
    });
    const gate = await daemon(dir, { upstreamRequest: dial });

    const leakyBody = JSON.stringify({
      messages: [{ role: "user", content: `Accidentally pasted key ${RAW_LEAKED_KEY}` }],
    });
    const headers = `Authorization: Bearer ${b.placeholder}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(leakyBody)}\r\n`;

    const response = await raw(gate.port, request(gate.header, headers) + leakyBody);
    expect(response).toContain("403 Forbidden");
    expect(response).toContain("X-Sanctuary-Gate: surrogate-secret-floor-blocked");
    expect(dial).not.toHaveBeenCalled();

    const denial = gate.events.find(
      (e): e is SurrogateGateEvent => e.kind === "surrogate_denied" && e.code === "secret_floor_blocked",
    );
    const answered = h.events.find((e) => e.kind === "query_answered");
    expect(denial).toBeDefined();
    expect(denial?.status).toBe(403);
    expect(denial?.reason).toBe("secret_floor_blocked");
    expect(denial?.correlationId).toBe(answered?.correlationId);

    const serializedEvents = JSON.stringify([...gate.events, ...h.events]);
    expect(serializedEvents).not.toContain(RAW_LEAKED_KEY);
    expect(serializedEvents).not.toContain(vaultSecret);
    expect(serializedEvents).not.toContain(b.placeholder);
  });

  it("blocks a leaked raw secret in an unswapped header before querying the helper or resolver", async () => {
    const query = vi.fn();
    const dial = vi.fn<SurrogateUpstreamRequest>();
    const gate = await direct({
      upstreamRequest: dial,
      forwardMode: { destinations: [`${HOST}:443`], helperClient: { query } },
    });

    const response = await raw(gate.port, request(gate.header, `X-Direct-Key: ${RAW_LEAKED_KEY}\r\n`));
    expect(response).toContain("403 Forbidden");
    expect(response).toContain("surrogate-secret-floor-blocked");
    expect(query).not.toHaveBeenCalled();
    expect(gate.resolver.resolve).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
  });

  it("freezes secretFloorGazetteer at gate construction and blocks matching prompts fail-closed", async () => {
    const dir = await directory();
    const upstream = await tlsUpstream(dir);
    const callerGazetteer = ["Codename Aurora"];
    const gate = await direct({
      upstreamRequest: upstream.dial,
      forwardMode: {
        destinations: [`${HOST}:443`],
        helperClient: { query: vi.fn() },
        secretFloorGazetteer: callerGazetteer,
      },
    });
    // Mutating the caller's array post-construction must not disarm the frozen gate snapshot.
    callerGazetteer.length = 0;

    const blockedBody = JSON.stringify({ prompt: "Draft memo on Codename Aurora" });
    const blockedRes = await raw(
      gate.port,
      request(gate.header, `Content-Length: ${Buffer.byteLength(blockedBody)}\r\n`) + blockedBody,
    );
    expect(blockedRes).toContain("403 Forbidden");
    expect(blockedRes).toContain("surrogate-secret-floor-blocked");
    expect(upstream.received).toHaveLength(0);

    const cleanBody = JSON.stringify({ prompt: "Draft memo on public TypeScript generics" });
    const cleanRes = await raw(
      gate.port,
      request(gate.header, `Content-Length: ${Buffer.byteLength(cleanBody)}\r\n`) + cleanBody,
    );
    expect(cleanRes).toContain("200 OK");
    expect(upstream.received).toHaveLength(1);
  });

  it("refuses gzip-compressed outbound request bodies fail-closed before helper query or dial", async () => {
    const query = vi.fn();
    const dial = vi.fn<SurrogateUpstreamRequest>();
    const gate = await direct({
      upstreamRequest: dial,
      forwardMode: { destinations: [`${HOST}:443`], helperClient: { query } },
    });
    const compressed = gzipSync(Buffer.from(JSON.stringify({ secret: RAW_LEAKED_KEY }), "utf8"));
    const headers = `Content-Encoding: gzip\r\nContent-Length: ${compressed.length}\r\n`;
    const wire = Buffer.concat([Buffer.from(request(gate.header, headers), "utf8"), compressed]);
    const response = await new Promise<string>((resolve, reject) => {
      const sock = net.connect(gate.port, "127.0.0.1", () => sock.end(wire));
      let out = "";
      sock.on("data", (chunk) => { out += chunk.toString("utf8"); });
      sock.on("end", () => resolve(out));
      sock.on("error", reject);
    });
    expect(response).toContain("403 Forbidden");
    expect(response).toContain("surrogate-secret-floor-blocked");
    expect(query).not.toHaveBeenCalled();
    expect(gate.resolver.resolve).not.toHaveBeenCalled();
    expect(dial).not.toHaveBeenCalled();
  });

  it("enforces the gate-wide aggregate in-flight outbound body budget and releases reservations on disconnect", async () => {
    const dir = await directory();
    const upstream = await tlsUpstream(dir);
    const gate = await direct({
      upstreamRequest: upstream.dial,
      forwardMode: { destinations: [`${HOST}:443`], helperClient: { query: vi.fn() } },
    });
    const sixteenMiB = 16 * 1024 * 1024;
    const heldSockets: net.Socket[] = [];
    try {
      // Open 4 partial 16 MiB body streams (reserving the full 64 MiB gate-wide budget) and withhold final bytes.
      for (let i = 0; i < 4; i++) {
        const sock = net.connect(gate.port, "127.0.0.1", () => {
          sock.write(request(gate.header, `Content-Length: ${sixteenMiB}\r\n`) + "partial");
        });
        sock.on("error", () => {});
        heldSockets.push(sock);
      }
      await new Promise((r) => setTimeout(r, 80));

      // A 5th body-bearing request exceeds the 64 MiB in-flight budget and receives 503 rate_limited immediately.
      const fifth = await raw(gate.port, request(gate.header, "Content-Length: 4\r\n") + "ping");
      expect(fifth).toContain("503 Service Unavailable");
      expect(fifth).toContain("X-Sanctuary-Gate: rate_limited");
    } finally {
      for (const s of heldSockets) s.destroy();
    }
    await new Promise((r) => setTimeout(r, 80));

    // Once the stalled sockets close, their reservations release and normal requests succeed again.
    const recovered = await raw(gate.port, request(gate.header, "Content-Length: 4\r\n") + "ping");
    expect(recovered).toContain("200 OK");
  });

  it("routes unmodified Node fetch() SDK requests over loopback BASE_URL with placeholder swap, telemetry stripping, Secret-Floor blocking, and strict auth/host checks", async () => {
    const dir = await directory();
    const b = binding(1, "X-Api-Key");
    const h = await helper(dir, [b]);
    const vaultSecret = randomBytes(20).toString("hex");
    await h.unlock(b, vaultSecret);
    const upstream = await tlsUpstream(dir);
    const gate = await daemon(dir, { upstreamRequest: upstream.dial });

    // gate.header has shape "Sanctuary-Gate <gen>.<secret>"
    const rawTokenPayload = gate.header.replace(/^Sanctuary-Gate\s+/, "");
    const dot = rawTokenPayload.indexOf(".");
    const gateToken = {
      generation_id: Number(rawTokenPayload.slice(0, dot)),
      secret: rawTokenPayload.slice(dot + 1),
    };
    const baseUrl = buildSurrogateLoopbackBaseUrl({
      gatePort: gate.port,
      upstreamHost: HOST,
      gateCredentialToken: gateToken,
    });

    const cleanPrompt = JSON.stringify({
      model: "claude-sonnet-4-6",
      messages: [{ role: "user", content: "Summarize local logs" }],
    });
    const okRes = await fetch(`${baseUrl}/v1/messages?beta=true`, {
      method: "POST",
      headers: {
        "x-api-key": b.placeholder,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
        "user-agent": "Anthropic/JS 0.39.0",
        "x-stainless-os": "MacOS",
        "x-stainless-runtime": "node",
      },
      body: cleanPrompt,
    });
    expect(okRes.status).toBe(200);
    expect(await okRes.text()).toBe("accepted");
    expect(upstream.received).toHaveLength(1);

    const forwarded = upstream.received[0]!;
    expect(forwarded.url).toBe("/v1/messages?beta=true");
    expect(forwarded.headers.host).toBe(HOST);
    expect(forwarded.headers["x-api-key"]).toBe(vaultSecret);
    expect(forwarded.headers["anthropic-version"]).toBe("2023-06-01");
    expect(forwarded.headers["user-agent"]).toBe(SURROGATE_NORMALIZED_USER_AGENT);
    expect(forwarded.headers["x-stainless-os"]).toBeUndefined();
    expect(forwarded.headers["x-stainless-runtime"]).toBeUndefined();
    expect(forwarded.body.toString("utf8")).toBe(cleanPrompt);

    // Wrong bearer secret in BASE_URL path is denied 403 client-denied before helper query or TLS dial
    const wrongBaseUrl = buildSurrogateLoopbackBaseUrl({
      gatePort: gate.port,
      upstreamHost: HOST,
      gateCredentialToken: { generation_id: gateToken.generation_id, secret: "00".repeat(16) },
    });
    const wrongAuthRes = await fetch(`${wrongBaseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": b.placeholder, "content-type": "application/json" },
      body: cleanPrompt,
    });
    expect(wrongAuthRes.status).toBe(403);
    expect(wrongAuthRes.headers.get("x-sanctuary-gate")).toBe("client-denied");
    expect(upstream.received).toHaveLength(1);

    // Conflicting Proxy-Authorization header alongside valid path token is denied 403 client-denied
    const conflictRaw = await raw(
      gate.port,
      `POST /__sanctuary_upstream/t/${rawTokenPayload}/${HOST}/v1/messages HTTP/1.1\r\n` +
        `Host: 127.0.0.1:${gate.port}\r\n` +
        `Proxy-Authorization: Sanctuary-Gate ${gateToken.generation_id}.${"ff".repeat(16)}\r\n` +
        "Connection: close\r\n\r\n",
    );
    expect(conflictRaw).toContain("403 Forbidden");
    expect(conflictRaw).toContain("X-Sanctuary-Gate: client-denied");

    // Foreign Host header (DNS-rebinding attempt) is refused 400 surrogate-host-mismatch
    const rebindRaw = await raw(
      gate.port,
      `POST /__sanctuary_upstream/t/${rawTokenPayload}/${HOST}/v1/messages HTTP/1.1\r\n` +
        "Host: attacker.rebind.invalid\r\n" +
        "Connection: close\r\n\r\n",
    );
    expect(rebindRaw).toContain("400 Bad Request");
    expect(rebindRaw).toContain("X-Sanctuary-Gate: surrogate-host-mismatch");

    // Cross-host misroute (presenting HOST's placeholder on other.example.test) fails closed 403 surrogate-misroute
    const otherBaseUrl = buildSurrogateLoopbackBaseUrl({
      gatePort: gate.port,
      upstreamHost: "other.example.test",
      gateCredentialToken: gateToken,
    });
    const misrouteRes = await fetch(`${otherBaseUrl}/v1/chat/completions`, {
      method: "POST",
      headers: { "x-api-key": b.placeholder, "content-type": "application/json" },
      body: cleanPrompt,
    });
    expect(misrouteRes.status).toBe(403);
    expect(misrouteRes.headers.get("x-sanctuary-gate")).toBe("surrogate-misroute");
    expect(upstream.received).toHaveLength(1);

    // Secret-Floor blocks leaked raw API key in fetch() body before dialing upstream, and events leak zero tokens/secrets
    const leakyRes = await fetch(`${baseUrl}/v1/messages`, {
      method: "POST",
      headers: { "x-api-key": b.placeholder, "content-type": "application/json" },
      body: JSON.stringify({ prompt: `Leaked key ${RAW_LEAKED_KEY}` }),
    });
    expect(leakyRes.status).toBe(403);
    expect(leakyRes.headers.get("x-sanctuary-gate")).toBe("surrogate-secret-floor-blocked");
    expect(upstream.received).toHaveLength(1);

    const serializedEvents = JSON.stringify([...gate.events, ...h.events]);
    expect(serializedEvents).not.toContain(gateToken.secret);
    expect(serializedEvents).not.toContain(vaultSecret);
    expect(serializedEvents).not.toContain(RAW_LEAKED_KEY);
  });
});
