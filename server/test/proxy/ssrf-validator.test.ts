// fail-before-exempt: refactor: Wave 4A burn down frozen TypeScript test diagnostics
import { describe, it, expect, vi, beforeEach } from "vitest";
import type { LookupAddress, LookupAllOptions } from "node:dns";
import {
  SsrfRejectionReason,
  validateUpstreamSseUrl,
} from "../../src/proxy/ssrf-validator.js";

const { mockLookup } = vi.hoisted(() => ({
  mockLookup: vi.fn<(hostname: string, options: LookupAllOptions) => Promise<LookupAddress[]>>(),
}));
vi.mock("node:dns/promises", () => ({ lookup: mockLookup }));

describe("validateUpstreamSseUrl", () => {
  beforeEach(() => {
    mockLookup.mockReset();
  });

  it.each(["ftp://example.com/sse", "file:///tmp/sse", "javascript:alert(1)"])(
    "rejects unsupported scheme %s",
    async (url) => {
      await expect(validateUpstreamSseUrl(url)).resolves.toEqual({
        ok: false,
        reason: SsrfRejectionReason.invalid_scheme,
      });
    }
  );

  it.each(["127.0.0.1", "127.0.0.5", "127.255.255.255"])(
    "rejects direct IPv4 loopback %s",
    async (host) => {
      await expect(validateUpstreamSseUrl(`http://${host}/sse`)).resolves.toEqual({
        ok: false,
        reason: SsrfRejectionReason.loopback,
      });
    }
  );

  it.each(["10.0.0.1", "172.16.0.1", "192.168.1.1"])(
    "rejects direct IPv4 RFC1918 %s",
    async (host) => {
      await expect(validateUpstreamSseUrl(`http://${host}/sse`)).resolves.toEqual({
        ok: false,
        reason: SsrfRejectionReason.private_network,
      });
    }
  );

  it("rejects direct IPv4 link-local", async () => {
    await expect(validateUpstreamSseUrl("http://169.254.1.1/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.link_local,
    });
  });

  it("rejects direct IPv4 multicast", async () => {
    await expect(validateUpstreamSseUrl("http://224.0.0.1/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.multicast,
    });
  });

  it("rejects cloud metadata IPv4", async () => {
    await expect(validateUpstreamSseUrl("http://169.254.169.254/latest")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.metadata_service,
    });
  });

  it.each(["fd00:ec2::254", "2606:f0:1000::4"])(
    "rejects cloud metadata IPv6 %s",
    async (host) => {
      await expect(validateUpstreamSseUrl(`http://[${host}]/latest`)).resolves.toEqual({
        ok: false,
        reason: SsrfRejectionReason.metadata_service,
      });
    }
  );

  it("rejects IPv6 loopback", async () => {
    await expect(validateUpstreamSseUrl("http://[::1]/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.ipv6_loopback,
    });
  });

  it("rejects IPv6 link-local", async () => {
    await expect(validateUpstreamSseUrl("http://[fe80::1]/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.link_local,
    });
  });

  it("rejects IPv6 multicast", async () => {
    await expect(validateUpstreamSseUrl("http://[ff02::1]/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.multicast,
    });
  });

  it("rejects DNS names resolving to private IPs", async () => {
    mockLookup.mockResolvedValue([{ address: "10.0.0.2", family: 4 }]);

    await expect(validateUpstreamSseUrl("https://private.example/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.dns_resolved_to_blocked,
    });
  });

  it("rejects DNS names resolving to multiple IPs when one is private", async () => {
    mockLookup.mockResolvedValue([
      { address: "93.184.216.34", family: 4 },
      { address: "192.168.1.10", family: 4 },
    ]);

    await expect(validateUpstreamSseUrl("https://mixed.example/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.dns_resolved_to_blocked,
    });
  });

  it("rejects DNS resolution failures", async () => {
    mockLookup.mockRejectedValue(new Error("ENOTFOUND"));

    await expect(validateUpstreamSseUrl("https://missing.example/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.dns_resolution_failed,
    });
  });

  it("accepts a public hostname resolving cleanly", async () => {
    mockLookup.mockResolvedValue([
      { address: "93.184.216.34", family: 4 },
      { address: "2606:2800:220:1:248:1893:25c8:1946", family: 6 },
    ]);

    await expect(validateUpstreamSseUrl("https://public.example/sse")).resolves.toEqual({
      ok: true,
    });
  });

  it("allows private networks with the operator escape hatch", async () => {
    await expect(
      validateUpstreamSseUrl("http://10.0.0.1/sse", { allowPrivateNetworks: true })
    ).resolves.toEqual({ ok: true });
  });

  it("rejects loopback even with the operator escape hatch", async () => {
    await expect(
      validateUpstreamSseUrl("http://127.0.0.1/sse", { allowPrivateNetworks: true })
    ).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.loopback,
    });
  });

  it("rejects metadata service addresses even with the operator escape hatch", async () => {
    await expect(
      validateUpstreamSseUrl("http://169.254.169.254/latest", { allowPrivateNetworks: true })
    ).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.metadata_service,
    });
  });

  // The four decoded IPv6 layouts that carry an IPv4 destination are judged by the IPv4 rules.
  it.each([
    ["[::ffff:127.0.0.1]", SsrfRejectionReason.loopback],
    ["[::ffff:7f00:1]", SsrfRejectionReason.loopback],
    ["[::127.0.0.1]", SsrfRejectionReason.loopback],
    ["[64:ff9b::7f00:1]", SsrfRejectionReason.loopback],
    ["[2002:7f00:1::1]", SsrfRejectionReason.loopback],
    ["[::]", SsrfRejectionReason.loopback],
    ["0.0.0.0", SsrfRejectionReason.loopback],
    ["[::ffff:169.254.169.254]", SsrfRejectionReason.metadata_service],
    ["[64:ff9b::a9fe:a9fe]", SsrfRejectionReason.metadata_service],
    ["[::ffff:169.254.1.1]", SsrfRejectionReason.link_local],
    ["[::ffff:10.0.0.1]", SsrfRejectionReason.private_network],
    ["[::ffff:192.168.1.1]", SsrfRejectionReason.private_network],
    ["[2002:c0a8:101::1]", SsrfRejectionReason.private_network],
    ["[::ffff:224.0.0.1]", SsrfRejectionReason.multicast],
    ["0.1.2.3", SsrfRejectionReason.loopback],
    ["[0:0:0:0:0:FFFF:7F00:0001]", SsrfRejectionReason.loopback],
    ["[2002:c0a8:101:1234:5678:9abc:def0:1234]", SsrfRejectionReason.private_network],
  ])("classifies the IPv4 destination carried by %s", async (host, reason) => {
    await expect(validateUpstreamSseUrl(`https://${host}/sse`)).resolves.toEqual({ ok: false, reason });
    expect(mockLookup).not.toHaveBeenCalled();
  });

  it.each(["[::ffff:8.8.8.8]", "[64:ff9b::808:808]", "[2002:808:808::1]", "[2001:4860:4860::8888]"])(
    "accepts the public destination %s",
    async (host) => {
      await expect(validateUpstreamSseUrl(`https://${host}/sse`)).resolves.toEqual({ ok: true });
    }
  );

  it("applies the operator escape hatch to a carried private IPv4, and never to loopback", async () => {
    await expect(
      validateUpstreamSseUrl("https://[::ffff:10.0.0.1]/sse", { allowPrivateNetworks: true })
    ).resolves.toEqual({ ok: true });
    await expect(
      validateUpstreamSseUrl("https://[::ffff:127.0.0.1]/sse", { allowPrivateNetworks: true })
    ).resolves.toEqual({ ok: false, reason: SsrfRejectionReason.loopback });
  });

  it.each([
    ["[::ffff:169.254.1.1]", SsrfRejectionReason.link_local],
    ["[64:ff9b::a9fe:a9fe]", SsrfRejectionReason.metadata_service],
    ["[2002:e000:1::1]", SsrfRejectionReason.multicast],
    ["[::7f00:1]", SsrfRejectionReason.loopback],
  ])("keeps %s refused under the operator escape hatch", async (host, reason) => {
    await expect(
      validateUpstreamSseUrl(`https://${host}/sse`, { allowPrivateNetworks: true })
    ).resolves.toEqual({ ok: false, reason });
  });

  it("accepts a resolved public address in a carried layout", async () => {
    mockLookup.mockResolvedValue([{ address: "::ffff:808:808", family: 6 }] as never);
    await expect(validateUpstreamSseUrl("https://carrier.example/sse")).resolves.toEqual({ ok: true });
  });

  it("classifies a resolved address that carries an IPv4 destination", async () => {
    mockLookup.mockResolvedValue([{ address: "::ffff:7f00:1", family: 6 }] as never);
    await expect(validateUpstreamSseUrl("https://carrier.example/sse")).resolves.toEqual({
      ok: false,
      reason: SsrfRejectionReason.dns_resolved_to_blocked,
    });
  });
});
