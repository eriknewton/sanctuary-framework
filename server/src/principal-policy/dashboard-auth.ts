import { randomBytes } from "node:crypto";
import { type IncomingMessage, type ServerResponse } from "node:http";
import { DashboardAuthAdmission, MAX_RATE_LIMIT_ENTRIES, MAX_SESSIONS, RATE_LIMIT_DECISIONS, RATE_LIMIT_FEDERATION_PEER, RATE_LIMIT_GENERAL, RATE_LIMIT_WINDOW_MS, RateLimitClass } from "./dashboard-contracts.js";
import { ipv6Slash64Prefix } from "./dashboard-route-policy.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function denyAuth(this: DashboardContext, res: ServerResponse): false {
  res.writeHead(401, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ error: "unauthorized" }));
  return false;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function hasOperatorBearer(this: DashboardContext, req: IncomingMessage): boolean {
  const authHeader = req.headers.authorization;
  const parts = authHeader?.split(" ");
  return (
    !!this.credential &&
    parts?.length === 2 &&
    parts[0] === "Bearer" &&
    this.credential.matches(parts[1]!)
  );
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function resolveAuthAdmission(this: DashboardContext, req: IncomingMessage, url: URL, opts?: {
  requireToken?: boolean;
  allowSession?: boolean;
  denyLoopbackAutoAuth?: boolean;
}): DashboardAuthAdmission | null {
  const hasValidBearer = this.hasOperatorBearer(req);

  if (opts?.requireToken) {
    return hasValidBearer ? "operator_credential" : null;
  }

  if (!this.credential) return "auth_disabled"; // Auth disabled for non-strict routes.

  // Check operator-derived credentials before loopback position so a valid
  // bearer/session on localhost keeps the full operator document.
  if (hasValidBearer) {
    return "operator_credential";
  }

  // SEC-012: Check ?session= query parameter for short-lived session tokens.
  // This replaces the old ?token= query parameter that exposed the long-lived
  // token, but only safe read/SSE routes opt into this branch.
  if (opts?.allowSession) {
    const sessionId = url.searchParams.get("session");
    if (sessionId && this.validateSession(sessionId)) {
      return "operator_credential";
    }

    // Check sanctuary_session cookie (set by login page flow)
    const cookieSession = this.parseCookie(req, "sanctuary_session");
    if (cookieSession && this.validateSession(cookieSession)) {
      return "operator_credential";
    }
  }

  // v0.10.2: loopback auto-auth - see _autoAuthLocalhost comment. Strict
  // routes return above before this shortcut, so loopback can never release
  // a Tier-1 decision or mutate operator state by network position alone.
  // The OPERATOR-ONLY read routes opt out via `denyLoopbackAutoAuth`
  // (decision 2: the retired wrap surface's tokenless fail-open reads do NOT
  // carry over), and fall through to the operator-derived credential checks
  // below.
  if (
    !opts?.denyLoopbackAutoAuth &&
    this._autoAuthLocalhost &&
    this.isLoopbackRequest(req)
  ) {
    return "loopback_position";
  }

  // SEC-012: Long-lived token in ?token= query parameter is explicitly REJECTED.
  // This was the vulnerability - tokens in URLs leak to logs, history, and Referer headers.

  // For GET / requests from browsers, serve login page instead of JSON 401
  // (checked in handleRequest before checkAuth is called for this path)
  return null;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function checkAuth(this: DashboardContext, req: IncomingMessage, url: URL, res: ServerResponse, opts?: {
  requireToken?: boolean;
  allowSession?: boolean;
  denyLoopbackAutoAuth?: boolean;
}): boolean {
  return this.resolveAuthAdmission(req, url, opts) !== null || this.denyAuth(res);
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function isAuthenticated(this: DashboardContext, req: IncomingMessage, url: URL): boolean {
  if (!this.credential) return true;

  // v0.10.2: loopback auto-auth mirrors checkAuth so GET / serves the
  // dashboard HTML instead of the login page for localhost callers.
  if (this._autoAuthLocalhost && this.isLoopbackRequest(req)) {
    return true;
  }

  const authHeader = req.headers.authorization;
  if (authHeader) {
    const parts = authHeader.split(" ");
    if (
      parts.length === 2 &&
      parts[0] === "Bearer" &&
      this.credential.matches(parts[1]!)
    ) {
      return true;
    }
  }

  const sessionId = url.searchParams.get("session");
  if (sessionId && this.validateSession(sessionId)) return true;

  const cookieSession = this.parseCookie(req, "sanctuary_session");
  if (cookieSession && this.validateSession(cookieSession)) return true;

  return false;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function parseCookie(this: DashboardContext, req: IncomingMessage, name: string): string | null {
  const header = req.headers.cookie;
  if (!header) return null;
  for (const part of header.split(";")) {
    const [key, ...rest] = part.split("=");
    if (key?.trim() === name) {
      return rest.join("=").trim();
    }
  }
  return null;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function createSession(this: DashboardContext): string {
  // Enforce max sessions to prevent memory exhaustion
  if (this.sessions.size >= MAX_SESSIONS) {
    this.cleanupSessions();
    // If still at limit after cleanup, evict the oldest session
    if (this.sessions.size >= MAX_SESSIONS) {
      const oldest = [...this.sessions.entries()].sort(
        (a, b) => a[1].created_at - b[1].created_at
      )[0];
      if (oldest) this.sessions.delete(oldest[0]);
    }
  }

  const id = randomBytes(32).toString("hex");
  const now = Date.now();
  this.sessions.set(id, {
    id,
    created_at: now,
    expires_at: now + this.sessionTTLMs,
  });
  return id;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function validateSession(this: DashboardContext, sessionId: string): boolean {
  const session = this.sessions.get(sessionId);
  if (!session) return false;
  if (Date.now() > session.expires_at) {
    this.sessions.delete(sessionId);
    return false;
  }
  return true;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function cleanupSessions(this: DashboardContext): void {
  const now = Date.now();
  for (const [id, session] of this.sessions) {
    if (now > session.expires_at) {
      this.sessions.delete(id);
    }
  }
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function getRemoteAddr(this: DashboardContext, req: IncomingMessage): string {
  const addr = req.socket.remoteAddress ?? "unknown";
  // Normalize ::ffff:127.0.0.1 → 127.0.0.1
  return addr.startsWith("::ffff:") ? addr.slice(7) : addr;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function rateLimitKey(this: DashboardContext, addr: string, aggregateIpv6: boolean): string {
  if (!aggregateIpv6) return addr;
  return ipv6Slash64Prefix(addr) ?? addr;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function isLoopbackAddr(this: DashboardContext, addr: string): boolean {
  return addr === "127.0.0.1" || addr === "::1";
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function rateLimitPolicy(this: DashboardContext, type: RateLimitClass): {
  limit: number;
  exemptLoopback: boolean;
  aggregateIpv6: boolean;
} {
  switch (type) {
    case "decisions":
      return { limit: RATE_LIMIT_DECISIONS, exemptLoopback: true, aggregateIpv6: false };
    case "federation_peer":
      return {
        limit: RATE_LIMIT_FEDERATION_PEER,
        exemptLoopback: false,
        aggregateIpv6: true,
      };
    case "general":
    default:
      return { limit: RATE_LIMIT_GENERAL, exemptLoopback: true, aggregateIpv6: false };
  }
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function checkRateLimit(this: DashboardContext, req: IncomingMessage, res: ServerResponse, type: RateLimitClass): boolean {
  const { limit, exemptLoopback, aggregateIpv6 } = this.rateLimitPolicy(type);
  const addr = this.getRemoteAddr(req);

  // Loopback exemption is per-class: dashboard/browser classes keep it; the
  // federation peer class drops it (a tunneled remote peer can present as
  // loopback, and the exemption is itself a probing asymmetry).
  if (exemptLoopback && this.isLoopbackAddr(addr)) return true;

  const key = this.rateLimitKey(addr, aggregateIpv6);
  const now = Date.now();
  const windowStart = now - RATE_LIMIT_WINDOW_MS;

  // Get or create entry for this key
  let entry = this.rateLimits.get(key);
  if (!entry) {
    // Cap the tracking map to prevent memory exhaustion
    if (this.rateLimits.size >= MAX_RATE_LIMIT_ENTRIES) {
      this.pruneRateLimits(now);
    }
    entry = { general: [], decisions: [], federation_peer: [] };
    this.rateLimits.set(key, entry);
  }

  // Prune old timestamps from the window
  entry.general = entry.general.filter(t => t > windowStart);
  entry.decisions = entry.decisions.filter(t => t > windowStart);
  entry.federation_peer = entry.federation_peer.filter(t => t > windowStart);

  const timestamps = entry[type];

  if (timestamps.length >= limit) {
    const retryAfter = Math.ceil((timestamps[0]! + RATE_LIMIT_WINDOW_MS - now) / 1000);
    res.writeHead(429, {
      "Content-Type": "application/json",
      "Retry-After": String(Math.max(1, retryAfter)),
    });
    res.end(JSON.stringify({
      error: "Rate limit exceeded",
      retry_after_seconds: Math.max(1, retryAfter),
    }));
    return false;
  }

  timestamps.push(now);
  return true;
}

/** Channel-owned auth handler; admission and lifetime remain with the channel. */
export function pruneRateLimits(this: DashboardContext, now: number): void {
  const windowStart = now - RATE_LIMIT_WINDOW_MS;
  for (const [addr, entry] of this.rateLimits) {
    const hasRecent =
      entry.general.some(t => t > windowStart) ||
      entry.decisions.some(t => t > windowStart) ||
      entry.federation_peer.some(t => t > windowStart);
    if (!hasRecent) {
      this.rateLimits.delete(addr);
    }
  }
}
