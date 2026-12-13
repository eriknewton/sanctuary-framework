import { type IncomingMessage, type ServerResponse } from "node:http";
import {
  MOBILE_COMPANION_CSP,
  MOBILE_COMPANION_ROUTE_PREFIX,
  MOBILE_COMPANION_SERVICE_WORKER_JS,
  MOBILE_COMPANION_WEBMANIFEST,
  renderMobileCompanionHTML,
} from "../dashboard/mobile.js";
import { getProcessInstance, getProcessSince } from "../dashboard/process-identity.js";
import {
  isStandaloneOptionalPanelPath,
  writeDashboardModeNotServed,
} from "../dashboard/standalone-mode-signal.js";
import { logCaughtError } from "../http/error-envelope.js";
import { isDashboardViewRoute, isOperatorOnlyReadRoute } from "./dashboard-route-policy.js";
import {
  POSTURE_AGENT_PATH_PREFIX,
  POSTURE_API_PREFIX,
  POSTURE_EVIDENCE_PATH
} from "./posture-routes.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned routing handler; admission and lifetime remain with the channel. */
export function handleLegacyRequest(this: DashboardContext, req: IncomingMessage, res: ServerResponse, url: URL, method: string): void {
  // v1.3.0 (XXXXX): /api/health is exempt from auth AND rate limiting.
  // Health checks must always respond so the multi-aggregator health probe
  // pattern (multi-server.ts) and external monitoring work reliably.
  //
  // SECURITY (Delta Review A3 remediation): this probe is UNAUTHENTICATED and
  // unthrottled, so it stays a cheap O(1) liveness answer and MUST NOT carry
  // the evidence-based Castle Wall posture. A prior revision attached the full
  // arm-state object (origin/operator id, verdict counts, enforcement
  // timestamps) here and ran an unbounded audit-log scan + per-entry Ed25519
  // re-verify on every call - that both leaked the detailed posture to any
  // anonymous caller and gave an unauthenticated DoS amplifier. The honest
  // arm-state lives ONLY behind auth: `/api/posture/castle-wall` (checkAuth;
  // the native app reaches it via loopback auto-auth) and the `/v1/status`
  // document (the v1 SESSION_TOKEN ceremony). The native badge sources its
  // arm-state from `/api/posture/castle-wall`, never from this probe. The
  // `{ ok, mode }` shape is the only contract the CLI health probe + external
  // monitors key on.
  if (method === "GET" && url.pathname === "/api/health") {
    // C1 cross-host fleet probe: the `/fleet` switcher is served by ONE host
    // and health-probes the others with `fetch(<remote>/api/health)`. The
    // browser's same-origin policy blocks the response body unless the remote
    // sends `Access-Control-Allow-Origin`, so without this header a reachable
    // remote shows offline (red dot) in the switcher.
    //
    // SCOPE (security): this permissive ACAO is added ONLY to this endpoint,
    // which is the UNAUTHENTICATED, O(1) liveness probe - it returns only
    // `{ ok, mode, instance, since }` (no secrets, no posture, no auth state),
    // so a cross-origin reader learns nothing it could not learn by connecting
    // directly. We reflect the request Origin (falling back to `*`) but NEVER
    // set `Access-Control-Allow-Credentials` here, so no cookie/bearer is ever
    // sent or honored cross-origin (the reflected-origin + credentials combo
    // is the CORS account-takeover pattern, and it is deliberately avoided).
    // No authenticated/protected route carries cross-origin reflection; they
    // keep the same-origin/same-port contract set in handleRequest().
    const healthHeaders: Record<string, string> = {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": req.headers.origin ?? "*",
    };
    res.writeHead(200, healthHeaders);
    // brief D3: `{ ok, mode }` plus the opaque per-process `instance` +
    // `since` restart-detection signal. NO `ready`/`supervisor` here -
    // those would be a co-resident-agent oracle on this unauthenticated
    // probe (brief HIGH-1) and live ONLY on the auth-gated /api/readiness.
    res.end(
      JSON.stringify({
        ok: true,
        mode: "principal-policy",
        instance: getProcessInstance(),
        since: getProcessSince(),
      }),
    );
    return;
  }

  // ── Mobile companion (PWA) — dashboard-fold PR-3 (ratified decision 7) ──
  // Served TOKENLESS before the auth gate, exactly like the concierge SPA
  // and like the wrap surface served it before the fold: the shell carries
  // NO operator data and runs its own client-side auth (the operator token
  // rides only as a bearer header to the EXISTING gated /api routes —
  // /api/pending and the decision routes, both live on this surface since
  // fold PR-2). The service worker is scope-limited to /m/ and never caches
  // /api traffic; headers match the retired wrap route byte-for-byte
  // (strict same-origin CSP, nosniff, no-referrer). See dashboard/mobile.ts
  // for the full security posture. Static views: no rate limit, matching
  // the other HTML view routes.
  if (
    method === "GET" &&
    (url.pathname === MOBILE_COMPANION_ROUTE_PREFIX ||
      url.pathname === `${MOBILE_COMPANION_ROUTE_PREFIX}/`)
  ) {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
      "Content-Security-Policy": MOBILE_COMPANION_CSP,
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "no-referrer",
    });
    res.end(renderMobileCompanionHTML());
    return;
  }
  if (
    method === "GET" &&
    url.pathname === `${MOBILE_COMPANION_ROUTE_PREFIX}/manifest.webmanifest`
  ) {
    res.writeHead(200, {
      "Content-Type": "application/manifest+json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
    });
    res.end(MOBILE_COMPANION_WEBMANIFEST);
    return;
  }
  if (
    method === "GET" &&
    url.pathname === `${MOBILE_COMPANION_ROUTE_PREFIX}/sw.js`
  ) {
    res.writeHead(200, {
      "Content-Type": "text/javascript; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "Service-Worker-Allowed": "/m/",
    });
    res.end(MOBILE_COMPANION_SERVICE_WORKER_JS);
    return;
  }

  // /api/readiness (AUTH-GATED, brief D3): the readiness/supervisor signal
  // lives behind the SAME auth as the other authenticated read routes
  // (checkAuth: bearer token, session, or loopback auto-auth). It reports
  // readiness, never posture - "serving" means unlocked + read surface
  // live, NOT "your agents are protected" (that stays on the evidence-gated
  // /api/posture/castle-wall).
  //
  // `supervisor` reports the REAL bridge state, not a mask. This dashboard
  // CAN run Protect: protect routes through `this.supervisorBridge`
  // (launchProtect), and when that bridge is null Protect fails closed with
  // 503 (see buildV1Bindings). So an absent bridge is not "not applicable"
  // here - it GUARANTEES a 503 - and the honest signal is "unwired", never
  // "n/a". The bridge is wired post-unlock via setSupervisorBridge(); until
  // then "unwired" tells the host app Protect will 503. (setSupervisorBridge
  // is not called in production yet, so today this honestly reports
  // "unwired".)
  if (method === "GET" && url.pathname === "/api/readiness") {
    if (!this.checkRateLimit(req, res, "general")) return;
    if (!this.checkAuth(req, url, res, { allowSession: true })) return;
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    res.end(
      JSON.stringify({
        ready: this.identityManager ? "serving" : "locked",
        supervisor: "unwired",
      }),
    );
    return;
  }

  // Slice 2 (park-not-exit): in-process unlock door. POST /api/unlock takes
  // an operator credential, re-runs establishMaster, and (on success) wires
  // the unlocked deps so readiness flips locked -> serving with NO restart.
  //
  // CUSTODY CARVE-OUT (the new attack surface): this is the strictest auth
  // option. It REQUIRES the operator bearer token EVEN ON LOOPBACK
  // (`requireToken: true`), exactly like the Tier-1 approval-decision routes.
  // A co-resident agent sharing the loopback interface holds no proxy for
  // operator identity, so loopback auto-auth is explicitly suppressed here:
  // the agent cannot self-unlock the fortress by POSTing a guessed/known
  // credential from localhost. It is registered in the `decisions` rate-limit
  // class, but note that `checkRateLimit` short-circuits `return true` for
  // loopback callers (operator-local tooling must never 429), so loopback
  // unlock attempts are NOT actually rate-limited; the rate limit only bites
  // remote callers. Credential brute-force on loopback is instead bounded by
  // the deliberately-slow Argon2id KDF inside establishMaster (each attempt
  // pays the full key-derivation cost), and the operator bearer token is
  // STILL required even on loopback (the custody carve-out above). It returns
  // GENERIC errors (no oracle about which rule/tier failed; invariant 7) and
  // serves NO protected state until a CORRECT unlock. It NEVER auto-generates
  // a weaker credential and NEVER weakens establishMaster (the handler calls
  // the same establishMaster the boot path calls).
  if (method === "POST" && url.pathname === "/api/unlock") {
    if (!this.checkRateLimit(req, res, "decisions")) return;
    if (!this.checkAuth(req, url, res, { requireToken: true })) return;
    this.handleUnlockRequest(req, res);
    return;
  }

  // SEC-012: Session exchange does its own auth (header-only) - let it through before checkAuth
  if (method === "POST" && url.pathname === "/auth/session") {
    if (!this.checkRateLimit(req, res, "general")) return;
    try {
      this.handleSessionExchange(req, res);
    } catch {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Internal server error" }));
    }
    return;
  }

  // For GET /v1.0: serve login page if not authenticated (instead of JSON 401).
  // Root now serves the posture shell; /dashboard and /v1.1 remain v1.1 SPA
  // aliases. The legacy four-panel dashboard moved to /v1.0; the login page
  // mirrors that move so unauthenticated requests at /v1.0 still hit the
  // legacy login flow.
  if (method === "GET" && (url.pathname === "/v1.0" || url.pathname === "/classic") && this.credential) {
    if (!this.isAuthenticated(req, url)) {
      // Login page is a view - no rate limit (auth brute force is gated on /auth/session).
      this.serveLoginPage(res);
      return;
    }
  }

  // Authenticate all other non-OPTIONS requests.
  //
  // SECURITY (default-deny on mutation): ANY non-GET method requires the
  // operator bearer token even on loopback. A co-resident agent sharing
  // loopback must not be able to release Tier-1 approvals or mutate operator
  // configuration with a short-lived session, cookie, or mere network
  // position.
  //
  // The GET branch carries ONE extra restriction: the OPERATOR-ONLY read
  // routes (see {@link isOperatorOnlyReadRoute}) refuse loopback auto-auth,
  // so a co-resident process cannot read the fleet roster, the template
  // registry, or the fleet licensing/capacity posture by network position
  // alone. Every operator-derived credential (bearer, ?session=, cookie)
  // still passes, and auto-auth is untouched on every other route.
  const requiresOperatorBearer =
    method !== "GET" &&
    method !== "HEAD";
  const authOptions = requiresOperatorBearer
    ? { requireToken: true }
    : {
      allowSession: true,
      denyLoopbackAutoAuth: isOperatorOnlyReadRoute(
        method,
        url.pathname,
      ),
    };
  const authAdmission = this.resolveAuthAdmission(req, url, authOptions);
  if (authAdmission === null) {
    this.denyAuth(res);
    return;
  }

  // Sovereignty Posture Dashboard: the authenticated posture surface, namely
  // the per-agent drill-down HTML at `/posture/agent/:id` and the JSON gap
  // endpoints at `/api/posture/*`. Dispatched AFTER checkAuth (same gate as
  // `/api/audit-log`) and before the legacy route table. The dispatch is
  // async; when it serves the request it returns true, otherwise we fall
  // through to the legacy table below.
  //
  // NOTE (root-flip): the `/posture` HOME HTML is NOT served here. `GET /`
  // and `GET /posture` are intercepted earlier by `dispatchRootPosture`
  // (BEFORE checkAuth) and serve the one unauthenticated static shell, and
  // `handlePostureRoute` no longer carries a `/posture` HTML branch. So
  // `POSTURE_HOME_PATH` is intentionally absent from the condition below.
  if (
    url.pathname.startsWith(POSTURE_AGENT_PATH_PREFIX) ||
    // Phase 2: the Evidence View HTML shell is served by the posture router
    // AFTER checkAuth (same gate), so it gets the same auth model as the
    // per-agent drill-down and the JSON endpoints.
    url.pathname === POSTURE_EVIDENCE_PATH ||
    url.pathname === "/api/sovereignty" ||
    url.pathname === POSTURE_API_PREFIX ||
    url.pathname.startsWith(`${POSTURE_API_PREFIX}/`)
  ) {
    // JSON posture routes get the general rate limit; the HTML view is
    // exempt (it is a dashboard view route, like `/` and `/fortress`).
    if (!isDashboardViewRoute(method, url.pathname)) {
      if (!this.checkRateLimit(req, res, "general")) return;
    }
    this.dispatchPosture(req, res, url, method)
      .then((handled) => {
        if (handled) return;
        if (!res.headersSent) {
          res.writeHead(404, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Not found" }));
        }
      })
      .catch(() => {
        if (!res.headersSent) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Internal server error" }));
        }
      });
    return;
  }

  // Rate limiting: apply general limit to authenticated API requests only.
  // HTML view routes (`/`, `/dashboard`, `/fortress`) and the long-lived SSE
  // streams (`/events`, `/api/stream`) are exempt - operator page loads and browser
  // refreshes must never 429. Decision endpoints (approve/deny) and the
  // session-exchange endpoint keep their own stricter limits below.
  if (!isDashboardViewRoute(method, url.pathname)) {
    if (!this.checkRateLimit(req, res, "general")) return;
  }

  // Standalone dashboards do not construct the unified-inbox, auto-trigger,
  // honeypot management, or Sentinel dispatch runtimes here. These exact v1.1 panel reads must
  // get a positive mode signal, not a bare 404, so the client can say the
  // panel is unavailable in standalone mode without offering a futile Retry.
  // SECURITY: this mode signal is intentionally AFTER the shared auth
  // admission and general rate limiter above; otherwise an anonymous caller
  // could distinguish standalone from hosted mode before proving operator
  // access. Path set must match STANDALONE_OPTIONAL_PANEL_PATHS in
  // server/src/dashboard/standalone-mode-signal.ts.
  if (
    this._standaloneMode &&
    method === "GET" &&
    isStandaloneOptionalPanelPath(url.pathname)
  ) {
    writeDashboardModeNotServed(res, "standalone");
    return;
  }

  try {
    if (method === "GET" && url.pathname === "/fleet") {
      this.serveFleetSwitcher(res);
    } else if (method === "GET" && url.pathname === "/fortress") {
      this.serveFortressView(res);
    } else if (method === "GET" && url.pathname === "/v1.0") {
      this.serveDashboard(res);
    } else if (method === "GET" && url.pathname === "/classic") {
      this.serveDashboard(res);
    } else if (method === "GET" && url.pathname === "/api/stream") {
      this.handleDashboardStream(req, res, authAdmission);
    } else if (method === "GET" && url.pathname === "/events") {
      this.handleSSE(req, res, authAdmission);
    } else if (method === "GET" && url.pathname === "/api/status") {
      void this.handleStatus(res).catch(error => {
        logCaughtError(error, { route: "/api/status", operation: "get_status" });
        if (!res.headersSent) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "Internal server error" }));
        }
      });
    } else if (method === "GET" && url.pathname === "/api/snapshot") {
      // v1.3.3 fix (F-1.3.2-N-002): the standalone dashboard served its
      // HTTP surface through this legacy route table, which never
      // registered /api/snapshot; the route only existed in the
      // co-located server (dashboard/api.ts). Direct curl hits and any
      // client following the documented snapshot endpoint got a 404 in
      // standalone mode. Serve the same ProtectionSnapshot shape here,
      // built from the dependencies this channel already holds.
      this.handleSnapshot(res, authAdmission);
    } else if (method === "GET" && url.pathname === "/api/pending") {
      // The operator's approval queue. Requires an operator-derived
      // credential (bearer, or a session/cookie minted from it); loopback
      // position alone is refused, because a co-resident agent uid holds it
      // too. See isApprovalQueueReadRoute for why this one needed a paired
      // client change before it could be gated.
      // Must match request in cli/dashboard-service.ts: this operator-only bearer read creates no browser session.
      this.handlePendingList(res);
    } else if (
      method === "POST" &&
      /^\/api\/approvals\/[^/]+\/(allow|deny)$/.test(url.pathname)
    ) {
      // Dashboard-fold PR-2 (ratified decision 4): the wrap dashboard's
      // approval wire shape, aliased onto A's decision handler so existing
      // clients (mobile PWA `/m`, wrap-surface tooling) keep working.
      // `allow` maps to `approve`; the id segment is percent-decoded exactly
      // as the wrap surface decoded it. Auth: the shared default-deny
      // non-GET gate above already required the operator bearer token
      // (never session/loopback), matching /api/approve/:id; decisions get
      // the same tighter rate limit. Approvals are LIVE here (decision 3):
      // this resolves the real pending map, not a read-only stub.
      if (!this.checkRateLimit(req, res, "decisions")) return;
      const aliasMatch =
        /^\/api\/approvals\/([^/]+)\/(allow|deny)$/.exec(url.pathname)!;
      const id = decodeURIComponent(aliasMatch[1]!);
      this.handleDecision(
        id,
        aliasMatch[2] === "allow" ? "approve" : "deny",
        res,
      );
    } else if (method === "GET" && url.pathname === "/api/audit-log") {
      this.handleAuditLog(url, res);
    } else if (method === "GET" && url.pathname === "/api/fleet/roster") {
      void this.handleFleetRosterRead(res);
    } else if (method === "GET" && url.pathname === "/api/identity") {
      this.handleIdentity(res);
    } else if (method === "GET" && url.pathname === "/api/sovereignty-profile") {
      this.handleSovereigntyProfileGet(res);
    } else if (method === "POST" && url.pathname === "/api/sovereignty-profile") {
      this.handleSovereigntyProfileUpdate(req, res);
    } else if (method === "GET" && url.pathname === "/api/proxy/servers") {
      this.handleProxyServers(res);
    } else if (method === "POST" && url.pathname === "/api/proxy/servers") {
      this.handleProxyServersUpdate(req, res);
    } else if (method === "POST" && url.pathname.startsWith("/api/approve/")) {
      // Decision endpoints get an additional tighter rate limit
      if (!this.checkRateLimit(req, res, "decisions")) return;
      const id = url.pathname.slice("/api/approve/".length);
      this.handleDecision(id, "approve", res);
    } else if (method === "POST" && url.pathname.startsWith("/api/deny/")) {
      // Decision endpoints get an additional tighter rate limit
      if (!this.checkRateLimit(req, res, "decisions")) return;
      const id = url.pathname.slice("/api/deny/".length);
      this.handleDecision(id, "deny", res);
    } else {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
    }
  } catch {
    res.writeHead(500, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Internal server error" }));
  }
}
