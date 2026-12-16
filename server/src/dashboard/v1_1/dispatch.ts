import type { OperatorCredentialInput } from "../../http/operator-credential.js";
/**
 * v1.1 Shared Dispatch Helper (v1.1.2 hotfix)
 *
 * v1.1.1 (PR #82) wired v1.1 routes only into the principal-policy
 * `DashboardApprovalChannel` server. The wrap-auto operator dashboard
 * (`dashboard/server.ts` + `dashboard/api.ts`) is a separate HTTP server
 * shipped without any v1.1 routing, so operators following the wrap-emitted
 * URL hit 404 on `/v1.1`, `/api/hub/*`, and the `/api/identities` alias.
 *
 * This module is a single source of truth for the v1.1 dispatch logic so
 * the two dashboard servers stay in lock-step. Both call `dispatchV11Request`
 * before their legacy route tables; the request-handler signatures of the
 * two servers diverge but the dispatch contract does not.
 *
 * Auth contract (mirrors PR #82's principal-policy implementation):
 *   - `/v1.1` HTML is served unauthenticated; the inline client negotiates
 *     bearer-token / loopback auto-auth on its own.
 *   - `/api/hub/*` and `/api/identities` route through the same `AuthConfig`
 *     contract as the legacy `/api/*` routes.
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import { hostname } from "node:os";
import { basename } from "node:path";

import { handleHubRoute } from "../../hub/api-router.js";
import { handleDashboardV11Route } from "./index.js";
import type { V11Bindings } from "./wiring.js";
import { type AuthConfig } from "../../dashboard/auth-middleware.js";

export interface DispatchV11RequestInputs {
  bindings: V11Bindings;
  /**
   * Bearer token for non-loopback callers. When undefined, the dashboard
   * runs without bearer-token gating (matches v1.0 unauthenticated mode).
   */
  authToken?: OperatorCredentialInput;
  /** When true, loopback (127.0.0.1 / ::1) requests bypass token check. */
  loopbackAutoAuth: boolean;
}

/**
 * Try to handle the request as a v1.1 route. Returns true when the route
 * matched and was served; false to fall through to the legacy route table.
 *
 * The v1.1 HTML at `/v1.1` is intentionally served before the legacy auth
 * gate so the operator can land on the page; the inline client handles its
 * own auth dance via fetch + sessionStorage.
 */
export async function dispatchV11Request(
  inputs: DispatchV11RequestInputs,
  req: IncomingMessage,
  res: ServerResponse,
  url: URL,
  method: string,
): Promise<boolean> {
  const { bindings, authToken, loopbackAutoAuth } = inputs;

  // v1.1 dashboard HTML at `/` (the single default surface), /dashboard, and
  // /v1.1 (and trailing slash). Default-flip (2026-06-30): `/` now serves the
  // v1.1 concierge here. Both production dashboard routers
  // (principal-policy/dashboard.ts and dashboard/api.ts) NO LONGER serve the
  // posture shell at `/`; they let `/` fall through to this helper, while the
  // posture shell is preserved at `/posture` and folded into the concierge (the
  // posture seal expands to full detail; a Posture entry lives in the Verify
  // group). Legacy v1.0 dashboard is preserved at /v1.0 by the legacy route
  // tables in those two routers; /v1.1 continues to serve operator bookmarks.
  if (
    method === "GET" &&
    (url.pathname === "/" ||
      url.pathname === "/dashboard" ||
      url.pathname === "/v1.1" ||
      url.pathname === "/v1.1/")
  ) {
    return handleDashboardV11Route(
      {
        identityId: bindings.identityId,
        fortressId: bindings.fortressId,
        ...(bindings.storagePath ? { tenantName: tenantNameFromStoragePath(bindings.storagePath) } : {}),
      },
      req,
      res,
    );
  }

  // Hub API at /api/hub/*. Same auth contract as legacy /api/*.
  if (url.pathname.startsWith("/api/hub/")) {
    const authConfig: AuthConfig = {
      loopbackAutoAuth,
      ...(authToken !== undefined ? { authToken } : {}),
    };
    return handleHubRoute(
      { authConfig, service: bindings.hubService },
      req,
      res,
    );
  }

  // Finding E alias: /api/identities → /api/hub/agents (back-compat for
  // pre-v1.1 operator scripts). Same auth, same response shape.
  if (method === "GET" && url.pathname === "/api/identities") {
    const authConfig: AuthConfig = {
      loopbackAutoAuth,
      ...(authToken !== undefined ? { authToken } : {}),
    };
    const aliasReq = Object.create(req) as IncomingMessage;
    aliasReq.url = "/api/hub/agents" + url.search;
    return handleHubRoute(
      { authConfig, service: bindings.hubService },
      aliasReq,
      res,
    );
  }

  return false;
}

/**
 * Derive a human-friendly tenant name from the storage path. Uses the
 * directory basename (e.g. ".sanctuary" -> "default", "my-fortress" ->
 * "my-fortress"). Matches the naming convention from `discoverTenants()`
 * in `cli/agents/discover.ts`.
 */
function tenantNameFromStoragePath(storagePath: string): string {
  const name = basename(storagePath);
  if (name === ".sanctuary") {
    const host = (hostname() || "").replace(/\.local$/i, "").trim();
    return host || "This machine";
  }
  return name;
}
