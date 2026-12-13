import { type IncomingMessage, type ServerResponse } from "node:http";
import { UnlockCredential } from "./dashboard-contracts.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned session handler; admission and lifetime remain with the channel. */
export function handleSessionExchange(this: DashboardContext, req: IncomingMessage, res: ServerResponse): void {
  if (!this.credential) {
    // Auth disabled - sessions not needed
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ session_id: "no-auth" }));
    return;
  }

  // Only accept the long-lived token via Authorization header - NEVER from URL.
  //
  // SECURITY (invariant 7, no auth oracle): a MISSING Authorization header and
  // a PRESENT-but-WRONG bearer return a BYTE-IDENTICAL generic 401. The prior
  // split ("Authorization header required" vs "Invalid bearer token") was an
  // oracle that told an unauthenticated caller whether it had supplied a
  // header at all - a distinction a co-resident agent could probe. Both
  // failure modes now collapse to the same generic body, matching the generic
  // posture elsewhere in this file (checkAuth -> "unauthorized"; unlock ->
  // "unlock failed"). The response is sent constant-shape regardless of which
  // sub-check failed.
  const authHeader = req.headers.authorization;
  const parts = authHeader?.split(" ");
  const hasValidBearer =
    parts?.length === 2 &&
    parts[0] === "Bearer" &&
    this.credential.matches(parts[1]!);
  if (!hasValidBearer) {
    res.writeHead(401, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "authentication required" }));
    return;
  }

  const sessionId = this.createSession();
  const ttlSeconds = Math.floor(this.sessionTTLMs / 1000);
  // SameSite=Lax (not Strict): the Fleet Switcher is served by ONE host but
  // its "Open Console" links navigate the SAME TAB to a DIFFERENT host's
  // dashboard root. Under SameSite=Strict the browser withholds the session
  // cookie on that cross-site top-level navigation, so a remote console the
  // operator already authenticated re-prompts for the token on every visit
  // even while the session is still valid (the C1 re-auth defect). Lax sends
  // the cookie on top-level GET navigations (the Open Console click, a typed
  // URL, a reload) so a still-valid session is reused without re-prompting.
  //
  // This does NOT weaken auth: Lax still withholds the cookie on cross-site
  // SUBREQUESTS and cross-site POSTs, so the approval-decision routes
  // (POST /api/approve/:id, /api/deny/:id) remain CSRF-safe — a cross-origin
  // page cannot drive a state-changing decision off this cookie. A request
  // with no valid token AND no valid session still gets the login page / 401
  // (isAuthenticated / checkAuth are unchanged); only a genuinely-valid,
  // unexpired session is reused. The TTL is unchanged — we reuse the existing
  // session, we do not lengthen it.
  res.writeHead(200, {
    "Content-Type": "application/json",
    "Set-Cookie": `sanctuary_session=${sessionId}; Path=/; SameSite=Lax; Max-Age=${ttlSeconds}`,
  });
  res.end(JSON.stringify({
    session_id: sessionId,
    expires_in_seconds: ttlSeconds,
  }));
}

/** Channel-owned session handler; admission and lifetime remain with the channel. */
export function handleUnlockRequest(this: DashboardContext, req: IncomingMessage, res: ServerResponse): void {
  if (!this.unlockHandler) {
    // Park not enabled on this dashboard: no unlock door exists. Generic 404
    // so the absence of the door is not itself a state oracle.
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
    return;
  }
  if (!this._parked) {
    // Already unlocked (or never parked): nothing to do. Generic 409.
    res.writeHead(409, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Already unlocked" }));
    return;
  }

  let body = "";
  let destroyed = false;
  req.on("data", (chunk: Buffer) => {
    body += chunk.toString();
    // Size limit: 8KB is ample for a passphrase / recovery key.
    if (body.length > 8192) {
      destroyed = true;
      res.writeHead(413, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Request body too large" }));
      req.destroy();
    }
  });
  req.on("end", async () => {
    if (destroyed) return;
    let credential: UnlockCredential;
    try {
      const parsed = JSON.parse(body) as Record<string, unknown>;
      const passphrase = parsed.passphrase;
      const recoveryKey = parsed.recovery_key ?? parsed.recoveryKey;
      if (typeof passphrase === "string" && passphrase.length > 0) {
        credential = { passphrase };
      } else if (typeof recoveryKey === "string" && recoveryKey.length > 0) {
        credential = { recoveryKey };
      } else {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(
          JSON.stringify({
            error: "Provide a passphrase or recovery_key",
          }),
        );
        return;
      }
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid JSON body" }));
      return;
    }

    // Re-check the handler/park state inside the async tail: a concurrent
    // unlock could have flipped us out of parked while the body streamed.
    if (!this.unlockHandler || !this._parked) {
      res.writeHead(409, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Already unlocked" }));
      return;
    }

    let unlocked: boolean;
    try {
      unlocked = await this.unlockHandler(credential);
    } catch {
      // A handler-internal failure (wrong-key throw, wiring error) must not
      // leak detail; the handler owns any shutdown it requires. Generic failure.
      unlocked = false;
    }

    if (unlocked) {
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      res.end(JSON.stringify({ unlocked: true }));
      return;
    }
    // Generic, no oracle: the process stays parked, fail-closed.
    res.writeHead(401, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    // Must match unlockService in cli/dashboard-service.ts: generic refusal reveals no custody detail.
    res.end(JSON.stringify({ error: "Unlock failed" }));
  });
}
