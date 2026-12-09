import { DecisionNotAppliedError, DECISION_NOT_APPLIED_MESSAGES } from "../principal-policy/decision-audit.js";
/**
 * Sanctuary v1.1. Operator Hub API Router
 *
 * HTTP route surface for the v1.1 operator hub. Mirrors the v1.0 console
 * router shape so dashboard glue (Prompt 8) can wire either endpoint set
 * with the same machinery.
 *
 * Auth invariant:
 * Every route runs through the existing `authMiddleware` from
 * `server/src/console/auth-middleware.ts`. No new auth path is introduced
 * here. Loopback auto-auth + bearer-token gating come from the same
 * implementation as the v1.0 console.
 *
 * Local-only invariant:
 * Routes reject query parameters and body fields that would extend hub
 * behavior across fortress boundaries (e.g., `fortress_id`, `peer_id`).
 * v1.3 federation introduces a separate surface.
 */

import { parseIsoInstantWithOffset } from "../core/time.js";
import type { HubExportDeliveryReceiver, HubOneTimeExport } from "./types.js";
import type { IncomingMessage, ServerResponse } from "node:http";

import {
  authMiddleware,
  resolveAuthAdmission,
  type AuthConfig,
} from "../console/auth-middleware.js";
import {
  redactApprovalPendingItemsForPositionOnly,
  redactPanelPendingApprovalsForPositionOnly,
} from "../dashboard/pending-redaction.js";
import {
  logCaughtError,
  publicCodeForStatus,
  sendCaughtError,
} from "../http/error-envelope.js";

import type { LocalHarnessKind } from "../contracts/v1.1/local-agent-records.js";
import { effectiveLivenessStatus } from "../contracts/v1.1/liveness.js";
import {
  HUB_AGENT_CONTROL_ACTIONS,
  HUB_API_PREFIX,
  HUB_AGENTS_DEFAULT_LIMIT,
  HUB_AGENTS_MAX_LIMIT,
  HUB_CHAT_MESSAGE_MAX_CHARS,
  HUB_CHAT_THREADS_DEFAULT_LIMIT,
  HUB_CHAT_THREADS_MAX_LIMIT,
  HUB_CHAT_TURNS_DEFAULT_LIMIT,
  HUB_CHAT_TURNS_MAX_LIMIT,
  HUB_FORTRESS_AGENT_ID_SENTINEL,
  HUB_INBOX_ACTIONS,
  HUB_INBOX_DEFAULT_LIMIT,
  HUB_INBOX_MAX_LIMIT,
  HUB_MAX_REQUEST_BODY_BYTES,
  HUB_ROUTES,
  type HubAgentControlAction,
  type HubInboxAction,
} from "./constants.js";
import {
  HubCapabilityError,
  HubApprovalRefusalError,
  HubError,
  HubLocalOnlyError,
  HubValidationError,
} from "./errors.js";
import type { HubService } from "./hub-service.js";
import {
  TASK_STATUSES,
  type TaskStatus,
} from "../operational/task-coordination/index.js";

export interface HubRouterDeps {
  authConfig: AuthConfig;
  service: HubService;
}

function writeJSON(
  res: ServerResponse,
  status: number,
  payload: unknown,
): void {
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
  });
  res.end(JSON.stringify(payload));
}

async function readJSONBody<T = Record<string, unknown>>(
  req: IncomingMessage,
): Promise<T> {
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    const buf = chunk as Buffer;
    size += buf.length;
    if (size > HUB_MAX_REQUEST_BODY_BYTES) {
      throw new HubValidationError("request body too large");
    }
    chunks.push(buf);
  }
  const body = Buffer.concat(chunks).toString("utf-8");
  if (!body) return {} as T;
  try {
    return JSON.parse(body) as T;
  } catch {
    throw new HubValidationError("request body is not valid JSON");
  }
}

function parseLimit(
  raw: string | null,
  defaultValue: number,
  max: number,
): number {
  if (raw === null || raw === "") return defaultValue;
  const parsed = Number.parseInt(raw, 10);
  if (Number.isNaN(parsed) || parsed < 0) {
    throw new HubValidationError("limit must be a non-negative integer");
  }
  return Math.min(parsed, max);
}

function rejectCrossFortressParams(url: URL): void {
  for (const reserved of ["fortress_id", "peer_id", "remote_fortress_id"]) {
    if (url.searchParams.has(reserved)) {
      throw new HubLocalOnlyError(
        `query parameter '${reserved}' is not supported at v1.1 (cross-fortress reach)`,
      );
    }
  }
}

/**
 * Rebuild a failed approve as a status-only error: the message, stack and cause of the failing phase never reach the
 * caught-error log, because a phase that ran after the mint can carry the one-time re-key key in any of them.
 */
function scrubbedDecisionError(error: unknown): HubError {
  const status = error instanceof HubError ? error.statusCode : 500;
  const scrubbed = new HubError("inbox decision failed", status, "inbox decision failed");
  scrubbed.stack = `${scrubbed.name}: ${scrubbed.message}`;
  return scrubbed;
}

const LIFT_REFUSAL_STATUS = 422; // HTTP Unprocessable Content: the approval cannot be applied.
// Only these exact stored-category/class/status/field tuples authorize disclosure; exception properties never supply output.
// Must match api() detail precedence and decisionOutcomeFromError in server/src/dashboard/v1_1/client.ts.
const APPROVED_LIFT_REFUSALS = new Map([
  // Suffix must match assertCapability and enqueueTier1ControlAction in server/src/hub/hub-service.ts.
  // It must also match liftLockdown in server/src/dashboard/v1_1/castle-wall-agent-controller.ts.
  ["agent_control_lockdown_lift_unsupported_not_locked_down", { reason: "agent_control_lockdown_lift_unsupported_not_locked_down", detail: "capability not supported: agent_control_lockdown_lift_unsupported_not_locked_down" }],
  // Suffix must match liftLockdown in server/src/dashboard/v1_1/castle-wall-agent-controller.ts.
  ["lockdown_lift_no_snapshot", { reason: "lockdown_lift_no_snapshot", detail: "capability not supported: lockdown_lift_no_snapshot" }],
]);

/** Read-only runtime tuples for full-set parity checks without exposing the router's mutable Map. */
export const APPROVED_LIFT_REFUSALS_VIEW = Object.freeze(Object.fromEntries(
  Array.from(APPROVED_LIFT_REFUSALS, ([reason, entry]) => [reason, Object.freeze({ ...entry })]),
));

function approvedLiftRefusal(category: string | undefined, error: unknown): HubCapabilityError | undefined {
  if (category !== "lockdown_lift" || !(error instanceof HubCapabilityError) ||
      Object.getPrototypeOf(error) !== HubCapabilityError.prototype || error.statusCode !== LIFT_REFUSAL_STATUS) return;
  const allowed = APPROVED_LIFT_REFUSALS.get(error.reasonCode);
  if (allowed === undefined || error.message !== allowed.detail || error.publicDetail !== allowed.detail) return;
  // Rebuild from router-owned constants so stack, cause, name and arbitrary properties cannot cross either output channel.
  const canonical = new HubCapabilityError(allowed.reason);
  canonical.stack = `${canonical.name}: ${allowed.detail}`;
  return canonical;
}

function handleError(
  res: ServerResponse,
  err: unknown,
  opts: { operation: string; suppressPublicDetail?: boolean },
): void {
  if (err instanceof HubError) {
    if (opts.suppressPublicDetail === true) {
      sendCaughtError(res, err.statusCode, publicCodeForStatus(err.statusCode), err, {
        route: "hub",
        operation: opts.operation,
      });
      return;
    }
    writeJSON(res, err.statusCode, {
      ok: false,
      error: err.name,
      detail: err.publicDetail,
    });
    return;
  }
  sendCaughtError(res, 500, "internal_error", err, {
    route: "hub",
    operation: opts.operation,
  });
}

/**
 * Match `/api/hub/agents/<id>/<action>` and `/api/hub/agents/<id>` patterns.
 * Returns null if no match.
 */
function matchAgentRoute(path: string): {
  agentId: string;
  remainder: string | null;
} | null {
  const prefix = `${HUB_API_PREFIX}/agents/`;
  if (!path.startsWith(prefix)) return null;
  const rest = path.slice(prefix.length);
  if (rest.length === 0) return null;
  const slash = rest.indexOf("/");
  if (slash === -1) {
    return { agentId: decodeURIComponent(rest), remainder: null };
  }
  return {
    agentId: decodeURIComponent(rest.slice(0, slash)),
    remainder: rest.slice(slash + 1),
  };
}

/**
 * Pull a non-empty chat message body out of a request body. Throws
 * HubValidationError when the body is missing, the wrong type, or
 * exceeds the per-message length cap.
 */
function checkChatMessage(value: unknown): string {
  if (typeof value !== "string") {
    throw new HubValidationError("message must be a string");
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new HubValidationError("message must not be empty");
  }
  if (trimmed.length > HUB_CHAT_MESSAGE_MAX_CHARS) {
    throw new HubValidationError(
      `message exceeds ${HUB_CHAT_MESSAGE_MAX_CHARS}-character cap`,
    );
  }
  return trimmed;
}

/**
 * Match `/api/hub/chat/concierge/threads/<thread_id>` (WP-V1.3-9 Tau-1).
 * Returns null if the path does not match the expected shape, including
 * a missing or empty thread_id.
 */
function matchConciergeThreadRoute(
  path: string,
): { threadId: string } | null {
  const prefix = `${HUB_API_PREFIX}/chat/concierge/threads/`;
  if (!path.startsWith(prefix)) return null;
  const rest = path.slice(prefix.length);
  if (rest.length === 0 || rest.includes("/")) return null;
  const decoded = decodeURIComponent(rest);
  if (decoded.length === 0) return null;
  return { threadId: decoded };
}

/**
 * Parse the optional `?since=N` query param for the concierge memory
 * read route. Throws HubValidationError on a non-integer / negative
 * value; returns undefined when absent.
 */
function parseSince(raw: string | null): number | undefined {
  if (raw === null || raw === "") return undefined;
  const parsed = Number.parseInt(raw, 10);
  if (Number.isNaN(parsed) || parsed < 0) {
    throw new HubValidationError("since must be a non-negative integer");
  }
  return parsed;
}

/**
 * Match `/api/hub/inbox/<id>/<action>` pattern.
 */
function matchInboxRoute(path: string): {
  itemId: string;
  action: string;
} | null {
  const prefix = `${HUB_API_PREFIX}/inbox/`;
  if (!path.startsWith(prefix)) return null;
  const rest = path.slice(prefix.length);
  const parts = rest.split("/");
  if (parts.length !== 2) return null;
  const [itemId, action] = parts;
  if (!itemId || !action) return null;
  return { itemId: decodeURIComponent(itemId), action };
}

function matchTaskRoute(path: string): {
  taskId: string;
  action: string | null;
} | null {
  const prefix = `${HUB_API_PREFIX}/tasks/`;
  if (!path.startsWith(prefix)) return null;
  const rest = path.slice(prefix.length);
  if (rest.length === 0) return null;
  const parts = rest.split("/");
  if (parts.length > 2) return null;
  const [taskId, action] = parts;
  if (!taskId) return null;
  return {
    taskId: decodeURIComponent(taskId),
    action: action ?? null,
  };
}

function isHubInboxAction(value: string): value is HubInboxAction {
  return (HUB_INBOX_ACTIONS as readonly string[]).includes(value);
}

/**
 * State-changing approval DECISIONS on the hub inbox: approve / deny
 * resolve a pending Tier-1 approval. `dismiss` is housekeeping, not a
 * release, so it is excluded from the approval-decision error-suppression
 * path. The route match itself comes from `matchInboxRoute`, the same parser
 * used by the POST dispatcher below.
 */
const HUB_APPROVAL_DECISION_ACTIONS = new Set(["approve", "deny"]);

function isHubApprovalDecisionPath(path: string): boolean {
  const match = matchInboxRoute(path);
  return match !== null && HUB_APPROVAL_DECISION_ACTIONS.has(match.action);
}

/**
 * READ-STYLE EXEMPT SET (default-deny inversion, #806 review fix).
 *
 * The hub auth gate is DEFAULT-DENY on mutation: every non-GET hub route
 * (POST/PUT/PATCH/DELETE) requires the operator bearer, exactly like the
 * other v1.1 routers (`method !== "GET"`). The prior allowlist approach
 * ("list every mutation to gate") was miss-prone and DID miss the
 * concierge-thread DELETE and the concierge SEND. Inverting to default-deny
 * closes that class: a newly added non-GET route is gated automatically,
 * no allowlist edit required.
 *
 * This set is the SMALL, EXPLICIT exception: non-GET routes that genuinely
 * neither persist nor mutate fleet/custody state and are intentionally
 * loopback-readable for local convenience. Membership is a deliberate
 * security decision, not the default; everything not listed here is gated.
 *
 *   - POST /api/hub/concierge/ask  -> hub-service `askConcierge` reads
 *     fleet context + queries the LLM and returns the answer; it does NOT
 *     persist a turn (the persisting variant is POST /chat/concierge,
 *     which is gated). Read-style query, kept loopback-readable.
 *   - POST /api/hub/agents/:id/inspect/open -> hub-service
 *     `openAgentInspectPanel` reads recent activity, pending approvals, and
 *     the policy summary; its only write is an `agent_inspect_panel_opened`
 *     audit-trail append (observability, no fleet/custody-state mutation).
 *     Read-style panel open, kept loopback-readable.
 *
 * Any OTHER non-GET hub route is gated. Do NOT add a route here unless you
 * can confirm it neither persists nor mutates nor leaks state.
 */
function isHubReadStyleExemptPath(method: string, path: string): boolean {
  if (method === "POST" && path === `${HUB_API_PREFIX}/concierge/ask`) {
    return true;
  }
  if (method === "POST") {
    const agentMatch = matchAgentRoute(path);
    if (agentMatch && agentMatch.remainder === "inspect/open") {
      return true;
    }
  }
  return false;
}

function isHubAgentControlAction(
  value: string,
): value is HubAgentControlAction {
  return (HUB_AGENT_CONTROL_ACTIONS as readonly string[]).includes(value);
}

function isTaskStatus(value: string): value is TaskStatus {
  return (TASK_STATUSES as readonly string[]).includes(value);
}

function parseHarnessFilter(
  raw: string | null,
): LocalHarnessKind[] | undefined {
  if (!raw) return undefined;
  return raw
    .split(",")
    .map((s) => s.trim())
    .filter((s): s is LocalHarnessKind => s.length > 0) as LocalHarnessKind[];
}

/**
 * Handle a hub request. Returns true if the route matched and was served.
 * Returns false to allow the caller to 404.
 */
export async function handleHubRoute(
  deps: HubRouterDeps,
  req: IncomingMessage,
  res: ServerResponse,
): Promise<boolean> {
  const host = req.headers.host || "localhost";
  const url = new URL(req.url ?? "/", `http://${host}`);
  const method = (req.method ?? "GET").toUpperCase();
  const path = url.pathname;

  if (!path.startsWith(`${HUB_API_PREFIX}/`)) return false;

  // Auth gate: first middleware on every matched route. Reuses console
  // auth middleware verbatim. No new auth path.
  //
  // SECURITY (default-deny on mutation, #806 review fix): the hub gate is
  // DEFAULT-DENY for every non-GET (POST/PUT/PATCH/DELETE) route. Such a
  // route requires the operator bearer even on loopback with
  // `--auto-auth-localhost` on, so a co-resident AI agent sharing the
  // loopback interface cannot drive a hub mutation (custody decision,
  // fleet-state change, persisted write, or destructive delete) by mere
  // network position. This matches the `method !== "GET"` chokepoint used
  // by the other v1.1 routers. The prior allowlist ("enumerate every
  // mutation to gate") was miss-prone and DID miss the concierge-thread
  // DELETE and the concierge SEND; inverting to default-deny ends that
  // class: a newly added non-GET route is gated automatically.
  //
  // The only exceptions are the small, explicit read-style set
  // (`isHubReadStyleExemptPath`): non-GET routes confirmed to neither
  // persist nor mutate fleet/custody state (the read-style concierge query
  // and the inspect-panel open). GET reads keep loopback auto-auth.
  // `requireToken` only suppresses the loopback shortcut; token validation
  // is unchanged. Fail-closed: with no token configured, a gated request is
  // rejected, never allowed.
  const requiresOperatorBearer =
    method !== "GET" && !isHubReadStyleExemptPath(method, path);
  const authOptions = requiresOperatorBearer ? { requireToken: true } : undefined;
  const checkAuth = authMiddleware(
    deps.authConfig,
    authOptions,
  );
  if (!checkAuth(req, res, url)) return true;
  const authAdmission = resolveAuthAdmission(deps.authConfig, req, url, authOptions);

  try {
    rejectCrossFortressParams(url);

    // ── GET /api/hub/inbox ──────────────────────────────────────────
    if (method === "GET" && path === `${HUB_API_PREFIX}/inbox`) {
      const limit = parseLimit(
        url.searchParams.get("limit"),
        HUB_INBOX_DEFAULT_LIMIT,
        HUB_INBOX_MAX_LIMIT,
      );
      // The bound goes DOWN into the service, not around it: a post-hoc
      // slice still pays for every live Charter hold projected into a card
      // before the truncation discards it, so a page read would cost
      // O(live holds) rather than O(limit).
      // Position admits only the unresolved count and must never start a history read.
      if (authAdmission === "loopback_position") {
        writeJSON(res, 200, { ok: true, data: redactApprovalPendingItemsForPositionOnly(deps.service.listInbox({ limit, openOnly: true })) });
        return true;
      }
      const { items, decision_history } = await deps.service.listInboxWithHistory(limit);
      writeJSON(res, 200, {
        ok: true,
        data: { items, decision_history, server_now: new Date().toISOString() }, // Must match applyInboxPayload in dashboard/v1_1/client.ts: the server clock owns hold deadlines.
      });
      return true;
    }

    // ── POST /api/hub/inbox/:id/:action ─────────────────────────────
    const inboxMatch = matchInboxRoute(path);
    if (method === "POST" && inboxMatch) {
      if (!isHubInboxAction(inboxMatch.action)) {
        throw new HubValidationError(
          `unknown inbox action: ${inboxMatch.action}`,
        );
      }
      let slot: HubOneTimeExport | undefined;
      let approvalCategory: string | undefined;
      let live = !res.destroyed;
      // Lost delivery clears the secret slot; fixed errors omit raw causes because diagnostics are another disclosure channel.
      const close = () => { live = false; slot = undefined; };
      res.once("close", close);
      const receiver: HubExportDeliveryReceiver = {
        isLive: () => live && !res.destroyed,
        receive: (delivery) => {
          if (!live || res.destroyed) return;
          if (slot) throw new Error("Export delivery unavailable.");
          // A 32-byte key has 43 unpadded base64url characters; no alternate fields cross this port.
          if (!/^[A-Za-z0-9_-]{43}$/.test(delivery.state_rekey_key)) throw new Error("Export delivery unavailable.");
          slot = { state_rekey_key: delivery.state_rekey_key, bundle_dir: delivery.bundle_dir, manifest_hash: delivery.manifest_hash };
        },
      };
      try {
        const item = await deps.service.resolveInboxItem(inboxMatch.itemId, inboxMatch.action, receiver, category => { approvalCategory = category; });
        if (live && !res.destroyed) {
          // The key describes this resolved export, verified against its metadata, never another pending item.
          if (slot && (inboxMatch.action !== "approve" || item.kind !== "approval_pending" ||
              item.operation_category !== "exit_bundle_export" || !item.resolved ||
              !item.resolution_payload || !(item.resolution_payload.state_entry_count! > 0) ||
              item.resolution_payload.bundle_dir !== slot.bundle_dir || item.resolution_payload.manifest_hash !== slot.manifest_hash)) {
            throw new Error("Export delivery unavailable.");
          }
          // Only this authenticated winning response may serialize the key; its sibling item stays safe for refetch and broadcast.
          // Response-only DTO must match HubOneTimeExport in hub/types.ts and consumeOneTimeExport in dashboard/v1_1/client.ts.
          writeJSON(res, 200, { ok: true, data: { item, ...(slot ? { one_time_export: slot } : {}) } });
        }
      } catch (caught) {
        // A malformed typed refusal is replaced below, so the caught value is copied rather than reassigned (no-ex-assign).
        let error: unknown = caught;
        close();
        if (res.destroyed || res.headersSent) {
          if (!res.destroyed) res.destroy();
          return true;
        }
        // Must match HubApprovalRefusalError in errors.ts and approvalRefusalSentence in dashboard/v1_1/client.ts.
        // Only the dedicated class and validated closed fields cross this boundary; arbitrary exceptions retain the export-key scrub.
        if ((inboxMatch.action === "approve" || inboxMatch.action === "deny") && error instanceof HubApprovalRefusalError) {
          const fields = error.refusal;
          let body: Record<string, unknown> | undefined;
          if (fields.public_code === "approval_not_found") body = { ok: false, public_code: "approval_not_found" };
          if (fields.public_code === "approval_expired" && Number.isSafeInteger(fields.expired_after_seconds) && fields.expired_after_seconds >= 0)
            body = { ok: false, public_code: "approval_expired", expired_after_seconds: fields.expired_after_seconds };
          if (fields.public_code === "approval_already_decided" && ["human", "timeout", "shutdown"].includes(fields.decided_by) &&
              typeof fields.decided_at === "string" && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(fields.decided_at) && parseIsoInstantWithOffset(fields.decided_at) !== undefined)
            body = { ok: false, public_code: "approval_already_decided", decided_at: fields.decided_at, decided_by: fields.decided_by };
          if (body) {
            try { writeJSON(res, fields.public_code === "approval_not_found" ? 404 : 409, body); }
            catch (writeError) { throw scrubbedDecisionError(writeError); }
            return true;
          }
          // Invalid typed metadata is an internal failure; neither its claimed status nor its fields authorize a public refusal.
          error = new Error("invalid approval refusal");
        }
        const refusal = inboxMatch.action === "approve" ? approvedLiftRefusal(approvalCategory, error) : undefined;
        if (refusal) {
          logCaughtError(refusal, { route: "hub", operation: "approve" }, { status: LIFT_REFUSAL_STATUS, publicCode: "bad_request" });
          try {
            writeJSON(res, LIFT_REFUSAL_STATUS, { ok: false, error: "HubCapabilityError", detail: refusal.publicDetail });
          } catch (writeError) {
            // A failed writer can carry transport fault text; abort a started response or scrub before the outer handler.
            if (res.destroyed || res.headersSent) {
              if (!res.destroyed) res.destroy();
              return true;
            }
            throw scrubbedDecisionError(writeError);
          }
          return true;
        }
        // Must match DECISION_NOT_APPLIED_MESSAGES in principal-policy/decision-audit.ts: disclose fixed metadata only, never a caught message.
        if (error instanceof DecisionNotAppliedError && Object.hasOwn(DECISION_NOT_APPLIED_MESSAGES, error.reason)) {
          writeJSON(res, 409, { ok: false, error: "approval_not_applied", detail: DECISION_NOT_APPLIED_MESSAGES[error.reason] });
          return true;
        }
        // All other approve failures retain status-only diagnostics and the generic global envelope.
        throw inboxMatch.action === "approve" ? scrubbedDecisionError(error) : error;
      } finally {
        close();
        res.removeListener("close", close);
      }
      return true;
    }

    // ── GET /api/hub/tasks ──────────────────────────────────────────
    if (method === "GET" && path === `${HUB_API_PREFIX}/tasks`) {
      const rawStatus = url.searchParams.get("status");
      if (rawStatus !== null && !isTaskStatus(rawStatus)) {
        throw new HubValidationError(
          `status must be one of: ${TASK_STATUSES.join(", ")}`,
        );
      }
      const tasks = await deps.service.listTasks({
        ...(rawStatus ? { status: rawStatus } : {}),
        ...(url.searchParams.get("assignee")
          ? { assignee: url.searchParams.get("assignee")! }
          : {}),
        ...(url.searchParams.get("creator")
          ? { creator: url.searchParams.get("creator")! }
          : {}),
      });
      writeJSON(res, 200, { ok: true, data: { tasks } });
      return true;
    }

    // ── POST /api/hub/tasks ─────────────────────────────────────────
    if (method === "POST" && path === `${HUB_API_PREFIX}/tasks`) {
      const body = await readJSONBody<{
        title?: unknown;
        description?: unknown;
        creator?: unknown;
        assignee?: unknown;
        parent_task_id?: unknown;
        metadata?: unknown;
      }>(req);
      if (typeof body.title !== "string") {
        throw new HubValidationError("title required");
      }
      if (typeof body.creator !== "string") {
        throw new HubValidationError("creator required");
      }
      const task = await deps.service.createTask({
        title: body.title,
        creator: body.creator,
        ...(typeof body.description === "string"
          ? { description: body.description }
          : {}),
        ...(typeof body.assignee === "string" ? { assignee: body.assignee } : {}),
        ...(typeof body.parent_task_id === "string"
          ? { parent_task_id: body.parent_task_id }
          : {}),
        ...(body.metadata &&
        typeof body.metadata === "object" &&
        !Array.isArray(body.metadata)
          ? { metadata: body.metadata as Record<string, unknown> }
          : {}),
      });
      writeJSON(res, 201, { ok: true, data: { task } });
      return true;
    }

    // ── POST /api/hub/concierge/ask ────────────────────────────────
    if (method === "POST" && path === `${HUB_API_PREFIX}/concierge/ask`) {
      const body = await readJSONBody<{
        question?: unknown;
        stream?: unknown;
        includePayloads?: unknown;
      }>(req);
      const question = checkChatMessage(body.question);
      const response = await deps.service.askConcierge({
        question,
        stream: body.stream === true,
        includePayloads: body.includePayloads === true,
      });
      writeJSON(res, 200, { ok: true, data: { response } });
      return true;
    }

    // ── GET /api/hub/concierge/status ──────────────────────────────
    if (method === "GET" && path === `${HUB_API_PREFIX}/concierge/status`) {
      const status = await deps.service.getConciergeStatus();
      writeJSON(res, 200, { ok: true, data: { status } });
      return true;
    }

    // ── /api/hub/tasks/:id and /api/hub/tasks/:id/<action> ──────────
    const taskMatch = matchTaskRoute(path);
    if (taskMatch) {
      if (method === "GET" && taskMatch.action === null) {
        const task = await deps.service.getTask(taskMatch.taskId);
        writeJSON(res, 200, { ok: true, data: { task } });
        return true;
      }

      if (method === "PATCH" && taskMatch.action === null) {
        const body = await readJSONBody<{
          status?: unknown;
          actor?: unknown;
        }>(req);
        if (typeof body.status !== "string" || !isTaskStatus(body.status)) {
          throw new HubValidationError(
            `status must be one of: ${TASK_STATUSES.join(", ")}`,
          );
        }
        if (typeof body.actor !== "string") {
          throw new HubValidationError("actor required");
        }
        const task = await deps.service.updateTaskStatus(taskMatch.taskId, {
          status: body.status,
          actor: body.actor,
        });
        writeJSON(res, 200, { ok: true, data: { task } });
        return true;
      }

      if (method === "POST" && taskMatch.action === "assign") {
        const body = await readJSONBody<{
          assignee?: unknown;
          actor?: unknown;
        }>(req);
        if (typeof body.assignee !== "string") {
          throw new HubValidationError("assignee required");
        }
        if (typeof body.actor !== "string") {
          throw new HubValidationError("actor required");
        }
        const task = await deps.service.assignTask(taskMatch.taskId, {
          assignee: body.assignee,
          actor: body.actor,
        });
        writeJSON(res, 200, { ok: true, data: { task } });
        return true;
      }

      if (method === "POST" && taskMatch.action === "cancel") {
        const body = await readJSONBody<{
          reason?: unknown;
          actor?: unknown;
        }>(req);
        if (typeof body.actor !== "string") {
          throw new HubValidationError("actor required");
        }
        const task = await deps.service.cancelTask(taskMatch.taskId, {
          actor: body.actor,
          ...(typeof body.reason === "string" ? { reason: body.reason } : {}),
        });
        writeJSON(res, 200, { ok: true, data: { task } });
        return true;
      }
    }

    // ── POST /api/hub/fortress/lockdown ─────────────────────────────
    if (
      method === "POST" &&
      path === HUB_ROUTES.FORTRESS_LOCKDOWN
    ) {
      const result = deps.service.enqueueFortressLockdown();
      writeJSON(res, 202, { ok: true, data: result });
      return true;
    }

    // ── POST /api/hub/fortress/exit-bundle/export ───────────────────
    if (
      method === "POST" &&
      path === HUB_ROUTES.FORTRESS_EXIT_BUNDLE_EXPORT
    ) {
      const result = deps.service.enqueueFortressExportBundle();
      writeJSON(res, 202, { ok: true, data: result });
      return true;
    }

    // ── GET /api/hub/agents (+ filters) ─────────────────────────────
    if (method === "GET" && path === `${HUB_API_PREFIX}/agents`) {
      const limit = parseLimit(
        url.searchParams.get("limit"),
        HUB_AGENTS_DEFAULT_LIMIT,
        HUB_AGENTS_MAX_LIMIT,
      );
      const cursor = url.searchParams.get("cursor") ?? undefined;
      const harnessesRaw = url.searchParams.get("harnesses");
      const filter = {
        ...(cursor !== undefined ? { cursor } : {}),
        limit,
        ...(harnessesRaw !== null && harnessesRaw !== ""
          ? { harnesses: parseHarnessFilter(harnessesRaw) }
          : {}),
      };
      // The existing roster limit bounds this projection to HUB_AGENTS_MAX_LIMIT records and five support checks per record.
      const records = await Promise.all(deps.service.listAgents(filter).map((record) => deps.service.projectAgentCapabilities(record)));
      // Liveness aging: a stored `active` status is the last value written and
      // is never aged by the registry, so a crashed/dead agent would keep
      // reading "Running / online / protected / verified" on the fleet view.
      // Age a stale `active` (last_activity_at older than the window) down to
      // `unknown` before serving the read-projection, so the dashboard renders
      // unknown/away and drops the verified badge instead of a false-live state.
      const now = Date.now();
      const aged = records.map((r) => {
        const effective = effectiveLivenessStatus(r.status, r.last_activity_at, now);
        return effective === r.status ? r : { ...r, status: effective };
      });
      writeJSON(res, 200, { ok: true, data: { agents: aged } });
      return true;
    }

    // ── /api/hub/agents/:id and /api/hub/agents/:id/<remainder> ─────
    const agentMatch = matchAgentRoute(path);
    if (agentMatch) {
      const { agentId, remainder } = agentMatch;

      // Routing-layer alias for the v1.1 dashboard's existing call paths.
      // The dashboard sends `/api/hub/agents/all/lockdown` and
      // `/api/hub/agents/all/exit-bundle/export` as fortress-scope. The
      // canonical paths are HUB_ROUTES.FORTRESS_*; this branch keeps the
      // dashboard's 404 toast workaround retired without touching the
      // dashboard. Cross-fortress params already rejected above.
      if (
        method === "POST" &&
        agentId === HUB_FORTRESS_AGENT_ID_SENTINEL
      ) {
        if (remainder === "lockdown") {
          const result = deps.service.enqueueFortressLockdown();
          writeJSON(res, 202, { ok: true, data: result });
          return true;
        }
        if (remainder === "exit-bundle/export") {
          const result = deps.service.enqueueFortressExportBundle();
          writeJSON(res, 202, { ok: true, data: result });
          return true;
        }
        // Other remainders fall through and 404 below; the sentinel is
        // only an alias for the two fortress-scope Tier 1 actions.
      }

      // GET /api/hub/agents/:id
      if (method === "GET" && remainder === null) {
        const record = await deps.service.projectAgentCapabilities(deps.service.getAgent(agentId));
        const snapshot = deps.service.getAgentStatusSnapshot(agentId);
        writeJSON(res, 200, {
          ok: true,
          data: { agent: record, snapshot },
        });
        return true;
      }

      // POST /api/hub/agents/:id/inspect/open
      // Click-to-inspect (WP-V1.2 reshape). Repurposes the click-to-chat
      // wire-up from PR #98 + PR #100; the panel returns recent activity,
      // pending Tier 1 approvals, and policy summary instead of opening
      // a chat session. Synchronous open shape preserved.
      if (method === "POST" && remainder === "inspect/open") {
        const panel = await deps.service.openAgentInspectPanel(agentId);
        // The panel carries operator-only pending-approval rows. #806 keeps
        // this route loopback-readable, but the rows themselves are the same
        // operator-only class #1077 gated on /api/pending, so a position-only
        // caller gets the count-only marker while a credentialed operator gets
        // the full panel.
        const data =
          authAdmission === "loopback_position"
            ? { panel: redactPanelPendingApprovalsForPositionOnly(panel) }
            : { panel };
        writeJSON(res, 200, { ok: true, data });
        return true;
      }

      // POST /api/hub/agents/:id/policy
      if (method === "POST" && remainder === "policy") {
        const body = await readJSONBody<{ policy_id?: unknown }>(req);
        if (typeof body.policy_id !== "string" || !body.policy_id) {
          throw new HubValidationError("policy_id required (string)");
        }
        const result = deps.service.bindAgentPolicy(agentId, body.policy_id);
        writeJSON(res, 202, { ok: true, data: result });
        return true;
      }

      // POST /api/hub/agents/:id/template
      if (method === "POST" && remainder === "template") {
        const body = await readJSONBody<{
          template_id?: unknown;
          channel_template_id?: unknown;
        }>(req);
        const result = deps.service.bindAgentChannelTemplate(
          agentId,
          body.template_id ?? body.channel_template_id,
        );
        writeJSON(res, 202, { ok: true, data: result });
        return true;
      }

      // POST /api/hub/agents/:id/<control-action>
      if (method === "POST" && remainder !== null) {
        if (!isHubAgentControlAction(remainder)) {
          throw new HubValidationError(
            `unknown agent control action: ${remainder}`,
          );
        }
        const result = await deps.service.controlAgent(agentId, remainder);
        // Tier 1 deferrals return 202 Accepted; immediate transitions 200.
        const status =
          "status" in result && result.status === "approval_pending"
            ? 202
            : 200;
        writeJSON(res, status, { ok: true, data: result });
        return true;
      }
    }

    // ── GET /api/hub/activity ───────────────────────────────────────
    if (method === "GET" && path === `${HUB_API_PREFIX}/activity`) {
      const limit = parseLimit(
        url.searchParams.get("limit"),
        50,
        500,
      );
      const since = url.searchParams.get("since") ?? undefined;
      const agentId = url.searchParams.get("agent_id") ?? undefined;
      const categoryRaw = url.searchParams.get("category") ?? undefined;
      const filter = {
        limit,
        ...(since !== undefined ? { since } : {}),
        ...(agentId !== undefined ? { agent_id: agentId } : {}),
        ...(categoryRaw !== undefined
          ? {
              category:
                categoryRaw as Parameters<
                  HubService["listActivity"]
                >[0]["category"],
            }
          : {}),
      };
      const entries = await deps.service.listActivity(filter);
      writeJSON(res, 200, { ok: true, data: { entries } });
      return true;
    }

    // ── GET /api/hub/policies ───────────────────────────────────────
    if (method === "GET" && path === `${HUB_API_PREFIX}/policies`) {
      const policies = deps.service.listPolicySummaries();
      writeJSON(res, 200, { ok: true, data: { policies } });
      return true;
    }

    // ── GET /api/hub/budgets ────────────────────────────────────────
    if (method === "GET" && path === `${HUB_API_PREFIX}/budgets`) {
      const budgets = deps.service.listBudgetSummaries();
      writeJSON(res, 200, { ok: true, data: { budgets } });
      return true;
    }

    // ── POST /api/hub/chat/concierge ─────────────────────────────
    if (
      method === "POST" &&
      path === HUB_ROUTES.CHAT_CONCIERGE_SEND
    ) {
      const body = await readJSONBody<{ message?: unknown }>(req);
      const message = checkChatMessage(body.message);
      const result = await deps.service.sendConcierge(message);
      writeJSON(res, 200, { ok: true, data: result });
      return true;
    }

    // ── GET /api/hub/chat/concierge/history ──────────────────────
    if (
      method === "GET" &&
      path === HUB_ROUTES.CHAT_CONCIERGE_HISTORY
    ) {
      const messages = await deps.service.getConciergeHistory();
      writeJSON(res, 200, { ok: true, data: { messages } });
      return true;
    }

    // ── GET /api/hub/chat/concierge/threads ──────────────────────
    if (
      method === "GET" &&
      path === HUB_ROUTES.CHAT_CONCIERGE_THREADS_LIST
    ) {
      const limit = parseLimit(
        url.searchParams.get("limit"),
        HUB_CHAT_THREADS_DEFAULT_LIMIT,
        HUB_CHAT_THREADS_MAX_LIMIT,
      );
      const threads = await deps.service.listConciergeMemoryThreads({ limit });
      writeJSON(res, 200, { ok: true, data: { threads } });
      return true;
    }

    // ── GET / DELETE /api/hub/chat/concierge/threads/:thread_id ──
    {
      const threadMatch = matchConciergeThreadRoute(path);
      if (threadMatch) {
        if (method === "GET") {
          const since = parseSince(url.searchParams.get("since"));
          const limit = parseLimit(
            url.searchParams.get("limit"),
            HUB_CHAT_TURNS_DEFAULT_LIMIT,
            HUB_CHAT_TURNS_MAX_LIMIT,
          );
          const readOpts: { sinceTurnId?: number; limit: number } = { limit };
          if (since !== undefined) readOpts.sinceTurnId = since;
          const turns = await deps.service.readConciergeMemoryThread(
            threadMatch.threadId,
            readOpts,
          );
          writeJSON(res, 200, { ok: true, data: { turns } });
          return true;
        }
        if (method === "DELETE") {
          const removed = await deps.service.deleteConciergeMemoryThread(
            threadMatch.threadId,
          );
          writeJSON(res, removed ? 200 : 404, {
            ok: removed,
            data: { thread_id: threadMatch.threadId, removed },
          });
          return true;
        }
      }
    }

    // No hub route matched.
    writeJSON(res, 404, { ok: false, error: "not_found", path });
    return true;
  } catch (err) {
    handleError(res, err, {
      operation: `${method} ${path}`,
      suppressPublicDetail:
        method === "POST" && isHubApprovalDecisionPath(path),
    });
    return true;
  }
}
