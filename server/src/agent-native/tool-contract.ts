/** Shared tool contracts for registration and approval preflight, with no router dependency. */

/**
 * Tool handler function signature.
 *
 * `callerIdentity` (MUST-FIX 1, fix-round-2 spine, register RECHECK): the
 * SERVER-SET agent-session principal — `agent:<currentAgentId>` when the
 * server is wrapping a known agent, `agent:unknown` otherwise (see
 * `callerIdentity`'s computation in ../router.ts) — NEVER derived from request args.
 * This is the only principal a calling agent cannot mint more of: Sanctuary
 * identities are `identity_create`-mintable at Tier 3 (principal-policy
 * `loader.ts`'s `tier3_always_allow`), so any per-origin quota keyed on a
 * caller-supplied `identity_id` is defeated by minting enough identities.
 * Handlers that enforce a per-origin quota on attacker-writable state
 * (handshake sessions/results, federation peer registration) MUST use this
 * value as the quota origin, never `args.identity_id` / `args.instance_id`.
 * Optional so every handler that does not need it (the overwhelming
 * majority) is unaffected — TypeScript allows a handler declared with fewer
 * parameters to satisfy this type.
 */
export type ToolHandler = (
  args: Record<string, unknown>,
  callerIdentity?: string,
  context?: ToolExecutionContext,
) => Promise<{ content: Array<{ type: "text"; text: string }> }>;

export interface ToolExecutionContext {
  /** SDK-owned cancellation, consumed by proxy/response-runtime.ts. */
  readonly signal?: AbortSignal;
  /** Gate-minted durable id for the exact approved, normalized arguments. */
  readonly approvalAuditId?: string;
}

/** Tool definition for registration */
export interface ToolDefinition {
  name: string;
  description: string;
  tool_class?: "read" | "write";
  inputSchema: Record<string, unknown>;
  approvalTargetToolName?: string;
  approvalTargetArgs?: (
    args: Record<string, unknown>
  ) => Record<string, unknown> | Promise<Record<string, unknown>>;
  handler: ToolHandler;
}

