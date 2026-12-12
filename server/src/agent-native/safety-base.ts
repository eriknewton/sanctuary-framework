import { createHash, randomBytes } from "node:crypto";
import type { AuditLog } from "../operational/audit-log.js";
import type { ToolDefinition } from "./tool-contract.js";
import { decodeExportBundleNamespaces } from "../cognitive/state-store.js";
import {
  normalizeToolArgsForValidation,
  ToolArgumentValidationError,
} from "../tool-args.js";
import { COOPERATIVE_TOOL_NAMES } from "./tool-names.js";
import { SESSION_NOT_BOUND_BRAND } from "./session-not-bound.js";

export type RiskTier = 1 | 2 | 3;
export type RemediationClass =
  | "request_review"
  | "try_lower_scope"
  | "unavailable"
  | "wait";
export type RetryAfterBucket = null | "later" | "minutes" | "hours";

export interface FixedDenial {
  denied: true;
  message: "This action is not available in the current context.";
  remediation_class: RemediationClass;
  retry_after: RetryAfterBucket;
  audit_ref: string;
  /**
   * Static, invariant discovery pointer (never parameterized). Same on every
   * denial so it cannot leak tier/rule/attempt; see
   * COOPERATIVE_DENIAL_DISCOVERY_HINT.
   */
  discovery_hint: typeof COOPERATIVE_DENIAL_DISCOVERY_HINT;
}

export const FIXED_DENIAL_MESSAGE =
  "This action is not available in the current context." as const;

/**
 * Static discovery pointer carried by the one boundary refusal.
 *
 * SAFETY (AGENTS.md hard rule 7 - no-policy-inference): this string is a
 * compile-time CONSTANT and is IDENTICAL on every refusal, regardless of which
 * tool, tier, stage or rule produced it. It names only the general discovery
 * entrypoints (sanctuary_help / sanctuary_capabilities), never a per-request
 * tool, so it teaches "what to do next" without revealing "what tripped". Do
 * NOT parameterize this by intent, tool, or denial reason.
 */
export const COOPERATIVE_DENIAL_DISCOVERY_HINT =
  `Do not repeat this call as it is. Change the request, or tell your operator what you were trying to do. To find the sanctioned Sanctuary tool for a need, call ${COOPERATIVE_TOOL_NAMES.help} with your intent, or ${COOPERATIVE_TOOL_NAMES.capabilities} for the catalog.` as const;

/**
 * The one refusal body every non-success tool outcome carries. Every field is
 * a fixed value, so no tool, stage, tier or cause can be told apart from it;
 * the real cause is recorded operator-side by the denial ledger.
 */
export const BOUNDARY_REFUSAL = Object.freeze({
  denied: true,
  message: FIXED_DENIAL_MESSAGE,
  remediation_class: "request_review",
  retry_after: null,
  audit_ref: "audit:refusal",
  discovery_hint: COOPERATIVE_DENIAL_DISCOVERY_HINT,
} as const);

/**
 * Compact serialization of BOUNDARY_REFUSAL; must match the text router.ts
 * returns for every refusal, and EXPECTED_REFUSAL_TEXT in
 * server/test/helpers/expected-refusal.ts, the fixed literal the witnesses compare against.
 */
export const REFUSAL_TEXT: string = JSON.stringify(BOUNDARY_REFUSAL);

// Readonly properties keep the type assignable to the SDK's result type; the object itself is frozen.
export type RefusalResult = {
  readonly content: Array<{ readonly type: "text"; readonly text: string }>;
  readonly isError: true;
};

const REFUSAL_RESULT: RefusalResult = Object.freeze({
  content: Object.freeze([Object.freeze({ type: "text", text: REFUSAL_TEXT } as const)]) as Array<{ readonly type: "text"; readonly text: string }>,
  isError: true,
} as const);

/**
 * The MCP result for every refusal. Must match the refusal return in
 * router.ts's runBoundedCall: the same frozen object every call, with no
 * `_meta`, no second item and no structured content.
 */
export function refusalResult(): RefusalResult {
  return REFUSAL_RESULT;
}

export function boundaryRefusal(): typeof BOUNDARY_REFUSAL {
  return BOUNDARY_REFUSAL;
}

/**
 * Source-compatible alias for builders that predate the boundary refusal: it
 * IGNORES every argument and returns BOUNDARY_REFUSAL, so no caller can put a
 * per-site audit ref, remediation class or retry bucket in front of an agent.
 * DEBT(AGENT-SEAT-FIXED-DENIAL-ALIAS): the argument-ignoring alias stays so the warehouse lane's builders return the constant without an edit; it retires when that lane migrates to boundaryRefusal().
 */
// DEBT(AGENT-SEAT-HERMES-OUTCOMES): Hermes bridge outcomes on the Hermes wire are not converted to this refusal; MCP results are covered by the router boundary.
export function fixedDenial(
  _auditRef?: string,
  _remediationClass?: RemediationClass,
  _retryAfter?: RetryAfterBucket
): FixedDenial {
  return BOUNDARY_REFUSAL;
}

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }

  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    .filter((key) => record[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(",")}}`;
}

export function sha256(value: string): `sha256:${string}` {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

export function normalizedArgsHash(args: Record<string, unknown>): `sha256:${string}` {
  return sha256(canonicalJson(args));
}

export interface CanonicalApprovalEnvelope {
  tool_name: string;
  normalized_args_hash: `sha256:${string}`;
  requester_identity_fingerprint: `sha256:${string}`;
  target_resource: string;
  risk_tier: RiskTier;
  plan_hash?: `sha256:${string}`;
  step_id?: string;
  expires_at: string;
  nonce: string;
  audit_id: string;
}

export function approvalEnvelopeHash(
  envelope: CanonicalApprovalEnvelope
): `sha256:${string}` {
  return sha256(canonicalJson(envelope));
}

export interface ApprovalRecord {
  approval_ref: string;
  envelope: CanonicalApprovalEnvelope;
  envelope_hash: `sha256:${string}`;
  decision: "approved" | "denied";
  consumed: boolean;
  reserved_by?: string;
  created_at: string;
}

export class ApprovalProofStore {
  private records = new Map<string, ApprovalRecord>();

  createApproved(envelope: CanonicalApprovalEnvelope): ApprovalRecord {
    const record: ApprovalRecord = {
      approval_ref: `approval:${randomBytes(16).toString("hex")}`,
      envelope,
      envelope_hash: approvalEnvelopeHash(envelope),
      decision: "approved",
      consumed: false,
      created_at: new Date().toISOString(),
    };
    this.records.set(record.approval_ref, record);
    return record;
  }

  get(approvalRef: string): ApprovalRecord | undefined {
    return this.records.get(approvalRef);
  }

  reserveIfUnconsumed(approvalRef: string, reservationId: string): ApprovalRecord | null {
    const record = this.records.get(approvalRef);
    if (!record || record.consumed || record.reserved_by) return null;
    record.reserved_by = reservationId;
    return record;
  }

  releaseReservation(approvalRef: string, reservationId: string): boolean {
    const record = this.records.get(approvalRef);
    if (!record || record.reserved_by !== reservationId || record.consumed) return false;
    delete record.reserved_by;
    return true;
  }

  consumeReserved(approvalRef: string, reservationId: string): ApprovalRecord | null {
    const record = this.records.get(approvalRef);
    if (!record || record.consumed || record.reserved_by !== reservationId) return null;
    record.consumed = true;
    delete record.reserved_by;
    return record;
  }

  consumeIfUnconsumed(approvalRef: string): ApprovalRecord | null {
    const record = this.records.get(approvalRef);
    if (!record || record.consumed || record.reserved_by) return null;
    record.consumed = true;
    return record;
  }
}

export interface SessionBinding {
  // Every source must be classified by assertNamedArmBindingSource in cognitive/tools.ts, which stamps a write's origin.
  binding_source?: "launch_variable" | "sole_identity";
  identity_id?: string;
  requester_identity_fingerprint?: `sha256:${string}`;
  expires_at?: string;
  delegated_scopes?: string[];
}

/** Every cooperative non-bound state shares this immutable empty binding. */
export const UNBOUND_SESSION: SessionBinding = Object.freeze({});

export interface ActiveSessionIdentity {
  identity_id: string;
  requester_identity_fingerprint: `sha256:${string}`;
}

export class SessionIdentityError extends Error {
  constructor(message = FIXED_DENIAL_MESSAGE) {
    super(message);
    this.name = "SessionIdentityError";
  }
}

/** Missing session identity evidence must match argumentStageCause in tool-outcome.ts. */
export class SessionNotBoundError extends SessionIdentityError {
  constructor() {
    super(FIXED_DENIAL_MESSAGE);
    this.name = "SessionNotBoundError";
    // The type brand must match isSessionNotBoundError in session-not-bound.ts.
    Object.defineProperty(this, SESSION_NOT_BOUND_BRAND, { value: true });
  }
}

export function fingerprintIdentityId(identityId: string): `sha256:${string}` {
  return sha256(`identity:${identityId}`);
}

export function resolveActiveSessionIdentity(
  binding: SessionBinding | undefined
): ActiveSessionIdentity {
  if (!binding?.identity_id || !binding.requester_identity_fingerprint) {
    throw new SessionNotBoundError();
  }
  if (binding.expires_at && Date.parse(binding.expires_at) <= Date.now()) {
    throw new SessionIdentityError();
  }
  if (
    binding.requester_identity_fingerprint !==
    fingerprintIdentityId(binding.identity_id)
  ) {
    throw new SessionIdentityError();
  }
  return {
    identity_id: binding.identity_id,
    requester_identity_fingerprint: binding.requester_identity_fingerprint,
  };
}

export interface OpaqueNamespacePersistence {
  loadHandleForIdentity(identityId: string): Promise<string | null>;
  claimHandleForIdentity(identityId: string, mint: () => string): Promise<string>;
  findOwnerForHandle(handle: string): Promise<string | undefined>;
}

interface TestOnlyOpaqueNamespaceStore {
  readonly kind: "test-only-in-memory";
}

// Must match the at-rest entry in server/reorg-surface-manifest.md and the
// master-rotation recipe in core/master-rotation.ts.
export const MEMORY_HANDLE_REGISTRY_NAMESPACE = "_facade/memory_handles";
export const MEMORY_HANDLE_REGISTRY_LOCK = ".memory-handles.lock";
export const MEMORY_HANDLE_RECORD_VERSION = 1;
export const MEMORY_HANDLE_RANDOM_BYTES = 16;
export const MEMORY_HANDLE_HEX_LENGTH = MEMORY_HANDLE_RANDOM_BYTES * 2;
export const MEMORY_HANDLE_PATTERN = new RegExp(
  `^mem_[a-f0-9]{${MEMORY_HANDLE_HEX_LENGTH}}$`
);

export class MemoryHandleOwnershipConflictError extends Error {
  constructor(message = "memory handle ownership conflict") {
    super(message);
    this.name = "MemoryHandleOwnershipConflictError";
  }
}

export class OpaqueNamespaceRegistry {
  private handleToIdentity = new Map<string, string>();
  private identityToHandle = new Map<string, string>();
  private readonly persistence?: OpaqueNamespacePersistence;
  private readonly testOnlyInMemory: boolean;
  private inFlightClaims = new Map<string, Promise<string>>();

  constructor(persistence: OpaqueNamespacePersistence | TestOnlyOpaqueNamespaceStore) {
    if ((persistence as TestOnlyOpaqueNamespaceStore).kind === "test-only-in-memory") {
      this.testOnlyInMemory = true;
    } else {
      this.persistence = persistence as OpaqueNamespacePersistence;
      this.testOnlyInMemory = false;
    }
  }

  static testOnlyInMemory(): OpaqueNamespaceRegistry {
    return new OpaqueNamespaceRegistry({ kind: "test-only-in-memory" });
  }

  issueMemoryHandle(identityId: string): string {
    if (!this.testOnlyInMemory) {
      throw new Error("test-only memory handles are unavailable on a persisted registry");
    }
    const existing = this.identityToHandle.get(identityId);
    if (existing) return existing;
    const handle = this.mintMemoryHandle();
    this.rememberOwner(identityId, handle);
    return handle;
  }

  async issuePersistedMemoryHandle(identityId: string): Promise<string> {
    const existing = this.identityToHandle.get(identityId);
    if (existing) return existing;
    if (!this.persistence) {
      throw new Error("persistent memory handle registry is required");
    }
    const inFlight = this.inFlightClaims.get(identityId);
    if (inFlight) return inFlight;
    const claim = this.issuePersistedMemoryHandleUncached(identityId);
    this.inFlightClaims.set(identityId, claim);
    try {
      return await claim;
    } finally {
      this.inFlightClaims.delete(identityId);
    }
  }

  private async issuePersistedMemoryHandleUncached(identityId: string): Promise<string> {
    if (!this.persistence) {
      throw new Error("persistent memory handle registry is required");
    }
    const loaded = await this.persistence.loadHandleForIdentity(identityId);
    if (loaded) {
      this.rememberOwner(identityId, loaded);
      return loaded;
    }
    // DEBT(MEMORY-HANDLE-ORPHANS): handles returned before this registry
    // existed have no durable owner record; an operator recovery would need a
    // separate approved reconciliation tool that maps those old namespaces back
    // to identities before this mint point can see them.
    const handle = await this.persistence.claimHandleForIdentity(
      identityId,
      () => this.mintMemoryHandle()
    );
    // The persistence callback returns only after the reserved StateStore record
    // has landed; a returned-but-unpersisted handle would orphan future memory.
    this.rememberOwner(identityId, handle);
    return handle;
  }

  async lookupPersistedMemoryHandle(identityId: string): Promise<string | undefined> {
    const existing = this.identityToHandle.get(identityId);
    if (existing) return existing;
    if (!this.persistence) return undefined;
    const loaded = await this.persistence.loadHandleForIdentity(identityId);
    if (!loaded) return undefined;
    this.rememberOwner(identityId, loaded);
    return loaded;
  }

  isOpaqueMemoryHandle(namespace: string): boolean {
    return namespace.startsWith("mem_");
  }

  async getOwner(namespace: string): Promise<string | undefined> {
    const existing = this.handleToIdentity.get(namespace);
    if (existing || !this.persistence) return existing;
    const owner = await this.persistence.findOwnerForHandle(namespace);
    if (owner) this.rememberOwner(owner, namespace);
    return owner;
  }

  getHandleForIdentity(identityId: string): string | undefined {
    return this.identityToHandle.get(identityId);
  }

  async assertOwnedPersisted(namespace: string, binding: SessionBinding | undefined): Promise<void> {
    if (!this.isOpaqueMemoryHandle(namespace)) return;
    const active = resolveActiveSessionIdentity(binding);
    if ((await this.getOwner(namespace)) !== active.identity_id) {
      throw new SessionIdentityError();
    }
  }

  private rememberOwner(identityId: string, handle: string): void {
    const existingHandle = this.identityToHandle.get(identityId);
    if (existingHandle !== undefined && existingHandle !== handle) {
      throw new MemoryHandleOwnershipConflictError();
    }
    const existingIdentity = this.handleToIdentity.get(handle);
    if (existingIdentity !== undefined && existingIdentity !== identityId) {
      throw new MemoryHandleOwnershipConflictError();
    }
    this.identityToHandle.set(identityId, handle);
    this.handleToIdentity.set(handle, identityId);
  }

  private mintMemoryHandle(): string {
    return `mem_${randomBytes(MEMORY_HANDLE_RANDOM_BYTES).toString("hex")}`;
  }
}

export interface ApprovalPreflightResult {
  tool_name: string;
  normalized_args_hash: `sha256:${string}`;
  requester_identity_fingerprint: `sha256:${string}`;
  target_resource: string;
  risk_tier: RiskTier;
  audit_id: string;
}

export function deriveTargetResource(
  toolName: string,
  args: Record<string, unknown>
): string {
  const namespace = typeof args.namespace === "string" ? args.namespace : "";
  const key = typeof args.key === "string" ? args.key : "";
  const bundleNamespaces =
    toolName === "state_import" && typeof args.bundle === "string"
      ? decodeStateBundleNamespaces(args.bundle)
      : [];
  const namespaces =
    Array.isArray(args.namespaces) && args.namespaces.every((ns) => typeof ns === "string")
      ? [...args.namespaces].sort()
      : bundleNamespaces;
  if (namespace && key) return `${toolName}:${namespace}/${key}`;
  if (namespace) return `${toolName}:${namespace}`;
  if (namespaces.length > 0) return `${toolName}:${namespaces.join(",")}`;
  return toolName;
}

export function decodeStateBundleNamespaces(bundleBase64: string): string[] {
  return decodeExportBundleNamespaces(bundleBase64);
}

export async function classifyApprovalRequest(params: {
  operation: string;
  args: Record<string, unknown>;
  session: SessionBinding | undefined;
  tools: ToolDefinition[];
  classifyTier: (toolName: string, args: Record<string, unknown>) => RiskTier;
  auditLog: AuditLog;
}): Promise<ApprovalPreflightResult> {
  const tool = params.tools.find((t) => t.name === params.operation);
  if (!tool) {
    throw new Error(FIXED_DENIAL_MESSAGE);
  }
  let handlerArgs: Record<string, unknown>;
  try {
    ({ handlerArgs } = normalizeToolArgsForValidation({
      args: params.args,
      schema: tool.inputSchema,
      toolClass: tool.tool_class,
    }));
  } catch (error) {
    if (error instanceof ToolArgumentValidationError) {
      // SECURITY: do NOT attach `error` as the thrown error's `cause`. The
      // FIXED_DENIAL_MESSAGE is a fixed, generic denial by design (no-policy-
      // inference invariant): denials must not reveal which rule, tier, or
      // validation path triggered them. Threading the original
      // ToolArgumentValidationError through `cause` would leak that internal
      // detail to an agent-reachable surface, so the cause is deliberately
      // dropped here.
      // eslint-disable-next-line preserve-caught-error -- intentional: see SECURITY note above
      throw new Error(FIXED_DENIAL_MESSAGE);
    }
    throw error;
  }
  try {
    handlerArgs = (await tool.approvalTargetArgs?.(handlerArgs)) ?? handlerArgs;
  } catch {
    throw new Error(FIXED_DENIAL_MESSAGE);
  }
  const approvalToolName = tool.approvalTargetToolName ?? params.operation;
  const active = resolveActiveSessionIdentity(params.session);
  const riskTier = params.classifyTier(approvalToolName, handlerArgs);
  const auditId = `audit:approval_request:${randomBytes(12).toString("hex")}`;
  const argsHash = normalizedArgsHash(handlerArgs);
  let targetResource: string;
  try {
    targetResource = deriveTargetResource(approvalToolName, handlerArgs);
  } catch {
    throw new Error(FIXED_DENIAL_MESSAGE);
  }
  await params.auditLog.appendCritical({
    layer: "l2",
    operation: `approval_preflight:${params.operation}`,
    identity_id: active.identity_id,
    result: "success",
    details: {
      audit_id: auditId,
      tool_name: approvalToolName,
      normalized_args_hash: argsHash,
      target_resource: targetResource,
      risk_tier: riskTier,
    },
  });
  return {
    tool_name: approvalToolName,
    normalized_args_hash: argsHash,
    requester_identity_fingerprint: active.requester_identity_fingerprint,
    target_resource: targetResource,
    risk_tier: riskTier,
    audit_id: auditId,
  };
}
