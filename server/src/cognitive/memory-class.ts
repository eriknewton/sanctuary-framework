/** Ownership stamps for state writes; only stamps minted in this process carry a seal. */
const SEALED_STAMP_BRAND: unique symbol = Symbol("sanctuary.exit.sealed-memory-class-stamp");
const sealedStamps = new WeakSet<object>();
export type MemoryClass = "operator_owned" | "agent_owned" | "shared_entangled";
export type OriginActor = "operator" | "agent" | "system" | "unattributed";
export function isOriginActor(value: unknown): value is OriginActor {
  return value === "operator" || value === "agent" || value === "system" || value === "unattributed";
}
export interface ProvenanceStamp {
  readonly memory_class: MemoryClass;
  readonly origin_actor: OriginActor;
  readonly origin_ref: string;
  readonly lineage_id: string;
  readonly written_at: string;
  readonly derived_from: readonly string[];
  readonly derived_from_edges?: readonly DerivedFromEdge[];
  readonly entry_binding?: string;
}
export interface SealedProvenanceStamp extends ProvenanceStamp {
  readonly [SEALED_STAMP_BRAND]: true;
}
export interface MintStampInput {
  readonly origin_actor: OriginActor;
  readonly origin_ref: string;
  readonly lineage_id: string;
  readonly derived_from?: readonly DerivedFromEdge[];
  readonly written_at?: string;
  readonly entry_binding?: string;
}
export interface DerivedFromEdge {
  readonly lineage_id: string;
  readonly memory_class: MemoryClass;
}
export class MemoryClassError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = "MemoryClassError";
    this.code = code;
  }
}
export function classifyMemoryClass(input: MintStampInput): MemoryClass {
  // Unknown authors never inherit agent ownership.
  assertOriginActor(input.origin_actor);
  if (input.origin_actor === "operator") return "operator_owned";
  if (input.origin_actor === "system") return "operator_owned";
  if (input.origin_actor === "unattributed") return "shared_entangled";
  const edges = input.derived_from ?? [];
  for (const edge of edges) {
    assertEdge(edge);
    if (edge.memory_class === "operator_owned" || edge.memory_class === "shared_entangled") {
      return "shared_entangled";
    }
  }
  return "agent_owned";
}
export function mintProvenanceStamp(input: MintStampInput): SealedProvenanceStamp {
  assertOriginActor(input.origin_actor);
  assertNonEmpty(input.origin_ref, "origin_ref");
  assertNonEmpty(input.lineage_id, "lineage_id");
  if (input.origin_actor === "unattributed" && (input.derived_from?.length ?? 0) > 0) {
    throw new MemoryClassError("invalid_derived_from", "an unattributed origin carries no lineage");
  }
  const memory_class = classifyMemoryClass(input);
  const derived_from_edges = Object.freeze(
    (input.derived_from ?? []).map((edge) => {
      assertEdge(edge);
      return Object.freeze({
        lineage_id: edge.lineage_id,
        memory_class: edge.memory_class,
      });
    }),
  );
  const derived_from = Object.freeze(
    derived_from_edges.map((edge) => edge.lineage_id),
  );
  if (input.entry_binding !== undefined) {
    assertNonEmpty(input.entry_binding, "entry_binding");
  }
  const stamp = Object.create(null) as SealedProvenanceStamp;
  Object.defineProperties(stamp, {
    [SEALED_STAMP_BRAND]: { value: true },
    memory_class: { value: memory_class, enumerable: true },
    origin_actor: { value: input.origin_actor, enumerable: true },
    origin_ref: { value: input.origin_ref, enumerable: true },
    lineage_id: { value: input.lineage_id, enumerable: true },
    written_at: { value: input.written_at ?? new Date().toISOString(), enumerable: true },
    derived_from: { value: derived_from, enumerable: true },
    ...(derived_from_edges.length > 0
      ? { derived_from_edges: { value: derived_from_edges, enumerable: true } }
      : {}),
    ...(input.entry_binding !== undefined
      ? { entry_binding: { value: input.entry_binding, enumerable: true } }
      : {}),
  });
  Object.freeze(stamp);
  sealedStamps.add(stamp);
  return stamp;
}
export function isSealedStamp(value: unknown): value is SealedProvenanceStamp {
  return (
    value !== null &&
    typeof value === "object" &&
    sealedStamps.has(value as object)
  );
}
export function assertSealedStamp(value: unknown): asserts value is SealedProvenanceStamp {
  if (!isSealedStamp(value)) {
    throw new MemoryClassError(
      "unsealed_stamp",
      "Ownership stamp did not arrive through the sealed memory-class minter",
    );
  }
}
export function serializeStamp(stamp: SealedProvenanceStamp): ProvenanceStamp {
  assertSealedStamp(stamp);
  return {
    memory_class: stamp.memory_class,
    origin_actor: stamp.origin_actor,
    origin_ref: stamp.origin_ref,
    lineage_id: stamp.lineage_id,
    written_at: stamp.written_at,
    derived_from: [...stamp.derived_from],
    ...(stamp.derived_from_edges !== undefined
      ? {
          derived_from_edges: stamp.derived_from_edges.map((edge) => ({
            lineage_id: edge.lineage_id,
            memory_class: edge.memory_class,
          })),
        }
      : {}),
    ...(stamp.entry_binding !== undefined ? { entry_binding: stamp.entry_binding } : {}),
  };
}
export function assertOriginActor(actor: unknown): asserts actor is OriginActor {
  if (!isOriginActor(actor)) {
    throw new MemoryClassError("invalid_origin_actor", "origin_actor must be operator|agent|system|unattributed");
  }
}
function assertNonEmpty(value: unknown, label: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0) {
    throw new MemoryClassError("invalid_field", `${label} must be a non-empty string`);
  }
}
function assertEdge(edge: unknown): asserts edge is DerivedFromEdge {
  if (
    edge === null ||
    typeof edge !== "object" ||
    typeof (edge as { lineage_id?: unknown }).lineage_id !== "string" ||
    (edge as { lineage_id: string }).lineage_id.length === 0
  ) {
    throw new MemoryClassError("invalid_edge", "derived_from edge must carry a non-empty lineage_id");
  }
  const cls = (edge as { memory_class?: unknown }).memory_class;
  if (cls !== "operator_owned" && cls !== "agent_owned" && cls !== "shared_entangled") {
    throw new MemoryClassError("invalid_edge", "derived_from edge must carry a valid memory_class");
  }
}
