// fail-before-exempt: simplification: Wave 1B feature museum excision
/**
 * Exit machinery Slice 1 — memory-class minting, conservative partition,
 * first-class consent, and exit tombstone (intent-to-remove, not erasure).
 *
 * The load-bearing assertion is the conservative default: a record whose stamp
 * did NOT arrive through the sealed minter (bypassed / re-minted / absent)
 * defaults to operator_owned/shared_entangled and is EXCLUDED from the bundle —
 * it can never default to agent_owned.
 */

import { describe, expect, it } from "vitest";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import {
  mintProvenanceStamp,
  classifyMemoryClass,
  isSealedStamp,
  assertSealedStamp,
  serializeStamp,
  MemoryClassError,
  type SealedProvenanceStamp,
} from "../../src/cognitive/memory-class.js";

describe("memory-class classification (deterministic, no ML)", () => {
  it("operator-authored writes are operator_owned", () => {
    expect(
      classifyMemoryClass({ origin_actor: "operator", origin_ref: "op", lineage_id: "l1" }),
    ).toBe("operator_owned");
  });

  it("system bookkeeping is operator_owned (stays with the fortress)", () => {
    expect(
      classifyMemoryClass({ origin_actor: "system", origin_ref: "sys", lineage_id: "l1" }),
    ).toBe("operator_owned");
  });

  it("agent writes with no operator lineage are agent_owned", () => {
    expect(
      classifyMemoryClass({ origin_actor: "agent", origin_ref: "ag", lineage_id: "l1" }),
    ).toBe("agent_owned");
  });

  it("agent writes derived from operator data are promoted to shared_entangled", () => {
    expect(
      classifyMemoryClass({
        origin_actor: "agent",
        origin_ref: "ag",
        lineage_id: "l2",
        derived_from: [{ lineage_id: "l1", memory_class: "operator_owned" }],
      }),
    ).toBe("shared_entangled");
  });

  it("agent writes derived from shared data are also shared_entangled", () => {
    expect(
      classifyMemoryClass({
        origin_actor: "agent",
        origin_ref: "ag",
        lineage_id: "l3",
        derived_from: [{ lineage_id: "l2", memory_class: "shared_entangled" }],
      }),
    ).toBe("shared_entangled");
  });

  it("unattributed classifies shared_entangled from its origin alone, whatever its edges", () => {
    for (const derived_from of [
      undefined,
      [],
      [{ lineage_id: "op", memory_class: "operator_owned" as const }],
      [{ lineage_id: "ag", memory_class: "agent_owned" as const }],
      [{ lineage_id: "sh", memory_class: "shared_entangled" as const }],
    ]) {
      expect(
        classifyMemoryClass({ origin_actor: "unattributed", origin_ref: "u", lineage_id: "l1", derived_from }),
      ).toBe("shared_entangled");
    }
  });

  it("a class cannot be injected — the agent's only influence is derived_from", () => {
    // There is no input field through which a caller declares the class; the
    // minter computes it. An agent that wants agent_owned can only succeed by
    // recording no operator/shared edge (the disclosed A1 residual), not by
    // declaring a class.
    const stamp = mintProvenanceStamp({
      origin_actor: "agent",
      origin_ref: "ag",
      lineage_id: "l1",
    });
    expect(stamp.memory_class).toBe("agent_owned");
    // @ts-expect-error — memory_class is not a mintable input field.
    void (() => mintProvenanceStamp({ origin_actor: "agent", origin_ref: "a", lineage_id: "l", memory_class: "agent_owned" }));
  });
});

describe("sealed minter (anti-forgery)", () => {
  it("a minted stamp is sealed; a hand-built look-alike is not", () => {
    const sealed = mintProvenanceStamp({ origin_actor: "agent", origin_ref: "a", lineage_id: "l1" });
    expect(isSealedStamp(sealed)).toBe(true);

    const forgery = {
      memory_class: "agent_owned",
      origin_actor: "agent",
      origin_ref: "a",
      lineage_id: "l1",
      written_at: new Date().toISOString(),
      derived_from: [],
    };
    expect(isSealedStamp(forgery)).toBe(false);
    expect(() => assertSealedStamp(forgery)).toThrow(MemoryClassError);
  });

  it("serialized stamp is intentionally NOT sealed (seal is in-process, not persisted)", () => {
    const sealed = mintProvenanceStamp({ origin_actor: "agent", origin_ref: "a", lineage_id: "l1" });
    const plain = serializeStamp(sealed);
    // Round-trips the data...
    expect(plain.memory_class).toBe("agent_owned");
    // ...but the JSON form is NOT a sealed credential.
    expect(isSealedStamp(plain)).toBe(false);
    expect(isSealedStamp(JSON.parse(JSON.stringify(plain)))).toBe(false);
  });

  it("an unattributed stamp with lineage cannot be minted", () => {
    for (const memory_class of ["operator_owned", "agent_owned", "shared_entangled"] as const) {
      expect(() =>
        mintProvenanceStamp({
          origin_actor: "unattributed",
          origin_ref: "u",
          lineage_id: "l1",
          derived_from: [{ lineage_id: "l0", memory_class }],
        }),
      ).toThrow(MemoryClassError);
    }
    const stamp = mintProvenanceStamp({ origin_actor: "unattributed", origin_ref: "u", lineage_id: "l1" });
    expect(isSealedStamp(stamp)).toBe(true);
    expect(serializeStamp(stamp)).toMatchObject({ origin_actor: "unattributed", memory_class: "shared_entangled", derived_from: [] });
    expect(Object.hasOwn(serializeStamp(stamp), "derived_from_edges")).toBe(false);
  });

  it("rejects invalid origin actor and empty refs", () => {
    expect(() =>
      mintProvenanceStamp({
        // @ts-expect-error invalid actor
        origin_actor: "intruder",
        origin_ref: "a",
        lineage_id: "l1",
      }),
    ).toThrow(MemoryClassError);
    expect(() =>
      mintProvenanceStamp({ origin_actor: "agent", origin_ref: "", lineage_id: "l1" }),
    ).toThrow(MemoryClassError);
  });
});
