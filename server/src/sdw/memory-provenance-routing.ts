
import type { SdwMemoryIntegrityState } from "./records.js";
import type { MemoryProvenanceCompanion } from "./memory-provenance-contract.js";

/** The one C4 predicate every future outbound-sync producer must call. */
export function isMemoryProvenanceOutboundSyncEligible(input: {
  readonly state: SdwMemoryIntegrityState;
  readonly companionVerified: boolean;
  readonly companion: MemoryProvenanceCompanion;
  readonly quarantined: boolean;
}): boolean {
  return input.state === "state_COMPLETE" &&
    input.companionVerified &&
    !input.quarantined &&
    input.companion.admission.body.origin_trust_tier !== "legacy_unattested";
}
