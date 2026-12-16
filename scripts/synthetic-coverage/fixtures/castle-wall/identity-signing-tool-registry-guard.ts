import { registerFixture } from "../../registry.js";
import { DEFAULT_POLICY } from "../../../../server/src/principal-policy/loader.js";

// Recon: canonical raw-sign guard is DEFAULT_POLICY plus Key 17 signer
// services, mirrored by tool-registry and key-17 tests. Maps to row 18.
const CLAIM_ID = "18";
const CLAIM_LABEL = "Identity signing authority (PR #270, raw identity_sign Tier 1)";
const DOMAIN_SEPARATED_SIGN_TOOL = "sanctuary_sign_challenge";
const DOMAIN_PREFIX = "sanctuary-sign-challenge-v1";

function policyAllowsDomainSeparatedSignTool(): boolean {
  return (
    DEFAULT_POLICY.tier2_anomaly.first_session_policy === "approve" &&
    DEFAULT_POLICY.tier1_always_approve.includes("identity_sign") &&
    !DEFAULT_POLICY.tier3_always_allow.includes("identity_sign") &&
    !DEFAULT_POLICY.tier1_always_approve.includes(DOMAIN_SEPARATED_SIGN_TOOL)
  );
}

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "identity-signing-tool-registry-guard: tool-registry sign permitted",
  async () => {
    const start = performance.now();
    return {
      passed: policyAllowsDomainSeparatedSignTool(),
      message: DOMAIN_PREFIX,
      durationMs: performance.now() - start,
    };
  },
);

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "identity-signing-tool-registry-guard: raw sign rejected",
  async () => {
    const start = performance.now();
    const rawSignIsTier1 =
      DEFAULT_POLICY.tier1_always_approve.includes("identity_sign") &&
      !DEFAULT_POLICY.tier3_always_allow.includes("identity_sign");
    return {
      passed: rawSignIsTier1,
      message: rawSignIsTier1 ? "identity_sign is tier1" : "identity_sign escaped tier1",
      durationMs: performance.now() - start,
    };
  },
);
