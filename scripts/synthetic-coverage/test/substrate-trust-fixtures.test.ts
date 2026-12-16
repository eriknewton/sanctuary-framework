import { describe, expect, it } from "vitest";
import "../fixtures/substrate-trust/audit-chain-checkpoint.js";
import "../fixtures/substrate-trust/identity-signing.js";
import "../fixtures/substrate-trust/local-state-and-did.js";
import { listClaims } from "../registry.js";

const substrateClaims = listClaims().filter((claim) =>
  ["4", "5", "17", "18"].includes(claim.id),
);
const fixtures = substrateClaims.flatMap((claim) =>
  claim.fixtures.map((fixture) => ({ claim, fixture })),
);

expect(substrateClaims.map((claim) => claim.id).sort()).toEqual([
  "17",
  "18",
  "4",
  "5",
]);
expect(fixtures).toHaveLength(12);

describe("substrate trust synthetic fixtures", () => {
  for (const { claim, fixture } of fixtures) {
    it(`${claim.id}: ${fixture.name}`, async () => {
      const result = await fixture.fn();
      expect(result.passed, result.message).toBe(true);
      expect(result.durationMs).toBeGreaterThanOrEqual(0);
    });
  }
});
