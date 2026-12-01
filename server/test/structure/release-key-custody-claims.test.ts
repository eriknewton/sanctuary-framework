/**
 * The release guide and the pinned-key comment may not claim a custody or
 * rotation path the release pipeline does not have.
 *
 * Clients pin one release-signing public key, and the signer and the key-parity
 * check accept exactly one key, so a key change is never transparent to
 * existing installs. Both texts once claimed a backup copy of the seed and a
 * rotation "with zero client impact"; neither existed. This test keeps those
 * claims from returning. If a real backup or a two-key transition ships, change
 * this test in the same change that documents it.
 */
import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = join(fileURLToPath(import.meta.url), "..", "..", "..", "..");

const surfaces = {
  "the release guide": join(repoRoot, ".github", "RELEASING.md"),
  "the pinned-key comment": join(repoRoot, "server", "src", "release-manifest.ts"),
} as const;

/** Comment markers and line breaks removed, so a phrase wrapped across comment lines still matches. */
function prose(path: string): string {
  return readFileSync(path, "utf8")
    .replace(/^\s*\*\s?/gm, " ")
    .replace(/\s+/g, " ")
    .toLowerCase();
}

describe("release-signing key custody claims", () => {
  for (const [name, path] of Object.entries(surfaces)) {
    it(`${name} claims no escrow or backup copy of the signing seed`, () => {
      expect(prose(path)).not.toMatch(/escrow/);
    });

    it(`${name} claims no key change that is transparent to installed clients`, () => {
      const text = prose(path);
      expect(text).not.toMatch(/zero client impact/);
      expect(text).not.toMatch(/one-line change to this constant/);
      expect(text).not.toMatch(/complete the key rotation on both surfaces/);
    });
  }
});
