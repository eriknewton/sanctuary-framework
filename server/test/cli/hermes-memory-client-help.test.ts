/**
 * `sanctuary --help`: the hermes-memory-client entry.
 *
 * The entry said writes were not yet available after catalog v2 (#1706) added
 * own-scope saves through the same relay. Help text is read by operators and by
 * agents deciding how to call a component, so it describes what the client is
 * and makes no claim about which memory calls are served (the bridge decides).
 */

import { describe, it, expect } from "vitest";
import { runCli, CLI_SUBPROCESS_TEST_TIMEOUT_MS } from "./helpers/run-cli";

describe("sanctuary --help: hermes-memory-client entry", () => {
  it("describes the client without the stale no-writes claim", async () => {
    const { code, stdout } = await runCli("--help");
    expect(code).toBe(0);
    expect(stdout).toContain("hermes-memory-client");
    expect(stdout).toContain("Scoped memory client for the Hermes memory relay. Launched by Hermes.");
    expect(stdout).not.toContain("writes not yet available");
  }, CLI_SUBPROCESS_TEST_TIMEOUT_MS);
});
