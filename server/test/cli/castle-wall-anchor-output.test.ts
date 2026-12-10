// fail-before-exempt: Status path selection and output deliberately remain unchanged; the added environment-shim regression passes on the starting source.
import { afterEach, beforeEach, expect, it } from "vitest";
import { mkdir, chmod, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { Writable } from "node:stream";
import { runStatus } from "../../src/cli/castle-wall.js";
import { ED25519_PUBLIC_KEY_BYTES } from "../../src/core/crypto-suite-registry.js";
import { createTempFortress, type TempFortress } from "../helpers/temp-fortress.js";

const PIN = Buffer.alloc(ED25519_PUBLIC_KEY_BYTES, 1); // Intentionally public fixture key.
const FINGERPRINT_HEX_LENGTH = 16; // Status displays the first eight SHA-256 bytes as sixteen hex characters.
const fingerprint = createHash("sha256").update(PIN).digest("hex").slice(0, FINGERPRINT_HEX_LENGTH);
let fortress: TempFortress;
beforeEach(async () => { fortress = await createTempFortress("anchor-output"); await mkdir(fortress.storagePath, { recursive: true }); });
afterEach(async () => { await fortress.cleanup(); });

it.each([
  ["consistent", `Global pin (enforcement anchor): ${fingerprint}\nTrust anchor: CONSISTENT (global pin == signer-helper key)\n`],
  ["broken", `Global pin (enforcement anchor): ${fingerprint}\nTrust anchor: BROKEN (global pin != signer-helper key; box cannot arm until re-pinned)\n`],
  ["unprovisioned", "Global pin (enforcement anchor): none (no global pin provisioned)\nTrust anchor: no global pin provisioned (run 'sanctuary castle-wall re-pin' to install it)\n"],
  ["no client", `Global pin (enforcement anchor): ${fingerprint}\nTrust anchor: global pin matches local fortress key\nNote: the authoritative pin==signer-helper check needs the running daemon/signer helper.\n`],
] as const)("status retains the starting source's exact %s lines", async (kind, expected) => {
  const pinPath = join(fortress.home, "machine-pin");
  if (kind !== "unprovisioned") await writeFile(pinPath, PIN);
  await writeFile(join(fortress.storagePath, "castle-pinned-pubkey.bin"), PIN);
  let text = "";
  await runStatus([], {
    out: new Writable({ write(chunk, _encoding, done) { text += chunk.toString(); done(); } }),
    env: { SANCTUARY_STORAGE_PATH: fortress.storagePath }, platform: "darwin",
    globalPinReader: () => readFile(pinPath), hostAppCandidates: [], signerClientCandidates: [], execSyncFn: () => "",
    ...(kind === "consistent" || kind === "broken" ? { signerClientInvoke: async () => ({
      stdout: (kind === "consistent" ? PIN : Buffer.alloc(ED25519_PUBLIC_KEY_BYTES, 2)).toString("base64url"), stderr: "", code: 0,
    }) } : {}),
  });
  const lines = text.split("\n").filter(line => line.startsWith("Global pin (") || line.startsWith("Trust anchor:") || line.startsWith("Note: the authoritative"));
  expect(lines.join("\n") + "\n").toBe(expected);
});

it("status degrades a signer discovery exception to the unchanged soft fallback", async () => {
  const pinPath = join(fortress.home, "machine-pin");
  await writeFile(pinPath, PIN);
  await writeFile(join(fortress.storagePath, "castle-pinned-pubkey.bin"), PIN);
  let text = "";
  await expect(runStatus([], {
    out: new Writable({ write(chunk, _encoding, done) { text += chunk.toString(); done(); } }),
    env: { SANCTUARY_STORAGE_PATH: fortress.storagePath }, platform: "darwin", execSyncFn: () => "",
    globalPinReader: () => readFile(pinPath), hostAppCandidates: [], signerClientCandidates: [join(fortress.home, "client")],
    fileExistsFn: async () => { throw new Error("discovery unavailable"); },
  })).resolves.toEqual(expect.any(Number));
  expect(text).toContain("Trust anchor: global pin matches local fortress key\n");
  expect(text).not.toContain("Trust anchor: CONSISTENT");
});

it("status still honors the environment-selected signer client", async () => {
  const shim = join(fortress.home, "client");
  const marker = join(fortress.home, "ran");
  await writeFile(shim, `#!/bin/sh\necho ran > '${marker}'\nprintf '%s' '${PIN.toString("base64url")}'\n`);
  await chmod(shim, 0o700); // The fixture must be executable to witness the unchanged status override.
  let text = "";
  await runStatus([], {
    out: new Writable({ write(chunk, _encoding, done) { text += chunk.toString(); done(); } }),
    env: { SANCTUARY_STORAGE_PATH: fortress.storagePath, SANCTUARY_CASTLE_SIGNER_CLIENT: shim }, platform: "darwin",
    globalPinReader: async () => PIN, hostAppCandidates: [], signerClientCandidates: [], execSyncFn: () => "",
  });
  expect(await readFile(marker, "utf8")).toBe("ran\n");
  expect(text).toContain(`Global pin (enforcement anchor): ${fingerprint}\nTrust anchor: CONSISTENT (global pin == signer-helper key)\n`);
});
