import { strict as assert } from "node:assert";
import { publicKeyToDid } from "../../../../server/src/core/identity.js";
import { fromBase64url } from "../../../../server/src/core/encoding.js";
import { generateRandomKey } from "../../../../server/src/core/random.js";
import { StateStore } from "../../../../server/src/cognitive/state-store.js";
import { registerFixture } from "../../registry.js";
import { callTool, makeL1Rig, outcome, ROW_STATE_ENCRYPTION, ROW_STATE_ENCRYPTION_LABEL, ROW_DID_KEY, ROW_DID_KEY_LABEL } from "./helpers.js";

const namespace = "synthetic-memory";
const key = "one";
const value = "synthetic plaintext must not appear at rest";
async function seeded() {
  const rig = makeL1Rig();
  const identity = await callTool(rig.tools, "identity_create", { label: "synthetic-state" });
  const written = await callTool(rig.tools, "state_write", { namespace, key, value, identity_id: identity.identity_id });
  assert.equal(written.error, undefined);
  const raw = await rig.storage.read(namespace, key);
  assert.ok(raw);
  return { ...rig, identity, raw };
}

// These witnesses exercise retained production tools, independent of the retired mesh.
registerFixture(ROW_STATE_ENCRYPTION, ROW_STATE_ENCRYPTION_LABEL, "local state tools encrypt and read back", async () => outcome(performance.now(), async () => {
  const rig = await seeded();
  try {
    assert.ok(!Buffer.from(rig.raw).toString().includes(value));
    const read = await callTool(rig.tools, "state_read", { namespace, key });
    assert.equal(read.value, value);
    return true;
  } finally { rig.masterKey.fill(0); }
}, "state round-trip preserves plaintext only inside the reader"));

registerFixture(ROW_STATE_ENCRYPTION, ROW_STATE_ENCRYPTION_LABEL, "another master cannot read local state", async () => outcome(performance.now(), async () => {
  const rig = await seeded();
  const otherMaster = generateRandomKey();
  try {
    await assert.rejects(new StateStore(rig.storage, otherMaster).read(namespace, key, fromBase64url(rig.identity.public_key as string)));
    return true;
  } finally { rig.masterKey.fill(0); otherMaster.fill(0); }
}, "wrong-master reads refuse"));

registerFixture(ROW_STATE_ENCRYPTION, ROW_STATE_ENCRYPTION_LABEL, "modified ciphertext is refused", async () => outcome(performance.now(), async () => {
  const rig = await seeded();
  try {
    const entry = JSON.parse(Buffer.from(rig.raw).toString());
    // Flip one encoded ciphertext character while preserving the JSON envelope.
    entry.payload.ct = (entry.payload.ct[0] === "A" ? "B" : "A") + entry.payload.ct.slice(1);
    await rig.storage.write(namespace, key, Buffer.from(JSON.stringify(entry)));
    await assert.rejects(new StateStore(rig.storage, rig.masterKey).read(namespace, key, fromBase64url(rig.identity.public_key as string)));
    return true;
  } finally { rig.masterKey.fill(0); }
}, "the production reader authenticates stored bytes"));

// Must match the W3C vectors in server/test/identity-did-key.test.ts.
const vectors = [
  ["095f9a1a595dde755d82786864ad03dfa5a4fbd68832566364e2b65e13cc9e44", "did:key:z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP"],
  ["2e6fcce36701dc791488e0d0b1745cc1e33a4c1c9fcc41c63bd343dbbe0970e6", "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"],
] as const;
for (const [publicKey, did] of vectors) registerFixture(ROW_DID_KEY, ROW_DID_KEY_LABEL, `canonical DID vector ${did}`, async () => outcome(performance.now(), () => {
  assert.equal(publicKeyToDid(Buffer.from(publicKey, "hex")), did);
  return true;
}, "Ed25519 multicodec and base58btc match the published vector"));
registerFixture(ROW_DID_KEY, ROW_DID_KEY_LABEL, "identity creation uses canonical DID encoding", async () => outcome(performance.now(), async () => {
  const rig = makeL1Rig();
  try {
    const identity = await callTool(rig.tools, "identity_create", { label: "synthetic-did" });
    assert.equal(identity.did, publicKeyToDid(fromBase64url(identity.public_key as string)));
    return true;
  } finally { rig.masterKey.fill(0); }
}, "the shipped identity tool consumes canonical encoding"));
