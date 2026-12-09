/** Compare 500 checks with one pinned producer key, outside the test suite. */
import { performance } from "node:perf_hooks";
import { randomBytes } from "node:crypto";
import { ed25519 } from "@noble/curves/ed25519";
import { verify, verifyStrictFallback } from "../src/core/identity.js";

const CHECKS = 500; // Requested one-minute block burst workload.
const secret = randomBytes(32); // RFC 8032 seed length.
const publicKey = ed25519.getPublicKey(secret);
const messages = Array.from({ length: CHECKS }, (_, seq) => Buffer.from(JSON.stringify({ seq, destination: "measure.example" })));
const signatures = messages.map(message => ed25519.sign(message, secret));
const measure = (check: typeof verify) => {
  const start = performance.now();
  for (let i = 0; i < CHECKS; i++) if (!check(messages[i]!, signatures[i]!, publicKey)) throw new Error("Unexpected rejection");
  return performance.now() - start;
};
console.log(JSON.stringify({ node: process.versions.node, openssl: process.versions.openssl,
  checks: CHECKS, before_ms: measure(verifyStrictFallback), after_ms: measure(verify) }));
