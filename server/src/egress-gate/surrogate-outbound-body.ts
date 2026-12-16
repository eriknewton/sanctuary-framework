/**
 * Bounded pre-dial outbound body collector for `credential-surrogate` forward mode.
 *
 * Reads exact `expectedLength` octets over loopback before any upstream TCP/TLS
 * dial or helper query occurs, enforcing `SURROGATE_OUTBOUND_BODY_DEADLINE_MS`
 * and zeroizing intermediate chunk copies before returning.
 */

import type http from "node:http";
import { SURROGATE_OUTBOUND_BODY_DEADLINE_MS } from "../credential-surrogate/index.js";

export type SurrogateBodyReadOutcome =
  | { readonly tag: "body"; readonly body: Buffer }
  | { readonly tag: "refusal"; readonly refusal: "body_length_mismatch" }
  | null;

export function readSurrogateBoundedBody(
  request: http.IncomingMessage,
  expectedLength: number,
  stopped: () => boolean,
  onBytes: (delta: number) => number,
  deadlineMs: number = SURROGATE_OUTBOUND_BODY_DEADLINE_MS,
): Promise<SurrogateBodyReadOutcome> {
  return new Promise<SurrogateBodyReadOutcome>((resolve) => {
    const chunks: Buffer[] = [];
    let settled = false;
    let total = 0;

    const clearChunks = (): void => {
      for (const chunk of chunks) chunk.fill(0);
      chunks.length = 0;
    };

    const cleanup = (): void => {
      clearTimeout(timer);
      request.removeListener("data", onData);
      request.removeListener("end", onEnd);
      request.removeListener("aborted", onAborted);
      request.removeListener("close", onClose);
      request.socket.removeListener("close", onClose);
    };

    const finish = (outcome: SurrogateBodyReadOutcome): void => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(outcome);
    };

    const onData = (chunk: Buffer): void => {
      if (settled) return;
      total = onBytes(chunk.length);
      if (total > expectedLength) {
        request.pause();
        clearChunks();
        finish({ tag: "refusal", refusal: "body_length_mismatch" });
        return;
      }
      chunks.push(Buffer.from(chunk));
    };

    const onEnd = (): void => {
      if (settled) return;
      if (total !== expectedLength) {
        clearChunks();
        finish({ tag: "refusal", refusal: "body_length_mismatch" });
        return;
      }
      const combined = Buffer.concat(chunks, expectedLength);
      clearChunks();
      finish({ tag: "body", body: combined });
    };

    const onAborted = (): void => {
      clearChunks();
      finish({ tag: "refusal", refusal: "body_length_mismatch" });
    };

    const onClose = (): void => {
      if (settled) return;
      clearChunks();
      finish(stopped() ? null : { tag: "refusal", refusal: "body_length_mismatch" });
    };

    const timer = setTimeout(() => {
      clearChunks();
      finish({ tag: "refusal", refusal: "body_length_mismatch" });
    }, deadlineMs);

    // Attach terminal listeners before `data`, since `on("data")` resumes a paused Readable.
    request.once("end", onEnd);
    request.once("aborted", onAborted);
    request.once("close", onClose);
    request.socket.once("close", onClose);
    request.on("data", onData);
    request.resume();
  });
}
