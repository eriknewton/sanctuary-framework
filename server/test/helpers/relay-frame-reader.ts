import type { Duplex } from "node:stream";
import { PrivateFrameDecoder } from "../../src/hermes-memory-bridge/framing.js";

type Frame = Record<string, unknown>;
type Waiter = { resolve: (frame: Frame) => void; reject: (error: unknown) => void };
type ReadableSide = Pick<Duplex, "on">;

class RelayFrameReader {
  private readonly decoder = new PrivateFrameDecoder();
  private readonly frames: Frame[] = [];
  private readonly waiters: Waiter[] = [];
  private failure: unknown;

  constructor(socket: ReadableSide) {
    // Stays attached between reads: a flowing socket drops whatever arrives while nobody listens.
    socket.on("data", (chunk: Buffer) => {
      this.decoder.push(chunk);
      // One chunk may carry several frames, depending only on how the kernel grouped the writes.
      for (let next = this.decoder.next(); next.kind !== "need_more"; next = this.decoder.next()) {
        if (next.kind === "fatal") {
          this.failure = next.error;
          for (const waiter of this.waiters.splice(0)) waiter.reject(next.error);
          return;
        }
        const frame = JSON.parse(Buffer.from(next.body).toString("utf8")) as Frame;
        const waiter = this.waiters.shift();
        if (waiter) waiter.resolve(frame);
        else this.frames.push(frame);
      }
    });
  }

  next(): Promise<Frame> {
    const frame = this.frames.shift();
    if (frame !== undefined) return Promise.resolve(frame);
    if (this.failure !== undefined) return Promise.reject(this.failure);
    return new Promise((resolve, reject) => { this.waiters.push({ resolve, reject }); });
  }
}

const readers = new WeakMap<ReadableSide, RelayFrameReader>();

/** The next frame the bridge sent on this socket, in order. Frames that arrive early wait for their read. */
export function readNodeFrame(socket: ReadableSide): Promise<Frame> {
  let reader = readers.get(socket);
  if (!reader) readers.set(socket, reader = new RelayFrameReader(socket));
  return reader.next();
}
