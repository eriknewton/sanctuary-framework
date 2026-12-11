import { PassThrough } from "node:stream";
import { describe, expect, it } from "vitest";
import { encodePrivateFrame } from "../../src/hermes-memory-bridge/framing.js";
import { readNodeFrame } from "./relay-frame-reader.js";

const frame = (value: unknown) => encodePrivateFrame(Buffer.from(JSON.stringify(value)));
const turn = () => new Promise(resolve => setImmediate(resolve));

describe("the relay frame reader", () => {
  it("returns every frame of a chunk that carries several", async () => {
    const socket = new PassThrough();
    socket.write(Buffer.concat([frame({ type: "ready" }), frame({ type: "response" })]));
    expect(await readNodeFrame(socket)).toEqual({ type: "ready" });
    expect(await readNodeFrame(socket)).toEqual({ type: "response" });
  });
  it("keeps a frame that arrives while nobody is reading", async () => {
    const socket = new PassThrough();
    socket.write(frame({ n: 1 }));
    expect(await readNodeFrame(socket)).toEqual({ n: 1 });
    socket.write(frame({ n: 2 }));
    await turn();
    expect(await readNodeFrame(socket)).toEqual({ n: 2 });
  });
  it("joins a frame split across chunks and across reads", async () => {
    const socket = new PassThrough();
    const second = frame({ n: 2 });
    socket.write(Buffer.concat([frame({ n: 1 }), second.subarray(0, 5)]));
    expect(await readNodeFrame(socket)).toEqual({ n: 1 });
    socket.write(second.subarray(5));
    expect(await readNodeFrame(socket)).toEqual({ n: 2 });
  });
  it("rejects the waiting read and every later one after a bad frame", async () => {
    const socket = new PassThrough();
    const waiting = readNodeFrame(socket);
    socket.write(Buffer.alloc(4)); // A zero length is never a valid frame.
    await expect(waiting).rejects.toThrow();
    await expect(readNodeFrame(socket)).rejects.toThrow();
  });
});
