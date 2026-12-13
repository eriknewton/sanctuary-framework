
import { spawnSync } from "node:child_process";
import type { Writable } from "node:stream";
import type { ApprovalChannel } from "../principal-policy/approval-channel.js";
import type { ApprovalRequest, ApprovalResponse } from "../principal-policy/types.js";
// Five minutes is the existing default Tier-1 approval window (300 seconds).
const LOCAL_DIALOG_TIMEOUT_MS = 5 * 60 * 1000;
// The response is a short decision; 4 KiB bounds the subprocess output.
const MAX_LOCAL_DIALOG_OUTPUT_BYTES = 4 * 1024;
const ASCII_LINE_FEED = 10;
const ASCII_CARRIAGE_RETURN = 13;
const ASCII_SPACE = 32;
export interface LocalHumanApprovalInteraction extends ApprovalChannel {
  close(): void;
}

export interface MemoryArchiveDialogResult {
  readonly status: number | null;
  readonly signal: NodeJS.Signals | null;
  readonly stdout: Uint8Array;
}

export type MemoryArchiveDialogRunner = (script: Uint8Array) => MemoryArchiveDialogResult;


function write(stream: Writable, text: string): void { stream.write(text); }
/** Shared human-held approval boundary for plaintext memory CLI operations. */
export function createLocalHumanApprovalInteraction(
  dialogRunner: MemoryArchiveDialogRunner | undefined,
  err: Writable,
): LocalHumanApprovalInteraction | null {
  if (process.platform !== "darwin" && dialogRunner === undefined) {
    // A PTY cannot prove a local human. Platforms without the reviewed local
    // dialog boundary fail closed until they gain an equivalent OS primitive.
    write(err, "Error: a local OS approval dialog is unavailable on this platform.\n");
    return null;
  }
  return new MacOsLocalHumanInteraction(dialogRunner ?? runMacOsDialog);
}

/** OS dialog adapter; only an explicit Approve response authorizes the operation. */
export class MacOsLocalHumanInteraction implements LocalHumanApprovalInteraction {
  constructor(private readonly runDialog: MemoryArchiveDialogRunner) {}

  async requestApproval(request: ApprovalRequest): Promise<ApprovalResponse> {
    const prompt =
      "Sanctuary Tier-1 approval required\n\n" +
      `Operation: ${request.operation}\n` +
      `Metadata: ${JSON.stringify(request.context)}`;
    const script = textBytes(
      "const app = Application.currentApplication();\n" +
        "app.includeStandardAdditions = true;\n" +
        "(() => { try {\n" +
        `const chosen = app.displayDialog(${javaScriptString(prompt)}, ` +
        '{buttons: ["Deny", "Approve"], defaultButton: "Deny", ' +
        'cancelButton: "Deny", withTitle: "Sanctuary"});\n' +
        'return chosen.buttonReturned === "Approve" ? "approve" : "deny";\n' +
        '} catch (_) { return "deny"; } })();\n',
    );
    const answerBytes = this.invoke(script);
    try {
      const answer = new TextDecoder().decode(answerBytes).trim();
      return {
        decision: answer === "approve" ? "approve" : "deny",
        decided_at: new Date().toISOString(),
        decided_by: "human",
      };
    } finally {
      answerBytes.fill(0);
    }
  }

  close(): void {}

  private invoke(script: Uint8Array): Uint8Array {
    try {
      const result = this.runDialog(script);
      if (result.status !== 0 || result.signal !== null) {
        result.stdout.fill(0);
        throw new Error("local OS dialog failed");
      }
      const output = trimAsciiWhitespace(result.stdout);
      result.stdout.fill(0);
      return output;
    } finally {
      script.fill(0);
    }
  }
}

function runMacOsDialog(script: Uint8Array): MemoryArchiveDialogResult {
  const result = spawnSync("/usr/bin/osascript", ["-l", "JavaScript", "-"], {
    input: script,
    encoding: null,
    maxBuffer: MAX_LOCAL_DIALOG_OUTPUT_BYTES,
    timeout: LOCAL_DIALOG_TIMEOUT_MS,
    killSignal: "SIGKILL",
    shell: false,
    windowsHide: true,
  });
  const stdout = new Uint8Array(result.stdout ?? new Uint8Array());
  result.stdout?.fill(0);
  result.stderr?.fill(0);
  if (result.error !== undefined) {
    stdout.fill(0);
    throw new Error("local OS dialog failed");
  }
  return { status: result.status, signal: result.signal, stdout };
}

function textBytes(value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function trimAsciiWhitespace(value: Uint8Array): Uint8Array {
  let start = 0;
  let end = value.byteLength;
  while (
    start < end &&
    (value[start] === ASCII_LINE_FEED ||
      value[start] === ASCII_CARRIAGE_RETURN ||
      value[start] === ASCII_SPACE)
  ) start++;
  while (
    end > start &&
    (value[end - 1] === ASCII_LINE_FEED ||
      value[end - 1] === ASCII_CARRIAGE_RETURN ||
      value[end - 1] === ASCII_SPACE)
  ) end--;
  // Uint8Array.from always copies; Buffer.slice would alias the source and be
  // erased when invoke() clears the subprocess output buffer below.
  return Uint8Array.from(value.subarray(start, end));
}

function javaScriptString(value: string): string {
  return JSON.stringify(value);
}
