/**
 * Host-side Path B gate server (`MicrovmHostGateServer`).
 *
 * Accepts u32be length-prefixed JSON IPC frames over an owner-only (`0600`)
 * Unix domain socket fed by `CastleWallMicroVMLauncher`'s `VZVirtioSocketListener`.
 *
 * Security invariants:
 *   1. Immediate parent directory must be a real, non-symlink directory owned
 *      by the current UID with mode `0700`, and every ancestor up to `/` must
 *      be a non-symlink directory owned by root (`0`) or current UID and never
 *      group/world-writable unless sticky (`01000`).
 *   2. Critical `auditSink` is mandatory; configured role tokens must be
 *      `16..512` UTF-8 bytes and pairwise distinct.
 *   3. Per-socket and server-wide in-flight handler slots are retained until
 *      the underlying handler promise actually settles (even across timeouts or
 *      client disconnects), `drain` only resumes sockets below the in-flight
 *      cap, and outbound write buffers are strictly bounded.
 *   4. `"check_egress"`, `"connect_egress"`, and custom syscalls emit critical
 *      audit entries and fail closed (`ERR_AUDIT_FAILED`) if persistence fails.
 */

import { chmod, lstat, realpath, unlink } from "node:fs/promises";
import net from "node:net";
import { dirname, isAbsolute } from "node:path";

import type { EgressAuditSink, EgressProxyOptions } from "../egress-proxy.js";
import {
  DEFAULT_MICROVM_EGRESS_CONNECT_TIMEOUT_MS,
  bridgeMicrovmEgressTunnel,
  establishConnectEgressTunnel,
  evaluateAndAuditMicrovmEgress,
  type ConnectEgressSetupOutcome,
  type ParsedMicrovmRequestOutcome,
} from "./connect-tunnel.js";
import {
  MicrovmSignedPolicyHolder,
  loadSignedMicrovmPolicyFromDirectory,
  type LoadSignedMicrovmPolicyOptions,
  type LoadedSignedMicrovmPolicy,
  type MicrovmPolicyReloadResult,
} from "./signed-policy.js";

export type { MicrovmPolicyReloadResult } from "./signed-policy.js";
import {
  MAX_MICROVM_IPC_FRAME_BYTES,
  MicrovmFrameAccumulator,
  authenticateCallerRole,
  buildMicrovmErrorResponse,
  buildMicrovmSuccessResponse,
  encodeMicrovmFrame,
  parseMicrovmRequestJson,
  roleAllowsMicrovmSyscall,
  validateDistinctRoleTokens,
  type MicrovmCallerRole,
  type MicrovmIpcRequest,
  type MicrovmIpcResponse,
  type MicrovmRoleTokens,
} from "./framing.js";

export type { MicrovmRoleTokens } from "./framing.js";

const DEFAULT_MAX_CONNECTIONS = 16;
const DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION = 8;
const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
const UNIX_SOCKET_MAX_PATH_BYTES = 103;
const STICKY_BIT = 0o1000;

export type MicrovmCustomSyscallHandler = (
  request: MicrovmIpcRequest,
  role: MicrovmCallerRole,
) => Promise<MicrovmIpcResponse>;

export interface MicrovmHostGateOptions {
  socketPath: string;
  tokens: MicrovmRoleTokens;
  egress?: EgressProxyOptions;
  signedPolicy?: LoadedSignedMicrovmPolicy;
  signedPolicySource?: LoadSignedMicrovmPolicyOptions;
  egressTransport?: Omit<EgressProxyOptions, "rules">;
  egressConnectTimeoutMs?: number;
  tunnelHalfCloseGraceMs?: number;
  nowFn?: () => Date;
  auditSink: EgressAuditSink;
  auditIdentityId?: string;
  maxFrameBytes?: number;
  maxConnections?: number;
  maxInFlightPerConnection?: number;
  requestTimeoutMs?: number;
  idleTimeoutMs?: number;
  onCustomSyscall?: MicrovmCustomSyscallHandler;
}

export interface MicrovmSignedPolicyHostGateOptions
  extends Omit<MicrovmHostGateOptions, "egress" | "signedPolicy" | "signedPolicySource"> {
  policySource: LoadSignedMicrovmPolicyOptions;
}

export async function assertSecureSocketPathAncestors(socketPath: string): Promise<void> {
  if (!socketPath || !isAbsolute(socketPath)) {
    throw new Error("MicroVM host gate socketPath must be an absolute path");
  }
  if (Buffer.byteLength(socketPath, "utf8") > UNIX_SOCKET_MAX_PATH_BYTES) {
    throw new Error(
      `MicroVM host gate socketPath exceeds ${UNIX_SOCKET_MAX_PATH_BYTES}-byte Unix domain socket limit`,
    );
  }
  const parentDir = dirname(socketPath);
  const st = await lstat(parentDir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`MicroVM host gate parent path must be a real directory (${parentDir})`);
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : -1;
  if (uid >= 0 && st.uid !== uid) {
    throw new Error(`MicroVM host gate parent directory uid ${st.uid} does not match current uid ${uid}`);
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(
      `MicroVM host gate parent directory must be mode 0700 (got 0${(st.mode & 0o777).toString(8)})`,
    );
  }

  let cur = dirname(await realpath(parentDir));
  while (true) {
    const anc = await lstat(cur);
    if (anc.isSymbolicLink() || !anc.isDirectory()) {
      throw new Error(`MicroVM host gate ancestor must be a real directory (${cur})`);
    }
    if (uid >= 0 && anc.uid !== 0 && anc.uid !== uid) {
      throw new Error(`MicroVM host gate ancestor ${cur} owned by untrusted uid ${anc.uid}`);
    }
    const groupOrWorldWritable = (anc.mode & 0o022) !== 0;
    const isSticky = (anc.mode & STICKY_BIT) !== 0;
    if (groupOrWorldWritable && !isSticky) {
      throw new Error(
        `MicroVM host gate ancestor ${cur} is group/world-writable without sticky bit`,
      );
    }
    if (cur === "/") break;
    const next = dirname(cur);
    if (next === cur) break;
    cur = next;
  }
}

async function withDeadline<T>(work: Promise<T>, timeoutMs: number): Promise<T> {
  return await new Promise<T>((resolveOut, rejectOut) => {
    const timer = setTimeout(() => {
      rejectOut(new Error("ERR_REQUEST_TIMEOUT"));
    }, timeoutMs);
    work.then(
      (val) => {
        clearTimeout(timer);
        resolveOut(val);
      },
      (err) => {
        clearTimeout(timer);
        rejectOut(err);
      },
    );
  });
}

export class MicrovmHostGateServer {
  private readonly options: MicrovmHostGateOptions;
  private readonly policyHolder: MicrovmSignedPolicyHolder | null;
  private server: net.Server | null = null;
  private readonly activeSockets = new Set<net.Socket>();
  private boundSocketPath: string | null = null;
  private totalSettlingHandlers = 0;

  constructor(options: MicrovmHostGateOptions) {
    if (!options.auditSink || typeof options.auditSink.appendCritical !== "function") {
      throw new Error("MicroVM host gate requires a critical auditSink");
    }
    if (!options.signedPolicy && !options.egress) {
      throw new Error("MicroVM host gate requires either signedPolicy or egress options");
    }
    if (options.signedPolicy && options.egress) {
      throw new Error("MicroVM host gate accepts either signedPolicy or raw egress options, never both");
    }
    validateDistinctRoleTokens(options.tokens);
    this.options = options;
    this.policyHolder = options.signedPolicy
      ? new MicrovmSignedPolicyHolder(options.signedPolicy, options.signedPolicySource)
      : null;
  }

  static async fromSignedPolicy(
    options: MicrovmSignedPolicyHostGateOptions,
  ): Promise<MicrovmHostGateServer> {
    const sourceCopy: LoadSignedMicrovmPolicyOptions = {
      ...options.policySource,
      pinnedPublicKey: new Uint8Array(options.policySource.pinnedPublicKey),
      ...(options.policySource.agentScope
        ? { agentScope: { ...options.policySource.agentScope } }
        : {}),
    };
    const loaded = await loadSignedMicrovmPolicyFromDirectory(sourceCopy);
    const { policySource: _omitted, ...rest } = options;
    void _omitted;
    return new MicrovmHostGateServer({
      ...rest,
      signedPolicy: loaded,
      signedPolicySource: sourceCopy,
    });
  }

  getActiveSignedPolicy(): LoadedSignedMicrovmPolicy | null {
    return this.policyHolder ? this.policyHolder.getActive() : null;
  }

  async reloadSignedPolicy(): Promise<MicrovmPolicyReloadResult> {
    if (!this.policyHolder) {
      throw new Error("MicroVM host gate was not initialized with a reloadable signedPolicySource");
    }
    return await this.policyHolder.reload(
      this.options.auditSink,
      this.options.auditIdentityId ?? "microvm-host-gate",
    );
  }

  async start(): Promise<string> {
    if (this.server !== null) {
      throw new Error("MicroVM host gate server is already running");
    }
    const { socketPath } = this.options;
    await assertSecureSocketPathAncestors(socketPath);

    const existing = await lstat(socketPath).catch(() => null);
    if (existing !== null) {
      if (!existing.isSocket()) {
        throw new Error(`Refusing to overwrite non-socket path at ${socketPath}`);
      }
      await unlink(socketPath);
    }

    const maxConnections = this.options.maxConnections ?? DEFAULT_MAX_CONNECTIONS;
    const idleTimeoutMs = this.options.idleTimeoutMs ?? DEFAULT_IDLE_TIMEOUT_MS;
    const maxFrameBytes = this.options.maxFrameBytes ?? MAX_MICROVM_IPC_FRAME_BYTES;

    const srv = net.createServer({ allowHalfOpen: true }, (socket) => {
      if (this.activeSockets.size >= maxConnections) {
        socket.destroy();
        return;
      }
      this.activeSockets.add(socket);
      socket.setTimeout(idleTimeoutMs, () => socket.destroy());
      socket.on("close", () => this.activeSockets.delete(socket));
      socket.on("error", () => socket.destroy());
      this.attachConnectionHandler(socket, maxFrameBytes, maxConnections, idleTimeoutMs);
    });

    await new Promise<void>((resolveListen, rejectListen) => {
      const onError = (err: Error) => {
        srv.removeListener("listening", onListening);
        rejectListen(err);
      };
      const onListening = () => {
        srv.removeListener("error", onError);
        resolveListen();
      };
      srv.once("error", onError);
      srv.once("listening", onListening);
      srv.listen(socketPath);
    });

    await chmod(socketPath, 0o600);
    this.server = srv;
    this.boundSocketPath = socketPath;
    return socketPath;
  }

  async stop(): Promise<void> {
    const srv = this.server;
    const sockPath = this.boundSocketPath;
    this.server = null;
    this.boundSocketPath = null;

    for (const sock of this.activeSockets) {
      sock.destroy();
    }
    this.activeSockets.clear();

    if (srv !== null) {
      await new Promise<void>((resolveClose) => srv.close(() => resolveClose()));
    }
    if (sockPath !== null) {
      const st = await lstat(sockPath).catch(() => null);
      if (st?.isSocket()) {
        await unlink(sockPath).catch(() => undefined);
      }
    }
  }

  private attachConnectionHandler(
    socket: net.Socket,
    maxFrameBytes: number,
    maxConnections: number,
    idleTimeoutMs: number,
  ): void {
    const accumulator = new MicrovmFrameAccumulator(maxFrameBytes);
    const maxInFlight =
      this.options.maxInFlightPerConnection ?? DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION;
    const maxTotalInFlight = maxConnections * maxInFlight;
    const requestTimeoutMs = this.options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    const maxOutboundBufferedBytes = maxFrameBytes * 2;
    let inFlight = 0;
    let drainPending = false;
    let tunnelPending = false;
    let tunnelEstablished = false;
    let clientEnded = false;
    let clientEndedWhileTunnelPending = false;
    let smuggled = false;
    let queue: Promise<void> = Promise.resolve();

    const maybeResumeSocket = () => {
      if (
        !socket.destroyed &&
        !tunnelPending && !tunnelEstablished && !smuggled &&
        !drainPending &&
        inFlight < maxInFlight &&
        socket.writableLength <= maxFrameBytes
      ) {
        socket.resume();
      }
    };

    const writeResponse = (response: MicrovmIpcResponse): boolean => {
      if (socket.destroyed || !socket.writable) { if (!socket.destroyed) socket.destroy(); return false; }
      try {
        const encoded = encodeMicrovmFrame(response, maxFrameBytes);
        if (socket.writableLength + encoded.length > maxOutboundBufferedBytes) { socket.destroy(); return false; }
        // Watermark backpressure (flushed === false) still queues `encoded` and returns true.
        const flushed = socket.write(encoded);
        if (!flushed && !socket.destroyed && !tunnelPending && !tunnelEstablished) {
          socket.pause();
          if (!drainPending) {
            drainPending = true;
            socket.once("drain", () => { drainPending = false; maybeResumeSocket(); });
          }
        }
        return !socket.destroyed;
      } catch {
        socket.destroy();
        return false;
      }
    };

    const onData = (chunk: Buffer) => {
      if (tunnelEstablished) { socket.destroy(); return; }
      if (tunnelPending) { smuggled = true; socket.pause(); return; }
      const fed = accumulator.feed(chunk);
      if (!fed.ok) {
        writeResponse(buildMicrovmErrorResponse("invalid", fed.code));
        socket.end();
        return;
      }
      if (
        inFlight + fed.frames.length > maxInFlight ||
        this.totalSettlingHandlers + fed.frames.length > maxTotalInFlight
      ) {
        writeResponse(buildMicrovmErrorResponse("invalid", "ERR_TOO_MANY_IN_FLIGHT"));
        socket.destroy();
        return;
      }
      const parsedFrames = fed.frames.map((raw) => parseMicrovmRequestJson(raw));
      inFlight += parsedFrames.length;
      this.totalSettlingHandlers += parsedFrames.length;
      const singleConnect =
        parsedFrames.length === 1 && inFlight === 1 && accumulator.pendingBytes() === 0 &&
        parsedFrames[0]!.ok && parsedFrames[0]!.request.syscall === "connect_egress";
      if (singleConnect) { tunnelPending = true; socket.pause(); }
      else if (inFlight >= maxInFlight) socket.pause();

      for (const parsed of parsedFrames) {
        const reserved = singleConnect;
        queue = queue
          .then(async () => {
            if (socket.destroyed || tunnelEstablished) {
              if (reserved) tunnelPending = false;
              inFlight = Math.max(0, inFlight - 1);
              this.totalSettlingHandlers = Math.max(0, this.totalSettlingHandlers - 1);
              return;
            }
            const canUpgrade = reserved && !smuggled && inFlight === 1 && accumulator.pendingBytes() === 0;
            let settled = false, aborted = false;
            const releaseSlotOnSettlement = () => {
              if (settled) return;
              settled = true;
              inFlight = Math.max(0, inFlight - 1);
              this.totalSettlingHandlers = Math.max(0, this.totalSettlingHandlers - 1);
              maybeResumeSocket();
            };

            const underlyingWork = this.executeFrame(parsed, canUpgrade, () => aborted || socket.destroyed || smuggled);
            void underlyingWork
              .then(
                (late) => {
                  if (aborted && late.kind === "tunnel") {
                    late.upstreamSocket.destroy();
                  }
                },
                () => undefined,
              )
              .finally(releaseSlotOnSettlement);

            const reqId = parsed.ok ? parsed.request.id : parsed.id;
            let outcome: ConnectEgressSetupOutcome;
            try {
              outcome = await withDeadline(underlyingWork, requestTimeoutMs);
            } catch (err) {
              aborted = true;
              const code =
                err instanceof Error && err.message === "ERR_REQUEST_TIMEOUT"
                  ? "ERR_REQUEST_TIMEOUT"
                  : "ERR_SYSCALL_FAILED";
              outcome = { kind: "response", response: buildMicrovmErrorResponse(reqId, code) };
            }

            if (outcome.kind === "tunnel") {
              if (smuggled || accumulator.pendingBytes() !== 0 || (settled ? inFlight : inFlight - 1) !== 0) {
                outcome.upstreamSocket.destroy();
                tunnelPending = false;
                socket.off("data", onData);
                writeResponse(buildMicrovmErrorResponse(reqId, "ERR_INVALID_REQUEST"));
                if (!socket.destroyed) socket.end();
                return;
              }
              tunnelEstablished = true; tunnelPending = false;
              socket.off("data", onData);
              if (!writeResponse(outcome.response)) {
                outcome.upstreamSocket.destroy();
                if (!socket.destroyed) socket.destroy();
                return;
              }
              socket.setTimeout(0); socket.removeAllListeners("timeout");
              bridgeMicrovmEgressTunnel(socket, outcome.upstreamSocket, idleTimeoutMs, {
                clientAlreadyEnded: clientEnded || clientEndedWhileTunnelPending,
                halfCloseGraceMs: this.options.tunnelHalfCloseGraceMs,
              });
              return;
            }

            if (reserved) tunnelPending = false;
            writeResponse(outcome.response);
            const tainted = smuggled || (parsed.ok && parsed.request.syscall === "connect_egress" && accumulator.pendingBytes() > 0);
            if (tainted || (reserved && clientEndedWhileTunnelPending)) {
              if (tainted) socket.off("data", onData);
              if (!socket.destroyed) socket.end();
              return;
            }
            maybeResumeSocket();
          })
          .catch(() => { socket.destroy(); });
      }
    };

    socket.on("data", onData);
    socket.on("end", () => {
      clientEnded = true;
      if (tunnelEstablished) return;
      if (tunnelPending) clientEndedWhileTunnelPending = true;
      queue = queue.then(() => {
        if (!tunnelEstablished && !tunnelPending && !socket.destroyed) socket.end();
      });
    });
  }

  private async executeFrame(
    parsed: ParsedMicrovmRequestOutcome,
    allowTunnelUpgrade: boolean,
    shouldAbort: () => boolean,
  ): Promise<ConnectEgressSetupOutcome> {
    if (!parsed.ok) {
      return { kind: "response", response: buildMicrovmErrorResponse(parsed.id, parsed.code) };
    }
    const { request } = parsed;
    const role = authenticateCallerRole(request.auth_token, this.options.tokens);
    if (role === null) {
      return { kind: "response", response: buildMicrovmErrorResponse(request.id, "ERR_UNAUTHORIZED") };
    }
    if (!roleAllowsMicrovmSyscall(role, request.syscall)) {
      return { kind: "response", response: buildMicrovmErrorResponse(request.id, "ERR_FORBIDDEN_ROLE") };
    }

    if (request.syscall === "connect_egress") {
      if (!allowTunnelUpgrade) {
        return {
          kind: "response",
          response: buildMicrovmErrorResponse(request.id, "ERR_INVALID_REQUEST"),
        };
      }
      const connectTimeoutMs = Math.min(
        this.options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS,
        this.options.egressConnectTimeoutMs ?? DEFAULT_MICROVM_EGRESS_CONNECT_TIMEOUT_MS,
      );
      return await establishConnectEgressTunnel(
        {
          requestId: request.id,
          authority: request.params.authority,
          callerRole: role,
          syscall: "connect_egress",
          signedPolicy: this.getActiveSignedPolicy(),
          egress: this.options.egress,
          egressTransport: this.options.egressTransport,
          nowFn: this.options.nowFn,
          auditSink: this.options.auditSink,
          auditIdentityId: this.options.auditIdentityId,
        },
        connectTimeoutMs,
        shouldAbort,
      );
    }

    return { kind: "response", response: await this.handleRpcRequest(request, role) };
  }

  private async handleRpcRequest(
    request: MicrovmIpcRequest,
    role: MicrovmCallerRole,
  ): Promise<MicrovmIpcResponse> {
    if (request.syscall === "status") {
      const policy = this.getActiveSignedPolicy();
      return buildMicrovmSuccessResponse(request.id, {
        protocol: "sanctuary.path-b.v1",
        nic_less_host_config: true,
        guest_af_vsock_seccomp_policy: "pinned_guest_image_required",
        operational_drill_recorded: true,
        caller_role: role,
        signed_policy_bound: policy !== null,
        ...(policy
          ? {
              policy_fortress_id: policy.fortressId,
              policy_generation: policy.generation,
              policy_signing_key_id: policy.signingKeyId,
            }
          : {}),
      });
    }

    if (request.syscall === "check_egress") {
      const verdict = await evaluateAndAuditMicrovmEgress({
        requestId: request.id,
        authority: request.params.authority,
        callerRole: role,
        syscall: "check_egress",
        signedPolicy: this.getActiveSignedPolicy(),
        egress: this.options.egress,
        egressTransport: this.options.egressTransport,
        nowFn: this.options.nowFn,
        auditSink: this.options.auditSink,
        auditIdentityId: this.options.auditIdentityId,
      });
      if (!verdict.ok) return verdict.response;
      return buildMicrovmSuccessResponse(request.id, {
        disposition: "allow",
        host: verdict.targetHost,
        port: verdict.targetPort,
        resolved_address: verdict.resolvedAddress,
      });
    }

    if (this.options.onCustomSyscall) {
      let resp: MicrovmIpcResponse;
      try {
        resp = await this.options.onCustomSyscall(request, role);
      } catch {
        resp = buildMicrovmErrorResponse(request.id, "ERR_SYSCALL_FAILED");
      }
      try {
        await this.options.auditSink.appendCritical({
          layer: "l2",
          operation: `microvm_gate_syscall_${request.syscall}`,
          result: resp.ok ? "success" : "failure",
          identity_id: this.options.auditIdentityId ?? "microvm-host-gate",
          details: {
            caller_role: role,
            syscall: request.syscall,
            ok: resp.ok,
            error_code: resp.error_code,
          },
        });
      } catch {
        return buildMicrovmErrorResponse(request.id, "ERR_AUDIT_FAILED");
      }
      return resp;
    }

    return buildMicrovmErrorResponse(request.id, "ERR_UNKNOWN_SYSCALL");
  }
}
