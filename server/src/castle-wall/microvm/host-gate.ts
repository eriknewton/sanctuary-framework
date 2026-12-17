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
 *   4. Both `"check_egress"` and custom syscalls emit critical audit entries
 *      and fail closed (`ERR_AUDIT_FAILED`) if audit persistence fails.
 */

import { chmod, lstat, realpath, unlink } from "node:fs/promises";
import net from "node:net";
import { dirname, isAbsolute } from "node:path";

import { describeUntrusted } from "../../errors/index.js";
import {
  decideEgressProxyConnect,
  type EgressAuditSink,
  type EgressProxyOptions,
} from "../egress-proxy.js";
import {
  MicrovmSignedPolicyHolder,
  evaluateSignedMicrovmEgress,
  loadSignedMicrovmPolicyFromDirectory,
  type LoadSignedMicrovmPolicyOptions,
  type LoadedSignedMicrovmPolicy,
  type MicrovmPolicyReloadResult,
} from "./signed-policy.js";

export type { MicrovmPolicyReloadResult } from "./signed-policy.js";
import {
  MAX_MICROVM_AUTH_TOKEN_BYTES,
  MAX_MICROVM_IPC_FRAME_BYTES,
  MIN_MICROVM_AUTH_TOKEN_BYTES,
  MicrovmFrameAccumulator,
  buildMicrovmErrorResponse,
  buildMicrovmSuccessResponse,
  constantTimeTokenEquals,
  encodeMicrovmFrame,
  parseMicrovmRequestJson,
  roleAllowsMicrovmSyscall,
  type MicrovmCallerRole,
  type MicrovmIpcRequest,
  type MicrovmIpcResponse,
} from "./framing.js";

const DEFAULT_MAX_CONNECTIONS = 16;
const DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION = 8;
const DEFAULT_REQUEST_TIMEOUT_MS = 10_000;
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
const UNIX_SOCKET_MAX_PATH_BYTES = 103;
const STICKY_BIT = 0o1000;

export interface MicrovmRoleTokens {
  owner?: string;
  connectorWriteOnly?: string;
  harness: string;
}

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

function validateDistinctRoleTokens(tokens: MicrovmRoleTokens): void {
  const entries: Array<[MicrovmCallerRole, string]> = [["harness", tokens.harness]];
  if (tokens.connectorWriteOnly !== undefined) {
    entries.push(["connector_write_only", tokens.connectorWriteOnly]);
  }
  if (tokens.owner !== undefined) {
    entries.push(["owner", tokens.owner]);
  }

  for (const [role, value] of entries) {
    const byteLen = Buffer.byteLength(value ?? "", "utf8");
    if (
      typeof value !== "string" ||
      value.trim().length < MIN_MICROVM_AUTH_TOKEN_BYTES ||
      byteLen < MIN_MICROVM_AUTH_TOKEN_BYTES ||
      byteLen > MAX_MICROVM_AUTH_TOKEN_BYTES
    ) {
      throw new Error(
        `MicroVM host gate role '${role}' token must be ${MIN_MICROVM_AUTH_TOKEN_BYTES}..${MAX_MICROVM_AUTH_TOKEN_BYTES} UTF-8 bytes`,
      );
    }
  }

  for (let i = 0; i < entries.length; i++) {
    for (let j = i + 1; j < entries.length; j++) {
      if (constantTimeTokenEquals(entries[i]![1], entries[j]![1])) {
        throw new Error(
          `MicroVM host gate role tokens for '${entries[i]![0]}' and '${entries[j]![0]}' must be distinct`,
        );
      }
    }
  }
}

function authenticateCallerRole(
  token: string | undefined,
  tokens: MicrovmRoleTokens,
): MicrovmCallerRole | null {
  if (typeof token !== "string" || token.length === 0) return null;
  const isOwner = tokens.owner ? constantTimeTokenEquals(token, tokens.owner) : false;
  const isConnector = tokens.connectorWriteOnly
    ? constantTimeTokenEquals(token, tokens.connectorWriteOnly)
    : false;
  const isHarness = constantTimeTokenEquals(token, tokens.harness);
  if (isOwner) return "owner";
  if (isConnector) return "connector_write_only";
  if (isHarness) return "harness";
  return null;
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

    const srv = net.createServer((socket) => {
      if (this.activeSockets.size >= maxConnections) {
        socket.destroy();
        return;
      }
      this.activeSockets.add(socket);
      socket.setTimeout(idleTimeoutMs, () => socket.destroy());
      socket.on("close", () => this.activeSockets.delete(socket));
      socket.on("error", () => socket.destroy());
      this.attachConnectionHandler(socket, maxFrameBytes, maxConnections);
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
  ): void {
    const accumulator = new MicrovmFrameAccumulator(maxFrameBytes);
    const maxInFlight =
      this.options.maxInFlightPerConnection ?? DEFAULT_MAX_IN_FLIGHT_PER_CONNECTION;
    const maxTotalInFlight = maxConnections * maxInFlight;
    const requestTimeoutMs = this.options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
    const maxOutboundBufferedBytes = maxFrameBytes * 2;
    let inFlight = 0;
    let drainPending = false;
    let queue: Promise<void> = Promise.resolve();

    const maybeResumeSocket = () => {
      if (!socket.destroyed && !drainPending && inFlight < maxInFlight && socket.writableLength <= maxFrameBytes) {
        socket.resume();
      }
    };

    const writeResponse = (response: MicrovmIpcResponse) => {
      if (socket.destroyed || !socket.writable) return;
      try {
        const encoded = encodeMicrovmFrame(response, maxFrameBytes);
        if (socket.writableLength + encoded.length > maxOutboundBufferedBytes) {
          socket.destroy();
          return;
        }
        const flushed = socket.write(encoded);
        if (!flushed && !socket.destroyed) {
          socket.pause();
          if (!drainPending) {
            drainPending = true;
            socket.once("drain", () => {
              drainPending = false;
              maybeResumeSocket();
            });
          }
        }
      } catch {
        socket.destroy();
      }
    };

    socket.on("data", (chunk: Buffer) => {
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
      inFlight += fed.frames.length;
      this.totalSettlingHandlers += fed.frames.length;
      if (inFlight >= maxInFlight) {
        socket.pause();
      }

      for (const rawFrame of fed.frames) {
        queue = queue
          .then(async () => {
            if (socket.destroyed) {
              inFlight = Math.max(0, inFlight - 1);
              this.totalSettlingHandlers = Math.max(0, this.totalSettlingHandlers - 1);
              return;
            }
            let settled = false;
            const releaseSlotOnSettlement = () => {
              if (settled) return;
              settled = true;
              inFlight = Math.max(0, inFlight - 1);
              this.totalSettlingHandlers = Math.max(0, this.totalSettlingHandlers - 1);
              maybeResumeSocket();
            };

            const underlyingWork = this.handleRawFrame(rawFrame);
            void underlyingWork.finally(releaseSlotOnSettlement);

            let resp: MicrovmIpcResponse;
            try {
              resp = await withDeadline(underlyingWork, requestTimeoutMs);
            } catch (err) {
              const code =
                err instanceof Error && err.message === "ERR_REQUEST_TIMEOUT"
                  ? "ERR_REQUEST_TIMEOUT"
                  : "ERR_SYSCALL_FAILED";
              resp = buildMicrovmErrorResponse("invalid", code);
            }
            writeResponse(resp);
          })
          .catch(() => {
            socket.destroy();
          });
      }
    });
  }

  private async handleRawFrame(rawFrame: string): Promise<MicrovmIpcResponse> {
    const parsed = parseMicrovmRequestJson(rawFrame);
    if (!parsed.ok) {
      return buildMicrovmErrorResponse(parsed.id, parsed.code);
    }
    const { request } = parsed;
    const role = authenticateCallerRole(request.auth_token, this.options.tokens);
    if (role === null) {
      return buildMicrovmErrorResponse(request.id, "ERR_UNAUTHORIZED");
    }
    if (!roleAllowsMicrovmSyscall(role, request.syscall)) {
      return buildMicrovmErrorResponse(request.id, "ERR_FORBIDDEN_ROLE");
    }

    if (request.syscall === "status") {
      const policy = this.getActiveSignedPolicy();
      return buildMicrovmSuccessResponse(request.id, {
        protocol: "sanctuary.path-b.v1",
        nic_less_host_config: true,
        guest_af_vsock_seccomp_policy: "pinned_guest_image_required",
        operational_drill_recorded: false,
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
      return await this.handleCheckEgress(request, role);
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

  private async handleCheckEgress(
    request: MicrovmIpcRequest,
    role: MicrovmCallerRole,
  ): Promise<MicrovmIpcResponse> {
    const authority = request.params.authority;
    if (typeof authority !== "string" || authority.trim().length === 0 || authority.length > 320) {
      return buildMicrovmErrorResponse(request.id, "ERR_INVALID_AUTHORITY");
    }

    const activeSigned = this.getActiveSignedPolicy();
    const decision = activeSigned
      ? await evaluateSignedMicrovmEgress(
          authority,
          activeSigned,
          this.options.egressTransport,
          this.options.nowFn ? this.options.nowFn() : new Date(),
        )
      : await decideEgressProxyConnect(authority, this.options.egress!);
    try {
      await this.options.auditSink.appendCritical({
        layer: "l2",
        operation:
          decision.disposition === "allow"
            ? "microvm_gate_egress_allow"
            : "microvm_gate_egress_deny",
        result: decision.disposition === "allow" ? "success" : "failure",
        identity_id: this.options.auditIdentityId ?? "microvm-host-gate",
        details: {
          caller_role: role,
          disposition: decision.disposition,
          reason: decision.disposition === "deny" ? decision.reason : "allowlist_match",
          target:
            decision.disposition === "allow"
              ? `${decision.target.host}:${decision.target.port}`
              : describeUntrusted(authority),
        },
      });
    } catch {
      return buildMicrovmErrorResponse(request.id, "ERR_AUDIT_FAILED");
    }

    if (decision.disposition === "deny") {
      return buildMicrovmErrorResponse(request.id, `ERR_EGRESS_DENIED_${decision.reason.toUpperCase()}`);
    }
    return buildMicrovmSuccessResponse(request.id, {
      disposition: "allow",
      host: decision.target.host,
      port: decision.target.port,
      resolved_address: decision.address,
    });
  }
}
