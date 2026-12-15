/**
 * Host-side Path B gate server (`MicrovmHostGateServer`).
 *
 * Accepts u32be length-prefixed JSON IPC frames over an owner-only (`0600`)
 * Unix domain socket fed by `CastleWallMicroVMLauncher`'s `VZVirtioSocketListener`.
 *
 * Security invariants:
 *   1. Parent directory must be a real, non-symlink directory owned by the
 *      current UID with zero group/other permission bits (`0700`), and the
 *      listening socket is bound under `0600` permissions.
 *   2. Every request authenticates against per-role bearer credentials using
 *      `constantTimeTokenEquals` and `roleAllowsMicrovmSyscall` before dispatch.
 *   3. `"check_egress"` routes through Sanctuary's canonical
 *      `decideEgressProxyConnect` (`allowlist` + DNS + `isPublicRoutableIp`
 *      SSRF guard) and fails closed if critical audit emission fails.
 */

import { chmod, lstat, unlink } from "node:fs/promises";
import net from "node:net";
import { dirname, isAbsolute } from "node:path";

import { describeUntrusted } from "../../errors/index.js";
import {
  decideEgressProxyConnect,
  type EgressAuditSink,
  type EgressProxyOptions,
} from "../egress-proxy.js";
import {
  MAX_MICROVM_IPC_FRAME_BYTES,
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
const DEFAULT_IDLE_TIMEOUT_MS = 30_000;
const UNIX_SOCKET_MAX_PATH_BYTES = 103;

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
  egress: EgressProxyOptions;
  auditSink?: EgressAuditSink;
  auditIdentityId?: string;
  maxFrameBytes?: number;
  maxConnections?: number;
  idleTimeoutMs?: number;
  onCustomSyscall?: MicrovmCustomSyscallHandler;
}

function authenticateCallerRole(
  token: string | undefined,
  tokens: MicrovmRoleTokens,
): MicrovmCallerRole | null {
  if (typeof token !== "string" || token.length === 0) return null;
  // Evaluate every configured slot so role resolution does not short-circuit early.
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

async function assertOwnerOnlySocketParentDir(socketPath: string): Promise<void> {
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
  if (typeof process.getuid === "function") {
    const uid = process.getuid();
    if (st.uid !== uid) {
      throw new Error(`MicroVM host gate parent directory uid ${st.uid} does not match current uid ${uid}`);
    }
  }
  if ((st.mode & 0o077) !== 0) {
    throw new Error(
      `MicroVM host gate parent directory must be mode 0700 (got 0${(st.mode & 0o777).toString(8)})`,
    );
  }
}

export class MicrovmHostGateServer {
  private readonly options: MicrovmHostGateOptions;
  private server: net.Server | null = null;
  private readonly activeSockets = new Set<net.Socket>();
  private boundSocketPath: string | null = null;

  constructor(options: MicrovmHostGateOptions) {
    if (!options.tokens.harness || options.tokens.harness.trim().length < 16) {
      throw new Error("MicroVM host gate requires a non-empty harness token (>= 16 chars)");
    }
    this.options = options;
  }

  async start(): Promise<string> {
    if (this.server !== null) {
      throw new Error("MicroVM host gate server is already running");
    }
    const { socketPath } = this.options;
    await assertOwnerOnlySocketParentDir(socketPath);

    // Refuse to unlink a non-socket file; clean up only a stale Unix socket if present.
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
      this.attachConnectionHandler(socket, maxFrameBytes);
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

  private attachConnectionHandler(socket: net.Socket, maxFrameBytes: number): void {
    const accumulator = new MicrovmFrameAccumulator(maxFrameBytes);
    let queue: Promise<void> = Promise.resolve();

    socket.on("data", (chunk: Buffer) => {
      const fed = accumulator.feed(chunk);
      if (!fed.ok) {
        this.tryWriteResponse(socket, buildMicrovmErrorResponse("invalid", fed.code), maxFrameBytes);
        socket.end();
        return;
      }
      for (const rawFrame of fed.frames) {
        queue = queue
          .then(async () => {
            if (socket.destroyed) return;
            const resp = await this.handleRawFrame(rawFrame);
            this.tryWriteResponse(socket, resp, maxFrameBytes);
          })
          .catch(() => {
            socket.destroy();
          });
      }
    });
  }

  private tryWriteResponse(
    socket: net.Socket,
    response: MicrovmIpcResponse,
    maxFrameBytes: number,
  ): void {
    if (socket.destroyed || !socket.writable) return;
    try {
      socket.write(encodeMicrovmFrame(response, maxFrameBytes));
    } catch {
      socket.destroy();
    }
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
      return buildMicrovmSuccessResponse(request.id, {
        protocol: "sanctuary.path-b.v1",
        nic_less: true,
        guest_af_vsock_seccomp_denied: true,
        caller_role: role,
      });
    }

    if (request.syscall === "check_egress") {
      return await this.handleCheckEgress(request, role);
    }

    if (this.options.onCustomSyscall) {
      try {
        return await this.options.onCustomSyscall(request, role);
      } catch {
        return buildMicrovmErrorResponse(request.id, "ERR_SYSCALL_FAILED");
      }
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

    const decision = await decideEgressProxyConnect(authority, this.options.egress);
    if (this.options.auditSink) {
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
