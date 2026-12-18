/**
 * Path B host-gate egress evaluator and `"connect_egress"` stream tunnel.
 *
 * Security invariants:
 *   1. Both `"check_egress"` and `"connect_egress"` share one policy-and-audit
 *      chokepoint (`evaluateAndAuditMicrovmEgress`): every allow or deny decision
 *      must persist its critical audit entry BEFORE any response or upstream TCP
 *      dial occurs (`ERR_AUDIT_FAILED` fails closed).
 *   2. Upstream TCP connections dial `decision.address` (the pinned IP literal
 *      returned by DNS + SSRF/CIDR policy evaluation) rather than re-resolving
 *      the hostname, preventing DNS-rebinding TOCTOU between check and connect.
 *   3. Late upstream connects completing after caller cancellation or timeout
 *      are destroyed immediately (`shouldAbort`), and active tunnels enforce
 *      bounded idle and half-close grace timers.
 */

import net from "node:net";

import { describeUntrusted } from "../../errors/index.js";
import {
  decideEgressProxyConnect,
  type EgressAuditSink,
  type EgressProxyOptions,
} from "../egress-proxy.js";
import {
  buildMicrovmErrorResponse,
  buildMicrovmSuccessResponse,
  parseMicrovmRequestJson,
  type MicrovmCallerRole,
  type MicrovmIpcResponse,
} from "./framing.js";

export type ParsedMicrovmRequestOutcome = ReturnType<typeof parseMicrovmRequestJson>;
import {
  evaluateSignedMicrovmEgress,
  type LoadedSignedMicrovmPolicy,
} from "./signed-policy.js";

export const DEFAULT_MICROVM_EGRESS_CONNECT_TIMEOUT_MS = 5_000;
const MAX_AUTHORITY_CHARS = 320;
const TUNNEL_HALF_CLOSE_GRACE_MS = 5_000;

export interface MicrovmEgressEvalContext {
  requestId: string;
  authority: unknown;
  callerRole: MicrovmCallerRole;
  syscall: "check_egress" | "connect_egress";
  signedPolicy: LoadedSignedMicrovmPolicy | null;
  egress?: EgressProxyOptions;
  egressTransport?: Omit<EgressProxyOptions, "rules">;
  nowFn?: () => Date;
  auditSink: EgressAuditSink;
  auditIdentityId?: string;
}

export type MicrovmEgressEvalOutcome =
  | { ok: false; response: MicrovmIpcResponse }
  | {
      ok: true;
      targetHost: string;
      targetPort: number;
      resolvedAddress: string;
    };

export type ConnectEgressSetupOutcome =
  | { kind: "response"; response: MicrovmIpcResponse }
  | { kind: "tunnel"; response: MicrovmIpcResponse; upstreamSocket: net.Socket };

export async function evaluateAndAuditMicrovmEgress(
  ctx: MicrovmEgressEvalContext,
): Promise<MicrovmEgressEvalOutcome> {
  const { authority } = ctx;
  if (
    typeof authority !== "string" ||
    authority.trim().length === 0 ||
    authority.length > MAX_AUTHORITY_CHARS
  ) {
    return {
      ok: false,
      response: buildMicrovmErrorResponse(ctx.requestId, "ERR_INVALID_AUTHORITY"),
    };
  }

  const decision = ctx.signedPolicy
    ? await evaluateSignedMicrovmEgress(
        authority,
        ctx.signedPolicy,
        ctx.egressTransport,
        ctx.nowFn ? ctx.nowFn() : new Date(),
      )
    : await decideEgressProxyConnect(authority, ctx.egress!);

  // Mandatory critical audit must succeed before returning a verdict or opening any socket.
  try {
    await ctx.auditSink.appendCritical({
      layer: "l2",
      operation:
        decision.disposition === "allow"
          ? "microvm_gate_egress_allow"
          : "microvm_gate_egress_deny",
      result: decision.disposition === "allow" ? "success" : "failure",
      identity_id: ctx.auditIdentityId ?? "microvm-host-gate",
      details: {
        caller_role: ctx.callerRole,
        syscall: ctx.syscall,
        disposition: decision.disposition,
        reason: decision.disposition === "deny" ? decision.reason : "allowlist_match",
        target:
          decision.disposition === "allow"
            ? `${decision.target.host}:${decision.target.port}`
            : describeUntrusted(authority),
      },
    });
  } catch {
    return {
      ok: false,
      response: buildMicrovmErrorResponse(ctx.requestId, "ERR_AUDIT_FAILED"),
    };
  }

  if (decision.disposition === "deny") {
    return {
      ok: false,
      response: buildMicrovmErrorResponse(
        ctx.requestId,
        `ERR_EGRESS_DENIED_${decision.reason.toUpperCase()}`,
      ),
    };
  }

  return {
    ok: true,
    targetHost: decision.target.host,
    targetPort: decision.target.port,
    resolvedAddress: decision.address,
  };
}

async function dialPinnedEgressSocket(
  resolvedAddress: string,
  port: number,
  connectTimeoutMs: number,
  shouldAbort: () => boolean,
): Promise<net.Socket | null> {
  const ipFamily = net.isIP(resolvedAddress);
  if ((ipFamily !== 4 && ipFamily !== 6) || shouldAbort()) {
    return null;
  }

  return await new Promise<net.Socket | null>((resolveDial) => {
    let settled = false;
    // Connect directly to the policy-pinned IP literal; fail closed if lookup is ever invoked.
    const sock = net.connect({
      host: resolvedAddress,
      port,
      family: ipFamily,
      allowHalfOpen: true,
      lookup: (_hostname, _options, callback) => {
        callback(new Error("ERR_NON_IP_RESOLVED_ADDRESS"), "", 4);
      },
    });
    sock.setNoDelay(true);

    const finish = (accepted: net.Socket | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.removeListener("connect", onConnect);
      sock.removeListener("error", onError);
      if (accepted === null) {
        sock.destroy();
      }
      resolveDial(accepted);
    };

    const onConnect = () => {
      // Destroy late completions immediately if client disconnected or deadline fired.
      if (shouldAbort()) {
        finish(null);
        return;
      }
      finish(sock);
    };

    const onError = () => {
      finish(null);
    };

    const timer = setTimeout(() => {
      finish(null);
    }, connectTimeoutMs);
    timer.unref?.();

    sock.once("connect", onConnect);
    sock.once("error", onError);
  });
}

export async function establishConnectEgressTunnel(
  ctx: MicrovmEgressEvalContext,
  connectTimeoutMs: number,
  shouldAbort: () => boolean,
): Promise<ConnectEgressSetupOutcome> {
  const verdict = await evaluateAndAuditMicrovmEgress(ctx);
  if (!verdict.ok) {
    return { kind: "response", response: verdict.response };
  }

  const ipFamily = net.isIP(verdict.resolvedAddress);
  if (ipFamily !== 4 && ipFamily !== 6) {
    return {
      kind: "response",
      response: buildMicrovmErrorResponse(ctx.requestId, "ERR_NON_IP_RESOLVED_ADDRESS"),
    };
  }

  const upstreamSocket = await dialPinnedEgressSocket(
    verdict.resolvedAddress,
    verdict.targetPort,
    connectTimeoutMs,
    shouldAbort,
  );
  if (upstreamSocket === null) {
    return {
      kind: "response",
      response: buildMicrovmErrorResponse(ctx.requestId, "ERR_EGRESS_CONNECT_FAILED"),
    };
  }

  return {
    kind: "tunnel",
    upstreamSocket,
    response: buildMicrovmSuccessResponse(ctx.requestId, {
      disposition: "allow",
      host: verdict.targetHost,
      port: verdict.targetPort,
      resolved_address: verdict.resolvedAddress,
      tunnel: "established",
    }),
  };
}

export interface BridgeMicrovmEgressTunnelOptions {
  clientAlreadyEnded?: boolean;
  halfCloseGraceMs?: number;
}

export function bridgeMicrovmEgressTunnel(
  clientSocket: net.Socket,
  upstreamSocket: net.Socket,
  idleTimeoutMs: number,
  options?: BridgeMicrovmEgressTunnelOptions,
): void {
  if (clientSocket.destroyed || !clientSocket.writable) {
    upstreamSocket.destroy();
    return;
  }

  let state: "state_TUNNEL_OPEN" | "state_HALF_CLOSED" | "state_TEARDOWN" = "state_TUNNEL_OPEN";
  let clientEnded = Boolean(options?.clientAlreadyEnded || clientSocket.readableEnded);
  let upstreamEnded = Boolean(upstreamSocket.readableEnded);
  let clientClosed = Boolean(clientSocket.destroyed);
  let upstreamClosed = Boolean(upstreamSocket.destroyed);
  let halfCloseTimer: ReturnType<typeof setTimeout> | null = null;
  const graceMs = Math.max(20, Math.min(idleTimeoutMs, options?.halfCloseGraceMs ?? TUNNEL_HALF_CLOSE_GRACE_MS));

  const clearHalfCloseTimer = () => {
    if (halfCloseTimer !== null) {
      clearTimeout(halfCloseTimer);
      halfCloseTimer = null;
    }
  };

  const detachActivityListeners = () => {
    clientSocket.off("data", refreshTimer);
    upstreamSocket.off("data", refreshTimer);
    clientSocket.off("drain", refreshTimer);
    upstreamSocket.off("drain", refreshTimer);
  };

  const refreshTimer = () => {
    if (state === "state_TEARDOWN") return;
    clearHalfCloseTimer();
    halfCloseTimer = setTimeout(teardownBoth, state === "state_HALF_CLOSED" ? graceMs : idleTimeoutMs);
    halfCloseTimer.unref?.();
  };

  const teardownBoth = () => {
    if (state === "state_TEARDOWN") return;
    state = "state_TEARDOWN";
    clearHalfCloseTimer();
    detachActivityListeners();
    clientSocket.unpipe(upstreamSocket);
    upstreamSocket.unpipe(clientSocket);
    if (!upstreamSocket.destroyed) upstreamSocket.destroy();
    if (!clientSocket.destroyed) clientSocket.destroy();
  };

  const armHalfCloseGrace = () => {
    if (state === "state_TEARDOWN") return;
    if (state === "state_TUNNEL_OPEN") {
      state = "state_HALF_CLOSED";
    }
    refreshTimer();
  };

  clientSocket.on("data", refreshTimer);
  upstreamSocket.on("data", refreshTimer);
  clientSocket.on("drain", refreshTimer);
  upstreamSocket.on("drain", refreshTimer);

  clientSocket.on("error", teardownBoth);
  upstreamSocket.on("error", teardownBoth);
  clientSocket.once("end", () => {
    clientEnded = true;
    armHalfCloseGrace();
  });
  upstreamSocket.once("end", () => {
    upstreamEnded = true;
    armHalfCloseGrace();
  });
  clientSocket.once("close", (hadError) => {
    clientClosed = true;
    clientSocket.off("data", refreshTimer);
    clientSocket.off("drain", refreshTimer);
    if (hadError || !clientEnded || !clientSocket.writableFinished) {
      teardownBoth();
      return;
    }
    if (upstreamClosed) {
      state = "state_TEARDOWN";
      clearHalfCloseTimer();
    } else {
      armHalfCloseGrace();
    }
  });
  upstreamSocket.once("close", (hadError) => {
    upstreamClosed = true;
    upstreamSocket.off("data", refreshTimer);
    upstreamSocket.off("drain", refreshTimer);
    if (hadError || !upstreamEnded) {
      teardownBoth();
      return;
    }
    if (clientClosed) {
      state = "state_TEARDOWN";
      clearHalfCloseTimer();
    } else {
      armHalfCloseGrace();
    }
  });

  clientSocket.pipe(upstreamSocket);
  upstreamSocket.pipe(clientSocket);
  if (clientEnded) {
    upstreamSocket.end();
    armHalfCloseGrace();
  } else {
    refreshTimer();
  }
  clientSocket.resume();
  upstreamSocket.resume();
}
