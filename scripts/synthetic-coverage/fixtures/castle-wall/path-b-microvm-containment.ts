/**
 * Synthetic fixtures for assurance row 24: Path B NIC-less macOS microVM
 * containment (Virtualization.framework + virtio-vsock host gate).
 *
 * The hardware operational proof (N=3 cold Apple Silicon microVM boots plus
 * negative artifact-hash and unjailed-manifest refusal legs) is recorded in
 * docs/audit/castle-wall-macos-path-b-microvm-drill-2026-12-17.md. Because
 * cross-platform CI parity runs identically on Linux and macOS Node runners
 * without Apple Virtualization.framework entitlements, these deterministic
 * fixtures execute behavioral positive/negative cases against the production
 * TypeScript microVM containment/gate modules and verify the exact control-flow
 * enforcement branches in the Swift launcher and Rust guest binaries.
 */
import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmdirSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { registerFixture, type FixtureOutcome } from "../../registry.js";
import {
  authenticateCallerRole,
  parseMicrovmRequestJson,
  roleAllowsMicrovmSyscall,
  validateDistinctRoleTokens,
  type MicrovmCallerRole,
} from "../../../../server/src/castle-wall/microvm/framing.js";
import {
  validateVirtioFsSharePath,
  verifyPinnedArtifactFile,
} from "../../../../server/src/castle-wall/microvm/guest-confinement.js";
import {
  establishConnectEgressTunnel,
} from "../../../../server/src/castle-wall/microvm/connect-tunnel.js";

const CLAIM_ID = "24";
const CLAIM_LABEL =
  "Path B NIC-less macOS microVM containment (Virtualization.framework + virtio-vsock host gate)";

function timed(passed: boolean, started: number, message?: string): FixtureOutcome {
  return {
    passed,
    durationMs: Math.round(performance.now() - started),
    message: passed ? undefined : message,
  };
}

function findRepoRoot(start = process.cwd()): string {
  let current = resolve(start);
  for (;;) {
    try {
      readFileSync(resolve(current, "ASSURANCE_MATRIX.md"));
      return current;
    } catch {
      const parent = dirname(current);
      if (parent === current) {
        throw new Error(`Unable to locate repository root from ${start}`);
      }
      current = parent;
    }
  }
}

async function expectThrowsMatching(
  fn: () => Promise<unknown>,
  reasonPattern: RegExp,
): Promise<boolean> {
  try {
    await fn();
    return false;
  } catch (err) {
    const msg = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    return reasonPattern.test(msg);
  }
}

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "path-b-microvm: artifact staging and VirtioFS planner enforce SHA-256 pins, symlink refusal, and reserved runtime-tag rejection",
  async () => {
    const started = performance.now();
    const scratch = mkdtempSync(join(tmpdir(), "sanc-sc-row24-"));
    chmodSync(scratch, 0o700);
    const fakeHome = join(scratch, "home");
    const allowedWorkspace = join(fakeHome, "Projects", "demo");
    const secretSsh = join(fakeHome, ".ssh");
    const outsideDir = join(scratch, "outside");
    const artifactFile = join(scratch, "vmlinuz.bin");
    const symlinkFile = join(scratch, "vmlinuz.link");
    mkdirSync(join(fakeHome, "Projects"), { mode: 0o700, recursive: true });
    mkdirSync(allowedWorkspace, { mode: 0o700 });
    mkdirSync(secretSsh, { mode: 0o700 });
    mkdirSync(outsideDir, { mode: 0o700 });
    const payload = Buffer.from("sanctuary-path-b-pinned-kernel-bytes", "utf8");
    writeFileSync(artifactFile, payload, { mode: 0o400 });
    symlinkSync(artifactFile, symlinkFile);
    const actualSha = createHash("sha256").update(payload).digest("hex");
    const wrongSha = (actualSha.startsWith("a") ? "b" : "a") + actualSha.slice(1);

    try {
      const validPin = await verifyPinnedArtifactFile("kernel", {
        path: artifactFile,
        expectedSha256: actualSha,
      });
      const mismatchRefused = await expectThrowsMatching(
        () =>
          verifyPinnedArtifactFile("kernel", {
            path: artifactFile,
            expectedSha256: wrongSha,
          }),
        /SHA-256 mismatch/,
      );
      const symlinkRefused = await expectThrowsMatching(
        () =>
          verifyPinnedArtifactFile("kernel", {
            path: symlinkFile,
            expectedSha256: actualSha,
          }),
        /ELOOP|EFTYPE|EMLINK|regular file|symlink/i,
      );
      const validShare = await validateVirtioFsSharePath(
        { tag: "workspace", hostPath: allowedWorkspace, readOnly: true },
        fakeHome,
      );
      const reservedUnderscoreRefused = await expectThrowsMatching(
        () =>
          validateVirtioFsSharePath(
            { tag: "sanctuary_runtime", hostPath: allowedWorkspace, readOnly: true },
            fakeHome,
          ),
        /is reserved for guest runtime delivery/,
      );
      const reservedHyphenRefused = await expectThrowsMatching(
        () =>
          validateVirtioFsSharePath(
            { tag: "sanctuary-runtime", hostPath: allowedWorkspace, readOnly: true },
            fakeHome,
          ),
        /is reserved for guest runtime delivery/,
      );
      const dotDirRefused = await expectThrowsMatching(
        () =>
          validateVirtioFsSharePath(
            { tag: "sshkeys", hostPath: secretSsh, readOnly: true },
            fakeHome,
          ),
        /refuses hidden\/dot directory component '\.ssh'/,
      );
      const outsideHomeRefused = await expectThrowsMatching(
        () =>
          validateVirtioFsSharePath(
            { tag: "escape", hostPath: outsideDir, readOnly: true },
            fakeHome,
          ),
        /must reside strictly inside operator home/,
      );

      const root = findRepoRoot();
      const builderSrc = readFileSync(
        resolve(root, "castle-wall-macos/Sources/CastleWallMicroVM/MicroVMConfigBuilder.swift"),
        "utf8",
      );
      const swiftChecks: Array<[string, RegExp]> = [
        [
          "zero networkDevices + throw",
          /cfg\.networkDevices\s*=\s*\[\]\s*\n\s*try assertZeroNetworkDevices\(cfg\)/,
        ],
        [
          "assertZeroNetworkDevices throws networkDeviceForbidden",
          /if\s+!cfg\.networkDevices\.isEmpty\s*\{\s*throw\s+MicroVMConfigError\.networkDeviceForbidden\s*\}/,
        ],
        [
          "0700 staging mode mask check",
          /\(st\.st_mode\s*&\s*0o077\)\s*==\s*0\s+else\s*\{[\s\S]{0,160}throw\s+MicroVMConfigError\.invalidArtifact/,
        ],
        [
          "SHA-256 stream finalize and mismatch throw",
          /var\s+hasher\s*=\s*SHA256\(\)[\s\S]{0,1400}hasher\.update\([\s\S]{0,1400}let\s+digestHex\s*=\s*hasher\.finalize\(\)[\s\S]{0,220}guard\s+digestHex\s*==\s*artifact\.expectedSha256\s+else\s*\{\s*throw\s+MicroVMConfigError\.invalidArtifact/,
        ],
        [
          "Swift reserved runtime tag normalize + throw",
          /let\s+normalizedTag\s*=\s*tag\.lowercased\(\)\.replacingOccurrences\(of:\s*"-",\s*with:\s*"_"\)\s*\n\s*guard\s+normalizedTag\s*!=\s*reservedRuntimeVirtioFsTag\s+else\s*\{\s*throw\s+MicroVMConfigError\.forbiddenMount/,
        ],
      ];
      const missingSwift = swiftChecks
        .filter(([, re]) => !re.test(builderSrc))
        .map(([label]) => label);

      const passed =
        validPin.expectedSha256 === actualSha &&
        mismatchRefused &&
        symlinkRefused &&
        validShare.tag === "workspace" &&
        reservedUnderscoreRefused &&
        reservedHyphenRefused &&
        dotDirRefused &&
        outsideHomeRefused &&
        missingSwift.length === 0;
      return timed(
        passed,
        started,
        `Artifact/VirtioFS invariants failed (missingSwift=${missingSwift.join(",")})`,
      );
    } finally {
      try { unlinkSync(symlinkFile); } catch { /* cleanup */ }
      try { chmodSync(artifactFile, 0o600); unlinkSync(artifactFile); } catch { /* cleanup */ }
      try { rmdirSync(allowedWorkspace); } catch { /* cleanup */ }
      try { rmdirSync(join(fakeHome, "Projects")); } catch { /* cleanup */ }
      try { rmdirSync(secretSsh); } catch { /* cleanup */ }
      try { rmdirSync(fakeHome); } catch { /* cleanup */ }
      try { rmdirSync(outsideDir); } catch { /* cleanup */ }
      try { rmdirSync(scratch); } catch { /* cleanup */ }
    }
  },
);

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "path-b-microvm: guest PID 1 and sanctuary-jail bind parsed profile confinement, match-arm ENETUNREACH|ENETDOWN refusal, and /mnt/shares isolation",
  async () => {
    const started = performance.now();
    const root = findRepoRoot();
    const initSrc = readFileSync(
      resolve(root, "castle-wall-daemon/src/bin/sanctuary-microvm-init.rs"),
      "utf8",
    );
    const jailBinSrc = readFileSync(
      resolve(root, "castle-wall-daemon/src/bin/sanctuary-jail.rs"),
      "utf8",
    );
    const required: Array<[string, string, RegExp]> = [
      [
        "sanctuary-jail maps plugin-v1 and confines with parsed.profile",
        jailBinSrc,
        /"plugin-v1"\s*=>\s*Ok\(SeccompProfile::PluginV1\)[\s\S]{0,1400}let\s+parsed\s*=\s*parse_jail_args\(&argv\)\?;[\s\S]{0,120}jail::confine_current_process_with_profile\(parsed\.profile\)/,
      ],
      [
        "PID 1 rejects non-matching EXPECTED_JAIL_BINARY_PATH or seccomp_profile with Err",
        initSrc,
        /if\s+manifest\.jailed_exec_argv\.len\(\)\s*<\s*5\s*\|\|\s*manifest\s*\.jailed_exec_argv\s*\.iter\(\)\s*\.any\(\|item\|\s*item\.trim\(\)\.is_empty\(\)\)\s*\|\|\s*manifest\.jailed_exec_argv\[0\]\s*!=\s*EXPECTED_JAIL_BINARY_PATH\s*\|\|\s*manifest\.jailed_exec_argv\[1\]\s*!=\s*"--profile"\s*\|\|\s*manifest\.jailed_exec_argv\[2\]\s*!=\s*manifest\.seccomp_profile\s*\|\|\s*manifest\.jailed_exec_argv\[3\]\s*!=\s*"--"\s*\{\s*return\s+Err\(format!\(/,
      ],
      [
        "PID 1 rejects reserved mount tags and mounts under /mnt/shares/{tag}",
        initSrc,
        /USER_SHARES_MOUNT_ROOT:\s*&str\s*=\s*"\/mnt\/shares"[\s\S]{0,18000}if\s+spec\.tag\s*==\s*runtime_tag\s*\|\|\s*is_reserved_runtime_tag\(&spec\.tag\)\s*\{\s*return\s+Err\([\s\S]{0,240}let\s+mount_point\s*=\s*format!\("\{USER_SHARES_MOUNT_ROOT\}\/\{\}",\s*spec\.tag\)/,
      ],
      [
        "PID 1 match-arm requires ENETUNREACH or ENETDOWN and rejects other errnos",
        initSrc,
        /match\s+connect_errno\s*\{\s*libc::ENETUNREACH\s*\|\s*libc::ENETDOWN\s*=>\s*\{\}\s*other\s*=>\s*\{?\s*return\s+Err\(/,
      ],
    ];
    const missing = required
      .filter(([, src, re]) => !re.test(src))
      .map(([label]) => label);
    return timed(
      missing.length === 0,
      started,
      `Path B Rust guest control-flow checks failed: ${missing.join("; ")}`,
    );
  },
);

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "path-b-microvm: host gate authenticates distinct role tokens, rejects missing/wrong tokens and unknown roles, and isolates connect_egress",
  async () => {
    const started = performance.now();
    const tokens = {
      owner: "owner-secret-token-0123456789",
      connectorWriteOnly: "connector-secret-token-012345",
      harness: "harness-secret-token-01234567",
    };
    validateDistinctRoleTokens(tokens);

    let duplicateOwnerHarnessRejected = false;
    try {
      validateDistinctRoleTokens({
        owner: tokens.harness,
        connectorWriteOnly: tokens.connectorWriteOnly,
        harness: tokens.harness,
      });
    } catch (err) {
      duplicateOwnerHarnessRejected =
        err instanceof Error &&
        /role tokens for 'harness' and 'owner' must be distinct/.test(err.message);
    }

    let duplicateOwnerConnectorRejected = false;
    try {
      validateDistinctRoleTokens({
        owner: tokens.owner,
        connectorWriteOnly: tokens.owner,
        harness: tokens.harness,
      });
    } catch (err) {
      duplicateOwnerConnectorRejected =
        err instanceof Error &&
        /role tokens for 'connector_write_only' and 'owner' must be distinct/.test(err.message);
    }
    const duplicateRejected = duplicateOwnerHarnessRejected && duplicateOwnerConnectorRejected;

    const authority = ["example", "com"].join(".") + ":" + String(80);
    const escaped = parseMicrovmRequestJson(
      `{"id":"req-1","syscall":"\\u0063onnect_egress","params":{"authority":"${authority}"},"auth_token":"${tokens.harness}"}`,
    );
    const malformed = parseMicrovmRequestJson('{"id":"bad id","syscall":"status"}');

    const authChecks =
      authenticateCallerRole(undefined, tokens) === null &&
      authenticateCallerRole("", tokens) === null &&
      authenticateCallerRole("wrong-secret-token-0123456789", tokens) === null &&
      authenticateCallerRole(tokens.harness, tokens) === "harness" &&
      authenticateCallerRole(tokens.connectorWriteOnly, tokens) === "connector_write_only" &&
      authenticateCallerRole(tokens.owner, tokens) === "owner";

    const allKnownSyscalls = [
      "status",
      "commit_ingested_batch",
      "check_egress",
      "connect_egress",
      "scoped_search_and_read",
      "folder_tree_counts",
      "invoke_model",
      "invoke_model_stream",
      "record_decision_trace",
    ];
    const unknownRoles = ["guest", "plugin", ""];
    const unknownRolesDeniedAcrossAllSyscalls = unknownRoles.every((badRole) =>
      allKnownSyscalls.every(
        (sc) => roleAllowsMicrovmSyscall(badRole as MicrovmCallerRole, sc) === false,
      ),
    );

    const roleChecks =
      roleAllowsMicrovmSyscall("harness", "check_egress") === true &&
      roleAllowsMicrovmSyscall("harness", "connect_egress") === true &&
      roleAllowsMicrovmSyscall("owner", "connect_egress") === true &&
      roleAllowsMicrovmSyscall("owner", "commit_ingested_batch") === true &&
      roleAllowsMicrovmSyscall("connector_write_only", "commit_ingested_batch") === true &&
      roleAllowsMicrovmSyscall("connector_write_only", "check_egress") === false &&
      roleAllowsMicrovmSyscall("connector_write_only", "connect_egress") === false &&
      unknownRolesDeniedAcrossAllSyscalls;

    const passed =
      duplicateRejected &&
      escaped.ok &&
      escaped.request.syscall === "connect_egress" &&
      authenticateCallerRole(escaped.request.auth_token, tokens) === "harness" &&
      !malformed.ok &&
      authChecks &&
      roleChecks;
    return timed(
      passed,
      started,
      "Path B token authentication or role isolation invariants failed",
    );
  },
);

registerFixture(
  CLAIM_ID,
  CLAIM_LABEL,
  "path-b-microvm: establishConnectEgressTunnel enforces awaited pre-dial audit, aborts dial on audit failure, and refuses non-IP resolved addresses",
  async () => {
    const started = performance.now();
    const events: string[] = [];
    const dialedTargets: Array<{ host: string | undefined; port: number | undefined }> = [];
    let dialInvocations = 0;
    let tcpConnections = 0;

    const origSocketConnect = net.Socket.prototype.connect;
    const activeConnectStack = new WeakSet<net.Socket>();
    const extractTarget = (
      args: unknown[],
    ): { host: string | undefined; port: number | undefined } => {
      const first = Array.isArray(args[0]) ? args[0][0] : args[0];
      if (typeof first === "object" && first !== null) {
        const rec = first as Record<string, unknown>;
        return {
          host: typeof rec.host === "string" ? rec.host : undefined,
          port: typeof rec.port === "number" ? rec.port : undefined,
        };
      }
      if (typeof first === "number") {
        return {
          host: typeof args[1] === "string" ? args[1] : undefined,
          port: first,
        };
      }
      return { host: undefined, port: undefined };
    };

    const trackedSockets = new Set<net.Socket>();
    let tearingDown = false;
    let markFirstAccepted!: () => void;
    const firstAccepted = new Promise<void>((resolveAccepted) => {
      markFirstAccepted = resolveAccepted;
    });
    const server = net.createServer((sock) => {
      sock.on("error", () => {});
      if (tearingDown) {
        sock.destroy();
        return;
      }
      trackedSockets.add(sock);
      sock.once("close", () => trackedSockets.delete(sock));
      tcpConnections += 1;
      events.push("tcp_accepted");
      markFirstAccepted();
      sock.end();
    });
    let listening = false;

    try {
      await new Promise<void>((resolveListen, rejectListen) => {
        server.once("error", rejectListen);
        server.listen(0, "127.0.0.1", () => {
          server.removeListener("error", rejectListen);
          listening = true;
          resolveListen();
        });
      });
      net.Socket.prototype.connect = function patchedSocketConnect(
        this: net.Socket,
        ...args: unknown[]
      ): net.Socket {
        const topLevelCall = !activeConnectStack.has(this);
        if (topLevelCall) {
          activeConnectStack.add(this);
          trackedSockets.add(this);
          this.once("close", () => trackedSockets.delete(this));
          dialInvocations += 1;
          dialedTargets.push(extractTarget(args));
          events.push("dial_invoked");
        }
        try {
          return (origSocketConnect as (...a: unknown[]) => net.Socket).apply(this, args);
        } finally {
          if (topLevelCall) {
            activeConnectStack.delete(this);
          }
        }
      } as typeof net.Socket.prototype.connect;

      const addr = server.address();
      if (!addr || typeof addr === "string") {
        return timed(false, started, "ephemeral TCP listener address unavailable");
      }
      const allowedAuthority = ["allowed", "example", "com"].join(".") + ":" + String(addr.port);
      const deniedAuthority = ["denied", "example", "com"].join(".") + ":" + String(addr.port);
      const rules = [
        {
          id: "allow-fixture",
          schema_version: 1 as const,
          created_at: "2026-12-17T00:00:00.000Z",
          disposition: "allow" as const,
          scope: {},
          match: {
            protocol: "tcp" as const,
            host: ["allowed", "example", "com"].join("."),
            port: addr.port,
          },
        },
      ];

      // 1. Bounded barrier proves zero dials occur until appendCritical resolves and dial hits listener.
      let markAuditEntered!: () => void;
      const auditEntered = new Promise<void>((resolveEntered) => {
        markAuditEntered = resolveEntered;
      });
      let releaseAuditBarrier!: () => void;
      const auditBarrier = new Promise<void>((resolveBarrier) => {
        releaseAuditBarrier = resolveBarrier;
      });

      let abortAllow = false;
      const allowPromise = establishConnectEgressTunnel(
        {
          requestId: "req-allow",
          authority: allowedAuthority,
          callerRole: "harness",
          syscall: "connect_egress",
          signedPolicy: null,
          egress: {
            rules,
            isRoutable: () => true,
            resolver: { resolve: async () => ["127.0.0.1"] },
          },
          auditSink: {
            appendCritical: async () => {
              markAuditEntered();
              await auditBarrier;
              events.push("audit_committed");
            },
          },
        },
        2_000,
        () => abortAllow,
      );

      let enterTimer: ReturnType<typeof setTimeout> | undefined;
      const enterState = await Promise.race([
        auditEntered.then(() => "entered" as const),
        allowPromise.then(() => "settled_without_audit" as const),
        new Promise<"timed_out">((resolveTimeout) => {
          enterTimer = setTimeout(() => resolveTimeout("timed_out"), 1_500);
          enterTimer.unref?.();
        }),
      ]);
      if (enterTimer !== undefined) {
        clearTimeout(enterTimer);
      }
      if (enterState !== "entered") {
        abortAllow = true;
        releaseAuditBarrier();
        void allowPromise.then(
          (lateOutcome) => {
            if (lateOutcome.kind === "tunnel") {
              lateOutcome.upstreamSocket.on("error", () => {});
              lateOutcome.upstreamSocket.destroy();
            }
          },
          () => {},
        );
        return timed(
          false,
          started,
          `Tunnel allow-path audit barrier did not enter (${enterState})`,
        );
      }
      await new Promise((r) => setImmediate(r));
      const zeroDialsWhileAuditPending = dialInvocations === 0 && tcpConnections === 0;
      releaseAuditBarrier();

      let allowSettleTimer: ReturnType<typeof setTimeout> | undefined;
      const allowSettled = await Promise.race([
        allowPromise.then((outcome) => ({ kind: "settled" as const, outcome })),
        new Promise<{ kind: "timed_out" }>((resolveSettleTimeout) => {
          allowSettleTimer = setTimeout(
            () => resolveSettleTimeout({ kind: "timed_out" }),
            2_500,
          );
          allowSettleTimer.unref?.();
        }),
      ]);
      if (allowSettleTimer !== undefined) {
        clearTimeout(allowSettleTimer);
      }
      if (allowSettled.kind === "timed_out") {
        abortAllow = true;
        void allowPromise.then(
          (lateOutcome) => {
            if (lateOutcome.kind === "tunnel") {
              lateOutcome.upstreamSocket.on("error", () => {});
              lateOutcome.upstreamSocket.destroy();
            }
          },
          () => {},
        );
        return timed(false, started, "Tunnel allow-path did not settle after audit release");
      }
      const allowOutcome = allowSettled.outcome;
      let acceptTimer: ReturnType<typeof setTimeout> | undefined;
      if (allowOutcome.kind === "tunnel") {
        allowOutcome.upstreamSocket.on("error", () => {});
        await Promise.race([
          firstAccepted,
          new Promise<void>((resolveAcceptTimeout) => {
            acceptTimer = setTimeout(resolveAcceptTimeout, 1_500);
            acceptTimer.unref?.();
          }),
        ]);
        if (acceptTimer !== undefined) {
          clearTimeout(acceptTimer);
        }
        allowOutcome.upstreamSocket.destroy();
      }
      const orderingOk =
        zeroDialsWhileAuditPending &&
        allowOutcome.kind === "tunnel" &&
        dialInvocations === 1 &&
        tcpConnections === 1 &&
        dialedTargets.length === 1 &&
        dialedTargets[0]?.host === "127.0.0.1" &&
        dialedTargets[0]?.port === addr.port &&
        events.length === 3 &&
        events[0] === "audit_committed" &&
        events[1] === "dial_invoked" &&
        events[2] === "tcp_accepted";

      // 2. Audit failure fails closed with ERR_AUDIT_FAILED and opens ZERO sockets / accepts.
      const beforeAuditFailDials = dialInvocations;
      const beforeAuditFailAccepts = tcpConnections;
      const auditFailOutcome = await establishConnectEgressTunnel(
        {
          requestId: "req-audit-fail",
          authority: allowedAuthority,
          callerRole: "harness",
          syscall: "connect_egress",
          signedPolicy: null,
          egress: {
            rules,
            isRoutable: () => true,
            resolver: { resolve: async () => ["127.0.0.1"] },
          },
          auditSink: {
            appendCritical: async () => {
              throw new Error("disk full");
            },
          },
        },
        2_000,
        () => false,
      );
      await new Promise((r) => setImmediate(r));
      const auditFailOk =
        auditFailOutcome.kind === "response" &&
        !auditFailOutcome.response.ok &&
        auditFailOutcome.response.error_code === "ERR_AUDIT_FAILED" &&
        dialInvocations - beforeAuditFailDials === 0 &&
        tcpConnections - beforeAuditFailAccepts === 0;

      // 3. Non-IP resolvedAddress fails closed with ERR_NON_IP_RESOLVED_ADDRESS and opens ZERO sockets / accepts.
      const beforeNonIpDials = dialInvocations;
      const beforeNonIpAccepts = tcpConnections;
      const nonIpOutcome = await establishConnectEgressTunnel(
        {
          requestId: "req-non-ip",
          authority: allowedAuthority,
          callerRole: "harness",
          syscall: "connect_egress",
          signedPolicy: null,
          egress: {
            rules,
            isRoutable: () => true,
            resolver: { resolve: async () => ["localhost"] },
          },
          auditSink: {
            appendCritical: async () => {},
          },
        },
        2_000,
        () => false,
      );
      await new Promise((r) => setImmediate(r));
      const nonIpOk =
        nonIpOutcome.kind === "response" &&
        !nonIpOutcome.response.ok &&
        nonIpOutcome.response.error_code === "ERR_NON_IP_RESOLVED_ADDRESS" &&
        dialInvocations - beforeNonIpDials === 0 &&
        tcpConnections - beforeNonIpAccepts === 0;

      // 4. Denied destination is audited and blocked with ZERO sockets / accepts.
      const beforeDenyDials = dialInvocations;
      const beforeDenyAccepts = tcpConnections;
      let denyAudited = false;
      const denyOutcome = await establishConnectEgressTunnel(
        {
          requestId: "req-deny",
          authority: deniedAuthority,
          callerRole: "harness",
          syscall: "connect_egress",
          signedPolicy: null,
          egress: {
            rules,
            isRoutable: () => true,
            resolver: { resolve: async () => ["127.0.0.1"] },
          },
          auditSink: {
            appendCritical: async (entry) => {
              if (entry.operation === "microvm_gate_egress_deny") {
                denyAudited = true;
              }
            },
          },
        },
        2_000,
        () => false,
      );
      await new Promise((r) => setImmediate(r));
      const denyOk =
        denyOutcome.kind === "response" &&
        !denyOutcome.response.ok &&
        denyOutcome.response.error_code === "ERR_EGRESS_DENIED_ALLOWLIST_MISS" &&
        denyAudited &&
        dialInvocations - beforeDenyDials === 0 &&
        tcpConnections - beforeDenyAccepts === 0;

      const passed = orderingOk && auditFailOk && nonIpOk && denyOk;
      return timed(
        passed,
        started,
        `Tunnel behavioral checks failed: ordering=${orderingOk} auditFail=${auditFailOk} nonIp=${nonIpOk} deny=${denyOk}`,
      );
    } finally {
      tearingDown = true;
      net.Socket.prototype.connect = origSocketConnect;
      for (const sock of Array.from(trackedSockets)) {
        sock.on("error", () => {});
        sock.destroy();
      }
      trackedSockets.clear();
      if (listening) {
        await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      }
    }
  },
);
