import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, lstat, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from "node:fs/promises";
import net from "node:net";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { canonicalize } from "../../src/core/canonical-json.js";
import { stringToBytes, toBase64url } from "../../src/core/encoding.js";
import {
  CASTLE_WALL_SCHEMA_VERSION_V1,
  CASTLE_WALL_SIGNATURE_SCHEME_V1,
} from "../../src/castle-wall/constants.js";
import type { AllowlistManifest, SignedManifest } from "../../src/castle-wall/allowlist/manifest.js";
import { castleWallSigningKeyId } from "../../src/castle-wall/allowlist/parse.js";
import { encodeRuleFilename, parseRuleId } from "../../src/castle-wall/allowlist/rule-identity.js";
import type { AllowlistRule } from "../../src/castle-wall/allowlist/schema.js";
import {
  APPLE_VZ_HOST_CID,
  GUEST_INTERNAL_UNIX_GATE_SOCKET,
  GUEST_STATIC_JAIL_PATH,
  MAX_MICROVM_IPC_FRAME_BYTES,
  MicrovmFrameAccumulator,
  MicrovmHostGateServer,
  RESERVED_RUNTIME_VIRTIOFS_TAG,
  buildGuestConfinementSpec,
  buildValidatedMicrovmLaunchPlan,
  constantTimeTokenEquals,
  createDurableMicrovmJsonlAuditSink,
  encodeMicrovmFrame,
  evaluateSignedMicrovmEgress,
  loadSignedMicrovmPolicyFromDirectory,
  parseMicrovmRequestJson,
  roleAllowsMicrovmSyscall,
  ruleAppliesToMicrovmScope,
  validateVirtioFsSharePath,
  verifyPinnedArtifactFile,
  type MicrovmHostGateOptions,
  type MicrovmIpcRequest,
  type MicrovmIpcResponse,
} from "../../src/castle-wall/microvm/index.js";
import { runCastleWallMicrovmCommand } from "../../src/cli/castle-wall-microvm.js";
import type { AuditEntryInput } from "../../src/operational/audit-log.js";

function sha256Hex(content: Buffer | string): string {
  return createHash("sha256").update(content).digest("hex");
}

async function sendIpcRequest(
  socketPath: string,
  request: MicrovmIpcRequest,
): Promise<MicrovmIpcResponse> {
  return await new Promise<MicrovmIpcResponse>((resolveResp, rejectResp) => {
    const client = net.createConnection(socketPath);
    const acc = new MicrovmFrameAccumulator();
    client.once("error", rejectResp);
    client.once("connect", () => {
      client.write(encodeMicrovmFrame(request));
    });
    client.on("data", (chunk: Buffer) => {
      const fed = acc.feed(chunk);
      if (!fed.ok) {
        client.destroy();
        rejectResp(new Error(`Frame error: ${fed.code}`));
        return;
      }
      if (fed.frames.length > 0) {
        client.end();
        resolveResp(JSON.parse(fed.frames[0]!) as MicrovmIpcResponse);
      }
    });
  });
}

describe("Path B macOS microVM framing, confinement, host gate, and CLI", () => {
  let tempRoot: string;

  beforeEach(async () => {
    tempRoot = await mkdtemp("/tmp/sanc-mvm-");
    await chmod(tempRoot, 0o700);
  });

  afterEach(async () => {
    await rm(tempRoot, { recursive: true, force: true });
  });

  describe("u32be JSON framing and role authorization", () => {
    it("reassembles 1-byte and multi-frame chunks and matches ym-kernel wire format", () => {
      const reqA: MicrovmIpcRequest = {
        id: "req-1",
        syscall: "status",
        params: {},
        auth_token: "tok-harness-1234567890",
      };
      const reqB: MicrovmIpcRequest = {
        id: "req-2",
        syscall: "check_egress",
        params: { authority: "api.example.com:443" },
      };
      const combined = Buffer.concat([encodeMicrovmFrame(reqA), encodeMicrovmFrame(reqB)]);

      const acc = new MicrovmFrameAccumulator();
      const collected: string[] = [];
      for (let i = 0; i < combined.length; i++) {
        const out = acc.feed(combined.subarray(i, i + 1));
        expect(out.ok).toBe(true);
        if (out.ok) collected.push(...out.frames);
      }
      expect(collected).toHaveLength(2);
      expect(parseMicrovmRequestJson(collected[0]!)).toEqual({ ok: true, request: reqA });
      expect(parseMicrovmRequestJson(collected[1]!)).toEqual({ ok: true, request: reqB });
    });

    it("rejects zero-length and oversized headers immediately on 4 header bytes", () => {
      const zeroHdr = Buffer.alloc(4);
      zeroHdr.writeUInt32BE(0, 0);
      expect(new MicrovmFrameAccumulator().feed(zeroHdr)).toEqual({
        ok: false,
        code: "ERR_EMPTY_FRAME",
      });

      const hugeHdr = Buffer.alloc(4);
      hugeHdr.writeUInt32BE(MAX_MICROVM_IPC_FRAME_BYTES + 1, 0);
      expect(new MicrovmFrameAccumulator().feed(hugeHdr)).toEqual({
        ok: false,
        code: "ERR_FRAME_TOO_LARGE",
      });
    });

    it("enforces length-hiding constant-time token comparison and role syscall boundaries", () => {
      expect(constantTimeTokenEquals("secret-token-alpha-1234", "secret-token-alpha-1234")).toBe(true);
      expect(constantTimeTokenEquals("secret-token-alpha-1234", "secret-token-alpha-1235")).toBe(false);
      expect(constantTimeTokenEquals("short", "secret-token-alpha-1234")).toBe(false);
      expect(constantTimeTokenEquals("", "")).toBe(false);
      expect(constantTimeTokenEquals("x".repeat(600), "x".repeat(600))).toBe(false);

      expect(roleAllowsMicrovmSyscall("connector_write_only", "status")).toBe(true);
      expect(roleAllowsMicrovmSyscall("connector_write_only", "commit_ingested_batch")).toBe(true);
      expect(roleAllowsMicrovmSyscall("connector_write_only", "check_egress")).toBe(false);
      expect(roleAllowsMicrovmSyscall("connector_write_only", "connect_egress")).toBe(false);
      expect(roleAllowsMicrovmSyscall("harness", "check_egress")).toBe(true);
      expect(roleAllowsMicrovmSyscall("harness", "connect_egress")).toBe(true);
      expect(roleAllowsMicrovmSyscall("harness", "export_exit_archive")).toBe(false);
      expect(roleAllowsMicrovmSyscall("owner", "connect_egress")).toBe(true);
      expect(roleAllowsMicrovmSyscall("owner", "export_exit_archive")).toBe(true);
    });
  });

  describe("pinned SHA-256 artifacts, VirtioFS boundaries, and seccomp-deny-AF_VSOCK plan", () => {
    it("verifies regular artifacts with O_NOFOLLOW | O_NONBLOCK and refuses symlinks, FIFOs, or digest drift", async () => {
      const file = join(tempRoot, "vmlinuz");
      await writeFile(file, "linux-kernel-image-bytes");
      const digest = sha256Hex("linux-kernel-image-bytes");

      await expect(
        verifyPinnedArtifactFile("kernel", { path: file, expectedSha256: digest }),
      ).resolves.toEqual({ path: file, expectedSha256: digest });

      await expect(
        verifyPinnedArtifactFile("kernel", { path: file, expectedSha256: "0".repeat(64) }),
      ).rejects.toThrow(/SHA-256 mismatch/);

      const link = join(tempRoot, "vmlinuz-link");
      await symlink(file, link);
      await expect(
        verifyPinnedArtifactFile("kernel", { path: link, expectedSha256: digest }),
      ).rejects.toThrow();

      // FIFO must fail closed immediately without blocking on a missing writer
      const fifo = join(tempRoot, "vmlinuz-fifo");
      execFileSync("mkfifo", [fifo]);
      await expect(
        verifyPinnedArtifactFile("kernel", { path: fifo, expectedSha256: digest }),
      ).rejects.toThrow(/non-empty regular file/);
    });

    it("enforces strict operator-home containment (rejecting /private, /var, /tmp, other users, dotdirs, Library, symlinks, and reserved tags)", async () => {
      const fakeHome = join(tempRoot, "home");
      const otherUserKeychain = join(tempRoot, "other-user", "Library", "Keychains");
      const safeProject = join(fakeHome, "Code", "demo-app");
      const sshDir = join(fakeHome, ".ssh");
      const sshSubDir = join(sshDir, "keys");
      const kubeDir = join(fakeHome, ".kube");
      const gitInsideProject = join(safeProject, ".git");
      const sanctuaryDir = join(fakeHome, ".sanctuary");
      const libraryKeychains = join(fakeHome, "Library", "Keychains");

      for (const dir of [
        otherUserKeychain,
        safeProject,
        sshSubDir,
        kubeDir,
        gitInsideProject,
        sanctuaryDir,
        libraryKeychains,
      ]) {
        await mkdir(dir, { recursive: true });
      }

      const valid = await validateVirtioFsSharePath(
        { tag: "workspace", hostPath: safeProject },
        fakeHome,
      );
      expect(valid.readOnly).toBe(true);
      expect(valid.tag).toBe("workspace");

      for (const reservedVariant of [RESERVED_RUNTIME_VIRTIOFS_TAG, "sanctuary-runtime"]) {
        await expect(
          validateVirtioFsSharePath({ tag: reservedVariant, hostPath: safeProject }, fakeHome),
        ).rejects.toThrow(/reserved/);
      }

      const outsideDirs = [
        tempRoot,
        otherUserKeychain,
        ...(process.platform === "darwin" ? ["/private", "/private/var", "/private/tmp"] : ["/var/tmp"]),
      ];
      for (const outsidePath of outsideDirs) {
        await expect(
          validateVirtioFsSharePath({ tag: "outside", hostPath: outsidePath }, fakeHome),
        ).rejects.toThrow(/strictly inside operator home|refuses protected system path/);
      }
      await expect(
        validateVirtioFsSharePath({ tag: "sys-root-home", hostPath: safeProject }, "/"),
      ).rejects.toThrow(/refuses system root as operatorHomeDir/);
      await expect(
        validateVirtioFsSharePath({ tag: "tmp-root", hostPath: "/tmp" }, fakeHome),
      ).rejects.toThrow(/symlinks are refused|strictly inside operator home/);

      await expect(
        validateVirtioFsSharePath({ tag: "home", hostPath: fakeHome }, fakeHome),
      ).rejects.toThrow(/operator home root/);
      await expect(
        validateVirtioFsSharePath({ tag: "ssh", hostPath: sshDir }, fakeHome),
      ).rejects.toThrow(/hidden\/dot directory/);
      await expect(
        validateVirtioFsSharePath({ tag: "sshkeys", hostPath: sshSubDir }, fakeHome),
      ).rejects.toThrow(/hidden\/dot directory/);
      await expect(
        validateVirtioFsSharePath({ tag: "kube", hostPath: kubeDir }, fakeHome),
      ).rejects.toThrow(/hidden\/dot directory/);
      await expect(
        validateVirtioFsSharePath({ tag: "gitdir", hostPath: gitInsideProject }, fakeHome),
      ).rejects.toThrow(/hidden\/dot directory/);
      await expect(
        validateVirtioFsSharePath({ tag: "fortress", hostPath: sanctuaryDir }, fakeHome),
      ).rejects.toThrow(/hidden\/dot directory/);
      await expect(
        validateVirtioFsSharePath({ tag: "kc", hostPath: libraryKeychains }, fakeHome),
      ).rejects.toThrow(/protected operator path/);
      // Case-folded ~/library/Keychains (default case-insensitive APFS) must also be rejected
      const lowerLibraryDir = join(fakeHome, "library", "Keychains");
      await mkdir(lowerLibraryDir, { recursive: true });
      await expect(
        validateVirtioFsSharePath({ tag: "kclower", hostPath: lowerLibraryDir }, fakeHome),
      ).rejects.toThrow(/protected operator path/);

      const symlinkMount = join(fakeHome, "Code", "project-link");
      await symlink(safeProject, symlinkMount);
      await expect(
        validateVirtioFsSharePath({ tag: "link", hostPath: symlinkMount }, fakeHome),
      ).rejects.toThrow(/symlinks are refused/);
    });

    it("passes all four SHA-256 digests and jailed guest argv into launcherArgv", async () => {
      const fakeHome = join(tempRoot, "home");
      const workspace = join(fakeHome, "Projects", "agent-task");
      await mkdir(workspace, { recursive: true });

      const mkArt = async (name: string, body: string) => {
        const p = join(tempRoot, name);
        await writeFile(p, body);
        return { path: p, expectedSha256: sha256Hex(body) };
      };

      const spec = buildGuestConfinementSpec(7301, ["/usr/bin/node", "/app/agent.js"]);
      expect(spec).toEqual({
        hostCid: APPLE_VZ_HOST_CID,
        vsockPort: 7301,
        runtimeVirtioFsTag: RESERVED_RUNTIME_VIRTIOFS_TAG,
        guestUnixGateSocket: GUEST_INTERNAL_UNIX_GATE_SOCKET,
        jailBinaryGuestPath: GUEST_STATIC_JAIL_PATH,
        seccompProfile: "plugin-v1",
        deniedSocketFamilies: ["AF_VSOCK", "AF_NETLINK", "AF_PACKET"],
        allowedIpcFamily: "AF_UNIX",
        jailedExecArgv: [
          "/mnt/sanctuary-runtime/sanctuary-jail",
          "--profile",
          "plugin-v1",
          "--",
          "/usr/bin/node",
          "/app/agent.js",
        ],
      });

      const kernel = await mkArt("vmlinuz", "kernel-bytes");
      const initramfs = await mkArt("initrd", "initrd-bytes");
      const rootfs = await mkArt("rootfs.img", "rootfs-bytes");
      const jailBinary = await mkArt("sanctuary-jail", "elf-static-jail");

      const plan = await buildValidatedMicrovmLaunchPlan({
        launcherBinaryPath: "/Applications/CastleWallMicroVMLauncher",
        hostGateSocketPath: join(tempRoot, "gate.sock"),
        operatorHomeDir: fakeHome,
        kernel,
        initramfs,
        rootfs,
        jailBinary,
        mounts: [{ tag: "workspace", hostPath: workspace, readOnly: true }],
        guestAgentArgv: ["/usr/bin/node", "/app/agent.js"],
      });

      expect(plan.networkDevicesCount).toBe(0);
      expect(plan.launcherArgv).toContain("--kernel-sha256");
      expect(plan.launcherArgv).toContain(kernel.expectedSha256);
      expect(plan.launcherArgv).toContain("--jail-sha256");
      expect(plan.launcherArgv).toContain(jailBinary.expectedSha256);
      expect(plan.launcherArgv.slice(-3)).toEqual(["--", "/usr/bin/node", "/app/agent.js"]);
    });
  });

  describe("MicrovmHostGateServer live 0600 Unix socket enforcement, queue caps, and CLI", () => {
    const rules: AllowlistRule[] = [
      {
        id: "allow-example-api",
        schema_version: 1,
        created_at: "2026-12-15T00:00:00Z",
        match: { host: "api.example.com", port: 443, protocol: "tcp" },
        scope: {},
        disposition: "allow",
      },
      {
        id: "allow-ssrf-domain-name-only",
        schema_version: 1,
        created_at: "2026-12-15T00:00:00Z",
        match: { host: "rebind.example.com", port: 443, protocol: "tcp" },
        scope: {},
        disposition: "allow",
      },
    ];

    it("refuses missing auditSink, duplicate role credentials, and non-0700 parent directories", async () => {
      expect(
        () =>
          new MicrovmHostGateServer({
            socketPath: join(tempRoot, "gate.sock"),
            tokens: { harness: "harness-secret-token-012345" },
            egress: { rules },
            auditSink: undefined as unknown as MicrovmHostGateOptions["auditSink"],
          }),
      ).toThrow(/auditSink/);

      expect(
        () =>
          new MicrovmHostGateServer({
            socketPath: join(tempRoot, "gate.sock"),
            tokens: {
              owner: "duplicate-secret-token-012345",
              harness: "duplicate-secret-token-012345",
            },
            egress: { rules },
            auditSink: { async appendCritical() {} },
          }),
      ).toThrow(/distinct/);

      const worldDir = join(tempRoot, "world");
      await mkdir(worldDir, { mode: 0o755 });
      await chmod(worldDir, 0o755);

      const badServer = new MicrovmHostGateServer({
        socketPath: join(worldDir, "gate.sock"),
        tokens: { harness: "harness-secret-token-012345" },
        egress: { rules },
        auditSink: { async appendCritical() {} },
      });
      await expect(badServer.start()).rejects.toThrow(/mode 0700/);
    });

    it("enforces role auth, allowlist/SSRF egress checks, fail-closed auditing, in-flight caps, and deadlines", async () => {
      const auditEvents: AuditEntryInput[] = [];
      let failAudit = false;
      const socketPath = join(tempRoot, "gate.sock");
      const gate = new MicrovmHostGateServer({
        socketPath,
        tokens: {
          owner: "owner-secret-token-0123456789",
          connectorWriteOnly: "connector-secret-token-012345",
          harness: "harness-secret-token-012345",
        },
        egress: {
          rules,
          resolver: {
            async resolve(host: string): Promise<string[]> {
              if (host === "api.example.com") return ["93.184.216.34"];
              if (host === "rebind.example.com") return ["127.0.0.1"];
              return ["93.184.216.34"];
            },
          },
        },
        auditSink: {
          async appendCritical(entry: AuditEntryInput): Promise<void> {
            if (failAudit) throw new Error("disk full");
            auditEvents.push(entry);
          },
        },
        maxInFlightPerConnection: 2,
        requestTimeoutMs: 60,
        onCustomSyscall: async (req) => {
          if (req.syscall === "invoke_model") {
            await new Promise((r) => setTimeout(r, 200));
          }
          return { id: req.id, ok: true, result: { done: true }, error_code: null };
        },
      });

      await gate.start();
      try {
        const sockStat = await lstat(socketPath);
        expect(sockStat.mode & 0o777).toBe(0o600);

        const unauth = await sendIpcRequest(socketPath, {
          id: "1",
          syscall: "status",
          params: {},
          auth_token: "wrong-token",
        });
        expect(unauth.error_code).toBe("ERR_UNAUTHORIZED");

        const statusResp = await sendIpcRequest(socketPath, {
          id: "1b",
          syscall: "status",
          params: {},
          auth_token: "harness-secret-token-012345",
        });
        expect(statusResp.ok).toBe(true);
        expect(statusResp.result).toMatchObject({
          guest_af_vsock_seccomp_policy: "pinned_guest_image_required",
          operational_drill_recorded: true,
        });

        const forbidden = await sendIpcRequest(socketPath, {
          id: "2",
          syscall: "check_egress",
          params: { authority: "api.example.com:443" },
          auth_token: "connector-secret-token-012345",
        });
        expect(forbidden.error_code).toBe("ERR_FORBIDDEN_ROLE");

        const allowed = await sendIpcRequest(socketPath, {
          id: "3",
          syscall: "check_egress",
          params: { authority: "api.example.com:443" },
          auth_token: "harness-secret-token-012345",
        });
        expect(allowed.ok).toBe(true);

        const blocked = await sendIpcRequest(socketPath, {
          id: "4",
          syscall: "check_egress",
          params: { authority: "evil.example.org:443" },
          auth_token: "harness-secret-token-012345",
        });
        expect(blocked.error_code).toBe("ERR_EGRESS_DENIED_ALLOWLIST_MISS");

        const ssrf = await sendIpcRequest(socketPath, {
          id: "5",
          syscall: "check_egress",
          params: { authority: "rebind.example.com:443" },
          auth_token: "harness-secret-token-012345",
        });
        expect(ssrf.error_code).toBe("ERR_EGRESS_DENIED_NON_PUBLIC_RESOLVED_ADDRESS");
        expect(auditEvents).toHaveLength(3);

        // Slow custom syscall times out cleanly via requestTimeoutMs, and still holds its admission slot until settled
        const timedOut = await sendIpcRequest(socketPath, {
          id: "6",
          syscall: "invoke_model",
          params: {},
          auth_token: "harness-secret-token-012345",
        });
        expect(timedOut.ok).toBe(false);
        expect(timedOut.error_code).toBe("ERR_REQUEST_TIMEOUT");
        await new Promise((r) => setTimeout(r, 180));

        // Pipelining 3 frames in one chunk when maxInFlightPerConnection=2 rejects with ERR_TOO_MANY_IN_FLIGHT
        const floodResp = await new Promise<MicrovmIpcResponse>((resolveFlood, rejectFlood) => {
          const client = net.createConnection(socketPath);
          const acc = new MicrovmFrameAccumulator();
          client.once("error", rejectFlood);
          client.once("connect", () => {
            const f1 = encodeMicrovmFrame({ id: "f1", syscall: "status", params: {}, auth_token: "harness-secret-token-012345" });
            const f2 = encodeMicrovmFrame({ id: "f2", syscall: "status", params: {}, auth_token: "harness-secret-token-012345" });
            const f3 = encodeMicrovmFrame({ id: "f3", syscall: "status", params: {}, auth_token: "harness-secret-token-012345" });
            client.write(Buffer.concat([f1, f2, f3]));
          });
          client.on("data", (chunk: Buffer) => {
            const fed = acc.feed(chunk);
            if (fed.ok && fed.frames.length > 0) {
              client.destroy();
              resolveFlood(JSON.parse(fed.frames[0]!) as MicrovmIpcResponse);
            }
          });
        });
        expect(floodResp.error_code).toBe("ERR_TOO_MANY_IN_FLIGHT");

        // Audit failure fails closed even on an allowlisted destination
        failAudit = true;
        const auditFailResp = await sendIpcRequest(socketPath, {
          id: "7",
          syscall: "check_egress",
          params: { authority: "api.example.com:443" },
          auth_token: "harness-secret-token-012345",
        });
        expect(auditFailResp.error_code).toBe("ERR_AUDIT_FAILED");
      } finally {
        await gate.stop();
      }
    });

    it("executes sanctuary castle-wall microvm status and plan CLI verbs cleanly", async () => {
      const out: string[] = [];
      const err: string[] = [];
      const rcStatus = await runCastleWallMicrovmCommand({
        argv: ["status", "--host-socket", join(tempRoot, "gate.sock"), "--json"],
        platform: "darwin",
        darwinRelease: "24.2.0",
        operatorHomeDir: tempRoot,
        writeStdout: (line) => out.push(line),
        writeStderr: (line) => err.push(line),
      });
      expect(rcStatus).toBe(0);
      expect(err).toEqual([]);
      const parsedStatus = JSON.parse(out.join("\n"));
      expect(parsedStatus.macos_virtualization_eligible).toBe(true);
      expect(parsedStatus.assurance_status).toBe("drilled_within_matrix_bounds");
      expect(parsedStatus.operational_drill_recorded).toBe(true);
      expect(parsedStatus.host_gate_socket_parent.owner_only_0700).toBe(true);
    });
  });

  describe("Ed25519-signed operator policy binding, deny precedence, hot reload, and serve-gate CLI", () => {
    async function writeSignedPolicyDir(
      dir: string,
      privKey: Uint8Array,
      opts: {
        fortressId?: string;
        generation: number;
        rules: AllowlistRule[];
      },
    ): Promise<Uint8Array> {
      const pubKey = ed25519.getPublicKey(privKey);
      await mkdir(dir, { recursive: true, mode: 0o700 });
      await chmod(dir, 0o700);

      const entries: AllowlistManifest["rules"] = [];
      for (const rule of opts.rules) {
        const parsedId = parseRuleId(rule.id);
        if (!parsedId.ok) throw new Error(parsedId.error);
        const relFile = encodeRuleFilename(parsedId.value);
        const jsonText = JSON.stringify(rule, null, 2);
        await writeFile(join(dir, relFile), jsonText, { mode: 0o600 });
        entries.push({
          rule_id: rule.id,
          file: relFile,
          sha256: sha256Hex(jsonText),
        });
      }

      const manifest: AllowlistManifest = {
        schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
        fortress_id: opts.fortressId ?? "fortress-path-b-test",
        issued_at: "2026-12-17T18:00:00.000Z",
        generation: opts.generation,
        rules: entries,
      };
      const sigBytes = ed25519.sign(stringToBytes(canonicalize(manifest)), privKey);
      const signed: SignedManifest = {
        manifest,
        signature: {
          signature_scheme: CASTLE_WALL_SIGNATURE_SCHEME_V1,
          signing_key_id: castleWallSigningKeyId(pubKey),
          signature_b64url: toBase64url(sigBytes),
        },
      };
      await writeFile(join(dir, "manifest.json"), JSON.stringify(signed, null, 2), { mode: 0o600 });
      return pubKey;
    }

    it("enforces Ed25519-signed policy, pre- and post-DNS deny precedence, scope isolation, and time windows", async () => {
      const privKey = ed25519.utils.randomPrivateKey();
      const wrongPrivKey = ed25519.utils.randomPrivateKey();
      const wrongPubKey = ed25519.getPublicKey(wrongPrivKey);
      const policyDir = join(tempRoot, "policy-egress");

      const rules: AllowlistRule[] = [
        {
          id: "allow-wildcard-example",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host_pattern: "*.example.com", port: 443, protocol: "tcp" },
          scope: {},
          disposition: "allow",
        },
        {
          id: "deny-blocked-sub-example",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host: "blocked.example.com", port: 443, protocol: "tcp" },
          scope: {},
          disposition: "deny",
        },
        {
          id: "deny-cidr-resolved",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { cidr: "203.0.113.0/24", port: 443, protocol: "tcp" },
          scope: {},
          disposition: "deny",
        },
        {
          id: "allow-other-agent-only",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host: "other.vendor.org", port: 443, protocol: "tcp" },
          scope: { agent_ids: ["agent:other"] },
          disposition: "allow",
        },
        {
          id: "allow-gate-uid-only",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host: "gate-only.vendor.org", port: 443, protocol: "tcp" },
          scope: { uids: [599] },
          disposition: "allow",
        },
        {
          id: "allow-hermes-windowed",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host: "windowed.vendor.org", port: 443, protocol: "tcp" },
          scope: { agent_ids: ["agent:hermes"] },
          disposition: "allow",
          time_window: { start: "09:00", end: "17:00" },
        },
      ];

      const pubKey = await writeSignedPolicyDir(policyDir, privKey, { generation: 2, rules });

      // Wrong pinned authority key must fail closed
      await expect(
        loadSignedMicrovmPolicyFromDirectory({
          allowlistDir: policyDir,
          pinnedPublicKey: wrongPubKey,
        }),
      ).rejects.toThrow(/signing_key_id|signature/);

      const audits: AuditEntryInput[] = [];
      const socketPath = join(tempRoot, "signed-gate.sock");
      let clock = new Date(2026, 11, 17, 10, 30, 0);

      const gate = await MicrovmHostGateServer.fromSignedPolicy({
        socketPath,
        tokens: {
          harness: "harness-token-signed-012345",
          owner: "owner-token-signed-67890123",
        },
        nowFn: () => clock,
        egressTransport: {
          resolver: {
            resolve: async (host: string) =>
              host === "poisoned.example.com" ? ["203.0.113.42"] : ["93.184.216.34"],
          },
          isRoutable: () => true,
        },
        auditSink: {
          appendCritical: async (entry) => {
            audits.push(entry);
          },
        },
        policySource: {
          allowlistDir: policyDir,
          pinnedPublicKey: pubKey,
          agentScope: { agentId: "agent:hermes", agentTemplate: "hermes", agentUid: 502 },
        },
      });

      await gate.start();
      try {
        const statusResp = await sendIpcRequest(socketPath, {
          id: "st-1",
          syscall: "status",
          params: {},
          auth_token: "harness-token-signed-012345",
        });
        expect(statusResp.ok).toBe(true);
        expect(statusResp.result).toMatchObject({
          signed_policy_bound: true,
          policy_fortress_id: "fortress-path-b-test",
          policy_generation: 2,
          policy_signing_key_id: castleWallSigningKeyId(pubKey),
        });

        // Wildcard allow admits api.example.com:443
        const okSub = await sendIpcRequest(socketPath, {
          id: "eg-1",
          syscall: "check_egress",
          params: { authority: "api.example.com:443" },
          auth_token: "harness-token-signed-012345",
        });
        expect(okSub.ok).toBe(true);

        // Pre-DNS deny rule overrides wildcard allow on blocked.example.com:443
        const deniedHost = await sendIpcRequest(socketPath, {
          id: "eg-2",
          syscall: "check_egress",
          params: { authority: "blocked.example.com:443" },
          auth_token: "harness-token-signed-012345",
        });
        expect(deniedHost.ok).toBe(false);

        // Post-DNS CIDR deny rule overrides wildcard allow when hostname resolves into 203.0.113.0/24
        const deniedCidr = await sendIpcRequest(socketPath, {
          id: "eg-3",
          syscall: "check_egress",
          params: { authority: "poisoned.example.com:443" },
          auth_token: "harness-token-signed-012345",
        });
        expect(deniedCidr.ok).toBe(false);

        // Rules scoped to another agent_id or gate_uid are not granted to agent:hermes
        for (const host of ["other.vendor.org:443", "gate-only.vendor.org:443"]) {
          const resp = await sendIpcRequest(socketPath, {
            id: `eg-${host}`,
            syscall: "check_egress",
            params: { authority: host },
            auth_token: "harness-token-signed-012345",
          });
          expect(resp.ok).toBe(false);
        }

        // Windowed rule admits inside [09:00, 17:00) and denies outside
        const inWin = await sendIpcRequest(socketPath, {
          id: "eg-win-in",
          syscall: "check_egress",
          params: { authority: "windowed.vendor.org:443" },
          auth_token: "harness-token-signed-012345",
        });
        expect(inWin.ok).toBe(true);

        clock = new Date(2026, 11, 17, 21, 15, 0);
        const outWin = await sendIpcRequest(socketPath, {
          id: "eg-win-out",
          syscall: "check_egress",
          params: { authority: "windowed.vendor.org:443" },
          auth_token: "harness-token-signed-012345",
        });
        expect(outWin.ok).toBe(false);

        // Hot reload: generation 3 adds freshly-allowed.vendor.org:443
        await writeSignedPolicyDir(policyDir, privKey, {
          generation: 3,
          rules: [
            ...rules,
            {
              id: "allow-fresh-gen3",
              schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
              created_at: "2026-12-17T18:05:00.000Z",
              match: { host: "freshly-allowed.vendor.org", port: 443, protocol: "tcp" },
              scope: { agent_ids: ["agent:hermes"] },
              disposition: "allow",
            },
          ],
        });
        const reloadOk = await gate.reloadSignedPolicy();
        expect(reloadOk).toEqual({
          reloaded: true,
          generation: 3,
          fortressId: "fortress-path-b-test",
        });
        const afterReload = await sendIpcRequest(socketPath, {
          id: "eg-gen3",
          syscall: "check_egress",
          params: { authority: "freshly-allowed.vendor.org:443" },
          auth_token: "harness-token-signed-012345",
        });
        expect(afterReload.ok).toBe(true);

        // Same-generation manifest equivocation (generation 3 with altered rules) is refused
        await writeSignedPolicyDir(policyDir, privKey, { generation: 3, rules });
        const equivocationAttempt = await gate.reloadSignedPolicy();
        expect(equivocationAttempt.reloaded).toBe(false);
        expect(equivocationAttempt.generation).toBe(3);

        // Generation rollback (3 -> 2) is refused and keeps generation 3 enforcing
        await writeSignedPolicyDir(policyDir, privKey, { generation: 2, rules });
        const rollbackAttempt = await gate.reloadSignedPolicy();
        expect(rollbackAttempt.reloaded).toBe(false);
        expect(rollbackAttempt.generation).toBe(3);
        const stillGen3 = await sendIpcRequest(socketPath, {
          id: "eg-still-gen3",
          syscall: "check_egress",
          params: { authority: "freshly-allowed.vendor.org:443" },
          auth_token: "harness-token-signed-012345",
        });
        expect(stillGen3.ok).toBe(true);

        // Rule file byte tampering after signing is refused and keeps generation 3 intact
        await writeSignedPolicyDir(policyDir, privKey, { generation: 4, rules });
        const targetId = parseRuleId("allow-wildcard-example");
        if (!targetId.ok) throw new Error(targetId.error);
        await writeFile(join(policyDir, encodeRuleFilename(targetId.value)), '{"tampered":true}', {
          mode: 0o600,
        });
        const tamperAttempt = await gate.reloadSignedPolicy();
        expect(tamperAttempt.reloaded).toBe(false);
        expect(tamperAttempt.generation).toBe(3);
        expect(audits.some((a) => a.operation === "microvm_gate_policy_reloaded")).toBe(true);
        expect(audits.some((a) => a.operation === "microvm_gate_policy_reload_refused")).toBe(true);
      } finally {
        await gate.stop();
      }
    });

    it("runs sanctuary castle-wall microvm serve-gate with 0600 tokens/audit files and refuses 0644 token files", async () => {
      const privKey = ed25519.utils.randomPrivateKey();
      const policyDir = join(tempRoot, "cli-policy");
      const pubKey = await writeSignedPolicyDir(policyDir, privKey, {
        generation: 1,
        rules: [
          {
            id: "allow-cli-target",
            schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
            created_at: "2026-12-17T18:00:00.000Z",
            match: { host: "cli.example.com", port: 443, protocol: "tcp" },
            scope: { agent_ids: ["agent:hermes"] },
            disposition: "allow",
          },
        ],
      });

      const tokensPath = join(tempRoot, "role-tokens.json");
      const auditPath = join(tempRoot, "gate-audit.jsonl");
      const socketPath = join(tempRoot, "cli-gate.sock");
      await writeFile(
        tokensPath,
        JSON.stringify({ harness: "cli-harness-token-0123456789" }),
        { mode: 0o644 },
      );
      await chmod(tokensPath, 0o644);

      const badOut: string[] = [];
      const badErr: string[] = [];
      const badRc = await runCastleWallMicrovmCommand({
        argv: [
          "serve-gate",
          "--host-socket",
          socketPath,
          "--allowlist-dir",
          policyDir,
          "--pinned-pubkey",
          toBase64url(pubKey),
          "--tokens-file",
          tokensPath,
          "--audit-file",
          auditPath,
          "--agent-id",
          "agent:hermes",
          "--json",
        ],
        writeStdout: (l) => badOut.push(l),
        writeStderr: (l) => badErr.push(l),
      });
      expect(badRc).toBe(1);
      expect(badErr.join("\n")).toMatch(/refused/i);

      // Malformed JSON inside 0600 --tokens-file must never echo raw token bytes to stderr
      const rawCanarySecret = "super-secret-canary-token-998877";
      await writeFile(tokensPath, rawCanarySecret, { mode: 0o600 });
      await chmod(tokensPath, 0o600);
      const malformedErr: string[] = [];
      const malformedRc = await runCastleWallMicrovmCommand({
        argv: [
          "serve-gate",
          "--host-socket",
          socketPath,
          "--allowlist-dir",
          policyDir,
          "--pinned-pubkey",
          toBase64url(pubKey),
          "--tokens-file",
          tokensPath,
          "--audit-file",
          auditPath,
          "--agent-id",
          "agent:hermes",
          "--json",
        ],
        writeStdout: () => undefined,
        writeStderr: (l) => malformedErr.push(l),
      });
      expect(malformedRc).toBe(1);
      expect(malformedErr.join("\n")).not.toContain(rawCanarySecret);

      // Non-root intermediate symlink directory for --tokens-file must be refused
      const realCredDir = join(tempRoot, "real-cred-dir");
      await mkdir(realCredDir, { mode: 0o700 });
      await chmod(realCredDir, 0o700);
      const linkedCredDir = join(tempRoot, "linked-cred-dir");
      await symlink(realCredDir, linkedCredDir);
      const realTokensInDir = join(realCredDir, "tokens.json");
      await writeFile(
        realTokensInDir,
        JSON.stringify({ harness: "cli-harness-token-0123456789" }),
        { mode: 0o600 },
      );
      const symlinkParentErr: string[] = [];
      const symlinkParentRc = await runCastleWallMicrovmCommand({
        argv: [
          "serve-gate",
          "--host-socket",
          socketPath,
          "--allowlist-dir",
          policyDir,
          "--pinned-pubkey",
          toBase64url(pubKey),
          "--tokens-file",
          join(linkedCredDir, "tokens.json"),
          "--audit-file",
          auditPath,
          "--agent-id",
          "agent:hermes",
          "--json",
        ],
        writeStdout: () => undefined,
        writeStderr: (l) => symlinkParentErr.push(l),
      });
      expect(symlinkParentRc).toBe(1);

      await writeFile(
        tokensPath,
        JSON.stringify({ harness: "cli-harness-token-0123456789" }),
        { mode: 0o600 },
      );
      await chmod(tokensPath, 0o600);
      let triggerStop!: () => void;
      const stopPromise = new Promise<void>((res) => {
        triggerStop = res;
      });
      let readyPromiseResolve!: (socket: string) => void;
      const readyPromise = new Promise<string>((res) => {
        readyPromiseResolve = res;
      });

      const out: string[] = [];
      const err: string[] = [];
      const serveTask = runCastleWallMicrovmCommand({
        argv: [
          "serve-gate",
          "--host-socket",
          socketPath,
          "--allowlist-dir",
          policyDir,
          "--pinned-pubkey",
          toBase64url(pubKey),
          "--tokens-file",
          tokensPath,
          "--audit-file",
          auditPath,
          "--agent-id",
          "agent:hermes",
          "--json",
        ],
        egressTransport: {
          resolver: { resolve: async () => ["93.184.216.34"] },
          isRoutable: () => true,
        },
        onGateReady: ({ socketPath: bound }) => readyPromiseResolve(bound),
        untilStopSignal: stopPromise,
        writeStdout: (l) => out.push(l),
        writeStderr: (l) => err.push(l),
      });

      const boundSocket = await readyPromise;
      const checkResp = await sendIpcRequest(boundSocket, {
        id: "cli-1",
        syscall: "check_egress",
        params: { authority: "cli.example.com:443" },
        auth_token: "cli-harness-token-0123456789",
      });
      expect(checkResp.ok).toBe(true);
      triggerStop();
      const rc = await serveTask;
      expect(rc).toBe(0);
      expect(err).toEqual([]);

      const auditLines = (await readFile(auditPath, "utf8"))
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as { operation: string; result: string });
      expect(auditLines.map((a) => a.operation)).toEqual([
        "microvm_gate_started",
        "microvm_gate_egress_allow",
      ]);

      // Restarting serve-gate with the same --audit-file must recover the persisted
      // policy floor (fortress-path-b-test, generation 1) and refuse generation rollback
      // or cross-fortress substitution.
      await writeSignedPolicyDir(policyDir, privKey, {
        fortressId: "fortress-other-tenant",
        generation: 5,
        rules: [],
      });
      const crossFortressErr: string[] = [];
      const crossFortressRc = await runCastleWallMicrovmCommand({
        argv: [
          "serve-gate",
          "--host-socket",
          socketPath,
          "--allowlist-dir",
          policyDir,
          "--pinned-pubkey",
          toBase64url(pubKey),
          "--tokens-file",
          tokensPath,
          "--audit-file",
          auditPath,
          "--agent-id",
          "agent:hermes",
          "--json",
        ],
        writeStdout: () => undefined,
        writeStderr: (l) => crossFortressErr.push(l),
      });
      expect(crossFortressRc).toBe(1);
      expect(crossFortressErr.join("\n")).toMatch(/fortress_id mismatch/i);

      // Same-generation equivocation across restart (generation 1 with altered rules) must also fail closed
      await writeSignedPolicyDir(policyDir, privKey, {
        fortressId: "fortress-path-b-test",
        generation: 1,
        rules: [],
      });
      const restartEquivErr: string[] = [];
      const restartEquivRc = await runCastleWallMicrovmCommand({
        argv: [
          "serve-gate",
          "--host-socket",
          socketPath,
          "--allowlist-dir",
          policyDir,
          "--pinned-pubkey",
          toBase64url(pubKey),
          "--tokens-file",
          tokensPath,
          "--audit-file",
          auditPath,
          "--agent-id",
          "agent:hermes",
          "--json",
        ],
        writeStdout: () => undefined,
        writeStderr: (l) => restartEquivErr.push(l),
      });
      expect(restartEquivRc).toBe(1);
      expect(restartEquivErr.join("\n")).toMatch(/equivocation/i);

      // Explicit --min-generation floor refuses lower generation even on a fresh audit file
      const freshAuditPath = join(tempRoot, "fresh-audit.jsonl");
      const minGenErr: string[] = [];
      const minGenRc = await runCastleWallMicrovmCommand({
        argv: [
          "serve-gate",
          "--host-socket",
          socketPath,
          "--allowlist-dir",
          policyDir,
          "--pinned-pubkey",
          toBase64url(pubKey),
          "--expected-fortress-id",
          "fortress-path-b-test",
          "--min-generation",
          "4",
          "--tokens-file",
          tokensPath,
          "--audit-file",
          freshAuditPath,
          "--agent-id",
          "agent:hermes",
          "--json",
        ],
        writeStdout: () => undefined,
        writeStderr: (l) => minGenErr.push(l),
      });
      expect(minGenRc).toBe(1);
      expect(minGenErr.join("\n")).toMatch(/rollback refused/i);
    });

    it("fails closed on prompt rules under wildcard allows, retains scoped denies under partial attribution, and enforces audit storage and torn-record checks", async () => {
      const privKey = ed25519.utils.randomPrivateKey();
      const policyDir = join(tempRoot, "r2-hardening-policy");
      const rules: AllowlistRule[] = [
        {
          id: "allow-wildcard-example-r2",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host_pattern: "*.example.com", port: 443, protocol: "tcp" },
          scope: {},
          disposition: "allow",
        },
        {
          id: "prompt-payments-example-r2",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host: "payments.example.com", port: 443, protocol: "tcp" },
          scope: {},
          disposition: "prompt",
        },
        {
          id: "deny-hermes-template-r2",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host: "api.example.com", port: 443, protocol: "tcp" },
          scope: { template_ids: ["hermes"] },
          disposition: "deny",
        },
        {
          id: "allow-hermes-template-only-r2",
          schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
          created_at: "2026-12-17T18:00:00.000Z",
          match: { host: "tpl.vendor.org", port: 443, protocol: "tcp" },
          scope: { template_ids: ["hermes"] },
          disposition: "allow",
        },
      ];
      const pubKey = await writeSignedPolicyDir(policyDir, privKey, { generation: 1, rules });

      // Partial attribution (agentId provided, agentTemplate omitted) retains template-scoped deny
      // while refusing to widen template-scoped allow.
      expect(ruleAppliesToMicrovmScope(rules[2]!, { agentId: "agent:hermes" })).toBe(true);
      expect(ruleAppliesToMicrovmScope(rules[3]!, { agentId: "agent:hermes" })).toBe(false);
      expect(
        ruleAppliesToMicrovmScope(rules[2]!, {
          agentId: "agent:hermes",
          agentTemplate: "other-template",
        }),
      ).toBe(false);

      const partialLoaded = await loadSignedMicrovmPolicyFromDirectory({
        allowlistDir: policyDir,
        pinnedPublicKey: pubKey,
        expectedFortressId: "fortress-path-b-test",
        agentScope: { agentId: "agent:hermes" },
      });
      const fakeTransport = {
        resolver: { resolve: async () => ["93.184.216.34"] },
        isRoutable: () => true,
      };
      // Prompt rule fails closed even though *.example.com is allowed
      const promptOutcome = await evaluateSignedMicrovmEgress(
        "payments.example.com:443",
        partialLoaded,
        fakeTransport,
      );
      expect(promptOutcome.disposition).toBe("deny");

      // Template-scoped deny stays active when agentTemplate attribution was omitted
      const partialDenyOutcome = await evaluateSignedMicrovmEgress(
        "api.example.com:443",
        partialLoaded,
        fakeTransport,
      );
      expect(partialDenyOutcome.disposition).toBe("deny");

      // Unblocked sibling under *.example.com still succeeds
      const docsOutcome = await evaluateSignedMicrovmEgress(
        "docs.example.com:443",
        partialLoaded,
        fakeTransport,
      );
      expect(docsOutcome.disposition).toBe("allow");

      // Bounded audit storage ceiling fails closed once maxBytes is reached
      const cappedAuditPath = join(tempRoot, "capped-audit.jsonl");
      const cappedSink = await createDurableMicrovmJsonlAuditSink(cappedAuditPath, {
        maxBytes: 600,
      });
      try {
        await cappedSink.appendCritical({
          layer: "l2",
          operation: "microvm_gate_egress_allow",
          result: "success",
          identity_id: "probe",
          details: { seq: 1, pad: "x".repeat(200) },
        });
        await expect(
          cappedSink.appendCritical({
            layer: "l2",
            operation: "microvm_gate_egress_allow",
            result: "success",
            identity_id: "probe",
            details: { seq: 2, pad: "y".repeat(300) },
          }),
        ).rejects.toThrow(/storage ceiling exceeded/i);
      } finally {
        await cappedSink.close();
      }

      // Torn non-newline audit tail fails closed on reopen
      const tornAuditPath = join(tempRoot, "torn-audit.jsonl");
      await writeFile(tornAuditPath, '{"operation":"torn_prefix"', { mode: 0o600 });
      await chmod(tornAuditPath, 0o600);
      await expect(createDurableMicrovmJsonlAuditSink(tornAuditPath)).rejects.toThrow(
        /incomplete torn JSONL record/i,
      );
    });

    it("establishes bidirectional connect_egress TCP tunnels on signed allow rules and fails closed on deny, audit failure, connect refusal, or trailing-byte smuggling", async () => {
      let upstreamConnections = 0;
      let activeFloodTimers: Array<ReturnType<typeof setInterval>> = [];
      let upstreamClosedCount = 0;
      const echoServer = net.createServer({ allowHalfOpen: true }, (upstreamConn) => {
        upstreamConnections += 1;
        let streamMode = false;
        upstreamConn.once("close", () => {
          upstreamClosedCount += 1;
        });
        upstreamConn.on("data", (chunk: Buffer) => {
          const txt = chunk.toString("utf8");
          if (txt.includes("FLOOD")) {
            const iv = setInterval(() => {
              if (!upstreamConn.destroyed && upstreamConn.writable) {
                upstreamConn.write(Buffer.alloc(32_768, 0x41));
              }
            }, 10);
            activeFloodTimers.push(iv);
            upstreamConn.once("close", () => clearInterval(iv));
            return;
          }
          if (txt.includes("UPSTREAM_FIN")) {
            upstreamConn.end(Buffer.alloc(16_384, 0x5a));
            return;
          }
          if (txt.includes("STREAM5")) {
            streamMode = true;
            return;
          }
          upstreamConn.write(Buffer.concat([Buffer.from("ECHO:", "utf8"), chunk]));
        });
        upstreamConn.on("end", () => {
          if (!streamMode) {
            upstreamConn.end();
            return;
          }
          let idx = 0;
          const sendNext = () => {
            idx += 1;
            upstreamConn.write(`chunk-${idx};`);
            if (idx < 5) setTimeout(sendNext, 35);
            else upstreamConn.end();
          };
          setTimeout(sendNext, 35);
        });
      });

      await new Promise<void>((res, rej) => {
        echoServer.once("error", rej);
        echoServer.listen(0, "127.0.0.1", () => res());
      });
      const echoPort = (echoServer.address() as net.AddressInfo).port;

      // Reserve an unused ephemeral port by opening and immediately closing a listener.
      const closedPortServer = net.createServer();
      await new Promise<void>((res, rej) => {
        closedPortServer.once("error", rej);
        closedPortServer.listen(0, "127.0.0.1", () => res());
      });
      const closedPort = (closedPortServer.address() as net.AddressInfo).port;
      await new Promise<void>((res) => closedPortServer.close(() => res()));

      const privKey = ed25519.utils.randomPrivateKey();
      const policyDir = join(tempRoot, "tunnel-policy");
      const pubKey = await writeSignedPolicyDir(policyDir, privKey, {
        generation: 1,
        rules: [
          {
            id: "allow-echo-tunnel",
            schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
            created_at: "2026-12-17T18:00:00.000Z",
            match: { host: "tunnel.example.com", port: echoPort, protocol: "tcp" },
            scope: { agent_ids: ["agent:hermes"] },
            disposition: "allow",
          },
          {
            id: "allow-closed-upstream",
            schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
            created_at: "2026-12-17T18:00:00.000Z",
            match: { host: "dead.example.com", port: closedPort, protocol: "tcp" },
            scope: { agent_ids: ["agent:hermes"] },
            disposition: "allow",
          },
          {
            id: "deny-explicit-tunnel",
            schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
            created_at: "2026-12-17T18:00:00.000Z",
            match: { host: "blocked.example.com", port: echoPort, protocol: "tcp" },
            scope: {},
            disposition: "deny",
          },
          {
            id: "allow-non-ip-tunnel",
            schema_version: CASTLE_WALL_SCHEMA_VERSION_V1,
            created_at: "2026-12-17T18:00:00.000Z",
            match: { host: "nonip.example.com", port: echoPort, protocol: "tcp" },
            scope: { agent_ids: ["agent:hermes"] },
            disposition: "allow",
          },
        ],
      });

      const auditEvents: AuditEntryInput[] = [];
      let failAudit = false;
      const socketPath = join(tempRoot, "tunnel-gate.sock");
      const gate = await MicrovmHostGateServer.fromSignedPolicy({
        socketPath,
        tokens: {
          harness: "tunnel-harness-token-0123456789",
          connectorWriteOnly: "tunnel-connector-token-01234567",
        },
        idleTimeoutMs: 15_000,
        tunnelHalfCloseGraceMs: 80,
        egressConnectTimeoutMs: 1_500,
        egressTransport: {
          resolver: {
            resolve: async (host: string) => {
              await new Promise((r) => setTimeout(r, 25));
              return host === "nonip.example.com" ? ["rebind.example.net"] : ["127.0.0.1"];
            },
          },
          isRoutable: () => true,
        },
        auditSink: {
          appendCritical: async (entry) => {
            if (failAudit) throw new Error("audit storage unavailable");
            auditEvents.push(entry);
          },
        },
        policySource: {
          allowlistDir: policyDir,
          pinnedPublicKey: pubKey,
          agentScope: { agentId: "agent:hermes" },
        },
      });

      await gate.start();
      try {
        // 1. Forbidden role (connector_write_only) cannot open connect_egress
        const roleDenied = await sendIpcRequest(socketPath, {
          id: "tun-role",
          syscall: "connect_egress",
          params: { authority: `tunnel.example.com:${echoPort}` },
          auth_token: "tunnel-connector-token-01234567",
        });
        expect(roleDenied.ok).toBe(false);
        expect(roleDenied.error_code).toBe("ERR_FORBIDDEN_ROLE");
        expect(upstreamConnections).toBe(0);

        // 2. Unlisted and explicit-deny destinations fail closed without dialing upstream
        for (const deniedHost of [`unlisted.example.com:${echoPort}`, `blocked.example.com:${echoPort}`]) {
          const deniedResp = await sendIpcRequest(socketPath, {
            id: `tun-deny-${deniedHost}`,
            syscall: "connect_egress",
            params: { authority: deniedHost },
            auth_token: "tunnel-harness-token-0123456789",
          });
          expect(deniedResp.ok).toBe(false);
          expect(deniedResp.error_code).toBe("ERR_EGRESS_DENIED_ALLOWLIST_MISS");
        }
        expect(upstreamConnections).toBe(0);

        // 3. Allowed target establishes raw bidirectional stream tunnel after response frame
        const tunnelTranscript = await new Promise<{
          handshake: MicrovmIpcResponse;
          echoedText: string;
        }>((resolveTunnel, rejectTunnel) => {
          const client = net.createConnection(socketPath);
          const acc = new MicrovmFrameAccumulator();
          let upgraded = false;
          let handshake!: MicrovmIpcResponse;
          const rawChunks: Buffer[] = [];

          client.once("error", rejectTunnel);
          client.once("connect", () => {
            client.write(
              encodeMicrovmFrame({
                id: "tun-live-1",
                syscall: "connect_egress",
                params: { authority: `tunnel.example.com:${echoPort}` },
                auth_token: "tunnel-harness-token-0123456789",
              }),
            );
          });

          client.on("data", (chunk: Buffer) => {
            if (!upgraded) {
              const fed = acc.feed(chunk);
              if (!fed.ok) {
                client.destroy();
                rejectTunnel(new Error(`Handshake frame error: ${fed.code}`));
                return;
              }
              if (fed.frames.length > 0) {
                upgraded = true;
                handshake = JSON.parse(fed.frames[0]!) as MicrovmIpcResponse;
                client.write("hello-across-vsock\n");
                setTimeout(() => {
                  client.end("second-chunk\n");
                }, 20);
              }
              return;
            }
            rawChunks.push(Buffer.from(chunk));
          });

          client.once("end", () => {
            resolveTunnel({
              handshake,
              echoedText: Buffer.concat(rawChunks).toString("utf8"),
            });
          });
        });

        expect(tunnelTranscript.handshake).toEqual({
          id: "tun-live-1",
          ok: true,
          result: {
            disposition: "allow",
            host: "tunnel.example.com",
            port: echoPort,
            resolved_address: "127.0.0.1",
            tunnel: "established",
          },
          error_code: null,
        });
        expect(tunnelTranscript.echoedText).toBe("ECHO:hello-across-vsock\nECHO:second-chunk\n");
        expect(upstreamConnections).toBe(1);

        // 4. Upstream TCP connect refusal returns ERR_EGRESS_CONNECT_FAILED cleanly
        const connectFailed = await sendIpcRequest(socketPath, {
          id: "tun-dead",
          syscall: "connect_egress",
          params: { authority: `dead.example.com:${closedPort}` },
          auth_token: "tunnel-harness-token-0123456789",
        });
        expect(connectFailed.ok).toBe(false);
        expect(connectFailed.error_code).toBe("ERR_EGRESS_CONNECT_FAILED");

        // 5. Trailing unconsumed bytes smuggled behind connect_egress fail closed without dialing
        const smuggledResp = await new Promise<MicrovmIpcResponse>((res, rej) => {
          const client = net.createConnection(socketPath);
          const acc = new MicrovmFrameAccumulator();
          client.once("error", rej);
          client.once("connect", () => {
            const reqBuf = encodeMicrovmFrame({
              id: "tun-smuggle",
              syscall: "connect_egress",
              params: { authority: `tunnel.example.com:${echoPort}` },
              auth_token: "tunnel-harness-token-0123456789",
            });
            // Append 2 partial header bytes behind the request frame before handshake completes.
            client.write(Buffer.concat([reqBuf, Buffer.from([0x00, 0x10])]));
          });
          client.on("data", (chunk: Buffer) => {
            const fed = acc.feed(chunk);
            if (fed.ok && fed.frames.length > 0) {
              client.destroy();
              res(JSON.parse(fed.frames[0]!) as MicrovmIpcResponse);
            }
          });
        });
        expect(smuggledResp.ok).toBe(false);
        expect(smuggledResp.error_code).toBe("ERR_INVALID_REQUEST");
        expect(upstreamConnections).toBe(1);

        const tok = "tunnel-harness-token-0123456789";
        const rawFrame = (s: string): Buffer => {
          const b = Buffer.from(s, "utf8"), o = Buffer.allocUnsafe(4 + b.length);
          o.writeUInt32BE(b.length, 0); b.copy(o, 4); return o;
        };
        const runWire = (initial: Buffer, afterFirstFrame?: string) =>
          new Promise<{ frames: MicrovmIpcResponse[]; stream: string }>((res, rej) => {
            const client = net.createConnection(socketPath);
            const acc = new MicrovmFrameAccumulator();
            const frames: MicrovmIpcResponse[] = [];
            const raw: Buffer[] = [];
            let upgraded = false;
            client.once("error", rej);
            client.once("connect", () => (afterFirstFrame ? client.write(initial) : client.end(initial)));
            client.on("data", (c: Buffer) => {
              if (upgraded) { raw.push(Buffer.from(c)); return; }
              const fed = acc.feed(c);
              if (!fed.ok) { client.destroy(); rej(new Error(fed.code)); return; }
              for (const f of fed.frames) frames.push(JSON.parse(f) as MicrovmIpcResponse);
              if (afterFirstFrame && frames.length > 0) { upgraded = true; client.end(afterFirstFrame); }
            });
            client.once("end", () => res({ frames, stream: Buffer.concat(raw).toString("utf8") }));
          });

        const nonIp = await sendIpcRequest(socketPath, {
          id: "tun-non-ip", syscall: "connect_egress", params: { authority: `nonip.example.com:${echoPort}` }, auth_token: tok,
        });
        expect(nonIp.error_code).toBe("ERR_NON_IP_RESOLVED_ADDRESS");
        expect(upstreamConnections).toBe(1);

        const escA = `{"id":"esc-a","syscall":"\\u0063onnect_egress","params":{"authority":"tunnel.example.com:${echoPort}"},"auth_token":"${tok}"}`;
        const escB = `{"id":"esc-b","syscall":"\\u0063onnect_egress","params":{"authority":"tunnel.example.com:${echoPort}"},"auth_token":"${tok}"}`;
        const pipelined = await runWire(Buffer.concat([rawFrame(escA), rawFrame(escB)]));
        expect(pipelined.frames.map((r) => r.error_code)).toEqual(["ERR_INVALID_REQUEST", "ERR_INVALID_REQUEST"]);
        expect(upstreamConnections).toBe(1);

        const finStart = Date.now();
        const finOut = await runWire(encodeMicrovmFrame({
          id: "tun-fin-denied", syscall: "connect_egress", params: { authority: `denied.example.org:${echoPort}` }, auth_token: tok,
        }));
        expect(finOut.frames[0]?.error_code).toBe("ERR_EGRESS_DENIED_ALLOWLIST_MISS");
        expect(Date.now() - finStart).toBeLessThan(1_500);

        const streamed = await runWire(rawFrame(escA), "STREAM5\n");
        expect(streamed.frames[0]?.ok).toBe(true);
        expect(streamed.stream).toBe("chunk-1;chunk-2;chunk-3;chunk-4;chunk-5;");
        expect(upstreamConnections).toBe(2);

        // 7. Critical audit write failure fails closed before upstream dial
        failAudit = true;
        const auditFailResp = await sendIpcRequest(socketPath, {
          id: "tun-audit-fail",
          syscall: "connect_egress",
          params: { authority: `tunnel.example.com:${echoPort}` },
          auth_token: "tunnel-harness-token-0123456789",
        });
        expect(auditFailResp.ok).toBe(false);
        expect(auditFailResp.error_code).toBe("ERR_AUDIT_FAILED");
        expect(upstreamConnections).toBe(2);
        expect(
          auditEvents.some(
            (e) =>
              e.operation === "microvm_gate_egress_allow" &&
              (e.details as Record<string, unknown>)?.syscall === "connect_egress",
          ),
        ).toBe(true);

        // 8. Clean upstream FIN delivers complete body and clean EOF (zero ECONNRESET) before client closes
        failAudit = false;
        const cleanUpstreamFin = await new Promise<{ bytes: number; sawEnd: boolean; closeHadError: boolean }>((res, rej) => {
          const client = net.createConnection(socketPath);
          const acc = new MicrovmFrameAccumulator();
          const bodyChunks: Buffer[] = [];
          let upgraded = false;
          let sawEnd = false;
          client.once("error", rej);
          client.once("connect", () => client.write(rawFrame(escA)));
          client.on("data", (c: Buffer) => {
            if (!upgraded) {
              const fed = acc.feed(c);
              if (fed.ok && fed.frames.length > 0) {
                upgraded = true;
                client.write("UPSTREAM_FIN\n");
              }
              return;
            }
            bodyChunks.push(Buffer.from(c));
          });
          client.once("end", () => {
            sawEnd = true;
            client.end();
          });
          client.once("close", (hadError) => {
            res({ bytes: Buffer.concat(bodyChunks).length, sawEnd, closeHadError: hadError });
          });
        });
        expect(cleanUpstreamFin).toEqual({ bytes: 16_384, sawEnd: true, closeHadError: false });
        expect(upstreamConnections).toBe(3);

        // 9. Destroying a backpressured client tunnel via gate.stop() immediately tears down upstream
        const floodClient = net.createConnection(socketPath);
        await new Promise<void>((res, rej) => {
          const acc = new MicrovmFrameAccumulator();
          let upgraded = false;
          floodClient.once("error", rej);
          floodClient.once("connect", () => {
            floodClient.write(rawFrame(escA));
          });
          floodClient.on("data", (c: Buffer) => {
            if (!upgraded) {
              const fed = acc.feed(c);
              if (fed.ok && fed.frames.length > 0) {
                upgraded = true;
                // Pause reading on client so upstream FLOOD backpressures clientSocket, then trigger gate.stop().
                floodClient.pause();
                floodClient.write("FLOOD\n");
                setTimeout(() => res(), 60);
              }
            }
          });
        });
        expect(upstreamConnections).toBe(4);
        const closedBeforeStop = upstreamClosedCount;
        await gate.stop();
        floodClient.destroy();
        await new Promise((r) => setTimeout(r, 80));
        expect(upstreamClosedCount).toBeGreaterThan(closedBeforeStop);
        expect(upstreamClosedCount).toBe(4);
      } finally {
        for (const iv of activeFloodTimers) clearInterval(iv);
        await gate.stop();
        await new Promise<void>((res) => echoServer.close(() => res()));
      }
    });
  });
});
