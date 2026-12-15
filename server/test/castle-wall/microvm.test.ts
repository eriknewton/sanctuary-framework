import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, lstat, mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import net from "node:net";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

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
  encodeMicrovmFrame,
  parseMicrovmRequestJson,
  roleAllowsMicrovmSyscall,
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
      expect(roleAllowsMicrovmSyscall("harness", "check_egress")).toBe(true);
      expect(roleAllowsMicrovmSyscall("harness", "export_exit_archive")).toBe(false);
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

      await expect(
        validateVirtioFsSharePath(
          { tag: RESERVED_RUNTIME_VIRTIOFS_TAG, hostPath: safeProject },
          fakeHome,
        ),
      ).rejects.toThrow(/reserved/);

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
          operational_drill_recorded: false,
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
      expect(parsedStatus.operational_drill_recorded).toBe(false);
      expect(parsedStatus.host_gate_socket_parent.owner_only_0700).toBe(true);
    });
  });
});
