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
  buildGuestConfinementSpec,
  buildValidatedMicrovmLaunchPlan,
  constantTimeTokenEquals,
  encodeMicrovmFrame,
  parseMicrovmRequestJson,
  roleAllowsMicrovmSyscall,
  validateVirtioFsSharePath,
  verifyPinnedArtifactFile,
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
    // Short /tmp root so Unix domain socket paths stay well inside 103 bytes on macOS.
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

    it("enforces constant-time token comparison and role syscall boundaries", () => {
      expect(constantTimeTokenEquals("secret-token-alpha-1234", "secret-token-alpha-1234")).toBe(true);
      expect(constantTimeTokenEquals("secret-token-alpha-1234", "secret-token-alpha-1235")).toBe(false);
      expect(constantTimeTokenEquals("", "")).toBe(false);

      expect(roleAllowsMicrovmSyscall("connector_write_only", "status")).toBe(true);
      expect(roleAllowsMicrovmSyscall("connector_write_only", "commit_ingested_batch")).toBe(true);
      expect(roleAllowsMicrovmSyscall("connector_write_only", "check_egress")).toBe(false);
      expect(roleAllowsMicrovmSyscall("harness", "check_egress")).toBe(true);
      expect(roleAllowsMicrovmSyscall("harness", "export_exit_archive")).toBe(false);
      expect(roleAllowsMicrovmSyscall("owner", "export_exit_archive")).toBe(true);
    });
  });

  describe("pinned SHA-256 artifacts, VirtioFS boundaries, and seccomp-deny-AF_VSOCK plan", () => {
    it("verifies regular artifacts with O_NOFOLLOW and refuses symlinks or digest drift", async () => {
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
    });

    it("refuses sensitive operator home/system directories and symlinks while allowing scoped project folders", async () => {
      const fakeHome = join(tempRoot, "home");
      const safeProject = join(fakeHome, "Code", "demo-app");
      const sshDir = join(fakeHome, ".ssh");
      const sshSubDir = join(sshDir, "keys");
      const sanctuaryDir = join(fakeHome, ".sanctuary");
      const libraryKeychains = join(fakeHome, "Library", "Keychains");

      await mkdir(safeProject, { recursive: true });
      await mkdir(sshSubDir, { recursive: true });
      await mkdir(sanctuaryDir, { recursive: true });
      await mkdir(libraryKeychains, { recursive: true });

      const valid = await validateVirtioFsSharePath(
        { tag: "workspace", hostPath: safeProject },
        fakeHome,
      );
      expect(valid.readOnly).toBe(true);
      expect(valid.tag).toBe("workspace");

      await expect(
        validateVirtioFsSharePath({ tag: "home", hostPath: fakeHome }, fakeHome),
      ).rejects.toThrow(/ancestor of operator home/);
      await expect(
        validateVirtioFsSharePath({ tag: "ssh", hostPath: sshDir }, fakeHome),
      ).rejects.toThrow(/sensitive directory basename|protected operator path/);
      await expect(
        validateVirtioFsSharePath({ tag: "sshkeys", hostPath: sshSubDir }, fakeHome),
      ).rejects.toThrow(/protected operator path/);
      await expect(
        validateVirtioFsSharePath({ tag: "fortress", hostPath: sanctuaryDir }, fakeHome),
      ).rejects.toThrow(/sensitive directory basename|protected operator path/);
      await expect(
        validateVirtioFsSharePath({ tag: "kc", hostPath: libraryKeychains }, fakeHome),
      ).rejects.toThrow(/protected operator path/);

      const symlinkMount = join(tempRoot, "project-link");
      await symlink(safeProject, symlinkMount);
      await expect(
        validateVirtioFsSharePath({ tag: "link", hostPath: symlinkMount }, fakeHome),
      ).rejects.toThrow(/symlinks are refused/);
    });

    it("builds a NIC-less launch plan wrapping the guest agent in sanctuary-jail plugin-v1 (seccomp-deny-AF_VSOCK)", async () => {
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
        guestUnixGateSocket: GUEST_INTERNAL_UNIX_GATE_SOCKET,
        jailBinaryGuestPath: GUEST_STATIC_JAIL_PATH,
        seccompProfile: "plugin-v1",
        deniedSocketFamilies: ["AF_VSOCK", "AF_NETLINK", "AF_PACKET"],
        allowedIpcFamily: "AF_UNIX",
        jailedExecArgv: [
          "/sbin/sanctuary-jail",
          "--profile",
          "plugin-v1",
          "--",
          "/usr/bin/node",
          "/app/agent.js",
        ],
      });

      const plan = await buildValidatedMicrovmLaunchPlan({
        launcherBinaryPath: "/Applications/CastleWallMicroVMLauncher",
        hostGateSocketPath: join(tempRoot, "gate.sock"),
        operatorHomeDir: fakeHome,
        kernel: await mkArt("vmlinuz", "kernel-bytes"),
        initramfs: await mkArt("initrd", "initrd-bytes"),
        rootfs: await mkArt("rootfs.img", "rootfs-bytes"),
        jailBinary: await mkArt("sanctuary-jail", "elf-static-jail"),
        mounts: [{ tag: "workspace", hostPath: workspace, readOnly: true }],
        guestAgentArgv: ["/usr/bin/node", "/app/agent.js"],
      });

      expect(plan.networkDevicesCount).toBe(0);
      expect(plan.guestConfinement.deniedSocketFamilies).toContain("AF_VSOCK");
      expect(plan.mounts).toHaveLength(1);
    });
  });

  describe("MicrovmHostGateServer live 0600 Unix socket enforcement and CLI", () => {
    it("enforces 0700 socket dir, 0600 socket mode, role auth, allowlist/SSRF egress checks, and fail-closed auditing", async () => {
      const worldDir = join(tempRoot, "world");
      await mkdir(worldDir, { mode: 0o755 });
      await chmod(worldDir, 0o755);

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

      const badServer = new MicrovmHostGateServer({
        socketPath: join(worldDir, "gate.sock"),
        tokens: { harness: "harness-secret-token-012345" },
        egress: { rules },
      });
      await expect(badServer.start()).rejects.toThrow(/mode 0700/);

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
      });

      await gate.start();
      try {
        const sockStat = await lstat(socketPath);
        expect(sockStat.mode & 0o777).toBe(0o600);

        // Unauthenticated fails closed
        const unauth = await sendIpcRequest(socketPath, {
          id: "1",
          syscall: "status",
          params: {},
          auth_token: "wrong-token",
        });
        expect(unauth).toEqual({
          id: "1",
          ok: false,
          result: null,
          error_code: "ERR_UNAUTHORIZED",
        });

        // Write-only connector cannot probe outbound egress
        const forbidden = await sendIpcRequest(socketPath, {
          id: "2",
          syscall: "check_egress",
          params: { authority: "api.example.com:443" },
          auth_token: "connector-secret-token-012345",
        });
        expect(forbidden.ok).toBe(false);
        expect(forbidden.error_code).toBe("ERR_FORBIDDEN_ROLE");

        // Harness allowed target passes
        const allowed = await sendIpcRequest(socketPath, {
          id: "3",
          syscall: "check_egress",
          params: { authority: "api.example.com:443" },
          auth_token: "harness-secret-token-012345",
        });
        expect(allowed).toEqual({
          id: "3",
          ok: true,
          result: {
            disposition: "allow",
            host: "api.example.com",
            port: 443,
            resolved_address: "93.184.216.34",
          },
          error_code: null,
        });

        // Non-allowlisted domain blocked
        const blocked = await sendIpcRequest(socketPath, {
          id: "4",
          syscall: "check_egress",
          params: { authority: "evil.example.org:443" },
          auth_token: "harness-secret-token-012345",
        });
        expect(blocked.ok).toBe(false);
        expect(blocked.error_code).toBe("ERR_EGRESS_DENIED_ALLOWLIST_MISS");

        // DNS rebinding to loopback / private IP blocked by SSRF guard
        const ssrf = await sendIpcRequest(socketPath, {
          id: "5",
          syscall: "check_egress",
          params: { authority: "rebind.example.com:443" },
          auth_token: "harness-secret-token-012345",
        });
        expect(ssrf.ok).toBe(false);
        expect(ssrf.error_code).toBe("ERR_EGRESS_DENIED_NON_PUBLIC_RESOLVED_ADDRESS");
        expect(auditEvents).toHaveLength(3);

        // Audit failure fails closed even on an allowlisted destination
        failAudit = true;
        const auditFailResp = await sendIpcRequest(socketPath, {
          id: "6",
          syscall: "check_egress",
          params: { authority: "api.example.com:443" },
          auth_token: "harness-secret-token-012345",
        });
        expect(auditFailResp.ok).toBe(false);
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
