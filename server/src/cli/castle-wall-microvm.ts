/**
 * Read-only diagnostic and launch-plan validator CLI for Path B macOS microVM
 * containment (`sanctuary castle-wall microvm <status|plan>`).
 *
 * Uses `consumeFlagValue` from `./argv.js` (argv parser chokepoint compliant)
 * and mutates zero fortress or host filesystem state.
 */

import { lstat } from "node:fs/promises";
import { homedir, release } from "node:os";
import { basename, dirname, join, resolve } from "node:path";

import { fromBase64url } from "../core/encoding.js";
import {
  DEFAULT_MICROVM_VSOCK_PORT,
  MicrovmHostGateServer,
  assertSecurePolicyDirectory,
  buildValidatedMicrovmLaunchPlan,
  createDurableMicrovmJsonlAuditSink,
  type LoadedSignedMicrovmPolicy,
  type MicrovmAgentPolicyScope,
  type MicrovmPolicyReloadResult,
  type MicrovmRoleTokens,
  type VirtioFsMountInput,
} from "../castle-wall/microvm/index.js";
import type { EgressProxyOptions } from "../castle-wall/egress-proxy.js";
import { readFileCustody } from "../storage/custody-fs.js";
import {
  FORTRESS_FLAG_USAGE_EXIT_CODE,
  argvTokenForDisplay,
  consumeFlagValue,
  consumeFlagValues,
} from "./argv.js";

export interface CastleWallMicrovmCliOptions {
  argv: string[];
  platform?: NodeJS.Platform;
  darwinRelease?: string;
  operatorHomeDir?: string;
  writeStdout?: (line: string) => void;
  writeStderr?: (line: string) => void;
  egressTransport?: Omit<EgressProxyOptions, "rules">;
  onGateReady?: (info: {
    socketPath: string;
    policy: LoadedSignedMicrovmPolicy;
    reload: () => Promise<MicrovmPolicyReloadResult>;
  }) => void;
  untilStopSignal?: Promise<void>;
}

export interface MicrovmHostStatusReport {
  contract: "sanctuary.path-b.status.v1";
  assurance_status: "software_tested_drill_pending";
  operational_drill_recorded: false;
  platform: string;
  macos_virtualization_eligible: boolean;
  launcher_binary: { path: string; present: boolean };
  host_gate_socket_parent: { path: string; owner_only_0700: boolean };
  notes: string[];
}

function defaultWriteStdout(line: string): void {
  // SAFETY: CLI subcommand structured output on stdout.
  console.log(line);
}

function defaultWriteStderr(line: string): void {
  // SAFETY: CLI subcommand usage and validation errors on stderr.
  console.error(line);
}

function isDarwin13OrNewer(platform: string, darwinKernelRelease: string): boolean {
  if (platform !== "darwin") return false;
  const major = Number.parseInt(darwinKernelRelease.split(".")[0] ?? "0", 10);
  // macOS 13 Ventura corresponds to Darwin kernel 22.x.
  return Number.isInteger(major) && major >= 22;
}

function collectRepeatedShares(
  argv: string[],
  flag: "--ro-share" | "--rw-share",
  readOnly: boolean,
): { argv: string[]; mounts: VirtioFsMountInput[]; error?: string } {
  const consumed = consumeFlagValues(argv, flag);
  if (consumed.error) {
    return { argv, mounts: [], error: consumed.error };
  }
  const mounts: VirtioFsMountInput[] = [];
  for (const rawSpec of consumed.values) {
    const parsedShare = /^([^:]+):(.+)$/.exec(rawSpec);
    if (!parsedShare) {
      return {
        argv,
        mounts: [],
        error: `${flag} value must have shape <tag:/abs/path>`,
      };
    }
    mounts.push({
      tag: parsedShare[1]!,
      hostPath: parsedShare[2]!,
      readOnly,
    });
  }
  return { argv: consumed.argv, mounts };
}

function printMicrovmUsage(write: (line: string) => void): void {
  write(
    [
      "Usage:",
      "  sanctuary castle-wall microvm status [--launcher <path>] [--host-socket <path>] [--json]",
      "  sanctuary castle-wall microvm plan --launcher <path> --host-socket <path> \\",
      "    --kernel <path> --kernel-sha256 <hex> --initramfs <path> --initramfs-sha256 <hex> \\",
      "    --rootfs <path> --rootfs-sha256 <hex> --jail-bin <path> --jail-sha256 <hex> \\",
      "    [--ro-share <tag:/abs/dir>] [--rw-share <tag:/abs/dir>] [--vsock-port <port>] \\",
      "    [--cpus <1..16>] [--memory-mib <256..32768>] [--json] -- <guest-agent-cmd...>",
      "  sanctuary castle-wall microvm serve-gate --host-socket <path> --allowlist-dir <dir> \\",
      "    --pinned-pubkey <b64url> --tokens-file <0600-json> --audit-file <0600-jsonl> \\",
      "    [--agent-id <id>] [--agent-template <tpl>] [--agent-uid <uid>] [--json]",
    ].join("\n"),
  );
}

async function runStatusSubcommand(
  rawArgs: string[],
  opts: Required<Pick<CastleWallMicrovmCliOptions, "platform" | "darwinRelease" | "operatorHomeDir" | "writeStdout" | "writeStderr">>,
): Promise<number> {
  const jsonMode = rawArgs.includes("--json");
  const stripped = rawArgs.filter((a) => a !== "--json");

  const launcherFlag = consumeFlagValue(stripped, "--launcher");
  if (launcherFlag.error) {
    opts.writeStderr(`castle-wall microvm status: ${launcherFlag.error}`);
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }
  const socketFlag = consumeFlagValue(launcherFlag.argv, "--host-socket");
  if (socketFlag.error) {
    opts.writeStderr(`castle-wall microvm status: ${socketFlag.error}`);
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }
  if (socketFlag.argv.length > 0) {
    opts.writeStderr(
      `castle-wall microvm status: unexpected argument ${argvTokenForDisplay(socketFlag.argv[0])}`,
    );
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }

  const launcherPath =
    launcherFlag.value ??
    resolve(opts.operatorHomeDir, ".sanctuary", "bin", "CastleWallMicroVMLauncher");
  const hostSocketPath =
    socketFlag.value ??
    resolve(opts.operatorHomeDir, ".sanctuary", "run", "microvm-gate.sock");

  const launcherStat = await lstat(launcherPath).catch(() => null);
  const launcherPresent = Boolean(launcherStat && launcherStat.isFile() && !launcherStat.isSymbolicLink());

  const parentPath = dirname(hostSocketPath);
  const parentStat = await lstat(parentPath).catch(() => null);
  const currentUid = typeof process.getuid === "function" ? process.getuid() : -1;
  const parentOk = Boolean(
    parentStat &&
      parentStat.isDirectory() &&
      !parentStat.isSymbolicLink() &&
      (currentUid < 0 || parentStat.uid === currentUid) &&
      (parentStat.mode & 0o077) === 0,
  );

  const eligible = isDarwin13OrNewer(opts.platform, opts.darwinRelease);
  const report: MicrovmHostStatusReport = {
    contract: "sanctuary.path-b.status.v1",
    assurance_status: "software_tested_drill_pending",
    operational_drill_recorded: false,
    platform: opts.platform,
    macos_virtualization_eligible: eligible,
    launcher_binary: { path: launcherPath, present: launcherPresent },
    host_gate_socket_parent: { path: parentPath, owner_only_0700: parentOk },
    notes: [
      "Path B configures a NIC-less Apple Virtualization.framework Linux microVM over virtio-vsock, stages SHA-256-verified boot/jail artifacts into a private 0700 directory, and delivers sanctuary-jail + guest-launch.json on the read-only sanctuary_runtime VirtioFS mount (init=/sbin/sanctuary-init).",
      "Inner guest execution of sanctuary-jail --profile plugin-v1 (seccomp-deny-AF_VSOCK) depends on the SHA-256-pinned guest initramfs/rootfs honoring /sbin/sanctuary-init; no captured macOS Path B operational drill is recorded in ASSURANCE_MATRIX.md yet.",
    ],
  };

  if (jsonMode) {
    opts.writeStdout(JSON.stringify(report, null, 2));
  } else {
    opts.writeStdout(
      `Path B microVM status: eligible=${eligible} launcher=${launcherPresent ? "present" : "missing"} socket_dir_0700=${parentOk} (assurance=${report.assurance_status})`,
    );
  }
  return 0;
}

async function runPlanSubcommand(
  rawArgs: string[],
  opts: Required<Pick<CastleWallMicrovmCliOptions, "operatorHomeDir" | "writeStdout" | "writeStderr">>,
): Promise<number> {
  let flagTokens = rawArgs;
  let guestAgentArgv: string[] = [];
  for (let i = 0; i < rawArgs.length; i++) {
    if (rawArgs[i] === "--") {
      flagTokens = rawArgs.slice(0, i);
      guestAgentArgv = rawArgs.slice(i + 1);
      break;
    }
  }

  const jsonMode = flagTokens.includes("--json");
  let rest = flagTokens.filter((t) => t !== "--json");

  const roShares = collectRepeatedShares(rest, "--ro-share", true);
  if (roShares.error) {
    opts.writeStderr(`castle-wall microvm plan: ${roShares.error}`);
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }
  const rwShares = collectRepeatedShares(roShares.argv, "--rw-share", false);
  if (rwShares.error) {
    opts.writeStderr(`castle-wall microvm plan: ${rwShares.error}`);
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }
  rest = rwShares.argv;

  const requiredNames = [
    "--launcher",
    "--host-socket",
    "--kernel",
    "--kernel-sha256",
    "--initramfs",
    "--initramfs-sha256",
    "--rootfs",
    "--rootfs-sha256",
    "--jail-bin",
    "--jail-sha256",
  ] as const;
  const optionalNames = ["--vsock-port", "--cpus", "--memory-mib"] as const;
  const values = new Map<string, string>();

  for (const name of [...requiredNames, ...optionalNames]) {
    const consumed = consumeFlagValue(rest, name);
    if (consumed.error) {
      opts.writeStderr(`castle-wall microvm plan: ${consumed.error}`);
      return FORTRESS_FLAG_USAGE_EXIT_CODE;
    }
    if (consumed.value !== undefined) {
      values.set(name, consumed.value);
    }
    rest = consumed.argv;
  }

  if (rest.length > 0) {
    opts.writeStderr(`castle-wall microvm plan: unknown option ${argvTokenForDisplay(rest[0])}`);
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }
  for (const req of requiredNames) {
    if (!values.has(req)) {
      opts.writeStderr(`castle-wall microvm plan: missing required flag ${req}`);
      return FORTRESS_FLAG_USAGE_EXIT_CODE;
    }
  }
  if (guestAgentArgv.length === 0) {
    opts.writeStderr("castle-wall microvm plan: missing `-- <guest-agent-cmd...>`");
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }

  try {
    const plan = await buildValidatedMicrovmLaunchPlan({
      launcherBinaryPath: values.get("--launcher")!,
      hostGateSocketPath: values.get("--host-socket")!,
      operatorHomeDir: opts.operatorHomeDir,
      vsockPort: values.has("--vsock-port")
        ? Number.parseInt(values.get("--vsock-port")!, 10)
        : DEFAULT_MICROVM_VSOCK_PORT,
      cpus: values.has("--cpus") ? Number.parseInt(values.get("--cpus")!, 10) : 2,
      memoryMiB: values.has("--memory-mib")
        ? Number.parseInt(values.get("--memory-mib")!, 10)
        : 1024,
      kernel: { path: values.get("--kernel")!, expectedSha256: values.get("--kernel-sha256")! },
      initramfs: { path: values.get("--initramfs")!, expectedSha256: values.get("--initramfs-sha256")! },
      rootfs: { path: values.get("--rootfs")!, expectedSha256: values.get("--rootfs-sha256")! },
      jailBinary: { path: values.get("--jail-bin")!, expectedSha256: values.get("--jail-sha256")! },
      mounts: [...roShares.mounts, ...rwShares.mounts],
      guestAgentArgv,
    });

    if (jsonMode) {
      opts.writeStdout(JSON.stringify(plan, null, 2));
    } else {
      opts.writeStdout(
        `Validated Path B NIC-less microVM plan: networkDevices=${plan.networkDevicesCount} vsockPort=${plan.vsockPort} mounts=${plan.mounts.length} seccomp=${plan.guestConfinement.seccompProfile}`,
      );
    }
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    opts.writeStderr(`castle-wall microvm plan refused: ${msg}`);
    return 1;
  }
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const proto = Object.getPrototypeOf(v);
  return proto === Object.prototype || proto === null;
}

async function readRoleTokensFile(tokensFilePath: string): Promise<MicrovmRoleTokens> {
  if (!tokensFilePath || !tokensFilePath.startsWith("/")) {
    throw new Error("--tokens-file must be an absolute path to an owner-only 0600 JSON file");
  }
  const leafName = basename(tokensFilePath);
  if (!leafName || leafName === "." || leafName === "..") {
    throw new Error("--tokens-file must name a regular leaf file");
  }
  const verifiedParent = await assertSecurePolicyDirectory(dirname(tokensFilePath), true);
  const canonicalTokensPath = join(verifiedParent.canonicalDir, leafName);
  const currentUid = typeof process.getuid === "function" ? process.getuid() : -1;
  const raw = await readFileCustody(canonicalTokensPath, {
    encoding: "utf8",
    maxBytes: 16_384,
    verifyPathIdentity: true,
    ...(currentUid >= 0 ? { uid: currentUid } : {}),
    mode: { rejectGroupOrOther: true },
    onDescriptorVerified: async ({ stats }) => {
      if (stats.nlink !== 1) {
        throw new Error("--tokens-file must have link count 1");
      }
      const parentAfter = await lstat(verifiedParent.canonicalDir);
      if (
        parentAfter.isSymbolicLink() ||
        !parentAfter.isDirectory() ||
        parentAfter.dev !== verifiedParent.dev ||
        parentAfter.ino !== verifiedParent.ino
      ) {
        throw new Error("--tokens-file parent directory changed during read");
      }
    },
  });
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    // Never propagate V8 SyntaxError text, which quotes raw credential bytes from the file.
    throw new Error("--tokens-file does not contain valid JSON");
  }
  if (!isPlainObject(parsed)) {
    throw new Error("--tokens-file must contain a JSON object");
  }
  for (const key of Object.keys(parsed)) {
    if (key !== "harness" && key !== "owner" && key !== "connectorWriteOnly") {
      throw new Error("--tokens-file contains an unrecognized role key");
    }
  }
  if (typeof parsed.harness !== "string") {
    throw new Error("--tokens-file must define a string 'harness' token");
  }
  if (parsed.owner !== undefined && typeof parsed.owner !== "string") {
    throw new Error("--tokens-file 'owner' token must be a string when present");
  }
  if (parsed.connectorWriteOnly !== undefined && typeof parsed.connectorWriteOnly !== "string") {
    throw new Error("--tokens-file 'connectorWriteOnly' token must be a string when present");
  }
  return {
    harness: parsed.harness,
    ...(parsed.owner !== undefined ? { owner: parsed.owner } : {}),
    ...(parsed.connectorWriteOnly !== undefined
      ? { connectorWriteOnly: parsed.connectorWriteOnly }
      : {}),
  };
}

function waitForTerminationSignal(onSighup: () => void): {
  promise: Promise<void>;
  cleanup: () => void;
} {
  let resolveStop!: () => void;
  const onStop = () => resolveStop();
  const promise = new Promise<void>((res) => {
    resolveStop = res;
  });
  process.on("SIGINT", onStop);
  process.on("SIGTERM", onStop);
  process.on("SIGHUP", onSighup);
  return {
    promise,
    cleanup: () => {
      process.off("SIGINT", onStop);
      process.off("SIGTERM", onStop);
      process.off("SIGHUP", onSighup);
    },
  };
}

async function runServeGateSubcommand(
  rawArgs: string[],
  opts: Required<Pick<CastleWallMicrovmCliOptions, "writeStdout" | "writeStderr">> &
    Pick<CastleWallMicrovmCliOptions, "egressTransport" | "onGateReady" | "untilStopSignal">,
): Promise<number> {
  const jsonMode = rawArgs.includes("--json");
  let rest = rawArgs.filter((t) => t !== "--json");

  const requiredFlags = [
    "--host-socket",
    "--allowlist-dir",
    "--pinned-pubkey",
    "--tokens-file",
    "--audit-file",
  ] as const;
  const optionalFlags = ["--agent-id", "--agent-template", "--agent-uid"] as const;
  const values = new Map<string, string>();

  for (const flag of [...requiredFlags, ...optionalFlags]) {
    const consumed = consumeFlagValue(rest, flag);
    if (consumed.error) {
      opts.writeStderr(`castle-wall microvm serve-gate: ${consumed.error}`);
      return FORTRESS_FLAG_USAGE_EXIT_CODE;
    }
    if (consumed.value !== undefined) {
      values.set(flag, consumed.value);
    }
    rest = consumed.argv;
  }
  if (rest.length > 0) {
    opts.writeStderr(
      `castle-wall microvm serve-gate: unexpected argument ${argvTokenForDisplay(rest[0])}`,
    );
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }
  for (const req of requiredFlags) {
    if (!values.has(req)) {
      opts.writeStderr(`castle-wall microvm serve-gate: missing required flag ${req}`);
      return FORTRESS_FLAG_USAGE_EXIT_CODE;
    }
  }
  if ((values.has("--agent-template") || values.has("--agent-uid")) && !values.has("--agent-id")) {
    opts.writeStderr(
      "castle-wall microvm serve-gate: --agent-template and --agent-uid require --agent-id",
    );
    return FORTRESS_FLAG_USAGE_EXIT_CODE;
  }

  let agentScope: MicrovmAgentPolicyScope | undefined;
  if (values.has("--agent-id")) {
    let parsedUid: number | undefined;
    if (values.has("--agent-uid")) {
      const rawUid = values.get("--agent-uid")!;
      const num = Number(rawUid);
      if (!/^\d+$/.test(rawUid) || !Number.isSafeInteger(num) || num < 1) {
        opts.writeStderr("castle-wall microvm serve-gate: --agent-uid must be a positive integer");
        return FORTRESS_FLAG_USAGE_EXIT_CODE;
      }
      parsedUid = num;
    }
    agentScope = {
      agentId: values.get("--agent-id")!,
      ...(values.has("--agent-template") ? { agentTemplate: values.get("--agent-template")! } : {}),
      ...(parsedUid !== undefined ? { agentUid: parsedUid } : {}),
    };
  }

  let auditSink: Awaited<ReturnType<typeof createDurableMicrovmJsonlAuditSink>> | null = null;
  let gate: MicrovmHostGateServer | null = null;
  try {
    const pinnedPublicKey = fromBase64url(values.get("--pinned-pubkey")!);
    const tokens = await readRoleTokensFile(values.get("--tokens-file")!);
    auditSink = await createDurableMicrovmJsonlAuditSink(values.get("--audit-file")!);
    gate = await MicrovmHostGateServer.fromSignedPolicy({
      socketPath: values.get("--host-socket")!,
      tokens,
      auditSink,
      ...(opts.egressTransport ? { egressTransport: opts.egressTransport } : {}),
      policySource: {
        allowlistDir: values.get("--allowlist-dir")!,
        pinnedPublicKey,
        ...(agentScope ? { agentScope } : {}),
      },
    });
    const boundSocket = await gate.start();
    const policy = gate.getActiveSignedPolicy()!;
    await auditSink.appendCritical({
      layer: "l2",
      operation: "microvm_gate_started",
      result: "success",
      identity_id: "microvm-host-gate",
      details: {
        socket_path: boundSocket,
        fortress_id: policy.fortressId,
        generation: policy.generation,
        signing_key_id: policy.signingKeyId,
        manifest_sha256: policy.manifestSha256,
        allow_rule_count: policy.allowRules.length,
        deny_rule_count: policy.denyRules.length,
      },
    });

    if (jsonMode) {
      opts.writeStdout(
        JSON.stringify({
          contract: "sanctuary.path-b.serve-gate.v1",
          status: "listening",
          socket_path: boundSocket,
          fortress_id: policy.fortressId,
          generation: policy.generation,
          signing_key_id: policy.signingKeyId,
        }),
      );
    } else {
      opts.writeStdout(
        `Path B MicroVM host gate listening on ${boundSocket} (fortress=${policy.fortressId} generation=${policy.generation})`,
      );
    }

    opts.onGateReady?.({
      socketPath: boundSocket,
      policy,
      reload: () => gate!.reloadSignedPolicy(),
    });

    if (opts.untilStopSignal) {
      await opts.untilStopSignal;
    } else {
      const sigWait = waitForTerminationSignal(() => {
        void gate!.reloadSignedPolicy().catch(() => undefined);
      });
      try {
        await sigWait.promise;
      } finally {
        sigWait.cleanup();
      }
    }
    return 0;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    opts.writeStderr(`castle-wall microvm serve-gate refused: ${msg}`);
    return 1;
  } finally {
    if (gate) await gate.stop().catch(() => undefined);
    if (auditSink) await auditSink.close().catch(() => undefined);
  }
}

export async function runCastleWallMicrovmCommand(
  options: CastleWallMicrovmCliOptions,
): Promise<number> {
  const writeStdout = options.writeStdout ?? defaultWriteStdout;
  const writeStderr = options.writeStderr ?? defaultWriteStderr;
  const platform = options.platform ?? process.platform;
  const darwinRelease = options.darwinRelease ?? release();
  const operatorHomeDir = options.operatorHomeDir ?? homedir();

  const sub = options.argv[0];
  if (!sub || sub === "--help" || sub === "-h" || sub === "help") {
    printMicrovmUsage(writeStdout);
    return 0;
  }
  if (sub === "status") {
    return await runStatusSubcommand(options.argv.slice(1), {
      platform,
      darwinRelease,
      operatorHomeDir,
      writeStdout,
      writeStderr,
    });
  }
  if (sub === "plan") {
    return await runPlanSubcommand(options.argv.slice(1), {
      operatorHomeDir,
      writeStdout,
      writeStderr,
    });
  }
  if (sub === "serve-gate") {
    return await runServeGateSubcommand(options.argv.slice(1), {
      writeStdout,
      writeStderr,
      egressTransport: options.egressTransport,
      onGateReady: options.onGateReady,
      untilStopSignal: options.untilStopSignal,
    });
  }

  writeStderr(`castle-wall microvm: unknown subcommand ${argvTokenForDisplay(sub)}`);
  printMicrovmUsage(writeStderr);
  return FORTRESS_FLAG_USAGE_EXIT_CODE;
}
