/**
 * Authenticated Ed25519-signed operator policy loader, deny-precedence evaluator,
 * and durable JSONL critical audit sink for Path B `MicrovmHostGateServer`.
 *
 * Security invariants:
 *   1. `allowlistDir` and every ancestor up to `/` must be real, non-symlink
 *      directories owned by root (`0`) or the current UID, with `allowlistDir`
 *      rejecting group/other write bits (`0022`) and ancestors rejecting
 *      group/other write bits unless sticky (`01000`).
 *   2. `manifest.json` and every referenced rule file are read via descriptor-
 *      verified `readFileCustody` (`O_NOFOLLOW`, `verifyPathIdentity: true`),
 *      after `preflightManifestRuleEntries` rejects path traversal before any
 *      rule path touches disk.
 *   3. Manifest signature verifies against `pinnedPublicKey` via
 *      `verifyManifestSignature`, rule SHA-256 digests verify via
 *      `verifyAndParseRules`, and `generation` is required and monotonic
 *      (`generation >= minimumGeneration`) across live reloads.
 *   4. Rule evaluation enforces macOS deny-anywhere-wins (both pre-DNS on the
 *      requested authority and post-DNS on the resolved IP/CIDR), honors local
 *      `HH:MM` `time_window` bounds fail-closed, treats `prompt` rules as closed
 *      in non-interactive vsock mode, and prevents privilege escalation when
 *      `agentScope` is omitted (scoped `allow` rules require explicit scope
 *      match, while all `deny` rules remain active when unattributed).
 */

import { createHash } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { lstat, open, realpath, type FileHandle } from "node:fs/promises";
import net from "node:net";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import type { AllowlistManifest, SignedManifest } from "../allowlist/manifest.js";
import {
  canonicalizeConnectAuthority,
  ruleMatchesTarget,
  type CanonicalConnectAuthority,
} from "../allowlist/match.js";
import { verifyAndParseRules, verifyManifestSignature } from "../allowlist/parse.js";
import { preflightManifestRuleEntries } from "../allowlist/rule-identity.js";
import type { AllowlistRule } from "../allowlist/schema.js";
import {
  decideEgressProxyConnect,
  type EgressAuditSink,
  type EgressProxyDecision,
  type EgressProxyOptions,
} from "../egress-proxy.js";
import { describeUntrusted } from "../../errors/index.js";
import type { AuditEntryInput } from "../../operational/audit-log.js";
import { readFileCustody } from "../../storage/custody-fs.js";

export const MAX_MICROVM_MANIFEST_BYTES = 1_048_576;
export const MAX_MICROVM_RULE_FILE_BYTES = 262_144;
const STICKY_BIT = 0o1000;
const HH_MM_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;

export interface MicrovmAgentPolicyScope {
  agentId: string;
  agentTemplate?: string;
  agentUid?: number;
}

export interface LoadSignedMicrovmPolicyOptions {
  allowlistDir: string;
  pinnedPublicKey: Uint8Array;
  minimumGeneration?: number;
  agentScope?: MicrovmAgentPolicyScope;
}

export interface LoadedSignedMicrovmPolicy {
  readonly fortressId: string;
  readonly generation: number;
  readonly issuedAt: string;
  readonly signingKeyId: string;
  readonly manifestSha256: string;
  readonly agentScope?: Readonly<MicrovmAgentPolicyScope>;
  readonly allowRules: readonly AllowlistRule[];
  readonly denyRules: readonly AllowlistRule[];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function deepFreezeClone<T>(value: T): T {
  const cloned = structuredClone(value);
  const freezeRec = (target: unknown): void => {
    if (target !== null && typeof target === "object") {
      for (const key of Object.keys(target as Record<string, unknown>)) {
        freezeRec((target as Record<string, unknown>)[key]);
      }
      Object.freeze(target);
    }
  };
  freezeRec(cloned);
  return cloned;
}

async function assertSecurePolicyDirectory(dirPath: string): Promise<string> {
  if (!dirPath || !isAbsolute(dirPath)) {
    throw new Error("Signed policy allowlistDir must be an absolute path");
  }
  const uid = typeof process.getuid === "function" ? process.getuid() : -1;
  const st = await lstat(dirPath);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`Signed policy allowlistDir must be a real directory (${dirPath})`);
  }
  if (uid >= 0 && st.uid !== uid && st.uid !== 0) {
    throw new Error(`Signed policy allowlistDir uid ${st.uid} is neither current uid ${uid} nor root`);
  }
  if ((st.mode & 0o022) !== 0) {
    throw new Error(
      `Signed policy allowlistDir must not be group/world-writable (mode 0${(st.mode & 0o777).toString(8)})`,
    );
  }

  const canonicalDir = await realpath(dirPath);
  let cur = canonicalDir;
  while (true) {
    const anc = await lstat(cur);
    if (anc.isSymbolicLink() || !anc.isDirectory()) {
      throw new Error(`Signed policy ancestor must be a real directory (${cur})`);
    }
    if (uid >= 0 && anc.uid !== 0 && anc.uid !== uid) {
      throw new Error(`Signed policy ancestor ${cur} owned by untrusted uid ${anc.uid}`);
    }
    const groupOrWorldWritable = (anc.mode & 0o022) !== 0;
    const isSticky = (anc.mode & STICKY_BIT) !== 0;
    if (groupOrWorldWritable && (cur === canonicalDir || !isSticky)) {
      throw new Error(`Signed policy ancestor ${cur} is group/world-writable without sticky bit`);
    }
    if (cur === "/") break;
    const next = dirname(cur);
    if (next === cur) break;
    cur = next;
  }
  return canonicalDir;
}

async function assertRuleSubdirectoriesClean(baseDir: string, targetFile: string): Promise<void> {
  const uid = typeof process.getuid === "function" ? process.getuid() : -1;
  const relDir = relative(baseDir, dirname(targetFile));
  if (!relDir || relDir === ".") return;
  const parts = relDir.split(sep);
  let current = baseDir;
  for (const segment of parts) {
    if (!segment || segment === "." || segment === "..") {
      throw new Error(`Invalid relative rule directory segment in ${targetFile}`);
    }
    current = join(current, segment);
    const st = await lstat(current);
    if (st.isSymbolicLink() || !st.isDirectory()) {
      throw new Error(`Signed policy rule subdirectory must be a real directory (${current})`);
    }
    if (uid >= 0 && st.uid !== uid && st.uid !== 0) {
      throw new Error(`Signed policy rule subdirectory ${current} owned by untrusted uid ${st.uid}`);
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error(`Signed policy rule subdirectory ${current} must not be group/world-writable`);
    }
  }
}

export function ruleAppliesToMicrovmScope(
  rule: AllowlistRule,
  agentScope?: MicrovmAgentPolicyScope,
): boolean {
  const scopedByAgent = (rule.scope.agent_ids?.length ?? 0) > 0;
  const scopedByTemplate = (rule.scope.template_ids?.length ?? 0) > 0;
  const scopedByUids = (rule.scope.uids?.length ?? 0) > 0;

  if (!scopedByAgent && !scopedByTemplate && !scopedByUids) {
    return true;
  }
  if (!agentScope) {
    // Unattributed gate: never widen a principal-scoped allow rule, while keeping
    // deny rules active so omitting --agent-id cannot bypass a scoped block.
    return rule.disposition === "deny";
  }
  if (scopedByAgent && rule.scope.agent_ids!.includes(agentScope.agentId)) {
    return true;
  }
  if (
    scopedByTemplate &&
    agentScope.agentTemplate !== undefined &&
    rule.scope.template_ids!.includes(agentScope.agentTemplate)
  ) {
    return true;
  }
  if (
    scopedByUids &&
    agentScope.agentUid !== undefined &&
    rule.scope.uids!.includes(agentScope.agentUid)
  ) {
    return true;
  }
  return false;
}

function parseHhMmMinutes(value: string): number | null {
  const m = HH_MM_RE.exec(value);
  if (!m) return null;
  return Number.parseInt(m[1]!, 10) * 60 + Number.parseInt(m[2]!, 10);
}

export function isMicrovmRuleActiveAt(rule: AllowlistRule, now: Date = new Date()): boolean {
  if (!rule.time_window) return true;
  const start = parseHhMmMinutes(rule.time_window.start);
  const end = parseHhMmMinutes(rule.time_window.end);
  if (start === null || end === null || start >= end) {
    // Fail closed: malformed window disables allow rules and keeps deny rules active.
    return rule.disposition === "deny";
  }
  const currentMinutes = now.getHours() * 60 + now.getMinutes();
  return currentMinutes >= start && currentMinutes < end;
}

export async function loadSignedMicrovmPolicyFromDirectory(
  options: LoadSignedMicrovmPolicyOptions,
): Promise<LoadedSignedMicrovmPolicy> {
  if (options.minimumGeneration !== undefined) {
    if (!Number.isSafeInteger(options.minimumGeneration) || options.minimumGeneration < 0) {
      throw new Error("Signed policy minimumGeneration must be a non-negative safe integer");
    }
  }
  if (options.agentScope !== undefined && options.agentScope.agentId.trim().length === 0) {
    throw new Error("Signed policy agentScope.agentId must be non-empty when agentScope is set");
  }

  const canonicalDir = await assertSecurePolicyDirectory(options.allowlistDir);
  const uid = typeof process.getuid === "function" ? process.getuid() : -1;
  const manifestPath = join(canonicalDir, "manifest.json");

  let checkedManifestOwner = false;
  const manifestBytes = await readFileCustody(manifestPath, {
    maxBytes: MAX_MICROVM_MANIFEST_BYTES,
    verifyPathIdentity: true,
    mode: { rejectGroupOrOtherWrite: true },
    onDescriptorVerified: ({ stats }) => {
      if (uid >= 0 && stats.uid !== uid && stats.uid !== 0) {
        throw new Error(`Signed policy manifest uid ${stats.uid} is neither current uid ${uid} nor root`);
      }
      checkedManifestOwner = true;
    },
  });
  if (!checkedManifestOwner || manifestBytes.length === 0) {
    throw new Error("Signed policy manifest.json is empty or failed owner verification");
  }

  let parsedEnvelope: unknown;
  try {
    parsedEnvelope = JSON.parse(manifestBytes.toString("utf8"));
  } catch (err) {
    throw new Error(`Signed policy manifest.json is not valid JSON: ${(err as Error).message}`, {
      cause: err,
    });
  }
  if (
    !isPlainRecord(parsedEnvelope) ||
    !isPlainRecord(parsedEnvelope.manifest) ||
    !isPlainRecord(parsedEnvelope.signature) ||
    !Array.isArray((parsedEnvelope.manifest as Partial<AllowlistManifest>).rules)
  ) {
    throw new Error("Signed policy manifest.json is missing its { manifest, signature } envelope");
  }

  const signed = parsedEnvelope as unknown as SignedManifest;
  const sigResult = verifyManifestSignature(signed, options.pinnedPublicKey);
  if (!sigResult.ok) {
    throw new Error(`Signed policy signature verification failed: ${sigResult.error}`);
  }

  const generation = signed.manifest.generation;
  if (typeof generation !== "number" || !Number.isSafeInteger(generation) || generation < 0) {
    throw new Error("Signed policy manifest must carry a non-negative integer generation");
  }
  if (options.minimumGeneration !== undefined && generation < options.minimumGeneration) {
    throw new Error(
      `Signed policy generation rollback refused (manifest=${generation} < minimum=${options.minimumGeneration})`,
    );
  }

  const relationIssues = preflightManifestRuleEntries(signed.manifest.rules);
  if (relationIssues.length > 0) {
    throw new Error(`Signed policy rule entry preflight failed: ${relationIssues.join("; ")}`);
  }

  const ruleFiles = new Map<string, Uint8Array>();
  for (const entry of signed.manifest.rules) {
    if (
      !entry.file ||
      isAbsolute(entry.file) ||
      entry.file.includes("\\") ||
      entry.file.split("/").some((part) => part === "" || part === "." || part === "..")
    ) {
      throw new Error(`Signed policy rule path rejected: ${String(entry.file)}`);
    }
    const resolvedRulePath = resolve(canonicalDir, entry.file);
    if (!resolvedRulePath.startsWith(`${canonicalDir}${sep}`)) {
      throw new Error(`Signed policy rule path escaped allowlist directory: ${entry.file}`);
    }
    await assertRuleSubdirectoriesClean(canonicalDir, resolvedRulePath);

    const ruleBytes = await readFileCustody(resolvedRulePath, {
      maxBytes: MAX_MICROVM_RULE_FILE_BYTES,
      verifyPathIdentity: true,
      mode: { rejectGroupOrOtherWrite: true },
      onDescriptorVerified: ({ stats }) => {
        if (uid >= 0 && stats.uid !== uid && stats.uid !== 0) {
          throw new Error(`Signed policy rule ${entry.file} uid ${stats.uid} is untrusted`);
        }
      },
    });
    ruleFiles.set(entry.file, new Uint8Array(ruleBytes));
  }

  const rulesResult = verifyAndParseRules(signed, ruleFiles);
  if (!rulesResult.ok) {
    const detail = rulesResult.issues?.length ? `: ${rulesResult.issues.join("; ")}` : "";
    throw new Error(`Signed policy rule verification failed (${rulesResult.error})${detail}`);
  }

  const applicable = rulesResult.value.filter((r) => ruleAppliesToMicrovmScope(r, options.agentScope));
  const allowRules = deepFreezeClone(applicable.filter((r) => r.disposition === "allow"));
  const denyRules = deepFreezeClone(applicable.filter((r) => r.disposition === "deny"));
  const manifestSha256 = createHash("sha256").update(manifestBytes).digest("hex");

  return Object.freeze({
    fortressId: signed.manifest.fortress_id,
    generation,
    issuedAt: signed.manifest.issued_at,
    signingKeyId: signed.signature.signing_key_id,
    manifestSha256,
    ...(options.agentScope ? { agentScope: Object.freeze({ ...options.agentScope }) } : {}),
    allowRules,
    denyRules,
  });
}

export async function evaluateSignedMicrovmEgress(
  authority: string,
  policy: LoadedSignedMicrovmPolicy,
  baseEgress?: Omit<EgressProxyOptions, "rules">,
  now: Date = new Date(),
): Promise<EgressProxyDecision> {
  let target: CanonicalConnectAuthority;
  try {
    target = canonicalizeConnectAuthority(authority);
  } catch {
    return { disposition: "deny", reason: "canonicalization_failed" };
  }

  const activeDenyRules = policy.denyRules.filter((r) => isMicrovmRuleActiveAt(r, now));
  if (activeDenyRules.some((rule) => ruleMatchesTarget(rule, target))) {
    return { disposition: "deny", reason: "allowlist_miss" };
  }

  const activeAllowRules = policy.allowRules.filter((r) => isMicrovmRuleActiveAt(r, now));
  const decision = await decideEgressProxyConnect(authority, {
    ...(baseEgress ?? {}),
    rules: activeAllowRules,
  });

  if (decision.disposition === "allow" && !decision.target.isIpLiteral && activeDenyRules.length > 0) {
    const ipAuthority =
      net.isIP(decision.address) === 6
        ? `[${decision.address}]:${decision.target.port}`
        : `${decision.address}:${decision.target.port}`;
    const resolvedIpTarget = canonicalizeConnectAuthority(ipAuthority);
    if (activeDenyRules.some((rule) => ruleMatchesTarget(rule, resolvedIpTarget))) {
      return { disposition: "deny", reason: "allowlist_miss" };
    }
  }
  return decision;
}

export interface MicrovmPolicyReloadResult {
  reloaded: boolean;
  generation: number;
  fortressId: string;
  error?: string;
}

export class MicrovmSignedPolicyHolder {
  private current: LoadedSignedMicrovmPolicy;
  private readonly source: LoadSignedMicrovmPolicyOptions | null;
  private reloadQueue: Promise<void> = Promise.resolve();

  constructor(
    initial: LoadedSignedMicrovmPolicy,
    source?: LoadSignedMicrovmPolicyOptions,
  ) {
    this.current = initial;
    this.source = source
      ? {
          ...source,
          pinnedPublicKey: new Uint8Array(source.pinnedPublicKey),
          ...(source.agentScope ? { agentScope: { ...source.agentScope } } : {}),
        }
      : null;
  }

  getActive(): LoadedSignedMicrovmPolicy {
    return this.current;
  }

  async reload(
    auditSink: EgressAuditSink,
    auditIdentityId: string,
  ): Promise<MicrovmPolicyReloadResult> {
    if (!this.source) {
      throw new Error("MicroVM host gate was not initialized with a reloadable signedPolicySource");
    }
    let outcome!: MicrovmPolicyReloadResult;
    const step = this.reloadQueue.then(async () => {
      const prior = this.current;
      let candidate: LoadedSignedMicrovmPolicy;
      try {
        candidate = await loadSignedMicrovmPolicyFromDirectory({
          ...this.source!,
          minimumGeneration: prior.generation,
        });
        if (candidate.fortressId !== prior.fortressId) {
          throw new Error(
            `Signed policy fortress_id mismatch (expected ${prior.fortressId}, got ${candidate.fortressId})`,
          );
        }
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        await auditSink.appendCritical({
          layer: "l2",
          operation: "microvm_gate_policy_reload_refused",
          result: "failure",
          identity_id: auditIdentityId,
          details: {
            active_fortress_id: prior.fortressId,
            active_generation: prior.generation,
            error: describeUntrusted(message),
          },
        });
        outcome = {
          reloaded: false,
          generation: prior.generation,
          fortressId: prior.fortressId,
          error: message,
        };
        return;
      }

      await auditSink.appendCritical({
        layer: "l2",
        operation: "microvm_gate_policy_reloaded",
        result: "success",
        identity_id: auditIdentityId,
        details: {
          fortress_id: candidate.fortressId,
          previous_generation: prior.generation,
          generation: candidate.generation,
          signing_key_id: candidate.signingKeyId,
          manifest_sha256: candidate.manifestSha256,
          allow_rule_count: candidate.allowRules.length,
          deny_rule_count: candidate.denyRules.length,
        },
      });
      this.current = candidate;
      outcome = {
        reloaded: true,
        generation: candidate.generation,
        fortressId: candidate.fortressId,
      };
    });
    this.reloadQueue = step.catch(() => undefined);
    await step;
    return outcome;
  }
}

export interface DurableMicrovmAuditSink extends EgressAuditSink {
  close(): Promise<void>;
}

export async function createDurableMicrovmJsonlAuditSink(
  auditFilePath: string,
): Promise<DurableMicrovmAuditSink> {
  if (!auditFilePath || !isAbsolute(auditFilePath)) {
    throw new Error("MicroVM audit file path must be an absolute path");
  }
  const parentDir = dirname(auditFilePath);
  const uid = typeof process.getuid === "function" ? process.getuid() : -1;
  const parentSt = await lstat(parentDir);
  if (parentSt.isSymbolicLink() || !parentSt.isDirectory()) {
    throw new Error(`MicroVM audit parent must be a real directory (${parentDir})`);
  }
  if (uid >= 0 && parentSt.uid !== uid) {
    throw new Error(`MicroVM audit parent uid ${parentSt.uid} does not match current uid ${uid}`);
  }
  if ((parentSt.mode & 0o077) !== 0) {
    throw new Error("MicroVM audit parent directory must be mode 0700");
  }
  await assertSecurePolicyDirectory(parentDir);

  const openFlags =
    fsConstants.O_CREAT |
    fsConstants.O_APPEND |
    fsConstants.O_WRONLY |
    (fsConstants.O_NOFOLLOW ?? 0) |
    (fsConstants.O_NONBLOCK ?? 0);
  const handle: FileHandle = await open(auditFilePath, openFlags, 0o600);
  try {
    const fileSt = await handle.stat();
    if (
      !fileSt.isFile() ||
      fileSt.nlink !== 1 ||
      (uid >= 0 && fileSt.uid !== uid) ||
      (fileSt.mode & 0o077) !== 0
    ) {
      throw new Error("MicroVM audit file must be an unlinked-free regular 0600 file owned by current uid");
    }
  } catch (err) {
    await handle.close().catch(() => undefined);
    throw err;
  }

  let closed = false;
  let writeQueue: Promise<void> = Promise.resolve();

  return {
    async appendCritical(entry: AuditEntryInput): Promise<void> {
      const task = writeQueue.then(async () => {
        if (closed) {
          throw new Error("MicroVM audit sink is closed");
        }
        const record = `${JSON.stringify({ timestamp: new Date().toISOString(), ...entry })}\n`;
        await handle.write(record, null, "utf8");
        await handle.datasync();
      });
      writeQueue = task.catch(() => undefined);
      await task;
    },
    async close(): Promise<void> {
      closed = true;
      await writeQueue;
      await handle.close();
    },
  };
}
