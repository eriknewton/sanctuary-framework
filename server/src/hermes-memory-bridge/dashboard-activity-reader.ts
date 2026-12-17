import { readdir, realpath } from "node:fs/promises";
import { basename, delimiter, isAbsolute, join, relative, resolve, sep } from "node:path";
import { IdentityManager } from "../cognitive/tools.js";
import { unlockExistingMasterReadOnly } from "../core/master-custody.js";
import type { AuditLog } from "../operational/audit-log.js";
import { createOwnerAuditReader } from "../operational/owner-audit-reader.js";
import { fortressIdFromStoragePath } from "../paths.js";
import {
  HERMES_INSERT_INTENT_KEY,
  HERMES_INSERT_INTENT_NAMESPACE,
  SdwMemoryBackendAdapter,
} from "../sdw/adapters/sdw-memory-backend.js";
import { isSdwIdentifier } from "../sdw/grammar.js";
import { SDW_DOCUMENT_CORPUS_NAMESPACE } from "../sdw/records.js";
import { hasInterruptedExitImport } from "../storage/exit-import-journal.js";
import { FilesystemStorage } from "../storage/filesystem.js";
import { ReadOnlyStorageGuard } from "../storage/read-only-guard.js";
import { resolveHostLocalBootCredential, type HostLocalBootCredentialOptions } from "../wrap/custody-credential.js";
import { readKeychainCustodyKeyStatus } from "../wrap/keychain-custody.js";
import { readStoredPassphrase } from "../wrap/passphrase.js";
import { canonicalHermesFortressPath, ID_GRAMMAR } from "./fortress-path.js";
import { composeHermesMemoryAdapterOptions } from "./memory-adapter-composition.js";
import {
  HERMES_MEMORY_ROW_LIMIT,
  type HermesMemoryActivityResponse,
  type HermesMemoryDashboardReader,
  type HermesMemoryPassageInspectionResponse,
} from "./dashboard-activity-contract.js";
import { settleHermesMemoryActivity } from "./dashboard-activity-settlement.js";
export { POSTURE_HERMES_MEMORY_PASSAGE_PATH, POSTURE_HERMES_MEMORY_PATH } from "./dashboard-activity-contract.js";
export type {
  HermesMemoryActivityResponse,
  HermesMemoryDashboardReader,
  HermesMemoryPassageInspectionResponse,
} from "./dashboard-activity-contract.js";

/** Explicit paths override the environment and discovery; credential seams keep tests off operator stores. */
export interface HermesMemoryDashboardOptions {
  home?: string;
  uid?: number;
  operatorStoragePath?: string | (() => string | undefined);
  hermesFortressDirs?: readonly string[];
  readStored?: HostLocalBootCredentialOptions["readStored"];
  readCustodyKey?: HostLocalBootCredentialOptions["readCustodyKey"];
}
function unavailable(reason: string): HermesMemoryActivityResponse {
  return { status: "unavailable", reason, chain_verdict: null, integrity_findings_count: 0,
    truncated: false, total_events: 0, vaults: [], rows: [] };
}
function inside(path: string, parent: string): boolean {
  const rel = relative(parent, path);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}
async function canonicalExistingPrefix(path: string): Promise<string> {
  try { return await realpath(path); } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    const parent = resolve(path, "..");
    if (parent === path) throw error;
    return join(await canonicalExistingPrefix(parent), basename(path));
  }
}

/** Ephemeral, read-only audit snapshots. Only an explicit retry releases a custody refusal latch. */
export function createHermesMemoryDashboardReader(options: HermesMemoryDashboardOptions = {}): HermesMemoryDashboardReader {
  const negative = new Map<string, string>();
  let flight: Promise<HermesMemoryActivityResponse> | undefined;
  let retryFlight: Promise<HermesMemoryActivityResponse> | undefined;
  const home = options.home ?? process.env.HOME;
  async function snapshot(manualRetry: boolean): Promise<HermesMemoryActivityResponse> {
    if (!home || !isAbsolute(home)) return unavailable("invalid_vault_path");
    let candidates: string[];
    try {
      const env = process.env.SANCTUARY_HERMES_MEMORY_FORTRESS_DIRS;
      if (options.hermesFortressDirs !== undefined) candidates = [...options.hermesFortressDirs];
      else if (env?.trim()) candidates = env.split(delimiter).filter(Boolean);
      else {
        const parent = join(home, "Library/Application Support/Sanctuary/Fortresses");
        const dirs = await readdir(parent, { withFileTypes: true }).catch((error: NodeJS.ErrnoException) => {
          if (error.code === "ENOENT") return [];
          throw error;
        });
        candidates = dirs.filter(d => ID_GRAMMAR.test(d.name) && (d.isDirectory() || d.isSymbolicLink())).map(d => join(parent, d.name));
      }
    } catch { return unavailable("vault_read_failed"); }
    candidates = [...new Set(candidates.map(p => resolve(p)))];
    if (!candidates.length) {
      negative.clear();
      return unavailable("no_memory_vault");
    }
    const seenCanonical = new Set<string>();
    const operatorPath = typeof options.operatorStoragePath === "function" ? options.operatorStoragePath() : options.operatorStoragePath;
    const verdictRank = (status: string | null) =>
      status === "findings" ? 3 : status === "key_unavailable" ? 2 : status === "verified_suffix_only" ? 1 : 0;
    const result: HermesMemoryActivityResponse = { status: "available", chain_verdict: null,
      integrity_findings_count: 0, truncated: false, total_events: 0, vaults: [], rows: [] };
    for (const candidate of candidates) {
      const fortressId = ID_GRAMMAR.test(basename(candidate)) ? basename(candidate) : "unknown";
      const vault: HermesMemoryActivityResponse["vaults"][number] = { fortress_id: fortressId, status: "unavailable", chain_verdict: null };
      result.vaults.push(vault);
      let masterKey: Uint8Array | undefined, keychainKey: Uint8Array | undefined, reader: AuditLog | undefined;
      let path: string | undefined;
      let phase = "invalid_vault_path";
      try {
        path = await canonicalHermesFortressPath({ home, fortressDir: candidate, uid: options.uid ?? process.getuid!() });
        seenCanonical.add(path);
        for (const excluded of [join(home, ".sanctuary"), operatorPath]) {
          if (!excluded) continue;
          const canonical = await canonicalExistingPrefix(resolve(excluded));
          // A linked or overlapping operator fortress cannot become the dashboard's memory source.
          if (inside(path, canonical) || inside(canonical, path)) throw new Error("overlapping vault");
        }
        phase = "custody_unavailable";
        if (manualRetry) negative.delete(path);
        if (negative.has(path)) throw new Error("custody latched");
        const readonlyStorage = new ReadOnlyStorageGuard(new FilesystemStorage(join(path, "state")));
        const read = readonlyStorage.read.bind(readonlyStorage);
        readonlyStorage.read = async (namespace, key) => {
          // The dashboard may enumerate corpus identifiers but can never fetch passage ciphertext or plaintext.
          if (namespace === SDW_DOCUMENT_CORPUS_NAMESPACE) throw new Error("corpus plaintext read forbidden on dashboard");
          return read(namespace, key);
        };
        const credential = await resolveHostLocalBootCredential({ storage: readonlyStorage, storagePath: path, home,
          readStored: options.readStored ?? readStoredPassphrase, readCustodyKey: options.readCustodyKey ?? readKeychainCustodyKeyStatus });
        if (credential.kind === "keychain-key") keychainKey = credential.key;
        if (credential.kind === "fail-closed" || credential.kind === "virgin") throw new Error("custody unavailable");
        masterKey = await unlockExistingMasterReadOnly(readonlyStorage, { storagePathHint: path,
          ...(credential.kind === "keychain-key" ? { keychainKey } : { passphrase: credential.value }) });
        phase = "vault_read_failed";
        const intentBefore = await readonlyStorage.read(HERMES_INSERT_INTENT_NAMESPACE, HERMES_INSERT_INTENT_KEY) !== null;
        reader = createOwnerAuditReader(readonlyStorage, masterKey);
        const auditLog = reader;
        const { entries, verdict } = await reader.runEagerReads(() => auditLog.runAllowingIntegrityFindings(async () => ({
          entries: (await auditLog.query({ limit: Number.MAX_SAFE_INTEGER, include_outcome_markers: true })).entries,
          verdict: await auditLog.getAuditChainVerdict(),
        })));
        const corpusKeys = new Set((await readonlyStorage.list(SDW_DOCUMENT_CORPUS_NAMESPACE)).map(e => e.key));
        const intentAfter = await readonlyStorage.read(HERMES_INSERT_INTENT_NAMESPACE, HERMES_INSERT_INTENT_KEY) !== null;
        const vaultFindings = verdict.routine_finding_count +
          (verdict.sealed_region.status === "hash_mismatch" || verdict.sealed_region.status === "incomplete" ? 1 : 0);
        const chainUnsettled = verdict.status === "findings" || vaultFindings > 0;
        const rows = settleHermesMemoryActivity(entries, fortressId, corpusKeys, intentBefore || intentAfter || chainUnsettled);
        result.total_events += rows.length;
        result.rows.push(...rows);
        result.rows.sort((a, b) => b.timestamp.localeCompare(a.timestamp));
        result.rows = result.rows.slice(0, HERMES_MEMORY_ROW_LIMIT);
        vault.status = "available";
        vault.chain_verdict = verdict.status;
        result.integrity_findings_count += vaultFindings;
        // Aggregate chain verdict comes strictly from AuditLog.getAuditChainVerdict(), folding to the strictest sibling status.
        if (result.chain_verdict === null || verdictRank(verdict.status) > verdictRank(result.chain_verdict)) {
          result.chain_verdict = verdict.status;
        }
      } catch {
        vault.reason = phase;
        if (phase === "custody_unavailable" && path) negative.set(path, phase);
        result.status = "unavailable";
        result.reason ??= phase;
      } finally {
        reader?.zeroizeKeyMaterial();
        masterKey?.fill(0);
        keychainKey?.fill(0);
      }
    }
    // Prune latch against canonical vault paths seen on this poll so symlinked HOME ancestors never wipe active latches.
    for (const latched of negative.keys()) if (!seenCanonical.has(latched)) negative.delete(latched);
    result.truncated = result.total_events > HERMES_MEMORY_ROW_LIMIT;
    if (result.status === "unavailable") {
      result.chain_verdict = null;
      result.integrity_findings_count = 0;
      result.rows = [];
      result.total_events = 0;
      result.truncated = false;
    }
    return result;
  }
  async function inspectOnePassage(opts: {
    fortressId: string;
    agentId: string;
    passageId: string;
  }): Promise<HermesMemoryPassageInspectionResponse> {
    const { fortressId, agentId, passageId } = opts;
    const ownerRef = agentId.startsWith("agent:") ? agentId.slice("agent:".length) : "";
    if (!home || !isAbsolute(home) || !ID_GRAMMAR.test(fortressId) || !isSdwIdentifier(passageId) || !ID_GRAMMAR.test(ownerRef)) {
      return { status: "unavailable", fortress_id: fortressId, passage_id: passageId, reason: "invalid_parameters" };
    }
    let candidates: string[];
    try {
      const env = process.env.SANCTUARY_HERMES_MEMORY_FORTRESS_DIRS;
      if (options.hermesFortressDirs !== undefined) candidates = [...options.hermesFortressDirs];
      else if (env?.trim()) candidates = env.split(delimiter).filter(Boolean);
      else {
        const parent = join(home, "Library/Application Support/Sanctuary/Fortresses");
        candidates = [join(parent, fortressId)];
      }
    } catch {
      return { status: "unavailable", fortress_id: fortressId, passage_id: passageId, reason: "vault_read_failed" };
    }
    const matchedCandidate = candidates.map(p => resolve(p)).find(p => basename(p) === fortressId);
    if (!matchedCandidate) {
      return { status: "unavailable", fortress_id: fortressId, passage_id: passageId, reason: "no_memory_vault" };
    }
    const operatorPath = typeof options.operatorStoragePath === "function" ? options.operatorStoragePath() : options.operatorStoragePath;
    let masterKey: Uint8Array | undefined;
    let keychainKey: Uint8Array | undefined;
    let path: string | undefined;
    let phase = "invalid_vault_path";
    try {
      path = await canonicalHermesFortressPath({ home, fortressDir: matchedCandidate, uid: options.uid ?? process.getuid!() });
      for (const excluded of [join(home, ".sanctuary"), operatorPath]) {
        if (!excluded) continue;
        const canonical = await canonicalExistingPrefix(resolve(excluded));
        if (inside(path, canonical) || inside(canonical, path)) throw new Error("overlapping vault");
      }
      phase = "custody_unavailable";
      if (negative.has(path)) throw new Error("custody latched");
      const readonlyStorage = new ReadOnlyStorageGuard(new FilesystemStorage(join(path, "state")));
      if (await hasInterruptedExitImport(readonlyStorage)) {
        return { status: "indeterminate", fortress_id: fortressId, passage_id: passageId, reason: "interrupted_exit_import" };
      }
      const credential = await resolveHostLocalBootCredential({
        storage: readonlyStorage,
        storagePath: path,
        home,
        readStored: options.readStored ?? readStoredPassphrase,
        readCustodyKey: options.readCustodyKey ?? readKeychainCustodyKeyStatus,
      });
      if (credential.kind === "keychain-key") keychainKey = credential.key;
      if (credential.kind === "fail-closed" || credential.kind === "virgin") throw new Error("custody unavailable");
      masterKey = await unlockExistingMasterReadOnly(readonlyStorage, {
        storagePathHint: path,
        ...(credential.kind === "keychain-key" ? { keychainKey } : { passphrase: credential.value }),
      });
      phase = "vault_read_failed";
      const identities = new IdentityManager(readonlyStorage, masterKey);
      const loaded = await identities.load();
      if (loaded.failed > 0 || loaded.loaded < 1) {
        return { status: "indeterminate", fortress_id: fortressId, passage_id: passageId, reason: "identity_unavailable" };
      }
      const adapterHolder: { current?: SdwMemoryBackendAdapter } = {};
      // Must match process-shell.ts and cli/hermes-memory.ts: SDW AEAD binds the canonical storage-path digest, not the folder basename.
      const composed = await composeHermesMemoryAdapterOptions({
        storage: readonlyStorage,
        masterKey,
        fortressId: fortressIdFromStoragePath(path),
        ownerRef,
        identityManager: identities,
        scanForeignDependencies: async (did, fingerprint) => {
          if (!adapterHolder.current) throw new Error("owner adapter is not bound");
          return adapterHolder.current.scanForeignSignerDependencies(did, fingerprint);
        },
      });
      const adapter = new SdwMemoryBackendAdapter({
        mode: "standard",
        storage: composed.options.storage,
        masterKey: composed.options.masterKey,
        fortressId: composed.options.fortressId,
        ownerRef: composed.options.ownerRef,
        resolvePrimarySigningHandle: composed.options.resolvePrimarySigningHandle,
        resolveSignerPublicKey: composed.options.resolveSignerPublicKey,
        resolveMemoryIntegrityState: composed.options.resolveMemoryIntegrityState,
        badSignerAuthority: composed.options.badSignerAuthority,
      });
      adapterHolder.current = adapter;
      const inspection = await adapter.inspectPassageReadOnly(passageId);
      if (inspection.state === "absent") {
        return { status: "absent", fortress_id: fortressId, passage_id: passageId };
      }
      if (inspection.state === "indeterminate") {
        return { status: "indeterminate", fortress_id: fortressId, passage_id: passageId, reason: inspection.reason };
      }
      return {
        status: "present",
        fortress_id: fortressId,
        passage_id: passageId,
        text: inspection.text,
        tags: inspection.metadata.tags,
        created_at: inspection.metadata.created_at,
        byte_length: inspection.metadata.byte_length,
      };
    } catch {
      if (phase === "custody_unavailable" && path) negative.set(path, phase);
      return { status: "unavailable", fortress_id: fortressId, passage_id: passageId, reason: phase };
    } finally {
      masterKey?.fill(0);
      keychainKey?.fill(0);
    }
  }
  function start(manualRetry: boolean): Promise<HermesMemoryActivityResponse> {
    const current = snapshot(manualRetry);
    flight = current;
    void current.finally(() => { if (flight === current) flight = undefined; });
    return current;
  }
  return {
    read(opts) {
      if (!opts?.manualRetry) return retryFlight ?? flight ?? start(false);
      // Retry waves serialize behind the current read; simultaneous retries share one new unwrap.
      if (!retryFlight) {
        retryFlight = (flight ?? Promise.resolve()).then(() => start(true));
        void retryFlight.finally(() => { retryFlight = undefined; });
      }
      return retryFlight;
    },
    inspectPassage(opts) {
      return inspectOnePassage(opts);
    },
  };
}
