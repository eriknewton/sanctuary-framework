import { readdir, realpath } from "node:fs/promises";
import { basename, delimiter, isAbsolute, join, relative, resolve, sep } from "node:path";
import { unlockExistingMasterReadOnly } from "../core/master-custody.js";
import type { AuditLog } from "../operational/audit-log.js";
import { createOwnerAuditReader } from "../operational/owner-audit-reader.js";
import { HERMES_INSERT_INTENT_KEY, HERMES_INSERT_INTENT_NAMESPACE } from "../sdw/adapters/sdw-memory-backend.js";
import { SDW_DOCUMENT_CORPUS_NAMESPACE } from "../sdw/records.js";
import { FilesystemStorage } from "../storage/filesystem.js";
import { ReadOnlyStorageGuard } from "../storage/read-only-guard.js";
import { resolveHostLocalBootCredential, type HostLocalBootCredentialOptions } from "../wrap/custody-credential.js";
import { readKeychainCustodyKeyStatus } from "../wrap/keychain-custody.js";
import { readStoredPassphrase } from "../wrap/passphrase.js";
import { canonicalHermesFortressPath, ID_GRAMMAR } from "./fortress-path.js";
import { HERMES_MEMORY_ROW_LIMIT, type HermesMemoryActivityResponse, type HermesMemoryDashboardReader } from "./dashboard-activity-contract.js";
import { settleHermesMemoryActivity } from "./dashboard-activity-settlement.js";
export { POSTURE_HERMES_MEMORY_PATH } from "./dashboard-activity-contract.js";
export type { HermesMemoryActivityResponse, HermesMemoryDashboardReader } from "./dashboard-activity-contract.js";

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
  function start(manualRetry: boolean): Promise<HermesMemoryActivityResponse> {
    const current = snapshot(manualRetry);
    flight = current;
    void current.finally(() => { if (flight === current) flight = undefined; });
    return current;
  }
  return { read(opts) {
    if (!opts?.manualRetry) return retryFlight ?? flight ?? start(false);
    // Retry waves serialize behind the current read; simultaneous retries share one new unwrap.
    if (!retryFlight) {
      retryFlight = (flight ?? Promise.resolve()).then(() => start(true));
      void retryFlight.finally(() => { retryFlight = undefined; });
    }
    return retryFlight;
  } };
}
