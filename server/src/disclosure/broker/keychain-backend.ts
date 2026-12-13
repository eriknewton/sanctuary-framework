/**
 * Sanctuary MCP Server — L3 Secret Broker: macOS Keychain Backend
 *
 * Uses a dedicated Sanctuary keychain (NOT the user's login keychain) via
 * the `/usr/bin/security` CLI. The keychain is unlocked once at daemon
 * start with a passphrase supplied out-of-band (env or interactive); all
 * subsequent reads are silent.
 *
 * Design rationale: see Review/Sanctuary/V0.10.0_Spike_KeychainUnlock.md
 * (option C — dedicated keychain). We explicitly DO NOT use `-A`
 * (allow-any-app) or `-T <path>` (per-binary ACL) because both lose
 * security guarantees compared to the dedicated-keychain model.
 *
 * Secret values NEVER touch disk outside the keychain file itself, which
 * is AES-encrypted at rest by macOS under the passphrase. Secret values
 * NEVER appear in argv for long-lived commands (passed only via the
 * `security -w ... -s ...` add/rotate path at write time; reads return
 * on stdout, not in argv).
 */

import { createHash } from "node:crypto";
import { existsSync, mkdirSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { DEFAULT_STORAGE_DIR } from "../../paths.js";
import { execKeychain } from "../../wrap/keychain-exec.js";
import {
  type Backend,
  BackendLockedError,
  BackendUnavailableError,
  SecretNotFoundError,
} from "./backend-interface.js";

const SECURITY_BIN = "/usr/bin/security";
/** Service prefix for every item stored by the broker. */
const SERVICE = "sanctuary-broker";
const LEGACY_KEYCHAIN_BASENAME = "sanctuary.keychain-db";

export interface BrokerKeychainIdentity {
  keychainPath: string;
  service: string;
  accountNamespace: string;
}

export interface KeychainBackendOptions {
  /** Absolute path to the keychain file. Defaults to ~/Library/Keychains/sanctuary.keychain-db. */
  keychainPath?: string;
  /**
   * Fortress storage path used to derive the tenant-scoped keychain path,
   * service, and account namespace. Omit for legacy single-tenant behavior.
   */
  storagePath?: string;
  /** Home directory override for tests. */
  home?: string;
  /** Service override for tests and explicit migrations. */
  service?: string;
  /** Account namespace override for tests and explicit migrations. */
  accountNamespace?: string;
}

interface SpawnResult {
  stdout: string;
  stderr: string;
  code: number;
}

/**
 * Execute the `security` binary. `input` is written to stdin if provided
 * (used for interactive unlock so the passphrase never appears in argv).
 *
 * Routed through the single credential-CLI chokepoint so tests can never reach
 * the operator's real keychain. See `src/wrap/keychain-exec.ts`. This was the
 * last module holding its own `spawn`; the chokepoint's completeness claim is
 * only true while it stays routed.
 */
async function runSecurity(args: string[], input?: string): Promise<SpawnResult> {
  let result;
  try {
    result = await execKeychain(SECURITY_BIN, args, input);
  } catch (err) {
    if ((err as Error & { code?: string }).code === "ENOENT") {
      // \u2014 is the em dash this message has always rendered. Kept as an
      // escape so the raw byte stays out of the source; the displayed string is
      // unchanged, and it is a user-visible string (reorg-surface-manifest.md).
      throw new BackendUnavailableError(
        `${SECURITY_BIN} not found \u2014 KeychainBackend requires macOS`
      );
    }
    throw err;
  }
  return { stdout: result.stdout, stderr: result.stderr, code: result.code ?? -1 };
}

export class KeychainBackend implements Backend {
  private readonly keychainPath: string;
  private readonly service: string;
  private readonly accountNamespace: string;
  /** In-process unlock flag. Represents our belief about keychain state; a
   * separate `security unlock-keychain` call is still issued on init. */
  private unlocked = false;

  constructor(opts?: KeychainBackendOptions) {
    // The broker keychain is managed only by its owning login account.
    if (process.getuid?.() === 0 || process.geteuid?.() === 0) throw new BackendUnavailableError("Run the broker keychain as its non-root owner");
    const identity =
      opts?.storagePath !== undefined
        ? brokerKeychainIdentityFor(opts.storagePath, opts.home)
        : legacyBrokerKeychainIdentity(opts?.home);
    this.keychainPath = opts?.keychainPath ?? identity.keychainPath;
    this.service = opts?.service ?? identity.service;
    this.accountNamespace = opts?.accountNamespace ?? identity.accountNamespace;
  }

  async ensureInitialized(passphrase: string): Promise<void> {
    if (this.isPlatformUnsupported()) {
      throw new BackendUnavailableError(
        "KeychainBackend requires macOS (darwin). Use a different Backend on Linux/Windows."
      );
    }
    if (!passphrase || passphrase.length < 1) {
      throw new Error("ensureInitialized requires a non-empty passphrase");
    }
    if (existsSync(this.keychainPath)) {
      await this.unlock(passphrase);
      return;
    }
    // Ensure parent dir exists
    mkdirSync(dirname(this.keychainPath), { recursive: true });

    // Use `security -i` batch mode so the passphrase travels via stdin
    // and never appears in process argv (where it would be visible to
    // `ps`). See Spike 1 for threat-model rationale.
    const createBatch =
      `create-keychain -p "${escapeForSecurity(passphrase)}" "${this.keychainPath}"\n`;
    const create = await runSecurity(["-i"], createBatch);
    if (create.code !== 0) {
      throw new BackendUnavailableError(
        `Failed to create broker keychain: ${create.stderr.trim() || "unknown error"}`
      );
    }
    // Note: we intentionally do NOT call set-keychain-settings here.
    // On a keychain not in the user's search list, set-keychain-settings
    // triggers a SecurityAgent GUI prompt even when invoked non-
    // interactively — which deadlocks a headless daemon. The default
    // keychain settings (10-minute idle timeout, lock-on-sleep enabled)
    // are acceptable for v0.10.0: the broker unlocks on every startup
    // and, if a relock occurs mid-session, the next readSecret will
    // fail with a BackendLockedError that the wrap process can recover
    // from by re-unlocking with the cached passphrase. v0.10.1 will
    // surface a cleaner auto-relock handler.
    // Fresh keychains are created unlocked; trust that and mark in-memory.
    this.unlocked = true;
  }

  async unlock(passphrase: string): Promise<void> {
    if (this.isPlatformUnsupported()) {
      throw new BackendUnavailableError(
        "KeychainBackend requires macOS (darwin)"
      );
    }
    if (!existsSync(this.keychainPath)) {
      throw new BackendUnavailableError(
        `Broker keychain not found at ${this.keychainPath}. Run 'sanctuary secrets add' to create it.`
      );
    }
    const batch =
      `unlock-keychain -p "${escapeForSecurity(passphrase)}" "${this.keychainPath}"\n`;
    const result = await runSecurity(["-i"], batch);
    if (result.code !== 0) {
      throw new BackendUnavailableError(
        `Failed to unlock broker keychain: ${result.stderr.trim() || "incorrect passphrase"}`
      );
    }
    this.unlocked = true;
  }

  async isUnlocked(): Promise<boolean> {
    if (!this.unlocked) return false;
    if (!existsSync(this.keychainPath)) return false;
    return true;
  }

  async addSecret(name: string, value: string): Promise<void> {
    this.assertUnlocked();
    // Secret names are validated before any security(1) call, so names cannot inject args or poison dump parsing.
    validateSecretName(name);
    const account = brokerAccountForSecret(name, this.accountNamespace);
    // Check existence first to preserve explicit "rotate required" semantics.
    const existing = await this.findGeneric(name, { returnValue: false });
    if (existing !== null) {
      throw new Error(`Secret already exists: ${name} (use rotateSecret to replace)`);
    }
    // `add-generic-password` with -U would update; we intentionally don't use -U
    // to keep add/rotate distinct.
    //
    // F5 (HIGH): deliver the secret via a `security -i` batch script on stdin,
    // never as an argv element (process argv is world-readable on macOS via
    // `ps`). Matches the create-keychain/unlock-keychain pattern above. A batch
    // script is line-delimited, so reject values containing a newline.
    if (/[\r\n]/.test(value)) {
      throw new Error("Secret value must not contain newline characters");
    }
    const res = await runSecurity(
      ["-i"],
      `add-generic-password -s "${escapeForSecurity(this.service)}" ` +
        `-a "${escapeForSecurity(account)}" -w "${escapeForSecurity(value)}" ` +
        `"${escapeForSecurity(this.keychainPath)}"\n`
    );
    if (res.code !== 0) {
      throw new Error(
        `Failed to add secret: ${redactSecurityError(res.stderr)}`
      );
    }
  }

  async readSecret(name: string): Promise<string> {
    this.assertUnlocked();
    // The unlock flag and name grammar are checked before reading, so a token cannot address arbitrary keychain items.
    validateSecretName(name);
    const value = await this.findGeneric(name, { returnValue: true });
    if (value === null) {
      throw new SecretNotFoundError(name);
    }
    return value;
  }

  async rotateSecret(name: string, newValue: string): Promise<void> {
    this.assertUnlocked();
    validateSecretName(name);
    const account = brokerAccountForSecret(name, this.accountNamespace);
    const existing = await this.findGeneric(name, { returnValue: false });
    if (existing === null) {
      throw new SecretNotFoundError(name);
    }
    // F5 (HIGH): reject newline values BEFORE the destructive delete below (the
    // `security -i` batch script is line-delimited and cannot carry a newline).
    if (/[\r\n]/.test(newValue)) {
      throw new Error("Secret value must not contain newline characters");
    }
    // Delete then re-add atomically. If re-add fails, callers will see
    // the secret as missing — strictly safer than leaving stale value.
    await this.deleteSecret(name);
    // F5 (HIGH): value travels via the `security -i` batch script on stdin, not
    // argv (world-readable on macOS via `ps`).
    const res = await runSecurity(
      ["-i"],
      `add-generic-password -s "${escapeForSecurity(this.service)}" ` +
        `-a "${escapeForSecurity(account)}" -w "${escapeForSecurity(newValue)}" ` +
        `"${escapeForSecurity(this.keychainPath)}"\n`
    );
    if (res.code !== 0) {
      throw new Error(
        `Failed to rotate secret: ${redactSecurityError(res.stderr)}`
      );
    }
  }

  async deleteSecret(name: string): Promise<void> {
    this.assertUnlocked();
    validateSecretName(name);
    const res = await runSecurity([
      "delete-generic-password",
      "-s",
      this.service,
      "-a",
      brokerAccountForSecret(name, this.accountNamespace),
      this.keychainPath,
    ]);
    if (res.code !== 0) {
      throw new SecretNotFoundError(name);
    }
  }

  async listSecretNames(): Promise<string[]> {
    this.assertUnlocked();
    const res = await runSecurity([
      "dump-keychain",
      this.keychainPath,
    ]);
    if (res.code !== 0) {
      throw new Error(`Failed to list secrets: ${redactSecurityError(res.stderr)}`);
    }
    // Parse dump-keychain output: items are separated by "keychain:" lines.
    // Each item's account name appears as `"acct"<blob>="<name>"` when it
    // is a generic-password item from our SERVICE. We filter by SERVICE.
    const names: string[] = [];
    const blocks = res.stdout.split(/^keychain: /m);
    for (const block of blocks) {
      if (!block.includes(`"svce"<blob>="${this.service}"`)) continue;
      const match = block.match(/"acct"<blob>="([^"]+)"/);
      const secretName =
        match && match[1]
          ? secretNameFromBrokerAccount(match[1], this.accountNamespace)
          : null;
      if (secretName) names.push(secretName);
    }
    // Dedupe just in case.
    return Array.from(new Set(names));
  }

  private assertUnlocked(): void {
    if (!this.unlocked) {
      // A missing in-process unlock is a hard refusal; the backend never tries a silent login-keychain fallback.
      throw new BackendLockedError();
    }
  }

  private isPlatformUnsupported(): boolean {
    return process.platform !== "darwin";
  }

  /**
   * Find a generic-password item by account name. Returns the value (if
   * returnValue) or empty string on match, or null on absent.
   */
  private async findGeneric(
    name: string,
    opts: { returnValue: boolean }
  ): Promise<string | null> {
    const args = [
      "find-generic-password",
      "-s",
      this.service,
      "-a",
      brokerAccountForSecret(name, this.accountNamespace),
    ];
    if (opts.returnValue) args.push("-w");
    args.push(this.keychainPath);
    const res = await runSecurity(args);
    if (res.code !== 0) {
      // security exits 44 ("SecKeychainSearchCopyNext: The specified item
      // could not be found") when the item is absent. Treat any non-zero
      // with stderr containing "could not be found" as absent.
      if (
        res.stderr.includes("could not be found") ||
        res.stderr.includes("SecKeychain")
      ) {
        return null;
      }
      // Other failure modes.
      throw new Error(`find-generic-password failed: ${redactSecurityError(res.stderr)}`);
    }
    if (opts.returnValue) {
      // `-w` prints the value on stdout with a trailing newline.
      return res.stdout.replace(/\n$/, "");
    }
    return "";
  }
}

export function legacyBrokerKeychainIdentity(
  home: string = homedir()
): BrokerKeychainIdentity {
  return {
    keychainPath: join(home, "Library", "Keychains", LEGACY_KEYCHAIN_BASENAME),
    service: SERVICE,
    accountNamespace: "",
  };
}

/**
 * Derive the broker's macOS Keychain identity from the canonical fortress
 * storage path. The default storage path keeps the pre-existing global
 * backend identity as an explicit migration fallback; non-default fortress
 * paths get a separate keychain file, service, and account namespace.
 */
export function brokerKeychainIdentityFor(
  storagePath: string,
  home: string = homedir()
): BrokerKeychainIdentity {
  const canonicalStorage = resolve(storagePath);
  const canonicalDefault = resolve(join(home, DEFAULT_STORAGE_DIR));
  if (canonicalStorage === canonicalDefault) {
    return legacyBrokerKeychainIdentity(home);
  }

  const suffix = storagePathDigest(canonicalStorage);
  return {
    keychainPath: join(
      home,
      "Library",
      "Keychains",
      `sanctuary-broker-${suffix}.keychain-db`
    ),
    service: `${SERVICE}-${suffix}`,
    accountNamespace: suffix,
  };
}

export function brokerAccountForSecret(
  name: string,
  accountNamespace: string
): string {
  return accountNamespace ? `${accountNamespace}:${name}` : name;
}

function secretNameFromBrokerAccount(
  account: string,
  accountNamespace: string
): string | null {
  if (!accountNamespace) return account;
  const prefix = `${accountNamespace}:`;
  return account.startsWith(prefix) ? account.slice(prefix.length) : null;
}

function storagePathDigest(canonicalStorage: string): string {
  return createHash("sha256")
    .update(canonicalStorage, "utf8")
    .digest("hex")
    .slice(0, 16);
}

/**
 * Validate a secret name. Reject anything that could be abused to inject
 * into a security CLI argument or break our dump-keychain parser.
 */
function validateSecretName(name: string): void {
  if (!name || name.length > 256) {
    throw new Error("Secret name must be 1..256 characters");
  }
  if (!/^[A-Za-z0-9._\-:/]+$/.test(name)) {
    // The allowlist is deliberately narrower than keychain account syntax to keep CLI args and dump parsing unambiguous.
    throw new Error(
      `Secret name contains invalid characters: ${JSON.stringify(name)} (allowed: letters, digits, .-_/:)`
    );
  }
}

/**
 * Scrub any value-looking substrings from security stderr before passing
 * to the caller. Current security(1) versions do not echo values in
 * stderr, but we are defensive.
 */
function redactSecurityError(stderr: string): string {
  // Drop anything that looks like a hex/base64 blob (>=16 chars).
  return stderr
    .replace(/[A-Za-z0-9+/=]{16,}/g, "[REDACTED]")
    .replace(/\n/g, " ")
    .trim();
}

/**
 * Escape a passphrase for the `security -i` batch protocol, which uses
 * shell-like quoting. Security binary interprets backslash as escape
 * within quoted strings.
 */
function escapeForSecurity(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}
