import { refuseRootLeftover } from "./operator-fs-operations.js";
/**
 * Darwin directory-capability worker.
 *
 * macOS cannot traverse `/dev/fd/<dirfd>/child`, and Node has no openat(2).
 * This short-lived child is therefore spawned with the protected directory as
 * its cwd. The kernel pins cwd to that inode for the process lifetime; every
 * storage operation is relative to `.` and reuses the ordinary reviewed
 * FilesystemStorage implementation. The parent owns the custody lock and kills
 * this worker when the bounded ceremony ends.
 */

import { lstat, mkdir, open, unlink } from "node:fs/promises";
import { Writable } from "node:stream";
import { isAbsolute, join, normalize, sep } from "node:path";

import { storageNamespacePathComponent } from "./namespace-component.js";
import { assertEnumerationBound } from "./interface.js";
// Must match createDirectoryCapabilityWorkerStorage in filesystem.ts, the only construction path for the worker exemption.
import { createDirectoryCapabilityWorkerStorage, type FilesystemStorage, serializeCapabilityError } from "./filesystem.js";
import {
  cleanupFreshInitRecoveryResidue,
  isFreshFortressOrExactLockScaffold,
  restoreFreshFortressLockScaffold,
} from "./fresh-fortress.js";
import { tightenStoragePermissions } from "./permissions.js";
import { writeRecoveryKeyFile } from "../wrap/recovery-key-disclosure.js";
import { runProvisionPinAlreadyLocked } from "../cli/castle-wall.js";
import { readFileCustody, writeFileCustodyWithDurability, ensureDirectoryStrict } from "./custody-fs.js";

interface Request {
  id: number;
  op: string;
  args: unknown[];
  boundNamespace?: true;
}

// Must match DARWIN_BOUND_NAMESPACE_TOKEN in filesystem.ts: only the parent
// storage backend sends this internal token for the worker's bound namespace.
const DARWIN_BOUND_NAMESPACE_TOKEN = "\0sanctuary-bound-namespace\0";

function namespaceArg(value: unknown): string {
  const namespace = String(value);
  // The cwd authority is selected only by the typed request flag, never by a
  // caller-supplied namespace string.
  if (namespace === DARWIN_BOUND_NAMESPACE_TOKEN) {
    throw new Error("directory-capability bound namespace is not a caller namespace");
  }
  return namespace;
}

function requestNamespaceArg(request: Request): { namespace: string; args: unknown[] } {
  if (request.boundNamespace === true) {
    return { namespace: DARWIN_BOUND_NAMESPACE_TOKEN, args: request.args };
  }
  const [namespace, ...args] = request.args;
  return { namespace: namespaceArg(namespace), args };
}

function bytes(value: unknown): Uint8Array {
  if (typeof value !== "string") throw new Error("capability payload is not base64");
  return new Uint8Array(Buffer.from(value, "base64"));
}

function singleFileName(value: unknown): string {
  const name = String(value);
  if (
    name.length === 0 ||
    isAbsolute(name) ||
    normalize(name) !== name ||
    name.includes(sep) ||
    name === "." ||
    name === ".."
  ) {
    throw new Error("directory-capability file name must be one relative component");
  }
  return name;
}

async function syncCwd(): Promise<void> {
  const handle = await open(".", "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function mkdirRelative(relativePath: string, mode: number, strictDurability: boolean): Promise<void> {
  if (
    isAbsolute(relativePath) ||
    normalize(relativePath) !== relativePath ||
    relativePath.split(sep).some((part) => part === "" || part === "." || part === "..")
  ) {
    throw new Error("directory-capability mkdir path must be normalized and relative");
  }
  let checked = ".";
  for (const part of relativePath.split(sep)) {
    checked = join(checked, part);
    await refuseRootLeftover(checked);
  }
  if (strictDurability) {
    // The forwarded strict binding supplies cwd authority and every child barrier retains its captured descriptor.
    await ensureDirectoryStrict(relativePath, mode, ".");
    return;
  }
  let cursor = ".";
  for (const part of relativePath.split(sep)) {
    cursor = join(cursor, part);
    try {
      const current = await lstat(cursor);
      if (current.isSymbolicLink() || !current.isDirectory()) {
        throw new Error(`directory-capability mkdir refused non-directory ${cursor}`);
      }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      await mkdir(cursor, { mode });
      const created = await lstat(cursor);
      if (created.isSymbolicLink() || !created.isDirectory()) {
        throw new Error(`directory-capability mkdir lost path identity at ${cursor}`, {
          cause: error,
        });
      }
    }
  }
}

function strictWriteTarget(storage: FilesystemStorage, owner: { uid: number; gid: number } | undefined, request: Request): { storage: FilesystemStorage; namespace: string; args: unknown[] } {
  const parsed = requestNamespaceArg(request);
  if (request.boundNamespace) return { storage, ...parsed };
  // Must match the original-buffer authorization before strict worker dispatch in filesystem.ts.
  // The private IPC executor preserves parent-authorized bytes without reauthorizing a decoded buffer.
  return {
    storage: createDirectoryCapabilityWorkerStorage(storageNamespacePathComponent(parsed.namespace), owner),
    namespace: DARWIN_BOUND_NAMESPACE_TOKEN,
    args: parsed.args,
  };
}

async function perform(
  storage: FilesystemStorage,
  owner: { uid: number; gid: number } | undefined,
  request: Request,
): Promise<unknown> {
  const a = request.args;
  switch (request.op) {
    case "write": {
      const { namespace, args } = requestNamespaceArg(request);
      // This child is only the cwd-bound executor for FilesystemStorage.write;
      // StateStore provenance is minted by the parent before export-eligible
      // state reaches this backend, and the child only preserves that write.
      await storage.write(namespace, String(args[0]), bytes(args[1]));
      return null;
    }
    // Must match StrictDurabilityStorageCapabilities in interface.ts and filesystem.ts dispatch.
    case "writeStrict": {
      const { storage: target, namespace, args } = strictWriteTarget(storage, owner, request);
      await target.writeStrict(namespace, String(args[0]), bytes(args[1]));
      return null;
    }
    case "writeIfAbsentStrict": {
      const { storage: target, namespace, args } = strictWriteTarget(storage, owner, request);
      return target.writeIfAbsentStrict(namespace, String(args[0]), bytes(args[1]));
    }
    case "replaceIfEqualsStrict": {
      const { storage: target, namespace, args } = strictWriteTarget(storage, owner, request);
      return target.replaceIfEqualsStrict(namespace, String(args[0]), bytes(args[1]), bytes(args[2]));
    }
    case "writeDurable": {
      const { namespace, args } = requestNamespaceArg(request);
      await storage.writeDurable(namespace, String(args[0]), bytes(args[1]));
      return null;
    }
    case "writeIfAbsent": {
      const { namespace, args } = requestNamespaceArg(request);
      return storage.writeIfAbsent(namespace, String(args[0]), bytes(args[1]));
    }
    case "replaceIfEquals": {
      const { namespace, args } = requestNamespaceArg(request);
      return storage.replaceIfEquals(
        namespace,
        String(args[0]),
        bytes(args[1]),
        bytes(args[2]),
      );
    }
    case "read": {
      const { namespace, args } = requestNamespaceArg(request);
      const value = await storage.read(namespace, String(args[0]));
      return value === null ? null : Buffer.from(value).toString("base64");
    }
    case "readBounded": {
      // Must match FilesystemStorage.readBounded in filesystem.ts: the bound is applied here, before the bytes are encoded.
      const { namespace, args } = requestNamespaceArg(request);
      const value = await storage.readBounded(namespace, String(args[0]), Number(args[1]));
      return value === null ? null : Buffer.from(value).toString("base64");
    }
    case "delete": {
      const { namespace, args } = requestNamespaceArg(request);
      return storage.delete(namespace, String(args[0]), Boolean(args[1]));
    }
    case "list": {
      const { namespace, args } = requestNamespaceArg(request);
      return storage.list(namespace, args[0] === undefined ? undefined : String(args[0]));
    }
    case "listKeys": {
      // Must match FilesystemStorage.listKeys in filesystem.ts: an omitted
      // prefix stays undefined on both bound-namespace and base-directory routes.
      const { namespace, args } = requestNamespaceArg(request);
      return storage.listKeys(namespace, args[0] === undefined ? undefined : String(args[0]));
    }
    case "listKeysBounded": {
      // Must match FilesystemStorage.listKeysBounded in filesystem.ts: the worker
      // validates the bound itself and streams its own scan, stopping at bound plus one.
      // The request argument reaches the bound check uncoerced: it must be a number; must match assertEnumerationBound in interface.ts.
      const { namespace, args } = requestNamespaceArg(request);
      const maxKeys: unknown = args[0];
      assertEnumerationBound(maxKeys);
      return storage.listKeysBounded(namespace, maxKeys);
    }
    case "exists": {
      const { namespace, args } = requestNamespaceArg(request);
      return storage.exists(namespace, String(args[0]));
    }
    case "listNamespacesForAgentDiscovery":
      // read-only: classified in STORAGE_READ_ONLY in test/structure/read-tool-mutation-reachability.ts
      // Must match isAgentDiscoverySkippedNamespace in storage/agent-discovery.ts and FilesystemStorage.listNamespacesForAgentDiscovery in filesystem.ts.
      return storage.listNamespacesForAgentDiscovery();
    case "totalSizeOfNonReservedNamespaces":
      // read-only: classified in STORAGE_READ_ONLY in test/structure/read-tool-mutation-reachability.ts
      // Must match isAgentAggregateReservedNamespace in storage/agent-discovery.ts and FilesystemStorage.totalSizeOfNonReservedNamespaces in filesystem.ts.
      return storage.totalSizeOfNonReservedNamespaces();
    case "listNamespaces":
      return storage.listNamespaces();
    case "totalSize":
      return storage.totalSize();
    case "tighten":
      await tightenStoragePermissions(".");
      return null;
    case "mkdirStrict":
      await mkdirRelative(String(a[0]), Number(a[1]), true);
      return null;
    case "mkdir":
      await mkdirRelative(String(a[0]), Number(a[1]), false);
      return null;
    case "isFreshExceptLockScaffold":
      return isFreshFortressOrExactLockScaffold(".", String(a[0]));
    case "cleanupFreshInitRecoveryResidue":
      return cleanupFreshInitRecoveryResidue(
        ".",
        String(a[0]),
        owner?.uid ?? process.getuid!(),
      );
    case "writeRecoveryKey": {
      const result = await writeRecoveryKeyFile({
        storagePath: ".",
        recoveryKey: String(a[0]),
        ...(a[1] === undefined ? {} : { fortressId: String(a[1]) }),
        ...(owner ? { owner, ownerBase: "." } : {}),
      });
      return { written: result.written };
    }
    case "provisionPin": {
      const input = a[0];
      if (typeof input !== "object" || input === null || Array.isArray(input)) {
        throw new Error("provisionPin requires a credential object");
      }
      const credential = input as Record<string, unknown>;
      const masterKeyPayload = credential.masterKey;
      const globalPinnedPublicKeyPath = credential.globalPinnedPublicKeyPath;
      if (!(masterKeyPayload instanceof Uint8Array)) {
        throw new Error("provisionPin masterKey must be a byte array");
      }
      if (
        globalPinnedPublicKeyPath !== undefined &&
        typeof globalPinnedPublicKeyPath !== "string"
      ) {
        throw new Error("provisionPin global pin path must be a string");
      }
      const masterKey = Buffer.from(masterKeyPayload);
      if (masterKey.length !== 32) {
        masterKey.fill(0);
        throw new Error("provisionPin masterKey must decode to 32 bytes");
      }
      try {
        let stdout = "";
        let stderr = "";
        const warnings: string[] = [];
        const capture = (sink: (text: string) => void) => new Writable({
          write(chunk, _encoding, callback) {
            sink(Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk));
            callback();
          },
        });
        const code = await runProvisionPinAlreadyLocked([], {
          out: capture((text) => { stdout += text; }),
          err: capture((text) => { stderr += text; }),
          warn: (message) => { warnings.push(message); },
          env: {
            ...process.env,
            SANCTUARY_STORAGE_PATH: ".",
            ...(owner
              ? { SUDO_UID: String(owner.uid), SUDO_GID: String(owner.gid) }
              : {}),
          },
          __resolvedProvisionMasterKey: masterKey,
          ...(globalPinnedPublicKeyPath === undefined
            ? {}
            : { globalPinnedPublicKeyPath }),
        });
        return { code, stdout, stderr, warnings };
      } finally {
        masterKey.fill(0);
        masterKeyPayload.fill(0);
      }
    }
    case "readFile": {
      const name = singleFileName(a[0]);
      try {
        const value = await readFileCustody(name, {
          mode: { rejectGroupOrOther: true },
          verifyPathIdentity: true,
        });
        return Buffer.from(value).toString("base64");
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
        throw error;
      }
    }
    case "writeFileStrict":
    case "writeFile":
      await refuseRootLeftover(singleFileName(a[0]));
      await writeFileCustodyWithDurability(singleFileName(a[0]), bytes(a[1]), {
        mode: a[2] === undefined ? 0o600 : Number(a[2]),
        // Must match writeStableFortressFile in filesystem.ts.
        strictDurability: request.op === "writeFileStrict",
        createParent: false,
        ...(owner ? { owner, ownerBase: ".", stableDirectoryCapability: true } : {}),
      });
      return null;
    case "deleteFile": {
      const name = singleFileName(a[0]);
      await refuseRootLeftover(name);
      try {
        const current = await lstat(name);
        if (current.isSymbolicLink() || !current.isFile()) {
          throw new Error("directory-capability delete refused non-regular file");
        }
        await unlink(name);
        await syncCwd();
        return true;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
        throw error;
      }
    }
    case "restoreFreshLockScaffold":
      await restoreFreshFortressLockScaffold(".", singleFileName(a[0]));
      return null;
    case "ensureRoot":
      await mkdir(".", { recursive: true, mode: Number(a[0]) });
      return null;
    default:
      throw new Error(`unknown directory-capability operation: ${request.op}`);
  }
}

async function main(): Promise<void> {
  const expectedDev = process.argv[2];
  const expectedIno = process.argv[3];
  const ownerUid = process.argv[4];
  const ownerGid = process.argv[5];
  if (!expectedDev || !expectedIno) throw new Error("missing directory identity");
  const actual = await import("node:fs/promises").then(({ stat }) =>
    stat(".", { bigint: true }),
  );
  if (String(actual.dev) !== expectedDev || String(actual.ino) !== expectedIno) {
    throw new Error("directory identity changed before capability worker started");
  }

  const owner = ownerUid && ownerGid
    ? { uid: Number(ownerUid), gid: Number(ownerGid) }
    : undefined;
  if (owner && (!Number.isSafeInteger(owner.uid) || !Number.isSafeInteger(owner.gid))) {
    throw new Error("invalid directory-capability owner identity");
  }
  // A declared owner is the launch identity; this executor never changes process credentials.
  if (process.geteuid?.() === 0 || (owner && (process.getuid?.() !== owner.uid || process.geteuid?.() !== owner.uid || process.getgid?.() !== owner.gid || process.getegid?.() !== owner.gid || process.getgroups === undefined || process.getgroups().some(group => group !== owner.gid)))) {
    throw new Error("directory-capability worker requires its declared non-root operator identity");
  }
  if (owner) await refuseRootLeftover(".");
  const storage = createDirectoryCapabilityWorkerStorage(".", owner);
  process.on("message", (raw: Request) => {
    void (async () => {
      try {
        const value = await perform(storage, owner, raw);
        process.send?.({ id: raw.id, ok: true, value });
      } catch (error) {
        process.send?.({
          id: raw.id,
          ok: false,
          // Must match deserializeCapabilityError in filesystem.ts so every barrier failure crosses IPC.
          error: serializeCapabilityError(error),
        });
      }
    })();
  });
  process.send?.({ ready: true });
}

void main().catch((error) => {
  process.stderr.write(
    `directory-capability worker failed: ${error instanceof Error ? error.message : String(error)}\n`,
  );
  process.exitCode = 1;
});
