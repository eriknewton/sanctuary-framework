// fail-before-exempt: recovery fixture setup awaits the primary identity metadata writer before releasing custody or allowing teardown.
import { channel } from "node:diagnostics_channel";
import * as custodyModule from "../../src/core/master-custody.js";
import * as custodyCredentialModule from "../../src/wrap/custody-credential.js";
import * as lockModule from "../../src/storage/cross-process-lock.js";
import { Server } from "node:net";
import { existsSync } from "node:fs";
import { createHash } from "node:crypto";
import { spawn, type ChildProcess } from "node:child_process";
import { chmod, mkdtemp, mkdir, readdir, readFile, realpath, stat, symlink, writeFile, rm, unlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Duplex } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { runHermesRecoverSave } from "../../src/cli/hermes-recover-save.js";
import { IdentityManager } from "../../src/cognitive/tools.js";
import { createIdentity } from "../../src/core/identity.js";
import { derivePurposeKey } from "../../src/core/key-derivation.js";
import { fromBase64url } from "../../src/core/encoding.js";
import { CUSTODY_WRITE_LOCK_FILE, CUSTODY_WRITE_LOCK_NAMESPACE, MASTER_ROTATION_BARRIER_NAME, establishMaster, unlockExistingMasterReadOnly, withCustodyWriteLock } from "../../src/core/master-custody.js";
import { CrossProcessLockError, ensureKernelSocketRuntimeDirectory, withExclusiveMasterRotationBarrier } from "../../src/storage/cross-process-lock.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { persistUserProvidedPassphrase } from "../../src/wrap/passphrase.js";
import { memoryProvenancePublicKeyFingerprint } from "../../src/sdw/memory-provenance-bad-signers.js";
import { PrivateFrameDecoder, encodePrivateFrame, MAX_PUBLIC_FRAME_BYTES, EXIT_STARTUP_REFUSED } from "../../src/hermes-memory-bridge/index.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { ReadOnlyStorageGuard } from "../../src/storage/read-only-guard.js";
import { SdwWorkingStateStore } from "../../src/sdw/working-state-store.js";
import { fortressIdFromStoragePath } from "../../src/dashboard/v1_1/wiring.js";
import { HERMES_INSERT_INTENT_KEY, HERMES_INSERT_INTENT_NAMESPACE, DEFAULT_MAX_CHUNK_CHARS, readHermesSaveIntent } from "../../src/sdw/adapters/sdw-memory-backend.js";
import { SDW_DOCUMENT_CORPUS_NAMESPACE } from "../../src/sdw/records.js";
import { EXIT_IMPORT_JOURNAL_NAMESPACE } from "../../src/storage/exit-import-journal.js";

const PASS = "operator recovery fixture passphrase";
const INTERRUPTED_CHUNKS = 2; // S2 requires two durable chunks before the process stops.
const SAVE_SENTENCE = "Remember the blue garden beside the library. ";
// One additional chunk beyond S2's stopping point guarantees an unfinished multi-chunk save.
const SAVE_TEXT = SAVE_SENTENCE.repeat(Math.ceil(DEFAULT_MAX_CHUNK_CHARS * (INTERRUPTED_CHUNKS + 1) / SAVE_SENTENCE.length));
// Match the producer's 160-bit scaffold and 96-bit reader identity partitions (four bits per hex digit).
const SCAFFOLD_DIGEST_HEX_CHARS = 160 / 4;
const READER_DIGEST_HEX_CHARS = 96 / 4;
// One serialized product reaper has a two-second deadline; allow that much time for inherited pipes to settle.
const CHILD_CLOSE_GRACE_MS = 2_000;
// Allow a killed direct child the same scheduling window as pipe settlement before reporting a reap failure.
const CHILD_EXIT_WAIT_MS = CHILD_CLOSE_GRACE_MS;
// Witness startup and teardown each allow exit, pipe settlement, and one extra scheduling window.
const WITNESS_DEADLINE_MS = CHILD_EXIT_WAIT_MS + CHILD_CLOSE_GRACE_MS + CHILD_EXIT_WAIT_MS;
type Cleanup = () => Promise<unknown>;
const cleanups: Cleanup[] = [];
const source = (path: string) => new URL(path, import.meta.url).href;
const cli = source("../../src/cli.ts");
const filesystem = source("../../src/storage/filesystem.ts");
const keychain = source("../setup/keychain-memory-store.ts");
type Fault = "S1" | "S2" | "S3" | "S3-unlink";

// Each child installs the injected credential store before importing the real dispatcher.
const preamble = `const { installInMemoryKeychainStore } = await import(${JSON.stringify(keychain)}); installInMemoryKeychainStore();`;

async function runCleanups(stack: Cleanup[]) {
  const failures: unknown[] = [];
  while (stack.length) {
    try { await stack.pop()!(); } catch (cause) { failures.push(cause); }
  }
  if (failures.length) throw new AggregateError(failures,
    `Recovery fixture cleanup failed: ${failures.map(String).join("; ")}`);
}

afterEach(async () => {
  vi.restoreAllMocks();
  await runCleanups(cleanups);
});

async function fixture(aliasedParent = false, stack = cleanups) {
  const root = await realpath(await mkdtemp(join(tmpdir(), "hermes-recover-")));
  let cleanupCustody: Cleanup = async () => undefined;
  const cleanup = async () => {
    try {
      // Retain the namespace inode on every drain, completeness, or unlink failure, including partial setup.
      await cleanupCustody();
      await rm(root, { recursive: true, force: true });
    } catch (cause) {
      throw new Error(`Recovery fixture retained at ${root}`, { cause });
    }
  };
  stack.push(cleanup);
  await mkdir(join(root, "home"), { mode: 0o700 });
  if (aliasedParent) await symlink(root, join(root, "alias"), "dir");
  const home = join(root, ...(aliasedParent ? ["alias"] : []), "home");
  const fortressId = "fortress-recovery";
  const fortress = join(home, "Library", "Application Support", "Sanctuary", "Fortresses", fortressId);
  let dir = home;
  for (const part of ["Library", "Application Support", "Sanctuary", "Fortresses", fortressId, "state"]) {
    dir = join(dir, part);
    await mkdir(dir, { mode: 0o700 });
  }
  const storage = new FilesystemStorage(join(fortress, "state"));
  await mkdir(storage.namespacePath(CUSTODY_WRITE_LOCK_NAMESPACE), { mode: 0o700 });
  const custodyRoot = await ensureKernelSocketRuntimeDirectory();
  const { dev, ino } = await stat(storage.namespacePath(CUSTODY_WRITE_LOCK_NAMESPACE), { bigint: true });
  // Must match resolveMasterBarrierCoordinates/acquireKernelLock in storage/cross-process-lock.ts:
  // scaffold names use 40 digest hex characters; reader names use the first 24.
  const digestFor = (name: string) => createHash("sha256").update(`${dev}:${ino}:${name}`).digest("hex");
  const barrierDigest = digestFor(MASTER_ROTATION_BARRIER_NAME);
  const custodyDigest = digestFor(CUSTODY_WRITE_LOCK_FILE);
  const scaffoldNames = [
    `${barrierDigest.slice(0, SCAFFOLD_DIGEST_HEX_CHARS)}.reaper`,
    `${barrierDigest.slice(0, SCAFFOLD_DIGEST_HEX_CHARS)}.reader-reaper`,
    `${custodyDigest.slice(0, SCAFFOLD_DIGEST_HEX_CHARS)}.reaper`,
  ];
  const socketNames = new Set([
    `${barrierDigest.slice(0, SCAFFOLD_DIGEST_HEX_CHARS)}.sock`,
    `${custodyDigest.slice(0, SCAFFOLD_DIGEST_HEX_CHARS)}.sock`,
  ]);
  const readerPrefix = `${barrierDigest.slice(0, READER_DIGEST_HEX_CHARS)}.reader-`;
  cleanupCustody = async () => {
    // LIFO teardown settles children first; sequential real drains prove both holders have released.
    await withExclusiveMasterRotationBarrier(storage, CUSTODY_WRITE_LOCK_NAMESPACE, MASTER_ROTATION_BARRIER_NAME, async () => undefined);
    await withCustodyWriteLock(storage, async () => undefined);
    const names = await readdir(custodyRoot);
    // This executed producer pin fails on naming drift before any scaffold or namespace is removed. Only the custody
    // reaper is pinned: the shared barrier sweep may legitimately remove this fixture's unused barrier scaffolds after
    // the drain, while custody scaffolds are never swept.
    expect(names, `Missing fixture scaffold ${scaffoldNames[2]}`).toContain(scaffoldNames[2]);
    // Product release owns socket unlinking; an unexpected surviving socket retains the fixture for inspection.
    expect(names.filter(name => socketNames.has(name) || (name.startsWith(readerPrefix) && name.endsWith(".sock")))).toEqual([]);
    for (const name of scaffoldNames) await rm(join(custodyRoot, name), { force: true });
  };
  await persistUserProvidedPassphrase(PASS, { home, storagePath: fortress, platformOverride: "freebsd" });
  const custody = await establishMaster({ storage, passphrase: PASS,
    firstRun: { installMode: "headless", mintRecoveryKey: false } });
  try {
    const identities = new IdentityManager(storage, custody.masterKey);
    await identities.load();
    const { storedIdentity } = createIdentity("recovery fixture", derivePurposeKey(custody.masterKey, "identity-encryption"), "passphrase");
    const writes: Promise<void>[] = [];
    const write = storage.write.bind(storage);
    const writeSpy = vi.spyOn(storage, "write").mockImplementation((...args) => {
      const pending = write(...args);
      writes.push(pending);
      return pending;
    });
    try { await identities.save(storedIdentity); }
    finally {
      // IdentityManager.save starts its primary pointer write without awaiting it.
      try { await Promise.all(writes); } finally { writeSpy.mockRestore(); }
    }
    return { root, cleanup, home, fortress, storage, env: { HOME: home, LANG: "C", TMPDIR: tmpdir(),
      HERMES_MEMORY_BRIDGE_IDENTITY: memoryProvenancePublicKeyFingerprint(fromBase64url(storedIdentity.public_key)),
      HERMES_MEMORY_AGENT_ID: "agent-recovery", HERMES_MEMORY_FORTRESS_ID: fortressId } };
  } finally { await custody.masterWriteBarrier?.release(); custody.masterKey.fill(0); }
}
type Fixture = Awaited<ReturnType<typeof fixture>>;

async function within<T>(promise: Promise<T>, timeoutMs: number, label: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([promise, new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${label} exceeded ${timeoutMs}ms`)), timeoutMs);
    })]);
  } finally { clearTimeout(timer); }
}

function killOwnedGroup(child: ChildProcess) {
  if (child.pid === undefined) return;
  // All observed children are detached group leaders; never signal the test runner's process group.
  try { process.kill(-child.pid, "SIGKILL"); }
  catch (cause) { if ((cause as NodeJS.ErrnoException).code !== "ESRCH") throw cause; }
}

function destroyStdio(child: ChildProcess) {
  for (const stream of child.stdio) stream?.destroy();
}

function observe(child: ChildProcess, stack = cleanups) {
  let stderr = "";
  let stdout = "";
  child.stderr?.on("data", bytes => { stderr += String(bytes); });
  child.stdout?.on("data", bytes => { stdout += String(bytes); });
  const close = new Promise<void>(resolve => { child.once("close", () => resolve()); });
  const exit = new Promise<number | null>((resolve, reject) => {
    child.once("error", reject);
    // Process exit is independent of inherited pipes; descendants cannot delay this observer.
    child.once("exit", code => resolve(code));
  });
  const settled = exit.then(async code => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const closed = await Promise.race([close.then(() => true), new Promise<false>(resolve => {
        timer = setTimeout(() => resolve(false), CHILD_CLOSE_GRACE_MS);
      })]);
      if (!closed) {
        // Expired pipe settlement ends owned descendants and closes every local fd, including the relay.
        try { killOwnedGroup(child); } finally { destroyStdio(child); }
        await within(close, CHILD_EXIT_WAIT_MS, "Child stdio destruction");
      }
      return code;
    } finally { clearTimeout(timer); }
  });
  // Callers may inspect exit first; keep a settlement rejection observed until teardown reports it.
  void settled.catch(() => undefined);
  stack.push(async () => {
    try {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      await within(exit, CHILD_EXIT_WAIT_MS, "Child exit");
      await settled;
    } finally {
      try { killOwnedGroup(child); } finally { destroyStdio(child); }
    }
  });
  return { exit, settled, stderr: () => stderr, stdout: () => stdout };
}

function bridge(f: Fixture, fault?: Fault) {
  const script = `${preamble}
    const { FilesystemStorage } = await import(${JSON.stringify(filesystem)});
    const { chmod } = await import("node:fs/promises");
    const write = FilesystemStorage.prototype.write;
    const del = FilesystemStorage.prototype.delete;
    let chunks = 0;
    const fault = ${JSON.stringify(fault ?? null)};
    FilesystemStorage.prototype.write = async function(ns,key,bytes) {
      const target = ns === ${JSON.stringify(SDW_DOCUMENT_CORPUS_NAMESPACE)} && key.startsWith('chunk.') && key.includes('.target.');
      if (target && fault === 'S1') throw new Error('first chunk refused');
      await write.call(this,ns,key,bytes);
      if (target && fault === 'S2' && ++chunks === ${INTERRUPTED_CHUNKS}) process.kill(process.pid,'SIGKILL');
    };
    FilesystemStorage.prototype.delete = async function(ns,key,secure) {
      if (fault === 'S1' && ns === ${JSON.stringify(SDW_DOCUMENT_CORPUS_NAMESPACE)}) throw new Error('rollback refused');
      if (fault === 'S3' && ns === ${JSON.stringify(HERMES_INSERT_INTENT_NAMESPACE)} && key === ${JSON.stringify(HERMES_INSERT_INTENT_KEY)}) throw new Error('intent delete refused');
      if (fault === 'S3-unlink' && ns === ${JSON.stringify(HERMES_INSERT_INTENT_NAMESPACE)} && key === ${JSON.stringify(HERMES_INSERT_INTENT_KEY)}) {
        await chmod(${JSON.stringify(join(f.fortress, "state", HERMES_INSERT_INTENT_NAMESPACE))}, 0o555); // Read and search remain allowed; unlink must fail.
      }
      return del.call(this,ns,key,secure);
    };
    process.env = ${JSON.stringify(f.env)};
    process.argv = [process.execPath, ${JSON.stringify(cli)}, 'hermes-memory-bridge', 'run', '--relay-fd', '3'];
    await import(${JSON.stringify(cli)});
  `;
  const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script],
    { detached: true, stdio: ["ignore", "pipe", "pipe", "pipe"], env: { ...process.env, VITEST: "true" } });
  const observed = observe(child);
  const socket = child.stdio[3] as Duplex;
  const decoder = new PrivateFrameDecoder();
  const frames: Record<string, unknown>[] = [];
  let wake: (() => void) | undefined;
  socket.on("data", (bytes: Buffer) => {
    decoder.push(bytes);
    for (;;) {
      const frame = decoder.next();
      if (frame.kind === "need_more") break;
      if (frame.kind === "fatal") throw frame.error;
      frames.push(JSON.parse(Buffer.from(frame.body).toString("utf8")) as Record<string, unknown>);
    }
    wake?.();
  });
  socket.on("error", () => undefined);
  const next = async () => {
    if (frames.length === 0) await Promise.race([
      new Promise<void>(resolve => { wake = resolve; }),
      observed.settled.then(() => { throw new Error(`bridge exited: ${observed.stderr()}`); }),
    ]);
    const frame = frames.shift();
    if (frame === undefined) throw new Error("missing bridge frame");
    return frame;
  };
  const send = (value: Record<string, unknown>) => socket.write(encodePrivateFrame(Buffer.from(JSON.stringify(value))));
  const call = async (name: string, args: Record<string, unknown>) => {
    send({ type: "accepted", connection_id: "c1" });
    send({ type: "frame", connection_id: "c1", frame_b64: Buffer.from(JSON.stringify({ type: "tools_call", request_id: "request", name, arguments: args })).toString("base64") });
    for (;;) {
      const frame = await next();
      if (frame.type === "probe") send({ type: "probe_reply", connection_id: "c1", nonce: frame.nonce });
      if (frame.type === "response") {
        const response = JSON.parse(Buffer.from(String(frame.result_b64), "base64").toString("utf8"));
        send({ type: "closed", connection_id: "c1" });
        return JSON.parse(response.payload.content[0].text) as Record<string, unknown>;
      }
    }
  };
  const stop = async () => { send({ type: "relay_shutdown" }); expect(await observed.exit, observed.stderr()).toBe(0); };
  return { ...observed, next, call, stop, child };
}

async function save(f: Fixture, passageId: string, text: string, fault?: Fault) {
  const b = bridge(f, fault);
  expect(await b.next()).toEqual({ type: "ready" });
  const result = b.call("memory_insert", { text, taint: "user_content", passage_id: passageId });
  if (fault === "S2") {
    await expect(result).rejects.toThrow("bridge exited");
    expect(b.child.signalCode).toBe("SIGKILL");
  } else {
    const response = await result;
    expect(response.outcome).toBe(fault ? "unconfirmed" : "saved");
    await b.stop();
  }
}

async function command(f: Fixture, apply = false, overrideArgv?: string[]) {
  const argv = overrideArgv ?? ["hermes", "recover-save", "--fortress", f.fortress, ...(apply ? ["--apply"] : [])];
  const script = `${preamble} process.argv = [process.execPath, ${JSON.stringify(cli)}, ...${JSON.stringify(argv)}]; await import(${JSON.stringify(cli)});`;
  const child = spawn(process.execPath, ["--import", "tsx", "--input-type=module", "-e", script], {
    detached: true, stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, HOME: f.home, SANCTUARY_PASSPHRASE: PASS, VITEST: "true", SANCTUARY_SKIP_UPDATE_CHECK: "1" },
  });
  const observed = observe(child);
  const code = await observed.settled;
  return { code, out: observed.stdout(), err: observed.stderr() };
}

async function direct(f: Fixture, apply = true, json = false) {
  let out = "";
  let err = "";
  const code = await runHermesRecoverSave({ argv: ["recover-save", "--fortress", f.fortress, ...(apply ? ["--apply"] : []), ...(json ? ["--json"] : [])],
    env: { HOME: f.home, SANCTUARY_PASSPHRASE: PASS }, stdout: { write: value => { out += String(value); return true; } }, stderr: { write: value => { err += String(value); return true; } } });
  return { code, out, err };
}

// Capture the actual listener so even retained socket-loss leases are rescued on assertion failure.
async function withRecoveryLease<T>(run: () => Promise<T>, options: {
  releaseFailure?: CrossProcessLockError;
  afterCallback?: (socketPath: string) => Promise<void>;
} = {}) {
  const listeners = new Set<Server>();
  const capturedLeases = new Set<Server>();
  const emit = Server.prototype.emit;
  const close = Server.prototype.close;
  const barrier = lockModule.withExclusiveMasterRotationBarrier;
  let socketPath: string | undefined;
  let observedFailure: unknown;
  const emitSpy = vi.spyOn(Server.prototype, "emit").mockImplementation(function(this: Server, event, ...args) {
    if (event === "listening") listeners.add(this);
    return emit.call(this, event, ...args);
  });
  const closeSpy = vi.spyOn(Server.prototype, "close").mockImplementation(function(this: Server, callback) {
    if (!capturedLeases.has(this) || options.releaseFailure === undefined) return close.call(this, callback);
    return close.call(this, error => { callback?.(error ?? options.releaseFailure); });
  });
  const barrierSpy = vi.spyOn(lockModule, "withExclusiveMasterRotationBarrier").mockImplementation(async (storage, namespace, name, operation, barrierOptions) => {
    try {
      return await barrier(storage, namespace, name, async () => {
        const result = await operation();
        if (options.afterCallback) await options.afterCallback(socketPath!);
        return result;
      }, { ...barrierOptions, __testAfterExclusiveSocketAcquired: path => {
        socketPath = path;
        const lease = [...listeners].find(listener => listener.address() === path);
        if (lease === undefined) throw new Error("Exclusive recovery listener was not captured");
        capturedLeases.add(lease);
      } });
    } catch (cause) { observedFailure = cause; throw cause; }
  });
  try {
    const result = await run();
    expect(capturedLeases.size).toBe(1); // Each command owns one exclusive custody listener.
    return { result, observedFailure };
  } finally {
    barrierSpy.mockRestore();
    closeSpy.mockRestore();
    emitSpy.mockRestore();
    // Every captured listener is closed before fortress teardown can drain or remove its namespace.
    await runCleanups([...capturedLeases].map(lease => () => new Promise<void>((resolve, reject) => {
      close.call(lease, error => {
        if (error && (error as NodeJS.ErrnoException).code !== "ERR_SERVER_NOT_RUNNING") reject(error);
        else resolve();
      });
    })));
  }
}

// Must match REFUSAL_ERROR_NODE_LIMIT in src/cli/hermes-recover-save.ts; pin the traversal boundary.
const REFUSAL_ERROR_NODE_LIMIT = 16;
const secretPath = "/private/sentinel-fortress/custody.sock";

async function refusalDiagnostic(error: Error, expected: unknown[],
  stderr = "The save could not be classified and nothing was changed.\n") {
  const stack: Cleanup[] = [];
  const events: unknown[] = [];
  const subscriber = (event: unknown) => { events.push(event); };
  const diagnostic = channel("sanctuary.hermes-recover-save.refusal");
  let restore: () => void = () => undefined;
  try {
    const f = await fixture(false, stack);
    const spy = vi.spyOn(lockModule, "withExclusiveMasterRotationBarrier").mockRejectedValue(error);
    restore = () => spy.mockRestore();
    diagnostic.subscribe(subscriber);
    const result = await direct(f);
    expect(events).toEqual(expected);
    expect(result.err).toBe(stderr);
    expect(JSON.stringify(events)).not.toContain(secretPath);
    expect(result.code).toBe(1);
    expect(result.out).toBe("");
  } finally {
    diagnostic.unsubscribe(subscriber);
    restore();
    await runCleanups(stack);
  }
}

async function hashes(root: string): Promise<Record<string, string>> {
  const result: Record<string, string> = {};
  async function visit(dir: string, prefix: string) {
    for (const entry of await readdir(dir, { withFileTypes: true })) {
      const name = prefix + entry.name;
      if (entry.isDirectory()) {
        result[name + "/"] = "directory";
        await visit(join(dir, entry.name), name + "/");
      }
      else if (entry.isFile()) result[name] = createHash("sha256").update(await readFile(join(dir, entry.name))).digest("hex");
    }
  }
  await visit(root, "");
  return result;
}

async function corpusBytes(f: Fixture): Promise<Record<string, Buffer>> {
  const dir = join(f.fortress, "state", SDW_DOCUMENT_CORPUS_NAMESPACE);
  return Object.fromEntries(await Promise.all((await readdir(dir)).map(async name => [name, await readFile(join(dir, name))])));
}

async function audit(f: Fixture) {
  const storage = new ReadOnlyStorageGuard(f.storage);
  const master = await unlockExistingMasterReadOnly(storage, { passphrase: PASS });
  try { return (await new AuditLog(storage, master, { readOnly: true }).query({ operation_type: "hermes_save_recovered" })).entries; }
  finally { master.fill(0); }
}

async function readIntent(f: Fixture) {
  const storage = new ReadOnlyStorageGuard(f.storage);
  const masterKey = await unlockExistingMasterReadOnly(storage, { passphrase: PASS });
  try {
    return await readHermesSaveIntent({ storage, masterKey, fortressId: fortressIdFromStoragePath(await realpath(f.fortress)) });
  } finally { masterKey.fill(0); }
}

async function refusedStartup(f: Fixture) {
  const b = bridge(f);
  await b.settled;
  expect(await b.exit).toBe(EXIT_STARTUP_REFUSED);
  expect(b.stderr()).toContain("startup refused");
}

describe("Hermes save operator recovery", () => {
  it("command unlink failure preserves a decryptable intent and retry restores readiness", async () => {
    const f = await fixture();
    await save(f, "target", SAVE_TEXT, "S1");
    const beforeIntent = await readIntent(f);
    expect(beforeIntent).not.toBeNull();
    const intentDir = join(f.fortress, "state", HERMES_INSERT_INTENT_NAMESPACE);
    try {
      await chmod(intentDir, 0o555); // Read and search remain allowed; unlink must fail.
      const result = await command(f, true);
      expect(result.code).not.toBe(0);
      expect(result.err).toBe("Recovery did not finish; retry --apply if the intent is still readable.\n");
      expect(await readIntent(f)).toEqual(beforeIntent);
      await refusedStartup(f);
    } finally { await chmod(intentDir, 0o700); }
    expect(await command(f, true)).toMatchObject({ code: 0, out: expect.stringContaining("rolled_back") });
    const b = bridge(f);
    expect(await b.next()).toEqual({ type: "ready" });
    await b.stop();
  });

  it("bridge unlink failure preserves a decryptable completed intent and recovery keeps the save", async () => {
    const f = await fixture();
    const intentDir = join(f.fortress, "state", HERMES_INSERT_INTENT_NAMESPACE);
    try {
      await save(f, "target", SAVE_TEXT, "S3-unlink");
      expect(await readIntent(f)).toMatchObject({ documentId: "mem.agent-recovery.target" });
      await refusedStartup(f);
      const before = await hashes(f.fortress);
      expect(await command(f)).toMatchObject({ code: 0, out: expect.stringContaining("completed; --apply would keep") });
      expect(await hashes(f.fortress)).toEqual(before);
    } finally { await chmod(intentDir, 0o700); }
    const beforeCorpus = await corpusBytes(f);
    expect(await command(f, true)).toMatchObject({ code: 0, out: expect.stringContaining("completed; kept") });
    expect(await corpusBytes(f)).toEqual(beforeCorpus);
    const b = bridge(f);
    expect(await b.next()).toEqual({ type: "ready" });
    expect(JSON.stringify(await b.call("memory_get", { passage_id: "target" }))).toContain(SAVE_TEXT);
    await b.stop();
  });

  it("real startup prints the fixed unfinished-save recovery sentence on its own line", async () => {
    const f = await fixture();
    await save(f, "target", SAVE_TEXT, "S1");
    const b = bridge(f);
    await b.settled;
    expect(await b.exit).toBe(EXIT_STARTUP_REFUSED);
    expect(b.stderr().split("\n")).toContain("An earlier save did not finish; run `sanctuary hermes recover-save --fortress <dir>` to recover it.");
  });

  it("canonical fortress path reads a bridge intent through an accepted parent alias", async () => {
    const f = await fixture(true);
    expect(await realpath(f.fortress)).not.toBe(f.fortress);
    await save(f, "target", SAVE_TEXT, "S3");
    const before = await hashes(f.fortress);
    expect(await command(f)).toMatchObject({ code: 0, out: expect.stringContaining("completed; --apply would keep") });
    expect(await hashes(f.fortress)).toEqual(before);
    expect(await command(f, true)).toMatchObject({ code: 0, out: expect.stringContaining("completed; kept") });
    const b = bridge(f);
    expect(await b.next()).toEqual({ type: "ready" });
    await b.stop();
  });

  it("nothing to recover creates no files or directories in either mode", async () => {
    const f = await fixture();
    const b = bridge(f);
    expect(await b.next()).toEqual({ type: "ready" });
    await b.stop();
    const before = await hashes(f.fortress);
    expect(before[`state/${EXIT_IMPORT_JOURNAL_NAMESPACE}/`]).toBeUndefined();
    for (const apply of [false, true]) {
      const result = await command(f, apply);
      // POSIX success is status zero; include stderr and the mode so a refusal preserves its diagnostic.
      expect(result, JSON.stringify({ apply, ...result })).toMatchObject({ code: 0, out: "nothing to recover\n" });
      expect(await hashes(f.fortress)).toEqual(before);
    }
  });

  it.each(["S1", "S2", "S3"] as const)("%s real save: report is unchanged, dispatcher apply restores readiness and recall", async state => {
    const f = await fixture();
    await save(f, "other", "An unrelated blue garden memory.");
    const others = await corpusBytes(f);
    await save(f, "target", SAVE_TEXT, state);
    expect(await f.storage.read(HERMES_INSERT_INTENT_NAMESPACE, HERMES_INSERT_INTENT_KEY)).not.toBeNull();
    const corpus = await f.storage.list(SDW_DOCUMENT_CORPUS_NAMESPACE);
    const chunks = corpus.filter(row => row.key.startsWith("chunk.") && row.key.includes(".target."));
    expect(chunks.length).toBe(state === "S1" ? 0 : state === "S2" ? INTERRUPTED_CHUNKS : Math.ceil(SAVE_TEXT.length / DEFAULT_MAX_CHUNK_CHARS));
    expect(corpus.some(row => row.key === "doc.mem.agent-recovery.target")).toBe(state === "S3");
    await refusedStartup(f);
    const before = await hashes(f.fortress);
    const beforeCorpus = await corpusBytes(f);
    const report = await command(f);
    expect(report.code, report.err).toBe(0);
    expect(report.out.split(";")[0]).toBe(state === "S3" ? "completed" : "not_completed");
    expect(report.out).toContain("--apply would");
    expect(await hashes(f.fortress)).toEqual(before);
    const applied = await command(f, true);
    expect(applied.code, applied.err).toBe(0);
    process.stdout.write(`${state} report: ${report.out.trim()}\n${state} apply: ${applied.out.trim()}\n`);
    const afterCorpus = await corpusBytes(f);
    for (const [name, digest] of Object.entries(others)) expect(afterCorpus[name]).toEqual(digest);
    if (state === "S3") expect(afterCorpus).toEqual(beforeCorpus);
    else expect(afterCorpus).toEqual(others);
    expect(await f.storage.read(HERMES_INSERT_INTENT_NAMESPACE, HERMES_INSERT_INTENT_KEY)).toBeNull();
    const rows = await audit(f);
    expect(rows).toHaveLength(1);
    expect(rows[0]!.details).toEqual({ outcome: state === "S3" ? "kept" : "rolled_back", records_removed: (state === "S2" ? INTERRUPTED_CHUNKS : 0) + 1 });
    expect(JSON.stringify(rows)).not.toContain("target");
    expect(JSON.stringify(rows)).not.toContain("blue garden");
    await save(f, "new", "A new blue garden memory.");
    const restarted = bridge(f);
    expect(await restarted.next()).toEqual({ type: "ready" });
    const recall = await restarted.call("memory_recall", { query: "blue garden" });
    expect(JSON.stringify(recall)).toContain("unrelated blue garden");
    expect(JSON.stringify(recall)).toContain("new blue garden");
    expect(JSON.stringify(recall).includes("Remember the blue garden")).toBe(state === "S3");
    await restarted.stop();
    const settled = await hashes(f.fortress);
    expect(await command(f, true)).toMatchObject({ code: 0, out: "nothing to recover\n" });
    expect(await hashes(f.fortress)).toEqual(settled);
  });

  it("recovers an interrupted exit import before save classification or corpus deletion, and refuses unrecoverable imports", async () => {
    const f = await fixture();
    await save(f, "target", SAVE_TEXT, "S2");
    const importId = "planted-save-recovery-import";
    const journalStorage = new FilesystemStorage(join(f.fortress, "state"));
    // Same plaintext journal shape as fortress-open-recovery-wiring.test.ts's open-context fixture.
    const journal = { import_id: importId, identity_id: "operator", started_at: new Date().toISOString(), snapshots: [] };
    await journalStorage.write(EXIT_IMPORT_JOURNAL_NAMESPACE, importId, Buffer.from("{}\n"));
    const before = await hashes(f.fortress);
    const events: Array<{ kind: "read" | "delete"; pendingImports: number }> = [];
    let refuseClassification = false;
    const originalRead = FilesystemStorage.prototype.read;
    const originalDelete = FilesystemStorage.prototype.delete;
    vi.spyOn(FilesystemStorage.prototype, "read").mockImplementation(async function(this: FilesystemStorage, ns, key) {
      if (ns === SDW_DOCUMENT_CORPUS_NAMESPACE || (ns === HERMES_INSERT_INTENT_NAMESPACE && key === HERMES_INSERT_INTENT_KEY)) {
        events.push({ kind: "read", pendingImports: (await this.list(EXIT_IMPORT_JOURNAL_NAMESPACE)).length });
        if (refuseClassification) throw new Error("classification read refused");
      }
      return originalRead.call(this, ns, key);
    });
    vi.spyOn(FilesystemStorage.prototype, "delete").mockImplementation(async function(this: FilesystemStorage, ns, key, secure) {
      if (ns === SDW_DOCUMENT_CORPUS_NAMESPACE) {
        events.push({ kind: "delete", pendingImports: (await this.list(EXIT_IMPORT_JOURNAL_NAMESPACE)).length });
      }
      return originalDelete.call(this, ns, key, secure);
    });

    const refused = await direct(f);
    expect(refused.code, refused.err).toBe(1);
    expect(refused.err).toContain("exit-import recovery did not finish");
    expect(events).toEqual([]);
    expect(await hashes(f.fortress)).toEqual(before);
    expect(await audit(f)).toHaveLength(0);

    await journalStorage.write(EXIT_IMPORT_JOURNAL_NAMESPACE, importId, Buffer.from(JSON.stringify(journal) + "\n"));
    const beforeReport = await hashes(f.fortress);
    const report = await direct(f, false);
    expect(report.code, report.err).toBe(1);
    expect(events).toEqual([]);
    expect(await hashes(f.fortress)).toEqual(beforeReport);

    const beforeCorpus = await corpusBytes(f);
    refuseClassification = true;
    const unclassified = await direct(f);
    expect(unclassified).toMatchObject({ code: 1, err: "The exit import was recovered, but save recovery did not proceed.\n" });
    expect(await f.storage.list(EXIT_IMPORT_JOURNAL_NAMESPACE)).toHaveLength(0);
    expect(events).toEqual([{ kind: "read", pendingImports: 0 }]);
    expect(await corpusBytes(f)).toEqual(beforeCorpus);
    expect(await audit(f)).toHaveLength(0);

    refuseClassification = false;
    events.length = 0;
    await journalStorage.write(EXIT_IMPORT_JOURNAL_NAMESPACE, importId, Buffer.from(JSON.stringify(journal) + "\n"));
    const applied = await direct(f);
    expect(applied.code, applied.err).toBe(0);
    expect(applied.out).toContain("not_completed; rolled_back");
    expect(events.some(event => event.kind === "read")).toBe(true);
    expect(events.some(event => event.kind === "delete")).toBe(true);
    expect(events.every(event => event.pendingImports === 0)).toBe(true);
    expect(await f.storage.list(EXIT_IMPORT_JOURNAL_NAMESPACE)).toHaveLength(0);
    expect(await f.storage.read(HERMES_INSERT_INTENT_NAMESPACE, HERMES_INSERT_INTENT_KEY)).toBeNull();
    expect(await corpusBytes(f)).toEqual({});
    expect(await audit(f)).toHaveLength(1);
  });

  it("intent is last: interrupted rollback still refuses startup and retry completes", async () => {
    const f = await fixture();
    await save(f, "target", SAVE_TEXT, "S2");
    const original = FilesystemStorage.prototype.delete;
    const events: string[] = [];
    const spy = vi.spyOn(FilesystemStorage.prototype, "delete").mockImplementation(async function(this: FilesystemStorage, ns, key, secure) {
      events.push(ns);
      if (events.length > 1) throw new Error("delete interrupted");
      return original.call(this, ns, key, secure);
    });
    expect((await direct(f)).code).toBe(1);
    spy.mockRestore();
    expect(events[0]).toBe(SDW_DOCUMENT_CORPUS_NAMESPACE);
    expect(events).not.toContain(HERMES_INSERT_INTENT_NAMESPACE);
    expect(await f.storage.read(HERMES_INSERT_INTENT_NAMESPACE, HERMES_INSERT_INTENT_KEY)).not.toBeNull();
    await refusedStartup(f);
    expect(await audit(f)).toHaveLength(0);
    expect((await direct(f)).code).toBe(0);
    expect(await audit(f)).toHaveLength(1);
    expect(await command(f, true)).toMatchObject({ code: 0, out: "nothing to recover\n" });
  });

  it.each([
    { kind: "contention", diagnosticReason: undefined, reason: "contention" },
    { kind: "io", diagnosticReason: "probe-unknown", reason: "probe-unknown" },
    { kind: "io", diagnosticReason: "reaper-deadline", reason: "reaper-deadline" },
    { kind: "capability", diagnosticReason: undefined, reason: "capability" },
  ] as const)("publishes the typed $reason custody refusal without changing command output", async ({ kind, diagnosticReason, reason }) => {
    await refusalDiagnostic(new CrossProcessLockError(secretPath, kind, { diagnosticReason }), [
      { lockKind: kind, reason },
    ], "Recovery requires exclusive custody of the fortress; a live bridge or unavailable custody barrier prevents it.\n");
  });

  it("retains distinct aggregate and cause reasons while stopping cycles and duplicates", async () => {
    const probe = new CrossProcessLockError(secretPath, "io", { diagnosticReason: "probe-unknown" });
    const deadline = new CrossProcessLockError(secretPath, "io", { diagnosticReason: "reaper-deadline" });
    const aggregate = new AggregateError([
      probe, new Error(secretPath, { cause: deadline }),
      new CrossProcessLockError(secretPath, "io", { diagnosticReason: "probe-unknown" }),
    ], secretPath, { cause: new CrossProcessLockError(secretPath, "capability") });
    probe.cause = aggregate;
    await refusalDiagnostic(aggregate, [
      { lockKind: "io", reason: "probe-unknown" },
      { lockKind: "io", reason: "reaper-deadline" },
      { lockKind: "capability", reason: "capability" },
    ]);
  });

  it.each(["cause", "aggregate"] as const)("bounds diagnostic traversal to sixteen entries through %s", async shape => {
    const within = new CrossProcessLockError(secretPath, "contention");
    const beyond = new CrossProcessLockError(secretPath, "capability");
    let error: Error;
    if (shape === "cause") {
      within.cause = beyond;
      error = within;
      // The typed refusal is the sixteenth node; the seventeenth must remain unvisited.
      for (let depth = 1; depth < REFUSAL_ERROR_NODE_LIMIT; depth++) error = new Error(secretPath, { cause: error });
    } else {
      // The aggregate itself consumes one entry, leaving fourteen fillers before the last admitted reason.
      error = new AggregateError([
        ...Array.from({ length: REFUSAL_ERROR_NODE_LIMIT - 2 }, () => new Error(secretPath)), within, beyond,
      ], secretPath);
    }
    await refusalDiagnostic(error, [{ lockKind: "contention", reason: "contention" }]);
  });

  it.each(["kind", "diagnosticReason"] as const)("omits unallowlisted runtime %s data from diagnostics", async field => {
    const error = new CrossProcessLockError(secretPath);
    Object.defineProperty(error, field, { value: secretPath });
    await refusalDiagnostic(error, field === "kind" ? [] : [{ lockKind: "io", reason: "io" }],
      "Recovery requires exclusive custody of the fortress; a live bridge or unavailable custody barrier prevents it.\n");
  });

  it("keeps the refusal message when diagnostic traversal throws", async () => {
    const error = new CrossProcessLockError(secretPath);
    Object.defineProperty(error, "cause", { get() { throw new Error(secretPath); } });
    await refusalDiagnostic(error, [{ lockKind: "io", reason: "io" }],
      "Recovery requires exclusive custody of the fortress; a live bridge or unavailable custody barrier prevents it.\n");
  });

  // "report" is a report-mode run whose barrier admitted it and failed afterward: admission, not the action, gates the diagnostic.
  it.each(["started", "finished", "report"] as const)("does not publish a custody refusal after admission (%s)", async stage => {
    const stack: Cleanup[] = [];
    const events: unknown[] = [];
    const subscriber = (event: unknown) => { events.push(event); };
    const diagnostic = channel("sanctuary.hermes-recover-save.refusal");
    let restore: () => void = () => undefined;
    try {
      const f = await fixture(false, stack);
      await save(f, "target", SAVE_TEXT, "S3");
      const error = new CrossProcessLockError(secretPath, "io", { diagnosticReason: "reaper-deadline" });
      if (stage === "started") {
        const spy = vi.spyOn(FilesystemStorage.prototype, "delete").mockRejectedValue(error);
        restore = () => spy.mockRestore();
      } else {
        const original = lockModule.withExclusiveMasterRotationBarrier;
        const spy = vi.spyOn(lockModule, "withExclusiveMasterRotationBarrier").mockImplementation(async (...args) => {
          await original(...args);
          throw error;
        });
        restore = () => spy.mockRestore();
      }
      diagnostic.subscribe(subscriber);
      const result = await direct(f, stage !== "report");
      expect(events).toEqual([]);
      expect(result.code).toBe(1);
      expect(result.err).toBe(stage === "started"
        ? "Recovery did not finish; retry --apply if the intent is still readable.\n"
        : stage === "finished"
          ? "Recovery completed but the audit append or lock release failed; the action was not reversed.\n"
          : "Fortress custody could not be released cleanly; any work the command already reported as complete was committed.\n");
      expect(JSON.stringify(events)).not.toContain(secretPath);
    } finally {
      diagnostic.unsubscribe(subscriber);
      restore();
      // save() registers its children globally; reap them before removing this fixture.
      try { await runCleanups(cleanups); } finally { await runCleanups(stack); }
    }
  });

  const reports = (["absent", "S2", "S3"] as const).flatMap(state => [false, true].map(json => ({
    state, json, format: json ? "JSON" : "text",
    output: state === "absent" ? (json ? '{"state":"nothing to recover"}\n' : "nothing to recover\n")
      : json ? JSON.stringify({ state: state === "S3" ? "completed" : "not_completed",
        action: state === "S3" ? "keep published save and delete intent" : "roll back save records and delete intent" }) + "\n"
        : state === "S3" ? "completed; --apply would keep published save and delete intent.\n"
          : "not_completed; --apply would roll back save records and delete intent.\n",
  })));

  it.each(reports)("reports custody release failure after writing the $state $format report", async ({ state, json, output }) => {
    const f = await fixture();
    if (state !== "absent") await save(f, "target", SAVE_TEXT, state);
    // No module reset intervenes between this class-bearing error and the real command's catch.
    const failure = new CrossProcessLockError("custody lock listener close failed", "io");
    const capturedLeases = new Set<Server>();
    const close = Server.prototype.close;
    const barrier = lockModule.withExclusiveMasterRotationBarrier;
    let socketPath: string | undefined;
    let observedFailure: unknown;
    const barrierSpy = vi.spyOn(lockModule, "withExclusiveMasterRotationBarrier").mockImplementation(async (storage, namespace, name, operation, options) => {
      try {
        return await barrier(storage, namespace, name, operation, { ...options,
          __testAfterExclusiveSocketAcquired: path => { socketPath = path; },
        });
      } catch (cause) { observedFailure = cause; throw cause; }
    });
    // Capture the real exclusive lease's listener and reject its close callback after the kernel closes it.
    const closeSpy = vi.spyOn(Server.prototype, "close").mockImplementation(function(this: Server, callback) {
      if (socketPath === undefined || this.address() !== socketPath) return close.call(this, callback);
      capturedLeases.add(this);
      return close.call(this, error => { callback?.(error ?? failure); });
    });
    try {
      const result = await direct(f, false, json);
      expect(capturedLeases.size).toBe(1); // The command owns one exclusive custody listener.
      expect(observedFailure).toBe(failure);
      expect(result.out).toBe(output);
      expect(result.err).toBe("Fortress custody could not be released cleanly; any work the command already reported as complete was committed.\n");
      expect(result.code).toBe(1); // A failed release is command failure.
      expect(result.err).not.toContain("Recovery requires exclusive custody of the fortress; a live bridge or unavailable custody barrier prevents it.");
    } finally {
      closeSpy.mockRestore();
      barrierSpy.mockRestore();
      // Rescue every captured real listener even when an assertion or the injected close fails.
      for (const lease of capturedLeases) {
        await new Promise<void>((resolve, reject) => close.call(lease, error => {
          if (error && (error as NodeJS.ErrnoException).code !== "ERR_SERVER_NOT_RUNNING") reject(error);
          else resolve();
        }));
      }
    }
  });

  it.each([false, true])("reports release failure after apply has nothing to recover (JSON=%s)", async json => {
    const f = await fixture();
    const failure = new CrossProcessLockError("custody lock listener close failed", "io");
    const { result, observedFailure } = await withRecoveryLease(() => direct(f, true, json), { releaseFailure: failure });
    expect(observedFailure).toBe(failure);
    expect(result).toEqual({ code: 1, // Release failure is command failure even when no save needed recovery.
      out: json ? '{"state":"nothing to recover"}\n' : "nothing to recover\n",
      err: "Fortress custody could not be released cleanly; any work the command already reported as complete was committed.\n" });
  });

  it.each([false, true])("appends release failure after the callback refuses missing credentials (apply=%s)", async apply => {
    const f = await fixture();
    const failure = new CrossProcessLockError("custody lock listener close failed", "io");
    // No explicit source and no host-local credential that opens the fortress: the callback refuses.
    vi.spyOn(custodyCredentialModule, "resolveHostLocalBootCredential")
      .mockResolvedValue({ kind: "fail-closed", message: "keychain locked fixture", report: {} as never });
    let err = "";
    const { result, observedFailure } = await withRecoveryLease(() => runHermesRecoverSave({
      argv: ["recover-save", "--fortress", f.fortress, ...(apply ? ["--apply"] : [])], env: { HOME: f.home },
      stdout: { write: () => { throw new Error("Refusal must not write stdout"); } },
      stderr: { write: value => { err += String(value); return true; } },
    }), { releaseFailure: failure });
    expect(observedFailure).toBe(failure);
    expect(result).toBe(1); // Both refusal and failed release require failure status.
    expect(err).toBe("Recovery requires this Mac's keychain item or stored passphrase, SANCTUARY_PASSPHRASE, --passphrase, or SANCTUARY_RECOVERY_KEY.\n" +
      "Fortress custody could not be released cleanly; any work the command already reported as complete was committed.\n");
  });

  it("reports release failure for the one-member aggregate after real socket loss following classification", async () => {
    const f = await fixture();
    await save(f, "target", SAVE_TEXT, "S3");
    const { result, observedFailure } = await withRecoveryLease(() => direct(f, false), {
      afterCallback: async socketPath => { await unlink(socketPath); },
    });
    expect(observedFailure).toBeInstanceOf(AggregateError);
    const aggregate = observedFailure as AggregateError;
    expect(aggregate.errors).toHaveLength(1); // Held check and release share one cached failure object.
    expect(aggregate.errors[0]).toBe(aggregate.cause);
    expect(aggregate.cause).toBeInstanceOf(CrossProcessLockError);
    expect(aggregate.cause).toMatchObject({ kind: "holder-lost" });
    expect(result).toEqual({ code: 1, // Socket loss makes finalization fail.
      out: "completed; --apply would keep published save and delete intent.\n",
      err: "Fortress custody could not be released cleanly; any work the command already reported as complete was committed.\n" });
  });

  it.each([false, true])("reports an operation-side lock error truthfully after admission (release fails=%s)", async releaseFails => {
    const f = await fixture();
    const operationFailure = new CrossProcessLockError("operation lock failed", "io");
    const releaseFailure = new CrossProcessLockError("custody lock listener close failed", "io");
    const unlockSpy = vi.spyOn(custodyModule, "unlockExistingMasterReadOnly").mockRejectedValue(operationFailure);
    try {
      const { result, observedFailure } = await withRecoveryLease(() => direct(f, false),
        releaseFails ? { releaseFailure } : {});
      expect(unlockSpy).toHaveBeenCalledOnce();
      if (releaseFails) {
        expect(observedFailure).toBeInstanceOf(AggregateError);
        const aggregate = observedFailure as AggregateError;
        expect(aggregate.errors).toHaveLength(2); // Operation and release are distinct failures.
        expect(aggregate.errors[0]).toBe(operationFailure);
        expect(aggregate.errors[1]).toBe(releaseFailure);
        expect(aggregate.cause).toBe(operationFailure);
      } else expect(observedFailure).toBe(operationFailure);
      expect(result).toEqual({ code: 1, out: "", // No classification or action completed.
        err: "The save could not be classified and nothing was changed.\n" });
    } finally { unlockSpy.mockRestore(); }
  });

  it("finds release custody errors through nested aggregate cycles after a callback return", async () => {
    const f = await fixture();
    const failure = new CrossProcessLockError("custody lock listener close failed", "io");
    const cycle = new AggregateError([], "cyclic finalization fixture");
    const nested = new AggregateError([cycle], "nested finalization fixture");
    cycle.errors.push(nested);
    const { result, observedFailure } = await withRecoveryLease(() => direct(f, false), {
      releaseFailure: failure, afterCallback: async () => { throw nested; },
    });
    expect(observedFailure).toBeInstanceOf(AggregateError);
    const aggregate = observedFailure as AggregateError;
    expect(aggregate.errors).toHaveLength(2); // The cyclic assertion fixture and the real release failure remain distinct.
    expect(aggregate.errors[0]).toBe(nested);
    expect(aggregate.errors[1]).toBe(failure);
    expect(result).toEqual({ code: 1, out: "nothing to recover\n", // Finalization failure retains the completed output.
      err: "Fortress custody could not be released cleanly; any work the command already reported as complete was committed.\n" });
  });

  it.each(reports)("returns success after reporting $state as $format with a clean release", async ({ state, json, output }) => {
    const f = await fixture();
    if (state !== "absent") await save(f, "target", SAVE_TEXT, state);
    expect(await direct(f, false, json)).toEqual({ code: 0, out: output, err: "" }); // Zero is successful report and release.
  });

  it("opens the fortress with host-local custody when no explicit source is given", async () => {
    const f = await fixture();
    const resolve = vi.spyOn(custodyCredentialModule, "resolveHostLocalBootCredential");
    const unlock = vi.spyOn(custodyModule, "unlockExistingMasterReadOnly");
    let out = "";
    let err = "";
    const code = await runHermesRecoverSave({ argv: ["recover-save", "--fortress", f.fortress], env: { HOME: f.home },
      stdout: { write: value => { out += String(value); return true; } }, stderr: { write: value => { err += String(value); return true; } } });
    expect({ code, out, err }).toEqual({ code: 0, out: "nothing to recover\n", err: "" });
    expect(resolve).toHaveBeenCalledOnce();
    expect(unlock.mock.calls[0]![1]).toMatchObject({ passphrase: PASS });
  });

  it("keeps explicit passphrase sources unchanged and does not consult host-local custody for them", async () => {
    const f = await fixture();
    const resolve = vi.spyOn(custodyCredentialModule, "resolveHostLocalBootCredential");
    expect(await direct(f, false)).toEqual({ code: 0, out: "nothing to recover\n", err: "" });
    let out = "";
    const code = await runHermesRecoverSave({ argv: ["recover-save", "--fortress", f.fortress, "--passphrase", PASS], env: { HOME: f.home },
      stdout: { write: value => { out += String(value); return true; } }, stderr: { write: () => true } });
    expect({ code, out }).toEqual({ code: 0, out: "nothing to recover\n" });
    expect(resolve).not.toHaveBeenCalled();
  });

  it("refuses a recovery key offered beside a host-local credential, before the command's own unlock", async () => {
    const f = await fixture();
    // The resolver verifies its candidate by unlocking; the command's own unlock is the one that must not run.
    const unlock = vi.spyOn(custodyModule, "unlockExistingMasterReadOnly");
    const resolve = vi.spyOn(custodyCredentialModule, "resolveHostLocalBootCredential");
    let err = "";
    const code = await runHermesRecoverSave({ argv: ["recover-save", "--fortress", f.fortress],
      env: { HOME: f.home, SANCTUARY_RECOVERY_KEY: "recovery fixture value" },
      stdout: { write: () => { throw new Error("Refusal must not write stdout"); } }, stderr: { write: value => { err += String(value); return true; } } });
    expect(code).toBe(1);
    expect(err).toBe("A keychain item or stored passphrase already opens this fortress; unset SANCTUARY_RECOVERY_KEY. Nothing was changed.\n");
    expect(resolve).toHaveBeenCalledOnce();
    expect(unlock.mock.calls.some(call => "recoveryKey" in call[1])).toBe(false);
    // The single unlock is the resolver verifying the stored passphrase; the command added none.
    expect(unlock).toHaveBeenCalledTimes(1);
  });

  it("uses an environment recovery key when no host-local credential opens the fortress", async () => {
    const f = await fixture();
    vi.spyOn(custodyCredentialModule, "resolveHostLocalBootCredential")
      .mockResolvedValue({ kind: "fail-closed", message: "keychain locked fixture", report: {} as never });
    const unlock = vi.spyOn(custodyModule, "unlockExistingMasterReadOnly").mockRejectedValue(new Error("wrong recovery key fixture"));
    const code = await runHermesRecoverSave({ argv: ["recover-save", "--fortress", f.fortress],
      env: { HOME: f.home, SANCTUARY_RECOVERY_KEY: "recovery fixture value" }, stdout: { write: () => true }, stderr: { write: () => true } });
    expect(code).toBe(1);
    expect(unlock.mock.calls[0]![1]).toMatchObject({ recoveryKey: "recovery fixture value" });
  });

  it("refuses a virgin fortress without minting custody", async () => {
    const f = await fixture();
    vi.spyOn(custodyCredentialModule, "resolveHostLocalBootCredential").mockResolvedValue({ kind: "virgin" });
    const unlock = vi.spyOn(custodyModule, "unlockExistingMasterReadOnly");
    let err = "";
    const code = await runHermesRecoverSave({ argv: ["recover-save", "--fortress", f.fortress], env: { HOME: f.home },
      stdout: { write: () => true }, stderr: { write: value => { err += String(value); return true; } } });
    expect(code).toBe(1);
    expect(err).toBe("This fortress has no custody to open; nothing was changed.\n");
    expect(unlock).not.toHaveBeenCalled();
  });

  it.each(["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"])("over SSH (%s) with no explicit source refuses without asking the keychain", async name => {
    const f = await fixture();
    const resolve = vi.spyOn(custodyCredentialModule, "resolveHostLocalBootCredential");
    const unlock = vi.spyOn(custodyModule, "unlockExistingMasterReadOnly");
    let err = "";
    const code = await runHermesRecoverSave({ argv: ["recover-save", "--fortress", f.fortress], env: { HOME: f.home, [name]: "203.0.113.9 22" },
      stdout: { write: () => { throw new Error("Refusal must not write stdout"); } }, stderr: { write: value => { err += String(value); return true; } } });
    expect(code).toBe(1);
    expect(err).toContain("Over SSH, recover-save needs --passphrase, SANCTUARY_PASSPHRASE or SANCTUARY_RECOVERY_KEY");
    expect(err).toContain("run it at the Mac's own keyboard");
    expect(resolve).not.toHaveBeenCalled();
    expect(unlock).not.toHaveBeenCalled();
  });

  it.each(["passphrase", "recovery-key"] as const)("over SSH an explicit %s proceeds as before host-local custody, without asking the keychain", async kind => {
    const f = await fixture();
    const resolve = vi.spyOn(custodyCredentialModule, "resolveHostLocalBootCredential");
    // The recovery key arm stops at its unlock; reaching it with that key is the behavior under test.
    const unlock = kind === "recovery-key"
      ? vi.spyOn(custodyModule, "unlockExistingMasterReadOnly").mockRejectedValue(new Error("wrong recovery key fixture"))
      : vi.spyOn(custodyModule, "unlockExistingMasterReadOnly");
    let out = "";
    const code = await runHermesRecoverSave({
      argv: ["recover-save", "--fortress", f.fortress, ...(kind === "passphrase" ? ["--passphrase", PASS] : [])],
      env: { HOME: f.home, SSH_TTY: "/dev/ttys004", ...(kind === "recovery-key" ? { SANCTUARY_RECOVERY_KEY: "recovery fixture value" } : {}) },
      stdout: { write: value => { out += String(value); return true; } }, stderr: { write: () => true } });
    expect(resolve).not.toHaveBeenCalled();
    if (kind === "passphrase") {
      expect({ code, out }).toEqual({ code: 0, out: "nothing to recover\n" });
      expect(unlock.mock.calls[0]![1]).toMatchObject({ passphrase: PASS });
    } else {
      expect(code).toBe(1);
      expect(unlock).toHaveBeenCalledOnce();
      expect(unlock.mock.calls[0]![1]).toMatchObject({ recoveryKey: "recovery fixture value" });
    }
  });

  it.each([false, true])("asks the exclusive barrier for kernel admission (apply=%s)", async apply => {
    const f = await fixture();
    const barrier = vi.spyOn(lockModule, "withExclusiveMasterRotationBarrier");
    expect((await direct(f, apply)).code).toBe(0);
    expect(barrier.mock.calls[0]![4]).toEqual({ timeoutMs: 0, requireKernelAdmission: true });
  });

  it("refuses report while a live custody holder owns the fortress", async () => {
    const f = await fixture();
    const lease = await lockModule.acquireMasterWriteBarrier(f.storage, CUSTODY_WRITE_LOCK_NAMESPACE, MASTER_ROTATION_BARRIER_NAME);
    try {
      lease.assertHeld();
      expect(await direct(f, false)).toEqual({ code: 1, out: "", // One is admission refusal.
        err: "Recovery requires exclusive custody of the fortress; a live bridge or unavailable custody barrier prevents it.\n" });
      lease.assertHeld();
    } finally { await lease.release(); }
  });

  it("live bridge refuses report and apply with identical fortress hashes", async () => {
    const f = await fixture();
    const b = bridge(f);
    expect(await b.next()).toEqual({ type: "ready" });
    // The bridge is idle here: only its lifetime custody lease is held.
    const before = await hashes(f.fortress);
    for (const apply of [false, true]) {
      const result = await command(f, apply);
      expect(result.code).not.toBe(0);
      expect(result.err).toContain("exclusive custody");
      expect(await hashes(f.fortress)).toEqual(before);
    }
    await b.stop();
    expect(await audit(f)).toHaveLength(0);
  });

  it.each(["intent", "invalid-intent", "duplicate-chunk", "too-many-chunks", "chunk", "provenance", "document", "missing-chunk", "missing-provenance"])("unclassifiable %s refuses without mutation or audit", async damage => {
    const f = await fixture();
    await save(f, "target", SAVE_TEXT, "S3");
    const custody = await establishMaster({ storage: f.storage, passphrase: PASS });
    try {
      if (["invalid-intent", "duplicate-chunk", "too-many-chunks"].includes(damage)) {
        const store = new SdwWorkingStateStore({ storage: f.storage, masterKey: custody.masterKey, fortressId: fortressIdFromStoragePath(await realpath(f.fortress)) });
        const record = await store.get("tool", "hermes-insert-intent");
        if (record?.state.kind !== "task_checkpoint") throw new Error("missing checkpoint");
        const nextSteps = damage === "invalid-intent" ? ["doc.mem.agent-recovery.other"]
          : Array.from({ length: damage === "duplicate-chunk" ? record.state.next_steps!.length
            : Math.ceil(MAX_PUBLIC_FRAME_BYTES / DEFAULT_MAX_CHUNK_CHARS) + 1 }, () => record.state.kind === "task_checkpoint" ? record.state.next_steps![0]! : "");
        await store.put({ ...record, state: { ...record.state, next_steps: nextSteps } }, "system_generated");
      } else {
        const ns = damage === "intent" ? HERMES_INSERT_INTENT_NAMESPACE : SDW_DOCUMENT_CORPUS_NAMESPACE;
        const prefix = damage.includes("chunk") ? "chunk." : damage.includes("provenance") ? "prov." : "doc.";
        const key = damage === "intent" ? HERMES_INSERT_INTENT_KEY : (await f.storage.list(ns)).find(row => row.key.startsWith(prefix))!.key;
        if (damage.startsWith("missing")) await f.storage.delete(ns, key, true);
        else await writeFile(join(f.fortress, "state", ns, `${key}.enc`), "unreadable fixture");
      }
    } finally { await custody.masterWriteBarrier?.release(); custody.masterKey.fill(0); }
    const before = await hashes(f.fortress);
    for (const apply of [false, true]) {
      const result = await direct(f, apply);
      expect(result).toMatchObject({ code: 1, err: "The save could not be classified and nothing was changed.\n" });
      expect(await hashes(f.fortress)).toEqual(before);
    }
    expect(await audit(f)).toHaveLength(0);
  });

  it("audit failure after recovery is nonzero and does not reverse the action", async () => {
    const f = await fixture();
    await save(f, "target", SAVE_TEXT, "S3");
    const before = await hashes(join(f.fortress, "state", SDW_DOCUMENT_CORPUS_NAMESPACE));
    const spy = vi.spyOn(AuditLog.prototype, "appendCritical").mockRejectedValue(new Error("audit refused"));
    const result = await direct(f);
    spy.mockRestore();
    expect(result.code).toBe(1);
    expect(result.err).toContain("audit append");
    expect(await f.storage.read(HERMES_INSERT_INTENT_NAMESPACE, HERMES_INSERT_INTENT_KEY)).toBeNull();
    expect(await hashes(join(f.fortress, "state", SDW_DOCUMENT_CORPUS_NAMESPACE))).toEqual(before);
    const b = bridge(f);
    expect(await b.next()).toEqual({ type: "ready" });
    await b.stop();
  });

  it("requires fortress values by name and lists recover-save in hermes help", async () => {
    for (const argv of [["recover-save"], ["recover-save", "--fortress", "--json"]]) {
      let err = "";
      expect(await runHermesRecoverSave({ argv, stderr: { write: value => { err += String(value); return true; } } })).toBe(2);
      expect(err).toContain("--fortress");
    }
    const f = await fixture();
    expect(await command(f, false, ["hermes", "--help"])).toMatchObject({ code: 0, out: expect.stringContaining("hermes recover-save") });
    expect((await command(f, false, ["--help"])).out).toContain("hermes               recover-save");
    let out = "";
    expect(await runHermesRecoverSave({ argv: ["--help"], stdout: { write: value => { out += String(value); return true; } } })).toBe(0);
    expect(out).toContain("hermes recover-save");
  });
});

describe("Recovery fixture lifecycle witnesses", () => {
  // Darwin can refuse the owned-group signal with EPERM after the leader exits, which does not prove the grandchild
  // ended; cleanup then fails loudly rather than tolerate it, so this witness runs where the group signal is reliable.
  it.skipIf(process.platform === "darwin")("bounds teardown when an exited child's grandchild holds stderr open", async () => {
    const stack: Cleanup[] = [];
    // The grandchild acknowledges its inherited stderr before the direct child exits.
    const script = `
      const { spawn } = require("node:child_process");
      const grandchild = spawn(process.execPath, ["-e", ${JSON.stringify(`
        setInterval(() => undefined, ${CHILD_CLOSE_GRACE_MS});
        process.send("holding stderr");
      `)}], { stdio: ["ignore", "ignore", "inherit", "ipc"] });
      grandchild.once("message", () => process.stdout.write(${JSON.stringify("holding stderr\n")}, () => process.exit(0)));
    `;
    const child = spawn(process.execPath, ["-e", script], { detached: true, stdio: ["ignore", "pipe", "pipe"] });
    const directExit = new Promise<void>(resolve => { child.once("exit", () => resolve()); });
    let closed = false;
    child.once("close", () => { closed = true; });
    const observed = observe(child, stack);
    try {
      await within(directExit, WITNESS_DEADLINE_MS, "Planted child startup");
      expect(observed.stdout()).toBe("holding stderr\n");
      expect(closed).toBe(false);
      await within(runCleanups(stack), WITNESS_DEADLINE_MS, "Inherited stderr teardown");
      expect(closed).toBe(true);
      expect(child.stderr?.destroyed).toBe(true);
    } finally {
      // The same rescue runs against the old observer, so a failing witness leaves no live descendant.
      try { killOwnedGroup(child); } finally { destroyStdio(child); }
      await within(directExit, CHILD_EXIT_WAIT_MS, "Witness child exit");
    }
  });

  it("retains and reports the fixture path when a planted barrier rejection stops cleanup", async () => {
    const stack: Cleanup[] = [];
    const f = await fixture(false, stack);
    const namespace = f.storage.namespacePath(CUSTODY_WRITE_LOCK_NAMESPACE);
    try {
      // A real mode violation makes the production barrier reject even when tests run as root.
      await chmod(namespace, 0o750);
      const failure = await runCleanups(stack).catch(cause => cause);
      expect(failure).toBeInstanceOf(AggregateError);
      expect(existsSync(namespace), `Retained fixture ${f.root}`).toBe(true);
      expect(failure.message).toContain(f.root);
      expect((await stat(namespace)).isDirectory()).toBe(true);
      expect((await stat(f.root)).isDirectory()).toBe(true);
      expect(String(failure.errors[0].cause)).toContain("must be mode 0700");
    } finally {
      if (existsSync(namespace)) {
        await chmod(namespace, 0o700);
        await f.cleanup();
      }
    }
  });
});
