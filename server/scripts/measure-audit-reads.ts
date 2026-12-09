/** Hand-run full byte-pass measurement from server/: npx tsx scripts/measure-audit-reads.ts <label>. */
import { mkdtemp, mkdir, writeFile, rm, readFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import { pbkdf2 } from "node:crypto";
import { promisify } from "node:util";
import { AuditLog } from "../src/operational/audit-log.js";
import { FilesystemStorage } from "../src/storage/filesystem.js";
import type { StorageBackend, StorageEntryMeta } from "../src/storage/interface.js";
import { MEASURE_CONFIG, MEASURE_MASTER_KEY, measureEntry } from "./measure-audit-append.js";

const COUNT = 26_000; // Approximately 100 MiB at four KiB per persisted envelope.
// Two samples per listed record cover ordinary probe volume; longer runs evict the oldest sample.
const PROBE_SAMPLE_CAP = COUNT * 2;
const WARM_PASSES = 5; // Five append-separated observations expose warm-pass variance.
const PADDING = "x".repeat(1_850); // Double base64 expansion plus envelope overhead gives about four KiB.
const root = await mkdtemp(join(tmpdir(), "audit-reads-"));
try {
  const path = join(root, "state");
  const storage = new FilesystemStorage(path);
  let tail: StorageEntryMeta | undefined;
  const created = new Set<string>();
  const generatorStorage: StorageBackend = {
    async write(namespace, key, data) {
      if (!/^[\w-]+$/.test(namespace) || !/^[\w-]+$/.test(key)) throw new Error("unexpected fixture key");
      if (!created.has(namespace)) { await mkdir(join(path, namespace), { recursive: true, mode: 0o700 }); created.add(namespace); }
      await writeFile(join(path, namespace, `${key}.enc`), data, { mode: 0o600 });
      if (namespace === "_audit") tail = { namespace, key, size_bytes: data.length, modified_at: new Date().toISOString() };
    },
    read: storage.read.bind(storage), delete: storage.delete.bind(storage),
    exists: storage.exists.bind(storage), totalSize: storage.totalSize.bind(storage),
    async list(namespace, prefix) {
      if (namespace !== "_audit") return storage.list(namespace, prefix);
      return tail && (!prefix || tail.key.startsWith(prefix)) ? [tail] : [];
    },
    async listKeys(namespace, prefix) { return (await this.list(namespace, prefix)).map(meta => meta.key); },
  };
  const generator = new AuditLog(generatorStorage, MEASURE_MASTER_KEY, MEASURE_CONFIG);
  for (let index = 0; index < COUNT; index++) await generator.appendCritical(measureEntry(index, PADDING));
  const reader = new AuditLog(storage, MEASURE_MASTER_KEY, { readOnly: true, checkpointSigner: async () => null });
  const histogram = monitorEventLoopDelay({ resolution: 10 }); // Ten milliseconds resolves panel-scale stalls.
  const samples: unknown[] = [];
  const probeFile = join(root, "probe"); await writeFile(probeFile, "unrelated work");
  const kdf = promisify(pbkdf2);
  for (let pass = 0; pass <= WARM_PASSES; pass++) {
    if (pass) await generator.appendCritical(measureEntry(COUNT + pass, PADDING));
    let running = true;
    const fsMs: number[] = [], kdfMs: number[] = [];
    // One request of each kind at a time measures competing libuv work without an unbounded queue.
    const probe = async (work: () => Promise<unknown>, times: number[]) => {
      // Overwriting the oldest slot keeps the cap free of array moves that would tax only the longer pass.
      for (let count = 0; running; count++) { const began = performance.now(); await work();
        times[count % PROBE_SAMPLE_CAP] = performance.now() - began; }
    };
    histogram.reset(); histogram.enable();
    // Ten thousand KDF rounds give a few milliseconds of competing pool work; 32 bytes is one SHA-256 output.
    const probes = [probe(() => readFile(probeFile), fsMs), probe(() => kdf("fixture", "salt", 10_000, 32, "sha256"), kdfMs)];
    const start = performance.now();
    let ms: number;
    try {
      // Invoke the complete production pass directly so timing excludes the unchanged interval gate.
      await (reader as unknown as { loadPersistedEntries(): Promise<void> }).loadPersistedEntries();
    } finally {
      ms = performance.now() - start; running = false;
      await Promise.all(probes); histogram.disable();
    }
    const findings = (reader as unknown as { integrityFindings: unknown[] }).integrityFindings;
    if (findings.length) throw new Error(JSON.stringify(findings));
    const summary = (values: number[]) => { values.sort((a, b) => a - b); return { count: values.length, p95_ms: values[Math.floor(values.length * 0.95)], max_ms: values.at(-1) }; };
    samples.push({ pass, ms, loop_max_ms: histogram.max / 1e6, filesystem: summary(fsMs), pbkdf2: summary(kdfMs) });
  }
  console.log(JSON.stringify({ label: process.argv[2] ?? "candidate", records: COUNT, record_bytes: tail?.size_bytes,
    node: process.version, platform: process.platform, libuv_pool: process.env.UV_THREADPOOL_SIZE ?? "default (4)", samples }, null, 2));
} finally { await rm(root, { recursive: true, force: true }); }
