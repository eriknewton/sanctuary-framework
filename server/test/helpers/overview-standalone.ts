/** Production standalone boot and the exact served script, with page-only virtual time. */
import { afterEach, beforeEach, expect, vi } from "vitest";
import { createContext, runInContext } from "node:vm";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Server } from "node:net";
import { startStandaloneDashboard } from "../../src/dashboard-standalone.js";
import { establishMaster } from "../../src/core/master-custody.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { writePersistedLocalAgents } from "../../src/hub/agent-registry-persistence.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import * as configs from "../../src/wrap/config-reader.js";

export const SECOND = 1000;
export const ROUND = 30 * SECOND; // Operator freshness bound.
export const TOKEN = "overview-fixture-token";
const PASSPHRASE = "overview-fixture-passphrase";
let root: string;
let cleanups: Array<() => Promise<void>>;
let key: Uint8Array;
let detected = false;
/** Change the installed-harness fixture without replacing the production scan. */
export function setDetected(value: boolean) { detected = value; }
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "ov-")); cleanups = []; detected = false;
  vi.spyOn(configs, "detectAgentConfigWithDiagnostics").mockImplementation(async (platform) => ({
    config: detected && platform === "claude-code" ? { configPath: join(root, "agent.json"), platform, servers: [], rawConfig: {} } : null,
    pathsChecked: [], errors: [],
  }));
});
afterEach(async () => {
  const failures: unknown[] = [];
  try {
    for (const cleanup of cleanups.reverse()) {
      try { await cleanup(); } catch (error) { failures.push(error); }
    }
  } finally { key?.fill(0); vi.restoreAllMocks(); await rm(root, { recursive: true, force: true }); }
  if (failures.length) throw new AggregateError(failures, "Standalone fixture cleanup failed");
});
/** Boot the shipping standalone composition with isolated custody and optional persisted audit fixtures. */
export async function boot(seed?: (storage: FilesystemStorage, key: Uint8Array, statePath: string) => Promise<void>) {
  const fortress = join(root, "fortress");
  const storage = new FilesystemStorage(join(fortress, "state"));
  await mkdir(join(fortress, "state"), { recursive: true });
  const custody = await establishMaster({ storage, passphrase: PASSPHRASE,
    firstRun: { installMode: "headless", mintRecoveryKey: false }, storagePathHint: fortress });
  key = new Uint8Array(custody.masterKey);
  cleanups.push(async () => { await custody.masterWriteBarrier?.release(); custody.masterKey.fill(0); });
  await writePersistedLocalAgents(fortress, [{ version: "1.1", agent_id: "fixture-agent", identity_id: `fortress:${fortress}`, // Fixture observations follow completed custody writes.
    harness: "generic_mcp", model_provider: { vendor: "local", model_id: "fixture", runs_locally: true },
    policy_id: "fixture-policy", status: "active", budget_summary: { last_refreshed_at: new Date().toISOString() },
    last_activity_at: new Date().toISOString(), wrapped_at: new Date().toISOString(),
    capabilities: { can_pause: false, can_resume: false, can_restart: false, can_unwrap: false,
      can_lockdown: false, can_chat: false, can_change_template: false } }]);
  if (seed) await seed(storage, key, join(fortress, "state"));
  let stop!: () => Promise<void>;
  const dashboard = await startStandaloneDashboard({ storagePath: fortress, passphrase: PASSPHRASE,
    authToken: TOKEN, host: "127.0.0.1", port: 0, distressPort: 0,
    discoveryOptions: { root, home: root, env: {} },
    processLifecycle: { registerCleanup(cleanup) { stop = cleanup; cleanups.push(cleanup); return () => {}; } },
  });
  // Disable only the optional localhost bypass so every test exercises operator credentials.
  dashboard.setAutoAuthLocalhost(false);
  const address = (dashboard as unknown as { httpServer: Server }).httpServer.address();
  if (!address || typeof address === "string") throw new Error("No HTTP address");
  return { dashboard, stop, storage, key, base: `http://127.0.0.1:${address.port}`, audit: new AuditLog(storage, key) };
}
/** Execute the HTTP-served script with real HTTP reads and only the page clock replaced. */
export async function page(base: string, transform?: (path: string, body: string, now: number) => string) {
  const html = await (await fetch(base + "/", { headers: { Authorization: `Bearer ${TOKEN}` } })).text();
  const script = html.match(/<script type="module">([\s\S]*?)<\/script>/)?.[1];
  if (!script) throw new Error("Served page omitted client");
  const config = JSON.parse(html.match(/<script id="dashboard-config" type="application\/json">([\s\S]*?)<\/script>/)![1]);
  let now = Date.now(); let nextId = 0;
  const timers = new Map<number, { at: number; fn: () => void }>();
  const listeners: Record<string, Array<() => void>> = {};
  const main = { innerHTML: "", querySelector: () => null, querySelectorAll: () => [] };
  const rail = { innerHTML: "", querySelector: () => null, querySelectorAll: () => [] };
  const statuses: Array<{ path: string; status: number }> = [];
  const calls: string[] = [];
  const active = new Map<string, number>(); const peak = new Map<string, number>();
  const holds = new Map<string, Promise<void>>();
  const failures = new Set<string>();
  // HTTP/1.1 browsers admit six connections per origin, including the persistent event stream.
  const CONNECTION_LIMIT = 6;
  let connections = 0;
  const waiting: Array<() => void> = [];
  async function acquire() {
    if (connections >= CONNECTION_LIMIT) await new Promise<void>(resolve => waiting.push(resolve));
    else connections++;
  }
  function releaseConnection() { const next = waiting.shift(); if (next) next(); else connections--; }
  let stream: Stream;

  class PageDate extends Date { constructor(value?: string | number) { super(value ?? now); } static now() { return now; } }
  class Stream {
    static CONNECTING = 0; static OPEN = 1; readyState = Stream.CONNECTING; onopen?: () => void; onerror?: () => void;
    private ownsConnection = false;
    private listeners = new Map<string, Array<(frame: { data: string }) => void>>();
    constructor() {
      stream = this;
      void acquire().then(() => {
        if (this.readyState === 2) { releaseConnection(); return; }
        this.ownsConnection = true; this.readyState = Stream.OPEN; this.onopen?.();
      });
    }
    close() { this.readyState = 2; if (this.ownsConnection) { this.ownsConnection = false; releaseConnection(); } }
    addEventListener(event: string, fn: (frame: { data: string }) => void) {
      this.listeners.set(event, [...(this.listeners.get(event) ?? []), fn]);
    }
    emit(event: string, data: unknown) { this.listeners.get(event)?.forEach(fn => fn({ data: JSON.stringify(data) })); }
  }
  const document = { visibilityState: "visible", hidden: false,
    getElementById: (id: string) => id === "main" ? main : id === "fortress" ? rail : id === "dashboard-config" ? { textContent: JSON.stringify(config) } : null,
    addEventListener: (event: string, fn: () => void) => { (listeners[event] ??= []).push(fn); }, querySelectorAll: () => [],
    documentElement: { setAttribute() {}, removeAttribute() {} } };
  const context = createContext({ document, window: { addEventListener() {} },
    location: { hash: "", search: "", origin: base, host: new URL(base).host },
    sessionStorage: { getItem: () => TOKEN, setItem() {} }, URLSearchParams, URL, AbortController, TextDecoder,
    Date: PageDate, EventSource: Stream,
    setTimeout: (fn: () => void, delay = 0) => { const id = ++nextId; timers.set(id, { at: now + Math.max(0, delay), fn }); return id; },
    clearTimeout: (id: number) => timers.delete(id), setInterval: () => 0, clearInterval() {},
    fetch: async (url: string, init?: RequestInit) => {
      const parsed = new URL(url, base); parsed.searchParams.delete("_t"); parsed.searchParams.delete("session");
      const path = parsed.pathname + parsed.search;
      await acquire(); calls.push(path);
      active.set(path, (active.get(path) ?? 0) + 1); peak.set(path, Math.max(peak.get(path) ?? 0, active.get(path)!));
      try {
        if (holds.has(path)) await holds.get(path);
        if (failures.has(path) || failures.has("*")) throw new Error("fixture read unavailable");
        const response = await fetch(new URL(url, base), init);
        const body = await response.text(); statuses.push({ path, status: response.status });
        return new Response(transform ? transform(path, body, now) : body, { status: response.status, headers: response.headers });
      } finally { active.set(path, active.get(path)! - 1); releaseConnection(); }
    },
  });
  const read = (expression: string) => runInContext(expression, context);
  async function settle() {
    // Bound real HTTP settlement to two client deadlines, without advancing the page's clock.
    const deadline = Date.now() + 10 * SECOND;
    while (read("pendingPanels.size + trailingPanels.size") || waiting.length || [...active.values()].some(Boolean)) {
      if (Date.now() > deadline) throw new Error("HTTP reads did not settle");
      await new Promise(resolve => setTimeout(resolve, 5)); // Yield I/O in five-millisecond slices.
    }
    await new Promise(resolve => setTimeout(resolve, 0));
  }
  async function advance(ms: number, drain = true) {
    const end = now + ms;
    for (;;) {
      const due = [...timers].filter(([, timer]) => timer.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      now = Math.max(now, due[1].at); timers.delete(due[0]); due[1].fn();
      if (drain) await settle(); else for (let i = 0; i < 100; i++) await Promise.resolve(); // Bounded promise drain.
    }
    now = end;
  }
  runInContext(script, context); await settle();
  return { main, rail, read, statuses, calls, peak, advance, settle,
    emit(event: string, data: unknown = {}) { stream.emit(event, data); },
    reconnecting() { stream.readyState = Stream.CONNECTING; },
    reopen() { stream.readyState = Stream.OPEN; stream.onopen?.(); },
    streamError() { stream.onerror?.(); },
    fail(path: string, failed = true) { if (failed) failures.add(path); else failures.delete(path); },

    hold(promise?: Promise<void>, path = "/api/posture/home") { if (promise) holds.set(path, promise); else holds.delete(path); },
    jump(ms: number) { now += ms; },
    visibility(hidden: boolean) { document.hidden = hidden; document.visibilityState = hidden ? "hidden" : "visible"; listeners.visibilitychange.forEach(fn => fn()); },
  };
}

/** Observe the detached task's awaited audit calls through their real promise settlements. */
export function observeAuditIdle(h: Awaited<ReturnType<typeof boot>>) {
  const log = (h.dashboard as unknown as { auditLog: AuditLog }).auditLog;
  const query = vi.spyOn(log, "runEagerReads");
  const append = vi.spyOn(log, "append");
  return async () => {
    // Scan admission is synchronous; after HTTP settlement every admitted await is observable here.
    await vi.waitFor(() => {
      for (const spy of [query, append]) {
        expect(spy.mock.settledResults).toHaveLength(spy.mock.calls.length);
        expect(spy.mock.settledResults.every(result => result.type !== "incomplete")).toBe(true);
      }
    });
    // The task's continuation runs before this barrier returns, and durable writes must also have drained.
    await log.flush();
  };
}
/** Wait for the expected persisted scan rows before counting them. */
export async function scanRecords(h: Awaited<ReturnType<typeof boot>>, count: number) {
  await vi.waitFor(async () => expect((await h.audit.query({ operation_type: "posture_unwrapped_scan" })).total).toBe(count));
}
