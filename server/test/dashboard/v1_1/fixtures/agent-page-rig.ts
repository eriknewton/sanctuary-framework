/**
 * Runs the v1.1 page script in a minimal DOM with the three clocks an agent's protection depends on held apart: the
 * browser's wall clock, its monotonic clock, and whatever server time the responses carry. Timers run on the monotonic
 * clock, as a browser's do, so `sleep` moves only the wall clock and leaves every timer and elapsed reading behind.
 */
import { createContext, runInContext } from "node:vm";

const MICROTASK_DRAIN = 100; // Finite promise drain; a boot read settles in well under this many turns.
const MAX_TIMER_FIRES = 10_000; // A page that rearms without progress fails the test instead of hanging it.

type Reply = (init?: RequestInit) => unknown;
export interface AgentPageOptions {
  script: string;
  fetch: (path: string, init?: RequestInit) => unknown;
  /** The browser's wall clock at boot, in epoch milliseconds. */
  wall: number;
  /** False models a browser without a monotonic clock. */
  monotonic?: boolean;
}

class PageElement {
  innerHTML = ""; textContent = ""; hidden = false; disabled = false; writes = 0;
  attrs: Record<string, string> = {};
  parentElement = null;
  classList = { add() {}, remove() {}, contains: () => false };
  setAttribute(name: string, value: string) { this.attrs[name] = String(value); }
  getAttribute(name: string) { return this.attrs[name] ?? null; }
  removeAttribute(name: string) { delete this.attrs[name]; }
  querySelector() { return null; }
  querySelectorAll() { return []; }
}

export const jsonReply = (body: unknown, status = 200) => ({ ok: status === 200, status, json: async () => body,
  body: new ReadableStream({ start(controller) { controller.enqueue(new TextEncoder().encode(JSON.stringify(body))); controller.close(); } }) });

const EMPTY = { data: { configured: false, surfaces: [], agents: [], items: [], traps: [], entries: [], policies: [], findings: [], rules: [], recommendations: [], messages: [] } };
/** A fetch over named replies; every other source answers empty, so only the named reads shape the page. */
export function replies(table: Record<string, Reply>) {
  return (path: string, init?: RequestInit) => Promise.resolve(table[path] ? table[path]!(init) : jsonReply(EMPTY));
}

export function bootAgentPage(options: AgentPageOptions) {
  let wall = options.wall, mono = 0, nextTimer = 1;
  const timers = new Map<number, { due: number; fn: () => void }>();
  class PageDate extends Date {
    constructor(...args: unknown[]) { if (args.length) super(...(args as [number])); else super(wall); }
    static override now() { return wall; }
  }
  const elements: Record<string, PageElement> = {};
  for (const id of ["main", "fortress", "sidebar-pills", "btn-lockdown", "agent-switcher-label", "agent-switcher-menu", "agent-switcher-options", "agent-switcher-trigger"]) elements[id] = new PageElement();
  const docListeners: Record<string, Array<(event: unknown) => void>> = {};
  const winListeners: Record<string, Array<() => void>> = {};
  const requests: string[] = [];
  const document = {
    hidden: false, visibilityState: "visible", activeElement: null,
    getElementById: (id: string) => elements[id] ?? (id === "dashboard-config" ? { textContent: JSON.stringify({ hubApiBase: "/api/hub" }) } : null),
    addEventListener: (name: string, fn: (event: unknown) => void) => { (docListeners[name] ??= []).push(fn); },
    querySelectorAll: () => [], documentElement: { setAttribute() {}, removeAttribute() {}, getAttribute: () => null },
  };
  const context = createContext({
    document, window: { addEventListener: (name: string, fn: () => void) => { (winListeners[name] ??= []).push(fn); } },
    location: { hash: "", search: "", origin: "http://fixture" }, sessionStorage: { getItem: () => null, setItem() {}, removeItem() {} },
    URLSearchParams, URL, AbortController, TextDecoder, Element: PageElement, HTMLInputElement: class extends PageElement {}, Date: PageDate,
    ...(options.monotonic === false ? {} : { performance: { now: () => mono } }),
    setTimeout: (fn: () => void, delay?: number) => { timers.set(nextTimer, { due: mono + Math.max(0, delay ?? 0), fn }); return nextTimer++; },
    clearTimeout: (id: number) => { timers.delete(id); }, setInterval: () => 0, clearInterval() {},
    EventSource: class { addEventListener() {} close() {} },
    fetch: (url: string, init?: RequestInit) => {
      const path = url.replace(/([?&])_t=[^&]*&?/, "$1").replace(/[?&]$/, "");
      requests.push(path);
      return options.fetch(path, init);
    },
  });
  runInContext(options.script, context);
  const settle = async () => { for (let i = 0; i < MICROTASK_DRAIN; i++) await Promise.resolve(); };
  // Values reach the page as data, in `given`, and are never written into the code it runs.
  const run = <T = unknown>(source: string, given: Record<string, unknown> = {}) => { context.given = given; return runInContext(source, context) as T; };
  return {
    run, settle, requests, elements, document, get wall() { return wall; },
    /** Awake time: both clocks move together and due timers fire in order. */
    async advance(ms: number) {
      const end = mono + ms;
      for (let fires = 0; ; fires++) {
        if (fires > MAX_TIMER_FIRES) throw new Error("page timers rearm without progress");
        const next = [...timers].filter(([, timer]) => timer.due <= end).sort((a, b) => a[1].due - b[1].due)[0];
        if (!next) break;
        timers.delete(next[0]);
        const step = Math.max(0, next[1].due - mono); mono += step; wall += step;
        next[1].fn(); await settle();
      }
      wall += end - mono; mono = end;
    },
    /** Sleep: the wall clock moves while timers and the monotonic clock stand still. */
    sleep(ms: number) { wall += ms; },
    wake(event: "focus" | "pageshow" | "visibilitychange") {
      for (const fn of (event === "visibilitychange" ? docListeners : winListeners)[event] ?? []) fn({});
    },
    show(route: string) { run("state.route = given.route; rerender()", { route }); return elements.main!.innerHTML; },
    get main() { return elements.main!.innerHTML; },
  };
}
export type AgentPage = ReturnType<typeof bootAgentPage>;

/** One agent's row in the Agents table, cut at the next row. */
export function agentTableRow(html: string, agentId: string) {
  const row = html.split("<tr>").find(part => part.includes("View reach") && part.includes(`data-agent-id="${agentId}"`));
  if (!row) throw new Error(`no table row for ${agentId}`);
  return row;
}
/** What the operator reads: tags out, entities back, runs of space collapsed. */
export function visibleText(html: string) {
  // Each piece after the first starts inside a tag, so only what follows that tag's end is text.
  const [first, ...rest] = html.replace(/<br>/g, " ").split("<");
  const text = [first, ...rest.map(piece => piece.slice(piece.indexOf(">") + 1))].join("");
  return text.replace(/&#039;/g, "'").replace(/&amp;/g, "&").replace(/\s+/g, " ").trim();
}
