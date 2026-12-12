// fail-before-exempt: simplification: Wave 1A feature museum excision
/** Every retained dashboard route renders and maps to a visible rail destination. */
import { describe, expect, it } from "vitest";
import { createContext, runInContext } from "node:vm";
import { getClientScript } from "../../../src/dashboard/v1_1/client.js";
import { renderDashboardV11Html } from "../../../src/dashboard/v1_1/html.js";

// The thirteen route ids that shipped before the slice 2 rail.
const RETAINED_ROUTE_IDS = [
  "posture", "agents", "policy", "activity", "health", "privacy", "exit-drill",
];
// The hash ids the slice 2 rail adds, and Machines (slice 2b), which moved
// from the /fleet page link to a shell screen.
const RAIL_ROUTE_IDS = ["approvals", "machines", "enforcement", "settings"];
// Reached by clicking an agent, never from the rail; walked so it cannot rot.
const INTERNAL_ROUTE_IDS = ["agent-detail"];

function clientInMinimalDom() {
  const main = { innerHTML: "", querySelector: () => null, querySelectorAll: () => [] };
  const fortress = { innerHTML: "" };
  const appClasses = new Set<string>();
  const app = {
    setAttribute() {},
    classList: { add: (c: string) => appClasses.add(c), remove: (c: string) => appClasses.delete(c) },
  };
  const pending = () => new Promise<never>(() => {});
  const context = createContext({
    document: {
      getElementById: (id: string) => (id === "main" ? main : id === "fortress" ? fortress : id === "app" ? app : id === "dashboard-config" ? { textContent: "{}" } : null),
      addEventListener() {}, querySelectorAll: () => [],
      documentElement: { setAttribute() {}, removeAttribute() {} },
    },
    window: { addEventListener() {} }, location: { hash: "", search: "", origin: "http://fixture" },
    sessionStorage: { getItem: () => null }, URLSearchParams, URL, AbortController, Date,
    Element: class {}, setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {},
    EventSource: class { addEventListener() {} close() {} },
    // Reads never settle: every screen renders its honest not-loaded state.
    fetch: pending,
  });
  runInContext(getClientScript(), context);
  return { main, context, appClasses };
}

describe("slice 2 shell route walk", () => {
  it.each([...RETAINED_ROUTE_IDS, ...RAIL_ROUTE_IDS, ...INTERNAL_ROUTE_IDS])(
    "#%s resolves to a renderer in the client's route switch",
    (id) => {
      const { main, context } = clientInMinimalDom();
      runInContext(`state.route = ${JSON.stringify(id)}; renderMain();`, context);
      expect(main.innerHTML.length).toBeGreaterThan(0);
      expect(main.innerHTML).not.toContain("Route not found.");
    },
  );

  // The fortress column (the queue and ambient posture beside the concierge)
  // shows only beside Talk's full page; every other route is route-full, so
  // sibling screens (the Settings tabs among them) never re-open it.
  it.each([...RETAINED_ROUTE_IDS, ...RAIL_ROUTE_IDS, ...INTERNAL_ROUTE_IDS])(
    "#%s uses the full route width",
    (id) => {
      const { context, appClasses } = clientInMinimalDom();
      runInContext(`setRoute(${JSON.stringify(id)});`, context);
      expect(appClasses.has("route-full")).toBe(true);
    },
  );

  // Retargeted (slice 2b): six new ids, Machines among them.
  it("walks every retained route exactly once", () => {
    expect(RETAINED_ROUTE_IDS).toHaveLength(7);
    expect(RAIL_ROUTE_IDS).toHaveLength(4);
    expect(new Set([...RETAINED_ROUTE_IDS, ...RAIL_ROUTE_IDS]).size).toBe(11);
  });

  it("every folded route lights a rail item that the rendered rail carries", () => {
    const html = renderDashboardV11Html({ embedClient: false });
    const nav = html.match(/<nav id="sidebar-nav"[^>]*>([\s\S]*?)<\/nav>/)![1]!;
    const railIds = [...nav.matchAll(/data-route="([^"]+)"/g)].map((m) => m[1]);
    const { context } = clientInMinimalDom();
    const parents = runInContext("ROUTE_RAIL_PARENT", context) as Record<string, string | null>;
    for (const id of [...RETAINED_ROUTE_IDS, ...RAIL_ROUTE_IDS, ...INTERNAL_ROUTE_IDS]) {
      expect(Object.prototype.hasOwnProperty.call(parents, id), id).toBe(true);
      const parent = parents[id];
      expect(railIds, id).toContain(parent);
    }
  });

  it("the rail contains the retained destinations and Settings under Configure", () => {
    const html = renderDashboardV11Html({ embedClient: false });
    const nav = html.match(/<nav id="sidebar-nav"[^>]*>([\s\S]*?)<\/nav>/)![1]!;
    const entries = [...nav.matchAll(/<a href="([^"]+)"[^>]*>[\s\S]*?<span class="rail-label">([^<]+)<\/span>|<div class="nav-group-label">([^<]+)<\/div>/g)]
      .map((m) => (m[3] ? `group:${m[3]}` : `${m[2]} ${m[1]}`));
    expect(entries).toEqual([
      "Overview #posture",
      "Approvals #approvals",
      "Agents #agents",
      // Retargeted (slice 2b): Machines is a shell screen, not the /fleet link.
      "Machines #machines",
      "Enforcement #enforcement",
      "Evidence #activity",
      "Policies #policy",
      "group:Configure",
      "Settings #settings",
    ]);
    // Nothing else is a rail destination: every link in the nav is one of the eight.
    expect([...nav.matchAll(/<a /g)]).toHaveLength(8);
  });
});
