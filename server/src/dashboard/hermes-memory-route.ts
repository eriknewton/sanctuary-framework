import { createHermesMemoryDashboardReader, type HermesMemoryDashboardOptions } from "../hermes-memory-bridge/dashboard-activity-reader.js";
import type { ServerResponse } from "node:http";
import { isHermesMemoryPostureReadRoute, type HermesMemoryDashboardReader } from "../hermes-memory-bridge/dashboard-activity-contract.js";

/** Called only after operator credential admission; HEAD performs the same read but emits no body. */
export async function handleHermesMemoryRead(reader: HermesMemoryDashboardReader | undefined,
  res: ServerResponse, url: URL, method: string): Promise<boolean> {
  if (!isHermesMemoryPostureReadRoute(method, url.pathname)) return false;
  if (!reader) throw new Error("Hermes memory reader was not wired");
  const body = await reader.read({ manualRetry: url.searchParams.get("retry") === "1" });
  res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
  res.end(method === "HEAD" ? undefined : JSON.stringify(body));
  return true;
}

const readers = new WeakMap<object, HermesMemoryDashboardReader>();
/** API deps are rebuilt per request; bind custody latches to the server-owned read-flight map instead. */
export function hermesMemoryReaderFor(owner: object, options: HermesMemoryDashboardOptions): HermesMemoryDashboardReader {
  let reader = readers.get(owner);
  if (!reader) { reader = createHermesMemoryDashboardReader(options); readers.set(owner, reader); }
  return reader;
}
