import { absentFleetRoster, type FleetRoster } from "../principal-policy/fleet-roster.js";
import type { StorageBackend } from "../storage/interface.js";
/** Federation is no longer shipped; existing dashboard consumers receive an unavailable roster. */
export function buildWrapFleetRosterProvider(_params: { storage: StorageBackend; masterKey: Uint8Array }): () => Promise<FleetRoster> {
  return async () => absentFleetRoster();
}
