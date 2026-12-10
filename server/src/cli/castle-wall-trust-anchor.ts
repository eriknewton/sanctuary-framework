import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { join } from "node:path";
import { readFile } from "node:fs/promises";
import { ED25519_PUBLIC_KEY_BYTES } from "../core/crypto-suite-registry.js";
import { HelperSignerClient, type ShimInvoker } from "../castle-wall/runtime/helper-signer.js";
import type { TrustAnchorVerdictObservation } from "../castle-wall/provision-state.js";
import { resolveSignerClientPath, type SignerClientPathContext } from "./castle-wall-signer-client-path.js";
import { resolveInstalledBootSignerClient } from "./castle-wall-boot-runtime.js";

export const CASTLE_GLOBAL_PINNED_PUBKEY_DIR = "/Library/Application Support/Sanctuary";
export const CASTLE_PINNED_PUBKEY = "castle-pinned-pubkey.bin";
export const CASTLE_GLOBAL_PINNED_PUBKEY_PATH = join(CASTLE_GLOBAL_PINNED_PUBKEY_DIR, CASTLE_PINNED_PUBKEY);
// Must match DEFAULT_TIMEOUT_MS in castle-wall/runtime/helper-signer.ts: ten seconds preserves the existing shim SIGKILL liveness bound.
export const TRUST_ANCHOR_QUERY_TIMEOUT_MS = 10_000;
export type GlobalPinObservation = Uint8Array | "none" | "unreadable";

/** Status and the dashboard use the same pin comparison and injected test runner. */
export interface TrustAnchorQueryOptions extends SignerClientPathContext {
  // Must match queryOptions in dashboard/trust-anchor-observer.ts because harness environment is not signer evidence.
  signerClientDiscovery?: "boot-runtime";
  env?: NodeJS.ProcessEnv;
  platform?: NodeJS.Platform;
  globalPinReader?: () => Promise<Uint8Array>;
  signerClientInvoke?: ShimInvoker;
}

/** Only ENOENT proves absence; malformed and inaccessible pins remain unknown. */
export async function readGlobalPinForStatus(options: TrustAnchorQueryOptions): Promise<GlobalPinObservation> {
  try {
    const key = await (options.globalPinReader ?? (() => readFile(CASTLE_GLOBAL_PINNED_PUBKEY_PATH)))();
    return key.length === ED25519_PUBLIC_KEY_BYTES ? key : "unreadable";
  } catch (error) {
    return error instanceof Error && "code" in error && error.code === "ENOENT" ? "none" : "unreadable";
  }
}

/** Compare this machine's pin with its live helper; status may also capture the pin for its diagnostic lines. */
export async function observeTrustAnchor(
  options: TrustAnchorQueryOptions,
  onPin?: (pin: GlobalPinObservation) => void,
): Promise<TrustAnchorVerdictObservation> {
  try {
    const pin = await readGlobalPinForStatus(options);
    onPin?.(pin);
    // No helper request is justified without a present machine-wide pin.
    if (pin === "none") return "unprovisioned";
    if (pin === "unreadable") return "unknown";
    const env = options.env ?? process.env;
    // Dashboards accept only the installed boot service's verified signer; the status branch's resolver precedence must match resolveSignerClientPath in cli/castle-wall-signer-client-path.ts.
    const path = options.signerClientDiscovery === "boot-runtime"
      // An injected invoker supplies fixture replies without inspecting or executing any host client.
      ? options.signerClientInvoke ? undefined : await resolveInstalledBootSignerClient(async (cmd, args) => {
        const { stdout, stderr } = await promisify(execFile)(cmd, args, {
          timeout: TRUST_ANCHOR_QUERY_TIMEOUT_MS, killSignal: "SIGKILL", encoding: "utf8",
        });
        return { code: 0, stdout, stderr };
      })
      : await resolveSignerClientPath(env, options.platform ?? process.platform, options);
    // Without a resolved helper there is no authoritative key to compare.
    if (!path && !options.signerClientInvoke) return "unknown";
    const client = new HelperSignerClient({
      clientBinaryPath: path ?? "castle-wall-signer-client",
      timeoutMs: TRUST_ANCHOR_QUERY_TIMEOUT_MS,
      env,
      ...(options.signerClientInvoke ? { invoke: options.signerClientInvoke } : {}),
    });
    const startedAt = performance.now();
    // The helper may create its key on this request, which cannot yield consistent without matching the already-present machine-wide pin.
    const helperKey = await client.getPublicKey();
    // A late reply cannot establish consistency even when an injected runner ignores the subprocess deadline.
    if (performance.now() - startedAt >= TRUST_ANCHOR_QUERY_TIMEOUT_MS) return "unknown";
    // Consistent means the pin equals the client reply, sourced from the verified signer of the installed root boot runtime for dashboards or the status caller's selected client.
    return Buffer.from(pin).equals(Buffer.from(helperKey)) ? "consistent" : "broken";
  } catch {
    return "unknown";
  }
}
