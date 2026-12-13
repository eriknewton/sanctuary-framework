/**
 * Canonical Verascore destination resolution and non-redirecting POST helper.
 *
 * Both the gate-time approval arguments (`verascoreSendApprovalArgs`) and the
 * outbound handler (`postToVerascore`) resolve through `verascoreSendUrl`, so
 * the destination host shown to the operator is the exact host that receives
 * the request.
 */

export const DEFAULT_VERASCORE_URL = "https://verascore.ai";

const KNOWN_VERASCORE_HOSTS = [
  "verascore.ai",
  "www.verascore.ai",
  "api.verascore.ai",
] as const;

/** The bare domain answers with a 307 to www; resolve straight to the answering host. */
const ANSWERING_HOSTS: Readonly<Record<string, string>> = {
  "verascore.ai": "www.verascore.ai",
};

/** Resolve the exact URL that both the approval card and outbound POST use. */
export function verascoreSendUrl(requested: URL): URL {
  const url = new URL(requested);
  if (url.protocol === "https:") {
    url.host = ANSWERING_HOSTS[url.host] ?? url.host;
  }
  return url;
}

/** Resolve the effective Verascore base URL from caller argument, server config, or default. */
export function effectiveVerascoreUrl(requested: unknown, configured: string | undefined): string {
  return (typeof requested === "string" && requested.length > 0 ? requested : undefined)
    || configured
    || DEFAULT_VERASCORE_URL;
}

/** Validate an HTTPS Verascore URL against known hosts plus any valid configured host. */
export function validateVerascoreUrl(
  urlStr: string,
  configuredUrl: string | undefined,
): { ok: true; host: string } | { ok: false; error: string } {
  const allowed = new Set<string>(KNOWN_VERASCORE_HOSTS);
  try {
    allowed.add(new URL(configuredUrl || DEFAULT_VERASCORE_URL).hostname);
  } catch {
    // Malformed configured URL adds no extra host.
  }
  try {
    const parsed = new URL(urlStr);
    if (parsed.protocol !== "https:") {
      return { ok: false, error: `Verascore URL must use HTTPS. Got: ${parsed.protocol}` };
    }
    if (!allowed.has(parsed.hostname)) {
      return {
        ok: false,
        error: `Verascore URL must point to a known Verascore host (${[...allowed].join(", ")}). Got: ${parsed.hostname}`,
      };
    }
    return { ok: true, host: verascoreSendUrl(parsed).host };
  } catch {
    return { ok: false, error: `Verascore URL is not a valid URL: ${urlStr}` };
  }
}

/** Gate-time arguments for an outbound Verascore call, attaching `destination_host` or throwing before hold. */
export function verascoreSendApprovalArgs(
  args: Record<string, unknown>,
  configuredUrl: string | undefined,
): Record<string, unknown> {
  const checked = validateVerascoreUrl(effectiveVerascoreUrl(args.verascore_url, configuredUrl), configuredUrl);
  if (!checked.ok) throw new Error(checked.error);
  return { ...args, destination_host: checked.host };
}

/** POST JSON to the resolved Verascore URL without following redirects. */
export async function postToVerascore(url: string, body: unknown): Promise<Response> {
  const response = await fetch(verascoreSendUrl(new URL(url)).href, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    redirect: "manual",
  });
  if (response.status >= 300 && response.status < 400) {
    throw new Error("the host answered with a redirect, which is not followed because the approval names one host");
  }
  return response;
}

const DESTINATION_NAMING_OPERATIONS: ReadonlySet<string> = new Set(["reputation_publish", "sanctuary_link_to_human"]);
const DESTINATION_SUMMARY_FIELDS = ["publish", "publish_to_verascore", "destination_host"] as const;

/** Extract only destination/publish metadata for non-Tier-1 holds on outbound Verascore operations. */
export function destinationHoldArgs(operation: string, args: Record<string, unknown>): Record<string, unknown> | undefined {
  if (!DESTINATION_NAMING_OPERATIONS.has(operation)) return undefined;
  return Object.fromEntries(DESTINATION_SUMMARY_FIELDS.filter((f) => args[f] !== undefined).map((f) => [f, args[f]]));
}
