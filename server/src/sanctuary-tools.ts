/**
 * Sanctuary MCP Server — Bootstrap, Policy, Identity, and Human-Link Tools
 *
 * A collection of convenience tools that glue together existing Sanctuary
 * subsystems (identity, SHR, Verascore publishing, principal policy):
 *
 *   sanctuary/sanctuary_bootstrap              (Tier 1)
 *   sanctuary/sanctuary_policy_status          (Tier 1, a forced operator-approved read)
 *   sanctuary/sanctuary_export_identity_bundle (Tier 1)
 *   sanctuary/sanctuary_link_to_human          (unlisted: operator approval under the default policy)
 *   sanctuary/sanctuary_sign_challenge         (unlisted: operator approval under the default policy)
 *
 * Tier labels must match each tool's `description` below and the default
 * policy in `principal-policy/loader.ts` (`enforceForcedTiers(DEFAULT_POLICY)`);
 * an unlisted tool is Tier 2 on a first session and Tier 1 afterwards, so this
 * header names the approval, never a tier number, for those two.
 */

import type { ToolDefinition } from "./router.js";
import { toolResult } from "./router.js";
import type { IdentityManager } from "./cognitive/tools.js";
import type { AuditLog } from "./operational/audit-log.js";
import type { PrincipalPolicy } from "./principal-policy/types.js";
import type { SanctuaryConfig } from "./config.js";
import { sign as identitySign } from "./core/identity.js";

const PASSPHRASE_BACKUP_WARNING =
  "\u26a0\ufe0f  IMPORTANT: Your Sanctuary passphrase is the only way to decrypt your agent's state. " +
  "If lost, all encrypted data is unrecoverable by design. Back up your passphrase now " +
  "to a password manager, encrypted USB, or other secure location separate from this machine.";
import { derivePurposeKey } from "./core/key-derivation.js";
import { toBase64url } from "./core/encoding.js";
import { createIdentity } from "./core/identity.js";
import { assertAdmissibleIdentityLabel } from "./signing/reserved-label.js";

export interface SanctuaryToolsOptions {
  config: SanctuaryConfig;
  identityManager: IdentityManager;
  masterKey: Uint8Array;
  auditLog: AuditLog;
  policy: PrincipalPolicy;
  keyProtection: "passphrase" | "hardware-key" | "recovery-key";
}

/**
 * Validate a Verascore URL (HTTPS-only; must match configured host or a
 * known verascore.ai subdomain). Prevents SSRF.
 */
function validateVerascoreUrl(
  urlStr: string,
  configuredUrl: string
): { ok: true } | { ok: false; error: string } {
  const allowed = new Set([
    "verascore.ai",
    "www.verascore.ai",
    "api.verascore.ai",
  ]);
  try {
    allowed.add(new URL(configuredUrl).hostname);
  } catch {
    // ignore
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
    return { ok: true };
  } catch {
    return { ok: false, error: `Invalid Verascore URL: ${urlStr}` };
  }
}

export function createSanctuaryTools(
  opts: SanctuaryToolsOptions
): { tools: ToolDefinition[] } {
  const { config, identityManager, masterKey, auditLog, policy, keyProtection } = opts;
  const identityEncKey = derivePurposeKey(masterKey, "identity-encryption");

  const tools: ToolDefinition[] = [
    // ─── sanctuary_bootstrap ───────────────────────────────────────────
    {
      name: "sanctuary_bootstrap",
      description:
        "One-shot bootstrap for a new sovereign agent identity. " +
        "Generates an Ed25519 keypair, stores the encrypted identity, " +
        "and returns its DID and identity id. Tier 1: requires operator approval.",
      inputSchema: {
        type: "object",
        properties: {
          label: {
            type: "string",
            description: "Human-readable label for the new identity (default: 'sovereign-agent')",
          },
        },
      },
      handler: async (args) => {
        const label = (args.label as string) || "sovereign-agent";
        // Reserved role labels refuse new admission before key generation, storage or the bootstrap audit.
        assertAdmissibleIdentityLabel(label);
        // 1. Generate + persist new identity
        const { publicIdentity, storedIdentity } = createIdentity(
          label,
          identityEncKey,
          keyProtection
        );
        await identityManager.save(storedIdentity);

        await auditLog.append("l1", "sanctuary_bootstrap:identity_create", publicIdentity.identity_id, {
          label,
          did: publicIdentity.did,
        });

        return toolResult({
          did: publicIdentity.did,
          identity_id: publicIdentity.identity_id,
          published: false,
          passphrase_warning: PASSPHRASE_BACKUP_WARNING,
        });
      },
    },

    // ─── sanctuary_policy_status ───────────────────────────────────────
    {
      // Must match EVALUATE_ROUTE_TOOLS.policyStatus in server/src/agent-native/capabilities-catalog.ts.
      name: "sanctuary_policy_status",
      description:
        "Return active Principal Policy summary: explicit Tier 1 and Tier 3 operation " +
        "lists plus Tier 2 anomaly-detection configuration. Tier 2 is not exposed as " +
        "a named operation list." +
        " Tier 1 and non-relaxable: requires operator approval on every call.",
      inputSchema: {
        type: "object",
        properties: {},
      },
      handler: async () => {
        const tier1 = [...policy.tier1_always_approve].sort();
        const tier3 = [...policy.tier3_always_allow].sort();
        // Tier 2 is anomaly-gated: any operation not in tier1/tier3 effectively
        // sits here, but the gate architecture keys Tier 2 off baseline
        // anomaly detection rather than a named list. We surface the current
        // anomaly configuration so callers can reason about it.
        const tier2Config = policy.tier2_anomaly;

        void auditLog.append("l2", "sanctuary_policy_status", "system", {
          tier1_count: tier1.length,
          tier3_count: tier3.length,
        });

        return toolResult({
          tier1,
          tier2: [] as string[],
          tier3,
          tier2_anomaly_config: tier2Config,
          counts: {
            tier1: tier1.length,
            tier2: 0,
            tier3: tier3.length,
          },
          note:
            "Tier 2 is not a named list in Sanctuary — it is behavioral anomaly " +
            "detection applied to all operations. See tier2_anomaly_config.",
        });
      },
    },

    // ─── sanctuary_export_identity_bundle ──────────────────────────────
    {
      name: "sanctuary_export_identity_bundle",
      description:
        "Export a signed, portable identity bundle: { publicKey, did, attestations }. " +
        "The bundle is signed with the identity's Ed25519 key so a recipient can verify " +
        "authenticity against the public key. Private keys are never included. " +
        "Tier 1: requires operator approval, because the bundle leaves the local store.",
      inputSchema: {
        type: "object",
        properties: {
          identity_id: {
            type: "string",
            description: "Identity to export (defaults to primary identity).",
          },
          attestations: {
            type: "array",
            items: { type: "object" },
            description: "Optional list of attestation objects to include in the bundle.",
          },
        },
      },
      handler: async (args) => {
        const identityId = args.identity_id as string | undefined;
        const identity = identityId
          ? identityManager.get(identityId)
          : identityManager.getDefault();
        if (!identity) {
          return toolResult({
            error: "No identity found. Create one with identity_create first.",
          });
        }

        const attestations = (args.attestations as unknown[] | undefined) ?? [];

        const body = {
          format: "SANCTUARY_IDENTITY_BUNDLE_V1" as const,
          publicKey: identity.public_key,
          did: identity.did,
          identity_id: identity.identity_id,
          label: identity.label,
          key_type: identity.key_type,
          attestations,
          exported_at: new Date().toISOString(),
        };

        const bodyBytes = new TextEncoder().encode(JSON.stringify(body));
        let signatureB64: string;
        try {
          const sigBytes = identitySign(
            bodyBytes,
            identity.encrypted_private_key,
            identityEncKey
          );
          signatureB64 = toBase64url(sigBytes);
        } catch (err) {
          return toolResult({
            error: "Failed to sign identity bundle.",
            details: err instanceof Error ? err.message : String(err),
          });
        }

        await auditLog.appendCritical({
          layer: "l1",
          operation: "sanctuary_export_identity_bundle",
          identity_id: identity.identity_id,
          result: "success",
          details: {
            did: identity.did,
            attestation_count: attestations.length,
          },
        });

        return toolResult({
          bundle: body,
          signature: signatureB64,
          signed_by: identity.did,
        });
      },
    },

    // ─── sanctuary_link_to_human ───────────────────────────────────────
    {
      name: "sanctuary_link_to_human",
      description:
        "Trigger a Verascore magic-link login flow so a human principal can " +
        "authenticate and subsequently claim this agent's DID. The email is " +
        "sent by Verascore to the supplied address. This tool only initiates " +
        "the flow; it does not directly bind the DID." +
        " Requires operator approval under the default policy (not named in a policy tier; the gate's safe default).",
      inputSchema: {
        type: "object",
        properties: {
          email: {
            type: "string",
            description: "Email address of the human to link this agent to.",
          },
          verascore_url: {
            type: "string",
            description: "Verascore base URL. Defaults to server config.",
          },
        },
        required: ["email"],
      },
      handler: async (args) => {
        const email = args.email as string;
        const verascoreUrl =
          (args.verascore_url as string) || config.verascore.url || "https://verascore.ai";

        const urlCheck = validateVerascoreUrl(verascoreUrl, config.verascore.url);
        if (!urlCheck.ok) {
          return toolResult({ ok: false, error: urlCheck.error });
        }

        // Basic email shape validation (defense-in-depth — Verascore validates too)
        if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
          return toolResult({ ok: false, error: "Invalid email format." });
        }

        try {
          const response = await fetch(`${verascoreUrl.replace(/\/$/, "")}/api/auth/request`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ email }),
          });

          await response.json().catch(() => ({}));

          void auditLog.append("l4", "sanctuary_link_to_human", "system", {
            verascore_url: verascoreUrl,
            status: response.status,
            // Do not log the email to the audit trail — keep it local.
            email_domain: email.split("@")[1] ?? null,
          });

          // DELTA-08: redact target email from tool response so a
          // compromised agent cannot read back the email it sent to.
          return toolResult({
            ok: response.ok,
            message:
              "Check your email for a login link. After logging in, visit " +
              "verascore.ai to claim this agent's DID.",
            email_redacted: `***@${email.split("@")[1] ?? "***"}`,
            verascore_status: response.status,
          });
        } catch (err) {
          return toolResult({
            ok: false,
            error: `Failed to reach Verascore at ${verascoreUrl}: ${
              err instanceof Error ? err.message : String(err)
            }`,
          });
        }
      },
    },

    // ─── sanctuary_sign_challenge ──────────────────────────────────────
    {
      name: "sanctuary_sign_challenge",
      description:
        "Sign a domain-separated nonce with the agent's Ed25519 key. " +
        "Used in DID-ownership proof flows. The signed message is constructed as: " +
        "'sanctuary-sign-challenge-v1\\x00' + purpose + '\\x00' + nonce. " +
        "The verifier MUST reconstruct the same domain-prefixed message before " +
        "calling Ed25519 verify; a raw-nonce signature is NOT valid for this tool. " +
        "The `purpose` field binds the signature to a specific use case (e.g. " +
        "'verascore-claim') so a signature produced for one purpose cannot be " +
        "replayed against a different verifier." +
        " Requires operator approval under the default policy (not named in a policy tier; the gate's safe default).",
      inputSchema: {
        type: "object",
        properties: {
          nonce: {
            type: "string",
            description: "The nonce / challenge string to sign.",
          },
          purpose: {
            type: "string",
            description:
              "Domain-separation tag identifying what the signature will be used for " +
              "(e.g. 'verascore-claim'). Required. Max 128 chars, printable ASCII only.",
          },
          identity_id: {
            type: "string",
            description: "Identity to sign with (defaults to primary).",
          },
        },
        required: ["nonce", "purpose"],
      },
      handler: async (args) => {
        const nonce = args.nonce as string;
        const purpose = args.purpose as string;
        if (!nonce || nonce.length === 0) {
          return toolResult({ error: "nonce must be a non-empty string." });
        }
        if (nonce.length > 4096) {
          return toolResult({ error: "nonce exceeds maximum length (4096)." });
        }
        if (typeof purpose !== "string" || purpose.length === 0) {
          return toolResult({
            error: "purpose is required (domain-separation tag, e.g. 'verascore-claim').",
          });
        }
        if (purpose.length > 128) {
          return toolResult({ error: "purpose exceeds maximum length (128)." });
        }
        // Printable ASCII only; no NUL bytes (NUL is our separator).
        if (!/^[\x20-\x7E]+$/.test(purpose)) {
          return toolResult({
            error: "purpose must be printable ASCII only (no NUL, no non-ASCII).",
          });
        }

        const identityId = args.identity_id as string | undefined;
        const identity = identityId
          ? identityManager.get(identityId)
          : identityManager.getDefault();
        if (!identity) {
          return toolResult({
            error: "No identity found. Create one with identity_create first.",
          });
        }

        // Construct the domain-separated message:
        //   "sanctuary-sign-challenge-v1" || 0x00 || purpose || 0x00 || nonce
        const domainTag = "sanctuary-sign-challenge-v1";
        const enc = new TextEncoder();
        const tagBytes = enc.encode(domainTag);
        const purposeBytes = enc.encode(purpose);
        const nonceBytes = enc.encode(nonce);
        const sep = new Uint8Array([0x00]);
        const message = new Uint8Array(
          tagBytes.length + 1 + purposeBytes.length + 1 + nonceBytes.length
        );
        let offset = 0;
        message.set(tagBytes, offset); offset += tagBytes.length;
        message.set(sep, offset); offset += 1;
        message.set(purposeBytes, offset); offset += purposeBytes.length;
        message.set(sep, offset); offset += 1;
        message.set(nonceBytes, offset);

        let sigB64: string;
        try {
          const sig = identitySign(
            message,
            identity.encrypted_private_key,
            identityEncKey
          );
          sigB64 = toBase64url(sig);
        } catch (err) {
          return toolResult({
            error: "Failed to sign nonce.",
            details: err instanceof Error ? err.message : String(err),
          });
        }

        await auditLog.append("l1", "sanctuary_sign_challenge", identity.identity_id, {
          did: identity.did,
          nonce_len: nonce.length,
          purpose,
        });

        return toolResult({
          signature: sigB64,
          did: identity.did,
          public_key: identity.public_key,
          signed_by: identity.did,
          domain_tag: domainTag,
          purpose,
        });
      },
    },
  ];

  return { tools };
}
