import { CONTROL_CHARS, destinationIpOf } from "../castle-wall/export/map.js";
import {
  isLegacyMacOSAuditTokenHex,
  ruidFromMacOSAuditTokenHex,
} from "../castle-wall/subject-binding.js";

export interface BlockedHourRowContext {
  readonly ip?: string;
  readonly protocol?: string;
  readonly rule_id?: string;
  readonly uid?: number;
  readonly pid?: number;
}

const MAX_RULE_ID_CHARS = 128;
const MAX_IP_CHARS = 64;

function cleanShortText(value: unknown, maxChars: number): string | undefined {
  if (typeof value !== "string") return undefined;
  const cleaned = value.replace(CONTROL_CHARS, " ").trim().slice(0, maxChars);
  return cleaned.length > 0 ? cleaned : undefined;
}

/**
 * Decode word 5 (bytes 20..23, hex indices 40..48, little-endian uint32) of a
 * 32-byte macOS `audit_token_t` (`val[5]` = `pid`).
 */
export function pidFromMacOSAuditTokenHex(agentId: unknown): number | undefined {
  if (!isLegacyMacOSAuditTokenHex(agentId)) return undefined;
  const bytes = [
    Number.parseInt(agentId.slice(40, 42), 16),
    Number.parseInt(agentId.slice(42, 44), 16),
    Number.parseInt(agentId.slice(44, 46), 16),
    Number.parseInt(agentId.slice(46, 48), 16),
  ];
  if (bytes.some((b) => !Number.isInteger(b) || b < 0 || b > 255)) return undefined;
  const pid = ((bytes[0]! | (bytes[1]! << 8) | (bytes[2]! << 16) | (bytes[3]! << 24)) >>> 0);
  return pid > 0 && pid <= 0x7fffffff ? pid : undefined;
}

export function extractBlockedHourRowContext(
  details: Record<string, unknown> | undefined,
): BlockedHourRowContext {
  if (!details) return {};
  const ip = cleanShortText(destinationIpOf(details), MAX_IP_CHARS);
  const rawProto =
    typeof details.dest_protocol === "string"
      ? details.dest_protocol
      : typeof details.destination === "object" && details.destination !== null
        ? (details.destination as Record<string, unknown>).protocol
        : undefined;
  const protoLower = cleanShortText(rawProto, 12)?.toLowerCase();
  const protocol = protoLower === "tcp" || protoLower === "udp" || protoLower === "icmp" ? protoLower : undefined;
  const ruleId = cleanShortText(
    details.rule_id ?? details.rule_id_matched ?? details.matched_rule_id,
    MAX_RULE_ID_CHARS,
  );

  const rawAgentId =
    typeof details.agent_id === "string"
      ? details.agent_id
      : typeof details.agent === "object" && details.agent !== null
        ? (details.agent as Record<string, unknown>).id
        : undefined;
  const ruid = typeof rawAgentId === "string" ? ruidFromMacOSAuditTokenHex(rawAgentId) : null;
  const uid = ruid !== null && ruid >= 0 ? ruid : undefined;
  const pid = pidFromMacOSAuditTokenHex(rawAgentId);

  return {
    ...(ip !== undefined ? { ip } : {}),
    ...(protocol !== undefined ? { protocol } : {}),
    ...(ruleId !== undefined ? { rule_id: ruleId } : {}),
    ...(uid !== undefined ? { uid } : {}),
    ...(pid !== undefined ? { pid } : {}),
  };
}
