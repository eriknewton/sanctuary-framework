import type { IncomingMessage } from "node:http";

/**
 * Pull the bearer token from Authorization header only. Long-lived URL
 * query tokens are deliberately ignored; SSE uses short-lived sessions.
 */
export function extractToken(req: IncomingMessage, url: URL): string | null {
  const header = req.headers.authorization;
  if (header && header.startsWith("Bearer ")) {
    return header.slice(7).trim();
  }
  void url;
  return null;
}
