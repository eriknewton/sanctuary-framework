import { type IncomingMessage, type ServerResponse } from "node:http";
import { SANCTUARY_VERSION as PKG_VERSION } from "../config.js";
import { logCaughtError } from "../http/error-envelope.js";
import type { SovereigntyProfileUpdate, UpstreamServer } from "../sovereignty-profile.js";
import { generateSystemPrompt } from "../system-prompt-generator.js";
import { generateFleetSwitcherHTML } from "./dashboard-html.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned settings handler; admission and lifetime remain with the channel. */
export function handleSovereigntyProfileGet(this: DashboardContext, res: ServerResponse): void {
  if (!this.profileStore) {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Sovereignty Profile not available" }));
    return;
  }

  try {
    const profile = this.profileStore.get();
    const prompt = generateSystemPrompt(profile);
    const federationPosture = { operator_cloud_nodes: 0, provider_in_trust_boundary: false, tee_attested: false };
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      profile,
      system_prompt: prompt,
      deployment_posture: {
        operator_cloud_nodes: federationPosture.operator_cloud_nodes,
        provider_in_trust_boundary: federationPosture.provider_in_trust_boundary,
        tee_attested: federationPosture.tee_attested,
        trust_boundary: federationPosture,
      },
    }));
  } catch {
    res.writeHead(500, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Failed to read sovereignty profile" }));
  }
}

/** Channel-owned settings handler; admission and lifetime remain with the channel. */
export function handleSovereigntyProfileUpdate(this: DashboardContext, req: IncomingMessage, res: ServerResponse): void {
  if (!this.profileStore) {
    res.writeHead(400, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Sovereignty Profile not available" }));
    return;
  }

  let body = "";
  let destroyed = false;
  req.on("data", (chunk: Buffer) => {
    body += chunk.toString();
    // Size limit: 16KB for profile updates
    if (body.length > 16384) {
      destroyed = true;
      res.writeHead(413, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Request body too large" }));
      req.destroy();
    }
  });
  req.on("end", async () => {
    if (destroyed) return;
    try {
      const updates: SovereigntyProfileUpdate = JSON.parse(body);
      const updated = await this.profileStore!.update(updates);
      const prompt = generateSystemPrompt(updated);
      const federationPosture = { operator_cloud_nodes: 0, provider_in_trust_boundary: false, tee_attested: false };
      const deploymentPosture = {
        operator_cloud_nodes: federationPosture.operator_cloud_nodes,
        provider_in_trust_boundary: federationPosture.provider_in_trust_boundary,
        tee_attested: federationPosture.tee_attested,
        trust_boundary: federationPosture,
      };

      // Audit log the dashboard-initiated change
      if (this.auditLog) {
        try {
          await this.auditLog.appendCritical({
            layer: "l2",
            operation: "sovereignty_profile_update_dashboard",
            identity_id: "dashboard",
            result: "success",
            details: {
              changes: updates,
              features_enabled: Object.entries(updated.features)
                .filter(([, v]) => v.enabled)
                .map(([k]) => k),
            },
          });
        } catch {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({
            error: "Audit persistence failed",
            profile_updated: true,
            audit_failed: true,
            profile: updated,
            system_prompt: prompt,
            deployment_posture: deploymentPosture,
          }));
          return;
        }
      }

      // Broadcast to SSE clients
      this.broadcastSSE("sovereignty-profile-update", {
        profile: updated,
        system_prompt: prompt,
        deployment_posture: deploymentPosture,
      });

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        profile: updated,
        system_prompt: prompt,
        deployment_posture: deploymentPosture,
      }));
    } catch {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid JSON body" }));
    }
  });
}

/** Channel-owned settings handler; admission and lifetime remain with the channel. */
export function handleProxyServers(this: DashboardContext, res: ServerResponse): void {
  const profile = this.profileStore?.get();
  const upstreamServers = profile?.upstream_servers ?? [];
  const clientStatus = this.clientManager?.getStatus() ?? [];

  // Merge config with live status
  const servers = upstreamServers.map(server => {
    const status = clientStatus.find(s => s.name === server.name);
    return {
      name: server.name,
      transport_type: server.transport.type,
      enabled: server.enabled,
      default_tier: server.default_tier,
      state: status?.state ?? "disconnected",
      tool_count: status?.tool_count ?? 0,
      error: status?.error,
      tool_overrides: server.tool_overrides ?? {},
    };
  });

  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ servers }));
}

/** Channel-owned settings handler; admission and lifetime remain with the channel. */
export function handleProxyServersUpdate(this: DashboardContext, req: IncomingMessage, res: ServerResponse): void {
  if (!this.profileStore) {
    res.writeHead(500, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Profile store not available" }));
    return;
  }

  let body = "";
  let destroyed = false;
  req.on("data", (chunk: Buffer) => {
    body += chunk.toString();
    if (body.length > 16384) {
      destroyed = true;
      res.writeHead(413, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Request body too large" }));
      req.destroy();
    }
  });
  req.on("end", async () => {
    if (destroyed) return;
    try {
      const { upstream_servers } = JSON.parse(body) as { upstream_servers: UpstreamServer[] };

      // Update profile with new server config
      const updated = await this.profileStore!.update({ upstream_servers });

      // Audit log the dashboard-initiated change
      if (this.auditLog) {
        try {
          await this.auditLog.appendCritical({
            layer: "l2",
            operation: "proxy_servers_update_dashboard",
            identity_id: "dashboard",
            result: "success",
            details: {
              server_count: upstream_servers.length,
              servers: upstream_servers.map(s => ({
                name: s.name,
                type: s.transport.type,
                enabled: s.enabled,
                tier: s.default_tier,
              })),
            },
          });
        } catch {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({
            error: "Audit persistence failed",
            profile_updated: true,
            audit_failed: true,
            servers: updated.upstream_servers ?? [],
          }));
          return;
        }
      }

      // Reconfigure client manager if available
      if (this.clientManager && updated.upstream_servers) {
        this.clientManager.configure(updated.upstream_servers).catch(() => {
          // Connection errors handled by client manager
        });
      }

      // Broadcast to SSE clients
      this.broadcastSSE("proxy-servers-update", {
        servers: updated.upstream_servers ?? [],
        timestamp: new Date().toISOString(),
      });

      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ upstream_servers: updated.upstream_servers ?? [] }));
    } catch (err) {
      // The surrounding try covers JSON.parse(body), profileStore.update(),
      // and broadcastSSE, so `err` can be a raw library/internal error
      // (SyntaxError carrying request fragments, a profile-store failure
      // carrying filesystem detail). Return a fixed safe message and keep
      // the real, redacted detail server-side for operators.
      logCaughtError(
        err,
        { route: "/api/proxy/servers", operation: "update_proxy_servers" },
        { status: 400 },
      );
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Invalid request" }));
    }
  });
}

/** Channel-owned settings handler; admission and lifetime remain with the channel. */
export function serveFleetSwitcher(this: DashboardContext, res: ServerResponse): void {
  const protocol = this.useTLS ? "https" : "http";
  res.writeHead(200, {
    "Content-Type": "text/html; charset=utf-8",
    "Cache-Control": "no-store",
  });
  res.end(generateFleetSwitcherHTML({
    serverVersion: PKG_VERSION,
    protocol,
    currentHost: this.config.host,
    currentPort: this.config.port,
  }));
}
