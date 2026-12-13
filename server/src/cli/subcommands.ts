export const TOP_LEVEL_SUBCOMMANDS = [
  "agent",
  "agents",
  "audit",
  "audit-chain",
  "castle-wall",
  "check-updates",
  "completion",
  "cortex-export",
  "dashboard",
  "distress",
  "doctor", // must match EVALUATE_CLI_GUIDANCE.verify in server/src/agent-native/capabilities-catalog.ts
  "export-passphrase",
  "generate",
  "hermes-memory-client",
  "hermes-memory-bridge",
  "identity",
  "inbox",
  "init",
  "install",
  "liveness-probe",
  "memory_provenance_mark_bad_signer",
  "memory_provenance_clear_bad_signer",
  "memory_provenance_prune_signers",
  "memory_emit",
  "memory_ingest",
  "memory_transcode",
  "memory_transcode_restore",
  "plugin",
  "protect",
  "reset-passphrase",
  "restore-attest",
  "rotate-master",
  "sdw-owner",
  "secrets",
  "session-binding",
  "state_disclose_unattributed",
  "status",
  "task",
  "uninstall", // must match EVALUATE_CLI_GUIDANCE.uninstall in server/src/agent-native/capabilities-catalog.ts
  "verify-release", // must match the dispatch block in server/src/cli.ts and runVerifyReleaseCommand in cli/verify-release.ts
  "wrap",
] as const;

/** Dashboard service verbs; must match isDashboardServiceVerb in dashboard-service.ts. */
export const DASHBOARD_SERVICE_VERBS = ["install-service", "service-status", "uninstall-service", "rotate-token", "unlock"] as const;
/** One of the public per-user dashboard lifecycle commands. */
export type DashboardServiceVerb = typeof DASHBOARD_SERVICE_VERBS[number];
