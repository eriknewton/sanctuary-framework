export {
  MAX_MICROVM_AUTH_TOKEN_BYTES,
  MAX_MICROVM_IPC_FRAME_BYTES,
  MIN_MICROVM_AUTH_TOKEN_BYTES,
  MicrovmFrameAccumulator,
  buildMicrovmErrorResponse,
  buildMicrovmSuccessResponse,
  constantTimeTokenEquals,
  encodeMicrovmFrame,
  parseMicrovmRequestJson,
  roleAllowsMicrovmSyscall,
  type AccumulatorFeedOutcome,
  type MicrovmCallerRole,
  type MicrovmFrameErrorCode,
  type MicrovmIpcRequest,
  type MicrovmIpcResponse,
} from "./framing.js";

export {
  APPLE_VZ_HOST_CID,
  DEFAULT_MICROVM_VSOCK_PORT,
  GUEST_INTERNAL_UNIX_GATE_SOCKET,
  GUEST_RUNTIME_MOUNT_DIR,
  GUEST_STATIC_JAIL_PATH,
  RESERVED_RUNTIME_VIRTIOFS_TAG,
  buildGuestConfinementSpec,
  buildValidatedMicrovmLaunchPlan,
  validateVirtioFsSharePath,
  verifyPinnedArtifactFile,
  type MicrovmGuestConfinementSpec,
  type MicrovmLaunchPlanInput,
  type PinnedMicrovmArtifact,
  type ValidatedMicrovmLaunchPlan,
  type ValidatedVirtioFsMount,
  type VirtioFsMountInput,
} from "./guest-confinement.js";

export {
  DEFAULT_MICROVM_EGRESS_CONNECT_TIMEOUT_MS,
  bridgeMicrovmEgressTunnel,
  establishConnectEgressTunnel,
  evaluateAndAuditMicrovmEgress,
  type ConnectEgressSetupOutcome,
  type MicrovmEgressEvalContext,
  type MicrovmEgressEvalOutcome,
} from "./connect-tunnel.js";

export {
  MicrovmHostGateServer,
  assertSecureSocketPathAncestors,
  type MicrovmCustomSyscallHandler,
  type MicrovmHostGateOptions,
  type MicrovmPolicyReloadResult,
  type MicrovmRoleTokens,
  type MicrovmSignedPolicyHostGateOptions,
} from "./host-gate.js";

export {
  DEFAULT_MAX_MICROVM_AUDIT_BYTES,
  createDurableMicrovmJsonlAuditSink,
  readMicrovmRoleTokensFile,
  type CreateDurableMicrovmAuditSinkOptions,
  type DurableMicrovmAuditSink,
  type MicrovmPersistedPolicyFloor,
} from "./audit-sink.js";

export {
  MAX_MICROVM_MANIFEST_BYTES,
  MAX_MICROVM_RULE_FILE_BYTES,
  assertSecurePolicyDirectory,
  evaluateSignedMicrovmEgress,
  isBlockingMicrovmDisposition,
  isMicrovmRuleActiveAt,
  loadSignedMicrovmPolicyFromDirectory,
  ruleAppliesToMicrovmScope,
  type LoadSignedMicrovmPolicyOptions,
  type LoadedSignedMicrovmPolicy,
  type MicrovmAgentPolicyScope,
} from "./signed-policy.js";
