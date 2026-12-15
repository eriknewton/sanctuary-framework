export {
  MAX_MICROVM_IPC_FRAME_BYTES,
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
  GUEST_STATIC_JAIL_PATH,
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
  MicrovmHostGateServer,
  type MicrovmCustomSyscallHandler,
  type MicrovmHostGateOptions,
  type MicrovmRoleTokens,
} from "./host-gate.js";
