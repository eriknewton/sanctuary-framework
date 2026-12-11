export type CrossProcessLockErrorKind =
  | "capability"
  // A malformed or substituted scaffold is evidence of tampering, never environmental loss.
  | "scaffold-integrity"
  | "contention"
  | "holder-lost"
  | "operation_aborted"
  | "poisoned"
  | "io";

export class CrossProcessLockError extends Error {
  readonly kind: CrossProcessLockErrorKind;
  /** Local refusal classification; omitted from ordinary error serialization. */
  declare readonly diagnosticReason?: "probe-unknown" | "reaper-deadline";
  constructor(message: string, kind: CrossProcessLockErrorKind = "io", options?: ErrorOptions & {
    diagnosticReason?: CrossProcessLockError["diagnosticReason"];
  }) {
    super(message, options);
    this.name = "CrossProcessLockError";
    this.kind = kind;
    // Keep path-free diagnostic metadata out of existing enumerable error surfaces.
    if (options?.diagnosticReason !== undefined) {
      Object.defineProperty(this, "diagnosticReason", { value: options.diagnosticReason });
    }
  }
}
