import { dispatchOperatorChange, isPrivilegedFilesystemParent, type OperatorChange, type OperatorIdentity } from "./operator-fs-parent.js";
import { performOperatorChange } from "./operator-fs-operations.js";

export { closeOperatorFilesystem, filesystemOperator, isPrivilegedFilesystemParent, useEmbeddedOperatorFilesystemWorker, OPERATOR_FILESYSTEM_WORKER_FLAG } from "./operator-fs-parent.js";
export type { OperatorChange, OperatorIdentity } from "./operator-fs-parent.js";

/** Apply a declared change as the operator. Root never executes the local operation branch. */
export async function operatorChange(change: OperatorChange, operator: OperatorIdentity): Promise<unknown> {
  if (isPrivilegedFilesystemParent()) return dispatchOperatorChange(change, operator);
  return performOperatorChange(change);
}
