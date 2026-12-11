import { resolve } from "node:path";
import { isPrivilegedFilesystemParent } from "./operator-fs-parent.js";

/** Root system writers accept only their named system directory; test overrides require a non-root process. */
export function requireSystemDirectory(path: string, expected: string): void {
  // A configured target never supplies its own authority for root filesystem changes.
  if (isPrivilegedFilesystemParent() && resolve(path) !== expected) throw new Error(`Root system custody refused at ${path}; use ${expected} for this service`);
}
