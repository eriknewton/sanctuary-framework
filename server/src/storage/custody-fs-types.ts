export interface CustodyModeCheck {
  /** Require the complete permission mode, masked to 0777, to match exactly. */
  exact?: number;
  /** Reject any group/other permission bit. Useful for key and token files. */
  rejectGroupOrOther?: boolean;
  /** Reject group/other write bits while allowing read/execute traversal. */
  rejectGroupOrOtherWrite?: boolean;
}

export interface DirectoryCustodyOptions {
  uid?: number;
  gid?: number;
  mode?: CustodyModeCheck;
}

export interface WriteFileCustodyOptions {
  /** Explicit system destination outside operator custody; the caller retains its system-path checks. */
  systemOwned?: true;
  /** Fortress writes verify the complete directory chain before any filesystem effect. */
  fortressBase?: string;
  /** Must match strictDurability in filesystem.ts and directory-capability-worker.ts. */
  strictDurability?: boolean;
  /** Existing held boundary through which strict directory barriers are repeated. */
  strictDirectoryBase?: string;
  mode: number;
  /**
   * Create the parent directory before writing. Defaults to true. Set false for
   * root-owned custody directories that must already exist.
   */
  createParent?: boolean;
  parentMode?: number;
  parent?: DirectoryCustodyOptions;
  /**
   * Called after the temp file is opened and chmod'ed but before any bytes are
   * written. Use only when custody has to be applied before secret bytes exist
   * on disk, e.g. root:wheel boot-token provisioning.
   */
  prepareTemp?: (tempPath: string) => void | Promise<void>;
  /** Root path writers hand this identity to the operator helper; capability lifecycle callers retain their existing owner contract. */
  owner?: { uid: number; gid: number };
  /** Declared containment base for owner writes. */
  ownerBase?: string;
  /**
   * Internal storage-backend capability: `path` and `ownerBase` are rooted at
   * a live `/dev/fd/<n>` or `/proc/self/fd/<n>` directory descriptor. The
   * descriptor, rather than a revalidated pathname, provides containment and
   * rename resistance. Callers outside FilesystemStorage must never set this.
   */
  stableDirectoryCapability?: boolean;
}
