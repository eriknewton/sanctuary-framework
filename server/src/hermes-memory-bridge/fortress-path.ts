import { lstat, realpath } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";

const STATE_FORTRESS_UNLOCKED = "state_FORTRESS_UNLOCKED";
const GROUP_OR_WORLD_WRITE_BITS = 0o022; // POSIX group and world write permission bits.
/** Shared grammar for bridge agent ids and dedicated fortress directory names. */
export const ID_GRAMMAR = /^[a-z0-9][a-z0-9-]{0,62}$/u;

/** Typed startup refusal shared by bridge boot and read-only vault validation. */
export class StartupRefusal extends Error {
  constructor(readonly state: string, message: string) {
    super(message);
    this.name = "HermesBridgeStartupRefusal";
  }
}


/** Validate ownership, permissions and isolation without creating or changing the vault. */
export async function canonicalHermesFortressPath(input: {
  readonly home: string | undefined;
  readonly fortressDir: string;
  readonly uid: number;
}): Promise<string> {
  const { home, fortressDir } = input;
  if (home === undefined || !isAbsolute(home)) {
    throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, "HOME must be absolute");
  }
  await assertOwnedNoSymlinkChain(home, fortressDir, input.uid);
  const defaultFortress = join(home, ".sanctuary");
  const realFortress = await realpath(fortressDir);
  const realDefault = await realpath(defaultFortress).catch(() => defaultFortress);
  if (isInsideOrEqual(realFortress, realDefault) || isInsideOrEqual(realDefault, realFortress)) {
    throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, "dedicated fortress path must be separate from the default fortress");
  }
  return realFortress;
}

async function assertOwnedNoSymlinkChain(home: string, target: string, uid: number): Promise<void> {
  const relativePath = relative(home, target);
  if (relativePath === "" || relativePath === ".." || relativePath.startsWith(`..${sep}`) || isAbsolute(relativePath)) {
    throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, "fortress path must be below HOME");
  }
  let current = home;
  const parts = relativePath.split(sep).filter(Boolean);
  for (const part of ["", ...parts]) {
    if (part !== "") current = join(current, part);
    const stats = await lstat(current).catch(() => {
      throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, `path component is missing: ${current}`);
    });
    if (stats.isSymbolicLink()) {
      throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, `path component is a symlink: ${current}`);
    }
    if (!stats.isDirectory()) throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, "fortress path component must be a directory");
    if (stats.uid !== uid) {
      throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, `path component has the wrong owner: ${current}`);
    }
    if ((stats.mode & GROUP_OR_WORLD_WRITE_BITS) !== 0) {
      throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, `path component is group or world writable: ${current}`);
    }
    if (current === target && (stats.mode & 0o777) !== 0o700) {
      throw new StartupRefusal(STATE_FORTRESS_UNLOCKED, `fortress directory mode must be 0700: ${current}`);
    }
  }
}

function isInsideOrEqual(path: string, parent: string): boolean {
  const rel = relative(parent, path);
  return rel === "" || (rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel));
}
