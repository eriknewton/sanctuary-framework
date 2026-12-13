#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { join } from "node:path";

const repoRoot = new URL("..", import.meta.url);
const failures = [];

const npmManifests = [
  {
    path: "server/package.json",
    sections: ["dependencies", "devDependencies"],
    lockfile: "server/package-lock.json",
  },
];

const exactNpmVersion = /^(?:\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?|npm:[^@]+@\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)$/;
const npmRangeChars = /^[~^><=*]|[|]|\s-\s|\sx\s|\sX\s|\s\*/;

function readJson(path) {
  return JSON.parse(readFileSync(join(repoRoot.pathname, path), "utf8"));
}

for (const manifestConfig of npmManifests) {
  const manifest = readJson(manifestConfig.path);
  const lockfile = readJson(manifestConfig.lockfile);
  const lockedRoot = lockfile.packages?.[""] ?? {};

  for (const section of manifestConfig.sections) {
    const deps = manifest[section] ?? {};
    const lockedDeps = lockedRoot[section] ?? {};

    for (const [name, spec] of Object.entries(deps)) {
      if (!exactNpmVersion.test(spec) || npmRangeChars.test(spec)) {
        failures.push(`${manifestConfig.path} ${section}.${name} is not exact: ${spec}`);
      }

      if (lockedDeps[name] !== spec) {
        failures.push(
          `${manifestConfig.lockfile} root ${section}.${name} (${lockedDeps[name] ?? "missing"}) does not match ${manifestConfig.path} (${spec})`,
        );
      }
    }
  }
}

// Native witness builds execute build scripts and proc-macros before packing, so their locked registry inputs are release trust inputs.
// Must match publish-on-tag and test-baseline-guard: both native profiles use cargo build --locked.
const nativeLock = readFileSync(join(repoRoot.pathname, "castle-wall-daemon/Cargo.lock"), "utf8");
for (const entry of nativeLock.split("[[package]]").slice(1)) {
  if (/^source\s*=/m.test(entry) && (!/^source = "registry\+https:\/\/github.com\/rust-lang\/crates.io-index"$/m.test(entry) || !/^checksum = "[a-f0-9]{64}"$/m.test(entry))) {
    failures.push("castle-wall-daemon/Cargo.lock contains an unpinned native build dependency");
  }
}

if (failures.length > 0) {
  console.error("Release dependency pin check failed:");
  for (const failure of failures) {
    console.error(`- ${failure}`);
  }
  process.exit(1);
}

console.log("Release dependency pin check passed.");
