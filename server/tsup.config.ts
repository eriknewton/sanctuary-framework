import { defineConfig } from "tsup";
import { build as buildNativeWorker } from "esbuild";
import { execFileSync } from "node:child_process";
import { readFile } from "node:fs/promises";

// Must match SANCTUARY_SOURCE_SHA_ENV in server/test/scripts/tsup-config-source-sha.test.ts.
const SANCTUARY_SOURCE_SHA_ENV = "SANCTUARY_SOURCE_SHA";
const SOURCE_SHA_BYTES = 20; // SHA-1 commit ids are 20 raw bytes.
const HEX_CHARS_PER_BYTE = 2;
const SOURCE_SHA_HEX_CHARS = SOURCE_SHA_BYTES * HEX_CHARS_PER_BYTE;
// Must match SOURCE_SHA_HEX_PATTERN in server/src/cli/install.ts, server/src/cli/castle-wall.ts,
// and server/scripts/build-castle-wall-runtime-manifest.mjs.
const SOURCE_SHA_HEX_PATTERN = new RegExp(`^[0-9a-f]{${SOURCE_SHA_HEX_CHARS}}$`);
const GIT_REV_PARSE_TIMEOUT_MS = 5_000; // 5_000 ms = 5 seconds for one local metadata read.

function requireSourceSha(value: string, source: string): string {
  // INVARIANT: sealed-app verification compares against this value, so a placeholder would make every field check refuse.
  if (!SOURCE_SHA_HEX_PATTERN.test(value)) {
    throw new Error(
      `${SANCTUARY_SOURCE_SHA_ENV} must be the exact ${SOURCE_SHA_HEX_CHARS}-hex source commit; ` +
        `${source} was missing or malformed.`,
    );
  }
  return value;
}

function resolveSourceSha(): string {
  const override = process.env[SANCTUARY_SOURCE_SHA_ENV];
  if (override !== undefined) {
    return requireSourceSha(override.trim(), SANCTUARY_SOURCE_SHA_ENV);
  }
  let gitSha: string;
  try {
    gitSha = execFileSync(
      "/usr/bin/git",
      ["rev-parse", "HEAD"],
      { encoding: "utf8", timeout: GIT_REV_PARSE_TIMEOUT_MS },
    ).trim();
  } catch {
    throw new Error(
      `${SANCTUARY_SOURCE_SHA_ENV} must be set to the exact ${SOURCE_SHA_HEX_CHARS}-hex source commit ` +
        "when git metadata is unavailable.",
    );
  }
  return requireSourceSha(gitSha, "git rev-parse HEAD");
}

const sourceSha = resolveSourceSha();
// The bundled liveness contract. Must match LIVENESS_CONTRACT_ARTIFACT in
// server/test/castle-wall/liveness/contract-bundle.test.ts. The shipped name
// carries a schema version, never a build number.
const LIVENESS_CONTRACT_ARTIFACT = "dist/liveness-contract.v1.mjs";

export default defineConfig({
  entry: {
    // Must match the file entries in scripts/sealed-cli-runtime-entries.mjs.
    index: "src/index.ts",
    "intelligence/index": "src/intelligence/index.ts",
    cli: "src/cli.ts",
    "linux-policy-sign": "src/cli/linux-policy-sign.ts",
    "verify-transparency": "src/transparency/offline-cli.ts",
    "response-worker": "src/proxy/response-worker.ts",
    // Must match start in src/storage/operator-fs-parent.ts and SEALED_CLI_RUNTIME_DIST_ENTRIES in scripts/sealed-cli-runtime-entries.mjs.
    "operator-fs-worker": "src/storage/operator-fs-worker.ts",
    "directory-capability-worker": "src/storage/directory-capability-worker.ts",
    // Must match resolveWorkerModule in src/local-recompile/worker-client.ts (built beside index.js).
    "local-recompile-worker": "src/local-recompile/worker-entry.ts",
  },
  format: ["esm", "cjs"],
  // `npm run build` runs this config twice, JavaScript first (--no-dts) and then types only
  // (--dts-only --no-clean). In one pass both hold their memory at once and peak near 7 GB, so an
  // 8 GB machine can kill the build; in two passes the measured peak is under 5 GB. The first pass
  // cleans dist/ and runs onSuccess; the second only adds the declaration files.
  // Must match sourceEntries in test/structure/runtime-dependencies.test.ts: this entry map emits declarations.
  dts: true,
  sourcemap: true,
  clean: true,
  target: "node22",
  splitting: false,
  treeshake: true,
  define: {
    // Must match the injected global declared in server/src/cli/install.ts.
    __SANCTUARY_SOURCE_SHA__: JSON.stringify(sourceSha),
  },
  // Must match BUNDLED_PACKAGES in test/structure/runtime-dependencies.test.ts; only these named bundles are exempt there.
  noExternal: ["@noble/curves", "@noble/hashes", "zod"],
  async onSuccess() {
    // must match operatorFilesystemRuntimeSource in src/storage/operator-fs-parent.ts.
    for (const format of ["esm", "cjs"] as const) {
      // Both shipped worker formats close their dependencies and use statically named Node builtins.
      await buildNativeWorker({
        entryPoints: ["src/storage/operator-fs-worker.ts"], outfile: `dist/operator-fs-worker.${format === "esm" ? "js" : "cjs"}`,
        bundle: true, platform: "node", format, target: "node22", packages: "bundle",
        ...(format === "cjs" ? { define: { "import.meta.url": "workerModuleUrl" } } : {}),
        banner: { js: format === "esm"
          ? "import { createRequire as runtimeRequire } from 'node:module'; const require = runtimeRequire(import.meta.url);"
          : "const workerModuleUrl = require('node:url').pathToFileURL(__filename).href;" },
      });
    }
    // The native worker has its own closed bundle because it is not an entrypoint of the frozen CLI runtime.
    // Must match custody.rs WORKER_BINARY and k1-release-closure.test.ts; the installed basename is signing-worker.cjs.
    await buildNativeWorker({
      entryPoints: ["src/signing/worker.ts"], outfile: "dist/k1/signing-worker.cjs",
      bundle: true, platform: "node", format: "cjs", target: "node22", packages: "bundle",
      plugins: [{
        name: "release-custody-observer-removal",
        setup(build) {
          // Release artifacts remove callback calls before bundling so no secret observer survives tree shaking.
          build.onLoad({filter: /[/\\]core[/\\]master-custody\.ts$/}, async args => {
            const source = await readFile(args.path, "utf8");
            const contents = source.replace(/^\s*opts\.__testObserveSecretBuffer\?\.\([^;]+;$/gm, "");
            return {contents, loader: "ts"};
          });
        },
      }],
    });
    // The shared liveness contract is its own closed, platform-neutral bundle beside the native worker, not a new entrypoint.
    await buildNativeWorker({
      entryPoints: ["src/castle-wall/liveness/contract.ts"], outfile: LIVENESS_CONTRACT_ARTIFACT,
      bundle: true, platform: "neutral", format: "esm", target: "es2022",
    });
  },
});
