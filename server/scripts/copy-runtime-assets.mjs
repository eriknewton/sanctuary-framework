/** Copy retained non-TypeScript runtime assets after bundling. */
import { cpSync, existsSync, mkdirSync, readFileSync, copyFileSync, readdirSync, unlinkSync, rmdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const __dirname = dirname(fileURLToPath(import.meta.url));

// Plugin-host reference plugins (slice S5): the first-party bundled plugins ship
// their binary + governance.yaml + rules as non-TS assets. tsup bundles the host
// loader into dist/index.js (flat), so the bundle dirs are copied to
// dist/reference-plugin/<name>/, which referenceBlocklistBundleDir() resolves.
const srcRefPlugins = join(__dirname, "..", "src", "substrate", "reference-plugin");
const distRefPlugins = join(__dirname, "..", "dist", "reference-plugin");
const REFERENCE_PLUGIN_BUNDLES = ["blocklist", "hosts-blocklist"];
mkdirSync(distRefPlugins, { recursive: true });
for (const name of REFERENCE_PLUGIN_BUNDLES) {
  const src = join(srcRefPlugins, name);
  if (!existsSync(src)) {
    console.warn(`copy-runtime-assets: skipping reference plugin ${name} (not found at ${src})`);
    continue;
  }
  const dest = join(distRefPlugins, name);
  cpSync(src, dest, { recursive: true });
  console.log(`copy-runtime-assets: reference-plugin ${name} -> dist/reference-plugin/${name}`);
}

// Must match HERMES_PLUGIN_FILES in src/wrap/hermes-posture.ts; read the sole manifest.
const postureSource = readFileSync(join(__dirname, "..", "src/wrap/hermes-posture.ts"), "utf8");
const pluginManifest = JSON.parse(postureSource.match(/export const HERMES_PLUGIN_FILES = (\[[^;]+\]) as const;/)[1]);
const distHermesPlugins = join(__dirname, "..", "dist", "hermes-plugin");
function clearPluginOutput(dir) {
  if (!existsSync(dir)) return;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) { clearPluginOutput(path); rmdirSync(path); }
    else unlinkSync(path);
  }
}
clearPluginOutput(distHermesPlugins);
for (const file of pluginManifest) {
  const target = join(distHermesPlugins, file);
  mkdirSync(dirname(target), { recursive: true });
  copyFileSync(join(__dirname, "../..", "hermes-plugin", file), target);
}
