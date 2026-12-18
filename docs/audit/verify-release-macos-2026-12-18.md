---
title: Release verification record, 2026-12-18 (sanctuary verify-release on macOS arm64 for v1.9.2)
date: 2026-12-18
author: Erik Newton
status: drill-evidence
severity: release-integrity evidence
scope: end-to-end cryptographic verification of published @sanctuary-framework/mcp-server@1.9.2 against npm registry provenance, Sigstore Rekor transparency log, and GitHub Release Ed25519 manifest on Apple Silicon macOS
---

# Release verification record (`sanctuary verify-release`), 2026-12-18

**Purpose.** Record positive end-to-end execution of `sanctuary verify-release` on a physical Apple Silicon Mac against the live public `v1.9.2` stable release published to npm `latest` through GitHub Actions OIDC Trusted Publishing (`publish-on-tag.yml`), alongside SHA-256 verification of the notarized `Sanctuary-CastleWall.app.zip` attached to GitHub Release `v1.9.2`.

## Platform and artifact

| Item | Value |
|---|---|
| Host | Physical Apple Silicon Mac mini (`arm64`), macOS `26.6.2`, Node.js `v26.4.0` |
| Package verified | `@sanctuary-framework/mcp-server@1.9.2` (`npm` `latest` dist-tag) |
| Immutable git tag | `refs/tags/v1.9.2` -> `ea1d85f8db02fbcccf42de9859ac606eb2f581b8` |
| Tarball SHA-256 | `9f571066c6027703c6fcfc1ac8025b18f3ca63cab4510cbfc82f519f5a3562a6` |
| Tarball SHA-1 (`npm` shasum) | `4758eaff4e95fbb4781785681354dfac81e22cfb` |
| Tarball SHA-512 (`npm` integrity) | `sha512-MGCAlISfIk/ajIHka9VxGlKKLCGdLvNHyxyaSQyFkl1GE+DC8WtTp/EqEz+bCRhUpIshQTAvZn0EXyNVXxpUSQ==` |
| Sigstore Rekor transparency entry | `https://search.sigstore.dev/?logIndex=4469604049` |
| Pinned Ed25519 release public key | `61YBfiq_zlbTP5rl_r_msbPk40IXJL-_PuAxlpBVeF0` |
| Publish workflow run | `https://github.com/eriknewton/sanctuary-framework/actions/runs/50352257556` |
| macOS `.app` release workflow run | `https://github.com/eriknewton/sanctuary-framework/actions/runs/50352264813` |
| `Sanctuary-CastleWall.app.zip` SHA-256 | `4f4e099ffb757017e0505b965330a6a833888bb27ca3671f34fc7b6862981ed1` |
| When | 2026-12-18 18:29 UTC |

## Observed output

Running `sanctuary verify-release --version 1.9.2 --target /opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server --json` against the installed `1.9.2` package directory on the Apple Silicon Mac produced:

```json
{"verdict":"verified","version":"1.9.2","target":"/opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server","steps":[{"step":"runtime","result":"passed"},{"step":"target","result":"passed"},{"step":"fetch","result":"passed"},{"step":"bundle-select","result":"passed"},{"step":"sigstore","result":"passed"},{"step":"identity","result":"passed"},{"step":"statement","result":"passed"},{"step":"subject","result":"passed"},{"step":"manifest","result":"passed"},{"step":"archive","result":"passed"},{"step":"installed","result":"passed"}]}
```

## Limits of this record

1. **One platform and runtime.** Apple Silicon macOS `26.6.2` under Node.js `v26.4.0` (satisfying the verifier's `^22.22.2 || ^24.15.0 || >=26.0.0` runtime gate).
2. **One stable release.** Covers the exact bytes and provenance bundle of `@sanctuary-framework/mcp-server@1.9.2`; each subsequent release requires its own verification run at publication time.
