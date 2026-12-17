---
title: Release verification record, 2026-12-17 (sanctuary verify-release on macOS arm64 for v1.9.1)
date: 2026-12-17
author: Erik Newton
status: drill-evidence
severity: release-integrity evidence
scope: end-to-end cryptographic verification of published @sanctuary-framework/mcp-server@1.9.1 against npm registry provenance, Sigstore Rekor transparency log, and GitHub Release Ed25519 manifest on Apple Silicon macOS
---

# Release verification record (`sanctuary verify-release`), 2026-12-17

**Purpose.** Record positive end-to-end execution of `sanctuary verify-release` on a physical Apple Silicon Mac against the live public `v1.9.1` stable release published to npm `latest` through GitHub Actions OIDC Trusted Publishing (`publish-on-tag.yml`), alongside SHA-256 verification of the notarized `Sanctuary-CastleWall.app.zip` attached to GitHub Release `v1.9.1`.

## Platform and artifact

| Item | Value |
|---|---|
| Host | Physical Apple Silicon Mac mini (`arm64`), macOS `26.6.2`, Node.js `v26.4.0` |
| Package verified | `@sanctuary-framework/mcp-server@1.9.1` (`npm` `latest` dist-tag) |
| Immutable git tag | `refs/tags/v1.9.1` -> `23f6b26bb0aa30da3e4b12ec608065464a802797` |
| Tarball SHA-256 | `f45188775cb351108c550564fde1ce0b461f108ca91f5303a61839376d3af27c` |
| Tarball SHA-1 (`npm` shasum) | `43464d3483e741ff78b9dbaea9f523181b1b8351` |
| Tarball SHA-512 (`npm` integrity) | `sha512-nAFFMdY12vAS/lEU4tCky5oThxqs6uzC+MFuzNOKdkT5i/mzHmmgv9Stqc9lkqNCwFZ8M5l2CAySdhKaXBtPvg==` |
| Sigstore Rekor transparency entry | `https://search.sigstore.dev/?logIndex=4450484047` |
| Pinned Ed25519 release public key | `61YBfiq_zlbTP5rl_r_msbPk40IXJL-_PuAxlpBVeF0` |
| Publish workflow run | `https://github.com/eriknewton/sanctuary-framework/actions/runs/50087291183` |
| macOS `.app` release workflow run | `https://github.com/eriknewton/sanctuary-framework/actions/runs/50087303497` |
| `Sanctuary-CastleWall.app.zip` SHA-256 | `62328f0a1b1a2e3dc38c60b21a44c9c1b906a1e6e92c4bd06b8b23e76d8a7dc5` |
| When | 2026-12-17 18:16 UTC |

## Observed output

Running `sanctuary verify-release --version 1.9.1 --target /opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server --json` against the installed `1.9.1` package directory on the Apple Silicon Mac produced:

```json
{"verdict":"verified","version":"1.9.1","target":"/opt/homebrew/lib/node_modules/@sanctuary-framework/mcp-server","steps":[{"step":"runtime","result":"passed"},{"step":"target","result":"passed"},{"step":"fetch","result":"passed"},{"step":"bundle-select","result":"passed"},{"step":"sigstore","result":"passed"},{"step":"identity","result":"passed"},{"step":"statement","result":"passed"},{"step":"subject","result":"passed"},{"step":"manifest","result":"passed"},{"step":"archive","result":"passed"},{"step":"installed","result":"passed"}]}
```

## Limits of this record

1. **One platform and runtime.** Apple Silicon macOS `26.6.2` under Node.js `v26.4.0` (satisfying the verifier's `^22.22.2 || ^24.15.0 || >=26.0.0` runtime gate).
2. **One stable release.** Covers the exact bytes and provenance bundle of `@sanctuary-framework/mcp-server@1.9.1`; each subsequent release requires its own verification run at publication time.
