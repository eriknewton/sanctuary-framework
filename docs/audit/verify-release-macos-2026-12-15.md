---
title: Release verification record, 2026-12-15 (sanctuary verify-release on macOS arm64 for v1.9.0)
date: 2026-12-15
author: Erik Newton
status: drill-evidence
severity: release-integrity evidence
scope: end-to-end cryptographic verification of published @sanctuary-framework/mcp-server@1.9.0 against npm registry provenance, Sigstore Rekor transparency log, and GitHub Release Ed25519 manifest on Apple Silicon macOS
---

# Release verification record (`sanctuary verify-release`), 2026-12-15

**Purpose.** Record positive end-to-end execution of `sanctuary verify-release` on a physical Apple Silicon Mac against the live public `v1.9.0` stable release published to npm `latest` through GitHub Actions OIDC Trusted Publishing (`publish-on-tag.yml`), alongside SHA-256 verification of the notarized `Sanctuary-CastleWall.app.zip` attached to GitHub Release `v1.9.0`.

## Platform and artifact

| Item | Value |
|---|---|
| Host | Physical Apple Silicon Mac mini (`arm64`), macOS `26.6.2`, Node.js `v26.4.0` |
| Package verified | `@sanctuary-framework/mcp-server@1.9.0` (`npm` `latest` dist-tag) |
| Immutable git tag | `refs/tags/v1.9.0` -> `fb39bda38a55551bcaeac8907048347ef840cf11` |
| Tarball SHA-256 | `f1cbb2ff9bf93a22b005f77f63e54a2cff103c5c2546e48899fce439b0d43e01` |
| Tarball SHA-1 (`npm` shasum) | `e433212d4d25047b8bbfb946a4098408b7f5bb08` |
| Tarball SHA-512 (`npm` integrity) | `sha512-tpjdvXW4Wrw9fxriyVjNtKMkujhvhUEkPTCDGEe2LhvbbrvUxxSeVaicdTlMPDR+an7W58hudce+heKFEelYdQ==` |
| Sigstore Rekor transparency entry | `https://search.sigstore.dev/?logIndex=4416385907` |
| Pinned Ed25519 release public key | `61YBfiq_zlbTP5rl_r_msbPk40IXJL-_PuAxlpBVeF0` |
| Publish workflow run | `https://github.com/eriknewton/sanctuary-framework/actions/runs/49519688846` |
| macOS `.app` release workflow run | `https://github.com/eriknewton/sanctuary-framework/actions/runs/49519696757` |
| `Sanctuary-CastleWall.app.zip` SHA-256 | `01080f83a802f5eeccf0644db4a50d71a48aad37f601befddcd150a13b47ab97` |
| When | 2026-12-15 11:17 UTC |

## Observed output

Running `sanctuary verify-release --version 1.9.0 --target <unpacked-package-dir>` against the unpacked `1.9.0` package directory on the Apple Silicon Mac produced:

```text
version: 1.9.0
runtime: passed
target: passed
fetch: passed
bundle-select: passed
sigstore: passed
identity: passed
statement: passed
subject: passed
manifest: passed
archive: passed
installed: passed
verdict: verified
```

## Limits of this record

1. **One platform and runtime.** Apple Silicon macOS `26.6.2` under Node.js `v26.4.0` (satisfying the verifier's `^22.22.2 || ^24.15.0 || >=26.0.0` runtime gate).
2. **One stable release.** Covers the exact bytes and provenance bundle of `@sanctuary-framework/mcp-server@1.9.0`; each subsequent release requires its own verification run at publication time.
