---
title: Release verification record, 2026-12-13 (sanctuary verify-release on macOS arm64 for v1.9.0-rc.6)
date: 2026-12-13
author: Erik Newton
status: drill-evidence
severity: release-integrity evidence
scope: end-to-end cryptographic verification of published @sanctuary-framework/mcp-server@1.9.0-rc.6 against npm registry provenance, Sigstore Rekor transparency log, and GitHub Release Ed25519 manifest on Apple Silicon macOS
---

# Release verification record (`sanctuary verify-release`), 2026-12-13

**Purpose.** Record positive end-to-end execution of `sanctuary verify-release` on a physical Apple Silicon Mac against the live public `v1.9.0-rc.6` release published through GitHub Actions OIDC Trusted Publishing (`publish-on-tag.yml`).

## Platform and artifact

| Item | Value |
|---|---|
| Host | Physical Apple Silicon Mac mini (`arm64`), macOS `26.6.2`, Node.js `v26.4.0` |
| Package verified | `@sanctuary-framework/mcp-server@1.9.0-rc.6` (`npm` `next` dist-tag; `latest` remained `1.8.4`) |
| Immutable git tag | `refs/tags/v1.9.0-rc.6` -> `ea4402d3992706587d7bc6c71dc1ad9c7c8dc8e9` |
| Tarball SHA-256 | `4f05292b43230b17017a3fc8b822e081dd11eae8316ab50da5ef80cc2fcd503d` |
| Tarball SHA-1 (`npm` shasum) | `e3b08a3a4fcabba9e31eae898c3711caf7a513f0` |
| Sigstore Rekor transparency entry | `https://search.sigstore.dev/?logIndex=4390627338` |
| Pinned Ed25519 release public key | `61YBfiq_zlbTP5rl_r_msbPk40IXJL-_PuAxlpBVeF0` |
| Publish workflow run | `https://github.com/eriknewton/sanctuary-framework/actions/runs/49220987539` |
| When | 2026-12-14 06:28 UTC |

## Observed output

Running `sanctuary verify-release --version 1.9.0-rc.6 --target <unpacked-package-dir>` against the unpacked `1.9.0-rc.6` package directory produced:

```text
version: 1.9.0-rc.6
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

When an extra backup file (`dist/cli.js.orig-rc6`) was intentionally present inside an installed tree, stages `runtime` through `archive` passed and `installed` fail-closed with `refused (installed-file-extra:dist/cli.js.orig-rc6)`, confirming both the positive verification path and local installed-tree tamper detection on real macOS hardware.

## Limits of this record

1. **One platform and runtime.** Apple Silicon macOS `26.6.2` under Node.js `v26.4.0` (satisfying the verifier's `^22.22.2 || ^24.15.0 || >=26.0.0` runtime gate).
2. **One release candidate.** Covers the exact bytes and provenance bundle of `@sanctuary-framework/mcp-server@1.9.0-rc.6`; `1.9.0` stable requires its own verification run at publication time.
