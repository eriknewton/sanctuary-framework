#!/usr/bin/env bash
# Build the sanctuary-jail shim and sanctuary-microvm-init guest PID 1 binary
# as STATIC Linux binaries for both supported guest architectures.
#
# Static linkage is load-bearing: both binaries must run on ANY guest image,
# including libc-less microVM initramfs/rootfs environments. The script FAILS
# if any output is not statically linked.
#
# Requirements (Linux host / CI runner):
#   rustup targets: x86_64-unknown-linux-musl, aarch64-unknown-linux-musl
#   packages:       musl-tools, gcc-aarch64-linux-gnu, file
# On macOS only `cargo check --target <musl target>` is possible (no musl
# cross-linker); use CI or Linux builder for the real artifacts.
set -euo pipefail

cd "$(dirname "$0")/.."

TARGETS=(x86_64-unknown-linux-musl aarch64-unknown-linux-musl)
BINS=(sanctuary-jail sanctuary-microvm-init sanctuary-microvm-drill-probe)

for target in "${TARGETS[@]}"; do
  for bin_name in "${BINS[@]}"; do
    echo "==> building ${bin_name} for ${target}"
    cargo build --locked --release --bin "${bin_name}" --target "${target}"

    bin="target/${target}/release/${bin_name}"
    [ -f "${bin}" ] || { echo "FAIL: ${bin} not produced" >&2; exit 1; }

    desc="$(file -b "${bin}")"
    echo "    ${desc}"

    # Fail closed on linkage: a dynamically linked binary would silently fail to
    # exec inside libc-less guests.
    if printf '%s' "${desc}" | grep -q "dynamically linked"; then
      echo "FAIL: ${bin} is dynamically linked; static linkage is required" >&2
      exit 1
    fi
    if ! printf '%s' "${desc}" | grep -Eq "statically linked|static-pie linked"; then
      echo "FAIL: could not confirm static linkage for ${bin}" >&2
      exit 1
    fi
  done
done

echo "OK: static ${BINS[*]} built for ${TARGETS[*]}"
