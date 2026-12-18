#!/usr/bin/env bash
# Deterministic-metadata arm64 Linux microVM guest bundle build for Castle Wall
# Path B (`CastleWallMicroVMLauncher` + Apple Virtualization.framework).
#
# Produces in <output-dir>:
#   - vmlinuz                      (uncompressed ARM64 Linux kernel Image, magic ARM\x64)
#   - initramfs.cpio               (newc initramfs loading virtio/vsock/virtiofs/ext4 modules, zero virtio_net)
#   - rootfs.img                   (read-only ext4 image containing /sbin/sanctuary-init and drill probe)
#   - sanctuary-jail               (static aarch64-unknown-linux-musl seccomp shim)
#   - sanctuary-microvm-init       (static aarch64-unknown-linux-musl guest PID 1 init)
#   - sanctuary-microvm-drill-probe (static aarch64-unknown-linux-musl guest confinement/egress probe)
#   - bundle-metadata.json         (pinned Alpine package versions and SHA-256 manifest)
#   - SHA256SUMS                   (sha256sum manifest for --*-sha256 launcher flags)
#
# Failure modes:
#   - Fails closed if any Rust guest binary is dynamically linked.
#   - Fails closed if extracted vmlinuz lacks the ARM64 Image magic bytes (ARM\x64 at 0x38).
#   - Fails closed if virtio_net.ko enters initramfs.cpio.
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "Usage: $0 <output-dir>" >&2
  exit 2
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$1"
OUT_DIR="$(cd "$1" && pwd)"
HOST_UID="$(id -u)"
HOST_GID="$(id -g)"

echo "==> [1/2] Building static aarch64-unknown-linux-musl guest binaries in ubuntu:24.04 Docker"
docker run --rm \
  -e HOST_UID="${HOST_UID}" \
  -e HOST_GID="${HOST_GID}" \
  -v "${REPO_ROOT}:/src:ro" \
  -v "${OUT_DIR}:/out" \
  -v sanctuary-path-b-rust-cache:/cache \
  ubuntu:24.04 bash -euo pipefail -c '
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
      ca-certificates curl build-essential musl-tools gcc-aarch64-linux-gnu file >/dev/null

    export RUSTUP_HOME=/cache/rustup
    export CARGO_HOME=/cache/cargo
    export PATH="/cache/cargo/bin:${PATH}"
    if [ ! -x /cache/cargo/bin/rustup ]; then
      curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.95.0 --profile minimal
    fi
    rustup toolchain install 1.95.0 --profile minimal >/dev/null
    rustup target add --toolchain 1.95.0 aarch64-unknown-linux-musl x86_64-unknown-linux-musl >/dev/null

    export CARGO_TARGET_DIR=/tmp/cargo-target
    cd /src/castle-wall-daemon
    for bin_name in sanctuary-jail sanctuary-microvm-init sanctuary-microvm-drill-probe; do
      echo "    compiling ${bin_name} (aarch64-unknown-linux-musl)"
      cargo +1.95.0 build --locked --release \
        --bin "${bin_name}" \
        --target aarch64-unknown-linux-musl
      built="${CARGO_TARGET_DIR}/aarch64-unknown-linux-musl/release/${bin_name}"
      desc="$(file -b "${built}")"
      echo "    ${bin_name}: ${desc}"
      if printf "%s" "${desc}" | grep -q "dynamically linked"; then
        echo "FAIL: ${bin_name} is dynamically linked" >&2
        exit 1
      fi
      if ! printf "%s" "${desc}" | grep -Eq "ARM aarch64.*(statically linked|static-pie linked)"; then
        echo "FAIL: ${bin_name} is not a static ARM aarch64 ELF binary" >&2
        exit 1
      fi
      install -m 0755 "${built}" "/out/${bin_name}"
      chown "${HOST_UID}:${HOST_GID}" "/out/${bin_name}"
    done
  '

echo "==> [2/2] Packaging signed Alpine 3.21 aarch64 linux-virt kernel, initramfs.cpio, and ext4 rootfs.img"
docker run --rm \
  -e HOST_UID="${HOST_UID}" \
  -e HOST_GID="${HOST_GID}" \
  -v "${OUT_DIR}:/out" \
  alpine:3.21 sh -eu -c '
    apk add --no-cache alpine-keys python3 e2fsprogs cpio gzip file >/dev/null

    mkdir -p /tmp/apkroot/etc/apk
    cp -a /etc/apk/repositories /tmp/apkroot/etc/apk/
    apk --root /tmp/apkroot --keys-dir /usr/share/apk/keys/aarch64 --arch aarch64 add --initdb >/dev/null
    apk --root /tmp/apkroot --keys-dir /usr/share/apk/keys/aarch64 --arch aarch64 update >/dev/null

    apk --root /tmp/apkroot --keys-dir /usr/share/apk/keys/aarch64 --arch aarch64 fetch --stdout linux-virt > /tmp/lv.tar.gz
    apk --root /tmp/apkroot --keys-dir /usr/share/apk/keys/aarch64 --arch aarch64 fetch --stdout busybox-static > /tmp/bb.tar.gz
    LINUX_VIRT_VER="linux-virt-$(tar -xzOf /tmp/lv.tar.gz .PKGINFO | awk "/^pkgver = /{print \$3; exit}")"
    BUSYBOX_VER="busybox-static-$(tar -xzOf /tmp/bb.tar.gz .PKGINFO | awk "/^pkgver = /{print \$3; exit}")"

    mkdir -p /tmp/lv /tmp/bb
    tar -xzf /tmp/lv.tar.gz -C /tmp/lv
    tar -xzf /tmp/bb.tar.gz -C /tmp/bb
    KVER="$(basename /tmp/lv/lib/modules/*)"
    echo "    fetched ${LINUX_VIRT_VER} (modules=${KVER}) and ${BUSYBOX_VER}"

    python3 - <<PY
import struct, zlib
raw_vmlinuz = open("/tmp/lv/boot/vmlinuz-virt", "rb").read()
if raw_vmlinuz[0x38:0x3c] == b"ARMd":
    image = raw_vmlinuz
elif raw_vmlinuz[:2] == b"\x1f\x8b":
    image = zlib.decompress(raw_vmlinuz, 16 + zlib.MAX_WBITS)
elif raw_vmlinuz[4:8] == b"zimg":
    _, payload_off, payload_len = struct.unpack_from("<4sII", raw_vmlinuz, 4)
    comp = raw_vmlinuz[24:32].split(b"\x00", 1)[0].decode("ascii", "replace")
    if comp != "gzip":
        raise SystemExit(f"Unsupported EFI zboot compression: {comp}")
    image = zlib.decompress(raw_vmlinuz[payload_off:payload_off + payload_len], 16 + zlib.MAX_WBITS)
else:
    raise SystemExit("Unrecognized aarch64 vmlinuz format")

if image[0x38:0x3c] != b"ARMd":
    raise SystemExit("Extracted kernel lacks ARM64 Image magic (ARM\\\\x64 at offset 0x38)")
open("/out/vmlinuz", "wb").write(image)
print(f"    extracted uncompressed ARM64 Image ({len(image)} bytes)")
PY

    mkdir -p /tmp/initrd/bin /tmp/initrd/sbin /tmp/initrd/lib/modules /tmp/initrd/proc /tmp/initrd/sys /tmp/initrd/dev /tmp/initrd/newroot
    install -m 0755 /tmp/bb/bin/busybox.static /tmp/initrd/bin/busybox
    ln -s busybox /tmp/initrd/bin/sh

    MOD_ROOT="/tmp/lv/lib/modules/${KVER}/kernel"
    for rel_ko in \
      drivers/virtio/virtio_mmio.ko.gz \
      drivers/char/hw_random/rng-core.ko.gz \
      drivers/char/hw_random/virtio-rng.ko.gz \
      drivers/block/virtio_blk.ko.gz \
      fs/fuse/fuse.ko.gz \
      fs/fuse/virtiofs.ko.gz \
      net/vmw_vsock/vsock.ko.gz \
      net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz \
      net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz \
      crypto/crc32c_generic.ko.gz \
      lib/libcrc32c.ko.gz \
      lib/crc16.ko.gz \
      fs/mbcache.ko.gz \
      fs/jbd2/jbd2.ko.gz \
      fs/ext4/ext4.ko.gz; do
      base="$(basename "${rel_ko}" .gz)"
      gzip -dc "${MOD_ROOT}/${rel_ko}" > "/tmp/initrd/lib/modules/${base}"
      chmod 0644 "/tmp/initrd/lib/modules/${base}"
    done

    if find /tmp/initrd -name "*virtio_net*" | grep -q .; then
      echo "FAIL: virtio_net module must never be included in Path B initramfs" >&2
      exit 1
    fi

    cat > /tmp/initrd/init <<'\''EOF'\''
#!/bin/sh
set -eu

/bin/busybox mkdir -p /proc /sys /dev /newroot
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev

if [ -c /dev/hvc0 ]; then
  exec </dev/hvc0 >/dev/hvc0 2>&1
elif [ -c /dev/console ]; then
  exec </dev/console >/dev/console 2>&1
fi

for mod in \
  virtio_mmio \
  rng-core \
  virtio-rng \
  virtio_blk \
  fuse \
  virtiofs \
  vsock \
  vmw_vsock_virtio_transport_common \
  vmw_vsock_virtio_transport \
  crc32c_generic \
  libcrc32c \
  crc16 \
  mbcache \
  jbd2 \
  ext4; do
  if [ -f "/lib/modules/${mod}.ko" ]; then
    /bin/busybox insmod "/lib/modules/${mod}.ko" || echo "[INITRAMFS] warn: insmod ${mod}.ko nonzero"
  fi
done

tries=0
while [ ! -b /dev/vda ] && [ "$tries" -lt 60 ]; do
  /bin/busybox usleep 50000
  tries=$((tries + 1))
done
if [ ! -b /dev/vda ]; then
  echo "[INITRAMFS] fatal: /dev/vda did not appear"
  /bin/busybox poweroff -f
fi

/bin/busybox mount -t ext4 -o ro /dev/vda /newroot
exec /bin/busybox switch_root /newroot /sbin/sanctuary-init
EOF
    chmod 0755 /tmp/initrd/init

    norm_ts() {
      python3 -c "import os,sys; t=1700000000; [os.utime(os.path.join(r,n),(t,t),follow_symlinks=False) for r,d,f in os.walk(sys.argv[1]) for n in d+f]; os.utime(sys.argv[1],(t,t),follow_symlinks=False)" "$1"
    }
    norm_ts /tmp/initrd
    CPIO_EXTRA=""
    if cpio --help 2>&1 | grep -q -- "--reproducible"; then CPIO_EXTRA="--reproducible"; fi
    # shellcheck disable=SC2086
    (cd /tmp/initrd && find . -print0 | LC_ALL=C sort -z | cpio --null -o -H newc -R 0:0 ${CPIO_EXTRA} --quiet > /out/initramfs.cpio)

    mkdir -p \
      /tmp/rootfs/bin \
      /tmp/rootfs/sbin \
      /tmp/rootfs/usr/bin \
      /tmp/rootfs/etc \
      /tmp/rootfs/proc \
      /tmp/rootfs/sys \
      /tmp/rootfs/dev \
      /tmp/rootfs/run \
      /tmp/rootfs/mnt \
      /tmp/rootfs/tmp
    install -m 0755 /out/sanctuary-microvm-init /tmp/rootfs/sbin/sanctuary-init
    install -m 0755 /out/sanctuary-microvm-drill-probe /tmp/rootfs/usr/bin/sanctuary-microvm-drill-probe
    install -m 0755 /tmp/bb/bin/busybox.static /tmp/rootfs/bin/busybox
    ln -s busybox /tmp/rootfs/bin/sh
    printf "127.0.0.1 localhost\n" > /tmp/rootfs/etc/hosts
    chmod 0644 /tmp/rootfs/etc/hosts

    norm_ts /tmp/rootfs
    rm -f /out/rootfs.img
    E2FSPROGS_FAKE_TIME=1700000000 mke2fs -q -t ext4 -b 4096 -m 0 \
      -U 00000000-0000-4000-8000-53414e435042 \
      -E hash_seed=00000000-0000-4000-8000-53414e435043 \
      -O ^has_journal -d /tmp/rootfs /out/rootfs.img 32M

    (
      cd /out
      sha256sum vmlinuz initramfs.cpio rootfs.img sanctuary-jail sanctuary-microvm-init sanctuary-microvm-drill-probe > SHA256SUMS
    )

    python3 - "${LINUX_VIRT_VER}" "${KVER}" "${BUSYBOX_VER}" <<PY
import hashlib, json, sys
linux_pkg, kver, bb_pkg = sys.argv[1], sys.argv[2], sys.argv[3]
files = [
    "vmlinuz",
    "initramfs.cpio",
    "rootfs.img",
    "sanctuary-jail",
    "sanctuary-microvm-init",
    "sanctuary-microvm-drill-probe",
]
artifacts = {}
for name in files:
    data = open(f"/out/{name}", "rb").read()
    artifacts[name] = {
        "bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
    }
meta = {
    "contract": "sanctuary.path-b.guest-bundle.v1",
    "arch": "aarch64",
    "alpine_branch": "v3.21",
    "linux_virt_package": linux_pkg,
    "kernel_release": kver,
    "busybox_static_package": bb_pkg,
    "artifacts": artifacts,
}
open("/out/bundle-metadata.json", "w").write(json.dumps(meta, indent=2) + "\n")
PY

    chmod 0644 /out/vmlinuz /out/initramfs.cpio /out/rootfs.img /out/SHA256SUMS /out/bundle-metadata.json
    chown "${HOST_UID}:${HOST_GID}" \
      /out/vmlinuz /out/initramfs.cpio /out/rootfs.img /out/SHA256SUMS /out/bundle-metadata.json
  '

echo "==> Path B arm64 guest bundle ready in ${OUT_DIR}:"
cat "${OUT_DIR}/SHA256SUMS"
