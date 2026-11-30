// Refuses to build the daemon with a nightly or dev compiler.
//
// Why: curve25519-dalek 4.1.3 (pinned in Cargo.toml to keep the Rust 1.75
// floor) compiles its AVX-512 backend only when its own build script sees a
// nightly compiler, and that backend can compute wrong scalar multiplications
// (RUSTSEC-2026-0620). Every supported build path uses a stable compiler
// (rust-toolchain.toml, the CI and release workflows, the Arch PKGBUILD's
// version check), so this guard turns "stable only" from a convention into a
// build failure. Must match the ignore entry and its removal condition in
// .cargo/audit.toml; remove both together once curve25519-dalek is >= 5.1.0.
//
// The channel is read the way curve25519-dalek's build script reads it (the
// `release:` line of `$RUSTC -vV`), so the two can never disagree about which
// compiler is in use. A compiler whose version cannot be read fails the build.

use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=RUSTC");

    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let output = Command::new(&rustc)
        .arg("-vV")
        .output()
        .unwrap_or_else(|e| panic!("castle-wall-daemon: could not run the compiler to read its version: {e}"));
    if !output.status.success() {
        panic!("castle-wall-daemon: the compiler did not report its version");
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let release = text
        .lines()
        .find_map(|line| line.strip_prefix("release: "))
        .unwrap_or_else(|| panic!("castle-wall-daemon: the compiler's version output has no release line"))
        .trim();

    if release.contains("-nightly") || release.contains("-dev") {
        panic!(
            "castle-wall-daemon must be built with a stable Rust compiler, not {release}. \
             Install the toolchain named in rust-toolchain.toml."
        );
    }
}
