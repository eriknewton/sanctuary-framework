// The compiler guard behind build.rs, kept in its own file so that
// tests/compiler_guard.rs can test the same code build.rs runs.
//
// Why it exists: curve25519-dalek 4.1.3 (pinned in Cargo.toml to keep the
// Rust 1.75 floor) compiles its AVX-512 backend, which can compute wrong scalar
// multiplications (RUSTSEC-2026-0620), only when both hold: its
// `curve25519_dalek_backend` is "simd" (the x86_64 default) and its `nightly`
// cfg is set. That cfg is set in two ways: its build script sees a nightly
// compiler, or the cfg is passed in by hand, which on a stable compiler also
// needs RUSTC_BOOTSTRAP for its feature gates to compile. The guard refuses
// every build input that can do either:
//
// - a compiler whose release is not a plain stable number;
// - a `nightly` cfg in the rustflags (Cargo exposes it as CARGO_CFG_NIGHTLY);
// - RUSTC_BOOTSTRAP with any value;
// - a compiler wrapper (RUSTC_WRAPPER, set directly or from Cargo config),
//   because a wrapper can add flags or environment to one dependency's
//   compilation where this build script cannot see them. No supported build
//   path uses one. RUSTC_WORKSPACE_WRAPPER is allowed: Cargo applies it only to
//   workspace members, never to a registry dependency such as
//   curve25519-dalek, and `cargo clippy` runs through it.
//
// What it covers: every build of this crate checks the inputs of that build.
// It cannot inspect a curve25519-dalek artifact Cargo reuses from an earlier
// build in the same target directory, so a target directory where
// curve25519-dalek was earlier compiled alone under one of the refused inputs
// can still link that artifact. No shipping build reuses a target directory
// that a refused input could have written: the Ubuntu package builds in a new
// mktemp directory, release jobs run on fresh runners, no CI job sets a
// wrapper, and the Arch PKGBUILD clears every RUSTC* and CARGO_* variable
// before it builds. Reaching this bound takes a deliberate earlier build of
// curve25519-dalek alone in the same target directory.
//
// Out of scope: a compiler binary (RUSTC or the toolchain itself) that lies
// about its version or rewrites what it compiles. The toolchain is trusted.
//
// Must match the ignore entry and its removal condition in .cargo/audit.toml;
// remove both together once curve25519-dalek is >= 5.1.0.

use std::ffi::OsString;
use std::process::Command;

/// The build-script environment variables the guard reads. build.rs also
/// registers each with `rerun-if-env-changed`, but that alone is not enough:
/// Cargo tracks its incoming environment, not a wrapper chosen in Cargo config,
/// so a cached guard result could outlive such a change. build.rs therefore
/// names a path that never exists (`ALWAYS_RERUN_MARKER`), which makes Cargo
/// treat the build script as stale and run the guard on every build of this
/// crate. Compiler and rustflags changes are also covered by Cargo's own
/// fingerprint of the build script.
pub const GUARDED_ENV: [&str; 4] = ["RUSTC", "RUSTC_WRAPPER", "RUSTC_BOOTSTRAP", "CARGO_CFG_NIGHTLY"];

/// A path, relative to the crate root, that must never exist. Naming it in
/// `rerun-if-changed` makes Cargo rerun the build script every time.
pub const ALWAYS_RERUN_MARKER: &str = "build/guard-runs-on-every-build.never-created";

/// The `-vV` query for the compiler. With no wrapper allowed, this is the same
/// command rustc_version 0.4.1 (curve25519-dalek's build dependency) runs:
/// RUSTC, or `rustc` when RUSTC is unset.
pub fn version_command(rustc: Option<OsString>) -> Command {
    let mut cmd = Command::new(rustc.unwrap_or_else(|| OsString::from("rustc")));
    cmd.arg("-vV");
    cmd
}

/// The `release:` value from `rustc -vV` output, if there is one.
pub fn release_line(version_output: &str) -> Option<&str> {
    version_output
        .lines()
        .find_map(|line| line.strip_prefix("release: "))
        .map(str::trim)
}

/// True only for a plain stable release number such as `1.95.0`. An allowlist:
/// nightly, beta, dev and any other suffix all read as not stable.
pub fn is_stable_release(release: &str) -> bool {
    let parts: Vec<&str> = release.split('.').collect();
    parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

/// The refusal for the environment alone, checked before the compiler is run
/// so that a wrapper is refused without being executed.
pub fn environment_refusal(env: &dyn Fn(&str) -> Option<OsString>) -> Option<String> {
    let set = |name: &str| env(name).is_some_and(|v| !v.is_empty());
    if set("RUSTC_WRAPPER") {
        return Some("RUSTC_WRAPPER is set, and this crate is built without a compiler wrapper".to_string());
    }
    if env("CARGO_CFG_NIGHTLY").is_some() {
        return Some("the rustflags set the `nightly` cfg".to_string());
    }
    if set("RUSTC_BOOTSTRAP") {
        return Some("RUSTC_BOOTSTRAP is set, which lets a stable compiler accept unstable features".to_string());
    }
    None
}

/// The refusal for the compiler's release line (None when it could not be read).
pub fn release_refusal(release: Option<&str>) -> Option<String> {
    match release {
        None => Some("the compiler did not report a release version".to_string()),
        Some(r) if !is_stable_release(r) => {
            Some(format!("it must be built with a stable Rust compiler, not {r}"))
        }
        Some(_) => None,
    }
}
