// The compiler guard behind build.rs, kept in its own file so that
// tests/compiler_guard.rs can test the same code build.rs runs.
//
// Why it exists: curve25519-dalek 4.1.3 (pinned in Cargo.toml to keep the
// Rust 1.75 floor) compiles its AVX-512 backend, which can compute wrong scalar
// multiplications (RUSTSEC-2026-0620), only when both hold: its
// `curve25519_dalek_backend` is "simd" (the x86_64 default) and its `nightly`
// cfg is set. That cfg is set in two ways: its build script sees a nightly
// compiler, or the cfg is passed in by hand (`--cfg nightly` in the rustflags),
// which on a stable compiler also needs RUSTC_BOOTSTRAP for its feature gates
// to compile. The guard refuses every one of those inputs. Must match the
// ignore entry and its removal condition in .cargo/audit.toml; remove both
// together once curve25519-dalek is >= 5.1.0.

use std::ffi::OsString;
use std::process::Command;

/// The command whose `-vV` output names the compiler that builds the
/// dependencies. Built the way rustc_version 0.4.1 (curve25519-dalek's build
/// dependency) builds it, so the guard and dalek always ask the same compiler:
/// a non-empty RUSTC_WRAPPER runs with RUSTC as its first argument, otherwise
/// RUSTC alone, and `rustc` when RUSTC is unset.
pub fn version_command(rustc: Option<OsString>, wrapper: Option<OsString>) -> Command {
    let rustc = rustc.unwrap_or_else(|| OsString::from("rustc"));
    let mut cmd = match wrapper.filter(|w| !w.is_empty()) {
        Some(wrapper) => {
            let mut cmd = Command::new(wrapper);
            cmd.arg(rustc);
            cmd
        }
        None => Command::new(rustc),
    };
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

/// Why the build must stop, or None when it may proceed. `release` is the
/// compiler's release line (None when it could not be read); `env` looks up a
/// build-script environment variable.
pub fn refusal(release: Option<&str>, env: &dyn Fn(&str) -> Option<OsString>) -> Option<String> {
    let set = |name: &str| env(name).is_some_and(|v| !v.is_empty());

    let release = match release {
        Some(r) => r,
        None => return Some("the compiler did not report a release version".to_string()),
    };
    if !is_stable_release(release) {
        return Some(format!(
            "it must be built with a stable Rust compiler, not {release}"
        ));
    }
    // Cargo exposes every cfg the rustflags set as CARGO_CFG_<NAME>.
    if env("CARGO_CFG_NIGHTLY").is_some() {
        return Some("the rustflags set the `nightly` cfg".to_string());
    }
    if set("RUSTC_BOOTSTRAP") {
        return Some("RUSTC_BOOTSTRAP is set, which lets a stable compiler accept unstable features".to_string());
    }
    None
}
