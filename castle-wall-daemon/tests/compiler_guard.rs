// Tests the compiler guard that build.rs runs (build/compiler_guard.rs), and
// that Cargo.lock still holds the one curve25519-dalek version the guard and
// .cargo/audit.toml are written for.

#[path = "../build/compiler_guard.rs"]
mod compiler_guard;

use compiler_guard::{
    environment_refusal, is_stable_release, release_line, release_refusal, version_command,
    ALWAYS_RERUN_MARKER, GUARDED_ENV,
};
use std::collections::HashMap;
use std::ffi::OsString;

fn env_of(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
    let map: HashMap<String, OsString> = pairs
        .iter()
        .map(|(k, v)| (k.to_string(), OsString::from(v)))
        .collect();
    move |name| map.get(name).cloned()
}

#[test]
fn a_stable_compiler_with_a_clean_environment_may_build() {
    assert_eq!(environment_refusal(&env_of(&[])), None);
    assert_eq!(release_refusal(Some("1.95.0")), None);
    assert_eq!(release_refusal(Some("1.75.0")), None);
    // Empty values are what an unset-by-assignment variable looks like.
    let empty = env_of(&[("RUSTC_BOOTSTRAP", ""), ("RUSTC_WRAPPER", "")]);
    assert_eq!(environment_refusal(&empty), None);
    // `cargo clippy` runs through the workspace wrapper, which Cargo never
    // applies to a registry dependency, so it is allowed.
    let clippy = env_of(&[("RUSTC_WORKSPACE_WRAPPER", "/opt/clippy-driver")]);
    assert_eq!(environment_refusal(&clippy), None);
}

#[test]
fn nightly_beta_dev_and_other_suffixes_are_refused() {
    for release in [
        "1.95.0-nightly",
        "1.96.0-beta.2",
        "1.95.0-dev",
        "1.95",
        "1.95.0.1",
        "1.95.x",
        "",
    ] {
        assert!(!is_stable_release(release), "{release} read as stable");
        assert!(
            release_refusal(Some(release)).is_some(),
            "{release} was not refused"
        );
    }
}

#[test]
fn an_unreadable_compiler_version_is_refused() {
    assert!(release_refusal(None).is_some());
    assert_eq!(
        release_line("rustc 1.95.0\nhost: x86_64-unknown-linux-gnu\n"),
        None
    );
    assert_eq!(
        release_line("rustc 1.95.0 (59807616e 2026-04-14)\nrelease: 1.95.0\nLLVM version: 20.1\n"),
        Some("1.95.0")
    );
}

#[test]
fn any_rustc_wrapper_is_refused() {
    // A wrapper can add `--cfg nightly` and RUSTC_BOOTSTRAP to the
    // curve25519-dalek compilation alone, where the build script cannot see them.
    for value in ["/usr/local/bin/sccache", "wrap"] {
        assert!(
            environment_refusal(&env_of(&[("RUSTC_WRAPPER", value)])).is_some(),
            "RUSTC_WRAPPER={value} was not refused"
        );
    }
}

#[test]
fn a_nightly_cfg_passed_in_the_rustflags_is_refused() {
    assert!(environment_refusal(&env_of(&[("CARGO_CFG_NIGHTLY", "")])).is_some());
}

#[test]
fn rustc_bootstrap_is_refused_whatever_its_value() {
    for value in ["1", "curve25519_dalek", "-1"] {
        assert!(
            environment_refusal(&env_of(&[("RUSTC_BOOTSTRAP", value)])).is_some(),
            "RUSTC_BOOTSTRAP={value} was not refused"
        );
    }
}

#[test]
fn every_variable_the_guard_reads_is_registered_for_rerun() {
    for name in [
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_BOOTSTRAP",
        "CARGO_CFG_NIGHTLY",
    ] {
        assert!(
            GUARDED_ENV.contains(&name),
            "{name} is read but not registered"
        );
    }
}

#[test]
fn the_always_rerun_marker_does_not_exist() {
    // If this path ever existed, Cargo could cache a passing guard again.
    let marker = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(ALWAYS_RERUN_MARKER);
    assert!(!marker.exists(), "{} must never exist", marker.display());
}

#[test]
fn the_version_query_asks_rustc_like_curve25519_dalek() {
    let cmd = version_command(Some("/opt/rustc".into()));
    assert_eq!(cmd.get_program(), "/opt/rustc");
    assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["-vV"]);
    assert_eq!(version_command(None).get_program(), "rustc");
}

#[test]
fn cargo_lock_holds_exactly_one_curve25519_dalek_at_the_guarded_version() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock"))
        .expect("Cargo.lock is readable");
    let versions: Vec<&str> = lock
        .split("[[package]]")
        .filter(|block| {
            block
                .lines()
                .any(|l| l.trim() == r#"name = "curve25519-dalek""#)
        })
        .filter_map(|block| {
            block
                .lines()
                .find_map(|l| l.trim().strip_prefix("version = "))
                .map(|v| v.trim_matches('"'))
        })
        .collect();
    // The guard and the audit ignore are written for 4.1.3 only. A different
    // version means re-reading RUSTSEC-2026-0620 for that version before
    // changing this line.
    assert_eq!(versions, ["4.1.3"]);
}
