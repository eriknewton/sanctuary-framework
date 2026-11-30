// Tests the compiler guard that build.rs runs (build/compiler_guard.rs), and
// that Cargo.lock still holds the one curve25519-dalek version the guard and
// .cargo/audit.toml are written for.

#[path = "../build/compiler_guard.rs"]
mod compiler_guard;

use compiler_guard::{is_stable_release, refusal, release_line, version_command};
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
    assert_eq!(refusal(Some("1.95.0"), &env_of(&[])), None);
    assert_eq!(refusal(Some("1.75.0"), &env_of(&[("RUSTC_BOOTSTRAP", "")])), None);
}

#[test]
fn nightly_beta_dev_and_other_suffixes_are_refused() {
    for release in ["1.95.0-nightly", "1.96.0-beta.2", "1.95.0-dev", "1.95", "1.95.0.1", "1.95.x", ""] {
        assert!(!is_stable_release(release), "{release} read as stable");
        assert!(refusal(Some(release), &env_of(&[])).is_some(), "{release} was not refused");
    }
}

#[test]
fn an_unreadable_compiler_version_is_refused() {
    assert!(refusal(None, &env_of(&[])).is_some());
    assert_eq!(release_line("rustc 1.95.0\nhost: x86_64-unknown-linux-gnu\n"), None);
    assert_eq!(
        release_line("rustc 1.95.0 (59807616e 2026-04-14)\nrelease: 1.95.0\nLLVM version: 20.1\n"),
        Some("1.95.0")
    );
}

#[test]
fn a_nightly_cfg_passed_in_the_rustflags_is_refused_on_a_stable_compiler() {
    assert!(refusal(Some("1.95.0"), &env_of(&[("CARGO_CFG_NIGHTLY", "")])).is_some());
}

#[test]
fn rustc_bootstrap_is_refused_whatever_its_value() {
    for value in ["1", "curve25519_dalek", "-1"] {
        assert!(
            refusal(Some("1.95.0"), &env_of(&[("RUSTC_BOOTSTRAP", value)])).is_some(),
            "RUSTC_BOOTSTRAP={value} was not refused"
        );
    }
}

#[test]
fn the_version_query_goes_through_rustc_wrapper_like_curve25519_dalek() {
    let cmd = version_command(Some("/opt/rustc".into()), Some("/opt/wrap".into()));
    assert_eq!(cmd.get_program(), "/opt/wrap");
    let args: Vec<_> = cmd.get_args().collect();
    assert_eq!(args, ["/opt/rustc", "-vV"]);

    let cmd = version_command(Some("/opt/rustc".into()), Some("".into()));
    assert_eq!(cmd.get_program(), "/opt/rustc");
    assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["-vV"]);

    let cmd = version_command(None, None);
    assert_eq!(cmd.get_program(), "rustc");
}

#[test]
fn cargo_lock_holds_exactly_one_curve25519_dalek_at_the_guarded_version() {
    let lock = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.lock"))
        .expect("Cargo.lock is readable");
    let versions: Vec<&str> = lock
        .split("[[package]]")
        .filter(|block| block.lines().any(|l| l.trim() == r#"name = "curve25519-dalek""#))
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
