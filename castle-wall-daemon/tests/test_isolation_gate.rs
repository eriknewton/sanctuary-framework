// fail-before-exempt: native feature-gated item boundaries and composed append registries are pinned against Rust source and workflow files.
// fail-before-exempt: Extend the exact gated and executed target registry for the two isolated drain suites.
//! Structural guard: every integration target that can reach a HOST-GLOBAL
//! object must be gated behind `required-features = ["test-isolation"]`.
//!
//! AGENTS.md, "the operator's machine is not a fixture", plus the rule-5
//! lesson that a convention held in prose drifts. The gate was applied by hand to
//! four suites and a fifth (`integration_manifest_and_drain`) was missed for
//! exactly the reason hand-mirrored sets are always missed: its assertions are
//! platform-portable, so it did not LOOK like a kernel suite, while its
//! `daemon::boot` call installed the production `sanctuary-castle` table on any
//! privileged Linux host that ran `cargo test`.
//!
//! This target is deliberately NOT gated, so a plain `cargo test` runs it. It
//! reads files and spawns nothing, so it is safe on every host.
//! The same file also owns the Linux CI witness-loop parity check, so the CI
//! step that witnesses the feature-gated binaries cannot silently lose one from
//! its list.
//!
//! Failure mode this catches, stated as the operator sees it: none. A missing
//! gate is silent on macOS and destroys an operator's live enforcement table on
//! Linux, with no error attributable to the test that did it. There is no
//! after-the-fact symptom to look for, which is why the check must be structural.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

// Marker strings must match the suite-list-begin/end comments in the repo-root
// path .github/workflows/castle-wall-linux.yml.
const WORKFLOW_SUITE_LIST_BEGIN: &str = "# suite-list-begin:";
const WORKFLOW_SUITE_LIST_END: &str = "# suite-list-end:";
const WORKFLOW_LIST_EXTRA_TARGET: &str = "test_isolation_gate";
// Must match the grep/echo/exit/brace lines immediately below suite-list-end in
// .github/workflows/castle-wall-linux.yml; this array is the single body pin.
const WORKFLOW_SUITE_RAN_LOOP_BODY: &[&str] = &[
    r#"grep -q "Running tests/$suite.rs" cargo-test.plain.log || {"#,
    r#"echo "FAIL: $suite did not run; the test-isolation feature is required for it""#,
    "exit 1",
    "}",
];

/// Source substrings that prove a target can reach a host-global object: the
/// nftables table (shared kernel object), or `daemon::boot`, whose Linux path
/// calls `activate_kernel_runtime` and installs that table, takes the host
/// ownership lock, and writes the authenticated ownership journal plus its
/// root-owned MAC key.
///
/// Assembled from fragments rather than written as whole literals so that THIS
/// file does not match its own rule. A `file!()`-based self-exclusion would work
/// too, but it would also silently excuse a future edit that really did add a
/// boot call here.
fn host_global_markers() -> Vec<String> {
    vec![
        format!("{}::{}", "castle_wall_daemon", "nftables"),
        format!("{}::{}", "nftables", "install_castle_table"),
        format!("{}::{}(", "daemon", "boot"),
        format!("{} {}", "use castle_wall_daemon::daemon::", "boot;"),
    ]
}

fn crate_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn repo_root() -> PathBuf {
    crate_root()
        .parent()
        .expect("crate root has repository parent")
        .to_path_buf()
}

/// Test targets Cargo.toml declares with `required-features = ["test-isolation"]`.
///
/// Parsed from the manifest rather than hard-coded: a hard-coded expected list is
/// the same hand-mirrored shape this test exists to prohibit, and it would pass
/// while the manifest said something else.
fn target_feature_sets() -> BTreeMap<String, BTreeSet<String>> {
    let manifest =
        std::fs::read_to_string(crate_root().join("Cargo.toml")).expect("read Cargo.toml");
    let mut targets = BTreeMap::new();
    let mut name = None;
    let mut in_test = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_test = line == "[[test]]";
            name = None;
            continue;
        }
        if !in_test {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "name" {
                name = Some(value.trim().trim_matches('"').to_owned());
            }
            if key.trim() == "required-features" {
                let features = value
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']')
                    .split(',')
                    .map(|v| v.trim().trim_matches('"').to_owned())
                    .collect();
                assert!(targets
                    .insert(name.clone().expect("named test target"), features)
                    .is_none());
            }
        }
    }
    targets
}
fn gated_targets() -> BTreeSet<String> {
    target_feature_sets()
        .into_iter()
        .filter(|(_, features)| *features == BTreeSet::from(["test-isolation".to_owned()]))
        .map(|(name, _)| name)
        .collect()
}
fn all_isolation_targets() -> BTreeSet<String> {
    target_feature_sets()
        .into_iter()
        .filter(|(_, features)| features.contains("test-isolation"))
        .map(|(name, _)| name)
        .collect()
}

/// The Linux CI "did it run" loop names every gated target plus this guard
/// target. Parsed from anchored comments so the workflow and Cargo.toml lists
/// cannot drift independently. Remaining bound: this pins workflow TEXT between
/// the markers, not which YAML node runs it. Commands before the begin marker,
/// wrappers around the whole loop (`if false`, a subshell `|| true`, an
/// uncalled function), and relocating the marked block into another scalar are
/// out of reach, as is YAML-parse validity (separate workflow work). A
/// step-level `if:` or `continue-on-error:` on the root step, or either key on
/// its job, is refused by signed_append_workflow_selection_has_exact_count.
/// So is a `needs:` key on the job: a skipped dependency skips the job, and a
/// skipped job reads as passing for a required check.
fn workflow_suite_targets() -> BTreeSet<String> {
    let workflow_path = repo_root().join(".github/workflows/castle-wall-linux.yml");
    let workflow = std::fs::read_to_string(workflow_path).expect("read Linux workflow");
    workflow_suite_targets_from_str(&workflow)
}

fn workflow_suite_targets_from_str(workflow: &str) -> BTreeSet<String> {
    #[derive(Clone, Copy, Eq, PartialEq)]
    enum WorkflowSuiteLoopState {
        Outside,
        InList,
        InBody,
    }

    fn parse_suite_list_lines(lines: &[String]) -> BTreeSet<String> {
        assert!(
            !lines.is_empty(),
            "Linux workflow suite list marker block contains no suite names"
        );
        assert!(
            lines
                .first()
                .expect("suite list lines already known non-empty")
                .starts_with("for suite in"),
            "Linux workflow suite list must start with `for suite in`"
        );

        let mut suites = BTreeSet::new();
        let Some((last_line, earlier_lines)) = lines.split_last() else {
            unreachable!("empty suite list was rejected before split_last")
        };

        for line in earlier_lines {
            assert!(
                !line.contains('#'),
                "Linux workflow suite list must not contain comments"
            );
            assert!(
                line.ends_with('\\'),
                "every non-final Linux workflow suite list line must end with a backslash"
            );
        }
        assert!(
            !last_line.contains('#'),
            "Linux workflow suite list must not contain comments"
        );
        assert!(
            last_line.ends_with("; do"),
            "final Linux workflow suite list line must end with `; do`"
        );

        for (index, line) in lines.iter().enumerate() {
            let mut command_part = line.as_str();
            if index == 0 {
                command_part = command_part
                    .strip_prefix("for suite in")
                    .expect("first suite list line was checked above");
            }
            if index + 1 == lines.len() {
                command_part = command_part
                    .strip_suffix("; do")
                    .expect("final suite list line was checked above");
            } else {
                command_part = command_part
                    .strip_suffix('\\')
                    .expect("non-final suite list line was checked above");
            }
            for token in command_part.split_whitespace() {
                suites.insert(token.to_string());
            }
        }
        suites
    }

    let mut suites = BTreeSet::new();
    let mut suite_list_lines = Vec::new();
    let mut state = WorkflowSuiteLoopState::Outside;
    let mut saw_begin = false;
    let mut saw_end = false;
    let mut body_line_index = 0usize;
    let mut saw_loop_done = false;

    for raw_line in workflow.lines() {
        let line = raw_line.trim();
        // A marker counts only when the trimmed line starts with it: after trim, a line
        // starting with `#` is all comment to bash, so no command can ride on a marker line.
        if line.starts_with(WORKFLOW_SUITE_LIST_BEGIN) {
            assert!(
                !saw_begin,
                "more than one Linux workflow suite-list-begin marker"
            );
            assert!(
                state == WorkflowSuiteLoopState::Outside,
                "Linux workflow suite-list-begin marker must start a loop list"
            );
            state = WorkflowSuiteLoopState::InList;
            saw_begin = true;
            continue;
        }
        if line.starts_with(WORKFLOW_SUITE_LIST_END) {
            assert!(
                !saw_end,
                "more than one Linux workflow suite-list-end marker"
            );
            assert!(
                state == WorkflowSuiteLoopState::InList,
                "Linux workflow suite-list-end marker without a begin marker"
            );
            suites = parse_suite_list_lines(&suite_list_lines);
            state = WorkflowSuiteLoopState::InBody;
            body_line_index = 0usize;
            saw_end = true;
            continue;
        }

        match state {
            WorkflowSuiteLoopState::Outside => continue,
            WorkflowSuiteLoopState::InList => {
                suite_list_lines.push(line.to_string());
            }
            WorkflowSuiteLoopState::InBody => {
                if body_line_index < WORKFLOW_SUITE_RAN_LOOP_BODY.len() {
                    assert!(
                        line == WORKFLOW_SUITE_RAN_LOOP_BODY[body_line_index],
                        "Linux workflow suite-ran loop body must match the pinned fail-closed body"
                    );
                    body_line_index += 1;
                    continue;
                }
                assert!(
                    line == "done",
                    "Linux workflow suite-ran loop body must be followed immediately by `done`"
                );
                saw_loop_done = true;
                state = WorkflowSuiteLoopState::Outside;
                continue;
            }
        }
    }

    assert!(
        saw_begin,
        "Linux workflow suite-list-begin marker is missing"
    );
    assert!(saw_end, "Linux workflow suite-list-end marker is missing");
    assert!(
        state != WorkflowSuiteLoopState::InList,
        "Linux workflow suite list marker block is unterminated"
    );
    assert!(
        saw_loop_done,
        "Linux workflow suite-ran loop must close after the marker block"
    );
    assert!(
        !suites.is_empty(),
        "Linux workflow suite list marker block contains no suite names"
    );
    suites
}

#[test]
fn workflow_suite_loop_shape_rejects_neutral_negative_fixtures() {
    let cases = [
        (
            "second marker pair",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation; do
          # suite-list-end:
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
              echo "FAIL: $suite did not run; the test-isolation feature is required for it"
              exit 1
            }
          done
          # suite-list-begin:
          for suite in integration_kernel_binding; do
          # suite-list-end:
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
              echo "FAIL: $suite did not run; the test-isolation feature is required for it"
              exit 1
            }
          done
"#,
            "more than one Linux workflow suite-list-begin marker",
        ),
        (
            "header separated from body check",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation integration_kernel_binding; do
          # suite-list-end:
            true
          done
          for suite in integration_linux_runtime_activation; do
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
              exit 1
            }
          done
"#,
            "Linux workflow suite-ran loop body must match the pinned fail-closed body",
        ),
        (
            "body without witness check",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation; do
          # suite-list-end:
            true
          done
"#,
            "Linux workflow suite-ran loop body must match the pinned fail-closed body",
        ),
        (
            "comment inside suite list",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation \
          # integration_kernel_binding
                       integration_dns_bypass; do
          # suite-list-end:
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
              exit 1
            }
          done
"#,
            "Linux workflow suite list must not contain comments",
        ),
        (
            "missing continuation backslash",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation
                       integration_kernel_binding; do
          # suite-list-end:
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
              exit 1
            }
          done
"#,
            "every non-final Linux workflow suite list line must end with a backslash",
        ),
        (
            "continue before witness check",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation; do
          # suite-list-end:
            continue
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
              exit 1
            }
          done
"#,
            "Linux workflow suite-ran loop body must match the pinned fail-closed body",
        ),
        (
            "neutralized witness check",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation; do
          # suite-list-end:
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || true || {
              exit 1
            }
          done
"#,
            "Linux workflow suite-ran loop body must match the pinned fail-closed body",
        ),
        (
            "inner suite shadow loop",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation integration_kernel_binding; do
          # suite-list-end:
            for suite in test_isolation_gate; do
              grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
                exit 1
              }
            done
          done
"#,
            "Linux workflow suite-ran loop body must match the pinned fail-closed body",
        ),
        (
            "early successful exit after witness group",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation; do
          # suite-list-end:
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
              echo "FAIL: $suite did not run; the test-isolation feature is required for it"
              exit 1
            }
            exit 0
          done
"#,
            "Linux workflow suite-ran loop body must be followed immediately by `done`",
        ),
        (
            "witness check reads inline text",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation; do
          # suite-list-end:
            grep -q "Running tests/$suite.rs" <<< "Running tests/$suite.rs" || {
              exit 1
            }
          done
"#,
            "Linux workflow suite-ran loop body must match the pinned fail-closed body",
        ),
        (
            "command on the end marker line",
            r#"
          # suite-list-begin:
          for suite in integration_linux_runtime_activation; do
          continue # suite-list-end:
            grep -q "Running tests/$suite.rs" cargo-test.plain.log || {
              echo "FAIL: $suite did not run; the test-isolation feature is required for it"
              exit 1
            }
          done
"#,
            "Linux workflow suite-list-end marker is missing",
        ),
    ];

    let mut accepted = Vec::new();
    let mut wrong_panic = Vec::new();
    for (name, workflow, expected_message) in cases {
        match std::panic::catch_unwind(|| workflow_suite_targets_from_str(workflow)) {
            Ok(_) => {
                accepted.push(name);
            }
            Err(payload) => {
                let message = panic_message(payload);
                if !message.contains(expected_message) {
                    wrong_panic.push(format!("{name}: {message:?}"));
                }
            }
        }
    }
    assert!(
        wrong_panic.is_empty(),
        "workflow suite-loop parser rejected invalid fixture shapes for the wrong reason: {:?}",
        wrong_panic
    );
    assert!(
        accepted.is_empty(),
        "workflow suite-loop parser accepted invalid fixture shapes: {:?}",
        accepted
    );
}

fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else if let Some(message) = payload.downcast_ref::<&'static str>() {
        (*message).to_string()
    } else {
        "<non-string panic>".to_string()
    }
}

/// Every `tests/*.rs` file, which is exactly the set cargo auto-discovers as
/// integration targets. Files under `tests/<dir>/` (such as `tests/isolation/`)
/// are shared modules, not targets, and are excluded the same way cargo excludes
/// them.
fn integration_target_files() -> Vec<(String, PathBuf)> {
    let dir = crate_root().join("tests");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("read tests dir") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("rs") {
            continue;
        }
        if !path.is_file() {
            continue;
        }
        let stem = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("utf-8 test file name")
            .to_string();
        out.push((stem, path));
    }
    out.sort();
    out
}

/// Source of a target plus every non-target module it pulls in with `mod x;`,
/// so a suite that hides its `nftables` use behind a shared helper still counts.
fn effective_source(path: &Path) -> String {
    let mut source = std::fs::read_to_string(path).expect("read test source");
    let dir = path.parent().expect("tests dir");
    for line in source.clone().lines() {
        let line = line.trim();
        let Some(rest) = line.strip_prefix("mod ") else {
            continue;
        };
        let Some(module) = rest.strip_suffix(';') else {
            continue;
        };
        let module_path = dir.join(module.trim()).join("mod.rs");
        if let Ok(extra) = std::fs::read_to_string(module_path) {
            source.push_str(&extra);
        }
    }
    source
}

#[test]
fn every_target_that_can_reach_host_global_state_is_gated_on_test_isolation() {
    let gated = all_isolation_targets();
    let markers = host_global_markers();
    let mut ungated_but_reaching = Vec::new();
    for (name, path) in integration_target_files() {
        let source = effective_source(&path);
        let reaches = markers.iter().any(|m| source.contains(m.as_str()));
        if reaches && !gated.contains(&name) {
            ungated_but_reaching.push(name);
        }
    }
    assert!(
        ungated_but_reaching.is_empty(),
        "these integration targets can reach the nftables table, the host ownership \
         lock, the ownership journal or its MAC key, but Cargo.toml does not declare \
         `required-features = [\"test-isolation\"]` for them, so a plain `cargo test` \
         on a Linux host runs them against the operator's LIVE enforcement state: {:?}. \
         Add a `[[test]]` block with the gate, add `mod isolation;`, and take \
         `isolation::guard()` before anything that can resolve a host-global name.",
        ungated_but_reaching
    );
}

/// The converse half. A gate in Cargo.toml is only half the protection: a gated
/// suite that never installs the isolated table still resolves `castle_table()`
/// to `sanctuary-castle` on its first nftables call. The shared module is the one
/// place that installs it, so every gated target must include it.
#[test]
fn every_gated_target_installs_the_shared_isolation_module() {
    let gated = all_isolation_targets();
    let mut missing_module = Vec::new();
    for (name, path) in integration_target_files() {
        if !gated.contains(&name) {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("read test source");
        if !source.contains("mod isolation;") {
            missing_module.push(name);
        }
    }
    assert!(
        missing_module.is_empty(),
        "these targets are gated on `test-isolation` but never pull in \
         `tests/isolation/mod.rs`, which is the only code that installs the \
         isolated nftables table and asserts the production table was never \
         resolved. Being unable to BUILD without the feature does not redirect \
         anything by itself: {:?}",
        missing_module
    );
}

/// Names the gate list in one assertion so a target that is REMOVED from it shows
/// up as a diff here rather than as a silent loss of protection. This is the one
/// place an explicit list is correct: it is the assertion's subject, not a mirror
/// of a fact stored elsewhere.
#[test]
fn the_gated_set_is_exactly_the_known_host_touching_targets() {
    // Deliberately no count in the test name: a name that carries the cardinality
    // ("...the_five_known...") goes stale the first time a target is added and
    // then reads as a lie in the CI output while the assertion itself is correct.
    let expected: BTreeSet<String> = [
        "confined_agent_id",
        "integration_dns_bypass",
        "integration_failure_modes",
        "integration_gf1_recovery",
        "integration_kernel_binding",
        "integration_linux_runtime_activation",
        "integration_manifest_and_drain",
        "linux_business_profile_selection",
        "linux_business_drain_store",
        "linux_business_drain",
        "linux_business_reconciliation",
        "linux_business_append_foundations",
        "linux_business_signed_append",
        "linux_business_signer_client",
        "linux_business_writer_protocol",
        "linux_business_writer_peer",
        "linux_business_writer_loss",
        "linux_business_writer_unit",
        "linux_business_writer_bus_replies",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    assert_eq!(
        gated_targets(),
        expected,
        "the set of isolation-gated test targets changed. Adding one is fine \
         (update this list). REMOVING one means a suite that touches the host \
         nftables table, ownership lock or journal is now reachable from a plain \
         `cargo test`."
    );
}

/// The workflow loop is the CI-side witness that every gated test binary
/// actually appeared in the `cargo test --features test-isolation` run. It must
/// stay equal to Cargo.toml's gated set, plus this ungated self-check target.
#[test]
fn linux_workflow_suite_ran_loop_matches_the_gated_target_set() {
    let mut expected = gated_targets();
    assert!(
        expected.insert(WORKFLOW_LIST_EXTRA_TARGET.to_string()),
        "the workflow's one documented extra target must not also be gated"
    );
    assert_eq!(
        workflow_suite_targets(),
        expected,
        "the Linux workflow suite-ran loop must equal the Cargo.toml \
         `test-isolation` gated target set, plus `test_isolation_gate` as the \
         one documented extra self-check target"
    );
}

// This is skip accounting only; the dedicated feature-enabled CI step runs the vectors.
#[cfg(not(feature = "legacy-raw-producer"))]
#[test]
fn skipped_integration_producer_sig_cross_lang_requires_legacy_raw_producer() {
    let manifest = std::fs::read_to_string(crate_root().join("Cargo.toml")).unwrap();
    let blocks: Vec<_> = manifest
        .split("[[test]]")
        .filter(|block| {
            block
                .lines()
                .any(|line| line == r#"name = "integration_producer_sig_cross_lang""#)
        })
        .collect();
    assert_eq!(
        blocks.len(),
        1,
        "the legacy vector target must be declared exactly once"
    );
    let features: Vec<_> = blocks[0]
        .lines()
        .filter(|line| line.starts_with("required-features"))
        .collect();
    assert_eq!(features, [r#"required-features = ["legacy-raw-producer"]"#]);
}

#[test]
fn legacy_vector_ci_step_exists_exactly_once() {
    let workflow =
        std::fs::read_to_string(crate_root().join("../.github/workflows/castle-wall-linux.yml"))
            .unwrap();
    assert_eq!(workflow.matches("run: cargo test --locked --features legacy-raw-producer --test integration_producer_sig_cross_lang").count(), 1,
        "the legacy vector CI step must execute exactly once");
}

#[test]
fn gated_boot_and_spawn_helpers_supply_selection_roots() {
    // The real-host install target is deliberately outside this gated set.
    for (name, path) in integration_target_files() {
        if !gated_targets().contains(&name) {
            continue;
        }
        let source = std::fs::read_to_string(path).unwrap();
        if source.contains("CARGO_BIN_EXE_castle-wall-daemon") {
            assert!(
                source.contains("--test-profile-root"),
                "{name} must isolate each daemon child"
            );
        }
        if source.contains(&format!("{}::{}(", "daemon", "boot")) || source.contains("boot(config")
        {
            assert!(
                source.contains("test_selector_roots"),
                "{name} must isolate each library boot"
            );
        }
    }
    let helpers = [
        (
            "integration_failure_modes.rs",
            "fresh_config",
            "test_selector_roots",
        ),
        (
            "integration_failure_modes.rs",
            "verdict_deadline_fail_stops_subprocess_nonzero_without_clean_exit_claim",
            "--test-profile-root",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "fresh_config",
            "test_selector_roots",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "fresh_confining_config",
            "test_selector_roots",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "isolation_args",
            "--test-profile-root",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "tb9_isolated_table_tail",
            "--test-profile-root",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "tb9_credential_check",
            "ISOLATED_CREDENTIAL_SCRIPT",
        ),
        (
            "integration_dns_bypass.rs",
            "boot_with_only_example_com_443_allowed",
            "test_selector_roots",
        ),
        (
            "integration_manifest_and_drain.rs",
            "boot_daemon_with_policy",
            "test_selector_roots",
        ),
        (
            "integration_manifest_and_drain.rs",
            "t3w_run",
            "--test-profile-root",
        ),
        (
            "integration_manifest_and_drain.rs",
            "tw_run",
            "--test-profile-root",
        ),
        (
            "integration_kernel_binding.rs",
            "end_to_end_nftables_then_evaluate_then_audit",
            "test_selector_roots",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "run_disarm",
            "isolation_args()",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "fatal_control_path_is_loud_and_nonzero_in_the_real_subprocess",
            "isolation_args()",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "boot_and_exit_cannot_report_success_after_a_failed_acquisition",
            "isolation_args()",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "spawn_long_running_daemon",
            "isolation_args()",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "spawn_long_running_daemon_with_extra_args",
            "isolation_args()",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "tb9_gate",
            "tb9_isolated_table_tail()",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "tb9_world_executable_binary",
            "copy",
        ),
        (
            "integration_linux_runtime_activation.rs",
            "tb10_ix_the_real_verbs_admit_the_bound_instance_under_the_shipped_directives",
            "ISOLATED_CREDENTIAL_SCRIPT",
        ),
        (
            "linux_business_profile_selection.rs",
            "main_refuses_before_all_routes_and_paths_but_legacy_continues",
            "--test-profile-root",
        ),
        (
            "linux_business_profile_selection.rs",
            "boot_config",
            "test_selector_roots",
        ),
    ];
    let mut discovered = BTreeSet::new();
    for (name, path) in integration_target_files() {
        if !gated_targets().contains(&name) {
            continue;
        }
        let source = std::fs::read_to_string(path).unwrap();
        let mut helper = "";
        for line in source.lines() {
            if let Some(rest) = line.trim_start().strip_prefix("fn ") {
                helper = rest.split('(').next().unwrap();
            }
            if line.contains("CARGO_BIN_EXE_castle-wall-daemon") || line.contains("DaemonConfig {")
            {
                discovered.insert((format!("{name}.rs"), helper.to_string()));
            }
        }
    }
    let forwarding = [
        "isolation_args",
        "tb9_isolated_table_tail",
        "tb9_credential_check",
    ];
    let expected: BTreeSet<_> = helpers
        .iter()
        .filter(|(_, helper, _)| !forwarding.contains(helper))
        .map(|(file, helper, _)| (file.to_string(), helper.to_string()))
        .collect();
    assert_eq!(
        discovered, expected,
        "audit every config builder and binary helper"
    );
    for (file, helper, proof) in helpers {
        let source = std::fs::read_to_string(crate_root().join("tests").join(file)).unwrap();
        let body = source
            .split(&format!("fn {helper}("))
            .nth(1)
            .expect("audited helper remains present")
            .split("\nfn ")
            .next()
            .unwrap();
        assert!(body.contains(proof), "{file} {helper} must carry {proof}");
    }
    let daemon = std::fs::read_to_string(crate_root().join("src/daemon.rs")).unwrap();
    assert!(daemon
        .split("fn fresh_config_in(")
        .nth(1)
        .unwrap()
        .split("\n    #[test]")
        .next()
        .unwrap()
        .contains("test_selector_roots"));
}

// Accounting only; the user-manager target runs separately on a non-root manager.
#[cfg(not(feature = "user-manager-witness"))]
#[test]
fn skipped_linux_business_writer_user_manager_requires_user_manager_witness() {
    let manifest = std::fs::read_to_string(crate_root().join("Cargo.toml")).unwrap();
    let blocks: Vec<_> = manifest
        .split("[[test]]")
        .filter(|block| {
            block
                .lines()
                .any(|line| line == r#"name = "linux_business_writer_user_manager""#)
        })
        .collect();
    assert_eq!(blocks.len(), 1);
    let features: Vec<_> = blocks[0]
        .lines()
        .filter(|line| line.starts_with("required-features"))
        .collect();
    assert_eq!(
        features,
        [r#"required-features = ["test-isolation", "user-manager-witness"]"#]
    );
    let source =
        std::fs::read_to_string(crate_root().join("tests/linux_business_writer_user_manager.rs"))
            .unwrap();
    assert!(source.contains("mod isolation;"));
    assert!(!gated_targets().contains("linux_business_writer_user_manager"));
}

// Source layout is rustfmt-checked; a gated item ends at its own indentation, including inline modules.
fn writer_production_source(source: &str) -> String {
    let mut output = String::new();
    let mut gated = false;
    let mut gated_indent = 0;
    let mut item_indent = None;
    for line in source.lines() {
        let trimmed = line.trim();
        if trimmed == "#[cfg(feature = \"test-isolation\")]" {
            if !gated {
                gated_indent = line.len() - line.trim_start().len();
            }
            gated = true;
            continue;
        }
        if gated {
            if trimmed.starts_with("#[") || trimmed.starts_with("//") || trimmed.is_empty() {
                continue;
            }
            let indent = line.len() - line.trim_start().len();
            if let Some(start) = item_indent {
                if indent == start && trimmed.starts_with('}') {
                    gated = false;
                    item_indent = None;
                }
            } else if trimmed.ends_with(';') || (indent == gated_indent && trimmed.ends_with(',')) {
                // A complete statement or field owns no following item, including a production implementation.
                gated = false;
            } else if trimmed.contains('{') && !trimmed.ends_with('}') {
                item_indent = Some(indent);
            } else if trimmed.ends_with('}') {
                gated = false;
            }
            continue;
        }
        output.push_str(line.split("//").next().unwrap_or_default());
        output.push('\n');
    }
    assert!(!gated, "complete feature-gated source item");
    output
}

#[test]
fn production_reconciler_implementation_set_is_closed() {
    fn visit(dir: &Path, implementations: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, implementations);
            } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
                let source = writer_production_source(&std::fs::read_to_string(&path).unwrap());
                implementations.extend(reconciler_implementations(&source));
            }
        }
    }
    let mut implementations = Vec::new();
    visit(&crate_root().join("src"), &mut implementations);
    // Must match execute in sanctuary-business-writer.rs: only this production implementation may supply reconciliation.
    assert_eq!(implementations, vec!["DrainReconciler"]);
}

#[test]
fn writer_execute_composes_the_ordinary_reconciler() {
    let source =
        std::fs::read_to_string(crate_root().join("src/bin/sanctuary-business-writer.rs")).unwrap();
    let production = writer_production_source(&source);
    let execute = production
        .split("fn execute()")
        .nth(1)
        .unwrap()
        .split("fn main()")
        .next()
        .unwrap();
    let fields: Vec<_> = execute
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("reconciler:"))
        .collect();
    assert_eq!(fields, vec!["reconciler: DrainReconciler::production("]);
    assert!(execute.contains("OrdinaryCheckpointProvider::production()"));
    let service =
        std::fs::read_to_string(crate_root().join("src/business_profile/writer_service.rs"))
            .unwrap();
    let entry = service.split("pub fn test_entry(").nth(1).unwrap();
    assert!(entry.contains("reconciler: DrainReconciler::production("));
    assert!(entry.contains("OrdinaryCheckpointProvider::production()"));
    assert!(service.contains("reconciler: R,"));
    assert!(service.contains("deps.reconciler,"));
}

// The compiler seals writer_service::Reconciler; this scan also pins its production implementation source.
fn reconciler_implementations(source: &str) -> Vec<String> {
    let mut implementations = Vec::new();
    for item in source.split("impl").skip(1) {
        let mut rest = item.trim_start();
        if rest.starts_with('<') {
            let mut depth = 0;
            for (index, ch) in rest.char_indices() {
                match ch {
                    '<' => depth += 1,
                    '>' => depth -= 1,
                    _ => (),
                }
                if depth == 0 {
                    rest = rest[index + 1..].trim_start();
                    break;
                }
            }
        }
        let mut words = rest.split_whitespace();
        let name = words.next().unwrap_or_default();
        if name.rsplit("::").next() == Some("Reconciler") && words.next() == Some("for") {
            let target = words.next().unwrap_or_default().trim_end_matches('{');
            implementations.push(target.to_owned());
        }
    }
    implementations
}

fn assert_gated_statement_keeps_implementation(statement: &str, implementation: &str) {
    let source = format!("#[cfg(feature = \"test-isolation\")]\n{statement}\n{implementation}\n");
    let production = writer_production_source(&source);
    assert_eq!(
        production.trim(),
        implementation,
        "following production item retained"
    );
    assert_eq!(
        reconciler_implementations(&production),
        ["Other"],
        "implementation spelling recognized"
    );
}

#[test]
fn gated_import_preserves_generic_implementation() {
    assert_gated_statement_keeps_implementation(
        "use a::{b, c};",
        "impl<T> Reconciler for Other {\n}",
    );
}

#[test]
fn gated_constant_preserves_qualified_implementation() {
    assert_gated_statement_keeps_implementation(
        "const VALUE: bool = { true };",
        "impl path::Reconciler for Other {\n}",
    );
}

#[test]
fn gated_static_preserves_combined_implementation() {
    assert_gated_statement_keeps_implementation(
        "static VALUE: [u8; 1] = { [0] };",
        "impl<T: Bound<U>> path::Reconciler for Other {\n}",
    );
}

#[test]
fn gated_field_preserves_the_following_production_implementation() {
    for field in ["fixture: Option<Fixture>,", "fixture: None,"] {
        let source = format!(
            "struct Config {{\n    #[cfg(feature = \"test-isolation\")]\n    {field}\n}}\nimpl Reconciler for Other {{\n}}\n"
        );
        let production = writer_production_source(&source);
        assert_eq!(
            production, "struct Config {\n}\nimpl Reconciler for Other {\n}\n",
            "only the isolated field is removed"
        );
        assert_eq!(reconciler_implementations(&production), ["Other"]);
    }
    let function = "#[cfg(feature = \"test-isolation\")]\nfn isolated(\n    argument: (),\n) {\n    impl Reconciler for Fixture {}\n}\nimpl Reconciler for Other {\n}\n";
    assert_eq!(
        writer_production_source(function).trim(),
        "impl Reconciler for Other {\n}",
        "a parameter comma never ends the gated function"
    );
}

#[test]
fn real_signer_checkpoint_status_runs_unprivileged_with_exact_count() {
    // Must match the #[ignore] in tests/support/checkpoint.rs: the root suite skips the case, so this step is its only run.
    let workflow =
        std::fs::read_to_string(crate_root().join("../.github/workflows/castle-wall-linux.yml"))
            .unwrap();
    let command = "        run: cargo test --locked --features test-isolation --test linux_business_append_foundations checkpoint::real_null_status_refuses_genesis_and_settled_with_populated_controls -- --ignored 2>&1 | tee /dev/stderr | grep -Eq '^test result. ok. 1 passed; 0 failed; 0 ignored;'\n";
    assert_eq!(workflow.matches(command).count(), 1);
    let at = workflow.find(command).unwrap();
    let step = &workflow[workflow[..at].rfind("      - name: ").unwrap()..at];
    assert!(
        !step.contains("sudo"),
        "the real signer checkpoint status step must not run as root"
    );
    assert!(step.contains("working-directory: castle-wall-daemon"));
}

#[test]
fn signed_append_workflow_selection_has_exact_count() {
    let workflow =
        std::fs::read_to_string(crate_root().join("../.github/workflows/castle-wall-linux.yml"))
            .unwrap();
    assert!(workflow.contains("cargo test --locked --features test-isolation --test linux_business_signed_append real_wall_writer_drain_commit_and_original_with_synthetic_signer 2>&1 | tee /dev/stderr | grep -Eq '^test result. ok. 1 passed; 0 failed; 0 ignored;'"));
    // The root step skips the signed append cases only because the next step
    // runs the whole suite under its own bound; each half is useless alone.
    let step = |name: &str| {
        let start = workflow
            .find(&format!("- name: {name}"))
            .unwrap_or_else(|| panic!("workflow step {name}"));
        let rest = &workflow[start + 1..];
        &workflow[start..start + 1 + rest.find("\n      - name: ").unwrap_or(rest.len())]
    };
    let root = step("cargo test (lib + integration, as root for kernel access)");
    // Both physical lines are pinned: a positional filter on the first line
    // would drop root cases while every suite still prints its result line.
    assert!(
        root.contains(
            "sudo -E env \"PATH=$PATH\" \"TMPDIR=${TMPDIR:?}\" CARGO_TERM_COLOR=never cargo test --locked --all-targets --features test-isolation --color never \\\n            -- --test-threads=1 --skip signed_append:: --skip settlement_call_sites:: 2>&1 | tee cargo-test.log\n"
        ),
        "root step skips only the separately bounded signed append cases"
    );
    // The fixtures stay off the runner's disk, whose flushes can outlast the
    // product's request limits; must match the step of this name in the workflow.
    let memory = "- name: Give the test fixtures a memory-backed temporary directory";
    assert!(
        step(&memory["- name: ".len()..])
            .contains("\n          echo \"TMPDIR=/dev/shm/t\" >> \"$GITHUB_ENV\"\n"),
        "fixture directory step exports TMPDIR"
    );
    assert!(
        workflow.find(memory) < workflow.find("--test linux_business_signed_append"),
        "fixture directory is set before the first timed suite"
    );
    // Both modules are the whole signed append binary, so each of its cases
    // runs exactly once, in the step below. Any other skip would drop cases
    // that no other step runs as root.
    let tokens: Vec<&str> = root
        .lines()
        .filter(|line| !line.trim_start().starts_with('#'))
        .flat_map(str::split_whitespace)
        .collect();
    let mut skips = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if *token == "--skip" {
            skips.push(tokens.get(index + 1).copied().unwrap_or(""));
        } else if let Some(filter) = token.strip_prefix("--skip=") {
            skips.push(filter);
        }
    }
    assert_eq!(
        skips,
        ["signed_append::", "settlement_call_sites::"],
        "root step skips exactly the two signed append suite modules"
    );
    // Keys and values are read from a block's own lines at its indent, so a
    // comment line or a key nested deeper (such as under `with:`) is never one
    // of them. Each key and value is normalised first: surrounding spaces and
    // one pair of quotes are YAML spellings of the same scalar.
    let normalised = |text: &str| -> String {
        let text = text.trim();
        for quote in ['"', '\''] {
            if let Some(inner) = text
                .strip_prefix(quote)
                .and_then(|rest| rest.strip_suffix(quote))
            {
                return inner.to_string();
            }
        }
        text.to_string()
    };
    let entries = |block: &str, indent: usize| -> Vec<(String, String)> {
        let pad = " ".repeat(indent);
        block
            .lines()
            .skip(1)
            .filter_map(|line| line.strip_prefix(pad.as_str()))
            .filter(|rest| !rest.starts_with([' ', '#']))
            .filter_map(|rest| rest.split_once(':'))
            .map(|(key, value)| {
                let value = value.split(" #").next().unwrap_or_default();
                (normalised(key), normalised(value))
            })
            .collect()
    };
    let keys = |block: &str, indent: usize| -> Vec<String> {
        entries(block, indent)
            .into_iter()
            .map(|(key, _)| key)
            .collect()
    };
    // Every occurrence is returned, so a repeated key cannot hide behind the
    // expected one.
    let values = |block: &str, key: &str| -> Vec<String> {
        entries(block, 8)
            .into_iter()
            .filter(|(name, _)| name == key)
            .map(|(_, value)| value)
            .collect()
    };
    assert_eq!(
        values(root, "timeout-minutes"),
        ["43"],
        "root step keeps its derived bound"
    );
    let suite = step("Signed append suite, unprivileged (serial)");
    assert!(suite.contains("\n          CARGO_TERM_COLOR=never cargo test --locked --features test-isolation --color never --test linux_business_signed_append \\\n            -- --test-threads=1 2>&1 | tee signed-append-test.log\n"),
        "signed append step writes its full output to its evidence log");
    // Most graphs in this suite run the fake signer as a thread of the test
    // process; under root that full-capability peer fails the capability-dropped
    // writer's /proc/<pid>/exe read, so the suite must never run elevated.
    assert!(
        !suite.contains("sudo") && !suite.contains("SANCTUARY_EXPECT_PRIVILEGED_LINUX"),
        "signed append step runs unprivileged, with no privileged expectation"
    );
    assert!(suite.contains("          grep -Eq '^test result. ok. 388 passed; 0 failed; 10 ignored;' signed-append-test.log || {\n            echo \"FAIL: the signed append suite did not report exactly 388 passed, 0 failed, 10 ignored\"\n            exit 1\n          }\n"),
        "signed append step requires the exact count from its evidence log");
    let upload = step("Retain Linux integration and real-systemd evidence logs");
    let upload_paths: Vec<&str> = upload
        .split_once("\n          path: |\n")
        .map(|(_, list)| {
            list.lines()
                .take_while(|line| line.starts_with("            "))
                .map(str::trim)
                .filter(|path| !path.starts_with('#'))
                .collect()
        })
        .unwrap_or_default();
    assert!(
        upload_paths.contains(&"castle-wall-daemon/cargo-test.log")
            && upload_paths.contains(&"castle-wall-daemon/signed-append-test.log"),
        "evidence upload retains the root and signed append logs"
    );
    // Each log is written relative to its step's working directory, so the
    // uploaded path must be that directory joined to the log name.
    for (block, log) in [(root, "cargo-test.log"), (suite, "signed-append-test.log")] {
        let directories = values(block, "working-directory");
        let resolved: Vec<String> = directories
            .iter()
            .map(|directory| format!("{directory}/{log}"))
            .collect();
        assert!(
            resolved.len() == 1 && upload_paths.contains(&resolved[0].as_str()),
            "evidence upload path resolves under the step's working directory: {resolved:?} in {upload_paths:?}"
        );
    }
    assert_eq!(
        values(suite, "working-directory"),
        ["castle-wall-daemon"],
        "signed append step runs in the daemon crate"
    );
    assert_eq!(
        values(upload, "if"),
        ["always()"],
        "evidence upload runs after a failed, timed-out or cancelled step"
    );
    assert_eq!(
        values(suite, "timeout-minutes"),
        ["55"],
        "signed append step keeps its derived bound"
    );
    // A step-level condition or error override would let either half stop
    // gating while every text pin above still passes.
    for (name, block) in [("root", root), ("signed append", suite)] {
        let step_keys = keys(block, 8);
        assert!(
            !step_keys
                .iter()
                .any(|key| key == "if" || key == "continue-on-error"),
            "{name} step carries no step-level condition or error override: {step_keys:?}"
        );
    }
    let job_start = workflow
        .find("\n  castle-wall-linux-integration:\n")
        .expect("Linux integration job");
    let job_rest = &workflow[job_start + 1..];
    let job_end = job_rest
        .match_indices("\n  ")
        .map(|(index, _)| index)
        .find(|index| !job_rest[index + 3..].starts_with([' ', '#', '\n']))
        .unwrap_or(job_rest.len());
    let job_keys = keys(&job_rest[..job_end], 4);
    assert!(
        job_keys.contains(&"steps".to_string())
            && !job_keys
                .iter()
                .any(|key| key == "if" || key == "continue-on-error"),
        "Linux integration job carries no condition or error override: {job_keys:?}"
    );
    // A skipped dependency skips this job, and a skipped job reads as passing
    // for a required check, so the job depends on no other job.
    assert!(
        !job_keys.iter().any(|key| key == "needs"),
        "Linux integration job depends on no other job: {job_keys:?}"
    );
    // The root step leaves root-owned files in target/, which an unprivileged
    // cargo cannot update, so the unprivileged suite runs first.
    assert!(
        workflow
            .find("- name: Signed append suite, unprivileged")
            .unwrap()
            < workflow
                .find("- name: cargo test (lib + integration")
                .unwrap(),
        "the whole suite runs before the root step that skips it"
    );
}
