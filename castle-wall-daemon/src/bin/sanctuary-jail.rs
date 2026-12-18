use std::os::unix::process::CommandExt;
use std::process::{self, Command};

use castle_wall_daemon::jail::{self, SeccompProfile};

#[derive(Debug, PartialEq, Eq)]
struct ParsedJailArgs {
    profile: SeccompProfile,
    program: String,
    args: Vec<String>,
}

fn main() {
    if let Err(err) = run() {
        // SAFETY: sanctuary-jail is a CLI preamble; stderr is the operator
        // contract for usage, confinement, and exec failures.
        eprintln!("sanctuary-jail: {err}");
        process::exit(1);
    }
}

fn parse_profile_name(raw: &str) -> Result<SeccompProfile, String> {
    match raw {
        "loop-v1" => Ok(SeccompProfile::LoopV1),
        "plugin-v1" => Ok(SeccompProfile::PluginV1),
        other => Err(format!(
            "unknown seccomp profile '{other}' (expected loop-v1 or plugin-v1)"
        )),
    }
}

fn profile_label(profile: SeccompProfile) -> &'static str {
    match profile {
        SeccompProfile::LoopV1 => "loop-v1",
        SeccompProfile::PluginV1 => "plugin-v1",
    }
}

fn parse_jail_args(argv: &[String]) -> Result<ParsedJailArgs, String> {
    let split = argv
        .iter()
        .position(|arg| arg == "--")
        .ok_or_else(usage_error)?;
    let pre_args = &argv[..split];
    let profile = match pre_args {
        [] => SeccompProfile::LoopV1,
        [flag, value] if flag == "--profile" => parse_profile_name(value)?,
        _ => return Err(usage_error()),
    };

    let command_argv = &argv[(split + 1)..];
    let program = command_argv.first().ok_or_else(usage_error)?;
    if program.is_empty() {
        return Err(usage_error());
    }

    Ok(ParsedJailArgs {
        profile,
        program: program.clone(),
        args: command_argv[1..].to_vec(),
    })
}

fn run() -> Result<(), String> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let parsed = parse_jail_args(&argv)?;

    jail::confine_current_process_with_profile(parsed.profile).map_err(|err| err.to_string())?;

    let label = profile_label(parsed.profile);
    // SAFETY: the "[JAIL]" stderr marker is the drill/operator evidence
    // contract: run-launcher-integration-drill.sh and CI smoke harnesses grep
    // for the substring "launcher-applied seccomp-deny-AF_VSOCK installed".
    eprintln!(
        "[JAIL] launcher-applied seccomp-deny-AF_VSOCK installed before plugin exec (sanctuary-jail) profile={label}"
    );

    let mut command = Command::new(&parsed.program);
    command.args(&parsed.args);
    let err = command.exec();
    Err(format!("exec failed for {}: {err}", parsed.program))
}

fn usage_error() -> String {
    "usage: sanctuary-jail [--profile <loop-v1|plugin-v1>] -- <program> [args...]".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_str(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn defaults_empty_pre_args_to_loop_v1() {
        let parsed = parse_jail_args(&vec_str(&["--", "/bin/echo", "hello"])).unwrap();
        assert_eq!(
            parsed,
            ParsedJailArgs {
                profile: SeccompProfile::LoopV1,
                program: "/bin/echo".to_string(),
                args: vec_str(&["hello"]),
            }
        );
    }

    #[test]
    fn parses_explicit_loop_v1_and_plugin_v1_profiles() {
        let loop_parsed =
            parse_jail_args(&vec_str(&["--profile", "loop-v1", "--", "/bin/true"])).unwrap();
        assert_eq!(loop_parsed.profile, SeccompProfile::LoopV1);
        assert_eq!(loop_parsed.program, "/bin/true");
        assert!(loop_parsed.args.is_empty());

        let plugin_parsed = parse_jail_args(&vec_str(&[
            "--profile",
            "plugin-v1",
            "--",
            "/usr/bin/probe",
            "--run",
        ]))
        .unwrap();
        assert_eq!(plugin_parsed.profile, SeccompProfile::PluginV1);
        assert_eq!(plugin_parsed.program, "/usr/bin/probe");
        assert_eq!(plugin_parsed.args, vec_str(&["--run"]));
    }

    #[test]
    fn fails_closed_on_missing_separator_or_empty_command() {
        assert!(parse_jail_args(&vec_str(&[])).is_err());
        assert!(parse_jail_args(&vec_str(&["/bin/true"])).is_err());
        assert!(parse_jail_args(&vec_str(&["--"])).is_err());
        assert!(parse_jail_args(&vec_str(&["--profile", "plugin-v1", "--"])).is_err());
        assert!(parse_jail_args(&vec_str(&["--", ""])).is_err());
    }

    #[test]
    fn fails_closed_on_unknown_flags_or_unknown_profiles() {
        assert!(
            parse_jail_args(&vec_str(&["--profile", "unknown-v2", "--", "/bin/true"])).is_err()
        );
        assert!(parse_jail_args(&vec_str(&["--profile=plugin-v1", "--", "/bin/true"])).is_err());
        assert!(parse_jail_args(&vec_str(&["--unknown", "--", "/bin/true"])).is_err());
        assert!(parse_jail_args(&vec_str(&[
            "--profile",
            "plugin-v1",
            "--extra",
            "--",
            "/bin/true"
        ]))
        .is_err());
    }
}
