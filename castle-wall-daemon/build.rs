// Refuses to build the daemon on the build inputs that would compile
// curve25519-dalek's AVX-512 backend. Which inputs, why, and what stays out of
// scope are in build/compiler_guard.rs; tests/compiler_guard.rs tests that
// file. Must match .cargo/audit.toml.

#[path = "build/compiler_guard.rs"]
mod compiler_guard;

fn refuse(reason: &str) -> ! {
    panic!(
        "castle-wall-daemon refuses to build: {reason}. Build with the stable \
         toolchain named in rust-toolchain.toml, with no compiler wrapper, no \
         RUSTC_BOOTSTRAP and no `--cfg nightly`."
    );
}

fn main() {
    // A missing rerun-if-changed path keeps the build script permanently
    // stale, so the guard runs on every build and a cached pass can never
    // outlive a change Cargo does not track (see GUARDED_ENV).
    println!(
        "cargo:rerun-if-changed={}",
        compiler_guard::ALWAYS_RERUN_MARKER
    );
    for name in compiler_guard::GUARDED_ENV {
        println!("cargo:rerun-if-env-changed={name}");
    }

    if let Some(reason) = compiler_guard::environment_refusal(&|name| std::env::var_os(name)) {
        refuse(&reason);
    }

    // A compiler that cannot be run, or exits non-zero, reads as no release:
    // the guard refuses rather than guessing.
    let text = match compiler_guard::version_command(std::env::var_os("RUSTC")).output() {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    };
    if let Some(reason) = compiler_guard::release_refusal(compiler_guard::release_line(&text)) {
        refuse(&reason);
    }
}
