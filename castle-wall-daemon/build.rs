// Refuses to build the daemon on any input that would compile
// curve25519-dalek's AVX-512 backend. The reasons and the inputs are in
// build/compiler_guard.rs; tests/compiler_guard.rs tests that file.
// Must match .cargo/audit.toml.

#[path = "build/compiler_guard.rs"]
mod compiler_guard;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=build/compiler_guard.rs");
    for name in ["RUSTC", "RUSTC_WRAPPER", "RUSTC_BOOTSTRAP", "CARGO_CFG_NIGHTLY"] {
        println!("cargo:rerun-if-env-changed={name}");
    }

    let output = compiler_guard::version_command(
        std::env::var_os("RUSTC"),
        std::env::var_os("RUSTC_WRAPPER"),
    )
    .output();
    // A compiler that cannot be run, or exits non-zero, reads as no release:
    // the guard refuses rather than guessing.
    let text = match output {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
        _ => String::new(),
    };
    let release = compiler_guard::release_line(&text);

    if let Some(reason) = compiler_guard::refusal(release, &|name| std::env::var_os(name)) {
        panic!(
            "castle-wall-daemon refuses to build: {reason}. \
             Build with the stable toolchain named in rust-toolchain.toml, \
             with no RUSTC_BOOTSTRAP and no `--cfg nightly`."
        );
    }
}
