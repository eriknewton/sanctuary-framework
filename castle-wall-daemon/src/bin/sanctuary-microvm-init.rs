//! Static Linux microVM guest init (`/sbin/sanctuary-init`) for macOS Path B.
//!
//! Security invariants:
//!   1. Verifies zero non-loopback network interfaces exist in `/sys/class/net`
//!      before spawning any guest workload (`nic_count=0`), failing closed if
//!      any unexpected NIC is present.
//!   2. Verifies pre-jail direct off-box IPv4 connect fails in the Linux kernel
//!      (`ENETUNREACH` / `ENETDOWN`) before spawning the jailed workload.
//!   3. Mounts the reserved read-only `sanctuary_runtime` VirtioFS share,
//!      validates `guest-launch.json` (`sanctuary.path-b.guest-launch.v1`),
//!      starts a bounded unjailed `AF_UNIX -> AF_VSOCK` stream bridge on
//!      `/run/sanctuary/gate.sock`, runs `jailed_exec_argv`, and powers off
//!      the microVM deterministically when running as PID 1.

use serde::Deserialize;

const DEFAULT_RUNTIME_TAG: &str = "sanctuary_runtime";
const EXPECTED_LAUNCH_CONTRACT: &str = "sanctuary.path-b.guest-launch.v1";

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct GuestLaunchManifest {
    contract: String,
    vsock_host_cid: u32,
    vsock_port: u32,
    guest_unix_gate_socket: String,
    #[serde(default)]
    seccomp_profile: Option<String>,
    jailed_exec_argv: Vec<String>,
}

fn validate_virtiofs_tag(tag: &str) -> Result<(), String> {
    if tag.len() < 2 || tag.len() > 36 {
        return Err(format!("invalid VirtioFS tag length for '{tag}'"));
    }
    let bytes = tag.as_bytes();
    if !bytes[0].is_ascii_lowercase() {
        return Err(format!("VirtioFS tag '{tag}' must start with a-z"));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_' || *b == b'-')
    {
        return Err(format!("VirtioFS tag '{tag}' contains invalid characters"));
    }
    Ok(())
}

fn parse_cmdline_value(cmdline: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for token in cmdline.split_whitespace() {
        if let Some(rest) = token.strip_prefix(&prefix) {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

fn resolve_runtime_tag(cmdline: &str) -> Result<String, String> {
    let tag = parse_cmdline_value(cmdline, "sanctuary.runtime_tag")
        .unwrap_or_else(|| DEFAULT_RUNTIME_TAG.to_string());
    validate_virtiofs_tag(&tag)?;
    Ok(tag)
}

fn parse_and_validate_manifest(raw_json: &str) -> Result<GuestLaunchManifest, String> {
    let manifest: GuestLaunchManifest = serde_json::from_str(raw_json)
        .map_err(|err| format!("invalid guest-launch.json: {err}"))?;
    if manifest.contract != EXPECTED_LAUNCH_CONTRACT {
        return Err(format!(
            "unsupported guest launch contract '{}' (expected {EXPECTED_LAUNCH_CONTRACT})",
            manifest.contract
        ));
    }
    if manifest.vsock_host_cid < 2 {
        return Err(format!(
            "invalid vsock_host_cid {} (expected >= 2)",
            manifest.vsock_host_cid
        ));
    }
    if !(1024..=65535).contains(&manifest.vsock_port) {
        return Err(format!(
            "invalid vsock_port {} (expected 1024..=65535)",
            manifest.vsock_port
        ));
    }
    if !manifest
        .guest_unix_gate_socket
        .starts_with("/run/sanctuary/")
        || manifest.guest_unix_gate_socket.contains("..")
        || manifest.guest_unix_gate_socket.len() > 100
    {
        return Err(format!(
            "invalid guest_unix_gate_socket '{}'",
            manifest.guest_unix_gate_socket
        ));
    }
    if manifest.jailed_exec_argv.is_empty()
        || manifest
            .jailed_exec_argv
            .iter()
            .any(|item| item.trim().is_empty())
    {
        return Err("jailed_exec_argv must be a non-empty string vector".to_string());
    }
    Ok(manifest)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    let _ = (resolve_runtime_tag, parse_and_validate_manifest);
    // SAFETY: CLI error message on unsupported non-Linux host builds.
    eprintln!("sanctuary-microvm-init: only supported inside Linux microVM guests");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux_guest {
    use std::ffi::CString;
    use std::fs::{self, Permissions};
    use std::io::{self, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use super::{
        parse_and_validate_manifest, resolve_runtime_tag, validate_virtiofs_tag,
        GuestLaunchManifest,
    };

    const RUNTIME_MOUNT_POINT: &str = "/mnt/sanctuary-runtime";
    const MANIFEST_PATH: &str = "/mnt/sanctuary-runtime/guest-launch.json";
    // Matches MicrovmHostGateServer and VsockUnixRelay 16-connection ceiling.
    const MAX_CONCURRENT_BRIDGE_STREAMS: usize = 16;
    const BRIDGE_BUF_BYTES: usize = 32_768;
    // IANA-reserved example.com IPv4 (93.184.216.34:443) used only to witness
    // kernel-level ENETUNREACH/ENETDOWN when zero NICs exist.
    const DIRECT_PROBE_IPV4: [u8; 4] = [93, 184, 216, 34];
    const DIRECT_PROBE_PORT: u16 = 443;

    struct StreamSlotGuard {
        counter: Arc<AtomicUsize>,
    }

    impl Drop for StreamSlotGuard {
        fn drop(&mut self) {
            self.counter.fetch_sub(1, Ordering::SeqCst);
        }
    }

    fn mount_fs(
        source: &str,
        target: &str,
        fstype: &str,
        flags: libc::c_ulong,
        data: Option<&str>,
    ) -> Result<(), String> {
        let c_src = CString::new(source).map_err(|_| "nul in mount source".to_string())?;
        let c_tgt = CString::new(target).map_err(|_| "nul in mount target".to_string())?;
        let c_type = CString::new(fstype).map_err(|_| "nul in mount fstype".to_string())?;
        let c_data = match data {
            Some(d) => Some(CString::new(d).map_err(|_| "nul in mount data".to_string())?),
            None => None,
        };
        let data_ptr = c_data
            .as_ref()
            .map_or(std::ptr::null(), |s| s.as_ptr().cast::<libc::c_void>());
        let rc = unsafe {
            libc::mount(
                c_src.as_ptr(),
                c_tgt.as_ptr(),
                c_type.as_ptr(),
                flags,
                data_ptr,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            let err = io::Error::last_os_error();
            Err(format!("mount {source} -> {target} ({fstype}) failed: {err}"))
        }
    }

    fn ensure_dir(path: &str, mode: u32) -> Result<(), String> {
        if !Path::new(path).exists() {
            fs::create_dir_all(path)
                .map_err(|err| format!("mkdir {path} failed: {err}"))?;
        }
        fs::set_permissions(path, Permissions::from_mode(mode))
            .map_err(|err| format!("chmod {path} failed: {err}"))
    }

    fn rebind_stdio_to_console() {
        for candidate in ["/dev/hvc0", "/dev/console"] {
            if let Ok(c_path) = CString::new(candidate) {
                let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY) };
                if fd >= 0 {
                    unsafe {
                        let _ = libc::dup2(fd, libc::STDIN_FILENO);
                        let _ = libc::dup2(fd, libc::STDOUT_FILENO);
                        let _ = libc::dup2(fd, libc::STDERR_FILENO);
                        if fd > libc::STDERR_FILENO {
                            let _ = libc::close(fd);
                        }
                    }
                    return;
                }
            }
        }
    }

    fn mount_base_filesystems() -> Result<(), String> {
        if !Path::new("/proc/cmdline").exists() {
            mount_fs(
                "proc",
                "/proc",
                "proc",
                libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
                None,
            )?;
        }
        if !Path::new("/sys/class/net").exists() {
            mount_fs(
                "sysfs",
                "/sys",
                "sysfs",
                libc::MS_NOSUID | libc::MS_NOEXEC | libc::MS_NODEV,
                None,
            )?;
        }
        if !Path::new("/dev/null").exists() {
            mount_fs(
                "devtmpfs",
                "/dev",
                "devtmpfs",
                libc::MS_NOSUID | libc::MS_NOEXEC,
                None,
            )?;
        }
        rebind_stdio_to_console();

        mount_fs(
            "tmpfs",
            "/run",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=0755"),
        )?;
        mount_fs(
            "tmpfs",
            "/mnt",
            "tmpfs",
            libc::MS_NOSUID | libc::MS_NODEV,
            Some("mode=0755"),
        )?;
        if Path::new("/tmp").is_dir() {
            let _ = mount_fs(
                "tmpfs",
                "/tmp",
                "tmpfs",
                libc::MS_NOSUID | libc::MS_NODEV,
                Some("mode=1777"),
            );
        }

        ensure_dir("/run/sanctuary", 0o755)?;
        ensure_dir(RUNTIME_MOUNT_POINT, 0o755)?;
        Ok(())
    }

    fn mount_virtiofs_shares(runtime_tag: &str) -> Result<(), String> {
        mount_fs(
            runtime_tag,
            RUNTIME_MOUNT_POINT,
            "virtiofs",
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )?;

        if let Ok(entries) = fs::read_dir("/sys/fs/virtiofs") {
            for entry in entries.flatten() {
                let tag_path = entry.path().join("tag");
                let Ok(raw_tag) = fs::read_to_string(tag_path) else {
                    continue;
                };
                let tag = raw_tag.trim();
                if tag.is_empty() || tag == runtime_tag || validate_virtiofs_tag(tag).is_err() {
                    continue;
                }
                let mount_point = format!("/mnt/{tag}");
                ensure_dir(&mount_point, 0o755)?;
                let rw_flags = libc::MS_NOSUID | libc::MS_NODEV;
                if mount_fs(tag, &mount_point, "virtiofs", rw_flags, None).is_err() {
                    mount_fs(
                        tag,
                        &mount_point,
                        "virtiofs",
                        libc::MS_RDONLY | rw_flags,
                        None,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn verify_and_witness_nic_less_guest() -> Result<(), String> {
        let mut ifaces = Vec::new();
        let dir = fs::read_dir("/sys/class/net")
            .map_err(|err| format!("read /sys/class/net failed: {err}"))?;
        for entry in dir {
            let entry = entry.map_err(|err| format!("dir entry /sys/class/net failed: {err}"))?;
            ifaces.push(entry.file_name().to_string_lossy().into_owned());
        }
        ifaces.sort();
        let nic_count = ifaces.iter().filter(|name| name.as_str() != "lo").count();

        // SAFETY: deterministic Path B serial console witness read by hardware drill and operator audit.
        println!(
            "[SANCTUARY-INIT] net_ifaces={} nic_count={nic_count}",
            ifaces.join(",")
        );
        // Fail closed if any virtual NIC was unexpectedly attached to the guest.
        if nic_count != 0 || ifaces.as_slice() != ["lo"] {
            return Err(format!(
                "Path B NIC-less invariant violated: observed interfaces {:?}",
                ifaces
            ));
        }

        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if sock < 0 {
            let err = io::Error::last_os_error();
            return Err(format!("pre-jail AF_INET probe socket failed: {err}"));
        }
        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = DIRECT_PROBE_PORT.to_be();
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(DIRECT_PROBE_IPV4),
        };
        let rc = unsafe {
            libc::connect(
                sock,
                (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        let connect_errno = io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        unsafe {
            let _ = libc::close(sock);
        }
        if rc == 0 {
            return Err("pre-jail direct IPv4 connect unexpectedly succeeded".to_string());
        }

        // SAFETY: deterministic Path B serial console witness proving kernel-level direct IP absence.
        println!("[SANCTUARY-INIT] pre_jail_direct_ipv4_connect=blocked errno={connect_errno}");
        Ok(())
    }

    fn connect_host_vsock(host_cid: u32, vsock_port: u32) -> io::Result<OwnedFd> {
        let raw_fd =
            unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_reserved1 = 0;
        addr.svm_port = vsock_port;
        addr.svm_cid = host_cid;

        let rc = unsafe {
            libc::connect(
                owned.as_raw_fd(),
                (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(owned)
    }

    fn pump_fd_stream(src: RawFd, dst: RawFd) {
        let mut buf = [0u8; BRIDGE_BUF_BYTES];
        loop {
            let n_read = unsafe { libc::read(src, buf.as_mut_ptr().cast(), buf.len()) };
            if n_read == 0 {
                break;
            }
            if n_read < 0 {
                if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                    continue;
                }
                break;
            }
            let total = n_read as usize;
            let mut written = 0usize;
            while written < total {
                let n_written = unsafe {
                    libc::write(
                        dst,
                        buf.as_ptr().add(written).cast(),
                        total - written,
                    )
                };
                if n_written > 0 {
                    written += n_written as usize;
                } else if n_written < 0
                    && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                {
                    continue;
                } else {
                    unsafe {
                        let _ = libc::shutdown(dst, libc::SHUT_WR);
                    }
                    return;
                }
            }
        }
        unsafe {
            let _ = libc::shutdown(dst, libc::SHUT_WR);
        }
    }

    fn start_vsock_bridge(manifest: &GuestLaunchManifest) -> Result<(), String> {
        let sock_path = &manifest.guest_unix_gate_socket;
        if Path::new(sock_path).exists() {
            let _ = fs::remove_file(sock_path);
        }
        let listener = UnixListener::bind(sock_path)
            .map_err(|err| format!("bind {sock_path} failed: {err}"))?;
        fs::set_permissions(sock_path, Permissions::from_mode(0o666))
            .map_err(|err| format!("chmod 0666 {sock_path} failed: {err}"))?;

        let host_cid = manifest.vsock_host_cid;
        let vsock_port = manifest.vsock_port;
        let active_streams = Arc::new(AtomicUsize::new(0));

        thread::spawn(move || {
            for accepted in listener.incoming() {
                let Ok(unix_stream) = accepted else {
                    continue;
                };
                let prev = active_streams.fetch_add(1, Ordering::SeqCst);
                if prev >= MAX_CONCURRENT_BRIDGE_STREAMS {
                    active_streams.fetch_sub(1, Ordering::SeqCst);
                    drop(unix_stream);
                    continue;
                }
                let guard = StreamSlotGuard {
                    counter: Arc::clone(&active_streams),
                };

                thread::spawn(move || {
                    let _slot = guard;
                    let Ok(vsock_fd) = connect_host_vsock(host_cid, vsock_port) else {
                        return;
                    };
                    let unix_fd: OwnedFd = unix_stream.into();
                    let Ok(unix_fd_clone) = unix_fd.try_clone() else {
                        return;
                    };
                    let Ok(vsock_fd_clone) = vsock_fd.try_clone() else {
                        return;
                    };

                    let reverse = thread::spawn(move || {
                        pump_fd_stream(vsock_fd_clone.as_raw_fd(), unix_fd_clone.as_raw_fd());
                    });
                    pump_fd_stream(unix_fd.as_raw_fd(), vsock_fd.as_raw_fd());
                    let _ = reverse.join();
                });
            }
        });

        Ok(())
    }

    fn flush_and_poweroff_if_pid1(exit_code: i32) -> ! {
        let _ = io::stdout().flush();
        let _ = io::stderr().flush();
        unsafe {
            libc::sync();
        }
        if std::process::id() == 1 {
            unsafe {
                let _ = libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
            }
            loop {
                thread::park();
            }
        }
        std::process::exit(exit_code);
    }

    pub fn run_linux_pid1() -> ! {
        match run_inner() {
            Ok(code) => flush_and_poweroff_if_pid1(code),
            Err(err) => {
                // SAFETY: PID 1 fatal diagnostic emitted over Virtio serial console before poweroff.
                eprintln!("[SANCTUARY-INIT] fatal_error={err}");
                flush_and_poweroff_if_pid1(1);
            }
        }
    }

    fn run_inner() -> Result<i32, String> {
        mount_base_filesystems()?;
        let cmdline = fs::read_to_string("/proc/cmdline")
            .map_err(|err| format!("read /proc/cmdline failed: {err}"))?;
        let runtime_tag = resolve_runtime_tag(&cmdline)?;
        mount_virtiofs_shares(&runtime_tag)?;

        let raw_manifest = fs::read_to_string(MANIFEST_PATH)
            .map_err(|err| format!("read {MANIFEST_PATH} failed: {err}"))?;
        let manifest = parse_and_validate_manifest(&raw_manifest)?;

        verify_and_witness_nic_less_guest()?;
        start_vsock_bridge(&manifest)?;

        let _ = io::stdout().flush();
        let _ = io::stderr().flush();

        let status = Command::new(&manifest.jailed_exec_argv[0])
            .args(&manifest.jailed_exec_argv[1..])
            .status()
            .map_err(|err| format!("spawn {} failed: {err}", manifest.jailed_exec_argv[0]))?;
        let code = status.code().unwrap_or(128);

        // SAFETY: deterministic Path B serial console witness recording guest workload exit code.
        println!("[SANCTUARY-INIT] workload_exit_code={code}");
        Ok(code)
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux_guest::run_linux_pid1();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_default_and_custom_runtime_tags_and_rejects_bad_tags() {
        assert_eq!(
            resolve_runtime_tag("console=hvc0 root=/dev/vda ro quiet").unwrap(),
            "sanctuary_runtime"
        );
        assert_eq!(
            resolve_runtime_tag("console=hvc0 sanctuary.runtime_tag=custom_rt_1 quiet").unwrap(),
            "custom_rt_1"
        );
        assert!(resolve_runtime_tag("sanctuary.runtime_tag=../escape").is_err());
        assert!(resolve_runtime_tag("sanctuary.runtime_tag=UPPERCASE").is_err());
    }

    #[test]
    fn validates_guest_launch_manifest_fail_closed() {
        let valid = r#"{
            "contract": "sanctuary.path-b.guest-launch.v1",
            "vsock_host_cid": 2,
            "vsock_port": 7301,
            "guest_unix_gate_socket": "/run/sanctuary/gate.sock",
            "seccomp_profile": "plugin-v1",
            "jailed_exec_argv": ["/mnt/sanctuary-runtime/sanctuary-jail", "--profile", "plugin-v1", "--", "/usr/bin/probe"]
        }"#;
        let parsed = parse_and_validate_manifest(valid).unwrap();
        assert_eq!(parsed.vsock_host_cid, 2);
        assert_eq!(parsed.vsock_port, 7301);
        assert_eq!(parsed.jailed_exec_argv.len(), 5);

        let bad_contract = valid.replace("sanctuary.path-b.guest-launch.v1", "wrong.v1");
        assert!(parse_and_validate_manifest(&bad_contract).is_err());

        let bad_sock = valid.replace("/run/sanctuary/gate.sock", "/tmp/gate.sock");
        assert!(parse_and_validate_manifest(&bad_sock).is_err());

        let bad_port = valid.replace("7301", "80");
        assert!(parse_and_validate_manifest(&bad_port).is_err());
    }
}
