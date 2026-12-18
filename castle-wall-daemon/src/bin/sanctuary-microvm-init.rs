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

use std::collections::BTreeSet;

use serde::Deserialize;

const DEFAULT_RUNTIME_TAG: &str = "sanctuary_runtime";
const EXPECTED_LAUNCH_CONTRACT: &str = "sanctuary.path-b.guest-launch.v1";
const EXPECTED_JAIL_BINARY_PATH: &str = "/mnt/sanctuary-runtime/sanctuary-jail";

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
struct GuestShareMountSpec {
    tag: String,
    read_only: bool,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct GuestLaunchManifest {
    contract: String,
    vsock_host_cid: u32,
    vsock_port: u32,
    guest_unix_gate_socket: String,
    seccomp_profile: String,
    #[serde(default)]
    mounts: Vec<GuestShareMountSpec>,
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

fn is_reserved_runtime_tag(tag: &str) -> bool {
    tag.to_ascii_lowercase().replace('-', "_") == DEFAULT_RUNTIME_TAG
}

fn validate_seccomp_profile_name(profile: &str) -> Result<(), String> {
    match profile {
        "plugin-v1" | "loop-v1" => Ok(()),
        other => Err(format!(
            "unsupported seccomp_profile '{other}' (expected plugin-v1 or loop-v1)"
        )),
    }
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

    validate_seccomp_profile_name(&manifest.seccomp_profile)?;

    let mut seen_tags = BTreeSet::new();
    for mount in &manifest.mounts {
        validate_virtiofs_tag(&mount.tag)?;
        if is_reserved_runtime_tag(&mount.tag) {
            return Err(format!("mount tag '{}' is reserved", mount.tag));
        }
        if !seen_tags.insert(mount.tag.clone()) {
            return Err(format!("duplicate VirtioFS mount tag '{}'", mount.tag));
        }
    }

    if manifest.jailed_exec_argv.len() < 5
        || manifest
            .jailed_exec_argv
            .iter()
            .any(|item| item.trim().is_empty())
        || manifest.jailed_exec_argv[0] != EXPECTED_JAIL_BINARY_PATH
        || manifest.jailed_exec_argv[1] != "--profile"
        || manifest.jailed_exec_argv[2] != manifest.seccomp_profile
        || manifest.jailed_exec_argv[3] != "--"
    {
        return Err(format!(
            "jailed_exec_argv must begin with [{EXPECTED_JAIL_BINARY_PATH}, \"--profile\", \"{}\", \"--\", <program>]",
            manifest.seccomp_profile
        ));
    }
    Ok(manifest)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    let _ = (resolve_runtime_tag, parse_and_validate_manifest);
    #[cfg(unix)]
    let _ = (
        relay::set_socket_timeout_opt,
        relay::set_socket_rw_timeouts,
        relay::relay_bidirectional_fds,
    );
    // SAFETY: CLI error message on unsupported non-Linux host builds.
    eprintln!("sanctuary-microvm-init: only supported inside Linux microVM guests");
    std::process::exit(1);
}

#[cfg(unix)]
mod relay {
    use std::io;
    use std::os::unix::io::{AsRawFd, OwnedFd, RawFd};
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Instant;

    const BRIDGE_BUF_BYTES: usize = 32_768;

    pub(super) fn set_socket_timeout_opt(
        fd: RawFd,
        optname: libc::c_int,
        millis: u64,
    ) -> io::Result<()> {
        let tv = libc::timeval {
            tv_sec: (millis / 1_000) as _,
            tv_usec: ((millis % 1_000) * 1_000) as _,
        };
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                optname,
                (&tv as *const libc::timeval).cast::<libc::c_void>(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub(super) fn set_socket_rw_timeouts(fd: RawFd, millis: u64) -> io::Result<()> {
        set_socket_timeout_opt(fd, libc::SO_RCVTIMEO, millis)?;
        set_socket_timeout_opt(fd, libc::SO_SNDTIMEO, millis)
    }

    struct RelaySharedState {
        epoch: Instant,
        idle_state: Mutex<(u64, bool)>,
        eof_count: AtomicU8,
        aborted: AtomicBool,
        duplex_idle_ms: u64,
        half_close_grace_ms: u64,
    }

    impl RelaySharedState {
        fn new(duplex_idle_ms: u64, half_close_grace_ms: u64) -> Self {
            Self {
                epoch: Instant::now(),
                idle_state: Mutex::new((0, false)),
                eof_count: AtomicU8::new(0),
                aborted: AtomicBool::new(false),
                duplex_idle_ms,
                half_close_grace_ms,
            }
        }

        fn now_ms(&self) -> u64 {
            self.epoch.elapsed().as_millis() as u64
        }

        fn record_activity(&self) {
            let now = self.now_ms();
            let mut guard = match self.idle_state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.0 = now;
        }

        fn mark_half_closed(&self) {
            let now = self.now_ms();
            let mut guard = match self.idle_state.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.0 = now;
            guard.1 = true;
        }

        fn is_idle_expired(&self) -> bool {
            let (last, half_closed) = {
                let guard = match self.idle_state.lock() {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
                *guard
            };
            let idle_ms = self.now_ms().saturating_sub(last);
            let limit_ms = if half_closed {
                self.half_close_grace_ms
            } else {
                self.duplex_idle_ms
            };
            idle_ms >= limit_ms
        }

        fn abort_both(&self, fd_a: RawFd, fd_b: RawFd) {
            self.aborted.store(true, Ordering::Release);
            unsafe {
                let _ = libc::shutdown(fd_a, libc::SHUT_RDWR);
                let _ = libc::shutdown(fd_b, libc::SHUT_RDWR);
            }
        }
    }

    fn is_would_block(errno: Option<i32>) -> bool {
        matches!(errno, Some(e) if e == libc::EAGAIN || e == libc::EWOULDBLOCK)
    }

    fn pump_direction(
        src: RawFd,
        dst: RawFd,
        fd_a: RawFd,
        fd_b: RawFd,
        shared: &RelaySharedState,
    ) {
        let mut buf = [0u8; BRIDGE_BUF_BYTES];
        loop {
            if shared.aborted.load(Ordering::Acquire) {
                return;
            }
            let n_read = unsafe { libc::read(src, buf.as_mut_ptr().cast(), buf.len()) };
            if n_read == 0 {
                unsafe {
                    let _ = libc::shutdown(dst, libc::SHUT_WR);
                }
                if shared.eof_count.fetch_add(1, Ordering::AcqRel) == 0 {
                    shared.mark_half_closed();
                }
                return;
            }
            if n_read < 0 {
                let errno = io::Error::last_os_error().raw_os_error();
                if errno == Some(libc::EINTR) {
                    continue;
                }
                if is_would_block(errno) {
                    if shared.aborted.load(Ordering::Acquire) || shared.is_idle_expired() {
                        shared.abort_both(fd_a, fd_b);
                        return;
                    }
                    continue;
                }
                shared.abort_both(fd_a, fd_b);
                return;
            }
            shared.record_activity();
            let total = n_read as usize;
            let mut written = 0usize;
            while written < total {
                if shared.aborted.load(Ordering::Acquire) {
                    return;
                }
                let n_written = unsafe {
                    libc::write(
                        dst,
                        buf.as_ptr().add(written).cast(),
                        total - written,
                    )
                };
                if n_written > 0 {
                    written += n_written as usize;
                    shared.record_activity();
                } else {
                    let errno = io::Error::last_os_error().raw_os_error();
                    if n_written < 0 && errno == Some(libc::EINTR) {
                        continue;
                    }
                    if n_written < 0 && is_would_block(errno) {
                        if shared.aborted.load(Ordering::Acquire) || shared.is_idle_expired() {
                            shared.abort_both(fd_a, fd_b);
                            return;
                        }
                        continue;
                    }
                    shared.abort_both(fd_a, fd_b);
                    return;
                }
            }
        }
    }

    pub(super) fn relay_bidirectional_fds(
        fd_a: OwnedFd,
        fd_b: OwnedFd,
        poll_ms: u64,
        duplex_idle_ms: u64,
        half_close_grace_ms: u64,
    ) {
        if set_socket_rw_timeouts(fd_a.as_raw_fd(), poll_ms).is_err()
            || set_socket_rw_timeouts(fd_b.as_raw_fd(), poll_ms).is_err()
        {
            return;
        }
        let Ok(fd_a_clone) = fd_a.try_clone() else {
            return;
        };
        let Ok(fd_b_clone) = fd_b.try_clone() else {
            return;
        };
        let shared = Arc::new(RelaySharedState::new(duplex_idle_ms, half_close_grace_ms));
        let shared_rev = Arc::clone(&shared);
        let reverse = thread::spawn(move || {
            let a_raw = fd_a_clone.as_raw_fd();
            let b_raw = fd_b_clone.as_raw_fd();
            pump_direction(b_raw, a_raw, a_raw, b_raw, &shared_rev);
        });
        let a_raw = fd_a.as_raw_fd();
        let b_raw = fd_b.as_raw_fd();
        pump_direction(a_raw, b_raw, a_raw, b_raw, &shared);
        let _ = reverse.join();
    }
}

#[cfg(target_os = "linux")]
mod linux_guest {
    use std::ffi::CString;
    use std::fs::{self, Permissions};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;

    use super::relay::{relay_bidirectional_fds, set_socket_rw_timeouts, set_socket_timeout_opt};
    use super::{
        is_reserved_runtime_tag, parse_and_validate_manifest, resolve_runtime_tag,
        GuestLaunchManifest, GuestShareMountSpec,
    };

    const RUNTIME_MOUNT_POINT: &str = "/mnt/sanctuary-runtime";
    const USER_SHARES_MOUNT_ROOT: &str = "/mnt/shares";
    const MANIFEST_PATH: &str = "/mnt/sanctuary-runtime/guest-launch.json";
    // Matches MicrovmHostGateServer and VsockUnixRelay 16-connection ceiling.
    const MAX_CONCURRENT_BRIDGE_STREAMS: usize = 16;
    const DIRECT_CONNECT_TIMEOUT_MS: u64 = 2_000;
    const VSOCK_CONNECT_TIMEOUT_MS: u64 = 5_000;
    const RELAY_POLL_INTERVAL_MS: u64 = 250;
    const RELAY_DUPLEX_IDLE_TIMEOUT_MS: u64 = 60_000;
    const HALF_CLOSE_GRACE_MS: u64 = 2_000;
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

        ensure_dir("/run/sanctuary", 0o700)?;
        ensure_dir(RUNTIME_MOUNT_POINT, 0o755)?;
        ensure_dir(USER_SHARES_MOUNT_ROOT, 0o755)?;
        Ok(())
    }

    fn mount_runtime_share(runtime_tag: &str) -> Result<(), String> {
        mount_fs(
            runtime_tag,
            RUNTIME_MOUNT_POINT,
            "virtiofs",
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
            None,
        )
    }

    fn mount_declared_user_shares(
        runtime_tag: &str,
        mounts: &[GuestShareMountSpec],
    ) -> Result<(), String> {
        for spec in mounts {
            if spec.tag == runtime_tag || is_reserved_runtime_tag(&spec.tag) {
                return Err(format!(
                    "declared mount tag '{}' collides with runtime_tag",
                    spec.tag
                ));
            }
            let mount_point = format!("{USER_SHARES_MOUNT_ROOT}/{}", spec.tag);
            ensure_dir(&mount_point, 0o755)?;
            let flags = if spec.read_only {
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV
            } else {
                libc::MS_NOSUID | libc::MS_NODEV
            };
            mount_fs(&spec.tag, &mount_point, "virtiofs", flags, None)?;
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
        let owned_sock = unsafe { OwnedFd::from_raw_fd(sock) };
        set_socket_timeout_opt(
            owned_sock.as_raw_fd(),
            libc::SO_SNDTIMEO,
            DIRECT_CONNECT_TIMEOUT_MS,
        )
        .map_err(|err| format!("pre-jail SO_SNDTIMEO failed: {err}"))?;

        let mut addr: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_port = DIRECT_PROBE_PORT.to_be();
        addr.sin_addr = libc::in_addr {
            s_addr: u32::from_ne_bytes(DIRECT_PROBE_IPV4),
        };
        let rc = unsafe {
            libc::connect(
                owned_sock.as_raw_fd(),
                (&addr as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        let connect_errno = io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        drop(owned_sock);
        if rc == 0 {
            return Err("pre-jail direct IPv4 connect unexpectedly succeeded".to_string());
        }
        match connect_errno {
            libc::ENETUNREACH | libc::ENETDOWN => {}
            other => {
                return Err(format!(
                    "pre-jail direct IPv4 connect returned unexpected errno={other} (expected ENETUNREACH or ENETDOWN)"
                ));
            }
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
        set_socket_timeout_opt(owned.as_raw_fd(), libc::SO_SNDTIMEO, VSOCK_CONNECT_TIMEOUT_MS)?;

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
        set_socket_rw_timeouts(owned.as_raw_fd(), VSOCK_CONNECT_TIMEOUT_MS)?;
        Ok(owned)
    }

    fn verify_pre_jail_vsock_reachability(host_cid: u32, vsock_port: u32) -> Result<(), String> {
        let vsock_fd = connect_host_vsock(host_cid, vsock_port)
            .map_err(|err| format!("pre-jail AF_VSOCK connect to CID {host_cid}:{vsock_port} failed: {err}"))?;
        set_socket_rw_timeouts(vsock_fd.as_raw_fd(), VSOCK_CONNECT_TIMEOUT_MS)
            .map_err(|err| format!("pre-jail AF_VSOCK timeout config failed: {err}"))?;
        let mut file = fs::File::from(vsock_fd);
        let probe_body = br#"{"id":"init-vsock-witness","syscall":"status","params":{}}"#;
        let mut frame = Vec::with_capacity(4 + probe_body.len());
        frame.extend_from_slice(&(probe_body.len() as u32).to_be_bytes());
        frame.extend_from_slice(probe_body);
        file.write_all(&frame)
            .map_err(|err| format!("pre-jail AF_VSOCK write failed: {err}"))?;

        let mut hdr = [0u8; 4];
        file.read_exact(&mut hdr)
            .map_err(|err| format!("pre-jail AF_VSOCK read header failed: {err}"))?;
        let resp_len = u32::from_be_bytes(hdr) as usize;
        if resp_len == 0 || resp_len > 65_536 {
            return Err(format!("pre-jail AF_VSOCK unexpected frame length {resp_len}"));
        }
        let mut resp_buf = vec![0u8; resp_len];
        file.read_exact(&mut resp_buf)
            .map_err(|err| format!("pre-jail AF_VSOCK read body failed: {err}"))?;
        let parsed: serde_json::Value = serde_json::from_slice(&resp_buf)
            .map_err(|err| format!("pre-jail AF_VSOCK invalid JSON reply: {err}"))?;
        let code = parsed
            .get("error_code")
            .and_then(|v| v.as_str())
            .unwrap_or("NONE");
        if code != "ERR_UNAUTHORIZED" {
            return Err(format!(
                "pre-jail unauthenticated AF_VSOCK probe expected ERR_UNAUTHORIZED, got {code}"
            ));
        }
        // SAFETY: deterministic Path B serial console witness proving raw AF_VSOCK works pre-jail.
        println!(
            "[SANCTUARY-INIT] pre_jail_raw_vsock_connect=ALLOWED direct_host_vsock_rpc={code}"
        );
        Ok(())
    }

    fn start_vsock_bridge(manifest: &GuestLaunchManifest) -> Result<(), String> {
        let sock_path = &manifest.guest_unix_gate_socket;
        if Path::new(sock_path).exists() {
            let _ = fs::remove_file(sock_path);
        }
        let listener = UnixListener::bind(sock_path)
            .map_err(|err| format!("bind {sock_path} failed: {err}"))?;
        fs::set_permissions(sock_path, Permissions::from_mode(0o600))
            .map_err(|err| format!("chmod 0600 {sock_path} failed: {err}"))?;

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
                    let unix_fd: OwnedFd = unix_stream.into();
                    let Ok(vsock_fd) = connect_host_vsock(host_cid, vsock_port) else {
                        return;
                    };
                    relay_bidirectional_fds(
                        unix_fd,
                        vsock_fd,
                        RELAY_POLL_INTERVAL_MS,
                        RELAY_DUPLEX_IDLE_TIMEOUT_MS,
                        HALF_CLOSE_GRACE_MS,
                    );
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
        mount_runtime_share(&runtime_tag)?;

        let raw_manifest = fs::read_to_string(MANIFEST_PATH)
            .map_err(|err| format!("read {MANIFEST_PATH} failed: {err}"))?;
        let manifest = parse_and_validate_manifest(&raw_manifest)?;
        mount_declared_user_shares(&runtime_tag, &manifest.mounts)?;

        verify_and_witness_nic_less_guest()?;
        verify_pre_jail_vsock_reachability(manifest.vsock_host_cid, manifest.vsock_port)?;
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
    fn validates_guest_launch_manifest_and_enforces_jail_wrapper_and_mounts() {
        let valid = r#"{
            "contract": "sanctuary.path-b.guest-launch.v1",
            "vsock_host_cid": 2,
            "vsock_port": 7301,
            "guest_unix_gate_socket": "/run/sanctuary/gate.sock",
            "seccomp_profile": "plugin-v1",
            "mounts": [{"tag": "drillshare", "read_only": true}],
            "jailed_exec_argv": ["/mnt/sanctuary-runtime/sanctuary-jail", "--profile", "plugin-v1", "--", "/usr/bin/probe"]
        }"#;
        let parsed = parse_and_validate_manifest(valid).unwrap();
        assert_eq!(parsed.vsock_host_cid, 2);
        assert_eq!(parsed.vsock_port, 7301);
        assert_eq!(parsed.seccomp_profile, "plugin-v1");
        assert_eq!(
            parsed.mounts,
            vec![GuestShareMountSpec {
                tag: "drillshare".to_string(),
                read_only: true,
            }]
        );
        assert_eq!(parsed.jailed_exec_argv.len(), 5);

        let bad_contract = valid.replace("sanctuary.path-b.guest-launch.v1", "wrong.v1");
        assert!(parse_and_validate_manifest(&bad_contract).is_err());

        let bad_sock = valid.replace("/run/sanctuary/gate.sock", "/tmp/gate.sock");
        assert!(parse_and_validate_manifest(&bad_sock).is_err());

        let bad_port = valid.replace("7301", "80");
        assert!(parse_and_validate_manifest(&bad_port).is_err());

        let bad_profile = valid.replace("\"plugin-v1\"", "\"bogus-v9\"");
        assert!(parse_and_validate_manifest(&bad_profile).is_err());

        let unjailed = valid.replace(
            "\"/mnt/sanctuary-runtime/sanctuary-jail\", \"--profile\", \"plugin-v1\", \"--\", ",
            "",
        );
        assert!(parse_and_validate_manifest(&unjailed).is_err());

        let mismatched_profile = valid.replace(
            "\"--profile\", \"plugin-v1\"",
            "\"--profile\", \"loop-v1\"",
        );
        assert!(parse_and_validate_manifest(&mismatched_profile).is_err());

        let reserved_mount = valid.replace("\"drillshare\"", "\"sanctuary_runtime\"");
        assert!(parse_and_validate_manifest(&reserved_mount).is_err());

        let hyphen_reserved = valid.replace("\"drillshare\"", "\"sanctuary-runtime\"");
        assert!(parse_and_validate_manifest(&hyphen_reserved).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn relay_forwards_shut_wr_keeps_active_reverse_stream_past_grace_and_bounds_silent_peer() {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;
        use std::thread;
        use std::time::{Duration, Instant};

        // (a) Client half-closes (`SHUT_WR`) while upstream streams chunks for ~280ms (> 120ms half_close_grace_ms)
        let (mut client_a, relay_a) = UnixStream::pair().unwrap();
        let (relay_b, mut upstream_b) = UnixStream::pair().unwrap();
        let relay_job = thread::spawn(move || {
            relay::relay_bidirectional_fds(relay_a.into(), relay_b.into(), 25, 2_000, 120);
        });
        let upstream_job = thread::spawn(move || {
            let mut req = Vec::new();
            upstream_b.read_to_end(&mut req).unwrap();
            assert_eq!(req, b"GET /stream\n");
            for idx in 1..=7 {
                thread::sleep(Duration::from_millis(40));
                upstream_b.write_all(format!("part-{idx};").as_bytes()).unwrap();
            }
            let _ = upstream_b.shutdown(Shutdown::Write);
        });
        client_a.write_all(b"GET /stream\n").unwrap();
        client_a.shutdown(Shutdown::Write).unwrap();
        let mut resp = String::new();
        client_a.read_to_string(&mut resp).unwrap();
        assert_eq!(resp, "part-1;part-2;part-3;part-4;part-5;part-6;part-7;");
        upstream_job.join().unwrap();
        relay_job.join().unwrap();

        // (b) Silent upstream after client FIN tears down within half_close_grace_ms
        let (client_s, relay_sa) = UnixStream::pair().unwrap();
        let (relay_sb, _silent_upstream) = UnixStream::pair().unwrap();
        let start = Instant::now();
        let silent_job = thread::spawn(move || {
            relay::relay_bidirectional_fds(relay_sa.into(), relay_sb.into(), 25, 2_000, 100);
        });
        client_s.shutdown(Shutdown::Write).unwrap();
        silent_job.join().unwrap();
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(80),
            "silent peer tore down before half-close grace elapsed ({elapsed:?})"
        );
        assert!(elapsed < Duration::from_millis(1_500));
    }
}
