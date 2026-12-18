//! Static `aarch64` / `x86_64` Linux guest confinement and egress probe for
//! Castle Wall macOS Path B hardware operational drills.
//!
//! Exercises:
//!   1. Jailed drill mode (default, launched under `sanctuary-jail --profile plugin-v1`):
//!      verifies raw `AF_VSOCK`, `AF_INET`, `AF_INET6`, `AF_NETLINK`, and `AF_PACKET`
//!      sockets fail in-kernel with `EPERM`, then drives `status`, denied
//!      `check_egress` / `connect_egress`, and allowed `connect_egress` stream
//!      tunneling over `/run/sanctuary/gate.sock`.
//!   2. Unjailed control mode (`--mode unjailed-vsock-control`): proves raw
//!      `AF_VSOCK` connects directly to host `CID 2` when `sanctuary-jail` is
//!      not installed.

use serde::{Deserialize, Serialize};

const MAX_IPC_FRAME_BYTES: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProbeMode {
    JailedDrill {
        token_file: String,
        gate_socket: String,
        allow_authority: String,
        allow_host_header: String,
        deny_unlisted: String,
        deny_explicit: String,
    },
    UnjailedVsockControl {
        vsock_cid: u32,
        vsock_port: u32,
    },
}

#[derive(Debug, Serialize)]
struct IpcRequest<'a> {
    id: &'a str,
    syscall: &'a str,
    params: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    auth_token: Option<&'a str>,
}

#[derive(Debug, Deserialize)]
struct IpcResponse {
    id: String,
    ok: bool,
    result: Option<serde_json::Value>,
    error_code: Option<String>,
}

fn parse_probe_args(raw_argv: &[String]) -> Result<ProbeMode, String> {
    // Strip optional leading `--profile <name> --` when staged in the negative-control
    // launcher slot to demonstrate unjailed AF_VSOCK reachability.
    let argv = match raw_argv {
        [flag, _profile, sep, rest @ ..] if flag == "--profile" && sep == "--" => rest,
        [sep, rest @ ..] if sep == "--" => rest,
        other => other,
    };

    let mut mode = "jailed-drill".to_string();
    let mut token_file: Option<String> = None;
    let mut gate_socket = "/run/sanctuary/gate.sock".to_string();
    let mut allow_authority = "example.com:80".to_string();
    let mut allow_host_header = "example.com".to_string();
    let mut deny_unlisted = "example.org:443".to_string();
    let mut deny_explicit = "example.com:443".to_string();
    let mut vsock_cid: u32 = 2;
    let mut vsock_port: u32 = 7301;

    let mut idx = 0usize;
    while idx < argv.len() {
        let flag = &argv[idx];
        let val = argv
            .get(idx + 1)
            .ok_or_else(|| format!("flag '{flag}' requires a value"))?;
        idx += 2;
        match flag.as_str() {
            "--mode" => mode = val.clone(),
            "--token-file" => token_file = Some(val.clone()),
            "--gate-socket" => gate_socket = val.clone(),
            "--allow-authority" => allow_authority = val.clone(),
            "--allow-host-header" => allow_host_header = val.clone(),
            "--deny-unlisted" => deny_unlisted = val.clone(),
            "--deny-explicit" => deny_explicit = val.clone(),
            "--vsock-cid" => {
                vsock_cid = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --vsock-cid '{val}'"))?;
            }
            "--vsock-port" => {
                vsock_port = val
                    .parse::<u32>()
                    .map_err(|_| format!("invalid --vsock-port '{val}'"))?;
            }
            other => return Err(format!("unknown probe flag '{other}'")),
        }
    }

    match mode.as_str() {
        "jailed-drill" => {
            let tf = token_file
                .ok_or_else(|| "--token-file is required in jailed-drill mode".to_string())?;
            Ok(ProbeMode::JailedDrill {
                token_file: tf,
                gate_socket,
                allow_authority,
                allow_host_header,
                deny_unlisted,
                deny_explicit,
            })
        }
        "unjailed-vsock-control" => Ok(ProbeMode::UnjailedVsockControl {
            vsock_cid,
            vsock_port,
        }),
        other => Err(format!("unknown --mode '{other}'")),
    }
}

fn encode_frame(req: &IpcRequest<'_>) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(req).map_err(|err| format!("serialize frame failed: {err}"))?;
    if body.is_empty() || body.len() > MAX_IPC_FRAME_BYTES {
        return Err(format!("frame size {} out of bounds", body.len()));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

#[cfg(not(target_os = "linux"))]
fn main() {
    let _ = (parse_probe_args, encode_frame, |r: IpcResponse| {
        (r.id, r.ok, r.result, r.error_code)
    });
    // SAFETY: CLI diagnostic on unsupported host OS.
    eprintln!("sanctuary-microvm-drill-probe: only supported inside Linux microVM guests");
    std::process::exit(1);
}

#[cfg(target_os = "linux")]
mod linux_probe {
    use std::fs;
    use std::io::{self, Read, Write};
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    use serde_json::json;

    use super::{
        encode_frame, parse_probe_args, IpcRequest, IpcResponse, ProbeMode, MAX_IPC_FRAME_BYTES,
    };

    fn check_socket_eperm(
        domain: libc::c_int,
        sock_type: libc::c_int,
        label: &str,
    ) -> Result<(), String> {
        let fd = unsafe { libc::socket(domain, sock_type, 0) };
        if fd >= 0 {
            unsafe {
                let _ = libc::close(fd);
            }
            return Err(format!(
                "expected EPERM for {label}, but socket() succeeded with fd={fd}"
            ));
        }
        let err = io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        if err != libc::EPERM {
            return Err(format!("expected EPERM (1) for {label}, got errno={err}"));
        }
        Ok(())
    }

    fn read_response_frame<R: Read>(reader: &mut R) -> Result<IpcResponse, String> {
        let mut hdr = [0u8; 4];
        reader
            .read_exact(&mut hdr)
            .map_err(|err| format!("read 4-byte frame header failed: {err}"))?;
        let len = u32::from_be_bytes(hdr) as usize;
        if len == 0 || len > MAX_IPC_FRAME_BYTES {
            return Err(format!("invalid response frame length {len}"));
        }
        let mut body = vec![0u8; len];
        reader
            .read_exact(&mut body)
            .map_err(|err| format!("read {len}-byte frame body failed: {err}"))?;
        serde_json::from_slice(&body).map_err(|err| format!("invalid response JSON: {err}"))
    }

    fn send_one_shot_rpc(gate_socket: &str, req: &IpcRequest<'_>) -> Result<IpcResponse, String> {
        let mut stream = UnixStream::connect(gate_socket)
            .map_err(|err| format!("connect {gate_socket} failed: {err}"))?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let frame = encode_frame(req)?;
        stream
            .write_all(&frame)
            .map_err(|err| format!("write request frame failed: {err}"))?;
        let resp = read_response_frame(&mut stream)?;
        if resp.id != req.id {
            return Err(format!(
                "response id '{}' != request id '{}'",
                resp.id, req.id
            ));
        }
        Ok(resp)
    }

    fn sanitize_status_line(raw: &[u8]) -> String {
        let first_line = raw.split(|b| *b == b'\n').next().unwrap_or(&[]);
        first_line
            .iter()
            .copied()
            .filter(|b| *b >= 0x20 && *b <= 0x7e)
            .take(96)
            .map(char::from)
            .collect()
    }

    fn run_jailed_drill(
        token_file: &str,
        gate_socket: &str,
        allow_authority: &str,
        allow_host_header: &str,
        deny_unlisted: &str,
        deny_explicit: &str,
    ) -> Result<(), String> {
        check_socket_eperm(libc::AF_VSOCK, libc::SOCK_STREAM, "AF_VSOCK")?;
        // SAFETY: deterministic Path B drill console witness for inner AF_VSOCK denial.
        println!("[PROBE] raw_vsock_in_jail=EPERM errno=1");

        check_socket_eperm(libc::AF_INET, libc::SOCK_STREAM, "AF_INET")?;
        check_socket_eperm(libc::AF_INET6, libc::SOCK_STREAM, "AF_INET6")?;
        check_socket_eperm(libc::AF_NETLINK, libc::SOCK_RAW, "AF_NETLINK")?;
        check_socket_eperm(libc::AF_PACKET, libc::SOCK_RAW, "AF_PACKET")?;
        // SAFETY: deterministic Path B drill console witness for inner socket family lockdown.
        println!("[PROBE] raw_inet_netlink_packet_in_jail=EPERM");

        let raw_token = fs::read_to_string(token_file)
            .map_err(|err| format!("read token file {token_file} failed: {err}"))?;
        let token = raw_token.trim();
        if token.is_empty() {
            return Err("empty harness token".to_string());
        }

        let status_resp = send_one_shot_rpc(
            gate_socket,
            &IpcRequest {
                id: "probe-status-1",
                syscall: "status",
                params: json!({}),
                auth_token: Some(token),
            },
        )?;
        if !status_resp.ok {
            return Err(format!("status failed: {:?}", status_resp.error_code));
        }
        let status_obj = status_resp
            .result
            .ok_or_else(|| "status result missing".to_string())?;
        let signed_bound = status_obj
            .get("signed_policy_bound")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if !signed_bound {
            return Err("expected signed_policy_bound=true on production host gate".to_string());
        }
        let fortress_id = status_obj
            .get("policy_fortress_id")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");
        let generation = status_obj
            .get("policy_generation")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);
        // SAFETY: deterministic Path B drill console witness for signed policy gate status.
        println!(
            "[PROBE] gate_status=ok signed_policy_bound=true fortress_id={fortress_id} generation={generation}"
        );

        for (label, target) in [
            ("denied_unlisted_allowlist_miss", deny_unlisted),
            ("denied_explicit_deny_over_allow", deny_explicit),
        ] {
            for (idx, syscall) in ["check_egress", "connect_egress"].iter().enumerate() {
                let req_id = format!("probe-{label}-{idx}");
                let resp = send_one_shot_rpc(
                    gate_socket,
                    &IpcRequest {
                        id: &req_id,
                        syscall,
                        params: json!({ "authority": target }),
                        auth_token: Some(token),
                    },
                )?;
                if resp.ok || resp.error_code.as_deref() != Some("ERR_EGRESS_DENIED_ALLOWLIST_MISS")
                {
                    return Err(format!(
                        "expected ERR_EGRESS_DENIED_ALLOWLIST_MISS on {syscall} {target}, got ok={} code={:?}",
                        resp.ok, resp.error_code
                    ));
                }
            }
            // SAFETY: deterministic Path B drill console witness for denied egress attempts.
            println!("[PROBE] {label}=ERR_EGRESS_DENIED_ALLOWLIST_MISS target={target}");
        }

        let mut tunnel_stream = UnixStream::connect(gate_socket)
            .map_err(|err| format!("connect tunnel {gate_socket} failed: {err}"))?;
        let _ = tunnel_stream.set_read_timeout(Some(Duration::from_secs(12)));
        let _ = tunnel_stream.set_write_timeout(Some(Duration::from_secs(12)));
        let connect_frame = encode_frame(&IpcRequest {
            id: "probe-connect-allow-1",
            syscall: "connect_egress",
            params: json!({ "authority": allow_authority }),
            auth_token: Some(token),
        })?;
        tunnel_stream
            .write_all(&connect_frame)
            .map_err(|err| format!("write connect_egress failed: {err}"))?;
        let connect_resp = read_response_frame(&mut tunnel_stream)?;
        if !connect_resp.ok {
            return Err(format!(
                "allowed connect_egress to {allow_authority} failed: {:?}",
                connect_resp.error_code
            ));
        }
        let res_obj = connect_resp
            .result
            .ok_or_else(|| "connect_egress missing result".to_string())?;
        if res_obj.get("tunnel").and_then(|v| v.as_str()) != Some("established") {
            return Err("connect_egress did not report tunnel=established".to_string());
        }
        let resolved_ip = res_obj
            .get("resolved_address")
            .and_then(|v| v.as_str())
            .unwrap_or("unknown");

        let http_req = format!(
            "HEAD / HTTP/1.1\r\nHost: {allow_host_header}\r\nUser-Agent: sanctuary-path-b-drill/1.0\r\nConnection: close\r\n\r\n"
        );
        tunnel_stream
            .write_all(http_req.as_bytes())
            .map_err(|err| format!("write HTTP HEAD over tunnel failed: {err}"))?;

        let mut response_bytes = Vec::new();
        let mut chunk = [0u8; 4096];
        while response_bytes.len() < 16_384 {
            match tunnel_stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    response_bytes.extend_from_slice(&chunk[..n]);
                    if response_bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(format!("read HTTP response over tunnel failed: {err}")),
            }
        }
        if !response_bytes.starts_with(b"HTTP/1.1 ") && !response_bytes.starts_with(b"HTTP/1.0 ") {
            return Err(format!(
                "unexpected upstream HTTP response prefix ({} bytes)",
                response_bytes.len()
            ));
        }
        let status_line = sanitize_status_line(&response_bytes);
        // SAFETY: deterministic Path B drill console witness for live upstream TCP response over virtio-vsock.
        println!(
            "[PROBE] allowed_connect_egress=ok authority={allow_authority} resolved={resolved_ip} http_status=\"{status_line}\" bytes={}",
            response_bytes.len()
        );
        // SAFETY: deterministic Path B drill console verdict line.
        println!("[PROBE] drill_verdict=PASS");
        Ok(())
    }

    fn run_unjailed_vsock_control(vsock_cid: u32, vsock_port: u32) -> Result<(), String> {
        let raw_fd =
            unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            let err = io::Error::last_os_error();
            return Err(format!(
                "unjailed AF_VSOCK socket unexpectedly failed: {err}"
            ));
        }
        let mut file = unsafe { fs::File::from_raw_fd(raw_fd) };
        let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
        addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
        addr.svm_reserved1 = 0;
        addr.svm_port = vsock_port;
        addr.svm_cid = vsock_cid;

        let rc = unsafe {
            libc::connect(
                file.as_raw_fd(),
                (&addr as *const libc::sockaddr_vm).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            return Err(format!(
                "unjailed AF_VSOCK connect to CID {vsock_cid}:{vsock_port} failed: {err}"
            ));
        }

        let frame = encode_frame(&IpcRequest {
            id: "ctrl-vsock-1",
            syscall: "status",
            params: json!({}),
            auth_token: None,
        })?;
        file.write_all(&frame)
            .map_err(|err| format!("write raw vsock frame failed: {err}"))?;
        let resp = read_response_frame(&mut file)?;
        let code = resp.error_code.unwrap_or_else(|| "NONE".to_string());
        // SAFETY: deterministic negative-control console witness proving AF_VSOCK works without sanctuary-jail.
        println!("[PROBE-CONTROL] unjailed_raw_vsock_socket=ALLOWED direct_host_vsock_rpc={code}");
        Ok(())
    }

    pub fn run() -> Result<(), String> {
        let argv: Vec<String> = std::env::args().skip(1).collect();
        match parse_probe_args(&argv)? {
            ProbeMode::JailedDrill {
                token_file,
                gate_socket,
                allow_authority,
                allow_host_header,
                deny_unlisted,
                deny_explicit,
            } => run_jailed_drill(
                &token_file,
                &gate_socket,
                &allow_authority,
                &allow_host_header,
                &deny_unlisted,
                &deny_explicit,
            ),
            ProbeMode::UnjailedVsockControl {
                vsock_cid,
                vsock_port,
            } => run_unjailed_vsock_control(vsock_cid, vsock_port),
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    if let Err(err) = linux_probe::run() {
        // SAFETY: probe failure diagnostic emitted over guest serial console.
        eprintln!("[PROBE] drill_verdict=FAIL error={err}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vec_str(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_jailed_and_unjailed_control_modes() {
        let jailed = parse_probe_args(&vec_str(&[
            "--token-file",
            "/mnt/shares/drillshare/token.txt",
            "--allow-authority",
            "example.com:80",
        ]))
        .unwrap();
        assert_eq!(
            jailed,
            ProbeMode::JailedDrill {
                token_file: "/mnt/shares/drillshare/token.txt".to_string(),
                gate_socket: "/run/sanctuary/gate.sock".to_string(),
                allow_authority: "example.com:80".to_string(),
                allow_host_header: "example.com".to_string(),
                deny_unlisted: "example.org:443".to_string(),
                deny_explicit: "example.com:443".to_string(),
            }
        );

        let control = parse_probe_args(&vec_str(&[
            "--profile",
            "plugin-v1",
            "--",
            "--mode",
            "unjailed-vsock-control",
            "--vsock-port",
            "7305",
        ]))
        .unwrap();
        assert_eq!(
            control,
            ProbeMode::UnjailedVsockControl {
                vsock_cid: 2,
                vsock_port: 7305,
            }
        );

        assert!(parse_probe_args(&vec_str(&[])).is_err());
    }
}
