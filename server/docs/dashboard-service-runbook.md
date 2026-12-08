# Standalone dashboard service on macOS

These commands install a per-user dashboard at one loopback address. Real Mac
acceptance is **NOT yet proven**. Linux tests exercise the command, production
standalone boot and HTTP authentication with an injected launchctl boundary.
They do not prove login, Keychain, launchd restart or reboot behavior.

## Install once

Use an initialized fortress, a stable installed Node interpreter and CLI, and
an ordinary macOS user session. Do not use sudo. Stop any interactive dashboard
using the chosen port first.

```sh
sanctuary dashboard install-service --fortress /absolute/path/to/fortress --port 3501
```

The command checks the runtime and port, prints a new operator token once,
stores only its SHA-256 digest, installs the LaunchAgent, and checks both
launchctl and the HTTP listener. Save the printed token in your password
manager. A healthy second install retains the credential and changes nothing.
A fresh token is not recoverable from its saved digest.

The service runs `sanctuary dashboard` with `--allow-park`, `--no-open`, an
absolute fortress and an explicit port on `127.0.0.1`. The MCP server is not
started. If host-local custody cannot unlock the existing fortress, the
listener stays up locked. Open the printed address, supply the operator token,
and complete the fortress unlock when needed.

Failure modes:

- A checkout, temporary executable or unsupported version-manager path is
  refused with exit 78. Use the stable installed runtime.
- Root, other platforms, remote binding and a foreign port owner are refused
  before installation writes. A malformed saved credential is a refusal,
  never an automatic replacement.
- An explicit configured token or `auto` must be removed before installing
  this managed credential. Ordinary dashboard starts retain their existing
  environment/configuration token behavior. Explicit tokens still take
  precedence on a subsequent service start, without being printed there.
- Redirected stdout is refused unless you explicitly pass
  `--allow-token-output`. That flag authorizes the destination to receive the
  token; choose its destination deliberately.
- A bootstrap or verification failure reports rollback. Only artifacts this
  invocation created are removed. Exit 3 means rollback did not complete;
  inspect status before retrying.

## Check, rotate, remove

```sh
sanctuary dashboard service-status
sanctuary dashboard rotate-token
sanctuary dashboard uninstall-service
```

Status reports installation, running state, locked/unlocked state, the address,
fortress, saved credential state and last reported launchd exit. It reads no
Keychain secret. It exits 0 only when the installed process is running and its
own HTTP instance answers. A stale status record alone is not health evidence.

Rotation prompts without echo for the current token when the job is loaded,
so it can verify the old token's rejection over HTTP. It prints the new token
before atomically replacing the digest, restarts the loaded job, and verifies
new-token acceptance and old-token rejection. Retain the newly printed token
even if restart verification fails. Interruption before publication leaves the
old credential; interruption after publication leaves the new credential for
the next start. An already running process may still accept the old token until
it restarts. There is no plaintext token backup on disk.

Uninstall unloads the job and removes the plist, credential and service status
record. It leaves fortress data and logs and is safe to repeat. The general
`sanctuary uninstall` also attempts this removal and reports residue when it
cannot remove the per-user service from the current session.

All four verbs accept `--help` and refuse unknown flags. Exit codes are 0 for
success, 1 for a failed operation or unsupported host, 2 for invalid arguments,
3 for incomplete rollback, and 78 for an unsuitable runtime.

## Files and diagnosis

The plist is `~/Library/LaunchAgents/ai.sanctuaryprotocol.dashboard.plist`.
The credential lives in `<fortress>/dashboard-service/operator.sha256`, mode
0600 under a 0700 parent, outside the encrypted state store. A missing file in
service mode, symlink, wrong owner, wrong mode, malformed digest or wrong
length prevents startup. Restore the intended permissions/ownership or use an
attended reinstall; do not substitute another credential source silently.

Logs are `<fortress>/logs/dashboard.log` and `dashboard.err.log`, each mode
0600 under a 0700 directory. Each service output stream is capped at one MiB;
a write that would overflow discards older contents. The service bounds these
files itself because launchd does not rotate them. Service starts print no
operator token or token hint.

If the port is lost between preflight and bind, the service exits cleanly.
Its `SuccessfulExit=false` KeepAlive condition stops automatic retry on that
exit; crashes remain eligible for restart, throttled to five seconds. Status
then reports not running and the last exit. Free the port, then request a
start in the installing user's session:

```sh
launchctl kickstart gui/$(id -u)/ai.sanctuaryprotocol.dashboard
sanctuary dashboard service-status
```

Run only one lifecycle command at a time. File ownership and a one-way digest
do **not** defend against a program that can rewrite the operator's files.
The readable digest alone is not an operator bearer token.

## Attended Mac checklist: all items remain unproven

- [ ] Install with real launchctl in the intended GUI user domain. Verify the
  loaded argv, PID, pinned fortress, address and status output. A different
  process answering that port must not count as success.
- [ ] Lock and unlock the login Keychain in that session. Verify locked startup
  stays reachable and the attended unlock restores the intended fortress.
  A service that only works in an interactive shell has not passed this check.
- [ ] Crash the supervised child. Verify a new PID at the same address and
  authenticate with the original token. Check both logs for disclosure.
- [ ] Log out and log in, then reboot and log in. Verify the same address and
  token each time, including the initially locked Keychain case.
- [ ] Rotate while loaded; prove the new token works and the old one is refused.
  Interrupt an attended rotation and verify recovery with a retained token.
- [ ] Exercise a port collision, inspect the stopped state, then recover.
- [ ] Uninstall twice and verify the job and credential are absent while
  fortress data and logs remain.

Capture those observations before claiming Mac service acceptance. Nothing in
this runbook upgrades README or assurance-matrix claims.
