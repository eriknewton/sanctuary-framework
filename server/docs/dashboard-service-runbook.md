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
sanctuary dashboard install-service --fortress /absolute/path/to/fortress --port 3502
```

The command checks the runtime and port, prints a new operator token once,
stores only its SHA-256 digest, installs the LaunchAgent, and checks both
launchctl and the HTTP listener. Save the printed token in your password
manager. A healthy second install proves the configured token, when present,
and retains the credential when it is already in force.
A fresh token is not recoverable from its saved digest.

The service runs `sanctuary dashboard` with `--allow-park`, `--no-open`, an
absolute fortress and an explicit port on `127.0.0.1`. The MCP server is not
started. If host-local custody is unavailable, such as while the Keychain is
locked, the listener stays up locked. Only a rejection with no unreadable
credential source stops startup with a reason in service-status. Install and status identify a parked
listener as "running but LOCKED". Run:

```sh
sanctuary dashboard unlock
# To use a recovery key instead of a passphrase:
sanctuary dashboard unlock --recovery
```

The command verifies the installed process before prompting, without echo, for
the operator token and passphrase or recovery key. It sends them only after the
health proof succeeds, and reports unlocked only after another proof. An already
unlocked service exits 0. If it unlocked while you typed, the command says it
was already unlocked and this passphrase was not checked. Otherwise a wrong
answer says "Unlock failed" and exits 1. Confirmation can take up to ten seconds.
Open the printed address and use its Paste operator token dialog for decisions.
Tokenless loopback reads behave as on a hand-started dashboard; approval details,
decisions and unlock still need the operator credential.

Failure modes:

- A checkout, temporary executable or unsupported version-manager path is
  refused with exit 78. Use the stable installed runtime.
- Root, other platforms, remote binding and a foreign port owner are refused
  before installation writes. A malformed saved credential is a refusal,
  never an automatic replacement.
- A fixed `dashboard.auth_token` in `sanctuary.json` applies to the service.
  Install mints and prints no token in that case, status names its source, and
  rotation restarts and proves that token without minting one. To change it, edit
  the file first, then run install-service or rotate-token. Until the running
  process accepts it, status says it is not in force yet and exits non-zero.
  Removing it restores the saved credential after install-service restarts;
  if there is no saved credential, run rotate-token. `auto` and a token present only in
  the calling shell's environment are refused. For `auto`, status exits non-zero
  with the setting to correct; install and rotation retain the running service. The same holds for a
  token with a space or a character outside visible ASCII, which no client can send, and for a malformed
  `principal-policy.yaml`. launchd does not inherit that
  shell's token. Hand starts, protect, demo and MCP keep their prior token
  behavior and do not read the service credential.
- The service uses plain HTTP on loopback only. A configured `dashboard.tls`
  is refused by install, rotation, status and service start. Status exits non-zero;
  install and rotation leave the running process and saved token alone. Remove that setting for this service,
  or use a hand-started dashboard when TLS is required.
- If this fortress's MCP config enables its dashboard, or its policy selects
  that approval channel, use a different service `--port`. When the service
  occupies the MCP port first, MCP approvals cannot reach that service and MCP
  falls back to denying them. When MCP occupies it first, the service stands
  down. Keep the ports distinct; a standalone page does not own MCP's pending
  approvals.
- When a new token must be printed, redirected stdout is refused unless you
  explicitly pass `--allow-token-output`. That flag authorizes the destination to receive the
  token; choose its destination deliberately.
- A bootstrap or verification failure reports rollback. Only artifacts this
  invocation created are removed, except logs with content. The command names
  the startup log path; unknown log text is kept off the terminal. Exit 3 means rollback did not complete;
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
own HTTP instance answers and the configured credential, if present, is accepted.
For a saved token, the process must report the fingerprint of the saved digest.
An older process without that metadata needs one restart through install-service.
A stale status record alone is not health evidence.

If you lose the token, run `sanctuary dashboard rotate-token`. No old-token
prompt is required. Rotation prints the new token before replacing the digest,
restarts a loaded job even if stopped, and verifies a new process and instance,
new-token acceptance and random wrong-token rejection. Retain the printed token
if any publication or restart step fails: it may now be valid, and rotate-token
can be run again. An interrupted operation leaves the old or new digest. An
already running process can still accept the old token until it restarts. Status
says "the saved token is not in force yet" and exits non-zero when the saved
digest differs from the one loaded by the process. Run install-service to
restart and confirm the saved token.
There is no plaintext token backup on disk.

Uninstall unloads the job and removes the plist, credential and service status
record. It leaves fortress data and logs and is safe to repeat. The inert lock
folder `~/Library/LaunchAgents/.d` remains for later commands; it is not a
LaunchAgent. Empty `*.reaper` lock bookkeeping files can also remain in the
per-user OS runtime directory. The general
`sanctuary uninstall` attempts this removal only after enforcement is confirmed
disabled. No installed evidence is reported as "skipped: not installed" and
another fortress's service is named and left alone. Under sudo, an installed
service that needs the operator's session names the command and user to run it
as; absence is never reported as residue.

All five verbs accept `--help` and refuse unknown flags. Exit codes are 0 for
success, 1 for a failed operation or unsupported host, 2 for invalid arguments,
3 for incomplete rollback, and 78 for an unsuitable runtime.

## Files and diagnosis

The plist is `~/Library/LaunchAgents/ai.sanctuaryprotocol.dashboard.plist`.
The credential lives in `<fortress>/dashboard-service/operator.sha256`, mode
0600 under a 0700 parent, outside the encrypted state store. For services using
the saved digest, a missing file, symlink, wrong owner, wrong mode, malformed
digest or wrong length stops managed startup. Status gives a fixed reason and
a next step.
Correct permissions or use rotate-token for a missing or damaged digest. A
configured token is managed in sanctuary.json instead. A service never creates
custody for an uninitialized fortress. If the dashboard-service folder is
missing, run uninstall-service then install-service to recreate it.

Service commands and service starts leave malformed sanctuary.json in place.
Correct that file before retrying; subsequent starts keep refusing until it is
fixed. A fortress on an unmounted volume also stops startup. Mount its volume,
then run install-service in the installing user's session.

Logs are `<fortress>/logs/dashboard.log` and `dashboard.err.log`, each mode
0600 under a 0700 directory. Each service output stream is capped at one MiB;
a write that would overflow discards older contents. The service bounds these
files itself because launchd does not rotate them. Service starts print no
operator token or token hint.

If the port is lost between preflight and bind, the service exits cleanly.
Its `SuccessfulExit=false` KeepAlive condition stops automatic retry on that
exit; named permanent refusals also stop with a reason in the owner-only status
record. Other failures and crashes remain eligible for restart, throttled to five
seconds. Status reports not running, the reason, and the last exit or signal.
For an installed service with no recorded reason, status says so and names
dashboard.err.log. A failed first install keeps startup logs with content even
when the plist is removed; use the path printed by the failed install.
Free the port, then request a start in the installing user's session:

```sh
launchctl kickstart gui/$(id -u)/ai.sanctuaryprotocol.dashboard
sanctuary dashboard service-status
```

Install, uninstall and rotation share a process-owned lock under the account
database home, beside the LaunchAgent plist. Shell environment settings do not
move it. Only its socket uses the environment-free per-user OS temporary root;
home path length does not limit installation. A lock failure names its reason
and asks you to check the runtime directory and retry in your login session.
A concurrent command refuses; a dead process does not keep the lock forever. Startup allows
three minutes and reports progress every fifteen seconds; a stopped job fails
immediately once a new pid has been observed and then disappears, or a new
refusal is published. A restart ignores the old pid; launchd has ten seconds
after it disappears to supply the new pid, within the same three-minute total.
Unreadable launchctl answers are retried within that total window. If the last
answer is still unreadable at the deadline, the command reports that separately. Removal waits for open
page streams to close before deleting files.

File ownership and a one-way digest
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
