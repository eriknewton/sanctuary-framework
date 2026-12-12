//! Daemon lifecycle orchestration.
//!
//! `run()` boots the daemon: installs signal handlers, opens the audit
//! WAL ring, binds the IPC UDS, starts the accept loop, and waits for a
//! shutdown signal (SIGTERM / SIGINT). On shutdown it asks the IPC server
//! to stop, drains in-flight audit events, and returns. The kernel-touching
//! modules (nftables, NFQUEUE bind, inotify watcher) are wired in by the
//! later checkpoints; this module is the orchestration spine they hang off.

use std::path::PathBuf;
#[cfg(feature = "test-isolation")]
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::audit::{AuditRingBuffer, WalWriter};
use crate::config::DaemonConfig;
use crate::decision::{AttemptError, DecisionEngine, EvaluationOutcome};
use crate::enforcement::EnforcementRuntime;
use crate::failure::{FailureDisposition, FailureMode};
use crate::ipc::auth::{load_pinned_public_key, AuthError};
use crate::ipc::server::{IpcServer, IpcServerError};
use crate::live_status::{LifecyclePhase, LiveStatus};
use crate::manifest::{ManifestStore, ManifestStoreError};
use crate::policy::EvaluationRequest;
use crate::runtime_health::{RuntimeHealthState, RuntimeHealthView};

/// How often the supervision loop re-checks kernel-runtime health. Slower than
/// the shutdown tick so the bounded `nft` ownership proof is not run every tick.
/// Public because it is a CROSS-FILE contract: `main.rs` supervises with it, the
/// nft probe budget in `runtime_providers` is derived under it (a real proof must
/// run on every tick), and `runtime_health::STATUS_FRESHNESS_WINDOW` is three of
/// these. Changing it without re-deriving those is a defect a unit test catches.
pub const SUPERVISOR_HEALTH_INTERVAL: Duration = Duration::from_secs(2);

/// Shutdown-responsiveness tick for the supervision loop.
pub const SUPERVISOR_SHUTDOWN_TICK: Duration = Duration::from_millis(200);

/// Consecutive INDETERMINATE health readings the supervisor tolerates before it
/// treats the runtime as lost and exits for a systemd restart.
///
/// A no-answer (probe deadline, momentary runtime-mutex contention) proves
/// nothing, so acting on the first one restarted healthy daemons. Tolerating it
/// forever would be the opposite defect: a permanently wedged probe would keep a
/// possibly non-enforcing daemon alive reporting itself active.
///
/// Derivation, stated exactly because the obvious `3 * interval` reading of it is
/// wrong: three CONSECUTIVE readings span TWO intervals (readings at t, t+2s,
/// t+4s), and the fault can begin just after a tick, so worst-case detection is
/// `(MAX_CONSECUTIVE_UNAVAILABLE_HEALTH_READINGS - 1 + 1) *
/// SUPERVISOR_HEALTH_INTERVAL` = 6 seconds from onset, 4 seconds from the first
/// indeterminate reading.
///
/// This bound is SEPARATE from [`crate::runtime_health::STATUS_FRESHNESS_WINDOW`]
/// and must not be justified by it: the supervisor republishes on every tick
/// whatever it observed, so a reader's observation is ~2s old while supervision
/// runs at all. The freshness window catches a supervisor that stopped
/// publishing, not a slow loss decision.
///
/// This counter is NOT the only route to a fail-closed exit, and not the fastest
/// one. `kernel_runtime_health` reaches it on runtime-mutex contention
/// (`TryLockError::WouldBlock`), which never consults the nft probe. A wedged
/// `nft` instead exhausts the probe's own
/// `NFT_HEALTH_MAX_CONSECUTIVE_UNAVAILABLE` budget, which latches
/// `Indeterminate` (never a proven `Lost`: `note_indeterminate` in
/// `src/health_probe.rs`) and is acted on at once by the supervisor's
/// `Indeterminate` arm, which runs the post-READY hook before its decision; the
/// `Lost` arm runs no hook. Both routes end in `record_runtime_loss`; keep them
/// both.
const MAX_CONSECUTIVE_UNAVAILABLE_HEALTH_READINGS: u32 = 3;

// ---- C2a3: systemd liveness watchdog, derived ------------------------------
//
// Two different quantities, kept apart:
// * the PET GAP: the longest time between two liveness pets while the
//   supervisor is live. It governs whether a healthy daemon is killed.
// * the DECISION GAP: the longest BOUNDED time from the watchdog's reference
//   point (the last pet, or `READY=1` when no pet was sent yet) to a terminal
//   `decide_and_arm`. It governs whether the stop guard's decided exit code
//   lands before the watchdog's SIGKILL.
// Unbounded steps (WAL and journal `sync_all`, the audit-buffer and runtime
// mutexes, the owner hook's release-log replays) are outside both bounds; the
// watchdog is what bounds them, at the price of a kill.

/// Longest wait of one nft ownership probe poll a supervisor pass can make.
/// Must match `NFT_HEALTH_QUERY_TIMEOUT` in `src/runtime_providers.rs` (TD2).
pub const WATCHDOG_PROBE_WAIT: Duration = Duration::from_secs(1);

/// Probe polls a NON-terminal pass can wait on: the recovery gate read
/// (`EnforcementRuntime::attempt_post_ready_recovery`), the retrying re-probe
/// inside `recover_post_ready_loss`, and the status read. Three is a counted
/// over-estimate (the latch, the min-interval cache and single-flight mean at
/// most two block); TD3 counts the call sites so a fourth cannot land silently.
pub const WATCHDOG_PASS_PROBE_WAITS: u32 = 3;

/// The `Indeterminate` arm's one bounded nft call before its decision (the live
/// table read inside `resolve_net_scope_at_site`): 2700 ms = the nft command
/// timeout 2000 + kill grace 200 + reap grace 500. Written as the literal
/// because the nft constant is test-only inside a private module. Must match
/// `linux::NFT_CALL_WORST_CASE` in `src/nftables.rs` (TD2n pins that side).
pub const WATCHDOG_HOOK_NFT_WAIT: Duration = Duration::from_millis(2700);

/// Owner socket requests the `Indeterminate` hook can make before its decision:
/// the completion pull and the signed stop-failure intent inside
/// `stop_failure_for_hook_at` (TD2 counts the `request_to(` calls).
pub const WATCHDOG_HOOK_OWNER_REQUESTS: u32 = 2;

/// The owner requests' bounded wait: `WATCHDOG_HOOK_OWNER_REQUESTS` x 250 ms.
/// 250 must match `CLIENT_DEADLINE` in `src/protected_agent/owner.rs` (TD2).
pub const WATCHDOG_HOOK_OWNER_WAIT: Duration =
    Duration::from_millis(WATCHDOG_HOOK_OWNER_REQUESTS as u64 * 250);

/// Pet gap: `SUPERVISOR_HEALTH_INTERVAL + SUPERVISOR_SHUTDOWN_TICK +
/// WATCHDOG_PASS_PROBE_WAITS * WATCHDOG_PROBE_WAIT` = 2000 + 200 + 3000 = 5200 ms.
/// A pass starts at most one interval plus one tick after the previous pass
/// ended, and waits on at most three probe polls.
pub const WATCHDOG_PET_GAP_BOUND: Duration = Duration::from_millis(
    SUPERVISOR_HEALTH_INTERVAL.as_millis() as u64
        + SUPERVISOR_SHUTDOWN_TICK.as_millis() as u64
        + WATCHDOG_PASS_PROBE_WAITS as u64 * WATCHDOG_PROBE_WAIT.as_millis() as u64,
);

/// Decision gap: `WATCHDOG_PET_GAP_BOUND + WATCHDOG_HOOK_NFT_WAIT +
/// WATCHDOG_HOOK_OWNER_WAIT` = 5200 + 2700 + 500 = 8400 ms, reached only on the
/// `Indeterminate` arm (the `Lost` and probe-budget arms run no hook).
pub const WATCHDOG_DECISION_GAP_BOUND: Duration = Duration::from_millis(
    WATCHDOG_PET_GAP_BOUND.as_millis() as u64
        + WATCHDOG_HOOK_NFT_WAIT.as_millis() as u64
        + WATCHDOG_HOOK_OWNER_WAIT.as_millis() as u64,
);

/// When, from the watchdog's reference point, the stop guard's `_exit(decided)`
/// lands at the latest: `WATCHDOG_DECISION_GAP_BOUND + STOP_GUARD_DEADLINE_SECS
/// + STOP_GUARD_MARGIN_SECS` = 8400 + 8000 + 2000 = 18400 ms.
///
/// `STOP_GUARD_MARGIN_SECS` is REUSED here for a different quantity: the stop
/// guard defines it as two allowances (SIGTERM delivery at the guard's start,
/// SIGALRM delivery and `exit_group` at its end); on a self-exit only the second
/// exists, so the full 2 s over-covers. If that constant is ever split into its
/// halves, this derivation must take the end-of-deadline half explicitly and be
/// re-pinned.
pub const WATCHDOG_DECIDED_EXIT_BOUND: Duration = Duration::from_millis(
    WATCHDOG_DECISION_GAP_BOUND.as_millis() as u64
        + (crate::exit_guard::STOP_GUARD_DEADLINE_SECS as u64
            + crate::exit_guard::STOP_GUARD_MARGIN_SECS as u64)
            * MILLIS_PER_SEC,
);

/// Milliseconds in one second, for the whole-second conversions below.
const MILLIS_PER_SEC: u64 = 1000;

/// The systemd watchdog interval, in whole seconds: the smallest whole second
/// at or above `WATCHDOG_DECIDED_EXIT_BOUND` = ceil(18.4) = 19 (I2).
/// Must match `WatchdogSec=` in `systemd/sanctuary-castle-wall.service` (TU1).
pub const WATCHDOG_SEC: u32 = WATCHDOG_DECIDED_EXIT_BOUND
    .as_millis()
    .div_ceil(MILLIS_PER_SEC as u128) as u32;

// The inequalities, in milliseconds; `WATCHDOG_SEC` is scaled inline in each
// (a named const used only by `const _` assertions reads as dead code to the
// MSRV compiler).
// I1: the watchdog is never the tighter bound on a manager stop.
const _: () = assert!(WATCHDOG_SEC > crate::exit_guard::STOP_GUARD_TIMEOUT_STOP_SECS);
// I2: a decision inside the decision-gap bound exits by the guard's code before
// the watchdog's SIGKILL.
const _: () = assert!(
    (WATCHDOG_SEC as u128 * MILLIS_PER_SEC as u128) >= WATCHDOG_DECIDED_EXIT_BOUND.as_millis()
);
// I3: at least two pets per watchdog interval (the sd_watchdog_enabled(3) rule).
const _: () = assert!(
    (WATCHDOG_SEC as u128 * MILLIS_PER_SEC as u128) >= 2 * WATCHDOG_PET_GAP_BOUND.as_millis()
);
// I7: a manager stop of a healthy daemon lands at most one pet gap after a pet,
// so even a watchdog systemd kept running through the stop fires only after
// TimeoutStopSec has ended the stop.
const _: () = assert!(
    (WATCHDOG_SEC as u128 * MILLIS_PER_SEC as u128) - WATCHDOG_PET_GAP_BOUND.as_millis()
        > crate::exit_guard::STOP_GUARD_TIMEOUT_STOP_SECS as u128 * MILLIS_PER_SEC as u128
);

/// Errors emitted by the daemon lifecycle.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error("business profile selected; installed business signing is not enabled in this build")]
    BusinessProfileNotEnabled,
    #[error("profile selection refused ({0})")]
    ProfileRefused(crate::config::ProfileRefusal),
    #[error("F-1 startup failure: {0}")]
    StartupConfig(String),
    /// The boot manifest load did not leave an armed identity behind. A
    /// composition-root bug, refused as a startup failure because a daemon with
    /// no armed identity cannot refuse an identity change it never recorded.
    #[error(
        "F-1 startup failure: the boot manifest load left no armed identity, so a policy \
         change could not be proven to preserve the kernel binding"
    )]
    ArmedIdentityNotFrozen,
    #[error("F-4 startup failure: pinned public key load failed: {0}")]
    PinnedKeyLoad(String),
    #[error("F-3 startup failure: IPC bind failed: {0}")]
    IpcBind(#[from] IpcServerError),
    #[error("F-8 startup failure: required platform primitive missing: {0}")]
    PlatformMissing(String),
    #[error("signal handler installation failed: {0}")]
    SignalSetup(String),
    #[error("auth subsystem error: {0}")]
    Auth(#[from] AuthError),
    #[error("WAL open failed: {0}")]
    WalOpen(String),
    #[error(
        "startup configuration missing explicit authenticated service UID (--trusted-service-uid)"
    )]
    TrustedServiceUidMissing,
    #[error("manifest store init failed: {0}")]
    ManifestStoreInit(String),
    #[error("F-4 startup failure: audit-producer key load/generate failed: {0}")]
    ProducerKeyLoad(String),
    /// F-8 startup failure: the kernel enforcement runtime could not be activated
    /// on a SUPPORTED platform (Linux). `EnforcementRuntime::start` already
    /// unwound every acquired userspace component in reverse order before this
    /// error was produced. The owned nftables table and authenticated journal
    /// are intentionally preserved if table acquisition completed before a
    /// later component failed; the next boot adopts that exact identity. `boot`
    /// returns this BEFORE the readiness beacon, so no `READY=1` is ever sent.
    /// Distinct from the non-fatal "no kernel adapter on this platform" case
    /// (macOS dev / non-Linux CI), which returns NO error and leaves the daemon
    /// control-plane-only. Servers-first fail-before: a host that should enforce
    /// must refuse to start rather than run live-but-non-enforcing.
    #[error("F-8 startup failure: kernel enforcement runtime activation failed: {0}")]
    KernelRuntimeActivation(String),
    /// F-8 startup failure: the daemon reached a ready kernel runtime but could
    /// not deliver `READY=1` to a CONFIGURED `NOTIFY_SOCKET`. Rather than leave a
    /// long-running process that systemd will hold in "activating" and eventually
    /// kill on `TimeoutStartSec`, `boot` unwinds enforcement-before-IPC and fails
    /// closed so the restart is prompt and ordered.
    #[error("F-8 startup failure: systemd readiness notification failed: {0}")]
    ReadinessNotify(String),
    /// The explicit `--disarm` recovery action could not complete. This is
    /// SEPARATE from ordinary shutdown: disarm is the only path that deletes an
    /// owned enforcement object, and it refuses (retaining the journal) on any
    /// ambiguity — a still-running daemon holding the host lock, a foreign or
    /// drifted table, a corrupt/unauthenticated proof, or a failed delete /
    /// absence check. Never produced by SIGTERM/systemd stop.
    #[error("disarm failed: {0}")]
    Disarm(String),
}

/// Explicitly DISARM the host castle runtime (the `--disarm` CLI action): delete
/// this daemon's owned `sanctuary-castle` table and clear its authenticated
/// ownership journal, under the host ownership lock. This is the ONLY path that
/// deletes an acquired enforcement object; ordinary shutdown NEVER does. It fails
/// closed (retaining the journal) on any ambiguity. See
/// [`crate::runtime_providers::disarm_castle_runtime`] for the full safety
/// contract and the honestly-documented TOCTOU boundary nftables permits.
pub fn disarm() -> Result<crate::runtime_providers::DisarmOutcome, DaemonError> {
    disarm_with(&crate::config::LinuxRuntimePaths::production())
}

/// [`disarm`] against an explicit path set. `main.rs`'s `--disarm` always passes
/// [`LinuxRuntimePaths::production`]; the parameter exists so the privileged test
/// suite can disarm the isolated runtime it created rather than the host's.
///
/// [`LinuxRuntimePaths::production`]: crate::config::LinuxRuntimePaths::production
pub fn disarm_with(
    paths: &crate::config::LinuxRuntimePaths,
) -> Result<crate::runtime_providers::DisarmOutcome, DaemonError> {
    let linux_runtime_config = crate::runtime_providers::LinuxRuntimeConfig {
        lock_path: paths.host_lock_path.clone(),
        journal_path: paths.ownership_journal_path.clone(),
        journal_key_path: paths.journal_auth_key_path.clone(),
        policy_dir: PathBuf::from("/var/lib/sanctuary"),
        poll_interval: KERNEL_RUNTIME_POLL_INTERVAL,
        nfqueue: crate::nfqueue::NfqueueConfig::default(),
        // `--disarm` is an explicit operator recovery action, never a boot
        // acquisition; it never reaches the A162 install sites this flag gates,
        // so a fresh unset flag (never "requested") is the honest value here.
        shutdown_requested: Arc::new(AtomicBool::new(false)),
    };
    crate::runtime_providers::disarm_castle_runtime(&linux_runtime_config)
        .map_err(|err| DaemonError::Disarm(err.to_string()))
}

/// Map a daemon error to a FailureMode for disposition routing.
pub fn mode_for_error(err: &DaemonError) -> FailureMode {
    match err {
        DaemonError::BusinessProfileNotEnabled | DaemonError::ProfileRefused(_) => {
            FailureMode::StartupPolicyParseFailed
        }
        DaemonError::StartupConfig(_) => FailureMode::StartupPolicyParseFailed,
        DaemonError::PinnedKeyLoad(_) => FailureMode::StartupPolicyParseFailed,
        DaemonError::IpcBind(_) => FailureMode::StartupIpcBindFailed,
        DaemonError::PlatformMissing(_) => FailureMode::StartupFilterInstallFailed,
        DaemonError::SignalSetup(_) => FailureMode::StartupFilterInstallFailed,
        DaemonError::Auth(_) => FailureMode::StartupIpcBindFailed,
        DaemonError::WalOpen(_) => FailureMode::StartupFilterInstallFailed,
        DaemonError::TrustedServiceUidMissing => FailureMode::StartupPolicyParseFailed,
        DaemonError::ManifestStoreInit(_) => FailureMode::StartupPolicyParseFailed,
        DaemonError::ProducerKeyLoad(_) => FailureMode::StartupPolicyParseFailed,
        // A supported-platform runtime-activation failure and a failed readiness
        // delivery are both refuse-to-start (F-1) conditions: enforcement is not
        // live, so the daemon must not run.
        DaemonError::KernelRuntimeActivation(_) => FailureMode::StartupFilterInstallFailed,
        DaemonError::ReadinessNotify(_) => FailureMode::StartupFilterInstallFailed,
        // Disarm is an explicit operator recovery action, not a boot path; it is
        // routed through the filter-install failure mode for a consistent
        // fail-closed operator message when it refuses.
        DaemonError::ArmedIdentityNotFrozen => FailureMode::StartupPolicyParseFailed,
        DaemonError::Disarm(_) => FailureMode::StartupFilterInstallFailed,
    }
}

/// Render a refuse-to-start failure disposition into an operator-facing
/// message. Used by `main.rs` when the daemon refuses to come up. Mirrors the
/// scope-lock §7 F-1 / F-4 / F-8 message keys.
pub fn refuse_to_start_message(disposition: &FailureDisposition, detail: &str) -> String {
    let key = match disposition {
        FailureDisposition::RefuseToStart {
            operator_message_key,
        } => *operator_message_key,
        _ => "refuse_to_start_unknown",
    };
    let body = match key {
        "F-1" => {
            "The Castle Wall (egress enforcement) requires nftables and systemd. \
             Sanctuary refuses to start with broken enforcement. \
             Once the requirement is met, run `sanctuary start` to retry. \
             For more, see https://sanctuaryprotocol.ai/docs/castle-wall."
        }
        "F-4" => {
            "The Castle Wall allowlist failed signature verification or its pinned \
             public key could not be loaded. Sanctuary refuses to start with an \
             untrusted policy. Try `sanctuary castle reinstall-allowlist`."
        }
        "F-3-startup" => {
            "The Castle Wall could not bind its IPC socket. Another daemon may \
             already be running, or the socket directory permissions need fixing. \
             Sanctuary refuses to start without a clean control surface."
        }
        _ => "Sanctuary refuses to start. See systemctl status sanctuary-castle-wall.",
    };
    format!(
        "Sanctuary cannot start ({}).\n\n{}\n\nDetail: {}",
        key, body, detail
    )
}

/// Live daemon handle. Holding this guarantees the IPC server is bound and
/// the signal handlers are installed; dropping it triggers an orderly stop.
pub struct DaemonHandle {
    config: DaemonConfig,
    ipc_server: Option<IpcServer>,
    audit_buffer: Arc<Mutex<AuditRingBuffer>>,
    /// Cloneable policy and audit surface used by kernel verdict callbacks.
    decision_engine: Arc<DecisionEngine>,
    /// Lifecycle state (ControlPlaneOnly / Stopping / Degraded). `Enforcing` is
    /// NEVER stored here; it is derived from `enforcement` so IPC/process
    /// liveness cannot be presented as kernel enforcement.
    runtime_state: Arc<Mutex<DaemonRuntimeState>>,
    /// Exact lifecycle truth projected over authenticated status IPC.
    live_status: Arc<LiveStatus>,
    /// Kernel-runtime health as last OBSERVED by the supervision loop. The
    /// supervisor is the sole writer; the IPC status handler is a reader. This is
    /// what lets a status query answer without locking the runtime or forking an
    /// `nft` proof, and what lets momentary contention read as indeterminate
    /// instead of as a loss. See [`crate::runtime_health`].
    runtime_health: Arc<RuntimeHealthView>,
    wal_control_progress: Arc<AtomicUsize>,
    /// Owned kernel-runtime handle, when the daemon activated one at boot. On a
    /// privileged Linux host `boot()` attaches a live runtime (table + bound
    /// NFQUEUE + watcher) and the daemon derives `KernelRuntimeReady`; on a host
    /// with no kernel adapter, an unprovisioned runtime dir, or where another
    /// daemon owns the host runtime, activation fails-before and this stays
    /// `None` (the daemon reports `ControlPlaneOnly`). Either way the daemon is
    /// never `Enforcing` in this slice: no agent is wrapped (ASSURANCE_MATRIX
    /// row 17). Owning the runtime here is what makes teardown release it BEFORE
    /// the IPC control surface (see [`teardown`](Self::teardown)).
    enforcement: Option<Arc<Mutex<EnforcementRuntime>>>,
    /// Daemon shutdown-REQUEST flag. Signal handlers and [`request_stop`] set
    /// ONLY this; it is what [`supervise_until_shutdown`] / [`is_shutdown_requested`]
    /// observe and what drives the daemon's DECISION to begin teardown. It is
    /// deliberately NOT the IPC accept-loop stop flag: a shutdown request must
    /// never tear the IPC control surface down before enforcement is released
    /// (see [`teardown`]), so the accept loop is stopped by a distinct flag that
    /// only [`IpcServer::stop_and_join`] sets, and only AFTER
    /// `enforcement.shutdown()`.
    ///
    /// [`request_stop`]: Self::request_stop
    /// [`supervise_until_shutdown`]: Self::supervise_until_shutdown
    /// [`is_shutdown_requested`]: Self::is_shutdown_requested
    /// [`teardown`]: Self::teardown
    shutdown_flag: Arc<AtomicBool>,
    /// Fatal control-path withdrawal (for example a publication that committed
    /// but whose success receipt could not be durably recorded). Kept separate
    /// from ordinary shutdown so `Restart=on-failure` cannot be bypassed by a
    /// race between the two signals.
    fatal_control_path: Arc<AtomicBool>,
    /// Early mutation fence, set before enforcement release. Policy/WAL
    /// mutation observes this independently of the late IPC accept-loop stop.
    mutation_cancel_flag: Arc<AtomicBool>,
    /// IPC-owned accept-loop stop flag, retained here only so tests can prove
    /// the IPC server is still live (this flag observed `false`) at the instant
    /// enforcement is released. It is set EXCLUSIVELY by
    /// [`IpcServer::stop_and_join`] during `teardown`, AFTER enforcement
    /// shutdown — never by a signal or `request_stop`. Test-gated because
    /// production never reads it through the handle: the server owns its own
    /// clone.
    #[cfg(test)]
    ipc_stop_flag: Arc<AtomicBool>,
    /// TEST-ISOLATION ONLY (W1b, register id LINUX-STOP-LOSS-RACE-01). One-shot
    /// latch armed by `arm_test_shutdown_at_pre_recovery`; consumed on the
    /// first read of the live shutdown closure that
    /// `kernel_runtime_health_with_recovery` passes to
    /// `attempt_post_ready_recovery`. That closure is read only inside
    /// `recover_post_ready_loss`, which is reached only after the component's
    /// own probe returned Lost or Recovering, so a healthy poll never consumes
    /// the latch. On that read it flips `shutdown_flag`, so a wired
    /// integration test can prove the site-5 precedence fix (a first-entry
    /// proven loss still gets its one net-install attempt when a stop lands
    /// between the probe and the decision) without depending on OS
    /// signal-delivery timing.
    /// Compiled out of release builds: must match the CLI seam name
    /// `--test-shutdown-at=pre-recovery` in `main.rs`.
    #[cfg(feature = "test-isolation")]
    test_shutdown_at_pre_recovery: Arc<AtomicBool>,
    /// TEST-ISOLATION ONLY (LINUX-STOP-PATH-BUDGET-01). Set by
    /// `arm_test_hang_teardown`; makes `teardown` park forever right after its
    /// `request_stop`, so a subprocess test can prove the stop guard ends a
    /// wedged stop path. Must match `--test-hang-teardown` in `main.rs`.
    #[cfg(feature = "test-isolation")]
    test_hang_teardown: AtomicBool,
    /// TEST-ISOLATION ONLY (LINUX-SUPERVISOR-WEDGE-R1-01). Zero is disarmed.
    /// Set by `arm_test_wedge_health_pass_after`; after this many completed
    /// health passes (the initial pass counts as one) the supervisor's next pass
    /// parks forever right after `last_health` is reset, holding no lock, so no
    /// liveness pet can follow and a subprocess test can prove the pet stops.
    /// Must match `--test-wedge-health-pass-after` in `main.rs`.
    #[cfg(feature = "test-isolation")]
    test_wedge_health_pass_after: AtomicU32,
    /// The systemd liveness-watchdog beacon (C2a3). Required, never an
    /// `Option`: whether it sends is decided by the `sd_watchdog_enabled(3)`
    /// environment contract inside the beacon, so an unconfigured beacon is a
    /// silent no-op only when no manager asked for pets. Petted from exactly one
    /// site, in `supervise_until_shutdown_body`.
    watchdog: crate::systemd_notify::WatchdogBeacon,
    started_at: Instant,
}

/// Decide WAL rows from the prior published observation and this call's result.
/// A tag transition is recorded once; each actual install gets its own row even
/// when successive attempts have the same tag.
fn recovery_row_actions(
    previous: RuntimeHealthState,
    previous_tag: Option<&crate::nftables::SafetyNetAuditState>,
    current_tag: Option<&crate::nftables::SafetyNetAuditState>,
    result: crate::enforcement::PostReadyRecoveryResult,
) -> (bool, bool, bool) {
    let initial = !matches!(previous, RuntimeHealthState::Recovering(_));
    let attempted = matches!(
        result,
        crate::enforcement::PostReadyRecoveryResult::InstallSucceeded
            | crate::enforcement::PostReadyRecoveryResult::InstallFailed
    );
    // The supervisor supplies a blocking, poison-aware prior-tag snapshot;
    // None here is a real absence, never a contended status read.
    let transition = !initial && !attempted && previous_tag != current_tag;
    (initial, transition, attempted)
}

impl DaemonHandle {
    /// Current runtime truth. The boot path reports `ControlPlaneOnly` until it
    /// owns live nftables and NFQUEUE resources, then `KernelRuntimeReady`.
    ///
    /// `KernelRuntimeReady` is DERIVED, never stored: it is returned only when an
    /// owned [`EnforcementRuntime`] reports every required component ready. A
    /// poisoned lifecycle lock reads as `Degraded` (never promoted), and a
    /// runtime that has lost a component reads as `ControlPlaneOnly` — so
    /// process/IPC liveness alone can never present as a ready kernel runtime.
    pub fn runtime_state(&self) -> DaemonRuntimeState {
        let lifecycle = self
            .runtime_state
            .lock()
            .map(|state| *state)
            .unwrap_or(DaemonRuntimeState::Degraded);
        if matches!(
            lifecycle,
            DaemonRuntimeState::Stopping | DaemonRuntimeState::Degraded
        ) {
            return lifecycle;
        }
        match self
            .enforcement
            .as_ref()
            .and_then(|runtime| runtime.try_lock().ok())
        {
            Some(runtime) if runtime.is_kernel_runtime_ready() => {
                DaemonRuntimeState::KernelRuntimeReady
            }
            _ => DaemonRuntimeState::ControlPlaneOnly,
        }
    }

    /// True only in the explicit `Enforcing` state, which this slice NEVER
    /// derives: kernel-runtime readiness is not enforcement (module docs of
    /// [`crate::enforcement`]). Wrapping a real agent and gating its cgroup — the
    /// thing that flips this to true — is out of scope here, so `is_enforcing()`
    /// stays false even when the kernel runtime is fully `KernelRuntimeReady`.
    /// Keeping the predicate honest is what prevents a live-but-idle runtime, or
    /// a live socket, from being reported as an enforced agent.
    pub fn is_enforcing(&self) -> bool {
        self.runtime_state() == DaemonRuntimeState::Enforcing
    }

    /// Test/integration helper: hand back the manifest store handle so the
    /// caller can simulate operator-driven flows that the IPC layer carries
    /// in production.
    pub fn manifest_store(&self) -> Option<&Arc<Mutex<ManifestStore>>> {
        self.decision_engine.manifest_store()
    }

    /// Test/integration helper: hand back the WAL writer handle so the
    /// caller can append synthetic audit events without going through the
    /// kernel-touching emitter path.
    pub fn wal_writer(&self) -> Option<&Arc<Mutex<WalWriter>>> {
        self.decision_engine.wal_writer()
    }

    /// Share the policy decision surface without sharing daemon lifecycle
    /// ownership. The Linux verdict loop holds this while `DaemonHandle`
    /// retains responsibility for stopping threads and kernel resources.
    pub fn decision_engine(&self) -> Arc<DecisionEngine> {
        Arc::clone(&self.decision_engine)
    }

    /// Evaluate one outbound attempt against the verified ManifestStore
    /// snapshot, emit a canonical-JSON audit event into the WAL, and
    /// return the verdict + the assigned WAL seq.
    ///
    /// This is the in-process surface the kernel-binding modules
    /// (`nftables.rs` / `nfqueue.rs`) drive. It
    /// realizes the F-1 deny-by-default invariant and the per-attempt
    /// audit emission path called out in the Checkpoint 3 dispatch.
    ///
    /// Returned verdict is whatever [`PolicySnapshot::evaluate`] decides;
    /// when the daemon is configured in a transient mode without the
    /// manifest store or WAL wired, [`AttemptError::ManifestStoreUnwired`]
    /// or [`AttemptError::WalUnwired`] surfaces.
    pub fn evaluate_attempt(
        &self,
        request: &EvaluationRequest,
    ) -> Result<EvaluationOutcome, AttemptError> {
        self.decision_engine.evaluate_attempt(request)
    }
}

impl DaemonHandle {
    /// Returns true when the daemon has been asked to shut down by either
    /// a SIGTERM, SIGINT, or programmatic stop().
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_flag.load(Ordering::SeqCst)
    }

    pub fn is_fatal_control_path_requested(&self) -> bool {
        self.fatal_control_path.load(Ordering::SeqCst)
    }

    /// Kernel-runtime health for the supervision loop, as a THREE-valued state.
    ///
    /// * [`RuntimeHealthState::NoRuntime`] — the daemon holds no kernel runtime
    ///   (control-plane only, macOS/unprivileged). There is nothing to lose, so a
    ///   control-plane boot is never a false failure.
    /// * [`RuntimeHealthState::Ready`] — an owned runtime is still fully ready.
    /// * [`RuntimeHealthState::Lost`] — a runtime that came up ready has PROVEN
    ///   loss of a required component (verdict thread died, table clobbered,
    ///   watcher thread exited). `EnforcementRuntime::start` only ever yields a
    ///   ready runtime, so `enforcement.is_some()` means it came up ready.
    /// * [`RuntimeHealthState::ProbeUnavailable`] — INDETERMINATE: the runtime
    ///   mutex was momentarily held (the supervisor's own bounded `nft` proof runs
    ///   under it) or the component probe returned no answer. This is deliberately
    ///   NOT a loss: collapsing contention into loss restarted healthy daemons.
    ///   The supervision loop retries it under a bounded budget instead.
    ///
    /// Re-polls live component health each call (never cached at this layer; the
    /// component's own probe owns rate limiting).
    ///
    /// [`RuntimeHealthState::NoRuntime`]: crate::runtime_health::RuntimeHealthState::NoRuntime
    /// [`RuntimeHealthState::Ready`]: crate::runtime_health::RuntimeHealthState::Ready
    /// [`RuntimeHealthState::Lost`]: crate::runtime_health::RuntimeHealthState::Lost
    /// [`RuntimeHealthState::ProbeUnavailable`]: crate::runtime_health::RuntimeHealthState::ProbeUnavailable
    /// The tagged `safety_net` state for the SIGNED status report.
    ///
    /// Exposed on the handle because the signed report is built from it, and the report
    /// must describe the predicate actually installed together with its coverage limit.
    /// A report emitted while an install has failed carries `InstallFailed`, so it never
    /// attests to a protection that is not in place.
    /// Must match the `safety_net` object on the `kernel_runtime_lost` WAL row.
    pub fn safety_net_audit_state(&self) -> Option<crate::nftables::SafetyNetAuditState> {
        match &self.enforcement {
            None => Some(crate::nftables::SafetyNetAuditState::NotAttempted),
            Some(runtime) => runtime
                .try_lock()
                .ok()
                .map(|runtime| runtime.safety_net_audit_state()),
        }
    }

    pub fn kernel_runtime_health(&self) -> RuntimeHealthState {
        self.kernel_runtime_health_with_recovery(false).0
    }

    /// `force_fresh` (R3, LINUX-STOP-LOSS-RACE-01, Claude F3): when true,
    /// bypasses the nft component's `NFT_HEALTH_MIN_INTERVAL` cache so the
    /// returned observation is a live proof, not a reading that may be up to
    /// `NFT_HEALTH_MIN_INTERVAL` old. Only `stop_final_health_outcome` passes
    /// true: `S_STOP_FINAL_HEALTH` runs exactly one pass and its exit-0 arm
    /// must never be reached on a cached `Ready` that predates a loss which
    /// happened inside the cache window.
    fn kernel_runtime_health_with_recovery(
        &self,
        force_fresh: bool,
    ) -> (
        RuntimeHealthState,
        crate::enforcement::PostReadyRecoveryResult,
    ) {
        use crate::enforcement::PostReadyRecoveryResult;
        match &self.enforcement {
            None => (
                RuntimeHealthState::NoRuntime,
                PostReadyRecoveryResult::NoInstall,
            ),
            Some(runtime) => {
                // The audit WAL is part of the enforcement transaction: a
                // runtime that can decide but cannot durably evidence the next
                // decision is not healthy. An ambiguous write/fsync/rename
                // failure latches poison in WalWriter and is a proven loss.
                match self.decision_engine.wal_writer() {
                    None => {
                        return (
                            RuntimeHealthState::Lost(
                                crate::enforcement::NotReadyReason::AuditWalPoisoned,
                            ),
                            PostReadyRecoveryResult::NoInstall,
                        );
                    }
                    Some(wal) => match wal.try_lock() {
                        Ok(wal) if wal.is_poisoned() => {
                            return (
                                RuntimeHealthState::Lost(
                                    crate::enforcement::NotReadyReason::AuditWalPoisoned,
                                ),
                                PostReadyRecoveryResult::NoInstall,
                            );
                        }
                        Ok(_) => {}
                        Err(std::sync::TryLockError::WouldBlock)
                            if self.wal_control_progress.load(Ordering::SeqCst) > 0 => {}
                        Err(std::sync::TryLockError::WouldBlock) => {
                            return (
                                RuntimeHealthState::ProbeUnavailable,
                                PostReadyRecoveryResult::NoInstall,
                            );
                        }
                        Err(std::sync::TryLockError::Poisoned(_)) => {
                            return (
                                RuntimeHealthState::Lost(
                                    crate::enforcement::NotReadyReason::AuditWalPoisoned,
                                ),
                                PostReadyRecoveryResult::NoInstall,
                            );
                        }
                    },
                }
                match runtime.try_lock() {
                    // Contention, not failure. The supervisor is the only other
                    // holder and it holds the lock only across a bounded proof.
                    Err(std::sync::TryLockError::WouldBlock) => (
                        RuntimeHealthState::ProbeUnavailable,
                        PostReadyRecoveryResult::NoInstall,
                    ),
                    // A poisoned runtime mutex means a component panicked while
                    // holding it: that IS a proven loss, and must fail closed.
                    Err(std::sync::TryLockError::Poisoned(_)) => (
                        RuntimeHealthState::Lost(crate::enforcement::NotReadyReason::ShuttingDown),
                        PostReadyRecoveryResult::NoInstall,
                    ),
                    Ok(runtime) => {
                        // BEFORE any exit arm: give a component that proved its resource
                        // lost one safety-net attempt while this process still holds the
                        // host lock. The status re-read below then observes whatever the
                        // attempt produced, so a successful install shows up as
                        // `Recovering` (not readiness) and the exit arm is not reached
                        // with an attempt outstanding.
                        //
                        // R2 (LINUX-STOP-LOSS-RACE-01, Grok 2 / Claude F2): the shutdown
                        // state is read LIVE, from inside this closure, by
                        // `recover_post_ready_loss` itself -- at the moment it actually
                        // decides -- rather than copied into a `bool` here before the
                        // component's own health probe (the call that decided Lost/
                        // Recovering and is what gates whether the runtime even reaches
                        // this closure) has run. A stop landing inside that probe is a
                        // stop `is_shutdown_requested()` now observes.
                        //
                        // TEST-ISOLATION ONLY (W1b, LINUX-STOP-LOSS-RACE-01): must match
                        // `arm_test_shutdown_at_pre_recovery`'s doc comment. The seam lives
                        // INSIDE this closure, not before the call, so it can only ever
                        // fire on an invocation `recover_post_ready_loss` actually reaches
                        // -- which happens only after this component's own health probe
                        // already returned a proven Lost or Recovering (the guard in
                        // `EnforcementRuntime::attempt_post_ready_recovery`, below). A
                        // health call whose probe saw a healthy table never calls this
                        // closure at all, so it cannot consume the one-shot latch. One-shot
                        // (swap-and-clear so a later retry poll is not re-armed).
                        let recovery = runtime.attempt_post_ready_recovery(
                            &|| {
                                #[cfg(feature = "test-isolation")]
                                if self
                                    .test_shutdown_at_pre_recovery
                                    .swap(false, Ordering::SeqCst)
                                {
                                    self.request_stop();
                                }
                                self.is_shutdown_requested()
                            },
                            force_fresh,
                        );
                        let observed = match if force_fresh {
                            runtime.status_fresh()
                        } else {
                            runtime.status()
                        } {
                            crate::enforcement::EnforcementStatus::KernelRuntimeReady => {
                                RuntimeHealthState::Ready
                            }
                            crate::enforcement::EnforcementStatus::NotReady {
                                reason: crate::enforcement::NotReadyReason::HealthProbeUnavailable,
                            } => RuntimeHealthState::ProbeUnavailable,
                            crate::enforcement::EnforcementStatus::NotReady {
                                reason: crate::enforcement::NotReadyReason::HealthProbeIndeterminate,
                            } => RuntimeHealthState::Indeterminate,
                            // The net is being installed or retried for a proven loss.
                            // Published as its own state so the supervisor's exit arm is not
                            // reached while the attempt is outstanding. Must match
                            // `ComponentHealth::Recovering`.
                            crate::enforcement::EnforcementStatus::NotReady {
                                reason:
                                    reason @ crate::enforcement::NotReadyReason::SafetyNetRecovering(_),
                            } => RuntimeHealthState::Recovering(reason),
                            crate::enforcement::EnforcementStatus::NotReady { reason } => {
                                RuntimeHealthState::Lost(reason)
                            }
                        };
                        (observed, recovery)
                    }
                }
            }
        }
    }

    /// The shared health view authenticated status IPC reads. Exposed so a
    /// composition test can prove the SAME view the supervisor publishes into is
    /// the one the IPC server was wired with (AGENTS rule 4: a capability with no
    /// production consumer is not shipped).
    pub fn runtime_health_view(&self) -> &Arc<crate::runtime_health::RuntimeHealthView> {
        &self.runtime_health
    }

    /// Run until shutdown is requested OR the kernel runtime is lost, whichever
    /// comes first. (blocker 4) Sweeps audit-buffer expirations every `tick`
    /// (shutdown responsiveness) and re-checks kernel-runtime health every
    /// `health_interval`. A `health_interval` of zero checks health on every
    /// tick (used by deterministic tests).
    ///
    /// Returns [`SupervisionOutcome::ShutdownRequested`] on a normal
    /// signal/`request_stop`, [`SupervisionOutcome::FatalControlPath`] when an
    /// already-committed control mutation loses its required durable evidence,
    /// or [`SupervisionOutcome::KernelRuntimeLost`] the first time a runtime
    /// that came up ready loses a required component. The
    /// caller (`main`) turns the latter into a LOUD failure, an ordered
    /// enforcement-before-IPC teardown via [`stop`](Self::stop), and a NONZERO
    /// process exit so systemd (`Restart=on-failure`) restarts the daemon rather
    /// than leaving a live-but-not-enforcing service reporting itself active.
    /// Before returning the loss outcome it attempts a critical, fsync-backed
    /// `kernel_runtime_lost` WAL record carrying the exact `NotReadyReason`.
    ///
    /// Stop guard (LINUX-STOP-PATH-BUDGET-01): on return the outcome's code,
    /// `supervision_exit_status(&outcome, false)`, is stored in the process exit
    /// guard's decided-code cell, so a guard exit during the teardown that follows
    /// carries the code of the decision that was actually made. Every audited
    /// decision inside the body has already stored and armed before its WAL write.
    pub fn supervise_until_shutdown(
        &self,
        tick: Duration,
        health_interval: Duration,
    ) -> SupervisionOutcome {
        let outcome = self.supervise_until_shutdown_body(tick, health_interval);
        crate::exit_guard::PROCESS_EXIT_GUARD.decide_stop_incomplete(&outcome);
        outcome
    }

    /// Store the outcome's exit code and arm the stop guard. Called on the line
    /// BEFORE each audited decision's WAL write (`record_recovery_attempt` /
    /// `record_runtime_loss(reason, false)`), so a hang in that write is already
    /// inside the guard's deadline and a guard exit carries the decided code.
    fn decide_and_arm(&self, outcome: &SupervisionOutcome) {
        crate::exit_guard::decide_and_arm(outcome);
    }

    fn supervise_until_shutdown_body(
        &self,
        tick: Duration,
        health_interval: Duration,
    ) -> SupervisionOutcome {
        let mut last_health = Instant::now();
        // Consecutive INDETERMINATE health readings. A no-answer proves nothing,
        // so it must not restart a healthy daemon; but it must not be tolerated
        // forever either, or a permanently wedged probe would hold a possibly
        // non-enforcing daemon alive. The budget is the fail-closed bound: after
        // MAX_CONSECUTIVE_UNAVAILABLE_HEALTH_READINGS ticks with no answer the
        // daemon treats it as loss and exits for systemd to restart.
        let mut consecutive_unavailable: u32 = 0;
        // Publish the boot-time truth before the first tick so a status query
        // arriving in the first health interval reads a real observation rather
        // than "nothing published yet".
        let (initial_health, initial_recovery) = self.kernel_runtime_health_with_recovery(false);
        match recovery_call_decision(
            self.is_fatal_control_path_requested(),
            self.is_shutdown_requested(),
            initial_health,
            initial_recovery,
        ) {
            RecoveryCallDecision::FatalControlPath => return SupervisionOutcome::FatalControlPath,
            RecoveryCallDecision::ShutdownRequested => {
                return SupervisionOutcome::ShutdownRequested
            }
            RecoveryCallDecision::RepairRequired {
                reason,
                install_result,
            } => {
                let outcome = SupervisionOutcome::RepairRequired {
                    reason,
                    install_result,
                };
                // Stored and armed BEFORE the WAL write: 78 is the one code that
                // differs from the guard's default, and the write can block.
                self.decide_and_arm(&outcome);
                self.record_recovery_attempt(reason, install_result);
                return outcome;
            }
            RecoveryCallDecision::Inconsistent => {
                // SAFETY: stderr is the last-resort operator channel when a returned
                // install result conflicts with its health observation before READY.
                eprintln!("castle-wall-daemon: recovery install result returned without a Recovering observation; refusing READY");
                return SupervisionOutcome::FatalControlPath;
            }
            RecoveryCallDecision::Continue => {}
        }
        self.runtime_health.publish(initial_health);
        if initial_health == RuntimeHealthState::Ready {
            self.runtime_health.clear_safety_net();
        } else if let Some(safety_net) = self.safety_net_audit_state() {
            self.runtime_health.publish_safety_net(safety_net);
        } else {
            self.runtime_health.clear_safety_net();
        }
        if let RuntimeHealthState::Recovering(reason) = initial_health {
            self.record_runtime_loss(reason, true);
        }
        // INVARIANT: only a live, completed reading earns a liveness pet. The
        // initial pass reached `Continue`, but `recovery_call_decision` also
        // returns `Continue` for a `Lost` or `Indeterminate` reading with no
        // install result, and the terminal arms that act on those live in the
        // loop's observation match below. So the initial observation is classified
        // exactly as that match classifies it: a terminal reading leaves the flag
        // false (no pet can precede its decision, even if the thread then stalls
        // in an unbounded step) and forces the first loop pass to run at the first
        // tick, so the decision lands through the loop's own terminal arm without
        // waiting a health interval. Must match the fall-through arms of the
        // observation match in this function (LINUX-SUPERVISOR-WEDGE-R1-01).
        let initial_is_terminal = match initial_health {
            // S_RUN_PASS_DONE: owes one pet at the loop top.
            RuntimeHealthState::NoRuntime
            | RuntimeHealthState::Ready
            | RuntimeHealthState::ProbeUnavailable
            | RuntimeHealthState::Recovering(_) => false,
            // S_RUN_PASS still owed: the loop's terminal arms decide.
            RuntimeHealthState::Lost(_) | RuntimeHealthState::Indeterminate => true,
        };
        let mut completed_health_pass = !initial_is_terminal;
        let mut health_pass_due_now = initial_is_terminal;
        // TEST-ISOLATION ONLY: completed passes, counted for the wedge seam; the
        // initial pass is the first when it completed (a terminal one did not).
        // Must match `test_wedge_health_pass_after`.
        #[cfg(feature = "test-isolation")]
        let mut completed_passes: u32 = u32::from(!initial_is_terminal);
        loop {
            // Fatal wins over normal shutdown even when the IPC handler sets
            // both atomics before this thread is scheduled.
            if self.is_fatal_control_path_requested() {
                return SupervisionOutcome::FatalControlPath;
            }
            if self.is_shutdown_requested() {
                // C2a1(a) site 2 (LINUX-STOP-LOSS-RACE-01): a bare shutdown check must
                // not exit 0 ahead of a final health pass, or a proven loss racing this
                // stop leaves the confined identity with no table and no net.
                return self.stop_final_health_outcome();
            }
            // S_RUN_PASS_DONE -> S_RUN_TICK (the one liveness pet, C2a3).
            // INVARIANT: the liveness pet certifies that THIS thread finished one
            // bounded health pass and is about to loop again. It is sent only here,
            // after the fatal and stop checks, so no pet follows a terminal decision
            // or a stop request, and never from a helper thread, which could keep a
            // wedged supervisor looking alive while a lost table goes un-re-armed
            // (R1). It certifies liveness, not health: the arms below act on what
            // the pass observed. A stop that lands between the check above and this
            // line lets one pet through (LINUX-WD-POSTSTOP-PET-01); harmless,
            // because a pet only moves the watchdog's deadline later and the stop
            // guard never re-arms. Must match WATCHDOG_SEC in this file and
            // WatchdogSec= in systemd/sanctuary-castle-wall.service.
            if completed_health_pass {
                self.watchdog.pet();
                completed_health_pass = false;
            }
            std::thread::sleep(tick);
            if self.is_fatal_control_path_requested() {
                return SupervisionOutcome::FatalControlPath;
            }
            if self.is_shutdown_requested() {
                // C2a1(a) site 3: same final-health requirement as site 2, shared via
                // the same helper so the logic cannot drift between the two call sites.
                return self.stop_final_health_outcome();
            }
            if let Ok(mut buf) = self.audit_buffer.lock() {
                buf.evict_expired(std::time::SystemTime::now());
            }
            if health_pass_due_now || last_health.elapsed() >= health_interval {
                health_pass_due_now = false;
                // S_RUN_TICK -> S_RUN_PASS: a health pass is in flight; no pet.
                last_health = Instant::now();
                // TEST-ISOLATION ONLY (LINUX-SUPERVISOR-WEDGE-R1-01): park this pass
                // forever, holding no lock, so no pet can follow. Must match
                // `--test-wedge-health-pass-after` in `main.rs`.
                #[cfg(feature = "test-isolation")]
                {
                    let wedge_after = self.test_wedge_health_pass_after.load(Ordering::SeqCst);
                    if wedge_after > 0 && completed_passes >= wedge_after {
                        loop {
                            std::thread::park();
                        }
                    }
                }
                let (previous_health, previous_tag) = match self
                    .runtime_health
                    .supervisor_snapshot()
                {
                    Ok(snapshot) => snapshot,
                    Err(()) => {
                        // SAFETY: stderr is the operator channel for this fatal
                        // supervisor refusal; systemd journals it even when the
                        // published history cannot support an honest audit row.
                        eprintln!("castle-wall-daemon: unavailable or poisoned published runtime history; stopping supervision");
                        return SupervisionOutcome::FatalControlPath;
                    }
                };
                let (observed, recovery_result) = self.kernel_runtime_health_with_recovery(false);
                // A returned attempt is terminal before any observation publication or
                // retry; fresh control flags take precedence over that result.
                match recovery_call_decision(
                    self.is_fatal_control_path_requested(),
                    self.is_shutdown_requested(),
                    observed,
                    recovery_result,
                ) {
                    RecoveryCallDecision::FatalControlPath => {
                        return SupervisionOutcome::FatalControlPath
                    }
                    RecoveryCallDecision::ShutdownRequested => {
                        return SupervisionOutcome::ShutdownRequested
                    }
                    RecoveryCallDecision::RepairRequired {
                        reason,
                        install_result,
                    } => {
                        let outcome = SupervisionOutcome::RepairRequired {
                            reason,
                            install_result,
                        };
                        // Stored and armed BEFORE the WAL write (see the initial poll).
                        self.decide_and_arm(&outcome);
                        self.record_recovery_attempt(reason, install_result);
                        return outcome;
                    }
                    RecoveryCallDecision::Inconsistent => {
                        // SAFETY: systemd captures the protocol conflict even without a WAL row.
                        eprintln!("castle-wall-daemon: recovery install result returned without a Recovering observation; refusing READY");
                        return SupervisionOutcome::FatalControlPath;
                    }
                    RecoveryCallDecision::Continue => {}
                }
                let current_tag = self.safety_net_audit_state();
                if observed == RuntimeHealthState::Ready {
                    self.runtime_health.clear_safety_net();
                } else if let Some(safety_net) = current_tag.clone() {
                    self.runtime_health.publish_safety_net(safety_net);
                } else {
                    self.runtime_health.clear_safety_net();
                }
                // The supervisor is the SOLE writer of this view; status IPC only
                // reads it. That is what removes the per-status-request `nft` fork
                // and stops runtime-mutex contention from being read as loss.
                self.runtime_health.publish(observed);
                match observed {
                    RuntimeHealthState::NoRuntime | RuntimeHealthState::Ready => {
                        consecutive_unavailable = 0;
                        self.reconcile_recovered_live_status(previous_health, observed);
                    }
                    RuntimeHealthState::ProbeUnavailable => {
                        consecutive_unavailable = consecutive_unavailable.saturating_add(1);
                        if consecutive_unavailable >= MAX_CONSECUTIVE_UNAVAILABLE_HEALTH_READINGS {
                            let reason = crate::enforcement::NotReadyReason::HealthProbeUnavailable;
                            let outcome = SupervisionOutcome::KernelRuntimeLost(reason);
                            self.decide_and_arm(&outcome);
                            self.record_runtime_loss(reason, false);
                            return outcome;
                        }
                    }
                    RuntimeHealthState::Indeterminate => {
                        // No kernel mutation follows from an absent answer. The
                        // hook is nevertheless an ordered step before exit.
                        if let Some(runtime) = &self.enforcement {
                            if let Ok(runtime) = runtime.lock() {
                                runtime.hook_post_ready_indeterminate();
                            } else {
                                // SAFETY: stderr is the operator channel for the
                                // terminal dispatch record. These two branches are
                                // the cases where NO provider hook runs at all, and
                                // the distinction between a poisoned lock and an
                                // absent runtime is what tells an operator whether
                                // enforcement state is unknown or simply gone.
                                eprintln!(
                                    "castle-wall-daemon: terminal_dispatch=runtime_lock_poisoned"
                                );
                            }
                        } else {
                            // SAFETY: same operator channel and the same terminal
                            // record; no runtime exists to dispatch through.
                            eprintln!("castle-wall-daemon: terminal_dispatch=runtime_absent");
                        }
                        let reason = crate::enforcement::NotReadyReason::HealthProbeIndeterminate;
                        let outcome = SupervisionOutcome::KernelRuntimeLost(reason);
                        self.decide_and_arm(&outcome);
                        self.record_runtime_loss(reason, false);
                        return outcome;
                    }
                    // No attempt returned on this call. Preserve recovery observations
                    // and tag transitions without manufacturing another attempt row.
                    RuntimeHealthState::Recovering(reason) => {
                        let (initial_row, tag_transition_row, _) = recovery_row_actions(
                            previous_health,
                            previous_tag.as_ref(),
                            current_tag.as_ref(),
                            recovery_result,
                        );
                        if initial_row || tag_transition_row {
                            self.record_runtime_loss(reason, true);
                        }
                        consecutive_unavailable = 0;
                    }
                    RuntimeHealthState::Lost(reason) => {
                        // A PROVEN loss with no recovery attempt outstanding is acted on
                        // immediately: no grace, no budget. Only the indeterminate arm
                        // above and the recovering arm are retried.
                        let outcome = SupervisionOutcome::KernelRuntimeLost(reason);
                        self.decide_and_arm(&outcome);
                        self.record_runtime_loss(reason, false);
                        return outcome;
                    }
                }
                // S_RUN_PASS -> S_RUN_PASS_DONE: reached only through the arms that
                // do not return (Ready/NoRuntime, ProbeUnavailable under budget,
                // Recovering). The pet it owes is sent at the loop top.
                completed_health_pass = true;
                #[cfg(feature = "test-isolation")]
                {
                    completed_passes = completed_passes.saturating_add(1);
                }
            }
        }
    }

    /// `S_STOP_FINAL_HEALTH` (C2a1(a), register id LINUX-STOP-LOSS-RACE-01):
    /// the state a shutdown-requested supervision loop enters instead of
    /// exiting immediately. Runs exactly one `kernel_runtime_health_with_recovery`
    /// pass (the shutdown flag is already set, so the runtime's own recovery
    /// attempt runs with a closure reading `shutting_down=true`, giving a
    /// proven loss its one net-install ATTEMPT per `recover_post_ready_loss` --
    /// Grok 4 (LINUX-STOP-LOSS-RACE-01): an attempt, not a guaranteed install;
    /// the A155 host-wide skip is itself one such attempt that installs
    /// nothing and records a residual instead, per gate I4), classifies the
    /// result through [`recovery_call_decision`], and exits 0 only when the
    /// observation is genuinely healthy. A manager stop must never report a
    /// clean exit while a runtime loss is unresolved or unproven-safe; no
    /// retry budget applies here because this state runs the probe exactly
    /// once.
    fn stop_final_health_outcome(&self) -> SupervisionOutcome {
        // R3 (LINUX-STOP-LOSS-RACE-01, Claude F3): force_fresh=true bypasses the
        // nft component's NFT_HEALTH_MIN_INTERVAL cache, so this one stop-time
        // pass cannot read a loss younger than the cache window as a stale
        // cached Ready.
        let (observed, recovery_result) = self.kernel_runtime_health_with_recovery(true);
        match recovery_call_decision(
            self.is_fatal_control_path_requested(),
            self.is_shutdown_requested(),
            observed,
            recovery_result,
        ) {
            RecoveryCallDecision::FatalControlPath => return SupervisionOutcome::FatalControlPath,
            RecoveryCallDecision::RepairRequired {
                reason,
                install_result,
            } => {
                let outcome = SupervisionOutcome::RepairRequired {
                    reason,
                    install_result,
                };
                // Stored and armed BEFORE the WAL write: 78 is the one code that
                // differs from the guard's default, and the write can block.
                self.decide_and_arm(&outcome);
                self.record_recovery_attempt(reason, install_result);
                return outcome;
            }
            RecoveryCallDecision::Inconsistent => {
                // SAFETY: stderr is the last-resort operator channel when a returned
                // install result conflicts with its health observation at stop time.
                eprintln!("castle-wall-daemon: recovery install result returned without a Recovering observation; refusing READY");
                return SupervisionOutcome::FatalControlPath;
            }
            RecoveryCallDecision::ShutdownRequested | RecoveryCallDecision::Continue => {}
        }
        self.runtime_health.publish(observed);
        if observed == RuntimeHealthState::Ready {
            self.runtime_health.clear_safety_net();
        } else if let Some(safety_net) = self.safety_net_audit_state() {
            self.runtime_health.publish_safety_net(safety_net);
        } else {
            self.runtime_health.clear_safety_net();
        }
        match observed {
            // Exit 0 (the clean-stop path) only for a genuinely healthy observation.
            RuntimeHealthState::NoRuntime | RuntimeHealthState::Ready => {
                SupervisionOutcome::ShutdownRequested
            }
            RuntimeHealthState::Lost(reason) => {
                let outcome = SupervisionOutcome::KernelRuntimeLost(reason);
                self.decide_and_arm(&outcome);
                self.record_runtime_loss(reason, false);
                outcome
            }
            RuntimeHealthState::Indeterminate => {
                if let Some(runtime) = &self.enforcement {
                    if let Ok(runtime) = runtime.lock() {
                        runtime.hook_post_ready_indeterminate();
                    } else {
                        // SAFETY: stderr is the operator channel for the terminal
                        // dispatch record when the runtime lock itself is poisoned.
                        eprintln!("castle-wall-daemon: terminal_dispatch=runtime_lock_poisoned");
                    }
                } else {
                    // SAFETY: same operator channel; no runtime exists to dispatch through.
                    eprintln!("castle-wall-daemon: terminal_dispatch=runtime_absent");
                }
                let reason = crate::enforcement::NotReadyReason::HealthProbeIndeterminate;
                let outcome = SupervisionOutcome::KernelRuntimeLost(reason);
                self.decide_and_arm(&outcome);
                self.record_runtime_loss(reason, false);
                outcome
            }
            RuntimeHealthState::ProbeUnavailable => {
                // A stop-time pass gets no retry budget (S_STOP_FINAL_HEALTH runs the
                // probe exactly once); unresolved contention at stop is not proven
                // healthy, so it fails closed instead of exiting 0.
                let reason = crate::enforcement::NotReadyReason::HealthProbeUnavailable;
                let outcome = SupervisionOutcome::KernelRuntimeLost(reason);
                self.decide_and_arm(&outcome);
                self.record_runtime_loss(reason, false);
                outcome
            }
            RuntimeHealthState::Recovering(reason) => {
                // Grok 4 (LINUX-STOP-LOSS-RACE-01): reachable whenever this
                // pass' own result did not win the RepairRequired match above
                // -- NOT only the throttled-retry case (a NoInstall while a
                // prior attempt's Recovering tag is still published), but also
                // a FIRST entry that hit the A155 host-wide skip on this same
                // pass (an install was attempted, Recovering was published,
                // and the skip itself returns NoInstall because there is no
                // known confined identity to scope it to). Neither is proven
                // healthy: fail closed rather than exit 0, in both cases.
                let outcome = SupervisionOutcome::KernelRuntimeLost(reason);
                self.decide_and_arm(&outcome);
                self.record_runtime_loss(reason, false);
                outcome
            }
        }
    }

    fn reconcile_recovered_live_status(
        &self,
        previous: RuntimeHealthState,
        observed: RuntimeHealthState,
    ) {
        if observed == RuntimeHealthState::Ready
            && matches!(previous, RuntimeHealthState::Recovering(_))
        {
            self.live_status.update(
                LifecyclePhase::Running,
                DaemonRuntimeState::KernelRuntimeReady,
            );
        }
    }

    /// Mark the daemon degraded, publish the loss, and write the critical,
    /// fsync-backed `kernel_runtime_lost` WAL record. Shared by the proven-loss
    /// and exhausted-indeterminate-budget arms so both routes out of supervision
    /// leave identical evidence.
    fn record_runtime_loss(&self, reason: crate::enforcement::NotReadyReason, recovering: bool) {
        self.live_status
            .update(LifecyclePhase::Degraded, DaemonRuntimeState::Degraded);
        // Recovery retains the lock and owns the retry. The published state must
        // preserve that fact until an exit arm actually runs.
        self.runtime_health.publish(if recovering {
            RuntimeHealthState::Recovering(reason)
        } else {
            RuntimeHealthState::Lost(reason)
        });
        // The tagged `safety_net` state rides on the SAME row as the loss reason, so a
        // reader never has to infer the protection from the fact that a loss happened.
        // `NotAttempted` means no install was tried; `InstallFailed` means an
        // attempt did not take; `Unverified` withdraws a prior installed claim.
        // If the runtime is contended, omit the field
        // rather than claim a transition from a stale observation.
        let safety_net = self.safety_net_audit_state();
        if let Some(state) = &safety_net {
            self.runtime_health.publish_safety_net(state.clone());
        } else {
            self.runtime_health.clear_safety_net();
        }
        self.append_runtime_loss_row(reason, None, safety_net);
    }

    fn record_recovery_attempt(
        &self,
        reason: crate::enforcement::NotReadyReason,
        result: crate::enforcement::PostReadyRecoveryResult,
    ) {
        // Record the exact result and current safety-net tag without changing the
        // published observation; the caller owns this call's supervision disposition.
        self.append_runtime_loss_row(reason, Some(result), self.safety_net_audit_state());
    }

    fn append_runtime_loss_row(
        &self,
        reason: crate::enforcement::NotReadyReason,
        attempt: Option<crate::enforcement::PostReadyRecoveryResult>,
        safety_net: Option<crate::nftables::SafetyNetAuditState>,
    ) {
        if let Err(audit_err) = self
            .decision_engine
            .append_control_audit_bounded_with_safety_net(
                "kernel_runtime_lost",
                &match attempt {
                    Some(result) => format!("reason={reason:?}; recovery={result:?}"),
                    None => format!("reason={reason:?}"),
                },
                safety_net.map(|state| state.to_json()),
                crate::decision::FAILURE_AUDIT_BUDGET,
            )
        {
            // The capability is already lost, so there is no mutation to roll
            // back. Do not hide the audit failure: the caller preserves its exit
            // disposition and systemd captures this diagnostic.
            // SAFETY: stderr is the last-resort operator channel when the DURABLE audit
            // channel itself failed; there is no other place this loss can be recorded,
            // and systemd's journal is where an operator looks after a restart.
            eprintln!(
                "castle-wall-daemon: kernel runtime lost ({reason:?}) and durable loss audit failed: {audit_err}"
            );
        }
    }

    /// Programmatically request shutdown. Sets ONLY the daemon
    /// shutdown-request flag — so
    /// [`supervise_until_shutdown`](Self::supervise_until_shutdown) returns and [`teardown`](Self::teardown) begins — and deliberately does
    /// NOT stop the IPC accept loop. `teardown` stops IPC via
    /// [`IpcServer::stop_and_join`] only AFTER enforcement is released, so a
    /// programmatic (or signal-driven) stop can never terminate the control
    /// surface before enforcement teardown. Used by tests and by the
    /// signal-handler thread.
    pub fn request_stop(&self) {
        // Every production writer of the stop-request flag goes through the one
        // helper that also arms the stop guard (LINUX-STOP-PATH-BUDGET-01).
        crate::exit_guard::request_daemon_stop(&self.shutdown_flag);
    }

    /// Hidden subprocess seam for the privileged integration binary. It is
    /// absent from release builds and exists only to prove the real CLI maps a
    /// fatal committed-control failure to loud stderr and nonzero exit.
    #[cfg(feature = "test-isolation")]
    pub fn request_fatal_control_path_for_test(&self) {
        self.fatal_control_path.store(true, Ordering::SeqCst);
    }

    /// TEST-ISOLATION ONLY (W1b, register id LINUX-STOP-LOSS-RACE-01). Arms the
    /// one-shot seam documented on the `test_shutdown_at_pre_recovery` field:
    /// the first live shutdown read inside `recover_post_ready_loss` (reached
    /// only after the component's probe saw a loss) flips the real shutdown
    /// flag, then disarms itself. This proves the site-5 precedence fix through the
    /// real `main` binary without racing an OS signal against the health call.
    /// Absent from release builds; must match the CLI seam name
    /// `--test-shutdown-at=pre-recovery` in `main.rs`.
    #[cfg(feature = "test-isolation")]
    pub fn arm_test_shutdown_at_pre_recovery(&self) {
        self.test_shutdown_at_pre_recovery
            .store(true, Ordering::SeqCst);
    }

    /// TEST-ISOLATION ONLY (LINUX-STOP-PATH-BUDGET-01): arm the teardown wedge
    /// documented on the `test_hang_teardown` field. Absent from release builds;
    /// must match the CLI seam name `--test-hang-teardown` in `main.rs`.
    #[cfg(feature = "test-isolation")]
    pub fn arm_test_hang_teardown(&self) {
        self.test_hang_teardown.store(true, Ordering::SeqCst);
    }

    /// TEST-ISOLATION ONLY (LINUX-SUPERVISOR-WEDGE-R1-01): arm the supervisor
    /// wedge documented on the `test_wedge_health_pass_after` field. `passes`
    /// must be at least one. Absent from release builds; must match the CLI
    /// seam name `--test-wedge-health-pass-after` in `main.rs`.
    #[cfg(feature = "test-isolation")]
    pub fn arm_test_wedge_health_pass_after(&self, passes: u32) {
        self.test_wedge_health_pass_after
            .store(passes, Ordering::SeqCst);
    }

    /// Test-only: attach an enforcement runtime so the readiness derivation can
    /// be exercised without a real kernel. Never compiled into the shipped
    /// daemon.
    ///
    /// The production boot path attaches a REAL runtime on a privileged Linux
    /// host (see the `enforcement` field docs and `activate_kernel_runtime`); it
    /// leaves `enforcement` `None` only where no kernel adapter exists (macOS
    /// dev, non-Linux CI). This helper exists because those hosts cannot acquire
    /// one, not because production never does.
    #[cfg(test)]
    pub(crate) fn set_enforcement_for_test(&mut self, runtime: EnforcementRuntime) {
        self.enforcement = Some(Arc::new(Mutex::new(runtime)));
        // Publish through the SAME path production uses, so a test never proves a
        // status projection the supervisor could not itself produce.
        self.runtime_health.publish(self.kernel_runtime_health());
    }

    /// Test-only: a clone of the IPC-owned accept-loop stop flag, so a test can
    /// prove the IPC server is still live (flag `false`) at the instant
    /// enforcement releases. Never compiled into the shipped daemon.
    #[cfg(test)]
    pub(crate) fn ipc_stop_flag_for_test(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.ipc_stop_flag)
    }

    /// Shared, idempotent teardown used by BOTH [`stop`](Self::stop) and
    /// [`Drop`]. Tears kernel enforcement down BEFORE the IPC control surface:
    /// the NFQUEUE verdict thread routes through the decision engine and reports
    /// to the control surface, so it must stop (and be joined) before that
    /// surface goes away. `shutdown()` releases every component in reverse
    /// acquisition order and joins owned threads, so no resource-owning thread
    /// outlives this handle.
    ///
    /// Idempotent via `Option::take`: a `stop()` whose returned handle is then
    /// dropped, or any other double-invocation, does the enforcement/IPC
    /// teardown exactly once. This is the ONE ordered teardown path, so the
    /// enforcement-before-IPC invariant cannot drift between the explicit and
    /// implicit shutdown routes.
    fn teardown(&mut self) {
        if let Ok(mut state) = self.runtime_state.lock() {
            *state = DaemonRuntimeState::Stopping;
        }
        self.live_status
            .update(LifecyclePhase::Stopping, DaemonRuntimeState::Stopping);
        // Set the daemon shutdown-REQUEST flag. This is NOT the IPC accept-loop
        // stop flag, so it does not begin tearing the control surface down; it
        // only records that a stop was requested (idempotent with a prior
        // signal / request_stop).
        self.request_stop();
        // TEST-ISOLATION ONLY (LINUX-STOP-PATH-BUDGET-01, T3w/H4): wedge teardown
        // here, AFTER `request_stop` armed the stop guard and BEFORE enforcement is
        // released, so every path into teardown is already inside the alarm when it
        // wedges. Must match `--test-hang-teardown` in `main.rs`. Compiled out of
        // release builds.
        #[cfg(feature = "test-isolation")]
        if self.test_hang_teardown.load(Ordering::SeqCst) {
            loop {
                std::thread::park();
            }
        }
        // The mutation fence is deliberately earlier than enforcement release
        // and deliberately does not stop the IPC accept loop. Work that has not
        // crossed its durable WAL linearization point cancels; work that has
        // crossed it completes the infallible exact prepared commit.
        self.mutation_cancel_flag.store(true, Ordering::SeqCst);
        // Withdraw the readiness assertion BEFORE the components are released, so
        // a status query racing teardown can never read a `ready` observation
        // that is already being torn down. `ShuttingDown` is a PROVEN non-ready
        // state, not an indeterminate one.
        self.runtime_health.publish(RuntimeHealthState::Lost(
            crate::enforcement::NotReadyReason::ShuttingDown,
        ));
        // Enforcement BEFORE IPC. The NFQUEUE verdict thread routes through the
        // decision engine and reports to the IPC control surface, so it must
        // stop (and be joined) while that surface is still live. `shutdown()`
        // releases every component in reverse acquisition order and joins owned
        // threads.
        if let Some(enforcement) = self.enforcement.take() {
            if let Ok(mut enforcement) = enforcement.lock() {
                enforcement.shutdown();
            }
        }
        // ONLY now stop the IPC control surface. `stop_and_join` is the sole
        // setter of the IPC-owned accept-loop stop flag, so the accept loop was
        // guaranteed live throughout the enforcement release above.
        if let Some(server) = self.ipc_server.take() {
            server.stop_and_join();
        }
    }

    /// Stop the IPC server and wait for it to join, then return the exit
    /// report. Delegates the ordered enforcement-before-IPC teardown to the
    /// shared [`teardown`](Self::teardown) path so it matches the `Drop` route
    /// exactly.
    pub fn stop(mut self) -> Result<DaemonExitReport, DaemonError> {
        self.teardown();
        let buffer_overflow_count = self
            .audit_buffer
            .lock()
            .map(|b| b.overflow_count())
            .unwrap_or(0);
        let buffer_remaining = self.audit_buffer.lock().map(|b| b.len()).unwrap_or(0);
        Ok(DaemonExitReport {
            uptime: self.started_at.elapsed(),
            audit_overflow_count: buffer_overflow_count,
            audit_remaining: buffer_remaining,
            socket_path: self.config.socket_path.clone(),
        })
        // `self` drops here, running Drop -> teardown() again; idempotent, so
        // the second pass is a no-op.
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        // Last line of defense for the enforcement-before-IPC ordering: a caller
        // that drops the handle WITHOUT calling stop() must still tear
        // enforcement down before IPC. Rust's default field-declaration drop
        // order would drop `ipc_server` (declared before `enforcement`) FIRST,
        // inverting the required order and letting the verdict thread report to
        // an already-gone control surface; this explicit teardown overrides
        // that. After it, both fields are `None`, so the subsequent per-field
        // drops are no-ops.
        self.teardown();
    }
}

/// Operator-visible daemon state. Process liveness and authenticated IPC are
/// not a ready kernel runtime; `KernelRuntimeReady` is reserved for a boot path
/// that holds all required kernel resources (table + bound NFQUEUE + watcher).
///
/// `Enforcing` is a STRICTLY STRONGER claim than `KernelRuntimeReady` and is
/// NOT produced in this slice: it means a wrapped agent's egress is actually
/// being gated (a per-agent cgroup jump rule is installed and its packets
/// transit the NFQUEUE verdict path). A merely-ready kernel runtime with no
/// agent wrapped behind it is `KernelRuntimeReady`, never `Enforcing`; see
/// [`crate::enforcement`] and [`DaemonHandle::is_enforcing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonRuntimeState {
    ControlPlaneOnly,
    /// Every required kernel component is owned and ready. NOT enforcement.
    KernelRuntimeReady,
    /// A wrapped agent's egress is actively gated. Reserved; never set here.
    Enforcing,
    Degraded,
    Stopping,
}

impl DaemonRuntimeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ControlPlaneOnly => "control_plane_only",
            Self::KernelRuntimeReady => "kernel_runtime_ready",
            Self::Enforcing => "enforcing",
            Self::Degraded => "degraded",
            Self::Stopping => "stopping",
        }
    }
}

/// Why [`DaemonHandle::supervise_until_shutdown`] returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SupervisionOutcome {
    /// A SIGTERM/SIGINT or programmatic `request_stop` asked the daemon to stop.
    /// The normal, clean exit path.
    ShutdownRequested,
    /// A mutation passed its commit point but the daemon could not preserve the
    /// required durable control/evidence invariant. Ordered teardown still
    /// runs, but process exit must be nonzero so systemd restarts the service.
    FatalControlPath,
    /// A kernel runtime that came up ready lost a required component after boot
    /// (verdict thread death, table clobbered/mutated, watcher thread exit). The
    /// daemon must NOT keep reporting itself active while non-enforcing: `main`
    /// tears down and exits nonzero so systemd restarts it.
    KernelRuntimeLost(crate::enforcement::NotReadyReason),
    /// A returned safety-net install needs operator repair before restart.
    RepairRequired {
        reason: crate::enforcement::NotReadyReason,
        install_result: crate::enforcement::PostReadyRecoveryResult,
    },
}

/// The process exit code for a supervision outcome. The ONE mapping: `main`
/// uses it after teardown, and the stop guard stores it (with
/// `stop_succeeded = false`) at every decision so a guard exit carries it.
/// 78 is `RestartPreventExitStatus=78` in the unit (repair required, no restart);
/// 75 is `EX_TEMPFAIL`, must match `crate::exit_guard::EXIT_CODE_STOP_INCOMPLETE`.
pub fn supervision_exit_status(outcome: &SupervisionOutcome, stop_succeeded: bool) -> u8 {
    match outcome {
        SupervisionOutcome::RepairRequired { .. } => 78,
        SupervisionOutcome::ShutdownRequested if stop_succeeded => 0,
        SupervisionOutcome::ShutdownRequested
        | SupervisionOutcome::KernelRuntimeLost(_)
        | SupervisionOutcome::FatalControlPath => crate::exit_guard::EXIT_CODE_STOP_INCOMPLETE,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecoveryCallDecision {
    FatalControlPath,
    ShutdownRequested,
    Continue,
    Inconsistent,
    RepairRequired {
        reason: crate::enforcement::NotReadyReason,
        install_result: crate::enforcement::PostReadyRecoveryResult,
    },
}

fn recovery_call_decision(
    fatal: bool,
    shutdown: bool,
    observed: RuntimeHealthState,
    result: crate::enforcement::PostReadyRecoveryResult,
) -> RecoveryCallDecision {
    // C2a1(b) precedence (LINUX-STOP-LOSS-RACE-01): fatal always outranks
    // every install result; a returned InstallSucceeded/InstallFailed with a
    // Recovering observation outranks shutdown, because a stop that raced a
    // proven loss must still report the repair, not silently exit clean.
    // After both checks a shutdown request yields a clean stop only when the
    // observation is Ready or NoRuntime (the shutdown branch below).
    if fatal {
        return RecoveryCallDecision::FatalControlPath;
    }
    use crate::enforcement::PostReadyRecoveryResult::{InstallFailed, InstallSucceeded};
    if matches!(result, InstallSucceeded | InstallFailed) {
        if let RuntimeHealthState::Recovering(reason) = observed {
            return RecoveryCallDecision::RepairRequired {
                reason,
                install_result: result,
            };
        }
        // R1 (LINUX-STOP-LOSS-RACE-01, Claude F1 case 4 / gate I2): an install
        // result WITHOUT a Recovering observation is a protocol violation
        // (the caller that ran the install always publishes Recovering while
        // the attempt is in flight or just completed). That must read as
        // Inconsistent -> FatalControlPath(75) regardless of shutdown; a
        // stop in flight must never turn a protocol violation into a clean
        // exit. This is checked BEFORE the shutdown branch below so shutdown
        // can never route around it.
        return RecoveryCallDecision::Inconsistent;
    }
    if shutdown {
        // R1 (LINUX-STOP-LOSS-RACE-01, Claude F1 / Grok 1, gate I4): a
        // shutdown request reads as a clean stop ONLY when the observation is
        // genuinely healthy. No install was returned this call (the branch
        // above already handled every case where one was), so the only
        // question left is whether the daemon is actually up: Ready or
        // NoRuntime exits clean; Lost, Recovering (an outstanding attempt
        // this call did not win, e.g. a throttled retry or the A155
        // host-wide skip), Indeterminate and ProbeUnavailable must all end
        // on a nonzero arm, so this falls through to Continue and lets the
        // caller's own observation match decide. The one difference from
        // shutdown=false: under shutdown the next loop top runs
        // `stop_final_health_outcome`, which grants ProbeUnavailable no
        // consecutive-reading budget and fails closed on the first one.
        if matches!(
            observed,
            RuntimeHealthState::Ready | RuntimeHealthState::NoRuntime
        ) {
            return RecoveryCallDecision::ShutdownRequested;
        }
    }
    RecoveryCallDecision::Continue
}

/// Summary of a daemon run; surfaced to the operator on shutdown.
#[derive(Debug, Clone)]
pub struct DaemonExitReport {
    pub uptime: Duration,
    pub audit_overflow_count: u64,
    pub audit_remaining: usize,
    pub socket_path: PathBuf,
}

/// Boot the daemon. On success returns a handle; the caller is responsible
/// for calling `supervise_until_shutdown` then `stop`.
pub fn boot(config: DaemonConfig) -> Result<DaemonHandle, DaemonError> {
    let selection = match crate::config::select_profile(
        &config.selector_roots(),
        &[&config.producer_key_path, &config.producer_pub_key_path],
    ) {
        // Continuing path: boot obtains its own legacy proof before any path, pin, WAL or producer access.
        crate::config::ProfileSelection::LegacyV1(selection) => selection,
        crate::config::ProfileSelection::Business(_) => {
            return Err(DaemonError::BusinessProfileNotEnabled)
        }
        crate::config::ProfileSelection::Refused(reason) => {
            return Err(DaemonError::ProfileRefused(reason))
        }
    };
    // SAFETY: stderr records the proven legacy startup reason without key material.
    eprintln!(
        "castle-wall-daemon: legacy v1 profile selected ({:?})",
        selection.reason()
    );

    #[cfg(target_os = "linux")]
    config
        .validate_server_profile()
        .map_err(DaemonError::StartupConfig)?;
    let pinned_key_array = ManifestStore::load_pinned_key(&config.pinned_public_key_path)
        .map_err(|err: ManifestStoreError| DaemonError::PinnedKeyLoad(err.to_string()))?;
    // The IPC handshake uses raw bytes; the ManifestStore uses a fixed array.
    // Both views share the same key material loaded above.
    let pinned_key_bytes = pinned_key_array.to_vec();
    let trusted_service_uid = config
        .trusted_service_uid
        .ok_or(DaemonError::TrustedServiceUidMissing)?;
    // Sanity-check via the legacy auth helper as a second integrity gate.
    let _: Vec<u8> = load_pinned_public_key(&config.pinned_public_key_path)
        .map_err(|err| DaemonError::PinnedKeyLoad(err.to_string()))?;

    let audit_buffer = Arc::new(Mutex::new(AuditRingBuffer::new(
        config.wal_size_cap_bytes,
        config.wal_ttl,
    )));

    // Open the disk-backed WAL. Per scope-lock §8 the WAL is the durable
    // tier behind the in-memory ring buffer; failure to open it is a refuse-
    // to-start condition since Sanctuary main relies on durable drain.
    let wal_writer = match WalWriter::open_with_cap(&config.wal_path, config.wal_size_cap_bytes) {
        Ok(w) => Arc::new(Mutex::new(w)),
        Err(err) => return Err(DaemonError::WalOpen(err.to_string())),
    };

    // Construct the manifest store. The pinned key load above is the
    // refuse-to-start gate; the store is built around the loaded key.
    // First reload (manifest read from disk) is best-effort: an absent
    // manifest at boot is acceptable and the store stays in `current=None`
    // until Sanctuary main triggers the first policy.reload via IPC.
    let manifest_store = Arc::new(Mutex::new(ManifestStore::new(
        config.policy_dir.clone(),
        config.pinned_public_key_path.clone(),
        pinned_key_array,
        config.fortress_id.clone(),
    )));

    // Daemon shutdown-REQUEST flag: set by signal handlers and request_stop,
    // observed by supervise_until_shutdown. It drives the DECISION to shut down.
    let shutdown_flag = Arc::new(AtomicBool::new(false));
    // TEST-ISOLATION ONLY (LINUX-BOOT-STOP-HOSTWIDE-NET-01): pre-set the flag
    // before kernel activation runs, simulating a stop already requested
    // during the boot phase. This is a DIRECT set of the flag's state, not a
    // replayed signal: `install_shutdown_signal_handlers` (below, at the call
    // site that installs the real SIGTERM/SIGINT handlers) has not run yet at
    // this point, so an actual SIGTERM delivered this early would not be
    // caught by this daemon's own handler at all. What this seam reproduces is
    // the STATE the flag is in once a handler has observed a stop request --
    // the state every boot-phase site downstream reads -- so those sites can
    // be exercised without an actual signal race. This is the boot-phase
    // counterpart of `--test-shutdown-at pre-recovery` (which arms AFTER a
    // successful boot, through `DaemonHandle`): the acquisition path below has
    // no `DaemonHandle` to arm yet, so the seam pre-sets the flag `boot()`
    // itself threads into `LinuxRuntimeConfig::shutdown_requested`. Compiled
    // out of the shipped binary.
    #[cfg(feature = "test-isolation")]
    if config.test_boot_time_shutdown_requested {
        shutdown_flag.store(true, Ordering::SeqCst);
    }
    // IPC-owned accept-loop stop flag, DISTINCT from the daemon request flag
    // above. Only IpcServer::stop_and_join (called from teardown AFTER
    // enforcement.shutdown) sets it, so a signal or request_stop can never stop
    // the IPC control surface before enforcement is released. Must stay separate
    // from `shutdown_flag`; conflating them reintroduces the premature-IPC-stop
    // defect this separation fixes.
    let ipc_stop_flag = Arc::new(AtomicBool::new(false));
    let mutation_cancel_flag = Arc::new(AtomicBool::new(false));
    let fatal_control_path = Arc::new(AtomicBool::new(false));
    // TEST-ISOLATION ONLY (W1b, LINUX-STOP-LOSS-RACE-01): unarmed on every boot;
    // must match `arm_test_shutdown_at_pre_recovery`'s doc comment on the field.
    #[cfg(feature = "test-isolation")]
    let test_shutdown_at_pre_recovery = Arc::new(AtomicBool::new(false));

    // Slice L1: load (or first-boot generate) the daemon-held audit-producer
    // key. The private half stays in this process / a root-owned 0600 file and
    // is never sent over IPC; the public half is published world-readable for
    // the consumer to TOFU-pin. A failure to provision the key is a
    // refuse-to-start condition: a daemon that cannot sign its enforcement
    // events would silently downgrade the read-side authenticity basis, which
    // the fail-closed contract forbids.
    let producer_signer = crate::ipc::producer_sig::ProducerSigner::load_or_generate(
        &selection,
        &config.producer_key_path,
        &config.producer_pub_key_path,
    )
    .map(Arc::new)
    .map_err(|err| DaemonError::ProducerKeyLoad(err.to_string()))?;

    // ONE composition root owns policy truth. IPC reload, kernel watcher, and
    // verdict evaluation all receive clones of this exact DecisionEngine, whose
    // single ManifestStore Arc was created above. Construct it before IPC so the
    // server cannot be wired to a parallel store.
    let decision_engine = Arc::new(DecisionEngine::new_with_mutation_cancel(
        config.fortress_id.clone(),
        Some(Arc::clone(&manifest_store)),
        Some(Arc::clone(&wal_writer)),
        Arc::clone(&audit_buffer),
        Arc::clone(&mutation_cancel_flag),
    ));

    // Boot is not a privileged bypass: a present candidate becomes live only
    // through the same verify -> durable authorization receipt -> exact commit
    // chokepoint used by watcher and IPC. Invalid/absent policy remains a loud
    // deny-default boot; failure of the durable authorization path is fatal.
    // THE BOOT ENTRY, and the only reload that may write the armed identity. It
    // freezes the identity under the store guard before it returns, so the
    // check below is a real state assertion and not a hope.
    match decision_engine.reload_manifest_authorized_at_boot() {
        Ok(_) => {}
        Err(crate::decision::ManifestReloadAuthorizationError::Verify(err)) => {
            // SAFETY: stderr is the boot-diagnostic contract. A deny-by-default boot is
            // an operator-visible posture change, and this line is emitted before the
            // audit channel is trusted to carry it.
            eprintln!("{}", boot_manifest_verify_stderr_line(&err));
        }
        Err(err) => return Err(DaemonError::ManifestStoreInit(err.to_string())),
    }

    // A REAL CHECK, not a `debug_assert`: both continuing outcomes above write
    // the cell (a committed snapshot, a confined boot refusal, or `Unconfined`
    // on other verification failures), so reaching here unset is a composition-root bug, and refusing
    // to start is the honest response rather than running a half-initialized
    // daemon. This is a SECOND, INDEPENDENT refusal, not the only barrier: an
    // authenticated publish that later reached the identity chokepoint with an
    // unset cell would already be refused there too
    // (`refuse_identity_change` in `src/decision.rs` treats an absent frozen
    // identity as unprovable and denies the reload). This check exists to fail
    // the boot loudly instead of letting the bug run until some other reader
    // interprets the unset cell a different way.
    if decision_engine.armed_identity().is_none() {
        return Err(DaemonError::ArmedIdentityNotFrozen);
    }

    let live_status = Arc::new(LiveStatus::activating());
    // ONE health view, shared by the supervision loop (sole writer) and the IPC
    // status handler (reader). Constructed here, before the IPC server, so the
    // server cannot be wired to a second, never-published view.
    let runtime_health = Arc::new(RuntimeHealthView::new());
    let wal_control_progress = Arc::new(AtomicUsize::new(0));
    let drain_recovery_only = Arc::new(AtomicBool::new(true));

    // Recovery-at-cap may wait for an authenticated client to reclaim WAL
    // space, so termination signals must already be observable during that
    // bounded-functionality boot phase.
    install_shutdown_signal_handlers(Arc::clone(&shutdown_flag))?;

    let ipc_server = IpcServer::start(crate::ipc::server::ServerConfig {
        socket_path: config.socket_path.clone(),
        pinned_public_key: pinned_key_bytes,
        prompt_timeout: config.prompt_timeout,
        audit_buffer: Arc::clone(&audit_buffer),
        daemon_shutdown_request: Arc::clone(&shutdown_flag),
        fatal_control_path: Arc::clone(&fatal_control_path),
        // The IPC accept loop stops on the IPC-owned flag, NOT the daemon
        // shutdown-request flag, so a signal/request_stop cannot terminate it
        // before enforcement teardown.
        shutdown_flag: Arc::clone(&ipc_stop_flag),
        fortress_id: config.fortress_id.clone(),
        decision_engine: Arc::clone(&decision_engine),
        wal_writer: Some(Arc::clone(&wal_writer)),
        producer_signer: Some(producer_signer),
        live_status: Arc::clone(&live_status),
        trusted_service_uid,
        runtime_health: Arc::clone(&runtime_health),
        wal_control_progress: Arc::clone(&wal_control_progress),
        drain_recovery_only: Arc::clone(&drain_recovery_only),
    })?;
    debug_assert!(Arc::ptr_eq(ipc_server.decision_engine(), &decision_engine));
    debug_assert!(Arc::ptr_eq(
        decision_engine
            .manifest_store()
            // Safety: debug-assert-only path. `boot` constructs the production decision
            // engine from `manifest_store` a few lines above, so the store is wired; a
            // None here would be a composition-root bug the assert is there to catch.
            .expect("production decision engine is store-wired"),
        &manifest_store
    ));

    // Startup evidence uses the same WAL-linearized critical path as control
    // mutations. At disk cap or on lock/fsync failure, refuse startup rather
    // than silently running without the durable boot record.
    loop {
        match decision_engine.append_control_audit("daemon_started", "control_surface_bound") {
            Ok(_) => {
                // Release control writes only after the startup lifecycle row
                // itself is durable. Kernel activation happens after this loop.
                drain_recovery_only.store(false, Ordering::SeqCst);
                break;
            }
            Err(err) if err.is_capacity_exceeded() => {
                if shutdown_flag.load(Ordering::SeqCst) {
                    return Err(DaemonError::WalOpen(
                        "shutdown requested during WAL drain recovery".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(err) => return Err(DaemonError::WalOpen(err.to_string())),
        }
    }

    let runtime_state = Arc::new(Mutex::new(DaemonRuntimeState::ControlPlaneOnly));

    // Attempt to activate the kernel enforcement runtime. On a privileged Linux
    // host this installs the nftables table under the host ownership lock, binds
    // NFQUEUE (fail-open off) with a joined verdict thread, and starts the
    // manifest watcher thread — an ordered, all-or-nothing acquisition. The
    // outcome is THREE-WAY (servers-first fail-before contract):
    //
    // * `Activated`          — the whole ordered set acquired and is ready.
    // * `UnsupportedPlatform` — this host has no kernel adapter (macOS dev,
    //   non-Linux CI). The ONLY non-fatal miss: the daemon serves its IPC
    //   control plane only and never claims to enforce.
    // * `Failed`             — a SUPPORTED-Linux acquisition/readiness failure (a
    //   foreign pre-existing table, a host-lock conflict, an nft verify failure,
    //   an NFQUEUE or watcher bind failure, ...). This is FATAL: a host that
    //   should enforce must NOT boot a live-but-non-enforcing service.
    //   `EnforcementRuntime::start` already released every acquired userspace
    //   component in reverse order. If nftables acquisition completed before a
    //   later component failed, release deliberately preserves the exact owned
    //   table and authenticated journal for fail-closed restart adoption. We
    //   tear the boot-acquired IPC control surface down in order and return a
    //   typed error BEFORE the readiness beacon, so no `READY=1` is ever sent.
    let enforcement = match activate_kernel_runtime(
        &config,
        Arc::clone(&decision_engine),
        Arc::clone(&shutdown_flag),
    ) {
        KernelRuntimeActivation::Activated(runtime) => Some(runtime),
        KernelRuntimeActivation::UnsupportedPlatform => None,
        KernelRuntimeActivation::Failed(err) => {
            // Ordered unwind: userspace enforcement components are already
            // released by start()'s fail-before, so only the IPC control surface
            // remains to tear down. An acquired owned table may remain by design
            // with its authenticated journal for exact restart adoption.
            // Stop and join it (unlinking its socket) before returning, so no
            // partial state (a bound socket, a live accept loop) is left behind.
            // Returning here is BEFORE signal_systemd_readiness, so no `READY=1`
            // is emitted on the failed-acquisition path.
            ipc_server.stop_and_join();
            return Err(DaemonError::KernelRuntimeActivation(err.to_string()));
        }
    };

    // systemd `Type=notify` readiness beacon: send `READY=1` exactly once, and
    // ONLY now that BOTH the IPC control surface is bound (above) and the kernel
    // runtime is live. On a supported Linux host we only reach here when the
    // runtime activated (a `Failed` activation returned above), so a ready
    // runtime is the normal case; on a non-Linux host the runtime is `None` and
    // `READY=1` is withheld honestly. When `NOTIFY_SOCKET` is unset the send is a
    // silent no-op. If a CONFIGURED `NOTIFY_SOCKET` is present but delivery
    // FAILS, we must NOT leave a false-started long-running process: unwind
    // enforcement-before-IPC and fail closed so systemd restarts promptly.
    // TEST-ISOLATION ONLY (LINUX-SUPERVISOR-WEDGE-R1-01, harness leg HW3): hold
    // the boot here, before READY=1, to show the watchdog is inactive while the
    // unit is still activating. Must match `--test-delay-before-ready-ms` in
    // `main.rs`, which sets it on `config` before `boot` runs.
    #[cfg(feature = "test-isolation")]
    if let Some(ms) = config.test_delay_before_ready_ms {
        std::thread::sleep(Duration::from_millis(ms));
    }
    let readiness = signal_systemd_readiness(enforcement.as_ref());
    if let Err(err) = readiness {
        mutation_cancel_flag.store(true, Ordering::SeqCst);
        // Enforcement BEFORE IPC, matching the runtime teardown order: release
        // the kernel runtime (if any came up) first, then the control surface.
        if let Some(mut runtime) = enforcement {
            runtime.shutdown();
        }
        ipc_server.stop_and_join();
        return Err(err);
    }

    // The liveness-watchdog beacon (C2a3), built once, beside READY=1. Its pets
    // come only from the supervisor's one pet site, which runs after `boot`
    // returns, so on a ready boot READY=1 precedes every pet.
    let watchdog = crate::systemd_notify::WatchdogBeacon::from_env();
    if let Some(line) = crate::systemd_notify::watchdog_boot_diagnostic(
        watchdog.notify_configured(),
        watchdog.watchdog_usec(),
        watchdog.foreign_watchdog_pid(),
        WATCHDOG_PET_GAP_BOUND,
        WATCHDOG_DECIDED_EXIT_BOUND,
        WATCHDOG_SEC,
    ) {
        // SAFETY: stderr is the boot-time diagnostic channel (systemd journals
        // it). A host that disabled or resized the watchdog is told what that
        // costs; this is never a refusal.
        eprintln!("{line}");
    }

    let enforcement = enforcement.map(|runtime| Arc::new(Mutex::new(runtime)));
    // Publish the boot-time health observation so a status query arriving before
    // the first supervisor tick reads a real observation rather than "nothing
    // published yet" (which is honest, but needlessly indeterminate).
    runtime_health.publish(if enforcement.is_some() {
        RuntimeHealthState::Ready
    } else {
        RuntimeHealthState::NoRuntime
    });
    runtime_health.publish_safety_net(
        enforcement
            .as_ref()
            .and_then(|runtime| runtime.lock().ok())
            .map(|runtime| runtime.safety_net_audit_state())
            .unwrap_or(crate::nftables::SafetyNetAuditState::NotAttempted),
    );

    // Activation includes supervisor readiness delivery. Do not publish the
    // Running phase until that final gate succeeds; authenticated status during
    // acquisition/notification remains explicitly Activating.
    let live_runtime_state = if enforcement.is_some() {
        DaemonRuntimeState::KernelRuntimeReady
    } else {
        DaemonRuntimeState::ControlPlaneOnly
    };
    live_status.update(LifecyclePhase::Running, live_runtime_state);

    Ok(DaemonHandle {
        config,
        ipc_server: Some(ipc_server),
        audit_buffer,
        decision_engine,
        runtime_state,
        live_status,
        runtime_health,
        wal_control_progress,
        enforcement,
        shutdown_flag,
        fatal_control_path,
        mutation_cancel_flag,
        #[cfg(test)]
        ipc_stop_flag,
        #[cfg(feature = "test-isolation")]
        test_shutdown_at_pre_recovery,
        #[cfg(feature = "test-isolation")]
        test_hang_teardown: AtomicBool::new(false),
        #[cfg(feature = "test-isolation")]
        test_wedge_health_pass_after: AtomicU32::new(0),
        watchdog,
        started_at: Instant::now(),
    })
}

fn boot_manifest_verify_stderr_line(err: &ManifestStoreError) -> String {
    if err.boot_confined_subject().is_some() {
        format!(
            "castle-wall-daemon: boot-time manifest load failed; running deny-by-default for the confined agent uid with no operator policy until a valid manifest is reloaded: {err}"
        )
    } else {
        format!(
            "castle-wall-daemon: boot-time manifest load failed; running with NO policy until a valid manifest is reloaded: {err}"
        )
    }
}

/// Poll cadence for the manifest watcher's degraded (non-inotify) fallback.
const KERNEL_RUNTIME_POLL_INTERVAL: Duration =
    Duration::from_millis(crate::failure::MANIFEST_WATCHER_POLL_INTERVAL_MS as u64);

/// Outcome of attempting to activate the kernel enforcement runtime at boot.
/// The three arms ARE the servers-first fail-before contract: a live runtime, a
/// platform with no kernel adapter (non-fatal, control-plane-only), or a
/// supported-Linux acquisition failure (FATAL — boot must refuse to start).
#[derive(Debug)]
enum KernelRuntimeActivation {
    /// The whole ordered set acquired and every component is ready.
    Activated(EnforcementRuntime),
    /// This host has no kernel adapter (macOS dev, non-Linux CI). The ONLY
    /// non-fatal activation miss: the daemon serves control-plane-only and never
    /// claims to enforce.
    UnsupportedPlatform,
    /// A supported-Linux acquisition/readiness failure. `EnforcementRuntime::start`
    /// already unwound every acquired userspace component in reverse order. An
    /// exactly identified owned nftables table may remain intentionally, with
    /// its authenticated journal, for fail-closed restart adoption. Boot must
    /// still fail-before rather than run non-enforcing.
    Failed(crate::enforcement::EnforcementStartError),
}

/// Classify a runtime `start` result into the fail-before contract. Pure so the
/// classification — which failures are FATAL versus the single non-fatal
/// no-adapter case — is unit-testable on the dev host, where a real acquisition
/// never fails-for-real (the providers always return `NotAvailableOnPlatform`).
fn classify_activation(
    result: Result<EnforcementRuntime, crate::enforcement::EnforcementStartError>,
) -> KernelRuntimeActivation {
    match result {
        Ok(runtime) => KernelRuntimeActivation::Activated(runtime),
        // The ONLY non-fatal miss: no kernel adapter on this platform. This
        // variant is produced SOLELY by the providers' `cfg(not(target_os =
        // "linux"))` branches, so it means exactly "this is not a supported
        // Linux enforcement host" — never a real Linux acquisition failure.
        Err(err) if is_platform_unsupported(&err) => KernelRuntimeActivation::UnsupportedPlatform,
        // Everything else is a genuine acquisition/readiness failure on a
        // platform that SHOULD enforce (a foreign table, a host-lock conflict, an
        // nft verify failure, an NFQUEUE/watcher bind failure, a plan mismatch).
        // FATAL: boot returns a typed error and refuses to start.
        Err(err) => KernelRuntimeActivation::Failed(err),
    }
}

/// Build the production Linux enforcement plan, attempt to start it, and
/// classify the result. A `Failed` outcome (a genuine acquisition failure on a
/// supported platform) is logged loudly here and turned into a fail-before by
/// `boot`; the expected "no kernel adapter on this platform" case (macOS dev)
/// stays quiet and non-fatal.
fn activate_kernel_runtime(
    config: &DaemonConfig,
    decision_engine: Arc<DecisionEngine>,
    // A162 (LINUX-BOOT-STOP-HOSTWIDE-NET-01): the SAME `Arc` as
    // `DaemonHandle::shutdown_flag`, threaded into the boot-phase acquisition
    // path so the reclaim-drift, `ReArmLostOwned`, startup-loss and slice-A
    // refusal install sites read a stop requested before kernel activation
    // completes (registers LINUX-BOOT-STOP-HOSTWIDE-NET-01 and
    // LINUX-BOOT-STOP-SLICEA-REFUSAL-01). `install_shutdown_signal_handlers`
    // (called above, before this function) is what actually flips it.
    shutdown_flag: Arc<AtomicBool>,
) -> KernelRuntimeActivation {
    #[cfg(test)]
    {
        // Unit tests exercise the control-plane lifecycle without acquiring
        // host-global kernel objects. The privileged integration targets build
        // the library without `cfg(test)` and opt into `test-isolation`, so they
        // still exercise this exact production activation path against an
        // isolated nftables table and isolated runtime paths.
        let _ = (config, decision_engine, shutdown_flag);
        KernelRuntimeActivation::UnsupportedPlatform
    }

    #[cfg(not(test))]
    {
        let linux_runtime_config = crate::runtime_providers::LinuxRuntimeConfig {
            // Host-global (fortress-independent) lock path: a second daemon, even one
            // with a different fortress id, contends here and refuses before touching
            // nftables (see `runtime_lock`).
            //
            // Read from the CONFIG, not from the default constants. Production still
            // resolves to `LinuxRuntimePaths::production()` (that is the field's
            // default), but the seam is what lets the privileged test suite point a
            // boot at a temporary root instead of the operator's live lock, journal,
            // and journal MAC key.
            lock_path: config.linux_runtime_paths.host_lock_path.clone(),
            // Durable, root-owned ownership journal under the systemd StateDirectory
            // (/var/lib/sanctuary): survives service restart and reboot so a crash
            // between atomic-create and finalize is reclaimed, not wedged (blocker 3).
            journal_path: config.linux_runtime_paths.ownership_journal_path.clone(),
            // Authenticated-journal MAC key, root-owned under the same StateDirectory
            // (blocker 3). Generated on first acquisition; a present-but-unsafe key or
            // a MAC mismatch fails the activation closed.
            journal_key_path: config.linux_runtime_paths.journal_auth_key_path.clone(),
            policy_dir: config.policy_dir.clone(),
            poll_interval: KERNEL_RUNTIME_POLL_INTERVAL,
            nfqueue: crate::nfqueue::NfqueueConfig::default(),
            shutdown_requested: shutdown_flag,
        };
        let plan =
            crate::runtime_providers::linux_production_plan(decision_engine, &linux_runtime_config);
        let activation = classify_activation(EnforcementRuntime::start(plan));
        if let KernelRuntimeActivation::Failed(err) = &activation {
            // SAFETY: stderr is the boot-time diagnostic channel (systemd captures
            // it); a real activation failure on a host that SHOULD enforce must be
            // loud AND fatal. Unlike the earlier behavior, this is NOT a silent
            // control-plane-only downgrade: `boot` returns a typed error and systemd
            // (Restart=on-failure) restarts the unit.
            eprintln!(
                "castle-wall-daemon: kernel runtime activation FAILED on a supported \
                 platform ({err}); refusing to start (servers-first fail-before)"
            );
        }
        activation
    }
}

/// True when a start failure is just "this platform has no kernel adapter"
/// (macOS dev host): expected, so it is not logged loudly. Any other failure —
/// a real acquisition error on a Linux host — is worth an operator's attention.
fn is_platform_unsupported(err: &crate::enforcement::EnforcementStartError) -> bool {
    matches!(
        err,
        crate::enforcement::EnforcementStartError::Component {
            reason: crate::enforcement::EnforcementError::NotAvailableOnPlatform(_),
            ..
        }
    )
}

/// Fire the systemd readiness beacon iff the kernel runtime is live.
///
/// Returns `Err(DaemonError::ReadinessNotify)` ONLY when a supervisor socket was
/// CONFIGURED (`NOTIFY_SOCKET` set) and the `READY=1` send failed: `boot` turns
/// that into an ordered unwind + nonzero exit rather than a false-started
/// long-running process. Withholds `READY=1` (honestly, `Ok`) when the runtime
/// did not come up under a `Type=notify` supervisor, and is a silent `Ok` no-op
/// when `NOTIFY_SOCKET` is unset.
fn signal_systemd_readiness(enforcement: Option<&EnforcementRuntime>) -> Result<(), DaemonError> {
    let status = crate::enforcement::enforcement_status(enforcement);
    let kernel_runtime_ready = matches!(
        status,
        crate::enforcement::EnforcementStatus::KernelRuntimeReady
    );
    // A component can die in the narrow activate-to-notify window. A present
    // runtime that is no longer ready is a supported-host activation failure,
    // not the benign non-Linux `None` case. This makes boot tear down in order
    // and makes `--boot-and-exit` fail instead of reporting a false green.
    if enforcement.is_some() && !kernel_runtime_ready {
        return Err(DaemonError::KernelRuntimeActivation(format!(
            "kernel runtime lost readiness before READY=1: {status:?}"
        )));
    }
    let notify_configured = std::env::var_os(crate::systemd_notify::NOTIFY_SOCKET_ENV).is_some();
    let mut beacon = crate::systemd_notify::ReadyBeacon::from_env();
    deliver_readiness(kernel_runtime_ready, notify_configured, &mut beacon)
}

/// Pure readiness-delivery decision over an injected beacon, so the
/// fail-on-configured-send-failure contract is unit-testable without touching the
/// process environment or standing up a real kernel runtime.
///
/// * runtime ready → send `READY=1`; a failed send to a CONFIGURED socket is
///   FATAL (do not leave a false-started process), an unset socket is a silent
///   success inside the beacon.
/// * runtime not ready, supervisor configured → withhold `READY=1` (honest, not
///   an error): systemd applies its own restart policy on the missing signal. On
///   a SUPPORTED Linux host we never reach here with a not-ready runtime — a
///   `Failed` activation returned earlier — so this is the non-Linux-under-
///   systemd path.
/// * otherwise → nothing to do.
fn deliver_readiness(
    kernel_runtime_ready: bool,
    notify_configured: bool,
    beacon: &mut crate::systemd_notify::ReadyBeacon,
) -> Result<(), DaemonError> {
    if kernel_runtime_ready {
        return beacon
            .signal_ready()
            .map(|_| ())
            .map_err(|err| DaemonError::ReadinessNotify(err.to_string()));
    }
    if notify_configured {
        // SAFETY: stderr is the boot-time diagnostic channel here (systemd
        // captures it), consistent with boot()'s other loud notices. Telling
        // systemd we are ready when the wall is not up would be a false
        // enforcement claim, so withhold the signal rather than lie.
        eprintln!(
            "castle-wall-daemon: NOTIFY_SOCKET set but kernel runtime not ready; \
             withholding READY=1"
        );
    }
    Ok(())
}

/// Process-wide handle to the shutdown flag installed at boot. Exposed so the
/// signal handler (which has only a `extern "C" fn(c_int)` API and cannot
/// take captured state) can flip the atomic when SIGTERM/SIGINT arrives.
static SHUTDOWN_FLAG: OnceLock<Arc<AtomicBool>> = OnceLock::new();

#[cfg(unix)]
extern "C" fn handle_termination_signal(_signum: libc::c_int) {
    if let Some(flag) = SHUTDOWN_FLAG.get() {
        // Arms the stop guard at the same instant systemd's TimeoutStopSec clock
        // starts (this SIGTERM). A store plus the alarm syscall: async-signal-safe.
        crate::exit_guard::request_daemon_stop(flag);
    }
}

#[cfg(unix)]
fn install_shutdown_signal_handlers(shutdown_flag: Arc<AtomicBool>) -> Result<(), DaemonError> {
    use nix::sys::signal::{sigaction, SaFlags, SigAction, SigHandler, SigSet, Signal};

    // Install a process-wide shared shutdown flag once. A second boot in
    // the same process (uncommon outside tests) re-installs the handlers
    // but reuses the existing flag pointer.
    let _ = SHUTDOWN_FLAG.set(shutdown_flag);

    let action = SigAction::new(
        SigHandler::Handler(handle_termination_signal),
        SaFlags::empty(),
        SigSet::empty(),
    );
    for sig in [Signal::SIGTERM, Signal::SIGINT] {
        unsafe {
            sigaction(sig, &action).map_err(|e| DaemonError::SignalSetup(e.to_string()))?;
        }
    }
    // SIGHUP is reserved for manifest-reload in Checkpoint 2; ignore for now
    // so default termination behavior does not kill the daemon during a
    // benign tty hang-up.
    let ignore = SigAction::new(SigHandler::SigIgn, SaFlags::empty(), SigSet::empty());
    unsafe {
        let _ = sigaction(Signal::SIGHUP, &ignore);
    }
    Ok(())
}

#[cfg(not(unix))]
fn install_shutdown_signal_handlers(shutdown_flag: Arc<AtomicBool>) -> Result<(), DaemonError> {
    let _ = shutdown_flag;
    Err(DaemonError::PlatformMissing(
        "signal handling requires a Unix host".to_string(),
    ))
}

#[cfg(test)]
mod tests;

/// Structural tests for the liveness watchdog's one pet site
/// (LINUX-SUPERVISOR-WEDGE-R1-01, LINUX-WD-POSTSTOP-PET-01). They pin where the
/// pet may be sent, that nothing else sends one, and that the watchdog and the
/// stop guard stay independent. Needles are assembled with `concat!` so this
/// module's own source never matches itself.
#[cfg(test)]
mod watchdog_structure;

// Source guards pin the isolated boot fixture and test stop-writer to this file.
#[cfg(test)]
mod test_support {
    use super::*;
    use ed25519_dalek::SigningKey;
    use rand_core::OsRng;
    use std::fs;
    use tempfile::TempDir;

    pub(super) fn request_shutdown(shutdown_flag: &std::sync::atomic::AtomicBool) {
        shutdown_flag.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn write_pinned_key(dir: &TempDir, signing: &SigningKey) -> PathBuf {
        let path = dir.path().join("pinned.key");
        fs::write(&path, signing.verifying_key().to_bytes()).unwrap();
        path
    }

    pub(super) fn fresh_config_in(dir: &TempDir) -> (DaemonConfig, SigningKey) {
        let signing = SigningKey::generate(&mut OsRng);
        let pinned = write_pinned_key(dir, &signing);
        let config = DaemonConfig {
            test_selector_roots: Some(crate::config::SelectorRoots::isolated_under(dir.path())),
            fortress_id: "deadbeef".to_string(),
            socket_path: dir.path().join("filter.sock"),
            policy_dir: dir.path().to_path_buf(),
            wal_path: dir.path().join("wal.jsonl"),
            pinned_public_key_path: pinned,
            producer_key_path: dir.path().join("audit-producer.key"),
            producer_pub_key_path: dir.path().join("audit-producer.pub"),
            prompt_timeout: Duration::from_secs(30),
            no_wall_max_duration: Duration::from_secs(3600),
            wal_ttl: Duration::from_secs(86_400),
            wal_size_cap_bytes: 16 * 1024 * 1024,
            trusted_service_uid: Some(unsafe { libc::geteuid() }),
            // ISOLATION (AGENTS.md, "the operator's machine is not a fixture"):
            // these unit tests drive the REAL `boot()`, whose Linux activation
            // path takes the host lock and writes the ownership journal + its MAC
            // key. Pointing them at the per-test temp dir is what stops a
            // `cargo test` on a Linux host from mutating operator-owned state.
            linux_runtime_paths: crate::config::LinuxRuntimePaths::isolated_under(dir.path()),
            #[cfg(feature = "test-isolation")]
            test_boot_time_shutdown_requested: false,
            #[cfg(feature = "test-isolation")]
            test_delay_before_ready_ms: None,
        };
        (config, signing)
    }
}
