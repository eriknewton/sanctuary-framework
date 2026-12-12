//! Policy decision engine shared by daemon lifecycle and kernel verdict loops.
//!
//! The daemon owns process lifetime and kernel resources. The decision engine
//! owns the smaller, cloneable security path: verified policy lookup, durable
//! audit emission, and fail-closed behavior when evidence cannot be written.
//! Keeping this object independent avoids a circular ownership relationship
//! when the daemon later owns an NFQUEUE thread whose callback must evaluate
//! packets through the daemon's policy state.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, TryLockError};
use std::time::{Duration, Instant};

pub(crate) use crate::admitted_identity::{
    AdmittedIdentity, AdmittedSubject, BootAdmittedIdentity,
};
use crate::audit::{AuditRingBuffer, WalError, WalWriter};
use crate::failure::{default_disposition, FailureDisposition, FailureMode};
use crate::manifest::canonical_json::CanonicalJsonError;
use crate::manifest::store::AuthorizedReloadError;
use crate::manifest::LoadedManifest;
use crate::manifest::{ManifestStore, ManifestStoreError};
use crate::policy::{
    build_audit_event_canonical_json, DeniedReason, EvaluationRequest, PolicySnapshot, Verdict,
};
use crate::protection_subject::ProtectionSubject;

/// The operation string the boot manifest load audits under.
///
/// Pinned here rather than at the call site because the boot entry, not
/// `daemon.rs`, is now the only thing that may use it: the boot entry is what
/// freezes the armed identity.
///
/// BOUND on what the row proves: this operation is appended BEFORE the snapshot
/// is committed and before the identity is frozen, so the row is evidence that
/// the boot load was AUTHORIZED, never that the freeze happened. The freeze is
/// proven by the frozen cell itself (`armed_identity`), which is what every
/// expectation reader consults. Must match the `boot_manifest_load_authorized`
/// row the drill harness greps and the boot call in `crate::daemon::boot`.
const BOOT_MANIFEST_LOAD_OPERATION: &str = "boot_manifest_load_authorized";

/// The context string the boot manifest load audits under. Must match
/// `BOOT_MANIFEST_LOAD_OPERATION`'s row in `crate::daemon::boot`.
const BOOT_MANIFEST_LOAD_CONTEXT: &str = "boot";

/// How long a manifest reload waits for the store and audit mutexes before it
/// gives up.
///
/// DERIVATION: it is a SHUTDOWN budget, not a work deadline. The mutation it
/// guards is a signature verification plus a WAL append, all local, so a wait
/// this long means another holder is wedged rather than slow; two seconds is
/// short enough that a shutdown is not visibly delayed by it and long enough
/// that an fsync under load is not mistaken for a wedge. The boot load and the
/// IPC/watcher reloads share one value on purpose: a boot that timed out on a
/// budget the running daemon would have honoured would refuse to start for a
/// reason the same host tolerates a minute later.
const MANIFEST_RELOAD_LOCK_BUDGET: Duration = Duration::from_secs(2);

pub(crate) fn resolve_audit_subject(
    identity: Option<&AdmittedIdentity>,
    agent_id: &str,
) -> Option<ProtectionSubject> {
    let identity = identity?;
    let AdmittedSubject::Confined { agent_uid, .. } = identity.subject() else {
        return None;
    };
    let parsed_uid = crate::nftables::parse_confined_agent_id(agent_id)?;
    if parsed_uid != agent_uid {
        return None;
    }
    // The signed uid is both the uid the kernel matched and the uid the signed
    // manifest admitted. A valid signature proves who signed; this check makes
    // the field name the right principal.
    ProtectionSubject::new(identity.fortress_id(), parsed_uid)
}

/// Which side of the identity freeze a reload is on.
///
/// The boot load is distinguished by THIS TYPE, never by the context string: a
/// context string is data an IPC caller could someday supply, and the whole
/// property rests on exactly one reload being allowed to write the cell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IdentityGate {
    /// The one boot-time load. It admits with the cell unset and WRITES the cell
    /// before returning.
    BootFreeze,
    /// Every other reload (watcher, IPC reload, IPC publish). It compares the
    /// candidate against the frozen cell and refuses any change.
    Frozen,
}

/// Fatal-loss reporting must never inherit the liveness failure it is trying
/// to report. Keep this short: the process still emits a loud diagnostic and
/// terminates nonzero when the receipt cannot be made durable in time.
pub(crate) const FAILURE_AUDIT_BUDGET: Duration = Duration::from_millis(50);

/// Cloneable decision surface used by both daemon compatibility methods and
/// the production NFQUEUE callback.
pub struct DecisionEngine {
    fortress_id: String,
    manifest_store: Option<Arc<Mutex<ManifestStore>>>,
    wal_writer: Option<Arc<Mutex<WalWriter>>>,
    audit_buffer: Arc<Mutex<AuditRingBuffer>>,
    mutation_cancel: Arc<AtomicBool>,
    diagnostic_sink: Arc<dyn Fn(&str) + Send + Sync>,
    unattributed_attempts: Arc<AtomicU64>,
    unattributed_log_lines: Arc<AtomicU64>,
    /// The write-once armed identity, SHARED by every clone of this engine.
    ///
    /// It is an `Arc<OnceLock<_>>` and not an `OnceLock<_>` for the same reason
    /// `mutation_cancel` is an `Arc<AtomicBool>`: the engine is constructed once
    /// at the composition root and handed to IPC, the watcher and the kernel
    /// verdict path, and a per-clone cell would be a freeze those paths cannot
    /// observe.
    armed_identity: Arc<OnceLock<AdmittedIdentity>>,
}

impl DecisionEngine {
    #[cfg(test)]
    pub(crate) fn new(
        fortress_id: String,
        manifest_store: Option<Arc<Mutex<ManifestStore>>>,
        wal_writer: Option<Arc<Mutex<WalWriter>>>,
        audit_buffer: Arc<Mutex<AuditRingBuffer>>,
    ) -> Self {
        Self::new_with_mutation_cancel(
            fortress_id,
            manifest_store,
            wal_writer,
            audit_buffer,
            Arc::new(AtomicBool::new(false)),
        )
    }

    pub(crate) fn new_with_mutation_cancel(
        fortress_id: String,
        manifest_store: Option<Arc<Mutex<ManifestStore>>>,
        wal_writer: Option<Arc<Mutex<WalWriter>>>,
        audit_buffer: Arc<Mutex<AuditRingBuffer>>,
        mutation_cancel: Arc<AtomicBool>,
    ) -> Self {
        Self::new_with_mutation_cancel_and_diagnostic_sink(
            fortress_id,
            manifest_store,
            wal_writer,
            audit_buffer,
            mutation_cancel,
            // SAFETY: stderr is reached only through bounded operator diagnostics:
            // unattributed packets log on powers of two, and failed corrections
            // log once per superseded receipt.
            Arc::new(|line| eprintln!("{line}")),
        )
    }

    pub(crate) fn new_with_mutation_cancel_and_diagnostic_sink(
        fortress_id: String,
        manifest_store: Option<Arc<Mutex<ManifestStore>>>,
        wal_writer: Option<Arc<Mutex<WalWriter>>>,
        audit_buffer: Arc<Mutex<AuditRingBuffer>>,
        mutation_cancel: Arc<AtomicBool>,
        diagnostic_sink: Arc<dyn Fn(&str) + Send + Sync>,
    ) -> Self {
        Self {
            fortress_id,
            manifest_store,
            wal_writer,
            audit_buffer,
            mutation_cancel,
            diagnostic_sink,
            armed_identity: Arc::new(OnceLock::new()),
            unattributed_attempts: Arc::new(AtomicU64::new(0)),
            unattributed_log_lines: Arc::new(AtomicU64::new(0)),
        }
    }

    /// The fortress this engine was constructed for.
    ///
    /// Exposed so an emission site can name the fortress in a kernel seal without
    /// reaching into the manifest store. Must match `AgentRulesetId::fortress_id`
    /// in `src/nftables.rs`, which is the seal input this value becomes.
    pub(crate) fn fortress_id(&self) -> &str {
        &self.fortress_id
    }

    /// The identity frozen at boot, or `None` before the boot load ran.
    ///
    /// INVARIANT for every caller: `None` is the FAIL-CLOSED reading. It means
    /// the boot entry has not written the cell yet, so nothing may be bound and
    /// no live binding may be blessed. It is never "unconfined".
    pub(crate) fn armed_identity(&self) -> Option<&AdmittedIdentity> {
        self.armed_identity.get()
    }

    /// Freeze an identity WITHOUT a manifest load. Available only to the test
    /// builds (`cfg(test)` and the `test-isolation` integration feature, the same
    /// gate `WriteAheadReceipt::for_isolated_test` uses), so no production path
    /// can freeze an identity the boot manifest load did not derive.
    #[cfg(any(test, feature = "test-isolation"))]
    pub(crate) fn freeze_armed_identity_for_test(&self, identity: AdmittedIdentity) -> bool {
        self.armed_identity.set(identity).is_ok()
    }

    /// The shared teardown MUTATION FENCE.
    ///
    /// Public for the same reason [`Self::wal_writer`] and
    /// [`Self::manifest_store`] are: an integration test must be able to drive
    /// the exact teardown race the fence exists for, and simulating it through a
    /// full `stop()` cannot land the flag inside the evaluation window. This is
    /// the SAME `Arc` the daemon lifecycle sets, not a copy — a second flag would
    /// be a fence the verdict path does not read.
    pub fn mutation_cancel_flag(&self) -> &Arc<AtomicBool> {
        &self.mutation_cancel
    }

    /// Verified manifest state shared with authenticated policy reloads.
    pub fn manifest_store(&self) -> Option<&Arc<Mutex<ManifestStore>>> {
        self.manifest_store.as_ref()
    }

    /// Durable WAL shared with authenticated audit drain and test injection.
    pub fn wal_writer(&self) -> Option<&Arc<Mutex<WalWriter>>> {
        self.wal_writer.as_ref()
    }

    #[cfg(any(test, feature = "test-isolation"))]
    pub fn unattributed_attempts_for_test(&self) -> u64 {
        self.unattributed_attempts.load(Ordering::SeqCst)
    }

    #[cfg(any(test, feature = "test-isolation"))]
    pub fn unattributed_log_lines_for_test(&self) -> u64 {
        self.unattributed_log_lines.load(Ordering::SeqCst)
    }

    pub(crate) fn emit_diagnostic(&self, line: &str) {
        (self.diagnostic_sink)(line);
    }

    /// Record that an already-durable verdict was OVERRIDDEN before the packet
    /// was released, so the audit trail cannot end on an `allow` receipt for a
    /// packet the kernel dropped.
    ///
    /// ## The divergence this closes
    ///
    /// `evaluate_attempt` makes the decision durable BEFORE the caller acts on
    /// it — deliberately, so a packet is never released ahead of its evidence.
    /// The NFQUEUE callback then re-checks the teardown mutation fence and, if
    /// shutdown began during evaluation, drops the packet. Fail-closed on the
    /// wire, but the WAL was left holding a canonical `egress_approved` receipt
    /// for a packet that never went anywhere. The audit log IS the product's
    /// evidence claim, so a receipt that describes an event which did not occur
    /// is refused even though the enforcement direction is safe.
    ///
    /// ## Bounded, and never a new hang
    ///
    /// This runs on the NFQUEUE verdict thread DURING teardown, where the WAL
    /// mutex is contended by the shutdown path. It therefore takes the lock
    /// under a short wall-clock deadline and gives up rather than blocking; a
    /// blocking `lock()` here would stall the exact thread
    /// teardown is waiting to join. It deliberately does NOT consult
    /// `mutation_cancel`: that flag is SET on every path that reaches here, so
    /// honoring it would make this function a permanent no-op.
    ///
    /// Failure mode when the deadline is missed: the superseding record is not
    /// written and the divergence remains for that one packet. The caller still
    /// drops the packet (the wire stays fail-closed) and reports the miss
    /// loudly, because a silently absent correction leaves the evidence incomplete.
    pub(crate) fn append_superseding_verdict(
        &self,
        superseded_wal_seq: u64,
        final_verdict: &str,
        reason: &str,
        subject: &ProtectionSubject,
        deadline: Duration,
    ) -> Result<u64, ControlAuditError> {
        let wal = self
            .wal_writer
            .as_ref()
            .ok_or(ControlAuditError::WalUnwired)?;
        let event_canonical_json = crate::policy::build_superseding_verdict_canonical_json(
            superseded_wal_seq,
            final_verdict,
            reason,
            subject,
            &current_timestamp_iso8601(),
        )
        .map_err(ControlAuditError::Canonicalize)?;
        let seq = {
            let mut guard = bounded_lock(wal, deadline)?;
            guard
                .append_control_critical(&event_canonical_json)
                .map_err(ControlAuditError::WalAppend)?
        };
        // Strict sequence semantics, asserted rather than assumed: WAL sequences
        // are monotonic, so a superseding record always lands AFTER the record it
        // names. A reader resolves a final verdict by scanning forward from the
        // superseded seq, and a record naming a seq at or after itself would make
        // that scan unsound.
        debug_assert!(
            seq > superseded_wal_seq,
            "a superseding record must be appended after the verdict it overrides"
        );
        if let Ok(mut buffer) = self.audit_buffer.lock() {
            buffer.append(crate::audit::PendingAuditEvent {
                event_canonical_json,
                captured_at: std::time::SystemTime::now(),
                critical: true,
            });
        }
        Ok(seq)
    }

    /// Durably emit a critical control-plane audit event through the WAL and the
    /// ring buffer drained by the IPC surface. Watcher-driven policy changes use
    /// the returned durable receipt as a precommit gate; missing wiring, poisoned
    /// locks, and I/O failures are therefore surfaced rather than silently
    /// converting a critical mutation into an unaudited one.
    pub(crate) fn append_control_audit(
        &self,
        operation: &str,
        detail: &str,
    ) -> Result<u64, ControlAuditError> {
        let event = serde_json::json!({
            "layer": crate::constants::AUDIT_LAYER,
            "operation": operation,
            "schema_version": crate::constants::SCHEMA_VERSION_V1,
            "fortress_id": self.fortress_id,
            "detail": detail,
        });
        let event_canonical_json = crate::manifest::canonical_json::canonicalize(&event)
            .map_err(ControlAuditError::Canonicalize)?;
        let wal = self
            .wal_writer
            .as_ref()
            .ok_or(ControlAuditError::WalUnwired)?;
        let mut buffer = self
            .audit_buffer
            .lock()
            .map_err(|_| ControlAuditError::AuditBufferPoisoned)?;
        // Acquire every fallible in-memory gate before the durable append.
        // After append succeeds, ring insertion and exact prepared commit are
        // infallible, so a durable authorization receipt can never describe an
        // uncommitted snapshot.
        let seq = wal
            .lock()
            .map_err(|_| ControlAuditError::WalPoisoned)?
            .append_control_critical(&event_canonical_json)
            .map_err(ControlAuditError::WalAppend)?;
        buffer.append(crate::audit::PendingAuditEvent {
            event_canonical_json,
            captured_at: std::time::SystemTime::now(),
            critical: true,
        });
        Ok(seq)
    }

    /// Fatal-loss form of [`Self::append_control_audit`]. Every mutex is
    /// acquired under one shared deadline, so a stuck verdict/WAL owner cannot
    /// prevent the supervisor from reaching fail-stop termination.
    pub(crate) fn append_control_audit_bounded(
        &self,
        operation: &str,
        detail: &str,
        budget: Duration,
    ) -> Result<u64, ControlAuditError> {
        self.append_control_audit_bounded_with_safety_net(operation, detail, None, budget)
    }

    /// Keep the safety-net predicate as a structured sibling of `detail` in the
    /// canonical WAL body. The signed audit drain then covers the same field.
    pub(crate) fn append_control_audit_bounded_with_safety_net(
        &self,
        operation: &str,
        detail: &str,
        safety_net: Option<serde_json::Value>,
        budget: Duration,
    ) -> Result<u64, ControlAuditError> {
        let mut event = serde_json::json!({
            "layer": crate::constants::AUDIT_LAYER,
            "operation": operation,
            "schema_version": crate::constants::SCHEMA_VERSION_V1,
            "fortress_id": self.fortress_id,
            "detail": detail,
        });
        if let Some(state) = safety_net {
            event["safety_net"] = state;
        }
        let event_canonical_json = crate::manifest::canonical_json::canonicalize(&event)
            .map_err(ControlAuditError::Canonicalize)?;
        let wal = self
            .wal_writer
            .as_ref()
            .ok_or(ControlAuditError::WalUnwired)?;
        let deadline = Instant::now() + budget;
        let mut buffer =
            bounded_lock_until(&self.audit_buffer, deadline).map_err(|err| match err {
                LockAcquireError::Poisoned => ControlAuditError::AuditBufferPoisoned,
                LockAcquireError::Timeout => ControlAuditError::LockTimeout,
                LockAcquireError::Cancelled => unreachable!("bounded lock is not cancellable"),
            })?;
        let mut wal = bounded_lock_until(wal, deadline).map_err(|err| match err {
            LockAcquireError::Poisoned => ControlAuditError::WalPoisoned,
            LockAcquireError::Timeout => ControlAuditError::LockTimeout,
            LockAcquireError::Cancelled => unreachable!("bounded lock is not cancellable"),
        })?;
        let seq = wal
            .append_control_critical(&event_canonical_json)
            .map_err(ControlAuditError::WalAppend)?;
        buffer.append(crate::audit::PendingAuditEvent {
            event_canonical_json,
            captured_at: std::time::SystemTime::now(),
            critical: true,
        });
        Ok(seq)
    }

    fn append_control_audit_cancellable(
        &self,
        operation: &str,
        detail: &str,
        shutdown: &AtomicBool,
        deadline: Instant,
    ) -> Result<u64, ControlAuditError> {
        let event = serde_json::json!({
            "layer": crate::constants::AUDIT_LAYER,
            "operation": operation,
            "schema_version": crate::constants::SCHEMA_VERSION_V1,
            "fortress_id": self.fortress_id,
            "detail": detail,
        });
        let event_canonical_json = crate::manifest::canonical_json::canonicalize(&event)
            .map_err(ControlAuditError::Canonicalize)?;
        let wal = self
            .wal_writer
            .as_ref()
            .ok_or(ControlAuditError::WalUnwired)?;
        let mut buffer =
            cancellable_lock(&self.audit_buffer, shutdown, deadline).map_err(|err| match err {
                LockAcquireError::Poisoned => ControlAuditError::AuditBufferPoisoned,
                LockAcquireError::Cancelled => ControlAuditError::Cancelled,
                LockAcquireError::Timeout => ControlAuditError::LockTimeout,
            })?;
        let mut wal = cancellable_lock(wal, shutdown, deadline).map_err(|err| match err {
            LockAcquireError::Poisoned => ControlAuditError::WalPoisoned,
            LockAcquireError::Cancelled => ControlAuditError::Cancelled,
            LockAcquireError::Timeout => ControlAuditError::LockTimeout,
        })?;
        if shutdown.load(Ordering::SeqCst) {
            return Err(ControlAuditError::Cancelled);
        }
        // This append is the linearization point. Do not observe cancellation
        // after it: the ring insert and prepared snapshot commit must complete.
        let seq = wal
            .append_control_critical(&event_canonical_json)
            .map_err(ControlAuditError::WalAppend)?;
        buffer.append(crate::audit::PendingAuditEvent {
            event_canonical_json,
            captured_at: std::time::SystemTime::now(),
            critical: true,
        });
        Ok(seq)
    }

    /// Sole production chokepoint for making a newly read manifest live. The
    /// store mutex serializes watcher, IPC, and boot. Verification builds an
    /// owned exact candidate; the critical WAL receipt is required before the
    /// private commit step can run.
    pub(crate) fn reload_manifest_authorized(
        &self,
        operation: &str,
        context: &str,
    ) -> Result<ManifestReloadSummary, ManifestReloadAuthorizationError> {
        self.reload_manifest_authorized_cancellable(
            operation,
            context,
            self.mutation_cancel.as_ref(),
            MANIFEST_RELOAD_LOCK_BUDGET,
        )
    }

    /// THE BOOT LOAD, and the only reload that may write the armed identity.
    ///
    /// It is a separate entry point rather than a flag on the shared one because
    /// the distinction is a security property, not a mode: every other caller
    /// keeps its existing signature and passes [`IdentityGate::Frozen`], so no
    /// edit to `src/ipc/` or `src/manifest/` can reach the freeze.
    ///
    /// Ordering that makes the unset-cell admission safe: this runs at
    /// `daemon::boot` BEFORE `IpcServer::start` binds the socket and before the
    /// manifest watcher is acquired (the watcher is acquired only inside kernel
    /// activation), so no other reload can exist while the cell is unset.
    ///
    /// A repeat call is a composition-root bug, not an operator condition, and is
    /// refused BEFORE the reload so a second boot load cannot re-verify a
    /// manifest under an already-frozen identity.
    pub(crate) fn reload_manifest_authorized_at_boot(
        &self,
    ) -> Result<ManifestReloadSummary, ManifestReloadAuthorizationError> {
        if self.armed_identity.get().is_some() {
            return Err(ManifestReloadAuthorizationError::IdentityFreeze(
                "the boot manifest load ran twice in one process; the armed identity is \
                 write-once and a second boot load would read as a legitimate change"
                    .to_string(),
            ));
        }
        self.reload_manifest_authorized_gated(
            BOOT_MANIFEST_LOAD_OPERATION,
            BOOT_MANIFEST_LOAD_CONTEXT,
            self.mutation_cancel.as_ref(),
            MANIFEST_RELOAD_LOCK_BUDGET,
            IdentityGate::BootFreeze,
        )
    }

    /// Refuse a candidate manifest whose admitted identity differs from the one
    /// this process froze at boot.
    ///
    /// INVARIANT, and why it is here rather than after the commit: the kernel has
    /// a uid bound to it and nothing in this process can un-bind it atomically
    /// with a policy swap, so an identity change must be refused BEFORE the
    /// durable authorization receipt that licenses the commit. The refusal is
    /// therefore the callback's first act after the shutdown check.
    ///
    /// The derivation is `PolicySnapshot::from_loaded_manifest` over the exact
    /// bytes the store already prepared, so the comparison is against the
    /// candidate that would become live, never against a re-read of disk.
    fn refuse_identity_change(&self, loaded: &LoadedManifest) -> Result<(), ControlAuditError> {
        let Some(frozen) = self.armed_identity.get() else {
            // An unset cell on a NON-boot reload means the freeze has not happened
            // yet, so there is no identity to compare against. Absent evidence is
            // not passing evidence: refuse.
            return Err(ControlAuditError::IdentityChangeWhileArmed(
                "this process has not frozen an admitted identity yet, so a policy change \
                 cannot be proven to preserve it"
                    .to_string(),
            ));
        };
        let candidate = PolicySnapshot::from_loaded_manifest(loaded)
            .map_err(|err| {
                ControlAuditError::IdentityChangeWhileArmed(format!(
                    "the candidate manifest's admitted identity could not be derived ({err}), \
                     so it cannot be proven to preserve the armed identity"
                ))
            })
            .and_then(|snapshot| {
                AdmittedIdentity::from_snapshot(&snapshot)
                    .map_err(ControlAuditError::IdentityChangeWhileArmed)
            })?;
        if candidate.subject() == frozen.subject() {
            return Ok(());
        }
        Err(ControlAuditError::IdentityChangeWhileArmed(format!(
            "the candidate manifest changes the admitted identity this process armed \
             (armed={:?} candidate={:?}); the kernel binding cannot follow a live identity \
             change, so the reload is refused and the prior policy stays live. Repair order: \
             stop the wall, --disarm, start",
            frozen.subject(),
            candidate.subject()
        )))
    }

    /// IPC form of the same chokepoint. Mutex acquisition is polled under a
    /// short deadline and shutdown cancellation is checked after every
    /// potentially blocking filesystem/WAL step and immediately before commit.
    /// Thus teardown never waits behind another handler's mutex and a handler
    /// returning late from I/O cannot publish a candidate after stop began.
    pub(crate) fn reload_manifest_authorized_cancellable(
        &self,
        operation: &str,
        context: &str,
        shutdown: &AtomicBool,
        max_wait: Duration,
    ) -> Result<ManifestReloadSummary, ManifestReloadAuthorizationError> {
        self.reload_manifest_authorized_gated(
            operation,
            context,
            shutdown,
            max_wait,
            IdentityGate::Frozen,
        )
    }

    /// The shared implementation behind both reload entry points. `gate` is the
    /// only difference between them and it is a private type, so the boot
    /// behaviour cannot be reached from another module.
    fn reload_manifest_authorized_gated(
        &self,
        operation: &str,
        context: &str,
        shutdown: &AtomicBool,
        max_wait: Duration,
        gate: IdentityGate,
    ) -> Result<ManifestReloadSummary, ManifestReloadAuthorizationError> {
        let deadline = Instant::now() + max_wait;
        let store = self
            .manifest_store
            .as_ref()
            .ok_or(ManifestReloadAuthorizationError::StoreUnwired)?;
        let mut guard = cancellable_lock(store, shutdown, deadline).map_err(|err| match err {
            LockAcquireError::Poisoned => ManifestReloadAuthorizationError::StorePoisoned,
            LockAcquireError::Cancelled | LockAcquireError::Timeout => {
                ManifestReloadAuthorizationError::Cancelled
            }
        })?;
        let mut summary = None;
        let mut authorize_loaded = |loaded: &LoadedManifest,
                                    enforce_frozen_identity: bool|
         -> Result<(), ControlAuditError> {
            if shutdown.load(Ordering::SeqCst) {
                return Err(ControlAuditError::Cancelled);
            }
            // The identity comparison runs BEFORE the success audit append:
            // a refused reload must leave no `..._authorized` row claiming a
            // policy change this process did not make.
            if enforce_frozen_identity {
                self.refuse_identity_change(loaded)?;
            }
            let candidate = ManifestReloadSummary {
                signature_b64url: loaded.manifest_signature_b64url.clone(),
                rule_count: loaded.rule_count,
            };
            let detail = format!(
                "context={context} signature={} rules={}",
                candidate.signature_b64url, candidate.rule_count
            );
            self.append_control_audit_cancellable(operation, &detail, shutdown, deadline)?;
            summary = Some(candidate);
            Ok(())
        };
        // `map(|_| ())` DROPS the `&LoadedManifest` the store hands back. The
        // borrow is of `guard`, and the boot freeze below has to read
        // `guard.current_snapshot()` while still holding the same guard; keeping
        // the returned borrow alive across that read would not compile, and
        // releasing the guard first would open the window this whole design
        // closes.
        let outcome = match gate {
            IdentityGate::Frozen => {
                guard.reload_with_authorization(|loaded| authorize_loaded(loaded, true))
            }
            IdentityGate::BootFreeze => guard
                .reload_active_at_boot_with_authorization(|loaded| authorize_loaded(loaded, false)),
        }
        .map(|_| ());
        let result = match outcome {
            // Safety: the Ok arm means the authorization callback ran to completion,
            // and its last statement assigns `summary`. Any early return inside the
            // callback yields Err, which the arms below handle.
            Ok(()) => Ok(summary.expect("authorization callback completed")),
            Err(AuthorizedReloadError::Verify(err)) => {
                Err(ManifestReloadAuthorizationError::Verify(err))
            }
            Err(AuthorizedReloadError::Authorization(ControlAuditError::Cancelled)) => {
                Err(ManifestReloadAuthorizationError::Cancelled)
            }
            // AHEAD of the catch-all below on purpose: a refused identity change is
            // a typed policy refusal, not a failure of the audit channel, and a
            // consumer that reads it as `Audit` would treat it as fatal.
            Err(AuthorizedReloadError::Authorization(
                ControlAuditError::IdentityChangeWhileArmed(detail),
            )) => Err(ManifestReloadAuthorizationError::IdentityChangeWhileArmed(
                detail,
            )),
            Err(AuthorizedReloadError::Authorization(err)) => {
                Err(ManifestReloadAuthorizationError::Audit(err))
            }
        };
        match gate {
            IdentityGate::Frozen => result,
            // THE FREEZE, under the store guard this function still holds, for
            // every outcome that lets boot continue. Returning before the write
            // would leave a window in which the daemon is running with no armed
            // identity, and `boot` refuses to start IPC in exactly that state.
            IdentityGate::BootFreeze => self.freeze_at_boot(&guard, result),
        }
    }

    /// Write the armed identity from the outcome of the boot load.
    ///
    /// Continuing outcomes, and each is a different claim about what is live:
    /// * `Ok`  — the snapshot COMMITTED, read back from the store rather than
    ///   from the candidate, so the frozen identity is the one being enforced.
    /// * `Verify` with a boot-confined refusal: nothing committed and the
    ///   daemon continues deny-by-default, but the admitted uid is still armed
    ///   so kernel activation keeps that agent confined with no operator allows.
    /// * other `Verify`: nothing committed and the daemon continues
    ///   deny-by-default with no policy, which confines nobody: `Unconfined`,
    ///   under this engine's own fortress id.
    /// * anything else — boot aborts, so the cell stays unset and no later
    ///   reader can mistake a half-started process for an armed one.
    fn freeze_at_boot(
        &self,
        guard: &MutexGuard<'_, ManifestStore>,
        result: Result<ManifestReloadSummary, ManifestReloadAuthorizationError>,
    ) -> Result<ManifestReloadSummary, ManifestReloadAuthorizationError> {
        let identity = match &result {
            Ok(_) => {
                let Some(snapshot) = guard.current_snapshot() else {
                    // A committed reload with no snapshot is a composition bug in
                    // the store, not an operator condition. Continuing would freeze
                    // an implicit `Unconfined` over a policy that may confine.
                    return Err(ManifestReloadAuthorizationError::IdentityFreeze(
                        "the boot manifest load reported success but the store holds no \
                         policy snapshot to freeze an identity from"
                            .to_string(),
                    ));
                };
                match AdmittedIdentity::from_snapshot(snapshot) {
                    Ok(identity) => identity,
                    Err(detail) => {
                        return Err(ManifestReloadAuthorizationError::IdentityFreeze(detail))
                    }
                }
            }
            Err(ManifestReloadAuthorizationError::Verify(err)) => {
                if let Some(boot_identity) =
                    BootAdmittedIdentity::confined_scope_refusal(guard.expected_fortress_id(), err)
                {
                    // The subject fields carry the pinned signing key's authenticated
                    // manifest claim: prepare_loaded already verified the signature,
                    // fortress id, high-water ordering and agent-origin derivation;
                    // only the scoped-rule admission failed, so arming this uid means
                    // kernel binding may confine it with no operator allow rules.
                    AdmittedIdentity::from_boot(boot_identity)
                } else {
                    AdmittedIdentity::from_boot(BootAdmittedIdentity::unconfined(
                        self.fortress_id(),
                    ))
                }
            }
            Err(_) => return result,
        };
        match self.armed_identity.set(identity) {
            Ok(()) => result,
            Err(_) => Err(ManifestReloadAuthorizationError::IdentityFreeze(
                "the armed identity was already frozen when the boot load tried to write it"
                    .to_string(),
            )),
        }
    }

    /// Authenticated broker publication: serialize on the same store mutex as
    /// watcher/reload, verify a complete byte bundle, durably audit the exact
    /// signature/count, and only then switch the active on-disk generation and
    /// in-memory evaluator snapshot.
    pub(crate) fn publish_manifest_bundle_authorized_cancellable(
        &self,
        manifest_bytes: &[u8],
        rules: &[(String, Vec<u8>)],
        context: &str,
        shutdown: &AtomicBool,
        max_wait: Duration,
    ) -> Result<ManifestReloadSummary, ManifestReloadAuthorizationError> {
        let deadline = Instant::now() + max_wait;
        let store = self
            .manifest_store
            .as_ref()
            .ok_or(ManifestReloadAuthorizationError::StoreUnwired)?;
        let mut guard = cancellable_lock(store, shutdown, deadline).map_err(|err| match err {
            LockAcquireError::Poisoned => ManifestReloadAuthorizationError::StorePoisoned,
            LockAcquireError::Cancelled | LockAcquireError::Timeout => {
                ManifestReloadAuthorizationError::Cancelled
            }
        })?;
        let mut summary = None;
        match guard.publish_bundle_with_authorization(manifest_bytes, rules, |loaded| {
            if shutdown.load(Ordering::SeqCst) {
                return Err(ControlAuditError::Cancelled);
            }
            // Publication is an ordinary armed caller: it gets the same refusal,
            // in the same place (before the success audit append). A publish that
            // arrives between the boot freeze and kernel activation is refused
            // against the cell, which is why activation can trust it.
            self.refuse_identity_change(loaded)?;
            let candidate = ManifestReloadSummary {
                signature_b64url: loaded.manifest_signature_b64url.clone(),
                rule_count: loaded.rule_count,
            };
            self.append_control_audit_cancellable(
                "ipc_policy_bundle_publish_authorized",
                &format!(
                    "context={context} signature={} rules={}",
                    candidate.signature_b64url, candidate.rule_count
                ),
                shutdown,
                deadline,
            )?;
            // Re-check after the durability write: shutdown may have begun
            // while fsync was in flight. Never switch the active pointer on a
            // mutation that became cancelled during authorization.
            if shutdown.load(Ordering::SeqCst) || Instant::now() >= deadline {
                return Err(ControlAuditError::Cancelled);
            }
            summary = Some(candidate);
            Ok(())
        }) {
            // Safety: same invariant as `reload_manifest_authorized` above -- the Ok
            // arm is reachable only after the callback's final `summary = Some(..)`.
            Ok(_) => Ok(summary.expect("publication authorization callback completed")),
            Err(AuthorizedReloadError::Verify(err)) => {
                Err(ManifestReloadAuthorizationError::Verify(err))
            }
            Err(AuthorizedReloadError::Authorization(ControlAuditError::Cancelled)) => {
                Err(ManifestReloadAuthorizationError::Cancelled)
            }
            // AHEAD of the catch-all below, for the same reason as the reload
            // path: the typed identity refusal must not surface as an audit
            // failure, which consumers treat as fatal.
            Err(AuthorizedReloadError::Authorization(
                ControlAuditError::IdentityChangeWhileArmed(detail),
            )) => Err(ManifestReloadAuthorizationError::IdentityChangeWhileArmed(
                detail,
            )),
            Err(AuthorizedReloadError::Authorization(err)) => {
                Err(ManifestReloadAuthorizationError::Audit(err))
            }
        }
    }

    /// Evaluate one outbound attempt and durably record the decision.
    pub fn evaluate_attempt(
        &self,
        request: &EvaluationRequest,
    ) -> Result<EvaluationOutcome, AttemptError> {
        let store = self
            .manifest_store
            .as_ref()
            .ok_or(AttemptError::ManifestStoreUnwired)?;
        let wal = self.wal_writer.as_ref().ok_or(AttemptError::WalUnwired)?;

        // GF3 availability invariant: the verdict path must NEVER block
        // unboundedly on a mutex a control-plane operation (reload/drain/ACK) may
        // hold across an fsync. Acquire under one shared wall-clock deadline; on
        // contention, fail CLOSED (default-deny) rather than stall until the
        // NFQUEUE `verdict_deadline` fail-stops the whole daemon. The store guard
        // is a SHORT critical section (snapshot read only) and is dropped before
        // the WAL append below, so no fsync is ever held under it. Only the
        // verdict and admitted identity leave this guard; body construction and
        // WAL/ring acquisition happen after it has ended.
        let deadline = Instant::now() + EVALUATE_ATTEMPT_LOCK_BUDGET;
        let (verdict, identity) = match bounded_lock_until(store, deadline) {
            Ok(guard) => match guard.current_snapshot() {
                Some(snapshot) => (
                    snapshot.evaluate(request),
                    // the span is pinned by exact text (comment lines and trailing whitespace are ignored), so any code edit inside it fails the pin; code outside the span is not covered.
                    AdmittedIdentity::from_snapshot(snapshot),
                ),
                None => (
                    Verdict::Deny {
                        reason: DeniedReason::DefaultDeny,
                    },
                    self.armed_identity()
                        .cloned()
                        .ok_or_else(|| "armed identity is unset".to_string()),
                ),
            },
            Err(LockAcquireError::Poisoned) => return Err(AttemptError::ManifestStorePoisoned),
            // The write-once armed identity cell is the definite identity under
            // contention; the store guard is not held while WAL or ring locks are taken.
            Err(_) => (
                Verdict::Deny {
                    reason: DeniedReason::DefaultDeny,
                },
                self.armed_identity()
                    .cloned()
                    .ok_or_else(|| "armed identity is unset".to_string()),
            ),
        };

        let subject = match identity {
            Ok(identity) => match resolve_audit_subject(Some(&identity), &request.agent_id) {
                Some(subject) => subject,
                None => return Ok(self.unattributed_outcome()),
            },
            Err(_) => {
                // the span is pinned by exact text (comment lines and trailing whitespace are ignored), so any code edit inside it fails the pin; code outside the span is not covered.
                return Ok(self.unattributed_outcome());
            }
        };

        let timestamp_iso = current_timestamp_iso8601();
        let event_canonical_json =
            build_audit_event_canonical_json(&verdict, request, &subject, &timestamp_iso)
                .map_err(AttemptError::AuditCanonicalize)?;

        // GF3: acquire the WAL under the SAME shared deadline. A control-plane
        // op holding the WAL mutex across a slow fsync must not stall the verdict
        // path. An acquisition timeout is treated exactly like an append failure
        // below (fail closed), so the audit-storage-unavailable case and the
        // audit-append-failed case both DENY. The normal path still fsyncs
        // synchronously under the guard, preserving durability and the
        // fail-closed-on-audit-failure property.
        let append_result: Result<u64, ()> = match bounded_lock_until(wal, deadline) {
            Ok(mut guard) => guard.append_critical(&event_canonical_json).map_err(|_| ()),
            Err(LockAcquireError::Poisoned) => return Err(AttemptError::WalPoisoned),
            Err(_) => Err(()),
        };

        match append_result {
            Ok(seq) => {
                // GF3 availability invariant: the ring-buffer insert is a
                // best-effort IPC-drain side effect AFTER the durable verdict, so
                // it must never stall the verdict thread. The WAL guard from the
                // `append_result` match above has already been dropped (its match
                // arm scope ended), so this acquires the ring with NO other lock
                // held; taking it under the SAME shared `deadline` (not an
                // unbounded `lock()`) keeps the ordering acyclic w.r.t.
                // `append_control_audit`'s buffer->WAL order AND caps the verdict
                // at `deadline` even when a control-plane drain holds the ring
                // across a slow write. A contended/poisoned ring is skipped (the
                // durable receipt already exists), never blocked on.
                if let Ok(mut buffer) = bounded_lock_until(&self.audit_buffer, deadline) {
                    buffer.append(crate::audit::PendingAuditEvent {
                        event_canonical_json: event_canonical_json.clone(),
                        captured_at: std::time::SystemTime::now(),
                        critical: false,
                    });
                }
                Ok(EvaluationOutcome {
                    evidence: OutcomeEvidence::Recorded {
                        verdict,
                        wal_seq: seq,
                        subject,
                        event_canonical_json,
                    },
                    timestamp_iso8601: timestamp_iso,
                })
            }
            Err(_wal_error) => {
                let disposition = default_disposition(FailureMode::RuntimeAuditWalAppendFailed);
                debug_assert!(
                    matches!(
                        disposition,
                        FailureDisposition::FailClosed {
                            emit_event: "egress_blocked",
                            reason: "audit_wal_append_failed",
                        }
                    ),
                    "RuntimeAuditWalAppendFailed must dispatch to FailClosed with the audit failure reason",
                );

                let fail_closed_verdict = Verdict::Deny {
                    reason: DeniedReason::AuditWalAppendFailed,
                };
                // Both builders validate the same request field set; a rebuild
                // over fields the first build accepted cannot fail, and an
                // unreachable builder error maps to Err rather than substitute JSON.
                let fail_closed_canonical_json = build_audit_event_canonical_json(
                    &fail_closed_verdict,
                    request,
                    &subject,
                    &timestamp_iso,
                )
                .map_err(AttemptError::AuditCanonicalize)?;

                // GF3: same bounded, no-lock-held acquisition as the success path
                // above (the WAL guard is already dropped). The fail-closed receipt
                // is durable via the ring's critical flag on drain; a contended ring
                // is skipped rather than allowed to stall the fail-closed verdict.
                if let Ok(mut buffer) = bounded_lock_until(&self.audit_buffer, deadline) {
                    buffer.append(crate::audit::PendingAuditEvent {
                        event_canonical_json: fail_closed_canonical_json.clone(),
                        captured_at: std::time::SystemTime::now(),
                        critical: true,
                    });
                }

                Ok(EvaluationOutcome {
                    evidence: OutcomeEvidence::RingOnlyFailClosed {
                        subject,
                        event_canonical_json: fail_closed_canonical_json,
                    },
                    timestamp_iso8601: timestamp_iso,
                })
            }
        }
    }

    fn unattributed_outcome(&self) -> EvaluationOutcome {
        let post_increment = self
            .unattributed_attempts
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                Some(n.saturating_add(1))
            })
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if should_log(post_increment) {
            self.unattributed_log_lines.fetch_add(1, Ordering::SeqCst);
            // SAFETY: stderr is the bounded operator channel for a denied packet
            // with no attributable confined subject; powers of two in u64 cap
            // this process to 64 lines, and a saturated counter is not a power of two.
            self.emit_diagnostic(&format!(
                "castle-wall-daemon: denied packet without an attributable confined subject \
                 count={post_increment}"
            ));
        }
        EvaluationOutcome {
            evidence: OutcomeEvidence::Unattributed,
            timestamp_iso8601: current_timestamp_iso8601(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ManifestReloadSummary {
    pub signature_b64url: String,
    pub rule_count: u32,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ManifestReloadAuthorizationError {
    #[error("manifest store is not wired")]
    StoreUnwired,
    #[error("manifest store mutex is poisoned")]
    StorePoisoned,
    #[error("manifest verification failed: {0}")]
    Verify(ManifestStoreError),
    #[error("durable reload authorization failed: {0}")]
    Audit(ControlAuditError),
    #[error("manifest reload cancelled during daemon shutdown")]
    Cancelled,
    /// The candidate would change the identity this process armed at boot. A
    /// POLICY refusal: the prior snapshot stays live and the component that saw
    /// it keeps running, which is why it is not an `Audit` failure.
    ///
    /// CROSS-FILE CONTRACT: the variant NAME is part of the message on purpose.
    /// `src/ipc/server.rs` surfaces this error through an unchanged
    /// `to_string()`, so the identifying token is the only thing an operator or a
    /// drill leg can match on; removing it from the format string would silently
    /// empty the L-R evidence string while every type check still passed. Must
    /// match the needle in the L-R leg of
    /// `Review/Sanctuary/Linux_PR3b_Design_Packet_2026-09-19.md`.
    #[error("manifest reload refused: IdentityChangeWhileArmed: {0}")]
    IdentityChangeWhileArmed(String),
    /// The armed-identity cell could not be written or was already written. A
    /// composition-root bug rather than an operator condition; `boot` turns it
    /// into a refuse-to-start.
    #[error("armed identity could not be frozen: {0}")]
    IdentityFreeze(String),
}

impl ManifestReloadAuthorizationError {
    /// Publication crossed the on-disk active-pointer commit point but could
    /// not finish the in-process commit. The IPC layer must make the whole
    /// daemon non-green and let systemd restart/reconcile; an ordinary refusal
    /// response would leave disk and memory enforcing different generations.
    pub(crate) fn requires_supervised_restart(&self) -> bool {
        matches!(
            self,
            Self::Verify(err) if err.requires_supervised_restart()
        )
    }
}

/// Failures in the required durable control-audit path. Watcher callers treat
/// every variant as fatal to the pending mutation (and, after readiness, to the
/// watcher component) so systemd can restore a known-good process.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ControlAuditError {
    #[error("control-audit WAL writer is not wired")]
    WalUnwired,
    #[error("control-audit WAL writer mutex is poisoned")]
    WalPoisoned,
    #[error("control-audit WAL append failed: {0}")]
    WalAppend(WalError),
    #[error("control-audit ring buffer mutex is poisoned")]
    AuditBufferPoisoned,
    #[error("control-audit canonicalization failed: {0}")]
    Canonicalize(CanonicalJsonError),
    #[error("control-audit operation cancelled during daemon shutdown")]
    Cancelled,
    #[error("control-audit mutex acquisition exceeded shutdown budget")]
    LockTimeout,
    /// Carried through the authorization callback's error channel because that
    /// is the only channel the store's mutation primitive offers, NOT because it
    /// is an audit failure. Both engine match blocks map it to
    /// [`ManifestReloadAuthorizationError::IdentityChangeWhileArmed`] ahead of
    /// their catch-all so the distinction survives the boundary.
    /// CROSS-FILE CONTRACT: the variant name is part of the message for the same
    /// reason as on `ManifestReloadAuthorizationError`. A caller that surfaces
    /// THIS error's `to_string()` without the mapping above must still produce
    /// the identifying token.
    #[error("admitted identity change refused while armed: IdentityChangeWhileArmed: {0}")]
    IdentityChangeWhileArmed(String),
}

impl ControlAuditError {
    pub(crate) fn is_capacity_exceeded(&self) -> bool {
        matches!(self, Self::WalAppend(WalError::CapacityExceeded { .. }))
    }
}

enum LockAcquireError {
    Poisoned,
    Cancelled,
    Timeout,
}

/// Bounded wall-clock budget for the verdict path to ACQUIRE the manifest-store
/// and WAL mutexes in [`DecisionEngine::evaluate_attempt`]. Derived from what it
/// sits between: it must exceed a normal control-plane critical section (a
/// reload/drain/ACK briefly holding the mutex, single-digit ms) yet stay well
/// under the NFQUEUE per-verdict deadline (`NfqueueConfig::verdict_deadline`,
/// 2s), so a control-plane op that stalls a mutex across a slow fsync makes the
/// verdict FAIL CLOSED here (default-deny + audit-failure record) BEFORE the
/// queue deadline fail-stops the whole daemon. 1s keeps a full second of
/// headroom under the 2s queue deadline; the normal (uncontended) path acquires
/// in microseconds, so this budget only ever bites under a real stall.
const EVALUATE_ATTEMPT_LOCK_BUDGET: Duration = Duration::from_secs(1);

/// Acquire a mutex under a wall-clock deadline, IGNORING the shutdown flag.
///
/// Distinct from [`cancellable_lock`], and the difference is the whole reason it
/// exists: `cancellable_lock` gives up when shutdown begins, which is correct for
/// a control MUTATION. The superseding-verdict record is not a mutation, it is
/// EVIDENCE about the shutdown itself, and every path that writes it runs with
/// the shutdown flag already set. Reusing the cancellable helper there would
/// make the record unwritable exactly when it is needed.
fn bounded_lock<T>(
    mutex: &Mutex<T>,
    budget: Duration,
) -> Result<MutexGuard<'_, T>, ControlAuditError> {
    let deadline = Instant::now() + budget;
    bounded_lock_until(mutex, deadline).map_err(|err| match err {
        LockAcquireError::Poisoned => ControlAuditError::WalPoisoned,
        LockAcquireError::Timeout => ControlAuditError::LockTimeout,
        LockAcquireError::Cancelled => unreachable!("bounded lock is not cancellable"),
    })
}

fn bounded_lock_until<T>(
    mutex: &Mutex<T>,
    deadline: Instant,
) -> Result<MutexGuard<'_, T>, LockAcquireError> {
    loop {
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => return Err(LockAcquireError::Poisoned),
            Err(TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(TryLockError::WouldBlock) => return Err(LockAcquireError::Timeout),
        }
    }
}

fn cancellable_lock<'a, T>(
    mutex: &'a Mutex<T>,
    shutdown: &AtomicBool,
    deadline: Instant,
) -> Result<MutexGuard<'a, T>, LockAcquireError> {
    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Err(LockAcquireError::Cancelled);
        }
        if Instant::now() >= deadline {
            return Err(LockAcquireError::Timeout);
        }
        match mutex.try_lock() {
            Ok(guard) => return Ok(guard),
            Err(TryLockError::Poisoned(_)) => return Err(LockAcquireError::Poisoned),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
        }
    }
}

// The daemon binds the uid a signed manifest admits, and holds that identity for
// as long as the process runs. These tests cover the freeze at boot, the refusal
// of any later identity change, and the structural facts the two must rest on.
#[cfg(test)]
mod tests;

#[cfg(test)]
mod mutation_tests;

mod outcome;
use outcome::{current_timestamp_iso8601, should_log};
pub use outcome::{AttemptError, EvaluationOutcome, OutcomeEvidence};
