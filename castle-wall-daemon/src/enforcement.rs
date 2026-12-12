//! Kernel-runtime enforcement lifecycle seam (Castle Wall Layer 1).
//!
//! The shipped daemon must never equate an authenticated IPC socket or a live
//! process with kernel enforcement. This module owns the ordered acquisition,
//! readiness gating, and reverse-order teardown of the runtime components that
//! together constitute a live *kernel runtime*: the nftables table, the NFQUEUE
//! handle and its verdict thread, and the manifest watcher.
//! `DaemonRuntimeState::KernelRuntimeReady` is DERIVED from an
//! [`EnforcementRuntime`] that owns every required component and where every
//! component still reports ready; it is never stored, so liveness alone can
//! never present as a ready kernel runtime.
//!
//! Kernel-runtime readiness is NOT the same claim as *enforcing*. A ready
//! runtime means the kernel-side machinery (table, bound queue, watcher) is
//! live and would gate a wrapped agent's egress; it does NOT mean any agent's
//! traffic is actually being enforced, because this slice launches no protected
//! agent and installs no per-agent cgroup jump rule (the base output chain is
//! `policy accept`). `DaemonRuntimeState::Enforcing` — and therefore
//! `DaemonHandle::is_enforcing()` — is reserved for the later slice that wraps a
//! real agent and gates its cgroup; it is NEVER derived from kernel-runtime
//! readiness here. Conflating the two is the exact "liveness read as
//! enforcement" defect this module exists to prevent, one level up: an
//! authenticated socket is not enforcement, and neither is a merely-ready
//! kernel runtime with nothing wrapped behind it.
//!
//! The seam is expressed as two traits so startup ordering and cleanup can be
//! driven by deterministic fakes on a host without a kernel (macOS CI):
//!
//! * [`ComponentProvider`] — a factory that acquires exactly one component or
//!   fails. A provider whose `acquire()` returns `Err` has already released any
//!   partial resource it took; the runtime never releases a component that
//!   failed to acquire.
//! * [`AcquiredComponent`] — an owned, releasable resource. `release()` is
//!   idempotent and MUST join any thread the component owns before returning,
//!   so no detached resource-owning thread can outlive the runtime owner.
//!
//! Distro neutrality: the runtime core depends only on mainline-kernel
//! primitives (nftables, NFQUEUE, inotify), never on a distro's init system,
//! package layout, or paths. It is designed to serve BOTH fleet/server Debian
//! or Ubuntu and developer-desktop Omarchy or Arch. Ubuntu 24.04 may be the
//! reference server CI/drill environment, but no Ubuntu-only behavior is baked
//! in; a distro-specific concern belongs in the boot/install layer, not here.
//! Server hardware is the first acceptance platform (Omarchy is not); Linux
//! assurance stays `not_implemented` until captured hardware-drill evidence
//! exists.
//!
//! Scope boundary: this L1 slice owns the kernel-runtime lifecycle only. The
//! long-term fleet target (research-cluster sandbox egress plus credential
//! custody) layers ON this seam — credential custody and any per-agent cgroup
//! sandbox scoping are deliberately NOT modeled here and NOT claimed. The
//! [`ComponentKind`] set is this runtime's kernel components, not a finished
//! fleet-egress design; a later slice extends it (see its docs).
//!
//! The concrete production providers (real nftables install under the host
//! ownership lock, real NFQUEUE bind + verdict thread, real manifest watcher)
//! live in [`crate::runtime_providers`], and `boot()` drives them through
//! [`EnforcementRuntime::start`]. This module keeps only the platform-neutral
//! lifecycle CONTRACT — ordered acquisition, readiness gating, reverse-order
//! teardown — so it stays testable with deterministic fakes on a host without a
//! kernel. Activating the plan makes the daemon reach `KernelRuntimeReady` on a
//! privileged Linux host. That base state alone is not `Enforcing`: a protected
//! agent must also be wrapped. Linux egress enforcement stays
//! `not_implemented` (ASSURANCE_MATRIX row 17) until a captured hardware drill
//! proves a wrapped agent is actually blocked.
//! [`EnforcementError::AdapterNotVerified`] remains the vocabulary for a future
//! provider that is wired but not yet drill-proven.

use crate::daemon::DaemonRuntimeState;

/// The kernel-runtime components THIS L1 enforcement runtime owns, in
/// acquisition order. `Enforcing` requires EVERY one of these acquired and
/// still ready; process liveness and an authenticated IPC socket are
/// deliberately absent because they are not enforcement.
///
/// This is the L1 kernel-lifecycle set, not the complete fleet-egress design:
/// per-agent cgroup sandbox scoping and credential custody are separate,
/// out-of-scope concerns for this slice. A later slice that needs one adds its
/// kind here (and to `REQUIRED_IN_ORDER`), which tightens `Enforcing` by
/// construction — a partial set can never read as enforcing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentKind {
    /// The `castle-wall` nftables table + base chains (`nftables.rs`). Installed
    /// first so the NFQUEUE dispatch rule it hosts has a table to attach to.
    NftablesTable,
    /// The bound NFQUEUE handle and its verdict-loop thread (`nfqueue.rs`).
    /// Acquired after the table so queued packets have fail-closed rules behind
    /// them; released before the table so the thread stops feeding a table that
    /// is about to be removed.
    Nfqueue,
    /// The manifest inotify/poll watcher (`manifest/watcher.rs`).
    ManifestWatcher,
}

impl ComponentKind {
    /// Required components in acquisition order. Teardown is the reverse of
    /// this slice; both orders are asserted by tests so the contract is
    /// executable, not just documented.
    pub const REQUIRED_IN_ORDER: [ComponentKind; 3] = [
        ComponentKind::NftablesTable,
        ComponentKind::Nfqueue,
        ComponentKind::ManifestWatcher,
    ];

    /// Stable operator/log token for the component.
    pub fn as_str(&self) -> &'static str {
        match self {
            ComponentKind::NftablesTable => "nftables_table",
            ComponentKind::Nfqueue => "nfqueue",
            ComponentKind::ManifestWatcher => "manifest_watcher",
        }
    }
}

impl std::fmt::Display for ComponentKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Errors a provider can return from `acquire()`.
#[derive(Debug, thiserror::Error)]
pub enum EnforcementError {
    /// The component's backing primitive does not exist on this platform (e.g.
    /// NFQUEUE on macOS). A required component that is unavailable is a
    /// fail-before condition, not a silent downgrade.
    #[error("component {0} not available on this platform")]
    NotAvailableOnPlatform(&'static str),
    /// The backing kernel/OS call failed while acquiring the component.
    #[error("component {kind} acquisition failed: {detail}")]
    AcquireFailed { kind: &'static str, detail: String },
    /// The component acquired but did not report ready. Treated identically to
    /// an acquire failure by [`EnforcementRuntime::start`]: unwind everything.
    /// Emitted both for a just-acquired component that is unready and for an
    /// EARLIER component the whole-set re-check finds lost after a later
    /// acquisition (see [`EnforcementRuntime::start`]).
    #[error("component {0} acquired but did not report ready")]
    NotReadyAfterAcquire(&'static str),
    /// The provider returned a component whose `kind()` does not match the kind
    /// it advertised via [`ComponentProvider::kind`]. The plan gate validates
    /// the ADVERTISED kinds' order before acquisition; this closes the gap to
    /// the DELIVERED component so a provider cannot clear the ordered-plan gate
    /// and then hand back a component of a different kind, which would silently
    /// diverge the owned set from [`ComponentKind::REQUIRED_IN_ORDER`]. A
    /// matching shape is not a matching kind. Treated as a fail-before: the
    /// mismatched component and all predecessors are released in reverse order.
    #[error("component provider advertised {expected} but delivered a {actual} component")]
    ComponentKindMismatch {
        expected: &'static str,
        actual: &'static str,
    },
    /// The production adapter for this component is not yet wired to a
    /// drill-verified kernel path, so it refuses to report success. This is the
    /// honest not-ready state the shipped path uses until the Linux drill
    /// (ASSURANCE_MATRIX row 17) closes; it is NOT a stub that pretends to
    /// enforce.
    #[error("component {0} adapter is not wired to a drill-verified kernel path in this slice")]
    AdapterNotVerified(&'static str),
}

/// An acquired, owned runtime resource.
///
/// `release()` is the teardown contract: it MUST be idempotent (second and
/// later calls are no-ops) and MUST join any thread the component owns before
/// returning, so the "no detached thread outlives the owner" invariant holds
/// even on a panicking or forgetful caller (the runtime's `Drop` calls it).
///
/// `release()` MUST also be panic-free: it runs from [`EnforcementRuntime`]'s
/// `Drop`, and a panic in a `Drop` that is itself running during an unwind
/// aborts the whole process. An implementation therefore swallows (or logs)
/// join and teardown failures rather than unwrapping them — a failed thread
/// join or a poisoned lock is a degraded teardown, never an abort.
/// One controller call's result, carried to the supervisor for exact attempt
/// evidence. No variant is a persistent assertion about the wall or net.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostReadyRecoveryResult {
    NoInstall,
    OwnedWallReady,
    InstallSucceeded,
    InstallFailed,
}

impl PostReadyRecoveryResult {
    pub fn holds_gate(self) -> bool {
        matches!(self, Self::OwnedWallReady | Self::InstallSucceeded)
    }
}

pub trait AcquiredComponent: Send {
    fn kind(&self) -> ComponentKind;
    /// Live readiness. A component that has lost its resource — a clobbered
    /// table, a verdict thread that exited — reports `false` here, and the
    /// runtime treats that as loss of `Enforcing`. Readiness is re-polled on
    /// every state query, never cached at acquisition.
    ///
    /// This is the TWO-valued gate used where indeterminate must fail closed
    /// (the startup all-or-nothing readiness check). Where the difference
    /// between "proven lost" and "no answer" matters — the supervision loop and
    /// the status projection — use [`health`](Self::health) instead.
    fn is_ready(&self) -> bool;
    /// Three-valued live health. The default derives from
    /// [`is_ready`](Self::is_ready) for components whose check cannot be
    /// indeterminate (an in-process flag, a thread liveness bit). A component
    /// whose check can time out or contend — the nftables ownership proof forks
    /// `nft` — overrides this so a momentary no-answer is reported as
    /// [`ComponentHealth::ProbeUnavailable`] rather than manufacturing a loss.
    ///
    /// Every consumer must treat `ProbeUnavailable` as not-proven: it withholds
    /// a readiness assertion but does not itself assert failure.
    fn health(&self) -> ComponentHealth {
        if self.is_ready() {
            ComponentHealth::Ready
        } else {
            ComponentHealth::Lost
        }
    }
    /// R3 (LINUX-STOP-LOSS-RACE-01, Claude F3): the same three-valued read as
    /// [`health`](Self::health), but MUST bypass any internal rate-limit cache
    /// so the result is a live proof, never a reading up to that cache's
    /// window old. The default delegates to `health`, which is correct for
    /// every component with no such cache (an in-process flag, a thread
    /// liveness bit). The nftables component overrides this to re-probe
    /// instead of reusing its `NFT_HEALTH_MIN_INTERVAL` cached reading.
    /// `stop_final_health_outcome`'s one stop-time pass is the only caller
    /// that needs this; the periodic supervision loop keeps using `health`.
    fn health_fresh(&self) -> ComponentHealth {
        self.health()
    }
    /// Called when a STARTUP readiness check reads this component `Lost`, BEFORE the
    /// reverse-order unwind and before any error is returned.
    ///
    /// The default is a no-op, which is the correct behaviour for every component
    /// whose loss leaves the kernel egress gate intact: the daemon simply unwinds and
    /// the preserved table is adopted on restart. The nftables component overrides it,
    /// because a completed negative proof of ITS resource means adopted agents may be
    /// live with no gate in the kernel, and the safety net has to be installed while
    /// this process still holds the host lock.
    ///
    /// INVARIANT for any implementor: this runs BEFORE `release`, so it may still use
    /// resources the component owns; it must not panic, because the unwind must
    /// proceed either way, and it must not itself release anything.
    fn on_startup_lost(&self) {}

    /// Called when a STARTUP readiness check reads this component `Indeterminate`.
    ///
    /// An indeterminate reading is the ABSENCE of evidence, so an implementor must
    /// install nothing here. The default is a no-op.
    fn on_startup_indeterminate(&self) {}

    /// Post-ready exhausted probe budget: run the hook once before exit.
    /// A transient unavailable reading never reaches this method.
    fn on_post_ready_indeterminate(&self) {}

    /// POST-READY recovery for a COMPLETED negative proof of this component's
    /// resource, invoked by the supervisor BEFORE any exit arm.
    ///
    /// The default is a no-op returning false, which is correct for every component
    /// that has no kernel gate to re-arm. The nftables component overrides it to
    /// install the safety net and then persist best-effort, and publishes `Recovering`
    /// through its health while an attempt is outstanding.
    ///
    /// F4 / C2a1(a) (LINUX-STOP-LOSS-RACE-01): `shutting_down` is a closure so an
    /// implementor reads the CURRENT shutdown state at the moment it actually
    /// decides, not a value copied before this call was reached (R2: a stop can
    /// land during the health probe that gated this call). A stop never leaves a
    /// proven loss without its one net attempt: the first entry for a fresh loss
    /// installs regardless of what the closure returns; shutdown gates only a
    /// later retry (no re-probe, no readiness restoration) and any host-wide
    /// install (A155). The result describes this call only; it is not a
    /// retained claim about kernel state.
    fn attempt_post_ready_recovery(
        &self,
        shutting_down: &dyn Fn() -> bool,
    ) -> PostReadyRecoveryResult {
        let _ = shutting_down;
        PostReadyRecoveryResult::NoInstall
    }

    /// The tagged `safety_net` state this component last produced, for the audit row
    /// and the signed status report.
    ///
    /// `None` from a component that has no safety net of its own, which is every
    /// component but the nftables table. The default is `None` rather than
    /// `NotAttempted`, so a component that cannot install one is distinguishable from
    /// one that could and did not.
    fn safety_net_audit_state(&self) -> Option<crate::nftables::SafetyNetAuditState> {
        None
    }

    /// Idempotent, panic-free teardown; joins owned threads before returning.
    /// Runs from `Drop`, so it must never unwrap a fallible join or lock.
    fn release(&mut self);
}

/// A component's readiness AT STARTUP, typed so the three outcomes drive three
/// different actions instead of collapsing into a boolean.
///
/// INVARIANT, and why a boolean will not do here: `Lost` and `Indeterminate` both
/// withhold readiness, so a boolean gate treats them identically. They are not
/// identical. A COMPLETED negative ownership proof from the nftables component is
/// evidence that the kernel no longer holds this daemon's table while adopted agents
/// may still be live, and the safety net must be installed before the daemon unwinds.
/// An indeterminate reading is the ABSENCE of evidence and must install nothing,
/// because installing on no evidence would replace a healthy table on a momentarily
/// contended probe. The `kind` rides along because only the nftables component's
/// reading carries either action; every other component's loss leaves the table
/// intact and keeps the existing path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartupReadiness {
    /// Proven ready.
    Ready,
    /// A COMPLETED negative proof: this component's resource provably does not hold.
    Lost { kind: ComponentKind },
    /// No answer. Proves nothing, and is never promoted to `Lost` here.
    Indeterminate { kind: ComponentKind },
}

impl StartupReadiness {
    /// Read a component's startup readiness from its three-valued health.
    ///
    /// Derived from [`AcquiredComponent::health`] rather than from `is_ready`, so a
    /// probe that can time out reports its indeterminate arm instead of having it
    /// folded into a loss. Must match the `ComponentHealth` arms below.
    pub fn of(component: &dyn AcquiredComponent) -> Self {
        let kind = component.kind();
        match component.health() {
            ComponentHealth::Ready => StartupReadiness::Ready,
            ComponentHealth::Lost => StartupReadiness::Lost { kind },
            ComponentHealth::ProbeUnavailable => StartupReadiness::Indeterminate { kind },
            ComponentHealth::Indeterminate => StartupReadiness::Indeterminate { kind },
            // The recovery controller is a POST-READY owner, so a component cannot be
            // recovering during startup. If one ever reports it here, the reading it
            // rests on is a completed negative proof, so treat it as the loss it is
            // rather than as readiness.
            ComponentHealth::Recovering => StartupReadiness::Lost { kind },
        }
    }

    /// Whether this reading is the nftables component's, which is the only one whose
    /// startup loss or indeterminacy carries a safety-net action.
    pub fn nftables_kind(&self) -> Option<ComponentKind> {
        match self {
            StartupReadiness::Ready => None,
            StartupReadiness::Lost { kind } | StartupReadiness::Indeterminate { kind } => {
                (*kind == ComponentKind::NftablesTable).then_some(*kind)
            }
        }
    }
}

/// Route a non-ready STARTUP reading to the component's own responder.
///
/// Kept as one function so the two checks in `start` cannot drift apart on which
/// reading calls which responder, and so the polarity is stated once: `Lost` is a
/// completed negative proof and may act on the kernel; `Indeterminate` proves
/// nothing and must not.
fn respond_to_startup_readiness(component: &dyn AcquiredComponent, readiness: StartupReadiness) {
    match readiness {
        StartupReadiness::Ready => {}
        StartupReadiness::Lost { .. } => component.on_startup_lost(),
        StartupReadiness::Indeterminate { .. } => component.on_startup_indeterminate(),
    }
}

/// Three-valued component health. `ProbeUnavailable` is the indeterminate arm;
/// it exists so contention or a probe deadline is never reported as a proven
/// loss (which would restart a healthy daemon) and never as readiness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ComponentHealth {
    Ready,
    Lost,
    ProbeUnavailable,
    /// The probe's own consecutive no-answer budget has been exhausted.
    /// This is a terminal no-evidence outcome, distinct from a transient poll.
    Indeterminate,
    /// A COMPLETED negative proof has been observed AND a recovery attempt for it is
    /// in flight: the safety net is being installed or retried while this process
    /// keeps the host lock.
    ///
    /// Distinct from `Lost` so no consumer reaches an exit arm before the net has had
    /// its chance. It is NOT readiness: a consumer must never treat it as enforcing.
    /// Every consumer that has an exit arm for `Lost` must have an explicit
    /// non-exiting arm for this.
    Recovering,
}

/// A factory that yields exactly one acquired component or fails.
///
/// `acquire()` consumes the provider (a provider makes one component). On `Err`
/// the provider is responsible for having released any partial resource it
/// took; the runtime will not call `release()` on a component it never received.
pub trait ComponentProvider: Send {
    /// The component this provider will produce; known before `acquire()` so a
    /// failure can be attributed to the right step.
    fn kind(&self) -> ComponentKind;
    fn acquire(self: Box<Self>) -> Result<Box<dyn AcquiredComponent>, EnforcementError>;
}

/// Whether the daemon holds a live, ready kernel runtime, and if not, precisely
/// why. This is a readiness claim about the kernel-side machinery, NOT an
/// enforcement claim about any agent's traffic (see the module docs): a ready
/// runtime is a precondition for enforcing a wrapped agent, never enforcement
/// on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnforcementStatus {
    /// Every required component is owned and still reports ready. The kernel
    /// runtime is live; this is NOT `Enforcing` (no agent is wrapped in this
    /// slice), so it never satisfies `DaemonHandle::is_enforcing()`.
    KernelRuntimeReady,
    NotReady {
        reason: NotReadyReason,
    },
}

/// The specific reason a runtime is not ready. Every variant is a hard
/// "not ready" — absent, indeterminate, and lost all read as not-proven,
/// never as passing.
///
/// `Copy` because it is carried by value inside the published health
/// observation ([`crate::runtime_health::RuntimeHealthState`]), which a reader
/// copies out from under a briefly-held mutex.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotReadyReason {
    /// No `EnforcementRuntime` is owned at all (the shipped path in this slice).
    NoRuntime,
    /// A required component was never acquired into the runtime.
    MissingComponent(ComponentKind),
    /// A required component was acquired but its `is_ready()` now returns false.
    ComponentLost(ComponentKind),
    /// The runtime has been shut down (or is mid-shutdown); teardown released
    /// its components.
    ShuttingDown,
    /// The shared runtime health object could not be locked. Readiness probes
    /// fail closed rather than returning the last cached healthy value.
    HealthProbeUnavailable,
    /// The nft ownership probe exhausted its no-answer budget. No kernel
    /// replacement is justified, but the hook must run before exit.
    HealthProbeIndeterminate,
    /// The audit WAL suffered an ambiguous durable mutation or its lock was
    /// poisoned. Continuing could emit decisions without trustworthy evidence.
    AuditWalPoisoned,
    /// A component proved its resource lost and the safety net is being installed or
    /// retried for it while this process keeps the host lock.
    ///
    /// NOT readiness, and NOT an exit condition: a consumer that exits on
    /// `ComponentLost` must WAIT on this instead, so the net has its chance before the
    /// process goes away and the restart window opens. Must match
    /// `ComponentHealth::Recovering`.
    SafetyNetRecovering(ComponentKind),
}

/// Failure returned by [`EnforcementRuntime::start`] when the daemon could not
/// reach the fully-enforcing state. By the time a [`Component`](Self::Component)
/// failure is returned every component acquired before the failure has been
/// released in reverse order, so the daemon is left non-enforcing with no
/// leaked resource or thread. A [`PlanMismatch`](Self::PlanMismatch) is returned
/// before any provider is acquired, so it leaks nothing by construction.
#[derive(Debug, thiserror::Error)]
pub enum EnforcementStartError {
    /// The plan's ordered component kinds did not EXACTLY equal
    /// [`ComponentKind::REQUIRED_IN_ORDER`] — a missing component, an extra or
    /// duplicate one, or a wrong order. This is validated BEFORE any provider is
    /// acquired, so a misordered or incomplete plan touches no kernel resource
    /// and acquires nothing; the daemon is left non-enforcing. Without this
    /// gate a caller-assembled plan could acquire a partial or reordered set
    /// (e.g. NFQUEUE before its nftables table) that per-step checks alone would
    /// not catch.
    #[error("enforcement plan mismatch: expected {expected:?} in order, got {actual:?}")]
    PlanMismatch {
        expected: Vec<ComponentKind>,
        actual: Vec<ComponentKind>,
    },
    /// A provider failed to acquire, delivered a component of the wrong kind, or
    /// a component was not ready — either just after acquisition or at the
    /// whole-set re-check that runs before a runtime escapes. Every component
    /// acquired before the failure (and the offending one, when it was
    /// acquired) has been released in reverse order.
    #[error("enforcement start failed at component {failed}: {reason}")]
    Component {
        /// The component the failure is attributed to: the provider that failed
        /// to acquire or delivered the wrong kind, or — for the whole-set
        /// re-check — the earliest component found no longer ready.
        failed: ComponentKind,
        /// The TYPED startup readiness that produced this failure, when the failure
        /// came from one of the two readiness checks.
        ///
        /// Carried so a caller can tell a COMPLETED negative proof from an
        /// indeterminate reading without re-deriving it from the message text. `None`
        /// means the failure came from acquisition or a kind mismatch, where no
        /// readiness reading was taken. Must match the arms of `StartupReadiness`.
        evidence: Option<StartupReadiness>,
        #[source]
        reason: EnforcementError,
    },
}

/// Owns the acquired runtime components and enforces the lifecycle contract:
/// all-or-nothing startup, reverse-order teardown, and readiness-gated state.
pub struct EnforcementRuntime {
    /// Acquired components in acquisition order. Teardown pops from the end, so
    /// this vector's tail is always the next thing to release.
    components: Vec<Box<dyn AcquiredComponent>>,
    /// Set once teardown has run so status queries after shutdown report
    /// `ShuttingDown` rather than re-inspecting released components.
    shutdown_done: bool,
}

impl EnforcementRuntime {
    /// Acquire every provider in order. On the FIRST failure — an `acquire()`
    /// error, a component whose delivered `kind()` does not match the kind its
    /// provider advertised, or a component that acquires but is not ready —
    /// every already-acquired component (including the just-acquired offending
    /// one) is released in reverse acquisition order and the error is returned.
    ///
    /// The plan's SHAPE is validated first: the providers' ordered kinds must
    /// exactly equal [`ComponentKind::REQUIRED_IN_ORDER`]. A misordered,
    /// incomplete, or over-complete plan is rejected with
    /// [`EnforcementStartError::PlanMismatch`] BEFORE any provider is acquired,
    /// so a mismatched plan touches no kernel resource and acquires nothing.
    /// This makes "the runtime always owns exactly the required set, in order"
    /// a startup invariant rather than something the per-step loop only
    /// approximates.
    ///
    /// Two post-acquire checks close the gap between the plan gate (which sees
    /// only ADVERTISED kinds) and the components actually delivered:
    ///
    /// * a per-step DELIVERED-kind check rejects a provider that clears the
    ///   ordered-plan gate on one advertised kind but hands back a component of
    ///   another kind ([`EnforcementError::ComponentKindMismatch`]);
    /// * a final WHOLE-SET readiness re-check, run after the last provider is
    ///   acquired and before any runtime escapes, catches an earlier component
    ///   that lost readiness DURING a later provider's `acquire()` (e.g. binding
    ///   NFQUEUE clobbering the nftables table). The per-step check cannot see
    ///   that, so without the re-check a later acquisition could silently
    ///   invalidate an earlier component yet `start` would return an
    ///   "enforcing" runtime.
    ///
    /// Fail-before is structural here: a runtime value only ever escapes this
    /// function when the whole ordered set is acquired, is the exact kind set,
    /// and every member is STILL ready at the end, so a caller cannot hold a
    /// partially-constructed or already-degraded runtime that would read as
    /// enforcing.
    pub fn start(
        providers: Vec<Box<dyn ComponentProvider>>,
    ) -> Result<Self, EnforcementStartError> {
        // Validate the plan against the required set/order BEFORE acquiring any
        // provider: `acquire()` consumes the provider and may touch the kernel,
        // so a shape mismatch must be caught while every provider is still
        // untouched. `Vec<ComponentKind> == [ComponentKind; N]` compares element
        // by element, so this rejects wrong order, wrong count, and duplicates.
        let advertised: Vec<ComponentKind> = providers.iter().map(|p| p.kind()).collect();
        if advertised != ComponentKind::REQUIRED_IN_ORDER {
            return Err(EnforcementStartError::PlanMismatch {
                expected: ComponentKind::REQUIRED_IN_ORDER.to_vec(),
                actual: advertised,
            });
        }
        // Freeze the advertised kinds from the preflight vector and drive
        // acquisition by zipping each provider with its already-observed
        // expected kind. provider.kind() is called EXACTLY ONCE per provider —
        // here, at plan-gate time — and NEVER again during acquisition. A
        // stateful (or hostile) provider that advertises the required kind at
        // preflight and then reports a different kind on a second call therefore
        // cannot move the delivered-kind check's target: the frozen `expected`,
        // not a fresh provider.kind(), is what every delivered component is
        // validated against. This is what makes "the owned set is exactly
        // REQUIRED_IN_ORDER, in order" hold even when a provider's self-reported
        // kind is not stable across calls.
        let mut components: Vec<Box<dyn AcquiredComponent>> = Vec::new();
        for (provider, expected) in providers.into_iter().zip(advertised) {
            match provider.acquire() {
                Ok(component) => {
                    let delivered = component.kind();
                    // Push before any post-acquire check so an offending
                    // component is torn down by the same reverse-order sweep as
                    // its predecessors — no special-case cleanup path to drift.
                    components.push(component);
                    // Delivered-kind check against the FROZEN expected kind: the
                    // plan gate validated the ADVERTISED kinds' order before
                    // acquisition; this verifies the component the provider
                    // actually returned is that same frozen kind, so a provider
                    // cannot pass the ordered-plan gate and then hand back a
                    // different kind (which would diverge the owned set from
                    // REQUIRED_IN_ORDER). A matching shape is not a matching kind.
                    if delivered != expected {
                        release_reverse(&mut components);
                        return Err(EnforcementStartError::Component {
                            failed: expected,
                            // No readiness reading is taken on a kind mismatch.
                            evidence: None,
                            reason: EnforcementError::ComponentKindMismatch {
                                expected: expected.as_str(),
                                actual: delivered.as_str(),
                            },
                        });
                    }
                    // Per-step readiness, TYPED: the first of the two startup checks
                    // memo D1b step 7 names. An unready just-acquired component is
                    // torn down by the same reverse-order sweep as its predecessors,
                    // but WHICH reading it gave decides what happens first.
                    // Safety: the delivered component was pushed onto `components` immediately
                    // above in this same iteration, so the vector is non-empty.
                    let just_acquired = components.last().expect("component just pushed");
                    let readiness = StartupReadiness::of(just_acquired.as_ref());
                    if readiness != StartupReadiness::Ready {
                        // The component's own responder runs BEFORE the unwind, while
                        // it still owns its resources and this process still holds any
                        // host lock. `release_reverse` then runs unconditionally: it is
                        // what releases the host lock the disarm verb needs, so it is
                        // never skipped on this path.
                        respond_to_startup_readiness(just_acquired.as_ref(), readiness);
                        release_reverse(&mut components);
                        return Err(EnforcementStartError::Component {
                            failed: expected,
                            evidence: Some(readiness),
                            reason: EnforcementError::NotReadyAfterAcquire(expected.as_str()),
                        });
                    }
                }
                Err(reason) => {
                    // The failed provider yielded nothing to release; unwind the
                    // predecessors and leave the daemon non-enforcing.
                    release_reverse(&mut components);
                    return Err(EnforcementStartError::Component {
                        failed: expected,
                        // No readiness reading is taken when acquisition itself failed.
                        evidence: None,
                        reason,
                    });
                }
            }
        }
        // Whole-set readiness re-check before any runtime escapes: a component
        // acquired earlier can lose readiness DURING a later provider's
        // acquire() (e.g. binding NFQUEUE clobbers the nftables table the
        // earlier step installed). The per-step check above cannot observe
        // that, so re-poll the ENTIRE set in acquisition order and unwind
        // everything if any member is no longer ready. Iterating in acquisition
        // order and returning the FIRST not-ready component names the earliest
        // casualty. Without this a later acquisition could silently invalidate
        // an earlier component yet start() would return an "enforcing" runtime.
        // The second of the two startup checks, TYPED for the same reason. Iterating in
        // acquisition order and acting on the FIRST non-ready reading names the earliest
        // casualty.
        if let Some((failed, readiness)) = components
            .iter()
            .map(|component| (component, StartupReadiness::of(component.as_ref())))
            .find(|(_, readiness)| *readiness != StartupReadiness::Ready)
            .map(|(component, readiness)| {
                respond_to_startup_readiness(component.as_ref(), readiness);
                (component.kind(), readiness)
            })
        {
            // Never skipped: this is what releases the host lock the disarm verb needs.
            release_reverse(&mut components);
            return Err(EnforcementStartError::Component {
                failed,
                evidence: Some(readiness),
                reason: EnforcementError::NotReadyAfterAcquire(failed.as_str()),
            });
        }
        Ok(Self {
            components,
            shutdown_done: false,
        })
    }

    /// Current kernel-runtime readiness, re-polling each component's live
    /// readiness. Returns `KernelRuntimeReady` ONLY when every required
    /// component is present and ready; a missing component, a lost component, or
    /// a shut-down runtime all read as not-ready. Readiness is a precondition
    /// for enforcing a wrapped agent, never enforcement itself (module docs).
    pub fn status(&self) -> EnforcementStatus {
        self.status_impl(false)
    }

    /// R3 (LINUX-STOP-LOSS-RACE-01, Claude F3): the same projection as
    /// [`status`](Self::status), but every component is read through
    /// [`AcquiredComponent::health_fresh`] instead of `health`, bypassing any
    /// rate-limit cache. The one caller is `stop_final_health_outcome`'s
    /// `S_STOP_FINAL_HEALTH` pass, which must never classify a loss as clean
    /// because it landed inside the nft component's cache window.
    pub fn status_fresh(&self) -> EnforcementStatus {
        self.status_impl(true)
    }

    fn status_impl(&self, force_fresh: bool) -> EnforcementStatus {
        if self.shutdown_done {
            return EnforcementStatus::NotReady {
                reason: NotReadyReason::ShuttingDown,
            };
        }
        for required in ComponentKind::REQUIRED_IN_ORDER {
            match self.components.iter().find(|c| c.kind() == required) {
                // Defense-in-depth: `start` validates the plan against
                // REQUIRED_IN_ORDER before constructing a runtime, so a runtime
                // reached through `start` can never be missing a required kind.
                // This arm still names an absent component rather than falling
                // through to `KernelRuntimeReady`, so a runtime built by any
                // future path that bypasses `start` reads as not-ready.
                None => {
                    return EnforcementStatus::NotReady {
                        reason: NotReadyReason::MissingComponent(required),
                    }
                }
                // Live re-poll: a component that dropped its resource since
                // acquisition invalidates readiness on the spot. An
                // INDETERMINATE reading is reported as `HealthProbeUnavailable`
                // rather than `ComponentLost`, so a supervisor can retry a
                // no-answer instead of restarting the daemon on it, while a
                // status reader still gets no readiness assertion.
                Some(component) => match if force_fresh {
                    component.health_fresh()
                } else {
                    component.health()
                } {
                    ComponentHealth::Ready => {}
                    ComponentHealth::Lost => {
                        return EnforcementStatus::NotReady {
                            reason: NotReadyReason::ComponentLost(required),
                        }
                    }
                    ComponentHealth::ProbeUnavailable => {
                        return EnforcementStatus::NotReady {
                            reason: NotReadyReason::HealthProbeUnavailable,
                        }
                    }
                    ComponentHealth::Indeterminate => {
                        return EnforcementStatus::NotReady {
                            reason: NotReadyReason::HealthProbeIndeterminate,
                        }
                    }
                    // Withhold readiness WITHOUT reporting the loss that a supervisor
                    // exits on: the net is being installed or retried right now.
                    ComponentHealth::Recovering => {
                        return EnforcementStatus::NotReady {
                            reason: NotReadyReason::SafetyNetRecovering(required),
                        }
                    }
                },
            }
        }
        EnforcementStatus::KernelRuntimeReady
    }

    /// Give every component that reports a COMPLETED negative proof one post-READY
    /// recovery attempt, BEFORE the supervisor reaches any exit arm.
    ///
    /// INVARIANT on the ordering: this runs while the process still holds whatever host
    /// lock its components took. Exiting first and recovering later is not available,
    /// because the lock goes with the process and the restart cannot resume an attempt
    /// this process began. Components that report `Ready`, `ProbeUnavailable` or
    /// `Recovering` are not driven here: the first needs nothing, the second is the
    /// absence of evidence, and the third already has an attempt outstanding.
    ///
    /// `shutting_down` is read live by the selected component's own
    /// `attempt_post_ready_recovery`, not copied into a `bool` here (R2). `force_fresh`
    /// (R3) selects `health_fresh` over `health` for the gate check below, matching
    /// whichever the caller used to decide this is the stop-time final pass.
    ///
    /// Return the result of the selected component's call to the supervisor.
    pub fn attempt_post_ready_recovery(
        &self,
        shutting_down: &dyn Fn() -> bool,
        force_fresh: bool,
    ) -> PostReadyRecoveryResult {
        let mut result = PostReadyRecoveryResult::NoInstall;
        for component in &self.components {
            // BOTH readings drive the controller. `Lost` is the entry; `Recovering` is
            // an attempt already outstanding, and it must be re-entered on the retry
            // interval or a failed install would never be retried at all.
            let health = if force_fresh {
                component.health_fresh()
            } else {
                component.health()
            };
            if matches!(health, ComponentHealth::Lost | ComponentHealth::Recovering) {
                let next = component.attempt_post_ready_recovery(shutting_down);
                if next != PostReadyRecoveryResult::NoInstall {
                    result = next;
                }
            }
        }
        result
    }

    /// The supervisor's terminal no-answer transition, before it releases the
    /// runtime. Only a component with an exhausted probe budget runs its hook.
    pub fn hook_post_ready_indeterminate(&self) {
        let mut dispatched = 0usize;
        for component in &self.components {
            if component.health() == ComponentHealth::Indeterminate {
                component.on_post_ready_indeterminate();
                dispatched = dispatched.saturating_add(1);
            }
        }
        let class = match dispatched {
            0 => "no_provider_reached",
            1 => "one_provider_dispatched",
            _ => "multiple_providers_dispatched",
        };
        // SAFETY: stderr is the operator channel for the one terminal dispatch
        // line of this transition. Its cardinality class is the evidence that
        // exactly the components with an exhausted probe budget were reached.
        eprintln!("castle-wall-daemon: terminal_dispatch={class}");
    }

    /// The tagged `safety_net` state to stamp on an audit row or a signed report.
    ///
    /// INVARIANT: a row emitted while an install has FAILED must not attest to a
    /// protection that is not in place, which is why this returns the component's own
    /// recorded outcome rather than deriving one from the fact that a loss occurred.
    /// `NotAttempted` when no component has attempted an install.
    pub fn safety_net_audit_state(&self) -> crate::nftables::SafetyNetAuditState {
        self.components
            .iter()
            .find_map(|component| component.safety_net_audit_state())
            .unwrap_or(crate::nftables::SafetyNetAuditState::NotAttempted)
    }

    /// Convenience: true iff [`status`](Self::status) is `KernelRuntimeReady`.
    /// This is a kernel-runtime readiness predicate, NOT an enforcement one —
    /// see the module docs and [`DaemonHandle::is_enforcing`].
    pub fn is_kernel_runtime_ready(&self) -> bool {
        matches!(self.status(), EnforcementStatus::KernelRuntimeReady)
    }

    /// Release every owned component in reverse acquisition order, joining owned
    /// threads. Idempotent: a second call is a no-op. After this returns,
    /// `is_enforcing()` is false and no resource-owning thread the runtime
    /// spawned is still running.
    pub fn shutdown(&mut self) {
        if self.shutdown_done {
            return;
        }
        release_reverse(&mut self.components);
        self.shutdown_done = true;
    }

    /// The kinds still owned, in acquisition order. Inspection helper for
    /// operators/tests; empty after `shutdown`.
    pub fn owned_kinds(&self) -> Vec<ComponentKind> {
        self.components.iter().map(|c| c.kind()).collect()
    }
}

impl std::fmt::Debug for EnforcementRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Trait-object components are not Debug; summarize by owned kinds and
        // lifecycle so the runtime is inspectable without exposing internals.
        f.debug_struct("EnforcementRuntime")
            .field("owned_kinds", &self.owned_kinds())
            .field("shutdown_done", &self.shutdown_done)
            .finish()
    }
}

impl Drop for EnforcementRuntime {
    fn drop(&mut self) {
        // Last line of defense for the "no detached thread outlives the owner"
        // invariant: even if the caller never called shutdown(), dropping the
        // runtime joins every owned thread before the components are freed.
        self.shutdown();
    }
}

/// Release the acquired components in REVERSE acquisition order, draining the
/// vector. Last acquired is released first, which is the teardown contract:
/// stop the NFQUEUE verdict thread before removing the nftables table it feeds,
/// never the reverse.
///
/// Each component is contained by TWO nested `catch_unwind`s: one around the
/// explicit `release()` call, and a SECOND around the explicit `drop` of the
/// moved Box, because dropping the component can RE-ENTER `release()` through
/// its `Drop` and an adversarial impl can re-panic there. This sweep runs from
/// three places — an explicit `shutdown()`, the runtime's `Drop` (which may
/// itself be executing during an unwind), and `start`'s fail-before path — so
/// one component that panics during teardown (from either `release()` or its
/// destructor) must not: (a) abort the process by unwinding out of a `Drop`,
/// (b) skip the remaining predecessors and leak or leave them active, or (c) on
/// the `start` path, mask the original startup failure that is about to be
/// returned. A panicking release is therefore treated as a degraded teardown:
/// the panic is caught and swallowed and the sweep continues releasing every
/// predecessor in order. [`AcquiredComponent`] still contracts `release()` as
/// panic-free and idempotent; this containment is defense-in-depth against a
/// buggy impl, never license to panic.
fn release_reverse(components: &mut Vec<Box<dyn AcquiredComponent>>) {
    while let Some(mut component) = components.pop() {
        // Containment #1: the explicit release() call. Its panic cannot abort
        // the sweep (which may run from a Drop during an unwind) or mask a
        // startup error. AssertUnwindSafe: the &mut borrow is not UnwindSafe,
        // but nothing of the component is observed after a panic — it is dropped
        // immediately below and release() is idempotent, so no torn state
        // crosses the boundary. The caught payload is intentionally discarded.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| component.release()));
        // Containment #2: dropping the moved Box can RE-ENTER release() via the
        // component's Drop. A well-behaved impl marks itself released before
        // panicking, so its Drop-invoked release is a no-op; but an ADVERSARIAL
        // (or buggy) impl whose Drop retries and re-panics would otherwise
        // escape containment #1's catch and, on a Drop-driven sweep during an
        // unwind, abort the whole process by double-panicking. Contain the
        // explicit drop of the Box too so destructor re-entry stays inside the
        // sweep. mem::forget is deliberately NOT used: a leaked adversarial fake
        // is a strictly smaller, contained cost than an unsound skipped drop of
        // a real component that owns a thread or kernel handle, and the nested
        // catch already makes a re-panicking Drop safe.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || drop(component)));
    }
}

/// Kernel-runtime readiness for an optional runtime handle. A `None` runtime is
/// the path taken when no runtime could be started and reports
/// `NotReady { NoRuntime }`; a present runtime delegates to its live
/// [`status`](EnforcementRuntime::status). This is the single mapping from "do
/// we hold a runtime" to a status, so the `NoRuntime` reason is emitted here
/// rather than being dead vocabulary.
pub fn enforcement_status(enforcement: Option<&EnforcementRuntime>) -> EnforcementStatus {
    match enforcement {
        None => EnforcementStatus::NotReady {
            reason: NotReadyReason::NoRuntime,
        },
        Some(runtime) => runtime.status(),
    }
}

/// Derive the operator-visible daemon state from the current lifecycle state
/// and the (optional) enforcement runtime.
///
/// `KernelRuntimeReady` is returned ONLY when a runtime is present and every
/// required component reports ready. A `Stopping` or `Degraded` lifecycle takes
/// precedence and is never overridden; a missing runtime, a lost component, or a
/// shutting-down runtime reads as `ControlPlaneOnly`. This is the structural
/// guarantee that authenticated IPC and process liveness (which set
/// `ControlPlaneOnly`) can never be presented as a ready kernel runtime.
///
/// `DaemonRuntimeState::Enforcing` is DELIBERATELY never produced here: it is
/// reserved for the later slice that wraps a real agent and gates its cgroup.
/// Kernel-runtime readiness is a strictly weaker claim than enforcement (module
/// docs), so a ready runtime derives `KernelRuntimeReady`, never `Enforcing`,
/// and `DaemonHandle::is_enforcing()` stays false throughout this slice.
pub fn derive_daemon_state(
    lifecycle: DaemonRuntimeState,
    enforcement: Option<&EnforcementRuntime>,
) -> DaemonRuntimeState {
    match lifecycle {
        // A poisoned-lock caller passes Degraded here; Stopping is set on
        // teardown. Neither is ever promoted.
        DaemonRuntimeState::Stopping | DaemonRuntimeState::Degraded => lifecycle,
        DaemonRuntimeState::ControlPlaneOnly
        | DaemonRuntimeState::KernelRuntimeReady
        | DaemonRuntimeState::Enforcing => match enforcement_status(enforcement) {
            // A fully-ready runtime is KERNEL-RUNTIME-READY, not Enforcing:
            // no agent is wrapped, so nothing is being enforced yet.
            EnforcementStatus::KernelRuntimeReady => DaemonRuntimeState::KernelRuntimeReady,
            // No runtime, or a runtime that is not fully ready, is control
            // plane only.
            EnforcementStatus::NotReady { .. } => DaemonRuntimeState::ControlPlaneOnly,
        },
    }
}

// The production Linux enforcement plan (the concrete providers that acquire the
// real nftables table under the host ownership lock, the bound NFQUEUE + its
// verdict thread, and the manifest watcher thread) lives in
// [`crate::runtime_providers`]. It is kept out of this module so the lifecycle
// CONTRACT here (ordered acquisition, readiness gating, reverse-order teardown)
// stays platform-neutral and testable with fakes, while the kernel-touching
// acquisition bodies are `cfg(target_os = "linux")`-gated over there. `boot()`
// drives that plan through [`EnforcementRuntime::start`].

/// Test-only helpers shared with the daemon integration tests. Gated to
/// `cfg(test)` so no fake ever compiles into the shipped daemon.
#[cfg(test)]
mod test_support;

#[cfg(test)]
mod tests;
