// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::JoinHandle;

    /// Ordered log of `release()` calls shared across a test's fake components,
    /// so a test can assert reverse-order teardown.
    #[derive(Clone, Default)]
    struct ReleaseLog(Arc<Mutex<Vec<ComponentKind>>>);

    impl ReleaseLog {
        fn record(&self, kind: ComponentKind) {
            self.0.lock().unwrap().push(kind);
        }
        fn order(&self) -> Vec<ComponentKind> {
            self.0.lock().unwrap().clone()
        }
    }

    /// Deterministic fake component. Readiness is a shared atomic so a test can
    /// flip it after acquisition to simulate a lost resource. Optionally owns a
    /// real thread so the join-before-release contract can be asserted.
    struct FakeComponent {
        kind: ComponentKind,
        ready: Arc<AtomicBool>,
        released: bool,
        release_log: Option<ReleaseLog>,
        stop: Option<Arc<AtomicBool>>,
        thread: Option<JoinHandle<()>>,
    }

    impl AcquiredComponent for FakeComponent {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn is_ready(&self) -> bool {
            !self.released && self.ready.load(Ordering::SeqCst)
        }
        fn release(&mut self) {
            if self.released {
                return; // idempotent
            }
            // Join the owned thread BEFORE marking released, mirroring the real
            // contract: no detached COMPONENT worker outlives release. The contract
            // covers component workers only. Two bounded health-read thread classes
            // are the named exception: the probe's `castle-wall-health-probe`
            // worker abandoned on a deadline overrun, and the stop-time
            // `castle-wall-health-forced` worker (at most one per forced read); each
            // holds at most one nft child, bounded by the nft child slots, and is
            // reaped by the process exit. Must match the spawn sites in
            // `src/health_probe.rs`.
            if let Some(stop) = &self.stop {
                stop.store(true, Ordering::SeqCst);
            }
            if let Some(handle) = self.thread.take() {
                // release() runs from Drop; it must be panic-free, so a failed
                // join is swallowed rather than unwrapped (a panic here during
                // an unwinding Drop would abort the process).
                let _ = handle.join();
            }
            self.released = true;
            if let Some(log) = &self.release_log {
                log.record(self.kind);
            }
        }
    }

    impl Drop for FakeComponent {
        fn drop(&mut self) {
            self.release();
        }
    }

    enum FakeBehavior {
        /// Acquire succeeds and the component is ready.
        Ready,
        /// Acquire itself fails with the given error.
        FailAcquire(EnforcementError),
        /// Acquire succeeds but the component reports not-ready immediately.
        NotReadyAfterAcquire,
        /// Acquire succeeds, ready, and the component owns a live thread that
        /// must be joined on release.
        ReadyWithThread,
        /// Acquire succeeds and returns a READY component whose `kind()` is the
        /// carried value rather than the provider's advertised kind — exercises
        /// the delivered-kind check.
        DeliverWrongKind(ComponentKind),
    }

    struct FakeProvider {
        kind: ComponentKind,
        behavior: FakeBehavior,
        ready: Arc<AtomicBool>,
        release_log: Option<ReleaseLog>,
        thread_alive: Option<Arc<AtomicBool>>,
        /// Bumped once at the top of `acquire()`. A test asserts this stays 0
        /// to prove a rejected plan acquired nothing.
        acquire_count: Option<Arc<AtomicUsize>>,
        /// When set, `acquire()` clears this readiness handle. A test wires it
        /// to an EARLIER component's handle to simulate a later kernel step
        /// clobbering it, which only the whole-set re-check can catch.
        clear_on_acquire: Option<Arc<AtomicBool>>,
    }

    impl FakeProvider {
        fn ready(kind: ComponentKind) -> Self {
            Self {
                kind,
                behavior: FakeBehavior::Ready,
                ready: Arc::new(AtomicBool::new(true)),
                release_log: None,
                thread_alive: None,
                acquire_count: None,
                clear_on_acquire: None,
            }
        }
        fn with_log(mut self, log: ReleaseLog) -> Self {
            self.release_log = Some(log);
            self
        }
        /// Share an acquisition counter so a test can prove `acquire()` was
        /// never reached (a rejected plan must touch no provider).
        fn counting_acquires(mut self, counter: &Arc<AtomicUsize>) -> Self {
            self.acquire_count = Some(Arc::clone(counter));
            self
        }
        /// Wire this provider's `acquire()` to clear `handle` — a test points it
        /// at an earlier component's readiness handle to prove the whole-set
        /// re-check unwinds when a later acquire invalidates an earlier member.
        fn clearing_on_acquire(mut self, handle: &Arc<AtomicBool>) -> Self {
            self.clear_on_acquire = Some(Arc::clone(handle));
            self
        }
        fn failing(kind: ComponentKind, err: EnforcementError) -> Self {
            Self {
                kind,
                behavior: FakeBehavior::FailAcquire(err),
                ready: Arc::new(AtomicBool::new(false)),
                release_log: None,
                thread_alive: None,
                acquire_count: None,
                clear_on_acquire: None,
            }
        }
        fn not_ready(kind: ComponentKind) -> Self {
            Self {
                kind,
                behavior: FakeBehavior::NotReadyAfterAcquire,
                ready: Arc::new(AtomicBool::new(false)),
                release_log: None,
                thread_alive: None,
                acquire_count: None,
                clear_on_acquire: None,
            }
        }
        /// Advertises `advertised` (so the plan gate passes) but `acquire()`
        /// returns a ready component whose `kind()` is `delivered`.
        fn wrong_kind(advertised: ComponentKind, delivered: ComponentKind) -> Self {
            Self {
                kind: advertised,
                behavior: FakeBehavior::DeliverWrongKind(delivered),
                ready: Arc::new(AtomicBool::new(true)),
                release_log: None,
                thread_alive: None,
                acquire_count: None,
                clear_on_acquire: None,
            }
        }
        fn with_thread(kind: ComponentKind) -> Self {
            Self {
                kind,
                behavior: FakeBehavior::ReadyWithThread,
                ready: Arc::new(AtomicBool::new(true)),
                release_log: None,
                thread_alive: Some(Arc::new(AtomicBool::new(false))),
                acquire_count: None,
                clear_on_acquire: None,
            }
        }
        /// Shared readiness handle; a test flips it to simulate resource loss.
        fn ready_handle(&self) -> Arc<AtomicBool> {
            Arc::clone(&self.ready)
        }
        /// Shared liveness flag of the owned thread (only for `with_thread`).
        fn thread_alive_handle(&self) -> Arc<AtomicBool> {
            Arc::clone(self.thread_alive.as_ref().expect("with_thread provider"))
        }
    }

    impl ComponentProvider for FakeProvider {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn acquire(self: Box<Self>) -> Result<Box<dyn AcquiredComponent>, EnforcementError> {
            let this = *self;
            // Record that acquisition was reached; a plan rejected for shape
            // never gets here, which is exactly what the mismatch tests assert.
            if let Some(counter) = &this.acquire_count {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            // Simulate a later step clobbering an earlier component's resource.
            if let Some(clear) = &this.clear_on_acquire {
                clear.store(false, Ordering::SeqCst);
            }
            match this.behavior {
                FakeBehavior::FailAcquire(err) => Err(err),
                FakeBehavior::Ready => Ok(Box::new(FakeComponent {
                    kind: this.kind,
                    ready: this.ready,
                    released: false,
                    release_log: this.release_log,
                    stop: None,
                    thread: None,
                })),
                FakeBehavior::DeliverWrongKind(delivered) => Ok(Box::new(FakeComponent {
                    // Deliberately NOT this.kind: the component's kind differs
                    // from the advertised kind so the delivered-kind check fires.
                    kind: delivered,
                    ready: this.ready,
                    released: false,
                    release_log: this.release_log,
                    stop: None,
                    thread: None,
                })),
                FakeBehavior::NotReadyAfterAcquire => {
                    this.ready.store(false, Ordering::SeqCst);
                    Ok(Box::new(FakeComponent {
                        kind: this.kind,
                        ready: this.ready,
                        released: false,
                        release_log: this.release_log,
                        stop: None,
                        thread: None,
                    }))
                }
                FakeBehavior::ReadyWithThread => {
                    let stop = Arc::new(AtomicBool::new(false));
                    let alive = this
                        .thread_alive
                        .clone()
                        .expect("with_thread provider carries a liveness flag");
                    let stop_for_thread = Arc::clone(&stop);
                    let alive_for_thread = Arc::clone(&alive);
                    alive.store(true, Ordering::SeqCst);
                    let handle = std::thread::spawn(move || {
                        while !stop_for_thread.load(Ordering::SeqCst) {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                        }
                        // Thread exits only after being asked to stop; clearing
                        // this AFTER the loop lets the test prove the join
                        // happened, not just that the flag was set.
                        alive_for_thread.store(false, Ordering::SeqCst);
                    });
                    Ok(Box::new(FakeComponent {
                        kind: this.kind,
                        ready: this.ready,
                        released: false,
                        release_log: this.release_log,
                        stop: Some(stop),
                        thread: Some(handle),
                    }))
                }
            }
        }
    }

    fn ready_plan(log: &ReleaseLog) -> Vec<Box<dyn ComponentProvider>> {
        ComponentKind::REQUIRED_IN_ORDER
            .into_iter()
            .map(|k| {
                Box::new(FakeProvider::ready(k).with_log(log.clone())) as Box<dyn ComponentProvider>
            })
            .collect()
    }

    /// Unwrap the `Component` failure variant; the plan-shape mismatch variant
    /// has its own dedicated tests, so a `PlanMismatch` here is a test bug.
    fn expect_component(err: EnforcementStartError) -> (ComponentKind, EnforcementError) {
        match err {
            EnforcementStartError::Component { failed, reason, .. } => (failed, reason),
            other => panic!("expected a component failure, got {other:?}"),
        }
    }

    /// Build a fully-ready fake component directly, bypassing `start`. Used by
    /// the defensive `MissingComponent` test to construct a runtime whose owned
    /// set is deliberately incomplete — a state `start` refuses to produce.
    fn fake_ready_component(kind: ComponentKind) -> Box<dyn AcquiredComponent> {
        Box::new(FakeComponent {
            kind,
            ready: Arc::new(AtomicBool::new(true)),
            released: false,
            release_log: None,
            stop: None,
            thread: None,
        })
    }

    /// As [`fake_ready_component`] but records each release into `log`, so a
    /// direct-construction test can assert reverse-order teardown alongside a
    /// panicking sibling.
    fn fake_ready_component_logging(
        kind: ComponentKind,
        log: &ReleaseLog,
    ) -> Box<dyn AcquiredComponent> {
        Box::new(FakeComponent {
            kind,
            ready: Arc::new(AtomicBool::new(true)),
            released: false,
            release_log: Some(log.clone()),
            stop: None,
            thread: None,
        })
    }

    /// A component whose `release()` panics — but only AFTER recording itself
    /// and marking itself released, so it panics AT MOST ONCE. Its own `Drop`
    /// re-invokes `release()`, which then no-ops on the `released` flag; that is
    /// essential, because `release_reverse` drops each component right after
    /// catching its release panic, and a SECOND panic from that Drop (were it
    /// running while a Drop-driven sweep unwinds) would abort the process — the
    /// exact hazard the containment defends against. Modeling a buggy teardown
    /// while keeping destruction safe is what lets the test exercise the
    /// containment without a spurious abort.
    struct PanicOnRelease {
        kind: ComponentKind,
        release_log: ReleaseLog,
        released: bool,
    }
    impl AcquiredComponent for PanicOnRelease {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn is_ready(&self) -> bool {
            !self.released
        }
        fn release(&mut self) {
            if self.released {
                return; // idempotent: the panic fires at most once
            }
            // Record and mark released BEFORE panicking so the Drop-invoked
            // re-release is a safe no-op (see the type doc).
            self.released = true;
            self.release_log.record(self.kind);
            panic!("simulated teardown panic releasing {}", self.kind);
        }
    }
    impl Drop for PanicOnRelease {
        fn drop(&mut self) {
            self.release();
        }
    }

    fn fake_panicking_component(
        kind: ComponentKind,
        log: &ReleaseLog,
    ) -> Box<dyn AcquiredComponent> {
        Box::new(PanicOnRelease {
            kind,
            release_log: log.clone(),
            released: false,
        })
    }

    /// A provider that yields a ready component whose `release()` panics (see
    /// [`PanicOnRelease`]). Used by the startup-unwind test to prove a cleanup
    /// panic during `start`'s fail-before sweep does not mask the original
    /// acquisition failure.
    struct PanicOnReleaseProvider {
        kind: ComponentKind,
        release_log: ReleaseLog,
    }
    impl ComponentProvider for PanicOnReleaseProvider {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn acquire(self: Box<Self>) -> Result<Box<dyn AcquiredComponent>, EnforcementError> {
            Ok(fake_panicking_component(self.kind, &self.release_log))
        }
    }

    /// An ADVERSARIAL component whose `release()` records its attempt and then
    /// ALWAYS panics WITHOUT marking itself released, and whose `Drop`
    /// re-invokes `release()` — so it panics a SECOND time during destructor
    /// re-entry. Unlike [`PanicOnRelease`] (which guards on a `released` flag and
    /// panics at most once), this models a component that cannot be trusted to
    /// make its own `Drop` safe. `release_reverse`'s SECOND `catch_unwind`
    /// (around the explicit `drop` of the moved Box) is what keeps the
    /// retry-panic from escaping the sweep and aborting the process on a
    /// Drop-driven unwind. It records on EVERY call, so a test can observe TWO
    /// entries (the release panic and the Drop re-panic) and prove both were
    /// contained.
    struct AlwaysPanicOnRelease {
        kind: ComponentKind,
        release_log: ReleaseLog,
    }
    impl AcquiredComponent for AlwaysPanicOnRelease {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn is_ready(&self) -> bool {
            true
        }
        fn release(&mut self) {
            // record() takes and releases the lock BEFORE the panic, so the
            // ReleaseLog mutex is never poisoned; then ALWAYS panic without
            // marking released, so the Drop below re-enters and re-panics.
            self.release_log.record(self.kind);
            panic!("adversarial always-panic release {}", self.kind);
        }
    }
    impl Drop for AlwaysPanicOnRelease {
        fn drop(&mut self) {
            // Retry-and-re-panic with no `released` guard: contained by
            // release_reverse's second catch_unwind, never license to panic.
            self.release();
        }
    }

    struct AlwaysPanicOnReleaseProvider {
        kind: ComponentKind,
        release_log: ReleaseLog,
    }
    impl ComponentProvider for AlwaysPanicOnReleaseProvider {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn acquire(self: Box<Self>) -> Result<Box<dyn AcquiredComponent>, EnforcementError> {
            Ok(Box::new(AlwaysPanicOnRelease {
                kind: self.kind,
                release_log: self.release_log,
            }))
        }
    }

    // ---- successful ordering ------------------------------------------------

    #[test]
    fn start_acquires_all_required_components_in_order() {
        let log = ReleaseLog::default();
        let runtime = EnforcementRuntime::start(ready_plan(&log)).expect("all ready");
        assert_eq!(
            runtime.owned_kinds(),
            ComponentKind::REQUIRED_IN_ORDER.to_vec()
        );
        assert!(runtime.is_kernel_runtime_ready());
        assert_eq!(runtime.status(), EnforcementStatus::KernelRuntimeReady);
    }

    #[test]
    fn shutdown_releases_in_reverse_acquisition_order() {
        let log = ReleaseLog::default();
        let mut runtime = EnforcementRuntime::start(ready_plan(&log)).expect("all ready");
        runtime.shutdown();
        let mut expected = ComponentKind::REQUIRED_IN_ORDER.to_vec();
        expected.reverse();
        assert_eq!(log.order(), expected);
        // Post-shutdown the runtime is not enforcing and owns nothing.
        assert!(!runtime.is_kernel_runtime_ready());
        assert_eq!(
            runtime.status(),
            EnforcementStatus::NotReady {
                reason: NotReadyReason::ShuttingDown
            }
        );
        assert!(runtime.owned_kinds().is_empty());
    }

    #[test]
    fn shutdown_is_idempotent() {
        let log = ReleaseLog::default();
        let mut runtime = EnforcementRuntime::start(ready_plan(&log)).expect("all ready");
        runtime.shutdown();
        runtime.shutdown();
        runtime.shutdown();
        // Exactly one release per component despite repeated shutdowns.
        assert_eq!(log.order().len(), ComponentKind::REQUIRED_IN_ORDER.len());
    }

    #[test]
    fn drop_without_shutdown_still_releases_every_component() {
        let log = ReleaseLog::default();
        {
            let _runtime = EnforcementRuntime::start(ready_plan(&log)).expect("all ready");
            // No explicit shutdown; Drop must still tear everything down.
        }
        let mut expected = ComponentKind::REQUIRED_IN_ORDER.to_vec();
        expected.reverse();
        assert_eq!(log.order(), expected);
    }

    // ---- a panicking release is contained; the sweep still completes --------

    #[test]
    fn shutdown_containing_a_panicking_release_still_releases_all_predecessors_in_reverse() {
        // The last-acquired component (ManifestWatcher, released FIRST) panics
        // during release. Containment must catch that panic and continue, so
        // both predecessors still release, in reverse acquisition order.
        // Without the per-component catch_unwind the panic would unwind out of
        // shutdown() (and, on the Drop path, abort the process), leaking the two
        // predecessors' resources. NOTE: the caught panic prints an expected
        // "simulated teardown panic" line to stderr; the test still passes.
        let log = ReleaseLog::default();
        let mut runtime = EnforcementRuntime {
            components: vec![
                fake_ready_component_logging(ComponentKind::NftablesTable, &log),
                fake_ready_component_logging(ComponentKind::Nfqueue, &log),
                fake_panicking_component(ComponentKind::ManifestWatcher, &log),
            ],
            shutdown_done: false,
        };
        // Returns normally: no panic escapes the contained sweep.
        runtime.shutdown();
        // The panicking component recorded its release before panicking, and
        // both predecessors released after it despite the panic — full reverse
        // order, nothing skipped.
        assert_eq!(
            log.order(),
            vec![
                ComponentKind::ManifestWatcher,
                ComponentKind::Nfqueue,
                ComponentKind::NftablesTable
            ]
        );
        // The set was fully drained and the runtime reads as shut down.
        assert!(runtime.owned_kinds().is_empty());
        assert_eq!(
            runtime.status(),
            EnforcementStatus::NotReady {
                reason: NotReadyReason::ShuttingDown
            }
        );
    }

    #[test]
    fn cleanup_panic_during_startup_unwind_does_not_mask_the_original_failure() {
        // NftablesTable acquires ready but panics when released; Nfqueue then
        // fails to acquire, triggering start's fail-before reverse sweep that
        // releases NftablesTable — whose release panics. The returned error must
        // still be the ORIGINAL Nfqueue acquisition failure, not the cleanup
        // panic, and the panicking predecessor's release must still have run.
        let log = ReleaseLog::default();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(PanicOnReleaseProvider {
                kind: ComponentKind::NftablesTable,
                release_log: log.clone(),
            }),
            Box::new(FakeProvider::failing(
                ComponentKind::Nfqueue,
                EnforcementError::NotAvailableOnPlatform(ComponentKind::Nfqueue.as_str()),
            )),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher).with_log(log.clone())),
        ];
        let err = EnforcementRuntime::start(providers)
            .expect_err("Nfqueue acquisition fails; a cleanup panic must not mask it");
        let (failed, reason) = expect_component(err);
        // The original startup failure survives the contained cleanup panic.
        assert_eq!(failed, ComponentKind::Nfqueue);
        assert!(matches!(
            reason,
            EnforcementError::NotAvailableOnPlatform(_)
        ));
        // The panicking predecessor's release was still attempted (and, being
        // the only component acquired before the failure, is the only entry —
        // ManifestWatcher was never reached).
        assert_eq!(log.order(), vec![ComponentKind::NftablesTable]);
    }

    #[test]
    fn adversarial_always_panicking_release_and_drop_is_contained_during_startup_unwind() {
        // NftablesTable acquires ready and logs; Nfqueue is the ADVERSARIAL
        // component (always-panic release + retry-panic Drop, no `released`
        // guard) and acquires ready; ManifestWatcher then FAILS to acquire,
        // triggering start's fail-before reverse sweep over
        // [nftables, nfqueue-adversarial]. The sweep releases the adversarial
        // FIRST: its release() panics (contained by catch #1) and, when the Box
        // is dropped, its Drop re-invokes release() and re-panics (contained by
        // catch #2). Neither escapes, so the process does not abort AND the real
        // predecessor (nftables) STILL releases afterward. The returned error
        // must remain the ORIGINAL ManifestWatcher acquisition failure, not
        // either cleanup panic. Without the SECOND catch_unwind the Drop
        // re-panic would escape and, on a Drop-driven sweep during an unwind,
        // abort the process. NOTE: the two caught panics print expected
        // "adversarial always-panic" lines to stderr; the test still passes.
        let log = ReleaseLog::default();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable).with_log(log.clone())),
            Box::new(AlwaysPanicOnReleaseProvider {
                kind: ComponentKind::Nfqueue,
                release_log: log.clone(),
            }),
            Box::new(FakeProvider::failing(
                ComponentKind::ManifestWatcher,
                EnforcementError::AcquireFailed {
                    kind: ComponentKind::ManifestWatcher.as_str(),
                    detail: "watch init failed".into(),
                },
            )),
        ];
        let err = EnforcementRuntime::start(providers).expect_err(
            "ManifestWatcher acquisition fails; adversarial cleanup must not mask it or abort",
        );
        let (failed, reason) = expect_component(err);
        // The original startup failure survives BOTH contained cleanup panics.
        assert_eq!(failed, ComponentKind::ManifestWatcher);
        assert!(matches!(reason, EnforcementError::AcquireFailed { .. }));
        // Reverse-order sweep, both containments proven:
        //   - Nfqueue recorded TWICE (the release() panic AND the Drop
        //     re-panic, each caught by its own catch_unwind), and
        //   - NftablesTable released AFTER, so the sweep survived the
        //     adversarial's destructor re-entry to reach the real predecessor
        //     rather than aborting.
        assert_eq!(
            log.order(),
            vec![
                ComponentKind::Nfqueue,
                ComponentKind::Nfqueue,
                ComponentKind::NftablesTable
            ]
        );
    }

    // ---- fail-before per acquisition step -----------------------------------

    #[test]
    fn fail_before_at_first_step_acquires_and_releases_nothing() {
        let log = ReleaseLog::default();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::failing(
                ComponentKind::NftablesTable,
                EnforcementError::AcquireFailed {
                    kind: ComponentKind::NftablesTable.as_str(),
                    detail: "install failed".into(),
                },
            )),
            Box::new(FakeProvider::ready(ComponentKind::Nfqueue).with_log(log.clone())),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher).with_log(log.clone())),
        ];
        let err = EnforcementRuntime::start(providers).expect_err("must fail before");
        let (failed, _reason) = expect_component(err);
        assert_eq!(failed, ComponentKind::NftablesTable);
        // Nothing after the failing first step was acquired, so nothing was
        // released.
        assert!(log.order().is_empty());
    }

    #[test]
    fn fail_before_at_middle_step_releases_predecessor_in_reverse() {
        let log = ReleaseLog::default();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable).with_log(log.clone())),
            Box::new(FakeProvider::failing(
                ComponentKind::Nfqueue,
                EnforcementError::NotAvailableOnPlatform(ComponentKind::Nfqueue.as_str()),
            )),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher).with_log(log.clone())),
        ];
        let err = EnforcementRuntime::start(providers).expect_err("must fail before");
        let (failed, _reason) = expect_component(err);
        assert_eq!(failed, ComponentKind::Nfqueue);
        // Only the predecessor (nftables) was acquired; it is released.
        assert_eq!(log.order(), vec![ComponentKind::NftablesTable]);
    }

    #[test]
    fn fail_before_at_last_step_releases_all_predecessors_in_reverse() {
        let log = ReleaseLog::default();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable).with_log(log.clone())),
            Box::new(FakeProvider::ready(ComponentKind::Nfqueue).with_log(log.clone())),
            Box::new(FakeProvider::failing(
                ComponentKind::ManifestWatcher,
                EnforcementError::AcquireFailed {
                    kind: ComponentKind::ManifestWatcher.as_str(),
                    detail: "watch init failed".into(),
                },
            )),
        ];
        let err = EnforcementRuntime::start(providers).expect_err("must fail before");
        let (failed, _reason) = expect_component(err);
        assert_eq!(failed, ComponentKind::ManifestWatcher);
        // Reverse of acquisition: nfqueue released before nftables.
        assert_eq!(
            log.order(),
            vec![ComponentKind::Nfqueue, ComponentKind::NftablesTable]
        );
    }

    #[test]
    fn component_that_acquires_but_is_not_ready_is_a_fail_before() {
        let log = ReleaseLog::default();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable).with_log(log.clone())),
            Box::new(FakeProvider::not_ready(ComponentKind::Nfqueue).with_log(log.clone())),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher).with_log(log.clone())),
        ];
        let err = EnforcementRuntime::start(providers).expect_err("not-ready is fail-before");
        let (failed, reason) = expect_component(err);
        assert_eq!(failed, ComponentKind::Nfqueue);
        assert!(matches!(reason, EnforcementError::NotReadyAfterAcquire(_)));
        // The not-ready component AND its predecessor are both released, in
        // reverse order.
        assert_eq!(
            log.order(),
            vec![ComponentKind::Nfqueue, ComponentKind::NftablesTable]
        );
    }

    // ---- delivered-kind check (advertised kind is not the delivered one) ----

    #[test]
    fn provider_delivering_a_mismatched_kind_is_a_fail_before_and_unwinds() {
        let log = ReleaseLog::default();
        // The middle provider advertises Nfqueue (so the ordered-plan gate
        // passes) but hands back a ManifestWatcher-kind component. The
        // delivered-kind check must reject it, unwind the acquired predecessor
        // in reverse, and never construct a runtime (zero fake-green).
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable).with_log(log.clone())),
            Box::new(
                FakeProvider::wrong_kind(ComponentKind::Nfqueue, ComponentKind::ManifestWatcher)
                    .with_log(log.clone()),
            ),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher).with_log(log.clone())),
        ];
        let err = EnforcementRuntime::start(providers).expect_err("kind mismatch is fail-before");
        let (failed, reason) = expect_component(err);
        // Attributed to the advertised kind the plan expected at this step.
        assert_eq!(failed, ComponentKind::Nfqueue);
        match reason {
            EnforcementError::ComponentKindMismatch { expected, actual } => {
                assert_eq!(expected, ComponentKind::Nfqueue.as_str());
                assert_eq!(actual, ComponentKind::ManifestWatcher.as_str());
            }
            other => panic!("expected ComponentKindMismatch, got {other:?}"),
        }
        // Teardown order: the mismatched component (delivered kind
        // manifest_watcher) is released first, then the acquired predecessor
        // (nftables) — reverse acquisition order.
        assert_eq!(
            log.order(),
            vec![ComponentKind::ManifestWatcher, ComponentKind::NftablesTable]
        );
    }

    /// A provider whose self-reported `kind()` is NOT STABLE across calls:
    /// `preflight_kind` on the first call, `later_kind` on every later call,
    /// counting each call. It delivers a component of `delivered_kind`. If
    /// `start` ever re-read `provider.kind()` during acquisition, it would
    /// validate the delivered component against `later_kind` instead of the
    /// frozen `preflight_kind` — the exact divergence the freeze forecloses.
    struct StatefulKindProvider {
        preflight_kind: ComponentKind,
        later_kind: ComponentKind,
        delivered_kind: ComponentKind,
        kind_calls: Arc<AtomicUsize>,
    }
    impl ComponentProvider for StatefulKindProvider {
        fn kind(&self) -> ComponentKind {
            let n = self.kind_calls.fetch_add(1, Ordering::SeqCst);
            if n == 0 {
                self.preflight_kind
            } else {
                self.later_kind
            }
        }
        fn acquire(self: Box<Self>) -> Result<Box<dyn AcquiredComponent>, EnforcementError> {
            // Delivers a READY component of delivered_kind; the delivered-kind
            // check must reject it against the FROZEN preflight kind.
            Ok(Box::new(FakeComponent {
                kind: self.delivered_kind,
                ready: Arc::new(AtomicBool::new(true)),
                released: false,
                release_log: None,
                stop: None,
                thread: None,
            }))
        }
    }

    #[test]
    fn provider_kind_is_frozen_at_preflight_and_never_re_read_during_acquisition() {
        // The middle provider advertises Nfqueue at preflight (so the ordered
        // plan gate passes: [NftablesTable, Nfqueue, ManifestWatcher]) but would
        // report ManifestWatcher on any SECOND kind() call, and it delivers a
        // ManifestWatcher-kind component. Because the advertised kinds are
        // frozen from the preflight vector, acquisition validates the delivered
        // component against the frozen Nfqueue — catching the mismatch — and
        // never calls provider.kind() again, so the unstable later_kind is never
        // consulted. Under the pre-freeze code a second kind() read would have
        // returned ManifestWatcher, matched the delivered ManifestWatcher, and
        // silently admitted a component that diverges the owned set from
        // REQUIRED_IN_ORDER.
        let kind_calls = Arc::new(AtomicUsize::new(0));
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable)),
            Box::new(StatefulKindProvider {
                preflight_kind: ComponentKind::Nfqueue,
                later_kind: ComponentKind::ManifestWatcher,
                delivered_kind: ComponentKind::ManifestWatcher,
                kind_calls: Arc::clone(&kind_calls),
            }),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher)),
        ];
        let err = EnforcementRuntime::start(providers)
            .expect_err("a delivered component mismatching the frozen kind is rejected");
        let (failed, reason) = expect_component(err);
        // Attributed and validated against the FROZEN preflight kind (Nfqueue),
        // NOT the provider's later self-report (ManifestWatcher).
        assert_eq!(failed, ComponentKind::Nfqueue);
        match reason {
            EnforcementError::ComponentKindMismatch { expected, actual } => {
                assert_eq!(expected, ComponentKind::Nfqueue.as_str());
                assert_eq!(actual, ComponentKind::ManifestWatcher.as_str());
            }
            other => {
                panic!("expected ComponentKindMismatch against the frozen kind, got {other:?}")
            }
        }
        // Decisive assertion: provider.kind() was called EXACTLY ONCE (the
        // preflight read). A second call would have returned later_kind; its
        // absence proves acquisition never re-reads the provider's kind.
        assert_eq!(
            kind_calls.load(Ordering::SeqCst),
            1,
            "provider.kind() must be read exactly once (preflight), never re-read during acquisition"
        );
    }

    // ---- whole-set re-check: an earlier component dies during a later acquire

    #[test]
    fn earlier_component_lost_during_a_later_acquire_unwinds_the_whole_set() {
        let log = ReleaseLog::default();
        // nftables acquires ready; its readiness handle is shared so a later
        // provider can invalidate it. The manifest-watcher provider clears that
        // handle DURING its own acquire(), simulating a later kernel step
        // clobbering the earlier component's resource. Every per-step check
        // passed at the moment it ran, so only the whole-set re-check before Ok
        // can catch this — deterministically, no threads.
        let nftables = FakeProvider::ready(ComponentKind::NftablesTable).with_log(log.clone());
        let nftables_ready = nftables.ready_handle();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(nftables),
            Box::new(FakeProvider::ready(ComponentKind::Nfqueue).with_log(log.clone())),
            Box::new(
                FakeProvider::ready(ComponentKind::ManifestWatcher)
                    .with_log(log.clone())
                    .clearing_on_acquire(&nftables_ready),
            ),
        ];
        let err = EnforcementRuntime::start(providers)
            .expect_err("an earlier component lost during a later acquire is fail-before");
        let (failed, reason) = expect_component(err);
        // The earliest casualty is named, not the last-acquired component.
        assert_eq!(failed, ComponentKind::NftablesTable);
        assert!(matches!(reason, EnforcementError::NotReadyAfterAcquire(_)));
        // Full reverse-order unwind of the ENTIRE acquired set (zero fake-green:
        // no runtime escaped).
        assert_eq!(
            log.order(),
            vec![
                ComponentKind::ManifestWatcher,
                ComponentKind::Nfqueue,
                ComponentKind::NftablesTable
            ]
        );
    }

    // ---- plan shape is validated before anything is acquired ----------------

    #[test]
    fn start_rejects_a_misordered_plan_and_acquires_nothing() {
        let acquires = Arc::new(AtomicUsize::new(0));
        // REQUIRED order is [NftablesTable, Nfqueue, ManifestWatcher]; hand it
        // the reverse. Acquiring NFQUEUE before its nftables table is exactly
        // the ordering hazard the plan gate exists to reject.
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(
                FakeProvider::ready(ComponentKind::ManifestWatcher).counting_acquires(&acquires),
            ),
            Box::new(FakeProvider::ready(ComponentKind::Nfqueue).counting_acquires(&acquires)),
            Box::new(
                FakeProvider::ready(ComponentKind::NftablesTable).counting_acquires(&acquires),
            ),
        ];
        let err = EnforcementRuntime::start(providers).expect_err("misordered plan is rejected");
        match err {
            EnforcementStartError::PlanMismatch { expected, actual } => {
                assert_eq!(expected, ComponentKind::REQUIRED_IN_ORDER.to_vec());
                assert_eq!(
                    actual,
                    vec![
                        ComponentKind::ManifestWatcher,
                        ComponentKind::Nfqueue,
                        ComponentKind::NftablesTable
                    ]
                );
            }
            other => panic!("expected PlanMismatch, got {other:?}"),
        }
        assert_eq!(
            acquires.load(Ordering::SeqCst),
            0,
            "a misordered plan must acquire no provider"
        );
    }

    #[test]
    fn start_rejects_an_incomplete_plan_and_acquires_nothing() {
        let acquires = Arc::new(AtomicUsize::new(0));
        // ManifestWatcher missing: an incomplete set could otherwise acquire a
        // partial runtime that then reads as enforcing on the kinds present.
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(
                FakeProvider::ready(ComponentKind::NftablesTable).counting_acquires(&acquires),
            ),
            Box::new(FakeProvider::ready(ComponentKind::Nfqueue).counting_acquires(&acquires)),
        ];
        let err = EnforcementRuntime::start(providers).expect_err("incomplete plan is rejected");
        match err {
            EnforcementStartError::PlanMismatch { expected, actual } => {
                assert_eq!(expected, ComponentKind::REQUIRED_IN_ORDER.to_vec());
                assert_eq!(
                    actual,
                    vec![ComponentKind::NftablesTable, ComponentKind::Nfqueue]
                );
            }
            other => panic!("expected PlanMismatch, got {other:?}"),
        }
        assert_eq!(
            acquires.load(Ordering::SeqCst),
            0,
            "an incomplete plan must acquire no provider"
        );
    }

    #[test]
    fn start_rejects_a_plan_with_a_duplicate_component_and_acquires_nothing() {
        let acquires = Arc::new(AtomicUsize::new(0));
        // A duplicate NFQUEUE in place of the manifest watcher: right count,
        // wrong set. Exact equality catches it; a "contains all required" check
        // would not.
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(
                FakeProvider::ready(ComponentKind::NftablesTable).counting_acquires(&acquires),
            ),
            Box::new(FakeProvider::ready(ComponentKind::Nfqueue).counting_acquires(&acquires)),
            Box::new(FakeProvider::ready(ComponentKind::Nfqueue).counting_acquires(&acquires)),
        ];
        let err = EnforcementRuntime::start(providers).expect_err("duplicate plan is rejected");
        assert!(matches!(err, EnforcementStartError::PlanMismatch { .. }));
        assert_eq!(
            acquires.load(Ordering::SeqCst),
            0,
            "a wrong-set plan must acquire no provider"
        );
    }

    // ---- defensive MissingComponent status (start can no longer produce it) --

    #[test]
    fn status_names_a_missing_required_component_when_the_set_is_incomplete() {
        // `start` validates the plan, so a runtime reached through it can never
        // be missing a required kind. Construct an incomplete runtime directly
        // (test-only, same-module field access) to prove the defensive
        // `MissingComponent` arm still reads as not-enforcing rather than
        // falling through to `Enforcing`. This does NOT weaken the exact-plan
        // startup invariant: no production path can build this shape.
        let runtime = EnforcementRuntime {
            components: vec![
                fake_ready_component(ComponentKind::NftablesTable),
                fake_ready_component(ComponentKind::ManifestWatcher),
            ],
            shutdown_done: false,
        };
        assert_eq!(
            runtime.status(),
            EnforcementStatus::NotReady {
                reason: NotReadyReason::MissingComponent(ComponentKind::Nfqueue)
            }
        );
        assert!(!runtime.is_kernel_runtime_ready());
    }

    // ---- no detached thread outlives the owner ------------------------------

    #[test]
    fn owned_thread_is_joined_before_release_returns() {
        let provider = FakeProvider::with_thread(ComponentKind::Nfqueue);
        let alive = provider.thread_alive_handle();
        let mut component = Box::new(provider).acquire().expect("acquire with thread");
        assert!(alive.load(Ordering::SeqCst), "thread should be running");
        component.release();
        // The thread cleared `alive` only after its loop exited; if release
        // returned before the join, this would still be true.
        assert!(
            !alive.load(Ordering::SeqCst),
            "release must join the owned thread before returning"
        );
    }

    #[test]
    fn runtime_shutdown_joins_component_threads() {
        let provider = FakeProvider::with_thread(ComponentKind::Nfqueue);
        let alive = provider.thread_alive_handle();
        // Build the full required set with a live-thread nfqueue component.
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable)),
            Box::new(provider),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher)),
        ];
        let mut runtime = EnforcementRuntime::start(providers).expect("all ready");
        assert!(alive.load(Ordering::SeqCst));
        runtime.shutdown();
        assert!(
            !alive.load(Ordering::SeqCst),
            "no resource-owning thread may outlive the runtime owner"
        );
    }

    // ---- readiness gating of KernelRuntimeReady -----------------------------

    #[test]
    fn lost_component_drops_out_of_kernel_runtime_ready() {
        // Keep the nfqueue readiness handle so we can flip it after start.
        let nfqueue = FakeProvider::ready(ComponentKind::Nfqueue);
        let nfqueue_ready = nfqueue.ready_handle();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable)),
            Box::new(nfqueue),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher)),
        ];
        let runtime = EnforcementRuntime::start(providers).expect("all ready");
        assert!(runtime.is_kernel_runtime_ready());
        // Simulate the verdict thread dying / table clobbered.
        nfqueue_ready.store(false, Ordering::SeqCst);
        assert_eq!(
            runtime.status(),
            EnforcementStatus::NotReady {
                reason: NotReadyReason::ComponentLost(ComponentKind::Nfqueue)
            }
        );
        assert!(!runtime.is_kernel_runtime_ready());
    }

    // ---- daemon-state derivation --------------------------------------------

    #[test]
    fn derive_state_kernel_runtime_ready_only_when_runtime_fully_ready() {
        let log = ReleaseLog::default();
        let runtime = EnforcementRuntime::start(ready_plan(&log)).expect("all ready");
        // A fully-ready runtime derives KernelRuntimeReady, NEVER Enforcing:
        // this slice wraps no agent, so nothing is being enforced.
        assert_eq!(
            derive_daemon_state(DaemonRuntimeState::ControlPlaneOnly, Some(&runtime)),
            DaemonRuntimeState::KernelRuntimeReady
        );
        assert_ne!(
            derive_daemon_state(DaemonRuntimeState::ControlPlaneOnly, Some(&runtime)),
            DaemonRuntimeState::Enforcing,
            "kernel-runtime readiness must never be presented as enforcement"
        );
    }

    #[test]
    fn derive_state_no_runtime_is_control_plane_only() {
        assert_eq!(
            derive_daemon_state(DaemonRuntimeState::ControlPlaneOnly, None),
            DaemonRuntimeState::ControlPlaneOnly
        );
    }

    #[test]
    fn enforcement_status_none_reports_no_runtime() {
        // The shipped path in this slice owns no runtime; the status vocabulary
        // must name that explicitly rather than the reason being unreachable.
        assert_eq!(
            enforcement_status(None),
            EnforcementStatus::NotReady {
                reason: NotReadyReason::NoRuntime
            }
        );
    }

    #[test]
    fn enforcement_status_ready_runtime_is_kernel_runtime_ready() {
        let log = ReleaseLog::default();
        let runtime = EnforcementRuntime::start(ready_plan(&log)).expect("all ready");
        assert_eq!(
            enforcement_status(Some(&runtime)),
            EnforcementStatus::KernelRuntimeReady
        );
    }

    #[test]
    fn derive_state_lost_component_is_control_plane_only_not_enforcing() {
        let nfqueue = FakeProvider::ready(ComponentKind::Nfqueue);
        let nfqueue_ready = nfqueue.ready_handle();
        let providers: Vec<Box<dyn ComponentProvider>> = vec![
            Box::new(FakeProvider::ready(ComponentKind::NftablesTable)),
            Box::new(nfqueue),
            Box::new(FakeProvider::ready(ComponentKind::ManifestWatcher)),
        ];
        let runtime = EnforcementRuntime::start(providers).expect("all ready");
        nfqueue_ready.store(false, Ordering::SeqCst);
        assert_eq!(
            derive_daemon_state(DaemonRuntimeState::ControlPlaneOnly, Some(&runtime)),
            DaemonRuntimeState::ControlPlaneOnly
        );
    }

    #[test]
    fn derive_state_stopping_and_degraded_are_never_promoted_to_enforcing() {
        let log = ReleaseLog::default();
        let runtime = EnforcementRuntime::start(ready_plan(&log)).expect("all ready");
        // Even with a fully-ready runtime, a Stopping/Degraded lifecycle wins.
        assert_eq!(
            derive_daemon_state(DaemonRuntimeState::Stopping, Some(&runtime)),
            DaemonRuntimeState::Stopping
        );
        assert_eq!(
            derive_daemon_state(DaemonRuntimeState::Degraded, Some(&runtime)),
            DaemonRuntimeState::Degraded
        );
    }

    // The production Linux plan and its "fails-before on a host without a
    // drill-verified kernel path" behavior are tested in
    // `crate::runtime_providers` (non-Linux) and the cfg-gated Linux integration
    // test, since the plan now lives there.
}
