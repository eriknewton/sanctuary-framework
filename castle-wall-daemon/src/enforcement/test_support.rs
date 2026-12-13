// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    /// A component that is always ready and owns nothing to release.
    struct AlwaysReady(ComponentKind);
    impl AcquiredComponent for AlwaysReady {
        fn kind(&self) -> ComponentKind {
            self.0
        }
        fn is_ready(&self) -> bool {
            true
        }
        fn release(&mut self) {}
    }

    /// A component whose readiness is a shared, flippable atomic. Lets a
    /// supervision test simulate a component dying AFTER the runtime came up
    /// ready (verdict thread death, table clobbered, watcher exit) without a real
    /// kernel, by flipping the returned handle to `false`.
    struct Toggleable {
        kind: ComponentKind,
        ready: Arc<AtomicBool>,
    }
    impl AcquiredComponent for Toggleable {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn is_ready(&self) -> bool {
            self.ready.load(Ordering::SeqCst)
        }
        fn release(&mut self) {}
    }

    /// A component whose three-valued health is scriptable, recording which startup
    /// responder and which recovery attempt it received. This is what makes the
    /// reachability of each entry branch assertable without a kernel.
    struct ScriptedHealth {
        kind: ComponentKind,
        health: Arc<std::sync::Mutex<ComponentHealth>>,
        startup_lost_calls: Arc<AtomicUsize>,
        startup_indeterminate_calls: Arc<AtomicUsize>,
        post_ready_indeterminate_calls: Arc<AtomicUsize>,
        recovery_calls: Arc<AtomicUsize>,
        recovery_saw_shutdown: Arc<AtomicBool>,
    }
    impl AcquiredComponent for ScriptedHealth {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn is_ready(&self) -> bool {
            matches!(self.health(), ComponentHealth::Ready)
        }
        fn health(&self) -> ComponentHealth {
            *self.health.lock().expect("scripted health")
        }
        fn on_startup_lost(&self) {
            self.startup_lost_calls.fetch_add(1, Ordering::SeqCst);
        }
        fn on_startup_indeterminate(&self) {
            self.startup_indeterminate_calls
                .fetch_add(1, Ordering::SeqCst);
        }
        fn on_post_ready_indeterminate(&self) {
            self.post_ready_indeterminate_calls
                .fetch_add(1, Ordering::SeqCst);
        }
        fn attempt_post_ready_recovery(
            &self,
            shutting_down: &dyn Fn() -> bool,
        ) -> PostReadyRecoveryResult {
            // C2a1(a) site 6 (LINUX-STOP-LOSS-RACE-01): a stop never leaves a proven
            // loss without its one net attempt, so the FIRST call installs
            // regardless of `shutting_down`; only a later call under shutdown
            // (a retrying re-probe) returns NoInstall.
            let shutting_down = shutting_down();
            let call_number = self.recovery_calls.fetch_add(1, Ordering::SeqCst) + 1;
            if shutting_down {
                self.recovery_saw_shutdown.store(true, Ordering::SeqCst);
            }
            if shutting_down && call_number > 1 {
                PostReadyRecoveryResult::NoInstall
            } else {
                PostReadyRecoveryResult::InstallSucceeded
            }
        }
        fn release(&mut self) {}
    }

    struct ScriptedProvider {
        kind: ComponentKind,
        health: Arc<std::sync::Mutex<ComponentHealth>>,
        startup_lost_calls: Arc<AtomicUsize>,
        startup_indeterminate_calls: Arc<AtomicUsize>,
        post_ready_indeterminate_calls: Arc<AtomicUsize>,
        recovery_calls: Arc<AtomicUsize>,
        recovery_saw_shutdown: Arc<AtomicBool>,
    }
    impl ComponentProvider for ScriptedProvider {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn acquire(self: Box<Self>) -> Result<Box<dyn AcquiredComponent>, EnforcementError> {
            Ok(Box::new(ScriptedHealth {
                kind: self.kind,
                health: self.health,
                startup_lost_calls: self.startup_lost_calls,
                startup_indeterminate_calls: self.startup_indeterminate_calls,
                post_ready_indeterminate_calls: self.post_ready_indeterminate_calls,
                recovery_calls: self.recovery_calls,
                recovery_saw_shutdown: self.recovery_saw_shutdown,
            }))
        }
    }

    /// One counter set, shared with the component the provider yields.
    #[derive(Clone, Default)]
    struct ResponderCounters {
        startup_lost: Arc<AtomicUsize>,
        startup_indeterminate: Arc<AtomicUsize>,
        post_ready_indeterminate: Arc<AtomicUsize>,
        recovery: Arc<AtomicUsize>,
        recovery_saw_shutdown: Arc<AtomicBool>,
    }

    fn scripted_plan(
        nft_health: ComponentHealth,
        counters: &ResponderCounters,
    ) -> Vec<Box<dyn ComponentProvider>> {
        vec![
            Box::new(ScriptedProvider {
                kind: ComponentKind::NftablesTable,
                health: Arc::new(std::sync::Mutex::new(nft_health)),
                startup_lost_calls: Arc::clone(&counters.startup_lost),
                startup_indeterminate_calls: Arc::clone(&counters.startup_indeterminate),
                post_ready_indeterminate_calls: Arc::clone(&counters.post_ready_indeterminate),
                recovery_calls: Arc::clone(&counters.recovery),
                recovery_saw_shutdown: Arc::clone(&counters.recovery_saw_shutdown),
            }),
            Box::new(AlwaysReadyProvider(ComponentKind::Nfqueue)),
            Box::new(AlwaysReadyProvider(ComponentKind::ManifestWatcher)),
        ]
    }

    /// ITEM 10, consumer one: the runtime surface that both the WAL row and the signed
    /// report read. A failure-to-retry transition must be visible in it, so a row
    /// emitted after a failed install never claims an installed protection.
    #[test]
    fn the_safety_net_audit_state_follows_the_install_transition() {
        use crate::nftables::SafetyNetAuditState;

        struct StateHolder {
            kind: ComponentKind,
            state: Arc<std::sync::Mutex<Option<SafetyNetAuditState>>>,
        }
        impl AcquiredComponent for StateHolder {
            fn kind(&self) -> ComponentKind {
                self.kind
            }
            fn is_ready(&self) -> bool {
                true
            }
            fn safety_net_audit_state(&self) -> Option<SafetyNetAuditState> {
                self.state.lock().expect("state").clone()
            }
            fn release(&mut self) {}
        }
        struct HolderProvider {
            kind: ComponentKind,
            state: Arc<std::sync::Mutex<Option<SafetyNetAuditState>>>,
        }
        impl ComponentProvider for HolderProvider {
            fn kind(&self) -> ComponentKind {
                self.kind
            }
            fn acquire(self: Box<Self>) -> Result<Box<dyn AcquiredComponent>, EnforcementError> {
                Ok(Box::new(StateHolder {
                    kind: self.kind,
                    state: self.state,
                }))
            }
        }

        let state = Arc::new(std::sync::Mutex::new(None));
        let runtime = EnforcementRuntime::start(vec![
            Box::new(HolderProvider {
                kind: ComponentKind::NftablesTable,
                state: Arc::clone(&state),
            }),
            Box::new(AlwaysReadyProvider(ComponentKind::Nfqueue)),
            Box::new(AlwaysReadyProvider(ComponentKind::ManifestWatcher)),
        ])
        .expect("starts ready");

        // NOTHING ATTEMPTED yet: the surface says so rather than implying an install.
        assert_eq!(
            runtime.safety_net_audit_state(),
            SafetyNetAuditState::NotAttempted
        );

        // An install FAILED: the surface reports the failure, with the scope attempted.
        *state.lock().unwrap() = Some(SafetyNetAuditState::InstallFailed {
            attempted_scope: "v2-confined-identity".to_string(),
            error: "the safety net install failed and will be retried".to_string(),
        });
        let failed = runtime.safety_net_audit_state();
        assert_eq!(failed.tag(), "install_failed");
        assert_eq!(failed.to_json()["state"], "install_failed");
        assert_eq!(failed.to_json()["attempted_scope"], "v2-confined-identity");

        // THE RETRY takes: the surface flips to the installed predicate, with its
        // coverage limit stated on the same row.
        let set = crate::safety_net_uid::ConfinedUidSet::from_validated(vec![
            crate::safety_net_uid::validate_safety_net_uid(
                60123,
                crate::safety_net_uid::HostOverflowUid::from_value(65534),
            )
            .unwrap(),
        ])
        .unwrap();
        *state.lock().unwrap() = Some(SafetyNetAuditState::installed(
            &crate::nftables::SafetyNetScope::Identity(set),
            &crate::nftables::SafetyNetReason::Identity,
            crate::nftables::SafetyNetSources {
                journal: true,
                manifest: true,
                live_table: false,
            },
        ));
        let json = runtime.safety_net_audit_state().to_json();
        assert_eq!(json["state"], "installed");
        assert_eq!(json["shape"], "v2-confined-identity");
        assert_eq!(json["reason"], "identity");
        assert_eq!(json["deny_set_size"], 1);
        assert_eq!(json["deny_set_max"], crate::nftables::DENY_SET_MAX);
        assert_eq!(json["denied_uids"], serde_json::json!([60123]));
        assert_eq!(json["rules"].as_array().unwrap().len(), 3);
        assert_eq!(json["sources"]["journal"], true);
        assert_eq!(json["kernel_nd_accepted"].as_array().unwrap().len(), 3);
        assert_eq!(json["unattestable_packets"], "drop-except-kernel-nd");
        assert!(json["coverage"]
            .as_str()
            .unwrap()
            .contains("packet sockets"));
    }

    #[test]
    fn a_startup_lost_reading_runs_the_loss_responder_then_unwinds_with_typed_evidence() {
        let counters = ResponderCounters::default();
        let err = EnforcementRuntime::start(scripted_plan(ComponentHealth::Lost, &counters))
            .expect_err("a component that is not ready must not yield a runtime");
        // The responder ran exactly once, BEFORE the unwind, and the indeterminate
        // responder did not run at all.
        assert_eq!(counters.startup_lost.load(Ordering::SeqCst), 1);
        assert_eq!(counters.startup_indeterminate.load(Ordering::SeqCst), 0);
        // The error carries the TYPED evidence, so a caller can tell a completed
        // negative proof from a no-answer without parsing the message.
        match err {
            EnforcementStartError::Component {
                failed, evidence, ..
            } => {
                assert_eq!(failed, ComponentKind::NftablesTable);
                assert_eq!(
                    evidence,
                    Some(StartupReadiness::Lost {
                        kind: ComponentKind::NftablesTable
                    })
                );
            }
            other => panic!("expected a component failure, got {other:?}"),
        }
    }

    #[test]
    fn a_startup_indeterminate_reading_runs_only_the_indeterminate_responder() {
        let counters = ResponderCounters::default();
        let err =
            EnforcementRuntime::start(scripted_plan(ComponentHealth::ProbeUnavailable, &counters))
                .expect_err("an indeterminate reading withholds readiness");
        // Nothing may be installed on the absence of evidence, so the LOSS responder
        // must not run here.
        assert_eq!(counters.startup_lost.load(Ordering::SeqCst), 0);
        assert_eq!(counters.startup_indeterminate.load(Ordering::SeqCst), 1);
        match err {
            EnforcementStartError::Component { evidence, .. } => assert_eq!(
                evidence,
                Some(StartupReadiness::Indeterminate {
                    kind: ComponentKind::NftablesTable
                })
            ),
            other => panic!("expected a component failure, got {other:?}"),
        }
    }

    #[test]
    fn a_non_nft_component_loss_runs_no_responder_and_installs_nothing() {
        // Every component but the nftables table leaves the kernel egress gate intact
        // when it fails, so its loss keeps the existing path: unwind, refuse, and let the
        // preserved table be adopted on restart. Installing a net for it would replace a
        // healthy table, and firing the sweep hook would act on a loss that is not about
        // the table at all.
        let counters = ResponderCounters::default();
        let lost_health = Arc::new(std::sync::Mutex::new(ComponentHealth::Lost));
        let err = EnforcementRuntime::start(vec![
            Box::new(AlwaysReadyProvider(ComponentKind::NftablesTable)),
            Box::new(AlwaysReadyProvider(ComponentKind::Nfqueue)),
            Box::new(ScriptedProvider {
                kind: ComponentKind::ManifestWatcher,
                health: Arc::clone(&lost_health),
                startup_lost_calls: Arc::clone(&counters.startup_lost),
                startup_indeterminate_calls: Arc::clone(&counters.startup_indeterminate),
                post_ready_indeterminate_calls: Arc::clone(&counters.post_ready_indeterminate),
                recovery_calls: Arc::clone(&counters.recovery),
                recovery_saw_shutdown: Arc::clone(&counters.recovery_saw_shutdown),
            }),
        ])
        .expect_err("a lost component must not yield a runtime");

        // The failure is attributed to the manifest watcher, and its own responder is the
        // DEFAULT no-op, so nothing was installed and no hook fired.
        match err {
            EnforcementStartError::Component {
                failed, evidence, ..
            } => {
                assert_eq!(failed, ComponentKind::ManifestWatcher);
                assert_eq!(
                    evidence,
                    Some(StartupReadiness::Lost {
                        kind: ComponentKind::ManifestWatcher
                    })
                );
                // The reading is not the nftables component's, so it carries no
                // safety-net action.
                assert_eq!(
                    evidence.and_then(|e| e.nftables_kind()),
                    None,
                    "only the nftables component's reading carries a net action"
                );
            }
            other => panic!("expected a component failure, got {other:?}"),
        }
        // The scripted component counted its own responder calls; the DEFAULT trait
        // methods are what ran, so these stay zero.
        assert_eq!(counters.startup_lost.load(Ordering::SeqCst), 1);
        assert_eq!(counters.recovery.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_ready_startup_runs_no_responder_at_all() {
        let counters = ResponderCounters::default();
        let runtime = EnforcementRuntime::start(scripted_plan(ComponentHealth::Ready, &counters))
            .expect("a fully ready plan yields a runtime");
        assert_eq!(counters.startup_lost.load(Ordering::SeqCst), 0);
        assert_eq!(counters.startup_indeterminate.load(Ordering::SeqCst), 0);
        assert_eq!(
            runtime.status(),
            EnforcementStatus::KernelRuntimeReady,
            "a ready plan reports readiness"
        );
    }

    #[test]
    fn post_ready_recovery_is_driven_for_a_proven_loss_and_observes_the_shutdown_flag() {
        let counters = ResponderCounters::default();
        let health = Arc::new(std::sync::Mutex::new(ComponentHealth::Ready));
        let runtime = EnforcementRuntime::start(vec![
            Box::new(ScriptedProvider {
                kind: ComponentKind::NftablesTable,
                health: Arc::clone(&health),
                startup_lost_calls: Arc::clone(&counters.startup_lost),
                startup_indeterminate_calls: Arc::clone(&counters.startup_indeterminate),
                post_ready_indeterminate_calls: Arc::clone(&counters.post_ready_indeterminate),
                recovery_calls: Arc::clone(&counters.recovery),
                recovery_saw_shutdown: Arc::clone(&counters.recovery_saw_shutdown),
            }),
            Box::new(AlwaysReadyProvider(ComponentKind::Nfqueue)),
            Box::new(AlwaysReadyProvider(ComponentKind::ManifestWatcher)),
        ])
        .expect("starts ready");

        // READY: no recovery is driven, because there is nothing to re-arm.
        assert_eq!(
            runtime.attempt_post_ready_recovery(&|| false, false),
            PostReadyRecoveryResult::NoInstall
        );
        assert_eq!(counters.recovery.load(Ordering::SeqCst), 0);

        // INDETERMINATE: still no recovery. This reading is the absence of evidence,
        // so no kernel action may be taken from it.
        *health.lock().unwrap() = ComponentHealth::ProbeUnavailable;
        assert_eq!(
            runtime.attempt_post_ready_recovery(&|| false, false),
            PostReadyRecoveryResult::NoInstall
        );
        assert_eq!(counters.recovery.load(Ordering::SeqCst), 0);
        runtime.hook_post_ready_indeterminate();
        assert_eq!(counters.post_ready_indeterminate.load(Ordering::SeqCst), 0);

        // The terminal no-answer outcome reaches the hook only when the
        // supervisor explicitly takes its ordered hook-before-exit arm.
        *health.lock().unwrap() = ComponentHealth::Indeterminate;
        assert_eq!(
            runtime.status(),
            EnforcementStatus::NotReady {
                reason: NotReadyReason::HealthProbeIndeterminate,
            }
        );
        runtime.hook_post_ready_indeterminate();
        assert_eq!(counters.post_ready_indeterminate.load(Ordering::SeqCst), 1);
        assert_eq!(counters.recovery.load(Ordering::SeqCst), 0);

        // LOST, a completed negative proof, encountered WHILE ALREADY SHUTTING
        // DOWN. C2a1(a) (LINUX-STOP-LOSS-RACE-01, inverted contract): a stop
        // never leaves a proven loss without its one net attempt, so the FIRST
        // entry installs even under shutdown. Pre-fix this call returned
        // NoInstall; this assertion is the fail-before witness.
        *health.lock().unwrap() = ComponentHealth::Lost;
        assert_eq!(
            runtime.attempt_post_ready_recovery(&|| true, false),
            PostReadyRecoveryResult::InstallSucceeded,
            "a stop must not leave a proven loss without its one net attempt"
        );
        assert_eq!(counters.recovery.load(Ordering::SeqCst), 1);
        assert!(counters.recovery_saw_shutdown.load(Ordering::SeqCst));

        // A SECOND poll under shutdown, with the loss still outstanding, is the
        // gated retrying re-probe path: no second install, no readiness restore.
        assert_eq!(
            runtime.attempt_post_ready_recovery(&|| true, false),
            PostReadyRecoveryResult::NoInstall
        );
        assert_eq!(counters.recovery.load(Ordering::SeqCst), 2);

        // RECOVERING: an attempt is outstanding, and the controller IS re-entered. This
        // is what makes a failed install retry: the component keeps publishing
        // `Recovering`, and every supervisor tick brings it back here until the
        // resource is repaired or the unit is stopped.
        let before = counters.recovery.load(Ordering::SeqCst);
        *health.lock().unwrap() = ComponentHealth::Recovering;
        assert_eq!(
            runtime.attempt_post_ready_recovery(&|| false, false),
            PostReadyRecoveryResult::InstallSucceeded
        );
        assert_eq!(
            counters.recovery.load(Ordering::SeqCst),
            before + 1,
            "a recovering component must be re-driven so a failed install is retried"
        );

        // And `Recovering` withholds readiness without reporting the loss a
        // supervisor exits on.
        match runtime.status() {
            EnforcementStatus::NotReady {
                reason: NotReadyReason::SafetyNetRecovering(kind),
            } => assert_eq!(kind, ComponentKind::NftablesTable),
            other => panic!("expected the recovering reason, got {other:?}"),
        }

        // A later exhausted no-answer overrides Recovering and reaches the hook
        // consumer. The transient no-answer above never did.
        *health.lock().unwrap() = ComponentHealth::Indeterminate;
        assert_eq!(
            runtime.status(),
            EnforcementStatus::NotReady {
                reason: NotReadyReason::HealthProbeIndeterminate,
            }
        );
        runtime.hook_post_ready_indeterminate();
        assert_eq!(counters.post_ready_indeterminate.load(Ordering::SeqCst), 2);
    }

    struct AlwaysReadyProvider(ComponentKind);
    impl ComponentProvider for AlwaysReadyProvider {
        fn kind(&self) -> ComponentKind {
            self.0
        }
        fn acquire(self: Box<Self>) -> Result<Box<dyn AcquiredComponent>, EnforcementError> {
            Ok(Box::new(AlwaysReady(self.0)))
        }
    }

    /// A component that runs a one-shot probe closure the first time it is
    /// released. Lets a cross-subsystem test (the daemon drop-order test)
    /// observe daemon state at the instant enforcement tears down.
    struct ProbeOnRelease {
        kind: ComponentKind,
        probe: Option<Box<dyn FnOnce() + Send>>,
    }
    impl AcquiredComponent for ProbeOnRelease {
        fn kind(&self) -> ComponentKind {
            self.kind
        }
        fn is_ready(&self) -> bool {
            true
        }
        fn release(&mut self) {
            // Idempotent: the probe is taken on first release; later calls
            // (including the runtime's Drop after an explicit shutdown) no-op.
            if let Some(probe) = self.probe.take() {
                probe();
            }
        }
    }

    impl EnforcementRuntime {
        /// Build a runtime owning always-ready fakes of every required
        /// component. Lets `daemon.rs` tests drive the `KernelRuntimeReady`
        /// derivation end-to-end without a real kernel.
        pub(crate) fn all_ready_for_test() -> Self {
            let providers: Vec<Box<dyn ComponentProvider>> = ComponentKind::REQUIRED_IN_ORDER
                .into_iter()
                .map(|k| Box::new(AlwaysReadyProvider(k)) as Box<dyn ComponentProvider>)
                .collect();
            EnforcementRuntime::start(providers).expect("all fakes ready")
        }

        /// Build an all-ready runtime whose FIRST-released component (the
        /// last-acquired `ManifestWatcher`) runs `probe` when released. Because
        /// [`shutdown`](Self::shutdown) releases in reverse acquisition order,
        /// the probe fires at the very start of enforcement teardown, so a
        /// daemon test can prove enforcement tears down before the IPC control
        /// surface. The owned set stays exactly `REQUIRED_IN_ORDER`, in order.
        pub(crate) fn all_ready_with_release_probe(probe: Box<dyn FnOnce() + Send>) -> Self {
            let mut components: Vec<Box<dyn AcquiredComponent>> = ComponentKind::REQUIRED_IN_ORDER
                .into_iter()
                .map(|k| Box::new(AlwaysReady(k)) as Box<dyn AcquiredComponent>)
                .collect();
            let last = *ComponentKind::REQUIRED_IN_ORDER
                .last()
                .expect("REQUIRED_IN_ORDER is non-empty");
            *components
                .last_mut()
                .expect("REQUIRED_IN_ORDER is non-empty") = Box::new(ProbeOnRelease {
                kind: last,
                probe: Some(probe),
            });
            Self {
                components,
                shutdown_done: false,
            }
        }

        /// Build an all-ready runtime in which `target`'s readiness is a shared
        /// flippable atomic (all other required components are always-ready).
        /// Returns the runtime plus the toggle handle: flipping it to `false`
        /// simulates that one component dying after the runtime came up ready, so
        /// a supervision test can prove the daemon detects a verdict/table/watcher
        /// death and never keeps reporting a false active service. The owned set
        /// stays exactly `REQUIRED_IN_ORDER`, in order.
        pub(crate) fn all_ready_with_toggleable(target: ComponentKind) -> (Self, Arc<AtomicBool>) {
            let toggle = Arc::new(AtomicBool::new(true));
            let components: Vec<Box<dyn AcquiredComponent>> = ComponentKind::REQUIRED_IN_ORDER
                .into_iter()
                .map(|k| {
                    if k == target {
                        Box::new(Toggleable {
                            kind: k,
                            ready: Arc::clone(&toggle),
                        }) as Box<dyn AcquiredComponent>
                    } else {
                        Box::new(AlwaysReady(k)) as Box<dyn AcquiredComponent>
                    }
                })
                .collect();
            (
                Self {
                    components,
                    shutdown_done: false,
                },
                toggle,
            )
        }

        /// A ready runtime whose nft probe can later exhaust its no-answer
        /// budget, with a counter for the supervisor's ordered hook.
        pub(crate) fn all_ready_with_indeterminate_probe() -> (
            Self,
            Arc<std::sync::Mutex<ComponentHealth>>,
            Arc<AtomicUsize>,
        ) {
            let health = Arc::new(std::sync::Mutex::new(ComponentHealth::Ready));
            let hook_calls = Arc::new(AtomicUsize::new(0));
            let components: Vec<Box<dyn AcquiredComponent>> = ComponentKind::REQUIRED_IN_ORDER
                .into_iter()
                .map(|kind| {
                    if kind == ComponentKind::NftablesTable {
                        Box::new(ScriptedHealth {
                            kind,
                            health: Arc::clone(&health),
                            startup_lost_calls: Arc::new(AtomicUsize::new(0)),
                            startup_indeterminate_calls: Arc::new(AtomicUsize::new(0)),
                            post_ready_indeterminate_calls: Arc::clone(&hook_calls),
                            recovery_calls: Arc::new(AtomicUsize::new(0)),
                            recovery_saw_shutdown: Arc::new(AtomicBool::new(false)),
                        }) as Box<dyn AcquiredComponent>
                    } else {
                        Box::new(AlwaysReady(kind)) as Box<dyn AcquiredComponent>
                    }
                })
                .collect();
            (
                Self {
                    components,
                    shutdown_done: false,
                },
                health,
                hook_calls,
            )
        }
    }
}
