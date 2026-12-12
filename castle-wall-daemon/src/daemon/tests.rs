// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use crate::crypto::castle_wall_signing_key_id;
    use crate::policy::{DeniedReason, Verdict};
    use ed25519_dalek::SigningKey;
    use std::fs;
    use tempfile::TempDir;
    use test_support::fresh_config_in;

    #[derive(Clone, Copy)]
    enum AttemptSideEffect {
        None,
        Fatal,
        Shutdown,
        FatalAndShutdown,
    }

    struct InitialAttemptComponent {
        kind: crate::enforcement::ComponentKind,
        health: Arc<Mutex<crate::enforcement::ComponentHealth>>,
        attempts: Arc<AtomicUsize>,
        tag: Arc<Mutex<crate::nftables::SafetyNetAuditState>>,
        result: crate::enforcement::PostReadyRecoveryResult,
        post_health: crate::enforcement::ComponentHealth,
        side_effect: AttemptSideEffect,
        later_interval: bool,
        fatal: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
    }

    impl crate::enforcement::AcquiredComponent for InitialAttemptComponent {
        fn kind(&self) -> crate::enforcement::ComponentKind {
            self.kind
        }
        fn is_ready(&self) -> bool {
            self.health() == crate::enforcement::ComponentHealth::Ready
        }
        fn health(&self) -> crate::enforcement::ComponentHealth {
            *self.health.lock().unwrap()
        }
        fn safety_net_audit_state(&self) -> Option<crate::nftables::SafetyNetAuditState> {
            (self.kind == crate::enforcement::ComponentKind::NftablesTable)
                .then(|| self.tag.lock().unwrap().clone())
        }
        fn attempt_post_ready_recovery(
            &self,
            shutting_down: &dyn Fn() -> bool,
        ) -> crate::enforcement::PostReadyRecoveryResult {
            use crate::enforcement::{ComponentKind, PostReadyRecoveryResult as R};
            if self.kind != ComponentKind::NftablesTable {
                return R::NoInstall;
            }
            let shutting_down = shutting_down();
            let call = self.attempts.fetch_add(1, Ordering::SeqCst) + 1;
            // C2a1(a) site 6 (LINUX-STOP-LOSS-RACE-01, F6): shutdown gates only
            // a retry -- any call after the first, whatever that first call
            // did -- never the first entry for a proven loss. `call` counts
            // every invocation of this method, including an early return below
            // that performs no install attempt, so "the first call" (not "the
            // first substantive attempt") is the literally true description.
            if shutting_down && call > 1 {
                return R::NoInstall;
            }
            if self.later_interval && call == 1 {
                // Survive the real initial poll with a prior recovery observation.
                *self.health.lock().unwrap() = crate::enforcement::ComponentHealth::Recovering;
                return R::NoInstall;
            }
            if self.later_interval && call > 2 {
                // Bound a regression that forgets to terminalize the interval call.
                self.shutdown.store(true, Ordering::SeqCst);
                return R::NoInstall;
            }
            *self.health.lock().unwrap() = self.post_health;
            match self.result {
                R::InstallSucceeded => {
                    *self.tag.lock().unwrap() = crate::nftables::SafetyNetAuditState::Installed {
                        shape: "v1-host-wide",
                        reason: "unknown-history",
                        deny_set_size: 0,
                        deny_set_max: 1,
                        rules: vec![],
                        denied_uids: vec![],
                        sources: crate::nftables::SafetyNetSources {
                            journal: false,
                            manifest: false,
                            live_table: false,
                        },
                        kernel_nd_accepted: vec![],
                        unattestable_packets: "drop-except-kernel-nd",
                        coverage: "inet output hook",
                    }
                }
                R::InstallFailed => {
                    *self.tag.lock().unwrap() =
                        crate::nftables::SafetyNetAuditState::InstallFailed {
                            attempted_scope: "v1-host-wide".into(),
                            error: "injected failure".into(),
                        }
                }
                R::NoInstall | R::OwnedWallReady => {}
            }
            match self.side_effect {
                AttemptSideEffect::None => {}
                AttemptSideEffect::Fatal => self.fatal.store(true, Ordering::SeqCst),
                AttemptSideEffect::Shutdown => self.shutdown.store(true, Ordering::SeqCst),
                AttemptSideEffect::FatalAndShutdown => {
                    self.shutdown.store(true, Ordering::SeqCst);
                    self.fatal.store(true, Ordering::SeqCst);
                }
            }
            self.result
        }
        fn release(&mut self) {}
    }

    struct InitialAttemptProvider(InitialAttemptComponent);
    impl crate::enforcement::ComponentProvider for InitialAttemptProvider {
        fn kind(&self) -> crate::enforcement::ComponentKind {
            self.0.kind
        }
        fn acquire(
            self: Box<Self>,
        ) -> Result<
            Box<dyn crate::enforcement::AcquiredComponent>,
            crate::enforcement::EnforcementError,
        > {
            Ok(Box::new(self.0))
        }
    }

    fn install_initial_attempt_fixture(
        handle: &mut DaemonHandle,
        result: crate::enforcement::PostReadyRecoveryResult,
        post_health: crate::enforcement::ComponentHealth,
        side_effect: AttemptSideEffect,
        later_interval: bool,
    ) -> Arc<AtomicUsize> {
        use crate::enforcement::{ComponentHealth, ComponentKind};
        let attempts = Arc::new(AtomicUsize::new(0));
        let health = Arc::new(Mutex::new(ComponentHealth::Ready));
        let tag = Arc::new(Mutex::new(
            crate::nftables::SafetyNetAuditState::NotAttempted,
        ));
        let providers = ComponentKind::REQUIRED_IN_ORDER
            .iter()
            .copied()
            .map(|kind| {
                Box::new(InitialAttemptProvider(InitialAttemptComponent {
                    kind,
                    health: if kind == ComponentKind::NftablesTable {
                        Arc::clone(&health)
                    } else {
                        Arc::new(Mutex::new(ComponentHealth::Ready))
                    },
                    attempts: Arc::clone(&attempts),
                    tag: Arc::clone(&tag),
                    result,
                    post_health,
                    side_effect,
                    later_interval,
                    fatal: Arc::clone(&handle.fatal_control_path),
                    shutdown: Arc::clone(&handle.shutdown_flag),
                })) as Box<dyn crate::enforcement::ComponentProvider>
            })
            .collect();
        handle.set_enforcement_for_test(EnforcementRuntime::start(providers).unwrap());
        *health.lock().unwrap() = ComponentHealth::Lost;
        attempts
    }

    #[test]
    fn recovery_wal_rows_cover_every_install_and_only_one_throttle_transition() {
        use crate::enforcement::{
            ComponentKind, NotReadyReason, PostReadyRecoveryResult as Result,
        };
        use crate::nftables::SafetyNetAuditState as Tag;
        let recovering = RuntimeHealthState::Recovering(NotReadyReason::SafetyNetRecovering(
            ComponentKind::NftablesTable,
        ));
        let installed = Tag::Installed {
            shape: "v1-host-wide",
            reason: "unknown-history",
            deny_set_size: 0,
            deny_set_max: 1,
            rules: vec![],
            denied_uids: vec![],
            sources: crate::nftables::SafetyNetSources {
                journal: false,
                manifest: false,
                live_table: false,
            },
            kernel_nd_accepted: vec![],
            unattestable_packets: "drop-except-kernel-nd",
            coverage: "inet output hook",
        };
        let failed = Tag::InstallFailed {
            attempted_scope: "v1-host-wide".into(),
            error: "injected".into(),
        };
        assert_eq!(
            recovery_row_actions(
                RuntimeHealthState::Ready,
                Some(&Tag::NotAttempted),
                Some(&installed),
                Result::InstallSucceeded
            ),
            (true, false, true)
        );
        assert_eq!(
            recovery_row_actions(
                recovering,
                Some(&installed),
                Some(&Tag::Unverified),
                Result::NoInstall
            ),
            (false, true, false)
        );
        assert_eq!(
            recovery_row_actions(
                recovering,
                Some(&Tag::Unverified),
                Some(&Tag::Unverified),
                Result::NoInstall
            ),
            (false, false, false)
        );
        assert_eq!(
            recovery_row_actions(recovering, None, Some(&Tag::Unverified), Result::NoInstall),
            (false, true, false),
            "a genuinely absent prior tag is a transition to Unverified"
        );
        assert_eq!(
            recovery_row_actions(
                recovering,
                Some(&Tag::Unverified),
                Some(&failed),
                Result::InstallFailed
            ),
            (false, false, true)
        );
        assert_eq!(
            recovery_row_actions(
                recovering,
                Some(&failed),
                Some(&failed),
                Result::InstallFailed
            ),
            (false, false, true)
        );
    }

    /// U1 decision matrix (LINUX-STOP-LOSS-RACE-01): fatal x shutdown x
    /// {none, InstallSucceeded, InstallFailed}. Fatal always wins; a returned
    /// InstallSucceeded/InstallFailed with a Recovering observation outranks
    /// shutdown (C2a1(b)); a shutdown with no returned install yields
    /// ShutdownRequested only for a Ready or NoRuntime observation, and every
    /// other observation falls through to Continue (R1).
    #[test]
    fn u1_recovery_call_decision_matrix() {
        use crate::enforcement::{ComponentKind, NotReadyReason, PostReadyRecoveryResult as R};
        let recovering_reason = NotReadyReason::SafetyNetRecovering(ComponentKind::NftablesTable);
        let recovering = RuntimeHealthState::Recovering(recovering_reason);
        let ready = RuntimeHealthState::Ready;

        // Fatal outranks everything, in or out of shutdown, with or without a
        // returned install.
        for shutdown in [false, true] {
            for (observed, result) in [
                (ready, R::NoInstall),
                (recovering, R::InstallSucceeded),
                (recovering, R::InstallFailed),
            ] {
                assert_eq!(
                    recovery_call_decision(true, shutdown, observed, result),
                    RecoveryCallDecision::FatalControlPath,
                    "fatal must win regardless of shutdown={shutdown} or result={result:?}"
                );
            }
        }

        // Not fatal, not shutdown, no install returned: Continue.
        assert_eq!(
            recovery_call_decision(false, false, ready, R::NoInstall),
            RecoveryCallDecision::Continue
        );

        // Not fatal, shutdown, no install returned: ShutdownRequested.
        assert_eq!(
            recovery_call_decision(false, true, ready, R::NoInstall),
            RecoveryCallDecision::ShutdownRequested
        );

        // Not fatal, NOT shutdown, InstallSucceeded/InstallFailed with a
        // Recovering observation: RepairRequired (today's baseline behavior).
        for result in [R::InstallSucceeded, R::InstallFailed] {
            assert_eq!(
                recovery_call_decision(false, false, recovering, result),
                RecoveryCallDecision::RepairRequired {
                    reason: recovering_reason,
                    install_result: result,
                }
            );
        }

        // C2a1(b), the changed row: shutdown IS set, but a returned install with a
        // Recovering observation still outranks it and reports RepairRequired
        // rather than ShutdownRequested. Fails on dd2e5b06 (pre-fix returns
        // ShutdownRequested here).
        for result in [R::InstallSucceeded, R::InstallFailed] {
            assert_eq!(
                recovery_call_decision(false, true, recovering, result),
                RecoveryCallDecision::RepairRequired {
                    reason: recovering_reason,
                    install_result: result,
                },
                "an install result must outrank a bare shutdown flag"
            );
        }

        // R1 (LINUX-STOP-LOSS-RACE-01, Claude F1 case 4): a returned install
        // result WITHOUT a Recovering observation never wins the (b)
        // precedence (that precedence is keyed on the Recovering observation,
        // not merely on "some install result came back"); it is ALWAYS
        // Inconsistent -> FatalControlPath(75), in or out of shutdown. Before
        // the R1 fix, shutdown=true masked this protocol violation as a clean
        // ShutdownRequested exit-0; this assertion is that fail-before
        // witness (it fails on 75a779a1, which returns ShutdownRequested here).
        for shutdown in [false, true] {
            assert_eq!(
                recovery_call_decision(false, shutdown, ready, R::InstallSucceeded),
                RecoveryCallDecision::Inconsistent,
                "an install result without a Recovering observation must stay \
                 Inconsistent regardless of shutdown={shutdown}"
            );
        }

        // R1 case 1/2 (LINUX-STOP-LOSS-RACE-01, Claude F1 case 1 / Grok
        // finding 1, gate I4): a bare shutdown with NO returned install and an
        // observation that is NOT genuinely healthy must never read as a
        // clean stop. This is the A155 host-wide skip (Recovering published,
        // NoInstall returned) and the gated throttled-retry path (same
        // combination). Fails on 75a779a1, which returns ShutdownRequested
        // here (the bug both Claude F1 and Grok finding 1 report).
        assert_eq!(
            recovery_call_decision(false, true, recovering, R::NoInstall),
            RecoveryCallDecision::Continue,
            "an A155 host-wide skip or a throttled retry must not read as a clean stop"
        );

        // R1 case 3 (LINUX-STOP-LOSS-RACE-01, Claude F1 case 3): a proven Lost
        // with NO recovery call at all (e.g. AuditWalPoisoned, which never
        // reaches the runtime's recovery controller) must not read as a clean
        // stop either. Fails on 75a779a1 for the same reason as case 1/2.
        let lost = RuntimeHealthState::Lost(crate::enforcement::NotReadyReason::AuditWalPoisoned);
        assert_eq!(
            recovery_call_decision(false, true, lost, R::NoInstall),
            RecoveryCallDecision::Continue,
            "a proven loss with no recovery call must not read as a clean stop"
        );

        // The remaining not-genuinely-healthy observations, for completeness
        // (I7: enumerate every reachable combination, not just the named
        // examples).
        for observed in [
            RuntimeHealthState::Indeterminate,
            RuntimeHealthState::ProbeUnavailable,
        ] {
            assert_eq!(
                recovery_call_decision(false, true, observed, R::NoInstall),
                RecoveryCallDecision::Continue,
                "observed={observed:?} must not read as a clean stop under shutdown"
            );
        }
    }

    #[test]
    fn initial_poll_handles_attempt_precedence_protocol_and_audit_matrix() {
        run_attempt_precedence_protocol_and_audit_matrix(false);
    }

    #[test]
    fn later_interval_handles_attempt_precedence_protocol_and_audit_matrix() {
        run_attempt_precedence_protocol_and_audit_matrix(true);
    }

    fn run_attempt_precedence_protocol_and_audit_matrix(later_interval: bool) {
        use crate::enforcement::{
            ComponentHealth, ComponentKind, NotReadyReason, PostReadyRecoveryResult as R,
        };
        use crate::nftables::SafetyNetAuditState as Tag;

        #[derive(Clone, Copy, Debug)]
        enum Expected {
            Repair,
            Fatal,
            Shutdown,
        }
        let reason = NotReadyReason::SafetyNetRecovering(ComponentKind::NftablesTable);
        let cases = [
            (
                R::InstallSucceeded,
                ComponentHealth::Recovering,
                AttemptSideEffect::None,
                false,
                Expected::Repair,
            ),
            (
                R::InstallFailed,
                ComponentHealth::Recovering,
                AttemptSideEffect::None,
                false,
                Expected::Repair,
            ),
            (
                R::InstallFailed,
                ComponentHealth::Recovering,
                AttemptSideEffect::Fatal,
                false,
                Expected::Fatal,
            ),
            (
                R::InstallFailed,
                ComponentHealth::Recovering,
                AttemptSideEffect::FatalAndShutdown,
                false,
                Expected::Fatal,
            ),
            (
                // C2a1(b) (LINUX-STOP-LOSS-RACE-01): a returned InstallFailed with a
                // Recovering observation now outranks a shutdown flag that flips true
                // during this same call (row 4a in the design memo: InstallFailed
                // under shutdown still reports RepairRequired, not a clean exit).
                // Pre-fix this case expected Shutdown; that was the bug.
                R::InstallFailed,
                ComponentHealth::Recovering,
                AttemptSideEffect::Shutdown,
                false,
                Expected::Repair,
            ),
            (
                R::InstallSucceeded,
                ComponentHealth::Ready,
                AttemptSideEffect::None,
                false,
                Expected::Fatal,
            ),
            (
                R::InstallFailed,
                ComponentHealth::Recovering,
                AttemptSideEffect::None,
                true,
                Expected::Repair,
            ),
            (
                R::NoInstall,
                ComponentHealth::Ready,
                AttemptSideEffect::None,
                false,
                Expected::Shutdown,
            ),
            (
                R::OwnedWallReady,
                ComponentHealth::Ready,
                AttemptSideEffect::None,
                false,
                Expected::Shutdown,
            ),
        ];
        for (result, post_health, side_effect, fail_audit, expected) in cases {
            let dir = TempDir::new().unwrap();
            let (config, _) = fresh_config_in(&dir);
            let mut handle = boot(config).unwrap();
            let attempts = install_initial_attempt_fixture(
                &mut handle,
                result,
                post_health,
                side_effect,
                later_interval,
            );
            if fail_audit {
                let buffer = Arc::clone(&handle.audit_buffer);
                assert!(std::thread::spawn(move || {
                    let _guard = buffer.lock().unwrap();
                    panic!("inject recovery audit append failure");
                })
                .join()
                .is_err());
            }
            let view = Arc::clone(handle.runtime_health_view());
            let shutdown_after_ready = matches!(result, R::NoInstall | R::OwnedWallReady);
            if matches!(result, R::NoInstall | R::OwnedWallReady) {
                view.publish(RuntimeHealthState::Recovering(reason));
                view.publish_safety_net(Tag::Unverified);
            }
            let shutdown_waiter = if shutdown_after_ready {
                let shutdown = Arc::clone(&handle.shutdown_flag);
                let ready_view = Arc::clone(&view);
                Some(std::thread::spawn(move || {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    loop {
                        if ready_view.supervisor_snapshot().unwrap().0 == RuntimeHealthState::Ready
                        {
                            shutdown.store(true, Ordering::SeqCst);
                            break;
                        }
                        if Instant::now() >= deadline {
                            shutdown.store(true, Ordering::SeqCst);
                            panic!("initial READY was not published");
                        }
                        std::thread::yield_now();
                    }
                }))
            } else {
                None
            };
            let before = view.supervisor_snapshot().unwrap();
            let outcome = handle.supervise_until_shutdown(
                Duration::from_millis(1),
                if later_interval {
                    Duration::ZERO
                } else {
                    Duration::from_secs(60)
                },
            );
            if let Some(waiter) = shutdown_waiter {
                waiter.join().unwrap();
            }
            match expected {
                Expected::Repair => assert_eq!(
                    outcome,
                    SupervisionOutcome::RepairRequired {
                        reason,
                        install_result: result
                    }
                ),
                Expected::Fatal => assert_eq!(outcome, SupervisionOutcome::FatalControlPath),
                Expected::Shutdown => assert_eq!(outcome, SupervisionOutcome::ShutdownRequested),
            }
            assert_eq!(
                attempts.load(Ordering::SeqCst),
                if later_interval { 2 } else { 1 }
            );
            let rows = handle
                .decision_engine()
                .wal_writer()
                .unwrap()
                .lock()
                .unwrap()
                .snapshot_after(None, 32)
                .unwrap()
                .into_iter()
                .filter(|entry| {
                    entry.event_canonical_json.contains("kernel_runtime_lost")
                        && entry.event_canonical_json.contains("recovery=")
                })
                .map(|entry| {
                    serde_json::from_str::<serde_json::Value>(&entry.event_canonical_json).unwrap()
                })
                .collect::<Vec<_>>();
            assert_eq!(
                rows.len(),
                if matches!(expected, Expected::Repair) && !fail_audit {
                    1
                } else {
                    0
                }
            );
            if matches!(expected, Expected::Repair) && !fail_audit {
                assert!(rows[0]["detail"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("reason={reason:?}")));
                assert!(rows[0]["detail"]
                    .as_str()
                    .unwrap()
                    .contains(&format!("recovery={result:?}")));
                assert_eq!(
                    rows[0]["safety_net"]["state"].as_str(),
                    Some(if result == R::InstallSucceeded {
                        "installed"
                    } else {
                        "install_failed"
                    })
                );
            }
            if !matches!(result, R::NoInstall | R::OwnedWallReady) {
                assert_eq!(
                    view.supervisor_snapshot().unwrap(),
                    if later_interval {
                        (
                            RuntimeHealthState::Recovering(reason),
                            Some(Tag::NotAttempted),
                        )
                    } else {
                        before
                    },
                    "terminal result must not publish a same-turn READY or synthetic health state"
                );
            }
            if later_interval {
                let status = handle.live_status.snapshot();
                assert_eq!(
                    status.lifecycle_state,
                    if matches!(result, R::NoInstall | R::OwnedWallReady) {
                        "running"
                    } else {
                        "degraded"
                    }
                );
            }
            assert!(
                !handle.is_fatal_control_path_requested()
                    || matches!(
                        side_effect,
                        AttemptSideEffect::Fatal | AttemptSideEffect::FatalAndShutdown
                    )
            );
            let _ = handle.stop();
        }
    }

    /// U3 (LINUX-STOP-LOSS-RACE-01): shutdown already set BEFORE the loop even
    /// starts (site 1, the initial pre-loop call), with a proven Lost
    /// component. The daemon must still take the C2a1(b) RepairRequired
    /// precedence: install once and leave a recovery WAL row, never report a
    /// bare `ShutdownRequested` (exit 0) while the loss is unresolved. Fails
    /// on dd2e5b06 (pre-fix: shutdown wins outright, no install, no WAL row).
    #[test]
    fn u3_shutdown_set_before_loop_top_with_lost_component_repairs() {
        use crate::enforcement::PostReadyRecoveryResult as R;
        use crate::enforcement::{ComponentHealth, ComponentKind, NotReadyReason};

        let dir = TempDir::new().unwrap();
        let (config, _) = fresh_config_in(&dir);
        let mut handle = boot(config).unwrap();
        let attempts = install_initial_attempt_fixture(
            &mut handle,
            R::InstallSucceeded,
            ComponentHealth::Recovering,
            AttemptSideEffect::None,
            false,
        );
        // Shutdown is requested before supervision even begins its first poll.
        handle.request_stop();

        let outcome =
            handle.supervise_until_shutdown(Duration::from_millis(1), Duration::from_secs(60));

        let reason = NotReadyReason::SafetyNetRecovering(ComponentKind::NftablesTable);
        assert_eq!(
            outcome,
            SupervisionOutcome::RepairRequired {
                reason,
                install_result: R::InstallSucceeded,
            },
            "a shutdown set before the loop must not exit clean while a proven loss is unresolved"
        );
        assert_eq!(
            attempts.load(Ordering::SeqCst),
            1,
            "exactly one install attempt, even though shutdown was already requested"
        );

        let rows = handle
            .decision_engine()
            .wal_writer()
            .unwrap()
            .lock()
            .unwrap()
            .snapshot_after(None, 32)
            .unwrap()
            .into_iter()
            .filter(|entry| {
                entry.event_canonical_json.contains("kernel_runtime_lost")
                    && entry.event_canonical_json.contains("recovery=")
            })
            .count();
        assert_eq!(rows, 1, "the recovery attempt must leave a WAL row");

        let _ = handle.stop();
    }

    #[test]
    fn contended_prior_installed_tag_waits_then_records_one_unverified_row() {
        use crate::enforcement::{ComponentKind, NotReadyReason, PostReadyRecoveryResult};
        use crate::nftables::{SafetyNetAuditState as Tag, SafetyNetSources};
        use std::sync::mpsc;

        let dir = TempDir::new().unwrap();
        let (config, _) = fresh_config_in(&dir);
        let handle = boot(config).unwrap();
        let view = Arc::clone(handle.runtime_health_view());
        let reason = NotReadyReason::SafetyNetRecovering(ComponentKind::NftablesTable);
        let recovering = RuntimeHealthState::Recovering(reason);
        let installed = Tag::Installed {
            shape: "v1-host-wide",
            reason: "unknown-history",
            deny_set_size: 0,
            deny_set_max: 1,
            rules: vec![],
            denied_uids: vec![],
            sources: SafetyNetSources {
                journal: false,
                manifest: false,
                live_table: false,
            },
            kernel_nd_accepted: vec![],
            unattestable_packets: "drop-except-kernel-nd",
            coverage: "inet output hook",
        };
        view.publish(recovering);
        view.publish_safety_net(installed);

        let held = view.hold_safety_net_for_test();
        let (started_tx, started_rx) = mpsc::channel();
        let (snapshot_tx, snapshot_rx) = mpsc::channel();
        let reader = std::thread::spawn({
            let view = Arc::clone(&view);
            move || {
                started_tx.send(()).unwrap();
                snapshot_tx.send(view.supervisor_snapshot()).unwrap();
            }
        });
        started_rx.recv().unwrap();
        assert!(matches!(
            snapshot_rx.recv_timeout(Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        drop(held);
        let (prior_health, prior) = snapshot_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        reader.join().unwrap();
        assert_eq!(prior_health, recovering);
        assert_eq!(prior.as_ref().map(Tag::tag), Some("installed"));

        let current = Tag::Unverified;
        let first = recovery_row_actions(
            recovering,
            prior.as_ref(),
            Some(&current),
            PostReadyRecoveryResult::NoInstall,
        );
        assert_eq!(first, (false, true, false));
        view.publish_safety_net(current.clone());
        if first.1 {
            handle.append_runtime_loss_row(reason, None, Some(current.clone()));
        }
        let (_, next_prior) = view.supervisor_snapshot().unwrap();
        let second = recovery_row_actions(
            recovering,
            next_prior.as_ref(),
            Some(&current),
            PostReadyRecoveryResult::NoInstall,
        );
        assert_eq!(second, (false, false, false));
        if second.1 {
            handle.append_runtime_loss_row(reason, None, Some(current));
        }

        let engine = handle.decision_engine();
        let wal = engine.wal_writer().unwrap();
        let rows: Vec<serde_json::Value> = wal
            .lock()
            .unwrap()
            .snapshot_after(None, 32)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.event_canonical_json.contains("kernel_runtime_lost"))
            .map(|entry| serde_json::from_str(&entry.event_canonical_json).unwrap())
            .collect();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["safety_net"]["state"], "unverified");
    }

    #[test]
    fn contended_prior_health_waits_and_does_not_duplicate_unchanged_throttle_row() {
        use crate::enforcement::{ComponentKind, NotReadyReason, PostReadyRecoveryResult};
        use crate::nftables::SafetyNetAuditState as Tag;
        use std::sync::mpsc;

        let dir = TempDir::new().unwrap();
        let (config, _) = fresh_config_in(&dir);
        let handle = boot(config).unwrap();
        let view = Arc::clone(handle.runtime_health_view());
        let reason = NotReadyReason::SafetyNetRecovering(ComponentKind::NftablesTable);
        let recovering = RuntimeHealthState::Recovering(reason);
        view.publish(recovering);
        view.publish_safety_net(Tag::Unverified);

        let held = view.hold_health_for_test();
        let (started_tx, started_rx) = mpsc::channel();
        let (snapshot_tx, snapshot_rx) = mpsc::channel();
        let reader = std::thread::spawn({
            let view = Arc::clone(&view);
            move || {
                started_tx.send(()).unwrap();
                snapshot_tx.send(view.supervisor_snapshot()).unwrap();
            }
        });
        started_rx.recv().unwrap();
        assert!(matches!(
            snapshot_rx.recv_timeout(Duration::from_millis(20)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        drop(held);
        let (prior_health, prior_tag) = snapshot_rx
            .recv_timeout(Duration::from_secs(1))
            .unwrap()
            .unwrap();
        reader.join().unwrap();
        assert_eq!(prior_health, recovering);
        assert_eq!(prior_tag, Some(Tag::Unverified));
        let actions = recovery_row_actions(
            prior_health,
            prior_tag.as_ref(),
            Some(&Tag::Unverified),
            PostReadyRecoveryResult::NoInstall,
        );
        assert_eq!(actions, (false, false, false));
        let engine = handle.decision_engine();
        let wal = engine.wal_writer().unwrap();
        let rows = wal.lock().unwrap().snapshot_after(None, 32).unwrap();
        assert_eq!(
            rows.iter()
                .filter(|entry| entry.event_canonical_json.contains("kernel_runtime_lost"))
                .count(),
            0
        );
    }

    #[test]
    fn stale_published_recovering_is_history_not_a_new_loss_and_repairs_ready_status() {
        use crate::enforcement::{ComponentKind, NotReadyReason, PostReadyRecoveryResult};
        use crate::nftables::SafetyNetAuditState as Tag;

        let dir = TempDir::new().unwrap();
        let (config, _) = fresh_config_in(&dir);
        let handle = boot(config).unwrap();
        let view = handle.runtime_health_view();
        let reason = NotReadyReason::SafetyNetRecovering(ComponentKind::NftablesTable);
        let recovering = RuntimeHealthState::Recovering(reason);
        view.publish(recovering);
        view.publish_safety_net(Tag::Unverified);
        *view.hold_health_for_test() = Some((
            Instant::now()
                - crate::runtime_health::STATUS_FRESHNESS_WINDOW
                - Duration::from_secs(1),
            recovering,
        ));
        assert_eq!(
            view.read(crate::runtime_health::STATUS_FRESHNESS_WINDOW)
                .state,
            RuntimeHealthState::ProbeUnavailable
        );
        let (prior_health, prior_tag) = view.supervisor_snapshot().unwrap();
        assert_eq!(prior_health, recovering);
        assert_eq!(prior_tag, Some(Tag::Unverified));
        assert_eq!(
            recovery_row_actions(
                prior_health,
                prior_tag.as_ref(),
                Some(&Tag::Unverified),
                PostReadyRecoveryResult::NoInstall,
            ),
            (false, false, false),
            "an unchanged throttle does not create an initial WAL row after a pause"
        );

        handle
            .live_status
            .update(LifecyclePhase::Degraded, DaemonRuntimeState::Degraded);
        handle.reconcile_recovered_live_status(prior_health, RuntimeHealthState::Ready);
        let repaired = handle.live_status.snapshot();
        assert_eq!(repaired.lifecycle_state, "running");
        assert_eq!(repaired.runtime_state, "kernel_runtime_ready");
    }

    #[test]
    fn poisoned_prior_field_stops_supervision_without_inventing_absence() {
        for poison_health in [false, true] {
            let dir = TempDir::new().unwrap();
            let (config, _) = fresh_config_in(&dir);
            let handle = boot(config).unwrap();
            let view = Arc::clone(handle.runtime_health_view());
            assert!(std::thread::spawn(move || {
                if poison_health {
                    let _held = view.hold_health_for_test();
                    panic!("poison the test health mutex");
                } else {
                    let _held = view.hold_safety_net_for_test();
                    panic!("poison the test tag mutex");
                }
            })
            .join()
            .is_err());
            assert_eq!(
                handle.supervise_until_shutdown(Duration::ZERO, Duration::ZERO),
                SupervisionOutcome::FatalControlPath
            );
        }
    }

    #[test]
    fn boot_installs_handlers_and_emits_started_event() {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");
        // Boot emitted the daemon_started event before returning.
        let buffer = handle.audit_buffer.lock().unwrap();
        assert_eq!(buffer.len(), 1);
        let event = buffer.iter().next().unwrap();
        assert!(event.event_canonical_json.contains("\"daemon_started\""));
        assert!(event.event_canonical_json.contains("\"l1\""));
        drop(buffer);
        let report = handle.stop().expect("stop");
        assert!(report.uptime > Duration::ZERO);
    }

    #[test]
    fn composition_root_shares_one_decision_engine_and_manifest_store() {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");
        let ipc = handle.ipc_server.as_ref().expect("IPC server is live");
        assert!(
            Arc::ptr_eq(ipc.decision_engine(), &handle.decision_engine),
            "IPC and evaluation must share the exact DecisionEngine Arc"
        );
        let handle_store = handle.manifest_store().expect("store wired");
        let engine_store = handle
            .decision_engine
            .manifest_store()
            .expect("decision engine store wired");
        assert!(
            Arc::ptr_eq(handle_store, engine_store),
            "watcher/evaluation/IPC must reach the exact same ManifestStore Arc"
        );
        handle.stop().expect("stop");
    }

    #[test]
    fn boot_reports_control_plane_only_until_kernel_runtime_is_owned() {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");

        assert_eq!(handle.runtime_state(), DaemonRuntimeState::ControlPlaneOnly);
        assert!(
            !handle.is_enforcing(),
            "IPC and policy liveness must never be presented as kernel enforcement"
        );

        handle.stop().expect("stop");
    }

    #[test]
    fn runtime_state_reports_kernel_runtime_ready_but_never_enforcing() {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let mut handle = boot(config).expect("boot");

        // Baseline: no runtime owned -> control plane only, never enforcing.
        assert_eq!(handle.runtime_state(), DaemonRuntimeState::ControlPlaneOnly);
        assert!(!handle.is_enforcing());

        // Attach a fully-ready runtime: the derived state is KernelRuntimeReady,
        // NOT Enforcing. This slice wraps no agent, so a live kernel runtime is
        // ready-but-idle; is_enforcing() must stay false.
        handle.set_enforcement_for_test(EnforcementRuntime::all_ready_for_test());
        assert_eq!(
            handle.runtime_state(),
            DaemonRuntimeState::KernelRuntimeReady
        );
        assert!(
            !handle.is_enforcing(),
            "a ready kernel runtime with no wrapped agent must never read as enforcing"
        );

        // stop() tears the runtime down and reports Stopping.
        handle.stop().expect("stop");
    }

    /// What [`observe_ipc_liveness_at_enforcement_release`] captured. `_dir`
    /// keeps the temp directory alive for the caller's post-teardown
    /// socket-unlink assertion, so that assertion observes the daemon's unlink
    /// rather than the temp dir's own cleanup.
    struct ReleaseObservation {
        /// The IPC-owned accept-loop stop flag at the instant enforcement was
        /// released. `false` proves the control surface was still live.
        ipc_stopped_at_release: bool,
        /// Whether the IPC socket file existed at that same instant.
        socket_present_at_release: bool,
        /// A clone of the IPC stop flag, so the caller can assert it becomes
        /// `true` after teardown completes.
        ipc_stop_flag: Arc<AtomicBool>,
        socket_path: PathBuf,
        _dir: TempDir,
    }

    /// Boot a daemon, attach an all-ready enforcement runtime whose FIRST
    /// released component (the very start of enforcement teardown) runs a probe
    /// recording the IPC stop flag + socket existence at that instant, then run
    /// the supplied `teardown` (explicit `stop()` or implicit `Drop`). Shared by
    /// the stop() and Drop tests so the enforcement-before-IPC invariant is
    /// proven identically on BOTH routes through `teardown`.
    fn observe_ipc_liveness_at_enforcement_release(
        teardown: impl FnOnce(DaemonHandle),
    ) -> ReleaseObservation {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let socket_path = config.socket_path.clone();
        let mut handle = boot(config).expect("boot");
        assert!(socket_path.exists(), "IPC socket is bound after boot");

        let ipc_stop_flag = handle.ipc_stop_flag_for_test();
        assert!(
            !ipc_stop_flag.load(Ordering::SeqCst),
            "IPC stop flag is false while the daemon runs"
        );

        // The probe records IPC liveness (accept-loop stop flag still false)
        // and socket existence at the instant enforcement is released.
        let observed = Arc::new(Mutex::new(None::<(bool, bool)>));
        let cell = Arc::clone(&observed);
        let probe_flag = Arc::clone(&ipc_stop_flag);
        let probe_socket = socket_path.clone();
        handle.set_enforcement_for_test(EnforcementRuntime::all_ready_with_release_probe(
            Box::new(move || {
                *cell.lock().unwrap() =
                    Some((probe_flag.load(Ordering::SeqCst), probe_socket.exists()));
            }),
        ));

        teardown(handle);
        let (ipc_stopped_at_release, socket_present_at_release) = observed
            .lock()
            .unwrap()
            .expect("probe ran during enforcement release");
        ReleaseObservation {
            ipc_stopped_at_release,
            socket_present_at_release,
            ipc_stop_flag,
            socket_path,
            _dir: dir,
        }
    }

    #[test]
    fn drop_without_stop_tears_down_enforcement_before_ipc() {
        // The implicit Drop path must honor the enforcement-before-IPC ordering.
        // Rust would otherwise drop `ipc_server` (declared before `enforcement`)
        // first. The load-bearing assertion is the IPC-owned accept-loop stop
        // flag: at the instant enforcement releases it must still be `false`, so
        // the control surface the verdict thread reports to was provably live
        // throughout enforcement teardown. Socket existence is checked too but
        // is only corroborating — a lingering socket file could outlive a
        // stopped server, so socket existence ALONE is insufficient.
        let obs = observe_ipc_liveness_at_enforcement_release(drop);

        assert!(
            !obs.ipc_stopped_at_release,
            "IPC server must still be live (stop flag false) when enforcement releases"
        );
        assert!(
            obs.socket_present_at_release,
            "IPC socket must still exist when enforcement releases (corroborating)"
        );
        // After teardown the IPC server was stopped (flag set) and unlinked its
        // socket — proving IPC teardown ran, AFTER enforcement.
        assert!(
            obs.ipc_stop_flag.load(Ordering::SeqCst),
            "IPC stop flag must be set after teardown"
        );
        assert!(
            !obs.socket_path.exists(),
            "IPC teardown (socket unlink) must have run during Drop"
        );
    }

    #[test]
    fn explicit_stop_tears_down_enforcement_before_ipc() {
        // Same control-surface-liveness invariant as the Drop test, via the
        // EXPLICIT stop() route. Both funnel through the shared teardown() path;
        // proving it on stop() AND Drop guards the invariant against drift at
        // either entry point.
        let obs = observe_ipc_liveness_at_enforcement_release(|handle| {
            handle.stop().expect("stop");
        });

        assert!(
            !obs.ipc_stopped_at_release,
            "IPC server must still be live (stop flag false) when enforcement releases under stop()"
        );
        assert!(
            obs.socket_present_at_release,
            "IPC socket must still exist when enforcement releases under stop() (corroborating)"
        );
        assert!(
            obs.ipc_stop_flag.load(Ordering::SeqCst),
            "IPC stop flag must be set after stop()"
        );
        assert!(
            !obs.socket_path.exists(),
            "IPC teardown (socket unlink) must have run during stop()"
        );
    }

    #[test]
    fn kernel_runtime_health_reports_no_runtime_without_one() {
        // A control-plane-only boot holds no kernel runtime, so health reports
        // NoRuntime: a control-plane boot must never be a false supervision
        // failure, and must never be reported as a loss either.
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");
        assert_eq!(handle.runtime_state(), DaemonRuntimeState::ControlPlaneOnly);
        assert_eq!(
            handle.kernel_runtime_health(),
            RuntimeHealthState::NoRuntime
        );
        assert_eq!(
            handle
                .runtime_health_view()
                .supervisor_snapshot()
                .unwrap()
                .0,
            RuntimeHealthState::NoRuntime,
            "boot publishes history before a supervisor can take its first snapshot"
        );
        // Supervision on such a daemon ends only on shutdown request, never a
        // spurious loss.
        handle.request_stop();
        assert_eq!(
            handle.supervise_until_shutdown(Duration::from_millis(1), Duration::ZERO),
            SupervisionOutcome::ShutdownRequested
        );
        assert_eq!(
            handle
                .runtime_health_view()
                .supervisor_snapshot()
                .unwrap()
                .0,
            RuntimeHealthState::NoRuntime
        );
        handle.stop().expect("stop");
    }

    #[test]
    fn health_detects_verdict_table_or_watcher_death_after_ready() {
        use crate::enforcement::{ComponentKind, NotReadyReason};
        // For EACH required component, a runtime that came up ready and then lost
        // that component must (a) report the loss through kernel_runtime_health,
        // (b) stop reading as KernelRuntimeReady, and (c) never read as Enforcing
        // — no false active service.
        for target in [
            ComponentKind::NftablesTable,   // table clobbered
            ComponentKind::Nfqueue,         // verdict thread died
            ComponentKind::ManifestWatcher, // watcher thread exited
        ] {
            let dir = TempDir::new().unwrap();
            let (config, _signing) = fresh_config_in(&dir);
            let mut handle = boot(config).expect("boot");
            let (runtime, toggle) = EnforcementRuntime::all_ready_with_toggleable(target);
            handle.set_enforcement_for_test(runtime);

            // Came up ready: healthy, KernelRuntimeReady, not enforcing.
            assert_eq!(handle.kernel_runtime_health(), RuntimeHealthState::Ready);
            assert_eq!(
                handle.runtime_state(),
                DaemonRuntimeState::KernelRuntimeReady
            );
            assert!(!handle.is_enforcing());

            // The component dies.
            toggle.store(false, Ordering::SeqCst);

            // Loss is detected and attributed to the right component.
            assert_eq!(
                handle.kernel_runtime_health(),
                RuntimeHealthState::Lost(NotReadyReason::ComponentLost(target)),
                "loss of {target:?} must surface as a PROVEN ComponentLost, never as \
                 an indeterminate probe reading"
            );
            // No false active service: the daemon is control-plane-only, never
            // Enforcing, once a required component is lost.
            assert_eq!(
                handle.runtime_state(),
                DaemonRuntimeState::ControlPlaneOnly,
                "a lost {target:?} must drop the daemon to ControlPlaneOnly"
            );
            assert!(!handle.is_enforcing());

            handle.stop().expect("stop");
        }
    }

    #[test]
    fn supervise_durably_audits_each_kernel_runtime_loss_before_teardown() {
        use crate::enforcement::{ComponentKind, NotReadyReason};

        // Every post-ready capability loss must receive the same critical WAL
        // evidence before the caller begins teardown. health_interval 0 keeps
        // the deterministic fake check immediate.
        for target in [
            ComponentKind::NftablesTable,
            ComponentKind::Nfqueue,
            ComponentKind::ManifestWatcher,
        ] {
            let dir = TempDir::new().unwrap();
            let (config, _signing) = fresh_config_in(&dir);
            let mut handle = boot(config).expect("boot");
            let (runtime, toggle) = EnforcementRuntime::all_ready_with_toggleable(target);
            handle.set_enforcement_for_test(runtime);
            toggle.store(false, Ordering::SeqCst);

            let outcome = handle.supervise_until_shutdown(Duration::from_millis(1), Duration::ZERO);
            assert_eq!(
                outcome,
                SupervisionOutcome::KernelRuntimeLost(NotReadyReason::ComponentLost(target))
            );

            let engine = handle.decision_engine();
            let wal = engine.wal_writer().expect("boot wires the durable WAL");
            let entries = wal.lock().unwrap().snapshot_after(None, 20).unwrap();
            let loss = entries
                .iter()
                .find(|entry| entry.event_canonical_json.contains("kernel_runtime_lost"))
                .expect("runtime loss must be durably recorded before stop");
            assert!(loss.critical);
            assert!(loss
                .event_canonical_json
                .contains(&format!("ComponentLost({target:?})")));
            // ITEM 10, consumer two: the tagged `safety_net` state rides on the SAME row
            // as the loss reason, so a reader never infers the protection from the fact
            // that a loss happened. This fixture holds no nftables component that can
            // install one, so the honest value is `not_attempted` — and asserting that
            // is what proves the row does not claim an install it never made.
            let row: serde_json::Value =
                serde_json::from_str(&loss.event_canonical_json).expect("canonical WAL row");
            assert_eq!(row["safety_net"]["state"], "not_attempted");
            assert_eq!(row["detail"], format!("reason=ComponentLost({target:?})"));

            handle.stop().expect("stop");
        }
    }

    #[test]
    fn terminal_nft_indeterminate_runs_its_hook_before_supervision_exits() {
        use crate::enforcement::{ComponentHealth, ComponentKind, NotReadyReason};

        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let mut handle = boot(config).expect("boot");
        let (runtime, probe, hook_calls) = EnforcementRuntime::all_ready_with_indeterminate_probe();
        handle.set_enforcement_for_test(runtime);
        *probe.lock().unwrap() = ComponentHealth::Recovering;
        assert_eq!(
            handle.kernel_runtime_health(),
            RuntimeHealthState::Recovering(NotReadyReason::SafetyNetRecovering(
                ComponentKind::NftablesTable
            )),
            "a transient no-answer during recovery stays on the Recovering consumer path"
        );
        assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
        *probe.lock().unwrap() = ComponentHealth::Indeterminate;

        assert_eq!(
            handle.kernel_runtime_health(),
            RuntimeHealthState::Indeterminate,
            "terminal indeterminate overrides Recovering before the exit arm"
        );

        assert_eq!(
            handle.supervise_until_shutdown(Duration::ZERO, Duration::ZERO),
            SupervisionOutcome::KernelRuntimeLost(NotReadyReason::HealthProbeIndeterminate)
        );
        assert_eq!(hook_calls.load(Ordering::SeqCst), 1);
        handle.stop().expect("stop");
    }

    #[test]
    fn a_recovery_audit_preserves_the_published_recovering_state() {
        use crate::enforcement::{ComponentKind, NotReadyReason};

        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");
        let reason = NotReadyReason::SafetyNetRecovering(ComponentKind::NftablesTable);
        handle.record_runtime_loss(reason, true);
        assert_eq!(
            handle
                .runtime_health
                .read(crate::runtime_health::STATUS_FRESHNESS_WINDOW)
                .state,
            RuntimeHealthState::Recovering(reason)
        );
        handle.stop().expect("stop");
    }

    #[test]
    fn poisoned_wal_is_a_proven_runtime_loss_and_supervision_returns_bounded() {
        use crate::audit::WalFaultPoint;
        use crate::enforcement::NotReadyReason;

        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let mut handle = boot(config).expect("boot");
        handle.set_enforcement_for_test(EnforcementRuntime::all_ready_for_test());
        let wal = handle
            .decision_engine()
            .wal_writer()
            .expect("boot wires WAL")
            .clone();
        let fault = wal.lock().unwrap().fault_injection_handle();
        *fault.lock().unwrap() = Some(WalFaultPoint::AppendSyncFailure);
        assert!(matches!(
            wal.lock()
                .unwrap()
                .append_critical("{\"operation\":\"poison\"}"),
            Err(crate::audit::WalError::Poisoned { .. })
        ));

        assert_eq!(
            handle.kernel_runtime_health(),
            RuntimeHealthState::Lost(NotReadyReason::AuditWalPoisoned)
        );
        let started = Instant::now();
        assert_eq!(
            handle.supervise_until_shutdown(Duration::ZERO, Duration::ZERO),
            SupervisionOutcome::KernelRuntimeLost(NotReadyReason::AuditWalPoisoned)
        );
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "a poisoned WAL must not block the fail-stop route"
        );
        handle.stop().expect("stop");
    }

    #[test]
    fn supervisor_reaches_fail_stop_when_a_wal_owner_never_returns() {
        use crate::enforcement::NotReadyReason;

        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let mut handle = boot(config).expect("boot");
        handle.set_enforcement_for_test(EnforcementRuntime::all_ready_for_test());
        let wal = handle
            .decision_engine()
            .wal_writer()
            .expect("boot wires WAL")
            .clone();
        let never_returning_owner = wal.lock().unwrap();

        let started = Instant::now();
        assert_eq!(
            handle.supervise_until_shutdown(Duration::ZERO, Duration::ZERO),
            SupervisionOutcome::KernelRuntimeLost(NotReadyReason::HealthProbeUnavailable)
        );
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "supervision and failure reporting must not block on a stuck WAL owner"
        );
        handle
            .stop()
            .expect("ordered teardown must also complete while the stale WAL owner remains");
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "fatal-loss supervision plus teardown must reach the nonzero-exit boundary"
        );
        drop(never_returning_owner);
    }

    #[test]
    fn supervise_returns_shutdown_requested_on_request_stop() {
        // A ready runtime that stays healthy: supervise ends only when a stop is
        // requested, and reports ShutdownRequested (the clean exit path).
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let mut handle = boot(config).expect("boot");
        handle.set_enforcement_for_test(EnforcementRuntime::all_ready_for_test());
        handle.request_stop();
        assert_eq!(
            handle.supervise_until_shutdown(Duration::from_millis(1), Duration::ZERO),
            SupervisionOutcome::ShutdownRequested
        );
        handle.stop().expect("stop");
    }

    /// Moved from `main.rs` with `supervision_exit_status` itself (v2 §8 G2): the
    /// one mapping lives beside `SupervisionOutcome`, where the stop guard's
    /// decided-code cell is written.
    #[test]
    fn supervision_exit_status_preserves_repair_and_shutdown_matrix() {
        use crate::enforcement::{ComponentKind, NotReadyReason, PostReadyRecoveryResult};
        let reason = NotReadyReason::SafetyNetRecovering(ComponentKind::NftablesTable);
        let repair = SupervisionOutcome::RepairRequired {
            reason,
            install_result: PostReadyRecoveryResult::InstallSucceeded,
        };
        assert_eq!(supervision_exit_status(&repair, true), 78);
        assert_eq!(supervision_exit_status(&repair, false), 78);
        assert_eq!(
            supervision_exit_status(&SupervisionOutcome::ShutdownRequested, true),
            0
        );
        assert_eq!(
            supervision_exit_status(&SupervisionOutcome::ShutdownRequested, false),
            75
        );
        assert_eq!(
            supervision_exit_status(&SupervisionOutcome::FatalControlPath, true),
            75
        );
        assert_eq!(
            supervision_exit_status(&SupervisionOutcome::FatalControlPath, false),
            75
        );
        let lost = SupervisionOutcome::KernelRuntimeLost(reason);
        assert_eq!(supervision_exit_status(&lost, true), 75);
        assert_eq!(supervision_exit_status(&lost, false), 75);
    }

    #[test]
    fn fatal_control_path_wins_over_simultaneous_ordinary_shutdown() {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");

        // This is the exact pair the post-commit IPC withdrawal path publishes.
        // Fatal must be observed first even if both writes complete before the
        // supervisor is scheduled.
        handle.fatal_control_path.store(true, Ordering::SeqCst);
        test_support::request_shutdown(&handle.shutdown_flag);
        assert_eq!(
            handle.supervise_until_shutdown(Duration::ZERO, Duration::ZERO),
            SupervisionOutcome::FatalControlPath
        );
        handle.stop().expect("ordered fatal teardown");
    }

    #[test]
    fn poisoned_state_lock_never_reads_as_enforcing() {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let mut handle = boot(config).expect("boot");
        // Even with a fully-ready runtime attached, a poisoned lifecycle lock
        // must degrade rather than promote to Enforcing.
        handle.set_enforcement_for_test(EnforcementRuntime::all_ready_for_test());

        let state_lock = Arc::clone(&handle.runtime_state);
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = state_lock.lock().unwrap();
            panic!("poison the lifecycle lock");
        }));
        assert!(state_lock.is_poisoned(), "lock should be poisoned");

        // Derivation sees Degraded (poison fallback) and refuses to promote it.
        assert_ne!(handle.runtime_state(), DaemonRuntimeState::Enforcing);
        assert_eq!(handle.runtime_state(), DaemonRuntimeState::Degraded);
        assert!(!handle.is_enforcing());

        // The poisoned lock also blocks a clean stop()'s state write, but stop
        // must still tear down without panicking.
        let _ = handle.stop();
    }

    #[test]
    fn decision_engine_is_shareable_without_daemon_lifecycle_ownership() {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");
        let engine = handle.decision_engine();
        let baseline_ring = handle.audit_buffer.lock().unwrap().len();

        let outcome = engine
            .evaluate_attempt(&req_for(Some("unlisted.example"), 443))
            .expect("evaluate through shared engine");
        assert!(matches!(
            outcome.evidence,
            crate::decision::OutcomeEvidence::Unattributed
        ));
        assert!(matches!(
            outcome.verdict(),
            Verdict::Deny {
                reason: DeniedReason::DefaultDeny
            }
        ));
        assert_eq!(handle.audit_buffer.lock().unwrap().len(), baseline_ring);

        drop(engine);
        handle.stop().expect("stop");
    }

    #[test]
    fn boot_refuses_with_missing_pinned_key() {
        use crate::failure::default_disposition;
        let dir = TempDir::new().unwrap();
        let (mut config, _signing) = fresh_config_in(&dir);
        config.pinned_public_key_path = dir.path().join("does-not-exist");
        let err = match boot(config) {
            Ok(_handle) => panic!("boot should have refused with missing pinned key"),
            Err(err) => err,
        };
        assert!(matches!(err, DaemonError::PinnedKeyLoad(_)));
        let mode = mode_for_error(&err);
        assert!(matches!(
            default_disposition(mode),
            FailureDisposition::RefuseToStart { .. }
        ));
    }

    #[test]
    fn boot_manifest_verify_stderr_line_matches_confined_posture() {
        let confined = ManifestStoreError::BootConfinedScopeRefusal {
            source_message: "rule rule-new scope.agent_ids entry".to_string(),
            agent_uid: 60_123,
            ceiling: 500,
            gate_uid: None,
        };
        let confined_line = boot_manifest_verify_stderr_line(&confined);
        assert!(confined_line.contains("deny-by-default for the confined agent uid"));
        assert!(confined_line.contains("rule rule-new"));
        assert!(!confined_line.contains("with NO policy"));

        let unconfined = ManifestStoreError::GenerationRollback {
            candidate: 1,
            high_water: 1,
        };
        let unconfined_line = boot_manifest_verify_stderr_line(&unconfined);
        assert!(unconfined_line.contains("running with NO policy"));
        assert!(!unconfined_line.contains("confined agent uid"));
    }

    #[test]
    fn refuse_to_start_message_renders_known_keys() {
        let f1 = FailureDisposition::RefuseToStart {
            operator_message_key: "F-1",
        };
        let msg = refuse_to_start_message(&f1, "nft missing");
        assert!(msg.contains("F-1"));
        assert!(msg.contains("nftables"));
        assert!(msg.contains("nft missing"));

        let f4 = FailureDisposition::RefuseToStart {
            operator_message_key: "F-4",
        };
        let msg = refuse_to_start_message(&f4, "bad sig");
        assert!(msg.contains("F-4"));
        assert!(msg.contains("allowlist"));
        assert!(msg.contains("bad sig"));
    }

    // ----- kernel-runtime activation fail-before classification --------------
    //
    // These are DETERMINISTIC and platform-independent: on the dev host a real
    // acquisition never fails-for-real (the providers return
    // NotAvailableOnPlatform), so the fail-before decision is proven by driving
    // the pure `classify_activation` over constructed `EnforcementStartError`s.
    // The end-to-end Linux boot fail-before is proven by
    // `tests/integration_linux_runtime_activation.rs`.

    #[test]
    fn classify_activation_treats_no_kernel_adapter_as_nonfatal() {
        use crate::enforcement::{ComponentKind, EnforcementError, EnforcementStartError};
        // The single non-fatal miss: a host with no kernel adapter (macOS dev,
        // non-Linux CI). Must classify as UnsupportedPlatform so the daemon
        // stays control-plane-only WITHOUT pretending enforcement is available.
        let err = EnforcementStartError::Component {
            failed: ComponentKind::NftablesTable,
            evidence: None,
            reason: EnforcementError::NotAvailableOnPlatform(ComponentKind::NftablesTable.as_str()),
        };
        assert!(matches!(
            classify_activation(Err(err)),
            KernelRuntimeActivation::UnsupportedPlatform
        ));
    }

    #[test]
    fn classify_activation_treats_real_acquisition_failures_as_fatal() {
        use crate::enforcement::{ComponentKind, EnforcementError, EnforcementStartError};
        // Every genuine acquisition/readiness failure on a platform that SHOULD
        // enforce must be FATAL — a foreign pre-existing table, a host-lock
        // conflict, an nft verify failure, an NFQUEUE/watcher bind failure — so
        // the daemon fails-before instead of running live-but-non-enforcing.
        let fatal_reasons = [
            EnforcementError::AcquireFailed {
                kind: ComponentKind::NftablesTable.as_str(),
                detail: "a sanctuary-castle nftables table already exists".to_string(),
            },
            EnforcementError::AcquireFailed {
                kind: ComponentKind::Nfqueue.as_str(),
                detail: "NFQUEUE bind failed".to_string(),
            },
            EnforcementError::NotReadyAfterAcquire(ComponentKind::ManifestWatcher.as_str()),
            EnforcementError::ComponentKindMismatch {
                expected: ComponentKind::Nfqueue.as_str(),
                actual: ComponentKind::NftablesTable.as_str(),
            },
        ];
        for reason in fatal_reasons {
            let err = EnforcementStartError::Component {
                failed: ComponentKind::NftablesTable,
                evidence: None,
                reason,
            };
            assert!(
                matches!(
                    classify_activation(Err(err)),
                    KernelRuntimeActivation::Failed(_)
                ),
                "a real acquisition/readiness failure on a supported platform must be fatal"
            );
        }
        // A plan-shape mismatch (never on the happy path) is a fatal defect too.
        let mismatch = EnforcementStartError::PlanMismatch {
            expected: ComponentKind::REQUIRED_IN_ORDER.to_vec(),
            actual: vec![],
        };
        assert!(matches!(
            classify_activation(Err(mismatch)),
            KernelRuntimeActivation::Failed(_)
        ));
    }

    #[test]
    fn classify_activation_passes_a_ready_runtime_through() {
        // A fully-ready runtime classifies as Activated and stays ready.
        match classify_activation(Ok(EnforcementRuntime::all_ready_for_test())) {
            KernelRuntimeActivation::Activated(runtime) => {
                assert!(runtime.is_kernel_runtime_ready());
            }
            other => panic!("expected Activated, got {other:?}"),
        }
    }

    // ----- readiness delivery: fatal on a configured-socket send failure -----

    #[test]
    fn deliver_readiness_is_fatal_when_a_configured_socket_send_fails() {
        // Runtime ready + a CONFIGURED NOTIFY_SOCKET whose send fails (path has no
        // bound listener) must NOT leave a false-started process: fail closed so
        // main exits nonzero and systemd restarts.
        let dir = TempDir::new().unwrap();
        let unbound = dir.path().join("no-listener.sock");
        let mut beacon = crate::systemd_notify::ReadyBeacon::for_socket(Some(unbound));
        let out = deliver_readiness(true, true, &mut beacon);
        assert!(
            matches!(out, Err(DaemonError::ReadinessNotify(_))),
            "a failed READY=1 send to a configured socket must be a fatal boot error, got {out:?}"
        );
    }

    #[test]
    fn deliver_readiness_is_ok_when_ready_with_no_supervisor() {
        // Ready runtime, no NOTIFY_SOCKET: signaling is a silent success (there is
        // no supervisor to tell), never an error.
        let mut beacon = crate::systemd_notify::ReadyBeacon::for_socket(None);
        assert!(deliver_readiness(true, false, &mut beacon).is_ok());
    }

    #[test]
    fn deliver_readiness_withholds_but_does_not_fail_when_not_ready_under_supervisor() {
        // Not-ready runtime under a supervisor: withhold READY=1 (honest) but do
        // NOT fail — systemd applies its own restart policy on the missing signal.
        // (Supported Linux fails-before earlier; this is the non-Linux path.)
        let dir = TempDir::new().unwrap();
        let sock = dir.path().join("notify.sock");
        let _listener = std::os::unix::net::UnixDatagram::bind(&sock).unwrap();
        let mut beacon = crate::systemd_notify::ReadyBeacon::for_socket(Some(sock));
        assert!(deliver_readiness(false, true, &mut beacon).is_ok());
    }

    #[test]
    fn present_runtime_that_loses_readiness_before_notify_is_fatal() {
        let mut runtime = EnforcementRuntime::all_ready_for_test();
        runtime.shutdown();
        let out = signal_systemd_readiness(Some(&runtime));
        assert!(
            matches!(out, Err(DaemonError::KernelRuntimeActivation(_))),
            "a present runtime lost before READY=1 must fail boot, got {out:?}"
        );
    }

    #[test]
    fn stop_drains_buffer_overflow_count() {
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");
        // Force overflow by appending a large event with a tiny cap.
        {
            let mut buf = handle.audit_buffer.lock().unwrap();
            buf.append(crate::audit::PendingAuditEvent {
                event_canonical_json: "x".repeat(1024),
                captured_at: std::time::SystemTime::now(),
                // Test-only synthetic event; classify as metric so it
                // exercises the standard overflow path.
                critical: false,
            });
        }
        let report = handle.stop().expect("stop");
        assert!(report.audit_remaining >= 1);
    }

    // ----- evaluate_attempt path: F-1 deny-by-default, allow-list match,
    // ----- per-attempt audit emission via WalWriter ------------------------

    use crate::manifest::canonical_json::canonicalize_to_bytes;
    use crate::manifest::verify::{
        AgentOrigin, AllowlistManifest, ManifestRuleEntry, ManifestSignature, SignedManifest,
    };
    use crate::manifest::{MANIFEST_FILENAME, RULES_SUBDIR};
    use base64::Engine as _;
    use ed25519_dalek::Signer;
    use sha2::{Digest, Sha256};

    const TEST_AGENT_UID: u32 = 60_123;
    const TEST_GATE_UID: u32 = 60_124;
    const TEST_UID_CEILING: u32 = 500;

    fn sha256_hex(bytes: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let out = hasher.finalize();
        let mut s = String::with_capacity(out.len() * 2);
        for b in out.iter() {
            use std::fmt::Write;
            let _ = write!(s, "{:02x}", b);
        }
        s
    }

    /// Write a signed manifest containing a single rule with `disposition`
    /// targeting a deterministic test IP on port 443 over tcp. Used by the
    /// evaluate_attempt tests below.
    fn write_single_rule_policy(
        policy_dir: &std::path::Path,
        signing: &SigningKey,
        rule_id: &str,
        host: &str,
        disposition: &str,
    ) {
        fs::create_dir_all(policy_dir.join(RULES_SUBDIR)).unwrap();
        let dest_ip = if host == "pastebin.com" {
            "203.0.113.11"
        } else {
            "203.0.113.10"
        };
        let body = format!(
            "{{\"id\":\"{rule_id}\",\"schema_version\":1,\"created_at\":\"2026-05-05T00:00:00Z\",\"match\":{{\"ip\":[\"{dest_ip}\"],\"port\":[443],\"protocol\":\"tcp\"}},\"disposition\":\"{disposition}\"}}"
        );
        let body_bytes = body.into_bytes();
        let file = format!("{rule_id}.json");
        fs::write(policy_dir.join(RULES_SUBDIR).join(&file), &body_bytes).unwrap();
        // Every composed manifest must carry the genuine habeas local lane
        // (always-on-lane gate); include it so the snapshot builds.
        let habeas_bytes = crate::habeas::HABEAS_LOCAL_RULE_BODY.as_bytes().to_vec();
        let habeas_file = format!("{}.json", crate::habeas::HABEAS_LOCAL_RULE_ID);
        fs::write(
            policy_dir.join(RULES_SUBDIR).join(&habeas_file),
            &habeas_bytes,
        )
        .unwrap();
        let manifest = AllowlistManifest {
            schema_version: 1,
            fortress_id: "deadbeef".to_string(),
            issued_at: "2026-05-05T00:00:00Z".to_string(),
            generation: 1,
            agent_origin: Some(AgentOrigin {
                mode: "uid".to_string(),
                egress_helper_signing_id: None,
                egress_helper_team_id: None,
                agent_runtime_port_range: None,
                agent_uid: Some(TEST_AGENT_UID),
                gate_uid: Some(TEST_GATE_UID),
                system_uid_allow_ceiling: TEST_UID_CEILING,
            }),
            operator_baseline: None,
            rules: vec![
                ManifestRuleEntry {
                    rule_id: rule_id.to_string(),
                    file,
                    sha256: sha256_hex(&body_bytes),
                },
                ManifestRuleEntry {
                    rule_id: crate::habeas::HABEAS_LOCAL_RULE_ID.to_string(),
                    file: habeas_file,
                    sha256: sha256_hex(&habeas_bytes),
                },
            ],
        };
        let canonical = canonicalize_to_bytes(&serde_json::to_value(&manifest).unwrap()).unwrap();
        let sig = signing.sign(&canonical);
        let signed = SignedManifest {
            manifest,
            signature: ManifestSignature {
                signature_scheme: "ed25519-v1".to_string(),
                signing_key_id: castle_wall_signing_key_id(&signing.verifying_key().to_bytes())
                    .unwrap(),
                signature_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(sig.to_bytes()),
            },
        };
        let serialized = serde_json::to_string_pretty(&signed).unwrap();
        fs::write(policy_dir.join(MANIFEST_FILENAME), serialized).unwrap();
    }

    fn boot_with_single_rule(
        rule_id: &str,
        host: &str,
        disposition: &str,
    ) -> (DaemonHandle, TempDir) {
        let dir = TempDir::new().unwrap();
        let (config, signing) = fresh_config_in(&dir);
        write_single_rule_policy(&config.policy_dir, &signing, rule_id, host, disposition);
        let handle = boot(config).expect("boot");
        (handle, dir)
    }

    fn req_for(host: Option<&str>, port: u16) -> EvaluationRequest {
        EvaluationRequest {
            agent_id: crate::nftables::confined_agent_id(TEST_AGENT_UID),
            agent_template: "claude-code".to_string(),
            dest_host: host.map(|h| h.to_string()),
            dest_ip: Some(if host == Some("pastebin.com") {
                "203.0.113.11".to_string()
            } else {
                "203.0.113.10".to_string()
            }),
            dest_port: port,
            dest_protocol: "tcp".to_string(),
            opaque: host.is_none(),
        }
    }

    #[test]
    fn evaluate_attempt_default_denies_when_no_snapshot_loaded() {
        // No manifest on disk; ManifestStore::current_snapshot() = None;
        // F-1 deny-by-default invariant.
        let dir = TempDir::new().unwrap();
        let (config, _signing) = fresh_config_in(&dir);
        let handle = boot(config).expect("boot");
        let baseline_ring = handle.audit_buffer.lock().unwrap().len();
        let outcome = handle
            .evaluate_attempt(&req_for(Some("api.anthropic.com"), 443))
            .expect("evaluate");
        assert!(matches!(
            outcome.evidence,
            crate::decision::OutcomeEvidence::Unattributed
        ));
        assert!(matches!(
            outcome.verdict(),
            Verdict::Deny {
                reason: crate::policy::DeniedReason::DefaultDeny
            }
        ));
        assert!(outcome.wal_seq().is_none());
        assert!(outcome.event_canonical_json().is_none());
        assert_eq!(handle.audit_buffer.lock().unwrap().len(), baseline_ring);
        let _ = handle.stop();
    }

    #[test]
    fn evaluate_attempt_allow_path_emits_egress_approved_audit() {
        let (handle, _dir) =
            boot_with_single_rule("rule-allow-anthropic", "api.anthropic.com", "allow");
        let outcome = handle
            .evaluate_attempt(&req_for(Some("api.anthropic.com"), 443))
            .expect("evaluate");
        match &outcome.verdict() {
            Verdict::Allow { rule_id } => assert_eq!(rule_id, "rule-allow-anthropic"),
            other => panic!("expected Allow verdict; got {:?}", other),
        }
        // The WAL seq monotonically increases past the daemon_started seq=0.
        assert!(outcome.wal_seq().expect("wal_seq present on success") >= 1);
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"egress_approved\""));
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"rule-allow-anthropic\""));
        let _ = handle.stop();
    }

    #[test]
    fn evaluate_attempt_default_deny_path_emits_egress_blocked_audit() {
        // Allow rule for api.anthropic.com; attempt against a different host
        // hits default-deny.
        let (handle, _dir) =
            boot_with_single_rule("rule-allow-anthropic", "api.anthropic.com", "allow");
        let outcome = handle
            .evaluate_attempt(&req_for(Some("pastebin.com"), 443))
            .expect("evaluate");
        assert!(matches!(
            outcome.verdict(),
            Verdict::Deny {
                reason: crate::policy::DeniedReason::DefaultDeny
            }
        ));
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"egress_blocked\""));
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"default_deny\""));
        let _ = handle.stop();
    }

    #[test]
    fn evaluate_attempt_explicit_deny_rule_emits_blocked_with_static_rule_provenance() {
        let (handle, _dir) = boot_with_single_rule("rule-deny-pastebin", "pastebin.com", "deny");
        let outcome = handle
            .evaluate_attempt(&req_for(Some("pastebin.com"), 443))
            .expect("evaluate");
        match &outcome.verdict() {
            Verdict::Deny {
                reason: crate::policy::DeniedReason::ExplicitRule { rule_id },
            } => assert_eq!(rule_id, "rule-deny-pastebin"),
            other => panic!("expected explicit deny; got {:?}", other),
        }
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"egress_blocked\""));
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"static_rule\""));
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"rule-deny-pastebin\""));
        let _ = handle.stop();
    }

    #[test]
    fn evaluate_attempt_writes_durable_wal_seq_visible_through_handle() {
        let (handle, _dir) = boot_with_single_rule("rule-allow", "api.anthropic.com", "allow");
        let first = handle
            .evaluate_attempt(&req_for(Some("api.anthropic.com"), 443))
            .expect("evaluate");
        let second = handle
            .evaluate_attempt(&req_for(Some("api.anthropic.com"), 443))
            .expect("evaluate");
        // Each evaluation produces a distinct WAL seq, in order.
        let first_seq = first.wal_seq().expect("first wal_seq present on success");
        let second_seq = second.wal_seq().expect("second wal_seq present on success");
        assert!(second_seq > first_seq);
        // Mirror appears in the in-memory ring too (one daemon_started + two
        // evaluation events = at least 3 entries).
        let ring = handle.audit_buffer.lock().unwrap();
        assert!(ring.len() >= 3);
        drop(ring);
        // Drain via the WAL handle directly to confirm the events landed in
        // the durable tier.
        let wal = handle.wal_writer().expect("wal wired");
        let mut wal_guard = wal.lock().unwrap();
        let snapshot = wal_guard.snapshot_after(None, 100).expect("snapshot");
        let bodies: Vec<String> = snapshot
            .iter()
            .map(|e| e.event_canonical_json.clone())
            .collect();
        let approved_count = bodies
            .iter()
            .filter(|b| b.contains("\"egress_approved\""))
            .count();
        assert!(approved_count >= 2);
        drop(wal_guard);
        let _ = handle.stop();
    }

    // ----- RuntimeAuditWalAppendFailed real-injection coverage --------------
    //
    // Closes the v1.x housekeeping (2) gap: the failure-mode dispatch table
    // was already covered at the unit tier (failure.rs) and the integration
    // tier (integration_failure_modes.rs:audit_wal_append_failure_dispatch_is_fail_closed),
    // but no test exercised the end-to-end path through evaluate_attempt
    // when the WAL really fails. The companion injection seam at
    // `audit::WalWriter::injection_handle` bypasses the file write and
    // synthesizes a `WalError::Io` shape byte-for-byte indistinguishable
    // from a real OS-side error from the daemon evaluator's perspective.

    #[test]
    fn evaluate_attempt_fails_closed_when_wal_append_errors() {
        // Allow rule for api.anthropic.com so the unforced verdict would be
        // Allow. With WAL append injected to fail, the dispatch must
        // override that verdict to FailClosed (Deny + audit_wal_append_failed)
        // per scope-lock section 7 / section 8.
        let (handle, _dir) =
            boot_with_single_rule("rule-allow-anthropic", "api.anthropic.com", "allow");

        // Snapshot ring-buffer baseline (boot path persisted daemon_started).
        let baseline_ring_len = handle.audit_buffer.lock().unwrap().len();

        // Snapshot WAL baseline so we can confirm no new entry landed on disk.
        let wal_arc = handle.wal_writer().expect("wal wired").clone();
        let baseline_wal_count = {
            let mut guard = wal_arc.lock().unwrap();
            guard
                .snapshot_after(None, 1024)
                .expect("baseline snapshot")
                .len()
        };
        let baseline_next_seq = wal_arc.lock().unwrap().next_seq();
        let baseline_chain = wal_arc
            .lock()
            .unwrap()
            .last_chain_hash_hex()
            .map(|s| s.to_string());

        // Arm the injection: the next append_critical inside evaluate_attempt
        // will short-circuit with a synthesized WalError::Io.
        let injection = wal_arc.lock().unwrap().injection_handle();
        injection.store(true, std::sync::atomic::Ordering::SeqCst);

        let outcome = handle
            .evaluate_attempt(&req_for(Some("api.anthropic.com"), 443))
            .expect("evaluate_attempt must Ok-with-fail-closed, not propagate Err");

        // Disarm so the daemon can shut down cleanly.
        injection.store(false, std::sync::atomic::Ordering::SeqCst);

        // 1) Verdict is the synthesized fail-closed shape, NOT the original Allow.
        match &outcome.verdict() {
            Verdict::Deny {
                reason: DeniedReason::AuditWalAppendFailed,
            } => {}
            other => panic!("expected Verdict::Deny(AuditWalAppendFailed); got {other:?}"),
        }

        // 2) wal_seq is None: no durable record landed.
        assert!(
            outcome.wal_seq().is_none(),
            "wal_seq must be None on fail-closed dispatch; got {:?}",
            outcome.wal_seq()
        );

        // 3) Audit body reflects the fail-closed shape (egress_blocked +
        //    audit_wal_append_failed provenance), NOT the original
        //    egress_approved that would have been emitted on the Allow path.
        assert!(
            outcome
                .event_canonical_json()
                .expect("audit body")
                .contains("\"egress_blocked\""),
            "fail-closed audit body must contain egress_blocked; got {}",
            outcome.event_canonical_json().expect("audit body")
        );
        assert!(
            outcome
                .event_canonical_json()
                .expect("audit body")
                .contains("\"audit_wal_append_failed\""),
            "fail-closed audit body must contain audit_wal_append_failed provenance; got {}",
            outcome.event_canonical_json().expect("audit body")
        );
        assert!(
            !outcome
                .event_canonical_json()
                .expect("audit body")
                .contains("\"egress_approved\""),
            "fail-closed audit body must NOT contain egress_approved; got {}",
            outcome.event_canonical_json().expect("audit body")
        );

        // 4) The in-memory ring buffer absorbed the fail-closed event.
        let ring_after = handle.audit_buffer.lock().unwrap();
        assert_eq!(
            ring_after.len(),
            baseline_ring_len + 1,
            "ring buffer should have grown by exactly one (the fail-closed mirror)"
        );
        let mirrored = ring_after
            .iter()
            .last()
            .expect("ring has at least one entry")
            .event_canonical_json
            .clone();
        assert!(mirrored.contains("\"egress_blocked\""));
        assert!(mirrored.contains("\"audit_wal_append_failed\""));
        drop(ring_after);

        // 5) WAL state is unchanged: no entry persisted, next_seq did not
        //    advance, chain hash unchanged. The injection short-circuits the
        //    append BEFORE any state mutation, mirroring the real-error
        //    invariant.
        let mut guard = wal_arc.lock().unwrap();
        let after_snapshot = guard.snapshot_after(None, 1024).expect("after snapshot");
        assert_eq!(
            after_snapshot.len(),
            baseline_wal_count,
            "WAL on disk must be unchanged on fail-closed dispatch"
        );
        assert_eq!(
            guard.next_seq(),
            baseline_next_seq,
            "next_seq must NOT advance when append fails"
        );
        assert_eq!(
            guard.last_chain_hash_hex().map(|s| s.to_string()),
            baseline_chain,
            "last_chain_hash_hex must NOT advance when append fails"
        );
        drop(guard);

        // 6) After disarming, evaluate_attempt resumes normal operation.
        let recovered = handle
            .evaluate_attempt(&req_for(Some("api.anthropic.com"), 443))
            .expect("evaluate after disarm");
        match &recovered.verdict() {
            Verdict::Allow { rule_id } => assert_eq!(rule_id, "rule-allow-anthropic"),
            other => panic!("expected Allow after disarm; got {other:?}"),
        }
        assert!(
            recovered.wal_seq().is_some(),
            "wal_seq should be Some after disarm"
        );

        let _ = handle.stop();
    }

    #[test]
    fn evaluate_attempt_fail_closed_on_wal_failure_overrides_default_deny_too() {
        // Companion to the Allow-override case above: when the unforced
        // verdict was already a deny (DefaultDeny), the dispatch still
        // emits the AuditWalAppendFailed-flavored fail-closed shape, NOT
        // the original DefaultDeny shape. The audit body must reflect the
        // dispatch provenance, not the original deny reason.
        let (handle, _dir) =
            boot_with_single_rule("rule-allow-anthropic", "api.anthropic.com", "allow");

        let wal_arc = handle.wal_writer().expect("wal wired").clone();
        let injection = wal_arc.lock().unwrap().injection_handle();
        injection.store(true, std::sync::atomic::Ordering::SeqCst);

        let outcome = handle
            .evaluate_attempt(&req_for(Some("pastebin.com"), 443))
            .expect("evaluate_attempt must Ok-with-fail-closed");

        injection.store(false, std::sync::atomic::Ordering::SeqCst);

        match &outcome.verdict() {
            Verdict::Deny {
                reason: DeniedReason::AuditWalAppendFailed,
            } => {}
            other => panic!("expected Verdict::Deny(AuditWalAppendFailed); got {other:?}"),
        }
        assert!(outcome.wal_seq().is_none());
        // Provenance must be audit_wal_append_failed, NOT default_deny.
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"audit_wal_append_failed\""));
        assert!(
            !outcome
                .event_canonical_json()
                .expect("audit body")
                .contains("\"default_deny\""),
            "fail-closed dispatch must override the default_deny provenance"
        );
        let _ = handle.stop();
    }

    #[test]
    fn evaluate_attempt_fail_closed_on_wal_failure_overrides_explicit_deny() {
        // Third companion: explicit-rule deny path also gets overridden.
        let (handle, _dir) = boot_with_single_rule("rule-deny-pastebin", "pastebin.com", "deny");

        let wal_arc = handle.wal_writer().expect("wal wired").clone();
        let injection = wal_arc.lock().unwrap().injection_handle();
        injection.store(true, std::sync::atomic::Ordering::SeqCst);

        let outcome = handle
            .evaluate_attempt(&req_for(Some("pastebin.com"), 443))
            .expect("evaluate_attempt must Ok-with-fail-closed");

        injection.store(false, std::sync::atomic::Ordering::SeqCst);

        match &outcome.verdict() {
            Verdict::Deny {
                reason: DeniedReason::AuditWalAppendFailed,
            } => {}
            other => panic!("expected Verdict::Deny(AuditWalAppendFailed); got {other:?}"),
        }
        // The original deny would have stamped rule_id_matched and
        // decision_provenance="static_rule"; the dispatched shape clears
        // both in favor of the audit_wal_append_failed provenance.
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains("\"audit_wal_append_failed\""));
        assert!(
            !outcome
                .event_canonical_json()
                .expect("audit body")
                .contains("\"rule-deny-pastebin\""),
            "fail-closed dispatch must drop the original rule_id_matched stamp"
        );
        let _ = handle.stop();
    }

    #[test]
    fn evaluate_attempt_fails_closed_within_deadline_when_wal_lock_is_held_across_fsync() {
        // GF3 fault injection: a control-plane operation (drain/reload/ACK) that
        // holds the WAL mutex across a slow fsync must NOT stall the verdict path
        // until the NFQUEUE deadline fail-stops the whole daemon. Model that
        // stall by holding the WAL lock in a background thread past the verdict
        // path's acquisition budget, then prove evaluate_attempt STILL returns
        // (fail-closed) well within the NFQUEUE 2s verdict deadline.
        let (handle, _dir) =
            boot_with_single_rule("rule-allow-anthropic", "api.anthropic.com", "allow");
        let wal_arc = handle.wal_writer().expect("wal wired").clone();

        // Background "control-plane" holder: own the WAL mutex and keep it well
        // past EVALUATE_ATTEMPT_LOCK_BUDGET, exactly as a stuck fsync-under-lock
        // would. It releases only after the verdict has returned.
        let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let holder_wal = wal_arc.clone();
        let holder_release = release.clone();
        let holder = std::thread::spawn(move || {
            let _guard = holder_wal.lock().unwrap();
            while !holder_release.load(std::sync::atomic::Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
        // Ensure the holder actually owns the lock before racing the verdict.
        std::thread::sleep(std::time::Duration::from_millis(100));

        let started = std::time::Instant::now();
        let outcome = handle
            .evaluate_attempt(&req_for(Some("api.anthropic.com"), 443))
            .expect("evaluate_attempt must return fail-closed, never block or Err");
        let elapsed = started.elapsed();

        // 1) Returned within the NFQUEUE fail-closed deadline (2s), not blocked.
        assert!(
            elapsed < std::time::Duration::from_millis(1900),
            "verdict path must return within the queue deadline under a WAL \
             stall; took {elapsed:?}"
        );
        // 2) Fail CLOSED: the audit store was unreachable, so the verdict is Deny
        //    with the audit-failure reason, never a durable Allow.
        match &outcome.verdict() {
            Verdict::Deny {
                reason: DeniedReason::AuditWalAppendFailed,
            } => {}
            other => panic!("expected fail-closed Deny(AuditWalAppendFailed); got {other:?}"),
        }
        assert!(
            outcome.wal_seq().is_none(),
            "a stalled WAL cannot have durably sequenced the record"
        );

        release.store(true, std::sync::atomic::Ordering::SeqCst);
        holder.join().expect("holder thread");
        let _ = handle.stop();
    }

    // ---- C2a3: the watchdog derivation's inputs (LINUX-SUPERVISOR-WEDGE-R1-01) ----

    /// TD1: the pet gap, the decision gap and `WATCHDOG_SEC` by their formulas,
    /// and I2, I3 and I7 in milliseconds (the `const` asserts beside the
    /// constants hold the same inequalities at compile time).
    #[test]
    fn td1_watchdog_constants_are_derived_from_their_inputs() {
        let ms = |d: Duration| d.as_millis();
        assert_eq!(
            WATCHDOG_PET_GAP_BOUND,
            SUPERVISOR_HEALTH_INTERVAL
                + SUPERVISOR_SHUTDOWN_TICK
                + WATCHDOG_PROBE_WAIT * WATCHDOG_PASS_PROBE_WAITS
        );
        assert_eq!(ms(WATCHDOG_PET_GAP_BOUND), 5200);
        assert_eq!(
            WATCHDOG_DECISION_GAP_BOUND,
            WATCHDOG_PET_GAP_BOUND + WATCHDOG_HOOK_NFT_WAIT + WATCHDOG_HOOK_OWNER_WAIT
        );
        assert_eq!(ms(WATCHDOG_DECISION_GAP_BOUND), 8400);
        let guard = Duration::from_secs(u64::from(
            crate::exit_guard::STOP_GUARD_DEADLINE_SECS + crate::exit_guard::STOP_GUARD_MARGIN_SECS,
        ));
        assert_eq!(
            WATCHDOG_DECIDED_EXIT_BOUND,
            WATCHDOG_DECISION_GAP_BOUND + guard
        );
        assert_eq!(ms(WATCHDOG_DECIDED_EXIT_BOUND), 18_400);
        // ceil_secs(8.4 s + 8 s + 2 s) = ceil(18.4) = 19.
        assert_eq!(
            u128::from(WATCHDOG_SEC),
            ms(WATCHDOG_DECIDED_EXIT_BOUND).div_ceil(1000)
        );
        assert_eq!(WATCHDOG_SEC, 19);
        let wd = Duration::from_secs(u64::from(WATCHDOG_SEC));
        let stop = Duration::from_secs(u64::from(crate::exit_guard::STOP_GUARD_TIMEOUT_STOP_SECS));
        assert!(wd > stop, "I1");
        assert!(wd >= WATCHDOG_DECIDED_EXIT_BOUND, "I2");
        assert!(wd >= WATCHDOG_PET_GAP_BOUND * 2, "I3");
        assert!(wd - WATCHDOG_PET_GAP_BOUND > stop, "I7");
    }

    /// TD2 (runtime half, Linux only): the derivation's inputs are the
    /// product's own budgets (I6). The nft half is TD2n in `src/nftables.rs`.
    #[cfg(target_os = "linux")]
    #[test]
    fn td2_watchdog_inputs_match_the_product_budgets() {
        assert_eq!(
            WATCHDOG_PROBE_WAIT,
            crate::runtime_providers::NFT_HEALTH_QUERY_TIMEOUT
        );
        assert_eq!(
            WATCHDOG_HOOK_OWNER_WAIT,
            crate::protected_agent::owner::CLIENT_DEADLINE * WATCHDOG_HOOK_OWNER_REQUESTS
        );
        assert_eq!(WATCHDOG_HOOK_NFT_WAIT, Duration::from_millis(2700));
    }

    /// The body of the first `fn <name>` (generic or not) in `code`.
    fn watchdog_fn_body<'a>(code: &'a str, name: &str) -> &'a str {
        let start = [format!("fn {name}("), format!("fn {name}<")]
            .iter()
            .filter_map(|needle| code.find(needle.as_str()))
            .min()
            .unwrap_or_else(|| panic!("fn {name} must exist"));
        let open = start + code[start..].find('{').expect("a body");
        let close = crate::source_scan::matching_brace(code, open).expect("a closed body");
        &code[start..=close]
    }

    fn watchdog_production_source(path: &str) -> String {
        let text = crate::source_scan::daemon_sources()
            .into_iter()
            .find(|(p, _)| p == path)
            .map(|(_, text)| text)
            .unwrap_or_else(|| panic!("{path} must exist"));
        crate::source_scan::without_comment_lines(&crate::source_scan::production_part(&text))
    }

    /// TD2 (structural half): the `Indeterminate` hook's bounded waits are the
    /// ones the derivation counts. Two owner requests, one spawning nft call, and
    /// the hook reaches the probe only through latch-first reads, so its own
    /// per-component `health()` fan-out waits zero (I5).
    #[test]
    fn td2_the_indeterminate_hook_waits_only_where_the_derivation_counts() {
        let owner = watchdog_production_source("src/protected_agent/owner.rs");
        let hook = watchdog_fn_body(&owner, "stop_failure_for_hook_at");
        assert_eq!(
            hook.matches("request_to(").count(),
            WATCHDOG_HOOK_OWNER_REQUESTS as usize,
            "each owner request is one CLIENT_DEADLINE in WATCHDOG_HOOK_OWNER_WAIT"
        );

        let providers = watchdog_production_source("src/runtime_providers.rs");
        let resolve = watchdog_fn_body(&providers, "resolve_net_scope_at_site");
        assert_eq!(
            resolve
                .matches("crate::nftables::list_castle_table_json(")
                .count(),
            1,
            "one live-table read is WATCHDOG_HOOK_NFT_WAIT"
        );
        // Every other nftables call in the resolution is a pure parse, never a spawn.
        for (at, _) in resolve.match_indices("crate::nftables::") {
            let call: String = resolve[at + "crate::nftables::".len()..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            // A `use` group or a type path (upper-case) is not a call.
            if call.is_empty() || call.starts_with(|c: char| c.is_uppercase()) {
                continue;
            }
            assert!(
                ["list_castle_table_json", "live_table_uid_bindings"].contains(&call.as_str()),
                "a new nftables call in the hook's scope resolution: {call}"
            );
        }
        for name in ["on_post_ready_indeterminate", "net_scope_from_retained_set"] {
            let body = watchdog_fn_body(&providers, name);
            assert!(
                !body.contains("reprobe_after_latch("),
                "{name} must not clear the latch (up to one more probe wait)"
            );
            assert!(!body.contains("health_fresh("), "{name}");
        }
        let health_impl = watchdog_fn_body(&providers, "health_impl");
        assert!(health_impl.contains("self.probe.poll_result(check)"));

        let enforcement = watchdog_production_source("src/enforcement.rs");
        let fan_out = watchdog_fn_body(&enforcement, "hook_post_ready_indeterminate");
        assert!(fan_out.contains("component.health()"));
        assert!(!fan_out.contains("health_fresh("));

        // `poll_result` reads both latches before any wait or foreign-check read.
        let probe = watchdog_production_source("src/health_probe.rs");
        let poll = watchdog_fn_body(&probe, "poll_result");
        let latch = poll
            .find("state.latched_indeterminate")
            .expect("latch read");
        let lost = poll.find("state.latched_lost").expect("lost latch read");
        for wait in [".wait_timeout(", "observe_foreign_check(", ".spawn("] {
            let at = poll
                .find(wait)
                .unwrap_or_else(|| panic!("{wait} in poll_result"));
            assert!(latch < at && lost < at, "a latch read must precede {wait}");
        }
    }

    /// A counting fake in the nftables slot: every entry that models a waited
    /// probe (`health`, `health_fresh`, the retrying recovery call) is counted.
    /// It has no cache or latch, so it counts CALLS; calls >= blocking waits, so
    /// the bound it checks is conservative.
    struct ProbeCountingComponent {
        kind: crate::enforcement::ComponentKind,
        health: Arc<Mutex<crate::enforcement::ComponentHealth>>,
        calls: Arc<AtomicUsize>,
    }

    impl ProbeCountingComponent {
        fn count(&self) {
            if self.kind == crate::enforcement::ComponentKind::NftablesTable {
                self.calls.fetch_add(1, Ordering::SeqCst);
            }
        }
    }

    impl crate::enforcement::AcquiredComponent for ProbeCountingComponent {
        fn kind(&self) -> crate::enforcement::ComponentKind {
            self.kind
        }
        fn is_ready(&self) -> bool {
            self.health() == crate::enforcement::ComponentHealth::Ready
        }
        fn health(&self) -> crate::enforcement::ComponentHealth {
            self.count();
            *self.health.lock().unwrap()
        }
        fn health_fresh(&self) -> crate::enforcement::ComponentHealth {
            self.health()
        }
        fn attempt_post_ready_recovery(
            &self,
            _shutting_down: &dyn Fn() -> bool,
        ) -> crate::enforcement::PostReadyRecoveryResult {
            self.count();
            crate::enforcement::PostReadyRecoveryResult::NoInstall
        }
        fn release(&mut self) {}
    }

    struct ProbeCountingProvider(ProbeCountingComponent);
    impl crate::enforcement::ComponentProvider for ProbeCountingProvider {
        fn kind(&self) -> crate::enforcement::ComponentKind {
            self.0.kind
        }
        fn acquire(
            self: Box<Self>,
        ) -> Result<
            Box<dyn crate::enforcement::AcquiredComponent>,
            crate::enforcement::EnforcementError,
        > {
            Ok(Box::new(self.0))
        }
    }

    /// TD4 (LINUX-SUPERVISOR-WEDGE-R1-01, code gate round 1): an initial health
    /// reading that is terminal (`Lost` or `Indeterminate`, with no install result)
    /// earns no liveness pet. The supervisor acts on it through its terminal arms
    /// without first resetting systemd's watchdog.
    #[test]
    fn td4_an_initial_terminal_reading_is_never_followed_by_a_pet() {
        use crate::enforcement::{ComponentHealth, ComponentKind};
        use std::os::unix::net::UnixDatagram;
        // 19 000 000 us = the shipped WatchdogSec, so the beacon is enabled.
        let usec = u64::from(WATCHDOG_SEC) * 1_000_000;
        for reading in [ComponentHealth::Lost, ComponentHealth::Indeterminate] {
            let dir = TempDir::new().unwrap();
            let (config, _) = fresh_config_in(&dir);
            let mut handle = boot(config).unwrap();
            let health = Arc::new(Mutex::new(ComponentHealth::Ready));
            let providers = ComponentKind::REQUIRED_IN_ORDER
                .iter()
                .copied()
                .map(|kind| {
                    Box::new(ProbeCountingProvider(ProbeCountingComponent {
                        kind,
                        health: if kind == ComponentKind::NftablesTable {
                            Arc::clone(&health)
                        } else {
                            Arc::new(Mutex::new(ComponentHealth::Ready))
                        },
                        calls: Arc::new(AtomicUsize::new(0)),
                    })) as Box<dyn crate::enforcement::ComponentProvider>
                })
                .collect();
            handle.set_enforcement_for_test(EnforcementRuntime::start(providers).unwrap());
            *health.lock().unwrap() = reading;
            let notify = dir.path().join("notify.sock");
            let listener = UnixDatagram::bind(&notify).unwrap();
            listener.set_nonblocking(true).unwrap();
            handle.watchdog =
                crate::systemd_notify::WatchdogBeacon::for_socket(Some(notify), Some(usec));
            // A short interval, so a regression that pets first still reaches the
            // terminal arm and returns instead of hanging the test.
            let outcome = handle
                .supervise_until_shutdown(Duration::from_millis(10), Duration::from_millis(300));
            assert!(
                matches!(outcome, SupervisionOutcome::KernelRuntimeLost(_)),
                "{reading:?}: {outcome:?}"
            );
            let mut buf = [0u8; 64];
            let mut pets = 0;
            while let Ok(n) = listener.recv(&mut buf) {
                if &buf[..n] == crate::systemd_notify::WATCHDOG_DATAGRAM {
                    pets += 1;
                }
            }
            assert_eq!(
                pets, 0,
                "{reading:?}: a terminal initial reading was petted"
            );
            let _ = handle.stop();
        }
    }

    /// TD3 (LINUX-SUPERVISOR-WEDGE-R1-01): a non-terminal supervisor pass makes at
    /// most `WATCHDOG_PASS_PROBE_WAITS` probe calls, for every pass class that
    /// pets; the Recovering pass reaches exactly that many. The structural half
    /// pins one poll per `health_impl` call and one re-probe per recovery call.
    #[test]
    fn td3_a_non_terminal_pass_makes_at_most_the_counted_probe_waits() {
        use crate::enforcement::{ComponentHealth, ComponentKind};
        let cases = [
            (ComponentHealth::Ready, RuntimeHealthState::Ready, 2usize),
            (
                ComponentHealth::ProbeUnavailable,
                RuntimeHealthState::ProbeUnavailable,
                2,
            ),
            (
                ComponentHealth::Recovering,
                RuntimeHealthState::Recovering(
                    crate::enforcement::NotReadyReason::SafetyNetRecovering(
                        ComponentKind::NftablesTable,
                    ),
                ),
                WATCHDOG_PASS_PROBE_WAITS as usize,
            ),
        ];
        for (reading, expected_state, expected_calls) in cases {
            let dir = TempDir::new().unwrap();
            let (config, _) = fresh_config_in(&dir);
            let mut handle = boot(config).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let health = Arc::new(Mutex::new(ComponentHealth::Ready));
            let providers = ComponentKind::REQUIRED_IN_ORDER
                .iter()
                .copied()
                .map(|kind| {
                    Box::new(ProbeCountingProvider(ProbeCountingComponent {
                        kind,
                        health: if kind == ComponentKind::NftablesTable {
                            Arc::clone(&health)
                        } else {
                            Arc::new(Mutex::new(ComponentHealth::Ready))
                        },
                        calls: Arc::clone(&calls),
                    })) as Box<dyn crate::enforcement::ComponentProvider>
                })
                .collect();
            handle.set_enforcement_for_test(EnforcementRuntime::start(providers).unwrap());
            *health.lock().unwrap() = reading;
            calls.store(0, Ordering::SeqCst);
            // One supervisor pass's probe traffic is one call of this function.
            let (observed, _) = handle.kernel_runtime_health_with_recovery(false);
            assert_eq!(observed, expected_state, "{reading:?}");
            let made = calls.load(Ordering::SeqCst);
            assert!(
                made <= WATCHDOG_PASS_PROBE_WAITS as usize,
                "{reading:?}: {made} probe calls in one pass, over the counted \
                 WATCHDOG_PASS_PROBE_WAITS; re-derive WATCHDOG_SEC"
            );
            assert_eq!(made, expected_calls, "{reading:?}");
            let _ = handle.stop();
        }

        let providers = watchdog_production_source("src/runtime_providers.rs");
        let health_impl = watchdog_fn_body(&providers, "health_impl");
        assert_eq!(
            health_impl.matches("self.probe.poll_result(").count()
                + health_impl
                    .matches("self.probe.poll_bypassing_cache(")
                    .count(),
            2,
            "one poll on each arm of the fresh/cached split"
        );
        let recover = watchdog_fn_body(&providers, "recover_post_ready_loss");
        assert_eq!(recover.matches("reprobe_after_latch(").count(), 1);
    }
}
