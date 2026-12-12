// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand_core::OsRng;
    use std::io::Write;
    use std::sync::atomic::AtomicBool;
    use tempfile::TempDir;

    fn test_decision_engine(
        fortress_id: &str,
        audit_buffer: &Arc<Mutex<AuditRingBuffer>>,
    ) -> Arc<DecisionEngine> {
        Arc::new(DecisionEngine::new(
            fortress_id.to_string(),
            None,
            None,
            Arc::clone(audit_buffer),
        ))
    }

    #[allow(dead_code)]
    fn fresh_state(fortress_id: &str, pk: Vec<u8>) -> Arc<ServerState> {
        let audit_buffer = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        Arc::new(ServerState {
            composition: Composition::Legacy,
            audit_buffer: Arc::clone(&audit_buffer),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: fortress_id.to_string(),
            pinned_public_key: pk,
            decision_engine: test_decision_engine(fortress_id, &audit_buffer),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: unsafe { libc::geteuid() },
            mutation_cancel: Arc::new(AtomicBool::new(false)),
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
            admissions: Arc::new(Mutex::new(AdmissionState::default())),
        })
    }

    #[test]
    fn missing_post_activation_receipt_withdraws_mutations_and_requests_restart() {
        let state = fresh_state("f", vec![0; 32]);
        assert!(!state.mutation_cancel.load(Ordering::SeqCst));
        assert!(!state.daemon_shutdown_request.load(Ordering::SeqCst));
        assert!(!state.fatal_control_path.load(Ordering::SeqCst));
        assert!(!state.shutdown_flag.load(Ordering::SeqCst));

        withdraw_after_activation_audit_failure(&state);

        assert!(state.mutation_cancel.load(Ordering::SeqCst));
        assert!(state.daemon_shutdown_request.load(Ordering::SeqCst));
        assert!(state.fatal_control_path.load(Ordering::SeqCst));
        assert!(
            !state.shutdown_flag.load(Ordering::SeqCst),
            "fatal withdrawal must leave IPC teardown to the ordered outer lifecycle"
        );
    }

    #[test]
    fn post_pointer_publication_failure_is_classified_for_supervised_restart() {
        let err = crate::decision::ManifestReloadAuthorizationError::Verify(
            crate::manifest::store::ManifestStoreError::PublicationCommitIndeterminate {
                source_message: "injected post-pointer durability failure".to_string(),
            },
        );
        assert!(err.requires_supervised_restart());

        let ordinary = crate::decision::ManifestReloadAuthorizationError::Verify(
            crate::manifest::store::ManifestStoreError::ManifestParse {
                path: std::path::PathBuf::from("manifest.json"),
                source_message: "injected pre-commit parse failure".to_string(),
            },
        );
        assert!(!ordinary.requires_supervised_restart());
    }

    fn run_handshake_client_thread(
        path: PathBuf,
        signing: SigningKey,
        fortress_id: String,
    ) -> std::thread::JoinHandle<Result<UnixStream, String>> {
        std::thread::spawn(move || -> Result<UnixStream, String> {
            // Connect with a small retry to give the server time to bind.
            let mut last_err = String::new();
            for _ in 0..50 {
                match UnixStream::connect(&path) {
                    Ok(mut stream) => {
                        let mut buf: Vec<u8> = Vec::with_capacity(4096);
                        let body = read_one_frame(&mut stream, &mut buf, Duration::from_secs(5))
                            .map_err(|e| format!("read challenge: {}", e))?
                            .ok_or_else(|| "server closed before challenge".to_string())?;
                        let envelope: MessageEnvelope =
                            serde_json::from_str(&body).map_err(|e| e.to_string())?;
                        let nonce_b64 = match envelope.params {
                            IpcMessage::HandshakeChallenge { nonce_b64url, .. } => nonce_b64url,
                            _ => return Err("expected HandshakeChallenge".to_string()),
                        };
                        let nonce = base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(nonce_b64.as_bytes())
                            .map_err(|e| e.to_string())?;
                        let nonce: [u8; crate::ipc::auth::CHALLENGE_NONCE_BYTES] = nonce
                            .try_into()
                            .map_err(|_| "challenge nonce has wrong length".to_string())?;
                        let mut capabilities: Vec<String> = crate::ipc::messages::CAPABILITIES
                            .iter()
                            .map(|c| (*c).to_string())
                            .collect();
                        capabilities.push(crate::ipc::messages::CAP_BUSINESS_DELIVERY.into());
                        let signature = signing.sign(&crate::ipc::auth::handshake_signing_bytes(
                            &nonce,
                            &fortress_id,
                            "test",
                            Some(crate::ipc::messages::IPC_PROTOCOL_VERSION),
                            &capabilities,
                        ));
                        let response = MessageEnvelope {
                            jsonrpc: "2.0".to_string(),
                            method: format!("{}.handshake_response", IPC_NAMESPACE),
                            params: IpcMessage::HandshakeResponse {
                                fortress_id: fortress_id.clone(),
                                signing_key_id: "test".to_string(),
                                nonce_signature_b64url:
                                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                                        .encode(signature.to_bytes()),
                                protocol_version: Some(crate::ipc::messages::IPC_PROTOCOL_VERSION),
                                capabilities,
                            },
                        };
                        let body = serde_json::to_string(&response).map_err(|e| e.to_string())?;
                        let bytes = frame(&body);
                        stream.write_all(&bytes).map_err(|e| e.to_string())?;
                        return Ok(stream);
                    }
                    Err(err) => {
                        last_err = err.to_string();
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
            Err(format!("connect failed: {}", last_err))
        })
    }

    #[test]
    fn preauth_quota_is_per_uid_and_reserves_trusted_service_capacity() {
        let state = fresh_state("quota", Vec::new());
        let attacker_uid = state.trusted_service_uid.wrapping_add(1);
        let mut attacker = Vec::new();
        for _ in 0..MAX_PREAUTH_PER_UNTRUSTED_UID {
            attacker.push(state.admit(attacker_uid).expect("within per-UID quota"));
        }
        assert!(matches!(
            state.admit(attacker_uid),
            Err("per_uid_preauth_active_exceeded")
        ));
        drop(attacker);

        let mut untrusted = Vec::new();
        for offset in 1..=MAX_ACTIVE_CONNECTIONS - RESERVED_TRUSTED_CONNECTIONS {
            let uid = state.trusted_service_uid.wrapping_add(10 + offset as u32);
            untrusted.push(state.admit(uid).expect("aggregate untrusted allowance"));
        }
        assert!(matches!(
            state.admit(state.trusted_service_uid.wrapping_add(10_000)),
            Err("trusted_service_capacity_reserved")
        ));
        let trusted = state
            .admit(state.trusted_service_uid)
            .expect("reserved trusted service capacity");
        drop((trusted, untrusted));
    }

    #[test]
    fn trusted_service_bypasses_bucket_capacity_but_not_its_own_rate_limit() {
        let state = fresh_state("trusted-bucket", Vec::new());
        {
            let mut admissions = state.admissions.lock().unwrap();
            for offset in 0..MAX_TRACKED_UID_RATE_BUCKETS {
                admissions.attempts_by_uid.insert(
                    state.trusted_service_uid.wrapping_add(1 + offset as u32),
                    VecDeque::from([Instant::now()]),
                );
            }
        }
        for _ in 0..MAX_PREAUTH_ATTEMPTS_PER_TRUSTED_UID {
            let lease = state
                .admit(state.trusted_service_uid)
                .unwrap_or_else(|other| {
                    panic!("trusted UID was rejected by bucket capacity: {other}")
                });
            // Exercise the attempt-rate limit independently of the concurrent
            // active-connection cap.
            drop(lease);
        }
        assert!(matches!(
            state.admit(state.trusted_service_uid),
            Err("per_uid_preauth_rate_exceeded")
        ));
    }

    /// A peer that declared the full v2 capability set.
    fn v2_peer() -> HandshakeIdentity {
        HandshakeIdentity {
            fortress_id: "f".to_string(),
            signing_key_id: "v1".to_string(),
            peer_protocol_version: Some(crate::ipc::messages::IPC_PROTOCOL_VERSION),
            peer_capabilities: crate::ipc::messages::CAPABILITIES
                .iter()
                .map(|c| (*c).to_string())
                .collect(),
        }
    }

    /// A previously-shipped consumer: no version, no capabilities.
    fn legacy_peer() -> HandshakeIdentity {
        HandshakeIdentity {
            fortress_id: "f".to_string(),
            signing_key_id: "v1".to_string(),
            peer_protocol_version: None,
            peer_capabilities: Vec::new(),
        }
    }

    fn status_request_envelope() -> MessageEnvelope {
        MessageEnvelope {
            jsonrpc: "2.0".to_string(),
            method: format!("{}.status_request", IPC_NAMESPACE),
            params: IpcMessage::StatusRequest {
                request_id: "s1".to_string(),
            },
        }
    }

    fn dispatch_once(
        envelope: &MessageEnvelope,
        state: &ServerState,
        peer: &HandshakeIdentity,
    ) -> Option<MessageEnvelope> {
        dispatch(envelope, state, peer, &mut ConnectionDrainState::default())
    }

    fn served_through(seq: u64) -> ConnectionDrainState {
        ConnectionDrainState {
            served_sequences: [seq].into_iter().collect(),
            last_settled_seq: None,
        }
    }

    fn running_kernel_ready_state() -> Arc<ServerState> {
        let state = fresh_state("f", vec![0; 32]);
        state.live_status.update(
            crate::live_status::LifecyclePhase::Running,
            crate::daemon::DaemonRuntimeState::KernelRuntimeReady,
        );
        state
    }

    #[test]
    fn status_asserts_readiness_only_from_a_fresh_positive_proof() {
        let state = running_kernel_ready_state();
        state.runtime_health.publish(RuntimeHealthState::Ready);
        let reply = dispatch_once(&status_request_envelope(), &state, &v2_peer()).unwrap();
        match reply.params {
            IpcMessage::StatusResponse {
                kernel_runtime_ready,
                runtime_state,
                runtime_health,
                ..
            } => {
                assert!(kernel_runtime_ready);
                assert_eq!(runtime_state, "kernel_runtime_ready");
                assert_eq!(runtime_health.as_deref(), Some("ready"));
            }
            other => panic!("expected a status response, got {other:?}"),
        }
    }

    #[test]
    fn status_carries_the_tagged_safety_net_transition() {
        use crate::nftables::SafetyNetAuditState;

        let state = running_kernel_ready_state();
        state
            .runtime_health
            .publish_safety_net(SafetyNetAuditState::InstallFailed {
                attempted_scope: "v2-confined-identity".to_string(),
                error: "install did not complete".to_string(),
            });
        let failed = dispatch_once(&status_request_envelope(), &state, &v2_peer()).unwrap();
        let IpcMessage::StatusResponse { safety_net, .. } = failed.params else {
            panic!("expected status response");
        };
        assert_eq!(safety_net.unwrap()["state"], "install_failed");

        state
            .runtime_health
            .publish_safety_net(SafetyNetAuditState::NotAttempted);
        let retry = dispatch_once(&status_request_envelope(), &state, &v2_peer()).unwrap();
        let IpcMessage::StatusResponse { safety_net, .. } = retry.params else {
            panic!("expected status response");
        };
        assert_eq!(safety_net.unwrap()["state"], "not_attempted");
    }

    /// FAIL-BEFORE for "status collapses lock contention into not-ready": an
    /// INDETERMINATE probe must withhold the readiness assertion WITHOUT claiming
    /// the runtime is degraded. The previous implementation forced
    /// `runtime_state: "degraded"` here, which made a healthy runtime flap under
    /// status polling and gave the consumer no way to tell contention from loss.
    #[test]
    fn an_indeterminate_probe_withholds_readiness_without_claiming_degraded() {
        let state = running_kernel_ready_state();
        state
            .runtime_health
            .publish(RuntimeHealthState::ProbeUnavailable);
        let reply = dispatch_once(&status_request_envelope(), &state, &v2_peer()).unwrap();
        match reply.params {
            IpcMessage::StatusResponse {
                kernel_runtime_ready,
                enforcing,
                runtime_state,
                runtime_health,
                ..
            } => {
                assert!(
                    !kernel_runtime_ready,
                    "an unproven runtime must never assert readiness"
                );
                assert!(!enforcing);
                assert_ne!(
                    runtime_state, "degraded",
                    "contention is not a proven failure; asserting `degraded` from it is the \
                     flap this fixes"
                );
                assert_eq!(
                    runtime_health.as_deref(),
                    Some("probe_unavailable"),
                    "the consumer must be able to tell indeterminate from lost"
                );
            }
            other => panic!("expected a status response, got {other:?}"),
        }
    }

    #[test]
    fn a_proven_loss_is_reported_as_degraded_and_fails_closed() {
        let state = running_kernel_ready_state();
        state.runtime_health.publish(RuntimeHealthState::Lost(
            crate::enforcement::NotReadyReason::ComponentLost(
                crate::enforcement::ComponentKind::NftablesTable,
            ),
        ));
        let reply = dispatch_once(&status_request_envelope(), &state, &v2_peer()).unwrap();
        match reply.params {
            IpcMessage::StatusResponse {
                kernel_runtime_ready,
                enforcing,
                runtime_state,
                runtime_health,
                ..
            } => {
                assert!(!kernel_runtime_ready);
                assert!(!enforcing);
                assert_eq!(runtime_state, "degraded");
                assert_eq!(runtime_health.as_deref(), Some("lost"));
            }
            other => panic!("expected a status response, got {other:?}"),
        }
    }

    /// A status query must not fork an `nft` ownership proof. Proven structurally:
    /// with NOTHING ever published, a thousand status requests still answer
    /// (indeterminate) and touch no runtime, so an authenticated poller cannot
    /// amplify into probe load.
    #[test]
    fn status_never_probes_and_answers_indeterminate_before_any_observation() {
        let state = running_kernel_ready_state();
        for _ in 0..1_000 {
            let reply = dispatch_once(&status_request_envelope(), &state, &v2_peer()).unwrap();
            match reply.params {
                IpcMessage::StatusResponse {
                    kernel_runtime_ready,
                    runtime_health,
                    ..
                } => {
                    assert!(!kernel_runtime_ready);
                    assert_eq!(runtime_health.as_deref(), Some("probe_unavailable"));
                }
                other => panic!("expected a status response, got {other:?}"),
            }
        }
    }

    /// The ACK is applied for EVERY peer; only the reply is negotiated. A pre-v2
    /// consumer sent a one-way notification and registered no pending request, so
    /// an unsolicited response frame would be discarded at best. Withholding it is
    /// what makes new-daemon + old-client work instead of stalling.
    #[test]
    fn the_drain_ack_response_is_withheld_from_a_legacy_peer_and_sent_to_a_v2_peer() {
        let state = fresh_state("f", vec![0; 32]);
        let ack = MessageEnvelope {
            jsonrpc: "2.0".to_string(),
            method: format!("{}.audit_drain_ack", IPC_NAMESPACE),
            params: IpcMessage::AuditDrainAck {
                request_id: "a1".to_string(),
                last_acked_seq: 1,
            },
        };
        assert!(
            dispatch_once(&ack, &state, &legacy_peer()).is_none(),
            "a pre-v2 peer must receive the exact wire behavior it was built against"
        );
        let reply = dispatch_once(&ack, &state, &v2_peer())
            .expect("a v2 peer that advertised the capability must receive the confirmation");
        assert!(matches!(
            reply.params,
            IpcMessage::AuditDrainAckResponse { .. }
        ));
    }

    /// Advertising a capability the dispatch does not honor (or honoring one that
    /// is never advertised) is the drift AGENTS rule 5 warns about, so the
    /// full-set relationship is asserted rather than a single entry.
    #[test]
    fn every_advertised_capability_is_one_this_daemon_implements() {
        use crate::ipc::messages::{
            CAPABILITIES, CAP_AUDIT_DRAIN_ACK_RESPONSE, CAP_DRAIN_ERROR_CLASS,
            CAP_POLICY_BUNDLE_PUBLISH, CAP_STATUS_RUNTIME_FIELDS, CAP_STATUS_RUNTIME_HEALTH,
        };
        let mut advertised: Vec<&str> = CAPABILITIES.to_vec();
        advertised.sort_unstable();
        let mut implemented = vec![
            CAP_AUDIT_DRAIN_ACK_RESPONSE,
            CAP_STATUS_RUNTIME_FIELDS,
            CAP_STATUS_RUNTIME_HEALTH,
            CAP_DRAIN_ERROR_CLASS,
            CAP_POLICY_BUNDLE_PUBLISH,
        ];
        implemented.sort_unstable();
        assert_eq!(
            advertised, implemented,
            "the advertised capability set and the implemented one must be equal as SETS; \
             a first-entry check cannot detect a missing or extra token"
        );
    }

    /// Every control-lock outcome must have a stated retry class. A `match` on
    /// the enum (rather than a list of the variants the author remembered) is
    /// what makes a new variant a compile error instead of a silent default.
    #[test]
    fn every_control_lock_outcome_is_classified_and_only_poison_is_terminal() {
        use crate::ipc::messages::DrainErrorClass;
        assert_eq!(
            DrainErrorClass::from(&ControlLockError::Timeout),
            DrainErrorClass::Retryable,
            "a 2-second contention timeout is a busy daemon, not a broken one; \
             classifying it terminal is what made load produce a permanent \
             not-armed wall"
        );
        assert_eq!(
            DrainErrorClass::from(&ControlLockError::Cancelled),
            DrainErrorClass::Retryable,
            "shutdown is an ordinary lifecycle event and fires on every \
             `systemctl stop` with an operation in flight"
        );
        assert_eq!(
            DrainErrorClass::from(&ControlLockError::Poisoned),
            DrainErrorClass::Terminal,
            "a poisoned lock means a holder panicked mid-mutation; retrying \
             cannot clear it"
        );
    }

    /// The ACK reply must echo the REQUESTED seq on every arm, including the
    /// failure arms. The consumer rejects any reply whose seq differs, so a
    /// failure arm that dropped or recomputed it would break confirmation
    /// entirely rather than merely losing a diagnostic.
    #[test]
    fn the_ack_reply_echoes_the_requested_seq_on_success_and_on_failure() {
        let state = fresh_state("deadbeef", vec![0u8; 32]);
        let mut first_connection = served_through(4242);
        // Failure arm: no WAL is wired on this state.
        match handle_audit_drain_ack("req-a", 4242, &state, &mut first_connection) {
            IpcMessage::AuditDrainAckResponse {
                ok,
                last_acked_seq,
                error_class,
                ..
            } => {
                assert!(!ok);
                assert_eq!(last_acked_seq, 4242);
                assert_eq!(error_class.as_deref(), Some("terminal"));
            }
            other => panic!("unexpected ack reply: {other:?}"),
        }
        // Shutdown arm: retryable, and still echoing the requested seq.
        state.mutation_cancel.store(true, Ordering::SeqCst);
        let mut second_connection = served_through(7);
        match handle_audit_drain_ack("req-b", 7, &state, &mut second_connection) {
            IpcMessage::AuditDrainAckResponse {
                ok,
                last_acked_seq,
                error_class,
                ..
            } => {
                assert!(!ok);
                assert_eq!(last_acked_seq, 7);
                assert_eq!(
                    error_class.as_deref(),
                    Some("retryable"),
                    "a stopping daemon must not manufacture a permanent drain fault"
                );
            }
            other => panic!("unexpected ack reply: {other:?}"),
        }
    }

    #[test]
    fn ack_authority_is_bound_to_events_served_on_this_connection() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open_with_cap(&dir.path().join("connection-bound.wal"), 1024 * 1024)
                .unwrap(),
        ));
        {
            let mut writer = wal.lock().unwrap();
            writer.append_critical("{\"event\":0}").unwrap();
            writer.append_critical("{\"event\":1}").unwrap();
        }
        let mut state = fresh_state("connection-bound", Vec::new());
        Arc::get_mut(&mut state).unwrap().wal_writer = Some(Arc::clone(&wal));

        let mut served = ConnectionDrainState::default();
        let first = handle_audit_drain("drain", None, 1, &state);
        served.observe_response(&first);
        assert_eq!(served.served_sequences, [0].into_iter().collect());

        // A guessed sequence beyond the returned batch must not delete the
        // unseen second entry.
        assert!(matches!(
            handle_audit_drain_ack("overshoot", 1, &state, &mut served),
            IpcMessage::AuditDrainAckResponse {
                ok: false,
                truncated_entries: 0,
                ..
            }
        ));
        assert_eq!(
            wal.lock().unwrap().snapshot_after(None, 10).unwrap().len(),
            2
        );

        // Served authority is connection-local. A new authenticated connection
        // cannot reuse another connection's drain result.
        let mut other_connection = ConnectionDrainState::default();
        assert!(matches!(
            handle_audit_drain_ack("cross-connection", 0, &state, &mut other_connection),
            IpcMessage::AuditDrainAckResponse {
                ok: false,
                truncated_entries: 0,
                ..
            }
        ));
        assert_eq!(
            wal.lock().unwrap().snapshot_after(None, 10).unwrap().len(),
            2
        );

        assert!(matches!(
            handle_audit_drain_ack("valid", 0, &state, &mut served),
            IpcMessage::AuditDrainAckResponse {
                ok: true,
                truncated_entries: 1,
                ..
            }
        ));
        let remaining = wal.lock().unwrap().snapshot_after(None, 10).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].seq, 1);
        assert!(served.served_sequences.is_empty());
        assert!(matches!(
            handle_audit_drain_ack("replayed", 0, &state, &mut served),
            IpcMessage::AuditDrainAckResponse { ok: false, .. }
        ));
    }

    #[test]
    fn empty_or_failed_drain_grants_no_ack_authority() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open_with_cap(&dir.path().join("empty.wal"), 1024 * 1024).unwrap(),
        ));
        let mut state = fresh_state("empty", Vec::new());
        Arc::get_mut(&mut state).unwrap().wal_writer = Some(wal);
        let mut connection = ConnectionDrainState::default();

        connection.observe_response(&handle_audit_drain("empty", Some(999), 10, &state));
        assert!(connection.served_sequences.is_empty());
        assert!(matches!(
            handle_audit_drain_ack("empty-ack", 999, &state, &mut connection),
            IpcMessage::AuditDrainAckResponse { ok: false, .. }
        ));

        connection.observe_response(&audit_drain_error(
            "failed",
            Some(999),
            None,
            "injected",
            DrainErrorClass::Terminal,
        ));
        assert!(connection.served_sequences.is_empty());
    }

    #[test]
    fn nonzero_cursor_does_not_authorize_an_unserved_lower_hole() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open_with_cap(&dir.path().join("cursor-hole.wal"), 1024 * 1024).unwrap(),
        ));
        {
            let mut writer = wal.lock().unwrap();
            writer.append_critical("{\"event\":0}").unwrap();
            writer.append_critical("{\"event\":1}").unwrap();
        }
        let mut state = fresh_state("cursor-hole", Vec::new());
        Arc::get_mut(&mut state).unwrap().wal_writer = Some(Arc::clone(&wal));
        let mut connection = ConnectionDrainState::default();
        connection.observe_response(&handle_audit_drain("after-zero", Some(0), 1, &state));
        assert_eq!(connection.served_sequences, [1].into_iter().collect());
        assert!(matches!(
            handle_audit_drain_ack("hole", 0, &state, &mut connection),
            IpcMessage::AuditDrainAckResponse { ok: false, .. }
        ));
        assert_eq!(
            wal.lock().unwrap().snapshot_after(None, 10).unwrap().len(),
            2
        );
    }

    #[test]
    fn unavailable_overflow_counter_is_omitted_not_fabricated_as_zero() {
        let state = fresh_state("overflow-unavailable", Vec::new());
        match handle_audit_drain("unwired", None, 1, &state) {
            IpcMessage::AuditDrainResponse {
                wal_overflow_count, ..
            } => assert_eq!(wal_overflow_count, None),
            other => panic!("unexpected response: {other:?}"),
        }
    }

    #[test]
    fn one_served_batch_authorizes_cumulative_ascending_acks_until_its_highest_seq() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open_with_cap(&dir.path().join("ascending-acks.wal"), 1024 * 1024).unwrap(),
        ));
        {
            let mut writer = wal.lock().unwrap();
            for seq in 0..3 {
                writer
                    .append_critical(&format!("{{\"event\":{seq}}}"))
                    .unwrap();
            }
        }
        let mut state = fresh_state("ascending-acks", Vec::new());
        Arc::get_mut(&mut state).unwrap().wal_writer = Some(Arc::clone(&wal));
        let mut connection = ConnectionDrainState::default();
        connection.observe_response(&handle_audit_drain("batch", None, 3, &state));
        assert_eq!(connection.served_sequences, [0, 1, 2].into_iter().collect());

        for seq in 0..=2 {
            assert!(matches!(
                handle_audit_drain_ack("ack", seq, &state, &mut connection),
                IpcMessage::AuditDrainAckResponse { ok: true, .. }
            ));
            assert_eq!(
                connection.served_sequences,
                ((seq + 1)..=2).collect::<BTreeSet<_>>()
            );
        }
        assert!(wal
            .lock()
            .unwrap()
            .snapshot_after(None, 10)
            .unwrap()
            .is_empty());
    }

    /// A drain against a stopping daemon is RETRYABLE, and a drain against a
    /// daemon with no WAL is TERMINAL. Both used to be indistinguishable free
    /// text that the consumer converted into the same permanent fault.
    #[test]
    fn drain_errors_carry_a_retry_class_that_separates_stopping_from_broken() {
        // TERMINAL: no WAL is wired, so no retry can ever produce evidence. This
        // check precedes the stopping check in `handle_audit_drain`, which is why
        // the retryable half below needs a genuinely wired WAL.
        let unwired = fresh_state("deadbeef", vec![0u8; 32]);
        match handle_audit_drain("d-1", None, 10, &unwired) {
            IpcMessage::AuditDrainResponse {
                error, error_class, ..
            } => {
                assert!(error.is_some());
                assert_eq!(error_class.as_deref(), Some("terminal"));
            }
            other => panic!("unexpected drain reply: {other:?}"),
        }

        // RETRYABLE: a healthy, WAL-wired daemon that happens to be stopping.
        let dir = TempDir::new().unwrap();
        let mut wired = fresh_state("deadbeef", vec![0u8; 32]);
        {
            let state = Arc::get_mut(&mut wired).expect("sole owner during setup");
            state.wal_writer = Some(Arc::new(Mutex::new(
                WalWriter::open_with_cap(&dir.path().join("filter.wal"), 1024 * 1024)
                    .expect("open wal"),
            )));
        }
        wired.mutation_cancel.store(true, Ordering::SeqCst);
        match handle_audit_drain("d-2", None, 10, &wired) {
            IpcMessage::AuditDrainResponse {
                error, error_class, ..
            } => {
                assert!(error.is_some());
                assert_eq!(
                    error_class.as_deref(),
                    Some("retryable"),
                    "an ordinary `systemctl stop` must not read as a broken \
                     evidence channel"
                );
            }
            other => panic!("unexpected drain reply: {other:?}"),
        }
    }

    /// `ManifestState` exists to keep three different things from collapsing into
    /// one `false`, so the tokens must stay distinct AND the "are the companion
    /// fields real" question must be answered per state in one place.
    #[test]
    fn manifest_state_tokens_are_distinct_and_only_proven_states_carry_fields() {
        use crate::ipc::messages::ManifestState;
        let all = [
            ManifestState::Ready,
            ManifestState::Empty,
            ManifestState::Unavailable,
            ManifestState::Degraded,
            ManifestState::Unwired,
        ];
        let mut tokens: Vec<&str> = all.iter().map(|s| s.as_str()).collect();
        tokens.sort_unstable();
        tokens.dedup();
        assert_eq!(
            tokens.len(),
            all.len(),
            "two states sharing a wire token would reintroduce the conflation"
        );
        assert!(ManifestState::Ready.companion_fields_are_authoritative());
        assert!(ManifestState::Empty.companion_fields_are_authoritative());
        for indeterminate_or_failed in [
            ManifestState::Unavailable,
            ManifestState::Degraded,
            ManifestState::Unwired,
        ] {
            assert!(
                !indeterminate_or_failed.companion_fields_are_authoritative(),
                "{} must not license reading `loaded_rule_count: 0` as \
                 'this daemon has no rules'",
                indeterminate_or_failed.as_str()
            );
        }
    }

    #[test]
    fn server_binds_and_unlinks_socket() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("filter.sock");
        let signing = SigningKey::generate(&mut OsRng);
        let pk = signing.verifying_key().to_bytes().to_vec();
        let audit = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        let cfg = ServerConfig {
            socket_path: socket.clone(),
            pinned_public_key: pk,
            prompt_timeout: Duration::from_secs(30),
            audit_buffer: Arc::clone(&audit),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: "abc".to_string(),
            decision_engine: test_decision_engine("abc", &audit),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: unsafe { libc::geteuid() },
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
        };
        let server = IpcServer::start(cfg).expect("start");
        assert!(socket.exists());
        let meta = std::fs::metadata(&socket).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, SOCKET_MODE);
        // 0660 is only meaningful together with the group it grants. The socket
        // must carry the runtime directory's group, not whatever egid happened to
        // create it; on a deployed host that directory is root:sanctuary, which is
        // what `server/docs/castle-wall-linux-deploy.md` tells the operator to see.
        assert_eq!(
            meta.gid(),
            std::fs::metadata(dir.path()).unwrap().gid(),
            "the IPC socket must adopt the group of its runtime directory"
        );
        server.stop_and_join();
        assert!(!socket.exists());
    }

    #[test]
    fn mismatched_peer_uid_is_rejected_before_the_signing_challenge() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("filter.sock");
        let signing = SigningKey::generate(&mut OsRng);
        let audit = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        let peer_uid = unsafe { libc::geteuid() };
        let cfg = ServerConfig {
            socket_path: socket.clone(),
            pinned_public_key: signing.verifying_key().to_bytes().to_vec(),
            prompt_timeout: Duration::from_secs(30),
            audit_buffer: Arc::clone(&audit),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: "uid-boundary".to_string(),
            decision_engine: test_decision_engine("uid-boundary", &audit),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: peer_uid.wrapping_add(1),
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
        };
        let server = IpcServer::start(cfg).expect("start");
        let mut stream = UnixStream::connect(&socket).expect("connect reaches UID boundary");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut byte = [0u8; 1];
        let read = stream.read(&mut byte);
        assert!(
            matches!(read, Ok(0)) || read.is_err(),
            "a mismatched SO_PEERCRED UID must receive no challenge bytes"
        );
        std::thread::sleep(Duration::from_millis(50));
        assert!(audit.lock().unwrap().iter().any(|event| {
            event
                .event_canonical_json
                .contains("\"ipc_peer_uid_rejected\"")
                && event
                    .event_canonical_json
                    .contains(&format!("got_uid={peer_uid}"))
        }));
        server.stop_and_join();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn business_peer_credentials_refuse_short_and_nonpositive_pid() {
        let length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let mut credential = libc::ucred {
            pid: 1,
            uid: 1000,
            gid: 1000,
        };
        assert_eq!(checked_business_peer(&credential, length).unwrap(), 1000);
        assert!(
            matches!(checked_business_peer(&credential, length - 1), Err(error) if error.to_string().contains("short peer credential")),
            "short credentials receive a named refusal"
        );
        for pid in [0, -1] {
            credential.pid = pid;
            assert!(
                matches!(checked_business_peer(&credential, length), Err(error) if error.to_string().contains("invalid peer pid")),
                "nonpositive peer pid receives a named refusal"
            );
        }
        let (stream, _other) = UnixStream::pair().unwrap();
        assert_eq!(business_peer_uid_for_stream(&stream).unwrap(), unsafe {
            libc::geteuid()
        });
    }

    #[cfg(target_os = "linux")]
    fn business_config(dir: &TempDir, key: &SigningKey, uid: u32) -> BusinessIpcConfig {
        let mut broker = crate::config::DaemonConfig::defaults_for_fortress("deadbeef");
        broker.linux_runtime_paths = crate::config::LinuxRuntimePaths::isolated_under(dir.path());
        broker.socket_path = dir.path().join("business.sock");
        broker.trusted_service_uid = Some(uid);
        let state = fresh_state("deadbeef", key.verifying_key().to_bytes().to_vec());
        BusinessIpcConfig::checked(
            &broker,
            std::fs::File::open(dir.path()).unwrap(),
            key.verifying_key().to_bytes().to_vec(),
            crate::business_profile::business_delivery::BusinessDeliveryHandle::channel().1,
            BusinessIpcLifecycle {
                shutdown_flag: state.shutdown_flag.clone(),
                audit_buffer: state.audit_buffer.clone(),
                decision_engine: state.decision_engine.clone(),
                live_status: state.live_status.clone(),
                runtime_health: state.runtime_health.clone(),
            },
        )
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "explicit unprivileged Business peer fixture"]
    fn business_peer_gate_precedes_challenge_and_equal_uid_reaches_status() {
        let uid = unsafe { libc::geteuid() };
        assert_ne!(
            uid, 0,
            "this kernel witness requires an unprivileged test process"
        );
        for expected in [uid.checked_add(1).unwrap(), uid] {
            let dir = TempDir::new().unwrap();
            let key = SigningKey::generate(&mut OsRng);
            let config = business_config(&dir, &key, expected);
            let path = config.socket_path.clone();
            let audit = config.audit_buffer.clone();
            let server = IpcServer::start_business(config).unwrap();
            if expected != uid {
                let mut stream = UnixStream::connect(path).unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                assert_eq!(
                    stream.read(&mut [0u8; 1]).unwrap(),
                    0,
                    "Business mismatched kernel UID receives no challenge"
                );
                assert!(audit
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|e| e.event_canonical_json.contains("ipc_peer_uid_rejected")));
            } else {
                let mut stream = run_handshake_client_thread(path, key, "deadbeef".into())
                    .join()
                    .unwrap()
                    .unwrap();
                write_envelope(&mut stream, &status_request_envelope()).unwrap();
                let body = read_one_frame(&mut stream, &mut Vec::new(), Duration::from_secs(2))
                    .unwrap()
                    .unwrap();
                assert!(matches!(
                    parse_envelope(&body).unwrap().params,
                    IpcMessage::StatusResponse { .. }
                ));
            }
            server.stop_and_join();
        }
    }

    #[cfg(all(target_os = "linux", feature = "test-isolation"))]
    #[test]
    fn genuine_legacy_probe_observes_real_drain_signing() {
        let root = TempDir::new().unwrap();
        let selection = match crate::config::select_profile(
            &crate::config::SelectorRoots::isolated_under(root.path()),
            &[],
        ) {
            crate::config::ProfileSelection::LegacyV1(selection) => selection,
            other => panic!("isolated Legacy selection: {other:?}"),
        };
        let probe = Arc::new(
            ProducerSigner::load_or_generate(
                &selection,
                &root.path().join("probe.key"),
                &root.path().join("probe.pub"),
            )
            .unwrap(),
        );
        let wal = Arc::new(Mutex::new(
            WalWriter::open_with_cap(&root.path().join("legacy.wal"), 1024 * 1024).unwrap(),
        ));
        wal.lock()
            .unwrap()
            .append_critical("{\"operation\":\"test\"}")
            .unwrap();
        let mut state = fresh_state("deadbeef", Vec::new());
        let inner = Arc::get_mut(&mut state).unwrap();
        inner.wal_writer = Some(wal);
        inner.producer_signer = Some(probe.clone());
        let IpcMessage::AuditDrainResponse {
            events,
            error: None,
            ..
        } = handle_audit_drain("probe", None, 1, &state)
        else {
            panic!("Legacy drain output");
        };
        assert_eq!(events.len(), 1);
        assert!(events[0].producer_signature_b64url.is_some());
        assert_eq!(
            probe.raw_sign_calls_for_test(),
            1,
            "genuine Legacy drain reaches production raw signing"
        );
    }

    #[test]
    fn audit_drain_without_a_wal_is_an_explicit_failure() {
        let state = fresh_state("wal-unwired", Vec::new());
        let mut connection = served_through(1);
        assert!(matches!(
            handle_audit_drain("drain-unwired", None, 100, &state),
            IpcMessage::AuditDrainResponse {
                events,
                error: Some(error),
                ..
            } if events.is_empty() && error.contains("not wired")
        ));
        assert!(matches!(
            handle_audit_drain_ack("ack-unwired", 1, &state, &mut connection),
            IpcMessage::AuditDrainAckResponse {
                ok: false,
                error: Some(error),
                ..
            } if error.contains("not wired")
        ));
    }

    #[test]
    fn wal_lock_poisoning_is_reported_for_drain_and_ack() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open(&dir.path().join("poisoned.wal")).unwrap(),
        ));
        let poison = Arc::clone(&wal);
        let _ = std::thread::spawn(move || {
            let _guard = poison.lock().unwrap();
            panic!("poison WAL mutex");
        })
        .join();
        let mut state = fresh_state("wal-poisoned", Vec::new());
        Arc::get_mut(&mut state).unwrap().wal_writer = Some(wal);
        let mut connection = served_through(1);

        assert!(matches!(
            handle_audit_drain("drain-poisoned", None, 100, &state),
            IpcMessage::AuditDrainResponse {
                error: Some(error),
                ..
            } if error.contains("poisoned")
        ));
        assert!(matches!(
            handle_audit_drain_ack("ack-poisoned", 1, &state, &mut connection),
            IpcMessage::AuditDrainAckResponse {
                ok: false,
                error: Some(error),
                ..
            } if error.contains("poisoned")
        ));
    }

    #[test]
    fn audit_drain_clamps_untrusted_event_count_and_reports_lookahead() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open_with_cap(&dir.path().join("bounded.wal"), 8 * 1024 * 1024).unwrap(),
        ));
        {
            let mut writer = wal.lock().unwrap();
            for index in 0..300 {
                writer
                    .append_critical(&format!("{{\"event\":{index}}}"))
                    .unwrap();
            }
        }
        let mut state = fresh_state("wal-bounded", Vec::new());
        Arc::get_mut(&mut state).unwrap().wal_writer = Some(wal);

        match handle_audit_drain("drain-bounded", None, u32::MAX, &state) {
            IpcMessage::AuditDrainResponse {
                events,
                next_after_seq,
                more_pending,
                error: None,
                ..
            } => {
                assert_eq!(events.len(), MAX_AUDIT_DRAIN_EVENTS);
                assert_eq!(next_after_seq, Some((MAX_AUDIT_DRAIN_EVENTS - 1) as u64));
                assert!(more_pending);
            }
            other => panic!("expected bounded audit drain response, got {other:?}"),
        }
    }

    #[test]
    fn audit_drain_never_builds_an_oversized_encoded_response() {
        // Named so the resume cap below is derived from the fixture rather than
        // written as a bare literal: WAL_ROWS rows of PAYLOAD_BYTES each is
        // roughly 18 MB of WAL, comfortably inside WAL_CAP_BYTES.
        const WAL_ROWS: usize = 60;
        const PAYLOAD_BYTES: usize = 300 * 1024;
        const WAL_CAP_BYTES: u64 = 32 * 1024 * 1024;

        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open_with_cap(&dir.path().join("byte-bounded.wal"), WAL_CAP_BYTES).unwrap(),
        ));
        let large_value = "x".repeat(PAYLOAD_BYTES);
        {
            let mut writer = wal.lock().unwrap();
            for index in 0..WAL_ROWS {
                writer
                    .append_metric(&format!(
                        "{{\"event\":{index},\"payload\":\"{large_value}\"}}"
                    ))
                    .unwrap();
            }
        }
        let mut state = fresh_state("wal-byte-bounded", Vec::new());
        Arc::get_mut(&mut state).unwrap().wal_writer = Some(wal);

        // The loop exists because WAL snapshot validation is bounded work per
        // call (`CONTROL_OPERATION_BUDGET`) that resumes from its retained
        // cursor on the next call with the same cursor and limit, so one call
        // completing an ~18 MB validation is a property of a fast machine and
        // never a contract; the drain's byte bound is what this test proves,
        // not the number of calls the validation takes.
        //
        // Cap derivation: `WalWriter::snapshot_after_bounded` tests its deadline
        // before each line read, so every resumed call consumes at least one WAL
        // line; the snapshot walks WAL_ROWS lines plus one zero-length read at
        // EOF, and RESUME_CALL_SLACK absorbs a call whose budget expires before
        // its first read.
        const RESUME_CALL_SLACK: usize = 4;
        const MAX_SNAPSHOT_RESUME_CALLS: usize = WAL_ROWS + 1 + RESUME_CALL_SLACK;
        let mut completed = None;
        for _ in 0..MAX_SNAPSHOT_RESUME_CALLS {
            let attempt = handle_audit_drain("drain-byte-bounded", None, u32::MAX, &state);
            // Match the handler's own classification enum, not the message text:
            // an in-progress bounded snapshot is exactly the Retryable class.
            let still_validating = matches!(
                &attempt,
                IpcMessage::AuditDrainResponse {
                    error: Some(_),
                    error_class: Some(class),
                    ..
                } if class.as_str() == DrainErrorClass::Retryable.as_str()
            );
            if !still_validating {
                completed = Some(attempt);
                break;
            }
        }
        let response = completed.unwrap_or_else(|| {
            panic!(
                "bounded WAL snapshot never completed within {MAX_SNAPSHOT_RESUME_CALLS} resumed audit_drain calls"
            )
        });
        let event_count = match &response {
            IpcMessage::AuditDrainResponse {
                events,
                more_pending,
                error: None,
                ..
            } => {
                assert!(*more_pending);
                events.len()
            }
            other => panic!("expected byte-bounded audit drain response, got {other:?}"),
        };
        assert!(event_count > 0 && event_count < WAL_ROWS);
        let envelope = MessageEnvelope {
            jsonrpc: "2.0".to_string(),
            method: format!("{}.audit_drain_response", IPC_NAMESPACE),
            params: response,
        };
        assert!(serde_json::to_vec(&envelope).unwrap().len() <= MAX_OUTBOUND_BODY_BYTES);
    }

    #[test]
    fn wal_lock_contention_retries_then_fails_explicitly_at_its_budget() {
        let mutex = Mutex::new(());
        let _held = mutex.lock().unwrap();
        let cancelled = AtomicBool::new(false);
        let started = Instant::now();
        let result = lock_control(&mutex, &cancelled, Duration::from_millis(20));
        assert!(matches!(result, Err(ControlLockError::Timeout)));
        assert!(started.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn server_rejects_stale_socket_then_rebinds() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("filter.sock");
        let signing = SigningKey::generate(&mut OsRng);
        let pk = signing.verifying_key().to_bytes().to_vec();
        let audit = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        // Pre-create a real socket at the path to simulate stale state.
        let _stale = UnixListener::bind(&socket).unwrap();
        drop(_stale);
        assert!(socket.exists());

        let cfg = ServerConfig {
            socket_path: socket.clone(),
            pinned_public_key: pk,
            prompt_timeout: Duration::from_secs(30),
            audit_buffer: Arc::clone(&audit),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: "abc".to_string(),
            decision_engine: test_decision_engine("abc", &audit),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: unsafe { libc::geteuid() },
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
        };
        let server = IpcServer::start(cfg).expect("start despite stale");
        server.stop_and_join();
    }

    #[test]
    fn second_daemon_cannot_unlink_or_replace_a_live_owner_socket() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("single-owner.sock");
        let audit = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        let make_config = || ServerConfig {
            socket_path: socket.clone(),
            pinned_public_key: SigningKey::generate(&mut OsRng)
                .verifying_key()
                .to_bytes()
                .to_vec(),
            prompt_timeout: Duration::from_secs(30),
            audit_buffer: Arc::clone(&audit),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: "single-owner".to_string(),
            decision_engine: test_decision_engine("single-owner", &audit),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: unsafe { libc::geteuid() },
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
        };
        let first = IpcServer::start(make_config()).expect("first owner");
        assert!(matches!(
            IpcServer::start(make_config()),
            Err(IpcServerError::Bind(_))
        ));
        assert!(
            UnixStream::connect(&socket).is_ok(),
            "first listener must survive"
        );
        first.stop_and_join();
    }

    #[test]
    fn handshake_round_trip_against_real_server() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("filter.sock");
        let signing = SigningKey::generate(&mut OsRng);
        let pk = signing.verifying_key().to_bytes().to_vec();
        let audit = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        let cfg = ServerConfig {
            socket_path: socket.clone(),
            pinned_public_key: pk,
            prompt_timeout: Duration::from_secs(30),
            audit_buffer: Arc::clone(&audit),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: "fortress-x".to_string(),
            decision_engine: test_decision_engine("fortress-x", &audit),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: unsafe { libc::geteuid() },
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
        };
        let server = IpcServer::start(cfg).expect("start");
        let client_handle =
            run_handshake_client_thread(socket.clone(), signing, "fortress-x".to_string());
        // Wait for the connection thread to finish the handshake.
        let mut stream = client_handle.join().unwrap().expect("handshake");
        // Send a status request and verify a status response comes back.
        let request = MessageEnvelope {
            jsonrpc: "2.0".to_string(),
            method: format!("{}.status_request", IPC_NAMESPACE),
            params: IpcMessage::StatusRequest {
                request_id: "abc-123".to_string(),
            },
        };
        let body = serde_json::to_string(&request).unwrap();
        stream.write_all(&frame(&body)).unwrap();
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let reply_body = read_one_frame(&mut stream, &mut buf, Duration::from_secs(2))
            .unwrap()
            .unwrap();
        let reply_env: MessageEnvelope = serde_json::from_str(&reply_body).unwrap();
        match reply_env.params {
            IpcMessage::StatusResponse { request_id, .. } => assert_eq!(request_id, "abc-123"),
            other => panic!("unexpected reply {:?}", other),
        }
        // Verify ipc_handshake_accepted made it into the audit buffer.
        let saw_handshake_event = audit.lock().unwrap().iter().any(|e| {
            e.event_canonical_json
                .contains("\"ipc_handshake_accepted\"")
        });
        assert!(
            saw_handshake_event,
            "expected ipc_handshake_accepted audit entry"
        );
        server.stop_and_join();
    }

    #[test]
    fn handshake_with_bad_key_is_rejected() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("filter.sock");
        let server_signing = SigningKey::generate(&mut OsRng);
        let attacker_signing = SigningKey::generate(&mut OsRng);
        let pk = server_signing.verifying_key().to_bytes().to_vec();
        let audit = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        let cfg = ServerConfig {
            socket_path: socket.clone(),
            pinned_public_key: pk,
            prompt_timeout: Duration::from_secs(30),
            audit_buffer: Arc::clone(&audit),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: "f".to_string(),
            decision_engine: test_decision_engine("f", &audit),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: unsafe { libc::geteuid() },
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
        };
        let server = IpcServer::start(cfg).expect("start");
        let client_handle =
            run_handshake_client_thread(socket.clone(), attacker_signing, "f".to_string());
        // Client returns a stream after sending the response; the server
        // closes the connection upon verifying the bad signature. The
        // client side will not error on send, but subsequent reads will
        // see EOF.
        let stream_result = client_handle.join().unwrap();
        let mut stream = stream_result.expect("connect+send");
        let mut buf = [0u8; 16];
        let read = stream.read(&mut buf);
        assert!(matches!(read, Ok(0)) || read.is_err());
        // The audit log should record ipc_handshake_rejected.
        // Allow a brief moment for the server thread to write the audit.
        std::thread::sleep(Duration::from_millis(50));
        let saw_rejection = audit.lock().unwrap().iter().any(|e| {
            e.event_canonical_json
                .contains("\"ipc_handshake_rejected\"")
        });
        assert!(saw_rejection, "expected handshake rejection audit");
        server.stop_and_join();
    }

    #[test]
    fn trusted_uid_active_limit_rejects_the_next_client_without_spawning_a_handler() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("filter.sock");
        let signing = SigningKey::generate(&mut OsRng);
        let audit = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        let cfg = ServerConfig {
            socket_path: socket.clone(),
            pinned_public_key: signing.verifying_key().to_bytes().to_vec(),
            prompt_timeout: Duration::from_secs(30),
            audit_buffer: Arc::clone(&audit),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: "limit-test".to_string(),
            decision_engine: test_decision_engine("limit-test", &audit),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: unsafe { libc::geteuid() },
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
        };
        let server = IpcServer::start(cfg).expect("start");

        // Complete authentication so every admitted connection sits in the
        // 120-second post-auth idle read, rather than expiring at the 5-second
        // handshake deadline while the cap is filled.
        let mut admitted = Vec::with_capacity(MAX_PREAUTH_PER_TRUSTED_UID);
        for _ in 0..MAX_PREAUTH_PER_TRUSTED_UID {
            admitted.push(
                run_handshake_client_thread(
                    socket.clone(),
                    signing.clone(),
                    "limit-test".to_string(),
                )
                .join()
                .unwrap()
                .expect("admitted authenticated client"),
            );
        }

        let mut rejected = UnixStream::connect(&socket).expect("overflow connect reaches listener");
        rejected
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut one = [0u8; 1];
        let read = rejected.read(&mut one);
        assert!(
            matches!(read, Ok(0)) || read.is_err(),
            "overflow client must be closed without receiving a challenge"
        );
        assert!(audit.lock().unwrap().iter().any(|event| {
            event
                .event_canonical_json
                .contains("\"ipc_preauth_admission_rejected\"")
                && event
                    .event_canonical_json
                    .contains("per_uid_preauth_active_exceeded")
        }));

        server.stop_and_join();
        drop(admitted);
    }

    #[test]
    fn shutdown_interrupts_idle_handler_and_joins_well_before_idle_timeout() {
        let dir = TempDir::new().unwrap();
        let socket = dir.path().join("filter.sock");
        let signing = SigningKey::generate(&mut OsRng);
        let audit = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(86_400),
        )));
        let cfg = ServerConfig {
            socket_path: socket.clone(),
            pinned_public_key: signing.verifying_key().to_bytes().to_vec(),
            prompt_timeout: Duration::from_secs(30),
            audit_buffer: Arc::clone(&audit),
            daemon_shutdown_request: Arc::new(AtomicBool::new(false)),
            fatal_control_path: Arc::new(AtomicBool::new(false)),
            shutdown_flag: Arc::new(AtomicBool::new(false)),
            fortress_id: "shutdown-test".to_string(),
            decision_engine: test_decision_engine("shutdown-test", &audit),
            wal_writer: None,
            producer_signer: None,
            live_status: Arc::new(LiveStatus::activating()),
            trusted_service_uid: unsafe { libc::geteuid() },
            runtime_health: Arc::new(RuntimeHealthView::new()),
            wal_control_progress: Arc::new(AtomicUsize::new(0)),
            drain_recovery_only: Arc::new(AtomicBool::new(false)),
        };
        let server = IpcServer::start(cfg).expect("start");
        let mut client =
            run_handshake_client_thread(socket.clone(), signing, "shutdown-test".to_string())
                .join()
                .unwrap()
                .expect("authenticated idle client");
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let started = Instant::now();
        server.stop_and_join();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "tracked stream shutdown must wake and join the 120-second idle handler"
        );
        let mut one = [0u8; 1];
        let read = client.read(&mut one);
        assert!(matches!(read, Ok(0)) || read.is_err());
        assert!(!socket.exists());
        assert!(UnixStream::connect(&socket).is_err());
    }
}
