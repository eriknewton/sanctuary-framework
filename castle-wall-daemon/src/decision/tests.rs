// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use base64::Engine as _;
    use ed25519_dalek::{Signer, SigningKey};
    use tempfile::TempDir;

    struct Fixture {
        _dir: TempDir,
        policy_dir: std::path::PathBuf,
        signing: SigningKey,
        store: Arc<Mutex<ManifestStore>>,
        wal: Arc<Mutex<WalWriter>>,
        ring: Arc<Mutex<AuditRingBuffer>>,
        diagnostics: Arc<Mutex<Vec<String>>>,
        engine: DecisionEngine,
    }

    const FORTRESS: &str = "deadbeef";

    fn fixture() -> Fixture {
        fixture_with_ids(FORTRESS, FORTRESS)
    }

    fn fixture_with_ids(engine_fortress: &str, manifest_fortress: &str) -> Fixture {
        let dir = TempDir::new().unwrap();
        let policy_dir = dir.path().join("policy");
        std::fs::create_dir_all(&policy_dir).unwrap();
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let store = Arc::new(Mutex::new(ManifestStore::new(
            policy_dir.clone(),
            dir.path().join("pinned.key"),
            signing.verifying_key().to_bytes(),
            manifest_fortress.to_string(),
        )));
        let wal = Arc::new(Mutex::new(
            WalWriter::open(&dir.path().join("audit.wal")).unwrap(),
        ));
        // 64 * 1024 bytes and 60s TTL: both far larger than any single test's
        // audit volume and runtime, so capacity- or time-based eviction never
        // interferes with what a fixture's assertions expect to still be in
        // the ring; the value is a headroom margin, not a tuned production
        // capacity.
        let ring = Arc::new(Mutex::new(AuditRingBuffer::new(
            64 * 1024,
            Duration::from_secs(60),
        )));
        let diagnostics = Arc::new(Mutex::new(Vec::<String>::new()));
        let diagnostic_sink = {
            let diagnostics = Arc::clone(&diagnostics);
            Arc::new(move |line: &str| diagnostics.lock().unwrap().push(line.to_string()))
        };
        let engine = DecisionEngine::new_with_mutation_cancel_and_diagnostic_sink(
            engine_fortress.to_string(),
            Some(Arc::clone(&store)),
            Some(Arc::clone(&wal)),
            Arc::clone(&ring),
            Arc::new(AtomicBool::new(false)),
            diagnostic_sink,
        );
        Fixture {
            _dir: dir,
            policy_dir,
            signing,
            store,
            wal,
            ring,
            diagnostics,
            engine,
        }
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(bytes))
    }

    /// One signed manifest bundle: the manifest bytes plus its rule files.
    /// The ceiling every fixture manifest admits unless a test asks for another.
    /// Named so a test that means to CHANGE the ceiling can, which a hard-coded
    /// literal in the helper quietly prevented.
    const FIXTURE_CEILING: u32 = 500;
    // Fixture UIDs sit above the policy's system-uid ceiling and below sentinel
    // values, so they model ordinary mapped principals on every host.
    const TEST_AGENT_UID: u32 = 60_123;

    fn signed_bundle(
        signing: &SigningKey,
        generation: u64,
        agent_uid: Option<u32>,
        gate_uid: Option<u32>,
        rule_id: &str,
    ) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
        signed_bundle_with_fortress_ceiling_disposition(
            FORTRESS,
            signing,
            generation,
            agent_uid,
            gate_uid,
            FIXTURE_CEILING,
            rule_id,
            &[],
            "allow",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn signed_bundle_with_ceiling(
        signing: &SigningKey,
        generation: u64,
        agent_uid: Option<u32>,
        gate_uid: Option<u32>,
        ceiling: u32,
        rule_id: &str,
        scope_agent_ids: &[String],
    ) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
        signed_bundle_with_fortress_ceiling_disposition(
            FORTRESS,
            signing,
            generation,
            agent_uid,
            gate_uid,
            ceiling,
            rule_id,
            scope_agent_ids,
            "allow",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn signed_bundle_with_fortress_ceiling_disposition(
        fortress_id: &str,
        signing: &SigningKey,
        generation: u64,
        agent_uid: Option<u32>,
        gate_uid: Option<u32>,
        ceiling: u32,
        rule_id: &str,
        scope_agent_ids: &[String],
        disposition: &str,
    ) -> (Vec<u8>, Vec<(String, Vec<u8>)>) {
        use crate::manifest::verify::{
            AgentOrigin, AllowlistManifest, ManifestRuleEntry, ManifestSignature, SignedManifest,
        };
        let rule_file = format!("{rule_id}.json");
        let rule_body = if scope_agent_ids.is_empty() {
            format!(
                "{{\"id\":\"{rule_id}\",\"schema_version\":1,\"created_at\":\"2026-09-19T00:00:00Z\",\
                 \"match\":{{\"ip\":[\"203.0.113.7\"]}},\"disposition\":\"{disposition}\"}}"
            )
            .into_bytes()
        } else {
            serde_json::to_vec(&serde_json::json!({
                "id": rule_id,
                "schema_version": crate::constants::SCHEMA_VERSION_V1,
                "created_at": "2026-09-19T00:00:00Z",
                "match": { "ip": ["203.0.113.7"] },
                "scope": { "agent_ids": scope_agent_ids },
                "disposition": disposition
            }))
            .unwrap()
        };
        let habeas_file = format!("{}.json", crate::habeas::HABEAS_LOCAL_RULE_ID);
        let habeas_body = crate::habeas::HABEAS_LOCAL_RULE_BODY.as_bytes().to_vec();
        let manifest = AllowlistManifest {
            schema_version: crate::constants::SCHEMA_VERSION_V1,
            fortress_id: fortress_id.to_string(),
            issued_at: "2026-09-19T00:00:00Z".to_string(),
            generation,
            agent_origin: agent_uid.map(|uid| AgentOrigin {
                mode: "uid".to_string(),
                egress_helper_signing_id: None,
                egress_helper_team_id: None,
                agent_runtime_port_range: None,
                agent_uid: Some(uid),
                gate_uid,
                system_uid_allow_ceiling: ceiling,
            }),
            operator_baseline: None,
            rules: vec![
                ManifestRuleEntry {
                    rule_id: rule_id.to_string(),
                    file: rule_file.clone(),
                    sha256: sha256_hex(&rule_body),
                },
                ManifestRuleEntry {
                    rule_id: crate::habeas::HABEAS_LOCAL_RULE_ID.to_string(),
                    file: habeas_file.clone(),
                    sha256: sha256_hex(&habeas_body),
                },
            ],
        };
        let canonical = crate::manifest::canonical_json::canonicalize_to_bytes(
            &serde_json::to_value(&manifest).unwrap(),
        )
        .unwrap();
        let signature = signing.sign(&canonical);
        let signed = SignedManifest {
            manifest,
            signature: ManifestSignature {
                signature_scheme: crate::constants::SIGNATURE_SCHEME_V1.to_string(),
                signing_key_id: crate::crypto::castle_wall_signing_key_id(
                    &signing.verifying_key().to_bytes(),
                )
                .unwrap(),
                signature_b64url: base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(signature.to_bytes()),
            },
        };
        (
            serde_json::to_vec_pretty(&signed).unwrap(),
            vec![(rule_file, rule_body), (habeas_file, habeas_body)],
        )
    }

    fn write_policy(
        policy_dir: &std::path::Path,
        signing: &SigningKey,
        generation: u64,
        agent_uid: Option<u32>,
        gate_uid: Option<u32>,
        rule_id: &str,
    ) {
        write_policy_with_ceiling(
            policy_dir,
            signing,
            generation,
            agent_uid,
            gate_uid,
            FIXTURE_CEILING,
            rule_id,
            &[],
        )
    }

    fn write_policy_with_fortress(
        policy_dir: &std::path::Path,
        signing: &SigningKey,
        fortress_id: &str,
        generation: u64,
        agent_uid: Option<u32>,
        gate_uid: Option<u32>,
        rule_id: &str,
    ) {
        write_policy_with_fortress_disposition(
            policy_dir,
            signing,
            fortress_id,
            generation,
            agent_uid,
            gate_uid,
            rule_id,
            "allow",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn write_policy_with_fortress_disposition(
        policy_dir: &std::path::Path,
        signing: &SigningKey,
        fortress_id: &str,
        generation: u64,
        agent_uid: Option<u32>,
        gate_uid: Option<u32>,
        rule_id: &str,
        disposition: &str,
    ) {
        use crate::manifest::{MANIFEST_FILENAME, RULES_SUBDIR};
        let (manifest_bytes, rules) = signed_bundle_with_fortress_ceiling_disposition(
            fortress_id,
            signing,
            generation,
            agent_uid,
            gate_uid,
            FIXTURE_CEILING,
            rule_id,
            &[],
            disposition,
        );
        std::fs::create_dir_all(policy_dir.join(RULES_SUBDIR)).unwrap();
        for (name, body) in rules {
            std::fs::write(policy_dir.join(RULES_SUBDIR).join(name), body).unwrap();
        }
        std::fs::write(policy_dir.join(MANIFEST_FILENAME), manifest_bytes).unwrap();
    }

    #[allow(clippy::too_many_arguments)]
    fn write_policy_with_ceiling(
        policy_dir: &std::path::Path,
        signing: &SigningKey,
        generation: u64,
        agent_uid: Option<u32>,
        gate_uid: Option<u32>,
        ceiling: u32,
        rule_id: &str,
        scope_agent_ids: &[String],
    ) {
        use crate::manifest::{MANIFEST_FILENAME, RULES_SUBDIR};
        let (manifest_bytes, rules) = signed_bundle_with_ceiling(
            signing,
            generation,
            agent_uid,
            gate_uid,
            ceiling,
            rule_id,
            scope_agent_ids,
        );
        std::fs::create_dir_all(policy_dir.join(RULES_SUBDIR)).unwrap();
        for (name, body) in rules {
            std::fs::write(policy_dir.join(RULES_SUBDIR).join(name), body).unwrap();
        }
        std::fs::write(policy_dir.join(MANIFEST_FILENAME), manifest_bytes).unwrap();
    }

    fn write_policy_with_scope(
        policy_dir: &std::path::Path,
        signing: &SigningKey,
        generation: u64,
        agent_uid: u32,
        scope_agent_ids: &[String],
        rule_id: &str,
    ) {
        write_policy_with_fortress_scope(
            policy_dir,
            signing,
            FORTRESS,
            generation,
            agent_uid,
            scope_agent_ids,
            rule_id,
        )
    }

    fn write_policy_with_fortress_scope(
        policy_dir: &std::path::Path,
        signing: &SigningKey,
        fortress_id: &str,
        generation: u64,
        agent_uid: u32,
        scope_agent_ids: &[String],
        rule_id: &str,
    ) {
        use crate::manifest::{MANIFEST_FILENAME, RULES_SUBDIR};
        let (manifest_bytes, rules) = signed_bundle_with_fortress_ceiling_disposition(
            fortress_id,
            signing,
            generation,
            Some(agent_uid),
            None,
            FIXTURE_CEILING,
            rule_id,
            scope_agent_ids,
            "allow",
        );
        std::fs::create_dir_all(policy_dir.join(RULES_SUBDIR)).unwrap();
        for (name, body) in rules {
            std::fs::write(policy_dir.join(RULES_SUBDIR).join(name), body).unwrap();
        }
        std::fs::write(policy_dir.join(MANIFEST_FILENAME), manifest_bytes).unwrap();
    }

    fn write_policy_with_agent_origin_json(
        policy_dir: &std::path::Path,
        signing: &SigningKey,
        agent_origin: serde_json::Value,
    ) {
        use crate::manifest::{MANIFEST_FILENAME, RULES_SUBDIR};
        let rule_file = "r1.json";
        let rule_body = br#"{"id":"r1","schema_version":1,"created_at":"2026-09-19T00:00:00Z","match":{"ip":["203.0.113.7"]},"disposition":"allow"}"#.to_vec();
        let habeas_file = format!("{}.json", crate::habeas::HABEAS_LOCAL_RULE_ID);
        let habeas_body = crate::habeas::HABEAS_LOCAL_RULE_BODY.as_bytes().to_vec();
        let manifest = serde_json::json!({
            "schema_version": crate::constants::SCHEMA_VERSION_V1,
            "fortress_id": FORTRESS,
            "issued_at": "2026-09-19T00:00:00Z",
            "generation": 1,
            "agent_origin": agent_origin,
            "rules": [
                {
                    "rule_id": rule_file.trim_end_matches(".json"),
                    "file": rule_file,
                    "sha256": sha256_hex(&rule_body)
                },
                {
                    "rule_id": crate::habeas::HABEAS_LOCAL_RULE_ID,
                    "file": habeas_file,
                    "sha256": sha256_hex(&habeas_body)
                }
            ]
        });
        let canonical = crate::manifest::canonical_json::canonicalize_to_bytes(&manifest).unwrap();
        let signature = signing.sign(&canonical);
        let envelope = serde_json::json!({
            "manifest": manifest,
            "signature": {
                "signature_scheme": crate::constants::SIGNATURE_SCHEME_V1,
                "signing_key_id": crate::crypto::castle_wall_signing_key_id(
                    &signing.verifying_key().to_bytes(),
                )
                .unwrap(),
                "signature_b64url": base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .encode(signature.to_bytes())
            }
        });
        std::fs::create_dir_all(policy_dir.join(RULES_SUBDIR)).unwrap();
        std::fs::write(policy_dir.join(RULES_SUBDIR).join(rule_file), rule_body).unwrap();
        std::fs::write(policy_dir.join(RULES_SUBDIR).join(habeas_file), habeas_body).unwrap();
        std::fs::write(
            policy_dir.join(MANIFEST_FILENAME),
            serde_json::to_vec(&envelope).unwrap(),
        )
        .unwrap();
    }

    fn manifest_generation_and_signature(policy_dir: &std::path::Path) -> (u64, String) {
        let manifest_path = policy_dir.join(crate::manifest::MANIFEST_FILENAME);
        let raw = std::fs::read(&manifest_path).unwrap();
        let signed: crate::manifest::verify::SignedManifest = serde_json::from_slice(&raw).unwrap();
        (
            signed.manifest.generation,
            signed.signature.signature_b64url,
        )
    }

    fn write_high_water_for_current_manifest(policy_dir: &std::path::Path) -> serde_json::Value {
        write_high_water_for_current_manifest_with_fortress(policy_dir, FORTRESS)
    }

    fn write_high_water_for_current_manifest_with_fortress(
        policy_dir: &std::path::Path,
        fortress_id: &str,
    ) -> serde_json::Value {
        let (generation, manifest_signature_b64url) = manifest_generation_and_signature(policy_dir);
        let high_water = serde_json::json!({
            "fortress_id": fortress_id,
            "generation": generation,
            "manifest_signature_b64url": manifest_signature_b64url,
        });
        std::fs::write(
            policy_dir.join(crate::manifest::store::MANIFEST_HIGH_WATER_FILENAME),
            serde_json::to_vec(&high_water).unwrap(),
        )
        .unwrap();
        high_water
    }

    fn read_high_water_fixture(policy_dir: &std::path::Path) -> serde_json::Value {
        let raw =
            std::fs::read(policy_dir.join(crate::manifest::store::MANIFEST_HIGH_WATER_FILENAME))
                .unwrap();
        serde_json::from_slice(&raw).unwrap()
    }

    fn audit_operations(wal: &Arc<Mutex<WalWriter>>) -> Vec<String> {
        // 100: a snapshot cap far above any test's operation count, so this
        // helper returns the whole audit trail a fixture wrote rather than a
        // truncated prefix of it; not a tuned production limit.
        wal.lock()
            .unwrap()
            .snapshot_after(None, 100)
            .unwrap()
            .iter()
            .map(|entry| {
                let row: serde_json::Value =
                    serde_json::from_str(&entry.event_canonical_json).unwrap();
                row["operation"].as_str().unwrap_or_default().to_string()
            })
            .collect()
    }

    fn evaluation_request(agent_id: String, ip: &str) -> EvaluationRequest {
        EvaluationRequest {
            agent_id,
            agent_template: "claude-code".to_string(),
            dest_host: Some("api.example.com".to_string()),
            dest_ip: Some(ip.to_string()),
            dest_port: 443,
            dest_protocol: "tcp".to_string(),
            opaque: false,
        }
    }

    fn wal_len(wal: &Arc<Mutex<WalWriter>>) -> usize {
        wal.lock().unwrap().snapshot_after(None, 100).unwrap().len()
    }

    fn ring_len(ring: &Arc<Mutex<AuditRingBuffer>>) -> usize {
        ring.lock().unwrap().len()
    }

    fn assert_unattributed_without_audit(
        f: &Fixture,
        outcome: &EvaluationOutcome,
        baseline_wal: usize,
        baseline_ring: usize,
        baseline_counter: u64,
    ) {
        assert!(matches!(outcome.evidence, OutcomeEvidence::Unattributed));
        assert!(matches!(
            outcome.verdict(),
            Verdict::Deny {
                reason: DeniedReason::DefaultDeny
            }
        ));
        assert!(outcome.wal_seq().is_none());
        assert!(outcome.event_canonical_json().is_none());
        assert_eq!(wal_len(&f.wal), baseline_wal);
        assert_eq!(ring_len(&f.ring), baseline_ring);
        assert_eq!(
            f.engine.unattributed_attempts_for_test(),
            baseline_counter + 1
        );
    }

    fn fixture_with_confined_cell_and_no_snapshot(
        engine_fortress: &str,
        cell_fortress: &str,
    ) -> Fixture {
        let f = fixture_with_ids(engine_fortress, cell_fortress);
        write_policy_with_fortress(
            &f.policy_dir,
            &f.signing,
            cell_fortress,
            1,
            Some(TEST_AGENT_UID),
            None,
            "r1",
        );
        write_high_water_for_current_manifest_with_fortress(&f.policy_dir, cell_fortress);
        write_policy_with_fortress_scope(
            &f.policy_dir,
            &f.signing,
            cell_fortress,
            2,
            TEST_AGENT_UID,
            &[format!("agent-{TEST_AGENT_UID}")],
            "r2",
        );
        let err = f.engine.reload_manifest_authorized_at_boot().unwrap_err();
        assert!(matches!(err, ManifestReloadAuthorizationError::Verify(_)));
        assert!(f.store.lock().unwrap().current_snapshot().is_none());
        assert!(matches!(
            f.engine.armed_identity().map(|identity| identity.subject()),
            Some(AdmittedSubject::Confined {
                agent_uid: TEST_AGENT_UID,
                ceiling: FIXTURE_CEILING,
                gate_uid: None,
            })
        ));
        f
    }

    #[test]
    fn should_log_is_exactly_the_power_of_two_schedule() {
        for n in 0..=4096 {
            assert_eq!(should_log(n), n.is_power_of_two(), "{n}");
        }
        assert!(!should_log(0));
        assert!(!should_log(u64::MAX));
    }

    #[test]
    fn resolve_audit_subject_accepts_only_the_admitted_confined_uid_mark() {
        let identity = AdmittedIdentity::from_snapshot(&PolicySnapshot {
            fortress_id: "0123456789abcdef".to_string(),
            confined_agent_uid: Some(TEST_AGENT_UID),
            confined_agent_uid_ceiling: Some(FIXTURE_CEILING),
            confined_gate_uid: Some(TEST_AGENT_UID + 1),
            ..PolicySnapshot::default()
        })
        .expect("snapshot identity");
        let subject = resolve_audit_subject(
            Some(&identity),
            &crate::nftables::confined_agent_id(TEST_AGENT_UID),
        )
        .expect("admitted subject");
        assert_eq!(subject.as_str(), "0123456789abcdef/uid-60123");
        assert_eq!(subject.fortress_id(), "0123456789abcdef");

        for rejected in [
            crate::nftables::confined_agent_id(TEST_AGENT_UID + 1),
            crate::nftables::confined_agent_id(TEST_AGENT_UID + 2),
            crate::nftables::confined_agent_id(TEST_AGENT_UID - 1),
            "agent-x".to_string(),
            "uid-01".to_string(),
            "uid-".to_string(),
            "uid-0".to_string(),
        ] {
            assert!(
                resolve_audit_subject(Some(&identity), &rejected).is_none(),
                "{rejected}"
            );
        }
        assert!(
            resolve_audit_subject(None, &crate::nftables::confined_agent_id(TEST_AGENT_UID))
                .is_none()
        );
        let unconfined = AdmittedIdentity::from_snapshot(&PolicySnapshot {
            fortress_id: "0123456789abcdef".to_string(),
            ..PolicySnapshot::default()
        })
        .expect("snapshot identity");
        assert!(resolve_audit_subject(
            Some(&unconfined),
            &crate::nftables::confined_agent_id(TEST_AGENT_UID)
        )
        .is_none());
    }

    #[test]
    fn unattributed_attempts_are_counted_and_never_touch_wal_or_ring() {
        let f = fixture();
        let _ = f.engine.reload_manifest_authorized_at_boot();
        let baseline_wal = wal_len(&f.wal);
        let baseline_ring = ring_len(&f.ring);
        let request = evaluation_request(
            crate::nftables::confined_agent_id(TEST_AGENT_UID),
            "203.0.113.7",
        );
        let first = f.engine.evaluate_attempt(&request).expect("evaluate");
        assert!(matches!(first.evidence, OutcomeEvidence::Unattributed));
        assert_eq!(f.engine.unattributed_attempts_for_test(), 1);
        assert_eq!(f.engine.unattributed_log_lines_for_test(), 1);
        assert_eq!(
            f.diagnostics.lock().unwrap().as_slice(),
            ["castle-wall-daemon: denied packet without an attributable confined subject count=1"]
        );
        for _ in 1..1000 {
            let outcome = f.engine.evaluate_attempt(&request).expect("evaluate");
            assert!(matches!(outcome.evidence, OutcomeEvidence::Unattributed));
            assert!(matches!(
                outcome.verdict(),
                Verdict::Deny {
                    reason: DeniedReason::DefaultDeny
                }
            ));
            assert!(outcome.wal_seq().is_none());
            assert!(outcome.event_canonical_json().is_none());
        }
        assert_eq!(f.engine.unattributed_attempts_for_test(), 1000);
        assert_eq!(f.engine.unattributed_log_lines_for_test(), 10);
        let logged_counts = f
            .diagnostics
            .lock()
            .unwrap()
            .iter()
            .map(|line| {
                line.rsplit_once("count=")
                    .and_then(|(_, count)| count.parse::<u64>().ok())
                    .unwrap_or_else(|| panic!("diagnostic line carries count: {line}"))
            })
            .collect::<Vec<_>>();
        assert_eq!(logged_counts, vec![1, 2, 4, 8, 16, 32, 64, 128, 256, 512]);
        assert_eq!(wal_len(&f.wal), baseline_wal);
        assert_eq!(ring_len(&f.ring), baseline_ring);
    }

    #[test]
    fn evaluate_attempt_records_only_the_admitted_snapshot_uid_mark() {
        let f = fixture();
        write_policy(
            &f.policy_dir,
            &f.signing,
            1,
            Some(TEST_AGENT_UID),
            Some(TEST_AGENT_UID + 1),
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let baseline_wal = wal_len(&f.wal);
        let baseline_ring = ring_len(&f.ring);

        for rejected in [TEST_AGENT_UID + 1, TEST_AGENT_UID + 2, TEST_AGENT_UID - 1] {
            let baseline_counter = f.engine.unattributed_attempts_for_test();
            let outcome = f
                .engine
                .evaluate_attempt(&evaluation_request(
                    crate::nftables::confined_agent_id(rejected),
                    "203.0.113.7",
                ))
                .expect("evaluate");
            assert!(matches!(outcome.evidence, OutcomeEvidence::Unattributed));
            assert_eq!(wal_len(&f.wal), baseline_wal);
            assert_eq!(ring_len(&f.ring), baseline_ring);
            assert_eq!(
                f.engine.unattributed_attempts_for_test(),
                baseline_counter + 1
            );
        }

        let outcome = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID),
                "203.0.113.7",
            ))
            .expect("evaluate");
        assert!(matches!(
            outcome.evidence,
            OutcomeEvidence::Recorded {
                verdict: Verdict::Allow { .. },
                ..
            }
        ));
        assert_eq!(
            outcome.subject().expect("subject").as_str(),
            "deadbeef/uid-60123"
        );
        assert_eq!(wal_len(&f.wal), baseline_wal + 1);
        assert_eq!(ring_len(&f.ring), baseline_ring + 1);
    }

    #[test]
    fn evaluate_attempt_reports_unwired_dependencies_before_a_verdict() {
        let ring = Arc::new(Mutex::new(AuditRingBuffer::new(
            64 * 1024,
            Duration::from_secs(60),
        )));
        let no_store = DecisionEngine::new("deadbeef".to_string(), None, None, Arc::clone(&ring));
        let request = evaluation_request(
            crate::nftables::confined_agent_id(TEST_AGENT_UID),
            "203.0.113.7",
        );
        assert!(matches!(
            no_store.evaluate_attempt(&request),
            Err(AttemptError::ManifestStoreUnwired)
        ));

        let f = fixture();
        let no_wal = DecisionEngine::new(
            FORTRESS.to_string(),
            Some(Arc::clone(&f.store)),
            None,
            Arc::clone(&f.ring),
        );
        assert!(matches!(
            no_wal.evaluate_attempt(&request),
            Err(AttemptError::WalUnwired)
        ));
    }

    #[test]
    fn evaluate_attempt_reports_poisoned_store_without_a_row() {
        let f = fixture();
        let baseline_wal = wal_len(&f.wal);
        let poisoned = Arc::clone(&f.store);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("poison store");
        })
        .join();
        let request = evaluation_request(
            crate::nftables::confined_agent_id(TEST_AGENT_UID),
            "203.0.113.7",
        );
        assert!(matches!(
            f.engine.evaluate_attempt(&request),
            Err(AttemptError::ManifestStorePoisoned)
        ));
        assert_eq!(wal_len(&f.wal), baseline_wal);
    }

    #[test]
    fn recorded_evidence_covers_allow_and_deny_verdicts() {
        for (disposition, expected) in [("allow", "allow"), ("allow", "deny")] {
            let f = fixture();
            write_policy_with_fortress_disposition(
                &f.policy_dir,
                &f.signing,
                FORTRESS,
                1,
                Some(TEST_AGENT_UID),
                None,
                "r1",
                disposition,
            );
            f.engine.reload_manifest_authorized_at_boot().unwrap();
            let ip = if expected == "deny" {
                "203.0.113.8"
            } else {
                "203.0.113.7"
            };
            let outcome = f
                .engine
                .evaluate_attempt(&evaluation_request(
                    crate::nftables::confined_agent_id(TEST_AGENT_UID),
                    ip,
                ))
                .expect("evaluate");
            match expected {
                "allow" => assert!(matches!(
                    outcome.evidence,
                    OutcomeEvidence::Recorded {
                        verdict: Verdict::Allow { .. },
                        ..
                    }
                )),
                "deny" => assert!(matches!(
                    outcome.evidence,
                    OutcomeEvidence::Recorded {
                        verdict: Verdict::Deny {
                            reason: DeniedReason::DefaultDeny
                        },
                        ..
                    }
                )),
                _ => unreachable!("covered cases"),
            }
            assert_eq!(
                outcome.subject().expect("subject").as_str(),
                "deadbeef/uid-60123"
            );
            assert!(outcome.wal_seq().is_some());
            assert!(outcome.event_canonical_json().is_some());
        }
    }

    #[test]
    fn wal_contention_records_a_ring_only_fail_closed_body_with_the_same_subject() {
        let f = fixture();
        write_policy(
            &f.policy_dir,
            &f.signing,
            1,
            Some(TEST_AGENT_UID),
            None,
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let baseline_wal = wal_len(&f.wal);
        let held = Arc::clone(&f.wal);
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(EVALUATE_ATTEMPT_LOCK_BUDGET + Duration::from_millis(100));
        });
        rx.recv().unwrap();
        let outcome = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID),
                "203.0.113.7",
            ))
            .expect("evaluate");
        holder.join().unwrap();
        assert!(matches!(
            outcome.evidence,
            OutcomeEvidence::RingOnlyFailClosed { .. }
        ));
        assert_eq!(
            outcome.subject().expect("subject").as_str(),
            "deadbeef/uid-60123"
        );
        assert!(outcome
            .event_canonical_json()
            .expect("fail-closed body")
            .contains("\"audit_wal_append_failed\""));
        assert_eq!(wal_len(&f.wal), baseline_wal);
    }

    #[test]
    fn canonical_audit_input_error_before_wal_leaves_no_receipt() {
        let f = fixture();
        write_policy(
            &f.policy_dir,
            &f.signing,
            1,
            Some(TEST_AGENT_UID),
            None,
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let baseline_wal = wal_len(&f.wal);
        let baseline_ring = ring_len(&f.ring);
        let mut request = evaluation_request(
            crate::nftables::confined_agent_id(TEST_AGENT_UID),
            "203.0.113.7",
        );
        request.dest_host = Some("api\0example.com".to_string());

        let err = f.engine.evaluate_attempt(&request).unwrap_err();

        assert!(matches!(err, AttemptError::AuditCanonicalize(_)));
        assert_eq!(
            wal_len(&f.wal),
            baseline_wal,
            "a refused canonical audit body must not append a WAL row"
        );
        assert_eq!(
            ring_len(&f.ring),
            baseline_ring,
            "a refused canonical audit body must not synthesize a ring row"
        );
    }

    #[test]
    fn fail_closed_rebuild_uses_the_same_builder_without_a_substitute_body() {
        let decision = source("src/decision.rs");
        let production = production_lines(&decision).join("\n");
        let first_builder = production
            .find("let event_canonical_json =\n            build_audit_event_canonical_json")
            .expect("first verdict body builder");
        let fail_closed_builder = production
            .find("let fail_closed_canonical_json = build_audit_event_canonical_json")
            .expect("fail-closed body builder");
        assert!(
            first_builder < fail_closed_builder,
            "the normal receipt and the fail-closed receipt use the shared builder"
        );
        // The shared builder validates the free-text fields before either call
        // can produce bytes, so the rebuild has no separate verdict-keyed input
        // path and no hand-built JSON substitute.
        assert!(!production.contains("serde_json::json!({\"identity_id\""));
        let rebuild_suffix = &production[fail_closed_builder..];
        let rebuild_statement = &rebuild_suffix[..rebuild_suffix
            .find("// GF3: same bounded")
            .expect("next invariant")];
        let rebuild_statement_without_comments = rebuild_statement
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            rebuild_statement_without_comments,
            "let fail_closed_canonical_json = build_audit_event_canonical_json( &fail_closed_verdict, request, &subject, &timestamp_iso, ) .map_err(AttemptError::AuditCanonicalize)?;",
            "the fail-closed rebuild propagates the builder result directly"
        );
        assert!(
            rebuild_statement
                .contains(")\n                .map_err(AttemptError::AuditCanonicalize)?;"),
            "the fail-closed rebuild propagates canonicalization errors"
        );
        assert!(
            !rebuild_statement.contains("unwrap_or"),
            "the fail-closed rebuild must not substitute a body"
        );
    }

    #[test]
    fn fail_closed_rebuild_body_matches_the_shared_builder() {
        let f = fixture();
        write_policy(
            &f.policy_dir,
            &f.signing,
            1,
            Some(TEST_AGENT_UID),
            None,
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let _wal_guard = f.wal.lock().unwrap();
        let request = evaluation_request(
            crate::nftables::confined_agent_id(TEST_AGENT_UID),
            "203.0.113.7",
        );

        let outcome = f.engine.evaluate_attempt(&request).expect("evaluate");

        let OutcomeEvidence::RingOnlyFailClosed {
            subject,
            event_canonical_json,
        } = &outcome.evidence
        else {
            panic!("expected ring-only fail-closed evidence");
        };
        let expected = build_audit_event_canonical_json(
            &Verdict::Deny {
                reason: DeniedReason::AuditWalAppendFailed,
            },
            &request,
            subject,
            &outcome.timestamp_iso8601,
        )
        .expect("canonical fail-closed body");
        assert_eq!(event_canonical_json, &expected);

        let ring = f.ring.lock().unwrap();
        let row = ring
            .iter()
            .find(|row| {
                row.event_canonical_json
                    .contains("\"operation\":\"egress_blocked\"")
            })
            .expect("fail-closed ring row");
        assert_eq!(row.event_canonical_json, expected);
    }

    #[test]
    fn superseding_record_uses_the_receipt_subject_not_the_engine_fortress() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open(&dir.path().join("audit.wal")).unwrap(),
        ));
        let ring = Arc::new(Mutex::new(AuditRingBuffer::new(
            64 * 1024,
            Duration::from_secs(60),
        )));
        let engine =
            DecisionEngine::new("feedface".to_string(), None, Some(Arc::clone(&wal)), ring);
        let subject =
            ProtectionSubject::new("0123456789abcdef", TEST_AGENT_UID).expect("receipt subject");

        engine
            .append_control_audit("daemon_started", "test")
            .unwrap();
        engine
            .append_superseding_verdict(
                0,
                "drop",
                "teardown mutation fence dropped the packet after the allow decision was recorded",
                &subject,
                Duration::from_secs(1),
            )
            .unwrap();

        let rows = wal.lock().unwrap().snapshot_after(None, 10).unwrap();
        let body = &rows.last().expect("superseding row").event_canonical_json;
        assert!(
            body.contains("\"identity_id\":\"0123456789abcdef/uid-60123\""),
            "{body}"
        );
        assert!(
            body.contains("\"fortress_id\":\"0123456789abcdef\""),
            "{body}"
        );
        assert!(
            !body.contains("\"fortress_id\":\"feedface\""),
            "the correction names the receipt subject, never the engine id"
        );
    }

    #[test]
    fn poisoned_wal_refuses_after_a_cell_sourced_subject_without_a_body() {
        let f = fixture_with_confined_cell_and_no_snapshot(FORTRESS, FORTRESS);
        let baseline_ring = ring_len(&f.ring);
        let poisoned = Arc::clone(&f.wal);
        let _ = std::thread::spawn(move || {
            let _guard = poisoned.lock().unwrap();
            panic!("poison wal");
        })
        .join();
        let err = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID),
                "203.0.113.7",
            ))
            .unwrap_err();
        assert!(matches!(err, AttemptError::WalPoisoned));
        assert_eq!(ring_len(&f.ring), baseline_ring);
    }

    #[test]
    fn malformed_and_zero_uid_marks_are_unattributed_through_evaluation() {
        let f = fixture();
        write_policy(
            &f.policy_dir,
            &f.signing,
            1,
            Some(TEST_AGENT_UID),
            Some(TEST_AGENT_UID + 1),
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        for mark in ["agent-x", "uid-01", "uid-", "uid-0"] {
            let baseline_wal = wal_len(&f.wal);
            let baseline_ring = ring_len(&f.ring);
            let baseline_counter = f.engine.unattributed_attempts_for_test();
            let outcome = f
                .engine
                .evaluate_attempt(&evaluation_request(mark.to_string(), "203.0.113.7"))
                .expect("evaluate");
            assert_unattributed_without_audit(
                &f,
                &outcome,
                baseline_wal,
                baseline_ring,
                baseline_counter,
            );
        }
    }

    #[test]
    fn inconsistent_snapshot_identity_is_refused_before_subject_resolution() {
        for snapshot in [
            PolicySnapshot {
                fortress_id: FORTRESS.to_string(),
                confined_agent_uid: Some(TEST_AGENT_UID),
                confined_agent_uid_ceiling: None,
                ..PolicySnapshot::default()
            },
            PolicySnapshot {
                fortress_id: FORTRESS.to_string(),
                confined_agent_uid: None,
                confined_agent_uid_ceiling: Some(FIXTURE_CEILING),
                ..PolicySnapshot::default()
            },
        ] {
            assert!(AdmittedIdentity::from_snapshot(&snapshot).is_err());
        }
        let decision = source("src/decision.rs");
        let admitted_identity = source("src/admitted_identity.rs");
        let identity_production = production_lines(&admitted_identity).join("\n");
        assert!(identity_production.contains("pub(crate) fn from_snapshot("));
        assert!(identity_production.contains("pub(crate) fn from_boot("));
        assert!(!identity_production.contains("fn boot_confined("));
        assert!(!identity_production.contains("fn boot_unconfined("));
        let evaluate_at = decision
            .find("pub fn evaluate_attempt(")
            .expect("evaluate_attempt body");
        let open = decision[evaluate_at..].find('{').unwrap() + evaluate_at;
        let close = crate::source_scan::matching_brace(&decision, open).unwrap();
        let body = &decision[open..=close];
        let identity_match_at = body
            .find("let (verdict, identity) = match bounded_lock_until(store, deadline) {")
            .expect("identity-producing match");
        let after_identity_match = &body[identity_match_at..];
        let subject_pattern = "let subject = match identity {";
        let subject_at = after_identity_match
            .find(subject_pattern)
            .expect("subject resolution");
        let subject_open = identity_match_at
            + subject_at
            + after_identity_match[subject_at..]
                .find('{')
                .expect("subject match opens");
        let subject_close =
            crate::source_scan::matching_brace(body, subject_open).expect("subject match closes");
        let subject_semicolon = subject_close
            + body[subject_close..]
                .find(';')
                .expect("subject match statement terminates");
        let pinned_span = normalize_exact_pin_span(&body[identity_match_at..=subject_semicolon]);
        assert_eq!(
            pinned_span,
            r#"let (verdict, identity) = match bounded_lock_until(store, deadline) {
            Ok(guard) => match guard.current_snapshot() {
                Some(snapshot) => (
                    snapshot.evaluate(request),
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
                return Ok(self.unattributed_outcome());
            }
        };"#,
            "evaluate_attempt snapshot identity and subject-resolution span changed"
        );
        let production = production_lines(&decision).join("\n");
        let freeze_body = crate::source_scan::fn_body(&production, "freeze_at_boot");
        for token in ["AdmittedIdentity::from_boot(", "BootConfinedScopeRefusal {"] {
            assert_eq!(
                production.matches(token).count(),
                freeze_body.matches(token).count(),
                "{token} is confined to freeze_at_boot in production decision code"
            );
        }
    }

    #[test]
    fn signed_manifest_path_refuses_inconsistent_admission_before_evaluation() {
        for agent_origin in [
            serde_json::json!({
                "mode": "uid",
                "system_uid_allow_ceiling": FIXTURE_CEILING
            }),
            serde_json::json!({
                "mode": "uid",
                "agent_uid": TEST_AGENT_UID
            }),
        ] {
            let f = fixture();
            write_policy_with_agent_origin_json(&f.policy_dir, &f.signing, agent_origin);
            let err = f.engine.reload_manifest_authorized_at_boot().unwrap_err();
            assert!(
                matches!(err, ManifestReloadAuthorizationError::Verify(_)),
                "{err}"
            );
            assert!(f.store.lock().unwrap().current_snapshot().is_none());
            let baseline_wal = wal_len(&f.wal);
            let baseline_ring = ring_len(&f.ring);
            let baseline_counter = f.engine.unattributed_attempts_for_test();
            let outcome = f
                .engine
                .evaluate_attempt(&evaluation_request(
                    crate::nftables::confined_agent_id(TEST_AGENT_UID),
                    "203.0.113.7",
                ))
                .expect("evaluate");
            assert_unattributed_without_audit(
                &f,
                &outcome,
                baseline_wal,
                baseline_ring,
                baseline_counter,
            );
        }
    }

    #[test]
    fn empty_fortress_admission_is_unattributed_through_evaluation() {
        let f = fixture_with_ids("", "");
        write_policy_with_fortress(
            &f.policy_dir,
            &f.signing,
            "",
            1,
            Some(TEST_AGENT_UID),
            None,
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let baseline_wal = wal_len(&f.wal);
        let baseline_ring = ring_len(&f.ring);
        let baseline_counter = f.engine.unattributed_attempts_for_test();
        let outcome = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID),
                "203.0.113.7",
            ))
            .expect("evaluate");
        assert_unattributed_without_audit(
            &f,
            &outcome,
            baseline_wal,
            baseline_ring,
            baseline_counter,
        );
    }

    #[test]
    fn unconfined_snapshot_that_would_allow_is_unattributed() {
        let f = fixture();
        write_policy(&f.policy_dir, &f.signing, 1, None, None, "r1");
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let baseline_wal = wal_len(&f.wal);
        let baseline_ring = ring_len(&f.ring);
        let baseline_counter = f.engine.unattributed_attempts_for_test();
        let outcome = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID),
                "203.0.113.7",
            ))
            .expect("evaluate");
        assert_unattributed_without_audit(
            &f,
            &outcome,
            baseline_wal,
            baseline_ring,
            baseline_counter,
        );
    }

    #[test]
    fn cell_sourced_identity_records_default_deny_only_for_the_admitted_mark() {
        let f = fixture_with_confined_cell_and_no_snapshot(FORTRESS, FORTRESS);
        let baseline_wal = wal_len(&f.wal);
        let outcome = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID),
                "203.0.113.7",
            ))
            .expect("evaluate");
        assert!(matches!(
            outcome.evidence,
            OutcomeEvidence::Recorded {
                verdict: Verdict::Deny {
                    reason: DeniedReason::DefaultDeny
                },
                ..
            }
        ));
        assert!(outcome.wal_seq().is_some());
        assert_eq!(wal_len(&f.wal), baseline_wal + 1);

        let baseline_wal = wal_len(&f.wal);
        let baseline_ring = ring_len(&f.ring);
        let baseline_counter = f.engine.unattributed_attempts_for_test();
        let outcome = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID + 1),
                "203.0.113.7",
            ))
            .expect("evaluate");
        assert_unattributed_without_audit(
            &f,
            &outcome,
            baseline_wal,
            baseline_ring,
            baseline_counter,
        );
    }

    #[test]
    fn store_timeout_uses_the_frozen_identity_not_the_engine_fortress() {
        let cell_fortress = "0123456789abcdef";
        let engine_fortress = "feedface";
        let f = fixture_with_confined_cell_and_no_snapshot(engine_fortress, cell_fortress);
        let held = Arc::clone(&f.store);
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(EVALUATE_ATTEMPT_LOCK_BUDGET + Duration::from_millis(100));
        });
        rx.recv().unwrap();
        let baseline_wal = wal_len(&f.wal);
        let baseline_ring = ring_len(&f.ring);
        let baseline_counter = f.engine.unattributed_attempts_for_test();
        let outcome = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID),
                "203.0.113.7",
            ))
            .expect("evaluate");
        holder.join().unwrap();
        let subject = outcome.subject().expect("subject");
        assert_eq!(subject.fortress_id(), cell_fortress);
        assert_ne!(subject.fortress_id(), engine_fortress);
        assert!(outcome
            .event_canonical_json()
            .expect("audit body")
            .contains(&format!(
                "\"identity_id\":\"{cell_fortress}/uid-{TEST_AGENT_UID}\""
            )));
        assert!(matches!(
            outcome.evidence,
            OutcomeEvidence::Recorded {
                verdict: Verdict::Deny {
                    reason: DeniedReason::DefaultDeny
                },
                ..
            }
        ));
        assert_eq!(wal_len(&f.wal), baseline_wal + 1);
        assert_eq!(ring_len(&f.ring), baseline_ring + 1);
        assert_eq!(f.engine.unattributed_attempts_for_test(), baseline_counter);
    }

    #[test]
    fn store_timeout_without_an_admitted_cell_subject_is_unattributed() {
        for identity in [None, Some(AdmittedSubject::Unconfined)] {
            let f = fixture();
            if let Some(subject) = identity {
                write_policy(&f.policy_dir, &f.signing, 1, None, None, "r1");
                f.engine.reload_manifest_authorized_at_boot().unwrap();
                assert_eq!(f.engine.armed_identity().unwrap().subject(), subject);
            }
            let held = Arc::clone(&f.store);
            let (tx, rx) = std::sync::mpsc::channel();
            let holder = std::thread::spawn(move || {
                let _guard = held.lock().unwrap();
                tx.send(()).unwrap();
                std::thread::sleep(EVALUATE_ATTEMPT_LOCK_BUDGET + Duration::from_millis(100));
            });
            rx.recv().unwrap();
            let baseline_wal = wal_len(&f.wal);
            let baseline_ring = ring_len(&f.ring);
            let baseline_counter = f.engine.unattributed_attempts_for_test();
            let outcome = f
                .engine
                .evaluate_attempt(&evaluation_request(
                    crate::nftables::confined_agent_id(TEST_AGENT_UID),
                    "203.0.113.7",
                ))
                .expect("evaluate");
            holder.join().unwrap();
            assert_unattributed_without_audit(
                &f,
                &outcome,
                baseline_wal,
                baseline_ring,
                baseline_counter,
            );
        }
    }

    #[test]
    fn verdict_does_not_hold_store_lock_while_waiting_on_wal() {
        let f = fixture();
        write_policy(
            &f.policy_dir,
            &f.signing,
            1,
            Some(TEST_AGENT_UID),
            None,
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let wal_guard = f.wal.lock().unwrap();
        let store = Arc::clone(&f.store);
        let engine = f.engine;
        let request = evaluation_request(
            crate::nftables::confined_agent_id(TEST_AGENT_UID),
            "203.0.113.7",
        );
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            engine.evaluate_attempt(&request)
        });
        started_rx.recv().unwrap();
        // 50ms is several bounded-lock poll intervals, enough for the worker to
        // leave the short store phase while this test holds the WAL guard.
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !worker.is_finished(),
            "the worker remains in the bounded verdict path while the WAL guard is held"
        );
        let store_started = Instant::now();
        let store_guard = store.try_lock().expect("store mutex is not held");
        assert!(
            store_started.elapsed() < Duration::from_millis(50),
            "try_lock returned within 50ms"
        );
        drop(store_guard);
        drop(wal_guard);
        let outcome = worker.join().unwrap().expect("evaluate");
        assert!(matches!(
            outcome.evidence,
            OutcomeEvidence::Recorded {
                verdict: Verdict::Allow { .. },
                ..
            }
        ));
    }

    #[test]
    fn verdict_returns_bounded_when_audit_ring_is_held_past_budget() {
        let f = fixture();
        write_policy(
            &f.policy_dir,
            &f.signing,
            1,
            Some(TEST_AGENT_UID),
            None,
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let held = Arc::clone(&f.ring);
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            tx.send(()).unwrap();
            std::thread::sleep(EVALUATE_ATTEMPT_LOCK_BUDGET + Duration::from_millis(500));
        });
        rx.recv().unwrap();
        let started = Instant::now();
        let outcome = f
            .engine
            .evaluate_attempt(&evaluation_request(
                crate::nftables::confined_agent_id(TEST_AGENT_UID),
                "203.0.113.7",
            ))
            .expect("verdict must return under ring contention");
        let elapsed = started.elapsed();
        assert!(outcome.wal_seq().is_some());
        assert!(
            elapsed < EVALUATE_ATTEMPT_LOCK_BUDGET + Duration::from_millis(400),
            "verdict must return within the bounded budget under ring contention, took {elapsed:?}"
        );
        holder.join().unwrap();
    }

    #[test]
    fn only_recorded_allow_evidence_releases_a_packet() {
        let subject = ProtectionSubject::new("deadbeef", TEST_AGENT_UID).expect("subject");
        let cases = [
            (
                EvaluationOutcome {
                    evidence: OutcomeEvidence::Recorded {
                        verdict: Verdict::Allow {
                            rule_id: "r1".to_string(),
                        },
                        wal_seq: 1,
                        subject: subject.clone(),
                        event_canonical_json: "{}".to_string(),
                    },
                    timestamp_iso8601: "2026-01-01T00:00:00Z".to_string(),
                },
                true,
            ),
            (
                EvaluationOutcome {
                    evidence: OutcomeEvidence::Recorded {
                        verdict: Verdict::Deny {
                            reason: DeniedReason::DefaultDeny,
                        },
                        wal_seq: 1,
                        subject: subject.clone(),
                        event_canonical_json: "{}".to_string(),
                    },
                    timestamp_iso8601: "2026-01-01T00:00:00Z".to_string(),
                },
                false,
            ),
            (
                EvaluationOutcome {
                    evidence: OutcomeEvidence::Recorded {
                        verdict: Verdict::PromptRequired {
                            rule_id: "r1".to_string(),
                        },
                        wal_seq: 1,
                        subject: subject.clone(),
                        event_canonical_json: "{}".to_string(),
                    },
                    timestamp_iso8601: "2026-01-01T00:00:00Z".to_string(),
                },
                false,
            ),
            (
                EvaluationOutcome {
                    evidence: OutcomeEvidence::RingOnlyFailClosed {
                        subject,
                        event_canonical_json: "{}".to_string(),
                    },
                    timestamp_iso8601: "2026-01-01T00:00:00Z".to_string(),
                },
                false,
            ),
            (
                EvaluationOutcome {
                    evidence: OutcomeEvidence::Unattributed,
                    timestamp_iso8601: "2026-01-01T00:00:00Z".to_string(),
                },
                false,
            ),
        ];
        for (outcome, releases) in cases {
            assert_eq!(outcome.releases(), releases);
        }
    }

    #[test]
    fn a_verify_failure_at_boot_freezes_unconfined_before_anything_else_can_run() {
        let f = fixture();
        // No manifest on disk: the boot load fails verification and the daemon
        // continues deny-by-default with no policy, which confines nobody.
        let err = f.engine.reload_manifest_authorized_at_boot().unwrap_err();
        assert!(matches!(err, ManifestReloadAuthorizationError::Verify(_)));
        let identity = f.engine.armed_identity().expect("the cell must be written");
        assert_eq!(identity.subject(), AdmittedSubject::Unconfined);
        assert_eq!(identity.fortress_id(), FORTRESS);
    }

    #[test]
    fn a_successful_boot_freezes_the_committed_snapshot_identity() {
        let f = fixture();
        write_policy(&f.policy_dir, &f.signing, 1, Some(60123), Some(60124), "r1");
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let identity = f.engine.armed_identity().unwrap();
        assert_eq!(
            identity.subject(),
            AdmittedSubject::Confined {
                agent_uid: 60123,
                ceiling: 500,
                gate_uid: Some(60124),
            }
        );
        // The frozen identity is the COMMITTED snapshot's, not a candidate's.
        let guard = f.store.lock().unwrap();
        let snapshot = guard.current_snapshot().unwrap();
        assert_eq!(snapshot.confined_agent_uid, Some(60123));
        assert_eq!(identity.fortress_id(), snapshot.fortress_id);
    }

    #[test]
    fn a_frozen_reload_with_an_unset_cell_is_refused() {
        let f = fixture();
        write_policy(&f.policy_dir, &f.signing, 1, Some(60123), None, "r1");
        // No boot load has run, so nothing has been frozen.
        let err = f
            .engine
            .reload_manifest_authorized("watcher_reload", "watcher")
            .unwrap_err();
        assert!(
            matches!(
                err,
                ManifestReloadAuthorizationError::IdentityChangeWhileArmed(_)
            ),
            "an unset cell must refuse, never admit: {err}"
        );
    }

    #[test]
    fn a_reload_that_changes_the_admitted_uid_is_refused_and_keeps_the_prior_policy() {
        let f = fixture();
        write_policy(&f.policy_dir, &f.signing, 1, Some(60123), None, "r1");
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        // A valid, correctly signed manifest that admits a DIFFERENT uid.
        write_policy(&f.policy_dir, &f.signing, 2, Some(60125), None, "r2");
        let err = f
            .engine
            .reload_manifest_authorized("manifest_watcher_reload_authorized", "watcher")
            .unwrap_err();
        assert!(matches!(
            err,
            ManifestReloadAuthorizationError::IdentityChangeWhileArmed(_)
        ));
        // The prior snapshot is still live and the frozen identity is unchanged.
        assert_eq!(
            f.store
                .lock()
                .unwrap()
                .current_snapshot()
                .unwrap()
                .confined_agent_uid,
            Some(60123)
        );
        assert_eq!(
            f.engine.armed_identity().unwrap().subject(),
            AdmittedSubject::Confined {
                agent_uid: 60123,
                ceiling: 500,
                gate_uid: None
            }
        );
        // The refusal returns BEFORE the success audit append, so exactly one
        // authorized row exists: the boot one.
        let operations = audit_operations(&f.wal);
        assert_eq!(
            operations
                .iter()
                .filter(|op| op.as_str() == "manifest_watcher_reload_authorized")
                .count(),
            0,
            "a refused reload must leave no success row: {operations:?}"
        );
        assert_eq!(
            operations
                .iter()
                .filter(|op| op.as_str() == BOOT_MANIFEST_LOAD_OPERATION)
                .count(),
            1
        );
    }

    #[test]
    fn admitted_to_none_a_gate_uid_and_a_changed_ceiling_are_all_identity_changes() {
        // The third row is the one the helper used to make unreachable: the
        // bundle hard-coded ceiling 500, so a "changed ceiling" case was really a
        // second gate-uid case and the ceiling comparison was never exercised.
        for (agent_uid, gate_uid, ceiling) in [
            (None, None, FIXTURE_CEILING),
            (Some(60123), Some(60124), FIXTURE_CEILING),
            (Some(60123), None, FIXTURE_CEILING + 100),
        ] {
            let f = fixture();
            write_policy(&f.policy_dir, &f.signing, 1, Some(60123), None, "r1");
            f.engine.reload_manifest_authorized_at_boot().unwrap();
            write_policy_with_ceiling(
                &f.policy_dir,
                &f.signing,
                2,
                agent_uid,
                gate_uid,
                ceiling,
                "r2",
                &[],
            );
            let err = f
                .engine
                .reload_manifest_authorized("manifest_watcher_reload_authorized", "watcher")
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    ManifestReloadAuthorizationError::IdentityChangeWhileArmed(_)
                ),
                "uid {agent_uid:?} gate {gate_uid:?} ceiling {ceiling} must be refused"
            );
        }
    }

    #[test]
    fn boot_reclaims_an_exact_committed_scoped_generation_without_unconfining() {
        let f = fixture();
        let legacy_scope = format!("agent-{TEST_AGENT_UID}");
        write_policy_with_scope(
            &f.policy_dir,
            &f.signing,
            1,
            TEST_AGENT_UID,
            &[legacy_scope],
            "r1",
        );
        write_high_water_for_current_manifest(&f.policy_dir);

        f.engine.reload_manifest_authorized_at_boot().unwrap();

        assert!(f.store.lock().unwrap().current_snapshot().is_some());
        assert!(matches!(
            f.engine.armed_identity().map(|identity| identity.subject()),
            Some(AdmittedSubject::Confined {
                agent_uid: TEST_AGENT_UID,
                ceiling: FIXTURE_CEILING,
                gate_uid: None,
            })
        ));
    }

    #[test]
    fn boot_refuses_a_new_scoped_generation_and_keeps_the_agent_confined() {
        let f = fixture();
        write_policy_with_scope(
            &f.policy_dir,
            &f.signing,
            1,
            TEST_AGENT_UID,
            &[format!("uid-{TEST_AGENT_UID}")],
            "r1",
        );
        let committed_high_water = write_high_water_for_current_manifest(&f.policy_dir);
        write_policy_with_scope(
            &f.policy_dir,
            &f.signing,
            2,
            TEST_AGENT_UID,
            &[format!("agent-{TEST_AGENT_UID}")],
            "r2",
        );

        let err = f.engine.reload_manifest_authorized_at_boot().unwrap_err();

        assert!(matches!(err, ManifestReloadAuthorizationError::Verify(_)));
        assert_eq!(read_high_water_fixture(&f.policy_dir), committed_high_water);
        assert!(f.store.lock().unwrap().current_snapshot().is_none());
        assert!(matches!(
            f.engine.armed_identity().map(|identity| identity.subject()),
            Some(AdmittedSubject::Confined {
                agent_uid: TEST_AGENT_UID,
                ceiling: FIXTURE_CEILING,
                gate_uid: None,
            })
        ));
    }

    #[test]
    fn frozen_reload_refuses_a_new_scoped_generation_as_steady_state() {
        let f = fixture();
        write_policy_with_scope(
            &f.policy_dir,
            &f.signing,
            1,
            TEST_AGENT_UID,
            &[format!("uid-{TEST_AGENT_UID}")],
            "r1",
        );
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let committed_high_water = read_high_water_fixture(&f.policy_dir);
        write_policy_with_scope(
            &f.policy_dir,
            &f.signing,
            2,
            TEST_AGENT_UID,
            &[format!("agent-{TEST_AGENT_UID}")],
            "r2",
        );

        let err = f
            .engine
            .reload_manifest_authorized("manifest_watcher_reload_authorized", "watcher")
            .unwrap_err();

        let text = err.to_string();
        assert!(matches!(err, ManifestReloadAuthorizationError::Verify(_)));
        assert!(!text.contains("at boot"), "{text}");
        assert_eq!(read_high_water_fixture(&f.policy_dir), committed_high_water);
        let guard = f.store.lock().unwrap();
        assert_eq!(guard.current().unwrap().signed.manifest.generation, 1);
        assert!(guard.current_snapshot().is_some());
        drop(guard);
        let operations = audit_operations(&f.wal);
        assert_eq!(
            operations
                .iter()
                .filter(|op| op.as_str() == "manifest_watcher_reload_authorized")
                .count(),
            0,
            "a refused reload must leave no success row: {operations:?}"
        );
        assert!(matches!(
            f.engine.armed_identity().map(|identity| identity.subject()),
            Some(AdmittedSubject::Confined {
                agent_uid: TEST_AGENT_UID,
                ceiling: FIXTURE_CEILING,
                gate_uid: None,
            })
        ));
    }

    #[test]
    fn a_same_identity_rule_change_still_commits_with_its_audit_row() {
        let f = fixture();
        write_policy(&f.policy_dir, &f.signing, 1, Some(60123), None, "r1");
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        write_policy(&f.policy_dir, &f.signing, 2, Some(60123), None, "r2");
        f.engine
            .reload_manifest_authorized("manifest_watcher_reload_authorized", "watcher")
            .expect("a rule change that keeps the identity must commit");
        assert!(audit_operations(&f.wal)
            .iter()
            .any(|op| op == "manifest_watcher_reload_authorized"));
    }

    #[test]
    fn a_publish_arriving_before_activation_is_refused_against_the_frozen_cell() {
        let f = fixture();
        write_policy(&f.policy_dir, &f.signing, 1, Some(60123), None, "r1");
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        let (manifest_bytes, rules) = signed_bundle(&f.signing, 2, Some(60125), None, "r2");
        let shutdown = AtomicBool::new(false);
        let err = f
            .engine
            .publish_manifest_bundle_authorized_cancellable(
                &manifest_bytes,
                &rules,
                "ipc",
                &shutdown,
                Duration::from_secs(2),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                ManifestReloadAuthorizationError::IdentityChangeWhileArmed(_)
            ),
            "publication must surface the typed refusal, never an audit failure: {err}"
        );
        assert_eq!(
            f.store
                .lock()
                .unwrap()
                .current_snapshot()
                .unwrap()
                .confined_agent_uid,
            Some(60123)
        );
    }

    #[test]
    fn the_second_boot_load_is_refused_before_it_reloads_anything() {
        let f = fixture();
        write_policy(&f.policy_dir, &f.signing, 1, Some(60123), None, "r1");
        f.engine.reload_manifest_authorized_at_boot().unwrap();
        // Plant a divergent manifest; the refusal must come from the cell check,
        // so this manifest is never read.
        write_policy(&f.policy_dir, &f.signing, 2, Some(60125), None, "r2");
        let err = f.engine.reload_manifest_authorized_at_boot().unwrap_err();
        assert!(matches!(
            err,
            ManifestReloadAuthorizationError::IdentityFreeze(_)
        ));
        assert_eq!(
            f.store
                .lock()
                .unwrap()
                .current_snapshot()
                .unwrap()
                .confined_agent_uid,
            Some(60123),
            "the refused second boot load must not have reloaded anything"
        );
    }

    #[test]
    fn every_clone_of_the_engine_observes_one_cell() {
        let f = fixture();
        write_policy(&f.policy_dir, &f.signing, 1, Some(60123), None, "r1");
        let shared = Arc::new(f.engine);
        let other = Arc::clone(&shared);
        shared.reload_manifest_authorized_at_boot().unwrap();
        assert_eq!(
            other.armed_identity().map(|identity| identity.subject()),
            Some(AdmittedSubject::Confined {
                agent_uid: 60123,
                ceiling: 500,
                gate_uid: None
            }),
            "a freeze the IPC-side handle cannot see is not a freeze"
        );
    }

    #[test]
    fn a_snapshot_with_a_uid_and_no_ceiling_is_refused_rather_than_defaulted() {
        let snapshot = PolicySnapshot {
            confined_agent_uid: Some(60123),
            confined_agent_uid_ceiling: None,
            ..PolicySnapshot::default()
        };
        assert!(AdmittedIdentity::from_snapshot(&snapshot).is_err());
    }

    // ---- structural facts the freeze rests on -------------------------------

    fn source(relative: &str) -> String {
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative))
            .unwrap_or_else(|err| panic!("read {relative}: {err}"))
    }

    fn normalize_exact_pin_span(span: &str) -> String {
        span.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .map(str::trim_end)
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// A top-level (`#[cfg(test)]` at column 0) attribute gates exactly the one
    /// item it annotates (a fn, a `mod`, an enum, ...), not the rest of the
    /// file. `nfqueue.rs` and `audit.rs` both carry production code after an
    /// earlier test-only item, so a caller-count assertion that stopped at the
    /// first such attribute would go blind to a production caller placed after
    /// it — the exact miss this function exists to avoid. It skips only the
    /// annotated item's own lines, by brace-matching that item's body, then
    /// resumes scanning the rest of the file as production.
    fn production_lines(body: &str) -> Vec<&str> {
        let lines: Vec<&str> = body.lines().collect();
        let mut skip = vec![false; lines.len()];
        let mut i = 0;
        while i < lines.len() {
            if lines[i] != "#[cfg(test)]" {
                i += 1;
                continue;
            }
            let start = i;
            // A stacked attribute (`#[derive(..)]`, a second `#[cfg(..)]`, a
            // doc comment does not use `#[...]` so it is not swallowed here)
            // still belongs to the same test-only item.
            let mut j = start + 1;
            while j < lines.len() && lines[j].starts_with('#') {
                j += 1;
            }
            let item_start = j;
            let mut depth: i32 = 0;
            let mut opened = false;
            let mut ended_without_braces = false;
            let mut in_block_comment = false;
            let mut in_string = false;
            let mut in_char = false;
            while j < lines.len() && !ended_without_braces {
                let mut in_line_comment = false;
                let chars: Vec<char> = lines[j].chars().collect();
                let mut k = 0;
                while k < chars.len() {
                    if in_line_comment {
                        break;
                    }
                    let c = chars[k];
                    if in_block_comment {
                        if c == '*' && chars.get(k + 1) == Some(&'/') {
                            in_block_comment = false;
                            k += 2;
                        } else {
                            k += 1;
                        }
                        continue;
                    }
                    if in_string {
                        if c == '\\' {
                            k += 2;
                        } else {
                            if c == '"' {
                                in_string = false;
                            }
                            k += 1;
                        }
                        continue;
                    }
                    if in_char {
                        if c == '\\' {
                            k += 2;
                        } else {
                            if c == '\'' {
                                in_char = false;
                            }
                            k += 1;
                        }
                        continue;
                    }
                    match c {
                        '/' if chars.get(k + 1) == Some(&'/') => {
                            in_line_comment = true;
                            k += 2;
                        }
                        '/' if chars.get(k + 1) == Some(&'*') => {
                            in_block_comment = true;
                            k += 2;
                        }
                        '"' => {
                            in_string = true;
                            k += 1;
                        }
                        // A char literal closes within one or two characters
                        // (`'x'`, or an escape like `'\n'`); a lifetime
                        // (`'static`, `'a`) never does. Entering string-like
                        // mode for a lifetime tick would consume the rest of
                        // the file hunting a closing quote that never comes,
                        // and this codebase's test modules use `&'static`
                        // routinely.
                        '\'' if chars.get(k + 1) == Some(&'\\')
                            && chars.get(k + 3) == Some(&'\'') =>
                        {
                            in_char = true;
                            k += 1;
                        }
                        '\'' if chars.get(k + 1).is_some() && chars.get(k + 2) == Some(&'\'') => {
                            in_char = true;
                            k += 1;
                        }
                        '{' => {
                            depth += 1;
                            opened = true;
                            k += 1;
                        }
                        '}' => {
                            depth -= 1;
                            k += 1;
                        }
                        // A brace-less item (`#[cfg(test)] use ...;`, a const,
                        // a type alias) ends at its own top-level `;`; without
                        // this, `opened` would never flip true and the scan
                        // would run to end of file exactly like the bug this
                        // rewrite fixes.
                        ';' if !opened && depth == 0 => {
                            ended_without_braces = true;
                            k += 1;
                        }
                        _ => {
                            k += 1;
                        }
                    }
                }
                j += 1;
                if opened && depth <= 0 {
                    break;
                }
            }
            let end = j.max(item_start + 1).min(lines.len());
            for line in skip.iter_mut().take(end).skip(start) {
                *line = true;
            }
            i = end;
        }
        lines
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| !skip[*idx])
            .map(|(_, line)| line)
            .collect()
    }

    /// Every `.rs` file under `src/`, recursively, as (relative path, contents).
    /// A caller-count assertion that reads ONE file cannot see a second caller
    /// added anywhere else, which is the drift this guard exists to catch.
    fn production_sources() -> Vec<(String, String)> {
        fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, String)>) {
            for entry in std::fs::read_dir(dir).expect("readable source directory") {
                let path = entry.expect("readable directory entry").path();
                if path.is_dir() {
                    walk(&path, root, out);
                } else if path.extension().is_some_and(|ext| ext == "rs") {
                    let relative = path
                        .strip_prefix(root)
                        .expect("every walked path is under the crate root")
                        .to_string_lossy()
                        .into_owned();
                    out.push((
                        relative,
                        std::fs::read_to_string(&path).expect("readable source"),
                    ));
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let mut out = Vec::new();
        walk(&root.join("src"), root, &mut out);
        // A count threshold drifts silently as files are added or removed and
        // says nothing about WHICH files matter; naming the modules that
        // actually carry a `reload_manifest_authorized_at_boot` caller or its
        // only production wrapper makes a walk that silently narrowed to a
        // stub (or skipped a directory) fail on the specific file it lost,
        // not on an arbitrary count.
        for must_have in [
            "daemon.rs",
            "decision.rs",
            "nftables.rs",
            "runtime_providers.rs",
            "nfqueue.rs",
            "audit.rs",
        ] {
            assert!(
                out.iter()
                    .any(|(relative, _)| relative.ends_with(must_have)),
                "the walk lost {must_have}; a caller placed there would be invisible: \
                 found {} files: {:?}",
                out.len(),
                out.iter().map(|(relative, _)| relative).collect::<Vec<_>>()
            );
        }
        out
    }

    #[test]
    fn the_boot_freeze_has_exactly_one_production_call_site_and_one_marker() {
        // PRODUCT-WIDE, not daemon.rs-wide: a second production caller added in
        // any other module is a second thing allowed to write the frozen cell,
        // and a per-file count would stay green for it. `#[cfg(test)]` blocks are
        // excluded per file, so this module's own mentions do not count.
        let callers: Vec<String> = production_sources()
            .iter()
            .flat_map(|(relative, body)| {
                production_lines(body)
                    .iter()
                    // The DEFINITION is not a call site. It carries `fn` and is
                    // the one line the entry point is allowed to occupy; a
                    // filter that counted it would report 2 on correct code and
                    // the assertion would have to be loosened to 2, which is
                    // exactly the number a genuine second caller produces.
                    .filter(|line| {
                        line.contains("reload_manifest_authorized_at_boot(")
                            && !line.contains("fn reload_manifest_authorized_at_boot(")
                    })
                    .map(|line| format!("{relative}: {}", line.trim()))
                    .collect::<Vec<String>>()
            })
            .collect();
        assert_eq!(
            callers.len(),
            1,
            "the boot entry must have exactly one production caller across all of src/: \
             {callers:?}"
        );
        assert!(
            callers[0].starts_with("src/daemon.rs:"),
            "that one caller must be the boot match in daemon.rs: {callers:?}"
        );
        let decision = source("src/decision.rs");
        // The marker as an ARGUMENT (trailing comma), which is the form that
        // selects the freeze. The match arm that READS it is a different shape
        // and counting it would make this assertion meaningless.
        let production = production_lines(&decision);
        let marker_lines: Vec<usize> = production
            .iter()
            .enumerate()
            .filter(|(_, line)| line.trim() == "IdentityGate::BootFreeze,")
            .map(|(index, _)| index)
            .collect();
        assert_eq!(
            marker_lines.len(),
            1,
            "the BootFreeze marker must be passed at exactly one site; a second would be a \
             second thing allowed to write the cell"
        );
        // And that one site is INSIDE the boot wrapper, not in some other call.
        let wrapper_at = production
            .iter()
            .position(|line| line.contains("fn reload_manifest_authorized_at_boot("))
            .expect("the boot wrapper must exist");
        let next_fn_at = production
            .iter()
            .enumerate()
            .skip(wrapper_at + 1)
            .find(|(_, line)| line.starts_with("    fn ") || line.starts_with("    pub(crate) fn "))
            .map(|(index, _)| index)
            .unwrap_or(production.len());
        assert!(
            marker_lines[0] > wrapper_at && marker_lines[0] < next_fn_at,
            "the BootFreeze argument must sit inside reload_manifest_authorized_at_boot"
        );
        let boot_reclaim_calls = production
            .iter()
            .filter(|line| line.contains("reload_active_at_boot_with_authorization("))
            .count();
        assert_eq!(
            boot_reclaim_calls, 1,
            "the BootFreeze arm must call the store's boot reclaim entry exactly once"
        );
        for entry in [
            "reload_manifest_authorized_cancellable",
            "publish_manifest_bundle_authorized_cancellable",
        ] {
            assert!(
                decision.contains(entry),
                "{entry} must keep its signature so src/ipc/ needs no edit"
            );
        }
    }

    /// Fixture: a production caller placed after an earlier top-level
    /// `#[cfg(test)]` function must still be counted. The scanner skips only
    /// the annotated item and then resumes at the next production item.
    #[test]
    fn a_production_caller_after_a_test_only_fn_is_still_counted() {
        let source = "\
    fn real_caller() {\n\
    reload_manifest_authorized_at_boot();\n\
    }\n\
    \n\
    #[cfg(test)]\n\
    fn test_only_helper() {\n\
    let _ = 1 + 1;\n\
    }\n\
    \n\
    fn later_real_caller() {\n\
    reload_manifest_authorized_at_boot();\n\
    }\n";
        let callers: Vec<&str> = production_lines(source)
            .into_iter()
            .filter(|line| line.contains("reload_manifest_authorized_at_boot("))
            .collect();
        assert_eq!(
            callers.len(),
            2,
            "both the caller before and the caller after the test-only fn must be seen: {callers:?}"
        );
    }

    /// Companion fixture: a caller INSIDE a `#[cfg(test)] mod tests { .. }`
    /// block (the real shape in `audit.rs` and `nfqueue.rs`, whose test
    /// modules run to end of file) must not be counted, while a production
    /// caller that follows the module in the same file still is.
    #[test]
    fn a_caller_inside_a_cfg_test_mod_block_is_not_counted() {
        let source = "\
    #[cfg(test)]\n\
    mod tests {\n\
    fn calls_it_from_a_test() {\n\
        reload_manifest_authorized_at_boot();\n\
    }\n\
    }\n\
    \n\
    fn real_caller_after_the_module() {\n\
    reload_manifest_authorized_at_boot();\n\
    }\n";
        let callers: Vec<&str> = production_lines(source)
            .into_iter()
            .filter(|line| line.contains("reload_manifest_authorized_at_boot("))
            .collect();
        assert_eq!(
            callers.len(),
            1,
            "the call inside the test module must be excluded and the one after it kept: \
             {callers:?}"
        );
    }

    #[test]
    fn the_identity_refusal_arm_precedes_the_catch_all_in_both_engine_match_blocks() {
        let decision = source("src/decision.rs");
        let production = production_lines(&decision);
        let typed_positions: Vec<usize> = production
            .iter()
            .enumerate()
            .filter(|(_, line)| {
                line.trim() == "ControlAuditError::IdentityChangeWhileArmed(detail),"
            })
            .map(|(index, _)| index)
            .collect();
        let catch_all_positions: Vec<usize> = production
            .iter()
            .enumerate()
            .filter(|(_, line)| {
                line.trim() == "Err(AuthorizedReloadError::Authorization(err)) => {"
            })
            .map(|(index, _)| index)
            .collect();
        assert_eq!(typed_positions.len(), 2, "one arm per engine match block");
        assert_eq!(catch_all_positions.len(), 2);
        for (typed_at, catch_all_at) in typed_positions.iter().zip(catch_all_positions.iter()) {
            assert!(
                typed_at < catch_all_at,
                "the typed identity arm must precede the catch-all, or the refusal reads as an \
                 audit failure"
            );
        }
    }
}
