// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn loss_audit_keeps_the_tagged_predicate_separate_from_detail() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open(&dir.path().join("audit.wal")).unwrap(),
        ));
        let ring = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(60),
        )));
        let engine = DecisionEngine::new("f".to_string(), None, Some(Arc::clone(&wal)), ring);
        engine
            .append_control_audit_bounded_with_safety_net(
                "kernel_runtime_lost",
                "reason=lost",
                Some(serde_json::json!({"state": "install_failed"})),
                FAILURE_AUDIT_BUDGET,
            )
            .unwrap();
        engine
            .append_control_audit_bounded_with_safety_net(
                "kernel_runtime_lost",
                "reason=retry",
                Some(serde_json::json!({"state": "not_attempted"})),
                FAILURE_AUDIT_BUDGET,
            )
            .unwrap();
        let entries = wal.lock().unwrap().snapshot_after(None, 10).unwrap();
        let states: Vec<String> = entries
            .iter()
            .map(|entry| {
                let row: serde_json::Value =
                    serde_json::from_str(&entry.event_canonical_json).unwrap();
                assert!(row["detail"].as_str().unwrap().starts_with("reason="));
                row["safety_net"]["state"].as_str().unwrap().to_string()
            })
            .collect();
        assert_eq!(states, ["install_failed", "not_attempted"]);
    }

    #[test]
    fn poisoned_ring_is_rejected_before_durable_authorization_receipt() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open(&dir.path().join("audit.wal")).unwrap(),
        ));
        let ring = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(60),
        )));
        let poison_target = Arc::clone(&ring);
        let _ = std::thread::spawn(move || {
            let _guard = poison_target.lock().unwrap();
            panic!("poison ring");
        })
        .join();
        let engine = DecisionEngine::new("f".to_string(), None, Some(Arc::clone(&wal)), ring);
        let err = engine
            .append_control_audit("policy_reload_authorized", "candidate=x")
            .unwrap_err();
        assert!(matches!(err, ControlAuditError::AuditBufferPoisoned));
        assert!(wal
            .lock()
            .unwrap()
            .snapshot_after(None, 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn fatal_loss_audit_refuses_a_never_returning_wal_owner_within_budget() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open(&dir.path().join("audit.wal")).unwrap(),
        ));
        let ring = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(60),
        )));
        let engine = DecisionEngine::new("f".to_string(), None, Some(Arc::clone(&wal)), ring);
        let _never_returning_owner = wal.lock().unwrap();
        let started = Instant::now();
        let err = engine
            .append_control_audit_bounded(
                "kernel_runtime_lost",
                "reason=test",
                FAILURE_AUDIT_BUDGET,
            )
            .unwrap_err();
        assert!(matches!(err, ControlAuditError::LockTimeout));
        assert!(
            started.elapsed() < Duration::from_millis(250),
            "fatal-loss reporting must not inherit a stuck WAL owner"
        );
    }

    #[test]
    fn pre_linearization_cancellation_leaves_wal_untouched() {
        let dir = TempDir::new().unwrap();
        let wal = Arc::new(Mutex::new(
            WalWriter::open(&dir.path().join("audit.wal")).unwrap(),
        ));
        let ring = Arc::new(Mutex::new(AuditRingBuffer::new(
            1024 * 1024,
            Duration::from_secs(60),
        )));
        let engine = DecisionEngine::new("f".to_string(), None, Some(Arc::clone(&wal)), ring);
        let cancelled = AtomicBool::new(true);
        let err = engine
            .append_control_audit_cancellable(
                "policy_reload_authorized",
                "candidate=x",
                &cancelled,
                Instant::now() + Duration::from_secs(1),
            )
            .unwrap_err();
        assert!(matches!(err, ControlAuditError::Cancelled));
        assert!(wal
            .lock()
            .unwrap()
            .snapshot_after(None, 10)
            .unwrap()
            .is_empty());
    }
}
