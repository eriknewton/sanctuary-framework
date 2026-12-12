// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use tempfile::TempDir;

    fn pending(body: &str, t: SystemTime) -> PendingAuditEvent {
        // Default to non-critical so existing "drop oldest" tests still
        // exercise the metric-class path. New critical-class tests use
        // `pending_critical` explicitly.
        PendingAuditEvent {
            event_canonical_json: body.to_string(),
            captured_at: t,
            critical: false,
        }
    }

    fn pending_critical(body: &str, t: SystemTime) -> PendingAuditEvent {
        PendingAuditEvent {
            event_canonical_json: body.to_string(),
            captured_at: t,
            critical: true,
        }
    }

    #[test]
    fn append_grows_buffer() {
        let mut buf = AuditRingBuffer::new(1024, Duration::from_secs(60));
        buf.append(pending("{\"a\":1}", SystemTime::now()));
        assert_eq!(buf.len(), 1);
        assert_eq!(buf.current_bytes(), 7);
    }

    #[test]
    fn overflow_drops_oldest() {
        let mut buf = AuditRingBuffer::new(20, Duration::from_secs(60));
        let now = SystemTime::now();
        buf.append(pending("{\"first\":1}", now));
        buf.append(pending("{\"second\":2}", now));
        buf.append(pending("{\"third\":3}", now));
        assert!(buf.overflow_count() >= 1);
        let bodies: Vec<&str> = buf
            .iter()
            .map(|e| e.event_canonical_json.as_str())
            .collect();
        assert!(!bodies.iter().any(|b| b.contains("first")));
        // A buffer with no critical entries should never bump
        // critical_drop_count, regardless of total overflow pressure.
        assert_eq!(buf.critical_drop_count(), 0);
    }

    #[test]
    fn ttl_eviction_drops_expired() {
        let mut buf = AuditRingBuffer::new(1024, Duration::from_millis(100));
        let earlier = SystemTime::now() - Duration::from_secs(1);
        buf.append(pending("{\"old\":1}", earlier));
        let now = SystemTime::now();
        buf.append(pending("{\"new\":2}", now));
        let dropped = buf.evict_expired(now);
        assert_eq!(dropped, 1);
        assert_eq!(buf.len(), 1);
    }

    #[test]
    fn truncate_through_drops_acked() {
        let mut buf = AuditRingBuffer::new(1024, Duration::from_secs(60));
        let now = SystemTime::now();
        buf.append(pending("{\"a\":1}", now));
        buf.append(pending("{\"b\":2}", now));
        buf.append(pending("{\"c\":3}", now));
        buf.truncate_through(1);
        assert_eq!(buf.len(), 1);
    }

    #[test]
    fn critical_events_survive_when_metric_events_fill_buffer() {
        // Full-sweep #76: a critical event placed early in the queue
        // must remain even after later metric-class events flood the
        // buffer past the cap. The eviction policy walks oldest-first
        // looking for a non-critical victim and skips the critical.
        let body_size = 16; // "{\"x\":\"AAAAA\"}" pads to >=16 bytes
        let cap = body_size as u64 * 2; // room for ~2 bodies at a time
        let mut buf = AuditRingBuffer::new(cap, Duration::from_secs(60));
        let now = SystemTime::now();

        // First entry is critical; subsequent entries are metric-class.
        buf.append(pending_critical("{\"crit\":\"AAA\"}", now));
        for i in 0..6 {
            buf.append(pending(&format!("{{\"metric\":\"BBB{i}\"}}"), now));
        }

        let bodies: Vec<&str> = buf
            .iter()
            .map(|e| e.event_canonical_json.as_str())
            .collect();
        assert!(
            bodies.iter().any(|b| b.contains("\"crit\"")),
            "critical event must survive metric-class pressure: {bodies:?}"
        );
        assert!(
            buf.overflow_count() >= 1,
            "metric pressure should have evicted at least one entry"
        );
        assert_eq!(
            buf.critical_drop_count(),
            0,
            "no critical drops while metric events still exist to evict"
        );
    }

    #[test]
    fn critical_events_drop_only_when_buffer_is_entirely_critical() {
        // Full-sweep #76: when the buffer is wholly populated with
        // critical events, a new arrival forces the oldest critical
        // out. That fallback bumps `critical_drop_count` so operators
        // can distinguish noisy metric loss from structural saturation.
        let cap: u64 = 24; // enough for ~2 small critical bodies
        let mut buf = AuditRingBuffer::new(cap, Duration::from_secs(60));
        let now = SystemTime::now();

        buf.append(pending_critical("{\"crit\":\"A\"}", now));
        buf.append(pending_critical("{\"crit\":\"B\"}", now));
        // Saturate further with another critical: oldest critical
        // (\"A\") must be evicted; \"B\" survives.
        buf.append(pending_critical("{\"crit\":\"C\"}", now));

        let bodies: Vec<&str> = buf
            .iter()
            .map(|e| e.event_canonical_json.as_str())
            .collect();
        assert!(
            !bodies.iter().any(|b| b.contains("\"A\"")),
            "oldest critical should have been evicted: {bodies:?}"
        );
        assert!(
            bodies.iter().any(|b| b.contains("\"C\"")),
            "newest critical should be present: {bodies:?}"
        );
        assert_eq!(
            buf.critical_drop_count(),
            1,
            "critical_drop_count must increment on critical-only saturation"
        );
        assert!(
            buf.overflow_count() >= 1,
            "overflow_count must also reflect the dropped critical"
        );
    }

    #[test]
    fn disk_wal_cap_refuses_before_mutation_and_never_deletes_unacked_evidence() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bounded.wal");
        let cap = 900;
        let mut wal = WalWriter::open_with_cap(&path, cap).unwrap();
        while wal.append_critical("{\"operation\":\"bounded\"}").is_ok() {}
        let before = std::fs::read(&path).unwrap();
        let before_seq = wal.next_seq;
        let err = wal
            .append_critical("{\"operation\":\"must_refuse\"}")
            .unwrap_err();
        assert!(matches!(err, WalError::CapacityExceeded { .. }));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(wal.next_seq, before_seq);
        assert!(wal.bytes_written() <= cap);
    }

    #[test]
    fn oversized_existing_wal_refuses_start_without_truncation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("oversized.wal");
        let mut uncapped = WalWriter::open(&path).unwrap();
        uncapped
            .append_critical("{\"operation\":\"preserve\"}")
            .unwrap();
        drop(uncapped);
        let before = std::fs::read(&path).unwrap();
        let err = WalWriter::open_with_cap(&path, 1).unwrap_err();
        assert!(matches!(err, WalError::CapacityExceeded { .. }));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn ordinary_events_stop_before_reserved_control_recovery_headroom() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("recovery-headroom.wal");
        let cap = 8 * 1024;
        let mut wal = WalWriter::open_with_cap(&path, cap).unwrap();
        while wal.append_critical("{\"operation\":\"ordinary\"}").is_ok() {}
        let before_control = wal.bytes_written();
        wal.append_control_critical("{\"operation\":\"drain_recovery_started\"}")
            .expect("reserved headroom must admit bounded recovery evidence");
        assert!(wal.bytes_written() > before_control);
        assert!(wal.bytes_written() <= cap);
    }

    #[test]
    fn zero_budget_snapshot_and_ack_are_retryable_without_mutating_live_evidence() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("bounded-control.wal");
        let mut wal = WalWriter::open_with_cap(&path, 1024 * 1024).unwrap();
        wal.append_critical("{\"operation\":\"keep\"}").unwrap();
        let before = std::fs::read(&path).unwrap();
        let shutdown = AtomicBool::new(false);
        assert!(matches!(
            wal.snapshot_after_bounded(None, 1, &shutdown, Duration::ZERO),
            Err(WalError::OperationInProgress { .. })
        ));
        assert!(matches!(
            wal.truncate_through_seq_bounded(0, &shutdown, Duration::ZERO),
            Err(WalError::OperationInProgress { .. })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }

    #[test]
    fn multi_megabyte_truncate_retries_resume_and_eventually_commit() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("resumable-large.wal");
        let mut wal = WalWriter::open_with_cap(&path, 8 * 1024 * 1024).unwrap();
        let body = format!("{{\"payload\":\"{}\"}}", "x".repeat(480));
        while wal.bytes_written() < 4 * 1024 * 1024 {
            wal.append_metric(&body).unwrap();
        }
        let ack = wal.next_seq() / 2;
        let shutdown = AtomicBool::new(false);
        let mut last_progress = 0;
        let mut saw_progress = false;
        for _ in 0..20_000 {
            match wal.truncate_through_seq_bounded(ack, &shutdown, Duration::from_micros(100)) {
                Ok(dropped) => {
                    assert!(dropped > 0);
                    assert!(saw_progress);
                    assert!(wal.bytes_written() < 4 * 1024 * 1024);
                    return;
                }
                Err(WalError::OperationInProgress {
                    processed_bytes, ..
                }) => {
                    assert!(processed_bytes >= last_progress);
                    saw_progress |= processed_bytes > last_progress;
                    last_progress = processed_bytes;
                }
                Err(err) => panic!("unexpected resumable truncate error: {err}"),
            }
        }
        panic!("resumable truncate did not eventually finish");
    }
}
