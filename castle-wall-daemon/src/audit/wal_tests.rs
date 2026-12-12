// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use tempfile::TempDir;

    fn chained_event(seq: u64, prior: Option<&str>, operation: &str) -> String {
        crate::manifest::canonical_json::canonicalize(&serde_json::json!({
            "details": {
                "prior_sha256_hex": prior,
                "seq": seq,
            },
            "operation": operation,
        }))
        .unwrap()
    }

    fn read_entries(path: &Path) -> Vec<WalEntry> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn write_entries(path: &Path, entries: &[WalEntry]) {
        let mut bytes = entries
            .iter()
            .map(|entry| serde_json::to_string(entry).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        if !entries.is_empty() {
            bytes.push('\n');
        }
        std::fs::write(path, bytes).unwrap();
    }

    fn replace_inner_chain(entry: &mut WalEntry, seq: u64, prior: Option<&str>) {
        let mut event: serde_json::Value =
            serde_json::from_str(&entry.event_canonical_json).unwrap();
        let details = event["details"].as_object_mut().unwrap();
        details.insert("seq".to_string(), serde_json::json!(seq));
        details.insert("prior_sha256_hex".to_string(), serde_json::json!(prior));
        entry.event_canonical_json = crate::manifest::canonical_json::canonicalize(&event).unwrap();
    }

    /// Structural tripwire (LINUX-WAL-OTHER-ROW-WRITERS-01): fails if any of
    /// the common spellings of a bare newline write reappears anywhere in this
    /// file. It is a regression tripwire for the row writers that now build
    /// their rows with `wal_row_bytes`, not a proof that every possible
    /// spelling is caught (a newline written through an unlisted form would
    /// pass). The needles are escaped string literals on purpose: written as
    /// raw strings they would match this test's own source and fail forever.
    #[test]
    fn no_wal_writer_writes_the_row_newline_separately() {
        let source = concat!(include_str!("../audit.rs"), include_str!("truncate.rs"));
        let separate_newline_writes = [
            "write_all(b\"\\n\")",
            "write(b\"\\n\")",
            "write_all(&[b'\\n'])",
            "\"\\n\".as_bytes()",
            // Split so this test's own source does not contain the macro name.
            concat!("writel", "n!("),
        ];
        for needle in separate_newline_writes {
            assert_eq!(
                source.matches(needle).count(),
                0,
                "`{needle}` found in audit.rs: build WAL rows with wal_row_bytes (or, for a deliberate \
                 test fixture, write the bytes another way and say why)"
            );
        }
    }

    #[test]
    fn wal_row_bytes_is_one_buffer_ending_in_exactly_one_newline() {
        // The row a WAL append writes must be the serialized entry plus
        // exactly one trailing newline, produced as a single buffer rather
        // than a body write followed by a separate newline write: a death
        // between two writes leaves a complete row with no trailing newline.
        // `validate_wal_line` still parses that row fine (`str::lines()`
        // yields it as an ordinary line), but it always credits
        // `line.len() + 1` bytes for it — one byte MORE than the file
        // actually has — so `open_with_cap`'s `opened_len != bytes` check
        // refuses to open on the next boot.
        let serialized = r#"{"seq":1,"event_canonical_json":"{}"}"#;
        let row = wal_row_bytes(serialized);

        assert_eq!(
            row.len(),
            serialized.len() + 1,
            "the row is exactly the serialized bytes plus one newline byte, nothing more"
        );
        assert_eq!(
            row.last().copied(),
            Some(b'\n'),
            "the row must end in a newline"
        );
        assert_eq!(
            row.iter().filter(|&&b| b == b'\n').count(),
            1,
            "the row must contain exactly one newline for an input with none"
        );
        assert_eq!(
            &row[..row.len() - 1],
            serialized.as_bytes(),
            "everything before the trailing newline must be exactly the serialized entry"
        );
    }

    #[test]
    fn open_creates_wal_with_mode_0600() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let _wal = WalWriter::open(&path).expect("open");
        let meta = std::fs::metadata(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
        let _ = meta;
    }

    #[test]
    fn append_critical_persists_with_fsync_and_chains() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).expect("open");
        let s1 = wal
            .append_critical("{\"layer\":\"l1\",\"operation\":\"first\"}")
            .expect("append");
        let s2 = wal
            .append_critical("{\"layer\":\"l1\",\"operation\":\"second\"}")
            .expect("append");
        assert_eq!(s1, 0);
        assert_eq!(s2, 1);
        let on_disk = std::fs::read_to_string(&path).unwrap();
        assert_eq!(on_disk.lines().count(), 2);
        // Reopen the WAL and verify chain replay computes consistent state.
        drop(wal);
        let resumed = WalWriter::open(&path).expect("reopen");
        assert_eq!(resumed.next_seq(), 2);
        assert!(resumed.last_chain_hash_hex().is_some());
    }

    #[test]
    fn append_includes_wal_chain_fields_in_event_details() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).expect("open");
        wal.append_critical("{\"details\":{},\"layer\":\"l1\",\"operation\":\"first\"}")
            .expect("append first");
        wal.append_critical("{\"details\":{},\"layer\":\"l1\",\"operation\":\"second\"}")
            .expect("append second");

        let snapshot = wal.snapshot_after(None, 10).expect("snapshot");
        let first: serde_json::Value =
            serde_json::from_str(&snapshot[0].event_canonical_json).unwrap();
        let second: serde_json::Value =
            serde_json::from_str(&snapshot[1].event_canonical_json).unwrap();
        assert_eq!(first["details"]["seq"], 0);
        assert!(first["details"]["prior_sha256_hex"].is_null());
        assert_eq!(second["details"]["seq"], 1);
        assert_eq!(
            second["details"]["prior_sha256_hex"],
            serde_json::Value::String(snapshot[1].prior_sha256_hex.clone().unwrap())
        );
    }

    #[test]
    fn snapshot_after_returns_only_newer_entries() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).expect("open");
        let s0 = wal.append_critical("{\"a\":1}").unwrap();
        let _s1 = wal.append_critical("{\"a\":2}").unwrap();
        let _s2 = wal.append_critical("{\"a\":3}").unwrap();
        let after = wal.snapshot_after(Some(s0), 10).unwrap();
        assert_eq!(after.len(), 2);
        assert_eq!(after[0].seq, 1);
        assert_eq!(after[1].seq, 2);
    }

    #[test]
    fn snapshot_after_respects_max_entries_cap() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).expect("open");
        for _ in 0..5 {
            wal.append_critical("{\"x\":1}").unwrap();
        }
        let snap = wal.snapshot_after(None, 3).unwrap();
        assert_eq!(snap.len(), 3);
    }

    #[test]
    fn truncate_through_seq_drops_acked_and_keeps_remainder() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).expect("open");
        let _ = wal.append_critical("{\"k\":1}").unwrap();
        let _ = wal.append_critical("{\"k\":2}").unwrap();
        let s2 = wal.append_critical("{\"k\":3}").unwrap();
        let _ = wal.append_critical("{\"k\":4}").unwrap();
        let dropped = wal.truncate_through_seq(s2).expect("truncate");
        assert_eq!(dropped, 3);
        let remaining = wal.snapshot_after(None, 100).unwrap();
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].seq, 3);
    }

    #[test]
    fn truncate_all_retains_hidden_durable_anchor_across_restart() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).unwrap();
        wal.append_critical("{\"operation\":\"zero\"}").unwrap();
        let last = wal.append_critical("{\"operation\":\"one\"}").unwrap();
        assert_eq!(wal.truncate_through_seq(last).unwrap(), 2);
        assert!(wal.snapshot_after(None, 10).unwrap().is_empty());
        drop(wal);

        let on_disk = read_entries(&path);
        assert_eq!(on_disk.len(), 1);
        assert_eq!(on_disk[0].seq, 1);
        assert!(on_disk[0].acked_anchor);

        let mut restarted = WalWriter::open(&path).unwrap();
        assert_eq!(restarted.next_seq(), 2);
        assert_eq!(
            restarted
                .append_critical("{\"operation\":\"after-restart\"}")
                .unwrap(),
            2
        );
        let visible = restarted.snapshot_after(None, 10).unwrap();
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].seq, 2);
        assert!(!visible[0].acked_anchor);
    }

    #[test]
    fn truncate_rename_failure_leaves_in_memory_state_unchanged() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).expect("open");
        wal.append_critical("{\"k\":1}").unwrap();
        wal.append_critical("{\"k\":2}").unwrap();
        let acked = wal.append_critical("{\"k\":3}").unwrap();
        let before_next_seq = wal.next_seq();
        let before_bytes = wal.bytes_written();
        let before_chain = wal.last_chain_hash_hex().map(str::to_string);
        let before_disk = std::fs::read_to_string(&path).unwrap();

        let rename_injection = wal.rename_injection_handle();
        rename_injection.store(true, std::sync::atomic::Ordering::SeqCst);
        let err = wal.truncate_through_seq(acked).unwrap_err();
        assert!(matches!(err, WalError::RenameFailed { .. }));
        assert_eq!(wal.next_seq(), before_next_seq);
        assert_eq!(wal.bytes_written(), before_bytes);
        assert_eq!(wal.last_chain_hash_hex().map(str::to_string), before_chain);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before_disk);

        rename_injection.store(false, std::sync::atomic::Ordering::SeqCst);
        let appended = wal.append_critical("{\"k\":4}").unwrap();
        assert_eq!(appended, before_next_seq);
        drop(wal);
        let mut reopened = WalWriter::open(&path).expect("reopen");
        let entries = reopened.snapshot_after(None, 10).expect("snapshot");
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[3].seq, appended);
        assert_eq!(entries[3].prior_sha256_hex, before_chain);
    }

    #[test]
    fn ambiguous_append_faults_latch_poison_and_refuse_every_later_operation() {
        for fault in [
            WalFaultPoint::AppendPartialBody,
            WalFaultPoint::AppendSyncFailure,
        ] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal.jsonl");
            let mut wal = WalWriter::open(&path).expect("open");
            let injection = wal.fault_injection_handle();
            *injection.lock().unwrap() = Some(fault);

            assert!(matches!(
                wal.append_critical("{\"operation\":\"ambiguous\"}"),
                Err(WalError::Poisoned { .. })
            ));
            assert!(wal.is_poisoned());
            assert!(matches!(
                wal.append_critical("{\"operation\":\"later\"}"),
                Err(WalError::Poisoned { .. })
            ));
            assert!(matches!(
                wal.snapshot_after(None, 10),
                Err(WalError::Poisoned { .. })
            ));
            assert!(matches!(
                wal.truncate_through_seq(0),
                Err(WalError::Poisoned { .. })
            ));
            drop(wal);
            match fault {
                WalFaultPoint::AppendPartialBody => assert!(matches!(
                    WalWriter::open(&path),
                    Err(WalError::Parse { .. })
                )),
                WalFaultPoint::AppendSyncFailure => {
                    let mut restarted = WalWriter::open(&path).expect("restart replay");
                    assert_eq!(
                        restarted.snapshot_after(None, 10).unwrap().len(),
                        1,
                        "a full line with an ambiguous fsync result is reconciled by replay"
                    );
                }
                _ => unreachable!(),
            }
        }
    }

    #[test]
    fn post_rename_parent_sync_and_reopen_faults_latch_poison_until_restart() {
        for fault in [
            WalFaultPoint::TruncateParentSyncFailure,
            WalFaultPoint::TruncateReopenFailure,
        ] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal.jsonl");
            let mut wal = WalWriter::open(&path).expect("open");
            wal.append_critical("{\"k\":1}").unwrap();
            let acked = wal.append_critical("{\"k\":2}").unwrap();
            wal.append_critical("{\"k\":3}").unwrap();
            let injection = wal.fault_injection_handle();
            *injection.lock().unwrap() = Some(fault);

            assert!(matches!(
                wal.truncate_through_seq(acked),
                Err(WalError::Poisoned { .. })
            ));
            assert!(wal.is_poisoned());
            assert!(matches!(
                wal.append_critical("{\"k\":4}"),
                Err(WalError::Poisoned { .. })
            ));

            // A fresh process may establish truth by replaying the renamed file.
            drop(wal);
            let mut restarted = WalWriter::open(&path).expect("restart replay");
            let remaining = restarted.snapshot_after(None, 10).expect("snapshot");
            assert_eq!(remaining.len(), 1);
            assert_eq!(remaining[0].seq, 2);
        }
    }

    #[test]
    fn cancellable_snapshot_and_truncate_abort_without_mutation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).unwrap();
        wal.append_critical("{\"k\":1}").unwrap();
        wal.append_critical("{\"k\":2}").unwrap();
        let before = std::fs::read(&path).unwrap();
        let before_next = wal.next_seq();
        let shutdown = AtomicBool::new(true);

        assert!(matches!(
            wal.snapshot_after_cancellable(None, 100, &shutdown),
            Err(WalError::Cancelled)
        ));
        assert!(matches!(
            wal.truncate_through_seq_cancellable(0, &shutdown),
            Err(WalError::Cancelled)
        ));
        assert_eq!(wal.next_seq(), before_next);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn open_recovers_chain_state_from_existing_file() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        {
            let mut wal = WalWriter::open(&path).expect("open");
            wal.append_critical("{\"first\":1}").unwrap();
            wal.append_critical("{\"second\":2}").unwrap();
        }
        // Open a second instance against the same path.
        let mut wal2 = WalWriter::open(&path).expect("reopen");
        let third_seq = wal2.append_critical("{\"third\":3}").unwrap();
        assert_eq!(third_seq, 2);
        let snap = wal2.snapshot_after(None, 10).unwrap();
        assert_eq!(snap.len(), 3);
        // Chain integrity intact across re-open.
        assert_eq!(snap[0].prior_sha256_hex, None);
        assert!(snap[1].prior_sha256_hex.is_some());
        assert!(snap[2].prior_sha256_hex.is_some());
        assert_ne!(snap[1].prior_sha256_hex, snap[2].prior_sha256_hex);
    }

    #[test]
    fn open_rejects_chain_corruption() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        // Hand-craft a file with a broken chain: entry 1 references a
        // prior_sha256_hex that does not match the SHA-256 of entry 0's
        // serialized form.
        let entry0 = WalEntry {
            seq: 0,
            captured_at_unix_ms: 0u64,
            prior_sha256_hex: None,
            event_canonical_json: chained_event(0, None, "first"),
            critical: true,
            acked_anchor: false,
        };
        let entry1 = WalEntry {
            seq: 1,
            captured_at_unix_ms: 0u64,
            // 64 lowercase hex chars (passes the format check from
            // full-sweep #74) but not the actual SHA-256 of entry0,
            // so the chain comparison still fails.
            prior_sha256_hex: Some(
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef".to_string(),
            ),
            event_canonical_json: chained_event(
                1,
                Some("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
                "second",
            ),
            critical: true,
            acked_anchor: false,
        };
        let mut content = serde_json::to_string(&entry0).unwrap();
        content.push('\n');
        content.push_str(&serde_json::to_string(&entry1).unwrap());
        content.push('\n');
        std::fs::write(&path, content).unwrap();
        let err = WalWriter::open(&path).unwrap_err();
        assert!(matches!(err, WalError::ChainBroken { .. }));
    }

    #[test]
    fn open_rejects_prior_hash_with_wrong_length() {
        // Full-sweep #74: a `prior_sha256_hex` whose length is not 64
        // hex chars is structurally malformed, regardless of chain
        // matching. WAL replay must reject before any comparison so
        // corrupt input cannot be smuggled past by accidental match.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let entry0 = WalEntry {
            seq: 0,
            captured_at_unix_ms: 0u64,
            prior_sha256_hex: None,
            event_canonical_json: chained_event(0, None, "first"),
            critical: true,
            acked_anchor: false,
        };
        let entry1 = WalEntry {
            seq: 1,
            captured_at_unix_ms: 0u64,
            // 8 hex chars: way too short.
            prior_sha256_hex: Some("deadbeef".to_string()),
            event_canonical_json: chained_event(1, Some("deadbeef"), "second"),
            critical: true,
            acked_anchor: false,
        };
        let mut content = serde_json::to_string(&entry0).unwrap();
        content.push('\n');
        content.push_str(&serde_json::to_string(&entry1).unwrap());
        content.push('\n');
        std::fs::write(&path, content).unwrap();
        let err = WalWriter::open(&path).unwrap_err();
        match err {
            WalError::MalformedPriorHash { seq, found } => {
                assert_eq!(seq, 1);
                assert_eq!(found, "deadbeef");
            }
            other => panic!("expected MalformedPriorHash, got {other:?}"),
        }
    }

    #[test]
    fn open_rejects_prior_hash_with_non_hex_chars() {
        // Full-sweep #74: 64-char string that contains non-hex chars
        // (e.g. uppercase or punctuation) is rejected as malformed.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let entry0 = WalEntry {
            seq: 0,
            captured_at_unix_ms: 0u64,
            prior_sha256_hex: None,
            event_canonical_json: chained_event(0, None, "first"),
            critical: true,
            acked_anchor: false,
        };
        // Exactly 64 chars but with uppercase letters; canonical
        // SHA-256 hex is lowercase only.
        let entry1 = WalEntry {
            seq: 1,
            captured_at_unix_ms: 0u64,
            prior_sha256_hex: Some(
                "DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF".to_string(),
            ),
            event_canonical_json: chained_event(
                1,
                Some("DEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEFDEADBEEF"),
                "second",
            ),
            critical: true,
            acked_anchor: false,
        };
        let mut content = serde_json::to_string(&entry0).unwrap();
        content.push('\n');
        content.push_str(&serde_json::to_string(&entry1).unwrap());
        content.push('\n');
        std::fs::write(&path, content).unwrap();
        let err = WalWriter::open(&path).unwrap_err();
        assert!(matches!(err, WalError::MalformedPriorHash { seq: 1, .. }));
    }

    #[test]
    fn replay_rejects_duplicate_regressed_and_gapped_sequences() {
        for mutation in ["duplicate", "regression", "gap"] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal.jsonl");
            let mut wal = WalWriter::open(&path).unwrap();
            wal.append_critical("{\"operation\":\"zero\"}").unwrap();
            wal.append_critical("{\"operation\":\"one\"}").unwrap();
            wal.append_critical("{\"operation\":\"two\"}").unwrap();
            drop(wal);
            let mut entries = read_entries(&path);
            let (index, seq) = match mutation {
                "duplicate" => (1, 0),
                "regression" => (2, 0),
                "gap" => (1, 2),
                _ => unreachable!(),
            };
            let prior = entries[index].prior_sha256_hex.clone();
            entries[index].seq = seq;
            replace_inner_chain(&mut entries[index], seq, prior.as_deref());
            write_entries(&path, &entries);
            let err = WalWriter::open(&path).unwrap_err();
            assert!(
                matches!(err, WalError::Parse { .. }),
                "{mutation} must refuse: {err:?}"
            );
        }
    }

    #[test]
    fn replay_requires_exact_inner_outer_chain_binding() {
        for mutation in ["seq", "prior"] {
            let dir = TempDir::new().unwrap();
            let path = dir.path().join("wal.jsonl");
            let mut wal = WalWriter::open(&path).unwrap();
            wal.append_critical("{\"operation\":\"zero\"}").unwrap();
            wal.append_critical("{\"operation\":\"one\"}").unwrap();
            drop(wal);
            let mut entries = read_entries(&path);
            let mut event: serde_json::Value =
                serde_json::from_str(&entries[1].event_canonical_json).unwrap();
            let details = event["details"].as_object_mut().unwrap();
            if mutation == "seq" {
                details.insert("seq".to_string(), serde_json::json!(0));
            } else {
                details.insert("prior_sha256_hex".to_string(), serde_json::Value::Null);
            }
            entries[1].event_canonical_json =
                crate::manifest::canonical_json::canonicalize(&event).unwrap();
            write_entries(&path, &entries);
            assert!(matches!(
                WalWriter::open(&path),
                Err(WalError::Parse { .. })
            ));
        }
    }

    #[test]
    fn replay_requires_post_truncation_anchor_and_canonical_event() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).unwrap();
        wal.append_critical("{\"operation\":\"zero\"}").unwrap();
        wal.append_critical("{\"operation\":\"one\"}").unwrap();
        wal.truncate_through_seq(0).unwrap();
        drop(wal);
        assert_eq!(WalWriter::open(&path).unwrap().next_seq(), 2);

        let mut entries = read_entries(&path);
        entries[0].prior_sha256_hex = None;
        replace_inner_chain(&mut entries[0], 1, None);
        write_entries(&path, &entries);
        assert!(matches!(
            WalWriter::open(&path),
            Err(WalError::Parse { .. })
        ));

        let dir = TempDir::new().unwrap();
        let path = dir.path().join("noncanonical.wal");
        let mut wal = WalWriter::open(&path).unwrap();
        wal.append_critical("{\"operation\":\"zero\"}").unwrap();
        drop(wal);
        let mut entries = read_entries(&path);
        entries[0].event_canonical_json = format!(" {}", entries[0].event_canonical_json);
        write_entries(&path, &entries);
        assert!(matches!(
            WalWriter::open(&path),
            Err(WalError::Parse { .. })
        ));
    }

    #[test]
    fn ack_revalidates_disk_and_never_drops_distinct_duplicate_sequence() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).unwrap();
        wal.append_critical("{\"operation\":\"zero\"}").unwrap();
        wal.append_critical("{\"operation\":\"one\"}").unwrap();
        let mut entries = read_entries(&path);
        let prior = entries[1].prior_sha256_hex.clone();
        entries[1].seq = 0;
        replace_inner_chain(&mut entries[1], 0, prior.as_deref());
        write_entries(&path, &entries);
        let tampered = std::fs::read(&path).unwrap();

        assert!(matches!(
            wal.truncate_through_seq(0),
            Err(WalError::Parse { .. })
        ));
        assert_eq!(std::fs::read(&path).unwrap(), tampered);
    }

    #[test]
    fn append_metric_does_not_fsync_but_persists() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("wal.jsonl");
        let mut wal = WalWriter::open(&path).expect("open");
        let _ = wal.append_metric("{\"metric\":\"counts\"}").unwrap();
        let lines = std::fs::read_to_string(&path).unwrap();
        assert_eq!(lines.lines().count(), 1);
        assert!(lines.contains("\"critical\":false"));
    }
}
