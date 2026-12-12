// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use tempfile::TempDir;

    /// A boot id in the real kernel shape (a formatted UUID), which the read and
    /// store grammars accept. Fixtures that only need an OPAQUE identity for the
    /// pure `decide` routing may use any string, because `decide` never stores.
    const FIXTURE_BOOT_ID: &str = "3f2b91c0-7d4e-4a18-b6c2-0e15a9d83b77";

    fn ident(marker: &str, boot: &str, source: &str) -> JournalIdentity {
        JournalIdentity {
            schema_version: JOURNAL_SCHEMA_VERSION,
            marker: marker.to_string(),
            boot_id: boot.to_string(),
            source: source.to_string(),
        }
    }

    fn test_key() -> JournalAuthKey {
        JournalAuthKey {
            bytes: [7u8; AUTH_KEY_LEN],
        }
    }

    #[test]
    fn round_trips_through_authenticated_atomic_store_and_load() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        let journal = OwnershipJournal::Owned {
            // A REAL boot-id shape: the store and load sides both enforce the
            // hexadecimal-and-hyphen grammar the record-size bound is derived over,
            // so a fixture like "boot-1" is refused, correctly.
            identity: ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon"),
            table_handle: 2,
            base_chain_handle: 1,
            confined: Some(Vec::new()),
        };
        store_atomic(&path, &journal, &key).unwrap();
        assert_eq!(load(&path, Some(&key)).unwrap(), Some(journal));
    }

    fn store_and_reload(journal: &OwnershipJournal) -> OwnershipJournal {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        store_atomic(&path, journal, &key).expect("store");
        load(&path, Some(&key)).expect("load").expect("present")
    }

    /// The raw authenticated RECORD bytes on disk, so a test can assert on the
    /// exact serialised form rather than on what serde round-trips to.
    fn stored_record_json(journal: &OwnershipJournal) -> String {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        store_atomic(&path, journal, &key).expect("store");
        let envelope: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).expect("read")).expect("envelope");
        use base64::Engine;
        let record = base64::engine::general_purpose::STANDARD
            .decode(envelope["record_b64"].as_str().expect("record_b64"))
            .expect("decode");
        String::from_utf8(record).expect("utf8")
    }

    fn owned_fixture(confined: Option<Vec<ConfinedIdentity>>) -> OwnershipJournal {
        OwnershipJournal::Owned {
            identity: ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon"),
            table_handle: 2,
            base_chain_handle: 1,
            confined,
        }
    }

    /// The activation `owned_fixture` records.
    fn fixture_activation() -> JournalActivation {
        JournalActivation::new(
            "m".to_string(),
            2,
            1,
            FIXTURE_BOOT_ID.to_string(),
            "/usr/local/bin/castle-wall-daemon".to_string(),
        )
    }

    /// A proof token over the record already stored at `path` for the fixture
    /// activation.
    fn fixture_handle(path: &Path, key: &JournalAuthKey) -> OwnedJournalHandle {
        OwnedJournalHandle::establish(path, key, fixture_activation())
            .expect("the fixture record is Owned for the fixture activation")
    }

    /// The BIND row: persist succeeds, THEN bind. A failed persist yields no proof, so
    /// the kernel step is unreachable and the caller keeps its prior good policy.
    ///
    /// Inject a durability failure and crashes on either side of the journal
    /// write. A receipt exists only after the durable store returns successfully.
    #[test]
    fn the_bind_row_persists_before_the_kernel_step_and_refuses_on_a_failed_persist() {
        use std::cell::Cell;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        let identity = ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon");
        store_atomic(
            &path,
            &OwnershipJournal::Owned {
                identity,
                table_handle: 2,
                base_chain_handle: 1,
                confined: Some(Vec::new()),
            },
            &key,
        )
        .unwrap();
        let handle = fixture_handle(&path, &key);

        // The real store completes before a bind callback can use the receipt.
        let receipt = persist_confined_uid_write_ahead(&handle, &key, 60123, ConfinedRole::Agent)
            .expect("the persist must succeed on a known history");
        assert_eq!(receipt.uid(), 60123);
        let reloaded = load(&path, Some(&key)).unwrap().unwrap();
        assert_eq!(
            reloaded
                .confined()
                .map(|c| c.iter().map(|e| e.uid).collect::<Vec<_>>()),
            Some(vec![60123])
        );

        // A real error from the injected durability step mints no receipt, so
        // the kernel callback is unreachable on this path.
        let bound = Cell::new(false);
        let failed = persist_confined_uid_write_ahead_with_store(
            &handle,
            &key,
            60124,
            ConfinedRole::Gate,
            |path, _, _| {
                Err(OwnershipJournalError::Durability {
                    path: path.to_path_buf(),
                    source: std::io::Error::other("injected sync failure"),
                })
            },
        );
        if let Ok(proof) = failed.as_ref() {
            bound.set(proof.uid() == 60124);
        }
        assert!(matches!(
            failed,
            Err(OwnershipJournalError::Durability { .. })
        ));
        assert!(!bound.get());
        assert_eq!(
            load(&path, Some(&key))
                .unwrap()
                .unwrap()
                .confined()
                .unwrap()
                .len(),
            1
        );

        // A crash immediately after the store returns leaves a wider durable
        // history for the next process. No kernel callback has run yet.
        let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            persist_confined_uid_write_ahead_with_store(
                &handle,
                &key,
                60124,
                ConfinedRole::Gate,
                |path, record, key| {
                    store_atomic(path, record, key)?;
                    panic!("injected post-store crash");
                },
            )
        }));
        assert!(crash.is_err());
        let restarted = load(&path, Some(&key)).unwrap().unwrap();
        assert_eq!(
            restarted
                .confined()
                .unwrap()
                .iter()
                .map(|e| e.uid)
                .collect::<Vec<_>>(),
            vec![60123, 60124]
        );

        // FAILURE PATH: an UNKNOWN history refuses the persist, so no proof is minted and
        // no kernel step can follow. The prior record is left exactly as it was.
        let legacy_dir = TempDir::new().unwrap();
        let legacy_path = legacy_dir.path().join("nft-ownership.json");
        store_atomic(
            &legacy_path,
            &OwnershipJournal::owned_with_unknown_history(
                ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon"),
                2,
                1,
            ),
            &key,
        )
        .unwrap();
        // The handle does not witness history: it establishes over `confined: None`,
        // and the WRITER refuses at its unknown-history arm.
        let legacy_handle = fixture_handle(&legacy_path, &key);
        let err =
            persist_confined_uid_write_ahead(&legacy_handle, &key, 60123, ConfinedRole::Agent)
                .expect_err("an unknown history must refuse a new binding");
        assert!(
            format!("{err}").contains("disarm"),
            "the refusal names the repair: {err}"
        );
        // The record is UNCHANGED: the key is still absent, so the next start still
        // resolves this boot as unknown history.
        assert_eq!(
            load(&legacy_path, Some(&key)).unwrap().unwrap().confined(),
            None
        );

        // A persist against a record removed after the handle was built refuses with the
        // typed `Absent` mismatch and creates no file, so a bind cannot precede an owned
        // record at all. (`establish` itself refuses a missing record: T1.)
        let removed_dir = TempDir::new().unwrap();
        let removed_path = removed_dir.path().join("nft-ownership.json");
        store_atomic(&removed_path, &owned_fixture(Some(Vec::new())), &key).unwrap();
        let removed_handle = fixture_handle(&removed_path, &key);
        std::fs::remove_file(&removed_path).unwrap();
        let err =
            persist_confined_uid_write_ahead(&removed_handle, &key, 60123, ConfinedRole::Agent)
                .expect_err("a missing record refuses");
        assert!(
            matches!(
                err,
                OwnershipJournalError::NotOwnedForActivation {
                    observed: ActivationMismatch::Absent,
                    ..
                }
            ),
            "{err}"
        );
        assert!(!removed_path.exists(), "a refused persist creates no file");
    }

    /// CRASH AND RESTART: the rebuilt kill set equals the journal array unioned with the
    /// manifest identity.
    #[test]
    fn a_restart_rebuilds_the_kill_set_from_the_journal_unioned_with_the_manifest() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        store_atomic(
            &path,
            &OwnershipJournal::Owned {
                identity: ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon"),
                table_handle: 2,
                base_chain_handle: 1,
                confined: Some(Vec::new()),
            },
            &key,
        )
        .unwrap();
        // Two bindings persisted before their kernel steps, the second after a simulated
        // crash (we simply reload, which is what a restart does).
        let handle = fixture_handle(&path, &key);
        persist_confined_uid_write_ahead(&handle, &key, 60123, ConfinedRole::Agent).unwrap();
        persist_confined_uid_write_ahead(&handle, &key, 60124, ConfinedRole::Gate).unwrap();
        // The restart reads the authenticated array and routes it through the
        // same resolver that builds the daemon's deny and kill sets.
        let rebuilt = load(&path, Some(&key))
            .unwrap()
            .unwrap()
            .confined()
            .expect("a known history")
            .to_vec();
        let resolution = crate::runtime_providers::resolve_safety_net_scope(
            &crate::runtime_providers::ConfinedHistory::Known(rebuilt),
            Some((60125, None)),
            &crate::nftables::LiveTableBindings::Bindings(vec![60126]),
            crate::safety_net_uid::HostOverflowUid::from_value(65534),
        );
        assert_eq!(
            resolution.kill_set,
            vec![60123, 60124, 60125],
            "the rebuilt kill set is the journal array unioned with the manifest identity"
        );
        assert_eq!(resolution.deny_union, vec![60123, 60124, 60125, 60126]);
        // Re-persisting an already-recorded uid is idempotent, so a retried bind after a
        // crash does not grow the array.
        persist_confined_uid_write_ahead(&handle, &key, 60123, ConfinedRole::Agent).unwrap();
        assert_eq!(
            load(&path, Some(&key))
                .unwrap()
                .unwrap()
                .confined()
                .unwrap()
                .len(),
            2
        );
    }

    /// The receipt has no production mint: only a successful persist yields one, and the
    /// test-only mint is behind a feature the shipped build does not enable.
    #[test]
    fn the_write_ahead_receipt_has_no_production_mint() {
        let whole = include_str!("../ownership_journal.rs");
        let source = &whole[..whole
            .find("#[cfg(test)]\nmod tests;")
            .expect("the test module ends the production half")];
        let impl_at = source
            .find("impl WriteAheadReceipt {")
            .expect("the impl block is in this file");
        let impl_end = source[impl_at..]
            .find("\n}\n")
            .map(|o| impl_at + o)
            .expect("the impl block ends");
        let block = &source[impl_at..impl_end];
        let mint_at = block
            .find("fn for_isolated_test")
            .expect("the test-only mint exists");
        assert!(
            block[..mint_at].contains("#[cfg(feature = \"test-isolation\")]"),
            "the only raw mint must be behind the test-isolation feature"
        );
        // And the struct's field is private, so no caller can build one literally.
        assert!(
            source.contains("pub struct WriteAheadReceipt {\n    /// The uid this receipt covers")
        );
        assert!(
            source.contains("pub fn persist_confined_uid_write_ahead("),
            "the persisting constructor is the production path"
        );
    }

    #[test]
    fn the_shared_routing_still_reaches_reclaim_owned_for_a_legacy_record() {
        // The never-adopt rule for an unknown-history record is ACQUISITION-SPECIFIC and
        // is applied on that path, NOT here. The disarm verb consumes this same routing,
        // and a legacy record whose live table is the recognised net must still reach the
        // `ReclaimOwned` arm so disarm can clear it. If this routing ever started
        // diverting such a record, disarm would lose its one recovery path.
        let identity = ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon");
        let legacy = OwnershipJournal::Owned {
            identity: identity.clone(),
            table_handle: 2,
            base_chain_handle: 1,
            // The key ABSENT: a record from a binary that predates the field.
            confined: None,
        };
        assert_eq!(legacy.confined(), None, "the fixture is unknown history");
        assert_eq!(
            decide(
                Some(&legacy),
                true,
                FIXTURE_BOOT_ID,
                "/usr/local/bin/castle-wall-daemon"
            ),
            ReclaimDecision::ReclaimOwned {
                table_handle: 2,
                base_chain_handle: 1,
                marker: "m".to_string(),
            },
            "the shared routing must keep disarm's arm reachable for a legacy record"
        );
        // And a CURRENT record routes identically here, so the two are distinguished by
        // the acquisition path rather than by this decision.
        let current = OwnershipJournal::Owned {
            identity,
            table_handle: 2,
            base_chain_handle: 1,
            confined: Some(Vec::new()),
        };
        assert!(matches!(
            decide(
                Some(&current),
                true,
                FIXTURE_BOOT_ID,
                "/usr/local/bin/castle-wall-daemon"
            ),
            ReclaimDecision::ReclaimOwned { .. }
        ));
    }

    #[test]
    fn confined_history_round_trips_and_the_mac_covers_it() {
        let journal = owned_fixture(Some(vec![
            ConfinedIdentity {
                uid: 60123,
                role: ConfinedRole::Agent,
            },
            ConfinedIdentity {
                uid: 60124,
                role: ConfinedRole::Gate,
            },
        ]));
        assert_eq!(store_and_reload(&journal), journal);

        // MAC COVERAGE: flipping a uid inside the array must fail authentication,
        // exactly as tampering with any other field does. If the field rode outside
        // the MAC, an actor who can write the StateDirectory could add or remove a
        // confined uid and change who the net denies.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        store_atomic(&path, &journal, &key).expect("store");
        let raw = std::fs::read_to_string(&path).expect("read");
        let mut envelope: serde_json::Value = serde_json::from_str(&raw).expect("envelope");
        use base64::Engine;
        let record = base64::engine::general_purpose::STANDARD
            .decode(envelope["record_b64"].as_str().unwrap())
            .unwrap();
        let tampered = String::from_utf8(record).unwrap().replace("60123", "60199");
        envelope["record_b64"] = serde_json::Value::String(
            base64::engine::general_purpose::STANDARD.encode(tampered.as_bytes()),
        );
        std::fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        let err = load(&path, Some(&key)).expect_err("a tampered confined array must not load");
        assert!(
            format!("{err}").contains("MAC does not verify"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn confined_serialisation_keeps_absent_null_and_empty_distinct() {
        // `None` writes NO key. This is what makes UNKNOWN HISTORY durable: the next
        // start reads an absent key and stays host-wide.
        let absent = stored_record_json(&owned_fixture(None));
        assert!(
            !absent.contains("confined"),
            "an unknown history must omit the key entirely, never write null: {absent}"
        );
        // `Some(vec![])` writes the key as an empty array, because the
        // `skip_serializing_if` never applies to a `Some`. This is KNOWN-EMPTY.
        let empty = stored_record_json(&owned_fixture(Some(Vec::new())));
        assert!(
            empty.contains("\"confined\":[]"),
            "a known-empty history must write []: {empty}"
        );
        // And the two parse back to the two distinct states.
        assert_eq!(store_and_reload(&owned_fixture(None)).confined(), None);
        assert_eq!(
            store_and_reload(&owned_fixture(Some(Vec::new()))).confined(),
            Some(&[][..])
        );
        // An explicit `null` on disk also reads as None (unknown history), so a
        // hand-edited or previous-shape record cannot be read as known-empty.
        let record = absent.replace(
            "\"base_chain_handle\":1",
            "\"base_chain_handle\":1,\"confined\":null",
        );
        let parsed: OwnershipJournal = serde_json::from_str(&record).expect("null parses");
        assert_eq!(parsed.confined(), None);
    }

    #[test]
    fn a_previous_binary_record_reads_as_unknown_history_never_as_empty() {
        // The `Option` exists to keep these two states distinct: a record written
        // before this field existed authenticates with the key ABSENT and must read
        // as UNKNOWN history, never as a known-empty set.
        let legacy = format!(
            r#"{{"state":"owned","identity":{{"schema_version":{JOURNAL_SCHEMA_VERSION},"marker":"m","boot_id":"{FIXTURE_BOOT_ID}","source":"/usr/local/bin/castle-wall-daemon"}},"table_handle":2,"base_chain_handle":1}}"#
        );
        let parsed: OwnershipJournal = serde_json::from_str(&legacy).expect("legacy parses");
        assert_eq!(
            parsed.confined(),
            None,
            "an absent key is unknown history, never a known-empty set"
        );
        // A re-store of such a record must NOT materialise the key.
        let (identity, table_handle, base_chain_handle) = match &parsed {
            OwnershipJournal::Owned {
                identity,
                table_handle,
                base_chain_handle,
                ..
            } => (identity.clone(), *table_handle, *base_chain_handle),
            _ => panic!("owned"),
        };
        let restored =
            OwnershipJournal::owned_with_unknown_history(identity, table_handle, base_chain_handle);
        let bytes = stored_record_json(&restored);
        assert!(
            !bytes.contains("confined"),
            "re-storing an unknown history must keep the key absent: {bytes}"
        );
    }

    #[test]
    fn confined_history_is_refused_at_the_cap_plus_one_and_never_truncated() {
        let identity = ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon");
        let entries = |n: usize| {
            (0..n)
                .map(|i| ConfinedIdentity {
                    uid: 60_000 + i as u32,
                    role: if i % 2 == 0 {
                        ConfinedRole::Agent
                    } else {
                        ConfinedRole::Gate
                    },
                })
                .collect::<Vec<_>>()
        };
        // Exactly at the cap: accepted.
        let at_cap = OwnershipJournal::owned_with_known_history(
            identity.clone(),
            2,
            1,
            entries(MAX_CONFINED_HISTORY),
        )
        .expect("the cap itself is an operating shape");
        assert_eq!(
            at_cap.confined().map(|c| c.len()),
            Some(MAX_CONFINED_HISTORY)
        );
        // Cap plus one: REFUSED, and the array is not truncated to fit.
        let err = OwnershipJournal::owned_with_known_history(
            identity,
            2,
            1,
            entries(MAX_CONFINED_HISTORY + 1),
        )
        .expect_err("over the cap must refuse");
        assert!(matches!(
            err,
            OwnershipJournalError::ConfinedHistoryFull { count, cap }
                if count == MAX_CONFINED_HISTORY + 1 && cap == MAX_CONFINED_HISTORY
        ));
        assert!(
            format!("{err}").contains("disarm"),
            "the refusal must name the repair: {err}"
        );
    }

    #[test]
    fn record_worst_case_fits_the_byte_bound() {
        // The maximal grammar-valid record: the longest boot id and source the
        // grammars accept, the real marker length, `u64::MAX` handles and a full
        // ten-digit-uid history. This is what MAX_RECORD_BYTES is derived over, so
        // the derivation is CHECKED here rather than only asserted in a comment.
        let boot_id = "a".repeat(MAX_BOOT_ID_BYTES);
        let source = "/".to_string() + &"s".repeat(MAX_SOURCE_BYTES - 1);
        let marker = format!("sanctuary-castle-owner:v1:{}", "f".repeat(32));
        let confined = (0..MAX_CONFINED_HISTORY)
            .map(|i| ConfinedIdentity {
                uid: u32::MAX - i as u32,
                role: ConfinedRole::Gate,
            })
            .collect::<Vec<_>>();
        let journal = OwnershipJournal::Owned {
            identity: JournalIdentity {
                schema_version: JOURNAL_SCHEMA_VERSION,
                marker,
                boot_id,
                source,
            },
            table_handle: u64::MAX,
            base_chain_handle: u64::MAX,
            confined: Some(confined),
        };
        let bytes = serde_json::to_vec(&journal).expect("serialise");
        assert!(
            bytes.len() <= MAX_RECORD_BYTES,
            "worst-case record is {} bytes, over the {MAX_RECORD_BYTES}-byte bound",
            bytes.len()
        );
        // And it survives a real store and load, so the envelope bound holds too.
        assert_eq!(store_and_reload(&journal), journal);
    }

    #[test]
    fn store_refuses_a_record_outside_the_bounded_grammars_before_the_rename() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        // A boot id outside the hexadecimal-and-hyphen grammar.
        let bad_boot = OwnershipJournal::Owned {
            identity: ident("m", "boot-one", "/usr/local/bin/castle-wall-daemon"),
            table_handle: 2,
            base_chain_handle: 1,
            confined: Some(Vec::new()),
        };
        assert!(store_atomic(&path, &bad_boot, &key).is_err());
        // A source carrying a quote, which would escape to two bytes in JSON and
        // break the arithmetic MAX_RECORD_BYTES rests on.
        let bad_source = OwnershipJournal::Owned {
            identity: ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/\"quoted\""),
            table_handle: 2,
            base_chain_handle: 1,
            confined: Some(Vec::new()),
        };
        assert!(store_atomic(&path, &bad_source, &key).is_err());
        // An over-long source.
        let long_source = OwnershipJournal::Owned {
            identity: ident("m", FIXTURE_BOOT_ID, &"s".repeat(MAX_SOURCE_BYTES + 1)),
            table_handle: 2,
            base_chain_handle: 1,
            confined: Some(Vec::new()),
        };
        assert!(store_atomic(&path, &long_source, &key).is_err());
        // FAILURE-MODE NOTE: a refused store must leave NO file behind, so the
        // prior good record (or the absence of one) still governs the next start.
        assert!(
            !path.exists(),
            "a refused store must not leave a partial journal"
        );
    }

    #[test]
    fn load_refuses_an_authentic_record_outside_the_bounded_grammars() {
        // A record whose MAC verifies but whose boot id is outside the grammar
        // cannot have been written by this binary. Admitting it would admit a value
        // the record-size bound is not derived over.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        let record = format!(
            r#"{{"state":"owned","identity":{{"schema_version":{JOURNAL_SCHEMA_VERSION},"marker":"m","boot_id":"boot-one","source":"/usr/local/bin/castle-wall-daemon"}},"table_handle":2,"base_chain_handle":1,"confined":[]}}"#
        );
        let mut mac = record_mac(&key, record.as_bytes());
        use base64::Engine;
        let envelope = serde_json::json!({
            "mac_scheme": "hmac-sha256-v1",
            "record_b64": base64::engine::general_purpose::STANDARD.encode(record.as_bytes()),
            "mac_hex": hex::encode(mac),
        });
        zeroize(&mut mac);
        std::fs::write(&path, serde_json::to_vec(&envelope).unwrap()).unwrap();
        // The loader also enforces 0600 on the journal, and a default-umask write
        // is 0644, so the fixture must set the mode the daemon itself writes.
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let err = load(&path, Some(&key)).expect_err("grammar refusal");
        assert!(
            format!("{err}").contains("grammar"),
            "unexpected error: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_temp_open_refuses_an_existing_symlink_without_touching_its_target() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let candidate = dir.path().join("candidate.tmp");
        std::fs::write(&target, b"do not truncate").unwrap();
        std::os::unix::fs::symlink(&target, &candidate).unwrap();

        let err = open_private_temp_at(&candidate)
            .expect_err("O_EXCL/O_NOFOLLOW temp create must refuse an existing symlink");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&target).unwrap(), b"do not truncate");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_private_writes_land_with_exact_owner_private_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("secret");
        write_secret_file_atomic(&path, b"secret").unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn best_effort_temp_cleanup_leaves_an_already_observed_replacement() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("candidate.tmp");
        let held_path = dir.path().join("held.tmp");
        let file = open_private_temp_at(&path).unwrap();
        std::fs::rename(&path, &held_path).unwrap();
        std::fs::write(&path, b"foreign replacement").unwrap();

        remove_private_temp_best_effort(&path, &file);
        assert_eq!(std::fs::read(&path).unwrap(), b"foreign replacement");
    }

    #[test]
    fn failed_atomic_rename_cleans_up_the_created_temp_file() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("occupied-directory");
        std::fs::create_dir(&target).unwrap();
        assert!(write_secret_file_atomic(&target, b"secret").is_err());
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "failed write left temp files: {leftovers:?}"
        );
    }

    #[test]
    fn absent_journal_loads_as_none() {
        let dir = TempDir::new().unwrap();
        let key = test_key();
        assert_eq!(
            load(&dir.path().join("missing.json"), Some(&key)).unwrap(),
            None
        );
    }

    #[test]
    fn present_journal_with_missing_key_is_a_refusal_not_a_fresh_start() {
        // blocker 3: an unauthenticated record is not a proof. A journal present
        // with the key absent must REFUSE (hard error), never read as None.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        store_atomic(
            &path,
            &OwnershipJournal::Preparing {
                identity: ident("m", "b", "s"),
            },
            &key,
        )
        .unwrap();
        let err = load(&path, None).expect_err("missing key with present journal must refuse");
        assert!(matches!(err, OwnershipJournalError::KeyMissing { .. }));
    }

    #[test]
    fn a_tampered_record_fails_the_mac_and_is_a_hard_error_never_none() {
        // Flip a byte inside the base64 record: the MAC no longer verifies, which
        // is Corrupt (hard error), NOT a silent None that would fail open.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        store_atomic(
            &path,
            &OwnershipJournal::Owned {
                identity: ident("m", "b", "s"),
                table_handle: 5,
                base_chain_handle: 4,
                confined: Some(Vec::new()),
            },
            &key,
        )
        .unwrap();
        // Rewrite the envelope with a mutated record while keeping the old MAC.
        let raw = std::fs::read_to_string(&path).unwrap();
        let mut env: AuthenticatedEnvelope = serde_json::from_str(&raw).unwrap();
        use base64::Engine;
        let mut rec = base64::engine::general_purpose::STANDARD
            .decode(env.record_b64.as_bytes())
            .unwrap();
        rec[0] ^= 0xff;
        env.record_b64 = base64::engine::general_purpose::STANDARD.encode(&rec);
        std::fs::write(&path, serde_json::to_vec(&env).unwrap()).unwrap();
        let err = load(&path, Some(&key)).expect_err("tampered record must be a hard error");
        assert!(matches!(err, OwnershipJournalError::Corrupt { .. }));
    }

    #[test]
    fn a_wrong_key_fails_the_mac_as_a_hard_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        store_atomic(
            &path,
            &OwnershipJournal::Preparing {
                identity: ident("m", "b", "s"),
            },
            &test_key(),
        )
        .unwrap();
        let wrong = JournalAuthKey {
            bytes: [9u8; AUTH_KEY_LEN],
        };
        let err = load(&path, Some(&wrong)).expect_err("wrong key must fail the MAC");
        assert!(matches!(err, OwnershipJournalError::Corrupt { .. }));
    }

    #[test]
    fn a_truncated_envelope_is_a_hard_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        store_atomic(
            &path,
            &OwnershipJournal::Preparing {
                identity: ident("m", "b", "s"),
            },
            &key,
        )
        .unwrap();
        let raw = std::fs::read(&path).unwrap();
        std::fs::write(&path, &raw[..raw.len() / 2]).unwrap();
        let err = load(&path, Some(&key)).expect_err("truncation must be a hard error");
        assert!(matches!(err, OwnershipJournalError::Corrupt { .. }));
    }

    #[test]
    fn a_garbled_non_json_journal_is_a_hard_error_never_none() {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("j.json");
        // Write the fixture 0600 (owner-private) so it passes the load-path
        // owner/mode precondition and reaches the parse step this test targets;
        // `std::fs::write` would leave it 0644 under a 022 umask and (correctly)
        // trip the UnsafeJournal gate first, which is a different hard error.
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        f.write_all(b"not json at all").unwrap();
        drop(f);
        let key = test_key();
        let err = load(&path, Some(&key)).expect_err("garbled journal is a hard error");
        assert!(matches!(err, OwnershipJournalError::Corrupt { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn a_group_readable_journal_is_rejected_as_unsafe() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        store_atomic(
            &path,
            &OwnershipJournal::Preparing {
                identity: ident("m", "b", "s"),
            },
            &key,
        )
        .unwrap();
        // Loosen the mode: group/other bits must make the load refuse.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load(&path, Some(&key)).expect_err("group/other-accessible journal is unsafe");
        assert!(matches!(err, OwnershipJournalError::UnsafeJournal { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_journal_is_refused_via_o_nofollow() {
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.json");
        let key = test_key();
        store_atomic(
            &real,
            &OwnershipJournal::Preparing {
                identity: ident("m", "b", "s"),
            },
            &key,
        )
        .unwrap();
        let link = dir.path().join("nft-ownership.json");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let err = load(&link, Some(&key)).expect_err("a symlinked journal must be refused");
        assert!(matches!(err, OwnershipJournalError::UnsafeJournal { .. }));
    }

    #[test]
    fn auth_key_round_trips_and_generates_when_absent() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-journal-auth.key");
        assert!(
            read_auth_key(&path).unwrap().is_none(),
            "absent key -> None"
        );
        let k1 = load_or_generate_auth_key(&path).unwrap();
        let k2 = read_auth_key(&path).unwrap().expect("persisted key");
        assert_eq!(k1.as_bytes(), k2.as_bytes(), "generated key persists");
    }

    #[cfg(unix)]
    #[test]
    fn a_wrong_length_key_is_unsafe() {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-journal-auth.key");
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        f.write_all(b"tooshort").unwrap();
        drop(f);
        let err = read_auth_key(&path).expect_err("wrong-length key must be unsafe");
        assert!(matches!(err, OwnershipJournalError::UnsafeKey { .. }));
    }

    #[test]
    fn clear_removes_the_journal_and_is_ok_when_absent() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("j.json");
        let key = test_key();
        store_atomic(
            &path,
            &OwnershipJournal::Preparing {
                identity: ident("m", "b", "s"),
            },
            &key,
        )
        .unwrap();
        clear(&path).unwrap();
        assert!(!path.exists());
        clear(&path).unwrap(); // idempotent
    }

    #[test]
    fn clear_propagates_parent_directory_sync_failure() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("j.json");
        std::fs::write(&path, b"record").unwrap();
        let err = clear_with_parent_sync(&path, |_parent| {
            Err(std::io::Error::other("injected directory fsync failure"))
        })
        .expect_err("disarm must not report durable success after a directory sync failure");
        assert!(matches!(err, OwnershipJournalError::Durability { .. }));
        assert!(
            !path.exists(),
            "unlink happened before the failed durability check"
        );
    }

    #[test]
    fn read_boot_id_strict_trims_and_rejects_empty() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("boot_id");
        std::fs::write(&path, "abc-123\n").unwrap();
        assert_eq!(read_boot_id_strict(&path).unwrap(), "abc-123");
        // blocker 4: empty boot id is a hard error, never an empty string.
        std::fs::write(&path, "   \n").unwrap();
        assert!(matches!(
            read_boot_id_strict(&path),
            Err(OwnershipJournalError::BootId { .. })
        ));
        // Unreadable path is a hard error too.
        assert!(matches!(
            read_boot_id_strict(&dir.path().join("nope")),
            Err(OwnershipJournalError::BootId { .. })
        ));
    }

    #[test]
    fn ct_eq_matches_only_equal_slices() {
        assert!(ct_eq(&[1, 2, 3], &[1, 2, 3]));
        assert!(!ct_eq(&[1, 2, 3], &[1, 2, 4]));
        assert!(!ct_eq(&[1, 2, 3], &[1, 2]));
    }

    #[test]
    fn hmac_sha256_matches_a_known_answer() {
        // RFC 4231 test case 1: key = 0x0b*20, data = "Hi There".
        let key = [0x0bu8; 20];
        let tag = hmac_sha256(&key, b"Hi There");
        let expected =
            hex::decode("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
                .unwrap();
        assert_eq!(&tag[..], &expected[..]);
    }

    // ---- decision state machine: every crash boundary (blockers 2, 3) -------

    #[test]
    fn no_live_table_always_creates_fresh_even_with_a_stale_journal() {
        // Post-reboot: an Owned journal from a prior boot, but nft state is gone.
        let owned = OwnershipJournal::Owned {
            identity: ident("m", "old-boot", "src"),
            table_handle: 2,
            base_chain_handle: 1,
            confined: Some(Vec::new()),
        };
        assert_eq!(
            decide(Some(&owned), false, "new-boot", "src"),
            ReclaimDecision::FreshCreate
        );
        assert_eq!(decide(None, false, "b", "s"), ReclaimDecision::FreshCreate);
    }

    #[test]
    fn no_live_table_but_owned_this_boot_re_arms_deny_all_not_fresh_accept() {
        // GF1 fault routing: the table VANISHED under a RUNNING daemon (an
        // external `nft delete table` while agents are live) -> the Owned/Preparing
        // journal is for the CURRENT boot+source but no table is present. This must
        // NOT be `FreshCreate` (which reinstalls an empty `policy accept` base with
        // no agent jumps: fail-OPEN). It routes to `ReArmLostOwned` so the caller
        // guarantees deny-all first.
        let owned_this_boot = OwnershipJournal::Owned {
            identity: ident("nonce", "boot-1", "src"),
            table_handle: 4,
            base_chain_handle: 3,
            confined: Some(Vec::new()),
        };
        assert_eq!(
            decide(Some(&owned_this_boot), false, "boot-1", "src"),
            ReclaimDecision::ReArmLostOwned,
            "an owned table that vanished this boot must re-arm deny-all, never fresh-accept"
        );
        let preparing_this_boot = OwnershipJournal::Preparing {
            identity: ident("nonce", "boot-1", "src"),
        };
        assert_eq!(
            decide(Some(&preparing_this_boot), false, "boot-1", "src"),
            ReclaimDecision::ReArmLostOwned,
            "an interrupted acquisition whose table vanished this boot must re-arm deny-all"
        );
        // Boundary preserved: a PRIOR-boot owned record with no table is a clean
        // post-reboot start (nftables + agents both cleared), so still FreshCreate.
        let owned_prior_boot = OwnershipJournal::Owned {
            identity: ident("nonce", "OLD-boot", "src"),
            table_handle: 4,
            base_chain_handle: 3,
            confined: Some(Vec::new()),
        };
        assert_eq!(
            decide(Some(&owned_prior_boot), false, "boot-1", "src"),
            ReclaimDecision::FreshCreate,
            "a prior-boot record with no live table is a clean fresh start, not a lost-owned re-arm"
        );
    }

    #[test]
    fn owned_journal_matching_this_boot_reclaims() {
        // The SIGKILL/TimeoutStartSec restart case the wedge fix targets: our own
        // Owned table survived the restart within the same boot -> reclaim, do
        // NOT refuse it as foreign.
        let owned = OwnershipJournal::Owned {
            identity: ident("nonce", "boot-1", "src"),
            table_handle: 4,
            base_chain_handle: 3,
            confined: Some(Vec::new()),
        };
        assert_eq!(
            decide(Some(&owned), true, "boot-1", "src"),
            ReclaimDecision::ReclaimOwned {
                table_handle: 4,
                base_chain_handle: 3,
                marker: "nonce".to_string(),
            }
        );
    }

    #[test]
    fn preparing_journal_matching_this_boot_finalizes_the_interrupted_acquisition() {
        // Crash AFTER create but BEFORE finalize: journal is Preparing, table is
        // live. It is ours only if the marker matches; the decision says
        // "finalize with this marker", and the caller proves the marker.
        let preparing = OwnershipJournal::Preparing {
            identity: ident("nonce", "boot-1", "src"),
        };
        assert_eq!(
            decide(Some(&preparing), true, "boot-1", "src"),
            ReclaimDecision::FinalizeInterrupted {
                marker: "nonce".to_string()
            }
        );
    }

    #[test]
    fn a_live_table_with_no_journal_refuses_as_foreign_never_deletes() {
        // The classic foreign table: present, but nothing proves it is ours.
        assert_eq!(
            decide(None, true, "boot-1", "src"),
            ReclaimDecision::RefuseForeign
        );
    }

    #[test]
    fn a_journal_from_a_different_boot_or_source_does_not_authorize_reclaim() {
        let owned_other_boot = OwnershipJournal::Owned {
            identity: ident("m", "OTHER-boot", "src"),
            table_handle: 2,
            base_chain_handle: 1,
            confined: Some(Vec::new()),
        };
        assert_eq!(
            decide(Some(&owned_other_boot), true, "boot-1", "src"),
            ReclaimDecision::RefuseForeign,
            "a prior-boot record must not authorize reclaiming a live table"
        );
        let owned_other_source = OwnershipJournal::Owned {
            identity: ident("m", "boot-1", "OTHER-binary"),
            table_handle: 2,
            base_chain_handle: 1,
            confined: Some(Vec::new()),
        };
        assert_eq!(
            decide(Some(&owned_other_source), true, "boot-1", "src"),
            ReclaimDecision::RefuseForeign,
            "a record written by a different binary must not authorize reclaim"
        );
    }

    // ---------------------------------------------------------------------
    // C2a2b: the journal's proof token (LINUX-JOURNAL-OWNED-WRITERS-01).
    // ---------------------------------------------------------------------

    /// The inode and bytes of the journal file, so a test can prove a refused write
    /// stored nothing (every successful store renames a new inode into place).
    fn file_fingerprint(path: &Path) -> (u64, Vec<u8>) {
        use std::os::unix::fs::MetadataExt;
        (
            std::fs::metadata(path).expect("journal present").ino(),
            std::fs::read(path).expect("journal bytes"),
        )
    }

    fn confined_uids(path: &Path, key: &JournalAuthKey) -> Vec<(u32, ConfinedRole)> {
        load(path, Some(key))
            .unwrap()
            .unwrap()
            .confined()
            .expect("a known history")
            .iter()
            .map(|e| (e.uid, e.role))
            .collect()
    }

    fn assert_mismatch<T>(result: Result<T, OwnershipJournalError>, expected: ActivationMismatch) {
        match result {
            Err(OwnershipJournalError::NotOwnedForActivation { observed, .. }) => {
                assert_eq!(observed, expected)
            }
            Err(other) => panic!("expected NotOwnedForActivation({expected:?}), got {other}"),
            Ok(_) => panic!("expected NotOwnedForActivation({expected:?}), got Ok"),
        }
    }

    /// T1 (LINUX-JOURNAL-OWNED-WRITERS-01): the proof token is built only over a
    /// record that is `Owned` for EXACTLY its activation. An absent or `Preparing`
    /// record, or an `Owned` record differing in any one activation field, refuses
    /// with the matching typed reason; the exact record succeeds, and so does one
    /// with unknown history, because the token does not witness history.
    #[test]
    fn t1_establish_accepts_only_the_exact_activation() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();

        assert_mismatch(
            OwnedJournalHandle::establish(&path, &key, fixture_activation()),
            ActivationMismatch::Absent,
        );

        store_atomic(
            &path,
            &OwnershipJournal::Preparing {
                identity: ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon"),
            },
            &key,
        )
        .unwrap();
        assert_mismatch(
            OwnedJournalHandle::establish(&path, &key, fixture_activation()),
            ActivationMismatch::Preparing,
        );

        // Each single-field change of the activation, as a record on disk.
        let other_boot = "00000000-0000-4000-8000-000000000000";
        let variants: Vec<(&str, OwnershipJournal)> = vec![
            ("marker", {
                let mut r = owned_fixture(Some(Vec::new()));
                if let OwnershipJournal::Owned { identity, .. } = &mut r {
                    identity.marker = "m2".to_string();
                }
                r
            }),
            ("boot id", {
                let mut r = owned_fixture(Some(Vec::new()));
                if let OwnershipJournal::Owned { identity, .. } = &mut r {
                    identity.boot_id = other_boot.to_string();
                }
                r
            }),
            ("source", {
                let mut r = owned_fixture(Some(Vec::new()));
                if let OwnershipJournal::Owned { identity, .. } = &mut r {
                    identity.source = "/opt/other/castle-wall-daemon".to_string();
                }
                r
            }),
            ("schema", {
                let mut r = owned_fixture(Some(Vec::new()));
                if let OwnershipJournal::Owned { identity, .. } = &mut r {
                    identity.schema_version = JOURNAL_SCHEMA_VERSION + 1;
                }
                r
            }),
            ("table handle", {
                let mut r = owned_fixture(Some(Vec::new()));
                if let OwnershipJournal::Owned { table_handle, .. } = &mut r {
                    *table_handle += 1;
                }
                r
            }),
            ("base chain handle", {
                let mut r = owned_fixture(Some(Vec::new()));
                if let OwnershipJournal::Owned {
                    base_chain_handle, ..
                } = &mut r
                {
                    *base_chain_handle += 1;
                }
                r
            }),
        ];
        assert_eq!(variants.len(), 6, "one variant per activation field");
        for (field, record) in variants {
            // The comparison itself, over every field including the schema.
            assert!(
                matches!(
                    owned_for_activation(&path, &fixture_activation(), Some(record.clone())),
                    Err(OwnershipJournalError::NotOwnedForActivation {
                        observed: ActivationMismatch::OtherActivation,
                        ..
                    })
                ),
                "a record differing only in its {field} is another activation"
            );
            if field == "schema" {
                // A record at another schema is refused by the authenticated load
                // before the comparison is reached, so it cannot be staged on disk.
                continue;
            }
            store_atomic(&path, &record, &key).unwrap();
            assert_mismatch(
                OwnedJournalHandle::establish(&path, &key, fixture_activation()),
                ActivationMismatch::OtherActivation,
            );
        }

        store_atomic(&path, &owned_fixture(Some(Vec::new())), &key).unwrap();
        let handle = OwnedJournalHandle::establish(&path, &key, fixture_activation())
            .expect("the exact record establishes");
        assert_eq!(handle.path(), path.as_path());

        store_atomic(&path, &owned_fixture(None), &key).unwrap();
        OwnedJournalHandle::establish(&path, &key, fixture_activation())
            .expect("unknown history still establishes: the token does not witness history");
    }

    /// T2 (LINUX-JOURNAL-OWNED-WRITERS-01): the proof token's field set is exactly
    /// `{path, activation}` and the activation's is exactly `{identity,
    /// table_handle, base_chain_handle}`, none carrying a visibility modifier. A
    /// `record` or `confined` field on the handle is the stale-snapshot shape: every
    /// later write through it would overwrite uids recorded since.
    #[test]
    fn t2_the_handle_carries_no_record() {
        use crate::source_scan::{production_part, without_comment_lines};
        let code = without_comment_lines(&production_part(include_str!("../ownership_journal.rs")));
        for (decl, expected) in [
            (
                "pub struct OwnedJournalHandle {",
                vec![("path", "PathBuf"), ("activation", "JournalActivation")],
            ),
            (
                "pub(crate) struct JournalActivation {",
                vec![
                    ("identity", "JournalIdentity"),
                    ("table_handle", "u64"),
                    ("base_chain_handle", "u64"),
                ],
            ),
        ] {
            let fields = crate::source_scan::struct_fields(&code, decl);
            let got: Vec<(&str, &str)> = fields
                .iter()
                .map(|(n, t)| (n.as_str(), t.as_str()))
                .collect();
            assert_eq!(got, expected, "{decl} field set (no visibility modifier)");
        }
    }

    /// T3 (LINUX-JOURNAL-OWNED-WRITERS-01): the confined-uid writer reloads and
    /// re-validates on EVERY write. (i) A same-activation store made between two
    /// writes is observed by the second, so no uid it recorded is lost. (ii) A
    /// record replaced by another activation's `Owned` record refuses with
    /// `OtherActivation` and stores nothing. (iii) A record swapped to `Preparing`
    /// refuses with `Preparing` and stores nothing.
    #[test]
    fn t3_the_confined_writer_reloads_and_revalidates_every_write() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("nft-ownership.json");
        let key = test_key();
        let a = ConfinedIdentity {
            uid: 60100,
            role: ConfinedRole::Agent,
        };
        store_atomic(&path, &owned_fixture(Some(vec![a])), &key).unwrap();
        let handle = fixture_handle(&path, &key);

        // (i)
        persist_confined_uid_write_ahead(&handle, &key, 60101, ConfinedRole::Gate).unwrap();
        let external = ConfinedIdentity {
            uid: 60102,
            role: ConfinedRole::Agent,
        };
        let mut history: Vec<ConfinedIdentity> = load(&path, Some(&key))
            .unwrap()
            .unwrap()
            .confined()
            .unwrap()
            .to_vec();
        history.push(external);
        store_atomic(&path, &owned_fixture(Some(history)), &key).unwrap();
        persist_confined_uid_write_ahead(&handle, &key, 60103, ConfinedRole::Agent).unwrap();
        assert_eq!(
            confined_uids(&path, &key),
            vec![
                (60100, ConfinedRole::Agent),
                (60101, ConfinedRole::Gate),
                (60102, ConfinedRole::Agent),
                (60103, ConfinedRole::Agent),
            ],
            "the second write observed the store made between the two"
        );

        // (ii)
        let foreign = OwnershipJournal::owned_with_known_history(
            ident(
                "m-foreign",
                FIXTURE_BOOT_ID,
                "/usr/local/bin/castle-wall-daemon",
            ),
            2,
            1,
            vec![a],
        )
        .unwrap();
        store_atomic(&path, &foreign, &key).unwrap();
        let before = file_fingerprint(&path);
        assert_mismatch(
            persist_confined_uid_write_ahead(&handle, &key, 60104, ConfinedRole::Agent),
            ActivationMismatch::OtherActivation,
        );
        assert_eq!(
            file_fingerprint(&path),
            before,
            "another activation's record is left exactly as it was"
        );

        // (iii)
        store_atomic(
            &path,
            &OwnershipJournal::Preparing {
                identity: ident("m", FIXTURE_BOOT_ID, "/usr/local/bin/castle-wall-daemon"),
            },
            &key,
        )
        .unwrap();
        let before = file_fingerprint(&path);
        assert_mismatch(
            persist_confined_uid_write_ahead(&handle, &key, 60104, ConfinedRole::Agent),
            ActivationMismatch::Preparing,
        );
        assert_eq!(
            file_fingerprint(&path),
            before,
            "a Preparing record is untouched"
        );
    }
}
