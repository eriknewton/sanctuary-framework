// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;

    #[test]
    fn parse_skuid_value_accepts_only_a_bare_integer_uid() {
        // The P0 probe on nft 1.0.9 showed `meta skuid <uid>` listing as a bare
        // integer in both text and JSON form, for a uid with an account and one
        // without. This pins the parser to exactly that shape: a NAME, a string
        // spelling of the number, a float, a nested range, or uid 0 are all
        // refused, so a newer nft that renders names cannot be silently adopted.
        let ok = serde_json::json!({
            "match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 4242}
        });
        assert_eq!(parse_skuid_value(&ok), Some(4242));

        let by_name = serde_json::json!({
            "match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": "sanctuary-agent"}
        });
        assert!(
            parse_skuid_value(&by_name).is_none(),
            "an account NAME must be refused; resolving it would make the kernel \
             binding depend on a mutable /etc/passwd"
        );
        let stringified = serde_json::json!({
            "match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": "4242"}
        });
        assert!(
            parse_skuid_value(&stringified).is_none(),
            "string uid refused"
        );
        let root = serde_json::json!({
            "match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 0}
        });
        assert!(
            parse_skuid_value(&root).is_none(),
            "uid 0 is root and is never a confined agent binding"
        );
        let out_of_range = serde_json::json!({
            "match": {"op": "==", "left": {"meta": {"key": "skuid"}}, "right": 4_294_967_296u64}
        });
        assert!(
            parse_skuid_value(&out_of_range).is_none(),
            "a value past u32 is not a uid"
        );

        // A different meta key, an extra key, or a non-equality operator is a
        // foreign match, not this daemon's binding.
        let wrong_key = serde_json::json!({
            "match": {"op": "==", "left": {"meta": {"key": "skgid"}}, "right": 4242}
        });
        assert!(
            parse_skuid_value(&wrong_key).is_none(),
            "skgid is not skuid"
        );
        let extra_key = serde_json::json!({
            "match": {"op": "==", "left": {"meta": {"key": "skuid", "foo": 1}}, "right": 4242}
        });
        assert!(
            parse_skuid_value(&extra_key).is_none(),
            "extra meta key refused"
        );
        let not_equality = serde_json::json!({
            "match": {"op": "!=", "left": {"meta": {"key": "skuid"}}, "right": 4242}
        });
        assert!(
            parse_skuid_value(&not_equality).is_none(),
            "non-== op refused"
        );
        let socket_shape = serde_json::json!({
            "match": {"op": "==", "left": {"socket": {"key": "cgroupv2"}}, "right": "system.slice"}
        });
        assert!(
            parse_skuid_value(&socket_shape).is_none(),
            "the retired cgroup match shape must not parse as a uid binding"
        );
    }

    #[test]
    fn agent_uid_seal_is_bound_to_fortress_agent_and_uid() {
        // The seal is a consistency check, not authority, but it must at least be
        // a FUNCTION of all three inputs: a seal that ignored the fortress or the
        // agent would let a rule sealed for one binding verify under another.
        let base = agent_uid_seal("fortress-a", "agent-one", 4242);
        assert_eq!(base.len(), AGENT_UID_SEAL_HEX_LEN);
        assert!(base.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_ne!(base, agent_uid_seal("fortress-b", "agent-one", 4242));
        assert_ne!(base, agent_uid_seal("fortress-a", "agent-two", 4242));
        assert_ne!(base, agent_uid_seal("fortress-a", "agent-one", 4243));
        assert_eq!(base, agent_uid_seal("fortress-a", "agent-one", 4242));
        // NUL separation, not concatenation: the shifted-boundary pair below would
        // collide under a bare concatenation of the three fields.
        assert_ne!(
            agent_uid_seal("fortress", "a-agent", 1000),
            agent_uid_seal("fortressa", "-agent", 1000)
        );
    }

    #[test]
    fn max_agent_id_len_leaves_every_sealed_comment_inside_the_nft_cap() {
        // The derivation, checked rather than asserted by comment: a
        // worst-case marker + role + agent id + seal must fit nft's comment cap,
        // and the queue role must be the binding one.
        let marker = format!(
            "{OWNER_MARKER_PREFIX}{}",
            "a".repeat(OWNER_MARKER_NONCE_HEX_LEN)
        );
        let agent_id = "a".repeat(MAX_AGENT_ID_LEN);
        let seal = agent_uid_seal("fortress-id", &agent_id, 4242);
        for role in [":queue:", ":jump:"] {
            let comment = format!("{marker}{role}{agent_id}{AGENT_UID_SEAL_INFIX}{seal}");
            assert!(
                comment.len() <= NFT_RULE_COMMENT_MAX_LEN,
                "{role} comment is {} bytes, over the {NFT_RULE_COMMENT_MAX_LEN}-byte cap",
                comment.len()
            );
        }
        // The fail-closed body carries no seal, so it is not the binding case.
        let fail_closed = format!("{marker}:failclosed:{agent_id}");
        assert!(fail_closed.len() <= NFT_RULE_COMMENT_MAX_LEN);
        // One more byte of agent id would overflow the queue comment: the budget
        // is tight, so this is a real bound and not a loose guess.
        let over = format!(
            "{marker}{LONGEST_SEALED_ROLE_INFIX}{}{AGENT_UID_SEAL_INFIX}{seal}",
            "a".repeat(MAX_AGENT_ID_LEN + 1)
        );
        assert!(over.len() > NFT_RULE_COMMENT_MAX_LEN);
    }

    use crate::policy::{AllowlistRule, RuleDisposition, RuleMatch, RuleScope};

    // ---- nft binary resolution: absolute-only, no PATH fallback -------------

    #[test]
    fn nft_candidate_paths_are_absolute_with_no_bare_name_fallback() {
        // blocker 9: the candidate list must be absolute-only. A bare `nft`
        // entry would reintroduce PATH resolution for a root daemon's
        // enforcement binary.
        for p in NFT_ABSOLUTE_PATHS {
            assert!(p.starts_with('/'), "nft candidate must be absolute: {p}");
        }
        assert!(
            !NFT_ABSOLUTE_PATHS.contains(&"nft"),
            "no bare-name PATH fallback allowed in the candidate list"
        );
        assert_eq!(
            NFT_ABSOLUTE_PATHS,
            ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"]
        );
    }

    #[test]
    fn resolve_nft_binary_picks_first_executable_and_never_a_bare_name() {
        // None executable -> None (no PATH fallback resurrects a bare `nft`).
        assert_eq!(resolve_nft_binary(&NFT_ABSOLUTE_PATHS, |_| false), None);
        // Only /sbin/nft executable -> picks it, not a PATH search.
        assert_eq!(
            resolve_nft_binary(&NFT_ABSOLUTE_PATHS, |p| p == "/sbin/nft"),
            Some("/sbin/nft")
        );
        // Arch/Omarchy layout: only /usr/bin/nft present -> resolves it, so the
        // daemon activates on Arch instead of failing to find its enforcement
        // binary. (Arch usr-merges sbin into bin, so nft ships under /usr/bin.)
        assert_eq!(
            resolve_nft_binary(&NFT_ABSOLUTE_PATHS, |p| p == "/usr/bin/nft"),
            Some("/usr/bin/nft")
        );
        // First candidate wins when several are executable: the sbin path is
        // preferred over the Arch /usr/bin path when both exist.
        assert_eq!(
            resolve_nft_binary(&NFT_ABSOLUTE_PATHS, |_| true),
            Some("/usr/sbin/nft")
        );
        assert_eq!(
            resolve_nft_binary(&NFT_ABSOLUTE_PATHS, |p| p == "/sbin/nft"
                || p == "/usr/bin/nft"),
            Some("/sbin/nft"),
            "sbin nft takes precedence over the Arch /usr/bin nft"
        );
    }

    #[cfg(unix)]
    #[test]
    fn is_executable_file_requires_a_regular_file_with_an_exec_bit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let f = dir.path().join("tool");
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        let p = f.to_str().unwrap();
        // A non-executable regular file is rejected.
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_executable_file(p));
        // With an exec bit it is accepted.
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(is_executable_file(p));
        // A directory is not an executable file, and a missing path is rejected.
        assert!(!is_executable_file(dir.path().to_str().unwrap()));
        assert!(!is_executable_file(
            dir.path().join("missing").to_str().unwrap()
        ));
    }

    // ---- foreign-table detection via structured nft -j JSON (no kernel) -----

    /// A realistic `nft -j list table inet sanctuary-castle` document for THIS
    /// daemon's exact base output chain.
    fn ours_json() -> &'static str {
        r#"{"nftables":[
          {"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak","json_schema_version":1}},
          {"table":{"family":"inet","name":"sanctuary-castle","handle":2}},
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
            "type":"filter","hook":"output","prio":0,"policy":"accept"}}
        ]}"#
    }

    #[test]
    fn our_table_json_is_recognized() {
        assert!(output_chain_shape_is_ours_json(ours_json()));
    }

    #[test]
    fn foreign_drop_policy_json_is_refused() {
        let json = r#"{"nftables":[
          {"table":{"family":"inet","name":"sanctuary-castle","handle":2}},
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
            "type":"filter","hook":"output","prio":0,"policy":"drop"}}
        ]}"#;
        assert!(!output_chain_shape_is_ours_json(json));
    }

    #[test]
    fn wrong_hook_json_is_refused() {
        // A base chain hooked on `input` is a foreign base chain, not our egress
        // output hook.
        let json = r#"{"nftables":[
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
            "type":"filter","hook":"input","prio":0,"policy":"accept"}}
        ]}"#;
        assert!(!output_chain_shape_is_ours_json(json));
    }

    #[test]
    fn wrong_priority_json_is_refused() {
        let json = r#"{"nftables":[
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
            "type":"filter","hook":"output","prio":10,"policy":"accept"}}
        ]}"#;
        assert!(!output_chain_shape_is_ours_json(json));
    }

    #[test]
    fn split_family_or_table_json_is_refused() {
        // Right chain name and shape, but a DIFFERENT family — a split/foreign
        // shape the substring scan could not have caught.
        let wrong_family = r#"{"nftables":[
          {"chain":{"family":"ip","table":"sanctuary-castle","name":"output","handle":1,
            "type":"filter","hook":"output","prio":0,"policy":"accept"}}
        ]}"#;
        assert!(!output_chain_shape_is_ours_json(wrong_family));
        let wrong_table = r#"{"nftables":[
          {"chain":{"family":"inet","table":"someone-else","name":"output","handle":1,
            "type":"filter","hook":"output","prio":0,"policy":"accept"}}
        ]}"#;
        assert!(!output_chain_shape_is_ours_json(wrong_table));
    }

    #[test]
    fn non_base_chain_only_json_is_refused() {
        // A same-named table whose only chain is a REGULAR (non-base, no hook)
        // chain has no egress hook: foreign state we must not enforce through.
        let json = r#"{"nftables":[
          {"table":{"family":"inet","name":"sanctuary-castle","handle":2}},
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"somechain","handle":1}}
        ]}"#;
        assert!(!output_chain_shape_is_ours_json(json));
    }

    #[test]
    fn missing_type_field_json_is_refused() {
        // A base chain (has a hook) missing `type` is not our exact shape.
        let json = r#"{"nftables":[
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
            "hook":"output","prio":0,"policy":"accept"}}
        ]}"#;
        assert!(!output_chain_shape_is_ours_json(json));
    }

    #[test]
    fn our_chain_plus_a_foreign_base_chain_is_refused() {
        // Our exact output chain PLUS an additional foreign base chain (an
        // `input` hook) is refusable: ANY base chain that is not ours makes the
        // table foreign/incompatible, even when ours is present.
        let json = r#"{"nftables":[
          {"table":{"family":"inet","name":"sanctuary-castle","handle":2}},
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
            "type":"filter","hook":"output","prio":0,"policy":"accept"}},
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"intruder","handle":3,
            "type":"filter","hook":"input","prio":0,"policy":"accept"}}
        ]}"#;
        assert!(!output_chain_shape_is_ours_json(json));
    }

    #[test]
    fn empty_or_unparseable_json_is_refused() {
        // Absent, indeterminate, unparseable all read as not-ours (refuse).
        assert!(!output_chain_shape_is_ours_json(""));
        assert!(!output_chain_shape_is_ours_json("not json at all"));
        assert!(!output_chain_shape_is_ours_json("{}"));
        assert!(!output_chain_shape_is_ours_json(r#"{"nftables":[]}"#));
        // A table object with NO chain at all -> no base chain -> refuse.
        assert!(!output_chain_shape_is_ours_json(
            r#"{"nftables":[{"table":{"family":"inet","name":"sanctuary-castle","handle":2}}]}"#
        ));
    }

    // ---- exclusive-create script: `create`, never `add` (blocker 1) --------

    #[test]
    fn exclusive_create_script_uses_create_verbs_never_add() {
        // The acquisition path MUST use nft's fail-on-exists `create` verbs so a
        // raced/foreign same-named table is refused rather than silently adopted.
        // A regression to `add` (idempotent) would reintroduce the adoption hazard.
        let marker = format!("{OWNER_MARKER_PREFIX}deadbeefdeadbeefdeadbeefdeadbeef");
        let script = build_create_castle_table_script(&marker);
        assert!(
            script.contains("create table inet sanctuary-castle"),
            "must create the table with the fail-on-exists `create` verb: {script}"
        );
        assert!(
            script.contains("create chain inet sanctuary-castle output"),
            "must create the base chain with `create`, in the same transaction: {script}"
        );
        // Hard reject `add`: an `add table`/`add chain` here is the exact
        // idempotent-adoption bug this blocker fixes.
        assert!(
            !script.contains("add table") && !script.contains("add chain"),
            "must NEVER use idempotent `add` on the acquisition path: {script}"
        );
        // Exact base output chain shape and the ownership marker comment.
        assert!(script.contains("type filter hook output priority 0 ; policy accept ;"));
        assert!(
            script.contains(&format!("comment \"{marker}\"")),
            "table must carry the ownership marker as its comment: {script}"
        );
    }

    // ---- exact owned-identity parse (blocker 2) ----------------------------

    fn owned_json(table_handle: u64, chain_handle: u64, marker: &str) -> String {
        format!(
            r#"{{"nftables":[
              {{"metainfo":{{"version":"1.0.9","json_schema_version":1}}}},
              {{"table":{{"family":"inet","name":"sanctuary-castle","handle":{table_handle},
                "comment":"{marker}"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output",
                "handle":{chain_handle},"type":"filter","hook":"output","prio":0,
                "policy":"accept"}}}}
            ]}}"#
        )
    }

    #[test]
    fn owned_identity_parses_handles_and_marker() {
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        let owned = parse_owned_table_identity(&owned_json(2, 1, &marker), &fixture_expectation())
            .expect("owned");
        assert_eq!(
            owned,
            CastleTableOwnership {
                table_handle: 2,
                base_chain_handle: 1,
                marker,
            }
        );
    }

    /// The fortress every owned-agent fixture below seals under. A single
    /// constant so a test that means to change the FORTRESS has to say so.
    const FIXTURE_FORTRESS: &str = "fixture-fortress";
    /// The uid every owned-agent fixture binds. Above any plausible system-uid
    /// ceiling, so it is a legitimate confined-agent uid.
    const FIXTURE_AGENT_UID: u32 = 4242;

    /// The trusted expectation matching the fixtures: what a healthy reclaim or
    /// health poll would carry.
    fn fixture_expectation() -> ExpectedAgentBinding {
        ExpectedAgentBinding::Confined {
            fortress_id: FIXTURE_FORTRESS.to_string(),
            agent_uid: FIXTURE_AGENT_UID,
        }
    }

    fn owned_agent_json(marker: &str, include_body: bool, include_jump: bool) -> String {
        owned_agent_json_with_uid(marker, include_body, include_jump, FIXTURE_AGENT_UID)
    }

    /// An owned inventory whose per-agent rules bind `uid`, sealed CORRECTLY for
    /// that uid. Sealing correctly is the point: a test that wants to exercise
    /// the trusted-uid comparison must not be able to pass by accident because
    /// the seal caught the mismatch first.
    fn owned_agent_json_with_uid(
        marker: &str,
        include_body: bool,
        include_jump: bool,
        uid: u32,
    ) -> String {
        let chain = agent_chain_name("agent-one");
        let mark = crate::nfqueue::agent_mark("agent-one");
        // The fixture mirrors the exact `agent_uid_seal` the production emission
        // site writes: seal input is (fortress, agent, uid), and the parser
        // recomputes it from the LIVE match value.
        let seal = agent_uid_seal(FIXTURE_FORTRESS, "agent-one", uid);
        let skuid_match =
            format!(r#""match":{{"op":"==","left":{{"meta":{{"key":"skuid"}}}},"right":{uid}}}"#);
        let body = if include_body {
            format!(
                r#",{{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"{chain}","handle":10,"comment":"{marker}:queue:agent-one:uid:{seal}","expr":[{{{skuid_match}}},{{"mangle":{{"key":{{"meta":{{"key":"mark"}}}},"value":{mark}}}}},{{"queue":{{"num":0}}}}]}}}}"#
            )
        } else {
            String::new()
        };
        let jump = if include_jump {
            format!(
                r#",{{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":11,"comment":"{marker}:jump:agent-one:uid:{seal}","expr":[{{{skuid_match}}},{{"goto":{{"target":"{chain}"}}}}]}}}}"#
            )
        } else {
            String::new()
        };
        format!(
            r#"{{"nftables":[
              {{"table":{{"family":"inet","name":"sanctuary-castle","handle":2,"comment":"{marker}"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
                "type":"filter","hook":"output","prio":0,"policy":"accept"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"{chain}","handle":9,
                "comment":"{marker}:agent:agent-one"}}}}{body}{jump}
            ]}}"#
        )
    }

    fn fixture_marker() -> String {
        format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef")
    }

    /// An owned inventory carrying an ARBITRARY set of `(agent_id, uid)`
    /// bindings, each correctly sealed. The set rule's whole subject is
    /// cardinality and agent identity, so the fixture has to be able to build
    /// tables the single-agent fixture above cannot: two chains for one uid, and
    /// a chain under a foreign agent id bound to the admitted uid. Both are
    /// shapes the frozen parser ACCEPTS, which is why the set rule exists.
    fn owned_table_with_bindings(marker: &str, bindings: &[(&str, u32)]) -> String {
        let mut chains = String::new();
        let mut rules = String::new();
        // Handles are distinct per object; the parser only compares the table and
        // base-chain handles, so the per-agent values only have to be unique.
        let mut next_handle = 9u64;
        for (agent_id, uid) in bindings {
            let chain = agent_chain_name(agent_id);
            let mark = crate::nfqueue::agent_mark(agent_id);
            let seal = agent_uid_seal(FIXTURE_FORTRESS, agent_id, *uid);
            let skuid_match = format!(
                r#""match":{{"op":"==","left":{{"meta":{{"key":"skuid"}}}},"right":{uid}}}"#
            );
            chains.push_str(&format!(
                r#",{{"chain":{{"family":"inet","table":"sanctuary-castle","name":"{chain}","handle":{next_handle},"comment":"{marker}:agent:{agent_id}"}}}}"#
            ));
            next_handle += 1;
            rules.push_str(&format!(
                r#",{{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"{chain}","handle":{next_handle},"comment":"{marker}:queue:{agent_id}:uid:{seal}","expr":[{{{skuid_match}}},{{"mangle":{{"key":{{"meta":{{"key":"mark"}}}},"value":{mark}}}}},{{"queue":{{"num":0}}}}]}}}}"#
            ));
            next_handle += 1;
            rules.push_str(&format!(
                r#",{{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":{next_handle},"comment":"{marker}:jump:{agent_id}:uid:{seal}","expr":[{{{skuid_match}}},{{"goto":{{"target":"{chain}"}}}}]}}}}"#
            ));
            next_handle += 1;
        }
        format!(
            r#"{{"nftables":[
              {{"table":{{"family":"inet","name":"sanctuary-castle","handle":2,"comment":"{marker}"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
                "type":"filter","hook":"output","prio":0,"policy":"accept"}}}}{chains}{rules}
            ]}}"#
        )
    }

    fn fixture_ownership(marker: &str) -> CastleTableOwnership {
        CastleTableOwnership {
            table_handle: 2,
            base_chain_handle: 1,
            marker: marker.to_string(),
        }
    }

    fn confined(uid: u32) -> ExpectedAgentBinding {
        ExpectedAgentBinding::Confined {
            fortress_id: FIXTURE_FORTRESS.to_string(),
            agent_uid: uid,
        }
    }

    #[test]
    fn the_set_rule_adopts_exactly_the_required_singleton() {
        let marker = fixture_marker();
        let uid = 60123;
        let json = owned_table_with_bindings(&marker, &[(&confined_agent_id(uid), uid)]);
        let set =
            owned_table_binding_set_from_json(&json, &fixture_ownership(&marker), &confined(uid))
                .expect("the owned shape passes");
        assert!(matches!(set, OwnedBindingSet::Verified(_)));
        assert_eq!(
            set.inventory().bindings,
            vec![(confined_agent_id(uid), uid)]
        );
    }

    #[test]
    fn the_set_rule_refuses_a_foreign_agent_id_bound_to_the_admitted_uid() {
        let marker = fixture_marker();
        let uid = 60123;
        // The frozen parser compares the UID only, so this table is `Verified`
        // there. The set rule is the only thing that refuses it.
        let json = owned_table_with_bindings(&marker, &[("shadow", uid)]);
        assert!(matches!(
            parse_owned_table_inventory_phases(&json, &confined(uid)).unwrap(),
            OwnedInventoryPhases::Verified(_)
        ));
        let set =
            owned_table_binding_set_from_json(&json, &fixture_ownership(&marker), &confined(uid))
                .unwrap();
        match set {
            OwnedBindingSet::UidMismatch { inventory, .. } => {
                // The inventory survives the refusal: the safety net's deny set
                // needs the uid a drifted-but-ours table routes.
                assert_eq!(inventory.bindings, vec![("shadow".to_string(), uid)]);
            }
            OwnedBindingSet::Verified(_) => {
                panic!("a chain under another agent id must not be adopted")
            }
        }
    }

    #[test]
    fn the_set_rule_refuses_two_chains_for_the_same_uid() {
        let marker = fixture_marker();
        let uid = 60123;
        let json =
            owned_table_with_bindings(&marker, &[(&confined_agent_id(uid), uid), ("shadow", uid)]);
        let set =
            owned_table_binding_set_from_json(&json, &fixture_ownership(&marker), &confined(uid))
                .unwrap();
        assert!(matches!(set, OwnedBindingSet::UidMismatch { .. }));
        assert_eq!(set.inventory().bindings.len(), 2);
    }

    #[test]
    fn the_set_rule_reads_an_empty_table_as_a_mismatch_under_confined_and_verified_under_none() {
        let marker = fixture_marker();
        let json = owned_table_with_bindings(&marker, &[]);
        // Under a confining manifest an empty set is NOT the required set. Health
        // reads that as a proven loss; acquisition reads the same inventory and
        // installs.
        let set =
            owned_table_binding_set_from_json(&json, &fixture_ownership(&marker), &confined(60123))
                .unwrap();
        assert!(matches!(set, OwnedBindingSet::UidMismatch { .. }));
        assert!(set.inventory().bindings.is_empty());
        // Under a manifest that confines nobody, empty IS the required set.
        assert!(matches!(
            owned_table_binding_set_from_json(
                &json,
                &fixture_ownership(&marker),
                &ExpectedAgentBinding::NoneConfined,
            )
            .unwrap(),
            OwnedBindingSet::Verified(_)
        ));
    }

    #[test]
    fn the_set_rule_refuses_a_table_whose_handles_drifted() {
        let marker = fixture_marker();
        let uid = 60123;
        let json = owned_table_with_bindings(&marker, &[(&confined_agent_id(uid), uid)]);
        let wrong = CastleTableOwnership {
            table_handle: 999,
            base_chain_handle: 1,
            marker: marker.clone(),
        };
        assert!(matches!(
            owned_table_binding_set_from_json(&json, &wrong, &confined(uid)),
            Err(NftablesError::ForeignState(_))
        ));
    }

    #[test]
    fn the_set_rule_keeps_the_parsers_wording_for_a_uid_drift() {
        let marker = fixture_marker();
        // The live binding routes a uid the manifest no longer admits.
        let json = owned_table_with_bindings(&marker, &[(&confined_agent_id(60123), 60123)]);
        let set =
            owned_table_binding_set_from_json(&json, &fixture_ownership(&marker), &confined(60125))
                .unwrap();
        match set {
            OwnedBindingSet::UidMismatch { detail, inventory } => {
                assert!(
                    detail.contains("is not the uid the current signed manifest confines"),
                    "the two layers must not describe one drift differently: {detail}"
                );
                assert_eq!(inventory.bindings, vec![(confined_agent_id(60123), 60123)]);
            }
            OwnedBindingSet::Verified(_) => panic!("a drifted uid must not be adopted"),
        }
    }

    // ---- TB5 (slice B): the agent start gate's table verdict ---------------
    //
    // Capability: the agent unit instance `U` is admitted only when the owned
    // table's live binding set is exactly the sealed singleton {(uid-U, U)}
    // under this fortress. Register id:
    // `defect.linux-no-agent-launcher-assigns-or-drops-to-the-agent-uid`.

    /// The instance uid the gate fixtures start. Above any plausible
    /// system-uid ceiling, and distinct from every other uid below.
    const GATE_UID: u32 = 60123;
    /// A second provisioned agent uid, for the wrong-instance cases.
    const GATE_OTHER_UID: u32 = 60124;

    fn gate(json: &str, uid: u32) -> AgentStartTableVerdict {
        agent_start_gate_verdict(json, FIXTURE_FORTRESS, uid)
    }

    #[test]
    fn tb5_the_gate_admits_exactly_the_sealed_singleton_for_the_instance() {
        let json = owned_table_with_bindings(
            &fixture_marker(),
            &[(&confined_agent_id(GATE_UID), GATE_UID)],
        );
        assert_eq!(gate(&json, GATE_UID), AgentStartTableVerdict::Admit);
    }

    #[test]
    fn tb5_the_gate_refuses_every_other_binding_set() {
        let marker = fixture_marker();
        let cases: Vec<(&str, String)> = vec![
            ("the empty set", owned_table_with_bindings(&marker, &[])),
            (
                // Kills a verdict that derives the expected uid from the
                // listing (self-compare): this table is self-consistent for V.
                "{(uid-V, V)} started as U",
                owned_table_with_bindings(
                    &marker,
                    &[(&confined_agent_id(GATE_OTHER_UID), GATE_OTHER_UID)],
                ),
            ),
            (
                // Kills a superset test.
                "two chains for U",
                owned_table_with_bindings(
                    &marker,
                    &[
                        (&confined_agent_id(GATE_UID), GATE_UID),
                        ("shadow", GATE_UID),
                    ],
                ),
            ),
            (
                // Kills a uid-only comparison: the frozen parser verifies this.
                "a foreign agent id bound to U",
                owned_table_with_bindings(&marker, &[("shadow", GATE_UID)]),
            ),
        ];
        for (name, json) in cases {
            assert!(
                matches!(
                    gate(&json, GATE_UID),
                    AgentStartTableVerdict::RefuseBindingSet(_)
                ),
                "{name} must refuse with RefuseBindingSet, got {:?}",
                gate(&json, GATE_UID)
            );
        }
    }

    #[test]
    fn tb5_the_gate_refuses_the_net_unparseable_output_and_a_foreign_seal_as_not_owned() {
        let cases: Vec<(&str, String)> = vec![
            // Kills a gate that accepts the net: neither net shape carries the
            // ownership marker, so phase one refuses it.
            ("the host-wide deny-all net", v1_host_wide_listing()),
            (
                "the identity deny-all net naming U",
                v2_identity_listing(&[GATE_UID], &[GATE_UID]),
            ),
            ("unparseable output", "not json at all".to_string()),
        ];
        for (name, json) in cases {
            assert!(
                matches!(
                    gate(&json, GATE_UID),
                    AgentStartTableVerdict::RefuseNotOwnedShape(_)
                ),
                "{name} must refuse with RefuseNotOwnedShape, got {:?}",
                gate(&json, GATE_UID)
            );
        }
        // A binding sealed under this fixture fortress does not verify under
        // another: the seal's fortress id is the caller's, never the dump's.
        let json = owned_table_with_bindings(
            &fixture_marker(),
            &[(&confined_agent_id(GATE_UID), GATE_UID)],
        );
        assert!(matches!(
            agent_start_gate_verdict(&json, "another-fortress", GATE_UID),
            AgentStartTableVerdict::RefuseNotOwnedShape(_)
        ));
    }

    #[test]
    fn tb5_the_wall_and_the_gate_share_one_set_rule_verdict() {
        // The same inventory reaches the same set-rule answer through both
        // consumers (the wall's adds only the ownership-handle equality).
        let marker = fixture_marker();
        for bindings in [
            vec![(confined_agent_id(GATE_UID), GATE_UID)],
            vec![("shadow".to_string(), GATE_UID)],
            vec![],
        ] {
            let refs: Vec<(&str, u32)> = bindings.iter().map(|(a, u)| (a.as_str(), *u)).collect();
            let json = owned_table_with_bindings(&marker, &refs);
            let wall = owned_table_binding_set_from_json(
                &json,
                &fixture_ownership(&marker),
                &confined(GATE_UID),
            )
            .expect("owned shape");
            let admitted = gate(&json, GATE_UID) == AgentStartTableVerdict::Admit;
            assert_eq!(
                matches!(wall, OwnedBindingSet::Verified(_)),
                admitted,
                "wall and gate disagree for {bindings:?}"
            );
        }
    }

    #[test]
    fn the_confined_agent_id_derivation_is_one_function() {
        assert_eq!(confined_agent_id(60123), "uid-60123");
        assert!(confined_agent_id(0).starts_with(CONFINED_AGENT_ID_PREFIX));
    }

    #[test]
    fn ordinary_inventory_parsing_is_pure_and_reclaim_metadata_is_complete() {
        let marker = fixture_marker();
        let mark = crate::nfqueue::agent_mark("agent-one");
        let before = crate::nfqueue::resolve_agent_mark(mark);
        let parsed = parse_owned_table_inventory_phases(
            &owned_agent_json(&marker, true, true),
            &fixture_expectation(),
        )
        .expect("complete inventory");
        let parsed = match parsed {
            OwnedInventoryPhases::Verified(inventory) => inventory,
            OwnedInventoryPhases::UidMismatch { .. } => {
                panic!("this fixture matches the manifest, so phase two passes")
            }
        };
        assert_eq!(parsed.agent_ids, vec!["agent-one".to_string()]);
        assert_eq!(
            crate::nfqueue::resolve_agent_mark(mark),
            before,
            "health/parser calls must not mutate global NFQUEUE attribution; only the \
             serialized authenticated reclaim path may restore these IDs"
        );
    }

    /// The late-failure guarantee of the two-phase parse: a valid binding followed by a
    /// FOREIGN rule exposes NO partial set.
    ///
    /// A `Bindings` value is only honest if the WHOLE owned shape passed. If a partial
    /// set escaped, a caller would treat uids collected before the failure as "what this
    /// daemon's table routes" when the document was never proven to be that table.
    #[test]
    fn owned_inventory_exposes_no_partial_binding_set_on_a_late_failure() {
        let marker = fixture_marker();
        let valid = owned_agent_json(&marker, true, true);
        // Sanity: the untouched fixture DOES yield its binding, so the assertion below
        // is about the late failure and not about an empty fixture.
        assert_eq!(
            live_table_uid_bindings(&valid, &fixture_expectation(), test_overflow()),
            LiveTableBindings::Bindings(vec![FIXTURE_AGENT_UID])
        );

        // Now append a FOREIGN rule after the valid binding: an unmarked rule in our base
        // chain, which the owned shape never contains.
        let with_foreign = valid.replace(
            "\n            ]}",
            ",{\"rule\":{\"family\":\"inet\",\"table\":\"sanctuary-castle\",\"chain\":\"output\",\
             \"handle\":99,\"expr\":[{\"accept\":null}]}}\n            ]}",
        );
        assert_ne!(with_foreign, valid, "the late-failure fixture must differ");
        match live_table_uid_bindings(&with_foreign, &fixture_expectation(), test_overflow()) {
            LiveTableBindings::NotOurTable { .. } => {}
            other => panic!(
                "a document that fails phase one must yield NOTHING, not a partial set: \
                 {other:?}"
            ),
        }
    }

    /// Source (c) across its three shapes.
    #[test]
    fn live_table_uid_bindings_reads_the_owned_wall_and_both_net_shapes() {
        let ov = test_overflow();
        // THE OWNED WALL: the declared per-agent binding.
        assert_eq!(
            live_table_uid_bindings(
                &owned_agent_json(&fixture_marker(), true, true),
                &fixture_expectation(),
                ov
            ),
            LiveTableBindings::Bindings(vec![FIXTURE_AGENT_UID])
        );

        // AN OWNED WALL THAT DRIFTED off the current manifest still contributes its uids:
        // a rotated-away uid may still have live processes, so the net must deny it even
        // though the binding itself is refused for adoption.
        assert_eq!(
            live_table_uid_bindings(
                &owned_agent_json_with_uid(&fixture_marker(), true, true, 5555),
                &fixture_expectation(),
                ov
            ),
            LiveTableBindings::Bindings(vec![5555])
        );

        // THE V1 NET: no rules at all, so source (c) is EMPTY. This is distinct from
        // "not our table": the net IS ours and it names nobody.
        assert_eq!(
            live_table_uid_bindings(&v1_host_wide_listing(), &fixture_expectation(), ov),
            LiveTableBindings::Bindings(Vec::new())
        );

        // THE V2 NET: rule 1's set, which is the set currently denying traffic in the
        // kernel. Reading this as "not our table" would let a restart install a net
        // narrower than the one already in force.
        assert_eq!(
            live_table_uid_bindings(
                &v2_identity_listing(&[60123, 60124], &[60123, 60124]),
                &fixture_expectation(),
                ov
            ),
            LiveTableBindings::Bindings(vec![60123, 60124])
        );

        // A STRUCTURALLY FOREIGN table yields nothing, and that is not the same value as
        // the empty set above.
        match live_table_uid_bindings("{\"nftables\":[]}", &fixture_expectation(), ov) {
            LiveTableBindings::NotOurTable { .. } => {}
            other => panic!("a foreign document must yield nothing, got {other:?}"),
        }
    }

    /// A realistic `nft -j list ruleset` fragment for rule 1 of the deny-all
    /// identity net when the denied set names exactly ONE uid. Real nft
    /// collapses a single-member anonymous set to a bare scalar under
    /// `right`, never `{"set":[..]}`; the real-kernel witness is
    /// `installed_net_rule_one_uids` in `integration_linux_runtime_activation.rs`
    /// and the sibling case
    /// `nft_set_json_forms_are_the_shapes_the_parser_reads_for_one_uid`
    /// (`tests/integration_gf1_recovery.rs`), not `parse_skuid_value` (that
    /// probe covers a different, always-bare rule and says nothing about a
    /// one-member SET collapsing). `net_rule_one_uids` reads only rule 1, so
    /// the fixture carries just that rule plus the table/chain wrapper the
    /// function does not inspect.
    fn net_rule_json_with_right(right_json: &str) -> String {
        format!(
            r#"{{"nftables":[
            {{"table":{{"family":"inet","name":"sanctuary-castle","handle":7}}}},
            {{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":11,
              "comment":"{identity}",
              "expr":[{{"match":{{"op":"==","left":{{"meta":{{"key":"skuid"}}}},"right":{right}}}}},
                      {{"drop":null}}]}}}}
        ]}}"#,
            identity = NET_RULE_COMMENT_IDENTITY,
            right = right_json,
        )
    }

    /// The confirmed defect: a single-uid identity rule, in the scalar form nft
    /// actually renders it, must still surface its uid. Reading only the
    /// `{"set":[..]}` array form drops this daemon's own already-installed
    /// deny-all uid from source (c) of `resolve_safety_net_scope`, and
    /// `live_table_uid_bindings`'s own comment above is explicit that
    /// undercounting here can install a net NARROWER than the one already
    /// enforcing in the kernel.
    #[test]
    fn net_rule_one_uids_reads_the_single_member_scalar_form() {
        let json = net_rule_json_with_right("60123");
        assert_eq!(
            net_rule_one_uids(&json),
            vec![60123],
            "a scalar `right` for a one-member meta skuid match must yield that uid"
        );
    }

    /// The existing multi-member array form keeps working, unsorted and with a
    /// duplicate, since the function's own contract is ascending + deduplicated.
    #[test]
    fn net_rule_one_uids_reads_the_multi_member_set_form() {
        let json = net_rule_json_with_right(r#"{"set":[60124,60123,60124]}"#);
        assert_eq!(net_rule_one_uids(&json), vec![60123, 60124]);
    }

    /// A "set" key whose own value is itself a bare scalar (rather than a
    /// one-element array) is NOT a shape any real-kernel witness records nft
    /// emitting (see `skuid_right_members`'s doc): the accepted surface is
    /// kept equal to observed nft outputs, so this speculative shape refuses
    /// exactly like the other unrecognised shapes below rather than being
    /// normalised.
    #[test]
    fn net_rule_one_uids_refuses_a_scalar_nested_under_set() {
        let json = net_rule_json_with_right(r#"{"set":60123}"#);
        assert_eq!(net_rule_one_uids(&json), Vec::<u32>::new());
    }

    /// Malformed shapes the function does not recognise must never be read as
    /// "this rule denies nobody" in a way that differs from "no such rule was
    /// found at all"; both already return the empty vec, and this test pins
    /// that the malformed cases do not instead panic or silently pick a wrong
    /// member. `{"range":[1000,2000]}` is the one listed form nft genuinely
    /// emits for `meta skuid 1000-2000`, so it is the case most worth pinning
    /// here rather than only a hand-composed name/null/object/array/float;
    /// `{"set":[60123,"root"]}` pins that ONE non-numeric member anywhere in
    /// an otherwise-valid array refuses the WHOLE match, not a partial read.
    #[test]
    fn net_rule_one_uids_refuses_unrecognised_right_shapes() {
        for right in [
            "\"sanctuary-agent\"",
            "null",
            "{}",
            "[]",
            "4.5",
            r#"{"range":[1000,2000]}"#,
            r#"{"set":[60123,"root"]}"#,
        ] {
            let json = net_rule_json_with_right(right);
            assert_eq!(
                net_rule_one_uids(&json),
                Vec::<u32>::new(),
                "unrecognised right shape {right} must not be read as any uid"
            );
        }
    }

    #[test]
    fn owned_inventory_refuses_a_uid_the_manifest_does_not_confine() {
        // THE core check of the uid migration, and the only one an actor holding
        // CAP_NET_ADMIN cannot satisfy. Here the live table is fully
        // self-consistent: both expressions bind uid 5555, both comments carry a
        // CORRECTLY recomputed seal for 5555, body and jump agree, cardinality is
        // exact, the marker is intact. Shape, seal, agreement and cardinality all
        // pass. Only the manifest expectation refuses it — which is why the seal
        // is documented as a consistency check and never as authority.
        let marker = fixture_marker();
        let other_uid = owned_agent_json_with_uid(&marker, true, true, 5555);
        // Sanity: the forgery IS internally consistent, so it would pass every
        // check that reads only the dump.
        parse_owned_table_identity(
            &other_uid,
            &ExpectedAgentBinding::SealOnly {
                fortress_id: FIXTURE_FORTRESS.to_string(),
            },
        )
        .expect("the forgery is internally consistent and passes seal-only");

        let err = parse_owned_table_identity(&other_uid, &fixture_expectation()).unwrap_err();
        assert!(
            matches!(err, NftablesError::ForeignState(_)),
            "a self-consistent binding for a uid the manifest does not confine must be \
             refused as foreign, got: {err:?}"
        );
        // The legitimate binding still parses: the check rejects ONLY the wrong uid.
        parse_owned_table_identity(
            &owned_agent_json(&marker, true, true),
            &fixture_expectation(),
        )
        .expect("the correct per-agent binding must still parse");
    }

    #[test]
    fn owned_inventory_refuses_a_live_binding_when_the_manifest_confines_no_uid() {
        // Absent is not passing. A manifest with no `agent_origin` (or a
        // non-`uid` mode) confines nobody, so a live per-agent binding is
        // something this process cannot vouch for: refuse it fail-closed rather
        // than adopt it because nothing contradicted it.
        let marker = fixture_marker();
        let err = parse_owned_table_identity(
            &owned_agent_json(&marker, true, true),
            &ExpectedAgentBinding::NoneConfined,
        )
        .unwrap_err();
        assert!(
            matches!(err, NftablesError::ForeignState(_)),
            "got: {err:?}"
        );
        // A table with NO agent binding is still fine under the same expectation:
        // that is the ordinary kernel-runtime-ready posture with nothing wrapped.
        parse_owned_table_identity(
            &owned_json(2, 1, &marker),
            &ExpectedAgentBinding::NoneConfined,
        )
        .expect("an agent-free owned table is legitimate with nothing confined");
    }

    #[test]
    fn owned_inventory_refuses_a_wrong_fortress_or_wrong_agent_seal() {
        // The seal binds (fortress, agent, uid). A binding sealed under another
        // fortress, or for another agent id, is not this fortress's owned object
        // even when the uid and the shape are right.
        let marker = fixture_marker();
        let pristine = owned_agent_json(&marker, true, true);
        let correct_seal = agent_uid_seal(FIXTURE_FORTRESS, "agent-one", FIXTURE_AGENT_UID);

        let wrong_fortress_seal =
            agent_uid_seal("some-other-fortress", "agent-one", FIXTURE_AGENT_UID);
        let forged = pristine.replace(&correct_seal, &wrong_fortress_seal);
        assert!(parse_owned_table_identity(&forged, &fixture_expectation()).is_err());

        let wrong_agent_seal = agent_uid_seal(FIXTURE_FORTRESS, "agent-two", FIXTURE_AGENT_UID);
        let forged = pristine.replace(&correct_seal, &wrong_agent_seal);
        assert!(parse_owned_table_identity(&forged, &fixture_expectation()).is_err());

        // And verifying the correct fixture under a DIFFERENT fortress fails: the
        // recompute uses the caller's fortress id, never one read from the dump.
        let other_fortress = ExpectedAgentBinding::Confined {
            fortress_id: "some-other-fortress".to_string(),
            agent_uid: FIXTURE_AGENT_UID,
        };
        assert!(parse_owned_table_identity(&pristine, &other_fortress).is_err());
    }

    #[test]
    fn owned_inventory_refuses_missing_or_forged_agent_uid_seal() {
        // A skuid-matching rule with its `:uid:` seal stripped is refused (the
        // seal is mandatory), and one whose seal does not match its own uid is
        // refused (an in-place expr mutation that forgot to also rewrite the
        // seal). Retargeted from the cgroup-path-seal case, same class.
        let marker = fixture_marker();
        let seal = agent_uid_seal(FIXTURE_FORTRESS, "agent-one", FIXTURE_AGENT_UID);
        let pristine = owned_agent_json(&marker, true, true);
        let unsealed = pristine.replace(&format!(":uid:{seal}"), "");
        assert!(parse_owned_table_identity(&unsealed, &fixture_expectation()).is_err());
        let wrong = pristine.replace(&seal, "ffffffffffffffff");
        assert!(parse_owned_table_identity(&wrong, &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_inventory_refuses_an_in_place_uid_rewrite_of_one_expression() {
        // The natural in-place attack: rewrite ONE expression's uid, leave the
        // comment. Two independent checks fire — the seal no longer recomputes,
        // and body and jump no longer agree — and the test pins that the
        // DISAGREEMENT alone is caught, by using a correctly-sealed comment for
        // the rewritten value on the jump only.
        let marker = fixture_marker();
        let mut document: serde_json::Value =
            serde_json::from_str(&owned_agent_json(&marker, true, true)).unwrap();
        let items = document["nftables"].as_array_mut().unwrap();
        let jump = items
            .iter_mut()
            .find_map(|item| {
                let rule = item.get_mut("rule")?;
                (rule.get("chain")?.as_str()? == "output").then_some(rule)
            })
            .unwrap();
        jump["expr"][0]["match"]["right"] = serde_json::json!(FIXTURE_AGENT_UID + 1);
        jump["comment"] = serde_json::json!(format!(
            "{marker}:jump:agent-one:uid:{}",
            agent_uid_seal(FIXTURE_FORTRESS, "agent-one", FIXTURE_AGENT_UID + 1)
        ));
        let err =
            parse_owned_table_identity(&document.to_string(), &fixture_expectation()).unwrap_err();
        assert!(
            matches!(err, NftablesError::ForeignState(_)),
            "a body/jump uid disagreement must be refused as foreign, got: {err:?}"
        );
    }

    #[test]
    fn owned_inventory_refuses_a_non_integer_or_out_of_range_skuid_expression() {
        // A name form (a newer nft rendering `skuid` through the uid symbol
        // table) and a past-u32 value both read as foreign rather than being
        // resolved or truncated. Fail-closed: readiness withdraws and the GF1
        // deny-all net re-arms, rather than the parser guessing.
        let marker = fixture_marker();
        let pristine = owned_agent_json(&marker, true, true);
        let named = pristine.replace(
            &format!(r#""right":{FIXTURE_AGENT_UID}"#),
            r#""right":"sanctuary-agent""#,
        );
        assert!(named.contains(r#""right":"sanctuary-agent""#));
        assert!(parse_owned_table_identity(&named, &fixture_expectation()).is_err());

        let huge = pristine.replace(
            &format!(r#""right":{FIXTURE_AGENT_UID}"#),
            r#""right":4294967296"#,
        );
        assert!(parse_owned_table_identity(&huge, &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_inventory_carries_no_numeric_form_cgroup_refusal() {
        // The numeric-form refusal existed ONLY because a destroyed cgroup and a
        // hostile in-place rewrite displayed identically, and a bare integer was
        // ambiguous. With a uid match an integer IS the shape, so that refusal is
        // deleted; this test pins its ABSENCE so it is not reintroduced as
        // cargo-culted defence that would refuse every legitimate binding.
        let marker = fixture_marker();
        let numeric_uid_binding = owned_agent_json_with_uid(&marker, true, true, 12345);
        parse_owned_table_identity(
            &numeric_uid_binding,
            &ExpectedAgentBinding::Confined {
                fortress_id: FIXTURE_FORTRESS.to_string(),
                agent_uid: 12345,
            },
        )
        .expect("an all-digit skuid value is the NORMAL owned shape, never a refusal trigger");
    }

    /// The overflow uid the recogniser and scope tests validate against. A real
    /// default, so the fixtures read like a host rather than like a number picked
    /// to pass.
    const TEST_HOST_OVERFLOW_UID: u32 = 65534;

    fn test_overflow() -> HostOverflowUid {
        HostOverflowUid::from_value(TEST_HOST_OVERFLOW_UID)
    }

    /// Build a `SafetyNetScope::Identity` through the only admitted path.
    fn identity_scope(uids: &[u32]) -> SafetyNetScope {
        let validated = uids
            .iter()
            .map(|&uid| {
                validate_safety_net_uid(uid, test_overflow()).expect("fixture uid is attestable")
            })
            .collect::<Vec<_>>();
        SafetyNetScope::Identity(
            ConfinedUidSet::from_validated(validated).expect("fixture set is non-empty"),
        )
    }

    /// The v1 host-wide listing: one unmarked table, one `policy drop` base
    /// chain, zero rules.
    fn v1_host_wide_listing() -> String {
        r#"{"nftables":[
            {"metainfo":{"version":"1.0.9","json_schema_version":1}},
            {"table":{"family":"inet","name":"sanctuary-castle","handle":7}},
            {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
              "type":"filter","hook":"output","prio":0,"policy":"drop"}}
        ]}"#
        .to_string()
    }

    /// The v2 identity listing, with each rule's set independently specifiable so
    /// the unequal-set case can be constructed.
    fn v2_identity_listing(denied: &[u32], excepted: &[u32]) -> String {
        let set = |uids: &[u32]| {
            uids.iter()
                .map(|u| u.to_string())
                .collect::<Vec<_>>()
                .join(",")
        };
        let nd_types = KERNEL_ND_ICMPV6_TYPES
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"nftables":[
            {{"metainfo":{{"version":"1.0.9","json_schema_version":1}}}},
            {{"table":{{"family":"inet","name":"sanctuary-castle","handle":7}}}},
            {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
              "type":"filter","hook":"output","prio":0,"policy":"drop"}}}},
            {{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":11,
              "comment":"{identity}",
              "expr":[{{"match":{{"op":"==","left":{{"meta":{{"key":"skuid"}}}},"right":{{"set":[{denied_set}]}}}}}},
                      {{"drop":null}}]}}}},
            {{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":12,
              "comment":"{nd}",
              "expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"icmpv6","field":"type"}}}},"right":{{"set":[{nd_types}]}}}}}},
                      {{"accept":null}}]}}}},
            {{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":13,
              "comment":"{others}",
              "expr":[{{"match":{{"op":"!=","left":{{"meta":{{"key":"skuid"}}}},"right":{{"set":[{excepted_set}]}}}}}},
                      {{"accept":null}}]}}}}
        ]}}"#,
            identity = NET_RULE_COMMENT_IDENTITY,
            nd = NET_RULE_COMMENT_KERNEL_ND,
            others = NET_RULE_COMMENT_OTHERS,
            denied_set = set(denied),
            excepted_set = set(excepted),
        )
    }

    /// The v2 identity listing in the shape real nft renders it for exactly
    /// ONE denied/excepted uid: a bare scalar `right`, no `{"set": [..]}`
    /// wrapper at all (see `skuid_right_members`'s doc). `v2_identity_listing`
    /// above always emits the array form even for one member, which is the
    /// synthetic shape a fixture composer would reach for and NOT the shape a
    /// single-uid net is actually listed as; this sibling exists so the
    /// recogniser is tested against the real collapse, not just the
    /// convenient one.
    fn v2_identity_listing_single_uid_scalar(denied: &str, excepted: &str) -> String {
        let nd_types = KERNEL_ND_ICMPV6_TYPES
            .iter()
            .map(|t| format!("\"{t}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            r#"{{"nftables":[
            {{"metainfo":{{"version":"1.0.9","json_schema_version":1}}}},
            {{"table":{{"family":"inet","name":"sanctuary-castle","handle":7}}}},
            {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
              "type":"filter","hook":"output","prio":0,"policy":"drop"}}}},
            {{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":11,
              "comment":"{identity}",
              "expr":[{{"match":{{"op":"==","left":{{"meta":{{"key":"skuid"}}}},"right":{denied}}}}},
                      {{"drop":null}}]}}}},
            {{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":12,
              "comment":"{nd}",
              "expr":[{{"match":{{"op":"==","left":{{"payload":{{"protocol":"icmpv6","field":"type"}}}},"right":{{"set":[{nd_types}]}}}}}},
                      {{"accept":null}}]}}}},
            {{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":13,
              "comment":"{others}",
              "expr":[{{"match":{{"op":"!=","left":{{"meta":{{"key":"skuid"}}}},"right":{excepted}}}}},
                      {{"accept":null}}]}}}}
        ]}}"#,
            identity = NET_RULE_COMMENT_IDENTITY,
            nd = NET_RULE_COMMENT_KERNEL_ND,
            others = NET_RULE_COMMENT_OTHERS,
        )
    }

    /// ITEM 16: the emission floor KEEPS its below-ceiling refusal.
    ///
    /// The three unattestable-uid refusals were added ALONGSIDE this floor, not in place
    /// of it: the ceiling proves a uid is outside the system-daemon band, and the three
    /// refusals prove a uid names one attestable principal. A uid must clear both before
    /// it is sealed into a kernel rule, and this test is what keeps the ceiling half from
    /// being dropped as redundant.
    ///
    /// The emission floor itself is Linux-only, so this asserts the invariant at the
    /// source: the ceiling comparison is present and the three-refusal call does not
    /// replace it.
    #[test]
    fn the_emission_floor_keeps_its_below_ceiling_refusal() {
        let whole = include_str!("../nftables.rs");
        let start = whole
            .find("fn validate_agent_binding_input(")
            .expect("the emission floor is in this file");
        let end = whole[start..]
            .find("\n    pub fn load_agent_ruleset_impl(")
            .map(|o| start + o)
            .expect("the floor ends before the ruleset loader");
        let region = &whole[start..end];
        assert!(
            region.contains("binding.agent_uid < binding.system_uid_allow_ceiling"),
            "the below-ceiling refusal must stay at the emission site"
        );
        assert!(
            region.contains("binding.agent_uid < 1"),
            "the root refusal must stay at the emission site"
        );
        // And the three refusals are applied IN ADDITION, after the ceiling check.
        let ceiling_at = region
            .find("binding.agent_uid < binding.system_uid_allow_ceiling")
            .expect("ceiling check");
        let validator_at = region
            .find("validate_safety_net_uid(binding.agent_uid")
            .expect("the three-refusal call is present");
        assert!(
            ceiling_at < validator_at,
            "the ceiling floor runs first and is never replaced by the three refusals"
        );
    }

    #[test]
    fn identity_scope_transaction_text_has_the_three_rules_in_order() {
        let script = build_deny_all_safety_net_script(&identity_scope(&[60124, 60123]));
        let rule_lines: Vec<&str> = script
            .lines()
            .filter(|line| line.starts_with("add rule "))
            .collect();
        assert_eq!(
            rule_lines.len(),
            NET_V2_RULE_COUNT,
            "the identity net is exactly three rules: {script}"
        );
        // ORDER is the invariant: drop the confined identity FIRST, then the
        // kernel's own neighbour discovery, then every other principal.
        assert!(
            rule_lines[0].contains("meta skuid { 60123, 60124 } drop")
                && rule_lines[0].contains(NET_RULE_COMMENT_IDENTITY),
            "rule 1: {}",
            rule_lines[0]
        );
        assert!(
            rule_lines[1].contains(
                "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit } accept"
            ) && rule_lines[1].contains(NET_RULE_COMMENT_KERNEL_ND),
            "rule 2: {}",
            rule_lines[1]
        );
        assert!(
            rule_lines[2].contains("meta skuid != { 60123, 60124 } accept")
                && rule_lines[2].contains(NET_RULE_COMMENT_OTHERS),
            "rule 3: {}",
            rule_lines[2]
        );
        // MLD is not in the carve-out; an accepted MLD report would be a
        // link-local channel an unprivileged multicast join can drive.
        assert!(
            !script.contains("mld"),
            "MLD must not be accepted: {script}"
        );
        // Still one transaction with the add-delete-add fresh table and the drop
        // policy, so no fail-open window exists between teardown and enforcement.
        assert!(script.contains("policy drop"));
        assert!(script.contains("delete table inet sanctuary-castle"));
    }

    #[test]
    fn host_wide_scope_transaction_text_has_no_rules() {
        let script = build_deny_all_safety_net_script(&SafetyNetScope::HostWide);
        assert!(
            !script.contains("add rule "),
            "the host-wide shape is the bare drop policy: {script}"
        );
        assert!(script.contains("policy drop"));
        assert_eq!(SafetyNetScope::HostWide.denied_uids(), Vec::<u32>::new());
        assert_eq!(SafetyNetScope::HostWide.shape_tag(), "v1-host-wide");
        assert_eq!(identity_scope(&[60123]).shape_tag(), "v2-confined-identity");
    }

    #[test]
    fn deny_all_safety_net_recognizer_accepts_both_permanent_shapes() {
        let v1 = v1_host_wide_listing();
        assert!(is_deny_all_safety_net_json(&v1, test_overflow()));
        let v2 = v2_identity_listing(&[60123, 60124], &[60123, 60124]);
        assert!(is_deny_all_safety_net_json(&v2, test_overflow()));
        // Set member order in the listing must not decide recognition.
        let reordered_members = v2_identity_listing(&[60124, 60123], &[60123, 60124]);
        assert!(is_deny_all_safety_net_json(
            &reordered_members,
            test_overflow()
        ));
    }

    /// The confirmed defect's recogniser-side twin: a live table whose ONE
    /// denied uid nft rendered as a bare scalar (the real collapse, not the
    /// convenient array `v2_identity_listing` composes) must still be
    /// recognised as this daemon's OWN deny-all safety net, and
    /// `net_rule_one_uids`/`live_table_uid_bindings` must agree with the
    /// recogniser on the uid it denies. Before `rule_skuid_set_with_verdict`
    /// shared `skuid_right_members` with `net_rule_one_uids`, this scalar
    /// shape refused recognition entirely (`is_deny_all_safety_net_json`
    /// false), which would have let a restart re-arm a net that dropped the
    /// live kernel's already-installed single-uid deny rule.
    #[test]
    fn deny_all_safety_net_recognizer_accepts_a_single_denied_uid_scalar_net() {
        let ov = test_overflow();
        let json = v2_identity_listing_single_uid_scalar("60123", "60123");
        assert!(
            is_deny_all_safety_net_json(&json, ov),
            "a single-uid net in nft's real scalar form must be recognised: {json}"
        );
        assert_eq!(
            net_rule_one_uids(&json),
            vec![60123],
            "the live-binding reader must agree with the recogniser on the same JSON"
        );
        assert_eq!(
            live_table_uid_bindings(&json, &fixture_expectation(), ov),
            LiveTableBindings::Bindings(vec![60123])
        );
    }

    /// The recogniser must still REJECT a scalar-shaped look-alike whose rule 1
    /// and rule 3 name different uids: accepting it would let rule 3 accept a
    /// uid that rule 1 never actually drops (the ordering-invariant this
    /// module documents at `net_v2_rules_match`), and the scalar form must not
    /// get a laxer equality check than the array form already enforces.
    #[test]
    fn deny_all_safety_net_recognizer_rejects_a_single_uid_scalar_mismatch() {
        let ov = test_overflow();
        let mismatched = v2_identity_listing_single_uid_scalar("60123", "60124");
        assert!(
            !is_deny_all_safety_net_json(&mismatched, ov),
            "rule 1 and rule 3 naming different uids must never be recognised as the net"
        );
    }

    /// And a scalar `right` that is not a valid attestable uid at all (root,
    /// the host overflow uid, or a value past `u32`) must be refused exactly
    /// as the array form already is, since the shared extractor must not
    /// bypass the three-refusal revalidation `rule_skuid_set_with_verdict`
    /// applies to every member.
    #[test]
    fn deny_all_safety_net_recognizer_rejects_an_unattestable_scalar_uid() {
        let ov = test_overflow();
        let root = v2_identity_listing_single_uid_scalar("0", "0");
        assert!(
            !is_deny_all_safety_net_json(&root, ov),
            "uid 0 must never be recognised as a live denied identity: {root}"
        );
        let past_u32 = v2_identity_listing_single_uid_scalar("4294967296", "4294967296");
        assert!(
            !is_deny_all_safety_net_json(&past_u32, ov),
            "a value past u32 must never be recognised: {past_u32}"
        );
        // The host overflow uid is the one of the three refusals that depends
        // on the injected `overflow` argument actually reaching
        // `validate_safety_net_uid` through the new shared extractor, rather
        // than on a constant this test would pass even if `overflow` were
        // silently dropped on the scalar path.
        let overflow_uid = TEST_HOST_OVERFLOW_UID.to_string();
        let overflow_net = v2_identity_listing_single_uid_scalar(&overflow_uid, &overflow_uid);
        assert!(
            !is_deny_all_safety_net_json(&overflow_net, ov),
            "the host's own overflow uid must never be recognised: {overflow_net}"
        );
    }

    #[test]
    fn strict_live_net_coverage_matches_the_attempted_scope() {
        let ov = test_overflow();
        let host = SafetyNetScope::HostWide;
        let narrow = identity_scope(&[60123]);
        let wide = identity_scope(&[60123, 60124]);
        let v1 = v1_host_wide_listing();
        let v2 = v2_identity_listing(&[60123, 60124], &[60123, 60124]);
        assert!(deny_all_net_covers_scope_json(&v1, ov, &host));
        assert!(deny_all_net_covers_scope_json(&v1, ov, &wide));
        assert!(deny_all_net_covers_scope_json(&v2, ov, &narrow));
        assert!(deny_all_net_covers_scope_json(&v2, ov, &wide));
        assert!(!deny_all_net_covers_scope_json(&v2, ov, &host));
        assert!(!deny_all_net_covers_scope_json(
            &v2_identity_listing(&[60123], &[60123]),
            ov,
            &wide
        ));
        assert!(!deny_all_net_covers_scope_json(
            &v1.replace("\"policy\":\"drop\"", "\"policy\":\"accept\""),
            ov,
            &host
        ));
    }

    #[test]
    fn deny_all_safety_net_recognizer_refuses_every_near_miss() {
        let v1 = v1_host_wide_listing();
        let v2 = v2_identity_listing(&[60123, 60124], &[60123, 60124]);
        let ov = test_overflow();

        // A `policy accept` base (the owned shape) is NOT the net, in either shape.
        assert!(!is_deny_all_safety_net_json(
            &v1.replace("\"drop\"", "\"accept\""),
            ov
        ));
        assert!(!is_deny_all_safety_net_json(
            &v2.replace("\"policy\":\"drop\"", "\"policy\":\"accept\""),
            ov
        ));
        // A table carrying an owner marker is a captured owned table.
        let owner_marked = v1.replace(
            "\"name\":\"sanctuary-castle\",\"handle\":7",
            "\"name\":\"sanctuary-castle\",\"handle\":7,\"comment\":\"sanctuary-castle-owner:v1:deadbeef\"",
        );
        assert!(!is_deny_all_safety_net_json(&owner_marked, ov));
        // Neither net shape stamps a table comment, so a zero-rule `policy drop`
        // table carrying any table comment is not the net; the disarm recovery
        // arm relies on this refusal (PR-2's matrix case (h) names this fixture).
        let foreign_comment = v1.replace(
            "\"name\":\"sanctuary-castle\",\"handle\":7",
            "\"name\":\"sanctuary-castle\",\"handle\":7,\"comment\":\"someone-elses-drop-table\"",
        );
        assert!(!is_deny_all_safety_net_json(&foreign_comment, ov));
        let v2_foreign_comment = v2.replace(
            "\"name\":\"sanctuary-castle\",\"handle\":7",
            "\"name\":\"sanctuary-castle\",\"handle\":7,\"comment\":\"someone-elses-drop-table\"",
        );
        assert!(!is_deny_all_safety_net_json(&v2_foreign_comment, ov));

        // A REORDERED v2 is a different enforcement outcome (an accept ahead of the
        // drop lets the agent out), so recognition is positional and a swap must be
        // refused rather than normalised. Swapping the two skuid rules' comments
        // puts the `!=` accept in position 1 and the `==` drop in position 3.
        let swapped = v2
            .replace(NET_RULE_COMMENT_IDENTITY, "@@RULE1@@")
            .replace(NET_RULE_COMMENT_OTHERS, NET_RULE_COMMENT_IDENTITY)
            .replace("@@RULE1@@", NET_RULE_COMMENT_OTHERS);
        assert!(!is_deny_all_safety_net_json(&swapped, ov));

        // The ND accept rule MISSING (two rules) is not the three-rule shape.
        let nd_removed: String = v2
            .lines()
            .filter(|line| !line.contains(NET_RULE_COMMENT_KERNEL_ND))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!is_deny_all_safety_net_json(&nd_removed, ov));

        // UNEQUAL sets: rule 3 excepting a uid rule 1 never dropped is the
        // fail-open the ordering exists to prevent.
        assert!(!is_deny_all_safety_net_json(
            &v2_identity_listing(&[60123, 60124], &[60123]),
            ov
        ));
        assert!(!is_deny_all_safety_net_json(
            &v2_identity_listing(&[60123], &[60123, 60124]),
            ov
        ));

        // A FOURTH rule is drift or injection, even a bare accept.
        let with_extra = v2.replace(
            "\n        ]}",
            ",{\"rule\":{\"family\":\"inet\",\"table\":\"sanctuary-castle\",\"chain\":\"output\",\
             \"handle\":14,\"expr\":[{\"accept\":null}]}}\n        ]}",
        );
        assert_ne!(
            with_extra, v2,
            "the fourth-rule fixture must actually differ"
        );
        assert!(!is_deny_all_safety_net_json(&with_extra, ov));

        // A DIFFERENT rule comment on any of the three.
        assert!(!is_deny_all_safety_net_json(
            &v2.replace(
                NET_RULE_COMMENT_IDENTITY,
                "sanctuary-castle-net:v2:something-else"
            ),
            ov
        ));
        assert!(!is_deny_all_safety_net_json(
            &v2.replace(
                NET_RULE_COMMENT_KERNEL_ND,
                "sanctuary-castle-net:v2:something-else"
            ),
            ov
        ));

        // An extra ICMPv6 type in the carve-out (an MLD report) is a channel the
        // agent may drive, so rule 2 is checked for EQUALITY, never containment.
        assert!(!is_deny_all_safety_net_json(
            &v2.replace(
                "\"nd-router-solicit\"",
                "\"nd-router-solicit\",\"mld-listener-report\""
            ),
            ov
        ));

        // A wrong family/name table is not ours, and malformed input is not the net.
        assert!(!is_deny_all_safety_net_json(
            &v1.replace("sanctuary-castle", "sanctuary-castle-test-x"),
            ov
        ));
        assert!(!is_deny_all_safety_net_json("not json", ov));
    }

    #[test]
    fn deny_all_safety_net_recognizer_refuses_sets_the_installer_could_not_have_armed() {
        // The closed installer type cannot place 0, this host's kernel.overflowuid
        // or the invalid sentinel in rule 1, so a well-formed three-rule table
        // carrying one of them was armed by something other than this daemon and
        // must not be recognised (the disarm recovery arm would otherwise delete
        // it as ours).
        let ov = test_overflow();
        for refused in [0u32, TEST_HOST_OVERFLOW_UID, u32::MAX] {
            let listing = v2_identity_listing(&[refused, 60123], &[refused, 60123]);
            assert!(
                !is_deny_all_safety_net_json(&listing, ov),
                "a set carrying {refused} must not be recognised as this daemon's net"
            );
        }
        // A mapped high uid IS attestable and stays recognised.
        assert!(is_deny_all_safety_net_json(
            &v2_identity_listing(&[65535, 100_000], &[65535, 100_000]),
            ov
        ));
    }

    #[test]
    fn castle_table_comment_absence_check_is_independent_of_the_recognizer() {
        let net = r#"{"nftables":[
            {"metainfo":{"version":"1.0.9","json_schema_version":1}},
            {"table":{"family":"inet","name":"sanctuary-castle","handle":7}},
            {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
              "type":"filter","hook":"output","prio":0,"policy":"drop"}}
        ]}"#;
        // No comment key at all: absent, as [`is_deny_all_safety_net_json`]
        // also independently requires for this shape.
        assert!(castle_table_comment_is_absent(net));

        // A comment key with ANY content (owner-prefixed or not) is present,
        // regardless of what the recognizer's own owner-marker check answers.
        let owner_commented = net.replace(
            "\"name\":\"sanctuary-castle\",\"handle\":7",
            "\"name\":\"sanctuary-castle\",\"handle\":7,\"comment\":\"sanctuary-castle-owner:v1:deadbeef\"",
        );
        assert!(!castle_table_comment_is_absent(&owner_commented));
        let other_commented = net.replace(
            "\"name\":\"sanctuary-castle\",\"handle\":7",
            "\"name\":\"sanctuary-castle\",\"handle\":7,\"comment\":\"unrelated text\"",
        );
        assert!(!castle_table_comment_is_absent(&other_commented));

        // A missing matching table object, or unparseable JSON, cannot
        // positively prove absence: fail closed (`false`), never `true`.
        assert!(!castle_table_comment_is_absent(
            &net.replace("sanctuary-castle", "sanctuary-castle-test-x")
        ));
        assert!(!castle_table_comment_is_absent("not json"));
    }

    // Off-Linux reachability anchor for `live_castle_table_json`'s stub, the
    // same shape `disarm_is_not_available_off_linux` (runtime_providers.rs)
    // proves for the disarm entry point: there is no nft runtime to read off
    // Linux, so the crate-private inventory fetch reports
    // `NotAvailableOnPlatform` rather than pretending to have read anything.
    #[cfg(not(target_os = "linux"))]
    #[test]
    fn live_castle_table_json_is_not_available_off_linux() {
        assert!(matches!(
            live_castle_table_json(),
            Err(NftablesError::NotAvailableOnPlatform)
        ));
    }

    #[test]
    fn owned_identity_refuses_partial_agent_inventory_after_interrupted_mutation() {
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        assert!(parse_owned_table_identity(
            &owned_agent_json(&marker, false, true),
            &fixture_expectation()
        )
        .is_err());
        assert!(parse_owned_table_identity(
            &owned_agent_json(&marker, true, false),
            &fixture_expectation()
        )
        .is_err());
        assert!(parse_owned_table_identity(
            &owned_agent_json(&marker, false, false),
            &fixture_expectation()
        )
        .is_err());
    }

    #[test]
    fn owned_identity_refuses_marker_preserving_expression_mutation() {
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        let mut document: serde_json::Value =
            serde_json::from_str(&owned_agent_json(&marker, true, true)).unwrap();
        let items = document["nftables"].as_array_mut().unwrap();
        let body = items
            .iter_mut()
            .find_map(|item| {
                let rule = item.get_mut("rule")?;
                (rule.get("chain")?.as_str()? != "output").then_some(rule)
            })
            .unwrap();
        // Preserve all ownership comments while replacing the cgroup/mark
        // binding with a match-all queue. Comment-only verification would
        // falsely accept this as the owned runtime.
        body["expr"] = serde_json::json!([{ "queue": { "num": 0 } }]);
        assert!(parse_owned_table_identity(&document.to_string(), &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_identity_requires_both_table_and_chain_handles() {
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        let missing_table_handle = format!(
            r#"{{"nftables":[
              {{"table":{{"family":"inet","name":"sanctuary-castle","comment":"{marker}"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output",
                "handle":1,"type":"filter","hook":"output","prio":0,"policy":"accept"}}}}
            ]}}"#
        );
        assert!(parse_owned_table_identity(&missing_table_handle, &fixture_expectation()).is_err());

        let missing_chain_handle = format!(
            r#"{{"nftables":[
              {{"table":{{"family":"inet","name":"sanctuary-castle","handle":2,
                "comment":"{marker}"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output",
                "type":"filter","hook":"output","prio":0,"policy":"accept"}}}}
            ]}}"#
        );
        assert!(parse_owned_table_identity(&missing_chain_handle, &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_identity_refuses_injected_rule() {
        // A rule object in the table is the "injected rule" the weaker shape
        // check ignored; the exact-ownership parser must refuse it.
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        let json = format!(
            r#"{{"nftables":[
              {{"table":{{"family":"inet","name":"sanctuary-castle","handle":2,"comment":"{marker}"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
                "type":"filter","hook":"output","prio":0,"policy":"accept"}}}},
              {{"rule":{{"family":"inet","table":"sanctuary-castle","chain":"output","handle":9,
                "expr":[{{"accept":null}}]}}}}
            ]}}"#
        );
        assert!(parse_owned_table_identity(&json, &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_identity_refuses_extra_regular_chain() {
        // A second chain (here a regular, hookless chain) is not the pristine L2
        // slice — refuse even though the base output chain is exactly ours.
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        let json = format!(
            r#"{{"nftables":[
              {{"table":{{"family":"inet","name":"sanctuary-castle","handle":2,"comment":"{marker}"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
                "type":"filter","hook":"output","prio":0,"policy":"accept"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"extra","handle":3}}}}
            ]}}"#
        );
        assert!(parse_owned_table_identity(&json, &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_identity_refuses_foreign_set_object() {
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        let json = format!(
            r#"{{"nftables":[
              {{"table":{{"family":"inet","name":"sanctuary-castle","handle":2,"comment":"{marker}"}}}},
              {{"chain":{{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
                "type":"filter","hook":"output","prio":0,"policy":"accept"}}}},
              {{"set":{{"family":"inet","table":"sanctuary-castle","name":"s","handle":4}}}}
            ]}}"#
        );
        assert!(parse_owned_table_identity(&json, &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_identity_refuses_multi_kind_inventory_items() {
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        let mut document: serde_json::Value =
            serde_json::from_str(&owned_json(2, 1, &marker)).unwrap();
        document["nftables"][1]
            .as_object_mut()
            .unwrap()
            .insert("metainfo".to_string(), serde_json::json!({}));
        assert!(parse_owned_table_identity(&document.to_string(), &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_identity_refuses_missing_or_foreign_marker() {
        // No comment at all -> not created by us.
        let no_comment = r#"{"nftables":[
          {"table":{"family":"inet","name":"sanctuary-castle","handle":2}},
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
            "type":"filter","hook":"output","prio":0,"policy":"accept"}}
        ]}"#;
        assert!(parse_owned_table_identity(no_comment, &fixture_expectation()).is_err());
        // A comment that is not our marker prefix -> foreign.
        let foreign_comment = r#"{"nftables":[
          {"table":{"family":"inet","name":"sanctuary-castle","handle":2,"comment":"someone else"}},
          {"chain":{"family":"inet","table":"sanctuary-castle","name":"output","handle":1,
            "type":"filter","hook":"output","prio":0,"policy":"accept"}}
        ]}"#;
        assert!(parse_owned_table_identity(foreign_comment, &fixture_expectation()).is_err());
    }

    #[test]
    fn owned_identity_of_a_same_shape_recreate_differs_by_handle() {
        // The raced/replaced case: a delete+recreate of a same-shaped table gets
        // NEW handles from nft. The parsed identity therefore differs, so a
        // verify against the captured tuple (handle-bound) refuses it. This is
        // what makes "same-shape replacement withdraws readiness" hold.
        let marker = format!("{OWNER_MARKER_PREFIX}0123456789abcdef0123456789abcdef");
        let first =
            parse_owned_table_identity(&owned_json(2, 1, &marker), &fixture_expectation()).unwrap();
        let recreated =
            parse_owned_table_identity(&owned_json(7, 5, &marker), &fixture_expectation()).unwrap();
        assert_ne!(
            first, recreated,
            "a same-shape recreate must not compare equal to the captured identity"
        );
    }

    #[test]
    fn owned_identity_refuses_unparseable_or_empty() {
        assert!(parse_owned_table_identity("", &fixture_expectation()).is_err());
        assert!(parse_owned_table_identity("{}", &fixture_expectation()).is_err());
        assert!(parse_owned_table_identity(r#"{"nftables":[]}"#, &fixture_expectation()).is_err());
    }

    fn make_rule(
        id: &str,
        host: Option<Vec<&str>>,
        port: Option<Vec<u16>>,
        proto: Option<&str>,
        disposition: RuleDisposition,
    ) -> AllowlistRule {
        AllowlistRule {
            id: id.to_string(),
            schema_version: 1,
            created_at: "2026-05-05T00:00:00Z".to_string(),
            description: None,
            match_clause: RuleMatch {
                host: host.map(|v| v.into_iter().map(|s| s.to_string()).collect()),
                host_pattern: None,
                ip: None,
                cidr: None,
                port,
                protocol: proto.map(|s| s.to_string()),
            },
            scope: RuleScope::default(),
            disposition,
            time_window: None,
            derived: None,
        }
    }

    #[test]
    fn agent_chain_name_sanitizes() {
        assert_eq!(agent_chain_name("my-agent"), "agent_my-agent");
        assert_eq!(
            agent_chain_name("agent/with spaces"),
            "agent_agent_x2f_with_x20_spaces"
        );
    }

    #[test]
    fn agent_chain_name_does_not_collapse_colliding_agent_ids() {
        let slash_agent = agent_chain_name("agent/a");
        let underscore_agent = agent_chain_name("agent_a");
        assert_ne!(slash_agent, underscore_agent);
        assert_eq!(slash_agent, "agent_agent_x2f_a");
        assert_eq!(underscore_agent, "agent_agent_a");
    }

    #[test]
    fn agent_chain_name_stays_within_nft_budget() {
        let chain = agent_chain_name(&format!("agent/{}", "x".repeat(400)));
        assert!(chain.len() <= NFT_CHAIN_MAX_LEN);
        assert!(chain.starts_with(AGENT_CHAIN_PREFIX));
    }

    #[test]
    fn build_agent_ruleset_queues_only_the_agent_uid() {
        let frags = vec![NftRuleFragment {
            rule_id: "r1".to_string(),
            nft_expr: "tcp dport 443 accept".to_string(),
        }];
        let script = build_agent_ruleset("test-agent", 4242, &frags);
        assert!(script.contains("flush chain"));
        assert!(!script.contains("tcp dport 443 accept"));
        assert!(script.contains("meta skuid 4242"));
        assert!(script.contains("queue num 0"));
        assert!(script.contains("meta mark set"));
        // No `bypass` flag: an unbound or unreachable NFQUEUE must drop, never
        // release. This is the property the live guarantee actually rests on.
        assert!(!script.contains("bypass"));
        // The retired cgroup match must not reappear anywhere in the emission.
        assert!(!script.contains("cgroupv2"));
        assert!(!script.contains("level "));
    }

    #[test]
    fn build_agent_ruleset_emits_a_bare_integer_uid_never_an_account_name() {
        // The parser accepts only a bare integer (see
        // `parse_skuid_value_accepts_only_a_bare_integer_uid`). Emitting a name
        // here would produce a rule this daemon's own verifier reads as foreign,
        // so the emitter and the parser are pinned to the same form from both
        // sides. Failure mode if this regresses: the wall installs, then the very
        // first health poll declares it foreign and re-arms deny-all.
        let script = build_agent_ruleset("regression", 60123, &[]);
        let skuid_lines: Vec<&str> = script.lines().filter(|l| l.contains("skuid")).collect();
        assert_eq!(
            skuid_lines.len(),
            1,
            "exactly one skuid rule expected: {script}"
        );
        let after = skuid_lines[0]
            .split("meta skuid ")
            .nth(1)
            .expect("expected 'meta skuid ' marker");
        assert!(
            after.starts_with("60123 "),
            "uid must be emitted as a bare decimal integer, got: {after}"
        );
        assert!(
            !after.starts_with('"'),
            "a quoted/name form is never emitted"
        );
    }

    #[test]
    fn build_agent_ruleset_registers_mark_for_nfqueue_attribution() {
        let script = build_agent_ruleset("attributed-agent", 4242, &[]);
        let mark = crate::nfqueue::agent_mark("attributed-agent");
        assert!(
            script.contains(&format!("meta mark set 0x{mark:08x} queue num 0")),
            "catchall must set a per-agent mark before NFQUEUE: {script}"
        );
        assert_eq!(
            crate::nfqueue::resolve_agent_mark(mark),
            Some("attributed-agent".to_string())
        );
    }

    #[test]
    fn rule_to_nft_expr_allow_with_host_and_port_stays_on_nfqueue() {
        let r = make_rule(
            "r1",
            Some(vec!["api.anthropic.com"]),
            Some(vec![443]),
            Some("tcp"),
            RuleDisposition::Allow,
        );
        let frags = rule_to_nft_expr(&r);
        assert!(
            frags.is_empty(),
            "host allow rules must not become static port-wide nft accepts"
        );
    }

    #[test]
    fn rule_to_nft_expr_deny_no_host_stays_ordered_on_nfqueue() {
        let r = make_rule(
            "r2",
            None,
            Some(vec![80, 8080]),
            Some("tcp"),
            RuleDisposition::Deny,
        );
        let frags = rule_to_nft_expr(&r);
        assert!(frags.is_empty());
    }

    #[test]
    fn rule_to_nft_expr_prompt_produces_no_fragments() {
        let r = make_rule(
            "r3",
            Some(vec!["example.com"]),
            None,
            None,
            RuleDisposition::Prompt,
        );
        let frags = rule_to_nft_expr(&r);
        assert!(frags.is_empty());
    }

    #[test]
    fn rule_to_nft_expr_multiple_hosts_stays_on_nfqueue() {
        let r = make_rule(
            "r4",
            Some(vec!["a.com", "b.com"]),
            Some(vec![443]),
            Some("tcp"),
            RuleDisposition::Allow,
        );
        let frags = rule_to_nft_expr(&r);
        assert!(
            frags.is_empty(),
            "multi-host rules must not emit comment-only static verdicts"
        );
    }

    #[test]
    fn rule_to_nft_expr_host_pattern_stays_on_nfqueue() {
        let mut r = make_rule(
            "r5",
            None,
            Some(vec![443]),
            Some("tcp"),
            RuleDisposition::Deny,
        );
        r.match_clause.host_pattern = Some(".example.com".to_string());
        let frags = rule_to_nft_expr(&r);
        assert!(
            frags.is_empty(),
            "host-pattern rules must not become static port-wide nft drops"
        );
    }

    #[test]
    fn rule_to_nft_expr_ip_axis_stays_on_nfqueue() {
        // An ip-pinned rule (the genuine reserved local distress shape) must
        // NOT lower to a bare `tcp dport 8741 accept` that would grant the port
        // to ANY destination — the loopback constraint would be lost in the
        // kernel (codex round-3). It stays on the evaluator path.
        let mut r = make_rule(
            "r-ip",
            None,
            Some(vec![8741]),
            Some("tcp"),
            RuleDisposition::Allow,
        );
        r.match_clause.ip = Some(vec!["127.0.0.1".to_string(), "::1".to_string()]);
        let frags = rule_to_nft_expr(&r);
        assert!(
            frags.is_empty(),
            "ip-pinned rules must not become static port-wide nft accepts"
        );
    }

    #[test]
    fn rule_to_nft_expr_cidr_axis_stays_on_nfqueue() {
        let mut r = make_rule(
            "r-cidr",
            None,
            Some(vec![8741]),
            Some("tcp"),
            RuleDisposition::Deny,
        );
        r.match_clause.cidr = Some(vec!["10.0.0.0/8".to_string()]);
        let frags = rule_to_nft_expr(&r);
        assert!(
            frags.is_empty(),
            "cidr rules must not become static port-wide nft drops"
        );
    }

    // ---- build_agent_jump_rule pure-helper tests --------------------------

    #[test]
    fn build_agent_jump_rule_emits_canonical_shape() {
        // Pin the exact rule string. This is what the base output chain needs to
        // route the agent's uid-owned packets into the per-agent chain.
        let rule = build_agent_jump_rule("alpha", 4242);
        assert_eq!(
            rule,
            "add rule inet sanctuary-castle output meta skuid 4242 goto agent_alpha"
        );
    }

    #[test]
    fn build_agent_jump_rule_uses_goto_not_jump() {
        // INVARIANT: `goto` is terminating; `jump` returns to the accept-policy
        // base chain and would silently undo the per-agent verdict. The parse
        // side pins the same verb (`validate_owned_jump_expr`), so a regression
        // on either side is caught by the other.
        let rule = build_agent_jump_rule("alpha", 4242);
        assert!(rule.contains(" goto agent_alpha"));
        assert!(!rule.contains(" jump "));
    }

    #[test]
    fn build_agent_jump_rule_chain_name_matches_agent_chain_name() {
        // The goto target must match agent_chain_name(agent_id) exactly so
        // the per-agent chain created by load_agent_ruleset_impl is the
        // chain reached by this jump.
        for agent_id in &["alpha", "my-agent", "team_a.svc1", "weird/id"] {
            let rule = build_agent_jump_rule(agent_id, 4242);
            let chain = agent_chain_name(agent_id);
            assert!(
                rule.ends_with(&format!("goto {chain}")),
                "jump rule must end with goto <chain_name> matching agent_chain_name; \
                 agent={agent_id} chain={chain} rule={rule}"
            );
        }
    }

    #[test]
    fn body_and_jump_emit_the_same_uid_the_parser_requires_them_to_agree_on() {
        // Cross-emitter agreement, pinned at the source: `parse_owned_table_inventory`
        // refuses a body and jump that disagree on the uid, so the two emitters
        // must derive their match from the same value. A drift here would install
        // a wall that fails its own next health poll.
        let body = build_agent_ruleset("agreed", 4242, &[]);
        let jump = build_agent_jump_rule("agreed", 4242);
        assert!(body.contains("meta skuid 4242"));
        assert!(jump.contains("meta skuid 4242"));
    }

    #[test]
    fn build_agent_fail_closed_ruleset_drops_everything_in_chain() {
        let script = build_agent_fail_closed_ruleset("refresh-agent");
        assert!(script.contains("flush chain inet sanctuary-castle agent_refresh-agent"));
        assert!(script.contains("add rule inet sanctuary-castle agent_refresh-agent drop"));
        assert!(
            !script.contains("queue"),
            "refresh fail-closed stage must drop rather than queue: {script}"
        );
    }

    // ---- parse_jump_rule_handles tests ------------------------------------

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_jump_rule_handles_matches_target_chain_only() {
        // Synthetic `nft -a list chain` output with three rules: one
        // jumping to our chain, one jumping to a different chain, one
        // doing something else entirely.
        //
        // The jump lines carry the PRODUCTION `meta skuid <uid>` match this
        // emitter now builds (`build_agent_jump_rule`); a fixture still depicting
        // the retired `socket cgroupv2` match would keep testing the parser
        // against a listing the kernel can no longer produce.
        let listing = "\
    table inet sanctuary-castle {
    \tchain output {
    \t\ttype filter hook output priority 0; policy accept;
    \t\tmeta skuid 4242 goto agent_alpha # handle 5
    \t\tmeta skuid 4243 goto agent_beta # handle 7
    \t\tudp dport 53 accept # handle 9
    \t}
    }";
        let handles = linux::parse_jump_rule_handles(listing, "agent_alpha");
        assert_eq!(handles, vec![5]);
        let handles_beta = linux::parse_jump_rule_handles(listing, "agent_beta");
        assert_eq!(handles_beta, vec![7]);
        let handles_missing = linux::parse_jump_rule_handles(listing, "agent_gamma");
        assert!(handles_missing.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_jump_rule_handles_does_not_substring_match() {
        // Critical correctness invariant: chain names that share a prefix
        // (`agent_foo` and `agent_foo_bar`) must not collide. A naive
        // substring match for `agent_foo` would wrongly hit the line
        // ending in `goto agent_foo_bar`.
        let listing = "\
    \t\tmeta skuid 4242 goto agent_foo # handle 11
    \t\tmeta skuid 4243 goto agent_foo_bar # handle 13
    ";
        let handles_foo = linux::parse_jump_rule_handles(listing, "agent_foo");
        assert_eq!(handles_foo, vec![11], "must not match agent_foo_bar");
        let handles_foo_bar = linux::parse_jump_rule_handles(listing, "agent_foo_bar");
        assert_eq!(handles_foo_bar, vec![13]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn parse_jump_rule_handles_collects_all_duplicates() {
        // If a prior install-and-no-remove path leaked stale jumps for the
        // same agent (the bug shape `install_agent_jump_rule_impl`'s
        // delete-then-add prevents going forward), the parser must surface
        // every handle so a remove call cleans them all out.
        let listing = "\
    \t\tmeta skuid 4242 goto agent_dup # handle 21
    \t\tmeta skuid 4242 goto agent_dup # handle 22
    \t\tmeta skuid 4242 goto agent_dup # handle 23
    ";
        let handles = linux::parse_jump_rule_handles(listing, "agent_dup");
        assert_eq!(handles, vec![21, 22, 23]);
    }
}
