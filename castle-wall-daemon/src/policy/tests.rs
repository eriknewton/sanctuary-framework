// Keep the test boundary visible to recursive production-source guards.
use super::*;

#[cfg(test)]
mod cases {
    use super::*;
    use crate::manifest::canonical_json::canonicalize_to_bytes;
    use crate::manifest::verify::{
        AgentOrigin, AllowlistManifest, ManifestRuleEntry, ManifestSignature, SignedManifest,
    };
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::collections::HashMap;

    // Fixture UIDs are above the test ceilings and below sentinel values, so
    // they exercise ordinary mapped principals without depending on the host.
    const TEST_AGENT_UID: u32 = 60_123;
    const TEST_GATE_UID: u32 = 60_124;

    fn rule(
        id: &str,
        match_clause: RuleMatch,
        scope: RuleScope,
        disposition: RuleDisposition,
    ) -> AllowlistRule {
        AllowlistRule {
            id: id.to_string(),
            schema_version: SCHEMA_VERSION_V1,
            created_at: "2026-05-05T00:00:00Z".to_string(),
            description: None,
            match_clause,
            scope,
            disposition,
            time_window: None,
            derived: None,
        }
    }

    fn snapshot(rules: Vec<AllowlistRule>) -> PolicySnapshot {
        PolicySnapshot {
            rules,
            manifest_signature_b64url: Some("test-sig".to_string()),
            fortress_id: "deadbeef".to_string(),
            confined_agent_uid: Some(503),
            confined_agent_uid_ceiling: Some(500),
            confined_gate_uid: None,
        }
    }

    fn req(host: Option<&str>, port: u16, proto: &str) -> EvaluationRequest {
        EvaluationRequest {
            agent_id: "agent-1".to_string(),
            agent_template: "claude-code".to_string(),
            dest_host: host.map(|h| h.to_string()),
            dest_ip: Some("203.0.113.10".to_string()),
            dest_port: port,
            dest_protocol: proto.to_string(),
            opaque: host.is_none(),
        }
    }

    #[test]
    fn rule_round_trips_through_json() {
        let r = AllowlistRule {
            id: "uuid-1".to_string(),
            schema_version: 1,
            created_at: "2026-05-04T00:00:00Z".to_string(),
            description: Some("anthropic api".to_string()),
            match_clause: RuleMatch {
                host: Some(vec!["api.anthropic.com".to_string()]),
                host_pattern: None,
                ip: None,
                cidr: None,
                port: Some(vec![443]),
                protocol: Some("tcp".to_string()),
            },
            scope: RuleScope::default(),
            disposition: RuleDisposition::Allow,
            time_window: None,
            derived: None,
        };
        let body = serde_json::to_value(&r).unwrap();
        assert_eq!(body["disposition"], json!("allow"));
        let back: AllowlistRule = serde_json::from_value(body).unwrap();
        assert_eq!(back, r);
    }

    // ---- RuleMatch ---------------------------------------------------------

    #[test]
    fn match_host_exact_case_insensitive() {
        let m = RuleMatch {
            host: Some(vec!["API.example.COM".to_string()]),
            host_pattern: None,
            ip: None,
            cidr: None,
            port: None,
            protocol: None,
        };
        assert!(m.matches(Some("api.example.com"), None, 443, "tcp"));
        assert!(m.matches(Some("API.EXAMPLE.COM"), None, 443, "tcp"));
        assert!(!m.matches(Some("other.example.com"), None, 443, "tcp"));
    }

    #[test]
    fn match_host_pattern_suffix_glob() {
        let m = RuleMatch {
            host: None,
            host_pattern: Some(".example.com".to_string()),
            ip: None,
            cidr: None,
            port: None,
            protocol: None,
        };
        assert!(m.matches(Some("api.example.com"), None, 443, "tcp"));
        assert!(m.matches(Some("a.b.c.example.com"), None, 443, "tcp"));
        // Apex does NOT match the leading-dot suffix glob.
        assert!(!m.matches(Some("example.com"), None, 443, "tcp"));
        // Different domain.
        assert!(!m.matches(Some("api.evil.com"), None, 443, "tcp"));
    }

    #[test]
    fn match_host_pattern_without_leading_dot_does_not_match() {
        // Defensive: pattern without leading dot is malformed and should
        // not match anything, so manifest typos can't accidentally allow.
        let m = RuleMatch {
            host: None,
            host_pattern: Some("example.com".to_string()),
            ip: None,
            cidr: None,
            port: None,
            protocol: None,
        };
        assert!(!m.matches(Some("api.example.com"), None, 443, "tcp"));
        assert!(!m.matches(Some("example.com"), None, 443, "tcp"));
    }

    #[test]
    fn match_host_axis_absent_is_unconstrained() {
        let m = RuleMatch {
            host: None,
            host_pattern: None,
            ip: None,
            cidr: None,
            port: Some(vec![443]),
            protocol: Some("tcp".to_string()),
        };
        assert!(m.matches(Some("anything.example.com"), None, 443, "tcp"));
        assert!(m.matches(None, None, 443, "tcp"));
    }

    #[test]
    fn match_host_constraint_with_no_dest_host_misses() {
        // Rule asks for a specific host but the attempt is raw-IP.
        let m = RuleMatch {
            host: Some(vec!["api.example.com".to_string()]),
            host_pattern: None,
            ip: None,
            cidr: None,
            port: None,
            protocol: None,
        };
        assert!(!m.matches(None, None, 443, "tcp"));
    }

    #[test]
    fn match_port_must_be_in_set() {
        let m = RuleMatch {
            host: None,
            host_pattern: None,
            ip: None,
            cidr: None,
            port: Some(vec![443, 8443]),
            protocol: None,
        };
        assert!(m.matches(Some("x"), None, 443, "tcp"));
        assert!(m.matches(Some("x"), None, 8443, "tcp"));
        assert!(!m.matches(Some("x"), None, 80, "tcp"));
    }

    #[test]
    fn match_protocol_case_insensitive() {
        let m = RuleMatch {
            host: None,
            host_pattern: None,
            ip: None,
            cidr: None,
            port: None,
            protocol: Some("TCP".to_string()),
        };
        assert!(m.matches(Some("x"), None, 443, "tcp"));
        assert!(m.matches(Some("x"), None, 443, "TCP"));
        assert!(!m.matches(Some("x"), None, 443, "udp"));
    }

    #[test]
    fn match_protocol_tcp_plus_udp_matches_either_transport() {
        // TS schema parity: the composer's derived DNS rule uses
        // protocol "tcp+udp"; it must match both transports (and nothing
        // else), never silently fail to fire.
        let m = RuleMatch {
            protocol: Some("tcp+udp".to_string()),
            ..Default::default()
        };
        assert!(m.matches(Some("x"), None, 53, "tcp"));
        assert!(m.matches(Some("x"), None, 53, "udp"));
        assert!(m.matches(Some("x"), None, 53, "UDP"));
        assert!(!m.matches(Some("x"), None, 53, "icmp"));
    }

    #[test]
    fn match_ip_axis_family_aware_exact() {
        let m = RuleMatch {
            ip: Some(vec!["127.0.0.1".to_string(), "::1".to_string()]),
            port: Some(vec![8741]),
            protocol: Some("tcp".to_string()),
            ..Default::default()
        };
        // dest_ip path.
        assert!(m.matches(None, Some("127.0.0.1"), 8741, "tcp"));
        assert!(m.matches(None, Some("0:0:0:0:0:0:0:1"), 8741, "tcp")); // ::1 normalized
                                                                        // dest_host carrying an IP literal also matches the ip axis.
        assert!(m.matches(Some("127.0.0.1"), None, 8741, "tcp"));
        // A non-loopback IP does NOT match (the key regression fix: an ip-only
        // rule is no longer "any host").
        assert!(!m.matches(None, Some("8.8.8.8"), 8741, "tcp"));
        // A hostname destination cannot satisfy an ip-only rule.
        assert!(!m.matches(Some("api.example.com"), None, 8741, "tcp"));
        // Wrong port misses.
        assert!(!m.matches(None, Some("127.0.0.1"), 80, "tcp"));
    }

    #[test]
    fn match_cidr_axis_family_aware_containment() {
        let m = RuleMatch {
            cidr: Some(vec!["10.0.0.0/8".to_string(), "::1/128".to_string()]),
            ..Default::default()
        };
        assert!(m.matches(None, Some("10.1.2.3"), 443, "tcp"));
        assert!(m.matches(None, Some("::1"), 443, "tcp"));
        // In-range v4 matches.
        assert!(m.matches(None, Some("10.0.0.1"), 443, "tcp"));
        // Outside the subnet.
        assert!(!m.matches(None, Some("11.0.0.1"), 443, "tcp"));
        // Family mismatch / outside v6 prefix never matches.
        assert!(!m.matches(None, Some("2001:db8::1"), 443, "tcp"));
    }

    #[test]
    fn match_destination_axes_compose_as_or() {
        // host OR ip: a flow matching EITHER axis matches.
        let m = RuleMatch {
            host: Some(vec!["api.example.com".to_string()]),
            ip: Some(vec!["203.0.113.7".to_string()]),
            ..Default::default()
        };
        assert!(m.matches(Some("api.example.com"), None, 443, "tcp"));
        assert!(m.matches(None, Some("203.0.113.7"), 443, "tcp"));
        assert!(!m.matches(Some("other.example.com"), Some("203.0.113.8"), 443, "tcp"));
    }

    // ---- RuleScope ---------------------------------------------------------

    #[test]
    fn scope_empty_applies_to_everyone() {
        let s = RuleScope::default();
        assert!(s.applies_to("any-agent", "any-template"));
    }

    #[test]
    fn scope_agent_id_constrains() {
        let s = RuleScope {
            agent_ids: vec!["agent-1".to_string()],
            template_ids: Vec::new(),
        };
        assert!(s.applies_to("agent-1", "any-template"));
        assert!(!s.applies_to("agent-2", "any-template"));
    }

    #[test]
    fn scope_template_id_constrains() {
        let s = RuleScope {
            agent_ids: Vec::new(),
            template_ids: vec!["claude-code".to_string()],
        };
        assert!(s.applies_to("any-agent", "claude-code"));
        assert!(!s.applies_to("any-agent", "other-template"));
    }

    #[test]
    fn scope_either_axis_satisfies_when_both_present() {
        let s = RuleScope {
            agent_ids: vec!["agent-1".to_string()],
            template_ids: vec!["claude-code".to_string()],
        };
        // agent_id hit
        assert!(s.applies_to("agent-1", "other"));
        // template hit
        assert!(s.applies_to("agent-other", "claude-code"));
        // neither
        assert!(!s.applies_to("agent-other", "other-template"));
    }

    #[test]
    fn confined_scope_validator_admits_only_the_agent_uid_form() {
        let allowed = rule(
            "uid-scope",
            RuleMatch::default(),
            RuleScope {
                agent_ids: vec![format!("uid-{TEST_AGENT_UID}")],
                template_ids: Vec::new(),
            },
            RuleDisposition::Allow,
        );
        assert!(validate_confined_agent_id_scopes(&[allowed], TEST_AGENT_UID).is_ok());

        let malformed = rule(
            "legacy-scope",
            RuleMatch::default(),
            RuleScope {
                agent_ids: vec![format!("agent-{TEST_AGENT_UID}")],
                template_ids: Vec::new(),
            },
            RuleDisposition::Allow,
        );
        let err = validate_confined_agent_id_scopes(&[malformed], TEST_AGENT_UID).unwrap_err();
        assert!(
            format!("{err}").contains("rule \"legacy-scope\"")
                && format!("{err}").contains("uid-<uid>")
        );

        let gate_uid = rule(
            "gate-scope",
            RuleMatch::default(),
            RuleScope {
                agent_ids: vec![format!("uid-{TEST_GATE_UID}")],
                template_ids: Vec::new(),
            },
            RuleDisposition::Allow,
        );
        let err = validate_confined_agent_id_scopes(&[gate_uid], TEST_AGENT_UID).unwrap_err();
        let expected = format!("uid-{TEST_AGENT_UID}");
        assert!(
            format!("{err}").contains("rule \"gate-scope\"")
                && format!("{err}").contains(&expected)
        );
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ConfinedAgentIdRefusalVectors {
        version: u32,
        cases: Vec<ConfinedAgentIdRefusalCase>,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ConfinedAgentIdRefusalCase {
        name: String,
        kind: String,
        rule_id: String,
        agent_id: String,
        admitted_uid: u32,
        expected: ConfinedAgentIdRefusalExpected,
    }

    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ConfinedAgentIdRefusalExpected {
        shared: String,
    }

    const EXPECTED_REFUSAL_CASE_IDS: &[&str] = &[
        "malformed_id",
        "wrong_uid",
        "malformed_quote_rule_and_agent_id",
        "malformed_backslash_rule_and_agent_id",
        "wrong_uid_quote_rule_id",
        "wrong_uid_backslash_rule_id",
        "long_rule_and_agent_id",
        "wrong_uid_long_rule_id",
        "rlo_id",
        "zero_width_space_id",
        "line_separator_id",
        "del_id",
        "nul_id",
        "astral_id",
        "long_escaped_id_truncates_after_escape",
    ];

    #[test]
    fn confined_scope_refusals_match_the_shared_message_vector_set() {
        let vectors: ConfinedAgentIdRefusalVectors = serde_json::from_str(include_str!(
            "../../test-vectors/confined-agent-id-refusals-v1.json"
        ))
        .unwrap();

        assert_eq!(vectors.version, 1);
        let case_ids: Vec<&str> = vectors
            .cases
            .iter()
            .map(|case| case.name.as_str())
            .collect();
        assert_eq!(case_ids, EXPECTED_REFUSAL_CASE_IDS);
        for case in vectors.cases {
            let rule = rule(
                &case.rule_id,
                RuleMatch::default(),
                RuleScope {
                    agent_ids: vec![case.agent_id.clone()],
                    template_ids: Vec::new(),
                },
                RuleDisposition::Allow,
            );
            let error = validate_confined_agent_id_scopes(&[rule], case.admitted_uid)
                .expect_err("the vector case must refuse");
            match (case.kind.as_str(), &error) {
                ("malformed", ConfinedAgentScopeError::MalformedAgentScope { .. })
                | ("wrong_uid", ConfinedAgentScopeError::AgentScopeOutsideAdmission { .. }) => {}
                (other, error) => panic!(
                    "{} classified as {error:?}, not expected kind {other}",
                    case.name
                ),
            }
            assert_eq!(error.to_string(), case.expected.shared, "{}", case.name);
        }
    }

    #[test]
    fn confined_scope_validator_keeps_the_derived_distress_exemption_narrow() {
        let derived = habeas_local_rule();
        let forged = rule(
            crate::habeas::HABEAS_LOCAL_RULE_ID,
            RuleMatch::default(),
            RuleScope {
                agent_ids: vec!["sanctuary:habeas-distress-emitter".to_string()],
                template_ids: Vec::new(),
            },
            RuleDisposition::Allow,
        );

        assert!(validate_confined_agent_id_scopes(&[derived], TEST_AGENT_UID).is_ok());
        assert!(validate_confined_agent_id_scopes(&[forged], TEST_AGENT_UID).is_err());
    }

    // ---- PolicySnapshot::evaluate -----------------------------------------

    #[test]
    fn empty_snapshot_default_denies() {
        let snap = snapshot(Vec::new());
        let v = snap.evaluate(&req(Some("api.anthropic.com"), 443, "tcp"));
        assert_eq!(
            v,
            Verdict::Deny {
                reason: DeniedReason::DefaultDeny
            }
        );
    }

    #[test]
    fn unmatched_request_default_denies() {
        let snap = snapshot(vec![rule(
            "r1",
            RuleMatch {
                host: Some(vec!["api.anthropic.com".to_string()]),
                host_pattern: None,
                ip: None,
                cidr: None,
                port: Some(vec![443]),
                protocol: Some("tcp".to_string()),
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        )]);
        let v = snap.evaluate(&req(Some("api.unknown-host.com"), 443, "tcp"));
        assert_eq!(
            v,
            Verdict::Deny {
                reason: DeniedReason::DefaultDeny
            }
        );
    }

    #[test]
    fn matched_allow_rule_returns_allow_with_rule_id() {
        let snap = snapshot(vec![rule(
            "r-allow",
            RuleMatch {
                host: Some(vec!["api.anthropic.com".to_string()]),
                host_pattern: None,
                ip: None,
                cidr: None,
                port: Some(vec![443]),
                protocol: Some("tcp".to_string()),
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        )]);
        let v = snap.evaluate(&req(Some("api.anthropic.com"), 443, "tcp"));
        assert_eq!(
            v,
            Verdict::Allow {
                rule_id: "r-allow".to_string()
            }
        );
    }

    #[test]
    fn matched_deny_rule_returns_explicit_rule() {
        let snap = snapshot(vec![rule(
            "r-deny",
            RuleMatch {
                host: Some(vec!["pastebin.com".to_string()]),
                host_pattern: None,
                ip: None,
                cidr: None,
                port: None,
                protocol: None,
            },
            RuleScope::default(),
            RuleDisposition::Deny,
        )]);
        let v = snap.evaluate(&req(Some("pastebin.com"), 443, "tcp"));
        assert_eq!(
            v,
            Verdict::Deny {
                reason: DeniedReason::ExplicitRule {
                    rule_id: "r-deny".to_string()
                }
            }
        );
    }

    #[test]
    fn matched_prompt_rule_returns_prompt_required() {
        let snap = snapshot(vec![rule(
            "r-prompt",
            RuleMatch {
                host_pattern: Some(".example.com".to_string()),
                ip: None,
                cidr: None,
                host: None,
                port: None,
                protocol: None,
            },
            RuleScope::default(),
            RuleDisposition::Prompt,
        )]);
        let v = snap.evaluate(&req(Some("api.example.com"), 443, "tcp"));
        assert_eq!(
            v,
            Verdict::PromptRequired {
                rule_id: "r-prompt".to_string()
            }
        );
    }

    #[test]
    fn first_match_wins_in_rule_order() {
        let snap = snapshot(vec![
            rule(
                "r-deny-first",
                RuleMatch {
                    host: Some(vec!["api.anthropic.com".to_string()]),
                    host_pattern: None,
                    ip: None,
                    cidr: None,
                    port: None,
                    protocol: None,
                },
                RuleScope::default(),
                RuleDisposition::Deny,
            ),
            rule(
                "r-allow-second",
                RuleMatch {
                    host: Some(vec!["api.anthropic.com".to_string()]),
                    host_pattern: None,
                    ip: None,
                    cidr: None,
                    port: Some(vec![443]),
                    protocol: Some("tcp".to_string()),
                },
                RuleScope::default(),
                RuleDisposition::Allow,
            ),
        ]);
        let v = snap.evaluate(&req(Some("api.anthropic.com"), 443, "tcp"));
        assert_eq!(
            v,
            Verdict::Deny {
                reason: DeniedReason::ExplicitRule {
                    rule_id: "r-deny-first".to_string()
                }
            }
        );
    }

    #[test]
    fn scope_filter_skips_non_applicable_rules() {
        let snap = snapshot(vec![rule(
            "r-other-agent",
            RuleMatch {
                host: Some(vec!["api.anthropic.com".to_string()]),
                host_pattern: None,
                ip: None,
                cidr: None,
                port: None,
                protocol: None,
            },
            RuleScope {
                agent_ids: vec!["agent-other".to_string()],
                template_ids: Vec::new(),
            },
            RuleDisposition::Allow,
        )]);
        let v = snap.evaluate(&req(Some("api.anthropic.com"), 443, "tcp"));
        // Rule scoped to a different agent; this attempt sees default-deny.
        assert_eq!(
            v,
            Verdict::Deny {
                reason: DeniedReason::DefaultDeny
            }
        );
    }

    // ---- PolicySnapshot::from_loaded_manifest ------------------------------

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

    /// The genuine derived habeas local rule. Every composed manifest must
    /// carry exactly one (the always-on-lane gate), so happy-path snapshot
    /// fixtures include it.
    fn habeas_local_rule() -> AllowlistRule {
        rule(
            crate::habeas::HABEAS_LOCAL_RULE_ID,
            RuleMatch {
                ip: Some(vec!["127.0.0.1".to_string(), "::1".to_string()]),
                port: Some(vec![crate::habeas::HABEAS_DISTRESS_PORT]),
                protocol: Some("tcp".to_string()),
                ..Default::default()
            },
            RuleScope {
                agent_ids: vec!["sanctuary:habeas-distress-emitter".to_string()],
                template_ids: Vec::new(),
            },
            RuleDisposition::Allow,
        )
    }

    fn synthetic_loaded(rules_for_files: Vec<(String, AllowlistRule)>) -> LoadedManifest {
        let entries: Vec<ManifestRuleEntry> = rules_for_files
            .iter()
            .map(|(file, rule)| {
                let bytes = serde_json::to_vec(rule).unwrap();
                ManifestRuleEntry {
                    rule_id: rule.id.clone(),
                    file: file.clone(),
                    sha256: sha256_hex(&bytes),
                }
            })
            .collect();
        let manifest = AllowlistManifest {
            schema_version: SCHEMA_VERSION_V1,
            fortress_id: "deadbeef".to_string(),
            issued_at: "2026-05-05T00:00:00Z".to_string(),
            generation: 1,
            agent_origin: None,
            operator_baseline: None,
            rules: entries,
        };
        let mut rule_files: HashMap<String, Vec<u8>> = HashMap::new();
        for (file, rule) in rules_for_files {
            let bytes = serde_json::to_vec(&rule).unwrap();
            rule_files.insert(file, bytes);
        }
        LoadedManifest {
            signed: SignedManifest {
                manifest,
                signature: ManifestSignature {
                    signature_scheme: "ed25519-v1".to_string(),
                    signing_key_id: "test".to_string(),
                    signature_b64url: "AAAA".to_string(),
                },
            },
            rule_files,
            manifest_signature_b64url: "AAAA".to_string(),
            rule_count: 0,
        }
    }

    #[test]
    fn snapshot_from_loaded_manifest_happy_path() {
        let r1 = rule(
            "uuid-1",
            RuleMatch {
                ip: Some(vec!["203.0.113.10".to_string()]),
                port: Some(vec![443]),
                protocol: Some("tcp".to_string()),
                ..Default::default()
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        );
        let loaded = synthetic_loaded(vec![
            ("rule-0.json".to_string(), r1.clone()),
            ("rule-habeas.json".to_string(), habeas_local_rule()),
        ]);
        let snap = PolicySnapshot::from_loaded_manifest(&loaded).expect("snapshot");
        assert_eq!(snap.rules.len(), 2);
        assert_eq!(snap.rules[0], r1);
        assert_eq!(snap.fortress_id, "deadbeef");
        assert_eq!(snap.confined_agent_uid, None);
    }

    #[test]
    fn snapshot_records_uid_mode_agent_origin_for_linux_audit_subjects() {
        let r1 = rule(
            "uuid-1",
            RuleMatch {
                ip: Some(vec!["203.0.113.10".to_string()]),
                port: Some(vec![443]),
                protocol: Some("tcp".to_string()),
                ..Default::default()
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        );
        let mut loaded = synthetic_loaded(vec![
            ("rule-0.json".to_string(), r1),
            ("rule-habeas.json".to_string(), habeas_local_rule()),
        ]);
        loaded.signed.manifest.agent_origin = Some(AgentOrigin {
            mode: "uid".to_string(),
            egress_helper_signing_id: None,
            egress_helper_team_id: None,
            agent_runtime_port_range: None,
            agent_uid: Some(503),
            gate_uid: Some(504),
            system_uid_allow_ceiling: 500,
        });

        let snap = PolicySnapshot::from_loaded_manifest(&loaded).expect("snapshot");

        assert_eq!(snap.confined_agent_uid, Some(503));
    }

    /// A `uid`-mode origin the caller can vary one field of at a time.
    fn uid_origin(agent_uid: Option<u32>, gate_uid: Option<u32>, ceiling: u32) -> AgentOrigin {
        AgentOrigin {
            mode: "uid".to_string(),
            egress_helper_signing_id: None,
            egress_helper_team_id: None,
            agent_runtime_port_range: None,
            agent_uid,
            gate_uid,
            system_uid_allow_ceiling: ceiling,
        }
    }

    fn loaded_with_origin(origin: Option<AgentOrigin>) -> LoadedManifest {
        let r1 = rule(
            "uuid-1",
            RuleMatch {
                ip: Some(vec!["203.0.113.10".to_string()]),
                port: Some(vec![443]),
                protocol: Some("tcp".to_string()),
                ..Default::default()
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        );
        let mut loaded = synthetic_loaded(vec![
            ("rule-0.json".to_string(), r1),
            ("rule-habeas.json".to_string(), habeas_local_rule()),
        ]);
        loaded.signed.manifest.agent_origin = origin;
        loaded
    }

    /// An overflow-uid source pointing at a fixture file, REQUIRED, so the three
    /// refusals are exercised on any host.
    fn fixture_overflow_source(dir: &std::path::Path, contents: &str) -> HostOverflowUidSource {
        let path = dir.join("overflowuid");
        std::fs::write(&path, contents).expect("write fixture");
        HostOverflowUidSource {
            path,
            required: true,
        }
    }

    #[test]
    fn preflight_admits_a_manifest_whose_uids_this_host_will_admit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let source = fixture_overflow_source(dir.path(), "65534\n");
        for (agent, gate) in [
            (1u32, None),
            (65533, None),
            (65535, Some(100_000)),
            (100_000, Some(65535)),
        ] {
            let loaded = loaded_with_origin(Some(uid_origin(Some(agent), gate, 1)));
            assert_eq!(
                preflight_loaded_manifest(&loaded, &source),
                PreflightOutcome::Admits {
                    agent_uid: agent,
                    gate_uid: gate
                },
                "agent {agent} gate {gate:?} must preflight clean"
            );
        }
    }

    #[test]
    fn preflight_refuses_each_unattestable_uid_and_names_the_remediation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let source = fixture_overflow_source(dir.path(), "65534\n");
        for refused in [0u32, 65534, u32::MAX] {
            for loaded in [
                loaded_with_origin(Some(uid_origin(Some(refused), None, 1))),
                loaded_with_origin(Some(uid_origin(Some(60123), Some(refused), 1))),
            ] {
                let outcome = preflight_loaded_manifest(&loaded, &source);
                match &outcome {
                    PreflightOutcome::Refused { detail } => {
                        // The verb's whole purpose is to be actionable BEFORE the binary
                        // is replaced, so the remediation must be in the text itself.
                        assert!(
                            detail.contains(
                                "Reissue the manifest with a valid uid through the publisher"
                            ),
                            "no remediation named for {refused}: {detail}"
                        );
                    }
                    other => panic!("uid {refused} must be refused, got {other:?}"),
                }
                assert!(!outcome.is_ok(), "a refusal must exit non-zero");
                assert!(!outcome.message().is_empty());
            }
        }
    }

    #[test]
    fn preflight_fails_closed_when_the_host_overflow_value_is_unreadable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let loaded = loaded_with_origin(Some(uid_origin(Some(60123), Some(60124), 1)));
        let missing = HostOverflowUidSource {
            path: dir.path().join("does-not-exist"),
            required: true,
        };
        assert!(!preflight_loaded_manifest(&loaded, &missing).is_ok());
    }

    #[test]
    fn preflight_reports_nothing_confined_rather_than_a_refusal() {
        // No uid-mode descriptor is a legitimate posture, not a failure, so the verb
        // exits ZERO and says so. Reporting it as a refusal would make an upgrade
        // script abort on a perfectly deployable manifest.
        let dir = tempfile::tempdir().expect("tempdir");
        let source = fixture_overflow_source(dir.path(), "65534\n");
        let outcome = preflight_loaded_manifest(&loaded_with_origin(None), &source);
        assert_eq!(outcome, PreflightOutcome::NothingConfined);
        assert!(outcome.is_ok());
        assert!(outcome.message().contains("no uid-mode confinement"));
    }

    #[test]
    fn preflight_reaches_no_lock_and_no_kernel_path() {
        // The verb must be safe to run WHILE the daemon is up, which is exactly when an
        // operator needs its answer. That property is structural: this test reads the
        // source of the two preflight functions and asserts they name no lock and no
        // nftables path. A future edit that reached for either would have to change
        // this assertion, which is the point.
        let source = include_str!("../policy.rs");
        let start = source
            .find("pub fn preflight_manifest(")
            .expect("the verb is defined in this file");
        let end = source[start..]
            .find("/// Validate a parsed rule's match axes")
            .map(|offset| start + offset)
            .expect("the verb's region ends before the rule-axis validator");
        let region = &source[start..end];
        for forbidden in [
            "runtime_lock",
            "HostRuntimeLock",
            "host_lock_path",
            "nftables",
            "install_deny_all",
            "run_nft",
        ] {
            assert!(
                !region.contains(forbidden),
                "the preflight verb must not reach {forbidden}: it has to run while the \
                 daemon holds the host lock, and it must not perturb kernel state"
            );
        }
        // And it does read the two things it is supposed to read.
        assert!(region.contains("load_signed_manifest_from_disk"));
        assert!(region.contains("confined_agent_uid_with_overflow_source"));
    }

    #[test]
    fn admission_refuses_the_three_unattestable_uids_per_field() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A trailing newline is the REAL procfs form; an untrimmed parse would fail
        // on a perfectly healthy host.
        let source = fixture_overflow_source(dir.path(), "65534\n");

        // Accepted: every mapped uid on either side of the overflow value, and the
        // boundary at the ceiling itself.
        for (agent, gate) in [
            (1u32, None),
            (65533, None),
            (65535, Some(100_000)),
            (100_000, Some(65535)),
        ] {
            let loaded = loaded_with_origin(Some(uid_origin(Some(agent), gate, 1)));
            let admitted = confined_agent_uid_with_overflow_source(&loaded, &source)
                .unwrap_or_else(|e| panic!("agent {agent} gate {gate:?} must be admitted: {e}"))
                .expect("uid mode admits");
            assert_eq!(admitted.agent_uid, agent);
            assert_eq!(admitted.gate_uid, gate);
        }

        // Refused, per field: 0, the HOST's configured overflow uid, the sentinel.
        // (0 is already refused by the root floor; asserted here so the per-field
        // matrix is complete.)
        for refused in [0u32, 65534, u32::MAX] {
            let agent_case = loaded_with_origin(Some(uid_origin(Some(refused), None, 1)));
            assert!(
                confined_agent_uid_with_overflow_source(&agent_case, &source).is_err(),
                "agent_uid {refused} must be refused"
            );
            let gate_case = loaded_with_origin(Some(uid_origin(Some(60123), Some(refused), 1)));
            assert!(
                confined_agent_uid_with_overflow_source(&gate_case, &source).is_err(),
                "gate_uid {refused} must be refused"
            );
        }

        // The refusal names the remediation, because an operator meeting it has an
        // already-signed manifest that has stopped loading.
        let err = confined_agent_uid_with_overflow_source(
            &loaded_with_origin(Some(uid_origin(Some(65534), None, 1))),
            &source,
        )
        .expect_err("refused");
        let text = format!("{err}");
        assert!(text.contains("Reissue"), "no remediation named: {text}");
    }

    #[test]
    fn admission_reads_the_hosts_own_overflow_value_never_a_constant() {
        let dir = tempfile::tempdir().expect("tempdir");
        // A host configured with kernel.overflowuid=65533 keeps a MAPPED 65534
        // admitted, which is why the daemon never hard-codes 65534.
        let source = fixture_overflow_source(dir.path(), "65533\n");
        assert!(confined_agent_uid_with_overflow_source(
            &loaded_with_origin(Some(uid_origin(Some(65533), None, 1))),
            &source
        )
        .is_err());
        assert!(confined_agent_uid_with_overflow_source(
            &loaded_with_origin(Some(uid_origin(Some(65534), None, 1))),
            &source
        )
        .is_ok());
    }

    #[test]
    fn admission_fails_closed_when_the_overflow_sysctl_is_unusable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let loaded = loaded_with_origin(Some(uid_origin(Some(60123), Some(60124), 1)));
        for contents in ["", "   \n", "not-a-number\n"] {
            let source = fixture_overflow_source(dir.path(), contents);
            assert!(
                confined_agent_uid_with_overflow_source(&loaded, &source).is_err(),
                "an unusable sysctl value {contents:?} must refuse the manifest"
            );
        }
        // A MISSING file is the container case, and it refuses too: an unknown
        // credential-collision value is never turned into an admission.
        let missing = HostOverflowUidSource {
            path: dir.path().join("does-not-exist"),
            required: true,
        };
        assert!(confined_agent_uid_with_overflow_source(&loaded, &missing).is_err());
    }

    #[test]
    fn the_fs_overflowuid_is_never_the_one_admission_reads() {
        // A host may configure kernel.overflowuid and fs.overflowuid to different
        // values. Reading the fs one would refuse the wrong uid and admit the real
        // credential-collision value.
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("fs_overflowuid"), "60000\n").expect("write");
        let source = fixture_overflow_source(dir.path(), "65534\n");
        assert!(confined_agent_uid_with_overflow_source(
            &loaded_with_origin(Some(uid_origin(Some(60000), None, 1))),
            &source
        )
        .is_ok());
        assert!(crate::safety_net_uid::OVERFLOW_UID_SYSCTL_PATH.contains("/kernel/"));
    }

    #[test]
    fn snapshot_threads_the_whole_admitted_set() {
        // WHOLE-SET parity: the agent uid, the ceiling and the gate uid are set
        // together or not at all. A snapshot carrying the agent uid while dropping
        // the gate uid would let the safety net deny half the confined identity.
        let loaded = loaded_with_origin(Some(uid_origin(Some(60123), Some(60124), 500)));
        let snap = PolicySnapshot::from_loaded_manifest(&loaded).expect("snapshot");
        assert_eq!(snap.confined_agent_uid, Some(60123));
        assert_eq!(snap.confined_agent_uid_ceiling, Some(500));
        assert_eq!(snap.confined_gate_uid, Some(60124));

        // No gate named: the agent half is still whole, and the gate is `None`
        // because the manifest named none, never because one was dropped.
        let no_gate = loaded_with_origin(Some(uid_origin(Some(60123), None, 500)));
        let snap = PolicySnapshot::from_loaded_manifest(&no_gate).expect("snapshot");
        assert_eq!(snap.confined_agent_uid, Some(60123));
        assert_eq!(snap.confined_gate_uid, None);

        // No uid-mode origin at all: every member of the set is absent together.
        let none = loaded_with_origin(None);
        let snap = PolicySnapshot::from_loaded_manifest(&none).expect("snapshot");
        assert_eq!(snap.confined_agent_uid, None);
        assert_eq!(snap.confined_agent_uid_ceiling, None);
        assert_eq!(snap.confined_gate_uid, None);
    }

    #[test]
    fn snapshot_refuses_uid_mode_agent_origin_below_system_uid_ceiling() {
        // Section-5 admission polarity. This case USED to build a live snapshot
        // with `confined_agent_uid == None`: a policy in force over a
        // `policy accept` base with nothing confined, which reads as a healthy
        // wall while confining nobody. A manifest that DECLARES uid-mode
        // confinement and cannot deliver it must fail the snapshot closed, so the
        // caller keeps the prior good policy.
        let loaded = loaded_with_origin(Some(uid_origin(Some(65), None, 500)));
        let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
        assert!(
            matches!(err, PolicySnapshotError::AgentOriginUnusable { .. }),
            "a uid below the declared ceiling must REFUSE the snapshot, got: {err:?}"
        );
    }

    #[test]
    fn snapshot_refuses_uid_mode_agent_origin_with_no_agent_uid() {
        let loaded = loaded_with_origin(Some(uid_origin(None, None, 500)));
        let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
        assert!(matches!(
            err,
            PolicySnapshotError::AgentOriginUnusable { .. }
        ));
    }

    #[test]
    fn snapshot_refuses_an_invalid_or_colliding_gate_uid_instead_of_unconfining_the_agent() {
        // The gate uid used to zero the WHOLE agent uid, unconfining the FIRST
        // principal because of the SECOND's defect. Both shapes now refuse.
        for gate_uid in [Some(65), Some(0), Some(503)] {
            let loaded = loaded_with_origin(Some(uid_origin(Some(503), gate_uid, 500)));
            let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
            assert!(
                matches!(err, PolicySnapshotError::AgentOriginUnusable { .. }),
                "gate_uid {gate_uid:?} must refuse the snapshot, got: {err:?}"
            );
        }
    }

    #[test]
    fn snapshot_still_builds_with_no_agent_origin_or_a_non_uid_mode() {
        // What refusal does NOT do: an ABSENT `agent_origin`, or a mode this
        // daemon does not implement, is the legitimate unwrapped posture — a
        // first boot with nothing confined. It must still yield a live snapshot,
        // or an ordinary host could not put a policy into force at all.
        let snap = PolicySnapshot::from_loaded_manifest(&loaded_with_origin(None))
            .expect("an absent agent_origin is the unwrapped posture, not a refusal");
        assert_eq!(snap.confined_agent_uid, None);
        assert_eq!(snap.confined_agent_uid_ceiling, None);

        let mut other_mode = uid_origin(Some(503), None, 500);
        other_mode.mode = "signing_id".to_string();
        let snap = PolicySnapshot::from_loaded_manifest(&loaded_with_origin(Some(other_mode)))
            .expect("a non-uid mode is not a uid-confinement claim");
        assert_eq!(snap.confined_agent_uid, None);
    }

    #[test]
    fn an_admitted_uid_carries_the_ceiling_it_cleared() {
        // The uid and the floor that made it legitimate travel together, so an
        // emission site cannot pick up the uid while dropping the ceiling.
        let loaded = loaded_with_origin(Some(uid_origin(Some(503), Some(504), 500)));
        let snap = PolicySnapshot::from_loaded_manifest(&loaded).expect("snapshot");
        assert_eq!(snap.confined_agent_uid, Some(503));
        assert_eq!(snap.confined_agent_uid_ceiling, Some(500));
    }

    #[test]
    fn snapshot_accepts_agent_ids_that_used_to_sanitize_collide() {
        let r1 = rule(
            "uuid-slash",
            RuleMatch {
                host: None,
                host_pattern: None,
                ip: Some(vec!["203.0.113.10".to_string()]),
                cidr: None,
                port: Some(vec![443]),
                protocol: Some("tcp".to_string()),
            },
            RuleScope {
                agent_ids: vec!["agent/a".to_string()],
                template_ids: Vec::new(),
            },
            RuleDisposition::Allow,
        );
        let r2 = rule(
            "uuid-underscore",
            RuleMatch {
                host: None,
                host_pattern: None,
                ip: Some(vec!["203.0.113.11".to_string()]),
                cidr: None,
                port: Some(vec![8443]),
                protocol: Some("tcp".to_string()),
            },
            RuleScope {
                agent_ids: vec!["agent_a".to_string()],
                template_ids: Vec::new(),
            },
            RuleDisposition::Deny,
        );
        let loaded = synthetic_loaded(vec![
            ("rule-0.json".to_string(), r1.clone()),
            ("rule-1.json".to_string(), r2.clone()),
            ("rule-habeas.json".to_string(), habeas_local_rule()),
        ]);

        let snap = PolicySnapshot::from_loaded_manifest(&loaded).expect("snapshot");

        assert_eq!(snap.rules, vec![r1, r2, habeas_local_rule()]);
    }

    #[test]
    fn snapshot_rejects_rule_id_mismatch() {
        let r = rule(
            "uuid-real",
            RuleMatch {
                host: None,
                host_pattern: None,
                ip: None,
                cidr: None,
                port: None,
                protocol: None,
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        );
        // Build a LoadedManifest where the manifest entry's rule_id does
        // NOT match the rule body's id.
        let bytes = serde_json::to_vec(&r).unwrap();
        let entry = ManifestRuleEntry {
            rule_id: "uuid-claimed".to_string(),
            file: "rule-0.json".to_string(),
            sha256: sha256_hex(&bytes),
        };
        let manifest = AllowlistManifest {
            schema_version: SCHEMA_VERSION_V1,
            fortress_id: "deadbeef".to_string(),
            issued_at: "2026-05-05T00:00:00Z".to_string(),
            generation: 1,
            agent_origin: None,
            operator_baseline: None,
            rules: vec![entry],
        };
        let mut rule_files = HashMap::new();
        rule_files.insert("rule-0.json".to_string(), bytes);
        let loaded = LoadedManifest {
            signed: SignedManifest {
                manifest,
                signature: ManifestSignature {
                    signature_scheme: "ed25519-v1".to_string(),
                    signing_key_id: "test".to_string(),
                    signature_b64url: "AAAA".to_string(),
                },
            },
            rule_files,
            manifest_signature_b64url: "AAAA".to_string(),
            rule_count: 0,
        };
        let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
        assert!(matches!(err, PolicySnapshotError::RuleIdMismatch { .. }));
    }

    #[test]
    fn snapshot_rejects_unsupported_schema_version() {
        let mut r = rule(
            "uuid-1",
            RuleMatch {
                host: None,
                host_pattern: None,
                ip: None,
                cidr: None,
                port: None,
                protocol: None,
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        );
        r.schema_version = 99;
        let loaded = synthetic_loaded(vec![("rule-0.json".to_string(), r)]);
        let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
        assert!(matches!(
            err,
            PolicySnapshotError::UnsupportedSchemaVersion { .. }
        ));
    }

    #[test]
    fn snapshot_rejects_unparseable_rule_file() {
        let r = rule(
            "uuid-1",
            RuleMatch {
                host: None,
                host_pattern: None,
                ip: None,
                cidr: None,
                port: None,
                protocol: None,
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        );
        // Corrupt the rule_files entry so JSON parse fails.
        let entry = ManifestRuleEntry {
            rule_id: "uuid-1".to_string(),
            file: "rule-0.json".to_string(),
            sha256: sha256_hex(&serde_json::to_vec(&r).unwrap()),
        };
        let manifest = AllowlistManifest {
            schema_version: SCHEMA_VERSION_V1,
            fortress_id: "deadbeef".to_string(),
            issued_at: "2026-05-05T00:00:00Z".to_string(),
            generation: 1,
            agent_origin: None,
            operator_baseline: None,
            rules: vec![entry],
        };
        let mut rule_files = HashMap::new();
        rule_files.insert("rule-0.json".to_string(), b"not-valid-json".to_vec());
        let loaded = LoadedManifest {
            signed: SignedManifest {
                manifest,
                signature: ManifestSignature {
                    signature_scheme: "ed25519-v1".to_string(),
                    signing_key_id: "test".to_string(),
                    signature_b64url: "AAAA".to_string(),
                },
            },
            rule_files,
            manifest_signature_b64url: "AAAA".to_string(),
            rule_count: 0,
        };
        let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
        assert!(matches!(err, PolicySnapshotError::RuleParse { .. }));
    }

    // ---- codex round-4 HIGH: malformed ip/cidr fail closed -----------------

    fn loaded_with_single_match(match_clause: RuleMatch) -> LoadedManifest {
        synthetic_loaded(vec![
            (
                "rule-0.json".to_string(),
                // Allow disposition: these tests target axis validation, which
                // runs BEFORE the habeas conflict gate; an allow rule cannot
                // trip the gate's deny/prompt loopback-shadow scan.
                rule(
                    "uuid-1",
                    match_clause,
                    RuleScope::default(),
                    RuleDisposition::Allow,
                ),
            ),
            ("rule-habeas.json".to_string(), habeas_local_rule()),
        ])
    }

    #[test]
    fn snapshot_rejects_malformed_ip_entries() {
        for bad in ["999.0.0.1", "not-an-ip", "::g", "127.0.0.1/8", ""] {
            let loaded = loaded_with_single_match(RuleMatch {
                ip: Some(vec![bad.to_string()]),
                ..Default::default()
            });
            let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
            assert!(
                matches!(
                    err,
                    PolicySnapshotError::InvalidMatchAxis {
                        axis: "match.ip",
                        ..
                    }
                ),
                "ip entry {bad:?} must be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn snapshot_rejects_malformed_cidr_entries() {
        for bad in [
            "10.0.0.0",     // missing prefix
            "10.0.0.0/33",  // v4 prefix out of range
            "::1/129",      // v6 prefix out of range
            "10.0.0.0/abc", // non-numeric prefix
            "10.0.0.0/-1",  // negative prefix
            "10.0.0.0/",    // empty prefix
            "999.0.0.0/8",  // malformed base
            "evil.com/8",   // hostname base
        ] {
            let loaded = loaded_with_single_match(RuleMatch {
                cidr: Some(vec![bad.to_string()]),
                ..Default::default()
            });
            let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
            assert!(
                matches!(
                    err,
                    PolicySnapshotError::InvalidMatchAxis {
                        axis: "match.cidr",
                        ..
                    }
                ),
                "cidr entry {bad:?} must be rejected, got: {err}"
            );
        }
    }

    #[test]
    fn snapshot_accepts_wellformed_ip_and_cidr() {
        let loaded = loaded_with_single_match(RuleMatch {
            ip: Some(vec!["192.0.2.1".to_string(), "2001:db8::1".to_string()]),
            cidr: Some(vec!["10.0.0.0/8".to_string(), "::1/128".to_string()]),
            ..Default::default()
        });
        PolicySnapshot::from_loaded_manifest(&loaded).expect("well-formed axes accepted");
    }

    #[test]
    fn snapshot_refuses_prompt_disposition_at_admission() {
        // CF1 fault injection: a `prompt` rule must be REFUSED at snapshot-build
        // time, never admitted and silently served as Drop. The Linux L2 path
        // has no operator-decision round trip, so downgrading prompt to deny (or
        // a no-op) would enforce a verdict the operator never signed. Contract:
        // Linux_Enforcement_Sprint_Architecture, prompt-admission clause.
        let loaded = synthetic_loaded(vec![
            (
                "rule-0.json".to_string(),
                rule(
                    "uuid-1",
                    RuleMatch {
                        ip: Some(vec!["192.0.2.1".to_string()]),
                        ..Default::default()
                    },
                    RuleScope::default(),
                    RuleDisposition::Prompt,
                ),
            ),
            ("rule-habeas.json".to_string(), habeas_local_rule()),
        ]);
        let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
        assert!(
            matches!(
                err,
                PolicySnapshotError::UnsupportedDisposition { ref rule_id }
                    if rule_id == "uuid-1"
            ),
            "a prompt rule must be refused with UnsupportedDisposition, got: {err}"
        );
    }

    #[test]
    fn snapshot_refuses_unattributed_host_and_template_axes() {
        for match_clause in [
            RuleMatch {
                host: Some(vec!["api.example.com".to_string()]),
                ..Default::default()
            },
            RuleMatch {
                host_pattern: Some(".example.com".to_string()),
                ..Default::default()
            },
        ] {
            let err = PolicySnapshot::from_loaded_manifest(&loaded_with_single_match(match_clause))
                .unwrap_err();
            assert!(matches!(
                err,
                PolicySnapshotError::UnenforceableRuleAxis { .. }
            ));
        }

        let mut scoped = rule(
            "uuid-1",
            RuleMatch {
                ip: Some(vec!["192.0.2.1".to_string()]),
                ..Default::default()
            },
            RuleScope {
                template_ids: vec!["browser".to_string()],
                ..Default::default()
            },
            RuleDisposition::Allow,
        );
        scoped.created_at = "2026-05-05T00:00:00Z".to_string();
        let loaded = synthetic_loaded(vec![
            ("rule-0.json".to_string(), scoped),
            ("rule-habeas.json".to_string(), habeas_local_rule()),
        ]);
        assert!(matches!(
            PolicySnapshot::from_loaded_manifest(&loaded),
            Err(PolicySnapshotError::UnenforceableRuleAxis { .. })
        ));
    }

    #[test]
    fn snapshot_refuses_missing_destinations_and_noncanonical_protocols() {
        assert!(matches!(
            PolicySnapshot::from_loaded_manifest(&loaded_with_single_match(RuleMatch::default())),
            Err(PolicySnapshotError::InvalidMatchAxis { axis: "match", .. })
        ));
        for protocol in ["TCP", "icmp", "tcp; drop", ""] {
            let loaded = loaded_with_single_match(RuleMatch {
                ip: Some(vec!["192.0.2.1".to_string()]),
                protocol: Some(protocol.to_string()),
                ..Default::default()
            });
            assert!(matches!(
                PolicySnapshot::from_loaded_manifest(&loaded),
                Err(PolicySnapshotError::InvalidMatchAxis {
                    axis: "match.protocol",
                    ..
                })
            ));
        }
    }

    // ---- codex round-4 MEDIUM: unmodeled / unenforceable axes fail closed --

    #[test]
    fn snapshot_rejects_rule_with_time_window() {
        // The daemon cannot enforce time windows; a rule carrying one must be
        // refused rather than enforced without its time bound.
        let mut r = rule(
            "uuid-1",
            RuleMatch {
                host: Some(vec!["api.example.com".to_string()]),
                ..Default::default()
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        );
        r.time_window = Some(RuleTimeWindow {
            start: "09:00".to_string(),
            end: "17:00".to_string(),
        });
        let loaded = synthetic_loaded(vec![
            ("rule-0.json".to_string(), r),
            ("rule-habeas.json".to_string(), habeas_local_rule()),
        ]);
        let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
        assert!(matches!(
            err,
            PolicySnapshotError::UnenforceableRuleAxis {
                axis: "time_window",
                ..
            }
        ));
    }

    #[test]
    fn scalar_axis_forms_parse_as_one_element_vecs() {
        // codex round-5 MEDIUM: the TS schema types list axes as `T | T[]`
        // and signs scalar-form rules as-is; the daemon must accept them.
        let raw = r#"{ "id": "uuid-1", "schema_version": 1, "created_at": "2026-05-05T00:00:00Z", "match": { "host": "api.example.com", "ip": "203.0.113.7", "cidr": "10.0.0.0/8", "port": 443 }, "scope": {}, "disposition": "allow" }"#;
        let parsed = serde_json::from_str::<AllowlistRule>(raw).expect("scalar forms parse");
        assert_eq!(
            parsed.match_clause.host.as_deref(),
            Some(&["api.example.com".to_string()][..])
        );
        assert_eq!(
            parsed.match_clause.ip.as_deref(),
            Some(&["203.0.113.7".to_string()][..])
        );
        assert_eq!(
            parsed.match_clause.cidr.as_deref(),
            Some(&["10.0.0.0/8".to_string()][..])
        );
        assert_eq!(parsed.match_clause.port.as_deref(), Some(&[443u16][..]));
        // Array forms still parse identically.
        let raw_arrays = raw
            .replace("\"api.example.com\"", "[\"api.example.com\"]")
            .replace("\"203.0.113.7\"", "[\"203.0.113.7\"]")
            .replace("\"10.0.0.0/8\"", "[\"10.0.0.0/8\"]")
            .replace(": 443", ": [443]");
        let parsed_arrays =
            serde_json::from_str::<AllowlistRule>(&raw_arrays).expect("array forms parse");
        assert_eq!(parsed, parsed_arrays);
    }

    #[test]
    fn json_number_token_spellings_parse_for_port_and_schema_version() {
        // codex round-7: JSON has one number type — `443.0` and `4.43e2`
        // denote 443, and the TS parser/validator accepts those spellings in
        // a signed rule file. serde must agree.
        let raw = r#"{ "id": "uuid-1", "schema_version": 1.0, "created_at": "2026-05-05T00:00:00Z", "match": { "host": ["api.example.com"], "port": [443.0, 4.43e2, 80] }, "scope": {}, "disposition": "allow" }"#;
        let parsed = serde_json::from_str::<AllowlistRule>(raw).expect("number tokens parse");
        assert_eq!(parsed.schema_version, 1);
        assert_eq!(
            parsed.match_clause.port.as_deref(),
            Some(&[443u16, 443, 80][..])
        );
    }

    #[test]
    fn non_integral_or_out_of_range_ports_fail_to_parse() {
        for bad in ["443.5", "0", "70000", "-1", "1e9"] {
            let raw = format!(
                "{{\"id\":\"uuid-1\",\"schema_version\":1,\
                 \"created_at\":\"2026-05-05T00:00:00Z\",\
                 \"match\":{{\"port\":[{bad}]}},\"scope\":{{}},\
                 \"disposition\":\"allow\"}}"
            );
            assert!(
                serde_json::from_str::<AllowlistRule>(&raw).is_err(),
                "port token {bad} must be rejected"
            );
        }
    }

    #[test]
    fn rule_with_unknown_match_axis_fails_to_parse() {
        // deny_unknown_fields on RuleMatch: an unmodeled match axis (a newer
        // constraint this daemon cannot enforce) must reject the rule, not be
        // silently ignored.
        let raw = r#"{ "id": "uuid-1", "schema_version": 1, "created_at": "2026-05-05T00:00:00Z", "match": { "host": ["api.example.com"], "future_axis": ["x"] }, "scope": {}, "disposition": "deny" }"#;
        let parsed = serde_json::from_str::<AllowlistRule>(raw);
        assert!(
            parsed.is_err(),
            "unknown match axis must fail deserialization"
        );
        assert!(parsed.unwrap_err().to_string().contains("future_axis"));
    }

    #[test]
    fn rule_with_unknown_top_level_field_fails_to_parse() {
        let raw = r#"{ "id": "uuid-1", "schema_version": 1, "created_at": "2026-05-05T00:00:00Z", "match": { "host": ["api.example.com"] }, "scope": {}, "disposition": "deny", "novel_field": true }"#;
        assert!(serde_json::from_str::<AllowlistRule>(raw).is_err());
    }

    // ---- S5-0 (2026-07-14 two-confined-uid extension, macOS Castle Wall) ----
    //
    // The macOS sysext + TS producer gained an optional `scope.uids` axis so
    // an endpoint rule can bind to a SECOND confined uid (a `sanctuary-gate`
    // account) without matching the wrapped agent's uid. This daemon (Linux,
    // cgroup/nftables-based) has NO per-flow raw-uid attribution concept --
    // its `RuleScope::applies_to` reasons over `(agent_id, agent_template)`
    // strings resolved from a cgroup-tagged process, never a uid. `uids` is
    // therefore out of this daemon's wire vocabulary by design, not omission.
    //
    // The existing `deny_unknown_fields` on `RuleScope` (see its doc comment
    // above: "an ignored (unmodeled) scope axis would apply a rule to MORE
    // agents than the operator intended") is the CORRECT, deliberate response
    // to a `uids`-bearing rule: refuse the rule file outright (fail closed,
    // "RuleParse" error, keep the prior good policy) rather than silently
    // drop the axis and risk enforcing a rule wider than what was signed.
    // This test proves that safety net actually holds for the new field --
    // no Rust source change was needed or made for S5-0; this only pins the
    // existing behavior so a future serde/schema refactor cannot silently
    // regress it into an ignored-field accept.
    #[test]
    fn rule_with_macos_gate_uid_scope_axis_fails_to_parse_not_silently_ignored() {
        let raw = r#"{ "id": "uuid-1", "schema_version": 1, "created_at": "2026-05-05T00:00:00Z", "match": { "host": ["gate-endpoint.example.com"] }, "scope": { "uids": [601] }, "disposition": "allow" }"#;
        let parsed = serde_json::from_str::<AllowlistRule>(raw);
        assert!(
            parsed.is_err(),
            "a macOS-only scope.uids axis must fail deserialization here, not silently apply to every agent"
        );
        assert!(parsed.unwrap_err().to_string().contains("uids"));
    }

    #[test]
    fn rule_with_derived_flag_and_time_window_field_parses() {
        // The full TS rule surface is modeled: `derived` and `time_window`
        // parse (time_window is then rejected by the snapshot gate, not the
        // parser).
        let raw = r#"{ "id": "uuid-1", "schema_version": 1, "created_at": "2026-05-05T00:00:00Z", "match": { "host": ["api.example.com"] }, "scope": {}, "disposition": "allow", "derived": true, "time_window": { "start": "09:00", "end": "17:00" } }"#;
        let parsed = serde_json::from_str::<AllowlistRule>(raw).expect("modeled fields parse");
        assert_eq!(parsed.derived, Some(true));
        assert!(parsed.time_window.is_some());
    }

    // ---- codex round-4 HIGH: always-on lane required in every manifest -----

    #[test]
    fn snapshot_rejects_manifest_without_habeas_local_lane() {
        let r1 = rule(
            "uuid-1",
            RuleMatch {
                ip: Some(vec!["203.0.113.12".to_string()]),
                port: Some(vec![443]),
                ..Default::default()
            },
            RuleScope::default(),
            RuleDisposition::Allow,
        );
        let loaded = synthetic_loaded(vec![("rule-0.json".to_string(), r1)]);
        let err = PolicySnapshot::from_loaded_manifest(&loaded).unwrap_err();
        match err {
            PolicySnapshotError::HabeasConflict { issues } => {
                assert!(issues.iter().any(|i| i.contains("exactly one")));
            }
            other => panic!("expected HabeasConflict, got: {other}"),
        }
    }

    // ---- build_audit_event_canonical_json ---------------------------------

    fn parse_canonical(body: &str) -> serde_json::Value {
        serde_json::from_str::<serde_json::Value>(body).expect("parse canonical")
    }

    fn subject(uid: u32) -> ProtectionSubject {
        ProtectionSubject::new("deadbeef", uid).expect("test subject")
    }

    #[test]
    fn protection_subject_refuses_empty_fortress_or_uid_zero_and_renders_uid() {
        assert!(ProtectionSubject::new("", 503).is_none());
        assert!(ProtectionSubject::new("deadbeef", 0).is_none());
        let subject = ProtectionSubject::new("f", 503).expect("subject");
        assert_eq!(subject.as_str(), "f/uid-503");
        assert_eq!(subject.fortress_id(), "f");
        assert_eq!(subject.uid(), 503);
    }

    #[test]
    fn audit_for_allow_emits_egress_approved() {
        let v = Verdict::Allow {
            rule_id: "r1".to_string(),
        };
        let request = req(Some("api.anthropic.com"), 443, "tcp");
        let body =
            build_audit_event_canonical_json(&v, &request, &subject(503), "2026-05-05T01:02:03Z")
                .unwrap();
        let parsed = parse_canonical(&body);
        assert_eq!(parsed["layer"], json!("l1"));
        assert_eq!(parsed["operation"], json!("egress_approved"));
        assert_eq!(parsed["fortress_id"], json!("deadbeef"));
        assert_eq!(parsed["identity_id"], json!("deadbeef/uid-503"));
        assert_eq!(parsed["result"], json!("success"));
        assert_eq!(parsed["timestamp"], json!("2026-05-05T01:02:03Z"));
        assert_eq!(parsed["details"]["dest_host"], json!("api.anthropic.com"));
        assert_eq!(parsed["details"]["dest_port"], json!(443));
        assert_eq!(parsed["details"]["dest_protocol"], json!("tcp"));
        assert_eq!(parsed["details"]["agent_id"], json!("agent-1"));
        assert_eq!(parsed["details"]["agent_template"], json!("claude-code"));
        assert_eq!(parsed["details"]["rule_id_matched"], json!("r1"));
        assert_eq!(
            parsed["details"]["decision_provenance"],
            json!("static_rule")
        );
        assert_eq!(parsed["details"]["opaque"], json!(false));
    }

    #[test]
    fn audit_preserves_raw_agent_id_for_kernel_encoded_names() {
        let v = Verdict::Deny {
            reason: DeniedReason::DefaultDeny,
        };
        let mut request = req(Some("api.example.com"), 443, "tcp");
        request.agent_id = "agent/a".to_string();

        let body =
            build_audit_event_canonical_json(&v, &request, &subject(503), "2026-05-05T01:02:03Z")
                .unwrap();
        let parsed = parse_canonical(&body);

        assert_eq!(parsed["identity_id"], json!("deadbeef/uid-503"));
        assert_eq!(parsed["details"]["agent_id"], json!("agent/a"));
    }

    #[test]
    fn linux_audit_fixture_vectors_are_emitted_by_the_audit_builder() {
        let fixture: serde_json::Value = serde_json::from_str(include_str!(
            "../../../server/test/castle-wall/fixtures/linux-daemon-canonical-subject-audit-vectors.json"
        )).unwrap();
        let v = Verdict::Deny {
            reason: DeniedReason::DefaultDeny,
        };
        let request = req(Some("evil.example"), 443, "tcp");
        let uid_503 = build_audit_event_canonical_json(
            &v,
            &request,
            &ProtectionSubject::new("fortress:test", 503).expect("test subject"),
            "2026-05-05T01:02:03Z",
        )
        .unwrap();
        let uid_504 = build_audit_event_canonical_json(
            &v,
            &request,
            &ProtectionSubject::new("fortress:test", 504).expect("test subject"),
            "2026-05-05T01:02:03Z",
        )
        .unwrap();

        assert_eq!(uid_503, fixture["uid_503"].as_str().unwrap());
        assert_eq!(uid_504, fixture["uid_504"].as_str().unwrap());
        // These vectors are builder output; do not rewrite the fixture file.
        assert!(fixture["old_agent_name"].is_string());

        if std::env::var("SANCTUARY_CAPTURE_LINUX_AUDIT_FIXTURES").as_deref() == Ok("1") {
            println!("uid_503={uid_503}");
            println!("uid_504={uid_504}");
        }
    }

    #[test]
    fn audit_for_default_deny_emits_egress_blocked_with_default_deny_provenance() {
        let v = Verdict::Deny {
            reason: DeniedReason::DefaultDeny,
        };
        let request = req(Some("api.evil.com"), 443, "tcp");
        let body =
            build_audit_event_canonical_json(&v, &request, &subject(503), "2026-05-05T01:02:03Z")
                .unwrap();
        let parsed = parse_canonical(&body);
        assert_eq!(parsed["operation"], json!("egress_blocked"));
        assert_eq!(parsed["result"], json!("failure"));
        assert_eq!(
            parsed["details"]["decision_provenance"],
            json!("default_deny")
        );
        assert_eq!(
            parsed["details"]["rule_id_matched"],
            serde_json::Value::Null
        );
    }

    #[test]
    fn audit_for_explicit_deny_emits_static_rule_provenance() {
        let v = Verdict::Deny {
            reason: DeniedReason::ExplicitRule {
                rule_id: "r-deny".to_string(),
            },
        };
        let request = req(Some("pastebin.com"), 443, "tcp");
        let body =
            build_audit_event_canonical_json(&v, &request, &subject(503), "2026-05-05T01:02:03Z")
                .unwrap();
        let parsed = parse_canonical(&body);
        assert_eq!(parsed["operation"], json!("egress_blocked"));
        assert_eq!(
            parsed["details"]["decision_provenance"],
            json!("static_rule")
        );
        assert_eq!(parsed["details"]["rule_id_matched"], json!("r-deny"));
    }

    #[test]
    fn audit_for_prompt_emits_egress_pending() {
        let v = Verdict::PromptRequired {
            rule_id: "r-prompt".to_string(),
        };
        let request = req(Some("api.example.com"), 443, "tcp");
        let body =
            build_audit_event_canonical_json(&v, &request, &subject(503), "2026-05-05T01:02:03Z")
                .unwrap();
        let parsed = parse_canonical(&body);
        assert_eq!(parsed["operation"], json!("egress_pending"));
        assert_eq!(parsed["result"], json!("success"));
        assert_eq!(parsed["details"]["rule_id_matched"], json!("r-prompt"));
    }

    #[test]
    fn audit_for_raw_ip_attempt_omits_dest_host_and_marks_opaque() {
        let v = Verdict::Deny {
            reason: DeniedReason::DefaultDeny,
        };
        let request = EvaluationRequest {
            agent_id: "agent-2".to_string(),
            agent_template: "tmpl".to_string(),
            dest_host: None,
            dest_ip: Some("203.0.113.10".to_string()),
            dest_port: 8443,
            dest_protocol: "tcp".to_string(),
            opaque: true,
        };
        let body =
            build_audit_event_canonical_json(&v, &request, &subject(504), "2026-05-05T01:02:03Z")
                .unwrap();
        let parsed = parse_canonical(&body);
        assert!(parsed["details"].get("dest_host").is_none());
        assert_eq!(parsed["details"]["dest_ip"], json!("203.0.113.10"));
        assert_eq!(parsed["details"]["opaque"], json!(true));
    }

    #[test]
    fn audit_canonical_form_is_byte_stable() {
        // Canonical-JSON sorts object keys; building the same audit twice
        // yields byte-identical output regardless of HashMap iteration
        // order on the details object.
        let v = Verdict::Allow {
            rule_id: "r1".to_string(),
        };
        let request = req(Some("api.anthropic.com"), 443, "tcp");
        let a =
            build_audit_event_canonical_json(&v, &request, &subject(503), "2026-05-05T01:02:03Z")
                .unwrap();
        let b =
            build_audit_event_canonical_json(&v, &request, &subject(503), "2026-05-05T01:02:03Z")
                .unwrap();
        assert_eq!(a, b);
        // Same shape under canonical-JSON byte serialization.
        let bytes_a = canonicalize_to_bytes(&serde_json::from_str(&a).unwrap()).unwrap();
        assert_eq!(a.as_bytes(), bytes_a.as_slice());
    }

    #[test]
    fn identity_id_insertions_are_subject_only_and_decision_builds_no_identity_json() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let policy = std::fs::read_to_string(root.join("src/policy.rs")).unwrap();
        let policy_production = crate::source_scan::production_part(&policy);
        let hits = policy_production
            .match_indices("\"identity_id\"")
            .filter_map(|(at, _)| {
                let prefix = &policy_production[..at];
                let insert_at = prefix.rfind("entry.insert(")?;
                if prefix[insert_at..].contains(");") {
                    return None;
                }
                let end = policy_production[at..].find(");")? + at;
                Some(&policy_production[insert_at..end])
            })
            .collect::<Vec<_>>();
        assert_eq!(
            hits.len(),
            2,
            "both builders insert exactly one identity_id"
        );
        for body in hits {
            let executable_body = body
                .lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect::<Vec<_>>()
                .join("\n");
            assert!(!executable_body.contains("agent_id"), "{body}");
            assert!(!executable_body.contains("agent_id_for_audit"), "{body}");
            assert!(executable_body.contains("subject.as_str()"), "{body}");
        }
        let audit_builder = policy_production[policy_production
            .find("pub fn build_audit_event_canonical_json")
            .unwrap()
            ..policy_production
                .find("pub const OPERATION_VERDICT_SUPERSEDED")
                .unwrap()]
            .to_string();
        for field in [
            "request.agent_id",
            "request.agent_template",
            "host",
            "ip",
            "request.dest_protocol",
            "rule_id",
        ] {
            assert!(
                audit_builder.contains(&format!("audit_text(&{field})"))
                    || audit_builder.contains(&format!("audit_text({field})")),
                "audit builder validates {field}"
            );
        }
        assert!(
            !audit_builder.contains("AuditWalAppendFailed"),
            "text validation is independent of the verdict"
        );
        let superseding_builder = policy_production[policy_production
            .find("pub fn build_superseding_verdict_canonical_json")
            .unwrap()..]
            .to_string();
        for field in ["final_verdict", "reason"] {
            assert!(
                superseding_builder.contains(&format!("audit_text({field})")),
                "superseding builder validates {field}"
            );
        }
        let decision = std::fs::read_to_string(root.join("src/decision.rs")).unwrap();
        let decision_production = crate::source_scan::production_part(&decision);
        assert!(
            !decision_production.contains("\"identity_id\""),
            "decision code must call the shared builder rather than hand-building subject JSON"
        );
        let nfqueue = std::fs::read_to_string(root.join("src/nfqueue.rs")).unwrap();
        assert!(!nfqueue.contains("agent_id_for_audit"));
    }
}
