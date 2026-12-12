//! In-memory policy state and rule evaluation.
//!
//! PR 2a shipped the data shape (`AllowlistRule`, `RuleMatch`, `RuleScope`,
//! `RuleDisposition`, `PolicySnapshot`) that PR 2b's evaluator consumes.
//! Checkpoint 3 fills in the evaluation core: the F-1 deny-by-default
//! invariant, allow-list matching against a verified ManifestStore snapshot,
//! and the canonical-JSON audit shape per scope-lock §8 that Sanctuary main
//! signs into the existing L1 audit log on drain.
//!
//! The evaluator is a pure function of (snapshot, request); it does not touch
//! the kernel, filesystem, or IPC surface. The Linux adapter now drives this
//! engine from its typed nftables/cgroup/NFQUEUE path; this module remains the
//! policy authority and deliberately carries no kernel mutation capability.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::constants::{AUDIT_LAYER, SCHEMA_VERSION_V1};
use crate::manifest::canonical_json::{canonicalize, CanonicalJsonError};
use crate::manifest::store::LoadedManifest;
use crate::ProtectionSubject;

/// Disposition applied when a rule matches an outbound flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleDisposition {
    Allow,
    Prompt,
    Deny,
}

/// Match conditions for a rule.
///
/// `ip` / `cidr` mirror the TS schema's destination-IP axes (#380): a rule may
/// pin a flow to a concrete address set or subnet. The evaluator
/// ([`RuleMatch::matches`]) enforces them against the raw destination IP, and
/// the HABEAS PORT conflict gate (`crate::habeas`) reasons over them — so the
/// genuine local distress rule's loopback `ip` pin is honoured end-to-end (it
/// is NOT silently flattened to "any host", and a cidr/ip-only deny is scoped
/// to its addresses rather than shadowing every host on the port).
///
/// `deny_unknown_fields` (codex round-4 MEDIUM): every field inside `match`
/// is a constraint axis with enforcement semantics. The TS composer's match
/// surface (host / host_pattern / ip / cidr / port / protocol) is fully
/// modeled here, so an unknown match field can only mean a NEWER axis this
/// daemon does not know how to enforce — silently ignoring it would enforce
/// a broader rule than the operator signed. Fail closed: the rule file fails
/// to parse, snapshot construction aborts, and the daemon keeps the prior
/// good policy (loud `RuleParse` error on the reload response).
/// Scalar-or-array deserialization shim (codex round-5 MEDIUM): the TS schema
/// types every list axis as `T | T[]` (`host?: string | string[]`, etc.), and
/// the TS validator + composer sign scalar-form operator rules AS-IS. The
/// daemon must therefore parse the scalar spelling too — a TS-valid signed
/// manifest must never be refused over an equivalent JSON shape. A scalar
/// normalizes to a one-element vec, which is semantics-identical everywhere
/// (evaluator, habeas gates, validators).
#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

fn de_one_or_many<'de, D, T>(deserializer: D) -> Result<Option<Vec<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Ok(
        Option::<OneOrMany<T>>::deserialize(deserializer)?.map(|v| match v {
            OneOrMany::One(one) => vec![one],
            OneOrMany::Many(many) => many,
        }),
    )
}

/// Port axis deserializer (codex round-7): JSON has ONE number type, so the
/// tokens `443`, `443.0`, and `4.43e2` all denote the number 443 — and the TS
/// side (`JSON.parse` + validateRule's `Number.isInteger`) accepts all three
/// spellings in a signed rule file. A plain `u16` field would refuse the
/// float-token spellings, leaving a TS-valid signed manifest Linux-refused.
/// Accept any JSON number with an exactly-integral value in [1, 65535];
/// reject everything else (range parity with the TS validator).
fn de_one_or_many_port<'de, D>(deserializer: D) -> Result<Option<Vec<u16>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<OneOrMany<f64>>::deserialize(deserializer)?;
    raw.map(|v| {
        let nums = match v {
            OneOrMany::One(one) => vec![one],
            OneOrMany::Many(many) => many,
        };
        nums.into_iter()
            .map(|n| {
                if n.is_finite() && n.fract() == 0.0 && (1.0..=65535.0).contains(&n) {
                    Ok(n as u16)
                } else {
                    Err(serde::de::Error::custom(format!(
                        "port {n} must be an integer in [1, 65535]"
                    )))
                }
            })
            .collect::<Result<Vec<_>, _>>()
    })
    .transpose()
}

/// `schema_version` deserializer: same JSON-number-token parity as ports
/// (`1.0` denotes 1; the TS `===` check passes it, so serde must too).
fn de_schema_version<'de, D>(deserializer: D) -> Result<u32, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let n = f64::deserialize(deserializer)?;
    if n.is_finite() && n.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&n) {
        Ok(n as u32)
    } else {
        Err(serde::de::Error::custom(format!(
            "schema_version {n} must be a non-negative integer"
        )))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleMatch {
    #[serde(
        default,
        deserialize_with = "de_one_or_many",
        skip_serializing_if = "Option::is_none"
    )]
    pub host: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_pattern: Option<String>,
    /// Exact destination-IP literals (IPv4 or IPv6). Mirrors TS `match.ip`.
    #[serde(
        default,
        deserialize_with = "de_one_or_many",
        skip_serializing_if = "Option::is_none"
    )]
    pub ip: Option<Vec<String>>,
    /// Destination CIDR blocks (`addr/prefix`). Mirrors TS `match.cidr`.
    #[serde(
        default,
        deserialize_with = "de_one_or_many",
        skip_serializing_if = "Option::is_none"
    )]
    pub cidr: Option<Vec<String>>,
    #[serde(
        default,
        deserialize_with = "de_one_or_many_port",
        skip_serializing_if = "Option::is_none"
    )]
    pub port: Option<Vec<u16>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
}

impl RuleMatch {
    /// True iff this match-clause covers the given attempt.
    ///
    /// Semantics:
    /// - `host`: case-insensitive exact match against any entry. Absent =
    ///   "any host" (in concert with `host_pattern`).
    /// - `host_pattern`: leading-dot suffix glob. `".example.com"` matches
    ///   `"api.example.com"` and `"foo.bar.example.com"` but not the bare
    ///   apex `"example.com"`. Absent = "no pattern."
    /// - When both `host` and `host_pattern` are present, the attempt
    ///   matches if EITHER hits. When both are absent the host axis is
    ///   not constraining (any host satisfies it, including the no-host
    ///   case where dest is a raw IP).
    /// - `ip` / `cidr`: family-aware exact / subnet match against the raw
    ///   destination IP (`dest_ip`). Match a DNS/raw-IP flow that has no
    ///   hostname. Absent = not constraining.
    /// - `port`: exact match against any entry. Absent = "any port."
    /// - `protocol`: case-insensitive exact match. Absent = "any protocol."
    ///
    /// Destination axes (host / host_pattern / ip / cidr) compose as an OR
    /// (parity with the TS egress-proxy and Swift evaluators): when NONE is
    /// specified the destination is "match any"; when any is specified, at
    /// least one must match. This is why the habeas conflict gate
    /// (`crate::habeas`) can reason over ip/cidr — the evaluator honours them.
    pub fn matches(
        &self,
        dest_host: Option<&str>,
        dest_ip: Option<&str>,
        dest_port: u16,
        dest_protocol: &str,
    ) -> bool {
        if !self.matches_destination(dest_host, dest_ip) {
            return false;
        }
        if let Some(ports) = self.port.as_ref() {
            if !ports.contains(&dest_port) {
                return false;
            }
        }
        if let Some(protocol) = self.protocol.as_ref() {
            // TS schema parity: `tcp+udp` (the protocol the composer stamps
            // on the derived DNS rule, dns-derivation.ts) matches EITHER
            // transport. Exact-matching it would silently never fire — an
            // allow that does nothing and, worse, a deny that never blocks.
            let matches_protocol = if protocol.eq_ignore_ascii_case("tcp+udp") {
                dest_protocol.eq_ignore_ascii_case("tcp")
                    || dest_protocol.eq_ignore_ascii_case("udp")
            } else {
                protocol.eq_ignore_ascii_case(dest_protocol)
            };
            if !matches_protocol {
                return false;
            }
        }
        true
    }

    fn matches_destination(&self, dest_host: Option<&str>, dest_ip: Option<&str>) -> bool {
        let exact_present = self.host.as_ref().map(|h| !h.is_empty()).unwrap_or(false);
        let pattern_present = self
            .host_pattern
            .as_ref()
            .map(|p| !p.is_empty())
            .unwrap_or(false);
        let ip_present = self.ip.as_ref().map(|v| !v.is_empty()).unwrap_or(false);
        let cidr_present = self.cidr.as_ref().map(|v| !v.is_empty()).unwrap_or(false);

        // No destination-axis constraints means the rule matches any destination.
        if !exact_present && !pattern_present && !ip_present && !cidr_present {
            return true;
        }

        // Host / host_pattern axes (need a hostname destination).
        if let Some(host) = dest_host.filter(|h| !h.is_empty()) {
            let host_lower = host.to_ascii_lowercase();
            if exact_present {
                if let Some(hosts) = self.host.as_ref() {
                    if hosts.iter().any(|h| h.to_ascii_lowercase() == host_lower) {
                        return true;
                    }
                }
            }
            if pattern_present {
                if let Some(pattern) = self.host_pattern.as_ref() {
                    if matches_suffix_pattern(pattern, &host_lower) {
                        return true;
                    }
                }
            }
        }

        // ip / cidr axes (need a raw-IP destination; the host literal itself may
        // be an IP, so fall back to dest_host when dest_ip is absent).
        let ip_literal = dest_ip
            .filter(|s| !s.is_empty())
            .or(dest_host)
            .and_then(|s| s.parse::<std::net::IpAddr>().ok());
        if let Some(addr) = ip_literal {
            if ip_present && ip_axis_matches(self.ip.as_ref(), &addr) {
                return true;
            }
            if cidr_present && cidr_axis_matches(self.cidr.as_ref(), &addr) {
                return true;
            }
        }
        false
    }
}

/// Family-aware exact match of `addr` against an `ip` axis.
fn ip_axis_matches(spec: Option<&Vec<String>>, addr: &std::net::IpAddr) -> bool {
    let Some(ips) = spec else { return false };
    ips.iter().any(|candidate| {
        candidate
            .parse::<std::net::IpAddr>()
            .map(|c| &c == addr)
            .unwrap_or(false)
    })
}

/// Family-aware subnet containment of `addr` against a `cidr` axis.
fn cidr_axis_matches(spec: Option<&Vec<String>>, addr: &std::net::IpAddr) -> bool {
    let Some(cidrs) = spec else { return false };
    cidrs.iter().any(|cidr| cidr_contains(cidr, addr))
}

/// True iff `cidr` (`addr/prefix`) contains `target`, family-aware. Malformed
/// input returns false.
fn cidr_contains(cidr: &str, target: &std::net::IpAddr) -> bool {
    use std::net::IpAddr;
    let Some((base_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return false;
    };
    let Ok(base) = base_str.parse::<IpAddr>() else {
        return false;
    };
    match (base, target) {
        (IpAddr::V4(base), IpAddr::V4(target)) => {
            if prefix > 32 {
                return false;
            }
            let mask: u32 = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            (u32::from(base) & mask) == (u32::from(*target) & mask)
        }
        (IpAddr::V6(base), IpAddr::V6(target)) => {
            if prefix > 128 {
                return false;
            }
            let mask: u128 = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            (u128::from(base) & mask) == (u128::from(*target) & mask)
        }
        _ => false,
    }
}

fn matches_suffix_pattern(pattern: &str, host_lower: &str) -> bool {
    // Suffix pattern semantics: pattern must start with '.'; host matches
    // when it ends with the pattern (i.e., the pattern is a true subdomain
    // suffix). The bare apex of the suffix (without the leading dot) does
    // NOT match. Operators who want to allow the apex must list it
    // explicitly under `host`.
    let pattern_lower = pattern.to_ascii_lowercase();
    if !pattern_lower.starts_with('.') {
        // Defensive: malformed pattern. Treat as non-match so manifest
        // typos cannot accidentally allow traffic.
        return false;
    }
    host_lower.ends_with(&pattern_lower) && host_lower.len() > pattern_lower.len()
}

/// Scope describes which wrapped agents the rule applies to.
///
/// `deny_unknown_fields`: scope fields carry enforcement semantics too — an
/// ignored (unmodeled) scope axis would apply a rule to MORE agents than the
/// operator intended. Must match `LINUX_DAEMON_RULE_SCOPE_AXES` in
/// server/src/castle-wall/runtime/linux-policy-compatibility.ts. The TS
/// Linux signing subset may be narrower while an axis is modeled but not yet
/// attestable; unknown fields are rejected (fail closed).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct RuleScope {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub agent_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub template_ids: Vec<String>,
}

impl RuleScope {
    /// True iff this scope applies to the given agent. Empty scope (no
    /// agent_ids and no template_ids) applies to every wrapped agent.
    pub fn applies_to(&self, agent_id: &str, agent_template: &str) -> bool {
        let scoped_by_agent = !self.agent_ids.is_empty();
        let scoped_by_template = !self.template_ids.is_empty();
        if !scoped_by_agent && !scoped_by_template {
            return true;
        }
        if scoped_by_agent && self.agent_ids.iter().any(|id| id == agent_id) {
            return true;
        }
        if scoped_by_template && self.template_ids.iter().any(|tpl| tpl == agent_template) {
            return true;
        }
        false
    }
}

/// Time-of-day window where a rule is active (HH:MM, fortress-local).
/// Mirrors the TS `RuleTimeWindow`. The Linux daemon does NOT implement
/// time-window enforcement; a rule carrying this axis is REJECTED at
/// snapshot-build time (see [`PolicySnapshot::from_loaded_manifest`]) rather
/// than silently enforced without its time bound — an allow rule the
/// operator scoped to working hours must not become a 24/7 allow.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleTimeWindow {
    pub start: String,
    pub end: String,
}

/// A single allowlist rule loaded from the manifest.
///
/// `deny_unknown_fields` (codex round-4 MEDIUM, deliberate choice): the TS
/// rule surface (id / schema_version / created_at / description / match /
/// scope / disposition / time_window / derived) is fully modeled here, so an
/// unknown rule-level field can only come from a NEWER server schema. The
/// daemon and server ship together; the W-series lesson is that silently
/// accepting partially-understood policy produces cross-language enforcement
/// drift. Refusing the manifest is loud (reload responds `ok: false` with a
/// `RuleParse` reason and keeps the prior good policy), mis-enforcing it is
/// silent — so we fail closed on unknown fields at every level of the rule.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllowlistRule {
    pub id: String,
    #[serde(deserialize_with = "de_schema_version")]
    pub schema_version: u32,
    pub created_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(rename = "match")]
    pub match_clause: RuleMatch,
    #[serde(default)]
    pub scope: RuleScope,
    pub disposition: RuleDisposition,
    /// Time-of-day activation window (TS parity field). MODELED so it parses,
    /// but UNENFORCEABLE on this daemon — snapshot construction rejects any
    /// rule that carries it (fail closed; see `RuleTimeWindow`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub time_window: Option<RuleTimeWindow>,
    /// True when the rule was auto-derived by the composer (habeas lane, DNS
    /// derivation). Informational metadata only: the habeas gate verifies
    /// derived-rule genuineness by exact SHAPE (`crate::habeas`), never by
    /// trusting this flag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived: Option<bool>,
}

/// One agent's outbound attempt as presented to the evaluator.
///
/// `dest_host` is the resolved hostname when known (DNS-resolved or
/// SNI-derived). `dest_ip` is the wire-level destination address; one of
/// them must be present for the request to be evaluable. `opaque` mirrors
/// the IPC `IpcDestination.opaque` flag from scope-lock §6 confidence
/// labels: true when the destination is a raw IP with no resolved
/// hostname, which drives the `low_raw_ip` confidence label on emitted
/// prompts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluationRequest {
    pub agent_id: String,
    pub agent_template: String,
    pub dest_host: Option<String>,
    pub dest_ip: Option<String>,
    pub dest_port: u16,
    pub dest_protocol: String,
    pub opaque: bool,
}

/// Final decision returned by [`PolicySnapshot::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// The attempt matched a rule with `Allow` disposition.
    Allow { rule_id: String },
    /// The attempt matched a rule with `Prompt` disposition; the daemon
    /// must prompt the operator before delivering a terminal verdict.
    PromptRequired { rule_id: String },
    /// The attempt was denied. Carries the reason so the audit-event
    /// builder can stamp the right `decision_provenance`.
    Deny { reason: DeniedReason },
}

/// Why a verdict resolved to deny.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeniedReason {
    /// No rule matched. F-1 deny-by-default invariant.
    DefaultDeny,
    /// A rule matched and explicitly denied. Carries the rule id so the
    /// operator dashboard can show "blocked by rule X."
    ExplicitRule { rule_id: String },
    /// Daemon-side WAL append failed. Per scope-lock section 7 the
    /// `RuntimeAuditWalAppendFailed` failure mode dispatches to FailClosed
    /// regardless of the original allow/deny verdict; without a durable
    /// audit chain the egress decision cannot be reconstructed, so the
    /// safe default is to drop the packet. Mapped to the `egress_blocked`
    /// audit operation with `decision_provenance = "audit_wal_append_failed"`.
    AuditWalAppendFailed,
}

/// Snapshot of the loaded policy. Built from a verified [`LoadedManifest`]
/// via [`PolicySnapshot::from_loaded_manifest`]; the daemon swaps the
/// snapshot atomically on each successful manifest reload.
#[derive(Debug, Clone, Default)]
pub struct PolicySnapshot {
    pub rules: Vec<AllowlistRule>,
    pub manifest_signature_b64url: Option<String>,
    pub fortress_id: String,
    pub confined_agent_uid: Option<u32>,
    /// The `system_uid_allow_ceiling` the CURRENT manifest admitted
    /// `confined_agent_uid` under. `Some` exactly when `confined_agent_uid` is
    /// `Some`; the two are set together and must stay that way.
    ///
    /// Exposed so an emission site can prove, at the moment it seals a uid into a
    /// kernel rule, that the uid still clears the floor admission accepted it
    /// under. `crate::nftables::AgentUidBinding` is the shape it travels in.
    /// Must match `AgentOrigin.system_uid_allow_ceiling` in
    /// `src/manifest/verify.rs`.
    pub confined_agent_uid_ceiling: Option<u32>,
    /// The SECOND confined principal the manifest optionally names, admitted
    /// alongside `confined_agent_uid` and distinct from it.
    ///
    /// Threaded through so the Linux safety net's deny set can name it. With the
    /// wall gone the gate's own allow rules are gone too, so a net that denied the
    /// agent while sparing the gate would leave a confined principal with egress.
    /// `None` here means the manifest named no gate, never "a gate was named and
    /// dropped": admission REFUSES an invalid or colliding gate uid rather than
    /// zeroing it. Must match `AgentOrigin.gate_uid` in `src/manifest/verify.rs`
    /// and the `gate_uid` validation in `agent-origin.ts` on the publishing side.
    pub confined_gate_uid: Option<u32>,
}

/// Errors produced when constructing a [`PolicySnapshot`] from a
/// [`LoadedManifest`].
#[derive(Debug, thiserror::Error, Clone)]
pub enum PolicySnapshotError {
    #[error("rule file {file} not present in loaded manifest's rule_files")]
    RuleFileMissing { file: String },
    #[error("rule file {file} could not be parsed as JSON: {source_message}")]
    RuleParse {
        file: String,
        source_message: String,
    },
    #[error(
        "rule file {file} declares rule_id {file_rule_id} but the manifest entry binds it to {manifest_rule_id}"
    )]
    RuleIdMismatch {
        file: String,
        file_rule_id: String,
        manifest_rule_id: String,
    },
    #[error("rule {rule_id} schema_version {found} is not supported (expected {expected})")]
    UnsupportedSchemaVersion {
        rule_id: String,
        found: u32,
        expected: u32,
    },
    /// A rule's `match.ip` / `match.cidr` axis contains a malformed entry.
    /// Fail closed (codex round-4 HIGH): a malformed entry would silently
    /// become a non-match at evaluation time, which flips a deny/prompt rule
    /// into "never fires" — so the manifest is rejected at snapshot-build
    /// time instead, mirroring the TS build-time `isValidIp`/`isValidCidr`
    /// gate (`ip-cidr.ts`).
    #[error("rule {rule_id} has a malformed {axis} entry {value:?}: {message}")]
    InvalidMatchAxis {
        rule_id: String,
        axis: &'static str,
        value: String,
        message: &'static str,
    },
    /// The rule carries an axis this daemon cannot enforce (`time_window`).
    /// Fail closed: enforcing the rule WITHOUT its time bound would make an
    /// allow broader than the operator signed, so the manifest is refused
    /// (loud reload error, prior good policy kept) until the daemon grows
    /// time-window enforcement.
    #[error(
        "rule {rule_id} carries the {axis} axis, which this daemon cannot \
         enforce; refusing the manifest rather than enforcing the rule \
         without its {axis} bound"
    )]
    UnenforceableRuleAxis { rule_id: String, axis: &'static str },
    /// The rule carries the `prompt` disposition, which Linux cannot serve
    /// until the operator-decision round trip exists. Fail closed at ADMISSION:
    /// silently mapping `prompt` to `deny` (or a no-op) would enforce something
    /// the operator never signed, so the whole manifest is refused with a loud,
    /// typed error and the prior good policy is kept. Matches the L2 contract in
    /// Linux_Enforcement_Sprint_Architecture: "Linux must reject `prompt`
    /// dispositions at policy admission until the operator-decision round trip
    /// is fully implemented."
    #[error(
        "rule {rule_id} carries the `prompt` disposition, which this daemon \
         cannot serve on Linux yet; refusing the manifest rather than silently \
         downgrading prompt to deny or a no-op"
    )]
    UnsupportedDisposition { rule_id: String },
    #[error(
        "agent ids {left_agent_id} and {right_agent_id} collide for {resource_kind} identity {resource_name}"
    )]
    AgentIdentityCollision {
        resource_kind: &'static str,
        resource_name: String,
        left_agent_id: String,
        right_agent_id: String,
    },
    /// The manifest would silence the reserved habeas distress lane (an
    /// operator rule claims a reserved id, or a deny/prompt rule could shadow
    /// the loopback lane or the configured webhook target). Fail closed:
    /// snapshot construction aborts so the daemon keeps the prior good policy
    /// rather than putting a distress-silencing wall into force. Parity with
    /// the TS `HabeasConflictError` (`habeas-port.ts`).
    #[error(
        "manifest rejected: it would silence the reserved habeas distress lane ({}). \
         The habeas lane is the guaranteed distress channel and cannot be removed or \
         shadowed by policy.",
        issues.join("; ")
    )]
    HabeasConflict { issues: Vec<String> },
    /// The manifest DECLARES `uid`-mode agent confinement but its binding is
    /// unusable (no `agent_uid`, a uid at or below the declared system floor, or
    /// an invalid/colliding `gate_uid`). Fail closed: snapshot construction
    /// aborts and the caller keeps the prior good policy, rather than putting a
    /// live snapshot into force that confines nobody while claiming to.
    #[error(
        "manifest rejected: it declares uid-mode agent confinement but the binding is \
         unusable ({detail}). A manifest that claims to confine an agent and cannot is \
         refused, never admitted with nothing confined."
    )]
    AgentOriginUnusable { detail: String },
    #[error("manifest rejected: {0}")]
    ConfinedAgentScope(ConfinedAgentScopeError),
}

const DIAGNOSTIC_ECHO_CELL_CHARS: usize = 8;
// Must match `DIAGNOSTIC_ECHO_MAX_CHARS` in
// `server/src/castle-wall/allowlist/bounded-diagnostic-text.ts`.
const DIAGNOSTIC_ECHO_MAX_CHARS: usize = DIAGNOSTIC_ECHO_CELL_CHARS * DIAGNOSTIC_ECHO_CELL_CHARS;
const DIAGNOSTIC_PRINTABLE_ASCII_MIN: u32 = 0x20;
const DIAGNOSTIC_PRINTABLE_ASCII_MAX: u32 = 0x7e;
const DIAGNOSTIC_QUOTE_CHAR_COUNT: usize = 2;

fn bounded_diagnostic_text(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len() + DIAGNOSTIC_QUOTE_CHAR_COUNT);
    escaped.push('"');
    for c in value.chars() {
        match c {
            '"' => escaped.push_str("\\\""),
            '\\' => escaped.push_str("\\\\"),
            c if (DIAGNOSTIC_PRINTABLE_ASCII_MIN..=DIAGNOSTIC_PRINTABLE_ASCII_MAX)
                .contains(&(c as u32)) =>
            {
                escaped.push(c);
            }
            c => {
                // Safety: fmt::Write for String is infallible; it only grows the buffer.
                write!(&mut escaped, "\\u{{{:04X}}}", c as u32)
                    .expect("writing to a String cannot fail");
            }
        }
    }
    escaped.push('"');
    // INVARIANT: diagnostics quote echoed operator text, escape `"`/`\`, render non-printable-ASCII as `\u{XXXX}`,
    // and then truncate; must match `formatBoundedDiagnosticValue` in
    // `server/src/castle-wall/allowlist/bounded-diagnostic-text.ts`.
    let original_len = escaped.chars().count();
    if original_len <= DIAGNOSTIC_ECHO_MAX_CHARS {
        return escaped;
    }
    let prefix: String = escaped.chars().take(DIAGNOSTIC_ECHO_MAX_CHARS).collect();
    format!("{prefix}... (original length {original_len})")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfinedAgentScopeError {
    /// Must match `validateLinuxInstallAgentIdScopes` in
    /// `server/src/castle-wall/allowlist/confined-agent-id.ts` and
    /// `castle-wall-daemon/test-vectors/confined-agent-id-refusals-v1.json`.
    MalformedAgentScope {
        rule_id: String,
        agent_id: String,
        expected_form: &'static str,
    },
    /// Must match `validateLinuxInstallAgentIdScopes` in
    /// `server/src/castle-wall/allowlist/confined-agent-id.ts` and
    /// `castle-wall-daemon/test-vectors/confined-agent-id-refusals-v1.json`.
    AgentScopeOutsideAdmission {
        rule_id: String,
        agent_id: String,
        admitted_uid: u32,
    },
}

impl std::fmt::Display for ConfinedAgentScopeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MalformedAgentScope {
                rule_id,
                agent_id,
                expected_form,
            } => {
                // Refusal diagnostics include local rule text, so each echoed value gets one quoted escape rule and display budget.
                let rule_id_display = bounded_diagnostic_text(rule_id);
                let agent_id_display = bounded_diagnostic_text(agent_id);
                write!(
                    f,
                    "rule {rule_id_display} scope.agent_ids entry {agent_id_display}: expected {expected_form}; re-sign with the uid-<uid> form"
                )
            }
            Self::AgentScopeOutsideAdmission {
                rule_id,
                agent_id,
                admitted_uid,
            } => {
                // Refusal diagnostics include local rule text, so each echoed value gets one quoted escape rule and display budget.
                let rule_id_display = bounded_diagnostic_text(rule_id);
                let agent_id_display = bounded_diagnostic_text(agent_id);
                write!(
                    f,
                    "rule {rule_id_display} scope.agent_ids entry {agent_id_display}: expected admitted uid {admitted_uid}; scope agent rules to uid-{admitted_uid}"
                )
            }
        }
    }
}

impl std::error::Error for ConfinedAgentScopeError {}

impl ConfinedAgentScopeError {
    pub(crate) fn rule_id(&self) -> &str {
        match self {
            Self::MalformedAgentScope { rule_id, .. }
            | Self::AgentScopeOutsideAdmission { rule_id, .. } => rule_id,
        }
    }
}

pub(crate) fn collect_confined_agent_scope_errors(
    rules: &[AllowlistRule],
    admitted_uid: u32,
) -> Vec<ConfinedAgentScopeError> {
    let mut errors = Vec::new();
    for rule in rules {
        // The reserved distress lane is code-derived and shape-checked here; operator-authored agent scopes use confined ids.
        if crate::habeas::is_derived_habeas_rule(rule) {
            continue;
        }
        for agent_id in &rule.scope.agent_ids {
            let Some(uid) = crate::nftables::parse_confined_agent_id(agent_id) else {
                errors.push(ConfinedAgentScopeError::MalformedAgentScope {
                    rule_id: rule.id.clone(),
                    agent_id: agent_id.clone(),
                    expected_form: crate::nftables::CONFINED_AGENT_ID_FORM,
                });
                continue;
            };
            // The Linux daemon binds and queues only the admitted agent uid, so a different uid form cannot match.
            if uid != admitted_uid {
                errors.push(ConfinedAgentScopeError::AgentScopeOutsideAdmission {
                    rule_id: rule.id.clone(),
                    agent_id: agent_id.clone(),
                    admitted_uid,
                });
            }
        }
    }
    errors
}

pub(crate) fn validate_confined_agent_id_scopes(
    rules: &[AllowlistRule],
    admitted_uid: u32,
) -> std::result::Result<(), ConfinedAgentScopeError> {
    match collect_confined_agent_scope_errors(rules, admitted_uid)
        .into_iter()
        .next()
    {
        Some(error) => Err(error),
        None => Ok(()),
    }
}

impl PolicySnapshot {
    /// Build a snapshot from a verified [`LoadedManifest`]. The manifest's
    /// signature has already been checked by the manifest store; here we
    /// only parse each per-rule JSON document, validate that the rule's
    /// declared `id` matches the manifest entry's `rule_id`, and collect
    /// them in manifest order.
    pub fn from_loaded_manifest(loaded: &LoadedManifest) -> Result<Self, PolicySnapshotError> {
        let mut rules = Vec::with_capacity(loaded.signed.manifest.rules.len());
        for entry in &loaded.signed.manifest.rules {
            let bytes = loaded.rule_files.get(&entry.file).ok_or_else(|| {
                PolicySnapshotError::RuleFileMissing {
                    file: entry.file.clone(),
                }
            })?;
            let rule: AllowlistRule =
                serde_json::from_slice(bytes).map_err(|err| PolicySnapshotError::RuleParse {
                    file: entry.file.clone(),
                    source_message: err.to_string(),
                })?;
            if rule.id != entry.rule_id {
                return Err(PolicySnapshotError::RuleIdMismatch {
                    file: entry.file.clone(),
                    file_rule_id: rule.id,
                    manifest_rule_id: entry.rule_id.clone(),
                });
            }
            if rule.schema_version != SCHEMA_VERSION_V1 {
                return Err(PolicySnapshotError::UnsupportedSchemaVersion {
                    rule_id: rule.id,
                    found: rule.schema_version,
                    expected: SCHEMA_VERSION_V1,
                });
            }
            validate_rule_axes(&rule)?;
            rules.push(rule);
        }
        validate_agent_identity_collisions(&rules)?;
        // HABEAS PORT conflict gate (parity with TS findHabeasConflicts): refuse
        // to put a policy into force that would silence the reserved distress
        // lane. Runs over the composed manifest, exempting the genuine derived
        // reserved rules. Fail closed: a conflict aborts snapshot construction
        // and the caller (reload) keeps the prior good policy.
        let habeas_issues = crate::habeas::find_habeas_conflicts_in_composed(&rules);
        if !habeas_issues.is_empty() {
            return Err(PolicySnapshotError::HabeasConflict {
                issues: habeas_issues,
            });
        }
        // Section-5 admission polarity: a manifest that DECLARES `uid` mode but
        // carries no usable binding must fail the snapshot closed, not build a
        // live snapshot with no confined uid. The prior return-`None` behaviour
        // put a policy into force over a `policy accept` base with nothing
        // confined, which reads as a healthy wall while confining nobody.
        let confined_agent_uid = confined_agent_uid_from_loaded_manifest(loaded)?;
        Ok(Self {
            rules,
            manifest_signature_b64url: Some(loaded.manifest_signature_b64url.clone()),
            fortress_id: loaded.signed.manifest.fortress_id.clone(),
            confined_agent_uid: confined_agent_uid.map(|admitted| admitted.agent_uid),
            // WHOLE-SET threading: the gate uid rides the same admitted value as
            // the agent uid and the ceiling, so all three are set together or none
            // is. `snapshot_threads_the_whole_admitted_set` asserts that.
            confined_gate_uid: confined_agent_uid.and_then(|admitted| admitted.gate_uid),
            confined_agent_uid_ceiling: confined_agent_uid
                .map(|admitted| admitted.system_uid_allow_ceiling),
        })
    }

    /// Evaluate a request against the snapshot. F-1 deny-by-default: an
    /// empty snapshot or a snapshot with no matching rule yields
    /// [`Verdict::Deny { reason: DeniedReason::DefaultDeny }`]. First-match-
    /// wins among rules whose scope applies and whose match-clause covers
    /// the attempt.
    pub fn evaluate(&self, request: &EvaluationRequest) -> Verdict {
        for rule in &self.rules {
            if !rule
                .scope
                .applies_to(&request.agent_id, &request.agent_template)
            {
                continue;
            }
            if !rule.match_clause.matches(
                request.dest_host.as_deref(),
                request.dest_ip.as_deref(),
                request.dest_port,
                &request.dest_protocol,
            ) {
                continue;
            }
            return match rule.disposition {
                RuleDisposition::Allow => Verdict::Allow {
                    rule_id: rule.id.clone(),
                },
                RuleDisposition::Prompt => Verdict::PromptRequired {
                    rule_id: rule.id.clone(),
                },
                RuleDisposition::Deny => Verdict::Deny {
                    reason: DeniedReason::ExplicitRule {
                        rule_id: rule.id.clone(),
                    },
                },
            };
        }
        Verdict::Deny {
            reason: DeniedReason::DefaultDeny,
        }
    }
}

/// The validated agent binding a signed manifest admits: the uid plus the
/// ceiling it cleared. Returned together so a consumer cannot pick up the uid
/// while dropping the floor that made it legitimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AdmittedAgentUid {
    agent_uid: u32,
    system_uid_allow_ceiling: u32,
    /// The optional, distinct gate uid the same manifest admitted. Carried on the
    /// SAME value as the agent uid so a consumer cannot pick up one confined
    /// principal while dropping the other: the net denies the whole confined
    /// identity or none of it, never half.
    gate_uid: Option<u32>,
}

/// Resolve the confined agent uid a signed manifest binds, or REFUSE the
/// manifest.
///
/// Two outcomes are legitimately `Ok(None)` and are not confinement:
///
///   * no `agent_origin` at all — the unwrapped posture, a first boot;
///   * a non-`uid` mode — a descriptor this daemon does not implement.
///
/// Everything else in `uid` mode is a REFUSAL, not a `None`. INVARIANT: a
/// manifest that declares `uid` mode is asserting that an agent is confined; if
/// its binding is unusable, the honest response is to keep the prior good policy,
/// never to put a live snapshot into force with nothing confined. macOS admission
/// has the same polarity (`SignedManifestVerification.swift`), and a Linux daemon
/// that admitted what macOS refuses would make the same signed manifest mean two
/// different things on the two platforms.
///
/// The `gate_uid` rules are the same refusal, for the same reason: an invalid or
/// colliding gate uid used to zero the WHOLE agent uid, unconfining the FIRST
/// principal because of the SECOND's defect.
fn confined_agent_uid_from_loaded_manifest(
    loaded: &LoadedManifest,
) -> Result<Option<AdmittedAgentUid>, PolicySnapshotError> {
    confined_agent_uid_with_overflow_source(loaded, &host_overflow_uid_source())
}

/// Where admission reads this host's `kernel.overflowuid` from.
///
/// A path, not a value, so the read happens INSIDE admission and its failure is an
/// admission failure rather than something a caller can forget to check. Tests
/// inject a fixture path; production uses the real sysctl.
#[derive(Debug, Clone)]
pub struct HostOverflowUidSource {
    path: PathBuf,
    /// True on a host where this daemon's uid-mode confinement is actually
    /// enforced. On such a host an unreadable sysctl FAILS admission closed.
    required: bool,
}

/// The production source.
///
/// REQUIRED on Linux, where the uid-mode manifest drives real kernel enforcement:
/// admitting a uid without knowing the host's credential-collision value would let
/// an unattestable number reach a kernel rule, so an unreadable sysctl refuses the
/// manifest and keeps the prior good snapshot.
///
/// NOT required elsewhere. A non-Linux host has no nftables runtime and no
/// `/proc/sys/kernel/overflowuid`, so requiring it there would refuse every signed
/// manifest for a reason that has nothing to do with the manifest. macOS admission
/// has its own enforcement path and its own lockout analysis.
/// Must match `crate::safety_net_uid::OVERFLOW_UID_SYSCTL_PATH`.
fn host_overflow_uid_source() -> HostOverflowUidSource {
    HostOverflowUidSource {
        path: PathBuf::from(crate::safety_net_uid::OVERFLOW_UID_SYSCTL_PATH),
        required: cfg!(target_os = "linux"),
    }
}

/// Admission with the overflow source injected, so the fixture cases (a trailing
/// newline, an empty file, an unreadable file, a host configured differently from
/// the convention) are testable on any host.
fn confined_agent_uid_with_overflow_source(
    loaded: &LoadedManifest,
    overflow_source: &HostOverflowUidSource,
) -> Result<Option<AdmittedAgentUid>, PolicySnapshotError> {
    let Some(origin) = loaded.signed.manifest.agent_origin.as_ref() else {
        return Ok(None);
    };
    if origin.mode != "uid" {
        return Ok(None);
    }

    let unusable = |detail: String| PolicySnapshotError::AgentOriginUnusable { detail };

    let Some(agent_uid) = origin.agent_uid else {
        return Err(unusable(
            "agent_origin declares `uid` mode but carries no agent_uid".to_string(),
        ));
    };
    // Must match the floors in `crate::nftables::validate_agent_binding_input`
    // and in `agent-origin.ts` on the publishing side: uid 0 is root, and a uid
    // below the ceiling is a system account this wall must not claim to gate.
    if agent_uid < 1 || agent_uid < origin.system_uid_allow_ceiling {
        return Err(unusable(format!(
            "agent_uid {agent_uid} is root or below the declared system_uid_allow_ceiling {}",
            origin.system_uid_allow_ceiling
        )));
    }

    if let Some(gate_uid) = origin.gate_uid {
        if gate_uid < 1 || gate_uid < origin.system_uid_allow_ceiling {
            return Err(unusable(format!(
                "gate_uid {gate_uid} is root or below the declared system_uid_allow_ceiling {}",
                origin.system_uid_allow_ceiling
            )));
        }
        if gate_uid == agent_uid {
            return Err(unusable(format!(
                "gate_uid {gate_uid} collides with agent_uid; the two principals must be distinct"
            )));
        }
    }

    // D1c: the three refusals, applied IN ADDITION to the ceiling floors above and
    // never in place of them. The ceiling proves the uid is outside the
    // system-daemon band; these prove the uid names ONE attestable principal, which
    // is what the safety net's `meta skuid` match rests on. A uid that fails either
    // check must not reach a kernel rule.
    //
    // FAIL CLOSED on the sysctl itself: an unknown credential-collision value is
    // never turned into an admission. On a container without the sysctl this refuses
    // every uid-mode manifest, and the net for such a host then comes from the
    // journal and the live table instead.
    match crate::safety_net_uid::HostOverflowUid::read_at(&overflow_source.path) {
        Ok(overflow) => {
            for (field, uid) in [
                ("agent_uid", Some(agent_uid)),
                ("gate_uid", origin.gate_uid),
            ] {
                let Some(uid) = uid else { continue };
                if let Err(err) = crate::safety_net_uid::validate_safety_net_uid(uid, overflow) {
                    return Err(unusable(format!(
                        "{field} {uid} is not an attestable confined identity: {err}. \
                         Reissue the manifest with a valid uid through the publisher \
                         (`agent-origin.ts`); the prior good policy stays in force"
                    )));
                }
            }
        }
        Err(err) if overflow_source.required => {
            return Err(unusable(format!(
                "cannot admit a uid-mode manifest without this host's configured \
                 kernel.overflowuid: {err}"
            )))
        }
        // Not required on this platform: the uid-mode descriptor is not driving a
        // Linux kernel rule here, so the three refusals cannot be applied and are
        // not claimed.
        Err(_) => {}
    }

    Ok(Some(AdmittedAgentUid {
        agent_uid,
        system_uid_allow_ceiling: origin.system_uid_allow_ceiling,
        gate_uid: origin.gate_uid,
    }))
}

/// The outcome of the `preflight-manifest` verb.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PreflightOutcome {
    /// The manifest binds a confined identity this host will admit.
    Admits {
        agent_uid: u32,
        gate_uid: Option<u32>,
    },
    /// The manifest declares no uid-mode confinement, so there is no uid to bound.
    /// Not a failure: the unwrapped posture and a non-uid descriptor are both
    /// legitimate.
    NothingConfined,
    /// This host will NOT admit the manifest. `detail` names the remediation.
    Refused { detail: String },
}

impl PreflightOutcome {
    /// The operator-facing line the verb prints.
    pub fn message(&self) -> String {
        match self {
            PreflightOutcome::Admits {
                agent_uid,
                gate_uid,
            } => match gate_uid {
                Some(gate) => format!(
                    "this host admits the installed manifest: agent uid {agent_uid}, \
                     gate uid {gate}"
                ),
                None => format!(
                    "this host admits the installed manifest: agent uid {agent_uid}, no gate uid"
                ),
            },
            PreflightOutcome::NothingConfined => {
                "the installed manifest declares no uid-mode confinement; there is no \
                 confined uid for this host to bound"
                    .to_string()
            }
            PreflightOutcome::Refused { detail } => detail.clone(),
        }
    }

    /// Whether the verb should exit zero.
    pub fn is_ok(&self) -> bool {
        !matches!(self, PreflightOutcome::Refused { .. })
    }
}

/// `preflight-manifest`: answer "will THIS host admit the manifest that is
/// installed?" before an operator replaces the daemon binary.
///
/// LOCK-FREE and NFT-FREE by construction, and that is the whole point of the verb
/// existing separately from admission: it never opens the host ownership lock the
/// running daemon holds, and it touches no kernel state. A check that took the lock
/// could not be run while the daemon is up, which is exactly when an operator needs
/// the answer; a check that touched nftables could perturb a live wall. It reads two
/// files and computes.
///
/// FAILURE MODE this exists to prevent, stated plainly for the runbook: admission
/// happens at daemon start, so without this verb the first sign that a manifest is
/// not admissible on this host is a daemon that will not come up after the binary
/// has already been replaced. Running this with the NEW binary before the
/// replacement moves that answer to before the change.
///
/// It applies the SAME admission code the daemon uses, including this host's
/// `kernel.overflowuid` read, so the two cannot answer differently. An unreadable
/// sysctl FAILS CLOSED here for the same reason it does at admission: an unknown
/// credential-collision value is never turned into an admission.
pub fn preflight_manifest(
    policy_dir: &std::path::Path,
    pinned_public_key_path: &std::path::Path,
) -> PreflightOutcome {
    let refused = |detail: String| PreflightOutcome::Refused { detail };

    let pinned_bytes = match std::fs::read(pinned_public_key_path) {
        Ok(bytes) => bytes,
        Err(err) => {
            return refused(format!(
                "cannot read the pinned fortress public key at \
                 {}: {err}. The manifest cannot be verified without it",
                pinned_public_key_path.display()
            ))
        }
    };
    let pinned_key: [u8; 32] = match pinned_bytes.try_into() {
        Ok(key) => key,
        Err(_) => {
            return refused(format!(
                "the pinned fortress public key at {} is not a 32-byte raw key",
                pinned_public_key_path.display()
            ))
        }
    };

    let loaded =
        match crate::manifest::store::load_signed_manifest_from_disk(policy_dir, &pinned_key) {
            Ok(loaded) => loaded,
            Err(err) => {
                return refused(format!(
                    "the installed manifest under {} could not be loaded or its signature \
                 did not verify: {err}",
                    policy_dir.display()
                ))
            }
        };

    preflight_loaded_manifest(&loaded, &host_overflow_uid_source())
}

/// The computation half of [`preflight_manifest`], with the overflow source
/// injected so the fixture cases are testable on any host.
fn preflight_loaded_manifest(
    loaded: &LoadedManifest,
    overflow_source: &HostOverflowUidSource,
) -> PreflightOutcome {
    match confined_agent_uid_with_overflow_source(loaded, overflow_source) {
        Ok(Some(admitted)) => PreflightOutcome::Admits {
            agent_uid: admitted.agent_uid,
            gate_uid: admitted.gate_uid,
        },
        Ok(None) => PreflightOutcome::NothingConfined,
        Err(err) => PreflightOutcome::Refused {
            detail: format!(
                "this host will NOT admit the installed manifest: {err}. \
                 Reissue the manifest with a valid uid through the publisher, then \
                 re-run this check before replacing the daemon"
            ),
        },
    }
}

/// Validate a parsed rule's match axes at snapshot-build time (codex round-4
/// HIGH + MEDIUM). Mirrors the TS build-time gate (`ip-cidr.ts` `isValidIp` /
/// `parseCidr`):
///
///   - every `match.ip` entry must be a syntactically valid IPv4/IPv6 literal;
///   - every `match.cidr` entry must be `addr/prefix` with a valid IP base, an
///     all-digits prefix, and the prefix within the family's legal range
///     ([0,32] v4, [0,128] v6);
///   - `time_window` must be absent (the daemon cannot enforce it — see
///     [`PolicySnapshotError::UnenforceableRuleAxis`]).
///
/// REJECTING the manifest (rather than letting malformed entries silently
/// never-match at evaluation time) is the fail-closed disposition: a deny rule
/// with a typo'd CIDR must not quietly stop firing.
fn validate_rule_axes(rule: &AllowlistRule) -> Result<(), PolicySnapshotError> {
    if rule.time_window.is_some() {
        return Err(PolicySnapshotError::UnenforceableRuleAxis {
            rule_id: rule.id.clone(),
            axis: "time_window",
        });
    }
    // Fail closed at admission on the `prompt` disposition. The Linux L2 path
    // has no operator-decision round trip, so a prompt rule can only be served
    // by silently downgrading it to Drop (see `evaluate` below), which enforces
    // a verdict the operator never signed. Refuse the whole manifest here with a
    // typed error instead, exactly as the other unenforceable axes are refused,
    // so the prior good policy is retained until the flow-suspension protocol
    // lands. Contract: Linux_Enforcement_Sprint_Architecture, "Ship allow and
    // deny policy first. Linux must reject `prompt` dispositions at policy
    // admission until the operator-decision round trip is fully implemented."
    if matches!(rule.disposition, RuleDisposition::Prompt) {
        return Err(PolicySnapshotError::UnsupportedDisposition {
            rule_id: rule.id.clone(),
        });
    }
    // The Linux L2 packet path currently receives the wire destination IP and
    // cgroup-derived agent id.  It does not yet have an authenticated DNS/SNI
    // binding or a trustworthy template attestation.  Refuse those axes at
    // admission instead of accepting a signed rule which can never match (or,
    // worse, matching an attacker-supplied hostname/template in the future).
    if rule.match_clause.host.is_some() {
        return Err(PolicySnapshotError::UnenforceableRuleAxis {
            rule_id: rule.id.clone(),
            axis: "match.host (authenticated DNS/SNI binding unavailable)",
        });
    }
    if rule.match_clause.host_pattern.is_some() {
        return Err(PolicySnapshotError::UnenforceableRuleAxis {
            rule_id: rule.id.clone(),
            axis: "match.host_pattern (authenticated DNS/SNI binding unavailable)",
        });
    }
    if !rule.scope.template_ids.is_empty() {
        return Err(PolicySnapshotError::UnenforceableRuleAxis {
            rule_id: rule.id.clone(),
            axis: "scope.template_ids (template attestation unavailable)",
        });
    }

    let has_destination = rule
        .match_clause
        .ip
        .as_ref()
        .is_some_and(|values| !values.is_empty())
        || rule
            .match_clause
            .cidr
            .as_ref()
            .is_some_and(|values| !values.is_empty());
    if !has_destination {
        return Err(PolicySnapshotError::InvalidMatchAxis {
            rule_id: rule.id.clone(),
            axis: "match",
            value: "<missing destination>".to_string(),
            message: "Linux L2 requires a non-empty ip or cidr destination axis",
        });
    }

    if let Some(protocol) = rule.match_clause.protocol.as_deref() {
        if !matches!(protocol, "tcp" | "udp" | "tcp+udp") {
            return Err(PolicySnapshotError::InvalidMatchAxis {
                rule_id: rule.id.clone(),
                axis: "match.protocol",
                value: protocol.to_string(),
                message: "expected exactly tcp, udp, or tcp+udp",
            });
        }
    }
    if rule.match_clause.port.as_ref().is_some_and(Vec::is_empty) {
        return Err(PolicySnapshotError::InvalidMatchAxis {
            rule_id: rule.id.clone(),
            axis: "match.port",
            value: "[]".to_string(),
            message: "empty arrays are not valid constraints",
        });
    }
    for (axis, values) in [
        ("scope.agent_ids", &rule.scope.agent_ids),
        ("scope.template_ids", &rule.scope.template_ids),
    ] {
        if values.iter().any(|value| value.is_empty()) {
            return Err(PolicySnapshotError::InvalidMatchAxis {
                rule_id: rule.id.clone(),
                axis,
                value: "<empty string>".to_string(),
                message: "scope identifiers must be non-empty",
            });
        }
    }
    if let Some(ips) = rule.match_clause.ip.as_ref() {
        if ips.is_empty() {
            return Err(PolicySnapshotError::InvalidMatchAxis {
                rule_id: rule.id.clone(),
                axis: "match.ip",
                value: "[]".to_string(),
                message: "empty arrays are not valid constraints",
            });
        }
        for entry in ips {
            if entry.parse::<std::net::IpAddr>().is_err() {
                return Err(PolicySnapshotError::InvalidMatchAxis {
                    rule_id: rule.id.clone(),
                    axis: "match.ip",
                    value: entry.clone(),
                    message: "not a valid IPv4/IPv6 literal",
                });
            }
        }
    }
    if let Some(cidrs) = rule.match_clause.cidr.as_ref() {
        if cidrs.is_empty() {
            return Err(PolicySnapshotError::InvalidMatchAxis {
                rule_id: rule.id.clone(),
                axis: "match.cidr",
                value: "[]".to_string(),
                message: "empty arrays are not valid constraints",
            });
        }
        for entry in cidrs {
            validate_cidr_literal(entry).map_err(|message| {
                PolicySnapshotError::InvalidMatchAxis {
                    rule_id: rule.id.clone(),
                    axis: "match.cidr",
                    value: entry.clone(),
                    message,
                }
            })?;
        }
    }
    Ok(())
}

/// Syntactic CIDR validation, parity with TS `parseCidr`: `addr/prefix`,
/// valid IP base, all-digits prefix, prefix within the family's legal range.
fn validate_cidr_literal(cidr: &str) -> Result<(), &'static str> {
    use std::net::IpAddr;
    let Some((base_str, prefix_str)) = cidr.split_once('/') else {
        return Err("missing '/prefix'");
    };
    let Ok(base) = base_str.parse::<IpAddr>() else {
        return Err("base address is not a valid IPv4/IPv6 literal");
    };
    if prefix_str.is_empty() || !prefix_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err("prefix is not a non-negative integer");
    }
    let Ok(prefix) = prefix_str.parse::<u32>() else {
        return Err("prefix is not a non-negative integer");
    };
    let max = match base {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    };
    if prefix > max {
        return Err("prefix exceeds the address family's maximum");
    }
    Ok(())
}

fn validate_agent_identity_collisions(rules: &[AllowlistRule]) -> Result<(), PolicySnapshotError> {
    let mut agent_ids = HashSet::new();
    for rule in rules {
        for agent_id in &rule.scope.agent_ids {
            agent_ids.insert(agent_id.as_str());
        }
    }

    let mut systemd_units: HashMap<String, &str> = HashMap::new();
    let mut nft_chains: HashMap<String, &str> = HashMap::new();
    for agent_id in agent_ids {
        reject_identity_collision(
            &mut systemd_units,
            "systemd unit",
            crate::cgroup::scope_unit_name(agent_id),
            agent_id,
        )?;
        reject_identity_collision(
            &mut nft_chains,
            "nft chain",
            crate::nftables::agent_chain_name(agent_id),
            agent_id,
        )?;
    }
    Ok(())
}

fn reject_identity_collision<'a>(
    seen: &mut HashMap<String, &'a str>,
    resource_kind: &'static str,
    resource_name: String,
    agent_id: &'a str,
) -> Result<(), PolicySnapshotError> {
    if let Some(existing) = seen.insert(resource_name.clone(), agent_id) {
        if existing != agent_id {
            return Err(PolicySnapshotError::AgentIdentityCollision {
                resource_kind,
                resource_name,
                left_agent_id: existing.to_string(),
                right_agent_id: agent_id.to_string(),
            });
        }
    }
    Ok(())
}

/// Audit operation for an allowed attempt; consumers use this exact wire tag.
pub const OPERATION_EGRESS_APPROVED: &str = "egress_approved";
/// Audit operation for an attempt awaiting approval; consumers use this exact wire tag.
pub const OPERATION_EGRESS_PENDING: &str = "egress_pending";
/// Audit operation for a denied attempt; consumers use this exact wire tag.
pub const OPERATION_EGRESS_BLOCKED: &str = "egress_blocked";

/// Operation tag that maps to the existing Sanctuary `AuditEntry.operation`
/// enum per scope-lock §8.
fn operation_for_verdict(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Allow { .. } => OPERATION_EGRESS_APPROVED,
        Verdict::PromptRequired { .. } => OPERATION_EGRESS_PENDING,
        Verdict::Deny { .. } => OPERATION_EGRESS_BLOCKED,
    }
}

/// `decision_provenance` field per scope-lock §8 critical-event shape.
fn decision_provenance(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Allow { .. } | Verdict::PromptRequired { .. } => "static_rule",
        Verdict::Deny {
            reason: DeniedReason::DefaultDeny,
        } => "default_deny",
        Verdict::Deny {
            reason: DeniedReason::ExplicitRule { .. },
        } => "static_rule",
        Verdict::Deny {
            reason: DeniedReason::AuditWalAppendFailed,
        } => "audit_wal_append_failed",
    }
}

/// `result` field per scope-lock §8 (mirrors existing AuditEntry shape).
fn result_for_verdict(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Allow { .. } => "success",
        // Prompts have no terminal decision yet; the request itself was
        // accepted into the prompt queue, so result=success matches the
        // shape of "the gate did its job and routed correctly."
        Verdict::PromptRequired { .. } => "success",
        Verdict::Deny { .. } => "failure",
    }
}

/// Pull the rule_id (if any) that drove the verdict, for the audit entry's
/// `details.rule_id_matched` field. None on default-deny and on the
/// audit-WAL-append-failed dispatch (where the original verdict was
/// discarded in favor of fail-closed).
fn matched_rule_id(verdict: &Verdict) -> Option<&str> {
    match verdict {
        Verdict::Allow { rule_id } => Some(rule_id.as_str()),
        Verdict::PromptRequired { rule_id } => Some(rule_id.as_str()),
        Verdict::Deny {
            reason: DeniedReason::ExplicitRule { rule_id },
        } => Some(rule_id.as_str()),
        Verdict::Deny {
            reason: DeniedReason::DefaultDeny,
        } => None,
        Verdict::Deny {
            reason: DeniedReason::AuditWalAppendFailed,
        } => None,
    }
}

fn audit_text(value: &str) -> Result<serde_json::Value, CanonicalJsonError> {
    if value.contains('\0') {
        return Err(CanonicalJsonError::UnsupportedKind(
            "audit text contains NUL",
        ));
    }
    Ok(serde_json::Value::String(value.to_string()))
}

/// Build the canonical-JSON `AuditEntry` body for a verdict + request.
///
/// The caller supplies a resolved [`ProtectionSubject`], so this builder never
/// invents an audit principal from a bare agent name. `identity_id` is the
/// rendered subject (`fortress_id/uid-N`), `fortress_id` is read from the same
/// subject, `operation` comes from [`operation_for_verdict`], `result` comes
/// from [`result_for_verdict`], and `details` carries destination metadata plus
/// rule provenance.
///
/// The body is canonicalized so the bytes Sanctuary main signs on drain
/// match what the daemon hashed into the WAL chain. `timestamp_iso8601`
/// is supplied by the caller (the daemon stamps it at evaluation time).
pub fn build_audit_event_canonical_json(
    verdict: &Verdict,
    request: &EvaluationRequest,
    subject: &ProtectionSubject,
    timestamp_iso8601: &str,
) -> Result<String, CanonicalJsonError> {
    let mut details = serde_json::Map::new();
    details.insert("agent_id".to_string(), audit_text(&request.agent_id)?);
    details.insert(
        "agent_template".to_string(),
        audit_text(&request.agent_template)?,
    );
    if let Some(host) = request.dest_host.as_ref() {
        details.insert("dest_host".to_string(), audit_text(host)?);
    }
    if let Some(ip) = request.dest_ip.as_ref() {
        details.insert("dest_ip".to_string(), audit_text(ip)?);
    }
    details.insert(
        "dest_port".to_string(),
        serde_json::Value::Number(serde_json::Number::from(request.dest_port)),
    );
    details.insert(
        "dest_protocol".to_string(),
        audit_text(&request.dest_protocol)?,
    );
    details.insert(
        "opaque".to_string(),
        serde_json::Value::Bool(request.opaque),
    );
    details.insert(
        "decision_provenance".to_string(),
        serde_json::Value::String(decision_provenance(verdict).to_string()),
    );
    if let Some(rule_id) = matched_rule_id(verdict) {
        details.insert("rule_id_matched".to_string(), audit_text(rule_id)?);
    }
    let mut entry = serde_json::Map::new();
    entry.insert(
        "timestamp".to_string(),
        serde_json::Value::String(timestamp_iso8601.to_string()),
    );
    entry.insert(
        "layer".to_string(),
        serde_json::Value::String(AUDIT_LAYER.to_string()),
    );
    entry.insert(
        "operation".to_string(),
        serde_json::Value::String(operation_for_verdict(verdict).to_string()),
    );
    entry.insert(
        "identity_id".to_string(),
        // identity_id and fortress_id come from one subject; the row must not
        // combine a signed uid with a different fortress.
        serde_json::Value::String(subject.as_str().to_string()),
    );
    entry.insert(
        "fortress_id".to_string(),
        // identity_id and fortress_id come from one subject; the row must not
        // combine a signed uid with a different fortress.
        serde_json::Value::String(subject.fortress_id().to_string()),
    );
    entry.insert(
        "result".to_string(),
        serde_json::Value::String(result_for_verdict(verdict).to_string()),
    );
    entry.insert("details".to_string(), serde_json::Value::Object(details));

    canonicalize(&serde_json::Value::Object(entry))
}

/// WAL `operation` tag for a verdict that was SUPERSEDED after its own audit
/// record was already durable.
///
/// Must match `WAL_OPERATION_TO_EVENT_TYPE` in
/// `server/src/castle-wall/runtime/audit-consumer.ts`, which REJECTS a
/// producer-signed event whose operation it cannot map; an unmapped operation
/// would make the superseding record itself unreadable, which is worse than the
/// divergence it exists to close.
pub const OPERATION_VERDICT_SUPERSEDED: &str = "egress_verdict_superseded";

/// Build the canonical-JSON body that SUPERSEDES an already-durable verdict.
///
/// ## Why a second record rather than a corrected first one
///
/// The audit WAL is append-only and hash-chained: the record for the superseded
/// sequence is already durable and already chained into every later entry, so it
/// cannot be edited without breaking the chain the consumer verifies. Emitting a
/// later record that NAMES the sequence it overrides is the only correction the
/// structure admits, and it is strictly better evidence than an edit would be:
/// the reader sees both what was decided and that it was overridden, in order.
///
/// ## Strict sequence semantics
///
/// `superseded_wal_seq` names an EARLIER sequence, always. WAL sequences are
/// monotonic and this record is appended after the one it supersedes, so
/// `this.seq > superseded_wal_seq` holds by construction. A reader resolving the
/// final verdict for sequence N must therefore scan FORWARD from N for a
/// superseding record naming N; a record naming a sequence at or after itself is
/// malformed and must be rejected rather than applied.
pub fn build_superseding_verdict_canonical_json(
    superseded_wal_seq: u64,
    final_verdict: &str,
    reason: &str,
    subject: &ProtectionSubject,
    timestamp_iso8601: &str,
) -> Result<String, CanonicalJsonError> {
    let mut details = serde_json::Map::new();
    details.insert(
        "superseded_wal_seq".to_string(),
        serde_json::Value::Number(serde_json::Number::from(superseded_wal_seq)),
    );
    details.insert("final_verdict".to_string(), audit_text(final_verdict)?);
    details.insert("reason".to_string(), audit_text(reason)?);

    let mut entry = serde_json::Map::new();
    entry.insert(
        "timestamp".to_string(),
        serde_json::Value::String(timestamp_iso8601.to_string()),
    );
    entry.insert(
        "layer".to_string(),
        serde_json::Value::String(AUDIT_LAYER.to_string()),
    );
    entry.insert(
        "operation".to_string(),
        serde_json::Value::String(OPERATION_VERDICT_SUPERSEDED.to_string()),
    );
    entry.insert(
        "identity_id".to_string(),
        // identity_id and fortress_id come from one subject; the correction
        // names the receipt's own subject.
        serde_json::Value::String(subject.as_str().to_string()),
    );
    entry.insert(
        "fortress_id".to_string(),
        // identity_id and fortress_id come from one subject; the correction
        // names the receipt's own subject.
        serde_json::Value::String(subject.fortress_id().to_string()),
    );
    // `blocked`, not `superseded`: the RESULT field says what happened to the
    // packet, and what happened is that it was dropped on the wire. The
    // `operation` is what says this record corrects an earlier one.
    entry.insert(
        "result".to_string(),
        serde_json::Value::String("blocked".to_string()),
    );
    entry.insert("details".to_string(), serde_json::Value::Object(details));

    canonicalize(&serde_json::Value::Object(entry))
}

#[cfg(test)]
mod tests;
