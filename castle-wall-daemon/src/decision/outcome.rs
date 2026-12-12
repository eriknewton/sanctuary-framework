//! Decision evidence and timestamp formatting.

use super::*;

pub(super) fn should_log(n: u64) -> bool {
    n.is_power_of_two()
}

/// Evidence produced, or deliberately not produced, for a policy decision.
#[derive(Debug, Clone)]
pub enum OutcomeEvidence {
    Recorded {
        verdict: Verdict,
        wal_seq: u64,
        subject: ProtectionSubject,
        event_canonical_json: String,
    },
    RingOnlyFailClosed {
        subject: ProtectionSubject,
        event_canonical_json: String,
    },
    Unattributed,
}

/// Policy decision plus its durable evidence receipt.
#[derive(Debug, Clone)]
pub struct EvaluationOutcome {
    pub evidence: OutcomeEvidence,
    pub timestamp_iso8601: String,
}

impl EvaluationOutcome {
    pub fn verdict(&self) -> Verdict {
        match &self.evidence {
            OutcomeEvidence::Recorded { verdict, .. } => verdict.clone(),
            OutcomeEvidence::RingOnlyFailClosed { .. } => Verdict::Deny {
                reason: DeniedReason::AuditWalAppendFailed,
            },
            OutcomeEvidence::Unattributed => Verdict::Deny {
                reason: DeniedReason::DefaultDeny,
            },
        }
    }

    pub fn releases(&self) -> bool {
        // Only a recorded Allow releases a packet; every outcome without a
        // recorded subject denies with no weaker subject synthesized later.
        matches!(
            &self.evidence,
            OutcomeEvidence::Recorded {
                verdict: Verdict::Allow { .. },
                ..
            }
        )
    }

    pub fn wal_seq(&self) -> Option<u64> {
        match &self.evidence {
            OutcomeEvidence::Recorded { wal_seq, .. } => Some(*wal_seq),
            OutcomeEvidence::RingOnlyFailClosed { .. } | OutcomeEvidence::Unattributed => None,
        }
    }

    pub fn event_canonical_json(&self) -> Option<&str> {
        match &self.evidence {
            OutcomeEvidence::Recorded {
                event_canonical_json,
                ..
            }
            | OutcomeEvidence::RingOnlyFailClosed {
                event_canonical_json,
                ..
            } => Some(event_canonical_json.as_str()),
            OutcomeEvidence::Unattributed => None,
        }
    }

    pub fn subject(&self) -> Option<&ProtectionSubject> {
        match &self.evidence {
            OutcomeEvidence::Recorded { subject, .. }
            | OutcomeEvidence::RingOnlyFailClosed { subject, .. } => Some(subject),
            OutcomeEvidence::Unattributed => None,
        }
    }
}

/// Errors returned before a kernel verdict can be produced.
#[derive(Debug, thiserror::Error)]
pub enum AttemptError {
    #[error("manifest store not wired into this decision engine")]
    ManifestStoreUnwired,
    #[error("WAL writer not wired into this decision engine")]
    WalUnwired,
    #[error("manifest store mutex poisoned")]
    ManifestStorePoisoned,
    #[error("WAL writer mutex poisoned")]
    WalPoisoned,
    #[error("audit-event canonicalization failed: {0}")]
    AuditCanonicalize(CanonicalJsonError),
    #[error("WAL append failed: {0}")]
    WalAppend(WalError),
}

pub(super) fn current_timestamp_iso8601() -> String {
    let now = std::time::SystemTime::now();
    let duration = now
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let total_ms = duration.as_millis() as i128;
    let seconds = (total_ms / 1000) as i64;
    let milliseconds = (total_ms % 1000) as i64;
    let (year, month, day, hour, minute, second) = ymd_hms_from_unix_seconds(seconds);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{milliseconds:03}Z")
}

fn ymd_hms_from_unix_seconds(unix_seconds: i64) -> (i32, u32, u32, u32, u32, u32) {
    let seconds_per_day: i64 = 86_400;
    let mut days = unix_seconds.div_euclid(seconds_per_day);
    let mut seconds_of_day = unix_seconds.rem_euclid(seconds_per_day);
    if seconds_of_day < 0 {
        seconds_of_day += seconds_per_day;
        days -= 1;
    }
    let shifted_days = days + 719_468;
    let era = if shifted_days >= 0 {
        shifted_days
    } else {
        shifted_days - 146_096
    } / 146_097;
    let day_of_era = shifted_days - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * month_prime + 2) / 5 + 1) as u32;
    let month = (if month_prime < 10 {
        month_prime + 3
    } else {
        month_prime - 9
    }) as u32;
    let calendar_year = (if month <= 2 { year + 1 } else { year }) as i32;
    let hour = (seconds_of_day / 3600) as u32;
    let minute = ((seconds_of_day % 3600) / 60) as u32;
    let second = (seconds_of_day % 60) as u32;
    (calendar_year, month, day, hour, minute, second)
}
