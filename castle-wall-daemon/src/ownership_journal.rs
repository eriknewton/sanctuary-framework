//! Root-owned, AUTHENTICATED ownership journal for the host nftables runtime.
//! (blockers 2, 3, 4)
//!
//! The acquisition path takes the host lock, then creates the `sanctuary-castle`
//! table. Without a durable record of "this daemon is mid-acquisition / owns
//! this table", a crash, `SIGKILL`, or systemd `TimeoutStartSec` between the
//! atomic `create` and the in-memory capture of the table handles would leave a
//! table behind that a naive restart cannot tell apart from a foreign table: the
//! old behavior REFUSED any pre-existing `sanctuary-castle` table, so the very
//! table this daemon created would wedge every subsequent restart forever. But
//! the fix must NOT be "blanket-clean any pre-existing table by name" — that
//! would clobber genuinely foreign state.
//!
//! This journal is the discriminator. It records a strict state machine —
//! `Preparing` before the kernel mutation, `Owned` (with the captured handles)
//! after — bound to a random per-acquisition `marker` (also stamped as the nft
//! table comment), the current `boot_id` (nft state does not survive a reboot,
//! so a journal from a prior boot never authorizes reclaiming a live table), and
//! a `source` identity (the daemon binary path). On restart, reclaim happens
//! ONLY when the journal schema, marker, boot id, source, and the live table's
//! EXACT owned identity all agree; anything else refuses without deleting, so a
//! foreign table is never adopted or clobbered.
//!
//! ## Authentication (blocker 3)
//!
//! The record is not merely a file: it carries an HMAC-SHA256 tag over its exact
//! canonical bytes, keyed by a persistent machine-local key that is generated and
//! read ONLY under the root-owned `StateDirectory` (`/var/lib/sanctuary`, 0700).
//! A record whose MAC does not verify — a hand-edited handle, a truncated file, a
//! record re-keyed by a different machine — is a HARD ERROR, never silently
//! treated as "no journal": a corrupt ownership proof must fail the daemon
//! closed, not fall through to a fresh create that could clobber a live owned
//! table. The key file and the journal file are both opened `O_NOFOLLOW`
//! (no symlink traversal), required to be regular files owned by the current
//! (root, in production) euid with no group/other permission bits, and bounded in
//! length. Verification is constant-time; temporary key and MAC material is
//! zeroed where practical.
//!
//! Durability is a propagated claim, not an assumption: `store_atomic` fsyncs the
//! temp file AND the parent directory and SURFACES either fsync's failure — an
//! atomic rename over an unsynced file is not durable across power loss, so a
//! failed sync fails the write closed rather than returning a false success.
//!
//! The journal is written to an explicit, locked-down `StateDirectory`
//! (`/var/lib/sanctuary`, provisioned root-owned by the systemd unit) rather than
//! an ephemeral `RuntimeDirectory`, so it survives a service restart and —
//! together with the boot-id guard — a reboot. The state-machine DECISION is a
//! pure function over `(journal, table_present, boot_id, source)` so every crash
//! boundary is unit-testable on any host without a kernel; the file I/O around it
//! is thin.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Production journal location. Under the systemd unit's `StateDirectory=`
/// (`/var/lib/sanctuary`, root-owned, 0700) so it persists across service
/// restarts and reboots. Must stay under the unit's
/// `StateDirectory`/`ReadWritePaths`; a path the unit does not make writable
/// would fail the durable write and (correctly) fail the daemon closed.
///
/// The host lock lives in the SAME persistent StateDirectory (see
/// `runtime_lock::DEFAULT_HOST_LOCK_PATH`, pinned by
/// `tests/systemd_unit.rs::unit_provisions_the_durable_state_directory_for_the_ownership_journal`),
/// NOT in `/run`. Both are overridable together through
/// `config::LinuxRuntimePaths` so a test never touches the operator's copies.
pub const DEFAULT_OWNERSHIP_JOURNAL_PATH: &str = "/var/lib/sanctuary/nft-ownership.json";

/// Production journal-authentication key location. Also under the root-owned
/// `StateDirectory`. The MAC key never leaves this file, is 0600 root-owned, and
/// is generated on first acquisition. A journal present with this key MISSING is
/// a refusal (an unauthenticated record cannot prove ownership). Must match the
/// `StateDirectory`/`ReadWritePaths` in the systemd unit.
pub const DEFAULT_JOURNAL_AUTH_KEY_PATH: &str = "/var/lib/sanctuary/nft-journal-auth.key";

/// Linux boot-id path. Its value changes on every boot, so a journal that
/// records a different boot id than the running kernel cannot describe a live
/// table (nft state is cleared on reboot). (blocker 4)
#[cfg(target_os = "linux")]
const BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";

/// Current schema version of the journal. A journal recording any other version
/// is treated as UNUSABLE and a HARD ERROR (not silently None), so an old-format
/// record can never authorize a reclaim and never fails open.
pub const JOURNAL_SCHEMA_VERSION: u32 = 1;

/// Length of the journal-authentication key in bytes (256-bit HMAC-SHA256 key).
pub const AUTH_KEY_LEN: usize = 32;

/// Domain-separation prefix for the journal MAC. Binding the tag to this domain
/// prevents a MAC minted for any other purpose (or by any other subsystem sharing
/// the key file, of which there are none) from ever validating here.
const MAC_DOMAIN: &[u8] = b"sanctuary.castle-wall.nft-ownership-journal.v1\n";

/// Upper bound on the on-disk authenticated envelope size.
///
/// DERIVATION from [`MAX_RECORD_BYTES`], not a chosen round number: the record is
/// base64'd, so `4 * ceil(4096 / 3)` = 5464 bytes, plus the fixed envelope keys
/// and punctuation (`mac_scheme`, `record_b64`, `mac_hex` with their quotes and
/// commas, about 60 bytes), the 14-byte scheme tag and the 64-character hex MAC:
/// 5602 bytes. Rounded up to 16 KiB so a future envelope field does not need a
/// coordinated bound change, and a file larger than this is malformed or hostile
/// and is rejected before any parse, bounding the work an attacker who can write
/// the StateDirectory could force.
pub(crate) const MAX_ENVELOPE_BYTES: u64 = 16 * 1024;

/// Upper bound on the decoded record bytes (the canonical `OwnershipJournal`
/// JSON).
///
/// DERIVATION over BOUNDED fields, so JSON serialisation cannot expand past it:
/// the boot id is at most [`MAX_BOOT_ID_BYTES`] of hex and hyphens, the source is
/// at most [`MAX_SOURCE_BYTES`] of printable ASCII with no quote or backslash (so
/// no character escapes to two bytes), the marker is
/// `OWNER_MARKER_PREFIX` (26) plus a 32-character hex nonce = 58 bytes, the two
/// handles and the schema version are at most 20, 20 and 10 decimal digits, and
/// the confined array is [`MAX_CONFINED_HISTORY`] entries of
/// `{"uid":4294967295,"role":"agent"}` (33 bytes) plus 15 commas and 2 brackets =
/// 545 bytes. With every fixed key, quote, colon and comma (about 150 bytes) the
/// worst case is 512 + 64 + 58 + 50 + 545 + 150 = 1379 bytes. Rounded up to 4 KiB
/// for headroom; `record_worst_case_fits_the_byte_bound` serialises the maximal
/// record and asserts it, so the derivation is checked and not just asserted.
pub(crate) const MAX_RECORD_BYTES: usize = 4 * 1024;

/// Largest confined-uid history one boot's journal record may carry.
///
/// DERIVATION: a signed manifest names at most one agent uid and one gate uid, so
/// 16 entries is 8 admitted identities within a single boot with no disarm. More
/// than seven identity rotations in one boot is not an operating shape this daemon
/// supports. A binding that would push the array past the cap is REFUSED, never
/// truncated: a truncated history silently drops a uid whose processes may still
/// be alive, which is the exact fail-open the array exists to close.
/// Must match `DENY_SET_MAX` in `crate::nftables`, which bounds the LIVE deny set
/// (a wider bound, because it also unions the live table's own bindings).
pub const MAX_CONFINED_HISTORY: usize = 16;

/// Longest accepted boot id, in bytes. A Linux `boot_id` is a formatted UUID (32
/// hex digits plus 4 hyphens = 36), and the non-Linux sentinel is shorter; 64
/// leaves room for a longer future form while keeping [`MAX_RECORD_BYTES`]
/// derivable. A longer value is REFUSED at read and at store, never truncated,
/// because a truncated boot id could collide with another boot's prefix and let a
/// prior-boot record authorise a reclaim.
const MAX_BOOT_ID_BYTES: usize = 64;

/// Longest accepted source (the daemon binary path), in bytes. `PATH_MAX` on
/// Linux is 4096, but a daemon installed deeper than 512 bytes is not an
/// operating shape and the bound keeps [`MAX_RECORD_BYTES`] derivable. A longer
/// path is REFUSED rather than truncated: two binaries sharing a 512-byte prefix
/// would otherwise authorise each other's reclaim.
const MAX_SOURCE_BYTES: usize = 512;

/// The MAC scheme tag stamped in the envelope so a future scheme change is
/// explicit rather than a silent reinterpretation of the tag bytes.
const MAC_SCHEME_V1: &str = "hmac-sha256-v1";

/// Errors from journal persistence, authentication, and durability.
#[derive(Debug, thiserror::Error)]
pub enum OwnershipJournalError {
    #[error("failed to write ownership journal at {path}: {source}")]
    Write {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to read ownership journal at {path}: {source}")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// A durability step (file or parent-directory fsync) failed. Surfaced rather
    /// than swallowed: an atomic rename over an unsynced file is not durable, so a
    /// failed sync must fail the write closed.
    #[error("failed to durably sync ownership journal at {path}: {source}")]
    Durability {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// The journal file exists but the authentication key is absent. An
    /// unauthenticated record is not an ownership proof, so this is a refusal, not
    /// a silent fresh start.
    #[error("ownership journal at {journal} exists but its authentication key {key} is missing; refusing (an unauthenticated record is not proof)")]
    KeyMissing { journal: PathBuf, key: PathBuf },
    /// The authentication key file failed a security precondition (not a regular
    /// file, a symlink, wrong owner, group/other-accessible mode, or wrong
    /// length). A key that cannot be trusted cannot authenticate a proof.
    #[error("journal authentication key at {path} is unsafe: {reason}")]
    UnsafeKey { path: PathBuf, reason: String },
    /// The journal file failed a security precondition (not a regular file, a
    /// symlink, wrong owner, or a group/other-accessible mode).
    #[error("ownership journal at {path} is unsafe: {reason}")]
    UnsafeJournal { path: PathBuf, reason: String },
    /// The journal is present but its authenticated envelope is malformed, its MAC
    /// does not verify, its schema is unknown, or its record does not parse. This
    /// is a HARD ERROR (never `None`): a corrupt ownership proof must fail the
    /// daemon closed, so it can neither authorize a reclaim nor be mistaken for a
    /// clean first boot that would create/clobber over live state.
    #[error("ownership journal at {path} is corrupt or unauthenticated: {reason}")]
    Corrupt { path: PathBuf, reason: String },
    /// The Linux boot id could not be read or validated. (blocker 4) An empty or
    /// unreadable boot id is a hard activation error, never an empty string that
    /// would let a prior-boot record masquerade as current.
    #[error("could not read a valid Linux boot id at {path}: {reason}")]
    BootId { path: PathBuf, reason: String },
    /// A binding would push this boot's confined history past its cap. REFUSED,
    /// never truncated: the repair is the disarm verb, which clears the journal so
    /// the next acquisition starts a fresh history.
    #[error(
        "this boot's confined identity history is full ({count} entries, cap {cap}); \
         the array is never truncated because a dropped uid would stop being denied. \
         Stop the castle-wall unit, then run the disarm verb to clear the journal"
    )]
    ConfinedHistoryFull { count: usize, cap: usize },
    /// A write after activation found no `Owned` record for the activation this
    /// process runs under, so it stored NOTHING. Register
    /// `LINUX-JOURNAL-OWNED-WRITERS-01`: extending a foreign activation's record
    /// would attribute this process's bindings to a table it does not hold, and
    /// silently returning `Ok` over a `Preparing` or absent record would hide that
    /// the confined history was not written.
    #[error(
        "ownership journal at {path} is not the Owned record for this process's \
         activation ({observed}); nothing was written"
    )]
    NotOwnedForActivation {
        path: PathBuf,
        observed: ActivationMismatch,
    },
}

/// Why a post-activation journal write found no `Owned` record for its activation.
///
/// Each variant is a distinct regression of the journal under a live daemon; the
/// write refuses on all three (see [`OwnedJournalHandle`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivationMismatch {
    /// No journal file is present.
    Absent,
    /// The record is `Preparing` (for any identity): no history exists to extend.
    Preparing,
    /// The record is `Owned`, but for a different activation (any of schema,
    /// marker, boot id, source, table handle or base chain handle differs).
    OtherActivation,
}

impl std::fmt::Display for ActivationMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ActivationMismatch::Absent => "the record is absent",
            ActivationMismatch::Preparing => "the record is Preparing",
            ActivationMismatch::OtherActivation => "the record is Owned for another activation",
        })
    }
}

/// The identity fields every journal record carries. All must match on restart
/// for a reclaim to be authorized. `marker` is the random per-acquisition nonce
/// (also the nft table comment); `boot_id` scopes the record to the boot whose
/// kernel state it describes; `source` is the daemon binary identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalIdentity {
    pub schema_version: u32,
    pub marker: String,
    pub boot_id: String,
    pub source: String,
}

impl JournalIdentity {
    /// Whether this record's identity matches the running context AND the
    /// current schema. A mismatch (old schema, prior boot, different binary,
    /// different nonce) means "not this daemon's current acquisition."
    fn matches(&self, boot_id: &str, source: &str) -> bool {
        self.schema_version == JOURNAL_SCHEMA_VERSION
            && self.boot_id == boot_id
            && self.source == source
    }
}

/// The persisted ownership state machine. `Preparing` is written durably BEFORE
/// the atomic `create`; `Owned` is written durably AFTER the handles are
/// captured and verified (the "finalize" step). The journal is cleared ONLY by
/// the explicit disarm path, AFTER the owned table's deletion and absence are
/// positively confirmed — never by ordinary shutdown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum OwnershipJournal {
    /// About to create (or mid-create) the table with `identity.marker`. If a
    /// crash happens here, a restart can prove the live table is ours by
    /// matching the marker, then finalize; a live table whose marker differs is
    /// foreign and refused.
    Preparing { identity: JournalIdentity },
    /// The table was created, its handles captured and verified. This is the
    /// steady state a systemd restart reclaims from.
    Owned {
        identity: JournalIdentity,
        table_handle: u64,
        base_chain_handle: u64,
        /// The confined identities this daemon has admitted during THIS boot,
        /// written ahead of every kernel binding, and covered by the record MAC
        /// exactly as every other field is.
        ///
        /// THREE STATES, and the distinction between the first two is
        /// essential, which is why this is an `Option` and never a bare `Vec`
        /// with a serde default:
        ///
        ///   * `None` (the key ABSENT on disk) means UNKNOWN HISTORY: the record
        ///     was written by a binary that predates this field, so neither the
        ///     manifest nor the live table can prove which uids were bound during
        ///     this boot. The safety net for such a record is host-wide.
        ///   * `Some(vec![])` means KNOWN-EMPTY: this binary wrote the record and
        ///     no identity had been bound yet.
        ///   * `Some(non-empty)` is the known history.
        ///
        /// A bare `Vec` with `#[serde(default)]` would read an ABSENT key as
        /// known-empty, which would narrow the net over a previous binary's record
        /// and let a rotated-away uid out. `skip_serializing_if` keeps `None` off
        /// the disk entirely (the key is omitted, never written as `null`), while a
        /// `Some(vec![])` IS written as `[]` because the skip never applies to a
        /// `Some`. An explicit `null` on disk also reads back as `None`.
        /// `confined_serialisation_keeps_absent_null_and_empty_distinct` pins all
        /// three forms at the byte level.
        ///
        /// Only ADMITTED identities ever enter this array (write-ahead from the
        /// manifest side). A uid observed only on the live kernel table informs the
        /// DENY set and never this record, because a `CAP_NET_ADMIN` actor can
        /// write a table but not a MAC-covered journal.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confined: Option<Vec<ConfinedIdentity>>,
    },
}

/// Which confined principal a journal uid entry names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfinedRole {
    /// The manifest's `agent_uid`.
    Agent,
    /// The manifest's optional, distinct `gate_uid`.
    Gate,
}

/// One admitted confined identity, as the journal records it.
/// Must match the `confined` array element shape in `D1b` step 1 of
/// `Review/Sanctuary/Linux_Safety_Net_Carveout_Design_2026-09-17.md`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfinedIdentity {
    pub uid: u32,
    pub role: ConfinedRole,
}

impl OwnershipJournal {
    fn identity(&self) -> &JournalIdentity {
        match self {
            OwnershipJournal::Preparing { identity } => identity,
            OwnershipJournal::Owned { identity, .. } => identity,
        }
    }

    /// This boot's recorded confined history, or `None` for UNKNOWN HISTORY.
    ///
    /// A `Preparing` record carries no array at all and answers `None`, which is
    /// correct for a different reason than a legacy `Owned` record does: no
    /// binding has preceded it, so the caller resolves from the admitted identity.
    /// The caller distinguishes the two by the record's state, never by this value
    /// alone.
    pub fn confined(&self) -> Option<&[ConfinedIdentity]> {
        match self {
            OwnershipJournal::Preparing { .. } => None,
            OwnershipJournal::Owned { confined, .. } => confined.as_deref(),
        }
    }

    /// Build an `Owned` record with a KNOWN history (possibly empty).
    ///
    /// Refuses a history over [`MAX_CONFINED_HISTORY`] rather than truncating: a
    /// dropped entry is a uid whose processes may still be live and which the net
    /// would then never deny. The caller keeps its prior good policy on this
    /// refusal.
    pub fn owned_with_known_history(
        identity: JournalIdentity,
        table_handle: u64,
        base_chain_handle: u64,
        confined: Vec<ConfinedIdentity>,
    ) -> Result<Self, OwnershipJournalError> {
        if confined.len() > MAX_CONFINED_HISTORY {
            return Err(OwnershipJournalError::ConfinedHistoryFull {
                count: confined.len(),
                cap: MAX_CONFINED_HISTORY,
            });
        }
        Ok(OwnershipJournal::Owned {
            identity,
            table_handle,
            base_chain_handle,
            confined: Some(confined),
        })
    }

    /// Build an `Owned` record that keeps UNKNOWN HISTORY: the `confined` key is
    /// omitted from the serialised record entirely.
    ///
    /// INVARIANT (D1b step 6, state-indexed): while the key is absent on a
    /// same-boot record, NO store may materialise it. Writing `[B]` over an absent
    /// key would turn unknown history into known history on the next start and let
    /// a rotated-away uid out, so a re-store of such a record goes through here and
    /// never through [`Self::owned_with_known_history`].
    pub fn owned_with_unknown_history(
        identity: JournalIdentity,
        table_handle: u64,
        base_chain_handle: u64,
    ) -> Self {
        OwnershipJournal::Owned {
            identity,
            table_handle,
            base_chain_handle,
            confined: None,
        }
    }
}

/// The activation this process runs under: the exact `Owned` identity it activated.
///
/// Must match `CastleTableOwnership` in `src/nftables.rs` (marker, table_handle,
/// base_chain_handle) plus this boot's `boot_id` and `source`. The fields are
/// private and [`JournalActivation::new`] is the one constructor, so the pin lives
/// at one site.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct JournalActivation {
    identity: JournalIdentity,
    table_handle: u64,
    base_chain_handle: u64,
}

impl JournalActivation {
    /// Name an activation. `schema_version` is always [`JOURNAL_SCHEMA_VERSION`]: an
    /// activation is only ever this binary's. Must match `CastleTableOwnership` in
    /// `src/nftables.rs`: the marker and both handles come from that value.
    // Its one production caller is the Linux-only acquisition.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn new(
        marker: String,
        table_handle: u64,
        base_chain_handle: u64,
        boot_id: String,
        source: String,
    ) -> Self {
        Self {
            identity: JournalIdentity {
                schema_version: JOURNAL_SCHEMA_VERSION,
                marker,
                boot_id,
                source,
            },
            table_handle,
            base_chain_handle,
        }
    }
}

/// PROOF TOKEN, not a cache: this value proves the journal was `Owned` for
/// `activation` when it was built, and nothing about what the record holds now.
///
/// INVARIANT (register `LINUX-JOURNAL-OWNED-WRITERS-01`): it carries no record and
/// no history on purpose. A handle that carried the record would make every later
/// write a stale overwrite, dropping each uid another write recorded since
/// construction (C2a2 gate F4); every writer therefore re-loads and re-validates
/// through [`OwnedJournalHandle::reload_for_activation`] and mutates only the record
/// that call returned. The fields are private, so [`OwnedJournalHandle::establish`]
/// is the only way to obtain one, and the type is not `Clone`: the component owns
/// the one instance and writers borrow it.
#[derive(Debug)]
pub struct OwnedJournalHandle {
    path: PathBuf,
    activation: JournalActivation,
}

/// The fields of an `Owned` record loaded IN THIS CALL. Returned by value and never
/// stored: holding one across a write is the stale-snapshot shape the handle exists
/// to prevent.
#[must_use]
pub(crate) struct OwnedRecordNow {
    pub(crate) identity: JournalIdentity,
    pub(crate) table_handle: u64,
    pub(crate) base_chain_handle: u64,
    pub(crate) confined: Option<Vec<ConfinedIdentity>>,
}

impl OwnedJournalHandle {
    /// Build the proof token from a fresh authenticated load.
    ///
    /// INVARIANT: built once, after `activate_runtime_ownership` accepted this exact
    /// identity and from a fresh load, so the token can only name the activation this
    /// process runs under. A record that is not `Owned` for that activation here
    /// means the proof the acquisition just wrote or confirmed is not on disk, and
    /// readiness is refused rather than continued on an unproven journal. The record
    /// this load returns is DISCARDED: the token keeps the path and the activation
    /// only.
    // Its one production caller is the Linux-only acquisition.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn establish(
        path: &Path,
        key: &JournalAuthKey,
        activation: JournalActivation,
    ) -> Result<Self, OwnershipJournalError> {
        let record = load(path, Some(key))?;
        let _discarded = owned_for_activation(path, &activation, record)?;
        Ok(Self {
            path: path.to_path_buf(),
            activation,
        })
    }

    /// `W_RELOAD` then `W_VALIDATE`: an authenticated load of this handle's path, and
    /// the fields of that record if and only if it is `Owned` for this handle's
    /// activation; otherwise `NotOwnedForActivation`. Every post-activation writer
    /// starts here and mutates only what this call returned.
    pub(crate) fn reload_for_activation(
        &self,
        key: &JournalAuthKey,
    ) -> Result<OwnedRecordNow, OwnershipJournalError> {
        let record = load(&self.path, Some(key))?;
        owned_for_activation(&self.path, &self.activation, record)
    }

    /// The journal file this handle proves ownership of.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// `W_VALIDATE`, shared by [`OwnedJournalHandle::establish`] and
/// [`OwnedJournalHandle::reload_for_activation`] so the two can never disagree about
/// what "Owned for this activation" means.
fn owned_for_activation(
    path: &Path,
    activation: &JournalActivation,
    record: Option<OwnershipJournal>,
) -> Result<OwnedRecordNow, OwnershipJournalError> {
    let refuse = |observed: ActivationMismatch| OwnershipJournalError::NotOwnedForActivation {
        path: path.to_path_buf(),
        observed,
    };
    match record {
        None => Err(refuse(ActivationMismatch::Absent)),
        Some(OwnershipJournal::Preparing { .. }) => Err(refuse(ActivationMismatch::Preparing)),
        Some(OwnershipJournal::Owned {
            identity,
            table_handle,
            base_chain_handle,
            confined,
        }) => {
            // INVARIANT: equality is over the WHOLE activation (schema, marker, boot
            // id, source, both kernel handles), because a record for a different
            // marker describes a different acquisition's table: writing this
            // process's history into it would attribute our bindings to a table we
            // do not hold, and overwriting it would erase that acquisition's history.
            // The cost of the refusal is bounded in the C2a2b design packet section
            // 8: after it, this process's confined history is durable nowhere until
            // the next start re-derives it.
            if identity != activation.identity
                || table_handle != activation.table_handle
                || base_chain_handle != activation.base_chain_handle
            {
                return Err(refuse(ActivationMismatch::OtherActivation));
            }
            Ok(OwnedRecordNow {
                identity,
                table_handle,
                base_chain_handle,
                confined,
            })
        }
    }
}

/// PROOF that a confined uid was written durably to this boot's journal BEFORE any
/// kernel transaction bound it.
///
/// This type is the BIND row of the design's transition table, expressed so the
/// compiler enforces the order rather than a convention doing it. The per-agent
/// kernel install requires one, and the only way to obtain one is
/// [`persist_confined_uid_write_ahead`] returning `Ok`. A failed persist therefore
/// cannot reach the kernel at all: there is no value to pass.
///
/// INVARIANT on why the order is this way round: if the kernel bound a uid that the
/// journal did not yet name, a crash in between would leave a live agent whose uid no
/// later start can recover, so the safety net would never deny it. Persisting first
/// can only ever leave the journal naming MORE than the kernel does, which is the
/// safe direction: the net over-approximates and denies a uid nobody holds.
#[derive(Debug, Clone, Copy)]
pub struct WriteAheadReceipt {
    /// The uid this receipt covers, so a caller cannot present a receipt for one uid
    /// while binding another.
    uid: u32,
}

impl WriteAheadReceipt {
    /// The uid this receipt proves was persisted.
    pub fn uid(self) -> u32 {
        self.uid
    }

    /// Mint a receipt WITHOUT a journal write. Available only under the
    /// `test-isolation` feature, which the shipped build does not enable, so no
    /// production path can forge the proof.
    /// `the_write_ahead_receipt_has_no_production_mint` states the property.
    #[cfg(feature = "test-isolation")]
    pub fn for_isolated_test(uid: u32) -> Self {
        Self { uid }
    }
}

/// Persist `uid` into this boot's confined history under the caller's host lock, and
/// return the proof the kernel-side bind requires.
///
/// This is the BIND row: the persist happens FIRST and its failure is returned, so the
/// caller refuses the manifest and keeps the prior good policy with NO kernel step.
///
/// The journal is named by an [`OwnedJournalHandle`], never by a bare path: the write
/// re-loads the record, refuses unless it is `Owned` for the handle's activation, and
/// pushes onto the history THIS call loaded (register `LINUX-JOURNAL-OWNED-WRITERS-01`).
///
/// UNKNOWN HISTORY is refused rather than written: while the `confined` key is absent
/// on a same-boot record, materialising it would mark this boot's history known and a
/// uid rotated away from earlier in the boot would stop being denied. A bind cannot
/// proceed on that record, and the operator's path is the disarm verb.
pub fn persist_confined_uid_write_ahead(
    journal: &OwnedJournalHandle,
    key: &JournalAuthKey,
    uid: u32,
    role: ConfinedRole,
) -> Result<WriteAheadReceipt, OwnershipJournalError> {
    persist_confined_uid_write_ahead_with_store(journal, key, uid, role, store_atomic)
}

/// The injected store keeps durability failures testable at the production
/// receipt-minting boundary. No receipt is returned until store succeeds. The store
/// is only ever handed the handle's own path.
fn persist_confined_uid_write_ahead_with_store(
    journal: &OwnedJournalHandle,
    key: &JournalAuthKey,
    uid: u32,
    role: ConfinedRole,
    store: impl FnOnce(&Path, &OwnershipJournal, &JournalAuthKey) -> Result<(), OwnershipJournalError>,
) -> Result<WriteAheadReceipt, OwnershipJournalError> {
    // W_RELOAD + W_VALIDATE: a record that is absent, `Preparing`, or `Owned` for
    // another activation refuses here and nothing is stored.
    let now = journal.reload_for_activation(key)?;
    let Some(mut history) = now.confined else {
        return Err(OwnershipJournalError::UnsafeJournal {
            path: journal.path().to_path_buf(),
            reason: "this boot's confined history is unknown, so a new binding cannot be \
                     recorded; stop the castle-wall unit, then run the disarm verb"
                .to_string(),
        });
    };
    // W_MUTATE. INVARIANT: the history pushed onto here is the one loaded in this
    // call; a writer that reused an earlier load would overwrite uids recorded since.
    if !history.iter().any(|entry| entry.uid == uid) {
        history.push(ConfinedIdentity { uid, role });
    }
    let next = OwnershipJournal::owned_with_known_history(
        now.identity,
        now.table_handle,
        now.base_chain_handle,
        history,
    )?;
    // W_STORE.
    store(journal.path(), &next, key)?;
    Ok(WriteAheadReceipt { uid })
}

/// The on-disk AUTHENTICATED envelope: the exact canonical record bytes plus an
/// HMAC over `MAC_DOMAIN || record_bytes`. Storing the record verbatim (base64)
/// and MACing those exact bytes avoids any JSON-canonicalization ambiguity — the
/// bytes verified are byte-for-byte the bytes parsed.
#[derive(Debug, Serialize, Deserialize)]
struct AuthenticatedEnvelope {
    /// MAC scheme tag; only `hmac-sha256-v1` is accepted in this schema.
    mac_scheme: String,
    /// Base64 (standard, padded) of the canonical `OwnershipJournal` JSON bytes.
    record_b64: String,
    /// Hex of the HMAC tag over `MAC_DOMAIN || record_bytes`.
    mac_hex: String,
}

// ---------------------------------------------------------------------------
// Authentication key.
// ---------------------------------------------------------------------------

/// A machine-local journal-authentication key. Held only transiently in memory;
/// the bytes are zeroed on drop so key material does not linger. (blocker 3)
pub struct JournalAuthKey {
    bytes: [u8; AUTH_KEY_LEN],
}

impl JournalAuthKey {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Separate current-boot protected-agent reservation domain. This does not
    /// change the existing key reader, first-acquisition generation, or nft
    /// journal envelope. Only the daemon holding this key can mint a reservation.
    pub fn reservation_mac(&self, canonical: &[u8]) -> String {
        let mut message = b"sanctuary.protected-agent.reservation/v1\n".to_vec();
        message.extend_from_slice(canonical);
        hex::encode(hmac_sha256(self.as_bytes(), &message))
    }
}

impl Drop for JournalAuthKey {
    fn drop(&mut self) {
        zeroize(&mut self.bytes);
    }
}

impl std::fmt::Debug for JournalAuthKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render key bytes.
        f.write_str("JournalAuthKey(<redacted>)")
    }
}

/// Overwrite a buffer with zeros using volatile writes so the compiler cannot
/// elide the scrub. Used for key/MAC scratch buffers.
fn zeroize(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

// ---------------------------------------------------------------------------
// Journal load / store (authenticated).
// ---------------------------------------------------------------------------

/// Load and AUTHENTICATE the journal.
///
/// * Absent journal file -> `Ok(None)` (first boot; there is nothing to reclaim).
/// * Present journal file with `key == None` -> `Err(KeyMissing)`: an
///   unauthenticated record is not an ownership proof, so it is a refusal.
/// * Present journal, MAC verifies, record parses at the current schema ->
///   `Ok(Some(journal))`.
/// * Present journal that is unsafe (symlink/owner/mode), oversized, malformed,
///   fails its MAC, or is at an unknown schema -> `Err(Corrupt/UnsafeJournal)`,
///   a HARD ERROR. A corrupt proof NEVER reads as `None`, so it can neither
///   authorize a reclaim nor be mistaken for a clean first boot.
pub fn load(
    path: &Path,
    key: Option<&JournalAuthKey>,
) -> Result<Option<OwnershipJournal>, OwnershipJournalError> {
    // Open the exact validated inode (O_NOFOLLOW, regular, owner/mode). Absence is
    // the only non-error; a present-but-unsafe file is a hard error.
    let mut file = match open_secure_regular_file(path) {
        Ok(f) => f,
        Err(reason) => {
            if path_is_absent(path) {
                return Ok(None);
            }
            return Err(OwnershipJournalError::UnsafeJournal {
                path: path.to_path_buf(),
                reason,
            });
        }
    };
    // The journal is present. It MUST be authenticated, so a missing key here is
    // a refusal, not a fresh start.
    let key = key.ok_or_else(|| OwnershipJournalError::KeyMissing {
        journal: path.to_path_buf(),
        key: PathBuf::from(DEFAULT_JOURNAL_AUTH_KEY_PATH),
    })?;

    // Bounded read of the envelope.
    // `File` implements both `Read` and `Write`, so `by_ref` is ambiguous (E0034);
    // name the `Read` trait explicitly so this is the read-side reborrow feeding
    // `Read::take`, preserving the strict envelope bound checked below.
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(MAX_ENVELOPE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|source| OwnershipJournalError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    if bytes.len() as u64 > MAX_ENVELOPE_BYTES {
        return Err(OwnershipJournalError::Corrupt {
            path: path.to_path_buf(),
            reason: format!("envelope exceeds {MAX_ENVELOPE_BYTES}-byte bound"),
        });
    }

    let corrupt = |reason: String| OwnershipJournalError::Corrupt {
        path: path.to_path_buf(),
        reason,
    };

    let envelope: AuthenticatedEnvelope = serde_json::from_slice(&bytes)
        .map_err(|e| corrupt(format!("envelope did not parse: {e}")))?;
    if envelope.mac_scheme != MAC_SCHEME_V1 {
        return Err(corrupt(format!(
            "unknown MAC scheme {:?} (expected {MAC_SCHEME_V1})",
            envelope.mac_scheme
        )));
    }

    use base64::Engine;
    let record_bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.record_b64.as_bytes())
        .map_err(|e| corrupt(format!("record base64 did not decode: {e}")))?;
    if record_bytes.len() > MAX_RECORD_BYTES {
        return Err(corrupt(format!(
            "record exceeds {MAX_RECORD_BYTES}-byte bound"
        )));
    }
    let stored_mac = hex_decode(&envelope.mac_hex)
        .ok_or_else(|| corrupt("MAC hex did not decode".to_string()))?;

    // Constant-time MAC verification over the EXACT record bytes we will parse.
    let mut expected = record_mac(key, &record_bytes);
    let ok = ct_eq(&expected, &stored_mac);
    zeroize(&mut expected);
    if !ok {
        return Err(corrupt(
            "MAC does not verify (tampered, truncated, or wrong key)".to_string(),
        ));
    }

    let journal: OwnershipJournal = serde_json::from_slice(&record_bytes)
        .map_err(|e| corrupt(format!("authenticated record did not parse: {e}")))?;
    // Schema mismatch on an AUTHENTIC record is still a hard error, not a silent
    // None: an unusable proof must fail closed.
    if journal.identity().schema_version != JOURNAL_SCHEMA_VERSION {
        return Err(corrupt(format!(
            "record schema {} is not the current {JOURNAL_SCHEMA_VERSION}",
            journal.identity().schema_version
        )));
    }
    // INVARIANT: the bounded-field grammars are checked on the READ side too, not
    // only at store. An authentic record whose boot id or source is outside the
    // grammar cannot have been written by this binary, and admitting it would
    // admit a value the record-size bound is not derived over.
    if let Err(reason) = validate_record_grammars(&journal) {
        return Err(corrupt(reason));
    }
    Ok(Some(journal))
}

/// Persist the journal DURABLY and AUTHENTICATED: serialize the record to
/// canonical bytes, MAC them, write the envelope to a sibling temp file, fsync
/// it, atomically rename it over the target, then fsync the directory. BOTH fsync
/// failures are surfaced (durability is a propagated claim; an atomic rename over
/// an unsynced file is not durable). A crash mid-write leaves either the old
/// record or the new one, never a torn file.
pub fn store_atomic(
    path: &Path,
    journal: &OwnershipJournal,
    key: &JournalAuthKey,
) -> Result<(), OwnershipJournalError> {
    let mk_write = |source: std::io::Error| OwnershipJournalError::Write {
        path: path.to_path_buf(),
        source,
    };

    // Grammar first: refuse before any bytes are produced, so a record outside the
    // bounded-field grammar never reaches the temp file.
    if let Err(reason) = validate_record_grammars(journal) {
        return Err(OwnershipJournalError::UnsafeJournal {
            path: path.to_path_buf(),
            reason,
        });
    }
    let record_bytes = serde_json::to_vec(journal)
        .map_err(|e| mk_write(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    // INVARIANT: measure the REAL serialised bytes, never a parallel formula. A
    // formula drifts from serde and from base64 padding, and the consequence of
    // that drift is a record the daemon writes and then cannot reload, which
    // presents at the next start as lost ownership over live agents.
    if record_bytes.len() > MAX_RECORD_BYTES {
        return Err(OwnershipJournalError::UnsafeJournal {
            path: path.to_path_buf(),
            reason: format!(
                "serialised record is {} bytes, over the {MAX_RECORD_BYTES}-byte bound the \
                 loader enforces; refusing before the rename so the journal stays readable",
                record_bytes.len()
            ),
        });
    }
    let mut mac = record_mac(key, &record_bytes);
    use base64::Engine;
    let envelope = AuthenticatedEnvelope {
        mac_scheme: MAC_SCHEME_V1.to_string(),
        record_b64: base64::engine::general_purpose::STANDARD.encode(&record_bytes),
        mac_hex: hex::encode(mac),
    };
    zeroize(&mut mac);
    let json = serde_json::to_vec(&envelope)
        .map_err(|e| mk_write(std::io::Error::new(std::io::ErrorKind::InvalidData, e)))?;
    // Same measurement on the envelope, and again BEFORE the rename: the loader
    // refuses an envelope over this bound, so writing one would strand ownership.
    if json.len() as u64 > MAX_ENVELOPE_BYTES {
        return Err(OwnershipJournalError::UnsafeJournal {
            path: path.to_path_buf(),
            reason: format!(
                "serialised envelope is {} bytes, over the {MAX_ENVELOPE_BYTES}-byte bound the \
                 loader enforces; refusing before the rename so the journal stays readable",
                json.len()
            ),
        });
    }

    write_private_file_atomic(path, &json)
}

/// Delete the journal file. Used ONLY by the explicit disarm path, AFTER the
/// owned table's deletion and post-delete absence are positively confirmed —
/// never by ordinary shutdown. Absent file is fine (idempotent). A failure to
/// remove is surfaced so the disarm path can retain-and-fail rather than report a
/// spurious clear.
pub fn clear(path: &Path) -> Result<(), OwnershipJournalError> {
    clear_with_parent_sync(path, |parent| {
        let dir = std::fs::File::open(parent)?;
        dir.sync_all()
    })
}

fn clear_with_parent_sync(
    path: &Path,
    sync_parent: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<(), OwnershipJournalError> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(OwnershipJournalError::Write {
                path: path.to_path_buf(),
                source,
            })
        }
    }
    // Durability of the unlink: fsync the parent dir so the removal survives a
    // power loss (the disarm path verifies absence, so a resurrected file after a
    // crash must not reappear as a live proof).
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    sync_parent(parent).map_err(|source| OwnershipJournalError::Durability {
        path: path.to_path_buf(),
        source,
    })?;
    Ok(())
}

/// Decode a hex string to bytes; `None` on any non-hex input (a malformed MAC is
/// treated as corrupt by the caller).
fn hex_decode(s: &str) -> Option<Vec<u8>> {
    hex::decode(s).ok()
}

/// The current boot id, read and VALIDATED from the kernel. (blocker 4) An
/// unreadable or empty boot id is a hard error, never an empty string: an empty
/// id would let a prior-boot record's empty id match and masquerade as current.
#[cfg(target_os = "linux")]
pub fn current_boot_id() -> Result<String, OwnershipJournalError> {
    read_boot_id_strict(Path::new(BOOT_ID_PATH))
}

/// Non-Linux hosts have no nft runtime and never reach the reclaim path; a fixed
/// sentinel keeps the journal serde tests runnable on the dev host.
///
/// The sentinel is deliberately inside the boot-id grammar (hexadecimal digits and
/// hyphens): the store and load sides enforce that grammar, so a sentinel outside
/// it would make every journal write on a dev host fail for a reason that has
/// nothing to do with the code under test. Must match `boot_id_grammar_ok`.
#[cfg(not(target_os = "linux"))]
pub fn current_boot_id() -> Result<String, OwnershipJournalError> {
    Ok("0de0-0000-0000-0000-000000000ded".to_string())
}

/// Read and strictly validate a boot-id file. A read failure OR an
/// empty/whitespace-only value is a hard error. Pure over the path for
/// testability. (blocker 4)
#[cfg(any(target_os = "linux", test))]
fn read_boot_id_strict(path: &Path) -> Result<String, OwnershipJournalError> {
    let raw = std::fs::read_to_string(path).map_err(|e| OwnershipJournalError::BootId {
        path: path.to_path_buf(),
        reason: format!("read failed: {e}"),
    })?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        return Err(OwnershipJournalError::BootId {
            path: path.to_path_buf(),
            reason: "boot id is empty".to_string(),
        });
    }
    // Same grammar the record read and store sides enforce, applied at the source:
    // a boot id that would be refused when the record is stored must be refused
    // here, where the error names the sysctl rather than the journal.
    // Must match `boot_id_grammar_ok`.
    if !boot_id_grammar_ok(&trimmed) {
        return Err(OwnershipJournalError::BootId {
            path: path.to_path_buf(),
            reason: format!(
                "boot id is outside the accepted grammar (hexadecimal digits and hyphens, \
                 1 to {MAX_BOOT_ID_BYTES} bytes)"
            ),
        });
    }
    Ok(trimmed)
}

/// The daemon binary identity, recorded so a journal written by a different
/// program cannot authorize a reclaim. Falls back to a fixed string when the
/// exe path is unavailable (still stable within a run).
pub fn current_source() -> String {
    std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|| "castle-wall-daemon".to_string())
}

/// What the acquisition path should do after taking the host lock, given the
/// journal on disk and whether a `sanctuary-castle` table is live. This is the
/// crash-recovery state machine, pure so every boundary is unit-testable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReclaimDecision {
    /// The journal records an `Owned` table for THIS boot/source. Re-verify the
    /// live table still matches these exact handles+marker, then reclaim it.
    ReclaimOwned {
        table_handle: u64,
        base_chain_handle: u64,
        marker: String,
    },
    /// The journal records an interrupted `Preparing` acquisition for THIS
    /// boot/source and a table is live. Prove it is ours by matching `marker`,
    /// then capture handles and finalize; a marker mismatch means foreign.
    FinalizeInterrupted { marker: String },
    /// A table is live but no journal proves this daemon owns it (no journal, a
    /// prior-boot or foreign-source record). Refuse WITHOUT deleting: never adopt
    /// or clobber a table we cannot prove is ours. (A corrupt/unauthenticated
    /// journal never reaches here — `load` fails closed before `decide`.)
    RefuseForeign,
    /// GF1 (fail-closed): no live table, but the AUTHENTICATED journal proves
    /// THIS daemon owned (or was mid-prepare of) a `sanctuary-castle` table for
    /// the CURRENT boot+source. The table therefore VANISHED out from under a
    /// running daemon (an external `nft delete table` while agents are live).
    /// Treating this as `FreshCreate` would install an empty base chain with
    /// `policy accept` and no agent jumps, so every live cgroup member would
    /// egress with NO verdict: fail-OPEN. The caller must instead GUARANTEE a
    /// deny-all state (base chain that DROPS) before anything else, then refuse.
    /// A prior-boot record does NOT reach here (`identity.matches` requires the
    /// current boot id): a reboot clears both nftables and every agent, so there
    /// is nothing live to strand and `FreshCreate` is correct there.
    ReArmLostOwned,
    /// No live table. Any stale journal is moot; create fresh (a fresh `Preparing`
    /// overwrites a stale record — that is a rewrite of an un-owned slot, not the
    /// disarm-only clear of an owned proof).
    FreshCreate,
}

/// Decide the acquisition action from the durable journal and live-table
/// presence. (blockers 2, 3) Reclaim of a LIVE table is authorized only when the
/// record's schema, boot id, and source all match the running context; every
/// other combination either refuses (foreign table present) or starts fresh (no
/// table). The live table's EXACT identity is re-verified by the caller before
/// any reclaim — this function decides intent, not truth about the kernel. A
/// corrupt or unauthenticated journal never reaches this function: `load` returns
/// a hard error for it, so the acquisition fails closed before deciding.
pub fn decide(
    journal: Option<&OwnershipJournal>,
    table_present: bool,
    boot_id: &str,
    source: &str,
) -> ReclaimDecision {
    // No live table. GF1: distinguish a genuine fresh/stale start from an owned
    // table that VANISHED under a running daemon. If the AUTHENTICATED journal
    // proves THIS boot+source owned (or was mid-prepare of) a table, the table
    // was deleted out from under live agents; `FreshCreate` would reinstall an
    // empty `policy accept` base (fail-OPEN), so route to `ReArmLostOwned` and
    // let the caller guarantee deny-all first. Otherwise (no record, or a
    // prior-boot/foreign-source record that `identity.matches` rejects) a reboot
    // cleared nftables and every agent, so there is nothing live to strand:
    // start fresh (a stale record is overwritten, never disarm-cleared).
    if !table_present {
        return match journal {
            Some(OwnershipJournal::Owned { identity, .. })
            | Some(OwnershipJournal::Preparing { identity })
                if identity.matches(boot_id, source) =>
            {
                ReclaimDecision::ReArmLostOwned
            }
            _ => ReclaimDecision::FreshCreate,
        };
    }
    match journal {
        // PIN, and the reason this routing does NOT read `confined`: the
        // never-adopt rule for a same-boot record with UNKNOWN HISTORY (the
        // `confined` key absent) is ACQUISITION-SPECIFIC and lives on the
        // acquisition path, never here. The disarm verb consumes this same shared
        // decision, and a same-boot legacy record whose live table IS the
        // recognised net must still reach disarm's `ReclaimOwned` arm to be
        // cleared. Must match the `ReclaimOwned` arm in
        // `crate::runtime_providers::disarm_castle_runtime`, which PR-2 extends to
        // clear the net from that arm.
        Some(OwnershipJournal::Owned {
            identity,
            table_handle,
            base_chain_handle,
            ..
        }) if identity.matches(boot_id, source) => ReclaimDecision::ReclaimOwned {
            table_handle: *table_handle,
            base_chain_handle: *base_chain_handle,
            marker: identity.marker.clone(),
        },
        Some(OwnershipJournal::Preparing { identity }) if identity.matches(boot_id, source) => {
            ReclaimDecision::FinalizeInterrupted {
                marker: identity.marker.clone(),
            }
        }
        // A table is present but the journal does not prove current ownership
        // (absent, or a wrong boot/source record).
        _ => ReclaimDecision::RefuseForeign,
    }
}

#[cfg(test)]
mod tests;

/// Atomically write a 0600 secret file: temp sibling (0600) -> fsync -> rename ->
/// fsync parent dir. Both fsync failures are surfaced (durability is a propagated
/// claim). The temp file uses an unpredictable 128-bit name and is opened with
/// `O_EXCL|O_NOFOLLOW`, so an existing path is never truncated or followed.
fn write_secret_file_atomic(path: &Path, secret: &[u8]) -> Result<(), OwnershipJournalError> {
    write_private_file_atomic(path, secret)
}

mod persistence;
#[cfg(test)]
use persistence::open_private_temp_at;
use persistence::{
    boot_id_grammar_ok, ct_eq, hmac_sha256, open_secure_regular_file, path_is_absent, record_mac,
    validate_record_grammars,
};
pub use persistence::{load_or_generate_auth_key, read_auth_key};

use persistence::{create_private_temp, remove_private_temp_best_effort};

/// Shared atomic private writer for the authentication key and authenticated
/// journal. It never opens an existing temp path. On pre-rename failure it makes
/// the best-effort, same-inode cleanup described above within the root-only 0700
/// parent-directory boundary; it does not claim atomicity against privileged
/// replacement.
fn write_private_file_atomic(path: &Path, contents: &[u8]) -> Result<(), OwnershipJournalError> {
    use std::os::unix::fs::PermissionsExt;

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mk_write = |source: std::io::Error| OwnershipJournalError::Write {
        path: path.to_path_buf(),
        source,
    };
    let mk_sync = |source: std::io::Error| OwnershipJournalError::Durability {
        path: path.to_path_buf(),
        source,
    };

    let label = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "private".to_string());
    let (tmp, mut file) = create_private_temp(parent, &label).map_err(mk_write)?;
    if let Err(source) = file.set_permissions(std::fs::Permissions::from_mode(0o600)) {
        remove_private_temp_best_effort(&tmp, &file);
        return Err(mk_write(source));
    }
    if let Err(source) = file.write_all(contents) {
        remove_private_temp_best_effort(&tmp, &file);
        return Err(mk_write(source));
    }
    // Durability: fsync the file before the rename. An atomic rename over an
    // unsynced file is not durable across power loss.
    if let Err(source) = file.sync_all() {
        remove_private_temp_best_effort(&tmp, &file);
        return Err(mk_sync(source));
    }
    if let Err(source) = std::fs::rename(&tmp, path) {
        remove_private_temp_best_effort(&tmp, &file);
        return Err(mk_write(source));
    }
    // Durability: fsync the parent dir so the rename itself survives power loss.
    // A failure here is surfaced, not swallowed.
    let dir = std::fs::File::open(parent).map_err(mk_sync)?;
    dir.sync_all().map_err(mk_sync)?;
    Ok(())
}
