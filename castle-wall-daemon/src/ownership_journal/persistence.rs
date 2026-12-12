//! Bounded identity validation, authenticated key reads, and atomic file helpers.

use super::*;

/// Whether `boot_id` is inside the accepted grammar: non-empty, at most
/// [`MAX_BOOT_ID_BYTES`], hexadecimal digits and hyphens only.
///
/// The grammar is checked, not just the length, because [`MAX_RECORD_BYTES`] is
/// DERIVED from these fields: a boot id carrying a quote or a control character
/// would expand under JSON escaping past the byte arithmetic the bound rests on.
pub(super) fn boot_id_grammar_ok(boot_id: &str) -> bool {
    !boot_id.is_empty()
        && boot_id.len() <= MAX_BOOT_ID_BYTES
        && boot_id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
}

/// Whether `source` is inside the accepted grammar: non-empty, at most
/// [`MAX_SOURCE_BYTES`], printable ASCII with no quote, backslash or control
/// character.
///
/// Same reason as [`boot_id_grammar_ok`]: a quote or backslash escapes to two
/// bytes in JSON and a control character to six, so an unvalidated source could
/// serialise past the derived record bound and produce a record the daemon cannot
/// reload.
fn source_grammar_ok(source: &str) -> bool {
    !source.is_empty()
        && source.len() <= MAX_SOURCE_BYTES
        && source.bytes().all(|b| {
            // PRINTABLE ASCII includes the space (0x20): an install path with a space in
            // it is ordinary, and `is_ascii_graphic` alone excludes it, which would
            // refuse a legitimate daemon path. Control characters, the quote and the
            // backslash stay refused, because those are what expand under JSON escaping
            // past the arithmetic MAX_RECORD_BYTES is derived over.
            (b.is_ascii_graphic() || b == b' ') && b != b'"' && b != b'\\'
        })
}

/// Validate a record's bounded identity fields. Applied at BOTH the read and the
/// store side, so the daemon can neither load nor write a record outside the
/// grammar its size bound is derived from.
pub(super) fn validate_record_grammars(journal: &OwnershipJournal) -> Result<(), String> {
    let identity = journal.identity();
    if !boot_id_grammar_ok(&identity.boot_id) {
        return Err(format!(
            "boot id is outside the accepted grammar (hexadecimal digits and hyphens, \
             1 to {MAX_BOOT_ID_BYTES} bytes)"
        ));
    }
    if !source_grammar_ok(&identity.source) {
        return Err(format!(
            "source is outside the accepted grammar (printable ASCII with no quote or \
             backslash, 1 to {MAX_SOURCE_BYTES} bytes)"
        ));
    }
    if let Some(confined) = journal.confined() {
        if confined.len() > MAX_CONFINED_HISTORY {
            return Err(format!(
                "confined history carries {} entries, over the {MAX_CONFINED_HISTORY} cap",
                confined.len()
            ));
        }
    }
    Ok(())
}

/// Open a StateDirectory file for reading with `O_NOFOLLOW` (no symlink
/// traversal) and validate it is a REGULAR file owned by our (root, in
/// production) euid with no group/other permission bits. Returns the open file so
/// the caller reads from the exact validated inode. Any precondition failure is a
/// hard error (the caller maps it to `UnsafeKey`/`UnsafeJournal`).
pub(super) fn open_secure_regular_file(path: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        // O_NOFOLLOW: if the final path component is a symlink, open fails with
        // ELOOP rather than following it out of the locked-down StateDirectory.
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| format!("cannot open O_NOFOLLOW: {e}"))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat open file: {e}"))?;
    if !meta.is_file() {
        return Err("not a regular file".to_string());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        use std::os::unix::fs::PermissionsExt;
        // Owner must be the current effective uid. In production the daemon is
        // root (systemd `User=root`) and the StateDirectory is root-owned 0700,
        // so this IS the root-ownership check; it also rejects a file planted by
        // any other uid. Testable on any platform: a file we did not create as
        // ourselves fails here.
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            return Err(format!(
                "owned by uid {} but this process runs as euid {euid}",
                meta.uid()
            ));
        }
        // No group/other permission bits: the proof/key is private to the owner.
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(format!(
                "mode {mode:04o} grants group/other access; must be 0600/0700-private"
            ));
        }
    }
    Ok(file)
}

/// Read the authentication key if present. Returns:
/// * `Ok(None)` — the key file does not exist (first boot, before any store).
/// * `Ok(Some(key))` — a present key that passed every security precondition.
/// * `Err(UnsafeKey)` — a present-but-unsafe key (symlink, wrong owner/mode,
///   wrong length). A key that cannot be trusted is a hard error.
pub fn read_auth_key(path: &Path) -> Result<Option<JournalAuthKey>, OwnershipJournalError> {
    let mut file = match open_secure_regular_file(path) {
        Ok(f) => f,
        Err(reason) => {
            // Distinguish "absent" (Ok(None), first boot) from "present but
            // unsafe" (hard error). O_NOFOLLOW open of an absent path is NotFound.
            if path_is_absent(path) {
                return Ok(None);
            }
            return Err(OwnershipJournalError::UnsafeKey {
                path: path.to_path_buf(),
                reason,
            });
        }
    };
    let mut buf = Vec::with_capacity(AUTH_KEY_LEN + 1);
    // Bound the read so an oversized key file cannot balloon memory.
    // `File` implements both `Read` and `Write`, so `by_ref` is ambiguous (E0034);
    // name the `Read` trait explicitly so this is the read-side reborrow feeding
    // `Read::take`, preserving the strict length check below.
    Read::by_ref(&mut file)
        .take((AUTH_KEY_LEN + 1) as u64)
        .read_to_end(&mut buf)
        .map_err(|source| OwnershipJournalError::Read {
            path: path.to_path_buf(),
            source,
        })?;
    if buf.len() != AUTH_KEY_LEN {
        zeroize(&mut buf);
        return Err(OwnershipJournalError::UnsafeKey {
            path: path.to_path_buf(),
            reason: format!(
                "expected exactly {AUTH_KEY_LEN} key bytes, found {}",
                buf.len()
            ),
        });
    }
    let mut bytes = [0u8; AUTH_KEY_LEN];
    bytes.copy_from_slice(&buf);
    zeroize(&mut buf);
    Ok(Some(JournalAuthKey { bytes }))
}

/// Whether `path` refers to nothing (NotFound). Used to tell "absent key" (fine)
/// apart from "present but unsafe key" (hard error) after an `O_NOFOLLOW` open
/// failure, which reports NotFound for absence and ELOOP/others for a symlink.
pub(super) fn path_is_absent(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
        Ok(_) => false,
    }
}

/// Read the key, generating and persisting a fresh one under the StateDirectory
/// if absent. Used by the STORE path (an acquisition that writes a journal needs
/// a key). A present-but-unsafe key is still a hard error — generation happens
/// ONLY for a genuinely absent key, never over an untrusted one.
pub fn load_or_generate_auth_key(path: &Path) -> Result<JournalAuthKey, OwnershipJournalError> {
    if let Some(key) = read_auth_key(path)? {
        return Ok(key);
    }
    // Absent: generate a fresh 256-bit key from the kernel CSPRNG and persist it
    // 0600 under the (root-owned) StateDirectory, durably.
    let mut bytes = [0u8; AUTH_KEY_LEN];
    fill_random(&mut bytes).map_err(|source| OwnershipJournalError::Write {
        path: path.to_path_buf(),
        source,
    })?;
    write_secret_file_atomic(path, &bytes)?;
    Ok(JournalAuthKey { bytes })
}

/// Fill a buffer with kernel CSPRNG bytes from `/dev/urandom`. Dependency-free
/// (matches the daemon's no-`rand`-feature stance) and always available on the
/// Linux hosts this path runs on and on the macOS dev host.
fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
    let mut urandom = std::fs::File::open("/dev/urandom")?;
    urandom.read_exact(buf)
}

/// Open one new private temp file. `create_new` supplies `O_CREAT|O_EXCL`; the
/// explicit `O_NOFOLLOW` makes the no-symlink contract visible and defense in
/// depth across platform implementations. A collision is retried with fresh
/// kernel-random bytes and is never opened for truncation.
pub(super) fn create_private_temp(
    parent: &Path,
    label: &str,
) -> std::io::Result<(PathBuf, std::fs::File)> {
    for _ in 0..128 {
        let mut nonce = [0u8; 16];
        fill_random(&mut nonce)?;
        let tmp = parent.join(format!(".{label}.{}.tmp", hex::encode(nonce)));
        zeroize(&mut nonce);
        match open_private_temp_at(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate a unique private atomic-write temp file",
    ))
}

pub(super) fn open_private_temp_at(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

/// Best-effort cleanup inside the production StateDirectory trust boundary.
///
/// Production relies on systemd provisioning the parent as root-owned 0700, so
/// no unprivileged process can replace this unpredictable pathname. The inode
/// comparison avoids unlinking an already-observed replacement, but it is NOT an
/// atomic compare-and-unlink guarantee against a concurrent privileged writer:
/// Linux has no unlink-by-open-file-descriptor primitive, and replacement can
/// race the final pathname unlink. A privileged writer is outside this boundary.
pub(super) fn remove_private_temp_best_effort(path: &Path, file: &std::fs::File) {
    use std::os::unix::fs::MetadataExt;
    let Ok(open_meta) = file.metadata() else {
        return;
    };
    let Ok(path_meta) = std::fs::symlink_metadata(path) else {
        return;
    };
    if path_meta.file_type().is_file()
        && path_meta.dev() == open_meta.dev()
        && path_meta.ino() == open_meta.ino()
    {
        let _ = std::fs::remove_file(path);
    }
}

// ---------------------------------------------------------------------------
// HMAC-SHA256 + constant-time compare (dependency-free, matches the daemon's
// stance of implementing small stable primitives over adding crates).
// ---------------------------------------------------------------------------

/// HMAC-SHA256 over `msg`, keyed by `key`. Scratch buffers (the padded key and
/// pads) are zeroed before returning. (blocker 3: zero temporary MAC material.)
pub(super) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let d = Sha256::digest(key);
        k[..32].copy_from_slice(&d);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for ((ipad_b, opad_b), k_b) in ipad.iter_mut().zip(opad.iter_mut()).zip(k.iter()) {
        *ipad_b ^= *k_b;
        *opad_b ^= *k_b;
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_digest = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let out = outer.finalize();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&out);
    // Scrub key-derived scratch.
    zeroize(&mut k);
    zeroize(&mut ipad);
    zeroize(&mut opad);
    tag
}

/// The domain-separated MAC tag for a record's canonical bytes.
pub(super) fn record_mac(key: &JournalAuthKey, record_bytes: &[u8]) -> [u8; 32] {
    let mut msg = Vec::with_capacity(MAC_DOMAIN.len() + record_bytes.len());
    msg.extend_from_slice(MAC_DOMAIN);
    msg.extend_from_slice(record_bytes);
    let tag = hmac_sha256(key.as_bytes(), &msg);
    zeroize(&mut msg);
    tag
}

/// Constant-time byte-slice equality. Compares in time independent of where the
/// first differing byte is, so a MAC check cannot be turned into a timing oracle.
pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
