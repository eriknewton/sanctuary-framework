//! WAL acknowledgement and durable truncation transactions.

use super::*;

impl WalWriter {
    /// Logically drop all WAL entries with seq <= `last_acked_seq`. One last
    /// ACKed row is retained as a physical chain anchor but is never drained.
    /// Atomic: writes a new WAL to `<path>.tmp`, fsyncs, atomically renames
    /// over the live file, then re-opens for append. Returns the count newly
    /// acknowledged (the retained anchor is included in that logical count).
    pub fn truncate_through_seq(&mut self, last_acked_seq: u64) -> Result<u64, WalError> {
        self.truncate_through_seq_impl(last_acked_seq, || false)
    }

    /// Shutdown-aware ACK transaction. Cancellation before rename removes the
    /// private temporary file and leaves the live WAL/in-memory chain intact.
    pub fn truncate_through_seq_cancellable(
        &mut self,
        last_acked_seq: u64,
        shutdown: &AtomicBool,
    ) -> Result<u64, WalError> {
        self.truncate_through_seq_impl(last_acked_seq, || shutdown.load(Ordering::SeqCst))
    }

    pub fn truncate_through_seq_bounded(
        &mut self,
        last_acked_seq: u64,
        shutdown: &AtomicBool,
        budget: Duration,
    ) -> Result<u64, WalError> {
        self.refuse_if_poisoned()?;
        if let Some(progress) = self.pending_snapshot.as_ref() {
            return Err(WalError::OperationInProgress {
                operation: "snapshot",
                processed_bytes: progress.validation.bytes,
            });
        }
        if shutdown.load(Ordering::SeqCst) {
            if let Some(progress) = self.pending_truncate.take() {
                let _ = std::fs::remove_file(progress.tmp_path);
            }
            return Err(WalError::Cancelled);
        }
        if let Some(progress) = self.pending_truncate.as_ref() {
            if progress.last_acked_seq != last_acked_seq {
                return Err(WalError::OperationInProgress {
                    operation: "truncate",
                    processed_bytes: progress.validation.bytes,
                });
            }
        } else {
            let tmp_path = self.path.with_extension("tmp");
            let mut opts = OpenOptions::new();
            opts.create(true).truncate(true).write(true).read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let tmp = opts.open(&tmp_path).map_err(|err| WalError::Io {
                path: tmp_path.clone(),
                source_message: err.to_string(),
            })?;
            let mut reader = BufReader::new(self.file.try_clone().map_err(|err| WalError::Io {
                path: self.path.clone(),
                source_message: err.to_string(),
            })?);
            reader
                .seek(SeekFrom::Start(0))
                .map_err(|err| WalError::Io {
                    path: self.path.clone(),
                    source_message: err.to_string(),
                })?;
            self.pending_truncate = Some(TruncateProgress {
                last_acked_seq,
                reader,
                tmp,
                tmp_path,
                validation: WalValidationState::default(),
                line_num: 0,
                last_acked: None,
                anchor_written: false,
                newly_dropped: 0,
                new_bytes: 0,
                new_chain_hash: None,
            });
        }
        let deadline = Instant::now() + budget;
        loop {
            // Safety: both arms of the if/else above leave `self.pending_truncate`
            // Some, and every `take()` inside this loop returns immediately after,
            // so a later iteration never observes None.
            let progress = self.pending_truncate.as_mut().expect("initialized above");
            if shutdown.load(Ordering::SeqCst) {
                // Safety: the `as_mut()` on the previous line proved `pending_truncate`
                // is Some, and no statement between them clears it.
                let progress = self.pending_truncate.take().expect("truncate exists");
                let _ = std::fs::remove_file(progress.tmp_path);
                return Err(WalError::Cancelled);
            }
            if Instant::now() >= deadline {
                return Err(WalError::OperationInProgress {
                    operation: "truncate",
                    processed_bytes: progress.validation.bytes,
                });
            }
            let mut line = String::new();
            let read = progress
                .reader
                .read_line(&mut line)
                .map_err(|err| WalError::Io {
                    path: self.path.clone(),
                    source_message: err.to_string(),
                })?;
            if read == 0 {
                if !progress.anchor_written {
                    write_progress_anchor(progress)?;
                }
                break;
            }
            progress.line_num += 1;
            let row = line.strip_suffix('\n').unwrap_or(&line);
            let row = row.strip_suffix('\r').unwrap_or(row);
            let entry = match validate_wal_line(row, progress.line_num, &mut progress.validation) {
                Ok(entry) => entry,
                Err(err) => {
                    // Safety: reached inside the same loop iteration whose `as_mut()` borrow
                    // succeeded; `pending_truncate` is still Some.
                    let failed = self.pending_truncate.take().expect("truncate exists");
                    let _ = std::fs::remove_file(failed.tmp_path);
                    return Err(err);
                }
            };
            if entry.seq <= last_acked_seq {
                if !entry.acked_anchor {
                    progress.newly_dropped =
                        progress
                            .newly_dropped
                            .checked_add(1)
                            .ok_or_else(|| WalError::Parse {
                                line: progress.line_num,
                                source_message: "WAL acknowledged-entry count overflow".to_string(),
                            })?;
                }
                progress.last_acked = Some(entry);
            } else {
                if !progress.anchor_written {
                    write_progress_anchor(progress)?;
                }
                write_progress_entry(progress, &entry)?;
            }
        }
        // Safety: the loop exits only by `break`, never by clearing
        // `pending_truncate`, so it is still Some once the loop finishes.
        let progress = self.pending_truncate.take().expect("truncate exists");
        progress.tmp.sync_all().map_err(|err| WalError::Io {
            path: progress.tmp_path.clone(),
            source_message: err.to_string(),
        })?;
        drop(progress.tmp);
        if shutdown.load(Ordering::SeqCst) {
            let _ = std::fs::remove_file(&progress.tmp_path);
            return Err(WalError::Cancelled);
        }
        #[cfg(test)]
        if self
            .inject_rename_error
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let _ = std::fs::remove_file(&progress.tmp_path);
            return Err(WalError::RenameFailed {
                path: self.path.clone(),
                source_message: "test-injected truncate rename failure".to_string(),
            });
        }
        if let Err(err) = std::fs::rename(&progress.tmp_path, &self.path) {
            let _ = std::fs::remove_file(&progress.tmp_path);
            return Err(WalError::RenameFailed {
                path: self.path.clone(),
                source_message: err.to_string(),
            });
        }
        if let Some(parent) = self.path.parent().map(Path::to_path_buf) {
            #[cfg(test)]
            if self.take_fault(WalFaultPoint::TruncateParentSyncFailure) {
                return Err(self.poison(
                    "test-injected parent-directory fsync failure after WAL rename".to_string(),
                ));
            }
            File::open(&parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|err| {
                    self.poison(format!(
                        "parent-directory fsync after WAL rename failed: {err}"
                    ))
                })?;
        }
        let mut opts = OpenOptions::new();
        opts.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(test)]
        if self.take_fault(WalFaultPoint::TruncateReopenFailure) {
            return Err(self.poison("test-injected WAL reopen failure after rename".to_string()));
        }
        self.file = opts
            .open(&self.path)
            .map_err(|err| self.poison(format!("WAL reopen after rename failed: {err}")))?;
        self.bytes_written = progress.new_bytes;
        self.last_chain_hash_hex = progress.new_chain_hash;
        Ok(progress.newly_dropped)
    }

    fn truncate_through_seq_impl(
        &mut self,
        last_acked_seq: u64,
        cancelled: impl Fn() -> bool,
    ) -> Result<u64, WalError> {
        self.refuse_if_poisoned()?;
        let tmp_path = self.path.with_extension("tmp");
        let mut last_acked: Option<WalEntry> = None;
        // First pass validates the complete live WAL and identifies the one
        // anchor. Unacked rows are deliberately NOT accumulated in memory.
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|err| WalError::Io {
                path: self.path.clone(),
                source_message: err.to_string(),
            })?;
        let reader = BufReader::new(self.file.try_clone().map_err(|err| WalError::Io {
            path: self.path.clone(),
            source_message: err.to_string(),
        })?);
        let mut newly_dropped: u64 = 0;
        let mut validation = WalValidationState::default();
        for (index, line) in reader.lines().enumerate() {
            if cancelled() {
                let _ = self.file.seek(SeekFrom::End(0));
                return Err(WalError::Cancelled);
            }
            let line_num = (index as u64) + 1;
            let line = line.map_err(|err| WalError::Io {
                path: self.path.clone(),
                source_message: err.to_string(),
            })?;
            let entry = validate_wal_line(&line, line_num, &mut validation)?;
            if entry.seq <= last_acked_seq {
                if !entry.acked_anchor {
                    newly_dropped =
                        newly_dropped
                            .checked_add(1)
                            .ok_or_else(|| WalError::Parse {
                                line: line_num,
                                source_message: "WAL acknowledged-entry count overflow".to_string(),
                            })?;
                }
                last_acked = Some(entry);
            }
        }
        if cancelled() {
            let _ = self.file.seek(SeekFrom::End(0));
            return Err(WalError::Cancelled);
        }

        // Rewrite to .tmp, then atomic-rename. fsync between write and
        // rename so the rename's metadata sees the durable bytes.
        let mut opts = OpenOptions::new();
        opts.create(true).truncate(true).write(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut tmp = opts.open(&tmp_path).map_err(|err| WalError::Io {
            path: tmp_path.clone(),
            source_message: err.to_string(),
        })?;
        let mut new_bytes: u64 = 0;
        let mut new_chain_hash: Option<String> = None;
        let mut write_entry = |entry: &WalEntry| -> Result<(), WalError> {
            if cancelled() {
                return Err(WalError::Cancelled);
            }
            let serialized = serde_json::to_string(entry).map_err(|err| WalError::Io {
                path: tmp_path.clone(),
                source_message: err.to_string(),
            })?;
            // One row, one buffer (shared with `append` through
            // `wal_row_bytes`), so the replay rewrite cannot leave a row body
            // without its newline either.
            let row = wal_row_bytes(&serialized);
            tmp.write_all(&row).map_err(|err| WalError::Io {
                path: tmp_path.clone(),
                source_message: err.to_string(),
            })?;
            new_bytes += row.len() as u64;
            new_chain_hash = Some(sha256_hex(entry.event_canonical_json.as_bytes()));
            Ok(())
        };
        if let Some(mut anchor) = last_acked {
            anchor.acked_anchor = true;
            if let Err(err) = write_entry(&anchor) {
                drop(tmp);
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
        }

        // Second pass streams retained rows directly into the private file.
        // Memory is O(one row), and the deadline check between every row bounds
        // how long the shared WAL mutex can be monopolized by a large ACK.
        self.file
            .seek(SeekFrom::Start(0))
            .map_err(|err| WalError::Io {
                path: self.path.clone(),
                source_message: err.to_string(),
            })?;
        let reader = BufReader::new(self.file.try_clone().map_err(|err| WalError::Io {
            path: self.path.clone(),
            source_message: err.to_string(),
        })?);
        let mut validation = WalValidationState::default();
        for (index, line) in reader.lines().enumerate() {
            if cancelled() {
                drop(tmp);
                let _ = std::fs::remove_file(&tmp_path);
                let _ = self.file.seek(SeekFrom::End(0));
                return Err(WalError::Cancelled);
            }
            let line_num = (index as u64) + 1;
            let line = line.map_err(|err| WalError::Io {
                path: self.path.clone(),
                source_message: err.to_string(),
            })?;
            let entry = validate_wal_line(&line, line_num, &mut validation)?;
            if entry.seq > last_acked_seq {
                if let Err(err) = write_entry(&entry) {
                    drop(tmp);
                    let _ = std::fs::remove_file(&tmp_path);
                    let _ = self.file.seek(SeekFrom::End(0));
                    return Err(err);
                }
            }
        }
        tmp.sync_all().map_err(|err| WalError::Io {
            path: tmp_path.clone(),
            source_message: err.to_string(),
        })?;
        drop(tmp);
        if cancelled() {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(WalError::Cancelled);
        }
        #[cfg(test)]
        if self
            .inject_rename_error
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(WalError::RenameFailed {
                path: self.path.clone(),
                source_message: "test-injected truncate rename failure".to_string(),
            });
        }
        if let Err(err) = std::fs::rename(&tmp_path, &self.path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(WalError::RenameFailed {
                path: self.path.clone(),
                source_message: err.to_string(),
            });
        }

        // A successful rename is not durable until the containing directory's
        // metadata is synced.  Do this before updating in-memory state and
        // before the IPC layer can acknowledge reclamation; otherwise a power
        // loss may resurrect ACKed evidence after main was told it was gone.
        if let Some(parent) = self.path.parent().map(Path::to_path_buf) {
            #[cfg(test)]
            if self.take_fault(WalFaultPoint::TruncateParentSyncFailure) {
                return Err(self.poison(
                    "test-injected parent-directory fsync failure after WAL rename".to_string(),
                ));
            }
            std::fs::File::open(&parent)
                .and_then(|directory| directory.sync_all())
                .map_err(|err| {
                    self.poison(format!(
                        "parent-directory fsync after WAL rename failed: {err}"
                    ))
                })?;
        }

        // Re-open the now-replaced file for append.
        let mut opts = OpenOptions::new();
        opts.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(test)]
        if self.take_fault(WalFaultPoint::TruncateReopenFailure) {
            return Err(self.poison("test-injected WAL reopen failure after rename".to_string()));
        }
        self.file = match opts.open(&self.path) {
            Ok(file) => file,
            Err(err) => return Err(self.poison(format!("WAL reopen after rename failed: {err}"))),
        };
        self.bytes_written = new_bytes;
        self.last_chain_hash_hex = new_chain_hash;
        Ok(newly_dropped)
    }

}
