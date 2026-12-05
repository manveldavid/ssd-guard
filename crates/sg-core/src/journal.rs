//! Resume journal of the refresh pass (ARCHITECTURE.md "journal.rs",
//! REFRESH.md §6): an append-only JSONL file at
//! `<root>/.ssd-guard/refresh-journal.jsonl` with one line per fully
//! rewritten file:
//!
//! ```text
//! {"path":"<rel>","bytes_written":<u64>,"ts":"<RFC3339>"}
//! ```
//!
//! Why it exists (REFRESH.md §6): the refresh pipeline is content-safe on
//! any abort (only the file's own bytes are written back, D1), so the journal
//! is needed only as the resume list — which files were fully processed.
//! The granularity is one file; a file interrupted mid-pass is simply redone
//! from scratch on the resume run (cheap and safe).
//!
//! Policies at refresh start (UX.md §1: subcommands never ask questions):
//! - the journal exists and no explicit choice was made → a hard error
//!   ([`JOURNAL_EXISTS_MSG`], exit 1); the CLI must have been given
//!   `--resume` or `--fresh`. The wizard (step 13) offers the choice itself;
//! - [`ResumePolicy::Resume`] — keep the journal, skip files already
//!   recorded ([`resume_plan`]), append new marks;
//! - [`ResumePolicy::Fresh`] — delete the old journal and start over.
//!
//! After a fully successful pass the driver removes the journal
//! ([`Journal::finish_and_remove`]) and stamps the manifest; an interrupted
//! (wear-guard) or failed run keeps the file so the next run can resume.
//! A `ConcurrentChange` file is never recorded (the pass does not count as
//! a success, REFRESH.md §6); a `CorruptedAfterRewrite` file **is** recorded
//! (it was fully rewritten — redoing it would be pointless, REFRESH.md §7).
//!
//! Durability note: `mark_done` flushes into the OS after every line, so a
//! process kill keeps the entry; `sync_data` is deliberately not called —
//! after a power loss the worst case is redoing one file, which is harmless.
//!
//! Reading is lenient by design: a line that does not parse (e.g. a torn
//! final line after a power loss) is skipped — the only possible effect is
//! redoing one file on resume, never data damage.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::SgError;
use crate::manifest::MANIFEST_DIR_NAME;

/// File name of the refresh journal inside the `.ssd-guard` directory
/// (ARCHITECTURE.md journal.rs).
pub const JOURNAL_FILE_NAME: &str = "refresh-journal.jsonl";

/// Error text when a refresh is started while a journal from an interrupted
/// run exists and neither `--resume` nor `--fresh` was given (UX.md §1:
/// subcommands never ask questions — the CLI refuses instead).
pub const JOURNAL_EXISTS_MSG: &str = "journal exists: pass --resume or --fresh";

/// What to do with a journal left behind by an interrupted run (REFRESH.md
/// §6): continue it ([`ResumePolicy::Resume`] — already-recorded files are
/// skipped) or drop it and start over ([`ResumePolicy::Fresh`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumePolicy {
    /// Continue the interrupted run: files already recorded in the journal
    /// are skipped, new marks are appended to the same file.
    Resume,
    /// Discard the previous journal and start from scratch.
    Fresh,
}

/// One line of the refresh journal: a file that was fully rewritten, the
/// bytes written and the RFC3339 timestamp of the run. The field order is
/// part of the on-disk format and is pinned by a golden test.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Path relative to the scan root, UTF-8, `/` separators.
    pub path: String,
    /// Bytes written by the pass (== the file size).
    pub bytes_written: u64,
    /// RFC3339 timestamp of the refresh run that recorded the file.
    pub ts: String,
}

/// The append-only refresh journal (see the module docs). The inner file
/// sits behind a mutex, so parallel refresh workers share one instance
/// (`Journal` is `Send + Sync`).
pub struct Journal {
    path: PathBuf,
    file: Mutex<std::fs::File>,
}

impl Journal {
    /// Full path of the journal file for a volume root **or** the
    /// `.ssd-guard` directory itself (both spellings are accepted, so the
    /// caller can pass whatever it already has at hand).
    pub fn journal_path(root_or_dir: &Path) -> PathBuf {
        let dir = if root_or_dir.file_name().and_then(|n| n.to_str()) == Some(MANIFEST_DIR_NAME) {
            root_or_dir.to_path_buf()
        } else {
            root_or_dir.join(MANIFEST_DIR_NAME)
        };
        dir.join(JOURNAL_FILE_NAME)
    }

    /// True when a journal file from a previous (interrupted) run exists.
    pub fn exists(root_or_dir: &Path) -> bool {
        Self::journal_path(root_or_dir).exists()
    }

    /// Opens (and creates when missing) the journal in append mode.
    ///
    /// - [`ResumePolicy::Fresh`] removes a previous journal first, so the
    ///   run starts with a clean file;
    /// - [`ResumePolicy::Resume`] keeps an existing journal and appends to
    ///   it (a missing journal is simply created — nothing to resume).
    pub fn open(root_or_dir: &Path, policy: ResumePolicy) -> Result<Journal, SgError> {
        let path = Self::journal_path(root_or_dir);
        if policy == ResumePolicy::Fresh {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                // The journal file is the FIRST thing a pass touches on the
                // volume: a failure here must name the file, or the wizard's
                // "Перезапись не удалась: io error: ..." gives the user no
                // clue what failed (owner crash report of 2026-12-04).
                Err(err) => return Err(named_journal_error(&path, err)),
            }
        }
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        std::fs::create_dir_all(&dir).map_err(|err| named_journal_error(&dir, err))?;
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .map_err(|err| named_journal_error(&path, err))?;
        Ok(Journal {
            path,
            file: Mutex::new(file),
        })
    }

    /// Records one fully rewritten file: appends the JSONL line and flushes
    /// it into the OS (see the module durability note). Safe to call from
    /// parallel workers.
    pub fn mark_done(
        &self,
        rel_path: &str,
        bytes_written: u64,
        now: jiff::Timestamp,
    ) -> Result<(), SgError> {
        let entry = JournalEntry {
            path: rel_path.to_owned(),
            bytes_written,
            ts: now.to_string(),
        };
        let line = serde_json::to_string(&entry).expect("journal entry serialization cannot fail");
        let mut file = self.file.lock().expect("journal writer");
        file.write_all(line.as_bytes())
            .map_err(|err| named_journal_error(&self.path, err))?;
        file.write_all(b"\n")
            .map_err(|err| named_journal_error(&self.path, err))?;
        file.flush()
            .map_err(|err| named_journal_error(&self.path, err))?;
        Ok(())
    }

    /// Reads the journal back from disk (leniently — see the module docs).
    pub fn entries(&self) -> Result<Vec<JournalEntry>, SgError> {
        read_entries(&self.path)
    }

    /// Finishes a fully successful pass: closes the journal and removes the
    /// file. An interrupted run must NOT call this — the file is what makes
    /// the next run resumable.
    pub fn finish_and_remove(self) -> Result<(), SgError> {
        let Journal { path, file } = self;
        drop(file); // close before removing (Windows keeps open files locked)
        std::fs::remove_file(path)?;
        Ok(())
    }
}

/// Names the journal file in a raw IO error: a bare "io error: Access
/// denied" says nothing about WHERE the write pass died. Same exit code as
/// before ([`SgError::Other`] and [`SgError::Io`] both map to exit 1) — only
/// the human text gains the path.
fn named_journal_error(path: &Path, err: std::io::Error) -> SgError {
    SgError::Other(format!("journal {}: {err}", path.display()))
}

/// Reads and parses the journal file at `path`. Missing file → an empty
/// list. Unparsable lines are skipped (torn tail after a power loss — the
/// worst case is redoing one file on resume, REFRESH.md §6).
pub fn read_entries(path: &Path) -> Result<Vec<JournalEntry>, SgError> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    let mut entries = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<JournalEntry>(&line) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

/// Partitions the target list against the journal entries (REFRESH.md §6):
/// returns the set of targets already recorded (skipped on a resume run)
/// and the pending remainder in the original order. Journal entries for
/// files that are no longer targets are ignored. Pure function — no IO.
pub fn resume_plan(entries: &[JournalEntry], targets: &[String]) -> (HashSet<String>, Vec<String>) {
    let recorded: HashSet<&str> = entries.iter().map(|e| e.path.as_str()).collect();
    let mut already_done = HashSet::new();
    let mut pending = Vec::new();
    for target in targets {
        if recorded.contains(target.as_str()) {
            already_done.insert(target.clone());
        } else {
            pending.push(target.clone());
        }
    }
    (already_done, pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn ts(s: &str) -> jiff::Timestamp {
        s.parse().expect("valid RFC3339")
    }

    #[test]
    fn journal_path_accepts_root_and_dot_ssd_guard() {
        // Expectations are built with `join` (and the fixture paths use `/`,
        // which is a separator on every supported OS), so the test is
        // OS-neutral: the rule is "root → root/.ssd-guard/journal, and the
        // .ssd-guard directory itself is accepted as is".
        let root = Path::new("E:/");
        let expected = root.join(MANIFEST_DIR_NAME).join(JOURNAL_FILE_NAME);
        assert_eq!(Journal::journal_path(root), expected);
        let dir = Path::new("E:/.ssd-guard");
        assert_eq!(Journal::journal_path(dir), expected);
    }

    #[test]
    fn open_creates_missing_file_and_exists_reports_it() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        assert!(!Journal::exists(root));
        let journal = Journal::open(root, ResumePolicy::Fresh).expect("open");
        assert!(Journal::exists(root));
        assert!(Journal::journal_path(root).is_file());
        drop(journal);
        assert!(Journal::exists(root), "drop keeps the file for resume");
    }

    /// An IO failure at the journal names the journal file: the write pass
    /// touches the journal FIRST, so "io error: Access denied" alone would
    /// leave the user with no clue what failed (owner crash report of
    /// 2026-12-04 — the error text must be diagnosable).
    #[test]
    fn open_failure_names_the_journal_file() {
        let dir = TempDir::new().expect("tempdir");
        // The journal path occupied by a DIRECTORY: the create+append open
        // fails with a raw OS error that the naming wrapper must carry.
        let blocked = Journal::journal_path(dir.path());
        std::fs::create_dir_all(&blocked).expect("create blocking dir");
        let err = match Journal::open(dir.path(), ResumePolicy::Fresh) {
            Err(err) => err,
            Ok(_) => panic!("the blocking directory must fail the journal open"),
        };
        let text = err.to_string();
        assert!(
            text.contains("refresh-journal.jsonl"),
            "the journal path is named: {text}"
        );
        assert!(text.contains('.'), "the OS reason rides along: {text}");
    }

    #[test]
    fn golden_line_shape_is_path_bytes_ts() {
        let dir = TempDir::new().expect("tempdir");
        let journal = Journal::open(dir.path(), ResumePolicy::Fresh).expect("open");
        journal
            .mark_done("docs/a.bin", 1234, ts("2026-06-01T10:00:00Z"))
            .expect("mark");
        let text = std::fs::read_to_string(Journal::journal_path(dir.path())).expect("read");
        assert_eq!(
            text,
            "{\"path\":\"docs/a.bin\",\"bytes_written\":1234,\"ts\":\"2026-06-01T10:00:00Z\"}\n"
        );
    }

    #[test]
    fn marks_append_and_entries_roundtrip() {
        let dir = TempDir::new().expect("tempdir");
        let journal = Journal::open(dir.path(), ResumePolicy::Fresh).expect("open");
        journal
            .mark_done("a.bin", 100, ts("2026-06-01T10:00:00Z"))
            .expect("mark");
        journal
            .mark_done("фото/закат.jpg", 5, ts("2026-06-01T10:00:01Z"))
            .expect("mark");
        let entries = journal.entries().expect("entries");
        assert_eq!(
            entries,
            vec![
                JournalEntry {
                    path: "a.bin".to_owned(),
                    bytes_written: 100,
                    ts: "2026-06-01T10:00:00Z".to_owned(),
                },
                JournalEntry {
                    path: "фото/закат.jpg".to_owned(),
                    bytes_written: 5,
                    ts: "2026-06-01T10:00:01Z".to_owned(),
                },
            ]
        );
    }

    #[test]
    fn fresh_deletes_the_previous_journal_resume_keeps_and_appends() {
        let dir = TempDir::new().expect("tempdir");
        {
            let old = Journal::open(dir.path(), ResumePolicy::Fresh).expect("open old");
            old.mark_done("old.bin", 1, ts("2026-05-01T00:00:00Z"))
                .expect("mark");
        }
        // Resume: the old line survives and new lines append.
        let resumed = Journal::open(dir.path(), ResumePolicy::Resume).expect("open resume");
        resumed
            .mark_done("new.bin", 2, ts("2026-06-01T00:00:00Z"))
            .expect("mark");
        let entries = resumed.entries().expect("entries");
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["old.bin", "new.bin"]);
        drop(resumed);
        // Fresh: the old journal is deleted, the new one starts empty.
        let fresh = Journal::open(dir.path(), ResumePolicy::Fresh).expect("open fresh");
        assert!(
            fresh.entries().expect("entries").is_empty(),
            "a fresh journal starts empty"
        );
    }

    #[test]
    fn finish_and_remove_consumes_the_file() {
        let dir = TempDir::new().expect("tempdir");
        let journal = Journal::open(dir.path(), ResumePolicy::Fresh).expect("open");
        journal
            .mark_done("a.bin", 1, ts("2026-06-01T00:00:00Z"))
            .expect("mark");
        journal.finish_and_remove().expect("finish");
        assert!(!Journal::exists(dir.path()));
    }

    #[test]
    fn missing_journal_reads_as_empty() {
        let dir = TempDir::new().expect("tempdir");
        let entries = read_entries(&Journal::journal_path(dir.path())).expect("entries");
        assert!(entries.is_empty());
    }

    #[test]
    fn torn_or_foreign_lines_are_skipped_leniently() {
        let dir = TempDir::new().expect("tempdir");
        let journal = Journal::open(dir.path(), ResumePolicy::Fresh).expect("open");
        journal
            .mark_done("good.bin", 7, ts("2026-06-01T00:00:00Z"))
            .expect("mark");
        drop(journal);
        // Simulate a torn tail (power loss mid-line) and a foreign line.
        let path = Journal::journal_path(dir.path());
        let mut text = std::fs::read_to_string(&path).expect("read");
        text.push_str("{\"path\":\"torn.bin\",\"bytes_w\n");
        text.push_str("not json at all\n");
        std::fs::write(&path, text).expect("append torn lines");

        let entries = read_entries(&path).expect("entries");
        let paths: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["good.bin"], "only the parsable line survives");
    }

    #[test]
    fn resume_plan_partitions_partial_sets_in_order() {
        let entries = [
            JournalEntry {
                path: "a.bin".to_owned(),
                bytes_written: 1,
                ts: "2026-06-01T00:00:00Z".to_owned(),
            },
            JournalEntry {
                path: "c.bin".to_owned(),
                bytes_written: 2,
                ts: "2026-06-01T00:00:01Z".to_owned(),
            },
            // A journal entry for a file that is no longer a target.
            JournalEntry {
                path: "gone.bin".to_owned(),
                bytes_written: 3,
                ts: "2026-06-01T00:00:02Z".to_owned(),
            },
        ];
        let targets = [
            "a.bin".to_owned(),
            "b.bin".to_owned(),
            "c.bin".to_owned(),
            "d.bin".to_owned(),
        ];
        let (already_done, pending) = resume_plan(&entries, &targets);
        let mut done: Vec<&str> = already_done.iter().map(String::as_str).collect();
        done.sort_unstable();
        assert_eq!(done, ["a.bin", "c.bin"]);
        assert_eq!(pending, ["b.bin", "d.bin"], "pending keeps target order");

        // Empty journal → everything pending.
        let (done, pending) = resume_plan(&[], &targets);
        assert!(done.is_empty());
        assert_eq!(pending, targets.to_vec());
        // Empty targets → nothing at all.
        let (done, pending) = resume_plan(&entries, &[]);
        assert!(done.is_empty() && pending.is_empty());
    }
}
