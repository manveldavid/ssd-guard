//! Pass-progress store (owner feature "Продолжить", 2026-12-06): the per-file
//! record of the two long phases — which files phase 1 (verify) already READ
//! and which files phase 2 (refresh) already REWROTE, so an interrupted pass
//! (kill, unplugged USB, wear-guard stop, crash) resumes instead of
//! restarting from zero.
//!
//! Layout: one append-only JSONL file at `<root>/.ssd-guard/passes.jsonl`,
//! one line per recorded file:
//!
//! ```text
//! {"phase":"verify|refresh","pass":"<RFC3339 UTC>","path":"<rel>","result":"<code>"}
//! ```
//!
//! Rules implemented here (owner requirements of 2026-12-06):
//! - **Two dates per file**: the latest `verify` stamp is the last-read date,
//!   the latest `refresh` stamp the last-rewrite date.
//! - **One date per pass**: `pass` is fixed ONCE at pass start (never at
//!   file-processing time) and is RFC3339 UTC, like `meta.generated_at` in
//!   reports.
//! - **Crash-safe**: a record is appended (and flushed into the OS) IMMEDIATELY
//!   after its file is processed, so an interruption loses at most the current
//!   file, never the whole progress. `sync_data` is deliberately not called —
//!   after a power loss the worst case is redoing one file, which is harmless.
//! - **Stamp vs resolution** (owner clarifications в): `done` is stamped only
//!   for a file actually read (verify: Matched/New/Changed/Corrupted — a
//!   corrupted file WAS read) or rewritten (refresh: Refreshed and
//!   CorruptedAfterRewrite — the bytes went to the medium). A file the pass
//!   attempted but could not process gets a RESOLUTION record instead
//!   (`locked`, `empty`, `readonly`, `recheck`, `concurrent`, `corrupted`,
//!   `filtered`, `changed`, `new`, `skipped:<code>`). A resolution never
//!   blocks pass completion (the file is in the skipped tally) — otherwise a
//!   permanently locked file would keep every pass unfinished forever.
//! - **Unfinished detection**: stamps of a pass date X exist AND at least one
//!   catalog file has NO record (neither stamp nor resolution) of X. The
//!   "processed N of M" figure counts STAMPS only (files actually read or
//!   rewritten). A pass whose every catalog file carries any record is
//!   complete — the wizard offers nothing for it.
//! - **Continue** re-attempts files WITHOUT a stamp (a locked file is retried
//!   cheaply; if it is still unprocessable, a fresh resolution is written).
//!   Files added to the catalog after the pass started have no records — a
//!   continuation picks them up; deleted files drop out with their manifest
//!   entries (the existing verify prune).
//! - **Only the latest pass per phase lives in the file**: starting a new
//!   (fresh) pass compacts the phase's previous records away (atomic
//!   temp+rename, like the manifest). The other phase's records stay.
//!
//! The file replaces the phase-2-only `refresh-journal.jsonl` of the old
//! resume mechanism. A journal left by an older binary is imported once
//! ([`import_legacy_refresh_journal`]) and removed.
//!
//! Reading is lenient by design: a line that does not parse (e.g. a torn
//! final line after a power loss) is skipped — the only possible effect is
//! redoing one file on continuation, never data damage.
//!
//! This module is platform-independent over `std::fs`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

use crate::error::SgError;
use crate::manifest::MANIFEST_DIR_NAME;

/// File name of the pass store inside the `.ssd-guard` directory.
pub const PASSES_FILE_NAME: &str = "passes.jsonl";

/// File name of the phase-2 resume journal of the pre-2026-12-06 binaries.
/// A leftover file is imported into the pass store once and removed.
pub const LEGACY_JOURNAL_FILE_NAME: &str = "refresh-journal.jsonl";

/// The refusal of a pass started while an unfinished pass of the same phase
/// exists and no explicit `--continue` / `--fresh` choice was made (UX.md §1:
/// subcommands never ask questions — the CLI refuses instead).
pub const PASS_EXISTS_MSG: &str = "unfinished pass found: pass --continue or --fresh";

/// Result code of a file actually read (verify) or rewritten (refresh) —
/// THE stamp. Every other code is a resolution (attempted, not processed).
pub const RESULT_DONE: &str = "done";

/// Which long phase a record belongs to. Serialized lowercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PassPhase {
    /// Phase 1: the verify read pass.
    Verify,
    /// Phase 2: the refresh rewrite pass.
    Refresh,
}

impl PassPhase {
    /// Stable machine string (`"verify"` / `"refresh"`).
    pub fn as_str(&self) -> &'static str {
        match self {
            PassPhase::Verify => "verify",
            PassPhase::Refresh => "refresh",
        }
    }
}

impl Serialize for PassPhase {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for PassPhase {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "verify" => Ok(PassPhase::Verify),
            "refresh" => Ok(PassPhase::Refresh),
            other => Err(serde::de::Error::custom(format!(
                "unknown pass phase \"{other}\" (expected \"verify\" or \"refresh\")"
            ))),
        }
    }
}

/// What to do with the previous pass's records when a new pass starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassStart {
    /// New pass: compact this phase's previous records away (the other
    /// phase's records stay), then append.
    Fresh,
    /// Continue the detected pass: keep every record, append new ones.
    Continue,
}

/// How a pass driver resolves the pass to run (owner requirement 4).
#[derive(Debug, Clone, PartialEq)]
pub enum PassChoice {
    /// Continue the latest unfinished pass of the phase; when there is none,
    /// start a fresh pass. Never asks and never refuses — used by
    /// instrumental sub-phases (the verify inside the refresh pipeline, the
    /// run pipeline) and by the CLI `--continue` flag.
    Auto,
    /// Always start a new pass with a new date (the CLI `--fresh` flag, the
    /// wizard's «Начать заново»).
    Fresh,
    /// Continue exactly this pass date — the wizard's «Продолжить», with the
    /// date it detected and showed to the user.
    Continue(String),
}

/// One line of the pass store (field order = JSON key order, pinned by a
/// golden test).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PassRecord {
    /// Phase the record belongs to.
    pub phase: PassPhase,
    /// RFC3339 UTC date of the pass (fixed at pass start).
    pub pass: String,
    /// Path relative to the scan root, UTF-8, `/` separators.
    pub path: String,
    /// `done` (the stamp) or a resolution code (see the module docs).
    pub result: String,
}

/// Per-file coverage facts of one pass, computed against the current catalog.
/// Carried by the pass results ([`crate::verify::VerifyRun`],
/// [`crate::refresh::RefreshRun`]) and by the verdict input; serialized only
/// when present (`skip_serializing_if` keeps the machine contract's golden
/// documents unchanged for runs without a pass store).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PassFacts {
    /// Phase the pass belongs to.
    pub phase: PassPhase,
    /// RFC3339 UTC date of the pass.
    pub date: String,
    /// Catalog files with a `done` stamp of this pass (actually read or
    /// rewritten) — the "processed N" figure.
    pub stamped: u64,
    /// Catalog size the coverage is computed against.
    pub total: u64,
    /// True when every catalog file carries any record of this pass (the
    /// pass completed; stamps may still be < total when files ended in a
    /// resolution such as locked).
    pub complete: bool,
}

/// Full path of the pass store for a volume root **or** the `.ssd-guard`
/// directory itself (both spellings are accepted, so the caller can pass
/// whatever it already has at hand).
pub fn passes_path(root_or_dir: &Path) -> PathBuf {
    let dir = if root_or_dir.file_name().and_then(|n| n.to_str()) == Some(MANIFEST_DIR_NAME) {
        root_or_dir.to_path_buf()
    } else {
        root_or_dir.join(MANIFEST_DIR_NAME)
    };
    dir.join(PASSES_FILE_NAME)
}

/// Full path of the legacy phase-2 journal (same accepted spellings).
pub fn legacy_journal_path(root_or_dir: &Path) -> PathBuf {
    let dir = if root_or_dir.file_name().and_then(|n| n.to_str()) == Some(MANIFEST_DIR_NAME) {
        root_or_dir.to_path_buf()
    } else {
        root_or_dir.join(MANIFEST_DIR_NAME)
    };
    dir.join(LEGACY_JOURNAL_FILE_NAME)
}

/// True when a pass store file exists on the volume (any phase).
pub fn store_exists(root_or_dir: &Path) -> bool {
    passes_path(root_or_dir).exists()
}

/// Reads and parses the pass store. Missing file → an empty list. Unparsable
/// lines are skipped leniently (see the module docs).
pub fn read_records(path: &Path) -> Result<Vec<PassRecord>, SgError> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    let mut records = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(record) = serde_json::from_str::<PassRecord>(&line) {
            records.push(record);
        }
    }
    Ok(records)
}

/// The records of ONE phase grouped by pass date (the value of the latest
/// date wins per path — records are append-only, later lines supersede
/// earlier ones). Pass dates that do not parse as RFC3339 are kept under
/// their raw string key and never win the "latest" comparison.
fn by_pass_date(
    records: &[PassRecord],
    phase: PassPhase,
) -> HashMap<String, HashMap<String, String>> {
    let mut dates: HashMap<String, HashMap<String, String>> = HashMap::new();
    for record in records {
        if record.phase != phase {
            continue;
        }
        dates
            .entry(record.pass.clone())
            .or_default()
            .insert(record.path.clone(), record.result.clone());
    }
    dates
}

/// The latest pass of `phase` in the store: the pass date, the per-path
/// result map and the total record count of that date. `None` when the store
/// has no records of the phase (or none with a parseable date).
pub fn latest_pass(root_or_dir: &Path, phase: PassPhase) -> Result<Option<PassState>, SgError> {
    let records = read_records(&passes_path(root_or_dir))?;
    let dates = by_pass_date(&records, phase);
    // RFC3339 UTC instants compare chronologically when parsed; a string
    // comparison would misorder fractional seconds ("…00.5Z" < "…00Z").
    let latest = dates
        .iter()
        .filter_map(|(date, results)| {
            date.parse::<jiff::Timestamp>()
                .ok()
                .map(|ts| (ts, date.clone(), results))
        })
        .max_by_key(|(ts, _, _)| *ts);
    Ok(latest.map(|(_, date, results)| PassState {
        phase,
        pass: date,
        results: results.clone(),
    }))
}

/// State of one pass date in the store: its date and the latest result per
/// path (any phase's records of other dates are irrelevant to it).
#[derive(Debug, Clone, PartialEq)]
pub struct PassState {
    /// Phase of the pass.
    pub phase: PassPhase,
    /// RFC3339 UTC date of the pass.
    pub pass: String,
    /// Latest result per catalog path recorded for this pass date.
    pub results: HashMap<String, String>,
}

/// The per-path result map of one EXACT pass date (lenient read; later lines
/// supersede earlier ones per path).
pub fn pass_state(root_or_dir: &Path, phase: PassPhase, pass: &str) -> Result<PassState, SgError> {
    let records = read_records(&passes_path(root_or_dir))?;
    let mut results = HashMap::new();
    for record in records {
        if record.phase == phase && record.pass == pass {
            results.insert(record.path, record.result);
        }
    }
    Ok(PassState {
        phase,
        pass: pass.to_owned(),
        results,
    })
}

/// The set of paths stamped `done` for one exact pass date — the "already
/// processed" set a continuation skips (resolutions are retried, stamps are
/// not).
pub fn stamped_paths(
    root_or_dir: &Path,
    phase: PassPhase,
    pass: &str,
) -> Result<std::collections::HashSet<String>, SgError> {
    Ok(pass_state(root_or_dir, phase, pass)?
        .results
        .into_iter()
        .filter(|(_, result)| result == RESULT_DONE)
        .map(|(path, _)| path)
        .collect())
}

/// The RFC3339 UTC instant now — the pass date format (owner requirement 2:
/// one date per pass, same shape as `meta.generated_at` in reports).
pub fn now_stamp() -> String {
    jiff::Timestamp::now().to_string()
}

/// Coverage facts of a pass state against a catalog (pure; no IO).
/// `stamped` counts catalog paths with a `done` result; `complete` is true
/// when every catalog path carries any record. Duplicates in the catalog are
/// counted once.
pub fn pass_facts(state: &PassState, catalog: &[String]) -> PassFacts {
    let mut seen = std::collections::HashSet::new();
    let mut stamped = 0u64;
    let mut recorded = 0u64;
    let mut total = 0u64;
    for path in catalog {
        if !seen.insert(path.as_str()) {
            continue;
        }
        total += 1;
        if let Some(result) = state.results.get(path.as_str()) {
            recorded += 1;
            if result == RESULT_DONE {
                stamped += 1;
            }
        }
    }
    PassFacts {
        phase: state.phase,
        date: state.pass.clone(),
        stamped,
        total,
        complete: recorded == total,
    }
}

/// An unfinished pass detected against a catalog (the wizard's offer data).
#[derive(Debug, Clone, PartialEq)]
pub struct UnfinishedPass {
    /// Phase of the unfinished pass.
    pub phase: PassPhase,
    /// RFC3339 UTC date X of the pass (the date a continuation reuses).
    pub pass: String,
    /// Catalog files with a `done` stamp of X — the "processed N" figure.
    pub stamped: u64,
    /// Catalog size (M).
    pub total: u64,
}

/// Detects an UNFINISHED pass of `phase` against `catalog` (the current
/// manifest entries): the latest pass date X exists and at least one catalog
/// file has NO record (neither stamp nor resolution) of X → `Some`. A pass
/// whose every catalog file carries any record is complete → `None`. Files
/// added after the pass started have no records — they make it unfinished
/// and a continuation picks them up (owner requirement 6).
///
/// Before looking, a legacy phase-2 journal left by an older binary is
/// imported (a no-op when absent), so the progress it recorded is not lost.
pub fn detect_unfinished(
    root_or_dir: &Path,
    phase: PassPhase,
    catalog: &[String],
) -> Result<Option<UnfinishedPass>, SgError> {
    if phase == PassPhase::Refresh {
        import_legacy_refresh_journal(root_or_dir)?;
    }
    let Some(state) = latest_pass(root_or_dir, phase)? else {
        return Ok(None);
    };
    let facts = pass_facts(&state, catalog);
    if facts.complete {
        return Ok(None);
    }
    Ok(Some(UnfinishedPass {
        phase,
        pass: state.pass,
        stamped: facts.stamped,
        total: facts.total,
    }))
}

/// The append-only pass store for ONE pass (phase + date are fixed at open).
/// The inner file sits behind a mutex, so parallel workers share one
/// instance (`PassStore` is `Send + Sync`).
pub struct PassStore {
    path: PathBuf,
    phase: PassPhase,
    pass: String,
    file: Mutex<std::fs::File>,
}

impl PassStore {
    /// Opens the store for a pass of `phase` dated `pass`.
    ///
    /// - [`PassStart::Fresh`] first compacts this phase's previous records
    ///   away (atomic temp+rename, the manifest's discipline — a failure
    ///   leaves the previous file untouched);
    /// - [`PassStart::Continue`] keeps every existing record and appends.
    ///
    /// A missing file is created. The named-error rule of the old journal
    /// applies: this file is the first thing a pass touches on the volume,
    /// so a failure here must name it (owner crash report of 2026-12-04).
    pub fn open(
        root_or_dir: &Path,
        phase: PassPhase,
        pass: &str,
        start: PassStart,
    ) -> Result<PassStore, SgError> {
        let path = passes_path(root_or_dir);
        if start == PassStart::Fresh {
            compact_phase(&path, phase)?;
        }
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        std::fs::create_dir_all(&dir).map_err(|err| named_store_error(&path, err))?;
        let file = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .map_err(|err| named_store_error(&path, err))?;
        Ok(PassStore {
            path,
            phase,
            pass: pass.to_owned(),
            file: Mutex::new(file),
        })
    }

    /// The phase this store records.
    pub fn phase(&self) -> PassPhase {
        self.phase
    }

    /// The RFC3339 UTC date of the pass this store records.
    pub fn pass_date(&self) -> &str {
        &self.pass
    }

    /// Records one processed file: appends the JSONL line and flushes it
    /// into the OS (see the module durability note). Safe to call from
    /// parallel workers.
    pub fn record(&self, rel_path: &str, result: &str) -> Result<(), SgError> {
        let record = PassRecord {
            phase: self.phase,
            pass: self.pass.clone(),
            path: rel_path.to_owned(),
            result: result.to_owned(),
        };
        let line = serde_json::to_string(&record).expect("pass record serialization cannot fail");
        let mut file = self.file.lock().expect("pass store writer");
        file.write_all(line.as_bytes())
            .map_err(|err| named_store_error(&self.path, err))?;
        file.write_all(b"\n")
            .map_err(|err| named_store_error(&self.path, err))?;
        file.flush()
            .map_err(|err| named_store_error(&self.path, err))?;
        Ok(())
    }
}

/// Rewrites the store keeping only the records of the OTHER phases (an
/// atomic temp+rename; any failure leaves the previous file untouched). A
/// missing file is not created here — [`PassStore::open`] creates it.
fn compact_phase(path: &Path, phase: PassPhase) -> Result<(), SgError> {
    let records = read_records(path).map_err(|err| match err {
        // A read failure here is a raw IO error at the store path — name it
        // like every other store failure (the first-thing-touched rule).
        SgError::Io(io) => named_store_error(path, io),
        other => other,
    })?;
    if records.iter().any(|record| record.phase == phase) {
        let kept: Vec<&PassRecord> = records.iter().filter(|r| r.phase != phase).collect();
        let mut content = String::new();
        for record in kept {
            content.push_str(
                &serde_json::to_string(record).expect("pass record serialization cannot fail"),
            );
            content.push('\n');
        }
        write_atomically(path, &content)?;
    }
    Ok(())
}

/// Atomic temp+rename write in the target's directory (the manifest's
/// discipline): the temp file never survives a failure, the previous file
/// never sees a partial write.
fn write_atomically(target: &Path, content: &str) -> std::io::Result<()> {
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let temp = dir.join(format!(
        ".{PASSES_FILE_NAME}.tmp{}-{nanos}",
        std::process::id()
    ));
    let outcome = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .and_then(|mut file| {
            file.write_all(content.as_bytes())?;
            file.flush()?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&temp, target));
    if outcome.is_err() {
        // Best effort: the temp file must never survive a failed write.
        let _ = std::fs::remove_file(&temp);
    }
    outcome
}

/// Names the store file in a raw IO error: a bare "io error: Access denied"
/// says nothing about WHERE the pass died (the 2026-12-04 lesson, same shape
/// as the old journal's rule).
fn named_store_error(path: &Path, err: std::io::Error) -> SgError {
    SgError::Other(format!("pass store {}: {err}", path.display()))
}

/// One line of the legacy phase-2 journal (the pre-2026-12-06 format).
#[derive(Debug, Deserialize)]
struct LegacyJournalEntry {
    path: String,
    #[serde(default)]
    ts: String,
}

/// Imports a legacy `refresh-journal.jsonl` into the pass store and removes
/// it. Every journaled path was fully rewritten by the old binary, so each
/// becomes a `done` stamp; the pass date is the earliest entry timestamp
/// (one run stamped a single shared instant; a resumed legacy journal may
/// carry several — the earliest is its start). A no-op when the file is
/// absent; an unreadable file is left in place (the run proceeds without the
/// import rather than failing the volume).
pub fn import_legacy_refresh_journal(root_or_dir: &Path) -> Result<(), SgError> {
    let legacy = legacy_journal_path(root_or_dir);
    if !legacy.exists() {
        return Ok(());
    }
    let entries = read_legacy_entries(&legacy)?;
    if entries.is_empty() {
        // Nothing to import: remove the husk so detection never re-runs.
        let _ = std::fs::remove_file(&legacy);
        return Ok(());
    }
    let pass = entries
        .iter()
        .filter_map(|entry| entry.ts.parse::<jiff::Timestamp>().ok())
        .min()
        .map(|ts| ts.to_string())
        .or_else(|| {
            entries
                .iter()
                .find(|entry| !entry.ts.is_empty())
                .map(|entry| entry.ts.clone())
        })
        .unwrap_or_else(|| jiff::Timestamp::now().to_string());
    let dir = passes_path(root_or_dir)
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_default();
    std::fs::create_dir_all(&dir)?;
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(passes_path(root_or_dir))?;
    for entry in &entries {
        let record = PassRecord {
            phase: PassPhase::Refresh,
            pass: pass.clone(),
            path: entry.path.clone(),
            result: RESULT_DONE.to_owned(),
        };
        let line = serde_json::to_string(&record).expect("pass record serialization cannot fail");
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
    }
    file.flush()?;
    drop(file);
    std::fs::remove_file(&legacy)?;
    Ok(())
}

/// Reads the legacy journal leniently (unparsable lines skipped — the same
/// discipline the old reader had).
fn read_legacy_entries(path: &Path) -> Result<Vec<LegacyJournalEntry>, SgError> {
    let file = std::fs::File::open(path)?;
    let mut entries = Vec::new();
    for line in BufReader::new(file).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<LegacyJournalEntry>(&line) {
            entries.push(entry);
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const TS_X: &str = "2026-06-01T10:00:00Z";
    const TS_Y: &str = "2026-07-01T10:00:00Z";

    fn store(dir: &TempDir, phase: PassPhase, pass: &str, start: PassStart) -> PassStore {
        PassStore::open(dir.path(), phase, pass, start).expect("open store")
    }

    #[test]
    fn passes_path_accepts_root_and_dot_ssd_guard() {
        let root = Path::new("E:/");
        let expected = root.join(MANIFEST_DIR_NAME).join(PASSES_FILE_NAME);
        assert_eq!(passes_path(root), expected);
        let dir = Path::new("E:/.ssd-guard");
        assert_eq!(passes_path(dir), expected);
    }

    #[test]
    fn golden_record_shape_is_phase_pass_path_result() {
        let dir = TempDir::new().expect("tempdir");
        let store = store(&dir, PassPhase::Verify, TS_X, PassStart::Fresh);
        store.record("docs/a.bin", RESULT_DONE).expect("record");
        let text = std::fs::read_to_string(passes_path(dir.path())).expect("read");
        assert_eq!(
            text,
            "{\"phase\":\"verify\",\"pass\":\"2026-06-01T10:00:00Z\",\"path\":\"docs/a.bin\",\"result\":\"done\"}\n"
        );
    }

    #[test]
    fn records_append_and_survive_reopen() {
        let dir = TempDir::new().expect("tempdir");
        {
            let store = store(&dir, PassPhase::Refresh, TS_X, PassStart::Fresh);
            store.record("a.bin", RESULT_DONE).expect("record");
            store.record("b.bin", "locked").expect("record");
            // Drop = the "kill" emulation: the records were flushed per line.
        }
        let state = latest_pass(dir.path(), PassPhase::Refresh)
            .expect("read")
            .expect("pass present");
        assert_eq!(state.pass, TS_X);
        assert_eq!(state.results.get("a.bin").map(String::as_str), Some("done"));
        assert_eq!(
            state.results.get("b.bin").map(String::as_str),
            Some("locked")
        );
    }

    #[test]
    fn torn_or_foreign_lines_are_skipped_leniently() {
        let dir = TempDir::new().expect("tempdir");
        let store = store(&dir, PassPhase::Verify, TS_X, PassStart::Fresh);
        store.record("good.bin", RESULT_DONE).expect("record");
        drop(store);
        let path = passes_path(dir.path());
        let mut text = std::fs::read_to_string(&path).expect("read");
        text.push_str("{\"phase\":\"verify\",\"pass\":\"torn\n");
        text.push_str("not json at all\n");
        std::fs::write(&path, text).expect("append torn lines");
        let state = latest_pass(dir.path(), PassPhase::Verify)
            .expect("read")
            .expect("pass present");
        let paths: Vec<&str> = state.results.keys().map(String::as_str).collect();
        assert_eq!(paths, ["good.bin"], "only the parsable line survives");
    }

    #[test]
    fn fresh_compacts_own_phase_and_keeps_the_other() {
        let dir = TempDir::new().expect("tempdir");
        let verify = store(&dir, PassPhase::Verify, TS_X, PassStart::Fresh);
        verify.record("old.bin", RESULT_DONE).expect("record");
        let refresh = store(&dir, PassPhase::Refresh, TS_X, PassStart::Fresh);
        refresh.record("keep.bin", RESULT_DONE).expect("record");
        drop(verify);
        drop(refresh);
        // A fresh verify pass compacts the verify records, keeps refresh's.
        let next = store(&dir, PassPhase::Verify, TS_Y, PassStart::Fresh);
        next.record("new.bin", RESULT_DONE).expect("record");
        drop(next);
        let records = read_records(&passes_path(dir.path())).expect("read");
        let verify_paths: Vec<&str> = records
            .iter()
            .filter(|r| r.phase == PassPhase::Verify)
            .map(|r| r.path.as_str())
            .collect();
        assert_eq!(verify_paths, ["new.bin"], "old verify records compacted");
        assert!(
            records
                .iter()
                .any(|r| r.phase == PassPhase::Refresh && r.path == "keep.bin"),
            "the other phase's records stay"
        );
    }

    #[test]
    fn continue_keeps_previous_records() {
        let dir = TempDir::new().expect("tempdir");
        let first = store(&dir, PassPhase::Verify, TS_X, PassStart::Fresh);
        first.record("a.bin", RESULT_DONE).expect("record");
        drop(first);
        let cont = store(&dir, PassPhase::Verify, TS_X, PassStart::Continue);
        cont.record("b.bin", RESULT_DONE).expect("record");
        drop(cont);
        let state = latest_pass(dir.path(), PassPhase::Verify)
            .expect("read")
            .expect("pass present");
        assert_eq!(state.results.len(), 2, "both records of pass X remain");
    }

    fn catalog(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|p| (*p).to_owned()).collect()
    }

    #[test]
    fn detect_reports_unfinished_with_stamp_count() {
        let dir = TempDir::new().expect("tempdir");
        let store = store(&dir, PassPhase::Verify, TS_X, PassStart::Fresh);
        store.record("a.bin", RESULT_DONE).expect("record");
        store.record("b.bin", "locked").expect("record");
        drop(store);
        let found = detect_unfinished(
            dir.path(),
            PassPhase::Verify,
            &catalog(&["a.bin", "b.bin", "c.bin"]),
        )
        .expect("detect")
        .expect("unfinished");
        assert_eq!(found.pass, TS_X);
        assert_eq!(
            found.stamped, 1,
            "only the stamped file counts as processed"
        );
        assert_eq!(found.total, 3);
    }

    #[test]
    fn detect_returns_none_when_every_catalog_file_has_a_record() {
        let dir = TempDir::new().expect("tempdir");
        let store = store(&dir, PassPhase::Verify, TS_X, PassStart::Fresh);
        store.record("a.bin", RESULT_DONE).expect("record");
        store.record("b.bin", "locked").expect("resolution");
        drop(store);
        // The locked file has a resolution: the pass is complete (owner
        // clarification в: locked does not block completion) — no offer.
        let found = detect_unfinished(dir.path(), PassPhase::Verify, &catalog(&["a.bin", "b.bin"]))
            .expect("detect");
        assert!(found.is_none(), "a resolved pass is not unfinished");
    }

    #[test]
    fn detect_uses_the_latest_date_only() {
        let dir = TempDir::new().expect("tempdir");
        // An old pass X fully stamped, then a newer interrupted pass Y.
        let old = store(&dir, PassPhase::Verify, TS_X, PassStart::Fresh);
        old.record("a.bin", RESULT_DONE).expect("record");
        old.record("b.bin", RESULT_DONE).expect("record");
        drop(old);
        let new = store(&dir, PassPhase::Verify, TS_Y, PassStart::Fresh);
        new.record("a.bin", RESULT_DONE).expect("record");
        drop(new);
        let found = detect_unfinished(dir.path(), PassPhase::Verify, &catalog(&["a.bin", "b.bin"]))
            .expect("detect")
            .expect("unfinished");
        assert_eq!(found.pass, TS_Y, "the newest pass is the candidate");
        assert_eq!(found.stamped, 1);
    }

    #[test]
    fn detect_is_none_without_records() {
        let dir = TempDir::new().expect("tempdir");
        let found =
            detect_unfinished(dir.path(), PassPhase::Verify, &catalog(&["a.bin"])).expect("detect");
        assert!(found.is_none());
    }

    #[test]
    fn pass_facts_counts_stamps_and_completeness() {
        let state = PassState {
            phase: PassPhase::Refresh,
            pass: TS_X.to_owned(),
            results: [
                ("a.bin".to_owned(), RESULT_DONE.to_owned()),
                ("b.bin".to_owned(), "locked".to_owned()),
            ]
            .into_iter()
            .collect(),
        };
        let facts = pass_facts(&state, &catalog(&["a.bin", "b.bin", "a.bin", "c.bin"]));
        assert_eq!(facts.stamped, 1);
        assert_eq!(facts.total, 3, "duplicates count once");
        assert!(!facts.complete, "c.bin has no record");
    }

    #[test]
    fn legacy_journal_imports_as_done_stamps_and_is_removed() {
        let dir = TempDir::new().expect("tempdir");
        let legacy = legacy_journal_path(dir.path());
        std::fs::create_dir_all(legacy.parent().expect("the .ssd-guard parent"))
            .expect("create .ssd-guard");
        std::fs::write(
            &legacy,
            concat!(
                "{\"path\":\"old/a.bin\",\"bytes_written\":3,\"ts\":\"2026-05-01T08:00:00Z\"}\n",
                "{\"path\":\"old/b.bin\",\"bytes_written\":4,\"ts\":\"2026-05-01T08:00:00Z\"}\n",
            ),
        )
        .expect("write legacy journal");
        detect_unfinished(
            dir.path(),
            PassPhase::Refresh,
            &catalog(&["old/a.bin", "old/b.bin"]),
        )
        .expect("detect with import");
        assert!(!legacy.exists(), "the legacy journal is consumed");
        let state = latest_pass(dir.path(), PassPhase::Refresh)
            .expect("read")
            .expect("imported pass");
        assert_eq!(state.pass, "2026-05-01T08:00:00Z");
        assert_eq!(
            state.results.get("old/a.bin").map(String::as_str),
            Some("done")
        );
    }

    #[test]
    fn open_failure_names_the_store_file() {
        let dir = TempDir::new().expect("tempdir");
        // The store path occupied by a DIRECTORY: the append open fails with
        // a raw OS error that the naming wrapper must carry.
        let blocked = passes_path(dir.path());
        std::fs::create_dir_all(&blocked).expect("create blocking dir");
        let err = match PassStore::open(dir.path(), PassPhase::Verify, TS_X, PassStart::Fresh) {
            Err(err) => err,
            Ok(_) => panic!("the blocking directory must fail the store open"),
        };
        let text = err.to_string();
        assert!(
            text.contains("passes.jsonl"),
            "the store path is named: {text}"
        );
    }
}
