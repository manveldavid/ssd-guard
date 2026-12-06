//! The verify pass (ARCHITECTURE.md "verify.rs", DECISIONS.md D5, D7):
//! scan the tree (D4 pre-open skips), stream-hash every surviving file
//! through direct IO (D2), diff against the checksum manifest and classify
//! each file into one of six categories.
//!
//! Category rules (ARCHITECTURE.md, D5):
//! - `Matched` — size and mtime match the manifest, hash matches;
//! - `New` — no manifest line; the computed hash becomes the baseline entry;
//! - `Changed` — size/mtime drifted; the hash still matches (metadata-only
//!   edit) → the entry is refreshed in place, or size differs (edited file,
//!   not corruption) → the entry is fully replaced;
//! - `Corrupted` — same declared size, different content (bit rot). Its
//!   manifest entry is **never** rewritten (D5);
//! - `Locked` — sharing violation on open (D4);
//! - `Skipped(reason)` — passed through from the scanner or an open/read IO
//!   error that is not a sharing violation.
//!
//! Manifest policy (task step 8 + owner decision of 2026-12-03,
//! ARCHITECTURE.md):
//! - `Fresh` — the header is created before the pass but written only after
//!   it succeeds: the baseline always lands on disk, even for an empty tree;
//! - `Valid` — atomically rewritten when `New`/`Changed` files exist or when
//!   entries of deleted files must be dropped (see below), otherwise
//!   `mark_verified` stamps `last_verified`;
//! - `Foreign` — used for comparison only, never updated, and reported as a
//!   warning.
//!
//! Deleted files (owner decision of 2026-12-03): manifest entries whose
//! files were not seen on disk during a full-tree pass are REMOVED — the
//! manifest stays a snapshot of the current state. The count rides in
//! [`VerifyStats::deleted`] (stats/JSON/report only; there is deliberately
//! no per-file `Deleted` category). A point run over a single file (see
//! [`VerifyOptions::point_file`]) never deletes: its scan scope is narrower
//! than the manifest's, so absence from the pass proves nothing.
//!
//! Parallelism (owner decision of 2026-12-04): a dedicated rayon pool
//! hashes whole files in parallel — `--parallel N`, 1..=[`MAX_WORKERS`]
//! (default [`DEFAULT_WORKERS`]; 0 and anything above the cap are rejected
//! with [`SgError::InvalidArgs`] before the pass, like refresh's knob).
//! Parallelism is per file, not per chunk: one file's BLAKE3 stream stays
//! inside a single worker, so the hashing order between workers cannot
//! interleave one file's content. RAM grows linearly with the knob: each
//! worker holds one sector-aligned direct-read buffer capped at
//! [`HASH_BUFFER_BYTES`] (~4 MiB; small files allocate less, see
//! [`hash_buffer_len`]), i.e. ≈4 MiB × workers ≈ 32 MiB at `--parallel 8`.
//! Unlike refresh there is no fixed 8 MiB write buffer behind this — verify
//! is read-only and only pays read-buffer RAM. USB/SATA bridge latency
//! (open + direct read + metadata + close ≈ 5 ms per file) hides under the
//! pool's queue of pending files. The result is deterministic regardless of
//! the worker count: `files` are sorted by relative path after collection,
//! so the `--json` payload is byte-identical for `--parallel 1` and
//! `--parallel 8` on the same tree (the timing stats excepted). The
//! platform hash-read primitive lives behind
//! [`crate::traits::FileExtMeta::direct_read`] — this module stays free of
//! `#[cfg(target_os)]`.
//!
//! Pass coverage (owner feature "Продолжить", 2026-12-06): every hashed file
//! is stamped `done` in `.ssd-guard/passes.jsonl` IMMEDIATELY after it is
//! read ([`crate::passes`]), with the pass date fixed once at pass start —
//! an interruption loses at most the current file. The next run detects an
//! unfinished pass (stamps of date X exist, a catalog file has no record of
//! X) and — with an explicit choice or the wizard's offer — continues it:
//! stamped files are skipped, everything else (including files added since)
//! is read with the SAME date X. Locked and IO-error files get a resolution
//! record so they never block completion; a corrupted file IS stamped (it
//! was read — owner clarification в). The manifest `last_verified` stamp
//! means "a completed pass": it carries the pass date and is written only
//! when every catalog file has a record.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rayon::prelude::*;
use serde::Serialize;

use crate::contract::ExitCode;
use crate::error::SgError;
use crate::manifest::{self, Algorithm, ManifestEntry, ManifestHeader, ManifestStatus};
use crate::passes::{
    self, PassChoice, PassFacts, PassPhase, PassStart, PassStore, PASS_EXISTS_MSG, RESULT_DONE,
};
use crate::scanner::{self, FileTask, ScanStats};
use crate::traits::{
    AlignedBuf, DeviceProbe, DirectFile, DiskIdentity, FileExtMeta, SkipReason, VolumePath,
};

/// Default verify hashing workers (owner decision of 2026-12-04: the CLI
/// `--parallel` defaults to 4 — enough to hide USB-bridge latency without
/// multiplying buffer RAM).
pub const DEFAULT_WORKERS: usize = 4;

/// Upper bound of the verify `--parallel` knob (owner decision of
/// 2026-12-04: the same 1..8 envelope as refresh — more workers only add
/// buffer RAM, the bridge queue saturates earlier).
pub const MAX_WORKERS: usize = 8;

/// Direct-read chunk size (~4 MiB, DECISIONS.md D2 range 1–8 MiB). Per file
/// it is capped to the sector-rounded file size, so small files never
/// allocate the full window (see [`hash_buffer_len`]). One buffer lives per
/// hashing worker, so the pass's RAM footprint is
/// ~[`HASH_BUFFER_BYTES`] × workers (documented in the module docs).
const HASH_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Warning text for a manifest bound to another volume (part of the output
/// contract; pinned by tests).
pub const FOREIGN_MANIFEST_WARNING: &str = "manifest belongs to a different volume/disk";

/// Validates the verify `--parallel` knob strictly (owner decision of
/// 2026-12-04): 0 and anything above [`MAX_WORKERS`] are
/// [`SgError::InvalidArgs`] — the CLI refuses before the pass starts
/// instead of silently clamping (a typo like `--parallel 80` must not run
/// as 8); 1..=[`MAX_WORKERS`] passes through unchanged.
pub fn validate_parallel(parallel: usize) -> Result<usize, SgError> {
    if parallel == 0 || parallel > MAX_WORKERS {
        return Err(SgError::InvalidArgs(format!(
            "--parallel must be in 1..{MAX_WORKERS}, got {parallel}"
        )));
    }
    Ok(parallel)
}

/// Outcome category of one file in the verify pass. Serializes as the short
/// stable string ("matched", "new", "changed", "corrupted", "locked",
/// "skipped"); the payload [`SkipReason`] keeps its own code in
/// `--json` output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyCategory {
    /// Hash matched the manifest entry.
    Matched,
    /// No manifest entry (baseline candidate).
    New,
    /// Metadata drifted (same hash) or the file was edited (different size).
    Changed,
    /// Same declared size, different content — bit rot (D5).
    Corrupted,
    /// Sharing violation on open (D4).
    Locked,
    /// Excluded by the scanner or an IO error (D4).
    Skipped(SkipReason),
}

impl VerifyCategory {
    /// Short stable machine code used in reports and JSON.
    pub fn code(&self) -> &'static str {
        match self {
            VerifyCategory::Matched => "matched",
            VerifyCategory::New => "new",
            VerifyCategory::Changed => "changed",
            VerifyCategory::Corrupted => "corrupted",
            VerifyCategory::Locked => "locked",
            VerifyCategory::Skipped(_) => "skipped",
        }
    }
}

impl Serialize for VerifyCategory {
    /// Serializes to the short stable code; the skip payload stays in
    /// [`SkipReason::code`]/`description`.
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.code())
    }
}

/// Per-file outcome. `hash` is set whenever the content could be read and
/// hashed (`None` for `Locked`/`Skipped`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct VerifyFileResult {
    /// Path relative to the scan root, UTF-8, `/` separators.
    pub rel_path: String,
    /// Outcome category.
    pub category: VerifyCategory,
    /// File size in bytes (0 for scanner skips, which carry no size).
    pub size: u64,
    /// Lowercase hex digest when the file was hashed.
    pub hash: Option<String>,
}

/// Counters of one verify pass. `total` is the grand total of all reported
/// entries: `total == matched + new + changed + corrupted + locked + skipped`.
/// `deleted` counts manifest-side cleanup (owner decision of 2026-12-03) and
/// is deliberately NOT part of that invariant — there is no per-file
/// `Deleted` category, the removed entries were not seen this pass.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct VerifyStats {
    /// All reported files (hashed, locked and skipped).
    pub total: u64,
    /// Hash matched.
    pub matched: u64,
    /// Not in the manifest.
    pub new: u64,
    /// Metadata drift or an edited file (entry refreshed).
    pub changed: u64,
    /// Bit rot (D5); never written back to the manifest.
    pub corrupted: u64,
    /// Sharing violations.
    pub locked: u64,
    /// Scanner skips + non-locked IO errors.
    pub skipped: u64,
    /// Manifest entries removed because their files no longer exist on disk
    /// (owner decision of 2026-12-03; a full-tree pass only — a point run
    /// never deletes).
    pub deleted: u64,
    /// Bytes actually read from the device during hashing.
    pub bytes_read: u64,
    /// Wall time of the whole pass (scan + hashing).
    pub duration: Duration,
    /// `bytes_read / duration`; 0 for a zero-length pass.
    pub throughput_bps: f64,
}

/// Full result of a verify pass: the complete per-file list (the report step
/// builds the human version from it), counters and non-fatal warnings.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifyResult {
    /// Every reported entry, sorted by `rel_path` (deterministic order).
    pub files: Vec<VerifyFileResult>,
    /// Counters and timing.
    pub stats: VerifyStats,
    /// Non-fatal notes (e.g. the foreign-manifest warning).
    pub warnings: Vec<String>,
}

/// Everything the `verify` command needs to answer per the machine contract.
///
/// `pass` carries the pass-store coverage facts (owner feature of
/// 2026-12-06): `None` when the run did not participate in a pass (point
/// run, foreign manifest). It is an internal field — the machine contract's
/// `build_result_json` is not extended by it.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifyRun {
    /// The scanned root as given to [`run_verify`].
    pub root: PathBuf,
    /// Volume identity bound to the manifest (`null` never occurs on a
    /// successful run; the option keeps the JSON schema honest).
    pub identity: Option<DiskIdentity>,
    /// The manifest was absent: a fresh baseline was created.
    pub fresh: bool,
    /// The manifest belongs to another volume: used for comparison only,
    /// never updated.
    pub foreign: bool,
    /// Files, stats and warnings.
    pub result: VerifyResult,
    /// Pass-store coverage of this run (`None` = no pass participation).
    pub pass: Option<PassFacts>,
}

/// Phase of the verify pass a progress event belongs to (owner finding of
/// 2026-12-04: the tree scan used to run silently for minutes before the
/// first progress event — «просто пишет несколько минут» — so the pass now
/// reports which stage is live). [`VerifyProgress`] is an internal type
/// (never serialized), so this enum does not touch the machine contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyPhase {
    /// Tree scan: files are being discovered; totals are not known yet, so
    /// the event carries only the found-files counter (zeros elsewhere).
    Scan,
    /// Hashing pool: totals are known from the scan, bytes are counting.
    Hash,
}

/// Live progress snapshot, emitted after every processed file (from rayon
/// workers) and during the tree scan (one event per surviving file, phase
/// [`VerifyPhase::Scan`]). The binary turns this into an indicatif bar on a
/// TTY, or into compact periodic status lines in the non-TTY human mode
/// (owner decision of 2026-12-04: background runs get a live log); `--json`
/// runs install no sink, so stdout stays the machine stream. The wizard
/// renders both phases into its single rewritten progress line.
#[derive(Debug, Clone, Copy)]
pub struct VerifyProgress {
    /// Phase this event belongs to (scan walk or hashing pool).
    pub phase: VerifyPhase,
    /// Processed task count so far (during the scan: files found so far).
    pub files_done: u64,
    /// Total tasks found by the scanner (0 during the scan).
    pub files_total: u64,
    /// Bytes hashed so far (0 during the scan).
    pub bytes_read: u64,
    /// Total task bytes found by the scanner (0 during the scan).
    pub bytes_total: u64,
    /// Seconds elapsed since the pass started.
    pub elapsed_secs: f64,
    /// Measured throughput (bytes/s); 0 during the scan (no bytes claimed).
    pub throughput_bps: f64,
}

/// Backends and knobs for one verify run (see [`VerifyOptions::new`]).
pub struct VerifyOptions<'a> {
    /// Platform adapter: scanning classification, direct IO, sector size.
    pub file_ext: &'a dyn FileExtMeta,
    /// Platform probe: the volume identity the manifest is bound to.
    pub probe: &'a dyn DeviceProbe,
    /// Hashing workers of the dedicated rayon pool — per-file parallelism
    /// (a file's BLAKE3 stream stays inside one worker; one ~4 MiB
    /// direct-read buffer per worker, so RAM ≈ 4 MiB × workers ≈ 32 MiB at
    /// the [`MAX_WORKERS`] cap; verify has no REFRESH-style fixed write
    /// buffer behind the knob). The CLI validates the knob with
    /// [`validate_parallel`] before the pass; the default is
    /// [`DEFAULT_WORKERS`] and [`run_verify`] clamps defensively.
    pub workers: usize,
    /// Progress sink invoked after every processed file; must be `Sync`
    /// (called from rayon workers).
    pub on_progress: Option<&'a (dyn Fn(VerifyProgress) + Sync)>,
    /// Point run over exactly this one file (UX.md: `<path>` = том | каталог
    /// | один файл — a spot check for tests). No tree scan happens: the file
    /// is classified (D4 attribute rules) and hashed alone, `root` must be
    /// its parent directory (the manifest scope — rel path = the file name).
    /// A point run never deletes manifest entries: its scan scope is
    /// narrower than the manifest's. A point run also never touches the pass
    /// store: its scope is one file, there is nothing to continue.
    pub point_file: Option<&'a Path>,
    /// Pass-store participation (owner feature "Продолжить", 2026-12-06).
    /// `None` (the default) is the strict CLI form: an unfinished pass of
    /// this phase REFUSES the run with [`PASS_EXISTS_MSG`] (UX.md §1:
    /// subcommands never ask — the caller must pass `--continue`/`--fresh`);
    /// no unfinished pass → a fresh pass starts. [`PassChoice::Auto`]
    /// continues an unfinished pass silently (instrumental sub-phases);
    /// [`PassChoice::Fresh`] forces a new pass; [`PassChoice::Continue`]
    /// resumes exactly that date (the wizard's «Продолжить»).
    pub pass: Option<PassChoice>,
}

impl<'a> VerifyOptions<'a> {
    /// Defaults: [`DEFAULT_WORKERS`] workers, no progress sink, full-tree
    /// scan of `root`, strict pass-store participation.
    pub fn new(file_ext: &'a dyn FileExtMeta, probe: &'a dyn DeviceProbe) -> Self {
        Self {
            file_ext,
            probe,
            workers: DEFAULT_WORKERS,
            on_progress: None,
            point_file: None,
            pass: None,
        }
    }
}

/// Runs the full verify pass over `root` against the manifest at
/// `manifest_path` (already resolved by the caller: default
/// `<root>/.ssd-guard/manifest.jsonl` or `--manifest <path>`).
///
/// Fatal failures (identity probe, unreadable manifest, unreadable scan
/// root, failed manifest write) return `Err` and map to exit code 1; every
/// per-file problem is a result category instead. Corruption is not an
/// error: [`exit_code_for_result`] maps it to exit code 2.
pub fn run_verify(
    root: &Path,
    manifest_path: &Path,
    options: VerifyOptions<'_>,
) -> Result<VerifyRun, SgError> {
    let VerifyOptions {
        file_ext,
        probe,
        workers,
        on_progress,
        point_file,
        pass,
    } = options;
    let start = Instant::now();

    // Volume identity: binds the manifest to this volume (or detects a
    // foreign one). A failure here is fatal (exit 1).
    let identity = probe.volume_identity(&VolumePath::new(root.to_string_lossy().into_owned()))?;
    let status = manifest::open_manifest(manifest_path, &identity)?;

    let mut warnings = Vec::new();
    let (fresh, foreign) = match &status {
        ManifestStatus::Fresh => (true, false),
        ManifestStatus::Valid { .. } => (false, false),
        ManifestStatus::Foreign { .. } => {
            warnings.push(FOREIGN_MANIFEST_WARNING.to_owned());
            (false, true)
        }
    };
    // The manifest algorithm decides how every file is hashed (D7).
    let algorithm = match &status {
        ManifestStatus::Fresh => Algorithm::Blake3,
        ManifestStatus::Valid { header, .. } | ManifestStatus::Foreign { header, .. } => {
            header.algorithm
        }
    };
    let old_entries: HashMap<&str, &ManifestEntry> = match &status {
        ManifestStatus::Fresh => HashMap::new(),
        ManifestStatus::Valid { entries, .. } | ManifestStatus::Foreign { entries, .. } => {
            entries.iter().map(|e| (e.path.as_str(), e)).collect()
        }
    };

    let sector = file_ext.volume_sector_size(root)? as usize;

    // Pass-store resolution (owner feature "Продолжить", 2026-12-06), done
    // BEFORE the tree walk so a refusal costs nothing: the catalog is the
    // manifest entry list, and an unfinished pass is one whose latest pass
    // date leaves at least one catalog file without any record. A strict
    // call (`pass = None`) refuses when one is found (UX.md §1: subcommands
    // never ask — the CLI must have been given --continue/--fresh); Auto
    // continues it silently (instrumental sub-phases); Fresh starts a new
    // pass with a new date; Continue(date) resumes exactly that pass. Point
    // runs and foreign manifests never touch the store: a point run's scope
    // is one file, and a foreign manifest is never this volume's catalog.
    let pass_mode: Option<(String, PassStart)> = if point_file.is_some() || foreign {
        None
    } else {
        let catalog: Vec<String> = match &status {
            ManifestStatus::Fresh => Vec::new(),
            ManifestStatus::Valid { entries, .. } => {
                entries.iter().map(|e| e.path.clone()).collect()
            }
            ManifestStatus::Foreign { .. } => unreachable!("foreign excluded above"),
        };
        match pass {
            None => match passes::detect_unfinished(root, PassPhase::Verify, &catalog)? {
                Some(_) => return Err(SgError::InvalidArgs(PASS_EXISTS_MSG.to_owned())),
                None => Some((passes::now_stamp(), PassStart::Fresh)),
            },
            Some(PassChoice::Auto) => {
                match passes::detect_unfinished(root, PassPhase::Verify, &catalog)? {
                    Some(found) => Some((found.pass, PassStart::Continue)),
                    None => Some((passes::now_stamp(), PassStart::Fresh)),
                }
            }
            Some(PassChoice::Fresh) => Some((passes::now_stamp(), PassStart::Fresh)),
            Some(PassChoice::Continue(date)) => Some((date, PassStart::Continue)),
        }
    };

    // Point run (UX.md: `<path>` may be one file): no tree scan — build the
    // single task directly. The D4 attribute classification still applies
    // (a file that turned sparse/encrypted/reparse must not be opened); the
    // root-only hidden/system name rules of the scanner do not (the caller
    // named this file explicitly). The rel path is the file's path relative
    // to `root` (the manifest scope — the caller passes the file's parent),
    // with `/` separators like every manifest path.
    let point_rel: Option<String> = match point_file {
        None => None,
        Some(file) => {
            let rel = file.strip_prefix(root).map_err(|_| {
                SgError::InvalidArgs(format!(
                    "point file {} is not inside the scan root {}",
                    file.display(),
                    root.display()
                ))
            })?;
            Some(rel.to_string_lossy().replace('\\', "/"))
        }
    };
    let (tasks, skips, _scan_stats) = if let Some(file) = point_file {
        let rel = point_rel
            .clone()
            .expect("point_rel is Some whenever point_file is");
        let mut stats = ScanStats::default();
        // D4 pre-open classification applies to the point file as well.
        let (attrs, reparse_tag) = file_ext.entry_attrs(file)?;
        if let Some(reason) = file_ext.classify_entry(attrs, reparse_tag) {
            // The symlink integrity check (owner request of 2026-12-04)
            // applies on the point path too — same rule as the scanner.
            let reason = match reason {
                crate::traits::SkipReason::Reparse {
                    tag: 0xA000_0003 | 0xA000_000C,
                } => match file_ext.reparse_target(file) {
                    crate::traits::SymlinkCheck::Target(_) => crate::traits::SkipReason::Reparse {
                        tag: reparse_tag.unwrap_or(0),
                    },
                    crate::traits::SymlinkCheck::Invalid(why) => {
                        crate::traits::SkipReason::BrokenSymlink { reason: why }
                    }
                },
                other => other,
            };
            stats.skipped = 1;
            let skip = scanner::Skipped {
                rel_path: rel,
                reason,
            };
            (Vec::new(), vec![skip], stats)
        } else {
            let meta = std::fs::metadata(file)?;
            stats.files = 1;
            stats.bytes = meta.len();
            let task = FileTask {
                rel_path: rel,
                abs_path: file.to_path_buf(),
                size: meta.len(),
                mtime_unix_nanos: scanner::systemtime_to_unix_nanos(meta.modified()?),
                attrs,
            };
            (vec![task], Vec::new(), stats)
        }
    } else {
        // Scan pass: D4 skip decisions happen here, nothing is opened yet.
        // Live scan progress (owner finding of 2026-12-04: the walk used to
        // be silent for minutes): every surviving file bumps the found
        // counter and fires a Scan-phase event — totals stay 0 (unknown
        // until the walk ends) and no throughput is claimed.
        let tasks = RefCell::new(Vec::new());
        let skips = RefCell::new(Vec::new());
        let scan_seen = Cell::new(0u64);
        let scan_stats = scanner::scan(
            root,
            file_ext,
            |task| {
                let seen = scan_seen.get() + 1;
                scan_seen.set(seen);
                if let Some(sink) = on_progress {
                    sink(VerifyProgress {
                        phase: VerifyPhase::Scan,
                        files_done: seen,
                        files_total: 0,
                        bytes_read: 0,
                        bytes_total: 0,
                        elapsed_secs: start.elapsed().as_secs_f64(),
                        throughput_bps: 0.0,
                    });
                }
                tasks.borrow_mut().push(task);
            },
            |skip| skips.borrow_mut().push(skip),
        )?;
        (tasks.into_inner(), skips.into_inner(), scan_stats)
    };

    // The store opens AFTER the walk succeeded: a fresh start must not
    // destroy the previous pass's records when the scan itself fails.
    let pass_store: Option<PassStore> = match &pass_mode {
        Some((date, start)) => Some(PassStore::open(root, PassPhase::Verify, date, *start)?),
        None => None,
    };
    // Scanner skips of catalog files get a resolution record: they were
    // seen but not read, and a resolution (unlike a stamp) never blocks
    // completion — a file that turned sparse mid-archive is in the skipped
    // tally, not in the way of the pass (owner clarification в). Files
    // outside the catalog are scanner-only skips — every pass sees them the
    // same way, there is nothing to continue for them. A CONTINUATION never
    // clobbers: a file the interrupted sub-run already recorded keeps its
    // record (a `done` stamp means the file WAS read by this pass — a
    // scanner skip of a later sub-run must not lower the processed figure;
    // an old resolution is the reason the file was left for the retry).
    if let Some(store) = &pass_store {
        let already_recorded: std::collections::HashSet<String> = match &pass_mode {
            Some((date, PassStart::Continue)) => passes::pass_state(root, PassPhase::Verify, date)?
                .results
                .into_keys()
                .collect(),
            _ => std::collections::HashSet::new(),
        };
        for skip in &skips {
            if old_entries.contains_key(skip.rel_path.as_str())
                && !already_recorded.contains(&skip.rel_path)
            {
                store.record(&skip.rel_path, &format!("skipped:{}", skip.reason.code()))?;
            }
        }
    }
    // Continuation filter: stamped files of this pass date are skipped (the
    // date X of the interrupted pass is reused); everything else — including
    // files added since the pass started — is read now. Resolutions are
    // retried (a locked file may have been released since).
    let done_stamps: std::collections::HashSet<String> = match &pass_mode {
        Some((date, PassStart::Continue)) => passes::stamped_paths(root, PassPhase::Verify, date)?,
        _ => std::collections::HashSet::new(),
    };
    let pending: Vec<&FileTask> = tasks
        .iter()
        .filter(|task| !done_stamps.contains(&task.rel_path))
        .collect();

    // Hashing pool: `--parallel` workers (default 4, validated 1..8 by the
    // CLI, clamped defensively here); deterministic result order comes from
    // the post-collection sort, never from worker completion order. The
    // progress totals count PENDING files only (a continuation reports the
    // work that is actually left).
    let workers = workers.clamp(1, MAX_WORKERS);
    let pending_bytes: u64 = pending.iter().map(|task| task.size).sum();
    let progress = ProgressState::new(start, pending.len() as u64, pending_bytes);
    // The store's record failure is fatal to the pass (the same discipline
    // the old resume journal had): losing stamps silently would silently
    // lose the continuation progress.
    let results: Result<Vec<(VerifyFileResult, Option<ManifestEntry>, u64)>, SgError> = if pending
        .is_empty()
    {
        Ok(Vec::new())
    } else {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(workers)
            .build()
            .map_err(|err| SgError::Other(format!("hashing pool: {err}")))?;
        pool.install(|| {
            pending
                .par_iter()
                .map(|task| {
                    let entry = old_entries.get(task.rel_path.as_str()).copied();
                    let outcome = process_task(file_ext, task, sector, algorithm, entry);
                    // The stamp lands IMMEDIATELY after the file is
                    // processed (owner requirement 3): an interruption
                    // loses at most the current file, never the whole
                    // progress.
                    if let Some(store) = &pass_store {
                        store.record(&task.rel_path, &verify_record_code(&outcome.0.category))?;
                    }
                    progress.tick(on_progress, outcome.2);
                    Ok(outcome)
                })
                .collect()
        })
    };
    let results = results?;

    let mut files: Vec<VerifyFileResult> = Vec::with_capacity(results.len() + skips.len());
    let mut updated: Vec<ManifestEntry> = Vec::new();
    let mut bytes_read: u64 = 0;
    for (file, update, bytes) in results {
        files.push(file);
        if let Some(entry) = update {
            updated.push(entry);
        }
        bytes_read += bytes;
    }
    for skip in &skips {
        files.push(VerifyFileResult {
            rel_path: skip.rel_path.clone(),
            category: VerifyCategory::Skipped(skip.reason.clone()),
            size: 0,
            hash: None,
        });
    }
    files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));

    // Deleted files (owner decision of 2026-12-03): manifest entries whose
    // paths were not seen this pass point to files that no longer exist —
    // they are removed so the manifest stays a snapshot of the current
    // state. "Seen" is the SCANNER's view (tasks + skips), not the hashed
    // results: a continuation's stamp-skipped files exist on disk (they
    // were read by the earlier sub-run of the same pass) and must keep
    // their entries — only files that vanished from the tree are pruned.
    // Locked/skipped files exist on disk (they are in `files`), so their
    // entries survive. A point run never deletes: its only in-scope path is
    // the point file itself, and that file was seen. A fresh manifest has
    // no old entries; a foreign manifest is never rewritten.
    let mut seen: HashSet<&str> = tasks.iter().map(|t| t.rel_path.as_str()).collect();
    for skip in &skips {
        seen.insert(skip.rel_path.as_str());
    }
    let deleted: Vec<String> = if fresh || foreign {
        Vec::new()
    } else {
        old_entries
            .keys()
            .copied()
            .filter(|path| {
                !seen.contains(*path) && deleted_entry_in_scope(point_rel.as_deref(), path)
            })
            .map(str::to_owned)
            .collect()
    };

    let mut stats = VerifyStats {
        bytes_read,
        deleted: deleted.len() as u64,
        ..VerifyStats::default()
    };
    for file in &files {
        stats.total += 1;
        match file.category {
            VerifyCategory::Matched => stats.matched += 1,
            VerifyCategory::New => stats.new += 1,
            VerifyCategory::Changed => stats.changed += 1,
            VerifyCategory::Corrupted => stats.corrupted += 1,
            VerifyCategory::Locked => stats.locked += 1,
            VerifyCategory::Skipped(_) => stats.skipped += 1,
        }
    }
    stats.duration = start.elapsed();
    stats.throughput_bps = bytes_per_second(stats.bytes_read, stats.duration);

    // Pass coverage facts (owner requirement 5): computed against the
    // manifest state this pass leaves behind (updates merged, deleted
    // entries gone) — the verdict and the wizard report "проход от <дата>,
    // N из M файлов" from them.
    let pass_facts_value: Option<PassFacts> = match (&pass_store, &status) {
        (Some(store), ManifestStatus::Fresh) => {
            let catalog: Vec<String> = updated.iter().map(|e| e.path.clone()).collect();
            Some(passes::pass_facts(
                &passes::pass_state(root, PassPhase::Verify, store.pass_date())?,
                &catalog,
            ))
        }
        (Some(store), ManifestStatus::Valid { entries, .. }) => {
            let removed: HashSet<&str> = deleted.iter().map(String::as_str).collect();
            let mut seen: HashSet<&str> = HashSet::new();
            let mut catalog: Vec<String> = Vec::new();
            for entry in entries {
                if !removed.contains(entry.path.as_str()) && seen.insert(entry.path.as_str()) {
                    catalog.push(entry.path.clone());
                }
            }
            for entry in &updated {
                if seen.insert(entry.path.as_str()) {
                    catalog.push(entry.path.clone());
                }
            }
            Some(passes::pass_facts(
                &passes::pass_state(root, PassPhase::Verify, store.pass_date())?,
                &catalog,
            ))
        }
        _ => None,
    };

    // Manifest finalization — only after a successful pass, and never for a
    // foreign manifest (used for comparison only).
    if !foreign {
        // The header stamp means "a completed verify pass". A store-backed
        // pass stamps the PASS date (fixed once at start, owner requirement
        // 2) and only when every catalog file carries a record — an
        // incomplete pass stays unstamped so the next run can detect and
        // continue it. A point run (no store) keeps the legacy wall-clock
        // stamp: it does not participate in pass coverage.
        let stamp: Option<String> = match &pass_facts_value {
            Some(facts) if facts.complete => Some(facts.date.clone()),
            Some(_) => None,
            None => Some(jiff::Timestamp::now().to_string()),
        };
        match status {
            ManifestStatus::Fresh => {
                // The baseline always lands on disk (even 0 entries — the
                // manual e2e relies on "verify creates the manifest"). All
                // hashed files were New this pass.
                let mut header = ManifestHeader::new(identity.clone(), algorithm);
                if let Some(stamp) = stamp {
                    header.last_verified = Some(stamp);
                }
                updated.sort_unstable_by(|a, b| a.path.cmp(&b.path));
                manifest::write_manifest_file(manifest_path, &header, &updated)?;
            }
            ManifestStatus::Valid { header, entries } => {
                if updated.is_empty() && deleted.is_empty() {
                    if let Some(stamp) = stamp {
                        let parsed: jiff::Timestamp = stamp.parse().expect("pass date is RFC3339");
                        manifest::mark_verified(manifest_path, parsed)?;
                    }
                } else {
                    let mut header = header;
                    if let Some(stamp) = stamp {
                        header.last_verified = Some(stamp);
                    }
                    let mut merged = merge_entries(entries, updated);
                    if !deleted.is_empty() {
                        let removed: HashSet<&str> = deleted.iter().map(String::as_str).collect();
                        merged.retain(|entry| !removed.contains(entry.path.as_str()));
                    }
                    manifest::write_manifest_file(manifest_path, &header, &merged)?;
                }
            }
            ManifestStatus::Foreign { .. } => unreachable!("foreign handled by the flag above"),
        }
    }

    Ok(VerifyRun {
        root: root.to_path_buf(),
        identity: Some(identity),
        fresh,
        foreign,
        result: VerifyResult {
            files,
            stats,
            warnings,
        },
        pass: pass_facts_value,
    })
}

/// Pass-store record code of a verify outcome (owner feature of 2026-12-06):
/// every hashed category stamps `done` — the file WAS read, including
/// Corrupted (owner clarification в); Locked and IO-error files get a
/// resolution so they never block pass completion (a continuation retries
/// them cheaply — the lock may have been released since).
fn verify_record_code(category: &VerifyCategory) -> String {
    match category {
        VerifyCategory::Matched
        | VerifyCategory::New
        | VerifyCategory::Changed
        | VerifyCategory::Corrupted => RESULT_DONE.to_owned(),
        VerifyCategory::Locked => "locked".to_owned(),
        VerifyCategory::Skipped(reason) => format!("skipped:{}", reason.code()),
    }
}

/// Process one scanned file: stream-hash it through direct IO and classify
/// against the manifest entry (if any). Returns the per-file result, the
/// manifest update (if the entry must be created/replaced) and the bytes
/// actually read.
fn process_task(
    file_ext: &dyn FileExtMeta,
    task: &FileTask,
    sector: usize,
    algorithm: Algorithm,
    entry: Option<&ManifestEntry>,
) -> (VerifyFileResult, Option<ManifestEntry>, u64) {
    let make_result = |category, hash| VerifyFileResult {
        rel_path: task.rel_path.clone(),
        category,
        size: task.size,
        hash,
    };
    match stream_hash(file_ext, task, sector, algorithm) {
        Err(SgError::Locked) => (make_result(VerifyCategory::Locked, None), None, 0),
        Err(err) => (
            make_result(
                VerifyCategory::Skipped(SkipReason::Other(err.to_string())),
                None,
            ),
            None,
            0,
        ),
        Ok((bytes_read, hash)) => {
            let (category, update) = classify_against_entry(
                entry,
                &task.rel_path,
                task.size,
                task.mtime_unix_nanos,
                &hash,
            );
            (make_result(category, Some(hash)), update, bytes_read)
        }
    }
}

/// Streams the file through direct IO (D2) with a sector-aligned buffer and
/// feeds every chunk into the manifest algorithm's hasher. Returns the bytes
/// read and the hex digest. A sharing violation surfaces as
/// [`SgError::Locked`] from `open_direct`.
fn stream_hash(
    file_ext: &dyn FileExtMeta,
    task: &FileTask,
    sector: usize,
    algorithm: Algorithm,
) -> Result<(u64, String), SgError> {
    let mut file: DirectFile = file_ext.open_direct(&task.abs_path, false)?;
    let mut buf = AlignedBuf::new(hash_buffer_len(task.size, sector), sector)?;
    let mut hasher = manifest::hasher(algorithm);
    let mut total: u64 = 0;
    let mut offset: u64 = 0;
    loop {
        let read = file_ext.direct_read(&file, offset, &mut buf)?;
        if read == 0 {
            // EOF: the backend maps ERROR_HANDLE_EOF to a zero-byte read.
            break;
        }
        hasher.update(&buf[..read]);
        total += read as u64;
        offset += read as u64;
        if read < buf.len() {
            // Short read = EOF (REFRESH.md §4).
            break;
        }
    }
    file.close()?;
    Ok((total, hasher.finalize_hex()))
}

/// Buffer length for hashing one file: the sector-rounded file size, capped
/// at ~4 MiB (and never below one sector).
fn hash_buffer_len(size: u64, sector: usize) -> usize {
    let sector = sector.max(1);
    let max_chunks = (HASH_BUFFER_BYTES / sector).max(1);
    let needed = (size.div_ceil(sector as u64) as usize).max(1);
    max_chunks.min(needed).saturating_mul(sector)
}

/// Pure manifest-vs-task diff decision once the file has been hashed:
/// category + the manifest entry replacement (if any). See the module docs
/// for the rule table (D5: a corrupted entry is never rewritten).
fn classify_against_entry(
    entry: Option<&ManifestEntry>,
    rel_path: &str,
    size: u64,
    mtime_unix_nanos: i128,
    hash: &str,
) -> (VerifyCategory, Option<ManifestEntry>) {
    let baseline = || ManifestEntry {
        path: rel_path.to_owned(),
        size,
        mtime_unix_nanos,
        hash: hash.to_owned(),
    };
    match entry {
        None => (VerifyCategory::New, Some(baseline())),
        Some(old) => {
            if old.hash == hash {
                if old.size == size && old.mtime_unix_nanos == mtime_unix_nanos {
                    // Intact file: nothing to update.
                    (VerifyCategory::Matched, None)
                } else {
                    // Same content, drifted metadata (touched/rewritten):
                    // keep the hash, refresh size/mtime in the entry.
                    (
                        VerifyCategory::Changed,
                        Some(ManifestEntry {
                            path: old.path.clone(),
                            size,
                            mtime_unix_nanos,
                            hash: old.hash.clone(),
                        }),
                    )
                }
            } else if old.size == size {
                // Same declared size, different content: bit rot (D5). The
                // manifest entry stays untouched.
                (VerifyCategory::Corrupted, None)
            } else {
                // The size differs too: an edited file, not corruption
                // (ARCHITECTURE.md verify.rs).
                (VerifyCategory::Changed, Some(baseline()))
            }
        }
    }
}

/// Scope test for the deleted-entry cleanup (owner decision of 2026-12-03):
/// a full-tree pass covers every manifest path; a point run covers exactly
/// its own rel path (anything else the manifest knows is outside the scan
/// scope, so absence from the pass proves nothing).
fn deleted_entry_in_scope(point_rel: Option<&str>, path: &str) -> bool {
    match point_rel {
        Some(point) => path == point,
        None => true,
    }
}

/// Merges manifest updates into the old entries: `New`/`Changed` replace by
/// path; `Matched`/`Corrupted`/`Locked`/`Skipped` keep their old lines.
/// Entries of deleted files are removed by the caller (the `deleted` list of
/// [`run_verify`]) — this function itself keeps every unmatched old line.
/// Output is sorted by path (deterministic).
fn merge_entries(old: Vec<ManifestEntry>, updates: Vec<ManifestEntry>) -> Vec<ManifestEntry> {
    let mut by_path: HashMap<String, ManifestEntry> =
        old.into_iter().map(|e| (e.path.clone(), e)).collect();
    for entry in updates {
        by_path.insert(entry.path.clone(), entry);
    }
    let mut merged: Vec<ManifestEntry> = by_path.into_values().collect();
    merged.sort_unstable_by(|a, b| a.path.cmp(&b.path));
    merged
}

/// Exit code for a completed verify pass (UX.md §3): corruption → 2, plain
/// success (including locked/skipped files) → 0. Fatal errors take the `Err`
/// path of [`run_verify`] instead.
pub fn exit_code_for_result(result: &VerifyResult) -> ExitCode {
    if result.stats.corrupted > 0 {
        ExitCode::CorruptedFound
    } else {
        ExitCode::Success
    }
}

/// Builds the machine-contract `result` payload for the `verify` envelope
/// (UX.md §4; pinned by the golden test): root, identity, fresh/foreign
/// flags, stats (duration in seconds, throughput in MB/s, `deleted` = the
/// manifest entries removed this pass) and the corrupted / locked / skipped
/// lists (`new`/`changed` only appear as counters).
pub fn build_result_json(run: &VerifyRun) -> serde_json::Value {
    let stats = &run.result.stats;
    let mut corrupted = Vec::new();
    let mut locked = Vec::new();
    let mut skipped = Vec::new();
    for file in &run.result.files {
        match &file.category {
            VerifyCategory::Corrupted => {
                corrupted.push(serde_json::Value::from(file.rel_path.clone()))
            }
            VerifyCategory::Locked => locked.push(serde_json::Value::from(file.rel_path.clone())),
            VerifyCategory::Skipped(reason) => skipped.push(serde_json::json!({
                "path": file.rel_path,
                "reason": reason.code(),
            })),
            _ => {}
        }
    }
    let identity =
        serde_json::to_value(run.identity.as_ref()).expect("DiskIdentity cannot fail to serialize");
    serde_json::json!({
        "root": run.root.display().to_string(),
        "identity": identity,
        "fresh": run.fresh,
        "foreign": run.foreign,
        "stats": {
            "total": stats.total,
            "matched": stats.matched,
            "new": stats.new,
            "changed": stats.changed,
            "corrupted": stats.corrupted,
            "locked": stats.locked,
            "skipped": stats.skipped,
            "deleted": stats.deleted,
            "bytes_read": stats.bytes_read,
            "duration_s": stats.duration.as_secs_f64(),
            "throughput_mbps": stats.throughput_bps / 1_000_000.0,
        },
        "corrupted": corrupted,
        "locked": locked,
        "skipped": skipped,
    })
}

/// Human-readable summary (EN; the language question is tracked in
/// STATUS.md until the wizard step). Counts, volume + timing, corrupted
/// paths; warnings are printed by the caller on stderr.
pub fn render_summary(run: &VerifyRun) -> String {
    let stats = &run.result.stats;
    let mut lines = Vec::new();
    let manifest_note = if run.fresh {
        "manifest created (fresh baseline)"
    } else if run.foreign {
        "manifest belongs to another volume — not updated"
    } else {
        "manifest updated"
    };
    lines.push(format!("Verify {}: {}", run.root.display(), manifest_note));
    lines.push(format!(
        "Files: {} total: {} matched, {} new, {} changed, {} corrupted, {} locked, {} skipped",
        stats.total,
        stats.matched,
        stats.new,
        stats.changed,
        stats.corrupted,
        stats.locked,
        stats.skipped
    ));
    if stats.deleted > 0 {
        lines.push(format!(
            "Removed from manifest (files no longer exist): {}",
            stats.deleted
        ));
    }
    lines.push(format!(
        "Read {} in {} ({})",
        format_bytes(stats.bytes_read),
        format_seconds(stats.duration),
        format_rate(stats.throughput_bps)
    ));
    let corrupted: Vec<&str> = run
        .result
        .files
        .iter()
        .filter(|f| f.category == VerifyCategory::Corrupted)
        .map(|f| f.rel_path.as_str())
        .collect();
    if !corrupted.is_empty() {
        lines.push(format!("Corrupted ({}):", corrupted.len()));
        for path in corrupted {
            lines.push(format!("  {path}"));
        }
    }
    lines.join("\n")
}

/// Shared progress counters between the rayon workers and the caller's sink.
struct ProgressState {
    files_done: AtomicU64,
    bytes_read: AtomicU64,
    files_total: u64,
    bytes_total: u64,
    start: Instant,
}

impl ProgressState {
    fn new(start: Instant, files_total: u64, bytes_total: u64) -> Self {
        Self {
            files_done: AtomicU64::new(0),
            bytes_read: AtomicU64::new(0),
            files_total,
            bytes_total,
            start,
        }
    }

    /// Records one processed task (locked/skipped tasks tick files only) and
    /// fires the sink when one is installed.
    fn tick(&self, sink: Option<&(dyn Fn(VerifyProgress) + Sync)>, bytes_delta: u64) {
        let files_done = self.files_done.fetch_add(1, Ordering::Relaxed) + 1;
        let bytes_read = self.bytes_read.fetch_add(bytes_delta, Ordering::Relaxed) + bytes_delta;
        if let Some(sink) = sink {
            let elapsed = self.start.elapsed();
            sink(VerifyProgress {
                phase: VerifyPhase::Hash,
                files_done,
                files_total: self.files_total,
                bytes_read,
                bytes_total: self.bytes_total,
                elapsed_secs: elapsed.as_secs_f64(),
                throughput_bps: bytes_per_second(bytes_read, elapsed),
            });
        }
    }
}

fn bytes_per_second(bytes: u64, elapsed: Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 {
        bytes as f64 / secs
    } else {
        0.0
    }
}

/// Decimal byte sizes for the human summary ("412 B", "12.5 MB", "1.30 GB").
fn format_bytes(bytes: u64) -> String {
    const KB: f64 = 1_000.0;
    const MB: f64 = 1_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    let b = bytes as f64;
    if b < KB {
        format!("{bytes} B")
    } else if b < MB {
        format!("{:.1} kB", b / KB)
    } else if b < GB {
        format!("{:.1} MB", b / MB)
    } else {
        format!("{:.2} GB", b / GB)
    }
}

fn format_seconds(duration: Duration) -> String {
    let secs = duration.as_secs_f64();
    if secs < 1.0 {
        format!("{secs:.2}s")
    } else if secs < 60.0 {
        format!("{secs:.1}s")
    } else {
        format!("{}m {:.0}s", (secs / 60.0) as u64, secs % 60.0)
    }
}

fn format_rate(bps: f64) -> String {
    format!("{}/s", format_bytes(bps as u64))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{read_manifest, MANIFEST_DIR_NAME, MANIFEST_FILE_NAME};
    use crate::traits::RawFileHandle;
    use std::fs;
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    // ---- mocks ------------------------------------------------------------

    /// Platform adapter mock: content reads go through std::fs (so the
    /// streaming loop is exercised on real files), while skip decisions and
    /// open failures come from in-memory tables keyed by file name.
    struct MockExt {
        /// Lowercase file NAME → (attrs, reparse tag) handed to
        /// `classify_entry` (mirrors the real sg-win data flow).
        attrs: HashMap<String, (u32, Option<u32>)>,
        /// File names whose `open_direct` fails with a sharing violation.
        locked_names: Vec<String>,
        /// File names whose `open_direct` fails with a plain IO error.
        io_error_names: Vec<String>,
        /// Live handles → paths (content served via std::fs on read).
        handles: Mutex<HashMap<u64, PathBuf>>,
        next_handle: AtomicU64,
        /// Total `open_direct` calls (the continuation probe: stamped files
        /// must never be opened again).
        opens: AtomicU64,
        /// The kill gate of the crash emulation (see [`KillGate`]); `None`
        /// in every test that does not emulate a kill.
        gate: Option<KillGate>,
    }

    /// The crash emulation: the first two `open_direct` calls proceed; any
    /// further open SPINS until the progress callback has reported two
    /// completed records, then panics — the pass dies with exactly two
    /// flushed stamps, like a kill after the second file (rayon runs the
    /// caller thread too, so a plain callback panic is not enough: the
    /// third file could still complete while the panic unwinds).
    struct KillGate {
        opens: AtomicU64,
        records: Arc<AtomicU64>,
    }

    impl MockExt {
        fn new() -> Self {
            Self {
                attrs: HashMap::new(),
                locked_names: Vec::new(),
                io_error_names: Vec::new(),
                handles: Mutex::new(HashMap::new()),
                next_handle: AtomicU64::new(1),
                opens: AtomicU64::new(0),
                gate: None,
            }
        }

        /// Arms the kill gate on the shared counter the progress callback
        /// bumps after every recorded file.
        fn with_kill_gate(self, records: Arc<AtomicU64>) -> Self {
            Self {
                gate: Some(KillGate {
                    opens: AtomicU64::new(0),
                    records,
                }),
                ..self
            }
        }

        fn opens(&self) -> u64 {
            self.opens.load(Ordering::Relaxed)
        }

        fn with_attrs(mut self, name: &str, attrs: u32, tag: Option<u32>) -> Self {
            self.attrs.insert(name.to_lowercase(), (attrs, tag));
            self
        }

        fn with_locked(mut self, name: &str) -> Self {
            self.locked_names.push(name.to_lowercase());
            self
        }

        fn with_io_error(mut self, name: &str) -> Self {
            self.io_error_names.push(name.to_lowercase());
            self
        }

        fn file_name(path: &Path) -> String {
            path.file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default()
        }
    }

    /// The D4 priority order of the real sg-win implementation (same helper
    /// as the scanner tests).
    fn classify_like_sg_win(attrs: u32, tag: Option<u32>) -> Option<SkipReason> {
        if let Some(tag) = tag {
            return Some(if tag & 0xF000_0000 == 0x9000_0000 {
                SkipReason::CloudPlaceholder
            } else {
                SkipReason::Reparse { tag }
            });
        }
        if attrs & 0x0040_0000 != 0 || attrs & 0x0004_0000 != 0 {
            return Some(SkipReason::CloudPlaceholder);
        }
        if attrs & 0x0000_0200 != 0 {
            return Some(SkipReason::Sparse);
        }
        if attrs & 0x0000_4000 != 0 {
            return Some(SkipReason::Encrypted);
        }
        None
    }

    fn mock_close(_: RawFileHandle) -> bool {
        true
    }

    impl FileExtMeta for MockExt {
        fn snapshot_basic(&self, _h: &RawFileHandle) -> Result<crate::traits::BasicInfo, SgError> {
            Err(SgError::Other("not used by verify tests".to_owned()))
        }

        fn restore_basic(
            &self,
            _h: &RawFileHandle,
            _b: &crate::traits::BasicInfo,
        ) -> Result<(), SgError> {
            Err(SgError::Other("not used by verify tests".to_owned()))
        }

        fn classify_entry(&self, attrs: u32, tag: Option<u32>) -> Option<SkipReason> {
            classify_like_sg_win(attrs, tag)
        }

        fn reparse_target(&self, _path: &Path) -> crate::traits::SymlinkCheck {
            crate::traits::SymlinkCheck::Target("target".to_owned())
        }

        fn entry_attrs(&self, path: &Path) -> Result<(u32, Option<u32>), SgError> {
            let name = Self::file_name(path);
            Ok(self.attrs.get(&name).copied().unwrap_or((0, None)))
        }

        fn open_direct(&self, path: &Path, _write: bool) -> Result<DirectFile, SgError> {
            let name = Self::file_name(path);
            if self.locked_names.contains(&name) {
                return Err(SgError::Locked);
            }
            if self.io_error_names.contains(&name) {
                return Err(SgError::Other("mock io failure".to_owned()));
            }
            if let Some(gate) = &self.gate {
                if gate.opens.fetch_add(1, Ordering::SeqCst) + 1 > 2 {
                    // Wait for the two in-flight files to be recorded (the
                    // stamps flushed), then kill the pass.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while gate.records.load(Ordering::SeqCst) < 2 && Instant::now() < deadline {
                        std::thread::yield_now();
                    }
                    panic!("simulated kill after two flushed records (gate)");
                }
            }
            self.opens.fetch_add(1, Ordering::Relaxed);
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles
                .lock()
                .expect("handle map")
                .insert(id, path.to_path_buf());
            Ok(DirectFile::new(RawFileHandle(id as i64), false, mock_close))
        }

        fn direct_read(
            &self,
            file: &DirectFile,
            offset: u64,
            buf: &mut AlignedBuf,
        ) -> Result<usize, SgError> {
            let path = self
                .handles
                .lock()
                .expect("handle map")
                .get(&(file.handle().0 as u64))
                .cloned()
                .expect("open handle");
            let content = fs::read(&path).expect("mock content read");
            let start = offset as usize;
            if start >= content.len() {
                return Ok(0);
            }
            let n = content.len().saturating_sub(start).min(buf.len());
            buf[..n].copy_from_slice(&content[start..start + n]);
            Ok(n)
        }

        fn direct_write(
            &self,
            _file: &DirectFile,
            _offset: u64,
            _buf: &AlignedBuf,
        ) -> Result<(), SgError> {
            Err(SgError::Other("not used by verify tests".to_owned()))
        }

        fn flush_direct(&self, _file: &DirectFile) -> Result<(), SgError> {
            Err(SgError::Other("not used by verify tests".to_owned()))
        }

        fn open_tail_write(&self, _path: &Path) -> Result<crate::traits::TailFile, SgError> {
            Err(SgError::Other("not used by verify tests".to_owned()))
        }

        fn volume_sector_size(&self, _root: &Path) -> Result<u32, SgError> {
            Ok(512)
        }
    }

    struct MockProbe(DiskIdentity);

    impl DeviceProbe for MockProbe {
        fn list_devices(&self) -> Result<Vec<crate::traits::DeviceInfo>, SgError> {
            Ok(Vec::new())
        }

        fn volume_identity(&self, _volume: &VolumePath) -> Result<DiskIdentity, SgError> {
            Ok(self.0.clone())
        }
    }

    // ---- helpers ----------------------------------------------------------

    const SERIAL: &str = "A1B2C3D4";

    fn identity(serial: &str) -> DiskIdentity {
        DiskIdentity {
            serial: serial.to_owned(),
            size_bytes: Some(1_000_000),
            label: Some("TESTVOL".to_owned()),
        }
    }

    fn touch(root: &Path, rel: &str, content: &[u8]) -> PathBuf {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().expect("rel has a parent")).expect("mkdirs");
        fs::write(&path, content).expect("write fixture");
        path
    }

    fn run_verify_mock(root: &Path, manifest: &Path, ext: &MockExt) -> VerifyRun {
        let probe = MockProbe(identity(SERIAL));
        run_verify(root, manifest, VerifyOptions::new(ext, &probe))
            .expect("verify run must succeed")
    }

    fn category_codes(run: &VerifyRun) -> Vec<(String, &'static str)> {
        run.result
            .files
            .iter()
            .map(|f| (f.rel_path.clone(), f.category.code()))
            .collect()
    }

    fn manifest_entries(manifest_path: &Path) -> Vec<ManifestEntry> {
        read_manifest(manifest_path).expect("manifest readable").1
    }

    fn manifest_path(root: &Path) -> PathBuf {
        root.join(MANIFEST_DIR_NAME).join(MANIFEST_FILE_NAME)
    }

    /// Builds the standard fixture tree: plain file, nested file, unicode
    /// path, empty file. Returns the root.
    fn fixture_tree() -> TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        touch(root, "docs/notes.txt", b"hello");
        touch(root, "фото/закат.jpg", &[1, 2, 3, 4, 5]);
        touch(root, "big.bin", &[0xA5; 5000]);
        touch(root, "empty.bin", b"");
        dir
    }

    // ---- scenario tests ---------------------------------------------------

    #[test]
    fn fresh_baseline_then_all_matched_with_unicode_and_empty_files() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();

        // Pass 1: fresh baseline — every file is New and lands in the
        // manifest, including the unicode path and the empty file.
        let first = run_verify_mock(root, &manifest_path(root), &ext);
        assert!(first.fresh);
        assert!(!first.foreign);
        assert_eq!(first.result.stats.total, 4);
        assert_eq!(first.result.stats.new, 4);
        assert_eq!(first.result.stats.matched, 0);
        assert_eq!(first.result.stats.bytes_read, 5000 + 5 + 5); // empty reads 0
        assert!(first.identity.is_some());
        assert!(first.result.warnings.is_empty());

        let path = manifest_path(root);
        assert!(path.is_file(), "manifest must exist after a fresh pass");
        let entries = manifest_entries(&path);
        assert_eq!(entries.len(), 4);
        let mut names: Vec<&str> = entries.iter().map(|e| e.path.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["big.bin", "docs/notes.txt", "empty.bin", "фото/закат.jpg"]
        );
        let empty = entries.iter().find(|e| e.path == "empty.bin").unwrap();
        assert_eq!(empty.size, 0);
        // BLAKE3 of the empty string (D7 pinned vector).
        assert_eq!(
            empty.hash,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );

        // Pass 2: everything matched, entries byte-stable (only the header
        // last_verified stamp moves). The now-existing `.ssd-guard` manifest
        // directory is reported once as a scanner skip, hence total 5.
        let second = run_verify_mock(root, &manifest_path(root), &ext);
        assert!(!second.fresh);
        assert_eq!(second.result.stats.total, 5);
        assert_eq!(second.result.stats.matched, 4);
        assert_eq!(second.result.stats.skipped, 1);
        assert_eq!(second.result.stats.new, 0);
        assert_eq!(exit_code_for_result(&second.result), ExitCode::Success);
        let entries2 = manifest_entries(&path);
        assert_eq!(entries, entries2, "matched pass must not alter entries");
    }

    #[test]
    fn corrupted_byte_is_detected_exits_2_and_never_rewrites_the_entry() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);

        // Corrupt one byte, same size (bit rot emulation via std::fs).
        let notes = root.join("docs/notes.txt");
        fs::write(&notes, b"jello").expect("corrupt");

        let second = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(second.result.stats.corrupted, 1);
        assert_eq!(
            exit_code_for_result(&second.result),
            ExitCode::CorruptedFound
        );
        let codes = category_codes(&second);
        assert!(codes.contains(&("docs/notes.txt".to_owned(), "corrupted")));

        // D5: the corrupted entry keeps its old hash in the manifest.
        let entries = manifest_entries(&manifest_path(root));
        let entry = entries.iter().find(|e| e.path == "docs/notes.txt").unwrap();
        assert_eq!(entry.size, 5);

        // Restore the content AND the mtime → the file is Matched again and
        // the exit code returns to 0. The mtime comes from the (still old)
        // manifest entry, so size+mtime match and the hash matches.
        let original_mtime = {
            let nanos = entries
                .iter()
                .find(|e| e.path == "docs/notes.txt")
                .unwrap()
                .mtime_unix_nanos;
            let secs = nanos.div_euclid(1_000_000_000) as i64;
            let sub = nanos.rem_euclid(1_000_000_000) as u32;
            std::time::UNIX_EPOCH + Duration::new(secs as u64, sub)
        };
        fs::write(&notes, b"hello").expect("restore");
        let f = fs::OpenOptions::new()
            .write(true)
            .open(&notes)
            .expect("open");
        f.set_modified(original_mtime).expect("set mtime");

        let third = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(third.result.stats.matched, 4);
        assert_eq!(third.result.stats.corrupted, 0);
        assert_eq!(exit_code_for_result(&third.result), ExitCode::Success);
    }

    #[test]
    fn new_file_is_added_to_the_manifest() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);

        touch(root, "extra/new.bin", b"fresh data");
        let second = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(second.result.stats.new, 1);
        assert_eq!(second.result.stats.matched, 4);
        let codes = category_codes(&second);
        assert!(codes.contains(&("extra/new.bin".to_owned(), "new")));

        let entries = manifest_entries(&manifest_path(root));
        assert_eq!(entries.len(), 5);
        let entry = entries.iter().find(|e| e.path == "extra/new.bin").unwrap();
        assert_eq!(entry.size, 10);
    }

    #[test]
    fn edited_file_with_size_change_is_changed_and_entry_updated() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);

        fs::write(root.join("docs/notes.txt"), b"hello, big world").expect("edit");
        let second = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(second.result.stats.changed, 1);
        assert_eq!(second.result.stats.matched, 3);
        let codes = category_codes(&second);
        assert!(codes.contains(&("docs/notes.txt".to_owned(), "changed")));

        let entries = manifest_entries(&manifest_path(root));
        let entry = entries.iter().find(|e| e.path == "docs/notes.txt").unwrap();
        assert_eq!(entry.size, 16, "manifest entry must carry the new size");
    }

    #[test]
    fn deleted_file_entry_is_removed_and_counted() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(manifest_entries(&manifest_path(root)).len(), 4);

        // A file disappears from the disk: the next full-tree pass removes
        // its manifest entry and reports it as `deleted` (owner decision of
        // 2026-12-03) — without inventing a per-file category.
        fs::remove_file(root.join("big.bin")).expect("delete");
        let second = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(second.result.stats.deleted, 1);
        assert_eq!(second.result.stats.matched, 3);
        assert_eq!(second.result.stats.corrupted, 0);
        // `deleted` is manifest-side cleanup: NOT part of the per-file total.
        assert_eq!(second.result.stats.total, 4); // 3 files + .ssd-guard skip
        assert_eq!(
            second.result.stats.total,
            second.result.stats.matched
                + second.result.stats.new
                + second.result.stats.changed
                + second.result.stats.corrupted
                + second.result.stats.locked
                + second.result.stats.skipped
        );
        let entries = manifest_entries(&manifest_path(root));
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().all(|e| e.path != "big.bin"));
        // A second pass has nothing left to delete.
        let third = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(third.result.stats.deleted, 0);
    }

    #[test]
    fn deleted_entries_and_updates_land_in_one_rewrite() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);

        fs::remove_file(root.join("empty.bin")).expect("delete");
        fs::write(root.join("docs/notes.txt"), b"grown content").expect("edit");
        let second = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(second.result.stats.deleted, 1);
        assert_eq!(second.result.stats.changed, 1);
        let entries = manifest_entries(&manifest_path(root));
        assert_eq!(entries.len(), 3, "4 entries − 1 deleted");
        assert!(entries.iter().all(|e| e.path != "empty.bin"));
        let notes = entries.iter().find(|e| e.path == "docs/notes.txt").unwrap();
        assert_eq!(notes.size, 13);
    }

    #[test]
    fn locked_and_skipped_files_keep_their_manifest_entries() {
        let dir = fixture_tree();
        let root = dir.path();
        let plain_ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &plain_ext);

        // The file exists (locked): its entry must survive the pass, and
        // nothing counts as deleted.
        let locked_ext = MockExt::new().with_locked("notes.txt");
        let second = run_verify_mock(root, &manifest_path(root), &locked_ext);
        assert_eq!(second.result.stats.locked, 1);
        assert_eq!(second.result.stats.deleted, 0);
        let entries = manifest_entries(&manifest_path(root));
        assert_eq!(entries.len(), 4);
        assert!(entries.iter().any(|e| e.path == "docs/notes.txt"));

        // A scanner skip behaves the same way.
        let skip_ext = MockExt::new().with_attrs("empty.bin", 0x0000_0200, None);
        let third = run_verify_mock(root, &manifest_path(root), &skip_ext);
        // 2 skips: empty.bin (sparse) + the `.ssd-guard` manifest directory.
        assert_eq!(third.result.stats.skipped, 2);
        assert_eq!(third.result.stats.deleted, 0);
        assert_eq!(manifest_entries(&manifest_path(root)).len(), 4);
    }

    #[test]
    fn deleted_entry_scope_point_vs_tree() {
        // Full-tree pass: every manifest path is in scope.
        assert!(deleted_entry_in_scope(None, "anything"));
        // Point run: only the point file itself is in scope.
        assert!(deleted_entry_in_scope(Some("a.bin"), "a.bin"));
        assert!(!deleted_entry_in_scope(Some("a.bin"), "dir/a.bin"));
        assert!(!deleted_entry_in_scope(Some("a.bin"), "other.bin"));
    }

    // ---- progress phases (owner finding of 2026-12-04) --------------------

    /// The scan must be VISIBLE: Scan-phase events (one per surviving file,
    /// counters only, totals 0, no claimed rate) come out of the sink before
    /// the Hash-phase events of the hashing pool. A point run performs no
    /// tree scan, so it emits Hash events only.
    #[test]
    fn scan_phase_emits_progress_events_before_hashing() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        let probe = MockProbe(identity(SERIAL));
        let events: Mutex<Vec<VerifyProgress>> = Mutex::new(Vec::new());
        let sink = |p: VerifyProgress| {
            events.lock().expect("events").push(p);
        };
        let mut options = VerifyOptions::new(&ext, &probe);
        options.on_progress = Some(&sink);
        let run = run_verify(root, &manifest_path(root), options).expect("run");
        assert_eq!(run.result.stats.total, 4);

        let events = events.into_inner().expect("events");
        let hash_start = events
            .iter()
            .position(|p| p.phase == VerifyPhase::Hash)
            .expect("hash events present");
        let (scan, hash) = events.split_at(hash_start);

        // Scan: exactly one event per surviving file, totals unknown, no
        // claimed throughput.
        assert_eq!(scan.len(), 4, "one Scan event per surviving file");
        assert!(scan.iter().all(|p| p.phase == VerifyPhase::Scan));
        assert_eq!(scan.last().map(|p| p.files_done), Some(4));
        assert!(scan
            .iter()
            .all(|p| p.files_total == 0 && p.bytes_read == 0 && p.bytes_total == 0));
        assert!(scan.iter().all(|p| p.throughput_bps == 0.0));

        // Hash: totals known, counters reach the scan's numbers (the sink
        // fires from parallel workers, so only the maxima are guaranteed).
        assert!(!hash.is_empty());
        assert!(hash.iter().all(|p| p.phase == VerifyPhase::Hash));
        assert!(hash.iter().all(|p| p.files_total == 4));
        assert_eq!(hash.iter().map(|p| p.files_done).max(), Some(4));
    }

    /// A point run has no tree scan: every progress event is Hash-phase.
    #[test]
    fn point_run_emits_hash_phase_events_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let ext = MockExt::new();
        touch(root, "solo.txt", b"point data");
        touch(root, "sibling.txt", b"not scanned");
        let probe = MockProbe(identity(SERIAL));
        let events: Mutex<Vec<VerifyProgress>> = Mutex::new(Vec::new());
        let sink = |p: VerifyProgress| {
            events.lock().expect("events").push(p);
        };
        let point = root.join("solo.txt");
        let mut options = VerifyOptions::new(&ext, &probe);
        options.point_file = Some(point.as_path());
        options.on_progress = Some(&sink);
        run_verify(root, &manifest_path(root), options).expect("point run");
        let events = events.into_inner().expect("events");
        assert!(!events.is_empty());
        assert!(events.iter().all(|p| p.phase == VerifyPhase::Hash));
    }

    // ---- point run over a single file (UX.md: `<path>` = один файл) -------

    #[test]
    fn point_run_hashes_one_file_and_never_deletes() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);

        // A sibling file that must stay invisible to the point run.
        touch(root, "extra/hidden-from-point.bin", b"not scanned");

        let target = root.join("docs/notes.txt");
        let probe = MockProbe(identity(SERIAL));
        let mut options = VerifyOptions::new(&ext, &probe);
        options.point_file = Some(target.as_path());
        let run = run_verify(root, &manifest_path(root), options).expect("point run");

        assert!(!run.fresh);
        assert_eq!(run.result.stats.matched, 1);
        assert_eq!(run.result.stats.total, 1);
        assert_eq!(run.result.files.len(), 1);
        assert_eq!(run.result.files[0].rel_path, "docs/notes.txt");
        assert!(run.result.files[0].hash.is_some());
        assert_eq!(run.result.stats.deleted, 0);
        // The tree manifest keeps all its entries — the point run's scope is
        // narrower than the manifest's, so nothing may be removed.
        assert_eq!(manifest_entries(&manifest_path(root)).len(), 4);
        // The sibling was not scanned and did not enter the manifest.
        assert!(manifest_entries(&manifest_path(root))
            .iter()
            .all(|e| !e.path.contains("hidden-from-point")));
    }

    #[test]
    fn point_run_creates_a_fresh_manifest_with_one_entry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        let ext = MockExt::new();
        let target = touch(root, "solo.txt", b"point data");
        touch(root, "sibling.txt", b"must not be hashed");

        let probe = MockProbe(identity(SERIAL));
        let mut options = VerifyOptions::new(&ext, &probe);
        options.point_file = Some(target.as_path());
        let run = run_verify(root, &manifest_path(root), options).expect("point run");

        assert!(run.fresh);
        assert_eq!(run.result.stats.new, 1);
        let entries = manifest_entries(&manifest_path(root));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "solo.txt");
        assert_eq!(entries[0].size, 10);
    }

    #[test]
    fn point_run_applies_d4_classification_and_corruption() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);

        // A point file that turned sparse after the baseline: skipped, never
        // opened (D4).
        let sparse_ext = MockExt::new().with_attrs("big.bin", 0x0000_0200, None);
        let probe = MockProbe(identity(SERIAL));
        let mut options = VerifyOptions::new(&sparse_ext, &probe);
        let big = root.join("big.bin");
        options.point_file = Some(big.as_path());
        let run = run_verify(root, &manifest_path(root), options).expect("point run");
        assert_eq!(run.result.stats.skipped, 1);
        assert_eq!(run.result.stats.total, 1);

        // A corrupted point file is reported as corrupted (exit 2).
        let notes = root.join("docs/notes.txt");
        fs::write(&notes, b"jello").expect("corrupt");
        let mut options = VerifyOptions::new(&ext, &probe);
        options.point_file = Some(notes.as_path());
        let run = run_verify(root, &manifest_path(root), options).expect("point run 2");
        assert_eq!(run.result.stats.corrupted, 1);
        assert_eq!(exit_code_for_result(&run.result), ExitCode::CorruptedFound);
        // D5: the entry keeps its old size in the manifest.
        let entries = manifest_entries(&manifest_path(root));
        let entry = entries.iter().find(|e| e.path == "docs/notes.txt").unwrap();
        assert_eq!(entry.size, 5);
    }

    #[test]
    fn metadata_only_change_is_changed_with_same_hash() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);

        let entries_before = manifest_entries(&manifest_path(root));
        let old = entries_before
            .iter()
            .find(|e| e.path == "docs/notes.txt")
            .unwrap()
            .clone();

        // Rewrite the same content: the hash stays, the mtime drifts.
        // Ensure the mtime actually moves (NTFS tick is 100 ns).
        std::thread::sleep(Duration::from_millis(15));
        fs::write(root.join("docs/notes.txt"), b"hello").expect("touch");

        let second = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(second.result.stats.changed, 1, "got {second:?}");

        let entries = manifest_entries(&manifest_path(root));
        let entry = entries.iter().find(|e| e.path == "docs/notes.txt").unwrap();
        assert_eq!(entry.hash, old.hash, "content hash must be preserved");
        assert_ne!(entry.mtime_unix_nanos, old.mtime_unix_nanos);
    }

    #[test]
    fn foreign_manifest_is_used_but_never_rewritten() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();
        run_verify_mock(root, &manifest_path(root), &ext);

        // Tamper the identity serial: the manifest now belongs to "another
        // volume" from the probe's point of view.
        let path = manifest_path(root);
        let before = fs::read(&path).expect("read manifest");
        let text = String::from_utf8(before.clone()).expect("utf8");
        let tampered = text.replacen(SERIAL, "DEADBEEF", 1);
        assert_ne!(text, tampered, "tamper must change the file");
        let tampered_bytes = tampered.into_bytes();
        fs::write(&path, &tampered_bytes).expect("write tampered");

        let second = run_verify_mock(root, &manifest_path(root), &ext);
        assert!(!second.fresh);
        assert!(second.foreign);
        assert!(second
            .result
            .warnings
            .contains(&FOREIGN_MANIFEST_WARNING.to_owned()));
        // Comparison still happens: intact files are Matched, and the pass
        // succeeds.
        assert_eq!(second.result.stats.matched, 4);
        assert_eq!(exit_code_for_result(&second.result), ExitCode::Success);

        // Byte-for-byte: no mark_verified, no rewrite of any kind.
        let after = fs::read(&path).expect("read manifest 2");
        assert_eq!(tampered_bytes, after);
    }

    #[test]
    fn locked_file_is_reported_and_never_enters_the_manifest() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new().with_locked("lockme.bin");
        touch(root, "lockme.bin", b"held by another process");

        let first = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(first.result.stats.locked, 1);
        let codes = category_codes(&first);
        assert!(codes.contains(&("lockme.bin".to_owned(), "locked")));
        assert_eq!(first.result.stats.total, 5);
        assert_eq!(exit_code_for_result(&first.result), ExitCode::Success);

        // No baseline entry for a locked file (no hash was computed).
        let entries = manifest_entries(&manifest_path(root));
        assert_eq!(entries.len(), 4);
        assert!(entries.iter().all(|e| e.path != "lockme.bin"));
    }

    #[test]
    fn open_io_error_is_skipped_with_reason_other() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new().with_io_error("broken.bin");
        touch(root, "broken.bin", b"content");

        let run = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(run.result.stats.skipped, 1);
        let codes = category_codes(&run);
        assert!(codes.contains(&("broken.bin".to_owned(), "skipped")));
        let skipped_file = run
            .result
            .files
            .iter()
            .find(|f| f.rel_path == "broken.bin")
            .unwrap();
        assert_eq!(skipped_file.hash, None);
        let VerifyCategory::Skipped(reason) = &skipped_file.category else {
            panic!("expected Skipped");
        };
        assert_eq!(reason.code(), "other");
    }

    #[test]
    fn scanner_skips_flow_through_and_stay_out_of_the_manifest() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new().with_attrs("sparse.dat", 0x0000_0200, None);
        touch(root, "sparse.dat", b"x");
        touch(root, "$RECYCLE.BIN/junk.bin", b"x");

        let run = run_verify_mock(root, &manifest_path(root), &ext);
        assert_eq!(run.result.stats.skipped, 2);
        // The category code is "skipped" for every exclusion; the stable
        // reason code lives on the SkipReason payload.
        let skipped_files: Vec<(String, String)> = run
            .result
            .files
            .iter()
            .filter_map(|f| match &f.category {
                VerifyCategory::Skipped(reason) => {
                    Some((f.rel_path.clone(), reason.code().to_owned()))
                }
                _ => None,
            })
            .collect();
        assert!(
            skipped_files.contains(&("sparse.dat".to_owned(), "sparse".to_owned())),
            "got {skipped_files:?}"
        );
        assert!(
            skipped_files.contains(&("$RECYCLE.BIN".to_owned(), "system".to_owned())),
            "got {skipped_files:?}"
        );
        assert_eq!(run.result.stats.total, 6); // 4 hashed + 2 skipped

        let entries = manifest_entries(&manifest_path(root));
        assert_eq!(entries.len(), 4);
        assert!(entries.iter().all(|e| !e.path.contains("sparse.dat")));
    }

    #[test]
    fn result_order_is_deterministic_and_sorted_by_rel_path() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        for name in [
            "z.txt",
            "a/deep/inner.dat",
            "m.bin",
            "a/alpha.txt",
            "бета.txt",
        ] {
            touch(root, name, b"x");
        }
        let ext = MockExt::new();

        let first = run_verify_mock(root, &manifest_path(root), &ext);
        let second = run_verify_mock(root, &manifest_path(root), &ext);

        // Only hashed files carry a stable identity across runs (run 2 adds
        // the `.ssd-guard` scanner skip for the manifest directory).
        let first_paths: Vec<&str> = first
            .result
            .files
            .iter()
            .filter(|f| f.hash.is_some())
            .map(|f| f.rel_path.as_str())
            .collect();
        assert_eq!(
            first_paths,
            [
                "a/alpha.txt",
                "a/deep/inner.dat",
                "m.bin",
                "z.txt",
                "бета.txt"
            ]
        );
        let second_paths: Vec<&str> = second
            .result
            .files
            .iter()
            .filter(|f| f.hash.is_some())
            .map(|f| f.rel_path.as_str())
            .collect();
        assert_eq!(
            first_paths, second_paths,
            "order must be stable across runs"
        );
        // The full list is sorted by rel_path in both runs.
        for run in [&first, &second] {
            let paths: Vec<&str> = run
                .result
                .files
                .iter()
                .map(|f| f.rel_path.as_str())
                .collect();
            assert!(
                paths.windows(2).all(|w| w[0] < w[1]),
                "not sorted: {paths:?}"
            );
        }
    }

    #[test]
    fn validate_parallel_bounds_are_strict() {
        // The documented envelope: 1..8, default 4.
        assert_eq!(validate_parallel(1).expect("1 is valid"), 1);
        assert_eq!(validate_parallel(4).expect("4 is valid"), DEFAULT_WORKERS);
        assert_eq!(validate_parallel(MAX_WORKERS).expect("8 is valid"), 8);
        // 0 cannot mean "no workers" and 9 exceeds the cap: the CLI refuses
        // with InvalidArgs instead of silently clamping.
        assert!(matches!(validate_parallel(0), Err(SgError::InvalidArgs(_))));
        assert!(matches!(
            validate_parallel(MAX_WORKERS + 1),
            Err(SgError::InvalidArgs(_))
        ));
    }

    /// The machine payload with the timing stats normalized out (duration
    /// and throughput are the only fields allowed to differ between runs).
    fn deterministic_result_json(run: &VerifyRun) -> String {
        let mut copy = run.clone();
        copy.result.stats.duration = Duration::ZERO;
        copy.result.stats.throughput_bps = 0.0;
        serde_json::to_string(&build_result_json(&copy)).expect("result json")
    }

    #[test]
    fn parallel_one_and_eight_produce_identical_results_and_exit_codes() {
        let dir = fixture_tree();
        let root = dir.path();
        // Anomalies on top of the standard tree: a locked file and a D4
        // scanner skip ride in the mock, corruption and a new file are
        // created below.
        let ext =
            MockExt::new()
                .with_locked("lockme.bin")
                .with_attrs("sparse.dat", 0x0000_0200, None);
        touch(root, "lockme.bin", b"held by another process");
        touch(root, "sparse.dat", b"excluded before open");

        // Baseline: lockme stays locked (no entry), sparse.dat is a skip.
        run_verify_mock(root, &manifest_path(root), &ext);

        // Anomaly set for pass 2: bit rot (same size, different content)
        // and a file the manifest does not know yet.
        fs::write(root.join("docs/notes.txt"), b"jello").expect("corrupt");
        touch(root, "extra/new.bin", b"fresh data");

        // Both passes must observe the identical pre-state: the first pass
        // rewrites the manifest (the new file gets an entry), so the exact
        // baseline bytes are restored in between.
        let manifest = manifest_path(root);
        let baseline_bytes = fs::read(&manifest).expect("read baseline manifest");

        let probe = MockProbe(identity(SERIAL));
        let mut sequential = VerifyOptions::new(&ext, &probe);
        sequential.workers = 1;
        let one = run_verify(root, &manifest, sequential).expect("sequential run");
        assert_eq!(exit_code_for_result(&one.result), ExitCode::CorruptedFound);

        fs::write(&manifest, &baseline_bytes).expect("restore manifest bytes");

        let mut parallel = VerifyOptions::new(&ext, &probe);
        parallel.workers = MAX_WORKERS;
        let eight = run_verify(root, &manifest, parallel).expect("parallel run");

        // (б) Corruption is still found at parallel 8 — exit 2.
        assert_eq!(
            exit_code_for_result(&eight.result),
            ExitCode::CorruptedFound
        );
        assert_eq!(eight.result.stats.corrupted, 1);
        assert!(category_codes(&eight).contains(&("docs/notes.txt".to_owned(), "corrupted")));

        // The fixture exercises every anomaly category in the same pass.
        for run in [&one, &eight] {
            assert_eq!(run.result.stats.corrupted, 1);
            assert_eq!(run.result.stats.locked, 1);
            assert_eq!(run.result.stats.new, 1);
            assert!(run.result.stats.skipped >= 2); // sparse.dat + .ssd-guard
        }

        // (а) Determinism: identical file lists, counters, bytes and a
        // byte-identical machine payload for --parallel 1 and --parallel 8.
        assert_eq!(one.result.files, eight.result.files);
        assert_eq!(one.result.stats.bytes_read, eight.result.stats.bytes_read);
        assert_eq!(
            deterministic_result_json(&one),
            deterministic_result_json(&eight),
            "--json payload must be byte-identical for --parallel 1 and 8"
        );
    }

    #[test]
    fn progress_sink_sees_totals_and_bytes() {
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new();

        let files_seen = std::sync::Arc::new(AtomicU64::new(0));
        let bytes_seen = std::sync::Arc::new(AtomicU64::new(0));
        let sink = {
            let files_seen = files_seen.clone();
            let bytes_seen = bytes_seen.clone();
            move |p: VerifyProgress| {
                files_seen.store(p.files_done, Ordering::Relaxed);
                bytes_seen.store(p.bytes_read, Ordering::Relaxed);
                match p.phase {
                    // Scan events carry no totals yet (the walk is still
                    // discovering files).
                    VerifyPhase::Scan => {
                        assert_eq!(p.files_total, 0);
                        assert_eq!(p.bytes_total, 0);
                    }
                    // Hash events carry the full totals found by the scan.
                    VerifyPhase::Hash => {
                        assert_eq!(p.files_total, 4);
                        assert_eq!(p.bytes_total, 5010);
                    }
                }
            }
        };
        let probe = MockProbe(identity(SERIAL));
        let mut options = VerifyOptions::new(&ext, &probe);
        options.on_progress = Some(&sink);
        let run = run_verify(root, &manifest_path(root), options).expect("run");
        assert_eq!(run.result.stats.new, 4);
        // The sink fires per file; the last call carries the full totals.
        assert_eq!(files_seen.load(Ordering::Relaxed), 4);
        assert_eq!(bytes_seen.load(Ordering::Relaxed), 5010);
    }

    // ---- pure logic -------------------------------------------------------

    #[test]
    fn category_codes_and_serialization_are_short_strings() {
        let cases = [
            (VerifyCategory::Matched, "matched"),
            (VerifyCategory::New, "new"),
            (VerifyCategory::Changed, "changed"),
            (VerifyCategory::Corrupted, "corrupted"),
            (VerifyCategory::Locked, "locked"),
            (VerifyCategory::Skipped(SkipReason::Sparse), "skipped"),
        ];
        for (category, code) in cases {
            assert_eq!(category.code(), code);
            assert_eq!(
                serde_json::to_string(&category).unwrap(),
                format!("\"{code}\"")
            );
        }
    }

    #[test]
    fn classify_table_covers_every_diff_branch() {
        let old = ManifestEntry {
            path: "f.bin".to_owned(),
            size: 10,
            mtime_unix_nanos: 1_000,
            hash: "h0".to_owned(),
        };
        // No entry → New + baseline entry.
        let (cat, update) = classify_against_entry(None, "f.bin", 10, 5_000, "h9");
        assert_eq!(cat, VerifyCategory::New);
        let update = update.expect("New carries an entry");
        assert_eq!(update.size, 10);
        assert_eq!(update.mtime_unix_nanos, 5_000);
        assert_eq!(update.hash, "h9");

        // Same size+mtime+hash → Matched, no update.
        let (cat, update) = classify_against_entry(Some(&old), "f.bin", 10, 1_000, "h0");
        assert_eq!(cat, VerifyCategory::Matched);
        assert!(update.is_none());

        // Same hash, drifted metadata → Changed, entry refreshed.
        let (cat, update) = classify_against_entry(Some(&old), "f.bin", 10, 2_000, "h0");
        assert_eq!(cat, VerifyCategory::Changed);
        let update = update.expect("Changed carries an entry");
        assert_eq!(update.hash, "h0");
        assert_eq!(update.mtime_unix_nanos, 2_000);

        // Same size, different hash → Corrupted (D5), no update.
        let (cat, update) = classify_against_entry(Some(&old), "f.bin", 10, 1_000, "h1");
        assert_eq!(cat, VerifyCategory::Corrupted);
        assert!(update.is_none());

        // Different size + different hash → Changed (edited, not rot).
        let (cat, update) = classify_against_entry(Some(&old), "f.bin", 42, 3_000, "h1");
        assert_eq!(cat, VerifyCategory::Changed);
        let update = update.expect("Changed carries an entry");
        assert_eq!(update.hash, "h1");
        assert_eq!(update.size, 42);
    }

    #[test]
    fn hash_buffer_len_tracks_file_size_and_sector() {
        assert_eq!(hash_buffer_len(0, 512), 512);
        assert_eq!(hash_buffer_len(1, 512), 512);
        assert_eq!(hash_buffer_len(511, 512), 512);
        assert_eq!(hash_buffer_len(512, 512), 512);
        assert_eq!(hash_buffer_len(513, 512), 1024);
        assert_eq!(hash_buffer_len(4 * 1024 * 1024, 512), 4 * 1024 * 1024);
        assert_eq!(hash_buffer_len(u64::MAX, 512), 4 * 1024 * 1024);
        assert_eq!(hash_buffer_len(1, 4096), 4096);
        assert_eq!(hash_buffer_len(u64::MAX, 4096), 4 * 1024 * 1024);
    }

    #[test]
    fn merge_entries_replaces_new_changed_and_keeps_the_rest_sorted() {
        let old = vec![
            ManifestEntry {
                path: "a.bin".to_owned(),
                size: 1,
                mtime_unix_nanos: 1,
                hash: "ha".to_owned(),
            },
            ManifestEntry {
                path: "gone.bin".to_owned(),
                size: 2,
                mtime_unix_nanos: 2,
                hash: "hg".to_owned(),
            },
            ManifestEntry {
                path: "z.bin".to_owned(),
                size: 3,
                mtime_unix_nanos: 3,
                hash: "hz".to_owned(),
            },
        ];
        let updates = vec![
            ManifestEntry {
                path: "z.bin".to_owned(),
                size: 30,
                mtime_unix_nanos: 30,
                hash: "hz2".to_owned(),
            },
            ManifestEntry {
                path: "m.bin".to_owned(),
                size: 4,
                mtime_unix_nanos: 4,
                hash: "hm".to_owned(),
            },
        ];
        let merged = merge_entries(old, updates);
        let paths: Vec<&str> = merged.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["a.bin", "gone.bin", "m.bin", "z.bin"]);
        let z = merged.iter().find(|e| e.path == "z.bin").unwrap();
        assert_eq!(z.hash, "hz2");
    }

    #[test]
    fn exit_code_maps_corruption_only() {
        let mut stats = VerifyStats::default();
        assert_eq!(
            exit_code_for_result(&VerifyResult {
                files: Vec::new(),
                stats,
                warnings: Vec::new()
            }),
            ExitCode::Success
        );
        stats.corrupted = 1;
        assert_eq!(
            exit_code_for_result(&VerifyResult {
                files: Vec::new(),
                stats,
                warnings: Vec::new()
            }),
            ExitCode::CorruptedFound
        );
        // Locked/skipped files are not corruption.
        let stats = VerifyStats {
            locked: 3,
            skipped: 2,
            ..VerifyStats::default()
        };
        assert_eq!(
            exit_code_for_result(&VerifyResult {
                files: Vec::new(),
                stats,
                warnings: Vec::new()
            }),
            ExitCode::Success
        );
    }

    #[test]
    fn golden_result_json_schema() {
        // The machine contract schema for `verify --json`, frozen: field set,
        // naming (duration_s, throughput_mbps, deleted) and the list-only
        // corrupted / locked / skipped sections.
        let run = VerifyRun {
            root: PathBuf::from("E:\\"),
            identity: Some(identity(SERIAL)),
            fresh: true,
            foreign: false,
            result: VerifyResult {
                files: vec![
                    VerifyFileResult {
                        rel_path: "bad.txt".to_owned(),
                        category: VerifyCategory::Corrupted,
                        size: 3,
                        hash: Some("dd".to_owned()),
                    },
                    VerifyFileResult {
                        rel_path: "docs/a.txt".to_owned(),
                        category: VerifyCategory::Matched,
                        size: 3,
                        hash: Some("aa".to_owned()),
                    },
                    VerifyFileResult {
                        rel_path: "lock.bin".to_owned(),
                        category: VerifyCategory::Locked,
                        size: 9,
                        hash: None,
                    },
                    VerifyFileResult {
                        rel_path: "new.bin".to_owned(),
                        category: VerifyCategory::New,
                        size: 5,
                        hash: Some("bb".to_owned()),
                    },
                    VerifyFileResult {
                        rel_path: "old.txt".to_owned(),
                        category: VerifyCategory::Changed,
                        size: 7,
                        hash: Some("cc".to_owned()),
                    },
                    VerifyFileResult {
                        rel_path: "sparse.dat".to_owned(),
                        category: VerifyCategory::Skipped(SkipReason::Sparse),
                        size: 0,
                        hash: None,
                    },
                ],
                stats: VerifyStats {
                    total: 6,
                    matched: 1,
                    new: 1,
                    changed: 1,
                    corrupted: 1,
                    locked: 1,
                    skipped: 1,
                    deleted: 2,
                    bytes_read: 18,
                    duration: Duration::from_secs(2),
                    throughput_bps: 9_000_000.0,
                },
                warnings: vec![],
            },
            pass: None,
        };
        let result = build_result_json(&run);
        let golden = r#"{"corrupted":["bad.txt"],"foreign":false,"fresh":true,"identity":{"label":"TESTVOL","serial":"A1B2C3D4","size_bytes":1000000},"locked":["lock.bin"],"root":"E:\\","skipped":[{"path":"sparse.dat","reason":"sparse"}],"stats":{"bytes_read":18,"changed":1,"corrupted":1,"deleted":2,"duration_s":2.0,"locked":1,"matched":1,"new":1,"skipped":1,"throughput_mbps":9.0,"total":6}}"#;
        assert_eq!(serde_json::to_string(&result).unwrap(), golden);
    }

    #[test]
    fn golden_result_json_identity_null() {
        let run = VerifyRun {
            root: PathBuf::from("X"),
            identity: None,
            fresh: false,
            foreign: true,
            result: VerifyResult {
                files: Vec::new(),
                stats: VerifyStats::default(),
                warnings: vec![FOREIGN_MANIFEST_WARNING.to_owned()],
            },
            pass: None,
        };
        assert_eq!(
            serde_json::to_string(&build_result_json(&run)).unwrap(),
            r#"{"corrupted":[],"foreign":true,"fresh":false,"identity":null,"locked":[],"root":"X","skipped":[],"stats":{"bytes_read":0,"changed":0,"corrupted":0,"deleted":0,"duration_s":0.0,"locked":0,"matched":0,"new":0,"skipped":0,"throughput_mbps":0.0,"total":0}}"#
        );
    }

    #[test]
    fn human_summary_lists_counts_and_corrupted_paths() {
        let run = VerifyRun {
            root: PathBuf::from("E:\\"),
            identity: None,
            fresh: false,
            foreign: false,
            result: VerifyResult {
                files: vec![VerifyFileResult {
                    rel_path: "bad.txt".to_owned(),
                    category: VerifyCategory::Corrupted,
                    size: 3,
                    hash: None,
                }],
                stats: VerifyStats {
                    total: 2,
                    matched: 1,
                    corrupted: 1,
                    bytes_read: 1_234_567,
                    duration: Duration::from_millis(1500),
                    throughput_bps: 823_044.6,
                    ..VerifyStats::default()
                },
                warnings: vec![],
            },
            pass: None,
        };
        let text = render_summary(&run);
        assert!(text.contains("Verify E:\\"), "was: {text}");
        assert!(text.contains("manifest updated"));
        assert!(
            text.contains("2 total: 1 matched, 0 new, 0 changed, 1 corrupted, 0 locked, 0 skipped")
        );
        assert!(text.contains("Corrupted (1):"));
        assert!(text.contains("  bad.txt"));
        assert!(text.contains("1.2 MB"), "was: {text}");
    }

    #[test]
    fn stats_invariant_total_equals_category_sum() {
        // Cheap consistency check on the counting rules exercised above.
        let dir = fixture_tree();
        let root = dir.path();
        let ext = MockExt::new()
            .with_locked("lockme.bin")
            .with_attrs("s.dat", 0x200, None);
        touch(root, "lockme.bin", b"x");
        touch(root, "s.dat", b"x");
        touch(root, "$RECYCLE.BIN/junk", b"x");
        let run = run_verify_mock(root, &manifest_path(root), &ext);
        let s = &run.result.stats;
        assert_eq!(
            s.total,
            s.matched + s.new + s.changed + s.corrupted + s.locked + s.skipped
        );
        assert_eq!(s.total, run.result.files.len() as u64);
    }

    #[test]
    fn human_byte_and_second_formats() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(999), "999 B");
        assert_eq!(format_bytes(1_500), "1.5 kB");
        assert_eq!(format_bytes(12_345_678), "12.3 MB");
        assert_eq!(format_bytes(2_345_678_901), "2.35 GB");
        assert_eq!(format_seconds(Duration::from_millis(250)), "0.25s");
        assert_eq!(format_seconds(Duration::from_secs(42)), "42.0s");
        assert_eq!(format_seconds(Duration::from_secs(150)), "2m 30s");
    }

    // ---- pass continuation (owner feature "Продолжить", 2026-12-06) -------

    /// A three-file tree with a completed baseline (every file stamped by
    /// the baseline pass).
    fn pass_tree() -> (TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        touch(root, "a.bin", b"aaa");
        touch(root, "b.bin", b"bbb");
        touch(root, "c.bin", b"ccc");
        let ext = MockExt::new();
        let manifest = manifest_path(root);
        let baseline = run_verify_mock(root, &manifest, &ext);
        assert_eq!(baseline.result.stats.total, 3, "the baseline read all 3");
        (dir, manifest)
    }

    /// Seeds an interrupted verify pass `date` with `done` stamps for
    /// `stamped` paths (a fresh compacting start — the same thing a real
    /// interrupted pass's store holds).
    fn seed_verify_pass(root: &Path, date: &str, stamped: &[&str]) {
        let store =
            PassStore::open(root, PassPhase::Verify, date, PassStart::Fresh).expect("seed store");
        for rel in stamped {
            store.record(rel, RESULT_DONE).expect("record stamp");
        }
    }

    /// Runs the verify pass with `workers = 1` and the given pass choice.
    fn run_verify_choice(
        root: &Path,
        manifest: &Path,
        ext: &MockExt,
        pass: Option<PassChoice>,
        on_progress: Option<&(dyn Fn(VerifyProgress) + Sync)>,
    ) -> Result<VerifyRun, SgError> {
        let probe = MockProbe(identity(SERIAL));
        let mut options = VerifyOptions::new(ext, &probe);
        options.workers = 1;
        options.pass = pass;
        options.on_progress = on_progress;
        run_verify(root, manifest, options)
    }

    /// A seed date strictly in the future: it must win the "latest pass"
    /// comparison against the baseline run's real wall-clock stamp.
    const PASS_X: &str = "2027-01-01T00:00:00Z";

    /// A continuation of pass X hashes ONLY the files without a stamp of X:
    /// one file opened (the mock counts opens), the pass date stays X, and
    /// the manifest stamp means "a completed pass" and carries X.
    #[test]
    fn verify_continue_hashes_only_the_unstamped_files_under_date_x() {
        let (dir, manifest) = pass_tree();
        let root = dir.path();
        seed_verify_pass(root, PASS_X, &["a.bin", "b.bin"]);

        let catalog: Vec<String> = manifest_entries(&manifest)
            .iter()
            .map(|e| e.path.clone())
            .collect();
        let found = passes::detect_unfinished(root, PassPhase::Verify, &catalog)
            .expect("detect")
            .expect("pass X is unfinished");
        assert_eq!(found.pass, PASS_X);
        assert_eq!(found.stamped, 2, "2 of 3 files were read before");
        assert_eq!(found.total, 3);

        let cont_ext = MockExt::new();
        let run = run_verify_choice(
            root,
            &manifest,
            &cont_ext,
            Some(PassChoice::Continue(PASS_X.to_owned())),
            None,
        )
        .expect("continuation must succeed");

        // Only c.bin was hashed: one matched result, 3 bytes read, ONE open.
        // (The `.ssd-guard` store directory is the usual extra scanner skip.)
        assert_eq!(run.result.stats.total, 2);
        assert_eq!(run.result.stats.skipped, 1);
        assert_eq!(run.result.stats.matched, 1);
        assert_eq!(run.result.stats.bytes_read, 3);
        assert_eq!(cont_ext.opens(), 1, "stamped files are never opened again");

        // The stamps of the continuation carry the SAME date X (owner
        // requirement 2: one date per pass).
        let state = passes::pass_state(root, PassPhase::Verify, PASS_X).expect("read pass X");
        for rel in ["a.bin", "b.bin", "c.bin"] {
            assert_eq!(
                state.results.get(rel).map(String::as_str),
                Some(RESULT_DONE),
                "{rel} is stamped done of pass X"
            );
        }
        // Coverage facts: complete 3 of 3 under date X.
        let facts = run.pass.expect("the run reports its pass coverage");
        assert_eq!(facts.date, PASS_X);
        assert_eq!(facts.stamped, 3);
        assert_eq!(facts.total, 3);
        assert!(facts.complete);

        // The manifest stamp means "a completed pass" and carries the pass
        // date, not the wall-clock time of the end.
        let (header, _) = read_manifest(&manifest).expect("manifest");
        assert_eq!(header.last_verified.as_deref(), Some(PASS_X));

        // A completed pass is not detected again.
        assert!(
            passes::detect_unfinished(root, PassPhase::Verify, &catalog)
                .expect("detect")
                .is_none(),
            "the continued pass is complete"
        );
    }

    /// Kill emulation (owner requirement 3): a record is flushed into the
    /// store file IMMEDIATELY after its file is processed, so a pass killed
    /// after the second file of three leaves exactly two readable stamps —
    /// and the "new launch" (a fresh call) detects 2 of 3 and continues
    /// under the SAME date.
    #[test]
    fn killed_pass_leaves_flushed_stamps_the_next_call_continues() {
        let (dir, manifest) = pass_tree();
        let root = dir.path();

        // The kill: the first two files process normally; the third open is
        // held by the gate until both are recorded, then panics — exactly
        // the state of a kill after the second record (see [`KillGate`]).
        let records_done = Arc::new(AtomicU64::new(0));
        let tick_counter = Arc::clone(&records_done);
        let kill_cb = move |_: VerifyProgress| {
            tick_counter.fetch_add(1, Ordering::SeqCst);
        };
        let kill_ext = MockExt::new().with_kill_gate(Arc::clone(&records_done));
        let killed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run_verify_choice(root, &manifest, &kill_ext, None, Some(&kill_cb))
        }));
        assert!(killed.is_err(), "the simulated kill aborted the run");

        // The store file on disk holds exactly the two flushed stamps (the
        // fresh start compacted the baseline pass's records away).
        let records = passes::read_records(&passes::passes_path(root)).expect("store readable");
        assert_eq!(
            records.len(),
            2,
            "exactly the flushed stamps survive the kill"
        );
        assert!(
            records.iter().all(|r| r.result == RESULT_DONE),
            "both surviving records are stamps"
        );

        // The new launch sees 2 of 3 and continues the same pass.
        let catalog: Vec<String> = manifest_entries(&manifest)
            .iter()
            .map(|e| e.path.clone())
            .collect();
        let found = passes::detect_unfinished(root, PassPhase::Verify, &catalog)
            .expect("detect")
            .expect("the killed pass is unfinished");
        assert_eq!(found.stamped, 2);
        assert_eq!(found.total, 3);

        let cont_ext = MockExt::new();
        let run = run_verify_choice(root, &manifest, &cont_ext, Some(PassChoice::Auto), None)
            .expect("the continuation completes");
        assert_eq!(run.result.stats.total, 2, "the third file + the store skip");
        assert_eq!(run.result.stats.matched, 1);
        assert_eq!(cont_ext.opens(), 1, "only the third file was opened");
        assert_eq!(run.pass.expect("facts").date, found.pass, "same date X");
        let (header, _) = read_manifest(&manifest).expect("manifest");
        assert_eq!(header.last_verified.as_deref(), Some(found.pass.as_str()));
    }

    /// Files added after the pass started have no records — a continuation
    /// picks them up; deleted files drop out with their manifest entries
    /// (the verify prune) and the detection recounts against the catalog.
    #[test]
    fn added_files_are_picked_up_and_deleted_files_drop_out() {
        let (dir, manifest) = pass_tree();
        let root = dir.path();
        seed_verify_pass(root, PASS_X, &["a.bin", "b.bin"]);

        // Since pass X: d.bin was added (no record of X), b.bin was deleted
        // (its stamp of X stays in the append-only store — an orphan).
        touch(root, "d.bin", b"ddd");
        fs::remove_file(root.join("b.bin")).expect("delete b.bin");

        // Detection runs against the CURRENT catalog (a, b, c — the
        // manifest still holds b until the next verify prunes it): b has a
        // record, c has none → unfinished, 2 stamped of 3.
        let catalog: Vec<String> = manifest_entries(&manifest)
            .iter()
            .map(|e| e.path.clone())
            .collect();
        assert_eq!(catalog.len(), 3);
        let found = passes::detect_unfinished(root, PassPhase::Verify, &catalog)
            .expect("detect")
            .expect("unfinished: c.bin has no record of X");
        assert_eq!(found.pass, PASS_X);
        assert_eq!(found.stamped, 2);
        assert_eq!(found.total, 3);

        let cont_ext = MockExt::new();
        let run = run_verify_choice(
            root,
            &manifest,
            &cont_ext,
            Some(PassChoice::Continue(PASS_X.to_owned())),
            None,
        )
        .expect("continuation must succeed");

        // Pending = c.bin (no stamp) + d.bin (added, no record); a.bin was
        // stamped → skipped (never opened); b.bin is gone → its manifest
        // entry is pruned (deleted: 1). The `.ssd-guard` store directory is
        // the usual extra scanner skip.
        let s = &run.result.stats;
        assert_eq!(s.matched, 1, "c.bin matched");
        assert_eq!(s.new, 1, "d.bin joined the catalog");
        assert_eq!(s.deleted, 1, "b.bin dropped out of the manifest");
        assert_eq!(cont_ext.opens(), 2, "only c.bin and d.bin were opened");

        // The pass is complete against the post-run catalog (a, c, d) and
        // the manifest stamp carries X.
        let facts = run.pass.expect("facts");
        assert_eq!(facts.date, PASS_X);
        assert_eq!((facts.stamped, facts.total), (3, 3));
        assert!(facts.complete);
        let (header, entries) = read_manifest(&manifest).expect("manifest");
        assert_eq!(header.last_verified.as_deref(), Some(PASS_X));
        assert_eq!(entries.len(), 3, "a, c, d — b was pruned");
        assert!(!entries.iter().any(|e| e.path == "b.bin"));

        // Re-detection: the completed pass is not offered again.
        let catalog2: Vec<String> = entries.iter().map(|e| e.path.clone()).collect();
        assert!(
            passes::detect_unfinished(root, PassPhase::Verify, &catalog2)
                .expect("detect")
                .is_none()
        );
    }

    /// A stamped file that turned scanner-skipped (e.g. sparse) between the
    /// sub-runs keeps its `done` stamp: the continuation never clobbers the
    /// records of the interrupted pass.
    #[test]
    fn continuation_keeps_the_stamp_of_a_now_scanner_skipped_file() {
        let (dir, manifest) = pass_tree();
        let root = dir.path();
        seed_verify_pass(root, PASS_X, &["a.bin"]);

        // a.bin turned sparse since the interrupted sub-run: the scanner
        // now skips it (D4) — but it WAS read by pass X.
        let cont_ext = MockExt::new().with_attrs("a.bin", 0x0000_0200, None);
        let run = run_verify_choice(
            root,
            &manifest,
            &cont_ext,
            Some(PassChoice::Continue(PASS_X.to_owned())),
            None,
        )
        .expect("continuation must succeed");

        // a.bin keeps its stamp; b.bin and c.bin were read now.
        let state = passes::pass_state(root, PassPhase::Verify, PASS_X).expect("read pass X");
        assert_eq!(
            state.results.get("a.bin").map(String::as_str),
            Some(RESULT_DONE),
            "the stamp survives the scanner skip"
        );
        assert_eq!(
            state.results.get("b.bin").map(String::as_str),
            Some(RESULT_DONE)
        );
        assert_eq!(
            state.results.get("c.bin").map(String::as_str),
            Some(RESULT_DONE)
        );
        // Coverage: 3 of 3 stamped, complete.
        let facts = run.pass.expect("facts");
        assert_eq!((facts.stamped, facts.total), (3, 3));
        assert!(facts.complete);
        assert_eq!(cont_ext.opens(), 2, "the skipped file was never opened");
    }
}
