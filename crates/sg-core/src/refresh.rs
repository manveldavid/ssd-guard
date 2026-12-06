//! The refresh pass (phase 2) engine (ARCHITECTURE.md refresh.rs; the
//! exhaustive specification is REFRESH.md; decisions D1, D2, D3, D5 in
//! DECISIONS.md): the per-file pipeline plus the pass driver with
//! parallelism, ordering, the resume journal and the §9 policies.
//!
//! Per-file pipeline ([`refresh_file`], REFRESH.md §2, order is normative):
//! 1. recheck by metadata only: size/mtime drifted since verify →
//!    [`RefreshOutcome::Recheck`]; readonly attribute →
//!    `Skipped(ReadOnlyAttr)`; size 0 → `Skipped(Empty)`. A defensive D4
//!    classification runs first, so a file that turned sparse/encrypted/
//!    reparse after verify can never reach the write path (REFRESH.md §9).
//! 2. open for direct IO (`NO_BUFFERING | WRITE_THROUGH`, D2); a sharing
//!    violation → `Skipped(Locked)`.
//! 3. snapshot the four timestamps + attributes **before the first write**
//!    (D3, REFRESH.md §5).
//! 4. bulk pass over sector-aligned full chunks: direct read → hash → direct
//!    write of **the same bytes at the same offset** (D1); every write is
//!    write-through and counts into the wear statistics.
//! 5. flush the bulk handle, then rewrite the sub-sector tail through a
//!    second, buffered WRITE_THROUGH handle ([`FileExtMeta::open_tail_write`],
//!    REFRESH.md §4) and flush it. The order "bulk → flush → tail → flush"
//!    guarantees the medium-side sequence.
//! 6. re-verify (REFRESH.md §7): the hash accumulated over everything read
//!    must equal the manifest digest; a mismatch →
//!    [`RefreshOutcome::CorruptedAfterRewrite`] — harmless content-wise (the
//!    very same bytes were rewritten) but the file is reported corrupt and
//!    its manifest entry is never rewritten (D5).
//! 7. restore the snapshot through the same handle **before** the final
//!    flush, so the times reach the medium with it (D3, REFRESH.md §5).
//! 8. final flush, then the §6 concurrent-change check: after the restore
//!    the stored mtime equals the snapshot, so residual drift proves another
//!    process wrote to the file during the pass →
//!    [`RefreshOutcome::ConcurrentChange`].
//!
//! Dry-run ([`refresh_file`] with `dry_run = true`): the full decision path
//! (recheck, D4 classification, readonly/empty, planned volume) runs on
//! metadata alone — **no file is opened and no byte is read or written**;
//! would-be targets come back as [`RefreshOutcome::WouldRefresh`]. Because
//! the file is never opened, `Locked` cannot be detected in this mode (a
//! sharing violation only surfaces on open) — a documented v1 limitation;
//! the wear counter stays at zero (TESTING.md §2 invariant 7).
//!
//! Selection and run control ([`refresh_targets`] with [`RefreshOptions`]):
//! - targets are verify-`Matched` files; `Corrupted` files join only with
//!   `force = true` (D5: `--force` is the explicit override to rewrite
//!   knowingly corrupted data — it does not heal anything, and the re-verify
//!   still reports [`RefreshOutcome::CorruptedAfterRewrite`]);
//! - the age filter keeps files cold enough (mtime at least `age_months`
//!   old, inclusive boundary) unless `all` is set;
//! - processing order ([`RefreshOrder`], REFRESH.md §8): `Oldest` (default —
//!   the coldest files first, so an interruption leaves the most valuable
//!   work done), `Path`, or `Size` (largest first). The order governs the
//!   processing sequence only; the returned `results` are always sorted by
//!   `rel_path` for a deterministic machine contract;
//! - parallelism (REFRESH.md §3): a dedicated rayon pool with
//!   `parallel` workers (clamped 1..=[`MAX_PARALLEL`], default
//!   [`DEFAULT_PARALLEL`]) and one sector-aligned [`AlignedBuf`] of
//!   `buffer_mib` MiB (clamped 1..=[`MAX_BUFFER_MIB`], default 4) per
//!   worker. RAM stays constant: `parallel × buffer`, independent of any
//!   file or volume size — a file is never loaded whole;
//! - wear guard (REFRESH.md §8): `max_writes` is a hard ceiling of written
//!   bytes per run, enforced by **atomic reservation**: before a file is
//!   started, its planned size is CAS-reserved on a shared counter and the
//!   file starts only if `reserved + size <= max_writes`. The sum of
//!   reservations therefore never exceeds the ceiling at any moment — with
//!   any parallelism — and a total target size above the ceiling guarantees
//!   a stop. The ceiling counts *planned write launches*: a file that ends
//!   without carrying a write (recheck, any skip, concurrent change)
//!   returns its reservation when it completes; a dry-run plan keeps it (the
//!   plan is the planned write, so a dry-run stops where the real run
//!   would). Which files fit is scheduler-dependent; the deterministic part
//!   is the invariant, not the file set. A stopped pass reports
//!   [`RefreshRun::stopped_by_wear_guard`] (exit 7 in the CLI);
//! - pass store (owner feature "Продолжить", 2026-12-06,
//!   [`crate::passes`]): every attempted file is recorded right after its
//!   pass — `done` for `Refreshed` / `CorruptedAfterRewrite` (the bytes were
//!   physically rewritten; REFRESH.md §6/§7), a resolution (`locked`,
//!   `recheck`, `concurrent`, …) for every skip. A resolution never blocks
//!   completion, and a continuation retries files WITHOUT a stamp. The
//!   store is never removed: it is the coverage record ("проход от <дата>,
//!   N из M файлов") the next session reads. A completed pass stamps
//!   `last_refreshed` with the PASS date — but ONLY when at least one file
//!   was physically rewritten (owner decision of 2026-12-03, VERDICT.md: an
//!   empty run "nothing to refresh" and a run with only skips/rechecks leave
//!   the stamp untouched, so the archive is not rejuvenated on paper); a
//!   wear-guard stop records what it finished and touches no manifest. With
//!   an unfinished pass present and no [`PassChoice`] given, the run refuses
//!   with [`passes::PASS_EXISTS_MSG`] (UX.md §1: subcommands never ask);
//!   `Auto`/`Continue` skip already-stamped files, `Fresh` starts a new pass
//!   with a new date. Dry-run never touches the store or the manifest (zero
//!   persistent writes).

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime};

use rayon::prelude::*;
use serde::Serialize;

use crate::error::SgError;
use crate::manifest::{self, hasher, Algorithm, ManifestEntry};
use crate::passes::{
    self, PassChoice, PassFacts, PassPhase, PassStart, PassStore, PASS_EXISTS_MSG, RESULT_DONE,
};
use crate::scanner;
use crate::traits::{AlignedBuf, FileExtMeta, SkipReason};
use crate::verify::{VerifyCategory, VerifyResult};

/// Default refresh buffer (one chunk per worker): the D2 default of 4 MiB.
/// Must always be a non-zero multiple of the volume sector size.
pub const DEFAULT_BUFFER_BYTES: usize = 4 * 1024 * 1024;

/// Mean Gregorian month in seconds (365.2425 days / 12) — the unit of the
/// `--age` filter. The CLI parses `--age` durations and passes months here;
/// the core keeps a pure constant so the filter is deterministic and
/// testable.
pub const SECONDS_PER_MONTH: f64 = 2_629_746.0;

/// One MiB in bytes — the unit of the `--buffer-mib` knob (REFRESH.md §3).
pub const MIB: usize = 1024 * 1024;

/// Default number of parallel refresh workers (REFRESH.md §3: 2 hides the
/// latency of USB/SATA bridges).
pub const DEFAULT_PARALLEL: usize = 2;

/// Upper bound of the `--parallel` knob (REFRESH.md §3).
pub const MAX_PARALLEL: usize = 8;

/// Default buffer size in MiB per worker (D2: 1–8 MiB range, 4 default).
pub const DEFAULT_BUFFER_MIB: u8 = 4;

/// Upper bound of the `--buffer-mib` knob (D2).
pub const MAX_BUFFER_MIB: u8 = 8;

/// Clamps the `--parallel` knob into the 1..=[`MAX_PARALLEL`] range
/// (REFRESH.md §3: default 2, maximum 8; 0 cannot mean "no workers").
pub fn clamp_parallel(parallel: usize) -> usize {
    parallel.clamp(1, MAX_PARALLEL)
}

/// Converts the `--buffer-mib` knob (D2: 1..=[`MAX_BUFFER_MIB`] MiB) into a
/// byte chunk size, rounded **up** to a multiple of the volume sector size.
/// The result is always a valid [`RefreshPolicy::buffer_bytes`].
pub fn buffer_bytes_from_mib(buffer_mib: u8, sector: usize) -> usize {
    let mib = buffer_mib.clamp(1, MAX_BUFFER_MIB) as usize;
    let bytes = mib.saturating_mul(MIB);
    let sector = sector.max(1);
    bytes.div_ceil(sector) * sector
}

/// Outcome category of one file in the refresh pass.
///
/// `Refreshed` and `CorruptedAfterRewrite` carry the bytes actually written
/// (both physically rewrote the file; the difference is only the §7 re-verify
/// verdict). `WouldRefresh` is the dry-run plan: nothing was written.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshOutcome {
    /// The full pass completed and the re-verify hash matched the manifest.
    Refreshed {
        /// Bytes physically written (== the file size).
        bytes_written: u64,
    },
    /// Dry-run plan only: the file would be refreshed, `bytes_planned` would
    /// be written. Nothing was opened, read or written.
    WouldRefresh {
        /// Planned write volume (== the file size).
        bytes_planned: u64,
    },
    /// Size or mtime drifted since verify (REFRESH.md §2 step 1): skipped,
    /// the file needs a re-verification first.
    Recheck,
    /// Pre-open exclusion: D4 classification, read-only attribute, empty
    /// file, or a sharing violation (`Locked`) on open (REFRESH.md §9).
    Skipped(SkipReason),
    /// The §7 re-verify hash did not match the manifest. The file was fully
    /// rewritten with its own bytes, so the content is byte-identical to what
    /// was read — the corruption predates the refresh (bit rot between verify
    /// and refresh). The manifest entry is not touched (D5).
    CorruptedAfterRewrite {
        /// Bytes physically written (== the file size).
        bytes_written: u64,
    },
    /// A foreign process modified the file during the pass (REFRESH.md §6):
    /// the mtime after the restore differs from the pre-write snapshot. The
    /// pass is complete but not counted as a success.
    ConcurrentChange,
}

impl RefreshOutcome {
    /// Short stable machine code used in reports and JSON.
    pub fn code(&self) -> &'static str {
        match self {
            RefreshOutcome::Refreshed { .. } => "refreshed",
            RefreshOutcome::WouldRefresh { .. } => "would_refresh",
            RefreshOutcome::Recheck => "recheck",
            RefreshOutcome::Skipped(_) => "skipped",
            RefreshOutcome::CorruptedAfterRewrite { .. } => "corrupted_after_rewrite",
            RefreshOutcome::ConcurrentChange => "concurrent_change",
        }
    }

    /// Bytes physically written to the medium (zero for plans and skips).
    pub fn bytes_written(&self) -> u64 {
        match self {
            RefreshOutcome::Refreshed { bytes_written }
            | RefreshOutcome::CorruptedAfterRewrite { bytes_written } => *bytes_written,
            RefreshOutcome::WouldRefresh { .. }
            | RefreshOutcome::Recheck
            | RefreshOutcome::Skipped(_)
            | RefreshOutcome::ConcurrentChange => 0,
        }
    }
}

/// Per-file refresh outcome: the category, the post-pass hash when a full
/// pass ran (the §7 re-verify digest), and the relative path.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RefreshFileResult {
    /// Path relative to the scan root, UTF-8, `/` separators.
    pub rel_path: String,
    /// Outcome category.
    pub outcome: RefreshOutcome,
    /// Hash of the content read (and rewritten) when a full pass completed —
    /// `Some(_)` also for `CorruptedAfterRewrite` (it differs from the
    /// manifest digest) and `ConcurrentChange`; `None` for skips, `Recheck`
    /// and dry-run plans.
    pub hash_after: Option<String>,
}

/// The per-pass knobs of the refresh pipeline: manifest hash algorithm (D7),
/// sector-aligned chunk size and volume sector size (D2), and the dry-run
/// switch. Immutable for the whole pass — one worker, one file at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefreshPolicy {
    /// Hash algorithm of the manifest header (D7): the §7 re-verify hash is
    /// only comparable to a digest produced by the same algorithm.
    pub algorithm: Algorithm,
    /// Chunk size in bytes; must be a non-zero multiple of [`Self::sector`]
    /// (D2 range 1–8 MiB, default [`DEFAULT_BUFFER_BYTES`]).
    pub buffer_bytes: usize,
    /// Volume sector size in bytes (the direct-IO alignment unit).
    pub sector: usize,
    /// Dry-run: full decision path, zero opens and zero writes.
    pub dry_run: bool,
}

impl RefreshPolicy {
    /// Validates the alignment contract up front (D2): the sector size must
    /// be a power of two and the buffer a non-zero sector multiple.
    pub fn validate(&self) -> Result<(), SgError> {
        if self.sector == 0 || !self.sector.is_power_of_two() {
            return Err(SgError::InvalidArgs(format!(
                "sector size {} must be a non-zero power of two",
                self.sector
            )));
        }
        if self.buffer_bytes == 0 || !self.buffer_bytes.is_multiple_of(self.sector) {
            return Err(SgError::InvalidArgs(format!(
                "buffer size {} must be a non-zero multiple of the sector size {}",
                self.buffer_bytes, self.sector
            )));
        }
        Ok(())
    }
}

/// Wear accounting of a refresh pass: bytes physically written to the NAND
/// (the §1 wear price). Dry-run plans do not count (nothing was written).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct WearStats {
    /// Total bytes written across all files of the pass.
    pub bytes_written: u64,
}

/// Target processing order (REFRESH.md §8). The order governs only the
/// processing sequence (which files get their NAND charge refreshed first,
/// so an interruption leaves the most valuable work done); the reported
/// `results` stay sorted by `rel_path` regardless.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RefreshOrder {
    /// Oldest mtime first (default): the coldest files get refreshed first.
    #[default]
    Oldest,
    /// Lexicographic by relative path.
    Path,
    /// Largest files first (the most charge refreshed per completed file);
    /// ties break by path.
    Size,
}

/// Run-control knobs of one refresh pass (step 12; REFRESH.md §3, §6, §8,
/// §10). See the module docs for the exact semantics of every field.
#[derive(Debug, Clone, PartialEq)]
pub struct RefreshOptions {
    /// Rewrite every selected file regardless of age (`--all`).
    pub all: bool,
    /// Age filter in months (`--age`): keep files whose mtime is at least
    /// this old (inclusive boundary). `None` disables the filter; `all`
    /// overrides it.
    pub age_months: Option<f64>,
    /// Dry-run: full decision path, zero opens, zero writes, no journal and
    /// no manifest changes.
    pub dry_run: bool,
    /// Parallel workers (clamped via [`clamp_parallel`]; default
    /// [`DEFAULT_PARALLEL`], max [`MAX_PARALLEL`]).
    pub parallel: usize,
    /// Buffer size in MiB per worker (clamped via [`buffer_bytes_from_mib`];
    /// default [`DEFAULT_BUFFER_MIB`], max [`MAX_BUFFER_MIB`]).
    pub buffer_mib: u8,
    /// Target processing order (default [`RefreshOrder::Oldest`]).
    pub order: RefreshOrder,
    /// Include verify-`Corrupted` files among the targets (D5 `--force`:
    /// the explicit decision to rewrite knowingly corrupted data).
    pub force: bool,
    /// Wear-guard ceiling: written bytes per run (`--max-writes`); `None`
    /// means unlimited.
    pub max_writes: Option<u64>,
    /// Pass-store choice (owner feature "Продолжить", 2026-12-06). `None`
    /// means "no explicit choice": with an unfinished pass of this phase
    /// present the run refuses with [`PASS_EXISTS_MSG`] (UX.md §1), without
    /// one it starts a fresh pass. [`PassChoice::Auto`] continues an
    /// unfinished pass silently (the CLI `--continue`); [`PassChoice::Fresh`]
    /// forces a new pass with a new date (`--fresh`); [`PassChoice::Continue`]
    /// resumes exactly that date (the wizard's «Продолжить»).
    pub pass: Option<PassChoice>,
}

impl Default for RefreshOptions {
    /// The documented defaults (REFRESH.md §10): age 6 months, parallel 2,
    /// buffer 4 MiB, oldest-first order, no force, no wear cap, no explicit
    /// pass choice.
    fn default() -> Self {
        Self {
            all: false,
            age_months: Some(6.0),
            dry_run: false,
            parallel: DEFAULT_PARALLEL,
            buffer_mib: DEFAULT_BUFFER_MIB,
            order: RefreshOrder::default(),
            force: false,
            max_writes: None,
            pass: None,
        }
    }
}

/// Live progress snapshot of a refresh pass, emitted after every attempted
/// file (from the pool workers). The binary turns this into an indicatif bar
/// with files/bytes/ETA (REFRESH.md §8).
#[derive(Debug, Clone, Copy)]
pub struct RefreshProgress {
    /// Attempted files so far (this run only).
    pub files_done: u64,
    /// Total targets planned for this run (pending after resume).
    pub files_total: u64,
    /// Bytes written (planned bytes in dry-run) so far.
    pub bytes_written: u64,
    /// Total bytes planned for this run.
    pub bytes_total: u64,
    /// Seconds elapsed since the pass started.
    pub elapsed_secs: f64,
    /// Measured throughput (bytes/s).
    pub throughput_bps: f64,
}

/// Unified result of a refresh pass over the selected targets (step 12).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RefreshRun {
    /// Per-file outcomes, sorted by `rel_path` (deterministic machine
    /// contract). Files skipped by a resume (already recorded in the
    /// journal) and files never attempted because the wear guard stopped the
    /// pass are absent.
    pub results: Vec<RefreshFileResult>,
    /// Bytes physically written during this run (dry-run stays zero).
    pub wear: WearStats,
    /// The `--max-writes` ceiling stopped the pass before every target was
    /// attempted: files whose budget reservation did not fit were never
    /// started (which files fit is scheduler-dependent — the guarantee is
    /// "reserved bytes ≤ ceiling", not the file set), files already reserved
    /// completed, the journal was kept for a resume run and the manifest was
    /// not stamped (exit 7 in the CLI).
    pub stopped_by_wear_guard: bool,
    /// Targets attempted by this run vs the total number of selected
    /// targets ("processed X of Y", REFRESH.md §8). Pass-skipped files
    /// (stamped by the continued pass) count into the total but not into the
    /// attempted count.
    pub processed_of_total: (usize, usize),
    /// The run continued a previous interrupted pass (an unfinished pass was
    /// detected and [`PassChoice::Auto`]/[`PassChoice::Continue`] was given).
    /// The field name predates the 2026-12-06 pass store and is part of the
    /// machine contract; it now means "continued the earlier pass".
    pub journal_used_resume: bool,
    /// Pass-store coverage of this run (owner feature of 2026-12-06):
    /// "проход от <дата>, N из M файлов". `None` for a dry-run (no store).
    /// Skipped from the machine JSON when absent, so the golden envelopes
    /// of store-less runs stay byte-identical.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pass: Option<PassFacts>,
}

/// The expectation a file must still satisfy at refresh time (REFRESH.md §2
/// step 1): the manifest entry the verify pass matched against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefreshTarget {
    /// Lowercase hex digest the re-verify (§7) must reproduce.
    pub hash: String,
    /// Expected size; drift → [`RefreshOutcome::Recheck`].
    pub size: u64,
    /// Expected mtime (Unix nanoseconds); drift → [`RefreshOutcome::Recheck`].
    pub mtime_unix_nanos: i128,
}

impl RefreshTarget {
    /// Builds the expectation from a manifest entry.
    pub fn from_entry(entry: &ManifestEntry) -> Self {
        Self {
            hash: entry.hash.clone(),
            size: entry.size,
            mtime_unix_nanos: entry.mtime_unix_nanos,
        }
    }
}

/// Backends and inputs the pass driver ([`refresh_targets`]) needs.
///
/// `manifest_entries` supplies the expected size/mtime per file — the verify
/// result carries hashes but not mtimes, and the recheck (REFRESH.md §2
/// step 1) needs both. `algorithm` must be the manifest header algorithm
/// (D7): the §7 re-verify hash is only comparable to a digest produced by
/// the same algorithm. `manifest_path` is where `last_refreshed` is stamped
/// after a fully successful pass — `None` skips the stamping entirely (a
/// foreign manifest is never rewritten, ARCHITECTURE.md manifest.rs); a
/// missing file is skipped too (nothing to stamp).
pub struct RefreshDeps<'a> {
    /// Platform adapter: direct IO, tail handle, sector size, D4 rules.
    pub file_ext: &'a dyn FileExtMeta,
    /// The scanned root; `rel_path` entries are joined onto it. The refresh
    /// journal lives at `<root>/.ssd-guard/refresh-journal.jsonl`.
    pub root: PathBuf,
    /// Manifest entries (the whole list; matched by `path`).
    pub manifest_entries: &'a [ManifestEntry],
    /// Hash algorithm of the manifest header (D7).
    pub algorithm: Algorithm,
    /// Manifest file for the `last_refreshed` stamp (see the docs above).
    pub manifest_path: Option<PathBuf>,
}

/// Refreshes one file in place (REFRESH.md §2 — see the module docs for the
/// normative step order).
///
/// Per-file problems (stat failures, sharing violations, mid-pass IO errors)
/// come back as `Ok` outcomes (`Recheck`/`Skipped`) — the content stays
/// byte-identical on any abort (D1: only the file's own bytes are written),
/// so the caller can move on to the next file. Only invalid configuration
/// (see [`RefreshPolicy::validate`]) is a hard `Err`; the driver validates
/// it before the first file.
///
/// With `policy.dry_run` the pipeline stops after the metadata-only decision
/// step: no file is opened (so `Locked` is not detectable — a documented v1
/// limitation), nothing is read or written, would-be targets return
/// [`RefreshOutcome::WouldRefresh`] and the wear counter stays at zero.
pub fn refresh_file(
    file_ext: &dyn FileExtMeta,
    rel_path: &str,
    abs_path: &Path,
    expected: &RefreshTarget,
    policy: RefreshPolicy,
) -> Result<RefreshFileResult, SgError> {
    policy.validate()?;

    // Step 1: every decision that needs no open handle (also the entire
    // dry-run path).
    match pre_open_decision(file_ext, abs_path, expected) {
        Ok(Some(outcome)) => {
            return Ok(RefreshFileResult {
                rel_path: rel_path.to_owned(),
                outcome,
                hash_after: None,
            })
        }
        Ok(None) => {}
        Err(err) => return Ok(skipped_other(rel_path, err)),
    }

    if policy.dry_run {
        // Metadata-only plan: the file stays untouched, wear stays zero.
        // Locked is not detectable here (detection requires opening — see
        // the module docs).
        return Ok(RefreshFileResult {
            rel_path: rel_path.to_owned(),
            outcome: RefreshOutcome::WouldRefresh {
                bytes_planned: expected.size,
            },
            hash_after: None,
        });
    }

    // Step 2: open for direct write (D2: NO_BUFFERING | WRITE_THROUGH).
    let file = match file_ext.open_direct(abs_path, true) {
        Ok(file) => file,
        Err(SgError::Locked) => return Ok(skipped_reason(rel_path, SkipReason::Locked)),
        Err(err) => return Ok(skipped_other(rel_path, err)),
    };

    // Steps 3–8: the write pass. `run_pass` always closes the handle and
    // never hard-fails the caller.
    let (outcome, hash_after) = run_pass(file_ext, abs_path, expected, policy, file);
    Ok(RefreshFileResult {
        rel_path: rel_path.to_owned(),
        outcome,
        hash_after,
    })
}

/// Metadata-only pre-open decision (REFRESH.md §2 step 1): `None` = proceed,
/// `Some(outcome)` = skip before opening, `Err` = the file could not even be
/// stat'ed (mapped to `Skipped(Other)` by the caller).
fn pre_open_decision(
    file_ext: &dyn FileExtMeta,
    abs_path: &Path,
    expected: &RefreshTarget,
) -> Result<Option<RefreshOutcome>, SgError> {
    // Defense in depth (REFRESH.md §9, D4): verify already excluded sparse /
    // EFS / reparse / cloud files, but a file that changed category between
    // verify and refresh must still never reach the write path.
    let (attrs, reparse_tag) = file_ext.entry_attrs(abs_path)?;
    if let Some(reason) = file_ext.classify_entry(attrs, reparse_tag) {
        return Ok(Some(RefreshOutcome::Skipped(reason)));
    }

    let meta = std::fs::metadata(abs_path)?;
    let mtime = scanner::systemtime_to_unix_nanos(meta.modified()?);
    // Recheck: anything that drifted since verify goes back to
    // re-verification; refresh must never act on stale expectations.
    if meta.len() != expected.size || mtime != expected.mtime_unix_nanos {
        return Ok(Some(RefreshOutcome::Recheck));
    }
    // Read-only attribute: never removed silently (REFRESH.md §9).
    if meta.permissions().readonly() {
        return Ok(Some(RefreshOutcome::Skipped(SkipReason::ReadOnlyAttr)));
    }
    // Empty file: nothing to rewrite (REFRESH.md §9, Skip(Empty)).
    if meta.len() == 0 {
        return Ok(Some(RefreshOutcome::Skipped(SkipReason::Empty)));
    }
    Ok(None)
}

/// Steps 3–8 of the pipeline on an already opened direct write handle
/// (REFRESH.md §2). Always closes `file`; per-file failures degrade to
/// `Skipped(Other)` — mid-pass aborts are content-safe (D1).
fn run_pass(
    file_ext: &dyn FileExtMeta,
    abs_path: &Path,
    expected: &RefreshTarget,
    policy: RefreshPolicy,
    mut file: crate::traits::DirectFile,
) -> (RefreshOutcome, Option<String>) {
    let attempt = || -> Result<(RefreshOutcome, Option<String>), SgError> {
        // Step 3: snapshot BEFORE the first write (D3, REFRESH.md §5).
        let snapshot = file_ext.snapshot_basic(&file.handle())?;

        let mut hasher = hasher(policy.algorithm);
        let mut buf = AlignedBuf::new(policy.buffer_bytes, policy.sector)?;
        // The recheck pinned the size; full chunks cover everything below
        // the last partial chunk boundary.
        let size = expected.size;
        let bulk_end = size - size % policy.buffer_bytes as u64;
        let mut bytes_written: u64 = 0;

        // Step 4: bulk pass — read a chunk, hash it, write the very same
        // bytes back to the very same offset (D1). WRITE_THROUGH delivers
        // each chunk to the medium as it returns.
        let mut offset: u64 = 0;
        while offset < bulk_end {
            let n = file_ext.direct_read(&file, offset, &mut buf)?;
            if n != policy.buffer_bytes {
                // Impossible inside the bulk range: only EOF shortens a
                // direct read, and this range ends below EOF by construction.
                return Err(SgError::Other(format!(
                    "refresh bulk read at offset {offset}: short read {n} of {} bytes",
                    policy.buffer_bytes
                )));
            }
            hasher.update(&buf[..n]);
            file_ext.direct_write(&file, offset, &buf)?;
            bytes_written += n as u64;
            offset += n as u64;
        }

        // Step 5 (REFRESH.md §4, strict order): flush the bulk pass BEFORE
        // the tail is written through the second, buffered handle.
        file_ext.flush_direct(&file)?;

        // Tail [bulk_end, size): read the remaining bytes through the direct
        // handle — always a single short read at EOF because the tail is
        // smaller than the buffer — then rewrite them via the buffered
        // WRITE_THROUGH handle and flush it.
        let tail_len = (size - bulk_end) as usize;
        if tail_len > 0 {
            let n = file_ext.direct_read(&file, bulk_end, &mut buf)?;
            if n != tail_len {
                return Err(SgError::Other(format!(
                    "refresh tail read at offset {bulk_end}: got {n} of {tail_len} bytes"
                )));
            }
            hasher.update(&buf[..n]);
            let mut tail = file_ext.open_tail_write(abs_path)?;
            let written = tail.write_all_at(bulk_end, &buf[..n]);
            let flushed = written.and_then(|_| tail.flush());
            let closed = flushed.and_then(|_| tail.close());
            closed?;
            bytes_written += tail_len as u64;
        }

        // Step 6: §7 re-verify — the hash accumulated over everything read
        // must equal the manifest digest.
        let hash_after = hasher.finalize_hex();
        let outcome = if hash_after == expected.hash {
            RefreshOutcome::Refreshed { bytes_written }
        } else {
            RefreshOutcome::CorruptedAfterRewrite { bytes_written }
        };

        // Step 7 (D3, REFRESH.md §5): restore the snapshot BEFORE the final
        // flush so the four times reach the medium with it; the attributes
        // ride the same call.
        file_ext.restore_basic(&file.handle(), &snapshot)?;
        // Step 8: metadata flush — size and times on the medium.
        file_ext.flush_direct(&file)?;

        // §6 concurrent-change detection: after the restore the stored times
        // equal the snapshot; residual drift proves another process wrote to
        // the file during the pass — not a success.
        let now_basic = file_ext.snapshot_basic(&file.handle())?;
        let outcome = if now_basic.modified != snapshot.modified {
            RefreshOutcome::ConcurrentChange
        } else {
            outcome
        };

        Ok((outcome, Some(hash_after)))
    };

    let attempt_result = attempt();
    // Close errors cannot undo a flushed pass (D2: everything was already
    // write-through); the outcome stands, the close is best-effort.
    let _ = file.close();
    match attempt_result {
        Ok(pair) => pair,
        Err(err) => (
            RefreshOutcome::Skipped(SkipReason::Other(err.to_string())),
            None,
        ),
    }
}

/// Orders the selected targets in place (REFRESH.md §8). The comparator is
/// a total order: ties always break by relative path, so the sequence is
/// deterministic for a given target set.
pub fn order_targets<'a>(targets: &mut [(&'a str, &'a RefreshTarget)], order: RefreshOrder) {
    match order {
        RefreshOrder::Oldest => {
            // Coldest mtime first; ties by path.
            targets.sort_by(|a, b| {
                a.1.mtime_unix_nanos
                    .cmp(&b.1.mtime_unix_nanos)
                    .then_with(|| a.0.cmp(b.0))
            });
        }
        RefreshOrder::Path => {
            targets.sort_by_key(|(rel, _)| *rel);
        }
        RefreshOrder::Size => {
            // Largest first (most charge refreshed per completed file); ties
            // by path.
            targets.sort_by(|a, b| b.1.size.cmp(&a.1.size).then_with(|| a.0.cmp(b.0)));
        }
    }
}

/// Runs a full refresh pass (step 12): selects the targets from the verify
/// result, handles the resume journal, orders them, and processes them on a
/// dedicated rayon pool of `options.parallel` workers — each with its own
/// sector-aligned buffer, so RAM stays constant regardless of file sizes
/// (REFRESH.md §3).
///
/// Fatal errors (`Err`) are configuration or journal/manifest IO problems;
/// every per-file problem is a result category instead (D1 keeps the content
/// safe on any per-file abort). A wear-guard stop is not an error either —
/// it is reported through [`RefreshRun::stopped_by_wear_guard`].
///
/// Finalization (step 12 + owner decision of 2026-12-03): a completed pass
/// removes the journal and stamps `last_refreshed` into the manifest at
/// `deps.manifest_path` (when given and the file exists) — but only when at
/// least one file was physically rewritten (`Refreshed`/
/// `CorruptedAfterRewrite`); a pass where nothing was written (empty target
/// list, only skips/rechecks) leaves the stamp untouched. A wear-guard stop
/// keeps the journal for the resume run and leaves the manifest untouched.
/// Dry-run never creates a journal and never stamps anything.
pub fn refresh_targets(
    verify: &VerifyResult,
    deps: &RefreshDeps<'_>,
    options: RefreshOptions,
    on_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
) -> Result<RefreshRun, SgError> {
    let sector = deps.file_ext.volume_sector_size(&deps.root)? as usize;
    let buffer_bytes = buffer_bytes_from_mib(options.buffer_mib, sector);
    let parallel = clamp_parallel(options.parallel);
    let policy = RefreshPolicy {
        algorithm: deps.algorithm,
        buffer_bytes,
        sector,
        dry_run: options.dry_run,
    };
    // Fail fast on a misaligned buffer before touching any file.
    policy.validate()?;

    let expected: HashMap<&str, RefreshTarget> = deps
        .manifest_entries
        .iter()
        .map(|entry| (entry.path.as_str(), RefreshTarget::from_entry(entry)))
        .collect();

    let now = now_unix_nanos();
    let mut targets: Vec<(&str, &RefreshTarget)> = Vec::new();
    for file in &verify.files {
        // Selection (D5, REFRESH.md §9): Matched files, plus Corrupted ones
        // only as the explicit `--force` override. New/Changed have no valid
        // baseline; Locked/Skipped were excluded by verify already.
        let selected = match file.category {
            VerifyCategory::Matched => true,
            VerifyCategory::Corrupted => options.force,
            _ => false,
        };
        if !selected {
            continue;
        }
        let Some(target) = expected.get(file.rel_path.as_str()) else {
            // Matched/Corrupted imply a manifest entry; drop defensively.
            continue;
        };
        if !options.all && !passes_age_filter(target.mtime_unix_nanos, now, options.age_months) {
            continue;
        }
        targets.push((file.rel_path.as_str(), target));
    }
    let total = targets.len();

    // Pass store (owner feature "Продолжить", 2026-12-06) — skipped
    // entirely by dry-run, which performs zero persistent writes.
    let mut journal_used_resume = false;
    let mut already_done: HashSet<String> = HashSet::new();
    let mut store: Option<PassStore> = None;
    let mut pass_date = String::new();
    if !options.dry_run {
        // Choice resolution: None is the strict CLI form (an unfinished pass
        // REFUSES — the caller must have passed --continue/--fresh); Auto
        // continues one silently; Fresh starts a new pass with a new date;
        // Continue(date) resumes exactly that pass. The catalog is the
        // manifest entry list.
        let catalog_paths: Vec<String> = deps
            .manifest_entries
            .iter()
            .map(|entry| entry.path.clone())
            .collect();
        let (date, start) = match &options.pass {
            None => {
                match passes::detect_unfinished(&deps.root, PassPhase::Refresh, &catalog_paths)? {
                    Some(_) => return Err(SgError::InvalidArgs(PASS_EXISTS_MSG.to_owned())),
                    None => (passes::now_stamp(), PassStart::Fresh),
                }
            }
            Some(PassChoice::Auto) => {
                match passes::detect_unfinished(&deps.root, PassPhase::Refresh, &catalog_paths)? {
                    Some(found) => (found.pass, PassStart::Continue),
                    None => (passes::now_stamp(), PassStart::Fresh),
                }
            }
            Some(PassChoice::Fresh) => (passes::now_stamp(), PassStart::Fresh),
            Some(PassChoice::Continue(date)) => (date.clone(), PassStart::Continue),
        };
        journal_used_resume = start == PassStart::Continue;
        pass_date = date;
        store = Some(PassStore::open(
            &deps.root,
            PassPhase::Refresh,
            &pass_date,
            start,
        )?);
        // Continuation: files already stamped for this pass date are done —
        // the SAME pass X continues with the SAME date (owner requirement
        // 4). Resolutions are retried (a lock may have been released).
        if journal_used_resume {
            already_done = passes::stamped_paths(&deps.root, PassPhase::Refresh, &pass_date)?;
        }
        // Policy resolutions at pass start: a catalog file this pass
        // deliberately does not target gets a record, so it never blocks
        // completion (owner clarification в). The code names the reason:
        // corrupted files are excluded (D5) unless --force, changed/new
        // entries have no stable baseline to re-verify against, locked and
        // scanner-skipped entries cannot be attempted, matched entries
        // outside the age filter are out of this pass's scope.
        //
        // A CONTINUATION never clobbers: the interrupted sub-run's records
        // stand — a `done` stamp of an already rewritten file must survive a
        // narrower re-run scope (otherwise `refresh --continue` without
        // `--all` would overwrite the stamp with `filtered` and the
        // coverage figure would lose the rewritten file), and an old
        // resolution is the reason the file was left for the retry.
        if let Some(opened) = &store {
            let targeted: HashSet<&str> = targets.iter().map(|(rel, _)| *rel).collect();
            let by_path: HashMap<&str, VerifyCategory> = verify
                .files
                .iter()
                .map(|file| (file.rel_path.as_str(), file.category.clone()))
                .collect();
            let already_recorded: HashSet<String> = if journal_used_resume {
                passes::pass_state(&deps.root, PassPhase::Refresh, &pass_date)?
                    .results
                    .into_keys()
                    .collect()
            } else {
                HashSet::new()
            };
            for entry in deps.manifest_entries {
                if targeted.contains(entry.path.as_str()) || already_recorded.contains(&entry.path)
                {
                    continue;
                }
                let code = match by_path.get(entry.path.as_str()) {
                    Some(VerifyCategory::Corrupted) => "corrupted".to_owned(),
                    Some(VerifyCategory::Locked) => "locked".to_owned(),
                    Some(VerifyCategory::New) => "new".to_owned(),
                    Some(VerifyCategory::Changed) => "changed".to_owned(),
                    Some(VerifyCategory::Skipped(reason)) => {
                        format!("skipped:{}", reason.code())
                    }
                    // Matched-but-filtered, or a catalog file the (joined)
                    // verify result does not know: out of this pass's scope.
                    Some(VerifyCategory::Matched) | None => "filtered".to_owned(),
                };
                opened.record(&entry.path, &code)?;
            }
        }
    }

    let pending: Vec<(&str, &RefreshTarget)> = targets
        .iter()
        .copied()
        .filter(|(rel, _)| !already_done.contains(*rel))
        .collect();
    let mut pending = pending;
    order_targets(&mut pending, options.order);

    let planned_bytes: u64 = pending.iter().map(|(_, target)| target.size).sum();
    let progress = ProgressState::new(Instant::now(), pending.len() as u64, planned_bytes);

    let wear_counter = AtomicU64::new(0);
    // Bytes reserved by started (and finished, write-carrying) files — the
    // wear-guard budget ledger. See the reservation comment in the worker
    // below: reservations are placed with a CAS before a file starts, so the
    // ceiling holds at ANY parallelism (step-12 fix after the orchestrator's
    // repro, where a pre-start counter check let every worker pass at once).
    let reserved = AtomicU64::new(0);
    let attempted = AtomicUsize::new(0);
    let guard_hit = AtomicBool::new(false);
    let store_ref = store.as_ref();

    // Own pool with exactly `parallel` workers (REFRESH.md §3): one aligned
    // buffer per worker, allocated per file inside `refresh_file` — the RAM
    // footprint is `parallel × buffer` regardless of file or volume size.
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(parallel)
        .build()
        .map_err(|err| SgError::Other(format!("refresh pool: {err}")))?;
    let planned: Result<Vec<Option<RefreshFileResult>>, SgError> = pool.install(|| {
        pending
            .par_iter()
            .map(
                |(rel, target)| -> Result<Option<RefreshFileResult>, SgError> {
                    let size = target.size;
                    // Wear guard (REFRESH.md §8) — deterministic budget via
                    // reservation. Before a file is started, its planned size
                    // is atomically reserved with a CAS loop: the file starts
                    // only if `reserved + size <= max_writes`; otherwise the
                    // file is refused and the pass is flagged as stopped by
                    // the guard. Because reservation is atomic, the sum of
                    // reservations NEVER exceeds the ceiling at any moment —
                    // with any parallelism — and a total target size above
                    // the ceiling guarantees a stop. Which files fit is
                    // scheduler-dependent; the guarantee is the invariant,
                    // not the file set. A refused file costs nothing (it is
                    // not attempted, not journaled, not stamped).
                    if let Some(max) = options.max_writes {
                        let mut current = reserved.load(Ordering::SeqCst);
                        loop {
                            let exceeds = match current.checked_add(size) {
                                Some(sum) => sum > max,
                                None => true,
                            };
                            if exceeds {
                                guard_hit.store(true, Ordering::Relaxed);
                                return Ok(None);
                            }
                            match reserved.compare_exchange(
                                current,
                                current + size,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            ) {
                                Ok(_) => break,
                                Err(actual) => current = actual,
                            }
                        }
                    }
                    attempted.fetch_add(1, Ordering::Relaxed);
                    let abs_path = deps.root.join(rel);
                    let result = refresh_file(deps.file_ext, rel, &abs_path, target, policy)?;
                    // The ceiling is a ceiling of *planned write launches*
                    // (REFRESH.md §8: "жёсткий потолок" counted by planned
                    // bytes). A file that ended without carrying a write —
                    // `Recheck`, every skip, `ConcurrentChange` — returns its
                    // reservation after completing, so an examined-and-skipped
                    // file never eats the budget for the remaining files. A
                    // dry-run plan (`WouldRefresh`) keeps it: the plan IS the
                    // planned write, and the dry-run must stop exactly where
                    // the real run would.
                    if options.max_writes.is_some()
                        && !matches!(
                            result.outcome,
                            RefreshOutcome::Refreshed { .. }
                                | RefreshOutcome::CorruptedAfterRewrite { .. }
                                | RefreshOutcome::WouldRefresh { .. }
                        )
                    {
                        reserved.fetch_sub(size, Ordering::SeqCst);
                    }
                    // Pass store (owner feature of 2026-12-06, the §6/§7
                    // semantics): a fully rewritten file is stamped `done` —
                    // including CorruptedAfterRewrite (it was rewritten with
                    // its own bytes) — IMMEDIATELY after its pass, so an
                    // interruption loses at most the current file. Every
                    // skip/recheck/concurrent-change gets a resolution that
                    // never blocks completion and is retried on
                    // continuation.
                    if let Some(store) = store_ref {
                        store.record(rel, &refresh_record_code(&result.outcome))?;
                    }
                    let progress_bytes = match result.outcome {
                        RefreshOutcome::WouldRefresh { bytes_planned } => bytes_planned,
                        _ => result.outcome.bytes_written(),
                    };
                    wear_counter.fetch_add(result.outcome.bytes_written(), Ordering::SeqCst);
                    progress.tick(on_progress, progress_bytes);
                    Ok(Some(result))
                },
            )
            .collect()
    });
    let planned = planned?;
    let mut results: Vec<RefreshFileResult> = planned.into_iter().flatten().collect();
    results.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));

    let stopped_by_wear_guard = guard_hit.load(Ordering::Relaxed);
    let wear = WearStats {
        bytes_written: wear_counter.load(Ordering::SeqCst),
    };

    // Finalization: a wear-guard stop leaves the store as is — the stamps
    // ARE the continuation progress — and touches no manifest ("manifest
    // only on full success"). The store itself is NEVER removed on success:
    // it is the coverage record the next session reads ("проход от <дата>,
    // N из M файлов", owner requirement 5). The manifest stamp additionally
    // requires at least one file PHYSICALLY rewritten (owner decision of
    // 2026-12-03, VERDICT.md) and carries the PASS date (owner requirement
    // 2), not the wall-clock time of the end.
    let any_rewritten = results.iter().any(|result| {
        matches!(
            result.outcome,
            RefreshOutcome::Refreshed { .. } | RefreshOutcome::CorruptedAfterRewrite { .. }
        )
    });
    // Coverage facts against the manifest catalog (None for a dry-run).
    let pass_facts_value: Option<PassFacts> = match &store {
        Some(_) => {
            let catalog: Vec<String> = deps
                .manifest_entries
                .iter()
                .map(|entry| entry.path.clone())
                .collect();
            Some(passes::pass_facts(
                &passes::pass_state(&deps.root, PassPhase::Refresh, &pass_date)?,
                &catalog,
            ))
        }
        None => None,
    };
    let pass_complete = pass_facts_value
        .as_ref()
        .is_some_and(|facts| facts.complete);
    if !options.dry_run && !stopped_by_wear_guard && any_rewritten && pass_complete {
        if let Some(manifest_path) = &deps.manifest_path {
            if manifest_path.exists() {
                let parsed: jiff::Timestamp = pass_date.parse().expect("pass date is RFC3339");
                manifest::mark_refreshed(manifest_path, parsed)?;
            }
        }
    }

    Ok(RefreshRun {
        results,
        wear,
        stopped_by_wear_guard,
        processed_of_total: (attempted.load(Ordering::Relaxed), total),
        journal_used_resume,
        pass: pass_facts_value,
    })
}

/// Pass-store record code of a refresh outcome (owner feature of
/// 2026-12-06): `Refreshed` and `CorruptedAfterRewrite` stamp `done` — the
/// bytes were physically rewritten (REFRESH.md §6/§7); every skip, recheck
/// and concurrent-change is a resolution that never blocks completion and is
/// retried by a continuation (no stamp). `WouldRefresh` never reaches the
/// store (a dry-run has none).
fn refresh_record_code(outcome: &RefreshOutcome) -> String {
    match outcome {
        RefreshOutcome::Refreshed { .. } | RefreshOutcome::CorruptedAfterRewrite { .. } => {
            RESULT_DONE.to_owned()
        }
        RefreshOutcome::Recheck => "recheck".to_owned(),
        RefreshOutcome::Skipped(SkipReason::Locked) => "locked".to_owned(),
        RefreshOutcome::Skipped(SkipReason::ReadOnlyAttr) => "readonly".to_owned(),
        RefreshOutcome::Skipped(SkipReason::Empty) => "empty".to_owned(),
        RefreshOutcome::Skipped(reason) => format!("skipped:{}", reason.code()),
        RefreshOutcome::ConcurrentChange => "concurrent".to_owned(),
        RefreshOutcome::WouldRefresh { .. } => RESULT_DONE.to_owned(),
    }
}

/// Shared progress counters between the pool workers and the caller's sink
/// (mirrors the verify pass mechanics).
struct ProgressState {
    files_done: AtomicU64,
    bytes_done: AtomicU64,
    files_total: u64,
    bytes_total: u64,
    start: Instant,
}

impl ProgressState {
    fn new(start: Instant, files_total: u64, bytes_total: u64) -> Self {
        Self {
            files_done: AtomicU64::new(0),
            bytes_done: AtomicU64::new(0),
            files_total,
            bytes_total,
            start,
        }
    }

    /// Records one attempted file and fires the sink when one is installed.
    fn tick(&self, sink: Option<&(dyn Fn(RefreshProgress) + Sync)>, delta: u64) {
        let files_done = self.files_done.fetch_add(1, Ordering::Relaxed) + 1;
        let bytes = self.bytes_done.fetch_add(delta, Ordering::Relaxed) + delta;
        if let Some(sink) = sink {
            let elapsed = self.start.elapsed();
            sink(RefreshProgress {
                files_done,
                files_total: self.files_total,
                bytes_written: bytes,
                bytes_total: self.bytes_total,
                elapsed_secs: elapsed.as_secs_f64(),
                throughput_bps: bytes_per_second(bytes, elapsed),
            });
        }
    }
}

fn bytes_per_second(bytes: u64, elapsed: std::time::Duration) -> f64 {
    let secs = elapsed.as_secs_f64();
    if secs > 0.0 {
        bytes as f64 / secs
    } else {
        0.0
    }
}

/// Builds the machine-contract `result` payload for the `refresh` envelope
/// (UX.md §4): the full verify schema (the pass refresh is based on) plus a
/// `refresh` key carrying the [`RefreshRun`] schema. Field order inside the
/// JSON object follows serde_json's sorted-map order and is pinned by the
/// golden tests.
pub fn build_refresh_result_json(
    verify: &crate::verify::VerifyRun,
    refresh: &RefreshRun,
) -> serde_json::Value {
    let mut value = crate::verify::build_result_json(verify);
    let object = value
        .as_object_mut()
        .expect("the verify result payload is a JSON object");
    object.insert(
        "refresh".to_owned(),
        serde_json::to_value(refresh).expect("RefreshRun serialization cannot fail"),
    );
    value
}

/// Human-readable one-pass summary (EN; the language question is tracked in
/// STATUS.md until the wizard step): outcome counts, written volume and the
/// "processed X of Y" pair, plus the wear-guard/resume notes.
pub fn render_summary(run: &RefreshRun) -> String {
    let mut refreshed = 0u64;
    let mut corrupt = 0u64;
    let mut skipped = 0u64;
    let mut recheck = 0u64;
    let mut concurrent = 0u64;
    let mut planned = 0u64;
    for result in &run.results {
        match result.outcome {
            RefreshOutcome::Refreshed { .. } => refreshed += 1,
            RefreshOutcome::WouldRefresh { .. } => planned += 1,
            RefreshOutcome::Recheck => recheck += 1,
            RefreshOutcome::Skipped(_) => skipped += 1,
            RefreshOutcome::CorruptedAfterRewrite { .. } => corrupt += 1,
            RefreshOutcome::ConcurrentChange => concurrent += 1,
        }
    }
    let mut lines = Vec::new();
    if planned > 0 || (refreshed + corrupt == 0 && run.wear.bytes_written == 0) {
        lines.push(format!(
            "Dry run (nothing written): {planned} would refresh, {skipped} skipped, {recheck} recheck"
        ));
    } else {
        lines.push(format!(
            "Refresh: {refreshed} refreshed, {corrupt} corrupt-after-rewrite, \
             {skipped} skipped, {recheck} recheck, {concurrent} concurrent-change"
        ));
        lines.push(format!(
            "Written {}; processed {} of {}",
            format_bytes(run.wear.bytes_written),
            run.processed_of_total.0,
            run.processed_of_total.1
        ));
    }
    if run.journal_used_resume {
        lines.push("Continued the earlier interrupted pass".to_owned());
    }
    if run.stopped_by_wear_guard {
        lines.push(
            "Stopped by wear guard (--max-writes): rerun with --continue to resume".to_owned(),
        );
    }
    lines.join("\n")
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

/// Cold-file filter (REFRESH.md §10 `--age`): true when the file's mtime is
/// at least `months` old. The boundary is **inclusive** — a file exactly
/// `months` old qualifies (documented and pinned by a unit test). `None`
/// means "every file"; a non-finite or negative `months` also passes
/// everything through.
pub fn passes_age_filter(
    mtime_unix_nanos: i128,
    now_unix_nanos: i128,
    months: Option<f64>,
) -> bool {
    let Some(months) = months else {
        return true;
    };
    if !months.is_finite() || months <= 0.0 {
        return true;
    }
    let threshold_nanos = (months * SECONDS_PER_MONTH * 1_000_000_000.0) as i128;
    now_unix_nanos - mtime_unix_nanos >= threshold_nanos
}

fn now_unix_nanos() -> i128 {
    scanner::systemtime_to_unix_nanos(SystemTime::now())
}

fn skipped_other(rel_path: &str, err: SgError) -> RefreshFileResult {
    skipped_reason(rel_path, SkipReason::Other(err.to_string()))
}

fn skipped_reason(rel_path: &str, reason: SkipReason) -> RefreshFileResult {
    RefreshFileResult {
        rel_path: rel_path.to_owned(),
        outcome: RefreshOutcome::Skipped(reason),
        hash_after: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passes::{self, PassChoice, PassStart, RESULT_DONE};
    use crate::traits::{BasicInfo, DirectFile, RawFileHandle, SymlinkCheck, TailFile};
    use std::collections::HashSet;
    use std::fs;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    /// Refresh records of the store (phase Refresh only), in file order.
    fn refresh_records(dir: &TempDir) -> Vec<crate::passes::PassRecord> {
        passes::read_records(&passes::passes_path(dir.path()))
            .expect("store readable")
            .into_iter()
            .filter(|record| record.phase == PassPhase::Refresh)
            .collect()
    }

    // ---- mock platform backend -------------------------------------------

    /// In-memory "medium": direct reads and writes land here instead of a
    /// real device, so the pipeline's byte flow and event order are fully
    /// observable while recheck/snapshot still exercise real std metadata.
    #[derive(Default)]
    struct Device {
        contents: HashMap<String, Vec<u8>>,
        direct_opens: usize,
        bulk_writes: usize,
        tail_writes: usize,
        /// Ordered interesting events: "bulk_write", "flush_bulk",
        /// "tail_write", "tail_flush".
        events: Vec<&'static str>,
    }

    /// [`FileExtMeta`] mock: metadata decisions run against real tempdir
    /// files (std), the medium is the shared in-memory [`Device`].
    struct MockExt {
        device: Arc<Mutex<Device>>,
        handles: Arc<Mutex<HashMap<u64, String>>>,
        snapshots: Arc<Mutex<HashMap<u64, usize>>>,
        locked: HashSet<String>,
        /// Files whose served content is corrupted on read (bit rot between
        /// verify and refresh).
        corrupt_read: HashSet<String>,
        /// Simulates a foreign writer: from the second snapshot on, the
        /// mtime drifts from the snapshot (REFRESH.md §6).
        concurrent: bool,
        next_handle: AtomicU64,
        /// Largest read-buffer length the pipeline ever handed over (the
        /// RAM-constancy probe of invariant №12, TESTING.md §2).
        read_buf_max: AtomicUsize,
    }

    impl MockExt {
        fn new() -> Self {
            Self {
                device: Arc::new(Mutex::new(Device::default())),
                handles: Arc::new(Mutex::new(HashMap::new())),
                snapshots: Arc::new(Mutex::new(HashMap::new())),
                locked: HashSet::new(),
                corrupt_read: HashSet::new(),
                concurrent: false,
                next_handle: AtomicU64::new(1),
                read_buf_max: AtomicUsize::new(0),
            }
        }

        fn with_locked(mut self, name: &str) -> Self {
            self.locked.insert(name.to_owned());
            self
        }

        fn with_corrupt_read(mut self, name: &str) -> Self {
            self.corrupt_read.insert(name.to_owned());
            self
        }

        fn with_concurrent(mut self) -> Self {
            self.concurrent = true;
            self
        }

        fn path_of(&self, handle: RawFileHandle) -> String {
            self.handles
                .lock()
                .expect("handle map")
                .get(&(handle.0 as u64))
                .cloned()
                .expect("open handle")
        }

        /// Sets of `locked`/`corrupt_read` are registered by file NAME (the
        /// fixtures never reuse a name), so lookups normalize full paths.
        fn name_of(path: &Path) -> String {
            path.file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default()
        }
    }

    fn mock_close(handle: RawFileHandle) -> bool {
        handle.0 >= 0
    }

    impl FileExtMeta for MockExt {
        fn snapshot_basic(&self, h: &RawFileHandle) -> Result<BasicInfo, SgError> {
            let path = self.path_of(*h);
            let meta = fs::metadata(&path)?;
            let nanos = |t: std::io::Result<std::time::SystemTime>| {
                scanner::systemtime_to_unix_nanos(t.expect("time field"))
            };
            let mut info = BasicInfo {
                created: nanos(meta.created()),
                accessed: nanos(meta.accessed()),
                modified: nanos(meta.modified()),
                changed: nanos(meta.modified()), // std has no ChangeTime
                attrs: 0x20,                     // ARCHIVE
            };
            let mut snapshots = self.snapshots.lock().expect("snapshot map");
            let count = snapshots.entry(h.0 as u64).or_insert(0);
            *count += 1;
            if self.concurrent && *count >= 2 {
                // The foreign writer touched the file during our pass.
                info.modified += 1_000;
                info.changed += 1_000;
            }
            Ok(info)
        }

        fn restore_basic(&self, _h: &RawFileHandle, _b: &BasicInfo) -> Result<(), SgError> {
            // The mock medium never changes real timestamps, so the restore
            // is a no-op here; the real behaviour is pinned by real_fs tests.
            Ok(())
        }

        fn reparse_target(&self, _path: &Path) -> SymlinkCheck {
            SymlinkCheck::Target("target".to_owned())
        }

        fn classify_entry(&self, attrs: u32, tag: Option<u32>) -> Option<SkipReason> {
            if let Some(tag) = tag {
                return Some(SkipReason::Reparse { tag });
            }
            if attrs & 0x0000_0200 != 0 {
                return Some(SkipReason::Sparse);
            }
            if attrs & 0x0000_4000 != 0 {
                return Some(SkipReason::Encrypted);
            }
            None
        }

        fn entry_attrs(&self, path: &Path) -> Result<(u32, Option<u32>), SgError> {
            // Plain files only in these fixtures; D4 categories are exercised
            // through `classify_entry` in verify/scanner tests already.
            let _ = path;
            Ok((0x20, None))
        }

        fn open_direct(&self, path: &Path, write: bool) -> Result<DirectFile, SgError> {
            let key = path.to_string_lossy().into_owned();
            if self.locked.contains(&Self::name_of(path)) {
                return Err(SgError::Locked);
            }
            {
                let mut device = self.device.lock().expect("device");
                device.direct_opens += 1;
                device
                    .contents
                    .entry(key.clone())
                    .or_insert_with(|| fs::read(&key).unwrap_or_default());
            }
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles
                .lock()
                .expect("handle map")
                .insert(id, key.clone());
            Ok(DirectFile::new(RawFileHandle(id as i64), write, mock_close))
        }

        fn direct_read(
            &self,
            file: &DirectFile,
            offset: u64,
            buf: &mut AlignedBuf,
        ) -> Result<usize, SgError> {
            let key = self.path_of(file.handle());
            let mut device = self.device.lock().expect("device");
            let content = device.contents.entry(key.clone()).or_default();
            let start = offset as usize;
            if start >= content.len() {
                return Ok(0);
            }
            let n = content.len().saturating_sub(start).min(buf.len());
            self.read_buf_max.fetch_max(buf.len(), Ordering::Relaxed);
            buf[..n].copy_from_slice(&content[start..start + n]);
            if self.corrupt_read.contains(&Self::name_of(Path::new(&key))) && n > 0 {
                buf[0] ^= 0xFF; // bit rot served by the "medium"
            }
            Ok(n)
        }

        fn direct_write(
            &self,
            file: &DirectFile,
            offset: u64,
            buf: &AlignedBuf,
        ) -> Result<(), SgError> {
            let key = self.path_of(file.handle());
            let mut device = self.device.lock().expect("device");
            let content = device.contents.entry(key).or_default();
            let start = offset as usize;
            if content.len() < start + buf.len() {
                content.resize(start + buf.len(), 0);
            }
            content[start..start + buf.len()].copy_from_slice(buf);
            device.bulk_writes += 1;
            device.events.push("bulk_write");
            Ok(())
        }

        fn flush_direct(&self, _file: &DirectFile) -> Result<(), SgError> {
            self.device
                .lock()
                .expect("device")
                .events
                .push("flush_bulk");
            Ok(())
        }

        fn open_tail_write(&self, path: &Path) -> Result<TailFile, SgError> {
            let key = path.to_string_lossy().into_owned();
            if self.locked.contains(&Self::name_of(path)) {
                return Err(SgError::Locked);
            }
            {
                let mut device = self.device.lock().expect("device");
                device
                    .contents
                    .entry(key.clone())
                    .or_insert_with(|| fs::read(&key).unwrap_or_default());
            }
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles
                .lock()
                .expect("handle map")
                .insert(id, key.clone());

            let device = Arc::clone(&self.device);
            let handles = Arc::clone(&self.handles);
            let writer =
                move |h: RawFileHandle, offset: u64, buf: &[u8]| -> Result<usize, SgError> {
                    let key = handles
                        .lock()
                        .expect("handle map")
                        .get(&(h.0 as u64))
                        .cloned()
                        .expect("open handle");
                    let mut device = device.lock().expect("device");
                    let content = device.contents.entry(key).or_default();
                    let start = offset as usize;
                    if content.len() < start + buf.len() {
                        content.resize(start + buf.len(), 0);
                    }
                    content[start..start + buf.len()].copy_from_slice(buf);
                    device.tail_writes += 1;
                    device.events.push("tail_write");
                    Ok(buf.len())
                };
            let device = Arc::clone(&self.device);
            let flusher = move |_h: RawFileHandle| -> Result<(), SgError> {
                device.lock().expect("device").events.push("tail_flush");
                Ok(())
            };
            Ok(TailFile::new(
                RawFileHandle(id as i64),
                Box::new(writer),
                Box::new(flusher),
                mock_close,
            ))
        }

        fn volume_sector_size(&self, _root: &Path) -> Result<u32, SgError> {
            Ok(512)
        }
    }

    // ---- helpers -----------------------------------------------------------

    const SECTOR: usize = 512;

    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i % 251) as u8).collect()
    }

    /// Creates a tempdir file and its matching expectation (hash over the
    /// real content, size and mtime from the real metadata).
    fn fixture(dir: &TempDir, rel: &str, content: &[u8]) -> (PathBuf, RefreshTarget) {
        let path = dir.path().join(rel);
        fs::write(&path, content).expect("write fixture");
        let target = target_for(&path);
        (path, target)
    }

    fn target_for(path: &Path) -> RefreshTarget {
        let content = fs::read(path).expect("read fixture");
        let mut hasher = hasher(Algorithm::Blake3);
        hasher.update(&content);
        RefreshTarget {
            hash: hasher.finalize_hex(),
            size: content.len() as u64,
            mtime_unix_nanos: scanner::systemtime_to_unix_nanos(
                fs::metadata(path).expect("meta").modified().expect("mtime"),
            ),
        }
    }

    fn refresh(
        dir: &TempDir,
        rel: &str,
        expected: &RefreshTarget,
        ext: &MockExt,
    ) -> RefreshFileResult {
        refresh_file(
            ext,
            rel,
            &dir.path().join(rel),
            expected,
            RefreshPolicy {
                algorithm: Algorithm::Blake3,
                buffer_bytes: 1024, // two sectors per chunk: bulk + tail coverage
                sector: SECTOR,
                dry_run: false,
            },
        )
        .expect("refresh_file must not hard-fail on per-file outcomes")
    }

    fn on_medium(ext: &MockExt, path: &Path) -> Vec<u8> {
        ext.device
            .lock()
            .expect("device")
            .contents
            .get(&path.to_string_lossy().into_owned())
            .cloned()
            .expect("file was opened at least once")
    }

    fn dry_run(
        dir: &TempDir,
        rel: &str,
        expected: &RefreshTarget,
        ext: &MockExt,
    ) -> RefreshFileResult {
        refresh_file(
            ext,
            rel,
            &dir.path().join(rel),
            expected,
            RefreshPolicy {
                algorithm: Algorithm::Blake3,
                buffer_bytes: 1024,
                sector: SECTOR,
                dry_run: true,
            },
        )
        .expect("dry-run never hard-fails")
    }

    // ---- pipeline behaviour ------------------------------------------------

    #[test]
    fn refreshed_pass_rewrites_identical_bytes_and_hash_matches() {
        let dir = tempfile::tempdir().expect("tempdir");
        let content = pattern(5000); // 4 full 1024-byte chunks + a 904-byte tail
        let (path, expected) = fixture(&dir, "f.bin", &content);
        let ext = MockExt::new();

        let result = refresh(&dir, "f.bin", &expected, &ext);

        assert_eq!(
            result.outcome,
            RefreshOutcome::Refreshed {
                bytes_written: 5000
            }
        );
        assert_eq!(result.hash_after.as_deref(), Some(expected.hash.as_str()));
        // The medium holds exactly the original bytes, byte for byte.
        assert_eq!(on_medium(&ext, &path), content);
        let device = ext.device.lock().expect("device");
        assert_eq!(device.bulk_writes, 4);
        assert_eq!(device.tail_writes, 1);
    }

    #[test]
    fn tail_only_file_goes_entirely_through_the_tail_handle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let content = b"tiny".to_vec(); // < sector: bulk_end == 0
        let (path, expected) = fixture(&dir, "tiny.bin", &content);
        let ext = MockExt::new();

        let result = refresh(&dir, "tiny.bin", &expected, &ext);

        assert_eq!(
            result.outcome,
            RefreshOutcome::Refreshed { bytes_written: 4 }
        );
        assert_eq!(on_medium(&ext, &path), content);
        let device = ext.device.lock().expect("device");
        assert_eq!(device.bulk_writes, 0, "no bulk chunks below one buffer");
        assert_eq!(device.tail_writes, 1);
    }

    #[test]
    fn medium_order_is_bulk_writes_then_flush_then_tail_then_flush() {
        // REFRESH.md §4: the sequence bulk → FlushFileBuffers(bulk) → tail →
        // flush(tail) is normative; pin it as observed event order.
        let dir = tempfile::tempdir().expect("tempdir");
        let content = pattern(5000);
        let (path, expected) = fixture(&dir, "order.bin", &content);
        let ext = MockExt::new();

        let result = refresh(&dir, "order.bin", &expected, &ext);
        assert!(matches!(result.outcome, RefreshOutcome::Refreshed { .. }));

        let events: Vec<&'static str> = ext.device.lock().expect("device").events.clone();
        let flush_bulk = events
            .iter()
            .position(|&e| e == "flush_bulk")
            .expect("bulk flush happened");
        let first_tail = events
            .iter()
            .position(|&e| e == "tail_write")
            .expect("tail write happened");
        let tail_flush = events
            .iter()
            .position(|&e| e == "tail_flush")
            .expect("tail flush happened");
        let last_bulk = events
            .iter()
            .rposition(|&e| e == "bulk_write")
            .expect("bulk writes happened");
        assert!(
            last_bulk < flush_bulk && flush_bulk < first_tail && first_tail < tail_flush,
            "events must be bulk* < flush_bulk < tail_write < tail_flush: {events:?}"
        );
        // The pass closes with the metadata flush (restore before flush, §5).
        assert_eq!(
            events.last().copied(),
            Some("flush_bulk"),
            "the final metadata flush closes the sequence: {events:?}"
        );
        let _ = path;
    }

    #[test]
    fn recheck_on_size_drift_and_on_mtime_drift_never_opens() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Size drifted after verify.
        let (path_a, expected_a) = fixture(&dir, "grown.bin", &pattern(300));
        fs::write(&path_a, pattern(301)).expect("grow the file");
        let ext_a = MockExt::new();
        let result = refresh(&dir, "grown.bin", &expected_a, &ext_a);
        assert_eq!(result.outcome, RefreshOutcome::Recheck);
        assert_eq!(result.hash_after, None);
        assert_eq!(ext_a.device.lock().expect("device").direct_opens, 0);

        // Only the mtime drifted after verify (content untouched).
        let (path_b, expected_b) = fixture(&dir, "touched.bin", &pattern(300));
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&path_b)
            .expect("open for touch");
        file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000))
            .expect("touch");
        drop(file);
        let ext_b = MockExt::new();
        let result = refresh(&dir, "touched.bin", &expected_b, &ext_b);
        assert_eq!(result.outcome, RefreshOutcome::Recheck);
        assert_eq!(ext_b.device.lock().expect("device").direct_opens, 0);
    }

    #[test]
    fn readonly_attribute_and_empty_size_are_skipped() {
        let dir = tempfile::tempdir().expect("tempdir");

        let (path_ro, expected_ro) = fixture(&dir, "ro.bin", &pattern(100));
        let mut perms = fs::metadata(&path_ro).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path_ro, perms).expect("set readonly");
        let ext_ro = MockExt::new();
        let result = refresh(&dir, "ro.bin", &expected_ro, &ext_ro);
        assert_eq!(
            result.outcome,
            RefreshOutcome::Skipped(SkipReason::ReadOnlyAttr)
        );
        assert_eq!(ext_ro.device.lock().expect("device").direct_opens, 0);

        let (_path_empty, expected_empty) = fixture(&dir, "empty.bin", b"");
        let ext_empty = MockExt::new();
        let result = refresh(&dir, "empty.bin", &expected_empty, &ext_empty);
        assert_eq!(result.outcome, RefreshOutcome::Skipped(SkipReason::Empty));
        assert_eq!(ext_empty.device.lock().expect("device").direct_opens, 0);
    }

    #[test]
    fn locked_file_is_skipped_with_the_locked_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_path, expected) = fixture(&dir, "held.bin", &pattern(100));
        let ext = MockExt::new().with_locked("held.bin");

        let result = refresh(&dir, "held.bin", &expected, &ext);

        assert_eq!(result.outcome, RefreshOutcome::Skipped(SkipReason::Locked));
        assert_eq!(result.hash_after, None);
    }

    #[test]
    fn corrupted_content_is_rewritten_but_flagged_corrupted() {
        // §7: the medium serves corrupted bytes; the very same bytes are
        // rewritten (content-safe), but the outcome is CorruptedAfterRewrite
        // and the hash_after differs from the manifest digest (D5).
        let dir = tempfile::tempdir().expect("tempdir");
        let content = pattern(1000);
        let (path, expected) = fixture(&dir, "rot.bin", &content);
        let ext = MockExt::new().with_corrupt_read("rot.bin");

        let result = refresh(&dir, "rot.bin", &expected, &ext);

        let bytes_written = match &result.outcome {
            RefreshOutcome::CorruptedAfterRewrite { bytes_written } => *bytes_written,
            other => panic!("expected CorruptedAfterRewrite, got {other:?}"),
        };
        assert_eq!(bytes_written, 1000);
        let hash_after = result.hash_after.expect("full pass keeps the hash");
        assert_ne!(hash_after, expected.hash);
        // The corrupted bytes were faithfully written back (harmless rewrite).
        assert_ne!(on_medium(&ext, &path), content, "a bit was flipped");
        assert_eq!(on_medium(&ext, &path).len(), content.len());
        assert_eq!(result.outcome.bytes_written(), 1000, "wear counts");
    }

    #[test]
    fn concurrent_change_during_the_pass_is_detected() {
        // §6: a foreign writer shows up as mtime drift between the restore
        // and the closing snapshot; the pass is complete but not a success.
        let dir = tempfile::tempdir().expect("tempdir");
        let content = pattern(2000);
        let (_path, expected) = fixture(&dir, "live.bin", &content);
        let ext = MockExt::new().with_concurrent();

        let result = refresh(&dir, "live.bin", &expected, &ext);

        assert_eq!(result.outcome, RefreshOutcome::ConcurrentChange);
        assert_eq!(result.hash_after, Some(expected.hash.clone()));
        assert_eq!(
            result.outcome.bytes_written(),
            0,
            "not counted as written work"
        );
    }

    // ---- dry-run ------------------------------------------------------------

    #[test]
    fn dry_run_opens_nothing_writes_nothing_and_plans_the_volume() {
        let dir = tempfile::tempdir().expect("tempdir");
        let content = pattern(5000);
        let (path, expected) = fixture(&dir, "plan.bin", &content);
        let ext = MockExt::new();

        let result = dry_run(&dir, "plan.bin", &expected, &ext);

        assert_eq!(
            result.outcome,
            RefreshOutcome::WouldRefresh {
                bytes_planned: 5000
            }
        );
        assert_eq!(result.hash_after, None);
        let device = ext.device.lock().expect("device");
        assert_eq!(
            device.direct_opens, 0,
            "dry-run must not open the file at all"
        );
        assert_eq!(device.bulk_writes + device.tail_writes, 0);
        assert!(device.events.is_empty());
        drop(device);
        // Real file untouched: content byte-equal, mtime unchanged.
        assert_eq!(fs::read(&path).expect("read"), content);
        let meta = fs::metadata(&path).expect("meta");
        assert_eq!(
            scanner::systemtime_to_unix_nanos(meta.modified().expect("mtime")),
            expected.mtime_unix_nanos
        );
    }

    #[test]
    fn dry_run_still_classifies_recheck_and_readonly_but_not_locked() {
        let dir = tempfile::tempdir().expect("tempdir");

        // Metadata decisions still run.
        let (path_ro, expected_ro) = fixture(&dir, "ro.bin", &pattern(10));
        let mut perms = fs::metadata(&path_ro).expect("meta").permissions();
        perms.set_readonly(true);
        fs::set_permissions(&path_ro, perms).expect("set readonly");
        let ext_ro = MockExt::new();
        assert_eq!(
            dry_run(&dir, "ro.bin", &expected_ro, &ext_ro).outcome,
            RefreshOutcome::Skipped(SkipReason::ReadOnlyAttr)
        );

        let (_path_drift, expected_drift) = fixture(&dir, "drift.bin", &pattern(10));
        let ext_drift = MockExt::new();
        let mut stale = expected_drift.clone();
        stale.size += 1; // expectation no longer matches reality
        assert_eq!(
            dry_run(&dir, "drift.bin", &stale, &ext_drift).outcome,
            RefreshOutcome::Recheck
        );

        // Documented v1 limitation: with no open, Locked is undetectable in
        // dry-run — the file still plans as WouldRefresh (and stays untouched).
        let (_path_lock, expected_lock) = fixture(&dir, "lock.bin", &pattern(10));
        let ext_lock = MockExt::new().with_locked("lock.bin");
        assert_eq!(
            dry_run(&dir, "lock.bin", &expected_lock, &ext_lock).outcome,
            RefreshOutcome::WouldRefresh { bytes_planned: 10 }
        );
    }

    // ---- driver: selection, age filter, ordering ----------------------------

    /// Builds a verify result with exactly the given matched paths (all as
    /// `Matched`); extra non-matched entries can be appended by the caller.
    fn matched_result(paths: &[&str]) -> VerifyResult {
        VerifyResult {
            files: paths
                .iter()
                .map(|rel| crate::verify::VerifyFileResult {
                    rel_path: (*rel).to_owned(),
                    category: VerifyCategory::Matched,
                    size: 1,
                    hash: Some("h".to_owned()),
                })
                .collect(),
            stats: crate::verify::VerifyStats::default(),
            warnings: Vec::new(),
        }
    }

    fn deps<'a>(
        dir: &TempDir,
        ext: &'a MockExt,
        entries: &'a [ManifestEntry],
        manifest_path: Option<PathBuf>,
    ) -> RefreshDeps<'a> {
        RefreshDeps {
            file_ext: ext,
            root: dir.path().to_path_buf(),
            manifest_entries: entries,
            algorithm: Algorithm::Blake3,
            manifest_path,
        }
    }

    /// Manifest entries for the given relative names (real hash/size/mtime).
    fn entries_for(dir: &TempDir, rels: &[&str]) -> Vec<ManifestEntry> {
        rels.iter()
            .map(|rel| {
                let target = target_for(&dir.path().join(rel));
                ManifestEntry {
                    path: (*rel).to_owned(),
                    size: target.size,
                    mtime_unix_nanos: target.mtime_unix_nanos,
                    hash: target.hash,
                }
            })
            .collect()
    }

    /// Standard six-file fixture (see the selection test): a/f old Matched,
    /// b Corrupted, c New, d young Matched, e Changed.
    fn selection_fixture() -> (TempDir, VerifyResult, Vec<ManifestEntry>) {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = now_unix_nanos();
        let old = now - (7.0 * SECONDS_PER_MONTH * 1_000_000_000.0) as i128;
        for rel in ["a.bin", "b.bin", "c.bin", "d.bin", "e.bin", "f.bin"] {
            fs::write(dir.path().join(rel), pattern(100)).expect("fixture");
        }
        let set_old = |name: &str| {
            let file = fs::OpenOptions::new()
                .write(true)
                .open(dir.path().join(name))
                .expect("open");
            file.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_nanos(old as u64))
                .expect("set old mtime");
        };
        set_old("a.bin");
        set_old("f.bin");

        let mut files = matched_result(&["a.bin", "f.bin", "d.bin"]);
        files.files.push(crate::verify::VerifyFileResult {
            rel_path: "b.bin".to_owned(),
            category: VerifyCategory::Corrupted,
            size: 100,
            hash: Some("rot".to_owned()),
        });
        files.files.push(crate::verify::VerifyFileResult {
            rel_path: "c.bin".to_owned(),
            category: VerifyCategory::New,
            size: 100,
            hash: Some("new".to_owned()),
        });
        files.files.push(crate::verify::VerifyFileResult {
            rel_path: "e.bin".to_owned(),
            category: VerifyCategory::Changed,
            size: 100,
            hash: Some("edit".to_owned()),
        });
        let entries = entries_for(&dir, &["a.bin", "d.bin", "f.bin", "b.bin"]);
        (dir, files, entries)
    }

    #[test]
    fn driver_selects_matched_only_with_age_and_all_and_sorts_results() {
        let (dir, files, entries) = selection_fixture();
        let ext = MockExt::new();

        // Matched + age: only a.bin and f.bin (b is Corrupted — D5, c is New,
        // d is too young, e is Changed); results are sorted by rel_path.
        // The 1 MiB buffer covers a 100-byte file in one tail write.
        let options = RefreshOptions {
            age_months: Some(6.0),
            order: RefreshOrder::Path,
            buffer_mib: 1,
            ..RefreshOptions::default()
        };
        let run = refresh_targets(&files, &deps(&dir, &ext, &entries, None), options, None)
            .expect("driver run");
        let rels: Vec<&str> = run.results.iter().map(|r| r.rel_path.as_str()).collect();
        assert_eq!(rels, ["a.bin", "f.bin"]);
        for result in &run.results {
            assert!(matches!(
                result.outcome,
                RefreshOutcome::Refreshed { bytes_written: 100 }
            ));
        }
        assert_eq!(run.wear.bytes_written, 200);
        assert_eq!(run.processed_of_total, (2, 2));
        assert!(!run.stopped_by_wear_guard);
        assert!(!run.journal_used_resume);
        // The completed pass leaves its coverage record in the store.
        assert!(passes::store_exists(dir.path()));

        // all = true ignores the age filter: d.bin joins, still sorted.
        let run_all = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("driver run all");
        let rels_all: Vec<&str> = run_all
            .results
            .iter()
            .map(|r| r.rel_path.as_str())
            .collect();
        assert_eq!(rels_all, ["a.bin", "d.bin", "f.bin"]);
        assert_eq!(run_all.wear.bytes_written, 300);

        // Dry-run through the driver: plans only, wear stays zero, no
        // journal is created and the medium write counters do not move.
        let writes_before = {
            let device = ext.device.lock().expect("device");
            device.bulk_writes + device.tail_writes
        };
        assert_eq!(
            writes_before, 5,
            "two real runs: 2 + 3 small files, one tail write each"
        );
        // A dry-run adds no records to the store the real runs created.
        let records_before_dry = refresh_records(&dir);
        let dry = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                age_months: Some(6.0),
                dry_run: true,
                order: RefreshOrder::Path,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("driver dry run");
        assert!(dry
            .results
            .iter()
            .all(|r| r.outcome == RefreshOutcome::WouldRefresh { bytes_planned: 100 }));
        assert_eq!(dry.wear.bytes_written, 0);
        assert_eq!(dry.processed_of_total, (2, 2));
        assert!(
            refresh_records(&dir) == records_before_dry,
            "dry-run writes nothing"
        );
        let device = ext.device.lock().expect("device");
        assert_eq!(
            device.bulk_writes + device.tail_writes,
            writes_before,
            "the dry run must not write"
        );
    }

    #[test]
    fn force_includes_corrupted_files_and_marks_them_in_the_journal() {
        let (dir, files, entries) = selection_fixture();
        // Give the corrupted file a real recheckable expectation (size and
        // mtime from the file, but the stale manifest hash stays wrong —
        // that is what makes it "corrupted").
        let b_target = target_for(&dir.path().join("b.bin"));
        let stale = ManifestEntry {
            path: "b.bin".to_owned(),
            size: b_target.size,
            mtime_unix_nanos: b_target.mtime_unix_nanos,
            hash: "stale-not-the-content".to_owned(),
        };
        let mut entries = entries;
        entries.retain(|e| e.path != "b.bin");
        entries.push(stale);

        // Without force: the Corrupted file is not a target (D5).
        let ext = MockExt::new();
        let plain = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run without force");
        assert!(plain.results.iter().all(|r| r.rel_path != "b.bin"));
        assert!(!plain.results.is_empty());

        // With force: the Corrupted file is rewritten knowingly and comes
        // back as CorruptedAfterRewrite (the content was already bad — D5).
        let ext_f = MockExt::new();
        let forced = refresh_targets(
            &files,
            &deps(&dir, &ext_f, &entries, None),
            RefreshOptions {
                all: true,
                force: true,
                order: RefreshOrder::Path,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run with force");
        let b = forced
            .results
            .iter()
            .find(|r| r.rel_path == "b.bin")
            .expect("b.bin must be a target with force");
        assert!(matches!(
            b.outcome,
            RefreshOutcome::CorruptedAfterRewrite { bytes_written: 100 }
        ));
        assert_ne!(b.hash_after.as_deref(), Some("stale-not-the-content"));
    }

    #[test]
    fn order_targets_sorts_by_oldest_path_and_size_with_path_ties() {
        let mk = |mtime: i128, size: u64| RefreshTarget {
            hash: "h".to_owned(),
            size,
            mtime_unix_nanos: mtime,
        };
        let names = ["a.bin", "m.bin", "z.bin"];
        let targets = [mk(3000, 10), mk(1000, 50), mk(2000, 10)];
        let refs: Vec<(&str, &RefreshTarget)> = names
            .iter()
            .zip(targets.iter())
            .map(|(n, t)| (*n, t))
            .collect();
        let mut list = refs;

        // Oldest: coldest mtime first; the equal-size pair stays path-ordered.
        order_targets(&mut list, RefreshOrder::Oldest);
        assert_eq!(
            list.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            ["m.bin", "z.bin", "a.bin"]
        );

        // Path: plain lexicographic.
        order_targets(&mut list, RefreshOrder::Path);
        assert_eq!(
            list.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            ["a.bin", "m.bin", "z.bin"]
        );

        // Size: largest first; the equal-size tie breaks by path (z > m →
        // m first).
        let targets2 = [mk(3000, 10), mk(1000, 50), mk(2000, 10)];
        let mut list2: Vec<(&str, &RefreshTarget)> = names
            .iter()
            .zip(targets2.iter())
            .map(|(n, t)| (*n, t))
            .collect();
        order_targets(&mut list2, RefreshOrder::Size);
        assert_eq!(
            list2.iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            ["m.bin", "a.bin", "z.bin"]
        );
    }

    #[test]
    fn driver_order_changes_the_processing_sequence() {
        // Oldest-first is the default: with a wear cap that fits exactly one
        // file, the coldest file is the one that gets processed.
        let dir = tempfile::tempdir().expect("tempdir");
        let now = now_unix_nanos();
        let mk_cold = |name: &str, age_secs: i128| {
            fs::write(dir.path().join(name), pattern(100)).expect("fixture");
            let file = fs::OpenOptions::new()
                .write(true)
                .open(dir.path().join(name))
                .expect("open");
            file.set_modified(
                std::time::UNIX_EPOCH
                    + std::time::Duration::from_nanos((now - age_secs * 1_000_000_000) as u64),
            )
            .expect("set mtime");
        };
        mk_cold("young.bin", 60);
        mk_cold("old.bin", 3600);
        let entries = entries_for(&dir, &["young.bin", "old.bin"]);
        let files = matched_result(&["young.bin", "old.bin"]);
        let ext = MockExt::new();

        let run = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                parallel: 1,           // deterministic: one file at a time
                max_writes: Some(100), // exactly one 100-byte file
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("driver run");
        assert!(run.stopped_by_wear_guard);
        assert_eq!(run.processed_of_total, (1, 2));
        assert_eq!(
            run.results.first().expect("one result").rel_path,
            "old.bin",
            "oldest-first: the coldest file wins the budget"
        );
        // The stopped pass keeps its stamps in the store for a resume run.
        assert!(passes::store_exists(dir.path()));
    }

    #[test]
    fn clamps_match_the_documented_ranges() {
        // Parallel: default 2, max 8, minimum 1.
        assert_eq!(clamp_parallel(DEFAULT_PARALLEL), 2);
        assert_eq!(clamp_parallel(0), 1);
        assert_eq!(clamp_parallel(1), 1);
        assert_eq!(clamp_parallel(3), 3);
        assert_eq!(clamp_parallel(99), 8);
        assert_eq!(clamp_parallel(usize::MAX), MAX_PARALLEL);

        // Buffer MiB: 1..=8, default 4; always rounded up to a sector
        // multiple (powers of two here divide 1 MiB evenly).
        assert_eq!(buffer_bytes_from_mib(DEFAULT_BUFFER_MIB, 512), 4 * MIB);
        assert_eq!(buffer_bytes_from_mib(0, 512), MIB);
        assert_eq!(buffer_bytes_from_mib(1, 512), MIB);
        assert_eq!(buffer_bytes_from_mib(8, 512), 8 * MIB);
        assert_eq!(buffer_bytes_from_mib(99, 512), 8 * MIB);
        assert_eq!(buffer_bytes_from_mib(1, 4096), MIB);
        assert_eq!(buffer_bytes_from_mib(1, 65536), MIB);
        // Sector multiple rounding up: a 3-byte sector makes 1 MiB round up.
        assert_eq!(
            buffer_bytes_from_mib(1, 3),
            MIB.div_ceil(3) * 3,
            "rounded up to the next sector multiple"
        );
    }

    #[test]
    fn wear_guard_boundary_exactly_at_the_total_completes() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["one.bin", "two.bin"] {
            fs::write(dir.path().join(name), pattern(100)).expect("fixture");
        }
        let entries = entries_for(&dir, &["one.bin", "two.bin"]);
        let files = matched_result(&["one.bin", "two.bin"]);

        // The cap equals the total volume exactly: the check runs BEFORE a
        // file starts, so the last file still begins at 100 < 200 and the
        // pass completes (file-granularity stop, no spurious exit 7).
        let ext = MockExt::new();
        let run = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                parallel: 1,
                max_writes: Some(200),
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run at the exact boundary");
        assert!(!run.stopped_by_wear_guard);
        assert_eq!(run.processed_of_total, (2, 2));
        assert_eq!(run.wear.bytes_written, 200);
        assert!(
            passes::store_exists(dir.path()),
            "the coverage record stays"
        );

        // The cap exactly equals the first file: the second file's
        // reservation would exceed it (reserved 100 + size 100 > 100) and is
        // refused — the pass stops cleanly with 1 of 2.
        let ext = MockExt::new();
        let stopped = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                parallel: 1,
                max_writes: Some(100),
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run at the stop boundary");
        assert!(stopped.stopped_by_wear_guard);
        assert_eq!(stopped.processed_of_total, (1, 2));
        assert_eq!(stopped.results.len(), 1);
        assert_eq!(stopped.wear.bytes_written, 100);
        assert!(passes::store_exists(dir.path()), "stopped → stamps kept");
    }

    #[test]
    fn wear_guard_reservation_holds_at_parallel_two_when_budget_is_below_one_file() {
        // The orchestrator's repro shape: every file alone exceeds the
        // budget. The reservation must refuse ALL of them (no pre-start
        // counter race): zero bytes written, clean stop, journal kept.
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["x0.bin", "x1.bin"] {
            fs::write(dir.path().join(name), pattern(100)).expect("fixture");
        }
        let entries = entries_for(&dir, &["x0.bin", "x1.bin"]);
        let files = matched_result(&["x0.bin", "x1.bin"]);
        let ext = MockExt::new();

        let run = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                parallel: 2,          // the race-sensitive configuration
                max_writes: Some(50), // < any single file
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run under a below-one-file budget");

        assert!(run.stopped_by_wear_guard, "budget < file size must stop");
        assert_eq!(run.processed_of_total, (0, 2));
        assert_eq!(run.results.len(), 0);
        assert_eq!(run.wear.bytes_written, 0, "not a single byte written");
        assert_eq!(ext.device.lock().expect("device").direct_opens, 0);
        assert!(passes::store_exists(dir.path()), "stopped → stamps kept");
    }

    #[test]
    fn wear_guard_reservation_at_parallel_two_admits_exactly_one_of_three() {
        // Equal-size files with the budget equal to exactly one file: the
        // first CAS reservation wins, every other file is refused. The count
        // is deterministic (exactly 1); the winning file depends on the
        // scheduler — the invariant, not the set, is the contract.
        let dir = tempfile::tempdir().expect("tempdir");
        let names = ["t0.bin", "t1.bin", "t2.bin"];
        for name in names {
            fs::write(dir.path().join(name), pattern(100)).expect("fixture");
        }
        let entries = entries_for(&dir, &names);
        let files = matched_result(&names);
        let ext = MockExt::new();

        let run = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                parallel: 2, // two workers must not both pass
                max_writes: Some(100),
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run with a one-file budget");

        assert!(run.stopped_by_wear_guard);
        assert_eq!(run.processed_of_total, (1, 3));
        assert_eq!(run.results.len(), 1, "exactly one file was written");
        assert!(matches!(
            run.results[0].outcome,
            RefreshOutcome::Refreshed { bytes_written: 100 }
        ));
        assert!(
            names.contains(&run.results[0].rel_path.as_str()),
            "the winner is one of the targets: {}",
            run.results[0].rel_path
        );
        assert_eq!(run.wear.bytes_written, 100, "wear == budget, never above");
        let records = refresh_records(&dir);
        let done: Vec<&str> = records
            .iter()
            .filter(|record| record.result == RESULT_DONE)
            .map(|record| record.path.as_str())
            .collect();
        assert_eq!(
            done,
            [run.results[0].rel_path.as_str()],
            "only the written file is stamped"
        );
    }

    #[test]
    fn wear_guard_reservation_is_returned_by_skipped_files() {
        // A file that ends without a write (Locked after open) returns its
        // reservation: with the budget of exactly one file, the locked file
        // is examined first and the second file still gets its write.
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["locked.bin", "writable.bin"] {
            fs::write(dir.path().join(name), pattern(100)).expect("fixture");
        }
        let entries = entries_for(&dir, &["locked.bin", "writable.bin"]);
        let files = matched_result(&["locked.bin", "writable.bin"]);
        let ext = MockExt::new().with_locked("locked.bin");

        let run = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path, // locked.bin is examined first
                parallel: 1,               // deterministic examination order
                max_writes: Some(100),
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run where the first file skips");

        assert!(
            !run.stopped_by_wear_guard,
            "the returned reservation frees the budget for the second file"
        );
        assert_eq!(run.processed_of_total, (2, 2));
        assert_eq!(
            run.results[0].outcome,
            RefreshOutcome::Skipped(SkipReason::Locked)
        );
        assert!(matches!(
            run.results[1].outcome,
            RefreshOutcome::Refreshed { bytes_written: 100 }
        ));
        assert_eq!(run.wear.bytes_written, 100);
        // The pass completed; the store keeps the coverage record: the
        // locked file's resolution plus the written file's stamp.
        assert!(passes::store_exists(dir.path()));
        let records = refresh_records(&dir);
        assert!(records
            .iter()
            .any(|r| r.path == "locked.bin" && r.result == "locked"));
        assert!(records
            .iter()
            .any(|r| r.path == "writable.bin" && r.result == RESULT_DONE));
    }

    #[test]
    fn pass_policies_refuse_continue_and_fresh_start() {
        let (dir, files, entries) = selection_fixture();
        let options_base = RefreshOptions {
            all: true,
            order: RefreshOrder::Path,
            buffer_mib: 1,
            ..RefreshOptions::default()
        };

        // An interrupted pass X left its stamps behind: a.bin done, the rest
        // of the catalog unrecorded.
        let stamp = passes::now_stamp();
        {
            let stale = crate::passes::PassStore::open(
                dir.path(),
                PassPhase::Refresh,
                &stamp,
                PassStart::Fresh,
            )
            .expect("open store stub");
            stale.record("a.bin", RESULT_DONE).expect("record a.bin");
        }
        let catalog: Vec<String> = entries.iter().map(|e| e.path.clone()).collect();
        let found = passes::detect_unfinished(dir.path(), PassPhase::Refresh, &catalog)
            .expect("detect")
            .expect("unfinished pass X");
        assert_eq!(found.stamped, 1);
        assert_eq!(found.total, catalog.len() as u64);

        // No explicit choice → refusal with the contract message (UX.md §1).
        let ext = MockExt::new();
        let refused = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            options_base.clone(),
            None,
        );
        match refused {
            Err(SgError::InvalidArgs(message)) => {
                assert_eq!(message, PASS_EXISTS_MSG);
                assert_eq!(message, "unfinished pass found: pass --continue or --fresh");
            }
            other => panic!("expected the unfinished-pass refusal, got {other:?}"),
        }
        assert_eq!(
            ext.device.lock().expect("device").direct_opens,
            0,
            "the refusal must happen before any file is touched"
        );

        // --continue: a.bin is already stamped and skipped; the rest
        // refreshes under the SAME pass date X; the coverage record stays.
        let ext_continue = MockExt::new();
        let continued = refresh_targets(
            &files,
            &deps(&dir, &ext_continue, &entries, None),
            RefreshOptions {
                pass: Some(PassChoice::Continue(found.pass.clone())),
                ..options_base.clone()
            },
            None,
        )
        .expect("continue run");
        assert!(continued.journal_used_resume);
        let rels: Vec<&str> = continued
            .results
            .iter()
            .map(|r| r.rel_path.as_str())
            .collect();
        assert_eq!(rels, ["d.bin", "f.bin"], "a.bin was already stamped");
        assert_eq!(continued.processed_of_total, (2, 3));
        assert!(
            passes::store_exists(dir.path()),
            "the coverage record stays"
        );
        let state =
            passes::pass_state(dir.path(), PassPhase::Refresh, &found.pass).expect("read pass X");
        for rel in ["a.bin", "b.bin", "d.bin", "f.bin"] {
            assert!(
                state.results.contains_key(rel),
                "every catalog file carries a record of pass X: {rel}"
            );
        }

        // --fresh: pass X is compacted away, a.bin is redone under a new
        // date.
        let ext_fresh = MockExt::new();
        let fresh = refresh_targets(
            &files,
            &deps(&dir, &ext_fresh, &entries, None),
            RefreshOptions {
                pass: Some(PassChoice::Fresh),
                ..options_base.clone()
            },
            None,
        )
        .expect("fresh run");
        assert!(!fresh.journal_used_resume);
        let rels_f: Vec<&str> = fresh.results.iter().map(|r| r.rel_path.as_str()).collect();
        assert_eq!(rels_f, ["a.bin", "d.bin", "f.bin"], "a.bin is redone");
        let fresh_state = passes::latest_pass(dir.path(), PassPhase::Refresh)
            .expect("read")
            .expect("pass");
        assert_ne!(
            fresh_state.pass, stamp,
            "a fresh pass runs under a new date"
        );
        // Pass X's records were compacted away: nothing is left under X.
        let state_x = passes::pass_state(dir.path(), PassPhase::Refresh, &stamp).expect("read X");
        assert!(
            state_x.results.is_empty(),
            "pass X's records were compacted away"
        );
    }

    #[test]
    fn successful_pass_stamps_the_manifest_and_a_stop_does_not() {
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["one.bin", "two.bin"] {
            fs::write(dir.path().join(name), pattern(100)).expect("fixture");
        }
        let entries = entries_for(&dir, &["one.bin", "two.bin"]);
        let files = matched_result(&["one.bin", "two.bin"]);
        let manifest_path = dir.path().join("manifest.jsonl");
        let header = crate::manifest::ManifestHeader {
            v: crate::manifest::SCHEMA_VERSION,
            algorithm: Algorithm::Blake3,
            identity: crate::traits::DiskIdentity {
                serial: "TEST".to_owned(),
                size_bytes: None,
                label: None,
            },
            created: "2026-06-01T00:00:00Z".to_owned(),
            last_verified: Some("2026-06-01T00:00:00Z".to_owned()),
            last_refreshed: None,
            generator: crate::manifest::GENERATOR_ID.to_owned(),
        };
        crate::manifest::write_manifest_file(&manifest_path, &header, &entries)
            .expect("seed manifest");

        // Wear-guard stop: the journal stays, the manifest is NOT stamped.
        let ext = MockExt::new();
        let stopped = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, Some(manifest_path.clone())),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                parallel: 1,
                max_writes: Some(100),
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("stopped run");
        assert!(stopped.stopped_by_wear_guard);
        let (header_after, _) = crate::manifest::read_manifest(&manifest_path).expect("read");
        assert_eq!(header_after.last_refreshed, None, "no stamp on a stop");
        assert!(passes::store_exists(dir.path()));

        // The resume run completes: the SAME pass continues (Auto), the
        // coverage record stays, the manifest is stamped with the pass date.
        let ext2 = MockExt::new();
        let resumed = refresh_targets(
            &files,
            &deps(&dir, &ext2, &entries, Some(manifest_path.clone())),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                parallel: 1,
                pass: Some(PassChoice::Auto),
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("resumed run");
        assert!(resumed.journal_used_resume);
        assert_eq!(resumed.results.len(), 1, "only two.bin was pending");
        assert_eq!(resumed.processed_of_total, (1, 2));
        assert!(
            passes::store_exists(dir.path()),
            "the coverage record stays"
        );
        let (header_done, _) = crate::manifest::read_manifest(&manifest_path).expect("read 2");
        assert!(
            header_done.last_refreshed.is_some(),
            "full success stamps last_refreshed"
        );

        // A completed pass without a manifest path (foreign manifest case)
        // must neither fail nor write anything.
        let dir2 = tempfile::tempdir().expect("tempdir 2");
        fs::write(dir2.path().join("solo.bin"), pattern(100)).expect("fixture 2");
        let entries2 = entries_for(&dir2, &["solo.bin"]);
        let files2 = matched_result(&["solo.bin"]);
        let ext3 = MockExt::new();
        let no_stamp = refresh_targets(
            &files2,
            &deps(&dir2, &ext3, &entries2, None),
            RefreshOptions {
                all: true,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run without a manifest");
        assert_eq!(no_stamp.results.len(), 1);
    }

    #[test]
    fn wear_guard_stop_mid_continuation_keeps_stamps_and_the_next_finishes_under_x() {
        // Owner requirement of 2026-12-06: a continuation interrupted by the
        // wear guard keeps its stamps (the exit-7 semantics — the stamps ARE
        // the continuation progress), and the second continuation finishes
        // the SAME pass X, stamping last_refreshed with X.
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["a.bin", "b.bin", "c.bin"] {
            fs::write(dir.path().join(name), pattern(100)).expect("fixture");
        }
        let entries = entries_for(&dir, &["a.bin", "b.bin", "c.bin"]);
        let files = matched_result(&["a.bin", "b.bin", "c.bin"]);
        let manifest_path = dir.path().join("manifest.jsonl");
        let header = crate::manifest::ManifestHeader {
            v: crate::manifest::SCHEMA_VERSION,
            algorithm: Algorithm::Blake3,
            identity: crate::traits::DiskIdentity {
                serial: "TEST".to_owned(),
                size_bytes: None,
                label: None,
            },
            created: "2026-06-01T00:00:00Z".to_owned(),
            last_verified: Some("2026-06-01T00:00:00Z".to_owned()),
            last_refreshed: None,
            generator: crate::manifest::GENERATOR_ID.to_owned(),
        };
        crate::manifest::write_manifest_file(&manifest_path, &header, &entries)
            .expect("seed manifest");

        // Interrupted pass X: a.bin was rewritten before the interruption.
        let pass_x = "2027-01-01T00:00:00Z";
        {
            let seed = PassStore::open(dir.path(), PassPhase::Refresh, pass_x, PassStart::Fresh)
                .expect("seed store");
            seed.record("a.bin", RESULT_DONE).expect("record a.bin");
        }

        // Continuation 1 with a one-file wear budget (order Path, parallel 1):
        // b.bin is rewritten, c.bin is refused, the pass stops (exit 7).
        let ext = MockExt::new();
        let stopped = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, Some(manifest_path.clone())),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                parallel: 1,
                max_writes: Some(100),
                buffer_mib: 1,
                pass: Some(PassChoice::Continue(pass_x.to_owned())),
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("stopped continuation");
        assert!(stopped.stopped_by_wear_guard, "exit-7 semantics");
        assert!(stopped.journal_used_resume, "a continuation of pass X");
        assert_eq!(stopped.processed_of_total, (1, 3));
        assert_eq!(stopped.results.len(), 1);
        assert_eq!(stopped.results[0].rel_path, "b.bin");
        assert_eq!(stopped.wear.bytes_written, 100);
        // A stopped pass touches no manifest.
        let (after_stop, _) = crate::manifest::read_manifest(&manifest_path).expect("read");
        assert_eq!(after_stop.last_refreshed, None, "no stamp on a stop");
        // The stamps survived: a (seed) + b (this run); c is unrecorded.
        let state = passes::pass_state(dir.path(), PassPhase::Refresh, pass_x).expect("read X");
        assert_eq!(
            state.results.get("a.bin").map(String::as_str),
            Some(RESULT_DONE)
        );
        assert_eq!(
            state.results.get("b.bin").map(String::as_str),
            Some(RESULT_DONE)
        );
        assert_eq!(state.results.len(), 2, "c.bin was never attempted");
        assert_eq!(
            stopped
                .pass
                .as_ref()
                .map(|facts| (facts.stamped, facts.total, facts.complete)),
            Some((2, 3, false)),
            "the coverage facts report the interrupted continuation"
        );

        // Continuation 2 finishes the SAME pass X: only c.bin is pending,
        // the pass completes, last_refreshed becomes X exactly.
        let ext2 = MockExt::new();
        let finished = refresh_targets(
            &files,
            &deps(&dir, &ext2, &entries, Some(manifest_path.clone())),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                parallel: 1,
                buffer_mib: 1,
                pass: Some(PassChoice::Continue(pass_x.to_owned())),
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("final continuation");
        assert!(!finished.stopped_by_wear_guard);
        assert!(finished.journal_used_resume);
        assert_eq!(finished.results.len(), 1);
        assert_eq!(finished.results[0].rel_path, "c.bin");
        assert_eq!(finished.processed_of_total, (1, 3));
        let facts = finished.pass.expect("facts");
        assert_eq!(facts.date, pass_x);
        assert_eq!((facts.stamped, facts.total), (3, 3));
        assert!(facts.complete);
        let (after_finish, _) = crate::manifest::read_manifest(&manifest_path).expect("read 2");
        assert_eq!(
            after_finish.last_refreshed.as_deref(),
            Some(pass_x),
            "last_refreshed = the pass date X (owner requirement 2)"
        );
    }

    #[test]
    fn narrow_continuation_never_clobbers_the_pass_records() {
        // `refresh --continue` keeps the caller's selection flags: with the
        // default age filter (the fixture files are young) NOTHING is a
        // target. The continuation must still respect the interrupted
        // sub-run's records: the rewritten file keeps its `done` stamp, and
        // only the unrecorded files get `filtered` resolutions.
        let dir = tempfile::tempdir().expect("tempdir");
        for name in ["a.bin", "b.bin", "c.bin"] {
            fs::write(dir.path().join(name), pattern(100)).expect("fixture");
        }
        let entries = entries_for(&dir, &["a.bin", "b.bin", "c.bin"]);
        let files = matched_result(&["a.bin", "b.bin", "c.bin"]);

        // Interrupted pass X: a.bin was rewritten before the interruption.
        let pass_x = "2027-01-01T00:00:00Z";
        {
            let seed = PassStore::open(dir.path(), PassPhase::Refresh, pass_x, PassStart::Fresh)
                .expect("seed store");
            seed.record("a.bin", RESULT_DONE).expect("record a.bin");
        }

        let ext = MockExt::new();
        let run = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                order: RefreshOrder::Path,
                buffer_mib: 1,
                pass: Some(PassChoice::Continue(pass_x.to_owned())),
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("narrow continuation");
        assert!(run.journal_used_resume);
        assert!(
            run.results.is_empty(),
            "young files are outside the default age filter"
        );
        assert_eq!(run.wear.bytes_written, 0);
        // a.bin keeps its done stamp; b/c are freshly filtered.
        let state = passes::pass_state(dir.path(), PassPhase::Refresh, pass_x).expect("read X");
        assert_eq!(
            state.results.get("a.bin").map(String::as_str),
            Some(RESULT_DONE),
            "the stamp survives the narrower scope"
        );
        assert_eq!(
            state.results.get("b.bin").map(String::as_str),
            Some("filtered")
        );
        assert_eq!(
            state.results.get("c.bin").map(String::as_str),
            Some("filtered")
        );
        // Coverage: 1 rewritten of 3, the pass is complete.
        let facts = run.pass.expect("facts");
        assert_eq!((facts.stamped, facts.total, facts.complete), (1, 3, true));
    }

    #[test]
    fn empty_run_and_all_skip_run_never_stamp_last_refreshed() {
        // Owner decision of 2026-12-03 (VERDICT.md): last_refreshed is
        // stamped only when at least one file was PHYSICALLY rewritten — a
        // "nothing to refresh" run and a run where every file ended in a
        // skip/recheck must not rejuvenate the archive on paper.
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("young.bin"), pattern(100)).expect("fixture");
        let entries = entries_for(&dir, &["young.bin"]);
        let manifest_path = dir.path().join("manifest.jsonl");
        let header = crate::manifest::ManifestHeader {
            v: crate::manifest::SCHEMA_VERSION,
            algorithm: Algorithm::Blake3,
            identity: crate::traits::DiskIdentity {
                serial: "TEST".to_owned(),
                size_bytes: None,
                label: None,
            },
            created: "2026-06-01T00:00:00Z".to_owned(),
            last_verified: Some("2026-06-01T00:00:00Z".to_owned()),
            last_refreshed: None,
            generator: crate::manifest::GENERATOR_ID.to_owned(),
        };
        crate::manifest::write_manifest_file(&manifest_path, &header, &entries)
            .expect("seed manifest");

        // Run 1: the only Matched file is too young for the default age
        // filter → zero targets, journal created and removed, no stamp.
        let files = matched_result(&["young.bin"]);
        let ext = MockExt::new();
        let empty = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, Some(manifest_path.clone())),
            RefreshOptions {
                order: RefreshOrder::Path,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("empty run");
        assert_eq!(empty.results.len(), 0);
        assert_eq!(empty.processed_of_total, (0, 0));
        assert_eq!(empty.wear.bytes_written, 0);
        assert!(
            passes::store_exists(dir.path()),
            "the coverage record stays"
        );
        let (after_empty, _) = crate::manifest::read_manifest(&manifest_path).expect("read");
        assert_eq!(
            after_empty.last_refreshed, None,
            "an empty run must not stamp"
        );

        // Run 2 (`--all`): the file IS a target but drifts on disk after the
        // manifest was seeded → Recheck (no write) → still no stamp.
        let drifted = fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("young.bin"))
            .expect("open for mtime drift");
        drifted
            .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(2))
            .expect("drift mtime");
        let ext2 = MockExt::new();
        let all_skip = refresh_targets(
            &files,
            &deps(&dir, &ext2, &entries, Some(manifest_path.clone())),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("all-skip run");
        assert_eq!(all_skip.results.len(), 1);
        assert_eq!(all_skip.results[0].outcome, RefreshOutcome::Recheck);
        assert_eq!(all_skip.wear.bytes_written, 0);
        let (after_skip, _) = crate::manifest::read_manifest(&manifest_path).expect("read 2");
        assert_eq!(
            after_skip.last_refreshed, None,
            "a run without a single rewritten file must not stamp"
        );
    }

    #[test]
    fn concurrent_change_is_never_marked_done_in_the_journal() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::write(dir.path().join("live.bin"), pattern(100)).expect("fixture");
        fs::write(dir.path().join("calm.bin"), pattern(100)).expect("fixture");
        let entries = entries_for(&dir, &["live.bin", "calm.bin"]);
        let files = matched_result(&["live.bin", "calm.bin"]);
        let ext = MockExt::new().with_concurrent();

        let run = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run");
        let live = run
            .results
            .iter()
            .find(|r| r.rel_path == "live.bin")
            .expect("live.bin result");
        assert_eq!(live.outcome, RefreshOutcome::ConcurrentChange);
        // The pass "completed" (every target attempted); the store keeps a
        // resolution for the concurrent-change file — it never blocks
        // completion, but it carries no stamp, so a continuation retries it.
        assert!(passes::store_exists(dir.path()));
        let records = refresh_records(&dir);
        let live_records: Vec<&str> = records
            .iter()
            .filter(|record| record.path == "live.bin")
            .map(|record| record.result.as_str())
            .collect();
        assert_eq!(live_records, ["concurrent"]);
        let concurrent_records: Vec<&str> = records
            .iter()
            .filter(|record| record.path == "live.bin" || record.path == "calm.bin")
            .map(|record| record.result.as_str())
            .collect();
        assert_eq!(
            concurrent_records,
            ["concurrent", "concurrent"],
            "every attempted-but-unchanged file carries a resolution"
        );
    }

    #[test]
    fn buffer_size_is_constant_regardless_of_file_size() {
        // Invariant №12 (TESTING.md §2): the read buffer handed to the
        // platform backend is the policy buffer, never size-derived — a
        // 1 KiB file and a 50 MiB file get the identical 1 MiB chunk.
        let dir = tempfile::tempdir().expect("tempdir");
        let make = |rel: &str, size: u64| {
            let path = dir.path().join(rel);
            let file = fs::File::create(&path).expect("create");
            file.set_len(size).expect("set_len (zeros)");
            drop(file);
            target_for(&path)
        };
        let tiny = make("tiny.bin", 1024);
        let huge = make("huge.bin", 50 * 1024 * 1024);
        let entries = vec![
            ManifestEntry {
                path: "tiny.bin".to_owned(),
                size: tiny.size,
                mtime_unix_nanos: tiny.mtime_unix_nanos,
                hash: tiny.hash.clone(),
            },
            ManifestEntry {
                path: "huge.bin".to_owned(),
                size: huge.size,
                mtime_unix_nanos: huge.mtime_unix_nanos,
                hash: huge.hash.clone(),
            },
        ];
        let files = matched_result(&["tiny.bin", "huge.bin"]);

        let ext = MockExt::new();
        let run = refresh_targets(
            &files,
            &deps(&dir, &ext, &entries, None),
            RefreshOptions {
                all: true,
                order: RefreshOrder::Path,
                buffer_mib: 1,
                ..RefreshOptions::default()
            },
            None,
        )
        .expect("run");
        assert_eq!(run.wear.bytes_written, 1024 + 50 * 1024 * 1024);
        assert!(
            run.results
                .iter()
                .all(|r| matches!(r.outcome, RefreshOutcome::Refreshed { .. })),
            "both files refresh cleanly: {:?}",
            run.results
        );
        assert_eq!(
            ext.read_buf_max.load(Ordering::Relaxed),
            MIB,
            "the 50 MiB file is streamed through 1 MiB chunks — the buffer \
             never grows with the file size"
        );
    }

    #[test]
    fn refresh_run_json_schema_is_pinned() {
        let run = RefreshRun {
            results: vec![
                RefreshFileResult {
                    rel_path: "a.bin".to_owned(),
                    outcome: RefreshOutcome::Refreshed { bytes_written: 100 },
                    hash_after: Some("aa".to_owned()),
                },
                RefreshFileResult {
                    rel_path: "lock.bin".to_owned(),
                    outcome: RefreshOutcome::Skipped(SkipReason::Locked),
                    hash_after: None,
                },
            ],
            wear: WearStats { bytes_written: 100 },
            stopped_by_wear_guard: false,
            processed_of_total: (2, 2),
            journal_used_resume: false,
            pass: None,
        };
        assert_eq!(
            serde_json::to_string(&run).unwrap(),
            concat!(
                r#"{"results":[{"rel_path":"a.bin","outcome":{"refreshed":{"bytes_written":100}},"hash_after":"aa"},"#,
                r#"{"rel_path":"lock.bin","outcome":{"skipped":"locked"},"hash_after":null}],"#,
                r#""wear":{"bytes_written":100},"stopped_by_wear_guard":false,"#,
                r#""processed_of_total":[2,2],"journal_used_resume":false}"#
            )
        );
    }

    #[test]
    fn refresh_order_serializes_lowercase() {
        assert_eq!(
            serde_json::to_string(&RefreshOrder::Oldest).unwrap(),
            "\"oldest\""
        );
        assert_eq!(
            serde_json::to_string(&RefreshOrder::Path).unwrap(),
            "\"path\""
        );
        assert_eq!(
            serde_json::to_string(&RefreshOrder::Size).unwrap(),
            "\"size\""
        );
    }

    #[test]
    fn human_summary_reflects_counts_and_guard() {
        let run = RefreshRun {
            results: vec![
                RefreshFileResult {
                    rel_path: "a.bin".to_owned(),
                    outcome: RefreshOutcome::Refreshed {
                        bytes_written: 1500,
                    },
                    hash_after: Some("aa".to_owned()),
                },
                RefreshFileResult {
                    rel_path: "b.bin".to_owned(),
                    outcome: RefreshOutcome::Skipped(SkipReason::Locked),
                    hash_after: None,
                },
            ],
            wear: WearStats {
                bytes_written: 1500,
            },
            stopped_by_wear_guard: true,
            processed_of_total: (1, 2),
            journal_used_resume: false,
            pass: None,
        };
        let text = render_summary(&run);
        assert!(text.contains("Refresh: 1 refreshed, 0 corrupt-after-rewrite, 1 skipped, 0 recheck, 0 concurrent-change"));
        assert!(text.contains("Written 1.5 kB; processed 1 of 2"));
        assert!(text.contains("Stopped by wear guard"));
        assert!(
            text.contains("--continue"),
            "the resume hint names --continue"
        );

        let mut dry = run.clone();
        dry.results = vec![RefreshFileResult {
            rel_path: "p.bin".to_owned(),
            outcome: RefreshOutcome::WouldRefresh { bytes_planned: 5 },
            hash_after: None,
        }];
        dry.stopped_by_wear_guard = false;
        dry.journal_used_resume = true;
        let dry_text = render_summary(&dry);
        assert!(dry_text.contains("Dry run (nothing written): 1 would refresh"));
        assert!(dry_text.contains("Continued the earlier interrupted pass"));
    }

    #[test]
    fn age_filter_boundary_is_inclusive_at_exactly_n_months() {
        let now = 1_800_000_000i128 * 1_000_000_000; // whole seconds: exact i128 math
        let six_months_nanos = (6.0 * SECONDS_PER_MONTH * 1_000_000_000.0) as i128;

        // Exactly six months old → included (the documented boundary).
        assert!(passes_age_filter(now - six_months_nanos, now, Some(6.0)));
        // One nanosecond younger → excluded.
        assert!(!passes_age_filter(
            now - six_months_nanos + 1,
            now,
            Some(6.0)
        ));
        // Older by a day → included.
        assert!(passes_age_filter(
            now - six_months_nanos - 86_400_000_000_000,
            now,
            Some(6.0)
        ));
        // No filter / non-positive months → everything passes.
        assert!(passes_age_filter(now, now, None));
        assert!(passes_age_filter(now, now, Some(0.0)));
        assert!(passes_age_filter(now, now, Some(-1.0)));
        // Fresh files never pass a real filter.
        assert!(!passes_age_filter(now, now, Some(6.0)));
    }

    #[test]
    fn outcome_codes_are_stable_strings() {
        let cases = [
            (RefreshOutcome::Refreshed { bytes_written: 1 }, "refreshed"),
            (
                RefreshOutcome::WouldRefresh { bytes_planned: 1 },
                "would_refresh",
            ),
            (RefreshOutcome::Recheck, "recheck"),
            (RefreshOutcome::Skipped(SkipReason::Locked), "skipped"),
            (
                RefreshOutcome::CorruptedAfterRewrite { bytes_written: 2 },
                "corrupted_after_rewrite",
            ),
            (RefreshOutcome::ConcurrentChange, "concurrent_change"),
        ];
        for (outcome, code) in cases {
            assert_eq!(outcome.code(), code);
        }
        // The serialized skip keeps the SkipReason code as its payload.
        assert_eq!(
            serde_json::to_string(&RefreshOutcome::Skipped(SkipReason::Empty)).unwrap(),
            r#"{"skipped":"empty"}"#
        );
        assert_eq!(
            serde_json::to_string(&RefreshOutcome::Recheck).unwrap(),
            r#""recheck""#
        );
    }

    #[test]
    fn invalid_configuration_is_a_hard_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_path, expected) = fixture(&dir, "cfg.bin", &pattern(16));
        let ext = MockExt::new();

        // Buffer not a sector multiple / zero / bad sector — hard errors
        // before any decision or open.
        for (buffer, sector) in [(1000usize, SECTOR), (0, SECTOR), (1024, 0), (1024, 3)] {
            let policy = RefreshPolicy {
                algorithm: Algorithm::Blake3,
                buffer_bytes: buffer,
                sector,
                dry_run: false,
            };
            let result = refresh_file(
                &ext,
                "cfg.bin",
                &dir.path().join("cfg.bin"),
                &expected,
                policy,
            );
            assert!(
                matches!(result, Err(SgError::InvalidArgs(_))),
                "got {result:?}"
            );
        }
        assert_eq!(ext.device.lock().expect("device").direct_opens, 0);
    }

    #[test]
    fn wear_stats_default_is_zero() {
        let wear = WearStats::default();
        assert_eq!(wear.bytes_written, 0);
        // The bytes-written helper covers every outcome family.
        assert_eq!(
            RefreshOutcome::Skipped(SkipReason::Locked).bytes_written(),
            0
        );
        assert_eq!(RefreshOutcome::Recheck.bytes_written(), 0);
        assert_eq!(RefreshOutcome::ConcurrentChange.bytes_written(), 0);
        assert_eq!(
            RefreshOutcome::WouldRefresh { bytes_planned: 999 }.bytes_written(),
            0,
            "plans are not wear"
        );
        assert_eq!(
            RefreshOutcome::Refreshed { bytes_written: 5 }.bytes_written(),
            5
        );
        assert_eq!(
            RefreshOutcome::CorruptedAfterRewrite { bytes_written: 5 }.bytes_written(),
            5
        );
    }
}
