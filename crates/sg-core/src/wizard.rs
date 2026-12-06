//! Interactive wizard (step 13): the UX.md scenario ("Wizard: сценарий по
//! шагам") orchestrated over the SAME sg-core operations the subcommands use
//! (DECISIONS.md D8: no shell-out, no re-implemented logic).
//!
//! Testability contract: the whole scenario is driven through an injected
//! [`WizardUi`] trait object. [`run`] contains the orchestration only; the
//! terminal implementation ([`InteractiveUi`], dialoguer + a single
//! rewritten progress line) and the test doubles are interchangeable.
//! Everything platform-specific arrives via [`WizardDeps`] (a `DeviceProbe`
//! and a `FileExtMeta`), so this module stays free of `#[cfg(target_os)]`.
//!
//! Scenario (UX.md):
//! 1. Disk list — the system drive is shown but never offered; nothing
//!    selectable → a polite message, an Enter pause (interactive closing
//!    courtesy, owner decision 2026-12-03) and exit 0.
//! 2. Phase 1 estimate (constant planning throughput, never a measurement) +
//!    `[Y/n]` confirmation; declining is a normal exit 0.
//! 3. Phase 1: SMART (degradation → warning, checks continue) + verify with
//!    progress relayed through the UI.
//! 4. Verdict (VERDICT.md): colored status, plain-language facts, exactly one
//!    recommendation; `baseline_created` → "no action needed, next visit in
//!    6 months".
//! 5. Phase 2 offered ONLY when the recommendation is `refresh`: write
//!    volume, duration and wear estimate, then `[y/N]` (default N). Declining
//!    prints the standalone command; accepting runs the core refresh (with
//!    the resume/fresh question when an interrupted-run journal exists — an
//!    explicitly allowed wizard interaction).
//! 6. Final report (report.rs) into the current directory (never the archive
//!    volume), path shown.
//!
//! Exit codes follow UX.md §3: decline-before-start → 0; prompt cancel → 6;
//! operation results map per the stable table (corruption → 2, SMART fail →
//! 3, wear guard → 7); internal errors produce a message plus the operation
//! code — the wizard never panics.

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dialoguer::theme::ColorfulTheme;
use dialoguer::{Confirm, Select};
use rayon::prelude::*;

use crate::contract::{eprint_message, ExitCode};
use crate::error::SgError;
use crate::manifest::{
    open_manifest, read_manifest, Algorithm, ManifestEntry, ManifestHeader, ManifestStatus,
    MANIFEST_DIR_NAME, MANIFEST_FILE_NAME,
};
use crate::passes::{self, PassChoice, PassFacts, PassPhase, UnfinishedPass};
use crate::refresh::{
    refresh_targets, RefreshDeps, RefreshOptions, RefreshOrder, RefreshRun, DEFAULT_BUFFER_MIB,
    DEFAULT_PARALLEL, SECONDS_PER_MONTH,
};
use crate::report::{build_report_verify, hash_rows, write_reports, ReportData, ReportWear};
use crate::smart::{smart_report, NativeSmart, SmartReport, SmartSources};
use crate::traits::{AlignedBuf, BusKind, DeviceInfo, DeviceProbe, FileExtMeta, VolumePath};
use crate::verdict::{
    evaluate, to_json, Verdict, VerdictAction, VerdictInput, VerdictStatus, VerdictThresholds,
    RULE_BASELINE_CREATED, RULE_DATA_CORRUPTED, RULE_REFRESH_RECENT, RULE_REFRESH_RECOMMENDED,
    RULE_SMART_FAILED, RULE_SMART_WORN,
};
use crate::verify::{
    run_verify, VerifyCategory, VerifyFileResult, VerifyOptions, VerifyPhase, VerifyProgress,
    VerifyResult, VerifyRun, VerifyStats,
};

/// Conservative planning throughput for the phase-1 duration estimate,
/// bytes/s (RESEARCH.md §5: USB 3.0 UASP reads 400–450 MB/s — the low-middle
/// of the common transport range; SATA is faster, plain BOT slower). Since
/// the owner decision of 2026-12-04 it is only the FALLBACK: the wizard
/// first tries to measure the real read speed
/// ([`sample_read_speed`]) — on a slow bridge the constant can be
/// off by an order of magnitude.
pub const ESTIMATE_THROUGHPUT_BPS: f64 = 400.0 * 1_000_000.0;

// ---------------------------------------------------------------------------
// Phase-1 speed sample (owner decision of 2026-12-04)
// ---------------------------------------------------------------------------

/// Smallest file usable as a read sample, bytes (smaller files measure the
/// per-open latency of the bridge, not throughput).
pub const SAMPLE_MIN_FILE_BYTES: u64 = 8_000_000;

/// Total bytes the sample should cover before it stops picking files,
/// bytes ([`SAMPLE_MAX_FILES`] files is the hard stop regardless).
pub const SAMPLE_MIN_TOTAL_BYTES: u64 = 32_000_000;

/// Read cap per sample file: only the FIRST 64 MB of each file are read.
pub const SAMPLE_MAX_FILE_BYTES: u64 = 64_000_000;

/// At most four files are opened for one sample (the goal of 32 MB is
/// already reached by four minimum-size files; the cap mirrors the verify
/// pass's parallelism so the sample matches the pass it forecasts).
pub const SAMPLE_MAX_FILES: usize = 4;

/// Directory-entry budget of the sample walk: the candidate search stops
/// after this many enumerated entries (the volume is NOT fully scanned).
pub const SAMPLE_MAX_ENTRIES: u64 = 20_000;

/// Wall-time budget of the sample walk: the candidate search stops after
/// this long even if the entry budget is not spent.
pub const SAMPLE_WALK_BUDGET: Duration = Duration::from_secs(5);

/// Direct-read chunk of the sample (same ~4 MiB shape as verify, D2).
const SAMPLE_CHUNK_BYTES: usize = 4 * 1024 * 1024;

/// Deepest directory the sample walk descends into (loop insurance — the
/// walk does not follow symlinks, this only bounds pathological trees).
const SAMPLE_MAX_DEPTH: usize = 24;

/// One completed read-speed calibration: the measured throughput and the
/// number of parallel readers that produced it (the same queue depth the
/// verify pass will run with, so the number is honest about the channel).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SampleOutcome {
    /// Measured throughput, bytes/s (open + read included).
    pub bps: u64,
    /// Parallel readers used by the measurement: `min(files found, 4)` —
    /// 1 means a single-file (sequential) sample.
    pub threads: usize,
}

/// Read throughput measured by reading a few existing files of the volume
/// direct-IO (the same [`FileExtMeta`] primitives verify uses), in PARALLEL
/// over a rayon pool of `min(files found, [`SAMPLE_MAX_FILES`])` workers —
/// the same queue depth as the future verify pass, so the number reflects
/// how phase 1 will actually read (owner decision of 2026-12-04). One
/// qualifying file degrades to a sequential (1-thread) sample. The speed
/// covers open + read (realistic, latency included). `Ok(None)` — the
/// fallback to [`ESTIMATE_THROUGHPUT_BPS`] — when nothing suitable was
/// found or any read failed: a calibration that cannot complete must never
/// fail the wizard.
pub fn sample_read_speed(
    root: &Path,
    file_ext: &dyn FileExtMeta,
) -> Result<Option<SampleOutcome>, SgError> {
    let candidates = collect_sample_candidates(root);
    let sizes: Vec<u64> = candidates.iter().map(|c| c.1).collect();
    let reads = pick_sample_reads(&sizes);
    if reads.is_empty() {
        return Ok(None);
    }
    let sector = file_ext.volume_sector_size(root).unwrap_or(512) as usize;
    let targets: Vec<(&Path, u64)> = candidates
        .iter()
        .map(|c| c.0.as_path())
        .zip(reads)
        .collect();
    let threads = targets.len().clamp(1, SAMPLE_MAX_FILES);
    // A dedicated pool per sample (verify's shape): the parallel depth is
    // exactly the future verify pass's queue depth, min(files, 4).
    let pool = match rayon::ThreadPoolBuilder::new().num_threads(threads).build() {
        Ok(pool) => pool,
        Err(_) => return Ok(None), // no pool → no honest sample → fallback
    };
    let start = Instant::now();
    let results: Vec<Result<u64, SgError>> = pool.install(|| {
        targets
            .par_iter()
            .map(|(path, read_len)| read_sample_file(file_ext, path, *read_len, sector))
            .collect()
    });
    let elapsed = start.elapsed();
    let mut total = 0u64;
    for result in results {
        match result {
            Ok(bytes) => total += bytes,
            // One bad file poisons the timing basis — fall back to the
            // constant instead of reporting a skewed speed.
            Err(_) => return Ok(None),
        }
    }
    Ok(speed_bps(total, elapsed).map(|bps| SampleOutcome { bps, threads }))
}

/// Pure read-length selection over walk-order candidate sizes: every
/// candidate below [`SAMPLE_MIN_FILE_BYTES`] is ignored; each pick reads
/// `min(size, SAMPLE_MAX_FILE_BYTES)` bytes; picking stops at
/// [`SAMPLE_MAX_FILES`] files or once the total reaches
/// [`SAMPLE_MIN_TOTAL_BYTES`]. Returns the per-file read lengths in order.
fn pick_sample_reads(candidates: &[u64]) -> Vec<u64> {
    let mut picks = Vec::new();
    let mut total = 0u64;
    for &size in candidates {
        if size < SAMPLE_MIN_FILE_BYTES {
            continue;
        }
        let read = size.min(SAMPLE_MAX_FILE_BYTES);
        picks.push(read);
        total += read;
        if picks.len() >= SAMPLE_MAX_FILES || total >= SAMPLE_MIN_TOTAL_BYTES {
            break;
        }
    }
    picks
}

/// Pure bytes/second math of the sample: `None` on a zero-byte read or a
/// zero elapsed time (the caller falls back to the planning constant).
fn speed_bps(bytes: u64, elapsed: Duration) -> Option<u64> {
    let secs = elapsed.as_secs_f64();
    if bytes == 0 || secs <= 0.0 {
        None
    } else {
        Some((bytes as f64 / secs) as u64)
    }
}

/// True when the candidate list already satisfies the sample goals
/// (enough files or enough bytes): the walk can stop early.
fn sample_satisfied(candidates: &[(PathBuf, u64)]) -> bool {
    let sizes: Vec<u64> = candidates.iter().map(|c| c.1).collect();
    let picks = pick_sample_reads(&sizes);
    picks.len() >= SAMPLE_MAX_FILES || picks.iter().sum::<u64>() >= SAMPLE_MIN_TOTAL_BYTES
}

/// Remaining walk budget: entries enumerated and wall time (whichever runs
/// out first stops the search).
struct SampleBudget {
    entries_left: u64,
    deadline: Instant,
}

impl SampleBudget {
    fn exhausted(&self) -> bool {
        self.entries_left == 0 || Instant::now() >= self.deadline
    }
}

/// Collects the sample candidates: a bounded depth-first walk (NOT the full
/// scanner pass) over `root` that stops at the entry/time budgets or as soon
/// as the candidate list satisfies the sample goals. Symlinked entries are
/// never descended into or sampled.
fn collect_sample_candidates(root: &Path) -> Vec<(PathBuf, u64)> {
    let mut budget = SampleBudget {
        entries_left: SAMPLE_MAX_ENTRIES,
        deadline: Instant::now() + SAMPLE_WALK_BUDGET,
    };
    let mut out = Vec::new();
    walk_sample_candidates(root, 0, &mut budget, &mut out);
    out
}

/// Recursive worker of [`collect_sample_candidates`].
fn walk_sample_candidates(
    dir: &Path,
    depth: usize,
    budget: &mut SampleBudget,
    out: &mut Vec<(PathBuf, u64)>,
) {
    if budget.exhausted() || depth > SAMPLE_MAX_DEPTH || sample_satisfied(out) {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return; // unreadable dir: not a wizard failure, just fewer candidates
    };
    for entry in entries.flatten() {
        if budget.exhausted() || sample_satisfied(out) {
            return;
        }
        budget.entries_left -= 1;
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            walk_sample_candidates(&path, depth + 1, budget, out);
        } else if file_type.is_file() {
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let size = meta.len();
            if size >= SAMPLE_MIN_FILE_BYTES {
                out.push((path, size));
                if sample_satisfied(out) {
                    return;
                }
            }
        }
    }
}

/// Reads up to `read_len` bytes of `path` through direct IO (open included)
/// and returns the bytes actually read. Chunked like verify's hashing loop:
/// sector-multiple buffer and offsets (D2), short read = EOF.
fn read_sample_file(
    file_ext: &dyn FileExtMeta,
    path: &Path,
    read_len: u64,
    sector: usize,
) -> Result<u64, SgError> {
    let sector = sector.max(1);
    let mut file = file_ext.open_direct(path, false)?;
    let mut buf = AlignedBuf::new(sample_buffer_len(read_len, sector), sector)?;
    let mut bytes = 0u64;
    let mut offset = 0u64;
    loop {
        if offset >= read_len {
            break;
        }
        let read = file_ext.direct_read(&file, offset, &mut buf)?;
        if read == 0 {
            break; // EOF (the backend maps it to a zero-byte read)
        }
        bytes += read as u64;
        offset += read as u64;
        if read < buf.len() {
            break; // short read = EOF
        }
    }
    let _ = file.close();
    Ok(bytes)
}

/// Chunk length for the sample reads: the read cap rounded down to a sector
/// multiple, capped at ~4 MiB, never below one sector (verify's shape).
fn sample_buffer_len(read_len: u64, sector: usize) -> usize {
    let sector = sector.max(1);
    let max_chunks = (SAMPLE_CHUNK_BYTES / sector).max(1);
    let needed = (read_len.div_ceil(sector as u64) as usize).max(1);
    max_chunks.min(needed).saturating_mul(sector)
}

/// Message of the no-TTY refusal (UX.md: wizard requires an interactive
/// terminal; subcommands with --json are the scriptable path). Exit 6.
pub const WIZARD_NOT_INTERACTIVE_MSG: &str =
    "wizard требует интерактивный терминал; используйте субкоманды --json";

/// Message when no disk can be offered (only the system drive, or no drives
/// at all): a polite goodbye and a clean exit 0 (UX.md scenario step 1).
pub const NO_SELECTABLE_DISKS_MSG: &str =
    "Подходящих дисков не нашлось: системный диск мастер не предлагает. \
Подключите архивный SSD и запустите мастер снова.";

/// Pause prompt printed before waiting for Enter when the scenario ends
/// with nothing to do (UX.md "Правила мастера", owner decision 2026-12-03:
/// a double-click console window must not close before the message is read).
pub const PRESS_ENTER_TO_CLOSE_MSG: &str = "Нажмите Enter, чтобы закрыть...";

/// Human reason printed when a prompt itself failed or was cancelled
/// (Esc / Ctrl-C / an unreadable input): the wizard NEVER ends without a
/// visible reason. Owner report of 2026-12-04 ("фазу 2 да, затем приложение
/// просто завершается") — the post-yes exits used to be silent, and in a
/// double-clicked console the window collapsed before any message could be
/// read, leaving nothing on disk and nothing on screen to diagnose.
/// A typed-ahead keystroke (pressed while the wizard was busy) also lands
/// here: a bare Enter answers the default (N for phase 2), an Esc cancels —
/// both now say so plainly instead of just closing.
fn prompt_abort_line(err: &SgError) -> String {
    match err {
        SgError::UserCancelled => {
            "Мастер прерван: отмена (Esc) или введённый заранее ввод.".to_owned()
        }
        other => format!("Мастер прерван: {other}"),
    }
}

/// ANSI color of the verdict header per status (UX.md "Правила мастера":
/// colors only when a TTY and no --no-color).
const ANSI_GREEN: &str = "\x1b[32m";
const ANSI_YELLOW: &str = "\x1b[33m";
const ANSI_RED: &str = "\x1b[31m";
const ANSI_RESET: &str = "\x1b[0m";

// ---------------------------------------------------------------------------
// Disk choices
// ---------------------------------------------------------------------------

/// One selectable-or-marked device of the wizard's disk list.
#[derive(Debug, Clone, PartialEq)]
pub struct DiskChoice {
    /// Device as reported by the platform probe.
    pub info: DeviceInfo,
    /// True when this device hosts the system volume: shown with a
    /// "SYSTEM — не предлагать" marker, never selectable (UX.md).
    pub system: bool,
    /// Volume path the operations will run on (first volume letter; `None`
    /// for devices without mounted volumes — they cannot be verified).
    pub volume_path: Option<PathBuf>,
}

impl DiskChoice {
    /// True when the wizard may offer this disk for selection.
    pub fn selectable(&self) -> bool {
        !self.system && self.volume_path.is_some()
    }
}

/// Builds the wizard's choice list from the probe result: marks the system
/// device and resolves the operation volume path per device. Devices without
/// mounted volumes are NOT shown at all (owner decision of 2026-12-03,
/// UX.md: file-level verify/refresh is impossible on them, `raw-read` is the
/// only way to work with such disks).
pub fn collect_choices(devices: &[DeviceInfo], system_drive: Option<&str>) -> Vec<DiskChoice> {
    devices
        .iter()
        .filter(|info| !info.letters.is_empty())
        .map(|info| DiskChoice {
            system: is_system_device(info, system_drive),
            volume_path: info
                .letters
                .first()
                .map(|letter| PathBuf::from(volume_root(letter))),
            info: info.clone(),
        })
        .collect()
}

/// Extracts the system drive letter (e.g. `"C:"`) from a `%SystemRoot%`
/// value (`"C:\WINDOWS"`). Cross-platform soft: `None` when the value is
/// absent or does not look like a drive letter.
pub fn system_drive_from_env_value(value: Option<&str>) -> Option<String> {
    let value = value?;
    let prefix: String = value
        .chars()
        .take_while(|c| *c != '\\' && *c != '/')
        .collect();
    let upper = prefix.to_ascii_uppercase();
    if upper.len() == 2 && upper.as_bytes()[1] == b':' {
        Some(upper)
    } else {
        None
    }
}

/// Reads `%SystemRoot%` and returns the system drive letter (Windows; other
/// systems do not set the variable → `None`, nothing gets marked).
pub fn system_drive_from_env() -> Option<String> {
    system_drive_from_env_value(std::env::var("SystemRoot").ok().as_deref())
}

/// True when the device hosts the system volume (exact, case-insensitive
/// letter match — UX.md: shown marked, never offered).
pub fn is_system_device(info: &DeviceInfo, system_drive: Option<&str>) -> bool {
    match system_drive {
        Some(drive) => info
            .letters
            .iter()
            .any(|letter| letter.eq_ignore_ascii_case(drive)),
        None => false,
    }
}

/// Volume root path for the operations: a Windows drive letter `"E:"` must
/// become `"E:\"` (a bare `"E:"` would mean "current directory on E:");
/// non-letter paths (and future Linux mount points) pass through as is.
fn volume_root(letter: &str) -> String {
    if letter.len() == 2 && letter.as_bytes()[1] == b':' {
        format!("{letter}\\")
    } else {
        letter.to_owned()
    }
}

/// Human name of the target for prompts and the verdict header:
/// `E: "ARCHIVE"` (label omitted when absent).
fn target_name(choice: &DiskChoice) -> String {
    let letter = choice.info.letters.first().cloned().unwrap_or_default();
    match &choice.info.label {
        Some(label) => format!("{letter} \"{label}\""),
        None => letter,
    }
}

/// One line of the disk list (UX.md example): `E:  SSD  2 TB  USB  "ARCHIVE"`;
/// the system device gets the non-offer marker instead. No health marker:
/// SMART is queried only after the user chose a disk (owner decision of
/// 2026-12-04) — the list must not fake a status it has not read; health
/// appears in the SMART step and the verdict. Console output stays
/// printable-ASCII decorated only (owner decision of 2026-12-04): plain
/// quotes instead of the old guillemets.
fn render_choice(choice: &DiskChoice) -> String {
    let info = &choice.info;
    let letter = info.letters.first().map(String::as_str).unwrap_or("-");
    let size = info
        .size_bytes
        .map(format_bytes_human)
        .unwrap_or_else(|| "?".to_owned());
    if choice.system {
        format!(
            "{letter}  {}  {size}  SYSTEM - не предлагать (системный диск)",
            info.kind.display_name(),
        )
    } else {
        let mut line = format!(
            "{letter}  {}  {size}  {}",
            info.kind.display_name(),
            info.bus.display_name(),
        );
        if let Some(label) = info.label.as_deref() {
            line.push_str(&format!("  \"{label}\""));
        }
        line
    }
}

// ---------------------------------------------------------------------------
// Estimates (used space + measured-or-planning throughput; PLAN.md step 13
// shape, owner decision of 2026-12-04 for the measured basis)
// ---------------------------------------------------------------------------

/// Basis behind [`Phase1Estimate::bytes_total`] (owner finding of
/// 2026-12-04: honest wording — the estimate's number and the progress
/// line's data total are different figures and must not read as a
/// contradiction).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SizeBasis {
    /// Everything occupied on the volume (GetDiskFreeSpaceEx total − free):
    /// MFT and service areas included, so it exceeds the sum of the file
    /// sizes the pass will actually hash (the progress line's total).
    VolumeUsed,
    /// Raw device capacity: the fallback when the used-space probe failed.
    Capacity,
}

/// Phase-1 duration estimate shown before the start confirmation (UX.md:
/// "честная оценка длительности и подтверждение [Y/n]").
#[derive(Debug, Clone, PartialEq)]
pub struct Phase1Estimate {
    /// Human target name (`E: «ARCHIVE»`).
    pub target: String,
    /// Bytes phase 1 is going to read: the USED volume space when the probe
    /// reports it, else the device capacity.
    pub bytes_total: Option<u64>,
    /// What [`Phase1Estimate::bytes_total`] counts
    /// ([`SizeBasis::VolumeUsed`] or the [`SizeBasis::Capacity`] fallback) —
    /// the estimate line names its basis instead of a bare «занято».
    pub size_basis: SizeBasis,
    /// Throughput behind the estimate (bytes/s): the measured read-sample
    /// speed when available, else the [`ESTIMATE_THROUGHPUT_BPS`] fallback.
    pub throughput_bps: u64,
    /// True when `throughput_bps` came from the read sample
    /// ([`sample_read_speed`]), not from the planning constant.
    pub measured: bool,
    /// Parallel readers of the calibration (`SampleOutcome::threads`) when
    /// the estimate is measured; `None` otherwise (and always `Some(1)`
    /// plus for a single-file sample — no thread count is then shown).
    pub measured_threads: Option<usize>,
    /// Estimated read-pass duration in seconds; `None` when the size is
    /// unknown.
    pub estimated_seconds: Option<u64>,
}

/// Builds the phase-1 estimate: the USED volume space (fallback: the raw
/// device capacity) ÷ the throughput. The throughput is the measured
/// read-sample speed when the calibration succeeded (owner decision of
/// 2026-12-04 — on slow bridges the planning constant can be off by an
/// order of magnitude), else the conservative constant (RESEARCH.md §5).
/// SMART adds only seconds and is mentioned in the estimate line, not in
/// the math.
///
/// `used` comes from [`DeviceProbe::volume_used_bytes`] for the chosen
/// volume: the estimate reads the USED volume space, not the raw capacity
/// (owner decision of 2026-12-04) — phase 1 walks files, so an
/// almost-empty 2 TB archive must not promise hours. A probe failure
/// upstream already degrades to `None` (the capacity fallback). The one
/// extra parameter stays the single carrier of the calibration result:
/// `sample` brings both the speed and the parallel reader count.
pub fn phase1_estimate(
    choice: &DiskChoice,
    used: Option<u64>,
    sample: Option<SampleOutcome>,
) -> Phase1Estimate {
    let bytes_total = used.or(choice.info.size_bytes);
    let size_basis = if used.is_some() {
        SizeBasis::VolumeUsed
    } else {
        SizeBasis::Capacity
    };
    let throughput_bps = sample.map_or(ESTIMATE_THROUGHPUT_BPS as u64, |outcome| outcome.bps);
    let measured_threads = sample.map(|outcome| outcome.threads);
    let estimated_seconds = bytes_total.map(|b| (b as f64 / throughput_bps as f64).ceil() as u64);
    Phase1Estimate {
        target: target_name(choice),
        bytes_total,
        size_basis,
        throughput_bps,
        measured: sample.is_some(),
        measured_threads,
        estimated_seconds,
    }
}

/// Russian plural of the thread count for the estimate line ("в 2 потока",
/// "в 4 потока"; the sample never exceeds four readers, but stay correct
/// for any count).
fn threads_phrase(threads: usize) -> String {
    let mod10 = threads % 10;
    let mod100 = threads % 100;
    let word = if (2..=4).contains(&mod10) && !(11..=14).contains(&mod100) {
        "потока"
    } else {
        "потоков"
    };
    format!("в {threads} {word}")
}

/// Human line of the phase-1 estimate (UX.md example shape:
/// `Оценка времени: ~1 ч 25 мин (занято на томе 1.9 TB по ~400 MB/s)`).
/// The size basis is named honestly (owner finding of 2026-12-04: the
/// occupied VOLUME space — MFT/service included — is larger than the sum
/// of the file sizes the progress line counts, so a bare «занято 168 GB»
/// next to «данных: …/150.6 GB» read as a contradiction; the volume basis
/// says «занято на томе», the capacity fallback says «ёмкость»). With a
/// successful calibration the speed basis is the measurement
/// (`занято на томе 168 GB, замерено 17 MB/s в 4 потока`; a single-thread
/// sample omits the thread count); without one the planning constant is
/// named (`по ~400 MB/s`).
fn estimate_line(estimate: &Phase1Estimate) -> String {
    match (estimate.bytes_total, estimate.estimated_seconds) {
        (Some(bytes), Some(seconds)) => {
            let size = match estimate.size_basis {
                SizeBasis::VolumeUsed => format!("занято на томе {}", format_bytes_human(bytes)),
                SizeBasis::Capacity => format!("ёмкость {}", format_bytes_human(bytes)),
            };
            let basis = if estimate.measured {
                let speed = format!("замерено {}/s", format_bytes_human(estimate.throughput_bps));
                let threads = match estimate.measured_threads {
                    Some(n) if n > 1 => format!(" {speed} {}", threads_phrase(n)),
                    _ => format!(" {speed}"),
                };
                format!("{size}{threads}")
            } else {
                format!(
                    "{size} по ~{}/s",
                    format_bytes_human(estimate.throughput_bps)
                )
            };
            format!(
                "Оценка времени: {} ({}). SMART-опрос занимает секунды.",
                format_duration_rus(seconds),
                basis,
            )
        }
        _ => "Оценка времени: объём диска неизвестен, оценка уточнится по ходу \
              проверки. SMART-опрос занимает секунды."
            .to_owned(),
    }
}

/// Phase-2 offer shown before the `[y/N]` confirmation (REFRESH.md §8: files
/// count, total write volume, duration and wear estimate up front).
#[derive(Debug, Clone, PartialEq)]
pub struct Phase2Offer {
    /// Files selected by the age filter (default 6 months).
    pub files: u64,
    /// Bytes that will be written: the sum of the target sizes — one full
    /// write pass over the data (REFRESH.md §8).
    pub bytes_to_write: u64,
    /// Estimated duration in seconds: write volume ÷ half the throughput.
    /// The throughput is the measured verify-pass read speed when available
    /// (owner decision of 2026-12-04), else the planning constant
    /// ([`ESTIMATE_THROUGHPUT_BPS`]) halved.
    pub estimated_seconds: Option<u64>,
    /// Measured verify-pass read throughput (bytes/s) behind the duration
    /// estimate; `None` = the planning-constant fallback was used.
    pub measured_read_bps: Option<u64>,
    /// Share of the drive surface the pass programs once
    /// (`written / capacity × 100`; one P/E cycle per rewritten LBA).
    /// Deliberately NOT a share of the endurance budget: a 151 GB pass on
    /// a 512 GB drive touches ~29% of the surface but a fraction of a
    /// percent of the rated TBW (owner finding 2026-12-04 — the old
    /// "износ ~ 29.4% ресурса диска" line read as "one pass burns a third
    /// of the drive"). `None` when the capacity is unknown.
    pub wear_cost_percent: Option<f64>,
    /// Ready-to-copy manual command printed on a decline
    /// (`ssd-guard refresh <path> --all`).
    pub command: String,
}

/// Builds the phase-2 offer from the verify result joined with the manifest
/// entries: every manifest-backed file the pass verified (Matched + New —
/// the `--all` scope; owner decision of 2026-12-04: the rewrite schedule is
/// per-volume, there is no per-file age filter any more — file mtimes are
/// unreliable, unfilled dates read as 1970).
///
/// `measured_read_bps` is the verify pass's measured read throughput (see
/// [`verify_measured_bps`]) — already the PARALLEL speed of the channel:
/// verify hashes over a rayon pool (the same queue depth the sample
/// calibrates), so no re-scaling is needed here. The refresh duration is
/// the write volume ÷ half of it (refresh ≈ twice slower than a read — the
/// ×2 factor of REFRESH.md §8 stays even on the measured basis). `None`
/// falls back to the planning constant (owner decision of 2026-12-04: the
/// fact beats the constant whenever the fact exists).
pub fn phase2_offer(
    verify: &VerifyRun,
    entries: &[ManifestEntry],
    capacity_bytes: Option<u64>,
    measured_read_bps: Option<u64>,
    command: String,
) -> Phase2Offer {
    let by_path: HashMap<&str, &ManifestEntry> = entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry))
        .collect();
    let mut files = 0u64;
    let mut bytes_to_write = 0u64;
    for file in &verify.result.files {
        if !matches!(file.category, VerifyCategory::Matched | VerifyCategory::New) {
            continue;
        }
        let Some(entry) = by_path.get(file.rel_path.as_str()) else {
            continue;
        };
        files += 1;
        bytes_to_write += entry.size;
    }
    offer_from_totals(
        files,
        bytes_to_write,
        capacity_bytes,
        measured_read_bps,
        command,
    )
}

/// The same offer built from the manifest alone — the phase-2 offer after a
/// phase-1 DECLINE (owner decision of 2026-12-04: decline phase 1 → offer
/// phase 2 when possible, do not just close). No fresh verify results exist
/// there, so the manifest totals stand in for them; the pass itself
/// re-reads and re-verifies every byte it writes (REFRESH.md §2/§7), so a
/// fresh phase-1 pass is not required for the rewrite to be safe.
pub fn phase2_offer_from_entries(
    entries: &[ManifestEntry],
    capacity_bytes: Option<u64>,
    measured_read_bps: Option<u64>,
    command: String,
) -> Phase2Offer {
    let files = entries.len() as u64;
    let bytes_to_write = entries.iter().map(|entry| entry.size).sum();
    offer_from_totals(
        files,
        bytes_to_write,
        capacity_bytes,
        measured_read_bps,
        command,
    )
}

/// Shared tail of the two offer builders: the duration/wear math.
fn offer_from_totals(
    files: u64,
    bytes_to_write: u64,
    capacity_bytes: Option<u64>,
    measured_read_bps: Option<u64>,
    command: String,
) -> Phase2Offer {
    // Refresh reads and writes the same channel: ≈ half the read throughput
    // (RESEARCH.md §5, "Refresh ≈ вдвое медленнее чтения") — of the MEASURED
    // verify speed when available, else of the planning constant.
    let write_bps = measured_read_bps.map_or(ESTIMATE_THROUGHPUT_BPS / 2.0, |bps| bps as f64 / 2.0);
    let estimated_seconds = Some((bytes_to_write as f64 / write_bps).ceil() as u64);
    let wear_cost_percent = capacity_bytes
        .filter(|capacity| *capacity > 0)
        .map(|capacity| bytes_to_write as f64 / capacity as f64 * 100.0);
    Phase2Offer {
        files,
        bytes_to_write,
        estimated_seconds,
        measured_read_bps,
        wear_cost_percent,
        command,
    }
}

/// Read throughput the verify pass actually measured (bytes/s) — the honest
/// basis for the phase-2 estimate; `None` for a zero-length pass.
fn verify_measured_bps(verify: &VerifyRun) -> Option<u64> {
    let bps = verify.result.stats.throughput_bps;
    if bps > 0.0 {
        Some(bps as u64)
    } else {
        None
    }
}

/// Human lines of the phase-2 offer (facts first, UX.md tone rules: no
/// jargon, every number with its meaning). When the duration rests on the
/// measured verify speed, the basis is named.
fn offer_lines(offer: &Phase2Offer) -> Vec<String> {
    let mut lines = vec![format!(
        "К перезаписи: {} файлов, объём записи {} — это один проход записи по данным.",
        offer.files,
        format_bytes_human(offer.bytes_to_write),
    )];
    // No percentage anywhere (owner decision of 2026-12-04, insisted
    // twice): any "износ N%" figure — surface share or endurance share —
    // read as "this pass burns a chunk of the drive". The honest cost is
    // exactly what REFRESH.md §8 says, one full write pass over the data.
    let wear = "износ: один полный проход записи по данным";
    let time = offer
        .estimated_seconds
        .map(format_duration_rus)
        .unwrap_or_else(|| "время неизвестно".to_owned());
    let time_line = match offer.measured_read_bps {
        Some(_) => format!("Оценка времени: {time} (по замеренной скорости прохода). {wear}."),
        None => format!("Оценка времени: {time}. {wear}."),
    };
    lines.push(time_line);
    lines
}

// ---------------------------------------------------------------------------
// Pass continuation (owner feature "Продолжить", 2026-12-06)
// ---------------------------------------------------------------------------

/// The unfinished-pass data the wizard's continuation prompt shows.
#[derive(Debug, Clone, PartialEq)]
pub struct PassOffer {
    /// Phase of the unfinished pass.
    pub phase: PassPhase,
    /// RFC3339 UTC date X of the interrupted pass.
    pub pass_date: String,
    /// Catalog files already stamped (read/rewritten) by pass X.
    pub stamped: u64,
    /// Catalog size (M).
    pub total: u64,
}

/// The three answers of the continuation prompt (owner requirement 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PassDecision {
    /// Continue pass X: process only files without a stamp of X, stamping
    /// with the SAME date X.
    Continue,
    /// Start over: a new pass with a new date (the phase's previous records
    /// are compacted away).
    Fresh,
    /// Do nothing (the wizard's «Отмена»).
    Cancel,
}

/// The pass date as a human reads it. The store keeps RFC3339 UTC (the
/// machine form — reports, JSON and the verdict facts keep it too), but a
/// wizard line «проход от 2026-12-05T23:01:40.039441Z» is machine-speak:
/// here the date becomes LOCAL wall-clock with a coarse age, so a
/// half-year-old interrupted pass is recognized as stale at a glance
/// (owner request of 2026-12-06: «прогон может дойти до половины,
/// прождать ещё полгода, затем диск будет предлагать его продолжить —
/// нужно показать пользователю дату неоконченного прогона»).
fn human_pass_date_with_now(rfc3339: &str, now: jiff::Timestamp) -> String {
    let Ok(parsed) = rfc3339.parse::<jiff::Timestamp>() else {
        // Never hide the date behind a formatting failure.
        return rfc3339.to_owned();
    };
    let local = parsed.to_zoned_datetime(jiff::tz::TimeZone::system());
    const MONTHS: [&str; 12] = [
        "января",
        "февраля",
        "марта",
        "апреля",
        "мая",
        "июня",
        "июля",
        "августа",
        "сентября",
        "октября",
        "ноября",
        "декабря",
    ];
    let date = local.date();
    let time = local.time();
    // Coarse age in whole seconds (clock skew into the future reads as
    // fresh — the absolute local date is right there next to it).
    let age_secs = now.as_second() - parsed.as_second();
    let age = if age_secs < 3600 {
        "меньше часа назад".to_owned()
    } else if age_secs < 86_400 {
        format!("{} ч. назад", age_secs / 3600)
    } else {
        let days = age_secs / 86_400;
        if days < 60 {
            format!("{} дн. назад", days)
        } else if days < 365 {
            format!("{} мес. назад", days / 30)
        } else {
            let years = (days / 365) as u64;
            let word = if years % 10 == 1 && years % 100 != 11 {
                "год"
            } else if matches!(years % 10, 2..=4) && !(11..=14).contains(&(years % 100)) {
                "года"
            } else {
                "лет"
            };
            format!("{years} {word} назад")
        }
    };
    format!(
        "{} {} {}, {:02}:{:02} ({})",
        date.day(),
        MONTHS[(date.month() as usize - 1) % 12],
        date.year(),
        time.hour(),
        time.minute(),
        age
    )
}

/// [`human_pass_date_with_now`] against the wall clock.
fn human_pass_date(rfc3339: &str) -> String {
    human_pass_date_with_now(rfc3339, jiff::Timestamp::now())
}

/// Human line announcing a detected unfinished pass (said before the prompt,
/// so the numbers stay in the scrollback). The date is the pass's own date
/// in LOCAL human form — a continuation offered half a year later must be
/// recognizable as stale (owner request of 2026-12-06).
pub fn unfinished_pass_line(offer: &PassOffer) -> String {
    format!(
        "Найден незавершённый проход от {}: обработано {} из {} файлов.",
        human_pass_date(&offer.pass_date),
        offer.stamped,
        offer.total
    )
}

/// Joins a verify result with the manifest entries: manifest paths missing
/// from the pass's per-file list (files skipped because they were already
/// stamped by the continued pass X) come back synthesized as `Matched` from
/// their entries — the same stand-in the phase-1 decline path uses. Safety
/// is unchanged: every file is rechecked (size+mtime) and its content
/// re-hashed during the rewrite itself (REFRESH.md §2/§7). The stats stay
/// the pass's own — the join is a target-selection view, not a report.
pub fn join_verify_with_manifest(verify: &VerifyResult, entries: &[ManifestEntry]) -> VerifyResult {
    let present: std::collections::HashSet<&str> =
        verify.files.iter().map(|f| f.rel_path.as_str()).collect();
    let mut files = verify.files.clone();
    for entry in entries {
        if !present.contains(entry.path.as_str()) {
            files.push(VerifyFileResult {
                rel_path: entry.path.clone(),
                category: VerifyCategory::Matched,
                size: entry.size,
                hash: Some(entry.hash.clone()),
            });
        }
    }
    files.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    VerifyResult {
        files,
        stats: verify.stats,
        warnings: verify.warnings.clone(),
    }
}

/// Builds the verify result for the phase-2 pass from the manifest alone —
/// the phase-1 DECLINE path (owner decision of 2026-12-04) and the
/// `refresh --continue` CLI form: no fresh phase-1 per-file numbers exist
/// there, the baseline entries stand in as matched (see
/// [`join_verify_with_manifest`] for the safety argument).
pub fn synth_verify_from_entries(entries: &[ManifestEntry]) -> VerifyResult {
    join_verify_with_manifest(
        &VerifyResult {
            files: Vec::new(),
            stats: VerifyStats::default(),
            warnings: Vec::new(),
        },
        entries,
    )
}

/// Phase-2 offer over an explicit pending list (the continuation form: only
/// the files still missing a stamp of the interrupted pass X).
pub fn phase2_offer_from_pending(
    files: u64,
    bytes_to_write: u64,
    capacity_bytes: Option<u64>,
    measured_read_bps: Option<u64>,
    command: String,
) -> Phase2Offer {
    offer_from_totals(
        files,
        bytes_to_write,
        capacity_bytes,
        measured_read_bps,
        command,
    )
}

/// The continuation-offer volume: files of the joined target view (the
/// offer's Matched+New scope) WITHOUT a stamp of pass X, and their byte
/// total from the manifest entries.
fn pending_offer_totals(
    joined: &VerifyResult,
    stamped: &std::collections::HashSet<String>,
    entries: &[ManifestEntry],
) -> (u64, u64) {
    let sizes: HashMap<&str, u64> = entries
        .iter()
        .map(|entry| (entry.path.as_str(), entry.size))
        .collect();
    let mut files = 0u64;
    let mut bytes = 0u64;
    for file in &joined.files {
        if !matches!(file.category, VerifyCategory::Matched | VerifyCategory::New) {
            continue;
        }
        if stamped.contains(&file.rel_path) {
            continue;
        }
        if let Some(size) = sizes.get(file.rel_path.as_str()) {
            files += 1;
            bytes += size;
        }
    }
    (files, bytes)
}

/// Detects an unfinished verify pass for the wizard's phase-1 offer: reads
/// the manifest (the catalog) and consults the pass store. A missing or
/// foreign manifest has no catalog → `Ok(None)`; an unreadable one is a real
/// error (the verify pass would fail on it anyway).
fn detect_verify_pass(
    deps: &WizardDeps<'_>,
    ctx: &UiCtx,
    root: &Path,
) -> Result<Option<UnfinishedPass>, SgError> {
    let manifest_path = ctx
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(root));
    let identity = deps
        .probe
        .volume_identity(&VolumePath::new(root.to_string_lossy().into_owned()))?;
    match open_manifest(&manifest_path, &identity)? {
        ManifestStatus::Valid { entries, .. } => {
            let catalog: Vec<String> = entries.iter().map(|e| e.path.clone()).collect();
            passes::detect_unfinished(root, PassPhase::Verify, &catalog)
        }
        _ => Ok(None),
    }
}

/// Latest refresh-pass coverage in the store against the catalog — the
/// verdict's rewrite-coverage fact when phase 2 did not run this session.
fn latest_refresh_facts(root: &Path, entries: &[ManifestEntry]) -> Option<PassFacts> {
    let catalog: Vec<String> = entries.iter().map(|e| e.path.clone()).collect();
    match passes::latest_pass(root, PassPhase::Refresh) {
        Ok(Some(state)) => Some(passes::pass_facts(&state, &catalog)),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// UI trait and context
// ---------------------------------------------------------------------------

/// The wizard's user interface. The orchestration ([`run`]) only knows this
/// trait; the terminal implementation is [`InteractiveUi`], tests inject
/// doubles. Interactive methods return `Err(SgError::UserCancelled)` when
/// the user aborts a prompt (Esc / Ctrl-C) — that maps to exit 6 (UX.md §3).
pub trait WizardUi: Sync {
    /// Shows the disk list and asks which disk to work on (default: the
    /// first selectable one). `choices` never contains the system device.
    fn select_disk(&self, choices: &[DiskChoice]) -> Result<usize, SgError>;

    /// Confirms the phase-1 start after the estimate was shown; default Y
    /// (UX.md). `Ok(false)` is a normal decline (exit 0), not a cancellation.
    fn confirm_start(&self, estimate: &Phase1Estimate) -> Result<bool, SgError>;

    /// Confirms phase 2 (write!) after the offer was shown; default N
    /// (UX.md / D8). `Ok(false)` = decline: the standalone command is
    /// printed, the scenario continues to the report.
    fn confirm_phase2(&self, offer: &Phase2Offer) -> Result<bool, SgError>;

    /// Asks what to do with an unfinished pass found BEFORE the standard
    /// phase question (owner requirement 4): continue it / start over /
    /// cancel. The item texts and the safe default are the implementation's
    /// business — the write phase must default to [`PassDecision::Cancel`]
    /// (D1: a typed-ahead Enter must never start a write).
    fn choose_pass(&self, offer: &PassOffer) -> Result<PassDecision, SgError>;

    /// Prints one plain line of the scenario (facts, verdict, report path).
    fn say(&self, line: &str);

    /// Announces a stage (e.g. "SMART", "Проверка данных").
    fn stage(&self, label: &str);

    /// Closes the current stage (prints the closing marker).
    fn stage_done(&self);

    /// Verify-pass progress event (relayed from the hashing workers).
    fn verify_progress(&self, progress: VerifyProgress);

    /// Refresh-pass progress event (relayed from the pool workers).
    fn refresh_progress(&self, progress: crate::refresh::RefreshProgress);

    /// Waits for the user to press Enter (one stdin line). Used when the
    /// scenario ends with nothing to do (UX.md "Правила мастера": in the
    /// interactive mode the closing message must stay readable — the
    /// double-click console window must not collapse instantly). Read errors
    /// are silently ignored: the pause is a courtesy, never a failure (the
    /// exit code stays 0).
    fn wait_enter(&self);
}

/// Configuration of one wizard run (CLI flags + platform-independent knobs).
#[derive(Debug, Clone)]
pub struct UiCtx {
    /// `--manifest <path>` override; default `<volume>/.ssd-guard/manifest.jsonl`.
    pub manifest: Option<PathBuf>,
    /// Verdict thresholds (VERDICT.md v1 defaults unless overridden).
    pub thresholds: VerdictThresholds,
    /// Report output directory. UX.md "Отчёты": the current working
    /// directory — never the archive volume.
    pub report_dir: PathBuf,
    /// System drive letter (e.g. `"C:"`); that device is marked and never
    /// offered. See [`system_drive_from_env`].
    pub system_drive: Option<String>,
    /// ANSI colors are allowed (a TTY and no `--no-color`).
    pub color: bool,
}

impl UiCtx {
    /// Default settings: no overrides, VERDICT.md thresholds, reports into
    /// `report_dir`, no system-drive knowledge, colors off.
    pub fn new(report_dir: PathBuf) -> Self {
        Self {
            manifest: None,
            thresholds: VerdictThresholds::default(),
            report_dir,
            system_drive: None,
            color: false,
        }
    }
}

/// Platform backends and hooks the wizard needs (ARCHITECTURE.md: concrete
/// implementations attach in main.rs for the target OS).
pub struct WizardDeps<'a> {
    /// Device listing + volume identity (probe trait).
    pub probe: &'a dyn DeviceProbe,
    /// Direct IO adapter for the verify/refresh passes.
    pub file_ext: &'a dyn FileExtMeta,
    /// Platform native SMART provider (DECISIONS.md D6-3): sg-win's NVMe
    /// protocol query + SAT pass-through, attached in main.rs. The by-bus
    /// selection in [`crate::smart`] picks the right method; `None` on
    /// platforms without a backend — the SMART step then degrades to a
    /// warning (exit 5 semantics in subcommands).
    pub smart_native: Option<&'a dyn NativeSmart>,
    /// Optional bin-level hook fired after a fresh baseline was created (the
    /// Windows binary hides the `.ssd-guard` directory, mirroring the verify
    /// subcommand); receives the volume root.
    pub on_fresh_manifest: Option<&'a dyn Fn(&Path)>,
}

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// True when both stdin and stdout are terminals. The wizard refuses to run
/// otherwise (exit 6, UX.md §1: the wizard is the only interactive entry).
pub fn is_interactive(stdin_is_tty: bool, stdout_is_tty: bool) -> bool {
    stdin_is_tty && stdout_is_tty
}

/// Fractional months between two unix-nanosecond instants (the verdict
/// unit of age, VERDICT.md thresholds).
pub fn months_between(from_unix_nanos: i128, to_unix_nanos: i128) -> f64 {
    let delta_secs = (to_unix_nanos - from_unix_nanos) as f64 / 1_000_000_000.0;
    delta_secs / SECONDS_PER_MONTH
}

fn now_unix_nanos() -> i128 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(delta) => delta.as_nanos() as i128,
        Err(err) => -(err.duration().as_nanos() as i128),
    }
}

/// Human byte size, decimal units (UX.md example: "2 TB", "1.9 TB"); whole
/// values lose the fraction ("2 TB", not "2.0 TB").
pub fn format_bytes_human(bytes: u64) -> String {
    const TB: f64 = 1_000_000_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    const MB: f64 = 1_000_000.0;
    const KB: f64 = 1_000.0;
    let b = bytes as f64;
    let (value, unit) = if b >= TB {
        (b / TB, "TB")
    } else if b >= GB {
        (b / GB, "GB")
    } else if b >= MB {
        (b / MB, "MB")
    } else if b >= KB {
        (b / KB, "kB")
    } else {
        (b, "B")
    };
    if value >= 100.0 || (value - value.round()).abs() < 0.05 {
        format!("{} {}", value.round() as u64, unit)
    } else {
        format!("{value:.1} {unit}")
    }
}

/// Human duration in Russian (UX.md example: "~1 ч 25 мин").
pub fn format_duration_rus(seconds: u64) -> String {
    let minutes = seconds / 60;
    if seconds < 60 {
        format!("~{seconds} сек")
    } else if minutes < 60 {
        format!("~{minutes} мин")
    } else {
        let hours = minutes / 60;
        let rest = minutes % 60;
        if rest == 0 {
            format!("~{hours} ч")
        } else {
            format!("~{hours} ч {rest} мин")
        }
    }
}

/// Russian plural of a month count ("6 месяцев", "1 месяц", "2 месяца").
pub fn months_word(months: u64) -> String {
    if months == 0 {
        return "меньше месяца".to_owned();
    }
    let mod10 = months % 10;
    let mod100 = months % 100;
    let word = if mod10 == 1 && mod100 != 11 {
        "месяц"
    } else if (2..=4).contains(&mod10) && !(11..=14).contains(&mod100) {
        "месяца"
    } else {
        "месяцев"
    };
    format!("{months} {word}")
}

fn paint(text: &str, color: bool, ansi: &str) -> String {
    if color {
        format!("{ansi}{text}{ANSI_RESET}")
    } else {
        text.to_owned()
    }
}

/// Verdict status word for the header (UX.md example: "ВНИМАНИЕ").
fn status_word(status: VerdictStatus) -> &'static str {
    match status {
        VerdictStatus::Ok => "OK",
        VerdictStatus::Attention => "ВНИМАНИЕ",
        VerdictStatus::Critical => "КРИТИЧНО",
    }
}

fn status_ansi(status: VerdictStatus) -> &'static str {
    match status {
        VerdictStatus::Ok => ANSI_GREEN,
        VerdictStatus::Attention => ANSI_YELLOW,
        VerdictStatus::Critical => ANSI_RED,
    }
}

// ---------------------------------------------------------------------------
// Orchestration
// ---------------------------------------------------------------------------

/// Manifest-derived verdict inputs, read after the verify pass. Shared by
/// the wizard and the non-interactive `run` (step 15): both derive the
/// verdict over the same facts (D8).
pub struct ManifestFacts {
    /// Header algorithm (D7) for the refresh pass.
    pub algorithm: Algorithm,
    /// Manifest entries (join partners for the matched files).
    pub entries: Vec<ManifestEntry>,
    /// Age of the last refresh — THE rewrite-schedule source (owner
    /// decision of 2026-12-04: the term counts only from the manifest
    /// `last_refreshed`; file mtimes are unreliable — unfilled dates read
    /// as 1970 and made the age absurd). `None` = no rewrite on record.
    pub last_refresh_months_ago: Option<f64>,
    /// Entry count before the pass; `None` = first run (baseline rule).
    pub files_in_baseline: Option<u64>,
}

/// Age of the manifest's last refresh in fractional months — THE rewrite-
/// schedule source (owner decision of 2026-12-04); `None` = no rewrite on
/// record.
fn refresh_age_months(header: &ManifestHeader, now_unix_nanos: i128) -> Option<f64> {
    header
        .last_refreshed
        .as_deref()
        .and_then(|stamp| stamp.parse::<jiff::Timestamp>().ok())
        .map(|ts| months_between(ts.as_second() as i128 * 1_000_000_000, now_unix_nanos))
}

/// Reads the manifest and derives the verdict facts. A successful verify
/// guarantees a readable manifest, so `Err` here is a genuine internal
/// failure (exit 1 with a message — the wizard never panics).
pub fn manifest_facts(
    manifest_path: &Path,
    verify: &VerifyRun,
    now_ns: i128,
) -> Result<ManifestFacts, SgError> {
    let (header, entries) = read_manifest(manifest_path)?;
    let last_refresh_months_ago = refresh_age_months(&header, now_ns);
    let files_in_baseline = if verify.fresh {
        None
    } else {
        Some(entries.len() as u64)
    };
    Ok(ManifestFacts {
        algorithm: header.algorithm,
        entries,
        last_refresh_months_ago,
        files_in_baseline,
    })
}

/// Prefix of the wizard SMART-degradation line (the stable human part; the
/// chain's raw machine reasons never follow in the interactive output —
/// they ride in the report/JSON only, owner decision of 2026-12-04).
pub const SMART_DEGRADED_PREFIX: &str = "SMART-опрос недоступен";

/// Human line for a PARTIAL SMART degradation (owner decision of
/// 2026-12-04): the report arrived but `passed` is `None` — the bridge did
/// not confirm the health status. Exactly one plain line, no jargon (UX.md
/// tone rules); the reader's raw notes stay in the report/JSON only.
pub const SMART_PARTIAL_LINE: &str =
    "SMART: атрибуты прочитаны, но статус здоровья мост не подтвердил - продолжаем без него";

/// Human line for a FULL SMART degradation (owner decision of 2026-12-04):
/// no reader could produce a report. Replaces the old raw-reasons message;
/// the collected reasons ride in the report/JSON only.
pub const SMART_UNAVAILABLE_LINE: &str =
    "SMART-опрос недоступен (нет прав или мост не поддерживает) - проверки продолжаются без него";

/// Human health summary of one SMART report (owner decision of 2026-12-04:
/// the wizard must show the SMART results right after the stage — the old
/// "full success adds no line" rule left the owner with «результаты smart
/// отчета вообще непонятны»). One plain line, facts only when present:
/// `SMART: здоровье OK - <model>, <t> C, <media state>.` (the wear clause
/// was removed by the same-day owner decision: vendor-packed SATA readings
/// cannot be interpreted honestly); a failed status says so and the checks
/// continue; a report whose status the bridge did not confirm keeps
/// [`SMART_PARTIAL_LINE`]. Raw machine notes never reach this line
/// (report/JSON only). Decorations stay printable-ASCII (owner decision of
/// 2026-12-04): plain hyphen, plain `C` for the temperature unit — the same
/// shape the `smart` subcommand summary uses.
fn smart_health_line(report: &SmartReport) -> String {
    match report.passed {
        Some(true) => {
            let mut facts = Vec::new();
            if let Some(model) = report.model.as_deref() {
                facts.push(model.to_owned());
            }
            if let Some(temperature) = report.temperature_c {
                facts.push(format!("{temperature} C"));
            }
            // Missing counters count as zero, the same way the verdict reads
            // them (VERDICT.md rule 1).
            let media_errors = report.media_errors.unwrap_or(0);
            let reallocated = report.reallocated.unwrap_or(0);
            if media_errors == 0 && reallocated == 0 {
                facts.push("ошибок на носителе нет".to_owned());
            } else {
                facts.push("есть ошибки на носителе - подробности в отчёте".to_owned());
            }
            format!("SMART: здоровье OK - {}.", facts.join(", "))
        }
        Some(false) => "SMART: здоровье ВНИМАНИЕ - диск сообщает о сбое, проверка данных \
                        продолжается."
            .to_owned(),
        None => SMART_PARTIAL_LINE.to_owned(),
    }
}

/// Runs the SMART step through the SAME native selection the `smart`
/// subcommand uses (DECISIONS.md D6-3, sg-core::smart `smart_report`): the
/// chosen device's bus picks exactly one native reader — NVMe → the protocol
/// query, everything else → the SAT/ATA pass-through.
///
/// A degraded run is NOT a failure (ARCHITECTURE.md smart.rs: in the wizard
/// it is a warning, the checks continue). Returns the report (`None` = no
/// reader answered) plus the RAW machine diagnostics for the report/JSON
/// path: the reader's non-fatal notes on success (minus the instrumentation
/// source tags `SMART source: ...` — those are for `--json` consumers) or
/// the collected failure reasons. The interactive output never shows them:
/// [`run`] classifies the outcome and says exactly ONE human line
/// ([`smart_health_line`] for a report, [`SMART_UNAVAILABLE_LINE`] when no
/// reader answered).
fn smart_step(
    deps: &WizardDeps<'_>,
    device: &str,
    bus: Option<BusKind>,
) -> (Option<SmartReport>, Vec<String>) {
    let sources = SmartSources {
        nvme_native: deps.smart_native,
        sat_native: deps.smart_native,
        snt_native: deps.smart_native,
        bus,
    };
    match smart_report(device, &sources) {
        Ok((report, warnings)) => {
            let warnings = warnings
                .into_iter()
                .filter(|warning| !warning.starts_with("SMART source: "))
                .collect();
            (Some(report), warnings)
        }
        // Raw failure reasons (sense dumps, transport tags included) go to
        // the report/JSON path; the human line is the fixed constant above.
        Err(failure) => (None, failure.warnings),
    }
}

/// Default manifest location: `<root>/.ssd-guard/manifest.jsonl`
/// (ARCHITECTURE.md manifest.rs); `--manifest <path>` overrides it.
fn default_manifest_path(root: &Path) -> PathBuf {
    root.join(MANIFEST_DIR_NAME).join(MANIFEST_FILE_NAME)
}

/// Runs the whole wizard scenario (UX.md "Wizard: сценарий по шагам").
///
/// `interactive` must be [`is_interactive`] AND NOT `--json`; when false the
/// wizard refuses on stderr and returns
/// [`ExitCode::UserCancelled`] without touching the UI. The function never
/// panics: internal errors become a message plus the operation's exit code.
///
/// Closing courtesy (owner decision of 2026-12-03 for the no-disks branch,
/// GENERALIZED 2026-12-04 after the owner's live report "answered phase 2
/// yes → the window just closed": in a double-clicked console EVERY terminal
/// state must stay readable until Enter — a declined offer with its manual
/// command, a cancel, a failure — otherwise the window collapses with the
/// reason invisible and unreportable). The pause happens exactly once, at
/// the very end, for every interactive session.
pub fn run(deps: &WizardDeps<'_>, ctx: &UiCtx, ui: &dyn WizardUi, interactive: bool) -> ExitCode {
    if !interactive {
        let _ = eprint_message(WIZARD_NOT_INTERACTIVE_MSG);
        return ExitCode::UserCancelled;
    }
    let code = run_session(deps, ctx, ui);
    ui.say(PRESS_ENTER_TO_CLOSE_MSG);
    ui.wait_enter();
    code
}

/// The scenario body of [`run`] (without the closing courtesy pause).
fn run_session(deps: &WizardDeps<'_>, ctx: &UiCtx, ui: &dyn WizardUi) -> ExitCode {
    // 1) Disk list (UX.md step 1): mark the system drive, offer the rest.
    let devices = match deps.probe.list_devices() {
        Ok(devices) => devices,
        Err(err) => {
            ui.say(&format!("Не удалось получить список дисков: {err}"));
            return err.exit_code();
        }
    };
    let choices = collect_choices(&devices, ctx.system_drive.as_deref());
    ui.say("Подключённые диски:");
    for choice in &choices {
        ui.say(&format!("  {}", render_choice(choice)));
    }
    let selectable: Vec<DiskChoice> = choices
        .iter()
        .filter(|choice| choice.selectable())
        .cloned()
        .collect();
    if selectable.is_empty() {
        ui.say(NO_SELECTABLE_DISKS_MSG);
        // The closing Enter pause happens once, in [`run`], for every
        // interactive session end (owner decision 2026-12-03, generalized
        // 2026-12-04). Exit stays 0.
        return ExitCode::Success;
    }

    // 1b) Disk selection; a prompt cancel is exit 6 — with a visible reason
    // (the wizard never exits silently: owner report of 2026-12-04).
    let index = match ui.select_disk(&selectable) {
        Ok(index) => index,
        Err(err) => {
            ui.say(&prompt_abort_line(&err));
            return err.exit_code();
        }
    };
    let Some(choice) = selectable.get(index) else {
        // Defensive: a UI returned an out-of-range pick.
        ui.say("Выбор диска вне списка — работа завершена.");
        return ExitCode::ExecutionError;
    };
    let Some(root) = choice.volume_path.clone() else {
        return ExitCode::ExecutionError;
    };
    let target = target_name(choice);

    // 2) Honest phase-1 estimate BEFORE the confirmation (UX.md step 2).
    ui.say("Фаза 1 (только чтение): SMART-опрос + полная проверка данных.");
    // The estimate reads the USED volume space, not the raw capacity
    // (owner decision of 2026-12-04): phase 1 walks files. A probe failure
    // falls back silently to the raw capacity (the first letter of the
    // chosen device is the volume — a drive letter on Windows, a mount
    // point on Linux).
    let used = choice
        .info
        .letters
        .first()
        .and_then(|letter| deps.probe.volume_used_bytes(letter).ok())
        .flatten();
    // Speed calibration (owner decision of 2026-12-04): the planning
    // constant can be off by an order of magnitude on slow bridges, so a
    // short read sample of existing files measures the real speed first.
    // The user waits a couple of seconds — say why (the line must come
    // BEFORE the pause). Any sample failure degrades to the constant.
    ui.say("калибровка скорости...");
    let sample = sample_read_speed(&root, deps.file_ext).ok().flatten();
    let estimate = phase1_estimate(choice, used, sample);
    ui.say(&estimate_line(&estimate));

    // Pass continuation (owner requirement 4): an unfinished verify pass is
    // offered BEFORE the standard phase question. Reading the catalog takes
    // seconds on a real archive (572k manifest lines over USB) — say why the
    // wizard went quiet first (the typed-ahead lesson of 2026-12-04).
    ui.say("Читаю базу контрольных сумм...");
    let verify_pass_choice: PassChoice = match detect_verify_pass(deps, ctx, &root) {
        Ok(Some(found)) => {
            let offer = PassOffer {
                phase: found.phase,
                pass_date: found.pass.clone(),
                stamped: found.stamped,
                total: found.total,
            };
            ui.say(&unfinished_pass_line(&offer));
            match ui.choose_pass(&offer) {
                Ok(PassDecision::Continue) => PassChoice::Continue(found.pass),
                Ok(PassDecision::Fresh) => PassChoice::Fresh,
                Ok(PassDecision::Cancel) => {
                    ui.say("Прервано: незавершённый проход не продолжен.");
                    return ExitCode::UserCancelled;
                }
                Err(err) => {
                    ui.say(&prompt_abort_line(&err));
                    return err.exit_code();
                }
            }
        }
        // Nothing to continue: a fresh pass with a new date.
        Ok(None) => PassChoice::Fresh,
        Err(err) => {
            // An unreadable manifest fails the verify pass anyway — fail here
            // with the same message instead of asking a question whose "yes"
            // cannot succeed.
            ui.say(&format!("Не удалось прочитать манифест: {err}"));
            return err.exit_code();
        }
    };

    match ui.confirm_start(&estimate) {
        Ok(true) => {}
        // Declining phase 1 is not the end (owner decision of 2026-12-04):
        // if a rewrite can still be offered — a baseline on this very
        // volume, drive not failing — offer phase 2 from the manifest
        // instead of closing. Safety: the pass re-reads and re-verifies
        // every byte it writes (REFRESH.md §2/§7), and a dying drive is
        // gated by the SMART check inside the decline branch (rule 1).
        Ok(false) => {
            ui.say("Хорошо, полная проверка не запускается.");
            return offer_phase2_after_decline(
                deps,
                ctx,
                ui,
                choice,
                &root,
                sample.as_ref().map(|outcome| outcome.bps),
            );
        }
        Err(err) => {
            ui.say(&prompt_abort_line(&err));
            return err.exit_code();
        }
    }

    // 3a) SMART: degradation is a warning, the checks continue. The bus of
    // the chosen device selects exactly one native reader (D6-3: the same
    // SmartSources the `smart` subcommand builds). The interactive output
    // says exactly ONE plain health line per outcome, AFTER the stage closes
    // so the terminal reads `▶ SMART ...`, `готово`, then the summary (owner
    // decision of 2026-12-04: the results must be visible, not only in the
    // verdict). Raw sense dumps and transport tags are for the report/JSON,
    // not for the user.
    ui.stage("SMART");
    let (smart, smart_warnings) = smart_step(deps, choice.info.id.as_str(), Some(choice.info.bus));
    let smart_line = match smart.as_ref() {
        Some(report) => smart_health_line(report),
        None => SMART_UNAVAILABLE_LINE.to_owned(),
    };
    ui.stage_done();
    ui.say(&smart_line);

    // 3b) Verify (read-only), progress through the UI. The tree scan that
    // opens the pass is VISIBLE now (owner finding of 2026-12-04: it used
    // to run silent for minutes — the scan phase reports its found counter
    // into the same rewritten line the hashing pool uses; the old static
    // hint line is gone with it).
    ui.stage("Проверка данных");
    let manifest_path = ctx
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(&root));
    let verify_cb = |progress: VerifyProgress| ui.verify_progress(progress);
    let mut options = VerifyOptions::new(deps.file_ext, deps.probe);
    options.on_progress = Some(&verify_cb);
    options.pass = Some(verify_pass_choice);
    let verify_run = match run_verify(&root, &manifest_path, options) {
        Ok(run) => run,
        Err(err) => {
            ui.stage_done();
            ui.say(&format!("Проверка не удалась: {err}"));
            return err.exit_code();
        }
    };
    if verify_run.fresh && ctx.manifest.is_none() {
        if let Some(hook) = deps.on_fresh_manifest {
            hook(&root);
        }
    }
    ui.stage_done();

    // 4) Verdict over the same inputs the machine contract uses.
    let now_ns = now_unix_nanos();
    let facts = match manifest_facts(&manifest_path, &verify_run, now_ns) {
        Ok(facts) => facts,
        Err(err) => {
            ui.say(&format!("Не удалось прочитать манифест: {err}"));
            return err.exit_code();
        }
    };
    let input = VerdictInput {
        smart: smart.clone(),
        verify: Some(verify_run.result.clone()),
        last_refresh_months_ago: facts.last_refresh_months_ago,
        files_in_baseline: facts.files_in_baseline,
        verify_pass: verify_run.pass.clone(),
        refresh_pass: latest_refresh_facts(&root, &facts.entries),
        root: Some(root.to_string_lossy().into_owned()),
        thresholds: ctx.thresholds,
    };
    let verdict = evaluate(&input);
    let mut verdict_lines = render_verdict(
        &verdict,
        smart.as_ref(),
        &verify_run,
        facts.last_refresh_months_ago,
        &target,
        ctx,
    );
    // Pass coverage lines (owner requirement 5): the owner sees the read
    // coverage of the pass that just ran (the date in LOCAL human form —
    // see human_pass_date_with_now).
    if let Some(pass) = &verify_run.pass {
        verdict_lines.push(format!(
            "- Проверка чтением: проход от {}, обработано {} из {} файлов.",
            human_pass_date(&pass.date),
            pass.stamped,
            pass.total
        ));
    }
    for line in &verdict_lines {
        ui.say(line);
    }

    // 5) Phase 2 — offered ONLY when the verdict recommends a refresh
    // (UX.md: "[y/N] с дефолтом N"; a decline prints the standalone command).
    // An unfinished refresh pass inserts the continuation question BEFORE
    // the standard offer (owner requirement 4); choosing continue/fresh IS
    // the explicit write consent (D1) — both options say «запись!», and the
    // prompt's default is «Отмена», so a typed-ahead Enter never starts a
    // write.
    let mut refresh_run: Option<RefreshRun> = None;
    if verdict.recommendation.action == VerdictAction::Refresh {
        let entry_paths: Vec<String> = facts.entries.iter().map(|e| e.path.clone()).collect();
        // The joined view (fresh results + manifest stand-ins for files the
        // continued pass already stamped) is the phase-2 target source; for
        // a complete verify it is the identity transform. A FRESH baseline
        // is the one case where the raw result selects nothing: every file
        // is `New` (the baseline was created THIS session) and refresh
        // selects `Matched` only (REFRESH.md §9). The owner decision of
        // 2026-12-04 offers a full rewrite on the first pass, so the entries
        // stand in as matched — the same synthesis the decline path uses;
        // safety is unchanged: every file is rechecked (size+mtime) and its
        // content re-hashed during the rewrite (REFRESH.md §2/§7) against
        // the hashes this very session wrote.
        let joined = if verify_run.fresh {
            synth_verify_from_entries(&facts.entries)
        } else {
            join_verify_with_manifest(&verify_run.result, &facts.entries)
        };
        let capacity = smart
            .as_ref()
            .and_then(|report| report.capacity_bytes)
            .or(choice.info.size_bytes);
        let measured = verify_measured_bps(&verify_run);
        let unfinished = match passes::detect_unfinished(&root, PassPhase::Refresh, &entry_paths) {
            Ok(found) => found,
            Err(err) => {
                ui.say(&format!("Не удалось прочитать журнал проходов: {err}"));
                return err.exit_code();
            }
        };
        let run_plan = if let Some(found) = unfinished {
            // The offer volume is the REMAINING work: files without a stamp
            // of the interrupted pass X.
            let stamped =
                passes::stamped_paths(&root, PassPhase::Refresh, &found.pass).unwrap_or_default();
            let (files, bytes) = pending_offer_totals(&joined, &stamped, &facts.entries);
            if files == 0 {
                ui.say("Перезаписывать нечего - действия не требуются.");
                None
            } else {
                let command = format!("ssd-guard refresh {} --continue", root.to_string_lossy());
                let offer = phase2_offer_from_pending(files, bytes, capacity, measured, command);
                for line in offer_lines(&offer) {
                    ui.say(&line);
                }
                let pass_offer = PassOffer {
                    phase: found.phase,
                    pass_date: found.pass.clone(),
                    stamped: found.stamped,
                    total: found.total,
                };
                ui.say(&unfinished_pass_line(&pass_offer));
                match ui.choose_pass(&pass_offer) {
                    Ok(PassDecision::Continue) => Some(PassChoice::Continue(found.pass)),
                    Ok(PassDecision::Fresh) => Some(PassChoice::Fresh),
                    Ok(PassDecision::Cancel) => {
                        ui.say("Хорошо, ничего не записываем. Продолжить позже можно командой:");
                        ui.say(&format!(
                            "  ssd-guard refresh {} --continue",
                            root.to_string_lossy()
                        ));
                        None
                    }
                    Err(err) => {
                        ui.say(&prompt_abort_line(&err));
                        return err.exit_code();
                    }
                }
            }
        } else {
            // One offer for every refresh verdict (baseline and rule 4
            // alike): `--all`, the per-volume rewrite schedule (owner
            // decision of 2026-12-04 — the per-file age filter is gone
            // together with the mtime age).
            let command =
                verdict.recommendation.command.clone().unwrap_or_else(|| {
                    format!("ssd-guard refresh {} --all", root.to_string_lossy())
                });
            let offer = phase2_offer(&verify_run, &facts.entries, capacity, measured, command);
            if offer.files == 0 {
                // Defensive: a refresh verdict implies verified manifest-backed
                // files, but a race with an external change must not start an
                // empty pass.
                ui.say("Перезаписывать нечего - действия не требуются.");
                None
            } else {
                for line in offer_lines(&offer) {
                    ui.say(&line);
                }
                match ui.confirm_phase2(&offer) {
                    Ok(true) => Some(PassChoice::Fresh),
                    Ok(false) => {
                        ui.say(
                            "Хорошо, ничего не записываем. Можно запустить позже отдельной командой:",
                        );
                        ui.say(&format!("  {}", offer.command));
                        None
                    }
                    Err(err) => {
                        ui.say(&prompt_abort_line(&err));
                        return err.exit_code();
                    }
                }
            }
        };
        if let Some(pass) = run_plan {
            match phase2_run(
                deps,
                ui,
                &root,
                &joined,
                verify_run.foreign,
                &facts,
                Phase2Plan {
                    manifest_path: Some(manifest_path.clone()),
                    pass,
                },
            ) {
                Ok(run) => {
                    say_refresh_summary(ui, &run, root.to_string_lossy().as_ref());
                    // Rewrite coverage (owner requirement 5): the pass date
                    // and how much of the catalog it covered (LOCAL human
                    // date — see human_pass_date_with_now).
                    if let Some(pass_facts) = &run.pass {
                        ui.say(&format!(
                            "- Перезапись: проход от {}, обработано {} из {} файлов.",
                            human_pass_date(&pass_facts.date),
                            pass_facts.stamped,
                            pass_facts.total
                        ));
                    }
                    refresh_run = Some(run);
                }
                Err(err) => {
                    ui.say(&format!("Перезапись не удалась: {err}"));
                    return err.exit_code();
                }
            }
        }
    }

    // 6) Final report into the caller-chosen directory (the current working
    // directory by default — never the archive volume, UX.md "Отчёты").
    if let Err(err) = write_session_report(
        ctx,
        ui,
        &verify_run,
        smart.as_ref(),
        smart_warnings,
        refresh_run.as_ref(),
        &verdict,
    ) {
        ui.say(&format!("Не удалось записать отчёт: {err}"));
        return err.exit_code();
    }

    session_exit(&verify_run.result, smart.as_ref(), refresh_run.as_ref())
}

/// The phase-2 offer on a phase-1 DECLINE (owner decision of 2026-12-04:
/// "если пользователь на первую фазу говорит no — проверить, можно ли
/// предложить ему вторую фазу, а не закрывать приложение"). Gates, in
/// order:
/// 1. SMART (read-only, seconds — not the pass the user declined): a dying
///    drive must not be rewritten (VERDICT.md rule 1).
/// 2. A manifest must exist AND belong to this very volume
///    ([`ManifestStatus`]): `Fresh` = no baseline to plan from, `Foreign` =
///    another drive's baseline (rewriting against it would flag every file
///    corrupted, D5).
///
/// Safety of a rewrite without a fresh verify: the pass re-reads and
/// re-verifies every byte it writes and skips any file whose hash does not
/// match the baseline (REFRESH.md §2/§7/§9).
fn offer_phase2_after_decline(
    deps: &WizardDeps<'_>,
    ctx: &UiCtx,
    ui: &dyn WizardUi,
    choice: &DiskChoice,
    root: &Path,
    sample: Option<u64>,
) -> ExitCode {
    // 1) SMART gate (rule 1).
    ui.stage("SMART");
    let (smart, _warnings) = smart_step(deps, choice.info.id.as_str(), Some(choice.info.bus));
    ui.stage_done();
    let smart_line = match smart.as_ref() {
        Some(report) => smart_health_line(report),
        None => SMART_UNAVAILABLE_LINE.to_owned(),
    };
    ui.say(&smart_line);
    if smart.as_ref().and_then(|report| report.passed) == Some(false) {
        ui.say(
            "Перезапись не предлагается: SMART сообщает о сбое - сначала мигрируйте данные \
             на новый диск.",
        );
        return ExitCode::Success;
    }

    // 2) The baseline must exist on this very volume. The read of a real
    // archive manifest takes seconds (572k lines over USB — owner volume
    // finding of 2026-12-04); say WHY the wizard went quiet first: silence
    // invites typed-ahead keystrokes that the next prompt would consume as
    // an answer the user never meant to give.
    let manifest_path = ctx
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(root));
    ui.say("Читаю базу контрольных сумм...");
    let identity = match deps
        .probe
        .volume_identity(&VolumePath::new(root.to_string_lossy().into_owned()))
    {
        Ok(identity) => identity,
        Err(err) => {
            ui.say(&format!("Не удалось определить диск: {err}"));
            return err.exit_code();
        }
    };
    let status = match open_manifest(&manifest_path, &identity) {
        Ok(status) => status,
        Err(err) => {
            ui.say(&format!("Не удалось прочитать манифест: {err}"));
            return err.exit_code();
        }
    };
    let (header, entries) = match status {
        ManifestStatus::Valid { header, entries } => (header, entries),
        ManifestStatus::Fresh => {
            ui.say(
                "Перезапись не предлагается: нет базы контрольных сумм. Сначала запустите \
                 проверку (фазу 1) - она создаст базу.",
            );
            return ExitCode::Success;
        }
        ManifestStatus::Foreign { .. } => {
            ui.say("Перезапись не предлагается: найденная база принадлежит другому диску.");
            return ExitCode::Success;
        }
    };
    if entries.is_empty() {
        ui.say("Перезаписывать нечего - база пуста.");
        return ExitCode::Success;
    }

    // 3) The offer from manifest totals (no fresh verify numbers exist —
    // see the fn doc). The speed calibration ran BEFORE the phase-1
    // confirm, so the duration rests on the measured speed when available.
    // An unfinished refresh pass inserts the continuation question BEFORE
    // the standard offer (owner requirement 4); choosing continue/fresh IS
    // the explicit write consent (D1) — both options say «запись!», the
    // prompt's default is «Отмена».
    let now_ns = now_unix_nanos();
    let files_in_baseline = entries.len() as u64;
    let facts = ManifestFacts {
        algorithm: header.algorithm,
        entries,
        last_refresh_months_ago: refresh_age_months(&header, now_ns),
        files_in_baseline: Some(files_in_baseline),
    };
    let capacity = smart
        .as_ref()
        .and_then(|report| report.capacity_bytes)
        .or(choice.info.size_bytes);
    // The pass joins against a verify result (refresh_targets selects the
    // `Matched` files); on the decline path the baseline entries ARE the
    // last known state, so they stand in as matched. This cannot cause a
    // wrong write: every file is rechecked (size+mtime) and its content
    // re-hashed before anything is written — drift becomes a Recheck skip,
    // corruption a Corrupted skip (D5, REFRESH.md §2/§7).
    let verify_result = synth_verify_from_entries(&facts.entries);
    let entry_paths: Vec<String> = facts.entries.iter().map(|e| e.path.clone()).collect();
    let unfinished = match passes::detect_unfinished(root, PassPhase::Refresh, &entry_paths) {
        Ok(found) => found,
        Err(err) => {
            ui.say(&format!("Не удалось прочитать журнал проходов: {err}"));
            return err.exit_code();
        }
    };
    let pass_choice: Option<PassChoice> = if let Some(found) = unfinished {
        // The offer volume is the REMAINING work: files without a stamp of
        // the interrupted pass X.
        let stamped =
            passes::stamped_paths(root, PassPhase::Refresh, &found.pass).unwrap_or_default();
        let (files, bytes) = pending_offer_totals(&verify_result, &stamped, &facts.entries);
        if files == 0 {
            ui.say("Перезаписывать нечего - действия не требуются.");
            None
        } else {
            let command = format!("ssd-guard refresh {} --continue", root.to_string_lossy());
            let offer = phase2_offer_from_pending(files, bytes, capacity, sample, command);
            for line in offer_lines(&offer) {
                ui.say(&line);
            }
            let pass_offer = PassOffer {
                phase: found.phase,
                pass_date: found.pass.clone(),
                stamped: found.stamped,
                total: found.total,
            };
            ui.say(&unfinished_pass_line(&pass_offer));
            match ui.choose_pass(&pass_offer) {
                Ok(PassDecision::Continue) => Some(PassChoice::Continue(found.pass)),
                Ok(PassDecision::Fresh) => Some(PassChoice::Fresh),
                Ok(PassDecision::Cancel) => {
                    ui.say("Хорошо, ничего не записываем. Продолжить позже можно командой:");
                    ui.say(&format!(
                        "  ssd-guard refresh {} --continue",
                        root.to_string_lossy()
                    ));
                    None
                }
                Err(err) => {
                    ui.say(&prompt_abort_line(&err));
                    return err.exit_code();
                }
            }
        }
    } else {
        let command = format!("ssd-guard refresh {} --all", root.to_string_lossy());
        let offer = phase2_offer_from_entries(&facts.entries, capacity, sample, command);
        for line in offer_lines(&offer) {
            ui.say(&line);
        }
        match ui.confirm_phase2(&offer) {
            Ok(true) => Some(PassChoice::Fresh),
            Ok(false) => {
                ui.say("Хорошо, ничего не записываем. Можно запустить позже отдельной командой:");
                ui.say(&format!("  {}", offer.command));
                None
            }
            Err(err) => {
                ui.say(&prompt_abort_line(&err));
                return err.exit_code();
            }
        }
    };
    let Some(pass) = pass_choice else {
        return ExitCode::Success;
    };
    match phase2_run(
        deps,
        ui,
        root,
        &verify_result,
        false,
        &facts,
        Phase2Plan {
            manifest_path: Some(manifest_path.clone()),
            pass,
        },
    ) {
        Ok(run) => {
            say_refresh_summary(ui, &run, root.to_string_lossy().as_ref());
            // Rewrite coverage (owner requirement 5) — LOCAL human date.
            if let Some(pass_facts) = &run.pass {
                ui.say(&format!(
                    "- Перезапись: проход от {}, обработано {} из {} файлов.",
                    human_pass_date(&pass_facts.date),
                    pass_facts.stamped,
                    pass_facts.total
                ));
            }
            // A session report without a verify section (nothing was
            // verified this session); the hashes sidecar is a verify-pass
            // artifact and stays absent here.
            let mut data = ReportData::new(jiff::Timestamp::now().to_string());
            data.meta.identity = Some(identity);
            if let Some(report) = smart.as_ref() {
                data.smart = Some(
                    serde_json::to_value(report).expect("SmartReport serialization is infallible"),
                );
            }
            data.refresh =
                Some(serde_json::to_value(&run).expect("RefreshRun serialization is infallible"));
            data.wear = ReportWear {
                bytes_written_pass: run.wear.bytes_written,
            };
            let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
            match write_reports(
                &ctx.report_dir,
                &mut data,
                root.to_string_lossy().as_ref(),
                now,
            ) {
                Ok((txt_path, _json, _hashes)) => {
                    ui.say(&format!("Отчёт: {} (+ .json)", txt_path.display()));
                }
                Err(err) => {
                    ui.say(&format!("Не удалось записать отчёт: {err}"));
                    return err.exit_code();
                }
            }
            ExitCode::Success
        }
        Err(err) => {
            ui.say(&format!("Перезапись не удалась: {err}"));
            err.exit_code()
        }
    }
}

/// What the phase-2 pass needs beyond the deps: the manifest path to stamp
/// (`None` for a foreign manifest) and the pass-store choice (the
/// continuation question was already answered at the offer point). The
/// selection scope is always `--all` — the per-volume rewrite schedule
/// (owner decision of 2026-12-04).
struct Phase2Plan {
    manifest_path: Option<PathBuf>,
    pass: PassChoice,
}

/// Phase-2 execution (the SAME core pass the `refresh` subcommand runs,
/// D8): `refresh_targets` with the wizard defaults (REFRESH.md §10: `--all`
/// per the owner decision of 2026-12-04, parallel 2, buffer 4 MiB,
/// oldest-first, no force) and the pass choice the user made at the offer
/// point — continue the interrupted pass X, or start a new one.
#[allow(clippy::too_many_arguments)]
fn phase2_run(
    deps: &WizardDeps<'_>,
    ui: &dyn WizardUi,
    root: &Path,
    verify_result: &VerifyResult,
    foreign_manifest: bool,
    facts: &ManifestFacts,
    plan: Phase2Plan,
) -> Result<RefreshRun, SgError> {
    let refresh_deps = RefreshDeps {
        file_ext: deps.file_ext,
        root: root.to_path_buf(),
        manifest_entries: &facts.entries,
        algorithm: facts.algorithm,
        manifest_path: if foreign_manifest {
            None
        } else {
            plan.manifest_path.clone()
        },
    };
    let options = RefreshOptions {
        all: true,
        age_months: None,
        dry_run: false,
        parallel: DEFAULT_PARALLEL,
        buffer_mib: DEFAULT_BUFFER_MIB,
        order: RefreshOrder::default(),
        force: false,
        max_writes: None,
        pass: Some(plan.pass),
    };
    let refresh_cb = |progress: crate::refresh::RefreshProgress| ui.refresh_progress(progress);
    refresh_targets(verify_result, &refresh_deps, options, Some(&refresh_cb))
}

/// Human summary of the refresh pass (UX.md: "после — краткая сводка"; a
/// wear-guard stop tells the user how to continue).
fn say_refresh_summary(ui: &dyn WizardUi, run: &RefreshRun, root: &str) {
    let (attempted, total) = run.processed_of_total;
    let refreshed = run
        .results
        .iter()
        .filter(|r| matches!(r.outcome, crate::refresh::RefreshOutcome::Refreshed { .. }))
        .count();
    let corrupt_after = run
        .results
        .iter()
        .filter(|r| {
            matches!(
                r.outcome,
                crate::refresh::RefreshOutcome::CorruptedAfterRewrite { .. }
            )
        })
        .count();
    if run.journal_used_resume {
        let date = run
            .pass
            .as_ref()
            .map(|facts| human_pass_date(&facts.date))
            .unwrap_or_default();
        ui.say(&format!("Продолжен проход от {date}."));
    }
    if run.stopped_by_wear_guard {
        ui.say(&format!(
            "Перезапись остановлена по пределу записи: обработано {attempted} из {total} файлов. \
             Продолжить позже можно командой:"
        ));
        ui.say(&format!("  ssd-guard refresh {root} --continue"));
        return;
    }
    ui.say(&format!(
        "Перезапись завершена: обновлено {refreshed} файлов, обработано {attempted} из {total}, \
         записано {}.",
        format_bytes_human(run.wear.bytes_written),
    ));
    if corrupt_after > 0 {
        ui.say(&format!(
            "Внимание: {corrupt_after} файлов перезаписаны, но содержимое не совпало с манифестом \
             (повреждение возникло между проверкой и перезаписью). Подробности — в отчёте."
        ));
    }
}

/// Verdict block for the terminal (UX.md "Правила мастера"): colored status
/// header, plain-language facts (no jargon; every technical fact with its
/// human consequence) and exactly one recommendation. Console decorations
/// stay printable-ASCII (owner decision of 2026-12-04): `=` header rules,
/// `- ` bullets, plain hyphens in sentences.
fn render_verdict(
    verdict: &Verdict,
    smart: Option<&SmartReport>,
    verify: &VerifyRun,
    last_refresh_months_ago: Option<f64>,
    target: &str,
    ctx: &UiCtx,
) -> Vec<String> {
    let mut lines = Vec::new();
    let word = status_word(verdict.status);
    let header = format!(
        "{} ЗАКЛЮЧЕНИЕ: диск {} - {} {}",
        "=".repeat(8),
        target,
        word,
        "=".repeat(8),
    );
    lines.push(paint(&header, ctx.color, status_ansi(verdict.status)));

    // Facts: SMART.
    match smart {
        None => lines
            .push("- SMART недоступен - диск проверен только по содержимому файлов.".to_owned()),
        Some(report) if report.passed == Some(false) => {
            lines.push("- SMART сообщает о сбое: диск в предаварийном состоянии.".to_owned())
        }
        Some(report) => {
            // The «Ресурс диска» (endurance used) line was removed by the
            // owner decision of 2026-12-04: SATA drives report it
            // vendor-packed and unreadable, so the honest rendering is its
            // absence.
            let media = report.media_errors.unwrap_or(0);
            let reallocated = report.reallocated.unwrap_or(0);
            if media == 0 && reallocated == 0 {
                lines.push("- Ошибок на носителе не найдено.".to_owned());
            } else {
                lines.push("- На носителе есть ошибки - подробности и список в отчёте.".to_owned());
            }
        }
    }

    // Facts: verify (owner decision of 2026-12-04: human counters without
    // scary zeros — "целы: 0" on a first run read as "broken", so zero
    // categories stay out of the line and corruption gets its own line only
    // when it exists; the baseline branch keeps its dedicated line and never
    // prints the counters line).
    let stats = &verify.result.stats;
    if verdict.rule_id == RULE_BASELINE_CREATED {
        lines.push(format!(
            "- Создана базовая линия: {} файлов с контрольными суммами.",
            stats.new,
        ));
    } else if stats.total == 0 {
        lines.push("- Файлов для проверки не нашлось.".to_owned());
    } else {
        let mut line = format!("- Проверено файлов: {}", stats.total);
        if stats.matched > 0 {
            line.push_str(&format!("; совпадают с базой: {}", stats.matched));
        }
        if stats.new > 0 {
            line.push_str(&format!("; новых: {}", stats.new));
        }
        if stats.changed > 0 {
            line.push_str(&format!("; изменились: {}", stats.changed));
        }
        if stats.skipped > 0 {
            line.push_str(&format!("; пропущено: {}", stats.skipped));
        }
        line.push('.');
        if stats.locked > 0 {
            line.push_str(&format!(" Занято другими программами: {}.", stats.locked));
        }
        lines.push(line);
        if stats.corrupted > 0 {
            lines.push(format!(
                "- Повреждено файлов: {} (список в отчёте и в файле hashes).",
                stats.corrupted,
            ));
        }
    }

    // Facts: the rewrite schedule (owner decision of 2026-12-04: counted
    // ONLY from the manifest's last refresh — file mtimes are unreliable,
    // unfilled dates read as 1970 and produced "683 месяца").
    match (verdict.rule_id.as_str(), last_refresh_months_ago) {
        (RULE_REFRESH_RECOMMENDED, Some(months)) => {
            let whole = months.floor().max(0.0) as u64;
            lines.push(format!(
                "- Данные не переписывались {} - заряд ячеек стоит обновить.",
                months_word(whole),
            ));
        }
        (RULE_REFRESH_RECOMMENDED, None) => lines.push(
            "- Дата последней перезаписи неизвестна - данные давно не переписывались, заряд \
             ячеек стоит обновить."
                .to_owned(),
        ),
        _ => {}
    }

    // Exactly one recommendation (VERDICT.md texts, plain language).
    let next_visit = months_word(ctx.thresholds.age_months.round().max(1.0) as u64);
    let recommendation = match verdict.rule_id.as_str() {
        RULE_SMART_FAILED => {
            "Рекомендация: НЕ запускайте refresh - диск умирает. Мигрируйте данные на новый диск; \
             список повреждений - в отчёте."
                .to_owned()
        }
        RULE_DATA_CORRUPTED => format!(
            "Рекомендация: {} повреждённых файлов (bit rot) refresh не лечит - восстановите их \
             из резервной копии (список - в отчёте), затем перезапустите проверку.",
            verify.result.stats.corrupted,
        ),
        RULE_SMART_WORN => {
            "Рекомендация: ресурс диска близок к концу - запланируйте миграцию на новый диск. \
             Refresh безопасен, но нового ресурса не добавит."
                .to_owned()
        }
        RULE_REFRESH_RECOMMENDED => {
            "Рекомендация: перезапись (refresh) - перепишем данные на том же месте, чтобы \
             обновить заряд ячеек. Детали ниже."
                .to_owned()
        }
        RULE_REFRESH_RECENT => format!(
            "Действий не требуется: данные недавно перезаписывались. Следующий визит - через {next_visit}."
        ),
        RULE_BASELINE_CREATED => {
            "Данных о прошлой проверке нет - это первый прогон. Сейчас все файлы читаются без \
             ошибок, но диск мог долго лежать без питания: заряд ячеек ослабевает незаметно, и \
             ошибки чтения появляются позже, когда часть данных уже не спасти. Рекомендую \
             перезапись (refresh) - детали ниже. Решение за вами."
                .to_owned()
        }
        _ => format!(
            "Всё в порядке. Действий не требуется, следующий визит - через {next_visit}."
        ),
    };
    lines.push(format!("- {recommendation}"));
    lines
}

/// Builds and writes the session report (report.rs) and shows the path.
/// `smart_warnings` carries the RAW SMART diagnostics (reader notes or
/// failure reasons) — they belong to the machine-readable report, never to
/// the wizard's human output (owner decision of 2026-12-04).
fn write_session_report(
    ctx: &UiCtx,
    ui: &dyn WizardUi,
    verify_run: &VerifyRun,
    smart: Option<&SmartReport>,
    smart_warnings: Vec<String>,
    refresh_run: Option<&RefreshRun>,
    verdict: &Verdict,
) -> Result<(), SgError> {
    let mut data = ReportData::new(jiff::Timestamp::now().to_string());
    data.meta.identity = verify_run.identity.clone();
    data.warnings = smart_warnings;
    data.smart = smart.map(|report| {
        serde_json::to_value(report).expect("SmartReport serialization is infallible")
    });
    // The report's verify section is the slim report shape (owner decision
    // of 2026-12-04): counters plus the details_file pointer; the per-file
    // table rides in the hashes sidecar written next to the report.
    data.verify = Some(build_report_verify(verify_run, None));
    data.hashes = hash_rows(verify_run);
    data.refresh = refresh_run
        .map(|run| serde_json::to_value(run).expect("RefreshRun serialization is infallible"));
    data.verdict = Some(to_json(verdict));
    data.wear = ReportWear {
        bytes_written_pass: refresh_run.map_or(0, |run| run.wear.bytes_written),
    };
    let volume_hint = verify_run.root.to_string_lossy().into_owned();
    let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let (txt_path, _json_path, _hashes_path) =
        write_reports(&ctx.report_dir, &mut data, &volume_hint, now)?;
    ui.say(&format!("Отчёт: {} (+ .json, hashes)", txt_path.display()));
    Ok(())
}

/// Exit code of a completed wizard session (UX.md §3 priorities; the guard
/// rule mirrors the `refresh` subcommand: an incomplete write pass — 7 — is
/// the most actionable outcome, then data corruption — 2 — beats a SMART
/// problem — 3).
fn session_exit(
    verify: &VerifyResult,
    smart: Option<&SmartReport>,
    refresh: Option<&RefreshRun>,
) -> ExitCode {
    if refresh.is_some_and(|run| run.stopped_by_wear_guard) {
        return ExitCode::WearGuardStop;
    }
    if verify.stats.corrupted > 0 {
        return ExitCode::CorruptedFound;
    }
    if smart.is_some_and(|report| report.passed == Some(false)) {
        return ExitCode::SmartFail;
    }
    ExitCode::Success
}

// ---------------------------------------------------------------------------
// Terminal implementation (dialoguer + throttled status lines)
// ---------------------------------------------------------------------------

/// Redraw interval of the wizard's single progress line (owner finding of
/// 2026-12-04: the accumulated one-line-per-~5 s prints read as log spam in
/// the interactive console — «накапливаются»; the line is now rewritten in
/// place, the first draw of a stage is instant, the redraws follow at most
/// every [`WIZARD_REDRAW_INTERVAL`]).
const WIZARD_REDRAW_INTERVAL: Duration = Duration::from_millis(500);

/// Throttle + line-width memory of the rewritten progress line. The first
/// draw of a stage happens immediately (reset at [`WizardUi::stage`]), the
/// redraws follow the interval; `last_width` is the display width (chars)
/// of the line currently on screen, so a redraw can pad over its stale tail.
struct StatusThrottle {
    last: Option<Instant>,
    /// Chars of the last DRAWN line (a suppressed redraw does not change
    /// what the terminal shows). 0 = nothing on the line.
    last_width: usize,
}

impl StatusThrottle {
    fn new() -> Self {
        Self {
            last: None,
            last_width: 0,
        }
    }

    /// Returns true (and arms the throttle) at most once per `interval`.
    fn allow(&mut self, now: Instant, interval: Duration) -> bool {
        let allow = self.last.is_none_or(|t| now.duration_since(t) >= interval);
        if allow {
            self.last = Some(now);
        }
        allow
    }

    /// Forgets the last print so the next one happens immediately.
    fn reset(&mut self) {
        self.last = None;
    }
}

/// Byte pair in one shared decimal unit (`45.2/156.3 GB`); the unit is the
/// largest one that keeps the total ≥ 1. Same output as the subcommands'
/// non-TTY status lines (main.rs format_bytes_pair).
fn format_bytes_pair(bytes: u64, total: u64) -> String {
    const TB: f64 = 1_000_000_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    const MB: f64 = 1_000_000.0;
    const KB: f64 = 1_000.0;
    let t = total as f64;
    let (divisor, name) = if t >= TB {
        (TB, "TB")
    } else if t >= GB {
        (GB, "GB")
    } else if t >= MB {
        (MB, "MB")
    } else if t >= KB {
        (KB, "kB")
    } else {
        (1.0, "B")
    };
    format!("{:.1}/{:.1} {name}", bytes as f64 / divisor, t / divisor)
}

/// Compact measured rate ("410 MB/s"; below one MB/s — "850 kB/s").
fn format_rate_compact(bps: f64) -> String {
    const MB: f64 = 1_000_000.0;
    const KB: f64 = 1_000.0;
    if bps >= MB {
        format!("{:.0} MB/s", bps / MB)
    } else {
        format!("{:.0} kB/s", bps / KB)
    }
}

/// ETA from the measured throughput ("ETA 4 min", "ETA 55 sec",
/// "ETA 1 h 5 min"); "ETA ?" until a usable throughput sample exists (a
/// near-zero rate would extrapolate into absurd ETAs — the same guard the
/// subcommand status lines carry).
fn format_eta_compact(bytes_read: u64, bytes_total: u64, bps: f64) -> String {
    // Below ~500 B/s the compact rate renders as "0 kB/s": nothing
    // measurable has been read yet, so the extrapolation would be noise.
    const UNMEASURED_BPS: f64 = 500.0;
    if bps < UNMEASURED_BPS {
        return "ETA ?".to_owned();
    }
    let remaining = bytes_total.saturating_sub(bytes_read);
    let secs = (remaining as f64 / bps).ceil() as u64;
    if secs < 60 {
        format!("ETA {secs} sec")
    } else if secs < 3600 {
        format!("ETA {} min", secs / 60)
    } else {
        format!("ETA {} h {} min", secs / 3600, (secs % 3600) / 60)
    }
}

/// One compact pass status line, the shape of the subcommands' non-TTY
/// human lines: `verify: 12345/814677 files | данных: 45.2/156.3 GB |
/// 410 MB/s | ETA 4 min` (EN numbers like the summary; ASCII separators,
/// owner decision of 2026-12-04). The byte pair carries the «данных:»
/// label (owner finding of 2026-12-04): it counts FILE data hashed
/// (written for refresh), which is deliberately smaller than the
/// estimate's «занято на томе» — the labels keep the two figures honest.
fn pass_status_line(
    prefix: &str,
    files_done: u64,
    files_total: u64,
    bytes_read: u64,
    bytes_total: u64,
    bps: f64,
) -> String {
    format!(
        "{prefix}: {files_done}/{files_total} files | данных: {} | {} | {}",
        format_bytes_pair(bytes_read, bytes_total),
        format_rate_compact(bps),
        format_eta_compact(bytes_read, bytes_total, bps),
    )
}

/// The scan-phase state of the one wizard progress line (owner finding of
/// 2026-12-04: the tree scan used to be silent for minutes — «просто пишет
/// несколько минут»; totals are unknown during the walk, so only the found
/// count is shown, no rate, no ETA).
fn scan_status_line(files_done: u64) -> String {
    format!("скан дерева: {files_done} файлов")
}

/// The exact terminal sequence that redraws the one progress line in place:
/// CR to the line start, the new content, then spaces over whatever remains
/// of a previous LONGER line (owner decision of 2026-12-04: no ANSI escape
/// sequences — a bare CR + padding works in legacy conhost too). Width is
/// counted in chars, which equals console columns for the wizard's
/// ASCII+Cyrillic lines.
fn rewrite_sequence(line: &str, prev_width: usize) -> String {
    let mut out = String::with_capacity(line.len() + prev_width + 1);
    out.push('\r');
    out.push_str(line);
    for _ in line.chars().count()..prev_width {
        out.push(' ');
    }
    out
}

/// The dialoguer theme with printable-ASCII decorations (owner decision of
/// 2026-12-04: the console shows no decorative Unicode — the default
/// ColorfulTheme prefixes `? › ✔ · ✘ ❯` become `? : + : x >`). Colors stay
/// (they are ANSI control, not glyphs, and the wizard honors `--no-color`
/// separately via `UiCtx::color` for its own lines).
fn ascii_theme() -> ColorfulTheme {
    ColorfulTheme {
        prompt_suffix: console::style(":".to_string())
            .for_stderr()
            .black()
            .bright(),
        success_prefix: console::style("+".to_string()).for_stderr().green(),
        success_suffix: console::style(":".to_string())
            .for_stderr()
            .black()
            .bright(),
        error_prefix: console::style("x".to_string()).for_stderr().red(),
        active_item_prefix: console::style(">".to_string()).for_stderr().green(),
        checked_item_prefix: console::style("+".to_string()).for_stderr().green(),
        unchecked_item_prefix: console::style(" ".to_string()).for_stderr(),
        picked_item_prefix: console::style(">".to_string()).for_stderr().green(),
        ..ColorfulTheme::default()
    }
}

/// The interactive [`WizardUi`]: dialoguer prompts on the terminal, plain
/// lines on stdout, and ONE rewritten progress line on stdout for the
/// verify/refresh passes. Constructed only for interactive runs.
///
/// Progress rides stdout (the wizard refuses `--json`, so stdout stays pure
/// human text) — the owner finding of 2026-12-04: in the real archive runs
/// the earlier indicatif bar and then the stderr status lines both stayed
/// invisible for the whole pass while every stdout line rendered fine; the
/// same-day console diagnostic (all write paths × ASCII/Cyrillic × main
/// thread/rayon workers, elevated and not) proved every path renders. The
/// SECOND same-day finding — the accumulated periodic lines («verify: …»
/// every ~5 s) — is fixed here: the pass draws ONE line rewritten in place
/// via CR + padding (no ANSI escapes, legacy conhost included), at most
/// every [`WIZARD_REDRAW_INTERVAL`]; any non-progress output closes the
/// line with a newline first, so the last progress state stays readable.
pub struct InteractiveUi {
    status: Mutex<StatusThrottle>,
}

impl Default for InteractiveUi {
    fn default() -> Self {
        Self::new()
    }
}

impl InteractiveUi {
    /// New UI with an unarmed status throttle (first draw happens at once)
    /// and an empty progress line.
    pub fn new() -> Self {
        Self {
            status: Mutex::new(StatusThrottle::new()),
        }
    }

    /// Redraws the one progress line in place unless the throttle
    /// suppresses it. The first draw of a stage is instant (the throttle is
    /// reset by [`WizardUi::stage`]); the redraw sequence is
    /// CR + content + padding ([`rewrite_sequence`]) + flush.
    fn redraw(&self, line: &str) {
        let mut throttle = self.status.lock().expect("status throttle");
        if !throttle.allow(Instant::now(), WIZARD_REDRAW_INTERVAL) {
            return;
        }
        let seq = rewrite_sequence(line, throttle.last_width);
        throttle.last_width = line.chars().count();
        {
            let mut out = std::io::stdout().lock();
            let _ = write!(out, "{seq}");
            let _ = out.flush();
        }
    }

    /// Closes the rewritten progress line with a newline before any
    /// non-progress output (owner decision of 2026-12-04): the last
    /// progress state stays visible as a normal line, the next output
    /// starts at column 0. No-op when nothing is on the line.
    fn close_progress_line(&self) {
        let mut throttle = self.status.lock().expect("status throttle");
        if throttle.last_width > 0 {
            throttle.last_width = 0;
            drop(throttle);
            println!();
        }
    }
}

/// One yes/no prompt; `Ok(None)` from `interact_opt` (Esc) and any dialoguer
/// error become `UserCancelled` (exit 6). UX.md: phase 1 default Y, phase 2
/// default N.
fn confirm_bool(prompt: &str, default: bool) -> Result<bool, SgError> {
    Confirm::with_theme(&ascii_theme())
        .with_prompt(prompt)
        .default(default)
        .show_default(true)
        .wait_for_newline(true)
        .interact_opt()
        .map_err(|_| SgError::UserCancelled)?
        .ok_or(SgError::UserCancelled)
}

impl WizardUi for InteractiveUi {
    fn select_disk(&self, choices: &[DiskChoice]) -> Result<usize, SgError> {
        let items: Vec<String> = choices.iter().map(render_choice).collect();
        Select::with_theme(&ascii_theme())
            .with_prompt("Выбери диск:")
            .items(&items)
            .default(0)
            .interact_opt()
            .map_err(|_| SgError::UserCancelled)?
            .ok_or(SgError::UserCancelled)
    }

    fn confirm_start(&self, estimate: &Phase1Estimate) -> Result<bool, SgError> {
        confirm_bool(
            &format!("Фаза 1 (только чтение) по {} - начать?", estimate.target),
            true,
        )
    }

    fn confirm_phase2(&self, _offer: &Phase2Offer) -> Result<bool, SgError> {
        // The offer facts were already said by the orchestration; the prompt
        // carries the decision (default N — D8/UX.md).
        confirm_bool("Запустить перезапись сейчас?", false)
    }

    fn choose_pass(&self, offer: &PassOffer) -> Result<PassDecision, SgError> {
        // The announce line (numbers included) was already said by the
        // orchestration; the prompt carries the decision. Phase 1 is
        // read-only — continuing is the expected answer; phase 2 WRITES —
        // the default must never be a write (D1; the typed-ahead-Enter
        // lesson of 2026-12-04).
        let (items, default) = match offer.phase {
            PassPhase::Verify => (
                [
                    "Продолжить проверку (дочитать файлы без штампа)",
                    "Начать проверку заново",
                    "Отмена",
                ],
                0,
            ),
            PassPhase::Refresh => (
                [
                    "Продолжить перезапись с места прерывания (запись!)",
                    "Начать перезапись заново (запись!)",
                    "Отмена",
                ],
                2,
            ),
        };
        let picked = Select::with_theme(&ascii_theme())
            .with_prompt("Что делаем с незавершённым проходом?")
            .items(&items)
            .default(default)
            .interact_opt()
            .map_err(|_| SgError::UserCancelled)?;
        match picked {
            Some(0) => Ok(PassDecision::Continue),
            Some(1) => Ok(PassDecision::Fresh),
            // "Отмена" picked or Esc: cancel.
            _ => Ok(PassDecision::Cancel),
        }
    }

    fn say(&self, line: &str) {
        self.close_progress_line();
        println!("{line}");
    }

    fn stage(&self, label: &str) {
        self.close_progress_line();
        println!("{label} ...");
        // A fresh stage reports its first status line immediately.
        self.status.lock().expect("status throttle").reset();
    }

    fn stage_done(&self) {
        self.close_progress_line();
        println!("готово");
    }

    fn verify_progress(&self, progress: VerifyProgress) {
        // Both phases render into the SAME rewritten line (owner decision of
        // 2026-12-04): the scan walk shows its found counter, the hashing
        // pool keeps the compact pass format.
        let line = match progress.phase {
            VerifyPhase::Scan => scan_status_line(progress.files_done),
            VerifyPhase::Hash => pass_status_line(
                "verify",
                progress.files_done,
                progress.files_total,
                progress.bytes_read,
                progress.bytes_total,
                progress.throughput_bps,
            ),
        };
        self.redraw(&line);
    }

    fn refresh_progress(&self, progress: crate::refresh::RefreshProgress) {
        self.redraw(&pass_status_line(
            "refresh",
            progress.files_done,
            progress.files_total,
            progress.bytes_written,
            progress.bytes_total,
            progress.throughput_bps,
        ));
    }

    fn wait_enter(&self) {
        // One stdin line is enough (any content, Enter included). Errors
        // (e.g. a closed stdin) are ignored: the pause is a courtesy, the
        // exit code stays 0 (UX.md "Правила мастера").
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}

// ---------------------------------------------------------------------------
// Tests: mock UI + mock platform backends; no real prompts anywhere.
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::refresh::{RefreshOutcome as FileOutcome, WearStats};
    use crate::traits::{
        AlignedBuf, BasicInfo, BusKind, DeviceId, DirectFile, DiskIdentity, MediaKind,
        RawFileHandle, SkipReason, SymlinkCheck, TailFile,
    };
    use crate::verify::VerifyFileResult;
    use std::collections::HashMap;
    use std::fs;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::Arc;
    use tempfile::TempDir;

    // ---- mock UI -----------------------------------------------------------

    /// Journal entry of the mock UI: every trait call is recorded so tests
    /// assert on the order and content of the whole scenario.
    #[derive(Debug, Clone, PartialEq)]
    enum MockEvent {
        Say(String),
        Stage(String),
        StageDone,
        Select(Vec<String>),
        ConfirmStart(Phase1Estimate),
        ConfirmPhase2(Phase2Offer),
        ChoosePass(PassOffer),
        /// Hash-phase progress tick (payload: bytes read).
        VerifyTick(u64),
        /// Scan-phase progress tick (payload: files found so far) — the
        /// live scan visibility, owner finding of 2026-12-04.
        ScanTick(u64),
        RefreshTick(u64),
        WaitEnter,
    }

    /// Programmed answer of the pass-continuation prompt.
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum PassAnswer {
        Continue,
        Fresh,
        Cancel,
    }

    /// Test double of [`WizardUi`]: records every call, answers from
    /// configured fields (safe defaults: no phase 2, cancel the pass
    /// prompt).
    struct MockUi {
        events: Mutex<Vec<MockEvent>>,
        pick: usize,
        start: bool,
        phase2: bool,
        /// True → `confirm_phase2` answers Err(UserCancelled) instead of a
        /// bool: the prompt-cancel path (Esc / unreadable input).
        phase2_fail: bool,
        pass: PassAnswer,
        /// Optional hook fired when the disk selection is asked (before the
        /// selection is recorded or answered): lets a test observe the world
        /// at the exact moment the disk list is on screen.
        on_select: Option<Box<dyn Fn() + Send + Sync>>,
    }

    impl MockUi {
        fn new() -> Self {
            Self {
                events: Mutex::new(Vec::new()),
                pick: 0,
                start: true,
                phase2: false,
                phase2_fail: false,
                pass: PassAnswer::Cancel,
                on_select: None,
            }
        }

        fn with_phase2_fail(mut self, fail: bool) -> Self {
            self.phase2_fail = fail;
            self
        }

        fn with_on_select(mut self, hook: impl Fn() + Send + Sync + 'static) -> Self {
            self.on_select = Some(Box::new(hook));
            self
        }

        fn with_start(mut self, yes: bool) -> Self {
            self.start = yes;
            self
        }

        fn with_phase2(mut self, yes: bool) -> Self {
            self.phase2 = yes;
            self
        }

        fn with_pass(mut self, answer: PassAnswer) -> Self {
            self.pass = answer;
            self
        }

        fn journal(&self) -> Vec<MockEvent> {
            self.events.lock().expect("mock journal").clone()
        }

        /// All `say` lines in order.
        fn says(&self) -> Vec<String> {
            self.journal()
                .into_iter()
                .filter_map(|event| match event {
                    MockEvent::Say(line) => Some(line),
                    _ => None,
                })
                .collect()
        }

        fn said(&self, needle: &str) -> bool {
            self.says().iter().any(|line| line.contains(needle))
        }

        fn count(&self, pred: impl Fn(&MockEvent) -> bool) -> usize {
            self.journal().iter().filter(|event| pred(event)).count()
        }
    }

    impl WizardUi for MockUi {
        fn select_disk(&self, choices: &[DiskChoice]) -> Result<usize, SgError> {
            if let Some(hook) = &self.on_select {
                hook();
            }
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::Select(
                    choices.iter().map(render_choice).collect(),
                ));
            Ok(self.pick.min(choices.len().saturating_sub(1)))
        }

        fn confirm_start(&self, estimate: &Phase1Estimate) -> Result<bool, SgError> {
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::ConfirmStart(estimate.clone()));
            Ok(self.start)
        }

        fn confirm_phase2(&self, offer: &Phase2Offer) -> Result<bool, SgError> {
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::ConfirmPhase2(offer.clone()));
            if self.phase2_fail {
                return Err(SgError::UserCancelled);
            }
            Ok(self.phase2)
        }

        fn choose_pass(&self, offer: &PassOffer) -> Result<PassDecision, SgError> {
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::ChoosePass(offer.clone()));
            Ok(match self.pass {
                PassAnswer::Continue => PassDecision::Continue,
                PassAnswer::Fresh => PassDecision::Fresh,
                PassAnswer::Cancel => PassDecision::Cancel,
            })
        }

        fn say(&self, line: &str) {
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::Say(line.to_owned()));
        }

        fn stage(&self, label: &str) {
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::Stage(label.to_owned()));
        }

        fn stage_done(&self) {
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::StageDone);
        }

        fn verify_progress(&self, progress: VerifyProgress) {
            let mut events = self.events.lock().expect("mock journal");
            match progress.phase {
                VerifyPhase::Scan => events.push(MockEvent::ScanTick(progress.files_done)),
                VerifyPhase::Hash => events.push(MockEvent::VerifyTick(progress.bytes_read)),
            }
        }

        fn refresh_progress(&self, progress: crate::refresh::RefreshProgress) {
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::RefreshTick(progress.bytes_written));
        }

        fn wait_enter(&self) {
            self.events
                .lock()
                .expect("mock journal")
                .push(MockEvent::WaitEnter);
        }
    }

    // ---- mock platform backends -------------------------------------------

    /// [`FileExtMeta`] mock: opens seed the in-memory "medium" from the real
    /// tempdir files, reads/writes land in the medium (so verify, the §7
    /// re-verify and the whole refresh pipeline run against real file
    /// metadata and real content); real timestamps are never touched.
    struct MockExt {
        contents: Mutex<HashMap<PathBuf, Vec<u8>>>,
        handles: Mutex<HashMap<u64, PathBuf>>,
        next_handle: AtomicU64,
    }

    impl MockExt {
        fn new() -> Self {
            Self {
                contents: Mutex::new(HashMap::new()),
                handles: Mutex::new(HashMap::new()),
                next_handle: AtomicU64::new(1),
            }
        }

        fn path_of(&self, handle: RawFileHandle) -> PathBuf {
            self.handles
                .lock()
                .expect("handle map")
                .get(&(handle.0 as u64))
                .cloned()
                .expect("open handle")
        }

        /// On-medium content of a file (what a real verify/refresh would
        /// have read back from the device).
        fn on_medium(&self, path: &Path) -> Vec<u8> {
            self.contents
                .lock()
                .expect("device")
                .get(&path.to_path_buf())
                .cloned()
                .expect("file was opened at least once")
        }
    }

    fn mock_close(handle: RawFileHandle) -> bool {
        handle.0 >= 0
    }

    fn nanos_or_zero(time: std::io::Result<SystemTime>) -> i128 {
        let time = match time {
            Ok(time) => time,
            Err(_) => return 0,
        };
        match time.duration_since(UNIX_EPOCH) {
            Ok(delta) => delta.as_nanos() as i128,
            Err(err) => -(err.duration().as_nanos() as i128),
        }
    }

    impl FileExtMeta for MockExt {
        fn snapshot_basic(&self, h: &RawFileHandle) -> Result<BasicInfo, SgError> {
            let meta = fs::metadata(self.path_of(*h))?;
            Ok(BasicInfo {
                created: nanos_or_zero(meta.created()),
                accessed: nanos_or_zero(meta.accessed()),
                modified: nanos_or_zero(meta.modified()),
                changed: nanos_or_zero(meta.modified()), // std has no ChangeTime
                attrs: 0x20,                             // ARCHIVE
            })
        }

        fn restore_basic(&self, _h: &RawFileHandle, _b: &BasicInfo) -> Result<(), SgError> {
            // The mock medium never changes real timestamps (writes land in
            // memory), so the restore is a no-op; the real behaviour is
            // pinned by the real_fs tests of sg-win.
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

        fn entry_attrs(&self, _path: &Path) -> Result<(u32, Option<u32>), SgError> {
            Ok((0x20, None)) // plain files only in these fixtures
        }

        fn open_direct(&self, path: &Path, write: bool) -> Result<DirectFile, SgError> {
            let key = path.to_path_buf();
            // Re-seed from the real file on EVERY open: verify passes must
            // see the current fs content (the medium mirrors the device).
            self.contents
                .lock()
                .expect("device")
                .insert(key.clone(), fs::read(&key).unwrap_or_default());
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles.lock().expect("handle map").insert(id, key);
            Ok(DirectFile::new(RawFileHandle(id as i64), write, mock_close))
        }

        fn direct_read(
            &self,
            file: &DirectFile,
            offset: u64,
            buf: &mut AlignedBuf,
        ) -> Result<usize, SgError> {
            let key = self.path_of(file.handle());
            let device = self.contents.lock().expect("device");
            let content = device.get(&key).map(Vec::as_slice).unwrap_or(&[]);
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
            file: &DirectFile,
            offset: u64,
            buf: &AlignedBuf,
        ) -> Result<(), SgError> {
            let key = self.path_of(file.handle());
            let mut device = self.contents.lock().expect("device");
            let content = device.entry(key).or_default();
            let start = offset as usize;
            if content.len() < start + buf.len() {
                content.resize(start + buf.len(), 0);
            }
            content[start..start + buf.len()].copy_from_slice(buf);
            Ok(())
        }

        fn flush_direct(&self, _file: &DirectFile) -> Result<(), SgError> {
            Ok(())
        }

        fn open_tail_write(&self, path: &Path) -> Result<TailFile, SgError> {
            // Seed the medium (parity with open_direct); the tail closures
            // succeed without persisting — the wizard tests assert the
            // orchestration (outcomes, stamps, summaries), while the real
            // tail byte flow is pinned by the refresh.rs tests with the
            // full Arc-backed medium mock.
            let key = path.to_path_buf();
            self.contents
                .lock()
                .expect("device")
                .insert(key.clone(), fs::read(&key).unwrap_or_default());
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles.lock().expect("handle map").insert(id, key);
            let writer = move |_h: RawFileHandle,
                               _offset: u64,
                               buf: &[u8]|
                  -> Result<usize, SgError> { Ok(buf.len()) };
            let flusher = move |_h: RawFileHandle| -> Result<(), SgError> { Ok(()) };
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

    /// [`DeviceProbe`] mock: fixed device list and volume identity.
    struct MockProbe {
        devices: Vec<DeviceInfo>,
        identity: DiskIdentity,
    }

    impl DeviceProbe for MockProbe {
        fn list_devices(&self) -> Result<Vec<DeviceInfo>, SgError> {
            Ok(self.devices.clone())
        }

        fn volume_identity(
            &self,
            _volume: &crate::traits::VolumePath,
        ) -> Result<DiskIdentity, SgError> {
            Ok(self.identity.clone())
        }
    }

    // ---- fixtures ----------------------------------------------------------

    fn identity() -> DiskIdentity {
        DiskIdentity {
            serial: "FEED0001".to_owned(),
            size_bytes: Some(1_000_000),
            label: Some("TESTVOL".to_owned()),
        }
    }

    /// The archive device under test: its "letter" IS the tempdir volume
    /// path (collect_choices passes non-letter strings through), so the
    /// wizard runs the real operations against the tempdir.
    fn archive_device(root: &Path) -> DeviceInfo {
        DeviceInfo {
            id: DeviceId::new("mock-archive"),
            kind: MediaKind::Ssd,
            bus: BusKind::Usb,
            size_bytes: Some(2_000_398_934_016),
            letters: vec![root.to_string_lossy().into_owned()],
            label: Some("ARCHIVE".to_owned()),
        }
    }

    /// A system drive (C:) device: must never be offered.
    fn system_device() -> DeviceInfo {
        DeviceInfo {
            id: DeviceId::new("mock-system"),
            kind: MediaKind::Ssd,
            bus: BusKind::Nvme,
            size_bytes: Some(512_110_190_592),
            letters: vec!["C:".to_owned()],
            label: Some("SYSTEM".to_owned()),
        }
    }

    fn write_rel(root: &Path, rel: &str, content: &[u8]) -> PathBuf {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().expect("rel has a parent")).expect("mkdirs");
        fs::write(&path, content).expect("write fixture");
        path
    }

    fn manifest_file(root: &Path) -> PathBuf {
        root.join(MANIFEST_DIR_NAME).join(MANIFEST_FILE_NAME)
    }

    /// Sets a file's mtime `months` back (std is enough on a tempdir).
    fn age_file(path: &Path, months: f64) {
        let file = fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("open for mtime");
        let seconds = (months * SECONDS_PER_MONTH) as u64;
        file.set_modified(SystemTime::now() - std::time::Duration::from_secs(seconds))
            .expect("set mtime");
    }

    fn ctx(report_dir: &Path, system_drive: Option<&str>) -> UiCtx {
        UiCtx {
            manifest: None,
            thresholds: VerdictThresholds::default(),
            report_dir: report_dir.to_path_buf(),
            system_drive: system_drive.map(str::to_owned),
            color: false,
        }
    }

    fn deps<'a>(probe: &'a MockProbe, ext: &'a MockExt) -> WizardDeps<'a> {
        WizardDeps {
            probe,
            file_ext: ext,
            // No platform provider by default: the SMART step degrades the
            // way a backend-less machine does (the by-bus wiring itself is
            // exercised by smart_native_nvme_answers_through_the_chain
            // below).
            smart_native: None,
            on_fresh_manifest: None,
        }
    }

    /// Pre-visit simulation: a plain verify pass that creates the baseline.
    fn baseline_verify(root: &Path, ext: &MockExt, probe: &MockProbe) -> VerifyRun {
        run_verify(root, &manifest_file(root), VerifyOptions::new(ext, probe))
            .expect("baseline verify")
    }

    fn report_paths(dir: &Path) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = fs::read_dir(dir)
            .expect("read report dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("ssd-guard-report-"))
            })
            .collect();
        paths.sort();
        paths
    }

    /// Text of the json report a finished run wrote into `out` (the machine
    /// document where the RAW SMART diagnostics must survive).
    fn json_report_text(out: &Path) -> String {
        let json_path = report_paths(out)
            .into_iter()
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("json report written");
        fs::read_to_string(json_path).expect("read json report")
    }

    /// Text of the hashes sidecar a finished run wrote into `out` (the
    /// per-file table; owner decision of 2026-12-04 moved it out of the
    /// report documents).
    fn hashes_report_text(out: &Path) -> String {
        let hashes_path = fs::read_dir(out)
            .expect("read report dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .find(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("ssd-guard-hashes-"))
            })
            .expect("hashes sidecar written");
        fs::read_to_string(hashes_path).expect("read hashes sidecar")
    }

    // ---- pure helpers ------------------------------------------------------

    #[test]
    fn is_interactive_truth_table() {
        // UX.md §1: the wizard needs a terminal; any false → refusal (exit 6).
        assert!(is_interactive(true, true));
        assert!(!is_interactive(false, true));
        assert!(!is_interactive(true, false));
        assert!(!is_interactive(false, false));
    }

    #[test]
    fn human_pass_date_is_local_human_with_age() {
        // Owner request of 2026-12-06: an interrupted pass offered half a
        // year later must be recognizable as stale at a glance — the raw
        // RFC3339 UTC (the store's form) says nothing to a human. The
        // assertions avoid the local HOUR and the local DAY (timezones)
        // and pin only what any timezone must produce.
        let now = "2026-12-06T00:00:00Z".parse::<jiff::Timestamp>().unwrap();

        // Half a year old: the month name (December UTC ± 14h never leaves
        // 2026 for a June instant), the year, a month-scale age and NO raw
        // machine form.
        let stale = human_pass_date_with_now("2026-06-01T10:00:00Z", now);
        assert!(stale.contains("2026"), "was: {stale}");
        assert!(stale.contains("мес. назад"), "was: {stale}");
        assert!(!stale.contains("T10:00"), "raw RFC3339 leaked: {stale}");
        assert!(!stale.contains('Z'), "raw RFC3339 leaked: {stale}");

        // Just now: minutes-fresh stamp reads as fresh.
        let fresh = human_pass_date_with_now("2026-12-05T23:30:00Z", now);
        assert!(fresh.contains("меньше часа назад"), "was: {fresh}");

        // Days scale (just under the month bucket).
        let days = human_pass_date_with_now("2026-10-20T00:00:00Z", now);
        assert!(days.contains("дн. назад"), "was: {days}");

        // Years scale (Russian plurals).
        assert!(
            human_pass_date_with_now("2020-06-01T00:00:00Z", now).contains(" лет назад"),
            "was: {}",
            human_pass_date_with_now("2020-06-01T00:00:00Z", now)
        );
        assert!(
            human_pass_date_with_now("2024-06-01T00:00:00Z", now).contains(" года назад")
                || human_pass_date_with_now("2024-06-01T00:00:00Z", now).contains(" год назад"),
            "was: {}",
            human_pass_date_with_now("2024-06-01T00:00:00Z", now)
        );

        // Unparsable input falls back to itself (never hides the date).
        assert_eq!(human_pass_date_with_now("garbage", now), "garbage");
    }

    #[test]
    fn system_drive_from_env_values() {
        assert_eq!(
            system_drive_from_env_value(Some(r"C:\WINDOWS")),
            Some("C:".to_owned())
        );
        assert_eq!(
            system_drive_from_env_value(Some("d:/Win")),
            Some("D:".to_owned())
        );
        assert_eq!(system_drive_from_env_value(Some("/usr")), None);
        assert_eq!(system_drive_from_env_value(Some("WINDOWS")), None);
        assert_eq!(system_drive_from_env_value(None), None);
    }

    #[test]
    fn system_device_marked_and_not_selectable() {
        let system = system_device();
        assert!(is_system_device(&system, Some("c:")));
        assert!(!is_system_device(&system, Some("E:")));
        assert!(!is_system_device(&system, None));
        let choices = collect_choices(&[system], Some("C:"));
        assert!(choices[0].system);
        assert!(!choices[0].selectable());
    }

    #[test]
    fn devices_without_volumes_are_not_shown() {
        // Owner decision of 2026-12-03 (UX.md): a disk without mounted
        // volumes cannot take file-level verify/refresh — the wizard does
        // not show it at all; raw-read is the only way to work with it.
        let mut raw = system_device();
        raw.id = DeviceId::new("mock-raw");
        raw.letters = Vec::new();
        raw.label = Some("RAW".to_owned());
        let choices = collect_choices(&[raw, archive_device(Path::new("X:\\"))], Some("C:"));
        assert_eq!(choices.len(), 1, "only the volume-backed disk is listed");
        assert_eq!(choices[0].info.id.as_str(), "mock-archive");
        assert!(choices[0].selectable());
    }

    #[test]
    fn volume_root_appends_separator_for_drive_letters() {
        // Covered indirectly via collect_choices: a bare letter must become
        // an absolute root, a path must pass through.
        let mut info = system_device();
        info.letters = vec!["E:".to_owned()];
        let choices = collect_choices(&[info], None);
        assert_eq!(choices[0].volume_path, Some(PathBuf::from("E:\\")));
        let mut info = archive_device(Path::new(r"\\srv\share"));
        info.letters = vec![r"\\srv\share".to_owned()];
        let choices = collect_choices(&[info], None);
        assert_eq!(choices[0].volume_path, Some(PathBuf::from(r"\\srv\share")));
    }

    #[test]
    fn human_formatters() {
        assert_eq!(format_bytes_human(2_000_398_934_016), "2 TB");
        assert_eq!(format_bytes_human(1_900_000_000_000), "1.9 TB");
        assert_eq!(format_bytes_human(400_000_000), "400 MB");
        assert_eq!(format_bytes_human(512), "512 B");
        assert_eq!(format_duration_rus(5_100), "~1 ч 25 мин"); // UX.md example
        assert_eq!(format_duration_rus(3600), "~1 ч");
        assert_eq!(format_duration_rus(125), "~2 мин");
        assert_eq!(format_duration_rus(45), "~45 сек");
        assert_eq!(months_word(6), "6 месяцев");
        assert_eq!(months_word(1), "1 месяц");
        assert_eq!(months_word(2), "2 месяца");
        assert_eq!(months_word(21), "21 месяц");
        assert_eq!(months_word(0), "меньше месяца");
    }

    #[test]
    fn months_between_matches_seconds_per_month() {
        let now = 1_800_000_000 * 1_000_000_000; // fixed instant
        let six_months_ago = now - (6.0 * SECONDS_PER_MONTH * 1e9) as i128;
        let months = months_between(six_months_ago, now);
        assert!((months - 6.0).abs() < 1e-9, "got {months}");
    }

    #[test]
    fn phase1_estimate_uses_constant_throughput() {
        let choice = DiskChoice {
            info: archive_device(Path::new("X:\\")),
            system: false,
            volume_path: Some(PathBuf::from("X:\\")),
        };
        // Without a probe answer (`used = None`) the raw capacity is the
        // fallback; without a measurement (`sample = None`) the planning
        // constant is the fallback.
        let estimate = phase1_estimate(&choice, None, None);
        assert_eq!(estimate.bytes_total, Some(2_000_398_934_016));
        assert_eq!(estimate.size_basis, SizeBasis::Capacity);
        assert_eq!(estimate.throughput_bps, ESTIMATE_THROUGHPUT_BPS as u64);
        assert!(!estimate.measured);
        assert_eq!(estimate.measured_threads, None);
        let expected = (2_000_398_934_016.0f64 / ESTIMATE_THROUGHPUT_BPS).ceil() as u64;
        assert_eq!(estimate.estimated_seconds, Some(expected));
        // The estimate is honest: ~2 TB at ~400 MB/s is roughly 1.4 h.
        let line = estimate_line(&estimate);
        assert!(line.contains("Оценка времени"), "{line}");
        assert!(line.contains("400 MB"), "{line}");
        assert!(line.contains("SMART"), "{line}");
        // The capacity fallback names ITS basis too (owner finding of
        // 2026-12-04): a bare «занято 2 TB» was wrong — capacity is not
        // occupied space.
        assert!(line.contains("ёмкость 2 TB"), "{line}");
        assert!(!line.contains("занято"), "{line}");
        assert!(line.contains("по ~400 MB/s"), "{line}");
        assert!(!line.contains("замерено"), "{line}");
    }

    /// Owner decision of 2026-12-04: a successful read sample replaces the
    /// planning constant — throughput and duration come from the fact. A
    /// parallel sample names the reader count in the estimate line.
    #[test]
    fn phase1_estimate_uses_measured_speed() {
        let choice = DiskChoice {
            info: archive_device(Path::new("X:\\")),
            system: false,
            volume_path: Some(PathBuf::from("X:\\")),
        };
        // Parallel sample (4 readers): the thread count is shown.
        let measured = 17_000_000u64; // ~17 MB/s: a slow USB bridge reality
        let sample = Some(SampleOutcome {
            bps: measured,
            threads: 4,
        });
        let estimate = phase1_estimate(&choice, Some(500_000_000_000), sample);
        assert_eq!(estimate.throughput_bps, measured);
        assert_eq!(estimate.size_basis, SizeBasis::VolumeUsed);
        assert!(estimate.measured);
        assert_eq!(estimate.measured_threads, Some(4));
        let expected = (500_000_000_000.0f64 / measured as f64).ceil() as u64;
        assert_eq!(estimate.estimated_seconds, Some(expected));
        let line = estimate_line(&estimate);
        assert!(line.contains("замерено 17 MB/s"), "{line}");
        // The volume-occupied basis is named (owner finding of 2026-12-04:
        // «занято на томе» vs the progress line's «данных:» — the two honest
        // bases of the two figures).
        assert!(line.contains("занято на томе 500 GB"), "{line}");
        assert!(line.contains("в 4 потока"), "{line}");
        assert!(
            !line.contains("400 MB"),
            "the constant must not leak into a measured estimate: {line}"
        );

        // Single-file sample (1 reader): the speed is shown, no threads.
        let single = Some(SampleOutcome {
            bps: measured,
            threads: 1,
        });
        let estimate = phase1_estimate(&choice, Some(500_000_000_000), single);
        assert_eq!(estimate.measured_threads, Some(1));
        let line = estimate_line(&estimate);
        assert!(line.contains("замерено 17 MB/s"), "{line}");
        assert!(
            !line.contains("поток"),
            "a 1-thread sample does not mention threads: {line}"
        );
    }

    /// The thread-count phrase pluralizes correctly (2–4 → "потока").
    #[test]
    fn threads_phrase_pluralizes_like_months_word() {
        assert_eq!(threads_phrase(2), "в 2 потока");
        assert_eq!(threads_phrase(3), "в 3 потока");
        assert_eq!(threads_phrase(4), "в 4 потока");
        assert_eq!(threads_phrase(5), "в 5 потоков");
    }

    /// Owner decision of 2026-12-04: the estimate reads the USED volume
    /// space — a 500 GB archive on a 2 TB disk is estimated over 500 GB.
    #[test]
    fn phase1_estimate_prefers_used_space_over_capacity() {
        let choice = DiskChoice {
            info: archive_device(Path::new("X:\\")),
            system: false,
            volume_path: Some(PathBuf::from("X:\\")),
        };
        let used = 500_000_000_000u64;
        let estimate = phase1_estimate(&choice, Some(used), None);
        assert_eq!(estimate.bytes_total, Some(used));
        assert_eq!(estimate.size_basis, SizeBasis::VolumeUsed);
        let expected = (500_000_000_000.0f64 / ESTIMATE_THROUGHPUT_BPS).ceil() as u64;
        assert_eq!(estimate.estimated_seconds, Some(expected));
        let line = estimate_line(&estimate);
        assert!(line.contains("занято на томе 500 GB"), "{line}");
        assert!(
            !line.contains("2 TB"),
            "raw capacity must not leak into the estimate: {line}"
        );
    }

    /// The wizard asks the probe for the used space of the chosen volume
    /// and the estimate reflects it; a probe error degrades silently to the
    /// raw capacity (the pass itself is untouched — declined start).
    #[test]
    fn wizard_estimate_reads_used_space_through_the_probe() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.txt", b"hello");
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();

        /// [`DeviceProbe`] double that answers `volume_used_bytes` with a
        /// fixed value (or an error) and delegates the rest — pins the
        /// estimate's used-space wiring through the trait object.
        struct UsedProbe<'a> {
            inner: &'a MockProbe,
            used: Option<u64>,
            fail: bool,
        }

        impl DeviceProbe for UsedProbe<'_> {
            fn list_devices(&self) -> Result<Vec<DeviceInfo>, SgError> {
                self.inner.list_devices()
            }

            fn volume_identity(
                &self,
                volume: &crate::traits::VolumePath,
            ) -> Result<DiskIdentity, SgError> {
                self.inner.volume_identity(volume)
            }

            fn volume_used_bytes(&self, _letter: &str) -> Result<Option<u64>, SgError> {
                if self.fail {
                    Err(SgError::Other("mock: used-space query failed".to_owned()))
                } else {
                    Ok(self.used)
                }
            }
        }

        let confirm_estimates = |ui: &MockUi| -> Vec<Phase1Estimate> {
            ui.journal()
                .into_iter()
                .filter_map(|event| match event {
                    MockEvent::ConfirmStart(estimate) => Some(estimate),
                    _ => None,
                })
                .collect()
        };

        // The used answer wins over the 2 TB capacity.
        let used_probe = UsedProbe {
            inner: &probe,
            used: Some(500_000_000_000),
            fail: false,
        };
        let ui = MockUi::new().with_start(false);
        let deps = WizardDeps {
            probe: &used_probe,
            file_ext: &ext,
            smart_native: None,
            on_fresh_manifest: None,
        };
        run(&deps, &ctx(out.path(), None), &ui, true);
        let estimates = confirm_estimates(&ui);
        assert_eq!(estimates.len(), 1);
        assert_eq!(estimates[0].bytes_total, Some(500_000_000_000));
        assert!(ui.said("занято на томе 500 GB"), "{:?}", ui.says());

        // A probe error falls back silently to the raw capacity.
        let failing = UsedProbe {
            inner: &probe,
            used: None,
            fail: true,
        };
        let ui = MockUi::new().with_start(false);
        let deps = WizardDeps {
            probe: &failing,
            file_ext: &ext,
            smart_native: None,
            on_fresh_manifest: None,
        };
        run(&deps, &ctx(out.path(), None), &ui, true);
        let estimates = confirm_estimates(&ui);
        assert_eq!(estimates.len(), 1);
        assert_eq!(estimates[0].bytes_total, Some(2_000_398_934_016));
    }

    #[test]
    fn phase2_offer_covers_every_verified_file() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        let verify_run = VerifyRun {
            root: root.to_path_buf(),
            identity: Some(identity()),
            fresh: false,
            foreign: false,
            result: VerifyResult {
                files: vec![
                    VerifyFileResult {
                        rel_path: "old.bin".to_owned(),
                        category: VerifyCategory::Matched,
                        size: 300,
                        hash: Some("aa".to_owned()),
                    },
                    VerifyFileResult {
                        rel_path: "young.bin".to_owned(),
                        category: VerifyCategory::Matched,
                        size: 700,
                        hash: Some("bb".to_owned()),
                    },
                    VerifyFileResult {
                        rel_path: "fresh.dat".to_owned(),
                        category: VerifyCategory::New,
                        size: 5,
                        hash: Some("cc".to_owned()),
                    },
                ],
                stats: crate::verify::VerifyStats::default(),
                warnings: Vec::new(),
            },
            pass: None,
        };
        let now = now_unix_nanos();
        let entries = vec![
            ManifestEntry {
                path: "old.bin".to_owned(),
                size: 300,
                mtime_unix_nanos: now - (14.0 * SECONDS_PER_MONTH * 1e9) as i128,
                hash: "aa".to_owned(),
            },
            ManifestEntry {
                path: "young.bin".to_owned(),
                size: 700,
                mtime_unix_nanos: now - (1.0 * SECONDS_PER_MONTH * 1e9) as i128,
                hash: "bb".to_owned(),
            },
            ManifestEntry {
                path: "fresh.dat".to_owned(),
                size: 5,
                mtime_unix_nanos: now,
                hash: "cc".to_owned(),
            },
        ];
        // Owner decision of 2026-12-04: the offer is always `--all` — the
        // per-volume schedule, no per-file age filter (mtimes unreliable).
        // Every manifest-backed file of the pass joins: 2 matched + 1 new.
        let offer = phase2_offer(
            &verify_run,
            &entries,
            Some(2_000_000_000_000),
            None,
            "ssd-guard refresh X:\\ --all".to_owned(),
        );
        assert_eq!(offer.files, 3, "matched + new, no age filter");
        assert_eq!(offer.bytes_to_write, 1005);
        let expected_secs = (1005f64 / (ESTIMATE_THROUGHPUT_BPS / 2.0)).ceil() as u64;
        assert_eq!(offer.estimated_seconds, Some(expected_secs));
        assert_eq!(offer.measured_read_bps, None, "constant fallback");
        let expected_wear = 1005.0f64 / 2_000_000_000_000.0 * 100.0;
        assert!(
            (offer.wear_cost_percent.unwrap() - expected_wear).abs() < 1e-12,
            "wear = written/capacity × 100 (surface share, struct-level only)"
        );
        assert_eq!(offer.command, "ssd-guard refresh X:\\ --all");
        let lines = offer_lines(&offer);
        assert!(lines.iter().any(|l| l.contains("1 kB")), "{lines:?}");
        // No wear percentage anywhere (owner decision, insisted twice).
        assert!(
            lines.iter().all(|l| !l.contains('%')),
            "no percent sign in the offer lines: {lines:?}"
        );
        assert!(
            !lines.iter().any(|l| l.contains("замеренной")),
            "the constant fallback does not claim a measurement: {lines:?}"
        );
    }

    /// Owner decision of 2026-12-04: when the verify pass measured a real
    /// read speed, the phase-2 duration estimate divides the write volume
    /// by HALF of that fact (refresh ≈ twice slower than a read, the ×2
    /// factor of REFRESH.md §8), and the human line names the basis.
    #[test]
    fn phase2_offer_uses_measured_verify_speed() {
        let measured = 10_000_000u64; // 10 MB/s read pass
        let offer = phase2_offer(
            &VerifyRun {
                root: PathBuf::from("X:\\"),
                identity: Some(identity()),
                fresh: false,
                foreign: false,
                result: VerifyResult {
                    files: Vec::new(),
                    stats: crate::verify::VerifyStats::default(),
                    warnings: Vec::new(),
                },
                pass: None,
            },
            &[],
            None,
            Some(measured),
            "cmd".to_owned(),
        );
        // bytes_to_write == 0 here; the math is what the test pins: the
        // divisor is measured/2, not the constant.
        let write_bps = measured as f64 / 2.0;
        let expected_secs = (offer.bytes_to_write as f64 / write_bps).ceil() as u64;
        assert_eq!(offer.estimated_seconds, Some(expected_secs));
        assert_eq!(offer.measured_read_bps, Some(measured));
        let lines = offer_lines(&offer);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("по замеренной скорости прохода")),
            "{lines:?}"
        );
    }

    /// The measured basis comes straight from the verify stats: throughput
    /// of a real pass is picked up, a zero-length pass yields `None`.
    #[test]
    fn verify_measured_bps_reads_the_pass_stats() {
        let stats = |bytes, secs| crate::verify::VerifyStats {
            bytes_read: bytes,
            duration: Duration::from_secs_f64(secs),
            throughput_bps: if secs > 0.0 { bytes as f64 / secs } else { 0.0 },
            ..crate::verify::VerifyStats::default()
        };
        let run = |stats: crate::verify::VerifyStats| VerifyRun {
            root: PathBuf::from("X:\\"),
            identity: Some(identity()),
            fresh: false,
            foreign: false,
            result: VerifyResult {
                files: Vec::new(),
                stats,
                warnings: Vec::new(),
            },
            pass: None,
        };
        assert_eq!(
            verify_measured_bps(&run(stats(200_000_000, 10.0))),
            Some(20_000_000),
            "bytes_read / duration is the measured fact"
        );
        assert_eq!(
            verify_measured_bps(&run(stats(0, 0.0))),
            None,
            "a zero-length pass has no measurement"
        );
    }

    // ---- phase-1 speed sample (owner decision of 2026-12-04) --------------

    #[test]
    fn sample_pick_selects_by_size_and_limits() {
        assert!(pick_sample_reads(&[]).is_empty());
        // Small files only: nothing to sample.
        assert!(pick_sample_reads(&[100, 4_999_999, SAMPLE_MIN_FILE_BYTES - 1]).is_empty());
        // A single qualifying file is sampled with its full size.
        assert_eq!(pick_sample_reads(&[9_000_000]), vec![9_000_000]);
        // Per-file cap: only the first 64 MB of a big file are read.
        assert_eq!(
            pick_sample_reads(&[100_000_000]),
            vec![SAMPLE_MAX_FILE_BYTES]
        );
        // The total goal stops the pick after the file that reaches it.
        assert_eq!(
            pick_sample_reads(&[40_000_000, 40_000_000]),
            vec![40_000_000]
        );
        // Hard stop at four files (the parallel depth of the verify pass)
        // even below the total goal.
        assert_eq!(
            pick_sample_reads(&[
                9_000_000,
                9_000_000,
                9_000_000,
                9_000_000,
                SAMPLE_MAX_FILE_BYTES
            ]),
            vec![9_000_000, 9_000_000, 9_000_000, 9_000_000]
        );
        // Small candidates between big ones are skipped, not counted.
        assert_eq!(
            pick_sample_reads(&[100, SAMPLE_MIN_FILE_BYTES, 200]),
            vec![SAMPLE_MIN_FILE_BYTES]
        );
    }

    #[test]
    fn sample_speed_math_guards_zero_inputs() {
        assert_eq!(speed_bps(0, Duration::from_secs(1)), None);
        assert_eq!(speed_bps(1_000, Duration::ZERO), None);
        assert_eq!(
            speed_bps(2_000_000, Duration::from_secs(2)),
            Some(1_000_000)
        );
    }

    #[test]
    fn sample_buffer_len_is_sector_shaped_and_capped() {
        // A small read fits one sector-rounded window covering the file.
        assert_eq!(sample_buffer_len(5_100, 512), 5_120);
        assert_eq!(sample_buffer_len(9_000_000, 512), SAMPLE_CHUNK_BYTES);
        assert_eq!(sample_buffer_len(u64::MAX, 4096), SAMPLE_CHUNK_BYTES);
        assert_eq!(sample_buffer_len(9_000_000, 4096), SAMPLE_CHUNK_BYTES);
    }

    /// The bounded walk finds only the ≥8 MB candidates (small files are
    /// invisible to it) and stops as soon as the sample goals are met.
    #[test]
    fn sample_walk_finds_only_big_files() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        write_rel(root, "small.txt", b"tiny");
        let big = write_rel(root, "big.bin", &[0xA5; 9_000_000]);
        write_rel(root, "sub/inner.bin", &[0x5A; 9_500_000]);

        let found = collect_sample_candidates(root);
        assert_eq!(found.len(), 2, "small files are not candidates: {found:?}");
        assert!(found.iter().any(|c| c.0 == big));
        assert!(found.iter().all(|c| c.1 >= SAMPLE_MIN_FILE_BYTES));
    }

    /// Satisfaction and budgets stop the walk: a satisfied candidate list,
    /// a spent entry budget and a past deadline each end it immediately.
    #[test]
    fn sample_walk_stops_when_satisfied_or_out_of_budget() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();
        write_rel(root, "big.bin", &[0xA5; 9_000_000]);

        // A satisfied list stops the walk before anything else is added.
        let mut out = vec![(PathBuf::from("elsewhere.bin"), SAMPLE_MAX_FILE_BYTES)];
        let mut budget = SampleBudget {
            entries_left: SAMPLE_MAX_ENTRIES,
            deadline: Instant::now() + SAMPLE_WALK_BUDGET,
        };
        walk_sample_candidates(root, 0, &mut budget, &mut out);
        assert_eq!(out.len(), 1, "satisfied → nothing added: {out:?}");

        // A spent entry budget or a past deadline stops it too.
        let mut spent = SampleBudget {
            entries_left: 0,
            deadline: Instant::now() + SAMPLE_WALK_BUDGET,
        };
        let mut out = Vec::new();
        walk_sample_candidates(root, 0, &mut spent, &mut out);
        assert!(out.is_empty(), "spent budget → no candidates: {out:?}");

        let mut past = SampleBudget {
            entries_left: SAMPLE_MAX_ENTRIES,
            deadline: Instant::now(),
        };
        let mut out = Vec::new();
        walk_sample_candidates(root, 0, &mut past, &mut out);
        assert!(out.is_empty(), "past deadline → no candidates: {out:?}");
    }

    /// The measurement runs through the injected backend: a big-enough
    /// fixture yields a positive speed, and a single file means a
    /// sequential (1-reader) sample (mock medium, no real disk).
    #[test]
    fn sample_read_speed_measures_through_the_backend_mock() {
        let dir = TempDir::new().expect("tempdir");
        write_rel(dir.path(), "sample.bin", &[0xA5; 9_000_000]);
        let ext = MockExt::new();
        let outcome = sample_read_speed(dir.path(), &ext)
            .expect("sample must not fail")
            .expect("a 9 MB file must yield a measurement");
        assert!(outcome.bps > 0, "measured speed is positive");
        assert_eq!(outcome.threads, 1, "one file → sequential sample");
    }

    /// Owner decision of 2026-12-04: the sample reads in PARALLEL with the
    /// future verify pass's queue depth — `min(files found, 4)` workers.
    #[test]
    fn sample_read_speed_parallel_depth_matches_files() {
        let ext = MockExt::new();
        // Two qualifying files → 2 readers.
        let dir = TempDir::new().expect("tempdir");
        write_rel(dir.path(), "a.bin", &[0xA5; 9_000_000]);
        write_rel(dir.path(), "b.bin", &[0x5A; 9_000_000]);
        let outcome = sample_read_speed(dir.path(), &ext)
            .expect("ok")
            .expect("two 9 MB files must yield a measurement");
        assert_eq!(outcome.threads, 2, "threads = min(files, 4)");

        // Five qualifying files → the cap at 4 readers (and the 32 MB goal
        // stops the pick there: four minimum-size files reach it exactly).
        let dir = TempDir::new().expect("tempdir");
        for name in ["a.bin", "b.bin", "c.bin", "d.bin", "e.bin"] {
            write_rel(dir.path(), name, &[0x11; 8_200_000]);
        }
        let outcome = sample_read_speed(dir.path(), &ext)
            .expect("ok")
            .expect("five big files must yield a measurement");
        assert_eq!(outcome.threads, 4, "threads cap at the verify depth");
    }

    /// No qualifying file (or a missing root) → `Ok(None)`: the caller falls
    /// back to the planning constant; sampling never errors the wizard.
    #[test]
    fn sample_read_speed_returns_none_without_candidates() {
        let dir = TempDir::new().expect("tempdir");
        write_rel(dir.path(), "small.txt", b"tiny");
        write_rel(dir.path(), "mid.bin", &[0xA5; 1_000_000]);
        let ext = MockExt::new();
        let speed = sample_read_speed(dir.path(), &ext).expect("ok");
        assert_eq!(speed, None, "no ≥8 MB file → fallback");
        let gone = dir.path().join("gone");
        let speed = sample_read_speed(&gone, &ext).expect("ok");
        assert_eq!(speed, None, "missing root degrades the same way");
    }

    #[test]
    fn session_exit_priorities() {
        let stats = |corrupted| crate::verify::VerifyStats {
            corrupted,
            ..crate::verify::VerifyStats::default()
        };
        let verify = |corrupted| VerifyResult {
            files: Vec::new(),
            stats: stats(corrupted),
            warnings: Vec::new(),
        };
        let smart = |passed| SmartReport {
            device: "d".to_owned(),
            passed: Some(passed),
            ..SmartReport {
                device: String::new(),
                passed: None,
                model: None,
                serial: None,
                temperature_c: None,
                power_on_hours: None,
                media_errors: None,
                reallocated: None,
                udma_crc_errors: None,
                available_spare_pct: None,
                capacity_bytes: None,
            }
        };
        let refresh = |stopped| RefreshRun {
            results: Vec::new(),
            wear: WearStats::default(),
            stopped_by_wear_guard: stopped,
            processed_of_total: (0, 0),
            journal_used_resume: false,
            pass: None,
        };
        assert_eq!(session_exit(&verify(0), None, None), ExitCode::Success);
        assert_eq!(
            session_exit(&verify(1), Some(&smart(false)), None),
            ExitCode::CorruptedFound
        );
        assert_eq!(
            session_exit(&verify(0), Some(&smart(false)), None),
            ExitCode::SmartFail
        );
        assert_eq!(
            session_exit(&verify(1), Some(&smart(false)), Some(&refresh(true))),
            ExitCode::WearGuardStop,
            "an incomplete write pass is the most actionable outcome"
        );
    }

    // ---- scenario tests (mock UI + tempdir volume) -------------------------

    #[test]
    fn run_refuses_when_not_interactive() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new();
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, false);
        assert_eq!(code, ExitCode::UserCancelled);
        assert!(ui.journal().is_empty(), "the UI must not be touched");
        assert!(!manifest_file(dir.path()).exists(), "no operations ran");
    }

    #[test]
    fn no_selectable_disks_is_a_polite_ok() {
        let out = TempDir::new().expect("out");
        let probe = MockProbe {
            devices: vec![system_device()],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new();
        let code = run(&deps(&probe, &ext), &ctx(out.path(), Some("C:")), &ui, true);
        assert_eq!(code, ExitCode::Success);
        assert!(ui.said("не нашлось"), "polite goodbye: {:?}", ui.says());
        assert_eq!(ui.count(|e| matches!(e, MockEvent::Select(_))), 0);
        // UX.md "Правила мастера" (owner decision 2026-12-03): in the
        // interactive mode the goodbye is followed by the Enter pause, so a
        // double-click console window stays open until the message is read.
        assert!(
            ui.said(PRESS_ENTER_TO_CLOSE_MSG),
            "pause prompt said: {:?}",
            ui.says()
        );
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::WaitEnter)),
            1,
            "exactly one Enter pause"
        );
        assert!(
            matches!(ui.journal().last(), Some(MockEvent::WaitEnter)),
            "the pause closes the scenario: {:?}",
            ui.journal()
        );
    }

    /// The Enter pause belongs to EVERY interactive session end (owner
    /// decision 2026-12-03 for the no-disks branch, generalized 2026-12-04
    /// after the live "answered yes → the window just closed" report): even
    /// a normal early exit — here the user declines the phase-1 start and
    /// there is no baseline to offer phase 2 — must stay readable.
    #[test]
    fn wait_enter_closes_every_interactive_session() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.txt", b"hello");
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new().with_start(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::WaitEnter)),
            1,
            "exactly one closing pause: {:?}",
            ui.journal()
        );
        assert!(ui.said(PRESS_ENTER_TO_CLOSE_MSG));
        assert!(
            matches!(ui.journal().last(), Some(MockEvent::WaitEnter)),
            "the pause closes the scenario: {:?}",
            ui.journal()
        );
    }

    /// Declining the phase-2 offer prints the manual command AND pauses:
    /// in a double-clicked console the decline used to close the window
    /// instantly, so the command was never readable (owner report of
    /// 2026-12-04).
    #[test]
    fn declined_phase2_offer_prints_the_command_and_pauses() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);
        let ui = MockUi::new().with_start(false).with_phase2(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success);
        assert!(ui.said("ничего не записываем"));
        assert!(ui.said("--all"), "the manual command is shown");
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::WaitEnter)),
            1,
            "the decline ends with the closing pause: {:?}",
            ui.journal()
        );
    }

    /// A phase-2 prompt error/cancel is NOT a silent exit (owner report of
    /// 2026-12-04: the app "just closed" after «да» — every post-offer exit
    /// must say WHY it ended, then pause so the reason is readable).
    #[test]
    fn phase2_prompt_cancel_is_not_silent() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);
        let ui = MockUi::new().with_start(false).with_phase2_fail(true);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::UserCancelled);
        assert!(
            ui.said("Мастер прерван"),
            "the cancel says why: {:?}",
            ui.says()
        );
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::WaitEnter)),
            1,
            "the abort keeps the window readable: {:?}",
            ui.journal()
        );
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::RefreshTick(_))),
            0,
            "a cancelled prompt never writes"
        );
    }

    #[test]
    fn system_disk_is_marked_but_never_offered() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let probe = MockProbe {
            devices: vec![system_device(), archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        // Decline the start too: this test is only about the list.
        let ui = MockUi::new().with_start(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), Some("C:")), &ui, true);
        assert_eq!(code, ExitCode::Success);
        let select = ui
            .journal()
            .into_iter()
            .find_map(|event| match event {
                MockEvent::Select(items) => Some(items),
                _ => None,
            })
            .expect("selection was asked");
        assert_eq!(select.len(), 1, "only the archive disk offered");
        assert!(
            !select.iter().any(|item| item.contains("SYSTEM")),
            "the system disk must not be offered: {select:?}"
        );
        assert!(
            select.iter().any(|item| item.contains("ARCHIVE")),
            "the offered entry is the archive: {select:?}"
        );
        assert!(
            ui.said("SYSTEM - не предлагать"),
            "the system disk is shown marked: {:?}",
            ui.says()
        );
    }

    /// Owner decision of 2026-12-04: the disk list shows NO health marker —
    /// SMART has not been queried at selection time, so a "здоровье: ?"
    /// suffix would be fake. Health appears only after the SMART step and in
    /// the verdict. Both the printed list (`say`) and the Select items come
    /// from `render_choice`, so both are checked.
    #[test]
    fn disk_list_has_no_health_marker() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let probe = MockProbe {
            devices: vec![system_device(), archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        // Decline the start too: this test is only about the list.
        let ui = MockUi::new().with_start(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), Some("C:")), &ui, true);
        assert_eq!(code, ExitCode::Success);
        let says = ui.says();
        assert!(
            !says.iter().any(|line| line.contains("здоровье")),
            "the disk list must not show a health marker: {says:?}"
        );
        let select = ui
            .journal()
            .into_iter()
            .find_map(|event| match event {
                MockEvent::Select(items) => Some(items),
                _ => None,
            })
            .expect("selection was asked");
        assert_eq!(select.len(), 1, "only the archive disk offered");
        assert!(
            !select.iter().any(|item| item.contains("здоровье")),
            "no fake health marker in the select items: {select:?}"
        );
        // The selectable line is the documented shape, ending with the
        // label — no marker, no trailing spaces.
        assert_eq!(
            select[0],
            format!(
                "{}  SSD  2 TB  USB  \"ARCHIVE\"",
                dir.path().to_string_lossy()
            )
        );
        // The system device keeps its exact non-offer marker.
        assert!(
            says.iter()
                .any(|line| line.ends_with("SYSTEM - не предлагать (системный диск)")),
            "the system disk is shown marked: {says:?}"
        );

        // A label-less selectable disk ends with the bus: removing the
        // marker must not leave a trailing double space behind.
        let choice = DiskChoice {
            info: DeviceInfo {
                id: DeviceId::new("mock-plain"),
                kind: MediaKind::Ssd,
                bus: BusKind::Sata,
                size_bytes: Some(1_000_000_000_000),
                letters: vec!["D:".to_owned()],
                label: None,
            },
            system: false,
            volume_path: Some(PathBuf::from("D:\\")),
        };
        assert_eq!(render_choice(&choice), "D:  SSD  1 TB  SATA");
    }

    #[test]
    fn declining_start_without_baseline_offers_nothing() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.txt", b"hello");
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new().with_start(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success);
        // Owner decision of 2026-12-04: a phase-1 decline checks whether a
        // phase-2 offer is possible instead of closing. Without a baseline
        // there is nothing to plan a rewrite from — say so, offer nothing.
        assert!(ui.said("полная проверка не запускается"), "{:?}", ui.says());
        assert!(ui.said("нет базы контрольных сумм"), "{:?}", ui.says());
        assert!(
            !manifest_file(dir.path()).exists(),
            "verify must not have run"
        );
        assert_eq!(ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_))), 0);
        assert_eq!(report_paths(out.path()).len(), 0, "no report either");
    }

    /// Owner decision of 2026-12-04: declining phase 1 does NOT close the
    /// wizard — a baseline exists on this very volume and the drive is
    /// healthy, so phase 2 is offered right there, built from the manifest
    /// totals; a decline prints the `--all` command.
    #[test]
    fn declining_start_with_baseline_offers_phase2() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);

        let ui = MockUi::new().with_start(false).with_phase2(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert!(ui.said("полная проверка не запускается"), "{:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_))),
            1,
            "the baseline exists → phase 2 is offered on the decline: {:?}",
            ui.says()
        );
        assert!(ui.said("--all"), "{:?}", ui.says());
        assert!(ui.said("ничего не записываем"), "{:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::RefreshTick(_))),
            0,
            "a decline must not write"
        );
        let (header, _) =
            crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
        assert_eq!(header.last_refreshed, None, "nothing was refreshed");
        assert_eq!(report_paths(out.path()).len(), 0, "decline → no report");
    }

    /// Same decline path, offer ACCEPTED: the core refresh pass runs from
    /// the manifest alone, stamps `last_refreshed`, and a verify-less
    /// report (txt + json, no hashes sidecar) is still written.
    #[test]
    fn declining_start_offer_accepted_runs_refresh() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);

        let ui = MockUi::new().with_start(false).with_phase2(true); // offer accepted
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_))),
            1,
            "phase 2 offered despite the phase-1 decline: {:?}",
            ui.says()
        );
        assert!(
            ui.count(|e| matches!(e, MockEvent::RefreshTick(_))) > 0,
            "the accepted offer runs the real pass: {:?}",
            ui.journal()
        );
        let (header, _) =
            crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
        assert!(
            header.last_refreshed.is_some(),
            "the rewrite stamped the schedule date"
        );
        assert_eq!(
            report_paths(out.path()).len(),
            2,
            "txt + json report written (no hashes sidecar without a verify pass)"
        );
    }

    #[test]
    fn estimate_is_shown_before_the_start_confirmation() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.txt", b"hello");
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new().with_start(false);
        run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        let journal = ui.journal();
        let estimate_pos = journal
            .iter()
            .position(|e| matches!(e, MockEvent::Say(line) if line.contains("Оценка времени")))
            .expect("estimate line was said");
        let confirm_pos = journal
            .iter()
            .position(|e| matches!(e, MockEvent::ConfirmStart(_)))
            .expect("start was confirmed");
        assert!(
            estimate_pos < confirm_pos,
            "estimate ({estimate_pos}) must precede the confirm ({confirm_pos})"
        );
    }

    /// Owner decision of 2026-12-04: the wizard calibrates the estimate with
    /// a read sample. The calibration line explains the pause BEFORE it
    /// happens, and when the volume offers a big-enough file the estimate
    /// line names the measured speed instead of the planning constant.
    #[test]
    fn wizard_calibrates_speed_and_shows_the_measurement() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "big.bin", &[0xA5; 9_000_000]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new().with_start(false);
        run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        let says = ui.says();
        let cal_pos = says
            .iter()
            .position(|line| line.contains("калибровка скорости"))
            .expect("the calibration line was said");
        let est_pos = says
            .iter()
            .position(|line| line.contains("Оценка времени"))
            .expect("the estimate line was said");
        assert!(
            cal_pos < est_pos,
            "the calibration line must precede the estimate: {says:?}"
        );
        assert!(
            says.iter().any(|line| line.contains("замерено")),
            "the measured basis is shown: {says:?}"
        );
        let estimate = ui
            .journal()
            .into_iter()
            .find_map(|event| match event {
                MockEvent::ConfirmStart(estimate) => Some(estimate),
                _ => None,
            })
            .expect("start was confirmed");
        assert!(estimate.measured, "the sample fed the estimate");
        assert_eq!(
            estimate.measured_threads,
            Some(1),
            "one big fixture → sequential sample"
        );
    }

    /// Full happy path: fresh verify → first-run verdict ("no prior
    /// verification data") → the phase-2 OFFER (owner decision of
    /// 2026-12-04: the user decides about the first rewrite themselves) →
    /// a decline writes nothing → report written.
    #[test]
    fn baseline_flow_no_phase2_and_report_written() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "docs/notes.txt", b"hello world");
        write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new().with_phase2(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert!(manifest_file(dir.path()).is_file(), "baseline created");
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_))),
            1,
            "baseline_created now OFFERS phase 2 (owner decision 2026-12-04)"
        );
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::WaitEnter)),
            1,
            "the full flow ends with the closing pause (owner decision \
             2026-12-03, generalized after the 2026-12-04 live report)"
        );
        assert!(ui.said("ЗАКЛЮЧЕНИЕ"), "{:?}", ui.says());
        assert!(ui.said("базовая линия"), "{:?}", ui.says());
        assert!(
            !ui.said("Проверено файлов"),
            "the baseline branch never prints the counters line: {:?}",
            ui.says()
        );
        assert!(
            ui.count(|e| matches!(e, MockEvent::ScanTick(_))) > 0,
            "the scan phase is LIVE progress now (owner finding 2026-12-04), \
             not a static hint line: {:?}",
            ui.journal()
        );
        assert!(
            !ui.said("скан дерева"),
            "the static scan hint line is gone (the scan draws itself): {:?}",
            ui.says()
        );
        assert!(
            ui.said("Данных о прошлой проверке нет"),
            "the first-run verdict says so: {:?}",
            ui.says()
        );
        assert!(ui.said("Отчёт:"), "{:?}", ui.says());
        let reports = report_paths(out.path());
        assert_eq!(reports.len(), 2, "txt + json report written");
        let json_path = reports
            .iter()
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("json report");
        let json_text = fs::read_to_string(json_path).expect("read json report");
        assert!(
            json_text.contains("\"rule_id\":\"baseline_created\""),
            "{json_text}"
        );
        assert!(
            json_text.contains("\"wear\":{\"bytes_written_pass\":0}"),
            "{json_text}"
        );
    }

    /// Verdict `refresh_recommended` (no rewrite on record: the baseline
    /// exists, `last_refreshed` is unset) → phase 2 offered exactly once;
    /// a decline prints the standalone `--all` command and stops before
    /// writing.
    #[test]
    fn refresh_decline_offers_once_and_prints_command() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);

        let ui = MockUi::new().with_phase2(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        let offers = ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_)));
        assert_eq!(offers, 1, "exactly one phase-2 offer");
        assert!(ui.said("давно не переписывались"), "{:?}", ui.says());
        assert!(ui.said("ssd-guard refresh"), "{:?}", ui.says());
        assert!(ui.said("--all"), "{:?}", ui.says());
        assert!(ui.said("ничего не записываем"), "{:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::RefreshTick(_))),
            0,
            "decline → no refresh pass"
        );
        // The header was stamped by verify only; last_refreshed must stay unset.
        let (header, _) =
            crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
        assert_eq!(header.last_refreshed, None, "nothing was refreshed");
        assert!(
            crate::passes::store_exists(dir.path()),
            "the pass store keeps the verify coverage"
        );
    }

    /// No rewrite on record → the offer covers EVERYTHING (owner decision
    /// of 2026-12-04: the schedule is per-volume; there is no per-file age
    /// filter any more — file mtimes are unreliable). Even freshly written
    /// files join the plan.
    #[test]
    fn no_rewrite_on_record_offers_everything() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        for i in 0..10 {
            let path = write_rel(dir.path(), &format!("old{i:02}.bin"), &[0xA5; 512]);
            age_file(&path, 14.0);
        }
        let fresh = write_rel(dir.path(), "recent.bin", &[0x5A; 256]);
        age_file(&fresh, 0.25); // ~1 week
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);

        let ui = MockUi::new().with_phase2(false);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_))),
            1,
            "no rewrite on record → the offer keeps coming: {:?}",
            ui.says()
        );
        assert!(ui.said("давно не переписывались"), "{:?}", ui.says());
        let offers: Vec<Phase2Offer> = ui
            .journal()
            .into_iter()
            .filter_map(|event| match event {
                MockEvent::ConfirmPhase2(offer) => Some(offer),
                _ => None,
            })
            .collect();
        assert_eq!(offers.len(), 1);
        assert_eq!(
            offers[0].files, 11,
            "--all: every manifest-backed file, no age filter"
        );
        assert_eq!(offers[0].bytes_to_write, 10 * 512 + 256);
    }

    /// A recent rewrite (manifest `last_refreshed` 2 months back) keeps the
    /// term open: verdict all_good, no phase-2 offer at all.
    #[test]
    fn recent_rewrite_suppresses_phase2() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);
        // Owner decision of 2026-12-04: the schedule counts from the
        // manifest's last refresh, not from file mtimes. (1464 hours ≈ 61
        // days ≈ 2 of the engine's 30-day months; `Timestamp` arithmetic
        // accepts only hours-or-smaller spans.)
        let two_months_ago = jiff::Timestamp::now()
            .checked_sub(jiff::Span::new().hours(1464))
            .expect("span");
        crate::manifest::mark_refreshed(&manifest_file(dir.path()), two_months_ago)
            .expect("stamp last_refreshed");

        let ui = MockUi::new();
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_))),
            0,
            "a recent rewrite must not be offered again: {:?}",
            ui.says()
        );
        assert!(ui.said("Всё в порядке"), "{:?}", ui.says());
    }

    /// FIRST-RUN regression (owner report of 2026-12-06, D: "Drive", 226 073
    /// files): on a volume with NO manifest the accepted phase 2 used to
    /// rewrite NOTHING — the baseline this session created lists every file
    /// as `New`, and refresh selects `Matched` only, so the pass ran with an
    /// empty target list against an offer that promised everything. The
    /// baseline entries (written by this very session) stand in as matched,
    /// the pass really rewrites, and the manifest gets the pass date.
    #[test]
    fn first_run_accept_rewrites_the_fresh_baseline() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let a = write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        let b = write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        age_file(&a, 14.0);
        age_file(&b, 14.0);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        // NO baseline_verify here: the wizard's own phase 1 IS the first
        // run (everything lands in the manifest as `New`).
        let ext = MockExt::new();
        let ui = MockUi::new().with_phase2(true);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        // The offer promised the full volume…
        let offers: Vec<Phase2Offer> = ui
            .journal()
            .into_iter()
            .filter_map(|event| match event {
                MockEvent::ConfirmPhase2(offer) => Some(offer),
                _ => None,
            })
            .collect();
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].files, 2);
        assert_eq!(offers[0].bytes_to_write, 2048 + 1024);
        // …and the pass delivered: progress relayed, both files stamped,
        // the manifest carries the pass date.
        assert!(
            ui.count(|e| matches!(e, MockEvent::RefreshTick(_))) > 0,
            "the accepted offer must actually rewrite: {:?}",
            ui.says()
        );
        assert!(ui.said("обновлено 2 файлов"), "{:?}", ui.says());
        let state = crate::passes::latest_pass(dir.path(), crate::passes::PassPhase::Refresh)
            .expect("store readable")
            .expect("the rewrite pass is recorded");
        for rel in ["a.bin", "b.bin"] {
            assert_eq!(
                state.results.get(rel).map(String::as_str),
                Some("done"),
                "{rel} stamped done"
            );
        }
        let (header, _) =
            crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
        assert_eq!(
            header.last_refreshed.as_deref(),
            Some(state.pass.as_str()),
            "the rewrite stamped the pass date"
        );
    }

    /// Accepting phase 2 runs the SAME core refresh pass: files refreshed,
    /// manifest stamped, progress relayed. No unfinished pass → no
    /// continuation question.
    #[test]
    fn refresh_accept_runs_core_pass() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let a = write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        let b = write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        age_file(&a, 14.0);
        age_file(&b, 14.0);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);

        let ui = MockUi::new().with_phase2(true);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ChoosePass(_))),
            0,
            "no unfinished pass → no continuation question"
        );
        assert!(ui.said("Перезапись завершена"), "{:?}", ui.says());
        assert!(
            ui.count(|e| matches!(e, MockEvent::RefreshTick(_))) > 0,
            "refresh progress was relayed to the UI"
        );
        let (header, entries) =
            crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
        assert!(header.last_refreshed.is_some(), "stamped on success");
        assert_eq!(entries.len(), 2);
        assert!(
            crate::passes::store_exists(dir.path()),
            "the coverage record stays"
        );
        // The offer numbers come from the manifest join: both files are
        // 14 months old → 2048 + 1024 bytes, one full write pass.
        let offers: Vec<Phase2Offer> = ui
            .journal()
            .into_iter()
            .filter_map(|event| match event {
                MockEvent::ConfirmPhase2(offer) => Some(offer),
                _ => None,
            })
            .collect();
        assert_eq!(offers.len(), 1);
        assert_eq!(offers[0].files, 2);
        assert_eq!(offers[0].bytes_to_write, 2048 + 1024);
    }

    /// Seeds an interrupted refresh pass X in the store: `done` stamped for
    /// `stamped` files, the rest of the catalog unrecorded. Returns the date.
    fn seed_interrupted_refresh(root: &Path, stamped: &[&str]) -> String {
        let date = crate::passes::now_stamp();
        let store = crate::passes::PassStore::open(
            root,
            crate::passes::PassPhase::Refresh,
            &date,
            crate::passes::PassStart::Fresh,
        )
        .expect("seed store");
        for rel in stamped {
            store
                .record(rel, crate::passes::RESULT_DONE)
                .expect("record stamp");
        }
        date
    }

    /// An unfinished refresh pass (owner requirement 4) is offered BEFORE
    /// the standard phase-2 prompt; «Продолжить» processes only the files
    /// without a stamp of pass X, under the SAME date X — the manifest gets
    /// X as `last_refreshed`.
    #[test]
    fn unfinished_refresh_pass_offers_continue() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let a = write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        let b = write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        age_file(&a, 14.0);
        age_file(&b, 14.0);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);
        // An interrupted run: a.bin was rewritten, b.bin was not reached.
        let pass_x = seed_interrupted_refresh(dir.path(), &["a.bin"]);

        let ui = MockUi::new().with_pass(PassAnswer::Continue);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ChoosePass(_))),
            1,
            "exactly one continuation question: {:?}",
            ui.says()
        );
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_))),
            0,
            "the continuation prompt replaces the standard phase-2 consent"
        );
        assert!(ui.said("Найден незавершённый проход"), "{:?}", ui.says());
        // The date is HUMAN (local wall-clock + coarse age), not the raw
        // RFC3339 the store keeps: a pass seeded just now reads as fresh.
        assert!(
            ui.says()
                .iter()
                .any(|l| l.contains("Найден незавершённый проход от")
                    && (l.contains("меньше часа назад") || l.contains("ч. назад"))),
            "the offer line carries a human date: {:?}",
            ui.says()
        );
        assert!(
            !ui.says()
                .iter()
                .any(|l| l.contains("Найден незавершённый проход от") && l.contains("Z:")),
            "no raw RFC3339 in the wizard line: {:?}",
            ui.says()
        );
        assert!(ui.said("Продолжен проход от"), "{:?}", ui.says());
        assert!(ui.said("Перезапись завершена"));
        // The manifest stamp carries the SAME pass date X (owner requirement
        // 2: one date per pass).
        let (header, _) =
            crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
        assert_eq!(
            header.last_refreshed.as_deref(),
            Some(pass_x.as_str()),
            "the continued pass stamps its own date X"
        );
        // Only b.bin was pending; the store holds both files stamped of X.
        let state =
            crate::passes::pass_state(dir.path(), crate::passes::PassPhase::Refresh, &pass_x)
                .expect("read pass X");
        assert_eq!(state.results.get("a.bin").map(String::as_str), Some("done"));
        assert_eq!(state.results.get("b.bin").map(String::as_str), Some("done"));
    }

    /// Cancelling the continuation question declines the write (the manual
    /// `--continue` command is printed) and keeps exit 0 — the write never
    /// happens without an explicit pick (D1).
    #[test]
    fn cancelling_pass_choice_declines_with_command() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let a = write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        let b = write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        age_file(&a, 14.0);
        age_file(&b, 14.0);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);
        seed_interrupted_refresh(dir.path(), &["a.bin"]);

        let ui = MockUi::new().with_pass(PassAnswer::Cancel);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert_eq!(ui.count(|e| matches!(e, MockEvent::ChoosePass(_))), 1);
        assert!(ui.said("ничего не записываем"), "{:?}", ui.says());
        assert!(ui.said("--continue"), "{:?}", ui.says());
        let (header, _) =
            crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
        assert_eq!(header.last_refreshed, None, "nothing was rewritten");
    }

    /// Answering "заново" compacts pass X and starts a new pass with a new
    /// date: both files are rewritten, the manifest carries the NEW date.
    #[test]
    fn pass_fresh_answer_starts_over() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let a = write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        let b = write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        age_file(&a, 14.0);
        age_file(&b, 14.0);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);
        let pass_x = seed_interrupted_refresh(dir.path(), &["a.bin"]);

        let ui = MockUi::new().with_pass(PassAnswer::Fresh);
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());
        assert_eq!(ui.count(|e| matches!(e, MockEvent::ChoosePass(_))), 1);
        assert!(
            !ui.said("Продолжен проход от"),
            "a fresh pass is not a continuation: {:?}",
            ui.says()
        );
        assert!(ui.said("Перезапись завершена"));
        let (header, _) =
            crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
        let stamped = header.last_refreshed.expect("stamped on success");
        assert_ne!(stamped, pass_x, "the new pass runs under a new date");
        let state =
            crate::passes::pass_state(dir.path(), crate::passes::PassPhase::Refresh, &stamped)
                .expect("read the new pass");
        assert_eq!(state.results.len(), 2, "both files were redone");
    }

    /// Corruption found by the wizard's phase 1: verdict critical, exit 2,
    /// no phase-2 offer (the recommendation is restore-from-backup).
    #[test]
    fn corruption_maps_to_exit_two_without_phase2() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        let a = write_rel(dir.path(), "a.bin", &[0xA5; 2048]);
        write_rel(dir.path(), "b.bin", &[0x5A; 1024]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        baseline_verify(dir.path(), &ext, &probe);
        // Bit rot: same size, same mtime, different bytes (a mtime drift
        // would classify as Changed — bit rot keeps the manifest times).
        let mtime = {
            let (_, entries) =
                crate::manifest::read_manifest(&manifest_file(dir.path())).expect("manifest");
            entries
                .iter()
                .find(|entry| entry.path == "a.bin")
                .expect("a.bin entry")
                .mtime_unix_nanos
        };
        let mut bytes = vec![0xA5u8; 2048];
        bytes[7] ^= 0xFF;
        fs::write(&a, &bytes).expect("corrupt fixture");
        let secs = mtime.div_euclid(1_000_000_000) as u64;
        let subns = mtime.rem_euclid(1_000_000_000) as u32;
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&a)
            .expect("open for mtime");
        file.set_modified(UNIX_EPOCH + std::time::Duration::new(secs, subns))
            .expect("restore mtime");

        let ui = MockUi::new();
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::CorruptedFound);
        assert!(ui.said("КРИТИЧНО"), "{:?}", ui.says());
        assert!(ui.said("резервной копии"), "{:?}", ui.says());
        assert_eq!(
            ui.count(|e| matches!(e, MockEvent::ConfirmPhase2(_))),
            0,
            "restore-from-backup never offers refresh"
        );
        // The report keeps counters only (owner decision of 2026-12-04);
        // the corrupted path lives in the hashes sidecar.
        let reports = report_paths(out.path());
        assert_eq!(reports.len(), 2);
        let json_path = reports
            .iter()
            .find(|path| path.extension().is_some_and(|ext| ext == "json"))
            .expect("json report");
        let json_text = fs::read_to_string(json_path).expect("read json report");
        assert!(
            !json_text.contains("a.bin"),
            "per-file paths left the report: {json_text}"
        );
        let hashes_text = hashes_report_text(out.path());
        assert!(
            hashes_text.contains("a.bin\tcorrupted"),
            "the hashes sidecar documents the corruption: {hashes_text}"
        );
    }

    /// Owner decision of 2026-12-04: the verify counters speak human — zero
    /// categories stay out of the line ("целы: 0" read as "broken"), and
    /// corruption gets its own line only when it exists. The old "целы"
    /// wording must never come back.
    #[test]
    fn counters_line_drops_zero_categories_and_names_corruption_separately() {
        let stats = crate::verify::VerifyStats {
            total: 10,
            matched: 7,
            new: 3,
            changed: 0,
            corrupted: 2,
            locked: 0,
            skipped: 0,
            ..crate::verify::VerifyStats::default()
        };
        let verify_run = VerifyRun {
            root: PathBuf::from("E:\\"),
            identity: Some(identity()),
            fresh: false,
            foreign: false,
            result: VerifyResult {
                files: Vec::new(),
                stats,
                warnings: Vec::new(),
            },
            pass: None,
        };
        let input = VerdictInput {
            smart: None,
            verify: Some(verify_run.result.clone()),
            last_refresh_months_ago: None,
            files_in_baseline: Some(10),
            verify_pass: None,
            refresh_pass: None,
            root: Some("E:\\".to_owned()),
            thresholds: VerdictThresholds::default(),
        };
        let verdict = evaluate(&input);
        let ctx = UiCtx::new(PathBuf::from("out"));
        let lines = render_verdict(&verdict, None, &verify_run, None, "E:", &ctx);
        let counters = lines
            .iter()
            .find(|line| line.contains("Проверено файлов"))
            .expect("counters line present");
        assert_eq!(
            counters, "- Проверено файлов: 10; совпадают с базой: 7; новых: 3.",
            "zero categories stay out: {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| *line == "- Повреждено файлов: 2 (список в отчёте и в файле hashes)."),
            "corruption gets its own line: {lines:?}"
        );
        assert!(
            !lines.iter().any(|line| line.contains("целы")),
            "the old scary wording must not come back: {lines:?}"
        );
    }

    /// Owner decision of 2026-12-04: the SMART stage ends with a readable
    /// health summary. Facts appear only when present (no doubled spaces, no
    /// dangling punctuation), and missing media/reallocated counters count as
    /// zero — the same reading the verdict uses.
    #[test]
    fn smart_health_line_states_present_facts_only() {
        let full = SmartReport {
            device: "mock".to_owned(),
            passed: Some(true),
            model: Some("SAMSUNG MZNLH512HALU-00000".to_owned()),
            serial: None,
            temperature_c: Some(40),
            power_on_hours: Some(5403),
            media_errors: Some(0),
            reallocated: Some(0),
            udma_crc_errors: Some(0),
            available_spare_pct: None,
            capacity_bytes: Some(2_000_398_934_016),
        };
        assert_eq!(
            smart_health_line(&full),
            "SMART: здоровье OK - SAMSUNG MZNLH512HALU-00000, 40 C, \
             ошибок на носителе нет."
        );

        // Every optional fact absent: one clean sentence; `None` counters
        // count as zero.
        let bare = SmartReport {
            model: None,
            temperature_c: None,
            media_errors: None,
            reallocated: None,
            ..full.clone()
        };
        assert_eq!(
            smart_health_line(&bare),
            "SMART: здоровье OK - ошибок на носителе нет."
        );

        // A non-zero counter is named without dumping raw values.
        let errors = SmartReport {
            media_errors: Some(2),
            ..full.clone()
        };
        assert_eq!(
            smart_health_line(&errors),
            "SMART: здоровье OK - SAMSUNG MZNLH512HALU-00000, 40 C, \
             есть ошибки на носителе - подробности в отчёте."
        );

        // Failed and unconfirmed statuses keep their fixed one-liners.
        let failed = SmartReport {
            passed: Some(false),
            ..full.clone()
        };
        assert_eq!(
            smart_health_line(&failed),
            "SMART: здоровье ВНИМАНИЕ - диск сообщает о сбое, проверка данных \
             продолжается."
        );
        let unconfirmed = SmartReport {
            passed: None,
            ..full
        };
        assert_eq!(smart_health_line(&unconfirmed), SMART_PARTIAL_LINE);
    }

    /// SMART degradation is a warning, not a failure: the flow continues and
    /// the baseline is still created. Owner decision of 2026-12-04: the
    /// interactive output says exactly ONE plain line (the fixed
    /// [`SMART_UNAVAILABLE_LINE`]) — the chain's raw machine reasons never
    /// appear in it; they survive in the JSON report only.
    #[test]
    fn smart_degradation_is_a_warning_not_a_failure() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 128]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new();
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success);
        let says = ui.says();
        let degraded: Vec<&String> = says
            .iter()
            .filter(|line| line.contains(SMART_DEGRADED_PREFIX))
            .collect();
        assert_eq!(degraded.len(), 1, "exactly one line: {says:?}");
        assert_eq!(degraded[0], SMART_UNAVAILABLE_LINE);
        // The chain's raw reason stays out of the human output...
        assert!(
            !ui.said("no native SAT/ATA SMART provider"),
            "raw reason leaked: {:?}",
            ui.says()
        );
        assert!(
            !ui.said("Предупреждение:"),
            "no machine-warning lines at all: {:?}",
            ui.says()
        );
        // ...and rides in the JSON report (revision 4 wording: the warning
        // names both non-NVMe readers).
        let json_text = json_report_text(out.path());
        assert!(
            json_text.contains("no native SAT/ATA or SNT SMART provider"),
            "{json_text}"
        );
        assert!(manifest_file(dir.path()).is_file(), "verify still ran");
        assert!(
            ui.said("SMART недоступен"),
            "verdict notes the missing SMART"
        );
    }

    /// PARTIAL degradation (a report arrived, `passed == None`): exactly one
    /// plain line says the health status was not confirmed; the reader's raw
    /// notes (sense dumps, transport tags) stay out of the human output and
    /// ride in the JSON report only (owner decision of 2026-12-04, UX.md
    /// tone rules).
    #[test]
    fn smart_partial_degradation_is_one_plain_line() {
        /// Reader that answers with attributes but no confirmed health
        /// status, carrying raw machine notes (the USB-bridge reality).
        struct NativePartial;
        impl NativeSmart for NativePartial {
            fn nvme_health(&self, _: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Err(SgError::Other("mock: no nvme".to_owned()))
            }

            fn sat_smart(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Ok((
                    SmartReport {
                        device: device.to_owned(),
                        passed: None, // the bridge did not confirm the status
                        model: Some("Mock USB-SAT".to_owned()),
                        serial: None,
                        temperature_c: Some(31),
                        power_on_hours: Some(50),
                        media_errors: None,
                        reallocated: None,
                        udma_crc_errors: None,
                        available_spare_pct: None,
                        capacity_bytes: None,
                    },
                    vec![
                        "SMART RETURN STATUS was not confirmed by the device".to_owned(),
                        "[SPTD+RW+CDB16] data-in pass-through failed".to_owned(),
                    ],
                ))
            }

            fn snt_smart(&self, _: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Err(SgError::Other("mock: no snt".to_owned()))
            }
        }

        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 128]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new();
        let deps = WizardDeps {
            smart_native: Some(&NativePartial),
            ..deps(&probe, &ext)
        };
        let code = run(&deps, &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success);
        let says = ui.says();
        let lines: Vec<&String> = says
            .iter()
            .filter(|line| line.contains(SMART_PARTIAL_LINE))
            .collect();
        assert_eq!(lines.len(), 1, "exactly one line: {says:?}");
        // No raw notes, no "Предупреждение:" prefix, no unavailable line in
        // the human output.
        for raw in [
            "SMART RETURN STATUS",
            "SPTD+RW+CDB16",
            "Предупреждение:",
            SMART_DEGRADED_PREFIX,
        ] {
            assert!(
                !says.iter().any(|line| line.contains(raw)),
                "raw note leaked: {raw}: {says:?}"
            );
        }
        // The raw notes ride in the JSON report (machine document).
        let json_text = json_report_text(out.path());
        assert!(
            json_text.contains("SMART RETURN STATUS was not confirmed"),
            "{json_text}"
        );
        assert!(
            json_text.contains("data-in pass-through failed"),
            "{json_text}"
        );
    }

    /// A failed SMART status is a warning for the flow: the stage shows
    /// exactly ONE plain attention line, verify still runs and the baseline
    /// is created — the completed session maps to the contract's SMART-fail
    /// exit code 3 (UX.md §3), not to a successful run.
    #[test]
    fn smart_failed_status_shows_attention_and_checks_continue() {
        struct NativeFail;
        impl NativeSmart for NativeFail {
            fn nvme_health(&self, _: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Err(SgError::Other("mock: no nvme".to_owned()))
            }

            fn sat_smart(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Ok((
                    SmartReport {
                        device: device.to_owned(),
                        passed: Some(false),
                        model: Some("Mock Failing USB-SAT".to_owned()),
                        serial: None,
                        temperature_c: Some(35),
                        power_on_hours: Some(900),
                        media_errors: Some(7),
                        reallocated: Some(3),
                        udma_crc_errors: None,
                        available_spare_pct: None,
                        capacity_bytes: None,
                    },
                    vec!["mock raw failure note".to_owned()],
                ))
            }

            fn snt_smart(&self, _: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Err(SgError::Other("mock: no snt".to_owned()))
            }
        }

        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 128]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new();
        let deps = WizardDeps {
            smart_native: Some(&NativeFail),
            ..deps(&probe, &ext)
        };
        let code = run(&deps, &ctx(out.path(), None), &ui, true);
        assert_eq!(
            code,
            ExitCode::SmartFail,
            "UX.md §3: a failed SMART status maps to exit 3: {:?}",
            ui.says()
        );
        let says = ui.says();
        let attention: Vec<&String> = says
            .iter()
            .filter(|line| line.contains("здоровье ВНИМАНИЕ"))
            .collect();
        assert_eq!(attention.len(), 1, "exactly one line: {says:?}");
        assert_eq!(
            attention[0],
            "SMART: здоровье ВНИМАНИЕ - диск сообщает о сбое, проверка данных продолжается."
        );
        assert!(
            !ui.said(SMART_PARTIAL_LINE),
            "a failed status is not a partial report: {says:?}"
        );
        assert!(
            !ui.said("mock raw failure note"),
            "raw note must not reach the human output: {says:?}"
        );
        assert!(
            manifest_file(dir.path()).is_file(),
            "verify still ran and created the baseline"
        );
        assert!(ui.said("КРИТИЧНО"), "verdict is critical: {says:?}");
    }

    /// The wizard runs the SAME native selection as the subcommand: an offered
    /// NVMe-bus device with an attached native provider answers natively —
    /// no degradation line and no "SMART missing" verdict note. Full success
    /// (owner decision of 2026-12-04) shows ONE plain health summary AFTER
    /// the stage; the reader's raw non-fatal notes stay in the JSON report
    /// only.
    #[test]
    fn smart_native_nvme_answers_through_the_chain() {
        struct NativeOk;
        impl NativeSmart for NativeOk {
            fn nvme_health(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Ok((
                    SmartReport {
                        device: device.to_owned(),
                        passed: Some(true),
                        model: Some("Mock NVMe".to_owned()),
                        serial: None,
                        temperature_c: Some(30),
                        power_on_hours: Some(100),
                        media_errors: Some(0),
                        reallocated: None,
                        udma_crc_errors: None,
                        available_spare_pct: Some(100),
                        capacity_bytes: None,
                    },
                    vec!["mock raw non-fatal note".to_owned()],
                ))
            }

            fn sat_smart(&self, _: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Err(SgError::Other("mock: no sat".to_owned()))
            }

            fn snt_smart(&self, _: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Err(SgError::Other("mock: no snt".to_owned()))
            }
        }

        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 128]);
        // Same archive fixture, but on the NVMe bus so the chain may use the
        // native reader (bus info comes from the probe — D6-3).
        let probe = MockProbe {
            devices: vec![DeviceInfo {
                bus: BusKind::Nvme,
                ..archive_device(dir.path())
            }],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new();
        let deps = WizardDeps {
            smart_native: Some(&NativeOk),
            ..deps(&probe, &ext)
        };
        let code = run(&deps, &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success);
        let says = ui.says();
        let smart_lines: Vec<&String> = says
            .iter()
            .filter(|line| line.starts_with("SMART:"))
            .collect();
        assert_eq!(
            smart_lines.len(),
            1,
            "exactly one SMART summary line: {says:?}"
        );
        assert_eq!(
            smart_lines[0],
            "SMART: здоровье OK - Mock NVMe, 30 C, ошибок на носителе нет."
        );
        assert!(
            !ui.said(SMART_DEGRADED_PREFIX),
            "native NVMe must answer: {:?}",
            ui.says()
        );
        assert!(
            !ui.said(SMART_PARTIAL_LINE),
            "full success must not claim a partial report: {:?}",
            ui.says()
        );
        assert!(
            !ui.said("Предупреждение:"),
            "no machine-warning lines at all: {:?}",
            ui.says()
        );
        assert!(
            !ui.said("mock raw non-fatal note"),
            "raw note must not reach the human output: {:?}",
            ui.says()
        );
        // The summary is printed after the stage closed and before the next
        // stage starts: `▶ SMART ...`, `готово`, the health line.
        let journal = ui.journal();
        let stage_pos = journal
            .iter()
            .position(|event| matches!(event, MockEvent::Stage(label) if label == "SMART"))
            .expect("SMART stage announced");
        let done_pos = journal
            .iter()
            .enumerate()
            .skip(stage_pos + 1)
            .find(|(_, event)| matches!(event, MockEvent::StageDone))
            .map(|(index, _)| index)
            .expect("SMART stage closed");
        let health_pos = journal
            .iter()
            .position(|event| matches!(event, MockEvent::Say(line) if line.starts_with("SMART:")))
            .expect("SMART summary said");
        let next_stage_pos = journal
            .iter()
            .position(
                |event| matches!(event, MockEvent::Stage(label) if label == "Проверка данных"),
            )
            .expect("verify stage announced");
        assert!(
            stage_pos < done_pos && done_pos < health_pos && health_pos < next_stage_pos,
            "summary must follow the closed stage and precede the next stage: {journal:?}"
        );
        // The raw note survives in the JSON report.
        let json_text = json_report_text(out.path());
        assert!(json_text.contains("mock raw non-fatal note"), "{json_text}");
        assert!(
            !ui.said("SMART недоступен"),
            "verdict must not note missing SMART: {:?}",
            ui.says()
        );
    }

    /// Owner decision of 2026-12-04: no SMART query happens while the disk
    /// list is shown — the first and only query targets the CHOSEN disk,
    /// through the reader its bus selects. The archive fixture rides a USB
    /// bus, so `sat_smart` receives exactly one call and `nvme_health` none.
    #[test]
    fn smart_is_queried_once_after_the_disk_is_chosen() {
        /// Call-counting [`NativeSmart`] double (counters shared with the
        /// test through `Arc`).
        #[derive(Default)]
        struct CountingSmart {
            nvme_calls: AtomicUsize,
            sat_calls: AtomicUsize,
            sat_devices: Mutex<Vec<String>>,
        }

        impl NativeSmart for CountingSmart {
            fn nvme_health(&self, _device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                self.nvme_calls.fetch_add(1, Ordering::SeqCst);
                Err(SgError::Other(
                    "mock: a USB disk must not use NVMe".to_owned(),
                ))
            }

            fn sat_smart(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                self.sat_calls.fetch_add(1, Ordering::SeqCst);
                self.sat_devices
                    .lock()
                    .expect("sat devices")
                    .push(device.to_owned());
                Ok((
                    SmartReport {
                        device: device.to_owned(),
                        passed: Some(true),
                        model: Some("Mock USB-SAT".to_owned()),
                        serial: Some("MOCK0001".to_owned()),
                        temperature_c: Some(30),
                        power_on_hours: Some(10),
                        media_errors: Some(0),
                        reallocated: Some(0),
                        udma_crc_errors: Some(0),
                        available_spare_pct: None,
                        capacity_bytes: Some(2_000_398_934_016),
                    },
                    Vec::new(),
                ))
            }

            fn snt_smart(&self, _: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                // SAT answers first on a USB disk — SNT must never run.
                Err(SgError::Other("mock: no snt".to_owned()))
            }
        }

        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        write_rel(dir.path(), "a.bin", &[0xA5; 128]);
        let probe = MockProbe {
            devices: vec![archive_device(dir.path())],
            identity: identity(),
        };
        let ext = MockExt::new();
        let smart = Arc::new(CountingSmart::default());

        // Both counters at the exact moment the disk list is shown.
        let at_select = Arc::new(Mutex::new(None));
        let hook_at_select = Arc::clone(&at_select);
        let hook_smart = Arc::clone(&smart);
        let ui = MockUi::new().with_on_select(move || {
            *hook_at_select.lock().expect("snapshot") = Some((
                hook_smart.nvme_calls.load(Ordering::SeqCst),
                hook_smart.sat_calls.load(Ordering::SeqCst),
            ));
        });
        let deps = WizardDeps {
            smart_native: Some(smart.as_ref()),
            ..deps(&probe, &ext)
        };
        let code = run(&deps, &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::Success, "says: {:?}", ui.says());

        assert_eq!(
            *at_select.lock().expect("snapshot"),
            Some((0, 0)),
            "no SMART call while the disk list is shown"
        );
        assert_eq!(
            smart.sat_calls.load(Ordering::SeqCst),
            1,
            "the chosen USB disk is queried exactly once"
        );
        assert_eq!(
            smart.nvme_calls.load(Ordering::SeqCst),
            0,
            "a non-NVMe bus never reaches the NVMe reader"
        );
        let sat_devices = smart.sat_devices.lock().expect("sat devices").clone();
        assert_eq!(
            sat_devices,
            vec!["mock-archive".to_owned()],
            "the query targets the chosen device"
        );
    }

    /// The failed verify (missing root here) yields a message plus the
    /// operation's exit code — the wizard does not panic.
    #[test]
    fn verify_failure_is_reported_not_panicking() {
        let dir = TempDir::new().expect("tempdir");
        let out = TempDir::new().expect("out");
        // A device whose volume path does not exist.
        let missing = dir.path().join("gone");
        let probe = MockProbe {
            devices: vec![archive_device(&missing)],
            identity: identity(),
        };
        let ext = MockExt::new();
        let ui = MockUi::new();
        let code = run(&deps(&probe, &ext), &ctx(out.path(), None), &ui, true);
        assert_eq!(code, ExitCode::ExecutionError);
        assert!(ui.said("Проверка не удалась"), "{:?}", ui.says());
        assert_eq!(report_paths(out.path()).len(), 0);
    }

    /// Sanity: the mock medium really serves what verify hashed, so the
    /// refresh re-verify passes (the accept-test above depends on it).
    #[test]
    fn mock_medium_seeds_from_real_files() {
        let dir = TempDir::new().expect("tempdir");
        let path = write_rel(dir.path(), "x.bin", &[1, 2, 3]);
        let ext = MockExt::new();
        let file = ext.open_direct(&path, true).expect("open");
        let mut buf = AlignedBuf::new(512, 512).expect("buf");
        let n = ext.direct_read(&file, 0, &mut buf).expect("read");
        assert_eq!(n, 3);
        assert_eq!(&buf[..3], &[1, 2, 3]);
        let outcomes = [FileOutcome::Refreshed { bytes_written: 3 }];
        assert_eq!(outcomes[0].bytes_written(), 3);
        ext.direct_write(&file, 0, &buf).expect("write");
        assert_eq!(ext.on_medium(&path)[..3], [1, 2, 3]);
        drop(file);
    }

    // -- wizard progress status lines (owner finding of 2026-12-04) ---------

    /// The status line carries the same shape as the subcommands' non-TTY
    /// human lines: files, the DATA byte pair («данных:» — owner finding of
    /// 2026-12-04), compact rate, ETA.
    #[test]
    fn pass_status_line_matches_subcommand_format() {
        let line = pass_status_line(
            "verify",
            12345,
            814_677,
            45_200_000_000,
            156_300_000_000,
            4.1e8,
        );
        assert_eq!(
            line,
            "verify: 12345/814677 files | данных: 45.2/156.3 GB | 410 MB/s | ETA 4 min"
        );
    }

    /// The refresh pass uses the "refresh" prefix with bytes_written as the
    /// progress value — otherwise identical (the written bytes are file
    /// data too, so the «данных:» label stays).
    #[test]
    fn pass_status_line_refresh_prefix() {
        let line = pass_status_line("refresh", 1, 4, 300_000, 1_000_000, 1.0e5);
        assert_eq!(
            line,
            "refresh: 1/4 files | данных: 0.3/1.0 MB | 100 kB/s | ETA 7 sec"
        );
    }

    /// The scan phase draws its own state into the same line: found files
    /// only — totals are unknown during the walk, no rate, no ETA.
    #[test]
    fn scan_status_line_shows_the_found_counter() {
        assert_eq!(scan_status_line(0), "скан дерева: 0 файлов");
        assert_eq!(scan_status_line(572_541), "скан дерева: 572541 файлов");
    }

    /// The single-line rewrite sequence: CR + content + spaces over the
    /// stale tail of a previous longer line; no padding when the new line
    /// is longer or equal. Cyrillic counts as one column per char (the
    /// wizard lines are ASCII+Cyrillic only).
    #[test]
    fn rewrite_sequence_pads_over_the_stale_tail() {
        assert_eq!(rewrite_sequence("abc", 5), "\rabc  ");
        assert_eq!(rewrite_sequence("abc", 3), "\rabc");
        assert_eq!(rewrite_sequence("abcdef", 3), "\rabcdef");
        assert_eq!(rewrite_sequence("", 2), "\r  ");
        assert_eq!(
            rewrite_sequence("скан дерева: 12 файлов", 40)
                .chars()
                .count(),
            1 + 22 + 18
        );
        // No ANSI escapes anywhere in the sequence (legacy conhost).
        let seq = rewrite_sequence("verify: 1/2 files | данных: 0.0/1.0 GB", 50);
        assert!(!seq.contains('\x1b'), "{seq:?}");
    }

    /// The two figures the owner saw as a contradiction are now labelled:
    /// the estimate names the volume-occupied basis, the progress line
    /// names the data basis.
    #[test]
    fn honest_size_labels_estimate_vs_progress() {
        let choice = DiskChoice {
            info: archive_device(Path::new("X:\\")),
            system: false,
            volume_path: Some(PathBuf::from("X:\\")),
        };
        // The owner's live numbers: 168 GB occupied on the volume, 150.6 GB
        // of file data to hash (MFT/service space explains the difference).
        let estimate = phase1_estimate(&choice, Some(168_000_000_000), None);
        let est_line = estimate_line(&estimate);
        assert!(est_line.contains("занято на томе 168 GB"), "{est_line}");
        let progress = pass_status_line("verify", 1, 2, 0, 150_600_000_000, 0.0);
        assert!(progress.contains("данных: 0.0/150.6 GB"), "{progress}");
        // The two lines must never show the same unlabelled figure twice.
        assert!(!progress.contains("занято"), "{progress}");
        assert!(!est_line.contains("данных"), "{est_line}");
    }

    /// A near-zero measured rate suppresses the ETA ("ETA ?") instead of
    /// extrapolating an absurd duration — same guard as the subcommands.
    #[test]
    fn pass_status_line_unmeasured_rate_hides_eta() {
        let line = pass_status_line("verify", 0, 10, 0, 1_000_000_000, 0.0);
        assert!(line.ends_with(" | ETA ?"), "{line}");
    }

    /// Throttle: the first call fires, calls within the interval are
    /// suppressed, the next line fires only after a full interval, and
    /// reset() rearms immediately (a new stage reports at once).
    #[test]
    fn status_throttle_cadence() {
        let interval = Duration::from_secs(5);
        let t0 = Instant::now();
        let mut throttle = StatusThrottle::new();

        assert!(throttle.allow(t0, interval), "first line must print");
        assert!(!throttle.allow(t0 + Duration::from_secs(1), interval));
        // Exactly one full interval has elapsed: allowed again (>=).
        assert!(throttle.allow(t0 + interval, interval));
        assert!(!throttle.allow(t0 + interval + Duration::from_secs(4), interval));
        assert!(throttle.allow(t0 + interval * 2, interval));

        throttle.reset();
        assert!(throttle.allow(t0 + interval * 2, interval));
    }
}
