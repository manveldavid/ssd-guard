//! Platform-independent SMART self-test orchestration (PLAN.md step 21,
//! pattern of [`crate::raw`]): start an ATA off-line self-test through the
//! platform [`NativeSelftest`] transport (sg-win SAT pass-through), poll the
//! self-test log until the fresh record leaves the "in progress" state, and
//! map the final status to the stable exit codes (UX.md §3, no new codes).
//!
//! Algorithm ([`run_selftest`]):
//! 1. Snapshot the self-test log BEFORE the start: a fresh record already in
//!    progress means another test is running — an error, exit 1 (fatal).
//! 2. Execute off-line (`EXECUTE OFF-LINE IMMEDIATE`, short/extended
//!    non-captive form): a transport failure is fatal — exit 4 when the
//!    handle needs elevation, exit 5 otherwise (the reason rides in
//!    `warnings`).
//! 3. Poll the log every [`DEFAULT_POLL_INTERVAL`] (15 s) until the timeout
//!    (short 10 min / extended 6 h): log changed AND the fresh record has a
//!    final status → the outcome (completed → 0, failed → 3, aborted → 1);
//!    the log unchanged until the timeout → [`SelftestStatus::Unconfirmed`]
//!    (exit 5, result present — the test may still be running on the drive).
//!
//! The ATA sector layout is parsed here ([`parse_self_test_log`]); the ATA
//! transport specifics (CDBs, pass-through matrix) live behind the trait in
//! sg-win, so this module stays free of `#[cfg(target_os)]`.

use std::time::{Duration, Instant};

use serde::{Serialize, Serializer};

use crate::contract::ExitCode;
use crate::error::SgError;

/// Test duration level for the `selftest` subcommand (UX.md: `--level
/// short|long`). The CLI name of the extended level stays `long` (the
/// machine contract keeps the smartctl-era wording).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelftestLevel {
    /// Short off-line self-test (minutes).
    Short,
    /// Extended off-line self-test (can take hours).
    Extended,
}

impl SelftestLevel {
    /// ATA SMART EXECUTE OFF-LINE IMMEDIATE subcommand: short → 0x01,
    /// extended → 0x02 (the captive forms 0x81/0x82 are never used — the
    /// drive is unreachable for the whole captive test, PLAN.md step 21).
    pub fn subcommand(self) -> u8 {
        match self {
            SelftestLevel::Short => 0x01,
            SelftestLevel::Extended => 0x02,
        }
    }

    /// The `level` value of the machine result schema (`"short" | "long"`).
    pub fn json_name(self) -> &'static str {
        match self {
            SelftestLevel::Short => "short",
            SelftestLevel::Extended => "long",
        }
    }

    /// Human-facing name for the summary output.
    pub fn display_name(self) -> &'static str {
        match self {
            SelftestLevel::Short => "short",
            SelftestLevel::Extended => "extended",
        }
    }
}

impl Serialize for SelftestLevel {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(self.json_name())
    }
}

/// Status nibble (bits 7:4 of descriptor byte 1) of one self-test log entry
/// (ATA-8 self-test log, PLAN.md step 21).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelfTestEntryStatus {
    /// 0x0 — the test completed without error.
    Completed,
    /// 0x1 — aborted by a host command (the test did not finish: an
    /// execution error, exit 1).
    Aborted,
    /// 0x2 — interrupted by a host reset (same handling as the host abort).
    Interrupted,
    /// 0x3..=0x8 — the self-test reached a final failure status (exit 3);
    /// 0x5/0x6/0x7 additionally name electrical/servo/read in the failure
    /// reason, see [`SelfTestFailureReason::from_status_nibble`].
    Failed,
    /// 0xF — the test is running right now.
    InProgress,
    /// An all-zero descriptor slot: unused, skipped by the parser (never
    /// produced by [`SelfTestEntryStatus::from_nibble`]).
    Empty,
    /// A reserved nibble (0x9..=0xE) — never interpreted as a verdict.
    Unknown(u8),
}

impl SelfTestEntryStatus {
    /// True for the 0xF nibble: the entry describes a running test.
    pub fn is_in_progress(self) -> bool {
        matches!(self, SelfTestEntryStatus::InProgress)
    }

    /// Parses the status nibble (bits 7:4 of descriptor byte 1) per the
    /// ATA-8 status table: 0x0 completed, 0x1 aborted by host, 0x2
    /// interrupted by host reset, 0x3-0x8 failed, 0xF in progress.
    pub fn from_nibble(nibble: u8) -> Self {
        match nibble {
            0x0 => SelfTestEntryStatus::Completed,
            0x1 => SelfTestEntryStatus::Aborted,
            0x2 => SelfTestEntryStatus::Interrupted,
            0x3..=0x8 => SelfTestEntryStatus::Failed,
            0xF => SelfTestEntryStatus::InProgress,
            other => SelfTestEntryStatus::Unknown(other),
        }
    }
}

/// Failure reason of one self-test log entry, derived from the status nibble
/// (bits 7:4 of descriptor byte 1) — the low nibble is the remaining percent,
/// not a failure reason. Serialized into the `failure_detail` result field
/// (lowercase names; every other status nibble degrades to `unknown` — the
/// schema has no other placeholder).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SelfTestFailureReason {
    /// No specific reason recorded (or the status nibble does not name one).
    Unknown,
    /// 0x5 — electrical failure.
    Electrical,
    /// 0x6 — servo (mechanical) failure.
    Servo,
    /// 0x7 — read failure.
    Read,
    /// Kept for machine-schema compatibility only: ATA has no "verification"
    /// failure (status 0x4 is a completed test with an unknown failure), so
    /// the parser never produces this variant.
    Verification,
}

impl SelfTestFailureReason {
    /// Parses the failure reason from the status nibble (bits 7:4 of
    /// descriptor byte 1): 0x5 electrical, 0x6 servo, 0x7 read; every other
    /// status degrades to [`SelfTestFailureReason::Unknown`].
    pub fn from_status_nibble(nibble: u8) -> Self {
        match nibble {
            0x5 => SelfTestFailureReason::Electrical,
            0x6 => SelfTestFailureReason::Servo,
            0x7 => SelfTestFailureReason::Read,
            _ => SelfTestFailureReason::Unknown,
        }
    }

    /// The serialized form (same value the `failure_detail` field carries).
    pub fn json_name(self) -> &'static str {
        match self {
            SelfTestFailureReason::Unknown => "unknown",
            SelfTestFailureReason::Electrical => "electrical",
            SelfTestFailureReason::Servo => "servo",
            SelfTestFailureReason::Read => "read",
            SelfTestFailureReason::Verification => "verification",
        }
    }
}

/// One parsed self-test log entry (ATA-8 layout: one 24-byte descriptor,
/// exposed in the newest-first log order).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelfTestLogEntry {
    /// 1-based ordinal in the newest-first list (1 = the newest test);
    /// empty descriptor slots between entries do not count.
    pub index: u8,
    /// Status nibble (bits 7:4 of descriptor byte 1).
    pub status: SelfTestEntryStatus,
    /// Failure reason derived from the status nibble (0x5 electrical,
    /// 0x6 servo, 0x7 read, otherwise unknown).
    pub failure: SelfTestFailureReason,
    /// Timestamp: power-on hours when the entry was written (descriptor bytes
    /// 2-3, u16 LE).
    pub power_on_hours: Option<u16>,
    /// LBA of the first error (descriptor bytes 5-8, u32 LE); `None` when the
    /// slot carries 0xFFFFFFFF (no error address recorded).
    pub first_error_lba: Option<u64>,
}

/// Length of the self-test log sector (SMART READ LOG, log address 0x06 —
/// exactly one 512-byte sector).
pub const SELF_TEST_LOG_LEN: usize = 512;

/// Descriptor slots in the self-test log (ATA-8: 21 entries of 24 bytes).
const SELF_TEST_LOG_DESCRIPTORS: usize = 21;

/// Length of one self-test log descriptor.
const SELF_TEST_LOG_DESCRIPTOR_LEN: usize = 24;

/// Byte offset of the first descriptor (after the 2-byte log revision).
const SELF_TEST_LOG_DESCRIPTOR_BASE: usize = 2;

/// Byte offset of `mostrecenttest`: the 1-based slot of the newest entry
/// (0 = the log is empty).
const SELF_TEST_LOG_MOST_RECENT: usize = 508;

/// Failure-LBA sentinel: "no error address recorded".
const SELF_TEST_LOG_LBA_NONE: u32 = 0xFFFF_FFFF;

/// Parses the 512-byte self-test log sector (ATA-8/ACS, SMART READ LOG
/// address 0x06):
///
/// - bytes 0-1: log revision (u16 LE);
/// - bytes 2-505: 21 descriptors of 24 bytes (slot `n` at `2 + n * 24`);
/// - bytes 506-507: vendor-specific;
/// - byte 508: `mostrecenttest` — the 1-based slot of the newest entry
///   (0 = the log is empty);
/// - bytes 509-510: reserved; byte 511: checksum (not verified).
///
/// A descriptor: byte 0 self-test type (low 7 bits: 0x00 offline, 0x01 short,
/// 0x02 extended, 0x03 conveyance, 0x04 selective, 0x7F abort, 0x81-0x84
/// captive), byte 1 status (bits 7:4) and remaining percent (bits 3:0),
/// bytes 2-3 timestamp / power-on hours (u16 LE), byte 4 failure checkpoint,
/// bytes 5-8 LBA of the first failure (u32 LE, 0xFFFFFFFF = none), bytes
/// 9-23 vendor-specific.
///
/// Entries come back newest-first: slot `(mostrecenttest - 1 - k) mod 21`
/// for `k = 0..21`. All-zero descriptors are empty slots and are skipped;
/// `mostrecenttest == 0` means the log is empty and the descriptors are not
/// scanned. `None` when the sector is shorter than 512 bytes.
pub fn parse_self_test_log(sector: &[u8]) -> Option<Vec<SelfTestLogEntry>> {
    if sector.len() < SELF_TEST_LOG_LEN {
        return None;
    }
    let most_recent = sector[SELF_TEST_LOG_MOST_RECENT];
    if most_recent == 0 {
        return Some(Vec::new()); // log empty: descriptors are not meaningful
    }
    let newest_slot = usize::from((most_recent - 1) % SELF_TEST_LOG_DESCRIPTORS as u8);
    let mut entries = Vec::new();
    for k in 0..SELF_TEST_LOG_DESCRIPTORS {
        let slot = (newest_slot + SELF_TEST_LOG_DESCRIPTORS - k) % SELF_TEST_LOG_DESCRIPTORS;
        let base = SELF_TEST_LOG_DESCRIPTOR_BASE + slot * SELF_TEST_LOG_DESCRIPTOR_LEN;
        let descriptor = &sector[base..base + SELF_TEST_LOG_DESCRIPTOR_LEN];
        if descriptor.iter().all(|&byte| byte == 0) {
            continue; // empty slot
        }
        let status_nibble = descriptor[1] >> 4;
        entries.push(SelfTestLogEntry {
            index: (entries.len() + 1) as u8,
            status: SelfTestEntryStatus::from_nibble(status_nibble),
            failure: SelfTestFailureReason::from_status_nibble(status_nibble),
            power_on_hours: Some(u16::from_le_bytes([descriptor[2], descriptor[3]])),
            first_error_lba: {
                let lba = u32::from_le_bytes([
                    descriptor[5],
                    descriptor[6],
                    descriptor[7],
                    descriptor[8],
                ]);
                (lba != SELF_TEST_LOG_LBA_NONE).then_some(u64::from(lba))
            },
        });
    }
    Some(entries)
}

/// The newest log entry (`None` for an empty log) — the one the orchestration
/// watches. The parser returns the entries newest-first, so this is ordinal 1.
pub fn newest_entry(entries: &[SelfTestLogEntry]) -> Option<&SelfTestLogEntry> {
    entries.first()
}

/// Platform-native self-test transport (PLAN.md step 21): implemented by
/// sg-win over the SAT pass-through matrix and attached in main.rs, so
/// sg-core stays free of platform code. Every failure is a `Result::Err` —
/// the orchestration maps it to the contract exit codes.
pub trait NativeSelftest {
    /// Starts a self-test: ATA SMART EXECUTE OFF-LINE IMMEDIATE with the
    /// given subcommand ([`SelftestLevel::subcommand`]). Returns transport
    /// diagnostics (the winning variant and earlier failures) that ride in
    /// the warnings.
    fn execute_offline(&self, device: &str, subcommand: u8) -> Result<Vec<String>, SgError>;

    /// Reads the raw 512-byte self-test log sector (ATA SMART READ LOG
    /// SECTOR, log address 0x06) plus transport diagnostics.
    fn read_self_test_log(&self, device: &str) -> Result<(Vec<u8>, Vec<String>), SgError>;
}

/// Final status of a self-test attempt — the `status` value of the machine
/// result schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SelftestStatus {
    /// Completed without error (exit 0).
    Completed,
    /// The self-test failed (exit 3).
    Failed,
    /// Aborted by the host or interrupted by a host reset — the test did not
    /// finish (exit 1).
    Aborted,
    /// The log never changed within the timeout: the result is not
    /// confirmed, the test may still be running (exit 5).
    Unconfirmed,
}

/// Result payload of a self-test attempt. The JSON form is the `selftest`
/// result schema (UX.md machine contract) and is pinned by the golden test
/// below; absent fields serialize as `null`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SelftestOutcome {
    /// Device string the test ran on (`\\.\PhysicalDriveN`).
    pub device: String,
    /// Duration level (`"short" | "long"`).
    pub level: SelftestLevel,
    /// Final status of the attempt.
    pub status: SelftestStatus,
    /// Power-on hours of the fresh log entry (when the drive wrote it).
    pub power_on_hours: Option<u16>,
    /// LBA of the first error (failed runs).
    pub first_error_lba: Option<u64>,
    /// Failure reason of a failed run (`electrical | servo | read |
    /// verification | unknown`; `verification` is kept for schema
    /// compatibility but ATA never produces it).
    pub failure_detail: Option<SelfTestFailureReason>,
    /// Wall time from the start command to the confirmed outcome (or the
    /// timeout, for unconfirmed).
    pub elapsed_secs: f64,
}

/// Maps an outcome to the subcommand exit code (UX.md §3 / PLAN.md step 21):
/// completed → 0, failed → 3, aborted → 1, unconfirmed → 5.
pub fn exit_code_for_outcome(outcome: &SelftestOutcome) -> ExitCode {
    match outcome.status {
        SelftestStatus::Completed => ExitCode::Success,
        SelftestStatus::Failed => ExitCode::SmartFail,
        SelftestStatus::Aborted => ExitCode::ExecutionError,
        SelftestStatus::Unconfirmed => ExitCode::SmartUnavailable,
    }
}

/// Whole-failure of a self-test attempt (fatal paths — exit via
/// `error.exit_code()`, the reason rides in `warnings`): already-in-progress
/// (exit 1), transport (exit 5), elevation (exit 4).
#[derive(Debug)]
pub struct SelftestFailure {
    pub error: SgError,
    pub warnings: Vec<String>,
}

/// Delay between log polls (PLAN.md step 21: 15 s).
pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);

/// Timeout of the short self-test (10 minutes).
pub const SHORT_TIMEOUT: Duration = Duration::from_secs(10 * 60);

/// Timeout of the extended self-test (6 hours).
pub const EXTENDED_TIMEOUT: Duration = Duration::from_secs(6 * 60 * 60);

/// Polling timeout by level (PLAN.md step 21: short 10 min, extended 6 h).
pub fn default_timeout(level: SelftestLevel) -> Duration {
    match level {
        SelftestLevel::Short => SHORT_TIMEOUT,
        SelftestLevel::Extended => EXTENDED_TIMEOUT,
    }
}

/// Fatal transport failure: elevation keeps its own exit code (4); every
/// other transport problem degrades to [`SgError::SmartUnavailable`] (exit 5)
/// with the reason in the warnings (the bare-envelope convention).
fn transport_failure(err: SgError, stage: &str, mut warnings: Vec<String>) -> SelftestFailure {
    warnings.push(format!("self-test {stage} failed: {err}"));
    let error = match err {
        SgError::ElevationRequired => SgError::ElevationRequired,
        _ => SgError::SmartUnavailable,
    };
    SelftestFailure { error, warnings }
}

/// Runs the whole self-test on `device` (PLAN.md step 21 algorithm, see the
/// module docs): snapshot → execute → poll → outcome. `Ok` always carries an
/// outcome (completed/failed/aborted/unconfirmed); `Err` marks a fatal path
/// (already in progress, transport) with the degradation error plus every
/// reason collected.
pub fn run_selftest(
    device: &str,
    level: SelftestLevel,
    native: &dyn NativeSelftest,
    poll_interval: Duration,
    timeout: Duration,
) -> Result<(SelftestOutcome, Vec<String>), SelftestFailure> {
    let mut warnings = Vec::new();

    // (а) Log snapshot before the start: a fresh in-progress record means
    // another test is already running — fatal (exit 1), nothing started.
    let (before_sector, notes) = match native.read_self_test_log(device) {
        Ok((sector, notes)) => (sector, notes),
        Err(err) => {
            return Err(transport_failure(
                err,
                "before-start log snapshot",
                warnings,
            ))
        }
    };
    warnings.extend(notes);
    let before = match parse_self_test_log(&before_sector) {
        Some(entries) => entries,
        None => {
            return Err(transport_failure(
                SgError::Other(format!("{device}: the self-test log sector did not parse")),
                "before-start log snapshot",
                warnings,
            ));
        }
    };
    if let Some(entry) = newest_entry(&before) {
        if entry.status.is_in_progress() {
            return Err(SelftestFailure {
                error: SgError::Other(format!(
                    "a self-test is already in progress on {device} (log entry #{}, \
                     power-on hour {}); wait for it to finish before starting another one",
                    entry.index,
                    entry.power_on_hours.unwrap_or(0)
                )),
                warnings,
            });
        }
    }

    // (б) Execute off-line: the drive accepts the command and runs the test
    // in the background (off-line form — the host stays usable).
    let started = Instant::now();
    match native.execute_offline(device, level.subcommand()) {
        Ok(notes) => warnings.extend(notes),
        Err(err) => return Err(transport_failure(err, "execute off-line", warnings)),
    }

    // (в) Poll the log until the fresh record leaves "in progress" (or the
    // timeout expires → Unconfirmed).
    loop {
        let elapsed = started.elapsed();
        if elapsed >= timeout {
            warnings.push(format!(
                "the self-test did not finish within {} s; the test may still be running \
                 on the drive — check the self-test log later with a repeated selftest call",
                timeout.as_secs()
            ));
            let outcome = SelftestOutcome {
                device: device.to_owned(),
                level,
                status: SelftestStatus::Unconfirmed,
                power_on_hours: None,
                first_error_lba: None,
                failure_detail: None,
                elapsed_secs: timeout.as_secs_f64(),
            };
            return Ok((outcome, warnings));
        }
        std::thread::sleep(poll_interval.min(timeout - elapsed));

        let sector = match native.read_self_test_log(device) {
            Ok((sector, notes)) => {
                warnings.extend(notes);
                sector
            }
            // A failed poll is not fatal: warn and keep waiting until the
            // timeout (a transient CHECK CONDITION must not abort the run).
            Err(err) => {
                warnings.push(format!("self-test log poll failed (will retry): {err}"));
                continue;
            }
        };
        if sector == before_sector {
            continue; // log unchanged: the test is running or not yet reflected
        }
        let Some(entries) = parse_self_test_log(&sector) else {
            warnings.push(
                "self-test log poll returned a sector that does not parse; will retry".to_owned(),
            );
            continue;
        };
        let Some(newest) = newest_entry(&entries) else {
            continue; // changed but still without entries — keep waiting
        };
        if newest.status.is_in_progress() {
            continue;
        }
        let elapsed_secs = started.elapsed().as_secs_f64();
        let outcome = |status: SelftestStatus,
                       power_on_hours: Option<u16>,
                       first_error_lba: Option<u64>,
                       failure_detail: Option<SelfTestFailureReason>|
         -> SelftestOutcome {
            SelftestOutcome {
                device: device.to_owned(),
                level,
                status,
                power_on_hours,
                first_error_lba,
                failure_detail,
                elapsed_secs,
            }
        };
        return match newest.status {
            SelfTestEntryStatus::Completed => Ok((
                outcome(SelftestStatus::Completed, newest.power_on_hours, None, None),
                warnings,
            )),
            SelfTestEntryStatus::Failed => Ok((
                outcome(
                    SelftestStatus::Failed,
                    newest.power_on_hours,
                    newest.first_error_lba,
                    Some(newest.failure),
                ),
                warnings,
            )),
            SelfTestEntryStatus::Aborted | SelfTestEntryStatus::Interrupted => Ok((
                outcome(
                    SelftestStatus::Aborted,
                    newest.power_on_hours,
                    newest.first_error_lba,
                    None,
                ),
                warnings,
            )),
            // Reserved status nibble — no verdict yet; keep polling until the
            // timeout decides (honest unconfirmed instead of a guess).
            _ => continue,
        };
    }
}

/// Human-readable summary (the `smart` summary style): factual lines, absent
/// fields not printed at all.
pub fn render_summary(outcome: &SelftestOutcome) -> String {
    let mut lines = vec![format!("Device: {}", outcome.device)];
    let status_line = match outcome.status {
        SelftestStatus::Completed => "COMPLETED (no errors)".to_owned(),
        SelftestStatus::Failed => "FAILED".to_owned(),
        SelftestStatus::Aborted => "ABORTED (did not finish)".to_owned(),
        SelftestStatus::Unconfirmed => "UNCONFIRMED (not finished within the timeout)".to_owned(),
    };
    lines.push(format!(
        "Self-test ({}): {status_line}",
        outcome.level.display_name()
    ));
    if let Some(hours) = outcome.power_on_hours {
        lines.push(format!("Power-on hours: {hours}"));
    }
    if let Some(lba) = outcome.first_error_lba {
        lines.push(format!("First error LBA: {lba}"));
    }
    if let Some(reason) = outcome.failure_detail {
        lines.push(format!("Failure detail: {}", reason.json_name()));
    }
    lines.push(format!("Elapsed: {:.1} s", outcome.elapsed_secs));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// Builds one 24-byte ATA self-test log descriptor: test type, status
    /// (bits 7:4) plus remaining percent (bits 3:0), power-on hours, failure
    /// checkpoint, 32-bit failure LBA, zeroed vendor-specific tail.
    fn descriptor(test_type: u8, status_byte: u8, poh: u16, lba: u32) -> [u8; 24] {
        let mut entry = [0u8; 24];
        entry[0] = test_type;
        entry[1] = status_byte;
        entry[2..4].copy_from_slice(&poh.to_le_bytes());
        entry[4] = 0; // failure checkpoint
        entry[5..9].copy_from_slice(&lba.to_le_bytes());
        entry
    }

    /// "No error address" sentinel of descriptor bytes 5-8.
    const NO_LBA: u32 = 0xFFFF_FFFF;

    /// Builds a 512-byte self-test log sector from newest-first descriptors.
    /// `most_recent` is the 1-based slot of the newest entry (0 = empty log);
    /// the newest descriptor lands in slot `(most_recent - 1) % 21`, older
    /// ones continue counter-clockwise.
    fn log_sector(most_recent: u8, entries: &[[u8; 24]]) -> Vec<u8> {
        assert!(entries.len() <= 21, "the log holds at most 21 descriptors");
        let mut sector = vec![0u8; SELF_TEST_LOG_LEN];
        sector[0..2].copy_from_slice(&1u16.to_le_bytes()); // revision
        sector[508] = most_recent;
        if most_recent == 0 {
            assert!(entries.is_empty(), "an empty log has no descriptors");
            return sector;
        }
        let newest_slot = usize::from((most_recent - 1) % 21);
        for (k, entry) in entries.iter().enumerate() {
            let slot = (newest_slot + 21 - k) % 21;
            let base = 2 + slot * 24;
            sector[base..base + 24].copy_from_slice(entry);
        }
        sector
    }

    #[test]
    fn level_subcommands_and_json_names() {
        // PLAN.md step 21: short → 0x01, extended → 0x02; the machine schema
        // keeps the CLI naming ("long").
        assert_eq!(SelftestLevel::Short.subcommand(), 0x01);
        assert_eq!(SelftestLevel::Extended.subcommand(), 0x02);
        assert_eq!(SelftestLevel::Short.json_name(), "short");
        assert_eq!(SelftestLevel::Extended.json_name(), "long");
        assert_eq!(
            serde_json::to_string(&SelftestLevel::Short).unwrap(),
            "\"short\""
        );
        assert_eq!(
            serde_json::to_string(&SelftestLevel::Extended).unwrap(),
            "\"long\""
        );
        // The never-used captive forms are not representable.
        assert_ne!(SelftestLevel::Short.subcommand(), 0x81);
    }

    #[test]
    fn parser_reads_statuses_and_fields_newest_first() {
        let sector = log_sector(
            6,
            &[
                descriptor(0x01, 0x00, 5399, NO_LBA),      // completed, no LBA
                descriptor(0x02, 0x70, 5380, 123_456_789), // failed, read
                descriptor(0x01, 0x50, 5370, NO_LBA),      // failed, electrical
                descriptor(0x01, 0xF5, 5360, NO_LBA),      // running, 5 % left
                descriptor(0x01, 0x10, 5300, NO_LBA),      // aborted by host
                descriptor(0x01, 0x20, 5200, 42),          // interrupted by reset
            ],
        );
        let entries = parse_self_test_log(&sector).expect("sector parses");
        assert_eq!(entries.len(), 6, "all six descriptors are present");
        assert_eq!(
            entries.iter().map(|e| e.index).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6],
            "index is the 1-based newest-first ordinal"
        );

        assert_eq!(entries[0].status, SelfTestEntryStatus::Completed);
        assert_eq!(entries[0].failure, SelfTestFailureReason::Unknown);
        assert_eq!(entries[0].power_on_hours, Some(5399));
        assert_eq!(entries[0].first_error_lba, None);

        assert_eq!(entries[1].status, SelfTestEntryStatus::Failed);
        assert_eq!(entries[1].failure, SelfTestFailureReason::Read);
        assert_eq!(entries[1].power_on_hours, Some(5380));
        assert_eq!(entries[1].first_error_lba, Some(123_456_789));

        assert_eq!(entries[2].status, SelfTestEntryStatus::Failed);
        assert_eq!(entries[2].failure, SelfTestFailureReason::Electrical);
        assert_eq!(entries[2].first_error_lba, None);

        assert_eq!(entries[3].status, SelfTestEntryStatus::InProgress);
        assert!(entries[3].status.is_in_progress());

        assert_eq!(entries[4].status, SelfTestEntryStatus::Aborted);
        assert_eq!(entries[5].status, SelfTestEntryStatus::Interrupted);
        assert_eq!(entries[5].first_error_lba, Some(42));

        assert_eq!(newest_entry(&entries).map(|e| e.index), Some(1));
        assert_eq!(
            newest_entry(&entries).map(|e| e.power_on_hours),
            Some(Some(5399))
        );
    }

    #[test]
    fn status_nibbles_follow_the_ata_table() {
        // ATA-8 status (bits 7:4): 0x0 completed, 0x1 aborted by host, 0x2
        // interrupted by host reset, 0x3-0x8 final failure, 0xF running.
        assert_eq!(
            SelfTestEntryStatus::from_nibble(0x0),
            SelfTestEntryStatus::Completed
        );
        assert_eq!(
            SelfTestEntryStatus::from_nibble(0x1),
            SelfTestEntryStatus::Aborted
        );
        assert_eq!(
            SelfTestEntryStatus::from_nibble(0x2),
            SelfTestEntryStatus::Interrupted
        );
        for nibble in 0x3..=0x8 {
            assert_eq!(
                SelfTestEntryStatus::from_nibble(nibble),
                SelfTestEntryStatus::Failed,
                "status nibble {nibble:#x} is a final failure"
            );
        }
        assert_eq!(
            SelfTestEntryStatus::from_nibble(0xF),
            SelfTestEntryStatus::InProgress
        );
        // Reserved nibbles never read as a verdict.
        assert_eq!(
            SelfTestEntryStatus::from_nibble(0x9),
            SelfTestEntryStatus::Unknown(0x9)
        );
        assert_eq!(
            SelfTestEntryStatus::from_nibble(0xE),
            SelfTestEntryStatus::Unknown(0xE)
        );
        assert!(!SelfTestEntryStatus::Unknown(0x7).is_in_progress());
    }

    #[test]
    fn failure_reasons_come_from_the_status_nibble() {
        // Only 0x5/0x6/0x7 name a reason; the low nibble is the remaining
        // percent and is never consulted.
        assert_eq!(
            SelfTestFailureReason::from_status_nibble(0x5),
            SelfTestFailureReason::Electrical
        );
        assert_eq!(
            SelfTestFailureReason::from_status_nibble(0x6),
            SelfTestFailureReason::Servo
        );
        assert_eq!(
            SelfTestFailureReason::from_status_nibble(0x7),
            SelfTestFailureReason::Read
        );
        for nibble in [0x0, 0x1, 0x2, 0x3, 0x4, 0x8, 0x9, 0xF] {
            assert_eq!(
                SelfTestFailureReason::from_status_nibble(nibble),
                SelfTestFailureReason::Unknown,
                "status nibble {nibble:#x} names no failure reason"
            );
        }
        // 0x4 is "completed with unknown failure", not verification; the
        // schema variant survives for compatibility but is never produced.
        assert_ne!(
            SelfTestFailureReason::from_status_nibble(0x4),
            SelfTestFailureReason::Verification
        );
        assert_eq!(
            serde_json::to_string(&SelfTestFailureReason::Verification).unwrap(),
            "\"verification\""
        );
    }

    #[test]
    fn parser_skips_empty_slots_and_empty_logs() {
        // A zeroed descriptor in the middle is an empty slot: it is skipped
        // and the ordinals stay contiguous.
        let with_gap = log_sector(
            3,
            &[
                descriptor(0x01, 0x00, 5399, NO_LBA),
                [0u8; 24],
                descriptor(0x01, 0x00, 5380, NO_LBA),
            ],
        );
        let entries = parse_self_test_log(&with_gap).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].index, 1);
        assert_eq!(entries[0].power_on_hours, Some(5399));
        assert_eq!(entries[1].index, 2);
        assert_eq!(entries[1].power_on_hours, Some(5380));

        // An all-zero sector is a valid empty log.
        let empty = parse_self_test_log(&[0u8; SELF_TEST_LOG_LEN]).unwrap();
        assert!(empty.is_empty());
        assert_eq!(newest_entry(&empty), None);

        // mostrecenttest = 0 wins over stale descriptor bytes: the log is
        // empty and the descriptors are not scanned.
        let mut stale = [0u8; SELF_TEST_LOG_LEN];
        stale[0..2].copy_from_slice(&1u16.to_le_bytes());
        stale[2] = 0x01;
        stale[3] = 0x00;
        assert!(parse_self_test_log(&stale).unwrap().is_empty());
    }

    #[test]
    fn parser_wraps_around_with_mostrecenttest_modulo() {
        // mostrecenttest = 22 → newest slot = (22 - 1) % 21 = 0; older
        // entries continue at slots 20, 19, ... (the log wrapped around).
        let sector = log_sector(
            22,
            &[
                descriptor(0x01, 0xF0, 5400, NO_LBA),
                descriptor(0x01, 0x00, 5390, NO_LBA),
            ],
        );
        assert_eq!(sector[2 + 1], 0xF0, "newest descriptor in slot 0");
        assert_eq!(sector[2 + 20 * 24 + 1], 0x00, "older descriptor in slot 20");
        let entries = parse_self_test_log(&sector).unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].index, 1);
        assert_eq!(entries[0].status, SelfTestEntryStatus::InProgress);
        assert_eq!(entries[0].power_on_hours, Some(5400));
        assert_eq!(entries[1].index, 2);
        assert_eq!(entries[1].power_on_hours, Some(5390));
    }

    #[test]
    fn live_samsung_empty_fixture_parses_to_an_empty_log() {
        // Live dump from the owner's bridge (SAMSUNG MZNLH512HALU-00000):
        // the drive has never run a self-test. Revision 1, mostrecenttest 0,
        // descriptor area all zero.
        let sector = include_bytes!("../../../tests/fixtures/self_test_log_samsung_empty.bin");
        assert_eq!(sector.len(), SELF_TEST_LOG_LEN);
        assert_eq!(u16::from_le_bytes([sector[0], sector[1]]), 1, "revision");
        assert_eq!(sector[508], 0, "mostrecenttest: the log is empty");
        let entries = parse_self_test_log(sector).expect("the live sector parses");
        assert!(entries.is_empty(), "an empty log yields no entries");
        assert_eq!(newest_entry(&entries), None);
    }

    #[test]
    fn parser_rejects_short_sectors_and_accepts_longer_buffers() {
        // Shorter than one 512-byte sector → None.
        let short = [0u8; SELF_TEST_LOG_LEN - 1];
        assert_eq!(parse_self_test_log(&short), None);
        assert_eq!(parse_self_test_log(&[]), None);

        // Trailing bytes beyond the sector are ignored.
        let mut long = log_sector(1, &[descriptor(0x01, 0x00, 1, NO_LBA)]);
        long.extend_from_slice(&[0u8; 16]);
        assert_eq!(parse_self_test_log(&long).map(|e| e.len()), Some(1));
    }

    #[test]
    fn exit_mapping_follows_the_plan_table() {
        // 0 / 3 / 1 / 5 — no new codes (UX.md §3).
        let outcome = |status| SelftestOutcome {
            device: "dev".to_owned(),
            level: SelftestLevel::Short,
            status,
            power_on_hours: None,
            first_error_lba: None,
            failure_detail: None,
            elapsed_secs: 1.0,
        };
        assert_eq!(
            exit_code_for_outcome(&outcome(SelftestStatus::Completed)),
            ExitCode::Success
        );
        assert_eq!(
            exit_code_for_outcome(&outcome(SelftestStatus::Failed)).as_u8(),
            3
        );
        assert_eq!(
            exit_code_for_outcome(&outcome(SelftestStatus::Aborted)).as_u8(),
            1
        );
        assert_eq!(
            exit_code_for_outcome(&outcome(SelftestStatus::Unconfirmed)).as_u8(),
            5
        );
    }

    #[test]
    fn golden_completed_outcome_json() {
        // Pins the `selftest` result schema (UX.md machine contract): exact
        // key set, value forms, nulls for absent fields. Keys follow
        // serde_json's deterministic sorted-map order (step-2 convention).
        let outcome = SelftestOutcome {
            device: r"\\.\PhysicalDrive1".to_owned(),
            level: SelftestLevel::Short,
            status: SelftestStatus::Completed,
            power_on_hours: Some(5399),
            first_error_lba: None,
            failure_detail: None,
            elapsed_secs: 120.5,
        };
        let wire = serde_json::to_value(&outcome).unwrap();
        let golden = r#"{"device":"\\\\.\\PhysicalDrive1","elapsed_secs":120.5,"failure_detail":null,"first_error_lba":null,"level":"short","power_on_hours":5399,"status":"completed"}"#;
        assert_eq!(serde_json::to_string(&wire).unwrap(), golden);
    }

    #[test]
    fn golden_failed_outcome_json() {
        let outcome = SelftestOutcome {
            device: r"\\.\PhysicalDrive1".to_owned(),
            level: SelftestLevel::Extended,
            status: SelftestStatus::Failed,
            power_on_hours: Some(5401),
            first_error_lba: Some(123_456_789),
            failure_detail: Some(SelfTestFailureReason::Read),
            elapsed_secs: 7200.0,
        };
        let wire = serde_json::to_value(&outcome).unwrap();
        let golden = r#"{"device":"\\\\.\\PhysicalDrive1","elapsed_secs":7200.0,"failure_detail":"read","first_error_lba":123456789,"level":"long","power_on_hours":5401,"status":"failed"}"#;
        assert_eq!(serde_json::to_string(&wire).unwrap(), golden);
    }

    #[test]
    fn default_intervals_match_the_plan() {
        // PLAN.md step 21: poll 15 s, short 10 min, extended 6 h.
        assert_eq!(DEFAULT_POLL_INTERVAL, Duration::from_secs(15));
        assert_eq!(
            default_timeout(SelftestLevel::Short),
            Duration::from_secs(600)
        );
        assert_eq!(
            default_timeout(SelftestLevel::Extended),
            Duration::from_secs(6 * 3600)
        );
    }

    #[test]
    fn summary_prints_present_fields_only() {
        let outcome = |status, level, poh, lba, detail| SelftestOutcome {
            device: r"\\.\PhysicalDrive1".to_owned(),
            level,
            status,
            power_on_hours: poh,
            first_error_lba: lba,
            failure_detail: detail,
            elapsed_secs: 120.5,
        };
        let completed = outcome(
            SelftestStatus::Completed,
            SelftestLevel::Short,
            Some(5399),
            None,
            None,
        );
        let text = render_summary(&completed);
        assert!(text.contains(r"Device: \\.\PhysicalDrive1"));
        assert!(text.contains("Self-test (short): COMPLETED (no errors)"));
        assert!(text.contains("Power-on hours: 5399"));
        assert!(text.contains("Elapsed: 120.5 s"));
        assert!(!text.contains("First error LBA"));
        assert!(!text.contains("Failure detail"));

        let failed = outcome(
            SelftestStatus::Failed,
            SelftestLevel::Short,
            None,
            Some(42),
            Some(SelfTestFailureReason::Servo),
        );
        let text = render_summary(&failed);
        assert!(text.contains("Self-test (short): FAILED"));
        assert!(text.contains("First error LBA: 42"));
        assert!(text.contains("Failure detail: servo"));

        let unconfirmed = outcome(
            SelftestStatus::Unconfirmed,
            SelftestLevel::Extended,
            None,
            None,
            None,
        );
        assert!(render_summary(&unconfirmed).contains("UNCONFIRMED"));
    }

    // -----------------------------------------------------------------------
    // run_selftest on mocks (hermetic; poll interval and timeout injected).
    // -----------------------------------------------------------------------

    /// Builds a log sector from (test type, status byte, POH, LBA) tuples,
    /// newest first; `most_recent` is the 1-based newest slot.
    fn sector_of(most_recent: u8, entries: &[(u8, u8, u16, u32)]) -> Vec<u8> {
        log_sector(
            most_recent,
            &entries
                .iter()
                .map(|&(test_type, status, poh, lba)| descriptor(test_type, status, poh, lba))
                .collect::<Vec<_>>(),
        )
    }

    /// Transport mock: a script of log states returned per read call (the
    /// last state repeats), an optional execute failure message, call
    /// counters.
    struct MockSelftest {
        states: Vec<Vec<u8>>,
        execute_message: Option<String>,
        execute_calls: Cell<usize>,
        read_calls: Cell<usize>,
    }

    impl MockSelftest {
        fn script(states: Vec<Vec<u8>>) -> Self {
            Self {
                states,
                execute_message: None,
                execute_calls: Cell::new(0),
                read_calls: Cell::new(0),
            }
        }

        fn failing_execute() -> Self {
            let mut mock = Self::script(vec![sector_of(1, &[(0x01, 0x00, 100, NO_LBA)])]);
            mock.execute_message = Some(
                "CHECK CONDITION (SCSI status 2 — descriptor sense: key 5 ASC 0x24 ASCQ 0x00)"
                    .to_owned(),
            );
            mock
        }

        fn state(&self, call: usize) -> Vec<u8> {
            self.states
                .get(call.min(self.states.len() - 1))
                .cloned()
                .expect("script is never empty")
        }
    }

    impl NativeSelftest for MockSelftest {
        fn execute_offline(&self, _device: &str, subcommand: u8) -> Result<Vec<String>, SgError> {
            self.execute_calls.set(self.execute_calls.get() + 1);
            assert_eq!(subcommand, 0x01, "the tests drive the short level");
            if let Some(message) = &self.execute_message {
                return Err(SgError::Other(message.clone()));
            }
            Ok(vec!["passthrough: SPTD+RW+CDB12".to_owned()])
        }

        fn read_self_test_log(&self, _device: &str) -> Result<(Vec<u8>, Vec<String>), SgError> {
            let call = self.read_calls.get();
            self.read_calls.set(call + 1);
            Ok((self.state(call), Vec::new()))
        }
    }

    const POLL: Duration = Duration::from_millis(1);
    const TIMEOUT: Duration = Duration::from_secs(5);

    fn run_with(mock: &MockSelftest) -> Result<(SelftestOutcome, Vec<String>), SelftestFailure> {
        run_selftest(
            r"\\.\PhysicalDrive1",
            SelftestLevel::Short,
            mock,
            POLL,
            TIMEOUT,
        )
    }

    #[test]
    fn happy_path_polls_until_completed() {
        // Call 0: the before-start snapshot (finished history); calls 1-2:
        // the fresh record in progress; call 3: the completed record.
        let mock = MockSelftest::script(vec![
            sector_of(1, &[(0x01, 0x00, 5390, NO_LBA)]),
            sector_of(2, &[(0x01, 0xF0, 5399, NO_LBA)]),
            sector_of(2, &[(0x01, 0xF0, 5399, NO_LBA)]),
            sector_of(2, &[(0x01, 0x00, 5401, NO_LBA)]),
        ]);
        let (outcome, warnings) = run_with(&mock).unwrap();
        assert_eq!(outcome.status, SelftestStatus::Completed);
        assert_eq!(outcome.power_on_hours, Some(5401));
        assert_eq!(outcome.first_error_lba, None);
        assert_eq!(outcome.level, SelftestLevel::Short);
        assert_eq!(outcome.device, r"\\.\PhysicalDrive1");
        assert_eq!(mock.execute_calls.get(), 1, "exactly one start command");
        assert_eq!(
            mock.read_calls.get(),
            4,
            "snapshot + two polls + the final read"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("passthrough: SPTD+RW+CDB12")),
            "execute diagnostics ride in the warnings: {warnings:?}"
        );
        assert_eq!(exit_code_for_outcome(&outcome).as_u8(), 0);
    }

    #[test]
    fn already_in_progress_is_a_fatal_error_without_starting() {
        // The before-start snapshot already carries an in-progress record:
        // nothing is executed (exit 1 path).
        let mock = MockSelftest::script(vec![sector_of(1, &[(0x01, 0xF0, 5399, NO_LBA)])]);
        let failure = run_with(&mock).unwrap_err();
        assert!(matches!(failure.error, SgError::Other(_)));
        assert_eq!(failure.error.exit_code().as_u8(), 1);
        assert!(failure.error.to_string().contains("already in progress"));
        assert_eq!(mock.execute_calls.get(), 0, "no start on a busy drive");
    }

    #[test]
    fn execute_check_condition_is_a_transport_failure_exit_5() {
        let mock = MockSelftest::failing_execute();
        let failure = run_with(&mock).unwrap_err();
        assert!(matches!(failure.error, SgError::SmartUnavailable));
        assert_eq!(failure.error.exit_code().as_u8(), 5);
        assert!(
            failure
                .warnings
                .iter()
                .any(|w| w.contains("self-test execute off-line failed")
                    && w.contains("CHECK CONDITION")),
            "the reason rides in the warnings: {:?}",
            failure.warnings
        );
        assert_eq!(mock.execute_calls.get(), 1);
    }

    #[test]
    fn failed_status_maps_to_exit_3_with_details() {
        let mock = MockSelftest::script(vec![
            sector_of(1, &[(0x01, 0x00, 5390, NO_LBA)]),
            sector_of(2, &[(0x01, 0x70, 5401, 987_654_321)]), // failed, read
        ]);
        let (outcome, _warnings) = run_with(&mock).unwrap();
        assert_eq!(outcome.status, SelftestStatus::Failed);
        assert_eq!(outcome.failure_detail, Some(SelfTestFailureReason::Read));
        assert_eq!(outcome.first_error_lba, Some(987_654_321));
        assert_eq!(exit_code_for_outcome(&outcome).as_u8(), 3);
    }

    #[test]
    fn aborted_status_maps_to_exit_1() {
        let mock = MockSelftest::script(vec![
            sector_of(1, &[(0x01, 0x00, 5390, NO_LBA)]),
            sector_of(2, &[(0x01, 0x10, 5395, NO_LBA)]), // aborted by the host
        ]);
        let (outcome, _warnings) = run_with(&mock).unwrap();
        assert_eq!(outcome.status, SelftestStatus::Aborted);
        assert_eq!(exit_code_for_outcome(&outcome).as_u8(), 1);
    }

    #[test]
    fn interrupted_status_maps_to_exit_1() {
        // 0x2 (interrupted by a host reset) did not finish either → exit 1.
        let mock = MockSelftest::script(vec![
            sector_of(1, &[(0x01, 0x00, 5390, NO_LBA)]),
            sector_of(2, &[(0x01, 0x20, 5395, NO_LBA)]),
        ]);
        let (outcome, _warnings) = run_with(&mock).unwrap();
        assert_eq!(outcome.status, SelftestStatus::Aborted);
        assert_eq!(exit_code_for_outcome(&outcome).as_u8(), 1);
    }

    #[test]
    fn timeout_maps_to_unconfirmed_exit_5() {
        // The log never changes: after the (short) timeout the outcome is
        // unconfirmed with the check-later hint.
        let mock = MockSelftest::script(vec![sector_of(1, &[(0x01, 0x00, 5390, NO_LBA)])]);
        let (outcome, warnings) = run_selftest(
            r"\\.\PhysicalDrive1",
            SelftestLevel::Short,
            &mock,
            Duration::from_millis(1),
            Duration::from_millis(20),
        )
        .unwrap();
        assert_eq!(outcome.status, SelftestStatus::Unconfirmed);
        assert_eq!(exit_code_for_outcome(&outcome).as_u8(), 5);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("may still be running") && w.contains("repeated selftest call")),
            "the unconfirmed hint rides in the warnings: {warnings:?}"
        );
        assert!(mock.read_calls.get() > 2, "polling actually happened");
    }

    #[test]
    fn failed_poll_retries_until_the_timeout() {
        // Read failures mid-poll are transient: warn, keep polling; the log
        // still completes → the outcome stays clean.
        struct FlakyReader {
            base: MockSelftest,
        }
        impl NativeSelftest for FlakyReader {
            fn execute_offline(&self, d: &str, s: u8) -> Result<Vec<String>, SgError> {
                self.base.execute_offline(d, s)
            }

            fn read_self_test_log(&self, d: &str) -> Result<(Vec<u8>, Vec<String>), SgError> {
                let call = self.base.read_calls.get();
                if call == 1 {
                    // The first poll fails (transient CHECK CONDITION).
                    self.base.read_calls.set(call + 1);
                    return Err(SgError::Other("transient CHECK CONDITION".to_owned()));
                }
                self.base.read_self_test_log(d)
            }
        }
        let base = MockSelftest::script(vec![
            sector_of(1, &[(0x01, 0x00, 5390, NO_LBA)]),
            sector_of(2, &[(0x01, 0x00, 5401, NO_LBA)]),
        ]);
        let flaky = FlakyReader { base };
        let (outcome, warnings) = run_selftest(
            r"\\.\PhysicalDrive1",
            SelftestLevel::Short,
            &flaky,
            POLL,
            TIMEOUT,
        )
        .unwrap();
        assert_eq!(outcome.status, SelftestStatus::Completed);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("self-test log poll failed (will retry)")),
            "the transient failure is warned: {warnings:?}"
        );
    }

    #[test]
    fn elevation_from_the_transport_keeps_exit_4() {
        struct ElevationTransport;
        impl NativeSelftest for ElevationTransport {
            fn execute_offline(&self, _d: &str, _s: u8) -> Result<Vec<String>, SgError> {
                Err(SgError::ElevationRequired)
            }

            fn read_self_test_log(&self, _d: &str) -> Result<(Vec<u8>, Vec<String>), SgError> {
                Ok((sector_of(1, &[(0x01, 0x00, 1, NO_LBA)]), Vec::new()))
            }
        }
        let failure = run_selftest(
            "dev",
            SelftestLevel::Short,
            &ElevationTransport,
            POLL,
            TIMEOUT,
        )
        .unwrap_err();
        assert!(matches!(failure.error, SgError::ElevationRequired));
        assert_eq!(failure.error.exit_code().as_u8(), 4);
    }

    #[test]
    fn extended_level_requests_the_extended_subcommand() {
        struct SubcommandCapture(Cell<u8>);
        impl NativeSelftest for SubcommandCapture {
            fn execute_offline(&self, _d: &str, s: u8) -> Result<Vec<String>, SgError> {
                self.0.set(s);
                Ok(Vec::new())
            }

            fn read_self_test_log(&self, _d: &str) -> Result<(Vec<u8>, Vec<String>), SgError> {
                // Call 0: the before-start snapshot (older finished entry);
                // every later call: the fresh entry, already completed.
                static BEFORE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
                static DONE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
                let before = BEFORE.get_or_init(|| sector_of(1, &[(0x01, 0x00, 1, NO_LBA)]));
                let done = DONE.get_or_init(|| sector_of(2, &[(0x01, 0x00, 2, NO_LBA)]));
                if self.0.get() == 0 {
                    Ok((before.clone(), Vec::new()))
                } else {
                    Ok((done.clone(), Vec::new()))
                }
            }
        }
        let capture = SubcommandCapture(Cell::new(0));
        let (outcome, _) =
            run_selftest("dev", SelftestLevel::Extended, &capture, POLL, TIMEOUT).unwrap();
        assert_eq!(capture.0.get(), 0x02, "extended → subcommand 0x02");
        assert_eq!(outcome.level, SelftestLevel::Extended);
        assert_eq!(outcome.status, SelftestStatus::Completed);
    }
}
