//! Platform-independent raw-read orchestration (step 14, ARCHITECTURE.md
//! "Data flows": `raw-read: BlockDevice::sequential_read → ΔSMART → report`).
//!
//! A read-only sequential pass over a block device (DECISIONS.md D1) bracketed
//! by SMART snapshots taken through the native by-bus selection
//! ([`crate::smart::smart_report`], D6-3):
//! - growth of `media_errors` / `reallocated` during the pass rides as a
//!   warning (a full read pass can make the controller remap borderline
//!   sectors — that is the pass doing its diagnostic job);
//! - `smart_status.passed == false` AFTER the pass →
//!   [`SgError::SmartStatusFail`] (exit 3), with the result still carried so
//!   agents see the full summary.
//!
//! The SMART snapshots are best-effort: an unavailable source chain (exit 5
//! in the `smart` subcommand) only degrades the delta here — the raw pass
//! itself still runs and the reasons ride in the warnings (UX.md exit table
//! for `raw-read`: 0/3/4; other errors → 1). This module is
//! platform-independent: the [`BlockDevice`] backend is injected; no
//! `#[cfg(target_os)]`.

use serde::Serialize;

use crate::contract::ExitCode;
use crate::error::SgError;
use crate::smart::{smart_report, SmartReport, SmartSources};
use crate::traits::{BlockDevice, DeviceId, ReadStats};

/// Progress signal of one raw read pass (bytes so far; the total may be
/// unknown to the caller — progress bars render without a length).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawReadProgress {
    /// Bytes read so far (successful chunks only).
    pub bytes_read: u64,
}

/// Result payload of a completed raw read pass. The JSON form is the
/// `raw-read` result schema (UX.md machine contract) and is pinned by the
/// golden test below; absent SMART data serializes as `null`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RawReadResult {
    /// Device string the pass ran on (`\\.\PhysicalDriveN`, `/dev/sdX`).
    pub device: String,
    /// Pass counters (bytes, duration/throughput, read errors).
    pub read: ReadStats,
    /// SMART snapshot before the pass; `null` when the chain failed.
    pub smart_before: Option<SmartReport>,
    /// SMART snapshot after the pass; `null` when the chain failed.
    pub smart_after: Option<SmartReport>,
    /// NVMe `media_errors` before the pass, for a quick delta check.
    pub media_errors_before: Option<u64>,
    /// NVMe `media_errors` after the pass.
    pub media_errors_after: Option<u64>,
}

/// Whole outcome of a raw read pass: the result plus the machine-contract
/// exit code and warnings. Fatal errors (elevation, IO mid-pass) surface as
/// `Err` — the envelope then carries `result: null`.
#[derive(Debug, Clone, PartialEq)]
pub struct RawReadRun {
    pub result: RawReadResult,
    /// Non-fatal notes: SMART-chain failures, counter growth, read errors.
    pub warnings: Vec<String>,
    /// [`ExitCode::Success`] or [`ExitCode::SmartFail`] (SMART status failed
    /// after the pass).
    pub exit: ExitCode,
}

/// Dependencies of [`run_raw_read`]: the platform [`BlockDevice`] and the
/// native smart source configuration (built in main.rs).
pub struct RawReadDeps<'a> {
    pub block: &'a dyn BlockDevice,
    pub sources: &'a SmartSources<'a>,
}

/// Runs the raw read pass on `device` with SMART snapshots before/after.
pub fn run_raw_read(
    device: &str,
    deps: &RawReadDeps<'_>,
    on_progress: Option<&(dyn Fn(RawReadProgress) + Sync)>,
) -> Result<RawReadRun, SgError> {
    let mut warnings = Vec::new();

    // SMART snapshot before the pass (best effort — see the module docs).
    let smart_before = smart_snapshot(device, deps.sources, "before", &mut warnings);

    // The read-only pass itself. A failure here is fatal for the subcommand
    // (ElevationRequired → exit 4, IO → exit 1).
    let progress = on_progress;
    let mut bytes_so_far = 0u64;
    let stats = deps
        .block
        .sequential_read(&DeviceId::new(device), &mut |chunk, _offset| {
            bytes_so_far += chunk.len() as u64;
            if let Some(callback) = progress {
                callback(RawReadProgress {
                    bytes_read: bytes_so_far,
                });
            }
        })?;
    if stats.read_errors > 0 {
        warnings.push(format!(
            "{} chunk read(s) failed during the pass (skipped; see read_errors)",
            stats.read_errors
        ));
    }

    // SMART snapshot after the pass.
    let smart_after = smart_snapshot(device, deps.sources, "after", &mut warnings);

    // Delta: counter growth during the pass → warnings (never exit codes).
    if let (Some(before), Some(after)) = (&smart_before, &smart_after) {
        push_growth_warning(
            &mut warnings,
            "media errors",
            before.media_errors,
            after.media_errors,
        );
        push_growth_warning(
            &mut warnings,
            "reallocated sectors",
            before.reallocated,
            after.reallocated,
        );
    }

    // SMART status failed after the pass → exit 3 (result stays present).
    let exit = match smart_after.as_ref().and_then(|report| report.passed) {
        Some(false) => ExitCode::SmartFail,
        _ => ExitCode::Success,
    };

    Ok(RawReadRun {
        result: RawReadResult {
            device: device.to_owned(),
            read: stats,
            media_errors_before: smart_before.as_ref().and_then(|r| r.media_errors),
            media_errors_after: smart_after.as_ref().and_then(|r| r.media_errors),
            smart_before,
            smart_after,
        },
        warnings,
        exit,
    })
}

/// One SMART snapshot through the native by-bus selection. Any failure
/// degrades to `None` plus warnings (the pass itself is not SMART-dependent).
fn smart_snapshot(
    device: &str,
    sources: &SmartSources<'_>,
    phase: &str,
    warnings: &mut Vec<String>,
) -> Option<SmartReport> {
    match smart_report(device, sources) {
        Ok((report, mut extra)) => {
            warnings.append(&mut extra);
            Some(report)
        }
        Err(failure) => {
            warnings.push(format!(
                "SMART snapshot {phase} the pass failed: {}",
                failure.error
            ));
            warnings.extend(failure.warnings);
            None
        }
    }
}

/// Counter growth between the two snapshots → warning (UX.md §3: all causes
/// ride in `warnings`; exit 3 stays reserved for a failed smart status).
fn push_growth_warning(
    warnings: &mut Vec<String>,
    label: &str,
    before: Option<u64>,
    after: Option<u64>,
) {
    if let (Some(before), Some(after)) = (before, after) {
        if after > before {
            warnings.push(format!(
                "{label} grew during the raw read pass: {before} → {after} \
                 (borderline sectors were remapped)"
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::smart::{NativeSmart, SmartReport};
    use crate::traits::BusKind;
    use std::cell::Cell;
    use std::time::Duration;

    /// In-memory device mock: yields `chunk_len`-sized chunks of a fixed
    /// pattern over `size` bytes; the first `fail_chunks` chunks fail (they
    /// count as read errors and are skipped, like the real pass does). The
    /// duration is faked so the golden JSON is deterministic.
    struct MockBlock {
        size: u64,
        chunk_len: usize,
        fail_chunks: usize,
        duration: Duration,
    }

    impl MockBlock {
        fn plain(size: u64, chunk_len: usize) -> Self {
            Self {
                size,
                chunk_len,
                fail_chunks: 0,
                duration: Duration::from_secs(2),
            }
        }
    }

    impl BlockDevice for MockBlock {
        fn sequential_read(
            &self,
            _dev: &DeviceId,
            on_chunk: &mut dyn FnMut(&[u8], u64),
        ) -> Result<ReadStats, SgError> {
            let mut offset = 0u64;
            let mut chunk_index = 0usize;
            let mut bytes = 0u64;
            let mut errors = 0u64;
            while offset < self.size {
                if chunk_index < self.fail_chunks {
                    errors += 1;
                } else {
                    let len = self.chunk_len.min((self.size - offset) as usize);
                    bytes += len as u64;
                    on_chunk(&vec![0xA5; len], offset);
                }
                chunk_index += 1;
                offset += self.chunk_len as u64;
            }
            let mut stats = ReadStats::new(bytes, self.duration);
            stats.read_errors = errors;
            Ok(stats)
        }
    }

    /// Block device that fails the open with elevation required (the exit-4
    /// path — Готово-когда: "4 при access denied через мок").
    struct ElevationBlock;

    impl BlockDevice for ElevationBlock {
        fn sequential_read(
            &self,
            _dev: &DeviceId,
            _on_chunk: &mut dyn FnMut(&[u8], u64),
        ) -> Result<ReadStats, SgError> {
            Err(SgError::ElevationRequired)
        }
    }

    fn report(device: &str, passed: Option<bool>, media_errors: Option<u64>) -> SmartReport {
        SmartReport {
            device: device.to_owned(),
            passed,
            model: Some("Mock SSD".to_owned()),
            serial: None,
            temperature_c: Some(30),
            power_on_hours: Some(1),
            media_errors,
            reallocated: None,
            udma_crc_errors: None,
            available_spare_pct: Some(100),
            capacity_bytes: None,
        }
    }

    /// Native NVMe mock whose outcomes advance per call: call 0 is the
    /// before-snapshot, call 1 the after-snapshot (bus = Nvme makes the
    /// by-bus selection takes the NVMe reader first).
    struct SeqNative {
        passed: Vec<Option<bool>>,
        media_errors: Vec<Option<u64>>,
        calls: Cell<usize>,
    }

    impl SeqNative {
        fn sequences(passed: Vec<Option<bool>>, media_errors: Vec<Option<u64>>) -> Self {
            Self {
                passed,
                media_errors,
                calls: Cell::new(0),
            }
        }

        fn pick(values: &[Option<u64>], idx: usize) -> Option<u64> {
            values.get(idx).or(values.last()).copied().flatten()
        }
    }

    impl NativeSmart for SeqNative {
        fn nvme_health(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
            let idx = self.calls.get();
            self.calls.set(idx + 1);
            let passed = self
                .passed
                .get(idx)
                .or(self.passed.last())
                .copied()
                .flatten();
            let media_errors = Self::pick(&self.media_errors, idx);
            Ok((report(device, passed, media_errors), Vec::new()))
        }

        fn sat_smart(&self, _device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
            Err(SgError::Unimplemented("mock has no SAT".to_owned()))
        }

        fn snt_smart(&self, _device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
            Err(SgError::Unimplemented("mock has no SNT".to_owned()))
        }
    }

    /// Hermetic source config: only the injected native mock can answer
    /// (NVMe reader on the NVMe bus; no reader at all when `None`).
    fn chain_sources(native: Option<&dyn NativeSmart>) -> SmartSources<'_> {
        SmartSources {
            nvme_native: native,
            sat_native: None,
            snt_native: None,
            bus: if native.is_some() {
                Some(BusKind::Nvme)
            } else {
                None
            },
        }
    }

    fn hermetic_run(
        device: &str,
        block: &dyn BlockDevice,
        sources: &SmartSources<'_>,
    ) -> Result<RawReadRun, SgError> {
        let deps = RawReadDeps { block, sources };
        run_raw_read(device, &deps, None)
    }

    #[test]
    fn golden_result_json_without_smart_data() {
        let block = MockBlock::plain(10_000, 4096);
        let sources = SmartSources::default();
        let run = hermetic_run("dev", &block, &sources).unwrap();

        // The pass itself completed: three chunks (4096 + 4096 + 1808).
        assert_eq!(run.result.read.bytes_read, 10_000);
        assert_eq!(run.exit, ExitCode::Success);
        // Both snapshots degraded (no source available) — the reasons are
        // in the warnings, the pass still ran.
        assert!(run
            .warnings
            .iter()
            .any(|w| w.contains("SMART snapshot before the pass failed")));
        assert!(run
            .warnings
            .iter()
            .any(|w| w.contains("SMART snapshot after the pass failed")));

        // Golden result schema (UX.md machine contract): exact key set,
        // nulls for the degraded snapshots, verify-stats naming for the
        // pass counters. serde_json Value keys are deterministically sorted.
        let wire = serde_json::to_value(&run.result).unwrap();
        let golden = r#"{"device":"dev","media_errors_after":null,"media_errors_before":null,"read":{"bytes_read":10000,"duration_s":2.0,"read_errors":0,"throughput_mbps":0.005},"smart_after":null,"smart_before":null}"#;
        assert_eq!(serde_json::to_string(&wire).unwrap(), golden);
    }

    #[test]
    fn progress_reports_are_monotonic_and_end_at_full_size() {
        use std::sync::Mutex;
        let block = MockBlock::plain(10_000, 4096);
        let seen = Mutex::new(Vec::new());
        let deps = RawReadDeps {
            block: &block,
            sources: &SmartSources::default(),
        };
        run_raw_read(
            "dev",
            &deps,
            Some(&|p: RawReadProgress| {
                seen.lock().expect("progress sink").push(p.bytes_read);
            }),
        )
        .unwrap();
        // Three chunks (4096 + 4096 + 1808) — strictly growing bytes-so-far.
        let progress = seen.into_inner().unwrap();
        assert_eq!(progress, vec![4096, 8192, 10_000]);
    }

    #[test]
    fn media_errors_growth_is_a_warning_not_an_exit() {
        let block = MockBlock::plain(4096, 4096);
        let native = SeqNative::sequences(vec![Some(true), Some(true)], vec![Some(5), Some(7)]);
        let sources = chain_sources(Some(&native));
        let run = hermetic_run("dev", &block, &sources).unwrap();
        assert_eq!(run.exit, ExitCode::Success);
        assert_eq!(run.result.media_errors_before, Some(5));
        assert_eq!(run.result.media_errors_after, Some(7));
        assert!(run
            .warnings
            .iter()
            .any(|w| w.contains("media errors grew during the raw read pass: 5 → 7")));
        // Reallocated unchanged → no second growth warning.
        assert!(!run
            .warnings
            .iter()
            .any(|w| w.contains("reallocated sectors grew")));
    }

    #[test]
    fn stable_media_errors_produce_no_warning() {
        let block = MockBlock::plain(4096, 4096);
        let native = SeqNative::sequences(vec![Some(true), Some(true)], vec![Some(9), Some(9)]);
        let sources = chain_sources(Some(&native));
        let run = hermetic_run("dev", &block, &sources).unwrap();
        assert_eq!(run.exit, ExitCode::Success);
        assert!(!run
            .warnings
            .iter()
            .any(|w| w.contains("grew during the raw read pass")));
    }

    #[test]
    fn smart_fail_after_pass_maps_to_exit_3_with_result() {
        let block = MockBlock::plain(4096, 4096);
        let native = SeqNative::sequences(vec![Some(true), Some(false)], vec![Some(0), Some(0)]);
        let sources = chain_sources(Some(&native));
        let run = hermetic_run("dev", &block, &sources).unwrap();
        assert_eq!(run.exit, ExitCode::SmartFail);
        assert_eq!(run.exit.as_u8(), 3);
        // The result stays present: agents see the failing report.
        assert_eq!(run.result.smart_after.unwrap().passed, Some(false));
    }

    #[test]
    fn elevation_from_block_maps_to_exit_4() {
        let block = ElevationBlock;
        let sources = SmartSources::default();
        let error = hermetic_run("dev", &block, &sources).unwrap_err();
        assert!(matches!(error, SgError::ElevationRequired));
        assert_eq!(error.exit_code(), ExitCode::ElevationRequired);
        assert_eq!(error.exit_code().as_u8(), 4);
    }

    #[test]
    fn read_errors_are_counted_and_warned() {
        let block = MockBlock {
            size: 8192,
            chunk_len: 4096,
            fail_chunks: 2,
            duration: Duration::from_secs(1),
        };
        let sources = SmartSources::default();
        let run = hermetic_run("dev", &block, &sources).unwrap();
        assert_eq!(run.result.read.read_errors, 2);
        assert_eq!(run.result.read.bytes_read, 0);
        assert_eq!(run.exit, ExitCode::Success, "read errors alone stay exit 0");
        assert!(run
            .warnings
            .iter()
            .any(|w| w.contains("2 chunk read(s) failed during the pass")));
    }

    #[test]
    fn reallocated_growth_is_reported_too() {
        let block = MockBlock::plain(4096, 4096);
        // SAT source path: non-NVMe bus, native SAT answers with growing
        // reallocated counts (media_errors stays None on ATA).
        struct GrowingRealloc {
            calls: Cell<usize>,
        }
        impl NativeSmart for GrowingRealloc {
            fn nvme_health(&self, _device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Err(SgError::Unimplemented("no nvme".to_owned()))
            }

            fn sat_smart(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                let idx = self.calls.get();
                self.calls.set(idx + 1);
                let mut report = report(device, Some(true), None);
                report.reallocated = Some(if idx == 0 { 1 } else { 4 });
                Ok((report, Vec::new()))
            }

            fn snt_smart(&self, _device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
                Err(SgError::Unimplemented("no snt".to_owned()))
            }
        }
        let growing = GrowingRealloc {
            calls: Cell::new(0),
        };
        let sources = SmartSources {
            sat_native: Some(&growing),
            bus: Some(BusKind::Sata),
            ..SmartSources::default()
        };
        let run = hermetic_run("dev", &block, &sources).unwrap();
        assert!(run
            .warnings
            .iter()
            .any(|w| w.contains("reallocated sectors grew during the raw read pass: 1 → 4")));
    }
}
