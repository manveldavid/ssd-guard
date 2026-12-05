//! Live SMART checks against the system NVMe (step 14a Готово-когда) and the
//! native SAT pass-through gate (step 20 ГЕЙТ 1) plus the step-21 self-test
//! transport checks (self-test log read; full short self-test — owner only).
//!
//! The development machine has exactly one NVMe drive — PhysicalDrive0
//! (system volume C:). The NVMe tests issue READ-ONLY queries
//! (protocol-specific property query) and touch no other device. The SAT
//! gate test targets the device from `SG_LIVE_DEVICE` (owner's USB bridge)
//! and issues READ-ONLY pass-throughs (SMART READ DATA, SMART RETURN STATUS,
//! IDENTIFY DEVICE). Run with:
//!
//! ```text
//! cargo test -p sg-win --test smart_live -- --ignored
//! ```
//!
//! Windows-only (native storage IOCTLs): the whole file is
//! `#![cfg(windows)]`-gated so Linux builds compile an empty test crate.

#![cfg(windows)]

use sg_core::smart::{smart_report, SmartSources};
use sg_core::traits::BusKind;

/// The native NVMe branch answers with a real health report (no smartctl
/// involved): wear, temperature and POH are always populated on a healthy
/// NVMe drive.
#[test]
#[ignore = "live: read-only native NVMe query on the system drive (PhysicalDrive0)"]
fn native_nvme_health_reports_real_fields() {
    let (report, warnings) = sg_win::nvme::read_health(r"\\.\PhysicalDrive0")
        .expect("native NVMe health query on PhysicalDrive0");
    assert_eq!(report.passed, Some(true));
    assert!(report.temperature_c.is_some());
    assert!(report.power_on_hours.is_some());
    assert!(report.available_spare_pct.is_some());
    // The development drive's firmware keeps a fast IO counter in the spec
    // POH slot (documented in sg-win nvme.rs) — that specific warning is
    // expected here; anything else (critical flag, spare below threshold)
    // would mean a real health concern on the system drive.
    assert!(
        warnings.iter().all(|w| w.contains("power_on_hours")),
        "only the non-conform POH firmware warning is acceptable: {warnings:?}"
    );
    // Model/serial ride as best effort from the storage descriptor.
    println!(
        "model: {:?} serial: {:?} temp: {:?}",
        report.model, report.serial, report.temperature_c
    );
}

/// The by-bus selection (D6-3) on a known-NVMe device answers through the
/// native NVMe reader: the SAT slot is attached but must stay untouched.
#[test]
#[ignore = "live: by-bus smart selection on the system drive (PhysicalDrive0)"]
fn smart_chain_wins_with_native_nvme() {
    let native = sg_win::NativeSmartWin;
    let sources = SmartSources {
        nvme_native: Some(&native),
        sat_native: Some(&native),
        snt_native: Some(&native),
        bus: Some(BusKind::Nvme),
    };
    let (report, warnings) =
        smart_report(r"\\.\PhysicalDrive0", &sources).expect("the native NVMe source must answer");
    assert_eq!(report.passed, Some(true));
    assert!(
        warnings.iter().any(|w| w.contains("native NVMe")),
        "winning source tag missing: {warnings:?}"
    );
}

/// Step 20 ГЕЙТ 1: live native SAT pass-through VARIANT MATRIX on the device
/// named by the `SG_LIVE_DEVICE` environment variable (e.g.
/// `\\.\PhysicalDrive1` — the owner's USB bridge; run elevated). Read-only
/// ATA commands only: SMART READ DATA + SMART RETURN STATUS + IDENTIFY
/// DEVICE, on a read-write handle (the live run proved pass-through is
/// denied without GENERIC_WRITE). `sat_read_smart` tries the variants in
/// order with automatic fallback — (1) SPTD + CDB 0x85/16-byte, (2) SPTD +
/// CDB 0xA1/12-byte, (3) combined SPT + 16-byte, (4) combined SPT + 12-byte
/// — and logs the winner (`passthrough: <variant>`) plus every failure
/// reason into the warnings; they are printed here one per line. On CHECK
/// CONDITION the reason carries the full sense hex dump and the parsed
/// key/ASC/ASCQ (ILLEGAL REQUEST 20 00 would mean the bridge rejects the CDB
/// itself). The test succeeds when at least one variant delivered a sector
/// that parses; the report fields are printed as gate evidence. No field is
/// asserted (bridge/firmware dependent). Without the env variable the test
/// passes silently.
///
/// Batch-file invocation (Git Bash collapses backslashes in device paths):
///
/// ```text
/// set SG_LIVE_DEVICE=\\.\PhysicalDrive1
/// cargo test -p sg-win --test smart_live native_sat_read_smart_reports_real_fields -- --ignored --nocapture
/// ```
#[test]
#[ignore = "live: SAT variant matrix on SG_LIVE_DEVICE (elevated, USB bridge)"]
fn native_sat_read_smart_reports_real_fields() {
    let Ok(device) = std::env::var("SG_LIVE_DEVICE") else {
        return; // env not set: silent skip
    };
    if device.is_empty() {
        return;
    }
    println!("device: {device}");
    match sg_win::ata::sat_read_smart(&device) {
        Ok((report, warnings)) => {
            println!("RESULT: success — a transport delivered a parseable SMART sector");
            for warning in &warnings {
                println!("transport note: {warning}");
            }
            println!("model:           {:?}", report.model);
            println!("serial:          {:?}", report.serial);
            println!("passed:          {:?}", report.passed);
            println!("temperature_c:   {:?}", report.temperature_c);
            println!("power_on_hours:  {:?}", report.power_on_hours);
            println!("reallocated:     {:?}", report.reallocated);
            println!("udma_crc_errors: {:?}", report.udma_crc_errors);
        }
        Err(err) => {
            // The gate decides on a failure: the message enumerates the
            // reason of every transport; report it cleanly, no unwrap noise.
            println!("RESULT: failure — every transport was rejected");
            println!("reason: {err}");
            panic!("native SAT pass-through failed on {device}: {err}");
        }
    }
}

/// Live check for the SNT (NVMe-over-USB) vendor transports (revision 4,
/// owner direction of 2026-12-05): reads the NVMe SMART/Health log through
/// the Realtek → ASMedia → JMicron tunnel matrix on the device named by
/// `SG_LIVE_DEVICE` (run elevated). READ-ONLY admin commands only
/// (IDENTIFY CONTROLLER + GET LOG PAGE 0x02). Prints which tunnel won and
/// every failure reason (sense dumps included) plus the report fields as
/// gate evidence; no field is asserted (bridge/firmware dependent). Without
/// the env variable the test passes silently.
///
/// ```text
/// set SG_LIVE_DEVICE=\\.\PhysicalDrive1
/// cargo test -p sg-win --test smart_live snt_read_smart_reports_real_fields -- --ignored --nocapture
/// ```
#[test]
#[ignore = "live: SNT bridge matrix on SG_LIVE_DEVICE (elevated, USB NVMe enclosure)"]
fn snt_read_smart_reports_real_fields() {
    let Ok(device) = std::env::var("SG_LIVE_DEVICE") else {
        return; // env not set: silent skip
    };
    if device.is_empty() {
        return;
    }
    println!("device: {device}");
    match sg_win::snt::snt_read_smart(&device) {
        Ok((report, warnings)) => {
            println!("RESULT: success — an SNT tunnel delivered a parseable health log");
            for warning in &warnings {
                println!("transport note: {warning}");
            }
            println!("model:           {:?}", report.model);
            println!("serial:          {:?}", report.serial);
            println!("passed:          {:?}", report.passed);
            println!("temperature_c:   {:?}", report.temperature_c);
            println!("power_on_hours:  {:?}", report.power_on_hours);
            println!("media_errors:    {:?}", report.media_errors);
            println!("available_spare: {:?}", report.available_spare_pct);
            println!("capacity:        {:?}", report.capacity_bytes);
        }
        Err(err) => {
            // The gate decides on a failure: the message enumerates the
            // reason of every bridge; report it cleanly, no unwrap noise.
            println!("RESULT: failure — every SNT tunnel was rejected");
            println!("reason: {err}");
            panic!("SNT read failed on {device}: {err}");
        }
    }
}

/// Step 21 live check, READ-ONLY: reads the self-test log sector (log
/// address 0x06) from the device named by `SG_LIVE_DEVICE` through the same
/// variant matrix as SMART (run elevated). Prints the parsed entries (index,
/// status, failure reason, power-on hours, first error LBA) and the
/// transport notes. Succeeds when a transport delivered a sector that parses
/// per the ATA-8 self-test log layout (a never-self-tested drive parses to
/// zero entries — that is a valid outcome too). Without the env variable the
/// test passes silently.
///
/// ```text
/// set SG_LIVE_DEVICE=\\.\PhysicalDrive1
/// cargo test -p sg-win --test smart_live sat_read_self_test_log_parses_real_sector -- --ignored --nocapture
/// ```
#[test]
#[ignore = "live: read-only self-test log read on SG_LIVE_DEVICE (elevated, USB bridge)"]
fn sat_read_self_test_log_parses_real_sector() {
    let Ok(device) = std::env::var("SG_LIVE_DEVICE") else {
        return; // env not set: silent skip
    };
    if device.is_empty() {
        return;
    }
    println!("device: {device}");
    match sg_win::ata::sat_read_self_test_log(&device) {
        Ok((sector, warnings)) => {
            for warning in &warnings {
                println!("transport note: {warning}");
            }
            assert_eq!(sector.len(), 512, "READ LOG returns one 512-byte sector");
            let entries = sg_core::selftest::parse_self_test_log(&sector)
                .expect("the delivered sector parses as a self-test log");
            println!("RESULT: success — {} log entr(y/ies)", entries.len());
            for entry in &entries {
                println!(
                    "entry #{} status {:?} failure {:?} poh {:?} lba {:?}",
                    entry.index,
                    entry.status,
                    entry.failure,
                    entry.power_on_hours,
                    entry.first_error_lba
                );
            }
        }
        Err(err) => {
            println!("RESULT: failure — every transport was rejected");
            println!("reason: {err}");
            panic!("self-test log read failed on {device}: {err}");
        }
    }
}

/// Step 21 live check, FULL RUN: starts a real SHORT self-test on the device
/// named by `SG_LIVE_DEVICE` and polls the log to completion through
/// `run_selftest` (execute + poll orchestration over the sg-win transport).
/// This is NOT read-only — the drive runs a media self-test for a couple of
/// minutes; run it only on the owner's explicit go-ahead, elevated, while
/// the device is otherwise idle (a running drive-side test is refused with
/// the already-in-progress error).
///
/// Known hardware outcome (live run on the owner's USB bridge): the bridge
/// rejects ATA EXECUTE OFF-LINE IMMEDIATE with ILLEGAL REQUEST / ASC 0x24 /
/// ASCQ 0x00 on every passthrough variant while read-only commands (READ
/// DATA, READ LOG, IDENTIFY) pass — the same documented limitation class as
/// SMART RETURN STATUS (step 20). That outcome is NOT a failure of the code:
/// when the error is exactly this pattern (exit-5 `SmartUnavailable` with all
/// four variants rejected `ASC 0x24`), the test prints the verdict and
/// succeeds — it documents the bridge limitation, and the exit-5 degradation
/// contract is the correct outcome. Any other failure still panics.
///
/// ```text
/// set SG_LIVE_DEVICE=\\.\PhysicalDrive1
/// cargo test -p sg-win --test smart_live sat_short_selftest_completes -- --ignored --nocapture
/// ```
#[test]
#[ignore = "live: FULL short self-test on SG_LIVE_DEVICE — only on explicit owner approval"]
fn sat_short_selftest_completes() {
    let Ok(device) = std::env::var("SG_LIVE_DEVICE") else {
        return; // env not set: silent skip
    };
    if device.is_empty() {
        return;
    }
    println!("device: {device}");
    let native = sg_win::NativeSelftestWin;
    let started = std::time::Instant::now();
    let result = sg_core::selftest::run_selftest(
        &device,
        sg_core::selftest::SelftestLevel::Short,
        &native,
        sg_core::selftest::DEFAULT_POLL_INTERVAL,
        sg_core::selftest::default_timeout(sg_core::selftest::SelftestLevel::Short),
    );
    match result {
        Ok((outcome, warnings)) => {
            for warning in &warnings {
                println!("note: {warning}");
            }
            println!(
                "RESULT: {} in {:.1} s",
                sg_core::selftest::exit_code_for_outcome(&outcome).as_u8(),
                started.elapsed().as_secs_f64()
            );
            for line in sg_core::selftest::render_summary(&outcome).lines() {
                println!("{line}");
            }
            assert_eq!(
                outcome.status,
                sg_core::selftest::SelftestStatus::Completed,
                "the owner's archive drive must pass its own short self-test"
            );
        }
        Err(failure) => {
            println!("RESULT: failure — {:?}", failure.error);
            for warning in &failure.warnings {
                println!("note: {warning}");
            }
            let reason = failure.warnings.join("\n");
            if matches!(failure.error, sg_core::SgError::SmartUnavailable)
                && reason.contains("every passthrough variant failed")
                && every_variant_rejected_illegal_request(&reason)
            {
                // The bridge refuses the command itself (ILLEGAL REQUEST /
                // ASC 0x24 on all four transports) — a hardware limitation,
                // not a code failure. The exit-5 degradation contract is the
                // correct outcome; the test documents it and succeeds.
                println!(
                    "RESULT: documented bridge limitation — this bridge does not translate \
                     ATA EXECUTE OFF-LINE IMMEDIATE (ASC 0x24 on all four transports) — same \
                     documented limitation class as SMART RETURN STATUS (step 20); native \
                     self-test is impossible on this bridge; the exit-5 degradation contract \
                     is the correct outcome"
                );
                return;
            }
            panic!("short self-test failed on {device}: {}", failure.error);
        }
    }
}

/// True when the joined failure text names every passthrough variant and each
/// variant's own segment carries `ASC 0x24` (ILLEGAL REQUEST) — i.e. the
/// bridge rejected the CDB itself on all four transports. The matrix failure
/// lists the variants as `[<label>] <failure>; ...` (and the warnings also
/// carry one line per variant), so each label's segment runs from its
/// `[label]` marker to the next variant marker or the end of the text.
fn every_variant_rejected_illegal_request(reason: &str) -> bool {
    const LABELS: [&str; 4] = [
        "SPTD+RW+CDB16",
        "SPTD+RW+CDB12",
        "SPT+RW+CDB16",
        "SPT+RW+CDB12",
    ];
    let marker = |label: &str| reason.find(&format!("[{label}]"));
    LABELS.iter().all(|label| {
        let Some(start) = marker(label) else {
            return false;
        };
        let segment = start + label.len() + 2; // skip past `[<label>]`
        let end = LABELS
            .iter()
            .filter(|other| *other != label)
            .filter_map(|other| marker(other))
            .filter(|pos| *pos > start)
            .min()
            .unwrap_or(reason.len());
        reason[segment..end].contains("ASC 0x24")
    })
}
