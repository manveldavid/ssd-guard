//! Unified native SMART module (DECISIONS.md D6, revision 4): by the
//! device's attachment bus a platform-native reader runs — NVMe → the
//! protocol-specific query; SATA/USB/unclassified → the SAT/ATA
//! pass-through first, then the SNT vendor transports (revision 4,
//! owner direction of 2026-12-05: a USB-attached NVMe drive rejects every
//! ATA command and stornvme is not in the stack — the three known
//! NVMe-over-USB vendor tunnels are the only native way to reach it) — and
//! the outcome maps to the stable exit codes (UX.md §3). There is no
//! subprocess, no embedded payload and no smartctl anywhere in this
//! module (D6-3: the whole smartctl infrastructure was removed).
//!
//! Exit rules (UX.md §3, no new codes): no reader could produce a report →
//! [`SgError::SmartUnavailable`] (5); a report with `passed == false` → 3;
//! a report with passed true/absent → 0. Non-critical NVMe flags
//! (`critical_warning != 0`, spare below threshold) do NOT fail the check —
//! they surface as warnings only.

use serde::Serialize;

use crate::contract::ExitCode;
use crate::disks::format_size;
use crate::error::SgError;
use crate::traits::{BusKind, DeviceProbe};

/// Unified SMART report. Field names and JSON forms are the `smart` result
/// schema (UX.md machine contract) and are pinned by golden tests below;
/// a missing source field serializes as `null`.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SmartReport {
    /// Device string that was queried (e.g. `\\.\PhysicalDrive0`, `/dev/sda`).
    pub device: String,
    /// SMART/health status verdict; `None` when the device could not
    /// confirm it (e.g. the bridge dropped SMART RETURN STATUS — an honest
    /// absence, never synthesized).
    pub passed: Option<bool>,
    /// Drive model (NVMe identify, ATA IDENTIFY DEVICE).
    pub model: Option<String>,
    /// Drive serial number.
    pub serial: Option<String>,
    /// Temperature in °C (NVMe health log, else ATA attribute 194).
    pub temperature_c: Option<i64>,
    /// Power-on hours (NVMe health log, else ATA attribute 9).
    pub power_on_hours: Option<u64>,
    /// NVMe `media_errors`.
    pub media_errors: Option<u64>,
    /// ATA attribute 5 (Reallocated_Sector_Ct) raw_value.
    pub reallocated: Option<u64>,
    /// ATA attribute 199 (UDMA_CRC_Error_Count) raw_value.
    pub udma_crc_errors: Option<u64>,
    /// NVMe `available_spare` (percent).
    pub available_spare_pct: Option<u64>,
    /// User capacity in bytes.
    pub capacity_bytes: Option<u64>,
}

/// Maps a report to the subcommand exit code (UX.md §3): a FAILED smart
/// status is exit 3, everything else that reached a parsed report is exit 0.
pub fn exit_code_for_report(report: &SmartReport) -> ExitCode {
    if matches!(report.passed, Some(false)) {
        ExitCode::SmartFail
    } else {
        ExitCode::Success
    }
}

/// Classified `smart <path>` input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SmartInput {
    /// Already a device path (`\\.\PhysicalDriveN`, `/dev/sdX`) — used as
    /// is, no probe needed.
    Device(String),
    /// Mounted volume letter (`E:`, normalized uppercase) — mapped to a
    /// physical device through a [`DeviceProbe`] (sg-win volume mapping).
    VolumeLetter(String),
}

/// Classifies the `<path>` argument (platform-independent string checks).
pub fn parse_smart_input(path: &str) -> Result<SmartInput, SgError> {
    let trimmed = path.trim();
    if is_device_path(trimmed) {
        return Ok(SmartInput::Device(trimmed.to_owned()));
    }
    if let Some(letter) = drive_letter(trimmed) {
        return Ok(SmartInput::VolumeLetter(letter));
    }
    Err(SgError::InvalidArgs(format!(
        "expected a volume letter (E:, E:\\) or a device path \
         (\\\\.\\PhysicalDriveN, /dev/sdX), got '{path}'"
    )))
}

/// True for raw device paths: `/dev/...` or `\\.\PhysicalDriveN` (digits).
fn is_device_path(path: &str) -> bool {
    if path.starts_with("/dev/") {
        return true;
    }
    match path.strip_prefix(r"\\.\PhysicalDrive") {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

/// Recognizes a drive-letter volume (`E`, `E:`, `E:\`, `E:/`) and normalizes
/// it to `"E:"`. Anything longer than a letter + separator is still treated
/// as that volume's letter (same convention as the sg-win backend).
fn drive_letter(path: &str) -> Option<String> {
    let mut chars = path.chars();
    let first = chars.next()?;
    if !first.is_ascii_alphabetic() {
        return None;
    }
    let rest = chars.as_str();
    if !(rest.is_empty()
        || rest.starts_with(':')
        || rest.starts_with('\\')
        || rest.starts_with('/'))
    {
        return None;
    }
    Some(format!("{}:", first.to_ascii_uppercase()))
}

/// Resolves the `<path>` argument to the device string for the SMART query:
/// volume letters go through the platform [`DeviceProbe`] (sg-win maps the
/// letter to `\\.\PhysicalDriveN` via its volume mapping); device paths pass
/// through unchanged.
pub fn resolve_device(path: &str, probe: &dyn DeviceProbe) -> Result<String, SgError> {
    match parse_smart_input(path)? {
        SmartInput::Device(device) => Ok(device),
        SmartInput::VolumeLetter(letter) => {
            let devices = probe.list_devices()?;
            devices
                .iter()
                .find(|device| {
                    device
                        .letters
                        .iter()
                        .any(|l| l.eq_ignore_ascii_case(&letter))
                })
                .map(|device| device.id.as_str().to_owned())
                .ok_or_else(|| {
                    SgError::Other(format!(
                        "volume {letter} does not map to any physical device"
                    ))
                })
        }
    }
}

/// Human-readable summary (UX.md tone rules stay with the verdict engine;
/// this is the factual part). Missing fields are not printed at all.
pub fn render_summary(report: &SmartReport) -> String {
    let mut lines = vec![format!("Device: {}", report.device)];
    match (&report.model, &report.serial) {
        (Some(model), Some(serial)) => lines.push(format!("Model: {model} (S/N {serial})")),
        (Some(model), None) => lines.push(format!("Model: {model}")),
        (None, Some(serial)) => lines.push(format!("Serial number: {serial}")),
        (None, None) => {}
    }
    lines.push(match report.passed {
        Some(true) => "Health: PASSED".to_owned(),
        Some(false) => "Health: FAILED".to_owned(),
        None => "Health: unknown".to_owned(),
    });
    if let Some(temperature) = report.temperature_c {
        lines.push(format!("Temperature: {temperature} C"));
    }
    if let Some(hours) = report.power_on_hours {
        lines.push(format!("Power-on hours: {hours}"));
    }
    if let Some(reallocated) = report.reallocated {
        lines.push(format!("Reallocated sectors: {reallocated}"));
    }
    if let Some(crc) = report.udma_crc_errors {
        lines.push(format!("UDMA CRC errors: {crc}"));
    }
    if let Some(media) = report.media_errors {
        lines.push(format!("Media errors: {media}"));
    }
    if let Some(spare) = report.available_spare_pct {
        lines.push(format!("Available spare: {spare}%"));
    }
    if let Some(capacity) = report.capacity_bytes {
        lines.push(format!("Capacity: {}", format_size(capacity)));
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// Native sources (DECISIONS.md D6, revision 3): exactly one reader by bus.
// ---------------------------------------------------------------------------

/// Tag of the winning source, carried as a warning so reports show where the
/// data came from (step 14a: "какие источники попробованы — в warnings").
pub const SOURCE_NVME_NATIVE: &str = "SMART source: native NVMe (IOCTL_STORAGE_QUERY_PROPERTY)";
pub const SOURCE_SAT_NATIVE: &str = "SMART source: native SAT/ATA pass-through";
pub const SOURCE_SNT_NATIVE: &str = "SMART source: native SNT (NVMe-over-USB vendor transport)";

/// Platform-native SMART provider (D6-3): implemented by the platform backend
/// (sg-win) and attached in main.rs, so sg-core stays free of platform code.
/// Every failure is a `Result::Err` — the by-bus selection degrades to
/// [`SgError::SmartUnavailable`].
pub trait NativeSmart {
    /// NVMe SMART/Health log read natively (sg-win nvme.rs). Returns the
    /// report plus non-fatal warnings (`critical_warning != 0` and spare
    /// below threshold ride as warnings — UX.md step-4 semantics; exit 3
    /// stays reserved for an explicit failed status).
    fn nvme_health(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError>;

    /// Best-effort SAT/ATA pass-through read (sg-win ata.rs).
    fn sat_smart(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError>;

    /// Best-effort SNT (NVMe-over-USB) vendor-transport read (sg-win
    /// snt.rs): the three known bridge tunnels (Realtek, ASMedia, JMicron)
    /// are tried until one delivers the NVMe health log. Runs only after
    /// the SAT pass-through failed on a non-NVMe bus (revision 4).
    fn snt_smart(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError>;
}

/// Everything the native selection needs beyond the device string. Built in
/// main.rs: the attachment bus comes from the platform probe, the readers
/// from the platform backend (a backend may expose any subset; sg-linux
/// implements none of the three today).
#[derive(Default)]
pub struct SmartSources<'a> {
    /// Native NVMe reader; runs ONLY on a known-NVMe bus (stornvme does not
    /// translate SAT).
    pub nvme_native: Option<&'a dyn NativeSmart>,
    /// Native SAT/ATA reader; runs first on every non-NVMe (or
    /// unclassified) bus.
    pub sat_native: Option<&'a dyn NativeSmart>,
    /// Native SNT (NVMe-over-USB) reader; runs on a non-NVMe bus after the
    /// SAT pass-through failed (revision 4 — the USB-attached-NVMe case).
    pub snt_native: Option<&'a dyn NativeSmart>,
    /// Attachment bus of the resolved device (from the probe). `Some(Nvme)`
    /// selects the NVMe reader; Sata/Usb/Unknown/unclassified select the
    /// SAT reader, falling back to the SNT reader on failure.
    pub bus: Option<BusKind>,
}

/// Whole-selection failure: the degradation error plus the reason(s)
/// collected (UX.md §3: all reasons ride in `warnings`).
#[derive(Debug)]
pub struct SmartChainFailure {
    /// Always [`SgError::SmartUnavailable`] (exit 5) when no data arrived.
    pub error: SgError,
    /// Why the selected reader was absent or failed.
    pub warnings: Vec<String>,
}

/// Runs the D6 (revision 4) native selection for `device`. A known-NVMe
/// bus runs exactly one reader (the NVMe query); every other bus runs the
/// SAT pass-through first, falling back to the SNT vendor transports on
/// failure (a USB-attached NVMe drive rejects every ATA command, and a
/// failed SAT tells nothing about which tunnel — if any — reaches the
/// drive behind the bridge). A successful report comes back with the
/// source tag plus its own notes; a total failure yields
/// [`SmartChainFailure`] with [`SgError::SmartUnavailable`] (exit 5 in
/// subcommands; in the wizard a warning, checks continue) carrying every
/// reason collected along the way.
pub fn smart_report(
    device: &str,
    sources: &SmartSources<'_>,
) -> Result<(SmartReport, Vec<String>), SmartChainFailure> {
    let mut warnings = Vec::new();
    if sources.bus == Some(BusKind::Nvme) {
        if let Some(report) = run_reader(
            sources.nvme_native,
            device,
            |native, device| native.nvme_health(device),
            SOURCE_NVME_NATIVE,
            "native NVMe query",
            &mut warnings,
        ) {
            return Ok((report, std::mem::take(&mut warnings)));
        }
        if sources.nvme_native.is_none() {
            warnings
                .push("device is NVMe but no native NVMe SMART provider is attached".to_owned());
        }
        return Err(SmartChainFailure {
            error: SgError::SmartUnavailable,
            warnings,
        });
    }
    // Non-NVMe (or unclassified) bus: SAT first — the majority of USB
    // bridges are SATA bridges speaking SAT — then the SNT vendor
    // transports (revision 4).
    if let Some(report) = run_reader(
        sources.sat_native,
        device,
        |native, device| native.sat_smart(device),
        SOURCE_SAT_NATIVE,
        "native SAT/ATA pass-through query",
        &mut warnings,
    ) {
        return Ok((report, std::mem::take(&mut warnings)));
    }
    if let Some(report) = run_reader(
        sources.snt_native,
        device,
        |native, device| native.snt_smart(device),
        SOURCE_SNT_NATIVE,
        "native SNT (NVMe-over-USB) query",
        &mut warnings,
    ) {
        return Ok((report, std::mem::take(&mut warnings)));
    }
    if sources.sat_native.is_none() && sources.snt_native.is_none() {
        warnings.push("no native SAT/ATA or SNT SMART provider is attached".to_owned());
    }
    Err(SmartChainFailure {
        error: SgError::SmartUnavailable,
        warnings,
    })
}

/// Runs one reader (if attached): a report gets the source tag plus the
/// reader's own notes appended to `warnings`; a failure appends the
/// reason. `None` means "this reader produced nothing" — the caller
/// decides whether another reader follows (absence of the reader itself
/// is silent here; the caller owns the "no provider attached" notes).
fn run_reader(
    reader: Option<&dyn NativeSmart>,
    device: &str,
    call: impl Fn(&dyn NativeSmart, &str) -> Result<(SmartReport, Vec<String>), SgError>,
    source_tag: &str,
    reader_name: &str,
    warnings: &mut Vec<String>,
) -> Option<SmartReport> {
    let native = reader?;
    match call(native, device) {
        Ok((report, mut source_warnings)) => {
            warnings.push(source_tag.to_owned());
            warnings.append(&mut source_warnings);
            Some(report)
        }
        Err(err) => {
            warnings.push(format!("{reader_name} failed: {err}"));
            None
        }
    }
}

/// Hint carried by the `selftest` subcommand for NVMe devices (D6-3, step
/// 21): the native self-test exists for SATA/USB (SAT EXECUTE OFF-LINE +
/// READ LOG, sg-win ata.rs) but stornvme does not translate SAT, so NVMe
/// drives degrade honestly (exit 5) until a protocol-native self-test lands
/// (backlog).
pub const SELFTEST_NOT_IMPLEMENTED_WARNING: &str =
    "native self-test is not implemented for NVMe devices yet (backlog)";

#[cfg(test)]
mod tests {
    use super::*;

    fn ata_report() -> SmartReport {
        SmartReport {
            device: r"\\.\PhysicalDrive1".to_owned(),
            passed: Some(true),
            model: Some("Samsung SSD 860 EVO 2TB".to_owned()),
            serial: Some("S4ZBNB0N511206J".to_owned()),
            temperature_c: Some(34),
            power_on_hours: Some(8760),
            media_errors: None,
            reallocated: Some(0),
            udma_crc_errors: Some(0),
            available_spare_pct: None,
            capacity_bytes: Some(2_000_398_934_016),
        }
    }

    fn nvme_report() -> SmartReport {
        SmartReport {
            device: "/dev/nvme0".to_owned(),
            passed: Some(true),
            model: Some("Samsung SSD 990 PRO 1TB".to_owned()),
            serial: Some("S6Z1NJ0TA12345L".to_owned()),
            temperature_c: Some(41),
            power_on_hours: Some(1234),
            media_errors: Some(0),
            reallocated: None,
            udma_crc_errors: None,
            available_spare_pct: Some(100),
            capacity_bytes: Some(512_110_190_592),
        }
    }

    #[test]
    fn golden_ata_result_json() {
        // Pins the `smart` result schema (UX.md): exact key set, value forms
        // and null for absent fields. Keys follow serde_json's deterministic
        // sorted-map order — the convention pinned since step 2.
        let wire = serde_json::to_value(ata_report()).unwrap();
        let golden = r#"{"available_spare_pct":null,"capacity_bytes":2000398934016,"device":"\\\\.\\PhysicalDrive1","media_errors":null,"model":"Samsung SSD 860 EVO 2TB","passed":true,"power_on_hours":8760,"reallocated":0,"serial":"S4ZBNB0N511206J","temperature_c":34,"udma_crc_errors":0}"#;
        assert_eq!(serde_json::to_string(&wire).unwrap(), golden);
    }

    #[test]
    fn golden_nvme_result_json() {
        let wire = serde_json::to_value(nvme_report()).unwrap();
        let golden = r#"{"available_spare_pct":100,"capacity_bytes":512110190592,"device":"/dev/nvme0","media_errors":0,"model":"Samsung SSD 990 PRO 1TB","passed":true,"power_on_hours":1234,"reallocated":null,"serial":"S6Z1NJ0TA12345L","temperature_c":41,"udma_crc_errors":null}"#;
        assert_eq!(serde_json::to_string(&wire).unwrap(), golden);
    }

    #[test]
    fn passed_rules_map_to_exit_codes() {
        // passed == false → exit 3; passed true/absent → exit 0.
        let mut report = ata_report();
        assert_eq!(exit_code_for_report(&report), ExitCode::Success);
        report.passed = Some(false);
        assert_eq!(exit_code_for_report(&report), ExitCode::SmartFail);
        assert_eq!(exit_code_for_report(&report).as_u8(), 3);
        report.passed = None;
        assert_eq!(exit_code_for_report(&report), ExitCode::Success);
    }

    #[test]
    fn smart_input_classification() {
        assert_eq!(
            parse_smart_input("E:\\").unwrap(),
            SmartInput::VolumeLetter("E:".to_owned())
        );
        assert_eq!(
            parse_smart_input(" e:/ ").unwrap(),
            SmartInput::VolumeLetter("E:".to_owned())
        );
        assert_eq!(
            parse_smart_input(r"\\.\PhysicalDrive3").unwrap(),
            SmartInput::Device(r"\\.\PhysicalDrive3".to_owned())
        );
        assert_eq!(
            parse_smart_input("/dev/sda").unwrap(),
            SmartInput::Device("/dev/sda".to_owned())
        );
        assert_eq!(
            parse_smart_input("/dev/nvme0n1").unwrap(),
            SmartInput::Device("/dev/nvme0n1".to_owned())
        );
        assert!(parse_smart_input("PhysicalDrive0").is_err());
        assert!(parse_smart_input("").is_err());
        assert!(parse_smart_input("archive volume").is_err());
    }

    struct MockProbe {
        devices: Vec<crate::traits::DeviceInfo>,
    }

    impl DeviceProbe for MockProbe {
        fn list_devices(&self) -> Result<Vec<crate::traits::DeviceInfo>, SgError> {
            Ok(self.devices.clone())
        }

        fn volume_identity(
            &self,
            _volume: &crate::traits::VolumePath,
        ) -> Result<crate::traits::DiskIdentity, SgError> {
            Err(SgError::Unimplemented("not needed here".to_owned()))
        }
    }

    fn mock_probe() -> MockProbe {
        MockProbe {
            devices: vec![crate::traits::DeviceInfo {
                id: crate::traits::DeviceId::new(r"\\.\PhysicalDrive0"),
                kind: crate::traits::MediaKind::Ssd,
                bus: crate::traits::BusKind::Nvme,
                size_bytes: Some(512_110_190_592),
                letters: vec!["C:".to_owned()],
                label: None,
            }],
        }
    }

    #[test]
    fn resolve_letter_via_probe() {
        let probe = mock_probe();
        assert_eq!(
            resolve_device("C:\\", &probe).unwrap(),
            r"\\.\PhysicalDrive0"
        );
        assert_eq!(resolve_device("c", &probe).unwrap(), r"\\.\PhysicalDrive0");
    }

    #[test]
    fn resolve_unknown_letter_is_an_error() {
        let probe = mock_probe();
        let error = resolve_device("Q:\\", &probe).unwrap_err();
        assert!(error.to_string().contains("does not map"));
        assert_eq!(error.exit_code(), ExitCode::ExecutionError);
    }

    #[test]
    fn resolve_device_paths_pass_through() {
        let probe = mock_probe();
        assert_eq!(
            resolve_device(r"\\.\PhysicalDrive0", &probe).unwrap(),
            r"\\.\PhysicalDrive0"
        );
        assert_eq!(resolve_device("/dev/sdz", &probe).unwrap(), "/dev/sdz");
    }

    #[test]
    fn resolve_invalid_input_is_invalid_args() {
        let probe = mock_probe();
        let error = resolve_device("not a path", &probe).unwrap_err();
        assert!(matches!(error, SgError::InvalidArgs(_)));
        assert_eq!(error.exit_code(), ExitCode::ExecutionError);
    }

    #[test]
    fn summary_prints_present_and_skips_missing_fields() {
        let summary = render_summary(&ata_report());
        assert!(summary.contains(r"Device: \\.\PhysicalDrive1"));
        assert!(summary.contains("Model: Samsung SSD 860 EVO 2TB (S/N S4ZBNB0N511206J)"));
        assert!(summary.contains("Health: PASSED"));
        assert!(summary.contains("Temperature: 34 C"));
        assert!(summary.contains("Power-on hours: 8760"));
        assert!(summary.contains("Reallocated sectors: 0"));
        assert!(summary.contains("UDMA CRC errors: 0"));
        assert!(summary.contains("Capacity: 2 TB"));
        // NVMe-only fields are absent → not printed.
        assert!(!summary.contains("Media errors"));
        assert!(!summary.contains("Available spare"));

        let summary = render_summary(&nvme_report());
        assert!(summary.contains("Media errors: 0"));
        assert!(summary.contains("Available spare: 100%"));
        assert!(!summary.contains("Reallocated"));
        assert!(!summary.contains("UDMA CRC"));
    }

    #[test]
    fn summary_shows_fail_and_unknown_health() {
        let mut report = SmartReport {
            device: "dev".to_owned(),
            passed: Some(false),
            model: None,
            serial: None,
            temperature_c: None,
            power_on_hours: None,
            media_errors: None,
            reallocated: None,
            udma_crc_errors: None,
            available_spare_pct: None,
            capacity_bytes: None,
        };
        assert!(render_summary(&report).contains("Health: FAILED"));
        report.passed = None;
        assert!(render_summary(&report).contains("Health: unknown"));
    }
}

/// Native-selection tests: the by-bus routing is the D6-3 core — exactly one
/// reader per query, fully hermetic over mocks.
#[cfg(test)]
mod selection_tests {
    use super::*;
    use std::cell::Cell;

    /// Reader mock: programmable outcomes per method, call counters.
    struct MockNative {
        nvme_ok: Option<bool>,
        sat_ok: Option<bool>,
        snt_ok: Option<bool>,
        nvme_calls: Cell<u32>,
        sat_calls: Cell<u32>,
        snt_calls: Cell<u32>,
    }

    impl MockNative {
        fn with_nvme_ok() -> Self {
            Self {
                nvme_ok: Some(true),
                sat_ok: None,
                snt_ok: None,
                nvme_calls: Cell::new(0),
                sat_calls: Cell::new(0),
                snt_calls: Cell::new(0),
            }
        }

        fn failing() -> Self {
            Self {
                nvme_ok: Some(false),
                sat_ok: Some(false),
                snt_ok: Some(false),
                nvme_calls: Cell::new(0),
                sat_calls: Cell::new(0),
                snt_calls: Cell::new(0),
            }
        }

        fn with_sat_ok() -> Self {
            Self {
                nvme_ok: None,
                sat_ok: Some(true),
                snt_ok: None,
                nvme_calls: Cell::new(0),
                sat_calls: Cell::new(0),
                snt_calls: Cell::new(0),
            }
        }

        /// SAT fails, SNT succeeds — the USB-attached-NVMe shape the
        /// revision-4 fallback exists for.
        fn sat_fails_snt_ok() -> Self {
            Self {
                nvme_ok: None,
                sat_ok: Some(false),
                snt_ok: Some(true),
                nvme_calls: Cell::new(0),
                sat_calls: Cell::new(0),
                snt_calls: Cell::new(0),
            }
        }
    }

    fn mock_report(device: &str) -> SmartReport {
        SmartReport {
            device: device.to_owned(),
            passed: Some(true),
            model: Some("Mock SSD".to_owned()),
            serial: None,
            temperature_c: Some(30),
            power_on_hours: Some(1),
            media_errors: None,
            reallocated: None,
            udma_crc_errors: None,
            available_spare_pct: Some(100),
            capacity_bytes: None,
        }
    }

    impl NativeSmart for MockNative {
        fn nvme_health(&self, _device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
            self.nvme_calls.set(self.nvme_calls.get() + 1);
            match self.nvme_ok {
                Some(true) => Ok((mock_report("nvme-mock"), vec!["mock nvme note".to_owned()])),
                Some(false) => Err(SgError::Other("nvme ioctl failed".to_owned())),
                None => Err(SgError::Unimplemented("no nvme mock".to_owned())),
            }
        }

        fn sat_smart(&self, _device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
            self.sat_calls.set(self.sat_calls.get() + 1);
            match self.sat_ok {
                Some(true) => Ok((mock_report("sat-mock"), Vec::new())),
                Some(false) => Err(SgError::Other("sat ioctl failed".to_owned())),
                None => Err(SgError::Unimplemented("no sat mock".to_owned())),
            }
        }

        fn snt_smart(&self, _device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
            self.snt_calls.set(self.snt_calls.get() + 1);
            match self.snt_ok {
                Some(true) => Ok((mock_report("snt-mock"), vec!["mock snt note".to_owned()])),
                Some(false) => Err(SgError::Other("snt bridge rejected".to_owned())),
                None => Err(SgError::Unimplemented("no snt mock".to_owned())),
            }
        }
    }

    #[test]
    fn nvme_bus_runs_only_the_nvme_reader() {
        let native = MockNative::with_nvme_ok();
        let sources = SmartSources {
            nvme_native: Some(&native),
            sat_native: Some(&native),
            snt_native: Some(&native),
            bus: Some(BusKind::Nvme),
        };
        let (report, warnings) = smart_report("dev", &sources).unwrap();
        assert_eq!(report.device, "nvme-mock");
        assert_eq!(native.nvme_calls.get(), 1);
        assert_eq!(native.sat_calls.get(), 0, "SAT must not run on NVMe bus");
        assert_eq!(native.snt_calls.get(), 0, "SNT must not run on NVMe bus");
        assert!(warnings.contains(&SOURCE_NVME_NATIVE.to_owned()));
        assert!(warnings.contains(&"mock nvme note".to_owned()));
    }

    #[test]
    fn non_nvme_buses_run_only_the_sat_reader() {
        for bus in [
            BusKind::Sata,
            BusKind::Usb,
            BusKind::Unknown,
            BusKind::Other,
        ] {
            let native = MockNative::with_sat_ok();
            let sources = SmartSources {
                nvme_native: Some(&native),
                sat_native: Some(&native),
                snt_native: Some(&native),
                bus: Some(bus),
            };
            let (report, warnings) = smart_report("dev", &sources).unwrap();
            assert_eq!(report.device, "sat-mock");
            assert_eq!(native.nvme_calls.get(), 0, "NVMe reader is NVMe-bus only");
            assert_eq!(native.sat_calls.get(), 1);
            assert_eq!(native.snt_calls.get(), 0, "SAT success short-circuits SNT");
            assert!(warnings.contains(&SOURCE_SAT_NATIVE.to_owned()));
        }
    }

    #[test]
    fn sat_failure_falls_back_to_the_snt_transports() {
        // The revision-4 core: SAT fails (the ATA commands cannot reach an
        // NVMe drive behind the bridge) → the SNT tunnels run, and their
        // report wins with the SAT failure reason preserved in warnings.
        for bus in [
            BusKind::Usb,
            BusKind::Unknown,
            BusKind::Other,
            BusKind::Sata,
        ] {
            let native = MockNative::sat_fails_snt_ok();
            let sources = SmartSources {
                nvme_native: Some(&native),
                sat_native: Some(&native),
                snt_native: Some(&native),
                bus: Some(bus),
            };
            let (report, warnings) = smart_report("dev", &sources).unwrap();
            assert_eq!(report.device, "snt-mock");
            assert_eq!(native.sat_calls.get(), 1);
            assert_eq!(native.snt_calls.get(), 1);
            assert!(warnings.contains(&SOURCE_SNT_NATIVE.to_owned()));
            assert!(
                warnings
                    .iter()
                    .any(|w| w.contains("native SAT/ATA pass-through query failed")),
                "SAT reason must survive: {warnings:?}"
            );
            assert!(warnings.contains(&"mock snt note".to_owned()));
        }
    }

    #[test]
    fn sat_absence_leaves_snt_as_the_first_reader() {
        // A backend without a SAT reader still gets the SNT shot.
        let native = MockNative::sat_fails_snt_ok();
        let sources = SmartSources {
            nvme_native: None,
            sat_native: None,
            snt_native: Some(&native),
            bus: Some(BusKind::Usb),
        };
        let (report, _) = smart_report("dev", &sources).unwrap();
        assert_eq!(report.device, "snt-mock");
        assert_eq!(native.snt_calls.get(), 1);
    }

    #[test]
    fn unclassified_bus_attempts_sat() {
        // bus == None (the probe could not classify) → SAT attempt; a doomed
        // NVMe guess would only add noise, stornvme does not speak SAT
        // anyway — but an unclassified device may still sit on SATA.
        let native = MockNative::with_sat_ok();
        let sources = SmartSources {
            nvme_native: Some(&native),
            sat_native: Some(&native),
            snt_native: Some(&native),
            bus: None,
        };
        let (report, _) = smart_report(r"\\.\PhysicalDrive4", &sources).unwrap();
        assert_eq!(report.device, "sat-mock");
        assert_eq!(native.nvme_calls.get(), 0);
        assert_eq!(native.sat_calls.get(), 1);
        assert_eq!(native.snt_calls.get(), 0);
    }

    #[test]
    fn missing_reader_degrades_to_smart_unavailable() {
        // NVMe bus without an NVMe reader.
        let sources = SmartSources {
            nvme_native: None,
            sat_native: None,
            snt_native: None,
            bus: Some(BusKind::Nvme),
        };
        let failure = smart_report("dev", &sources).unwrap_err();
        assert!(matches!(failure.error, SgError::SmartUnavailable));
        assert_eq!(failure.error.exit_code(), ExitCode::SmartUnavailable);
        assert!(
            failure
                .warnings
                .iter()
                .any(|w| w.contains("no native NVMe SMART provider")),
            "got: {:?}",
            failure.warnings
        );

        // Non-NVMe bus without any non-NVMe reader.
        let sources = SmartSources {
            nvme_native: None,
            sat_native: None,
            snt_native: None,
            bus: Some(BusKind::Usb),
        };
        let failure = smart_report("dev", &sources).unwrap_err();
        assert!(matches!(failure.error, SgError::SmartUnavailable));
        assert!(
            failure
                .warnings
                .iter()
                .any(|w| w.contains("no native SAT/ATA or SNT SMART provider")),
            "got: {:?}",
            failure.warnings
        );
    }

    #[test]
    fn reader_failure_degrades_to_smart_unavailable_with_reason() {
        let native = MockNative::failing();
        let sources = SmartSources {
            nvme_native: Some(&native),
            sat_native: Some(&native),
            snt_native: Some(&native),
            bus: Some(BusKind::Nvme),
        };
        let failure = smart_report("dev", &sources).unwrap_err();
        assert!(matches!(failure.error, SgError::SmartUnavailable));
        assert_eq!(failure.error.exit_code(), ExitCode::SmartUnavailable);
        assert!(
            failure
                .warnings
                .iter()
                .any(|w| w.contains("native NVMe query failed")),
            "got: {:?}",
            failure.warnings
        );

        // SATA bus with every reader failing: both reasons ride (SAT first,
        // then the SNT transports).
        let sources = SmartSources {
            nvme_native: Some(&native),
            sat_native: Some(&native),
            snt_native: Some(&native),
            bus: Some(BusKind::Sata),
        };
        let failure = smart_report("dev", &sources).unwrap_err();
        assert!(matches!(failure.error, SgError::SmartUnavailable));
        assert_eq!(native.sat_calls.get(), 1);
        assert_eq!(native.snt_calls.get(), 1);
        assert!(
            failure
                .warnings
                .iter()
                .any(|w| w.contains("native SAT/ATA pass-through query failed")),
            "got: {:?}",
            failure.warnings
        );
        assert!(
            failure
                .warnings
                .iter()
                .any(|w| w.contains("native SNT (NVMe-over-USB) query failed")),
            "got: {:?}",
            failure.warnings
        );
    }
}
