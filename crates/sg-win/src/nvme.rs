//! Native NVMe SMART/Health (DECISIONS.md D6-3, ARCHITECTURE.md sg-win):
//! `IOCTL_STORAGE_QUERY_PROPERTY` with protocol-specific data
//! (`ProtocolType = Nvme`, `DataType = LogPage`, log page `0x02`) against
//! `\\.\PhysicalDriveN`, opened with query-only access — no elevation needed
//! (the same handle policy as the probe).
//!
//! Wire layout (MS "Working with NVMe devices"): the output buffer is a
//! STORAGE_PROTOCOL_DATA_DESCRIPTOR; the health-log payload starts at
//! `ProtocolDataOffset` relative to the beginning of its
//! `ProtocolSpecificData` member — i.e. right after the descriptor header
//! (request `ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)`).
//!
//! The 512-byte log is parsed per the NVMe Base Specification "SMART / Health
//! Information" (little-endian; temperatures are INTEGER Kelvin — smartctl's
//! JSON shows Celsius, we convert with `K − 273.15` rounded).
//!
//! Mapping into [`SmartReport`] (step 14a): `available_spare` →
//! `available_spare_pct`, media errors, power-on hours, capacity from the
//! device length. `percentage_used` is not surfaced: the wear field was
//! removed by the owner decision of 2026-12-04 (uninterpretable on SATA —
//! see [`SmartReport`]). `critical_warning != 0` and spare below
//! threshold are WARNINGS only (exit 3 stays reserved for an explicit failed
//! status — UX.md step-4 semantics). The NVMe health log has no pass/fail
//! bit, so `passed` is reported as `Some(true)`; healthiness is judged by
//! `critical_warning == 0` (documented decision of the step 14a revision).
//!
//! Vendor reality check (documented in the step 14a report): the header
//! fields (critical warning, temperature, spare, percentage used) parse
//! spec-conform on the development machine (UMIS RPJYJ512MKN1QWY, Maxio
//! firmware). Its COUNTER area deviates: the spec Power-On-Hours slot holds
//! the high bytes of a fast (per-second) IO counter, while a minutes-based
//! counter sits at the error-log-entries position. Such non-conform POH
//! values exceed [`POH_PLAUSIBLE_MAX`], get the high-halfword normalization
//! and carry an explicit warning — the report never presents them as
//! trustworthy hours.

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
use windows::Win32::System::Ioctl::{
    NVMeDataTypeLogPage, PropertyStandardQuery, ProtocolTypeNvme,
    StorageDeviceProtocolSpecificProperty, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
    IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_QUERY_PROPERTY, STORAGE_PROTOCOL_DATA_DESCRIPTOR,
    STORAGE_PROTOCOL_SPECIFIC_DATA,
};

use sg_core::error::SgError;
use sg_core::smart::SmartReport;

use crate::probe::{
    as_bytes, issue_ioctl, open_device, physical_drive_number, query_storage_identity,
};

/// NVMe SMART/Health log page identifier (NVMe spec Get Log Page — 0x02).
pub const NVME_LOG_PAGE_HEALTH_INFO: u32 = 0x02;

/// Size of one SMART/Health log page.
const HEALTH_LEN: usize = 512;

/// FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters): the protocol
/// data starts right after the fixed 8-byte header.
const QUERY_HEADER_LEN: usize = 8;

/// Offset of the health-log payload in the output buffer: the echoed
/// STORAGE_PROTOCOL_DATA_DESCRIPTOR header (Version, Size, then the 40-byte
/// STORAGE_PROTOCOL_SPECIFIC_DATA).
fn health_output_header_len() -> usize {
    std::mem::size_of::<STORAGE_PROTOCOL_DATA_DESCRIPTOR>()
}

/// Parsed NVMe SMART/Health log (NVMe Base Spec §5.14 field offsets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NvmeHealth {
    /// Critical warnings bitmask (bit 0: spare below threshold, 1: thermal,
    /// 2: reliability degraded, 3: read-only, 4: volatile memory backup fail).
    pub critical_warning: u8,
    /// Composite temperature, INTEGER Kelvin.
    pub temperature_kelvin: u16,
    /// Available spare capacity, percent.
    pub available_spare: u8,
    /// Available spare threshold, percent (vendor-set).
    pub available_spare_threshold: u8,
    /// Percentage of rated endurance used (0..=10000; 0xFFFF = unknown).
    pub percentage_used: u8,
    /// Data units read (128-bit counter; low 64 bits kept).
    pub data_units_read: u64,
    /// Data units written (128-bit counter; low 64 bits kept).
    pub data_units_written: u64,
    /// Power-on hours.
    pub power_on_hours: u32,
    /// Unsafe shutdowns.
    pub unsafe_shutdowns: u32,
    /// Media and data integrity errors.
    pub media_errors: u64,
}

// Field offsets in the 512-byte log page (little-endian).
const OFF_CRITICAL_WARNING: usize = 0; // u8
const OFF_TEMPERATURE: usize = 1; // u16 Kelvin
const OFF_AVAILABLE_SPARE: usize = 3; // u8
const OFF_AVAILABLE_SPARE_THRESHOLD: usize = 4; // u8
const OFF_PERCENTAGE_USED: usize = 5; // u8
const OFF_DATA_UNITS_READ: usize = 6; // 16-byte counter, low 8 used
const OFF_DATA_UNITS_WRITTEN: usize = 24; // 16-byte counter, low 8 used
const OFF_POWER_ON_HOURS: usize = 78; // u32
const OFF_UNSAFE_SHUTDOWNS: usize = 82; // u32
const OFF_MEDIA_ERRORS: usize = 86; // u64
/// Minimum length for a meaningful parse (through media_errors).
const MIN_HEALTH_LEN: usize = OFF_MEDIA_ERRORS + 8;

/// Parses the NVMe SMART/Health log page; `None` when the buffer is shorter
/// than the required fields.
pub fn parse_health_log(bytes: &[u8]) -> Option<NvmeHealth> {
    if bytes.len() < MIN_HEALTH_LEN {
        return None;
    }
    let le16 = |off: usize| u16::from_le_bytes([bytes[off], bytes[off + 1]]);
    let le32 = |off: usize| {
        u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]])
    };
    let le64 = |off: usize| {
        u64::from_le_bytes([
            bytes[off],
            bytes[off + 1],
            bytes[off + 2],
            bytes[off + 3],
            bytes[off + 4],
            bytes[off + 5],
            bytes[off + 6],
            bytes[off + 7],
        ])
    };
    Some(NvmeHealth {
        critical_warning: bytes[OFF_CRITICAL_WARNING],
        temperature_kelvin: le16(OFF_TEMPERATURE),
        available_spare: bytes[OFF_AVAILABLE_SPARE],
        available_spare_threshold: bytes[OFF_AVAILABLE_SPARE_THRESHOLD],
        percentage_used: bytes[OFF_PERCENTAGE_USED],
        data_units_read: le64(OFF_DATA_UNITS_READ),
        data_units_written: le64(OFF_DATA_UNITS_WRITTEN),
        power_on_hours: le32(OFF_POWER_ON_HOURS),
        unsafe_shutdowns: le32(OFF_UNSAFE_SHUTDOWNS),
        media_errors: le64(OFF_MEDIA_ERRORS),
    })
}

/// NVMe composite temperature (integer Kelvin) → Celsius. Matches smartctl's
/// rounding of `K − 273.15`.
pub fn temperature_kelvin_to_c(kelvin: u16) -> i64 {
    (f64::from(kelvin) - 273.15).round() as i64
}

/// Builds the 48-byte STORAGE_PROPERTY_QUERY input for the health-log query:
/// 8-byte header (PropertyId = StorageDeviceProtocolSpecificProperty,
/// QueryType = PropertyStandardQuery) followed by the
/// STORAGE_PROTOCOL_SPECIFIC_DATA (ProtocolType = Nvme, DataType = LogPage,
/// request value = health log page, `ProtocolDataOffset` = size of the
/// protocol struct — the payload lands after the echoed protocol header in
/// the output descriptor, `ProtocolDataLength` = 512).
fn health_query_input() -> Vec<u8> {
    let protocol = STORAGE_PROTOCOL_SPECIFIC_DATA {
        ProtocolType: ProtocolTypeNvme,
        DataType: NVMeDataTypeLogPage.0 as u32,
        ProtocolDataRequestValue: NVME_LOG_PAGE_HEALTH_INFO,
        ProtocolDataRequestSubValue: 0,
        ProtocolDataOffset: std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>() as u32,
        ProtocolDataLength: HEALTH_LEN as u32,
        FixedProtocolReturnData: 0,
        ProtocolDataRequestSubValue2: 0,
        ProtocolDataRequestSubValue3: 0,
        ProtocolDataRequestSubValue4: 0,
    };
    let mut input =
        vec![0u8; QUERY_HEADER_LEN + std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>()];
    input[0..4].copy_from_slice(&StorageDeviceProtocolSpecificProperty.0.to_ne_bytes());
    input[4..8].copy_from_slice(&PropertyStandardQuery.0.to_ne_bytes());
    input[QUERY_HEADER_LEN..].copy_from_slice(as_bytes(&protocol));
    input
}

/// Plausibility cap for the Power On Hours field: a u32 above this (~189
/// years powered 24/7) cannot be plain hours — the firmware packs some other
/// counter into the field (observed live on UMIS/Maxio firmware: the spec
/// slot holds the high bytes of a fast IO counter).
pub const POH_PLAUSIBLE_MAX: u32 = 0x00FF_FFFF;

/// Normalizes the Power On Hours field (NVMe spec: a u32 of hours). Some
/// vendor firmwares pack the u32 as `[minutes u16][hours u16]`, so a value
/// like 0x64F8_0000 decodes to 25848 hours, not 1.7 billion. A raw u32 above
/// [`POH_PLAUSIBLE_MAX`] cannot be plain hours — the high halfword is used
/// (the caller also warns about the non-conform value). Values within the
/// plausible hour range pass through unchanged.
pub fn normalize_power_on_hours(raw: u32) -> u64 {
    if raw <= POH_PLAUSIBLE_MAX {
        u64::from(raw)
    } else {
        u64::from(raw >> 16)
    }
}

/// Maps a parsed health log to the unified [`SmartReport`] plus warnings
/// (same warning texts as the smartctl JSON path, step 4).
pub fn report_from_health(
    device: &str,
    health: &NvmeHealth,
    capacity_bytes: Option<u64>,
) -> (SmartReport, Vec<String>) {
    let mut warnings = Vec::new();
    if health.critical_warning != 0 {
        warnings.push(format!(
            "NVMe critical_warning is nonzero: {}",
            health.critical_warning
        ));
    }
    if health.available_spare < health.available_spare_threshold {
        warnings.push(format!(
            "available spare ({}%) is below the threshold ({}%)",
            health.available_spare, health.available_spare_threshold
        ));
    }
    if health.power_on_hours > POH_PLAUSIBLE_MAX {
        warnings.push(format!(
            "power_on_hours (raw 0x{:08X}) exceeds the plausible hour range; \
             this firmware keeps a different counter in the field, treat it \
             as a vendor-specific value",
            health.power_on_hours
        ));
    }
    let report = SmartReport {
        device: device.to_owned(),
        // The NVMe health log has no pass/fail bit; the drive is reported as
        // passed and healthiness is judged by critical_warning == 0 (which
        // rides as a warning when nonzero — step-4 semantics).
        passed: Some(true),
        model: None,
        serial: None,
        temperature_c: Some(temperature_kelvin_to_c(health.temperature_kelvin)),
        power_on_hours: Some(normalize_power_on_hours(health.power_on_hours)),
        media_errors: Some(health.media_errors),
        reallocated: None,
        udma_crc_errors: None,
        available_spare_pct: Some(u64::from(health.available_spare)),
        capacity_bytes,
    };
    (report, warnings)
}

/// Reads the NVMe SMART/Health log natively (D6-3, the NVMe-bus reader).
/// Best-effort identity (model/serial) comes from the storage descriptor,
/// capacity from `IOCTL_DISK_GET_LENGTH_INFO`; both degrade to `None`.
/// Only `\\.\PhysicalDriveN` paths are handled — anything else is an error
/// the caller (chain) degrades on.
pub fn read_health(device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
    let number = physical_drive_number(device).ok_or_else(|| {
        SgError::Other(format!(
            "native NVMe health needs a \\\\.\\PhysicalDriveN device, got '{device}'"
        ))
    })?;
    let path = format!(r"\\.\PhysicalDrive{number}");
    let handle = open_device(&path, FILE_FLAGS_AND_ATTRIBUTES(0))
        .map_err(|err| SgError::Other(format!("{path}: open failed ({err})")))?;
    let result = read_health_handle(handle, &path);
    let _ = unsafe { CloseHandle(handle) };
    result
}

/// IOCTL work on an open handle (split out so the handle is always closed).
fn read_health_handle(handle: HANDLE, path: &str) -> Result<(SmartReport, Vec<String>), SgError> {
    let mut out = vec![0u8; health_output_header_len() + HEALTH_LEN];
    let returned = unsafe {
        issue_ioctl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &health_query_input(),
            &mut out,
        )?
    } as usize;
    if returned < health_output_header_len() {
        return Err(SgError::Other(format!(
            "{path}: NVMe health response too short ({returned} bytes)"
        )));
    }
    out.truncate(returned);
    let health = parse_health_log(&out[health_output_header_len()..])
        .ok_or_else(|| SgError::Other(format!("{path}: NVMe health log payload too short")))?;
    let (model, serial) = query_storage_identity(handle).unwrap_or((None, None));
    let capacity = device_capacity(handle);
    let (mut report, warnings) = report_from_health(path, &health, capacity);
    report.model = model;
    report.serial = serial;
    Ok((report, warnings))
}

/// Device capacity (≈ NVMe user capacity for a whole-drive namespace):
/// `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` first — it works under query-only
/// handles without elevation — falling back to
/// `IOCTL_DISK_GET_LENGTH_INFO` (needs read access). Same policy as the
/// probe; both failures degrade to `None`. Shared with the snt.rs SNT
/// transports (the capacity ioctls run on any handle, read-write included).
pub(crate) fn device_capacity(handle: HANDLE) -> Option<u64> {
    let mut geometry = [0u8; 128];
    if let Ok(returned) =
        unsafe { issue_ioctl(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut geometry) }
    {
        if let Some(size) = crate::probe::parse_geometry_bytes(&geometry[..returned as usize]) {
            return Some(size);
        }
    }
    let mut length = [0u8; 64];
    let returned =
        unsafe { issue_ioctl(handle, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut length) }.ok()? as usize;
    crate::probe::parse_length_bytes(&length[..returned])
}

/// One ASCII field of the Identify Controller page (`offset`, `len` bytes):
/// NVMe strings are ASCII, space-padded (no ATA byte swapping). Printable
/// bytes are kept, the result trimmed; empty/absent → `None`.
fn identify_controller_field(id_ctrl: &[u8], offset: usize, len: usize) -> Option<String> {
    let end = offset.checked_add(len)?;
    if id_ctrl.len() < end {
        return None;
    }
    let text: String = id_ctrl[offset..end]
        .iter()
        .filter(|&&byte| (0x20..=0x7E).contains(&byte))
        .map(|&byte| byte as char)
        .collect();
    let trimmed = text.trim_matches(' ').to_owned();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// (model, serial) from the 4096-byte Identify Controller page (NVMe Base
/// Spec "Identify Controller data structure"): serial = bytes 4..24 (SN,
/// 20 bytes), model = bytes 24..64 (MN, 40 bytes). This is the only
/// reliable identity source over USB bridges — the storage descriptor
/// names the BRIDGE there (the same gate-1 live finding as over SAT).
pub fn parse_identity_controller(id_ctrl: &[u8]) -> (Option<String>, Option<String>) {
    (
        identify_controller_field(id_ctrl, 24, 40),
        identify_controller_field(id_ctrl, 4, 20),
    )
}

/// sg-win implementation of the sg-core native provider (D6-3); attached in
/// main.rs so sg-core stays platform-independent. `snt_smart` covers the
/// NVMe-over-USB bridges (snt.rs) — the third leg of the D6 chain (revision
/// 4, owner direction of 2026-12-05).
pub struct NativeSmartWin;

impl sg_core::smart::NativeSmart for NativeSmartWin {
    fn nvme_health(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
        read_health(device)
    }

    fn sat_smart(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
        crate::ata::sat_read_smart(device)
    }

    fn snt_smart(&self, device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
        crate::snt::snt_read_smart(device)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a 512-byte SMART/Health log page with known field values.
    fn health_fixture() -> Vec<u8> {
        let mut buf = vec![0u8; 512];
        buf[OFF_CRITICAL_WARNING] = 0x04; // thermal threshold crossed
        buf[OFF_TEMPERATURE..OFF_TEMPERATURE + 2].copy_from_slice(&310u16.to_le_bytes());
        buf[OFF_AVAILABLE_SPARE] = 87;
        buf[OFF_AVAILABLE_SPARE_THRESHOLD] = 10;
        buf[OFF_PERCENTAGE_USED] = 12;
        buf[OFF_DATA_UNITS_READ..OFF_DATA_UNITS_READ + 8].copy_from_slice(&12_345u64.to_le_bytes());
        // Upper half of the 128-bit counter stays zeroed.
        buf[OFF_DATA_UNITS_WRITTEN..OFF_DATA_UNITS_WRITTEN + 8]
            .copy_from_slice(&67_890u64.to_le_bytes());
        buf[OFF_POWER_ON_HOURS..OFF_POWER_ON_HOURS + 4].copy_from_slice(&8_765u32.to_le_bytes());
        buf[OFF_UNSAFE_SHUTDOWNS..OFF_UNSAFE_SHUTDOWNS + 4].copy_from_slice(&3u32.to_le_bytes());
        buf[OFF_MEDIA_ERRORS..OFF_MEDIA_ERRORS + 8].copy_from_slice(&9u64.to_le_bytes());
        buf
    }

    #[test]
    fn parses_all_health_fields() {
        let health = parse_health_log(&health_fixture()).expect("fixture parses");
        assert_eq!(health.critical_warning, 0x04);
        assert_eq!(health.temperature_kelvin, 310);
        assert_eq!(health.available_spare, 87);
        assert_eq!(health.available_spare_threshold, 10);
        assert_eq!(health.percentage_used, 12);
        assert_eq!(health.data_units_read, 12_345);
        assert_eq!(health.data_units_written, 67_890);
        assert_eq!(health.power_on_hours, 8_765);
        assert_eq!(health.unsafe_shutdowns, 3);
        assert_eq!(health.media_errors, 9);
    }

    #[test]
    fn truncated_health_buffer_is_none() {
        let buf = health_fixture();
        assert!(parse_health_log(&buf).is_some());
        assert_eq!(parse_health_log(&buf[..MIN_HEALTH_LEN - 1]), None);
        assert_eq!(parse_health_log(&buf[..48]), None);
        assert_eq!(parse_health_log(&[]), None);
    }

    #[test]
    fn temperature_kelvin_to_c_rounds_like_smartctl() {
        // Integer Kelvin per the NVMe spec: 310 K → 36.85 → 37 C.
        assert_eq!(temperature_kelvin_to_c(310), 37);
        assert_eq!(temperature_kelvin_to_c(300), 27);
        assert_eq!(temperature_kelvin_to_c(295), 22);
        assert_eq!(temperature_kelvin_to_c(273), 0);
        assert_eq!(temperature_kelvin_to_c(0), -273);
    }

    #[test]
    fn power_on_hours_normalizes_vendor_packing() {
        // Plain u32 hours pass through.
        assert_eq!(normalize_power_on_hours(8_765), 8_765);
        assert_eq!(normalize_power_on_hours(100_000), 100_000);
        // UMIS-style packing [minutes u16][hours u16]: the live system drive
        // reported 0x64F8_0000 → 25848 hours (≈ 3 years), not 1.7 billion.
        assert_eq!(normalize_power_on_hours(0x64F8_0000), 25_848);
        assert_eq!(normalize_power_on_hours(0x64F8_020D), 25_848);
    }

    #[test]
    fn implausible_power_on_hours_warns_about_non_conform_firmware() {
        // The observed live firmware keeps a fast IO counter in the POH slot:
        // the raw u32 exceeds the plausible hour range and must warn.
        let mut raw_buf = health_fixture();
        raw_buf[OFF_POWER_ON_HOURS..OFF_POWER_ON_HOURS + 4]
            .copy_from_slice(&0xAEAA_0000u32.to_le_bytes());
        let health = parse_health_log(&raw_buf).unwrap();
        let (report, warnings) = report_from_health("dev", &health, None);
        assert_eq!(report.power_on_hours, Some(u64::from(0xAEAAu16)));
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("power_on_hours (raw 0xAEAA0000) exceeds the plausible")),
            "got: {warnings:?}"
        );
        // Plausible values never warn about POH.
        let (report, warnings) =
            report_from_health("dev", &parse_health_log(&health_fixture()).unwrap(), None);
        // The fixture POH (8765 h) is plausible → only the critical-warning
        // warning fires.
        assert_eq!(report.power_on_hours, Some(8_765));
        assert!(
            !warnings.iter().any(|w| w.contains("power_on_hours")),
            "got: {warnings:?}"
        );
    }

    #[test]
    fn query_input_bytes_match_the_documented_layout() {
        let input = health_query_input();
        let expected_len = 8 + std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
        assert_eq!(input.len(), expected_len);
        let u32_at = |off: usize| {
            u32::from_ne_bytes([input[off], input[off + 1], input[off + 2], input[off + 3]])
        };
        assert_eq!(
            u32_at(0),
            50,
            "PropertyId = StorageDeviceProtocolSpecificProperty"
        );
        assert_eq!(u32_at(4), 0, "QueryType = PropertyStandardQuery");
        let protocol = expected_len - std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>();
        assert_eq!(u32_at(protocol), 3, "ProtocolType = ProtocolTypeNvme");
        assert_eq!(u32_at(protocol + 4), 2, "DataType = NVMeDataTypeLogPage");
        assert_eq!(
            u32_at(protocol + 8),
            NVME_LOG_PAGE_HEALTH_INFO,
            "request value = SMART/Health log page"
        );
        assert_eq!(u32_at(protocol + 12), 0, "SubValue = 0");
        assert_eq!(
            u32_at(protocol + 16),
            std::mem::size_of::<STORAGE_PROTOCOL_SPECIFIC_DATA>() as u32,
            "ProtocolDataOffset = sizeof(protocol struct)"
        );
        assert_eq!(u32_at(protocol + 20), 512, "ProtocolDataLength");
    }

    #[test]
    fn health_report_maps_fields_and_carries_warnings() {
        let fixture = parse_health_log(&health_fixture()).unwrap();
        // Healthy variant: critical_warning 0, spare above threshold.
        let mut clean = health_fixture();
        clean[OFF_CRITICAL_WARNING] = 0;
        clean[OFF_AVAILABLE_SPARE] = 100;
        let clean = parse_health_log(&clean).unwrap();

        let (report, warnings) =
            report_from_health(r"\\.\PhysicalDrive0", &clean, Some(512_110_190_592));
        assert_eq!(report.passed, Some(true));
        assert_eq!(report.temperature_c, Some(37));
        assert_eq!(report.power_on_hours, Some(8_765));
        assert_eq!(report.media_errors, Some(9));
        assert_eq!(report.available_spare_pct, Some(100));
        assert_eq!(report.capacity_bytes, Some(512_110_190_592));
        assert!(warnings.is_empty(), "healthy: {warnings:?}");

        let (report, warnings) = report_from_health(r"\\.\PhysicalDrive0", &fixture, None);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("critical_warning is nonzero: 4")),
            "got: {warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("available spare")),
            "87% spare is above the 10% threshold: {warnings:?}"
        );
        // Warnings never flip the exit code (step-4 semantics).
        assert_ne!(
            sg_core::smart::exit_code_for_report(&report),
            sg_core::contract::ExitCode::SmartFail
        );

        // Spare below the threshold adds its own warning.
        let mut low_spare = health_fixture();
        low_spare[OFF_CRITICAL_WARNING] = 0;
        low_spare[OFF_AVAILABLE_SPARE] = 3;
        let low_spare = parse_health_log(&low_spare).unwrap();
        let (_report, warnings) = report_from_health(r"\\.\PhysicalDrive0", &low_spare, None);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("available spare (3%) is below the threshold (10%)")),
            "got: {warnings:?}"
        );
    }

    #[test]
    fn identity_controller_strings_parse_and_trim() {
        // NVMe layout: SN at bytes 4..24 (20), MN at bytes 24..64 (40),
        // both ASCII space-padded (no ATA byte swapping). Non-printable
        // bytes are dropped by the parser.
        let mut id_ctrl = vec![0u8; 4096];
        let mut serial = [b' '; 20];
        serial[..13].copy_from_slice(b"K5G521XY12345");
        id_ctrl[4..24].copy_from_slice(&serial);
        let mut model = [b' '; 40];
        // An embedded NUL must be dropped without cutting the field: the
        // parse rejoins "SA2000" and "M81000G" around it.
        let with_nul = b"KINGSTON SA2000\x00M81000G"; // 23 bytes
        model[..with_nul.len()].copy_from_slice(with_nul);
        id_ctrl[24..64].copy_from_slice(&model);
        let (model, serial) = parse_identity_controller(&id_ctrl);
        assert_eq!(model.as_deref(), Some("KINGSTON SA2000M81000G"));
        assert_eq!(serial.as_deref(), Some("K5G521XY12345"));
        // A short buffer degrades per field: the model (24..64) no longer
        // fits, the serial (4..24) still does.
        let (model, serial) = parse_identity_controller(&id_ctrl[..30]);
        assert_eq!(model, None);
        assert_eq!(serial.as_deref(), Some("K5G521XY12345"));
        assert_eq!(parse_identity_controller(&[]), (None, None));
    }
}
