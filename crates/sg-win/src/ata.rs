//! Best-effort SAT/ATA pass-through (DECISIONS.md D6-3 — the LAST link of
//! the smart source chain, step 21: the self-test transport): ATA
//! PASS-THROUGH(16) (CDB 0x85) carrying
//! - SMART READ DATA (feature 0xD0) → the 512-byte attribute sector,
//! - SMART RETURN STATUS (feature 0xDA) → health via the ATA Status Return
//!   descriptor in the SCSI sense data,
//! - SMART EXECUTE OFF-LINE IMMEDIATE (feature 0xD8, PLAN.md step 21) →
//!   starts a short/extended self-test (off-line forms only), and
//! - SMART READ LOG SECTOR (feature 0xD5) → the 512-byte self-test log
//!   (log address 0x06, ATA-8 register form: LBA LOW = address,
//!   SECTOR_COUNT = transfer count of 1 — confirmed with the owner against
//!   the ATA-8 spec where PLAN.md's wording differed).
//!
//! Everything pure (CDB builders, the 512-byte attribute-sector parser, the
//! sense-data parser, the combined-buffer layout) is unit-tested on fixture
//! arrays; the IOCTLs themselves are best effort — any failure degrades
//! (`Err`) and the source chain moves on.
//!
//! Pass-through variant matrix (step 20 gate 1, live-driven): USB bridges
//! and port drivers differ in what they accept, so [`sat_read_smart`] tries
//! the variants in order until one delivers the SMART sector, logging the
//! winner and every failure reason (including the full CHECK CONDITION sense
//! dump) into the warnings:
//! 1. `SCSI_PASS_THROUGH_DIRECT` + read-write handle + CDB 0x85 (16-byte);
//! 2. `SCSI_PASS_THROUGH_DIRECT` + read-write handle + CDB 0xA1 (12-byte);
//! 3. `SCSI_PASS_THROUGH` combined `[struct][sense][data]` buffer +
//!    read-write handle + CDB 0x85;
//! 4. `SCSI_PASS_THROUGH` combined buffer + read-write handle + CDB 0xA1.
//!
//! Live findings so far: the handle MUST be opened read-write (port drivers
//! treat pass-through as potentially mutating — the read-only variants were
//! dropped after the elevated run proved ACCESS_DENIED on the ioctl itself).
//! The 16-byte CDB originally CHECK-CONDITIONed on the owner's bridge
//! because it was laid out like the 12-byte form; the SAT-5 16-byte layout
//! (16-bit register pairs at bytes 3-12, DEVICE 13, COMMAND 14) fixed it —
//! live-verified 2026-12-04: READ DATA and IDENTIFY return their 512 bytes.
//! Non-data commands use PROTOCOL=3 (protocol 0 is CHECK-CONDITIONed with
//! ASC 0x24), and CK_COND is bit 5 of CDB byte 2 (SAT-5).
//!
//! Note: pass-through needs real read access to the drive handle, which for
//! physical drives normally means elevation; without it this source simply
//! fails and the chain degrades to `SmartUnavailable` (exit 5).

use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, GENERIC_READ, GENERIC_WRITE, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::Storage::IscsiDisc::{
    IOCTL_SCSI_PASS_THROUGH, IOCTL_SCSI_PASS_THROUGH_DIRECT, SCSI_IOCTL_DATA_IN,
    SCSI_IOCTL_DATA_OUT, SCSI_IOCTL_DATA_UNSPECIFIED, SCSI_PASS_THROUGH, SCSI_PASS_THROUGH_DIRECT,
};

use sg_core::error::SgError;
use sg_core::smart::SmartReport;

use crate::probe::{issue_ioctl, physical_drive_number, query_storage_identity};

/// ATA command register value for the SMART command set.
const ATA_COMMAND_SMART: u8 = 0xB0;
/// SMART READ DATA subcommand (returns the 512-byte attribute sector).
const ATA_SMART_READ_DATA: u8 = 0xD0;
/// SMART RETURN STATUS subcommand (health in the ATA error/LBA registers).
const ATA_SMART_RETURN_STATUS: u8 = 0xDA;
/// SMART EXECUTE OFF-LINE IMMEDIATE subcommand (starts a self-test; the
/// subcommand code itself rides in the SECTOR_COUNT register — PLAN.md
/// step 21).
const ATA_SMART_EXECUTE_OFFLINE: u8 = 0xD8;
/// SMART READ LOG SECTOR subcommand (PIO Data-In of one log sector).
const ATA_SMART_READ_LOG: u8 = 0xD5;
/// The magic LBA the SMART commands carry (healthy signature: 4F C2; SMART
/// RETURN STATUS reports a failing drive as LBA MID/HIGH = F4/2C in the ATA
/// Status Return descriptor).
const ATA_SMART_LBA_LOW: u8 = 0x00;
const ATA_SMART_LBA_MID: u8 = 0x4F;
const ATA_SMART_LBA_HIGH: u8 = 0xC2;
/// The LBA MID/HIGH signature SMART EXECUTE OFF-LINE IMMEDIATE carries
/// (4C 4E — the "off-line" signature; note it differs from 4F C2).
const ATA_SELFTEST_LBA_MID: u8 = 0x4C;
const ATA_SELFTEST_LBA_HIGH: u8 = 0x4E;
/// Log address of the ATA self-test log for SMART READ LOG SECTOR (ATA-8:
/// the address rides in the LBA LOW register, SECTOR_COUNT = 1 sector —
/// owner-confirmed ATA-8 form, see the module docs).
const SELF_TEST_LOG_ADDRESS: u8 = 0x06;
/// DEVICE register for a non-ATAPI ATA drive.
const ATA_DEVICE_REGISTER: u8 = 0xA0;
/// ATA IDENTIFY DEVICE command (standalone, not a SMART subcommand).
const ATA_COMMAND_IDENTIFY_DEVICE: u8 = 0xEC;
/// ATA PASS-THROUGH(16) operation code (SAT-5).
const CDB_ATA_PASS_THROUGH_16: u8 = 0x85;
/// ATA PASS-THROUGH(12) operation code (SAT-5) — the short form some
/// bridges accept when they choke on the 0x85 CDB.
const CDB_ATA_PASS_THROUGH_12: u8 = 0xA1;
/// PROTOCOL field value 4 = PIO Data-In (bits 4:1 → CDB byte 1 = 0x08).
const PROTOCOL_PIO_DATA_IN: u8 = 4;
/// PROTOCOL field value 3 = "Non-data" (bits 4:1 → CDB byte 1 = 0x06). The
/// live run proved protocol 0 (Hard Reset) is CHECK-CONDITIONed with
/// ASC 0x24 while protocol 3 reaches the drive and answers SCSI GOOD.
const PROTOCOL_NON_DATA: u8 = 3;
/// T_LENGTH = 10b (length in the SECTOR_COUNT field), T_DIR = 1 (data-in),
/// BYT_BLOK = 1 (sector count in blocks) → CDB byte 2 = 0x0E.
const FLAGS_PIO_DATA_IN_ONE_SECTOR: u8 = 0x0E;
/// CK_COND (CDB byte 2 bit 5 per SAT-5): force the ATA Status Return
/// descriptor into the sense data even on success. The former 0x10 was a
/// reserved bit (the bridge ignored it and never produced the descriptor).
const FLAGS_CK_COND: u8 = 0x20;

/// One ATA SMART attribute from the 512-byte READ DATA sector (SAT/ATA-8
/// attribute layout: id, status flags, current value, worst value, 6-byte
/// raw, 1 reserved byte — 12 bytes per attribute, 30 entries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtaSmartAttribute {
    /// Attribute id (5 = Reallocated_Sector_Ct, 9 = Power_On_Hours,
    /// 177 = Wear_Leveling_Count, 194 = Temperature_Celsius,
    /// 199 = UDMA_CRC_Error_Count — the parsed subset).
    pub id: u8,
    /// Status flags (bit 0 = online collection, etc.).
    pub flags: u16,
    /// Normalized current value.
    pub value: u8,
    /// Normalized worst value.
    pub worst: u8,
    /// Vendor-specific raw value (6 bytes, little-endian on x86).
    pub raw: [u8; 6],
}

impl AtaSmartAttribute {
    /// Raw value as u64 (6 little-endian bytes).
    pub fn raw_u64(&self) -> u64 {
        u64::from_le_bytes([
            self.raw[0],
            self.raw[1],
            self.raw[2],
            self.raw[3],
            self.raw[4],
            self.raw[5],
            0,
            0,
        ])
    }
}

/// Parses the 512-byte ATA SMART READ DATA sector: 2-byte version header,
/// then 30 12-byte attribute entries (id 0 = unused slot, skipped).
/// `None` when the buffer is shorter than the entry area.
pub fn parse_smart_sector(sector: &[u8]) -> Option<Vec<AtaSmartAttribute>> {
    const ENTRIES: usize = 30;
    const ENTRY_SIZE: usize = 12;
    let required = 2 + ENTRIES * ENTRY_SIZE;
    if sector.len() < required {
        return None;
    }
    let mut attributes = Vec::with_capacity(ENTRIES);
    for entry in 0..ENTRIES {
        let base = 2 + entry * ENTRY_SIZE;
        let id = sector[base];
        if id == 0 {
            continue;
        }
        attributes.push(AtaSmartAttribute {
            id,
            flags: u16::from_le_bytes([sector[base + 1], sector[base + 2]]),
            value: sector[base + 3],
            worst: sector[base + 4],
            raw: [
                sector[base + 5],
                sector[base + 6],
                sector[base + 7],
                sector[base + 8],
                sector[base + 9],
                sector[base + 10],
            ],
        });
    }
    Some(attributes)
}

/// Raw value of one attribute id, or `None` when absent.
fn attribute_raw(attributes: &[AtaSmartAttribute], id: u8) -> Option<u64> {
    attributes
        .iter()
        .find(|attribute| attribute.id == id)
        .map(AtaSmartAttribute::raw_u64)
}

/// One ATA string field from the 512-byte IDENTIFY DEVICE data: `words`
/// consecutive 16-bit little-endian words starting at word index `word_start`
/// (model = words 27..=46, serial = words 10..=19). ATA transmits each word
/// high byte first, so the bytes are swapped back into reading order; fields
/// are space-padded. Non-printable bytes are dropped, the result is trimmed.
/// `None` when the sector is too short for the requested field.
pub fn ata_string_field(identify: &[u8], word_start: usize, words: usize) -> Option<String> {
    let start = word_start.checked_mul(2)?;
    let end = start.checked_add(words.checked_mul(2)?)?;
    if identify.len() < end {
        return None;
    }
    let mut text = String::with_capacity(words * 2);
    // Each word: [low, high] in memory; ATA transmits the high byte first.
    for &[low, high] in identify[start..end].as_chunks::<2>().0 {
        for byte in [high, low] {
            if (0x20..=0x7E).contains(&byte) {
                text.push(byte as char);
            }
        }
    }
    let trimmed = text.trim_matches(' ').to_owned();
    (!trimmed.is_empty()).then_some(trimmed)
}

/// (model, serial) from a 512-byte IDENTIFY DEVICE sector: the model lives in
/// words 27..=46 (40 bytes), the serial number in words 10..=19 (20 bytes).
pub fn parse_identify_identity(identify: &[u8]) -> (Option<String>, Option<String>) {
    (
        ata_string_field(identify, 27, 20),
        ata_string_field(identify, 10, 10),
    )
}

/// Maps the attribute sector (+ optional SMART RETURN STATUS health) into the
/// unified [`SmartReport`]. Heuristics documented inline: POH from the low
/// 32 bits of the raw value, temperature from the low 16 bits (vendor
/// min/max packing lives in the upper bytes). Attribute 177 (wear) is not
/// mapped: vendor-packed raw values are unreadable without per-vendor tables
/// (owner decision of 2026-12-04 — see [`SmartReport`]). `health == None`
/// (status not confirmed) is a warning, not a failure.
pub fn report_from_attributes(
    device: &str,
    attributes: &[AtaSmartAttribute],
    health: Option<bool>,
) -> (SmartReport, Vec<String>) {
    let mut warnings = Vec::new();
    let passed = match health {
        Some(healthy) => Some(healthy),
        None => {
            warnings.push(
                "SMART RETURN STATUS was not confirmed (best-effort SAT pass-through)".to_owned(),
            );
            None
        }
    };
    let report = SmartReport {
        device: device.to_owned(),
        passed,
        model: None,
        serial: None,
        temperature_c: attribute_raw(attributes, 194).map(|raw| (raw & 0xFFFF) as i64),
        power_on_hours: attribute_raw(attributes, 9).map(|raw| raw & 0xFFFF_FFFF),
        media_errors: None,
        reallocated: attribute_raw(attributes, 5),
        udma_crc_errors: attribute_raw(attributes, 199),
        available_spare_pct: None,
        capacity_bytes: None,
    };
    (report, warnings)
}

/// ATA PASS-THROUGH(16) CDB for SMART READ DATA: PIO Data-In, one 512-byte
/// sector, the standard SMART LBA (00 4F C2).
pub fn cdb_smart_read_data() -> [u8; 16] {
    build_cdb_16(
        Some(FLAGS_PIO_DATA_IN_ONE_SECTOR),
        PROTOCOL_PIO_DATA_IN,
        ATA_SMART_READ_DATA,
        1,
        ATA_SMART_LBA_LOW,
        ATA_SMART_LBA_MID,
        ATA_SMART_LBA_HIGH,
        ATA_COMMAND_SMART,
        false,
    )
}

/// ATA PASS-THROUGH(16) CDB for IDENTIFY DEVICE: PIO Data-In, one 512-byte
/// sector, zeroed FEATURE/LBA registers (SAT-5; the `smartctl --identify`
/// equivalent — the identity source for USB bridges that do not mirror the
/// drive identity into the storage descriptor).
pub fn cdb_identify_device() -> [u8; 16] {
    build_cdb_16(
        Some(FLAGS_PIO_DATA_IN_ONE_SECTOR),
        PROTOCOL_PIO_DATA_IN,
        0,
        1,
        0,
        0,
        0,
        ATA_COMMAND_IDENTIFY_DEVICE,
        false,
    )
}

/// ATA PASS-THROUGH(16) CDB for SMART RETURN STATUS (non-data command,
/// PROTOCOL = 3). `check_condition` sets CK_COND so the ATA Status Return
/// descriptor is produced in the sense data (SAT-5), healthy or failing.
pub fn cdb_smart_return_status(check_condition: bool) -> [u8; 16] {
    build_cdb_16(
        None,
        PROTOCOL_NON_DATA,
        ATA_SMART_RETURN_STATUS,
        0,
        ATA_SMART_LBA_LOW,
        ATA_SMART_LBA_MID,
        ATA_SMART_LBA_HIGH,
        ATA_COMMAND_SMART,
        check_condition,
    )
}

/// Assembles the ATA PASS-THROUGH(16) CDB (SAT-5 layout; EXTEND = 0, the
/// 28-bit register form). The ATA registers ride as 16-bit pairs with the
/// high byte first: byte 0 = operation code; byte 1 = PROTOCOL<<1; byte 2 =
/// flags (CK_COND 5 | T_DIR 3 | BYT_BLOK 2 | T_LENGTH 1:0); FEATURES
/// 3(15:8)/4(7:0), SECTOR COUNT 5(15:8)/6(7:0), LBA LOW 7(15:8)/8(7:0),
/// LBA MID 9(15:8)/10(7:0), LBA HIGH 11(15:8)/12(7:0) — our register values
/// are 8-bit, so only the low halves are written; DEVICE 13, COMMAND 14,
/// CONTROL 15 = 0. (The earlier layout copied the 12-byte field positions;
/// live-verified 2026-12-04 that this made the bridge CHECK-CONDITION every
/// command.)
#[allow(clippy::too_many_arguments)]
fn build_cdb_16(
    data_in_flags: Option<u8>,
    protocol: u8,
    feature: u8,
    sector_count: u8,
    lba_low: u8,
    lba_mid: u8,
    lba_high: u8,
    command: u8,
    check_condition: bool,
) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = CDB_ATA_PASS_THROUGH_16;
    cdb[1] = protocol << 1; // EXTEND = 0
    cdb[2] = data_in_flags.unwrap_or(0) | if check_condition { FLAGS_CK_COND } else { 0 };
    cdb[4] = feature;
    cdb[6] = sector_count;
    cdb[8] = lba_low;
    cdb[10] = lba_mid;
    cdb[12] = lba_high;
    cdb[13] = ATA_DEVICE_REGISTER;
    cdb[14] = command;
    cdb
}

/// Assembles the ATA PASS-THROUGH(12) CDB (SAT-5 layout; EXTEND = 0 — the
/// 12-byte form has no 48-bit addressing): byte 0 = operation code 0xA1;
/// byte 1 = PROTOCOL<<1; byte 2 = flags, same positions as the 16-byte form
/// (OFF_LINE 7:6 | CK_COND 4 | T_DIR 3 | BYT_BLOK 2 | T_LENGTH 1:0); the
/// 16-bit FEATURE/SECTOR_COUNT pairs of the 16-byte form collapse to single
/// bytes: byte 3 = FEATURE, byte 4 = SECTOR_COUNT; bytes 5-7 = LBA
/// LOW/MID/HIGH; byte 8 = DEVICE; byte 9 = COMMAND; bytes 10-11 reserved +
/// CONTROL (zero).
#[allow(clippy::too_many_arguments)]
fn build_cdb_12(
    data_in_flags: Option<u8>,
    protocol: u8,
    feature: u8,
    sector_count: u8,
    lba_low: u8,
    lba_mid: u8,
    lba_high: u8,
    command: u8,
    check_condition: bool,
) -> [u8; 12] {
    let mut cdb = [0u8; 12];
    cdb[0] = CDB_ATA_PASS_THROUGH_12;
    cdb[1] = protocol << 1; // EXTEND = 0 (not supported in the 12-byte form)
    cdb[2] = data_in_flags.unwrap_or(0) | if check_condition { FLAGS_CK_COND } else { 0 };
    cdb[3] = feature;
    cdb[4] = sector_count;
    cdb[5] = lba_low;
    cdb[6] = lba_mid;
    cdb[7] = lba_high;
    cdb[8] = ATA_DEVICE_REGISTER;
    cdb[9] = command;
    cdb
}

/// ATA PASS-THROUGH(12) CDB for SMART READ DATA: PIO Data-In, one 512-byte
/// sector, the standard SMART LBA (00 4F C2) — the short-CDB equivalent of
/// [`cdb_smart_read_data`].
pub fn cdb_smart_read_data_12() -> [u8; 12] {
    build_cdb_12(
        Some(FLAGS_PIO_DATA_IN_ONE_SECTOR),
        PROTOCOL_PIO_DATA_IN,
        ATA_SMART_READ_DATA,
        1,
        ATA_SMART_LBA_LOW,
        ATA_SMART_LBA_MID,
        ATA_SMART_LBA_HIGH,
        ATA_COMMAND_SMART,
        false,
    )
}

/// ATA PASS-THROUGH(12) CDB for SMART RETURN STATUS (non-data command,
/// PROTOCOL = 3), optionally with CK_COND so the ATA Status Return
/// descriptor is produced.
pub fn cdb_smart_return_status_12(check_condition: bool) -> [u8; 12] {
    build_cdb_12(
        None,
        PROTOCOL_NON_DATA,
        ATA_SMART_RETURN_STATUS,
        0,
        ATA_SMART_LBA_LOW,
        ATA_SMART_LBA_MID,
        ATA_SMART_LBA_HIGH,
        ATA_COMMAND_SMART,
        check_condition,
    )
}

/// ATA PASS-THROUGH(12) CDB for IDENTIFY DEVICE: PIO Data-In, one 512-byte
/// sector, zeroed FEATURE/LBA registers.
pub fn cdb_identify_device_12() -> [u8; 12] {
    build_cdb_12(
        Some(FLAGS_PIO_DATA_IN_ONE_SECTOR),
        PROTOCOL_PIO_DATA_IN,
        0,
        1,
        0,
        0,
        0,
        ATA_COMMAND_IDENTIFY_DEVICE,
        false,
    )
}

/// ATA PASS-THROUGH(16) CDB for SMART EXECUTE OFF-LINE IMMEDIATE (non-data):
/// FEATURE = 0xD8, SECTOR_COUNT = the subcommand (0x01 short / 0x02
/// extended), the off-line LBA signature 00 4C 4E. The captive subcommand
/// forms (0x81/0x82) are deliberately unrepresentable here — the drive is
/// unreachable for the whole captive test (PLAN.md step 21).
pub fn cdb_smart_execute_offline(subcommand: u8) -> [u8; 16] {
    build_cdb_16(
        None,
        PROTOCOL_NON_DATA,
        ATA_SMART_EXECUTE_OFFLINE,
        subcommand,
        ATA_SMART_LBA_LOW,
        ATA_SELFTEST_LBA_MID,
        ATA_SELFTEST_LBA_HIGH,
        ATA_COMMAND_SMART,
        false,
    )
}

/// ATA PASS-THROUGH(12) CDB for SMART EXECUTE OFF-LINE IMMEDIATE — the
/// short-CDB equivalent of [`cdb_smart_execute_offline`].
pub fn cdb_smart_execute_offline_12(subcommand: u8) -> [u8; 12] {
    build_cdb_12(
        None,
        PROTOCOL_NON_DATA,
        ATA_SMART_EXECUTE_OFFLINE,
        subcommand,
        ATA_SMART_LBA_LOW,
        ATA_SELFTEST_LBA_MID,
        ATA_SELFTEST_LBA_HIGH,
        ATA_COMMAND_SMART,
        false,
    )
}

/// ATA PASS-THROUGH(16) CDB for SMART READ LOG SECTOR (PIO Data-In, one
/// 512-byte sector): FEATURE = 0xD5, LBA LOW = the log address, the standard
/// 4F C2 signature, SECTOR_COUNT = 1 (the ATA-8 register form — see the
/// module docs for the owner-confirmed deviation from PLAN.md's wording).
pub fn cdb_smart_read_log(log_address: u8) -> [u8; 16] {
    build_cdb_16(
        Some(FLAGS_PIO_DATA_IN_ONE_SECTOR),
        PROTOCOL_PIO_DATA_IN,
        ATA_SMART_READ_LOG,
        1,
        log_address,
        ATA_SMART_LBA_MID,
        ATA_SMART_LBA_HIGH,
        ATA_COMMAND_SMART,
        false,
    )
}

/// ATA PASS-THROUGH(12) CDB for SMART READ LOG SECTOR — the short-CDB
/// equivalent of [`cdb_smart_read_log`].
pub fn cdb_smart_read_log_12(log_address: u8) -> [u8; 12] {
    build_cdb_12(
        Some(FLAGS_PIO_DATA_IN_ONE_SECTOR),
        PROTOCOL_PIO_DATA_IN,
        ATA_SMART_READ_LOG,
        1,
        log_address,
        ATA_SMART_LBA_MID,
        ATA_SMART_LBA_HIGH,
        ATA_COMMAND_SMART,
        false,
    )
}

/// Sense descriptor type of the ATA Status Return descriptor (SAT-5): the
/// descriptor's first byte is this exact value (not the `type << 1` encoding
/// used by some other descriptor formats).
const DESC_ATA_STATUS_RETURN: u8 = 0x09;
/// Additional length of the ATA Status Return descriptor (12 bytes follow
/// the type/length header).
const DESC_ATA_STATUS_RETURN_LEN: usize = 12;

/// Health verdict from descriptor-format sense data containing the ATA
/// Status Return descriptor (SAT-5). The descriptor layout (offsets from its
/// first byte): 0 = type 0x09, 1 = additional length 12, 2 = EXTEND,
/// 3 = ERROR, 4-5 = SECTOR COUNT, 6-7 = LBA LOW, 8-9 = LBA MID,
/// 10-11 = LBA HIGH, 12 = DEVICE, 13 = STATUS. The SMART status signature
/// is carried by the high bytes of LBA MID / LBA HIGH: (0x4F, 0xC2) means
/// healthy → `Some(true)`, (0xF4, 0x2C) means failing → `Some(false)`
/// (smartmontools/ATA convention); anything else → `None` (no descriptor,
/// fixed-format sense, vendor oddities).
pub fn parse_ata_status_return_health(sense: &[u8]) -> Option<bool> {
    // Descriptor-format sense data: 0x72 (current) or 0x73 (deferred);
    // fixed-format sense (0x70/0x71) never carries descriptors.
    if sense.len() < 8 || !matches!(sense[0], 0x72 | 0x73) {
        return None;
    }
    let end = (8 + sense[7] as usize).min(sense.len());
    let mut pos = 8usize;
    while pos + 2 <= end {
        let descriptor_type = sense[pos];
        let descriptor_len = sense[pos + 1] as usize;
        let next = pos + 2 + descriptor_len;
        if descriptor_len == 0 || next > end {
            break; // malformed descriptor list
        }
        if descriptor_type == DESC_ATA_STATUS_RETURN {
            if descriptor_len < DESC_ATA_STATUS_RETURN_LEN {
                return None;
            }
            // Offsets 9/11 are the (7:0) bytes of LBA MID / LBA HIGH — the
            // registers SMART RETURN STATUS reports its verdict in.
            return match (sense[pos + 9], sense[pos + 11]) {
                (ATA_SMART_LBA_MID, ATA_SMART_LBA_HIGH) => Some(true),
                (0xF4, 0x2C) => Some(false),
                _ => None,
            };
        }
        pos = next;
    }
    None
}

/// Human-readable CHECK CONDITION diagnostics (gate 1): sense key + ASC /
/// ASCQ for the fixed (70h) and descriptor (72h) sense formats, followed by
/// a full hex dump of the returned sense bytes. Embedded into the pass
/// through error messages so the live gate run captures the bridge's
/// rejection reason (e.g. ILLEGAL REQUEST / 20 00 = "the bridge does not
/// understand this CDB").
pub fn describe_sense(sense: &[u8]) -> String {
    if sense.is_empty() {
        return "no sense data".to_owned();
    }
    let parsed = match sense[0] & 0x7F {
        0x70 if sense.len() >= 14 => format!(
            "fixed sense: key {} ASC 0x{:02X} ASCQ 0x{:02X}",
            sense[2] & 0x0F,
            sense[12],
            sense[13]
        ),
        0x72 if sense.len() >= 4 => format!(
            "descriptor sense: key {} ASC 0x{:02X} ASCQ 0x{:02X}",
            sense[1] & 0x0F,
            sense[2],
            sense[3]
        ),
        _ => format!("unknown sense format 0x{:02X}", sense[0]),
    };
    let hex = sense
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    format!("{parsed} ({} bytes: {hex})", sense.len())
}

/// Sense buffer capacity for one ATA Status Return descriptor.
const SENSE_LEN: usize = 96;
/// SMART READ DATA returns one 512-byte sector.
const DATA_LEN: usize = 512;
/// Data slot inside the aligned pass-through buffer (well clear of the
/// struct and the sense area; sector-aligned for adapter alignment rules).
const DATA_OFFSET: usize = 512;
/// Command timeout, seconds.
const TIMEOUT_SECS: u32 = 20;

/// Passthrough transports of the gate-1 matrix: HOW the CDB reaches the
/// device (IOCTL shape). Both run on a read-write handle — the elevated live
/// run proved the port driver denies pass-through without GENERIC_WRITE
/// (ACCESS_DENIED on the ioctl itself), so the read-only variants were
/// dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    /// `SCSI_PASS_THROUGH_DIRECT` (ioctl 0x4D014), data transferred into a
    /// separate aligned buffer.
    Sptd,
    /// `SCSI_PASS_THROUGH` (ioctl 0x4D004) with one combined
    /// `[struct][sense][data]` ioctl buffer (the smartmontools-style single
    /// allocation).
    Spt,
}

impl Transport {
    /// PIO Data-In command through this transport; returns the received
    /// data bytes.
    fn data_in(self, handle: HANDLE, cdb: &[u8], data_len: usize) -> Result<Vec<u8>, SgError> {
        match self {
            Transport::Sptd => sptd_data_in(handle, cdb, data_len),
            Transport::Spt => spt_data_in(handle, cdb, data_len),
        }
    }

    /// Non-data command through this transport; returns the SCSI status byte
    /// (0 = GOOD) and the sense data returned by the driver.
    fn non_data(self, handle: HANDLE, cdb: &[u8]) -> Result<(u8, Vec<u8>), SgError> {
        match self {
            Transport::Sptd => {
                let outcome = sptd_non_data(handle, cdb)?;
                Ok((outcome.scsi_status, outcome.sense))
            }
            Transport::Spt => spt_non_data(handle, cdb),
        }
    }
}

/// ATA PASS-THROUGH CDB width: the 16-byte form (0x85) and the 12-byte form
/// (0xA1) differ in field layout (FEATURE/SECTOR_COUNT are single bytes in
/// the 12-byte form) and capability (48-bit addressing exists only in the
/// 16-byte form). Some bridges CHECK-CONDITION the 0x85 CDB but accept 0xA1
/// — the elevated live run made the width a matrix dimension.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CdbWidth {
    Sixteen,
    Twelve,
}

impl CdbWidth {
    fn smart_read_data_cdb(self) -> Vec<u8> {
        match self {
            CdbWidth::Sixteen => cdb_smart_read_data().to_vec(),
            CdbWidth::Twelve => cdb_smart_read_data_12().to_vec(),
        }
    }

    fn smart_return_status_cdb(self, check_condition: bool) -> Vec<u8> {
        match self {
            CdbWidth::Sixteen => cdb_smart_return_status(check_condition).to_vec(),
            CdbWidth::Twelve => cdb_smart_return_status_12(check_condition).to_vec(),
        }
    }

    fn identify_device_cdb(self) -> Vec<u8> {
        match self {
            CdbWidth::Sixteen => cdb_identify_device().to_vec(),
            CdbWidth::Twelve => cdb_identify_device_12().to_vec(),
        }
    }

    fn execute_offline_cdb(self, subcommand: u8) -> Vec<u8> {
        match self {
            CdbWidth::Sixteen => cdb_smart_execute_offline(subcommand).to_vec(),
            CdbWidth::Twelve => cdb_smart_execute_offline_12(subcommand).to_vec(),
        }
    }

    fn read_log_cdb(self, log_address: u8) -> Vec<u8> {
        match self {
            CdbWidth::Sixteen => cdb_smart_read_log(log_address).to_vec(),
            CdbWidth::Twelve => cdb_smart_read_log_12(log_address).to_vec(),
        }
    }
}

/// One matrix cell: ioctl shape + CDB width. Both halves run on a read-write
/// handle (see [`Transport`]); the CDB content is always a read-only ATA
/// command (SMART READ DATA / RETURN STATUS / IDENTIFY DEVICE) — D1 is
/// unaffected, the write bit only satisfies the SCSI stack's access check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Variant {
    transport: Transport,
    width: CdbWidth,
}

impl Variant {
    /// The gate-1 try order (orchestrator directive): SPTD first, then
    /// combined SPT; within each transport 16-byte CDB before 12-byte. The
    /// first variant that delivers the SMART sector wins.
    const TRY_ORDER: [Variant; 4] = [
        Variant {
            transport: Transport::Sptd,
            width: CdbWidth::Sixteen,
        },
        Variant {
            transport: Transport::Sptd,
            width: CdbWidth::Twelve,
        },
        Variant {
            transport: Transport::Spt,
            width: CdbWidth::Sixteen,
        },
        Variant {
            transport: Transport::Spt,
            width: CdbWidth::Twelve,
        },
    ];

    /// Stable label for warnings and live-test output (kept short: the
    /// winner rides as the single-line `passthrough: <label>` warning).
    fn label(self) -> &'static str {
        match (self.transport, self.width) {
            (Transport::Sptd, CdbWidth::Sixteen) => "SPTD+RW+CDB16",
            (Transport::Sptd, CdbWidth::Twelve) => "SPTD+RW+CDB12",
            (Transport::Spt, CdbWidth::Sixteen) => "SPT+RW+CDB16",
            (Transport::Spt, CdbWidth::Twelve) => "SPT+RW+CDB12",
        }
    }
}

/// Resolves the device argument into the `\\.\PhysicalDriveN` path the
/// pass-through functions work on (shared by the SMART, self-test and
/// snt.rs SNT transports).
pub(crate) fn passthrough_device_path(device: &str) -> Result<String, SgError> {
    let number = physical_drive_number(device).ok_or_else(|| {
        SgError::Other(format!(
            "native SAT pass-through needs a \\\\.\\PhysicalDriveN device, got '{device}'"
        ))
    })?;
    Ok(format!(r"\\.\PhysicalDrive{number}"))
}

/// Success of one [`run_variant_matrix`] call: the payload plus every
/// diagnostic note collected along the way (earlier variants' failures and
/// the winner announcement).
#[derive(Debug)]
struct MatrixOutcome<T> {
    value: T,
    warnings: Vec<String>,
}

/// True for the Win32 ERROR_ACCESS_DENIED code (the open-needs-elevation
/// signature of the pass-through handle).
pub(crate) fn is_access_denied(err: &windows::core::Error) -> bool {
    err.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0)
}

/// Runs one pass-through command through the gate-1 variant matrix
/// ([`Variant::TRY_ORDER`]): every variant opens its own (short-lived)
/// handle — the caller never holds one across long operations (the self-test
/// polls for minutes) — and [`Variant::TRY_ORDER`] is tried until one
/// succeeds. The winner and every failure reason (including full CHECK
/// CONDITION sense dumps) are collected into the warnings.
///
/// `elevation_on_open_denied` maps a matrix where EVERY variant failed at
/// CreateFileW with ERROR_ACCESS_DENIED to [`SgError::ElevationRequired`]
/// (exit 4, PLAN.md step 21: the two self-test functions report it instead of
/// the generic transport error). `sat_read_smart` keeps its historical
/// behavior (`false`): the total failure stays an `Other` error whose message
/// enumerates all reasons. `open` is injected so the failure classification
/// stays unit-testable without touching real devices.
fn run_variant_matrix<T, E>(
    path: &str,
    elevation_on_open_denied: bool,
    mut open: E,
    mut attempt: impl FnMut(HANDLE, Variant, &mut Vec<String>) -> Result<T, SgError>,
) -> Result<MatrixOutcome<T>, SgError>
where
    E: FnMut(&str) -> Result<HANDLE, windows::core::Error>,
{
    let mut warnings = Vec::new();
    let mut failures = Vec::new();
    // Stays true only when every variant failed at the OPEN step with
    // ACCESS_DENIED (any variant that got past open clears it).
    let mut all_opens_denied = true;
    for variant in Variant::TRY_ORDER {
        let handle = match open(path) {
            Ok(handle) => handle,
            Err(err) => {
                let denied = is_access_denied(&err);
                let err = SgError::Other(format!("{path}: open for pass-through failed ({err})"));
                let reason = format!("[{}] open failed ({err})", variant.label());
                warnings.push(format!("{path}: {reason}"));
                failures.push(reason);
                all_opens_denied &= denied;
                continue;
            }
        };
        all_opens_denied = false;
        match attempt(handle, variant, &mut warnings) {
            Ok(value) => {
                let _ = unsafe { CloseHandle(handle) };
                return Ok(MatrixOutcome { value, warnings });
            }
            Err(err) => {
                let reason = format!("[{}] {err}", variant.label());
                warnings.push(format!("{path}: {reason}"));
                failures.push(reason);
            }
        }
        let _ = unsafe { CloseHandle(handle) };
    }
    if elevation_on_open_denied && all_opens_denied {
        Err(SgError::ElevationRequired)
    } else {
        Err(SgError::Other(format!(
            "{path}: every passthrough variant failed ({})",
            failures.join("; ")
        )))
    }
}

/// Reads SMART through a SAT bridge (best effort). Only `\\.\PhysicalDriveN`
/// paths are handled. The passthrough variant is picked by the gate-1
/// matrix: [`Variant::TRY_ORDER`] is tried until one delivers a parseable
/// SMART READ DATA sector; the winner and every failure reason (including
/// full CHECK CONDITION sense dumps) are logged into the warnings.
/// Model/serial come from the storage descriptor with an ATA IDENTIFY
/// fallback; the health verdict from SMART RETURN STATUS sense data.
pub fn sat_read_smart(device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
    let path = passthrough_device_path(device)?;
    let outcome = run_variant_matrix(
        &path,
        false,
        open_for_passthrough,
        |handle, variant, warnings| sat_read_smart_transport(handle, &path, variant, warnings),
    )?;
    Ok((outcome.value, outcome.warnings))
}

/// Starts a SMART self-test on `device` through the gate-1 variant matrix
/// (PLAN.md step 21): SMART EXECUTE OFF-LINE IMMEDIATE with the given ATA
/// subcommand (0x01 short / 0x02 extended off-line — the captive forms are
/// not accepted). Returns the transport diagnostics (previous variants'
/// failure reasons plus the winning variant tag) so the orchestration layer
/// can ride them in its warnings; every variant opens and closes its own
/// handle (nothing is held across the minutes of polling that follow).
pub fn sat_execute_selftest(device: &str, subcommand: u8) -> Result<Vec<String>, SgError> {
    let path = passthrough_device_path(device)?;
    let outcome = run_variant_matrix(
        &path,
        true,
        open_for_passthrough,
        |handle, variant, warnings| {
            let (scsi_status, sense) = variant
                .transport
                .non_data(handle, &variant.width.execute_offline_cdb(subcommand))?;
            if scsi_status != 0 {
                return Err(SgError::Other(format!(
                    "SMART EXECUTE OFF-LINE failed (SCSI status {scsi_status} — {})",
                    describe_sense(&sense)
                )));
            }
            warnings.push(format!("passthrough: {}", variant.label()));
            Ok(())
        },
    )?;
    Ok(outcome.warnings)
}

/// Reads the 512-byte self-test log sector (log address 0x06) through the
/// gate-1 variant matrix (PLAN.md step 21): SMART READ LOG SECTOR, PIO
/// Data-In. Returns the raw sector plus the transport diagnostics (same
/// shape as [`sat_execute_selftest`]); the sector is parsed by
/// `sg_core::selftest::parse_self_test_log`.
pub fn sat_read_self_test_log(device: &str) -> Result<(Vec<u8>, Vec<String>), SgError> {
    let path = passthrough_device_path(device)?;
    let outcome = run_variant_matrix(
        &path,
        true,
        open_for_passthrough,
        |handle, variant, warnings| {
            let sector = variant.transport.data_in(
                handle,
                &variant.width.read_log_cdb(SELF_TEST_LOG_ADDRESS),
                DATA_LEN,
            )?;
            warnings.push(format!("passthrough: {}", variant.label()));
            Ok(sector)
        },
    )?;
    Ok((outcome.value, outcome.warnings))
}

/// sg-win implementation of the sg-core native self-test provider (step 21,
/// the SAT/ATA transport); attached in main.rs so sg-core stays
/// platform-independent (same pattern as [`crate::nvme::NativeSmartWin`]).
pub struct NativeSelftestWin;

impl sg_core::selftest::NativeSelftest for NativeSelftestWin {
    fn execute_offline(&self, device: &str, subcommand: u8) -> Result<Vec<String>, SgError> {
        sat_execute_selftest(device, subcommand)
    }

    fn read_self_test_log(&self, device: &str) -> Result<(Vec<u8>, Vec<String>), SgError> {
        sat_read_self_test_log(device)
    }
}

/// Full SMART read through one already-chosen variant: SMART READ DATA
/// (must succeed — it decides the variant), then SMART RETURN STATUS and
/// ATA IDENTIFY (best effort; their failures degrade to warnings). Announces
/// the winning variant in `warnings`.
fn sat_read_smart_transport(
    handle: HANDLE,
    path: &str,
    variant: Variant,
    warnings: &mut Vec<String>,
) -> Result<SmartReport, SgError> {
    // 1) SMART READ DATA → attribute sector (the variant decider).
    let sector =
        variant
            .transport
            .data_in(handle, &variant.width.smart_read_data_cdb(), DATA_LEN)?;
    let attributes = parse_smart_sector(&sector).ok_or_else(|| {
        SgError::Other(format!("{path}: SMART READ DATA returned a short sector"))
    })?;
    warnings.push(format!("passthrough: {}", variant.label()));

    // 2) SMART RETURN STATUS with CK_COND → health from the ATA Status
    // Return descriptor. With CK_COND the bridge answers CHECK CONDITION
    // (sense key 1, ASC 0x00, ASCQ 0x1D "ATA pass-through information
    // available") even for a healthy drive — the standard SAT answer, not a
    // transport failure. The descriptor may also ride on a GOOD status, so
    // the sense is parsed regardless of the SCSI status.
    let health = match variant
        .transport
        .non_data(handle, &variant.width.smart_return_status_cdb(true))
    {
        Ok((scsi_status, sense)) => {
            let (health, warning) = classify_return_status(scsi_status, &sense, path);
            if let Some(warning) = warning {
                warnings.push(warning);
            }
            health
        }
        Err(err) => {
            warnings.push(format!("{path}: SMART RETURN STATUS failed ({err})"));
            None
        }
    };
    let (report, mut report_warnings) = report_from_attributes(path, &attributes, health);
    warnings.append(&mut report_warnings);

    // 3) Identity: ATA IDENTIFY DEVICE FIRST (it names the real drive); the
    // storage descriptor only fills gaps (PLAN.md step 20 gate-1 live
    // finding: over USB bridges it names the BRIDGE — "USB 3.1" — never the
    // drive).
    let identify = variant
        .transport
        .data_in(handle, &variant.width.identify_device_cdb(), DATA_LEN)
        .map(|sector| parse_identify_identity(&sector));
    let descriptor = query_storage_identity(handle).unwrap_or((None, None));
    let ((model, serial), identify_warning) = resolve_identity(identify, descriptor);
    if let Some(warning) = identify_warning {
        warnings.push(format!("{path}: {warning}"));
    }
    if model.is_none() || serial.is_none() {
        warnings.push(format!(
            "{path}: model/serial not available (ATA IDENTIFY and storage descriptor)"
        ));
    }
    let mut report = report;
    report.model = model;
    report.serial = serial;
    Ok(report)
}

/// Health (plus an optional diagnostic warning) from one SMART RETURN
/// STATUS response. The ATA Status Return descriptor can arrive on a GOOD
/// status as well as on the CHECK CONDITION that CK_COND elicits on most
/// bridges, so the sense bytes are parsed regardless of `scsi_status`. Only
/// a CHECK CONDITION whose sense carries no usable ATA descriptor is
/// flagged: a parsed descriptor — healthy 4F/C2 or failing F4/2C — is the
/// standard SAT answer, never a degradation.
fn classify_return_status(
    scsi_status: u8,
    sense: &[u8],
    path: &str,
) -> (Option<bool>, Option<String>) {
    let health = parse_ata_status_return_health(sense);
    let warning = if health.is_none() && scsi_status != 0 {
        Some(format!(
            "{path}: SMART RETURN STATUS — SCSI status {scsi_status} ({})",
            describe_sense(sense)
        ))
    } else {
        None
    };
    (health, warning)
}

/// Identity resolution for the SAT path: ATA IDENTIFY DEVICE is the PRIMARY
/// source — it names the drive itself. The storage descriptor only fills the
/// fields IDENTIFY left empty: over USB bridges it names the BRIDGE (the
/// live gate-1 run returned "USB 3.1" / a bridge serial), which must never
/// override the drive's own identity. An IDENTIFY failure becomes a warning
/// and keeps the descriptor fallback.
fn resolve_identity(
    identify: Result<(Option<String>, Option<String>), SgError>,
    descriptor: (Option<String>, Option<String>),
) -> ((Option<String>, Option<String>), Option<String>) {
    let (mut identity, warning) = match identify {
        Ok(identity) => (identity, None),
        Err(err) => ((None, None), Some(format!("ATA IDENTIFY failed ({err})"))),
    };
    if identity.0.is_none() || identity.1.is_none() {
        identity.0 = identity.0.or(descriptor.0);
        identity.1 = identity.1.or(descriptor.1);
    }
    (identity, warning)
}

/// Opens the drive for pass-through, always read-write: the elevated live
/// run proved the port driver rejects pass-through IOCTLs without
/// GENERIC_WRITE on the handle (ACCESS_DENIED on the ioctl itself, opening
/// succeeded) — port drivers treat pass-through as potentially mutating,
/// smartmontools opens the device read-write for the same reason. D1 is
/// unaffected: the issued commands (SMART READ DATA, SMART RETURN STATUS,
/// IDENTIFY DEVICE, EXECUTE OFF-LINE, READ LOG) never write media; the write
/// bit only satisfies the SCSI stack's access check. On physical drives this
/// normally requires elevation; the raw Win32 error is returned so the
/// variant matrix can classify ERROR_ACCESS_DENIED.
pub(crate) fn open_for_passthrough(path: &str) -> Result<HANDLE, windows::core::Error> {
    let mut wide: Vec<u16> = path.encode_utf16().collect();
    wide.push(0);
    unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0 | GENERIC_WRITE.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
}

/// Copies a variable-length CDB (16- or 12-byte ATA PASS-THROUGH) into the
/// fixed 16-byte field of the SCSI pass-through structs and returns the
/// CDBLength value.
fn copy_cdb_into(cdb: &[u8]) -> ([u8; 16], u8) {
    let mut field = [0u8; 16];
    field[..cdb.len()].copy_from_slice(cdb);
    (field, cdb.len() as u8)
}

/// Issues one SPTD PIO Data-In command into the aligned buffer and copies
/// the data out. Shared with the snt.rs SNT transports (their Realtek and
/// ASMedia CDBs and the JMicron data/reply phases are all Data-In).
pub(crate) fn sptd_data_in(
    handle: HANDLE,
    cdb: &[u8],
    data_len: usize,
) -> Result<Vec<u8>, SgError> {
    use sg_core::traits::AlignedBuf;

    // One aligned buffer: [0..DATA_OFFSET) unused, data at DATA_OFFSET.
    // The SPTD struct itself is serialized into the ioctl input; sense data
    // comes back in the ioctl output right after the echoed struct.
    let data = AlignedBuf::new(DATA_OFFSET + data_len, 4096)?;
    // SAFETY: DATA_OFFSET is inside the `DATA_OFFSET + data_len` allocation,
    // which outlives the IOCTL below.
    let data_buffer = unsafe {
        (data.as_ptr() as *mut u8)
            .add(DATA_OFFSET)
            .cast::<std::ffi::c_void>()
    };
    let (cdb_field, cdb_length) = copy_cdb_into(cdb);
    let mut sptd = SCSI_PASS_THROUGH_DIRECT {
        Length: std::mem::size_of::<SCSI_PASS_THROUGH_DIRECT>() as u16,
        ScsiStatus: 0,
        PathId: 0,
        TargetId: 0,
        Lun: 0,
        CdbLength: cdb_length,
        SenseInfoLength: SENSE_LEN as u8,
        DataIn: SCSI_IOCTL_DATA_IN as u8,
        DataTransferLength: data_len as u32,
        TimeOutValue: TIMEOUT_SECS,
        DataBuffer: data_buffer,
        SenseInfoOffset: std::mem::size_of::<SCSI_PASS_THROUGH_DIRECT>() as u32,
        Cdb: cdb_field,
    };
    let outcome = pass_through(handle, &mut sptd)?;
    if outcome.scsi_status != 0 {
        return Err(SgError::Other(format!(
            "data-in pass-through failed (SCSI status {} — {})",
            outcome.scsi_status,
            describe_sense(&outcome.sense)
        )));
    }
    Ok(data[DATA_OFFSET..DATA_OFFSET + data_len].to_vec())
}

/// Issues one SPTD non-data command.
pub(crate) fn sptd_non_data(handle: HANDLE, cdb: &[u8]) -> Result<PassThroughOutcome, SgError> {
    let (cdb_field, cdb_length) = copy_cdb_into(cdb);
    let mut sptd = SCSI_PASS_THROUGH_DIRECT {
        Length: std::mem::size_of::<SCSI_PASS_THROUGH_DIRECT>() as u16,
        ScsiStatus: 0,
        PathId: 0,
        TargetId: 0,
        Lun: 0,
        CdbLength: cdb_length,
        SenseInfoLength: SENSE_LEN as u8,
        DataIn: SCSI_IOCTL_DATA_UNSPECIFIED as u8,
        DataTransferLength: 0,
        TimeOutValue: TIMEOUT_SECS,
        DataBuffer: std::ptr::null_mut(),
        SenseInfoOffset: std::mem::size_of::<SCSI_PASS_THROUGH_DIRECT>() as u32,
        Cdb: cdb_field,
    };
    pass_through(handle, &mut sptd)
}

/// Rounds `value` up to a multiple of `align` (a power of two).
fn align_up(value: usize, align: usize) -> usize {
    (value + align - 1) & !(align - 1)
}

/// Offsets of the combined `SCSI_PASS_THROUGH` ioctl buffer
/// `[struct][sense][data]`: `(sense_offset, data_offset, total_len)`. Both
/// offsets are 8-aligned — storport rejects misaligned sense/data offsets.
fn spt_combined_layout(data_len: usize) -> (usize, usize, usize) {
    let sense_offset = align_up(std::mem::size_of::<SCSI_PASS_THROUGH>(), 8);
    let data_offset = align_up(sense_offset + SENSE_LEN, 8);
    (sense_offset, data_offset, data_offset + data_len)
}

/// Builds the `SCSI_PASS_THROUGH` header for the combined-buffer transport:
/// variable-length CDB (16- or 12-byte ATA PASS-THROUGH);
/// `SenseInfoOffset`/`DataBufferOffset` are offsets into the ioctl system
/// buffer (for DATA_IN the driver echoes the struct and writes sense/data
/// into the output buffer at exactly these offsets; with METHOD_BUFFERED
/// input and output share one system buffer).
fn build_spt_combined(
    cdb: &[u8],
    data_in: u8,
    transfer_len: u32,
    sense_offset: usize,
    data_offset: usize,
) -> SCSI_PASS_THROUGH {
    let (cdb_field, cdb_length) = copy_cdb_into(cdb);
    SCSI_PASS_THROUGH {
        Length: std::mem::size_of::<SCSI_PASS_THROUGH>() as u16,
        ScsiStatus: 0,
        PathId: 0,
        TargetId: 0,
        Lun: 0,
        CdbLength: cdb_length,
        SenseInfoLength: SENSE_LEN as u8,
        DataIn: data_in,
        DataTransferLength: transfer_len,
        TimeOutValue: TIMEOUT_SECS,
        DataBufferOffset: data_offset,
        SenseInfoOffset: sense_offset as u32,
        Cdb: cdb_field,
    }
}

/// Issues one combined-buffer SPT PIO Data-In command and copies the data
/// out of the output buffer.
fn spt_data_in(handle: HANDLE, cdb: &[u8], data_len: usize) -> Result<Vec<u8>, SgError> {
    let (sense_offset, data_offset, total) = spt_combined_layout(data_len);
    let mut input = vec![0u8; total];
    let header = build_spt_combined(
        cdb,
        SCSI_IOCTL_DATA_IN as u8,
        data_len as u32,
        sense_offset,
        data_offset,
    );
    let header_bytes = crate::probe::as_bytes(&header);
    input[..header_bytes.len()].copy_from_slice(header_bytes);
    let mut output = vec![0u8; total];
    unsafe { issue_ioctl(handle, IOCTL_SCSI_PASS_THROUGH, &input, &mut output)? };
    let echoed: SCSI_PASS_THROUGH = unsafe { std::ptr::read_unaligned(output.as_ptr().cast()) };
    let sense = read_spt_sense(&output, sense_offset, echoed.SenseInfoLength);
    if echoed.ScsiStatus != 0 {
        return Err(SgError::Other(format!(
            "data-in pass-through failed (SCSI status {} — {})",
            echoed.ScsiStatus,
            describe_sense(&sense)
        )));
    }
    Ok(output[data_offset..data_offset + data_len].to_vec())
}

/// Slices the sense data out of the combined-buffer ioctl output (0 length
/// when the driver returned none).
fn read_spt_sense(output: &[u8], sense_offset: usize, sense_length: u8) -> Vec<u8> {
    let sense_end = (sense_offset + sense_length as usize).min(output.len());
    if sense_end > sense_offset {
        output[sense_offset..sense_end].to_vec()
    } else {
        Vec::new()
    }
}

/// Issues one combined-buffer SPT non-data command; returns the SCSI status
/// byte and the sense data.
fn spt_non_data(handle: HANDLE, cdb: &[u8]) -> Result<(u8, Vec<u8>), SgError> {
    let (sense_offset, _data_offset, total) = spt_combined_layout(0);
    let mut input = vec![0u8; total];
    let header = build_spt_combined(cdb, SCSI_IOCTL_DATA_UNSPECIFIED as u8, 0, sense_offset, 0);
    let header_bytes = crate::probe::as_bytes(&header);
    input[..header_bytes.len()].copy_from_slice(header_bytes);
    let mut output = vec![0u8; total];
    unsafe { issue_ioctl(handle, IOCTL_SCSI_PASS_THROUGH, &input, &mut output)? };
    let echoed: SCSI_PASS_THROUGH = unsafe { std::ptr::read_unaligned(output.as_ptr().cast()) };
    let sense = read_spt_sense(&output, sense_offset, echoed.SenseInfoLength);
    Ok((echoed.ScsiStatus, sense))
}

/// Outcome of one SCSI pass-through request.
pub(crate) struct PassThroughOutcome {
    /// SCSI status byte (0 = GOOD).
    pub(crate) scsi_status: u8,
    /// Sense data returned by the driver (empty when none).
    pub(crate) sense: Vec<u8>,
}

/// Issues one SPTD Data-Out command from the aligned buffer (the snt.rs
/// JMicron "NVM Command Set Payload" phase — the only Data-Out in the
/// codebase). Returns the pass-through outcome; SCSI status is the
/// caller's decision.
pub(crate) fn sptd_data_out(
    handle: HANDLE,
    cdb: &[u8],
    payload: &[u8],
) -> Result<PassThroughOutcome, SgError> {
    use sg_core::traits::AlignedBuf;

    let data_len = payload.len();
    // Same layout as [`sptd_data_in`]: the payload rides at DATA_OFFSET of
    // one aligned buffer, copied in before the ioctl.
    let mut data = AlignedBuf::new(DATA_OFFSET + data_len, 4096)?;
    data[DATA_OFFSET..DATA_OFFSET + data_len].copy_from_slice(payload);
    // SAFETY: DATA_OFFSET is inside the `DATA_OFFSET + data_len` allocation,
    // which outlives the IOCTL below.
    let data_buffer = unsafe {
        (data.as_ptr() as *mut u8)
            .add(DATA_OFFSET)
            .cast::<std::ffi::c_void>()
    };
    let (cdb_field, cdb_length) = copy_cdb_into(cdb);
    let mut sptd = SCSI_PASS_THROUGH_DIRECT {
        Length: std::mem::size_of::<SCSI_PASS_THROUGH_DIRECT>() as u16,
        ScsiStatus: 0,
        PathId: 0,
        TargetId: 0,
        Lun: 0,
        CdbLength: cdb_length,
        SenseInfoLength: SENSE_LEN as u8,
        DataIn: SCSI_IOCTL_DATA_OUT as u8,
        DataTransferLength: data_len as u32,
        TimeOutValue: TIMEOUT_SECS,
        DataBuffer: data_buffer,
        SenseInfoOffset: std::mem::size_of::<SCSI_PASS_THROUGH_DIRECT>() as u32,
        Cdb: cdb_field,
    };
    pass_through(handle, &mut sptd)
}

/// Serializes the SPTD struct into the ioctl input buffer, issues
/// IOCTL_SCSI_PASS_THROUGH_DIRECT and reads back the echoed struct (SCSI
/// status) plus the sense data from the ioctl output buffer. Data itself is
/// transferred directly into `DataBuffer` (the DIRECT part of the IOCTL).
pub(crate) fn pass_through(
    handle: HANDLE,
    sptd: &mut SCSI_PASS_THROUGH_DIRECT,
) -> Result<PassThroughOutcome, SgError> {
    let struct_len = std::mem::size_of::<SCSI_PASS_THROUGH_DIRECT>();
    let mut input = vec![0u8; struct_len];
    unsafe {
        std::ptr::copy_nonoverlapping(
            sptd as *const SCSI_PASS_THROUGH_DIRECT as *const u8,
            input.as_mut_ptr(),
            struct_len,
        );
    }
    let mut output = vec![0u8; struct_len + SENSE_LEN];
    unsafe { issue_ioctl(handle, IOCTL_SCSI_PASS_THROUGH_DIRECT, &input, &mut output)? };
    // The driver echoes the struct into the output: ScsiStatus at offset 2,
    // SenseInfoLength at offset 7, sense data at SenseInfoOffset.
    let scsi_status = output[2];
    let sense_length = output[7] as usize;
    let sense_offset = std::mem::size_of::<SCSI_PASS_THROUGH_DIRECT>();
    let sense_end = (sense_offset + sense_length).min(output.len());
    let sense = if sense_end > sense_offset {
        output[sense_offset..sense_end].to_vec()
    } else {
        Vec::new()
    };
    Ok(PassThroughOutcome { scsi_status, sense })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a 512-byte attribute sector with the parsed subset (ids
    /// 5, 9, 177, 194, 199) plus an unused id-0 slot.
    fn sector_fixture() -> Vec<u8> {
        let mut sector = vec![0u8; 512];
        sector[0..2].copy_from_slice(&16u16.to_le_bytes()); // SMART version
        let mut put = |entry: usize, id: u8, flags: u16, value: u8, worst: u8, raw: [u8; 6]| {
            let base = 2 + entry * 12;
            sector[base] = id;
            sector[base + 1..base + 3].copy_from_slice(&flags.to_le_bytes());
            sector[base + 3] = value;
            sector[base + 4] = worst;
            sector[base + 5..base + 11].copy_from_slice(&raw);
        };
        put(0, 0, 0, 0, 0, [0; 6]); // unused slot → skipped
        put(
            1,
            5,
            0x33,
            100,
            100,
            0u64.to_le_bytes()[..6].try_into().unwrap(),
        );
        put(
            2,
            9,
            0x32,
            98,
            0,
            1234u64.to_le_bytes()[..6].try_into().unwrap(),
        );
        put(
            3,
            177,
            0x23,
            95,
            95,
            95u64.to_le_bytes()[..6].try_into().unwrap(),
        );
        put(
            4,
            194,
            0x22,
            67,
            45,
            34u64.to_le_bytes()[..6].try_into().unwrap(),
        );
        put(
            5,
            199,
            0x3E,
            200,
            200,
            0u64.to_le_bytes()[..6].try_into().unwrap(),
        );
        sector
    }

    #[test]
    fn parses_attribute_sector_subset() {
        let attributes = parse_smart_sector(&sector_fixture()).expect("fixture parses");
        assert_eq!(attributes.len(), 5, "the id-0 slot is skipped");
        let by_id = |id: u8| attributes.iter().find(|a| a.id == id).unwrap();
        let realloc = by_id(5);
        assert_eq!(realloc.raw_u64(), 0);
        assert_eq!((realloc.value, realloc.worst), (100, 100));
        assert_eq!(by_id(9).raw_u64(), 1234);
        assert_eq!(by_id(177).raw_u64(), 95);
        assert_eq!(by_id(194).raw_u64(), 34);
        assert_eq!(by_id(199).raw_u64(), 0);
    }

    #[test]
    fn short_sector_is_none() {
        let sector = sector_fixture();
        assert!(parse_smart_sector(&sector).is_some());
        assert_eq!(parse_smart_sector(&sector[..361]), None);
        assert_eq!(parse_smart_sector(&[]), None);
    }

    #[test]
    fn cdb_smart_read_data_matches_sat_layout() {
        // SAT-5 ATA PASS-THROUGH(16): 16-bit register pairs with the high
        // byte first — FEATURES 3/4, SECTOR COUNT 5/6, LBA LOW 7/8, LBA MID
        // 9/10, LBA HIGH 11/12, DEVICE 13, COMMAND 14, CONTROL 15 = 0.
        let cdb = cdb_smart_read_data();
        let expected: [u8; 16] = [
            0x85, // ATA PASS-THROUGH(16)
            0x08, // PROTOCOL = 4 (PIO Data-In) << 1, EXTEND = 0
            0x0E, // T_DIR=1 | BYT_BLOK=1 | T_LENGTH=10b
            0x00, // FEATURES (15:8)
            0xD0, // FEATURES (7:0) = SMART READ DATA
            0x00, // SECTOR COUNT (15:8)
            0x01, // SECTOR COUNT (7:0) = 1
            0x00, // LBA LOW (15:8)
            0x00, // LBA LOW (7:0)
            0x00, // LBA MID (15:8)
            0x4F, // LBA MID (7:0) = SMART signature
            0x00, // LBA HIGH (15:8)
            0xC2, // LBA HIGH (7:0) = SMART signature
            0xA0, // DEVICE
            0xB0, // COMMAND = SMART
            0x00, // CONTROL
        ];
        assert_eq!(cdb, expected);
    }

    #[test]
    fn cdb_smart_return_status_matches_sat_layout() {
        // Non-data command: PROTOCOL = 3, CK_COND = 0x20 (SAT-5 bit 5), and
        // the 16-byte register-pair layout — the live-verified CDB.
        let cdb = cdb_smart_return_status(true);
        let expected: [u8; 16] = [
            0x85, // ATA PASS-THROUGH(16)
            0x06, // PROTOCOL = 3 (non-data) << 1, EXTEND = 0
            0x20, // CK_COND
            0x00, // FEATURES (15:8)
            0xDA, // FEATURES (7:0) = SMART RETURN STATUS
            0x00, // SECTOR COUNT (15:8)
            0x00, // SECTOR COUNT (7:0)
            0x00, // LBA LOW (15:8)
            0x00, // LBA LOW (7:0)
            0x00, // LBA MID (15:8)
            0x4F, // LBA MID (7:0) = SMART signature
            0x00, // LBA HIGH (15:8)
            0xC2, // LBA HIGH (7:0) = SMART signature
            0xA0, // DEVICE
            0xB0, // COMMAND = SMART
            0x00, // CONTROL
        ];
        assert_eq!(cdb, expected);
        // Without CK_COND byte 2 stays zero.
        assert_eq!(cdb_smart_return_status(false)[2], 0x00);
    }

    /// The real descriptor-format sense dump from the elevated live run on
    /// the owner's bridge (2026-12-04, PhysicalDrive1): CHECK CONDITION
    /// prompted by CK_COND — sense key 1, ASC 0x00, ASCQ 0x1D ("ATA
    /// pass-through information available"), ATA Status Return descriptor
    /// (type 0x09, length 12) with LBA MID/HIGH high bytes 4F/C2 (healthy),
    /// DEVICE 0xA0, STATUS 0x50.
    fn live_return_status_sense() -> Vec<u8> {
        vec![
            0x72, 0x01, 0x00, 0x1D, 0x00, 0x00, 0x00, 0x0E, // sense header
            0x09, 0x0C, // ATA Status Return: type, additional length 12
            0x00, 0x00, // EXTEND, ERROR
            0x00, 0x00, // SECTOR COUNT (15:0)
            0x00, 0x00, // LBA LOW (15:0)
            0x00, 0x4F, // LBA MID (15:0)
            0x00, 0xC2, // LBA HIGH (15:0)
            0xA0, 0x50, // DEVICE, STATUS
        ]
    }

    #[test]
    fn sense_health_from_live_ata_status_return_descriptor() {
        let live = live_return_status_sense();
        assert_eq!(parse_ata_status_return_health(&live), Some(true));

        // Failing drive: LBA MID/HIGH = F4 2C (the smartmontools/ATA failing
        // pair — the previous test's 2F F4 was wrong).
        let mut failing = live.clone();
        failing[17] = 0xF4; // des[9] = LBA MID (7:0)
        failing[19] = 0x2C; // des[11] = LBA HIGH (7:0)
        assert_eq!(parse_ata_status_return_health(&failing), Some(false));

        // Unknown register contents → None.
        let mut unknown = live.clone();
        unknown[17] = 0x11;
        unknown[19] = 0x22;
        assert_eq!(parse_ata_status_return_health(&unknown), None);

        // The descriptor type is the EXACT byte 0x09 — 0x12 (which the old
        // `type >> 1` decoding turned into 0x09) must not match.
        let mut wrong_type = live.clone();
        wrong_type[8] = 0x12;
        assert_eq!(parse_ata_status_return_health(&wrong_type), None);

        // Deferred-error descriptor format (0x73) parses like 0x72.
        let mut deferred = live.clone();
        deferred[0] = 0x73;
        assert_eq!(parse_ata_status_return_health(&deferred), Some(true));

        // Fixed-format sense (0x70) and empty input → None.
        let mut fixed = vec![0x70u8, 0, 0, 0, 0, 0, 0, 10];
        fixed.extend_from_slice(&[0; 10]);
        assert_eq!(parse_ata_status_return_health(&fixed), None);
        assert_eq!(parse_ata_status_return_health(&[]), None);

        // Descriptor-format sense WITHOUT the ATA descriptor → None.
        let mut other = vec![0x72, 0, 0, 0, 0, 0, 0, 4];
        other.extend_from_slice(&[0x0A, 0x02, 0, 0]); // vendor-specific descriptor
        assert_eq!(parse_ata_status_return_health(&other), None);
    }

    #[test]
    fn return_status_health_is_independent_of_scsi_status() {
        let sense = live_return_status_sense();
        // GOOD status carrying the descriptor: health must not be lost.
        assert_eq!(classify_return_status(0, &sense, "dev"), (Some(true), None));
        // CHECK CONDITION with a usable descriptor: the standard SAT answer
        // to CK_COND — health extracted, no degradation warning.
        assert_eq!(classify_return_status(2, &sense, "dev"), (Some(true), None));
        // CHECK CONDITION without a usable descriptor: warning with the dump.
        let (health, warning) = classify_return_status(2, &[], "dev");
        assert_eq!(health, None);
        assert!(warning
            .expect("unusable CHECK CONDITION must warn")
            .contains("SMART RETURN STATUS — SCSI status 2"),);
        // GOOD without sense (bridge ignored CK_COND): no warning here — the
        // generic "not confirmed" warning comes from report_from_attributes.
        assert_eq!(classify_return_status(0, &[], "dev"), (None, None));
    }

    #[test]
    fn report_maps_attributes() {
        let attributes = parse_smart_sector(&sector_fixture()).unwrap();
        let (report, warnings) =
            report_from_attributes(r"\\.\PhysicalDrive2", &attributes, Some(true));
        assert_eq!(report.passed, Some(true));
        assert_eq!(report.reallocated, Some(0));
        assert_eq!(report.power_on_hours, Some(1234));
        // Attribute 177 (wear) is deliberately not mapped (owner decision of
        // 2026-12-04); the rest of the sector still parses.
        assert_eq!(report.temperature_c, Some(34));
        assert_eq!(report.udma_crc_errors, Some(0));
        assert!(warnings.is_empty());

        // Health not confirmed → warning, passed stays None (exit stays 0).
        let (report, warnings) = report_from_attributes("dev", &attributes, None);
        assert_eq!(report.passed, None);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("SMART RETURN STATUS was not confirmed")),
            "got: {warnings:?}"
        );
        assert_eq!(
            sg_core::smart::exit_code_for_report(&report),
            sg_core::contract::ExitCode::Success
        );

        // Explicit SMART RETURN STATUS failure → exit 3.
        let (report, _) = report_from_attributes("dev", &attributes, Some(false));
        assert_eq!(
            sg_core::smart::exit_code_for_report(&report),
            sg_core::contract::ExitCode::SmartFail
        );
    }

    // (The vendor-packed wear-raw test was removed together with the wear
    // field itself — owner decision of 2026-12-04: attribute 177 is no
    // longer mapped at all.)

    /// Builds a 512-byte IDENTIFY DEVICE fixture: words are stored
    /// little-endian and ATA strings are transmitted high byte first, so a
    /// character pair "XY" occupies the word bytes [X at +1, Y at +0];
    /// an odd trailing character sits in the high byte of its word (low byte
    /// stays a space pad).
    fn identify_fixture() -> Vec<u8> {
        let mut identify = vec![0u8; 512];
        let mut put_string = |start_word: usize, count: usize, text: &str| {
            let bytes = &mut identify[start_word * 2..(start_word + count) * 2];
            for (word, pair) in text.as_bytes().chunks(2).enumerate() {
                bytes[word * 2] = if pair.len() == 2 { pair[1] } else { b' ' };
                bytes[word * 2 + 1] = pair[0];
            }
        };
        // Serial: words 10..=19, 15 characters (odd length on purpose).
        put_string(10, 10, "S21NXWAK123456L");
        // Model: words 27..=46, 25 characters (odd length on purpose),
        // space-padded to the full 40 bytes by the trailing zeros.
        put_string(27, 20, "SAMSUNG SSD 850 EVO 500GB");
        identify
    }

    #[test]
    fn identify_strings_are_byte_swapped_and_trimmed() {
        let (model, serial) = parse_identify_identity(&identify_fixture());
        assert_eq!(model.as_deref(), Some("SAMSUNG SSD 850 EVO 500GB"));
        assert_eq!(serial.as_deref(), Some("S21NXWAK123456L"));
    }

    #[test]
    fn identify_string_field_handles_short_and_dirty_sectors() {
        // Truncated sectors degrade per field without panicking: the serial
        // (bytes 20..40) still fits in a 40-byte slice, the model
        // (bytes 54..94) does not.
        let identify = identify_fixture();
        assert_eq!(
            ata_string_field(&identify[..40], 10, 10).as_deref(),
            Some("S21NXWAK123456L")
        );
        assert_eq!(ata_string_field(&identify[..40], 27, 20), None);
        assert_eq!(parse_identify_identity(&identify[..41]).0, None);
        assert_eq!(parse_identify_identity(&[]), (None, None));
        // Non-printable bytes inside a field are dropped, spaces trimmed.
        let mut dirty = identify_fixture();
        dirty[54] = 0x00; // low byte of model word 27 (the 2nd character 'A')
        let (model, _) = parse_identify_identity(&dirty);
        assert_eq!(model.as_deref(), Some("SMSUNG SSD 850 EVO 500GB"));
    }

    #[test]
    fn cdb_identify_device_matches_sat_layout() {
        let cdb = cdb_identify_device();
        let expected: [u8; 16] = [
            0x85, // ATA PASS-THROUGH(16)
            0x08, // PROTOCOL = 4 (PIO Data-In) << 1, EXTEND = 0
            0x0E, // T_DIR=1 | BYT_BLOK=1 | T_LENGTH=10b
            0x00, // FEATURES (15:8)
            0x00, // FEATURES (7:0) = 0
            0x00, // SECTOR COUNT (15:8)
            0x01, // SECTOR COUNT (7:0) = 1
            0x00, // LBA LOW (15:8)
            0x00, // LBA LOW (7:0)
            0x00, // LBA MID (15:8)
            0x00, // LBA MID (7:0)
            0x00, // LBA HIGH (15:8)
            0x00, // LBA HIGH (7:0)
            0xA0, // DEVICE
            0xEC, // COMMAND = IDENTIFY DEVICE
            0x00, // CONTROL
        ];
        assert_eq!(cdb, expected);
    }

    #[test]
    fn transport_try_order_is_the_gate_matrix() {
        // Orchestrator directive: SPTD first, then combined SPT; within each
        // transport 16-byte CDB before 12-byte. Read-only variants are gone
        // — the live run proved pass-through needs a read-write handle.
        assert_eq!(
            Variant::TRY_ORDER,
            [
                Variant {
                    transport: Transport::Sptd,
                    width: CdbWidth::Sixteen
                },
                Variant {
                    transport: Transport::Sptd,
                    width: CdbWidth::Twelve
                },
                Variant {
                    transport: Transport::Spt,
                    width: CdbWidth::Sixteen
                },
                Variant {
                    transport: Transport::Spt,
                    width: CdbWidth::Twelve
                },
            ]
        );
        assert_eq!(Variant::TRY_ORDER[0].label(), "SPTD+RW+CDB16");
        assert_eq!(Variant::TRY_ORDER[1].label(), "SPTD+RW+CDB12");
        assert_eq!(Variant::TRY_ORDER[2].label(), "SPT+RW+CDB16");
        assert_eq!(Variant::TRY_ORDER[3].label(), "SPT+RW+CDB12");
    }

    #[test]
    fn identify_is_the_primary_identity_source() {
        // The gate-1 live finding: over USB the storage descriptor names the
        // BRIDGE ("USB 3.1" / a bridge serial), not the drive — it must
        // never override what ATA IDENTIFY reported.
        let bridge = (Some("USB 3.1".to_owned()), Some("1A0000000000".to_owned()));
        let ((model, serial), warning) = resolve_identity(
            Ok((
                Some("SAMSUNG MZNLH512HALU-00000".to_owned()),
                Some("S5J9NX0F123456L".to_owned()),
            )),
            bridge.clone(),
        );
        assert_eq!(model.as_deref(), Some("SAMSUNG MZNLH512HALU-00000"));
        assert_eq!(serial.as_deref(), Some("S5J9NX0F123456L"));
        assert_eq!(warning, None);

        // A failed IDENTIFY degrades to the descriptor (better than nothing)
        // with a warning carrying the reason.
        let ((model, serial), warning) = resolve_identity(
            Err(SgError::Other("CHECK CONDITION".to_owned())),
            bridge.clone(),
        );
        assert_eq!(model.as_deref(), Some("USB 3.1"));
        assert_eq!(serial.as_deref(), Some("1A0000000000"));
        assert!(warning.is_some_and(|w| w.contains("ATA IDENTIFY failed")));

        // An empty-but-successful IDENTIFY also falls through per field.
        let ((model, _serial), warning) = resolve_identity(Ok((None, None)), (bridge.0, None));
        assert_eq!(model.as_deref(), Some("USB 3.1"));
        assert_eq!(warning, None);

        // Nothing anywhere stays None (honest absence).
        let ((model, serial), warning) = resolve_identity(Ok((None, None)), (None, None));
        assert_eq!((model, serial), (None, None));
        assert_eq!(warning, None);
    }

    #[test]
    fn spt_combined_layout_offsets_are_ordered_and_aligned() {
        let (sense_offset, data_offset, total) = spt_combined_layout(DATA_LEN);
        // Sense starts after the struct, data after the sense area; both
        // 8-aligned (storport rejects misaligned offsets), total = data end.
        assert!(sense_offset >= std::mem::size_of::<SCSI_PASS_THROUGH>());
        assert_eq!(sense_offset % 8, 0);
        assert!(data_offset >= sense_offset + SENSE_LEN);
        assert_eq!(data_offset % 8, 0);
        assert_eq!(total, data_offset + DATA_LEN);
        // Non-data variant: same offsets, no data area in the total.
        let (sense_offset_nd, data_offset_nd, total_nd) = spt_combined_layout(0);
        assert_eq!(sense_offset_nd, sense_offset);
        assert_eq!(data_offset_nd, data_offset);
        assert_eq!(total_nd, data_offset);
    }

    #[test]
    fn spt_combined_header_matches_sat_fields() {
        let cdb = cdb_smart_read_data();
        let (sense_offset, data_offset, _) = spt_combined_layout(DATA_LEN);
        let header = build_spt_combined(
            &cdb,
            SCSI_IOCTL_DATA_IN as u8,
            DATA_LEN as u32,
            sense_offset,
            data_offset,
        );
        assert_eq!(
            header.Length as usize,
            std::mem::size_of::<SCSI_PASS_THROUGH>()
        );
        assert_eq!(header.CdbLength, 16);
        assert_eq!(header.Cdb, cdb);
        assert_eq!(header.DataIn, SCSI_IOCTL_DATA_IN as u8);
        assert_eq!(header.DataTransferLength, DATA_LEN as u32);
        assert_eq!(header.DataBufferOffset, data_offset);
        assert_eq!(header.SenseInfoOffset as usize, sense_offset);
        assert_eq!(header.SenseInfoLength, SENSE_LEN as u8);
        assert_eq!(header.TimeOutValue, TIMEOUT_SECS);
        // Non-data header: no transfer, DataBufferOffset unused.
        let non_data = build_spt_combined(
            &cdb_smart_return_status(true),
            SCSI_IOCTL_DATA_UNSPECIFIED as u8,
            0,
            sense_offset,
            0,
        );
        assert_eq!(non_data.DataTransferLength, 0);
        assert_eq!(non_data.DataBufferOffset, 0);
        assert_eq!(non_data.DataIn, SCSI_IOCTL_DATA_UNSPECIFIED as u8);
    }

    #[test]
    fn cdb_smart_read_data_12_matches_sat_layout() {
        // ATA PASS-THROUGH(12) (SAT-5): FEATURE/SECTOR_COUNT are single
        // bytes (3/4) unlike the 16-byte form (4/6); the flags byte keeps
        // the same bit positions (T_DIR 3, BYT_BLOK 2, T_LENGTH 1:0).
        let cdb = cdb_smart_read_data_12();
        let expected: [u8; 12] = [
            0xA1, // ATA PASS-THROUGH(12)
            0x08, // PROTOCOL = 4 (PIO Data-In) << 1, EXTEND = 0 (no 48-bit)
            0x0E, // T_DIR=1 | BYT_BLOK=1 | T_LENGTH=10b
            0xD0, // FEATURE = SMART READ DATA
            0x01, // SECTOR_COUNT = 1
            0x00, // LBA LOW
            0x4F, // LBA MID (SMART signature)
            0xC2, // LBA HIGH (SMART signature)
            0xA0, // DEVICE
            0xB0, // COMMAND = SMART
            0x00, // reserved
            0x00, // CONTROL
        ];
        assert_eq!(cdb, expected);

        // RETURN STATUS via the 12-byte form: PROTOCOL 3 (non-data),
        // CK_COND 0x20, no data flags.
        let status = cdb_smart_return_status_12(true);
        let expected_status: [u8; 12] = [
            0xA1, // ATA PASS-THROUGH(12)
            0x06, // PROTOCOL = 3 (non-data) << 1
            0x20, // CK_COND
            0xDA, // FEATURES = SMART RETURN STATUS
            0x00, // SECTOR COUNT
            0x00, // LBA LOW
            0x4F, // LBA MID (SMART signature)
            0xC2, // LBA HIGH (SMART signature)
            0xA0, // DEVICE
            0xB0, // COMMAND = SMART
            0x00, // reserved
            0x00, // CONTROL
        ];
        assert_eq!(status, expected_status);
        assert_eq!(cdb_smart_return_status_12(false)[2], 0x00);

        // IDENTIFY via the 12-byte form: one sector, zeroed registers.
        let identify = cdb_identify_device_12();
        assert_eq!(identify[0], 0xA1);
        assert_eq!(identify[2], 0x0E);
        assert_eq!(identify[3], 0x00);
        assert_eq!(identify[4], 0x01);
        assert_eq!((identify[5], identify[6], identify[7]), (0, 0, 0));
        assert_eq!(identify[9], 0xEC);
    }

    #[test]
    fn cdb_smart_execute_offline_matches_sat_layout() {
        // Non-data EXECUTE OFF-LINE: PROTOCOL = 3, no CK_COND, FEATURES
        // 0xD8, SECTOR COUNT = the subcommand, the off-line LBA signature
        // 4C 4E — in the SAT-5 16-byte register-pair layout.
        let cdb = cdb_smart_execute_offline(0x01);
        let expected: [u8; 16] = [
            0x85, // ATA PASS-THROUGH(16)
            0x06, // PROTOCOL = 3 (non-data) << 1, EXTEND = 0
            0x00, // flags: no data, no CK_COND
            0x00, // FEATURES (15:8)
            0xD8, // FEATURES (7:0) = SMART EXECUTE OFF-LINE
            0x00, // SECTOR COUNT (15:8)
            0x01, // SECTOR COUNT (7:0) = subcommand (short off-line)
            0x00, // LBA LOW (15:8)
            0x00, // LBA LOW (7:0)
            0x00, // LBA MID (15:8)
            0x4C, // LBA MID (7:0) = off-line signature
            0x00, // LBA HIGH (15:8)
            0x4E, // LBA HIGH (7:0) = off-line signature
            0xA0, // DEVICE
            0xB0, // COMMAND = SMART
            0x00, // CONTROL
        ];
        assert_eq!(cdb, expected);

        // The extended subcommand only changes the SECTOR COUNT low byte.
        assert_eq!(cdb_smart_execute_offline(0x02)[6], 0x02);
        // 12-byte form: same registers, single-byte field positions.
        let short = cdb_smart_execute_offline_12(0x01);
        let expected12: [u8; 12] = [
            0xA1, // ATA PASS-THROUGH(12)
            0x06, // PROTOCOL = 3 (non-data) << 1
            0x00, // flags
            0xD8, // FEATURES
            0x01, // SECTOR COUNT = subcommand
            0x00, // LBA LOW
            0x4C, // LBA MID (off-line signature)
            0x4E, // LBA HIGH (off-line signature)
            0xA0, // DEVICE
            0xB0, // COMMAND = SMART
            0x00, // reserved
            0x00, // CONTROL
        ];
        assert_eq!(short, expected12);
    }

    #[test]
    fn cdb_smart_read_log_matches_ata8_layout() {
        // PIO Data-In of one sector; the log address rides in LBA LOW and
        // SECTOR_COUNT stays 1 (ATA-8 register form, owner-confirmed).
        let cdb = cdb_smart_read_log(0x06);
        let expected: [u8; 16] = [
            0x85, // ATA PASS-THROUGH(16)
            0x08, // PROTOCOL = 4 (PIO Data-In) << 1, EXTEND = 0
            0x0E, // T_DIR=1 | BYT_BLOK=1 | T_LENGTH=10b
            0x00, // FEATURES (15:8)
            0xD5, // FEATURES (7:0) = SMART READ LOG
            0x00, // SECTOR COUNT (15:8)
            0x01, // SECTOR COUNT (7:0) = 1 sector
            0x00, // LBA LOW (15:8)
            0x06, // LBA LOW (7:0) = log address (self-test log)
            0x00, // LBA MID (15:8)
            0x4F, // LBA MID (7:0) = SMART signature
            0x00, // LBA HIGH (15:8)
            0xC2, // LBA HIGH (7:0) = SMART signature
            0xA0, // DEVICE
            0xB0, // COMMAND = SMART
            0x00, // CONTROL
        ];
        assert_eq!(cdb, expected);

        // 12-byte form: same registers, single-byte FEATURE/SECTOR_COUNT.
        let cdb12 = cdb_smart_read_log_12(0x06);
        let expected12: [u8; 12] = [
            0xA1, 0x08, 0x0E, 0xD5, 0x01, 0x06, 0x4F, 0xC2, 0xA0, 0xB0, 0x00, 0x00,
        ];
        assert_eq!(cdb12, expected12);
    }

    #[test]
    fn access_denied_matrix_failure_maps_to_elevation() {
        // Synthetic Win32 ACCESS_DENIED (no real device involved): the
        // self-test functions request the elevation mapping — when every
        // variant fails at the open step with ERROR_ACCESS_DENIED the matrix
        // reports ElevationRequired (exit 4).
        let denied = windows::core::Error::from_hresult(HRESULT::from_win32(ERROR_ACCESS_DENIED.0));
        let open_denied =
            |_path: &str| -> Result<HANDLE, windows::core::Error> { Err(denied.clone()) };
        let attempt = |_handle: HANDLE,
                       _variant: Variant,
                       _warnings: &mut Vec<String>|
         -> Result<(), SgError> {
            unreachable!("no variant may reach the command stage without a handle")
        };
        let failure =
            run_variant_matrix(r"\\.\PhysicalDrive9", true, open_denied, attempt).unwrap_err();
        assert!(matches!(failure, SgError::ElevationRequired));
        assert_eq!(failure.exit_code().as_u8(), 4);

        // sat_read_smart keeps the historical behavior: the same situation
        // (all opens denied) stays a generic Other error enumerating reasons.
        let failure =
            run_variant_matrix(r"\\.\PhysicalDrive9", false, open_denied, attempt).unwrap_err();
        assert!(matches!(failure, SgError::Other(_)));
        assert!(failure
            .to_string()
            .contains("every passthrough variant failed"));
    }

    #[test]
    fn one_opened_variant_clears_the_elevation_classification() {
        // The last variant gets past open (null handle is fine — the stub
        // attempt fails there): the total failure is a transport error even
        // though the first three variants were access-denied at open.
        use std::cell::Cell;
        let denied = windows::core::Error::from_hresult(HRESULT::from_win32(ERROR_ACCESS_DENIED.0));
        let opens = Cell::new(0usize);
        let open = move |_path: &str| -> Result<HANDLE, windows::core::Error> {
            let n = opens.get();
            opens.set(n + 1);
            if n < Variant::TRY_ORDER.len() - 1 {
                Err(denied.clone())
            } else {
                Ok(HANDLE(std::ptr::null_mut()))
            }
        };
        let attempt = |_handle: HANDLE,
                       variant: Variant,
                       _warnings: &mut Vec<String>|
         -> Result<(), SgError> {
            assert_eq!(variant.label(), "SPT+RW+CDB12", "the last variant runs");
            Err(SgError::Other("stub transport failure".to_owned()))
        };
        let failure = run_variant_matrix(r"\\.\PhysicalDrive9", true, open, attempt).unwrap_err();
        assert!(matches!(failure, SgError::Other(_)));
        assert!(
            failure.to_string().contains("stub transport failure"),
            "the reason list carries the command-stage failure: {failure}"
        );
    }

    #[test]
    fn passthrough_device_path_validates_physical_drive_form() {
        assert_eq!(
            passthrough_device_path(r"\\.\PhysicalDrive3").unwrap(),
            r"\\.\PhysicalDrive3"
        );
        // Volume letters and other shapes are rejected with the canonical
        // message (shared by sat_read_smart and the self-test functions).
        let error = passthrough_device_path("E:\\").unwrap_err();
        assert!(error
            .to_string()
            .contains("needs a \\\\.\\PhysicalDriveN device"));
        assert!(passthrough_device_path("/dev/sda").is_err());
    }

    #[test]
    fn sense_diagnostics_cover_both_formats() {
        // Fixed format (0x70): key at 2, ASC at 12, ASCQ at 13. Key 5 /
        // ASC 20 00 = ILLEGAL REQUEST "INVALID COMMAND OPERATION CODE" —
        // the expected signature of a bridge that does not know the CDB.
        let mut fixed = vec![0x70u8, 0, 0x05, 0, 0, 0, 0, 14];
        fixed.resize(14, 0);
        fixed[12] = 0x20;
        fixed[13] = 0x00;
        let text = describe_sense(&fixed);
        assert!(text.contains("fixed sense: key 5"), "got: {text}");
        assert!(text.contains("ASC 0x20 ASCQ 0x00"), "got: {text}");
        assert!(text.contains("14 bytes"), "got: {text}");
        assert!(text.contains("70"), "full hex dump present: {text}");

        // Descriptor format (0x72): key at 1, ASC/ASCQ at 2/3.
        let descriptor = vec![0x72u8, 0x05, 0x24, 0x00, 0, 0, 0, 0];
        let text = describe_sense(&descriptor);
        assert!(text.contains("descriptor sense: key 5"), "got: {text}");
        assert!(text.contains("ASC 0x24 ASCQ 0x00"), "got: {text}");
        assert!(text.contains("8 bytes"), "got: {text}");

        // Unknown format and empty input degrade without panicking.
        assert!(describe_sense(&[0x71, 0]).contains("unknown sense format"));
        assert_eq!(describe_sense(&[]), "no sense data");
        // Truncated fixed sense (< 14 bytes) falls to the format branch.
        assert!(describe_sense(&[0x70, 0]).contains("unknown sense format 0x70"));
    }
}
