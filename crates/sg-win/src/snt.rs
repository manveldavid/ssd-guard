//! Vendor SNT (SCSI NVMe Translation) transports: NVMe admin commands
//! tunnelled through vendor-specific SCSI CDBs to reach NVMe drives behind
//! USB bridges. This is the third leg of the D6 chain (revision 4, owner
//! direction of 2026-12-05): D6-3's "one reader by bus" left USB-attached
//! NVMe drives blind — Windows reports BusType = USB for them (stornvme is
//! not in the stack), so the native NVMe query never runs, and the SAT/ATA
//! pass-through cannot reach the drive either (the bridge translates
//! SCSI→NVMe, ATA commands are physically untranslatable).
//!
//! Three bridge protocols are implemented — the same set smartmontools'
//! `scsinvme.cpp` carries, used here as the wire reference (reimplemented
//! from the protocol facts; this project is MIT, no GPL code is copied):
//! - **Realtek** RTL9210/9211 (the de-facto standard 10 Gbps NVMe bridge):
//!   one 16-byte CDB 0xE4 per NVMe command;
//! - **ASMedia** ASM2362/2364: one 16-byte CDB 0xE6 per NVMe command;
//! - **JMicron** JMS583: the three-phase flow over a 12-byte CDB 0xA1 —
//!   the "NVM Command Set Payload" (Data-Out), the data phase, and the
//!   "Return Response Information" phase.
//!
//! Only read-only admin commands are ever sent: IDENTIFY CONTROLLER
//! (opcode 0x06, CNS 1) and GET LOG PAGE (opcode 0x02, the SMART/Health
//! log, NSID broadcast). Probing a bridge with another bridge's CDB is the
//! same best-effort trade-off smartmontools' autodetect makes: a foreign
//! CDB is CHECK-CONDITIONed by the bridge and never reaches the drive.
//! A bridge that accepts a foreign CDB but returns garbage is caught by
//! the health-log parser. Vendor tables are deliberately absent (D6
//! history: smartmontools' VID/PID table was an accepted loss) — the three
//! transports are simply tried in order, which also covers bridges with
//! custom USB VIDs (e.g. enclosure brands shipping RTL9210 firmware).
//!
//! The health-log payload is parsed and mapped by nvme.rs — the same NVMe
//! SMART/Health page the native (stornvme) reader uses, so the report
//! shape and warnings are identical. The identity comes from IDENTIFY
//! CONTROLLER: over USB bridges the storage descriptor names the BRIDGE
//! (the same gate-1 live finding as over SAT). Self-tests over SNT remain
//! backlog (no tunnel for the self-test admin commands here, mirroring the
//! NVMe self-test gap in smart.rs).
//!
//! Everything pure (CDB builders, the JMicron payload/reply layout, the
//! per-bridge command-shape restrictions) is unit-tested on fixtures; the
//! IOCTLs themselves are best effort — any failure degrades (`Err`) and
//! the bridge matrix moves on, exactly like [`crate::ata`].

use windows::Win32::Foundation::{CloseHandle, HANDLE};

use sg_core::error::SgError;
use sg_core::smart::SmartReport;

use crate::ata::{
    describe_sense, is_access_denied, open_for_passthrough, passthrough_device_path, sptd_data_in,
    sptd_data_out, PassThroughOutcome,
};
use crate::nvme::{
    device_capacity, parse_health_log, parse_identity_controller, report_from_health,
    NVME_LOG_PAGE_HEALTH_INFO,
};

/// NVMe admin opcode: IDENTIFY CONTROLLER (CNS rides in CDW10).
const NVME_ADMIN_IDENTIFY: u8 = 0x06;
/// NVMe admin opcode: GET LOG PAGE (LID rides in CDW10).
const NVME_ADMIN_GET_LOG_PAGE: u8 = 0x02;
/// Broadcast namespace: the NSID the health-log Get Log Page uses (the
/// per-namespace form is not needed — SMART/Health is controller-wide).
const NVME_BROADCAST_NSID: u32 = 0xFFFF_FFFF;
/// Identify CNS value: 1 = the controller data (4096 bytes).
const NVME_CNS_CONTROLLER: u32 = 1;
/// Size of the SMART/Health log page (and of one JMicron phase buffer).
const HEALTH_LEN: usize = 512;
/// Size of the Identify Controller data structure.
const IDENTIFY_CTRL_LEN: usize = 4096;

/// One NVMe admin command to tunnel through a bridge. Only the fields the
/// SNT transports can carry; the data direction is always device-to-host
/// (both commands this module sends are reads).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NvmeCmd {
    opcode: u8,
    nsid: u32,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
    cdw13: u32,
    cdw14: u32,
    cdw15: u32,
    data_len: usize,
}

impl NvmeCmd {
    /// GET LOG PAGE for the SMART/Health log: CDW10 = LID | (numd << 16)
    /// with numd = size/4 − 1 (the NVMe spec dword-count form; the Realtek
    /// CDB only carries the low byte, the ASMedia CDB the high 16 bits,
    /// JMicron the full dword — the bridges infer the transfer size from
    /// the SCSI data length).
    fn get_log_page_health() -> Self {
        Self {
            opcode: NVME_ADMIN_GET_LOG_PAGE,
            nsid: NVME_BROADCAST_NSID,
            cdw10: NVME_LOG_PAGE_HEALTH_INFO | (((HEALTH_LEN / 4 - 1) as u32) << 16),
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
            data_len: HEALTH_LEN,
        }
    }

    /// IDENTIFY CONTROLLER (CNS 1): NSID 0, CDW10 = 1.
    fn identify_controller() -> Self {
        Self {
            opcode: NVME_ADMIN_IDENTIFY,
            nsid: 0,
            cdw10: NVME_CNS_CONTROLLER,
            cdw11: 0,
            cdw12: 0,
            cdw13: 0,
            cdw14: 0,
            cdw15: 0,
            data_len: IDENTIFY_CTRL_LEN,
        }
    }
}

/// The implemented bridge transports, in try order: Realtek first (the most
/// common chip in 10 Gbps NVMe enclosures), then ASMedia, then JMicron.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Bridge {
    Realtek,
    Asmedia,
    Jmicron,
}

/// Try order of the bridge matrix (see the module docs for why no VID/PID
/// table gates it).
const BRIDGES: [Bridge; 3] = [Bridge::Realtek, Bridge::Asmedia, Bridge::Jmicron];

impl Bridge {
    /// Stable label for warnings and reports (which tunnel won / why each
    /// bridge refused).
    fn label(self) -> &'static str {
        match self {
            Bridge::Realtek => "Realtek (RTL9210/9211)",
            Bridge::Asmedia => "ASMedia (ASM2362/2364)",
            Bridge::Jmicron => "JMicron (JMS583)",
        }
    }

    /// Per-bridge command-shape restrictions (mirroring the smartmontools
    /// transports): unsupported commands are rejected locally, before the
    /// bridge ever sees them.
    fn accepts(self, cmd: &NvmeCmd) -> Result<(), SgError> {
        match self {
            // Both single-command transports: CDW11-15 must be zero
            // (Realtek), CDW11/14/15 must be zero (ASMedia — CDW12/13 ride
            // in its CDB); IDENTIFY only as CNS 1 (controller) or CNS 0
            // namespace 1; GET LOG PAGE only for the broadcast/zero NSID.
            Bridge::Realtek | Bridge::Asmedia => {
                let (allowed_cdw12, allowed_cdw13) = match self {
                    Bridge::Realtek => (false, false),
                    _ => (true, true),
                };
                if cmd.cdw11 != 0
                    || cmd.cdw14 != 0
                    || cmd.cdw15 != 0
                    || (!allowed_cdw12 && cmd.cdw12 != 0)
                    || (!allowed_cdw13 && cmd.cdw13 != 0)
                {
                    return Err(SgError::Other(
                        "nonzero NVMe command dwords not supported by this bridge".to_owned(),
                    ));
                }
                match cmd.opcode {
                    NVME_ADMIN_IDENTIFY => {
                        let controller = cmd.cdw10 == NVME_CNS_CONTROLLER;
                        let namespace_1 = cmd.cdw10 == 0 && cmd.nsid == 1;
                        if !(controller || namespace_1) {
                            return Err(SgError::Other(format!(
                                "NVMe Identify with CDW10=0x{:08X} NSID=0x{:08X} not supported",
                                cmd.cdw10, cmd.nsid
                            )));
                        }
                        Ok(())
                    }
                    NVME_ADMIN_GET_LOG_PAGE => {
                        if cmd.nsid != NVME_BROADCAST_NSID && cmd.nsid != 0 {
                            return Err(SgError::Other(format!(
                                "NVMe Get Log Page with NSID=0x{:08X} not supported",
                                cmd.nsid
                            )));
                        }
                        Ok(())
                    }
                    _ => {
                        let opcode = cmd.opcode;
                        Err(SgError::Other(format!(
                            "NVMe admin command 0x{opcode:02X} not supported by this bridge"
                        )))
                    }
                }
            }
            // The JMicron payload carries all command dwords — no shape
            // restrictions.
            Bridge::Jmicron => Ok(()),
        }
    }

    /// Sends one device-to-host NVMe admin command through this bridge;
    /// returns the received data bytes. The command shape is checked
    /// against the per-bridge restrictions first ([`Bridge::accepts`]) —
    /// unsupported shapes are refused locally, before the bridge ever
    /// sees them.
    fn data_in(self, handle: HANDLE, cmd: &NvmeCmd) -> Result<Vec<u8>, SgError> {
        self.accepts(cmd)?;
        match self {
            Bridge::Realtek => {
                let size = realtek_transfer_len(cmd);
                sptd_data_in(
                    handle,
                    &realtek_cdb(size, cmd.opcode, cmd.cdw10 as u8),
                    size,
                )
            }
            Bridge::Asmedia => sptd_data_in(handle, &asmedia_cdb(cmd), cmd.data_len),
            Bridge::Jmicron => {
                // Phase 1: the "NVM Command Set Payload" (Data-Out, 512
                // bytes, signature "NVME" + the command dwords).
                let outcome = sptd_data_out(
                    handle,
                    &jmicron_cdb(JMICRON_PROTO_NVM_CMD, JMICRON_PAYLOAD_LEN),
                    &jmicron_cmd_payload(cmd),
                )?;
                check_scsi_status(&outcome, "JMicron payload phase")?;
                // Phase 2: the data phase (DMA-in for our commands).
                let data = sptd_data_in(
                    handle,
                    &jmicron_cdb(JMICRON_PROTO_DMA_IN, cmd.data_len),
                    cmd.data_len,
                )?;
                // Phase 3: the "Return Response Information" (Data-In, 512
                // bytes; signature + NVMe completion status).
                let reply = sptd_data_in(
                    handle,
                    &jmicron_cdb(JMICRON_PROTO_RESPONSE, JMICRON_PAYLOAD_LEN),
                    JMICRON_PAYLOAD_LEN,
                )?;
                jmicron_parse_reply(&reply)?;
                Ok(data)
            }
        }
    }
}

/// SCSI status must be GOOD (0) after a tunnel phase; anything else is a
/// transport failure carrying the sense dump.
fn check_scsi_status(outcome: &PassThroughOutcome, phase: &str) -> Result<(), SgError> {
    if outcome.scsi_status != 0 {
        return Err(SgError::Other(format!(
            "{phase} failed (SCSI status {} — {})",
            outcome.scsi_status,
            describe_sense(&outcome.sense)
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Realtek RTL9210/9211 (CDB 0xE4, one command per NVMe command)
// ---------------------------------------------------------------------------

/// Realtek CDBs cap LOG-PAGE reads at 0x200 bytes: reading more apparently
/// returns stale data from the previous command (the smartmontools
/// observation). The health log (512 bytes) fits; oversized log reads are
/// truncated here. IDENTIFY CONTROLLER (4096 bytes) is not capped — the
/// limit is a Get Log Page quirk, not a transfer-size ceiling.
const REALTEK_MAX_TRANSFER: usize = 0x200;

/// Transfer length for one Realtek command: the log-page cap applied.
fn realtek_transfer_len(cmd: &NvmeCmd) -> usize {
    if cmd.opcode == NVME_ADMIN_GET_LOG_PAGE {
        cmd.data_len.min(REALTEK_MAX_TRANSFER)
    } else {
        cmd.data_len
    }
}

/// Realtek 16-byte CDB (0xE4): bytes 1-2 = transfer size (LE16), byte 3 =
/// NVMe opcode, byte 4 = CDW10 low byte (LID / CNS); CDW11-15 are not
/// representable (checked by [`Bridge::accepts`]), everything else zero.
fn realtek_cdb(size: usize, opcode: u8, cdw10_low: u8) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    cdb[0] = 0xE4;
    cdb[1..3].copy_from_slice(&(size as u16).to_le_bytes());
    cdb[3] = opcode;
    cdb[4] = cdw10_low;
    cdb
}

// ---------------------------------------------------------------------------
// ASMedia ASM2362/2364 (CDB 0xE6, one command per NVMe command)
// ---------------------------------------------------------------------------

/// ASMedia 16-byte CDB (0xE6): byte 1 = NVMe opcode, byte 3 = CDW10 low
/// byte, bytes 6-7 = CDW10 (31:8) big-endian (the numd dword-count bits of
/// a Get Log Page), bytes 8-11 = CDW13 big-endian, bytes 12-15 = CDW12
/// big-endian; CDW11/14/15 are not representable (checked by
/// [`Bridge::accepts`]).
fn asmedia_cdb(cmd: &NvmeCmd) -> [u8; 16] {
    let mut cdb = [0u8; 16];
    let cdw10_hi = (cmd.cdw10 >> 16) as u16;
    cdb[0] = 0xE6;
    cdb[1] = cmd.opcode;
    cdb[3] = cmd.cdw10 as u8;
    cdb[6] = (cdw10_hi >> 8) as u8;
    cdb[7] = cdw10_hi as u8;
    cdb[8..12].copy_from_slice(&cmd.cdw13.to_be_bytes());
    cdb[12..16].copy_from_slice(&cmd.cdw12.to_be_bytes());
    cdb
}

// ---------------------------------------------------------------------------
// JMicron JMS583 (CDB 0xA1, the three-phase flow)
// ---------------------------------------------------------------------------

/// The tunnel rides ATA PASS-THROUGH (12) CDBs with the protocol in byte 1.
/// (The protocol set also has non-data 0x1 and DMA-out 0x3 phases; they are
/// unreachable here — the two commands this module sends are always
/// device-to-host.)
const JMICRON_PROTO_NVM_CMD: u8 = 0x0;
const JMICRON_PROTO_DMA_IN: u8 = 0x2;
const JMICRON_PROTO_RESPONSE: u8 = 0xF;
/// Byte 1 bit 7: admin command (always set — only admin commands are used).
const JMICRON_ADMIN_FLAG: u8 = 0x80;
/// One phase buffer: the payload and the reply are both 512 bytes.
const JMICRON_PAYLOAD_LEN: usize = 512;
/// Signature word of the payload ("NVME" little-endian) and of the reply.
const JMICRON_SIGNATURE: u32 = 0x454D_564E;

/// JMicron 12-byte CDB: byte 0 = 0xA1, byte 1 = admin flag | protocol,
/// bytes 3-5 = the phase's parameter-list length (big-endian 24-bit).
fn jmicron_cdb(phase: u8, len: usize) -> [u8; 12] {
    let mut cdb = [0u8; 12];
    cdb[0] = 0xA1;
    cdb[1] = JMICRON_ADMIN_FLAG | phase;
    let be = (len as u32).to_be_bytes();
    cdb[3..6].copy_from_slice(&be[1..4]);
    cdb
}

/// The 512-byte "NVM Command Set Payload" (little-endian u32 words):
/// word 0 = signature, word 2 = opcode, word 3 = NSID, words 12-17 =
/// CDW10-CDW15; everything else reserved-zero.
fn jmicron_cmd_payload(cmd: &NvmeCmd) -> [u8; JMICRON_PAYLOAD_LEN] {
    let mut buf = [0u8; JMICRON_PAYLOAD_LEN];
    let mut put_word = |index: usize, value: u32| {
        buf[index * 4..index * 4 + 4].copy_from_slice(&value.to_le_bytes());
    };
    put_word(0, JMICRON_SIGNATURE);
    put_word(2, u32::from(cmd.opcode)); // more of CDW0 may go here in future
    put_word(3, cmd.nsid);
    put_word(12, cmd.cdw10);
    put_word(13, cmd.cdw11);
    put_word(14, cmd.cdw12);
    put_word(15, cmd.cdw13);
    put_word(16, cmd.cdw14);
    put_word(17, cmd.cdw15);
    buf
}

/// Parses the 512-byte "Return Response Information" reply (little-endian
/// u32 words): word 0 must carry the signature, word 5 bit 17+ the NVMe
/// completion status (nonzero → the command failed inside the tunnel),
/// word 2 the completion result. Returns the result dword.
fn jmicron_parse_reply(reply: &[u8]) -> Result<u32, SgError> {
    let word = |index: usize| -> u32 {
        u32::from_le_bytes(
            reply[index * 4..index * 4 + 4]
                .try_into()
                .unwrap_or_default(),
        )
    };
    if reply.len() < JMICRON_PAYLOAD_LEN || word(0) != JMICRON_SIGNATURE {
        return Err(SgError::Other(
            "out-of-spec JMicron NVMe reply (bad signature)".to_owned(),
        ));
    }
    let status = word(5) >> 17;
    if status != 0 {
        return Err(SgError::Other(format!(
            "NVMe command failed inside the JMicron tunnel (status {status:#x})"
        )));
    }
    Ok(word(2))
}

// ---------------------------------------------------------------------------
// Orchestration: the bridge matrix and the SMART read over the winner
// ---------------------------------------------------------------------------

/// Reads SMART through an NVMe-over-USB bridge (best effort). Only
/// `\\.\PhysicalDriveN` paths are handled (same as the SAT source). The
/// bridge transports are tried in [`BRIDGES`] order until one delivers a
/// parseable health log; the winner and every failure reason are collected
/// into the warnings. Every bridge opens its own short-lived read-write
/// handle (the same policy as [`crate::ata`]: pass-through IOCTLs need
/// GENERIC_WRITE on the handle, i.e. elevation).
pub fn snt_read_smart(device: &str) -> Result<(SmartReport, Vec<String>), SgError> {
    let path = passthrough_device_path(device)?;
    let outcome = run_bridge_matrix(&path, open_for_passthrough, |bridge, handle, warnings| {
        read_smart_via_bridge(handle, bridge, &path).map(|(report, mut notes)| {
            warnings.push(format!("SNT bridge: {}", bridge.label()));
            warnings.append(&mut notes);
            report
        })
    })?;
    Ok(outcome)
}

/// Full SMART read over one already-selected bridge: GET LOG PAGE (health,
/// must succeed — it decides the bridge), then IDENTIFY CONTROLLER
/// (best-effort identity: over USB bridges the storage descriptor names
/// the bridge, never the drive). Capacity comes from the plain disk
/// ioctls (device-independent, work on the read-write handle).
fn read_smart_via_bridge(
    handle: HANDLE,
    bridge: Bridge,
    path: &str,
) -> Result<(SmartReport, Vec<String>), SgError> {
    let health_cmd = NvmeCmd::get_log_page_health();
    let log = bridge.data_in(handle, &health_cmd)?;
    let health = parse_health_log(&log).ok_or_else(|| {
        SgError::Other(format!("{path}: bridge returned an unparseable health log"))
    })?;
    let capacity = device_capacity(handle);
    let (mut report, mut warnings) = report_from_health(path, &health, capacity);

    let identify_cmd = NvmeCmd::identify_controller();
    match bridge.data_in(handle, &identify_cmd) {
        Ok(id_ctrl) => {
            let (model, serial) = parse_identity_controller(&id_ctrl);
            report.model = model;
            report.serial = serial;
        }
        Err(err) => warnings.push(format!("{path}: IDENTIFY CONTROLLER failed ({err})")),
    }
    Ok((report, warnings))
}

/// Runs one best-effort command through the bridge matrix ([`BRIDGES`]):
/// every bridge opens its own (short-lived) handle — the caller never
/// holds one across operations — and [`BRIDGES`] is tried until one
/// succeeds. The winner's value comes back with every diagnostic note
/// collected along the way (earlier bridges' failures included).
///
/// A matrix where EVERY bridge failed at the OPEN step with
/// ERROR_ACCESS_DENIED maps to [`SgError::ElevationRequired`] (the same
/// classification as the ata.rs self-test matrix: the read-write
/// pass-through handle normally needs elevation). Any other total failure
/// stays an `Other` error whose message enumerates all reasons. `open` is
/// injected so the failure classification stays unit-testable without
/// touching real devices.
fn run_bridge_matrix<T, E>(
    path: &str,
    mut open: E,
    mut attempt: impl FnMut(Bridge, HANDLE, &mut Vec<String>) -> Result<T, SgError>,
) -> Result<(T, Vec<String>), SgError>
where
    E: FnMut(&str) -> Result<HANDLE, windows::core::Error>,
{
    let mut warnings = Vec::new();
    let mut failures = Vec::new();
    // Stays true only when every bridge failed at the OPEN step with
    // ACCESS_DENIED (any bridge that got past open clears it).
    let mut all_opens_denied = true;
    for bridge in BRIDGES {
        let handle = match open(path) {
            Ok(handle) => handle,
            Err(err) => {
                let denied = is_access_denied(&err);
                let err =
                    SgError::Other(format!("{path}: open for SNT pass-through failed ({err})"));
                let reason = format!("[{}] open failed ({err})", bridge.label());
                warnings.push(format!("{path}: {reason}"));
                failures.push(reason);
                all_opens_denied &= denied;
                continue;
            }
        };
        all_opens_denied = false;
        match attempt(bridge, handle, &mut warnings) {
            Ok(value) => {
                let _ = unsafe { CloseHandle(handle) };
                return Ok((value, warnings));
            }
            Err(err) => {
                let reason = format!("[{}] {err}", bridge.label());
                warnings.push(format!("{path}: {reason}"));
                failures.push(reason);
            }
        }
        let _ = unsafe { CloseHandle(handle) };
    }
    if all_opens_denied {
        Err(SgError::ElevationRequired)
    } else {
        Err(SgError::Other(format!(
            "{path}: every SNT bridge transport failed ({})",
            failures.join("; ")
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn realtek_cdb_matches_the_wire_layout() {
        // Health log: transfer size 512 = 0x0200 LE at bytes 1-2, opcode
        // 0x02 at byte 3, CDW10 low byte (LID 0x02) at byte 4.
        let cmd = NvmeCmd::get_log_page_health();
        let cdb = realtek_cdb(realtek_transfer_len(&cmd), cmd.opcode, cmd.cdw10 as u8);
        let expected: [u8; 16] = [
            0xE4, // operation code
            0x00, 0x02, // transfer length 512, LE16
            0x02, // NVMe opcode: GET LOG PAGE
            0x02, // CDW10 low byte: LID 0x02
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, // rest zero
        ];
        assert_eq!(cdb, expected);

        // Identify Controller: transfer size 4096 = 0x1000 LE, opcode 0x06,
        // CDW10 low byte (CNS 1).
        let cmd = NvmeCmd::identify_controller();
        let cdb = realtek_cdb(realtek_transfer_len(&cmd), cmd.opcode, cmd.cdw10 as u8);
        assert_eq!(cdb[0], 0xE4);
        assert_eq!(&cdb[1..3], &[0x00, 0x10]);
        assert_eq!(cdb[3], 0x06);
        assert_eq!(cdb[4], 0x01);
    }

    #[test]
    fn realtek_caps_log_reads_but_not_identify() {
        // An oversized LOG-PAGE read is truncated to 0x200 (the
        // smartmontools stale-data observation); the health log itself
        // fits, and IDENTIFY CONTROLLER (4096 bytes) is never capped.
        let mut cmd = NvmeCmd::get_log_page_health();
        assert_eq!(realtek_transfer_len(&cmd), HEALTH_LEN);
        cmd.data_len = 0x210;
        assert_eq!(realtek_transfer_len(&cmd), REALTEK_MAX_TRANSFER);
        assert_eq!(
            realtek_transfer_len(&NvmeCmd::identify_controller()),
            IDENTIFY_CTRL_LEN
        );
    }

    #[test]
    fn asmedia_cdb_matches_the_wire_layout() {
        // Health log: CDW10 = 0x02 | (0x7F << 16) — the low byte rides at
        // byte 3, the high 16 bits (numd = 0x7F) at bytes 6-7 big-endian;
        // CDW12/CDW13 ride at bytes 12-15/8-11 big-endian (zero here).
        let cmd = NvmeCmd::get_log_page_health();
        assert_eq!(cmd.cdw10, 0x7F_0002);
        let cdb = asmedia_cdb(&cmd);
        let expected: [u8; 16] = [
            0xE6, // operation code
            0x02, // NVMe opcode: GET LOG PAGE
            0x00, // reserved
            0x02, // CDW10 (7:0): LID 0x02
            0x00, 0x00, // reserved
            0x00, 0x7F, // CDW10 (31:8), big-endian: numd 0x7F
            0, 0, 0, 0, // CDW13, big-endian
            0, 0, 0, 0, // CDW12, big-endian
        ];
        assert_eq!(cdb, expected);

        // Identify Controller: opcode 0x06, CDW10 = 1, all dword fields
        // zero.
        let cdb = asmedia_cdb(&NvmeCmd::identify_controller());
        assert_eq!(cdb[0], 0xE6);
        assert_eq!(cdb[1], 0x06);
        assert_eq!(cdb[3], 0x01);
        assert!(cdb[6..].iter().all(|&b| b == 0));
    }

    #[test]
    fn jmicron_phases_match_the_wire_layout() {
        // Phase 1 CDB: 0xA1, admin flag | proto_nvm_cmd (0x80), length 512
        // as BE24 at bytes 3-5.
        let cdb = jmicron_cdb(JMICRON_PROTO_NVM_CMD, JMICRON_PAYLOAD_LEN);
        assert_eq!(cdb, [0xA1, 0x80, 0x00, 0x00, 0x02, 0x00, 0, 0, 0, 0, 0, 0]);
        // Phase 2 (DMA-in, data length 4096): proto 0x82, BE24 0x001000.
        let cdb = jmicron_cdb(JMICRON_PROTO_DMA_IN, IDENTIFY_CTRL_LEN);
        assert_eq!(cdb, [0xA1, 0x82, 0x00, 0x00, 0x10, 0x00, 0, 0, 0, 0, 0, 0]);
        // Phase 3 (response): proto 0x8F.
        let cdb = jmicron_cdb(JMICRON_PROTO_RESPONSE, JMICRON_PAYLOAD_LEN);
        assert_eq!(cdb[1], 0x8F);

        // The 512-byte payload: signature at word 0, opcode at word 2,
        // NSID at word 3, CDW10-15 at words 12-17, rest zero.
        let cmd = NvmeCmd::get_log_page_health();
        let payload = jmicron_cmd_payload(&cmd);
        let word = |index: usize| {
            u32::from_le_bytes(payload[index * 4..index * 4 + 4].try_into().unwrap())
        };
        assert_eq!(word(0), JMICRON_SIGNATURE);
        assert_eq!(word(2), u32::from(NVME_ADMIN_GET_LOG_PAGE));
        assert_eq!(word(3), NVME_BROADCAST_NSID);
        assert_eq!(word(12), cmd.cdw10);
        assert_eq!(word(13), 0);
        assert_eq!(word(14), 0);
        assert_eq!(word(15), 0);
        assert!(payload[18 * 4..].iter().all(|&b| b == 0));
    }

    #[test]
    fn jmicron_reply_checks_signature_and_completion_status() {
        let mut reply = vec![0u8; JMICRON_PAYLOAD_LEN];
        reply[0..4].copy_from_slice(&JMICRON_SIGNATURE.to_le_bytes());
        reply[8..12].copy_from_slice(&0x1F2E3D4Cu32.to_le_bytes()); // word 2: result
                                                                    // Healthy completion: word 5's status bits (17+) are zero.
        assert_eq!(jmicron_parse_reply(&reply).unwrap(), 0x1F2E_3D4C);

        // Nonzero completion status (word 5, bits 17+) → the command failed
        // inside the tunnel: 0x0028_0001 >> 17 = 0x14.
        let mut failed = reply.clone();
        failed[20..24].copy_from_slice(&0x0028_0001u32.to_le_bytes());
        let err = jmicron_parse_reply(&failed).unwrap_err();
        assert!(err.to_string().contains("status 0x14"), "got: {err}");

        // A wrong signature is an out-of-spec reply.
        let mut foreign = reply.clone();
        foreign[0..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        let err = jmicron_parse_reply(&foreign).unwrap_err();
        assert!(err.to_string().contains("bad signature"), "got: {err}");
        // A short buffer too.
        assert!(jmicron_parse_reply(&reply[..100]).is_err());
    }

    #[test]
    fn per_bridge_command_restrictions_match_the_transports() {
        let health = NvmeCmd::get_log_page_health();
        let identify = NvmeCmd::identify_controller();
        // Both read commands pass every bridge's shape check.
        for bridge in BRIDGES {
            assert!(bridge.accepts(&health).is_ok());
            assert!(bridge.accepts(&identify).is_ok());
        }
        // Realtek cannot carry CDW12/13; ASMedia can.
        let mut wide = identify.clone();
        wide.cdw12 = 1;
        assert!(Bridge::Realtek.accepts(&wide).is_err());
        assert!(Bridge::Asmedia.accepts(&wide).is_ok());
        assert!(Bridge::Jmicron.accepts(&wide).is_ok());
        // A per-namespace Get Log Page is refused by both single-command
        // transports (JMicron is unrestricted).
        let mut per_ns = health.clone();
        per_ns.nsid = 1;
        assert!(Bridge::Realtek.accepts(&per_ns).is_err());
        assert!(Bridge::Asmedia.accepts(&per_ns).is_err());
        assert!(Bridge::Jmicron.accepts(&per_ns).is_ok());
        // Non-admin opcodes are refused before the bridge sees them.
        let mut flush = identify.clone();
        flush.opcode = 0x00; // NVMe admin: DELETE SQ — never sent by us
        assert!(Bridge::Realtek.accepts(&flush).is_err());
        assert!(Bridge::Asmedia.accepts(&flush).is_err());
    }

    #[test]
    fn command_builders_carry_the_documented_shapes() {
        let health = NvmeCmd::get_log_page_health();
        assert_eq!(health.opcode, NVME_ADMIN_GET_LOG_PAGE);
        assert_eq!(health.nsid, NVME_BROADCAST_NSID);
        assert_eq!(health.cdw10, NVME_LOG_PAGE_HEALTH_INFO | (0x7F << 16));
        assert_eq!(health.data_len, HEALTH_LEN);

        let identify = NvmeCmd::identify_controller();
        assert_eq!(identify.opcode, NVME_ADMIN_IDENTIFY);
        assert_eq!(identify.nsid, 0);
        assert_eq!(identify.cdw10, NVME_CNS_CONTROLLER);
        assert_eq!(identify.data_len, IDENTIFY_CTRL_LEN);
    }

    #[test]
    fn matrix_open_denial_classifies_as_elevation_required() {
        // Every bridge failing at the OPEN step with ACCESS_DENIED → exit-4
        // classification (the read-write pass-through handle needs
        // elevation).
        let outcome = run_bridge_matrix(
            r"\\.\PhysicalDrive1",
            |_path| Err(windows_access_denied()),
            |_bridge, _handle, _warnings| -> Result<u8, SgError> {
                unreachable!("no attempt without an open handle")
            },
        );
        assert!(matches!(outcome.unwrap_err(), SgError::ElevationRequired));
    }

    #[test]
    fn matrix_transport_failures_enumerate_every_reason() {
        // Handles open fine, but every bridge's attempt fails → a single
        // Other error whose message carries all three labeled reasons.
        let outcome = run_bridge_matrix(
            r"\\.\PhysicalDrive1",
            |_path| Ok(HANDLE(std::ptr::null_mut())),
            |bridge, _handle, warnings| -> Result<u8, SgError> {
                warnings.push(format!("{} probed", bridge.label()));
                Err(SgError::Other(format!("{} rejected", bridge.label())))
            },
        );
        let err = outcome.unwrap_err();
        let text = err.to_string();
        for bridge in BRIDGES {
            assert!(
                text.contains(&format!("[{}] {} rejected", bridge.label(), bridge.label())),
                "got: {text}"
            );
        }
        assert!(!matches!(err, SgError::ElevationRequired));
    }

    #[test]
    fn matrix_returns_the_first_success_with_the_notes() {
        // The first bridge wins: its value comes back, the notes carry the
        // winner tag pushed by the attempt, later bridges never run.
        let mut second_bridge_ran = false;
        let outcome = run_bridge_matrix(
            r"\\.\PhysicalDrive1",
            |_path| Ok(HANDLE(std::ptr::null_mut())),
            |bridge, _handle, warnings| -> Result<u8, SgError> {
                match bridge {
                    Bridge::Realtek => {
                        warnings.push("winner note".to_owned());
                        Ok(7)
                    }
                    _ => {
                        second_bridge_ran = true;
                        Err(SgError::Other("unused".to_owned()))
                    }
                }
            },
        );
        let (value, warnings) = outcome.unwrap();
        assert_eq!(value, 7);
        assert!(warnings.contains(&"winner note".to_owned()));
        assert!(!second_bridge_ran);
    }

    /// A Win32 ERROR_ACCESS_DENIED-shaped error (the open-needs-elevation
    /// signature) without touching a real device.
    fn windows_access_denied() -> windows::core::Error {
        windows::core::Error::from_hresult(windows::core::HRESULT::from_win32(5))
        // ERROR_ACCESS_DENIED
    }
}
