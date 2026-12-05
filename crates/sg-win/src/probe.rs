//! Windows physical-device probing for the `disks` command (ARCHITECTURE.md,
//! sg-win/probe.rs): `\\.\PhysicalDriveN` via CreateFileW + DeviceIoControl.
//!
//! - `IOCTL_STORAGE_QUERY_PROPERTY` / `StorageDeviceProperty` → BusType
//!   (Sata = 11, Nvme = 17, Usb = 7; 0 is BusTypeUnknown; other codes →
//!   Other). Note: RESEARCH.md §2 quotes "Usb=0", but the actual SDK value
//!   is `BusTypeUsb = 7`; 0 is `BusTypeUnknown`.
//! - `StorageDeviceSeekPenaltyProperty` → no seek penalty = SSD;
//!   `BusTypeNvme` is SSD by definition. Over USB bridges the media type is
//!   often unknown — that is not an error (RESEARCH.md §2, RISKS #2).
//! - Device capacity via `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` (DiskSize;
//!   FILE_ANY_ACCESS, works unelevated), falling back to
//!   `IOCTL_DISK_GET_LENGTH_INFO` (needs read access — succeeds elevated).
//!
//! All handles are opened with access 0 (query access only), so `disks`
//! works without elevation.

use std::cell::RefCell;
use std::ptr::read_unaligned;

use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, HANDLE};
use windows::Win32::Storage::FileSystem::{
    BusTypeNvme, BusTypeSata, BusTypeUnknown, BusTypeUsb, CreateFileW, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    PropertyStandardQuery, StorageDeviceProperty, StorageDeviceSeekPenaltyProperty,
    DEVICE_SEEK_PENALTY_DESCRIPTOR, DISK_GEOMETRY_EX, GET_LENGTH_INFORMATION,
    IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, IOCTL_DISK_GET_LENGTH_INFO, IOCTL_STORAGE_QUERY_PROPERTY,
    STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_ID, STORAGE_PROPERTY_QUERY,
};
use windows::Win32::System::IO::DeviceIoControl;

use sg_core::error::SgError;
use sg_core::traits::{
    BusKind, DeviceId, DeviceInfo, DeviceProbe, DiskIdentity, MediaKind, VolumePath,
};

use crate::volume;

/// Highest PhysicalDrive index ever probed (defensive cap; the numbering is
/// contiguous 0..N-1 and this is far above any real system).
const MAX_PHYSICAL_DRIVES: u32 = 64;

/// Cap for the full STORAGE_DEVICE_DESCRIPTOR response (header + strings).
const MAX_DESCRIPTOR_BYTES: usize = 4096;

/// Windows [`DeviceProbe`] implementation.
///
/// Non-fatal per-device failures (unavailable IOCTL on a drive, empty card
/// reader slot) degrade to `Unknown`/`None` values and are collected as
/// warnings in an internal buffer — the trait signature carries only the
/// device list. Drain them with [`WindowsProbe::take_warnings`] after
/// `list_devices`. Not `Send`/`Sync`: single-threaded CLI use only.
pub struct WindowsProbe {
    warnings: RefCell<Vec<String>>,
}

impl WindowsProbe {
    pub fn new() -> Self {
        Self {
            warnings: RefCell::new(Vec::new()),
        }
    }

    fn warn(&self, message: String) {
        self.warnings.borrow_mut().push(message);
    }

    /// Drains the collected non-fatal warnings.
    pub fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut self.warnings.borrow_mut())
    }
}

impl Default for WindowsProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceProbe for WindowsProbe {
    fn list_devices(&self) -> Result<Vec<DeviceInfo>, SgError> {
        let mut devices = enumerate_physical_drives(self);
        attach_letters(self, &mut devices);
        Ok(devices)
    }

    fn volume_identity(&self, volume_path: &VolumePath) -> Result<DiskIdentity, SgError> {
        let letter = volume::normalize_drive_letter(volume_path.as_str())?;
        let (label, serial) = volume::volume_label_and_serial(&letter)?;
        let size_bytes = volume::volume_total_bytes(&letter).ok();
        Ok(DiskIdentity {
            serial: volume::format_volume_serial(serial),
            size_bytes,
            label,
        })
    }

    fn volume_used_bytes(&self, letter: &str) -> Result<Option<u64>, SgError> {
        let letter = volume::normalize_drive_letter(letter)?;
        Ok(Some(volume::volume_used_bytes(&letter)?))
    }
}

/// Probes every physical drive; a single failed query degrades that field to
/// Unknown/None with a warning instead of failing the listing.
fn enumerate_physical_drives(probe: &WindowsProbe) -> Vec<DeviceInfo> {
    let mut devices = Vec::new();
    for number in 0..MAX_PHYSICAL_DRIVES {
        let path = physical_drive_path(number);
        let handle = match open_device(&path, FILE_FLAGS_AND_ATTRIBUTES(0)) {
            Ok(handle) => handle,
            Err(err) if is_file_not_found(&err) => break,
            Err(err) => {
                probe.warn(format!("{path}: open failed ({err})"));
                continue;
            }
        };

        let bus = query_bus_type(handle)
            .map(bus_kind_from_code)
            .unwrap_or_else(|err| {
                probe.warn(format!("{path}: bus query failed ({err})"));
                BusKind::Unknown
            });
        let seek_penalty = query_seek_penalty(handle).map(Some).unwrap_or_else(|err| {
            probe.warn(format!("{path}: seek-penalty query failed ({err})"));
            None
        });
        let size_bytes = query_size_bytes(handle).map(Some).unwrap_or_else(|err| {
            probe.warn(format!("{path}: capacity query failed ({err})"));
            None
        });
        let _ = unsafe { CloseHandle(handle) };

        devices.push(DeviceInfo {
            id: DeviceId::new(path),
            kind: media_kind_from_probe(bus, seek_penalty),
            bus,
            size_bytes,
            letters: Vec::new(),
            label: None,
        });
    }
    devices
}

/// Maps mounted drive letters onto the probed devices. A spanned volume
/// (several extents) puts its letter on every disk it covers.
fn attach_letters(probe: &WindowsProbe, devices: &mut [DeviceInfo]) {
    for letter in volume::logical_drive_letters() {
        let numbers = match volume::disk_numbers_for_letter(&letter) {
            Ok(numbers) => numbers,
            Err(err) => {
                probe.warn(format!("{letter}: volume-to-disk mapping failed ({err})"));
                continue;
            }
        };
        if numbers.len() > 1 {
            probe.warn(format!(
                "{letter}: volume spans {} disks (letter shown on each)",
                numbers.len()
            ));
        }
        let label = match volume::volume_label_and_serial(&letter) {
            Ok((label, _serial)) => label,
            Err(err) => {
                probe.warn(format!("{letter}: volume label query failed ({err})"));
                None
            }
        };
        for number in numbers {
            let id = DeviceId::new(physical_drive_path(number));
            match devices.iter_mut().find(|device| device.id == id) {
                Some(device) => {
                    device.letters.push(letter.clone());
                    if device.label.is_none() {
                        device.label = label.clone();
                    }
                }
                None => probe.warn(format!("{letter}: maps to {id}, which was not probed")),
            }
        }
    }
    for device in devices.iter_mut() {
        device.letters.sort();
    }
}

fn physical_drive_path(number: u32) -> String {
    format!(r"\\.\PhysicalDrive{number}")
}

/// True for ERROR_FILE_NOT_FOUND: the end of contiguous PhysicalDrive
/// numbering.
fn is_file_not_found(err: &windows::core::Error) -> bool {
    err.code() == HRESULT::from_win32(ERROR_FILE_NOT_FOUND.0)
}

/// Opens a device path with query-only access (dwDesiredAccess = 0), which
/// does not require elevation. The path must not end in a backslash for
/// `\\.\C:`-style volume paths.
pub(crate) fn open_device(
    path: &str,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
) -> Result<HANDLE, windows::core::Error> {
    let mut wide: Vec<u16> = path.encode_utf16().collect();
    wide.push(0);
    unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    }
}

/// Sends one IOCTL with an optional input buffer and a caller-provided output
/// buffer; returns the number of bytes written by the driver.
pub(crate) unsafe fn issue_ioctl(
    handle: HANDLE,
    code: u32,
    input: &[u8],
    output: &mut [u8],
) -> Result<u32, SgError> {
    let (input_ptr, input_len) = if input.is_empty() {
        (None, 0)
    } else {
        (Some(input.as_ptr().cast()), input.len() as u32)
    };
    let mut returned = 0u32;
    unsafe {
        DeviceIoControl(
            handle,
            code,
            input_ptr,
            input_len,
            Some(output.as_mut_ptr().cast()),
            output.len() as u32,
            Some(&mut returned),
            None,
        )
    }
    .map_err(|err| SgError::Other(format!("ioctl 0x{code:x} failed ({err})")))?;
    Ok(returned)
}

/// Interprets a fixed-size struct as its raw byte representation.
pub(crate) fn as_bytes<T>(value: &T) -> &[u8] {
    unsafe {
        std::slice::from_raw_parts((value as *const T).cast::<u8>(), std::mem::size_of::<T>())
    }
}

/// Parses a `\\.\PhysicalDriveN` device string into N. Other device shapes
/// (`/dev/sdX`, volume paths) yield `None` — the native SMART sources
/// (sg-win nvme.rs / ata.rs) only handle Windows physical drives.
pub(crate) fn physical_drive_number(device: &str) -> Option<u32> {
    let rest = device.strip_prefix(r"\\.\PhysicalDrive")?;
    if rest.is_empty() || !rest.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    rest.parse().ok()
}

/// Vendor/product string (model) and serial number from a full
/// STORAGE_DEVICE_DESCRIPTOR response. Offsets are from the descriptor start
/// to NUL-terminated ASCII; 0 means the string is absent. The model is the
/// vendor and product joined with a space (the smartctl `model_name`
/// convention); used by the native SMART sources as a best-effort identity.
pub(crate) fn query_storage_identity(
    handle: HANDLE,
) -> Result<(Option<String>, Option<String>), SgError> {
    let bytes = query_property(handle, StorageDeviceProperty, MAX_DESCRIPTOR_BYTES)?;
    Ok(parse_descriptor_strings(&bytes))
}

/// Pure parser behind [`query_storage_identity`]: (model, serial).
pub fn parse_descriptor_strings(bytes: &[u8]) -> (Option<String>, Option<String>) {
    if bytes.len() < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return (None, None);
    }
    let descriptor = unsafe { read_unaligned(bytes.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
    let read_string = |offset: u32| -> Option<String> {
        let start = offset as usize;
        if start == 0 || start >= bytes.len() {
            return None;
        }
        let end = bytes[start..]
            .iter()
            .position(|&b| b == 0)
            .map_or(bytes.len(), |pos| start + pos);
        let text = String::from_utf8_lossy(&bytes[start..end])
            .trim_matches(' ')
            .to_owned();
        (!text.is_empty()).then_some(text)
    };
    let vendor = read_string(descriptor.VendorIdOffset);
    let product = read_string(descriptor.ProductIdOffset);
    let model = match (vendor, product) {
        (Some(vendor), Some(product)) => Some(format!("{vendor} {product}")),
        (Some(vendor), None) => Some(vendor),
        (None, Some(product)) => Some(product),
        (None, None) => None,
    };
    (model, read_string(descriptor.SerialNumberOffset))
}

/// `IOCTL_STORAGE_QUERY_PROPERTY` with a fixed-size output buffer.
fn query_property(
    handle: HANDLE,
    property: STORAGE_PROPERTY_ID,
    out_len: usize,
) -> Result<Vec<u8>, SgError> {
    let query = STORAGE_PROPERTY_QUERY {
        PropertyId: property,
        QueryType: PropertyStandardQuery,
        AdditionalParameters: [0],
    };
    let mut out = vec![0u8; out_len];
    let returned = unsafe {
        issue_ioctl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            as_bytes(&query),
            &mut out,
        )?
    };
    out.truncate(returned as usize);
    Ok(out)
}

/// Reads the BusType code from the storage descriptor (RESEARCH.md §2):
/// documented two-step query — fixed header first, then descriptor.Size
/// bytes for the full record including strings.
fn query_bus_type(handle: HANDLE) -> Result<u32, SgError> {
    let header = std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>();
    let first = query_property(handle, StorageDeviceProperty, header)?;
    let total = parse_descriptor_size(&first)
        .unwrap_or(header)
        .clamp(header, MAX_DESCRIPTOR_BYTES);
    let full = query_property(handle, StorageDeviceProperty, total)?;
    parse_bus_type_bytes(&full)
        .ok_or_else(|| SgError::Other("storage descriptor response too short".to_owned()))
}

/// Extracts the required total size (the `Size` field at offset 4).
fn parse_descriptor_size(bytes: &[u8]) -> Option<usize> {
    bytes
        .get(4..8)
        .map(|size| u32::from_ne_bytes([size[0], size[1], size[2], size[3]]) as usize)
}

/// Parses a STORAGE_DEVICE_DESCRIPTOR buffer into its BusType code.
pub fn parse_bus_type_bytes(bytes: &[u8]) -> Option<u32> {
    if bytes.len() < std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return None;
    }
    let descriptor = unsafe { read_unaligned(bytes.as_ptr().cast::<STORAGE_DEVICE_DESCRIPTOR>()) };
    Some(descriptor.BusType.0 as u32)
}

/// Maps a STORAGE_BUS_TYPE code to [`BusKind`]: 0 (BusTypeUnknown) → Unknown,
/// Sata (11) / Nvme (17) / Usb (7) map directly, every other non-zero code
/// (Scsi, Ata, Sd, Sas, ...) degrades to Other.
pub fn bus_kind_from_code(code: u32) -> BusKind {
    match code {
        x if x == BusTypeUnknown.0 as u32 => BusKind::Unknown,
        x if x == BusTypeSata.0 as u32 => BusKind::Sata,
        x if x == BusTypeNvme.0 as u32 => BusKind::Nvme,
        x if x == BusTypeUsb.0 as u32 => BusKind::Usb,
        _ => BusKind::Other,
    }
}

/// `StorageDeviceSeekPenaltyProperty` → `Some(incurs_seek_penalty)`.
fn query_seek_penalty(handle: HANDLE) -> Result<bool, SgError> {
    let out = query_property(handle, StorageDeviceSeekPenaltyProperty, 64)?;
    parse_seek_penalty_bytes(&out)
        .ok_or_else(|| SgError::Other("seek-penalty response too short".to_owned()))
}

/// Parses a DEVICE_SEEK_PENALTY_DESCRIPTOR buffer into its boolean field.
pub fn parse_seek_penalty_bytes(bytes: &[u8]) -> Option<bool> {
    if bytes.len() < std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() {
        return None;
    }
    let descriptor =
        unsafe { read_unaligned(bytes.as_ptr().cast::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()) };
    Some(descriptor.IncursSeekPenalty)
}

/// Device capacity in bytes: `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` (DiskSize;
/// FILE_ANY_ACCESS — works unelevated), falling back to
/// `IOCTL_DISK_GET_LENGTH_INFO` (FILE_READ_ACCESS — works elevated).
fn query_size_bytes(handle: HANDLE) -> Result<u64, SgError> {
    match query_geometry_size(handle) {
        Ok(size) => Ok(size),
        Err(geometry_error) => query_length(handle)
            .map_err(|length_error| SgError::Other(format!("{geometry_error}; {length_error}"))),
    }
}

/// `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` → `DiskSize`.
fn query_geometry_size(handle: HANDLE) -> Result<u64, SgError> {
    let mut out = vec![0u8; 128];
    let returned = unsafe { issue_ioctl(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut out)? };
    out.truncate(returned as usize);
    parse_geometry_bytes(&out)
        .ok_or_else(|| SgError::Other("geometry response too short".to_owned()))
}

/// Parses a DISK_GEOMETRY_EX buffer into the capacity in bytes (`DiskSize`).
pub fn parse_geometry_bytes(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < std::mem::size_of::<DISK_GEOMETRY_EX>() {
        return None;
    }
    let geometry = unsafe { read_unaligned(bytes.as_ptr().cast::<DISK_GEOMETRY_EX>()) };
    u64::try_from(geometry.DiskSize).ok()
}

/// `IOCTL_DISK_GET_LENGTH_INFO` → device capacity in bytes.
fn query_length(handle: HANDLE) -> Result<u64, SgError> {
    let mut out = vec![0u8; 64];
    let returned = unsafe { issue_ioctl(handle, IOCTL_DISK_GET_LENGTH_INFO, &[], &mut out)? };
    out.truncate(returned as usize);
    parse_length_bytes(&out).ok_or_else(|| SgError::Other("length response too short".to_owned()))
}

/// Parses a GET_LENGTH_INFORMATION buffer into the capacity in bytes.
pub fn parse_length_bytes(bytes: &[u8]) -> Option<u64> {
    if bytes.len() < std::mem::size_of::<GET_LENGTH_INFORMATION>() {
        return None;
    }
    let info = unsafe { read_unaligned(bytes.as_ptr().cast::<GET_LENGTH_INFORMATION>()) };
    u64::try_from(info.Length).ok()
}

/// SSD/HDD decision (RESEARCH.md §2): NVMe is always SSD; otherwise the
/// seek-penalty descriptor decides (no penalty = SSD, penalty = HDD);
/// nothing known → Unknown (typical over USB bridges — not an error).
pub fn media_kind_from_probe(bus: BusKind, incurs_seek_penalty: Option<bool>) -> MediaKind {
    match (bus, incurs_seek_penalty) {
        (BusKind::Nvme, _) => MediaKind::Ssd,
        (_, Some(false)) => MediaKind::Ssd,
        (_, Some(true)) => MediaKind::Hdd,
        (_, None) => MediaKind::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bus_kind_maps_sdk_codes() {
        // SDK facts: BusTypeUnknown = 0, BusTypeUsb = 7, BusTypeSata = 11,
        // BusTypeNvme = 17 (RESEARCH.md §2 quotes "Usb=0" — actually 0 is
        // BusTypeUnknown; see probe.rs module docs).
        assert_eq!(bus_kind_from_code(0), BusKind::Unknown);
        assert_eq!(bus_kind_from_code(7), BusKind::Usb);
        assert_eq!(bus_kind_from_code(11), BusKind::Sata);
        assert_eq!(bus_kind_from_code(17), BusKind::Nvme);
        // Known but unlisted buses degrade to Other.
        assert_eq!(bus_kind_from_code(1), BusKind::Other); // Scsi
        assert_eq!(bus_kind_from_code(3), BusKind::Other); // Ata
        assert_eq!(bus_kind_from_code(12), BusKind::Other); // Sd
        assert_eq!(bus_kind_from_code(255), BusKind::Other);
    }

    #[test]
    fn media_kind_decision_order() {
        // NVMe is SSD regardless of the seek-penalty answer.
        assert_eq!(media_kind_from_probe(BusKind::Nvme, None), MediaKind::Ssd);
        assert_eq!(
            media_kind_from_probe(BusKind::Nvme, Some(true)),
            MediaKind::Ssd
        );
        // Seek penalty decides elsewhere.
        assert_eq!(
            media_kind_from_probe(BusKind::Sata, Some(false)),
            MediaKind::Ssd
        );
        assert_eq!(
            media_kind_from_probe(BusKind::Sata, Some(true)),
            MediaKind::Hdd
        );
        assert_eq!(
            media_kind_from_probe(BusKind::Usb, Some(true)),
            MediaKind::Hdd
        );
        // Unknown over USB (bridges) — the norm, not an error.
        assert_eq!(
            media_kind_from_probe(BusKind::Usb, None),
            MediaKind::Unknown
        );
        assert_eq!(
            media_kind_from_probe(BusKind::Unknown, None),
            MediaKind::Unknown
        );
    }

    #[test]
    fn seek_penalty_bytes_parse() {
        let mut bytes = vec![0u8; std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>()];
        let size = bytes.len() as u32;
        bytes[0..4].copy_from_slice(&1u32.to_ne_bytes()); // Version
        bytes[4..8].copy_from_slice(&size.to_ne_bytes()); // Size
                                                          // IncursSeekPenalty = 0 (no penalty → SSD) stays zeroed.
        assert_eq!(parse_seek_penalty_bytes(&bytes), Some(false));
        bytes[8] = 1;
        assert_eq!(parse_seek_penalty_bytes(&bytes), Some(true));
        // Truncated buffer → None.
        assert_eq!(parse_seek_penalty_bytes(&bytes[..8]), None);
    }

    #[test]
    fn length_bytes_parse() {
        let mut bytes = vec![0u8; std::mem::size_of::<GET_LENGTH_INFORMATION>()];
        bytes.copy_from_slice(&500_107_862_016i64.to_ne_bytes());
        assert_eq!(parse_length_bytes(&bytes), Some(500_107_862_016));
        // Negative length is nonsense → None.
        bytes.copy_from_slice(&(-1i64).to_ne_bytes());
        assert_eq!(parse_length_bytes(&bytes), None);
        assert_eq!(parse_length_bytes(&[0u8; 4]), None);
    }

    #[test]
    fn geometry_bytes_parse() {
        // Real-machine shape: NVMe 512 GB (512110190592 bytes) — matches
        // Get-Disk exactly.
        let mut bytes = vec![0u8; std::mem::size_of::<DISK_GEOMETRY_EX>()];
        let disk_size_offset = std::mem::offset_of!(DISK_GEOMETRY_EX, DiskSize);
        bytes[disk_size_offset..disk_size_offset + 8]
            .copy_from_slice(&512_110_190_592i64.to_ne_bytes());
        assert_eq!(parse_geometry_bytes(&bytes), Some(512_110_190_592));
        // Negative size is nonsense → None.
        bytes[disk_size_offset..disk_size_offset + 8].copy_from_slice(&(-1i64).to_ne_bytes());
        assert_eq!(parse_geometry_bytes(&bytes), None);
        // Truncated buffer → None.
        assert_eq!(parse_geometry_bytes(&bytes[..8]), None);
    }

    #[test]
    fn bus_type_bytes_parse_descriptor() {
        let mut bytes = vec![0u8; std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>()];
        let size = bytes.len() as u32;
        bytes[0..4].copy_from_slice(&1u32.to_ne_bytes()); // Version
        bytes[4..8].copy_from_slice(&size.to_ne_bytes()); // Size
                                                          // BusType sits at the offset of the BusType field (28 with the SDK
                                                          // layout: 2×u32, 2×u8, 2×bool, 4×u32, then BusType).
        let offset = {
            let probe_layout = STORAGE_DEVICE_DESCRIPTOR {
                Version: 0,
                Size: 0,
                DeviceType: 0,
                DeviceTypeModifier: 0,
                RemovableMedia: false,
                CommandQueueing: false,
                VendorIdOffset: 0,
                ProductIdOffset: 0,
                ProductRevisionOffset: 0,
                SerialNumberOffset: 0,
                BusType: BusTypeSata,
                RawPropertiesLength: 0,
                RawDeviceProperties: [0],
            };
            let base = std::ptr::addr_of!(probe_layout).cast::<u8>();
            let field = std::ptr::addr_of!(probe_layout.BusType).cast::<u8>();
            unsafe { field.offset_from(base) as usize }
        };
        bytes[offset..offset + 4].copy_from_slice(&17i32.to_ne_bytes());
        assert_eq!(parse_bus_type_bytes(&bytes), Some(17));
        assert_eq!(
            bus_kind_from_code(parse_bus_type_bytes(&bytes).unwrap()),
            BusKind::Nvme
        );
        assert_eq!(parse_bus_type_bytes(&bytes[..20]), None);
    }

    #[test]
    fn descriptor_size_field_extracts_total() {
        let mut bytes = vec![0u8; 8];
        bytes[4..8].copy_from_slice(&512u32.to_ne_bytes());
        assert_eq!(parse_descriptor_size(&bytes), Some(512));
        assert_eq!(parse_descriptor_size(&bytes[..4]), None);
    }

    #[test]
    fn physical_drive_numbers_parse() {
        assert_eq!(physical_drive_number(r"\\.\PhysicalDrive0"), Some(0));
        assert_eq!(physical_drive_number(r"\\.\PhysicalDrive17"), Some(17));
        assert_eq!(physical_drive_number(r"\\.\PhysicalDrive"), None);
        assert_eq!(physical_drive_number(r"\\.\PhysicalDriveN"), None);
        assert_eq!(physical_drive_number("/dev/sda"), None);
        assert_eq!(physical_drive_number("C:"), None);
    }

    #[test]
    fn descriptor_strings_build_model_and_serial() {
        // A realistic descriptor: header, then NUL-terminated ASCII strings
        // ("NVME", "SAMSUNG MZVL2512HCJQ", serial).
        let header = std::mem::size_of::<STORAGE_DEVICE_DESCRIPTOR>();
        let vendor = b"NVME\0";
        let product = b"SAMSUNG MZVL2512HCJQ\0";
        let serial = b"S6Z1NJ0TA12345L\0";
        let mut bytes = vec![0u8; header];
        let vendor_off = header as u32;
        bytes.extend_from_slice(vendor);
        let product_off = bytes.len() as u32;
        bytes.extend_from_slice(product);
        let serial_off = bytes.len() as u32;
        bytes.extend_from_slice(serial);
        let model_offset = std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, VendorIdOffset);
        bytes[model_offset..model_offset + 4].copy_from_slice(&vendor_off.to_ne_bytes());
        let product_offset = std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, ProductIdOffset);
        bytes[product_offset..product_offset + 4].copy_from_slice(&product_off.to_ne_bytes());
        let serial_offset = std::mem::offset_of!(STORAGE_DEVICE_DESCRIPTOR, SerialNumberOffset);
        bytes[serial_offset..serial_offset + 4].copy_from_slice(&serial_off.to_ne_bytes());

        let (model, serial) = parse_descriptor_strings(&bytes);
        assert_eq!(model.as_deref(), Some("NVME SAMSUNG MZVL2512HCJQ"));
        assert_eq!(serial.as_deref(), Some("S6Z1NJ0TA12345L"));

        // Empty / truncated buffers degrade to None without panicking.
        assert_eq!(parse_descriptor_strings(&bytes[..8]), (None, None));
        assert_eq!(parse_descriptor_strings(&[]), (None, None));
    }

    /// Signature + trait-object plumbing for `volume_used_bytes` (owner
    /// decision of 2026-12-04): the real GetDiskFreeSpaceExW query needs a
    /// real volume, so a trait mock pins the method across a `dyn
    /// DeviceProbe` — a `Some` answer flows through, a `None` degrades to
    /// the capacity fallback upstream.
    #[test]
    fn volume_used_bytes_flows_through_the_trait() {
        struct FixedUsed(Option<u64>);
        impl DeviceProbe for FixedUsed {
            fn list_devices(&self) -> Result<Vec<DeviceInfo>, SgError> {
                Ok(Vec::new())
            }

            fn volume_identity(&self, _volume: &VolumePath) -> Result<DiskIdentity, SgError> {
                Ok(DiskIdentity {
                    serial: "MOCK".to_owned(),
                    size_bytes: None,
                    label: None,
                })
            }

            fn volume_used_bytes(&self, _letter: &str) -> Result<Option<u64>, SgError> {
                Ok(self.0)
            }
        }
        let used: &dyn DeviceProbe = &FixedUsed(Some(45_200_000_000));
        assert_eq!(used.volume_used_bytes("E:").unwrap(), Some(45_200_000_000));
        let unknown: &dyn DeviceProbe = &FixedUsed(None);
        assert_eq!(unknown.volume_used_bytes("E:").unwrap(), None);
    }
}
