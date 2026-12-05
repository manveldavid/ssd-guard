//! Windows volume mapping (ARCHITECTURE.md, sg-win/volume.rs):
//! drive letter → physical disk via IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
//! label + volume serial via GetVolumeInformationByHandleW. The serial (plus
//! size and label) forms the DiskIdentity used for manifest binding.
//!
//! Per RESEARCH.md §2: `CreateFile("\\\\.\\C:")` — without a trailing
//! backslash; a spanned volume has several extents, so its letter appears on
//! several disks.

use std::ptr::read_unaligned;

use windows::core::PCWSTR;
use windows::Win32::Foundation::CloseHandle;
use windows::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetVolumeInformationByHandleW, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_BACKUP_SEMANTICS, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
};
use windows::Win32::System::Ioctl::{DISK_EXTENT, VOLUME_DISK_EXTENTS};

use sg_core::error::SgError;

use crate::probe::{issue_ioctl, open_device};

/// Extents buffered per volume query (Windows allows at most 32 per volume).
const MAX_EXTENTS: usize = 32;

/// Mounted drive letters (`"C:"`..), lowest first, from the GetLogicalDrives
/// mask. A letter may exist without ready media (empty card reader) — the
/// callers treat per-letter failures as warnings, not errors.
pub fn logical_drive_letters() -> Vec<String> {
    let mask = unsafe { windows::Win32::Storage::FileSystem::GetLogicalDrives() };
    (0..26u32)
        .filter(|bit| mask & (1u32 << bit) != 0)
        .map(|bit| format!("{}:", (b'A' + bit as u8) as char))
        .collect()
}

/// Physical disk numbers backing `letter` (`"C:"`) via
/// IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS on `\\.\{letter}` (no trailing
/// backslash). A spanned volume yields several numbers.
pub fn disk_numbers_for_letter(letter: &str) -> Result<Vec<u32>, SgError> {
    let path = format!(r"\\.\{letter}");
    let handle = open_device(&path, FILE_FLAGS_AND_ATTRIBUTES(0))
        .map_err(|err| SgError::Other(format!("{path}: open failed ({err})")))?;
    let buffer_len = extents_base() + MAX_EXTENTS * std::mem::size_of::<DISK_EXTENT>();
    let mut out = vec![0u8; buffer_len];
    let result =
        unsafe { issue_ioctl(handle, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out) };
    let _ = unsafe { CloseHandle(handle) };
    let returned = result? as usize;
    parse_disk_extents(&out[..returned])
        .ok_or_else(|| SgError::Other(format!("{path}: extent response too short or truncated")))
}

/// Offset of the `Extents[]` array inside VOLUME_DISK_EXTENTS (8: after the
/// u32 count and alignment padding — NOT the struct size, which already
/// includes one inline extent).
fn extents_base() -> usize {
    std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents)
}

/// Parses a VOLUME_DISK_EXTENTS response into physical disk numbers.
/// `None` when the buffer is shorter than the declared extent count.
pub fn parse_disk_extents(bytes: &[u8]) -> Option<Vec<u32>> {
    let base = extents_base();
    let stride = std::mem::size_of::<DISK_EXTENT>();
    if bytes.len() < base {
        return None;
    }
    let header = unsafe { read_unaligned(bytes.as_ptr().cast::<VOLUME_DISK_EXTENTS>()) };
    let count = header.NumberOfDiskExtents as usize;
    let extents_len = count.checked_mul(stride)?;
    if bytes.len() < base + extents_len {
        return None;
    }
    Some(
        (0..count)
            .map(|i| {
                unsafe {
                    read_unaligned(bytes.as_ptr().add(base + i * stride).cast::<DISK_EXTENT>())
                }
                .DiskNumber
            })
            .collect(),
    )
}

/// Volume label and serial number for `letter`, read through a
/// root-directory handle with GetVolumeInformationByHandleW. The serial
/// formatted as 8 uppercase hex digits is the Windows volume identity.
pub fn volume_label_and_serial(letter: &str) -> Result<(Option<String>, u32), SgError> {
    let root = format!(r"{letter}\");
    let handle = open_device(&root, FILE_FLAG_BACKUP_SEMANTICS)
        .map_err(|err| SgError::Other(format!("{root}: open failed ({err})")))?;
    let mut name = [0u16; 261];
    let mut serial = 0u32;
    let result = unsafe {
        GetVolumeInformationByHandleW(handle, Some(&mut name), Some(&mut serial), None, None, None)
    };
    let _ = unsafe { CloseHandle(handle) };
    result.map_err(|err| SgError::Other(format!("{root}: volume information failed ({err})")))?;
    let label = wide_to_string(&name);
    Ok(((!label.is_empty()).then_some(label), serial))
}

/// Total capacity of the volume at `letter` (GetDiskFreeSpaceExW).
pub fn volume_total_bytes(letter: &str) -> Result<u64, SgError> {
    let root = format!(r"{letter}\");
    let mut wide: Vec<u16> = root.encode_utf16().collect();
    wide.push(0);
    let mut total = 0u64;
    unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), None, Some(&mut total), None) }
        .map_err(|err| SgError::Other(format!("{root}: capacity query failed ({err})")))?;
    Ok(total)
}

/// Space used on the volume at `letter`: GetDiskFreeSpaceExW's user total
/// minus the user free bytes. This (not the raw capacity) is the phase-1
/// estimate basis (owner decision of 2026-12-04: the pass reads files).
pub fn volume_used_bytes(letter: &str) -> Result<u64, SgError> {
    let root = format!(r"{letter}\");
    let mut wide: Vec<u16> = root.encode_utf16().collect();
    wide.push(0);
    let mut free = 0u64;
    let mut total = 0u64;
    unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(wide.as_ptr()),
            Some(&mut free),
            Some(&mut total),
            None,
        )
    }
    .map_err(|err| SgError::Other(format!("{root}: free space query failed ({err})")))?;
    Ok(used_from_total_free(total, free))
}

/// Pure used-space arithmetic behind [`volume_used_bytes`] (unit-pinned).
fn used_from_total_free(total: u64, free: u64) -> u64 {
    total.saturating_sub(free)
}

/// Accepts `E`, `E:`, `E:\`, `E:/` (any case) and normalizes to `"E:"`.
pub fn normalize_drive_letter(path: &str) -> Result<String, SgError> {
    let invalid = || {
        SgError::InvalidArgs(format!(
            "expected a drive-letter volume path like 'E:', got '{path}'"
        ))
    };
    let trimmed = path.trim();
    let mut chars = trimmed.chars();
    let first = chars.next().ok_or_else(invalid)?;
    if !first.is_ascii_alphabetic() {
        return Err(invalid());
    }
    let rest = chars.as_str();
    if !(rest.is_empty()
        || rest.starts_with(':')
        || rest.starts_with('\\')
        || rest.starts_with('/'))
    {
        return Err(invalid());
    }
    Ok(format!("{}:", first.to_ascii_uppercase()))
}

/// Formats a 32-bit volume serial as 8 uppercase hex digits (as `vol` shows).
pub fn format_volume_serial(serial: u32) -> String {
    format!("{serial:08X}")
}

/// Decodes a NUL-terminated UTF-16 buffer.
fn wide_to_string(buffer: &[u16]) -> String {
    let len = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drive_letter_normalization() {
        assert_eq!(normalize_drive_letter("E:").unwrap(), "E:");
        assert_eq!(normalize_drive_letter("E:\\").unwrap(), "E:");
        assert_eq!(normalize_drive_letter("e:/").unwrap(), "E:");
        assert_eq!(normalize_drive_letter("e").unwrap(), "E:");
        assert_eq!(normalize_drive_letter(" D:\\ ").unwrap(), "D:");
        // Anything else is invalid for the Windows backend.
        assert!(normalize_drive_letter("").is_err());
        assert!(normalize_drive_letter("archive").is_err());
        assert!(normalize_drive_letter("/mnt/data").is_err());
        assert!(normalize_drive_letter(r"\\.\PhysicalDrive0").is_err());
    }

    #[test]
    fn volume_serial_formatting() {
        assert_eq!(format_volume_serial(0x1A2B3C4D), "1A2B3C4D");
        assert_eq!(format_volume_serial(1), "00000001");
        assert_eq!(format_volume_serial(0), "00000000");
    }

    #[test]
    fn used_space_is_total_minus_free_never_negative() {
        // The arithmetic behind volume_used_bytes (owner decision of
        // 2026-12-04: the phase-1 estimate basis is the occupied space).
        assert_eq!(used_from_total_free(1_000, 250), 750);
        assert_eq!(used_from_total_free(500, 500), 0);
        // Free above total (a raced query) must not wrap.
        assert_eq!(used_from_total_free(100, 200), 0);
    }

    #[test]
    fn wide_string_decoding() {
        let mut buffer = "Windows".encode_utf16().collect::<Vec<u16>>();
        buffer.push(0);
        buffer.extend_from_slice(&[0x1234]);
        assert_eq!(wide_to_string(&buffer), "Windows");
        // Missing NUL: everything is taken.
        assert_eq!(wide_to_string(&[0x0041, 0x0042]), "AB");
        // Empty label.
        assert_eq!(wide_to_string(&[0]), "");
    }

    #[test]
    fn disk_extents_parse() {
        // Extents[] starts at its field offset (8), not at the struct size.
        let base = std::mem::offset_of!(VOLUME_DISK_EXTENTS, Extents);
        assert_eq!(base, 8);
        let stride = std::mem::size_of::<DISK_EXTENT>();
        let mut bytes = vec![0u8; base + 2 * stride];
        bytes[0..4].copy_from_slice(&2u32.to_ne_bytes()); // NumberOfDiskExtents
        let mut at = base;
        bytes[at..at + 4].copy_from_slice(&0u32.to_ne_bytes()); // disk 0
        at += stride;
        bytes[at..at + 4].copy_from_slice(&3u32.to_ne_bytes()); // disk 3
        assert_eq!(parse_disk_extents(&bytes), Some(vec![0, 3]));

        // Single extent (real-machine shape: C: on PhysicalDrive0).
        let mut one = vec![0u8; base + stride];
        one[0..4].copy_from_slice(&1u32.to_ne_bytes());
        one[base..base + 4].copy_from_slice(&0u32.to_ne_bytes());
        assert_eq!(parse_disk_extents(&one), Some(vec![0]));

        // Truncated: declared count exceeds the buffer.
        bytes[0..4].copy_from_slice(&16u32.to_ne_bytes());
        assert_eq!(parse_disk_extents(&bytes), None);
        // Shorter than the header.
        assert_eq!(parse_disk_extents(&bytes[..4]), None);
        assert_eq!(parse_disk_extents(&[]), None);
    }
}
