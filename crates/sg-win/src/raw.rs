//! Read-only sequential raw access to a physical drive (ARCHITECTURE.md,
//! sg-win/raw.rs; DECISIONS.md D1, RESEARCH.md §2 "Raw-доступ (только чтение
//! в v1)").
//!
//! [`WindowsBlockDevice`] implements the sg-core [`BlockDevice`] trait:
//! `CreateFileW` on `\\.\PhysicalDriveN` with `GENERIC_READ`
//! (`FILE_SHARE_READ | FILE_SHARE_WRITE`, `OPEN_EXISTING`), then one forward
//! pass of sector-aligned positional `ReadFile`s — the OVERLAPPED-offset
//! style of fileio.rs (equivalent to `SetFilePointerEx` + read, but with no
//! shared file-pointer state; RESEARCH.md §2).
//!
//! Guarantees (D1):
//! - ZERO writes: the handle is opened `GENERIC_READ` only and every call on
//!   it is a read;
//! - ZERO write-ioctls: the only IOCTL is `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`
//!   (a FILE_ANY_ACCESS query for sector size and capacity).
//!
//! `ERROR_ACCESS_DENIED` on open maps to [`SgError::ElevationRequired`]
//! (exit 4): raw device access needs elevation (ARCHITECTURE.md
//! "Требования окружения").
//!
//! Failed chunks are counted into [`ReadStats::read_errors`] and skipped so
//! a few unreadable spots do not cut the diagnostic pass short; a burst of
//! consecutive failures aborts the pass (the device is most likely gone).
//! The pass ends at the device end: the request length is clamped to the
//! geometry-reported capacity, so no read ever crosses it.

use std::time::Instant;

use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_HANDLE_EOF, ERROR_SECTOR_NOT_FOUND, GENERIC_READ,
    HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{
    DISK_GEOMETRY, DISK_GEOMETRY_EX, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX,
};

use sg_core::error::SgError;
use sg_core::refresh::DEFAULT_BUFFER_BYTES;
use sg_core::traits::{BlockDevice, DeviceId, RawFileHandle, ReadStats};

use crate::fileio::{positional_overlapped, AlignedBuffer};
use crate::probe::{issue_ioctl, parse_geometry_bytes};

/// Fallback sector size when the geometry query fails (all real sectors are
/// powers of two ≥ 512; a wrong fallback only risks read errors, counted in
/// [`ReadStats::read_errors`], never a write — D1 leaves nothing to break).
const DEFAULT_SECTOR: usize = 512;

/// A failed chunk is skipped, but a long burst of failures means the device
/// is gone — abort instead of spinning over dead errors.
const MAX_CONSECUTIVE_ERRORS: u64 = 64;

/// Windows [`BlockDevice`] implementation: read-only sequential pass over a
/// physical drive. Stateless — the pass carries no cross-call state.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsBlockDevice;

/// RAII device handle: closed exactly once, on drop.
struct DeviceHandle(HANDLE);

impl Drop for DeviceHandle {
    fn drop(&mut self) {
        // Best-effort: a close failure cannot be reported from drop.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// Outcome of one chunk read, classified while the Win32 error is still
/// available (no string matching afterwards).
enum ChunkRead {
    /// Bytes actually read; 0 means end of device.
    Read(usize),
    /// `ERROR_SECTOR_NOT_FOUND`: the requested sector is beyond the device
    /// (or unreadable). Treated as the device end only in the degraded
    /// no-geometry mode; otherwise just a counted read error.
    SectorNotFound,
    /// Any other failure.
    Failed(SgError),
}

impl BlockDevice for WindowsBlockDevice {
    fn sequential_read(
        &self,
        dev: &DeviceId,
        on_chunk: &mut dyn FnMut(&[u8], u64),
    ) -> Result<ReadStats, SgError> {
        let path = dev.as_str();
        let handle = DeviceHandle(open_readonly(path)?);
        let (sector, total) = device_geometry(handle.0);
        let sector = sector as usize;
        let raw = RawFileHandle(handle.0 .0 as i64);

        let mut buffer = AlignedBuffer::new(DEFAULT_BUFFER_BYTES, sector)?;
        let started = Instant::now();
        let mut offset = 0u64;
        let mut bytes_read = 0u64;
        let mut read_errors = 0u64;
        let mut consecutive_errors = 0u64;
        loop {
            if let Some(total) = total {
                if offset >= total {
                    break; // capacity reached: the whole device has been read
                }
                let rest = (total - offset) as usize;
                if rest < buffer.len() {
                    // Final chunk: exact sector-multiple request (total and
                    // offset are sector multiples), so no read ever crosses
                    // the device end.
                    let mut tail = AlignedBuffer::new(rest, sector)?;
                    match read_chunk(raw, offset, &mut tail, rest) {
                        ChunkRead::Read(0) => break,
                        ChunkRead::Read(n) => {
                            bytes_read += n as u64;
                            on_chunk(&tail[..n], offset);
                            offset += n as u64;
                        }
                        ChunkRead::SectorNotFound | ChunkRead::Failed(_) => {
                            // The clamped tail should never fail on a live
                            // device; count it and end the pass.
                            read_errors += 1;
                            break;
                        }
                    }
                    continue;
                }
            }
            let chunk_len = buffer.len();
            match read_chunk(raw, offset, &mut buffer, chunk_len) {
                ChunkRead::Read(0) => break, // EOF: end of device
                ChunkRead::Read(n) => {
                    consecutive_errors = 0;
                    bytes_read += n as u64;
                    on_chunk(&buffer[..n], offset);
                }
                // Degraded mode (geometry unavailable): sector-not-found
                // marks the device end instead of the missing capacity.
                ChunkRead::SectorNotFound if total.is_none() => break,
                ChunkRead::SectorNotFound => {
                    read_errors += 1;
                    consecutive_errors += 1;
                }
                ChunkRead::Failed(err) => {
                    read_errors += 1;
                    consecutive_errors += 1;
                    if consecutive_errors >= MAX_CONSECUTIVE_ERRORS {
                        return Err(SgError::Other(format!(
                            "raw read aborted after {MAX_CONSECUTIVE_ERRORS} \
                             consecutive failed chunks at offset {offset}: {err}"
                        )));
                    }
                }
            }
            offset += buffer.len() as u64;
        }
        let mut stats = ReadStats::new(bytes_read, started.elapsed());
        stats.read_errors = read_errors;
        Ok(stats)
    }
}

/// Opens the device with GENERIC_READ only (D1: a read pass never writes).
/// `ERROR_ACCESS_DENIED` → [`SgError::ElevationRequired`] (exit 4).
fn open_readonly(path: &str) -> Result<HANDLE, SgError> {
    let mut wide: Vec<u16> = path.encode_utf16().collect();
    wide.push(0);
    unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .map_err(|err| {
        if err.code() == HRESULT::from_win32(ERROR_ACCESS_DENIED.0) {
            SgError::ElevationRequired
        } else {
            SgError::Other(format!("open {path} read-only: {err}"))
        }
    })
}

/// Wraps a raw handle id into a Win32 `HANDLE` (the fileio.rs convention).
fn as_win32_handle(handle: RawFileHandle) -> HANDLE {
    HANDLE((handle.0 as usize) as *mut std::ffi::c_void)
}

/// One positional `ReadFile` of `len` bytes (a sector multiple ≤ the buffer
/// capacity) at the sector-aligned `offset`, fileio.rs OVERLAPPED style.
fn read_chunk(
    handle: RawFileHandle,
    offset: u64,
    buf: &mut AlignedBuffer,
    len: usize,
) -> ChunkRead {
    debug_assert!(len <= buf.len());
    debug_assert_eq!(
        offset % buf.align() as u64,
        0,
        "device offset must be sector-aligned"
    );
    debug_assert_eq!(
        len % buf.align(),
        0,
        "device read length must be a sector multiple"
    );
    let mut overlapped = positional_overlapped(offset);
    let mut read = 0u32;
    let result = unsafe {
        ReadFile(
            as_win32_handle(handle),
            Some(&mut buf[..len]),
            Some(&mut read),
            Some(&mut overlapped),
        )
    };
    match result {
        Ok(()) => ChunkRead::Read(read as usize),
        // A synchronous handle signals "read at exactly EOF" as an error
        // with zero bytes — a clean end of pass, not a failure.
        Err(err) if err.code() == HRESULT::from_win32(ERROR_HANDLE_EOF.0) => ChunkRead::Read(0),
        Err(err) if err.code() == HRESULT::from_win32(ERROR_SECTOR_NOT_FOUND.0) => {
            ChunkRead::SectorNotFound
        }
        Err(err) => ChunkRead::Failed(SgError::Other(format!(
            "raw read at offset {offset}: {err}"
        ))),
    }
}

/// `(sector size, capacity bytes)` from `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` —
/// the only IOCTL this module issues, a read-only query (FILE_ANY_ACCESS).
/// A failed query degrades to `(512, None)`: the pass then runs until EOF
/// without a capacity clamp (see the loop above).
fn device_geometry(handle: HANDLE) -> (u32, Option<u64>) {
    let mut out = [0u8; 128];
    let returned = unsafe { issue_ioctl(handle, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut out) };
    match returned {
        Ok(returned) => {
            let bytes = &out[..returned as usize];
            (
                parse_bytes_per_sector(bytes).unwrap_or(DEFAULT_SECTOR as u32),
                parse_geometry_bytes(bytes),
            )
        }
        Err(_) => (DEFAULT_SECTOR as u32, None),
    }
}

/// `DISK_GEOMETRY_EX.Geometry.BytesPerSector`; `None` when the response is
/// truncated or the value is not a sane sector size (power of two ≥ 512).
pub fn parse_bytes_per_sector(bytes: &[u8]) -> Option<u32> {
    let geometry_offset = std::mem::offset_of!(DISK_GEOMETRY_EX, Geometry);
    let field_offset = geometry_offset + std::mem::offset_of!(DISK_GEOMETRY, BytesPerSector);
    let field = bytes.get(field_offset..field_offset + 4)?;
    let value = u32::from_ne_bytes([field[0], field[1], field[2], field[3]]);
    (value.is_power_of_two() && value >= 512).then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_per_sector_parses_geometry_and_rejects_nonsense() {
        // Real shape: DISK_GEOMETRY_EX with 512-byte sectors and a disk size.
        let mut bytes = vec![0u8; std::mem::size_of::<DISK_GEOMETRY_EX>()];
        let bps_offset = std::mem::offset_of!(DISK_GEOMETRY_EX, Geometry)
            + std::mem::offset_of!(DISK_GEOMETRY, BytesPerSector);
        bytes[bps_offset..bps_offset + 4].copy_from_slice(&512u32.to_ne_bytes());
        assert_eq!(parse_bytes_per_sector(&bytes), Some(512));

        bytes[bps_offset..bps_offset + 4].copy_from_slice(&4096u32.to_ne_bytes());
        assert_eq!(parse_bytes_per_sector(&bytes), Some(4096));

        // Truncated response → None (the caller falls back to 512).
        assert_eq!(parse_bytes_per_sector(&bytes[..8]), None);
        assert_eq!(parse_bytes_per_sector(&[]), None);

        // Nonsense values → None: 0, non-power-of-two, below 512.
        for bad in [0u32, 3, 100, 256] {
            bytes[bps_offset..bps_offset + 4].copy_from_slice(&bad.to_ne_bytes());
            assert_eq!(parse_bytes_per_sector(&bytes), None, "bad value {bad}");
        }
    }

    #[test]
    fn chunk_constant_is_a_sector_multiple_for_any_real_sector() {
        // The default chunk must satisfy the device alignment contract for
        // every sector size a drive can report.
        for sector in [512usize, 1024, 2048, 4096, 8192, 16 * 1024, 64 * 1024] {
            assert_eq!(
                DEFAULT_BUFFER_BYTES % sector,
                0,
                "chunk {DEFAULT_BUFFER_BYTES} must be a multiple of sector {sector}"
            );
            assert!(sector <= DEFAULT_BUFFER_BYTES);
        }
    }

    /// Opening a nonexistent device must be a clean error — NOT the
    /// elevation mapping (no real device is touched: the path is past the
    /// contiguous PhysicalDrive numbering).
    #[test]
    fn missing_device_is_an_error_but_not_elevation() {
        let error = open_readonly(r"\\.\PhysicalDrive999").unwrap_err();
        assert!(
            !matches!(error, SgError::ElevationRequired),
            "file-not-found must not be misreported as elevation"
        );
        assert!(matches!(error, SgError::Other(_)));
    }

    /// A full sequential_read on a nonexistent device errors out the same
    /// way (the pass never starts, nothing is read).
    #[test]
    fn sequential_read_on_missing_device_fails_cleanly() {
        let device = WindowsBlockDevice;
        let error = device
            .sequential_read(&DeviceId::new(r"\\.\PhysicalDrive999"), &mut |_, _| {})
            .unwrap_err();
        assert!(matches!(error, SgError::Other(_)));
    }
}
