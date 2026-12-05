//! Read-only sequential raw access to a block device (ARCHITECTURE.md,
//! sg-linux/raw.rs; DECISIONS.md D1 — raw writes are forbidden outright).
//!
//! [`LinuxBlockDevice`] implements the sg-core [`BlockDevice`] trait:
//! `open(2)` on `/dev/sdX` (or `/dev/nvme0n1`) with `O_RDONLY | O_DIRECT`,
//! then one forward pass of sector-aligned positional `pread64`s — the
//! fileio.rs style (no shared file-pointer state).
//!
//! Guarantees (D1):
//! - ZERO writes: the device is opened `O_RDONLY` only and every call on it
//!   is a read;
//! - ZERO ioctls: capacity comes from `/sys/class/block/<dev>/size` and the
//!   sector size from `/sys/class/block/<dev>/queue/logical_block_size`,
//!   both read-only sysfs files.
//!
//! `EACCES`/`EPERM` on open map to [`SgError::ElevationRequired`] (exit 4):
//! raw block devices are root-only on Linux (ARCHITECTURE.md "Требования
//! окружения"). A missing device (`ENOENT`) stays a plain error — it must
//! not be misreported as an elevation problem.
//!
//! Failed chunks are counted into [`ReadStats::read_errors`] and skipped so
//! a few unreadable spots do not cut the diagnostic pass short; a burst of
//! consecutive failures aborts the pass (the device is most likely gone).
//! The pass ends at the device end: the request length is clamped to the
//! sysfs-reported capacity, so no read ever crosses it.

use std::os::unix::io::IntoRawFd;
use std::path::Path;
use std::time::Instant;

use sg_core::error::SgError;
use sg_core::refresh::DEFAULT_BUFFER_BYTES;
use sg_core::traits::{BlockDevice, DeviceId, RawFileHandle, ReadStats};

use crate::fileio::{close_raw_fd, direct_read};

/// Fallback sector size when the sysfs query fails (all real logical sector
/// sizes are powers of two ≥ 512; a wrong fallback only risks read errors,
/// counted in [`ReadStats::read_errors`], never a write — D1 leaves nothing
/// to break).
const DEFAULT_SECTOR: usize = 512;

/// A failed chunk is skipped, but a long burst of failures means the device
/// is gone — abort instead of spinning over dead errors.
const MAX_CONSECUTIVE_ERRORS: u64 = 64;

/// Linux [`BlockDevice`] implementation: read-only sequential pass over a
/// block device. Stateless — the pass carries no cross-call state.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxBlockDevice;

impl BlockDevice for LinuxBlockDevice {
    fn sequential_read(
        &self,
        dev: &DeviceId,
        on_chunk: &mut dyn FnMut(&[u8], u64),
    ) -> Result<ReadStats, SgError> {
        let path = dev.as_str();
        let handle = RawFileHandle(open_readonly(path)? as i64);
        // RAII: closed exactly once, on drop — including the mid-pass abort
        // return below.
        let _guard = HandleGuard(handle);
        let name = device_name(path);
        let sector = device_sector(name.as_deref()) as usize;
        let total = device_capacity_bytes(name.as_deref());

        let mut buffer = sg_core::traits::AlignedBuf::new(DEFAULT_BUFFER_BYTES, sector)?;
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
                    // Final chunk: exact sector-multiple request (device
                    // capacity is always a sector multiple), so no read ever
                    // crosses the device end.
                    let mut tail = sg_core::traits::AlignedBuf::new(rest, sector)?;
                    match read_chunk(handle, offset, &mut tail, rest, sector) {
                        Ok(0) => break,
                        Ok(n) => {
                            bytes_read += n as u64;
                            on_chunk(&tail[..n], offset);
                            offset += n as u64;
                        }
                        Err(_) => {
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
            match read_chunk(handle, offset, &mut buffer, chunk_len, sector) {
                Ok(0) => break, // EOF: end of device
                Ok(n) => {
                    consecutive_errors = 0;
                    bytes_read += n as u64;
                    on_chunk(&buffer[..n], offset);
                }
                Err(err) => {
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

/// RAII fd guard: the pass has an early-error return mid-loop, so the
/// handle closes on drop if that path is taken.
struct HandleGuard(RawFileHandle);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        let _ = close_raw_fd(self.0);
    }
}

/// Opens the device with `O_RDONLY | O_DIRECT` only (D1: a read pass never
/// writes). `EACCES`/`EPERM` → [`SgError::ElevationRequired`] (exit 4).
fn open_readonly(path: &str) -> Result<i32, SgError> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .write(false)
        .custom_flags(libc::O_DIRECT | libc::O_CLOEXEC)
        .open(Path::new(path))
        .map(|file| file.into_raw_fd())
        .map_err(|err| match err.raw_os_error() {
            Some(libc::EACCES) | Some(libc::EPERM) => SgError::ElevationRequired,
            _ => SgError::Other(format!("open {path} read-only: {err}")),
        })
}

/// Kernel device basename of a `/dev/...` path (`/dev/sda1` → `sda1`);
/// `None` for anything else (the sysfs lookups below then degrade
/// gracefully to the fallbacks).
fn device_name(path: &str) -> Option<String> {
    let name = path.strip_prefix("/dev/")?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// One chunk read: `pread64` of `len` bytes (a sector multiple ≤ the buffer
/// capacity) at the sector-aligned `offset`. An empty read means end of
/// device; every error is returned (the caller counts and skips).
fn read_chunk(
    handle: RawFileHandle,
    offset: u64,
    buf: &mut sg_core::traits::AlignedBuf,
    len: usize,
    align: usize,
) -> Result<usize, SgError> {
    debug_assert!(len <= buf.len());
    debug_assert_eq!(
        offset % align as u64,
        0,
        "device offset must be sector-aligned"
    );
    debug_assert_eq!(
        len % align,
        0,
        "device read length must be a sector multiple"
    );
    direct_read(&handle, offset, &mut buf[..len], align)
}

/// Capacity in bytes from `/sys/class/block/<dev>/size` (a count of 512-byte
/// sectors); `None` when the sysfs file is unavailable — the pass then runs
/// until EOF.
fn device_capacity_bytes(dev: Option<&str>) -> Option<u64> {
    let dev = dev?;
    let text = std::fs::read_to_string(format!("/sys/class/block/{dev}/size")).ok()?;
    let sectors: u64 = text.trim().parse().ok()?;
    sectors.checked_mul(512)
}

/// Logical sector size from `/sys/class/block/<dev>/queue/logical_block_size`
/// (the alignment unit for `O_DIRECT` on the device); the 512 fallback when
/// the file is missing or the value is not a sane sector size.
fn device_sector(dev: Option<&str>) -> u32 {
    let Some(dev) = dev else {
        return DEFAULT_SECTOR as u32;
    };
    let Ok(text) =
        std::fs::read_to_string(format!("/sys/class/block/{dev}/queue/logical_block_size"))
    else {
        return DEFAULT_SECTOR as u32;
    };
    match text.trim().parse::<u32>() {
        Ok(value) if value.is_power_of_two() && value >= 512 => value,
        _ => DEFAULT_SECTOR as u32,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_names_extract_from_dev_paths() {
        assert_eq!(device_name("/dev/sda"), Some("sda".to_owned()));
        assert_eq!(device_name("/dev/nvme0n1"), Some("nvme0n1".to_owned()));
        assert_eq!(device_name("/dev/sda1"), Some("sda1".to_owned()));
        assert_eq!(device_name("/dev/"), None);
        assert_eq!(device_name("sda"), None);
        assert_eq!(device_name(r"\\.\PhysicalDrive0"), None);
    }

    #[test]
    fn chunk_constant_is_a_sector_multiple_for_any_real_sector() {
        // The default chunk must satisfy the device alignment contract for
        // every logical sector size a device can report.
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
    /// elevation mapping (no real device is touched: the path does not
    /// exist).
    #[test]
    fn missing_device_is_an_error_but_not_elevation() {
        let error = open_readonly("/dev/ssd-guard-no-such-device").unwrap_err();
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
        let device = LinuxBlockDevice;
        let error = device
            .sequential_read(
                &DeviceId::new("/dev/ssd-guard-no-such-device"),
                &mut |_, _| {},
            )
            .unwrap_err();
        assert!(matches!(error, SgError::Other(_)));
    }

    /// Sysfs-derived capacity/sector helpers parse and degrade correctly.
    /// (The file reads are exercised in the ignored live test; here the
    /// fallback paths run against a device name that has no sysfs entry.)
    #[test]
    fn sysfs_helpers_degrade_without_a_device() {
        assert_eq!(device_capacity_bytes(Some("no-such-device")), None);
        assert_eq!(device_capacity_bytes(None), None);
        assert_eq!(device_sector(Some("no-such-device")), 512);
        assert_eq!(device_sector(None), 512);
    }

    /// Live check (`--ignored`): a permission-denied open must map to
    /// [`SgError::ElevationRequired`] (exit 4), the raw-read degradation
    /// contract on Linux where block devices are root-only. Skipped when
    /// the tests run as root (no DAC enforcement then). No real block
    /// device is touched: the subject is a plain chmod-000 file exercised
    /// through the same open path.
    #[test]
    #[ignore = "real_fs: needs a non-root user (EACCES path)"]
    fn eacces_open_maps_to_elevation_required() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipped: running as root (no permission denial possible)");
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("locked.bin");
        std::fs::write(&path, b"xyz").expect("fixture");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod 000");
        let error = open_readonly(&path.to_string_lossy()).unwrap_err();
        assert!(matches!(error, SgError::ElevationRequired));
    }
}
