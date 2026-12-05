//! Direct (cache-bypassing) file IO for Linux (ARCHITECTURE.md,
//! sg-linux/fileio.rs; DECISIONS.md D2, D3, D4 — Linux analogs).
//!
//! - [`LinuxFileExt::open_direct`] opens files with `O_DIRECT` (plus
//!   read/write on the write handle — the refresh tail pass re-reads through
//!   it) so verify/refresh traffic skips the page cache (D2): the cache
//!   could merge repeated writes of identical data or serve verify straight
//!   from RAM. Every offset, length and buffer address must be a multiple of
//!   the volume block size (512/4096 B); violations are rejected with an
//!   error. `EBUSY` on open maps to [`SgError::Locked`] (the closest Linux
//!   analog of a sharing violation — Linux has no mandatory sharing
//!   violations for plain opens).
//! - Reads and writes are positional (`pread64`/`pwrite64`), so no shared
//!   file-pointer state exists anywhere in the pipeline. A `pread64` at or
//!   past EOF cleanly returns 0 bytes; a read that crosses EOF returns the
//!   remaining bytes (REFRESH.md §4 tail semantics).
//! - Timestamps (D3): [`LinuxFileExt::snapshot_basic`] captures all four
//!   times (birth time via `statx` when the filesystem provides it) plus a
//!   Win32-style attribute mapping; [`LinuxFileExt::restore_basic`] puts
//!   atime + mtime back through the same fd with `futimens`.
//!
//!   **ctime (the `changed` field of `BasicInfo`) cannot be restored.** No
//!   userspace interface sets ctime — it is kernel-maintained inode
//!   metadata, and any metadata write (including the `futimens` itself)
//!   bumps it to now. `restore_basic` therefore deliberately does not touch
//!   `changed`: after a refresh pass atime/mtime match the snapshot while
//!   ctime reads "metadata changed recently". This is the documented Linux
//!   limitation of D3 (DECISIONS.md D3, "Ограничения"). Content, size, mode
//!   and ownership are unaffected.
//!
//!   Attributes need no restore on Linux: an in-place rewrite through the
//!   same inode cannot change mode/ownership, and a `chmod` would bump ctime
//!   for nothing.
//! - The refresh tail pass (REFRESH.md §4) uses a second, deliberately
//!   page-cached handle opened with `O_SYNC` (write-through semantics, no
//!   `O_DIRECT` — the sub-sector tail needs no alignment); writes are
//!   positional `pwrite64`s and the flush is an `fsync`.
//! - [`LinuxFileExt::classify_entry`] is the Linux D4 table: Unix symlinks
//!   → reparse, kernel pseudo-filesystem paths (`/proc`, `/sys`, `/dev`) →
//!   system path, sparse files (allocated blocks < size) → sparse.
//!   `ReadOnlyAttr`/`Locked`/`Empty` are decided later by the core (stat /
//!   open error), never here.
//!
//! The degraded no-direct-io fallback (D2) belongs to the refresh engine,
//! not here: a filesystem that rejects `O_DIRECT` (tmpfs, some network FS)
//! yields an open error, which verify/refresh surface per file.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::{FromRawFd, IntoRawFd};
use std::path::{Component, Path};

use sg_core::error::SgError;
use sg_core::traits::{
    AlignedBuf, BasicInfo, DirectFile, FileExtMeta, RawFileHandle, SkipReason, SymlinkCheck,
    TailFile,
};

/// Win32 `FILE_ATTRIBUTE_*` codes the Linux backend reports. sg-core pins
/// `BasicInfo::attrs` as raw Win32 flags; Linux maps what it can (the
/// trait docs call this best-effort).
const FILE_ATTRIBUTE_READONLY: u32 = 0x0000_0001;
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

/// Synthetic attribute bit: set by [`LinuxFileExt::entry_attrs`] for the
/// kernel pseudo-filesystems (`/proc`, `/sys`, `/dev`) and consumed by
/// [`classify_attributes`] as [`SkipReason::SystemPath`]. The top Win32 bit
/// is reserved and nothing else on Linux ever sets it, so the handoff
/// between the two functions stays unambiguous without sg-core knowing.
const ATTR_LINUX_PSEUDO_FS: u32 = 0x8000_0000;

/// The only Linux reparse analog: a Unix symlink (Win32
/// `IO_REPARSE_TAG_SYMLINK`).
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// Nanoseconds per second (the `BasicInfo` time unit is Unix nanoseconds).
const NANOS_PER_SEC: i128 = 1_000_000_000;

/// Pure Linux D4 classification (the pre-open skip decision; no IO).
///
/// Priority order: any reparse tag decides first (a Unix symlink must not be
/// opened — a rewrite would land in the target, D4), then the synthetic
/// pseudo-filesystem bit (`/proc`, `/sys`, `/dev` — nothing in a cold
/// archive lives there and IO there has side effects), then the sparse
/// heuristic (a full-length rewrite would allocate the holes).
///
/// NTFS compression has no Linux analog; encrypted files are decided by
/// permissions at open time, not by this function. Hidden dotfiles and
/// read-only modes are reported in `attrs` but never skip here (the scanner
/// applies its own root-only hidden rule; readonly is a refresh policy).
pub fn classify_attributes(attrs: u32, reparse_tag: Option<u32>) -> Option<SkipReason> {
    if let Some(tag) = reparse_tag {
        return Some(SkipReason::Reparse { tag });
    }
    if attrs & ATTR_LINUX_PSEUDO_FS != 0 {
        return Some(SkipReason::SystemPath);
    }
    if attrs & FILE_ATTRIBUTE_SPARSE_FILE != 0 {
        return Some(SkipReason::Sparse);
    }
    None
}

/// Win32-style attribute bits from Unix mode bits + the entry name
/// (best-effort per the `BasicInfo::attrs` contract): directory, read-only
/// (no owner write bit), hidden (dotfile — the common Unix convention).
pub fn attrs_from_unix(mode: u32, file_name: &str) -> u32 {
    let mut attrs = 0u32;
    if mode & libc::S_IFMT == libc::S_IFDIR {
        attrs |= FILE_ATTRIBUTE_DIRECTORY;
    }
    if mode & libc::S_IWUSR == 0 {
        attrs |= FILE_ATTRIBUTE_READONLY;
    }
    if file_name.starts_with('.') {
        attrs |= FILE_ATTRIBUTE_HIDDEN;
    }
    attrs
}

/// True for the kernel pseudo-filesystem roots (`/proc`, `/sys`, `/dev`) and
/// everything below them. Component-based, so `/procfoo` or `/srv/proc` do
/// not match.
pub fn is_pseudo_fs_path(path: &Path) -> bool {
    let mut components = path.components();
    if components.next() != Some(Component::RootDir) {
        return false;
    }
    match components.next() {
        Some(component) => matches!(
            component.as_os_str().to_str(),
            Some("proc") | Some("sys") | Some("dev")
        ),
        None => false,
    }
}

/// Sector-multiple validation for direct IO (D2). Misalignment is a caller
/// bug: an error is returned on every build; debug builds outside tests
/// additionally panic so it cannot slip through unnoticed.
fn validate_direct_op(
    context: &str,
    offset: u64,
    len: usize,
    buf_addr: usize,
    sector: usize,
) -> Result<(), SgError> {
    let aligned = sector.is_power_of_two()
        && offset.is_multiple_of(sector as u64)
        && len.is_multiple_of(sector)
        && buf_addr.is_multiple_of(sector);
    if !aligned {
        if cfg!(all(debug_assertions, not(test))) {
            panic!(
                "{context}: misaligned direct IO (offset={offset}, len={len}, buf=0x{buf_addr:x}, sector={sector})"
            );
        }
        return Err(SgError::InvalidArgs(format!(
            "{context}: direct IO requires a sector-aligned offset, length and buffer (offset={offset}, len={len}, sector={sector})"
        )));
    }
    Ok(())
}

/// Maps an open failure to the backend error semantics: `EBUSY` is the
/// closest Linux analog of a sharing violation ([`SgError::Locked`] — Linux
/// has no mandatory sharing violations); everything else is a plain error.
fn open_error(context: &str, path: &Path, err: std::io::Error) -> SgError {
    match err.raw_os_error() {
        Some(libc::EBUSY) => SgError::Locked,
        _ => SgError::Other(format!("{context}({}): {err}", path.display())),
    }
}

/// Best-effort `close(2)`, installed as the [`DirectFile`]/[`TailFile`]
/// closer (shared with raw.rs).
pub(crate) fn close_raw_fd(handle: RawFileHandle) -> bool {
    if handle.is_null() {
        return true;
    }
    // SAFETY: the fd comes from open(2); close(2) has no memory-safety
    // preconditions.
    let rc = unsafe { libc::close(handle.0 as i32) };
    rc == 0
}

/// Positional cache-bypassing read (D2): fills `buf` (sector-aligned
/// address, sector-multiple length) at the sector-aligned `offset` straight
/// from the device via `pread64`. Returns the number of bytes read; the only
/// short read is at EOF (REFRESH.md §4), where a read at exactly the end
/// signals zero bytes.
pub fn direct_read(
    handle: &RawFileHandle,
    offset: u64,
    buf: &mut [u8],
    align: usize,
) -> Result<usize, SgError> {
    validate_direct_op(
        "direct_read",
        offset,
        buf.len(),
        buf.as_ptr() as usize,
        align,
    )?;
    let fd = handle.0 as i32;
    let n = unsafe {
        libc::pread64(
            fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            offset as libc::off64_t,
        )
    };
    if n < 0 {
        return Err(SgError::Other(format!(
            "direct_read at offset {offset}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(n as usize)
}

/// Positional cache-bypassing write (D2): writes all of `buf` (a
/// sector-aligned buffer, sector-multiple length) at the sector-aligned
/// `offset` via `pwrite64`. The file was opened read/write through
/// [`LinuxFileExt::open_direct`]; the file size never changes (same offsets,
/// same lengths — D1). Partial writes are an error.
pub fn direct_write(
    handle: &RawFileHandle,
    offset: u64,
    buf: &[u8],
    align: usize,
) -> Result<(), SgError> {
    validate_direct_op(
        "direct_write",
        offset,
        buf.len(),
        buf.as_ptr() as usize,
        align,
    )?;
    let fd = handle.0 as i32;
    let n = unsafe { libc::pwrite64(fd, buf.as_ptr().cast(), buf.len(), offset as libc::off64_t) };
    if n < 0 {
        return Err(SgError::Other(format!(
            "direct_write at offset {offset}: {}",
            std::io::Error::last_os_error()
        )));
    }
    if n as usize != buf.len() {
        return Err(SgError::Other(format!(
            "direct_write at offset {offset}: short write ({n} of {} bytes)",
            buf.len()
        )));
    }
    Ok(())
}

/// One positional tail write through the [`TailFile`] handle (REFRESH.md
/// §4): page-cached but `O_SYNC` (write-through), no alignment
/// requirements. Returns the number of bytes actually written;
/// [`TailFile::write_all_at`] loops over partial transfers.
fn tail_write_chunk(handle: RawFileHandle, offset: u64, buf: &[u8]) -> Result<usize, SgError> {
    let n = unsafe {
        libc::pwrite64(
            handle.0 as i32,
            buf.as_ptr().cast(),
            buf.len(),
            offset as libc::off64_t,
        )
    };
    if n < 0 {
        return Err(SgError::Other(format!(
            "tail write at offset {offset}: {}",
            std::io::Error::last_os_error()
        )));
    }
    Ok(n as usize)
}

/// `fsync(2)` through a [`TailFile`] handle: pushes the buffered tail data
/// plus metadata to the medium (REFRESH.md §4).
fn tail_flush(handle: RawFileHandle) -> Result<(), SgError> {
    if unsafe { libc::fsync(handle.0 as i32) } == 0 {
        Ok(())
    } else {
        Err(SgError::Other(format!(
            "tail flush: {}",
            std::io::Error::last_os_error()
        )))
    }
}

/// Unix nanoseconds from a `statx_timestamp`-shaped pair (negative seconds
/// carry positive nanoseconds, the kernel's normalization).
fn timespec_nanos(secs: i64, nanos: u32) -> i128 {
    secs as i128 * NANOS_PER_SEC + nanos as i128
}

/// Unix nanoseconds → [`std::time::SystemTime`] (for `File::set_times`).
/// Pre-epoch times subtract from the epoch (checked arithmetic; an
/// out-of-range input is an error, which real filesystem times never are).
fn system_time_from_unix_nanos(nanos: i128) -> std::time::SystemTime {
    use std::time::{Duration, UNIX_EPOCH};
    let epoch = UNIX_EPOCH;
    if nanos >= 0 {
        epoch
            .checked_add(Duration::from_nanos(nanos as u64))
            .expect("timestamp within SystemTime range")
    } else {
        epoch
            .checked_sub(Duration::from_nanos((-nanos) as u64))
            .expect("timestamp within SystemTime range")
    }
}

/// One timestamp quadruple + mode from `statx(fd, "", AT_EMPTY_PATH)`.
/// `created` is 0 when the filesystem does not provide a birth time (the
/// `STATX_BTIME` mask bit unset — documented best-effort).
fn statx_times(fd: i32) -> Result<BasicInfo, SgError> {
    let mut stat: libc::statx = unsafe { std::mem::zeroed() };
    let empty = CString::new("").expect("empty CString is valid");
    let rc = unsafe {
        libc::statx(
            fd,
            empty.as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_BASIC_STATS | libc::STATX_BTIME,
            &mut stat,
        )
    };
    if rc != 0 {
        return Err(SgError::Other(format!(
            "snapshot_basic: {}",
            std::io::Error::last_os_error()
        )));
    }
    let has_btime = stat.stx_mask & libc::STATX_BTIME != 0;
    let created = if has_btime {
        timespec_nanos(stat.stx_btime.tv_sec, stat.stx_btime.tv_nsec)
    } else {
        0
    };
    Ok(BasicInfo {
        created,
        accessed: timespec_nanos(stat.stx_atime.tv_sec, stat.stx_atime.tv_nsec),
        modified: timespec_nanos(stat.stx_mtime.tv_sec, stat.stx_mtime.tv_nsec),
        changed: timespec_nanos(stat.stx_ctime.tv_sec, stat.stx_ctime.tv_nsec),
        attrs: attrs_from_unix(stat.stx_mode as u32, ""),
    })
}

/// Linux [`FileExtMeta`] implementation (step 16). Stateless — any number
/// of workers may share one value.
#[derive(Debug, Clone, Copy, Default)]
pub struct LinuxFileExt;

impl LinuxFileExt {
    /// Opens a file with the given direct-IO flag set (O_DIRECT or 0 for the
    /// tail handle), read + (optionally) write, close-on-exec. Returns the
    /// raw fd.
    fn open_fd(&self, path: &Path, write: bool, extra_flags: i32) -> Result<i32, SgError> {
        let mut options = std::fs::OpenOptions::new();
        options
            .read(true)
            .write(write)
            .custom_flags(libc::O_CLOEXEC | extra_flags);
        let file = options
            .open(path)
            .map_err(|err| open_error("open_direct", path, err))?;
        Ok(file.into_raw_fd())
    }
}

impl FileExtMeta for LinuxFileExt {
    /// Snapshot of the four timestamps + attributes (D3, REFRESH.md §5).
    /// Via `statx` on the open fd: birth time when the filesystem supports
    /// it (ext4/xfs do), otherwise `created` = 0 (documented unknown).
    fn snapshot_basic(&self, h: &RawFileHandle) -> Result<BasicInfo, SgError> {
        statx_times(h.0 as i32)
    }

    /// Restores atime + mtime through the same handle with `futimens`
    /// (D3), before the final flush, so the metadata reaches the medium
    /// with it.
    ///
    /// **The change time (ctime) is NOT restored — it cannot be.** No
    /// userspace interface sets ctime; it is kernel-maintained inode
    /// metadata and the `futimens` call itself bumps it. `BasicInfo.changed`
    /// is snapshotted for reporting, but after a refresh pass it reads
    /// "metadata changed recently" instead of the original value — the
    /// documented Linux limitation of D3 (DECISIONS.md D3,
    /// "Ограничения"). Attributes need no restore on Linux either: an
    /// in-place rewrite cannot change the mode, and `chmod` would bump
    /// ctime for nothing.
    ///
    /// The restore goes through std's `File::set_times` — the `futimens(2)`
    /// wrapper on Linux — on a borrow of the same fd, keeping the D3
    /// contract (restore through the snapshot handle, before the final
    /// flush) without any fd-ownership games.
    fn restore_basic(&self, h: &RawFileHandle, b: &BasicInfo) -> Result<(), SgError> {
        use std::fs::FileTimes;
        let file = std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(h.0 as i32) });
        let times = FileTimes::new()
            .set_accessed(system_time_from_unix_nanos(b.accessed))
            .set_modified(system_time_from_unix_nanos(b.modified));
        file.set_times(times)
            .map_err(|err| SgError::Other(format!("restore_basic: {err}")))
    }

    fn classify_entry(&self, attrs: u32, reparse_tag: Option<u32>) -> Option<SkipReason> {
        classify_attributes(attrs, reparse_tag)
    }

    fn reparse_target(&self, path: &Path) -> SymlinkCheck {
        // `readlink` reads the link's own bytes without following it; the
        // target's existence is deliberately not checked (a dangling link
        // is a valid link — owner request of 2026-12-04).
        match std::fs::read_link(path) {
            Ok(target) => SymlinkCheck::Target(target.to_string_lossy().into_owned()),
            Err(err) => SymlinkCheck::Invalid(format!("readlink failed: {err}")),
        }
    }

    /// Raw enumeration-level metadata (D4, pre-open): `lstat` — never
    /// opens the file for reading. Symlinks carry the symlink reparse tag;
    /// `/proc`, `/sys`, `/dev` entries carry the synthetic pseudo-filesystem
    /// bit ([`ATTR_LINUX_PSEUDO_FS`]); regular files whose allocated blocks
    /// are smaller than their size carry the sparse bit. The skip decision
    /// itself stays in [`FileExtMeta::classify_entry`].
    fn entry_attrs(&self, path: &Path) -> Result<(u32, Option<u32>), SgError> {
        let meta = std::fs::symlink_metadata(path)
            .map_err(|err| SgError::Other(format!("entry_attrs({}): {err}", path.display())))?;
        let name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mode = meta.permissions().mode();
        let mut attrs = attrs_from_unix(mode, &name);
        if is_pseudo_fs_path(path) {
            attrs |= ATTR_LINUX_PSEUDO_FS;
        }
        // Sparse heuristic (D4): allocated blocks smaller than the file
        // size. Applied to regular files of at least one block only, so
        // ext4 inline-data files (blocks == 0, size < block) are not
        // misreported.
        if meta.is_file() {
            let size = meta.size();
            let allocated = meta.blocks() as u64 * 512;
            if size >= 4096 && allocated < size {
                attrs |= FILE_ATTRIBUTE_SPARSE_FILE;
            }
        }
        let is_symlink = mode & libc::S_IFMT == libc::S_IFLNK;
        if is_symlink {
            // The Win32 attribute view of a symlink: the reparse bit plus
            // the tag the classifier reads.
            attrs |= FILE_ATTRIBUTE_REPARSE_POINT;
        }
        let reparse_tag = is_symlink.then_some(IO_REPARSE_TAG_SYMLINK);
        Ok((attrs, reparse_tag))
    }

    /// Opens a file for direct IO (`O_DIRECT`, read/write on the write
    /// handle — the refresh pipeline re-reads the tail through it) with the
    /// sector-alignment contract of [`DirectFile`] (D2). `EBUSY` yields
    /// [`SgError::Locked`].
    fn open_direct(&self, path: &Path, write: bool) -> Result<DirectFile, SgError> {
        let fd = self.open_fd(path, write, libc::O_DIRECT)?;
        Ok(DirectFile::new(
            RawFileHandle(fd as i64),
            write,
            close_raw_fd,
        ))
    }

    fn direct_read(
        &self,
        file: &DirectFile,
        offset: u64,
        buf: &mut AlignedBuf,
    ) -> Result<usize, SgError> {
        let align = buf.align();
        direct_read(&file.handle(), offset, buf, align)
    }

    fn direct_write(
        &self,
        file: &DirectFile,
        offset: u64,
        buf: &AlignedBuf,
    ) -> Result<(), SgError> {
        let align = buf.align();
        direct_write(&file.handle(), offset, buf, align)
    }

    /// `fsync(2)` through the direct handle: data + metadata to the medium.
    fn flush_direct(&self, file: &DirectFile) -> Result<(), SgError> {
        if unsafe { libc::fsync(file.handle().0 as i32) } == 0 {
            Ok(())
        } else {
            Err(SgError::Other(format!(
                "flush_direct: {}",
                std::io::Error::last_os_error()
            )))
        }
    }

    /// Opens the refresh tail handle (REFRESH.md §4): page-cached (no
    /// `O_DIRECT` — the sub-sector tail cannot satisfy the alignment
    /// contract) but write-through (`O_SYNC`), write-only. `EBUSY` yields
    /// [`SgError::Locked`].
    fn open_tail_write(&self, path: &Path) -> Result<TailFile, SgError> {
        let fd = self.open_fd(path, true, libc::O_SYNC)?;
        Ok(TailFile::new(
            RawFileHandle(fd as i64),
            Box::new(tail_write_chunk),
            Box::new(tail_flush),
            close_raw_fd,
        ))
    }

    /// Volume block size in bytes via `statvfs(root).f_frsize` — the
    /// fundamental filesystem block size (512/4096/...). The safe
    /// alignment unit for direct IO on that volume.
    fn volume_sector_size(&self, volume_root: &Path) -> Result<u32, SgError> {
        let path = CString::new(volume_root.as_os_str().as_bytes()).map_err(|err| {
            SgError::Other(format!(
                "volume_sector_size({}): bad path ({err})",
                volume_root.display()
            ))
        })?;
        let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
        let rc = unsafe { libc::statvfs(path.as_ptr(), &mut vfs) };
        if rc != 0 {
            return Err(SgError::Other(format!(
                "volume_sector_size({}): {}",
                volume_root.display(),
                std::io::Error::last_os_error()
            )));
        }
        let block = vfs.f_frsize as u32;
        if !block.is_power_of_two() || block < 512 {
            return Err(SgError::Other(format!(
                "volume_sector_size({}): unusable block size {block}",
                volume_root.display()
            )));
        }
        Ok(block)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    // ---- pure tests (always run) --------------------------------------

    #[test]
    fn classify_linux_d4_table() {
        let none = |attrs| classify_attributes(attrs, None);

        // Plain files never skip: normal, readonly, hidden (root-only rule
        // belongs to the scanner), directories.
        assert_eq!(none(0), None);
        assert_eq!(none(FILE_ATTRIBUTE_READONLY), None);
        assert_eq!(none(FILE_ATTRIBUTE_HIDDEN), None);
        assert_eq!(none(FILE_ATTRIBUTE_DIRECTORY), None);

        // The pseudo-filesystem bit → system path (D4 analog for /proc,
        // /sys, /dev).
        assert_eq!(none(ATTR_LINUX_PSEUDO_FS), Some(SkipReason::SystemPath));
        assert_eq!(
            none(ATTR_LINUX_PSEUDO_FS | FILE_ATTRIBUTE_HIDDEN),
            Some(SkipReason::SystemPath)
        );

        // Sparse files skip (a rewrite would allocate the holes).
        assert_eq!(none(FILE_ATTRIBUTE_SPARSE_FILE), Some(SkipReason::Sparse));
        assert_eq!(
            none(FILE_ATTRIBUTE_SPARSE_FILE | FILE_ATTRIBUTE_HIDDEN),
            Some(SkipReason::Sparse)
        );

        // Symlinks decide first via the reparse tag (priority order):
        // even a pseudo-fs entry with a link tag reports the reparse.
        assert_eq!(
            classify_attributes(
                ATTR_LINUX_PSEUDO_FS | FILE_ATTRIBUTE_REPARSE_POINT,
                Some(IO_REPARSE_TAG_SYMLINK)
            ),
            Some(SkipReason::Reparse {
                tag: IO_REPARSE_TAG_SYMLINK
            })
        );
    }

    /// The symlink integrity check (owner request of 2026-12-04): readlink
    /// yields the stored target even when the target does not exist — a
    /// dangling link is a VALID link; only the link's own readability is
    /// the finding. Works on any filesystem (symlinks need no O_DIRECT).
    #[test]
    fn reparse_target_reads_dangling_links_as_valid() {
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("link.lnk");
        std::os::unix::fs::symlink("data/target.bin", &link).expect("create symlink");

        // The target does not exist — the link is still valid.
        assert_eq!(
            LinuxFileExt.reparse_target(&link),
            SymlinkCheck::Target("data/target.bin".to_owned())
        );

        // A plain file is not a reparse point at all — the scanner never
        // routes it here, but readlink failing on it maps to Invalid.
        let plain = dir.path().join("plain.dat");
        std::fs::write(&plain, b"x").expect("write");
        assert!(matches!(
            LinuxFileExt.reparse_target(&plain),
            SymlinkCheck::Invalid(_)
        ));
    }

    #[test]
    fn unix_mode_maps_to_win32_style_attrs() {
        // Regular file, owner-writable.
        assert_eq!(attrs_from_unix(libc::S_IFREG | 0o644, "data.bin"), 0);
        // No owner write bit → readonly.
        assert_eq!(
            attrs_from_unix(libc::S_IFREG | 0o444, "locked.bin"),
            FILE_ATTRIBUTE_READONLY
        );
        // Dotfile → hidden.
        assert_eq!(
            attrs_from_unix(libc::S_IFREG | 0o644, ".config"),
            FILE_ATTRIBUTE_HIDDEN
        );
        // Directory bit.
        assert_eq!(
            attrs_from_unix(libc::S_IFDIR | 0o755, "archive"),
            FILE_ATTRIBUTE_DIRECTORY
        );
    }

    #[test]
    fn pseudo_fs_detection_is_component_exact() {
        assert!(is_pseudo_fs_path(Path::new("/proc")));
        assert!(is_pseudo_fs_path(Path::new("/proc/self")));
        assert!(is_pseudo_fs_path(Path::new("/sys/block/sda")));
        assert!(is_pseudo_fs_path(Path::new("/dev/sda")));
        // Component boundaries hold.
        assert!(!is_pseudo_fs_path(Path::new("/procfoo")));
        assert!(!is_pseudo_fs_path(Path::new("/srv/sys")));
        assert!(!is_pseudo_fs_path(Path::new("/home/user/dev")));
        assert!(!is_pseudo_fs_path(Path::new("relative/proc")));
        assert!(!is_pseudo_fs_path(Path::new("/home")));
    }

    #[test]
    fn direct_ops_reject_misalignment_with_errors() {
        // Guard the validation itself (the debug panic branch is compiled
        // out under cfg(test), so violations return errors here).
        assert!(validate_direct_op("t", 0, 512, 4096, 512).is_ok());
        assert!(validate_direct_op("t", 511, 512, 4096, 512).is_err()); // offset
        assert!(validate_direct_op("t", 0, 510, 4096, 512).is_err()); // length
        assert!(validate_direct_op("t", 0, 512, 4100, 512).is_err()); // buffer
        assert!(validate_direct_op("t", 0, 512, 4096, 0).is_err()); // bad sector
    }

    #[test]
    fn time_conversions_roundtrip_and_handle_the_epoch() {
        // Whole seconds.
        assert_eq!(timespec_nanos(1_767_225_600, 0), 1_767_225_600_000_000_000);
        // Nanosecond part.
        assert_eq!(timespec_nanos(10, 123), 10_000_000_123);
        // Pre-epoch: kernel normalizes negative seconds to positive nanos.
        assert_eq!(timespec_nanos(-1, 999_999_999), -1);
        assert_eq!(timespec_nanos(0, 1), 1);

        // system_time_from_unix_nanos is exact in both directions (the D3
        // restore path): back through duration_since(UNIX_EPOCH).
        let to_nanos = |t: std::time::SystemTime| match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(delta) => delta.as_nanos() as i128,
            Err(err) => -(err.duration().as_nanos() as i128),
        };
        for nanos in [
            0i128,
            1,
            999_999_999,
            1_000_000_000,
            -1,
            -1_000_000_001,
            1_767_225_600_000_000_123,
            -3_600_000_000_123,
        ] {
            assert_eq!(
                to_nanos(system_time_from_unix_nanos(nanos)),
                nanos,
                "roundtrip {nanos}"
            );
        }
    }

    // ---- real_fs tests (Linux, non-tmpfs tempdir only; run with
    //      `cargo test --workspace -- --ignored`; TESTING.md §2) -----------

    /// A temp directory on a REAL filesystem (O_DIRECT is not guaranteed on
    /// tmpfs/devtmpfs — TESTING.md and the step-16 gate): $HOME first
    /// (WSL2: ext4), then /tmp. `None` when the location turned out to be
    /// tmpfs — the caller skips the test.
    fn real_fs_tempdir() -> Option<tempfile::TempDir> {
        let base = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        let dir = tempfile::tempdir_in(base).ok()?;
        if is_tmpfs(dir.path()) {
            return None;
        }
        Some(dir)
    }

    /// True when `path` lives on tmpfs (kernel magic 0x01021994).
    fn is_tmpfs(path: &Path) -> bool {
        let c = CString::new(path.as_os_str().as_bytes()).expect("path without NUL");
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut stat) } != 0 {
            return false; // cannot tell → assume real FS
        }
        stat.f_type == libc::TMPFS_MAGIC
    }

    /// Sector/block size of the filesystem hosting the temp dir.
    fn sector_of(dir: &tempfile::TempDir) -> u32 {
        LinuxFileExt
            .volume_sector_size(dir.path())
            .expect("volume block size")
    }

    /// Fills a buffer with a recognizable pattern.
    fn pattern_buf(len: usize, align: usize) -> AlignedBuf {
        let mut buf = AlignedBuf::new(len, align).expect("alloc");
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        buf
    }

    #[test]
    #[ignore = "real_fs"]
    fn volume_sector_size_is_sane_on_real_volume() {
        let Some(dir) = real_fs_tempdir() else {
            eprintln!("skipped: temp location is tmpfs (no O_DIRECT guarantee)");
            return;
        };
        let sector = sector_of(&dir);
        assert!(sector.is_power_of_two());
        assert!((512..=65536).contains(&sector));
    }

    #[test]
    #[ignore = "real_fs"]
    fn direct_read_returns_file_bytes_at_sector_boundaries() {
        let Some(dir) = real_fs_tempdir() else {
            eprintln!("skipped: temp location is tmpfs (no O_DIRECT guarantee)");
            return;
        };
        let sector = sector_of(&dir) as usize;
        let content: Vec<u8> = (0..2 * sector).map(|i| (i % 253) as u8).collect();
        let path = dir.path().join("direct.bin");
        std::fs::write(&path, &content).expect("write fixture");

        let mut file = LinuxFileExt.open_direct(&path, false).expect("open");
        assert!(!file.write());
        let mut buf = AlignedBuf::new(sector, sector).expect("alloc");

        // First and second sector.
        let n = direct_read(&file.handle(), 0, &mut buf, sector).expect("read 0");
        assert_eq!(n, sector);
        assert_eq!(&buf[..n], &content[..sector]);
        let n = direct_read(&file.handle(), sector as u64, &mut buf, sector).expect("read 1");
        assert_eq!(n, sector);
        assert_eq!(&buf[..n], &content[sector..]);

        // EOF: aligned offset at the end reads nothing.
        let mut big = AlignedBuf::new(2 * sector, sector).expect("alloc");
        let n = direct_read(&file.handle(), 2 * sector as u64, &mut big, sector).expect("read eof");
        assert_eq!(n, 0);

        file.close().expect("close");
        assert!(file.is_closed());
    }

    #[test]
    #[ignore = "real_fs"]
    fn direct_read_is_short_at_eof_for_unaligned_size() {
        let Some(dir) = real_fs_tempdir() else {
            eprintln!("skipped: temp location is tmpfs (no O_DIRECT guarantee)");
            return;
        };
        let sector = sector_of(&dir) as usize;
        // Exactly one sector plus one byte (REFRESH.md §4 tail shape).
        let content: Vec<u8> = (0..sector + 1).map(|i| (i % 249) as u8).collect();
        let path = dir.path().join("tail.bin");
        std::fs::write(&path, &content).expect("write fixture");

        let file = LinuxFileExt.open_direct(&path, false).expect("open");
        let mut buf = AlignedBuf::new(2 * sector, sector).expect("alloc");

        // A whole-buffer read at 0 returns the actual file length (short).
        let n = direct_read(&file.handle(), 0, &mut buf, sector).expect("read");
        assert_eq!(n, sector + 1);
        assert_eq!(&buf[..n], &content[..]);

        // The sector-aligned tail read returns the single remaining byte.
        let mut tail = AlignedBuf::new(sector, sector).expect("alloc");
        let n = direct_read(&file.handle(), sector as u64, &mut tail, sector).expect("tail");
        assert_eq!(n, 1);
        assert_eq!(tail[0], content[sector]);
    }

    #[test]
    #[ignore = "real_fs"]
    fn direct_write_lands_bytes_on_disk() {
        let Some(dir) = real_fs_tempdir() else {
            eprintln!("skipped: temp location is tmpfs (no O_DIRECT guarantee)");
            return;
        };
        let sector = sector_of(&dir) as usize;
        let path = dir.path().join("write.bin");
        // Created empty and never buffered-read before the direct write, so
        // no stale cache view can serve the plain std::fs check below.
        std::fs::File::create(&path).expect("create");

        let mut file = LinuxFileExt.open_direct(&path, true).expect("open write");
        assert!(file.write());
        let first = pattern_buf(sector, sector);
        let mut second = AlignedBuf::new(sector, sector).expect("alloc");
        for (i, byte) in second.iter_mut().enumerate() {
            *byte = (i % 249) as u8;
        }
        direct_write(&file.handle(), 0, &first, sector).expect("write 0");
        direct_write(&file.handle(), sector as u64, &second, sector).expect("write 1");
        file.close().expect("close");

        // Plain buffered read must see exactly the written bytes, in place.
        let on_disk = std::fs::read(&path).expect("std read");
        assert_eq!(on_disk.len(), 2 * sector);
        assert_eq!(&on_disk[..sector], &*first);
        assert_eq!(&on_disk[sector..], &*second);
    }

    /// D3 roundtrip: atime/mtime (and birth time) survive a rewrite
    /// pass exactly; **ctime does not** — `futimens` cannot set it, the
    /// documented Linux limitation (see the module docs and
    /// [`LinuxFileExt::restore_basic`]).
    #[test]
    #[ignore = "real_fs"]
    fn snapshot_restore_roundtrips_times_except_ctime() {
        let Some(dir) = real_fs_tempdir() else {
            eprintln!("skipped: temp location is tmpfs (no O_DIRECT guarantee)");
            return;
        };
        let sector = sector_of(&dir) as usize;
        let content: Vec<u8> = (0..2 * sector).map(|i| (i % 241) as u8).collect();
        let path = dir.path().join("meta.bin");
        std::fs::write(&path, &content).expect("write fixture");
        let ext = LinuxFileExt;

        let mut file = ext.open_direct(&path, true).expect("open write");
        let before = ext.snapshot_basic(&file.handle()).expect("snapshot");

        // A write bumps mtime/atime/ctime (the D3 rationale).
        let chunk = pattern_buf(sector, sector);
        direct_write(&file.handle(), 0, &chunk, sector).expect("write");
        let after_write = ext.snapshot_basic(&file.handle()).expect("snapshot 2");
        assert_ne!(after_write.modified, before.modified, "write bumped mtime");

        ext.restore_basic(&file.handle(), &before).expect("restore");
        let after = ext.snapshot_basic(&file.handle()).expect("snapshot 3");
        // Restored exactly (nanosecond contract): access + write times.
        assert_eq!(after.accessed, before.accessed, "atime restored");
        assert_eq!(after.modified, before.modified, "mtime restored");
        // Birth time is immutable — it never moved.
        assert_eq!(after.created, before.created, "btime untouched");
        // ctime is NOT restorable: it moved forward (futimens itself bumps
        // it) — the documented limitation.
        assert!(
            after.changed > before.changed,
            "ctime must read as changed (cannot be restored)"
        );
        // std::fs agrees with the restored mtime.
        let mtime = std::fs::metadata(&path)
            .expect("meta")
            .modified()
            .expect("mtime")
            .duration_since(std::time::UNIX_EPOCH)
            .expect("post-epoch")
            .as_nanos() as i128;
        assert_eq!(mtime, before.modified);

        file.close().expect("close");
    }

    #[test]
    #[ignore = "real_fs"]
    fn direct_ops_reject_misalignment_on_real_handles() {
        let Some(dir) = real_fs_tempdir() else {
            eprintln!("skipped: temp location is tmpfs (no O_DIRECT guarantee)");
            return;
        };
        let sector = sector_of(&dir) as usize;
        let path = dir.path().join("align.bin");
        std::fs::File::create(&path).expect("create");
        let mut file = LinuxFileExt.open_direct(&path, true).expect("open");
        let mut buf = AlignedBuf::new(sector, sector).expect("alloc");

        // Non-sector-multiple offset → error, no syscall.
        assert!(direct_write(&file.handle(), 1, &buf, sector).is_err());
        assert!(direct_read(&file.handle(), sector as u64 + 1, &mut buf, sector).is_err());
        // Buffer whose length is not a sector multiple → error.
        let odd = AlignedBuf::new(sector + 1, sector).expect("alloc");
        assert!(direct_write(&file.handle(), 0, &odd, sector).is_err());

        // The aligned operation still works after all the rejections.
        direct_write(&file.handle(), 0, &buf, sector).expect("aligned write");
        file.close().expect("close");
    }

    /// The refresh tail pass (REFRESH.md §4) end-to-end on a real FS: a
    /// sub-sector tail written through the `O_SYNC` handle + `fsync` lands
    /// exactly at `offset` without touching the bulk part.
    #[test]
    #[ignore = "real_fs"]
    fn tail_write_flush_lands_the_subsector_tail() {
        let Some(dir) = real_fs_tempdir() else {
            eprintln!("skipped: temp location is tmpfs (no O_DIRECT guarantee)");
            return;
        };
        let sector = sector_of(&dir) as usize;
        let content: Vec<u8> = (0..sector + 7).map(|i| (i % 241) as u8).collect();
        let path = dir.path().join("tail-pass.bin");
        std::fs::write(&path, &content).expect("write fixture");

        let mut tail = LinuxFileExt.open_tail_write(&path).expect("open tail");
        tail.write_all_at(sector as u64, &content[sector..])
            .expect("tail write");
        tail.flush().expect("tail flush");
        tail.close().expect("close");

        let on_disk = std::fs::read(&path).expect("std read");
        assert_eq!(on_disk.len(), content.len());
        assert_eq!(&on_disk[..sector], &content[..sector]);
        assert_eq!(&on_disk[sector..], &content[sector..]);
    }
}
