//! Direct (cache-bypassing) file IO for Windows (ARCHITECTURE.md,
//! sg-win/fileio.rs; DECISIONS.md D2, D3, D4).
//!
//! - [`WindowsFileExt::open_direct`] opens files with
//!   `FILE_FLAG_NO_BUFFERING` (plus `FILE_FLAG_WRITE_THROUGH` for writes) so
//!   verify/refresh traffic skips the system cache (D2): the cache could
//!   merge repeated writes of identical data or serve verify straight from
//!   RAM. A sharing violation (`ERROR_SHARING_VIOLATION`) maps to
//!   [`SgError::Locked`] — a per-file skip category, not a process failure
//!   (D4).
//! - NO_BUFFERING requires every offset, length and buffer address to be a
//!   multiple of the volume sector size (512/4096 B). [`AlignedBuffer`]
//!   provides the aligned memory, [`direct_read`]/[`direct_write`] validate
//!   the operation and reject misalignment with an error (debug builds
//!   outside tests additionally panic). The degraded no-direct-io fallback
//!   (D2) belongs to the refresh engine (step 11), not here.
//! - [`WindowsFileExt::snapshot_basic`]/[`restore_basic`] preserve all four
//!   timestamps plus the attributes around a rewrite pass (D3, REFRESH.md
//!   §5): snapshot right after opening, restore through the same handle in
//!   one call before the final `FlushFileBuffers`.
//! - The refresh tail pass (REFRESH.md §4) uses a second, deliberately
//!   buffered handle: [`WindowsFileExt::open_tail_write`] opens it with
//!   `FILE_FLAG_WRITE_THROUGH` only (no `NO_BUFFERING`, so the sub-sector
//!   tail needs no alignment), [`TailFile::write_all_at`] performs positional
//!   `WriteFile`s and [`TailFile::flush`] runs `FlushFileBuffers`.
//! - [`WindowsFileExt::classify_entry`] maps enumeration attributes + the
//!   reparse tag to the D4 skip table before any file is opened.
//!
//! All reads and writes are positional (`OVERLAPPED` offsets on synchronous
//! handles), so nothing else in the process moves the file pointer.

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::ffi::c_void;
use std::ops::{Deref, DerefMut};
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr::NonNull;
use std::slice;

use windows::core::{HRESULT, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_HANDLE_EOF, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FileBasicInfo, FindClose, FindExInfoBasic, FindExSearchNameMatch,
    FindFirstFileExW, FlushFileBuffers, GetDiskFreeSpaceW, GetFileInformationByHandleEx, ReadFile,
    SetFileAttributesW, SetFileInformationByHandle, WriteFile, FILE_ATTRIBUTE_HIDDEN,
    FILE_BASIC_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_NO_BUFFERING,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_DELETE, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FIND_FIRST_EX_LARGE_FETCH, OPEN_EXISTING, WIN32_FIND_DATAW,
};
use windows::Win32::System::Ioctl::FSCTL_GET_REPARSE_POINT;
use windows::Win32::System::IO::{DeviceIoControl, OVERLAPPED};

use sg_core::error::SgError;
use sg_core::traits::{
    AlignedBuf, BasicInfo, DirectFile, FileExtMeta, RawFileHandle, SkipReason, SymlinkCheck,
    TailFile,
};

/// 100 ns ticks between the Windows (1601-01-01 UTC) and Unix (1970-01-01
/// UTC) epochs, expressed in nanoseconds.
const WINDOWS_EPOCH_DELTA_NANOS: i128 = 11_644_473_600_000_000_000;

/// FILETIME (100 ns ticks since 1601) to Unix nanoseconds. Exact: one tick
/// is 100 ns, so the conversion multiplies by 100.
pub fn filetime_to_unix_nanos(ticks: i64) -> i128 {
    ticks as i128 * 100 - WINDOWS_EPOCH_DELTA_NANOS
}

/// Unix nanoseconds to FILETIME ticks, rounding down to whole ticks. Real
/// filesystem timestamps are whole ticks, so a snapshot/restore roundtrip is
/// exact. Out-of-range inputs saturate instead of overflowing or wrapping.
pub fn unix_nanos_to_filetime_ticks(nanos: i128) -> i64 {
    let ticks = nanos
        .saturating_add(WINDOWS_EPOCH_DELTA_NANOS)
        .div_euclid(100);
    ticks.clamp(i64::MIN as i128, i64::MAX as i128) as i64
}

// Attribute bits and reparse tags from DECISIONS.md D4. Local constants keep
// `classify_entry` a pure function without windows types; the values are the
// documented Win32 FILE_ATTRIBUTE_* codes.
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x0000_0200;
const FILE_ATTRIBUTE_ENCRYPTED: u32 = 0x0000_4000;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
/// High-nibble mask selecting Microsoft "cloud" reparse tags
/// (`0x90000001`..`0x9000000F` — OneDrive placeholders and friends).
const REPARSE_TAG_CLOUD_MASK: u32 = 0xF000_0000;
const REPARSE_TAG_CLOUD_PREFIX: u32 = 0x9000_0000;

/// Pure D4 classification: enumeration attributes + the reparse tag (the
/// `dwReserved0` value, present only when `FILE_ATTRIBUTE_REPARSE_POINT`
/// is set) to the pre-open skip decision.
///
/// Size of the `FSCTL_GET_REPARSE_POINT` output buffer — the documented
/// maximum `REPARSE_DATA_BUFFER` size (MAXIMUM_REPARSE_DATA_BUFFER_SIZE).
const REPARSE_BUFFER_LEN: usize = 16 * 1024;

/// `IO_REPARSE_TAG_MOUNT_POINT` (junction).
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
/// `IO_REPARSE_TAG_SYMLINK`.
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// Parses an `FSCTL_GET_REPARSE_POINT` buffer (the raw `REPARSE_DATA_BUFFER`
/// the system returned for one link) into a [`SymlinkCheck`]. Layouts (MSDN
/// REPARSE_DATA_BUFFER): header `{ tag: u32, data_len: u16, reserved: u16 }`,
/// then for a mount point `{ subst_off: u16, subst_len: u16, print_off: u16,
/// print_len: u16, PathBuffer }` (PathBuffer at byte 16) and for a symlink
/// the same pair plus a `flags: u32` (PathBuffer at byte 20). The name
/// offsets are relative to PathBuffer. The print name (user form) wins; the
/// substitute name is stripped of its `\??\` device prefix (`\??\UNC\`
/// becomes `\\server\share`). Pure — unit tests drive it with hand-built
/// buffers, no handle required.
pub fn parse_reparse_buffer(buf: &[u8]) -> SymlinkCheck {
    if buf.len() < 8 {
        return SymlinkCheck::Invalid("reparse buffer truncated".to_owned());
    }
    let tag = u32::from_le_bytes(buf[0..4].try_into().expect("len checked"));
    let path_base = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => 16usize,
        IO_REPARSE_TAG_SYMLINK => 20usize,
        other => {
            return SymlinkCheck::Invalid(format!("unexpected reparse tag 0x{other:08X}"));
        }
    };
    if buf.len() < path_base {
        return SymlinkCheck::Invalid("reparse buffer truncated".to_owned());
    }
    let subst_off = u16::from_le_bytes(buf[8..10].try_into().expect("len checked")) as usize;
    let subst_len = u16::from_le_bytes(buf[10..12].try_into().expect("len checked")) as usize;
    let print_off = u16::from_le_bytes(buf[12..14].try_into().expect("len checked")) as usize;
    let print_len = u16::from_le_bytes(buf[14..16].try_into().expect("len checked")) as usize;

    let decode = |off: usize, len: usize| -> Option<String> {
        let start = path_base.checked_add(off)?;
        let end = start.checked_add(len)?;
        if end > buf.len() || !len.is_multiple_of(2) {
            return None;
        }
        let wide: Vec<u16> = buf[start..end]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        Some(String::from_utf16_lossy(&wide))
    };

    // The print name is the user-facing path; an empty one (common for
    // junctions created with `mklink /J`) falls back to the substitute name.
    if let Some(print) = decode(print_off, print_len).filter(|name| !name.is_empty()) {
        return SymlinkCheck::Target(print);
    }
    let subst = match decode(subst_off, subst_len) {
        Some(name) if !name.is_empty() => name,
        _ => return SymlinkCheck::Invalid("reparse buffer carries no target".to_owned()),
    };
    if let Some(rest) = subst.strip_prefix(r"\??\UNC\") {
        return SymlinkCheck::Target(format!(r"\\{rest}"));
    }
    match subst.strip_prefix(r"\??\") {
        Some(rest) if !rest.is_empty() => SymlinkCheck::Target(rest.to_owned()),
        _ => SymlinkCheck::Invalid("reparse buffer carries no target".to_owned()),
    }
}

/// Priority order: any reparse tag decides first (a placeholder that also
/// carries RECALL_* bits must not be opened — the reparse reason wins).
/// Cloud-prefixed tags (`0x9xxxxxxx`) map to
/// [`SkipReason::CloudPlaceholder`]; every other tag — junction/mount point
/// `0xA0000003`, symlink `0xA000000C`, and conservative unknowns like dedup
/// — maps to [`SkipReason::Reparse`] (writing through a filter is unsafe).
/// Then, by attribute: RECALL_ON_DATA_ACCESS / RECALL_ON_OPEN →
/// [`SkipReason::CloudPlaceholder`], SPARSE_FILE (0x200) →
/// [`SkipReason::Sparse`], ENCRYPTED (0x4000) → [`SkipReason::Encrypted`].
///
/// `COMPRESSED` (0x800) is deliberately absent: it is **not** a skip reason
/// (D4 — an in-place rewrite keeps NTFS compression). Hidden/System bits
/// alone do not skip here either — the scanner applies name/position rules
/// (step 7), and `Locked`/`ReadOnlyAttr` are decided later (open error /
/// stat), never by this function.
pub fn classify_attributes(attrs: u32, reparse_tag: Option<u32>) -> Option<SkipReason> {
    if let Some(tag) = reparse_tag {
        return Some(
            if tag & REPARSE_TAG_CLOUD_MASK == REPARSE_TAG_CLOUD_PREFIX {
                SkipReason::CloudPlaceholder
            } else {
                SkipReason::Reparse { tag }
            },
        );
    }
    if attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0 {
        return Some(SkipReason::CloudPlaceholder);
    }
    if attrs & FILE_ATTRIBUTE_SPARSE_FILE != 0 {
        return Some(SkipReason::Sparse);
    }
    if attrs & FILE_ATTRIBUTE_ENCRYPTED != 0 {
        return Some(SkipReason::Encrypted);
    }
    None
}

/// Heap memory aligned to a power-of-two boundary (the volume sector size),
/// required for `FILE_FLAG_NO_BUFFERING` IO (D2). Derefs to its whole `[u8]`
/// storage; the capacity is the usable length.
pub struct AlignedBuffer {
    ptr: NonNull<u8>,
    len: usize,
    align: usize,
}

impl AlignedBuffer {
    /// Allocates `len` zeroed bytes aligned to `align` (a non-zero power of
    /// two, typically the volume sector size).
    pub fn new(len: usize, align: usize) -> Result<Self, SgError> {
        if align == 0 || !align.is_power_of_two() {
            return Err(SgError::InvalidArgs(format!(
                "buffer alignment {align} must be a non-zero power of two"
            )));
        }
        if len == 0 {
            return Err(SgError::InvalidArgs(
                "direct buffer length must be non-zero".to_owned(),
            ));
        }
        let layout = Layout::from_size_align(len, align).map_err(|err| {
            SgError::InvalidArgs(format!(
                "bad buffer layout (len={len}, align={align}): {err}"
            ))
        })?;
        // SAFETY: layout has a non-zero size (checked above).
        let raw = unsafe { alloc_zeroed(layout) };
        let Some(ptr) = NonNull::new(raw) else {
            handle_alloc_error(layout);
        };
        debug_assert_eq!(
            ptr.as_ptr() as usize % align,
            0,
            "allocator returned a misaligned buffer"
        );
        Ok(Self { ptr, len, align })
    }

    /// Buffer capacity in bytes (= usable length).
    pub fn len(&self) -> usize {
        self.len
    }

    /// Always false: direct buffers are never empty (see [`Self::new`]).
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The alignment the buffer was allocated with (bytes).
    pub fn align(&self) -> usize {
        self.align
    }
}

impl Deref for AlignedBuffer {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: ptr points at len bytes of a live allocation.
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl DerefMut for AlignedBuffer {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: ptr points at len bytes of a live allocation; unique access.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for AlignedBuffer {
    fn drop(&mut self) {
        // SAFETY: allocated in `new` with the same (size, align).
        unsafe {
            dealloc(
                self.ptr.as_ptr(),
                Layout::from_size_align_unchecked(self.len, self.align),
            )
        }
    }
}

// SAFETY: the buffer exclusively owns its allocation; access happens only
// through &self / &mut self, so Send/Sync add no sharing hazards.
unsafe impl Send for AlignedBuffer {}
unsafe impl Sync for AlignedBuffer {}

impl std::fmt::Debug for AlignedBuffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedBuffer")
            .field("len", &self.len)
            .field("align", &self.align)
            .finish_non_exhaustive()
    }
}

/// Wraps a raw handle id into a Win32 `HANDLE`.
fn as_win32_handle(handle: RawFileHandle) -> HANDLE {
    HANDLE((handle.0 as usize) as *mut c_void)
}

/// Best-effort `CloseHandle`, installed as the [`DirectFile`] closer.
fn close_raw_handle(handle: RawFileHandle) -> bool {
    if handle.is_null() {
        return true;
    }
    unsafe { CloseHandle(as_win32_handle(handle)) }.is_ok()
}

/// Builds the NUL-terminated wide string CreateFileW expects.
fn wide_path(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

/// `GetDiskFreeSpaceW` wants a volume root. For drive-letter paths
/// (`C:\data`) the root `C:\` is extracted; anything else (a UNC share) is
/// passed through with a trailing separator ensured.
fn volume_root_path(volume_root: &Path) -> String {
    let text = volume_root.to_string_lossy();
    let mut chars = text.chars();
    if let (Some(letter), Some(':')) = (chars.next(), chars.next()) {
        return format!("{}:\\", letter.to_ascii_uppercase());
    }
    if text.ends_with('\\') || text.ends_with('/') {
        text.into_owned()
    } else {
        format!("{text}\\")
    }
}

/// Sector-multiple validation for NO_BUFFERING IO (D2). Misalignment is a
/// caller bug: an error is returned on every build; debug builds outside
/// tests additionally panic so it cannot slip through unnoticed.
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

/// Positional OVERLAPPED for a synchronous handle: the call blocks and uses
/// the given file offset (handles here are never opened with
/// `FILE_FLAG_OVERLAPPED`, so no event is needed). Shared with raw.rs
/// (same positional-read style for `\\.\PhysicalDriveN`).
pub(crate) fn positional_overlapped(offset: u64) -> OVERLAPPED {
    let mut overlapped = OVERLAPPED::default();
    // Union field *writes* are safe (only reads are unsafe); the zeroed
    // union's offset pair carries the 64-bit position.
    overlapped.Anonymous.Anonymous.Offset = offset as u32;
    overlapped.Anonymous.Anonymous.OffsetHigh = (offset >> 32) as u32;
    overlapped
}

/// Reads `buf.len()` bytes (a sector multiple) at the sector-aligned
/// `offset` straight from the device, bypassing the system cache (D2).
/// Returns the number of bytes actually read — short reads happen at EOF
/// (REFRESH.md §4).
pub fn direct_read(
    handle: &RawFileHandle,
    offset: u64,
    buf: &mut AlignedBuffer,
) -> Result<usize, SgError> {
    let align = buf.align();
    read_direct_slice(handle, offset, buf, align)
}

/// Core read behind the free function and the
/// [`FileExtMeta::direct_read`](sg_core::traits::FileExtMeta::direct_read)
/// trait impl: a slice of sector-aligned memory plus its alignment.
fn read_direct_slice(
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
    let mut overlapped = positional_overlapped(offset);
    let mut read = 0u32;
    let result = unsafe {
        ReadFile(
            as_win32_handle(*handle),
            Some(buf),
            Some(&mut read),
            Some(&mut overlapped),
        )
    };
    // A synchronous handle signals "read at exactly EOF" as an error with
    // zero bytes — a clean short read, not a failure (REFRESH.md §4).
    if let Err(err) = result {
        if err.code() != HRESULT::from_win32(ERROR_HANDLE_EOF.0) {
            return Err(SgError::Other(format!(
                "direct_read at offset {offset}: {err}"
            )));
        }
        read = 0;
    }
    Ok(read as usize)
}

/// Writes the whole `buf` (a sector multiple) at the sector-aligned `offset`
/// straight to the device (D2). The handle was opened with
/// `FILE_FLAG_WRITE_THROUGH`, so a returned write has reached the medium;
/// the file size never changes (same offsets, same lengths — D1).
pub fn direct_write(
    handle: &RawFileHandle,
    offset: u64,
    buf: &AlignedBuffer,
) -> Result<(), SgError> {
    write_direct_slice(handle, offset, buf, buf.align())
}

/// Core write behind the free function and the
/// [`FileExtMeta::direct_write`](sg_core::traits::FileExtMeta::direct_write)
/// trait impl: a slice of sector-aligned memory plus its alignment.
fn write_direct_slice(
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
    let mut overlapped = positional_overlapped(offset);
    let mut written = 0u32;
    unsafe {
        WriteFile(
            as_win32_handle(*handle),
            Some(buf),
            Some(&mut written),
            Some(&mut overlapped),
        )
    }
    .map_err(|err| SgError::Other(format!("direct_write at offset {offset}: {err}")))?;
    if written as usize != buf.len() {
        return Err(SgError::Other(format!(
            "direct_write at offset {offset}: short write ({written} of {} bytes)",
            buf.len()
        )));
    }
    Ok(())
}

/// One positional tail write through the [`TailFile`] handle (REFRESH.md §4):
/// buffered (no `NO_BUFFERING` — the tail is sub-sector and the OS cache
/// absorbs that), write-through, no alignment requirements. Returns the
/// number of bytes actually written; [`TailFile::write_all_at`] loops over
/// partial transfers.
fn tail_write_chunk(handle: RawFileHandle, offset: u64, buf: &[u8]) -> Result<usize, SgError> {
    let mut overlapped = positional_overlapped(offset);
    let mut written = 0u32;
    unsafe {
        WriteFile(
            as_win32_handle(handle),
            Some(buf),
            Some(&mut written),
            Some(&mut overlapped),
        )
    }
    .map_err(|err| SgError::Other(format!("tail write at offset {offset}: {err}")))?;
    Ok(written as usize)
}

/// `FlushFileBuffers` through a [`TailFile`] handle: pushes the buffered
/// tail data plus metadata to the medium (REFRESH.md §4).
fn tail_flush(handle: RawFileHandle) -> Result<(), SgError> {
    unsafe { FlushFileBuffers(as_win32_handle(handle)) }
        .map_err(|err| SgError::Other(format!("tail flush: {err}")))
}

/// Windows [`FileExtMeta`] implementation (step 6). Stateless — any number
/// of workers may share one value.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowsFileExt;

impl FileExtMeta for WindowsFileExt {
    fn snapshot_basic(&self, h: &RawFileHandle) -> Result<BasicInfo, SgError> {
        let mut basic = FILE_BASIC_INFO::default();
        unsafe {
            GetFileInformationByHandleEx(
                as_win32_handle(*h),
                FileBasicInfo,
                &mut basic as *mut FILE_BASIC_INFO as *mut c_void,
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        }
        .map_err(|err| SgError::Other(format!("snapshot_basic: {err}")))?;
        Ok(BasicInfo {
            created: filetime_to_unix_nanos(basic.CreationTime),
            accessed: filetime_to_unix_nanos(basic.LastAccessTime),
            modified: filetime_to_unix_nanos(basic.LastWriteTime),
            changed: filetime_to_unix_nanos(basic.ChangeTime),
            attrs: basic.FileAttributes,
        })
    }

    fn restore_basic(&self, h: &RawFileHandle, b: &BasicInfo) -> Result<(), SgError> {
        let basic = FILE_BASIC_INFO {
            CreationTime: unix_nanos_to_filetime_ticks(b.created),
            LastAccessTime: unix_nanos_to_filetime_ticks(b.accessed),
            LastWriteTime: unix_nanos_to_filetime_ticks(b.modified),
            ChangeTime: unix_nanos_to_filetime_ticks(b.changed),
            FileAttributes: b.attrs,
        };
        unsafe {
            SetFileInformationByHandle(
                as_win32_handle(*h),
                FileBasicInfo,
                &basic as *const FILE_BASIC_INFO as *const c_void,
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            )
        }
        .map_err(|err| SgError::Other(format!("restore_basic: {err}")))
    }

    fn classify_entry(&self, attrs: u32, reparse_tag: Option<u32>) -> Option<SkipReason> {
        classify_attributes(attrs, reparse_tag)
    }

    fn reparse_target(&self, path: &Path) -> SymlinkCheck {
        // BACKUP_SEMANTICS opens reparse directories too; OPEN_REPARSE_POINT
        // keeps the file system from following the link (without it the
        // handle would point at the TARGET, not the link itself).
        let wide = wide_path(path);
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_READ.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        };
        let handle = match handle {
            Ok(handle) => handle,
            Err(err) => return SymlinkCheck::Invalid(format!("open failed: {err}")),
        };
        let mut buffer = [0u8; REPARSE_BUFFER_LEN];
        let mut returned = 0u32;
        let read = unsafe {
            DeviceIoControl(
                handle,
                FSCTL_GET_REPARSE_POINT,
                None,
                0,
                Some(buffer.as_mut_ptr().cast()),
                buffer.len() as u32,
                Some(&mut returned),
                None,
            )
        };
        let _ = unsafe { CloseHandle(handle) };
        match read {
            Ok(()) => parse_reparse_buffer(&buffer[..returned as usize]),
            Err(err) => SymlinkCheck::Invalid(format!("reparse read failed: {err}")),
        }
    }

    fn entry_attrs(&self, path: &Path) -> Result<(u32, Option<u32>), SgError> {
        // FindFirstFileExW returns the directory-entry view of the path: the
        // cheap D4 pre-open metadata (attributes + `dwReserved0` reparse
        // tag). No data handle is opened — a cloud placeholder would hydrate
        // on open — and the search handle is closed immediately.
        let wide = wide_path(path);
        let mut find_data = WIN32_FIND_DATAW::default();
        let handle = unsafe {
            FindFirstFileExW(
                PCWSTR(wide.as_ptr()),
                FindExInfoBasic,
                &mut find_data as *mut WIN32_FIND_DATAW as *mut c_void,
                FindExSearchNameMatch,
                None,
                FIND_FIRST_EX_LARGE_FETCH,
            )
        }
        .map_err(|err| SgError::Other(format!("entry_attrs({}): {err}", path.display())))?;
        let _ = unsafe { FindClose(handle) };
        let reparse_tag = (find_data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0)
            .then_some(find_data.dwReserved0);
        Ok((find_data.dwFileAttributes, reparse_tag))
    }

    fn open_direct(&self, path: &Path, write: bool) -> Result<DirectFile, SgError> {
        let wide = wide_path(path);
        let mut access = GENERIC_READ.0;
        let mut flags = FILE_FLAG_NO_BUFFERING;
        if write {
            access |= GENERIC_WRITE.0;
            flags |= FILE_FLAG_WRITE_THROUGH;
        }
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                flags,
                None,
            )
        }
        .map_err(|err| {
            if err.code() == HRESULT::from_win32(ERROR_SHARING_VIOLATION.0) {
                SgError::Locked
            } else {
                SgError::Other(format!("open_direct({}): {err}", path.display()))
            }
        })?;
        Ok(DirectFile::new(
            RawFileHandle(handle.0 as i64),
            write,
            close_raw_handle,
        ))
    }

    fn direct_read(
        &self,
        file: &DirectFile,
        offset: u64,
        buf: &mut AlignedBuf,
    ) -> Result<usize, SgError> {
        let align = buf.align();
        read_direct_slice(&file.handle(), offset, buf, align)
    }

    fn direct_write(
        &self,
        file: &DirectFile,
        offset: u64,
        buf: &AlignedBuf,
    ) -> Result<(), SgError> {
        let align = buf.align();
        write_direct_slice(&file.handle(), offset, buf, align)
    }

    fn flush_direct(&self, file: &DirectFile) -> Result<(), SgError> {
        unsafe { FlushFileBuffers(as_win32_handle(file.handle())) }
            .map_err(|err| SgError::Other(format!("flush_direct: {err}")))
    }

    fn open_tail_write(&self, path: &Path) -> Result<TailFile, SgError> {
        // REFRESH.md §4: the tail handle is deliberately buffered (no
        // NO_BUFFERING — the sub-sector tail cannot satisfy the direct-IO
        // alignment contract) but write-through, and shared read/write so
        // the still-open direct handle stays valid.
        let wide = wide_path(path);
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                GENERIC_WRITE.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_WRITE_THROUGH,
                None,
            )
        }
        .map_err(|err| {
            if err.code() == HRESULT::from_win32(ERROR_SHARING_VIOLATION.0) {
                SgError::Locked
            } else {
                SgError::Other(format!("open_tail_write({}): {err}", path.display()))
            }
        })?;
        Ok(TailFile::new(
            RawFileHandle(handle.0 as i64),
            Box::new(tail_write_chunk),
            Box::new(tail_flush),
            close_raw_handle,
        ))
    }

    fn volume_sector_size(&self, volume_root: &Path) -> Result<u32, SgError> {
        let root = volume_root_path(volume_root);
        let mut wide: Vec<u16> = root.encode_utf16().collect();
        wide.push(0);
        let mut sectors_per_cluster = 0u32;
        let mut bytes_per_sector = 0u32;
        let mut free_clusters = 0u32;
        let mut total_clusters = 0u32;
        unsafe {
            GetDiskFreeSpaceW(
                PCWSTR(wide.as_ptr()),
                Some(&mut sectors_per_cluster),
                Some(&mut bytes_per_sector),
                Some(&mut free_clusters),
                Some(&mut total_clusters),
            )
        }
        .map_err(|err| {
            SgError::Other(format!(
                "volume_sector_size({}): {err}",
                volume_root.display()
            ))
        })?;
        if !bytes_per_sector.is_power_of_two() || bytes_per_sector < 512 {
            return Err(SgError::Other(format!(
                "volume_sector_size({}): unusable sector size {bytes_per_sector}",
                volume_root.display()
            )));
        }
        Ok(bytes_per_sector)
    }
}

/// Sets `FILE_ATTRIBUTE_HIDDEN` on a directory — the presentation touch for
/// the `.ssd-guard` manifest folder (ARCHITECTURE.md manifest.rs: "hidden
/// attribute on Windows"). The sg-core manifest writer deliberately does not
/// do this; the binary calls this helper after verify creates the directory.
/// Idempotent.
pub fn hide_dir(path: &Path) -> Result<(), SgError> {
    let wide = wide_path(path);
    unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), FILE_ATTRIBUTE_HIDDEN) }
        .map_err(|err| SgError::Other(format!("hide_dir({}): {err}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    // ---- pure tests (always run) --------------------------------------

    #[test]
    fn classify_full_d4_table() {
        let none = |attrs| classify_attributes(attrs, None);

        // Plain files and common attribute combos never skip: normal/archive
        // (USB bridges report these), readonly (later refresh policy),
        // hidden/system (scanner's name rules), offline (not in the table).
        assert_eq!(none(0), None);
        assert_eq!(none(0x80), None); // NORMAL
        assert_eq!(none(0x20), None); // ARCHIVE
        assert_eq!(none(0x80 | 0x20 | 0x1), None); // + READONLY
        assert_eq!(none(0x2 | 0x4), None); // HIDDEN + SYSTEM
        assert_eq!(none(0x1000), None); // OFFLINE

        // COMPRESSED (0x800) is explicitly NOT a skip (D4): an in-place
        // rewrite keeps NTFS compression, even in combination with others.
        assert_eq!(none(0x800), None);
        assert_eq!(none(0x800 | 0x20 | 0x80), None);

        // Sparse (0x200).
        assert_eq!(none(0x200), Some(SkipReason::Sparse));
        assert_eq!(none(0x200 | 0x20), Some(SkipReason::Sparse));

        // EFS (0x4000), also on top of other bits.
        assert_eq!(none(0x4000), Some(SkipReason::Encrypted));
        assert_eq!(none(0x4000 | 0x800 | 0x20), Some(SkipReason::Encrypted));

        // Cloud placeholders via attributes: recall-on-data-access (0x400000)
        // and recall-on-open (0x40000).
        assert_eq!(none(0x0040_0000), Some(SkipReason::CloudPlaceholder));
        assert_eq!(none(0x0004_0000), Some(SkipReason::CloudPlaceholder));
        assert_eq!(
            none(0x0040_0000 | 0x0004_0000 | 0x20),
            Some(SkipReason::CloudPlaceholder)
        );

        // RECALL wins over sparse/encrypted: opening would hydrate first.
        assert_eq!(
            none(0x0040_0000 | 0x200),
            Some(SkipReason::CloudPlaceholder)
        );

        // Reparse tags decide regardless of attribute bits (priority order).
        let with_tag = |tag: u32, attrs: u32| classify_attributes(attrs, Some(tag));
        let reparse = |tag: u32| SkipReason::Reparse { tag };
        let attrs_rp = 0xA0; // FILE_ATTRIBUTE_REPARSE_POINT | ARCHIVE
        assert_eq!(
            with_tag(0xA000_0003, attrs_rp), // mount point (junction)
            Some(reparse(0xA000_0003))
        );
        assert_eq!(
            with_tag(0xA000_000C, attrs_rp), // symlink
            Some(reparse(0xA000_000C))
        );
        // Cloud-prefixed tags (0x9xxxxxxx) → placeholder even with RECALL_*
        // bits set: the reparse tag takes priority (D4 order).
        assert_eq!(
            with_tag(0x9000_0001, 0x0040_0000 | attrs_rp),
            Some(SkipReason::CloudPlaceholder)
        );
        assert_eq!(
            with_tag(0x9000_000F, 0x0004_0000),
            Some(SkipReason::CloudPlaceholder)
        );
        // Unknown reparse tags (e.g. dedup 0x80000013) → Reparse, conservative.
        assert_eq!(with_tag(0x8000_0013, attrs_rp), Some(reparse(0x8000_0013)));
    }

    /// Builds a minimal REPARSE_DATA_BUFFER for the parser tests: header
    /// `{tag u32, data_len u16, reserved u16}`, the four name offsets/lengths
    /// and the PathBuffer (UTF-16) at `path_base` (16 mount point, 20
    /// symlink with the flags word in between).
    fn reparse_fixture(tag: u32, print: Option<&str>, subst: &str) -> Vec<u8> {
        let path_base = match tag {
            IO_REPARSE_TAG_MOUNT_POINT => 16usize,
            _ => 20usize,
        };
        let subst_wide: Vec<u8> = subst
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let print_wide: Vec<u8> = print
            .unwrap_or("")
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect();
        let mut buf = vec![0u8; path_base + subst_wide.len() + print_wide.len()];
        buf[0..4].copy_from_slice(&tag.to_le_bytes());
        let subst_off = 0usize;
        let print_off = subst_wide.len();
        buf[8..10].copy_from_slice(&(subst_off as u16).to_le_bytes());
        buf[10..12].copy_from_slice(&(subst_wide.len() as u16).to_le_bytes());
        buf[12..14].copy_from_slice(&(print_off as u16).to_le_bytes());
        buf[14..16].copy_from_slice(&(print_wide.len() as u16).to_le_bytes());
        buf[path_base..path_base + subst_wide.len()].copy_from_slice(&subst_wide);
        buf[path_base + print_off..].copy_from_slice(&print_wide);
        buf
    }

    /// The symlink integrity parser (owner request of 2026-12-04): a mount
    /// point (junction) without a print name falls back to the substitute
    /// name stripped of the `\??\` prefix; a symlink prefers its print name.
    #[test]
    fn reparse_parser_prefers_print_name_and_strips_device_prefix() {
        // Junction, substitute name only → prefix stripped.
        let junction = reparse_fixture(IO_REPARSE_TAG_MOUNT_POINT, None, r"\??\D:\archive\sub");
        assert_eq!(
            parse_reparse_buffer(&junction),
            SymlinkCheck::Target(r"D:\archive\sub".to_owned())
        );

        // Symlink with a print name → print name wins verbatim.
        let link = reparse_fixture(
            IO_REPARSE_TAG_SYMLINK,
            Some(r"D:\archive\target.txt"),
            r"\??\D:\archive\target.txt",
        );
        assert_eq!(
            parse_reparse_buffer(&link),
            SymlinkCheck::Target(r"D:\archive\target.txt".to_owned())
        );

        // UNC substitute name → backslash host form.
        let unc = reparse_fixture(IO_REPARSE_TAG_MOUNT_POINT, None, r"\??\UNC\server\share");
        assert_eq!(
            parse_reparse_buffer(&unc),
            SymlinkCheck::Target(r"\\server\share".to_owned())
        );

        // Both names empty → the link is broken (no usable target).
        let empty = reparse_fixture(IO_REPARSE_TAG_SYMLINK, None, "");
        assert!(matches!(
            parse_reparse_buffer(&empty),
            SymlinkCheck::Invalid(_)
        ));

        // Truncated buffer → broken.
        assert!(matches!(
            parse_reparse_buffer(&[0u8; 4]),
            SymlinkCheck::Invalid(_)
        ));

        // An unexpected tag → broken (the scanner only routes symlink and
        // mount-point tags here).
        let unknown = reparse_fixture(0x8000_0013, None, r"\??\D:\x");
        assert!(matches!(
            parse_reparse_buffer(&unknown),
            SymlinkCheck::Invalid(_)
        ));
    }

    #[test]
    fn filetime_conversion_boundaries() {
        // 1601-01-01 (Windows epoch): tick 0.
        assert_eq!(filetime_to_unix_nanos(0), -11_644_473_600_000_000_000);
        // 1970-01-01 (Unix epoch): unix nanos 0.
        assert_eq!(unix_nanos_to_filetime_ticks(0), 116_444_736_000_000_000);
        assert_eq!(filetime_to_unix_nanos(116_444_736_000_000_000), 0);
        // A modern date: 2026-01-01T00:00:00Z.
        assert_eq!(
            filetime_to_unix_nanos(134_116_992_000_000_000),
            1_767_225_600_000_000_000
        );
        assert_eq!(
            unix_nanos_to_filetime_ticks(1_767_225_600_000_000_000),
            134_116_992_000_000_000
        );
        // Sub-tick nanos round down (filesystem timestamps are whole ticks).
        assert_eq!(
            unix_nanos_to_filetime_ticks(1_767_225_600_000_000_055),
            134_116_992_000_000_000
        );
        // Whole ticks roundtrip exactly (the D3 snapshot/restore contract).
        for ticks in [
            0i64,
            1,
            116_444_736_000_000_000,
            134_116_992_000_000_000,
            i64::MAX / 2,
        ] {
            assert_eq!(
                unix_nanos_to_filetime_ticks(filetime_to_unix_nanos(ticks)),
                ticks
            );
        }
        // Saturation instead of wrap-around for nonsense inputs.
        assert_eq!(unix_nanos_to_filetime_ticks(i128::MIN), i64::MIN);
        assert_eq!(unix_nanos_to_filetime_ticks(i128::MAX), i64::MAX);
    }

    #[test]
    fn volume_root_extraction() {
        assert_eq!(volume_root_path(Path::new(r"C:\Users\me")), r"C:\");
        assert_eq!(volume_root_path(Path::new(r"C:\")), r"C:\");
        assert_eq!(volume_root_path(Path::new("e:/data")), r"E:\");
        assert_eq!(
            volume_root_path(Path::new(r"\\server\share")),
            r"\\server\share\"
        );
        assert_eq!(volume_root_path(Path::new(r"\\?\C:\data")), r"\\?\C:\data\");
    }

    #[test]
    fn aligned_buffer_layout_and_access() {
        for (len, align) in [
            (512usize, 512usize),
            (4096, 4096),
            (1 << 20, 4096),
            (4096, 512),
        ] {
            let mut buf = AlignedBuffer::new(len, align).unwrap();
            assert_eq!(buf.len(), len);
            assert!(!buf.is_empty());
            assert_eq!(buf.align(), align);
            assert_eq!(
                buf.as_ptr() as usize % align,
                0,
                "pointer must be {align}-aligned"
            );
            // Zeroed on allocation, writable through DerefMut, readable back.
            assert!(buf.iter().all(|&b| b == 0));
            buf[0] = 0xA5;
            buf[len - 1] = 0x5A;
            assert_eq!(buf[0], 0xA5);
            assert_eq!(buf[len - 1], 0x5A);
            let slice: &[u8] = &buf;
            assert_eq!(slice.len(), len);
        }
    }

    #[test]
    fn aligned_buffer_rejects_bad_arguments() {
        assert!(AlignedBuffer::new(0, 512).is_err());
        assert!(AlignedBuffer::new(512, 0).is_err());
        assert!(AlignedBuffer::new(512, 3).is_err()); // not a power of two
        assert!(AlignedBuffer::new(512, 1).is_ok()); // 1 is a valid alignment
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

    // ---- real_fs tests (Windows, tempdir only; run with
    //      `cargo test --workspace -- --ignored`; TESTING.md §2) -----------

    /// Writes `content` and returns the path it lives in.
    fn fixture_file(dir: &tempfile::TempDir, content: &[u8]) -> std::path::PathBuf {
        let path = dir.path().join("direct.bin");
        fs::write(&path, content).expect("write fixture");
        path
    }

    /// Sector size of the volume hosting the temp dir (512/4096 here).
    fn sector_of(dir: &tempfile::TempDir) -> u32 {
        WindowsFileExt
            .volume_sector_size(dir.path())
            .expect("sector size")
    }

    /// Fills an aligned buffer with a recognizable pattern.
    fn pattern_buf(len: usize, align: usize) -> AlignedBuffer {
        let mut buf = AlignedBuffer::new(len, align).expect("alloc");
        for (i, byte) in buf.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        buf
    }

    #[test]
    #[ignore = "real_fs"]
    fn direct_read_returns_file_bytes_at_sector_boundaries() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sector = sector_of(&dir) as usize;
        let content: Vec<u8> = (0..2 * sector).map(|i| (i % 253) as u8).collect();
        let path = fixture_file(&dir, &content);

        let mut file = WindowsFileExt.open_direct(&path, false).expect("open");
        assert!(!file.write());
        let mut buf = AlignedBuffer::new(sector, sector).expect("alloc");

        // First sector.
        let n = direct_read(&file.handle(), 0, &mut buf).expect("read 0");
        assert_eq!(n, sector);
        assert_eq!(&buf[..n], &content[..sector]);
        // Second sector.
        let n = direct_read(&file.handle(), sector as u64, &mut buf).expect("read 1");
        assert_eq!(n, sector);
        assert_eq!(&buf[..n], &content[sector..]);

        // EOF: aligned offset at the end reads nothing (any buffer size).
        let mut big = AlignedBuffer::new(2 * sector, sector).expect("alloc");
        let n = direct_read(&file.handle(), 2 * sector as u64, &mut big).expect("read eof");
        assert_eq!(n, 0);

        file.close().expect("close");
        assert!(file.is_closed());
    }

    #[test]
    #[ignore = "real_fs"]
    fn direct_read_is_short_at_eof_for_unaligned_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sector = sector_of(&dir) as usize;
        // Exactly one sector plus one byte (REFRESH.md §4 tail shape).
        let content: Vec<u8> = (0..sector + 1).map(|i| (i % 249) as u8).collect();
        let path = fixture_file(&dir, &content);

        let file = WindowsFileExt.open_direct(&path, false).expect("open");
        let mut buf = AlignedBuffer::new(2 * sector, sector).expect("alloc");

        // A whole-buffer read at 0 returns the actual file length (short).
        let n = direct_read(&file.handle(), 0, &mut buf).expect("read");
        assert_eq!(n, sector + 1);
        assert_eq!(&buf[..n], &content[..]);

        // The sector-aligned tail read returns the single remaining byte.
        let mut tail = AlignedBuffer::new(sector, sector).expect("alloc");
        let n = direct_read(&file.handle(), sector as u64, &mut tail).expect("tail");
        assert_eq!(n, 1);
        assert_eq!(tail[0], content[sector]);
    }

    #[test]
    #[ignore = "real_fs"]
    fn direct_write_lands_bytes_on_disk() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sector = sector_of(&dir) as usize;
        let path = dir.path().join("write.bin");
        // Created empty and never buffered-read before the direct write, so
        // no stale cache view can serve the plain std::fs check below.
        fs::File::create(&path).expect("create");

        let mut file = WindowsFileExt.open_direct(&path, true).expect("open write");
        assert!(file.write());
        // Two different sector-sized patterns, one per half of the file.
        let first = pattern_buf(sector, sector);
        let mut second = AlignedBuffer::new(sector, sector).expect("alloc");
        for (i, byte) in second.iter_mut().enumerate() {
            *byte = (i % 249) as u8;
        }
        direct_write(&file.handle(), 0, &first).expect("write 0");
        direct_write(&file.handle(), sector as u64, &second).expect("write 1");
        file.close().expect("close");

        // Plain buffered read must see exactly the written bytes, in place.
        let on_disk = fs::read(&path).expect("std read");
        assert_eq!(on_disk.len(), 2 * sector);
        assert_eq!(&on_disk[..sector], &*first);
        assert_eq!(&on_disk[sector..], &*second);
    }

    #[test]
    #[ignore = "real_fs"]
    fn snapshot_restore_roundtrips_all_times_and_attrs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sector = sector_of(&dir) as usize;
        let content: Vec<u8> = (0..2 * sector).map(|i| (i % 241) as u8).collect();
        let path = fixture_file(&dir, &content);
        let ext = WindowsFileExt;

        let mut file = ext.open_direct(&path, true).expect("open write");
        let before = ext.snapshot_basic(&file.handle()).expect("snapshot");

        // A write bumps LastWrite/LastAccess/ChangeTime (the D3 rationale).
        let chunk = pattern_buf(sector, sector);
        direct_write(&file.handle(), 0, &chunk).expect("write");

        ext.restore_basic(&file.handle(), &before).expect("restore");
        // Exact to the tick for all four times, plus the attributes.
        let after = ext.snapshot_basic(&file.handle()).expect("snapshot 2");
        assert_eq!(after, before);

        file.close().expect("close");

        // Cross-check created/modified through the plain std metadata path
        // (std has no ChangeTime; the same-handle snapshot covers it).
        let meta = fs::metadata(&path).expect("metadata");
        let to_nanos = |t: std::io::Result<std::time::SystemTime>| {
            t.expect("time field")
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as i128
        };
        assert_eq!(to_nanos(meta.created()), before.created);
        assert_eq!(to_nanos(meta.modified()), before.modified);
    }

    #[test]
    #[ignore = "real_fs"]
    fn volume_sector_size_is_sane_on_real_volume() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sector = sector_of(&dir);
        assert!(sector.is_power_of_two());
        assert!((512..=65536).contains(&sector));
    }

    #[test]
    #[ignore = "real_fs"]
    fn hide_dir_sets_the_hidden_attribute() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join(".ssd-guard");
        fs::create_dir_all(&sub).expect("mkdir");

        const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
        use std::os::windows::fs::MetadataExt;
        assert_eq!(
            fs::metadata(&sub).expect("meta").file_attributes() & FILE_ATTRIBUTE_HIDDEN,
            0,
            "freshly created dir is not hidden"
        );
        hide_dir(&sub).expect("hide");
        assert_ne!(
            fs::metadata(&sub).expect("meta").file_attributes() & FILE_ATTRIBUTE_HIDDEN,
            0,
            "dir must carry the hidden attribute"
        );
        // Idempotent: a second call is fine.
        hide_dir(&sub).expect("hide again");
        // A missing path is a clean error, not a panic.
        assert!(hide_dir(&dir.path().join("no-such-dir")).is_err());
    }

    #[test]
    #[ignore = "real_fs"]
    fn direct_ops_reject_misalignment_on_real_handles() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sector = sector_of(&dir) as usize;
        let path = dir.path().join("align.bin");
        fs::File::create(&path).expect("create");
        let mut file = WindowsFileExt.open_direct(&path, true).expect("open");
        let mut buf = AlignedBuffer::new(sector, sector).expect("alloc");

        // Non-sector-multiple offset → error, no syscall.
        assert!(direct_write(&file.handle(), 1, &buf).is_err());
        assert!(direct_read(&file.handle(), sector as u64 + 1, &mut buf).is_err());
        // Buffer whose length is not a sector multiple → error.
        let odd = AlignedBuffer::new(sector + 1, sector).expect("alloc");
        assert!(direct_write(&file.handle(), 0, &odd).is_err());

        // The aligned operation still works after all the rejections.
        direct_write(&file.handle(), 0, &buf).expect("aligned write");
        file.close().expect("close");
    }
}
