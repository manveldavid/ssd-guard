//! Platform-independent traits and device types (ARCHITECTURE.md,
//! "Platform abstraction traits"). All platform specifics live behind these
//! traits in sg-win / sg-linux; this module must stay free of
//! `#[cfg(target_os)]`.
//!
//! The JSON serialization of these types is part of the `disks` result schema
//! (UX.md) and is pinned by the golden test in `disks.rs` (TESTING.md §3).

use std::alloc::{alloc_zeroed, dealloc, handle_alloc_error, Layout};
use std::ops::{Deref, DerefMut};
use std::path::Path;
use std::ptr::NonNull;
use std::slice;
use std::time::Duration;

use crate::error::SgError;
use serde::{Deserialize, Serialize};

/// Stable identifier of a physical block device: `\\.\PhysicalDrive0` on
/// Windows, `/dev/sda` on Linux. Serializes as a plain string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceId(String);

impl DeviceId {
    pub fn new(id: impl Into<String>) -> Self {
        Self(id.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for DeviceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Path identifying a mounted volume: a drive letter (`E:`, `E:\`) on Windows
/// or a mount point (`/mnt/archive`) on Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VolumePath(String);

impl VolumePath {
    pub fn new(path: impl Into<String>) -> Self {
        Self(path.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for VolumePath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Media technology as far as it could be determined. `Unknown` is the norm
/// for USB bridges (RESEARCH.md §2) and is not an error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum MediaKind {
    /// No seek penalty reported (or NVMe bus).
    Ssd,
    /// Seek penalty reported (rotational).
    Hdd,
    /// Could not be determined.
    Unknown,
}

impl MediaKind {
    /// Human-facing name for table output; JSON uses the lowercase serde form.
    pub fn display_name(self) -> &'static str {
        match self {
            MediaKind::Ssd => "SSD",
            MediaKind::Hdd => "HDD",
            MediaKind::Unknown => "unknown",
        }
    }
}

/// Physical attachment bus of the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BusKind {
    /// STORAGE_BUS_TYPE Sata.
    Sata,
    /// STORAGE_BUS_TYPE Nvme.
    Nvme,
    /// STORAGE_BUS_TYPE Usb (external enclosures and bridges).
    Usb,
    /// A known but unlisted bus type (Scsi, Ata, Sd, Sas, ...).
    Other,
    /// Could not be determined (BusTypeUnknown or query failed).
    Unknown,
}

impl BusKind {
    /// Human-facing name for table output; JSON uses the lowercase serde form.
    pub fn display_name(self) -> &'static str {
        match self {
            BusKind::Sata => "SATA",
            BusKind::Nvme => "NVMe",
            BusKind::Usb => "USB",
            BusKind::Other => "other",
            BusKind::Unknown => "unknown",
        }
    }
}

/// One physical device as reported by [`DeviceProbe::list_devices`].
///
/// Field names, order and JSON representation are part of the `disks` result
/// schema (UX.md): `{"id":..., "type":..., "bus":..., "size_bytes":...,
/// "letters":[...], "label":...}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceInfo {
    /// Device identifier, e.g. `\\.\PhysicalDrive0`.
    pub id: DeviceId,
    /// SSD / HDD / unknown.
    #[serde(rename = "type")]
    pub kind: MediaKind,
    /// Attachment bus.
    pub bus: BusKind,
    /// Device capacity in bytes; `null` when it cannot be determined.
    pub size_bytes: Option<u64>,
    /// Volume letters mounted on this device (e.g. `["C:"]`); may be empty.
    pub letters: Vec<String>,
    /// Volume label (first volume found on the device); `null` when absent.
    pub label: Option<String>,
}

/// Stable identity of a volume, used to bind a manifest to the volume it was
/// created on (ARCHITECTURE.md, manifest.rs): Windows — volume serial
/// (`GetVolumeInformationByHandleW`), Linux — filesystem UUID. Plus size and
/// label for cross-checks.
///
/// `Deserialize` is derived so the manifest module can read the identity back
/// from the JSONL header; the serialized form (the `disks` result schema,
/// pinned by golden tests) is unchanged.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskIdentity {
    /// Volume serial (Windows, 8 uppercase hex digits) or filesystem UUID.
    pub serial: String,
    /// Volume capacity in bytes; `null` when it cannot be determined.
    pub size_bytes: Option<u64>,
    /// Volume label; `null` when absent or empty.
    pub label: Option<String>,
}

/// Detection of devices and identification of volumes (ARCHITECTURE.md).
///
/// Implementations: `sg-win` (Windows, steps 3), `sg-linux` (step 16).
pub trait DeviceProbe {
    /// Enumerates physical devices with their media type, bus, capacity and
    /// the volume letters mapped onto them.
    ///
    /// A failure affecting a single device (unavailable IOCTL, empty card
    /// reader slot) must degrade to `Unknown`/`None` values plus
    /// implementation-specific warnings, not fail the whole listing; a hard
    /// error means the enumeration itself could not run.
    fn list_devices(&self) -> Result<Vec<DeviceInfo>, SgError>;

    /// Volume identity for manifest binding: serial + size + label.
    fn volume_identity(&self, volume: &VolumePath) -> Result<DiskIdentity, SgError>;

    /// Space USED on the volume in bytes: the user-visible total minus the
    /// user-visible free space (`GetDiskFreeSpaceExW`'s two sizes on
    /// Windows; `(f_blocks − f_bavail) × f_frsize` via statvfs on Linux).
    /// `letter` is one of [`DeviceInfo::letters`] — a drive letter on
    /// Windows, a mount point on Linux.
    ///
    /// `Ok(None)` means the platform could not report it; callers fall back
    /// to the raw capacity. The wizard's phase-1 duration estimate reads
    /// the USED volume space, not the raw capacity (owner decision of
    /// 2026-12-04): phase 1 walks files, so an almost-empty archive must
    /// not promise hours.
    fn volume_used_bytes(&self, letter: &str) -> Result<Option<u64>, SgError> {
        let _ = letter;
        Ok(None)
    }
}

/// Timing and outcome counters of one sequential raw read pass
/// ([`BlockDevice::sequential_read`]). The field set is this project's
/// choice (ARCHITECTURE.md leaves it to the implementer); the JSON names are
/// part of the `raw-read` result schema (UX.md machine contract) and are
/// pinned by the golden test in sg-core `raw.rs`. `duration`/`throughput`
/// follow the verify stats convention (`duration_s`, `throughput_mbps`).
#[derive(Debug, Clone, PartialEq)]
pub struct ReadStats {
    /// Bytes actually read from the device (failed chunks are not counted).
    pub bytes_read: u64,
    /// Wall time of the whole pass.
    pub duration: Duration,
    /// `bytes_read / duration`; 0 for a zero-length pass (verify convention).
    pub throughput_bps: f64,
    /// Chunk reads that failed during the pass. A diagnostic pass keeps
    /// going after a failed chunk (the chunk is skipped and counted), so a
    /// few bad spots do not cut the pass short; the media reaction to the
    /// pass surfaces in the SMART delta instead.
    pub read_errors: u64,
}

impl ReadStats {
    /// Builds stats from the byte count and the wall time (throughput
    /// derived; `read_errors` starts at 0 and is set by the implementation).
    pub fn new(bytes_read: u64, duration: Duration) -> Self {
        let secs = duration.as_secs_f64();
        let throughput_bps = if secs > 0.0 {
            bytes_read as f64 / secs
        } else {
            0.0
        };
        Self {
            bytes_read,
            duration,
            throughput_bps,
            read_errors: 0,
        }
    }
}

impl Serialize for ReadStats {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut state = serializer.serialize_struct("ReadStats", 4)?;
        state.serialize_field("bytes_read", &self.bytes_read)?;
        state.serialize_field("duration_s", &self.duration.as_secs_f64())?;
        state.serialize_field("throughput_mbps", &(self.throughput_bps / 1_000_000.0))?;
        state.serialize_field("read_errors", &self.read_errors)?;
        state.end()
    }
}

/// Raw access to a block device (ARCHITECTURE.md "Platform abstraction
/// traits"). v1 is strictly READ-ONLY: raw writes are forbidden outright
/// (DECISIONS.md D1 — and Windows 11 blocks them anyway).
///
/// Implementations: `sg-win` (`WindowsBlockDevice`, step 14), `sg-linux`
/// (`/dev/sdX` read, step 16).
pub trait BlockDevice {
    /// Sequential read-only pass over the whole device, from offset 0 to the
    /// end. `on_chunk` is called for every successfully read chunk with the
    /// chunk bytes and its device offset (the callback receives whole
    /// chunks only, in increasing offset order). A failed chunk counts into
    /// [`ReadStats::read_errors`] and is skipped — the pass keeps going so a
    /// diagnostic read still covers the rest of the device. The pass ends at
    /// the device end (zero-length read).
    ///
    /// Opening the device may require elevation: implementations report
    /// `ERROR_ACCESS_DENIED` as [`SgError::ElevationRequired`] (exit 4).
    fn sequential_read(
        &self,
        dev: &DeviceId,
        on_chunk: &mut dyn FnMut(&[u8], u64),
    ) -> Result<ReadStats, SgError>;
}

/// Raw OS file handle as a plain integer newtype, so sg-core can name handles
/// without any platform type. Windows: the `HANDLE` value; Linux: a file
/// descriptor. `0` is the null (closed) handle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawFileHandle(pub i64);

impl RawFileHandle {
    /// True for the null (closed) handle.
    pub fn is_null(self) -> bool {
        self.0 == 0
    }
}

/// Timestamps + attributes of one file, captured around a rewrite pass
/// (DECISIONS.md D3, ARCHITECTURE.md "Platform abstraction traits").
///
/// All four times are Unix nanoseconds (i128) — the same unit and exactness
/// contract as `ManifestEntry::mtime_unix_nanos`; no precision is lost on any
/// supported filesystem (Windows keeps 100 ns ticks, which are a multiple of
/// 100 ns). `attrs` carries the raw Win32 `FILE_ATTRIBUTE_*` flags; the Linux
/// implementation maps what it can (symlink/hidden) and documents the rest as
/// best-effort.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BasicInfo {
    /// Creation time (Win32 `CreationTime`).
    pub created: i128,
    /// Last access time (Win32 `LastAccessTime`).
    pub accessed: i128,
    /// Last write time (Win32 `LastWriteTime`; the manifest `mtime`).
    pub modified: i128,
    /// Metadata change time (Win32 `ChangeTime`; not restorable on Linux —
    /// `futimens` cannot set ctime, a documented limitation).
    pub changed: i128,
    /// Raw file attributes (Win32 `FILE_ATTRIBUTE_*` flags).
    pub attrs: u32,
}

/// Outcome of the symlink (reparse point) integrity check
/// ([`FileExtMeta::reparse_target`], owner request of 2026-12-04). The link
/// is "valid" when its own stored bytes are readable and yield a target
/// path; whether the target EXISTS is deliberately out of scope — a
/// dangling link is a valid link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SymlinkCheck {
    /// The reparse buffer parsed and yields the link's target: the
    /// human-readable path (the Win32 print name when present, otherwise
    /// the substitute name without the `\??\` device prefix).
    Target(String),
    /// The link is unreadable or carries no usable target: an NTFS metadata
    /// damage candidate. The payload is a short backend explanation.
    Invalid(String),
}

/// Why an entry is excluded from processing, decided before the file is
/// opened (DECISIONS.md D4). Serialized as short machine-readable codes for
/// reports and `--json` output (UX.md).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SkipReason {
    /// Junction, symlink or any other non-cloud reparse point: a rewrite
    /// would land in the target and the traversal could loop. `tag` is the
    /// raw reparse tag (e.g. mount point `0xA0000003`, symlink `0xA000000C`).
    /// The link itself was checked and is readable — see
    /// [`FileExtMeta::reparse_target`].
    Reparse {
        /// Raw Win32 reparse point tag.
        tag: u32,
    },
    /// A symlink/junction whose reparse buffer could not be read or yielded
    /// no usable target — an NTFS metadata damage candidate (owner request
    /// of 2026-12-04). The entry is still skipped for hashing; the LINK
    /// itself is the finding (the target's existence is deliberately not
    /// checked — a dangling link is a valid link).
    BrokenSymlink {
        /// Short backend text of why the check failed.
        reason: String,
    },
    /// OneDrive-style cloud placeholder: reading would trigger a download.
    CloudPlaceholder,
    /// Sparse file: a full-length rewrite would allocate the holes.
    Sparse,
    /// NTFS EFS-encrypted file (unreadable without the key).
    Encrypted,
    /// System path/name (`$RECYCLE.BIN`, `pagefile.sys`, ... — D4).
    SystemPath,
    /// Hidden or System file in the volume root (reported separately).
    HiddenSystem,
    /// Read-only attribute set: never removed silently (REFRESH.md §9).
    ReadOnlyAttr,
    /// Sharing violation: another process holds the file open (D4).
    Locked,
    /// Empty file (size 0): there is nothing to rewrite (REFRESH.md §9,
    /// `Skip(Empty)`). The decision happens at the refresh recheck, not in
    /// the scanner — verify still hashes empty files normally.
    Empty,
    /// Anything else, with a human-readable explanation.
    Other(String),
}

impl SkipReason {
    /// Short machine-readable code used in reports and JSON (stable values,
    /// part of the output schema).
    pub fn code(&self) -> &'static str {
        match self {
            SkipReason::Reparse { .. } => "reparse",
            SkipReason::BrokenSymlink { .. } => "broken_symlink",
            SkipReason::CloudPlaceholder => "cloud",
            SkipReason::Sparse => "sparse",
            SkipReason::Encrypted => "efs",
            SkipReason::SystemPath => "system",
            SkipReason::HiddenSystem => "hidden",
            SkipReason::ReadOnlyAttr => "readonly",
            SkipReason::Locked => "locked",
            SkipReason::Empty => "empty",
            SkipReason::Other(_) => "other",
        }
    }

    /// Human-readable explanation for text reports and the wizard.
    pub fn description(&self) -> String {
        match self {
            SkipReason::Reparse { tag } => format!("reparse point (tag 0x{tag:08X})"),
            SkipReason::BrokenSymlink { reason } => {
                format!("broken symlink: the link data is unreadable ({reason})")
            }
            SkipReason::CloudPlaceholder => {
                "cloud placeholder (reading would trigger a download)".to_owned()
            }
            SkipReason::Sparse => "sparse file (rewrite would allocate the holes)".to_owned(),
            SkipReason::Encrypted => "EFS-encrypted file".to_owned(),
            SkipReason::SystemPath => "system path".to_owned(),
            SkipReason::HiddenSystem => "hidden/system file".to_owned(),
            SkipReason::ReadOnlyAttr => "read-only attribute set".to_owned(),
            SkipReason::Locked => "locked by another process".to_owned(),
            SkipReason::Empty => "empty file (nothing to rewrite)".to_owned(),
            SkipReason::Other(message) => message.clone(),
        }
    }
}

impl Serialize for SkipReason {
    /// Serializes to the short stable code ("reparse", "cloud", ...); the
    /// payloads (tag, free-form message) stay in `description()`.
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(self.code())
    }
}

/// Function pointer installed by the platform backend so a [`DirectFile`]
/// can close its own handle on `close()`/`drop` without sg-core knowing any
/// platform API. Returns `true` on success. Must be idempotent for a null
/// handle.
pub type RawHandleCloser = fn(RawFileHandle) -> bool;

/// Platform-independent wrapper around a file opened for direct (cache
/// bypassing) IO — DECISIONS.md D2, ARCHITECTURE.md [`FileExtMeta`].
///
/// Contract (D2):
/// - every offset, length and buffer address used with this handle is a
///   multiple of the volume sector size (512/4096 B); the platform backends
///   validate this and reject violations with an error;
/// - a write-mode file was opened with write-through semantics, so a returned
///   write has reached the medium;
/// - the handle is closed exactly once — by [`DirectFile::close`] (reporting
///   errors) or by `Drop` (best-effort) — whichever happens first.
pub struct DirectFile {
    handle: RawFileHandle,
    write: bool,
    closer: Option<RawHandleCloser>,
}

impl DirectFile {
    /// Assembles a `DirectFile` from a raw handle. Called by platform
    /// backends, which supply their handle-closing function.
    pub fn new(handle: RawFileHandle, write: bool, closer: RawHandleCloser) -> Self {
        Self {
            handle,
            write,
            closer: Some(closer),
        }
    }

    /// The raw OS handle for positional IO helpers.
    pub fn handle(&self) -> RawFileHandle {
        self.handle
    }

    /// Whether the file was opened for writing (write-through semantics).
    pub fn write(&self) -> bool {
        self.write
    }

    /// Whether the handle has already been closed.
    pub fn is_closed(&self) -> bool {
        self.closer.is_none()
    }

    /// Closes the handle, reporting a close failure. Idempotent: a second
    /// call is a no-op.
    pub fn close(&mut self) -> Result<(), SgError> {
        match self.closer.take() {
            Some(closer) => {
                let handle = std::mem::replace(&mut self.handle, RawFileHandle(0));
                if closer(handle) {
                    Ok(())
                } else {
                    Err(SgError::Other(
                        "closing the direct file handle failed".to_owned(),
                    ))
                }
            }
            None => Ok(()),
        }
    }
}

impl Drop for DirectFile {
    fn drop(&mut self) {
        // Best-effort: close errors cannot be reported from drop.
        if let Some(closer) = self.closer.take() {
            let handle = std::mem::replace(&mut self.handle, RawFileHandle(0));
            let _ = closer(handle);
        }
    }
}

impl std::fmt::Debug for DirectFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectFile")
            .field("handle", &self.handle)
            .field("write", &self.write)
            .field("closed", &self.closer.is_none())
            .finish()
    }
}

/// Writes one positional chunk through a [`TailFile`]'s OS handle and
/// returns the number of bytes actually written (less than `buf.len()` only
/// on a partial transfer; the caller loops until everything is written).
/// Installed by the platform backend via [`FileExtMeta::open_tail_write`].
pub type RawTailWriter = dyn Fn(RawFileHandle, u64, &[u8]) -> Result<usize, SgError> + Send + Sync;

/// Flushes a [`TailFile`]'s OS handle to the medium (`FlushFileBuffers` /
/// `fsync`). Installed by the platform backend alongside [`RawTailWriter`].
pub type RawTailFlusher = dyn Fn(RawFileHandle) -> Result<(), SgError> + Send + Sync;

/// Platform-independent wrapper around a file opened for the refresh tail
/// pass (REFRESH.md §4): **buffered** (no `O_DIRECT`/`NO_BUFFERING`) but with
/// write-through semantics, so the sub-sector tail of a file — which the
/// direct handle cannot express — still lands on the medium.
///
/// Contract (REFRESH.md §4, D2):
/// - writes are positional (`write_all_at`), so no file-pointer state is
///   shared with any other handle to the same file;
/// - `flush` must be called after the tail writes and before the handle is
///   closed; the strict medium-side order "bulk pass → flush(bulk handle) →
///   tail writes → flush(tail handle)" is the caller's (refresh pipeline)
///   responsibility;
/// - the handle is closed exactly once — by [`TailFile::close`] (reporting
///   errors) or by `Drop` (best-effort) — whichever happens first.
pub struct TailFile {
    handle: RawFileHandle,
    writer: Box<RawTailWriter>,
    flusher: Box<RawTailFlusher>,
    closer: Option<RawHandleCloser>,
}

impl TailFile {
    /// Assembles a `TailFile` from a raw handle. Called by platform backends,
    /// which supply the positional writer, flusher and handle-closing
    /// functions.
    pub fn new(
        handle: RawFileHandle,
        writer: Box<RawTailWriter>,
        flusher: Box<RawTailFlusher>,
        closer: RawHandleCloser,
    ) -> Self {
        Self {
            handle,
            writer,
            flusher,
            closer: Some(closer),
        }
    }

    /// The raw OS handle for positional IO helpers.
    pub fn handle(&self) -> RawFileHandle {
        self.handle
    }

    /// Whether the handle has already been closed.
    pub fn is_closed(&self) -> bool {
        self.closer.is_none()
    }

    /// Writes all of `buf` at the byte `offset` (no alignment requirements —
    /// the tail is sub-sector by construction, REFRESH.md §4). Loops over
    /// partial transfers until everything is written.
    pub fn write_all_at(&mut self, offset: u64, mut buf: &[u8]) -> Result<(), SgError> {
        let mut written_total = 0u64;
        while !buf.is_empty() {
            let n = (self.writer)(self.handle, offset + written_total, buf)?;
            if n == 0 {
                return Err(SgError::Other(format!(
                    "tail write at offset {}: zero-progress partial write",
                    offset + written_total
                )));
            }
            written_total += n as u64;
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Flushes the buffered tail data plus metadata to the medium
    /// (`FlushFileBuffers` on Windows, `fsync` on Linux).
    pub fn flush(&mut self) -> Result<(), SgError> {
        (self.flusher)(self.handle)
    }

    /// Closes the handle, reporting a close failure. Idempotent: a second
    /// call is a no-op.
    pub fn close(&mut self) -> Result<(), SgError> {
        match self.closer.take() {
            Some(closer) => {
                let handle = std::mem::replace(&mut self.handle, RawFileHandle(0));
                if closer(handle) {
                    Ok(())
                } else {
                    Err(SgError::Other(
                        "closing the tail file handle failed".to_owned(),
                    ))
                }
            }
            None => Ok(()),
        }
    }
}

impl Drop for TailFile {
    fn drop(&mut self) {
        // Best-effort: close errors cannot be reported from drop.
        if let Some(closer) = self.closer.take() {
            let handle = std::mem::replace(&mut self.handle, RawFileHandle(0));
            let _ = closer(handle);
        }
    }
}

impl std::fmt::Debug for TailFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TailFile")
            .field("handle", &self.handle)
            .field("closed", &self.closer.is_none())
            .finish()
    }
}

/// Heap memory aligned to a power-of-two boundary (the volume sector size),
/// required for direct-IO buffers (DECISIONS.md D2). Platform-independent:
/// `std::alloc` supports over-aligned layouts on every target, so sg-core
/// owns the buffer policy of verify/refresh while the platform backends only
/// perform the aligned syscall behind [`FileExtMeta::direct_read`]. Derefs to
/// its whole `[u8]` storage; the capacity is the usable length.
pub struct AlignedBuf {
    ptr: NonNull<u8>,
    len: usize,
    align: usize,
}

impl AlignedBuf {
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

impl Deref for AlignedBuf {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        // SAFETY: ptr points at len bytes of a live allocation.
        unsafe { slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl DerefMut for AlignedBuf {
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: ptr points at len bytes of a live allocation; unique access.
        unsafe { slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for AlignedBuf {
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
unsafe impl Send for AlignedBuf {}
unsafe impl Sync for AlignedBuf {}

impl std::fmt::Debug for AlignedBuf {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AlignedBuf")
            .field("len", &self.len)
            .field("align", &self.align)
            .finish_non_exhaustive()
    }
}

/// Extended file metadata and direct IO, which `std::fs` does not expose
/// (ARCHITECTURE.md "Platform abstraction traits").
///
/// Implementations must be shareable across the verify/refresh hashing
/// workers (`Sync`); concrete backends are stateless.
///
/// Implementations: `sg-win` (`WindowsFileExt`, step 6), `sg-linux` (step 16).
pub trait FileExtMeta: Sync {
    /// Snapshot of the four timestamps + attributes (D3). Taken right after
    /// opening, before the first write (REFRESH.md §5).
    fn snapshot_basic(&self, h: &RawFileHandle) -> Result<BasicInfo, SgError>;

    /// Restores the snapshot through the same handle in one call, before the
    /// final flush, so the metadata reaches the medium with it (D3). The
    /// attributes (readonly/compressed/hidden/...) are restored by the same
    /// call.
    fn restore_basic(&self, h: &RawFileHandle, b: &BasicInfo) -> Result<(), SgError>;

    /// Pre-open skip decision from enumeration attributes and the reparse
    /// tag (D4) — a cheap pure function, no IO. Returns `None` for entries
    /// that are safe to process. Name-based system-path and hidden/system
    /// rules live in the scanner (step 7); `Locked`/`ReadOnlyAttr` are
    /// decided later (open error / stat), never here.
    fn classify_entry(&self, attrs: u32, reparse_tag: Option<u32>) -> Option<SkipReason>;

    /// Reads a reparse point's stored target WITHOUT following the link —
    /// the symlink integrity check (owner request of 2026-12-04). Only
    /// called for entries classified with the symlink tag `0xA0000003` or
    /// the mount-point tag `0xA000000C`. The TARGET's existence is
    /// deliberately not checked (a dangling link is a valid link); what the
    /// check proves is that the link's own bytes on the medium are readable
    /// and yield a path. Platform backends override the default, which
    /// reports the link broken (loud, never silently "valid").
    fn reparse_target(&self, path: &Path) -> SymlinkCheck {
        let _ = path;
        SymlinkCheck::Invalid("symlink check not implemented for this backend".to_owned())
    }

    /// Raw enumeration-level metadata of one entry, for the scanner (D4):
    /// the file attributes plus the reparse tag (`dwReserved0`) when the
    /// entry is a reparse point. Must be cheap and must NOT open the file
    /// for reading — opening a cloud placeholder hydrates it (D4). Windows:
    /// `FindFirstFileExW` (search handle closed immediately); Linux
    /// (step 16): `lstat` and what the filesystem exposes. The skip decision
    /// itself stays in [`FileExtMeta::classify_entry`].
    fn entry_attrs(&self, path: &Path) -> Result<(u32, Option<u32>), SgError>;

    /// Opens a file for direct IO (`O_DIRECT` / `FILE_FLAG_NO_BUFFERING`,
    /// plus write-through when `write`) with the sector-alignment contract of
    /// [`DirectFile`] (D2). A sharing violation yields [`SgError::Locked`].
    fn open_direct(&self, path: &Path, write: bool) -> Result<DirectFile, SgError>;

    /// Positional cache-bypassing read (D2): fills `buf` (sector-aligned
    /// address, sector-multiple length) at the sector-aligned `offset`
    /// straight from the device. Returns the number of bytes read; the only
    /// short read is at EOF (REFRESH.md §4), where a read at exactly the end
    /// signals zero bytes. Misaligned arguments are rejected with
    /// [`SgError::InvalidArgs`].
    fn direct_read(
        &self,
        file: &DirectFile,
        offset: u64,
        buf: &mut AlignedBuf,
    ) -> Result<usize, SgError>;

    /// Positional cache-bypassing write (D2): writes all of `buf` (a
    /// sector-aligned buffer, sector-multiple length) at the sector-aligned
    /// `offset` straight to the device. The file must have been opened by
    /// [`FileExtMeta::open_direct`] with `write = true` (`WRITE_THROUGH`), so
    /// a returned write has reached the medium; the file size never changes
    /// (same offsets, same lengths — D1). Partial writes are an error.
    /// Misaligned arguments are rejected with [`SgError::InvalidArgs`].
    fn direct_write(&self, file: &DirectFile, offset: u64, buf: &AlignedBuf)
        -> Result<(), SgError>;

    /// Flushes the file's buffered metadata and data to the medium through
    /// the direct handle (`FlushFileBuffers` / `fsync`). Used by the refresh
    /// pipeline at the two points REFRESH.md §4/§5 mandate: after the bulk
    /// pass (before the tail is written through the second handle) and after
    /// the metadata restore (so the restored times reach the medium).
    fn flush_direct(&self, file: &DirectFile) -> Result<(), SgError>;

    /// Opens a file for the refresh tail pass (REFRESH.md §4): buffered
    /// (`NO_BUFFERING` deliberately off — the tail is sub-sector and the OS
    /// cache absorbs that) but write-through, write-only, shared read/write.
    /// Returns the [`TailFile`] wrapper; a sharing violation yields
    /// [`SgError::Locked`].
    fn open_tail_write(&self, path: &Path) -> Result<TailFile, SgError>;

    /// Volume sector size in bytes (512/4096/...) — the alignment unit for
    /// [`DirectFile`] buffers, offsets and lengths (D2).
    fn volume_sector_size(&self, volume_root: &Path) -> Result<u32, SgError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_kind_json_values_are_lowercase() {
        assert_eq!(serde_json::to_string(&MediaKind::Ssd).unwrap(), "\"ssd\"");
        assert_eq!(serde_json::to_string(&MediaKind::Hdd).unwrap(), "\"hdd\"");
        assert_eq!(
            serde_json::to_string(&MediaKind::Unknown).unwrap(),
            "\"unknown\""
        );
    }

    #[test]
    fn bus_kind_json_values_are_lowercase() {
        assert_eq!(serde_json::to_string(&BusKind::Sata).unwrap(), "\"sata\"");
        assert_eq!(serde_json::to_string(&BusKind::Nvme).unwrap(), "\"nvme\"");
        assert_eq!(serde_json::to_string(&BusKind::Usb).unwrap(), "\"usb\"");
        assert_eq!(serde_json::to_string(&BusKind::Other).unwrap(), "\"other\"");
        assert_eq!(
            serde_json::to_string(&BusKind::Unknown).unwrap(),
            "\"unknown\""
        );
    }

    #[test]
    fn display_names_are_human_friendly() {
        assert_eq!(MediaKind::Ssd.display_name(), "SSD");
        assert_eq!(MediaKind::Hdd.display_name(), "HDD");
        assert_eq!(BusKind::Sata.display_name(), "SATA");
        assert_eq!(BusKind::Nvme.display_name(), "NVMe");
        assert_eq!(BusKind::Usb.display_name(), "USB");
        assert_eq!(BusKind::Other.display_name(), "other");
        assert_eq!(BusKind::Unknown.display_name(), "unknown");
    }

    #[test]
    fn device_id_serializes_as_plain_string() {
        let id = DeviceId::new(r"\\.\PhysicalDrive0");
        assert_eq!(id.as_str(), r"\\.\PhysicalDrive0");
        assert_eq!(id.to_string(), r"\\.\PhysicalDrive0");
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            "\"\\\\\\\\.\\\\PhysicalDrive0\""
        );
    }

    #[test]
    fn volume_path_roundtrip() {
        let path = VolumePath::new("E:\\");
        assert_eq!(path.as_str(), "E:\\");
        assert_eq!(path.to_string(), "E:\\");
    }

    #[test]
    fn device_info_serializes_with_schema_field_names() {
        let info = DeviceInfo {
            id: DeviceId::new(r"\\.\PhysicalDrive1"),
            kind: MediaKind::Ssd,
            bus: BusKind::Usb,
            size_bytes: None,
            letters: vec!["E:".to_owned()],
            label: None,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert_eq!(
            json,
            "{\"id\":\"\\\\\\\\.\\\\PhysicalDrive1\",\"type\":\"ssd\",\"bus\":\"usb\",\"size_bytes\":null,\"letters\":[\"E:\"],\"label\":null}"
        );
    }

    #[test]
    fn raw_file_handle_null_semantics() {
        let handle = RawFileHandle(0);
        assert!(handle.is_null());
        let open = RawFileHandle(0x1A2B);
        assert!(!open.is_null());
        // The newtype is a plain Copy value.
        let copy = open;
        assert_eq!(copy, open);
    }

    #[test]
    fn skip_reason_codes_cover_the_whole_d4_table() {
        let cases: [(SkipReason, &str); 10] = [
            (SkipReason::Reparse { tag: 0xA000_000C }, "reparse"),
            (SkipReason::CloudPlaceholder, "cloud"),
            (SkipReason::Sparse, "sparse"),
            (SkipReason::Encrypted, "efs"),
            (SkipReason::SystemPath, "system"),
            (SkipReason::HiddenSystem, "hidden"),
            (SkipReason::ReadOnlyAttr, "readonly"),
            (SkipReason::Locked, "locked"),
            (SkipReason::Empty, "empty"),
            (SkipReason::Other("weird".to_owned()), "other"),
        ];
        for (reason, code) in cases {
            assert_eq!(reason.code(), code);
            assert_eq!(
                serde_json::to_string(&reason).unwrap(),
                format!("\"{code}\"")
            );
        }
    }

    #[test]
    fn skip_reason_descriptions_are_human_readable() {
        assert_eq!(
            SkipReason::Reparse { tag: 0xA000_0003 }.description(),
            "reparse point (tag 0xA0000003)"
        );
        assert!(SkipReason::CloudPlaceholder
            .description()
            .contains("download"));
        assert!(SkipReason::Sparse.description().contains("sparse"));
        assert!(SkipReason::Encrypted.description().contains("EFS"));
        assert_eq!(SkipReason::SystemPath.description(), "system path");
        assert_eq!(SkipReason::HiddenSystem.description(), "hidden/system file");
        assert!(SkipReason::ReadOnlyAttr.description().contains("read-only"));
        assert!(SkipReason::Locked.description().contains("locked"));
        assert!(SkipReason::Empty.description().contains("empty"));
        // Other carries its own message verbatim (code stays "other").
        let other = SkipReason::Other("NTFS dedup filter".to_owned());
        assert_eq!(other.description(), "NTFS dedup filter");
        assert_eq!(other.code(), "other");
    }

    #[test]
    fn basic_info_serializes_with_stable_field_names() {
        let info = BasicInfo {
            created: -11_644_473_600_000_000_000,
            accessed: 1_000_000_000_123_450_000,
            modified: 1_767_225_600_000_000_000,
            changed: 1_767_225_600_000_000_100,
            attrs: 0x20,
        };
        let json = serde_json::to_string(&info).unwrap();
        assert!(json.contains("\"created\":-11644473600000000000"));
        assert!(json.contains("\"modified\":1767225600000000000"));
        assert!(json.contains("\"attrs\":32"));
    }

    #[test]
    fn direct_file_close_is_idempotent_and_error_aware() {
        use std::sync::atomic::{AtomicI64, AtomicU32, Ordering};
        static LAST_CLOSED: AtomicI64 = AtomicI64::new(0);
        static CALLS: AtomicU32 = AtomicU32::new(0);

        fn ok_closer(handle: RawFileHandle) -> bool {
            LAST_CLOSED.store(handle.0, Ordering::SeqCst);
            CALLS.fetch_add(1, Ordering::SeqCst);
            true
        }
        fn failing_closer(_handle: RawFileHandle) -> bool {
            CALLS.fetch_add(1, Ordering::SeqCst);
            false
        }

        let mut file = DirectFile::new(RawFileHandle(777), true, ok_closer);
        assert_eq!(file.handle(), RawFileHandle(777));
        assert!(file.write());
        assert!(!file.is_closed());
        assert!(file.close().is_ok());
        assert_eq!(LAST_CLOSED.load(Ordering::SeqCst), 777);
        assert!(file.is_closed());
        // Idempotent: no second close call.
        assert!(file.close().is_ok());
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);

        let mut bad = DirectFile::new(RawFileHandle(1), false, failing_closer);
        assert!(!bad.write());
        assert!(bad.close().is_err());
        assert!(bad.is_closed());

        // Drop closes a handle left open (best-effort, cannot report errors).
        CALLS.store(0, Ordering::SeqCst);
        drop(DirectFile::new(RawFileHandle(42), false, ok_closer));
        assert_eq!(CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(LAST_CLOSED.load(Ordering::SeqCst), 42);
    }

    #[test]
    fn direct_file_debug_hides_closer_pointer() {
        let file = DirectFile::new(RawFileHandle(5), false, |_| true);
        let text = format!("{file:?}");
        assert!(text.contains("handle: RawFileHandle(5)"));
        assert!(text.contains("write: false"));
    }

    #[test]
    fn aligned_buf_layout_and_access() {
        for (len, align) in [
            (512usize, 512usize),
            (4096, 4096),
            (1 << 20, 512),
            (4096, 65536),
        ] {
            let mut buf = AlignedBuf::new(len, align).unwrap();
            assert_eq!(buf.len(), len);
            assert!(!buf.is_empty());
            assert_eq!(buf.align(), align);
            assert_eq!(buf.as_ptr() as usize % align, 0, "must be {align}-aligned");
            assert!(buf.iter().all(|&b| b == 0)); // zeroed
            buf[0] = 0xA5;
            buf[len - 1] = 0x5A;
            assert_eq!(buf[0], 0xA5);
            let slice: &[u8] = &buf;
            assert_eq!(slice.len(), len);
        }
        // Debug does not leak the pointer value.
        let buf = AlignedBuf::new(512, 512).unwrap();
        let text = format!("{buf:?}");
        assert!(text.contains("len: 512"));
        assert!(text.contains("align: 512"));
    }

    #[test]
    fn aligned_buf_rejects_bad_arguments() {
        assert!(AlignedBuf::new(0, 512).is_err());
        assert!(AlignedBuf::new(512, 0).is_err());
        assert!(AlignedBuf::new(512, 3).is_err()); // not a power of two
        assert!(AlignedBuf::new(512, 1).is_ok()); // 1 is a valid alignment
    }

    #[test]
    fn read_stats_derives_throughput_and_serializes_like_verify_stats() {
        let mut stats = ReadStats::new(2_000_000, Duration::from_secs(2));
        assert_eq!(stats.throughput_bps, 1_000_000.0);
        stats.read_errors = 1;
        // JSON names pinned as the raw-read result schema part: bytes_read,
        // duration_s, throughput_mbps, read_errors.
        let json = serde_json::to_string(&stats).unwrap();
        assert_eq!(
            json,
            r#"{"bytes_read":2000000,"duration_s":2.0,"throughput_mbps":1.0,"read_errors":1}"#
        );
    }

    #[test]
    fn read_stats_zero_pass_has_zero_throughput() {
        let stats = ReadStats::new(0, Duration::ZERO);
        assert_eq!(stats.throughput_bps, 0.0);
        let json = serde_json::to_string(&stats).unwrap();
        assert_eq!(
            json,
            r#"{"bytes_read":0,"duration_s":0.0,"throughput_mbps":0.0,"read_errors":0}"#
        );
    }
}
