//! Scanner on a real Windows filesystem (TESTING.md §1 "Scanner / skip-list"
//! and §2). These tests create actual attributes, reparse points and locks
//! on a tempdir volume, so they run with `cargo test --workspace -- --ignored`
//! only (CI runs unit + contract).
//!
//! Windows-only (windows-rs, reparse points, locks): the whole file is
//! `#![cfg(windows)]`-gated so Linux builds compile an empty test crate.

#![cfg(windows)]

use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sg_core::scanner::{scan, FileTask, Skipped};
use sg_core::traits::FileExtMeta;
use sg_core::SgError;
use sg_win::WindowsFileExt;

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{FSCTL_SET_COMPRESSION, FSCTL_SET_SPARSE};
use windows::Win32::System::IO::DeviceIoControl;

// Win32 attribute bits for SetFileAttributesW.
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;
/// COMPRESSION_FORMAT_DEFAULT for FSCTL_SET_COMPRESSION (USHORT, LE).
const COMPRESSION_FORMAT_DEFAULT: u16 = 1;

/// NUL-terminated wide string for Win32 path APIs.
fn wide(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
}

/// Sets raw FILE_ATTRIBUTE_* bits on a file or directory.
fn set_attrs(path: &Path, attrs: u32) {
    unsafe {
        windows::Win32::Storage::FileSystem::SetFileAttributesW(
            PCWSTR(wide(path).as_ptr()),
            windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(attrs),
        )
    }
    .expect("SetFileAttributesW");
}

/// Opens a plain file handle (no NO_BUFFERING) for attribute setup.
fn open_plain(path: &Path, write: bool) -> HANDLE {
    let mut access = GENERIC_READ.0;
    if write {
        access |= GENERIC_WRITE.0;
    }
    unsafe {
        CreateFileW(
            PCWSTR(wide(path).as_ptr()),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }
    .expect("CreateFileW fixture handle")
}

/// Makes the file NTFS-sparse (FSCTL_SET_SPARSE), like an archive-untouched
/// sparse fixture.
fn make_sparse(path: &Path) {
    let handle = open_plain(path, true);
    unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_SPARSE,
            None,
            0,
            None,
            0,
            Some(&mut 0u32),
            None,
        )
    }
    .expect("FSCTL_SET_SPARSE");
    unsafe {
        let _ = CloseHandle(handle);
    }
}

/// Makes the file NTFS-compressed (FSCTL_SET_COMPRESSION): per D4 it must
/// stay processable — an in-place rewrite keeps NTFS compression.
fn make_compressed(path: &Path) {
    let handle = open_plain(path, true);
    let format = COMPRESSION_FORMAT_DEFAULT.to_le_bytes();
    unsafe {
        DeviceIoControl(
            handle,
            FSCTL_SET_COMPRESSION,
            Some(format.as_ptr() as *const c_void),
            format.len() as u32,
            None,
            0,
            Some(&mut 0u32),
            None,
        )
    }
    .expect("FSCTL_SET_COMPRESSION");
    unsafe {
        let _ = CloseHandle(handle);
    }
}

/// Creates a junction `link` → `target` via `mklink /J` (no elevation
/// required for directory junctions).
fn make_junction(link: &Path, target: &Path) {
    let status = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .status()
        .expect("run mklink");
    assert!(status.success(), "mklink /J failed: {status}");
}

/// Runs the scanner with the real `WindowsFileExt` adapter.
fn collect(root: &Path) -> (Vec<FileTask>, Vec<Skipped>) {
    let mut tasks = Vec::new();
    let mut skips = Vec::new();
    scan(
        root,
        &WindowsFileExt,
        |task| tasks.push(task),
        |skip| skips.push(skip),
    )
    .expect("scan must succeed on a tempdir root");
    (tasks, skips)
}

fn task_rels(tasks: &[FileTask]) -> Vec<&str> {
    let mut rels: Vec<&str> = tasks.iter().map(|t| t.rel_path.as_str()).collect();
    rels.sort_unstable();
    rels
}

fn skip_codes(skips: &[Skipped]) -> Vec<(&str, &'static str)> {
    skips
        .iter()
        .map(|s| (s.rel_path.as_str(), s.reason.code()))
        .collect()
}

fn write(path: impl AsRef<Path>, content: &[u8]) -> PathBuf {
    let path = path.as_ref().to_path_buf();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("mkdirs for fixture");
    }
    fs::write(&path, content).expect("write fixture");
    path
}

#[test]
#[ignore = "real_fs"]
fn hidden_and_system_attributes_decide_only_in_the_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let hidden_sys = write(root.join("hidden_sys.dat"), b"x");
    set_attrs(&hidden_sys, FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM);
    let system_only = write(root.join("system_only.sys"), b"x");
    set_attrs(&system_only, FILE_ATTRIBUTE_SYSTEM);
    // Hidden file INSIDE a normal directory: photo archives mark such files
    // hidden — they must stay processable.
    write(root.join("keep/hidden_photo.jpg"), b"pixels");
    set_attrs(&root.join("keep/hidden_photo.jpg"), FILE_ATTRIBUTE_HIDDEN);
    // A normal file for the baseline.
    write(root.join("plain.txt"), b"data");

    let (tasks, skips) = collect(root);

    let codes = skip_codes(&skips);
    assert!(
        codes.contains(&("hidden_sys.dat", "hidden")),
        "got {codes:?}"
    );
    assert!(
        codes.contains(&("system_only.sys", "hidden")),
        "got {codes:?}"
    );
    // Real attributes read by entry_attrs: the hidden photo is a task, and
    // its task carries the HIDDEN bit for downstream stages.
    assert_eq!(task_rels(&tasks), ["keep/hidden_photo.jpg", "plain.txt"]);
    let photo = tasks
        .iter()
        .find(|t| t.rel_path == "keep/hidden_photo.jpg")
        .expect("photo task");
    assert_eq!(photo.attrs & FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_HIDDEN);
}

#[test]
#[ignore = "real_fs"]
fn hidden_root_directory_is_skipped_and_not_descended() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    fs::create_dir(root.join("hidden_dir")).expect("mkdir");
    write(root.join("hidden_dir/child.txt"), b"x");
    set_attrs(
        &root.join("hidden_dir"),
        FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM,
    );
    write(root.join("visible.txt"), b"data");

    let (tasks, skips) = collect(root);

    let codes = skip_codes(&skips);
    assert!(codes.contains(&("hidden_dir", "hidden")), "got {codes:?}");
    // The child was enumerated by the parallel walk but suppressed — the
    // parent's skip covers it; nothing under the dir leaks into tasks.
    assert_eq!(task_rels(&tasks), ["visible.txt"]);
}

#[test]
#[ignore = "real_fs"]
fn sparse_file_is_skipped_by_real_attributes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let sparse = write(root.join("sparse.dat"), vec![0u8; 4096].as_slice());
    make_sparse(&sparse);
    // Sanity: the FS really reports the sparse bit.
    let attrs = WindowsFileExt.entry_attrs(&sparse).expect("entry_attrs").0;
    assert_ne!(attrs & 0x0000_0200, 0, "fixture file is not sparse");

    write(root.join("normal.dat"), b"data");

    let (tasks, skips) = collect(root);
    assert_eq!(
        skip_codes(&skips),
        vec![("sparse.dat", "sparse")],
        "sparse fixture must be skipped before any open"
    );
    assert_eq!(task_rels(&tasks), ["normal.dat"]);
}

#[test]
#[ignore = "real_fs"]
fn compressed_file_is_still_a_task() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let compressed = write(root.join("packed.bin"), vec![0u8; 8192].as_slice());
    make_compressed(&compressed);
    // Sanity: the FS really reports the compressed bit (skip the check on
    // filesystems that do not support NTFS compression).
    let attrs = WindowsFileExt
        .entry_attrs(&compressed)
        .expect("entry_attrs")
        .0;
    if attrs & 0x0000_0800 == 0 {
        eprintln!("volume does not support NTFS compression; skipping check");
        return;
    }

    let (tasks, skips) = collect(root);
    // D4: COMPRESSED is explicitly not a skip — the rewrite keeps compression.
    assert!(skips.is_empty(), "got {skips:?}");
    assert_eq!(task_rels(&tasks), ["packed.bin"]);
    assert_ne!(
        tasks[0].attrs & 0x0000_0800,
        0,
        "task must keep the compressed attribute"
    );
}

#[test]
#[ignore = "real_fs"]
fn junction_is_skipped_as_reparse_and_never_descended() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // The junction target lives OUTSIDE the scan root, so the only path to
    // its content from the root is through the junction itself.
    let target = tempfile::tempdir().expect("target tempdir");
    write(target.path().join("inner.txt"), b"inside target");

    make_junction(&root.join("link"), target.path());
    write(root.join("outside.txt"), b"data");

    let (tasks, skips) = collect(root);

    let codes = skip_codes(&skips);
    assert!(
        codes.contains(&("link", "reparse")),
        "junction must be Skipped(reparse), got {codes:?}"
    );
    // Proof of no-descent: the file inside the junction target never became
    // a task (a symlink traversal could loop and a rewrite would hit the
    // target — D4).
    assert_eq!(task_rels(&tasks), ["outside.txt"]);
}

/// The symlink integrity check on a REAL junction (owner request of
/// 2026-12-04): the reparse buffer reads and yields the target path even
/// after the target directory is DELETED — a dangling link is a valid link;
/// the check proves only that the link's own bytes are intact.
#[test]
#[ignore = "real_fs"]
fn junction_reparse_target_reads_without_following_the_link() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let target = tempfile::tempdir().expect("target tempdir");

    make_junction(&root.join("link"), target.path());
    let check = WindowsFileExt.reparse_target(&root.join("link"));
    assert!(
        matches!(check, sg_core::SymlinkCheck::Target(ref t) if !t.is_empty()),
        "junction must yield its target, got {check:?}"
    );

    // Delete the target: the link still reads fine (dangling ≠ broken).
    drop(target);
    assert!(
        matches!(
            WindowsFileExt.reparse_target(&root.join("link")),
            sg_core::SymlinkCheck::Target(_)
        ),
        "a dangling junction is still a VALID link"
    );
}

#[test]
#[ignore = "real_fs"]
fn locked_file_passes_the_scan_and_locks_only_on_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let locked = write(root.join("locked.dat"), b"payload");
    write(root.join("free.dat"), b"data");

    // Hold the file open without FILE_SHARE_WRITE (read + write access,
    // share read only) — the classic "another process holds it" case.
    let locker = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .share_mode(FILE_SHARE_READ.0)
        .open(&locked)
        .expect("lock fixture file");

    // The scanner decides before opening (D4): the file is a normal task,
    // nothing was opened by the scan itself.
    let (tasks, skips) = collect(root);
    assert!(skips.is_empty(), "got {skips:?}");
    assert_eq!(task_rels(&tasks), ["free.dat", "locked.dat"]);

    // The Locked category is an OPEN-time outcome: a write-mode direct open
    // hits the sharing violation, mapped to SgError::Locked.
    let err = WindowsFileExt
        .open_direct(&locked, true)
        .expect_err("write open of a shared-only-read file must fail");
    assert!(matches!(err, SgError::Locked), "got {err:?}");
    // A read-mode direct open still succeeds through the share-read window.
    let mut read = WindowsFileExt
        .open_direct(&locked, false)
        .expect("read open must be allowed by FILE_SHARE_READ");
    read.close().expect("close read handle");
    drop(locker);
}
