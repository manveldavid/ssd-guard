//! Refresh pipeline on a real Windows filesystem (TESTING.md §2, invariants
//! №1–7). These tests write real files, attributes and locks on a tempdir
//! volume — never outside it — so they run only with
//! `cargo test --workspace -- --ignored` (CI runs unit + contract).
//!
//! Invariant map (TESTING.md §2):
//! 1. hash identity across every tail shape (tiny / sector / sector+1 / 5 MB);
//! 2. hardlinks survive (nlink == 2, both names read the same bytes);
//! 3. ADS survive (`file.txt:Zone.Identifier` intact);
//! 4. all four times restored to the tick (snapshot == post-refresh);
//! 5. sparse files are never targets and never grow on disk;
//! 6. NTFS-compressed files stay compressed with identical content;
//! 7. dry-run writes nothing: content and mtimes byte-identical, wear 0.
//!
//! All of this is Windows-only (windows-rs, FILE_ATTRIBUTE_*): the whole
//! file is `#![cfg(windows)]`-gated so Linux builds compile an empty test
//! crate.

#![cfg(windows)]

use std::ffi::c_void;
use std::fs;
use std::io::{Seek, SeekFrom, Write};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::MetadataExt;
use std::path::Path;
use std::time::UNIX_EPOCH;

use sg_core::manifest::{
    hasher, read_manifest, write_manifest_file, Algorithm, ManifestEntry, ManifestHeader,
    GENERATOR_ID, SCHEMA_VERSION,
};
use sg_core::passes::{self, PassChoice, PassPhase, RESULT_DONE};
use sg_core::refresh::{
    refresh_targets, RefreshDeps, RefreshOptions, RefreshOrder, RefreshOutcome, RefreshRun,
    WearStats,
};
use sg_core::traits::{BasicInfo, DiskIdentity, FileExtMeta};
use sg_core::verify::{run_verify, VerifyCategory, VerifyFileResult, VerifyOptions, VerifyResult};
use sg_win::{WindowsFileExt, WindowsProbe};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FileStandardInfo, GetFileInformationByHandleEx, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
    OPEN_EXISTING,
};
use windows::Win32::System::Ioctl::{FSCTL_SET_COMPRESSION, FSCTL_SET_SPARSE};
use windows::Win32::System::IO::DeviceIoControl;

/// COMPRESSION_FORMAT_DEFAULT for FSCTL_SET_COMPRESSION (USHORT, LE).
const COMPRESSION_FORMAT_DEFAULT: u16 = 1;
const FILE_ATTRIBUTE_COMPRESSED: u32 = 0x0000_0800;

// ---- Win32 helpers ---------------------------------------------------------

/// NUL-terminated wide string for Win32 path APIs.
fn wide(path: &Path) -> Vec<u16> {
    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    wide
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

/// Opens the file for reading WITHOUT share-write: any later write-open from
/// the refresh pipeline fails with a sharing violation (the real-world
/// "locked by another process" fixture).
fn open_locking_read(path: &Path) -> HANDLE {
    unsafe {
        CreateFileW(
            PCWSTR(wide(path).as_ptr()),
            GENERIC_READ.0,
            FILE_SHARE_READ,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        )
    }
    .expect("locking open")
}

/// Makes the file NTFS-sparse (FSCTL_SET_SPARSE).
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

/// Makes the file NTFS-compressed (FSCTL_SET_COMPRESSION); per D4 compression
/// is NOT a skip reason — an in-place rewrite must keep it.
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

/// `FILE_STANDARD_INFO` of the path: allocation size and hardlink count.
fn standard_info(path: &Path) -> FILE_STANDARD_INFO {
    let handle = open_plain(path, false);
    let mut info = FILE_STANDARD_INFO::default();
    unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            &mut info as *mut FILE_STANDARD_INFO as *mut c_void,
            std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
        )
    }
    .expect("GetFileInformationByHandleEx(FileStandardInfo)");
    unsafe {
        let _ = CloseHandle(handle);
    }
    info
}

// ---- fixture helpers -------------------------------------------------------

/// Writes `content` and flushes it to the medium. The refresh passes read
/// through `NO_BUFFERING`, so dirty cached fixture bytes must be pushed to
/// disk first — otherwise a direct read could observe pre-write content.
fn write_synced(path: &Path, content: &[u8]) {
    let mut file = fs::File::create(path).expect("create fixture");
    file.write_all(content).expect("write fixture");
    file.sync_all().expect("sync fixture to the medium");
}

/// Byte pattern of `len` bytes, distinct per offset.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Sector size of the volume hosting the temp dir (512/4096 here).
fn sector_of(dir: &Path) -> usize {
    WindowsFileExt.volume_sector_size(dir).expect("sector size") as usize
}

fn mtime_nanos(path: &Path) -> i128 {
    fs::metadata(path)
        .expect("meta")
        .modified()
        .expect("mtime")
        .duration_since(UNIX_EPOCH)
        .expect("after epoch")
        .as_nanos() as i128
}

fn blake3_hex(content: &[u8]) -> String {
    let mut hasher = hasher(Algorithm::Blake3);
    hasher.update(content);
    hasher.finalize_hex()
}

/// Creates `root/rel` with `content` and returns the verify result entry
/// (Matched, as verify would report it) plus the manifest entry (the
/// refresh expectation).
fn matched_pair(root: &Path, rel: &str, content: &[u8]) -> (VerifyFileResult, ManifestEntry) {
    write_synced(&root.join(rel), content);
    let hash = blake3_hex(content);
    let size = content.len() as u64;
    (
        VerifyFileResult {
            rel_path: rel.to_owned(),
            category: VerifyCategory::Matched,
            size,
            hash: Some(hash.clone()),
        },
        ManifestEntry {
            path: rel.to_owned(),
            size,
            mtime_unix_nanos: mtime_nanos(&root.join(rel)),
            hash,
        },
    )
}

/// Runs the driver over the given matched files with `--all` semantics (no
/// age filter — the tests pick their targets explicitly). The 1 MiB buffer
/// is the smallest CLI-expressible chunk (D2 range), so files larger than
/// 1 MiB exercise the bulk pass and smaller ones the tail pass.
fn driver_run(
    root: &Path,
    files: Vec<VerifyFileResult>,
    entries: &[ManifestEntry],
    options: RefreshOptions,
) -> RefreshRun {
    let verify = VerifyResult {
        files,
        stats: sg_core::verify::VerifyStats::default(),
        warnings: Vec::new(),
    };
    let deps = RefreshDeps {
        file_ext: &WindowsFileExt,
        root: root.to_path_buf(),
        manifest_entries: entries,
        algorithm: Algorithm::Blake3,
        manifest_path: None,
    };
    refresh_targets(&verify, &deps, options, None).expect("driver run must succeed")
}

/// `--all` options with the 1 MiB buffer; `dry_run` selects the plan mode.
fn all_options(dry_run: bool) -> RefreshOptions {
    RefreshOptions {
        all: true,
        dry_run,
        buffer_mib: 1,
        ..RefreshOptions::default()
    }
}

/// Like [`driver_run`], but with a manifest path for the `last_refreshed`
/// stamp (used by the resume test that asserts the stamping rules).
fn driver_run_stamping(
    root: &Path,
    files: Vec<VerifyFileResult>,
    entries: &[ManifestEntry],
    manifest_path: &Path,
    options: RefreshOptions,
) -> RefreshRun {
    let verify = VerifyResult {
        files,
        stats: sg_core::verify::VerifyStats::default(),
        warnings: Vec::new(),
    };
    let deps = RefreshDeps {
        file_ext: &WindowsFileExt,
        root: root.to_path_buf(),
        manifest_entries: entries,
        algorithm: Algorithm::Blake3,
        manifest_path: Some(manifest_path.to_path_buf()),
    };
    refresh_targets(&verify, &deps, options, None).expect("driver run must succeed")
}

/// Seeds a minimal valid manifest file at `root/.ssd-guard/manifest.jsonl`
/// (needed when a test asserts the `last_refreshed` stamp).
fn seed_manifest(root: &Path, entries: &[ManifestEntry]) -> std::path::PathBuf {
    let path = root
        .join(sg_core::MANIFEST_DIR_NAME)
        .join(sg_core::MANIFEST_FILE_NAME);
    let header = ManifestHeader {
        v: SCHEMA_VERSION,
        algorithm: Algorithm::Blake3,
        identity: DiskIdentity {
            serial: "REALFS".to_owned(),
            size_bytes: None,
            label: None,
        },
        created: "2026-06-01T00:00:00Z".to_owned(),
        last_verified: Some("2026-06-01T00:00:00Z".to_owned()),
        last_refreshed: None,
        generator: GENERATOR_ID.to_owned(),
    };
    write_manifest_file(&path, &header, entries).expect("seed manifest");
    path
}

/// The four times + attributes of `path`, through the D3 snapshot API.
fn basic_of(path: &Path) -> BasicInfo {
    let mut file = WindowsFileExt.open_direct(path, false).expect("open");
    let info = WindowsFileExt
        .snapshot_basic(&file.handle())
        .expect("snapshot");
    file.close().expect("close");
    info
}

// ---- invariant 1: hash identity across all tail shapes ----------------------

#[test]
#[ignore = "real_fs"]
fn inv1_hash_identity_across_all_tail_shapes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let sector = sector_of(root);

    // Tiny (< sector, tail-only), exactly one sector, sector+1 (bulk + 1-byte
    // tail) and 5 MB (many bulk chunks + a big non-sector-aligned tail).
    let sizes = [5usize, sector, sector + 1, 5 * 1024 * 1024];
    let mut files = Vec::new();
    let mut entries = Vec::new();
    let mut originals: Vec<(String, Vec<u8>)> = Vec::new();
    for (i, size) in sizes.iter().enumerate() {
        let content = pattern(*size);
        let rel = format!("file{i}.bin");
        let (file, entry) = matched_pair(root, &rel, &content);
        originals.push((rel.clone(), content));
        files.push(file);
        entries.push(entry);
    }

    let run = driver_run(root, files, &entries, all_options(false));
    let results = &run.results;

    let mut total = 0u64;
    for (i, (rel, content)) in originals.iter().enumerate() {
        let result = &results[i];
        assert_eq!(result.rel_path, *rel);
        assert_eq!(
            result.outcome,
            RefreshOutcome::Refreshed {
                bytes_written: content.len() as u64
            },
            "invariant 1: {rel} must refresh cleanly"
        );
        assert_eq!(
            result.hash_after.as_deref(),
            Some(blake3_hex(content).as_str()),
            "invariant 1: BLAKE3 before == after for {rel}"
        );
        // Content byte-identical after the in-place rewrite.
        let on_disk = fs::read(root.join(rel)).expect("read back");
        assert_eq!(&on_disk, content, "invariant 1: {rel} byte-identical");
        total += content.len() as u64;
    }
    assert_eq!(
        run.wear,
        WearStats {
            bytes_written: total
        },
        "invariant 1: wear counts every rewritten byte"
    );
}

// ---- invariant 2: hardlinks survive -----------------------------------------

#[test]
#[ignore = "real_fs"]
fn inv2_hardlink_survives_with_both_names_intact() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let content = pattern(300 * 1024); // bulk chunks + tail
    let (file, entry) = matched_pair(root, "data.bin", &content);
    fs::hard_link(root.join("data.bin"), root.join("alias.bin")).expect("hard_link");

    let run = driver_run(root, vec![file], &[entry], all_options(false));

    assert!(matches!(
        run.results[0].outcome,
        RefreshOutcome::Refreshed { bytes_written } if bytes_written == 300 * 1024
    ));
    assert_eq!(run.wear.bytes_written, 300 * 1024);
    // Same File ID → still one file with two links (D1: no temp+rename).
    assert_eq!(
        standard_info(&root.join("data.bin")).NumberOfLinks,
        2,
        "invariant 2: nlink must stay 2"
    );
    // Both names read identical, unchanged bytes.
    let through_main = fs::read(root.join("data.bin")).expect("read main");
    let through_alias = fs::read(root.join("alias.bin")).expect("read alias");
    assert_eq!(through_main, content);
    assert_eq!(through_alias, content);
}

// ---- invariant 3: ADS survive -----------------------------------------------

#[test]
#[ignore = "real_fs"]
fn inv3_alternate_data_stream_survives() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let content = pattern(64 * 1024 + 17); // bulk + sub-sector tail
    let path = root.join("file.txt");
    write_synced(&path, &content);
    // The ADS goes on before the expectation is captured: writing a stream
    // bumps the base file's mtime, and the recheck must see the final state.
    let ads = root.join("file.txt:Zone.Identifier");
    let ads_content = b"[ZoneTransfer]\r\nZoneId=3\r\n";
    write_synced(&ads, ads_content);

    let hash = blake3_hex(&content);
    let file = VerifyFileResult {
        rel_path: "file.txt".to_owned(),
        category: VerifyCategory::Matched,
        size: content.len() as u64,
        hash: Some(hash.clone()),
    };
    let entry = ManifestEntry {
        path: "file.txt".to_owned(),
        size: content.len() as u64,
        mtime_unix_nanos: mtime_nanos(&path),
        hash,
    };

    let run = driver_run(root, vec![file], &[entry], all_options(false));

    assert!(matches!(
        run.results[0].outcome,
        RefreshOutcome::Refreshed { .. }
    ));
    assert_eq!(
        fs::read(&ads).expect("read ADS"),
        ads_content,
        "invariant 3: Zone.Identifier must survive the rewrite"
    );
    assert_eq!(fs::read(&path).expect("read main"), content);
}

// ---- invariant 4: all four times restored to the tick ------------------------

#[test]
#[ignore = "real_fs"]
fn inv4_all_four_times_restored_to_the_tick() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let sector = sector_of(root);
    let content = pattern(2 * sector + 7);
    let (file, entry) = matched_pair(root, "times.bin", &content);
    let path = root.join("times.bin");

    let before = basic_of(&path);
    let run = driver_run(root, vec![file], &[entry], all_options(false));
    assert!(matches!(
        run.results[0].outcome,
        RefreshOutcome::Refreshed { .. }
    ));
    let after = basic_of(&path);

    // Exact equality: created/accessed/modified/changed (100 ns ticks) and
    // the attributes ride the same restore call (D3).
    assert_eq!(
        after, before,
        "invariant 4: snapshot must be restored exactly"
    );
    assert_eq!(fs::read(&path).expect("read"), content);
}

// ---- invariant 5: sparse files are never targets -----------------------------

#[test]
#[ignore = "real_fs"]
fn inv5_sparse_file_is_not_a_target_and_does_not_grow() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let manifest_path = root.join(".ssd-guard").join("manifest.jsonl");

    // Sparse fixture: 64 KB written at 0 and at 1 MiB, a hole in between
    // (the sparse flag goes on before the data so the hole stays a hole).
    let sparse_path = root.join("sparse.bin");
    fs::File::create(&sparse_path).expect("create sparse");
    make_sparse(&sparse_path);
    let head = pattern(64 * 1024);
    let tail = pattern(64 * 1024);
    {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .open(&sparse_path)
            .expect("open sparse");
        file.write_all(&head).expect("write head");
        file.seek(SeekFrom::Start(1024 * 1024)).expect("seek");
        file.write_all(&tail).expect("write tail");
        file.sync_all().expect("sync sparse");
    }
    let allocation_before = standard_info(&sparse_path).AllocationSize;

    // A normal companion file that verify matches on the second pass.
    let normal = pattern(100 * 1024);
    write_synced(&root.join("normal.bin"), &normal);

    // Two verify passes: the first creates the baseline (New), the second
    // reports normal.bin as Matched and sparse.bin as Skipped(Sparse) (D4:
    // never opened).
    let probe = WindowsProbe::new();
    let options = VerifyOptions::new(&WindowsFileExt, &probe);
    run_verify(root, &manifest_path, options).expect("verify 1");
    let probe = WindowsProbe::new();
    let second = run_verify(
        root,
        &manifest_path,
        VerifyOptions::new(&WindowsFileExt, &probe),
    )
    .expect("verify 2");

    let sparse_entry = second
        .result
        .files
        .iter()
        .find(|f| f.rel_path == "sparse.bin")
        .expect("sparse reported");
    assert_eq!(
        sparse_entry.category,
        VerifyCategory::Skipped(sg_core::SkipReason::Sparse),
        "invariant 5: verify must skip sparse before opening"
    );
    assert!(second
        .result
        .files
        .iter()
        .any(|f| f.rel_path == "normal.bin" && f.category == VerifyCategory::Matched));

    // The driver must not pick sparse.bin up — only verify-Matched files are
    // targets, and sparse never got that far.
    let run = driver_run(
        root,
        second.result.files.clone(),
        &sg_core::manifest::read_manifest(&manifest_path)
            .expect("manifest")
            .1,
        all_options(false),
    );
    assert_eq!(run.results.len(), 1, "only normal.bin is a target: {run:?}");
    assert_eq!(run.results[0].rel_path, "normal.bin");
    assert_eq!(run.wear.bytes_written, 100 * 1024);

    // Invariant 5: the allocation did not grow and the data is intact.
    let allocation_after = standard_info(&sparse_path).AllocationSize;
    assert_eq!(
        allocation_after, allocation_before,
        "invariant 5: sparse allocation must not grow"
    );
    let mut on_disk = fs::read(&sparse_path).expect("read sparse");
    on_disk.truncate(1024 * 1024 + tail.len());
    assert_eq!(&on_disk[..head.len()], &head[..]);
    assert_eq!(&on_disk[1024 * 1024..], &tail[..]);
}

// ---- invariant 6: compressed stays compressed --------------------------------

#[test]
#[ignore = "real_fs"]
fn inv6_compressed_file_stays_compressed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let manifest_path = root.join(".ssd-guard").join("manifest.jsonl");

    // Compressible content (long zero runs) so NTFS actually compresses it.
    let mut content = vec![0u8; 200 * 1024];
    for (i, byte) in content.iter_mut().enumerate() {
        if i % 4096 == 0 {
            *byte = (i / 4096) as u8;
        }
    }
    write_synced(&root.join("packed.bin"), &content);
    make_compressed(&root.join("packed.bin"));
    let attrs = fs::metadata(root.join("packed.bin"))
        .expect("meta")
        .file_attributes();
    assert_ne!(
        attrs & FILE_ATTRIBUTE_COMPRESSED,
        0,
        "fixture must really be compressed"
    );

    // Baseline, then a Matched pass (compressed is NOT a D4 skip).
    let probe = WindowsProbe::new();
    run_verify(
        root,
        &manifest_path,
        VerifyOptions::new(&WindowsFileExt, &probe),
    )
    .expect("verify 1");
    let probe = WindowsProbe::new();
    let second = run_verify(
        root,
        &manifest_path,
        VerifyOptions::new(&WindowsFileExt, &probe),
    )
    .expect("verify 2");
    assert!(second
        .result
        .files
        .iter()
        .any(|f| f.rel_path == "packed.bin" && f.category == VerifyCategory::Matched));

    let entries = sg_core::manifest::read_manifest(&manifest_path)
        .expect("manifest")
        .1;
    let run = driver_run(
        root,
        second.result.files.clone(),
        &entries,
        all_options(false),
    );
    assert!(matches!(
        run.results[0].outcome,
        RefreshOutcome::Refreshed { bytes_written } if bytes_written == 200 * 1024
    ));

    let attrs = fs::metadata(root.join("packed.bin"))
        .expect("meta")
        .file_attributes();
    assert_ne!(
        attrs & FILE_ATTRIBUTE_COMPRESSED,
        0,
        "invariant 6: compression attribute must survive"
    );
    assert_eq!(
        fs::read(root.join("packed.bin")).expect("read"),
        content,
        "invariant 6: content byte-identical"
    );
}

// ---- invariant 7: dry-run = zero writes --------------------------------------

#[test]
#[ignore = "real_fs"]
fn inv7_dry_run_writes_nothing_and_counts_no_wear() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let sector = sector_of(root);

    let mut files = Vec::new();
    let mut entries = Vec::new();
    let mut originals: Vec<(String, Vec<u8>, i128)> = Vec::new();
    for (i, size) in [5usize, sector + 1, 300 * 1024].iter().enumerate() {
        let content = pattern(*size);
        let rel = format!("dry{i}.bin");
        let (file, entry) = matched_pair(root, &rel, &content);
        let mtime = mtime_nanos(&root.join(&rel));
        originals.push((rel.clone(), content, mtime));
        files.push(file);
        entries.push(entry);
    }
    // A file held open without share-write: in dry-run nothing is opened, so
    // the lock is invisible (documented v1 limitation) and the file must
    // still not be touched.
    let locked_content = pattern(77);
    write_synced(&root.join("dry_locked.bin"), &locked_content);
    let locked_mtime = mtime_nanos(&root.join("dry_locked.bin"));
    let (locked_file, locked_entry) = {
        let hash = blake3_hex(&locked_content);
        (
            VerifyFileResult {
                rel_path: "dry_locked.bin".to_owned(),
                category: VerifyCategory::Matched,
                size: locked_content.len() as u64,
                hash: Some(hash.clone()),
            },
            ManifestEntry {
                path: "dry_locked.bin".to_owned(),
                size: locked_content.len() as u64,
                mtime_unix_nanos: locked_mtime,
                hash,
            },
        )
    };
    files.push(locked_file);
    entries.push(locked_entry);
    let _lock_handle = open_locking_read(&root.join("dry_locked.bin"));

    let run = driver_run(root, files, &entries, all_options(true));
    let results = &run.results;

    assert_eq!(results.len(), 4);
    for ((rel, content, mtime), result) in originals.iter().zip(results.iter()) {
        assert_eq!(result.rel_path, *rel);
        assert_eq!(
            result.outcome,
            RefreshOutcome::WouldRefresh {
                bytes_planned: content.len() as u64
            },
            "invariant 7: dry-run plans, never claims Refreshed ({rel})"
        );
        assert_eq!(result.hash_after, None);
        // Content and mtime byte-identical.
        assert_eq!(
            fs::read(root.join(rel)).expect("read"),
            *content,
            "invariant 7: {rel} content untouched"
        );
        assert_eq!(
            mtime_nanos(&root.join(rel)),
            *mtime,
            "invariant 7: {rel} mtime untouched"
        );
    }
    // The locked file also plans (no open → no Locked detection), untouched.
    assert_eq!(
        results[3].outcome,
        RefreshOutcome::WouldRefresh { bytes_planned: 77 }
    );
    assert_eq!(
        fs::read(root.join("dry_locked.bin")).expect("read"),
        locked_content
    );
    assert_eq!(mtime_nanos(&root.join("dry_locked.bin")), locked_mtime);
    assert_eq!(
        run.wear,
        WearStats { bytes_written: 0 },
        "invariant 7: wear stays 0"
    );
}

// ---- invariant 8: wear-guard stops cleanly, keeps the stamps -----------------

#[test]
#[ignore = "real_fs"]
fn inv8_wear_guard_stops_cleanly_and_keeps_the_journal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // Step-12 fix regression guard: this invariant runs at parallel=2 (the
    // configuration where the original pre-start counter check raced and let
    // every file through). Equal-size files with the budget equal to exactly
    // ONE file make the count deterministic under the budget reservation:
    // the first CAS reservation wins, every other file is refused — the
    // written file's identity depends on the scheduler, the invariant does
    // not. Tail-only sizes keep bytes_written == file size.
    let size = 128 * 1024usize;
    let names = ["w0.bin", "w1.bin", "w2.bin"];
    let mut files = Vec::new();
    let mut entries = Vec::new();
    let mut originals: Vec<(String, Vec<u8>)> = Vec::new();
    for rel in names {
        let content = pattern(size);
        let (file, entry) = matched_pair(root, rel, &content);
        originals.push((rel.to_string(), content));
        files.push(file);
        entries.push(entry);
    }
    let budget = size as u64; // fits exactly one file

    let run = driver_run(
        root,
        files,
        &entries,
        RefreshOptions {
            all: true,
            parallel: 2, // the racy configuration — now safe via reservation
            max_writes: Some(budget),
            buffer_mib: 1,
            ..RefreshOptions::default()
        },
    );

    assert!(
        run.stopped_by_wear_guard,
        "the budget covers one of three files; the rest must be refused"
    );
    assert_eq!(run.processed_of_total, (1, 3), "exactly one file started");
    assert_eq!(
        run.wear.bytes_written, budget,
        "wear == budget, never above"
    );
    assert_eq!(run.results.len(), 1);
    assert!(matches!(
        run.results[0].outcome,
        RefreshOutcome::Refreshed { bytes_written } if bytes_written == 128 * 1024
    ));
    let written_rel = run.results[0].rel_path.as_str();
    assert!(
        names.contains(&written_rel),
        "the winner is one of the targets: {written_rel}"
    );
    // The stopped pass keeps its stamps in the store (the continuation
    // progress): exactly the written file carries a `done` stamp, the other
    // two targets are unrecorded (the run never reached them).
    let store_path = passes::passes_path(root);
    assert!(store_path.is_file(), "a stopped pass keeps the store");
    let state = passes::latest_pass(root, PassPhase::Refresh)
        .expect("store readable")
        .expect("the stopped pass is recorded");
    let stamped: Vec<&str> = state
        .results
        .iter()
        .filter(|(_, result)| result.as_str() == RESULT_DONE)
        .map(|(path, _)| path.as_str())
        .collect();
    assert_eq!(
        stamped,
        [written_rel],
        "exactly the written file is stamped"
    );
    assert_eq!(
        run.pass
            .as_ref()
            .map(|facts| (facts.stamped, facts.total, facts.complete)),
        Some((1, 3, false)),
        "the coverage facts report 1 of 3, unfinished"
    );
    // Every file is still byte-identical (D1: only own bytes rewritten).
    for (rel, content) in &originals {
        assert_eq!(fs::read(root.join(rel)).expect("read"), *content);
    }
}

// ---- invariant 9: resume by the pass store after an interruption -------------

#[test]
#[ignore = "real_fs"]
fn inv9_resume_processes_each_file_exactly_once_and_stamps_the_manifest() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let sizes = [100 * 1024usize, 200 * 1024, 300 * 1024, 400 * 1024];
    let mut files = Vec::new();
    let mut entries = Vec::new();
    let mut originals: Vec<(String, Vec<u8>)> = Vec::new();
    for (i, size) in sizes.iter().enumerate() {
        let content = pattern(*size);
        let rel = format!("r{i}.bin");
        let (file, entry) = matched_pair(root, &rel, &content);
        originals.push((rel.clone(), content));
        files.push(file);
        entries.push(entry);
    }
    let manifest_path = seed_manifest(root, &entries);

    // "Interruption": the first run gets a budget that fits exactly r0+r1,
    // so it stops cleanly with its stamps still in the store.
    let first = driver_run_stamping(
        root,
        files.clone(),
        &entries,
        &manifest_path,
        RefreshOptions {
            all: true,
            order: RefreshOrder::Path,
            parallel: 1,
            max_writes: Some((sizes[0] + sizes[1]) as u64),
            buffer_mib: 1,
            ..RefreshOptions::default()
        },
    );
    assert!(first.stopped_by_wear_guard);
    assert_eq!(first.processed_of_total, (2, 4));
    // An interrupted run does not stamp the manifest.
    assert_eq!(
        read_manifest(&manifest_path)
            .expect("read")
            .0
            .last_refreshed,
        None,
        "no stamp while interrupted"
    );

    // The resume run: each remaining file processed exactly once — r0/r1 are
    // skipped by the store (stamped by the interrupted pass X) and absent
    // from the results. `--continue` semantics = `PassChoice::Auto`.
    let second = driver_run_stamping(
        root,
        files,
        &entries,
        &manifest_path,
        RefreshOptions {
            all: true,
            order: RefreshOrder::Path,
            parallel: 1,
            pass: Some(PassChoice::Auto),
            buffer_mib: 1,
            ..RefreshOptions::default()
        },
    );
    assert!(!second.stopped_by_wear_guard);
    assert!(second.journal_used_resume);
    assert_eq!(second.processed_of_total, (2, 4));
    let second_rels: Vec<&str> = second.results.iter().map(|r| r.rel_path.as_str()).collect();
    assert_eq!(second_rels, ["r2.bin", "r3.bin"], "r0/r1 were already done");

    // Exactly-once: the two result sets partition the target set.
    let mut all_done: Vec<&str> = first
        .results
        .iter()
        .chain(second.results.iter())
        .map(|r| r.rel_path.as_str())
        .collect();
    all_done.sort_unstable();
    assert_eq!(all_done, ["r0.bin", "r1.bin", "r2.bin", "r3.bin"]);

    // Success cleanup: the coverage record STAYS (the store is the per-file
    // record of the two long phases) and the manifest stamp carries the
    // continued pass date.
    assert!(
        passes::store_exists(root),
        "the completed pass keeps its coverage record"
    );
    let final_state = passes::latest_pass(root, PassPhase::Refresh)
        .expect("store readable")
        .expect("the continued pass is recorded");
    for rel in ["r0.bin", "r1.bin", "r2.bin", "r3.bin"] {
        assert_eq!(
            final_state.results.get(rel).map(String::as_str),
            Some(RESULT_DONE),
            "every target stamped done of pass X: {rel}"
        );
    }
    let (header, _) = read_manifest(&manifest_path).expect("read 2");
    assert_eq!(
        header.last_refreshed.as_deref(),
        Some(final_state.pass.as_str()),
        "full success stamps the pass date"
    );
    // Contents intact everywhere (D1).
    for (rel, content) in &originals {
        assert_eq!(fs::read(root.join(rel)).expect("read"), *content);
    }
}

// ---- invariant 10: Locked is skipped, never a wear-guard stop ------------------

#[test]
#[ignore = "real_fs"]
fn inv10_locked_file_is_skipped_without_a_wear_guard_stop() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let held = pattern(50 * 1024);
    let free = pattern(70 * 1024);
    let (held_file, held_entry) = matched_pair(root, "l0.bin", &held);
    let (free_file, free_entry) = matched_pair(root, "l1.bin", &free);
    let _lock_handle = open_locking_read(&root.join("l0.bin"));

    let run = driver_run(
        root,
        vec![held_file, free_file],
        &[held_entry, free_entry],
        RefreshOptions {
            all: true,
            order: RefreshOrder::Path,
            parallel: 1,
            buffer_mib: 1,
            ..RefreshOptions::default()
        },
    );

    assert_eq!(run.results.len(), 2);
    assert_eq!(
        run.results[0].outcome,
        RefreshOutcome::Skipped(sg_core::SkipReason::Locked)
    );
    assert!(matches!(
        run.results[1].outcome,
        RefreshOutcome::Refreshed { .. }
    ));
    // Locked is an ordinary skip: not a wear-guard stop (exit 7 territory).
    assert!(!run.stopped_by_wear_guard);
    assert_eq!(run.wear.bytes_written, 70 * 1024);
    // Success cleanup happened despite the skip: the locked file carries a
    // `locked` resolution (never blocks completion), the written one a stamp.
    assert!(passes::store_exists(root));
    let state = passes::latest_pass(root, PassPhase::Refresh)
        .expect("store readable")
        .expect("the pass is recorded");
    assert_eq!(
        state.results.get("l0.bin").map(String::as_str),
        Some("locked"),
        "locked is a resolution, not a stamp"
    );
    assert_eq!(
        state.results.get("l1.bin").map(String::as_str),
        Some(RESULT_DONE)
    );
    assert_eq!(state.results.len(), 2, "the pass is complete");
    // The locked file is untouched.
    assert_eq!(fs::read(root.join("l0.bin")).expect("read"), held);
    assert_eq!(fs::read(root.join("l1.bin")).expect("read"), free);
}

// ---- invariant 11: Corrupted excluded, --force rewrites knowingly --------------

#[test]
#[ignore = "real_fs"]
fn inv11_corrupted_excluded_without_force_and_rewritten_with_force() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let content = pattern(100 * 1024);
    let path = root.join("c0.bin");
    write_synced(&path, &content);
    let entry_mtime = mtime_nanos(&path);
    let stale_hash = blake3_hex(&content);

    // Bit rot: same size, different byte — and the mtime restored to the
    // manifest value, so the refresh recheck sees the expected metadata.
    let mut corrupt = content.clone();
    corrupt[0] ^= 0xFF;
    write_synced(&path, &corrupt);
    let f = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open");
    f.set_modified(UNIX_EPOCH + std::time::Duration::from_nanos(entry_mtime as u64))
        .expect("restore mtime");
    drop(f);

    // verify would classify it Corrupted (same declared size, hash differs).
    let corrupt_file = VerifyFileResult {
        rel_path: "c0.bin".to_owned(),
        category: VerifyCategory::Corrupted,
        size: corrupt.len() as u64,
        hash: Some(blake3_hex(&corrupt)),
    };
    let stale_entry = ManifestEntry {
        path: "c0.bin".to_owned(),
        size: corrupt.len() as u64,
        mtime_unix_nanos: entry_mtime,
        hash: stale_hash.clone(),
    };

    // Without force: not a target — content and mtime untouched.
    let plain = driver_run(
        root,
        vec![corrupt_file.clone()],
        std::slice::from_ref(&stale_entry),
        RefreshOptions {
            all: true,
            order: RefreshOrder::Path,
            buffer_mib: 1,
            ..RefreshOptions::default()
        },
    );
    assert!(
        plain.results.is_empty(),
        "D5: corrupted data is never rewritten without --force"
    );
    assert_eq!(plain.processed_of_total, (0, 0));
    assert_eq!(fs::read(&path).expect("read"), corrupt);
    assert_eq!(mtime_nanos(&path), entry_mtime);
    // The (empty) pass completed cleanly: the excluded file carries its
    // `corrupted` resolution, the pass is complete, nothing was stamped.
    let plain_state = passes::latest_pass(root, PassPhase::Refresh)
        .expect("store readable")
        .expect("the pass is recorded");
    assert_eq!(
        plain_state.results.get("c0.bin").map(String::as_str),
        Some("corrupted"),
        "the D5 exclusion is recorded as a resolution"
    );

    // With force: rewritten knowingly; the outcome stays CorruptedAfterRewrite
    // and the bytes on disk are still the corrupt ones (same bytes, D1).
    let forced = driver_run(
        root,
        vec![corrupt_file],
        std::slice::from_ref(&stale_entry),
        RefreshOptions {
            all: true,
            force: true,
            order: RefreshOrder::Path,
            buffer_mib: 1,
            ..RefreshOptions::default()
        },
    );
    assert_eq!(forced.results.len(), 1);
    assert!(matches!(
        forced.results[0].outcome,
        RefreshOutcome::CorruptedAfterRewrite { bytes_written } if bytes_written == 100 * 1024
    ));
    assert_ne!(
        forced.results[0].hash_after.as_deref(),
        Some(stale_hash.as_str()),
        "the §7 re-verify keeps reporting the corruption"
    );
    assert_eq!(fs::read(&path).expect("read 2"), corrupt);
    assert!(passes::store_exists(root));
    let forced_state = passes::latest_pass(root, PassPhase::Refresh)
        .expect("store readable")
        .expect("the forced pass is recorded");
    assert_eq!(
        forced_state.results.get("c0.bin").map(String::as_str),
        Some(RESULT_DONE),
        "the knowingly rewritten file is stamped"
    );
}

// ---- invariant 12: RAM-constancy — the buffer never tracks the file size -------

#[test]
#[ignore = "real_fs"]
fn inv12_large_file_streams_through_the_fixed_small_buffer() {
    // The buffer-size observation itself lives in the sg-core unit test
    // (`buffer_size_is_constant_regardless_of_file_size`, mock medium);
    // here the 50 MiB file proves on real direct IO that streaming through
    // 1 MiB chunks (buffer_mib = 1) refreshes correctly and hash-stable.
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let tiny_len = 1024usize;
    let huge_len = 50 * 1024 * 1024usize;

    let tiny_content = pattern(tiny_len);
    let (tiny_file, tiny_entry) = matched_pair(root, "tiny.bin", &tiny_content);

    // 50 MiB zero file (set_len + sync): cheap to build, still > 1 MiB so
    // the bulk pass runs 50 real chunk iterations.
    let huge_path = root.join("huge.bin");
    {
        let file = fs::File::create(&huge_path).expect("create huge");
        file.set_len(huge_len as u64).expect("set_len");
        file.sync_all().expect("sync huge");
    }
    let zeros = vec![0u8; huge_len];
    let huge_hash = blake3_hex(&zeros);
    let huge_file = VerifyFileResult {
        rel_path: "huge.bin".to_owned(),
        category: VerifyCategory::Matched,
        size: huge_len as u64,
        hash: Some(huge_hash.clone()),
    };
    let huge_entry = ManifestEntry {
        path: "huge.bin".to_owned(),
        size: huge_len as u64,
        mtime_unix_nanos: mtime_nanos(&huge_path),
        hash: huge_hash,
    };

    let run = driver_run(
        root,
        vec![tiny_file, huge_file],
        &[tiny_entry, huge_entry],
        RefreshOptions {
            all: true,
            order: RefreshOrder::Path,
            buffer_mib: 1,
            ..RefreshOptions::default()
        },
    );
    assert_eq!(run.results.len(), 2);
    for result in &run.results {
        assert!(
            matches!(result.outcome, RefreshOutcome::Refreshed { .. }),
            "{:?}",
            result
        );
    }
    assert_eq!(run.wear.bytes_written, (tiny_len + huge_len) as u64);
    assert!(passes::store_exists(root), "the coverage record stays");
}

// ---- bonus (real handle coverage): Locked in a real run ----------------------

#[test]
#[ignore = "real_fs"]
fn locked_file_is_skipped_and_left_untouched_in_a_real_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();

    let content = pattern(4096);
    write_synced(&root.join("held.bin"), &content);
    let mtime = mtime_nanos(&root.join("held.bin"));
    let hash = blake3_hex(&content);
    let file = VerifyFileResult {
        rel_path: "held.bin".to_owned(),
        category: VerifyCategory::Matched,
        size: content.len() as u64,
        hash: Some(hash.clone()),
    };
    let entry = ManifestEntry {
        path: "held.bin".to_owned(),
        size: content.len() as u64,
        mtime_unix_nanos: mtime,
        hash,
    };
    let _lock_handle = open_locking_read(&root.join("held.bin"));

    let run = driver_run(root, vec![file], &[entry], all_options(false));

    assert_eq!(
        run.results[0].outcome,
        RefreshOutcome::Skipped(sg_core::SkipReason::Locked)
    );
    assert_eq!(run.results[0].hash_after, None);
    assert_eq!(run.wear, WearStats { bytes_written: 0 });
    assert_eq!(fs::read(root.join("held.bin")).expect("read"), content);
    assert_eq!(mtime_nanos(&root.join("held.bin")), mtime);
}
