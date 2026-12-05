//! Linux real_fs integration: verify + refresh lifecycle on a real
//! (non-tmpfs) filesystem through the sg-linux backend (step 16 gate:
//! "verify+refresh работают на ext4-фикстуре", TESTING.md §2 style).
//! Run with `cargo test --workspace -- --ignored` on Linux (WSL is fine);
//! the temp fixture lives under $HOME (WSL2: ext4) — never tmpfs, where
//! O_DIRECT is not guaranteed.

#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};

use sg_core::refresh::{refresh_targets, RefreshDeps, RefreshOptions, RefreshOrder};
use sg_core::traits::FileExtMeta;
use sg_core::verify::{exit_code_for_result, run_verify, VerifyOptions};
use sg_core::{ExitCode, SgError};
use sg_linux::{LinuxFileExt, LinuxProbe};

/// Default manifest location for a root (the verify subcommand layout).
fn manifest_path(root: &Path) -> PathBuf {
    root.join(sg_core::MANIFEST_DIR_NAME)
        .join(sg_core::MANIFEST_FILE_NAME)
}

/// A temp directory on a REAL filesystem: $HOME first (WSL2: ext4), then
/// /tmp; tmpfs is rejected (no O_DIRECT guarantee — the step-16 gate).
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
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(path.as_os_str().as_bytes()).expect("path without NUL");
    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(c.as_ptr(), &mut stat) } != 0 {
        return false; // cannot tell → assume real FS
    }
    stat.f_type == libc::TMPFS_MAGIC
}

/// Unix nanoseconds → [`std::time::SystemTime`] (mirrors the backend's own
/// conversion for `File::set_times`).
fn system_time_from_nanos(nanos: i128) -> std::time::SystemTime {
    let epoch = std::time::UNIX_EPOCH;
    if nanos >= 0 {
        epoch
            .checked_add(std::time::Duration::from_nanos(nanos as u64))
            .expect("timestamp within SystemTime range")
    } else {
        epoch
            .checked_sub(std::time::Duration::from_nanos((-nanos) as u64))
            .expect("timestamp within SystemTime range")
    }
}

/// Builds the fixture tree: a multi-chunk bulk file, a tail-only file, an
/// empty file (refresh skips it as Empty) and a nested level for scanner
/// coverage — the REFRESH.md §2 shapes at one-block multiples.
fn build_fixture(dir: &Path) {
    std::fs::create_dir_all(dir).expect("root");
    let sector = LinuxFileExt
        .volume_sector_size(dir)
        .expect("volume block size") as usize;

    // 2.5 sectors: one bulk chunk + a tail.
    let mut bulk: Vec<u8> = (0..sector * 2 + 13).map(|i| (i % 251) as u8).collect();
    bulk[0] = 0xB7;
    std::fs::write(dir.join("bulk.bin"), &bulk).expect("bulk");

    // Small tail-only file (sector + a few bytes).
    let tail: Vec<u8> = (0..sector + 5).map(|i| (i % 249) as u8).collect();
    std::fs::write(dir.join("tail.bin"), &tail).expect("tail");

    // Empty file: verify hashes it (New/Matched), refresh skips it (Empty).
    std::fs::File::create(dir.join("empty.bin")).expect("empty");

    // Deep directory level.
    std::fs::create_dir_all(dir.join("nested")).expect("nested");
    let deep: Vec<u8> = (0..sector * 3).map(|i| (i % 240) as u8).collect();
    std::fs::write(dir.join("nested/deep.bin"), &deep).expect("deep");
}

/// The refresh options of the lifecycle passes (`--all`: the age filter is
/// deliberately bypassed — the point is the O_DIRECT pipeline, not aging).
fn refresh_options() -> RefreshOptions {
    RefreshOptions {
        all: true,
        age_months: None,
        dry_run: false,
        parallel: 1,
        buffer_mib: 1,
        order: RefreshOrder::Path,
        force: false,
        max_writes: None,
        resume: None,
    }
}

/// Skips the test body when no real filesystem is available (tmpfs CI);
/// binds `$dir` to the fixture directory.
macro_rules! real_fs {
    ($dir:ident) => {
        let Some($dir) = real_fs_tempdir() else {
            eprintln!("skipped: temp location is tmpfs (no O_DIRECT guarantee)");
            return;
        };
    };
}

/// The full step-16 lifecycle on a real Linux filesystem:
/// fresh verify (creates the manifest) → refresh --all (O_DIRECT rewrite,
/// same offsets, mtime restored) → verify all Matched → real corruption
/// (bit rot: same size + mtime, different hash) → verify exit 2 → refresh
/// excludes the corrupted file (D5).
#[test]
#[ignore = "real_fs: verify+refresh lifecycle on a real Linux filesystem"]
fn verify_and_refresh_lifecycle_on_real_fs() {
    real_fs!(dir);
    build_fixture(dir.path());
    let root = dir.path().to_path_buf();
    let file_ext = LinuxFileExt;
    let probe = LinuxProbe::new();
    let manifest = manifest_path(&root);

    // --- 1. Fresh verify: manifest created, everything New, exit 0.
    let options = VerifyOptions::new(&file_ext, &probe);
    let run = run_verify(&root, &manifest, options).expect("fresh verify");
    assert!(run.fresh, "first pass creates the manifest");
    assert_eq!(
        exit_code_for_result(&run.result),
        ExitCode::Success,
        "fresh pass is clean"
    );
    assert_eq!(run.result.stats.total, 4, "all fixture files reported");
    assert!(run.identity.is_some(), "volume identity resolved");

    // --- 1b. Second verify: the fresh baseline now reports everything
    //         Matched — refresh targets Matched files only (REFRESH §9).
    let options = VerifyOptions::new(&file_ext, &probe);
    let run_matched = run_verify(&root, &manifest, options).expect("matched verify");
    assert_eq!(run_matched.result.stats.matched, 4);

    // --- 2. Refresh --all: the three non-empty files rewritten in place
    //       through O_DIRECT; the empty one skipped (Empty, REFRESH §9).
    let (header, entries) = sg_core::manifest::read_manifest(&manifest).expect("manifest");
    let deps = RefreshDeps {
        file_ext: &file_ext,
        root: root.clone(),
        manifest_entries: &entries,
        algorithm: header.algorithm,
        manifest_path: Some(manifest.clone()),
    };
    let refresh =
        refresh_targets(&run_matched.result, &deps, refresh_options(), None).expect("refresh pass");
    assert!(!refresh.stopped_by_wear_guard);
    assert_eq!(refresh.results.len(), 4, "every target reported");
    for result in &refresh.results {
        if result.rel_path == "empty.bin" {
            assert!(matches!(
                result.outcome,
                sg_core::refresh::RefreshOutcome::Skipped(sg_core::traits::SkipReason::Empty)
            ));
        } else {
            assert!(
                matches!(
                    result.outcome,
                    sg_core::refresh::RefreshOutcome::Refreshed { .. }
                ),
                "{} must refresh: {:?}",
                result.rel_path,
                result.outcome
            );
        }
    }
    assert!(refresh.wear.bytes_written > 0, "bytes physically written");

    // --- 3. Second verify: all Matched (exit 0) — a restored mtime is the
    //       only way nothing reports as Changed after a rewrite (D3).
    let options = VerifyOptions::new(&file_ext, &probe);
    let run2 = run_verify(&root, &manifest, options).expect("verify after refresh");
    assert_eq!(run2.result.stats.matched, 4, "everything matched again");
    assert_eq!(run2.result.stats.changed, 0, "mtime preserved by restore");
    assert_eq!(exit_code_for_result(&run2.result), ExitCode::Success);

    // --- 4. Real corruption: flip a byte, keep size + mtime (bit rot).
    let victim = root.join("bulk.bin");
    let before_meta = std::fs::metadata(&victim).expect("meta");
    let mut data = std::fs::read(&victim).expect("read");
    data[0] ^= 0xFF;
    std::fs::write(&victim, &data).expect("corrupt");
    // Restore the original mtime (the std write bumped it) so the case is
    // genuinely "hash mismatch with matching metadata" (D5). std's
    // File::set_times is the futimens wrapper — same mechanism as
    // LinuxFileExt::restore_basic.
    let mtime = before_meta.modified().expect("mtime");
    let nanos = mtime
        .duration_since(std::time::UNIX_EPOCH)
        .expect("post-epoch")
        .as_nanos() as i128;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&victim)
        .expect("open for times");
    let times = std::fs::FileTimes::new()
        .set_accessed(std::time::UNIX_EPOCH)
        .set_modified(system_time_from_nanos(nanos));
    file.set_times(times).expect("mtime restore");

    let options = VerifyOptions::new(&file_ext, &probe);
    let run3 = run_verify(&root, &manifest, options).expect("verify after corruption");
    assert_eq!(run3.result.stats.corrupted, 1, "bit rot detected");
    assert_eq!(
        exit_code_for_result(&run3.result),
        ExitCode::CorruptedFound,
        "corruption → exit 2"
    );

    // --- 5. Refresh excludes the corrupted file (D5 — it is not a target
    //       without --force) and refreshes the healthy ones.
    let (header, entries) = sg_core::manifest::read_manifest(&manifest).expect("manifest 2");
    let deps = RefreshDeps {
        file_ext: &file_ext,
        root: root.clone(),
        manifest_entries: &entries,
        algorithm: header.algorithm,
        manifest_path: Some(manifest.clone()),
    };
    let refresh2 =
        refresh_targets(&run3.result, &deps, refresh_options(), None).expect("refresh pass 2");
    assert!(
        refresh2.results.iter().all(|r| r.rel_path != "bulk.bin"),
        "corrupted file not a target (D5): {:?}",
        refresh2.results
    );
    assert!(
        refresh2.results.iter().any(|r| r.rel_path == "tail.bin"
            && matches!(
                r.outcome,
                sg_core::refresh::RefreshOutcome::Refreshed { .. }
            )),
        "the healthy files still refresh"
    );
    // The corrupted byte survived untouched (D5: refresh never heals).
    let after = std::fs::read(&victim).expect("read after");
    assert_eq!(after[0], data[0], "corrupted byte left as is");
}

/// Wear guard + dry-run on the Linux backend: `--dry-run` writes nothing
/// (hashes, decisions, zero bytes — TESTING.md §2 #7) and `--max-writes`
/// below the total stops the pass (exit-7 semantics at the core level).
#[test]
#[ignore = "real_fs: dry-run and wear guard on a real Linux filesystem"]
fn dry_run_writes_nothing_and_wear_guard_stops() {
    real_fs!(dir);
    build_fixture(dir.path());
    let root = dir.path().to_path_buf();
    let file_ext = LinuxFileExt;
    let probe = LinuxProbe::new();
    let manifest = manifest_path(&root);

    let options = VerifyOptions::new(&file_ext, &probe);
    let run = run_verify(&root, &manifest, options).expect("fresh verify");
    let total_bytes = run.result.stats.bytes_read;

    // Second verify: everything Matched (refresh targets Matched only).
    let options = VerifyOptions::new(&file_ext, &probe);
    let run_matched = run_verify(&root, &manifest, options).expect("matched verify");
    assert_eq!(run_matched.result.stats.matched, 4);

    // Dry run: the three files planned, the empty one skipped, zero writes.
    let (header, entries) = sg_core::manifest::read_manifest(&manifest).expect("manifest");
    let deps = RefreshDeps {
        file_ext: &file_ext,
        root: root.clone(),
        manifest_entries: &entries,
        algorithm: header.algorithm,
        manifest_path: Some(manifest.clone()),
    };
    let mut dry = refresh_options();
    dry.dry_run = true;
    let refresh = refresh_targets(&run_matched.result, &deps, dry, None).expect("dry run");
    assert_eq!(refresh.wear.bytes_written, 0, "dry run writes nothing");
    assert_eq!(
        refresh
            .results
            .iter()
            .filter(|r| matches!(
                r.outcome,
                sg_core::refresh::RefreshOutcome::WouldRefresh { .. }
            ))
            .count(),
        3,
        "every non-empty file planned"
    );
    // Content untouched: re-verify is all Matched.
    let options = VerifyOptions::new(&file_ext, &probe);
    let after_dry = run_verify(&root, &manifest, options).expect("verify after dry");
    assert_eq!(after_dry.result.stats.matched, 4);

    // Wear guard: a ceiling below the biggest file stops the pass.
    let (header, entries) = sg_core::manifest::read_manifest(&manifest).expect("manifest 2");
    let deps = RefreshDeps {
        file_ext: &file_ext,
        root: root.clone(),
        manifest_entries: &entries,
        algorithm: header.algorithm,
        manifest_path: Some(manifest.clone()),
    };
    let mut guarded = refresh_options();
    guarded.max_writes = Some(total_bytes / 4);
    let refresh = refresh_targets(&run_matched.result, &deps, guarded, None).expect("guarded run");
    assert!(refresh.stopped_by_wear_guard, "ceiling reached");
    assert!(
        refresh.wear.bytes_written <= total_bytes / 4,
        "budget honored"
    );
}

/// The Linux D4 skip table end-to-end: symlink → reparse, /proc-path →
/// system (classified directly, not by walking /proc), sparse → sparse,
/// a regular file stays processable, and a fresh verify over the tree is
/// clean while another process holds a file open (no mandatory locks on
/// Linux — the EBUSY→Locked mapping is unit-covered elsewhere).
#[test]
#[ignore = "real_fs: skip categories on a real Linux filesystem"]
fn skip_categories_end_to_end() {
    real_fs!(dir);
    let root = dir.path().to_path_buf();
    let file_ext = LinuxFileExt;

    // Symlink to a file → Reparse (the target must never be rewritten).
    std::fs::write(dir.path().join("target.bin"), b"hello").expect("target");
    std::os::unix::fs::symlink(dir.path().join("target.bin"), dir.path().join("link.bin"))
        .expect("symlink");

    let (attrs, tag) = file_ext
        .entry_attrs(&dir.path().join("link.bin"))
        .expect("entry_attrs");
    assert_eq!(
        file_ext.classify_entry(attrs, tag),
        Some(sg_core::traits::SkipReason::Reparse { tag: tag.unwrap() })
    );

    // A regular file inside the tree is processable; its attrs carry the
    // Win32-style mapping (no pseudo-fs bit, no reparse tag).
    let (attrs, tag) = file_ext
        .entry_attrs(&dir.path().join("target.bin"))
        .expect("entry_attrs");
    assert!(tag.is_none());
    assert!(file_ext.classify_entry(attrs, tag).is_none());

    // Pseudo-filesystem paths classify as system paths before any open.
    let (attrs, tag) = file_ext
        .entry_attrs(Path::new("/proc/self/cmdline"))
        .expect("proc attrs");
    assert!(tag.is_none());
    assert_eq!(
        file_ext.classify_entry(attrs, tag),
        Some(sg_core::traits::SkipReason::SystemPath)
    );

    // Sparse file (truncated without writes): allocated < size → Sparse.
    let sparse_path = dir.path().join("sparse.bin");
    let f = std::fs::File::create(&sparse_path).expect("create sparse");
    f.set_len(1 << 20).expect("truncate");
    drop(f);
    let (attrs, tag) = file_ext
        .entry_attrs(&sparse_path)
        .expect("sparse entry_attrs");
    assert_eq!(
        file_ext.classify_entry(attrs, tag),
        Some(sg_core::traits::SkipReason::Sparse),
        "allocated blocks below size → sparse"
    );

    // Fresh verify over the tree while another reader holds a file open:
    // Linux has no mandatory sharing violations, so the pass is clean.
    let held = std::fs::File::open(dir.path().join("target.bin")).expect("hold");
    let probe = LinuxProbe::new();
    let options = VerifyOptions::new(&file_ext, &probe);
    let run = run_verify(&root, &manifest_path(&root), options).expect("verify");
    assert!(run.fresh);
    drop(held);
}

/// Verify surfaces a clean fatal error for a missing root (exit 1) and
/// point runs over one file work on Linux (the step-15 `<path>` semantics).
#[test]
#[ignore = "real_fs: error paths and point runs on a real Linux filesystem"]
fn error_paths_and_point_run() {
    real_fs!(dir);
    let root = dir.path().to_path_buf();
    let file_ext = LinuxFileExt;
    let probe = LinuxProbe::new();
    let manifest = manifest_path(&root);

    // Missing root → fatal error, not a panic.
    let options = VerifyOptions::new(&file_ext, &probe);
    let error = run_verify(&root.join("missing"), &manifest, options).unwrap_err();
    assert!(matches!(error, SgError::Other(_) | SgError::InvalidArgs(_)));

    // Point run over exactly one file.
    std::fs::write(root.join("only.bin"), b"point run data").expect("file");
    let point = root.join("only.bin");
    let mut options = VerifyOptions::new(&file_ext, &probe);
    options.point_file = Some(&point);
    let run = run_verify(&root, &manifest, options).expect("point verify");
    assert!(run.fresh);
    assert_eq!(run.result.stats.total, 1, "exactly the point file");
    assert_eq!(run.result.files[0].rel_path, "only.bin");

    // A second point verify matches (the entry survived the fresh pass).
    let mut options = VerifyOptions::new(&file_ext, &probe);
    options.point_file = Some(&point);
    let run2 = run_verify(&root, &manifest, options).expect("point verify 2");
    assert!(!run2.fresh);
    assert_eq!(run2.result.stats.matched, 1);
}
