//! Wizard read-speed sample on a real Windows filesystem (TESTING.md §2).
//! Writes one real 16 MB file into a tempdir and measures the sample
//! through the real `WindowsFileExt` direct-IO backend (NO_BUFFERING,
//! sector-aligned) — no real disk outside the tempdir is touched. Runs only
//! with `cargo test --workspace -- --ignored` (CI runs unit + contract).
//!
//! Windows-only: the whole file is `#![cfg(windows)]`-gated so Linux builds
//! compile an empty test crate.

#![cfg(windows)]

use std::fs;
use std::io::Write;

use sg_core::wizard::sample_read_speed;
use sg_win::WindowsFileExt;

/// The sample must measure a real 16 MB tempdir file through the real
/// direct-IO backend and report a sane positive speed (open + read).
#[test]
#[ignore = "real_fs"]
fn read_sample_measures_a_real_16mb_file() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let path = dir.path().join("sample.bin");
    let mut file = fs::File::create(&path).expect("create fixture");
    let chunk = [0xA5u8; 1 << 20]; // 16 × 1 MiB = 16 MB
    for _ in 0..16 {
        file.write_all(&chunk).expect("write chunk");
    }
    file.sync_all().expect("sync fixture");
    drop(file);

    let ext = WindowsFileExt;
    let outcome =
        sample_read_speed(dir.path(), &ext).expect("the sample must not fail on a plain tempdir");
    let outcome = outcome.expect("a 16 MB file must yield a measurement");
    assert!(
        outcome.bps > 0,
        "measured speed must be positive, got {outcome:?}"
    );
    // A single 16 MB file → a sequential (1-reader) sample; the parallel
    // depth is pinned by the sg-core mock tests.
    assert_eq!(outcome.threads, 1);
    // Sanity ceiling: a real direct read cannot claim more than ~10 GB/s —
    // guards against a broken (instant) timing basis.
    assert!(
        outcome.bps <= 10_000_000_000,
        "implausible measured speed: {} B/s",
        outcome.bps
    );
}

/// A tempdir without any ≥8 MB file must degrade to `Ok(None)` (the wizard
/// falls back to the planning constant) — the real-backend skip path.
#[test]
#[ignore = "real_fs"]
fn read_sample_returns_none_for_small_files_only() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    fs::write(dir.path().join("small.txt"), b"tiny").expect("write fixture");
    fs::write(dir.path().join("mid.bin"), vec![0x5A; 1_000_000]).expect("write fixture");

    let ext = WindowsFileExt;
    let speed = sample_read_speed(dir.path(), &ext).expect("the sample must not fail");
    assert_eq!(speed, None, "no ≥8 MB file → fallback to the constant");
}
