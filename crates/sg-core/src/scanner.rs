//! Volume tree traversal and the pre-open skip list (ARCHITECTURE.md,
//! scanner.rs; DECISIONS.md D4).
//!
//! [`scan`] walks the tree with jwalk (parallel `read_dir` over a rayon pool,
//! `follow_links = false`) and classifies every entry BEFORE the file is ever
//! opened (D4): name rules decide system paths, cheap enumeration attributes
//! decide reparse/cloud/sparse/EFS via [`FileExtMeta::classify_entry`], and
//! hidden/system bits are reported only in the volume root (photo archives
//! legitimately mark subfolder content hidden). Files that survive all rules
//! are streamed to `on_task` as [`FileTask`]s; every excluded entry is
//! streamed to `on_skipped` as a [`Skipped`] with its [`SkipReason`].
//!
//! Nothing is opened for reading or writing here — the scanner performs no
//! IO on file contents at all. Open-time outcomes (`Locked` via
//! [`SgError::Locked`], `ReadOnlyAttr`) are verify/refresh concerns
//! (step 8, REFRESH.md §9).
//!
//! Descent control: system directories and reparse points are pruned during
//! enumeration (jwalk worker threads) so the walk never descends into them —
//! a reparse traversal could loop and a rewrite would land in the target
//! (D4). Directories excluded by consumer-side rules (hidden/system root,
//! attribute classification, unreadable) are remembered; jwalk yields in
//! strict depth-first order, so their already-enumerated children are
//! suppressed here and reported nowhere (the parent's skip covers them).

use std::collections::HashSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use jwalk::{Parallelism, WalkDir};

use crate::error::SgError;
use crate::traits::{FileExtMeta, SkipReason, SymlinkCheck};

/// Win32 attribute bits used by the scanner's own rules (D4 "Hidden/System
/// in root"). The reparse/cloud/sparse/EFS bits belong to the platform
/// `classify_entry` implementation (sg-win fileio.rs).
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x0000_0004;

/// Directory names (lowercase) never descended into, wherever they appear
/// (D4 "system paths"). Comparison is case-insensitive: NTFS/FAT names are
/// case-preserving but case-insensitive, so `$recycle.bin` and `$RECYCLE.BIN`
/// are the same directory. The `Program Files` variants (plain, `(x86)`,
/// localized suffixes) are covered by [`EXCLUDED_DIR_PREFIXES`].
const EXCLUDED_DIRS: &[&str] = &[
    "$recycle.bin",
    ".ssd-guard",
    "recycler",
    "system volume information",
    "windows",
];

/// Lowercase directory-name prefixes never descended into (D4 "system
/// paths"): `Program Files`, `Program Files (x86)` and any other
/// `Program Files*` variant.
const EXCLUDED_DIR_PREFIXES: &[&str] = &["program files"];

/// System file names (lowercase) skipped only in the scan ROOT (D4): paging,
/// hibernation and crash-dump files live at the volume root; the same name
/// deep inside an archive is user data. `*.tmp` is deliberately absent —
/// user temp files are valid archive content; only the concrete system names
/// `dumpstack.log(.tmp)` are listed.
const ROOT_SYSTEM_FILES: &[&str] = &[
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "dumpstack.log",
    "dumpstack.log.tmp",
];

/// One file selected for verify/refresh processing. Attributes carry the raw
/// enumeration metadata, so downstream stages never re-stat.
#[derive(Debug)]
pub struct FileTask {
    /// Path relative to the scan root, UTF-8 with `/` separators — the
    /// manifest form (ARCHITECTURE.md manifest.rs).
    pub rel_path: String,
    /// The file's path on this machine, as enumerated.
    pub abs_path: PathBuf,
    /// Size in bytes.
    pub size: u64,
    /// Last write time as Unix nanoseconds (the manifest `mtime` unit —
    /// the same exactness contract as [`crate::manifest::ManifestEntry`]).
    pub mtime_unix_nanos: i128,
    /// Raw platform attributes (Win32 `FILE_ATTRIBUTE_*` on Windows).
    pub attrs: u32,
}

/// One entry excluded from processing, decided before the file was opened
/// (D4). Directories reported here are not descended into.
#[derive(Debug)]
pub struct Skipped {
    /// Path relative to the scan root, UTF-8 with `/` separators.
    pub rel_path: String,
    /// Why the entry is excluded (stable machine code in
    /// [`SkipReason::code`] for reports and `--json`).
    pub reason: SkipReason,
}

/// Counters of one [`scan`] pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanStats {
    /// Files streamed to `on_task`.
    pub files: u64,
    /// Entries streamed to `on_skipped`. Children suppressed under a skipped
    /// directory are covered by the parent's event and not counted again.
    pub skipped: u64,
    /// Sum of the task file sizes.
    pub bytes: u64,
}

/// Walks `root` and classifies every entry before anything is opened (D4).
///
/// Surviving files go to `on_task`, excluded entries to `on_skipped`; both
/// callbacks run on the calling thread (one event per entry, DFS order of
/// yields — callbacks see a consistent parent-before-children stream).
/// Enumeration itself is parallel (jwalk over its own rayon pool), so the
/// yielded order of sibling entries is filesystem `read_dir` order.
///
/// Errors: a missing/unreadable ROOT fails the whole scan
/// ([`SgError::Io`]); anything below the root degrades to a per-entry
/// [`Skipped`] with [`SkipReason::Other`] and the scan continues (TESTING.md
/// §5 — mass skips must not fail the pass).
pub fn scan(
    root: &Path,
    file_ext: &dyn FileExtMeta,
    mut on_task: impl FnMut(FileTask),
    mut on_skipped: impl FnMut(Skipped),
) -> Result<ScanStats, SgError> {
    let mut stats = ScanStats::default();
    // Relative paths (`/`-separated) of directories excluded by the
    // consumer-side rules below. Their children were already enumerated by
    // the parallel workers; the strict depth-first yield order guarantees
    // the parent is decided first, so each child is suppressed here.
    let mut skipped_dirs: HashSet<String> = HashSet::new();

    let walk = WalkDir::new(root)
        // jwalk drops dot-files by default (`.ssd-guard` would vanish!);
        // every entry must be classified here instead.
        .skip_hidden(false)
        .follow_links(false)
        .sort(false)
        // A fresh rayon pool per pass avoids jwalk's default-pool
        // busy-timeout failure mode; the pool size stays the rayon default.
        .parallelism(Parallelism::RayonNewPool(0))
        .process_read_dir(|depth, _path, _state, children| {
            // `depth == None` is the synthetic root entry itself (which may
            // legitimately be a symlink/junction the caller pointed at).
            if depth.is_some() {
                prune_descent(children);
            }
        });

    for item in walk {
        let mut entry = match item {
            Ok(entry) => entry,
            Err(err) => {
                // Depth 0: the root itself is unreadable — fatal. Anything
                // deeper degrades to a per-entry skip.
                if err.depth() == 0 {
                    return Err(jwalk_error(err));
                }
                let rel = err
                    .path()
                    .and_then(Path::file_name)
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_else(|| "<unknown>".to_owned());
                stats.skipped += 1;
                on_skipped(Skipped {
                    rel_path: rel,
                    reason: SkipReason::Other(format!("enumeration failed: {err}")),
                });
                continue;
            }
        };

        if entry.depth == 0 {
            // The root entry: the scan target must be a listable directory.
            if let Some(err) = entry.read_children_error.take() {
                return Err(jwalk_error(err));
            }
            if !entry.file_type.is_dir() {
                return Err(SgError::InvalidArgs(format!(
                    "scan root is not a directory: {}",
                    root.display()
                )));
            }
            continue;
        }

        let abs = entry.path();
        let rel = match rel_path(&abs, entry.depth) {
            Some(rel) => rel,
            None => {
                // The manifest cannot address non-UTF-8 paths; report the
                // entry and everything under it is likewise unreportable.
                stats.skipped += 1;
                on_skipped(Skipped {
                    rel_path: file_name_lossy(&abs),
                    reason: SkipReason::Other("path is not valid UTF-8".to_owned()),
                });
                continue;
            }
        };

        // Children of an already-skipped directory: enumerated before the
        // parent's decision (parallel workers), suppressed here — the parent
        // reported the directory itself.
        if is_under_skipped_dir(&rel, &skipped_dirs) {
            continue;
        }

        let is_dir = entry.file_type.is_dir();

        // An unreadable directory is a skip, not a pass failure (TESTING §5).
        if let Some(err) = entry.read_children_error.take() {
            if is_dir {
                skipped_dirs.insert(rel.clone());
            }
            stats.skipped += 1;
            on_skipped(Skipped {
                rel_path: rel,
                reason: SkipReason::Other(format!("cannot list directory: {err}")),
            });
            continue;
        }

        // Name rules, pure and cheap (D4 "system paths").
        if let Some(reason) = name_skip_reason(entry.depth, is_dir, &entry.file_name) {
            if is_dir {
                skipped_dirs.insert(rel.clone());
            }
            stats.skipped += 1;
            on_skipped(Skipped {
                rel_path: rel,
                reason,
            });
            continue;
        }

        // Platform enumeration metadata — still before any open (D4).
        let (attrs, reparse_tag) = match file_ext.entry_attrs(&abs) {
            Ok(pair) => pair,
            Err(err) => {
                if is_dir {
                    skipped_dirs.insert(rel.clone());
                }
                stats.skipped += 1;
                on_skipped(Skipped {
                    rel_path: rel,
                    reason: SkipReason::Other(format!("metadata unavailable: {err}")),
                });
                continue;
            }
        };

        // Hidden/System in the volume ROOT only (D4): photo archives mark
        // subfolder content hidden routinely, which stays processable.
        if entry.depth == 1 && attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) != 0 {
            if is_dir {
                skipped_dirs.insert(rel.clone());
            }
            stats.skipped += 1;
            on_skipped(Skipped {
                rel_path: rel,
                reason: SkipReason::HiddenSystem,
            });
            continue;
        }

        // Attribute/reparse classification — the D4 table (step 6 function).
        if let Some(reason) = file_ext.classify_entry(attrs, reparse_tag) {
            // Symlink/junction integrity check (owner request of
            // 2026-12-04): a symlink- or mount-point-tagged entry whose
            // reparse buffer is unreadable (or yields no target) is an NTFS
            // metadata damage candidate and gets its own skip reason. The
            // target's existence is deliberately not checked — a dangling
            // link is a valid link. Everything else keeps its D4 reason.
            let reason = match reason {
                SkipReason::Reparse {
                    tag: 0xA000_0003 | 0xA000_000C,
                } => match file_ext.reparse_target(&root.join(&rel)) {
                    SymlinkCheck::Target(_) => SkipReason::Reparse {
                        tag: reparse_tag.unwrap_or(0),
                    },
                    SymlinkCheck::Invalid(why) => SkipReason::BrokenSymlink { reason: why },
                },
                other => other,
            };
            if is_dir {
                skipped_dirs.insert(rel.clone());
            }
            stats.skipped += 1;
            on_skipped(Skipped {
                rel_path: rel,
                reason,
            });
            continue;
        }

        if is_dir {
            // Plain, processable directory: nothing to report; walk descends.
            continue;
        }
        if !entry.file_type.is_file() {
            // Neither directory nor regular file (fifo/socket on Unix).
            stats.skipped += 1;
            on_skipped(Skipped {
                rel_path: rel,
                reason: SkipReason::Other("special file".to_owned()),
            });
            continue;
        }

        let meta = match entry.metadata() {
            Ok(meta) => meta,
            Err(err) => {
                stats.skipped += 1;
                on_skipped(Skipped {
                    rel_path: rel,
                    reason: SkipReason::Other(format!("stat failed: {err}")),
                });
                continue;
            }
        };
        let mtime = match meta.modified() {
            Ok(time) => systemtime_to_unix_nanos(time),
            Err(err) => {
                stats.skipped += 1;
                on_skipped(Skipped {
                    rel_path: rel,
                    reason: SkipReason::Other(format!("mtime unavailable: {err}")),
                });
                continue;
            }
        };

        stats.files += 1;
        stats.bytes += meta.len();
        on_task(FileTask {
            rel_path: rel,
            abs_path: abs,
            size: meta.len(),
            mtime_unix_nanos: mtime,
            attrs,
        });
    }

    Ok(stats)
}

/// Enumeration-time descent pruning (jwalk worker threads): a reparse point
/// is never descended into (the traversal could loop and a rewrite would
/// land in the target — D4) and neither is a name-excluded system directory.
/// Pure-std file types only, so no platform adapter and no captured state is
/// needed here; the matching [`Skipped`] events are produced by the
/// consumer-side rules in [`scan`].
fn prune_descent(children: &mut [jwalk::Result<jwalk::DirEntry<((), ())>>]) {
    for entry in children.iter_mut().flatten() {
        // `is_symlink()` is true for ANY Windows reparse point (junction,
        // symlink, OneDrive placeholder) and for Unix symlinks.
        if entry.file_type.is_symlink()
            || (entry.file_type.is_dir() && is_excluded_dir_name(&entry.file_name))
        {
            entry.read_children_path = None;
        }
    }
}

/// True when a directory name matches the D4 system-path skip list
/// (case-insensitive; `Program Files*` by prefix).
fn is_excluded_dir_name(name: &OsStr) -> bool {
    let name_lc = name.to_string_lossy().to_lowercase();
    EXCLUDED_DIRS.contains(&name_lc.as_str())
        || EXCLUDED_DIR_PREFIXES
            .iter()
            .any(|prefix| name_lc.starts_with(prefix))
}

/// The pre-open name-rule skip reason for one entry (D4 "system paths"):
/// excluded directory names at any depth, the paging/dump file names only at
/// the root (`depth == 1`).
fn name_skip_reason(depth: usize, is_dir: bool, name: &OsStr) -> Option<SkipReason> {
    if is_dir && is_excluded_dir_name(name) {
        return Some(SkipReason::SystemPath);
    }
    if depth == 1 && ROOT_SYSTEM_FILES.contains(&name.to_string_lossy().to_lowercase().as_str()) {
        return Some(SkipReason::SystemPath);
    }
    None
}

/// Relative path of an entry under the scan root, UTF-8 with `/` separators
/// (the manifest form). `depth` equals the number of components below the
/// root, which works for any root spelling (`C:\data`, `.`, UNC paths).
/// `None` when any of those components is not valid UTF-8.
fn rel_path(entry_path: &Path, depth: usize) -> Option<String> {
    let total = entry_path.components().count();
    let skip = total.saturating_sub(depth);
    let mut rel = String::new();
    for component in entry_path.components().skip(skip) {
        let part = component.as_os_str().to_str()?;
        if !rel.is_empty() {
            rel.push('/');
        }
        rel.push_str(part);
    }
    Some(rel)
}

/// True when `rel` lies below a directory that was already skipped.
fn is_under_skipped_dir(rel: &str, skipped_dirs: &HashSet<String>) -> bool {
    let mut end = 0;
    while let Some(slash) = rel[end..].find('/') {
        end += slash;
        if skipped_dirs.contains(&rel[..end]) {
            return true;
        }
        end += 1;
    }
    false
}

/// Last path component for skip reports that cannot build a `rel_path`.
fn file_name_lossy(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

/// [`SystemTime`] to Unix nanoseconds; pre-1970 timestamps negate (the
/// manifest mtime unit keeps signed nanoseconds exactly).
pub(crate) fn systemtime_to_unix_nanos(time: SystemTime) -> i128 {
    match time.duration_since(UNIX_EPOCH) {
        Ok(delta) => delta.as_nanos() as i128,
        Err(err) => -(err.duration().as_nanos() as i128),
    }
}

/// Maps a fatal (depth-0) jwalk error to an [`SgError::Io`]; the jwalk
/// `From<Error> for io::Error` conversion preserves the path and reason
/// context (including pool/loop failures that carry no `io::Error`).
fn jwalk_error(err: jwalk::Error) -> SgError {
    SgError::Io(err.into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BasicInfo, DirectFile, RawFileHandle};
    use std::cell::RefCell;
    use std::collections::HashMap;
    use std::fs;
    use std::sync::Mutex;

    /// Mock platform adapter: classification inputs come from a table keyed
    /// by lowercase file name; [`FileExtMeta::open_direct`] is a spy that
    /// records every call — `scan` must never open anything (D4).
    /// (Mutex for the log: the trait is `Sync` for the verify workers.)
    #[derive(Default)]
    struct MockFileExt {
        /// Lowercase file name → (attrs, reparse tag).
        attrs: HashMap<String, (u32, Option<u32>)>,
        /// Names whose reparse buffer reads as broken (the symlink
        /// integrity check, owner request of 2026-12-04); every other
        /// reparse-tagged entry yields a target.
        broken_symlinks: HashSet<String>,
        /// Spy log of `open_direct` calls.
        open_calls: Mutex<Vec<String>>,
    }

    impl MockFileExt {
        fn with(mut self, name: &str, attrs: u32, tag: Option<u32>) -> Self {
            self.attrs.insert(name.to_lowercase(), (attrs, tag));
            self
        }

        fn with_broken_symlink(mut self, name: &str) -> Self {
            self.broken_symlinks.insert(name.to_lowercase());
            self
        }
    }

    /// The D4 priority order of the real sg-win implementation, mirrored
    /// exactly (reparse tag → recall bits → sparse → EFS; compressed and
    /// hidden/system deliberately absent — scanner name rules handle those).
    fn classify_like_sg_win(attrs: u32, tag: Option<u32>) -> Option<SkipReason> {
        if let Some(tag) = tag {
            return Some(if tag & 0xF000_0000 == 0x9000_0000 {
                SkipReason::CloudPlaceholder
            } else {
                SkipReason::Reparse { tag }
            });
        }
        if attrs & 0x0040_0000 != 0 || attrs & 0x0004_0000 != 0 {
            return Some(SkipReason::CloudPlaceholder);
        }
        if attrs & 0x0000_0200 != 0 {
            return Some(SkipReason::Sparse);
        }
        if attrs & 0x0000_4000 != 0 {
            return Some(SkipReason::Encrypted);
        }
        None
    }

    impl FileExtMeta for MockFileExt {
        fn snapshot_basic(&self, _h: &RawFileHandle) -> Result<BasicInfo, SgError> {
            Err(SgError::Other("not used by scan".to_owned()))
        }

        fn restore_basic(&self, _h: &RawFileHandle, _b: &BasicInfo) -> Result<(), SgError> {
            Err(SgError::Other("not used by scan".to_owned()))
        }

        fn classify_entry(&self, attrs: u32, tag: Option<u32>) -> Option<SkipReason> {
            classify_like_sg_win(attrs, tag)
        }

        fn reparse_target(&self, path: &Path) -> SymlinkCheck {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            if self.broken_symlinks.contains(&name) {
                SymlinkCheck::Invalid("test: unreadable reparse buffer".to_owned())
            } else {
                SymlinkCheck::Target("target".to_owned())
            }
        }

        fn entry_attrs(&self, path: &Path) -> Result<(u32, Option<u32>), SgError> {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            Ok(self.attrs.get(&name).copied().unwrap_or((0, None)))
        }

        fn open_direct(&self, path: &Path, _write: bool) -> Result<DirectFile, SgError> {
            self.open_calls
                .lock()
                .expect("open log")
                .push(path.display().to_string());
            Err(SgError::Other("scan must not open files".to_owned()))
        }

        fn direct_read(
            &self,
            _file: &DirectFile,
            _offset: u64,
            _buf: &mut crate::traits::AlignedBuf,
        ) -> Result<usize, SgError> {
            Err(SgError::Other("not used by scan".to_owned()))
        }

        fn direct_write(
            &self,
            _file: &DirectFile,
            _offset: u64,
            _buf: &crate::traits::AlignedBuf,
        ) -> Result<(), SgError> {
            Err(SgError::Other("not used by scan".to_owned()))
        }

        fn flush_direct(&self, _file: &DirectFile) -> Result<(), SgError> {
            Err(SgError::Other("not used by scan".to_owned()))
        }

        fn open_tail_write(&self, _path: &Path) -> Result<crate::traits::TailFile, SgError> {
            Err(SgError::Other("not used by scan".to_owned()))
        }

        fn volume_sector_size(&self, _root: &Path) -> Result<u32, SgError> {
            Err(SgError::Other("not used by scan".to_owned()))
        }
    }

    /// Runs `scan`, collecting tasks and skips.
    fn collect(root: &Path, mock: &MockFileExt) -> (Vec<FileTask>, Vec<Skipped>, ScanStats) {
        let tasks = RefCell::new(Vec::new());
        let skips = RefCell::new(Vec::new());
        let stats = scan(
            root,
            mock,
            |task| tasks.borrow_mut().push(task),
            |skip| skips.borrow_mut().push(skip),
        )
        .expect("scan must succeed on a tempdir root");
        (tasks.into_inner(), skips.into_inner(), stats)
    }

    fn assert_no_open(mock: &MockFileExt) {
        assert!(
            mock.open_calls.lock().expect("open log").is_empty(),
            "scan must decide before opening (D4), but called open_direct on: {:?}",
            mock.open_calls.lock().expect("open log")
        );
    }

    /// Creates a file with content under the fixture root.
    fn touch(root: &Path, rel: &str, content: &[u8]) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().expect("rel has a parent")).expect("mkdirs");
        fs::write(path, content).expect("write fixture");
    }

    /// Creates a directory under the fixture root.
    fn mkdir(root: &Path, rel: &str) {
        fs::create_dir_all(root.join(rel)).expect("mkdirs");
    }

    fn reason_codes(skips: &[Skipped]) -> Vec<(&str, &'static str)> {
        skips
            .iter()
            .map(|s| (s.rel_path.as_str(), s.reason.code()))
            .collect()
    }

    // ---- system paths ---------------------------------------------------

    #[test]
    fn system_directories_are_skipped_case_insensitive_and_never_recursed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        mkdir(root, "$recycle.bin/deep");
        touch(root, "$recycle.bin/deep/junk.bin", b"x");
        mkdir(root, "SYSTEM VOLUME INFORMATION");
        touch(root, "SYSTEM VOLUME INFORMATION/id.dat", b"x");
        mkdir(root, "WindoWs");
        touch(root, "WindoWs/win.ini", b"x");
        mkdir(root, "program files");
        touch(root, "program files/app.exe", b"x");
        mkdir(root, "Program Files (x86)");
        touch(root, "Program Files (x86)/app2.exe", b"x");
        mkdir(root, "Program Files Extra");
        touch(root, "Program Files Extra/weird.exe", b"x");
        mkdir(root, "Recycler");
        touch(root, "Recycler/r.dat", b"x");
        mkdir(root, ".ssd-guard");
        touch(root, ".ssd-guard/manifest.jsonl", b"x");
        touch(root, "keep.txt", b"data");

        let mock = MockFileExt::default();
        let (tasks, skips, stats) = collect(root, &mock);

        // Every excluded dir is reported exactly once with the "system" code,
        // whatever case spelling the fixture used.
        let codes = reason_codes(&skips);
        for rel in [
            "$recycle.bin",
            "SYSTEM VOLUME INFORMATION",
            "WindoWs",
            "program files",
            "Program Files (x86)",
            "Program Files Extra",
            "Recycler",
            ".ssd-guard",
        ] {
            assert!(
                codes.contains(&(rel, "system")),
                "expected Skipped(system) for {rel}, got {codes:?}"
            );
        }
        // Nothing inside the excluded dirs leaked into tasks.
        assert_eq!(
            tasks
                .iter()
                .map(|t| t.rel_path.as_str())
                .collect::<Vec<_>>(),
            ["keep.txt"]
        );
        assert_no_open(&mock);

        assert_eq!(stats.files, 1);
        assert_eq!(stats.skipped, 8);
        assert_eq!(stats.bytes, 4);
    }

    #[test]
    fn root_system_files_are_skipped_but_the_same_name_in_subdirs_is_data() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        touch(root, "pagefile.sys", b"x");
        touch(root, "hiberfil.sys", b"x");
        touch(root, "swapfile.sys", b"x");
        touch(root, "dumpstack.log", b"x");
        touch(root, "dumpstack.log.tmp", b"x");
        touch(root, "old/pagefile.sys", b"user data");
        // *.tmp is NOT in the skip list: user temp files are valid content.
        touch(root, "cache.tmp", b"user temp");

        let mock = MockFileExt::default();
        let (tasks, skips, stats) = collect(root, &mock);

        let codes = reason_codes(&skips);
        for rel in [
            "pagefile.sys",
            "hiberfil.sys",
            "swapfile.sys",
            "dumpstack.log",
            "dumpstack.log.tmp",
        ] {
            assert!(
                codes.contains(&(rel, "system")),
                "expected Skipped(system) for {rel}, got {codes:?}"
            );
        }
        let mut task_rels: Vec<&str> = tasks.iter().map(|t| t.rel_path.as_str()).collect();
        task_rels.sort_unstable();
        assert_eq!(task_rels, ["cache.tmp", "old/pagefile.sys"]);
        assert_no_open(&mock);
        assert_eq!(stats.files, 2);
        assert_eq!(stats.skipped, 5);
    }

    // ---- attribute classification through the platform adapter ----------

    #[test]
    fn d4_attribute_categories_flow_through_and_compressed_stays_a_task() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        touch(root, "sparse.dat", b"x");
        touch(root, "secret.doc", b"x");
        touch(root, "link.lnk", b"x");
        touch(root, "onedrive.docx", b"x");
        touch(root, "compressed.zip", b"payload");
        touch(root, "readonly.dat", b"x");
        mkdir(root, "sub");
        touch(root, "sub/hidden_photo.jpg", b"pixels");
        touch(root, "sub/normal.dat", b"x");

        let mock = MockFileExt::default()
            .with("sparse.dat", 0x0000_0200, None)
            .with("secret.doc", 0x0000_4000, None)
            .with("link.lnk", 0xA0, Some(0xA000_000C))
            .with("onedrive.docx", 0x0040_0000, None)
            .with("compressed.zip", 0x0000_0800, None)
            .with("readonly.dat", 0x0000_0001, None)
            .with("hidden_photo.jpg", 0x0000_0006, None); // HIDDEN|SYSTEM subdir
        let (tasks, skips, stats) = collect(root, &mock);

        let codes = reason_codes(&skips);
        assert!(codes.contains(&("sparse.dat", "sparse")), "got {codes:?}");
        assert!(codes.contains(&("secret.doc", "efs")), "got {codes:?}");
        assert!(codes.contains(&("link.lnk", "reparse")), "got {codes:?}");
        assert!(codes.contains(&("onedrive.docx", "cloud")), "got {codes:?}");

        // COMPRESSED and READONLY are not skip reasons (D4); hidden/system in
        // a subdirectory is not either (photo-archive rule).
        let mut task_rels: Vec<&str> = tasks.iter().map(|t| t.rel_path.as_str()).collect();
        task_rels.sort_unstable();
        assert_eq!(
            task_rels,
            [
                "compressed.zip",
                "readonly.dat",
                "sub/hidden_photo.jpg",
                "sub/normal.dat"
            ]
        );
        // The task keeps the raw attributes for downstream stages.
        let compressed = tasks
            .iter()
            .find(|t| t.rel_path == "compressed.zip")
            .expect("compressed task");
        assert_eq!(compressed.attrs, 0x0000_0800);
        assert_no_open(&mock);
        assert_eq!(stats.files, 4);
        assert_eq!(stats.skipped, 4);
    }

    /// The symlink integrity check (owner request of 2026-12-04): a healthy
    /// link keeps the plain `reparse` reason; a link whose reparse buffer
    /// reads broken gets its own `broken_symlink` reason (the link data is
    /// the finding — the target's existence is deliberately not checked).
    #[test]
    fn broken_symlink_gets_its_own_skip_reason() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        touch(root, "good.lnk", b"x");
        touch(root, "bad.lnk", b"x");
        touch(root, "plain.dat", b"x");

        let mock = MockFileExt::default()
            .with("good.lnk", 0xA0, Some(0xA000_000C))
            .with("bad.lnk", 0xA0, Some(0xA000_0003))
            .with_broken_symlink("bad.lnk");
        let (_tasks, skips, stats) = collect(root, &mock);

        let codes = reason_codes(&skips);
        assert!(codes.contains(&("good.lnk", "reparse")), "got {codes:?}");
        assert!(
            codes.contains(&("bad.lnk", "broken_symlink")),
            "got {codes:?}"
        );
        assert_eq!(stats.files, 1, "only plain.dat is processed");
        assert_eq!(stats.skipped, 2);
        assert_no_open(&mock);
    }

    #[test]
    fn hidden_system_is_skipped_only_in_the_root_and_suppresses_children() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        touch(root, "hidden_sys.dat", b"x");
        touch(root, "system_only.sys", b"x");
        mkdir(root, "keep");
        touch(root, "keep/hidden_photo.jpg", b"pixels");
        mkdir(root, "hidden_dir");
        touch(root, "hidden_dir/child.txt", b"x");

        let mock = MockFileExt::default()
            .with("hidden_sys.dat", 0x0000_0002 | 0x0000_0004, None)
            .with("system_only.sys", 0x0000_0004, None)
            .with("hidden_photo.jpg", 0x0000_0002, None)
            .with("hidden_dir", 0x0000_0002, None);
        let (tasks, skips, stats) = collect(root, &mock);

        let codes = reason_codes(&skips);
        assert!(
            codes.contains(&("hidden_sys.dat", "hidden")),
            "got {codes:?}"
        );
        assert!(
            codes.contains(&("system_only.sys", "hidden")),
            "got {codes:?}"
        );
        assert!(codes.contains(&("hidden_dir", "hidden")), "got {codes:?}");

        // The hidden subdir's child is suppressed (parent skip covers it) and
        // the hidden photo in a normal subdir is still processed.
        assert_eq!(
            tasks
                .iter()
                .map(|t| t.rel_path.as_str())
                .collect::<Vec<_>>(),
            ["keep/hidden_photo.jpg"]
        );
        assert_no_open(&mock);
        assert_eq!(stats.files, 1);
        assert_eq!(stats.skipped, 3);
    }

    // ---- paths, stats, errors -------------------------------------------

    #[test]
    fn rel_paths_use_forward_slashes_and_survive_unicode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        mkdir(root, "папка фото");
        touch(root, "папка фото/Закат.jpg", b"pixels");
        touch(root, "plain.txt", b"x");

        let mock = MockFileExt::default();
        let (tasks, skips, stats) = collect(root, &mock);

        let mut task_rels: Vec<&str> = tasks.iter().map(|t| t.rel_path.as_str()).collect();
        task_rels.sort_unstable();
        assert_eq!(task_rels, ["plain.txt", "папка фото/Закат.jpg"]);
        assert!(skips.is_empty());
        assert_eq!(stats.files, 2);
        assert_eq!(stats.bytes, 7);
    }

    #[test]
    fn stats_count_files_bytes_and_skips() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        touch(root, "a.bin", &[0; 10]);
        touch(root, "b.bin", &[0; 20]);
        touch(root, "c.bin", &[0; 12]);
        mkdir(root, "$RECYCLE.BIN");

        let mock = MockFileExt::default();
        let (_tasks, skips, stats) = collect(root, &mock);
        assert_eq!(skips.len(), 1);
        assert_eq!(stats.files, 3);
        assert_eq!(stats.bytes, 42);
        assert_eq!(stats.skipped, 1);
    }

    #[test]
    fn missing_root_fails_the_scan() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("no-such-dir");
        let mock = MockFileExt::default();
        let result = scan(&missing, &mock, |_| {}, |_| {});
        match result {
            Err(SgError::Io(_)) => {}
            other => panic!("expected SgError::Io for a missing root, got {other:?}"),
        }
    }

    #[test]
    fn file_root_is_rejected_as_invalid_arguments() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("plain.file");
        fs::write(&file, b"x").expect("write");
        let mock = MockFileExt::default();
        let result = scan(&file, &mock, |_| {}, |_| {});
        assert!(
            matches!(result, Err(SgError::InvalidArgs(_))),
            "got {result:?}"
        );
    }

    // ---- pure helpers ----------------------------------------------------

    #[test]
    fn rel_path_is_depth_relative_and_slashed() {
        // depth counts the components below the scan root: with the root
        // `C:/data`, the entry `C:/data/sub/файл.txt` sits at depth 2 (`/`
        // is a separator on every supported OS, so the fixture is
        // OS-neutral).
        let path = Path::new("C:/data/sub/файл.txt");
        assert_eq!(rel_path(path, 2), Some("sub/файл.txt".to_owned()));
        // The same entry under the root `C:/data/sub` sits at depth 1.
        assert_eq!(rel_path(path, 1), Some("файл.txt".to_owned()));
        assert_eq!(rel_path(Path::new("x.txt"), 1), Some("x.txt".to_owned()));
    }

    #[test]
    fn ancestor_suppression_matches_every_skipped_prefix() {
        let mut dirs = HashSet::new();
        dirs.insert("gone".to_owned());
        dirs.insert("keep/skipme".to_owned());
        assert!(is_under_skipped_dir("gone/child.txt", &dirs));
        assert!(is_under_skipped_dir("gone/a/b", &dirs));
        assert!(is_under_skipped_dir("keep/skipme/inner.dat", &dirs));
        assert!(!is_under_skipped_dir("keep/ok.dat", &dirs));
        assert!(!is_under_skipped_dir("gone", &dirs)); // the dir itself
        assert!(!is_under_skipped_dir("goneguy.txt", &dirs)); // no false prefix
    }

    #[test]
    fn systemtime_conversion_keeps_pre_epoch_negative() {
        assert_eq!(systemtime_to_unix_nanos(UNIX_EPOCH), 0);
        let past = UNIX_EPOCH - std::time::Duration::from_secs(1);
        assert_eq!(systemtime_to_unix_nanos(past), -1_000_000_000);
    }
}
