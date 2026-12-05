//! Checksum manifest (ARCHITECTURE.md "manifest.rs", DECISIONS.md D7):
//! a self-describing JSONL v1 file bound to the volume it was created on.
//!
//! Layout (one JSON object per line, compact serialization, `\n` separated):
//!
//! ```text
//! {"v":1,"algorithm":"blake3","identity":{...},"created":"<RFC3339>",
//!  "last_verified":null|"<RFC3339>","last_refreshed":null|"<RFC3339>",
//!  "generator":"ssd-guard/0.1"}
//! {"path":"relative/utf8/path","size":123,"mtime_unix_nanos":456,"hash":"<hex>"}
//! ...
//! ```
//!
//! Rules implemented here:
//! - **Identity binding:** the header carries the [`DiskIdentity`] of the
//!   volume the manifest was created on. Reading never silently applies a
//!   foreign manifest — [`open_manifest`] returns a [`ManifestStatus`] and the
//!   caller (verify, step 8) decides what to do.
//! - **Schema version:** anything but `v == 1` is a clear
//!   [`SgError::ManifestFormat`] error, never a panic.
//! - **Atomic writes:** content is written entirely to a temp file in the
//!   same directory, flushed + synced, then renamed over the target
//!   (`std::fs::rename` replaces an existing file on Windows). Any failure
//!   removes the temp file and leaves the previous manifest untouched.
//! - **Algorithms (D7):** BLAKE3 (default) or SHA-256 (interop); no own
//!   crypto — the audited `blake3` / `sha2` crates behind [`hasher`].
//!
//! This module is platform-independent over `std::fs`: the Windows hidden
//! attribute for `.ssd-guard` is a later platform concern behind sg-win and
//! is deliberately NOT set here.

use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::SgError;
use crate::traits::DiskIdentity;

/// Name of the manifest directory at the volume root.
pub const MANIFEST_DIR_NAME: &str = ".ssd-guard";

/// File name of the manifest inside [`MANIFEST_DIR_NAME`].
pub const MANIFEST_FILE_NAME: &str = "manifest.jsonl";

/// The only supported manifest schema version (DECISIONS.md D7).
pub const SCHEMA_VERSION: u32 = 1;

/// Value of the `generator` header field (ARCHITECTURE.md manifest.rs).
pub const GENERATOR_ID: &str = "ssd-guard/0.1";

/// Hash algorithm recorded in the manifest header (DECISIONS.md D7).
///
/// JSON names are lowercase (`"blake3"`, `"sha256"`); an unknown name fails
/// deserialization with a descriptive message (wrapped into
/// [`SgError::ManifestFormat`] by [`read_manifest`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Algorithm {
    /// BLAKE3 — the default (SIMD, fast; verify is disk-bound anyway).
    #[default]
    Blake3,
    /// SHA-256 — interop mode.
    Sha256,
}

impl<'de> Deserialize<'de> for Algorithm {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let name = String::deserialize(deserializer)?;
        match name.as_str() {
            "blake3" => Ok(Algorithm::Blake3),
            "sha256" => Ok(Algorithm::Sha256),
            other => Err(serde::de::Error::custom(format!(
                "unknown algorithm \"{other}\" (expected \"blake3\" or \"sha256\")"
            ))),
        }
    }
}

/// Streaming hasher abstraction over the supported algorithms (D7), so later
/// steps hash through this module without touching it.
pub trait Hasher: Send {
    /// Feeds a chunk of file data into the hash state.
    fn update(&mut self, data: &[u8]);

    /// Finishes the hash and returns the lowercase hex digest, in the exact
    /// form stored in the manifest `hash` field.
    fn finalize_hex(self: Box<Self>) -> String;
}

/// Returns an initialized hasher for `algorithm` (D7: audited crates, no own
/// crypto).
pub fn hasher(algorithm: Algorithm) -> Box<dyn Hasher> {
    match algorithm {
        Algorithm::Blake3 => Box::new(Blake3Hasher(blake3::Hasher::new())),
        Algorithm::Sha256 => Box::new(Sha256Hasher(<sha2::Sha256 as sha2::Digest>::new())),
    }
}

struct Blake3Hasher(blake3::Hasher);

impl Hasher for Blake3Hasher {
    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    fn finalize_hex(self: Box<Self>) -> String {
        self.0.finalize().to_hex().to_string()
    }
}

struct Sha256Hasher(sha2::Sha256);

impl Hasher for Sha256Hasher {
    fn update(&mut self, data: &[u8]) {
        use sha2::Digest;
        Digest::update(&mut self.0, data);
    }

    fn finalize_hex(self: Box<Self>) -> String {
        use sha2::Digest;
        to_hex(&self.0.finalize())
    }
}

/// Lowercase hex encoding for digests (no extra hex dependency needed).
fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Header line of the JSONL manifest (field order = JSON key order, pinned by
/// the shape test).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManifestHeader {
    /// Schema version; reading anything but [`SCHEMA_VERSION`] is an error.
    pub v: u32,
    /// Hash algorithm used for all entries.
    pub algorithm: Algorithm,
    /// Identity of the volume the manifest was created on.
    pub identity: DiskIdentity,
    /// Creation time, RFC3339 (rendered by `jiff`).
    pub created: String,
    /// Last successful verify pass, RFC3339; `null` until then.
    pub last_verified: Option<String>,
    /// Last successful refresh pass, RFC3339; `null` until then.
    pub last_refreshed: Option<String>,
    /// Producing tool and format version.
    pub generator: String,
}

impl ManifestHeader {
    /// Builds a v1 header for `identity`: `created` is now (RFC3339 via
    /// `jiff`), the verify/refresh stamps are unset.
    pub fn new(identity: DiskIdentity, algorithm: Algorithm) -> Self {
        Self {
            v: SCHEMA_VERSION,
            algorithm,
            identity,
            created: jiff::Timestamp::now().to_string(),
            last_verified: None,
            last_refreshed: None,
            generator: GENERATOR_ID.to_owned(),
        }
    }

    /// Pure identity check: does the stored identity match the volume the
    /// caller believes it is operating on? The typed (non-silent) signal for
    /// callers is [`ManifestStatus`] via [`open_manifest`].
    pub fn identity_matches(&self, expected: &DiskIdentity) -> bool {
        &self.identity == expected
    }
}

/// One per-file line of the JSONL manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManifestEntry {
    /// Path relative to the volume root, UTF-8, `/` separator.
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// Modification time as Unix nanoseconds (kept exact; i128 spans the
    /// whole NTFS/FAT timestamp range well beyond i64).
    pub mtime_unix_nanos: i128,
    /// Lowercase hex digest produced by [`hasher`].
    pub hash: String,
}

/// Outcome of binding a manifest file to the expected volume identity.
///
/// This is the type-safe signal demanded by DECISIONS.md / ARCHITECTURE.md:
/// a foreign manifest is never silently applied — the caller must explicitly
/// destructure [`ManifestStatus::Foreign`] to use its data (for reporting).
#[derive(Debug, Clone, PartialEq)]
pub enum ManifestStatus {
    /// No manifest file — first run; a fresh baseline must be created.
    Fresh,
    /// Manifest exists and its identity matches the expected volume.
    Valid {
        header: ManifestHeader,
        entries: Vec<ManifestEntry>,
    },
    /// Manifest exists but belongs to another volume/filesystem.
    Foreign {
        expected: DiskIdentity,
        found: DiskIdentity,
        header: ManifestHeader,
        entries: Vec<ManifestEntry>,
    },
}

/// Writes `header` + `entries` atomically into
/// `<dir>/[MANIFEST_FILE_NAME]`, creating `dir` when needed, and returns the
/// manifest file path. The caller chooses the directory (normally the volume
/// root's [`MANIFEST_DIR_NAME`]).
///
/// Entry paths must be relative with `/` separators — anything else is
/// rejected before a single byte is written, so a bad path can never corrupt
/// an existing archive manifest.
pub fn write_manifest(
    dir: &Path,
    header: &ManifestHeader,
    entries: &[ManifestEntry],
) -> Result<PathBuf, SgError> {
    let target = dir.join(MANIFEST_FILE_NAME);
    write_header_and_entries_to(&target, header, entries, open_temp_file)?;
    Ok(target)
}

/// Like [`write_manifest`], but writes to an explicit file path — the
/// `--manifest <path>` override form (ARCHITECTURE.md manifest.rs: a manifest
/// copy may live outside the disk). The parent directory is created when
/// missing; entry validation and the atomic temp+rename write are identical.
pub fn write_manifest_file(
    path: &Path,
    header: &ManifestHeader,
    entries: &[ManifestEntry],
) -> Result<(), SgError> {
    write_header_and_entries_to(path, header, entries, open_temp_file)
}

/// Reads and validates a manifest file: schema version, algorithm names and
/// JSONL integrity (empty lines are skipped; a malformed line is reported
/// with its 1-based line number). Missing file is a plain
/// [`SgError::Io(NotFound)`].
pub fn read_manifest(path: &Path) -> Result<(ManifestHeader, Vec<ManifestEntry>), SgError> {
    let bytes = std::fs::read(path)?;
    let text = String::from_utf8(bytes)
        .map_err(|_| SgError::ManifestFormat("manifest is not valid UTF-8".to_owned()))?;

    let numbered = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty());
    let mut lines = numbered.peekable();
    let Some((index, header_line)) = lines.next() else {
        return Err(SgError::ManifestFormat(
            "manifest is empty: missing header line".to_owned(),
        ));
    };
    let header: ManifestHeader = serde_json::from_str(header_line)
        .map_err(|e| SgError::ManifestFormat(format!("line {} (header): {e}", index + 1)))?;
    if header.v != SCHEMA_VERSION {
        return Err(SgError::ManifestFormat(format!(
            "unsupported schema version: {}",
            header.v
        )));
    }

    let mut entries = Vec::new();
    for (index, line) in lines {
        let entry: ManifestEntry = serde_json::from_str(line)
            .map_err(|e| SgError::ManifestFormat(format!("line {}: {e}", index + 1)))?;
        entries.push(entry);
    }
    Ok((header, entries))
}

/// Reads the manifest at `path` and binds it to `expected`:
/// - file missing → [`ManifestStatus::Fresh`];
/// - identity matches → [`ManifestStatus::Valid`];
/// - otherwise → [`ManifestStatus::Foreign`] carrying both identities; the
///   entries stay available for reporting, but applying them is an explicit
///   caller decision, never a silent one.
pub fn open_manifest(path: &Path, expected: &DiskIdentity) -> Result<ManifestStatus, SgError> {
    if !path.exists() {
        return Ok(ManifestStatus::Fresh);
    }
    let (header, entries) = read_manifest(path)?;
    if header.identity_matches(expected) {
        Ok(ManifestStatus::Valid { header, entries })
    } else {
        Ok(ManifestStatus::Foreign {
            expected: expected.clone(),
            found: header.identity.clone(),
            header,
            entries,
        })
    }
}

/// Rewrites only the header, setting `last_verified = now` (RFC3339 via
/// `jiff`); entries are carried over byte-for-byte by value equality. The
/// rewrite goes through the same atomic temp+rename path.
pub fn mark_verified(path: &Path, now: jiff::Timestamp) -> Result<(), SgError> {
    mark(path, now, MarkField::Verified)
}

/// Rewrites only the header, setting `last_refreshed = now`.
pub fn mark_refreshed(path: &Path, now: jiff::Timestamp) -> Result<(), SgError> {
    mark(path, now, MarkField::Refreshed)
}

/// Which header stamp [`mark`] updates.
enum MarkField {
    Verified,
    Refreshed,
}

fn mark(path: &Path, now: jiff::Timestamp, field: MarkField) -> Result<(), SgError> {
    let (mut header, entries) = read_manifest(path)?;
    let stamp = now.to_string();
    match field {
        MarkField::Verified => header.last_verified = Some(stamp),
        MarkField::Refreshed => header.last_refreshed = Some(stamp),
    }
    write_header_and_entries_to(path, &header, &entries, open_temp_file)
}

/// Renders the whole manifest as JSONL: compact header line, one compact
/// entry line per file, `\n` separated, single trailing newline.
fn render(header: &ManifestHeader, entries: &[ManifestEntry]) -> String {
    let mut out = serde_json::to_string(header).expect("header serialization cannot fail");
    for entry in entries {
        out.push('\n');
        out.push_str(&serde_json::to_string(entry).expect("entry serialization cannot fail"));
    }
    out.push('\n');
    out
}

/// Rejects entry paths that would corrupt the archive convention: empty, or
/// containing `\` instead of `/`. Checked before anything is written.
fn validate_entries(entries: &[ManifestEntry]) -> Result<(), SgError> {
    for entry in entries {
        if entry.path.is_empty() {
            return Err(SgError::InvalidArgs(
                "manifest entry path is empty".to_owned(),
            ));
        }
        if entry.path.contains('\\') {
            return Err(SgError::InvalidArgs(format!(
                "manifest entry path must use '/' separators: {}",
                entry.path
            )));
        }
    }
    Ok(())
}

/// Temp file handle abstraction. Production opens real [`std::fs::File`]s;
/// tests inject writers that fail midway (TESTING.md §1, atomicity).
trait TempFile: Write {
    /// Flushes and durably persists the temp file, consuming the writer.
    fn finalize(self) -> std::io::Result<()>
    where
        Self: Sized;
}

impl TempFile for std::fs::File {
    fn finalize(mut self) -> std::io::Result<()> {
        self.flush()?;
        self.sync_all()
    }
}

/// Opens the production temp file with `create_new` semantics: it never
/// clobbers an existing temp or target through the temp path.
fn open_temp_file(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

/// Temp file name in the target directory: `.manifest.jsonl.tmp<pid>-<nanos>`
/// (pid + unix nanos; same-directory so the rename is atomic).
fn temp_path(dir: &Path) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    dir.join(format!(
        ".{MANIFEST_FILE_NAME}.tmp{}-{nanos}",
        std::process::id()
    ))
}

/// Core write path with an injected temp-file opener (the mock-fail seam).
/// Writes the whole content into a temp file, finalizes it (flush + sync),
/// then renames over `target`. On any failure the temp file is removed and
/// the previous manifest is left untouched.
fn write_header_and_entries_to<F, T>(
    target: &Path,
    header: &ManifestHeader,
    entries: &[ManifestEntry],
    open: F,
) -> Result<(), SgError>
where
    F: FnOnce(&Path) -> std::io::Result<T>,
    T: TempFile,
{
    validate_entries(entries)?;
    let content = render(header, entries);
    let dir = target.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(dir)?;
    write_atomically(dir, target, &content, open)?;
    Ok(())
}

fn write_atomically<F, T>(dir: &Path, target: &Path, content: &str, open: F) -> std::io::Result<()>
where
    F: FnOnce(&Path) -> std::io::Result<T>,
    T: TempFile,
{
    let temp = temp_path(dir);
    let outcome = match open(&temp) {
        Ok(mut writer) => writer
            .write_all(content.as_bytes())
            .and_then(|()| writer.finalize())
            .and_then(|()| std::fs::rename(&temp, target)),
        Err(e) => Err(e),
    };
    if outcome.is_err() {
        // Best effort: the temp file must never survive a failed write.
        let _ = std::fs::remove_file(&temp);
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const SERIAL_A: &str = "A1B2C3D4";
    const HEX64: &str = "abababababababababababababababababababababababababababababababab";

    fn identity(serial: &str) -> DiskIdentity {
        DiskIdentity {
            serial: serial.to_owned(),
            size_bytes: Some(500_107_862_016),
            label: Some("ARCHIVE".to_owned()),
        }
    }

    fn entry(path: &str, size: u64, mtime: i128, hash: &str) -> ManifestEntry {
        ManifestEntry {
            path: path.to_owned(),
            size,
            mtime_unix_nanos: mtime,
            hash: hash.to_owned(),
        }
    }

    fn fixed_header(id: &DiskIdentity) -> ManifestHeader {
        ManifestHeader {
            v: SCHEMA_VERSION,
            algorithm: Algorithm::Blake3,
            identity: id.clone(),
            created: "2026-05-01T12:00:00Z".to_owned(),
            last_verified: None,
            last_refreshed: None,
            generator: GENERATOR_ID.to_owned(),
        }
    }

    /// Unicode path, plain `/` path, and timestamp values beyond the i64
    /// range (NTFS epoch is before 1970; far-future dates must survive too).
    fn sample_entries() -> Vec<ManifestEntry> {
        vec![
            entry(
                "архив/фото/Закат.jpg",
                12_345,
                1_777_777_777_123_456_789,
                HEX64,
            ),
            entry("docs/notes.txt", 42, -11_644_473_600_000_000_000, HEX64),
            entry("data/big.bin", u64::MAX, 320_000_000_000_000_000_000, HEX64),
        ]
    }

    fn ts(s: &str) -> jiff::Timestamp {
        s.parse().unwrap()
    }

    fn parsed_stamp(stored: &Option<String>) -> jiff::Timestamp {
        stored
            .as_deref()
            .expect("stamp must be set")
            .parse()
            .unwrap()
    }

    #[test]
    fn algorithm_default_and_json_names() {
        assert_eq!(Algorithm::default(), Algorithm::Blake3);
        assert_eq!(
            serde_json::to_string(&Algorithm::Blake3).unwrap(),
            "\"blake3\""
        );
        assert_eq!(
            serde_json::to_string(&Algorithm::Sha256).unwrap(),
            "\"sha256\""
        );
        assert_eq!(
            serde_json::from_str::<Algorithm>("\"blake3\"").unwrap(),
            Algorithm::Blake3
        );
        assert_eq!(
            serde_json::from_str::<Algorithm>("\"sha256\"").unwrap(),
            Algorithm::Sha256
        );
        let err = serde_json::from_str::<Algorithm>("\"md5\"").unwrap_err();
        let text = err.to_string();
        assert!(text.contains("md5"), "message was: {text}");
        assert!(text.contains("blake3"), "message was: {text}");
    }

    #[test]
    fn blake3_hasher_matches_known_empty_vector_and_is_chunk_stable() {
        let empty = hasher(Algorithm::Blake3).finalize_hex();
        assert_eq!(
            empty,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        let mut chunked = hasher(Algorithm::Blake3);
        chunked.update(b"ab");
        chunked.update(b"c");
        let mut whole = hasher(Algorithm::Blake3);
        whole.update(b"abc");
        assert_eq!(chunked.finalize_hex(), whole.finalize_hex());
    }

    #[test]
    fn sha256_hasher_matches_known_vectors() {
        let empty = hasher(Algorithm::Sha256).finalize_hex();
        assert_eq!(
            empty,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        let mut abc = hasher(Algorithm::Sha256);
        abc.update(b"abc");
        assert_eq!(
            abc.finalize_hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn jsonl_shape_is_pinned_byte_for_byte() {
        let dir = TempDir::new().unwrap();
        let header = fixed_header(&DiskIdentity {
            serial: "A1B2C3D4".to_owned(),
            size_bytes: Some(1000),
            label: Some("ARCHIVE".to_owned()),
        });
        let entries = vec![entry("фото/Закат.jpg", 7, 1_000_000_000, HEX64)];
        let path = write_manifest(dir.path(), &header, &entries).unwrap();

        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines();
        assert_eq!(
            lines.next().unwrap(),
            r#"{"v":1,"algorithm":"blake3","identity":{"serial":"A1B2C3D4","size_bytes":1000,"label":"ARCHIVE"},"created":"2026-05-01T12:00:00Z","last_verified":null,"last_refreshed":null,"generator":"ssd-guard/0.1"}"#
        );
        assert_eq!(
            lines.next().unwrap(),
            r#"{"path":"фото/Закат.jpg","size":7,"mtime_unix_nanos":1000000000,"hash":"abababababababababababababababababababababababababababababababab"}"#
        );
        assert_eq!(lines.next(), None);
        assert!(text.ends_with('\n'));
        assert!(!text.ends_with("\n\n"));
    }

    #[test]
    fn roundtrip_preserves_unicode_paths_and_exact_values() {
        let dir = TempDir::new().unwrap();
        let header = fixed_header(&identity(SERIAL_A));
        let entries = sample_entries();

        let path = write_manifest(dir.path(), &header, &entries).unwrap();
        assert_eq!(path, dir.path().join(MANIFEST_FILE_NAME));

        let (r_header, r_entries) = read_manifest(&path).unwrap();
        assert_eq!(r_header, header);
        assert_eq!(r_entries, entries);
    }

    #[test]
    fn write_manifest_creates_missing_directory() {
        let dir = TempDir::new().unwrap();
        let subdir = dir.path().join(MANIFEST_DIR_NAME);
        assert!(!subdir.exists());
        let path = write_manifest(&subdir, &fixed_header(&identity(SERIAL_A)), &[]).unwrap();
        assert!(subdir.is_dir());
        assert_eq!(path, subdir.join(MANIFEST_FILE_NAME));
        assert!(path.is_file());
    }

    #[test]
    fn header_identity_matches_is_a_pure_check() {
        let header = fixed_header(&identity(SERIAL_A));
        assert!(header.identity_matches(&identity(SERIAL_A)));
        assert!(!header.identity_matches(&identity("DEADBEEF")));
    }

    #[test]
    fn open_manifest_reports_fresh_when_file_missing() {
        let dir = TempDir::new().unwrap();
        let status =
            open_manifest(&dir.path().join(MANIFEST_FILE_NAME), &identity(SERIAL_A)).unwrap();
        assert!(matches!(status, ManifestStatus::Fresh));
    }

    #[test]
    fn open_manifest_valid_when_identity_matches() {
        let dir = TempDir::new().unwrap();
        let path = write_manifest(
            dir.path(),
            &fixed_header(&identity(SERIAL_A)),
            &sample_entries(),
        )
        .unwrap();
        let status = open_manifest(&path, &identity(SERIAL_A)).unwrap();
        let ManifestStatus::Valid { header, entries } = status else {
            panic!("expected Valid, got {status:?}");
        };
        assert_eq!(header.identity.serial, SERIAL_A);
        assert_eq!(entries.len(), 3);
    }

    #[test]
    fn foreign_identity_is_reported_not_applied_silently() {
        let dir = TempDir::new().unwrap();
        let path = write_manifest(
            dir.path(),
            &fixed_header(&identity(SERIAL_A)),
            &sample_entries(),
        )
        .unwrap();
        let status = open_manifest(&path, &identity("DEADBEEF")).unwrap();
        let ManifestStatus::Foreign {
            expected,
            found,
            header,
            entries,
        } = status
        else {
            panic!("expected Foreign, got {status:?}");
        };
        assert_eq!(expected.serial, "DEADBEEF");
        assert_eq!(found.serial, SERIAL_A);
        assert_eq!(header.identity.serial, SERIAL_A);
        assert_eq!(entries.len(), 3);
    }

    #[test]
    fn schema_version_2_is_a_clear_error_not_a_panic() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(MANIFEST_FILE_NAME);
        std::fs::write(
            &path,
            concat!(
                r#"{"v":2,"algorithm":"blake3","identity":{"serial":"S","size_bytes":null,"label":null},"#,
                r#""created":"2026-05-01T12:00:00Z","last_verified":null,"last_refreshed":null,"generator":"ssd-guard/0.1"}"#,
                '\n'
            ),
        )
        .unwrap();
        let err = read_manifest(&path).unwrap_err();
        assert!(matches!(err, SgError::ManifestFormat(_)));
        let text = err.to_string();
        assert!(
            text.contains("unsupported schema version: 2"),
            "was: {text}"
        );
    }

    #[test]
    fn unknown_algorithm_in_header_is_a_clear_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(MANIFEST_FILE_NAME);
        std::fs::write(
            &path,
            concat!(
                r#"{"v":1,"algorithm":"md5","identity":{"serial":"S","size_bytes":null,"label":null},"#,
                r#""created":"2026-05-01T12:00:00Z","last_verified":null,"last_refreshed":null,"generator":"ssd-guard/0.1"}"#,
                '\n'
            ),
        )
        .unwrap();
        let err = read_manifest(&path).unwrap_err();
        assert!(matches!(err, SgError::ManifestFormat(_)));
        let text = err.to_string();
        assert!(text.contains("md5"), "was: {text}");
        assert!(text.contains("unknown algorithm"), "was: {text}");
    }

    #[test]
    fn broken_entry_line_reports_its_line_number() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(MANIFEST_FILE_NAME);
        // Line 1 header, line 2 blank (skipped), line 3 broken entry.
        let content = format!(
            "{}\n\n{{not json}}\n",
            serde_json::to_string(&fixed_header(&identity(SERIAL_A))).unwrap()
        );
        std::fs::write(&path, content).unwrap();
        let err = read_manifest(&path).unwrap_err();
        assert!(matches!(err, SgError::ManifestFormat(_)));
        let text = err.to_string();
        assert!(text.contains("line 3"), "was: {text}");
    }

    #[test]
    fn empty_lines_are_skipped_everywhere() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(MANIFEST_FILE_NAME);
        let content = format!(
            "\n{}\n\n{}\n\n",
            serde_json::to_string(&fixed_header(&identity(SERIAL_A))).unwrap(),
            serde_json::to_string(&entry("a.txt", 1, 0, HEX64)).unwrap()
        );
        std::fs::write(&path, content).unwrap();
        let (header, entries) = read_manifest(&path).unwrap();
        assert_eq!(header.identity.serial, SERIAL_A);
        assert_eq!(entries.len(), 1);
    }

    #[test]
    fn non_utf8_manifest_is_a_format_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join(MANIFEST_FILE_NAME);
        std::fs::write(&path, [0xff, 0xfe, b'{', b'\n']).unwrap();
        let err = read_manifest(&path).unwrap_err();
        assert!(matches!(err, SgError::ManifestFormat(_)));
    }

    #[test]
    fn backslash_entry_paths_are_rejected_before_any_write() {
        let dir = TempDir::new().unwrap();
        let entries = vec![entry("фото\\Закат.jpg", 1, 0, HEX64)];
        let err = write_manifest(dir.path(), &fixed_header(&identity(SERIAL_A)), &entries);
        assert!(matches!(err, Err(SgError::InvalidArgs(_))));
        // Nothing was written at all.
        assert!(!dir.path().join(MANIFEST_FILE_NAME).exists());
    }

    /// Test seam for atomicity: a real temp file whose writer dies midway
    /// (TESTING.md §1 "прерванная запись не портит старый манифест").
    struct FailMidway {
        file: std::fs::File,
        remaining: usize,
    }

    impl Write for FailMidway {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if buf.len() > self.remaining {
                return Err(std::io::Error::other("mock failure: disk full"));
            }
            self.remaining -= buf.len();
            self.file.write(buf)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.file.flush()
        }
    }

    impl TempFile for FailMidway {
        fn finalize(self) -> std::io::Result<()> {
            Err(std::io::Error::other("mock failure: sync failed"))
        }
    }

    #[test]
    fn failed_write_keeps_old_manifest_and_leaves_no_temp_files() {
        let dir = TempDir::new().unwrap();
        let path = write_manifest(
            dir.path(),
            &fixed_header(&identity(SERIAL_A)),
            &sample_entries(),
        )
        .unwrap();
        let before = std::fs::read(&path).unwrap();

        let result = write_header_and_entries_to(
            &path,
            &fixed_header(&identity("99887766")),
            &sample_entries(),
            |temp| {
                let file = std::fs::File::create(temp)?;
                Ok(FailMidway {
                    file,
                    remaining: 16, // header line alone exceeds this
                })
            },
        );
        assert!(result.is_err());

        // Old manifest byte-for-byte intact; exactly one file left in the dir.
        assert_eq!(std::fs::read(&path).unwrap(), before);
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(std::result::Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec![MANIFEST_FILE_NAME.to_owned()]);
    }

    #[test]
    fn rewrite_replaces_existing_manifest_via_rename() {
        // std::fs::rename must replace the existing target on Windows
        // (MoveFileEx with MOVEFILE_REPLACE_EXISTING) — pinned here.
        let dir = TempDir::new().unwrap();
        let path = write_manifest(
            dir.path(),
            &fixed_header(&identity(SERIAL_A)),
            &sample_entries(),
        )
        .unwrap();
        let second = fixed_header(&identity("B2C3D4E5"));
        write_manifest(dir.path(), &second, &[]).unwrap();
        let (header, entries) = read_manifest(&path).unwrap();
        assert_eq!(header, second);
        assert!(entries.is_empty());
        let leftovers: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(std::result::Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(leftovers, vec![MANIFEST_FILE_NAME.to_owned()]);
    }

    #[test]
    fn mark_verified_and_mark_refreshed_touch_only_the_header() {
        let dir = TempDir::new().unwrap();
        let path = write_manifest(
            dir.path(),
            &fixed_header(&identity(SERIAL_A)),
            &sample_entries(),
        )
        .unwrap();

        let (before, entries_before) = read_manifest(&path).unwrap();
        assert_eq!(before.last_verified, None);
        assert_eq!(before.last_refreshed, None);

        mark_verified(&path, ts("2026-06-01T10:00:00Z")).unwrap();
        let (header, entries) = read_manifest(&path).unwrap();
        assert_eq!(
            parsed_stamp(&header.last_verified),
            ts("2026-06-01T10:00:00Z")
        );
        assert_eq!(header.last_refreshed, None);
        assert_eq!(header.created, before.created);
        assert_eq!(header.identity, before.identity);
        assert_eq!(entries, entries_before);

        mark_refreshed(&path, ts("2026-07-01T09:30:00Z")).unwrap();
        let (header, entries_after) = read_manifest(&path).unwrap();
        assert_eq!(
            parsed_stamp(&header.last_refreshed),
            ts("2026-07-01T09:30:00Z")
        );
        assert_eq!(
            parsed_stamp(&header.last_verified),
            ts("2026-06-01T10:00:00Z")
        );
        assert_eq!(entries_after, entries_before);
    }

    #[test]
    fn header_new_sets_defaults_and_generator() {
        let header = ManifestHeader::new(identity(SERIAL_A), Algorithm::Sha256);
        assert_eq!(header.v, 1);
        assert_eq!(header.algorithm, Algorithm::Sha256);
        assert_eq!(header.generator, "ssd-guard/0.1");
        assert_eq!(header.last_verified, None);
        assert_eq!(header.last_refreshed, None);
        // `created` parses back as a valid RFC3339 instant.
        assert_eq!(
            parsed_stamp(&Some(header.created.clone())),
            ts(&header.created)
        );
    }

    #[test]
    fn write_manifest_file_targets_an_explicit_path() {
        // The `--manifest <path>` override: arbitrary file name, parent dir
        // created, same atomic write and roundtrip.
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("custom").join("archive-copy.jsonl");
        write_manifest_file(&path, &fixed_header(&identity(SERIAL_A)), &sample_entries())
            .expect("write to explicit path");
        assert!(path.is_file());
        let (header, entries) = read_manifest(&path).unwrap();
        assert_eq!(header, fixed_header(&identity(SERIAL_A)));
        assert_eq!(entries, sample_entries());
    }
}
