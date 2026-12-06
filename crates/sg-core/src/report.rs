//! Report generation (ARCHITECTURE.md "report.rs", UX.md "Отчёты",
//! DECISIONS.md D8): the combined txt + json artifact written after a pass.
//!
//! The JSON report is the machine-contract document: the `smart`/`verify`
//! sections carry the same `result` objects the subcommand envelopes use
//! (schemas pinned by the earlier golden tests), and the whole document is
//! deterministic — a fixed field set via serde structs, keys in serde_json's
//! stable sorted-map order. The txt report is the human-readable mirror with
//! no ANSI colors — it is a file, not a terminal stream.
//!
//! Owner decision of 2026-12-04 (report readability): the per-file table no
//! longer lives in the report — the huge corrupted/locked/skipped lists made
//! an archive-scale report unreadable. The report keeps counters and a
//! `details` pointer; every per-file row (path, category, size, hash) goes
//! to the separate hashes sidecar written next to the report
//! (`ssd-guard-hashes-<volume>-<YYYYMMDD-HHMM>.txt`, or `<base>.hashes.txt`
//! for an explicit `--out <base>`). The verify section of the report JSON
//! therefore is the envelope shape minus the three lists, plus the
//! `details_file` name.
//!
//! File naming (UX.md): `ssd-guard-report-<volume>-<YYYYMMDD-HHMM>.txt` and
//! `.json`, written by [`write_reports`] into the caller-chosen directory
//! (cwd or `--out`; whether to also copy one onto the archive volume is a
//! caller policy decision, this module simply writes where it is told).
//! Overwriting an existing report with the same name is allowed (the name is
//! minute-granular).

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::SgError;
use crate::traits::DiskIdentity;
use crate::verify::{VerifyCategory, VerifyRun};

/// Prefix and stem of the report file names (UX.md "Отчёты").
pub const REPORT_FILE_PREFIX: &str = "ssd-guard-report";

/// Prefix of the hashes sidecar file names (owner decision of 2026-12-04).
pub const HASHES_FILE_PREFIX: &str = "ssd-guard-hashes";

/// Fallback for a volume hint that sanitizes to nothing.
pub const DEFAULT_VOLUME_TAG: &str = "vol";

/// Header of the report document: when it was generated and by which build.
#[derive(Debug, Clone, Serialize)]
pub struct ReportMeta {
    /// Generation instant, RFC3339 (rendered by `jiff`).
    pub generated_at: String,
    /// `ssd-guard/<version>` (workspace version via CARGO_PKG_VERSION).
    pub generator: String,
    /// Identity of the reported volume; `null` when the probe failed or was
    /// not run.
    pub identity: Option<DiskIdentity>,
}

impl ReportMeta {
    /// Builds a header with the [`generator_string`] of this build.
    pub fn new(generated_at: impl Into<String>) -> Self {
        Self {
            generated_at: generated_at.into(),
            generator: generator_string(),
            identity: None,
        }
    }
}

/// Wear accounting of the pass being reported (VERDICT.md thresholds and the
/// wizard's "wear cost" fact are filled from the manifest/SMART, not here).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ReportWear {
    /// Bytes actually written to the medium by this pass: verify writes
    /// nothing to the data volume (0), refresh fills the real count (step 11).
    pub bytes_written_pass: u64,
}

/// Everything one report covers (UX.md "Отчёты": date, identity, versions,
/// SMART, verify summary, refresh if it ran, verdict, wear). The section
/// payloads reuse the machine-contract `result` objects verbatim; a section
/// that did not run serializes as JSON `null`. The per-file table is NOT a
/// part of the document: it rides in [`ReportData::hashes`] and the writers
/// put it into the sidecar hashes file (owner decision of 2026-12-04).
#[derive(Debug, Clone, Serialize)]
pub struct ReportData {
    /// Generation header (date, generator version, volume identity).
    pub meta: ReportMeta,
    /// The `smart` result object (same JSON as in the `smart` envelope).
    pub smart: Option<serde_json::Value>,
    /// The `verify` result object: the envelope shape minus the corrupted/
    /// locked/skipped lists, plus the `details_file` sidecar name (owner
    /// decision of 2026-12-04 — the lists moved to the hashes file).
    pub verify: Option<serde_json::Value>,
    /// The `refresh` result object; always `null` until step 11.
    pub refresh: Option<serde_json::Value>,
    /// The verdict in its machine form (VERDICT.md); `null` until step 10.
    pub verdict: Option<serde_json::Value>,
    /// Wear accounting of the current pass.
    pub wear: ReportWear,
    /// Raw non-fatal diagnostics of the pass (SMART source notes, degradation
    /// reasons — the same strings the machine contract carries in the
    /// envelope's `warnings`). Reports are machine-readable artifacts, so the
    /// raw text lives HERE; the wizard's human output compresses it to one
    /// line (UX.md tone rules, owner decision of 2026-12-04).
    pub warnings: Vec<String>,
    /// The full per-file table for the hashes sidecar; never serialized into
    /// the report itself (`skip` — the sidecar carries it, the report stays
    /// readable, owner decision of 2026-12-04).
    #[serde(skip)]
    pub hashes: Vec<HashRow>,
}

impl ReportData {
    /// Empty report (all sections `null`) with the given generation instant
    /// and a zeroed wear counter; callers fill in the sections they ran.
    pub fn new(generated_at: impl Into<String>) -> Self {
        Self {
            meta: ReportMeta::new(generated_at),
            smart: None,
            verify: None,
            refresh: None,
            verdict: None,
            wear: ReportWear::default(),
            warnings: Vec::new(),
            hashes: Vec::new(),
        }
    }
}

/// One per-file row of the hashes sidecar (owner decision of 2026-12-04):
/// path relative to the scan root, stable category code (skipped rows carry
/// the reason as `skipped:<code>`), declared size in bytes and the computed
/// hash when the content could be read (`None` for locked/skipped files).
#[derive(Debug, Clone, PartialEq)]
pub struct HashRow {
    /// Path relative to the scan root, UTF-8, `/` separators.
    pub path: String,
    /// Stable category code; a skip reason rides as `skipped:<code>`.
    pub category: String,
    /// Declared size of the file, bytes (`0` when unknown).
    pub size: u64,
    /// Computed content hash, lowercase hex; `None` when not read.
    pub hash: Option<String>,
}

/// Builds the hashes sidecar rows from a verify run: one row per processed
/// file in the stable result order.
pub fn hash_rows(run: &VerifyRun) -> Vec<HashRow> {
    run.result
        .files
        .iter()
        .map(|file| HashRow {
            path: file.rel_path.clone(),
            category: match &file.category {
                VerifyCategory::Skipped(reason) => format!("skipped:{}", reason.code()),
                other => other.code().to_owned(),
            },
            size: file.size,
            hash: file.hash.clone(),
        })
        .collect()
}

/// The verify section of the REPORT (not the envelope): the envelope shape
/// minus the corrupted/locked/skipped lists, plus the `details_file` pointer
/// to the hashes sidecar (owner decision of 2026-12-04 — the report stays
/// readable at archive scale; the per-file table lives in the sidecar).
pub fn build_report_verify(run: &VerifyRun, hashes_file: Option<&str>) -> serde_json::Value {
    let stats = &run.result.stats;
    let identity =
        serde_json::to_value(run.identity.as_ref()).expect("DiskIdentity cannot fail to serialize");
    let mut object = serde_json::json!({
        "root": run.root.display().to_string(),
        "identity": identity,
        "fresh": run.fresh,
        "foreign": run.foreign,
        "stats": {
            "total": stats.total,
            "matched": stats.matched,
            "new": stats.new,
            "changed": stats.changed,
            "corrupted": stats.corrupted,
            "locked": stats.locked,
            "skipped": stats.skipped,
            "deleted": stats.deleted,
            "bytes_read": stats.bytes_read,
            "duration_s": stats.duration.as_secs_f64(),
            "throughput_mbps": stats.throughput_bps / 1_000_000.0,
        },
    });
    if let (Some(name), Some(verify)) = (hashes_file, object.as_object_mut()) {
        verify.insert(
            "details_file".to_owned(),
            serde_json::Value::from(name.to_owned()),
        );
    }
    object
}

/// The `ssd-guard/<version>` generator string of this build.
pub fn generator_string() -> String {
    format!("ssd-guard/{}", env!("CARGO_PKG_VERSION"))
}

/// Builds the deterministic report document. The field set is fixed by the
/// serde structs and the emitted key order is serde_json's stable sorted-map
/// order — the same convention the envelope goldens pin since step 2.
pub fn render_json(data: &ReportData) -> serde_json::Value {
    serde_json::to_value(data).expect("ReportData serialization cannot fail")
}

/// Renders the human-readable txt report: a header (date, generator,
/// identity) and the SMART / VERIFY / REFRESH / VERDICT / WEAR sections.
/// The per-file lists are NOT printed here (owner decision of 2026-12-04:
/// at archive scale they made the report unreadable) — the VERIFY section
/// carries the counters and a `details:` pointer to the hashes sidecar. A
/// section that has no data prints `n/a`; the output never contains ANSI
/// colors (it is a file).
pub fn render_txt(data: &ReportData) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("SSD Guard report".to_owned());
    lines.push(format!("Generated: {}", data.meta.generated_at));
    lines.push(format!("Generator: {}", data.meta.generator));
    lines.push(identity_line(&data.meta.identity));

    lines.push(String::new());
    lines.push("[SMART]".to_owned());
    match &data.smart {
        Some(value) => lines.extend(smart_lines(value)),
        None => lines.push("n/a".to_owned()),
    }

    lines.push(String::new());
    lines.push("[VERIFY]".to_owned());
    match &data.verify {
        Some(value) => lines.extend(verify_lines(value)),
        None => lines.push("n/a".to_owned()),
    }

    lines.push(String::new());
    lines.push("[REFRESH]".to_owned());
    match &data.refresh {
        Some(value) => lines.extend(generic_lines(value)),
        None => lines.push("n/a".to_owned()),
    }

    lines.push(String::new());
    lines.push("[VERDICT]".to_owned());
    match &data.verdict {
        Some(value) => lines.extend(generic_lines(value)),
        None => lines.push("n/a".to_owned()),
    }

    lines.push(String::new());
    lines.push("[WEAR]".to_owned());
    lines.push(format!(
        "bytes_written_pass: {}",
        data.wear.bytes_written_pass
    ));

    // Raw diagnostics appendix (machine-oriented): only when something was
    // collected, so quiet runs keep their byte-stable shape.
    if !data.warnings.is_empty() {
        lines.push(String::new());
        lines.push("[WARNINGS]".to_owned());
        for warning in &data.warnings {
            lines.push(warning.clone());
        }
    }

    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Builds both report file names (txt first, json second) for `volume_hint`
/// at minute `now` (UX.md): `ssd-guard-report-<vol>-<YYYYMMDD-HHMM>.{txt,json}`.
/// `<vol>` is the sanitized volume hint ([`sanitize_volume_hint`]); the time
/// format is exactly `YYYYMMDD-HHMM`.
pub fn report_file_names(volume_hint: &str, now: jiff::ZonedDateTime) -> (String, String) {
    let stamp = now.strftime("%Y%m%d-%H%M").to_string();
    let stem = format!(
        "{REPORT_FILE_PREFIX}-{}-{stamp}",
        sanitize_volume_hint(volume_hint)
    );
    (format!("{stem}.txt"), format!("{stem}.json"))
}

/// The hashes sidecar name matching a report txt name (owner decision of
/// 2026-12-04): the default `ssd-guard-report-<tag>-<stamp>.txt` pairs with
/// `ssd-guard-hashes-<tag>-<stamp>.txt`; any other base becomes
/// `<base>.hashes.txt` (the explicit `--out <base>` form).
pub fn hashes_name_for_txt(txt_name: &str) -> String {
    if let Some(rest) = txt_name.strip_prefix(&format!("{REPORT_FILE_PREFIX}-")) {
        return format!("{HASHES_FILE_PREFIX}-{rest}");
    }
    match txt_name.strip_suffix(".txt") {
        Some(base) => format!("{base}.hashes.txt"),
        None => format!("{txt_name}.hashes.txt"),
    }
}

/// Writes the report pair plus the hashes sidecar into `out_dir` (created
/// when missing) and returns the (txt, json, hashes) paths. The caller
/// decides the directory: cwd by default (the archive volume must stay
/// untouched — UX.md "Отчёты"), `--out <path>` as the override. A same-named
/// report from the same minute is overwritten.
pub fn write_reports(
    out_dir: &Path,
    data: &mut ReportData,
    volume_hint: &str,
    now: jiff::ZonedDateTime,
) -> Result<(PathBuf, PathBuf, PathBuf), SgError> {
    std::fs::create_dir_all(out_dir)?;
    let (txt_name, json_name) = report_file_names(volume_hint, now);
    let hashes_name = hashes_name_for_txt(&txt_name);
    inject_details_file(data, &hashes_name);
    let txt_path = out_dir.join(txt_name);
    let json_path = out_dir.join(json_name);
    let hashes_path = out_dir.join(hashes_name);
    std::fs::write(&txt_path, render_txt(data))?;
    let json_text =
        serde_json::to_string(&render_json(data)).expect("report JSON serialization cannot fail");
    // Single line + trailing newline: the same shape the machine contract
    // uses on stdout (UX.md "json — идентичен машинному контракту").
    std::fs::write(&json_path, format!("{json_text}\n"))?;
    std::fs::write(&hashes_path, render_hashes(data))?;
    Ok((txt_path, json_path, hashes_path))
}

/// Fills the `details_file` pointer inside the verify section (a no-op when
/// the report has no verify object). Called by the writers once the sidecar
/// name is final — callers build the verify object without knowing it.
fn inject_details_file(data: &mut ReportData, hashes_name: &str) {
    if let Some(verify) = data.verify.as_mut() {
        if let Some(object) = verify.as_object_mut() {
            object.insert(
                "details_file".to_owned(),
                serde_json::Value::from(hashes_name.to_owned()),
            );
        }
    }
}

/// Resolves the `--out <path>` value of the `verify`/`refresh` subcommands
/// (UX.md "Отчёты", owner decision of 2026-12-01) into the (txt, json) report
/// paths. `out` is either a DIRECTORY (an existing one, or a path ending in a
/// separator — created on write) → the default minute-stamped names inside
/// it; or the BASE name of the report without an extension → `<base>.txt` /
/// `<base>.json` next to it. A trailing `.txt`/`.json` on the base is
/// stripped case-insensitively, so a user who passed an extension anyway
/// still gets the documented pair.
pub fn resolve_report_targets(
    out: &Path,
    volume_hint: &str,
    now: jiff::ZonedDateTime,
) -> (PathBuf, PathBuf) {
    let as_text = out.to_string_lossy();
    let looks_like_dir = as_text.ends_with('/') || as_text.ends_with('\\');
    if looks_like_dir || out.is_dir() {
        let (txt_name, json_name) = report_file_names(volume_hint, now);
        return (out.join(txt_name), out.join(json_name));
    }
    // Base-name form: strip a .txt/.json extension when the user added one.
    let base: PathBuf = match out.extension().and_then(|ext| ext.to_str()) {
        Some(ext) if ext.eq_ignore_ascii_case("txt") || ext.eq_ignore_ascii_case("json") => {
            out.with_extension("")
        }
        _ => out.to_path_buf(),
    };
    let mut txt = base.clone().into_os_string();
    txt.push(".txt");
    let mut json = base.into_os_string();
    json.push(".json");
    (PathBuf::from(txt), PathBuf::from(json))
}

/// Like [`write_reports`], but for the explicit `--out <path>` of the
/// `verify`/`refresh` subcommands (UX.md "Отчёты"): the value is resolved by
/// [`resolve_report_targets`], parent directories are created when missing,
/// and the same txt + json documents are written plus the hashes sidecar
/// (`<base>.hashes.txt`). Returns the (txt, json, hashes) paths.
pub fn write_reports_out(
    out: &Path,
    data: &mut ReportData,
    volume_hint: &str,
    now: jiff::ZonedDateTime,
) -> Result<(PathBuf, PathBuf, PathBuf), SgError> {
    let (txt_path, json_path) = resolve_report_targets(out, volume_hint, now);
    let hashes_name = hashes_name_for_txt(
        txt_path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("report.txt"),
    );
    inject_details_file(data, &hashes_name);
    let hashes_path = txt_path.with_file_name(hashes_name);
    if let Some(parent) = txt_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&txt_path, render_txt(data))?;
    let json_text =
        serde_json::to_string(&render_json(data)).expect("report JSON serialization cannot fail");
    std::fs::write(&json_path, format!("{json_text}\n"))?;
    std::fs::write(&hashes_path, render_hashes(data))?;
    Ok((txt_path, json_path, hashes_path))
}

/// Sanitizes a volume hint into a file-name-safe tag: `[A-Za-z0-9_-]` are
/// kept, the drive-letter separator `:` is dropped (`E:` → `E`), everything
/// else (unicode labels, spaces, separators) becomes `-`; an empty result
/// falls back to [`DEFAULT_VOLUME_TAG`].
fn sanitize_volume_hint(hint: &str) -> String {
    let mut out = String::with_capacity(hint.len());
    for c in hint.chars() {
        if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
            out.push(c);
        } else if c == ':' {
            // Drive-letter separator is illegal in a file name anyway.
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        DEFAULT_VOLUME_TAG.to_owned()
    } else {
        out
    }
}

/// The header identity line; parts the probe could not determine are omitted,
/// a fully absent identity prints `n/a`.
fn identity_line(identity: &Option<DiskIdentity>) -> String {
    let Some(identity) = identity else {
        return "Identity: n/a".to_owned();
    };
    let mut parts = vec![format!("serial={}", identity.serial)];
    if let Some(size) = identity.size_bytes {
        parts.push(format!("size={size}"));
    }
    if let Some(label) = &identity.label {
        parts.push(format!("label={label}"));
    }
    format!("Identity: {}", parts.join(", "))
}

/// One `key: value` line; JSON strings are printed raw (no quotes), the rest
/// uses the compact serde_json form (`true`, `2.0`, `[...]`, `{...}`).
fn value_line(key: &str, value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => format!("{key}: {s}"),
        other => format!("{key}: {other}"),
    }
}

/// The SMART section lines: every present field of the `smart` result object
/// in the stable contract field order; null/absent fields are not printed.
fn smart_lines(value: &serde_json::Value) -> Vec<String> {
    const FIELDS: [&str; 11] = [
        "device",
        "passed",
        "model",
        "serial",
        "temperature_c",
        "power_on_hours",
        "media_errors",
        "reallocated",
        "udma_crc_errors",
        "available_spare_pct",
        "capacity_bytes",
    ];
    FIELDS
        .iter()
        .filter_map(|field| {
            let v = value.get(*field)?;
            if v.is_null() {
                None
            } else {
                Some(value_line(field, v))
            }
        })
        .collect()
}

/// The VERIFY section lines: counters, then the `details:` pointer to the
/// hashes sidecar that carries the per-file table (owner decision of
/// 2026-12-04).
fn verify_lines(value: &serde_json::Value) -> Vec<String> {
    const STAT_FIELDS: [&str; 11] = [
        "total",
        "matched",
        "new",
        "changed",
        "corrupted",
        "locked",
        "skipped",
        "deleted",
        "bytes_read",
        "duration_s",
        "throughput_mbps",
    ];
    let mut lines = Vec::new();
    if let Some(stats) = value.get("stats") {
        for field in STAT_FIELDS {
            if let Some(v) = stats.get(field) {
                lines.push(value_line(field, v));
            }
        }
    }
    if let Some(name) = value
        .get("details_file")
        .and_then(serde_json::Value::as_str)
    {
        lines.push(format!("details: {name}"));
    }
    lines
}

/// Renders the hashes sidecar document: a small header (generator, date,
/// identity, root) and one tab-separated row per processed file
/// (`path<TAB>category<TAB>size<TAB>hash`; unreadable files show `-` in the
/// hash column, skip reasons ride in the category as `skipped:<code>`).
pub fn render_hashes(data: &ReportData) -> String {
    let mut lines: Vec<String> = Vec::new();
    lines.push("SSD Guard hashes".to_owned());
    lines.push(format!("Generated: {}", data.meta.generated_at));
    lines.push(format!("Generator: {}", data.meta.generator));
    lines.push(identity_line(&data.meta.identity));
    if let Some(verify) = &data.verify {
        if let Some(root) = verify.get("root").and_then(serde_json::Value::as_str) {
            lines.push(format!("Root: {root}"));
        }
    }
    lines.push("path\tcategory\tsize\thash".to_owned());
    for row in &data.hashes {
        lines.push(format!(
            "{}\t{}\t{}\t{}",
            row.path,
            row.category,
            row.size,
            row.hash.as_deref().unwrap_or("-"),
        ));
    }
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Generic section lines for opaque payloads (refresh now, verdict until
/// step 10 grows its own renderer): top-level scalars as `key: value`,
/// nested values as compact JSON. Keys come out in the stable sorted order.
fn generic_lines(value: &serde_json::Value) -> Vec<String> {
    match value {
        serde_json::Value::Object(map) => map.iter().map(|(k, v)| value_line(k, v)).collect(),
        other => vec![other.to_string()],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A zoned datetime fixed at the UX.md example minute (2026-12-01
    /// 19:42 UTC).
    fn example_zoned() -> jiff::ZonedDateTime {
        let ts: jiff::Timestamp = "2026-12-01T19:42:00Z".parse().expect("valid timestamp");
        ts.to_zoned_datetime(jiff::tz::TimeZone::UTC)
    }

    /// The fixed ReportData shared by the golden tests (identity, a smart
    /// object with fixed fields incl. nulls, a slim verify object with the
    /// details_file pointer (owner decision of 2026-12-04), no
    /// refresh/verdict, wear = 12345, and the per-file rows for the sidecar).
    fn golden_report_data() -> ReportData {
        let mut data = ReportData::new("2026-12-01T19:42:00Z");
        data.meta.identity = Some(DiskIdentity {
            serial: "A1B2C3D4".to_owned(),
            size_bytes: Some(1_000_000),
            label: Some("TESTVOL".to_owned()),
        });
        data.smart = Some(serde_json::json!({
            "device": r"\\.\PhysicalDrive1",
            "passed": true,
            "model": "Samsung SSD 860 EVO 2TB",
            "serial": "S4ZBNB0N511206J",
            "temperature_c": 34,
            "power_on_hours": 8760,
            "media_errors": serde_json::Value::Null,
            "reallocated": 0,
            "udma_crc_errors": 0,
            "available_spare_pct": serde_json::Value::Null,
            "capacity_bytes": 2_000_398_934_016u64,
        }));
        data.verify = Some(serde_json::json!({
            "root": "E:\\",
            "identity": {
                "serial": "A1B2C3D4",
                "size_bytes": 1_000_000,
                "label": "TESTVOL",
            },
            "fresh": false,
            "foreign": false,
            "stats": {
                "total": 4,
                "matched": 2,
                "new": 0,
                "changed": 0,
                "corrupted": 1,
                "locked": 0,
                "skipped": 1,
                "deleted": 0,
                "bytes_read": 512,
                "duration_s": 2.0,
                "throughput_mbps": 0.256,
            },
            "details_file": "ssd-guard-hashes-E-20261201-1942.txt",
        }));
        data.refresh = None;
        data.verdict = None;
        data.wear.bytes_written_pass = 12345;
        data.hashes = vec![
            HashRow {
                path: "docs/notes.txt".to_owned(),
                category: "matched".to_owned(),
                size: 256,
                hash: Some("aabb".to_owned()),
            },
            HashRow {
                path: "docs/broken.txt".to_owned(),
                category: "corrupted".to_owned(),
                size: 256,
                hash: Some("ccdd".to_owned()),
            },
            HashRow {
                path: "$RECYCLE.BIN/junk".to_owned(),
                category: "skipped:system".to_owned(),
                size: 0,
                hash: None,
            },
        ];
        data
    }

    #[test]
    fn golden_json_is_byte_stable() {
        // Pins the whole document: sorted-map key order (meta, refresh,
        // smart, verdict, verify, warnings, wear at the top level), nulls for
        // the sections that did not run and the exact nested payloads. The
        // verify section is the slim report shape (owner decision of
        // 2026-12-04): no per-file lists, the details_file pointer instead;
        // the hashes rows never serialize into the document.
        let golden = r#"{"meta":{"generated_at":"2026-12-01T19:42:00Z","generator":"ssd-guard/0.1.0","identity":{"label":"TESTVOL","serial":"A1B2C3D4","size_bytes":1000000}},"refresh":null,"smart":{"available_spare_pct":null,"capacity_bytes":2000398934016,"device":"\\\\.\\PhysicalDrive1","media_errors":null,"model":"Samsung SSD 860 EVO 2TB","passed":true,"power_on_hours":8760,"reallocated":0,"serial":"S4ZBNB0N511206J","temperature_c":34,"udma_crc_errors":0},"verdict":null,"verify":{"details_file":"ssd-guard-hashes-E-20261201-1942.txt","foreign":false,"fresh":false,"identity":{"label":"TESTVOL","serial":"A1B2C3D4","size_bytes":1000000},"root":"E:\\","stats":{"bytes_read":512,"changed":0,"corrupted":1,"deleted":0,"duration_s":2.0,"locked":0,"matched":2,"new":0,"skipped":1,"throughput_mbps":0.256,"total":4}},"warnings":[],"wear":{"bytes_written_pass":12345}}"#;
        let rendered = serde_json::to_string(&render_json(&golden_report_data())).unwrap();
        assert_eq!(rendered, golden);
    }

    #[test]
    fn golden_txt_is_byte_stable_without_ansi() {
        let golden = "\
SSD Guard report
Generated: 2026-12-01T19:42:00Z
Generator: ssd-guard/0.1.0
Identity: serial=A1B2C3D4, size=1000000, label=TESTVOL

[SMART]
device: \\\\.\\PhysicalDrive1
passed: true
model: Samsung SSD 860 EVO 2TB
serial: S4ZBNB0N511206J
temperature_c: 34
power_on_hours: 8760
reallocated: 0
udma_crc_errors: 0
capacity_bytes: 2000398934016

[VERIFY]
total: 4
matched: 2
new: 0
changed: 0
corrupted: 1
locked: 0
skipped: 1
deleted: 0
bytes_read: 512
duration_s: 2.0
throughput_mbps: 0.256
details: ssd-guard-hashes-E-20261201-1942.txt

[REFRESH]
n/a

[VERDICT]
n/a

[WEAR]
bytes_written_pass: 12345
";
        let text = render_txt(&golden_report_data());
        assert_eq!(text, golden);
        // It is a file, not a terminal stream: no ANSI escapes ever.
        assert!(!text.contains('\u{1b}'));
    }

    /// The hashes sidecar (owner decision of 2026-12-04): header plus one
    /// tab-separated row per file; unreadable rows show `-` in the hash
    /// column, skip reasons ride in the category.
    #[test]
    fn hashes_sidecar_renders_rows_and_header() {
        let text = render_hashes(&golden_report_data());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "SSD Guard hashes");
        assert!(lines.contains(&"Root: E:\\"), "{text}");
        assert!(lines.contains(&"path\tcategory\tsize\thash"), "{text}");
        assert!(
            lines.contains(&"docs/notes.txt\tmatched\t256\taabb"),
            "{text}"
        );
        assert!(
            lines.contains(&"docs/broken.txt\tcorrupted\t256\tccdd"),
            "{text}"
        );
        assert!(
            lines.contains(&"$RECYCLE.BIN/junk\tskipped:system\t0\t-"),
            "{text}"
        );
    }

    /// The sidecar name mirrors the report name: the default prefix swaps
    /// `report` for `hashes`, an explicit base gets the `.hashes` suffix.
    #[test]
    fn hashes_name_pairs_with_report_name() {
        assert_eq!(
            hashes_name_for_txt("ssd-guard-report-E-20261201-1942.txt"),
            "ssd-guard-hashes-E-20261201-1942.txt"
        );
        assert_eq!(hashes_name_for_txt("my-run.txt"), "my-run.hashes.txt");
        assert_eq!(
            hashes_name_for_txt("no-extension"),
            "no-extension.hashes.txt"
        );
    }

    /// Raw diagnostics ride in the report (machines): the JSON `warnings`
    /// array and the txt [WARNINGS] appendix carry them verbatim; a quiet
    /// run renders no warnings section at all (owner decision of
    /// 2026-12-04: the wizard's human output compresses them to one line).
    #[test]
    fn warnings_render_in_json_and_txt_appendix() {
        const RAW: &str = "native SAT/ATA pass-through query failed: \
SCSI status 2 — descriptor sense: key 11";
        let mut data = golden_report_data();
        data.warnings = vec![RAW.to_owned()];
        let parsed = render_json(&data);
        assert_eq!(parsed["warnings"], serde_json::json!([RAW]));

        let text = render_txt(&data);
        assert!(text.contains("[WARNINGS]"), "{text}");
        assert!(text.contains(RAW), "{text}");

        let quiet = render_txt(&golden_report_data());
        assert!(!quiet.contains("[WARNINGS]"), "no empty section: {quiet}");
    }

    #[test]
    fn rendered_json_is_valid_and_has_all_ux_sections() {
        let parsed: serde_json::Value =
            serde_json::from_value(render_json(&golden_report_data())).expect("valid JSON");
        // Every section UX.md names, at the exact top-level key.
        for key in ["meta", "smart", "verify", "refresh", "verdict", "wear"] {
            assert!(parsed.get(key).is_some(), "missing section: {key}");
        }
        assert_eq!(parsed["meta"]["generated_at"], "2026-12-01T19:42:00Z");
        assert!(
            parsed["meta"]["generator"]
                .as_str()
                .unwrap()
                .starts_with("ssd-guard/"),
            "generator carries the version"
        );
        assert_eq!(parsed["meta"]["identity"]["serial"], "A1B2C3D4");
        assert_eq!(parsed["wear"]["bytes_written_pass"], 12345);
        // Sections that did not run are explicit nulls.
        assert_eq!(parsed["refresh"], serde_json::Value::Null);
        assert_eq!(parsed["verdict"], serde_json::Value::Null);
    }

    #[test]
    fn file_names_match_ux_pattern_and_sanitize() {
        let now = example_zoned();
        let (txt, json) = report_file_names("E:", now);
        // UX.md example, byte for byte.
        assert_eq!(txt, "ssd-guard-report-E-20261201-1942.txt");
        assert_eq!(json, "ssd-guard-report-E-20261201-1942.json");
        // Decomposed: prefix / volume tag / minute-stamp / extension. The
        // tag itself may contain dashes, so split by the fixed stamp width.
        let stem = txt
            .strip_prefix("ssd-guard-report-")
            .and_then(|s| s.strip_suffix(".txt"))
            .expect("prefix+extension");
        let stamp_width = "20261201-1942".len();
        assert!(stem.len() > stamp_width, "stem too short: {stem}");
        let (tag, stamp) = stem.split_at(stem.len() - stamp_width);
        let tag = tag.strip_suffix('-').expect("dash before the stamp");
        assert_eq!(stamp, "20261201-1942");
        assert_eq!(tag, "E");

        // The stamp is exactly YYYYMMDD-HHMM (minute granularity).
        let earlier = jiff::Timestamp::from_second(1_767_604_020).expect("valid timestamp");
        let (txt2, _) = report_file_names("D", earlier.to_zoned_datetime(jiff::tz::TimeZone::UTC));
        assert!(txt2.contains("-20260105-0907."), "got: {txt2}");
    }

    #[test]
    fn volume_hint_sanitization_rules() {
        // The drive-letter separator is dropped, not replaced.
        assert_eq!(
            report_file_names("E:", example_zoned()).0,
            "ssd-guard-report-E-20261201-1942.txt"
        );
        // Allowed characters pass through.
        assert_eq!(sanitize_volume_hint("USB_ARCHIVE-2"), "USB_ARCHIVE-2");
        // Unicode label characters become dashes.
        assert_eq!(sanitize_volume_hint("Архив"), "-----");
        // Spaces and punctuation become dashes too.
        assert_eq!(
            sanitize_volume_hint("my archive (2026)"),
            "my-archive--2026-"
        );
        // Empty hint falls back to "vol".
        assert_eq!(sanitize_volume_hint(""), "vol");
    }

    #[test]
    fn all_sections_empty_render_null_and_na() {
        let data = ReportData::new("2026-12-01T00:00:00Z");
        let parsed: serde_json::Value =
            serde_json::from_value(render_json(&data)).expect("valid JSON");
        for key in ["smart", "verify", "refresh", "verdict"] {
            assert_eq!(parsed[key], serde_json::Value::Null, "{key} must be null");
        }
        assert_eq!(parsed["wear"]["bytes_written_pass"], 0);

        let text = render_txt(&data);
        assert!(text.contains("Identity: n/a"), "was: {text}");
        assert!(text.contains("[SMART]\nn/a"));
        assert!(text.contains("[VERIFY]\nn/a"));
        assert!(text.contains("[REFRESH]\nn/a"));
        assert!(text.contains("[VERDICT]\nn/a"));
        assert!(text.contains("[WEAR]\nbytes_written_pass: 0"));
        // A present-but-empty verify payload stays quiet (owner decision of
        // 2026-12-04: the report carries counters and the details pointer,
        // never per-file list sections).
        let mut with_empty_verify = data.clone();
        with_empty_verify.verify = Some(serde_json::json!({
            "stats": {"total": 0, "matched": 0, "new": 0, "changed": 0,
                      "corrupted": 0, "locked": 0, "skipped": 0,
                      "bytes_read": 0, "duration_s": 0.0,
                      "throughput_mbps": 0.0},
            "details_file": "ssd-guard-hashes-vol-20261201-0000.txt",
        }));
        let text = render_txt(&with_empty_verify);
        assert!(text.contains("total: 0"));
        assert!(
            text.contains("details: ssd-guard-hashes-vol-20261201-0000.txt"),
            "{text}"
        );
        assert!(!text.contains("corrupted files"), "no empty list headers");
    }

    #[test]
    fn write_reports_creates_both_files_in_tempdir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut data = golden_report_data();
        let (txt_path, json_path, hashes_path) =
            write_reports(dir.path(), &mut data, "E:", example_zoned()).expect("write");
        assert_eq!(
            txt_path.file_name().unwrap().to_str().unwrap(),
            "ssd-guard-report-E-20261201-1942.txt"
        );
        assert_eq!(
            json_path.file_name().unwrap().to_str().unwrap(),
            "ssd-guard-report-E-20261201-1942.json"
        );
        assert_eq!(
            hashes_path.file_name().unwrap().to_str().unwrap(),
            "ssd-guard-hashes-E-20261201-1942.txt"
        );
        // The txt file is the txt render, byte for byte (the injected
        // details pointer is the one the golden carries).
        let txt = fs::read_to_string(&txt_path).expect("txt readable");
        assert_eq!(txt, render_txt(&data));
        // The json file is the machine document, single line + newline.
        let json_text = fs::read_to_string(&json_path).expect("json readable");
        let expected = serde_json::to_string(&render_json(&data)).unwrap() + "\n";
        assert_eq!(json_text, expected);
        assert!(serde_json::from_str::<serde_json::Value>(&json_text).is_ok());
        // The sidecar is the hashes render with every row.
        let hashes = fs::read_to_string(&hashes_path).expect("hashes readable");
        assert_eq!(hashes, render_hashes(&data));
        assert!(
            hashes.contains("docs/notes.txt\tmatched\t256\taabb"),
            "{hashes}"
        );
        // Same-minute overwrite is allowed (no error, same names).
        write_reports(dir.path(), &mut data, "E:", example_zoned()).expect("overwrite");
    }

    #[test]
    fn out_targets_base_name_and_directory_forms() {
        // Base-name form (UX.md: "--out <path> — путь к базе имени отчёта
        // (без расширения)").
        let (txt, json) = resolve_report_targets(Path::new("reports/run-a"), "E:", example_zoned());
        assert_eq!(txt, PathBuf::from("reports/run-a.txt"));
        assert_eq!(json, PathBuf::from("reports/run-a.json"));
        // A user-supplied .txt/.json extension is stripped.
        let (txt, json) = resolve_report_targets(Path::new("run-b.JSON"), "E:", example_zoned());
        assert_eq!(txt, PathBuf::from("run-b.txt"));
        assert_eq!(json, PathBuf::from("run-b.json"));
        // An existing directory → the default minute-stamped names inside it.
        let dir = tempfile::tempdir().expect("tempdir");
        let (txt, _json) = resolve_report_targets(dir.path(), "E:", example_zoned());
        assert_eq!(
            txt.file_name().and_then(|n| n.to_str()),
            Some("ssd-guard-report-E-20261201-1942.txt")
        );
        assert_eq!(txt.parent(), Some(dir.path()));
        // A trailing separator also means "directory" (created on write).
        let trailing = dir.path().join("sub").to_string_lossy().into_owned();
        let trailing = format!("{trailing}\\");
        let (txt, _) = resolve_report_targets(Path::new(&trailing), "E:", example_zoned());
        assert!(txt.ends_with("ssd-guard-report-E-20261201-1942.txt"));
    }

    #[test]
    fn write_reports_out_writes_both_documents() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut data = golden_report_data();
        let out = dir.path().join("nested").join("my-run");
        let (txt_path, json_path, hashes_path) =
            write_reports_out(&out, &mut data, "E:", example_zoned()).expect("write");
        assert_eq!(txt_path, dir.path().join("nested").join("my-run.txt"));
        assert_eq!(json_path, dir.path().join("nested").join("my-run.json"));
        // The explicit-base form pairs the sidecar as <base>.hashes.txt.
        assert_eq!(
            hashes_path,
            dir.path().join("nested").join("my-run.hashes.txt")
        );
        assert_eq!(
            fs::read_to_string(&txt_path).expect("txt"),
            render_txt(&data)
        );
        let json_text = fs::read_to_string(&json_path).expect("json");
        assert_eq!(
            json_text,
            serde_json::to_string(&render_json(&data)).unwrap() + "\n"
        );
        assert!(serde_json::from_str::<serde_json::Value>(&json_text).is_ok());
        assert!(fs::read_to_string(&hashes_path)
            .expect("hashes")
            .contains("docs/notes.txt\tmatched\t256\taabb"));
    }

    /// The verify section of the report (owner decision of 2026-12-04): the
    /// envelope shape minus the per-file lists, plus the details_file pointer.
    #[test]
    fn report_verify_is_the_slim_envelope_shape() {
        let run = crate::verify::VerifyRun {
            root: PathBuf::from("E:\\"),
            identity: Some(DiskIdentity {
                serial: "A1B2C3D4".to_owned(),
                size_bytes: Some(1_000_000),
                label: Some("TESTVOL".to_owned()),
            }),
            fresh: false,
            foreign: false,
            result: crate::verify::VerifyResult {
                files: Vec::new(),
                stats: crate::verify::VerifyStats::default(),
                warnings: Vec::new(),
            },
            pass: None,
        };
        let value = build_report_verify(&run, Some("ssd-guard-hashes-E-20261201-1942.txt"));
        assert!(value.get("corrupted").is_none(), "no lists: {value}");
        assert!(value.get("locked").is_none(), "no lists: {value}");
        assert!(value.get("skipped").is_none(), "no lists: {value}");
        assert_eq!(
            value
                .get("details_file")
                .and_then(serde_json::Value::as_str),
            Some("ssd-guard-hashes-E-20261201-1942.txt")
        );
        assert!(value.get("stats").is_some());
        // Without a name (a caller that has not computed it yet) the pointer
        // key stays out of the object.
        let bare = build_report_verify(&run, None);
        assert!(bare.get("details_file").is_none(), "{bare}");
    }
}
