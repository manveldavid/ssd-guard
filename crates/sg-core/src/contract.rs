//! Machine contract (UX.md §3–§5): stable exit codes, the top-level JSON
//! envelope, stdout/stderr writers and per-run output settings.

use std::io::Write;
use std::path::PathBuf;

use serde::Serialize;

/// Version of the top-level JSON envelope schema (UX.md §4).
pub const ENVELOPE_SCHEMA: u8 = 1;

/// Stable process exit codes (UX.md §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitCode {
    /// Success, including "no action required".
    Success = 0,
    /// Execution/IO error or invalid arguments.
    ExecutionError = 1,
    /// Corrupted files found by verify; data was not modified.
    CorruptedFound = 2,
    /// SMART status fail or critical degradation.
    SmartFail = 3,
    /// Not enough rights; elevation is required.
    ElevationRequired = 4,
    /// SMART unavailable; the check ran in a degraded mode.
    SmartUnavailable = 5,
    /// Cancelled by the user (wizard only).
    UserCancelled = 6,
    /// Stopped by the wear guard (`--max-writes`).
    WearGuardStop = 7,
}

impl ExitCode {
    /// Numeric value for `std::process::exit`.
    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Top-level JSON envelope for `--json` output (UX.md §4).
///
/// The field order is part of the stable contract and is pinned by a golden
/// test.
#[derive(Debug, Clone, Serialize)]
pub struct JsonEnvelope {
    /// Envelope schema version; always `1` in v1.
    pub schema: u8,
    /// Subcommand that produced the envelope.
    pub command: String,
    /// True if and only if the exit code is 0 (owner decision of 2026-12-01:
    /// a degraded success with exit 5 and corruption with exit 2 are ok:false).
    pub ok: bool,
    /// Per-command result payload (schema pinned per command by snapshot tests).
    pub result: serde_json::Value,
    /// Non-fatal notes; e.g. the reason behind a degraded success (exit 5).
    pub warnings: Vec<String>,
}

impl JsonEnvelope {
    /// Builds an envelope for `command` with the given exit code.
    ///
    /// `ok` is derived from the exit code: `ok == true` ⇔ exit code is 0.
    pub fn new(
        command: impl Into<String>,
        exit: ExitCode,
        result: serde_json::Value,
        warnings: Vec<String>,
    ) -> Self {
        Self {
            schema: ENVELOPE_SCHEMA,
            command: command.into(),
            ok: exit == ExitCode::Success,
            result,
            warnings,
        }
    }
}

/// Writes the envelope to `sink` as one single-line JSON document plus a
/// newline.
pub fn write_envelope<W: Write>(sink: &mut W, envelope: &JsonEnvelope) -> std::io::Result<()> {
    let mut line = serde_json::to_string(envelope).map_err(std::io::Error::from)?;
    line.push('\n');
    sink.write_all(line.as_bytes())
}

/// Writes one human-readable line to `sink`.
pub fn write_message<W: Write>(sink: &mut W, text: &str) -> std::io::Result<()> {
    writeln!(sink, "{text}")
}

/// Writes the envelope to the real stdout (the machine output stream).
pub fn print_envelope(envelope: &JsonEnvelope) -> std::io::Result<()> {
    write_envelope(&mut std::io::stdout().lock(), envelope)
}

/// Writes one human-readable line to the real stderr (the message stream).
pub fn eprint_message(text: &str) -> std::io::Result<()> {
    write_message(&mut std::io::stderr().lock(), text)
}

/// Effective output settings for one run, built from the global flags plus
/// automatic TTY detection.
#[derive(Debug, Clone)]
pub struct OutputSettings {
    /// `--json`: machine-readable envelope on stdout.
    pub json: bool,
    /// Color output is allowed (auto-off without a TTY; `--no-color` forces off).
    pub color: bool,
    /// `-v`/`-vv` counter (0 = default quietness).
    pub verbosity: u8,
    /// `--manifest <path>` override for the manifest location (used from step 5).
    pub manifest: Option<PathBuf>,
}

impl OutputSettings {
    /// Builds settings from the raw flags; `stdout_is_terminal` implements the
    /// automatic no-TTY detection (UX.md §5: without a TTY, color and progress
    /// turn off by themselves).
    pub fn new(
        json: bool,
        no_color: bool,
        verbosity: u8,
        manifest: Option<PathBuf>,
        stdout_is_terminal: bool,
    ) -> Self {
        Self {
            json,
            color: !no_color && stdout_is_terminal,
            verbosity,
            manifest,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_values_match_ux_table() {
        assert_eq!(ExitCode::Success.as_u8(), 0);
        assert_eq!(ExitCode::ExecutionError.as_u8(), 1);
        assert_eq!(ExitCode::CorruptedFound.as_u8(), 2);
        assert_eq!(ExitCode::SmartFail.as_u8(), 3);
        assert_eq!(ExitCode::ElevationRequired.as_u8(), 4);
        assert_eq!(ExitCode::SmartUnavailable.as_u8(), 5);
        // Exit 6 (UserCancelled) surfaces only through the wizard (step 13);
        // it exists as an enum variant with no runtime sg-core case today.
        assert_eq!(ExitCode::UserCancelled.as_u8(), 6);
        assert_eq!(ExitCode::WearGuardStop.as_u8(), 7);
    }

    #[test]
    fn schema_constant_is_one() {
        assert_eq!(ENVELOPE_SCHEMA, 1);
        let envelope = JsonEnvelope::new(
            "disks",
            ExitCode::ExecutionError,
            serde_json::Value::Null,
            vec![],
        );
        assert_eq!(envelope.schema, 1);
    }

    #[test]
    fn envelope_golden_serialization() {
        // First golden: exact bytes, pins the envelope field order (schema,
        // command, ok, result, warnings) and the schema value. Nested result
        // keys follow serde_json's deterministic sorted-map order.
        let envelope = JsonEnvelope::new(
            "verify",
            ExitCode::Success,
            serde_json::json!({"files_checked": 3, "corrupted": []}),
            vec!["smartctl not found; check ran degraded".to_owned()],
        );
        let golden = r#"{"schema":1,"command":"verify","ok":true,"result":{"corrupted":[],"files_checked":3},"warnings":["smartctl not found; check ran degraded"]}"#;
        assert_eq!(serde_json::to_string(&envelope).unwrap(), golden);
    }

    #[test]
    fn ok_semantics_tied_to_exit_code() {
        assert!(JsonEnvelope::new("smart", ExitCode::Success, serde_json::Value::Null, vec![]).ok);
        // Degraded success (exit 5) is ok:false; the reason lives in warnings.
        let degraded = JsonEnvelope::new(
            "smart",
            ExitCode::SmartUnavailable,
            serde_json::Value::Null,
            vec!["smartctl unavailable".to_owned()],
        );
        assert!(!degraded.ok);
        // Corruption (exit 2) is ok:false; the details live in result.
        let corrupted = JsonEnvelope::new(
            "verify",
            ExitCode::CorruptedFound,
            serde_json::Value::Null,
            vec![],
        );
        assert!(!corrupted.ok);
    }

    #[test]
    fn envelope_written_to_stdout_sink() {
        let mut sink: Vec<u8> = Vec::new();
        let envelope = JsonEnvelope::new(
            "disks",
            ExitCode::ExecutionError,
            serde_json::Value::Null,
            vec![],
        );
        write_envelope(&mut sink, &envelope).unwrap();
        assert_eq!(
            String::from_utf8(sink).unwrap(),
            "{\"schema\":1,\"command\":\"disks\",\"ok\":false,\"result\":null,\"warnings\":[]}\n"
        );
    }

    #[test]
    fn message_written_to_stderr_sink() {
        let mut sink: Vec<u8> = Vec::new();
        write_message(&mut sink, "not implemented yet").unwrap();
        assert_eq!(String::from_utf8(sink).unwrap(), "not implemented yet\n");
    }

    #[test]
    fn output_settings_auto_detect_no_tty() {
        let tty = OutputSettings::new(false, false, 0, None, true);
        assert!(tty.color);
        let pipe = OutputSettings::new(false, false, 0, None, false);
        assert!(!pipe.color);
        let forced_off = OutputSettings::new(false, true, 0, None, true);
        assert!(!forced_off.color);
    }
}
