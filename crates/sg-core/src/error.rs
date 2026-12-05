//! Core error type and its mapping to the stable exit codes (UX.md §3).

use crate::contract::ExitCode;

/// Errors surfaced by sg-core operations.
#[derive(Debug, thiserror::Error)]
pub enum SgError {
    /// Filesystem or other IO failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// Invalid or contradictory command-line arguments.
    #[error("invalid arguments: {0}")]
    InvalidArgs(String),

    /// verify found corrupted files; data was not modified (UX.md exit 2).
    #[error("corrupted files found")]
    CorruptedFound,

    /// SMART status failed or critical degradation (UX.md exit 3).
    #[error("SMART status failed or critical degradation detected")]
    SmartStatusFail,

    /// The operation requires elevated rights (UX.md exit 4).
    #[error("not enough rights: this operation requires elevation")]
    ElevationRequired,

    /// SMART is unavailable; the check ran in a degraded mode (UX.md exit 5).
    #[error("SMART is not available; the check ran in a degraded mode")]
    SmartUnavailable,

    /// The user cancelled the wizard (UX.md exit 6).
    #[error("cancelled by user")]
    UserCancelled,

    /// Refresh stopped by the wear-guard limit (UX.md exit 7).
    #[error("stopped by wear guard: --max-writes limit reached")]
    WearGuardLimit,

    /// A manifest file does not match the expected JSONL v1 format
    /// (DECISIONS.md D7): bad schema version, unknown algorithm, malformed
    /// JSON line, and so on.
    #[error("manifest format error: {0}")]
    ManifestFormat(String),

    /// A file is held by another process: sharing violation on open
    /// (DECISIONS.md D4, REFRESH.md §9). As a process-level error it maps to
    /// exit 1; per-file occurrences stay non-fatal — verify/refresh carry
    /// them as the `Locked` result category / [`crate::traits::SkipReason`]
    /// and keep going.
    #[error("file is locked by another process (sharing violation)")]
    Locked,

    /// The functionality is part of the UX surface but is not implemented yet.
    #[error("not implemented yet: {0}")]
    Unimplemented(String),

    /// Anything that does not fit a specific variant.
    #[error("{0}")]
    Other(String),
}

impl SgError {
    /// Maps this error to the stable exit code (UX.md §3).
    pub fn exit_code(&self) -> ExitCode {
        match self {
            // Execution/IO errors, invalid arguments, malformed manifests and
            // locked files share exit code 1.
            SgError::Io(_)
            | SgError::InvalidArgs(_)
            | SgError::ManifestFormat(_)
            | SgError::Locked
            | SgError::Unimplemented(_)
            | SgError::Other(_) => ExitCode::ExecutionError,
            SgError::CorruptedFound => ExitCode::CorruptedFound,
            SgError::SmartStatusFail => ExitCode::SmartFail,
            SgError::ElevationRequired => ExitCode::ElevationRequired,
            SgError::SmartUnavailable => ExitCode::SmartUnavailable,
            SgError::UserCancelled => ExitCode::UserCancelled,
            SgError::WearGuardLimit => ExitCode::WearGuardStop,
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
        assert_eq!(ExitCode::WearGuardStop.as_u8(), 7);
    }

    #[test]
    fn error_mapping_matches_contract() {
        let io_error = SgError::Io(std::io::Error::other("disk gone"));
        assert_eq!(io_error.exit_code(), ExitCode::ExecutionError);
        assert_eq!(
            SgError::InvalidArgs("bad path".to_owned()).exit_code(),
            ExitCode::ExecutionError
        );
        assert_eq!(
            SgError::Unimplemented("disks".to_owned()).exit_code(),
            ExitCode::ExecutionError
        );
        assert_eq!(
            SgError::Other("boom".to_owned()).exit_code(),
            ExitCode::ExecutionError
        );
        assert_eq!(
            SgError::CorruptedFound.exit_code(),
            ExitCode::CorruptedFound
        );
        assert_eq!(SgError::SmartStatusFail.exit_code(), ExitCode::SmartFail);
        assert_eq!(
            SgError::ElevationRequired.exit_code(),
            ExitCode::ElevationRequired
        );
        assert_eq!(
            SgError::SmartUnavailable.exit_code(),
            ExitCode::SmartUnavailable
        );
        assert_eq!(SgError::WearGuardLimit.exit_code(), ExitCode::WearGuardStop);
    }

    #[test]
    fn user_cancelled_maps_to_exit_6() {
        // Exit 6 is only ever produced by the wizard (step 13); the variant
        // and its mapping exist, but no runtime sg-core case yields it today.
        assert_eq!(SgError::UserCancelled.exit_code(), ExitCode::UserCancelled);
        assert_eq!(SgError::UserCancelled.exit_code().as_u8(), 6);
    }

    #[test]
    fn io_error_converts_from_std() {
        let error: SgError = std::io::Error::other("locked").into();
        assert!(matches!(error, SgError::Io(_)));
    }

    #[test]
    fn manifest_format_maps_to_execution_error() {
        let error = SgError::ManifestFormat("unsupported schema version: 2".to_owned());
        assert_eq!(error.exit_code(), ExitCode::ExecutionError);
        assert_eq!(
            error.to_string(),
            "manifest format error: unsupported schema version: 2"
        );
    }

    #[test]
    fn locked_maps_to_execution_error_exit_1() {
        // A sharing violation is a per-file skip category (D4) at the verify /
        // refresh level; if it ever surfaces as a process error it exits 1.
        let error = SgError::Locked;
        assert_eq!(error.exit_code(), ExitCode::ExecutionError);
        assert_eq!(error.exit_code().as_u8(), 1);
        assert_eq!(
            error.to_string(),
            "file is locked by another process (sharing violation)"
        );
    }
}
