//! SSD Guard core: platform-independent logic (machine contract, errors,
//! manifest, verify, refresh, verdict). Platform specifics live behind
//! traits in sg-win / sg-linux; no `#[cfg(target_os)]` is allowed here.

pub mod contract;
pub mod disks;
pub mod error;
pub mod manifest;
pub mod passes;
pub mod raw;
pub mod refresh;
pub mod report;
pub mod scanner;
pub mod selftest;
pub mod smart;
pub mod traits;
pub mod verdict;
pub mod verify;
pub mod wizard;

pub use contract::{ExitCode, JsonEnvelope, OutputSettings};
pub use disks::{build_result, render_table};
pub use error::SgError;
pub use manifest::{
    hasher, mark_refreshed, mark_verified, open_manifest, read_manifest, write_manifest,
    write_manifest_file, Algorithm, Hasher, ManifestEntry, ManifestHeader, ManifestStatus,
    GENERATOR_ID, MANIFEST_DIR_NAME, MANIFEST_FILE_NAME, SCHEMA_VERSION,
};
pub use passes::{
    detect_unfinished, import_legacy_refresh_journal, latest_pass, pass_facts, passes_path,
    read_records, store_exists, PassChoice, PassFacts, PassPhase, PassRecord, PassStart, PassState,
    PassStore, UnfinishedPass, LEGACY_JOURNAL_FILE_NAME, PASSES_FILE_NAME, PASS_EXISTS_MSG,
    RESULT_DONE,
};
pub use raw::{run_raw_read, RawReadDeps, RawReadProgress, RawReadResult, RawReadRun};
pub use refresh::{
    buffer_bytes_from_mib, build_refresh_result_json, clamp_parallel, order_targets,
    passes_age_filter, refresh_file, refresh_targets, RefreshDeps, RefreshFileResult,
    RefreshOptions, RefreshOrder, RefreshOutcome, RefreshPolicy, RefreshProgress, RefreshRun,
    RefreshTarget, WearStats, DEFAULT_BUFFER_BYTES, DEFAULT_BUFFER_MIB, DEFAULT_PARALLEL,
    MAX_BUFFER_MIB, MAX_PARALLEL, MIB, SECONDS_PER_MONTH,
};
pub use report::{
    build_report_verify, generator_string, hash_rows, render_hashes, render_json, render_txt,
    report_file_names, resolve_report_targets, write_reports, write_reports_out, HashRow,
    ReportData, ReportMeta, ReportWear, DEFAULT_VOLUME_TAG, HASHES_FILE_PREFIX, REPORT_FILE_PREFIX,
};
pub use scanner::{scan, FileTask, ScanStats, Skipped};
pub use selftest::render_summary as render_selftest_summary;
pub use selftest::{
    default_timeout, exit_code_for_outcome, newest_entry, parse_self_test_log, run_selftest,
    NativeSelftest, SelfTestEntryStatus, SelfTestFailureReason, SelfTestLogEntry, SelftestFailure,
    SelftestLevel, SelftestOutcome, SelftestStatus, DEFAULT_POLL_INTERVAL, EXTENDED_TIMEOUT,
    SELF_TEST_LOG_LEN, SHORT_TIMEOUT,
};
pub use smart::{
    exit_code_for_report, parse_smart_input, render_summary, resolve_device, smart_report,
    NativeSmart, SmartChainFailure, SmartInput, SmartReport, SmartSources,
    SELFTEST_NOT_IMPLEMENTED_WARNING, SOURCE_NVME_NATIVE, SOURCE_SAT_NATIVE,
};
pub use traits::{
    AlignedBuf, BasicInfo, BlockDevice, BusKind, DeviceId, DeviceInfo, DeviceProbe, DirectFile,
    DiskIdentity, FileExtMeta, MediaKind, RawFileHandle, RawHandleCloser, RawTailFlusher,
    RawTailWriter, ReadStats, SkipReason, SymlinkCheck, TailFile, VolumePath,
};
pub use verdict::{
    evaluate, to_json, Fact, Recommendation, Verdict, VerdictAction, VerdictInput, VerdictStatus,
    VerdictThresholds,
};
pub use verify::{
    build_result_json, exit_code_for_result, run_verify, validate_parallel, VerifyCategory,
    VerifyFileResult, VerifyOptions, VerifyProgress, VerifyResult, VerifyRun, DEFAULT_WORKERS,
    FOREIGN_MANIFEST_WARNING, MAX_WORKERS,
};
pub use wizard::{
    collect_choices, format_bytes_human, format_duration_rus, is_interactive, manifest_facts,
    months_between, months_word, phase1_estimate, phase2_offer, sample_read_speed,
    system_drive_from_env, system_drive_from_env_value, DiskChoice, InteractiveUi, ManifestFacts,
    Phase1Estimate, Phase2Offer, SampleOutcome, UiCtx, WizardDeps, WizardUi,
    ESTIMATE_THROUGHPUT_BPS, NO_SELECTABLE_DISKS_MSG, PRESS_ENTER_TO_CLOSE_MSG,
    SMART_DEGRADED_PREFIX, WIZARD_NOT_INTERACTIVE_MSG,
};
