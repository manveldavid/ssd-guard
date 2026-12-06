//! ssd-guard binary: CLI front-end over sg-core operations.
//!
//! Implemented subcommands: disks, smart, verify, refresh (steps 3, 4, 8, 12)
//! and the interactive wizard (step 13, also the no-arguments default). The
//! rest answer per the machine contract (JSON envelope with `--json`, human
//! text otherwise) with exit code 1 until their step lands.

use std::ffi::{OsStr, OsString};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use clap::{ArgAction, Parser, Subcommand, ValueEnum};
use indicatif::{ProgressBar, ProgressStyle};

use sg_core::contract::{
    eprint_message, print_envelope, write_envelope, ExitCode, JsonEnvelope, OutputSettings,
};
use sg_core::disks::format_size;
use sg_core::passes::{detect_unfinished, PassChoice, PassPhase, PASS_EXISTS_MSG};
use sg_core::raw::{run_raw_read, RawReadDeps, RawReadProgress, RawReadRun};
use sg_core::refresh::{
    build_refresh_result_json, render_summary as render_refresh_summary, RefreshOptions,
    RefreshOrder, RefreshProgress, RefreshRun,
};
use sg_core::selftest::render_summary as render_selftest_summary;
use sg_core::selftest::{exit_code_for_outcome, SelftestLevel, SelftestOutcome};
// The native transport exists on Windows only (sg-win SAT pass-through).
#[cfg(windows)]
use sg_core::selftest::{default_timeout, run_selftest, SelftestFailure, DEFAULT_POLL_INTERVAL};
use sg_core::smart::{
    exit_code_for_report, parse_smart_input, render_summary, smart_report, NativeSmart,
    SmartChainFailure, SmartInput, SmartReport, SmartSources, SELFTEST_NOT_IMPLEMENTED_WARNING,
};
use sg_core::traits::{DeviceInfo, DeviceProbe};
use sg_core::verify::{
    build_result_json, exit_code_for_result, render_summary as render_verify_summary, VerifyPhase,
    VerifyProgress, VerifyRun,
};
use sg_core::{build_result, render_table, SgError};

/// SSD Guard — integrity guard for cold SSD archives: manifest verification,
/// plain-language verdicts and optional in-place NAND refresh.
#[derive(Parser)]
#[command(name = "ssd-guard", version)]
struct Cli {
    /// Machine-readable output: one JSON envelope on stdout, messages on stderr.
    #[arg(long, global = true)]
    json: bool,

    /// Disable colored output (auto-disabled anyway without a TTY).
    #[arg(long, global = true)]
    no_color: bool,

    /// Increase log verbosity (-v: info, -vv: debug).
    #[arg(short = 'v', long = "verbose", action = ArgAction::Count, global = true)]
    verbosity: u8,

    /// Path to the checksum manifest (default: <volume>/.ssd-guard/manifest.jsonl).
    #[arg(long, global = true, value_name = "PATH")]
    manifest: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

/// File selection order for refresh (`--order`, REFRESH.md §8).
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum CliOrder {
    /// Oldest mtime first (the coldest files get their charge refreshed first).
    Oldest,
    /// Lexicographic by relative path.
    Path,
    /// Largest files first.
    Size,
}

impl From<CliOrder> for RefreshOrder {
    fn from(order: CliOrder) -> Self {
        match order {
            CliOrder::Oldest => RefreshOrder::Oldest,
            CliOrder::Path => RefreshOrder::Path,
            CliOrder::Size => RefreshOrder::Size,
        }
    }
}

/// Self-test duration level for `selftest --level` (UX.md: `selftest <dev>
/// [--level short|long]`; the default is short). `long` maps to the extended
/// ATA off-line test; the machine schema keeps the `long` name.
#[derive(Copy, Clone, Debug, PartialEq, Eq, ValueEnum)]
enum CliSelftestLevel {
    /// Short test (minutes).
    Short,
    /// Long/extended test (can take hours).
    Long,
}

impl From<CliSelftestLevel> for SelftestLevel {
    fn from(level: CliSelftestLevel) -> Self {
        match level {
            CliSelftestLevel::Short => SelftestLevel::Short,
            CliSelftestLevel::Long => SelftestLevel::Extended,
        }
    }
}

/// Arguments of the `refresh` subcommand (UX.md "Субкоманды"; the full
/// specification is REFRESH.md §10).
#[derive(Debug, clap::Args)]
struct RefreshArgs {
    /// Volume path to refresh.
    path: String,

    /// Rewrite every matched file regardless of age.
    #[arg(long, conflicts_with = "age")]
    all: bool,

    /// Refresh only files older than this (default: 6m). Duration: number +
    /// unit m (months, default), d (days), y (years).
    #[arg(long, value_name = "DUR")]
    age: Option<String>,

    /// Full decision pass, zero writes.
    #[arg(long)]
    dry_run: bool,

    /// Continue the unfinished pass recorded in the pass store, skipping the
    /// verify sub-phase (the interrupted pass started with a fresh verify;
    /// per-file recheck + re-verify keep every rewrite safe). `--resume` is
    /// the old spelling.
    #[arg(long = "continue", visible_alias = "resume", conflicts_with = "fresh")]
    continue_run: bool,

    /// Discard the interrupted pass's records and start over with a new date.
    #[arg(long, conflicts_with = "continue_run")]
    fresh: bool,

    /// Wear guard: hard ceiling of written bytes for this run (exit 7 when
    /// reached before all files were attempted).
    #[arg(long, value_name = "BYTES")]
    max_writes: Option<u64>,

    /// Parallel workers (1..8, default 2).
    #[arg(long, value_name = "N")]
    parallel: Option<usize>,

    /// IO buffer per worker in MiB (1..8, default 4).
    #[arg(long, value_name = "N")]
    buffer_mib: Option<u8>,

    /// Target processing order (default: oldest).
    #[arg(long, value_enum, value_name = "ORDER")]
    order: Option<CliOrder>,

    /// Explicit override: rewrite also verify-Corrupted files (D5). The data
    /// stays corrupt — this refreshes nothing, only the NAND charge.
    #[arg(long)]
    force: bool,

    /// Write a txt+json report to this path (UX.md "Отчёты"): a name base
    /// without an extension, or a directory for the default minute-stamped
    /// names. Without it the subcommand writes no report.
    #[arg(long, value_name = "PATH")]
    out: Option<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Interactive wizard (default entry point without a subcommand).
    Wizard,
    /// List disks: letter, type, bus, size, label.
    Disks,
    /// SMART report for a volume or device.
    Smart {
        /// Volume path (e.g. E:\) or device.
        path: String,
    },
    /// Verify files against the checksum manifest.
    Verify {
        /// Volume, directory, or a single file (a point run: no tree scan,
        /// the manifest is taken from the file's parent or --manifest).
        path: String,
        /// Write a txt+json report to this path (UX.md "Отчёты"): a name
        /// base without an extension, or a directory for the default
        /// minute-stamped names. Without it no report is written.
        #[arg(long, value_name = "PATH")]
        out: Option<String>,
        /// Parallel hashing workers, one direct-read buffer (~4 MiB) each
        /// (1..8, default 4). The report is identical for any value.
        #[arg(long, value_name = "N")]
        parallel: Option<usize>,
        /// Continue the unfinished verify pass recorded in the pass store
        /// (files already read are skipped; the pass date is preserved).
        #[arg(long = "continue", conflicts_with = "fresh")]
        continue_run: bool,
        /// Discard the interrupted verify pass's records and start over.
        #[arg(long, conflicts_with = "continue_run")]
        fresh: bool,
    },
    /// In-place refresh: rewrite the same file bytes to refresh NAND charge.
    Refresh(RefreshArgs),
    /// Read-only sequential pass over a raw device.
    RawRead {
        /// Raw device (\\.\PhysicalDriveN or /dev/sdX).
        device: String,
    },
    /// Run a SMART self-test on a device (step 21: native SATA/USB via the
    /// SAT pass-through; NVMe degrades with a backlog hint).
    Selftest {
        /// Device to test (volume letter or device path, resolved like `smart`).
        device: String,
        /// Test duration (default: short).
        #[arg(long, value_enum, value_name = "LEVEL")]
        level: Option<CliSelftestLevel>,
    },
    /// Non-interactive pipeline: probe → smart → verify → verdict →
    /// [refresh] → report (written to the current directory, like the
    /// wizard). Never asks questions (UX.md §1).
    Run {
        /// Volume, directory, or a single file (a point run).
        path: String,
        /// Offer phase 2 (refresh) after the verdict. Without --yes nothing
        /// is written: the manual refresh command is printed instead (the
        /// wizard decline semantics). Phase 2 runs only when the verdict
        /// recommends a refresh (VERDICT.md rule 4).
        #[arg(long)]
        refresh: bool,
        /// Confirms phase 2 (write). Without it `--refresh` stays read-only.
        #[arg(long)]
        yes: bool,
        /// Parallel verify workers, one direct-read buffer (~4 MiB) each
        /// (1..8, default 4); forwarded to the verify phase.
        #[arg(long, value_name = "N")]
        parallel: Option<usize>,
        /// Continue the unfinished refresh pass recorded in the pass store
        /// (the phase-2 stage skips already-rewritten files).
        #[arg(long = "continue", conflicts_with = "fresh")]
        continue_run: bool,
        /// Discard the interrupted refresh pass's records and start over.
        #[arg(long, conflicts_with = "continue_run")]
        fresh: bool,
    },
}

/// Normalized arguments of the `run` subcommand (the CLI-agnostic core the
/// tests drive directly).
#[derive(Debug, Clone)]
struct RunArgs {
    path: String,
    refresh: bool,
    yes: bool,
    /// Verify-phase hashing workers (validated 1..8, default 4; the refresh
    /// phase keeps its own REFRESH.md default of 2).
    parallel: usize,
    /// Pass-store choice forwarded to the refresh stage (`--continue` /
    /// `--fresh`); the verify stage always continues an unfinished pass
    /// silently (instrumental, read-only).
    pass: Option<PassChoice>,
}

impl Command {
    /// Subcommand name as it appears in the machine contract (tests pin the
    /// full surface against `SUBCOMMAND_NAMES`).
    #[cfg(test)]
    fn name(&self) -> &'static str {
        match self {
            Command::Wizard => "wizard",
            Command::Disks => "disks",
            Command::Smart { .. } => "smart",
            Command::Verify { .. } => "verify",
            Command::Refresh(_) => "refresh",
            Command::RawRead { .. } => "raw-read",
            Command::Selftest { .. } => "selftest",
            Command::Run { .. } => "run",
        }
    }
}

/// All subcommand names; used to guess the command for parse-error envelopes.
const SUBCOMMAND_NAMES: [&str; 8] = [
    "wizard", "disks", "smart", "verify", "refresh", "raw-read", "selftest", "run",
];

fn main() {
    let args: Vec<OsString> = std::env::args_os().collect();
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(err) => handle_parse_error(err, args.get(1..).unwrap_or(&[])),
    };

    let settings = OutputSettings::new(
        cli.json,
        cli.no_color,
        cli.verbosity,
        cli.manifest,
        std::io::stdout().is_terminal(),
    );

    let code = match cli.command {
        Some(Command::Disks) => cmd_disks(&settings),
        Some(Command::Smart { path }) => cmd_smart(&path, &settings),
        Some(Command::Verify {
            path,
            out,
            parallel,
            continue_run,
            fresh,
        }) => cmd_verify(
            &path,
            out.as_deref(),
            parallel,
            pass_choice_from_flags(continue_run, fresh),
            &settings,
        ),
        Some(Command::Refresh(args)) => cmd_refresh(&args, &settings),
        Some(Command::RawRead { device }) => cmd_raw_read(&device, &settings),
        Some(Command::Selftest { device, level }) => cmd_selftest(&device, level, &settings),
        Some(Command::Run {
            path,
            refresh,
            yes,
            parallel,
            continue_run,
            fresh,
        }) => match resolve_verify_workers(parallel) {
            Ok(workers) => cmd_run(
                &RunArgs {
                    path,
                    refresh,
                    yes,
                    parallel: workers,
                    pass: pass_choice_from_flags(continue_run, fresh),
                },
                &settings,
            ),
            Err(error) => {
                report_error(&error, "run", &settings);
                ExitCode::ExecutionError.as_u8()
            }
        },
        // The wizard is the default entry point (UX.md: bare `ssd-guard`).
        // Every subcommand is implemented, so the match is exhaustive.
        Some(Command::Wizard) | None => cmd_wizard(&settings),
    };
    std::process::exit(i32::from(code));
}

/// The interactive wizard (step 13): the default entry point — UX.md lists
/// bare `ssd-guard` and `ssd-guard wizard` as the same scenario. Refuses
/// without an interactive terminal (exit 6, UX.md §1); otherwise drives the
/// UX.md scenario over the same sg-core operations the subcommands use.
#[cfg(windows)]
fn cmd_wizard(settings: &OutputSettings) -> u8 {
    // Wizard = interactive only (UX.md §1): terminal stdin+stdout and no
    // `--json`; otherwise the refusal message goes to stderr and exit is 6.
    let interactive = sg_core::wizard::is_interactive(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    ) && !settings.json;
    let probe = sg_win::WindowsProbe::new();
    let file_ext = sg_win::WindowsFileExt;
    let deps = sg_core::wizard::WizardDeps {
        probe: &probe,
        file_ext: &file_ext,
        // The wizard runs the same native by-bus smart selection as the
        // subcommands (D6-3: NVMe reader on NVMe, SAT pass-through elsewhere).
        smart_native: Some(&NATIVE_SMART),
        on_fresh_manifest: Some(&hide_manifest_dir),
    };
    let mut ctx =
        sg_core::wizard::UiCtx::new(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    ctx.manifest = settings.manifest.clone();
    ctx.system_drive = sg_core::wizard::system_drive_from_env();
    ctx.color = settings.color;
    let ui = sg_core::wizard::InteractiveUi::new();
    sg_core::wizard::run(&deps, &ctx, &ui, interactive).as_u8()
}

/// Linux: the wizard over the sg-linux backends (probe, direct IO), the
/// same UX.md scenario. No native SMART provider exists on Linux — the
/// SMART step degrades to a warning (exit-5 semantics in the subcommands).
#[cfg(target_os = "linux")]
fn cmd_wizard(settings: &OutputSettings) -> u8 {
    // Wizard = interactive only (UX.md §1): terminal stdin+stdout and no
    // `--json`; otherwise the refusal message goes to stderr and exit is 6.
    let interactive = sg_core::wizard::is_interactive(
        std::io::stdin().is_terminal(),
        std::io::stdout().is_terminal(),
    ) && !settings.json;
    let probe = sg_linux::LinuxProbe::new();
    let file_ext = sg_linux::LinuxFileExt;
    let deps = sg_core::wizard::WizardDeps {
        probe: &probe,
        file_ext: &file_ext,
        // No native provider on Linux (the native readers are Windows
        // storage IOCTLs): the SMART step degrades honestly.
        smart_native: None,
        // The default manifest directory `.ssd-guard` is dot-hidden on
        // Unix — no presentation hook needed.
        on_fresh_manifest: None,
    };
    let mut ctx =
        sg_core::wizard::UiCtx::new(std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    ctx.manifest = settings.manifest.clone();
    ctx.system_drive = sg_core::wizard::system_drive_from_env();
    ctx.color = settings.color;
    let ui = sg_core::wizard::InteractiveUi::new();
    sg_core::wizard::run(&deps, &ctx, &ui, interactive).as_u8()
}

/// Other platforms (neither Windows nor Linux): the wizard refuses.
#[cfg(not(any(windows, target_os = "linux")))]
fn cmd_wizard(settings: &OutputSettings) -> u8 {
    let err = SgError::Unimplemented("wizard is not implemented on this platform yet".to_owned());
    report_error(&err, "wizard", settings);
    err.exit_code().as_u8()
}

/// Bin-level hook mirroring the verify subcommand: hides the fresh default
/// `.ssd-guard` directory (an explicit `--manifest` stays untouched — the
/// hook is only wired when `ctx.manifest` is unset).
#[cfg(windows)]
fn hide_manifest_dir(root: &Path) {
    let _ = sg_win::hide_dir(&root.join(sg_core::MANIFEST_DIR_NAME));
}

/// Probe outcome of the `disks` command: devices plus implementation
/// warnings, or a fatal error.
type DisksOutcome = Result<(Vec<DeviceInfo>, Vec<String>), SgError>;

/// The `disks` subcommand (UX.md: letter, type, bus, size, label).
/// A failure affecting a single device degrades to warnings (they ride in
/// the envelope's `warnings`, or go to stderr in human mode); only a failed
/// enumeration produces an error. Exit code: 0 on success — an empty device
/// list is a success — and the error's exit code otherwise.
fn cmd_disks(settings: &OutputSettings) -> u8 {
    let outcome = collect_devices();
    let exit = disks_exit_code(&outcome);
    if settings.json {
        let mut stdout = std::io::stdout().lock();
        let _ = emit_disks_json(&mut stdout, &outcome, exit);
    } else {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let _ = emit_disks_human(&mut stdout, &mut stderr, &outcome);
    }
    exit.as_u8()
}

/// Exit code for a `disks` probe outcome.
fn disks_exit_code(outcome: &DisksOutcome) -> ExitCode {
    match outcome {
        Ok(_) => ExitCode::Success,
        Err(err) => err.exit_code(),
    }
}

/// Gathers devices and warnings via the platform backend (ARCHITECTURE.md:
/// concrete implementations attach in main.rs for the target OS).
#[cfg(windows)]
fn collect_devices() -> DisksOutcome {
    let probe = sg_win::WindowsProbe::new();
    probe
        .list_devices()
        .map(|devices| (devices, probe.take_warnings()))
}

/// Linux backend: /sys/block + /proc/self/mountinfo (sg-linux probe.rs).
#[cfg(target_os = "linux")]
fn collect_devices() -> DisksOutcome {
    let probe = sg_linux::LinuxProbe::new();
    probe
        .list_devices()
        .map(|devices| (devices, probe.take_warnings()))
}

/// Other platforms (neither Windows nor Linux): no backend.
#[cfg(not(any(windows, target_os = "linux")))]
fn collect_devices() -> DisksOutcome {
    Err(SgError::Unimplemented(
        "disks is not implemented on this platform yet".to_owned(),
    ))
}

/// `--json` output: one envelope on `out`. `result` carries the disks schema;
/// per-device warnings ride in the envelope; a fatal enumeration error
/// degrades to `result: null` with `ok: false`.
fn emit_disks_json<W: Write>(
    out: &mut W,
    outcome: &DisksOutcome,
    exit: ExitCode,
) -> std::io::Result<()> {
    let (result, warnings) = match outcome {
        Ok((devices, warnings)) => (build_result(devices), warnings.clone()),
        Err(_) => (serde_json::Value::Null, Vec::new()),
    };
    write_envelope(out, &JsonEnvelope::new("disks", exit, result, warnings))
}

/// Human output: per-device warnings on `err_out`, the disk table on `out`.
fn emit_disks_human<W: Write, E: Write>(
    out: &mut W,
    err_out: &mut E,
    outcome: &DisksOutcome,
) -> std::io::Result<()> {
    match outcome {
        Ok((devices, warnings)) => {
            for warning in warnings {
                writeln!(err_out, "{warning}")?;
            }
            for line in render_table(devices).lines() {
                writeln!(out, "{line}")?;
            }
        }
        Err(err) => {
            writeln!(err_out, "{err}")?;
        }
    }
    Ok(())
}

/// Outcome of the `smart` subcommand: the report (or fatal error) plus the
/// non-fatal warnings that ride in the envelope / on stderr.
struct SmartOutcome {
    report: Result<SmartReport, SgError>,
    warnings: Vec<String>,
}

/// The `smart <path>` subcommand (UX.md): SMART report for a volume or
/// device. Exit codes (UX.md §3, rule pinned in sg-core::smart): 5 when the
/// native reader for the device's bus is absent or failed (no data), 3 when
/// the SMART status failed, 0 on a parsed report with passed/absent status,
/// 1 for other errors.
fn cmd_smart(path: &str, settings: &OutputSettings) -> u8 {
    let outcome = run_smart(path);
    let exit = smart_exit(&outcome);
    if settings.json {
        let mut stdout = std::io::stdout().lock();
        let _ = emit_smart_json(&mut stdout, &outcome, exit);
    } else {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let _ = emit_smart_human(&mut stdout, &mut stderr, &outcome);
    }
    exit.as_u8()
}

/// The platform native SMART provider (D6-3). sg-win implements
/// [`NativeSmart`] with the NVMe protocol query and the SAT pass-through.
#[cfg(windows)]
static NATIVE_SMART: sg_win::NativeSmartWin = sg_win::NativeSmartWin;

/// Runs the SMART check through the native by-bus selection (sg-core::smart,
/// D6-3): resolve `<path>` to a device plus its bus via the platform probe,
/// then run exactly one native reader — NVMe → the protocol query, any
/// other/unclassified bus → the SAT pass-through. No data is not fatal —
/// the outcome carries the degraded error plus every reason collected.
fn run_smart(path: &str) -> SmartOutcome {
    let (device, bus) = match resolve_smart_input(path) {
        Ok(resolved) => resolved,
        Err(err) => {
            return SmartOutcome {
                report: Err(err),
                warnings: Vec::new(),
            }
        }
    };
    let sources = smart_sources(bus);
    match smart_report(&device, &sources) {
        Ok((report, warnings)) => SmartOutcome {
            report: Ok(report),
            warnings,
        },
        Err(failure) => degraded_smart_outcome(failure),
    }
}

/// Native smart source configuration for the subcommands (D6-3 + revision
/// 4): the platform provider is attached to every reader slot;
/// [`smart_report`] picks the slot (and therefore the method) by the
/// device's bus, with the SNT transports as the SAT fallback.
fn smart_sources(bus: Option<sg_core::BusKind>) -> SmartSources<'static> {
    SmartSources {
        nvme_native: native_provider(),
        sat_native: native_provider(),
        snt_native: native_provider(),
        bus,
    }
}

/// Best-effort attachment bus of a raw device path (the chain skips the
/// native NVMe source when the probe cannot classify the device).
#[cfg(windows)]
fn probe_bus_for_device(device: &str) -> Option<sg_core::BusKind> {
    sg_win::WindowsProbe::new()
        .list_devices()
        .ok()
        .and_then(|devices| {
            devices
                .iter()
                .find(|info| info.id.as_str() == device)
                .map(|info| info.bus)
        })
}

/// Linux: bus classification from the sysfs device path heuristic; Unknown
/// (virtual disks) is fine — the chain then never attempts the native NVMe
/// source, which does not exist on Linux anyway.
#[cfg(target_os = "linux")]
fn probe_bus_for_device(device: &str) -> Option<sg_core::BusKind> {
    sg_linux::LinuxProbe::new()
        .list_devices()
        .ok()
        .and_then(|devices| {
            devices
                .iter()
                .find(|info| info.id.as_str() == device)
                .map(|info| info.bus)
        })
}

/// Other platforms: no bus classification.
#[cfg(not(any(windows, target_os = "linux")))]
fn probe_bus_for_device(_device: &str) -> Option<sg_core::BusKind> {
    None
}

/// Windows: the sg-win provider (NVMe protocol query + SAT pass-through).
#[cfg(windows)]
fn native_provider() -> Option<&'static dyn NativeSmart> {
    Some(&NATIVE_SMART)
}

/// Linux: no native SMART provider — the native readers are Windows
/// storage IOCTLs; the SMART stage degrades (exit-5 semantics).
#[cfg(target_os = "linux")]
fn native_provider() -> Option<&'static dyn NativeSmart> {
    None
}

/// Other platforms: no native provider; the SMART stage degrades.
#[cfg(not(any(windows, target_os = "linux")))]
fn native_provider() -> Option<&'static dyn NativeSmart> {
    None
}

/// Resolves the `<path>` argument to the device string plus the attachment
/// bus using the platform backend (ARCHITECTURE.md: concrete implementations
/// attach in main.rs for the target OS). The bus decides whether the native
/// NVMe source may be attempted.
#[cfg(windows)]
fn resolve_smart_input(path: &str) -> Result<(String, Option<sg_core::BusKind>), SgError> {
    match parse_smart_input(path)? {
        SmartInput::Device(device) => {
            // Bus lookup is best effort: a raw device path works even when
            // the probe cannot classify it (the chain just skips the NVMe
            // source then).
            let bus = probe_bus_for_device(&device);
            Ok((device, bus))
        }
        SmartInput::VolumeLetter(letter) => {
            let probe = sg_win::WindowsProbe::new();
            let devices = probe.list_devices()?;
            devices
                .iter()
                .find(|info| {
                    info.letters
                        .iter()
                        .any(|candidate| candidate.eq_ignore_ascii_case(&letter))
                })
                .map(|info| (info.id.as_str().to_owned(), Some(info.bus)))
                .ok_or_else(|| {
                    SgError::Other(format!(
                        "volume {letter} does not map to any physical device"
                    ))
                })
        }
    }
}

/// Linux: device paths work as is; a volume is a mount point — paths that
/// are neither a device nor a letter resolve through the platform probe
/// (the deepest mount containing the path decides the device).
#[cfg(target_os = "linux")]
fn resolve_smart_input(path: &str) -> Result<(String, Option<sg_core::BusKind>), SgError> {
    match parse_smart_input(path) {
        // Raw /dev/... path: used as is; the bus lookup is best effort.
        Ok(SmartInput::Device(device)) => {
            let bus = probe_bus_for_device(&device);
            Ok((device, bus))
        }
        Ok(SmartInput::VolumeLetter(letter)) => Err(SgError::Other(format!(
            "volume {letter} does not map to any physical device \
             (on Linux pass a mount point, e.g. /mnt/archive)"
        ))),
        // Not a device or letter: a filesystem path — resolve its
        // mount-point volume through the Linux probe.
        Err(_) => {
            let devices = sg_linux::LinuxProbe::new().list_devices()?;
            resolve_mountpoint_device(path, &devices).ok_or_else(|| {
                SgError::Other(format!(
                    "{path} does not map to any physical device \
                     (not under a device-backed mount point?)"
                ))
            })
        }
    }
}

/// Linux mount-point resolution for the `smart`/`run` volume forms:
/// canonicalize the path, then pick the probed device whose mount points
/// contain it (component-boundary prefix, deepest wins via the device list).
#[cfg(target_os = "linux")]
fn resolve_mountpoint_device(
    path: &str,
    devices: &[DeviceInfo],
) -> Option<(String, Option<sg_core::BusKind>)> {
    let canonical = std::fs::canonicalize(path).ok()?;
    let canonical = canonical.to_string_lossy().into_owned();
    devices
        .iter()
        .find(|info| {
            info.letters
                .iter()
                .any(|mount| is_under_mount(&canonical, mount))
        })
        .map(|info| (info.id.as_str().to_owned(), Some(info.bus)))
}

/// True when `path` is inside `mount` (component-boundary prefix).
#[cfg(target_os = "linux")]
fn is_under_mount(path: &str, mount: &str) -> bool {
    path == mount
        || mount == "/"
        || path
            .strip_prefix(mount)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Other platforms: device paths work as is; nothing else resolves.
#[cfg(not(any(windows, target_os = "linux")))]
fn resolve_smart_input(path: &str) -> Result<(String, Option<sg_core::BusKind>), SgError> {
    match parse_smart_input(path)? {
        SmartInput::Device(device) => Ok((device, None)),
        SmartInput::VolumeLetter(letter) => Err(SgError::Unimplemented(format!(
            "volume letter {letter} needs a platform probe"
        ))),
    }
}

/// Wraps a selection failure into the subcommand outcome: the degradation
/// error maps to exit 5 (smart unavailable); every collected reason rides
/// in warnings (they already explain what was tried and why it failed).
fn degraded_smart_outcome(failure: SmartChainFailure) -> SmartOutcome {
    SmartOutcome {
        report: Err(failure.error),
        warnings: failure.warnings,
    }
}

/// Exit code for a `smart` outcome: the report's rule (passed==false → 3)
/// or the error's own mapping (SmartUnavailable → 5, others → 1).
fn smart_exit(outcome: &SmartOutcome) -> ExitCode {
    match &outcome.report {
        Ok(report) => exit_code_for_report(report),
        Err(err) => err.exit_code(),
    }
}

/// `--json` output: one envelope on `out`. `result` carries the smart schema
/// (report fields, missing ones as null); the degraded mode (exit 5, e.g. no
/// native reader) degrades to `result: null` with the reason in `warnings`.
fn emit_smart_json<W: Write>(
    out: &mut W,
    outcome: &SmartOutcome,
    exit: ExitCode,
) -> std::io::Result<()> {
    let result = match &outcome.report {
        Ok(report) => {
            serde_json::to_value(report).expect("SmartReport serialization is infallible")
        }
        Err(_) => serde_json::Value::Null,
    };
    write_envelope(
        out,
        &JsonEnvelope::new("smart", exit, result, outcome.warnings.clone()),
    )
}

/// Human output: warnings on `err_out`, the text summary on `out`; a fatal
/// error (including the degraded mode) goes to `err_out`.
fn emit_smart_human<W: Write, E: Write>(
    out: &mut W,
    err_out: &mut E,
    outcome: &SmartOutcome,
) -> std::io::Result<()> {
    for warning in &outcome.warnings {
        writeln!(err_out, "{warning}")?;
    }
    match &outcome.report {
        Ok(report) => {
            for line in render_summary(report).lines() {
                writeln!(out, "{line}")?;
            }
        }
        Err(err) => {
            writeln!(err_out, "{err}")?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// raw-read (step 14): read-only sequential pass over a raw device.
// ---------------------------------------------------------------------------

/// `raw-read` accepts raw device paths only (UX.md: `\\.\PhysicalDriveN |
/// /dev/sdX`) — a volume letter is invalid here (the file-level passes of
/// verify/refresh are the volume tools).
fn parse_raw_device_input(input: &str) -> Result<String, SgError> {
    match parse_smart_input(input)? {
        SmartInput::Device(device) => Ok(device),
        SmartInput::VolumeLetter(letter) => Err(SgError::InvalidArgs(format!(
            "raw-read expects a raw device path (\\\\.\\PhysicalDriveN or /dev/sdX), \
             got volume letter '{letter}'"
        ))),
    }
}

/// The `raw-read <device>` subcommand (UX.md): a read-only sequential pass
/// over the whole device (DECISIONS.md D1 — zero writes, zero write-ioctls)
/// with SMART snapshots before/after through the native by-bus selection.
/// Exit codes
/// (UX.md §3): 3 when the SMART status failed after the pass, 4 when the
/// device needs elevation, 1 for other IO errors, 0 on a clean pass (the
/// SMART delta growth rides as warnings; a degraded SMART chain warns only).
fn cmd_raw_read(input: &str, settings: &OutputSettings) -> u8 {
    let device = match parse_raw_device_input(input) {
        Ok(device) => device,
        Err(err) => {
            report_error(&err, "raw-read", settings);
            return err.exit_code().as_u8();
        }
    };

    // Progress draws to stderr and only on a TTY; with `--json` stdout stays
    // the single machine stream and the bar is skipped entirely (UX.md
    // §2/§5). The total device size is unknown here → a length-less bar.
    let progress_slot: Option<Mutex<Option<ProgressBar>>> =
        if settings.json || !std::io::stderr().is_terminal() {
            None
        } else {
            Some(Mutex::new(None))
        };
    let cb_storage;
    let on_progress: Option<&(dyn Fn(RawReadProgress) + Sync)> = match progress_slot.as_ref() {
        Some(slot) => {
            cb_storage = move |p: RawReadProgress| {
                let mut guard = slot.lock().expect("progress slot");
                let bar = guard.get_or_insert_with(new_bytes_spinner);
                bar.set_position(p.bytes_read);
            };
            Some(&cb_storage)
        }
        None => None,
    };

    let outcome = perform_raw_read(&device, on_progress);

    if let Some(slot) = &progress_slot {
        if let Some(bar) = slot.lock().expect("progress slot").take() {
            bar.finish_and_clear();
        }
    }

    let exit = match &outcome {
        Ok(run) => run.exit,
        Err(err) => err.exit_code(),
    };
    if settings.json {
        let mut stdout = std::io::stdout().lock();
        let _ = emit_raw_read_json(&mut stdout, &outcome, exit);
    } else {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let _ = emit_raw_read_human(&mut stdout, &mut stderr, &outcome);
    }
    exit.as_u8()
}

/// Runs the raw read pass on the platform backend through sg-core (SMART
/// snapshots and the delta warnings are part of the core run).
#[cfg(windows)]
fn perform_raw_read(
    device: &str,
    on_progress: Option<&(dyn Fn(RawReadProgress) + Sync)>,
) -> Result<RawReadRun, SgError> {
    let block = sg_win::WindowsBlockDevice;
    let deps = RawReadDeps {
        block: &block,
        sources: &smart_sources(probe_bus_for_device(device)),
    };
    run_raw_read(device, &deps, on_progress)
}

/// Linux backend: the sg-linux block device pass (/dev/sdX, O_DIRECT).
#[cfg(target_os = "linux")]
fn perform_raw_read(
    device: &str,
    on_progress: Option<&(dyn Fn(RawReadProgress) + Sync)>,
) -> Result<RawReadRun, SgError> {
    let block = sg_linux::LinuxBlockDevice;
    let deps = RawReadDeps {
        block: &block,
        sources: &smart_sources(probe_bus_for_device(device)),
    };
    run_raw_read(device, &deps, on_progress)
}

/// Other platforms: no raw backend.
#[cfg(not(any(windows, target_os = "linux")))]
fn perform_raw_read(
    _device: &str,
    _settings: &OutputSettings,
    _on_progress: Option<&(dyn Fn(RawReadProgress) + Sync)>,
) -> Result<RawReadRun, SgError> {
    Err(SgError::Unimplemented(
        "raw-read is not implemented on this platform yet".to_owned(),
    ))
}

/// `--json` output: one envelope on `out`. `result` carries the raw-read
/// schema (pass counters + SMART snapshots, pinned golden test); a fatal
/// error (elevation, mid-pass IO) degrades to `result: null`.
fn emit_raw_read_json<W: Write>(
    out: &mut W,
    outcome: &Result<RawReadRun, SgError>,
    exit: ExitCode,
) -> std::io::Result<()> {
    let (result, warnings) = match outcome {
        Ok(run) => (
            serde_json::to_value(&run.result).expect("RawReadResult serialization is infallible"),
            run.warnings.clone(),
        ),
        Err(_) => (serde_json::Value::Null, Vec::new()),
    };
    write_envelope(out, &JsonEnvelope::new("raw-read", exit, result, warnings))
}

/// Human output: warnings on `err_out`, the pass summary plus the after-pass
/// SMART summary on `out`; a fatal error goes to `err_out`.
fn emit_raw_read_human<W: Write, E: Write>(
    out: &mut W,
    err_out: &mut E,
    outcome: &Result<RawReadRun, SgError>,
) -> std::io::Result<()> {
    match outcome {
        Ok(run) => {
            for warning in &run.warnings {
                writeln!(err_out, "{warning}")?;
            }
            let read = &run.result.read;
            writeln!(out, "Device: {}", run.result.device)?;
            writeln!(
                out,
                "Read: {} in {:.1} s ({:.1} MB/s)",
                format_size(read.bytes_read),
                read.duration.as_secs_f64(),
                read.throughput_bps / 1_000_000.0
            )?;
            writeln!(out, "Read errors: {}", read.read_errors)?;
            if let Some(after) = &run.result.smart_after {
                for line in render_summary(after).lines() {
                    writeln!(out, "{line}")?;
                }
            }
        }
        Err(err) => {
            writeln!(err_out, "{err}")?;
        }
    }
    Ok(())
}

/// Length-less progress bar for passes with an unknown total (the raw device
/// size is not known to the caller): a bytes counter with the rate. The
/// spinner ticks stay printable-ASCII (owner decision of 2026-12-04 — the
/// indicatif default braille dots are decorative Unicode).
fn new_bytes_spinner() -> ProgressBar {
    let bar = ProgressBar::new_spinner();
    bar.set_style(
        ProgressStyle::with_template("{spinner:.cyan} {bytes} {per_sec}")
            .expect("progress template is static")
            .progress_chars("##-")
            .tick_strings(&["|", "/", "-", "\\"]),
    );
    bar
}

// ---------------------------------------------------------------------------
// selftest (step 21): native off-line self-test for SATA/USB drives through
// the SAT pass-through (sg-win), orchestrated by sg_core::selftest. NVMe and
// Linux degrade honestly (exit 5 with a hint) — no protocol-native self-test
// there yet (backlog).
// ---------------------------------------------------------------------------

/// Outcome of the `selftest` subcommand: the sg-core outcome (or fatal
/// error) plus the non-fatal warnings that ride in the envelope / on stderr.
struct SelftestAttempt {
    outcome: Result<SelftestOutcome, SgError>,
    warnings: Vec<String>,
}

/// Platform degradation text when no native self-test transport exists for
/// the target OS (exit 5; PLAN.md step 21 implements the transport for
/// sg-win only — on Windows this constant has no user).
#[cfg(not(windows))]
const SELFTEST_PLATFORM_WARNING: &str =
    "native self-test is not implemented on this platform yet (backlog)";

/// The `selftest <dev> [--level short|long]` subcommand (UX.md): resolves
/// `<dev>` like `smart` (volume letter or device path), then either starts
/// the native self-test (SATA/USB via the SAT pass-through) or degrades.
/// Exit codes (UX.md §3, PLAN.md step 21): 0 completed, 3 failed, 1 aborted
/// or already-in-progress or invalid input, 4 elevation, 5 transport /
/// unconfirmed / degradation.
fn cmd_selftest(input: &str, level: Option<CliSelftestLevel>, settings: &OutputSettings) -> u8 {
    let level = level
        .map(SelftestLevel::from)
        .unwrap_or(SelftestLevel::Short);
    let (device, bus) = match resolve_smart_input(input) {
        Ok(resolved) => resolved,
        Err(err) => {
            report_error(&err, "selftest", settings);
            return err.exit_code().as_u8();
        }
    };

    // NVMe: stornvme does not translate SAT — honest degradation (exit 5,
    // bare envelope, the canonical backlog hint).
    if bus == Some(sg_core::BusKind::Nvme) {
        let attempt = SelftestAttempt {
            outcome: Err(SgError::SmartUnavailable),
            warnings: vec![SELFTEST_NOT_IMPLEMENTED_WARNING.to_owned()],
        };
        emit_selftest(&attempt, ExitCode::SmartUnavailable, settings);
        return ExitCode::SmartUnavailable.as_u8();
    }

    // The poll may run for minutes/hours: a TTY spinner with the elapsed
    // time (never in --json mode — stdout stays the single machine stream).
    let spinner = if settings.json || !std::io::stderr().is_terminal() {
        None
    } else {
        Some(new_elapsed_spinner())
    };
    let attempt = perform_selftest(&device, level);
    if let Some(bar) = spinner {
        bar.finish_and_clear();
    }
    let exit = match &attempt.outcome {
        Ok(outcome) => exit_code_for_outcome(outcome),
        Err(err) => err.exit_code(),
    };
    emit_selftest(&attempt, exit, settings);
    exit.as_u8()
}

/// Runs the native self-test through the sg-win SAT transport (the
/// by-device routing already happened: NVMe degraded above).
#[cfg(windows)]
fn perform_selftest(device: &str, level: SelftestLevel) -> SelftestAttempt {
    let native = sg_win::NativeSelftestWin;
    match run_selftest(
        device,
        level,
        &native,
        DEFAULT_POLL_INTERVAL,
        default_timeout(level),
    ) {
        Ok((outcome, warnings)) => SelftestAttempt {
            outcome: Ok(outcome),
            warnings,
        },
        Err(SelftestFailure { error, warnings }) => SelftestAttempt {
            outcome: Err(error),
            warnings,
        },
    }
}

/// Linux: the native self-test transport is Windows-only — honest
/// degradation (exit 5), same shape as the NVMe path.
#[cfg(target_os = "linux")]
fn perform_selftest(_device: &str, _level: SelftestLevel) -> SelftestAttempt {
    SelftestAttempt {
        outcome: Err(SgError::SmartUnavailable),
        warnings: vec![SELFTEST_PLATFORM_WARNING.to_owned()],
    }
}

/// Other platforms: no native self-test transport.
#[cfg(not(any(windows, target_os = "linux")))]
fn perform_selftest(_device: &str, _level: SelftestLevel) -> SelftestAttempt {
    SelftestAttempt {
        outcome: Err(SgError::SmartUnavailable),
        warnings: vec![SELFTEST_PLATFORM_WARNING.to_owned()],
    }
}

/// `--json` output: one envelope on `out`. `result` carries the selftest
/// schema (pinned golden in sg-core + here); a fatal error degrades to
/// `result: null` with the reason in `warnings`.
fn emit_selftest_json<W: Write>(
    out: &mut W,
    attempt: &SelftestAttempt,
    exit: ExitCode,
) -> std::io::Result<()> {
    let result = match &attempt.outcome {
        Ok(outcome) => {
            serde_json::to_value(outcome).expect("SelftestOutcome serialization is infallible")
        }
        Err(_) => serde_json::Value::Null,
    };
    write_envelope(
        out,
        &JsonEnvelope::new("selftest", exit, result, attempt.warnings.clone()),
    )
}

/// Human output: warnings on `err_out`, the outcome summary on `out`; a
/// fatal error goes to `err_out`.
fn emit_selftest_human<W: Write, E: Write>(
    out: &mut W,
    err_out: &mut E,
    attempt: &SelftestAttempt,
) -> std::io::Result<()> {
    for warning in &attempt.warnings {
        writeln!(err_out, "{warning}")?;
    }
    match &attempt.outcome {
        Ok(outcome) => {
            for line in render_selftest_summary(outcome).lines() {
                writeln!(out, "{line}")?;
            }
        }
        Err(err) => {
            writeln!(err_out, "{err}")?;
        }
    }
    Ok(())
}

fn emit_selftest(attempt: &SelftestAttempt, exit: ExitCode, settings: &OutputSettings) {
    if settings.json {
        let mut stdout = std::io::stdout().lock();
        let _ = emit_selftest_json(&mut stdout, attempt, exit);
    } else {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let _ = emit_selftest_human(&mut stdout, &mut stderr, attempt);
    }
}

/// Poll-phase spinner for the human mode: elapsed wall time of the running
/// self-test (the steady tick redraws while the thread blocks in the poll
/// loop).
fn new_elapsed_spinner() -> ProgressBar {
    let bar = ProgressBar::new_spinner();
    bar.enable_steady_tick(std::time::Duration::from_millis(120));
    bar.set_style(
        ProgressStyle::with_template("{spinner:.cyan} self-test is running, elapsed: {elapsed}")
            .expect("progress template is static")
            .progress_chars("##-")
            .tick_strings(&["|", "/", "-", "\\"]),
    );
    bar
}

/// A resolved `<path>` argument of the file-level subcommands (UX.md
/// "Отчёты": `<path>` = том | каталог | один файл). A single file is a
/// point run (a spot check for tests): the scan root is its parent — the
/// manifest scope — and the pass covers exactly that file, with no tree
/// scan.
#[derive(Debug, Clone)]
struct PassTarget {
    /// Scan root; the default manifest and the refresh journal live at
    /// `<root>/.ssd-guard/`.
    root: PathBuf,
    /// The single file of a point run; `None` = full-tree scan of `root`.
    point_file: Option<PathBuf>,
}

/// Resolves the `<path>` argument: an existing file → a point run over it
/// (root = its parent); everything else (including a not-yet-existing path,
/// which fails later with a clean scan error) → a tree pass over the path.
fn resolve_pass_path(path: &str) -> PassTarget {
    let given = PathBuf::from(path);
    if given.is_file() {
        let root = given
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| given.clone());
        PassTarget {
            root,
            point_file: Some(given),
        }
    } else {
        PassTarget {
            root: given,
            point_file: None,
        }
    }
}

/// Outcome of the `verify` subcommand: the run (or fatal error) plus its
/// exit code.
type VerifyOutcome = (Result<VerifyRun, SgError>, ExitCode);

/// True when an unfinished refresh pass exists on the volume (the catalog is
/// the manifest entry list). An unreadable or missing manifest reports
/// `false` — the normal flow surfaces that problem with its own message.
fn refresh_pass_unfinished(root: &Path, settings: &OutputSettings) -> bool {
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(root));
    let entries = match sg_core::read_manifest(&manifest_path) {
        Ok((_, entries)) => entries,
        Err(_) => return false,
    };
    let catalog: Vec<String> = entries.iter().map(|entry| entry.path.clone()).collect();
    detect_unfinished(root, PassPhase::Refresh, &catalog)
        .map(|found| found.is_some())
        .unwrap_or(false)
}

/// Latest refresh-pass coverage in the store (the verdict's rewrite-
/// coverage fact when phase 2 did not run yet in this session); `None` = no
/// store data.
fn refresh_pass_facts_for_verdict(
    root: &Path,
    entries: &[sg_core::ManifestEntry],
) -> Option<sg_core::PassFacts> {
    let catalog: Vec<String> = entries.iter().map(|entry| entry.path.clone()).collect();
    sg_core::latest_pass(root, sg_core::PassPhase::Refresh)
        .ok()
        .flatten()
        .map(|state| sg_core::pass_facts(&state, &catalog))
}

/// Resolves the verify `--parallel` knob (verify and run subcommands):
/// absent → [`sg_core::verify::DEFAULT_WORKERS`], otherwise validated
/// strictly — 0 and anything above 8 are [`SgError::InvalidArgs`] (owner
/// decision of 2026-12-04; the CLI refuses before the pass starts, the
/// same before-any-pass discipline as refresh's `--age`).
fn resolve_verify_workers(parallel: Option<usize>) -> Result<usize, SgError> {
    match parallel {
        None => Ok(sg_core::verify::DEFAULT_WORKERS),
        Some(n) => sg_core::verify::validate_parallel(n),
    }
}

/// The `verify <path>` subcommand (UX.md): verify files against the checksum
/// manifest, creating or updating it as part of the pass. Exit codes: 2 when
/// corrupted files were found (data untouched), 1 for fatal errors (missing
/// root, unreadable manifest, invalid --parallel, an unfinished pass without
/// --continue/--fresh, ...), 0 otherwise. A report (txt+json) is written
/// only with an explicit `--out` (UX.md "Отчёты").
fn cmd_verify(
    path: &str,
    out: Option<&str>,
    parallel: Option<usize>,
    pass: Option<PassChoice>,
    settings: &OutputSettings,
) -> u8 {
    // Argument checks that must fail before any long pass starts.
    let workers = match resolve_verify_workers(parallel) {
        Ok(workers) => workers,
        Err(error) => {
            report_error(&error, "verify", settings);
            return ExitCode::ExecutionError.as_u8();
        }
    };

    // Progress: TTY → the indicatif bar; non-TTY human → periodic status
    // lines on stderr (owner decision of 2026-12-04: background runs need a
    // live log); `--json` → nothing, stdout stays the machine stream
    // (UX.md §2/§5, TESTING.md §3).
    let progress_slot = ProgressSlot::verify(settings.json, std::io::stderr().is_terminal());
    let cb_storage = |p: VerifyProgress| progress_slot.record_verify(p);
    let on_progress: Option<&(dyn Fn(VerifyProgress) + Sync)> = progress_slot
        .active()
        .then_some(&cb_storage as &(dyn Fn(VerifyProgress) + Sync));

    let target = resolve_pass_path(path);
    let (run, exit) = perform_verify(&target, settings, workers, on_progress, pass);

    progress_slot.finish();

    // Explicit --out (UX.md "Отчёты"): verify/refresh write a report only
    // here — the archive volume stays untouched either way (the report goes
    // where the caller points it, cwd by convention for wizard/run).
    if let (Some(out), Ok(run)) = (out, &run) {
        write_subcommand_report(out, &mut verify_report_data(run), settings);
    }

    if settings.json {
        let mut stdout = std::io::stdout().lock();
        let _ = emit_verify_json(&mut stdout, &run, exit);
    } else {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let _ = emit_verify_human(&mut stdout, &mut stderr, &run);
    }
    exit.as_u8()
}

/// Builds the report document of a completed verify pass (UX.md "Отчёты":
/// date, identity, versions, the verify summary; SMART/refresh/verdict did
/// not run here and stay null). The verify section is the slim report shape
/// (owner decision of 2026-12-04): counters plus the details pointer, the
/// per-file table rides in the hashes sidecar.
fn verify_report_data(run: &VerifyRun) -> sg_core::ReportData {
    let mut data = sg_core::ReportData::new(jiff::Timestamp::now().to_string());
    data.meta.identity = run.identity.clone();
    data.verify = Some(sg_core::build_report_verify(run, None));
    data.hashes = sg_core::hash_rows(run);
    data
}

/// Builds the report document of a completed refresh pass (the verify
/// summary the pass was based on, the refresh result and the wear count).
fn refresh_report_data(verify: &VerifyRun, refresh: &RefreshRun) -> sg_core::ReportData {
    let mut data = sg_core::ReportData::new(jiff::Timestamp::now().to_string());
    data.meta.identity = verify.identity.clone();
    data.verify = Some(sg_core::build_report_verify(verify, None));
    data.hashes = sg_core::hash_rows(verify);
    data.refresh =
        Some(serde_json::to_value(refresh).expect("RefreshRun serialization is infallible"));
    data.wear.bytes_written_pass = refresh.wear.bytes_written;
    data
}

/// Writes a `--out` report, reporting a failure without changing the exit
/// code (the report is an artifact, not the pass result; the envelope exit
/// codes follow UX.md §3 and a failed report write is not one of them).
fn write_subcommand_report(out: &str, data: &mut sg_core::ReportData, settings: &OutputSettings) {
    let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let volume_hint = data
        .meta
        .identity
        .as_ref()
        .map(|identity| identity.serial.clone())
        .unwrap_or_default();
    let written = sg_core::write_reports_out(Path::new(out), data, &volume_hint, now);
    if let Err(err) = written {
        let message = format!("report write failed: {err}");
        if settings.json {
            eprintln!("{message}");
        } else {
            let _ = eprint_message(&message);
        }
    }
}

/// Runs the verify pass on the platform backend and maps the outcome to the
/// stable exit code (corruption → 2, errors → their own mapping). `workers`
/// is the validated `--parallel` knob (1..8, default 4); `pass` is the
/// pass-store choice (`None` = the strict core default).
fn perform_verify(
    target: &PassTarget,
    settings: &OutputSettings,
    workers: usize,
    on_progress: Option<&(dyn Fn(VerifyProgress) + Sync)>,
    pass: Option<PassChoice>,
) -> VerifyOutcome {
    match verify_backend(target, settings, workers, on_progress, pass) {
        Ok(run) => {
            let exit = exit_code_for_result(&run.result);
            (Ok(run), exit)
        }
        Err(err) => {
            let exit = err.exit_code();
            (Err(err), exit)
        }
    }
}

/// Windows backend: the real probe (volume identity), real direct IO and the
/// sg-core verify pass. The freshly created `.ssd-guard` directory gets its
/// hidden attribute here — a bin-level hook (the sg-core manifest writer
/// stays platform-neutral and only creates the directory).
#[cfg(windows)]
fn verify_backend(
    target: &PassTarget,
    settings: &OutputSettings,
    workers: usize,
    on_progress: Option<&(dyn Fn(VerifyProgress) + Sync)>,
    pass: Option<PassChoice>,
) -> Result<VerifyRun, SgError> {
    let root = &target.root;
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(root));
    let probe = sg_win::WindowsProbe::new();
    let file_ext = sg_win::WindowsFileExt;
    let mut options = sg_core::verify::VerifyOptions::new(&file_ext, &probe);
    options.workers = workers;
    options.on_progress = on_progress;
    options.point_file = target.point_file.as_deref();
    options.pass = pass;
    let run = sg_core::verify::run_verify(root, &manifest_path, options)?;
    // Hide only the default layout directory: with `--manifest <path>` the
    // parent folder belongs to the user.
    if run.fresh && settings.manifest.is_none() {
        let _ = sg_win::hide_dir(&root.join(sg_core::MANIFEST_DIR_NAME));
    }
    Ok(run)
}

/// Linux backend: the real probe (volume identity via mountinfo + UUID),
/// O_DIRECT IO and the sg-core verify pass. The freshly created
/// `.ssd-guard` manifest directory is dot-hidden on Unix — no presentation
/// hook needed.
#[cfg(target_os = "linux")]
fn verify_backend(
    target: &PassTarget,
    settings: &OutputSettings,
    workers: usize,
    on_progress: Option<&(dyn Fn(VerifyProgress) + Sync)>,
    pass: Option<PassChoice>,
) -> Result<VerifyRun, SgError> {
    let root = &target.root;
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(root));
    let probe = sg_linux::LinuxProbe::new();
    let file_ext = sg_linux::LinuxFileExt;
    let mut options = sg_core::verify::VerifyOptions::new(&file_ext, &probe);
    options.workers = workers;
    options.on_progress = on_progress;
    options.point_file = target.point_file.as_deref();
    options.pass = pass;
    sg_core::verify::run_verify(root, &manifest_path, options)
}

/// Other platforms: no file-level backend.
#[cfg(not(any(windows, target_os = "linux")))]
fn verify_backend(
    _target: &PassTarget,
    _settings: &OutputSettings,
    _workers: usize,
    _on_progress: Option<&(dyn Fn(VerifyProgress) + Sync)>,
    _pass: Option<PassChoice>,
) -> Result<VerifyRun, SgError> {
    Err(SgError::Unimplemented(
        "verify is not implemented on this platform yet".to_owned(),
    ))
}

/// Default manifest location: `<root>/.ssd-guard/manifest.jsonl`
/// (ARCHITECTURE.md manifest.rs); `--manifest <path>` overrides it.
fn default_manifest_path(root: &Path) -> PathBuf {
    root.join(sg_core::MANIFEST_DIR_NAME)
        .join(sg_core::MANIFEST_FILE_NAME)
}

/// The progress bar (verify and refresh passes): bytes-position bar with a
/// message line; ETA is indicatif's own estimate from the measured rate
/// (REFRESH.md §8 shape).
fn new_bytes_bar(total_bytes: u64) -> ProgressBar {
    let bar = ProgressBar::new(total_bytes.max(1));
    bar.set_style(
        ProgressStyle::with_template(
            "{bar:40.cyan/blue} {bytes:>8}/{total_bytes:8} {msg} ETA {eta} {per_sec}",
        )
        .expect("progress template is static")
        .progress_chars("##-"),
    );
    bar
}

/// Interval between the human status lines of a non-TTY pass (owner
/// decision of 2026-12-04: background runs must have a live log — one
/// compact line per interval, checked between files, never per-file spam).
const STATUS_INTERVAL: Duration = Duration::from_secs(5);

/// Compact progress status of a running verify pass for the non-TTY human
/// mode (owner decision of 2026-12-04; EN numbers like the summary):
/// `verify: 12345/814677 files | данных: 45.2/156.3 GB | 410 MB/s | ETA 4 min`.
/// The byte pair carries the «данных:» label (owner finding of 2026-12-04):
/// it counts FILE data hashed, deliberately smaller than the wizard
/// estimate's «занято на томе» — the labels keep the two figures honest.
/// The ETA is extrapolated from the measured throughput — the same
/// estimate the TTY bar draws; "ETA ?" until the first usable sample.
/// Decorations stay printable-ASCII plus the Cyrillic label (owner decision
/// of 2026-12-04): plain pipes between the fields.
fn verify_status_line(p: &VerifyProgress) -> String {
    format!(
        "verify: {}/{} files | данных: {} | {} | {}",
        p.files_done,
        p.files_total,
        format_bytes_pair(p.bytes_read, p.bytes_total),
        format_rate_compact(p.throughput_bps),
        format_eta_compact(p),
    )
}

/// Non-TTY human status of the tree-scan phase (owner finding of
/// 2026-12-04: the scan used to be silent for minutes): the live
/// found-files counter, EN like every subcommand line. The background log
/// ACCUMULATES these lines — that is the normal shape for a journaling log
/// (the single-line rewrite is the wizard's interactive privilege).
fn verify_scan_status_line(p: &VerifyProgress) -> String {
    format!("verify: scanning {} files", p.files_done)
}

/// Byte pair in one shared decimal unit (`45.2/156.3 GB`); the unit is the
/// largest one that keeps the total ≥ 1.
fn format_bytes_pair(bytes: u64, total: u64) -> String {
    const TB: f64 = 1_000_000_000_000.0;
    const GB: f64 = 1_000_000_000.0;
    const MB: f64 = 1_000_000.0;
    const KB: f64 = 1_000.0;
    let t = total as f64;
    let (divisor, name) = if t >= TB {
        (TB, "TB")
    } else if t >= GB {
        (GB, "GB")
    } else if t >= MB {
        (MB, "MB")
    } else if t >= KB {
        (KB, "kB")
    } else {
        (1.0, "B")
    };
    format!("{:.1}/{:.1} {name}", bytes as f64 / divisor, t / divisor)
}

/// Compact measured rate ("410 MB/s"; below one MB/s — "850 kB/s").
fn format_rate_compact(bps: f64) -> String {
    const MB: f64 = 1_000_000.0;
    const KB: f64 = 1_000.0;
    if bps >= MB {
        format!("{:.0} MB/s", bps / MB)
    } else {
        format!("{:.0} kB/s", bps / KB)
    }
}

/// ETA from the measured throughput ("ETA 4 min", "ETA 55 sec",
/// "ETA 1 h 5 min"); "ETA ?" until a usable throughput sample exists —
/// a zero rate or one below the "0 kB/s" display resolution of
/// [`format_rate_compact`] (extrapolating such a rate degenerated into
/// absurd ETAs like "ETA 2359278 h 12 min" on the first status line).
fn format_eta_compact(p: &VerifyProgress) -> String {
    // Below ~500 B/s the compact rate renders as "0 kB/s": nothing
    // measurable has been read yet, so the extrapolation would be noise.
    const UNMEASURED_BPS: f64 = 500.0;
    if p.throughput_bps < UNMEASURED_BPS {
        return "ETA ?".to_owned();
    }
    let remaining = p.bytes_total.saturating_sub(p.bytes_read);
    let secs = (remaining as f64 / p.throughput_bps).ceil() as u64;
    if secs < 60 {
        format!("ETA {secs} sec")
    } else if secs < 3600 {
        format!("ETA {} min", secs / 60)
    } else {
        format!("ETA {} h {} min", secs / 3600, (secs % 3600) / 60)
    }
}

/// Throttled writer of the compact status lines (non-TTY human mode). The
/// very first tick prints immediately so the background log starts alive;
/// after that one line per [`STATUS_INTERVAL`] (the per-file progress
/// callbacks keep firing — the throttle only decides whether to draw).
struct PeriodicStatus<W: Write> {
    out: W,
    interval: Duration,
    last: Option<Instant>,
}

impl<W: Write> PeriodicStatus<W> {
    fn new(out: W) -> Self {
        Self {
            out,
            interval: STATUS_INTERVAL,
            last: None,
        }
    }

    /// Prints the status line when the interval has elapsed since the last
    /// one. Called from hashing workers and the scan walk — cheap while
    /// throttled. Scan-phase events log the live found counter
    /// ([`verify_scan_status_line`]), hash-phase events the full pass line.
    fn tick(&mut self, progress: &VerifyProgress) {
        let now = Instant::now();
        if self
            .last
            .is_some_and(|t| now.duration_since(t) < self.interval)
        {
            return;
        }
        self.last = Some(now);
        let line = match progress.phase {
            VerifyPhase::Scan => verify_scan_status_line(progress),
            VerifyPhase::Hash => verify_status_line(progress),
        };
        let _ = writeln!(self.out, "{line}");
        let _ = self.out.flush();
    }
}

/// Destination of the file-pass progress (UX.md §2: progress belongs on
/// stderr; TESTING.md §3 stays intact for the machine stream):
/// - TTY → the indicatif bar (live redraw);
/// - non-TTY human → compact status lines every [`STATUS_INTERVAL`]
///   (owner decision of 2026-12-04: background runs get a live log);
/// - `--json` → nothing, stdout stays the single machine document.
enum ProgressSlot {
    Bar(Mutex<Option<ProgressBar>>),
    Lines(Mutex<PeriodicStatus<std::io::Stderr>>),
    Off,
}

impl ProgressSlot {
    /// Sink for a verify pass. `json` and `is_tty` are injected so tests
    /// can drive all three branches (production passes `settings.json` and
    /// `stderr().is_terminal()`).
    fn verify(json: bool, is_tty: bool) -> Self {
        if json {
            Self::Off
        } else if is_tty {
            Self::Bar(Mutex::new(None))
        } else {
            Self::Lines(Mutex::new(PeriodicStatus::new(std::io::stderr())))
        }
    }

    /// Sink for the refresh pass: TTY → bar; `--json` and non-TTY stay
    /// silent (the periodic status covers the verify phase — this change's
    /// scope).
    fn refresh(json: bool, is_tty: bool) -> Self {
        if json || !is_tty {
            Self::Off
        } else {
            Self::Bar(Mutex::new(None))
        }
    }

    /// One verify progress event: redraw the bar or emit a throttled
    /// status line; `Off` ignores it. Scan-phase events are silent in the
    /// Bar branch (owner finding of 2026-12-04): the bar is created
    /// lazily from the first HASH event's totals — the scan has no totals,
    /// and a 0-total bar created from a scan event would corrupt the
    /// whole pass's bar.
    fn record_verify(&self, p: VerifyProgress) {
        match self {
            Self::Bar(slot) => {
                if p.phase == VerifyPhase::Scan {
                    return;
                }
                let mut guard = slot.lock().expect("progress slot");
                let bar = guard.get_or_insert_with(|| new_bytes_bar(p.bytes_total));
                bar.set_position(p.bytes_read);
                bar.set_message(format!("files {}/{}", p.files_done, p.files_total));
            }
            Self::Lines(status) => status.lock().expect("progress slot").tick(&p),
            Self::Off => {}
        }
    }

    /// One refresh progress event (bar only; the other sinks stay silent).
    fn record_refresh(&self, p: RefreshProgress) {
        if let Self::Bar(slot) = self {
            let mut guard = slot.lock().expect("progress slot");
            let bar = guard.get_or_insert_with(|| new_bytes_bar(p.bytes_total));
            bar.set_position(p.bytes_written);
            bar.set_message(format!("refresh {}/{}", p.files_done, p.files_total));
        }
    }

    /// True when any progress output is wired (the pass options get a
    /// callback); `--json` runs keep the passes sink-less.
    fn active(&self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Closes the pass: the bar is cleared; the status lines need no
    /// epilogue — the final summary follows right away.
    fn finish(&self) {
        if let Self::Bar(slot) = self {
            if let Some(bar) = slot.lock().expect("progress slot").take() {
                bar.finish_and_clear();
            }
        }
    }
}

/// `--json` output: one envelope on `out`; `result` carries the verify
/// schema (pinned golden test), a fatal error degrades to `result: null`.
fn emit_verify_json<W: Write>(
    out: &mut W,
    run: &Result<VerifyRun, SgError>,
    exit: ExitCode,
) -> std::io::Result<()> {
    let (result, warnings) = match run {
        Ok(run) => (build_result_json(run), run.result.warnings.clone()),
        Err(_) => (serde_json::Value::Null, Vec::new()),
    };
    write_envelope(out, &JsonEnvelope::new("verify", exit, result, warnings))
}

/// Human output: warnings on `err_out`, the category summary plus the
/// corrupted path list on `out`; a fatal error goes to `err_out`.
fn emit_verify_human<W: Write, E: Write>(
    out: &mut W,
    err_out: &mut E,
    run: &Result<VerifyRun, SgError>,
) -> std::io::Result<()> {
    match run {
        Ok(run) => {
            for warning in &run.result.warnings {
                writeln!(err_out, "{warning}")?;
            }
            for line in render_verify_summary(run).lines() {
                writeln!(out, "{line}")?;
            }
        }
        Err(err) => {
            writeln!(err_out, "{err}")?;
        }
    }
    Ok(())
}

/// The CLI `--continue` / `--fresh` flags as a pass-store choice: `Auto`
/// continues the unfinished pass (or starts fresh when there is none),
/// `Fresh` forces a new pass; no flag → `None` (the strict core default:
/// an unfinished pass refuses the run, UX.md §1).
fn pass_choice_from_flags(continue_run: bool, fresh: bool) -> Option<PassChoice> {
    if continue_run {
        Some(PassChoice::Auto)
    } else if fresh {
        Some(PassChoice::Fresh)
    } else {
        None
    }
}

/// Normalized parameters of one `refresh` run (the CLI-agnostic core of the
/// subcommand; tests drive this directly).
#[derive(Debug, Clone)]
struct RefreshParams {
    all: bool,
    age_months: Option<f64>,
    dry_run: bool,
    /// The pass-store choice for the refresh stage.
    pass: Option<PassChoice>,
    /// `--continue`: the refresh stage runs directly from the manifest —
    /// the interrupted pass started with a fresh verify, and per-file
    /// recheck + re-verify keep every rewrite safe (REFRESH.md §2/§7) — so
    /// the hours-long verify sub-phase is skipped on the resume path.
    skip_verify: bool,
    max_writes: Option<u64>,
    parallel: usize,
    buffer_mib: u8,
    order: RefreshOrder,
    force: bool,
}

impl RefreshParams {
    fn from_args(args: &RefreshArgs) -> Self {
        Self {
            all: args.all,
            age_months: None, // resolved by `resolve_age` before the run
            dry_run: args.dry_run,
            pass: pass_choice_from_flags(args.continue_run, args.fresh),
            skip_verify: args.continue_run,
            max_writes: args.max_writes,
            parallel: args.parallel.unwrap_or(sg_core::DEFAULT_PARALLEL),
            buffer_mib: args.buffer_mib.unwrap_or(sg_core::DEFAULT_BUFFER_MIB),
            order: args.order.map(RefreshOrder::from).unwrap_or_default(),
            force: args.force,
        }
    }
}

/// Full outcome of the `refresh` subcommand (verify + refresh pass or the
/// failing stage).
#[derive(Debug)]
enum RefreshOutcome {
    /// Both passes ran; the refresh pass itself never hard-failed.
    Done {
        verify: Box<VerifyRun>,
        refresh: Box<RefreshRun>,
    },
    /// A fatal error (verify failed, or the refresh pass failed after it —
    /// journal/manifest IO, invalid arguments). `verify` carries a completed
    /// verify pass when it got that far (for the human output).
    Failed {
        verify: Option<Box<VerifyRun>>,
        error: SgError,
    },
}

/// Exit code of a completed `refresh` run (UX.md §3, step-12 rules):
/// the wear guard (7) wins — the run was cut short; otherwise data
/// corruption found by the verify pass (2) still dominates a successful
/// refresh (D5: refresh does not heal corruption); else success (0,
/// including "nothing to refresh").
fn refresh_exit(outcome: &RefreshOutcome) -> ExitCode {
    match outcome {
        RefreshOutcome::Failed { error, .. } => error.exit_code(),
        RefreshOutcome::Done { verify, refresh } => {
            if refresh.stopped_by_wear_guard {
                ExitCode::WearGuardStop
            } else if verify.result.stats.corrupted > 0 {
                ExitCode::CorruptedFound
            } else {
                ExitCode::Success
            }
        }
    }
}

/// The `refresh <path>` subcommand (UX.md): verify first (the pass needs a
/// fresh VerifyResult — ARCHITECTURE.md refresh.rs), then the in-place
/// refresh. Progress bars are TTY-only; `--json` keeps stdout to the single
/// machine document. A report (txt+json) is written only with an explicit
/// `--out` (UX.md "Отчёты").
fn cmd_refresh(args: &RefreshArgs, settings: &OutputSettings) -> u8 {
    // Argument checks that must fail before any long pass starts.
    let age_months = match &args.age {
        Some(text) => match parse_age_months(text) {
            Ok(months) => Some(months),
            Err(message) => {
                report_error(&SgError::InvalidArgs(message), "refresh", settings);
                return ExitCode::ExecutionError.as_u8();
            }
        },
        None => None,
    };
    let target = resolve_pass_path(&args.path);
    // The unfinished-pass refusal (UX.md §1: subcommands never ask) fires
    // before the verify pass, so a refused run does not pay for it. Cheap
    // gate first: no store → nothing to refuse. With a store, the manifest
    // read (seconds) stands between the caller and a wasted hours-long
    // verify. `--continue`/`--fresh` and `--dry-run` skip the check.
    if !args.dry_run
        && !args.continue_run
        && !args.fresh
        && sg_core::store_exists(&target.root)
        && refresh_pass_unfinished(&target.root, settings)
    {
        let error = SgError::InvalidArgs(PASS_EXISTS_MSG.to_owned());
        if settings.json {
            // The reason rides in `warnings` so agents see it verbatim
            // (UX.md §3: "все причины перечисляются в JSON").
            let envelope = JsonEnvelope::new(
                "refresh",
                error.exit_code(),
                serde_json::Value::Null,
                vec![PASS_EXISTS_MSG.to_owned()],
            );
            let _ = print_envelope(&envelope);
        } else {
            let _ = eprint_message(&error.to_string());
        }
        return error.exit_code().as_u8();
    }

    let mut params = RefreshParams::from_args(args);
    params.age_months = if args.all {
        None
    } else {
        age_months.or(Some(6.0))
    };

    // Progress sinks (UX.md §2/§5): TTY → bars; the verify phase also gets
    // periodic status lines in the non-TTY human mode; `--json` → nothing.
    let stderr_tty = std::io::stderr().is_terminal();
    let verify_slot = ProgressSlot::verify(settings.json, stderr_tty);
    let refresh_slot = ProgressSlot::refresh(settings.json, stderr_tty);
    let verify_cb = |p: VerifyProgress| verify_slot.record_verify(p);
    let refresh_cb = |p: RefreshProgress| refresh_slot.record_refresh(p);
    let on_verify: Option<&(dyn Fn(VerifyProgress) + Sync)> = verify_slot
        .active()
        .then_some(&verify_cb as &(dyn Fn(VerifyProgress) + Sync));
    let on_refresh: Option<&(dyn Fn(RefreshProgress) + Sync)> = refresh_slot
        .active()
        .then_some(&refresh_cb as &(dyn Fn(RefreshProgress) + Sync));

    let (outcome, exit) = perform_refresh(&target, &params, settings, on_verify, on_refresh);

    verify_slot.finish();
    refresh_slot.finish();

    // Explicit --out (UX.md "Отчёты"): the report covers the verify summary
    // the pass was based on plus the refresh result; written only when both
    // passes completed.
    if let (Some(out), Some((verify, refresh))) = (
        args.out.as_deref(),
        match &outcome {
            RefreshOutcome::Done { verify, refresh } => Some((verify, refresh)),
            RefreshOutcome::Failed { .. } => None,
        },
    ) {
        write_subcommand_report(out, &mut refresh_report_data(verify, refresh), settings);
    }

    if settings.json {
        let mut stdout = std::io::stdout().lock();
        let _ = emit_refresh_json(&mut stdout, &outcome, exit);
    } else {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let _ = emit_refresh_human(&mut stdout, &mut stderr, &outcome);
    }
    exit.as_u8()
}

/// Runs verify + refresh and maps the outcome to the stable exit code.
fn perform_refresh(
    target: &PassTarget,
    params: &RefreshParams,
    settings: &OutputSettings,
    on_verify_progress: Option<&(dyn Fn(VerifyProgress) + Sync)>,
    on_refresh_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
) -> (RefreshOutcome, ExitCode) {
    // Phase 1: the verify pass — ALWAYS run by the plain/fresh flow
    // (ARCHITECTURE.md refresh.rs: refresh requires an actual VerifyResult
    // of this session), SKIPPED by `--continue`: the interrupted pass
    // started with a fresh verify and every file is re-checked (size+mtime)
    // and re-hashed during the rewrite itself (REFRESH.md §2/§7), so the
    // resume path runs directly from the manifest. The verify phase keeps
    // the core default parallelism (4): `refresh --parallel` tunes the
    // phase-2 write pool (REFRESH.md §3), not this read pass.
    let verify_run = if params.skip_verify {
        match continue_verify_run(target, settings) {
            Ok(run) => run,
            Err(error) => {
                let exit = error.exit_code();
                return (
                    RefreshOutcome::Failed {
                        verify: None,
                        error,
                    },
                    exit,
                );
            }
        }
    } else {
        match verify_backend(
            target,
            settings,
            sg_core::verify::DEFAULT_WORKERS,
            on_verify_progress,
            // Instrumental read pass: an unfinished verify pass of a
            // previous session continues silently, never refuses.
            Some(PassChoice::Auto),
        ) {
            Ok(run) => run,
            Err(error) => {
                let exit = error.exit_code();
                return (
                    RefreshOutcome::Failed {
                        verify: None,
                        error,
                    },
                    exit,
                );
            }
        }
    };
    match run_refresh_pass(&verify_run, params, settings, on_refresh_progress) {
        Ok(refresh) => {
            let outcome = RefreshOutcome::Done {
                verify: Box::new(verify_run),
                refresh: Box::new(refresh),
            };
            let exit = refresh_exit(&outcome);
            (outcome, exit)
        }
        Err(error) => {
            let exit = error.exit_code();
            (
                RefreshOutcome::Failed {
                    verify: Some(Box::new(verify_run)),
                    error,
                },
                exit,
            )
        }
    }
}

/// The stand-in verify run of the `--continue` path: the manifest entries
/// are the last known state (they stand in as matched — the same synthesis
/// the wizard's phase-1 decline path uses), no tree scan, no hashing. The
/// stats stay zero: nothing was verified THIS session, and the envelope's
/// identity is null (no probe ran) — the honest shape of a resume path.
fn continue_verify_run(
    target: &PassTarget,
    settings: &OutputSettings,
) -> Result<VerifyRun, SgError> {
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(&target.root));
    let (_, entries) = sg_core::read_manifest(&manifest_path)?;
    Ok(VerifyRun {
        root: target.root.clone(),
        identity: None,
        fresh: false,
        foreign: false,
        result: sg_core::wizard::synth_verify_from_entries(&entries),
        pass: None,
    })
}

/// The refresh pass over the platform backend: manifest entries are re-read
/// after verify (verify may have rewritten them), the manifest path is
/// passed for the `last_refreshed` stamp — unless the manifest turned out
/// foreign, which is never rewritten (ARCHITECTURE.md manifest.rs).
#[cfg(windows)]
fn run_refresh_pass(
    verify_run: &VerifyRun,
    params: &RefreshParams,
    settings: &OutputSettings,
    on_refresh_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
) -> Result<RefreshRun, SgError> {
    let root = PathBuf::from(&verify_run.root);
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(&root));
    let (header, entries) = sg_core::manifest::read_manifest(&manifest_path)?;
    let deps = sg_core::refresh::RefreshDeps {
        file_ext: &sg_win::WindowsFileExt,
        root,
        manifest_entries: &entries,
        algorithm: header.algorithm,
        manifest_path: if verify_run.foreign {
            None
        } else {
            Some(manifest_path)
        },
    };
    let options = RefreshOptions {
        all: params.all,
        age_months: params.age_months,
        dry_run: params.dry_run,
        parallel: params.parallel,
        buffer_mib: params.buffer_mib,
        order: params.order,
        force: params.force,
        max_writes: params.max_writes,
        pass: params.pass.clone(),
    };
    sg_core::refresh::refresh_targets(&verify_run.result, &deps, options, on_refresh_progress)
}

/// Linux backend: the refresh pass over the sg-linux direct IO (O_DIRECT,
/// futimens metadata restore).
#[cfg(target_os = "linux")]
fn run_refresh_pass(
    verify_run: &VerifyRun,
    params: &RefreshParams,
    settings: &OutputSettings,
    on_refresh_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
) -> Result<RefreshRun, SgError> {
    let root = PathBuf::from(&verify_run.root);
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(&root));
    let (header, entries) = sg_core::manifest::read_manifest(&manifest_path)?;
    let deps = sg_core::refresh::RefreshDeps {
        file_ext: &sg_linux::LinuxFileExt,
        root,
        manifest_entries: &entries,
        algorithm: header.algorithm,
        manifest_path: if verify_run.foreign {
            None
        } else {
            Some(manifest_path)
        },
    };
    let options = RefreshOptions {
        all: params.all,
        age_months: params.age_months,
        dry_run: params.dry_run,
        parallel: params.parallel,
        buffer_mib: params.buffer_mib,
        order: params.order,
        force: params.force,
        max_writes: params.max_writes,
        pass: params.pass.clone(),
    };
    sg_core::refresh::refresh_targets(&verify_run.result, &deps, options, on_refresh_progress)
}

/// Other platforms: no refresh pass.
#[cfg(not(any(windows, target_os = "linux")))]
fn run_refresh_pass(
    _verify_run: &VerifyRun,
    _params: &RefreshParams,
    _settings: &OutputSettings,
    _on_refresh_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
) -> Result<RefreshRun, SgError> {
    Err(SgError::Unimplemented(
        "refresh is not implemented on this platform yet".to_owned(),
    ))
}

/// `--json` output: one envelope on `out`; `result` carries the verify
/// schema plus the `refresh` key (pinned golden test); a fatal error
/// degrades to `result: null`.
fn emit_refresh_json<W: Write>(
    out: &mut W,
    outcome: &RefreshOutcome,
    exit: ExitCode,
) -> std::io::Result<()> {
    match outcome {
        RefreshOutcome::Done { verify, refresh } => {
            let mut warnings = verify.result.warnings.clone();
            if refresh.stopped_by_wear_guard {
                warnings.push(sg_core::SgError::WearGuardLimit.to_string());
            }
            let result = build_refresh_result_json(verify, refresh);
            write_envelope(out, &JsonEnvelope::new("refresh", exit, result, warnings))
        }
        RefreshOutcome::Failed { .. } => write_envelope(
            out,
            &JsonEnvelope::new("refresh", exit, serde_json::Value::Null, Vec::new()),
        ),
    }
}

/// Human output: warnings on `err_out`, then the verify and refresh
/// summaries on `out`; a fatal error goes to `err_out`.
fn emit_refresh_human<W: Write, E: Write>(
    out: &mut W,
    err_out: &mut E,
    outcome: &RefreshOutcome,
) -> std::io::Result<()> {
    match outcome {
        RefreshOutcome::Done { verify, refresh } => {
            for warning in &verify.result.warnings {
                writeln!(err_out, "{warning}")?;
            }
            for line in render_verify_summary(verify).lines() {
                writeln!(out, "{line}")?;
            }
            for line in render_refresh_summary(refresh).lines() {
                writeln!(out, "{line}")?;
            }
        }
        RefreshOutcome::Failed { verify, error } => {
            if let Some(verify) = verify {
                for warning in &verify.result.warnings {
                    writeln!(err_out, "{warning}")?;
                }
                for line in render_verify_summary(verify).lines() {
                    writeln!(out, "{line}")?;
                }
            }
            writeln!(err_out, "{error}")?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// run (step 15): the non-interactive pipeline over one <path>.
// ---------------------------------------------------------------------------

/// Full outcome of a `run` pipeline (every stage completed; `refresh` is
/// present only when phase 2 actually ran).
#[derive(Debug)]
enum RunOutcome {
    Done {
        /// The resolved pass target (root + point file).
        root: PathBuf,
        /// Device the SMART stage resolved for the volume; `None` when the
        /// path has no drive-letter volume or the probe failed.
        device: Option<String>,
        /// SMART report; `None` when the chain degraded (a warning, never a
        /// failure — the wizard semantics: the checks continue). Boxed to
        /// keep the enum small.
        smart: Option<Box<SmartReport>>,
        verify: Box<VerifyRun>,
        verdict: Box<sg_core::Verdict>,
        refresh: Option<Box<RefreshRun>>,
        report_txt: PathBuf,
        report_json: PathBuf,
        /// The hashes sidecar written next to the report (owner decision of
        /// 2026-12-04: the per-file table lives there, not in the report).
        report_hashes: PathBuf,
        /// Every non-fatal note collected along the pipeline (SMART chain,
        /// verify, the refresh-skip notice, the wear-guard stop).
        warnings: Vec<String>,
    },
    /// A fatal error of any stage (bare envelope per the step-14
    /// convention: `result: null`).
    Failed { error: SgError },
}

/// Test seam for the run pipeline's SMART stage: `None` = the real native
/// by-bus selection (production); `Some((report, warnings))` = an injected outcome
/// (unit tests pin the exit mapping deterministically).
type SmartInject = Option<(Result<SmartReport, SgError>, Vec<String>)>;

/// The `run <path> [--refresh] [--yes]` subcommand (UX.md): the
/// non-interactive wizard — probe → smart → verify → verdict → [refresh ONLY
/// with --refresh AND --yes] → report into the current directory (UX.md
/// "Отчёты"). Never asks questions (UX.md §1). Exit codes follow the wizard
/// session rule (mirroring the refresh subcommand): a wear-guard stop — 7 —
/// is the most actionable outcome, then data corruption — 2 — beats a SMART
/// failure — 3; "no action required" — 0.
fn cmd_run(args: &RunArgs, settings: &OutputSettings) -> u8 {
    let report_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    // Progress sinks (UX.md §2/§5): TTY → bars; the verify phase also gets
    // periodic status lines in the non-TTY human mode; `--json` → nothing
    // and stdout stays the single machine stream.
    let stderr_tty = std::io::stderr().is_terminal();
    let verify_slot = ProgressSlot::verify(settings.json, stderr_tty);
    let refresh_slot = ProgressSlot::refresh(settings.json, stderr_tty);
    let verify_cb = |p: VerifyProgress| verify_slot.record_verify(p);
    let refresh_cb = |p: RefreshProgress| refresh_slot.record_refresh(p);
    let on_verify: Option<&(dyn Fn(VerifyProgress) + Sync)> = verify_slot
        .active()
        .then_some(&verify_cb as &(dyn Fn(VerifyProgress) + Sync));
    let on_refresh: Option<&(dyn Fn(RefreshProgress) + Sync)> = refresh_slot
        .active()
        .then_some(&refresh_cb as &(dyn Fn(RefreshProgress) + Sync));

    let (outcome, exit) = perform_run(args, settings, &report_dir, None, on_verify, on_refresh);

    verify_slot.finish();
    refresh_slot.finish();

    if settings.json {
        let mut stdout = std::io::stdout().lock();
        let _ = emit_run_json(&mut stdout, &outcome, exit);
    } else {
        let mut stdout = std::io::stdout().lock();
        let mut stderr = std::io::stderr().lock();
        let _ = emit_run_human(&mut stdout, &mut stderr, &outcome);
    }
    exit.as_u8()
}

/// Exit code of a completed run (the wizard session rule, session_exit in
/// sg-core::wizard): wear-guard stop → 7, corruption → 2, SMART fail → 3,
/// else 0. A degraded SMART chain is a warning, never a run exit code.
fn run_exit(outcome: &RunOutcome) -> ExitCode {
    match outcome {
        RunOutcome::Failed { error } => error.exit_code(),
        RunOutcome::Done {
            smart,
            verify,
            refresh,
            ..
        } => {
            if refresh
                .as_deref()
                .is_some_and(|run| run.stopped_by_wear_guard)
            {
                ExitCode::WearGuardStop
            } else if verify.result.stats.corrupted > 0 {
                ExitCode::CorruptedFound
            } else if smart
                .as_ref()
                .is_some_and(|report| report.passed == Some(false))
            {
                ExitCode::SmartFail
            } else {
                ExitCode::Success
            }
        }
    }
}

/// Runs the full pipeline (probe → smart → verify → verdict → [refresh] →
/// report). `smart_inject` replaces the SMART chain for deterministic tests;
/// progress sinks are the caller's (TTY-only bars).
fn perform_run(
    args: &RunArgs,
    settings: &OutputSettings,
    report_dir: &Path,
    smart_inject: SmartInject,
    on_verify_progress: Option<&(dyn Fn(VerifyProgress) + Sync)>,
    on_refresh_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
) -> (RunOutcome, ExitCode) {
    let target = resolve_pass_path(&args.path);

    // The unfinished-pass refusal mirrors the refresh subcommand: phase 2
    // would be refused anyway, so the run refuses before the verify pass
    // (UX.md §1: subcommands never ask; the reason rides in warnings for
    // agents). `--continue`/`--fresh` carry the explicit choice.
    if args.refresh
        && args.yes
        && args.pass.is_none()
        && sg_core::store_exists(&target.root)
        && refresh_pass_unfinished(&target.root, settings)
    {
        let error = SgError::InvalidArgs(PASS_EXISTS_MSG.to_owned());
        let exit = error.exit_code();
        if settings.json {
            let mut stdout = std::io::stdout().lock();
            let _ = write_envelope(
                &mut stdout,
                &JsonEnvelope::new(
                    "run",
                    exit,
                    serde_json::Value::Null,
                    vec![PASS_EXISTS_MSG.to_owned()],
                ),
            );
        } else {
            let _ = eprint_message(&error.to_string());
        }
        let outcome = RunOutcome::Failed { error };
        return (outcome, exit);
    }

    // Stage 1 (probe + smart): resolve the volume's device and run the same
    // native by-bus selection the `smart` subcommand uses (D6-3). Degradation is a warning —
    // the checks continue (wizard semantics; UX.md "run" mirrors the
    // wizard's phase 1).
    let (smart, device, mut warnings) = match smart_inject {
        Some(injected) => match injected {
            (Ok(report), warnings) => (Some(Box::new(report)), None, warnings),
            (Err(_), warnings) => (None, None, warnings),
        },
        None => {
            let (report, device, warnings) = run_smart_for_path(&args.path);
            (report.map(Box::new), device, warnings)
        }
    };

    // Stage 2 (verify, read-only) — with the run's `--parallel` knob
    // (validated in main(); 4 by default). Instrumental read pass: an
    // unfinished verify pass continues silently (progress is preserved).
    let verify_run = match verify_backend(
        &target,
        settings,
        args.parallel,
        on_verify_progress,
        Some(PassChoice::Auto),
    ) {
        Ok(run) => run,
        Err(error) => {
            let exit = error.exit_code();
            return (RunOutcome::Failed { error }, exit);
        }
    };
    warnings.extend(verify_run.result.warnings.iter().cloned());

    // Stage 3 (verdict): the same manifest facts the wizard feeds into the
    // pure engine (D8: both entries are orchestration over one core).
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(&target.root));
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|delta| delta.as_nanos() as i128)
        .unwrap_or_default();
    let facts = match sg_core::manifest_facts(&manifest_path, &verify_run, now_ns) {
        Ok(facts) => facts,
        Err(error) => {
            let exit = error.exit_code();
            return (RunOutcome::Failed { error }, exit);
        }
    };
    let input = sg_core::VerdictInput {
        smart: smart.as_deref().cloned(),
        verify: Some(verify_run.result.clone()),
        last_refresh_months_ago: facts.last_refresh_months_ago,
        files_in_baseline: facts.files_in_baseline,
        verify_pass: verify_run.pass.clone(),
        refresh_pass: refresh_pass_facts_for_verdict(&target.root, &facts.entries),
        root: Some(target.root.to_string_lossy().into_owned()),
        thresholds: sg_core::VerdictThresholds::default(),
    };
    let verdict = sg_core::evaluate(&input);

    // Stage 4 (refresh — phase 2 only with --refresh AND --yes, and only
    // when the verdict actually recommends it; VERDICT.md rule 1 forbids a
    // refresh on a dying drive, and the wizard never offers one otherwise).
    let mut refresh_run: Option<RefreshRun> = None;
    if args.refresh {
        let manual_command = verdict.recommendation.command.clone().unwrap_or_else(|| {
            format!(
                "ssd-guard refresh {} --age {}m",
                target.root.to_string_lossy(),
                sg_core::VerdictThresholds::default().age_months
            )
        });
        if !args.yes {
            // The wizard decline semantics: nothing is written, the manual
            // command is printed for a later run; the exit follows phase 1.
            warnings.push(format!(
                "refresh skipped: confirmation missing (--yes); manual command: \
                 {manual_command}"
            ));
        } else if verdict.recommendation.action != sg_core::VerdictAction::Refresh {
            warnings.push(format!(
                "refresh skipped: the verdict does not recommend a refresh ({})",
                verdict.rule_id
            ));
        } else {
            match run_refresh_stage(
                &verify_run,
                &facts,
                settings,
                on_refresh_progress,
                args.pass.clone(),
            ) {
                Ok(run) => {
                    if run.stopped_by_wear_guard {
                        warnings.push(SgError::WearGuardLimit.to_string());
                    }
                    refresh_run = Some(run);
                }
                Err(error) => {
                    let exit = error.exit_code();
                    return (RunOutcome::Failed { error }, exit);
                }
            }
        }
    }

    // Stage 5 (report): the current working directory by default — never
    // the archive volume (UX.md "Отчёты").
    let mut data = sg_core::ReportData::new(jiff::Timestamp::now().to_string());
    data.meta.identity = verify_run.identity.clone();
    data.smart = smart.as_ref().map(|report| {
        serde_json::to_value(report).expect("SmartReport serialization is infallible")
    });
    // The report's verify section is the slim report shape (owner decision
    // of 2026-12-04): counters plus the details pointer; the per-file table
    // rides in the hashes sidecar written next to the report.
    data.verify = Some(sg_core::build_report_verify(&verify_run, None));
    data.hashes = sg_core::hash_rows(&verify_run);
    data.refresh = refresh_run
        .as_ref()
        .map(|run| serde_json::to_value(run).expect("RefreshRun serialization is infallible"));
    data.verdict = Some(sg_core::to_json(&verdict));
    data.wear.bytes_written_pass = refresh_run.as_ref().map_or(0, |run| run.wear.bytes_written);
    let volume_hint = verify_run.root.to_string_lossy().into_owned();
    let now = jiff::Timestamp::now().to_zoned_datetime(jiff::tz::TimeZone::UTC);
    let (report_txt, report_json, report_hashes) =
        match sg_core::write_reports(report_dir, &mut data, &volume_hint, now) {
            Ok(paths) => paths,
            Err(error) => {
                let exit = error.exit_code();
                return (RunOutcome::Failed { error }, exit);
            }
        };

    let outcome = RunOutcome::Done {
        root: target.root,
        device,
        smart,
        verify: Box::new(verify_run),
        verdict: Box::new(verdict),
        refresh: refresh_run.map(Box::new),
        report_txt,
        report_json,
        report_hashes,
        warnings,
    };
    let exit = run_exit(&outcome);
    (outcome, exit)
}

/// The refresh stage of `run`: the wizard's phase-2 defaults (REFRESH.md
/// §10: age 6m, parallel 2, buffer 4 MiB, oldest-first, no force), the same
/// pass the refresh subcommand and the wizard use (D8).
#[cfg(windows)]
fn run_refresh_stage(
    verify_run: &VerifyRun,
    facts: &sg_core::ManifestFacts,
    settings: &OutputSettings,
    on_refresh_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
    pass: Option<PassChoice>,
) -> Result<RefreshRun, SgError> {
    let root = verify_run.root.clone();
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(&root));
    let deps = sg_core::RefreshDeps {
        file_ext: &sg_win::WindowsFileExt,
        root,
        manifest_entries: &facts.entries,
        algorithm: facts.algorithm,
        manifest_path: if verify_run.foreign {
            None
        } else {
            Some(manifest_path)
        },
    };
    let options = RefreshOptions {
        all: false,
        age_months: Some(sg_core::VerdictThresholds::default().age_months),
        dry_run: false,
        parallel: sg_core::DEFAULT_PARALLEL,
        buffer_mib: sg_core::DEFAULT_BUFFER_MIB,
        order: RefreshOrder::default(),
        force: false,
        max_writes: None,
        pass,
    };
    sg_core::refresh_targets(&verify_run.result, &deps, options, on_refresh_progress)
}

/// Linux: the run pipeline's refresh stage over the sg-linux direct IO.
#[cfg(target_os = "linux")]
fn run_refresh_stage(
    verify_run: &VerifyRun,
    facts: &sg_core::ManifestFacts,
    settings: &OutputSettings,
    on_refresh_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
    pass: Option<PassChoice>,
) -> Result<RefreshRun, SgError> {
    let root = verify_run.root.clone();
    let manifest_path = settings
        .manifest
        .clone()
        .unwrap_or_else(|| default_manifest_path(&root));
    let deps = sg_core::RefreshDeps {
        file_ext: &sg_linux::LinuxFileExt,
        root,
        manifest_entries: &facts.entries,
        algorithm: facts.algorithm,
        manifest_path: if verify_run.foreign {
            None
        } else {
            Some(manifest_path)
        },
    };
    let options = RefreshOptions {
        all: false,
        age_months: Some(sg_core::VerdictThresholds::default().age_months),
        dry_run: false,
        parallel: sg_core::DEFAULT_PARALLEL,
        buffer_mib: sg_core::DEFAULT_BUFFER_MIB,
        order: RefreshOrder::default(),
        force: false,
        max_writes: None,
        pass,
    };
    sg_core::refresh_targets(&verify_run.result, &deps, options, on_refresh_progress)
}

/// Other platforms: the refresh stage refuses.
#[cfg(not(any(windows, target_os = "linux")))]
fn run_refresh_stage(
    _verify_run: &VerifyRun,
    _facts: &sg_core::ManifestFacts,
    _settings: &OutputSettings,
    _on_refresh_progress: Option<&(dyn Fn(RefreshProgress) + Sync)>,
    _pass: Option<PassChoice>,
) -> Result<RefreshRun, SgError> {
    Err(SgError::Unimplemented(
        "refresh is not implemented on this platform yet".to_owned(),
    ))
}

/// Extracts the drive-letter prefix of a path (`X:\...`), `None` for UNC or
/// relative paths (they have no physical device to ask for SMART).
#[cfg(windows)]
fn volume_letter_of_path(path: &str) -> Option<String> {
    let trimmed = path.trim();
    let mut chars = trimmed.chars();
    let first = chars.next()?;
    let second = chars.next()?;
    if first.is_ascii_alphabetic() && second == ':' {
        Some(format!("{}:", first.to_ascii_uppercase()))
    } else {
        None
    }
}

/// The run pipeline's SMART stage (Windows): resolve the volume letter to a
/// device + bus and run the native by-bus selection (D6-3). Every failure degrades to warnings
/// (the data checks continue — wizard semantics); the resolved device is
/// still reported so agents see what was attempted.
#[cfg(windows)]
fn run_smart_for_path(path: &str) -> (Option<SmartReport>, Option<String>, Vec<String>) {
    let Some(letter) = volume_letter_of_path(path) else {
        return (
            None,
            None,
            vec!["SMART skipped: the path has no drive-letter volume".to_owned()],
        );
    };
    match resolve_smart_input(&letter) {
        Err(error) => (None, None, vec![error.to_string()]),
        Ok((device, bus)) => match smart_report(&device, &smart_sources(bus)) {
            Ok((report, warnings)) => (Some(report), Some(device), warnings),
            Err(failure) => (None, Some(device), failure.warnings),
        },
    }
}

/// Linux: the run pipeline's SMART stage — resolve the volume (a device
/// path or any filesystem path below a mount point) and run the native
/// by-bus selection. Every failure degrades to warnings (the data checks
/// continue — wizard semantics); the resolved device is still reported.
#[cfg(target_os = "linux")]
fn run_smart_for_path(path: &str) -> (Option<SmartReport>, Option<String>, Vec<String>) {
    match resolve_smart_input(path) {
        Err(error) => (None, None, vec![error.to_string()]),
        Ok((device, bus)) => match smart_report(&device, &smart_sources(bus)) {
            Ok((report, warnings)) => (Some(report), Some(device), warnings),
            Err(failure) => (None, Some(device), failure.warnings),
        },
    }
}

/// Other platforms: the SMART stage refuses with a note.
#[cfg(not(any(windows, target_os = "linux")))]
fn run_smart_for_path(
    _path: &str,
    _settings: &OutputSettings,
) -> (Option<SmartReport>, Option<String>, Vec<String>) {
    (
        None,
        None,
        vec!["SMART is not available on this platform yet".to_owned()],
    )
}

/// `--json` output: one envelope on `out`; `result` carries the run schema
/// (pinned golden test): the pipeline stages plus the report paths; a fatal
/// error degrades to `result: null`.
fn emit_run_json<W: Write>(
    out: &mut W,
    outcome: &RunOutcome,
    exit: ExitCode,
) -> std::io::Result<()> {
    let (result, warnings) = match outcome {
        RunOutcome::Done {
            root,
            device,
            smart,
            verify,
            verdict,
            refresh,
            report_txt,
            report_json,
            // The hashes sidecar stays a file-level artifact (owner decision
            // of 2026-12-04): the machine run schema (pinned golden) keeps
            // the report pair only.
            report_hashes: _,
            warnings,
        } => {
            let smart_value = smart.as_ref().map(|report| {
                serde_json::to_value(report).expect("SmartReport serialization is infallible")
            });
            let refresh_value = refresh.as_ref().map(|run| {
                serde_json::to_value(run).expect("RefreshRun serialization is infallible")
            });
            let result = serde_json::json!({
                "root": root.display().to_string(),
                "device": device,
                "smart": smart_value,
                "verify": build_result_json(verify),
                "verdict": sg_core::to_json(verdict),
                "refresh": refresh_value,
                "report": {
                    "txt": report_txt.display().to_string(),
                    "json": report_json.display().to_string(),
                },
            });
            let mut warnings = warnings.clone();
            if refresh
                .as_deref()
                .is_some_and(|run| run.stopped_by_wear_guard)
            {
                warnings.push(SgError::WearGuardLimit.to_string());
            }
            (result, warnings)
        }
        RunOutcome::Failed { .. } => (serde_json::Value::Null, Vec::new()),
    };
    write_envelope(out, &JsonEnvelope::new("run", exit, result, warnings))
}

/// Human output: warnings on `err_out`, then the verify/refresh summaries,
/// the verdict line and the report paths on `out`; a fatal error goes to
/// `err_out`.
fn emit_run_human<W: Write, E: Write>(
    out: &mut W,
    err_out: &mut E,
    outcome: &RunOutcome,
) -> std::io::Result<()> {
    match outcome {
        RunOutcome::Done {
            smart,
            verify,
            verdict,
            refresh,
            report_txt,
            report_hashes,
            warnings,
            ..
        } => {
            for warning in warnings {
                writeln!(err_out, "{warning}")?;
            }
            if let Some(smart) = smart {
                for line in render_summary(smart).lines() {
                    writeln!(out, "{line}")?;
                }
            }
            for line in render_verify_summary(verify).lines() {
                writeln!(out, "{line}")?;
            }
            if let Some(refresh) = refresh {
                for line in render_refresh_summary(refresh).lines() {
                    writeln!(out, "{line}")?;
                }
            }
            writeln!(
                out,
                "Verdict: {} ({})",
                verdict.status.as_str(),
                verdict.rule_id
            )?;
            // The hashes sidecar carries the per-file table (owner decision
            // of 2026-12-04): the report stays readable, the name is shown
            // so the file is findable.
            writeln!(out, "Report: {} (+ .json, hashes)", report_txt.display())?;
            writeln!(out, "Hashes: {}", report_hashes.display())?;
        }
        RunOutcome::Failed { error } => {
            writeln!(err_out, "{error}")?;
        }
    }
    Ok(())
}

/// Parses the `--age` duration ("<n>" or "<n><m|d|y>", months by default)
/// into months. `Err` carries the human message for the exit-1 envelope.
fn parse_age_months(text: &str) -> Result<f64, String> {
    let trimmed = text.trim();
    let split = trimmed
        .find(|c: char| c.is_ascii_alphabetic())
        .unwrap_or(trimmed.len());
    let (number, unit) = trimmed.split_at(split);
    let value: f64 = number
        .trim()
        .parse()
        .map_err(|_| format!("--age: \"{text}\" is not a number (use e.g. 6m, 180d, 1y)"))?;
    if value < 0.0 {
        return Err(format!("--age: \"{text}\" must not be negative"));
    }
    match unit.to_ascii_lowercase().as_str() {
        "" | "m" => Ok(value),
        "d" => Ok(value / 30.436875), // mean Gregorian month in days
        "y" => Ok(value * 12.0),
        other => Err(format!(
            "--age: unknown unit \"{other}\" (use m=months, d=days, y=years)"
        )),
    }
}

/// Reports an error per the output settings: JSON envelope on stdout with
/// `--json`, human-readable line on stderr otherwise.
fn report_error(err: &SgError, command: &str, settings: &OutputSettings) {
    if settings.json {
        let envelope = JsonEnvelope::new(
            command,
            err.exit_code(),
            serde_json::Value::Null,
            Vec::new(),
        );
        let _ = print_envelope(&envelope);
    } else {
        let _ = eprint_message(&err.to_string());
    }
}

/// Handles clap parse failures.
///
/// clap exits with code 2 by default, but the machine contract reserves 2 for
/// "corrupted files found": any argument error must exit with code 1 instead.
/// `--help`/`--version` are not errors and still exit with 0. When `--json`
/// is recognizable in the arguments, the error is reported as a JSON envelope.
fn handle_parse_error(err: clap::error::Error, args: &[OsString]) -> ! {
    if matches!(
        err.kind(),
        clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
    ) {
        let _ = err.print(); // help/version go to stdout
        std::process::exit(0);
    }

    let command = guess_command(args);
    if json_requested(args) {
        let envelope = JsonEnvelope::new(
            command,
            ExitCode::ExecutionError,
            serde_json::Value::Null,
            vec![],
        );
        let _ = print_envelope(&envelope);
    } else {
        let _ = err.print(); // clap's diagnostic text on stderr
    }
    std::process::exit(i32::from(ExitCode::ExecutionError.as_u8()));
}

/// True if `--json` appears verbatim among the arguments.
fn json_requested(args: &[OsString]) -> bool {
    args.iter().any(|a| a == OsStr::new("--json"))
}

/// Best-effort subcommand name for parse-error envelopes: the first known
/// subcommand token in the arguments, or `"unknown"`.
fn guess_command(args: &[OsString]) -> &'static str {
    args.iter()
        .filter_map(|a| a.to_str())
        .find_map(|a| SUBCOMMAND_NAMES.iter().copied().find(|name| *name == a))
        .unwrap_or("unknown")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    fn empty_refresh_args() -> RefreshArgs {
        RefreshArgs {
            path: String::new(),
            all: false,
            age: None,
            dry_run: false,
            continue_run: false,
            fresh: false,
            max_writes: None,
            parallel: None,
            buffer_mib: None,
            order: None,
            force: false,
            out: None,
        }
    }

    /// Progress-hook units (owner decision of 2026-12-04): the non-TTY
    /// human mode gets periodic status lines on stderr; `--json` and TTY
    /// runs get none (the bar draws on a TTY, the machine stream stays
    /// deterministic — TESTING.md §3).
    mod progress {
        use super::*;

        fn fixture_progress() -> VerifyProgress {
            VerifyProgress {
                phase: VerifyPhase::Hash,
                files_done: 12_345,
                files_total: 814_677,
                bytes_read: 45_200_000_000,
                bytes_total: 156_300_000_000,
                elapsed_secs: 110.0,
                throughput_bps: 410_000_000.0,
            }
        }

        fn fixture_scan_progress(files_done: u64) -> VerifyProgress {
            VerifyProgress {
                phase: VerifyPhase::Scan,
                files_done,
                files_total: 0,
                bytes_read: 0,
                bytes_total: 0,
                elapsed_secs: 3.5,
                throughput_bps: 0.0,
            }
        }

        #[test]
        fn status_line_matches_the_live_log_shape() {
            let line = verify_status_line(&fixture_progress());
            assert!(line.starts_with("verify: 12345/814677 files"), "{line}");
            // The «данных:» label names the basis of the pair (owner
            // finding of 2026-12-04: honest sizes vs «занято на томе»).
            assert!(line.contains("данных: 45.2/156.3 GB"), "{line}");
            assert!(line.contains("410 MB/s"), "{line}");
            // remaining 111.1 GB / 410 MB/s ≈ 271 s → 4 min.
            assert!(line.contains("ETA 4 min"), "{line}");
        }

        /// The scan phase announces itself in the background log with the
        /// live found counter (owner finding of 2026-12-04: minutes of
        /// silence before the first hash line).
        #[test]
        fn scan_phase_logs_a_scanning_line() {
            let p = fixture_scan_progress(572_541);
            assert_eq!(verify_scan_status_line(&p), "verify: scanning 572541 files");
            // The full verify line never appears for a scan event (no
            // totals/rate to show).
            assert!(!verify_scan_status_line(&p).contains("ETA"));
        }

        /// PeriodicStatus writes the scan line in the same throttled cadence
        /// as the hash lines.
        #[test]
        fn periodic_status_logs_scan_phase_lines() {
            let mut status = PeriodicStatus::new(Vec::new());
            status.tick(&fixture_scan_progress(123));
            let out = String::from_utf8(std::mem::take(&mut status.out)).expect("utf8");
            assert_eq!(out, "verify: scanning 123 files\n");
            // Throttled: the immediate second scan tick stays silent.
            status.tick(&fixture_scan_progress(456));
            let out = String::from_utf8(std::mem::take(&mut status.out)).expect("utf8");
            assert!(out.is_empty(), "{out}");
            // After a full interval the live counter is logged again.
            status.last = Some(Instant::now() - STATUS_INTERVAL);
            status.tick(&fixture_scan_progress(789));
            let out = String::from_utf8(std::mem::take(&mut status.out)).expect("utf8");
            assert_eq!(out, "verify: scanning 789 files\n");
        }

        /// The TTY bar is NOT created by a scan event (totals are unknown);
        /// it appears lazily from the first hash event as before.
        #[test]
        fn bar_slot_ignores_scan_events() {
            let slot = ProgressSlot::verify(false, true);
            slot.record_verify(fixture_scan_progress(7));
            match &slot {
                ProgressSlot::Bar(guard) => {
                    assert!(
                        guard.lock().expect("slot").is_none(),
                        "scan event must not create the bar"
                    );
                }
                _ => panic!("expected Bar slot"),
            }
            slot.record_verify(fixture_progress());
            match &slot {
                ProgressSlot::Bar(guard) => {
                    assert!(
                        guard.lock().expect("slot").is_some(),
                        "hash event creates the bar"
                    );
                }
                _ => panic!("expected Bar slot"),
            }
        }

        #[test]
        fn status_line_units_and_eta_scale_down() {
            let p = VerifyProgress {
                phase: VerifyPhase::Hash,
                files_done: 1,
                files_total: 4,
                bytes_read: 500_000,
                bytes_total: 1_000_000,
                elapsed_secs: 100.0,
                throughput_bps: 5_000.0,
            };
            let line = verify_status_line(&p);
            assert!(line.contains("verify: 1/4 files"), "{line}");
            assert!(line.contains("0.5/1.0 MB"), "{line}");
            assert!(line.contains("5 kB/s"), "{line}");
            assert!(line.contains("ETA 1 min"), "{line}");
        }

        #[test]
        fn eta_formats_hours_and_unknown_rate() {
            let p = VerifyProgress {
                phase: VerifyPhase::Hash,
                files_done: 0,
                files_total: 100,
                bytes_read: 0,
                bytes_total: 7_200_000_000,
                elapsed_secs: 0.0,
                throughput_bps: 1_000_000.0,
            };
            // 7.2 GB at 1 MB/s = 7200 s = exactly 2 h.
            assert_eq!(format_eta_compact(&p), "ETA 2 h 0 min");
            let mut no_rate = p;
            no_rate.throughput_bps = 0.0;
            assert_eq!(format_eta_compact(&no_rate), "ETA ?");
            // Sub-resolution rates (below the "0 kB/s" display bound) count
            // as not-yet-measured too — the live first-line degenerate case.
            no_rate.throughput_bps = 17.7;
            assert_eq!(format_eta_compact(&no_rate), "ETA ?");
        }

        #[test]
        fn status_line_hides_eta_before_a_usable_sample() {
            // The first status line of the owner's live log: one tiny file
            // over a slow start — the average rate sits far below the
            // "0 kB/s" display resolution, and extrapolating it printed
            // "ETA 2359278 h 12 min".
            let mut p = VerifyProgress {
                phase: VerifyPhase::Hash,
                files_done: 1,
                files_total: 572_541,
                bytes_read: 177,
                bytes_total: 150_600_000_000,
                elapsed_secs: 10.0,
                throughput_bps: 17.7,
            };
            let line = verify_status_line(&p);
            assert!(line.contains("0 kB/s"), "{line}");
            assert!(!has_numbered_eta(&line), "{line}");
            assert!(line.ends_with("ETA ?"), "{line}");
            // After a usable measurement the numeric ETA returns.
            p.throughput_bps = 410_000_000.0;
            let line = verify_status_line(&p);
            // 150.6 GB at 410 MB/s ≈ 367 s → 6 min.
            assert!(line.contains("ETA 6 min"), "{line}");
            assert!(has_numbered_eta(&line), "{line}");
        }

        /// True when some ETA field on the line carries a number
        /// ("ETA 4 min") instead of the not-yet-measured placeholder
        /// "ETA ?" — the "ETA <number>" the degenerate first line showed.
        fn has_numbered_eta(line: &str) -> bool {
            line.match_indices("ETA ")
                .any(|(i, _)| line[i + 4..].starts_with(|c: char| c.is_ascii_digit()))
        }

        #[test]
        fn sink_selection_matches_the_output_modes() {
            // `--json` is silent regardless of the TTY state (the machine
            // stream stays deterministic — TESTING.md §3): 0 status lines.
            assert!(matches!(
                ProgressSlot::verify(true, true),
                ProgressSlot::Off
            ));
            assert!(matches!(
                ProgressSlot::verify(true, false),
                ProgressSlot::Off
            ));
            // TTY → the bar (no status lines).
            assert!(matches!(
                ProgressSlot::verify(false, true),
                ProgressSlot::Bar(_)
            ));
            // Non-TTY human → periodic status lines.
            assert!(matches!(
                ProgressSlot::verify(false, false),
                ProgressSlot::Lines(_)
            ));
            // The refresh phase keeps its old behavior (bar only, no lines).
            assert!(matches!(
                ProgressSlot::refresh(false, true),
                ProgressSlot::Bar(_)
            ));
            assert!(matches!(
                ProgressSlot::refresh(false, false),
                ProgressSlot::Off
            ));
        }

        #[test]
        fn off_sink_is_inactive_and_silent() {
            let slot = ProgressSlot::verify(true, true);
            assert!(!slot.active());
            slot.record_verify(fixture_progress());
            slot.finish(); // no panic, nothing drawn
        }

        #[test]
        fn periodic_status_counts_lines_in_a_fake_writer() {
            let p = fixture_progress();
            let mut status = PeriodicStatus::new(Vec::new());
            // The very first tick prints immediately (the log starts alive).
            status.tick(&p);
            assert_eq!(line_count(&status.out), 1, "first tick prints at once");
            // Within the interval the output is throttled (no spam).
            status.tick(&p);
            assert_eq!(line_count(&status.out), 1, "throttled within the interval");
            // Force the interval to elapse → the next tick prints again.
            status.last = Some(Instant::now() - STATUS_INTERVAL);
            status.tick(&p);
            assert_eq!(
                line_count(&status.out),
                2,
                "prints again after the interval"
            );
            let text = String::from_utf8(status.out).unwrap();
            assert!(text.contains("verify: 12345/814677 files"), "{text}");
        }

        /// Emitted lines of the fake writer (one `writeln!` per print).
        fn line_count(out: &[u8]) -> usize {
            out.iter().filter(|&&b| b == b'\n').count()
        }
    }

    #[test]
    fn json_requested_detects_verbatim_flag() {
        let args: Vec<OsString> = ["disks", "--json"].iter().map(OsString::from).collect();
        assert!(json_requested(&args));
        let args: Vec<OsString> = ["disks"].iter().map(OsString::from).collect();
        assert!(!json_requested(&args));
    }

    #[test]
    fn guess_command_finds_known_subcommand() {
        let args: Vec<OsString> = ["--json", "verify", "--bogus"]
            .iter()
            .map(OsString::from)
            .collect();
        assert_eq!(guess_command(&args), "verify");
    }

    #[test]
    fn guess_command_unknown_token() {
        let args: Vec<OsString> = ["nonexistent"].iter().map(OsString::from).collect();
        assert_eq!(guess_command(&args), "unknown");
    }

    /// The derived clap Command must pass its own debug assertions: a
    /// `conflicts_with` naming a nonexistent argument id (e.g. the flag
    /// string "continue" instead of the field id "continue_run") panics at
    /// command build time in debug builds — every subcommand dies before
    /// doing anything (found by the 2026-12-06 live smoke).
    #[test]
    fn clap_command_builds_with_debug_assertions() {
        let mut command = Cli::command();
        command.build();
        command.debug_assert();
    }

    #[test]
    fn subcommand_names_cover_full_surface() {
        let stub_names: [&str; 8] = [
            Command::Wizard.name(),
            Command::Disks.name(),
            Command::Smart {
                path: String::new(),
            }
            .name(),
            Command::Verify {
                path: String::new(),
                out: None,
                parallel: None,
                continue_run: false,
                fresh: false,
            }
            .name(),
            Command::Refresh(empty_refresh_args()).name(),
            Command::RawRead {
                device: String::new(),
            }
            .name(),
            Command::Selftest {
                device: String::new(),
                level: None,
            }
            .name(),
            Command::Run {
                path: String::new(),
                refresh: false,
                yes: false,
                parallel: None,
                continue_run: false,
                fresh: false,
            }
            .name(),
        ];
        assert_eq!(stub_names, SUBCOMMAND_NAMES);
    }

    /// Smoke fixtures for the `disks` command plumbing (pure emit functions,
    /// no real device access).
    mod disks {
        use super::*;

        fn fixture_device() -> DeviceInfo {
            DeviceInfo {
                id: sg_core::DeviceId::new(r"\\.\PhysicalDrive0"),
                kind: sg_core::MediaKind::Ssd,
                bus: sg_core::BusKind::Sata,
                size_bytes: Some(2_000_398_934_016),
                letters: vec!["E:".to_owned()],
                label: Some("ARCHIVE".to_owned()),
            }
        }

        #[test]
        fn json_empty_list_is_success_envelope() {
            // An empty device list is not an error: ok:true, empty disks.
            let outcome: DisksOutcome = Ok((Vec::new(), Vec::new()));
            let mut sink = Vec::new();
            emit_disks_json(&mut sink, &outcome, ExitCode::Success).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                "{\"schema\":1,\"command\":\"disks\",\"ok\":true,\"result\":{\"disks\":[]},\"warnings\":[]}\n"
            );
        }

        #[test]
        fn json_carries_devices_and_warnings() {
            let outcome: DisksOutcome = Ok((
                vec![fixture_device()],
                vec!["E:: label query failed".to_owned()],
            ));
            let mut sink = Vec::new();
            emit_disks_json(&mut sink, &outcome, ExitCode::Success).unwrap();
            let text = String::from_utf8(sink).unwrap();
            assert!(text.contains("\"ok\":true"));
            assert!(text.contains(r"\\\\.\\PhysicalDrive0"));
            assert!(text.contains("\"letters\":[\"E:\"]"));
            assert!(text.contains("\"label\":\"ARCHIVE\""));
            assert!(text.contains("\"warnings\":[\"E:: label query failed\"]"));
        }

        #[test]
        fn json_error_is_ok_false_with_null_result() {
            let outcome: DisksOutcome = Err(SgError::Other("enumeration failed".to_owned()));
            let mut sink = Vec::new();
            emit_disks_json(&mut sink, &outcome, ExitCode::ExecutionError).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                "{\"schema\":1,\"command\":\"disks\",\"ok\":false,\"result\":null,\"warnings\":[]}\n"
            );
        }

        #[test]
        fn exit_code_maps_outcome() {
            let ok: DisksOutcome = Ok((Vec::new(), Vec::new()));
            assert_eq!(disks_exit_code(&ok), ExitCode::Success);
            let failed: DisksOutcome = Err(SgError::Other("boom".to_owned()));
            assert_eq!(disks_exit_code(&failed), ExitCode::ExecutionError);
        }

        #[test]
        fn human_writes_warnings_to_stderr_and_table_to_stdout() {
            let outcome: DisksOutcome =
                Ok((vec![fixture_device()], vec!["one drive skipped".to_owned()]));
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_disks_human(&mut out, &mut err_out, &outcome).unwrap();
            assert_eq!(String::from_utf8(err_out).unwrap(), "one drive skipped\n");
            let table = String::from_utf8(out).unwrap();
            assert!(table.contains("ID"));
            assert!(table.contains(r"\\.\PhysicalDrive0"));
            assert!(table.contains("E:"));
            assert!(table.contains("ARCHIVE"));
        }

        #[test]
        fn human_error_goes_to_stderr_only() {
            let outcome: DisksOutcome = Err(SgError::Other("no devices".to_owned()));
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_disks_human(&mut out, &mut err_out, &outcome).unwrap();
            assert_eq!(String::from_utf8(err_out).unwrap(), "no devices\n");
            assert!(out.is_empty());
        }
    }

    /// Fixtures for the `smart` command plumbing (pure emit functions, no
    /// real device involved).
    mod smart {
        use super::*;

        fn degraded_outcome() -> SmartOutcome {
            SmartOutcome {
                report: Err(SgError::SmartUnavailable),
                warnings: vec!["no native SAT/ATA SMART provider is attached".to_owned()],
            }
        }

        fn failing_report_outcome() -> SmartOutcome {
            SmartOutcome {
                report: Ok(SmartReport {
                    device: r"\\.\PhysicalDrive1".to_owned(),
                    passed: Some(false),
                    model: None,
                    serial: None,
                    temperature_c: None,
                    power_on_hours: None,
                    media_errors: None,
                    reallocated: None,
                    udma_crc_errors: None,
                    available_spare_pct: None,
                    capacity_bytes: None,
                }),
                warnings: Vec::new(),
            }
        }

        #[test]
        fn exit_codes_follow_ux_table() {
            let ok = SmartOutcome {
                report: Ok(SmartReport {
                    device: "dev".to_owned(),
                    passed: Some(true),
                    model: None,
                    serial: None,
                    temperature_c: None,
                    power_on_hours: None,
                    media_errors: None,
                    reallocated: None,
                    udma_crc_errors: None,
                    available_spare_pct: None,
                    capacity_bytes: None,
                }),
                warnings: Vec::new(),
            };
            assert_eq!(smart_exit(&ok), ExitCode::Success);
            assert_eq!(smart_exit(&failing_report_outcome()), ExitCode::SmartFail);
            // No native reader: degraded success with exit 5.
            assert_eq!(smart_exit(&degraded_outcome()), ExitCode::SmartUnavailable);
            let other = SmartOutcome {
                report: Err(SgError::Other("bad path".to_owned())),
                warnings: Vec::new(),
            };
            assert_eq!(smart_exit(&other), ExitCode::ExecutionError);
        }

        #[test]
        fn json_degraded_is_ok_false_with_null_result_and_reason() {
            let mut sink = Vec::new();
            emit_smart_json(&mut sink, &degraded_outcome(), ExitCode::SmartUnavailable).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                "{\"schema\":1,\"command\":\"smart\",\"ok\":false,\"result\":null,\
                 \"warnings\":[\"no native SAT/ATA SMART provider is attached\"]}\n"
            );
        }

        #[test]
        fn json_failed_report_is_ok_false_with_result() {
            let mut sink = Vec::new();
            emit_smart_json(&mut sink, &failing_report_outcome(), ExitCode::SmartFail).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                "{\"schema\":1,\"command\":\"smart\",\"ok\":false,\"result\":{\
                 \"available_spare_pct\":null,\"capacity_bytes\":null,\
                 \"device\":\"\\\\\\\\.\\\\PhysicalDrive1\",\"media_errors\":null,\
                 \"model\":null,\"passed\":false,\"power_on_hours\":null,\
                 \"reallocated\":null,\"serial\":null,\"temperature_c\":null,\
                 \"udma_crc_errors\":null},\"warnings\":[]}\n"
            );
        }

        #[test]
        fn human_writes_summary_and_warnings() {
            let outcome = SmartOutcome {
                report: Ok(SmartReport {
                    device: r"\\.\PhysicalDrive0".to_owned(),
                    passed: Some(true),
                    model: Some("Test SSD".to_owned()),
                    serial: Some("SER123".to_owned()),
                    temperature_c: Some(34),
                    power_on_hours: Some(100),
                    media_errors: None,
                    reallocated: Some(0),
                    udma_crc_errors: Some(0),
                    available_spare_pct: None,
                    capacity_bytes: Some(512_110_190_592),
                }),
                warnings: vec!["one note".to_owned()],
            };
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_smart_human(&mut out, &mut err_out, &outcome).unwrap();
            assert_eq!(String::from_utf8(err_out).unwrap(), "one note\n");
            let summary = String::from_utf8(out).unwrap();
            assert!(summary.contains(r"Device: \\.\PhysicalDrive0"));
            assert!(summary.contains("Model: Test SSD (S/N SER123)"));
            assert!(summary.contains("Health: PASSED"));
            // Missing NVMe fields are not printed.
            assert!(!summary.contains("Media errors"));
        }

        #[test]
        fn human_degraded_goes_to_stderr_only() {
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_smart_human(&mut out, &mut err_out, &degraded_outcome()).unwrap();
            assert!(out.is_empty());
            let stderr = String::from_utf8(err_out).unwrap();
            assert!(stderr.contains("no native SAT/ATA SMART provider is attached"));
            assert!(stderr.contains("SMART is not available"));
        }

        /// A selection failure wraps into the degraded outcome: the collected
        /// reasons ride unchanged and the error keeps its exit mapping.
        #[test]
        fn chain_failure_maps_to_degraded_outcome() {
            let failure = SmartChainFailure {
                error: SgError::SmartUnavailable,
                warnings: vec!["native NVMe query failed: x".to_owned()],
            };
            let outcome = degraded_smart_outcome(failure);
            assert!(matches!(outcome.report, Err(SgError::SmartUnavailable)));
            assert_eq!(
                outcome.warnings,
                vec!["native NVMe query failed: x".to_owned()]
            );
            assert_eq!(smart_exit(&outcome), ExitCode::SmartUnavailable);

            // Non-degradation errors (e.g. elevation) keep their own mapping.
            let outcome = degraded_smart_outcome(SmartChainFailure {
                error: SgError::ElevationRequired,
                warnings: Vec::new(),
            });
            assert_eq!(smart_exit(&outcome), ExitCode::ElevationRequired);
            assert!(outcome.warnings.is_empty());
        }

        /// Live check (TESTING.md §4-style, run with `-- --ignored`): on the
        /// development machine the system volume sits on NVMe
        /// (PhysicalDrive0), so `smart C:\` must answer natively — a real
        /// report with wear/temperature/POH, exit 0.
        /// Windows-only (native storage IOCTLs; a drive-letter volume).
        #[cfg(windows)]
        #[test]
        #[ignore = "live: read-only native NVMe query on the system drive"]
        fn smart_system_volume_answers_natively() {
            let outcome = run_smart("C:\\");
            let report = outcome
                .report
                .expect("native NVMe report on the system volume");
            assert_eq!(exit_code_for_report(&report), ExitCode::Success);
            assert_eq!(report.passed, Some(true));
            assert!(report.temperature_c.is_some());
            assert!(report.power_on_hours.is_some());
            assert!(
                outcome.warnings.iter().any(|w| w.contains("native NVMe")),
                "the winning source must be tagged: {:?}",
                outcome.warnings
            );
        }
    }

    /// Fixtures for the `raw-read` command plumbing (pure emit functions, no
    /// real device access; the sg-core run is tested in sg-core raw.rs).
    mod raw_read {
        use super::*;
        use std::time::Duration;

        pub(super) fn fixture_run(smart_failed: bool) -> RawReadRun {
            let read = {
                let mut stats = sg_core::traits::ReadStats::new(10_000, Duration::from_secs(2));
                stats.read_errors = 1;
                stats
            };
            let (passed, warnings) = if smart_failed {
                (Some(false), vec!["media errors grew: 1 → 4".to_owned()])
            } else {
                (Some(true), Vec::new())
            };
            let smart = sg_core::smart::SmartReport {
                device: r"\\.\PhysicalDrive1".to_owned(),
                passed,
                model: None,
                serial: None,
                temperature_c: None,
                power_on_hours: None,
                media_errors: Some(4),
                reallocated: None,
                udma_crc_errors: None,
                available_spare_pct: None,
                capacity_bytes: None,
            };
            RawReadRun {
                result: sg_core::raw::RawReadResult {
                    device: r"\\.\PhysicalDrive1".to_owned(),
                    read,
                    smart_before: None,
                    smart_after: Some(smart.clone()),
                    media_errors_before: Some(1),
                    media_errors_after: Some(4),
                },
                warnings: warnings.clone(),
                exit: if smart_failed {
                    ExitCode::SmartFail
                } else {
                    ExitCode::Success
                },
            }
        }

        /// Golden envelope: the full `raw-read --json` machine contract (key
        /// order follows serde_json's sorted-map convention).
        #[test]
        fn json_envelope_golden() {
            let run = fixture_run(false);
            let mut sink = Vec::new();
            emit_raw_read_json(&mut sink, &Ok(run), ExitCode::Success).unwrap();
            let expected = concat!(
                r#"{"schema":1,"command":"raw-read","ok":true,"result":"#,
                r#"{"device":"\\\\.\\PhysicalDrive1","media_errors_after":4,"#,
                r#""media_errors_before":1,"read":{"bytes_read":10000,"duration_s":2.0,"#,
                r#""read_errors":1,"throughput_mbps":0.005},"#,
                r#""smart_after":{"available_spare_pct":null,"capacity_bytes":null,"#,
                r#""device":"\\\\.\\PhysicalDrive1","media_errors":4,"model":null,"#,
                r#""passed":true,"power_on_hours":null,"reallocated":null,"serial":null,"#,
                r#""temperature_c":null,"udma_crc_errors":null},"#,
                r#""smart_before":null},"warnings":[]}"#,
                "\n"
            );
            assert_eq!(String::from_utf8(sink).unwrap(), expected);
        }

        #[test]
        fn json_smart_fail_keeps_the_result_but_is_ok_false() {
            let run = fixture_run(true);
            let mut sink = Vec::new();
            emit_raw_read_json(&mut sink, &Ok(run), ExitCode::SmartFail).unwrap();
            let text = String::from_utf8(sink).unwrap();
            assert!(text.contains("\"ok\":false"));
            assert!(text.contains("\"passed\":false"));
            assert!(text.contains("\"warnings\":[\"media errors grew: 1 → 4\"]"));
        }

        #[test]
        fn json_fatal_error_is_null_result() {
            let outcome: Result<RawReadRun, SgError> = Err(SgError::ElevationRequired);
            let mut sink = Vec::new();
            emit_raw_read_json(&mut sink, &outcome, ExitCode::ElevationRequired).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                "{\"schema\":1,\"command\":\"raw-read\",\"ok\":false,\"result\":null,\"warnings\":[]}\n"
            );
        }

        /// Exit mapping across the whole outcome surface (Готово-когда: 0/3/4
        /// and other IO → 1; the elevation case comes through the sg-core
        /// mock in raw.rs — here the mapping of the error itself).
        #[test]
        fn exit_codes_follow_the_ux_table() {
            assert_eq!(fixture_run(false).exit, ExitCode::Success);
            assert_eq!(fixture_run(true).exit, ExitCode::SmartFail);
            assert_eq!(fixture_run(true).exit.as_u8(), 3);
            assert_eq!(
                SgError::ElevationRequired.exit_code().as_u8(),
                4,
                "access denied on open → exit 4"
            );
            assert_eq!(
                SgError::Other("io boom".to_owned()).exit_code().as_u8(),
                1,
                "other IO failure → exit 1"
            );
        }

        #[test]
        fn human_output_carries_pass_and_smart_summaries() {
            let run = fixture_run(true);
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_raw_read_human(&mut out, &mut err_out, &Ok(run)).unwrap();
            assert_eq!(
                String::from_utf8(err_out).unwrap(),
                "media errors grew: 1 → 4\n"
            );
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains(r"Device: \\.\PhysicalDrive1"));
            assert!(text.contains("Read: 10 KB in 2.0 s (0.0 MB/s)"));
            assert!(text.contains("Read errors: 1"));
            assert!(text.contains("Health: FAILED"));
        }

        #[test]
        fn human_error_goes_to_stderr_only() {
            let outcome: Result<RawReadRun, SgError> = Err(SgError::ElevationRequired);
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_raw_read_human(&mut out, &mut err_out, &outcome).unwrap();
            assert!(out.is_empty());
            assert!(String::from_utf8(err_out).unwrap().contains("elevation"));
        }

        #[test]
        fn device_input_accepts_raw_paths_only() {
            assert_eq!(
                parse_raw_device_input(r"\\.\PhysicalDrive3").unwrap(),
                r"\\.\PhysicalDrive3"
            );
            assert_eq!(parse_raw_device_input("/dev/sda").unwrap(), "/dev/sda");
            // A volume letter is invalid for raw-read (UX.md argument shape).
            let error = parse_raw_device_input("E:\\").unwrap_err();
            assert!(matches!(error, SgError::InvalidArgs(_)));
            assert_eq!(error.exit_code(), ExitCode::ExecutionError);
            assert!(parse_raw_device_input("not a path").is_err());
        }
    }

    /// Fixtures for the `selftest` command plumbing (pure emit functions —
    /// a real run needs hardware; the outcome JSON itself is pinned by the
    /// golden tests in sg-core selftest.rs). A live degradation envelope is
    /// byte-compared against tests/golden/selftest.json; present-outcome
    /// envelopes are pinned inline below.
    mod selftest {
        use super::*;

        fn completed_outcome() -> SelftestOutcome {
            SelftestOutcome {
                device: r"\\.\PhysicalDrive1".to_owned(),
                level: SelftestLevel::Short,
                status: sg_core::selftest::SelftestStatus::Completed,
                power_on_hours: Some(5399),
                first_error_lba: None,
                failure_detail: None,
                elapsed_secs: 120.5,
            }
        }

        fn unconfirmed_outcome() -> SelftestOutcome {
            SelftestOutcome {
                status: sg_core::selftest::SelftestStatus::Unconfirmed,
                elapsed_secs: 600.0,
                power_on_hours: None,
                ..completed_outcome()
            }
        }

        /// The NVMe degradation envelope (the realistic fatal path on the
        /// dev machine): exit 5, bare result, the canonical backlog hint.
        pub(super) fn nvme_degraded_envelope_bytes() -> Vec<u8> {
            let mut sink = Vec::new();
            write_envelope(
                &mut sink,
                &JsonEnvelope::new(
                    "selftest",
                    ExitCode::SmartUnavailable,
                    serde_json::Value::Null,
                    vec![SELFTEST_NOT_IMPLEMENTED_WARNING.to_owned()],
                ),
            )
            .unwrap();
            sink
        }

        /// Golden envelope: the NVMe degradation machine contract (result
        /// null, the canonical backlog hint as the only warning).
        #[test]
        fn json_envelope_golden_nvme_degraded() {
            assert_eq!(
                String::from_utf8(nvme_degraded_envelope_bytes()).unwrap(),
                concat!(
                    r#"{"schema":1,"command":"selftest","ok":false,"result":null,"#,
                    r#""warnings":["native self-test is not implemented for NVMe devices yet (backlog)"]}"#,
                    "\n"
                )
            );
        }

        /// Inline golden: a present outcome (completed → exit 0, ok:true) —
        /// the exact key set of the selftest result schema.
        #[test]
        fn json_envelope_golden_completed() {
            let attempt = SelftestAttempt {
                outcome: Ok(completed_outcome()),
                warnings: vec!["passthrough: SPTD+RW+CDB12".to_owned()],
            };
            let mut sink = Vec::new();
            emit_selftest_json(&mut sink, &attempt, ExitCode::Success).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                concat!(
                    r#"{"schema":1,"command":"selftest","ok":true,"result":{"device":"\\\\.\\PhysicalDrive1","elapsed_secs":120.5,"failure_detail":null,"first_error_lba":null,"level":"short","power_on_hours":5399,"status":"completed"},"#,
                    r#""warnings":["passthrough: SPTD+RW+CDB12"]}"#,
                    "\n"
                )
            );
        }

        /// Inline golden: unconfirmed keeps the result present (exit 5,
        /// ok:false) with the check-later hint in warnings.
        #[test]
        fn json_envelope_golden_unconfirmed() {
            let attempt = SelftestAttempt {
                outcome: Ok(unconfirmed_outcome()),
                warnings: vec![
                    "the self-test did not finish within 600 s; the test may still be running \
                     on the drive — check the self-test log later with a repeated selftest call"
                        .to_owned(),
                ],
            };
            let mut sink = Vec::new();
            emit_selftest_json(&mut sink, &attempt, ExitCode::SmartUnavailable).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                concat!(
                    r#"{"schema":1,"command":"selftest","ok":false,"result":{"device":"\\\\.\\PhysicalDrive1","elapsed_secs":600.0,"failure_detail":null,"first_error_lba":null,"level":"short","power_on_hours":null,"status":"unconfirmed"},"#,
                    r#""warnings":["the self-test did not finish within 600 s; the test may still be running on the drive — check the self-test log later with a repeated selftest call"]}"#,
                    "\n"
                )
            );
        }

        /// Exit mapping across the outcome surface (0/3/1/5 by the outcome
        /// rule, fatal errors by the error's own rule).
        #[test]
        fn exit_codes_follow_the_plan_table() {
            let outcome = |status| SelftestOutcome {
                status,
                ..completed_outcome()
            };
            assert_eq!(
                exit_code_for_outcome(&outcome(sg_core::selftest::SelftestStatus::Completed)),
                ExitCode::Success
            );
            assert_eq!(
                exit_code_for_outcome(&outcome(sg_core::selftest::SelftestStatus::Failed)).as_u8(),
                3
            );
            assert_eq!(
                exit_code_for_outcome(&outcome(sg_core::selftest::SelftestStatus::Aborted)).as_u8(),
                1
            );
            assert_eq!(
                exit_code_for_outcome(&outcome(sg_core::selftest::SelftestStatus::Unconfirmed))
                    .as_u8(),
                5
            );
            // Fatal paths: already-in-progress → 1, elevation → 4, degraded
            // transport / NVMe / platform → 5.
            assert_eq!(
                SgError::Other("already in progress".to_owned())
                    .exit_code()
                    .as_u8(),
                1
            );
            assert_eq!(SgError::ElevationRequired.exit_code().as_u8(), 4);
            assert_eq!(SgError::SmartUnavailable.exit_code().as_u8(), 5);
        }

        /// Human output: the outcome summary on stdout, warnings and fatal
        /// errors on stderr.
        #[test]
        fn human_output_splits_streams() {
            let ok = SelftestAttempt {
                outcome: Ok(completed_outcome()),
                warnings: Vec::new(),
            };
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_selftest_human(&mut out, &mut err_out, &ok).unwrap();
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains(r"Device: \\.\PhysicalDrive1"));
            assert!(text.contains("Self-test (short): COMPLETED (no errors)"));
            assert!(err_out.is_empty());

            let fatal = SelftestAttempt {
                outcome: Err(SgError::SmartUnavailable),
                warnings: vec![SELFTEST_NOT_IMPLEMENTED_WARNING.to_owned()],
            };
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_selftest_human(&mut out, &mut err_out, &fatal).unwrap();
            assert!(out.is_empty());
            let err_text = String::from_utf8(err_out).unwrap();
            assert!(err_text.contains("NVMe devices yet (backlog)"));
            assert!(err_text.contains("degraded mode"));
        }
    }

    /// Fixtures for the `verify` command plumbing (pure emit functions, no
    /// real device or filesystem access).
    mod verify {
        use super::*;
        use sg_core::traits::DiskIdentity;
        use sg_core::verify::{VerifyCategory, VerifyFileResult, VerifyResult, VerifyStats};
        use std::time::Duration;

        pub(super) fn fixture_run() -> VerifyRun {
            VerifyRun {
                root: PathBuf::from("E:\\"),
                identity: Some(DiskIdentity {
                    serial: "A1B2C3D4".to_owned(),
                    size_bytes: Some(1_000_000),
                    label: Some("ARCHIVE".to_owned()),
                }),
                fresh: true,
                foreign: false,
                result: VerifyResult {
                    files: vec![
                        VerifyFileResult {
                            rel_path: "bad.txt".to_owned(),
                            category: VerifyCategory::Corrupted,
                            size: 3,
                            hash: Some("dd".to_owned()),
                        },
                        VerifyFileResult {
                            rel_path: "docs/a.txt".to_owned(),
                            category: VerifyCategory::Matched,
                            size: 3,
                            hash: Some("aa".to_owned()),
                        },
                        VerifyFileResult {
                            rel_path: "lock.bin".to_owned(),
                            category: VerifyCategory::Locked,
                            size: 9,
                            hash: None,
                        },
                        VerifyFileResult {
                            rel_path: "new.bin".to_owned(),
                            category: VerifyCategory::New,
                            size: 5,
                            hash: Some("bb".to_owned()),
                        },
                        VerifyFileResult {
                            rel_path: "old.txt".to_owned(),
                            category: VerifyCategory::Changed,
                            size: 7,
                            hash: Some("cc".to_owned()),
                        },
                        VerifyFileResult {
                            rel_path: "sparse.dat".to_owned(),
                            category: VerifyCategory::Skipped(sg_core::SkipReason::Sparse),
                            size: 0,
                            hash: None,
                        },
                    ],
                    stats: VerifyStats {
                        total: 6,
                        matched: 1,
                        new: 1,
                        changed: 1,
                        corrupted: 1,
                        locked: 1,
                        skipped: 1,
                        deleted: 2,
                        bytes_read: 18,
                        duration: Duration::from_secs(2),
                        throughput_bps: 9_000_000.0,
                    },
                    warnings: vec![sg_core::verify::FOREIGN_MANIFEST_WARNING.to_owned()],
                },
                pass: None,
            }
        }

        /// Golden envelope: the full `verify --json` machine contract
        /// (envelope shape from step 2, result schema frozen in sg-core).
        #[test]
        fn json_envelope_golden() {
            let run = fixture_run();
            let mut sink = Vec::new();
            emit_verify_json(&mut sink, &Ok(run), ExitCode::CorruptedFound).unwrap();
            let expected = concat!(
                r#"{"schema":1,"command":"verify","ok":false,"result":"#,
                r#"{"corrupted":["bad.txt"],"foreign":false,"fresh":true,"#,
                r#""identity":{"label":"ARCHIVE","serial":"A1B2C3D4","size_bytes":1000000},"#,
                r#""locked":["lock.bin"],"root":"E:\\","#,
                r#""skipped":[{"path":"sparse.dat","reason":"sparse"}],"#,
                r#""stats":{"bytes_read":18,"changed":1,"corrupted":1,"deleted":2,"duration_s":2.0,"#,
                r#""locked":1,"matched":1,"new":1,"skipped":1,"throughput_mbps":9.0,"total":6}},"#,
                r#""warnings":["manifest belongs to a different volume/disk"]}"#,
                "\n"
            );
            assert_eq!(String::from_utf8(sink).unwrap(), expected);
        }

        #[test]
        fn json_success_is_ok_true() {
            let mut run = fixture_run();
            run.result.stats.corrupted = 0;
            run.result.warnings = Vec::new();
            let mut sink = Vec::new();
            emit_verify_json(&mut sink, &Ok(run), ExitCode::Success).unwrap();
            let text = String::from_utf8(sink).unwrap();
            assert!(text.contains("\"ok\":true"));
            assert!(text.contains("\"warnings\":[]"));
        }

        #[test]
        fn json_fatal_error_is_null_result() {
            let mut sink = Vec::new();
            let outcome: Result<VerifyRun, SgError> =
                Err(SgError::Other("scan root is missing".to_owned()));
            emit_verify_json(&mut sink, &outcome, ExitCode::ExecutionError).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                "{\"schema\":1,\"command\":\"verify\",\"ok\":false,\"result\":null,\"warnings\":[]}\n"
            );
        }

        #[test]
        fn human_summary_on_stdout_warnings_on_stderr() {
            let run = fixture_run();
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_verify_human(&mut out, &mut err_out, &Ok(run)).unwrap();
            let stderr = String::from_utf8(err_out).unwrap();
            assert_eq!(stderr, "manifest belongs to a different volume/disk\n");
            let stdout = String::from_utf8(out).unwrap();
            assert!(stdout.contains("Verify E:\\"), "was: {stdout}");
            assert!(stdout.contains("6 total"));
            assert!(stdout.contains("Corrupted (1):"));
            assert!(stdout.contains("  bad.txt"));
            // Locked files appear only as a counter, not as a path list.
            assert!(!stdout.contains("lock.bin"));
        }

        #[test]
        fn human_error_goes_to_stderr_only() {
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            let outcome: Result<VerifyRun, SgError> = Err(SgError::InvalidArgs("bad".to_owned()));
            emit_verify_human(&mut out, &mut err_out, &outcome).unwrap();
            assert!(out.is_empty());
            assert_eq!(
                String::from_utf8(err_out).unwrap(),
                "invalid arguments: bad\n"
            );
        }

        #[test]
        fn default_manifest_is_root_dot_ssd_guard() {
            // Expectations are built with `join`, so the test holds on every
            // OS (the rule: <root>/.ssd-guard/manifest.jsonl).
            assert_eq!(
                default_manifest_path(Path::new("E:\\")),
                Path::new("E:\\")
                    .join(sg_core::MANIFEST_DIR_NAME)
                    .join(sg_core::MANIFEST_FILE_NAME)
            );
            assert_eq!(
                default_manifest_path(Path::new("C:/data/archive")),
                Path::new("C:/data/archive")
                    .join(sg_core::MANIFEST_DIR_NAME)
                    .join(sg_core::MANIFEST_FILE_NAME)
            );
        }

        /// Owner decision of 2026-12-04 (`verify --parallel`, `run
        /// --parallel`): absent → the sg-core default of 4; 1..8 passes
        /// through; 0 and anything above 8 are InvalidArgs (exit 1) — the
        /// CLI refuses before any pass starts.
        #[test]
        fn parallel_option_resolves_to_validated_workers() {
            assert_eq!(
                resolve_verify_workers(None).expect("default"),
                sg_core::verify::DEFAULT_WORKERS
            );
            assert_eq!(resolve_verify_workers(Some(1)).expect("1"), 1);
            assert_eq!(
                resolve_verify_workers(Some(8)).expect("8"),
                sg_core::verify::MAX_WORKERS
            );
            for bad in [0, 9, 100] {
                let error = resolve_verify_workers(Some(bad)).expect_err("out of range");
                assert!(matches!(error, SgError::InvalidArgs(_)), "got {error:?}");
                assert_eq!(error.exit_code(), ExitCode::ExecutionError);
            }
        }

        /// Exit mapping across the whole outcome surface (corruption → 2,
        /// fatal errors → their own codes, success → 0).
        #[test]
        fn exit_codes_follow_the_ux_table() {
            assert_eq!(
                exit_code_for_result(&fixture_run().result),
                ExitCode::CorruptedFound
            );
            let mut clean = fixture_run();
            clean.result.stats.corrupted = 0;
            assert_eq!(exit_code_for_result(&clean.result), ExitCode::Success);
        }
    }

    /// Fixtures for the `refresh` command plumbing (pure emit/exit
    /// functions, no device or filesystem access).
    mod refresh {
        use super::*;
        use sg_core::refresh::{RefreshOutcome as FileOutcome, WearStats};
        use sg_core::verify::{VerifyCategory, VerifyFileResult, VerifyResult, VerifyStats};

        pub(super) fn done_outcome(corrupted: u64, stopped: bool) -> RefreshOutcome {
            let mut result = VerifyResult {
                files: vec![VerifyFileResult {
                    rel_path: "a.bin".to_owned(),
                    category: VerifyCategory::Matched,
                    size: 3,
                    hash: Some("aa".to_owned()),
                }],
                stats: VerifyStats::default(),
                warnings: Vec::new(),
            };
            result.stats.total = 1;
            result.stats.matched = 1;
            result.stats.corrupted = corrupted;
            RefreshOutcome::Done {
                verify: Box::new(VerifyRun {
                    root: PathBuf::from("R"),
                    identity: Some(sg_core::traits::DiskIdentity {
                        serial: "S".to_owned(),
                        size_bytes: Some(10),
                        label: Some("T".to_owned()),
                    }),
                    fresh: true,
                    foreign: false,
                    result,
                    pass: None,
                }),
                refresh: Box::new(RefreshRun {
                    results: vec![sg_core::refresh::RefreshFileResult {
                        rel_path: "a.bin".to_owned(),
                        outcome: FileOutcome::Refreshed { bytes_written: 3 },
                        hash_after: Some("aa".to_owned()),
                    }],
                    wear: WearStats { bytes_written: 3 },
                    stopped_by_wear_guard: stopped,
                    processed_of_total: (1, 1),
                    journal_used_resume: false,
                    pass: None,
                }),
            }
        }

        #[test]
        fn exit_codes_follow_the_step_12_rules() {
            // Plain success.
            assert_eq!(refresh_exit(&done_outcome(0, false)), ExitCode::Success);
            // Corruption dominates a successful refresh (D5: refresh does
            // not heal corrupted data — exit 2 even though the pass ran).
            assert_eq!(
                refresh_exit(&done_outcome(1, false)),
                ExitCode::CorruptedFound
            );
            // The wear guard wins over everything: the run was cut short.
            assert_eq!(
                refresh_exit(&done_outcome(1, true)),
                ExitCode::WearGuardStop
            );
            // Fatal errors keep their own mapping.
            let failed = RefreshOutcome::Failed {
                verify: None,
                error: SgError::InvalidArgs("bad".to_owned()),
            };
            assert_eq!(refresh_exit(&failed), ExitCode::ExecutionError);
        }

        #[test]
        fn params_from_args_map_every_flag() {
            let args = RefreshArgs {
                path: "E:\\".to_owned(),
                all: true,
                age: Some("1y".to_owned()),
                dry_run: true,
                continue_run: true,
                fresh: false,
                max_writes: Some(1000),
                parallel: Some(5),
                buffer_mib: Some(2),
                order: Some(CliOrder::Size),
                force: true,
                out: None,
            };
            let mut params = RefreshParams::from_args(&args);
            // `--all` overrides any age: the age resolver drops it.
            params.age_months = if args.all { None } else { params.age_months };
            assert!((params.all && params.age_months.is_none() && params.dry_run));
            assert_eq!(params.pass, Some(PassChoice::Auto));
            assert!(params.skip_verify, "--continue skips the verify sub-phase");
            assert_eq!(params.max_writes, Some(1000));
            assert_eq!(params.parallel, 5);
            assert_eq!(params.buffer_mib, 2);
            assert_eq!(params.order, RefreshOrder::Size);
            assert!(params.force);

            // Defaults: no flags → the documented REFRESH.md §10 defaults.
            let defaults = RefreshParams::from_args(&empty_refresh_args());
            assert!(!defaults.all && !defaults.dry_run && !defaults.force);
            assert_eq!(defaults.pass, None);
            assert!(!defaults.skip_verify);
            assert_eq!(defaults.max_writes, None);
            assert_eq!(defaults.parallel, sg_core::DEFAULT_PARALLEL);
            assert_eq!(defaults.buffer_mib, sg_core::DEFAULT_BUFFER_MIB);
            assert_eq!(defaults.order, RefreshOrder::Oldest);
        }

        #[test]
        fn age_parsing_units_and_errors() {
            assert_eq!(parse_age_months("6m"), Ok(6.0));
            assert_eq!(parse_age_months("6"), Ok(6.0));
            assert_eq!(parse_age_months(" 12 M "), Ok(12.0));
            let half_year = parse_age_months("180d").unwrap();
            assert!(
                (half_year - 6.0).abs() < 0.1,
                "mean-month days: {half_year}"
            );
            assert_eq!(parse_age_months("2y"), Ok(24.0));
            assert!(parse_age_months("6w").is_err());
            assert!(parse_age_months("abc").is_err());
            assert!(parse_age_months("-1m").is_err());
        }

        /// Golden envelope: the full `refresh --json` machine contract —
        /// the verify schema plus the `refresh` key (step 12). Key order
        /// follows serde_json's sorted-map order (the same convention as
        /// the verify golden).
        #[test]
        fn json_envelope_golden() {
            let outcome = done_outcome(0, false);
            let mut sink = Vec::new();
            emit_refresh_json(&mut sink, &outcome, ExitCode::Success).unwrap();
            let expected = concat!(
                r#"{"schema":1,"command":"refresh","ok":true,"result":"#,
                r#"{"corrupted":[],"foreign":false,"fresh":true,"#,
                r#""identity":{"label":"T","serial":"S","size_bytes":10},"#,
                r#""locked":[],"refresh":{"journal_used_resume":false,"#,
                r#""processed_of_total":[1,1],"results":[{"hash_after":"aa","#,
                r#""outcome":{"refreshed":{"bytes_written":3}},"rel_path":"a.bin"}],"#,
                r#""stopped_by_wear_guard":false,"wear":{"bytes_written":3}},"#,
                r#""root":"R","skipped":[],"stats":{"bytes_read":0,"changed":0,"#,
                r#""corrupted":0,"deleted":0,"duration_s":0.0,"locked":0,"matched":1,"new":0,"#,
                r#""skipped":0,"throughput_mbps":0.0,"total":1}},"warnings":[]}"#,
                "\n"
            );
            assert_eq!(String::from_utf8(sink).unwrap(), expected);
        }

        #[test]
        fn json_wear_guard_is_ok_false_with_warning() {
            let outcome = done_outcome(0, true);
            let mut sink = Vec::new();
            emit_refresh_json(&mut sink, &outcome, ExitCode::WearGuardStop).unwrap();
            let text = String::from_utf8(sink).unwrap();
            assert!(text.contains("\"ok\":false"));
            assert!(text.contains(r#""stopped_by_wear_guard":true"#));
            assert!(text.contains("stopped by wear guard: --max-writes limit reached"));
        }

        #[test]
        fn json_fatal_error_is_null_result() {
            let outcome = RefreshOutcome::Failed {
                verify: None,
                error: SgError::Other("scan root missing".to_owned()),
            };
            let mut sink = Vec::new();
            emit_refresh_json(&mut sink, &outcome, ExitCode::ExecutionError).unwrap();
            assert_eq!(
                String::from_utf8(sink).unwrap(),
                "{\"schema\":1,\"command\":\"refresh\",\"ok\":false,\"result\":null,\"warnings\":[]}\n"
            );
        }

        #[test]
        fn human_output_carries_both_summaries() {
            let mut outcome = done_outcome(0, false);
            if let RefreshOutcome::Done { verify, refresh } = &mut outcome {
                verify.result.warnings.push("note".to_owned());
                refresh.journal_used_resume = true;
            }
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_refresh_human(&mut out, &mut err_out, &outcome).unwrap();
            assert_eq!(String::from_utf8(err_out).unwrap(), "note\n");
            let text = String::from_utf8(out).unwrap();
            assert!(text.contains("Verify R:"), "verify summary first: {text}");
            assert!(
                text.contains("Refresh: 1 refreshed, 0 corrupt-after-rewrite, 0 skipped, 0 recheck, 0 concurrent-change"),
                "{text}"
            );
            assert!(text.contains("Written 3 B; processed 1 of 1"));
            assert!(text.contains("Continued the earlier interrupted pass"));
        }

        #[test]
        fn human_error_after_verify_keeps_the_verify_summary() {
            let outcome = RefreshOutcome::Failed {
                verify: Some(Box::new(VerifyRun {
                    root: PathBuf::from("R"),
                    identity: None,
                    fresh: false,
                    foreign: false,
                    result: VerifyResult {
                        files: Vec::new(),
                        stats: VerifyStats::default(),
                        warnings: Vec::new(),
                    },
                    pass: None,
                })),
                error: SgError::InvalidArgs(sg_core::PASS_EXISTS_MSG.to_owned()),
            };
            let mut out = Vec::new();
            let mut err_out = Vec::new();
            emit_refresh_human(&mut out, &mut err_out, &outcome).unwrap();
            let stderr = String::from_utf8(err_out).unwrap();
            assert!(stderr.contains("unfinished pass found: pass --continue or --fresh"));
            let stdout = String::from_utf8(out).unwrap();
            assert!(stdout.contains("Verify R:"));
        }
    }

    /// Refresh lifecycle on the real filesystem and the real Windows backend
    /// (CLI smoke per TESTING.md §3; run with
    /// `cargo test --workspace -- --ignored`).
    #[cfg(windows)]
    mod refresh_real_fs {
        use super::*;
        use sg_core::refresh::RefreshOutcome as FileOutcome;
        use tempfile::TempDir;

        fn settings(json: bool) -> OutputSettings {
            OutputSettings::new(json, false, 0, None, false)
        }

        fn args_for(root: &Path) -> RefreshArgs {
            RefreshArgs {
                path: root.to_str().expect("utf8 tempdir").to_owned(),
                ..empty_refresh_args()
            }
        }

        fn base_params() -> RefreshParams {
            RefreshParams {
                all: false,
                age_months: Some(6.0),
                dry_run: false,
                pass: None,
                skip_verify: false,
                max_writes: None,
                parallel: 1,
                buffer_mib: 1,
                order: sg_core::refresh::RefreshOrder::Path,
                force: false,
            }
        }

        fn envelope(outcome: &RefreshOutcome, exit: ExitCode) -> serde_json::Value {
            let mut sink = Vec::new();
            emit_refresh_json(&mut sink, outcome, exit).expect("emit");
            serde_json::from_slice(&sink).expect("envelope json")
        }

        fn write_rel(root: &Path, rel: &str, content: &[u8]) {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().expect("rel has a parent")).expect("mkdirs");
            std::fs::write(path, content).expect("write fixture");
        }

        fn manifest_of(root: &Path) -> PathBuf {
            root.join(sg_core::MANIFEST_DIR_NAME)
                .join(sg_core::MANIFEST_FILE_NAME)
        }

        #[test]
        #[ignore = "real_fs"]
        fn refresh_cli_smoke_fresh_run_rerun_and_all() {
            let dir = TempDir::new().expect("tempdir");
            let root = dir.path();
            let originals: Vec<(&str, [u8; 5])> = vec![
                ("a.bin", [1, 2, 3, 4, 5]),
                ("b.bin", [6, 7, 8, 9, 10]),
                ("docs/note.txt", *b"hello"),
            ];
            for (rel, content) in &originals {
                write_rel(root, rel, content);
            }
            let args = args_for(root);

            // Run 1 (no flags): verify creates the fresh manifest; every
            // file is New → 0 refresh targets. Still a clean success:
            // ok:true, the journal is created and removed — but the
            // `last_refreshed` stamp is NOT set (owner decision of
            // 2026-12-03: an empty run "nothing to refresh" must not
            // rejuvenate the archive on paper, VERDICT.md).
            let params = base_params();
            let (outcome, exit) = perform_refresh(
                &resolve_pass_path(&args.path),
                &params,
                &settings(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let RefreshOutcome::Done { verify, refresh } = &outcome else {
                panic!("expected a Done outcome");
            };
            assert!(verify.fresh);
            assert_eq!(refresh.results.len(), 0);
            assert_eq!(refresh.processed_of_total, (0, 0));
            let envelope_json = envelope(&outcome, exit);
            assert_eq!(envelope_json["ok"], serde_json::Value::Bool(true));
            assert_eq!(envelope_json["command"], "refresh");
            assert!(
                sg_core::store_exists(root),
                "the pass store keeps the coverage record"
            );
            let (header, _) =
                sg_core::manifest::read_manifest(&manifest_of(root)).expect("manifest");
            assert!(
                header.last_refreshed.is_none(),
                "an empty run must not stamp last_refreshed"
            );

            // Run 2: files are matched but young → still 0 targets, exit 0,
            // still no stamp (nothing was rewritten).
            let (outcome, exit) = perform_refresh(
                &resolve_pass_path(&args.path),
                &params,
                &settings(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success);
            let RefreshOutcome::Done { refresh, .. } = &outcome else {
                panic!("expected a Done outcome");
            };
            assert_eq!(refresh.results.len(), 0);
            assert_eq!(
                envelope(&outcome, exit)["ok"],
                serde_json::Value::Bool(true)
            );
            let (header, _) =
                sg_core::manifest::read_manifest(&manifest_of(root)).expect("manifest 1b");
            assert!(header.last_refreshed.is_none());

            // Run 3 (`--all`): the three files are real targets and refresh
            // cleanly; contents stay byte-identical (D1).
            let mut params_all = base_params();
            params_all.all = true;
            let (outcome, exit) = perform_refresh(
                &resolve_pass_path(&args.path),
                &params_all,
                &settings(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success);
            let RefreshOutcome::Done { refresh, .. } = &outcome else {
                panic!("expected a Done outcome");
            };
            assert_eq!(refresh.results.len(), 3);
            assert!(refresh
                .results
                .iter()
                .all(|r| matches!(r.outcome, FileOutcome::Refreshed { bytes_written: 5 })));
            assert_eq!(refresh.wear.bytes_written, 15);
            for (rel, content) in &originals {
                assert_eq!(
                    std::fs::read(root.join(rel)).expect("read"),
                    *content,
                    "{rel} byte-identical"
                );
            }
            assert!(sg_core::store_exists(root));
            let (header, _) =
                sg_core::manifest::read_manifest(&manifest_of(root)).expect("manifest 2");
            assert!(header.last_refreshed.is_some());
        }

        #[test]
        #[ignore = "real_fs"]
        fn refresh_cli_wear_guard_exits_seven_and_resume_completes() {
            let dir = TempDir::new().expect("tempdir");
            let root = dir.path();
            write_rel(root, "g0.bin", &[0xA5; 100 * 1024]);
            write_rel(root, "g1.bin", &[0x5A; 200 * 1024]);
            let args = args_for(root);

            // Baseline: fresh verify + a matched pass (as a user would have
            // run `verify` before `refresh`).
            let (run, exit) = perform_verify(
                &resolve_pass_path(&args.path),
                &settings(true),
                sg_core::verify::DEFAULT_WORKERS,
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success);
            assert!(run.expect("ok").fresh);
            let (run, exit) = perform_verify(
                &resolve_pass_path(&args.path),
                &settings(true),
                sg_core::verify::DEFAULT_WORKERS,
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success);
            assert_eq!(run.expect("matched pass").result.stats.matched, 2);

            // `refresh --all --max-writes 102400 --parallel 2`: the budget
            // fits only g0.bin (g1 alone exceeds it) → clean stop, exit 7,
            // journal kept, manifest unstamped. parallel=2 is deliberate:
            // the pre-fix counter check raced here and wrote everything.
            let mut params = base_params();
            params.all = true;
            params.parallel = 2;
            params.max_writes = Some(100 * 1024);
            let (outcome, exit) = perform_refresh(
                &resolve_pass_path(&args.path),
                &params,
                &settings(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::WearGuardStop, "{outcome:?}");
            let RefreshOutcome::Done { refresh, .. } = &outcome else {
                panic!("expected a Done outcome");
            };
            assert!(refresh.stopped_by_wear_guard);
            assert_eq!(refresh.processed_of_total, (1, 2));
            let envelope = envelope(&outcome, exit);
            assert_eq!(envelope["ok"], serde_json::Value::Bool(false));
            assert_eq!(
                envelope["result"]["refresh"]["stopped_by_wear_guard"],
                serde_json::Value::Bool(true)
            );
            assert!(
                sg_core::store_exists(root),
                "the stopped pass keeps its stamps"
            );
            let (header, _) =
                sg_core::manifest::read_manifest(&manifest_of(root)).expect("manifest");
            assert_eq!(header.last_refreshed, None, "no stamp on a stop");

            // Without an explicit choice the CLI refuses (UX.md §1: subcommands
            // never ask) — exit 1, before any pass runs.
            let refused = cmd_refresh(&args_for(root), &settings(true));
            assert_eq!(refused, ExitCode::ExecutionError.as_u8());
            assert!(
                sg_core::store_exists(root),
                "the refusal must keep the stamps"
            );

            // The resume run (`--all --continue`) completes: g1.bin is the
            // only pending target; the coverage record stays and the
            // manifest gets its stamp.
            let mut params_resume = base_params();
            params_resume.all = true;
            params_resume.pass = Some(PassChoice::Auto);
            let (outcome, exit) = perform_refresh(
                &resolve_pass_path(&args.path),
                &params_resume,
                &settings(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let RefreshOutcome::Done { refresh, .. } = &outcome else {
                panic!("expected a Done outcome");
            };
            assert!(refresh.journal_used_resume);
            let rels: Vec<&str> = refresh
                .results
                .iter()
                .map(|r| r.rel_path.as_str())
                .collect();
            assert_eq!(rels, ["g1.bin"], "g0.bin was already done");
            assert!(sg_core::store_exists(root), "the coverage record stays");
            let (header, _) =
                sg_core::manifest::read_manifest(&manifest_of(root)).expect("manifest 2");
            assert!(header.last_refreshed.is_some());
        }

        /// UX.md "Отчёты": `refresh <file>` is a point run — the verify
        /// stage covers exactly the named file (manifest from its parent or
        /// `--manifest`) and phase 2 rewrites exactly that one file
        /// (Готово-когда: `refresh <файл>` updates exactly one file).
        #[test]
        #[ignore = "real_fs"]
        fn refresh_point_file_updates_exactly_one_file() {
            let dir = TempDir::new().expect("tempdir");
            let root = dir.path();
            write_rel(root, "point.bin", b"refresh me");
            write_rel(root, "other.bin", b"leave me alone");

            // Baseline (full tree) + a matched pass, as a user would have.
            let (_, _) = perform_verify(
                &resolve_pass_path(root.to_str().expect("utf8")),
                &settings(true),
                sg_core::verify::DEFAULT_WORKERS,
                None,
                None,
            );
            let (run, exit) = perform_verify(
                &resolve_pass_path(root.to_str().expect("utf8")),
                &settings(true),
                sg_core::verify::DEFAULT_WORKERS,
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success);
            assert_eq!(run.expect("ok").result.stats.matched, 2);

            let other_mtime_before = std::fs::metadata(root.join("other.bin"))
                .expect("meta")
                .modified()
                .unwrap();

            // `refresh <point.bin> --all`: exactly one target, one rewrite.
            let file = root.join("point.bin");
            let mut params = base_params();
            params.all = true;
            let (outcome, exit) = perform_refresh(
                &resolve_pass_path(file.to_str().expect("utf8")),
                &params,
                &settings(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let RefreshOutcome::Done { verify, refresh } = &outcome else {
                panic!("expected a Done outcome");
            };
            // The verify stage of the point run saw exactly the named file.
            assert_eq!(verify.result.stats.total, 1);
            assert_eq!(verify.result.stats.matched, 1);
            assert_eq!(refresh.results.len(), 1);
            assert_eq!(refresh.results[0].rel_path, "point.bin");
            assert!(matches!(
                refresh.results[0].outcome,
                FileOutcome::Refreshed { bytes_written: 10 }
            ));
            assert_eq!(refresh.wear.bytes_written, 10);
            // Contents intact (D1), the sibling untouched.
            assert_eq!(std::fs::read(&file).expect("read"), b"refresh me");
            assert_eq!(
                std::fs::read(root.join("other.bin")).expect("read 2"),
                b"leave me alone"
            );
            assert_eq!(
                std::fs::metadata(root.join("other.bin"))
                    .expect("meta 2")
                    .modified()
                    .unwrap(),
                other_mtime_before,
                "the sibling must not be touched by a point refresh"
            );
            // ≥1 rewritten file → the manifest gets its stamp (owner
            // decision of 2026-12-03).
            let (header, entries) =
                sg_core::manifest::read_manifest(&manifest_of(root)).expect("manifest 3");
            assert!(header.last_refreshed.is_some());
            // The point run must not have shrunk the tree manifest.
            assert_eq!(entries.len(), 2);
        }
    }

    /// Full verify lifecycle against the real filesystem and the real
    /// Windows backend (TESTING.md §2; run with
    /// `cargo test --workspace -- --ignored`).
    #[cfg(windows)]
    mod verify_real_fs {
        use super::*;
        use tempfile::TempDir;

        fn settings(json: bool) -> OutputSettings {
            OutputSettings::new(json, false, 0, None, false)
        }

        fn perform(root: &Path, s: &OutputSettings) -> VerifyOutcome {
            perform_verify(
                &resolve_pass_path(root.to_str().expect("utf8 tempdir")),
                s,
                sg_core::verify::DEFAULT_WORKERS,
                None,
                None,
            )
        }

        fn write_rel(root: &Path, rel: &str, content: &[u8]) {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().expect("rel has a parent")).expect("mkdirs");
            std::fs::write(path, content).expect("write fixture");
        }

        fn rel_content(root: &Path, rel: &str) -> Vec<u8> {
            std::fs::read(root.join(rel)).expect("read fixture")
        }

        fn manifest_file(root: &Path) -> PathBuf {
            root.join(sg_core::MANIFEST_DIR_NAME)
                .join(sg_core::MANIFEST_FILE_NAME)
        }

        #[test]
        #[ignore = "real_fs"]
        fn full_verify_lifecycle_on_real_fs() {
            use sg_core::manifest::Algorithm;

            let dir = TempDir::new().expect("tempdir");
            let root = dir.path();
            write_rel(root, "docs/notes.txt", b"hello world");
            write_rel(root, "фото/закат.jpg", &[1, 2, 3, 4, 5, 6, 7]);
            write_rel(root, "a.bin", &[0xA5; 2048]);
            // A system directory name is skipped before any open (D4).
            write_rel(root, "$RECYCLE.BIN/junk.bin", b"x");

            // 1) Fresh pass: manifest created, everything New, exit 0.
            let (run, exit) = perform(root, &settings(true));
            assert_eq!(exit, ExitCode::Success, "run: {run:?}");
            let run = run.expect("ok run");
            assert!(run.fresh);
            assert!(!run.foreign);
            assert_eq!(run.result.stats.new, 3);
            assert_eq!(run.result.stats.skipped, 1, "got {:?}", run.result.stats);
            assert!(run
                .result
                .files
                .iter()
                .any(|f| f.rel_path == "$RECYCLE.BIN" && f.category.code() == "skipped"));
            assert!(manifest_file(root).is_file(), "manifest must be created");

            // The fresh `.ssd-guard` directory got the hidden attribute
            // (bin-level hook).
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_HIDDEN: u32 = 0x0000_0002;
                let meta = std::fs::metadata(root.join(sg_core::MANIFEST_DIR_NAME)).unwrap();
                assert_ne!(meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN, 0);
            }

            // 2) Second pass: all matched, exit 0.
            let (run2, exit2) = perform(root, &settings(true));
            assert_eq!(exit2, ExitCode::Success);
            let run2 = run2.expect("ok run 2");
            assert!(!run2.fresh);
            assert_eq!(run2.result.stats.matched, 3);

            // 3) Corrupt one byte (same size) → Corrupted + exit 2.
            let mut bytes = rel_content(root, "a.bin");
            bytes[0] ^= 0xFF;
            std::fs::write(root.join("a.bin"), &bytes).expect("corrupt");
            let (run3, exit3) = perform(root, &settings(true));
            assert_eq!(exit3, ExitCode::CorruptedFound);
            let run3 = run3.expect("ok run 3");
            assert_eq!(run3.result.stats.corrupted, 1);
            assert!(run3
                .result
                .files
                .iter()
                .any(|f| f.rel_path == "a.bin" && f.category.code() == "corrupted"));
            // D5: the corrupted entry keeps its old size in the manifest.
            let manifest_text =
                std::fs::read_to_string(manifest_file(root)).expect("manifest text");
            assert!(manifest_text.contains(r#"{"path":"a.bin","size":2048,"#));

            // 4) Restore content and mtime → Matched, exit 0 again.
            bytes[0] ^= 0xFF;
            let entry_mtime = {
                let (header, entries) =
                    sg_core::manifest::read_manifest(&manifest_file(root)).expect("read");
                assert_eq!(header.algorithm, Algorithm::Blake3);
                entries
                    .iter()
                    .find(|e| e.path == "a.bin")
                    .expect("a.bin entry")
                    .mtime_unix_nanos
            };
            std::fs::write(root.join("a.bin"), &bytes).expect("restore");
            let f = std::fs::OpenOptions::new()
                .write(true)
                .open(root.join("a.bin"))
                .expect("open for mtime");
            let secs = entry_mtime.div_euclid(1_000_000_000) as u64;
            let sub = entry_mtime.rem_euclid(1_000_000_000) as u32;
            f.set_modified(std::time::UNIX_EPOCH + std::time::Duration::new(secs, sub))
                .expect("set mtime");
            let (run4, exit4) = perform(root, &settings(true));
            assert_eq!(exit4, ExitCode::Success);
            assert_eq!(run4.expect("ok run 4").result.stats.matched, 3);

            // 5) New file → New + added to the manifest.
            write_rel(root, "extra/new.bin", b"fresh data");
            let (run5, exit5) = perform(root, &settings(true));
            assert_eq!(exit5, ExitCode::Success);
            assert_eq!(run5.expect("ok run 5").result.stats.new, 1);
            assert!(std::fs::read_to_string(manifest_file(root))
                .expect("manifest")
                .contains(r#""path":"extra/new.bin""#));

            // 6) Edited file (content + size) → Changed + entry updated.
            write_rel(root, "docs/notes.txt", b"hello big world");
            let (run6, exit6) = perform(root, &settings(true));
            assert_eq!(exit6, ExitCode::Success);
            assert_eq!(run6.expect("ok run 6").result.stats.changed, 1);
            assert!(std::fs::read_to_string(manifest_file(root))
                .expect("manifest")
                .contains(r#"{"path":"docs/notes.txt","size":15,"#));

            // 7) Foreign manifest: warning, exit 0, file untouched.
            let before = std::fs::read(manifest_file(root)).expect("manifest bytes");
            let text = String::from_utf8(before.clone()).expect("utf8");
            let serial = {
                let start = text.find(r#""serial":"#).expect("serial field") + 10;
                text[start..start + 8].to_owned()
            };
            let tampered = text.replacen(&serial, "DEADBEEF", 1).into_bytes();
            std::fs::write(manifest_file(root), &tampered).expect("tamper");
            let (run7, exit7) = perform(root, &settings(true));
            assert_eq!(exit7, ExitCode::Success);
            let run7 = run7.expect("ok run 7");
            assert!(run7.foreign);
            assert!(run7
                .result
                .warnings
                .contains(&sg_core::verify::FOREIGN_MANIFEST_WARNING.to_owned()));
            assert_eq!(
                std::fs::read(manifest_file(root)).expect("manifest bytes 2"),
                tampered,
                "a foreign manifest must never be rewritten"
            );
        }

        /// Owner decision of 2026-12-04 (parallel verify): on the real
        /// backend, `--parallel 8` still finds bit rot (exit 2) and the
        /// per-file result list is identical to `--parallel 1` — only the
        /// timing stats may differ.
        #[test]
        #[ignore = "real_fs"]
        fn parallel_eight_finds_corruption_and_matches_sequential_output() {
            let dir = TempDir::new().expect("tempdir");
            let root = dir.path();
            write_rel(root, "a.bin", &[0xA5; 2048]);
            write_rel(root, "sub/b.bin", &[0x5A; 4096]);
            let manifest = manifest_file(root);

            // Baseline.
            let (run, exit) = perform(root, &settings(true));
            assert_eq!(exit, ExitCode::Success);
            assert!(run.expect("baseline").fresh);

            // Bit rot (same size, different content).
            let mut bytes = rel_content(root, "a.bin");
            bytes[0] ^= 0xFF;
            std::fs::write(root.join("a.bin"), &bytes).expect("corrupt");

            let run_with = |workers: usize| {
                let (run, exit) = perform_verify(
                    &resolve_pass_path(root.to_str().expect("utf8 tempdir")),
                    &settings(true),
                    workers,
                    None,
                    None,
                );
                (run.expect("ok run"), exit)
            };

            let (one, exit_one) = run_with(1);
            // Both passes must see the identical pre-state: the first pass
            // only stamps last_verified (no entry changed), but the byte
            // restore makes that airtight.
            let before = std::fs::read(&manifest).expect("manifest bytes");
            std::fs::write(&manifest, &before).expect("restore manifest");
            let (eight, exit_eight) = run_with(sg_core::verify::MAX_WORKERS);

            assert_eq!(exit_one, ExitCode::CorruptedFound);
            assert_eq!(exit_eight, ExitCode::CorruptedFound);
            assert_eq!(one.result.stats.corrupted, 1);
            assert_eq!(eight.result.stats.corrupted, 1);
            assert_eq!(one.result.files, eight.result.files);
            assert_eq!(one.result.stats.bytes_read, eight.result.stats.bytes_read);
            assert!(eight
                .result
                .files
                .iter()
                .any(|f| f.rel_path == "a.bin" && f.category.code() == "corrupted"));
        }

        /// A missing root must answer with the exit-1 envelope, never panic
        /// (the live-check from the step's Готово-когда).
        #[test]
        #[ignore = "real_fs"]
        fn missing_root_is_a_clean_envelope_error() {
            let dir = TempDir::new().expect("tempdir");
            let missing = dir.path().join("somewhere-nonexistent");
            let (run, exit) = perform(&missing, &settings(true));
            assert_eq!(exit, ExitCode::ExecutionError);
            assert!(run.is_err());
            let mut sink = Vec::new();
            emit_verify_json(&mut sink, &run, exit).unwrap();
            let text = String::from_utf8(sink).unwrap();
            assert!(text.contains("\"ok\":false"));
            assert!(text.contains("\"result\":null"));
        }

        /// UX.md "Отчёты" (owner decision of 2026-12-01): verify/refresh
        /// write a report only with an explicit `--out`; the value is a name
        /// base (txt+json pair) or a directory (default minute-stamped
        /// names).
        #[test]
        #[ignore = "real_fs"]
        fn verify_writes_reports_only_with_explicit_out() {
            use sg_core::REPORT_FILE_PREFIX;

            let dir = TempDir::new().expect("tempdir");
            let root = dir.path();
            write_rel(root, "a.txt", b"hello world");
            write_rel(root, "b.txt", b"second file");

            // Without --out: no report anywhere (the subcommand's default).
            cmd_verify(
                root.to_str().expect("utf8"),
                None,
                None,
                None,
                &settings(true),
            );
            let stray: Vec<_> = std::fs::read_dir(root)
                .expect("root")
                .filter_map(Result::ok)
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(REPORT_FILE_PREFIX))
                .collect();
            assert!(stray.is_empty(), "no report without --out: {stray:?}");

            // --out as a name base: both documents appear.
            let out_dir = TempDir::new().expect("out tempdir");
            let base = out_dir.path().join("nested").join("my-run");
            cmd_verify(
                root.to_str().expect("utf8"),
                Some(base.to_str().expect("utf8")),
                None,
                None,
                &settings(true),
            );
            let txt = base.with_extension("txt");
            let json = base.with_extension("json");
            assert!(txt.is_file(), "{}", txt.display());
            assert!(json.is_file(), "{}", json.display());
            let report: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&json).expect("json"))
                    .expect("valid json");
            assert_eq!(report["verify"]["stats"]["matched"], 2);
            assert_eq!(report["refresh"], serde_json::Value::Null);
            assert_eq!(report["wear"]["bytes_written_pass"], 0);
        }
    }

    /// `<path>` = том | каталог | один файл (UX.md "Отчёты", step 15): the
    /// resolution into the pass target (tempdir-based, no device access).
    mod pass_path {
        use super::*;
        use tempfile::TempDir;

        #[test]
        fn directory_and_missing_paths_are_tree_passes() {
            let dir = TempDir::new().expect("tempdir");
            let target = resolve_pass_path(dir.path().to_str().expect("utf8"));
            assert!(target.point_file.is_none());
            assert_eq!(target.root, dir.path());

            // A missing path must stay a tree pass: verify then fails with
            // the clean scan error, not a resolution error.
            let missing = dir.path().join("nope");
            let target = resolve_pass_path(missing.to_str().expect("utf8"));
            assert!(target.point_file.is_none());
            assert_eq!(target.root, missing);
        }

        #[test]
        fn single_file_is_a_point_run_with_the_parent_as_root() {
            let dir = TempDir::new().expect("tempdir");
            let file = dir.path().join("data.bin");
            std::fs::write(&file, b"x").expect("fixture");
            let target = resolve_pass_path(file.to_str().expect("utf8"));
            assert_eq!(target.point_file.as_deref(), Some(file.as_path()));
            assert_eq!(target.root, dir.path());
        }
    }

    /// Golden-snapshot tests (TESTING.md §3): every subcommand's machine
    /// envelope is pinned byte-for-byte against `tests/golden/<name>.json`
    /// (`"schema": 1` included). The files are regenerated from the same
    /// fixtures with the regen tool below — a deliberate, reviewed schema
    /// change (machine contract, semver) is the only reason to regen.
    mod golden {
        use super::*;
        use sg_core::traits::DiskIdentity;
        use sg_core::verify::{VerifyCategory, VerifyFileResult, VerifyResult, VerifyStats};
        use std::time::Duration;

        /// Reads a golden file (envelope JSON + trailing newline).
        fn golden_file(name: &str) -> String {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join("golden")
                .join(name);
            std::fs::read_to_string(path).unwrap_or_else(|err| {
                panic!("golden file {name} unreadable: {err} (regen: see mod golden)")
            })
        }

        /// Byte-for-byte comparison of the emitted envelope against the
        /// golden file.
        fn check_bytes(name: &str, sink: &[u8]) {
            assert_eq!(
                String::from_utf8(sink.to_vec()).unwrap(),
                golden_file(name),
                "golden mismatch for {name}"
            );
        }

        fn smart_report_ok() -> SmartReport {
            SmartReport {
                device: r"\\.\PhysicalDrive1".to_owned(),
                passed: Some(true),
                model: Some("Test SSD".to_owned()),
                serial: Some("SER123".to_owned()),
                temperature_c: Some(34),
                power_on_hours: Some(100),
                media_errors: None,
                reallocated: Some(0),
                udma_crc_errors: Some(0),
                available_spare_pct: None,
                capacity_bytes: Some(512_110_190_592),
            }
        }

        fn clean_verify_run() -> VerifyRun {
            VerifyRun {
                root: PathBuf::from("E:\\"),
                identity: Some(DiskIdentity {
                    serial: "A1B2C3D4".to_owned(),
                    size_bytes: Some(1_000_000),
                    label: Some("ARCHIVE".to_owned()),
                }),
                fresh: false,
                foreign: false,
                result: VerifyResult {
                    files: vec![
                        VerifyFileResult {
                            rel_path: "a.txt".to_owned(),
                            category: VerifyCategory::Matched,
                            size: 6,
                            hash: Some("aa".to_owned()),
                        },
                        VerifyFileResult {
                            rel_path: "b.txt".to_owned(),
                            category: VerifyCategory::Matched,
                            size: 6,
                            hash: Some("bb".to_owned()),
                        },
                    ],
                    stats: VerifyStats {
                        total: 2,
                        matched: 2,
                        deleted: 0,
                        bytes_read: 12,
                        duration: Duration::from_secs(2),
                        throughput_bps: 6_000_000.0,
                        ..VerifyStats::default()
                    },
                    warnings: Vec::new(),
                },
                pass: None,
            }
        }

        fn fixture_device() -> DeviceInfo {
            DeviceInfo {
                id: sg_core::DeviceId::new(r"\\.\PhysicalDrive0"),
                kind: sg_core::MediaKind::Ssd,
                bus: sg_core::BusKind::Sata,
                size_bytes: Some(2_000_398_934_016),
                letters: vec!["E:".to_owned()],
                label: Some("ARCHIVE".to_owned()),
            }
        }

        fn run_outcome_done() -> RunOutcome {
            let smart = smart_report_ok();
            let verify = clean_verify_run();
            let input = sg_core::VerdictInput {
                smart: Some(smart.clone()),
                verify: Some(verify.result.clone()),
                last_refresh_months_ago: Some(2.0),
                files_in_baseline: Some(2),
                verify_pass: None,
                refresh_pass: None,
                root: Some("E:\\".to_owned()),
                thresholds: sg_core::VerdictThresholds::default(),
            };
            let verdict = sg_core::evaluate(&input);
            RunOutcome::Done {
                root: PathBuf::from("E:\\"),
                device: Some(r"\\.\PhysicalDrive1".to_owned()),
                smart: Some(Box::new(smart)),
                verify: Box::new(verify),
                verdict: Box::new(verdict),
                refresh: None,
                report_txt: PathBuf::from(r"C:\reports\ssd-guard-report-E-20261201-1942.txt"),
                report_json: PathBuf::from(r"C:\reports\ssd-guard-report-E-20261201-1942.json"),
                report_hashes: PathBuf::from(r"C:\reports\ssd-guard-hashes-E-20261201-1942.txt"),
                warnings: Vec::new(),
            }
        }

        #[test]
        fn disks_envelope_matches_golden() {
            let outcome: DisksOutcome = Ok((
                vec![fixture_device()],
                vec!["E:: label query failed".to_owned()],
            ));
            let mut sink = Vec::new();
            emit_disks_json(&mut sink, &outcome, ExitCode::Success).unwrap();
            check_bytes("disks.json", &sink);
        }

        #[test]
        fn smart_envelope_matches_golden() {
            let mut sink = Vec::new();
            emit_smart_json(
                &mut sink,
                &SmartOutcome {
                    report: Ok(smart_report_ok()),
                    warnings: Vec::new(),
                },
                ExitCode::Success,
            )
            .unwrap();
            check_bytes("smart.json", &sink);
        }

        #[test]
        fn verify_envelope_matches_golden() {
            let mut sink = Vec::new();
            let run = super::verify::fixture_run();
            emit_verify_json(&mut sink, &Ok(run), ExitCode::CorruptedFound).unwrap();
            check_bytes("verify.json", &sink);
        }

        #[test]
        fn refresh_envelope_matches_golden() {
            let mut sink = Vec::new();
            let outcome = super::refresh::done_outcome(0, false);
            emit_refresh_json(&mut sink, &outcome, ExitCode::Success).unwrap();
            check_bytes("refresh.json", &sink);
        }

        #[test]
        fn raw_read_envelope_matches_golden() {
            let mut sink = Vec::new();
            emit_raw_read_json(
                &mut sink,
                &Ok(super::raw_read::fixture_run(false)),
                ExitCode::Success,
            )
            .unwrap();
            check_bytes("raw-read.json", &sink);
        }

        #[test]
        fn selftest_envelope_matches_golden() {
            // Step 21: the NVMe degradation envelope is the fatal-path
            // contract on the dev machine (its only drive is NVMe).
            let sink = super::selftest::nvme_degraded_envelope_bytes();
            check_bytes("selftest.json", &sink);
        }

        #[test]
        fn run_envelope_matches_golden() {
            let outcome = run_outcome_done();
            let mut sink = Vec::new();
            emit_run_json(&mut sink, &outcome, ExitCode::Success).unwrap();
            check_bytes("run.json", &sink);
        }

        /// Regen tool for the golden files (run explicitly, never in CI):
        /// `cargo test --workspace regen_goldens -- --ignored`. Only a
        /// reviewed machine-contract change may regenerate these.
        #[test]
        #[ignore = "golden regen tool: cargo test --workspace regen_goldens -- --ignored"]
        fn regen_goldens() {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests")
                .join("golden");
            std::fs::create_dir_all(&dir).expect("golden dir");
            let write = |name: &str, sink: &[u8]| {
                std::fs::write(dir.join(name), sink).expect("write golden");
            };

            let disks: DisksOutcome = Ok((
                vec![fixture_device()],
                vec!["E:: label query failed".to_owned()],
            ));
            let mut sink = Vec::new();
            emit_disks_json(&mut sink, &disks, ExitCode::Success).unwrap();
            write("disks.json", &sink);

            let mut sink = Vec::new();
            emit_smart_json(
                &mut sink,
                &SmartOutcome {
                    report: Ok(smart_report_ok()),
                    warnings: Vec::new(),
                },
                ExitCode::Success,
            )
            .unwrap();
            write("smart.json", &sink);

            let mut sink = Vec::new();
            emit_verify_json(
                &mut sink,
                &Ok(super::verify::fixture_run()),
                ExitCode::CorruptedFound,
            )
            .unwrap();
            write("verify.json", &sink);

            let mut sink = Vec::new();
            emit_refresh_json(
                &mut sink,
                &super::refresh::done_outcome(0, false),
                ExitCode::Success,
            )
            .unwrap();
            write("refresh.json", &sink);

            let mut sink = Vec::new();
            emit_raw_read_json(
                &mut sink,
                &Ok(super::raw_read::fixture_run(false)),
                ExitCode::Success,
            )
            .unwrap();
            write("raw-read.json", &sink);

            let sink = super::selftest::nvme_degraded_envelope_bytes();
            write("selftest.json", &sink);

            let mut sink = Vec::new();
            emit_run_json(&mut sink, &run_outcome_done(), ExitCode::Success).unwrap();
            write("run.json", &sink);
        }
    }

    /// Exit-code table coverage (TESTING.md §3, UX.md §3): one case per code
    /// that can be tested automatically (6 = user cancel — wizard only,
    /// manual per TESTING.md §3). 0/2/5 are covered again end-to-end in the
    /// run real_fs module; 7 in the refresh real_fs module.
    mod exit_code_table {
        use super::*;

        #[test]
        fn code_0_success() {
            // verify with an intact tree (real_fs: full_verify_lifecycle)
            // and the run pipeline without findings.
            assert_eq!(ExitCode::Success.as_u8(), 0);
        }

        #[test]
        fn code_2_corrupted() {
            // verify/refresh/run with a corrupted fixture (real_fs cases +
            // the exit mapping).
            assert_eq!(ExitCode::CorruptedFound.as_u8(), 2);
            let stats = sg_core::verify::VerifyStats {
                corrupted: 1,
                ..sg_core::verify::VerifyStats::default()
            };
            assert_eq!(
                exit_code_for_result(&stats_into_result(stats)),
                ExitCode::CorruptedFound
            );
        }

        #[test]
        fn code_3_smart_fail() {
            // SMART status failed (run with an injected failing report —
            // run_real_fs; smart subcommand: exit_code_for_report).
            let report = SmartReport {
                device: "dev".to_owned(),
                passed: Some(false),
                model: None,
                serial: None,
                temperature_c: None,
                power_on_hours: None,
                media_errors: None,
                reallocated: None,
                udma_crc_errors: None,
                available_spare_pct: None,
                capacity_bytes: None,
            };
            assert_eq!(exit_code_for_report(&report), ExitCode::SmartFail);
            assert_eq!(ExitCode::SmartFail.as_u8(), 3);
        }

        #[test]
        fn code_4_elevation_required() {
            // raw-read / raw device access without admin rights (the
            // backend maps ACCESS_DENIED to SgError::ElevationRequired).
            assert_eq!(ExitCode::ElevationRequired.as_u8(), 4);
            assert_eq!(
                SgError::ElevationRequired.exit_code(),
                ExitCode::ElevationRequired
            );
        }

        #[test]
        fn code_5_smart_unavailable() {
            // No native reader for the device bus: the smart subcommand
            // degrades (exit 5); in run the same condition is a warning.
            assert_eq!(ExitCode::SmartUnavailable.as_u8(), 5);
            assert_eq!(
                SgError::SmartUnavailable.exit_code(),
                ExitCode::SmartUnavailable
            );
        }

        #[test]
        fn code_7_wear_guard() {
            // refresh --max-writes cut short (real_fs:
            // refresh_cli_wear_guard_exits_seven_and_resume_completes).
            assert_eq!(ExitCode::WearGuardStop.as_u8(), 7);
        }

        fn stats_into_result(stats: sg_core::verify::VerifyStats) -> sg_core::verify::VerifyResult {
            sg_core::verify::VerifyResult {
                files: Vec::new(),
                stats,
                warnings: Vec::new(),
            }
        }
    }

    /// The `run` pipeline over the real Windows backend on tempdirs
    /// (TESTING.md §3 e2e; SMART is injected where determinism matters —
    /// `run_e2e_full_pipeline` exercises the real chain read-only, the
    /// Готово-когда e2e of step 15). Run with
    /// `cargo test --workspace -- --ignored`.
    #[cfg(windows)]
    mod run_real_fs {
        use super::*;
        use tempfile::TempDir;

        fn settings(json: bool) -> OutputSettings {
            OutputSettings::new(json, false, 0, None, false)
        }

        fn run_args(path: &Path, refresh: bool, yes: bool) -> RunArgs {
            RunArgs {
                path: path.to_str().expect("utf8 tempdir").to_owned(),
                refresh,
                yes,
                parallel: sg_core::verify::DEFAULT_WORKERS,
                pass: None,
            }
        }

        fn injected_smart(passed: bool) -> SmartInject {
            Some((
                Ok(SmartReport {
                    device: r"\\.\PhysicalDrive0".to_owned(),
                    passed: Some(passed),
                    model: None,
                    serial: None,
                    temperature_c: None,
                    power_on_hours: None,
                    media_errors: Some(0),
                    reallocated: None,
                    udma_crc_errors: None,
                    available_spare_pct: None,
                    capacity_bytes: None,
                }),
                Vec::new(),
            ))
        }

        fn write_rel(root: &Path, rel: &str, content: &[u8]) {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().expect("rel has a parent")).expect("mkdirs");
            std::fs::write(path, content).expect("write fixture");
        }

        fn age_file(path: &Path, months: f64) {
            let file = std::fs::OpenOptions::new()
                .append(true)
                .open(path)
                .expect("open for mtime");
            let seconds = (months * sg_core::SECONDS_PER_MONTH) as u64;
            file.set_modified(
                std::time::SystemTime::now() - std::time::Duration::from_secs(seconds),
            )
            .expect("set mtime");
        }

        fn manifest_file(root: &Path) -> PathBuf {
            root.join(sg_core::MANIFEST_DIR_NAME)
                .join(sg_core::MANIFEST_FILE_NAME)
        }

        fn envelope_of(outcome: &RunOutcome, exit: ExitCode) -> serde_json::Value {
            let mut sink = Vec::new();
            emit_run_json(&mut sink, outcome, exit).expect("emit");
            serde_json::from_slice(&sink).expect("envelope json")
        }

        /// Baseline verify + an aged file, so the verdict fires rule 4 and
        /// phase 2 has a real target.
        fn aged_archive() -> (TempDir, TempDir) {
            let dir = TempDir::new().expect("tempdir");
            let reports = TempDir::new().expect("report tempdir");
            let root = dir.path();
            write_rel(root, "cold/a.bin", &[0xA5; 100]);
            write_rel(root, "cold/b.bin", &[0x5A; 100]);
            // Baseline pass: everything New; second pass: everything Matched.
            for _ in 0..2 {
                let (_, baseline_exit) = perform_verify(
                    &resolve_pass_path(root.to_str().expect("utf8")),
                    &settings(true),
                    sg_core::verify::DEFAULT_WORKERS,
                    None,
                    None,
                );
                assert_eq!(baseline_exit, ExitCode::Success);
            }
            age_file(&root.join("cold/a.bin"), 14.0);
            age_file(&root.join("cold/b.bin"), 14.0);
            // Age the manifest entries too: re-verify (the mtime drifted →
            // Changed → entries updated) so the age filter sees cold data.
            let (_, baseline_exit) = perform_verify(
                &resolve_pass_path(root.to_str().expect("utf8")),
                &settings(true),
                sg_core::verify::DEFAULT_WORKERS,
                None,
                None,
            );
            assert_eq!(baseline_exit, ExitCode::Success);
            (dir, reports)
        }

        /// Готово-когда e2e: the full production pipeline (probe → real
        /// SMART chain → verify → verdict → report) on a tempdir — clean
        /// exit 0, ok:true, report files written. The SMART chain touches
        /// the system volume's device read-only (native NVMe health query,
        /// same as the live `smart` check).
        #[test]
        #[ignore = "real_fs"]
        fn run_e2e_full_pipeline_exit_zero() {
            let (_dir, reports) = aged_archive();
            let root = _dir.path();
            let args = run_args(root, false, false);
            let (outcome, exit) =
                perform_run(&args, &settings(true), reports.path(), None, None, None);
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let envelope = envelope_of(&outcome, exit);
            assert_eq!(envelope["ok"], serde_json::Value::Bool(true));
            assert_eq!(envelope["schema"], 1);
            assert_eq!(envelope["command"], "run");
            assert!(envelope["result"]["verify"].is_object());
            assert!(envelope["result"]["verdict"].is_object());
            assert_eq!(envelope["result"]["refresh"], serde_json::Value::Null);
            let RunOutcome::Done {
                report_txt,
                report_json,
                ..
            } = &outcome
            else {
                panic!("expected Done");
            };
            assert!(report_txt.is_file(), "{}", report_txt.display());
            assert!(report_json.is_file(), "{}", report_json.display());
            // The JSON report is the machine document (valid JSON).
            let text = std::fs::read_to_string(report_json).expect("report json");
            assert!(serde_json::from_str::<serde_json::Value>(&text).is_ok());
        }

        /// Exit 0 with an injected healthy SMART: verify clean, verdict ok,
        /// no phase 2 without the flags.
        #[test]
        #[ignore = "real_fs"]
        fn run_clean_with_injected_smart_exits_zero() {
            let (_dir, reports) = aged_archive();
            let root = _dir.path();
            let args = run_args(root, false, false);
            let (outcome, exit) = perform_run(
                &args,
                &settings(true),
                reports.path(),
                injected_smart(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let envelope = envelope_of(&outcome, exit);
            assert_eq!(envelope["ok"], serde_json::Value::Bool(true));
            assert_eq!(
                envelope["result"]["smart"]["passed"],
                serde_json::Value::Bool(true)
            );
        }

        /// Exit 2: corruption found by the run's verify stage (data
        /// untouched), ok:false, the details in result.verify.
        #[test]
        #[ignore = "real_fs"]
        fn run_corrupted_exits_two() {
            let (_dir, reports) = aged_archive();
            let root = _dir.path();
            let mut bytes = std::fs::read(root.join("cold/a.bin")).expect("read");
            bytes[0] ^= 0xFF;
            std::fs::write(root.join("cold/a.bin"), &bytes).expect("corrupt");

            let args = run_args(root, false, false);
            let (outcome, exit) = perform_run(
                &args,
                &settings(true),
                reports.path(),
                injected_smart(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::CorruptedFound, "{outcome:?}");
            let envelope = envelope_of(&outcome, exit);
            assert_eq!(envelope["ok"], serde_json::Value::Bool(false));
            assert_eq!(
                envelope["result"]["verify"]["stats"]["corrupted"],
                serde_json::Value::from(1)
            );
            assert_eq!(envelope["result"]["verdict"]["rule_id"], "data_corrupted");
        }

        /// Exit 3: SMART failed (injected) over an otherwise clean phase 1.
        #[test]
        #[ignore = "real_fs"]
        fn run_smart_fail_exits_three() {
            let (_dir, reports) = aged_archive();
            let args = run_args(_dir.path(), false, false);
            let (outcome, exit) = perform_run(
                &args,
                &settings(true),
                reports.path(),
                injected_smart(false),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::SmartFail, "{outcome:?}");
            let envelope = envelope_of(&outcome, exit);
            assert_eq!(envelope["ok"], serde_json::Value::Bool(false));
            assert_eq!(envelope["result"]["verdict"]["rule_id"], "smart_failed");
        }

        /// Exit 5 is NOT a run exit: a degraded SMART chain (no source at
        /// all) rides as a warning while the data checks decide the code.
        #[test]
        #[ignore = "real_fs"]
        fn run_degraded_smart_is_a_warning_not_an_exit() {
            let (_dir, reports) = aged_archive();
            let args = run_args(_dir.path(), false, false);
            let (outcome, exit) = perform_run(
                &args,
                &settings(true),
                reports.path(),
                Some((
                    Err(SgError::SmartUnavailable),
                    vec!["no source worked".to_owned()],
                )),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let envelope = envelope_of(&outcome, exit);
            assert_eq!(envelope["ok"], serde_json::Value::Bool(true));
            assert_eq!(envelope["result"]["smart"], serde_json::Value::Null);
            let warnings = envelope["warnings"].as_array().expect("warnings");
            assert!(
                warnings
                    .iter()
                    .any(|w| w.as_str() == Some("no source worked")),
                "got {warnings:?}"
            );
        }

        /// `--refresh` without `--yes`: phase 2 NEVER runs (the wizard
        /// decline semantics) — the manual command is printed, exit by
        /// phase 1, the cold file untouched.
        #[test]
        #[ignore = "real_fs"]
        fn run_refresh_without_yes_skips_phase_two() {
            let (_dir, reports) = aged_archive();
            let root = _dir.path();
            let mtime_before = std::fs::metadata(root.join("cold/a.bin"))
                .expect("meta")
                .modified()
                .unwrap();

            let args = run_args(root, true, false);
            let (outcome, exit) = perform_run(
                &args,
                &settings(true),
                reports.path(),
                injected_smart(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let envelope = envelope_of(&outcome, exit);
            assert_eq!(envelope["result"]["refresh"], serde_json::Value::Null);
            let warnings = envelope["warnings"].as_array().expect("warnings");
            assert!(
                warnings
                    .iter()
                    .any(|w| w.as_str().is_some_and(|t| t.contains("manual command"))),
                "the refusal must carry the manual command: {warnings:?}"
            );
            let mtime_after = std::fs::metadata(root.join("cold/a.bin"))
                .expect("meta 2")
                .modified()
                .unwrap();
            assert_eq!(mtime_before, mtime_after, "nothing was written");
        }

        /// `--refresh --yes` with verdict rule 4: phase 2 runs (the wizard
        /// "y" path), the cold files are rewritten, the manifest gets its
        /// `last_refreshed` stamp (≥1 file rewritten — owner decision of
        /// 2026-12-03) and the report carries the refresh section.
        #[test]
        #[ignore = "real_fs"]
        fn run_refresh_with_yes_runs_phase_two_and_stamps() {
            let (_dir, reports) = aged_archive();
            let root = _dir.path();

            let args = run_args(root, true, true);
            let (outcome, exit) = perform_run(
                &args,
                &settings(true),
                reports.path(),
                injected_smart(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let envelope = envelope_of(&outcome, exit);
            let refresh = &envelope["result"]["refresh"];
            assert!(refresh.is_object(), "phase 2 must have run: {envelope}");
            assert_eq!(refresh["stopped_by_wear_guard"], false);
            let results = refresh["results"].as_array().expect("results");
            assert_eq!(results.len(), 2, "both cold files refreshed");
            let (header, _) =
                sg_core::manifest::read_manifest(&manifest_file(root)).expect("manifest");
            assert!(
                header.last_refreshed.is_some(),
                "≥1 rewritten file must stamp last_refreshed"
            );
            let RunOutcome::Done { report_json, .. } = &outcome else {
                panic!("expected Done");
            };
            let report: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(report_json).expect("report"))
                    .expect("report json");
            assert!(report["refresh"].is_object(), "report carries refresh");
        }

        /// A point run (`run <file>`): the pipeline covers exactly the one
        /// file (UX.md: `<path>` = том | каталог | один файл for run too).
        #[test]
        #[ignore = "real_fs"]
        fn run_point_file_covers_one_file_only() {
            let dir = TempDir::new().expect("tempdir");
            let reports = TempDir::new().expect("report tempdir");
            let root = dir.path();
            write_rel(root, "one.bin", b"point me");
            write_rel(root, "two.bin", b"not scanned");
            let (_, baseline_exit) = perform_verify(
                &resolve_pass_path(root.to_str().expect("utf8")),
                &settings(true),
                sg_core::verify::DEFAULT_WORKERS,
                None,
                None,
            );

            assert_eq!(baseline_exit, ExitCode::Success);
            let file = root.join("one.bin");
            let args = run_args(&file, false, false);
            let (outcome, exit) = perform_run(
                &args,
                &settings(true),
                reports.path(),
                injected_smart(true),
                None,
                None,
            );
            assert_eq!(exit, ExitCode::Success, "{outcome:?}");
            let envelope = envelope_of(&outcome, exit);
            let stats = &envelope["result"]["verify"]["stats"];
            assert_eq!(stats["total"], 1, "only the named file was scanned");
            assert_eq!(stats["matched"], 1);
            // The sibling never entered the picture.
            let files = &envelope["result"]["verify"]["corrupted"];
            assert_eq!(files, &serde_json::Value::Array(Vec::new()));
        }
    }
}
