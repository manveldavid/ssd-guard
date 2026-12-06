//! Verdict engine (VERDICT.md): turns SMART and verify evidence into a
//! status, a rule id, collected facts and a recommendation.
//!
//! This module is a PURE function: [`evaluate`] takes a [`VerdictInput`]
//! snapshot and returns a [`Verdict`]; there is no filesystem, subprocess or
//! clock access here (callers compute ages and pass them in as months).
//! Rule order, thresholds and the machine form follow VERDICT.md exactly:
//! the first matched rule (priority 1 → 2 → 3 → baseline → 4 → 5 → 6) fixes
//! status / rule_id / recommendation, while facts are collected from every
//! fired rule and from every available input section (the machine-form
//! example in VERDICT.md shows summary facts next to the fired rule).
//!
//! Not wired yet (later steps, per the plan): SMART error-growth deltas and
//! the "temperature above threshold on both passes" refinement need a
//! previous-pass input (step 14); the refresh duration estimator fills
//! `estimated_seconds` (step 13); CLI flags overriding the thresholds arrive
//! with `run` (step 15).

use serde::Serialize;

use crate::passes::PassFacts;
use crate::smart::SmartReport;
use crate::verify::{VerifyResult, VerifyStats};

/// Rule ids of the VERDICT.md table (stable machine identifiers).
pub const RULE_SMART_FAILED: &str = "smart_failed";
pub const RULE_DATA_CORRUPTED: &str = "data_corrupted";
pub const RULE_SMART_WORN: &str = "smart_worn";
pub const RULE_REFRESH_RECOMMENDED: &str = "refresh_recommended";
pub const RULE_REFRESH_RECENT: &str = "refresh_recent";
pub const RULE_ALL_GOOD: &str = "all_good";

/// First-run outcome (VERDICT.md "data_age rules"; owner decision of
/// 2026-12-04): a fresh manifest was created — the verdict says there is no
/// prior verification data and OFFERS the rewrite (Attention / refresh).
pub const RULE_BASELINE_CREATED: &str = "baseline_created";

/// Fact kinds of the machine form (VERDICT.md).
pub const FACT_SMART: &str = "smart";
pub const FACT_VERIFY: &str = "verify";
pub const FACT_AGE: &str = "age";
/// Pass-coverage fact (owner feature "Продолжить", 2026-12-06, requirement
/// 5: the owner must SEE the fact of full read/rewrite coverage — «проход
/// от <дата>, N из M файлов»).
pub const FACT_PASS: &str = "pass";

/// Overall verdict status (VERDICT.md "Statuses"); serialized lowercase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictStatus {
    /// Nothing needs to be done.
    Ok,
    /// An (non-urgent) action is recommended.
    Attention,
    /// Urgent: data at risk or a dying drive.
    Critical,
}

impl VerdictStatus {
    /// Stable machine string of the status (machine form of VERDICT.md).
    pub fn as_str(&self) -> &'static str {
        match self {
            VerdictStatus::Ok => "ok",
            VerdictStatus::Attention => "attention",
            VerdictStatus::Critical => "critical",
        }
    }
}

impl Serialize for VerdictStatus {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// One evidence line of the machine form: a kind (`smart` | `verify` | `age`)
/// plus a human-readable English text (localization is a later step).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Fact {
    /// Evidence source: `smart`, `verify` or `age`.
    pub kind: String,
    /// Human-readable English text (deterministic, golden-tested).
    pub text: String,
}

/// Action the verdict recommends (machine form of VERDICT.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictAction {
    /// Nothing to do.
    None,
    /// Run phase 2 (in-place NAND refresh).
    Refresh,
    /// Migrate the data to another drive.
    Migrate,
    /// Restore the corrupted files from the backup copy.
    RestoreFromBackup,
}

impl VerdictAction {
    /// Stable machine string of the action (machine form of VERDICT.md).
    pub fn as_str(&self) -> &'static str {
        match self {
            VerdictAction::None => "none",
            VerdictAction::Refresh => "refresh",
            VerdictAction::Migrate => "migrate",
            VerdictAction::RestoreFromBackup => "restore_from_backup",
        }
    }
}

impl Serialize for VerdictAction {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The `recommendation` object of the machine form.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Recommendation {
    /// Recommended action.
    pub action: VerdictAction,
    /// Ready-to-copy command line, when one applies (rule 4 and a known
    /// root); `null` otherwise.
    pub command: Option<String>,
    /// Estimated refresh duration in seconds; the estimator is step 13,
    /// so this stays `null` for now.
    pub estimated_seconds: Option<u64>,
}

impl Recommendation {
    /// A recommendation with no command and no estimates (everything but
    /// rule 4; the estimator of step 13 will fill the optionals later).
    fn new(action: VerdictAction, command: Option<String>) -> Self {
        Self {
            action,
            command,
            estimated_seconds: None,
        }
    }
}

/// The full verdict (machine form of VERDICT.md).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Verdict {
    /// Overall status.
    pub status: VerdictStatus,
    /// Id of the rule that fixed the status (first match by priority).
    pub rule_id: String,
    /// Facts of all fired rules plus observations of every input section.
    pub facts: Vec<Fact>,
    /// What the user is recommended to do.
    pub recommendation: Recommendation,
}

/// Thresholds of the VERDICT.md table (v1 defaults; CLI flags override them
/// from step 15).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VerdictThresholds {
    /// Data age that triggers rule 4 (`--age`, default 6 months).
    pub age_months: f64,
    /// A refresh more recent than this makes rule 5 fire (`1 month`).
    pub fresh_refresh_months: f64,
    /// Temperature above which rule 3 fires (`--temp-threshold`, > 60 °C).
    pub temp_c: f64,
    /// `available_spare` below which rule 3 fires ("below the threshold").
    /// VERDICT.md leaves the exact value open; 10% is the fixed v1 default
    /// (NVMe spec's warning threshold), CLI flags may override from step 15.
    pub spare_pct: f64,
}

impl Default for VerdictThresholds {
    fn default() -> Self {
        Self {
            age_months: 6.0,
            fresh_refresh_months: 1.0,
            temp_c: 60.0,
            spare_pct: 10.0,
        }
    }
}

/// Everything [`evaluate`] needs, precomputed by the caller (no IO here):
/// age values are passed in as fractional months, `files_in_baseline` is the
/// manifest entry count before the pass (`None` = no previous manifest) and
/// `root` is the scan root used to render the rule-4 command.
#[derive(Debug, Clone, PartialEq)]
pub struct VerdictInput {
    /// SMART report of the pass; `None` when the native query was unavailable.
    pub smart: Option<SmartReport>,
    /// Verify result of the pass; `None` when verify did not run.
    pub verify: Option<VerifyResult>,
    /// Age of the last refresh (manifest `last_refreshed`), fractional
    /// months. `None` = no rewrite on record (owner decision of
    /// 2026-12-04: the rewrite schedule counts ONLY from the manifest's
    /// last-refresh date — file mtimes are unreliable, e.g. a 1970 epoch
    /// stamp is just an unfilled date, and produced an absurd "файлы не
    /// перезаписывались 683 месяцев").
    pub last_refresh_months_ago: Option<f64>,
    /// Number of entries in the baseline manifest; `None` = first run.
    pub files_in_baseline: Option<u64>,
    /// Pass-store coverage of the verify (read) pass — owner feature of
    /// 2026-12-06. `None` = no store data (a point run, a foreign manifest,
    /// or a volume last touched by a pre-store binary).
    pub verify_pass: Option<PassFacts>,
    /// Pass-store coverage of the refresh (rewrite) pass; when phase 2 did
    /// not run in this session, the caller supplies the latest refresh pass
    /// recorded in the store, so the coverage of the LAST pass stays
    /// visible.
    pub refresh_pass: Option<PassFacts>,
    /// Scan root for the rule-4 `command`; `None` renders `command: null`.
    pub root: Option<String>,
    /// Thresholds (VERDICT.md table "Threshold values").
    pub thresholds: VerdictThresholds,
}

/// Formats a fractional month/percent value for fact texts and commands:
/// integral values print without the decimal part (`14`, `6`), fractional
/// ones keep Rust's shortest round-trip form (`0.5`).
fn fmt_num(value: f64) -> String {
    format!("{}", value)
}

/// Formats an optional counter for fact texts (`n/a` when absent).
fn fmt_counter(value: Option<u64>) -> String {
    value.map_or_else(|| "n/a".to_owned(), |v| v.to_string())
}

/// Builds a fact from static kind and text.
fn fact(kind: &str, text: String) -> Fact {
    Fact {
        kind: kind.to_owned(),
        text,
    }
}

/// The SMART observation fact ("media_errors=0"; the wear= clause was
/// removed by the owner decision of 2026-12-04 — see [`smart_worn`]);
/// absent values render as `n/a`.
fn smart_summary_fact(smart: &SmartReport) -> Fact {
    fact(
        FACT_SMART,
        format!("media_errors={}", fmt_counter(smart.media_errors)),
    )
}

/// The verify observation fact ("1042137 matched, 0 corrupted" per the
/// machine form example).
fn verify_summary_fact(stats: &VerifyStats) -> Fact {
    fact(
        FACT_VERIFY,
        format!("{} matched, {} corrupted", stats.matched, stats.corrupted),
    )
}

/// Rule 3 condition: `available_spare` below the threshold or an
/// over-temperature report. The wear clause was removed by the owner
/// decision of 2026-12-04: SATA drives report Wear_Leveling_Count in
/// vendor-packed form that cannot be interpreted without per-vendor tables,
/// so a wear reading cannot be processed honestly on most drives.
///
/// VERDICT.md refines the temperature clause to "above the threshold on both
/// passes" and rule 1 to "or growth of media/reallocated errors since the
/// previous pass"; both need the previous SMART pass as an extra input field,
/// which arrives with step 14 — the single-pass form is implemented here.
fn smart_worn(smart: &SmartReport, t: &VerdictThresholds) -> bool {
    let spare_low = matches!(smart.available_spare_pct, Some(s) if (s as f64) < t.spare_pct);
    let temp_high = matches!(smart.temperature_c, Some(c) if (c as f64) > t.temp_c);
    spare_low || temp_high
}

/// Evaluates the VERDICT.md rules over the input. Pure; see the module docs
/// for the priority order and the fact-collection policy.
pub fn evaluate(input: &VerdictInput) -> Verdict {
    let smart = input.smart.as_ref();
    let stats = input.verify.as_ref().map(|v| &v.stats);
    let t = &input.thresholds;

    // Rule conditions in priority order (VERDICT.md table).
    // 1: smart_status.passed == false (error-growth delta: see step 14 note).
    let smart_failed = matches!(smart, Some(s) if s.passed == Some(false));
    // 2: at least one Corrupted file.
    let data_corrupted = matches!(stats, Some(s) if s.corrupted > 0);
    // 3: worn / low spare / hot.
    let worn = matches!(smart, Some(s) if smart_worn(s, t));
    // Baseline (first run): no previous manifest (VERDICT.md "data_age
    // rules"). Skipped entries (system/hidden in root, reparse, locked, …)
    // exist on every real volume, so the only requirement is the absent
    // prior manifest — the old `new == total` guard (step 10) made the
    // rule silent on real disks (owner finding 2026-12-04: 572 538 new +
    // 219 116 skipped ⇒ a false "all_good" without the phase-2 offer).
    let baseline = input.verify.is_some() && input.files_in_baseline.is_none();
    // 5: refreshed recently.
    let refresh_recent = matches!(input.last_refresh_months_ago,
        Some(months) if months < t.fresh_refresh_months);
    // 4: the rewrite term has expired and the drive is healthy (rules 1-3
    // silent, not a baseline, no fresh refresh — VERDICT.md "Взаимодействие
    // 4 и 5" (owner decision): rule 5 reports "data is fresh" instead).
    // The term counts from the manifest's last refresh (owner decision of
    // 2026-12-04: NOT from file mtimes — unfilled dates read as 1970 and
    // made the age absurd). No rewrite on record (`None`) = the term is
    // overdue by definition: the disk has never been rewritten under our
    // watch, which is exactly the cold-charge case rule 4 exists for.
    let refresh_due = match input.last_refresh_months_ago {
        None => true,
        Some(months) => months >= t.age_months,
    };
    let refresh_recommended = input.verify.is_some()
        && !smart_failed
        && !data_corrupted
        && !worn
        && !baseline
        && !refresh_recent
        && refresh_due;

    let baseline_selected = baseline && !smart_failed && !data_corrupted && !worn;

    // First match fixes status / rule_id / recommendation.
    let (status, rule_id, recommendation) = if smart_failed {
        (
            VerdictStatus::Critical,
            RULE_SMART_FAILED,
            Recommendation::new(VerdictAction::Migrate, None),
        )
    } else if data_corrupted {
        (
            VerdictStatus::Critical,
            RULE_DATA_CORRUPTED,
            Recommendation::new(VerdictAction::RestoreFromBackup, None),
        )
    } else if worn {
        (
            VerdictStatus::Attention,
            RULE_SMART_WORN,
            Recommendation::new(VerdictAction::Migrate, None),
        )
    } else if baseline_selected {
        // First run (owner decision of 2026-12-04): there is no prior
        // verification history, so the verdict must say so and OFFER the
        // rewrite — the drive may have lain unpowered long enough for cell
        // charge to weaken even while every read still succeeds today. The
        // decision stays with the user (the wizard's phase 2 defaults to N).
        // `--all`: a fresh baseline has no age history to filter by, the
        // offer covers everything the pass verified.
        let command = input
            .root
            .as_ref()
            .map(|root| format!("ssd-guard refresh {root} --all"));
        (
            VerdictStatus::Attention,
            RULE_BASELINE_CREATED,
            Recommendation::new(VerdictAction::Refresh, command),
        )
    } else if refresh_recommended {
        // `--all`: the rewrite schedule is per-volume (owner decision of
        // 2026-12-04) — when the term is due, the offer covers everything
        // the manifest verified, not an mtime-filtered subset (mtimes are
        // unreliable: unfilled dates read as 1970).
        let command = input
            .root
            .as_ref()
            .map(|root| format!("ssd-guard refresh {root} --all"));
        (
            VerdictStatus::Attention,
            RULE_REFRESH_RECOMMENDED,
            Recommendation::new(VerdictAction::Refresh, command),
        )
    } else if refresh_recent {
        (
            VerdictStatus::Ok,
            RULE_REFRESH_RECENT,
            Recommendation::new(VerdictAction::None, None),
        )
    } else {
        (
            VerdictStatus::Ok,
            RULE_ALL_GOOD,
            Recommendation::new(VerdictAction::None, None),
        )
    };

    // Facts: observations of every available input section (the machine-form
    // example carries them next to the fired rule) plus the fired rules' own
    // facts — "facts of all fired rules" (VERDICT.md).
    let mut facts = Vec::new();
    if let Some(s) = smart {
        facts.push(smart_summary_fact(s));
        if smart_failed {
            facts.push(fact(FACT_SMART, "smart_status.passed=false".to_owned()));
        }
    }
    if let Some(s) = stats {
        if baseline_selected {
            facts.push(fact(FACT_VERIFY, "no prior verification data".to_owned()));
            facts.push(fact(
                FACT_VERIFY,
                format!("baseline created: {} files", s.new),
            ));
        } else {
            facts.push(verify_summary_fact(s));
        }
    }
    // Rewrite schedule facts (owner decision of 2026-12-04: the schedule
    // rides on the manifest `last_refreshed`, not on file mtimes).
    match input.last_refresh_months_ago {
        Some(months) => facts.push(fact(
            FACT_AGE,
            format!("last_refresh_months_ago={}", fmt_num(months)),
        )),
        None if refresh_recommended => {
            facts.push(fact(FACT_AGE, "no rewrite on record".to_owned()));
        }
        None => {}
    }
    // Pass-coverage facts (owner requirement 5 of 2026-12-06): «проход от
    // <дата>, N из M файлов» for both phases. Conditional on store data —
    // the machine form stays byte-identical for inputs without a pass
    // store, so the golden documents are untouched.
    if let Some(pass) = &input.verify_pass {
        facts.push(fact(
            FACT_PASS,
            format!(
                "verify pass from {}: {}/{} files",
                pass.date, pass.stamped, pass.total
            ),
        ));
    }
    if let Some(pass) = &input.refresh_pass {
        facts.push(fact(
            FACT_PASS,
            format!(
                "refresh pass from {}: {}/{} files",
                pass.date, pass.stamped, pass.total
            ),
        ));
    }

    Verdict {
        status,
        rule_id: rule_id.to_owned(),
        facts,
        recommendation,
    }
}

/// Renders the verdict into the exact machine form of VERDICT.md (the same
/// value the report step embeds into the `verdict` field). Key order follows
/// serde_json's stable sorted-map order, like every other golden document.
pub fn to_json(verdict: &Verdict) -> serde_json::Value {
    serde_json::to_value(verdict).expect("Verdict serialization cannot fail")
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::Duration;

    use crate::verify::VerifyCategory;

    /// A minimal SMART report; extra fields are set by the tests that need
    /// them (`..`-update on the returned value).
    fn smart_report(passed: Option<bool>) -> SmartReport {
        SmartReport {
            device: "\\\\.\\PhysicalDrive0".to_owned(),
            passed,
            model: None,
            serial: None,
            temperature_c: None,
            power_on_hours: None,
            media_errors: Some(0),
            reallocated: None,
            udma_crc_errors: None,
            available_spare_pct: None,
            capacity_bytes: None,
        }
    }

    /// A verify result from raw counters (`files` is not needed by the
    /// engine — facts come from `stats`).
    fn verify_result(stats: VerifyStats) -> VerifyResult {
        VerifyResult {
            files: Vec::new(),
            stats,
            warnings: Vec::new(),
        }
    }

    fn stats(total: u64, matched: u64, new: u64, corrupted: u64) -> VerifyStats {
        VerifyStats {
            total,
            matched,
            new,
            corrupted,
            ..VerifyStats::default()
        }
    }

    /// Default input builder; tests tweak the returned value in place.
    fn input(smart: Option<SmartReport>, verify: Option<VerifyResult>) -> VerdictInput {
        VerdictInput {
            smart,
            verify,
            last_refresh_months_ago: None,
            files_in_baseline: None,
            verify_pass: None,
            refresh_pass: None,
            root: None,
            thresholds: VerdictThresholds::default(),
        }
    }

    fn fact_texts<'a>(verdict: &'a Verdict, kind: &str) -> Vec<&'a str> {
        verdict
            .facts
            .iter()
            .filter(|f| f.kind == kind)
            .map(|f| f.text.as_str())
            .collect()
    }

    /// Asserts the file category helper stays coherent with the stats the
    /// tests feed in (matched/new/corrupted are what the rules read).
    #[test]
    fn category_codes_cover_rule_relevant_categories() {
        assert_eq!(VerifyCategory::Matched.code(), "matched");
        assert_eq!(VerifyCategory::New.code(), "new");
        assert_eq!(VerifyCategory::Corrupted.code(), "corrupted");
    }

    /// Rule 1: SMART failed -> Critical, migrate, passed=false fact.
    #[test]
    fn rule_1_smart_failed_is_critical_migrate() {
        let input = input(Some(smart_report(Some(false))), None);
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Critical);
        assert_eq!(verdict.rule_id, RULE_SMART_FAILED);
        assert_eq!(verdict.recommendation.action, VerdictAction::Migrate);
        assert_eq!(verdict.recommendation.command, None);
        assert!(fact_texts(&verdict, FACT_SMART).contains(&"smart_status.passed=false"));
    }

    /// Pass-coverage facts (owner requirement 5 of 2026-12-06): the
    /// store-backed coverage of both phases becomes kind="pass" facts
    /// («проход от <дата>, N из M файлов»); a store-less input has none —
    /// the machine form stays unchanged.
    #[test]
    fn pass_facts_become_kind_pass_and_are_absent_without_store_data() {
        // Without store data: no pass facts at all.
        let plain = evaluate(
            &input(None, Some(verify_result(stats(3, 3, 0, 0)))).with_files_in_baseline(3),
        );
        assert!(fact_texts(&plain, FACT_PASS).is_empty());

        // With store data: one fact per phase, in phase order, with the
        // date and the stamped/total figures.
        let mut store_input =
            input(None, Some(verify_result(stats(3, 3, 0, 0)))).with_files_in_baseline(3);
        store_input.verify_pass = Some(PassFacts {
            phase: crate::passes::PassPhase::Verify,
            date: "2027-01-01T00:00:00Z".to_owned(),
            stamped: 2,
            total: 3,
            complete: false,
        });
        store_input.refresh_pass = Some(PassFacts {
            phase: crate::passes::PassPhase::Refresh,
            date: "2027-01-02T00:00:00Z".to_owned(),
            stamped: 3,
            total: 3,
            complete: true,
        });
        let verdict = evaluate(&store_input);
        let texts = fact_texts(&verdict, FACT_PASS);
        assert_eq!(texts.len(), 2, "one fact per phase: {texts:?}");
        assert_eq!(texts[0], "verify pass from 2027-01-01T00:00:00Z: 2/3 files");
        assert_eq!(
            texts[1],
            "refresh pass from 2027-01-02T00:00:00Z: 3/3 files"
        );
    }

    /// Rule 2: corrupted files -> Critical, restore from backup, the fact
    /// text carries the corrupted count N.
    #[test]
    fn rule_2_data_corrupted_is_critical_restore() {
        let input = input(None, Some(verify_result(stats(5, 3, 0, 2)))).with_files_in_baseline(5);
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Critical);
        assert_eq!(verdict.rule_id, RULE_DATA_CORRUPTED);
        assert_eq!(
            verdict.recommendation.action,
            VerdictAction::RestoreFromBackup
        );
        assert!(fact_texts(&verdict, FACT_VERIFY).contains(&"3 matched, 2 corrupted"));
    }

    /// Rule 3: the low spare / temperature clauses fire. The wear clause was
    /// removed (owner decision of 2026-12-04: vendor-packed SATA readings
    /// cannot be interpreted without per-vendor tables).
    #[test]
    fn rule_3_smart_worn_thresholds() {
        // Low available spare (< 10) fires.
        let mut smart = smart_report(Some(true));
        smart.available_spare_pct = Some(9);
        let verdict = evaluate(&input(Some(smart), None));
        assert_eq!(verdict.status, VerdictStatus::Attention);
        assert_eq!(verdict.rule_id, RULE_SMART_WORN);
        assert_eq!(verdict.recommendation.action, VerdictAction::Migrate);

        // Over-temperature fires.
        let mut smart = smart_report(Some(true));
        smart.temperature_c = Some(61);
        let verdict = evaluate(&input(Some(smart), None));
        assert_eq!(verdict.rule_id, RULE_SMART_WORN);
    }

    /// Rule 4: the rewrite term overdue (counted from the manifest's last
    /// refresh) + healthy drive -> Attention, refresh, ready `--all`
    /// command. The estimator fields (step 13) stay `null`.
    #[test]
    fn rule_4_refresh_recommended() {
        let mut input = input(Some(smart_report(Some(true))), None)
            .with_files_in_baseline(10)
            .with_last_refresh_months_ago(14.0);
        input.verify = Some(verify_result(stats(10, 10, 0, 0)));
        input.root = Some("E:\\".to_owned());
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Attention);
        assert_eq!(verdict.rule_id, RULE_REFRESH_RECOMMENDED);
        assert_eq!(verdict.recommendation.action, VerdictAction::Refresh);
        assert_eq!(
            verdict.recommendation.command.as_deref(),
            Some("ssd-guard refresh E:\\ --all")
        );
        // Duration estimator is step 13.
        assert_eq!(verdict.recommendation.estimated_seconds, None);
        assert!(fact_texts(&verdict, FACT_AGE).contains(&"last_refresh_months_ago=14"));

        // Unknown root -> command: null, everything else unchanged.
        input.root = None;
        let verdict = evaluate(&input);
        assert_eq!(verdict.recommendation.command, None);
        assert_eq!(verdict.rule_id, RULE_REFRESH_RECOMMENDED);
    }

    /// Rule 4 with no rewrite on record: a manifest exists but the volume
    /// has never been rewritten under our watch (`last_refreshed` absent —
    /// e.g. the owner declined every previous offer). The term is overdue
    /// by definition and the offer keeps coming; the fact says so without
    /// inventing a number (owner decision of 2026-12-04: "когда срока нет —
    /// данные давно не переписывались").
    #[test]
    fn rule_4_fires_when_never_refreshed() {
        let mut input = input(Some(smart_report(Some(true))), None).with_files_in_baseline(10);
        input.verify = Some(verify_result(stats(10, 10, 0, 0)));
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Attention);
        assert_eq!(verdict.rule_id, RULE_REFRESH_RECOMMENDED);
        assert_eq!(verdict.recommendation.action, VerdictAction::Refresh);
        assert!(fact_texts(&verdict, FACT_AGE).contains(&"no rewrite on record"));
    }

    /// Rule 5: refreshed less than a month ago -> Ok / none; the SMART
    /// observation fact is still present ("media_errors=0").
    #[test]
    fn rule_5_refresh_recent() {
        let input = input(Some(smart_report(Some(true))), None).with_last_refresh_months_ago(0.5);
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Ok);
        assert_eq!(verdict.rule_id, RULE_REFRESH_RECENT);
        assert_eq!(verdict.recommendation.action, VerdictAction::None);
        assert!(fact_texts(&verdict, FACT_SMART).contains(&"media_errors=0"));
        assert!(fact_texts(&verdict, FACT_AGE).contains(&"last_refresh_months_ago=0.5"));
    }

    /// Rule 6: nothing wrong -> Ok / all_good, all observations present.
    /// The rewrite term is not due (2 months since the last refresh).
    #[test]
    fn rule_6_all_good() {
        let mut input = input(Some(smart_report(Some(true))), None)
            .with_files_in_baseline(10)
            .with_last_refresh_months_ago(2.0);
        input.verify = Some(verify_result(stats(10, 10, 0, 0)));
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Ok);
        assert_eq!(verdict.rule_id, RULE_ALL_GOOD);
        assert_eq!(verdict.recommendation.action, VerdictAction::None);
        assert!(fact_texts(&verdict, FACT_SMART).contains(&"media_errors=0"));
        assert!(fact_texts(&verdict, FACT_VERIFY).contains(&"10 matched, 0 corrupted"));
        assert!(fact_texts(&verdict, FACT_AGE).contains(&"last_refresh_months_ago=2"));
    }

    /// First run: everything new, no baseline manifest -> the verdict says
    /// there is no prior verification data and OFFERS the refresh (owner
    /// decision of 2026-12-04: the user must decide about the first rewrite
    /// themselves, even when every read succeeds — the drive may have lain
    /// unpowered long enough for cell charge to weaken unnoticed).
    #[test]
    fn baseline_created_on_fresh_verify() {
        let mut input = input(None, Some(verify_result(stats(3, 0, 3, 0))));
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Attention);
        assert_eq!(verdict.rule_id, RULE_BASELINE_CREATED);
        assert_eq!(verdict.recommendation.action, VerdictAction::Refresh);
        assert!(fact_texts(&verdict, FACT_VERIFY).contains(&"no prior verification data"));
        assert!(fact_texts(&verdict, FACT_VERIFY).contains(&"baseline created: 3 files"));

        // A known root yields the ready --all command (a fresh baseline has
        // no age history to filter by); without the root it is null.
        input.root = Some("D:\\".to_owned());
        let verdict = evaluate(&input);
        assert_eq!(
            verdict.recommendation.command.as_deref(),
            Some("ssd-guard refresh D:\\ --all")
        );
        input.root = None;
        let verdict = evaluate(&input);
        assert_eq!(verdict.recommendation.command, None);
    }

    /// Regression (owner finding 2026-12-04, live D:\ run): a first pass on
    /// a real volume always has skipped entries (system, reparse, …), so
    /// `new == total` never holds there — the baseline rule stayed silent
    /// and the verdict was a false "all_good" without the phase-2 offer.
    /// The absent prior manifest alone makes it a baseline.
    #[test]
    fn baseline_created_despite_skipped_files() {
        // Mirror of the live run shape: 572 538 new + 219 116 skipped, 0 matched.
        let mut s = stats(5, 0, 3, 0);
        s.skipped = 2;
        let verdict = evaluate(&input(None, Some(verify_result(s))));
        assert_eq!(verdict.status, VerdictStatus::Attention);
        assert_eq!(verdict.rule_id, RULE_BASELINE_CREATED);
        assert_eq!(verdict.recommendation.action, VerdictAction::Refresh);
        assert!(fact_texts(&verdict, FACT_VERIFY).contains(&"baseline created: 3 files"));
    }

    /// The guard side of the same rule: a second run with a known baseline
    /// is not a first run even when nothing matched (e.g. every file was
    /// skipped or removed). With no rewrite on record that is rule 4, not
    /// the baseline rule — the fact says the schedule has no date.
    #[test]
    fn known_baseline_never_refreshed_fires_rule_4() {
        let mut s = stats(5, 0, 3, 0);
        s.skipped = 2;
        let input = input(None, Some(verify_result(s))).with_files_in_baseline(3);
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Attention);
        assert_eq!(verdict.rule_id, RULE_REFRESH_RECOMMENDED);
        assert!(fact_texts(&verdict, FACT_AGE).contains(&"no rewrite on record"));
    }

    /// Priority 1 > 2: SMART fail + corruption -> Critical / rule 1 / migrate,
    /// with the facts of BOTH fired rules present.
    #[test]
    fn priority_smart_failed_over_corrupted_facts_of_both() {
        let input = input(
            Some(smart_report(Some(false))),
            Some(verify_result(stats(5, 3, 0, 2))),
        )
        .with_files_in_baseline(5);
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Critical);
        assert_eq!(verdict.rule_id, RULE_SMART_FAILED);
        assert_eq!(verdict.recommendation.action, VerdictAction::Migrate);
        assert!(fact_texts(&verdict, FACT_SMART).contains(&"smart_status.passed=false"));
        assert!(fact_texts(&verdict, FACT_VERIFY).contains(&"3 matched, 2 corrupted"));
    }

    /// Priority 3 > 4: worn drive + old data -> smart_worn, not
    /// refresh_recommended (no refresh command is offered). The wear clause
    /// is gone (owner decision of 2026-12-04), so "worn" here is a low
    /// available spare.
    #[test]
    fn worn_beats_refresh_recommended() {
        let mut smart = smart_report(Some(true));
        smart.available_spare_pct = Some(9);
        let mut input = input(Some(smart), None)
            .with_files_in_baseline(10)
            .with_last_refresh_months_ago(14.0);
        input.verify = Some(verify_result(stats(10, 10, 0, 0)));
        input.root = Some("E:\\".to_owned());
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Attention);
        assert_eq!(verdict.rule_id, RULE_SMART_WORN);
        assert_eq!(verdict.recommendation.action, VerdictAction::Migrate);
        assert_eq!(verdict.recommendation.command, None);
    }

    /// `--age` boundary on the rewrite term: a refresh 6 months minus a day
    /// ago keeps the volume in all_good; 6 months plus a day fires rule 4
    /// (fractions of a 30-day month).
    #[test]
    fn age_boundary_six_months() {
        let month = 1.0 / 30.0;
        let mut input = input(Some(smart_report(Some(true))), None)
            .with_files_in_baseline(10)
            .with_last_refresh_months_ago(6.0 - month); // 6 months minus a day
        input.verify = Some(verify_result(stats(10, 10, 0, 0)));
        let verdict = evaluate(&input);
        assert_eq!(verdict.rule_id, RULE_ALL_GOOD);

        input.last_refresh_months_ago = Some(6.0 + month); // 6 months plus a day
        let verdict = evaluate(&input);
        assert_eq!(verdict.rule_id, RULE_REFRESH_RECOMMENDED);
    }

    /// Interaction 4/5 (owner decision): a fresh refresh (< 1 month) keeps
    /// rule 4 silent — rule 5 wins: Ok / refresh_recent / no refresh
    /// command.
    #[test]
    fn fresh_refresh_suppresses_rule_4() {
        let mut inp = input(Some(smart_report(Some(true))), None)
            .with_files_in_baseline(10)
            .with_last_refresh_months_ago(0.5);
        inp.verify = Some(verify_result(stats(10, 10, 0, 0)));
        inp.root = Some("E:\\".to_owned());
        let verdict = evaluate(&inp);
        assert_eq!(verdict.status, VerdictStatus::Ok);
        assert_eq!(verdict.rule_id, RULE_REFRESH_RECENT);
        assert_eq!(verdict.recommendation.action, VerdictAction::None);
        assert_eq!(verdict.recommendation.command, None);
    }

    /// The schedule counts ONLY from the last refresh (owner decision of
    /// 2026-12-04, replacing the mtime age): 2 months after a refresh the
    /// term is not due — rule 6 all_good; 7 months after it, rule 4 fires
    /// again with the `--all` command.
    #[test]
    fn rewrite_schedule_counts_from_last_refresh() {
        let base = |months: f64| {
            let mut input = input(Some(smart_report(Some(true))), None)
                .with_files_in_baseline(10)
                .with_last_refresh_months_ago(months);
            input.verify = Some(verify_result(stats(10, 10, 0, 0)));
            input.root = Some("E:\\".to_owned());
            input
        };
        let verdict = evaluate(&base(2.0));
        assert_eq!(verdict.status, VerdictStatus::Ok);
        assert_eq!(verdict.rule_id, RULE_ALL_GOOD);

        let verdict = evaluate(&base(7.0));
        assert_eq!(verdict.status, VerdictStatus::Attention);
        assert_eq!(verdict.rule_id, RULE_REFRESH_RECOMMENDED);
        assert_eq!(verdict.recommendation.action, VerdictAction::Refresh);
        assert_eq!(
            verdict.recommendation.command.as_deref(),
            Some("ssd-guard refresh E:\\ --all")
        );
    }

    /// The suppression touches only rule 4: a SMART failure still wins over
    /// a fresh refresh (rule 1 keeps its priority).
    #[test]
    fn fresh_refresh_does_not_suppress_rule_1() {
        let input = input(Some(smart_report(Some(false))), None).with_last_refresh_months_ago(0.5);
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Critical);
        assert_eq!(verdict.rule_id, RULE_SMART_FAILED);
        assert_eq!(verdict.recommendation.action, VerdictAction::Migrate);
    }

    /// Golden machine form: exact single-line JSON, sorted keys (the same
    /// determinism convention as the envelope/report goldens).
    #[test]
    fn to_json_matches_machine_form() {
        let mut input = input(Some(smart_report(Some(true))), None)
            .with_files_in_baseline(1_042_137)
            .with_last_refresh_months_ago(14.0);
        input.verify = Some(verify_result(stats(1_042_137, 1_042_137, 0, 0)));
        input.root = Some("E:\\".to_owned());

        let verdict = evaluate(&input);
        let json = serde_json::to_string(&to_json(&verdict)).unwrap();
        let expected = concat!(
            r#"{"facts":["#,
            r#"{"kind":"smart","text":"media_errors=0"},"#,
            r#"{"kind":"verify","text":"1042137 matched, 0 corrupted"},"#,
            r#"{"kind":"age","text":"last_refresh_months_ago=14"}],"#,
            r#""recommendation":{"action":"refresh","#,
            r#""command":"ssd-guard refresh E:\\ --all","#,
            r#""estimated_seconds":null},"#,
            r#""rule_id":"refresh_recommended","status":"attention"}"#
        );
        assert_eq!(json, expected);
    }

    /// The baseline golden too (report step embeds the same value verbatim).
    /// Owner decision of 2026-12-04: the first run says "no prior
    /// verification data" and offers the rewrite (attention / refresh).
    #[test]
    fn to_json_baseline_form() {
        let input = input(None, Some(verify_result(stats(3, 0, 3, 0))));
        let verdict = evaluate(&input);
        let json = serde_json::to_string(&to_json(&verdict)).unwrap();
        let expected = concat!(
            r#"{"facts":[{"kind":"verify","text":"no prior verification data"},"#,
            r#"{"kind":"verify","text":"baseline created: 3 files"}],"#,
            r#""recommendation":{"action":"refresh","command":null,"#,
            r#""estimated_seconds":null},"#,
            r#""rule_id":"baseline_created","status":"attention"}"#
        );
        assert_eq!(json, expected);
    }

    /// Sanity: a locked/skipped-heavy pass without corruption stays out of
    /// rules 1-2 (only matched/corrupted drive the Critical rules), and the
    /// `Duration` field of stats is irrelevant to the engine. The rewrite
    /// term is open (2 months since the last refresh) so rule 4 stays
    /// silent too.
    #[test]
    fn locked_and_skipped_do_not_trigger_critical() {
        let mut s = stats(12, 8, 0, 0);
        s.locked = 2;
        s.skipped = 2;
        s.duration = Duration::from_secs(1);
        let input = input(None, Some(verify_result(s)))
            .with_files_in_baseline(8)
            .with_last_refresh_months_ago(2.0);
        let verdict = evaluate(&input);
        assert_eq!(verdict.status, VerdictStatus::Ok);
        assert_eq!(verdict.rule_id, RULE_ALL_GOOD);
    }

    /// Builder-style helpers keeping the tests above terse.
    impl VerdictInput {
        fn with_files_in_baseline(mut self, count: u64) -> Self {
            self.files_in_baseline = Some(count);
            self
        }

        fn with_last_refresh_months_ago(mut self, months: f64) -> Self {
            self.last_refresh_months_ago = Some(months);
            self
        }
    }
}
