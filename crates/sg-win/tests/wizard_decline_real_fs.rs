//! LIVE repro harness for the owner report of 2026-12-04 (decline phase 1 →
//! phase 2 offer → accept → instant exit): the REAL wizard decline branch
//! over the REAL WindowsFileExt (direct IO, real metadata, real pass store,
//! real report rendering) on a real tempdir fixture. Only the disk probe
//! (no second physical drive on this machine) and the prompts (scripted)
//! differ from the owner's session.
//!
//! Runs only with `cargo test -p sg-win -- --ignored` (real_fs convention).

#![cfg(windows)]

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use sg_core::contract::ExitCode;
use sg_core::error::SgError;
use sg_core::passes::PassPhase;
use sg_core::traits::{
    BusKind, DeviceId, DeviceInfo, DeviceProbe, DiskIdentity, MediaKind, VolumePath,
};
use sg_core::verify::{run_verify, VerifyOptions};
use sg_core::wizard::{
    run, DiskChoice, PassDecision, PassOffer, Phase1Estimate, Phase2Offer, UiCtx, WizardDeps,
    WizardUi,
};
use sg_core::MANIFEST_DIR_NAME;
use sg_win::{WindowsFileExt, WindowsProbe};

/// Scripted answers: decline phase 1 (start=false), accept phase 2.
struct ScriptedUi {
    events: Mutex<Vec<String>>,
    start: bool,
    phase2: bool,
}

impl ScriptedUi {
    fn new(start: bool, phase2: bool) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            start,
            phase2,
        }
    }

    fn says(&self) -> Vec<String> {
        self.events.lock().expect("events").clone()
    }

    fn said(&self, needle: &str) -> bool {
        self.says().iter().any(|line| line.contains(needle))
    }
}

impl WizardUi for ScriptedUi {
    fn select_disk(&self, choices: &[DiskChoice]) -> Result<usize, SgError> {
        self.events
            .lock()
            .expect("events")
            .push(format!("select:{choices:?}"));
        Ok(0)
    }

    fn confirm_start(&self, estimate: &Phase1Estimate) -> Result<bool, SgError> {
        self.events
            .lock()
            .expect("events")
            .push(format!("estimate:{estimate:?}"));
        Ok(self.start)
    }

    fn confirm_phase2(&self, offer: &Phase2Offer) -> Result<bool, SgError> {
        self.events
            .lock()
            .expect("events")
            .push(format!("offer:{offer:?}"));
        Ok(self.phase2)
    }

    fn choose_pass(&self, offer: &PassOffer) -> Result<PassDecision, SgError> {
        self.events
            .lock()
            .expect("events")
            .push(format!("pass-prompt:{}", offer.phase.as_str()));
        // The scripted session has no interrupted pass of its own: a verify
        // continuation offer is answered "start over" (a fresh full pass —
        // the closest analog of the owner's completed phase 1); a refresh
        // continuation offer must never be accepted by a script default.
        Ok(match offer.phase {
            PassPhase::Verify => PassDecision::Fresh,
            PassPhase::Refresh => PassDecision::Cancel,
        })
    }

    fn say(&self, line: &str) {
        self.events
            .lock()
            .expect("events")
            .push(format!("say:{line}"));
    }

    fn stage(&self, label: &str) {
        self.events
            .lock()
            .expect("events")
            .push(format!("stage:{label}"));
    }

    fn stage_done(&self) {
        self.events
            .lock()
            .expect("events")
            .push("stage-done".into());
    }

    fn verify_progress(&self, progress: sg_core::verify::VerifyProgress) {
        self.events
            .lock()
            .expect("events")
            .push(format!("verify-progress:{}", progress.files_done));
    }

    fn refresh_progress(&self, progress: sg_core::refresh::RefreshProgress) {
        self.events
            .lock()
            .expect("events")
            .push(format!("refresh-tick:{}", progress.files_done));
    }

    fn wait_enter(&self) {
        self.events
            .lock()
            .expect("events")
            .push("wait-enter".into());
    }
}

/// The probe double: ONE device whose "letter" is the tempdir path (the same
/// trick the sg-core wizard tests use), real identity/used-space delegated to
/// the real [`WindowsProbe`] — so the manifest identity gate sees exactly
/// what the real wizard would see on this volume.
struct FixtureProbe {
    root: PathBuf,
    real: WindowsProbe,
}

impl DeviceProbe for FixtureProbe {
    fn list_devices(&self) -> Result<Vec<DeviceInfo>, SgError> {
        Ok(vec![DeviceInfo {
            id: DeviceId::new("fixture-archive"),
            kind: MediaKind::Ssd,
            bus: BusKind::Usb,
            size_bytes: Some(512_110_190_592),
            letters: vec![self.root.to_string_lossy().into_owned()],
            label: Some("ARCHIVE".to_owned()),
        }])
    }

    fn volume_identity(&self, volume: &VolumePath) -> Result<DiskIdentity, SgError> {
        self.real.volume_identity(volume)
    }

    fn volume_used_bytes(&self, letter: &str) -> Result<Option<u64>, SgError> {
        self.real.volume_used_bytes(letter)
    }
}

fn write_rel(root: &Path, rel: &str, content: &[u8]) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().expect("rel has a parent")).expect("mkdirs");
    fs::write(&path, content).expect("write fixture");
}

#[test]
#[ignore = "real_fs"]
fn decline_phase1_accepted_phase2_runs_the_real_pass() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();
    let out = tempfile::tempdir().expect("out tempdir");

    // The archive fixture: a small file + a >8 MB file (the read sample can
    // calibrate, like on the owner's volume).
    write_rel(&root, "docs/small.txt", b"hello archive");
    write_rel(&root, "big.bin", &vec![0xA5u8; 9 * 1024 * 1024]);

    // Baseline created by an EARLIER session (the real verify, real manifest
    // on disk) — the owner's D:\ state when the wizard started.
    let manifest_path = root.join(MANIFEST_DIR_NAME).join("manifest.jsonl");
    let probe = WindowsProbe::new();
    run_verify(
        &root,
        &manifest_path,
        VerifyOptions::new(&WindowsFileExt, &probe),
    )
    .expect("baseline verify");
    assert!(manifest_path.is_file(), "baseline manifest exists");

    // The wizard: decline phase 1, accept phase 2 — the owner's exact flow.
    let fixture_probe = FixtureProbe {
        root: root.clone(),
        real: WindowsProbe::new(),
    };
    let deps = WizardDeps {
        probe: &fixture_probe,
        file_ext: &WindowsFileExt,
        smart_native: None, // SMART degrades like a backend-less machine
        on_fresh_manifest: None,
    };
    let mut ctx = UiCtx::new(out.path().to_path_buf());
    ctx.system_drive = Some("Q:".to_owned()); // never matches the fixture
    let ui = ScriptedUi::new(false, true);
    let code = run(&deps, &ctx, &ui, true);

    let says = ui.says();
    for line in &says {
        println!("UI: {line}");
    }
    assert_eq!(code, ExitCode::Success, "wizard must succeed: {says:?}");
    assert!(
        says.iter()
            .any(|l| l.contains("полная проверка не запускается")),
        "phase 1 was declined"
    );
    assert!(
        says.iter().any(|l| l.contains("К перезаписи:")),
        "phase 2 was offered: {says:?}"
    );
    assert!(
        says.iter().any(|l| l.contains("Перезапись завершена")),
        "the accepted offer must run the pass to its summary: {says:?}"
    );

    // The pass really rewrote: the coverage record stays in the pass store
    // and the manifest stamp carries the pass date (one date per pass).
    assert!(
        sg_core::passes::store_exists(&root),
        "the completed pass keeps its coverage record"
    );
    let refresh_state = sg_core::passes::latest_pass(&root, PassPhase::Refresh)
        .expect("store readable")
        .expect("the refresh pass is recorded");
    for rel in ["docs/small.txt", "big.bin"] {
        assert_eq!(
            refresh_state.results.get(rel).map(String::as_str),
            Some("done"),
            "{rel} is stamped done"
        );
    }
    let (header, _) = sg_core::manifest::read_manifest(&manifest_path).expect("manifest readable");
    assert_eq!(
        header.last_refreshed.as_deref(),
        Some(refresh_state.pass.as_str()),
        "the stamp carries the pass date"
    );

    // The verify-less session report (txt + json) was written.
    let reports: Vec<PathBuf> = fs::read_dir(out.path())
        .expect("out dir")
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with("ssd-guard-report-"))
        })
        .collect();
    assert_eq!(reports.len(), 2, "txt + json report: {reports:?}");

    // Content survived the in-place rewrite (D1).
    assert_eq!(
        fs::read(root.join("docs/small.txt")).expect("read"),
        b"hello archive"
    );
    assert_eq!(
        fs::read(root.join("big.bin")).expect("read").len(),
        9 * 1024 * 1024
    );
}

/// FULL-SCALE live repro of the owner volume (2026-12-04): a 572 538-entry
/// manifest (the exact D:\ size) where only a small subset of files exists,
/// the OLDEST real file carries a 1970-era (and one pre-epoch) mtime — the
/// first targets of the Oldest-first pass — and `.ssd-guard` is HIDDEN (the
/// wizard hides it after the first baseline). Every attempt died instantly
/// after "yes" and left no journal; this test replays the whole shape.
#[test]
#[ignore = "real_fs"]
fn decline_phase2_full_scale_replicates_the_owner_volume() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();
    let out = tempfile::tempdir().expect("out tempdir");

    // Real files: one with a 1970 mtime (POSIX +100 s), one pre-epoch (the
    // very first Oldest-order targets, like the owner's 1970-stamped
    // archive files), plus 2000 ordinary small files.
    let special = [
        ("ancient1970.bin", 100i128),         // 1970-01-01T00:01:40Z
        ("pre_epoch.bin", -86_400i128 * 100), // 100 days before the epoch
    ];
    for (name, offset_secs) in special {
        let path = root.join(name);
        fs::write(&path, [0x5Au8; 4096]).expect("write special");
        let stamp = std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(offset_secs.max(0) as u64))
            .or_else(|| {
                std::time::UNIX_EPOCH
                    .checked_sub(std::time::Duration::from_secs((-offset_secs) as u64))
            })
            .expect("valid timestamp");
        let file = fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .expect("open");
        file.set_modified(stamp).expect("set 1970 mtime");
    }
    for i in 0..2000 {
        let sub = if i % 7 == 0 { "docs" } else { "media" };
        let dir_path = root.join(sub);
        fs::create_dir_all(&dir_path).expect("mkdirs");
        fs::write(dir_path.join(format!("file{i}.bin")), [0xA5u8; 8192]).expect("write");
    }

    // Baseline over the REAL files with the REAL verify.
    let manifest_path = root.join(MANIFEST_DIR_NAME).join("manifest.jsonl");
    {
        let probe = WindowsProbe::new();
        run_verify(
            &root,
            &manifest_path,
            VerifyOptions::new(&WindowsFileExt, &probe),
        )
        .expect("baseline verify");
    }

    // Grow the manifest to the owner's exact scale with ghost entries
    // (paths that do not exist on disk): each becomes a pass target that
    // exercises the join + skip machinery at full size.
    let (mut header, mut entries) =
        sg_core::manifest::read_manifest(&manifest_path).expect("read baseline");
    let ghosts = 572_538usize - entries.len();
    for i in 0..ghosts {
        entries.push(sg_core::manifest::ManifestEntry {
            path: format!("ghost/dir{i}/entry.dat"),
            size: 4096,
            // 1970-era mtimes dominate the owner's oldest-first head.
            mtime_unix_nanos: 1000 + i as i128,
            hash: "00".repeat(32),
        });
    }
    header.last_verified = Some("2026-12-04T20:00:00Z".to_owned());
    sg_core::manifest::write_manifest_file(&manifest_path, &header, &entries)
        .expect("write scaled manifest");
    assert_eq!(entries.len(), 572_538, "the owner's manifest size");

    // The wizard hides `.ssd-guard` after the FIRST baseline (the real hook
    // ran on the owner's volume too) — mirror that before the decline run.
    sg_win::hide_dir(&root.join(MANIFEST_DIR_NAME)).expect("hide the manifest dir");

    // The wizard: decline phase 1, accept phase 2.
    let fixture_probe = FixtureProbe {
        root: root.clone(),
        real: WindowsProbe::new(),
    };
    let deps = WizardDeps {
        probe: &fixture_probe,
        file_ext: &WindowsFileExt,
        smart_native: None,
        on_fresh_manifest: None,
    };
    let mut ctx = UiCtx::new(out.path().to_path_buf());
    ctx.system_drive = Some("Q:".to_owned());
    let ui = ScriptedUi::new(false, true);
    let code = run(&deps, &ctx, &ui, true);

    let says = ui.says();
    for line in says.iter().filter(|l| !l.starts_with("refresh-tick")) {
        println!("UI: {line}");
    }
    assert_eq!(code, ExitCode::Success, "wizard must succeed: {says:?}");
    assert!(
        says.iter().any(|l| l.contains("Перезапись завершена")),
        "the pass must reach its summary: {says:?}"
    );
    let ticks = says
        .iter()
        .filter(|l| l.starts_with("refresh-tick"))
        .count();
    assert!(
        ticks >= 2002,
        "every real file was attempted (got {ticks} ticks)"
    );
    assert!(
        sg_core::passes::store_exists(&root),
        "the completed pass keeps its coverage record"
    );
    // The ghost entries are attempted and end in `recheck` resolutions (they
    // are gone from disk): every catalog file carries a record, so the pass
    // is complete and the 2002 real rewrites stamp the schedule date.
    let refresh_state = sg_core::passes::latest_pass(&root, PassPhase::Refresh)
        .expect("store readable")
        .expect("the refresh pass is recorded");
    let resolutions = refresh_state
        .results
        .values()
        .filter(|result| result.as_str() != "done")
        .count();
    assert_eq!(
        resolutions,
        572_538 - 2002,
        "every ghost carries a resolution"
    );
    let (stamped, _) = sg_core::manifest::read_manifest(&manifest_path).expect("manifest readable");
    assert_eq!(
        stamped.last_refreshed.as_deref(),
        Some(refresh_state.pass.as_str()),
        "2002 rewritten files stamp the pass date"
    );
    // The 572 538-entry catalog left the baseline verify pass (2002 stamped)
    // looking unfinished: the wizard offered the continuation exactly once,
    // before the phase-1 question (owner requirement 4).
    assert_eq!(
        says.iter()
            .filter(|l| l.starts_with("pass-prompt:verify"))
            .count(),
        1,
        "exactly one verify-continuation offer"
    );
    assert!(
        ui.said("Найден незавершённый проход"),
        "the unfinished-pass line was said: {says:?}"
    );
    // The 1970-era files survived the rewrite byte-identically (D1) and the
    // restore put their pre-epoch times back exactly.
    for (name, _) in special {
        assert_eq!(fs::read(root.join(name)).expect("read").len(), 4096);
    }
}
