//! TEMPORARY live-repro harness (the 2026-12-04 owner crash investigation):
//! the REAL wizard — real InteractiveUi, real dialoguer prompts on a real
//! ConPTY, real WindowsFileExt direct IO — over a tempdir fixture whose
//! disk "letter" is the fixture path (no second physical drive needed).
//!
//! Drive: `winpty -Xsize=120x40 target\debug\examples\wizard_live.exe <root>`.
//! Answers: ENTER (disk select), n (phase 1), y (phase 2 accept).

#![cfg(windows)]

use std::path::{Path, PathBuf};

use sg_core::error::SgError;
use sg_core::traits::{
    BusKind, DeviceId, DeviceInfo, DeviceProbe, DiskIdentity, MediaKind, VolumePath,
};
use sg_core::verify::{run_verify, VerifyOptions};
use sg_core::wizard::{is_interactive, run, UiCtx, WizardDeps, WizardUi};
use sg_core::MANIFEST_DIR_NAME;
use sg_win::{WindowsFileExt, WindowsProbe};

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
    std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdirs");
    std::fs::write(&path, content).expect("write");
}

fn main() {
    let mut args = std::env::args_os();
    let _exe = args.next();
    let root: PathBuf = args
        .next()
        .expect("usage: wizard_live <fixture-root>")
        .into();
    let scale = std::env::var("SG_SCALE")
        .ok()
        .and_then(|v| v.parse::<usize>().ok());

    write_rel(&root, "docs/small.txt", b"hello archive");
    write_rel(&root, "big.bin", &vec![0xA5u8; 9 * 1024 * 1024]);

    // Baseline from the real verify, then grow to the requested scale with
    // ghost entries (SG_SCALE) like the owner's 572k manifest.
    let manifest_path = root.join(MANIFEST_DIR_NAME).join("manifest.jsonl");
    let probe = WindowsProbe::new();
    run_verify(
        &root,
        &manifest_path,
        VerifyOptions::new(&WindowsFileExt, &probe),
    )
    .expect("baseline verify");
    if let Some(total) = scale {
        let (mut header, mut entries) =
            sg_core::manifest::read_manifest(&manifest_path).expect("read");
        while entries.len() < total {
            let i = entries.len();
            entries.push(sg_core::manifest::ManifestEntry {
                path: format!("ghost/dir{i}/entry.dat"),
                size: 4096,
                mtime_unix_nanos: 1000 + i as i128,
                hash: "00".repeat(32),
            });
        }
        sg_core::manifest::write_manifest_file(&manifest_path, &header, &entries)
            .expect("scale manifest");
        header.last_verified = Some("2026-12-04T20:00:00Z".to_owned());
        sg_core::manifest::write_manifest_file(&manifest_path, &header, &entries)
            .expect("scale manifest");
    }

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
    let report_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut ctx = UiCtx::new(report_dir);
    ctx.system_drive = Some("Q:".to_owned());
    let ui = sg_core::wizard::InteractiveUi::new();
    let interactive = is_interactive(
        std::io::IsTerminal::is_terminal(&std::io::stdin()),
        std::io::IsTerminal::is_terminal(&std::io::stdout()),
    );
    println!("[harness] interactive={interactive}");
    let code = run(&deps, &ctx, &ui, interactive);
    println!("[harness] wizard returned {:?}", code.as_u8());
}
