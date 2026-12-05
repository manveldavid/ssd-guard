//! Linux device probing for the `disks` command (ARCHITECTURE.md,
//! sg-linux/probe.rs).
//!
//! - Block devices: every entry of `/sys/block` (`/dev/sda`, `/dev/nvme0n1`,
//!   ... — whole disks; partitions are attributed via mountinfo).
//! - SSD/HDD: `/sys/block/<dev>/queue/rotational` — `0` → SSD, `1` → HDD;
//!   missing (rare pseudo-devices) → Unknown with a warning.
//! - Capacity: `/sys/block/<dev>/size` — a count of 512-byte sectors.
//! - Bus: heuristic over the sysfs device path (`readlink`): `nvme` → NVMe,
//!   `/usb` → USB, `ata`/`ahci` → SATA; anything else (SCSI, virtio, WSL2's
//!   virtual Hyper-V disks) → Unknown — the norm for virtual bridges, not an
//!   error (RESEARCH.md §2, RISKS #2).
//! - Mounted volumes ("letters" in the schema): mount points from
//!   /proc/self/mountinfo (volume.rs) whose backing device is the disk or
//!   one of its partitions.
//! - Volume label: `lsblk --json -o NAME,LABEL` when util-linux is installed;
//!   otherwise `label: null` plus a warning. `/sys` itself carries no
//!   filesystem labels.
//! - Volume identity (manifest binding): filesystem UUID from
//!   `/dev/disk/by-uuid` (ARCHITECTURE.md traits.rs: "Linux — UUID ФС").
//!   Filesystems without a UUID (drvfs/9p, tmpfs) fall back to the kernel
//!   mount source string — documented, best-effort.
//!
//! Per-device failures degrade to `Unknown`/`None` values plus warnings
//! (collected in [`LinuxProbe::take_warnings`]); only an unreadable
//! `/sys/block` or `/proc/self/mountinfo` fails the whole listing. Not
//! `Send`/`Sync`: single-threaded CLI use only.

use std::cell::RefCell;
use std::collections::HashMap;
use std::path::Path;

use sg_core::error::SgError;
use sg_core::traits::{
    BusKind, DeviceId, DeviceInfo, DeviceProbe, DiskIdentity, MediaKind, VolumePath,
};

use crate::volume;

/// Sector size used by `/sys/block/<dev>/size` (kernel convention, fixed).
const SYSFS_SECTOR: u64 = 512;

/// Linux [`DeviceProbe`] implementation.
pub struct LinuxProbe {
    warnings: RefCell<Vec<String>>,
}

impl LinuxProbe {
    pub fn new() -> Self {
        Self {
            warnings: RefCell::new(Vec::new()),
        }
    }

    fn warn(&self, message: String) {
        self.warnings.borrow_mut().push(message);
    }

    /// Drains the collected non-fatal warnings.
    pub fn take_warnings(&self) -> Vec<String> {
        std::mem::take(&mut self.warnings.borrow_mut())
    }
}

impl Default for LinuxProbe {
    fn default() -> Self {
        Self::new()
    }
}

impl DeviceProbe for LinuxProbe {
    fn list_devices(&self) -> Result<Vec<DeviceInfo>, SgError> {
        let mounts = volume::read_mount_table()?;
        let mut entries: Vec<String> = std::fs::read_dir("/sys/block")
            .map_err(|err| SgError::Other(format!("cannot list /sys/block: {err}")))?
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        entries.sort();

        let labels = lsblk_labels().unwrap_or_else(|err| {
            self.warn(format!("volume labels unavailable: {err}"));
            HashMap::new()
        });

        let mut devices = Vec::new();
        for name in entries {
            let sysfs = format!("/sys/block/{name}");
            let kind = std::fs::read_to_string(format!("{sysfs}/queue/rotational"))
                .ok()
                .and_then(|text| rotational_kind(&text))
                .map_or_else(
                    || {
                        self.warn(format!("/dev/{name}: no rotational flag (queue missing)"));
                        MediaKind::Unknown
                    },
                    |rot| {
                        if rot {
                            MediaKind::Hdd
                        } else {
                            MediaKind::Ssd
                        }
                    },
                );
            let bus = std::fs::read_link(&sysfs)
                .ok()
                .and_then(|link| link.to_str().map(str::to_owned))
                .map_or_else(
                    || {
                        self.warn(format!("/dev/{name}: sysfs device path unreadable"));
                        BusKind::Unknown
                    },
                    |path| bus_kind_from_sysfs_path(&path),
                );
            let size_bytes = std::fs::read_to_string(format!("{sysfs}/size"))
                .ok()
                .and_then(|text| sysfs_sectors(&text))
                .and_then(|sectors| sectors.checked_mul(SYSFS_SECTOR))
                .map_or_else(
                    || {
                        self.warn(format!("/dev/{name}: capacity unavailable"));
                        None
                    },
                    Some,
                );
            let letters = mount_points_for_disk(&name, &mounts);
            let label = label_for_device(&name, &labels);

            devices.push(DeviceInfo {
                id: DeviceId::new(format!("/dev/{name}")),
                kind,
                bus,
                size_bytes,
                letters,
                label,
            });
        }
        Ok(devices)
    }

    fn volume_identity(&self, volume_path: &VolumePath) -> Result<DiskIdentity, SgError> {
        // The root may be a directory below the mount point — canonicalize
        // first so the longest-prefix match works on kernel paths.
        let canonical = std::fs::canonicalize(volume_path.as_str()).map_err(|err| {
            SgError::Other(format!(
                "{}: cannot resolve the volume path ({err})",
                volume_path.as_str()
            ))
        })?;
        let canonical = canonical.to_string_lossy().into_owned();
        let mounts = volume::read_mount_table()?;
        let mount = volume::mount_for_path(&canonical, &mounts)
            .ok_or_else(|| SgError::Other(format!("{canonical}: not under any mount point")))?;
        let dev = volume::device_basename(&mount.source);
        // Identity = filesystem UUID; the kernel source string is the
        // documented fallback for filesystems without one (drvfs, tmpfs).
        let serial = dev
            .and_then(uuid_for_device)
            .unwrap_or_else(|| mount.source.clone());
        let size_bytes = volume_total_bytes(Path::new(&mount.mount_point)).ok();
        let label = dev.and_then(|dev| lsblk_labels().ok()?.get(dev).cloned().flatten());
        Ok(DiskIdentity {
            serial,
            size_bytes,
            label,
        })
    }

    fn volume_used_bytes(&self, letter: &str) -> Result<Option<u64>, SgError> {
        // `letters` are mount points on Linux (the VolumePath convention).
        Ok(Some(volume_used_bytes(Path::new(letter))?))
    }
}

/// SSD/HDD from the `rotational` sysfs flag (`false` = SSD, `true` = HDD);
/// anything unparsable is `None` (→ Unknown upstream).
pub fn rotational_kind(contents: &str) -> Option<bool> {
    match contents.trim() {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Parses the `/sys/block/<dev>/size` sector count (512-byte units).
pub fn sysfs_sectors(contents: &str) -> Option<u64> {
    contents.trim().parse().ok()
}

/// Bus heuristic over the sysfs device path (readlink of `/sys/block/<dev>`).
/// Virtual disks (WSL2 Hyper-V, virtio) and SAS enclosures stay Unknown —
/// honest, per RESEARCH.md §2 (unknown over bridges is not an error).
pub fn bus_kind_from_sysfs_path(path: &str) -> BusKind {
    let lower = path.to_ascii_lowercase();
    if lower.contains("nvme") {
        BusKind::Nvme
    } else if lower.contains("/usb") {
        BusKind::Usb
    } else if lower.contains("/ata") || lower.contains("ahci") {
        BusKind::Sata
    } else if lower.contains("virtio") || lower.contains("mmc") {
        BusKind::Other
    } else {
        BusKind::Unknown
    }
}

/// Mount points whose backing device is `disk` or one of its partitions,
/// sorted (the schema presents them like Windows letters).
fn mount_points_for_disk(disk: &str, mounts: &[volume::MountEntry]) -> Vec<String> {
    let mut letters: Vec<String> = mounts
        .iter()
        .filter(|mount| {
            volume::device_basename(&mount.source)
                .is_some_and(|dev| volume::belongs_to_disk(disk, dev))
        })
        .map(|mount| mount.mount_point.clone())
        .collect();
    letters.sort();
    letters
}

/// Basename of a `/dev/disk/by-uuid` symlink target: `../../sda1` → `sda1`.
pub fn byuuid_link_device(link: &str) -> &str {
    link.rsplit('/').next().unwrap_or(link)
}

/// Filesystem UUID of a kernel device basename, via the `/dev/disk/by-uuid`
/// symlink directory; `None` when the FS has no UUID or the directory is
/// unavailable. First match in sorted (deterministic) order.
pub fn uuid_for_device(dev: &str) -> Option<String> {
    let entries = std::fs::read_dir("/dev/disk/by-uuid").ok()?;
    let mut uuids: Vec<String> = entries
        .filter_map(|entry| entry.ok())
        .filter_map(|entry| {
            let target = std::fs::read_link(entry.path()).ok()?;
            let target = target.to_string_lossy();
            (byuuid_link_device(&target) == dev)
                .then(|| entry.file_name().to_string_lossy().into_owned())
        })
        .collect();
    uuids.sort();
    uuids.into_iter().next()
}

/// Parses an `lsblk --json -o NAME,LABEL` document into name → label. Labels
/// are often absent (null); nested children (partitions) are flattened.
pub fn parse_lsblk_json(text: &str) -> HashMap<String, Option<String>> {
    let mut map = HashMap::new();
    let Ok(value) = serde_json::from_str::<serde_json::Value>(text) else {
        return map;
    };
    collect_lsblk_entries(&value, &mut map);
    map
}

/// Recursive walk over `blockdevices[].children[]`.
fn collect_lsblk_entries(value: &serde_json::Value, map: &mut HashMap<String, Option<String>>) {
    let Some(items) = value.get("blockdevices").and_then(|v| v.as_array()) else {
        return;
    };
    for item in items {
        let name = item.get("name").and_then(|v| v.as_str()).map(str::to_owned);
        if let Some(name) = name {
            let label = item
                .get("label")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            map.insert(name, label);
        }
        if let Some(children) = item.get("children") {
            // Reuse the same walker by treating the child array as a
            // synthetic blockdevices list.
            collect_lsblk_entries(&serde_json::json!({ "blockdevices": children }), map);
        }
    }
}

/// Runs `lsblk --json -o NAME,LABEL` and parses its output. Errors when
/// util-linux is not installed — callers degrade to no labels (warning).
pub fn lsblk_labels() -> Result<HashMap<String, Option<String>>, SgError> {
    let output = std::process::Command::new("lsblk")
        .args(["--json", "--output", "NAME,LABEL"])
        .output()
        .map_err(|err| SgError::Other(format!("lsblk is not available ({err})")))?;
    if !output.status.success() {
        return Err(SgError::Other(format!(
            "lsblk failed with status {}",
            output.status
        )));
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_lsblk_json(&text))
}

/// Volume label of `disk`: its own label, else the label of the first
/// partition (sorted name for determinism); `None` when nothing is labeled.
fn label_for_device(disk: &str, labels: &HashMap<String, Option<String>>) -> Option<String> {
    if let Some(label) = labels.get(disk).and_then(|label| label.clone()) {
        return Some(label);
    }
    let mut partitions: Vec<&String> = labels
        .keys()
        .filter(|dev| volume::belongs_to_disk(disk, dev) && dev.as_str() != disk)
        .collect();
    partitions.sort();
    partitions
        .iter()
        .find_map(|dev| labels.get(*dev).and_then(|label| label.clone()))
}

/// Total capacity of the volume mounted at `mount_point` (statvfs:
/// f_blocks × f_frsize — the analog of GetDiskFreeSpaceExW's total).
fn volume_total_bytes(mount_point: &Path) -> Result<u64, SgError> {
    let vfs = statvfs_of(mount_point)?;
    Ok(vfs.f_blocks * vfs.f_frsize)
}

/// Space used on the volume at `mount_point`: statvfs
/// (f_blocks − f_bavail) × f_frsize — the analog of GetDiskFreeSpaceExW's
/// user total − user free. The root-reserved headroom counts as used,
/// exactly like on Windows. The phase-1 estimate basis (owner decision of
/// 2026-12-04: the pass reads files, not the raw capacity).
fn volume_used_bytes(mount_point: &Path) -> Result<u64, SgError> {
    let vfs = statvfs_of(mount_point)?;
    Ok(vfs.f_blocks.saturating_sub(vfs.f_bavail) * vfs.f_frsize)
}

/// statvfs snapshot of `mount_point` (the shared syscall behind the total
/// and used-space queries).
fn statvfs_of(mount_point: &Path) -> Result<libc::statvfs, SgError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let path = CString::new(mount_point.as_os_str().as_bytes())
        .map_err(|err| SgError::Other(format!("bad mount point path: {err}")))?;
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(path.as_ptr(), &mut vfs) };
    if rc != 0 {
        return Err(SgError::Io(std::io::Error::last_os_error()));
    }
    Ok(vfs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotational_flag_decides_media_kind() {
        assert_eq!(rotational_kind("0\n"), Some(false)); // SSD
        assert_eq!(rotational_kind("1\n"), Some(true)); // HDD
        assert_eq!(rotational_kind(""), None);
        assert_eq!(rotational_kind("garbage\n"), None);
    }

    #[test]
    fn sysfs_size_parses_sector_counts() {
        assert_eq!(sysfs_sectors("1000215216\n"), Some(1_000_215_216));
        assert_eq!(sysfs_sectors("  2048  "), Some(2048));
        assert_eq!(sysfs_sectors(""), None);
        assert_eq!(sysfs_sectors("-1\n"), None);
        // Sector count × 512 gives bytes (checked).
        assert_eq!(sysfs_sectors("1\n").map(|s| s * 512), Some(512));
    }

    #[test]
    fn bus_heuristic_reads_sysfs_paths() {
        // Real-world sysfs shapes.
        assert_eq!(
            bus_kind_from_sysfs_path(
                "../../../devices/pci0000:00/0000:00:1f.2/ata1/host0/target0:0:0/0:0:0:0/block/sda"
            ),
            BusKind::Sata
        );
        assert_eq!(
            bus_kind_from_sysfs_path(
                "../../../devices/pci0000:00/0000:00:02.0/nvme/nvme0/nvme0n1/nvme0n1p3"
            ),
            BusKind::Nvme
        );
        assert_eq!(
            bus_kind_from_sysfs_path(
                "../../../devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0/host6/target6:0:0/6:0:0:0/block/sdb"
            ),
            BusKind::Usb
        );
        assert_eq!(
            bus_kind_from_sysfs_path("../../../devices/virtio-pci-0000:06:00.0/vda"),
            BusKind::Other
        );
        // WSL2 Hyper-V virtual disks land in Unknown — the norm, not an error.
        assert_eq!(
            bus_kind_from_sysfs_path(
                "../../../devices/LNXSYSTM:00/LNXSYBUS:00/PNP0A03:00/device:07/vmbus:00/host0/target0:0:0/0:0:0:0/block/sdc"
            ),
            BusKind::Unknown
        );
    }

    #[test]
    fn lsblk_json_parse_flattens_children() {
        let text = r#"{
            "blockdevices": [
                {"name": "sda", "label": null, "children": [
                    {"name": "sda1", "label": "BOOT"},
                    {"name": "sda2", "label": null}
                ]},
                {"name": "nvme0n1", "label": "NVME-ROOT", "children": [
                    {"name": "nvme0n1p1", "label": null}
                ]},
                {"name": "sdb", "label": "ARCHIVE"}
            ]
        }"#;
        let labels = parse_lsblk_json(text);
        assert_eq!(labels.get("sda1").unwrap().as_deref(), Some("BOOT"));
        assert_eq!(labels.get("nvme0n1").unwrap().as_deref(), Some("NVME-ROOT"));
        assert_eq!(labels.get("nvme0n1p1").unwrap(), &None);
        assert_eq!(labels.get("sdb").unwrap().as_deref(), Some("ARCHIVE"));

        // Garbage input yields an empty map, not a panic.
        assert!(parse_lsblk_json("not json").is_empty());
    }

    #[test]
    fn disk_label_falls_back_to_first_labeled_partition() {
        let mut labels: HashMap<String, Option<String>> = HashMap::new();
        labels.insert("sda".to_owned(), None);
        labels.insert("sda1".to_owned(), None);
        labels.insert("sda2".to_owned(), Some("DATA".to_owned()));
        labels.insert("sdb".to_owned(), Some("OTHER".to_owned()));
        labels.insert("sdz".to_owned(), None);
        // sda itself unlabeled → its labeled partition (sda2, not sdb).
        assert_eq!(label_for_device("sda", &labels), Some("DATA".to_owned()));
        // No labeled partition → None.
        assert_eq!(label_for_device("sdz", &labels), None);
        // Unknown disk entirely → None.
        assert_eq!(label_for_device("loop0", &labels), None);
    }

    #[test]
    fn mount_points_group_by_disk() {
        let mounts = volume::parse_mountinfo(
            "20 1 0:20 / / rw - ext4 /dev/sda3 rw\n\
             30 20 8:2 / /mnt/data rw - ext4 /dev/sdb1 rw\n\
             40 20 0:41 / /mnt/c rw - 9p C:\\ rw\n",
        );
        let letters = mount_points_for_disk("sda", &mounts);
        assert_eq!(letters, vec!["/".to_owned()]);
        let letters = mount_points_for_disk("sdb", &mounts);
        assert_eq!(letters, vec!["/mnt/data".to_owned()]);
        // No device-backed mount → no letters.
        assert!(mount_points_for_disk("sr0", &mounts).is_empty());
    }

    #[test]
    fn byuuid_symlink_targets_extract_device_names() {
        // Real shapes: plain partitions and NVMe partition naming.
        assert_eq!(byuuid_link_device("../../sda1"), "sda1");
        assert_eq!(byuuid_link_device("../../nvme0n1p2"), "nvme0n1p2");
        assert_eq!(byuuid_link_device("../../dm-0"), "dm-0");
        assert_eq!(byuuid_link_device("sda"), "sda");
    }

    /// Live check (`--ignored`, real `/sys` + `/dev/disk/by-uuid`): the
    /// probe lists at least one device and resolves the root volume's
    /// identity through the real mount table.
    #[test]
    #[ignore = "live: reads the real /sys and /proc mount tables"]
    fn list_devices_and_volume_identity_on_real_sys() {
        let probe = LinuxProbe::new();
        let devices = probe.list_devices().expect("device listing");
        assert!(!devices.is_empty(), "/sys/block is never empty");
        for device in &devices {
            assert!(device.id.as_str().starts_with("/dev/"));
        }
        let identity = probe
            .volume_identity(&VolumePath::new("/"))
            .expect("root volume identity");
        assert!(!identity.serial.is_empty());
    }
}
