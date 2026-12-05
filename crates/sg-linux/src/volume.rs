//! Linux volume mapping (ARCHITECTURE.md, sg-linux/volume.rs): mounted
//! volumes and their backing devices, from `/proc/self/mountinfo`.
//!
//! A volume on Linux is a **mount point** (the `VolumePath` convention).
//! [`mount_for_path`] resolves any filesystem path to the deepest mount
//! point that contains it, so verify/refresh roots nested below a mount
//! (`/mnt/archive/data`) still identify the right volume. Partition devices
//! (`/dev/sda1`) are attributed to whole disks (`/dev/sda`) by
//! [`belongs_to_disk`] (the probe lists whole disks only).

/// One parsed line of `/proc/self/mountinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountEntry {
    /// `major:minor` of the backing device (`"8:1"`).
    pub major_minor: String,
    /// Mount point, with the kernel's octal escapes decoded
    /// (`"\040"` → space).
    pub mount_point: String,
    /// Filesystem type (`"ext4"`, `"9p"`, `...`).
    pub fs_type: String,
    /// Source of the mount as the kernel reports it (`"/dev/sda1"`, `"C:\"`
    /// for drvfs, `"tmpfs"`, ...).
    pub source: String,
}

/// Reads and parses the kernel mount table of the running process.
pub fn read_mount_table() -> Result<Vec<MountEntry>, SgError> {
    let text = std::fs::read_to_string("/proc/self/mountinfo")
        .map_err(|err| SgError::Other(format!("cannot read /proc/self/mountinfo: {err}")))?;
    Ok(parse_mountinfo(&text))
}

/// Parses the `/proc/self/mountinfo` content into entries; malformed lines
/// are skipped (defensive — the format has stable mandatory fields).
///
/// Format: `ID parent major:minor root mountpoint mountOptions [optional…] -
/// fsType source superOptions`. Only the fields this backend needs are kept.
pub fn parse_mountinfo(text: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // Mandatory prefix: 5 fields, then optional fields up to the "-"
        // separator, then fsType + source (superOptions is optional too).
        if fields.len() < 5 {
            continue;
        }
        let separator = match fields.iter().position(|f| *f == "-") {
            Some(pos) => pos,
            None => continue,
        };
        if separator < 5 || separator + 2 >= fields.len() {
            continue;
        }
        let mount_point = unescape_mount_path(fields[4]);
        let source = unescape_mount_path(fields[separator + 2]);
        entries.push(MountEntry {
            major_minor: fields[2].to_owned(),
            mount_point,
            fs_type: fields[separator + 1].to_owned(),
            source,
        });
    }
    entries
}

/// Decodes the kernel's octal escapes in mount paths (`proc(5)`): space
/// `\040`, tab `\011`, newline `\012`, backslash `\134`.
pub fn unescape_mount_path(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'\\' && at + 4 <= bytes.len() {
            let oct = &text[at + 1..at + 4];
            let valid = oct
                .bytes()
                .all(|b| b.is_ascii_digit() && (b as char) <= '7');
            if valid {
                let value = u8::from_str_radix(oct, 8).expect("validated octal digits above");
                out.push(value as char);
                at += 4;
                continue;
            }
        }
        // Paths are kernel-reported UTF-8; non-escape bytes pass through.
        let chunk_len = utf8_len_at(bytes, at);
        out.push_str(&text[at..at + chunk_len]);
        at += chunk_len;
    }
    out
}

/// Length of the UTF-8 sequence starting at `at` (1 for ASCII / garbage).
fn utf8_len_at(bytes: &[u8], at: usize) -> usize {
    let lead = bytes[at];
    let len = if lead >= 0xF0 {
        4
    } else if lead >= 0xE0 {
        3
    } else if lead >= 0xC0 {
        2
    } else {
        1
    };
    len.min(bytes.len() - at)
}

/// The deepest mount entry whose mount point contains `path` (a canonical,
/// absolute path). `/` matches everything; a longer mount point wins, so a
/// bind mount or nested volume shadows its parent.
pub fn mount_for_path<'a>(path: &str, mounts: &'a [MountEntry]) -> Option<&'a MountEntry> {
    let mut best: Option<&MountEntry> = None;
    let mut best_len = 0usize;
    for mount in mounts {
        let point = &mount.mount_point;
        let contained = path == point
            || (path.starts_with(point)
                && (point.ends_with('/') || path.as_bytes().get(point.len()) == Some(&b'/')));
        if contained && point.len() >= best_len {
            best = Some(mount);
            best_len = point.len();
        }
    }
    best
}

/// True when `dev` is the whole disk `disk` or one of its partitions:
/// `/dev/sda1` → `sda` (remainder starts with a digit), `/dev/nvme0n1p2` →
/// `nvme0n1` (remainder starts with `p` + digit); the whole disk itself
/// (`sda` == `sda`) counts as its own. Different disks are false (`sdaa` is
/// not `sda`).
pub fn belongs_to_disk(disk: &str, dev: &str) -> bool {
    let Some(rest) = dev.strip_prefix(disk) else {
        return false;
    };
    let mut chars = rest.chars();
    match chars.next() {
        None => true, // the whole disk itself
        Some(c) if c.is_ascii_digit() => true,
        Some('p') => chars.next().is_some_and(|c| c.is_ascii_digit()),
        _ => false,
    }
}

/// Basename of a kernel device source (`/dev/sda1` → `sda1`). Non-device
/// sources (`C:\`, `tmpfs`, NFS exports) have none.
pub fn device_basename(source: &str) -> Option<&str> {
    source.strip_prefix("/dev/").filter(|rest| !rest.is_empty())
}

use sg_core::error::SgError;

#[cfg(test)]
mod tests {
    use super::*;

    const REALISTIC: &str = "\
20 1 0:20 / / rw,relatime - ext4 /dev/sda3 rw,errors=remount-ro
21 20 0:21 / /dev rw,nosuid - devtmpfs udev rw,size=812688k
32 20 8:2 / /home rw,relatime - ext4 /dev/sda2 rw
48 20 0:41 / /mnt/c rw,relatime,dirsync - 9p C:\\ rw,aname=drvfs
54 20 0:45 /snap /mnt/archive rw,nodev master:1 - btrfs /dev/sdb1 rw,subvol=/snap
60 20 0:50 / /mnt/with\\040space rw - ext4 /dev/sdc1 rw
66 20 0:55 / /tmp rw,nosuid - tmpfs tmpfs rw
";

    #[test]
    fn mountinfo_parse_keeps_needed_fields() {
        let mounts = parse_mountinfo(REALISTIC);
        assert_eq!(mounts.len(), 7);
        let root = &mounts[0];
        assert_eq!(root.major_minor, "0:20");
        assert_eq!(root.mount_point, "/");
        assert_eq!(root.fs_type, "ext4");
        assert_eq!(root.source, "/dev/sda3");

        // The drvfs (WSL) line: source is the Windows path "C:\".
        let c_drive = mounts.iter().find(|m| m.mount_point == "/mnt/c").unwrap();
        assert_eq!(c_drive.fs_type, "9p");
        assert_eq!(c_drive.source, "C:\\");

        // Optional fields (master:1) sit before the separator and are skipped.
        let btrfs = mounts
            .iter()
            .find(|m| m.fs_type == "btrfs")
            .expect("btrfs line parsed");
        assert_eq!(btrfs.source, "/dev/sdb1");
    }

    #[test]
    fn mountinfo_skips_malformed_lines() {
        let text = "just one field\n\n20 1 0:20 / / rw - ext4 /dev/sda3 rw\nno separator here at all and still more fields to be long enough\n";
        let mounts = parse_mountinfo(text);
        assert_eq!(mounts.len(), 1);
        assert_eq!(mounts[0].source, "/dev/sda3");
    }

    #[test]
    fn mount_path_escapes_decode() {
        assert_eq!(
            unescape_mount_path("/mnt/with\\040space"),
            "/mnt/with space"
        );
        assert_eq!(unescape_mount_path("/mnt/tab\\011x"), "/mnt/tab\tx");
        assert_eq!(unescape_mount_path("/mnt/nl\\012x"), "/mnt/nl\nx");
        assert_eq!(unescape_mount_path("/mnt/bs\\134x"), "/mnt/bs\\x");
        // Non-escape sequences pass through unchanged.
        assert_eq!(unescape_mount_path("/plain/path"), "/plain/path");
        assert_eq!(unescape_mount_path("/x\\9y"), "/x\\9y"); // 9 is not octal
        assert_eq!(unescape_mount_path("/x\\"), "/x\\"); // dangling escape
                                                         // Unicode survives (kernel paths are UTF-8).
        assert_eq!(unescape_mount_path("/mnt/данные"), "/mnt/данные");
    }

    #[test]
    fn deepest_mount_wins_and_boundaries_hold() {
        let mounts = parse_mountinfo(REALISTIC);
        // Plain root.
        let found = mount_for_path("/", &mounts).unwrap();
        assert_eq!(found.mount_point, "/");
        // Nested path picks the deeper mount, not the root.
        let found = mount_for_path("/mnt/archive/data/file.txt", &mounts).unwrap();
        assert_eq!(found.mount_point, "/mnt/archive");
        // Boundary check: "/mnt/archivex" is NOT under "/mnt/archive".
        let found = mount_for_path("/mnt/archivex", &mounts).unwrap();
        assert_eq!(found.mount_point, "/");
        // Sibling with a shared prefix picks its own mount.
        let found = mount_for_path("/mnt/c/Users", &mounts).unwrap();
        assert_eq!(found.mount_point, "/mnt/c");
        // Unknown absolute path falls back to the root mount.
        let found = mount_for_path("/usr/bin", &mounts).unwrap();
        assert_eq!(found.mount_point, "/");
        assert_eq!(mount_for_path("relative/path", &mounts), None);
    }

    #[test]
    fn disk_membership_covers_partitions() {
        assert!(belongs_to_disk("sda", "sda"));
        assert!(belongs_to_disk("sda", "sda1"));
        assert!(belongs_to_disk("sda", "sda15"));
        assert!(belongs_to_disk("nvme0n1", "nvme0n1"));
        assert!(belongs_to_disk("nvme0n1", "nvme0n1p2"));
        assert!(belongs_to_disk("mmcblk0", "mmcblk0p1"));
        // Sibling names must not collide.
        assert!(!belongs_to_disk("sda", "sdaa"));
        assert!(!belongs_to_disk("sda", "sdab1"));
        assert!(!belongs_to_disk("sda", "sdb1"));
        assert!(!belongs_to_disk("sda", "nvme0n1"));
    }

    #[test]
    fn device_basenames_extract() {
        assert_eq!(device_basename("/dev/sda1"), Some("sda1"));
        assert_eq!(device_basename("/dev/nvme0n1p2"), Some("nvme0n1p2"));
        assert_eq!(device_basename("/dev/mapper/vg-lv"), Some("mapper/vg-lv"));
        assert_eq!(device_basename("C:\\"), None);
        assert_eq!(device_basename("tmpfs"), None);
        assert_eq!(device_basename("/dev/"), None);
    }
}
