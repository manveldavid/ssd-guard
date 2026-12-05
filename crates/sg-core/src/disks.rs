//! Pure logic of the `disks` subcommand (UX.md): building the machine result
//! value and the human-readable table from probed devices. Platform-free so
//! it can be tested against a mock [`crate::traits::DeviceProbe`].

use serde::Serialize;

use crate::traits::DeviceInfo;

/// Result payload of the `disks` command. The schema (field names, order and
/// value forms) is pinned by the golden test below (TESTING.md §3):
/// `{"disks":[{"id":..,"type":..,"bus":..,"size_bytes":..,"letters":[..],"label":..}]}`.
#[derive(Debug, Clone, Serialize)]
pub struct DisksResult {
    pub disks: Vec<DeviceInfo>,
}

/// Builds the machine result value for `disks` from the probed devices.
///
/// An empty or missing label serializes as `null`; an empty device list is
/// not an error (`ok:true`, `{"disks":[]}`).
pub fn build_result(devices: &[DeviceInfo]) -> serde_json::Value {
    let cleaned: Vec<DeviceInfo> = devices
        .iter()
        .map(|d| {
            let mut d = d.clone();
            if d.label.as_deref().is_some_and(str::is_empty) {
                d.label = None;
            }
            d
        })
        .collect();
    serde_json::to_value(DisksResult { disks: cleaned })
        .expect("DeviceInfo serialization is infallible")
}

/// Renders the human-readable table: a header line plus one row per disk.
/// Unknown values are shown as `unknown`, missing letters/labels as `-`.
pub fn render_table(devices: &[DeviceInfo]) -> String {
    const HEADERS: [&str; 6] = ["ID", "TYPE", "BUS", "SIZE", "LETTERS", "LABEL"];

    let rows: Vec<[String; 6]> = devices
        .iter()
        .map(|d| {
            [
                d.id.as_str().to_owned(),
                d.kind.display_name().to_owned(),
                d.bus.display_name().to_owned(),
                d.size_bytes
                    .map(format_size)
                    .unwrap_or_else(|| "unknown".to_owned()),
                if d.letters.is_empty() {
                    "-".to_owned()
                } else {
                    d.letters.join(" ")
                },
                d.label
                    .as_deref()
                    .filter(|l| !l.is_empty())
                    .unwrap_or("-")
                    .to_owned(),
            ]
        })
        .collect();

    let mut widths = HEADERS.map(str::len);
    for row in &rows {
        for (i, cell) in row.iter().enumerate() {
            widths[i] = widths[i].max(cell.len());
        }
    }

    let mut lines = Vec::with_capacity(rows.len() + 1);
    lines.push(pad_row(&HEADERS.map(str::to_owned), &widths));
    for row in &rows {
        lines.push(pad_row(row, &widths));
    }
    lines.join("\n")
}

/// One table row, cells left-padded to the column width (two-space gap;
/// the last column is not padded).
fn pad_row(cells: &[String; 6], widths: &[usize; 6]) -> String {
    let mut line = String::new();
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            line.push_str("  ");
        }
        line.push_str(cell);
        if i + 1 < cells.len() {
            for _ in cell.chars().count()..widths[i] {
                line.push(' ');
            }
        }
    }
    line
}

/// Formats a byte count in decimal (marketing) units, as disk sizes are
/// usually quoted: `2 TB` = 2·10^12 bytes. Trailing `.0` is trimmed.
pub fn format_size(bytes: u64) -> String {
    const UNITS: [(u64, &str); 6] = [
        (1, "B"),
        (1_000, "KB"),
        (1_000_000, "MB"),
        (1_000_000_000, "GB"),
        (1_000_000_000_000, "TB"),
        (1_000_000_000_000_000, "PB"),
    ];
    let unit = UNITS.iter().rev().find(|(size, _)| bytes >= *size);
    let (size, name) = unit.unwrap_or(&UNITS[0]);
    let value = bytes as f64 / *size as f64;
    let text = if value >= 100.0 {
        format!("{value:.0}")
    } else {
        format!("{value:.1}")
    };
    let text = text.strip_suffix(".0").unwrap_or(&text);
    format!("{text} {name}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::SgError;
    use crate::traits::{BusKind, DeviceId, DeviceProbe, DiskIdentity, MediaKind, VolumePath};

    /// Mock probe from the step task: SSD SATA 2 TB with letter E: "ARCHIVE",
    /// HDD on an unknown bus, NVMe with letter C: and no label.
    struct MockProbe(Vec<DeviceInfo>);

    impl DeviceProbe for MockProbe {
        fn list_devices(&self) -> Result<Vec<DeviceInfo>, SgError> {
            Ok(self.0.clone())
        }

        fn volume_identity(&self, _volume: &VolumePath) -> Result<DiskIdentity, SgError> {
            Ok(DiskIdentity {
                serial: "00112233".to_owned(),
                size_bytes: Some(2_000_398_934_016),
                label: Some("ARCHIVE".to_owned()),
            })
        }
    }

    fn mock_devices() -> Vec<DeviceInfo> {
        MockProbe(vec![
            DeviceInfo {
                id: DeviceId::new(r"\\.\PhysicalDrive0"),
                kind: MediaKind::Ssd,
                bus: BusKind::Sata,
                size_bytes: Some(2_000_398_934_016),
                letters: vec!["E:".to_owned()],
                label: Some("ARCHIVE".to_owned()),
            },
            DeviceInfo {
                id: DeviceId::new(r"\\.\PhysicalDrive1"),
                kind: MediaKind::Hdd,
                bus: BusKind::Unknown,
                size_bytes: Some(500_107_862_016),
                letters: Vec::new(),
                label: None,
            },
            DeviceInfo {
                id: DeviceId::new(r"\\.\PhysicalDrive2"),
                kind: MediaKind::Ssd,
                bus: BusKind::Nvme,
                size_bytes: Some(1_000_204_886_016),
                letters: vec!["C:".to_owned()],
                label: None,
            },
        ])
        .list_devices()
        .expect("mock probe always succeeds")
    }

    #[test]
    fn golden_result_json() {
        // Pins the disks result schema: field names, value forms (lowercase
        // enums, letters array, null for absent size/label). Nested result
        // keys follow serde_json's deterministic sorted-map order — the
        // convention pinned by step 2 (contract.rs golden).
        let devices = mock_devices();
        let golden = r#"{"disks":[{"bus":"sata","id":"\\\\.\\PhysicalDrive0","label":"ARCHIVE","letters":["E:"],"size_bytes":2000398934016,"type":"ssd"},{"bus":"unknown","id":"\\\\.\\PhysicalDrive1","label":null,"letters":[],"size_bytes":500107862016,"type":"hdd"},{"bus":"nvme","id":"\\\\.\\PhysicalDrive2","label":null,"letters":["C:"],"size_bytes":1000204886016,"type":"ssd"}]}"#;
        assert_eq!(
            serde_json::to_string(&build_result(&devices)).unwrap(),
            golden
        );
    }

    #[test]
    fn empty_and_missing_labels_serialize_as_null() {
        let mut devices = mock_devices();
        devices[0].label = Some(String::new());
        let json = build_result(&devices);
        assert_eq!(json["disks"][0]["label"], serde_json::Value::Null);
        assert_eq!(json["disks"][2]["label"], serde_json::Value::Null);
    }

    #[test]
    fn empty_device_list_is_empty_disks_array() {
        let devices = MockProbe(Vec::new()).list_devices().unwrap();
        let json = build_result(&devices);
        assert_eq!(json, serde_json::json!({"disks": []}));
    }

    #[test]
    fn human_table_contains_disk_rows() {
        let devices = mock_devices();
        let table = render_table(&devices);
        assert!(table.contains("ID"), "header present");
        assert!(table.contains(r"\\.\PhysicalDrive0"));
        assert!(table.contains("E:"));
        assert!(table.contains("ARCHIVE"));
        assert!(table.contains("2 TB"));
        assert!(table.contains(r"\\.\PhysicalDrive1"));
        assert!(table.contains("HDD"));
        assert!(table.contains("unknown"));
        assert!(table.contains(r"\\.\PhysicalDrive2"));
        assert!(table.contains("NVMe"));
        assert!(table.contains("C:"));
        // Device without letters/label shows placeholders.
        assert!(table.matches('-').count() >= 2);
    }

    #[test]
    fn empty_table_is_header_only() {
        let table = render_table(&[]);
        assert!(table.contains("ID"));
        assert!(table.contains("LABEL"));
        assert_eq!(table.lines().count(), 1);
    }

    #[test]
    fn size_formatting_decimal_units() {
        assert_eq!(format_size(0), "0 B");
        assert_eq!(format_size(512), "512 B");
        assert_eq!(format_size(1_500), "1.5 KB");
        // Values below 100 show one decimal; larger ones round to whole units.
        assert_eq!(format_size(47_690_000_000), "47.7 GB");
        assert_eq!(format_size(476_900_000_000), "477 GB");
        assert_eq!(format_size(2_000_398_934_016), "2 TB");
        assert_eq!(format_size(1_000_204_886_016), "1 TB");
        assert_eq!(format_size(500_107_862_016), "500 GB");
    }
}
