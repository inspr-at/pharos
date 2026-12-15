//! Optional local service snapshot. A failed read is never a beacon failure.

use std::fs::OpenOptions;
use std::io::Read;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path};

use pharos_core::{
    HostReport, HostdashSnapshot, UnixSeconds, HOST_REPORT_SCHEMA, HOST_REPORT_V7_SCHEMA,
    HOST_REPORT_V7_VERSION, HOST_REPORT_VERSION, MAX_HOSTDASH_BYTES,
};

fn read_snapshot(path: &Path) -> Option<HostdashSnapshot> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir)) {
        return None;
    }
    // A pre-open check alone would race a path swap. Also check the opened
    // file and cap the bytes read, even if it grows while we read it.
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW);
    let file = options.open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > MAX_HOSTDASH_BYTES as u64 {
        return None;
    }
    #[cfg(unix)]
    if metadata.mode() & 0o022 != 0 || metadata.nlink() != 1 {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_HOSTDASH_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_HOSTDASH_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// A configured but unreadable board must stay visible even without a
/// local link. Preserve the ordinary heartbeat if even the small availability
/// flag exceeds the combined byte budget. The caller validates before sending.
pub(super) fn attach(report: &mut HostReport, path: Option<&Path>, now: UnixSeconds) {
    report.hostdash = None;
    report.hostdash_unavailable = false;
    if let Some(path) = path {
        report.schema = HOST_REPORT_SCHEMA.into();
        report.version = HOST_REPORT_VERSION;
        report.hostdash = read_snapshot(path).filter(|board| board.is_fresh(now));
        if report.hostdash.is_some() && report.validate_contract().is_ok() {
            return;
        }
        report.hostdash = None;
        report.hostdash_unavailable = true;
        if report.validate_contract().is_ok() {
            return;
        }
        report.hostdash_unavailable = false;
    }
    report.schema = HOST_REPORT_V7_SCHEMA.into();
    report.version = HOST_REPORT_V7_VERSION;
}

#[cfg(test)]
mod tests {
    use super::*;
    use pharos_core::{
        ServiceObservation, ServiceObservationState, HOSTDASH_SCHEMA, MAX_SERVICE_OBSERVATIONS,
    };
    use serde_json::json;
    use std::fs;

    fn write_board(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // Builders may have a group-writable umask.
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    fn report() -> HostReport {
        serde_json::from_value(json!({
            "schema":HOST_REPORT_V7_SCHEMA,"version":HOST_REPORT_V7_VERSION,"name":"node-a",
            "role":"server","heartbeat_interval_secs":60,"is_nix":true,"freshness":{"applicable":true}
        })).unwrap()
    }

    fn file(count: usize) -> Vec<u8> {
        let services: Vec<_> = (0..count)
            .map(|id| {
                json!({
                    "id":format!("svc-{id:016x}"),"name":"x".repeat(96),
                    "group":"g".repeat(96),"state":"running"
                })
            })
            .collect();
        serde_json::to_vec(&json!({
            "schema": HOSTDASH_SCHEMA, "host":"node-a","generated":1000,"services": services
        }))
        .unwrap()
    }

    fn assert_unavailable(report: &HostReport) {
        report.validate_contract().unwrap();
        assert_eq!(report.version, HOST_REPORT_VERSION);
        assert!(report.hostdash_unavailable);
        assert!(report.hostdash.is_none());
    }

    fn assert_v7(report: &HostReport) {
        assert!(!report.hostdash_unavailable);
        assert!(serde_json::to_value(report)
            .unwrap()
            .get("hostdash_unavailable")
            .is_none());
        report.validate_contract().unwrap();
        assert_eq!(report.version, HOST_REPORT_V7_VERSION);
        assert!(serde_json::to_value(report)
            .unwrap()
            .get("hostdash")
            .is_none());
    }

    #[test]
    fn beacon_reports_only_a_matching_current_snapshot() {
        let root = super::super::tests::kernel_fixture("hostdash");
        fs::create_dir(&root).unwrap();
        let path = root.join("services.json");
        let mut r = report();
        attach(&mut r, None, 1000);
        assert_v7(&r);
        for p in [path.as_path(), &root, Path::new("relative")] {
            attach(&mut r, Some(p), 1000);
            assert_unavailable(&r);
        }
        let mut bytes = file(1);
        bytes.resize(MAX_HOSTDASH_BYTES, b' ');
        write_board(&path, &bytes);
        attach(&mut r, Some(&path), 1299);
        r.validate_contract().unwrap();
        assert_eq!(r.version, HOST_REPORT_VERSION);
        assert_eq!(r.hostdash.as_ref().unwrap().generated, 1000);
        r.hostdash_unavailable = true;
        assert!(r.validate_contract().is_err());
        attach(&mut r, Some(&path), 1300);
        assert_unavailable(&r);
        attach(&mut r, Some(&path), 879);
        assert_unavailable(&r);
        r.name = "node-b".into();
        attach(&mut r, Some(&path), 1000);
        assert_unavailable(&r);
        r.name = "node-a".into();
        bytes.push(b' ');
        for bad in [bytes, vec![0xff], b"{".to_vec()] {
            fs::write(&path, bad).unwrap();
            attach(&mut r, Some(&path), 1000);
            assert_unavailable(&r);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            fs::write(&path, file(1)).unwrap();
            let link = root.join("link");
            symlink(&path, &link).unwrap();
            attach(&mut r, Some(&link), 1000);
            assert_unavailable(&r);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
            attach(&mut r, Some(&path), 1000);
            assert_unavailable(&r);
            let fifo = root.join("pipe");
            assert!(std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success());
            attach(&mut r, Some(&fifo), 1000);
            assert_unavailable(&r);
        }
        fs::remove_dir_all(root).unwrap();
        attach(&mut r, Some(&path), 1301);
        assert_unavailable(&r);
        attach(&mut r, None, 1302);
        assert_v7(&r);
        r.hostdash_unavailable = true;
        assert!(r.validate_contract().is_err());
    }

    #[test]
    fn hostdash_never_crowds_heartbeat_data_out_of_a_report() {
        let path = super::super::tests::kernel_fixture("hostdash-large");
        write_board(&path, &file(128));
        let mut r = report();
        attach(&mut r, Some(&path), 1000);
        assert!(r.hostdash.is_some());
        r.service_observations = (0..MAX_SERVICE_OBSERVATIONS)
            .map(|id| ServiceObservation {
                id: format!("service-{id}"),
                label: "Cache".into(),
                state: ServiceObservationState::Healthy,
                summary: "x".repeat(512),
            })
            .collect();
        attach(&mut r, Some(&path), 1000);
        assert_unavailable(&r);
        assert_eq!(r.service_observations.len(), MAX_SERVICE_OBSERVATIONS);
        fs::remove_file(path).unwrap();
    }
}
