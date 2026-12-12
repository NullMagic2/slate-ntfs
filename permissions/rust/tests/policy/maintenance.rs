//! Module: ntfs_permissions::maintenance::tests
//! Purpose: Verify the desktop command boundary without opening a device.
//! Created: 2026-12-12
//! Architecture: Test isolated request construction and checker event handling.

use super::*;

fn fixture() -> core::Drive {
    core::Drive {
        device: "/dev/sample1".into(),
        uuid: "1122334455667788".into(),
        label: "Sample".into(),
        size: 0,
        kind: core::Kind::Portable,
        model: String::new(),
        mountpoints: vec![],
    }
}

#[test]
fn format_requires_exact_confirmation_and_an_offline_volume() {
    let mut drive = fixture();
    let mut request = json!({"cmd":"format","mode":"quick","label":"New volume"});
    assert!(operation(&request, &drive).is_err());
    request["confirm"] = json!("/dev/sample2");
    assert!(operation(&request, &drive).is_err());
    request["confirm"] = json!(drive.device);
    let command = operation(&request, &drive).unwrap();
    assert_eq!(command.get_program(), FORMATTER);
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        ["/dev/sample1", "--expect-uuid", "1122334455667788", "--quick", "--label", "New volume", "--yes"]
    );
    drive.mountpoints.push("/media/example".into());
    assert!(operation(&request, &drive).is_err());
}

#[test]
fn panel_routes_checks_and_repairs_to_chkdsk() {
    for (mode, flag) in [("quick", "--quick-repair"), ("full", "--repair"), ("check", "--check")] {
        let cmd = operation(&json!({"cmd":"repair","mode":mode}), &fixture()).unwrap();
        assert_eq!(cmd.get_program(), CHECKER);
        let args = cmd.get_args().collect::<Vec<_>>();
        assert_eq!(args[0], "--progress");
        assert_eq!(args.iter().any(|arg| *arg == "--force"), mode == "full");
        assert_eq!(args[args.len() - 2], flag);
        assert_eq!(args.iter().any(|arg| *arg == "--unmount"), mode != "check");
    }
    assert!(operation(&json!({"cmd":"repair","mode":"--force"}), &fixture()).is_err());
}

#[test]
fn check_reports_recovery_and_file_progress_on_successful_audit() {
    let mut cmd = Command::new("/usr/bin/printf");
    let sample = RepairProgress::new(Phase::ScanMft, 1, 2).within(0, 40);
    cmd.arg("%s\n").args([sample.to_string(), "progress_file 28 My file.txt".into(), "write_ready=0".into()]);
    let mut events = Vec::new();
    let result = run(cmd, "check", |event| events.push(event)).unwrap();
    assert_eq!(result["message"], "Checks passed. Recovery is still required.");
    assert!(events.iter().any(|e| e["percent"] == 20 && e["file"] == "My file.txt  #28"));
    assert_eq!(events.last().unwrap()["percent"], COMPLETE_PERCENT);
}
