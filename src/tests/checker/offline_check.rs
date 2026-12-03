//! Module: slate_ntfs_tools::offline_check::tests
//! Purpose: Verify offline mount coordination and progress reporting.
//! Created: 2026-12-02
//! Architecture: Private lock files exercise the checker lock and its status protocol.

use super::*;
use std::os::fd::AsRawFd;
use std::sync::mpsc;

#[test]
fn mount_paths_decode_once_and_preserve_non_utf8() {
    use std::os::unix::ffi::OsStrExt;

    let path = crate::linux::mount_path(b"/mnt/a\\040b\\011c\\012d\\134040\xff");
    assert_eq!(path.as_os_str().as_bytes(), b"/mnt/a b\tc\nd\\040\xff");
}

#[test]
fn parse_and_format_wait_messages_cover_helper_other_holder_and_missing_status() {
    let device = Path::new("/dev/sdb1");
    let helper = parse_lock_status("pid=4242\nholder=mount.ntfs\nactivity=replaying\tthe\x07journal\n");
    assert_eq!(helper.pid, Some(4242));
    assert_eq!(helper.holder.as_deref(), Some("mount.ntfs"));
    assert_eq!(helper.activity.as_deref(), Some("replaying the journal"));
    assert_eq!(
        format_wait_message("ntfs-chkdsk", device, Some(&helper)),
        "ntfs-chkdsk: waiting for the mount helper (pid 4242) on /dev/sdb1: replaying the journal"
    );

    let repair = parse_lock_status("pid=77\nholder=fsck.ntfsrs\nactivity=repairing offline\n");
    assert_eq!(
        format_wait_message("ntfs-chkdsk", device, Some(&repair)),
        "ntfs-chkdsk: waiting for fsck.ntfsrs (pid 77) on /dev/sdb1: repairing offline"
    );

    assert_eq!(
        format_wait_message("ntfs-chkdsk", device, None),
        "ntfs-chkdsk: waiting for the mount helper to finish with /dev/sdb1"
    );
}

#[test]
fn acquire_lock_reports_mount_helper_phase_transitions_and_cleans_up_status() {
    let dir = std::env::temp_dir().join(format!("slate-w32-lock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let lock_path = dir.join("offline-8:11.lock");
    let status_path = dir.join("offline-8:11.status");
    let device = Path::new("/dev/sdb1");

    let holder_file = OpenOptions::new().create(true).truncate(false).write(true).open(&lock_path).unwrap();
    assert_eq!(unsafe { libc::flock(holder_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) }, 0);
    fs::write(&status_path, "pid=1234\nholder=mount.ntfs\nactivity=replaying the journal\n").unwrap();

    let (seen_tx, seen_rx) = mpsc::channel::<usize>();
    let status_for_holder = status_path.clone();
    let holder_thread = std::thread::spawn(move || {
        seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        fs::write(
            &status_for_holder,
            "pid=1234\nholder=mount.ntfs\nactivity=retrying writable mount on /media/usb after journal recovery\n",
        )
        .unwrap();
        seen_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let _ = fs::remove_file(&status_for_holder);
        drop(holder_file);
    });

    let mut messages = Vec::new();
    let guard = acquire_lock_at(
        &lock_path,
        &status_path,
        device,
        "ntfs-chkdsk",
        Duration::from_millis(10),
        &mut |line| {
            messages.push(line.to_owned());
            let _ = seen_tx.send(messages.len());
        },
    )
    .unwrap();
    holder_thread.join().unwrap();

    assert_eq!(
        messages,
        vec![
            "ntfs-chkdsk: waiting for the mount helper (pid 1234) on /dev/sdb1: replaying the journal",
            "ntfs-chkdsk: waiting for the mount helper (pid 1234) on /dev/sdb1: retrying writable mount on /media/usb after journal recovery",
        ]
    );
    let own = read_lock_status(&status_path).unwrap();
    assert_eq!(own.pid, Some(std::process::id()));
    assert_eq!(own.holder.as_deref(), Some("ntfs-chkdsk"));
    assert_eq!(own.activity.as_deref(), Some("checking or repairing offline"));

    drop(guard);
    assert!(!status_path.exists());
    let _ = fs::remove_dir_all(&dir);
}
