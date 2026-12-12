//! Module: ntfs_permissions::maintenance
//! Purpose: Run confirmed maintenance requests for an identified NTFS partition.
//! Created: 2026-12-12
//! Architecture: The privileged policy server forwards checker progress to HexTk.
//! The installed checker and formatter own the volume and all on-disk changes.

use ntfs_permissions::{core, label};
use serde_json::{json, Value};
use slate_ntfs_tools::progress_display::{DELEGATED_PROGRESS_ENV, FILE_PREFIX, FILE_PROGRESS_ENV};
use slate_ntfs_tools::recovery_io::{Phase, RepairProgress, COMPLETE_PERCENT};
use std::io::{self, BufRead, BufReader};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::process::{Command, Stdio};

const CHECKER: &str = "/usr/sbin/ntfs-chkdsk";
const FORMATTER: &str = "/usr/bin/ntfs-format";
const REPAIRED: i32 = 1;
const UNRESOLVED: i32 = 4;
const CHANGED: &str = "The selected volume changed. Refresh the drive list.";
const UNMOUNT: &str = "Unmount the volume first.";
const INVALID: &str = "Invalid maintenance request.";

fn operation(request: &Value, drive: &core::Drive) -> Result<Command, String> {
    let device = drive.device.as_str();
    let mode = request["mode"].as_str().ok_or(INVALID)?;
    let mut command = match request["cmd"].as_str() {
        Some("repair") => {
            let mut command = Command::new(CHECKER);
            command.arg("--progress").env(DELEGATED_PROGRESS_ENV, "1").env(FILE_PROGRESS_ENV, "1");
            match mode {
                "quick" => command.args(["--unmount", "--quick-repair"]),
                "full" => command.args(["--force", "--unmount", "--repair"]),
                "check" if drive.mountpoints.is_empty() => command.arg("--check"),
                "check" => return Err(UNMOUNT.into()),
                _ => return Err(INVALID.into()),
            };
            command.arg(device);
            command
        }
        Some("format") => {
            if !drive.mountpoints.is_empty() {
                return Err(UNMOUNT.into());
            }
            if request["confirm"].as_str() != Some(device) {
                return Err("The device path does not match.".into());
            }
            let name = request["label"].as_str().ok_or(INVALID)?;
            label::validate_label(name)?;
            let method = match mode {
                "quick" => "--quick",
                "full" => "--full",
                _ => return Err(INVALID.into()),
            };
            let mut command = Command::new(FORMATTER);
            command.args([device, "--expect-uuid", &drive.uuid, method, "--label", name, "--yes"]);
            command
        }
        _ => return Err(INVALID.into()),
    };
    command.stdin(Stdio::null());
    Ok(command)
}

/// Machine progress uses the same decoder and phase names as the CLI. A
/// phase can complete before the enclosing repair has finished verifying.
fn run(mut command: Command, mode: &str, mut emit: impl FnMut(Value)) -> io::Result<Value> {
    let format = command.get_program() == FORMATTER;
    let (reader, writer) = io::pipe()?;
    command.stdout(writer.try_clone()?).stderr(writer);
    let mut child = command.spawn()?;
    drop(command);
    let mut percent = None;
    let mut phase = if format { "Formatting" } else { "Starting…" };
    let mut last = String::new();
    let mut pending = false;
    emit(json!({"progress":phase}));
    for line in BufReader::new(reader).split(b'\n') {
        let bytes = line?;
        let line = String::from_utf8_lossy(&bytes);
        if let Some(progress) = RepairProgress::parse_line(&line) {
            let Some(stage) = Phase::from_code(progress.phase) else { continue };
            let overall = progress.overall_percentage;
            let next =
                if overall >= 0.0 { percent.max(Some((overall as u32).min(COMPLETE_PERCENT - 1))) } else { percent };
            if stage != Phase::Complete && (next != percent || phase != stage.label()) {
                phase = stage.label();
                percent = next;
                emit(json!({"progress":phase, "percent":percent}));
            }
        } else if let Some(target) = line.strip_prefix(FILE_PREFIX) {
            let (number, name) = target.split_once(' ').unwrap_or((target, ""));
            let file = format!("{name}  #{number}");
            emit(json!({"progress":phase, "percent":percent, "file":file.trim()}));
        } else if line.starts_with("write_ready=0") {
            pending = true;
        } else if line.starts_with("ntfs-chkdsk:") || line.starts_with("FAILURE:") || line.contains("severity=error") {
            last = line.into_owned();
        }
    }
    let code = child.wait()?.code();
    let message = match (format, code, mode) {
        (true, Some(0), _) => "NTFS format verified.",
        (true, _, _) => "Formatting failed.",
        (false, Some(0), "check") if pending => "Checks passed. Recovery is still required.",
        (false, Some(0), "check") => "No filesystem errors found.",
        (false, Some(0), "quick") => "No recorded repairs needed.",
        (false, Some(0), _) => "No repairs needed.",
        (false, Some(REPAIRED), "quick") => "Recorded repairs verified.",
        (false, Some(REPAIRED), "full") => "Filesystem repaired.",
        (false, Some(UNRESOLVED), "quick") => "Quick repair could not finish. Run full repair.",
        (false, Some(UNRESOLVED), _) => "Filesystem problems remain.",
        _ => "Filesystem operation failed.",
    };
    let success = code == Some(0) || (!format && mode != "check" && code == Some(REPAIRED));
    if success {
        emit(json!({"progress":"complete", "percent":COMPLETE_PERCENT}));
        last.clear();
    }
    Ok(json!({"message":message, "detail":last, "success":success}))
}

pub fn execute(request: &Value, emit: impl FnMut(Value)) -> Result<Value, String> {
    let device = request["device"].as_str().ok_or(INVALID)?;
    let uuid = request["uuid"].as_str().ok_or(INVALID)?;
    // Match both fields against a fresh inventory. Never accept arbitrary paths,
    // whole disks or a replacement device using the old partition's name.
    let drive = core::list_drives()?.into_iter().find(|d| d.device == device && d.uuid == uuid).ok_or(CHANGED)?;
    let metadata = Path::new(device).metadata().map_err(|_| CHANGED)?;
    let id = metadata.rdev();
    let partition = format!("/sys/dev/block/{}:{}/partition", libc::major(id), libc::minor(id));
    if !metadata.file_type().is_block_device()
        || !Path::new(&partition).is_file()
        || core::device_uuid(device).as_deref() != Some(uuid)
    {
        return Err(CHANGED.into());
    }
    let command = operation(request, &drive)?;
    let result = run(command, request["mode"].as_str().ok_or(INVALID)?, emit).map_err(|error| error.to_string())?;
    if request["cmd"] == "format" && result["success"] == true {
        // Refresh the newly generated UUID and label in the desktop inventory.
        let _ = Command::new("/usr/bin/udevadm").args(["trigger", "--action=change", "--settle", device]).output();
    }
    Ok(result)
}

#[cfg(test)]
#[path = "../tests/policy/maintenance.rs"]
mod tests;
