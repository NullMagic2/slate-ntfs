#!/usr/bin/env python3
"""Module: kernel.tests.online_scan_vm
Purpose: Exercise snapshot scans, mounted repairs and offline queues on private disks.
Created: 2026-11-26
Architecture: Reuses shutdown_vm staging, owns disposable fixture copies, and
runs the production checker against the real Linux module inside KVM.
"""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import test_shutdown_vm as guest

MEMORY_MIB = 1024
CPU_COUNT = 2
VM_TIMEOUT_SECONDS = 240
STATE_BYTES = 128 << 20
SURFACE_STATE_BYTES = 512 << 20
EXTERNAL_DIRECTORY_MODE = 0o700
MAXIMUM_SNAPSHOT_BYTES = 64 << 20
FIXTURE_NAMES = ("base", "online", "deferred", "blocked", "stale", "queue-failure")

CONTROLLER = r'''#!/bin/sh
# Module: kernel.tests.online_scan_controller
# Purpose: Verify the mounted checker and retained offline worklists.
# Created: 2026-11-26
# Architecture: Runs only in the private online-scan guest.
set -eu
export PATH=/bin:/usr/bin:/usr/sbin:/sbin
root=/mnt/data
checker=/bin/ntfs-chkdsk
mkdir -p "$root" /mnt/other /state
mount -t ext4 /dev/vdb /state
chmod 0700 /state
fail()
{
    echo B19_FAILED
    dmesg
    poweroff -f
}
trap fail EXIT
mount_data()
{
    mount -i -t ntfsrs -o 'rw,compatibility=ntfs,sidmap=@SID_MAP@' "$1" "$root"
}
check_payloads()
{
    mount -i -t ntfsrs -o 'ro,compatibility=ntfs,sidmap=@SID_MAP@' "$1" "$root"
    test-online-scan-guest verify "$root" "$1"
    umount "$root"
}
scan_error()
{
    if "$@"; then exit 1; else test "$?" -eq 4; fi
}
mount_data /dev/vda
"$checker" --online-check "$root" /dev/vda
"$checker" --json --online-scan "$root" /dev/vda /state/clean.queue > /state/clean.json
cat /state/clean.json
test ! -e /state/clean.queue
"$checker" --quick --json --online-scan "$root" /dev/vda /state/quick.queue > /state/quick.json
cat /state/quick.json
test ! -e /state/quick.queue
"$checker" --skip-cycles --quick --json --online-scan "$root" /dev/vda /state/skipped.queue > /state/skipped.json
cat /state/skipped.json
test ! -e /state/skipped.queue
for kind in snapshot snapshot-concurrent lifetime concurrent; do test-online-scan-guest "$kind" "$root" /dev/vda; done
test-online-scan-guest unprivileged "$root" /dev/vda
test-online-scan-guest view "$root" /mnt/other
if "$checker" --online-repair-ea /mnt/other/b19-ea.bin; then exit 1; fi
if "$checker" --online-repair-data /mnt/other/b19-left.bin; then exit 1; fi
if "$checker" --online-repair-allocation /mnt/other 0; then exit 1; fi
umount /mnt/other
mount --bind "$root" /mnt/other
mount -o remount,bind,ro /mnt/other
if "$checker" --online-repair-ea /mnt/other/b19-ea.bin; then exit 1; fi
if "$checker" --online-repair-data /mnt/other/b19-left.bin; then exit 1; fi
if "$checker" --online-repair-allocation /mnt/other 0; then exit 1; fi
umount /mnt/other
echo B19_RESTRICTED_PASS
if "$checker" --online-check "$root" /dev/vdc; then exit 1; fi
if "$checker" --log "$root/report" --online-check "$root" /dev/vda; then exit 1; fi
mkdir "$root/tmp"
if TMPDIR="$root/tmp" "$checker" --online-check "$root" /dev/vda; then exit 1; fi
if (cd "$root" && "$checker" --online-check "$root" /dev/vda); then exit 1; fi
if "$checker" --log /dev/full --online-check "$root" /dev/vda; then exit 1; fi
printf 'writes resumed\n' > "$root/after-failure.txt"
sync
umount "$root"
"$checker" --check /dev/vda
"$checker" --recovery-status /dev/vda | grep dirty=0
check_payloads /dev/vda
echo B19_HEALTHY_PASS
dd if=/dev/vdd of=/state/renumber.img bs=1M
first=$(losetup -f)
losetup "$first" /state/renumber.img
mount_data "$first"
scan_error "$checker" --skip-cycles --defer-repairs --online-scan "$root" "$first" /state/renumber.queue
umount "$root"
losetup -d "$first"
dd if=/dev/zero of=/state/reserved.img bs=1M count=1
losetup "$first" /state/reserved.img
second=$(losetup -f)
test "$first" != "$second"
losetup "$second" /state/renumber.img
echo "B20_DEVICE_RENUMBER first=$first second=$second"
before=$(sha256sum /state/renumber.img)
if "$checker" --spotfix /state/renumber.img /state/renumber.queue /state/regular-refused.journal; then exit 1; fi
test ! -e /state/regular-refused.journal
test-online-scan-guest claim "$root" "$second"
test "$before" = "$(sha256sum /state/renumber.img)"
mkdir -p /dev/disk/by-uuid
ln -s "$second" /dev/disk/by-uuid/b20-private-target
"$checker" --spotfix /dev/disk/by-uuid/b20-private-target /state/renumber.queue /state/renumber.journal
"$checker" --check "$second"
"$checker" --recovery-status "$second" | grep '^dirty=0$'
check_payloads "$second"
losetup -d "$second"
losetup -d "$first"
echo B20_RENUMBERED_CLAIM_PASS
if [ '@CYCLE_FIXTURE@' = 1 ]; then
    target=/dev/vdh
    scan_error "$checker" --skip-cycles --check "$target"
    scan_error "$checker" --check "$target"
    if SLATE_NTFS_TEST_REPAIR_STOP_AFTER_SYNC=3 "$checker" --skip-cycles \
        --repair-in-place "$target" /state/cycle.journal; then exit 1; fi
    test -s /state/cycle.journal
    before=$(sha256sum "$target")
    if "$checker" --resume-repair "$target" /state/cycle.journal; then exit 1; fi
    test "$before" = "$(sha256sum "$target")"
    "$checker" --skip-cycles --resume-repair "$target" /state/cycle.journal
    "$checker" --skip-cycles --check "$target"
    scan_error "$checker" --check "$target"
    mount -i -t ntfsrs -o 'ro,compatibility=ntfs,sidmap=@SID_MAP@' "$target" "$root"
    "$checker" --skip-cycles --defer-repairs --json \
        --online-scan "$root" "$target" /state/cycle.queue > /state/cycle.json
    test ! -e /state/cycle.queue
    umount "$root"
    if SLATE_NTFS_TEST_REPAIR_STOP_AFTER_SYNC=3 "$checker" --skip-cycles --recover-in-place "$target" \
        --archive /state/cycle.archive --loss-map /state/cycle.loss \
        --journal /state/cycle-surface.journal; then exit 1; fi
    test -s /state/cycle-surface.journal
    before=$(sha256sum "$target")
    if "$checker" --resume-device-recovery "$target" --archive /state/cycle.archive \
        --loss-map /state/cycle.loss --journal /state/cycle-surface.journal; then exit 1; fi
    test "$before" = "$(sha256sum "$target")"
    "$checker" --skip-cycles --resume-device-recovery "$target" --archive /state/cycle.archive \
        --loss-map /state/cycle.loss --journal /state/cycle-surface.journal
    "$checker" --skip-cycles --check "$target"
    scan_error "$checker" --check "$target"
    "$checker" --recovery-status "$target" | grep '^dirty=0$'
    echo B21_CYCLE_SKIP_PASS
fi
if [ -b /dev/vdh ] && [ '@CYCLE_FIXTURE@' = 0 ]; then
    target=/dev/vdh
    "$checker" --spotfix-status "$target" | grep '^native_log_pending=@NATIVE_PENDING@ '
    mount -i -t ntfsrs -o 'ro,compatibility=ntfs,sidmap=@SID_MAP@' "$target" "$root"
    if "$checker" --spotfix "$target" /state/native-busy.journal; then exit 1; fi
    test ! -e /state/native-busy.journal
    umount "$root"
    if SLATE_NTFS_TEST_REPAIR_STOP_AFTER_SYNC=4 "$checker" --spotfix "$target" /state/native.journal; then exit 1; fi
    test -s /state/native.journal
    "$checker" --recovery-status "$target" | grep '^dirty=1$'
    # A short spot plan may already have published its acknowledgement here.
    "$checker" --spotfix-status "$target" | grep -E '^native_log_pending=(@NATIVE_PENDING@|0) '
    "$checker" --resume-repair "$target" /state/native.journal
    "$checker" --spotfix-status "$target" | grep -E '^native_log_(pending=0 |stored_pending=0$)'
    "$checker" --recovery-status "$target" | grep '^dirty=0$'
    "$checker" --check "$target"
    "$checker" --spotfix "$target" /state/native-empty.journal
    test ! -e /state/native-empty.journal
    mount_data "$target"
    sha256sum "$root/b20-data.txt" | grep '^@NATIVE_HASH@ '
    printf 'write after native log repair\n' > "$root/after-native.txt"
    sync
    umount "$root"
    "$checker" --recovery-status "$target" | grep '^dirty=0$'
    "$checker" --spotfix-status "$target" | grep -E '^native_log_(pending=0 |stored_pending=0$)'
    echo B20_NATIVE_LOG_PASS
fi
if [ -d /commands ]; then
    target=$(losetup -f)
    losetup "$target" /commands/ea.img
    serial=$(cat /commands/serial)
    before=$(sha256sum /commands/ea.img)
    inputs=$(sha256sum /commands/verb-1.bin)
    if "$checker" --spotfix-commands /commands/ea.img /commands/verb-1.bin /state/commands-file.journal --volume-serial "$serial"; then exit 1; fi
    test ! -e /state/commands-file.journal
    mount -i -t ntfsrs -o 'ro,compatibility=ntfs,sidmap=@SID_MAP@' "$target" "$root"
    if "$checker" --spotfix-commands "$target" /commands/verb-1.bin /state/commands-busy.journal --volume-serial "$serial"; then exit 1; fi
    test ! -e /state/commands-busy.journal
    umount "$root"
    for name in verb-0 verb-2 verb-5 verb-6 unknown-tail; do
        if "$checker" --spotfix-commands "$target" "/commands/$name.bin" /state/commands-refused.journal --volume-serial "$serial"; then exit 1; fi
        test ! -e /state/commands-refused.journal
        test "$before" = "$(sha256sum /commands/ea.img)"
    done
    if "$checker" --spotfix-commands "$target" /commands/verb-1.bin /state/commands-serial.journal --volume-serial 0; then exit 1; fi
    test ! -e /state/commands-serial.journal
    test "$before" = "$(sha256sum /commands/ea.img)"
    echo B20_COMMAND_REFUSALS_PASS
    if SLATE_NTFS_TEST_REPAIR_STOP_AFTER_SYNC=5 "$checker" --spotfix-commands "$target" /commands/verb-1.bin /state/commands.journal --volume-serial "$serial"; then exit 1; fi
    test -s /state/commands.journal
    "$checker" --recovery-status "$target" | grep '^dirty=1$'
    "$checker" --resume-repair "$target" /state/commands.journal
    "$checker" --check "$target"
    "$checker" --recovery-status "$target" | grep '^dirty=0$'
    before=$(sha256sum /commands/ea.img)
    for name in verb-0 verb-2; do
        "$checker" --spotfix-commands "$target" "/commands/$name.bin" /state/commands-noop.journal --volume-serial "$serial"
        test ! -e /state/commands-noop.journal
        test "$before" = "$(sha256sum /commands/ea.img)"
    done
    test "$inputs" = "$(sha256sum /commands/verb-1.bin)"
    mount_data "$target"
    printf 'write after exported command repair\n' > "$root/after-commands.txt"
    sync
    umount "$root"
    "$checker" --recovery-status "$target" | grep '^dirty=0$'
    check_payloads "$target"
    losetup -d "$target"
    echo B20_COMMAND_RESUME_PASS
fi
if [ -d /cases ]; then
    for name in ea mixed; do
        target=$(losetup -f)
        losetup "$target" "/cases/$name.img"
        mount_data "$target"
        scan_error "$checker" --defer-repairs --online-scan "$root" "$target" "/state/target-$name.queue"
        umount "$root"
        if [ "$name" = mixed ]; then
            if SLATE_NTFS_TEST_REPAIR_STOP_AFTER_SYNC=5 "$checker" --spotfix "$target" "/state/target-$name.queue" "/state/target-$name.journal"; then exit 1; fi
            test -s "/state/target-$name.journal"
            "$checker" --recovery-status "$target" | grep '^dirty=1$'
            "$checker" --resume-repair "$target" "/state/target-$name.journal"
        else
            "$checker" --spotfix "$target" "/state/target-$name.queue" "/state/target-$name.journal"
        fi
        "$checker" --check "$target"
        "$checker" --recovery-status "$target" | grep '^dirty=0$'
        mount_data "$target"
        printf 'write after targeted repair\n' > "$root/after-targeted.txt"
        sync
        umount "$root"
        "$checker" --recovery-status "$target" | grep '^dirty=0$'
        check_payloads "$target"
        losetup -d "$target"
        echo "B20_TARGETED_${name}_PASS"
    done
fi
mount_data /dev/vdc
test-online-scan-guest verify "$root" /dev/vdc
scan_error "$checker" --json --online-scan "$root" /dev/vdc /state/online.queue > /state/online.json
cat /state/online.json
test -s /state/online.queue
sleep 12
"$checker" --recovery-status /dev/vdc | grep '^dirty=1$'
test-online-scan-guest isolation "$root" /dev/vdc
echo B19_DIRTY_PARK_PASS
if "$checker" --spotfix /dev/vdc /state/online.queue /state/busy.journal; then exit 1; fi
test ! -e /state/busy.journal
umount "$root"
"$checker" --recovery-status /dev/vdc
"$checker" --recovery-status /dev/vdc | grep '^dirty=1$'
"$checker" --spotfix /dev/vdc /state/online.queue /state/online.journal
"$checker" --check /dev/vdc
check_payloads /dev/vdc
echo B19_ONLINE_REPAIR_PASS
mount_data /dev/vdg
mkdir -p /state/full
mount -t tmpfs -o size=4k none /state/full
dd if=/dev/zero of=/state/full/fill bs=4096 count=1
if "$checker" --defer-repairs --online-scan "$root" /dev/vdg /state/full/refused.queue; then exit 1; fi
test ! -e /state/full/refused.queue
umount /state/full
umount "$root"
"$checker" --recovery-status /dev/vdg | grep '^dirty=1$'
echo B19_QUEUE_FAILURE_DIRTY_PASS
mount_data /dev/vdd
scan_error "$checker" --quick --defer-repairs --json --online-scan "$root" /dev/vdd /state/deferred.queue > /state/deferred.json
cat /state/deferred.json
test -s /state/deferred.queue
if "$checker" --defer-repairs --online-scan "$root" /dev/vdd /state/deferred.queue; then exit 1; fi
umount "$root"
"$checker" --recovery-status /dev/vdd | grep '^dirty=1$'
"$checker" --spotfix /dev/vdd /state/deferred.queue /state/deferred.journal
"$checker" --check /dev/vdd
check_payloads /dev/vdd
echo B19_DEFERRED_PASS
mount_data /dev/vde
scan_error "$checker" --json --online-scan "$root" /dev/vde /state/blocked.queue > /state/blocked.json
cat /state/blocked.json
test -s /state/blocked.queue
umount "$root"
"$checker" --recovery-status /dev/vde | grep '^dirty=1$'
sha256sum /dev/vde > /state/blocked.before
if "$checker" --spotfix /dev/vde /state/blocked.queue /state/blocked.journal; then exit 1; fi
sha256sum /dev/vde > /state/blocked.after
cmp /state/blocked.before /state/blocked.after
echo B19_BLOCKED_QUEUE_PASS
mount_data /dev/vdf
scan_error "$checker" --defer-repairs --online-scan "$root" /dev/vdf /state/stale.queue
"$checker" --online-repair-ea "$root/b19-ea.bin"
scan_error "$checker" --defer-repairs --online-scan "$root" /dev/vdf /state/fresh.queue
umount "$root"
sha256sum /dev/vdf > /state/stale.before
if "$checker" --spotfix /dev/vdf /state/stale.queue /state/stale.journal; then exit 1; fi
sha256sum /dev/vdf > /state/stale.after
cmp /state/stale.before /state/stale.after
"$checker" --spotfix /dev/vdf /state/fresh.queue /state/fresh.journal
"$checker" --check /dev/vdf
check_payloads /dev/vdf
echo B19_STALE_QUEUE_PASS
sync
umount /state
echo B19_VM_PASS
trap - EXIT
poweroff -f
'''


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def run(args):
    args.output.mkdir(parents=True, exist_ok=False)
    args.output.chmod(EXTERNAL_DIRECTORY_MODE)
    args.case = "online"
    args.view = "ntfs"
    helper = Path(__file__).with_name("test_online_scan_guest.c")
    targeted_sources = []

    def setup(root):
        for name in ["cmp", "dd", "sha256sum", "losetup", "ln"]:
            (root / "bin" / name).symlink_to("busybox")
        if args.targeted_fixtures:
            (root / "cases").mkdir()
            for name in ["ea", "mixed"]:
                source = args.targeted_fixtures / (name + ".img")
                targeted_sources.append((source, sha256(source)))
                shutil.copy2(source, root / "cases" / (name + ".img"))
        if args.command_fixtures:
            (root / "commands").mkdir()
            for source in [args.command_fixtures / "ea.img", args.command_fixtures / "serial",
                           *sorted((args.command_fixtures / "commands").glob("*.bin"))]:
                targeted_sources.append((source, sha256(source)))
                shutil.copy2(source, root / "commands" / source.name)
        guest.write(root, "/bin/b19-freeze-guard", '''#!/bin/sh
# Module: kernel.tests.online_freeze_guard
# Purpose: Observe the production freeze protocol and inject startup failures.
# Created: 2026-11-26
# Architecture: The guest helper forwards the real checker's freeze lease.
exec /bin/test-online-scan-guest guard "$@"
''', True)
        guest.write(root, "/init", guest.INIT.replace(
            "exec /usr/lib/systemd/systemd --system --log-target=console",
            "/bin/d26-controller\necho B19_INIT_FAILED\npoweroff -f",
        ), True)

    controller = CONTROLLER.replace("@NATIVE_HASH@", args.native_payload_sha256 or "")
    controller = controller.replace("@NATIVE_PENDING@", str(args.native_pending))
    controller = controller.replace("@CYCLE_FIXTURE@", "1" if args.cycle_fixture else "0")
    initrd = guest.stage(args, helper_source=helper, helper_name="test-online-scan-guest",
                         controller=controller, extra_setup=setup)
    sources = []
    disks = []
    for name in FIXTURE_NAMES:
        source = args.fixtures / ("deferred.img" if name in ("stale", "queue-failure") else name + ".img")
        sources.append((source, sha256(source)))
        target = args.output / (name + ".img")
        shutil.copy2(source, target)
        disks.append(target)
    state = args.output / "state.img"
    with state.open("xb") as output:
        output.truncate(SURFACE_STATE_BYTES if args.cycle_fixture else STATE_BYTES)
    subprocess.run(["mkfs.ext4", "-q", "-F", str(state)], check=True)
    command = ["qemu-system-x86_64", "-machine", "q35,accel=kvm", "-cpu", "host",
               "-m", str(MEMORY_MIB), "-smp", str(CPU_COUNT), "-display", "none", "-nic", "none",
               "-serial", "stdio", "-monitor", "none", "-no-reboot", "-kernel", str(args.kernel),
               "-initrd", str(initrd), "-append", "console=ttyS0 loglevel=4 panic=-1 noresume"]
    attached = [disks[0], state, *disks[1:]]
    if args.native_fixture or args.cycle_fixture:
        source = args.native_fixture or args.cycle_fixture
        sources.append((source, sha256(source)))
        target = args.output / "native.img"
        subprocess.run(["cp", "--reflink=auto", "--sparse=always", str(source), str(target)], check=True)
        attached.append(target)
    for disk in attached:
        command.extend(["-drive", f"file={disk},if=virtio,format=raw,cache=none,discard=unmap"])
    (args.output / "command.json").write_text(json.dumps(command, indent=2) + "\n")
    with (args.output / "serial.log").open("w") as serial:
        subprocess.run(command, stdout=serial, stderr=subprocess.STDOUT, check=True, timeout=VM_TIMEOUT_SECONDS)
    text = (args.output / "serial.log").read_text()
    assert "B19_VM_PASS" in text and "B19_FAILED" not in text, text[-10000:]
    assert "B20_CLAIM_REFUSALS_PASS" in text and "B20_RENUMBERED_CLAIM_PASS" in text
    if args.targeted_fixtures:
        assert all("B20_TARGETED_" + name + "_PASS" in text for name in ["ea", "mixed"])
    if args.command_fixtures:
        assert "B20_COMMAND_REFUSALS_PASS" in text and "B20_COMMAND_RESUME_PASS" in text
    if args.native_fixture:
        assert "B20_NATIVE_LOG_PASS" in text
    if args.cycle_fixture:
        assert "B21_CYCLE_SKIP_PASS" in text
    renumbered = re.search(r"B20_DEVICE_RENUMBER first=(\S+) second=(\S+)", text)
    assert renumbered and renumbered[1] != renumbered[2]
    for source, before in [*sources, *targeted_sources]:
        assert sha256(source) == before, source
    reports = {}
    report_names = ["clean", "quick", "skipped", "online", "deferred", "blocked"]
    if args.cycle_fixture:
        report_names.append("cycle")
    for name in report_names:
        capture = subprocess.run(["debugfs", "-R", f"cat {name}.json", str(state)],
                                 capture_output=True, text=True, check=True)
        reports[name] = json.loads(capture.stdout)
    (args.output / "reports.json").write_text(json.dumps(reports, indent=2) + "\n")
    for name in ["clean", "quick"]:
        assert reports[name]["passed"] and not reports[name]["online_repair"]["queue_written"]
        assert 0 < reports[name]["online_repair"]["scan_snapshot_limit_bytes"] <= MAXIMUM_SNAPSHOT_BYTES
    for name in ["skipped", *(["cycle"] if args.cycle_fixture else [])]:
        assert reports[name]["passed"] and not reports[name]["directory_cycles_checked"]
        assert not reports[name]["online_repair"]["queue_written"]
    repaired = reports["online"]
    for counter in ["ea_repairs", "data_repairs", "allocation_repairs"]:
        assert repaired["online_repair"][counter] > 0, (counter, repaired)
    assert repaired["cross_linked_clusters"] == repaired["missing_clusters"] == 0
    assert repaired["online_repair"]["queue_written"] and repaired["errors"] > 0
    deferred = reports["deferred"]["online_repair"]
    assert deferred["online_repairs_bypassed"] and deferred["queue_written"]
    assert deferred["ea_repairs"] == deferred["data_repairs"] == deferred["allocation_repairs"] == 0
    blocked = reports["blocked"]["online_repair"]
    assert blocked["blocker"] and blocked["queue_written"]
    for disk in [disks[0], disks[1], disks[2], disks[4]]:
        audit = subprocess.run([str(args.checker), "--check", str(disk)], capture_output=True, text=True, check=True)
        (args.output / (disk.stem + "-audit.log")).write_text(audit.stdout + audit.stderr)
    (args.output / "results.json").write_text(json.dumps({
        "passed": True, "source_unchanged": True,
        "renumbered_target": {"before": renumbered[1], "after": renumbered[2]},
        "targeted_public_cases": ["ea", "mixed"] if args.targeted_fixtures else [],
        "exported_command_public_cases": bool(args.command_fixtures),
        "native_log_public_cases": bool(args.native_fixture),
        "cycle_skip_public_cases": bool(args.cycle_fixture),
        "markers": [line for line in text.splitlines() if line.startswith(("B19_", "B20_", "B21_"))],
        "checker_sha256": sha256(args.checker), "module_sha256": sha256(args.module),
    }, indent=2) + "\n")
    print("PASS mounted snapshots, deferred spotfix, claim refusals and device renumbering")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ["kernel", "module", "checker", "fixtures", "output"]:
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--targeted-fixtures", type=Path)
    parser.add_argument("--command-fixtures", type=Path)
    parser.add_argument("--native-fixture", type=Path)
    parser.add_argument("--cycle-fixture", type=Path)
    parser.add_argument("--native-pending", type=int, default=1)
    parser.add_argument("--native-payload-sha256")
    args = parser.parse_args()
    if args.native_fixture and args.cycle_fixture:
        parser.error("select either --native-fixture or --cycle-fixture")
    if args.native_pending < 1:
        parser.error("--native-pending must be positive")
    for name in ["kernel", "module", "checker", "fixtures"]:
        setattr(args, name, getattr(args, name).resolve(strict=True))
    if args.targeted_fixtures:
        args.targeted_fixtures = args.targeted_fixtures.resolve(strict=True)
    if args.command_fixtures:
        args.command_fixtures = args.command_fixtures.resolve(strict=True)
    if args.native_fixture:
        args.native_fixture = args.native_fixture.resolve(strict=True)
        if not args.native_payload_sha256 or not re.fullmatch(r"[0-9a-fA-F]{64}", args.native_payload_sha256):
            parser.error("--native-fixture requires --native-payload-sha256")
    if args.cycle_fixture:
        args.cycle_fixture = args.cycle_fixture.resolve(strict=True)
    args.output = args.output.absolute()
    run(args)


if __name__ == "__main__":
    main()
