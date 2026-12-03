#!/usr/bin/env python3
"""Module: kernel.tests.space_vm
Purpose: Reproduce and prevent the free-space panic inside a disposable VM.
Created: 2026-12-03
Architecture: A copied NTFS image and caller-selected modules stay inside a
headless TCG guest; the running host driver and physical devices are untouched.
"""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

from test_shutdown_vm import SID_MAP, copy_program

MEMORY_MIB = 512
CPUS = 1
TIMEOUT_SECONDS = 120
EXECUTABLE_MODE = 0o755
QUERY_COUNT = 20
INIT = """#!/bin/sh
set -eu
trap 'echo SPACE_VM_FAILURE; poweroff -f' EXIT
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
echo 1 > /proc/sys/kernel/panic_on_oops
insmod /module.ko
mode=$(cat /mode)
mount -t ntfsrs -o "$mode,sidmap=@SID_MAP@" /dev/vda /mnt
before=$(stat -f -c %f /mnt)
echo SPACE_FREE_BEFORE=$before
iteration=0
while [ "$iteration" -lt @QUERY_COUNT@ ]; do
    stat -f -c 'SPACE_QUERY block=%S total=%b free=%f' /mnt
    iteration=$((iteration + 1))
done
if [ "$mode" = rw ]; then
    dd if=/dev/zero of=/mnt/space-query-witness.bin bs=4096 count=32
    sync
    during=$(stat -f -c %f /mnt)
    test "$during" -lt "$before"
    rm /mnt/space-query-witness.bin
    sync
    after=$(stat -f -c %f /mnt)
    test "$after" -ge "$during"
    echo SPACE_MUTATION_COUNTS=$before,$during,$after
fi
umount /mnt
echo SPACE_VM_PASS
poweroff -f
"""


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def case(args, name, module, mode, expect_panic):
    root = args.output / (name + "-root")
    for directory in ("bin", "dev", "proc", "sys", "mnt"):
        (root / directory).mkdir(parents=True)
    copy_program(root, shutil.which("busybox"), "/bin/busybox")
    for command in ("sh", "mount", "insmod", "cat", "stat", "dd", "sync", "rm", "umount", "poweroff"):
        (root / "bin" / command).symlink_to("busybox")
    shutil.copyfile(module, root / "module.ko")
    (root / "mode").write_text(mode)
    (root / "init").write_text(INIT.replace("@SID_MAP@", SID_MAP).replace("@QUERY_COUNT@", str(QUERY_COUNT)))
    (root / "init").chmod(EXECUTABLE_MODE)
    initrd = args.output / (name + ".gz")
    with initrd.open("xb") as stream:
        subprocess.run("find . -print0 | cpio --owner=0:0 --null --quiet -o -H newc | gzip -1",
                       shell=True, cwd=root, stdout=stream, check=True)
    image = args.output / (name + ".img")
    subprocess.run(["cp", "--reflink=auto", "--sparse=always", args.image, image], check=True)
    disk = f"file={image},if=virtio,format=raw,cache=none"
    if mode == "ro":
        disk += ",readonly=on"
    command = [str(args.qemu), "-machine", "q35,accel=tcg", "-cpu", "max", "-m", str(MEMORY_MIB),
               "-smp", str(CPUS), "-display", "none", "-nic", "none", "-monitor", "none",
               "-serial", "stdio", "-no-reboot", "-kernel", str(args.kernel), "-initrd", str(initrd),
               "-append", "console=ttyS0 loglevel=4 panic=1 noresume", "-drive", disk]
    log = args.output / (name + ".log")
    with log.open("xb") as stream:
        subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=TIMEOUT_SECONDS)
    text = log.read_text(errors="replace")
    if expect_panic:
        assert "ntfs_rs_space" in text and "kernel BUG" in text and "Kernel panic" in text, log
    else:
        assert "SPACE_VM_PASS" in text and "kernel BUG" not in text, log
        assert text.count("SPACE_QUERY ") == QUERY_COUNT, log
    if mode == "ro":
        assert digest(image) == digest(args.image), "Read-only image changed"
    result = {"case": name, "mode": mode, "module_sha256": digest(module),
              "result": "expected panic reproduced" if expect_panic else "passed"}
    print(json.dumps(result), flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "module", "image", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--legacy-module", type=Path)
    parser.add_argument("--qemu", type=Path, default=shutil.which("qemu-system-x86_64"))
    args = parser.parse_args()
    for name in ("kernel", "module", "image"):
        path = getattr(args, name).resolve()
        if not path.is_file():
            parser.error("--" + name + " must be a regular file, never a device")
        setattr(args, name, path)
    if args.legacy_module and not args.legacy_module.is_file():
        parser.error("--legacy-module must be a regular module file")
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    before = digest(args.image)
    results = []
    if args.legacy_module:
        results.append(case(args, "legacy-read-only", args.legacy_module.resolve(), "ro", True))
    for mode in ("ro", "rw"):
        results.append(case(args, "corrected-" + mode, args.module, mode, False))
    assert digest(args.image) == before, "Original fixture changed"
    (args.output / "results.json").write_text(json.dumps({"source_sha256": before, "cases": results}, indent=2) + "\n")


if __name__ == "__main__":
    main()
