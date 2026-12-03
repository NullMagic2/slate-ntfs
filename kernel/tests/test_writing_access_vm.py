#!/usr/bin/env python3
"""Module: kernel.tests.writing_access_vm
Purpose: Build an inherited-access fixture with the mounted production driver.
Created: 2026-12-03
Architecture: Boot a private image copy and emit a manifest for writing:windows.
The caller supplies matching Linux kernel, module and checker binaries.
"""
import argparse
import _ctypes
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig

from test_shutdown_vm import copy_program

REPO = Path(__file__).resolve().parents[2]
MEMORY_MIB = 1536
CPUS = 2
TIMEOUT_SECONDS = 180
EXECUTABLE_MODE = 0o755
INIT = """#!/bin/sh
export PATH=/bin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
/bin/busybox chown 0:0 / /var
/usr/bin/python3 -u /access.py
echo ACCESS_GUEST_STATUS=$?
poweroff -f
"""


def stage(args):
    root = args.output / "root"
    for name in ("bin", "dev", "proc", "sys", "mnt", "tmp", "var"):
        (root / name).mkdir(parents=True)
    copy_program(root, shutil.which("busybox"), "/bin/busybox")
    for name in ("sh", "insmod", "umount", "poweroff"):
        (root / "bin" / name).symlink_to("busybox")
    for source, target in ((shutil.which("mount"), "/bin/mount"),
                           (sys.executable, "/usr/bin/python3"),
                           (args.checker, "/bin/ntfs-chkdsk")):
        copy_program(root, source, target)
    (root / "bin/mount").chmod(EXECUTABLE_MODE)
    stdlib = Path(sysconfig.get_path("stdlib"))
    shutil.copytree(stdlib, root / stdlib.relative_to("/"),
                    ignore=shutil.ignore_patterns("__pycache__", "site-packages", "dist-packages"))
    copy_program(root, _ctypes.__file__)
    for relative in ("src/tests/writer/test_metadata_writer.py", "tests/support/ntfs_image.py"):
        destination = root / "suite" / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(REPO / relative, destination)
    shutil.copyfile(args.module, root / "slate-ntfs.ko")
    shutil.copyfile(Path(__file__).with_name("writing") / "access_guest.py", root / "access.py")
    (root / "init").write_text(INIT)
    (root / "init").chmod(EXECUTABLE_MODE)
    with (args.output / "guest.gz").open("xb") as stream:
        subprocess.run("find . -print0 | cpio --owner=0:0 --null --quiet -o -H newc | gzip -1",
                       shell=True, cwd=root, stdout=stream, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "module", "checker", "image", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--accel", choices=("kvm", "tcg"), default="tcg")
    args = parser.parse_args()
    for name in ("kernel", "module", "checker", "image", "output"):
        setattr(args, name, getattr(args, name).resolve())
    if not args.image.is_file():
        parser.error("--image must name a regular disposable NTFS image")
    original = hashlib.sha256(args.image.read_bytes()).hexdigest()
    args.output.mkdir(parents=True, exist_ok=False)
    stage(args)
    fixture = args.output / "access.img"
    subprocess.run(["cp", "--reflink=auto", "--sparse=always", args.image, fixture], check=True)
    command = [
        args.qemu, "-machine", "q35,accel=" + args.accel, "-m", str(MEMORY_MIB),
        "-smp", str(CPUS), "-display", "none", "-nic", "none", "-monitor", "none",
        "-serial", "stdio", "-no-reboot", "-kernel", str(args.kernel),
        "-initrd", str(args.output / "guest.gz"), "-append", "console=ttyS0 loglevel=4 panic=-1 noresume",
        "-drive", f"file={fixture},if=virtio,format=raw,cache=none",
    ]
    log = args.output / "linux.log"
    with log.open("xb") as stream:
        subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT, timeout=TIMEOUT_SECONDS, check=True)
    assert "ACCESS_GUEST_STATUS=0" in log.read_text(), log
    assert hashlib.sha256(args.image.read_bytes()).hexdigest() == original, "Source image changed"
    job = {"path": str(fixture), "sha256": hashlib.sha256(fixture.read_bytes()).hexdigest(),
           "script": str(REPO / "tests/windows/writing_access.ps1"), "pass_marker": "WINDOWS_ACCESS_PASS"}
    (args.output / "windows-manifest.json").write_text(json.dumps({"jobs": [job]}, indent=2) + "\n")
    print("PASS Linux fixture; Windows manifest:", args.output / "windows-manifest.json", flush=True)


if __name__ == "__main__":
    main()
