#!/usr/bin/env python3
"""Module: kernel.tests.test_parallel_crash_vm
Purpose: Cut power during parallel creation and check recovery with limited RAM.
Created: 2026-12-03
Architecture: Boot a caller-selected kernel and module on private copied images.
The guest verifies acknowledged contents and runs the production offline audit.
"""
import argparse
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import sysconfig
import threading

from test_shutdown_vm import copy_program
from parallel_crash_guest import PENDING

MIB = 1024 * 1024
DISK_BYTES = 512 * MIB
GUEST_MEMORY_MIB = 256
GUEST_CPUS = 2
GUEST_TIMEOUT_SECONDS = 180
DEFAULT_CUTS = (0, 4, 8, 16, 32, 64, 128, 256)
EXECUTABLE_MODE = 0o755
GUEST_INIT = """#!/bin/sh
export PATH=/bin:/usr/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
export TMPDIR=/scratch
/bin/busybox chown 0:0 / /var
/bin/busybox chmod 755 / /var
insmod /slate-ntfs.ko
mode=cut
cut=0
for argument in $(cat /proc/cmdline); do
    case "$argument" in
        w37mode=*) mode=${argument#w37mode=} ;;
        w37cut=*) cut=${argument#w37cut=} ;;
    esac
done
/usr/bin/python3 -u /workload.py "$mode" "$cut"
rc=$?
echo W37_GUEST_STATUS=$rc
if [ "$rc" -ne 0 ]; then
    dmesg | /bin/busybox tail -35
fi
poweroff -f
"""
BOOT_INIT = """#!/bin/busybox sh
set -e
/bin/busybox mount -t devtmpfs devtmpfs /dev
/bin/busybox mount -t ext4 /dev/vdb /scratch
exec /bin/busybox chroot /scratch /init
"""


def run(*command, **options):
    return subprocess.run(command, check=True, **options)


def write_script(path, content):
    path.write_text(content)
    path.chmod(EXECUTABLE_MODE)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def stage(args):
    root = args.output / "root"
    boot = args.output / "boot"
    for base in (root, boot):
        for name in ("bin", "dev", "proc", "sys", "scratch", "mnt", "var"):
            (base / name).mkdir(parents=True)
        copy_program(base, shutil.which("busybox"), "/bin/busybox")
    for name in ("sh", "cat", "insmod", "umount", "dmesg", "poweroff"):
        (root / "bin" / name).symlink_to("busybox")
    for source, target in ((shutil.which("mount"), "/bin/mount"),
                           (sys.executable, "/usr/bin/python3"),
                           (args.checker, "/bin/ntfs-chkdsk")):
        copy_program(root, source, target)
    (root / "bin/mount").chmod(EXECUTABLE_MODE)
    stdlib = Path(sysconfig.get_path("stdlib"))
    shutil.copytree(stdlib, root / stdlib.relative_to("/"),
                    ignore=shutil.ignore_patterns("__pycache__", "site-packages", "dist-packages"))
    shutil.copyfile(args.module, root / "slate-ntfs.ko")
    shutil.copyfile(Path(__file__).with_name("parallel_crash_guest.py"), root / "workload.py")
    write_script(root / "init", GUEST_INIT)
    write_script(boot / "init", BOOT_INIT)
    with (args.output / "guest.gz").open("wb") as stream:
        run("find . -print0 | cpio --owner=0:0 --null --quiet -o -H newc | gzip -1",
            shell=True, cwd=boot, stdout=stream)
    scratch = args.output / "scratch.img"
    with scratch.open("xb") as stream:
        stream.truncate(DISK_BYTES)
    run("mkfs.ext4", "-q", "-F", "-d", root, scratch)


def boot(args, image, scratch, cut, mode):
    log = image.with_suffix("." + mode + ".log")
    command = [
        str(args.qemu), "-machine", "q35,accel=tcg", "-m", str(GUEST_MEMORY_MIB),
        "-smp", str(GUEST_CPUS), "-display", "none", "-nic", "none", "-monitor", "none",
        "-serial", "stdio", "-no-reboot", "-kernel", str(args.kernel),
        "-initrd", str(args.output / "guest.gz"), "-append",
        f"console=ttyS0 loglevel=4 panic=-1 noresume w37mode={mode} w37cut={cut}",
        "-drive", f"file={image},if=virtio,format=raw,cache=none",
        "-drive", f"file={scratch},if=virtio,format=raw,cache=none",
    ]
    with log.open("wb", buffering=0) as output:
        if mode == "verify":
            run(*command, stdout=output, stderr=subprocess.STDOUT, timeout=GUEST_TIMEOUT_SECONDS)
            assert "W37_GUEST_STATUS=0" in log.read_text(), log
            return
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as process:
            timer = threading.Timer(GUEST_TIMEOUT_SECONDS, process.kill)
            timer.start()
            try:
                for line in process.stdout:
                    output.write(line)
                    if line.strip() == f"W37_CUT {cut}".encode():
                        process.kill()
                        process.wait()
                        return
                raise RuntimeError(f"Power-cut point not reached. See {log}")
            finally:
                timer.cancel()
                if process.poll() is None:
                    process.kill()
                    process.wait()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("kernel", "module", "checker", "image", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    lightning = Path("/usr/lib/qemu-lightning/bin/qemu-system-x86_64")
    parser.add_argument("--qemu", type=Path, default=lightning if lightning.exists() else "qemu-system-x86_64")
    parser.add_argument("--cuts", type=int, nargs="+", default=DEFAULT_CUTS)
    args = parser.parse_args()
    if any(cut < 0 or cut >= PENDING for cut in args.cuts):
        parser.error(f"cut positions must be within the guest's {PENDING} pending files per worker")
    for name in ("kernel", "module", "checker", "image", "output"):
        setattr(args, name, getattr(args, name).resolve())
    if not args.image.is_file():
        parser.error("--image must name a regular disposable image file")
    original = digest(args.image)
    args.output.mkdir(parents=True, exist_ok=False)
    stage(args)
    for cut in args.cuts:
        image = args.output / f"cut-{cut:03}.img"
        scratch = args.output / f"cut-{cut:03}.scratch.img"
        run("cp", "--reflink=auto", "--sparse=always", args.image, image)
        run("cp", "--reflink=auto", "--sparse=always", args.output / "scratch.img", scratch)
        boot(args, image, scratch, cut, "cut")
        boot(args, image, scratch, cut, "verify")
        scratch.unlink()
        print(f"PASS cut={cut} memory_mib={GUEST_MEMORY_MIB}", flush=True)
    assert digest(args.image) == original
    print(f"PASS {len(args.cuts)} power cuts; source SHA-256 unchanged", flush=True)


if __name__ == "__main__":
    main()
