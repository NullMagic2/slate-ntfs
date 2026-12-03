"""Module: kernel.tests.parallel_crash_guest
Purpose: Verify acknowledged files and bounded recovery after parallel creation.
Created: 2026-12-03
Architecture: test_parallel_crash_vm boots this workload on disposable guest disks.
"""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import resource
import subprocess
import sys
from threading import Barrier

MOUNT = Path("/mnt")
DEVICE = "/dev/vda"
SID_MAP = "u:0:S-1-5-18;u:1000:S-1-5-32-544;g:0:S-1-5-32-544;g:1000:S-1-22-2-1000"
MOUNT_OPTIONS = "rw,compatibility=linux,sidmap=" + SID_MAP
WORKERS = 8
DURABLE = 32
PENDING = 1024
MAX_FILES = DURABLE + PENDING
RUN_TIMEOUT = 180
SYNC_EVERY_PENDING_FILES = 16
PAYLOAD_REPETITIONS = 4


def run(*command):
    result = subprocess.run(command, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=RUN_TIMEOUT)
    if result.returncode:
        print(result.stdout, end="", flush=True)
        result.check_returncode()
    return result.stdout


def mount():
    run("mount", "-i", "-t", "ntfsrs", "-o", MOUNT_OPTIONS, DEVICE, MOUNT)


def create(cut):
    mount()
    data = MOUNT / "parallel"
    data.mkdir()
    gate = Barrier(WORKERS)

    def writer(worker):
        for number in range(MAX_FILES):
            if number == DURABLE:
                with_dir_sync(data)
                gate.wait()
            if worker == 0 and number == DURABLE + cut:
                print("W37_CUT", cut, flush=True)
            location = data / filename(worker, number)
            with location.open("xb") as file:
                file.write(payload(worker, number))
                if number < DURABLE:
                    file.flush()
                    os.fsync(file.fileno())
            if number >= DURABLE and (number - DURABLE) % SYNC_EVERY_PENDING_FILES == 0:
                with_dir_sync(data)

    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        list(pool.map(writer, range(WORKERS)))
    raise RuntimeError("VM was expected to lose power")


def filename(worker, number):
    return f"worker-{worker:02}-{number:04}.bin"


def payload(worker, number):
    return hashlib.sha256(f"{worker}/{number}".encode()).digest() * PAYLOAD_REPETITIONS


def with_dir_sync(path):
    descriptor = os.open(path, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def verify():
    print(run("ntfs-chkdsk", "--recovery-status", DEVICE), end="", flush=True)
    recovered = run("ntfs-chkdsk", "--recover-for-mount", DEVICE)
    print(recovered, end="", flush=True)
    mount()
    data = MOUNT / "parallel"
    count = 0
    with os.scandir(data) as entries:
        for entry in entries:
            _, worker_field, number_field = entry.name.removesuffix(".bin").split("-")
            worker = int(worker_field)
            number = int(number_field)
            assert 0 <= worker < WORKERS and 0 <= number < MAX_FILES
            assert entry.name == filename(worker, number)
            value = Path(entry.path).read_bytes()
            assert payload(worker, number).startswith(value), entry.name
            if number < DURABLE:
                assert value == payload(worker, number), entry.name
            count += 1
    for worker in range(WORKERS):
        for number in range(DURABLE):
            assert (data / filename(worker, number)).is_file()
    witness = data / "w37-writable-witness"
    witness.write_bytes(b"writable after recovery")
    witness.unlink()
    run("umount", MOUNT)
    audit = run("ntfs-chkdsk", "--audit", DEVICE)
    for line in audit.splitlines():
        if not line.startswith("finding="):
            print(line, flush=True)
    assert "audit_complete=1" in audit and "errors=0" in audit and "dirty=0" in audit
    peak_rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    print(f"W37_PASS durable={WORKERS * DURABLE} observed={count} child_rss_kib={peak_rss}", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "cut":
        create(int(sys.argv[2]))
    else:
        verify()
