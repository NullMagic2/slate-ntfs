#!/usr/bin/env python3
"""Module: tests.windows.guest_agent
Purpose: Run native Windows judges against private copies of NTFS fixtures.
Created: 2026-12-03
Architecture: Use existing QMP and guest-agent sockets, identify each USB
fixture by serial, offline it normally and retain structured results.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import shutil
import socket
import struct
import time

SECTOR_BYTES = 512
PARTITION_START_BYTES = 1024 * 1024
MBR_SIGNATURE_OFFSET = 440
MBR_PARTITION_OFFSET = 446
MBR_BOOT_SIGNATURE_OFFSET = SECTOR_BYTES - 2
PARTITION_TYPE_NTFS = 7
DISK_SIGNATURE_BASE = 0x53570000
RPC_TIMEOUT_SECONDS = 15
EXEC_TIMEOUT_SECONDS = 120
POLL_SECONDS = 0.25
DETACH_TIMEOUT_SECONDS = 15
POWERSHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
DEVICE_ID = "slate-writing-fixture"
BLOCK_ID = "slate-writing-volume"


def connect(path):
    deadline = time.monotonic() + RPC_TIMEOUT_SECONDS
    while True:
        connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        connection.settimeout(RPC_TIMEOUT_SECONDS)
        try:
            connection.connect(str(path))
            return connection
        except BlockingIOError:
            connection.close()
            if time.monotonic() >= deadline:
                raise
            time.sleep(POLL_SECONDS)
        except OSError:
            connection.close()
            raise


def rpc(path, command, arguments=None, qmp=False):
    # A busy Unix-socket backlog can reject connect temporarily. Retry only
    # connection establishment; replaying a sent mutation could duplicate it.
    connection = connect(path)
    with connection, connection.makefile("rwb") as stream:
        if qmp:
            json.loads(stream.readline())
            stream.write(b'{"execute":"qmp_capabilities"}\n')
            stream.flush()
            while "return" not in json.loads(stream.readline()):
                pass
        request = {"execute": command, "id": "slate-writing"}
        if arguments is not None:
            request["arguments"] = arguments
        stream.write(json.dumps(request).encode() + b"\n")
        stream.flush()
        while True:
            reply = json.loads(stream.readline())
            if "error" in reply:
                raise RuntimeError(reply["error"])
            if "return" in reply:
                return reply["return"]


def powershell(agent, script):
    command = base64.b64encode(script.encode("utf-16le")).decode()
    child = rpc(agent, "guest-exec", {
        "path": POWERSHELL, "arg": ["-NoProfile", "-NonInteractive", "-EncodedCommand", command],
        "capture-output": True,
    })
    deadline = time.monotonic() + EXEC_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        result = rpc(agent, "guest-exec-status", {"pid": child["pid"]})
        if result.get("exited"):
            return {
                "exitcode": result.get("exitcode"),
                "stdout": base64.b64decode(result.get("out-data", "")).decode("utf-8", errors="replace"),
                "stderr": base64.b64decode(result.get("err-data", "")).decode("utf-8", errors="replace"),
            }
        time.sleep(POLL_SECONDS)
    raise TimeoutError(f"Windows test process {child['pid']} is still executing")


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def partition_image(source, destination, signature):
    assert source.is_file() and source.stat().st_size % SECTOR_BYTES == 0
    header = bytearray(PARTITION_START_BYTES)
    struct.pack_into("<I", header, MBR_SIGNATURE_OFFSET, signature)
    partition = struct.pack(
        "<BBBBBBBBII", 0, 254, 255, 255, PARTITION_TYPE_NTFS, 254, 255, 255,
        PARTITION_START_BYTES // SECTOR_BYTES, source.stat().st_size // SECTOR_BYTES,
    )
    header[MBR_PARTITION_OFFSET:MBR_PARTITION_OFFSET + len(partition)] = partition
    header[MBR_BOOT_SIGNATURE_OFFSET:SECTOR_BYTES] = b"\x55\xaa"
    with destination.open("xb") as output, source.open("rb") as stream:
        output.write(header)
        shutil.copyfileobj(stream, output)


def offline(agent, serial):
    result = powershell(agent, """
$ErrorActionPreference='Stop'
$d=@(Get-Disk | Where-Object {$_.SerialNumber.Trim() -eq 'SERIAL'})
if($d.Count -ne 1 -or $d[0].IsBoot -or $d[0].IsSystem){throw 'Unexpected fixture disk'}
Set-Disk -Number $d[0].Number -IsOffline $true
if(!(Get-Disk -Number $d[0].Number).IsOffline){throw 'Fixture remains online'}
'FIXTURE_OFFLINE'
""".replace("SERIAL", serial))
    assert result["exitcode"] == 0 and "FIXTURE_OFFLINE" in result["stdout"], result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--qmp", type=Path, required=True)
    parser.add_argument("--agent", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    args.output.mkdir(parents=True, exist_ok=False)
    summary = []
    for number, job in enumerate(manifest["jobs"]):
        source = Path(job["path"]).resolve()
        before = digest(source)
        assert before == job["sha256"], source
        serial = f"SLATEWRITE{number:04}"
        disk = args.output / f"fixture-{number:04}.raw"
        partition_image(source, disk, DISK_SIGNATURE_BASE + number)
        rpc(args.qmp, "blockdev-add", {
            "driver": "raw", "node-name": BLOCK_ID,
            "file": {"driver": "file", "filename": str(disk)},
        }, qmp=True)
        rpc(args.qmp, "device_add", {
            "driver": "usb-storage", "id": DEVICE_ID, "bus": "usb.0",
            "drive": BLOCK_ID, "serial": serial,
        }, qmp=True)
        script = Path(job["script"]).read_text().replace("__SLATE_SERIAL__", serial)
        try:
            result = powershell(args.agent, script)
            (args.output / f"result-{number:04}.json").write_text(json.dumps(result, indent=2) + "\n")
        finally:
            # Normal offlining precedes detach even when a judge reports failure.
            offline(args.agent, serial)
            rpc(args.qmp, "device_del", {"id": DEVICE_ID}, qmp=True)
            deadline = time.monotonic() + DETACH_TIMEOUT_SECONDS
            while True:
                try:
                    rpc(args.qmp, "blockdev-del", {"node-name": BLOCK_ID}, qmp=True)
                    break
                except RuntimeError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(POLL_SECONDS)
        assert digest(source) == before, "Source fixture changed"
        assert result["exitcode"] == 0 and job["pass_marker"] in result["stdout"], result
        summary.append({"source": str(source), "sha256": before, "passed": True})
        disk.unlink()
        print(f"PASS Windows fixture {number + 1}/{len(manifest['jobs'])}", flush=True)
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


if __name__ == "__main__":
    main()
