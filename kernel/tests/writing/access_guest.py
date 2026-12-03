"""Module: kernel.tests.writing.access_guest
Purpose: Create inheritance and WSL metadata fixtures through the mounted driver.
Created: 2026-12-03
Architecture: The Windows writing judge validates the resulting disposable image.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, "/suite/src/tests/writer")
import test_metadata_writer as metadata

MOUNT = Path("/mnt")
DEVICE = "/dev/vda"
FULL_CONTROL = 0x1F01FF
INHERIT_ONLY = 0x08
OBJECT_AND_CONTAINER_INHERIT = 0x03
WRITE_DATA_AND_APPEND = 0x02 | 0x04
ALLOW_ACE = 0
DENY_ACE = 1
USER_ID = 1000
FILE_MODE = 0o640
PAYLOAD = b"Windows verifies WSL metadata and file content\n"
CUSTOM_EA = b"retained extended attribute"
DISCARDED_TAIL = b"discarded after truncation"


def create_posix_file():
    path = MOUNT / "posix.bin"
    path.write_bytes(DISCARDED_TAIL)
    with path.open("r+b") as stream:
        stream.write(PAYLOAD + DISCARDED_TAIL)
        stream.truncate(len(PAYLOAD))
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(FILE_MODE)
    os.setxattr(path, "user.slate_validation", CUSTOM_EA)


def main():
    options = "rw,compatibility=linux,sidmap=" + metadata.MAP
    subprocess.run(["insmod", "/slate-ntfs.ko"], check=True)
    subprocess.run(["mount", "-i", "-t", "ntfsrs", "-o", options, DEVICE, MOUNT], check=True)
    try:
        owner = metadata.ADMIN_SID
        group = metadata.sid(5, 18)
        everyone = metadata.EVERYONE_SID
        inherited_allow = metadata.ace(ALLOW_ACE, everyone, FULL_CONTROL, OBJECT_AND_CONTAINER_INHERIT)
        os.setxattr(MOUNT, "system.ntfs_security", metadata.descriptor(owner, group, [inherited_allow]))
        for directory in ("allow", "deny-write"):
            target = MOUNT / directory
            target.mkdir()
            entries = [inherited_allow]
            if directory == "deny-write":
                # The parent permits creation; its inherited child ACE denies
                # data writes, so the empty witness must be opened read-only.
                entries.insert(0, metadata.ace(
                    DENY_ACE, everyone, WRITE_DATA_AND_APPEND,
                    OBJECT_AND_CONTAINER_INHERIT | INHERIT_ONLY,
                ))
            os.setxattr(target, "system.ntfs_security", metadata.descriptor(owner, group, entries))
            if directory == "deny-write":
                descriptor = os.open(target / "inherited.bin", os.O_CREAT | os.O_RDONLY, FILE_MODE)
                os.close(descriptor)
            else:
                (target / "inherited.bin").write_bytes(b"Windows verifies inherited access\n")
        subprocess.run(
            [sys.executable, __file__, "posix"], user=USER_ID, group=USER_ID,
            extra_groups=[], check=True,
        )
        for path in (MOUNT / "allow/inherited.bin", MOUNT / "deny-write/inherited.bin", MOUNT / "posix.bin"):
            descriptor = os.getxattr(path, "system.ntfs_security")
            print("FILE", path.relative_to(MOUNT), hashlib.sha256(path.read_bytes()).hexdigest(), flush=True)
            print("SECURITY", path.relative_to(MOUNT), base64.b64encode(descriptor).decode(), flush=True)
        details = (MOUNT / "posix.bin").stat()
        print("POSIX", json.dumps({"mode": details.st_mode, "uid": details.st_uid, "gid": details.st_gid}), flush=True)
    finally:
        subprocess.run(["umount", MOUNT], check=True)
    subprocess.run(["ntfs-chkdsk", "--audit", DEVICE], check=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["posix"]:
        create_posix_file()
    else:
        main()
