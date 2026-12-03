#!/usr/bin/python3
"""Module: tests.writer.efs_mapping
Purpose: Check authorized encrypted mappings and writeback after key withdrawal.
Created: 2026-12-01
Architecture: Runs against a disposable encrypted directory on a mounted Slate volume.
"""

import argparse
import errno
import mmap
import os
from pathlib import Path
import subprocess
import tempfile


def require_denial(operation):
    try:
        operation()
    except OSError as error:
        if error.errno in (errno.EACCES, errno.EPERM, errno.ENOKEY, errno.EKEYREVOKED):
            return
        raise
    raise AssertionError("plaintext was accessible after key withdrawal")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="mounted disposable encrypted directory")
    parser.add_argument("fingerprint", help="already imported disposable recipient key")
    args = parser.parse_args()
    size = 2 * mmap.PAGESIZE
    with tempfile.NamedTemporaryFile(dir=args.directory) as file:
        file.write(b"A" * size)
        file.flush()
        fd = file.fileno()
        with mmap.mmap(fd, size, access=mmap.ACCESS_WRITE) as shared:
            with mmap.mmap(fd, size, access=mmap.ACCESS_COPY) as private:
                private[0] = ord("P")
                assert shared[0] == ord("A")
                shared[0] = ord("M")
                shared[mmap.PAGESIZE] = ord("W")
                assert os.pread(fd, 1, 0) == b"M"
                subprocess.run(["ntfs-efs", "forget-key", args.fingerprint], check=True)
                require_denial(lambda: mmap.mmap(fd, size, access=mmap.ACCESS_READ))
                require_denial(lambda: os.pread(fd, 1, 0))
                shared[1] = ord("S")
                shared.flush()
                os.fsync(fd)
                assert private[0] == ord("P")
    print("Encrypted mapping access, copy-on-write and writeback passed.")


if __name__ == "__main__":
    main()
