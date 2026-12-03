#!/usr/bin/python3
"""Module: kernel.tests.mapped_writeback
Purpose: Check mapped dirty ranges, partial EOF, and concurrent synchronization.
Created: 2026-12-01
Architecture: Exercises the mounted driver and verifies the same file after remount.
"""

import argparse
import hashlib
import mmap
import os
from pathlib import Path
import threading

PAGE = mmap.PAGESIZE
PAGES = 64
TAIL = 137
SIZE = PAGES * PAGE + TAIL
FILL = b"."
MARK = b"mapped"
PASSES = 3


def expected():
    contents = bytearray(FILL * SIZE)
    for page in range(PAGES // 2):
        contents[page * PAGE:(page + 1) * PAGE] = bytes([page]) * PAGE
    for page in range(PAGES // 2, PAGES, 2):
        contents[page * PAGE:page * PAGE + len(MARK)] = MARK
    contents[-TAIL:] = b"Z" * TAIL
    return contents


def exercise(path):
    contents = expected()
    with path.open("xb") as file:
        file.write(FILL * SIZE)
    with path.open("r+b", buffering=0) as file:
        fd = file.fileno()
        os.fsync(fd)
        with mmap.mmap(fd, 0) as shared, mmap.mmap(fd, 0, access=mmap.ACCESS_COPY) as private:
            private[0] = ord("P")
            shared[:PAGES // 2 * PAGE] = contents[:PAGES // 2 * PAGE]
            shared.flush(PAGE, (PAGES // 2 - 2) * PAGE)
            assert private[0] == ord("P") and os.pread(fd, 1, 0) == contents[:1]
            # Sync while the mapping is repeatedly redirtied. Alternate dirty
            # and untouched pages so a batch spanning a clean gap is observable.
            together = threading.Barrier(2, timeout=30)
            errors = []

            def sync_file():
                try:
                    for _ in range(PASSES):
                        together.wait()
                        os.fsync(fd)
                except (OSError, threading.BrokenBarrierError) as error:
                    errors.append(error)
                    together.abort()

            worker = threading.Thread(target=sync_file)
            worker.start()
            try:
                for _ in range(PASSES):
                    together.wait()
                    for page in range(PAGES // 2, PAGES, 2):
                        offset = page * PAGE
                        shared[offset:offset + len(MARK)] = MARK
                    shared[-TAIL:] = contents[-TAIL:]
            finally:
                worker.join()
            if errors:
                raise errors[0]
            shared.flush()
            os.fsync(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="new file on a disposable mount")
    parser.add_argument("--verify", action="store_true", help="check an existing result after remount")
    args = parser.parse_args()
    if not args.verify:
        exercise(args.path)
    data = args.path.read_bytes()
    assert data == expected(), "mapped file size or contents differ"
    print(args.path.name, len(data), hashlib.sha256(data).hexdigest(), flush=True)


if __name__ == "__main__":
    main()
