#!/usr/bin/env python3
"""Module: kernel.tests.benchmark_physical
Purpose: Measure Slate writes on an explicitly selected mounted volume.
Created: 2026-12-03
Architecture: Reuse mounted-write workloads and verify temporary sequential data.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import tempfile
import time

from benchmark_writes import measure_round

MIB = 1024 * 1024
SEQUENTIAL_BYTES = 256 * MIB
WRITE_BYTES = MIB
DEFAULT_ROUNDS = 3
BYTE_VALUES = 1 << 8


def sequential(directory):
    block = bytes(range(BYTE_VALUES)) * (WRITE_BYTES // BYTE_VALUES)
    path = directory / "sequential.bin"
    expected = hashlib.sha256()
    for _ in range(SEQUENTIAL_BYTES // len(block)):
        expected.update(block)
    start = time.perf_counter()
    with path.open("xb", buffering=0) as stream:
        for _ in range(SEQUENTIAL_BYTES // len(block)):
            assert stream.write(block) == len(block)
        os.fsync(stream.fileno())
    elapsed = time.perf_counter() - start
    actual = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(WRITE_BYTES):
            actual.update(chunk)
    assert actual.digest() == expected.digest()
    path.unlink()
    return {"seconds": elapsed, "bytes": SEQUENTIAL_BYTES, "mib_per_second": SEQUENTIAL_BYTES / MIB / elapsed}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mount", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=DEFAULT_ROUNDS)
    args = parser.parse_args()
    if args.rounds < 1 or not args.mount.is_mount():
        parser.error("choose a mounted volume and positive round count")
    if args.output.exists():
        parser.error("output already exists")
    samples = []
    with tempfile.TemporaryDirectory(prefix=".slate-physical-", dir=args.mount) as directory:
        for number in range(args.rounds):
            row = measure_round(Path(directory))
            row["sequential"] = sequential(Path(directory))
            samples.append(row)
            print(f"Completed physical-drive write round {number + 1}", flush=True)
    data = {
        "mount": str(args.mount.resolve()), "kernel": platform.release(),
        "driver_version": Path("/sys/module/slate_ntfs/version").read_text().strip(),
        "core_hash": Path("/sys/module/slate_ntfs/parameters/core_hash").read_text().strip(),
        "rounds": samples,
        "sequential_mib_per_second_median": statistics.median(row["sequential"]["mib_per_second"] for row in samples),
    }
    args.output.write_text(json.dumps(data, indent=2) + "\n")
    print(args.output, flush=True)


if __name__ == "__main__":
    main()
