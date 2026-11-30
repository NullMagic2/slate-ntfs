#!/usr/bin/env python3
"""Module: checked_marker_image_tests
Purpose: Verify checked-state authority and dirty/partial publication refusals.
Created: 2026-11-25
Architecture: Independent private-image edits exercise the checker CLI;
core encoders and writer handoff have separate selective tests.
"""

import argparse
import json
import pathlib
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[3] / "tests/support"))
from ntfs_image import CHECKER, attr, digest, protect, put, run, u
from test_log_resize import Volume, mapping

LOG_RECORD = 2
VOLUME_RECORD = 3
DATA_ATTRIBUTE = 0x80
VOLUME_ATTRIBUTE = 0x70
SECTOR_BYTES = 512
SYSTEM_PAGE_BYTES = 4096
FIXUP_WORD_BYTES = 2
RESERVED_BYTES = 4
LSN_BYTES = 8
RESTART_COPIES = 2
SIGNATURE = b"CHKD"
PREFIX_BYTES = len(SIGNATURE) + RESERVED_BYTES + LSN_BYTES
LSN_OFFSET = 8
USA_COUNT_OFFSET = 6
RESTART_OFFSET = 24
VALUE_OFFSET = 20
FLAGS_OFFSET = 10
MIRROR_LCN_OFFSET = 56
DIRTY_FLAG = 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("image", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=False)
    original = digest(args.image)
    volume = Volume(args.image)
    record = volume.record(LOG_RECORD)
    first = mapping(record, attr(record, DATA_ATTRIBUTE))[0]
    assert first[1] * volume.cluster >= SYSTEM_PAGE_BYTES * RESTART_COPIES
    volume.file.seek(first[0] * volume.cluster)
    regular = bytearray(volume.file.read(SYSTEM_PAGE_BYTES * RESTART_COPIES))
    volume.close()
    assert u(regular, USA_COUNT_OFFSET, FIXUP_WORD_BYTES) != 0, "fixture requires protected restart pages"
    regular[:len(SIGNATURE)] = b"RSTR"
    single = bytearray(regular)
    single[:len(SIGNATURE)] = SIGNATURE
    paired = bytearray(regular)
    floor = max(u(regular, u(regular, offset + RESTART_OFFSET, FIXUP_WORD_BYTES) + offset, LSN_BYTES)
                for offset in (0, SYSTEM_PAGE_BYTES)) + 1
    for offset in (0, SYSTEM_PAGE_BYTES):
        paired[offset:offset + PREFIX_BYTES] = SIGNATURE + bytes(RESERVED_BYTES) + floor.to_bytes(LSN_BYTES, "little")
    results = {}
    cases = ("single", "pair", "dirty-single", "dirty-pair", "wrong-copy",
             "two-signatures", "half-pair", "torn-secondary", "bad-reserved")
    for case in cases:
        image = args.output / f"{case}.img"
        shutil.copy2(args.image, image)
        prefix = bytearray(paired if case in ("pair", "dirty-pair") else single)
        if case == "wrong-copy":
            prefix[:SYSTEM_PAGE_BYTES] = regular[:SYSTEM_PAGE_BYTES]
            prefix[SYSTEM_PAGE_BYTES:SYSTEM_PAGE_BYTES + len(SIGNATURE)] = SIGNATURE
        elif case == "two-signatures":
            prefix[SYSTEM_PAGE_BYTES:SYSTEM_PAGE_BYTES + len(SIGNATURE)] = SIGNATURE
        elif case == "half-pair":
            prefix[:SYSTEM_PAGE_BYTES] = paired[:SYSTEM_PAGE_BYTES]
        elif case == "torn-secondary":
            prefix[SYSTEM_PAGE_BYTES + SECTOR_BYTES - FIXUP_WORD_BYTES] ^= 1
        elif case == "bad-reserved":
            prefix[LSN_OFFSET] = 1
        volume = Volume(image)
        volume.file.seek(first[0] * volume.cluster)
        volume.file.write(prefix)
        if case.startswith("dirty"):
            record = volume.record(VOLUME_RECORD)
            at = attr(record, VOLUME_ATTRIBUTE)
            flags = at + u(record, at + VALUE_OFFSET, FIXUP_WORD_BYTES) + FLAGS_OFFSET
            put(record, flags, u(record, flags, FIXUP_WORD_BYTES) | DIRTY_FLAG, FIXUP_WORD_BYTES)
            volume.save(VOLUME_RECORD, record)
            volume.file.seek(0)
            boot = volume.file.read(SECTOR_BYTES)
            mirror = u(boot, MIRROR_LCN_OFFSET, LSN_BYTES) * volume.cluster
            volume.file.seek(mirror + VOLUME_RECORD * volume.record_bytes)
            volume.file.write(protect(record))
        volume.close()
        before = digest(image)
        report = run(CHECKER, "--recovery-status", image).stdout.decode()
        status = dict(line.split("=", 1) for line in report.splitlines())
        expected = "checked-volume" if case in ("single", "pair", "dirty-pair") else "needs-review"
        assert status["log_state"] == expected, (case, status)
        assert digest(image) == before
        results[case] = status
        print(f"PASS {case}", flush=True)
    assert digest(args.image) == original
    (args.output / "results.json").write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
