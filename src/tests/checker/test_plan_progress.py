#!/usr/bin/env python3
"""Module: src.tests.checker.plan_progress
Purpose: Verify default plan progress and preserve the structured output format.
Created: 2026-12-03
Architecture: Invoke the real CLI on regular disposable fixtures and compare
source hashes; the unit display suite owns terminal redraw behavior.
"""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[3]
PHASE_REPLAY = 8
PHASE_COMPLETE = 13
PHASE_METADATA_INDEXES = 15
EXIT_FINDINGS = 4
TIMEOUT_SECONDS = 120


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def run(checker, image, raw=False):
    command = [str(checker)]
    if raw:
        command.append('--progress')
    command.extend(['--repair-plan', str(image)])
    return subprocess.run(command, capture_output=True, text=True, timeout=TIMEOUT_SECONDS)


def check_plan(checker, image, pending=False):
    assert image.is_file(), 'Use only regular disposable image files'
    before = digest(image)
    human = run(checker, image)
    assert human.returncode == 0, human.stderr
    assert human.stderr.splitlines()[0].strip() == 'planning', human.stderr
    for phase in ('scanning file records', 'checking attribute lists', 'checking directories',
                  'checking cluster allocation', 'checking security descriptors',
                  'checking metadata indexes and journals', 'cross-checking the volume'):
        assert phase in human.stderr, (phase, human.stderr)
    assert 'read-only' not in human.stderr
    assert 'repair_supported=1 ' in human.stdout
    assert 'progress phase=' not in human.stdout
    raw = run(checker, image, raw=True)
    assert raw.returncode == 0, raw.stderr
    assert raw.stdout == human.stdout, 'Display mode changed the proposed repair'
    reports = []
    for line in raw.stderr.splitlines():
        assert line.startswith('progress '), line
        reports.append(dict(field.split('=', 1) for field in line.split()[1:]))
    phases = [int(row['phase']) for row in reports]
    assert phases[-1] == PHASE_COMPLETE, phases
    assert PHASE_METADATA_INDEXES in phases, phases
    if pending:
        assert 'replaying the journal' in human.stderr
        assert PHASE_REPLAY in phases, phases
    assert digest(image) == before, 'Planning changed the source image'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--pending-image', type=Path)
    parser.add_argument('--checker', type=Path, default=os.environ.get(
        'SLATE_NTFS_CHECKER', str(REPO / 'src/tools/target/release/ntfs-chkdsk')))
    args = parser.parse_args()
    check_plan(args.checker, args.image)
    if args.pending_image:
        check_plan(args.checker, args.pending_image, pending=True)
    with tempfile.TemporaryDirectory(prefix='slate-plan-progress-') as directory:
        invalid = Path(directory) / 'invalid.img'
        invalid.write_bytes(b'invalid boot sector')
        before = digest(invalid)
        result = run(args.checker, invalid)
        assert result.returncode == EXIT_FINDINGS, result
        assert result.stderr.splitlines()[0].strip() == 'planning', result.stderr
        assert 'repair_supported=0' in result.stderr and 'reason=' in result.stderr
        assert digest(invalid) == before
    print('PASS automatic phase progress, raw protocol, plan equivalence, refusal and unchanged sources')


if __name__ == '__main__':
    main()
