#!/usr/bin/env python3
"""Module: src.tests.checker.plan_progress
Purpose: Verify default check/plan progress and quick-repair command dispatch.
Created: 2026-12-03
Architecture: Invoke the real CLI on regular disposable fixtures and compare
source hashes; the unit display suite owns terminal redraw behavior.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[3]
PHASE_REPLAY = 8
PHASE_COMPLETE = 13
PHASE_METADATA_INDEXES = 15
EXIT_FINDINGS = 4
EXIT_FAILURE = 8
EXIT_USAGE = 16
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
    assert human.stderr.splitlines()[0].strip().endswith('planning'), human.stderr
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


def check_commands(checker, image):
    before = digest(image)
    for arguments in (['--check'], ['--audit'], ['--quick', '--check']):
        outputs = []
        for raw in (False, True):
            options = ['--progress'] if raw else []
            result = subprocess.run(
                [str(checker), *options, *arguments, str(image)],
                capture_output=True, text=True, timeout=TIMEOUT_SECONDS,
            )
            assert result.returncode == 0, result.stderr
            if raw:
                assert all(line.startswith('progress ') for line in result.stderr.splitlines()), result.stderr
                assert 'progress phase=' in result.stderr
            else:
                for phase in ('scanning file records', 'checking attribute lists', 'checking directories',
                              'checking security descriptors', 'checking cluster allocation',
                              'checking metadata indexes and journals', 'cross-checking the volume'):
                    assert phase in result.stderr, (phase, result.stderr)
                assert 'progress phase=' not in result.stderr
            outputs.append(result.stdout)
        assert outputs[0] == outputs[1], 'Progress changed the check report'
    report = subprocess.run(
        [str(checker), '--json', '--quick', '--check', str(image)],
        capture_output=True, text=True, timeout=TIMEOUT_SECONDS,
    )
    assert report.returncode == 0 and not report.stderr, report
    assert json.loads(report.stdout)['index_check'] == 'quick', report.stdout
    for alias in ('--quick', '--quick-check', '--quick-repair'):
        # Images cannot satisfy the exclusive block-device repair contract.
        # Reaching that refusal proves the alias did not silently run a check.
        result = subprocess.run(
            [str(checker), alias, str(image)],
            capture_output=True, text=True, timeout=TIMEOUT_SECONDS,
        )
        refusal = any(message in result.stderr for message in ('block device', 'block/loop device', 'scheduled repair guard:'))
        assert result.returncode == EXIT_FAILURE and refusal, (alias, result)
        assert 'selected checks passed' not in result.stdout, result.stdout
        result = subprocess.run(
            [str(checker), '--json', alias, str(image)],
            capture_output=True, text=True, timeout=TIMEOUT_SECONDS,
        )
        assert result.returncode == EXIT_USAGE, (alias, result)
    assert digest(image) == before, 'Check or refused repair changed the image'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', type=Path, required=True)
    parser.add_argument('--pending-image', type=Path)
    parser.add_argument('--checker', type=Path, default=os.environ.get(
        'SLATE_NTFS_CHECKER', str(REPO / 'src/tools/target/release/ntfs-chkdsk')))
    args = parser.parse_args()
    check_plan(args.checker, args.image)
    check_commands(args.checker, args.image)
    if args.pending_image:
        check_plan(args.checker, args.pending_image, pending=True)
    with tempfile.TemporaryDirectory(prefix='slate-plan-progress-') as directory:
        invalid = Path(directory) / 'invalid.img'
        invalid.write_bytes(b'invalid boot sector')
        before = digest(invalid)
        result = run(args.checker, invalid)
        assert result.returncode == EXIT_FINDINGS, result
        assert result.stderr.splitlines()[0].strip().endswith('planning'), result.stderr
        assert 'repair_supported=0' in result.stderr and 'reason=' in result.stderr
        assert digest(invalid) == before
    print('PASS automatic check/plan progress, raw protocol, report equivalence, quick repair dispatch and unchanged sources')


if __name__ == '__main__':
    main()
