#!/usr/bin/env python3
"""Module: checker.tests.cycle_skip
Purpose: Check selected coverage and copy repair with anchored directory cycles.
Created: 2026-11-28
Architecture: Uses supplied disposable fixtures, compares ordinary DATA and ACL
attributes independently, and confirms that a complete check still finds cycles.
"""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
from test_log_resize import Volume
from test_readonly_assessment import attributes, integer

DATA, SECURITY_DESCRIPTOR = 0x80, 0x50
ATTRIBUTE_KIND_OFFSET, ATTRIBUTE_LENGTH_OFFSET, ATTRIBUTE_NONRESIDENT_OFFSET = 0, 4, 8
RESIDENT_VALUE_LENGTH_OFFSET, RESIDENT_VALUE_OFFSET = 16, 20
EXIT_SUCCESS, EXIT_FINDINGS = 0, 4
EXIT_USAGE = 16


def digest(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def preserved(path, records):
    image = Volume(path)
    result = {}
    try:
        for number in records:
            raw = image.record(number)
            result[number] = []
            for at in attributes(raw):
                kind = integer(raw, at + ATTRIBUTE_KIND_OFFSET, 4)
                if kind not in (DATA, SECURITY_DESCRIPTOR):
                    continue
                length = integer(raw, at + ATTRIBUTE_LENGTH_OFFSET, 4)
                value = bytes(raw[at:at + length])
                if kind == DATA:
                    if raw[at + ATTRIBUTE_NONRESIDENT_OFFSET]:
                        payload = image.stream(raw, at)
                    else:
                        start = at + integer(raw, at + RESIDENT_VALUE_OFFSET, 2)
                        size = integer(raw, at + RESIDENT_VALUE_LENGTH_OFFSET, 4)
                        payload = raw[start:start + size]
                    value += hashlib.sha256(payload).digest()
                result[number].append(value)
    finally:
        image.file.close()
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['checker', 'cycle', 'damaged', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--records', type=int, nargs='+', required=True)
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    before = {str(path): digest(path) for path in (args.cycle, args.damaged)}
    payloads = preserved(args.damaged, args.records)
    results = []

    def run(label, flags, expected):
        result = subprocess.run([str(args.checker), *map(str, flags)], capture_output=True, text=True)
        (args.output / (label + '.log')).write_text(result.stdout + result.stderr)
        assert result.returncode == expected, (label, result.returncode, result.stdout, result.stderr)
        return result.stdout

    for quick in [False, True]:
        for cache in ['auto', '0', '2']:
            label = ('quick' if quick else 'full') + '-cache-' + cache
            flags = ['--skip-cycles', '--index-cache-passes=' + cache]
            if quick:
                flags.append('--quick')
            result = json.loads(run(label + '-check', [*flags, '--json', '--check', args.cycle], EXIT_SUCCESS))
            assert result['passed'] and not result['directory_cycles_checked']
            result = json.loads(run(label + '-damaged', [*flags, '--json', '--check', args.damaged], EXIT_FINDINGS))
            assert result['errors'] and not result['directory_cycles_checked']
            target = args.output / 'repaired.img'
            run(label + '-repair', [*flags, '--repair-to', args.damaged, target], EXIT_SUCCESS)
            assert preserved(target, args.records) == payloads
            repaired = json.loads(run(label + '-recheck', [*flags, '--json', '--check', target], EXIT_SUCCESS))
            assert repaired['passed'] and not repaired['directory_cycles_checked']
            complete = json.loads(run(label + '-full-recheck', ['--json', '--check', target], EXIT_FINDINGS))
            assert any(finding['code'] == 'directory-cycle' for finding in complete['findings'])
            target.unlink()
            results.append(label)
    target = args.output / 'default-repaired.img'
    run('default-repair', ['--repair-to', args.damaged, target], EXIT_SUCCESS)
    full = json.loads(run('default-recheck', ['--json', '--check', target], EXIT_SUCCESS))
    assert full['passed'] and full['directory_cycles_checked']
    assert preserved(target, args.records) == payloads
    target.unlink()
    for command in ['--recovery-status', '--spotfix', '--surface-check', '--repair-rescue-to']:
        run('refused-' + command[2:], ['--skip-cycles', command, args.cycle], EXIT_USAGE)
    for path in (args.cycle, args.damaged):
        assert digest(path) == before[str(path)]
    (args.output / 'results.json').write_text(json.dumps({
        'passed': True, 'policy_combinations': results, 'source_sha256': before,
        'ordinary_attributes_preserved': args.records, 'default_repairs_cycles': True,
    }, indent=2) + '\n')
    print('PASS six check/repair policies, unrelated allocation repair, cycle retention and default repair')


if __name__ == '__main__':
    main()
