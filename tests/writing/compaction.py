#!/usr/bin/env python3
"""Module: tests.writing.compaction
Purpose: Recover every interrupted MFT tail-compaction boundary and judge it.
Created: 2026-12-03
Architecture: The core test exports private cut images, the production checker
validates replay, and the existing Windows runner verifies copies natively.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

REPO = Path(__file__).resolve().parents[2]
TEST = "format::mft_growth::tests::every_tail_compaction_write_and_flush"
WORKERS = 3
AUDIT_EXIT_CODES = (0, 4)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def command(log, arguments, **options):
    result = subprocess.run(arguments, capture_output=True, text=True, **options)
    log.write_text(result.stdout + result.stderr)
    return result


def recover(args, path):
    target = args.output / "recovered" / path.name
    before = digest(path)
    validation = command(target.with_suffix(".validation.log"),
                         [args.checker, "--validate-replay-completion", path])
    assert validation.returncode == 0, target.with_suffix(".validation.log")
    replay = command(target.with_suffix(".replay.log"), [args.checker, "--replay-to", path, target])
    assert replay.returncode == 0, target.with_suffix(".replay.log")
    audit = command(target.with_suffix(".audit.log"), [args.checker, "--audit", target])
    assert audit.returncode in AUDIT_EXIT_CODES, target.with_suffix(".audit.log")
    assert "errors=0" in audit.stdout and "audit_complete=1" in audit.stdout, target.with_suffix(".audit.log")
    assert digest(path) == before, "Interrupted source image changed"
    print("PASS Linux recovery", path.name, flush=True)
    return {"path": str(target), "sha256": digest(target),
            "script": str(REPO / "tests/windows/compaction.ps1"), "pass_marker": "COMPACTION_WINDOWS_PASS"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("image", "checker", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--qmp", type=Path)
    parser.add_argument("--agent", type=Path)
    args = parser.parse_args()
    if bool(args.qmp) != bool(args.agent):
        parser.error("--qmp and --agent must be supplied together")
    for name in ("image", "checker", "output"):
        setattr(args, name, getattr(args, name).resolve())
    if not args.image.is_file():
        parser.error("--image must name a regular, freshly formatted disposable NTFS image")
    before = digest(args.image)
    args.output.mkdir(parents=True, exist_ok=False)
    cuts = args.output / "cuts"
    environment = dict(os.environ, SLATE_COMPACTION_SOURCE=str(args.image), SLATE_COMPACTION_OUTPUT=str(cuts))
    exported = command(args.output / "export.log", ["cargo", "test", "--offline", "--lib", TEST,
                       "--", "--ignored", "--nocapture"], cwd=REPO, env=environment)
    assert exported.returncode == 0, args.output / "export.log"
    assert digest(args.image) == before, "Original fixture changed"
    (args.output / "recovered").mkdir()
    paths = sorted(cuts.glob("cut-*.img"))
    assert paths, "No interrupted images were captured"
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        jobs = list(pool.map(lambda path: recover(args, path), paths))
    manifest = args.output / "windows-manifest.json"
    manifest.write_text(json.dumps({"jobs": jobs}, indent=2) + "\n")
    if args.qmp:
        subprocess.run([sys.executable, REPO / "tests/windows/guest_agent.py", "--qmp", args.qmp,
                        "--agent", args.agent, "--manifest", manifest, "--output", args.output / "windows"], check=True)
    result = {"source_sha256": before, "cuts": len(paths), "linux_recovery_audit": "passed",
              "windows_chkdsk_and_content": "passed" if args.qmp else "pending"}
    (args.output / "results.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
