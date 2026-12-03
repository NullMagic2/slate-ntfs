#!/usr/bin/env python3
"""Module: tests.writing.report
Purpose: Regenerate the writing behavior matrix from recorded test evidence.
Created: 2026-12-03
Architecture: Read the versioned matrix and evidence snapshot and render the
existing report layout; individual test selectors own execution.
"""
import argparse
from collections import defaultdict
import html
import json
from pathlib import Path
import re
import shutil
import tempfile

SOURCE = Path(__file__).resolve().parent
STATES = (
    ("match on fixtures", "match"), ("complete", "match"), ("partial", "partial"),
    ("refused", "refused"), ("absent", "absent"), ("untested", "untested"),
)


def text(value):
    return html.unescape(re.sub(r"<[^>]+>", "", value)).strip()


def render(data, template):
    groups = defaultdict(list)
    implementation = []
    for code, row in data["behaviors"].items():
        state = text(row["behavior"][1])
        groups[state].append(code)
        for table, cells in row.items():
            token = "{{" + table.upper() + "_" + code + "}}"
            category = next(css for name, css in STATES if name == text(cells[1]))
            output = '<tr id="' + ("progress-" if table == "progress" else "") + code.lower() + '">'
            for index, cell in enumerate(cells):
                attribute = ' class="s ' + category + '"' if index == 1 else ""
                output += "<td" + attribute + ">" + cell + "</td>"
            output += "</tr>"
            assert template.count(token) == 1, token
            template = template.replace(token, output)
        if code != "W29":
            implementation.append(int(text(row["progress"][2]).removesuffix("%")))
    counts = '<section><h2>Counts</h2><div class="table"><table><tr><th>Status</th><th>Rows</th><th>IDs</th></tr>'
    for label, css in STATES:
        codes = groups[label]
        counts += f'<tr><td class="s {css}">{label}</td><td>{len(codes)}</td><td>{", ".join(codes)}</td></tr>'
    counts += "</table></div></section>"
    template = template.replace("{{COUNTS}}", counts)
    totals = (
        f'{len(groups["match on fixtures"])} match on the stated fixtures, '
        f'{len(groups["complete"])} are complete, {len(groups["partial"])} are partial, '
        f'{len(groups["refused"])} deliberately refuse, {len(groups["absent"])} are absent '
        f'and {len(groups["untested"])} remain untested'
    )
    template = template.replace("{{STATUS_TOTALS}}", totals)
    average = sum(implementation) / len(implementation)
    total = (
        f"<p><strong>{average:g}% implemented</strong> across {len(implementation)} implementation rows. "
        "W29 records Windows verdicts and is excluded. Verification status and remaining validation "
        "are recorded separately for each behavior.</p>"
    )
    template = template.replace("{{IMPLEMENTATION_TOTAL}}", total)
    assert "{{" not in template, "Unresolved report placeholder"
    return template


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    data = json.loads((SOURCE / "matrix.json").read_text())
    document = render(data, (SOURCE / "report_template.html").read_text())
    args.output.mkdir(parents=True, exist_ok=True)
    shutil.copytree(SOURCE / "evidence", args.output / "evidence", dirs_exist_ok=True)
    destination = args.output / "Report_NTFS_writing.html"
    with tempfile.NamedTemporaryFile(mode="w", dir=args.output, delete=False) as stream:
        stream.write(document)
        temporary = Path(stream.name)
    temporary.replace(destination)
    print(destination)


if __name__ == "__main__":
    main()
