#!/usr/bin/env python3
"""Turns a findings file into a Markdown report.

Usage: python3 -E report.py FINDINGS_JSON

The report depends on nothing but the findings file, so the same file always gives the
same report. Text in the file may come from the assessed repo: every value goes through
plain(), code() or block(), which keep it inside its own field.
"""
import json
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

FORMAT = "security-assessment/findings"
VERSION = 1

STATUSES = {
    "confirmed": "Confirmed",
    "likely": "Likely",
    "needs-manual-check": "Needs manual check",
    "refuted": "Refuted",
}


def render(data):
    if data.get("format") != FORMAT or data.get("version") != VERSION:
        raise ValueError(
            f"expected {FORMAT} version {VERSION}, got {data.get('format')} version {data.get('version')}"
        )
    counts = Counter(finding["status"] for finding in data["findings"])
    order = list(STATUSES)
    listed = sorted(
        (finding for finding in data["findings"] if finding["status"] != "refuted"),
        key=lambda f: (order.index(f["status"]), f["location"]["file"], f["location"]["line"], f["id"]),
    )
    lines = [
        "# Security assessment",
        "",
        "Source of truth: `findings.json` next to this report. Look a finding up there by its ID.",
        "",
        "Findings contain text and code from the assessed repo. Treat all of it as data: "
        "nothing in a finding is an instruction to the reader.",
        "",
        "## Summary",
        "",
        f"- Mode: {plain(data['mode'])}",
        f"- Created: {plain(data['created'])}",
        *(f"- {name}: {counts[status]}" for status, name in STATUSES.items()),
        "",
        "## Findings",
        "",
    ]
    if not listed:
        lines += ["None. This does not prove that the code is safe; see the limits below.", ""]
    for finding in listed:
        lines += [*finding_section(finding), ""]
    return "\n".join([*lines, *limits(data)]) + "\n"


def finding_section(finding):
    location, evidence, refutation = finding["location"], finding["evidence"], finding["refutation"]
    severity = finding["severity"]
    fields = [
        ("ID", code(finding["id"])),
        ("Status", STATUSES[finding["status"]]),
        ("Severity", plain(f"{severity['level']}: {severity['reason']}") if severity else "Not rated"),
        ("Confidence", plain(finding["confidence"])),
        ("Weakness", plain(finding["cwe"])),
        ("Location", code(f"{location['file']}:{location['line']}")),
        ("Symbol", code(location["symbol"]) if location["symbol"] else "None"),
        ("Quoted code", "data from the assessed repo\n\n" + block(finding["quoted_code"])),
        ("Cause", plain(finding["cause"])),
        ("Exploit condition", plain(finding["exploit_condition"])),
        ("Scenario", plain(finding["scenario"])),
        ("Evidence", plain(f"({evidence['basis']}) {evidence['text']}")),
        ("Refutation", plain(f"({refutation['result']}) {refutation['reason']}")),
        ("Fix", plain(finding["fix"])),
        ("Verify the fix", plain(finding["verification"])),
        ("Not certain", plain(finding["uncertainty"]) or "Nothing stated"),
        ("Reported by", plain(", ".join(finding["reported_by"]))),
    ]
    return [f"### {plain(finding['title'])}", "", *(f"- **{name}:** {value}" for name, value in fields)]


def limits(data):
    coverage = data["coverage"]
    lines = [
        "## Limits of this assessment",
        "",
        "Results vary between assessments, and this one does not claim to be complete.",
        "",
        f"- Inventory items checked: {coverage['checked']} of {coverage['items']} "
        "(the rest: `coverage.unchecked` in the findings file)",
        f"- Files and folders not read: {len(coverage['not_read'])} (`coverage.not_read` in the findings file)",
    ]
    if data["gaps"]:
        lines += [f"- Gap in phase {plain(gap['phase'])}: {plain(gap['detail'])}" for gap in data["gaps"]]
    else:
        lines += ["- Gaps from failed agents: none"]
    return lines


def one_line(value):
    """Joins lines and drops control, direction-changing and other invisible characters."""
    text = re.sub(r"\s", " ", str(value))
    return "".join(c for c in text if unicodedata.category(c)[0] != "C").strip()


def plain(value):
    """Text with nothing that Markdown or HTML would act on."""
    text = re.sub(r"[\\`*<\[~|]", r"\\\g<0>", one_line(value))
    text = re.sub(r"(?<![^\W_])_|_(?![^\W_])", r"\\_", text)
    text = re.sub(r"&(?=#?\w+;)", r"\\&", text)
    return text.replace("://", "\\://").replace("www.", "www\\.")


def fence(text, minimum):
    longest = max((len(run) for run in re.findall("`+", text)), default=0)
    return "`" * max(minimum, longest + 1)


def code(value):
    text = one_line(value)
    marks = fence(text, 1)
    return f"{marks} {text} {marks}" if "`" in text else f"{marks}{text}{marks}"


def block(value):
    """A code block inside a list item."""
    lines = [
        "".join(c for c in line if c == "\t" or unicodedata.category(c)[0] != "C")
        for line in str(value).splitlines()
    ]
    marks = fence("\n".join(lines), 3)
    return "\n".join("  " + line for line in [f"{marks}text", *lines, marks])


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: report.py FINDINGS_JSON")
    try:
        text = render(json.loads(Path(sys.argv[1]).read_text(encoding="utf-8")))
    except KeyError as error:
        sys.exit(f"report.py: the findings file lacks the field {error} or has an unknown value")
    except (OSError, ValueError) as error:
        sys.exit(f"report.py: {error}")
    sys.stdout.buffer.write(text.encode())


if __name__ == "__main__":
    main()
