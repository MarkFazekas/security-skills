"""Checks the form of a draft of release notes. Usage: lint_notes.py FILE"""
import re
import sys
from pathlib import Path

SECTIONS = ("Added", "Changed", "Fixed", "Removed")
MAX_LINE = 160


def problems(text):
    section = None
    for number, line in enumerate(text.splitlines(), 1):
        if line.startswith("### "):
            section = line[4:].strip()
            if section not in SECTIONS:
                yield number, f"unknown section {section}"
        elif line.startswith("- "):
            if section is None:
                yield number, "a change without a section"
            if len(line) > MAX_LINE:
                yield number, f"longer than {MAX_LINE} characters"
            if re.search(r"\b[0-9a-f]{7,40}\b", line):
                yield number, "names a commit"


def main():
    found = list(problems(Path(sys.argv[1]).read_text(encoding="utf-8")))
    for number, problem in found:
        print(f"line {number}: {problem}")
    sys.exit(1 if found else 0)


if __name__ == "__main__":
    main()
