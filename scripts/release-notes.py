#!/usr/bin/env python3
"""Print the CHANGELOG.md section for a version (used by the release workflow).

    scripts/release-notes.py 0.1.4        # the "## [0.1.4] - ..." section
    scripts/release-notes.py 0.1.4-rc1    # same, falling back to "## [Unreleased]"

Exits non-zero when no (or an empty) section is found, so a release never goes out
with blank notes.
"""
import pathlib
import re
import sys

version = sys.argv[1]
text = (pathlib.Path(__file__).resolve().parent.parent / "CHANGELOG.md").read_text()
sections = re.split(r"(?m)^(?=## \[)", text)


def find(name):
    for s in sections:
        m = re.match(r"## \[([^\]]+)\]", s)
        if m and m.group(1).lower() == name.lower():
            return s.split("\n", 1)[1].strip()
    return None


body = find(version)
if not body and "-" in version:  # pre-release: notes may still sit under Unreleased
    body = find("Unreleased")
if not body:
    sys.exit(f"CHANGELOG.md has no non-empty section for {version}")
print(body)
