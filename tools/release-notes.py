#!/usr/bin/env python3
"""Print the CHANGELOG.md section of one version, for the GitHub release body.

Usage: python3 tools/release-notes.py 1.3.0 [CHANGELOG.md]

The section starts at its "## v1.3.0: ..." heading (the heading itself is left
out: GitHub shows the release title above the body) and ends before the next
"## " heading or the "---" rule that separates versions. Exits non-zero when
the version has no section, so a release is not published without notes.
"""
import re
import sys


def section(changelog: str, version: str) -> str:
    version = version.lstrip("vV")
    lines = changelog.splitlines()
    heading = re.compile(r"^## v" + re.escape(version) + r"\b")
    start = next((i for i, line in enumerate(lines) if heading.match(line)), None)
    if start is None:
        return ""
    body = []
    for line in lines[start + 1:]:
        if line.startswith("## ") or line.strip() == "---":
            break
        body.append(line)
    return "\n".join(body).strip() + "\n"


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    path = sys.argv[2] if len(sys.argv) > 2 else "CHANGELOG.md"
    with open(path, encoding="utf-8") as f:
        notes = section(f.read(), sys.argv[1])
    if not notes.strip():
        print(f"no CHANGELOG section for version {sys.argv[1]}", file=sys.stderr)
        return 1
    sys.stdout.write(notes)
    return 0


if __name__ == "__main__":
    sys.exit(main())
