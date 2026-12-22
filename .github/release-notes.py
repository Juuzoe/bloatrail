#!/usr/bin/env python3
"""Print the release page text for a version.

The version's section of CHANGELOG.md goes first, then release-body.md.

    python .github/release-notes.py vX.Y.Z

Exits with an error when the changelog has no section for the version, or the
section is empty.
"""

from __future__ import annotations

import sys
from itertools import takewhile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def section(changelog: str, version: str) -> str:
    """The text under `## <version>`, up to the next version's heading."""
    lines = iter(changelog.splitlines())
    for line in lines:
        if line.rstrip() == f"## {version}":
            rest = takewhile(lambda text: not text.startswith("## "), lines)
            return "\n".join(rest).strip()
    return ""


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: release-notes.py vX.Y.Z", file=sys.stderr)
        return 2
    version = sys.argv[1].removeprefix("v")
    changes = section((ROOT / "CHANGELOG.md").read_text(encoding="utf-8"), version)
    if not changes:
        print(
            f"::error::CHANGELOG.md has no text under '## {version}'",
            file=sys.stderr,
        )
        return 1
    body = (HERE / "release-body.md").read_text(encoding="utf-8")
    notes = f"## Changes in {version}\n\n{changes}\n\n{body}"
    # Bytes, so a Windows console encoding cannot reject the changelog's text.
    sys.stdout.buffer.write(notes.encode("utf-8"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
