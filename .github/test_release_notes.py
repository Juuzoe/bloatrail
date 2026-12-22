"""Tests for release-notes.py.

    python -m unittest discover -s .github
"""

import subprocess
import sys
import unittest
from pathlib import Path
from runpy import run_path

SCRIPT = Path(__file__).resolve().parent / "release-notes.py"
section = run_path(str(SCRIPT))["section"]

CHANGELOG = """# Changelog

## Unreleased

## 1.2.10

Ten.

## 1.2.1

### Cleanup

- One.

## 1.2.0

First.
"""


def run(tag):
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT), tag],
        capture_output=True,
        encoding="utf-8",
    )


class Section(unittest.TestCase):
    def test_keeps_subheadings_and_stops_at_the_next_version(self):
        self.assertEqual(section(CHANGELOG, "1.2.1"), "### Cleanup\n\n- One.")

    def test_reads_the_last_section(self):
        self.assertEqual(section(CHANGELOG, "1.2.0"), "First.")

    def test_is_empty_for_a_missing_or_blank_section(self):
        self.assertEqual(section(CHANGELOG, "1.2"), "")
        self.assertEqual(section(CHANGELOG, "Unreleased"), "")


class Script(unittest.TestCase):
    def test_puts_the_changes_above_the_install_text(self):
        result = run("v0.5.1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("## Changes in 0.5.1\n"))
        self.assertIn("### Cleanup", result.stdout)
        self.assertNotIn("## 0.5.0", result.stdout)
        self.assertLess(
            result.stdout.index("### Cleanup"), result.stdout.index("## Install")
        )

    def test_fails_when_the_version_has_no_section(self):
        result = run("v9.9.9")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("::error::CHANGELOG.md", result.stderr)


if __name__ == "__main__":
    unittest.main()
