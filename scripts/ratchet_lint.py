#!/usr/bin/env python3
"""Ratchet lint: fail if code comment count exceeds the committed baseline.

Usage:
  python scripts/ratchet_lint.py              # check against baseline
  python scripts/ratchet_lint.py --write-baseline   # set baseline to current count
"""
import argparse
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BASELINE_FILE = ROOT / "comment_baseline.json"

EXCLUDE_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}

LINE_COMMENT = {
    ".py": r"^\s*#",
    ".js": r"^\s*//",
    ".ts": r"^\s*//",
    ".java": r"^\s*//",
    ".groovy": r"^\s*//",
    ".go": r"^\s*//",
    ".yml": r"^\s*#",
    ".yaml": r"^\s*#",
    ".sh": r"^\s*#",
}


def count_comment_lines(root: pathlib.Path) -> int:
    total = 0
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in EXCLUDE_DIRS for part in path.parts):
            continue
        pattern = LINE_COMMENT.get(path.suffix)
        if not pattern:
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        total += sum(1 for line in text.splitlines() if re.match(pattern, line))
    return total


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-baseline", action="store_true")
    args = parser.parse_args()

    current = count_comment_lines(ROOT)

    if args.write_baseline:
        BASELINE_FILE.write_text(
            json.dumps({"_comment": "ratchet baseline: max allowed comment-line count",
                        "max_comment_lines": current}, indent=2) + "\n"
        )
        print(f"baseline written: {current} comment lines")
        return 0

    if not BASELINE_FILE.exists():
        print("no comment_baseline.json found; run with --write-baseline first", file=sys.stderr)
        return 1

    baseline = json.loads(BASELINE_FILE.read_text())["max_comment_lines"]
    if current > baseline:
        print(f"FAIL: {current} comment lines exceeds ratchet baseline of {baseline}. "
              f"New code comments are banned; delete them instead of raising the baseline.",
              file=sys.stderr)
        return 1

    print(f"OK: {current} comment lines (baseline {baseline})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
