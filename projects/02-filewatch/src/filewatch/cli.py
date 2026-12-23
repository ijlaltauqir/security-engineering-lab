"""Command line interface.

File names are printed with repr(). A name can hold newlines or terminal escape
codes, and printing it raw would let an attacker fake or hide lines of output.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from filewatch import __version__, baseline
from filewatch.scan import Problem, ScanResult, scan

EXIT_OK = 0
# 1 is kept free for "changes found", which the check command will use.
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

MAX_PROBLEMS_SHOWN = 20


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="filewatch",
        description="Record what a folder looks like, to find changes later.",
        epilog="Exit codes: 0 done, 2 usage error, 3 incomplete, so nothing was written.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    create = commands.add_parser(
        "baseline", help="scan a folder and write a baseline", allow_abbrev=False
    )
    create.add_argument("folder", type=Path)
    create.add_argument("-o", "--output", type=Path, required=True, metavar="FILE")
    create.add_argument("--force", action="store_true", help="replace an existing baseline")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return create_baseline(args.folder, args.output, args.force)


def create_baseline(folder: Path, output: Path, force: bool) -> int:
    try:
        # The folder itself may be a symlink, because the user chose it. Nothing inside it may.
        root = os.path.realpath(folder, strict=True)
        refusal = refuse_output(output, root, force)
        if refusal:
            return fail(refusal, EXIT_USAGE)
        result = scan(root)
    except OSError as error:
        return fail(f"cannot scan {str(folder)!r}: {error.strerror}", EXIT_USAGE)

    if result.problems:
        return fail(describe_problems(result.problems), EXIT_INCOMPLETE)

    try:
        baseline.save(baseline.build(root, result.entries), output)
    except OSError as error:
        return fail(f"cannot write {str(output)!r}: {error.strerror}", EXIT_INCOMPLETE)

    print(f"Scanned {root!r}: {summarize(result)}")
    print(f"Baseline written to {str(output)!r}")
    return EXIT_OK


def refuse_output(output: Path, root: str, force: bool) -> str | None:
    folder = Path(os.path.realpath(output.parent))
    if not folder.is_dir():
        return f"{str(output.parent)!r} is not a folder"
    if folder.is_relative_to(root):
        # Whoever can change the watched files could change the baseline as well.
        return "the baseline must be stored outside the folder it describes"
    if os.path.lexists(output) and not force:
        # Replacing it would accept every change made since the old one.
        return f"{str(output)!r} already exists. Use --force to replace it."
    return None


def describe_problems(problems: list[Problem]) -> str:
    lines = [f"{len(problems)} item(s) could not be read, so no baseline was written:"]
    lines += [f"  {p.path!r}: {p.reason}" for p in problems[:MAX_PROBLEMS_SHOWN]]
    if len(problems) > MAX_PROBLEMS_SHOWN:
        lines.append(f"  and {len(problems) - MAX_PROBLEMS_SHOWN} more")
    return "\n".join(lines)


def summarize(result: ScanResult) -> str:
    kinds = Counter(entry.kind for entry in result.entries)
    size = sum(entry.size or 0 for entry in result.entries)
    return (
        f"files {kinds['file']:,} ({size:,} bytes), "
        f"symlinks {kinds['symlink']:,}, special {kinds['special']:,}"
    )


def fail(message: str, code: int) -> int:
    print(f"filewatch: {message}", file=sys.stderr)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
