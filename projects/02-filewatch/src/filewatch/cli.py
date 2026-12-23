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
from filewatch.signing import KEY_VARIABLE, BadKey, UntrustedBaseline, load_key

EXIT_OK = 0
# 1 is kept free for "changes found", which the check command will use.
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3
EXIT_UNTRUSTED = 4

MAX_PROBLEMS_SHOWN = 20


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="filewatch",
        description="Record what a folder looks like, to find changes later.",
        epilog="Exit codes: 0 done, 2 usage or key error, 3 something could not be read or "
        "written, 4 the baseline has a wrong signature.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    # There is no option for the key itself: arguments are visible in ps and shell history.
    keyed = argparse.ArgumentParser(add_help=False)
    keyed.add_argument(
        "--key-file",
        type=Path,
        metavar="FILE",
        help=f"file with the signing key, mode 0600 (default: the {KEY_VARIABLE} variable)",
    )

    create = commands.add_parser(
        "baseline",
        parents=[keyed],
        help="scan a folder and write a signed baseline",
        allow_abbrev=False,
    )
    create.add_argument("folder", type=Path)
    create.add_argument("-o", "--output", type=Path, required=True, metavar="FILE")
    create.add_argument("--force", action="store_true", help="replace an existing baseline")

    verify = commands.add_parser(
        "verify", parents=[keyed], help="check the signature of a baseline", allow_abbrev=False
    )
    verify.add_argument("baseline", type=Path)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args, extra = build_parser().parse_known_args(argv)
    if extra:
        # argparse's own error would print the argument, which may be a key.
        return fail(f"unexpected argument. A key goes in --key-file or {KEY_VARIABLE}.", EXIT_USAGE)
    try:
        key = load_key(args.key_file)
    except BadKey as error:
        return fail(str(error), EXIT_USAGE)

    if args.command == "verify":
        return verify_baseline(args.baseline, key)
    return create_baseline(args.folder, args.output, args.force, key)


def verify_baseline(path: Path, key: bytes) -> int:
    try:
        document = baseline.load(path, key)
    except OSError as error:
        return fail(f"cannot read {str(path)!r}: {error.strerror}", EXIT_INCOMPLETE)
    except UntrustedBaseline as error:
        return fail(f"refused {str(path)!r}: {error}", EXIT_UNTRUSTED)
    print(f"Signature is valid. {len(document['entries']):,} items in {document['root']!r}")
    # A valid signature does not mean recent: an old baseline can be put back.
    print(f"Created {document['created']}")
    return EXIT_OK


def create_baseline(folder: Path, output: Path, force: bool, key: bytes) -> int:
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
        baseline.save(baseline.build(root, result.entries), output, key)
    except OSError as error:
        return fail(f"cannot write {str(output)!r}: {error.strerror}", EXIT_INCOMPLETE)

    print(f"Scanned {root!r}: {summarize(result)}")
    print(f"Signed baseline written to {str(output)!r}")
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
