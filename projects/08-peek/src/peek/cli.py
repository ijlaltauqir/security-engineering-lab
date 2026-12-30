"""Command line interface. It reads files, and it never runs, unpacks or changes one."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence

from peek import __version__
from peek.report import Report, as_json, as_text, examine, printable, to_json_line
from peek.sample import SampleError, read_sample, read_stream
from peek.strings import SHORTEST

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3

MEGABYTE = 1_000_000


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="peek",
        description="Look at a suspicious file without running it: type, hashes, entropy, the "
        "structure of a Windows or Linux program and what it can do, the addresses in it, and "
        "signs that it is dangerous or hides something.",
        epilog="Exit codes: 0 every file was read, which does not mean that it is harmless, "
        "2 usage error, 3 a file or a part of it could not be read, or the result could not be "
        "written.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument(
        "files", metavar="FILE", nargs="+", help="the file to look at, or - for standard input"
    )
    parser.add_argument(
        "--format",
        choices=["text", "json"],
        default="text",
        help="json is one line for each file (default: text)",
    )
    parser.add_argument(
        "--max-size",
        type=parse_size,
        default=100 * MEGABYTE,
        metavar="MB",
        help="a larger file is an error, and nothing is said about it (default: 100)",
    )
    parser.add_argument(
        "--strings",
        type=parse_length,
        metavar="N",
        help=f"also show every text of N letters or more, in ASCII and UTF-16 (N: {SHORTEST} or "
        "more)",
    )
    return parser


def parse_size(text: str) -> int:
    return _parse_number(text, 1) * MEGABYTE


def parse_length(text: str) -> int:
    return _parse_number(text, SHORTEST)


def _parse_number(text: str, smallest: int) -> int:
    # isascii: int() would also take digits of other alphabets.
    if not (text.isascii() and text.isdigit() and int(text) >= smallest):
        raise argparse.ArgumentTypeError(f"this must be a whole number, {smallest} or more")
    return int(text)


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if sys.stdout is None:  # closed with >&-. Then print() does nothing, and nobody notices
        return fail("cannot write the result: standard output is closed")
    # A file name can have letters that this terminal does not know. This must not end the program.
    sys.stdout.reconfigure(errors="backslashreplace")

    code = EXIT_OK
    for path in args.files:
        try:
            report = look_at(path, args.max_size, args.strings)
            output = as_json(report) if args.format == "json" else as_text(report)
            if report.problems:
                code = EXIT_INCOMPLETE
        except SampleError as error:
            code = fail(f"cannot read {path}: {error}")
            if args.format == "text":
                continue
            # A script that only reads the JSON must see that this file is missing.
            output = to_json_line({"file": path, "error": str(error)})
        try:
            print(output, end="", flush=True)  # now, while an error can still be reported
        except OSError as error:
            # Python writes what is left in its buffer when it exits. That would fail again, so
            # the rest goes to /dev/null.
            os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
            return fail(f"cannot write the result: {error.strerror}")
    return code


def look_at(path: str, limit: int, shortest: int | None) -> Report:
    if path == "-":
        return examine("-", None, read_stream(sys.stdin.buffer, limit), shortest)
    return examine(path, os.path.basename(path), read_sample(path, limit), shortest)


def fail(message: str) -> int:
    # If standard error is closed (2>&-), it is None, and print() would write into the result.
    if sys.stderr is not None:
        print(f"peek: {printable(message)}", file=sys.stderr)
    return EXIT_INCOMPLETE


if __name__ == "__main__":
    raise SystemExit(main())
