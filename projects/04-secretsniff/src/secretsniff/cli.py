"""Command line interface.

The output says where a secret is, never what it is. It often ends in the log of a build
server, and there a printed secret would leak a second time.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from secretsniff import __version__
from secretsniff.engine import find_secrets
from secretsniff.rules import Rule, RuleError, builtin_rules, load_rules

EXIT_OK = 0
EXIT_FOUND = 1  # Python also exits with 1 when it crashes, so a crash is never a pass
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3


class NotText(Exception):
    """The input cannot be read as text."""


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="secretsniff",
        description="Find leaked passwords, tokens and keys.",
        epilog="Exit codes: 0 no secret found, 1 secret found, 2 usage error or a mistake in "
        "the rules, 3 the text could not be read.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)
    scan = commands.add_parser(
        "scan",
        help="report every secret in one text file",
        description="Prints the place and the kind of every secret, but never the secret.",
        allow_abbrev=False,
    )
    scan.add_argument("file", metavar="FILE", help="a text file. Use - for standard input")
    scan.add_argument(
        "--rules",
        type=parse_rules_file,
        metavar="TOML",
        help="use the rules in this file in place of the built-in rules",
    )
    return parser


def parse_rules_file(path: str) -> list[Rule]:
    try:
        return load_rules(path)
    except RuleError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rules = args.rules or builtin_rules()
    try:
        text = read_text(args.file)
    except OSError as error:
        return fail(f"cannot read {args.file!r}: {error.strerror}")
    except NotText as error:
        return fail(f"cannot scan {args.file!r}: {error}")
    try:
        return print_findings(text, rules)
    except OSError as error:
        # Python writes what is left in its buffer when it exits. If the output is the
        # problem, that would fail again, so the rest goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"cannot write the result: {error.strerror}")


def read_text(name: str) -> str:
    content = sys.stdin.buffer.read() if name == "-" else Path(name).read_bytes()
    if b"\0" in content:
        # In UTF-16 there is a zero byte between two letters, so no rule would match, and
        # the file would look clean.
        raise NotText("it has zero bytes, so it is a binary file or UTF-16")
    # Other encodings are no problem. The secrets are ASCII, and only the letters around
    # them are damaged.
    return content.decode("utf-8-sig", errors="replace")


def print_findings(text: str, rules: list[Rule]) -> int:
    findings = find_secrets(text, rules)
    for found in findings:
        print(
            f"line {found.line}, column {found.column}: {found.rule.description} "
            f"({found.rule.id}), entropy {found.entropy:.1f}"
        )
    sys.stdout.flush()  # now, while an error can still be reported
    lines = text.count("\n") + (text != "" and not text.endswith("\n"))
    print(
        f"secretsniff: lines {lines:,}, rules {len(rules)}, secrets {len(findings):,}",
        file=sys.stderr,
    )
    return EXIT_FOUND if findings else EXIT_OK


def fail(message: str) -> int:
    print(f"secretsniff: {message}", file=sys.stderr)
    return EXIT_INCOMPLETE


if __name__ == "__main__":
    raise SystemExit(main())
