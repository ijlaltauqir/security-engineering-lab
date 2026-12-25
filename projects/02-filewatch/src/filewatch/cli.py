"""Command line interface.

File names are printed with repr(). A name can hold newlines or terminal escape
codes, and printing it raw would let an attacker fake or hide lines of output.
"""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from filewatch import __version__, baseline
from filewatch.check import check
from filewatch.compare import CONTENT_FIELDS, PERMISSION_FIELDS, Change, differences
from filewatch.ignore import BadPattern, parse_pattern
from filewatch.scan import Entry, Problem, ScanResult, scan
from filewatch.signing import KEY_VARIABLE, BadKey, UntrustedBaseline, load_key
from filewatch.watch import Watcher

EXIT_OK = 0
# Python also exits with 1 when it crashes, so a crash looks like an alarm, never like a pass.
EXIT_CHANGED = 1
EXIT_USAGE = 2
EXIT_INCOMPLETE = 3
EXIT_UNTRUSTED = 4

EXIT_CODES = {"unchanged": EXIT_OK, "changed": EXIT_CHANGED, "incomplete": EXIT_INCOMPLETE}

MAX_PROBLEMS_SHOWN = 20
DEFAULT_INTERVAL = 60
MAX_INTERVAL = 24 * 60 * 60


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="filewatch",
        description="Record what a folder looks like, and find what changed later.",
        epilog="Exit codes: 0 done or no changes, 1 changes found, 2 usage or key error, "
        "3 something could not be read or written, 4 the baseline has a wrong signature.",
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

    ignoring = argparse.ArgumentParser(add_help=False)
    ignoring.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="PATTERN",
        help="do not report changes here, such as logs or '**/*.log'. Can be repeated.",
    )

    check_once = commands.add_parser(
        "check",
        parents=[keyed, ignoring],
        help="compare a folder with its baseline",
        allow_abbrev=False,
    )
    check_once.add_argument("baseline", type=Path)
    check_once.add_argument("--json", action="store_true", help="print the result as JSON")

    watch = commands.add_parser(
        "watch",
        parents=[keyed, ignoring],
        help="check again and again, and log what is new as JSON lines",
        allow_abbrev=False,
    )
    watch.add_argument("baseline", type=Path)
    watch.add_argument(
        "--interval",
        type=parse_interval,
        default=DEFAULT_INTERVAL,
        metavar="SECONDS",
        help="pause between two scans (default: %(default)s)",
    )
    return parser


def parse_interval(text: str) -> int:
    try:
        seconds = int(text)
    except ValueError:
        seconds = 0
    if not 1 <= seconds <= MAX_INTERVAL:
        raise argparse.ArgumentTypeError(f"must be a whole number from 1 to {MAX_INTERVAL}")
    return seconds


def main(argv: Sequence[str] | None = None) -> int:
    args, extra = build_parser().parse_known_args(argv)
    if extra:
        # argparse's own error would print the argument, which may be a key.
        return fail(f"unexpected argument. A key goes in --key-file or {KEY_VARIABLE}.", EXIT_USAGE)
    try:
        key = load_key(args.key_file)
    except BadKey as error:
        return fail(str(error), EXIT_USAGE)

    if args.command == "baseline":
        return create_baseline(args.folder, args.output, args.force, key)

    # All other commands start from a baseline, and none may use one that is not trusted.
    try:
        document = baseline.load(args.baseline, key)
    except OSError as error:
        return fail(f"cannot read {str(args.baseline)!r}: {error.strerror}", EXIT_INCOMPLETE)
    except UntrustedBaseline as error:
        return fail(f"refused {str(args.baseline)!r}: {error}", EXIT_UNTRUSTED)
    if args.command == "verify":
        return describe_baseline(document)

    try:
        patterns = [parse_pattern(text) for text in args.ignore]
    except BadPattern as error:
        return fail(str(error), EXIT_USAGE)
    if args.command == "watch":
        return watch_folder(document, patterns, args.interval)
    return check_folder(document, patterns, args.json)


def describe_baseline(document: dict[str, Any]) -> int:
    print(f"Signature is valid. {len(document['entries']):,} items in {document['root']!r}")
    # A valid signature does not mean recent: an old baseline can be put back.
    print(f"Created {document['created']}")
    return EXIT_OK


def check_folder(document: dict[str, Any], patterns: list[list[str]], as_json: bool) -> int:
    root = document["root"]  # from the signed file, so an attacker cannot point it elsewhere
    try:
        report = check(root, entries_of(document), patterns)
    except OSError as error:
        return fail(f"cannot scan {root!r}: {error.strerror}", EXIT_INCOMPLETE)

    if as_json:
        output = {
            "status": report.status,
            "root": root,
            "baseline_created": document["created"],
            "changes": [asdict(change) for change in report.changes],
            "problems": [asdict(problem) for problem in report.problems],
            "ignored": report.ignored,
        }
        # Non-ASCII and control characters are escaped, so names cannot break the output.
        print(json.dumps(output, indent=2))
    else:
        print(f"Checked {root!r} against the baseline of {document['created']}")
        for change in report.changes:
            print(describe_change(change))
        print(f"{len(report.changes):,} change(s) found")
        if patterns:
            # Said every time, so that a pattern that hides too much gets noticed.
            print(f"{report.ignored:,} result(s) hidden by --ignore")
    if report.problems:
        fail(describe_problems(report.problems, "the check is incomplete"), EXIT_INCOMPLETE)
    return EXIT_CODES[report.status]


def watch_folder(document: dict[str, Any], patterns: list[list[str]], interval: int) -> int:
    """Scan until stopped. Returns the exit code of the last scan that finished."""
    # The baseline stays in memory. Replacing the file cannot change what a running
    # watcher believes.
    watcher = Watcher(document["root"], entries_of(document), patterns)
    # kill and systemd stop a program with SIGTERM. Handled like Ctrl+C, so that a normal
    # stop is logged and a log without a "stopped" line means a crash or a kill -9.
    signal.signal(signal.SIGTERM, signal.default_int_handler)

    code = EXIT_INCOMPLETE  # until one scan has finished, nothing is known
    try:
        log_event(
            {
                "event": "started",
                "root": document["root"],
                "baseline_created": document["created"],
                "interval": interval,
                "ignore": ["/".join(pattern) for pattern in patterns],
            }
        )
        try:
            while True:
                status, events = watcher.scan()
                code = EXIT_CODES[status]
                for event in events:
                    log_event(event)
                time.sleep(interval)
        except KeyboardInterrupt:
            log_event({"event": "stopped"})
    except OSError as error:
        # Watching without a log is useless, so end loudly. Python writes what is left in
        # the buffer when it exits. That would fail again, so it goes to /dev/null.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        return fail(f"stopped, cannot write the log: {error.strerror}", EXIT_INCOMPLETE)
    return code


def log_event(event: dict[str, Any]) -> None:
    now = datetime.now(UTC).isoformat(timespec="seconds")
    # One event is always one line, because JSON escapes a newline in a file name. Flushed
    # at once, because a line in a buffer is lost when somebody kills the program.
    print(json.dumps({"time": now, **event}), flush=True)


def entries_of(document: dict[str, Any]) -> list[Entry]:
    return [Entry(**item) for item in document["entries"]]


def describe_change(change: Change) -> str:
    line = f"  {change.change:<12} {change.path!r}"
    if change.before is None or change.after is None:
        return line
    names = CONTENT_FIELDS if change.change == "modified" else PERMISSION_FIELDS
    details = []
    for name, old, new in differences(change.before, change.after, names):
        if name == "sha256":
            details.append("new content")  # the full hashes are in the JSON output
        else:
            # repr() again: the target of a symlink is text chosen by whoever made the link.
            details.append(f"{name} {old!r} -> {new!r}")
    return f"{line}: {', '.join(details)}"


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
        return fail(describe_problems(result.problems, "no baseline was written"), EXIT_INCOMPLETE)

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


def describe_problems(problems: list[Problem], consequence: str) -> str:
    lines = [f"{len(problems)} item(s) could not be read, so {consequence}:"]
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
