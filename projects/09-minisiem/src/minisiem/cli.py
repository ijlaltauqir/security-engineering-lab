"""Command line interface. Events go to standard output, messages to standard error."""

from __future__ import annotations

import argparse
import asyncio
import fcntl
import json
import os
import re
import signal
import socket
import sqlite3
import ssl
import sys
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import closing
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

from minisiem import __version__, alerts, audit, keys
from minisiem.collect import Collector, open_socket
from minisiem.health import judge, load_health
from minisiem.reader import FILE_FORMATS, Summary, read_events
from minisiem.rule_tests import file_for, find_lost_files, try_correlation, try_rule
from minisiem.rules import Loaded, Rule, detect, load_rules
from minisiem.schema import SchemaError, time
from minisiem.search import Query, search
from minisiem.sources import NAME, SettingsError, Source, load_sources, read_address
from minisiem.storage import WrongFile, add, open_database, prune, stored_events, writing

EXIT_OK = 0
EXIT_NOT_OK = 1
EXIT_USAGE = 2
EXIT_FAILED = 3

MEGABYTE = 1_000_000

HEALTH_TABLE = "{:<20} {:<8} {:>12} {:>9} {:>9}  {:<20}  {}"
HEALTH_TITLES = ("SOURCE", "STATE", "STORED", "REFUSED", "LOST", "LAST EVENT (UTC)", "WHY")
KEY_TABLE = "{:<20} {:>12}  {:<20}  {:<20}"
KEY_TITLES = ("KEY", "STORED", "LAST EVENT (UTC)", "CREATED (UTC)")
USER_TABLE = "{:<20} {:<8}  {:<20}  {:<20}"
USER_TITLES = ("USER", "ROLE", "LAST LOGIN (UTC)", "CREATED (UTC)")
# The same as in users.py. That module needs a moment to load, and "search" does not need it.
ROLES = ("viewer", "analyst", "admin")
ROLES_HELP = "viewer: only look. analyst: also change alerts. admin: also see the audit log"
RULE_TABLE = "{:<14} {:<20} {:<6} {}"
RULE_TITLES = ("LEVEL", "ATT&CK", "ALERT", "RULE")
TEST_TABLE = "{:<8} {:>5} {:>9}  {}"
TEST_TITLES = ("RESULT", "MATCH", "NO MATCH", "RULE")
ALERT_TABLE = "{:>5}  {:<12}  {:<8}  {:>7}  {:<20}  {}"
ALERT_TITLES = ("ALERT", "STATE", "LEVEL", "EVENTS", "LAST SEEN (UTC)", "WHAT")
# An attacker can choose a user name with 32,768 letters.
LONGEST_SUBJECT = 200


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="minisiem",
        description="Keep the events of many programs in one place, and search them.",
        epilog="Exit codes: 0 everything is fine, 1 some lines are no events, some rules cannot be "
        "used or fail their tests, a source is not healthy, or an alert is open, 2 usage error, "
        "3 it did not work.",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    to_add = commands.add_parser(
        "add",
        help="store events",
        description="Store the events of a file. Each line is one event as JSON, with the names of "
        "the Elastic Common Schema. The database is created if it does not exist.",
        allow_abbrev=False,
    )
    to_add.add_argument("files", type=Path, nargs="+", metavar="FILE", help="a file with events")
    to_add.add_argument(
        "--format",
        choices=FILE_FORMATS,
        default="json",
        help="json: events (default). honeytrap: the log of the honeypot. netsentry: the output "
        "of 'netsentry detect --format json'",
    )

    to_collect = commands.add_parser(
        "collect",
        help="read logs all the time",
        description="Read log files, syslog and JSON lines from the network, and store them until "
        "Ctrl+C. The settings are a TOML file. The README shows one.",
        allow_abbrev=False,
    )
    to_collect.add_argument(
        "--config", type=Path, required=True, metavar="FILE", help="the settings of the sources"
    )

    to_serve = commands.add_parser(
        "serve",
        help="take events over HTTP",
        description="Take events from programs that have a key, until Ctrl+C. They send them with "
        "POST to /v1/events. The README shows how.",
        allow_abbrev=False,
    )
    to_serve.add_argument(
        "--per-minute",
        type=whole_number(1, 1_000_000),
        default=120,
        metavar="N",
        help="how many requests each key may send (default: %(default)s)",
    )
    to_dashboard = commands.add_parser(
        "dashboard",
        help="show alerts and events in a browser",
        description="Show the database to people who have a login, until Ctrl+C. Create them with "
        "'minisiem user add'.",
        allow_abbrev=False,
    )
    to_dashboard.add_argument(
        "--name",
        type=host_name,
        metavar="HOST",
        help="the name that people type into the browser, such as siem.example.com",
    )
    for command, port in ((to_serve, "8514"), (to_dashboard, "8515")):
        command.add_argument(
            "--listen",
            type=listen_address,
            default=port,
            metavar="ADDRESS",
            help="a port, for this computer only, or an address and a port, such as "
            f"192.0.2.1:{port} (default: %(default)s)",
        )
        command.add_argument("--tls-cert", type=Path, metavar="FILE", help="certificate (PEM)")
        command.add_argument("--tls-key", type=Path, metavar="FILE", help="its private key (PEM)")
    for command in (to_add, to_collect, to_serve):
        command.add_argument(
            "--max-mb",
            type=whole_number(1, 1_000_000),
            default=10_000,
            metavar="N",
            help="refuse new events when the database has this size (default: %(default)s)",
        )

    to_key = commands.add_parser(
        "key",
        help="say who may use 'serve'",
        description="Create, show and revoke the keys for 'serve'.",
        allow_abbrev=False,
    )
    actions = to_key.add_subparsers(dest="action", required=True)
    key_add = actions.add_parser(
        "add",
        help="create a key",
        description="Create a key and print it. Nobody can see it a second time.",
        allow_abbrev=False,
    )
    key_revoke = actions.add_parser(
        "revoke",
        help="delete a key",
        description="Delete a key. It stops working at once, also while 'serve' is running.",
        allow_abbrev=False,
    )
    actions.add_parser("list", help="show all keys", allow_abbrev=False)
    for command in (key_add, key_revoke):
        command.add_argument(
            "name", type=key_name, metavar="NAME", help="who uses it. One key for each program"
        )

    to_user = commands.add_parser(
        "user",
        help="say who may use 'dashboard'",
        description="Create, show and remove the people who may log in.",
        allow_abbrev=False,
    )
    user_actions = to_user.add_subparsers(dest="action", required=True)
    user_add = user_actions.add_parser(
        "add",
        help="create a user",
        description="Create a user and print his first password. Nobody can see it a second time.",
        allow_abbrev=False,
    )
    user_role = user_actions.add_parser(
        "role",
        help="change what a user may do",
        description="Change the role of a user. This works at once, also if he is logged in.",
        allow_abbrev=False,
    )
    user_reset = user_actions.add_parser(
        "reset",
        help="give a user a new password",
        description="Print a new password. Whoever is logged in with the old one is logged out.",
        allow_abbrev=False,
    )
    user_remove = user_actions.add_parser(
        "remove",
        help="delete a user",
        description="Delete a user. If he is logged in, this is over at once.",
        allow_abbrev=False,
    )
    user_actions.add_parser("list", help="show all users", allow_abbrev=False)
    for command in (user_add, user_role, user_reset, user_remove):
        command.add_argument("name", type=key_name, metavar="NAME")
    user_add.add_argument("--role", choices=ROLES, required=True, help=ROLES_HELP)
    user_role.add_argument("role", choices=ROLES, help=ROLES_HELP)

    to_audit = commands.add_parser(
        "audit",
        help="show who did what",
        description="Print the audit log, the newest entry first: logins, searches, and every "
        "change that a person made.",
        allow_abbrev=False,
    )
    to_audit.add_argument(
        "--limit",
        type=whole_number(1, 100_000),
        default=100,
        metavar="N",
        help="print only the newest ones (default: %(default)s)",
    )

    to_health = commands.add_parser(
        "health",
        help="show if every source works",
        description="Show the sources of 'collect'. The exit code is 1 if one of them is not ok.",
        allow_abbrev=False,
    )

    to_search = commands.add_parser(
        "search",
        help="find events",
        description="Print the events that fit all of the conditions, the newest one first.",
        allow_abbrev=False,
    )
    to_search.add_argument(
        "words",
        nargs="*",
        metavar="WORD",
        help="a word that is somewhere in the event, several words in this order "
        "('failed password'), or the beginning of a word ('fail*')",
    )
    to_search.add_argument(
        "--where",
        type=condition,
        action="append",
        default=[],
        metavar="FIELD=VALUE",
        help="this field has exactly this value. Use it again for more fields",
    )
    to_search.add_argument("--since", type=moment, metavar="TIME", help="2026-12-30T18:00:00Z")
    to_search.add_argument("--until", type=moment, metavar="TIME", help="only before this time")
    to_search.add_argument(
        "--limit",
        type=whole_number(1, 100_000),
        default=100,
        metavar="N",
        help="print only the newest ones (default: %(default)s)",
    )

    to_check = commands.add_parser(
        "check-rules",
        help="show which rules can be used",
        description="Read Sigma rules, and say what is wrong with them. It needs no database.",
        allow_abbrev=False,
    )
    to_test = commands.add_parser(
        "test-rules",
        help="test rules with events",
        description="Compare each rule with the test events in the file next to it. For ssh.yml, "
        "this is ssh.tests.jsonl. Without this file, a rule does not pass. It needs no database.",
        allow_abbrev=False,
    )
    to_detect = commands.add_parser(
        "detect",
        help="find events with rules",
        description="Compare the stored events with Sigma rules, and print what they find, in the "
        "order in which the events arrived. This is to try rules. It makes no alerts.",
        allow_abbrev=False,
    )

    to_alert = commands.add_parser(
        "alert",
        help="make alerts, and work with them",
        description="An alert is everything that a rule finds about the same computer, user or "
        "address, until somebody closes it.",
        allow_abbrev=False,
    )
    alert_actions = to_alert.add_subparsers(dest="action", required=True)
    alert_update = alert_actions.add_parser(
        "update",
        help="check the new events with rules",
        description="Compare all events that are new since the last time with Sigma rules and "
        "correlations. Print the alerts that are new or open again.",
        allow_abbrev=False,
    )
    alert_list = alert_actions.add_parser(
        "list",
        help="show alerts",
        description="Show the alerts that are not closed, the most important one first. The exit "
        "code is 1 if one of them is open.",
        allow_abbrev=False,
    )
    alert_list.add_argument("--all", action="store_true", help="show closed alerts too")
    alert_list.add_argument(
        "--limit",
        type=whole_number(1, 100_000),
        default=100,
        metavar="N",
        help="show only the first ones (default: %(default)s)",
    )
    alert_show = alert_actions.add_parser(
        "show",
        help="show one alert with its events",
        description="Print the events of an alert, and to standard error, what happened to it.",
        allow_abbrev=False,
    )
    alert_set = alert_actions.add_parser(
        "set",
        help="change the state of an alert",
        description="'acknowledged' means that somebody works on it. After more than a day, a new "
        "event opens it again. 'closed' means that it is done. A new event makes a new alert.",
        allow_abbrev=False,
    )
    for command in (alert_show, alert_set):
        command.add_argument("number", type=whole_number(1, 2**63 - 1), metavar="ALERT")
    alert_set.add_argument("state", choices=alerts.STATES)
    alert_set.add_argument("--why", default="", metavar="TEXT", help="necessary for 'closed'")

    for command in (to_check, to_test, to_detect, alert_update):
        command.add_argument(
            "rules", type=Path, nargs="+", metavar="RULE", help="a rule, or a folder with rules"
        )
    # Not --since, as for a search. That one is the time in the event, and the attacker can choose
    # it. With a time from 1970, no rule would ever see his events.
    to_detect.add_argument(
        "--arrived-since", type=moment, metavar="TIME", help="2026-12-30T18:00:00Z"
    )

    to_prune = commands.add_parser(
        "prune",
        help="delete old events",
        description="Delete all events that arrived more than some days ago, all alerts that were "
        "closed before this, and the audit log of this time. Nobody can get them back.",
        allow_abbrev=False,
    )
    # No default, because this deletes something.
    to_prune.add_argument(
        "--days", type=whole_number(1, 36_500), required=True, metavar="N", help="keep this many"
    )
    with_database = (to_add, to_collect, to_serve, to_dashboard, to_health, to_search, to_detect)
    with_actions = (alert_actions, actions, user_actions)
    others = [command for group in with_actions for command in group.choices.values()]
    for command in (*with_database, to_audit, to_prune, *others):
        command.add_argument(
            "--db", type=Path, required=True, metavar="FILE", help="the SQLite database"
        )
    return parser


def whole_number(low: int, high: int) -> Callable[[str], int]:
    def parse(value: str) -> int:
        # Not int() alone. It also takes " 1_0 ", and digits of other scripts.
        if value.isascii() and value.isdigit() and low <= int(value) <= high:
            return int(value)
        raise argparse.ArgumentTypeError(f"must be a whole number from {low} to {high}")

    return parse


def condition(argument: str) -> tuple[str, str]:
    name, equals, value = argument.partition("=")
    if not equals:
        raise argparse.ArgumentTypeError("must be FIELD=VALUE, such as user.name=root")
    return name, value


def moment(argument: str) -> str:
    try:
        return time(argument)
    except SchemaError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def listen_address(argument: str) -> tuple[str, int]:
    port = argument.isascii() and argument.isdigit() and len(argument) <= 5
    try:
        return read_address("it", int(argument) if port else argument)
    except SettingsError as error:
        raise argparse.ArgumentTypeError(str(error)) from error


def key_name(argument: str) -> str:
    if not NAME.fullmatch(argument):
        raise argparse.ArgumentTypeError("a name has only small letters, digits, '-' and '_'")
    return argument


def host_name(argument: str) -> str:
    if not re.fullmatch(r"[a-zA-Z0-9.-]{1,253}", argument):
        raise argparse.ArgumentTypeError("only a name, such as siem.example.com, without a port")
    return argument


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "check-rules":
        return check_rules(args.rules)
    if args.command == "test-rules":
        return test_rules(args.rules)
    try:
        if args.command == "collect":
            return collect(args.config, args.db, args.max_mb * MEGABYTE)
        if args.command == "serve":
            return serve(args)
        if args.command == "dashboard":
            return show_dashboard(args)
        # Only these may create a database. For the others, a wrong name is an error.
        is_new = args.command in ("key", "user") and args.action == "add"
        create = args.command == "add" or is_new
        with closing(open_database(args.db, create=create)) as db:
            if args.command == "add":
                return add_files(db, args.files, args.format, args.max_mb * MEGABYTE)
            if args.command == "key":
                if args.action == "add":
                    return add_key(db, args.name)
                if args.action == "revoke":
                    return delete_key(db, args.name)
                return show_keys(db)
            if args.command == "user":
                return work_with_users(db, args)
            if args.command == "audit":
                return show_audit(db, args.limit)
            if args.command == "health":
                return show_health(db)
            if args.command == "search":
                query = Query(args.words, args.where, args.since, args.until, args.limit)
                return print_events(db, query)
            if args.command == "detect":
                return print_matches(db, args.rules, args.arrived_since or "")
            if args.command == "alert":
                return work_with_alerts(db, args)
            return delete_old(db, args.days)
    except CannotListen as error:
        say(str(error))
        return error.code
    except (sqlite3.Error, WrongFile) as error:
        say(f"cannot use the database {str(args.db)!a}: {error}")
    except OSError as error:
        say(f"cannot use the database {str(args.db)!a}: {error.strerror}")
    return EXIT_FAILED


def add_files(db: sqlite3.Connection, files: Sequence[Path], format: str, max_bytes: int) -> int:
    code = EXIT_OK
    for path in files:
        summary = Summary()
        try:
            with open(path, "rb") as file:
                count = add(db, read_events(file, summary, now, format), max_bytes)
        except OSError as error:
            say(f"cannot read {str(path)!a}: {error.strerror}. Nothing of it is stored")
            return EXIT_FAILED
        say(f"{str(path)!a}: {count:,} events stored")
        for number, reason in summary.problems:
            say(f"{str(path)!a}: line {number}: {reason}")
        if summary.bad:
            say(f"{str(path)!a}: lines that are NOT stored: {summary.bad:,}")
            code = EXIT_NOT_OK
    return code


def collect(config: Path, database: Path, max_bytes: int) -> int:
    try:
        sources = load_sources(config)
    except SettingsError as error:
        say(str(error))
        return EXIT_USAGE
    inputs: list[tuple[Source, socket.socket | None]] = []
    # Two collectors would store every line of a file twice. Not a lock on the database itself,
    # because SQLite has its own locks there. Linux removes the lock when the program ends.
    lock = os.open(f"{database}-collector", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            say(f"another collector already writes to {str(database)!a}")
            return EXIT_FAILED
        for source in sources:
            try:
                inputs.append((source, None if source.kind == "file" else open_socket(source)))
            except OSError as error:
                say(f"[{source.name}] cannot listen on {source.describe()}: {error.strerror}")
                return EXIT_FAILED
        with closing(open_database(database, create=True)) as db:
            asyncio.run(collect_until_signal(Collector(inputs, db, max_bytes, now, say), inputs))
    finally:
        for _, sock in inputs:
            if sock is not None:
                sock.close()
        os.close(lock)
    say("stopped")
    return EXIT_OK


async def collect_until_signal(
    collector: Collector, inputs: Sequence[tuple[Source, socket.socket | None]]
) -> None:
    stop = asyncio.Event()
    # Ctrl+C is SIGINT. kill, systemd and docker use SIGTERM.
    for number in (signal.SIGINT, signal.SIGTERM):
        asyncio.get_running_loop().add_signal_handler(number, stop.set)
    # Only now, because somebody who reads this may stop the program right away.
    for source, sock in inputs:
        # Port 0 is "any free port", so ask which one it is.
        port = f" (port {sock.getsockname()[1]})" if sock is not None and not source.port else ""
        say(f"[{source.name}] reading {source.format} from {source.describe()!a}{port}")
    await collector.run(stop)


class CannotListen(Exception):
    """The server cannot start. The text says why."""

    def __init__(self, code: int, why: str) -> None:
        super().__init__(why)
        self.code = code


def listen(args: argparse.Namespace, secret: str) -> tuple[socket.socket, ssl.SSLContext | None]:
    """Open the port for a server. "secret" is what nobody on the way may read."""
    # Here, because uvicorn needs a moment to load, and "search" does not need it at all.
    from minisiem import server

    host, port = args.listen
    if bool(args.tls_cert) != bool(args.tls_key):
        raise CannotListen(EXIT_USAGE, "--tls-cert and --tls-key are only possible together")
    if not args.tls_cert and not ip_address(host).is_loopback:
        raise CannotListen(
            EXIT_USAGE,
            f"other computers can reach {host}, and everybody on the way could read {secret} and "
            "the events. Use --tls-cert and --tls-key",
        )
    try:
        tls = server.load_certificate(args.tls_cert, args.tls_key) if args.tls_cert else None
    except OSError as error:
        why = f"cannot use the certificate: {error.strerror or error}"
        raise CannotListen(EXIT_USAGE, why) from error
    try:
        return server.listen(host, port), tls
    except OSError as error:
        why = f"cannot listen on {host}, port {port}: {error.strerror}"
        raise CannotListen(EXIT_FAILED, why) from error


def serve(args: argparse.Namespace) -> int:
    from minisiem import api, server

    sock, tls = listen(args, "the keys")
    with (
        sock,
        closing(open_database(args.db, create=True)) as writer,
        closing(open_database(args.db)) as reader,
    ):
        writer.execute(keys.TABLE)
        complaints = api.Complaints(say)
        ingest = api.Ingest(reader, writer, args.max_mb * MEGABYTE, args.per_minute, now)
        web = server.make_server(api.create_app(ingest, complaints), complaints, tls)
        # Before the first message, because somebody who reads it may stop the program right away.
        server.stop_on_signals(web)
        say(f"taking events at {url_of(sock, args.listen[0], tls)}/v1/events")
        if not keys.list_keys(reader):
            say("there is no key, so nobody can send anything. Create one with 'minisiem key add'")
        web.run(sockets=[sock])
    say("stopped")
    return EXIT_OK


def show_dashboard(args: argparse.Namespace) -> int:
    from minisiem import api, dashboard, server, users

    host = args.listen[0]
    if ip_address(host).is_unspecified and not args.name:
        say(f"{host} means all addresses of this computer. Which name do people use? Say --name")
        return EXIT_USAGE
    sock, tls = listen(args, "the passwords")
    with sock:
        names = dashboard.names_for(host, sock.getsockname()[1], args.name, https=bool(tls))
        complaints = api.Complaints(say)
        app = dashboard.Dashboard(args.db, names, bool(tls), complaints, now)
        web = server.make_server(app, complaints, tls)
        server.stop_on_signals(web)
        say(f"open {url_of(sock, args.name or host, tls)}/ in a browser")
        with closing(open_database(args.db)) as db:
            if not users.list_users(db):
                say("there is no user, so nobody can log in. Create one with 'minisiem user add'")
        web.run(sockets=[sock])
    say("stopped")
    return EXIT_OK


def url_of(sock: socket.socket, host: str, tls: ssl.SSLContext | None) -> str:
    # Port 0 is "any free port", so ask which one it is.
    name = f"[{host}]" if ":" in host else host
    return f"http{'s' if tls else ''}://{name}:{sock.getsockname()[1]}"


def add_key(db: sqlite3.Connection, name: str) -> int:
    try:
        with writing(db, max_bytes=None):
            key = keys.create_key(db, name, now())
            audit.write(db, audit.terminal(), "key added", name, now())
    except keys.NameTaken:
        say(f"there is already a key {name!r}. Revoke it first, or take another name")
        return EXIT_USAGE
    print(key)
    say(f"this is the key of {name!r}. Nobody can see it a second time, so store it now")
    return EXIT_OK


def delete_key(db: sqlite3.Connection, name: str) -> int:
    with writing(db, max_bytes=None):
        revoked = keys.revoke_key(db, name)
        if revoked:
            audit.write(db, audit.terminal(), "key revoked", name, now())
    if not revoked:
        # Not "fine". Somebody who mistypes the name of a stolen key must know that it still works.
        say(f"there is no key {name!r}, so nothing has changed")
        return EXIT_USAGE
    say(f"the key {name!r} does not work any more. Its events stay")
    return EXIT_OK


def work_with_users(db: sqlite3.Connection, args: argparse.Namespace) -> int:
    from minisiem import users

    if args.action == "list":
        print(USER_TABLE.format(*USER_TITLES).rstrip())
        for user in users.list_users(db):
            last, created = short_time(user.last_login) or "never", short_time(user.created)
            print(USER_TABLE.format(user.name, user.role, last, created).rstrip())
        return EXIT_OK
    name, actor = args.name, audit.terminal()
    try:
        if args.action in ("add", "reset"):
            if args.action == "add":
                password = users.create_user(db, name, args.role, now(), actor)
            else:
                password = users.reset_password(db, name, now(), actor)
            print(password)
            say(f"this is the password of {name!r}. Nobody can see it a second time")
            say(f"{name!r} should change it after the first login, so that only he knows it")
        elif args.action == "role":
            users.set_role(db, name, args.role, now(), actor)
            say(f"{name!r} is now {args.role}")
        else:
            users.remove_user(db, name, now(), actor)
            say(f"{name!r} cannot log in any more. The audit log still has his name")
    except users.UserError as error:
        say(str(error))
        return EXIT_USAGE
    return EXIT_OK


def show_audit(db: sqlite3.Connection, limit: int) -> int:
    entries = audit.read(db, before=2**63 - 1, limit=limit)
    print_lines(asdict(entry) for entry in entries)
    if not entries:
        say("the audit log is empty")
    return EXIT_OK


def show_keys(db: sqlite3.Connection) -> int:
    print(KEY_TABLE.format(*KEY_TITLES).rstrip())
    for key in keys.list_keys(db):
        last = short_time(key.last_event) or "never"
        print(KEY_TABLE.format(key.name, f"{key.stored:,}", last, short_time(key.created)).rstrip())
    return EXIT_OK


def short_time(text: str) -> str:
    return text[:19].replace("T", " ")


def show_health(db: sqlite3.Connection) -> int:
    found = load_health(db)
    if not found:
        say("no source has ever been collected into this database")
        return EXIT_NOT_OK
    code = EXIT_OK
    lines = [HEALTH_TABLE.format(*HEALTH_TITLES)]
    for name, health in found.items():
        verdict = judge(health, now())
        if verdict.state != "ok":
            code = EXIT_NOT_OK
        # Linux counts lost datagrams. For a file and for TCP, there is no such number.
        lost = f"{health.lost:,}" if health.reads.startswith("udp") else "-"
        lines.append(
            HEALTH_TABLE.format(
                name,
                verdict.state,
                f"{health.stored:,}",
                f"{health.refused:,}",
                lost,
                short_time(health.last_event) or "never",
                verdict.why,
            ).rstrip()
        )
    print("\n".join(lines))
    return code


def print_events(db: sqlite3.Connection, query: Query) -> int:
    try:
        result = search(db, query)
    except SchemaError as error:
        say(str(error))
        return EXIT_USAGE
    print_lines(result.events)
    if not result.events:
        say("no such event")
    if result.more:
        say(f"there are more. These are the newest {query.limit:,}. Use --limit or --until")
    return EXIT_OK


def print_lines(objects: Iterable[object]) -> None:
    """Print one line of JSON for each object."""
    try:
        for each in objects:
            print(json.dumps(each))
        sys.stdout.flush()
    except BrokenPipeError:
        # "minisiem search | head" has seen enough. Without this, Python tries to write the rest
        # when it ends, and complains.
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


def check_rules(paths: Sequence[Path]) -> int:
    loaded = load_rules(paths)
    with_alerts = loaded.with_alerts()
    print(RULE_TABLE.format(*RULE_TITLES))
    for rule in (*loaded.rules, *loaded.correlations):
        alert = "yes" if rule.id in with_alerts else "no"
        print(RULE_TABLE.format(rule.level, " ".join(rule.techniques), alert, rule.title))
    return report_problems(loaded)


def test_rules(paths: Sequence[Path]) -> int:
    loaded = load_rules(paths)
    results = [try_rule(rule, loaded.files[rule.id], now()) for rule in loaded.rules]
    results += [try_correlation(each, loaded, now()) for each in loaded.correlations]
    print(TEST_TABLE.format(*TEST_TITLES))
    for result in results:
        word = "FAILED" if result.problems else "ok"
        counts = result.count(match=True), result.count(match=False)
        print(TEST_TABLE.format(word, *counts, result.rule.title))
    code = report_problems(loaded)
    for result in results:
        for problem in result.problems:
            say(f"{str(result.path)!a}: {problem}")
    # The files of rules that cannot be used are not lost. These rules are already a problem.
    rule_files = [*loaded.files.values(), *(path for path, _ in loaded.problems)]
    lost = find_lost_files(paths, used={file_for(path) for path in rule_files})
    for path in lost:
        say(f"{str(path)!a}: there is no rule for these events")
    failed = sum(bool(result.problems) for result in results)
    if failed:
        say(f"rules that do NOT pass their tests: {failed:,}")
    say(f"rules that pass their tests: {len(results) - failed:,}")
    return EXIT_NOT_OK if failed or lost else code


def report_problems(loaded: Loaded) -> int:
    for path, reason in loaded.problems:
        say(f"{str(path)!a}: {reason}")
    if loaded.problems:
        say(f"rules that are NOT used: {len(loaded.problems):,}")
    say(f"rules that can be used: {len(loaded.rules) + len(loaded.correlations):,}")
    return EXIT_NOT_OK if loaded.problems else EXIT_OK


def print_matches(db: sqlite3.Connection, paths: Sequence[Path], since: str) -> int:
    loaded = load_rules(paths)
    # One bad rule must not switch off all others. But the exit code says that something is wrong.
    code = report_problems(loaded)
    if loaded.correlations:
        count = len(loaded.correlations)
        say(f"correlations that are not used here, but only in 'alert update': {count:,}")
    if loaded.rules:
        found = Found()
        print_lines(find_matches(db, loaded.rules, since, found))
        say(f"events checked: {found.events:,}, matches: {found.matches:,}")
    return code


@dataclass
class Found:
    events: int = 0
    matches: int = 0


def find_matches(
    db: sqlite3.Connection, rules: Sequence[Rule], since: str, found: Found
) -> Iterator[dict[str, object]]:
    for number, event in stored_events(db, since):
        found.events += 1
        for rule in detect(rules, event):
            found.matches += 1
            about = {
                "id": rule.id,
                "title": rule.title,
                "level": rule.level,
                "techniques": rule.techniques,
            }
            yield {"rule": about, "event_id": number, "event": event}


def work_with_alerts(db: sqlite3.Connection, args: argparse.Namespace) -> int:
    if args.action == "update":
        return update_alerts(db, args.rules)
    updated = alerts.last_update(db)
    if updated is None:
        # Not "there are no alerts". Nobody has ever looked.
        say("'alert update' was never used with this database")
        return EXIT_NOT_OK
    if args.action == "list":
        say(f"last 'alert update': {short_time(updated[0])} (UTC). Newer events: {updated[1]:,}")
        return show_alerts(db, args.all, args.limit)
    alerts.prepare(db)
    try:
        if args.action == "show":
            return show_alert(db, args.number)
        actor = audit.terminal()
        alert = alerts.change_state(db, args.number, args.state, args.why, now(), actor)
    except alerts.AlertError as error:
        say(str(error))
        return EXIT_USAGE
    # With the number of events, because there can be more than a minute ago.
    say(f"alert {alert.id} with {alert.events:,} events is {alert.state}: {describe(alert)}")
    return EXIT_OK


def update_alerts(db: sqlite3.Connection, paths: Sequence[Path]) -> int:
    loaded = load_rules(paths)
    code = report_problems(loaded)
    if not loaded.rules:
        return code
    changes = alerts.update(db, loaded, now())
    say(f"events checked: {changes.events:,}, alerts with new events: {len(changes.alerts):,}")
    say(f"alerts that are new or open again: {len(changes.opened):,}")
    # Only now, when everything is stored. A reader that stops early must not stop the rules.
    print_lines(asdict(alerts.find_alert(db, number)) for number in changes.opened)
    return code


def show_alerts(db: sqlite3.Connection, closed: bool, limit: int) -> int:
    states = alerts.STATES if closed else alerts.STATES[:2]
    print(ALERT_TABLE.format(*ALERT_TITLES))
    for alert in alerts.list_alerts(db, states, limit):
        last = short_time(alert.last_seen)
        about = (alert.id, alert.state, alert.level, f"{alert.events:,}", last)
        print(ALERT_TABLE.format(*about, describe(alert)))
    count = alerts.count_alerts(db)
    hidden = sum(count.get(state, 0) for state in states) - limit
    if hidden > 0:
        say(f"alerts that are not shown: {hidden:,}. Use --limit")
    return EXIT_NOT_OK if count.get("open") else EXIT_OK


def describe(alert: alerts.Alert) -> str:
    # json.dumps escapes everything that could change the terminal, and nobody can write a user
    # name that looks like a second field.
    subject = json.dumps(alert.subject)
    if len(subject) > LONGEST_SUBJECT:
        subject = subject[:LONGEST_SUBJECT] + "..."
    return f"{alert.title} {subject}"


def show_alert(db: sqlite3.Connection, number: int) -> int:
    alert = alerts.find_alert(db, number)
    say(f"alert {alert.id}, {alert.level}: {describe(alert)}")
    for time_, state, why, who in alerts.read_history(db, number):
        say(f"{short_time(time_)} {state}{f' by {who}' if who else ''}: {why!a}")
    first, last = short_time(alert.first_seen), short_time(alert.last_seen)
    say(f"events: {alert.events:,}, from {first} to {last}")
    deleted = alert.events - alerts.count_events(db, number)
    if deleted:
        say(f"events that 'prune' has deleted: {deleted:,}")
    print_lines(
        {"event_id": event_id, "event": event} for event_id, event in alerts.events_of(db, number)
    )
    return EXIT_OK


def delete_old(db: sqlite3.Connection, days: int) -> int:
    before = now() - timedelta(days=days)
    closed, left = alerts.prune_alerts(db, before)
    if closed:
        say(f"{closed:,} closed alerts deleted")
    if left:
        say(f"{left:,} alerts of this age are not closed, so they stay, with their names")
    with writing(db, max_bytes=None):
        entries = audit.prune(db, before)
        audit.write(db, audit.terminal(), "prune", f"everything before {before:%Y-%m-%d}", now())
    if entries:
        say(f"{entries:,} entries of the audit log deleted")
    # The last step, because it also empties the -wal file.
    pruned = prune(db, before)
    say(f"{pruned.events:,} events deleted")
    if not pruned.gone:
        say("another program is reading, so a copy is still in the -wal file. Try it again later")
        return EXIT_FAILED
    return EXIT_OK


def now() -> datetime:
    return datetime.now(UTC)


def say(message: str) -> None:
    # If standard error is closed (2>&-), it is None, and print() would use standard output.
    if sys.stderr is not None:
        print(f"minisiem: {message}", file=sys.stderr)
