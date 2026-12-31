from datetime import timedelta
from ipaddress import ip_network
from pathlib import Path
from zoneinfo import ZoneInfo

import pytest

from minisiem.sources import THIS_COMPUTER, SettingsError, load_sources


@pytest.fixture
def load(tmp_path):
    def load(text):
        path = tmp_path / "sources.toml"
        path.write_text(text)
        return load_sources(path)

    return load


def test_a_file(load):
    [source] = load('[web01-auth]\nfile = "/var/log/auth.log"\nformat = "syslog"\n')
    assert (source.name, source.kind, source.format) == ("web01-auth", "file", "syslog")
    assert source.path == Path("/var/log/auth.log")
    assert source.zone is None
    assert source.silent_after == timedelta(days=1)
    assert source.describe() == "file /var/log/auth.log"


def test_all_settings(load):
    text = """
    [office]
    udp = "[2001:db8::1]:514"
    format = "syslog"
    allow = ["192.0.2.10", "2001:db8::/48"]
    zone = "Asia/Karachi"
    silent_minutes = 5
    """
    [source] = load(text)
    assert (source.host, source.port) == ("2001:db8::1", 514)
    assert source.describe() == "udp [2001:db8::1]:514"
    assert source.zone == ZoneInfo("Asia/Karachi")
    assert source.silent_after == timedelta(minutes=5)
    assert source.allow == (ip_network("192.0.2.10"), ip_network("2001:db8::/48"))
    assert source.allows("192.0.2.10") and source.allows("2001:db8::5")
    assert not source.allows("192.0.2.11") and not source.allows("127.0.0.1")


@pytest.mark.parametrize("kind", ["udp", "tcp"])
def test_only_a_port_is_only_for_this_computer(load, kind):
    [source] = load(f'[a]\n{kind} = 5514\nformat = "json"')
    assert source.describe() == f"{kind} 127.0.0.1:5514"
    assert source.allow == THIS_COMPUTER
    assert source.allows("127.0.0.1") and not source.allows("192.0.2.1")


@pytest.mark.parametrize("minutes", [1, 525_600])
@pytest.mark.parametrize("port", [0, 1, 65_535])
def test_the_smallest_and_the_largest_number(load, port, minutes):
    [source] = load(f'[a]\nudp = {port}\nformat = "json"\nsilent_minutes = {minutes}')
    assert (source.port, source.silent_after) == (port, timedelta(minutes=minutes))


@pytest.mark.parametrize("address", ["0.0.0.0:5514", "192.0.2.1:5514", "[::]:5514"])
def test_other_computers_only_with_a_list(load, address):
    with pytest.raises(SettingsError, match="Write down who may send"):
        load(f'[a]\nudp = "{address}"\nformat = "syslog"')
    [source] = load(f'[a]\nudp = "{address}"\nformat = "syslog"\nallow = ["192.0.2.7"]')
    assert not source.allows("192.0.2.8")


def test_the_log_of_the_honeypot(load):
    [source] = load('[a]\nfile = "/log/events.jsonl"\nformat = "honeytrap"')
    assert source.format == "honeytrap"


@pytest.mark.parametrize("name", ["netsentry", "Honeytrap", "", 1])
def test_a_format_that_does_not_exist(load, name):
    # netsentry writes one report for a capture. This is for "add", and not for "collect".
    with pytest.raises(SettingsError, match="one of: syslog, json, honeytrap"):
        load(f'[a]\nfile = "/a"\nformat = {name!r}')


def test_more_than_one(load):
    text = """
    [a]
    udp = 5514
    format = "syslog"
    [b]
    tcp = 5514
    format = "syslog"
    [c]
    tcp = 0
    format = "json"
    [d]
    tcp = 0
    format = "json"
    """
    assert [source.name for source in load(text)] == ["a", "b", "c", "d"]


@pytest.mark.parametrize(
    ("text", "why"),
    [
        ("", "has no source"),
        ("not toml", "not valid TOML"),
        ("a = 5", r"\[a\] must be a table"),
        ("[a]", "exactly one of: file, tcp, udp"),
        ('[a]\nformat = "json"', "exactly one of"),
        ('[a]\nudp = 1\ntcp = 1\nformat = "json"', "exactly one of"),
        ("[a]\nudp = 1", "needs a format"),
        ('[a]\nudp = 1\nformat = "xml"', "needs a format"),
        ('[a]\nudp = 1\nformat = ["json"]', "needs a format"),
        ('[a]\nudp = 1\nformat = "json"\nfromat = "json"', "unknown setting 'fromat'"),
        ('["\\u001b[2J"]\nudp = 1\nformat = "json"', "small letters"),
        ('[A]\nudp = 1\nformat = "json"', "small letters"),
        ('[a]\nudp = 65536\nformat = "json"', "udp must be a port"),
        ('[a]\nudp = -1\nformat = "json"', "udp must be a port"),
        ('[a]\ntcp = true\nformat = "json"', "tcp must be a port"),
        ('[a]\nudp = "5514"\nformat = "json"', "udp must be a port"),
        ('[a]\nudp = "localhost:5514"\nformat = "json"', "udp must be a port"),
        ('[a]\nudp = "127.0.0.1"\nformat = "json"', "udp must be a port"),
        ('[a]\nudp = "127.0.0.1:"\nformat = "json"', "udp must be a port"),
        ('[a]\nudp = "127.0.0.1: 5"\nformat = "json"', "udp must be a port"),
        ('[a]\nudp = [1]\nformat = "json"', "udp must be a port"),
        ('[a]\nudp = "[::1:5514"\nformat = "json"', "udp must be a port"),
        ('[a]\nudp = "::1]:5514"\nformat = "json"', "udp must be a port"),
        ('[a]\nfile = ""\nformat = "json"', "file must be a path"),
        ('[a]\nfile = 5\nformat = "json"', "file must be a path"),
        ('[a]\nfile = "a\\u0000b"\nformat = "json"', "file must be a path"),
        ('[a]\nfile = "x"\nformat = "json"\nallow = ["192.0.2.1"]', "only for tcp and udp"),
        ('[a]\nudp = 1\nformat = "json"\nallow = []', "allow must be a list"),
        ('[a]\nudp = 1\nformat = "json"\nallow = "192.0.2.1"', "allow must be a list"),
        ('[a]\nudp = 1\nformat = "json"\nallow = [7]', "7 is no address"),
        ('[a]\nudp = 1\nformat = "json"\nallow = ["192.0.2.1/24"]', "is no address"),
        ('[a]\nudp = 1\nformat = "json"\nallow = ["::ffff:192.0.2.1"]', "as an IPv4 address"),
        ('[a]\nudp = 1\nformat = "json"\nzone = "UTC"', "zone is only for syslog"),
        ('[a]\nudp = 1\nformat = "syslog"\nzone = "Karachi"', "unknown zone 'Karachi'"),
        ('[a]\nudp = 1\nformat = "syslog"\nzone = "../../etc/passwd"', "unknown zone"),
        ('[a]\nudp = 1\nformat = "syslog"\nzone = 5', "unknown zone"),
        ('[a]\nudp = 1\nformat = "json"\nsilent_minutes = 0', "silent_minutes"),
        ('[a]\nudp = 1\nformat = "json"\nsilent_minutes = true', "silent_minutes"),
        ('[a]\nudp = 1\nformat = "json"\nsilent_minutes = 525601', "silent_minutes"),
        (
            '[a]\nfile = "x"\nformat = "json"\n[b]\nfile = "x"\nformat = "json"',
            r"\[b\] and \[a\] both read 'file x'",
        ),
    ],
)
def test_wrong_settings(load, text, why):
    with pytest.raises(SettingsError, match=why) as error:
        load(text)
    assert "\x1b" not in str(error.value)


def test_a_file_that_cannot_be_read(tmp_path):
    with pytest.raises(SettingsError, match="No such file"):
        load_sources(tmp_path / "missing")
    (tmp_path / "latin1").write_bytes(b"[caf\xe9]")
    with pytest.raises(SettingsError, match="not valid TOML"):
        load_sources(tmp_path / "latin1")
