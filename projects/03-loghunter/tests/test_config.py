from datetime import timedelta
from ipaddress import ip_network
from pathlib import Path

import pytest

from loghunter.config import Config, ConfigError, load_config
from loghunter.detect import Limits

EXAMPLE = Path(__file__).parents[1] / "loghunter.example.toml"


@pytest.fixture
def load(tmp_path):
    def _load(content):
        path = tmp_path / "loghunter.toml"
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        return load_config(str(path))

    return _load


def test_all_settings(load):
    config = load("""
        [limits]
        window_minutes = 20
        failures = 3
        accounts = 4
        quiet_minutes = 30
        [allowlist]
        sources = ["192.0.2.10", "2001:db8::/48"]
    """)
    assert config == Config(
        Limits(timedelta(minutes=20), failures=3, accounts=4, quiet=timedelta(minutes=30)),
        allowlist=(ip_network("192.0.2.10/32"), ip_network("2001:db8::/48")),
    )


@pytest.mark.parametrize("content", ["", "[limits]", "[allowlist]", "[allowlist]\nsources = []"])
def test_what_is_not_set_keeps_its_default(load, content):
    assert load(content) == Config(Limits(), allowlist=())


def test_the_example_file_shows_the_real_defaults():
    config = load_config(str(EXAMPLE))
    assert config.limits == Limits()
    assert len(config.allowlist) == 2


@pytest.mark.parametrize(
    "content",
    [
        "failures = 3",  # without the line [limits] above it
        "[limits]\nfailurs = 3",
        "[limits]\nFailures = 3",
        "[limit]\nfailures = 3",
        "[allowlist]\nsource = []",
    ],
)
def test_a_misspelled_setting_is_an_error(load, content):
    with pytest.raises(ConfigError, match="unknown setting"):
        load(content)


@pytest.mark.parametrize("name", ["window_minutes", "failures", "accounts", "quiet_minutes"])
@pytest.mark.parametrize("value", ["0", "-5", "5.0", "true", '"5"', "[5]", "inf", "1000001"])
def test_a_limit_must_be_a_sensible_whole_number(load, name, value):
    with pytest.raises(ConfigError, match=f"{name} must be a whole number"):
        load(f"[limits]\n{name} = {value}")


def test_one_wrong_password_is_never_an_attack(load):
    for name in ("failures", "accounts"):
        with pytest.raises(ConfigError, match="from 2 to"):
            load(f"[limits]\n{name} = 1")
        load(f"[limits]\n{name} = 2")


def test_the_largest_values_work(load):
    config = load("[limits]\nwindow_minutes = 1_000_000\nquiet_minutes = 1_000_000")
    assert config.limits.window == config.limits.quiet == timedelta(minutes=1_000_000)


def test_the_quiet_time_must_not_be_shorter_than_the_window(load):
    load("[limits]\nwindow_minutes = 60")
    for limits in ("window_minutes = 61", "quiet_minutes = 9"):
        with pytest.raises(ConfigError, match="quiet_minutes must not be less"):
            load(f"[limits]\n{limits}")


@pytest.mark.parametrize(
    ("source", "reason"),
    [
        ('"192.0.2.300"', "not valid"),
        ('"office"', "not valid"),
        ('""', "not valid"),
        ('"192.0.2.10/24"', "host bits set"),  # one address or 256?
        ('"0.0.0.0/0"', "whole internet"),
        ('"::/0"', "whole internet"),
        ('"::ffff:192.0.2.10"', "as an IPv4 address"),
        ('"::ffff:192.0.2.0/120"', "as an IPv4 address"),
        ('"fe80::1%eth0"', "without the network card"),
        ("7", "must be text"),  # Python would read it as 0.0.0.7
        ("true", "must be text"),
        ('["192.0.2.10"]', "must be text"),
    ],
)
def test_a_wrong_source_is_an_error(load, source, reason):
    with pytest.raises(ConfigError, match=reason):
        load(f'[allowlist]\nsources = ["192.0.2.1", {source}]')


def test_one_text_is_not_a_list_of_sources(load):
    with pytest.raises(ConfigError, match="must be a list"):
        load('[allowlist]\nsources = "192.0.2.10"')


@pytest.mark.parametrize("name", ["limits", "allowlist"])
@pytest.mark.parametrize("value", ["5", '["192.0.2.10"]', '"text"'])
def test_a_table_must_be_a_table(load, name, value):
    with pytest.raises(ConfigError, match=f"{name} must be a table"):
        load(f"{name} = {value}")


@pytest.mark.parametrize(
    "content",
    [
        "[limits",
        "[limits]\nfailures = 3\nfailures = 300",  # which one is meant?
        b"\xff\xfe",
        b"\x00",
        "sources = " + "[" * 100_000,
    ],
)
def test_a_damaged_file_is_an_error(load, content):
    with pytest.raises(ConfigError, match="not valid TOML"):
        load(content)


@pytest.mark.parametrize("name", ["missing.toml", "."])
def test_a_file_that_cannot_be_read(tmp_path, name):
    with pytest.raises(ConfigError, match="cannot read"):
        load_config(str(tmp_path / name))


@pytest.mark.parametrize(
    "content",
    [
        '"\\u001b[2J" = 1',
        '[allowlist]\nsources = ["\\u001b[2J"]',
        '[allowlist]\nsources = ["fe80::1%\\u001b[2J"]',
        '[allowlist]\nsources = ["fe80::1%\\u001b[2J/10"]',
        '[allowlist]\nsources = [["\\u001b[2J"]]',
        "\x1b[2J",
    ],
)
def test_error_messages_hold_no_terminal_codes(load, content):
    with pytest.raises(ConfigError) as error:
        load(content)
    assert "\x1b" not in str(error.value)
