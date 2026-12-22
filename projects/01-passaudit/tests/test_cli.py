import io
import json

import pytest

from passaudit import breach, cli
from passaudit.breach import BreachResult, BreachStatus

STRONG = "kT9#vLq2Zx!8mWrD"
WEAK = "Password1!"


@pytest.fixture
def run(monkeypatch, capsys):
    def _run(*args, stdin="", status=BreachStatus.NOT_FOUND, count=0):
        monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
        monkeypatch.setattr(breach, "check", lambda _: BreachResult(status, count, "URLError"))
        code = cli.main(["--stdin", *args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def test_strong_password_passes(run):
    code, out, _ = run(stdin=STRONG)
    assert code == cli.EXIT_PASS
    assert "PASS" in out


def test_one_weak_password_fails_the_batch(run):
    code, out, _ = run("--json", stdin=f"{STRONG}\n{WEAK}\n")
    assert code == cli.EXIT_FAIL
    assert [row["verdict"] for row in json.loads(out)] == ["PASS", "FAIL"]


def test_breached_password_fails_even_when_strong(run):
    code, out, _ = run(stdin=STRONG, status=BreachStatus.FOUND, count=1234)
    assert code == cli.EXIT_FAIL
    assert "1,234 times" in out


def test_failed_breach_lookup_is_not_a_pass(run):
    code, out, _ = run(stdin=STRONG, status=BreachStatus.UNKNOWN)
    assert code == cli.EXIT_INCOMPLETE
    assert "could not check" in out


def test_offline_never_calls_the_network(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(STRONG))
    monkeypatch.setattr(breach, "check", lambda _: pytest.fail("network used"))
    assert cli.main(["--stdin", "--offline"]) == cli.EXIT_PASS


@pytest.mark.parametrize("flags", [[], ["--json"]])
def test_output_never_contains_the_password(run, flags):
    _, out, err = run(*flags, stdin=f"{STRONG}\n{WEAK}\n")
    for secret in (STRONG, WEAK):
        assert secret not in out + err


def test_spaces_in_a_password_are_kept(run):
    _, out, _ = run("--json", stdin="  two spaces  \n")
    assert json.loads(out)[0]["length"] == 14


def test_no_input_is_a_usage_error(run):
    code, _, err = run(stdin="\n")
    assert code == cli.EXIT_USAGE
    assert "no password" in err


def test_missing_wordlist_is_a_usage_error(run):
    code, _, err = run("--wordlist", "/does/not/exist", stdin=STRONG)
    assert code == cli.EXIT_USAGE
    assert "wordlist" in err


def test_password_as_an_argument_is_refused_and_not_echoed(run):
    code, out, err = run(STRONG, stdin=STRONG)
    assert code == cli.EXIT_USAGE
    assert STRONG not in out + err


@pytest.mark.parametrize(
    ("seconds", "text"),
    [(0.2, "under a second"), (1, "1 second"), (7200, "2 hours"), (1e30, "over a million years")],
)
def test_humanize(seconds, text):
    assert cli.humanize(seconds) == text
