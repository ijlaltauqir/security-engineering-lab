"""The output for GitHub and for editors."""

import json
from urllib.parse import unquote

import pytest
from fakes import CASE_IDS, CASES, generic_value, seeded

from secretsniff import __version__, cli
from secretsniff.report import EXIT_FOUND, EXIT_INCOMPLETE, EXIT_OK
from secretsniff.rules import builtin_rules
from secretsniff.tree import Listing

VALUE = generic_value(seeded(1))
LEAK = f'debug = false\npassword = "{VALUE}"\n'


@pytest.fixture
def sarif(monkeypatch, capsys, tmp_path):
    """Run a command on tmp_path. Returns the exit code and the run object of the SARIF file."""
    monkeypatch.chdir(tmp_path)

    def _sarif(command="scan", *options, folder="."):
        code = cli.main([command, folder, "--format", "sarif", *options])
        document = json.loads(capsys.readouterr().out)
        assert document["version"] == "2.1.0"
        assert document["$schema"].endswith("/sarif-schema-2.1.0.json")
        (run,) = document["runs"]
        (invocation,) = run["invocations"]
        assert invocation["exitCode"] == code
        assert invocation["executionSuccessful"] == (code != EXIT_INCOMPLETE)
        return code, run

    return _sarif


def location(result):
    ((only,),) = [result["locations"]]
    physical = only["physicalLocation"]
    return physical["artifactLocation"]["uri"], physical["region"]


def test_a_secret(sarif, write):
    write("src/a.py", LEAK)
    code, run = sarif()
    assert code == EXIT_FOUND
    (result,) = run["results"]
    assert result == {
        "ruleId": "generic-secret",
        "level": "error",
        "message": {"text": "Password, token or key with a random value."},
        "locations": [
            {
                "physicalLocation": {
                    # Not ./src/a.py, because GitHub compares it with the names in the repository.
                    "artifactLocation": {"uri": "src/a.py"},
                    "region": {"startLine": 2, "startColumn": 13},
                }
            }
        ],
    }


def test_the_file_says_who_made_it(sarif, write):
    write("a")
    _, run = sarif()
    driver = run["tool"]["driver"]
    assert (driver["name"], driver["version"]) == ("secretsniff", __version__)
    # An emoji is one character here, but two in UTF-16.
    assert run["columnKind"] == "unicodeCodePoints"


def test_the_column_behind_an_emoji(sarif, write):
    write("a", f"\N{GRINNING FACE} token = '{VALUE}'")
    _, run = sarif()
    assert location(run["results"][0])[1]["startColumn"] == 12


def test_a_clean_folder_has_an_empty_list(sarif, write):
    write("a")
    code, run = sarif()
    assert (code, run["results"]) == (EXIT_OK, [])


def test_every_rule_is_described(sarif, write):
    # GitHub requires these three texts.
    write("a")
    _, run = sarif()
    rules = run["tool"]["driver"]["rules"]
    assert [rule["id"] for rule in rules] == [rule.id for rule in builtin_rules()]
    for rule in rules:
        for name in ("shortDescription", "fullDescription", "help"):
            assert rule[name]["text"]


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_no_part_of_the_secret_is_printed(sarif, write, rule_id, number, fake):
    before, secret, after = fake(seeded(number))
    write("a", before + secret + after)
    _, run = sarif()
    (result,) = run["results"]
    assert result["ruleId"] == rule_id
    # No text of the file, and no end of the secret, because that says how long it is.
    assert set(location(result)[1]) == {"startLine", "startColumn"}
    random_part = secret[-12:]
    text = json.dumps(run)
    assert not any(random_part[start : start + 4] in text for start in range(9))


@pytest.mark.parametrize(
    "name",
    [
        "with space/ä #1?.py",
        "a:b",  # without escaping, "a" would be a protocol
        "javascript:alert(1)",
        "%41",
        "line\nbreak\x1b[2J",
        "[click](http:/example.com)",
    ],
)
def test_strange_file_names(sarif, write, name):
    write(name, LEAK)
    _, run = sarif()
    (result,) = run["results"]
    uri, _ = location(result)
    assert unquote(uri) == name
    assert uri.isascii()
    assert not set(uri) & set(" :\n\x1b[]()#?")


def test_a_name_that_is_not_utf8(sarif, tmp_path):
    with open(bytes(tmp_path) + b"/\xff.env", "w") as file:
        file.write(LEAK)
    _, run = sarif()
    assert location(run["results"][0])[0] == "%FF.env"


def test_an_absolute_path_is_a_file_address(sarif, write, tmp_path):
    write("a", LEAK)
    _, run = sarif(folder=str(tmp_path))
    assert location(run["results"][0])[0] == f"file://{tmp_path}/a"


def test_a_secret_in_a_file_name(sarif, write):
    write(f"token={VALUE} rest", LEAK)
    _, run = sarif()
    in_name, in_content = run["results"]
    assert in_name["message"]["text"].endswith(" It is in the name of this file.")
    assert location(in_name) == ("token%3D%5Bredacted%5D", {"startLine": 1})
    assert location(in_content)[0] == "token%3D%5Bredacted%5D"
    assert VALUE[:4] not in json.dumps(run)


def test_history_names_the_commit(sarif, write, commit):
    write("a", LEAK)
    first = commit()
    second = commit(f"x\n\ntoken = '{generic_value(seeded(2))}'")
    code, run = sarif("history")
    assert code == EXIT_FOUND
    in_file, in_message = run["results"]
    assert in_file["message"]["text"].endswith(f" Commit {first[:12]} added it.")
    assert location(in_file) == ("a", {"startLine": 2, "startColumn": 13})
    assert in_message["message"]["text"].endswith(" It is in the message of this commit.")
    assert location(in_message) == (second[:12], {"startLine": 3, "startColumn": 10})


def test_a_scan_with_a_problem_says_so(sarif, write):
    # Who opens this file next week does not see the exit code.
    write("a", LEAK)
    write("large\n(1)", b"a" * 1_000_001)
    code, run = sarif("scan", "--max-size", "1")
    assert code == EXIT_INCOMPLETE
    assert len(run["results"]) == 1
    problem, summary = run["invocations"][0]["toolExecutionNotifications"]
    assert (problem["level"], summary["level"]) == ("error", "note")
    assert problem["message"]["text"].startswith("Not scanned: more than 1,000,000 bytes")
    uri = problem["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri == "large%0A%281%29"
    assert summary["message"]["text"].endswith("rules 10, secrets 1")


def test_a_name_cannot_put_a_link_or_a_secret_in_a_message(sarif, monkeypatch):
    message = f"git: could not open '[click](http://example.com) token={VALUE}'"
    listing = Listing(problems=[(f"token={VALUE}", message)])
    monkeypatch.setattr(cli, "list_files", lambda *args, **options: listing)
    _, run = sarif()
    problem = run["invocations"][0]["toolExecutionNotifications"][0]
    assert "](" not in problem["message"]["text"]
    assert "[click] (http://example.com)" in problem["message"]["text"]
    assert VALUE[:4] not in json.dumps(run)


def test_exceptions_are_counted_but_not_listed(sarif, write):
    write("a", f"x_token = '{VALUE}'  # secretsniff:allow generic-secret")
    write("b", LEAK)
    sarif("scan", "--write-baseline", "known.json")
    code, run = sarif("scan", "--baseline", "known.json")
    # SARIF can mark an exception. But a program that ignores the mark would show a new secret.
    assert (code, run["results"]) == (EXIT_OK, [])
    (summary,) = run["invocations"][0]["toolExecutionNotifications"]
    assert summary["message"]["text"].endswith("secrets 0, allowed 1, known 1")
