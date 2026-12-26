"""Do the built-in rules find what they should, and nothing else?"""

from pathlib import Path
from time import perf_counter

import pytest
from fakes import (
    ALNUM,
    BASE64,
    CASE_IDS,
    CASES,
    FAKES,
    HEX,
    UPPER,
    generic_value,
    key_line,
    pick,
    seeded,
)

from secretsniff.engine import find_secrets
from secretsniff.rules import builtin_rules

RULES = builtin_rules()
PROJECT = Path(__file__).parents[1]


def found_ids(text):
    return [found.rule.id for found in find_secrets(text, RULES)]


def test_every_rule_has_a_fake_secret():
    assert set(FAKES) == {rule.id for rule in RULES}


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_200_random_secrets_of_each_kind_are_found(rule_id, number, fake):
    rng = seeded(number)
    for _ in range(200):
        before, secret, after = fake(rng)
        (found,) = find_secrets(f"# first line\n{before}{secret}{after}\nlast line\n", RULES)
        assert found.rule.id == rule_id
        # The place is the start of the secret, not of the name in front of it.
        *lines, last_line = before.split("\n")
        assert (found.line, found.column) == (2 + len(lines), len(last_line) + 1)


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_the_match_has_a_keyword_and_the_whole_secret(rule_id, number, fake):
    # A match without a keyword in it is only found if the keyword is there by chance.
    rule = next(rule for rule in RULES if rule.id == rule_id)
    rng = seeded(number)
    for _ in range(200):
        before, secret, after = fake(rng)
        match = rule.regex.search(before + secret + after)
        assert any(keyword in match[0].lower() for keyword in rule.keywords)
        # The general rule stops after 200 characters. That is enough to see the place.
        assert match["secret"] == (secret[:200] if rule_id == "generic-secret" else secret)


@pytest.mark.parametrize(
    ("rule_id", "prefixes"),
    [
        ("github-token", "ghp_ gho_ ghu_ ghs_ ghr_"),
        ("gitlab-token", "glpat- gldt- glrt- glcbt- glptt- glagent- gloas- glsoat-"),
        ("slack-token", "xoxb-1 xoxp-1 xoxa-2 xoxr-1 xoxe-1 xapp-1"),
        ("stripe-live-key", "sk_live_ rk_live_"),
    ],
)
def test_every_prefix(rule_id, prefixes):
    rng = seeded(1)
    for prefix in prefixes.split():
        assert found_ids(f"x {prefix}{pick(rng, ALNUM, 40)}") == [rule_id], prefix


@pytest.mark.parametrize(
    "name",
    [
        *("password", "PASSWORD", "passwd", "MYSQL_PWD", "db-passwords", "userPassword"),
        *("passphrase", "secret", "clientSecret", "app.secret.key", "token", "authToken2"),
        *("apikey", "apiKey", "api_key", "x-api-key", "accesskey", "access_key", "access-key"),
    ],
)
def test_every_name_of_a_general_secret(name):
    value = generic_value(seeded(1))
    for line in (f"{name}={value}", f"{name}: {value}", f'"{name}" : "{value}"'):
        assert found_ids(line) == ["generic-secret"], line


@pytest.mark.parametrize(
    "line",
    [
        "password = config.database.password",
        "self.access_token = response.access_token",
        'token_type = "invalid-obs-local-part"',
        "tokenizer = 'bert-base-uncased-v2-large'",
        "password = get_password2()",
        "secret = load_secret_v2(path)",
        "token = tokens_by_name2[name]",
        "password: ${DB_PASSWORD_2_FROM_ENV}",
        "password=$DB_PASSWORD_2_FROM_ENV",
        "set PASSWORD=%DB_PASSWORD_2_FROM_ENV%",
        "password: {{ vault_db_password_2 }}",
        'password = "%(db_password_2)s"',
        "password = <your-password-number-1>",
        "password_file: /run/secrets/db_password_2",
        "token_url = https://example.com/oauth2/token1234",
        "token = my_module_2name::new",
        "The password is in the file 1234567890abc",
        r'"password": "\u30d1\u30b9\u30ef\u30fc\u30c9"',  # "password" in Japanese
        r'"password": "Contrase\u00f1a"',
        r'"password": "Contrase\u00F1a1234567"',
        "password = 'hunter2'",  # too short, see Limits in the README
        "password = '" + "1234" * 5 + "'",  # 2 bits
        "github_token = 'ghp_" + "x" * 36 + "'",
        "aws_access_key_id = AKIA" + "X" * 16,
        "postgres://app:password@localhost/app",
        "postgres://app:changeme@localhost/app",
        "postgres://app:$DB_PASSWORD@localhost/app",
        "postgres://app:${DB_PASSWORD}@localhost/app",
        "postgres://app:{db_password}@localhost/app",
        "postgres://app:%(db_password)s@localhost/app",
        "postgres://app:<db-password>@localhost/app",
        "postgres://app:**********@localhost/app",
        "ssh://git@example.com:22/project.git",
        "http://localhost:8080/@scope/package",
        "https://example.com/a:long/path@v1.2.3",
        "https://example.com:8443/users/me@example.com",
        "https://example.com:8443/a and me@example.com",
        "if line == '" + "-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5 + "':",
        "sk_live_ keys are secret, sk_test_ keys are not",
        "AIza is how a Google key starts",
        "xoxb-put-the-token-of-your-bot-here",
    ],
)
def test_no_secret(line):
    assert found_ids(line + "\n") == []


@pytest.mark.parametrize(
    "part", [r"\u0026", r"\u003d\u003d", r"\u007e", r"\users", r"\u30d", r"\\"]
)
def test_a_password_with_another_backslash_is_still_a_password(part):
    # Go writes & as \u0026 in JSON, and a library of Google writes = as \u003d.
    assert found_ids(f'"password": "{generic_value(seeded(1), 12)}{part}"') == ["generic-secret"]


def test_an_escape_in_another_value_does_not_matter():
    value = generic_value(seeded(1))
    assert found_ids(rf'{{"token": "{value}", "name": "J\u00f6rg"}}') == ["generic-secret"]


def test_a_value_on_the_next_line_belongs_to_another_name():
    lines = ["password:", "another_name_1234 = x"]
    assert found_ids("\n".join(lines)) == []
    assert found_ids(" ".join(lines)) == ["generic-secret"]


def test_a_placeholder_key_is_no_secret():
    before, secret, after = key_line(seeded(1))
    assert found_ids(before + "A" * len(secret) + after) == []
    assert found_ids(before + "..." + after) == []


def test_public_keys_are_no_secret():
    before, secret, after = key_line(seeded(1))
    assert found_ids(before + secret + after) == ["private-key"]
    assert found_ids(before.replace("PRIVATE", "PUBLIC") + secret + after) == []


def test_a_stripe_test_key_is_not_a_live_key():
    assert found_ids("stripe sk_test_" + pick(seeded(1), ALNUM, 24)) == []


def test_a_sha1_is_not_an_aws_key():
    # Both have 40 characters. But hex has 16 symbols, so never more than 4 bits.
    rng = seeded(1)
    for _ in range(200):
        assert found_ids("aws_secret_access_key = " + pick(rng, HEX, 40)) != [
            "aws-secret-access-key"
        ]


@pytest.mark.parametrize(
    ("rule_id", "prefix", "alphabet", "length"),
    [
        ("aws-access-key-id", "AKIA", UPPER, 16),
        ("aws-secret-access-key", "aws_secret_key: ", BASE64, 40),
        ("google-api-key", "AIza", ALNUM, 35),
    ],
)
def test_a_part_of_a_longer_text_is_no_key(rule_id, prefix, alphabet, length):
    # Pictures and other files are often stored as base64. Every prefix can be in there.
    rng = seeded(1)
    assert rule_id in found_ids(prefix + pick(rng, alphabet, length))
    assert rule_id not in found_ids(prefix + pick(rng, alphabet, length + 1))
    assert rule_id not in found_ids(prefix + pick(rng, alphabet, length - 1))


def test_code_next_to_the_secret_does_not_hide_it():
    # In JSON, a line break is a backslash and an n. The n touches the token.
    rng = seeded(1)
    assert found_ids('{"env": "A=1\\nghp_' + pick(rng, ALNUM, 36) + '\\nB=2"}') == ["github-token"]
    assert found_ids("[link](https://example.com/?token=" + pick(rng, HEX, 32) + ")") == [
        "generic-secret"
    ]


HOSTILE = [
    "token=",
    "token",
    "password_",
    "token=1a",
    "secret_access_key=",
    "awssecret",
    "aws" + "a" * 20 + "secret" + "b" * 20,
    "-" * 5 + "BEGIN PRIVATE KEY" + "-" * 5,
    "-" * 5 + "BEGIN " + "A" * 20,
    "://a:",
    "://" + "a" * 100,
    "ghs_1_",
    "ghs_1_" + "a" * 499,
    "ghs_1_a.b.",
    "glpat-" + "a" * 300,
    "xoxb-1",
    "a",
    " ",
    "\n",
]


@pytest.mark.parametrize("piece", HOSTILE, ids=lambda piece: repr(piece[:20]))
def test_no_text_keeps_a_rule_busy(piece):
    # Normal is less than a second. A regex that goes wrong needs hours for this.
    text = (piece * (500_000 // len(piece) + 1))[:500_000]
    start = perf_counter()
    find_secrets(text, RULES)
    assert perf_counter() - start < 10


def test_this_project_has_no_secret_in_its_files():
    # Every fake secret is made at run time, so not even the tests may have one.
    paths = [path for folder in ("src", "tests") for path in (PROJECT / folder).rglob("*.*")]
    paths = [path for path in paths if path.suffix in (".py", ".toml")]
    paths += [PROJECT / "README.md", PROJECT / "pyproject.toml"]
    assert len(paths) > 10
    for path in paths:
        findings = find_secrets(path.read_text(encoding="utf-8"), RULES)
        assert [(path.name, f.line, f.rule.id) for f in findings if not f.allowed] == []
