import subprocess
import sys

import pytest
from fakes import ALNUM, BASE64, BASE64URL, CASE_IDS, CASES, FAKES, generic_value, pick, seeded

from secretsniff.engine import find_secrets
from secretsniff.rules import builtin_rules, parse_rules


def rules(*lines):
    """Make rules from (id, keyword, regex, min_entropy)."""
    return parse_rules(
        "\n".join(
            f"[[rules]]\nid = '{rule_id}'\ndescription = 'Test'\nkeywords = ['{keyword}']\n"
            f"regex = '''{regex}'''\nmin_entropy = {least}"
            for rule_id, keyword, regex, least in lines
        ).encode()
    )


def places(text, found_by):
    return [(found.rule.id, found.line, found.column) for found in find_secrets(text, found_by)]


def test_lines_and_columns():
    demo = rules(("demo", "key", "key(?P<secret>[0-9])", 0))
    text = "key1\n  key2 key3\n\n\r\nkey4"
    assert places(text, demo) == [("demo", 1, 4), ("demo", 2, 6), ("demo", 2, 11), ("demo", 5, 4)]


def test_only_a_newline_ends_a_line():
    # As in an editor and in git. str.splitlines() also splits at \f and others.
    demo = rules(("demo", "key", "(?P<secret>key)", 0))
    assert places("a\f\v\N{LINE SEPARATOR}key", demo) == [("demo", 1, 5)]


def test_the_result_is_in_the_order_of_the_text():
    both = rules(("b", "b", "(?P<secret>b1)", 0), ("a", "a", "(?P<secret>a1)", 0))
    assert places("a1 b1\na1", both) == [("a", 1, 1), ("b", 1, 4), ("a", 2, 1)]


def test_a_text_without_keyword_is_skipped():
    # The regex would match, but the rule says that a match always has the keyword.
    assert places("abc", rules(("demo", "xyz", "(?P<secret>abc)", 0))) == []


def test_the_keyword_can_be_in_any_case():
    assert places("ABC", rules(("demo", "aBc", "(?P<secret>ABC)", 0))) == [("demo", 1, 1)]


def test_the_entropy_is_that_of_the_secret_alone():
    text = "name-with-many-letters: abab"
    regex = "[a-z-]+: (?P<secret>[a-z]+)"
    (found,) = find_secrets(text, rules(("demo", "name", regex, 1)))
    assert found.entropy == 1
    assert find_secrets(text, rules(("demo", "name", regex, 1.01))) == []


def test_the_first_rule_wins():
    exact, general = (
        ("exact", "x", "(?P<secret>x[0-9]{3})", 0),
        ("general", "x", "=(?P<secret>.+)", 0),
    )
    assert places("a=x123", rules(exact, general)) == [("exact", 1, 3)]
    assert places("a=x123", rules(general, exact)) == [("general", 1, 3)]
    assert places("a=y123 x", rules(exact, general)) == [("general", 1, 3)]


def test_two_secrets_that_touch_are_two_secrets():
    demo = rules(("demo", "k", "(?P<secret>k[0-9]{2})", 0))
    assert places("k12k34", demo) == [("demo", 1, 1), ("demo", 1, 4)]


def test_a_refused_value_does_not_hide_the_next_secret():
    # The first match is "password: secret_k", and secret_k is not random. But it is the name
    # of the real secret, so the search must not go on behind it.
    demo = rules(("demo", "k", "(?:password|secret_k): (?P<secret>[a-z_0-9]+)", 3))
    assert places("password: secret_k: a1b2c3d4e5", demo) == [("demo", 1, 21)]


def test_the_same_with_the_builtin_rules():
    value = generic_value(seeded(1), 24)
    line = f'password: secret_key = "{value}"'
    assert places(line, builtin_rules()) == [("generic-secret", 1, line.index(value) + 1)]


def test_a_group_that_was_not_used():
    # The second branch has no group "secret". Better to report the whole match than nothing.
    demo = rules(("demo", "key", "key=(?P<secret>[0-9]+)|key:[0-9]+", 0))
    assert places("key=12 key:34", demo) == [("demo", 1, 5), ("demo", 1, 8)]


@pytest.mark.parametrize("regex", ["(?=k)(?P<secret>)", "(?<=k)(?P<secret>)$", r"\b(?P<secret>)"])
def test_a_regex_that_matches_nothing_does_not_run_forever(regex):
    find_secrets("k k k", rules(("demo", "k", regex, 0)))


def test_an_empty_text():
    assert find_secrets("", builtin_rules()) == []


def test_a_finding_does_not_hold_the_secret():
    # A traceback or a debug print of a finding must not show it.
    rng = seeded(3)
    for rule_id, _, fake in CASES:
        before, secret, after = fake(rng)
        (found,) = find_secrets(before + secret + after, builtin_rules())
        values = {**vars(found)}
        rule = values.pop("rule")
        assert rule.id == rule_id
        fingerprint = values.pop("fingerprint")
        assert len(fingerprint) == 32
        assert set(values) == {"line", "column", "entropy", "allowed"}
        assert all(isinstance(value, int | float) for value in values.values())


def fingerprints(*texts, found_by=None):
    return {
        found.fingerprint
        for text in texts
        for found in find_secrets(text, found_by or builtin_rules())
    }


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_the_fingerprint_belongs_to_the_secret(rule_id, number, fake):
    (_, first, _), (before, second, after) = fake(seeded(number)), fake(seeded(number + 100))
    # Another line and another text around it change nothing, but another secret does.
    assert len(fingerprints(before + second + after, f"\n\n  {before}{second}{after}\nx")) == 1
    assert len(fingerprints(before + first + after, before + second + after)) == 2


def test_another_key_gives_another_fingerprint():
    before, secret, after = FAKES["github-token"][0](seeded(1))
    results = {
        find_secrets(before + secret + after, builtin_rules(), key)[0].fingerprint
        for key in (b"one", b"two", b"two")
    }
    assert len(results) == 2


def test_two_ssh_keys_with_the_same_first_lines_are_two_secrets():
    # In an SSH key, the first 82 to 112 characters only say which type it is.
    rng = seeded(6)
    same = pick(rng, BASE64, 140)
    keys = []
    for _ in range(2):
        body = same + pick(rng, BASE64, 200)
        lines = "\n".join(body[start : start + 70] for start in range(0, len(body), 70))
        keys.append(f"{'-' * 5}BEGIN OPENSSH PRIVATE KEY{'-' * 5}\n{lines}\n{'-' * 5}END")
    assert len(fingerprints(*keys)) == 2
    assert len(fingerprints(keys[0], keys[0] + " and other text")) == 1


def test_two_long_tokens_with_the_same_start_are_two_secrets():
    # The start of a JWT says who made it. The rule marks only the first 200 characters.
    rng = seeded(7)
    same = pick(rng, BASE64URL, 1000) + "1"
    first, second = (f'token = "{same}{pick(rng, BASE64URL, 40)}"' for _ in range(2))
    assert len(fingerprints(first, second)) == 2


def test_nobody_else_can_calculate_the_fingerprint():
    # With a plain hash, anybody could try a list of passwords.
    code = (
        "import sys\n"
        "from secretsniff.engine import find_secrets\n"
        "from secretsniff.rules import builtin_rules\n"
        "print(find_secrets(sys.argv[1], builtin_rules())[0].fingerprint)"
    )
    text = f"redis://:{'hunter' + '2'}@192.0.2.1"
    runs = {
        subprocess.run(  # noqa: S603  the command is fixed
            [sys.executable, "-c", code, text], capture_output=True, check=True
        ).stdout
        for _ in range(2)
    }
    assert len(runs) == 2


def test_a_strange_character_in_the_secret():
    # A file name can have a half of a character that UTF-8 cannot write.
    demo = rules(("demo", "k", "(?P<secret>k.)", 0))
    assert len(fingerprints("k\udcff", "k\udcfe", found_by=demo)) == 2


def allowed(text, found_by=None):
    return [found.allowed for found in find_secrets(text, found_by or builtin_rules())]


@pytest.mark.parametrize(("rule_id", "number", "fake"), CASES, ids=CASE_IDS)
def test_a_comment_allows_a_secret_of_every_rule(rule_id, number, fake):
    line = "".join(fake(seeded(number))).replace("\n", "\\n")  # a key on one line, as in JSON
    assert allowed(f"{line} # secretsniff:allow {rule_id}") == [True]
    assert allowed(f"{line} <!-- secretsniff:allow {rule_id}-->\r\n") == [True]
    assert allowed(line) == [False]


SECRET = f"password = '{generic_value(seeded(8))}'"


@pytest.mark.parametrize(
    "comment",
    [
        "# secretsniff:allow",  # which rule?
        "# secretsniff:allow github-token",
        "# secretsniff:allow generic",
        "# secretsniff:allow generic-secret-2",
        "# secretsniff:allow all",
        "# secretsniff:allow *",
        "# secretsniff: allow generic-secret",
        "# secretsniff:allow\ngeneric-secret",
        "# Secretsniff:Allow generic-secret",
        "\n# secretsniff:allow generic-secret",
        "\r\n# secretsniff:allow generic-secret",
    ],
)
def test_a_comment_that_does_not_fit_allows_nothing(comment):
    assert allowed(f"{SECRET} {comment}") == [False]


def test_a_comment_in_front_of_the_secret_allows_nothing():
    assert allowed(f"# secretsniff:allow generic-secret\n{SECRET}") == [False]
    assert allowed(f"/* secretsniff:allow generic-secret */ {SECRET}") == [False]


def test_one_comment_allows_one_secret():
    # A file for a browser is often one long line. One comment must not allow all of it.
    comment = "/* secretsniff:allow generic-secret */"
    assert allowed(f"{SECRET}; {SECRET} {comment}; {SECRET}") == [False, True, False]
    assert allowed(f"{SECRET} {comment}; {SECRET} {comment}") == [True, True]


def test_two_comments_for_one_secret():
    text = f"{SECRET} # secretsniff:allow github-token secretsniff:allow generic-secret"
    assert allowed(text) == [True]


def test_many_secrets_in_one_line():
    # If every secret would read the line to its end, this would need minutes.
    rng = seeded(9)
    tokens = ["ghp_" + pick(rng, ALNUM, 36) for _ in range(20_000)]
    line = " ".join(tokens) + " " * 5_000_000 + "# secretsniff:allow github-token"
    assert allowed(line) == [False] * 19_999 + [True]


def test_many_secrets_in_one_text():
    # 20,000 tokens. Comparing each one with all others would need minutes.
    rng = seeded(4)
    text = "\n".join("ghp_" + pick(rng, ALNUM, 36) for _ in range(20_000))
    found = find_secrets(text, builtin_rules())
    assert [place.line for place in found] == list(range(1, 20_001))


def test_random_text_never_crashes():
    rng = seeded(5)
    pieces = [
        "\n",
        "\r",
        " ",
        "=",
        ":",
        "'",
        '"',
        "\\",
        "é",
        "\N{GRINNING FACE}",
        "password",
        "://",
        "@",
    ]
    for _ in range(500):
        parts = rng.choices(pieces, k=30)
        for _ in range(3):
            fake = rng.choice(rng.choice(list(FAKES.values())))
            parts.insert(rng.randrange(len(parts)), "".join(fake(rng))[: rng.randrange(200)])
        text = "".join(parts)
        lines = text.split("\n")
        for found in find_secrets(text, builtin_rules()):
            assert 1 <= found.line <= len(lines)
            assert 1 <= found.column <= len(lines[found.line - 1])
