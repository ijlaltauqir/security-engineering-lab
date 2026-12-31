import time

import pytest
from samples import NOON, raw

from minisiem.detection import RuleError, as_regex, read_search
from minisiem.schema import LONGEST_TEXT, parse_event


def fits(search, names=None, **fields):
    """Does this search of a rule fit an event with these fields?"""
    return read_search(search, names or {})(parse_event(raw(**fields), NOON))


def refused(search):
    with pytest.raises(RuleError) as error:
        read_search(search, {})
    return str(error.value)


# --- how fields, values and searches belong together


def test_all_fields_of_a_search_must_fit():
    search = {"user.name": "root", "event.outcome": "failure"}
    assert fits(search, user_name="root", event_outcome="failure")
    assert not fits(search, user_name="root", event_outcome="success")
    assert not fits(search, user_name="bob", event_outcome="failure")
    assert not fits(search, user_name="root")


def test_one_of_several_values_must_fit():
    search = {"user.name": ["root", "admin"]}
    assert fits(search, user_name="root")
    assert fits(search, user_name="admin")
    assert not fits(search, user_name="bob")


def test_one_of_several_searches_must_fit():
    search = [{"user.name": "root", "source.port": "22"}, {"user.name": "bob"}, "curl"]
    assert fits(search, user_name="root", source_port=22)
    assert fits(search, user_name="bob")
    assert fits(search, message="curl")
    assert not fits(search, user_name="root")


@pytest.mark.parametrize("nothing", [None, {}, [], [[]], [["a"]], [{}], [None], 5, True])
def test_a_search_without_a_meaning(nothing):
    assert "needs fields with values, or words" in refused(nothing)


def test_an_empty_list_of_values():
    assert refused({"user.name": []}) == "'user.name': an empty list never fits"


def test_a_field_that_is_not_there():
    for modifier in ("", "|contains", "|re", "|cased"):
        assert not fits({f"user.name{modifier}": "root"}, message="root")
    assert not fits({"source.ip|cidr": "0.0.0.0/0"})
    assert not fits({"source.port|lt": "100"})
    assert not fits({"tags": "a"})


def test_an_unknown_field():
    assert refused({"user.nmae": "root"}) == "'user.nmae': unknown field 'user.nmae'"
    assert refused({"\x1b[2J": "x"}) == r"'\x1b[2J': unknown field '\x1b[2J'"


def test_the_names_of_sigma():
    names = {"Image": "process.executable"}
    assert fits({"Image|endswith": "/curl"}, names, process_executable="/usr/bin/curl")
    # Our own names are always possible.
    assert fits({"process.executable": "/usr/bin/curl"}, names, process_executable="/usr/bin/curl")


# --- texts


@pytest.mark.parametrize(
    ("line", "yes", "no"),
    [
        ("", ["curl", "CURL"], ["curl ", " curl", "curl\n", "\ncurl", "xcurl", ""]),
        ("|contains", ["curl", "a CuRL b", "a\ncurl\nb"], ["cur l", ""]),
        ("|startswith", ["curl", "Curl x", "curl\n"], ["a curl", "\ncurl"]),
        ("|endswith", ["curl", "/bin/cURL", "\ncurl"], ["curl x", "curl\n"]),
        ("|cased", ["curl"], ["Curl", "curls"]),
        ("|contains|cased", ["a curl b"], ["a Curl b"]),
        ("|startswith|cased", ["curl b"], ["Curl b", "a curl"]),
        ("|endswith|cased", ["a curl"], ["a Curl", "curl b"]),
    ],
)
def test_modifiers_for_texts(line, yes, no):
    for text in yes:
        assert fits({f"message{line}": "curl"}, message=text), text
    for text in no:
        assert not fits({f"message{line}": "curl"}, message=text), text


@pytest.mark.parametrize(
    ("value", "yes", "no"),
    [
        ("c*l", ["cl", "curl", "c\n\nl"], ["curl ", " curl"]),
        ("c?l", ["cul", "c\nl", "c\u00e9l", "c\U0001f600l"], ["cl", "curl"]),
        (r"c\*l", ["c*l"], ["curl", r"c\*l"]),
        (r"c\?l", ["c?l"], ["cul"]),
        (r"C:\Windows\a", [r"C:\Windows\a", r"c:\windows\A"], [r"C:\\Windows\\a"]),
        (r"\\server\*", [r"\server*"], [r"\\server\a", r"\server\a"]),
        (r"\\\\server\\*", [r"\\server\a", "\\\\server\\"], [r"\server\a"]),
        ("a\\", ["a\\"], ["a"]),
        ("a.b+(c)[d]$^|{1}", ["a.b+(c)[d]$^|{1}"], ["aXb+(c)[d]$^|{1}"]),
        ("*", ["", "x", "\n"], []),
        ("", [""], ["x"]),
    ],
)
def test_wildcards(value, yes, no):
    for text in yes:
        assert fits({"message": value}, message=text), text
    for text in no:
        assert not fits({"message": value}, message=text), text


def test_a_regular_expression_from_a_text():
    assert as_regex(r"a*b?\*\\.") == r"a.*b.\*\\\."


def test_a_line_break_does_not_hide_a_command():
    command = "curl \\\n  -o /tmp/x"
    assert fits({"process.command_line": "curl*/tmp/*"}, process_command_line=command)


def test_strange_letters_do_not_hide_a_command():
    # U+212A is the sign for kelvin, and U+017F is a long s. For Unicode, they are K and S.
    assert fits({"message|contains": "mask"}, message="ma\u017f\u212a")
    assert fits({"message|contains": "\u00c9T\u00c9"}, message="\u00e9t\u00e9")


def test_a_text_that_cannot_be_stored():
    # The event has U+FFFD in this place, so the rule must have it too.
    for bad in ("\0", "\ud800"):
        assert fits({"message": f"a{bad}b"}, message=f"a{bad}b")


def test_all_values():
    search = {"message|contains|all": ["curl", " -o "]}
    assert fits(search, message="curl -o x")
    assert not fits(search, message="curl x")
    assert not fits(search, message="ls -o x")


def test_a_field_with_many_values():
    # One field, but "all" is possible here, because an event can have both.
    assert fits({"tags": "b"}, tags=["a", "b"])
    assert not fits({"tags": "c"}, tags=["a", "b"])
    assert fits({"tags|all": ["a", "b"]}, tags=["b", "x", "a"])
    assert not fits({"tags|all": ["a", "b"]}, tags=["a"])
    assert fits({"tags|contains": "ell"}, tags=["a", "hello"])


def test_a_rule_that_could_never_fit():
    assert "can never be all of these" in refused({"user.name|all": ["a", "b"]})
    assert "can never be all of these" in refused({"user.name|all|cased": ["a", "b"]})


def test_an_empty_text():
    for modifier in ("contains", "startswith", "endswith", "re"):
        assert "an empty text fits everything" in refused({f"message|{modifier}": ["a", ""]})
    assert "an empty text fits everything" in refused("")


# --- domains


EXAMPLE = {"dns.question.name": "example.com"}


def test_domains():
    # They are stored in small letters and without the last dot.
    for value in ("Example.COM", "example.com.", "*.com", "ex*.com."):
        assert fits({"dns.question.name": value}, **EXAMPLE)
    for end in (".com", ".COM", ".com."):
        assert fits({"dns.question.name|endswith": end}, **EXAMPLE)
        assert not fits(
            {"dns.question.name|endswith": end}, **{"dns.question.name": "com.example.net"}
        )
    assert fits({"dns.question.name|startswith": "EX"}, **EXAMPLE)
    assert fits({"dns.question.name|re": r"^ex.*m$"}, **EXAMPLE)
    # Here, the dot at the end has a meaning.
    assert not fits({"dns.question.name|contains": "example.com."}, **EXAMPLE)
    assert "cased is not possible" in refused({"host.name|contains|cased": "Web"})


# --- regular expressions


def test_regular_expressions():
    assert fits({"message|re": "c.rl"}, message="a curl b")
    assert not fits({"message|re": "c.rl"}, message="a CURL b")
    assert fits({"message|re": "(?i)c.rl"}, message="a CURL b")
    # No wildcards here, and "\" has its normal meaning.
    assert fits({"message|re": r"^\*\\$"}, message="*\\")


@pytest.mark.parametrize(
    ("flags", "text", "result"),
    [
        ("", "A\nb", False),
        ("|i", "A\nb", False),
        ("|s", "a\nb", True),
        ("|s", "A\nb", False),
        ("|i|s", "A\nb", True),
        ("|s|i", "A\nb", True),
        ("|m", "x\na.b\ny", True),
        ("|s", "x\na.b\ny", False),
        ("|i|m|s", "x\nA\nB\ny", True),
    ],
)
def test_flags_of_regular_expressions(flags, text, result):
    assert fits({f"message|re{flags}": "^a.b$"}, message=text) is result


@pytest.mark.parametrize(
    ("pattern", "reason"),
    [
        ("(", "missing )"),
        ("(?!a)b", "(?!"),
        ("(?<=a)b", "(?<"),
        (r"(a)\1", "invalid escape"),
        ("a{1001}", "repetition size"),
        ("((a{100}){100}){100}", "repetition size"),
        ("a" * 2_000_000, "too large"),
        ("a)|(b", "unexpected )"),
        ("\x1b[(", "missing"),
    ],
)
def test_regular_expressions_that_re2_cannot_read(pattern, reason, capfd):
    message = refused({"message|re": pattern})
    assert "RE2 cannot read this regular expression" in message and reason in message
    assert message.isprintable()
    assert capfd.readouterr() == ("", "")  # RE2 has its own messages, and they are not wanted


def test_a_text_that_makes_other_programs_wait_for_hours():
    # Python's "re" needs twice the time for every letter more. RE2 does not go back.
    begin = time.monotonic()
    assert not fits({"message|re": "^(a+)+$"}, message="a" * (LONGEST_TEXT - 1) + "!")
    assert not fits({"message": "*a" * 50 + "b"}, message="a" * LONGEST_TEXT)
    assert time.monotonic() - begin < 5


# --- addresses


def test_addresses():
    assert fits({"source.ip": "2001:DB8:0::1"}, source_ip="2001:db8::1")
    assert fits({"source.ip": "::ffff:192.0.2.1"}, source_ip="192.0.2.1")
    assert not fits({"source.ip": "192.0.2.1"}, source_ip="192.0.2.10")


def test_networks():
    search = {"source.ip|cidr": ["192.0.2.0/25", "2001:db8::/32"]}
    for inside in ("192.0.2.0", "192.0.2.127", "2001:db8::1", "::ffff:192.0.2.5"):
        assert fits(search, source_ip=inside), inside
    for outside in ("192.0.2.128", "198.51.100.1", "2001:db9::1", "::c000:205"):
        assert not fits(search, source_ip=outside), outside
    assert fits({"source.ip|cidr": "192.0.2.1"}, source_ip="192.0.2.1")
    assert fits({"host.ip|cidr": "192.0.2.0/24"}, host_ip=["198.51.100.1", "192.0.2.9"])


@pytest.mark.parametrize("value", ["192.0.2.1/24", "192.0.2.*", "7.7", "", "x\x1b", "1.2.3.4/33"])
def test_things_that_are_no_network(value):
    message = refused({"source.ip|cidr": value})
    assert "is no network" in message and message.isprintable()


def test_a_network_that_could_never_fit():
    assert "as an IPv4 network" in refused({"source.ip|cidr": "::ffff:192.0.2.0/120"})


def test_an_address_is_not_a_text():
    # "192.168.*" would miss ::ffff:192.168.0.1 in other tools, and 2001:DB8::* would never fit.
    assert "not an IP address" in refused({"source.ip": "192.168.*"})
    for modifier in ("contains", "startswith", "endswith", "re"):
        message = refused({f"source.ip|{modifier}": "192.168."})
        assert message.endswith(
            f"{modifier} is not possible with this field. For addresses, use cidr"
        )


# --- numbers and words


def test_numbers():
    assert fits({"source.port": "22"}, source_port=22)
    assert not fits({"source.port": "22"}, source_port=2222)
    assert fits({"event.code": "4624"}, event_code="4624")
    assert "whole number" in refused({"source.port": "22*"})
    assert "whole number" in refused({"source.port": "ssh"})
    assert "whole number" in refused({"source.port": ""})


@pytest.mark.parametrize(
    ("modifier", "results"),
    [
        ("lt", [True, False, False]),
        ("lte", [True, True, False]),
        ("gt", [False, False, True]),
        ("gte", [False, True, True]),
    ],
)
def test_comparing_numbers(modifier, results):
    search = {f"source.port|{modifier}": "1024"}
    # 9 is less than 1024. As texts, it would be the other way round.
    assert [fits(search, source_port=port) for port in (9, 1024, 30000)] == results


def test_a_limit_that_no_event_can_have():
    assert "whole number from 0 to 65535" in refused({"source.port|gt": "65536"})
    assert "whole number" in refused({"source.port|gt": "1.5"})
    assert "gt is not possible with this field" in refused({"user.name|gt": "5"})


def test_words_that_no_event_can_have():
    assert fits({"event.outcome": "failure"}, event_outcome="failure")
    # Nobody would ever notice that this rule finds nothing.
    assert "not one of: failure, success, unknown" in refused({"event.outcome": "failed"})
    assert "not one of" in refused({"event.category": ["process", "proces"]})
    assert "contains is not possible with this field" in refused({"event.outcome|contains": "fail"})
    assert "cased is not possible with this field" in refused({"event.outcome|cased": "failure"})


def test_hashes_and_times():
    assert fits({"file.hash.sha256": "AB" * 32}, **{"file.hash.sha256": "ab" * 32})
    assert "SHA-256" in refused({"file.hash.sha256": "abc*"})
    assert "startswith is not possible" in refused({"@timestamp|startswith": "2026"})


# --- is a field there?


def test_null():
    assert fits({"user.name": None})
    assert not fits({"user.name": None}, user_name="")
    assert not fits({"user.name": None}, user_name="root")
    assert fits({"user.name": [None, ""]}, user_name="")
    assert fits({"user.name": [None, ""]})
    assert "null is not possible with contains" in refused({"user.name|contains": None})


def test_exists():
    assert fits({"user.name|exists": "true"}, user_name="")
    assert not fits({"user.name|exists": "true"})
    assert fits({"user.name|exists": "false"})
    assert not fits({"user.name|exists": "false"}, user_name="root")
    for value in ("yes", None, "", "True"):
        assert "exists needs true or false" in refused({"user.name|exists": value})


# --- words without a field


def test_words():
    for word in ("curl", "CURL", "rl -o", "c*o"):
        assert fits(word, process_command_line="curl -o x")
        assert fits(["nothing", word], tags=["a", "curl -o x"])
    assert not fits("wget", process_command_line="curl -o x")
    assert fits("4120", process_pid=4120)


def test_words_are_not_searched_in_what_minisiem_wrote():
    # "2026" would be in every event.
    assert not fits("2026", user_name="root")
    long = parse_event(raw(message="x" * (LONGEST_TEXT + 1)), NOON)
    assert long["minisiem.cut"] == ["message"]
    assert not read_search("message", {})(long)


def test_words_look_at_every_value_of_a_list():
    assert fits({"|re": "^curl$"}, tags=["a", "curl"])
    assert not fits({"|re": "^curl$"}, tags=["a", "curl x"])


def test_a_word_is_in_one_field():
    assert not fits("root*curl", user_name="root", message="curl")


def test_modifiers_for_words():
    both = {"|all": ["curl", "root"]}
    assert fits(both, user_name="root", message="curl")
    assert not fits(both, message="curl")
    assert not fits({"|cased": "Curl"}, message="curl")
    assert fits({"|contains": "curl"}, message="a curl b")
    assert fits({"|re": "c.rl$"}, message="a curl")
    assert not fits({"|re": "c.rl$"}, message="curl a")
    for modifier in ("startswith", "endswith", "cidr", "exists", "lt"):
        assert f"{modifier} needs a field" in refused({f"|{modifier}": "1"})
    assert "not a text" in refused({"|all": ["a", None]})


# --- modifiers


@pytest.mark.parametrize(
    "modifier", ["base64offset", "windash", "wide", "fieldref", "expand", "neq", "Contains", ""]
)
def test_modifiers_that_are_not_supported(modifier):
    message = refused({f"message|{modifier}": "x"})
    assert f"the modifier {modifier!a} is not supported. Supported: contains, " in message


@pytest.mark.parametrize(
    ("modifiers", "reason"),
    [
        ("contains|endswith", "not possible together"),
        ("contains|contains", "not possible together"),
        ("all|contains|all", "not possible together"),
        ("re|cased", "cased is not possible with re"),
        ("contains|i", "only possible after re"),
        ("i", "only possible after re"),
        ("exists|cased", "cased is not possible with exists"),
        ("cidr", "cidr is not possible with this field"),
    ],
)
def test_modifiers_that_do_not_fit(modifiers, reason):
    assert reason in refused({f"message|{modifiers}": "x"})


@pytest.mark.parametrize("value", [5, 1.5, True, {"a": "b"}, ["a"], b"x"])
def test_values_that_are_no_text(value):
    # From a file, only the ones with brackets can come here.
    assert refused({"message": [value]}) == "'message': not a text"
    assert refused({"message|re": [value]}) == "'message|re': not a text"
