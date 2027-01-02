import json

import pytest

from rolecall.reader import ExportError, as_object, field, objects, parse_json


def refused(data):
    with pytest.raises(ExportError) as caught:
        parse_json(data)
    return str(caught.value)


def test_normal_json():
    data = b'{"a": [1, true, null, "x"], "b": {"c": {}}}'
    assert parse_json(data) == {"a": [1, True, None, "x"], "b": {"c": {}}}


def test_a_doubled_key_is_an_error():
    # Python alone says {"Effect": "Allow"}, and the Deny is gone.
    assert json.loads('{"Effect": "Deny", "Effect": "Allow"}') == {"Effect": "Allow"}
    assert refused(b'{"Effect": "Deny", "Effect": "Allow"}') == (
        "'Effect' is there twice in the same object"
    )


def test_a_doubled_key_with_the_same_value_is_an_error_too():
    assert "'a' is there twice" in refused(b'{"b": 1, "a": 1, "a": 1}')


def test_a_doubled_key_cannot_hide_behind_another_spelling():
    # \u0045 is the letter E. In the file it looks different, but it is the same name.
    assert "'Effect' is there twice" in refused(b'{"Effect": "Deny", "\\u0045ffect": "Allow"}')


def test_a_doubled_key_deep_inside_is_found():
    assert "'x' is there twice" in refused(b'{"a": [{"b": {"x": 1, "x": 2}}]}')


def test_the_same_key_in_two_objects_is_normal():
    assert parse_json(b'[{"a": 1}, {"a": 2}]') == [{"a": 1}, {"a": 2}]


def test_many_keys_do_not_take_minutes():
    # If the search for the doubled one compares all with all, this test needs hours.
    names = [*range(200_000), 199_999]
    text = "{" + ",".join(f'"{name}": 0' for name in names) + "}"
    assert "'199999' is there twice" in refused(text.encode())


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"   ",
        b'{"UserDetailList": [',  # cut off in the middle
        b'{"a": 1} {"a": 2}',  # two exports in one file
        b"UserDetailList:\n- Arn: x\n",  # --output yaml
        b"\xff\xfe\xfa",
        b'{"a": "\xff"}',
        b'{"a": 1,}',
        b"{'a': 1}",
        b'{"a": NaN}',
        b'{"a": -Infinity}',
        b'{"a": ' + b"9" * 5000 + b"}",  # Python refuses such a long number
        b"[" * 200_000,
        b'{"a":' * 200_000,
    ],
    ids=lambda data: repr(data[:20]),
)
def test_what_is_not_json_is_an_error(data):
    assert refused(data).startswith("not valid JSON")


def test_the_message_says_where():
    assert "line 2 column 6" in refused(b'{\n"a": x}')


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16"])
def test_windows_writes_other_encodings(encoding):
    # In the old PowerShell, "aws ... > account.json" writes UTF-16.
    assert parse_json('{"a": "é"}'.encode(encoding)) == {"a": "é"}


@pytest.mark.parametrize("number", ["0.10", "1e999", "1e-9999999999999999999999", "-0.0"])
def test_a_number_with_a_point_stays_as_it_is_written(number):
    assert parse_json(f'{{"a": {number}}}'.encode()) == {"a": number}


def test_as_object():
    assert as_object({}, "x") == {}
    for value in (None, [], "text", 1):
        with pytest.raises(ExportError, match=r"^the user is not an object$"):
            as_object(value, "the user")


def test_field():
    fields = {"text": "a", "flag": False, "number": 0, "list": [], "half": parse_json(b"0.5")}
    assert field(fields, "text", str, "x") == "a"
    assert field(fields, "flag", bool, "x") is False
    assert field(fields, "number", int, "x") == 0
    assert field(fields, "list", list, "x") == []
    for name, kind, message in [
        ("nothing", str, "x: 'nothing' is missing"),
        ("number", str, "x: 'number' is not a text"),
        ("half", str, "x: 'half' is not a text"),
        ("flag", int, "x: 'flag' is not a whole number"),
        ("number", bool, "x: 'number' is not true or false"),
        ("text", list, "x: 'text' is not a list"),
    ]:
        with pytest.raises(ExportError) as caught:
            field(fields, name, kind, "x")
        assert str(caught.value) == message


def test_objects():
    assert objects({"a": [{}, {"b": 1}]}, "a", "x") == [{}, {"b": 1}]
    with pytest.raises(ExportError, match=r"^x: an entry of 'a' is not an object$"):
        objects({"a": [{}, "text"]}, "a", "x")
