import pytest

from filewatch.compare import compare
from filewatch.ignore import BadPattern, is_ignored, parse_pattern
from filewatch.scan import Entry, Problem


def file(path, content="a", mode="0644", uid=0, gid=0):
    return Entry(path, "file", mode, uid, gid, size=len(content), sha256=f"hash of {content}")


def link(path, target):
    return Entry(path, "symlink", "0777", 0, 0, target=target)


def found(old, new, *unreadable):
    problems = [Problem(path, "Permission denied") for path in unreadable]
    return [(change.change, change.path) for change in compare(old, new, problems)]


def test_same_scan_has_no_changes():
    entries = [file("a"), link("b", "a")]
    assert found(entries, list(entries)) == []


def test_every_kind_of_change_is_found_in_path_order():
    old = [file("gone"), file("same"), file("edited"), file("opened")]
    new = [file("same"), file("edited", "b"), file("opened", mode="0666"), file("evil.php")]
    assert found(old, new) == [
        ("modified", "edited"),
        ("added", "evil.php"),
        ("removed", "gone"),
        ("permissions", "opened"),
    ]


@pytest.mark.parametrize(
    ("before", "after"),
    [
        (file("x", "aaaa"), file("x", "bbbb")),  # same size, so only the hash shows it
        (link("x", "a"), link("x", "/etc/passwd")),
        (Entry("x", "special", "0644", 0, 0), file("x", "")),
    ],
    ids=["same-size", "link-target", "kind"],
)
def test_modified_items(before, after):
    assert found([before], [after]) == [("modified", "x")]


@pytest.mark.parametrize("after", [file("x", mode="4644"), file("x", uid=1), file("x", gid=1)])
def test_mode_and_owner_changes(after):
    assert found([file("x")], [after]) == [("permissions", "x")]


def test_new_content_does_not_hide_a_new_setuid_bit():
    changes = found([file("tool", mode="0755")], [file("tool", "evil", mode="4755")])
    assert changes == [("modified", "tool"), ("permissions", "tool")]


@pytest.mark.parametrize("unreadable", ["a/b/file", "a/b", "a/b/", "a"])
def test_unreadable_items_are_not_called_removed(unreadable):
    assert found([file("a/b/file"), file("gone")], [], unreadable) == [("removed", "gone")]


def test_nothing_is_called_removed_when_the_whole_folder_is_unreadable():
    assert found([file("a/b/file"), file("top")], [], ".") == []


def test_a_similar_name_does_not_count_as_unreadable():
    assert found([file("ab"), file("a.txt")], [], "a") == [("removed", "a.txt"), ("removed", "ab")]


@pytest.mark.parametrize(
    ("pattern", "covered", "not_covered"),
    [
        ("logs", ["logs", "logs/a.log", "logs/x/y"], ["logs2", "logs.php", "app/logs"]),
        ("logs/", ["logs/a.log"], ["logs2/a.log"]),
        ("logs/*.log", ["logs/a.log"], ["logs/a.php", "logs/x/a.log", "a.log"]),
        ("*.log", ["a.log"], ["x/a.log", "a.log.php"]),
        ("**/*.log", ["a.log", "x/a.log", "x/y/a.log"], ["x/a.log.php"]),
        ("**/cache", ["cache/a", "x/cache/a/b"], ["x/cache2/a"]),
        ("a?c", ["abc"], ["a/c", "abbc"]),
        ("LOGS", ["LOGS/a"], ["logs/a"]),
    ],
)
def test_patterns_cover_only_what_they_say(pattern, covered, not_covered):
    patterns = [parse_pattern(pattern)]
    assert [path for path in covered if not is_ignored(path, patterns)] == []
    assert [path for path in not_covered if is_ignored(path, patterns)] == []


@pytest.mark.parametrize("pattern", ["*", "**/*", "[!a]", "?"])
def test_no_pattern_can_ignore_the_watched_folder_itself(pattern):
    assert not is_ignored(".", [parse_pattern(pattern)])


@pytest.mark.parametrize(
    "text",
    ["", "/", "/srv/logs", "a//b", "./logs", "../other", "logs/..", "**", "**/", "a/**", "**/**/a"],
)
def test_patterns_that_would_surprise_are_refused(text):
    with pytest.raises(BadPattern):
        parse_pattern(text)
