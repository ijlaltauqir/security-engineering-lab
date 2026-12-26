import pytest

from secretsniff.ignore import BadPattern, is_ignored, parse_pattern


@pytest.mark.parametrize(
    ("pattern", "path", "ignored"),
    [
        ("docs", "docs", True),
        ("docs", "docs/a/b.html", True),
        ("docs/", "docs/a.html", True),
        ("docs", "docs2/a.html", False),
        ("docs", "src/docs/a.html", False),  # a pattern starts at the scanned folder
        ("docs/*.html", "docs/a.html", True),
        ("docs/*.html", "docs/a/b.html", False),  # * never crosses a slash
        ("*.html", "a.html", True),
        ("*.html", "docs/a.html", False),
        ("*.html", "a.HTML", False),
        ("**/*.html", "a.html", True),
        ("**/*.html", "docs/a/b.html", True),
        ("**/docs", "src/docs/a.html", True),
        ("**/docs/*.md", "src/docs/a.md", True),
        ("**/docs/*.md", "src/docs", False),
        ("a[0-9].txt", "a1.txt", True),
        ("docs/a.html", "docs", False),
    ],
)
def test_patterns(pattern, path, ignored):
    assert is_ignored(path, [parse_pattern(pattern)]) is ignored


def test_one_of_many_patterns_is_enough():
    patterns = [parse_pattern("a"), parse_pattern("b")]
    assert is_ignored("b", patterns)
    assert not is_ignored("c", patterns)
    assert not is_ignored("c", [])


@pytest.mark.parametrize("text", ["", "/", "/docs", "./docs", "../docs", "docs//a", "docs/.."])
def test_a_pattern_that_would_match_nothing_is_an_error(text):
    with pytest.raises(BadPattern, match="must be a path inside the scanned folder"):
        parse_pattern(text)


@pytest.mark.parametrize("text", ["**", "docs/**", "docs/**/a", "**/**"])
def test_two_stars_only_work_at_the_start(text):
    with pytest.raises(BadPattern, match="works only at the start"):
        parse_pattern(text)
