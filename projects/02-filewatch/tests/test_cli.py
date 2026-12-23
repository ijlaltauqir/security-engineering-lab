import json
import os
import stat

import pytest

from filewatch import baseline, cli


@pytest.fixture
def folder(tmp_path):
    root = tmp_path / "watched"
    root.mkdir()
    (root / "app.conf").write_text("debug = false\n")
    (root / "link").symlink_to("app.conf")
    return root


@pytest.fixture
def output(tmp_path):
    return tmp_path / "baseline.json"


@pytest.fixture
def run(capsys):
    def _run(*args):
        code = cli.main(["baseline", *map(str, args)])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


def leftovers(output):
    return [path.name for path in output.parent.glob(".filewatch-*")]


def test_writes_a_private_baseline(run, folder, output):
    code, out, _ = run(folder, "-o", output)

    assert code == cli.EXIT_OK
    assert "files 1 (14 bytes), symlinks 1, special 0" in out
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    document = json.loads(output.read_text())
    assert document["format"] == baseline.FORMAT_VERSION
    assert document["root"] == str(folder)
    file, link = document["entries"]
    assert set(file) == {"path", "kind", "mode", "uid", "gid", "size", "sha256"}
    assert (link["path"], link["target"]) == ("link", "app.conf")
    assert "sha256" not in link
    assert leftovers(output) == []


def test_same_folder_gives_the_same_entries(run, folder, output):
    run(folder, "-o", output)
    first = json.loads(output.read_text())["entries"]
    run(folder, "-o", output, "--force")
    assert json.loads(output.read_text())["entries"] == first


def test_empty_file_keeps_its_size_of_zero(run, folder, output):
    (folder / "app.conf").write_text("")
    run(folder, "-o", output)
    assert json.loads(output.read_text())["entries"][0]["size"] == 0


def test_one_unreadable_file_means_no_baseline(run, folder, output, monkeypatch):
    real_open = os.open

    def failing_open(path, *args, **kwargs):
        if path == "app.conf":
            raise PermissionError(13, "Permission denied", path)
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr("filewatch.scan.os.open", failing_open)
    code, out, err = run(folder, "-o", output)
    assert code == cli.EXIT_INCOMPLETE
    assert "'app.conf': Permission denied" in err
    assert out == ""
    assert not output.exists()


def test_existing_baseline_is_kept_unless_forced(run, folder, output):
    output.write_text("old")
    code, _, err = run(folder, "-o", output)
    assert code == cli.EXIT_USAGE
    assert "--force" in err
    assert output.read_text() == "old"

    assert run(folder, "-o", output, "--force")[0] == cli.EXIT_OK
    assert output.read_text() != "old"


def test_force_replaces_a_symlink_and_not_its_target(run, folder, output, tmp_path):
    precious = tmp_path / "precious"
    precious.write_text("keep me")
    output.symlink_to(precious)
    assert run(folder, "-o", output, "--force")[0] == cli.EXIT_OK
    assert precious.read_text() == "keep me"
    assert not output.is_symlink()


def test_baseline_inside_the_folder_is_refused(run, folder, tmp_path):
    (tmp_path / "alias").symlink_to(folder)
    for place in (folder, tmp_path / "alias"):
        code, _, err = run(folder, "-o", place / "baseline.json")
        assert code == cli.EXIT_USAGE
        assert "outside" in err
    assert not (folder / "baseline.json").exists()


def test_failed_write_keeps_the_old_baseline(run, folder, output, monkeypatch):
    output.write_text("old")

    def disk_full(fd):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr("filewatch.baseline.os.fsync", disk_full)
    code, _, err = run(folder, "-o", output, "--force")
    assert code == cli.EXIT_INCOMPLETE
    assert "No space left" in err
    assert output.read_text() == "old"
    assert leftovers(output) == []


@pytest.mark.parametrize("name", ["missing", "a-file"])
def test_bad_folder_is_a_usage_error(run, tmp_path, output, name):
    (tmp_path / "a-file").touch()
    code, _, err = run(tmp_path / name, "-o", output)
    assert code == cli.EXIT_USAGE
    assert "cannot scan" in err


def test_missing_output_folder_is_a_usage_error(run, folder, tmp_path):
    code, _, err = run(folder, "-o", tmp_path / "nope" / "baseline.json")
    assert code == cli.EXIT_USAGE
    assert "not a folder" in err


def test_folder_given_as_a_symlink_is_scanned(run, folder, output, tmp_path):
    (tmp_path / "alias").symlink_to(folder)
    assert run(tmp_path / "alias", "-o", output)[0] == cli.EXIT_OK
    document = json.loads(output.read_text())
    assert document["root"] == str(folder)
    assert len(document["entries"]) == 2


@pytest.mark.parametrize("name", [b"caf\xe9", "naïve-名前".encode(), b"two\nlines", b'quo"te'])
def test_strange_file_names_survive_in_the_baseline(run, folder, output, name):
    try:
        (folder / os.fsdecode(name)).touch()
    except OSError:
        pytest.skip("this file system refuses the name")
    assert run(folder, "-o", output)[0] == cli.EXIT_OK
    paths = [entry["path"] for entry in json.loads(output.read_text())["entries"]]
    assert name in [os.fsencode(path) for path in paths]


def test_file_names_cannot_control_the_terminal(run, folder, output, monkeypatch):
    # Without escaping, this name would clear the line and print a fake success message.
    evil = "x\x1b[2K\rBaseline written\n"
    (folder / evil).mkdir()
    monkeypatch.setattr("filewatch.scan.MAX_DEPTH", 0)  # makes the folder a problem
    _, _, err = run(folder, "-o", output)
    assert "\x1b" not in err
    assert "\r" not in err
    assert "\\x1b[2K\\r" in err


def test_long_problem_lists_are_cut_but_counted():
    problems = [cli.Problem(f"f{n}", "Permission denied") for n in range(50)]
    text = cli.describe_problems(problems)
    assert text.startswith("50 item(s)")
    assert "and 30 more" in text
