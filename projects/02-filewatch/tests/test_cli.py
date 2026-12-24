import os
import stat

import pytest

from filewatch import baseline, cli

KEY = bytes(range(32))  # a fake key, so that no real one is ever committed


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
def filewatch(capsys, monkeypatch):
    monkeypatch.setenv("FILEWATCH_KEY", KEY.hex())

    def _filewatch(*args):
        code = cli.main([str(arg) for arg in args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _filewatch


@pytest.fixture
def run(filewatch):
    return lambda *args: filewatch("baseline", *args)


def leftovers(output):
    return [path.name for path in output.parent.glob(".filewatch-*")]


def test_writes_a_private_baseline(run, folder, output):
    code, out, _ = run(folder, "-o", output)

    assert code == cli.EXIT_OK
    assert "files 1 (14 bytes), symlinks 1, special 0" in out
    assert stat.S_IMODE(output.stat().st_mode) == 0o600
    document = baseline.load(output, KEY)
    assert document["root"] == str(folder)
    file, link = document["entries"]
    assert set(file) == {"path", "kind", "mode", "uid", "gid", "size", "sha256"}
    assert (link["path"], link["target"]) == ("link", "app.conf")
    assert "sha256" not in link
    assert leftovers(output) == []


def test_same_folder_gives_the_same_entries(run, folder, output):
    run(folder, "-o", output)
    first = baseline.load(output, KEY)["entries"]
    run(folder, "-o", output, "--force")
    assert baseline.load(output, KEY)["entries"] == first


def test_empty_file_keeps_its_size_of_zero(run, folder, output):
    (folder / "app.conf").write_text("")
    run(folder, "-o", output)
    assert baseline.load(output, KEY)["entries"][0]["size"] == 0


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
    document = baseline.load(output, KEY)
    assert document["root"] == str(folder)
    assert len(document["entries"]) == 2


@pytest.mark.parametrize("name", [b"caf\xe9", "naïve-名前".encode(), b"two\nlines", b'quo"te'])
def test_strange_file_names_survive_in_the_baseline(run, folder, output, name):
    try:
        (folder / os.fsdecode(name)).touch()
    except OSError:
        pytest.skip("this file system refuses the name")
    assert run(folder, "-o", output)[0] == cli.EXIT_OK
    paths = [entry["path"] for entry in baseline.load(output, KEY)["entries"]]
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
    text = cli.describe_problems(problems, "no baseline was written")
    assert text.startswith("50 item(s)")
    assert "and 30 more" in text


def test_verify_accepts_an_untouched_baseline(filewatch, run, folder, output):
    run(folder, "-o", output)
    code, out, _ = filewatch("verify", output)
    assert code == cli.EXIT_OK
    assert "Signature is valid. 2 items" in out


def test_verify_refuses_an_edited_baseline(filewatch, run, folder, output):
    # The attack: change a file, then put its new hash in the baseline to hide it.
    run(folder, "-o", output)
    old_hash = baseline.load(output, KEY)["entries"][0]["sha256"]
    output.write_text(output.read_text().replace(old_hash, "0" * 64))
    code, out, err = filewatch("verify", output)
    assert code == cli.EXIT_UNTRUSTED
    assert out == ""
    assert "wrong signature" in err


def test_verify_refuses_another_key(filewatch, run, folder, output, monkeypatch):
    run(folder, "-o", output)
    monkeypatch.setenv("FILEWATCH_KEY", "ab" * 32)
    assert filewatch("verify", output)[0] == cli.EXIT_UNTRUSTED


def test_missing_baseline_is_not_a_pass(filewatch, output):
    code, _, err = filewatch("verify", output)
    assert code == cli.EXIT_INCOMPLETE
    assert "No such file" in err


def test_key_file_is_used_before_the_environment(filewatch, folder, output, tmp_path):
    key_file = tmp_path / "key"
    key_file.write_text("cd" * 32 + "\n")
    key_file.chmod(0o600)
    assert filewatch("baseline", folder, "-o", output, "--key-file", key_file)[0] == cli.EXIT_OK
    assert filewatch("verify", output, "--key-file", key_file)[0] == cli.EXIT_OK
    assert filewatch("verify", output)[0] == cli.EXIT_UNTRUSTED


def test_no_key_means_no_baseline(run, folder, output, monkeypatch):
    monkeypatch.delenv("FILEWATCH_KEY")
    code, _, err = run(folder, "-o", output)
    assert code == cli.EXIT_USAGE
    assert "no key" in err
    assert not output.exists()


@pytest.mark.parametrize("option", ["--key", "--key-file", ""])
def test_a_key_typed_as_an_argument_is_not_printed(filewatch, folder, output, option):
    typed = "ef" * 32
    args = [option, typed] if option else [typed]
    code, out, err = filewatch("baseline", folder, "-o", output, *args)
    assert code == cli.EXIT_USAGE
    assert typed not in out + err


def test_the_key_is_not_in_the_baseline_or_the_output(filewatch, run, folder, output):
    _, first_out, first_err = run(folder, "-o", output)
    _, out, err = filewatch("verify", output)
    assert KEY.hex() not in first_out + first_err + out + err + output.read_text()


def test_a_baseline_too_big_to_read_back_is_not_written(run, folder, output, monkeypatch):
    # Otherwise the user would find out only on the day the baseline is needed.
    monkeypatch.setattr(baseline, "MAX_BASELINE_BYTES", 100)
    code, _, err = run(folder, "-o", output)
    assert code == cli.EXIT_INCOMPLETE
    assert "too large" in err
    assert not output.exists()
    assert leftovers(output) == []
