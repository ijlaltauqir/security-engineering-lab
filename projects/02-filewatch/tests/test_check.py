"""The check command from start to end: make a baseline, attack the folder, check it."""

import json
import os
import time

import pytest

from filewatch import cli, scan

KEY = "ab" * 32  # a fake key, so that no real one is ever committed


@pytest.fixture
def run(capsys, monkeypatch):
    monkeypatch.setenv("FILEWATCH_KEY", KEY)

    def _run(*args):
        code = cli.main([str(arg) for arg in args])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return _run


@pytest.fixture
def site(tmp_path):
    root = tmp_path / "site"
    (root / "logs").mkdir(parents=True)
    (root / "app.conf").write_text("debug = false\n")
    (root / "deploy.sh").write_text("echo deploy\n")
    (root / "deploy.sh").chmod(0o755)
    (root / "logs" / "app.log").write_text("started\n")
    (root / "current").symlink_to("app.conf")
    return root


@pytest.fixture
def saved(run, site, tmp_path):
    path = tmp_path / "site.baseline"
    assert run("baseline", site, "-o", path)[0] == cli.EXIT_OK
    return path


@pytest.fixture
def make_unreadable(monkeypatch):
    """Permission bits do not stop root, so the error is made here instead."""

    def _make_unreadable(name):
        real_open = os.open

        def failing_open(path, *args, **kwargs):
            if path == name:
                raise PermissionError(13, "Permission denied", path)
            return real_open(path, *args, **kwargs)

        monkeypatch.setattr(scan.os, "open", failing_open)

    return _make_unreadable


def test_untouched_folder_passes(run, saved):
    code, out, err = run("check", saved)
    assert (code, err) == (cli.EXIT_OK, "")
    assert "0 change(s) found" in out


def test_every_kind_of_change_is_reported(run, site, saved):
    (site / "shell.php").write_text("evil")
    (site / "app.conf").write_text("debug = true\n")
    (site / "deploy.sh").chmod(0o4777)
    (site / "logs" / "app.log").unlink()
    (site / "current").unlink()
    (site / "current").symlink_to("/etc/passwd")

    code, out, _ = run("check", saved)

    assert code == cli.EXIT_CHANGED
    assert out.splitlines()[1:] == [
        "  modified     'app.conf': size 14 -> 13, new content",
        "  modified     'current': target 'app.conf' -> '/etc/passwd'",
        "  permissions  'deploy.sh': mode '0755' -> '4777'",
        "  removed      'logs/app.log'",
        "  added        'shell.php'",
        "5 change(s) found",
    ]


def test_file_replaced_by_a_symlink_says_so(run, site, saved):
    (site / "app.conf").unlink()
    (site / "app.conf").symlink_to("/etc/passwd")
    _, out, _ = run("check", saved)
    assert "modified     'app.conf': kind 'file' -> 'symlink'" in out
    assert "target None -> '/etc/passwd'" in out


def test_same_size_and_old_date_do_not_hide_an_edit(run, site, saved):
    config = site / "app.conf"
    before = config.stat()
    config.write_text("debug = fals3\n")
    os.utime(config, ns=(before.st_atime_ns, before.st_mtime_ns))
    after = config.stat()
    assert (after.st_size, after.st_mtime_ns) == (before.st_size, before.st_mtime_ns)

    code, out, _ = run("check", saved)
    assert code == cli.EXIT_CHANGED
    assert "'app.conf': new content" in out


def test_edited_baseline_is_refused_before_the_folder_is_scanned(run, site, saved, monkeypatch):
    (site / "app.conf").write_text("debug = true\n")
    saved.write_text(saved.read_text().replace("app.conf", "app.c0nf"))
    monkeypatch.setattr(cli, "scan", lambda _: pytest.fail("used an untrusted baseline"))
    code, out, err = run("check", saved)
    assert (code, out) == (cli.EXIT_UNTRUSTED, "")
    assert "wrong signature" in err


def test_unreadable_file_is_incomplete_and_not_removed(run, saved, make_unreadable):
    make_unreadable("app.conf")
    code, out, err = run("check", saved)
    assert code == cli.EXIT_INCOMPLETE
    assert "0 change(s) found" in out
    assert "the check is incomplete" in err
    assert "'app.conf': Permission denied" in err


def test_changes_are_still_shown_when_the_check_is_incomplete(run, site, saved, make_unreadable):
    (site / "shell.php").write_text("evil")
    make_unreadable("app.conf")
    code, out, _ = run("check", saved)
    assert code == cli.EXIT_INCOMPLETE
    assert "added        'shell.php'" in out


def test_missing_folder_is_not_a_pass(run, site, saved):
    site.rename(site.with_name("moved"))
    code, out, err = run("check", saved)
    assert (code, out) == (cli.EXIT_INCOMPLETE, "")
    assert "cannot scan" in err


def test_folder_swapped_for_a_symlink_to_a_clean_copy_is_refused(run, site, saved):
    # The attack: keep a clean copy, and point the checker at it.
    site.rename(site.with_name("clean-copy"))
    site.symlink_to("clean-copy")
    assert run("check", saved)[0] == cli.EXIT_INCOMPLETE


def test_ignored_changes_are_counted(run, site, saved):
    (site / "logs" / "app.log").write_text("started\nstopped\n")
    assert run("check", saved)[0] == cli.EXIT_CHANGED

    code, out, _ = run("check", saved, "--ignore", "logs")
    assert code == cli.EXIT_OK
    assert "0 change(s) found" in out
    assert "1 result(s) hidden by --ignore" in out


def test_ignore_does_not_hide_other_changes(run, site, saved):
    (site / "logs" / "app.log").write_text("more\n")
    (site / "logs" / "shell.php").write_text("evil")
    code, out, _ = run("check", saved, "--ignore", "logs/*.log", "--ignore", "**/*.tmp")
    assert code == cli.EXIT_CHANGED
    assert "'logs/shell.php'" in out
    assert "app.log" not in out


def test_log_that_changes_during_the_scan_can_be_ignored(run, site, saved, monkeypatch):
    log = site / "logs" / "app.log"
    log_id = log.stat().st_ino
    real_read = os.read

    def racing_read(fd, size):
        data = real_read(fd, size)
        if os.fstat(fd).st_ino == log_id:
            time.sleep(0.02)  # file times tick every few milliseconds
            with log.open("a") as handle:
                handle.write("busy\n")
        return data

    monkeypatch.setattr(scan.os, "read", racing_read)
    assert run("check", saved)[0] == cli.EXIT_INCOMPLETE
    code, out, err = run("check", saved, "--ignore", "logs/app.log")
    assert (code, err) == (cli.EXIT_OK, "")
    assert "1 result(s) hidden" in out


@pytest.mark.parametrize("pattern", ["*", "**/*"])
def test_ignoring_everything_cannot_hide_an_unreadable_folder(run, saved, monkeypatch, pattern):
    def failing_listdir(fd):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(scan.os, "listdir", failing_listdir)
    assert run("check", saved, "--ignore", pattern)[0] == cli.EXIT_INCOMPLETE


def test_bad_pattern_is_a_usage_error(run, saved):
    code, out, err = run("check", saved, "--ignore", "/srv/logs")
    assert (code, out) == (cli.EXIT_USAGE, "")
    assert "inside the watched folder" in err


def test_json_output(run, site, saved):
    (site / "app.conf").write_text("debug = true\n")
    (site / "shell.php").write_text("evil")
    (site / "logs" / "app.log").unlink()

    code, out, _ = run("check", saved, "--json", "--ignore", "logs")

    report = json.loads(out)
    assert code == cli.EXIT_CHANGED
    assert (report["status"], report["root"], report["ignored"]) == ("changed", str(site), 1)
    modified, added = report["changes"]
    assert (modified["change"], modified["path"]) == ("modified", "app.conf")
    assert (modified["before"]["size"], modified["after"]["size"]) == (14, 13)
    assert modified["before"]["sha256"] != modified["after"]["sha256"]
    assert (added["change"], added["before"]) == ("added", None)


def test_json_status_for_a_pass_and_for_an_incomplete_check(run, saved, make_unreadable):
    code, out, _ = run("check", saved, "--json")
    assert (code, json.loads(out)["status"]) == (cli.EXIT_OK, "unchanged")

    make_unreadable("app.conf")
    code, out, _ = run("check", saved, "--json")
    report = json.loads(out)
    assert (code, report["status"]) == (cli.EXIT_INCOMPLETE, "incomplete")
    assert report["problems"] == [{"path": "app.conf", "reason": "Permission denied"}]


@pytest.mark.parametrize("options", [[], ["--json"]])
def test_names_and_link_targets_cannot_fake_output(run, site, saved, options):
    # Printed raw, these would erase the line and claim that nothing was found.
    evil = "\x1b[2K\r0 change(s) found\n"
    (site / evil).touch()
    (site / "current").unlink()
    (site / "current").symlink_to(evil)
    code, out, _ = run("check", saved, *options)
    assert code == cli.EXIT_CHANGED
    assert "\x1b" not in out
    assert "\r" not in out
    assert "0 change(s) found" not in out.splitlines()


def test_name_that_is_not_utf8_is_reported(run, site, saved):
    try:
        (site / os.fsdecode(b"caf\xe9.php")).touch()
    except OSError:
        pytest.skip("this file system refuses the name")
    assert "'caf\\udce9.php'" in run("check", saved)[1]
    path = json.loads(run("check", saved, "--json")[1])["changes"][0]["path"]
    assert os.fsencode(path) == b"caf\xe9.php"
