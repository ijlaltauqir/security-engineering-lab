import pytest


@pytest.fixture(autouse=True)
def _empty_folder(tmp_path, monkeypatch):
    # The examples in the README make a file in the current folder.
    monkeypatch.chdir(tmp_path)
