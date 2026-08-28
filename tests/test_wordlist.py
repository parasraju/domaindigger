import pytest

from domaindigger.utils.wordlist import load_wordlist


def test_load_wordlist_filters_blanks_and_comments(tmp_path):
    f = tmp_path / "wl.txt"
    f.write_text("# comment\n\nwww\n\nmail\n", encoding="utf-8")
    assert load_wordlist(str(f)) == ["www", "mail"]


def test_load_wordlist_missing_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_wordlist(str(tmp_path / "nope.txt"))
