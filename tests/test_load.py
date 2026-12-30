"""Reading a role file from disk: what is refused before its content is looked at. The reviewer must see the
same file as the parser, and a small file must not become a large one."""

import pytest

from selsudo.lint import LintError, read_absent
from selsudo.model import MAX_FILE, RoleFileError, load
from selsudo.web import lint_dir

GOOD = """\
name: test
roles:
  admin:
    group: admins
    services:
      - {unit: nginx.service, allow: [status]}
"""


def write(tmp_path, text, name="test.yaml"):
    p = tmp_path / name
    p.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))
    return p


def refused(path):
    with pytest.raises(RoleFileError) as e:
        load(path)
    return "\n".join(e.value.problems)


def symlink(link, target):
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("this account may not create symlinks (Windows)")


@pytest.mark.parametrize("text", [
    GOOD, GOOD.replace("\n", "\r\n"), "\ufeff" + GOOD, "# å, 日本 and\ta tab\n" + GOOD])
def test_ordinary_files_load(tmp_path, text):
    assert [r.name for r in load(write(tmp_path, text)).roles] == ["admin"]


# A line break the reviewer's tool does not show would hide a role in a comment. The others hide or reorder text.
@pytest.mark.parametrize("char", [
    "\r", "\x85", "\u2028", "\u2029", "\x00", "\x0b", "\x0c", "\x1b", "\x7f",
    "\u202e", "\u2066", "\u200b", "\u200f", "\u00ad", "\ufeff", "\U000e0041"])
def test_hidden_characters_refused(tmp_path, char):
    got = refused(write(tmp_path, GOOD + f"# an example:{char}  other:\n"))
    assert f"line 7: the character U+{ord(char):04X}" in got


def test_hidden_role_is_not_loaded(tmp_path):
    hidden = "# not used:\n  other:\n    group: users\n    full_root: true\n    deny: [/etc/motd]".replace("\n", "\u2028")
    assert "line 7: the character U+2028" in refused(write(tmp_path, GOOD + hidden + "\n"))


@pytest.mark.parametrize("extra, line, key", [
    ("roles: {}\n", 7, "roles"),
    ("  admin:\n    group: others\n", 7, "admin"),
    ("    group: others\n", 7, "group"),
    ("    \"group\": others\n", 7, "group"),
])
def test_repeated_key_refused(tmp_path, extra, line, key):
    got = refused(write(tmp_path, GOOD + extra))
    assert f"'{key}' appears twice" in got and f"line {line}," in got


@pytest.mark.parametrize("extra", [
    "    commands: &a [/usr/bin/less]\n    logs: *a\n",
    "    commands: &a [/usr/bin/less]\n",
    "    <<: {logs: [journal]}\n",
])
def test_aliases_anchors_and_merge_keys_refused(tmp_path, extra):
    assert "aliases, anchors and merge keys" in refused(write(tmp_path, GOOD + extra))


def test_large_file_refused(tmp_path):
    fill = "# " + "x" * 97 + "\n"
    text = GOOD + fill * ((MAX_FILE - len(GOOD)) // len(fill))
    load(write(tmp_path, text))
    assert "larger than" in refused(write(tmp_path, text + fill))


def test_unreadable_content_is_a_problem_not_a_crash(tmp_path):
    assert "not UTF-8" in refused(write(tmp_path, b"name: \xff\n"))
    assert "nested too deeply" in refused(write(tmp_path, "[" * 20000))
    assert "test.yaml" in refused(write(tmp_path, "name: 2026-99-99\n"))


def test_only_regular_files(tmp_path):
    (tmp_path / "dir.yaml").mkdir()
    assert "not a regular file" in refused(tmp_path / "dir.yaml")


def test_symlinked_role_file_refused(tmp_path):
    secret = write(tmp_path, "SECRET KEY\n", "key")
    symlink(tmp_path / "x.yaml", secret)
    assert "not a regular file" in refused(tmp_path / "x.yaml")
    ok, output = lint_dir(tmp_path)
    assert not ok and "not a regular file" in output and "SECRET" not in output


def test_symlinked_absent_list_refused(tmp_path):
    write(tmp_path, GOOD)
    symlink(tmp_path / "absent.txt", write(tmp_path, "SECRET\n", "key"))
    ok, output = lint_dir(tmp_path)
    assert not ok and "not a regular file" in output and "SECRET" not in output


def test_dangling_absent_link_is_not_an_empty_list(tmp_path):
    symlink(tmp_path / "absent.txt", tmp_path / "gone")
    with pytest.raises(LintError, match="not a regular file"):
        read_absent(tmp_path / "absent.txt")


def test_hidden_characters_in_the_absent_list_refused(tmp_path):
    with pytest.raises(LintError, match=r"line 1: the character U\+2028"):
        read_absent(write(tmp_path, "# leaving:\u2028web\n", "absent.txt"))
