import json

import pytest

from selsudo.cli import main
from selsudo.lint import Entry, LintError, lint, read_absent, read_entry, unresolved_groups


def entry(name, groups=(), roles=(), relabel=()):
    return Entry(name, f"{name}.yaml", list(groups), list(roles), list(relabel))


def problems(entries, absent=None):
    with pytest.raises(LintError) as e:
        lint(entries, absent)
    return e.value.problems


def write_role(tmp_path, file, name, role, group, path="/etc/myapp(/.*)?"):
    p = tmp_path / file
    p.write_text(f"name: {name}\nroles:\n  {role}:\n    group: {group}\n    files:\n"
                 f"      - {{path: \"{path}\", access: manage}}\n", encoding="utf-8")
    return p


def test_roles_list_sorted_with_absent():
    lines = lint([entry("ops", ["ops-admins"]), entry("myapp", ["myapp-admins"])], {"ops"})
    assert lines == ["myapp present", "ops absent"]


@pytest.mark.parametrize("a, b, item", [
    (entry("a", groups=["g"]), entry("b", groups=["g"]), "group g"),
    (entry("a", roles=["r"]), entry("b", roles=["r"]), "role r"),
    (entry("a", relabel=["/etc/x"]), entry("b", relabel=["/etc/x"]), "path /etc/x"),
])
def test_shared_item_refused(a, b, item):
    assert problems([a, b]) == [f"{item} is in both a.yaml and b.yaml"]


def test_same_name_refused():
    a, b = entry("x", ["g1"]), Entry("x", "other.yaml", ["g2"], [])
    assert "x.yaml and other.yaml have the same name x" in problems([a, b])


def test_absent_role_file_may_share_with_a_new_one():
    # The old file keeps its group until the targets have run; the clash is not reported meanwhile.
    assert lint([entry("old", ["g"]), entry("new", ["g"])], {"old"}) == ["new present", "old absent"]


def test_absent_name_without_role_file():
    assert problems([entry("a")], {"gone"}) == ["the absent list names gone, which no role file has"]


def test_every_problem_reported():
    got = problems([entry("a", ["g"], ["r"]), entry("b", ["g"], ["r"])], {"nope"})
    assert len(got) == 3


def test_read_absent_comments_and_missing_file(tmp_path):
    p = tmp_path / "absent.txt"
    p.write_text("old  # leaving\n\n# a comment\nolder other\n", encoding="utf-8")
    assert read_absent(p) == {"old", "older", "other"}
    assert read_absent(tmp_path / "none.txt") == set()
    assert read_absent(None) == set()


def test_read_entry_from_role_file_and_check_file(tmp_path):
    rf = write_role(tmp_path, "myapp.yaml", "myapp", "appadmin", "myapp-admins")
    e = read_entry(rf)
    assert (e.name, e.source, e.groups, e.roles, e.relabel) == (
        "myapp", "myapp.yaml", ["myapp-admins"], ["appadmin"], [])
    check = tmp_path / "check"
    check.mkdir()
    (check / "selsudo_myapp.json").write_text(json.dumps({"relabel": ["/etc/myapp"]}), encoding="utf-8")
    assert read_entry(rf, check).relabel == ["/etc/myapp"]


def test_read_entry_missing_check_file(tmp_path):
    rf = write_role(tmp_path, "myapp.yaml", "myapp", "appadmin", "myapp-admins")
    with pytest.raises(LintError, match="build it first"):
        read_entry(rf, tmp_path / "check")


def test_read_entry_ignores_refusals_for_safety(tmp_path):
    # /etc/shadow is refused by generate without --force; lint only looks across files.
    rf = write_role(tmp_path, "t.yaml", "t", "tadmin", "t-admins", path="/etc/shadow")
    assert read_entry(rf).groups == ["t-admins"]


def test_cli_writes_roles_list(tmp_path, capsys):
    a = write_role(tmp_path, "a.yaml", "a", "aadmin", "a-admins")
    b = write_role(tmp_path, "b.yaml", "b", "badmin", "b-admins", path="/etc/b(/.*)?")
    out = tmp_path / "out" / "roles.list"
    assert main(["lint", "--roles-list", str(out), str(a), str(b)]) == 0
    assert out.read_text(encoding="utf-8") == "a present\nb present\n"
    assert main(["lint", str(a), str(b)]) == 0
    assert capsys.readouterr().out == "a present\nb present\n"


def test_cli_reports_clash_and_bad_file(tmp_path, capsys):
    a = write_role(tmp_path, "a.yaml", "a", "aadmin", "shared")
    b = write_role(tmp_path, "b.yaml", "b", "badmin", "shared", path="/etc/b(/.*)?")
    out = tmp_path / "roles.list"
    assert main(["lint", "--roles-list", str(out), str(a), str(b)]) == 1
    assert "ERROR group shared is in both a.yaml and b.yaml" in capsys.readouterr().err
    assert not out.exists()
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: bad\n", encoding="utf-8")
    assert main(["lint", str(a), str(bad)]) == 1
    assert "ERROR bad.yaml:" in capsys.readouterr().err


def test_unresolved_groups_skips_absent_and_known(monkeypatch):
    import grp

    known = {"root", "myapp-admins"}

    def getgrnam(name):
        if name not in known:
            raise KeyError(name)
        return object()

    monkeypatch.setattr(grp, "getgrnam", getgrnam)
    entries = [entry("a", ["myapp-admins", "nosuch-admins"]), entry("old", ["gone-admins"])]
    assert unresolved_groups(entries, {"old"}) == ["nosuch-admins"]


def test_cli_resolve_groups_is_a_warning(tmp_path, capsys, monkeypatch):
    import grp

    monkeypatch.setattr(grp, "getgrnam", lambda name: (_ for _ in ()).throw(KeyError(name)))
    a = write_role(tmp_path, "a.yaml", "a", "aadmin", "a-admins")
    assert main(["lint", "--resolve-groups", str(a)]) == 0
    captured = capsys.readouterr()
    assert captured.out == "a present\n"
    assert "WARNING group a-admins is not known to this host's name service" in captured.err
    assert main(["lint", str(a)]) == 0 and "WARNING" not in capsys.readouterr().err


def test_generate_refuses_another_target(tmp_path, monkeypatch, capsys):
    # The policy is looked up and compiled with the build container's own: el10 output from el9 is wrong.
    from selsudo import cli
    rolefile = tmp_path / "x.yaml"
    rolefile.write_text("name: x\nroles:\n  a:\n    group: ga\n    files:\n"
                        "      - {path: /etc/myapp, access: read}\n", encoding="utf-8")
    monkeypatch.setattr(cli, "detect_target", lambda: "el9")
    assert main(["generate", "--target", "el10", str(rolefile), "-o", str(tmp_path / "out")]) == 1
    assert "--target el10, but this build container is el9" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()
