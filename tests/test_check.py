import pytest

import selsudo.check as check_module
from selsudo.check import (
    LOGIN_CONTEXTS,
    Facts,
    evaluate,
    off_args,
    parse_defaults,
    parse_selinux_config,
    parse_semanage_logins,
    parse_semanage_users,
    read_enforce,
    sudoers_defaults_lines,
    sudoers_files,
    sudoers_role_lines,
)

CFG = {
    "module": "selsudo_myapp", "source": "myapp.yaml",
    "roles": [{"name": "appadmin", "role": "appadmin_r", "domain": "appadmin_t", "user": "appadmin_u",
               "group": "myapp-admins"}],
    "labels": [{"path": "/etc/myapp", "tree": True, "type": "selsudo_etc_myapp_t", "new": True}],
}


def healthy(**kw):
    f = Facts(
        modules={"selsudo_login", "selsudo_login_guard", "selsudo_role_guard", "selsudo_myapp"},
        seusers={"appadmin_u": ["selsudo_login_r", "appadmin_r"], "staff_u": ["staff_r", "sysadm_r"]},
        logins={"%myapp-admins": "appadmin_u", "root": "unconfined_u", "__default__": "unconfined_u"},
        contexts={"appadmin_u": LOGIN_CONTEXTS},
        labels={"/etc/myapp": ("selsudo_etc_myapp_t", "selsudo_etc_myapp_t")},
        members={"myapp-admins": {"alice"}},
        enforce="enforcing",
        config_modes=["enforcing"],
        permissive={"dhcpc_hook_t", "bootupd_t"},  # builtin permissive types, not selsudo's
        sudoers_defaults=[("/etc/selsudo/sudoers.d/selsudo_myapp_appadmin_myapp_admins",
                           "Defaults:%myapp-admins role=appadmin_r, type=appadmin_t")],
    )
    for k, v in kw.items():
        setattr(f, k, v)
    return f


def levels(f, cfg=CFG):
    res = evaluate([cfg], f)
    return [(lv, m) for lv, m in res if lv != "OK"]


def test_healthy_server_has_no_findings():
    assert levels(healthy()) == []


def test_login_without_guard():
    out = levels(healthy(modules={"selsudo_login", "selsudo_myapp"}))
    assert any(lv == "ERROR" and "without selsudo_login_guard" in m for lv, m in out)


def test_missing_group_mapping():
    out = levels(healthy(logins={}))
    assert any(lv == "ERROR" and "group myapp-admins is mapped to nothing" in m for lv, m in out)


def test_admin_role_in_selsudo_user():
    out = levels(healthy(seusers={"appadmin_u": ["selsudo_login_r", "appadmin_r", "unconfined_r"]}))
    assert any("unrestricted root" in m for _, m in out)


def test_explicit_mapping_overrides_group():
    f = healthy()
    f.logins["alice"] = "unconfined_u"
    out = levels(f)
    assert any(lv == "WARN" and "alice is in myapp-admins but mapped to unconfined_u" in m for lv, m in out)


def test_member_of_two_role_groups():
    cfg = dict(CFG, roles=CFG["roles"] + [{"name": "applog", "role": "applog_r", "domain": "applog_t",
                                           "user": "applog_u", "group": "logs"}])
    f = healthy(members={"myapp-admins": {"alice"}, "logs": {"alice"}})
    f.seusers["applog_u"] = ["selsudo_login_r", "applog_r"]
    f.logins["%logs"] = "applog_u"
    f.contexts["applog_u"] = LOGIN_CONTEXTS
    assert any("several role groups" in m for _, m in levels(f, cfg))


def test_sudoers_role_for_unmapped_subject():
    f = healthy(sudoers_role_lines=[("/etc/sudoers.d/x", "%myapp-admins ALL=(root) ROLE=appadmin_r ALL"),
                                    ("/etc/sudoers.d/x", "bob ALL=(root) ROLE=appadmin_r ALL"),
                                    ("/etc/sudoers.d/x", "%other ALL=(root) ROLE=appadmin_r ALL")])
    out = levels(f)
    assert [m.split(":")[1].strip().split(",")[0] for _, m in out] == ["ROLE= for bob", "ROLE= for %other"]
    # Unrestricted root through sudo -r unconfined_r: an error, so the exit code says so.
    assert {lv for lv, _ in out} == {"ERROR"}


def test_label_from_another_rule_and_stale_label():
    out = levels(healthy(labels={"/etc/myapp": ("etc_t", "thirdparty_conf_t")}))
    assert any(lv == "ERROR" and "rule gives thirdparty_conf_t" in m for lv, m in out)
    assert any(lv == "WARN" and "restorecon" in m for lv, m in out)


def test_wrong_contexts_file():
    out = levels(healthy(contexts={"appadmin_u": None}))
    assert any("members cannot log in" in m for _, m in out)


def test_parsers():
    users = parse_semanage_users(
        "appadmin_u      user       s0         s0-s0:c0.c1023                 selsudo_login_r appadmin_r\n"
        "staff_u         user       s0         s0-s0:c0.c1023                 staff_r sysadm_r system_r unconfined_r\n")
    assert users["appadmin_u"] == ["selsudo_login_r", "appadmin_r"]
    logins = parse_semanage_logins("%myapp-admins        appadmin_u           s0-s0:c0.c1023       *\n"
                                   "root                 unconfined_u         s0-s0:c0.c1023       *\n")
    assert logins == {"%myapp-admins": "appadmin_u", "root": "unconfined_u"}
    lines = sudoers_role_lines("f", "# ROLE= comment\nDefaults role=x_r\n%g ALL=(root) \\\n  ROLE=a_r ALL\n"
                                    "alice ALL=(ALL) ALL\n")
    assert lines == [("f", "%g ALL=(root)    ROLE=a_r ALL")]


def test_stale_mapping_to_selsudo_user():
    # A renamed group: the old mapping still points at the role's SELinux user.
    logins = {"%myapp-admins": "appadmin_u", "%old-admins": "appadmin_u", "%stray": "user_u"}
    out = levels(healthy(logins=logins))
    assert [m for lv, m in out if lv == "WARN"] == [
        ("%old-admins is mapped to appadmin_u, but no role file maps it there (renamed group or removed "
         "role?); remove it with semanage login -d %old-admins")]


def test_sudoers_files_follow_includes_like_sudo(tmp_path):
    main = tmp_path / "sudoers"
    d, extra = tmp_path / "sudoers.d", tmp_path / "selsudo.d"
    d.mkdir()
    extra.mkdir()
    main.write_text(f"root ALL=(ALL) ALL\n@includedir {d}\n# includedir /nowhere (a comment)\n")
    (d / "a").write_text(f"#includedir {extra}\n#include ../more\n")
    (d / "skip.conf").write_text("ignored: contains a dot\n")
    (d / "skip~").write_text("ignored: ends in ~\n")
    (tmp_path / "more").write_text("")
    (extra / "selsudo_myapp").write_text("%g ALL=(root) ROLE=r TYPE=t ALL\n")
    (extra / "loop").write_text(f"#include {main}\n")
    got = sudoers_files(str(main))
    assert got == [str(main), str(d / "a"), str(extra / "loop"), str(extra / "selsudo_myapp"),
                   str(d / ".." / "more")]


def test_role_guard_missing():
    out = levels(healthy(modules={"selsudo_login", "selsudo_login_guard", "selsudo_myapp"}))
    assert any(lv == "ERROR" and "selsudo_role_guard is not installed" in m for lv, m in out)


def test_sudo_conf_label():
    assert any(lv == "WARN" and "/etc/sudo.conf: labeled etc_t" in m for lv, m in levels(healthy(sudo_conf="etc_t")))
    assert levels(healthy(sudo_conf="selsudo_sudo_conf_t")) == []


def test_forced_build_is_reported():
    cfg = dict(CFG, forced=["roles/a/files/0: /etc/shadow keeps its type shadow_t, accepted with --force."])
    assert levels(healthy(), cfg) == [
        ("WARN", ("selsudo_myapp (myapp.yaml) was built with --force: roles/a/files/0: /etc/shadow keeps its "
                  "type shadow_t, accepted with --force."))]


def test_deny_guard_missing_with_a_full_root_role():
    cfg = dict(CFG, roles=[dict(CFG["roles"][0], full_root=True)])
    out = levels(healthy(), cfg)
    assert any(lv == "ERROR" and "selsudo_deny_guard is not installed" in m for lv, m in out)
    assert levels(healthy(modules=healthy().modules | {"selsudo_deny_guard"}), cfg) == []


# SELinux itself: sudo runs a role's commands as root, so a server that does not enforce gives every role root.

@pytest.mark.parametrize("mode, fix", [("permissive", "setenforce 1"), ("disabled", "then a reboot")])
def test_not_enforcing_is_an_error(mode, fix):
    got = levels(healthy(enforce=mode))
    assert len(got) == 1 and got[0][0] == "ERROR"
    assert f"SELinux is {mode}" in got[0][1] and "unrestricted root" in got[0][1] and fix in got[0][1]


@pytest.mark.parametrize("modes", [["permissive"], ["disabled"], ["enforcing", "permissive"]])
def test_config_not_enforcing_after_reboot(modes):
    got = levels(healthy(config_modes=modes))
    assert [lv for lv, _ in got] == ["ERROR"] and "after the next reboot" in got[0][1]


def test_config_without_selinux_line():
    assert "no SELINUX= line" in levels(healthy(config_modes=[]))[0][1]


def test_unreadable_mode_reported_once_as_gather_error():
    # None means gather() could not read it and already added an error of its own.
    assert levels(healthy(enforce=None, config_modes=None)) == []


def test_permissive_role_domain_and_login_domain():
    msgs = [m for _, m in levels(healthy(permissive={"appadmin_t", "selsudo_login_t", "bootupd_t"}))]
    assert len(msgs) == 2
    assert any("appadmin_t is a permissive domain: role appadmin" in m for m in msgs)
    assert any("selsudo_login_t is a permissive domain" in m for m in msgs)


def test_boot_args_reported():
    got = levels(healthy(boot_args={"/boot/loader/entries/x.conf": ["selinux=0"]}))
    assert got == [("ERROR", got[0][1])] and "/boot/loader/entries/x.conf sets selinux=0" in got[0][1]


def test_parse_selinux_config():
    text = ("# SELINUX=disabled in a comment\nSELINUX=enforcing\nSELINUXTYPE=targeted\n"
            " SELINUX = 'Permissive' # x\n")
    assert parse_selinux_config(text) == ["enforcing", "permissive"]
    assert parse_selinux_config("SELINUXTYPE=targeted\n") == []


def test_off_args():
    assert off_args("title x\noptions root=UUID=1 selinux=0 quiet\n", ("options",)) == ["selinux=0"]
    grub = ('GRUB_TIMEOUT=5\nGRUB_CMDLINE_LINUX="crashkernel=auto enforcing=0"\n'
            'GRUB_CMDLINE_LINUX_DEFAULT=""\n')
    assert off_args(grub, ("GRUB_CMDLINE_LINUX",)) == ["enforcing=0"]
    assert off_args("options selinux=1 enforcing=1 xselinux=0\n", ("options",)) == []
    assert off_args("# options selinux=0\n", ("options",)) == []


def test_read_enforce(tmp_path):
    p = tmp_path / "enforce"
    p.write_text("1", encoding="ascii")
    assert read_enforce(str(p)) == "enforcing"
    p.write_text("0", encoding="ascii")
    assert read_enforce(str(p)) == "permissive"
    assert read_enforce(str(tmp_path / "missing")) == "disabled"


def _gather_labels(monkeypatch, xattr_error):
    """gather() with every command failing and the label of /etc/myapp raising xattr_error."""
    def fail(cmd):
        raise check_module.subprocess.CalledProcessError(1, cmd)

    def getxattr(path, name):
        raise xattr_error

    monkeypatch.setattr(check_module, "_run", fail)
    monkeypatch.setattr(check_module.os, "getxattr", getxattr)
    return check_module.gather([CFG])


def test_missing_file_is_reported_as_not_created_yet(monkeypatch):
    f = _gather_labels(monkeypatch, FileNotFoundError(2, "No such file"))
    assert not any("cannot read the label" in e for e in f.errors)
    assert f.labels["/etc/myapp"][0] is None


def test_unreadable_label_is_an_error_not_missing(monkeypatch):
    f = _gather_labels(monkeypatch, PermissionError(13, "Permission denied"))
    assert any(e.startswith("cannot read the label of /etc/myapp") for e in f.errors)
    res = evaluate([CFG], f)
    assert not any("/etc/myapp: does not exist yet" in m for _, m in res)
    assert any(lv == "ERROR" and "cannot read the label of /etc/myapp" in m for lv, m in res)


def test_failed_rule_lookup_is_an_error(monkeypatch):
    f = _gather_labels(monkeypatch, FileNotFoundError(2, "No such file"))
    assert any(e.startswith("cannot look up the file context rule for /etc/myapp") for e in f.errors)
    assert not any("/etc/myapp" in m for lv, m in evaluate([CFG], f) if lv == "OK")


@pytest.mark.parametrize("content", ["{not json", "[]", '{"roles": []}'])
def test_unusable_check_file_is_an_error_line(tmp_path, capsys, content):
    p = tmp_path / "selsudo_x.json"
    p.write_text(content, encoding="utf-8")
    assert check_module.main([str(p)]) == 1
    out = capsys.readouterr().out
    assert out.startswith(f"ERROR {p}: not a usable check file") and "Traceback" not in out


def test_missing_check_file_is_an_error_line(tmp_path, capsys):
    assert check_module.main([str(tmp_path / "nosuch.json")]) == 1
    assert capsys.readouterr().out.startswith("ERROR ")


# The group's Defaults line (0.9.0): every sudo rule of the members runs in the role.

def test_missing_defaults_line_is_an_error():
    out = levels(healthy(sudoers_defaults=[]))
    assert [lv for lv, m in out if "Defaults:%myapp-admins" in m] == ["ERROR"]
    assert any("without ROLE= are denied" in m for _, m in out)


def test_defaults_line_for_another_role_is_reported():
    lines = [("a", "Defaults:%myapp-admins role=appadmin_r, type=appadmin_t"),
             ("b", "Defaults:%myapp-admins role=other_r, type=other_t")]
    out = levels(healthy(sudoers_defaults=lines))
    assert [(lv, m.split(":")[0]) for lv, m in out] == [("WARN", "b")]


def test_defaults_not_read_reports_nothing():
    out = evaluate([CFG], healthy(sudoers_defaults=None))
    assert not any("Defaults" in m or "runs in appadmin_t" in m for _, m in out)


def test_defaults_parsers():
    text = ("Defaults env_reset\nDefaults:%a role=a_r, type=a_t\n# Defaults:%c role=c_r\n"
            "Defaults:%b,bob \\\n  type=b_t, !requiretty\nDefaults:alice timestamp_timeout=0\n")
    lines = sudoers_defaults_lines("f", text)
    assert [ln for _, ln in lines] == ["Defaults:%a role=a_r, type=a_t", "Defaults:%b,bob    type=b_t, !requiretty"]
    assert parse_defaults(lines[0][1]) == (["%a"], {"role": "a_r", "type": "a_t"})
    assert parse_defaults(lines[1][1]) == (["%b", "bob"], {"type": "b_t"})


def test_generated_defaults_line_satisfies_check():
    # What generate writes is what check looks for.
    from selsudo.model import from_dict
    r = from_dict({"name": "myapp", "roles": {"appadmin": {
        "group": "myapp-admins", "files": [{"path": "/etc/myapp(/.*)?", "access": "read"}]}}}).roles[0]
    text = r.sudoers("selsudo_myapp")
    out = levels(healthy(sudoers_defaults=sudoers_defaults_lines("f", text)))
    assert out == []


def test_permissive_sudo_domain_is_an_error():
    out = levels(healthy(permissive={"selsudo_login_sudo_t"}))
    assert [lv for lv, _ in out] == ["ERROR"] and "selsudo_login_sudo_t is a permissive domain" in out[0][1]


def test_member_who_is_also_in_another_mapped_group():
    # Only one group mapping counts at login. If it is the other one, the member is not confined.
    f = healthy(members={"myapp-admins": {"alice", "bob"}, "itstaff": {"alice", "carol"}})
    f.logins["%itstaff"] = "staff_u"
    out = levels(f)
    assert len(out) == 1 and out[0][0] == "WARN"
    assert "alice is in myapp-admins and also in itstaff, which is mapped to staff_u" in out[0][1]


def test_gather_reads_the_members_of_every_mapped_group(monkeypatch):
    out = {"login": "%myapp-admins appadmin_u s0 *\n%itstaff staff_u s0 *\nroot unconfined_u s0 *\n"}
    monkeypatch.setattr(check_module, "_run", lambda cmd: out.get(cmd[1], ""))
    monkeypatch.setattr(check_module, "_members", lambda group: {f"member-of-{group}"})
    monkeypatch.setattr(check_module, "sudoers_files", list)
    f = check_module.gather([dict(CFG, labels=[])])
    assert f.members == {"myapp-admins": {"member-of-myapp-admins"}, "itstaff": {"member-of-itstaff"}}
