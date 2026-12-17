import pytest

from selsudo.model import RoleFileError, from_dict, interface_risk, load, policy_warnings


def role(**kw):
    r = {"group": "devadmins", "files": [{"path": "/etc/myapp(/.*)?", "access": "manage"}]}
    r.update(kw)
    return {"name": "test", "roles": {"devadmin": r}}


def problems(data):
    with pytest.raises(RoleFileError) as e:
        from_dict(data)
    return "\n".join(e.value.problems)


def test_minimal_role():
    cfg = from_dict(role())
    r = cfg.roles[0]
    assert cfg.module == "selsudo_test"
    assert (r.role, r.domain, r.user, r.group) == ("devadmin_r", "devadmin_t", "devadmin_u", "devadmins")
    assert r.files[0].is_tree and r.files[0].base == "/etc/myapp"


def test_example_loads():
    from pathlib import Path
    cfg = load(Path(__file__).resolve().parents[1] / "examples" / "myapp.yaml")
    assert [r.name for r in cfg.roles] == ["appadmin", "applog"]


@pytest.mark.parametrize("path", [
    "/etc/shadow", "/etc/sudoers", "/etc/sudoers.d(/.*)?", "/etc/pam.d/sshd", "/root/x",
    "/home/alice/.ssh(/.*)?", "/srv/app/.ssh/authorized_keys", "/usr/bin/foo", "/usr/libexec/x",
    "/etc/selinux(/.*)?", "/etc/systemd/system/x.service", "/var/spool/cron(/.*)?", "/etc/cron.d/job",
    "/etc/puppetlabs/puppet/puppet.conf",
    # Read by root processes that can be made to run code.
    "/etc/sysconfig/myapp", "/etc/default/myapp", "/etc/logrotate.d/myapp", "/etc/yum.repos.d/x.repo",
    "/etc/dnf/dnf.conf", "/etc/pki/rpm-gpg/KEY", "/etc/rsyslog.d/myapp.conf", "/etc/bash_completion.d/x",
    "/etc/profile.d/myapp.sh",
    # Boot, kernel hooks, mounts, tuned, crypto policies, root's tools.
    "/etc/dracut.conf.d(/.*)?", "/etc/kernel/install.d/x", "/etc/fstab", "/etc/exports", "/etc/tuned(/.*)?",
    "/etc/crypto-policies(/.*)?", "/etc/gitconfig", "/etc/vimrc", "/etc/alternatives/python",
    "/var/lib/rpm(/.*)?",
])
def test_sensitive_paths_refused(path):
    assert "root outside the role" in problems(role(files=[{"path": path, "access": "read"}]))


@pytest.mark.parametrize("path", [
    # Outside the application roots, refused whatever the denylist says.
    "/usr/local/lib/python3.9/site-packages(/.*)?", "/usr/share/vim(/.*)?", "/usr/share/perl5/strict.pm",
    "/usr/local/share(/.*)?", "/run/systemd/system.control(/.*)?", "/run/udev/rules.d(/.*)?",
    "/usr/share/bash-completion(/.*)?", "/tmp/x", "/mnt/data(/.*)?",
])
def test_paths_outside_application_roots_refused(path):
    assert "is not below an application directory" in problems(role(files=[{"path": path, "access": "read"}]))


@pytest.mark.parametrize("path", ["/etc/myapp(/.*)?", "/opt/myapp(/.*)?", "/srv/myapp(/.*)?",
                                  "/var/lib/myapp(/.*)?", "/var/log/myapp(/.*)?", "/var/cache/myapp(/.*)?",
                                  "/var/spool/myapp(/.*)?", "/etc/myapp.conf"])
def test_application_paths_accepted(path):
    assert from_dict(role(files=[{"path": path, "access": "manage"}])).roles[0].files[0].path == path


@pytest.mark.parametrize("path", ["/etc(/.*)?", "/var/log(/.*)?", "/usr(/.*)?"])
def test_trees_containing_sensitive_or_system_paths_refused(path):
    assert problems(role(files=[{"path": path, "access": "read"}]))


@pytest.mark.parametrize("path", ["/etc/my*app", "/etc/myapp/../shadow", "etc/myapp", "/etc/myapp\n",
                                  "/etc/my app"])
def test_non_literal_paths_refused(path):
    assert problems(role(files=[{"path": path, "access": "read"}]))


def test_control_characters_in_description_refused():
    assert "description" in problems(role(description="x\n')\nallow devadmin_t shadow_t:file read;"))


@pytest.mark.parametrize("name", ["Dev", "dev-admin", "1dev", "selsudo_x", "a__b", "x" * 31])
def test_bad_role_names(name):
    data = role()
    data["roles"] = {name: data["roles"]["devadmin"]}
    assert problems(data)


@pytest.mark.parametrize("name", ["login", "login_guard", "selsudo"])
def test_reserved_module_names(name):
    data = role()
    data["name"] = name
    assert "reserved" in problems(data)


@pytest.mark.parametrize("group", ["a b", "%admins", "-x", "a\nb", ""])
def test_bad_group_names(group):
    assert "group" in problems(role(group=group))


def test_group_shared_by_two_roles_refused():
    data = role()
    data["roles"]["other"] = dict(data["roles"]["devadmin"])
    assert "already the group of role devadmin" in problems(data)


def test_role_granting_nothing_refused():
    assert "grants nothing" in problems(role(files=[]))


def test_unknown_keys_refused():
    assert "unknown key 'scripts'" in problems(role(scripts=[]))
    data = role()
    data["target"] = "el9"
    assert "unknown key 'target'" in problems(data)


def test_bad_access_and_service():
    assert "access must be" in problems(role(files=[{"path": "/etc/myapp", "access": "write"}]))
    assert "allow must be" in problems(role(services=[{"unit": "x.service", "allow": ["kill"]}]))
    assert "unit must be" in problems(role(services=[{"unit": "x.socket", "allow": ["start"]}]))


def test_file_name_must_be_safe(tmp_path):
    p = tmp_path / "-x.yaml"
    p.write_text("name: x\nroles: {}\n")
    with pytest.raises(RoleFileError, match="role file names"):
        load(p)


# --force: refusals for safety reasons become warnings; errors in the form of the file do not.

def test_refusal_names_force():
    assert "--force accepts it" in problems(role(files=[{"path": "/etc/shadow", "access": "read"}]))


@pytest.mark.parametrize("path", ["/etc/shadow", "/root/.ssh(/.*)?", "/tmp/x", "/etc(/.*)?", "/usr/bin/foo"])
def test_force_turns_safety_refusals_into_warnings(path):
    cfg = from_dict(role(files=[{"path": path, "access": "read"}]), force=True)
    fa = cfg.roles[0].files[0]
    assert fa.path == path and fa.forced
    assert len(cfg.warnings) == 1 and "accepted with --force" in cfg.warnings[0]


def test_force_does_not_warn_about_ordinary_paths():
    assert from_dict(role(), force=True).warnings == []


@pytest.mark.parametrize("files", [
    [{"path": "/etc/myapp/../shadow", "access": "read"}],
    [{"path": "/etc/my*app", "access": "read"}],
    [{"path": "/etc/shadow", "access": "read", "extra": 1}],
    [{"path": "/etc/shadow", "access": "write"}],
])
def test_force_keeps_errors_in_the_form_of_the_file(files):
    with pytest.raises(RoleFileError):
        from_dict(role(files=files), force=True)


# full_root with a deny list

def full(**kw):
    r = {"group": "ops", "full_root": True, "deny": ["/etc/shadow", "/etc/myapp/secret(/.*)?"]}
    r.update(kw)
    return {"name": "ops", "roles": {"ops": r}}


def test_full_root_role():
    r = from_dict(full()).roles[0]
    assert r.full_root and [fa.path for fa in r.deny] == ["/etc/shadow", "/etc/myapp/secret(/.*)?"]
    assert r.files == [] and r.services == []


def test_deny_paths_need_no_force():
    # Denying is never unsafe: sensitive paths and paths outside the application directories are fine.
    assert from_dict(full(deny=["/etc/shadow", "/tmp/x", "/root/.ssh(/.*)?"])).warnings == []


@pytest.mark.parametrize("kw,msg", [
    ({"deny": []}, "needs at least one deny path"),
    ({"deny": None}, "needs at least one deny path"),
    ({"files": [{"path": "/etc/myapp", "access": "read"}]}, "a full_root role gets everything"),
    ({"services": [{"unit": "x.service", "allow": ["start"]}]}, "a full_root role gets everything"),
    ({"full_root": "yes"}, "full_root: true or false"),
    ({"deny": ["/etc(/.*)?"]}, "too broad"),
    ({"deny": ["/etc/my*"]}, "only literal paths"),
    ({"deny": ["/etc/../shadow"]}, "contains '.' or '..'"),
    ({"deny": ["/etc/shadow", "/etc/shadow"]}, "appears twice"),
    ({"deny": [{"path": "/etc/shadow"}]}, "a path, for example"),
])
def test_full_root_errors(kw, msg):
    assert msg in problems(full(**kw))


def test_deny_only_for_full_root():
    assert "only for full_root roles" in problems(role(deny=["/etc/shadow"]))


# deny_types: existing types denied as they are, also for files created later

def test_deny_types_alone_or_with_paths():
    r = from_dict(full(deny_types=["user_tmp_t", "initrc_tmp_t"])).roles[0]
    assert r.deny_types == ["user_tmp_t", "initrc_tmp_t"] and len(r.deny) == 2
    only = {"group": "ops", "full_root": True, "deny_types": ["user_tmp_t"]}
    r = from_dict({"name": "ops", "roles": {"ops": only}}).roles[0]
    assert r.deny == [] and r.deny_types == ["user_tmp_t"]


@pytest.mark.parametrize("value,msg", [
    (["bin_t"], "bin_t cannot be denied"),
    (["shell_exec_t"], "cannot be denied"),
    (["etc_t"], "cannot be denied"),
    (["user_tmp"], "an SELinux file type"),
    (["User_tmp_t"], "an SELinux file type"),
    (["user_tmp_t:file"], "an SELinux file type"),
    ([{"type": "user_tmp_t"}], "an SELinux file type"),
    (["user_tmp_t", "user_tmp_t"], "appears twice"),
    ("user_tmp_t", "expected list"),
])
def test_deny_types_errors(value, msg):
    assert msg in problems(full(deny_types=value))


def test_deny_types_only_for_full_root():
    assert "deny_types: only for full_root roles" in problems(role(deny_types=["user_tmp_t"]))


def test_full_root_needs_a_path_or_a_type():
    only = {"group": "ops", "full_root": True, "deny_types": []}
    assert "at least one deny path or deny type" in problems({"name": "ops", "roles": {"ops": only}})


# commands: what members may run through sudo (0.7.0).

def test_commands_missing_means_all_with_a_warning():
    from selsudo.model import sudo_all_warnings
    cfg = from_dict(role())
    assert cfg.roles[0].sudo_commands() is None
    assert len(sudo_all_warnings(cfg)) == 1
    assert cfg.roles[0].sudoers("selsudo_test") == (
        "Defaults:%devadmins role=devadmin_r, type=devadmin_t\n"
        "%devadmins ALL=(root) ROLE=devadmin_r TYPE=devadmin_t ALL\n")


def test_commands_become_an_alias():
    from selsudo.model import sudo_all_warnings
    cfg = from_dict(role(commands=["/usr/bin/cat", "/usr/bin/tail -n 100 /var/log/myapp/*"]))
    assert sudo_all_warnings(cfg) == []
    assert cfg.roles[0].sudoers("selsudo_test") == (
        "Defaults:%devadmins role=devadmin_r, type=devadmin_t\n"
        "Cmnd_Alias SELSUDO_TEST_DEVADMIN = /usr/bin/cat, /usr/bin/tail -n 100 /var/log/myapp/*\n"
        "%devadmins ALL=(root) ROLE=devadmin_r TYPE=devadmin_t SELSUDO_TEST_DEVADMIN\n")


def test_services_add_their_systemctl_commands():
    svc = [{"unit": "myapp.service", "allow": ["start", "stop", "status"]}]
    r = from_dict(role(services=svc, commands=[])).roles[0]
    s, n = "/usr/bin/systemctl", "/usr/bin/systemctl --no-ask-password"
    assert r.sudo_commands() == [
        f"{c} {a} {u}" for a in ("start", "stop", "restart", "status") for u in ("myapp.service", "myapp")
        for c in (s, n)]
    # enable only for the listed unit: closes the gap where systemd lets any unit be enabled.
    r = from_dict(role(services=[{"unit": "a.service", "allow": ["enable"]}], commands=[])).roles[0]
    assert r.sudo_commands() == ["/usr/bin/systemctl enable a.service",
                                 "/usr/bin/systemctl --no-ask-password enable a.service",
                                 "/usr/bin/systemctl enable a", "/usr/bin/systemctl --no-ask-password enable a"]


def test_empty_commands_without_services_runs_nothing():
    assert "the role may run no command" in problems(role(commands=[]))


@pytest.mark.parametrize("cmd", [
    "cat", "ALL", "/usr/bin/cat, /usr/bin/bash", "/usr/bin/cat:", "/usr/bin/env A=1 sh", "/usr/bin/cat \\",
    "/usr/bin/cat # x", '/usr/bin/cat "a b"', "/usr/bin/cat  two-spaces", "/usr/bin/cat\t/x", "/usr/bin/cat\n",
    "/usr/bin/../bin/bash", "!/usr/bin/cat", "/usr/bin/cat !x", "",
])
def test_command_form_refused(cmd):
    assert "commands/0" in problems(role(commands=[cmd]))


def test_command_twice_refused():
    assert "appears twice" in problems(role(commands=["/usr/bin/cat", "/usr/bin/cat"]))


def test_commands_not_for_full_root():
    r = {"group": "ops", "full_root": True, "deny": ["/etc/shadow"], "commands": ["/usr/bin/cat"]}
    assert "commands: a full_root role gets everything" in problems({"name": "ops", "roles": {"ops": r}})


# A key left empty in YAML (null) is an error for every list: `commands:` with nothing after it must not
# quietly mean "only the systemctl commands", nor `deny:` an empty deny list.

@pytest.mark.parametrize("data,where", [
    (role(files=None), "roles/devadmin/files: expected list, got NoneType"),
    (role(services=None), "roles/devadmin/services: expected list, got NoneType"),
    (role(commands=None), "roles/devadmin/commands: expected list, got NoneType"),
    (role(policy=None), "roles/devadmin/policy: expected list, got NoneType"),
    (full(deny=None), "roles/ops/deny: expected list, got NoneType"),
    (full(deny_types=None), "roles/ops/deny_types: expected list, got NoneType"),
])
def test_empty_list_key_is_an_error(data, where):
    assert where in problems(data)


# connect: client access to a service (0.9.0).

def test_connect_known_service():
    cfg = from_dict(role(connect=["postgresql"]))
    assert cfg.roles[0].connect == ["postgresql"]


def test_connect_alone_grants_something():
    data = {"name": "test", "roles": {"dbclient": {"group": "dbusers", "connect": ["postgresql"]}}}
    assert from_dict(data).roles[0].connect == ["postgresql"]


@pytest.mark.parametrize("value, msg", [
    (["oracle"], "knows how to connect to postgresql"),
    (["postgresql", "postgresql"], "appears twice"),
    ("postgresql", "expected list"),
    ([{"name": "postgresql"}], "knows how to connect to"),
])
def test_connect_refused(value, msg):
    assert msg in problems(role(connect=value))


def test_connect_not_for_full_root():
    data = {"name": "test", "roles": {"ops": {"group": "ops", "full_root": True, "deny": ["/etc/shadow"],
                                              "connect": ["postgresql"]}}}
    assert "a full_root role gets everything" in problems(data)


# logs: reading the journal (0.10.0).

def test_logs_journal_adds_journalctl_to_the_command_list():
    data = {"name": "test", "roles": {"ops": {"group": "ops", "logs": ["journal"], "commands": [],
                                              "services": [{"unit": "nginx.service", "allow": ["status"]}]}}}
    r = from_dict(data).roles[0]
    assert r.logs == ["journal"]
    cmds = r.sudo_commands()
    assert cmds[-1] == "/usr/bin/journalctl"
    assert "/usr/bin/systemctl status nginx" in cmds
    assert "Cmnd_Alias SELSUDO_TEST_OPS = " in r.sudoers("selsudo_test")


def test_logs_alone_grants_something_and_runs_journalctl():
    data = {"name": "test", "roles": {"reader": {"group": "readers", "logs": ["journal"], "commands": []}}}
    assert from_dict(data).roles[0].sudo_commands() == ["/usr/bin/journalctl"]


def test_logs_without_commands_list_is_all():
    data = {"name": "test", "roles": {"reader": {"group": "readers", "logs": ["journal"]}}}
    assert from_dict(data).roles[0].sudo_commands() is None


@pytest.mark.parametrize("value, msg", [
    (["syslog"], "knows how to read journal"),
    (["journal", "journal"], "appears twice"),
    ("journal", "expected list"),
    (None, "roles/devadmin/logs: expected list, got NoneType"),
])
def test_logs_refused(value, msg):
    assert msg in problems(role(logs=value))


def test_logs_not_for_full_root():
    data = {"name": "test", "roles": {"ops": {"group": "ops", "full_root": True, "deny": ["/etc/shadow"],
                                              "logs": ["journal"]}}}
    assert "roles/ops/logs: a full_root role gets everything" in problems(data)


# types: existing file types as they are (0.9.0).

def test_types_with_paths():
    cfg = from_dict(role(types=[{"type": "postgresql_db_t", "access": "manage", "paths": ["/data/pgsql/"]}]))
    (ta,) = cfg.roles[0].types
    assert (ta.type, ta.access, ta.paths) == ("postgresql_db_t", "manage", ("/data/pgsql",))


def test_types_alone_grants_something():
    data = {"name": "test", "roles": {"dbfiles": {"group": "dbusers",
                                                  "types": [{"type": "postgresql_db_t", "access": "read"}]}}}
    assert from_dict(data).roles[0].types[0].paths == ()


@pytest.mark.parametrize("value, msg", [
    ([{"type": "Bad", "access": "read"}], "an SELinux file type"),
    ([{"type": "selsudo_x_t", "access": "read"}], "one of selsudo's own types"),
    ([{"type": "x_t", "access": "write"}], "access: must be one of"),
    ([{"type": "x_t"}], "missing key 'access'"),
    ([{"type": "x_t", "access": "read", "path": "/x"}], "unknown key 'path'"),
    ([{"type": "x_t", "access": "read", "paths": ["data"]}], "a literal directory"),
    ([{"type": "x_t", "access": "read", "paths": ["/data/../etc"]}], "contains '.' or '..'"),
    ([{"type": "x_t", "access": "read", "paths": ["/d", "/d/"]}], "/d/ appears twice"),
    ([{"type": "x_t", "access": "read"}, {"type": "x_t", "access": "manage"}], "x_t appears twice"),
    ("x_t", "expected list"),
])
def test_types_refused(value, msg):
    assert msg in problems(role(types=value))


def test_types_not_for_full_root():
    data = {"name": "test", "roles": {"ops": {"group": "ops", "full_root": True, "deny": ["/etc/shadow"],
                                              "types": [{"type": "x_t", "access": "read"}]}}}
    assert "types: a full_root role gets everything" in problems(data)


# policy: the platform's own interfaces, the way out for what the other keys do not cover (0.11.0).

def test_policy_names_interfaces():
    cfg = from_dict(role(policy=["mysql_stream_connect", "sysnet_dns_name_resolve"]))
    assert cfg.roles[0].policy == ["mysql_stream_connect", "sysnet_dns_name_resolve"]
    assert cfg.warnings == []


def test_policy_alone_grants_something():
    data = {"name": "test", "roles": {"client": {"group": "clients", "policy": ["mysql_stream_connect"]}}}
    assert from_dict(data).roles[0].policy == ["mysql_stream_connect"]


@pytest.mark.parametrize("value, msg", [
    # Names only: selsudo writes the call with the role's domain, so a role file cannot write a rule of
    # its own.
    (["mysql_stream_connect(devadmin_t)"], "the name of an interface"),
    (["allow devadmin_t shadow_t:file read;"], "the name of an interface"),
    (["mysql_stream_connect\nallow"], "the name of an interface"),
    (["_private"], "the name of an interface"),
    ([42], "the name of an interface"),
    (["x" * 101], "the name of an interface"),
    (["mysql_stream_connect", "mysql_stream_connect"], "mysql_stream_connect appears twice"),
    ("mysql_stream_connect", "expected list"),
])
def test_policy_form_refused(value, msg):
    assert msg in problems(role(policy=value))


@pytest.mark.parametrize("name, why", [
    ("rpm_domtrans", "out of its own domain"),
    ("journalctl_run", "out of its own domain"),
    ("unconfined_domain", "out of its own domain"),
    ("files_unconfined", "out of its own domain"),
    ("selinux_set_enforce_mode", "SELinux itself"),
    ("seutil_manage_module_store", "SELinux itself"),
    ("files_manage_etc_files", "generic system files"),
    ("files_rw_etc_files", "generic system files"),
    # Measured in the build policy (2026-12-17): read on shadow_t and cert_t, and the raw disk.
    ("files_read_all_files", "every file, device or domain"),
    ("storage_raw_read_fixed_disk", "every file, device or domain"),
    ("domain_read_all_domains_state", "every file, device or domain"),
    ("auth_read_shadow", "secrets"),
    ("miscfiles_read_generic_certs", "secrets"),
    ("auth_use_nsswitch", "secrets"),
])
def test_policy_risky_interfaces_need_force(name, why):
    assert why in interface_risk(name)
    msg = problems(role(policy=[name]))
    assert f"roles/devadmin/policy/0: {name} " in msg and "--force accepts it" in msg
    cfg = from_dict(role(policy=[name]), force=True)
    assert cfg.roles[0].policy == [name]
    assert any(name in w and "accepted with --force" in w for w in cfg.warnings)


@pytest.mark.parametrize("name", [
    "mysql_stream_connect", "files_search_var_lib", "files_read_usr_files", "logging_read_generic_logs",
    "init_read_runtime_files",          # runtime is not run
    "corenet_tcp_connect_http_port",
])
def test_policy_ordinary_interfaces_pass(name):
    assert interface_risk(name) is None
    assert from_dict(role(policy=[name])).roles[0].policy == [name]


def test_policy_not_for_full_root():
    data = {"name": "test", "roles": {"ops": {"group": "ops", "full_root": True, "deny": ["/etc/shadow"],
                                              "policy": ["mysql_stream_connect"]}}}
    assert "roles/ops/policy: a full_root role gets everything" in problems(data)


def test_policy_warns_at_every_build():
    (w,) = policy_warnings(from_dict(role(policy=["mysql_stream_connect", "sysnet_dns_name_resolve"])))
    assert w.startswith("roles/devadmin: policy calls mysql_stream_connect, sysnet_dns_name_resolve.")
    assert "the guards still hold" in w
    assert policy_warnings(from_dict(role())) == []
