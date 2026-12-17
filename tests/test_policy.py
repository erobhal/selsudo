import json
import re

import pytest
from conftest import FakeLookup

from selsudo import check, policy
from selsudo.model import from_dict
from selsudo.policy import GenerateError, generate

DATA = {
    "name": "myapp",
    "roles": {
        "appadmin": {
            "group": "myapp-admins",
            "files": [{"path": "/etc/myapp(/.*)?", "access": "manage"},
                      {"path": "/var/log/myapp(/.*)?", "access": "read"}],
            "services": [{"unit": "myapp.service", "allow": ["start", "stop", "status"]}],
        },
        "applog": {"group": "myapp-logreaders", "files": [{"path": "/var/log/myapp(/.*)?", "access": "read"}]},
    },
}


def gen(lookup=None, data=DATA):
    return generate(from_dict(data, "myapp.yaml"), lookup or FakeLookup(), "el9")


def test_output_files():
    files, _ = gen()
    assert sorted(files) == [
        "check/selsudo_myapp.json", "contexts/users/appadmin_u", "contexts/users/applog_u",
        "policy/selsudo_deny_guard.cil", "policy/selsudo_login.fc", "policy/selsudo_login.if",
        "policy/selsudo_login.te", "policy/selsudo_login_guard.cil", "policy/selsudo_myapp.fc", "policy/selsudo_myapp.if",
        "policy/selsudo_myapp.te", "policy/selsudo_role_guard.cil", "semanage/selsudo_myapp.logins",
        "sudoers/selsudo_myapp",
    ]


def test_outputs_shared_by_role_files_are_named_per_module():
    # Several role files go into one output directory: nothing they write may share a name.
    other = {"name": "db", "roles": {"dba": {"group": "dbas", "files": [{"path": "/srv/db", "access": "read"}]}}}
    a, b = set(gen()[0]), set(gen(data=other)[0])
    common = {f"policy/{n}" for n in policy.render_login()}   # the same for every role file, on purpose
    shared = (a & b) - common
    assert all(gen()[0][n] == gen(data=other)[0][n] for n in common)
    assert shared == set()


def test_role_domain_reaches_no_etc_files_and_no_other_terminals():
    te = "\n".join(ln for ln in gen()[0]["policy/selsudo_myapp.te"].splitlines() if not ln.startswith("#"))
    # Read on etc_t, as root with DAC overrides, would expose every root-only file in /etc;
    # userdom_use_user_terminals opens every user's terminal; systemd_exec_systemctl brings
    # the password agent.
    for forbidden in ("files_read_etc_files", "userdom_use_user_terminals", "systemd_exec_systemctl",
                      "term_list_ptys", "term_use_all_ptys"):
        assert forbidden not in te, forbidden
    for needed in ("files_search_etc(appadmin_t)", "userdom_use_inherited_user_terminals(appadmin_t)",
                   "term_use_controlling_term(appadmin_t)", "term_search_ptys(appadmin_t)",
                   "can_exec(appadmin_t, systemd_systemctl_exec_t)"):
        assert needed in te, needed


def test_selinux_users_in_module():
    te = gen()[0]["policy/selsudo_myapp.te"]
    users = [ln for ln in te.splitlines() if ln.startswith("gen_user(")]
    assert users == [
        "gen_user(appadmin_u, user, selsudo_login_r appadmin_r, s0, s0 - mls_systemhigh, mcs_allcats)",
        "gen_user(applog_u, user, selsudo_login_r applog_r, s0, s0 - mls_systemhigh, mcs_allcats)",
    ]


def test_mappings_and_sudoers():
    files, _ = gen()
    assert files["semanage/selsudo_myapp.logins"].splitlines() == [
        "login -a -s appadmin_u -r s0-s0:c0.c1023 %myapp-admins",
        "login -a -s applog_u -r s0-s0:c0.c1023 %myapp-logreaders",
    ]
    rules = [ln for ln in files["sudoers/selsudo_myapp"].splitlines() if not ln.startswith("#")]
    assert rules == ["Defaults:%myapp-admins role=appadmin_r, type=appadmin_t",
                     "%myapp-admins ALL=(root) ROLE=appadmin_r TYPE=appadmin_t ALL",
                     "Defaults:%myapp-logreaders role=applog_r, type=applog_t",
                     "%myapp-logreaders ALL=(root) ROLE=applog_r TYPE=applog_t ALL"]


def test_no_admin_role_in_any_selinux_user():
    te = gen()[0]["policy/selsudo_myapp.te"]
    users = "\n".join(ln for ln in te.splitlines() if ln.startswith("gen_user("))
    for bad in policy.FORBIDDEN_ROLES:
        assert bad not in users


def test_login_contexts():
    files, _ = gen()
    ctx = files["contexts/users/appadmin_u"]
    assert "system_r:sshd_session_t:s0\tselsudo_login_r:selsudo_login_t:s0" in ctx
    assert ctx.count("\n") == len(policy.LOGIN_SOURCES)


def test_guard_targets_login_domain():
    files, _ = gen()
    assert ("(constrain (process (transition dyntransition)) (not (and (eq t1 sudodomain) "
            "(eq t2 selsudo_login_t))))") in files["policy/selsudo_login_guard.cil"]


def test_lean_role_domain():
    te = gen()[0]["policy/selsudo_myapp.te"]
    # No user template and no nsswitch: both give cert_t read, and with it every private TLS key.
    assert "userdom_unpriv_user_template" not in te and "userdom_base_user_template" not in te
    assert "auth_use_nsswitch" not in te
    for line in ("typeattribute appadmin_t userdomain;", "domain_user_exemption_target(appadmin_t)",
                 "corecmd_shell_entry_type(appadmin_t)", "allow selsudo_login_r appadmin_r;"):
        assert line in te


def test_new_types_and_labels():
    files, notes = gen()
    te, fc = files["policy/selsudo_myapp.te"], files["policy/selsudo_myapp.fc"]
    assert "type selsudo_etc_myapp_t;" in te and "files_config_file(selsudo_etc_myapp_t)" in te
    assert "logging_log_file(selsudo_var_log_myapp_t)" in te
    assert "/etc/myapp(/.*)?\tgen_context(system_u:object_r:selsudo_etc_myapp_t,s0)" in fc
    assert "manage_files_pattern(appadmin_t, selsudo_etc_myapp_t, selsudo_etc_myapp_t)" in te
    assert "read_files_pattern(applog_t, selsudo_var_log_myapp_t, selsudo_var_log_myapp_t)" in te
    assert "type selsudo_var_log_myapp_t;" in te and te.count("type selsudo_var_log_myapp_t;") == 1
    assert "allow appadmin_t selsudo_myapp_unit_t:service { start stop status };" in te
    assert any("relabeled from etc_t" in n for n in notes)
    assert "allow appadmin_t etc_t:dir search_dir_perms;" in te


def test_existing_specific_type_is_reused():
    lk = FakeLookup(types={"/var/lib/mysql": "mysqld_db_t"})
    data = {"name": "db", "roles": {"dba": {"group": "dbas",
                                            "files": [{"path": "/var/lib/mysql(/.*)?", "access": "read"}]}}}
    files, notes = gen(lk, data)
    te = files["policy/selsudo_db.te"]
    assert "\ttype mysqld_db_t;" in te and "type selsudo_" not in te
    assert "/var/lib/mysql" not in files["policy/selsudo_db.fc"]
    assert any("keeps its type mysqld_db_t" in n for n in notes)
    labels = json.loads(files["check/selsudo_db.json"])["labels"]
    assert labels == [{"path": "/var/lib/mysql", "tree": True, "type": "mysqld_db_t", "new": False}]


def test_existing_names_refused():
    lk = FakeLookup(existing={("user", "appadmin_u")})
    with pytest.raises(GenerateError, match="appadmin_u already exists"):
        gen(lk)


def test_tree_and_file_conflict():
    data = {"name": "x", "roles": {
        "a": {"group": "ga", "files": [{"path": "/etc/myapp(/.*)?", "access": "read"}]},
        "b": {"group": "gb", "files": [{"path": "/etc/myapp", "access": "read"}]}}}
    with pytest.raises(GenerateError, match="both as a tree and as a single file"):
        gen(data=data)


def test_check_json():
    j = json.loads(gen()[0]["check/selsudo_myapp.json"])
    assert j["module"] == "selsudo_myapp" and j["target"] == "el9"
    assert {r["group"]: r["user"] for r in j["roles"]} == {"myapp-admins": "appadmin_u",
                                                           "myapp-logreaders": "applog_u"}
    paths = {lab["path"] for lab in j["labels"]}
    assert {"/etc/myapp", "/var/log/myapp", "/etc/systemd/system/myapp.service"} <= paths


def test_no_control_characters_anywhere():
    for name, text in gen()[0].items():
        assert not re.search(r"[\x00-\x08\x0b-\x1f\x7f]", text), name


def test_check_constants_match_policy():
    for name in ("LOGIN_MODULE", "LOGIN_GUARD", "ROLE_GUARD", "DENY_GUARD", "SUDO_CONF", "SUDO_CONF_TYPE", "LOGIN_ROLE", "LOGIN_DOMAIN",
                 "LOGIN_CONTEXTS",
                 "FORBIDDEN_ROLES"):
        assert getattr(check, name) == getattr(policy, name), name


@pytest.mark.parametrize("path,t", [
    ("/etc/pki/tls/certs/myapp.crt", "cert_t"), ("/etc/myapp/server.key", "slapd_key_t"),
    ("/opt/myapp/bin/run", "myapp_exec_t"), ("/var/lib/myapp", "sssd_var_lib_t"), ("/srv/x", "home_root_t"),
])
def test_sensitive_kept_type_refused(path, t):
    # A kept type reaches every file of the type: cert_t would give every private TLS key.
    data = {"name": "x", "roles": {"a": {"group": "ga", "files": [{"path": path, "access": "read"}]}}}
    with pytest.raises(GenerateError, match=f"has the type {t}"):
        gen(FakeLookup(types={path: t}), data)


def test_type_name_clash_refused():
    data = {"name": "x", "roles": {"a": {"group": "ga", "files": [
        {"path": "/etc/my-app(/.*)?", "access": "read"}, {"path": "/etc/my_app(/.*)?", "access": "read"}]}}}
    with pytest.raises(GenerateError, match="would both get the type selsudo_etc_my_app_t"):
        gen(data=data)


# --force

def forced(files, lookup=None, roles=None):
    data = {"name": "x", "roles": roles or {"a": {"group": "ga", "files": files}}}
    cfg = from_dict(data, "x.yaml", force=True)
    files_out, _ = generate(cfg, lookup or FakeLookup(), "el9")
    return files_out, cfg.warnings


def test_sensitive_type_names_force():
    data = {"name": "x", "roles": {"a": {"group": "ga", "files": [{"path": "/srv/x", "access": "read"}]}}}
    with pytest.raises(GenerateError, match="--force accepts it"):
        gen(FakeLookup(types={"/srv/x": "home_root_t"}), data)


def test_forced_sensitive_type_is_granted_and_recorded():
    out, warnings = forced([{"path": "/etc/shadow", "access": "read"}], FakeLookup(types={"/etc/shadow": "shadow_t"}))
    te = out["policy/selsudo_x.te"]
    assert "allow a_t shadow_t:file read_file_perms;" in te
    assert "\ttype shadow_t;" in te
    assert any("keeps its type shadow_t" in w and "every file with shadow_t" in w for w in warnings)
    assert "# Accepted with --force" in te
    assert "typeattribute a_t selsudo_role_domain;" in te       # shadow_t is not etc_t: the guard stays
    check_file = json.loads(out["check/selsudo_x.json"])
    assert check_file["forced"] == warnings
    assert "/etc/shadow" not in check_file["relabel"]


def test_forced_system_directory_keeps_its_type_and_leaves_the_guard():
    roles = {"a": {"group": "ga", "files": [{"path": "/etc(/.*)?", "access": "read"}]},
             "b": {"group": "gb", "files": [{"path": "/etc/myapp(/.*)?", "access": "read"}]}}
    out, warnings = forced(None, roles=roles)
    te = out["policy/selsudo_x.te"]
    assert "read_files_pattern(a_t, etc_t, etc_t)" in te
    assert "typeattribute a_t selsudo_role_domain;" not in te
    assert "typeattribute b_t selsudo_role_domain;" in te
    assert json.loads(out["check/selsudo_x.json"])["relabel"] == ["/etc/myapp"]
    assert any("left out of selsudo_role_guard" in w for w in warnings)


def test_forced_generic_path_is_still_relabeled():
    out, warnings = forced([{"path": "/etc/sysconfig/myapp", "access": "read"}])
    assert json.loads(out["check/selsudo_x.json"])["relabel"] == ["/etc/sysconfig/myapp"]
    assert any("System services that read it today may stop working" in w for w in warnings)


def test_without_forced_paths_the_output_is_unchanged():
    data = DATA
    assert generate(from_dict(data, "myapp.yaml", force=True), FakeLookup(), "el9") == gen()


# full_root with a deny list

FULL = {"name": "ops", "roles": {
    "ops": {"group": "ops", "full_root": True, "deny": ["/etc/shadow", "/etc/myapp/secret(/.*)?"]},
    "app": {"group": "apps", "files": [{"path": "/etc/myapp/app.conf", "access": "read"}]},
}}


def test_full_root_role_is_unconfined_and_marked_for_the_deny_guard():
    files, notes = gen(FakeLookup(types={"/etc/shadow": "shadow_t"}), FULL)
    te = files["policy/selsudo_ops.te"]
    assert "unconfined_domain(ops_t)" in te
    assert "typeattribute ops_t selsudo_deny_domain;" in te
    assert "typeattribute ops_t selsudo_role_domain;" not in te      # it reads etc_t: no role guard
    assert "typeattribute app_t selsudo_role_domain;" in te          # the allow-list role keeps it
    assert "typeattribute app_t selsudo_deny_domain;" not in te
    # A kept type is denied as it is, a generic one gets a type of its own first.
    assert "typeattribute shadow_t selsudo_denied_type;" in te
    assert "typeattribute selsudo_etc_myapp_secret_t selsudo_denied_type;" in te
    assert "\tattribute selsudo_deny_domain;" in te and "\ttype shadow_t;" in te
    check_file = json.loads(files["check/selsudo_ops.json"])
    assert check_file["relabel"] == ["/etc/myapp/app.conf", "/etc/myapp/secret"]
    assert [r["full_root"] for r in check_file["roles"]] == [True, False]
    assert any("Full-root roles are denied every file with shadow_t" in n for n in notes)


def test_deny_guard_is_fixed():
    cil = policy.render_login()["selsudo_deny_guard.cil"]
    assert "(eq t1 selsudo_deny_domain) (eq t2 selsudo_denied_type)" in cil
    assert "setenforce load_policy" in cil
    assert "ops" not in cil                                          # nothing of any role file
    login = policy.render_login()["selsudo_login.te"]
    assert "attribute selsudo_deny_domain;" in login and "attribute selsudo_denied_type;" in login


def test_without_full_root_no_deny_attributes():
    te = gen()[0]["policy/selsudo_myapp.te"]
    assert "selsudo_deny_domain" not in te and "selsudo_denied_type" not in te


def test_deny_types_are_marked_for_the_deny_guard():
    data = {"name": "ops", "roles": {"ops": {"group": "ops", "full_root": True,
                                              "deny_types": ["user_tmp_t", "initrc_tmp_t"]}}}
    files, notes = gen(FakeLookup(existing={("type", "user_tmp_t"), ("type", "initrc_tmp_t")}), data)
    te = files["policy/selsudo_ops.te"]
    assert "typeattribute user_tmp_t selsudo_denied_type;" in te
    assert "typeattribute initrc_tmp_t selsudo_denied_type;" in te
    assert "\ttype user_tmp_t;" in te and "typeattribute ops_t selsudo_deny_domain;" in te
    assert "full root apart from type user_tmp_t, type initrc_tmp_t" in te
    assert json.loads(files["check/selsudo_ops.json"])["relabel"] == []    # nothing is relabeled
    assert any(n.startswith("user_tmp_t: full-root roles are denied every file") for n in notes)


def test_deny_type_missing_from_the_target_policy():
    data = {"name": "ops", "roles": {"ops": {"group": "ops", "full_root": True, "deny_types": ["nosuch_t"]}}}
    with pytest.raises(GenerateError, match="deny_types/0: no type nosuch_t in the target policy"):
        gen(FakeLookup(), data)


def test_sudoers_command_alias_and_check_file():
    data = {"name": "myapp", "roles": {
        "applog": {"group": "myapp-logreaders", "files": [{"path": "/var/log/myapp(/.*)?", "access": "read"}],
                   "commands": ["/usr/bin/less"]},
        "ops": {"group": "ops", "full_root": True, "deny": ["/etc/shadow"]}}}
    files, _ = gen(data=data)
    rules = [ln for ln in files["sudoers/selsudo_myapp"].splitlines() if not ln.startswith("#")]
    assert rules == ["Defaults:%myapp-logreaders role=applog_r, type=applog_t",
                     "Cmnd_Alias SELSUDO_MYAPP_APPLOG = /usr/bin/less",
                     "%myapp-logreaders ALL=(root) ROLE=applog_r TYPE=applog_t SELSUDO_MYAPP_APPLOG",
                     "Defaults:%ops role=ops_r, type=ops_t",
                     "%ops ALL=(root) ROLE=ops_r TYPE=ops_t ALL"]
    roles = json.loads(files["check/selsudo_myapp.json"])["roles"]
    assert roles[0]["commands"] == ["/usr/bin/less"] and roles[1]["commands"] is None
    # The Puppet module writes this text as it is.
    assert "".join(r["sudoers"] for r in roles) == "\n".join(rules) + "\n"


# The order of roles must not decide whether a sensitive kept type is granted.

@pytest.mark.parametrize("order", [("ops", "app"), ("app", "ops")])
def test_sensitive_type_refused_whichever_role_comes_first(order):
    roles = {"ops": {"group": "ops", "full_root": True, "deny": ["/etc/myapp/server.key"]},
             "app": {"group": "ga", "files": [{"path": "/etc/myapp/server.key", "access": "read"}]}}
    data = {"name": "x", "roles": {name: roles[name] for name in order}}
    with pytest.raises(GenerateError, match="has the type slapd_key_t"):
        gen(FakeLookup(types={"/etc/myapp/server.key": "slapd_key_t"}), data)


@pytest.mark.parametrize("order", [("ops", "app"), ("app", "ops")])
def test_forced_sensitive_type_warned_whichever_role_comes_first(order):
    roles = {"ops": {"group": "ops", "full_root": True, "deny": ["/etc/myapp/server.key"]},
             "app": {"group": "ga", "files": [{"path": "/etc/myapp/server.key", "access": "read"}]}}
    out, warnings = forced(None, FakeLookup(types={"/etc/myapp/server.key": "slapd_key_t"}),
                           {name: roles[name] for name in order})
    assert "allow app_t slapd_key_t:file read_file_perms;" in out["policy/selsudo_x.te"]
    assert sum("keeps its type slapd_key_t, accepted with --force" in w for w in warnings) == 1


def test_generating_twice_does_not_repeat_warnings():
    cfg = from_dict({"name": "x", "roles": {"a": {"group": "ga", "files": [
        {"path": "/etc/shadow", "access": "read"}]}}}, "x.yaml", force=True)
    lookup = FakeLookup(types={"/etc/shadow": "shadow_t"})
    first, _ = generate(cfg, lookup, "el9")
    once = list(cfg.warnings)
    second, _ = generate(cfg, lookup, "el9")
    assert cfg.warnings == once and first == second


def test_kept_unit_type_is_not_listed_as_new():
    # A unit that already has a type of its own, even one named selsudo_*, is not declared here.
    data = {"name": "x", "roles": {"a": {"group": "ga", "services": [
        {"unit": "other.service", "allow": ["status"]}]}}}
    lookup = FakeLookup(types={f"{d}/other.service": "selsudo_other_unit_t"
                               for d in ("/usr/lib/systemd/system", "/etc/systemd/system")})
    labels = json.loads(gen(lookup, data)[0]["check/selsudo_x.json"])["labels"]
    assert not any(lab["type"] == "selsudo_other_unit_t" and lab["new"] for lab in labels)


# connect: (0.9.0)

CONNECT_DATA = {"name": "db", "roles": {"dbadmin": {
    "group": "dbadmins", "services": [{"unit": "postgresql.service", "allow": ["status"]}],
    "connect": ["postgresql"]}}}
PG_TYPES = {("type", t) for t in ("postgresql_t", "postgresql_var_run_t", "postgresql_db_t")}


def test_connect_uses_the_platform_interfaces():
    files, notes = gen(FakeLookup(existing=PG_TYPES), CONNECT_DATA)
    te = files["policy/selsudo_db.te"]
    assert "# connect to postgresql as a client\npostgresql_stream_connect(dbadmin_t)\n" \
           "postgresql_search_db(dbadmin_t)\n" in te
    assert "postgresql_manage_db" not in te
    assert any("connects to postgresql as a client" in n for n in notes)
    roles = json.loads(files["check/selsudo_db.json"])["roles"]
    assert roles[0]["connect"] == ["postgresql"]


def test_connect_needs_the_service_types_in_the_target():
    with pytest.raises(GenerateError, match="connect/0: postgresql: no type postgresql_t"):
        gen(FakeLookup(), CONNECT_DATA)


# logs: (0.10.0)

LOGS_DATA = {"name": "ops", "roles": {"operator": {
    "group": "operators", "services": [{"unit": "nginx.service", "allow": ["start", "stop", "status"]}],
    "logs": ["journal"], "commands": []}}}
JOURNAL_TYPES = {("type", t) for t in ("journalctl_exec_t", "var_log_t", "syslogd_var_run_t", "init_var_lib_t")}


def test_logs_journal_uses_the_platform_interfaces_in_the_role_domain():
    files, notes = gen(FakeLookup(existing=JOURNAL_TYPES), LOGS_DATA)
    te = files["policy/selsudo_ops.te"]
    assert "# read the journal\njournalctl_exec(operator_t)\nlogging_read_generic_logs(operator_t)\n" \
           "logging_read_syslog_pid(operator_t)\nlogging_mmap_journal(operator_t)\n" \
           "logging_watch_generic_log_dirs(operator_t)\nlogging_watch_journal_dir(operator_t)\n" \
           "init_search_var_lib_dirs(operator_t)\ninit_mmap_read_var_lib_files(operator_t)\n" \
           "fs_getattr_tmpfs(operator_t)\nfs_getattr_xattr_fs(operator_t)\n" in te
    # Never the platform's journalctl_t: it is no role domain, and runs a shell from the pager.
    assert "journalctl_run" not in te and "journalctl_domtrans" not in te
    assert any("every var_log_t file" in n for n in notes)
    roles = json.loads(files["check/selsudo_ops.json"])["roles"]
    assert roles[0]["logs"] == ["journal"]
    assert roles[0]["commands"][-1] == "/usr/bin/journalctl"
    assert "/usr/bin/journalctl\n" in files["sudoers/selsudo_ops"]


def test_logs_needs_the_journal_types_in_the_target():
    with pytest.raises(GenerateError, match="logs/0: journal: no type journalctl_exec_t"):
        gen(FakeLookup(), LOGS_DATA)


# types: (0.9.0)

def types_data(*entries):
    return {"name": "db", "roles": {"dbfiles": {"group": "dbusers", "types": list(entries)}}}


def known(*types):
    return {(k, t) for t in types for k in ("type", "file_type")}


def test_types_grant_the_type_as_a_tree_and_search_above_the_paths():
    lookup = FakeLookup(existing=known("postgresql_db_t"), types={"/data/pgsql": "postgresql_db_t"})
    files, notes = gen(lookup, types_data({"type": "postgresql_db_t", "access": "manage",
                                           "paths": ["/data/pgsql"]}))
    te = files["policy/selsudo_db.te"]
    assert "# type postgresql_db_t (manage)\nmanage_dirs_pattern(dbfiles_t, postgresql_db_t, postgresql_db_t)\n" in te
    assert "manage_files_pattern(dbfiles_t, postgresql_db_t, postgresql_db_t)" in te
    assert "allow dbfiles_t root_t:dir search_dir_perms;" in te
    assert "allow dbfiles_t default_t:dir search_dir_perms;" in te
    assert "\ttype postgresql_db_t;" in te
    # Nothing is relabeled: no file context, no label for check.
    assert "postgresql_db_t" not in files["policy/selsudo_db.fc"]
    check = json.loads(files["check/selsudo_db.json"])
    assert check["labels"] == [] and check["relabel"] == []
    assert check["roles"][0]["types"] == [{"type": "postgresql_db_t", "access": "manage", "paths": ["/data/pgsql"]}]
    assert any("every file with this type" in n for n in notes)


def test_types_path_with_another_type_is_noted():
    lookup = FakeLookup(existing=known("postgresql_db_t"))
    _, notes = gen(lookup, types_data({"type": "postgresql_db_t", "access": "read", "paths": ["/data/pgsql"]}))
    assert any("/data/pgsql: has the type default_t in this policy, not postgresql_db_t" in n for n in notes)


def test_types_without_paths_is_noted():
    _, notes = gen(FakeLookup(existing=known("postgresql_db_t")),
                   types_data({"type": "postgresql_db_t", "access": "read"}))
    assert any("no paths given" in n for n in notes)
    te = _te_of(FakeLookup(existing=known("postgresql_db_t")), types_data({"type": "postgresql_db_t", "access": "read"}))
    assert "search_dir_perms" not in te


def _te_of(lookup, data):
    return gen(lookup, data)[0]["policy/selsudo_db.te"]


@pytest.mark.parametrize("t, existing, msg", [
    ("nosuch_t", set(), "no type nosuch_t in the target policy"),
    ("postgresql_t", {("type", "postgresql_t")}, "postgresql_t is not a file type"),
    ("var_t", known("var_t"), "var_t is shared by many unrelated files"),
    ("etc_t", known("etc_t"), "etc_t is shared by many unrelated files"),
    ("shadow_t", known("shadow_t"), "shadow_t covers secrets"),
    ("httpd_cert_t", known("httpd_cert_t"), "httpd_cert_t covers secrets"),
    ("root_t", known("root_t"), "root_t is a system-wide type"),
    ("locale_t", known("locale_t"), "locale_t is a system-wide type"),
    ("sysfs_t", known("sysfs_t"), "sysfs_t is a system-wide type"),
])
def test_types_refused_by_generate(t, existing, msg):
    with pytest.raises(GenerateError, match=msg):
        gen(FakeLookup(existing=existing), types_data({"type": t, "access": "read"}))


def test_types_generic_refused_even_with_force():
    cfg = from_dict(types_data({"type": "var_t", "access": "read"}), force=True)
    with pytest.raises(GenerateError, match="shared by many unrelated files"):
        generate(cfg, FakeLookup(existing=known("var_t")), "el9")


def test_types_sensitive_accepted_with_force():
    cfg = from_dict(types_data({"type": "shadow_t", "access": "read"}), force=True)
    files, _ = generate(cfg, FakeLookup(existing=known("shadow_t")), "el9")
    assert "read_files_pattern(dbfiles_t, shadow_t, shadow_t)" in files["policy/selsudo_db.te"]
    assert any("shadow_t" in w and "--force" in w for w in json.loads(files["check/selsudo_db.json"])["forced"])


def test_types_paths_below_a_sensitive_directory_refused():
    lookup = FakeLookup(existing=known("postgresql_db_t"), types={"/root": "admin_home_t"})
    with pytest.raises(GenerateError, match="types/0: paths lie below directories of the type admin_home_t"):
        gen(lookup, types_data({"type": "postgresql_db_t", "access": "read", "paths": ["/root/pgsql"]}))


# policy: the platform's interfaces, named in the role file (0.11.0)

POLICY_DATA = {"name": "app", "roles": {"appclient": {
    "group": "appclients", "policy": ["mysql_stream_connect", "sysnet_dns_name_resolve"],
    "commands": ["/usr/bin/mysql"]}}}
IFACES = {("interface", n) for n in ("mysql_stream_connect", "sysnet_dns_name_resolve")}


def test_policy_calls_each_interface_with_the_role_domain():
    files, _ = gen(FakeLookup(existing=IFACES), POLICY_DATA)
    te = files["policy/selsudo_app.te"]
    assert "# policy: from the role file; selsudo checks only that each interface exists\n" \
           "mysql_stream_connect(appclient_t)\nsysnet_dns_name_resolve(appclient_t)\n" in te
    # Still a role domain: the role guard's constraint applies whatever the interfaces allow.
    assert "typeattribute appclient_t selsudo_role_domain;" in te
    roles = json.loads(files["check/selsudo_app.json"])["roles"]
    assert roles[0]["policy"] == ["mysql_stream_connect", "sysnet_dns_name_resolve"]


def test_policy_needs_the_interface_in_the_target():
    with pytest.raises(GenerateError, match="policy/1: no interface sysnet_dns_name_resolve in the target"):
        gen(FakeLookup(existing={("interface", "mysql_stream_connect")}), POLICY_DATA)


def test_roles_without_policy_list_it_empty():
    files, _ = gen()
    assert all(r["policy"] == [] for r in json.loads(files["check/selsudo_myapp.json"])["roles"])
