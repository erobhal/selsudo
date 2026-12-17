"""Generation and compilation against the real target policy. Run in a build container:
    tools/remote.sh el9 "pytest -q -m policy"
"""

import subprocess
from pathlib import Path

import pytest

from selsudo.cli import main

pytestmark = pytest.mark.policy
EXAMPLE = Path(__file__).resolve().parents[1] / "examples" / "myapp.yaml"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("out")
    assert main(["generate", str(EXAMPLE), "-o", str(out)]) == 0
    (target,) = list(out.iterdir())
    return target


def test_modules_compile(built):
    assert (built / "policy" / "selsudo_login.pp").exists()
    assert (built / "policy" / "selsudo_myapp.pp").exists()


def test_modules_link_with_the_target_policy(built):
    """Installs into the container's own policy store without loading it (-n): catches neverallow and
    missing types, and that the guard and both modules go in together."""
    p = built / "policy"
    subprocess.run(["semodule", "-n", "-i", str(p / "selsudo_login.pp"), str(p / "selsudo_login_guard.cil"),
                    str(p / "selsudo_role_guard.cil"), str(p / "selsudo_deny_guard.cil"),
                    str(p / "selsudo_myapp.pp")], check=True, capture_output=True)
    listed = subprocess.run(["semodule", "-l"], check=True, capture_output=True, text=True).stdout.split()
    assert {"selsudo_login", "selsudo_login_guard", "selsudo_role_guard", "selsudo_deny_guard",
            "selsudo_myapp"} <= set(listed)


def test_role_domain_cannot_read_certificates(built):
    """The lean domain gets no cert_t read (private TLS keys). Checked in the policy just installed."""
    import setools

    pol = setools.SELinuxPolicy("/etc/selinux/targeted/policy/policy."
                                + str(max(int(x.name.split(".")[1])
                                          for x in Path("/etc/selinux/targeted/policy").glob("policy.*"))))
    def cert_reads(domain):
        return list(setools.TERuleQuery(pol, ruletype=["allow"], source=domain, target="cert_t",
                                        tclass=["file"], perms={"read"}).results())

    if not any(str(t) == "appadmin_t" for t in pol.types()):
        pytest.skip("the policy file was not rebuilt by semodule -n in this container")
    assert cert_reads("staff_t"), "the query must find staff_t's cert_t read, or it proves nothing"
    assert cert_reads("selsudo_login_t"), "the login domain uses the user template, as staff_t"
    assert cert_reads("appadmin_t") == []


FORCED = """\
name: forced
roles:
  shadowreader:
    group: shadowreaders
    files:
      - {path: /etc/shadow, access: read}
  etcreader:
    group: etcreaders
    files:
      - {path: "/etc(/.*)?", access: read}
"""


def test_forced_paths_compile_and_link(tmp_path):
    """--force grants shadow_t and etc_t. The base policy must take both rules (no neverallow), and
    the etc_t role must be left out of the guard's attribute."""
    import setools

    rolefile = tmp_path / "forced.yaml"
    rolefile.write_text(FORCED)
    out = tmp_path / "out"
    assert main(["generate", str(rolefile), "-o", str(out)]) == 1, "refused without --force"
    assert main(["generate", "--force", str(rolefile), "-o", str(out)]) == 0
    (target,) = list(out.iterdir())
    p = target / "policy"
    subprocess.run(["semodule", "-n", "-i", str(p / "selsudo_login.pp"), str(p / "selsudo_login_guard.cil"),
                    str(p / "selsudo_role_guard.cil"), str(p / "selsudo_forced.pp")], check=True, capture_output=True)
    pol = setools.SELinuxPolicy("/etc/selinux/targeted/policy/policy."
                                + str(max(int(x.name.split(".")[1])
                                          for x in Path("/etc/selinux/targeted/policy").glob("policy.*"))))
    if not any(str(t) == "shadowreader_t" for t in pol.types()):
        pytest.skip("the policy file was not rebuilt by semodule -n in this container")

    def reads(domain, target_type):
        return list(setools.TERuleQuery(pol, ruletype=["allow"], source=domain, target=target_type,
                                        tclass=["file"], perms={"read"}).results())

    assert reads("shadowreader_t", "shadow_t")
    assert reads("etcreader_t", "etc_t")
    attr = next(a for a in pol.typeattributes() if str(a) == "selsudo_role_domain")
    members = {str(t) for t in attr.expand()}
    assert "shadowreader_t" in members and "etcreader_t" not in members


FULL = """\
name: ops
roles:
  ops:
    group: ops
    full_root: true
    deny:
      - /etc/shadow
      - /etc/opsdeny(/.*)?
    deny_types:
      - user_tmp_t
"""


def test_full_root_compiles_and_links(tmp_path):
    """Full root: unconfined_domain links with the sudo role, and the fixed deny guard with the attributes."""
    import setools

    rolefile = tmp_path / "ops.yaml"
    rolefile.write_text(FULL)
    out = tmp_path / "out"
    assert main(["generate", str(rolefile), "-o", str(out)]) == 0
    (target,) = list(out.iterdir())
    p = target / "policy"
    subprocess.run(["semodule", "-n", "-i", str(p / "selsudo_login.pp"), str(p / "selsudo_login_guard.cil"),
                    str(p / "selsudo_role_guard.cil"), str(p / "selsudo_deny_guard.cil"),
                    str(p / "selsudo_ops.pp")], check=True, capture_output=True)
    pol = setools.SELinuxPolicy("/etc/selinux/targeted/policy/policy."
                                + str(max(int(x.name.split(".")[1])
                                          for x in Path("/etc/selinux/targeted/policy").glob("policy.*"))))
    if not any(str(t) == "ops_t" for t in pol.types()):
        pytest.skip("the policy file was not rebuilt by semodule -n in this container")

    def members(name):
        return {str(t) for t in next(a for a in pol.typeattributes() if str(a) == name).expand()}

    assert "ops_t" in members("selsudo_deny_domain") and "ops_t" not in members("selsudo_role_domain")
    assert {"shadow_t", "selsudo_etc_opsdeny_t", "user_tmp_t"} <= members("selsudo_denied_type")
    assert "ops_t" in members("unconfined_domain_type")
    # The allow rules give the role shadow_t; only the constraint takes it away again.
    assert list(setools.TERuleQuery(pol, ruletype=["allow"], source="ops_t", target="shadow_t",
                                    tclass=["file"], perms={"read"}).results())
    assert any("selsudo_deny_domain" in str(c) for c in pol.constraints())


CONNECT = """\
name: db
roles:
  dbadmin:
    group: dbadmins
    services:
      - {unit: postgresql.service, allow: [start, stop, reload, status]}
    connect: [postgresql]
"""


def test_connect_compiles_and_links(tmp_path):
    """connect: postgresql gives the platform's client interfaces: connect to the server's socket and
    search its home directory, and nothing to write in the database's files."""
    import setools

    rolefile = tmp_path / "db.yaml"
    rolefile.write_text(CONNECT)
    out = tmp_path / "out"
    assert main(["generate", str(rolefile), "-o", str(out)]) == 0
    (target,) = list(out.iterdir())
    p = target / "policy"
    subprocess.run(["semodule", "-n", "-i", str(p / "selsudo_login.pp"), str(p / "selsudo_login_guard.cil"),
                    str(p / "selsudo_role_guard.cil"), str(p / "selsudo_db.pp")], check=True, capture_output=True)
    pol = setools.SELinuxPolicy("/etc/selinux/targeted/policy/policy."
                                + str(max(int(x.name.split(".")[1])
                                          for x in Path("/etc/selinux/targeted/policy").glob("policy.*"))))
    if not any(str(t) == "dbadmin_t" for t in pol.types()):
        pytest.skip("the policy file was not rebuilt by semodule -n in this container")

    def allowed(target_type, tclass, perm):
        return list(setools.TERuleQuery(pol, ruletype=["allow"], source="dbadmin_t", target=target_type,
                                        tclass=[tclass], perms={perm}).results())

    assert allowed("postgresql_t", "unix_stream_socket", "connectto")
    assert allowed("postgresql_var_run_t", "sock_file", "write")
    assert allowed("postgresql_db_t", "dir", "search")
    assert not allowed("postgresql_db_t", "file", "write")
    assert not allowed("postgresql_db_t", "file", "read")
    assert not allowed("postgresql_db_t", "dir", "add_name")


LOGS = """\
name: ops
roles:
  operator:
    group: operators
    services:
      - {unit: nginx.service, allow: [start, stop, status]}
    logs: [journal]
    commands: []
"""


def test_logs_journal_compiles_and_reads_only(tmp_path):
    """logs: journal runs journalctl in the role domain: read on the journal, nothing to write or remove
    there (journalctl --vacuum-*), no shell or other program, and the etc_t guard still applies."""
    import setools

    rolefile = tmp_path / "ops.yaml"
    rolefile.write_text(LOGS)
    out = tmp_path / "out"
    assert main(["generate", str(rolefile), "-o", str(out)]) == 0
    (target,) = list(out.iterdir())
    p = target / "policy"
    subprocess.run(["semodule", "-n", "-i", str(p / "selsudo_login.pp"), str(p / "selsudo_login_guard.cil"),
                    str(p / "selsudo_role_guard.cil"), str(p / "selsudo_ops.pp")], check=True, capture_output=True)
    pol = setools.SELinuxPolicy("/etc/selinux/targeted/policy/policy."
                                + str(max(int(x.name.split(".")[1])
                                          for x in Path("/etc/selinux/targeted/policy").glob("policy.*"))))
    if not any(str(t) == "operator_t" for t in pol.types()):
        pytest.skip("the policy file was not rebuilt by semodule -n in this container")

    def allowed(target_type, tclass, perm):
        return list(setools.TERuleQuery(pol, ruletype=["allow"], source="operator_t", target=target_type,
                                        tclass=[tclass], perms={perm}).results())

    assert allowed("journalctl_exec_t", "file", "execute")
    assert allowed("var_log_t", "file", "read")
    assert allowed("var_log_t", "dir", "read")
    assert allowed("syslogd_var_run_t", "file", "read")
    assert allowed("syslogd_var_run_t", "file", "map")
    # journalctl -f: inotify on the journal directories instead of polling.
    assert allowed("var_log_t", "dir", "watch")
    assert allowed("syslogd_var_run_t", "dir", "watch")
    # The message catalog, /var/lib/systemd/catalog/database (lab 2026-12-17: "Failed to find catalog entry").
    assert allowed("init_var_lib_t", "dir", "search")
    assert allowed("init_var_lib_t", "file", "read")
    assert allowed("init_var_lib_t", "file", "map")     # journalctl maps the catalog (second live test)
    assert not allowed("init_var_lib_t", "file", "write")
    assert allowed("tmpfs_t", "filesystem", "getattr")
    assert allowed("fs_t", "filesystem", "getattr")     # statfs on / (third live test)
    for perm in ("write", "unlink", "append", "setattr"):
        assert not allowed("var_log_t", "file", perm), perm
    assert not allowed("var_log_t", "dir", "remove_name")
    # The pager (and a shell from it) runs in the role domain, which ran base_ro_file_type programs before
    # logs: too. No transition to the platform's journalctl_t, which is no role domain.
    assert not list(setools.TERuleQuery(pol, ruletype=["type_transition"], source="operator_t",
                                        target="journalctl_exec_t").results())
    assert "operator_t" in {str(t) for t in pol.lookup_typeattr("selsudo_role_domain").expand()}


TYPES = """\
name: dbfiles
roles:
  dbfiles:
    group: dbfiles
    types:
      - {type: postgresql_db_t, access: manage, paths: [/data/pgsql]}
"""


def test_types_compile_and_link(tmp_path):
    """types: gives the type itself, as a tree, and search on the directories above its paths; a
    neighbouring database type gets nothing."""
    import setools

    rolefile = tmp_path / "dbfiles.yaml"
    rolefile.write_text(TYPES)
    out = tmp_path / "out"
    assert main(["generate", str(rolefile), "-o", str(out)]) == 0
    (target,) = list(out.iterdir())
    p = target / "policy"
    subprocess.run(["semodule", "-n", "-i", str(p / "selsudo_login.pp"), str(p / "selsudo_login_guard.cil"),
                    str(p / "selsudo_role_guard.cil"), str(p / "selsudo_dbfiles.pp")], check=True,
                   capture_output=True)
    pol = setools.SELinuxPolicy("/etc/selinux/targeted/policy/policy."
                                + str(max(int(x.name.split(".")[1])
                                          for x in Path("/etc/selinux/targeted/policy").glob("policy.*"))))
    if not any(str(t) == "dbfiles_t" for t in pol.types()):
        pytest.skip("the policy file was not rebuilt by semodule -n in this container")

    def allowed(target_type, tclass, perm):
        return list(setools.TERuleQuery(pol, ruletype=["allow"], source="dbfiles_t", target=target_type,
                                        tclass=[tclass], perms={perm}).results())

    assert allowed("postgresql_db_t", "file", "write")
    assert allowed("postgresql_db_t", "dir", "add_name")
    assert allowed("root_t", "dir", "search")
    assert allowed("default_t", "dir", "search")
    assert not allowed("default_t", "dir", "read")
    assert not allowed("mysqld_db_t", "file", "read")


POLICY = """\
name: app
roles:
  appclient:
    group: appclients
    policy: [postgresql_stream_connect]
    commands: [/usr/bin/psql]
"""


def test_policy_interfaces_are_looked_up_in_the_target():
    from selsudo.policy import SystemLookup

    lookup = SystemLookup()
    assert lookup.exists("interface", "postgresql_stream_connect")
    assert lookup.exists("interface", "mysql_stream_connect")
    assert lookup.exists("interface", "logging_read_generic_logs")
    assert not lookup.exists("interface", "postgresql_stream_connekt")


def test_policy_compiles_links_and_stays_a_role_domain(tmp_path, capsys):
    """policy: calls the platform's interface with the role's domain. The role gets what it gives, nothing
    of the database's files, and stays in the role guard's attribute."""
    import setools

    rolefile = tmp_path / "app.yaml"
    rolefile.write_text(POLICY)
    out = tmp_path / "out"
    assert main(["generate", str(rolefile), "-o", str(out)]) == 0
    assert "WARNING roles/appclient: policy calls postgresql_stream_connect." in capsys.readouterr().err
    (target,) = list(out.iterdir())
    p = target / "policy"
    subprocess.run(["semodule", "-n", "-i", str(p / "selsudo_login.pp"), str(p / "selsudo_login_guard.cil"),
                    str(p / "selsudo_role_guard.cil"), str(p / "selsudo_app.pp")], check=True,
                   capture_output=True)
    pol = setools.SELinuxPolicy("/etc/selinux/targeted/policy/policy."
                                + str(max(int(x.name.split(".")[1])
                                          for x in Path("/etc/selinux/targeted/policy").glob("policy.*"))))
    if not any(str(t) == "appclient_t" for t in pol.types()):
        pytest.skip("the policy file was not rebuilt by semodule -n in this container")

    def allowed(target_type, tclass, perm):
        return list(setools.TERuleQuery(pol, ruletype=["allow"], source="appclient_t", target=target_type,
                                        tclass=[tclass], perms={perm}).results())

    assert allowed("postgresql_t", "unix_stream_socket", "connectto")
    assert not allowed("postgresql_db_t", "file", "read")
    assert "appclient_t" in {str(t) for t in pol.lookup_typeattr("selsudo_role_domain").expand()}


def test_policy_unknown_interface_stops_generate(tmp_path, capsys):
    rolefile = tmp_path / "app.yaml"
    rolefile.write_text(POLICY.replace("postgresql_stream_connect", "postgresql_stream_connekt"))
    assert main(["generate", str(rolefile), "-o", str(tmp_path / "out")]) == 1
    assert "policy/0: no interface postgresql_stream_connekt in the target policy" in capsys.readouterr().err
