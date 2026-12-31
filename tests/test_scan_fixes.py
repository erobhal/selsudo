"""Small safety fixes: what a build accepts, denies or reports must be true."""

import pytest
from conftest import FakeLookup

from selsudo import policy
from selsudo.model import RoleFileError, from_dict, load
from selsudo.policy import GenerateError, generate

FULL = {"group": "ops", "full_root": True}


def gen(role, lookup=None, name="ops"):
    cfg = from_dict({"name": name, "roles": {"ops": role}}, source="ops.yaml")
    return generate(cfg, lookup or FakeLookup(), "el9")[0]


# Text a reviewer may not see as it is

@pytest.mark.parametrize("char", ["\r", "\u0085", "\u2028", "\u2029", "\u202e", "\u200b", "\x1b"])
def test_hidden_characters_refused(tmp_path, char):
    p = tmp_path / "x.yaml"
    text = f"name: x\n# an example:{char}roles:\nroles:\n  x:\n    group: g\n    commands: []\n"
    p.write_bytes(text.encode())
    with pytest.raises(RoleFileError, match=f"line 2: the character U\\+{ord(char):04X}"):
        load(p)


def test_ordinary_text_and_windows_line_ends_accepted(tmp_path):
    p = tmp_path / "x.yaml"
    p.write_bytes("name: x\r\n# r\u00e4ksm\u00f6rg\u00e5s\tok\r\nroles:\r\n  x:\r\n    group: g\r\n    services:\r\n"
                  "      - {unit: a.service, allow: [start]}\r\n".encode())
    assert load(p).module == "selsudo_x"


# deny: a path is denied whether it is a file or a directory on the server

def test_denied_path_covers_a_directory_too():
    for path in ("/etc/webshop/secret", "/etc/webshop/secret/"):
        fc = gen({**FULL, "deny": [path]})["policy/selsudo_ops.fc"]
        assert "/etc/webshop/secret\tgen_context(system_u:object_r:selsudo_etc_webshop_secret_t,s0)" in fc


def test_granted_file_is_still_a_file_only():
    role = {"group": "g", "files": [{"path": "/etc/webshop/x.conf", "access": "read"}]}
    assert "/etc/webshop/x\\.conf\t-- gen_context(" in gen(role)["policy/selsudo_ops.fc"]


# deny_types: the deny guard covers files, directories and links, not devices

def test_device_types_cannot_be_denied():
    lookup = FakeLookup(existing={("type", "fixed_disk_device_t"), ("device", "fixed_disk_device_t")})
    with pytest.raises(GenerateError, match="deny_types/0: fixed_disk_device_t is a device"):
        gen({**FULL, "deny_types": ["fixed_disk_device_t"]}, lookup)


# Paths and types that lead to root outside the role

@pytest.mark.parametrize("path", [
    "/etc/authselect(/.*)?", "/etc/cloud/cloud.cfg", "/var/lib/cloud(/.*)?", "/etc/oddjobd.conf.d/x.conf",
    "/etc/request-key.d/x.conf", "/etc/inputrc", "/etc/dbus-1(/.*)?", "/etc/binfmt.d/x.conf"])
def test_more_sensitive_paths_refused(path):
    with pytest.raises(RoleFileError, match="root outside the role"):
        from_dict({"name": "x", "roles": {"x": {"group": "g", "files": [{"path": path, "access": "manage"}]}}})


@pytest.mark.parametrize("t", ["system_conf_t", "syslog_conf_t", "dhcp_etc_t", "rpm_var_cache_t"])
def test_more_sensitive_types_refused(t):
    role = {"group": "g", "types": [{"type": t, "access": "manage"}]}
    with pytest.raises(GenerateError, match="covers secrets or code run by root"):
        gen(role, FakeLookup(existing={("type", t), ("file_type", t)}))


# A role file must not take the module name of a guard

@pytest.mark.parametrize("guard", [policy.LOGIN_GUARD, policy.ROLE_GUARD, policy.DENY_GUARD])
def test_guard_names_are_reserved(guard):
    with pytest.raises(RoleFileError, match="reserved"):
        gen({**FULL, "deny": ["/etc/shadow"]}, name=guard.removeprefix("selsudo_"))
