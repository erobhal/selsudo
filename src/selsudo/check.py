#!/usr/bin/python3
"""selsudo check: a read-only report on a server. Changes nothing.

Standard library only and self-contained, so it can be copied to a server as a single file and run with
the system's python3 as root:  python3 check.py /etc/selsudo/*.json
"""

from __future__ import annotations

import glob
import grp
import json
import os
import pwd
import re
import subprocess
import sys
from dataclasses import dataclass, field

# Copies of selsudo.policy's names, so this file runs on its own; tests/test_policy.py keeps them equal.
LOGIN_MODULE = "selsudo_login"
LOGIN_GUARD = "selsudo_login_guard"
ROLE_GUARD = "selsudo_role_guard"
DENY_GUARD = "selsudo_deny_guard"
SUDO_CONF ="/etc/sudo.conf"
SUDO_CONF_TYPE = "selsudo_sudo_conf_t"
LOGIN_ROLE = "selsudo_login_r"
LOGIN_DOMAIN = "selsudo_login_t"
LOGIN_SUDO_DOMAIN = "selsudo_login_sudo_t"     # sudo_role_template makes it: members' sudo runs there
LOGIN_SOURCES = ("local_login_t", "remote_login_t", "sshd_t", "sshd_session_t", "cockpit_session_t",
                 "crond_t", "init_t")
LOGIN_CONTEXTS = "".join(f"system_r:{s}:s0\t{LOGIN_ROLE}:{LOGIN_DOMAIN}:s0\n" for s in LOGIN_SOURCES)
FORBIDDEN_ROLES = ("unconfined_r", "sysadm_r", "secadm_r", "auditadm_r", "staff_r", "system_r")
CONTEXTS_DIR = "/etc/selinux/targeted/contexts/users"
ENFORCE_FILE = "/sys/fs/selinux/enforce"
SELINUX_CONFIG = "/etc/selinux/config"
# Kernel arguments that turn SELinux off or to permissive from the next boot, wherever they are set.
BOOT_ENTRIES = "/boot/loader/entries"
GRUB_DEFAULTS = "/etc/default/grub"
OFF_ARGS = ("selinux=0", "enforcing=0")
SUDOERS = "/etc/sudoers"
_INCLUDE = re.compile(r"[#@](include|includedir)\s+(\S+)\s*")


def sudoers_files(path: str = SUDOERS, _seen: set[str] | None = None) -> list[str]:
    """The files sudo reads, following #include/@include and #includedir/@includedir like sudo does: in an
    included directory, names ending in ~ or containing a dot are skipped. Relative paths are relative to
    the including file. Missing files are returned too, so the caller reports them."""
    seen = _seen if _seen is not None else set()
    if path in seen or len(seen) > 128:
        return []
    seen.add(path)
    out = [path]
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return out
    for line in lines:
        m = _INCLUDE.fullmatch(line.strip())
        if not m:
            continue
        target = os.path.join(os.path.dirname(path), m.group(2))
        if m.group(1) == "include":
            out += sudoers_files(target, seen)
            continue
        try:
            names = sorted(n for n in os.listdir(target) if "." not in n and not n.endswith("~"))
        except OSError:
            continue
        for n in names:
            out += sudoers_files(os.path.join(target, n), seen)
    return out


@dataclass
class Facts:
    """What the server looks like. Gathered by gather(), given directly in tests."""

    modules: set[str] = field(default_factory=set)
    seusers: dict[str, list[str]] = field(default_factory=dict)       # SELinux user -> roles
    logins: dict[str, str] = field(default_factory=dict)              # login or %group -> SELinux user
    contexts: dict[str, str | None] = field(default_factory=dict)     # SELinux user -> file content
    sudoers_role_lines: list[tuple[str, str]] = field(default_factory=list)   # (file, line) with ROLE=
    # (file, line): Defaults:<who> lines that set role or type. None: sudoers was not read (not in tests
    # that leave it out), so nothing is reported about them.
    sudoers_defaults: list[tuple[str, str]] | None = None
    labels: dict[str, tuple[str | None, str | None]] = field(default_factory=dict)  # path -> (actual, rule)
    unreadable: set[str] = field(default_factory=set)  # label paths gather() could not read; in errors
    sudo_conf: str | None = None                                       # type of /etc/sudo.conf, if read
    members: dict[str, set[str]] = field(default_factory=dict)        # role or mapped group -> its accounts
    # SELinux's mode now; None: could not be read (gather() has added an error).
    enforce: str | None = None                                         # enforcing | permissive | disabled
    config_modes: list[str] | None = None                              # SELINUX= in /etc/selinux/config
    permissive: set[str] = field(default_factory=set)                 # semanage permissive -l
    boot_args: dict[str, list[str]] = field(default_factory=dict)     # file -> OFF_ARGS found in it
    errors: list[str] = field(default_factory=list)


def _run(cmd: list[str]) -> str:
    return subprocess.run(cmd, capture_output=True, text=True, check=True).stdout


def parse_semanage_users(text: str) -> dict[str, list[str]]:
    """`semanage user -l -n`: user, prefix, MLS level, MLS range, roles..."""
    out = {}
    for line in text.splitlines():
        f = line.split()
        if len(f) >= 5:
            out[f[0]] = f[4:]
    return out


def parse_semanage_logins(text: str) -> dict[str, str]:
    """`semanage login -l -n`: login or %group, SELinux user, MLS range, service."""
    return {f[0]: f[1] for f in (line.split() for line in text.splitlines()) if len(f) >= 2}


def sudoers_role_lines(path: str, text: str) -> list[tuple[str, str]]:
    """Rules that set ROLE=, with continuation lines joined. Comments and directives are skipped."""
    out, buf = [], ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        line, buf = (buf + line).strip(), ""
        if not line or line.startswith(("#", "@", "Defaults")):
            continue
        if "ROLE=" in line:
            out.append((path, line))
    return out


def sudoers_defaults_lines(path: str, text: str) -> list[tuple[str, str]]:
    """Defaults lines bound to users or groups (Defaults:...) that set role or type, with continuation
    lines joined. selsudo writes one per role group: Defaults:%group role=<role>_r, type=<role>_t."""
    out, buf = [], ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        line, buf = (buf + line).strip(), ""
        if line.startswith("Defaults:") and re.search(r"\b(role|type)\s*=", line):
            out.append((path, line))
    return out


def parse_defaults(line: str) -> tuple[list[str], dict[str, str]]:
    """`Defaults:%a,%b role=x_r, type=x_t` -> (['%a', '%b'], {'role': 'x_r', 'type': 'x_t'}).
    Options other than role and type are left out."""
    head, _, rest = line[len("Defaults:"):].partition(" ")
    who = [w.strip() for w in head.split(",") if w.strip()]
    opts = {}
    for item in rest.split(","):
        key, sep, value = item.strip().partition("=")
        if sep and key.strip() in ("role", "type"):
            opts[key.strip()] = value.strip().strip("\"'")
    return who, opts


def read_enforce(path: str = ENFORCE_FILE) -> str:
    """The mode now. Without selinuxfs, SELinux is disabled."""
    try:
        with open(path, encoding="ascii") as fh:
            return "enforcing" if fh.read().strip() == "1" else "permissive"
    except FileNotFoundError:
        return "disabled"


def parse_selinux_config(text: str) -> list[str]:
    """Every SELINUX= value in /etc/selinux/config, the mode after the next boot. All are returned, so
    that which one counts when there are several does not matter: each must say enforcing."""
    modes = []
    for line in text.splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key.strip() == "SELINUX":
            modes.append(value.split("#", 1)[0].strip().strip("\"'").lower())
    return modes


def off_args(text: str, keys: tuple[str, ...]) -> list[str]:
    """OFF_ARGS on the lines starting with one of keys: `options` in a boot entry, GRUB_CMDLINE_LINUX in
    /etc/default/grub (used when the entries are regenerated)."""
    found = []
    for line in text.splitlines():
        if line.strip().startswith(keys):
            found += [w for w in re.findall(r"[^\s\"']+", line) if w in OFF_ARGS]
    return found


def read_boot_args() -> dict[str, list[str]]:
    out = {}
    entries = sorted(glob.glob(os.path.join(BOOT_ENTRIES, "*.conf")))
    for path, keys in [(p, ("options",)) for p in entries] + [(GRUB_DEFAULTS, ("GRUB_CMDLINE_LINUX",))]:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                found = off_args(fh.read(), keys)
        except OSError:
            continue
        if found:
            out[path] = sorted(set(found))
    return out


def _type_of_context(ctx: str | None) -> str | None:
    if not ctx:
        return None
    parts = ctx.strip("\x00\n ").split(":")
    return parts[2] if len(parts) >= 3 else None


def gather(configs: list[dict]) -> Facts:
    f = Facts()
    try:
        f.modules = {ln.split()[0] for ln in _run(["semodule", "-l"]).splitlines() if ln.strip()}
        f.seusers = parse_semanage_users(_run(["semanage", "user", "-l", "-n"]))
        f.logins = parse_semanage_logins(_run(["semanage", "login", "-l", "-n"]))
        f.permissive = set(_run(["semanage", "permissive", "-l", "-n"]).split())
    except (OSError, subprocess.CalledProcessError) as e:
        f.errors.append(f"cannot read the SELinux configuration (run as root): {e}")
    try:
        f.enforce = read_enforce()
    except OSError as e:
        f.errors.append(f"cannot read {ENFORCE_FILE}: {e}")
    try:
        with open(SELINUX_CONFIG, encoding="utf-8", errors="replace") as fh:
            f.config_modes = parse_selinux_config(fh.read())
    except OSError as e:
        f.errors.append(f"cannot read {SELINUX_CONFIG}: {e}")
    f.boot_args = read_boot_args()
    for c in configs:
        for r in c["roles"]:
            try:
                with open(os.path.join(CONTEXTS_DIR, r["user"]), encoding="utf-8") as fh:
                    f.contexts[r["user"]] = fh.read()
            except OSError:
                f.contexts[r["user"]] = None
            f.members[r["group"]] = _members(r["group"])
        # Groups with a mapping of their own, too: a member of both gets only one of the mappings.
        for name in f.logins:
            if name.startswith("%"):
                f.members[name[1:]] = _members(name[1:])
        for lab in c["labels"]:
            p = lab["path"]
            actual = rule = None
            try:
                actual = _type_of_context(os.getxattr(p, "security.selinux").decode())
            except FileNotFoundError:
                pass                                # not created yet: evaluate() says so
            except OSError as e:
                f.errors.append(f"cannot read the label of {p}: {e}")
                f.unreadable.add(p)
            try:
                rule = _type_of_context(_run(["matchpathcon", "-n", p]))
            except (OSError, subprocess.CalledProcessError) as e:
                f.errors.append(f"cannot look up the file context rule for {p}: {e}")
                f.unreadable.add(p)
            f.labels[p] = (actual, rule)
    try:
        f.sudo_conf = _type_of_context(os.getxattr(SUDO_CONF, "security.selinux").decode())
    except OSError:
        pass
    f.sudoers_defaults = []
    for path in sudoers_files():
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read()
            f.sudoers_role_lines += sudoers_role_lines(path, text)
            f.sudoers_defaults += sudoers_defaults_lines(path, text)
        except OSError as e:
            f.errors.append(f"cannot read {path}: {e}")
    return f


def _members(group: str) -> set[str]:
    """Accounts with the group as a secondary group, plus local accounts with it as primary group.
    With SSSD, gr_mem may be incomplete when enumeration is off; the check then sees fewer members."""
    try:
        g = grp.getgrnam(group)
    except KeyError:
        return set()
    return set(g.gr_mem) | {p.pw_name for p in pwd.getpwall() if p.pw_gid == g.gr_gid}


Finding = tuple[str, str]   # (level, message): ERROR, WARN or OK


def evaluate(configs: list[dict], f: Facts) -> list[Finding]:
    """(level, message) pairs: ERROR, WARN or OK. The order is fixed: gather's errors, then one section
    after another, as the helpers below are listed."""
    roles = [r for c in configs for r in c["roles"]]
    out: list[Finding] = [("ERROR", e) for e in f.errors]
    out += _selinux_mode(f)
    out += _permissive_domains(roles, f)
    out += _guards(roles, f)
    out += _modules(configs, f)
    out += _users_and_groups(roles, f)
    out += _forbidden_roles(roles, f)
    out += _role_group_members(roles, f)
    out += _stale_mappings(roles, f)
    out += _sudoers_role_lines(roles, f)
    out += _sudoers_defaults(roles, f)
    out += _labels(configs, f)
    return out


def _selinux_mode(f: Facts) -> list[Finding]:
    """Enforcing now, after a reboot, and with the kernel arguments it boots with. sudo runs a role's
    commands as root: if SELinux does not enforce, every role is unrestricted root, and nothing else looks
    wrong (the policy, mappings and labels are all still there)."""
    out: list[Finding] = []
    if f.enforce == "enforcing":
        out.append(("OK", "SELinux is enforcing"))
    elif f.enforce is not None:
        fix = ("setenforce 1" if f.enforce == "permissive"
               else f"SELINUX=enforcing in {SELINUX_CONFIG}, then a reboot")
        out.append(("ERROR", (f"SELinux is {f.enforce}: every selsudo role is unrestricted root, as sudo "
                             f"runs its commands as root and SELinux is what confines them. Fix: {fix}")))
    if f.config_modes == []:
        out.append(("ERROR", f"{SELINUX_CONFIG} has no SELINUX= line; the mode after a reboot is unknown"))
    elif f.config_modes is not None and set(f.config_modes) != {"enforcing"}:
        got = ", ".join(f"SELINUX={m}" for m in f.config_modes)
        out.append(("ERROR", (f"{SELINUX_CONFIG} sets {got}: after the next reboot every selsudo role may "
                             "be unrestricted root. Set SELINUX=enforcing, on one line only")))
    for path, args in sorted(f.boot_args.items()):
        out.append(("ERROR", (f"{path} sets {' '.join(args)}: booted that way, every selsudo role is "
                             "unrestricted root. Remove it (grubby --update-kernel=ALL --remove-args=...)")))
    return out


def _permissive_domains(roles: list[dict], f: Facts) -> list[Finding]:
    """A permissive role or login domain confines nothing."""
    out: list[Finding] = []
    domains = {r["domain"]: r["name"] for r in roles}
    for d in sorted(set(domains) & f.permissive):
        out.append(("ERROR", (f"{d} is a permissive domain: role {domains[d]} is unrestricted root. "
                             f"Remove it with semanage permissive -d {d}")))
    if LOGIN_SUDO_DOMAIN in f.permissive:
        out.append(("ERROR", (f"{LOGIN_SUDO_DOMAIN} is a permissive domain: {LOGIN_GUARD} does not hold, and members "
                             "can get root outside their role. Remove it with semanage permissive -d "
                             f"{LOGIN_SUDO_DOMAIN}")))
    if LOGIN_DOMAIN in f.permissive:
        out.append(("ERROR", (f"{LOGIN_DOMAIN} is a permissive domain: members of every role group are not "
                             f"confined at login. Remove it with semanage permissive -d {LOGIN_DOMAIN}")))
    return out


def _guards(roles: list[dict], f: Facts) -> list[Finding]:
    """The login module, the three guards and the label of sudo.conf."""
    out: list[Finding] = []
    has_login, has_guard = LOGIN_MODULE in f.modules, LOGIN_GUARD in f.modules
    if has_login and not has_guard:
        out.append(("ERROR", (f"{LOGIN_MODULE} is installed without {LOGIN_GUARD}: root in the login domain "
                             "through sudo is possible")))
    elif has_login:
        out.append(("OK", f"{LOGIN_MODULE} and {LOGIN_GUARD} are installed"))
    else:
        out.append(("ERROR", f"{LOGIN_MODULE} is not installed"))
    if has_login and ROLE_GUARD not in f.modules:
        out.append(("ERROR", (f"{ROLE_GUARD} is not installed: the role domains can read every root-only "
                             "etc_t file in /etc")))
    full_root = [r["name"] for r in roles if r.get("full_root")]
    if full_root and DENY_GUARD not in f.modules:
        out.append(("ERROR", (f"{DENY_GUARD} is not installed: the full-root roles ({', '.join(full_root)}) "
                             "reach their deny paths")))
    if has_login and f.sudo_conf is not None and f.sudo_conf != SUDO_CONF_TYPE:
        out.append(("WARN", (f"{SUDO_CONF}: labeled {f.sudo_conf}, expected {SUDO_CONF_TYPE}; every sudo in a "
                            f"role prints a warning. Run restorecon {SUDO_CONF}")))
    return out


def _modules(configs: list[dict], f: Facts) -> list[Finding]:
    """Each role file's module, and what its build accepted with --force."""
    out: list[Finding] = []
    for c in configs:
        if c["module"] not in f.modules:
            out.append(("ERROR", f"module {c['module']} ({c['source']}) is not installed"))
        # Built with --force: what would have been refused. Older check files have no such key.
        for w in c.get("forced", []):
            out.append(("WARN", f"{c['module']} ({c['source']}) was built with --force: {w}"))
    return out


def _users_and_groups(roles: list[dict], f: Facts) -> list[Finding]:
    """Per role: its SELinux user and roles, its group mapping and its contexts file."""
    out: list[Finding] = []
    for r in roles:
        user, group, want = r["user"], r["group"], sorted([LOGIN_ROLE, r["role"]])
        got = f.seusers.get(user)
        if got is None:
            out.append(("ERROR", f"SELinux user {user} does not exist"))
        elif sorted(got) != want:
            out.append(("ERROR", f"SELinux user {user} holds {' '.join(sorted(got))}, expected {' '.join(want)}"))
        else:
            out.append(("OK", f"SELinux user {user} holds {' '.join(want)}"))
        mapped = f.logins.get(f"%{group}")
        if mapped != user:
            out.append(("ERROR", (f"group {group} is mapped to {mapped or 'nothing'}, expected {user}; its "
                                 "members are not confined")))
        else:
            out.append(("OK", f"group {group} is mapped to {user}"))
        if f.contexts.get(user) != LOGIN_CONTEXTS:
            out.append(("ERROR", f"{CONTEXTS_DIR}/{user} is missing or differs; members cannot log in"))
    return out


def _forbidden_roles(roles: list[dict], f: Facts) -> list[Finding]:
    """An SELinux user that holds a selsudo role and an unconfined one: `sudo -r` picks the latter."""
    out: list[Finding] = []
    our_roles = {r["role"] for r in roles} | {LOGIN_ROLE}
    for user, user_roles in sorted(f.seusers.items()):
        bad = sorted(set(user_roles) & set(FORBIDDEN_ROLES))
        if bad and set(user_roles) & our_roles:
            out.append(("ERROR", (f"SELinux user {user} holds a selsudo role and {' '.join(bad)}: "
                                 "`sudo -r` gives unrestricted root")))
    return out


def _role_group_members(roles: list[dict], f: Facts) -> list[Finding]:
    """Members whose own mapping overrides their group's, or who are in several mapped groups."""
    out: list[Finding] = []
    # Explicit per-account mappings win over a group mapping.
    by_group = {r["group"]: r for r in roles}
    groups_of: dict[str, list[str]] = {}
    for group, accounts in f.members.items():
        for a in accounts:
            groups_of.setdefault(a, []).append(group)
    for acct, all_groups in sorted(groups_of.items()):
        groups = [g for g in all_groups if g in by_group]
        if not groups:
            continue
        for g in sorted(set(all_groups) - set(groups)):
            out.append(("WARN", (f"{acct} is in {', '.join(sorted(groups))} and also in {g}, which is mapped to "
                                f"{f.logins.get(f'%{g}')}; only one mapping counts at login, and if it is that one, "
                                "the role's sudo rule may give unrestricted root")))
        if acct in f.logins and f.logins[acct] not in {by_group[g]["user"] for g in groups}:
            out.append(("WARN", (f"{acct} is in {', '.join(sorted(groups))} but mapped to {f.logins[acct]} "
                                "on its own; the account mapping wins over the group")))
        if len(groups) > 1:
            out.append(("WARN", (f"{acct} is in several role groups ({', '.join(sorted(groups))}); only the "
                                "first mapping counts, the other roles fail with invalid context")))
    return out


def _stale_mappings(roles: list[dict], f: Facts) -> list[Finding]:
    """Mappings to a selsudo SELinux user that no role file asks for: a renamed group, a removed role."""
    out: list[Finding] = []
    expected = {f"%{r['group']}": r["user"] for r in roles}
    selsudo_users = {u for u, user_roles in f.seusers.items() if LOGIN_ROLE in user_roles}
    for name, user in sorted(f.logins.items()):
        if user in selsudo_users and expected.get(name) != user:
            out.append(("WARN", (f"{name} is mapped to {user}, but no role file maps it there (renamed group "
                                f"or removed role?); remove it with semanage login -d {name}")))
    return out


def _sudoers_role_lines(roles: list[dict], f: Facts) -> list[Finding]:
    """sudoers rules with ROLE= for anything that is not a mapped role group."""
    out: list[Finding] = []
    by_group = {r["group"]: r for r in roles}
    mapped_groups = {g for g in by_group if f.logins.get(f"%{g}") == by_group[g]["user"]}
    for path, line in f.sudoers_role_lines:
        who = line.split()[0]
        if not (who.startswith("%") and who[1:] in mapped_groups):
            out.append(("ERROR", (f"{path}: ROLE= for {who}, which is not a mapped selsudo group. Unless {who} "
                                f"is confined some other way, `sudo -r unconfined_r` gives unrestricted root: "
                                f"{line}")))
    return out


def _sudoers_defaults(roles: list[dict], f: Facts) -> list[Finding]:
    """Each role group's Defaults line, which runs every sudo rule of its members in the role. Without it,
    rules without ROLE= (the site's own, or from other groups) run in the login domain, which the login guard
    keeps sudo out of: members lose them without a word. sudo takes the last matching Defaults line, so
    another line for the group that sets a different role or type is reported too."""
    if f.sudoers_defaults is None:
        return []
    out: list[Finding] = []
    for r in roles:
        who = f"%{r['group']}"
        found = [(path, line, opts) for path, line in f.sudoers_defaults
                 for names, opts in [parse_defaults(line)] if who in names]
        want = {"role": r["role"], "type": r["domain"]}
        if not any(opts == want for _, _, opts in found):
            out.append(("ERROR", (f"no line Defaults:{who} role={r['role']}, type={r['domain']} in sudoers: "
                                 f"sudo rules of {r['group']} members without ROLE= are denied (the login guard "
                                 f"keeps sudo out of {LOGIN_DOMAIN}). The Puppet module of selsudo 0.9.0 or "
                                 "later writes it; else add it next to the group's rule")))
        else:
            out.append(("OK", f"{who}: every sudo rule of its members runs in {r['domain']}"))
        for path, line, opts in found:
            if opts != want:
                out.append(("WARN", (f"{path}: {line} differs from the role's {r['role']}/{r['domain']}; if it "
                                    "comes last, sudo uses it and the members' commands fail")))
    return out


def _labels(configs: list[dict], f: Facts) -> list[Finding]:
    """The rule on the server and the label on disk, against what the build expected."""
    out: list[Finding] = []
    for c in configs:
        for lab in c["labels"]:
            p, want = lab["path"], lab["type"]
            if p in f.unreadable:
                continue                            # already an ERROR from gather()
            actual, rule = f.labels.get(p, (None, None))
            if rule and rule != want:
                out.append(("ERROR", (f"{p}: the server's file context rule gives {rule}, the build expected "
                                     f"{want}; another module or local rule decides this path")))
            if actual is None:
                out.append(("OK", f"{p}: does not exist yet"))
            elif actual != want:
                out.append(("WARN", f"{p}: labeled {actual}, expected {want}; run restorecon -R {p}"))
            elif rule == want:
                out.append(("OK", f"{p}: labeled {want}"))
    return out


def main(paths: list[str]) -> int:
    paths = paths or sorted(glob.glob("/etc/selsudo/*.json"))
    if not paths:
        print("ERROR no check files given and none in /etc/selsudo")
        return 1
    configs = []
    for p in paths:
        try:
            with open(p, encoding="utf-8") as fh:
                c = json.load(fh)
            usable = (isinstance(c, dict) and isinstance(c.get("roles"), list)
                      and isinstance(c.get("labels"), list))
            problem = "" if usable else "no roles and labels lists"
        except (OSError, ValueError) as e:
            problem = str(e)
        if problem:
            print(f"ERROR {p}: not a usable check file from selsudo generate ({problem})")
            return 1
        configs.append(c)
    results = evaluate(configs, gather(configs))
    for level, msg in results:
        print(f"{level:5} {msg}")
    return 1 if any(level == "ERROR" for level, _ in results) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
