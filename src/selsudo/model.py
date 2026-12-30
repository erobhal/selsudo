"""The role file: reading and checking it. Free of SELinux lookups, so it can be tested anywhere."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

TREE_SUFFIX = "(/.*)?"
ACCESS = ("read", "append", "manage")
SERVICE_PERMS = ("start", "stop", "status", "reload", "enable", "disable")
# Services a role may connect to as a client (connect:). Each name stands for the platform's own interfaces,
# chosen and tested in selsudo (policy.CONNECT_RULES), so a role author needs no SELinux types for it.
CONNECT_SERVICES = ("postgresql",)
# Logs a role may read (logs:). journal: sudo journalctl, run in the role domain (policy.LOG_RULES).
LOG_SOURCES = ("journal",)
# policy: the platform's own interfaces (selinux-policy-devel), each called with the role's domain as its
# only argument: the way out for what the other keys do not cover, without a new selsudo release. Only the
# name's form and these refusals are checked here, and generate checks that the interface exists. What it
# allows is the role author's choice; the guards are constraints and still hold.
_INTERFACE = re.compile(r"[A-Za-z][A-Za-z0-9_]*")
_INTERFACE_RISKS = (
    (re.compile(r"(selinux|seutil)_.*"), "reaches SELinux itself (its mode, booleans, policy or labels)"),
    (re.compile(r".*(domtrans|unconfined).*|(.*_)?run(_.*)?"), "takes the role out of its own domain"),
    (re.compile(r"files_.*(manage|write|rw|create|delete|rename|relabel|setattr|append).*"),
     "changes generic system files; give the role's own paths under files instead"),
    # files_read_all_files reads shadow_t and cert_t; storage_raw_read_fixed_disk reads the whole disk.
    (re.compile(r"(.*_)?(all|raw)(_.*)?"), "reaches every file, device or domain of a kind"),
    # nsswitch: the attribute nsswitch_domain may read cert_t, and with it every private TLS key.
    (re.compile(r".*(shadow|cert|_key|keytab|secret|nsswitch).*"),
     "reaches secrets (passwords, private keys)"),
)


def interface_risk(name: str) -> str | None:
    """Why policy: may not call this interface without --force, or None. The same lines as the rest of the
    role file: the role stays in its domain, SELinux stays out of its reach, and generic system files and
    secrets are never given as a whole. By name only: it catches the obvious mistakes, it is no boundary."""
    return next((why for pattern, why in _INTERFACE_RISKS if pattern.fullmatch(name)), None)

# Paths too broad to get a type of their own. Relabeling them would affect the whole system.
PROTECTED_PATHS = frozenset([
    "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt",
    "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/usr/bin", "/usr/lib",
    "/usr/lib64", "/usr/local", "/usr/local/bin", "/usr/sbin", "/usr/share", "/var", "/var/lib",
    "/var/log", "/var/run", "/var/tmp", "/var/cache", "/var/spool",
])

# Where an application's own files live. A role path must lie below one of these; everything else
# (/usr, /run, /usr/local, /boot, home directories, ...) is refused outright. A denylist alone kept
# missing places root loads code from (/usr/local site-packages, /usr/share, /run). Below /etc the
# denylist that follows is still needed: /etc/tuned looks no different from /etc/myapp.
ALLOWED_ROOTS = ("/etc", "/opt", "/srv", "/var/cache", "/var/lib", "/var/log", "/var/spool")

# Paths no role may be granted: access there lets a member make root run their code outside the role
# (cron, PAM, sudoers, SSH and the like). A path is refused if it is one of these or lies below one, and a
# directory tree is refused if it contains one, since the tree's rule would cover it.
SENSITIVE_DIRS = (
    "/etc/pam.d", "/etc/security", "/etc/selinux", "/etc/selsudo", "/etc/ssh", "/etc/sssd", "/etc/audit",
    "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
    "/etc/crontab", "/etc/anacrontab", "/etc/systemd", "/etc/bashrc", "/etc/environment",
    "/etc/ld.so.conf.d", "/etc/modprobe.d", "/etc/modules-load.d", "/etc/sysctl.conf", "/etc/sysctl.d",
    "/etc/udev", "/etc/tmpfiles.d", "/etc/polkit-1", "/etc/krb5.keytab", "/etc/login.defs",
    "/etc/nsswitch.conf", "/etc/rc.d", "/etc/init.d", "/etc/puppetlabs",
    # Read by root processes and able to run code there: EnvironmentFile= of services (LD_PRELOAD), logrotate
    # postrotate scripts, package sources and their keys (rpm scriptlets), rsyslog omprog, root's shells.
    "/etc/sysconfig", "/etc/default", "/etc/logrotate.conf", "/etc/logrotate.d", "/etc/yum.conf",
    "/etc/yum.repos.d", "/etc/dnf", "/etc/rpm", "/etc/pki/rpm-gpg", "/etc/rsyslog.conf", "/etc/rsyslog.d",
    "/etc/bash_completion.d",
    # More of the same: the initramfs and boot, kernel-install hooks,
    # mounts and NFS exports, alternatives links, tuned profiles, crypto policies and PKCS#11 modules, and
    # configuration that root's own tools run commands from. NetworkManager, DHCP and PPP run hook scripts.
    "/etc/dracut.conf", "/etc/dracut.conf.d", "/etc/kdump.conf", "/etc/kernel", "/etc/grub.d",
    "/etc/grub2.cfg", "/etc/grub2-efi.cfg", "/etc/fstab", "/etc/crypttab", "/etc/exports", "/etc/exports.d",
    "/etc/alternatives", "/etc/tuned", "/etc/crypto-policies", "/etc/pkcs11", "/etc/gitconfig",
    "/etc/tmux.conf", "/etc/screenrc", "/etc/vimrc", "/etc/virc", "/etc/zshrc", "/etc/zshenv",
    "/etc/zprofile", "/etc/zlogin", "/etc/zlogout", "/etc/csh.cshrc", "/etc/csh.login", "/etc/skel",
    "/etc/xdg", "/etc/NetworkManager", "/etc/dhcp", "/etc/ppp", "/etc/containers", "/etc/libvirt",
    "/etc/aliases", "/etc/at.allow", "/etc/at.deny", "/etc/cron.allow", "/etc/cron.deny", "/etc/krb5.conf",
    "/etc/krb5.conf.d", "/etc/hosts.allow", "/etc/hosts.deny",
    "/root", "/home", "/boot", "/bin", "/sbin", "/lib", "/lib64",
    "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/usr/share/polkit-1",
    "/var/lib/selinux", "/var/spool/cron", "/var/log/audit", "/opt/puppetlabs",
    "/var/lib/alternatives", "/var/lib/rpm", "/var/lib/dnf", "/var/lib/yum", "/var/lib/sss",
    "/var/lib/systemd", "/var/lib/polkit-1", "/var/lib/AccountsService", "/var/lib/containers",
    "/var/lib/libvirt", "/var/lib/puppet", "/var/spool/at", "/var/spool/anacron", "/var/cache/dnf",
)
# Matched as string prefixes: /etc/sudo covers /etc/sudoers, /etc/sudoers.d and /etc/sudo.conf.
# Entries here and in SENSITIVE_DIRS outside ALLOWED_ROOTS (/root, /usr/bin, /usr/lib, ...) are never reached
# today, as sensitive_reason refuses such paths first; they stay in case ALLOWED_ROOTS grows.
SENSITIVE_PREFIXES = (
    "/etc/sudo", "/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/group", "/etc/profile", "/etc/ld.so.",
    "/usr/lib",
)

# All checks use fullmatch: "$" with re.match also accepts a trailing newline.
_LITERAL = re.compile(r"(/[A-Za-z0-9._@+-]+)+/?")
_NAME = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*")
_GROUP = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*")
_UNIT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.@-]*\.service")
_SOURCE = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._-]*")
# A command for sudoers: an absolute program path, optionally followed by arguments separated by single
# spaces. Characters sudoers gives a meaning of its own (, : = \ # " ! and the like) are refused, so a role
# file cannot write a rule of its own into the command list. * and ? are sudoers wildcards in arguments.
_COMMAND = re.compile(r"(/[A-Za-z0-9._+-]+)+( [A-Za-z0-9._+/@%*?-]+)*")
SYSTEMCTL = "/usr/bin/systemctl"
NO_ASK_PASSWORD = "--no-ask-password"
JOURNALCTL = "/usr/bin/journalctl"
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")

# The shared login module and the types it declares. A role file must not replace or extend them.
RESERVED_NAMES = frozenset({"login", "login_guard"})
RESERVED_PREFIX = "selsudo"

_TYPE = re.compile(r"[a-z][a-z0-9]*(_[a-z0-9]+)*_t")

# Types a full-root role cannot be denied: its shell, sudo and every program would stop working (programs,
# libraries, the dynamic loader, /etc, /proc, /sys, terminals, standard devices). The deny guard is shared,
# so it would hit every full-root role on the server.
NEEDED_TYPES = frozenset({
    "bin_t", "shell_exec_t", "sbin_t", "lib_t", "ld_so_t", "ld_so_cache_t", "textrel_shlib_t", "usr_t",
    "root_t", "etc_t", "locale_t", "passwd_file_t", "sudo_exec_t", "proc_t", "sysfs_t", "device_t",
    "devpts_t", "user_devpts_t", "ptmx_t", "devtty_t", "tty_device_t", "null_device_t", "zero_device_t",
    "random_device_t", "urandom_device_t", "security_t", "selinux_config_t", "default_context_t",
    "file_context_t",
})


# Added to a refusal that --force would turn into a warning.
FORCE_HINT = " (selsudo generate --force accepts it)"


def sensitive_reason(base: str, is_tree: bool) -> str | None:
    """Why a literal path must not be granted, or None. The caller has refused '.' and '..' already."""
    parts = base.strip("/").split("/")
    if ".ssh" in parts:
        return "is an SSH key directory"
    if not any(base.startswith(r + "/") for r in ALLOWED_ROOTS):
        return f"is not below an application directory ({', '.join(ALLOWED_ROOTS)})"
    for d in SENSITIVE_DIRS:
        if base == d or base.startswith(d + "/"):
            return f"is {d} or lies below it"
        if is_tree and d.startswith(base + "/"):
            return f"contains {d}"
    for p in SENSITIVE_PREFIXES:
        if base.startswith(p):
            return f"starts with {p}"
        if is_tree and p.startswith(base + "/"):
            return f"contains {p}*"
    return None


@dataclass(frozen=True)
class FileAccess:
    path: str          # as written, for example /etc/myapp(/.*)?
    access: str        # read | append | manage
    forced: str = ""   # why the path would have been refused without --force; empty if it was not

    @property
    def is_tree(self) -> bool:
        return self.path.endswith(TREE_SUFFIX)

    @property
    def base(self) -> str:
        """The literal path without the tree suffix."""
        p = self.path[: -len(TREE_SUFFIX)] if self.is_tree else self.path
        return p.rstrip("/") or "/"


@dataclass(frozen=True)
class TypeAccess:
    """Access to every file with an existing type (types: in a role file), wherever the files are."""
    type: str
    access: str               # read | append | manage, always as a tree: directories, files and links
    # Where such files live, only so that the role may search the directories above them. Nothing is
    # relabeled, and the paths need not lie below ALLOWED_ROOTS: reaching /data/pgsql is why types: exists.
    paths: tuple[str, ...] = ()


@dataclass(frozen=True)
class Service:
    unit: str
    allow: tuple[str, ...]

    @property
    def stem(self) -> str:
        """The unit name without .service, as systemctl also accepts it."""
        return self.unit[: -len(".service")]


@dataclass
class Role:
    name: str
    group: str
    description: str = ""
    files: list[FileAccess] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    # Full root apart from the deny paths and types. Such a role has no files or services.
    full_root: bool = False
    deny: list[FileAccess] = field(default_factory=list)
    # Existing SELinux types denied as they are: every file with the type, also files created later.
    deny_types: list[str] = field(default_factory=list)
    # What members may run through sudo. None: the key is missing, and the sudoers rule says ALL (a
    # warning); the SELinux domain is then the only limit. Full-root roles always get ALL.
    commands: list[str] | None = None
    # Services the role may connect to as a client, from CONNECT_SERVICES.
    connect: list[str] = field(default_factory=list)
    # Logs the role may read, from LOG_SOURCES.
    logs: list[str] = field(default_factory=list)
    # Existing file types the role gets as they are (types:). Generate refuses generic and sensitive ones.
    types: list[TypeAccess] = field(default_factory=list)
    # The platform's interfaces the role file names (policy:), each called with the role's domain.
    policy: list[str] = field(default_factory=list)

    @property
    def role(self) -> str:
        return f"{self.name}_r"

    @property
    def domain(self) -> str:
        return f"{self.name}_t"

    @property
    def user(self) -> str:
        return f"{self.name}_u"

    def sudo_commands(self) -> list[str] | None:
        """The command list of the role's sudoers rule, or None for ALL: the systemctl commands of its
        services, journalctl for logs: [journal] (no arguments listed, so any: journalctl only reads what
        the role domain may read), then the commands of the role file. restart comes with start and stop together. A unit
        is listed with and without .service, the two ways people type it, and each command also with
        --no-ask-password: without it systemctl starts its password agent, which the role is denied (it
        could capture passphrases), and prints "Permission denied" although the action succeeded."""
        if self.full_root or self.commands is None:
            return None
        out: list[str] = []
        for svc in self.services:
            actions = list(svc.allow)
            if "start" in actions and "stop" in actions:
                actions.insert(actions.index("stop") + 1, "restart")
            for a in actions:
                for unit in (svc.unit, svc.stem):
                    out.append(f"{SYSTEMCTL} {a} {unit}")
                    out.append(f"{SYSTEMCTL} {NO_ASK_PASSWORD} {a} {unit}")
        if "journal" in self.logs:
            out.append(JOURNALCTL)
        out += self.commands
        return list(dict.fromkeys(out))

    def defaults(self) -> str:
        """The group's Defaults line: every sudo rule its members have, also the site's own rules without
        ROLE=, runs in the role. Without it such rules would run in the login domain, which the login guard
        keeps sudo out of, so members would silently lose them."""
        return f"Defaults:%{self.group} role={self.role}, type={self.domain}"

    def sudoers(self, module: str) -> str:
        """The role's sudoers lines: the group's Defaults line, a command alias when it has a command list,
        and the rule. The rule keeps ROLE=/TYPE= of its own, so it reads correctly without the Defaults line."""
        rule = f"%{self.group} ALL=(root) ROLE={self.role} TYPE={self.domain}"
        cmds = self.sudo_commands()
        if cmds is None:
            return f"{self.defaults()}\n{rule} ALL\n"
        alias = f"{module}_{self.name}".upper()
        return f"{self.defaults()}\nCmnd_Alias {alias} = {', '.join(cmds)}\n{rule} {alias}\n"


@dataclass
class Config:
    name: str
    roles: list[Role]
    source: str = ""
    force: bool = False
    # Refusals that --force turned into warnings. generate() adds its own.
    warnings: list[str] = field(default_factory=list)
    # The model's warnings alone, as loaded: generate() starts from these on every run.
    load_warnings: list[str] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        self.load_warnings = list(self.warnings)

    @property
    def module(self) -> str:
        return f"selsudo_{self.name}"


class ProblemsError(Exception):
    """Carries every problem found, one per line."""

    def __init__(self, problems: list[str]):
        super().__init__("\n".join(problems))
        self.problems = problems


class RoleFileError(ProblemsError):
    """The role file cannot be used."""


def _expect(value: Any, kind: type, where: str, problems: list[str]) -> bool:
    if not isinstance(value, kind):
        problems.append(f"{where}: expected {kind.__name__}, got {type(value).__name__}")
        return False
    return True


def _keys(d: dict, allowed: set[str], required: set[str], where: str, problems: list[str]) -> None:
    for k in sorted(set(d) - allowed, key=str):
        problems.append(f"{where}: unknown key {k!r}")
    for k in sorted(required - set(d)):
        problems.append(f"{where}: missing key {k!r}")


def _has_dot_part(path: str) -> bool:
    return any(p in (".", "..") for p in path.strip("/").split("/"))


def _literal(path: str, access: str, w: str, problems: list[str]) -> FileAccess | None:
    """The path as a FileAccess if it is a literal path (optionally a tree) without '.' or '..'."""
    fa = FileAccess(path, access)
    if not _LITERAL.fullmatch(fa.base):
        problems.append(f"{w}: {path!r}: only literal paths, optionally followed by {TREE_SUFFIX}")
        return None
    if _has_dot_part(fa.base):
        problems.append(f"{w}: {path!r} contains '.' or '..'")
        return None
    return fa


def _once(key: str, seen: set[str], w: str, problems: list[str]) -> None:
    if key in seen:
        problems.append(f"{w}: {key} appears twice in this role")
    seen.add(key)


def _refuse(msg: str, force: bool, problems: list[str], warnings: list[str]) -> None:
    """A refusal for safety reasons: an error, or with --force a warning."""
    if force:
        warnings.append(f"{msg}; accepted with --force")
    else:
        problems.append(msg + FORCE_HINT)


def _files(items: Any, where: str, problems: list[str], warnings: list[str], force: bool) -> list[FileAccess]:
    out: list[FileAccess] = []
    if not _expect(items, list, where, problems):
        return out
    seen: set[str] = set()
    for i, f in enumerate(items):
        w = f"{where}/{i}"
        if not _expect(f, dict, w, problems):
            continue
        _keys(f, {"path", "access"}, {"path", "access"}, w, problems)
        path, access = f.get("path"), f.get("access")
        if not isinstance(path, str) or not isinstance(access, str):
            continue
        if access not in ACCESS:
            problems.append(f"{w}: access must be one of {', '.join(ACCESS)}")
        fa = _literal(path, access, w, problems)
        if fa is None:
            continue
        # Safety refusals. With --force the path is kept, marked, and the policy step decides how.
        if fa.base in PROTECTED_PATHS:
            reason = f"{fa.base} is too broad: a type of its own would relabel a system directory"
        else:
            why = sensitive_reason(fa.base, fa.is_tree)
            reason = f"{path} {why}; access there leads to root outside the role" if why else ""
        if reason:
            _refuse(f"{w}: {reason}", force, problems, warnings)
            if not force:
                continue
            fa = FileAccess(path, access, reason)
        _once(fa.base, seen, w, problems)
        out.append(fa)
    return out


def _services(items: Any, where: str, problems: list[str]) -> list[Service]:
    out: list[Service] = []
    if not _expect(items, list, where, problems):
        return out
    seen: set[str] = set()
    for i, s in enumerate(items):
        w = f"{where}/{i}"
        if not _expect(s, dict, w, problems):
            continue
        _keys(s, {"unit", "allow"}, {"unit", "allow"}, w, problems)
        unit, allow = s.get("unit"), s.get("allow")
        if not isinstance(unit, str) or not _UNIT.fullmatch(unit):
            problems.append(f"{w}: unit must be a unit name ending in .service")
            continue
        if not isinstance(allow, list) or not allow or any(a not in SERVICE_PERMS for a in allow):
            problems.append(f"{w}: allow must be a list of {', '.join(SERVICE_PERMS)}")
            continue
        _once(unit, seen, w, problems)
        out.append(Service(unit, tuple(dict.fromkeys(allow))))
    return out


def _deny(items: Any, where: str, problems: list[str]) -> list[FileAccess]:
    """Paths a full_root role may not touch. Denying is never unsafe, so only the form is checked, and
    system directories, which a type of their own would relabel for the whole system."""
    out: list[FileAccess] = []
    if not _expect(items, list, where, problems):
        return out
    seen: set[str] = set()
    for i, path in enumerate(items):
        w = f"{where}/{i}"
        if not isinstance(path, str):
            problems.append(f"{w}: a path, for example /etc/shadow or /etc/myapp/secret(/.*)?")
            continue
        fa = _literal(path, "deny", w, problems)
        if fa is None:
            continue
        if fa.base in PROTECTED_PATHS:
            problems.append(f"{w}: {fa.base} is too broad: a type of its own would relabel a system directory")
            continue
        _once(fa.base, seen, w, problems)
        out.append(fa)
    return out


def _commands(items: Any, where: str, problems: list[str]) -> list[str]:
    """The role file's command list: absolute programs with optional fixed arguments."""
    out: list[str] = []
    if not _expect(items, list, where, problems):
        return out
    for i, c in enumerate(items):
        w = f"{where}/{i}"
        if not isinstance(c, str) or not _COMMAND.fullmatch(c) or len(c) > 256:
            problems.append(f"{w}: {c!r}: an absolute program path with optional arguments, for example "
                            "/usr/bin/tail -n 100 /var/log/myapp/app.log (no , : = \\ # quotes or tabs)")
        elif _has_dot_part(c.split(" ")[0]):
            problems.append(f"{w}: {c!r} contains '.' or '..'")
        elif c in out:
            problems.append(f"{w}: {c} appears twice in this role")
        else:
            out.append(c)
    return out


def _connect(items: Any, where: str, problems: list[str]) -> list[str]:
    """Services the role connects to as a client: names from CONNECT_SERVICES."""
    out: list[str] = []
    if not _expect(items, list, where, problems):
        return out
    for i, s in enumerate(items):
        w = f"{where}/{i}"
        if s not in CONNECT_SERVICES:
            problems.append(f"{w}: {s!r}: selsudo knows how to connect to {', '.join(CONNECT_SERVICES)}")
        elif s in out:
            problems.append(f"{w}: {s} appears twice in this role")
        else:
            out.append(s)
    return out


def _logs(items: Any, where: str, problems: list[str]) -> list[str]:
    """Logs the role reads: names from LOG_SOURCES."""
    out: list[str] = []
    if not _expect(items, list, where, problems):
        return out
    for i, s in enumerate(items):
        w = f"{where}/{i}"
        if s not in LOG_SOURCES:
            problems.append(f"{w}: {s!r}: selsudo knows how to read {', '.join(LOG_SOURCES)}")
        elif s in out:
            problems.append(f"{w}: {s} appears twice in this role")
        else:
            out.append(s)
    return out


def _types(items: Any, where: str, problems: list[str]) -> list[TypeAccess]:
    """Existing file types the role gets: type, access and optional paths. Only the form is checked here;
    whether the type exists, is a file type and is safe to give is checked by generate."""
    out: list[TypeAccess] = []
    if not _expect(items, list, where, problems):
        return out
    seen: set[str] = set()
    for i, t in enumerate(items):
        w = f"{where}/{i}"
        if not _expect(t, dict, w, problems):
            continue
        _keys(t, {"type", "access", "paths"}, {"type", "access"}, w, problems)
        name, access, paths = t.get("type"), t.get("access"), t.get("paths", [])
        if not isinstance(name, str) or not _TYPE.fullmatch(name) or len(name) > 64:
            problems.append(f"{w}/type: {name!r}: an SELinux file type, for example postgresql_db_t (see ls -Z)")
            continue
        if name.startswith(RESERVED_PREFIX):
            problems.append(f"{w}/type: {name} is one of selsudo's own types; give its path under files")
            continue
        if access not in ACCESS:
            problems.append(f"{w}/access: must be one of {', '.join(ACCESS)}")
        found: list[str] = []
        if _expect(paths, list, f"{w}/paths", problems):
            for j, p in enumerate(paths):
                pw = f"{w}/paths/{j}"
                if not isinstance(p, str) or not _LITERAL.fullmatch(p):
                    problems.append(f"{pw}: {p!r}: a literal directory, for example /data/pgsql")
                elif _has_dot_part(p):
                    problems.append(f"{pw}: {p!r} contains '.' or '..'")
                elif (p.rstrip("/") or "/") in found:
                    problems.append(f"{pw}: {p} appears twice")
                else:
                    found.append(p.rstrip("/") or "/")
        _once(name, seen, w, problems)
        out.append(TypeAccess(name, access if isinstance(access, str) else "", tuple(found)))
    return out


def _policy(items: Any, where: str, problems: list[str], warnings: list[str], force: bool) -> list[str]:
    """The platform's interfaces the role calls (policy:). Only the form and interface_risk are checked here;
    whether each exists in the target policy is checked by generate."""
    out: list[str] = []
    if not _expect(items, list, where, problems):
        return out
    for i, name in enumerate(items):
        w = f"{where}/{i}"
        if not isinstance(name, str) or not _INTERFACE.fullmatch(name) or len(name) > 100:
            problems.append(f"{w}: {name!r}: the name of an interface of the platform's policy, for example "
                            "postgresql_stream_connect (audit2allow -R suggests them)")
            continue
        if name in out:
            problems.append(f"{w}: {name} appears twice in this role")
            continue
        why = interface_risk(name)
        if why:
            _refuse(f"{w}: {name} {why}", force, problems, warnings)
            if not force:
                continue
        out.append(name)
    return out


def sudo_all_warnings(cfg: Config) -> list[str]:
    """One warning per role whose sudoers rule says ALL although it is not a full-root role."""
    return [f"roles/{r.name}: no commands list, so its sudoers rule allows ALL commands and only the SELinux "
            "domain limits it; list what members run under commands" for r in cfg.roles
            if not r.full_root and r.commands is None]


def policy_warnings(cfg: Config) -> list[str]:
    """One warning per role with policy: lines, so that they are read at every build and in the review."""
    return [f"roles/{r.name}: policy calls {', '.join(r.policy)}. selsudo does not check what these platform "
            "interfaces allow: the guards still hold, but anything else they give, the role gets"
            for r in cfg.roles if r.policy]


def _deny_types(items: Any, where: str, problems: list[str]) -> list[str]:
    """Types a full_root role may not touch. Only the form is checked here; whether the type exists in the
    target policy is checked by generate."""
    out: list[str] = []
    if not _expect(items, list, where, problems):
        return out
    for i, t in enumerate(items):
        w = f"{where}/{i}"
        if not isinstance(t, str) or not _TYPE.fullmatch(t) or len(t) > 64:
            problems.append(f"{w}: {t!r}: an SELinux file type, for example user_tmp_t (see ls -Z)")
        elif t in NEEDED_TYPES:
            problems.append(f"{w}: {t} cannot be denied: the role's shell, sudo or every program needs it")
        elif t in out:
            problems.append(f"{w}: {t} appears twice in this role")
        else:
            out.append(t)
    return out


def from_dict(data: Any, source: str = "", force: bool = False) -> Config:
    """Checks the whole file and raises RoleFileError with every problem, or returns the config.

    With force, refusals for safety reasons become warnings in Config.warnings. Errors in the form of the
    file stay errors."""
    problems: list[str] = []
    warnings: list[str] = []
    if not _expect(data, dict, "(file)", problems):
        raise RoleFileError(problems)
    _keys(data, {"name", "roles"}, {"name", "roles"}, "(file)", problems)
    name = _file_name(data.get("name"), problems)
    roles: list[Role] = []
    groups: dict[str, str] = {}      # group -> the role that has it
    raw = data.get("roles")
    if _expect(raw, dict, "roles", problems):
        if not raw:
            problems.append("roles: at least one role is needed")
        for rname, r in raw.items():
            role = _role(rname, r, groups, problems, warnings, force)
            if role is not None:
                roles.append(role)
    if problems:
        raise RoleFileError(problems)
    return Config(name, roles, source, force, warnings)


def _file_name(name: Any, problems: list[str]) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name) or len(name) > 30:
        problems.append("name: lower-case letters, digits and single underscores, at most 30 characters")
        return "invalid"
    if name in RESERVED_NAMES or name.startswith(RESERVED_PREFIX):
        problems.append(f"name: {name} is reserved for selsudo's own login module")
    return name


def _role(rname: Any, r: Any, groups: dict[str, str], problems: list[str], warnings: list[str],
          force: bool) -> Role | None:
    """One role, or None if its name or shape is too broken to go on; every problem goes to problems."""
    w = f"roles/{rname}"
    if not isinstance(rname, str) or not _NAME.fullmatch(rname) or len(rname) > 30:
        problems.append(f"{w}: role names are lower-case letters, digits and single underscores, "
                        "at most 30 characters")
        return None
    if rname.startswith(RESERVED_PREFIX):
        problems.append(f"{w}: role names starting with {RESERVED_PREFIX} are reserved")
    if not _expect(r, dict, w, problems):
        return None
    keys = {"group", "description", "files", "services", "full_root", "deny", "deny_types", "commands",
            "connect", "logs", "types", "policy"}
    _keys(r, keys, {"group"}, w, problems)
    group = r.get("group")
    if not isinstance(group, str) or not _GROUP.fullmatch(group):
        problems.append(f"{w}/group: a Linux group name (letters, digits, '_', '.', '@', '-')")
        group = ""
    elif group in groups:
        problems.append(f"{w}/group: {group} is already the group of role {groups[group]}; "
                        "SELinux maps a group to one user, so each role needs its own group")
    else:
        groups[group] = rname
    desc = r.get("description", "")
    if not isinstance(desc, str) or _CONTROL.search(desc):
        problems.append(f"{w}/description: one line of text without control characters")
        desc = ""
    full_root = r.get("full_root", False)
    if not isinstance(full_root, bool):
        problems.append(f"{w}/full_root: true or false")
        full_root = False
    if full_root:
        return _full_root_role(rname, group, desc, r, w, problems)
    return _allow_list_role(rname, group, desc, r, w, problems, warnings, force)


def _full_root_role(rname: str, group: str, desc: str, r: dict, w: str, problems: list[str]) -> Role:
    """Everything apart from the deny paths and types: files and services would add nothing."""
    for k in ("files", "services", "commands", "connect", "logs", "types", "policy"):
        if k in r:
            problems.append(f"{w}/{k}: a full_root role gets everything; list exceptions under deny")
    # A key left empty (null) is an error, like a missing list anywhere else.
    deny = _deny(r.get("deny", []), f"{w}/deny", problems)
    deny_types = _deny_types(r.get("deny_types", []), f"{w}/deny_types", problems)
    if not r.get("deny") and not r.get("deny_types"):
        problems.append(f"{w}/deny: a full_root role needs at least one deny path or deny type; "
                        "without one, plain sudo does the same")
    return Role(rname, group, desc, full_root=True, deny=deny, deny_types=deny_types)


def _allow_list_role(rname: str, group: str, desc: str, r: dict, w: str, problems: list[str],
                     warnings: list[str], force: bool) -> Role:
    """Only its files and services, and with a commands list only those commands through sudo."""
    for k in ("deny", "deny_types"):
        if k in r:
            problems.append(f"{w}/{k}: only for full_root roles; other roles get only their files")
    role = Role(rname, group, desc,
                _files(r.get("files", []), f"{w}/files", problems, warnings, force),
                _services(r.get("services", []), f"{w}/services", problems))
    role.connect = _connect(r.get("connect", []), f"{w}/connect", problems)
    role.logs = _logs(r.get("logs", []), f"{w}/logs", problems)
    role.types = _types(r.get("types", []), f"{w}/types", problems)
    role.policy = _policy(r.get("policy", []), f"{w}/policy", problems, warnings, force)
    if "commands" in r:
        # An empty list is allowed: the role runs only the systemctl commands of its services.
        # An empty key (null) is not: it is too easily meant as "no list", which means ALL.
        role.commands = _commands(r["commands"], f"{w}/commands", problems)
        if not role.sudo_commands():
            problems.append(f"{w}/commands: the role may run no command; list at least one, or "
                            "give it services")
    if not (role.files or role.services or role.connect or role.logs or role.types or role.policy):
        problems.append(f"{w}: the role grants nothing")
    return role


# A role file is a page of text. The limit keeps the checks quick whatever is in it.
MAX_FILE = 64 * 1024


def _hidden(char: str) -> bool:
    """Characters a reviewer's tool may not show as they are: control characters and line breaks other than
    LF (PyYAML and splitlines end a comment at some of them, git diff does not), and invisible characters or
    ones that reorder text."""
    return char not in "\n\t" and unicodedata.category(char) in ("Cc", "Cf", "Zl", "Zp")


def read_plain(path: str | Path) -> str:
    """The text of a role file or absent list, with LF line ends. Raises RoleFileError unless it is a small,
    regular UTF-8 file whose text a reviewer sees the same way as the parser. Symlinks are refused: in a git
    working copy they come from whoever could push, and point anywhere on this host."""
    path = Path(path)
    try:
        if path.is_symlink() or not path.is_file():
            if not path.is_symlink() and not path.exists():
                raise RoleFileError([f"{path}: no such file"])
            raise RoleFileError([f"{path}: not a regular file (symlinks are not followed)"])
        with path.open("rb") as fh:
            raw = fh.read(MAX_FILE + 1)
    except OSError as e:
        raise RoleFileError([f"{path}: {e}"]) from e
    if len(raw) > MAX_FILE:
        raise RoleFileError([f"{path}: larger than {MAX_FILE // 1024} KiB"])
    try:
        text = raw.decode("utf-8-sig").replace("\r\n", "\n")
    except UnicodeDecodeError as e:
        raise RoleFileError([f"{path}: not UTF-8 text ({e.reason} at byte {e.start})"]) from e
    problems = [f"{path}: line {n}: the character U+{ord(c):04X} is not allowed: it can hide text from a reviewer"
                for n, line in enumerate(text.split("\n"), 1) for c in dict.fromkeys(filter(_hidden, line))]
    if problems:
        raise RoleFileError(problems)
    return text


class _Loader(yaml.SafeLoader):
    """Plain YAML only. An alias lets a small file stand for a huge one, and of a repeated key PyYAML keeps the
    last without a word, so the file would say one thing and do another."""

    def compose_node(self, parent: Any, index: Any) -> Any:
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            self._no_references(event.start_mark)
        return super().compose_node(parent, index)

    def construct_mapping(self, node: Any, deep: bool = False) -> dict:
        seen = set()
        for key_node, _ in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                self._no_references(key_node.start_mark)
            if not isinstance(key_node, yaml.ScalarNode):
                continue  # a list or mapping as a key: refused by PyYAML itself
            key = self.construct_object(key_node)
            if key in seen:
                raise yaml.constructor.ConstructorError(None, None, f"{key!r} appears twice", key_node.start_mark)
            seen.add(key)
        return super().construct_mapping(node, deep)

    @staticmethod
    def _no_references(mark: Any) -> None:
        raise yaml.composer.ComposerError(None, None, "aliases, anchors and merge keys (*, &, <<) are not allowed",
                                          mark)


def load(path: str | Path, force: bool = False) -> Config:
    path = Path(path)
    # The file name is written into comments of the generated files: odd characters could add lines there.
    if not _SOURCE.fullmatch(path.name):
        raise RoleFileError([(f"{path.name!r}: role file names may only contain letters, digits, '.', '_' "
                             "and '-', and must not start with '-'")])
    text = read_plain(path)
    try:
        data = yaml.load(text, Loader=_Loader)  # a SafeLoader
    except RecursionError as e:
        raise RoleFileError([f"{path}: nested too deeply"]) from e
    except (yaml.YAMLError, ValueError) as e:  # ValueError: a date or number that is none, such as 2026-99-99
        raise RoleFileError([f"{path}: {e}"]) from e
    return from_dict(data, source=path.name, force=force)
