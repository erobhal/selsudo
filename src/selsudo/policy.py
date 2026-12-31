"""Turns a role file into SELinux policy sources and the plain files Puppet puts on a server."""

from __future__ import annotations

import json
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from selsudo import __version__
from selsudo.model import (
    FORCE_HINT,
    NEEDED_TYPES,
    PROTECTED_PATHS,
    TREE_SUFFIX,
    Config,
    FileAccess,
    Role,
    Service,
)

LOGIN_MODULE = "selsudo_login"
LOGIN_GUARD = "selsudo_login_guard"
ROLE_GUARD = "selsudo_role_guard"
ROLE_ATTRIBUTE = "selsudo_role_domain"
# Full-root roles and the types they are denied, for DENY_GUARD.cil.
DENY_GUARD = "selsudo_deny_guard"
DENY_DOMAIN = "selsudo_deny_domain"
DENIED_TYPE = "selsudo_denied_type"
# Relabeled by the login module (sesh reads it in the role domain); restorecon it after installing or
# removing that module.
SUDO_CONF = "/etc/sudo.conf"
SUDO_CONF_TYPE = "selsudo_sudo_conf_t"
LOGIN_ROLE = "selsudo_login_r"
LOGIN_DOMAIN = "selsudo_login_t"
MLS_RANGE = "s0-s0:c0.c1023"
UNIT_DIRS = ("/etc/systemd/system", "/usr/lib/systemd/system")

# Generic types shared by many files. A role given access to one would reach everything with it, so the
# path gets a type of its own instead. Home directory types are not generic on purpose: such a path is
# refused by the model already.
GENERIC_TYPES = frozenset([
    "etc_t", "var_t", "var_log_t", "var_lib_t", "var_run_t", "var_spool_t", "usr_t", "bin_t",
    "lib_t", "src_t", "default_t", "tmp_t", "mnt_t",
])
GENERIC_UNIT_TYPES = frozenset({"systemd_unit_file_t"})

# A path that keeps its type gives the role that access to every file of the type. For these types that
# means secrets or code run by root elsewhere, so such a path is refused: read on
# /etc/pki/tls/certs/x.crt would keep cert_t, and with it give every private TLS key.
SENSITIVE_TYPES = frozenset([
    "shadow_t", "passwd_file_t", "security_t", "selinux_config_t", "default_context_t", "file_context_t",
    "semanage_store_t", "auth_cache_t", "auditd_log_t", "auditd_etc_t", "home_root_t", "cron_spool_t",
    "system_cron_spool_t", "user_cron_spool_t", "boot_t", "modules_object_t", "ld_so_t", "ld_so_cache_t",
    "textrel_shlib_t", "systemd_unit_file_t", "sssd_var_lib_t", "sssd_public_t",
    # Configuration that root daemons act on, reachable through another path than the denied one.
    "udev_rules_t", "udev_var_run_t", "modules_conf_t", "systemd_tmpfiles_conf_t", "init_var_run_t",
    "systemd_passwd_var_run_t", "puppet_etc_t", "NetworkManager_etc_t", "NetworkManager_etc_rw_t",
    "tuned_etc_t", "tuned_rw_etc_t", "exports_t", "etc_aliases_t", "bootloader_etc_t", "sudo_db_t",
    "rpm_var_lib_t", "krb5_conf_t", "sssd_conf_t", "virt_etc_t", "container_config_t",
    # system_conf_t: package sources (yum.repos.d) and sysctl.conf.
    "system_conf_t", "syslog_conf_t", "dhcp_etc_t", "pppd_etc_t", "pppd_etc_rw_t", "kdump_etc_t", "dbusd_etc_t",
    "rpm_var_cache_t", "puppet_var_lib_t", "cloud_var_lib_t", "policykit_var_lib_t", "virt_var_lib_t",
    "container_var_lib_t",
])
_SENSITIVE_TYPE = re.compile(r".*(cert|_key|_keytab|_exec|_home|_home_dir|_secret)_t")


# connect: in a role file. Per service: the types that must exist in the target policy, and the platform's
# interfaces that give a client what it needs. Never write or create on the service's data: psql's history
# file and the database share postgresql_db_t, so directory search is all a client gets there.
CONNECT_RULES = {
    "postgresql": (("postgresql_t", "postgresql_var_run_t", "postgresql_db_t"),
                   ("postgresql_stream_connect({d})", "postgresql_search_db({d})")),
}

# logs: in a role file. Like CONNECT_RULES: the types that must exist, and the platform's interfaces.
# journal: journalctl runs in the role domain, not in the platform's journalctl_t. That domain may run any
# program of base_ro_file_type and read etc_t, and is not a role domain, so a shell started from the pager
# would leave selsudo_role_guard behind. The journal files are var_log_t, a generic type that types: refuses:
# here the role reads every var_log_t file on purpose (messages and secure too), read only. watch lets
# journalctl -f wake up at once instead of polling, map lets it read a volatile journal in /run/log/journal,
# and init_var_lib_t holds the message catalog (/var/lib/systemd/catalog/database), which journalctl maps:
# without it journalctl prints "Failed to find catalog entry" for every entry with a message ID. That type
# also has the timer stamps, and on Rocky 9 the random seed (/var/lib/systemd/random-seed; random_seed_t on
# Rocky 10). fs_getattr_tmpfs, fs_getattr_xattr_fs: journalctl checks the file systems of /run and /
# (statfs), nothing in them.
LOG_RULES = {
    "journal": (("journalctl_exec_t", "var_log_t", "syslogd_var_run_t", "init_var_lib_t"),
                ("journalctl_exec({d})", "logging_read_generic_logs({d})", "logging_read_syslog_pid({d})",
                 "logging_mmap_journal({d})", "logging_watch_generic_log_dirs({d})",
                 "logging_watch_journal_dir({d})", "init_search_var_lib_dirs({d})",
                 "init_mmap_read_var_lib_files({d})", "fs_getattr_tmpfs({d})", "fs_getattr_xattr_fs({d})")),
}


def sensitive_type(t: str) -> bool:
    return t in SENSITIVE_TYPES or _SENSITIVE_TYPE.fullmatch(t) is not None

# Where a login may start a session of the login role. default_contexts does not know the new role, so
# every SELinux user of a role needs this file, or its members cannot log in. Rocky 10 starts SSH sessions in
# sshd_session_t; without it the login fails with "A valid context could not be obtained".
LOGIN_SOURCES = ("local_login_t", "remote_login_t", "sshd_t", "sshd_session_t", "cockpit_session_t",
                 "crond_t", "init_t")
LOGIN_CONTEXTS = "".join(f"system_r:{s}:s0\t{LOGIN_ROLE}:{LOGIN_DOMAIN}:s0\n" for s in LOGIN_SOURCES)

# Roles a selsudo SELinux user must never hold: `sudo -r`/`-t` on the command line overrides sudoers
# ROLE=/TYPE=, so the SELinux user's roles are the real limit.
FORBIDDEN_ROLES = ("unconfined_r", "sysadm_r", "secadm_r", "auditadm_r", "staff_r", "system_r")


class Lookup(Protocol):
    def type_of(self, path: str, is_dir: bool) -> str: ...
    def specific_below(self, base: str) -> list[str]: ...
    def exists(self, kind: str, name: str) -> bool: ...     # kind: type | role | user | file_type | device | interface


# An interface definition in selinux-policy-devel's include files, for policy: in a role file.
_INTERFACE_DEF = re.compile(r"^interface\(`([A-Za-z0-9_]+)'", re.MULTILINE)


class SystemLookup:
    """Lookups against the policy installed in the build container, the same version as the target."""

    FILE_CONTEXTS = "/etc/selinux/targeted/contexts/files/file_contexts"
    INCLUDE = "/usr/share/selinux/devel/include"

    def __init__(self):
        import selinux  # python3-libselinux
        import setools  # python3-setools

        self._selinux = selinux
        self._handle = selinux.selabel_open(selinux.SELABEL_CTX_FILE, None, 0)
        pol = setools.SELinuxPolicy()
        self._names = {"type": {str(t) for t in pol.types()}, "role": {str(r) for r in pol.roles()},
                       "user": {str(u) for u in pol.users()},
                       "file_type": {str(t) for t in pol.types()
                                     if "file_type" in {str(a) for a in t.attributes()}},
                       "device": {str(t) for t in pol.types()
                                  if "device_node" in {str(a) for a in t.attributes()}}}
        with open(self.FILE_CONTEXTS, encoding="utf-8", errors="replace") as f:
            self._fc = [ln.split()[0] for ln in f if ln.strip() and not ln.startswith("#")]
        self._interfaces: set[str] | None = None     # read on first use: only policy: needs them

    def type_of(self, path: str, is_dir: bool) -> str:
        _, ctx = self._selinux.selabel_lookup(self._handle, path, stat.S_IFDIR if is_dir else stat.S_IFREG)
        return ctx.split(":")[2]

    def specific_below(self, base: str) -> list[str]:
        prefix = base.rstrip("/") + "/"
        return sorted({r for r in self._fc if r.startswith(prefix) and len(r) > len(prefix)})

    def exists(self, kind: str, name: str) -> bool:
        if kind == "interface":
            if self._interfaces is None:
                self._interfaces = {m.group(1) for f in Path(self.INCLUDE).rglob("*.if")
                                    for m in _INTERFACE_DEF.finditer(f.read_text(encoding="utf-8",
                                                                                 errors="replace"))}
            return name in self._interfaces
        return name in self._names[kind]


class GenerateError(Exception):
    pass


@dataclass
class FileType:
    base: str
    is_tree: bool
    name: str          # the type the role gets access to
    new: bool          # True if selsudo declares it

    @property
    def fc_regex(self) -> str:
        return _fc_escape(self.base) + (TREE_SUFFIX if self.is_tree else "")


def _fc_escape(path: str) -> str:
    """A literal path as a file context regex. The model only allows [A-Za-z0-9._@+-] and '/'."""
    return re.sub(r"([.+])", r"\\\1", path)


def _slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")


def _ancestors(base: str) -> list[str]:
    """/var/log/myapp -> ['/', '/var', '/var/log']"""
    parts = base.strip("/").split("/")[:-1]
    return ["/"] + ["/" + "/".join(parts[: i + 1]) for i in range(len(parts))]


def _attr_macro(base: str) -> str:
    if base.startswith("/etc/"):
        return "files_config_file"
    if base.startswith("/var/log/"):
        return "logging_log_file"
    return "files_type"


def _access_rules(d: str, ft: FileType, access: str) -> list[str]:
    t = ft.name
    if ft.is_tree:
        if access == "manage":
            return [f"manage_dirs_pattern({d}, {t}, {t})", f"manage_files_pattern({d}, {t}, {t})",
                    f"manage_lnk_files_pattern({d}, {t}, {t})"]
        rules = [f"list_dirs_pattern({d}, {t}, {t})", f"read_files_pattern({d}, {t}, {t})",
                 f"read_lnk_files_pattern({d}, {t}, {t})"]
        if access == "append":
            rules.append(f"append_files_pattern({d}, {t}, {t})")
        return rules
    # A single file can be read, appended to or rewritten in place, but not created or deleted.
    if access == "read":
        return [f"allow {d} {t}:file read_file_perms;"]
    if access == "append":
        return [f"allow {d} {t}:file append_file_perms;", f"allow {d} {t}:file read_file_perms;"]
    return [f"allow {d} {t}:file rw_file_perms;", f"allow {d} {t}:file setattr;"]


class _Planner:
    def __init__(self, cfg: Config, lookup: Lookup):
        self.cfg, self.lookup = cfg, lookup
        self.notes: list[str] = []
        self.errors: list[str] = []
        self.types: dict[str, FileType] = {}
        self.units: dict[str, str] = {}
        self.required: set[str] = set()
        self.decls: list[str] = []
        self.fc: list[str] = []
        self.relabel: list[str] = []
        self.declared: dict[str, str] = {}     # new type -> the path or unit it was made for
        # Refusals that --force turned into warnings: the model's, then the planner's. Rebuilt from the
        # model's on every run, so generating twice from one Config does not repeat them.
        cfg.warnings[:] = cfg.load_warnings
        self.warnings = cfg.warnings
        self.unguarded: set[str] = set()        # roles left out of the role guard (they read etc_t)
        self.denied: set[str] = set()           # types full-root roles may not touch (deny guard)
        self.deny_only: set[str] = set()        # paths with a kept type, so far only in deny lists
        # Denied paths of all roles: labeled whether they are a file or a directory on the server.
        self.deny_paths = {fa.base for r in cfg.roles for fa in r.deny}
        self.new_units: set[str] = set()        # units that get a type declared here

    def declare(self, name: str, origin: str, where: str) -> bool:
        """False, with an error, if another path or unit already got this type name (my-app vs my_app)."""
        other = self.declared.setdefault(name, origin)
        if other != origin:
            self.errors.append(f"{where}: {origin} and {other} would both get the type {name}; rename one")
            return False
        return True

    def file_type(self, fa: FileAccess, where: str) -> FileType | None:
        ft = self.types.get(fa.base)
        if ft:
            if ft.is_tree != fa.is_tree:
                self.errors.append(f"{where}: {fa.base} is given both as a tree and as a single file")
                return None
            # A path first seen in a deny list kept its type unchecked: denying is never unsafe. The first
            # role granted that path must still pass the check, or the order of roles would decide it.
            if fa.access != "deny" and fa.base in self.deny_only:
                if not self._grant_kept(fa, where, ft.name):
                    return None
                self.deny_only.discard(fa.base)
            return ft
        current = self.lookup.type_of(fa.base, fa.is_tree)
        # A system directory is never relabeled, not even with --force: every service reading it would
        # lose access. Forced, it keeps its type like a sensitive one.
        protected = fa.base in PROTECTED_PATHS
        if current in GENERIC_TYPES and not protected:
            ft = self._new_type(fa, where, current)
            if ft is None:
                return None
        elif fa.access == "deny":
            # Denying a type is never unsafe; it only reaches further than the path.
            ft = FileType(fa.base, fa.is_tree, current, False)
            self.required.add(current)
            self.notes.append(f"{fa.base}: keeps its type {current}. Full-root roles are denied every file "
                              f"with {current}, not only {fa.base}.")
            self.deny_only.add(fa.base)
        else:
            if not self._grant_kept(fa, where, current):
                return None
            ft = FileType(fa.base, fa.is_tree, current, False)
            self.required.add(current)
        if fa.is_tree:
            below = self.lookup.specific_below(fa.base)
            if below:
                shown = ", ".join(below[:3]) + (" ..." if len(below) > 3 else "")
                self.notes.append(f"{fa.base}: existing rules below it keep their own types and are not "
                                  f"covered: {shown}")
        self.types[fa.base] = ft
        return ft

    def _new_type(self, fa: FileAccess, where: str, current: str) -> FileType | None:
        """A type of its own for a path that has a generic one today: declared, labeled and noted. None, with
        an error, if another path already got the same type name."""
        ft = FileType(fa.base, fa.is_tree, f"selsudo_{_slug(fa.base)}_t", True)
        if not self.declare(ft.name, fa.base, where):
            return None
        self.decls += [f"# {ft.fc_regex} (previously {current})", f"type {ft.name};",
                       f"{_attr_macro(fa.base)}({ft.name})", ""]
        self.fc.append(f"{ft.fc_regex}\t{'' if ft.is_tree or fa.base in self.deny_paths else '-- '}"
                       f"gen_context(system_u:object_r:{ft.name},s0)")
        self.relabel.append(fa.base)
        self.notes.append(f"{fa.base}: relabeled from {current} to {ft.name}. Services that reach these "
                          f"files through {current} today may be affected.")
        if fa.forced:
            self.warnings.append(f"{where}: {fa.base} is relabeled from {current} to {ft.name}, accepted "
                                 "with --force. System services that read it today may stop working.")
        return ft

    def _grant_kept(self, fa: FileAccess, where: str, current: str) -> bool:
        """A role is given a path that keeps its type. False, with an error, if that type also covers
        secrets or code run by root elsewhere (or the path is a system directory) and --force is not given."""
        if sensitive_type(current) or fa.base in PROTECTED_PATHS:
            msg = (f"{where}: {fa.base} has the type {current}, which also covers secrets or code run by root "
                   "elsewhere; a role may not be given it")
            if not self.cfg.force:
                self.errors.append(msg + FORCE_HINT)
                return False
            self.warnings.append(f"{where}: {fa.base} keeps its type {current}, accepted with --force. The "
                                 f"role gets {fa.access} on every file with {current} on the system, not only "
                                 f"on {fa.base}.")
        else:
            self.notes.append(f"{fa.base}: keeps its type {current}. The role gets the same access to every "
                              f"file with {current}.")
        return True

    def file_blocks(self, role: Role) -> list[tuple[str, list[str]]]:
        d, blocks, search = role.domain, [], set()
        for i, fa in enumerate(role.files):
            where = f"roles/{role.name}/files/{i}"
            ft = self.file_type(fa, where)
            if ft is None:
                continue
            if ft.name == "etc_t" and role.name not in self.unguarded:
                # Only a forced path keeps etc_t. The guard would deny exactly that, so the role is left out.
                self.unguarded.add(role.name)
                self.warnings.append(f"{where}: role {role.name} is left out of {ROLE_GUARD} and reads every "
                                     "etc_t file, other applications' passwords included.")
            search |= {self.lookup.type_of(a, True) for a in _ancestors(fa.base)}
            blocks.append((f"{fa.path} ({fa.access})", _access_rules(d, ft, fa.access)))
        search -= {t.name for t in self.types.values() if t.new}
        self.required |= search
        if search:
            blocks.insert(0, ("search parent directories",
                              [f"allow {d} {t}:dir search_dir_perms;" for t in sorted(search)]))
        return blocks

    def deny_blocks(self, role: Role) -> list[tuple[str, list[str]]]:
        """Full root apart from the deny paths. The denial itself is selsudo_deny_guard.cil, a fixed module: this
        module only marks the domain and the denied types with its attributes, so a changed deny list needs
        no new CIL module (selmodule installs by name only)."""
        if not role.full_root:
            return []
        for i, fa in enumerate(role.deny):
            ft = self.file_type(fa, f"roles/{role.name}/deny/{i}")
            if ft is not None:
                self.denied.add(ft.name)
        for i, t in enumerate(role.deny_types):
            if not self.lookup.exists("type", t):
                self.errors.append(f"roles/{role.name}/deny_types/{i}: no type {t} in the target policy")
                continue
            if self.lookup.exists("device", t):
                self.errors.append(f"roles/{role.name}/deny_types/{i}: {t} is a device type, and selsudo cannot "
                                   "deny devices: only files, directories and links (README section 6)")
                continue
            self.required.add(t)
            self.denied.add(t)
            self.notes.append(f"{t}: full-root roles are denied every file with this type, wherever it is "
                              "and also when it is created later (semanage fcontext -l and sesearch -T show "
                              "what gets it)")
        what = [fa.path for fa in role.deny] + [f"type {t}" for t in role.deny_types]
        return [(f"full root apart from {', '.join(what)} ({DENY_GUARD}.cil)",
                 [f"unconfined_domain({role.domain})", f"typeattribute {role.domain} {DENY_DOMAIN};"])]

    def unit_type(self, svc: Service) -> str:
        if svc.unit in self.units:
            return self.units[svc.unit]
        paths = [f"{d}/{svc.unit}" for d in UNIT_DIRS]
        current = [self.lookup.type_of(p, False) for p in paths]
        specific = [t for t in current if t not in GENERIC_UNIT_TYPES]
        if specific:
            t = specific[-1]
            self.required.add(t)
            self.notes.append(f"{svc.unit}: keeps its unit type {t}. The role can control every unit with {t}.")
        else:
            t = f"selsudo_{_slug(svc.stem)}_unit_t"
            self.declare(t, svc.unit, f"services/{svc.unit}")
            self.new_units.add(svc.unit)
            self.decls += [f"# {svc.unit} (previously {current[0]})", f"type {t};", f"systemd_unit_file({t})",
                           ""]
            self.fc += [f"{_fc_escape(p)}\t-- gen_context(system_u:object_r:{t},s0)" for p in paths]
            self.relabel += paths
            self.notes.append(f"{svc.unit}: gets the unit type {t}")
        self.units[svc.unit] = t
        return t

    def service_blocks(self, role: Role) -> list[tuple[str, list[str]]]:
        if not role.services:
            return []
        d = role.domain
        # What systemctl needs, and no more. systemd_exec_systemctl() would also give the password agent
        # and manage on /run/systemd/ask-password: a role could capture passphrases.
        self.required.add("systemd_systemctl_exec_t")
        blocks = [("control services with systemctl",
                   [f"corecmd_search_bin({d})", f"can_exec({d}, systemd_systemctl_exec_t)",
                    f"init_list_pid_dirs({d})", f"init_read_state({d})", f"init_stream_connect({d})",
                    f"init_rw_stream_sockets({d})", f"fs_list_cgroup_dirs({d})", f"fs_read_cgroup_files({d})"])]
        for svc in role.services:
            t = self.unit_type(svc)
            blocks.append((f"{svc.unit} ({', '.join(svc.allow)})",
                           [f"allow {d} {t}:file read_file_perms;",
                            f"allow {d} {t}:service {{ {' '.join(svc.allow)} }};"]))
        return blocks

    def connect_blocks(self, role: Role) -> list[tuple[str, list[str]]]:
        """Client access to the services of connect:, through the platform's interfaces."""
        blocks = []
        for i, name in enumerate(role.connect):
            types, rules = CONNECT_RULES[name]
            missing = [t for t in types if not self.lookup.exists("type", t)]
            if missing:
                self.errors.append(f"roles/{role.name}/connect/{i}: {name}: no type {', '.join(missing)} in the "
                                   "target policy")
                continue
            self.notes.append(f"roles/{role.name}: connects to {name} as a client. What the role does once "
                              f"connected is up to {name}'s own permissions, not SELinux.")
            blocks.append((f"connect to {name} as a client", [r.format(d=role.domain) for r in rules]))
        return blocks

    def log_blocks(self, role: Role) -> list[tuple[str, list[str]]]:
        """Read access to the logs of logs:, through the platform's interfaces."""
        blocks = []
        for i, name in enumerate(role.logs):
            types, rules = LOG_RULES[name]
            missing = [t for t in types if not self.lookup.exists("type", t)]
            if missing:
                self.errors.append(f"roles/{role.name}/logs/{i}: {name}: no type {', '.join(missing)} in the "
                                   "target policy")
                continue
            self.notes.append(f"roles/{role.name}: reads the {name} with sudo journalctl, and with it every "
                              "var_log_t file (/var/log/messages and /var/log/secure too), and the "
                              "init_var_lib_t files for the message catalog (on Rocky 9 the random seed "
                              "too), read only.")
            blocks.append((f"read the {name}", [r.format(d=role.domain) for r in rules]))
        return blocks

    def policy_blocks(self, role: Role) -> list[tuple[str, list[str]]]:
        """policy: the platform's interfaces the role file names, each called with the role's domain. Only
        their existence in the target is checked: what they allow is the role author's choice, shown by a
        warning at every build. The guards are constraints, so they hold whatever an interface allows."""
        rules = []
        for i, name in enumerate(role.policy):
            if not self.lookup.exists("interface", name):
                self.errors.append(f"roles/{role.name}/policy/{i}: no interface {name} in the target policy "
                                   "(selinux-policy-devel)")
                continue
            rules.append(f"{name}({role.domain})")
        if not rules:
            return []
        return [("policy: from the role file; selsudo checks only that each interface exists", rules)]

    def type_blocks(self, role: Role) -> list[tuple[str, list[str]]]:
        """types: access to every file with an existing type, wherever it is, and search on the directories
        above the paths the role file names for it. Nothing is relabeled."""
        d, blocks, search = role.domain, [], set()
        for i, ta in enumerate(role.types):
            where, t = f"roles/{role.name}/types/{i}", ta.type
            if not self.lookup.exists("type", t):
                self.errors.append(f"{where}: no type {t} in the target policy")
                continue
            if not self.lookup.exists("file_type", t):
                self.errors.append(f"{where}: {t} is not a file type (ls -Z shows the type of a file)")
                continue
            if t in GENERIC_TYPES or t in GENERIC_UNIT_TYPES:
                # Not even with --force: the role would reach nearly everything, and etc_t would be denied by
                # the role guard anyway. files: gives such a path a type of its own.
                self.errors.append(f"{where}: {t} is shared by many unrelated files; give the role's paths "
                                   "under files, where they get a type of their own")
                continue
            if t in NEEDED_TYPES:
                # Never an application's own type, and not even with --force: write on sysfs_t or proc_t files
                # tunes the kernel, manage on root_t changes /, locale_t is parsed by every root process.
                self.errors.append(f"{where}: {t} is a system-wide type every process uses; a role may not be "
                                   "given it")
                continue
            above = sorted({a for p in ta.paths for a in (self.lookup.type_of(x, True) for x in _ancestors(p))
                            if sensitive_type(a)})
            if above:
                # Search only, but files never reaches below such directories either (/root, home directories).
                msg = f"{where}: paths lie below directories of the type {', '.join(above)}"
                if not self.cfg.force:
                    self.errors.append(msg + FORCE_HINT)
                    continue
                self.warnings.append(f"{msg}; the role may search every such directory, accepted with --force.")
            if sensitive_type(t):
                msg = f"{where}: {t} covers secrets or code run by root elsewhere; a role may not be given it"
                if not self.cfg.force:
                    self.errors.append(msg + FORCE_HINT)
                    continue
                self.warnings.append(f"{where}: the role gets {ta.access} on every file with {t}, accepted "
                                     "with --force.")
            else:
                self.notes.append(f"{t}: the role gets {ta.access} on every file with this type, wherever it is "
                                  "and also when it is created later (semanage fcontext -l shows where it is "
                                  "given today)")
            self.required.add(t)
            blocks.append((f"type {t} ({ta.access})",
                           _access_rules(d, FileType("", True, t, False), ta.access)))
            if not ta.paths:
                self.notes.append(f"{t}: no paths given, so the role can only reach such files below "
                                  "directories it may search already (its files paths)")
            for p in ta.paths:
                search |= {self.lookup.type_of(a, True) for a in _ancestors(p)}
                here = self.lookup.type_of(p, True)
                if here != t:
                    self.notes.append(f"{p}: has the type {here} in this policy, not {t}; label it on the "
                                      f"server (semanage fcontext -a -t {t} '{p}(/.*)?' and restorecon)")
        search -= {x.name for x in self.types.values() if x.new}
        self.required |= search
        if search:
            blocks.insert(0, ("search the directories above the types' paths",
                              [f"allow {d} {s}:dir search_dir_perms;" for s in sorted(search)]))
        return blocks

    def check_names(self, role: Role) -> None:
        for kind, name in (("type", role.domain), ("role", role.role), ("user", role.user)):
            if self.lookup.exists(kind, name):
                self.errors.append(f"roles/{role.name}: {name} already exists in the target policy; "
                                   "choose another role name")


ROLE_BASE = """\
role {r};
type {d};
domain_type({d})
role {r} types {d};

# Members log in as {login_r} (module {login}) and switch to this role through sudo with ROLE=/TYPE=.
# The base policy lets sudo domains enter user domains, and a role change needs a process_user_target.
# Nothing else of the user templates is used: they let the domain read every certificate type, private
# TLS keys included.
typeattribute {d} userdomain;
{guard}
domain_user_exemption_target({d})
allow {login_r} {r};

allow {d} self:process {{ fork sigchld sigkill sigstop signull signal getsched getpgid setpgid getattr }};
allow {d} self:fifo_file rw_fifo_file_perms;
allow {d} self:unix_stream_socket create_stream_socket_perms;
allow {d} self:unix_dgram_socket create_socket_perms;
libs_use_ld_so({d})
libs_use_shared_libs({d})
domain_use_interactive_fds({d})
miscfiles_read_localization({d})

# The member's own terminal only: the one sudo hands over, and /dev/tty for programs such as less. Not
# userdom_use_user_terminals(), which opens every user's terminal, root's sessions included.
userdom_use_inherited_user_terminals({d})
term_use_controlling_term({d})
# Search in /dev/pts, so that ttyname() can stat the terminal it was given. Without it glibc falls back to
# scanning /dev, and every pager (less, from systemctl status) leaves over a hundred getattr denials.
# Search only: the domain cannot list /dev/pts or open other terminals.
term_search_ptys({d})

# /etc may be searched to reach the role's own paths, but not read: as root with DAC overrides, read on
# etc_t would expose every root-only file there, other applications' passwords included.
files_search_etc({d})
kernel_read_system_state({d})
logging_send_syslog_msg({d})
selinux_get_enforce_mode({d})

# Account names for ls, id and the like, without the nsswitch interface: its attribute nsswitch_domain
# may read cert_t, and with it every private TLS key.
auth_read_passwd({d})
optional_policy(`
	sssd_stream_connect({d})
	sssd_read_public_files({d})
')

# sudo starts every command through sesh, so shells and ordinary programs must be able to enter the
# domain. What the process may do afterwards is limited by the rules of this module.
corecmd_shell_entry_type({d})
corecmd_bin_entry_type({d})
corecmd_exec_bin({d})
corecmd_exec_shell({d})

# The role runs as root through sudo. The DAC overrides only apply to types the role may reach.
allow {d} self:capability {{ dac_override dac_read_search }};
"""


def _generated(src: str) -> str:
    return f"# Generated by selsudo {__version__} from {src}."


def _guard_comment(role: Role, p: _Planner) -> str:
    """Which guard covers the role's domain, as the comment (and attribute) in its block of the module."""
    if role.full_root:
        return (f"# Full root: not in {ROLE_ATTRIBUTE}, so {ROLE_GUARD}.cil does not apply (it would deny\n"
                f"# etc_t). {DENY_GUARD}.cil denies the deny paths instead.")
    if role.name in p.unguarded:
        return (f"# Accepted with --force: not in {ROLE_ATTRIBUTE}, so {ROLE_GUARD}.cil does not apply\n"
                "# and the role reads every etc_t file.")
    return (f"# Every role domain, for {ROLE_GUARD}.cil: no read of etc_t files.\n"
            f"typeattribute {role.domain} {ROLE_ATTRIBUTE};")


def _te(cfg: Config, p: _Planner, roles: list[tuple[Role, list[tuple[str, list[str]]]]]) -> str:
    out = [f"policy_module({cfg.module}, {__version__})", "",
           _generated(cfg.source or "a role file"),
           "# Do not edit by hand: change the role file and generate again.", ""]
    if p.warnings:
        out += ["# Accepted with --force; each would have been refused without it:"]
        out += [f"#   {w}" for w in p.warnings] + [""]
    out += [
           "gen_require(`", f"\trole {LOGIN_ROLE};", "\tattribute userdomain;", f"\tattribute {ROLE_ATTRIBUTE};"]
    if p.denied:
        out += [f"\tattribute {DENY_DOMAIN};", f"\tattribute {DENIED_TYPE};"]
    out += [f"\ttype {t};" for t in sorted(p.required)]
    out += ["')", ""]
    out += p.decls
    if p.denied:
        out += [f"# Denied to every full-root role on the server ({DENY_GUARD}.cil): the guard knows only the",
                "# attributes, so the deny lists of all role files add up."]
        out += [f"typeattribute {t} {DENIED_TYPE};" for t in sorted(p.denied)] + [""]
    for role, blocks in roles:
        title = f"# Role {role.name} (group {role.group})" + (f": {role.description}" if role.description else "")
        out += ["#" * 72, title, "#" * 72,
                ROLE_BASE.format(r=role.role, d=role.domain, login_r=LOGIN_ROLE, login=LOGIN_MODULE,
                                 guard=_guard_comment(role, p))]
        for comment, rules in blocks:
            out += [f"# {comment}"] + rules + [""]
    # The SELinux users of the role members: the login role and their own role, nothing else. Declared in
    # the module rather than with `semanage user`, so installing it is enough. Users must follow all type
    # rules in a module.
    out += ["#" * 72, "# SELinux users", "#" * 72]
    out += [f"gen_user({r.user}, user, {LOGIN_ROLE} {r.role}, s0, s0 - mls_systemhigh, mcs_allcats)"
            for r, _ in roles]
    return "\n".join(out).rstrip("\n") + "\n"


LOGIN_TE = """\
policy_module({login}, {version})

# Generated by selsudo {version}. One copy per server, shared by every selsudo module. Do not edit.
#
# The login role of every role member. An account in a role group logs in as {login_r}:{login_t} and
# reaches its role through sudo with ROLE=/TYPE=. It replaces staff_r/staff_t, whose sudo domain the base
# policy lets run commands as root in staff_t, and from there `sudo -u <anyone>`.
# {guard}.cil keeps every sudo domain out of {login_t}. Never install this module without it.
# {role_attr} marks the role domains of every role module, for {role_guard}.cil.
# {deny_domain} and {denied_type} mark full-root roles and the types they are denied, for {deny_guard}.cil.

gen_require(`
	attribute base_ro_file_type;
')

role {login_r};
attribute {role_attr};
attribute {deny_domain};
attribute {denied_type};

# /etc/sudo.conf gets a type of its own: sudo starts every command through sesh, which reads it in the role
# domain, and {role_guard}.cil denies the role domains etc_t. As a base_ro_file_type, every domain that
# read it as etc_t still may. It holds sudo's plugin settings, no secrets.
type {sudo_conf_t};
files_config_file({sudo_conf_t})
typeattribute {sudo_conf_t} base_ro_file_type;

userdom_unpriv_user_template({login_base})
sudo_role_template({login_base}, {login_r}, {login_t})

# Everyday work that staff_t gets from staff.te rather than from the template: ping (subject to the
# boolean selinuxuser_ping) and systemctl --user, read only.
optional_policy(`
	netutils_run_ping_cond({login_t}, {login_r})
')
optional_policy(`
	systemd_exec_systemctl({login_t})
	systemd_list_unit_dirs({login_t})
	systemd_read_unit_files({login_t})
')
"""

LOGIN_GUARD_CIL = """\
; Generated by selsudo {version}. One copy per server, installed together with {login}. Do not edit.
;
; The base policy lets every sudo domain enter every user domain (sudodomain userdomain:process
; transition), and a module can only add rules. A constraint is checked on top of every allow rule, so
; this one keeps sudo from running anything in the login domain: not `sudo -r {login_r} -t {login_t}`,
; and not sudo without ROLE=. Root in the login domain could otherwise use `sudo -u` to act as any account
; CIL, because .te modules cannot hold constraints.
(constrain (process (transition dyntransition)) (not (and (eq t1 sudodomain) (eq t2 {login_t}))))
"""

ROLE_GUARD_CIL = """\
; Generated by selsudo {version}. One copy per server, installed together with {login}. Do not edit.
;
; The base policy lets every domain read the files of base_ro_file_type, etc_t among them, and a module
; cannot take that away. A role domain runs as root, so it could read every root-only file in /etc that
; has no type of its own, other applications' passwords included. This constraint
; keeps the role domains from opening or reading etc_t files. Their own paths have types of their own.
(constrain (file (open read)) (not (and (eq t1 {role_attr}) (eq t2 etc_t))))
"""

DENY_GUARD_CIL = """\
; Generated by selsudo {version}. One copy per server, installed together with {login}. Do not edit.
;
; Full-root roles (full_root in the role file) run unconfined apart from this: no access to the files of
; their deny paths, and no changing their labels (chcon) or SELinux itself (setenforce 0, a new policy).
; The role modules mark the domains with {deny_domain} and the denied types with {denied_type};
; this file never changes, because selmodule installs a CIL module by name only. Getattr stays allowed:
; ls shows that a denied file exists.
(constrain (file (open read write append execute map ioctl lock link unlink rename setattr relabelfrom relabelto))
    (not (and (eq t1 {deny_domain}) (eq t2 {denied_type}))))
(constrain (dir (open read write search add_name remove_name rmdir rename setattr relabelfrom relabelto))
    (not (and (eq t1 {deny_domain}) (eq t2 {denied_type}))))
(constrain (lnk_file (read write unlink rename setattr relabelfrom relabelto))
    (not (and (eq t1 {deny_domain}) (eq t2 {denied_type}))))
(constrain (security (setenforce load_policy setbool setsecparam setcheckreqprot))
    (not (eq t1 {deny_domain})))
"""


def render_login() -> dict[str, str]:
    """The shared login module and its guard, keyed by file name."""
    v = {"version": __version__, "login": LOGIN_MODULE, "guard": LOGIN_GUARD, "login_r": LOGIN_ROLE,
         "login_t": LOGIN_DOMAIN, "login_base": LOGIN_DOMAIN[: -len("_t")], "role_guard": ROLE_GUARD,
         "role_attr": ROLE_ATTRIBUTE, "sudo_conf_t": SUDO_CONF_TYPE, "deny_guard": DENY_GUARD,
         "deny_domain": DENY_DOMAIN, "denied_type": DENIED_TYPE}
    return {
        f"{LOGIN_MODULE}.te": LOGIN_TE.format(**v),
        f"{LOGIN_MODULE}.if": f"## <summary>selsudo: the login role of role members ({__version__}).</summary>\n",
        f"{LOGIN_MODULE}.fc": f"{_fc_escape(SUDO_CONF)}\t-- gen_context(system_u:object_r:{SUDO_CONF_TYPE},s0)\n",
        f"{LOGIN_GUARD}.cil": LOGIN_GUARD_CIL.format(**v),
        f"{ROLE_GUARD}.cil": ROLE_GUARD_CIL.format(**v),
        f"{DENY_GUARD}.cil": DENY_GUARD_CIL.format(**v),
    }


def _check_text(name: str, text: str) -> None:
    """Last line of defence: no control characters apart from line breaks and tabs in any output."""
    if re.search(r"[\x00-\x08\x0b-\x1f\x7f-\x9f  ]", text):
        raise GenerateError(f"control character in generated {name}")


def generate(cfg: Config, lookup: Lookup, target: str) -> tuple[dict[str, str], list[str]]:
    """All output files, keyed by path relative to the target's output directory, and notes for the user."""
    p = _Planner(cfg, lookup)
    roles = []
    for role in cfg.roles:
        p.check_names(role)
        roles.append((role, p.file_blocks(role) + p.type_blocks(role) + p.service_blocks(role)
                      + p.connect_blocks(role) + p.log_blocks(role) + p.policy_blocks(role)
                      + p.deny_blocks(role)))
    if p.errors:
        raise GenerateError("\n".join(p.errors))

    src = cfg.source or "a role file"
    files = {f"policy/{k}": v for k, v in render_login().items()}
    files[f"policy/{cfg.module}.te"] = _te(cfg, p, roles)
    files[f"policy/{cfg.module}.fc"] = _generated(src) + "\n" + "".join(line + "\n" for line in p.fc)
    files[f"policy/{cfg.module}.if"] = f"## <summary>selsudo roles from {src}.</summary>\n"

    for role in cfg.roles:
        files[f"contexts/users/{role.user}"] = LOGIN_CONTEXTS
    # The SELinux users are in the module (gen_user), so only the group mappings are left for semanage.
    # Named per module: several role files share one output directory, and must not overwrite each other.
    files[f"semanage/{cfg.module}.logins"] = "".join(
        f"login -a -s {r.user} -r {MLS_RANGE} %{r.group}\n" for r in cfg.roles)
    files[f"sudoers/{cfg.module}"] = _sudoers_file(cfg, src)
    files[f"check/{cfg.module}.json"] = _check_file(cfg, p, target, src)
    for name, text in files.items():
        _check_text(name, text)
    return files, p.notes


def _sudoers_file(cfg: Config, src: str) -> str:
    """For installs without the Puppet module, which builds the same rule per group from the check file."""
    return (
        _generated(src) + " For installs without the Puppet module.\n"
        "# Put it in place only after the modules, contexts files and group mappings, and remove it before\n"
        "# them: a group with ROLE= but no SELinux mapping gets unrestricted root (`sudo -r unconfined_r`).\n"
        "# Full-root roles, and roles without a commands list, may run ALL: their SELinux domain is the limit.\n"
        + "".join(r.sudoers(cfg.module) for r in cfg.roles))


def _check_file(cfg: Config, p: _Planner, target: str, src: str) -> str:
    """What selsudo check and the Puppet module read: the roles, the labels to expect, what --force accepted."""
    return json.dumps({
        "selsudo": __version__,
        "target": target,
        "module": cfg.module,
        "source": src,
        "roles": [{"name": r.name, "role": r.role, "domain": r.domain, "user": r.user, "group": r.group,
                   "full_root": r.full_root, "commands": r.sudo_commands(), "connect": r.connect,
                   "logs": r.logs, "policy": r.policy,
                   "types": [{"type": ta.type, "access": ta.access, "paths": list(ta.paths)} for ta in r.types],
                   "sudoers": r.sudoers(cfg.module)} for r in cfg.roles],
        "labels": [{"path": ft.base, "tree": ft.is_tree, "type": ft.name, "new": ft.new}
                   for ft in p.types.values()]
                  + [{"path": path, "tree": False, "type": t, "new": True}
                     for unit, t in p.units.items() for path in (f"{d}/{unit}" for d in UNIT_DIRS)
                     if unit in p.new_units],
        "relabel": sorted(set(p.relabel)),
        "forced": p.warnings,
    }, indent=2) + "\n"
