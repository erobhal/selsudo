# selsudo: design

This document explains why selsudo works the way it does and what we've chosen to leave out.

## 1. Goal

We want to limit what people can do as root through sudo, using as little machinery as we can get away with.

- Be clearly better than sudo alone. Closing every gap is not a goal.
- Keep it simple, so that people are willing to use it: a small generator, and no code that changes anything
  on the servers.
- Accept gaps that lie in the platform (sudo, SELinux, PAM, the distribution), and document them. The tool
  itself must not add gaps. Where it cannot be sure, it stops.

## 2. How it works

Access is managed per group. Each role has one group, which appears in two places:

```
group devadmins (LDAP/IdM or local)
  ├── sudoers:  Defaults:%devadmins role=devadmin_r, type=devadmin_t   (every rule of members runs in the role)
  │             %devadmins ALL=(root) ROLE=devadmin_r TYPE=devadmin_t SELSUDO_DEV_DEVADMIN
  │             (a Cmnd_Alias from the role file's commands; ALL for full root or without commands)
  └── SELinux:  semanage login -a -s devadmin_u %devadmins
                devadmin_u = selsudo_login_r + devadmin_r
```

1. A member logs in over SSH. pam_selinux finds the group mapping and starts the session as
   `devadmin_u:selsudo_login_r:selsudo_login_t`, an ordinary unprivileged user domain.
2. `sudo <command>` with the rule's `ROLE=`/`TYPE=` runs the command as root in `devadmin_t`.
3. `devadmin_t` may only do what the role file grants, even as root. A full-root role works the other way
   round: its domain may do anything except what the role file denies. Both have the gaps listed in section 7.

Day to day, the only thing that changes is who is in which group, and your directory already keeps track of
that. A new member is confined from their next login, and someone who leaves loses the sudo rule and the mapping
at once. Nothing on the server needs to react. Verified live on Rocky 9.9 with local groups (primary and
secondary
group, adding and removing members), and on Rocky 9 and 10 with groups from LDAP through SSSD
(`tests/live/sssd.sh`). With SSSD, a change takes effect when SSSD's cache does (section 7).

## 3. Scope

**Input:** one YAML file per module (README section 2).

**Output** of `selsudo generate`, in `out/<target>/` (README section 3), deployed by Puppet (section 5).

**Commands:** `generate` (YAML to files, in a build container), `lint` (across all role files: a shared
name, group, role or relabeled path; writes `roles.list`), `check` (read only, on a server) and `web`
(edits role files in a browser and commits them to git for review, or writes them to a directory;
section 8, 2026-11-29).

## 4. Not in scope

| Left out | Why | What happens instead |
|---|---|---|
| sync from sudoers | The largest source of complexity and security findings in an earlier design | Group mapping, maintained by Puppet |
| verify with setools | The lean base is a small fixed pattern that can be read | Live test per change, plus a `semodule -n` link test and one cert_t query in the policy tests |
| Scripts in their own domain | Needs a wrapper against `BASH_ENV` | Grant the files the script needs to the role |
| `forbid` lists on top of an allow list | Needs a setools verify step | Sensitive paths are refused in the role file. A role may instead be full root with a `deny` list, enforced by a fixed CIL constraint (decision 2026-11-28), with no verify step |
| Several roles per person | One SELinux mapping per account | A combined group and role |
| Service and automation accounts (backup, monitoring, CI agents, configuration management) | Their sudo comes from a service, which never logs in, so no group mapping applies; most vendor rules for them are root anyway (decision 2026-12-17) | The service's own SELinux domain, or a capability in its systemd unit instead of sudo |
| install/uninstall scripts, state files | Puppet already does this | Puppet resources |
| Ubuntu, other distributions | SELinux policy and sudo RBAC are tested only on Rocky | Rocky 9 and 10 out of the box; README section 7 describes how to add others |

## 5. Deployment with Puppet

selsudo only produces files. Puppet puts them in place, using nothing but ordinary Puppet resources (decision
8.2). The module
is `puppet/selsudo`: class `selsudo::login` once per server, `selsudo::roles` once per role
file. It reads the check file at compile time for the groups, SELinux users, paths to relabel and each
role's sudoers lines. README section 4 lists the resources. `selsudo::site` declares both from
`roles.list`, which `selsudo lint` writes only when the role files pass the checks across files. If the list is
missing or malformed, the catalog fails. Treating it as "no roles" would remove every role after a failed
publish. A `systemctl daemon-reload` after relabeling a unit file stays outside the module
(decision 2026-11-27).

**Order:** the login module, then the role modules with their SELinux users (they need `selsudo_login_r`)
and the three guards (CIL modules that refer to the login module's domain and attributes), then labels,
contexts files, group mappings, and the sudoers rules last. Every group mapping waits for the guards ('module
post'), so nobody can end up in `selsudo_login_t` without them. Removal goes in reverse, starting with sudoers.
This order matters because a `ROLE=` sudoers rule for a group without a mapping runs as unrestricted root
(section 7), and the module's resource relationships enforce it. A role file present while
`selsudo::login` is absent fails the catalog: the guards would go while the login module, still needed by
the role module, stays.

**Purging:** the mappings are `selinux_login` resources, so `resources { 'selinux_login': purge => true }`
keeps them and removes only undeclared ones (verified). For the same reason the sudoers rules live in
`/etc/selsudo/sudoers.d`, which `selsudo::login` purges, included from `/etc/sudoers.d/selsudo`: a role
file whose declaration is deleted (instead of set absent) loses its rules in the same run in which a
`selinux_login` purge takes its mappings (verified). A sudo module that purges `/etc/sudoers.d` would
remove the include (fails closed: no sudo); see README section 4 for `manage_sudoers => false`.
`resources { 'selmodule': purge => true }` would try to remove every undeclared policy module, selsudo's
among them; that hazard comes with the setting itself.

## 6. Risks the design guards against

Each of these comes from an attack or a failure we ran into during testing.

1. An SELinux user never holds `unconfined_r`, `sysadm_r`, `secadm_r`, `auditadm_r`, `staff_r` or
   `system_r`. `sudo -r`/`-t` on the command line overrides sudoers `ROLE=`/`TYPE=`; the SELinux user's
   roles are the real limit. `check` reports any SELinux user holding a selsudo role and one of these.
2. Own login role with a guard. With `staff_r`, `sudo -r staff_r -t staff_t` gives root in the login
   domain, and from there `sudo -u <anyone>`. The guard is one CIL line:
   `(constrain (process (transition dyntransition)) (not (and (eq t1 sudodomain) (eq t2 selsudo_login_t))))`.
   The base policy's `sudodomain userdomain:process transition` cannot be removed in a module; a constraint
   applies on top of every allow rule.
3. Login contexts file per SELinux user. `default_contexts` does not know the new role. Sources:
   `local_login_t remote_login_t sshd_t sshd_session_t cockpit_session_t crond_t init_t` (Rocky 10 starts SSH
   sessions in `sshd_session_t`).
4. Lean role domains. No user template and no `auth_use_nsswitch`: both let the role read
   `cert_t`, which on Rocky also holds private TLS keys. A role domain needs `typeattribute <d> userdomain`
   (sudo may enter it), `domain_user_exemption_target(<d>)` (a role change needs it), and shells and `bin_t`
   as entry points (sudo starts everything through `sesh`).
5. The login module adds ping and `systemctl --user`, which `staff_t` gets from `staff.te`.
6. Refuse sensitive paths in the role file (`/etc/shadow`, `/etc/sudoers*`, `/etc/pam.d`, `~/.ssh`,
   `/root`, SELinux configuration, cron, systemd unit directories, programs and libraries, Puppet's own
   configuration, and files root reads and can be made to run code from: `/etc/sysconfig`,
   `/etc/logrotate.d`, package sources, `/etc/rsyslog.d`). A fixed list in `model.py`. A path that keeps
   a sensitive type (`cert_t`, `*_key_t`, `*_exec_t`, ...) is refused too (`policy.py`).
   `generate --force` turns these refusals into warnings (decision 2026-11-28).
7. A login cannot be mapped to a SELinux user created in the same `semanage` transaction. The users
   are declared in the role module (`gen_user`), so the module is installed before any mapping.
8. The base policy lets every domain read `etc_t` (`allow domain base_ro_file_type:file read`), and a
   module cannot take a rule away. A role domain runs as root, so root-only files in `/etc` would be
   readable to every role. Like the login guard, a CIL constraint (`selsudo_role_guard.cil`) is checked on
   top of every allow rule and closes it.
9. Every generated value is checked: names and paths by fullmatch regexes, free text for control
   characters, and every output file once more before it is written.
10. Live tests show the attack works before counting it as stopped. The login guard test removes the
   guard and shows the attack succeeds, then puts it back and shows it is refused.

## 7. Accepted gaps (documented, not fixed)

README section 6 lists these gaps and what to do about each one. Here we record why we accept them.

| Gap | Result | Why accepted |
|---|---|---|
| A second, unconfined account for the same person, then `su` to the role account (`su` has no pam_selinux) | Unrestricted root | Platform; policy: one account per person on the servers |
| A group in sudoers with `ROLE=` but no `%group` mapping on that server | Unrestricted root via `sudo -r unconfined_r` | Deployment error; `check` reports it, Puppet keeps both together |
| SELinux not enforcing: `setenforce 0`, `SELINUX=` in `/etc/selinux/config`, `selinux=0`/`enforcing=0` on the kernel command line, or a selsudo domain made permissive | SELinux no longer limits any role (or that one). Where the sudoers rule says `ALL`, that is unrestricted root; where it has a command list, the list is the only limit left. The policy, mappings and labels still look intact | Needs root outside selsudo (the roles cannot: lean roles have no `setenforce`, full-root roles are denied it by the deny guard). `check` reports each as an ERROR, also the mode after the next boot; the site should keep `enforcing` with Puppet (`class { 'selinux': mode => 'enforcing' }`) and watch `check` |
| Sessions opened before the mapping, or before the member was added to the group | Not confined until they end; with the role's sudo rule, unrestricted root through `sudo -r unconfined_r` | Platform: the mapping applies at login. Documented 2026-12-30: end members' sessions at deployment and when adding someone |
| Root-only files of type `usr_t` (applications below `/opt`, Puppet's cached catalog) | Readable by every role that can run a program that reads files. Seen in the lab 2026-12-22 | Decision 2026-12-22: documented. The base policy grants it to all domains; relabeling Puppet's cache risks breaking Puppet |
| A role that may write a service's configuration or code and restart or reload the service | Acts with the service's user and domain, outside the role and the role guard; full root if the service runs as root in `unconfined_service_t` | Inherent in administering an application. Documented 2026-12-30 |
| A person in two role groups | The first group wins; the other role fails with *invalid context* | Fails closed; `check` warns |
| An explicit per-user mapping (`alice → unconfined_u`) | Overrides the group | `check` warns for members of role groups |
| A setuid program created by a role with `manage` | Root for whoever runs it (in their own domain) | Platform; mount `nosuid`, or no `manage` where it matters |
| Third-party modules with broad rules on `domain`/`userdomain` | The role may get more than its file says | Decision 8.1: not detected |
| A member removed from a role group in LDAP (SSSD) | Keeps the role login until SSSD's cache expires (`entry_cache_timeout`, default 5400 s); on Rocky 10 the sudo role too, on Rocky 9 sudo saw the change first. Never unrestricted root | Same delay as any sudo rule on an LDAP group; `sss_cache -E` after removals, or a lower timeout. A new member is confined from the first login that sees the group, and has no sudo rule before that, so additions fail closed |
| The Puppet module relabels a unit file without `systemctl daemon-reload` (Rocky 9 and 10) | systemd keeps the old label: the role's `systemctl start/stop` is denied until a reload; `check` does not report it. Fails closed | Decision 2026-11-27: documented (README section 4), the site declares the reload |
| `systemctl enable`/`disable` by a role with `services` (Rocky 9 and 10) | PID 1 makes no SELinux check for `EnableUnitFiles`/`DisableUnitFiles` (systemd 252 and 257 source), only polkit, which root passes. The policy gives the role no `enable`; the link is still made by systemd (`system_u`) and nothing is logged but the denied `daemon-reload` after it. Any unit can be switched on or off at boot. Not tested: a unit file the role wrote itself | Decision 2026-11-27: documented. Decision 2026-11-30: a `commands` list narrows sudo to `systemctl enable` of the role's own units, as long as the list holds no program that starts a shell (from a shell the domain runs `systemctl` itself). Without a list, or with a shell in it, the gap stays |
| A full-root role reaching its deny paths another way | `systemd-run`, cron, a service unit it writes, the raw disk or a kernel module run outside the constraint; each leaves a trace. From reading the policy, not tried: mounting over a denied path, replacing the directory above it, and changing `/etc/selinux` or the module store, which takes effect at the next login, policy load or boot | Decision 2026-11-28: the aim is safer than plain sudo and simple to run, not a sealed root. Cheap closures are in the guard (no relabel of denied files, no `setenforce`, no new policy) |
| Several full-root roles on one server | Each is denied the deny paths of all of them | The guard is fixed and knows only two attributes (`selmodule` installs a CIL module by name only, so a changed one would not be reinstalled); denied paths are sensitive anyway |
| A role file built with `generate --force` | Whatever the refusal was about; for `shadow_t` every file of the type, for a forced system directory every file of its type, and with `etc_t` no role guard for that role | Decision 2026-11-28: the administrator decides. The flag is per run, not per path; each exception is written into the `.te` file and the check file, and `check` reports it |
| `check` with SSSD groups | Group members are read with `getgrnam`; without enumeration the list may be incomplete | Only affects the two membership warnings |
| Sudo rules of role members that selsudo did not write | They run in the member's role (decision 2026-12-15). For a full-root group, a `NOPASSWD` rule is a way into full root without a password | The site's own rules; README section 2 lists what happens to them |
| `sudo -u postgres` in a role with `connect: [postgresql]` | The database superuser: `COPY ... TO PROGRAM` runs commands in `postgresql_t`, outside the role | Same without selsudo; the database's own permissions decide |
| `types:` grants a whole type | Every file of the type on the server, also paths labeled with it later (`semanage fcontext`, `chcon` by root) | Intended: the note from `generate` says so. Pick the narrowest type; prefer `files` below the application directories |
| `logs: [journal]` reads every `var_log_t` file | The journal files are `var_log_t`, like `/var/log/messages` and `/var/log/secure`; SELinux cannot give one without the others, and journalctl's arguments cannot limit it to a unit | Decision 2026-12-17: read only, as `sudo journalctl` gave before; the note from `generate` says so. Relabeling the journal was not considered: journald owns it |
| `logs: [journal]` reads every `init_var_lib_t` file | The message catalog shares the type with the timer stamps, and on Rocky 9 with `/var/lib/systemd/random-seed` (`random_seed_t` on Rocky 10) | Decision 2026-12-17 (live test): without it journalctl prints "Failed to find catalog entry" for each entry with a message ID, and `dontaudit` would only hide the AVC. The seed is rewritten at every boot and shutdown and only feeds the early random pool |
| `policy:` gives whatever the named interfaces allow | selsudo cannot judge the platform's thousands of interfaces; it refuses risky kinds by name (leaving the domain, SELinux itself, generic system files, everything of a kind, secrets), which catches obvious mistakes but is no boundary | Decision 2026-12-17: the role file is reviewed like the rest, `generate` warns about each role with `policy` at every build, and the guards are constraints, which no allow rule lifts |

## 8. Decisions

| Date | Question | Decision |
|---|---|---|
| 2026-11-26 | Name | `selsudo` |
| 2026-11-26 | Language | Python 3.9+, PyYAML only. `check.py` uses the standard library only, so it runs with the server's python3 as one copied file |
| 2026-11-26 | Build | `.pp` compiled per target in a Rocky build container (`build/Dockerfile`, images `selsudo-build-el9`/`-el10`). Servers need no `selinux-policy-devel` |
| 2026-11-26 | Third-party policy (8.1) | Option (a): `check` compares each path's file context rule on the server, and its label on disk, with what the build expected. A different rule is an error (another module decides the path), a different label a warning (restorecon missing). Broad allow rules from other modules are not detected (section 7) |
| 2026-11-26 | Deployment (8.2) | Option C: Puppet resources only (`puppet-selinux` and core types), no scripts and no `exec` of selsudo's own on the servers. The SELinux users move into the role module (`gen_user`), so `semanage user` is not needed (0.2.0) |
| 2026-11-26 | Module version | The policy module's version is selsudo's version, not derived from the role file's content; `selinux::module` reinstalls a module when its file changes, so no version bump is needed for that |
| 2026-11-26 | Hardening in 0.3.0 | Sudoers rules in `/etc/selsudo/sudoers.d`, purged by `selsudo::login` and included from `/etc/sudoers.d/selsudo`; a role file present with `selsudo::login` absent fails the catalog; sensitive kept types refused; the path denylist extended; type name clashes reported by `generate`; `check` follows sudo's includes and warns about stale mappings. Removal and renaming procedures documented (README section 4) |
| 2026-11-26 | Hardening in 0.4.0 | Sudoers rules built per group by Puppet from the check file, the 0.2.0 fragment removed; role domains without the user terminals interface and without the systemctl macro's password agent; `selsudo_role_guard.cil` keeps role domains from reading `etc_t` files, which the base policy grants every domain; role paths only below application directories, a longer denylist and more sensitive types; `restorecon` only when a label differs; `check` reports `ROLE=` without mapping as an ERROR |
| 2026-11-27 | Reload after relabeling a unit file | Documented only; the module stays without `exec` of its own. Also considered: an `exec` in the module, or `systemd::daemon_reload` from puppet-systemd |
| 2026-11-27 | `systemctl enable`/`disable` outside the role (section 7) | Documented only, no fix chosen (narrowed by 2026-11-30) |
| 2026-11-28 | A skipped relabel of `/etc/sudo.conf` (found in the Compose demo: a missing group failed the first run) | `refreshonly => false` for that one file, so every run checks its label. The role paths keep the refresh-only relabel: walking a tree while members hold the role would let a member swap a directory for a symlink and have root relabel a file elsewhere. A role path left with an old label is reported by `check` |
| 2026-11-28 | Full root with exceptions ("full root, but not the Kerberos caches") | `full_root: true` and `deny:` paths in the role file. The domain gets `unconfined_domain`; the fixed `selsudo_deny_guard.cil`, installed with the login module, denies domains of `selsudo_deny_domain` access to types of `selsudo_denied_type` (getattr stays allowed), relabeling them, and `setenforce`, `load_policy`, `setbool` and the other security permissions. The role module only sets the attributes, so a changed deny list is an ordinary module update (a CIL module per role file would not be reinstalled by `selmodule`). Deny paths get types as `files` paths do. The full-root domain is left out of `selsudo_role_domain` (it needs `etc_t`). Kerberos caches in `/tmp` (`krb5cc_<uid>`, names not known in advance; on Rocky `sssd-kcm` by default) are left for later (see 2026-11-29). Also considered: a long list of closures for every way root gets around a constraint; the aim is safer than sudo and easy to run |
| 2026-11-28 | Refusals that block what the administrator wants (demo: `/etc/shadow` with `read`) | `generate --force` turns every refusal for safety reasons into a warning; form errors stay errors. Also considered: a flag per path in the role file (traceable in git), or both; the command line was chosen. A forced system directory keeps its type instead of being relabeled; a role that then gets `etc_t` loses the `selsudo_role_domain` attribute, so the guard file itself never changes. Each exception goes into the `.te` file and `"forced"` in the check file, and `check` warns about it |
| 2026-11-29 | The last demo-only checks (a group missing from LDAP; publishing all or nothing) | `selsudo lint --resolve-groups`: each group of a present role file through NSS (`getgrnam`), as the servers see it through SSSD; a warning, as it only means something on a host that sees the servers' directory. The demo keeps its `ldapsearch` (its admin server is the LDAP server, not an SSSD client). Publishing all or nothing stays a recipe in README section 4 (build all, lint, replace and commit in one go), not a command: CI systems differ, and the commit is already the unit a deploy takes. Also considered: a `selsudo publish` command |
| 2026-11-29 | The web interface in production (the demo's was demo-only) | `selsudo web` in `src/`, standard library only. Git mode: a clone only it uses; each save fetches, resets to the remote branch (or `--base`), writes, runs `selsudo lint`, and only then commits and pushes to `--branch`; never to the base, never a build or a publish. Role files are sensitive configuration, not secrets, so they live in the private control repository; the merge review is the safeguard. Sign-in: `--login basic` (default, one account from `--password-file`) or `--login off` (the page warns, and only addresses or `--host` names are served, against DNS rebinding); a proxy with its own sign-in for more. It listens on 127.0.0.1 unless told otherwise. Directory mode is what the demo uses. Also considered: writing into the Puppet code directly (no history, no second pair of eyes), a read-only page |
| 2026-11-29 | Files made later under unknown names (Kerberos caches in `/tmp` written by a third-party authentication client) | `deny_types:` in a full-root role: existing types marked `selsudo_denied_type`, so the fixed deny guard covers every file with them, also ones made after the install. A path cannot: the type of a new file comes from the creating domain and directory, and name rules need an exact name. Types the role's shell needs are refused (`NEEDED_TYPES` in `model.py`); a type missing from the target policy stops `generate`. Which type such caches get depends on the client and is not verified; the live test uses a user's own file in `/tmp` (`user_tmp_t`). Also considered: a name rule on a cache directory (needs client configuration), a rule per UID, relabeling afterwards (leaves a window) |
| 2026-11-30 | The sudoers command list of roles that grant only what is listed (`ALL` until 0.6.0) | `commands:` in the role file, written as a `Cmnd_Alias` per role (`SELSUDO_<NAME>_<ROLE>`); the `systemctl` commands of `services` are added by `generate` (with and without `.service`, `restart` with start and stop). Two reasons: a second limit besides SELinux, and a rule that states what members are meant to run. Optional: without it the rule stays `ALL` and `generate` warns, so existing role files keep working; `examples/myapp.yaml` has none, because the live tests show SELinux alone stopping the role. Arguments may hold sudoers wildcards; characters with a meaning of their own in sudoers are refused. The check file carries the role's sudoers lines, which the Puppet module writes as they are (a 0.6.0 check file without them gives `ALL`, as before). Full-root roles keep `ALL`. Also considered: a required list (safer, but breaks every role file at once), and a list derived from `files` (which program reads or edits a path is the site's choice) |
| 2026-12-15 | Sudo rules of role members that selsudo did not write (found on a lab server: `%dbadmins (postgres) ALL` denied after mapping, `sudo -u postgres` included) | A `Defaults:%group role=<role>_r, type=<role>_t` line per role group, written with the rule (the check file's `sudoers`, so the Puppet module is unchanged). Every rule of the members runs in the role; tested on Rocky 10 (sudo 1.9.17p2): `sudo -u postgres` and a site rule ran in the role domain, and the role narrowed a site rule broader than itself (`systemctl edit` denied). Reason: the boundary is what selsudo deploys (SELinux user, role, domain), not the site's local rules, which selsudo must not assume anything about (they may come from LDAP). `check` reports a missing line as an ERROR. Also considered: as before (members silently lose the rules, and the likely fix under pressure is to remove the mapping), refusing to map a group whose members have rules without `ROLE=` (needs a parser for every sudo source, and misses LDAP) |
| 2026-12-15 | Client access to a service whose files keep their types (`psql` in a role) | `connect:` in the role file, a fixed table of names (`postgresql`: `postgresql_stream_connect`, `postgresql_search_db`, the latter search on `postgresql_db_t` directories; which directory psql needs is to be confirmed live). Never write or create on the service's data type: the database and `psql`'s history share `postgresql_db_t`. A type missing in the target policy stops `generate`. Also `types:` (below) |
| 2026-12-15 | Files of an existing type outside the application directories (`/data/pgsql`), or named by type | `types:` in the role file: `{type, access, paths}`. Always a tree (dirs, files, links), every file of the type everywhere; `paths` only adds search on the directories above them, nothing is relabeled and they need not lie below `ALLOWED_ROOTS`. Refused always: missing or non-file types, generic types (`files` gives such a path a type of its own; `etc_t` would also hit the role guard), system-wide types (`NEEDED_TYPES`: `root_t`, `proc_t`, `sysfs_t`, `locale_t`, ...), `selsudo_*`, full-root roles. Sensitive types, and `paths` below directories of a sensitive type, only with `--force`, as for `files`. Chosen by the user after the correction that `files` keeps specific types below the application directories, so `types:` adds paths outside them and naming by type. Without `paths` the files may be unreachable: `generate` notes it |
| 2026-12-17 | The journal for a mapped role (lab: `sudo journalctl` of an old rule denied in `operator_t`; `journalctl` without sudo in the group `systemd-journal` denied too: `selsudo_login_t` may not read `var_log_t`, Rocky 9 shows nothing, Rocky 10 "insufficient permissions") | `logs: [journal]` in the role file, a fixed table like `connect:`. `/usr/bin/journalctl` (any arguments) in the command list; in the role domain `journalctl_exec`, `logging_read_generic_logs`, `logging_read_syslog_pid`, and after the first live test `logging_mmap_journal`, `logging_watch_generic_log_dirs`, `logging_watch_journal_dir` (`-f` polled without them) and `init_search_var_lib_dirs`, `init_mmap_read_var_lib_files` (the message catalog, which journalctl maps: the second live test) and `fs_getattr_tmpfs`, `fs_getattr_xattr_fs` (statfs on `/run` and `/`, the third live test). Live tested on web01 (Rocky 9) and db01 (Rocky 10) in three rounds; left denied on purpose: `nsswitch.conf` (role guard: uids instead of names) and `/proc` of the services (`systemctl status`). Not the platform's `journalctl_t` (`journalctl_run`): it runs `base_ro_file_type` programs, a shell from the pager among them, reads `etc_t` and is no role domain, so it would leave the role guard behind. Also considered: read access in the login domain gated by `systemd-journal` (every mapped user, and different on Rocky 9 and 10), no journal at all, reading on the log server |
| 2026-12-17 | How a site adapts a role to what selsudo has no key for, without a selsudo release per use case (`connect`, `types` and `logs` each needed one) | `policy:` in the role file: names of the platform's interfaces, called with the role's domain. `generate` checks that each exists in the target's `selinux-policy-devel`, refuses risky kinds by name unless `--force` (leaving the domain, SELinux itself, generic system files, everything of a kind such as `files_read_all_files`, which the build policy showed reads `shadow_t` and `cert_t`, and secrets) and warns about every role with `policy` at each build. The name check catches obvious mistakes; it is no boundary. Names only, so a role file cannot write a rule of its own. The names come from the platform's `audit2allow -R`, run in a build container with the role's modules installed (`semodule -n -i`; without them it cannot read the role's denials). On denials written like the lab's, one per interface, it suggested for each the interface 0.9.0 or 0.10.0 had chosen by hand, and `files_rw_etc_files` for a write to `/etc/sudoers`, which `policy` refuses and the role guard denies anyway. Not tried on a full set of real denials from a server. No new keys per use case from here on; `connect`, `logs` and `types` stay. Considered and left out, as more machinery than the goal needs: a wider constraint floor, a learning mode, domain transition analysis with setools |

### 8.1 Third-party policy, background

The generator only knows about the policy in the build container. We considered three options: (a) compare
labels on the server, (b) build against a snapshot of each server's policy store, or (c) never create types. We
picked (a) because it's the smallest. If servers turn out to carry a lot of third-party policy, (b) can be added
later.

### 8.2 Deployment, background

Installing SELinux policy always means running `semodule`, `semanage` and `restorecon` on the server. The
question was what should run them. Puppet's own `selmodule` only compares module names (`semodule --list` shows
no
versions on Rocky 9 and 10, so `syncversion` never matches), and there is no Puppet type for `semanage
user`. `semodule -m` prints a checksum, but of the stored module, not of the `.pp` file, so it cannot be
compared with the file. We looked at three options:

- **A. A generated `install.sh`/`remove.sh`** (~60 lines bash) that Puppet runs through `exec` when the files
  change or `check` reports an error. This would keep ordering and idempotence in one place, shared with the
  live tests and usable without Puppet. We rejected it because it means running a selsudo script on every
  server, and we don't want that.
- **B. Plain Puppet with `exec`.** One `exec` per step, each with its own `unless` and a stamp file
  (~120 lines Puppet, no dependency on `puppet-selinux`):
  - modules: `semodule -i login.pp guard.cil <name>.pp && sha256sum <those files> > /var/lib/selsudo/<name>.sha256`,
    `unless => sha256sum -c --quiet <stamp> && semodule -l | grep -qx` each module (one transaction, so the
    login module is never in without the guard; catches upgrades, failed runs and removed modules);
  - labels: `restorecon -R -i <relabel paths>`, `refreshonly`, subscribed to the modules `exec`;
  - SELinux users: `semanage import -f semanage/users` (with `user -a`; an upgrade that changes roles needs
    `user -m`), `unless` = `semanage user -l` shows each user with its roles;
  - contexts files and sudoers: `file`;
  - group mappings: `semanage import -f semanage/logins`, `unless` = `semanage login -l -C` has each `%group`;
  - removal: the same in reverse, each with `onlyif`.
  The drawback is that the install logic would exist only in Puppet, tested only by the Puppet test. Still
  possible: go back
  to `semanage/users` (0.1.0 output) or keep `gen_user` and drop that step.
- **C. Puppet resources only** (chosen): `selinux::module` (reinstalls when the `.pp` file changes),
  core `selmodule` for the CIL guards, `selinux::login`, `selinux::exec_restorecon`, `file`. The SELinux users
  are declared in the role module with `gen_user` (users must come after all type rules in a module).
  Depends on Vox Pupuli's `puppet-selinux` 6.x and `puppetlabs-stdlib`. Rest risk: a changed guard is not
  reinstalled automatically, because `selmodule` only sees the name. The three guards are fixed constraints
  (only their header comment carries the version), and `check` reports any that is missing. If a
  constraint ever changes, rename that module.

## 9. Open questions

None at present.

## 10. Testing

- **Unit tests** (`pytest -m "not policy"`, anywhere with PyYAML): role file checks, generated text,
  `check`'s evaluation against given facts.
- **Policy tests** (`pytest -m policy`, build container): the modules compile and link with the target's
  policy (`semodule -n`), and the role domain has no `cert_t` read.
- **Live test** (`tools/live-test.sh <el9|el10> examples/myapp.yaml tests/live/myapp.sh`): installs in
  the order Puppet uses (the modules in one semodule transaction) in a clean VM and covers login context, the
  role works, forbidden access, the login guard attack (succeeds without the guard, refused with it),
  `sudo -r unconfined_r` refused, a private TLS key and another application's root-only `/etc` file denied,
  other users' terminals closed and the own one usable, group membership added and removed, and `check` on a
  correct and on a broken installation.
- **SSSD live test** (`tests/live/sssd.sh`, same command): the role groups and accounts exist only in a
  throwaway OpenLDAP container, the VM reads them through SSSD. Covers secondary and primary group, sudo
  into the role, `check`, a membership change in LDAP (the delay without a cache flush is printed as
  INFO, the result after `sss_cache -E` asserted), LDAP unreachable (members stay confined from the cache)
  and SSSD stopped (no root outside the role: the accounts cannot log in).
- **Puppet live test** (`tests/live/puppet.sh`, same command): OpenVox 8 and `puppet-selinux` 6.1 with
  `puppet/selsudo` and the test manifest `tests/live/puppet-site.pp`, run twice: masterless
  (`puppet apply`), and with `PUPPETSERVER=1` as `puppet agent -t` against a throwaway OpenVox server
  container (catalog compiled on the server, files over `puppet:///`). Covers the order of the first run (read
  from Puppet's log: guard before any mapping, mappings before sudoers), the roles and the guard afterwards, a
  second run with no changes, `purge` of `selinux_login` (an undeclared mapping goes, selsudo's stay), and
  `ensure => absent` (reverse order, old labels back, no sudo rule left, a second removal run with no
  changes), and a role file whose declaration is deleted while `selinux_login` is purged: its sudoers rules go
  with its mappings, and `sudo -r unconfined_r` is refused.
- **`--force` live test** (`FORCE=1 tools/live-test.sh <el9|el10> tests/live/forced.yaml
  tests/live/forced.sh`): `/etc/shadow` (kept `shadow_t`) and `/etc(/.*)?` (kept `etc_t`, no guard).
  Covers what each role reads and is denied (the guard still holds for the `shadow_t` role; files below
  `/etc` with types of their own stay closed to the `etc_t` role), no relabel of `/etc`, and `check`
  warning about every forced exception without an ERROR. The policy test `test_forced_paths_compile_and_link`
  links both against the target policy.
- **Full-root live test** (`tools/live-test.sh <el9|el10> tests/live/fullroot.yaml tests/live/fullroot.sh`):
  a role with `full_root` denied `/etc/shadow` and `/etc/opssecret(/.*)?`. Covers root work (`/root`,
  another application's root-only file, `/etc`, `/usr/local/bin`, `systemctl restart`, `/etc/sudoers.d`),
  and the denials: read, write, move, `chcon` and listing of the deny paths, `useradd` (it writes
  `/etc/shadow`), `setenforce 0` and `semodule -r` of the guard; `check` clean, and an ERROR without the
  deny guard. The policy test `test_full_root_compiles_and_links` checks the attributes and the constraint
  in the linked policy.

CI: see README section 7. The live tests need KVM and are run by hand before each tag.
