# selsudo

selsudo turns a short description of an administrator role into the SELinux and sudo configuration that
limits that role on Red Hat Enterprise Linux and similar systems, and checks on each server that the limit
is in place.

## The problem

Administrators of Linux servers get their rights through *sudo*: a list of the commands each person may run
as the system's superuser, *root*. The list is a weak limit. Many permitted commands can start other
commands: an editor allowed for one configuration file can open a command prompt with full root rights. A
"limited" administrator then has full control, and the log only shows that the editor was opened.

SELinux, which is built into the operating system, can set a real limit: it decides which files and services
a process may touch, whatever the process is. Red Hat ships a few ready-made administrator roles of this kind,
but they are fixed to standard software and paths. A role for your own applications needs a policy written
for them, and writing one takes specialist knowledge that few administrators have. That is why the
limit is rarely used.

## What selsudo adds

SELinux does the limiting. selsudo makes it practical to use:

- **Roles for your own applications,** not only for the standard software that Red Hat's ready-made roles
  cover.
- **A role is a short file:** which group, and which files and services it manages. selsudo writes the policy, the
  SELinux users and roles, the file labels and the sudo rules from it.
- **Or the other way round:** give a group everything root may do, except the paths you list
  ([full root with exceptions](#full-root-with-exceptions)). SELinux can do this, but it takes a hand-written
  constraint; selsudo writes it for you. This stops mistakes and casual reading, not someone determined to get
  around it.
- **It refuses settings that would undo the limit,** such as a role that could change the files that decide
  its own rights, and it checks all role files together for conflicts.
- **It closes known ways around a confined sudo role** that a hand-written setup tends to miss.
- **It checks each server,** read-only: is SELinux enforcing, are the modules, roles and group mappings in place,
  do the managed paths have the right labels. It does not find every change ([section 5](#5-check)).
- **It is deployed with Puppet** as ordinary files and SELinux modules. Nothing extra runs on the servers, and
  what is deployed keeps working without selsudo.

What it does not do: it does not record sessions or manage passwords (other tools do, and work alongside it),
and a few people still need full root. Section 6 lists the gaps we know of.

It is made for people who log in and use sudo. Service and automation accounts that call sudo themselves, such
as backup, monitoring and CI agents or configuration management, are outside it. An agent that runs as a
service never logs in, so no group mapping applies to it. The platform's own means fit it better: the service's
own SELinux domain, or a capability in its systemd unit instead of sudo. An automation account that logs in over
SSH could be mapped like a person, but that has not been tested.

## Introducing it

SELinux is often turned off, so the [short guide](docs/short-guide.md) starts before selsudo: central logging of
administrator activity, then SELinux in a mode that only reports what it would block, then the roles. Each stage
is useful on its own. The [full implementation guide](docs/implementation-guide.md) has the reasons, real output and
troubleshooting for every step.

selsudo is free software (MIT license), tested in a lab on Rocky Linux 9 and 10, not yet in production.
Red Hat Enterprise Linux itself has not been tested. It should work after a small
[adaptation](#adding-another-operating-system), since its policy is close to Rocky's.

---

*The technical description starts here.*

selsudo gives you simple SELinux admin roles for sudo, managed per group. It's developed and tested on Rocky
Linux 9 and 10, but the idea isn't tied to Rocky, and you can
[add other operating systems](#adding-another-operating-system). It's for administrators who want to give a
group some root access on SELinux servers without giving it everything.

Members of a role group log in as an ordinary, unprivileged user. `sudo` runs their commands as root in the
role's SELinux domain, which usually may only touch the files and services the role file names, apart from the
gaps in section 6. Plain root through sudo can read every private key and change every file; such a role cannot.
A role can also be given [full root with exceptions](#full-root-with-exceptions). That only keeps the paths and
types you list away from it, and not completely (section 6).

The goal is to be clearly better than plain sudo, not to close every possible hole. Section 6 lists the ones we
know about. To read more, see [docs/DESIGN.md](docs/DESIGN.md) for the design and the decisions behind it. The
administrator manual, [docs/manual/admin-manual.html](docs/manual/admin-manual.html), explains each part and how
to check it on a server. GitHub shows its source, so open your clone's copy in a browser.

## Quick start

You need Docker and bash. This builds a Rocky 9 build container and turns the example role file into policy;
nothing is installed on your machine. For Rocky 10, replace 9 with 10 in both commands.

```bash
git clone https://github.com/erobhal/selsudo
cd selsudo
docker build --build-arg EL=9 -t selsudo-build-el9 - < build/Dockerfile
OUT=out tools/remote.sh el9 "selsudo generate examples/myapp.yaml"
```

If you run docker through sudo, because you are not in the docker group, put `sudo` before `docker build`
and set `SELSUDO_DOCKER="sudo docker"` for the tools:
`SELSUDO_DOCKER="sudo docker" OUT=out tools/remote.sh el9 "..."`. The files in `out/` are still yours.

The last command prints what it decided and writes the result to `out/el9/`:

```text
WARNING roles/appadmin: no commands list, so its sudoers rule allows ALL commands and only the SELinux domain limits it; list what members run under commands
WARNING roles/applog: no commands list, so its sudoers rule allows ALL commands and only the SELinux domain limits it; list what members run under commands
NOTE  /etc/myapp: relabeled from etc_t to selsudo_etc_myapp_t. Services that reach these files through etc_t today may be affected.
NOTE  /var/log/myapp: relabeled from var_log_t to selsudo_var_log_myapp_t. Services that reach these files through var_log_t today may be affected.
NOTE  myapp.service: gets the unit type selsudo_myapp_unit_t
wrote out/el9
```

The two warnings are expected: [examples/myapp.yaml](examples/myapp.yaml) leaves out `commands` on purpose, so
that the live tests show SELinux alone holding the roles back. Section 2 describes the role file, section 3 what
was written, and section 4 how to get it onto servers. For roles of your own, start with
[Adapting selsudo to your environment](docs/adapting.md) and the other files in [examples](examples).

`selsudo lint`, `web` and `check` also run outside the build container, with Python 3.9 or later:

```bash
python3 -m venv .venv
.venv/bin/pip install .
.venv/bin/selsudo lint examples/myapp.yaml
```

## 1. How it works

```
group devadmins (LDAP/IdM or local)
  ├── sudoers:  Defaults:%devadmins role=devadmin_r, type=devadmin_t
  │             Cmnd_Alias SELSUDO_DEV_DEVADMIN = /usr/bin/systemctl start devapp.service, /usr/bin/vi, ...
  │             %devadmins ALL=(root) ROLE=devadmin_r TYPE=devadmin_t SELSUDO_DEV_DEVADMIN
  └── SELinux:  semanage login -a -s devadmin_u %devadmins
```

A full-root role, or a role without a `commands` list, gets `ALL` as its command list instead.

The `Defaults` line makes every sudo rule of the group's members run in the role, not only selsudo's own:
see [Other sudo rules of role members](#other-sudo-rules-of-role-members).

New members are confined from their next login. When someone leaves the group, they lose both the sudo rule and
the mapping. Nothing on the server has to keep track of this, since Puppet only deploys static files.

## 2. Role file

```yaml
name: myapp                      # module selsudo_myapp
roles:
  appadmin:                      # appadmin_r, appadmin_t, SELinux user appadmin_u
    group: myapp-admins          # one group per role
    description: Runs myapp and edits its configuration
    files:
      - {path: "/etc/myapp(/.*)?", access: manage}      # read | append | manage
      - {path: "/var/log/myapp(/.*)?", access: read}
    services:
      - {unit: myapp.service, allow: [start, stop, reload, status]}   # also enable, disable
    connect: [postgresql]        # use a service as a client (optional)
    logs: [journal]              # sudo journalctl (optional)
    commands:                    # what members may run through sudo
      - /usr/bin/vi
      - /usr/bin/less
      - /usr/bin/tail -n 200 /var/log/myapp/*
```

- `connect` lists services the role may use as a client, by name. selsudo knows `postgresql`: connect to
  the server through its Unix socket and search `postgresql_db_t` directories, with the platform's own interfaces
  (`postgresql_stream_connect`, `postgresql_search_db`). It never gives the database's files: `psql` may warn
  that it cannot save its history. What a member does once connected is up to the database's own
  permissions (section 6). Other names are refused; tell us which service you need.

- `logs` lists logs the role may read. selsudo knows `journal`: `sudo journalctl` with any arguments
  (`/usr/bin/journalctl` is added to the command list), run in the role's domain with the platform's own
  interfaces: read the journal (`logging_read_generic_logs`, `logging_read_syslog_pid`,
  `logging_mmap_journal`), follow it with `-f` (`logging_watch_generic_log_dirs`, `logging_watch_journal_dir`)
  and read systemd's message catalog in `/var/lib/systemd` (`init_search_var_lib_dirs`,
  `init_mmap_read_var_lib_files`), and see the file systems of `/run` and `/` (`fs_getattr_tmpfs`, `fs_getattr_xattr_fs`). Read only: `journalctl --vacuum-*` and the like are denied. The journal files
  share the type `var_log_t` with other logs, so the role reads every `var_log_t` file, `/var/log/messages`
  and `/var/log/secure` too, and the catalog's type also covers the timer stamps and, on Rocky 9, the random
  seed (section 6).
  Without it a mapped member has no journal at all: the login domain may not read it, even in the group
  `systemd-journal`.

- `types` gives the role files of an existing SELinux type as they are, wherever they are, without relabeling:

  ```yaml
      types:
        - {type: postgresql_db_t, access: manage, paths: [/data/pgsql]}   # read | append | manage
  ```

  Use it for files outside the application directories (a database on `/data/pgsql`), or to name a type
  rather than a path. Access is always to the whole type: its directories, files and links, everywhere, also
  files made later (`semanage fcontext -l` shows where it is given). `paths` is optional and only lets the
  role search the directories above those paths (`/` and `/data` here); nothing there is relabeled. Label the
  path on the server yourself if it is new (`semanage fcontext -a -t postgresql_db_t '/data/pgsql(/.*)?'`,
  then `restorecon -R /data/pgsql`); `generate` notes it when the path has another type in the policy.
  Refused: types that do not exist or are not file types, generic types (`etc_t`, `var_t`, `default_t`, ...;
  give the path under `files` instead, where it gets a type of its own), system-wide types (`root_t`, `proc_t`,
  `sysfs_t`, `locale_t`, ...), selsudo's own types, and, unless `--force`, the sensitive types `files` refuses
  too and `paths` below sensitive directories (`/root`, home directories). `manage` on a service's own type, as here, is that
  service's data.

- `policy` is the way out for what the other keys do not cover, without waiting for a new selsudo. It lists
  interfaces of the platform's own policy (`selinux-policy-devel`), and selsudo calls each with the role's
  domain as its only argument:

  ```yaml
      policy:
        - mysql_stream_connect       # use MySQL or MariaDB through its socket
  ```

  You don't need to know the names: `audit2allow -R` suggests them from what the role was denied (see
  *When a role is denied something* below). `generate` checks that each interface exists in the target, and
  refuses, unless `--force`, interfaces that take the role out of its domain (`*domtrans*`, `*_run*`,
  `*unconfined*`), reach SELinux itself (`selinux_*`, `seutil_*`), change generic system files (`files_*` with
  `manage`, `write`, `rw`, `create`, `delete`, `rename`, `relabel`, `setattr` or `append`), reach everything
  of a kind (`*_all_*`, `*_raw_*`: `files_read_all_files` reads `/etc/shadow` and every private key) or reach
  secrets (`*shadow*`, `*cert*`, `*_key*`, `*keytab*`, `*secret*`, `*nsswitch*`). These refusals go by name:
  they catch the obvious mistakes, they are no boundary. Whatever else an interface allows, the role gets, so
  `generate` warns about every role with `policy` at each build: read the lines in the review. The guards
  still hold whatever the interfaces allow: they are constraints, which no allow rule lifts. Only names are
  accepted, not rules of your own, and only interfaces that take the domain alone.

- `commands` becomes the command list of the role's sudoers rule (a `Cmnd_Alias`). Each entry is an
  absolute program path, optionally with fixed arguments; `*` and `?` match as in sudoers. Characters
  sudoers gives a meaning of its own (`, : = \ # " !`) are refused.
- The `systemctl` commands of `services` are added automatically, with and without `.service`:
  `systemctl start myapp.service` and `systemctl start myapp`, plus `restart` when both `start` and `stop`
  are allowed. Each also with `--no-ask-password`: without it `systemctl` starts its password agent,
  which the role may not run (it could capture passphrases), and prints `Permission denied` although the
  action succeeded. Members who type `sudo systemctl --no-ask-password reload myapp` see no error. A role with services and nothing else may write `commands: []`.
- A list key left empty (`commands:`, `deny:` and the like, which YAML reads as null) is an error, not an
  empty list: an empty `commands:` could easily be meant as "no list", which would mean `ALL`.
- Without `commands` the rule allows `ALL`, and `generate` warns: SELinux is then the
  only limit, and a role with services can `systemctl enable`/`disable` any unit (section 6).
- Don't rely on the list alone; SELinux does the real limiting. If a program on the list can start a shell
  (`vi`, `less`, `bash`), the member gets that shell, although still inside the role's SELinux domain.

- Paths are literal, optionally followed by `(/.*)?` for a whole tree, and must lie below an application
  directory: `/etc`, `/opt`, `/srv`, `/var/cache`, `/var/lib`, `/var/log` or `/var/spool`. Anything else
  (`/usr`, `/run`, `/usr/local`, `/boot`, home directories, ...) is refused.
- A path whose type is generic (`etc_t`, `var_log_t`, ...) gets a type of its own, `selsudo_<path>_t`.
  A path with a specific type keeps it, and the role gets that type everywhere (`generate` says so).
  Types that also cover secrets or code run by root are refused instead: `cert_t` (every private TLS
  key), `*_key_t`, `*_exec_t`, `*_home_t`, `shadow_t` and more (`SENSITIVE_TYPES` in `policy.py`).
- Security-sensitive paths are refused: `/etc/shadow`, `/etc/sudoers*`, PAM, SSH, SELinux, cron, systemd
  unit directories, programs, libraries, home directories, and files root reads and can be made to run
  code from (`/etc/sysconfig`, `/etc/logrotate.d`, `/etc/yum.repos.d`, `/etc/rsyslog.d`, `/etc/tuned`,
  `/etc/dracut.conf.d`, `/etc/crypto-policies`, `/etc/gitconfig`, ...; `model.py`).
- `generate --force` turns these refusals (application directories, sensitive paths and types, system
  directories) into warnings, so anything can be granted. Errors in the form of the file (unknown keys,
  patterns, `..`) stay errors. What a forced path gets:
  - a generic type (`/etc/sysconfig/myapp`, `etc_t`): relabeled like any other path. Services that read it
    as `etc_t` today may stop working;
  - a sensitive type (`/etc/shadow`, `shadow_t`): keeps it, and the role gets that access on every file of
    the type (`/etc/gshadow` and the backups too);
  - a system directory (`/etc(/.*)?`, `/var/lib(/.*)?`): never relabeled; keeps its type, and the role gets
    every file of that type on the system. A role given `etc_t` this way is left out of
    `selsudo_role_guard` and reads every root-only file in `/etc`. Files below it with a type of their own
    (`/etc/hostname` is `hostname_etc_t`, `/etc/shadow` is `shadow_t`) are not covered; `generate` lists
    such rules in a NOTE.

  Each warning is also saved in the module's `.te` file and in the check file, so `check` can report it on the
  server (section 5).

### Full root with exceptions

You can also work the other way round and give a role full root except for a few paths.

```yaml
  ops:
    group: ops-admins
    full_root: true              # instead of files and services
    deny:
      - /etc/shadow
      - "/etc/myapp/secret(/.*)?"
```

- The role domain is unconfined (`unconfined_domain`), as ordinary root is, but its members still log in
  confined and reach it through sudo like any role.
- The role may not read, write, list, move, delete or relabel (`chcon`) its deny paths, and may not
  run `setenforce` or load a new policy (`semodule`). `ls -l` still shows that a denied file exists. This stops
  the direct ways only: someone who sets out to get past it can (section 6).
- Deny paths have the same form as `files` paths and need no `--force`: denying is never unsafe. A generic
  path gets a type of its own as usual; a path with a specific type is denied with its type, which reaches
  further (`/etc/shadow` also denies `/etc/gshadow`). System directories (`/etc`, `/var/lib`, ...) are
  refused.
- What depends on a denied file stops too: with `/etc/shadow` denied the role cannot add accounts or set
  passwords (`useradd`, `passwd` write it).
- The denial is one fixed module per server, `selsudo_deny_guard.cil`. A role module only marks its
  full-root domains and their denied types, so on a server with several full-root roles each is denied
  the deny paths of all of them.

**Deny a type instead of a path.** A denied path works through the type its files have when you install the role
file. That doesn't help with files created later under names you can't predict. They get their type from the
process and directory that create them. A Kerberos cache such as `/tmp/krb5cc_<uid>`, which is renewed or
recreated at login, is a typical case. For these, list SELinux types under `deny_types`. The role is then denied
every file of those types, wherever the file is and whenever it was created:

```yaml
    deny_types:
      - user_tmp_t               # among others the users' files in /tmp; see ls -Z
```

- Remember that this covers everything with the type. `user_tmp_t` means every file any user creates in `/tmp`
  and `/var/tmp`, not just Kerberos tickets. `semanage fcontext -l | grep <type>` and `sesearch -T -t <type>`
  show what gets it.
- A member keeps their own file outside sudo (the login domain is not denied), but not inside the role.
- Look up on a server (`ls -Z`) which type a given application's files get instead of guessing: Kerberos
  caches made by another library or renewed by another process may have another type.
- Types the role's shell needs (`bin_t`, `shell_exec_t`, `lib_t`, `etc_t`, `proc_t`, terminal and standard
  device types, ...) are refused. A type that does not exist in the target policy stops `generate`.
- Device types, such as `fixed_disk_device_t` for the raw disk, are refused: the denial covers files, directories and
  links, not devices. Nor does it cover sockets and pipes. Those often share their type with files, so `generate`
  cannot tell them apart.
- `deny` and `deny_types` may be used together; a full-root role needs at least one of them.

### Other sudo rules of role members

Members of a role group often have sudo rules that selsudo did not write: your own files in
`/etc/sudoers.d`, rules in LDAP, rules of other groups they are in. selsudo makes no assumptions about them.
Its `Defaults:%group role=<role>_r, type=<role>_t` line makes every one of them run in the member's role. Before
0.9.0 they ran in the login domain, which sudo may not enter, so members lost them without a word.

What happens to such rules when you map a group:

| Rule (examples) | Role with `files`/`services` | Full-root role |
|---|---|---|
| `%dbadmins ALL=(postgres) ALL` | Runs as `postgres` in the role domain. What the role does not allow is denied, with an AVC in the audit log | Runs as `postgres` in the full-root domain |
| `%dbadmins ALL=(root) /usr/bin/systemctl * postgresql` | Runs as root in the role domain: a rule broader than the role is narrowed by it (`systemctl edit` is denied) | Runs; no more than selsudo's own `ALL` rule already gives |
| A rule of another group the member is in (`%operators ...`) | Runs in the member's role domain, so it may do less than before the mapping. Widen the role, or accept what it denies | Runs in the full-root domain |
| A rule with `NOPASSWD` | Runs without a password, in the role domain | A way into the full-root domain without a password. Decide whether you want that |
| A rule with `ROLE=` of its own | Its own `ROLE=` wins | Its own `ROLE=` wins |

- The boundary is the SELinux role selsudo deploys. Rules you keep beside selsudo's are ways into it; they
  cannot take a member out of it (`sudo -r`/`-t` only reach the roles the SELinux user holds).
- `sudo -u <account>` runs as that account in the role domain. The domain's capabilities do not help a
  non-root account: a capability needs both the policy and the process to hold it.
- sudo uses the last `Defaults` line that matches. A person in two role groups is already a documented gap
  (section 6); with two `Defaults` lines the roles may disagree, and the commands fail (closed).
- `check` reports a role group without its `Defaults` line as an ERROR.
- A denial that leaves no AVC is probably a `dontaudit` rule of the base policy. While you look into it, log
  them too with `semodule -DB`, and turn that off again with `semodule -B`.

### When a role is denied something

A member gets `Permission denied`, or a program in the role misbehaves. The audit log says what SELinux
denied, and the platform's own tool says what would allow it. Nothing in selsudo needs to change:

1. On the server, as an administrator, collect the denials of the role's domain:

   ```bash
   ausearch -m AVC,USER_AVC -ts today | grep dbadmin_t > avc.txt
   ```

   Nothing found? The base policy hides some denials (`dontaudit`). Run `semodule -DB`, let the member try
   again, and turn it off with `semodule -B`.

2. Let `audit2allow -R` suggest the platform's interfaces. In a build container, with `avc.txt` and the
   role's generated files (`out/`) copied in, install the modules without loading them, so that the policy
   knows the role's domain, then ask:

   ```bash
   P=out/el9/policy                       # out/el10/policy for Rocky 10
   semodule -n -i $P/selsudo_login.pp $P/selsudo_*_guard.cil $P/selsudo_db.pp
   sepolgen-ifgen
   audit2allow -R -p /etc/selinux/targeted/policy/policy.* -i avc.txt
   ```

   Without the modules it stops with `could not convert ... to sid`. A warning about a cross-device link
   from `semodule` is normal in a container. It prints lines such as `postgresql_stream_connect(dbadmin_t)`.

3. Give each to the role with the key that fits, and skip what the role should not have:

   | The denial is about | Key |
   |---|---|
   | The application's own files | `files` (the path gets a type of its own) |
   | Files that keep a type of their own, such as a database | `types` |
   | A service as a client, or the journal | `connect` or `logs`, if selsudo knows the name |
   | Anything else | The interface's name under `policy` |

   Some denials are on purpose: `/etc/nsswitch.conf` (the role guard: `ls` shows user ids instead of names),
   and whatever `generate` refuses.

4. Generate, review and deploy as usual.

## 3. Generate

In a build container for the target (the image from `build/Dockerfile`):

```bash
selsudo generate roles.yaml            # writes out/el9/ or out/el10/
selsudo generate --force roles.yaml    # refusals for safety reasons become warnings (section 2)
selsudo generate --target el10 roles.yaml   # refuses unless this container is el10 (a check, not a switch)
OUT=out tools/remote.sh el9 "selsudo generate examples/myapp.yaml"   # from a workstation; copies out/ back
```

| File in `out/<target>/` | What it is |
|---|---|
| `policy/selsudo_login.pp` | The shared login role. One per server |
| `policy/selsudo_login_guard.cil` | Keeps sudo out of the login domain. Always installed with the login module |
| `policy/selsudo_role_guard.cil` | Keeps the role domains from reading `etc_t` files. Always installed with the login module |
| `policy/selsudo_deny_guard.cil` | Keeps full-root roles from their deny paths and from `setenforce`/`semodule`. Always installed with the login module |
| `policy/selsudo_<name>.pp` | The roles of this file and their SELinux users |
| `contexts/users/<role>_u` | Login contexts for each role's SELinux user |
| `semanage/selsudo_<name>.logins` | The group mappings, for `semanage import -f` when deploying without Puppet |
| `sudoers/selsudo_<name>` | One `Defaults` line and one rule per role (with its command alias), for deploying without Puppet (the Puppet module writes the same lines from the check file) |
| `check/selsudo_<name>.json` | What `check` compares against, and the paths to relabel |

**Across role files.** `generate` only sees one role file at a time. `selsudo lint` reads all of them and
rejects duplicates: two files with the same `name`, or the same group, role name or relabeled path in more than
one file. Any of these would break the Puppet run on every target, so run lint before you publish, for example
in your control repository's CI:

```bash
selsudo lint roles/*.yaml                                  # groups and role names; needs PyYAML only
selsudo lint --check out/el9/check roles/*.yaml            # relabeled paths too, after generate
selsudo lint --absent roles/absent.txt --roles-list out/roles.list roles/*.yaml
selsudo lint --resolve-groups roles/*.yaml                 # warn about groups missing from LDAP
```

It writes `roles.list`, one line `<name> present|absent` per role file (standard output by default). A name
in the `--absent` file (whitespace separated, `#` comments) is listed `absent` and left out of the
comparison: this lets a role file you're removing keep its group until every target has run. `--resolve-groups`
looks
each group of a present role file up in the host's name service (NSS, the way the servers do through SSSD)
and warns about one it does not find: on a server that group gets no mapping, the Puppet run reports an
error and nobody gets the role. It's only a warning, because the result means nothing unless this host uses the
same directory as the servers.

**When the platform's policy is updated.** The roles are built against the `selinux-policy-devel` of the build
container. When the servers get a newer `selinux-policy`, for example with a new minor release, build the container
again with fresh packages (`docker build --pull --no-cache ...`), generate the roles again and read what changed in the
`.te` files. Deploy to a test server first, run `check` there and try each role.

## 4. Deploy (Puppet)

`puppet/selsudo` is a Puppet module that deploys the output with Puppet resources only: no
scripts and no `exec` of its own. It needs Vox Pupuli's `puppet-selinux` (and `puppetlabs-stdlib`). Put
the output of `generate` for each target in a module's files directory, for example
`profile/files/selsudo/el9/`. With a Puppet server that is the server's code (your control repository):
`selsudo::roles` reads the check file with `file()` when the catalog is compiled, and the agents fetch
the rest over `puppet:///`. Then:

```puppet
class { 'selsudo::site': files => "profile/selsudo/el${facts['os']['release']['major']}" }
```

`selsudo::site` declares `selsudo::login` and one `selsudo::roles` per line of `roles.list`, which
`selsudo lint --roles-list` writes (section 3); put it next to the target directories, as
`profile/files/selsudo/roles.list` (or say where with `roles_list`). After that you can add a role file just by
publishing it, without touching the Puppet code. To remove one, add it to the `--absent` file and publish, then
delete the role file and its line once every server has run. If `roles.list` is missing, or has a line that
isn't `<name> present|absent`, the catalog fails on purpose. Otherwise a failed publish could look like "no
roles" and remove every role on the next run.

**Who does what.** The `selsudo` module decides what a server should have and in which order. The SELinux work
itself is mostly left to `puppet-selinux`:

| Part | Does |
|---|---|
| `selsudo generate`, on the build host | Writes the policy modules, the guards, the sudoers rules and the check file. Puppet never runs it |
| The `selsudo` module | Puts the files in place and orders the steps: guards before any group mapping, sudoers rules after their mapping and gone before it. Purges `/etc/selsudo/sudoers.d` |
| `puppet-selinux` | Installs and removes the `.pp` modules (`selinux::module`), maps groups to SELinux users (`selinux::login`) and relabels files (`selinux::exec_restorecon`) |
| `selmodule`, bundled with Puppet and OpenVox | Installs and removes the three CIL guards |
| `puppetlabs-stdlib` | Reads the check file |
| You | Keep SELinux enforcing, and reload systemd for roles with services (below). The module does neither |

**Publish all or nothing.** Only replace the published output once every role file has built for every target
and they have all passed `selsudo lint`. Until then, leave the last published version where it is. If you
replace it one file or one target at a time, servers can end up with a mix of old and new policy, or with a
`roles.list` that names output that doesn't exist. A deploy takes a whole commit from the control repository, so
build everything first and commit it in one go. A sketch for a CI job (the role files in `roles/`, the output
in `site-modules/profile/files/selsudo/`):

```bash
set -euo pipefail                                   # any failure stops the job before anything is replaced
roles=(roles/*.yaml)
dest=site-modules/profile/files/selsudo
out=$(mktemp -d)
for t in el9 el10; do
    # In the target's build container (build/Dockerfile): with a CI matrix, one job per target, and the
    # out/<target> directories collected as artifacts before the steps below.
    for r in "${roles[@]}"; do selsudo generate --target "$t" -o "$out" "$r"; done
    selsudo lint --check "$out/$t/check" --absent roles/absent.txt "${roles[@]}" >/dev/null
done
selsudo lint --absent roles/absent.txt --resolve-groups --roles-list "$out/roles.list" "${roles[@]}"
rm -rf "$dest.new" && mkdir -p "$dest.new" && cp -r "$out/el9" "$out/el10" "$out/roles.list" "$dest.new/"
rm -rf "$dest" && mv "$dest.new" "$dest"
git add -A "$dest" && git commit -q -m "selsudo: publish role files" && git push -q
```

- `--resolve-groups` warns about a group the CI host's name service does not know (missing from LDAP);
  it only means something on a host that sees the servers' directory, for example through SSSD.
- Builds with `--force` are a decision for this job, not for the role file: pass it to `generate` only
  where you have agreed to (section 2).

Or declare them yourself, as `selsudo::site` does:

```puppet
$files = "profile/selsudo/el${facts['os']['release']['major']}"
class { 'selsudo::login': files => $files }       # once per server
selsudo::roles { 'myapp': files => $files }       # once per role file (its `name`)
```

**Reload systemd for roles with services.** The module relabels a service's unit file but does not run
`systemctl daemon-reload`. systemd keeps the old label until it is reloaded, and until then the role is
denied `systemctl start` and `stop` although the label on disk is right and `check` finds nothing. Add this
for each role file that lists services:

```puppet
exec { 'selsudo-myapp-daemon-reload':
  command     => '/usr/bin/systemctl daemon-reload',
  refreshonly => true,
  subscribe   => Selsudo::Roles['myapp'],
}
```

The `exec` runs whenever something in that role file's resources changes. Adding it to a server that already has
selsudo won't trigger it, so run `systemctl daemon-reload` there once by hand. `daemon-reload` restarts no
service, but makes systemd read every unit file change waiting on the server. What systemd does with the
old label after `ensure => absent` has not been tested.

| What | Resource |
|---|---|
| `selsudo_login.pp`, `selsudo_<name>.pp` (SELinux users included) | `selinux::module` (`puppet-selinux`), reinstalled when the file changes |
| `selsudo_login_guard.cil`, `selsudo_role_guard.cil`, `selsudo_deny_guard.cil` | `file` in `/usr/share/selinux/selsudo/`, installed from there with `selmodule` (from `selinux_core`, bundled with Puppet and OpenVox), after the login module, before any mapping |
| `/etc/sudo.conf` label (`selsudo_sudo_conf_t`) | `selinux::exec_restorecon`, checked on every run |
| File labels | `selinux::exec_restorecon` on the paths in `relabel`, when a path's label differs from its rule (install and removal), before any mapping |
| `contexts/users/<role>_u` | `file` |
| `%group` mappings | `selinux::login` |
| sudoers rules | One `file` per group in `/etc/selsudo/sudoers.d/`, built from the check file and checked with `visudo -cf`, each after its own mapping (`manage_sudoers => false` to do it yourself) |
| `/etc/sudoers.d/selsudo` | `file`: `#includedir /etc/selsudo/sudoers.d`, a directory Puppet purges |
| `check/selsudo_<name>.json` | `file` in `/etc/selsudo/` |

`ensure => absent` on both removes everything in the reverse order: sudoers first, so a `ROLE=` rule
never outlives its group mapping, which would give unrestricted root through `sudo -r unconfined_r`.
Set the role files absent before, or in the same run as, `selsudo::login`; the catalog fails if a role
file is present while the login class is absent.

**Removing and renaming.** Remove a role file with `ensure => absent`, not by deleting its declaration.
If the declaration is deleted anyway, the purged `/etc/selsudo/sudoers.d` takes its sudoers rules in the
next run, so a purge of `selinux_login` cannot leave `ROLE=` rules without their mappings; its module,
contexts files and labels stay until removed by hand. To remove a role from a role file or rename its
group, also declare the old mapping absent for one run (`selinux::login { 'old': ensure => absent,
selinux_login_name => '%old-group', selinux_user => '<role>_u' }`): the role module cannot be installed
while a mapping points at a SELinux user it no longer declares, and a renamed group's old mapping would
otherwise stay (`check` warns about it). The sudoers rules need no step of their own: each group has its own
file, and one nobody declares any more is purged before any mapping is removed. Groups and paths must be
unique across the role files of a server. Never delete `selsudo::login` from the code while selsudo is
installed: set everything absent first.

Verified with OpenVox 8 and `puppet-selinux` 6.1 on Rocky 9 and 10, both masterless and with an agent
against an OpenVox server (`tests/live/puppet.sh`): order, a second run that changes nothing, removal,
a deleted declaration (its sudoers rules purged), and `resources { 'selinux_login': purge => true }`,
which keeps selsudo's mappings because they are declared. The test does not run `systemctl` as a role.

Without Puppet, deploy in the same order by hand: modules, labels, contexts files, group mappings, and the
sudoers rules last; remove in the reverse order, sudoers first. The commands are in chapter 10 of the
[administrator manual](docs/manual/admin-manual.html#manual).

### Editing role files in a browser (`selsudo web`)

`selsudo web` lets you edit role files in a browser. It is optional: nothing else in selsudo needs it, and
role files edited directly in git take the same path. Run it on your administration host, next to the clone of
the role file repository, not on the servers the roles are for.

It writes to git, so changes follow the same path as hand edits: review, merge, CI (`selsudo lint`,
`selsudo generate`) and then Puppet. Point it at a clone of your role file repository. Nothing else should
use that clone, and it needs permission to push to `origin`:

```bash
git clone git@gitlab.example:infra/control.git /var/lib/selsudo-web/control
selsudo web --git /var/lib/selsudo-web/control --roles site-modules/profile/selsudo-roles \
    --branch selsudo-web --base main --password-file web.password --cert web.crt --key web.key
```

- Each save fetches, starts again from the branch on the remote (from `--base` the first time), writes the
  file, runs `selsudo lint` over every role file and only if that passes commits and pushes to `--branch`.
  It pushes nowhere else. Protect `--base` so that every merge needs approval. That review is the only thing
  stopping a proposed role, even a full-root one, from reaching your servers.
- *Check (selsudo lint)* runs the same checks and commits nothing. `--force` and the full build are for CI
  to decide; the web interface never builds.
- It never deletes a role file (do that in git, with the `--absent` list first). A new file is committed
  only when it is saved.
- `--login off` asks nobody to sign in, and the page says so: everyone who reaches the port can propose
  role files. It listens on `127.0.0.1` unless `--bind` says otherwise, and without sign-in answers only
  to an address or a `--host` name (against DNS rebinding). `--login basic` signs in the account `--user`
  (default `admin`) with its password from `--password-file` (`<user> <password>` lines). The port is
  8443 unless `--port` says otherwise.
- Keep it on `127.0.0.1`. For use over the network, put a proxy with your own sign-in in front of it, and let the
  proxy limit connections and sign-in attempts: `selsudo web` does not. Give the proxy's host name with `--host` if
  you use `--login off` behind it.
- It has one shared account, and every commit is made by `--author`. Git does not show who used the page, only the
  proxy's log can. Where you must be able to trace each change to a person, edit the role files in git instead.
- `--check CMD --targets a,b` adds a button that runs `CMD <target>` and shows the selsudo check report.
- Directory mode (`--roles DIR --publish CMD`) is what the demo uses: the files are written in place and
  `CMD` builds and publishes them.

## 5. Check

`src/selsudo/check.py` uses only the Python standard library. Copy it to a server and run it as root
(`selsudo check` runs the same code where selsudo is installed). Without arguments it reads every check file
in `/etc/selsudo/`:

```bash
python3 check.py /etc/selsudo/*.json
```

It changes nothing. It reports (exit code 1 on any ERROR):

- SELinux not enforcing, now (`permissive`, `disabled`) or after the next boot (`SELINUX=` in
  `/etc/selinux/config`, `selinux=0` or `enforcing=0` in a boot entry or `GRUB_CMDLINE_LINUX`), and a
  selsudo domain made permissive (`semanage permissive`), as ERRORs: sudo runs every role's commands as
  root and SELinux is what confines them, so every role (or that one) is unrestricted root while the policy
  looks intact. Keep
  enforcing with Puppet too, for example `class { 'selinux': mode => 'enforcing' }` from `puppet-selinux`;
- no check file, or one that is not usable, as an ERROR;
- the login module without either guard, a module that is missing, a full-root role without
  `selsudo_deny_guard`, and `/etc/sudo.conf` not labeled `selsudo_sudo_conf_t` (a WARN);
- a role's SELinux user missing or holding other roles, a group not mapped, a contexts file missing;
- any SELinux user holding a selsudo role and an admin role (`unconfined_r`, `sysadm_r`, ...);
- sudoers rules with `ROLE=` for anything that is not a mapped selsudo group, as an ERROR: that is
  unrestricted root (it follows `@include` and `@includedir` like sudo);
- a role group without its `Defaults:%group role=..., type=...` line, as an ERROR (members' sudo rules
  without `ROLE=` are denied), and another `Defaults` line for the group with a different role, as a WARN;
- a mapping to a selsudo SELinux user that no role file asks for (a renamed group, a removed role);
- members of a role group mapped individually to something else, or members of several role groups;
- a path whose file context rule on the server differs from the build's (another module decides it),
  or whose label on disk differs (restorecon missing);
- every exception a module was built with `--force` for, as a WARN, on every run.

It does not report:

- a policy module or guard whose content was changed: it looks for the modules by name only;
- a group's sudo rule that is missing, or has another command list than the role file;
- wrong labels on files further down in a managed directory: it looks at the path itself only;
- sudo rules in LDAP: it reads the sudoers files only.

## 6. What selsudo does not protect against

| Gap | Result | What to do |
|---|---|---|
| SELinux not enforcing, now or after the next boot, or a selsudo domain made permissive | SELinux no longer limits the roles (or that one). A rule with `ALL` is then unrestricted root; with a `commands` list, the list is the only limit left | Keep enforcing with Puppet, and watch `check`: it reports each as an ERROR (section 5) |
| `types` in a role file | The role gets every file of the type on the server, also files that get the type later | Name the narrowest type, and use `files` where you can |
| A second, unconfined account for the same person, then `su` to the role account | Unrestricted root (`su` has no pam_selinux) | One account per person on these servers |
| A `ROLE=` rule in sudoers for a group without mapping | Unrestricted root via `sudo -r unconfined_r` | Deploy in the order of section 4; `check` reports it. With the Puppet module: rules only in `/etc/selsudo/sudoers.d` (purged), and with `manage_sudoers => false` your own rules ordered around `Selinux::Login` both ways |
| `selsudo::login` removed while a role module stays installed | The guard goes, the login module cannot: root in the login domain, then `sudo -u` anyone | Roles absent first (the catalog refuses the opposite in one manifest); `check` reports it |
| A session that a member opened before the group was mapped, or before they were added to the group | Not confined, and it does not become so later. With the role's sudo rule it can give unrestricted root (`sudo -r unconfined_r`) until it ends | End the members' sessions, `tmux` and `screen` included, before the role is deployed and when you add someone: `loginctl terminate-user <account>`. `check` does not see old sessions |
| Files of type `usr_t` that only root may read | Every role that can run a program that reads files can read them, whatever its role file says: the base policy lets all domains read `usr_t`, and the role guard covers only `etc_t`. This includes applications' files below `/opt` and `/usr`, and Puppet's cached catalog (`/opt/puppetlabs/puppet/cache/client_data/catalog/`), which can hold passwords in clear text | Keep passwords out of the catalog (`Deferred` functions) and out of `/opt`, or give those files a type of their own |
| A person in two role groups | Only the first role works | One role group per person; `check` warns |
| A person in a role group and in another group with an SELinux mapping (`semanage login`) | Only one mapping counts at login. If it is the other one, the role's sudo rule may give unrestricted root | Keep the groups apart; `check` warns about the members it can see (with SSSD the member list may be incomplete) |
| With the Puppet module: a role moved between two groups whose names differ only in characters such as `.` and `-` (`app.admins`, `app-admins`) | Both get the same sudoers file name, so the old group's rule can outlive its mapping during the run, or longer if the run fails: unrestricted root for its members | Set the role file absent, let Puppet run, then add it with the new group |
| An explicit per-user mapping | Overrides the group | `check` warns |
| A setuid program created by a role with `manage` | Root for whoever runs it | Mount `nosuid`, or no `manage` where it matters |
| Third-party SELinux modules with broad rules | The role may get more than its file says | Not detected |
| `selsudo::login` and the role files deleted from the code together, with a `selinux_login` purge elsewhere | Nothing purges `/etc/selsudo/sudoers.d` any more while the purge removes the mappings: `ROLE=` rules without mappings | Set everything absent first; `check` reports it as an ERROR |
| A `selinux_login` purge declared before `selsudo::login`, with a role file deleted from the code | For the rest of that run, its mapping may go before its sudoers rule | Set role files absent instead of deleting them |
| A unit file relabeled without `systemctl daemon-reload` (the Puppet module does not run it) | The role is denied `systemctl start/stop` until the next reload; `check` does not report it | Reload as in section 4 |
| A role with `services` runs `systemctl enable` or `disable` on any unit | systemd checks SELinux for start and stop, but not for enabling or disabling unit files (only polkit, which root passes; systemd 252 and 257). The role can switch any installed service on or off at boot, `sshd` included. Not tested: enabling a unit file the role wrote itself, which would be root outside the role. `check` does not see it | A `commands` list lets sudo run `systemctl enable` only for the role's own units. It holds only while the list has no program that starts a shell (`vi`, `vim`, `less`, `bash`, ...): from that shell the role's domain runs `systemctl` itself. `examples/web.yaml` has `vim`, so it does not have this protection. Otherwise give `services` only to people who would be trusted with that, and manage the enabled state of important services in Puppet (`service { 'sshd': enable => true }`) |
| A role with `connect: [postgresql]` whose members may `sudo -u postgres` | They are the database's superuser. `COPY ... TO PROGRAM` and similar run commands in the database server's domain (`postgresql_t`), not in the role | The same as without selsudo. Give members a database account of their own with the rights they need, rather than `sudo -u postgres` |
| A role with `logs: [journal]` | It reads the whole journal, every service's, and every `var_log_t` file (`/var/log/secure` shows who logged in and ran sudo). Also the `init_var_lib_t` files in `/var/lib/systemd` (the message catalog, timer stamps; on Rocky 9 the random seed, which only feeds the random number generator early at the next boot). Read only | The same as `sudo journalctl` without selsudo. Give it to roles that would read the logs anyway |
| Sudo rules of role members that selsudo did not write | They run in the role (section 2, Other sudo rules). A `NOPASSWD` rule of a full-root group is a way into full root without a password | Your choice; review them when you map a group |
| A role that may change a service's configuration or code, and restart or reload that service | The role can act through the service, with the service's user and SELinux domain instead of its own. The role's limits, the role guard included, do not apply there. If the service runs as root without a confined domain (`unconfined_service_t`), that is full root. `examples/web.yaml` is a role of this kind | Inherent in administering an application. Run the service as an ordinary user in a confined domain (`ps -eZ` shows it), and leave out `files` with `manage` or the service where the job does not need both |
| A full-root role (`full_root`) | Root apart from its deny paths, and it can still reach them other ways: start a command outside the role (`systemd-run`, a cron job, a service it writes), read the raw disk, load a kernel module. Each of these leaves a trace (audit log, unit, job). It can also change what a denied path shows, by mounting over it or replacing the directory above it, and undo the limit itself for the next login or boot, by changing SELinux's own files (`/etc/selinux`, the module store); these come from reading the policy and have not been tried. Plain sudo would give the paths away at once | Use `files` roles where you can. Give full root with exceptions only to people you would trust with full root: it prevents mistakes and casual reading, not a determined member. Keep the deny list to what matters most |
| A role file built with `generate --force` | The role gets what the refusal was about, often root outside the role (`/etc/shadow`: password hashes; `/etc(/.*)?`: every root-only file in `/etc`). The flag applies to every warning of the run, and nothing in the role file shows it | Read the WARNING lines at every build; `check` reports each forced exception on the server. Do not make `--force` the default in a publishing script |
| A member removed from a role group in LDAP (SSSD) | Keeps the role login, and may keep the sudo role, until SSSD's cache expires (`entry_cache_timeout`, default 90 min). Never unrestricted root | `sss_cache -E` on the servers after removing someone, or a lower `entry_cache_timeout` |
| `policy` in a role file | The role gets whatever the named platform interfaces allow. selsudo checks only that they exist, and refuses risky kinds by name, which catches obvious mistakes but is no boundary (section 2) | Read them in the review; `generate` warns about every role with `policy` at each build. The guards are constraints and still hold |
| Sudo rules of service and automation accounts (backup, monitoring, CI agents, configuration management) | Not limited. selsudo maps people who log in; an agent that runs as a service never does | Outside selsudo: the service's own SELinux domain, or a capability in its systemd unit instead of sudo. Watch vendor rules for `*` in a path others can write to, such as `/tmp`: that is root |

Groups from LDAP through SSSD work like local groups (secondary and primary group, verified on Rocky 9 and
10, `tests/live/sssd.sh`). With LDAP unreachable SSSD answers from its cache and members stay confined;
with SSSD stopped the accounts cannot log in.

## 7. Development

Docker runs locally by default; with `SELSUDO_HOST` in `tools/local.env` (see `tools/local.env.example`)
every docker command goes to that host over SSH instead, so a workstation without Docker works too. With
`SELSUDO_DOCKER="sudo docker"` the tools run docker through sudo, for an account outside the docker group. Set up
the build images and test VMs once, as described in [testvm/README.md](testvm/README.md) (the VMs need
`/dev/kvm`):

```bash
tools/lab.sh build && tools/lab.sh up && tools/lab.sh fetch el9 && tools/lab.sh fetch el10
```

```bash
tools/remote.sh el9 "pytest -q"                                  # unit and policy tests
tools/live-test.sh el9 examples/myapp.yaml tests/live/myapp.sh   # live test in a clean VM
tools/live-test.sh el9 examples/myapp.yaml tests/live/sssd.sh    # the same with groups from LDAP (SSSD)
tools/live-test.sh el9 examples/myapp.yaml tests/live/puppet.sh  # deployed by Puppet (OpenVox), masterless
PUPPETSERVER=1 tools/live-test.sh el9 examples/myapp.yaml tests/live/puppet.sh   # agent against an OpenVox server
```

A test marked `# needs: ldap` also gets a throwaway OpenLDAP container on the VMs' network
(`tests/live/ldap-server.sh`), with a new password per run.

The demo (an admin server with LDAP and OpenVox, two target VMs and `selsudo web`) is started with
`demo/compose.sh build` and `demo/compose.sh up`; its settings are in `demo/.env` (see `demo/.env.example`
and [demo/README.md](demo/README.md)).

CI (`.github/workflows/test.yml`) runs ruff and shellcheck, the unit and policy tests in Rocky 9 and 10
containers, and builds every image (`tools/lab.sh build`, `demo/compose.sh build`). The live test needs a
VM and is run by hand before a release. A tag must equal `v` + the
version in `src/selsudo/__init__.py` (`tools/check-tag.sh`).

### Adding another operating system

Rocky Linux 9 and 10 are the only systems we test, so treat anything else as untried until you've run the tests
on it. What selsudo needs from a system is SELinux in enforcing mode with a policy based on the reference
policy, the policy development files, sudo built with SELinux support, pam_selinux and systemd.

**RHEL and its rebuilds** (AlmaLinux, Oracle Linux and so on), version 9 or 10, should be the easy case, since
their policy is close to Rocky's:

1. Change the `FROM` line in `build/Dockerfile` to the new distribution's image and build it. The `dnf` lines
   may need adjusting too; the repository that holds the development packages isn't called `crb` everywhere.
2. Run the unit and policy tests in that container. The policy tests compile the modules and link them against
   the distribution's own policy.
3. Run the live tests in a VM of that distribution. `testvm/bin/fetch-image` downloads Rocky images, so point it
   at the new distribution's cloud image.

The target name is `el` plus the major version, so AlmaLinux 9 and Rocky 9 are both `el9`. If you use both, give
them separate output directories (`generate -o`) and separate directories in Puppet.

**Fedora, or a new major version,** takes a bit more work:

- `detect_target` in `src/selsudo/cli.py` names every target `el<major>`. Give other distributions a name of
  their own.
- Add the new version to the places that list 9 and 10: `tools/lab.sh`, the scripts in `testvm/bin`, the CI
  matrix in `.github/workflows/test.yml` and `metadata.json` in the Puppet module.
- Go through the assumptions about the policy. `policy.py` has the lists of generic and sensitive types and the
  domains a login can start from (`LOGIN_SOURCES`; Rocky 10 added `sshd_session_t`). `model.py` has the
  sensitive paths. The guards rely on the base policy's `sudodomain` and `base_ro_file_type` attributes.

**Debian, Ubuntu and others** would be a real porting job. The code expects the `targeted` policy under
`/etc/selinux/targeted` (in `policy.py`, `check.py` and the Puppet module), and the build container and tests
use `dnf`.

A policy that compiles isn't proof that a role is confined. Don't trust a new system until the live tests pass
on it, including the ones that check what a role is denied. If you get one working, we'd be happy to take a pull
request.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) to report a bug or send a change, and [SECURITY.md](SECURITY.md) to report
a vulnerability privately. [CHANGELOG.md](CHANGELOG.md) lists what changed in each release.

## License

MIT, see [LICENSE](LICENSE).
