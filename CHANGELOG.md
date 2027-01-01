# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed

- The Puppet module's metadata lists only Rocky Linux 9 and 10, the systems selsudo is tested on. Red Hat Enterprise
  Linux was listed without having been tested. The module itself is unchanged.

## [0.12.0] - 2026-12-31

### Security

- `generate`, `lint` and `selsudo web` refuse role files with characters that can hide text from a reviewer: control
  characters, line breaks other than LF and CRLF, and invisible or reordering characters.
- More paths and types that lead to root outside the role are refused without `--force`, among them
  `/etc/authselect`, `/etc/cloud` and the type of the package sources (`system_conf_t`). A role file that uses one
  of them no longer builds as it is.
- A path under `deny` is denied whether it is a file or a directory. A directory written without `(/.*)?` was
  not denied before, although `generate` said so. Rebuild and publish full-root roles to get this.
- Device types are refused under `deny_types`. They were accepted but never denied.
- `role_guard` and `deny_guard` are reserved names for role files, like `login_guard`.
- `check` reports a permissive `selsudo_login_sudo_t` (ERROR), and members of a role group who are also in another
  group with an SELinux mapping (WARN).
- The Puppet module makes the check files in `/etc/selsudo` readable by root only (0640). Run `check` as root.

### Changed

- Documentation: the example for `selsudo web` listens on `127.0.0.1` with a sign-in, and says what a proxy in front of
  it must do and that git does not show who used the page.
- Documentation: the known gaps are described more plainly in README section 6, `docs/DESIGN.md` section 7, the
  manual (chapter 16), the implementation guide, `examples/web.yaml` and the help page of `selsudo web`. New or
  clearer: sessions opened before a member was mapped, root-only files of type `usr_t`, roles that can both
  configure and restart a service, `systemctl enable` from a shell, and how weak a limit full root with
  exceptions is. No change in what selsudo generates.

## [0.11.0] - 2026-12-17

### Added

- `policy:` in a role file: names of the platform's own policy interfaces, each called with the role's
  domain. The way out for what `files`, `services`, `connect`, `logs` and `types` do not cover, without a new
  selsudo release. `audit2allow -R` suggests the names from the role's denials (README section 2, "When a
  role is denied something"). `generate` checks that each exists in the target and refuses by name, unless
  `--force`, interfaces that take the role out of its domain, reach SELinux itself, change generic system
  files, reach everything of a kind (`files_read_all_files`) or reach secrets: a check against obvious
  mistakes, not a boundary. It warns about every role with `policy` at each build, and the check file lists
  them. The guards are constraints and hold whatever the interfaces allow.

### Changed

- README: selsudo is for people who log in. Service and automation accounts that call sudo themselves
  (backup, monitoring and CI agents, configuration management) are outside it.

## [0.10.0] - 2026-12-17

### Added

- `logs:` in a role file: logs the role may read. The first is `journal`: `/usr/bin/journalctl` in the
  command list, run in the role's domain with read access to the journal through the platform's interfaces.
  Read only, and every `var_log_t` file, as the journal shares that type. `-f` and systemd's message catalog
  work too (the catalog's type, `init_var_lib_t`, also holds the timer stamps, and on Rocky 9 the random
  seed). A mapped member had no journal at all before: the login domain may not read it, also in the group
  `systemd-journal` (found in the lab on 2026-12-17). Live tested on Rocky 9 and 10 (pager, `-f`, `-x`;
  `--vacuum-*` denied).

## [0.9.0] - 2026-12-15

### Changed

- Each role group gets a `Defaults:%group role=<role>_r, type=<role>_t` line next to its rule. Every sudo rule
  of its members now runs in the role, also rules selsudo did not write (your own files, LDAP, other groups).
  Before, such rules ran in the login domain, which the login guard keeps sudo out of, so members silently
  lost them, `sudo -u postgres` included. The Puppet module writes the line from the check file; with
  `manage_sudoers => false`, add it yourself. README section 2, "Other sudo rules of role members", lists
  what changes for such rules.

### Added

- `connect:` in a role file: services the role may use as a client. The first is `postgresql` (its Unix
  socket and search in `postgresql_db_t` directories, through the platform's interfaces; never the database's files).
- `types:` in a role file: files of an existing SELinux type as they are, wherever they are (`/data/pgsql`),
  with `read`, `append` or `manage`. Optional `paths` give search on the directories above them; nothing is
  relabeled. Generic and system-wide types are refused, sensitive ones unless `--force`.
- The `systemctl` commands of a role's services are also listed with `--no-ask-password`. Without it
  `systemctl` prints `Permission denied` from its password agent, which the role is denied, although the
  action succeeds (found in the lab on 2026-12-15).
- `check` reports a role group without its `Defaults` line as an ERROR, and another `Defaults` line for the
  group with a different role as a WARN.

## [0.8.2] - 2026-12-14

### Fixed

- A pager started in a role, such as `less` from `systemctl status`, no longer leaves over a hundred AVC
  records. The role domains may now search `/dev/pts`, so that `ttyname()` finds the terminal without scanning
  `/dev`. They still cannot list it or open another terminal.

## [0.8.1] - 2026-12-14

### Added

- A plain-language introduction at the top of the README, and a draft implementation guide
  (`docs/implementation-guide.md`): central logging, then SELinux, then selsudo.
- `SELSUDO_DOCKER` sets the docker command of the scripts in `tools/` and `demo/`, for example `sudo docker`
  for an account outside the docker group. Only docker runs through sudo; the files the tools write back stay
  the caller's.

## [0.8.0] - 2026-12-07

The first public release. The entries below compare it with 0.7.0, which was used before the project was
published.

### Changed

- `generate --target` only confirms the build container's own target. It used to label output built with one
  release's policy as the other's.
- An empty list key (`deny:`, `deny_types:` or `commands:` with nothing after it) is an error. It used to be read
  as an empty list.
- The Puppet module moved from `examples/puppet/selsudo` to `puppet/selsudo`.
- Docker runs locally by default. Set `SELSUDO_HOST` to use another host.

### Added

- The test VMs are part of the repository (`testvm/`, `tools/lab.sh`).
- Settings for the demo's network, ports and sizes (`demo/.env`).

### Fixed

- A path first listed under a full-root role's `deny` could later be granted to another role without the
  sensitive-type refusal.
- `check` reported an unreadable label as a missing file, and gave a traceback for a broken check file.
- `selsudo web`: an all-hex host name passed as an IP address, git errors showed credentials from the remote URL,
  and the sign-in page named the account.
- `selsudo web`: a missing password file dropped the connection, and a page could show a file while another
  request was saving it.
