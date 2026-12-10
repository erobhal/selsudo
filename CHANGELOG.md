# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Added

- `selsudo customizations`: turns a reference server's local SELinux changes (`semanage export`) and the
  labels that differ from the rules (`restorecon -Rnv`) into a Puppet class for `puppet-selinux`, to apply the
  same changes to every server set up the same way.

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
