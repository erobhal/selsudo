# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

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
