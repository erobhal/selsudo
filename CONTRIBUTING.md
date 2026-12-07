# Contributing

Bug reports, fixes and support for more operating systems are all welcome. For a security problem, don't open an
issue; see [SECURITY.md](SECURITY.md).

## Before you start on something big

Open an issue first. Some things are left out on purpose, and [docs/DESIGN.md](docs/DESIGN.md) says why. Two
choices shape most of the others:

- The aim is to be clearly better than plain sudo and still easy to run. A long list of defenses against every
  way around a rule isn't worth the complexity.
- Servers get SELinux policy and plain files, deployed with Puppet resources. selsudo runs no scripts or daemons
  of its own there.

## Running the tests

You need Docker. The policy tests run in a Rocky build container:

```bash
tools/lab.sh build
tools/remote.sh el9 "pytest -q"
tools/remote.sh el10 "pytest -q"
```

CI also runs `ruff check src tests` (ruff 0.17.4) and `shellcheck` on the shell scripts.

If your change affects policy, deployment or what `check` reports, run the live tests too. They need `/dev/kvm`
and are not run by CI; [testvm/README.md](testvm/README.md) describes the setup.

```bash
tools/live-test.sh el9 examples/myapp.yaml tests/live/myapp.sh
```

A policy that compiles isn't proof that a role is confined, so say in the pull request which live tests you ran,
or that you couldn't run them.

## Pull requests

- Keep one pull request to one change.
- Add a test that fails without your fix.
- Update the README, the manual (`docs/manual/admin-manual.html`) or the design document when behavior changes,
  and add a line to [CHANGELOG.md](CHANGELOG.md).
- To add an operating system, start from
  [Adding another operating system](README.md#adding-another-operating-system) in the README.

Contributions are accepted under the [MIT license](LICENSE).
