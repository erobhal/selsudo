# Demo environment

A demo of selsudo in Docker Compose: one admin server and two target servers. Ports are published on
`DEMO_BIND` (default 127.0.0.1; SELSUDO_HOST's host when that is set). Use throwaway data only, and don't copy
this setup into production (see "Demo shortcuts").

| Server | What it is | Reach it with |
|---|---|---|
| admin (`puppet.selsudo.test`) | Container: OpenLDAP (LDAPS), OpenVox server, selsudo build | `ssh -p 2230 demoadmin@SERVER` |
| `demo-el9.selsudo.test` | Rocky 9 VM (KVM), SELinux enforcing | `ssh -p 2231 USER@SERVER` |
| `demo-el10.selsudo.test` | Rocky 10 VM (KVM), SELinux enforcing | `ssh -p 2232 USER@SERVER` |
| web interface | on the admin server | `https://SERVER:2280` |

`SERVER` is the Docker host's address (`DEMO_BIND`). The targets are VMs inside the container
`selsudo-web-vms-1` because SELinux needs its own kernel; nothing on the host is changed, but it needs
`/dev/kvm`, which gets passed through to that container.

## Accounts

| Account | Where it lives | Group | On the targets |
|---|---|---|---|
| `dave` | LDAP | `myapp-admins` | confined; `sudo` gives `appadmin_r` |
| `erin` | LDAP | `myapp-logreaders` | confined; `sudo` gives `applog_r` |
| `frank` | LDAP | none | ordinary user, no `sudo` |
| `demoadmin` | local on each server | | unconfined administrator; full sudo |

Passwords are generated on first start and kept in the state volume (`selsudo-web_state`):

```
ssh -p 2230 demoadmin@SERVER demo passwords
```

`demoadmin` also accepts the public key next to `SELSUDO_KEY` (given to the container at `up`).

## Showing it

Log in to a target as `dave` and try:

| Command | Result |
|---|---|
| `id -Z` | `appadmin_u:selsudo_login_r:selsudo_login_t` |
| `sudo id -Z` | `appadmin_u:appadmin_r:appadmin_t` |
| `sudo vi /etc/myapp/app.conf` | works |
| `sudo systemctl stop myapp.service`, then `start` | works |
| `sudo tail /var/log/myapp/app.log` | works |
| `sudo cat /etc/shadow` | denied, although root |
| `sudo -r unconfined_r -t unconfined_t id` | denied |

`erin` can only read the log. To move `frank` into a role and back (on the admin server):

```
demo member add frank myapp-logreaders
demo member remove frank myapp-logreaders
```

The change takes effect the next time that account logs in.

## On the admin server

| Command | Does |
|---|---|
| `demo users` | LDAP accounts and group members |
| `demo group add GROUP` | new, empty group in LDAP |
| `demo run [el9\|el10]` | Puppet run now (otherwise every 5 minutes) |
| `demo check [el9\|el10]` | `selsudo check` on the target, read-only |
| `demo ssh el9\|el10` | shell on a target as `demoadmin` |
| `demo passwords` | the generated demo passwords |
| `demo-test` | logs in as the LDAP accounts on both targets, checks what each can and cannot do, and prints `RESULT: N passed, M failed` |
| `selsudo-publish` | after editing `/demo/roles/*.yaml`: build for el9 and el10 and publish to Puppet |

Every published role file is declared on the targets: `selsudo-publish` writes `roles.list`, and `site.pp`
declares `selsudo::site`, which declares one `selsudo::roles` per line. You still have to create a new role
file's groups in LDAP (`demo group add GROUP`). Until you do, the Puppet run reports an error and nobody gets
the role. `selsudo-publish` warns about a group it does not find in LDAP; it asks the demo's LDAP server
directly, as the admin server is not an SSSD client (elsewhere use `selsudo lint --resolve-groups`, main
README section 3). It publishes all or nothing, like the CI sketch in main README section 4. A group, role
name or path may be in one role file only; `selsudo-publish` refuses otherwise (it runs `selsudo lint`,
main README section 3). A changed guard module is not reinstalled automatically (docs/DESIGN.md section
8.2).

To remove a role file, add its `name` to `/demo/roles/absent.txt` and publish. When every target has run,
delete the role file and its line in `absent.txt`, and publish again. Deleting the file straight away leaves
its module and labels on the targets.

`selsudo-publish --test` builds and checks without publishing.

`selsudo-publish --force` passes `--force` on to `selsudo generate`: refusals for safety reasons become
warnings. The admin server also publishes on every start; with the file `/demo/publish.force` (on the state
volume, `sudo touch /demo/publish.force`) it does so with `--force`. If a role file fails to build, the admin
server still starts. It keeps the last published output, and you'll find the errors in
`demo/compose.sh logs admin`.

## Web interface (optional, on by default)

`https://SERVER:2280` (`DEMO_PORT_WEB`) with the account `demoadmin` and its password. The certificate is
self-signed (`/demo/tls/web.crt`), so the browser warns the first time. You don't need the page; it edits the
same files in `/demo/roles` and runs the same `selsudo-publish` as you would over SSH.

| In the page | Same as over SSH |
|---|---|
| New, Save | editing `/demo/roles/<name>.yaml` |
| New full root | the same, starting from a `full_root` role that denies `/etc/shadow` |
| Save and test build | `selsudo-publish --test` |
| Save and publish | `selsudo-publish` |
| Check servers | `demo check` |

"Check servers" reads only and saves nothing. It shows what's on each target right now. Anything you've just
published arrives with the target's next Puppet run.

The "Force" box passes `--force` for that one test build or publish; it covers every role file in the build.
While a role file needs it, builds without the box fail, for all files, and so does the publish at the
server's start (the output published last stays).

For everything else, including removing a role file, use SSH. Note that a file you saved but didn't publish gets
published the next time the admin server starts.

Anyone who can sign in controls what the roles may do on every target, and changes are published without review.
Only use it for demos and trials. The page is `selsudo web` in directory mode; in production run it
in git mode, where it commits to a branch for review instead of publishing (main README section 4).

Both settings go in `demo/.env` (see `demo/.env.example`) and apply when the containers are created:
`SELSUDO_WEB=off` turns the page off. `SELSUDO_WEB_LOGIN=off` leaves the sign-in out: everyone who reaches
the port can then publish roles, and with them be root on the targets. Only do this on a network where you're
fine with that. The page is then served only when addressed by IP address, `localhost` or
`puppet.selsudo.test`.

## Managing it (repository root)

Docker runs locally, or on `SELSUDO_HOST` from a workstation (`tools/lib.sh`). Once: the setup in
`testvm/README.md` (`tools/lab.sh build`, `up`, `fetch el9`, `fetch el10`); the demo VMs are built on the
test VM image and its Rocky base images. Then:

```
demo/compose.sh build     # the admin and VM images, from the repository's current files
demo/compose.sh up
demo/compose.sh status
demo/compose.sh logs admin
demo/compose.sh down      # removes the containers, keeps the volumes
```

Compose project `selsudo-web`, network 10.213.11.0/24 (admin `.2`, VM container `.3`), ports 2230 (admin
SSH), 2231 and 2232 (targets) and 2280 (web), published on `DEMO_BIND`. The VM container is limited to
7 GB and runs two VMs of 2.5 GB each. Every one of these is a setting in `demo/.env` (copy
`demo/.env.example`); change the network if it clashes with one of yours. On a host whose `docker build`
has no network of its own, set `DEMO_BUILD_NETWORK=host`. Both containers use `restart: unless-stopped`, so
the demo comes back after a reboot; `docker stop` powers the VMs down cleanly.

| Volume | Contents |
|---|---|
| `selsudo-web_state` | passwords, LDAP CA, SSH keys, role files |
| `selsudo-web_ldap` | LDAP database |
| `selsudo-web_puppet` | Puppet CA and code |
| `selsudo-web_vms` | the VM disks |
| `selsudo-web_keys` | public keys for the VMs |
| `selsudo-vm-images` | the Rocky base images (shared with the test VMs, `SELSUDO_VM_IMAGES`) |

### Starting a target over

Remove both VMs and their certificates, then bring them up again (takes about five minutes). The `docker`
commands run on the Docker host; unlike `demo/compose.sh` they do not go through `SELSUDO_HOST`:

```
docker rm -f selsudo-web-vms-1
docker volume rm selsudo-web_vms
docker exec selsudo-web-admin-1 /opt/puppetlabs/bin/puppetserver ca clean --certname demo-el9.selsudo.test,demo-el10.selsudo.test
docker exec selsudo-web-admin-1 rm -f /home/demoadmin/.ssh/known_hosts /tmp/demo-test-known
demo/compose.sh up
```

To remove the whole demo: `demo/compose.sh down`, then delete the `selsudo-web_*` volumes.

## Demo shortcuts

- Puppet signs every certificate request (`autosign`); port 8140 is only on the demo network.
- SSH with passwords is open on `DEMO_BIND`, and `demoadmin` has `sudo` without a password. Keep the
  ports off untrusted networks.
- Whoever runs Docker on the host can read the volumes, including the passwords.
- SSSD's cache lives 60 seconds, so that group changes show quickly.
- `site.pp` runs `systemctl daemon-reload` after selsudo changes something. This works around a gap in
  selsudo (main README section 4): the Puppet module relabels a unit file, but systemd keeps the old label
  until reloaded and denies the role's `systemctl start/stop`.
