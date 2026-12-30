# From sudo rules to confined roles: the short guide

> **Draft.** Written from the [full guide](implementation-guide.md), where each part was tested in a lab on Rocky
> Linux 9 and 10, and checked against selsudo v0.11.0. This shorter sequence has not yet been followed from start to
> finish.

## What this is about

Many sudo rules give more than they seem to. This one is meant to let web administrators edit nginx's
configuration:

```text
%webadmins ALL=(root) /usr/bin/vim /etc/nginx/*
```

But vim can start a shell. `:!sh` in vim gives a root shell with no limits, and the sudo log only shows that vim
was opened.

**selsudo** turns such a rule into a *role*. You describe the role in a short file: which group, which files, which
services. selsudo writes an SELinux policy and a sudo rule from it. The web administrators still run
`sudo vim /etc/nginx/nginx.conf`, but a shell started from vim is held to the same limits as the role.

**What it does not do.** selsudo makes sudo clearly safer, not perfect. A role that may both change a service's
configuration and restart the service can also do what that service can do. From a shell in vim, a role with services
can also turn any service on or off at boot, rsyslog included: let Puppet manage the important ones. Automation accounts are not covered.
The known gaps are listed in the [README, section 6](../README.md#6-what-selsudo-does-not-protect-against). It is
tested in a lab, not yet in production.

**Words used here**

| Word | Meaning |
|---|---|
| Label, type | Every file and process has an SELinux label. The type is the part that matters here, such as `httpd_config_t` |
| Domain | The type of a process. It decides what the process may touch, even as root |
| AVC record | The log line SELinux writes when it denies something |
| Permissive, enforcing | Permissive only logs what would be denied. Enforcing denies it |
| Boolean | A ready-made on/off switch in the SELinux policy |
| `webadmin_u`, `webadmin_r`, `webadmin_t` | The SELinux user, role and domain that selsudo makes for the role `webadmin`. `unconfined_u` is what people have without selsudo: no limits |

## What the guide assumes

Your environment probably differs somewhere. This is what the guide takes for granted, and what to do if it is not so.

| The guide assumes | If you do not have it |
|---|---|
| **Servers with Rocky Linux 9 or 10**, with SELinux in any mode, also off | RHEL and AlmaLinux 9 and 10 should work the same, but are not tested. Other systems need [work in selsudo](../README.md#adding-another-operating-system) |
| **Personal accounts**: people log in as themselves over SSH and use sudo | Needed. With a shared account, or logins straight to root, there is no group to give a role to |
| **One group per role**, local or from LDAP | Create the groups first. Someone may be in only one role group per server: with two, only the first one works |
| **Puppet or OpenVox 8**, with a control repository deployed with r10k and the modules `puppet-selinux` 6.x, `puppetlabs-stdlib` 9 or 10, and `puppet-systemd` | The roles can be [installed by hand or with another tool](../README.md#4-deploy-puppet), in the order that the README gives. This guide does not show how |
| **Your sudo rules are managed in Puppet** | Where the guide says to remove a rule in Puppet, remove it by hand on the server |
| **An administration host** with git, Docker and internet access. The policies are built there, in containers | Any Linux machine that you trust as much as your servers. The servers themselves need neither Docker nor internet access |
| **A git service** where a change is reviewed before it is merged | Any git server works. Then the review is a rule you agree on, not something the service enforces |
| **A way back**: a snapshot or backup of each server, and a console that does not depend on SSH | Get this first |
| **A central log server** | [Setting up a log server](log-server.md) shows how. The roles work without one, but then the traceability in [stage 1](#stage-1-make-every-root-action-traceable) is not met |

## The layout in the examples

```text
   you: control repository and role repository (git, with review)
         |                                      ^
         | r10k                                 | role files and built policies
         v                                      |
   +------------+                        +-------------+
   |  puppet01  |                        |   admin01   |
   |  Puppet    |                        |  git, Docker|
   |  server    |                        |  selsudo    |
   +------------+                        +-------------+
         |
         | policies, sudo rules, settings
         v
   +------------+     sudo and audit messages, TLS     +---------------------+
   |   web01    | -----------------------------------> |  log01              |
   |   nginx    |                                      |  a copy of the logs |
   +------------+                                      +---------------------+
         ^
         | SSH: alice (full root), bob (webadmins)
```

| Name | What it is | Needed? |
|---|---|---|
| `web01` | The server that gets a role. nginx on Rocky 9 | Yes. Start with one, preferably a test server |
| `admin01` | The administration host. The roles are built here, and reach the servers through Puppet | Yes, but it can be a machine you already have |
| `puppet01` | The Puppet server | Yes, for this guide |
| `log01` | The log server | Yes, for traceability. The roles work without it |
| `alice` | An administrator with full root, who is in no role group | Yes, at least one |
| `bob` | A member of the group `webadmins` | Yes, a real person or a test account |

`admin01` and `puppet01` can be the same machine, but keep the log server on its own: its value is that those with root on the
other servers do not have it there. Replace the names with your own. Git repositories are shown as
`git@git.example.com:infra/NAME.git`.

## Where to start

Do stage 1 first in every case. Then:

| Your servers today | Go on with |
|---|---|
| `getenforce` says `Disabled` | Stage 2 |
| `getenforce` says `Permissive` | Stage 2: item 1, then item 4 |
| `getenforce` says `Enforcing` | Stage 3 |

Each stage is useful on its own, so you can stop after any of them.

**Every change to the control repository takes the same path.** Make it in your clone, on the computer where you
normally work with Puppet. The guide keeps profiles in `modules/profile/`; if yours are elsewhere, such as
`site-modules/profile/`, change the paths. Commit, push to a branch, and try it on one server without changing
anything:

```bash
sudo /opt/puppetlabs/bin/puppet agent -t --noop --environment BRANCH
```

r10k replaces `-` in a branch name with `_`. If Puppet says that the environment was not found, r10k has not
deployed the branch yet, and the run used production instead: wait and try again. When the output is what you
expect, have the change reviewed and merged, wait for r10k, and run `sudo /opt/puppetlabs/bin/puppet agent -t`.
Below this is called **roll out**.

## Stage 1: Make every root action traceable

**The requirement:** everything done as root can be tied to a person, and the person who did it cannot change the record.

sudo's own log is not enough. It shows the command that sudo starts, not what that command starts in its turn: for the
vim rule above it says `vim`, whatever was run from the shell. It is also kept on the same server, where root can edit it.
Three parts together meet the requirement:

| Part | What it adds | Where |
|---|---|---|
| Audit rule | Every program that runs as root, with the person who logged in, also after sudo and from a shell in vim | 1.2 |
| Log server | A copy that root on `web01` cannot change | 1.1 |
| selsudo | What is outside the role is denied, and the attempt is recorded. A role that is not full root cannot edit the log files either | Stage 3 |

The first two work without selsudo, for every server and every sudo rule. Do them first.

### 1.1 Send the logs to a log server

If you do not have one, [Setting up a log server](log-server.md) shows both the server that receives and the servers that
send. It needs syslog, with sudo's messages, and the audit records.

If you have one, check that it gets both. On `web01`, as `alice`:

```bash
sudo auditctl -m "short guide test"
```

On `log01`, as root. Adjust the paths to how your log server sorts messages:

```bash
grep 'short guide test' /var/log/remote/web01/sudo.log
grep 'short guide test' /var/log/remote/web01/audit.log
```

Both must be found.

> **Without a log server** stages 2 and 3 still work, but the requirement is not met: whoever has full root can delete
> the record. The server also keeps only about 40 MB of audit records by default, and then deletes the oldest. Where the
> guide uses `log01`, look in `/var/log/secure` and `/var/log/audit/audit.log` on the server instead.

### 1.2 Record what runs after sudo

1. Create `modules/profile/files/audit/50-privileged-commands.rules`:

   ```text
   ## Every program started as root on behalf of a person who logged in.
   ## auid>=1000: people, not system services. auid!=unset: skip processes started at boot.
   -a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k privileged-cmd
   -a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k privileged-cmd
   ```

   `auid` is the person who logged in. It stays the same when sudo switches to root. Adjust 1000 if your people have
   UIDs in another range.

2. Create `modules/profile/manifests/audit.pp`, and `include profile::audit` in the profile that every server gets:

   ```puppet
   # @summary Audit rules: record every program that runs as root on behalf of a person.
   class profile::audit {
     file { '/etc/audit/rules.d/50-privileged-commands.rules':
       ensure  => file,
       owner   => 'root',
       group   => 'root',
       mode    => '0600',
       content => file('profile/audit/50-privileged-commands.rules'),
       notify  => Exec['load audit rules'],
     }

     # augenrules combines all files in /etc/audit/rules.d/ and loads them into the kernel.
     exec { 'load audit rules':
       command     => '/usr/sbin/augenrules --load',
       refreshonly => true,
     }
   }
   ```

3. Roll out, first on `web01`. Afterwards `sudo auditctl -l | grep privileged-cmd` lists both rules.

### 1.3 Prove it

Do what the old rule makes possible, and follow it on the log server. On `web01`, as `bob`, with a new login:

```bash
sudo vim /etc/nginx/nginx.conf        # in vim: :!id   and then :q!
```

On `log01`, as root:

```bash
grep 'bob' /var/log/remote/web01/sudo.log | grep COMMAND= | tail -n 1
grep 'key="privileged-cmd"' /var/log/remote/web01/audit.log | grep 'AUID="bob"' | tail -n 5
```

The first line says only `COMMAND=/usr/bin/vim /etc/nginx/nginx.conf`. The records after it show the shell that vim
started and `exe="/usr/bin/id"`, both with `AUID="bob"` and `UID="root"`.

**Done when** you can follow bob from sudo to `id` on the log server.

**What is not recorded:** commands built into the shell, such as `echo` and `cd`, and what was changed inside a file. For
the configuration, Puppet or git shows that. Logins straight to root have no person behind them, so close that way in.
Someone with full root can stop the logging, but not change what has already been sent.

## Stage 2: Turn on SELinux

Never go straight from disabled to enforcing. Go through permissive, which logs but stops nothing. Take one server
at a time.

1. **Add this profile** as `modules/profile/manifests/selinux.pp`, and `include profile::selinux` in the profile that
   every server gets. Servers without a mode in Hiera keep the one they have.

   ```puppet
   # @summary SELinux mode, per server from Hiera (selinux::mode).
   class profile::selinux {
     include selinux

     # puppet-selinux does not change kernel arguments, and selinux=0 would keep SELinux off.
     if $selinux::mode in ['permissive', 'enforcing'] {
       exec { 'remove selinux=0 from the kernel arguments':
         command  => '/usr/sbin/grubby --update-kernel ALL --remove-args selinux=0',
         onlyif   => '/usr/sbin/grubby --info=ALL | /usr/bin/grep -q selinux=0',
         provider => shell,
       }
     }
   }
   ```

2. **Set permissive** in Hiera for `web01`, and roll out:

   ```yaml
   selinux::mode: permissive
   ```

3. **Take a snapshot and reboot.** SELinux labels every file during the boot, and the server restarts once more by
   itself. This can take from minutes to over an hour. First check that nothing will keep SELinux off:

   ```bash
   sudo grubby --info=ALL | grep -c selinux=0                # 0
   grep -s selinux=0 /etc/kernel/cmdline /etc/default/grub   # no output
   ls /.autorelabel                                          # exists: puppet-selinux made it
   ```

   If any answer differs, do not reboot yet. Run Puppet again, and remove a `selinux=0` that is left in a file through
   Puppet. Then:

   ```bash
   sudo systemctl reboot
   ```

   Afterwards `getenforce` says `Permissive`.

4. **Let the server work**, ideally for a full week with backups and other rare jobs. Then list what would have been
   denied, files whose label has no rule, and services that SELinux does not confine:

   ```bash
   sudo ausearch -m AVC,USER_AVC -ts boot | audit2why
   sudo restorecon -Rnv / 2>/dev/null        # changes nothing
   ps -eZ | grep unconfined_service_t
   ```

   `-ts boot` shows only what happened since the last boot. If the server was restarted during the week, use
   `-ts week-ago` instead, or look on the log server: `grep type=AVC /var/log/remote/web01/audit.log`. Without a log
   server, look every day or two, since the oldest records are deleted when the audit log is full.

   A few files under `/run` are normal in the second list. The Puppet agent is normal in the third, and other
   programs there keep working as before.

5. **Fix the causes in Puppet**, in the profile that owns the path or the port, and roll out:

   | Cause | Puppet resource |
   |---|---|
   | A path the policy does not know | `selinux::fcontext { '/data/www(/.*)?': seltype => 'httpd_sys_content_t' }` |
   | A directory used like a standard one | `selinux::fcontext::equivalence { '/data/pgsql': target => '/var/lib/pgsql' }` |
   | A port the policy does not know | `selinux::port { 'app': seltype => 'http_port_t', protocol => 'tcp', port => 8091 }` |
   | Something a boolean allows | `selinux::boolean { 'httpd_can_network_relay': }` |

   A new path rule does not change files that already exist. Relabel them in the same change:

   ```puppet
   selinux::exec_restorecon { '/data/www':
     subscribe => Selinux::Fcontext['/data/www(/.*)?'],
   }
   ```

   To find the right type, see what the standard path has: `ls -dZ /var/www`. If only the label is wrong and a rule
   exists, `sudo restorecon -v FILE` is enough. Do not follow `audit2why` blindly: it tells you what would allow the
   access, not whether it should be allowed.

6. **Restart the server's main service and use it**, then look for new records:

   ```bash
   sudo ausearch -m AVC,USER_AVC -ts recent -i
   ```

   Permissive mode logs the same denial only once until the next reboot or policy change, so an empty list means
   something only after the service has been restarted and used.

7. **Switch to enforcing.** Open a root shell on `web01` with `sudo -i` and keep it open: it is your way back if new
   logins or sudo stop working. Then change Hiera to
   `selinux::mode: enforcing` and roll out. No reboot is needed.

**Done when** `getenforce` says `Enforcing`, the service works, a *new* login works, and everything still works after
one reboot.

**If something breaks**, in the open root shell:

```bash
setenforce 0
/opt/puppetlabs/bin/puppet agent --disable "SELinux rollback"
sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config
```

The first line works at once, the second stops Puppet from switching back, and the third keeps it after a reboot. If
the shell is gone too, do the same from the console, or restore the snapshot. Change Hiera back to `permissive`, fix the cause, and run `sudo /opt/puppetlabs/bin/puppet agent --enable`.

More detail and real examples: [part 2 of the full guide](implementation-guide.md#part-2-selinux). If you run
containers, read its [step 6](implementation-guide.md#step-6-confine-the-containers) too.

## Stage 3: Replace one sudo rule with a role

Start with one group on one server.

> **Before you start: do not lock yourself out.** Once a group has a role on a server, *all* sudo rules of its
> members run inside the role there. Someone with full root who is also in `webadmins` loses full root on that
> server. Keep at least one administrator with full root outside every role group, and check who is in the group:
> `getent group webadmins`.
>
> **Way back:** set the role to `absent` in Hiera and run Puppet ([Take a role away](#afterwards)), and let the members
> log in again. The old sudo rule is still there until 3.7, so the group can go on working as before. After 3.7, put the
> old rule back too.

### 3.1 Prepare the administration host

On `admin01`, as `alice`, fetch a released version of selsudo and build one image per operating system release your
servers have. Skip the line for a release you do not use:

```bash
git clone --branch v0.11.0 https://github.com/erobhal/selsudo.git ~/selsudo
cd ~/selsudo
sudo docker build --build-arg EL=9  -t selsudo-build-el9  - < build/Dockerfile
sudo docker build --build-arg EL=10 -t selsudo-build-el10 - < build/Dockerfile
```

git says that you are in a "detached HEAD" state. That is expected: you have a tag, not a branch. This guide is written
for v0.11.0. If the [list of versions](https://github.com/erobhal/selsudo/tags) has a newer one, read the
[changelog](../CHANGELOG.md) first, and use the same version everywhere below.

The policy version in the image, such as `38.1.86-1.el9`, should be the same as on your servers:

```bash
sudo docker run --rm --network none selsudo-build-el9 rpm -q selinux-policy-devel   # on admin01
rpm -q selinux-policy-targeted                                                      # on web01
```

If the server is older, update it. If the image is older, build it again with `--pull --no-cache`.

Running Docker with sudo is the same as having root on `admin01`, so only people with full root should do this.

Create an empty git repository for the roles, here `selsudo-roles`, that `alice` can push to from `admin01`. Then:

```bash
git clone git@git.example.com:infra/selsudo-roles.git ~/selsudo-roles
cd ~/selsudo-roles
mkdir roles
echo 'tmp/' > .gitignore
git add .gitignore
git commit -m "Start the role repository"
git push -u origin HEAD:main
```

If git asks who you are, set `git config --global user.name` and `user.email` first. Now protect the main branch, so
that every later change is reviewed. That review decides who gets which rights.

### 3.2 Write the role

Start from the example closest to your case, on a branch:

| Example | For |
|---|---|
| [web.yaml](../examples/web.yaml) | A service with its own configuration and logs |
| [db.yaml](../examples/db.yaml) | PostgreSQL, with data outside the usual directories |
| [ops.yaml](../examples/ops.yaml) | Restarting named services and reading the journal |
| [audit.yaml](../examples/audit.yaml) | Reading logs |

The examples were added after v0.11.0, so they are not in your clone. Copy the text from the page behind the link. For
the nginx rule at the top of this guide, this makes the branch and the file:

```bash
cd ~/selsudo-roles
git switch -c webadmins
cat > roles/web.yaml <<'EOF'
name: web
roles:
  webadmin:                         # the domain becomes webadmin_t
    group: webadmins
    description: Runs nginx, edits its configuration, reads its logs
    files:
      - {path: "/etc/nginx(/.*)?", access: manage}
      - {path: "/var/log/nginx(/.*)?", access: read}
    services:
      - {unit: nginx.service, allow: [start, stop, reload, status]}
    commands:                       # systemctl for the services is added automatically
      - /usr/bin/vim /etc/nginx/*
      - /usr/bin/tail -f /var/log/nginx/*
EOF
```

Open `roles/web.yaml` and make it match your old rule. Change the group, the paths and the commands, and delete what the
old rule did not give: this example also gives the nginx service and its logs. `start` and `stop` together also give
`restart`.

For other cases, [Adapting selsudo](adapting.md) shows how to translate a sudo rule, and how to let a role show you
what it needs.

### 3.3 Build it

Still on `admin01`. `tools/remote.sh` runs a command in one of the images you built. If you have only one release, run
only its command, and make sure it has `--roles-list out/roles.list`, which writes a list of all the roles.

```bash
cd ~/selsudo
rm -rf out site-roles
cp -r ~/selsudo-roles/roles site-roles
export SELSUDO_DOCKER="sudo docker" OUT=out
tools/remote.sh el9 \
    "selsudo generate --target el9 site-roles/web.yaml && selsudo lint --check out/el9/check site-roles/*.yaml"
tools/remote.sh el10 \
    "selsudo generate --target el10 site-roles/web.yaml && selsudo lint --check out/el10/check --roles-list out/roles.list site-roles/*.yaml"
```

`generate` takes one role file at a time. When you have more, add one `selsudo generate ... &&` for each before
`selsudo lint`.

Each `generate` ends with `wrote out/el9` or `wrote out/el10`. Read what is above that line:

| Line | What to do |
|---|---|
| `NOTE` | For information. The role above gives three, one each for the two paths and the service: `keeps its type httpd_config_t. The role gets the same access to every file with httpd_config_t`. Apache's files have the same types, so on a server with both, the role reaches both |
| `WARNING` | Something to decide on before you go on. The role above gives none |
| `ERROR` | It was refused. Change the role file. Avoid `--force`: it turns off the protection that refused |

Copy the result to the role repository and push it for review:

```bash
rm -rf ~/selsudo-roles/out
cp -r out ~/selsudo-roles/out
cd ~/selsudo-roles
git add -A
git commit -m "webadmins: nginx role, replaces the sudo rule"
git push -u origin webadmins
```

### 3.4 Review it

The reviewer does not need to know SELinux well. These questions are enough:

| Question | Where to look |
|---|---|
| Does the role give what was asked for, and no more? | `roles/web.yaml` |
| Are these the right commands? | `out/el9/sudoers/selsudo_web` |
| Was a protection overridden? `[]` means no | `"forced"` in `out/el9/check/selsudo_web.json` |
| Will files get new labels? `[]` means no | `"relabel"` in the same file. Other services that read those files may be affected |

Merge when the answers are good. Nothing has reached a server yet.

### 3.5 Add it to Puppet

In your clone of the control repository, in its top directory, on a new branch. Items 1 and 3 are only needed the first
time.

1. **Copy selsudo's Puppet module**, from the same version as in 3.1. r10k cannot fetch it from a subdirectory:

   ```bash
   git clone --depth 1 --branch v0.11.0 https://github.com/erobhal/selsudo.git /tmp/selsudo
   cp -r /tmp/selsudo/puppet/selsudo modules/selsudo
   echo "mod 'selsudo', :local => true" >> Puppetfile
   echo 'modules/profile/files/selsudo/** -text' >> .gitattributes
   rm -rf /tmp/selsudo
   ```

   The `.gitattributes` line keeps git from changing the compiled files. They end in `.pp` but are not Puppet code,
   so exclude `modules/profile/files/` if your CI checks `.pp` files.

2. **Copy the approved files** from the role repository's main branch. Always replace the whole directory:

   ```bash
   git clone --depth 1 git@git.example.com:infra/selsudo-roles.git /tmp/selsudo-roles
   rm -rf modules/profile/files/selsudo
   mkdir -p modules/profile/files/selsudo
   cp -r /tmp/selsudo-roles/out/* modules/profile/files/selsudo/
   rm -rf /tmp/selsudo-roles
   ```

3. **Add this profile** as `modules/profile/manifests/selsudo.pp`, and `include profile::selsudo` after
   `profile::selinux`:

   ```puppet
   # @summary The selsudo roles of this server, chosen in Hiera (profile::selsudo::roles).
   #
   # @param roles
   #   Role file name => present or absent. Never just delete a line: set it to absent first.
   class profile::selsudo (
     Hash[String[1], Enum['present', 'absent']] $roles = {},
   ) {
     unless $roles.empty {
       $files = "profile/selsudo/el${facts['os']['release']['major']}"

       class { 'selsudo::login':
         files => $files,
       }

       $roles.each |$name, $ensure| {
         selsudo::roles { $name:
           ensure => $ensure,
           files  => $files,
         }

         # systemd uses the old label of a unit file until it is reloaded.
         systemd::daemon_reload { "selsudo-${name}":
           subscribe => Selsudo::Roles[$name],
         }
       }
     }
   }
   ```

4. **Give the server the role**, in `web01`'s Hiera file:

   ```yaml
   profile::selsudo::roles:
     web: present
   ```

Take a snapshot of `web01`, open a root shell there with `sudo -i` as someone who is *not* in the group, and keep it
open until 3.6 is done. Then commit and roll out. The `--noop` run should list only things that belong to selsudo and
`puppet-selinux`, about 30 lines the first time, and nothing at all on servers without a role. Leave the old sudo rule in
place for now.

**End the members' old sessions as soon as Puppet has run.** The role applies from the next login. A session that was
open before is not confined, does not become so later, and can use the new sudo rule to get full root. Ask the members
to save their work and log out before the roll out, `tmux` and `screen` included. Afterwards, end what is left, once for
each member. This stops everything they have running:

```bash
loginctl list-users                   # who is still logged in
sudo loginctl terminate-user bob
```

Do the same whenever you add someone to the group.

### 3.6 Test it

As `bob`, with a new login:

```bash
id -Z                                 # starts with webadmin_u, not unconfined_u
sudo systemctl status nginx           # works
sudo vim /etc/nginx/nginx.conf        # works
```

In vim, try the way out that the old rule had:

| Type in vim | Expected |
|---|---|
| `:!id -Z` | `webadmin_u:webadmin_r:webadmin_t...` The shell is still in the role |
| `:!cat /etc/shadow` | `Permission denied`, although it runs as root |
| `:q!` | Leaves vim |

This is the test that matters. `sudo cat /etc/shadow` on its own proves little, since sudo refuses it already.

The attempt is on the log server too, tied to bob. On `log01`, as root:

```bash
grep 'AUID="bob"' /var/log/remote/web01/audit.log | grep 'exe="/usr/bin/cat"' | tail -n 1
grep 'scontext=webadmin_u' /var/log/remote/web01/audit.log | grep 'name="shadow"' | tail -n 1
```

The first has bob's name and `success=no`, and the second says what SELinux denied. Both have the same number in
`msg=audit(...)`, which shows that they are the same event.

Some things look different in the role, and are normal: vim starts without the system settings and remembers no history,
and `systemctl status` shows no log lines.

Then let selsudo check the server. It only reads:

```bash
scp ~/selsudo/src/selsudo/check.py web01:     # on admin01
sudo python3 check.py                         # on web01, as alice
```

**Done when** the vim test gives these answers, members can do their job, and `check.py` shows no `ERROR`. Some
denials in the audit log are normal, for example when vim looks for its history in `/root`. If something the role
needs is denied, see [which denials to act on](adapting.md#5-which-denials-to-act-on).

### 3.7 Remove the old rule

Let the members work for some days. Then remove the old sudo rule in Puppet and roll out. Check it on `web01`, as
`alice`:

```bash
sudo -l -U bob                        # only the rule with ROLE=webadmin_r is left
```

Any rule you leave for the group also runs inside the role.

## Afterwards

**The next role, or a changed one.** On `admin01`, start from the approved version, on a new branch:

```bash
cd ~/selsudo-roles
git switch main
git pull
git switch -c BRANCH
```

For a new role, copy an example as in 3.2. For a changed one, edit the file you have. Then follow 3.3, 3.4, item 2 in
3.5, and 3.6. A new role on a server also needs its line in Hiera.

**Take a role away.** Set it to `absent` in Hiera and roll out. Delete the line only when every server has run
Puppet, and let the members log in again. If you delete the line first, parts of the role stay on the server. When the role is gone, its members' sudo
rules are ordinary sudo rules again.

**Remove someone from a role group.** With LDAP and SSSD, the server may remember the old membership for up to 90
minutes. `sudo sss_cache -E` on the server clears it.

**Update.** When the servers get a new SELinux policy, build the images again with `--pull --no-cache` and generate
the roles again, on a branch and with a review as before. For a new selsudo version, first fetch it on `admin01`, then
generate the roles. In the control repository, run `rm -rf modules/selsudo` and copy the module again as in item 1 of 3.5,
without the two `echo` lines, together with the new files:

```bash
cd ~/selsudo
git fetch --tags
git checkout NEW_VERSION
```

**Keep checking.** Run `check.py` as root now and then. It ends with exit code 1 if it finds an `ERROR`, so your
monitoring can run it. In that case, let Puppet install the file on the servers, and replace it when you update selsudo.

## Read more

| | |
|---|---|
| [Adapting selsudo](adapting.md) | From your sudo rule to a role that works |
| [Setting up a log server](log-server.md) | Both ends, with rsyslog and TLS |
| [README](../README.md) | Every key in the role file, and the known gaps |
| [Full implementation guide](implementation-guide.md) | Every step with its reason, real output and troubleshooting |
| [Administrator manual](manual/admin-manual.html) | How each part works and how to check it. Open it in a browser from your clone |
