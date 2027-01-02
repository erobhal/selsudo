# selsudo: the short guide

This guide replaces one sudo rule with a safer one, on one Linux system. You do not need to know SELinux.

SELinux works on many Linux distributions, and on any kind of machine: a server, a virtual machine or a workstation.

## The problem

This sudo rule lets the web administrators edit nginx's configuration:

```text
%webadmins ALL=(root) /usr/bin/vim /etc/nginx/*
```

But vim can start other programs. Type `:!bash` in vim, and you have a root shell. The rule gives away the whole system.

After this guide:

- the web administrators can still do their job, with the same sudo commands
- a shell started from vim can only reach what the role allows, apart from some known gaps:
  [What the role does not stop](#what-the-role-does-not-stop)
- everything they run as root is logged with their name

## SELinux in one minute

SELinux is part of Linux. It decides what each program may touch, even when the program runs as root. It has three modes:

| Mode | What it does |
|---|---|
| Disabled | Nothing |
| Permissive | Writes to the log what it would have stopped, but stops nothing |
| Enforcing | Stops it |

selsudo writes the SELinux rules for you. You write a short file that says what a group may do.

## What you need

- A Linux installation that you want to protect (selsudo is tested on Rocky Linux 9 and 10). Start with a test
  system. The steps in this guide were run on Rocky Linux 9 with selsudo v0.11.0, the version before the one you
  fetch in step 3.
- A tool that manages its configuration. The guide uses Puppet, with the Puppet code in git, and these modules in your
  `Puppetfile`: `puppet-selinux`, `puppetlabs-stdlib` and `puppet-systemd`. With another tool, the files and settings are
  the same, but you write the code yourself. Keep the order in
  [Deploying without Puppet](manual/admin-manual.html#manual) (open it in a browser from your clone): a sudo rule
  that is in place before its SELinux parts can give full root.
- A Linux machine with git and Docker, where selsudo is built. The guide calls it the **build machine**.
- A log server that collects the logs from your systems, also the audit log. If you have none, [set one up](log-server.md)
  first. If you use another log system, search there for the same words as in the guide.
- A group of people who should get limited rights, and someone in it who can help you test. The system must know the group
  before you give it a role: `getent group webadmins` should print a line.
- Your own account, with full root and *not* in that group. Members of the group lose full root on the
  system: all their sudo rules, also old ones, can then only reach what the role allows.
- A way to take a snapshot of the system, and to reach it if SSH stops working.

The guide uses nginx and a group called `webadmins` as its example. Use your own service and group instead. Replace
words in capitals, such as `HOST` and `USER`, with your own names.

**Rocky Linux 9 or 10.** The commands are written for 9. For 10, write `el10` and `EL=10` instead of `el9` and `EL=9`. If you
have both, run `docker build` and `tools/remote.sh` in step 3 once for each, but `rm -rf` only once.

**Another distribution.** The steps are the same, but package names, paths and some commands can differ, and selsudo must
be adapted to it. That is a small job for RHEL and AlmaLinux, and a large one for Debian and Ubuntu.
[Adding another operating system](../README.md#adding-another-operating-system) says what to change and how to test it.

Paths such as `modules/` and `hiera/nodes/` are examples. Use your own layout, and make and roll out the changes the way you
normally do.

## Step 1: Log everything that is done as root

Add two files to your Puppet code. The first is `modules/profile/files/audit/50-privileged-commands.rules`:

```text
## Every program started as root on behalf of a person who logged in.
## auid>=1000: people, not system services. auid!=unset: skip processes started at boot.
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k privileged-cmd
-a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k privileged-cmd
```

The second is `modules/profile/manifests/audit.pp`:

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

Then include `profile::audit` on the system, and let Puppet run. If your audit rules are locked (`-e 2`), restart the system
to load the new ones.

**Check it.** Ask someone in the group to log in to the system and run:

```bash
sudo vim /etc/nginx/nginx.conf
```

In vim, type `:!id` and press Enter. Leave with `:q!`. Then on the log server, as root:

```bash
grep 'key="privileged-cmd"' /var/log/remote/HOST/audit.log | grep 'AUID="USER"' | tail -n 5
```

You should see `exe="/usr/bin/id"` and the name of the person. They ran `id` as root from inside vim, and the log knows it.
(`ls /var/log/remote` shows what your system is called there.)

## Step 2: Turn on SELinux

On the system, type `getenforce`:

- `Enforcing`: go to step 3.
- `Permissive`: do all of step 2, but skip the restart in 2.1.
- `Disabled`: do all of step 2.

### 2.1 Let it watch, without stopping anything

Add `modules/profile/manifests/selinux.pp` to your Puppet code:

```puppet
# @summary SELinux mode, per system from Hiera (selinux::mode).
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

Include `profile::selinux` on the system, and set the mode in its Hiera file, `hiera/nodes/HOST.yaml`:

```yaml
selinux::mode: permissive
```

Take a snapshot of the system. Then let Puppet run, and restart the system.

SELinux now marks every file with a label that says what kind of file it is. That makes this start slower than usual, on a
large system up to an hour. The system restarts once more by itself. When it is
back, `getenforce` says `Permissive`.

### 2.2 Wait a week, then look

Let the system work as usual for a week. Then restart nginx, open the website, and ask what SELinux would have stopped:

```bash
sudo systemctl restart nginx
sudo ausearch -m AVC,USER_AVC -ts week-ago | audit2why
```

`AVC` is the log's name for something that SELinux stopped, or would have stopped.

- **`<no matches>`**: nothing. Go on.
- **Anything else**: fix it before you go on. The usual reason is files in an unusual place, such as a website in
  `/data/www`. [How to fix it](implementation-guide.md#step-4-fix-the-causes-once-for-every-server-of-the-same-kind).
  That step uses a command that is not released yet. Use [the table without it](implementation-guide.md#without-selsudo).
  Then restart the system, use it, and run the same command with `-ts boot`.

### 2.3 Turn it on

Log in to the system, type `sudo -i`, and leave that window open. It is your way back.

Change the mode in Hiera, and let Puppet run:

```yaml
selinux::mode: enforcing
```

**Check it.** `getenforce` says `Enforcing`, the website works, and you can log in to the system in a new window.

**If something stopped working**, type this in the window you left open. SELinux then stops nothing again:

```bash
setenforce 0
/opt/puppetlabs/bin/puppet agent --disable "SELinux rollback"
sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config
```

Then go back to 2.2 and look for the reason. When it is fixed, open a window with `sudo -i` again and
type `/opt/puppetlabs/bin/puppet agent --enable`. The next Puppet run turns SELinux on again.

## Step 3: Write the role

A role is a file that says what a group may do. All of step 3 is on the build machine.

### 3.1 Prepare, only the first time

Fetch selsudo and build its Docker image:

```bash
git clone --branch v0.12.0 https://github.com/erobhal/selsudo.git ~/selsudo
cd ~/selsudo
sudo docker build --build-arg EL=9 -t selsudo-build-el9 - < build/Dockerfile
```

Make a git repository for your roles, with a directory called `roles`. The guide has it in `~/selsudo-roles`.

### 3.2 Write the file

Create `~/selsudo-roles/roles/web.yaml`:

```yaml
name: web
roles:
  webadmin:
    group: webadmins
    description: Runs nginx, edits its configuration, reads its logs
    files:
      - {path: "/etc/nginx(/.*)?", access: manage}
      - {path: "/var/log/nginx(/.*)?", access: read}
    services:
      - {unit: nginx.service, allow: [start, stop, reload, status]}
    commands:
      - /usr/bin/vim /etc/nginx/*
      - /usr/bin/tail -f /var/log/nginx/*
```

| Part | What it says |
|---|---|
| `name` | The same as the name of the file. You use it again in step 4 |
| `webadmin` | The name of the role |
| `group` | Who gets the role |
| `files` | What they may change (`manage`) or only read (`read`). `(/.*)?` means everything in the directory |
| `services` | Which services they may control |
| `commands` | What they may run with sudo. Copy them from your old sudo rule. The commands for the services are added for you |

For something other than nginx, start from [another example](../examples).

### 3.3 Build it

```bash
cd ~/selsudo
rm -rf out site-roles
cp -r ~/selsudo-roles/roles site-roles
export SELSUDO_DOCKER="sudo docker" OUT=out
tools/remote.sh el9 \
    'for f in site-roles/*.yaml; do selsudo generate --target el9 "$f" || exit 1; done
     selsudo lint --check out/el9/check --roles-list out/roles.list site-roles/*.yaml'
```

You should see some lines with `NOTE` and then `wrote out/el9`. A `NOTE` is not an error, but
read it: it can say that the group gets more than the paths you wrote, such as every file with the same SELinux label. If
you see `WARNING` or `ERROR`, stop and read what it says.

Commit the role file, and let a colleague review it together with the `NOTE` lines. They answer one question: is this what
the group should be able to do? The built files are committed with your Puppet code in step 4.

## Step 4: Put the role on the system

**Only the first time**, add selsudo to your Puppet code:

- Copy the directory `~/selsudo/puppet/selsudo` to `modules/selsudo`.
- If you use r10k and `modules/` is also where it puts the modules from the `Puppetfile`, add
  `mod 'selsudo', :local => true` to the `Puppetfile`, or r10k removes the module.
- Add `modules/profile/files/selsudo/** -text` to `.gitattributes`, so that git never changes the built files.
- Add `modules/profile/manifests/selsudo.pp`:

```puppet
# @summary The selsudo roles of this system, chosen in Hiera (profile::selsudo::roles).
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

Include `profile::selsudo` on the system.

**Every time**, copy everything in `~/selsudo/out/` to `modules/profile/files/selsudo/`, and replace what was there. Then
give the role to the system in `hiera/nodes/HOST.yaml`:

```yaml
profile::selsudo::roles:
  web: present
```

Before you roll it out:

1. Take a snapshot of the system.
2. Log in to the system, type `sudo -i`, and leave that window open.
3. Log out everyone in the group. This also ends what they left running in `tmux` or `screen`:

```bash
loginctl list-users
sudo loginctl terminate-user USER
```

Then let Puppet run. It takes about a minute the first time.

**Then run the same two commands again**, for anyone in the group who logged in meanwhile. The role only works from the
next login, and an old login could use the new rule to get full root. For the same reason, log a person out when you add
them to the group later.

**If something goes wrong**, change `present` to `absent` in the Hiera file and let Puppet run. The old sudo rule is
still there.

## Step 5: Test it

Ask someone in the group to log in to the system again and try. Both should work:

```bash
sudo systemctl --no-ask-password restart nginx
sudo vim /etc/nginx/nginx.conf
```

Now let them try to break out, in vim:

| Type | You should see |
|---|---|
| `:!id -Z` | `webadmin_u:webadmin_r:webadmin_t...` This is the label of the process. `webadmin_t` is what limits it: you are still in the role |
| `:!cat /etc/shadow` | `Permission denied`, although you are root |
| `:q!` | vim closes |

The attempt is in the log. On the log server, as root:

```bash
grep 'AUID="USER"' /var/log/remote/HOST/audit.log | grep 'exe="/usr/bin/cat"' | tail -n 1
```

You should see `success=no` and the name of the person.

Last, check the system itself. Copy `~/selsudo/src/selsudo/check.py` from the build machine to the system, and run it there
with your own account:

```bash
sudo python3 check.py
```

Every line should start with `OK`. It changes nothing, so you can run it again at any time.

Good to know for the group:

- Their normal login is limited too, also without sudo. For example, they can no longer read the system journal.
- Without `--no-ask-password`, `systemctl` works too, but prints an error that you can ignore.
- With any other option added, such as `status nginx --no-pager`, sudo says no. `sudo -l` shows the exact commands.

## Step 6: Remove the old rule

Let the web administrators work for a few days. Then remove the old sudo rule.

**Check it.** On the system, with the name of someone in the group:

```bash
sudo -l -U USER
```

The old rule is gone, and the rules with `ROLE=webadmin_r` are left. You are done.

For other groups and services, go on with [Adapting selsudo](adapting.md).

## What the role does not stop

The role is a much tighter limit than the old sudo rule, but not a perfect one. From a shell in vim, the group can still:

- turn any service on or off at the next start of the system, with `systemctl enable` and `disable`
- do what nginx can do, because they can change its configuration and restart it
- read some files that are otherwise only for root, such as Puppet's saved catalog, which can contain passwords

[All known gaps](../README.md#6-what-selsudo-does-not-protect-against), and what to do about each one, are in the README.

## The other way round: everything except

The role in this guide lists what the group *may* do. That is how SELinux rules are normally written.

SELinux can also do the opposite, but it takes a hand-written constraint. selsudo writes it for you: give a group
everything root may do, except what you list.

```yaml
name: ops
roles:
  ops:
    group: ops-admins
    full_root: true
    deny:
      - /etc/shadow
      - /etc/webshop/secret(/.*)?
```

`(/.*)?` means the directory and everything in it. You build the role and put it on the system in the same way. With the
audit rule from step 1, every program the group starts as root from their own login is logged with the person's name.
What they start in other ways, such as a cron job or a service, may not be.

This stops mistakes and casual reading. It does not stop someone who is determined to get around it. Give it only to
people you would trust with full root, and use a role like the one in this guide when you can.

## Read more

| | |
|---|---|
| [Adapting selsudo](adapting.md) | Write roles for other services |
| [Full implementation guide](implementation-guide.md) | Every step with its reason, and help when something goes wrong |
| [Administrator manual](manual/admin-manual.html) | Daily use: update, change and remove roles. Open it in a browser from your clone |
