# selsudo: the short guide

This guide replaces one sudo rule with a safer one, on one Linux system. You do not need to know SELinux.

SELinux works on many Linux distributions, and on any kind of machine: a server, a virtual machine or a workstation.
This guide was tested on Rocky Linux 9 with selsudo v0.11.0.

## The problem

This sudo rule lets the web administrators edit nginx's configuration:

```text
%webadmins ALL=(root) /usr/bin/vim /etc/nginx/*
```

But vim can start other programs. Type `:!bash` in vim, and you have a root shell. The rule gives away the whole system.

After this guide:

- the web administrators can still do their job, with the same sudo commands
- a shell started from vim can no longer reach the rest of the system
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

- A Linux installation that you want to protect (selsudo is tested on Rocky Linux 9 and 10). Start with a test system.
- A tool that manages its configuration. The guide uses Puppet, with the Puppet code in git, and these modules in your
  `Puppetfile`: `puppet-selinux`, `puppetlabs-stdlib` and `puppet-systemd`. With another tool, the files and settings are
  the same, but you write the code yourself.
- A Linux machine with git and Docker, where selsudo is built. The guide calls it the **build machine**.
- A log server that collects the logs from your systems, also the audit log. If you have none, [set one up](log-server.md)
  first. If you use another log system, search there for the same words as in the guide.
- A group of people who should get limited rights, and someone in it who can help you test.
- Your own account, with full root and *not* in that group. Members of the group lose full root on the system.
- A way to take a snapshot of the system, and to reach it if SSH stops working.

The guide uses nginx and a group called `webadmins` as its example. Use your own service and group instead. Replace
words in capitals, such as `HOST` and `USER`, with your own names.

**Release 9 or 10.** The commands are written for release 9. For release 10, write `el10` and `EL=10` instead of `el9` and
`EL=9`.

**Another distribution.** The steps are the same, but package names, paths and some commands can differ, and selsudo must
be adapted to it. That is a small job for RHEL and AlmaLinux, and a large one for Debian and Ubuntu.
[Adding another operating system](../README.md#adding-another-operating-system) says what to change and how to test it.

## How to make a change in Puppet

You do this up to five times in the guide. Every time it is the same three parts.

**A. Start.** On your own computer, in your copy of the Puppet code:

```bash
cd ~/control-repo
git switch production
git pull
git switch -c my_change
```

Use a new name instead of `my_change` each time, with only small letters, digits and `_`.

Now make the change that the step describes. The guide keeps your own modules in `modules/` and the settings of each
system in `hiera/nodes/`. Change the paths if yours are different. If a file already exists, add to it instead of
pasting over it.

**B. Try it.** Save the change and send it to the Puppet server:

```bash
git add -A
git commit -m "Describe the change"
git push -u origin my_change
```

Then on the system. This only shows what would happen:

```bash
sudo /opt/puppetlabs/bin/puppet agent -t --noop --environment my_change
```

If it says that the environment was not found, wait a few minutes and try again. If there are no red lines, go on.

**C. Do it.** Merge the branch into `production` the way you normally do. Wait a few minutes, and then on the system:

```bash
sudo /opt/puppetlabs/bin/puppet agent -t
```

## Step 1: Log everything that is done as root

Start a change in Puppet (part A). Paste this, which creates two files:

```bash
mkdir -p modules/profile/files/audit

cat > modules/profile/files/audit/50-privileged-commands.rules <<'EOF'
## Every program started as root on behalf of a person who logged in.
## auid>=1000: people, not system services. auid!=unset: skip processes started at boot.
-a always,exit -F arch=b64 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k privileged-cmd
-a always,exit -F arch=b32 -S execve -F euid=0 -F auid>=1000 -F auid!=unset -k privileged-cmd
EOF

cat > modules/profile/manifests/audit.pp <<'EOF'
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
EOF
```

Then open the class that your system gets, here `modules/profile/manifests/base.pp`, and add this line inside it. Other
systems that use the same class get the change too. To start with one system, use a class that only it has.

```puppet
  include profile::audit
```

Finish with parts B and C.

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

On the system, type `getenforce`. If it says `Enforcing`, go to step 3.

### 2.1 Let it watch, without stopping anything

Start a change in Puppet (part A), and paste this:

```bash
cat > modules/profile/manifests/selinux.pp <<'EOF'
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
EOF

echo 'selinux::mode: permissive' >> hiera/nodes/HOST.yaml
```

The last line adds to the system's own settings file in Hiera. That file must already exist, often with the full name of
the system. If it already has a line with `selinux::mode`, change that line instead.

In `base.pp`, add one more line, below the one from step 1:

```puppet
  include profile::selinux
```

Finish with parts B and C.

Now take a snapshot of the system, and restart it:

```bash
sudo systemctl reboot
```

This start takes longer than usual, on a large system up to an hour. The system restarts once more by itself. When it is
back, `getenforce` says `Permissive`.

### 2.2 Wait a week, then look

Let the system work as usual for a week. Then restart nginx, open the website, and ask what SELinux would have stopped:

```bash
sudo systemctl restart nginx
sudo ausearch -m AVC,USER_AVC -ts week-ago | audit2why
```

- **`<no matches>`**: nothing. Go on.
- **Anything else**: fix it before you go on. The usual reason is files in an unusual place, such as a website in
  `/data/www`. [How to fix it](implementation-guide.md#step-4-fix-the-causes-once-for-every-server-of-the-same-kind).
  Then restart the system, use it, and run the same command with `-ts boot`.

### 2.3 Turn it on

Log in to the system, type `sudo -i`, and leave that window open. It is your way back.

Start a change in Puppet (part A):

```bash
sed -i 's/^selinux::mode:.*/selinux::mode: enforcing/' hiera/nodes/HOST.yaml
```

Finish with parts B and C.

**Check it.** `getenforce` says `Enforcing`, the website works, and you can log in to the system in a new window.

**If something stopped working**, type this in the window you left open. SELinux then stops nothing again:

```bash
setenforce 0
/opt/puppetlabs/bin/puppet agent --disable "SELinux rollback"
sed -i 's/^SELINUX=enforcing/SELINUX=permissive/' /etc/selinux/config
```

Then go back to 2.2 and look for the reason. When it is fixed, type
`sudo /opt/puppetlabs/bin/puppet agent --enable`.

## Step 3: Write the role

A role is a file that says what a group may do. All of step 3 is on the build machine.

### 3.1 Prepare, only the first time

Fetch selsudo and build its Docker image:

```bash
git clone --branch v0.11.0 https://github.com/erobhal/selsudo.git ~/selsudo
cd ~/selsudo
sudo docker build --build-arg EL=9 -t selsudo-build-el9 - < build/Dockerfile
```

Create an empty git repository called `selsudo-roles` on your git server. Then, with its address:

```bash
git clone git@git.example.com:infra/selsudo-roles.git ~/selsudo-roles
cd ~/selsudo-roles
mkdir roles
echo 'tmp/' > .gitignore
git add .gitignore
git commit -m "Start the role repository"
git branch -M main
git push -u origin main
```

### 3.2 Write the file

```bash
cd ~/selsudo-roles
git switch main
git pull
git switch -c webadmins
cat > roles/web.yaml <<'EOF'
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
EOF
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

You should see some lines with `NOTE` and then `wrote out/el9`. `NOTE` is only information. If you see `WARNING` or
`ERROR`, stop and read what it says.

Save the result, and let a colleague review it:

```bash
rm -rf ~/selsudo-roles/out
cp -r out ~/selsudo-roles/out
cd ~/selsudo-roles
git add -A
git commit -m "webadmins: nginx role"
git push -u origin webadmins
```

The colleague reads `roles/web.yaml` and answers one question: is this what the group should be able to do? If yes, merge
the branch into `main`.

## Step 4: Put the role on the system

Start a change in Puppet (part A).

**Only the first time**, paste this. It adds selsudo to your Puppet code:

```bash
git clone --depth 1 --branch v0.11.0 https://github.com/erobhal/selsudo.git /tmp/selsudo
cp -r /tmp/selsudo/puppet/selsudo modules/selsudo
rm -rf /tmp/selsudo
echo "mod 'selsudo', :local => true" >> Puppetfile
echo 'modules/profile/files/selsudo/** -text' >> .gitattributes

cat > modules/profile/manifests/selsudo.pp <<'EOF'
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
EOF
```

And in `base.pp`, one more line, below the others:

```puppet
  include profile::selsudo
```

**Copy the role** that you built, and give it to the system:

```bash
git clone --depth 1 --branch main git@git.example.com:infra/selsudo-roles.git /tmp/selsudo-roles
rm -rf modules/profile/files/selsudo
mkdir -p modules/profile/files/selsudo
cp -r /tmp/selsudo-roles/out/* modules/profile/files/selsudo/
rm -rf /tmp/selsudo-roles

cat >> hiera/nodes/HOST.yaml <<'EOF'
profile::selsudo::roles:
  web: present
EOF
```

If the file already has `profile::selsudo::roles:`, only add the line `web: present` below it.

Before you finish the change:

1. Take a snapshot of the system.
2. Log in to the system, type `sudo -i`, and leave that window open.
3. Ask the web administrators to log out of the system.

Finish with parts B and C. Part C takes about a minute the first time.

**Then log out everyone in the group who is still logged in.** The role only works from the next login, and an old login
could use the new rule to get full root:

```bash
loginctl list-users
sudo loginctl terminate-user USER
```

**If something goes wrong**, change `present` to `absent` in the Hiera file and make that change in Puppet. The old sudo
rule is still there.

## Step 5: Test it

Ask someone in the group to log in to the system again and try. Both should work:

```bash
sudo systemctl --no-ask-password restart nginx
sudo vim /etc/nginx/nginx.conf
```

Now let them try to break out, in vim:

| Type | You should see |
|---|---|
| `:!id -Z` | `webadmin_u:webadmin_r:webadmin_t...` You are still in the role |
| `:!cat /etc/shadow` | `Permission denied`, although you are root |
| `:q!` | vim closes |

The attempt is in the log. On the log server, as root:

```bash
grep 'AUID="USER"' /var/log/remote/HOST/audit.log | grep 'exe="/usr/bin/cat"' | tail -n 1
```

You should see `success=no` and the name of the person.

Good to know for the group:

- Without `--no-ask-password`, `systemctl` works too, but prints an error that you can ignore.
- With any other option added, such as `status nginx --no-pager`, sudo says no. `sudo -l` shows the exact commands.

## Step 6: Remove the old rule

Let the web administrators work for a few days. Then remove the old sudo rule with a change in
Puppet. If the rule is a `file` in Puppet, set `ensure => absent`. If you only delete the code, the rule stays on the
system.

**Check it.** On the system, with the name of someone in the group:

```bash
sudo -l -U USER
```

Only the rule with `ROLE=webadmin_r` is left. You are done.

For other groups and services, go on with [Adapting selsudo](adapting.md).

## Read more

| | |
|---|---|
| [Adapting selsudo](adapting.md) | Write roles for other services |
| [Full implementation guide](implementation-guide.md) | Every step with its reason, and help when something goes wrong |
| [Administrator manual](manual/admin-manual.html) | Daily use: update, change and remove roles. Open it in a browser from your clone |
