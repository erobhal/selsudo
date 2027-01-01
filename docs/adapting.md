# Adapting selsudo to your environment

How to get from a sudo rule you have today to a role that works on your servers. The README describes every key of
the role file; this page is about which ones you need and how to find out.

The goal is a role that is clearly better than the rule it replaces, not a perfect one.

## 1. Do you need a role?

Look at what the group has today: `sudo -l -U <member>` as root. Then ask what they use it for.

| What they need | Do this |
|---|---|
| Read a few files | Give the group read access to the files (`setfacl`). No sudo |
| Read logs, not necessarily on the server | Give them the log server. No sudo |
| Run one harmless command with fixed arguments | An ordinary sudo rule is enough, if the command has no pager, editor or shell |
| Edit configuration, manage services, read logs, use an editor or a pager as root | A role |
| Everything | Full root. A [full-root role](../README.md#full-root-with-exceptions) can keep single files from them, but it is a weak limit |

## 2. Start from an example

Copy the example closest to your case and change the names. Four of them replace real sudo rules. All build
for Rocky Linux 9 and 10, and the table says where each has been used on a server. `myapp.yaml` is made for selsudo's own
tests; use it for the format only.

| Example | For | Used on |
|---|---|---|
| [web.yaml](../examples/web.yaml) | A service with its own configuration and logs | Rocky 9 |
| [db.yaml](../examples/db.yaml) | A service used through a client, with data outside the usual directories | Rocky 10 |
| [ops.yaml](../examples/ops.yaml) | Restarting named services, and the journal | Rocky 9 and 10 |
| [audit.yaml](../examples/audit.yaml) | Reading logs | Rocky 9 and 10 |

## 3. From sudo rule to role

| The sudo rule has | In the role file |
|---|---|
| `systemctl restart myapp` | `services`, with `start` and `stop` (together they give `restart`) |
| `systemctl *`, `systemctl restart *` | `services`, one line per service. There is no `*`: find out which ones they use |
| `vim /etc/myapp/*` | `files` with `access: manage`, and the editor under `commands` |
| `less /var/log/myapp/*` | `files` with `access: read`, and `less` under `commands` |
| `less /var/log/*` | `logs: [journal]`, and `types` for logs with a type of their own (`ls -Z /var/log`) |
| `journalctl` | `logs: [journal]` |
| `psql` as the database account | Keep that sudo rule and add `connect: [postgresql]` |
| `ALL` | Ask what they do. The sudo log answers better than memory: `journalctl _COMM=sudo` |

## 4. Let the role show you what it needs

*Tried in the lab on 2026-12-22, on Rocky Linux 9: the audit role without its line for the cron log. The list named
`cron_log_t`, and nothing else that the job needed.*

SELinux can make one single domain *permissive*: what the role would be denied is allowed, and logged. The rest
of the server stays protected. You do the job once and get the whole list, instead of one denial at a time.

**While the domain is permissive the role is unrestricted root.** Use a test server, and let only people try it
who may have full root anyway.

1. Generate the first version of the role and deploy it to a test server. If you do not know yet which commands
   the members need, leave out `commands` for now: sudo then allows all of them, and `generate` warns.

2. Make the role's domain permissive, and note the time. The domain is the role's name with `_t`:

   ```bash
   sudo semanage permissive -a webadmin_t
   date +%T
   ```

3. Log in as a member, with a new login, and do everything the role is for: change the configuration, restart
   the service, read the logs, look at its status. Do nothing else, or it ends up on the list too.

4. As an administrator, list what would have been denied since then (here 14:30):

   ```bash
   sudo ausearch --input-logs -m AVC,USER_AVC -ts today 14:30:00 | grep webadmin_t | audit2allow
   ```

   Each line names a type and what the role tried to do with it. This one says that it read the log of cron:

   ```text
   allow webadmin_t cron_log_t:file { getattr open read };
   ```

   Do not load these lines as a policy. They are what happened, not what should be allowed.

5. Add what the role should have to the role file (section 5), generate, review and deploy again.

6. Turn it off, and check that it is off (`check.py` also reports a permissive selsudo domain, as an ERROR):

   ```bash
   sudo semanage permissive -d webadmin_t
   sudo semanage permissive -l          # webadmin_t is no longer listed
   ```

7. Log in as a member again. Try the job once more, and also what should **not** work: `sudo cat /etc/shadow`, and
   from the editor or pager `:!id -Z` and `!id -Z`. The answer should be the role's domain.

If something fails and nothing is listed, the base policy hides the denial. Show those as well with
`sudo semodule -DB`, try again, and go back with `sudo semodule -B`.

## 5. Which denials to act on

| The type in the line | Do this |
|---|---|
| The application's own files | `files`, with the path |
| A type of its own that belongs to the job (`cron_log_t`, `postgresql_db_t`) | `types` |
| A socket of a service | `connect`, if selsudo knows the service; otherwise `policy` |
| Something else that belongs to the job | `policy`. `audit2allow -R` finds the name, see [When a role is denied something](../README.md#when-a-role-is-denied-something) |
| Something the job does not need | Nothing. That is the role doing its work |

These are harmless in most roles. The command works anyway:

| Denial | Why it happens |
|---|---|
| `etc_t:file read`, listed as a constraint violation | Often `/etc/nsswitch.conf`. On purpose: `ls` shows user ids instead of names |
| `admin_home_t` | `less` and editors look for their history in `/root` |
| `user_devpts_t:chr_file open` | `less` opens the terminal by name, then another way |
| The password agent of `systemctl` | Use `systemctl --no-ask-password` |

**When is it good enough?** When members can do their job, a shell from their editor or pager stays in the role,
and what you tried in item 7 is refused. Denials left in the log are not a fault.

## 6. Go live

1. Put back `commands`, if you left it out.
2. Deploy to the servers and keep the old sudo rule. With the role in place it runs in the role as well.
3. Let the members work for some days, and look at the denials as in section 4, item 4.
4. Remove the old rule.

The [implementation guide](implementation-guide.md) shows this for four groups, from sudo rule to removed sudo rule,
with every command.
