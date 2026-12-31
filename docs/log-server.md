# Setting up a log server

A small log server for the [short guide](short-guide.md), with rsyslog, which Rocky Linux already uses. Every server
sends a copy of its syslog messages and audit records over TLS, and the log server files them per server. If you already
have a log system, such as Graylog, Splunk or an ELK stack, use that instead: only the [sending part](#2-the-servers-that-send)
applies, with the port and format your system wants.

> **What is tested.** The sending part, and how the messages are sorted, run in a lab on Rocky Linux 9 and 10. There
> the log server is a container on Rocky Linux 9, without SELinux and a firewall. The replacement of odd characters in
> server names, the firewall rule and the log rotation below have not been run there.

```text
   web01, db01, ...                                  log01
   +---------------------------+                     +--------------------------------------+
   | sudo --> rsyslog --------------- TLS, 6514 ---> | rsyslog                              |
   | auditd --> audisp-syslog  |                     |   /var/log/remote/web01/sudo.log     |
   |             --> rsyslog   |                     |   /var/log/remote/web01/audit.log    |
   +---------------------------+                     |   /var/log/remote/web01/secure       |
     keeps its own logs too                          |   /var/log/remote/web01/messages     |
                                                     +--------------------------------------+
```

**Before you start**

- **A server of its own**, here `log01.example.com` with Rocky Linux 9 or 10. Few people should have root there, and
  preferably not the same people as on the other servers: that is the point of it. Remember that whoever can change your
  Puppet code can also change the servers it manages.
- **Disk space.** The audit log is the largest part. In the lab a small web server sent about 30 MB in three weeks. A
  busy one, or one with rules that record every command, sends much more.
- **A certificate** for the name `log01.example.com`, with its key, from a CA that your servers trust. Without one,
  anybody on the network could pretend to be the log server.
- **The same time everywhere**, with chronyd, or you cannot put events from different servers in order.

## 1. The log server

On `log01`, as root:

1. Install the TLS support, and put the certificate and the key in place:

   ```bash
   dnf install rsyslog rsyslog-openssl
   install -m 0644 log01.crt /etc/pki/tls/certs/log01.crt
   install -m 0600 log01.key /etc/pki/tls/private/log01.key
   ```

2. Create `/etc/rsyslog.d/10-remote.conf`:

   ```text
   # Receives syslog over TLS and files it per server under /var/log/remote/.
   global(
       defaultNetstreamDriver="ossl"
       defaultNetstreamDriverCAFile="/etc/pki/tls/certs/ca-bundle.crt"
       defaultNetstreamDriverCertFile="/etc/pki/tls/certs/log01.crt"
       defaultNetstreamDriverKeyFile="/etc/pki/tls/private/log01.key"
   )

   module(load="imtcp" streamDriver.name="ossl" streamDriver.mode="1" streamDriver.authMode="anon")
   input(type="imtcp" port="6514" ruleset="remote")

   template(name="Messages" type="string" string="/var/log/remote/%HOSTNAME:::secpath-replace%/messages")
   template(name="Secure"   type="string" string="/var/log/remote/%HOSTNAME:::secpath-replace%/secure")
   template(name="Sudo"     type="string" string="/var/log/remote/%HOSTNAME:::secpath-replace%/sudo.log")
   template(name="Audit"    type="string" string="/var/log/remote/%HOSTNAME:::secpath-replace%/audit.log")

   ruleset(name="remote") {
       if $programname == "sudo" then {
           action(type="omfile" dynaFile="Sudo" createDirs="on")
       }
       if $programname == "audisp-syslog" or $programname == "auditd" or $syslogtag startswith "audit" then {
           action(type="omfile" dynaFile="Audit" createDirs="on")
           stop
       }
       if $syslogfacility-text == "authpriv" then {
           action(type="omfile" dynaFile="Secure" createDirs="on")
           stop
       }
       action(type="omfile" dynaFile="Messages" createDirs="on")
   }
   ```

   `anon` means that the log server takes messages from anyone who can reach the port. That is why the firewall in item 4
   matters. The name of a directory is what the sender says it is called, so a server could also write as another one.
   To rule that out, give every server a certificate of its own, and use `x509/name` with the names you allow here too.

3. Check the file and start:

   ```bash
   rsyslogd -N1                       # must end without errors
   systemctl enable rsyslog
   systemctl restart rsyslog
   ss -tlnp | grep 6514               # rsyslogd listens
   ```

   The SELinux policy already allows rsyslog to use port 6514.

4. Let only your servers in. Here they are on the network `192.0.2.0/24`:

   ```bash
   firewall-cmd --permanent --add-rich-rule='rule family="ipv4" source address="192.0.2.0/24" port port="6514" protocol="tcp" accept'
   firewall-cmd --reload
   ```

5. Decide how long to keep the logs. This keeps 26 weeks. Create `/etc/logrotate.d/remote`:

   ```text
   /var/log/remote/*/messages /var/log/remote/*/secure /var/log/remote/*/*.log {
       weekly
       rotate 26
       compress
       delaycompress
       missingok
       notifempty
       sharedscripts
       postrotate
           /usr/bin/systemctl kill --signal=HUP rsyslog.service >/dev/null 2>&1 || true
       endscript
   }
   ```

   `logrotate --debug /etc/logrotate.d/remote` shows what it would do, without doing it.

If Puppet manages `log01` too, put the same files there instead.

## 2. The servers that send

With Puppet, in the control repository.

1. Create `modules/profile/templates/rsyslog-forward.conf.epp`:

   ```text
   <%- | String $server | -%>
   # Managed by Puppet (profile::logging). Everything to <%= $server %> over TLS.
   action(type="omfwd" target="<%= $server %>" port="6514" protocol="tcp"
          template="RSYSLOG_SyslogProtocol23Format"
          streamDriver="ossl" streamDriverMode="1" streamDriverAuthMode="x509/name"
          streamDriverPermittedPeers="<%= $server %>"
          streamDriver.CAFile="/etc/pki/tls/certs/ca-bundle.crt"
          queue.type="LinkedList" queue.filename="fwd_log01" queue.maxDiskSpace="256m"
          queue.saveOnShutdown="on" action.resumeRetryCount="-1")
   ```

   `x509/name` makes the server check the log server's certificate and name. The queue keeps messages on disk while the
   log server cannot be reached, up to 256 MB.

2. Create `modules/profile/manifests/logging.pp`:

   ```puppet
   # @summary Forward all syslog, and the audit log, to the log server over TLS. Local logging stays as it is.
   #
   # @param server the central log server
   class profile::logging (
     String[1] $server = 'log01.example.com',
   ) {
     package { ['rsyslog', 'rsyslog-openssl', 'audispd-plugins']:
       ensure => installed,
     }

     file { '/etc/rsyslog.d/50-forward.conf':
       ensure  => file,
       mode    => '0644',
       content => epp('profile/rsyslog-forward.conf.epp', { 'server' => $server }),
       require => Package['rsyslog-openssl'],
       notify  => Service['rsyslog'],
     }

     service { 'rsyslog':
       ensure => running,
       enable => true,
     }

     # auditd does not use syslog by itself. This plugin sends its records there too.
     file { '/etc/audit/plugins.d/syslog.conf':
       ensure  => file,
       mode    => '0640',
       content => "active = yes\ndirection = out\npath = /sbin/audisp-syslog\ntype = always\nargs = LOG_INFO\nformat = string\n",
       require => Package['audispd-plugins'],
       notify  => Exec['reload auditd'],
     }

     # systemd may not restart auditd, so it gets a signal instead.
     exec { 'reload auditd':
       command     => '/usr/bin/systemctl kill --signal=SIGHUP auditd',
       refreshonly => true,
     }
   }
   ```

3. If the certificate comes from a CA of your own, the servers must trust it: the CA's certificate in
   `/etc/pki/ca-trust/source/anchors/`, and then `update-ca-trust`.

4. Add `include profile::logging` to the servers that should send, and [roll out](short-guide.md#how-to-make-a-change-in-puppet), one
   server first. Do not include it on `log01` itself.

## 3. Check it

On `web01`, run `sudo auditctl -m "log test"`. Then on `log01`, as root:

```bash
grep 'log test' /var/log/remote/web01/sudo.log
grep 'log test' /var/log/remote/web01/audit.log
```

Both must be found. If nothing arrives:

| Check | How |
|---|---|
| Does the server send? | `systemctl status rsyslog` on the server. Look for errors about TLS |
| Does it reach the log server? | `nc -vz log01.example.com 6514` on the server (the package `nmap-ncat`) |
| Does it trust the certificate? | `openssl s_client -connect log01.example.com:6514 </dev/null` ends with `Verify return code: 0 (ok)` |
| Only the audit records are missing? | `/etc/audit/plugins.d/syslog.conf` says `active = yes`, and auditd got the signal |

The [full guide](implementation-guide.md#part-1-central-logging) shows what the messages look like.
