# Demo targets: LDAP accounts through SSSD, a small demo application, then selsudo.
node default {
  include profile::demo

  # selsudo::login and one selsudo::roles per line of profile/selsudo/roles.list, which selsudo-publish
  # writes with selsudo lint ("<name> present|absent").
  class { 'selsudo::site':
    files => "profile/selsudo/el${facts['os']['release']['major']}",
  }
  # Workaround for a gap in the selsudo module: it relabels a unit file but does not reload systemd,
  # which keeps the old label and denies the role's "systemctl start/stop" until the next daemon-reload.
  # daemon-reload restarts no service, so reloading after any selsudo change is harmless.
  exec { 'demo-daemon-reload-after-selsudo':
    command     => '/usr/bin/systemctl daemon-reload',
    refreshonly => true,
    subscribe   => Class['selsudo::site'],
  }
  # Group mappings nobody declares are removed; the declared ones stay.
  resources { 'selinux_login':
    purge => true,
  }

  # The groups must resolve (SSSD) and the application's files exist before selsudo maps and labels them.
  Class['profile::demo'] -> Class['selsudo::site']
}
