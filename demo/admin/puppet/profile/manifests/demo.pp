# @summary What the demo targets need besides selsudo: SSSD against the demo LDAP and the application
#   "myapp" that the example role file is about.
class profile::demo {
  # On el10 sssd runs as its own user, and its unit resets the owners in /etc/sssd at every start.
  if $facts['os']['release']['major'] == '9' {
    $sssd_group = 'root'
    $sssd_mode = '0600'
  } else {
    $sssd_group = 'sssd'
    $sssd_mode = '0640'
  }
  file { '/etc/sssd/ldap-ca.crt':
    ensure => file,
    owner  => 'root',
    group  => $sssd_group,
    mode   => '0644',
    source => 'puppet:///modules/profile/ldap-ca.crt',
  }
  file { '/etc/sssd/sssd.conf':
    ensure => file,
    owner  => 'root',
    group  => $sssd_group,
    mode   => $sssd_mode,
    source => 'puppet:///modules/profile/sssd.conf',
    notify => Service['sssd'],
  }
  service { 'sssd':
    ensure  => running,
    enable  => true,
    require => [File['/etc/sssd/ldap-ca.crt'], File['/etc/sssd/sssd.conf']],
  }

  # --- the demo application
  file { ['/etc/myapp', '/var/log/myapp']:
    ensure => directory,
    owner  => 'root',
    group  => 'root',
    mode   => '0755',
  }
  # Created once; the demo edits it.
  file { '/etc/myapp/app.conf':
    ensure  => file,
    owner   => 'root',
    group   => 'root',
    mode    => '0644',
    replace => false,
    content => "# myapp demo configuration\ngreeting = hello\n",
  }
  file { '/etc/systemd/system/myapp.service':
    ensure => file,
    owner  => 'root',
    group  => 'root',
    mode   => '0644',
    source => 'puppet:///modules/profile/myapp.service',
    notify => Exec['myapp-daemon-reload'],
  }
  exec { 'myapp-daemon-reload':
    command     => '/usr/bin/systemctl daemon-reload',
    refreshonly => true,
  }
  # Enabled, not enforced: stopping it during a demo is not undone by the next Puppet run.
  service { 'myapp':
    enable  => true,
    require => [File['/var/log/myapp'], Exec['myapp-daemon-reload']],
  }
  exec { 'myapp-first-start':
    command => '/usr/bin/systemctl start myapp.service',
    creates => '/var/log/myapp/app.log',
    require => Service['myapp'],
  }
}
