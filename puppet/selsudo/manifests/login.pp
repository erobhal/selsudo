# @summary The login module and its guard, shared by every selsudo role file on a server.
#
# Declare it once per server, together with one selsudo::roles per role file.
#
# @param files
#   Where the output of `selsudo generate` for this server's target is, as "<module>/<path>" below a
#   module's files directory, for example "profile/selsudo/el9".
# @param ensure
#   present, or absent once every role module is gone: set ensure => absent on each selsudo::roles first
#   (or in the same run). Removing the login class while a role module stays installed leaves the
#   login module without its guard (the module cannot be removed while a role module needs it).
#
# The sudoers rules of all role files live in /etc/selsudo/sudoers.d, which Puppet purges. A role file
# whose selsudo::roles is deleted from the code instead of set to absent thus loses its sudoers rules in
# the next run too; otherwise a purge of selinux_login would take its group mappings and leave ROLE=
# rules without them, which is unrestricted root through `sudo -r unconfined_r`.
class selsudo::login (
  String[1] $files,
  Enum['present', 'absent'] $ensure = 'present',
) {
  $src = "puppet:///modules/${files}"
  $guard = '/usr/share/selinux/selsudo/selsudo_login_guard.cil'
  $role_guard = '/usr/share/selinux/selsudo/selsudo_role_guard.cil'
  $deny_guard = '/usr/share/selinux/selsudo/selsudo_deny_guard.cil'
  $include = '/etc/sudoers.d/selsudo'

  if $ensure == 'present' {
    file { ['/usr/share/selinux/selsudo', '/etc/selsudo']:
      ensure => directory,
      owner  => 'root',
      group  => 'root',
      mode   => '0755',
    }
    # Only the files selsudo::roles declares stay. Purged before any SELinux change in the run, and before
    # any selinux::login is removed (those follow selinux::config): the rule of a dropped or renamed group
    # goes before its mapping, so a ROLE= rule never outlives the mapping that confines it.
    file { '/etc/selsudo/sudoers.d':
      ensure  => directory,
      owner   => 'root',
      group   => 'root',
      mode    => '0750',
      recurse => true,
      purge   => true,
      force   => true,
      before  => Class['selinux::config'],
    }
    file { $include:
      ensure       => file,
      owner        => 'root',
      group        => 'root',
      mode         => '0440',
      content      => "# Managed by Puppet (selsudo::login). The rules of each role file: /etc/selsudo/sudoers.d\n#includedir /etc/selsudo/sudoers.d\n",
      validate_cmd => '/usr/sbin/visudo -cf %',
      require      => File['/etc/selsudo/sudoers.d'],
    }
    file { $guard:
      ensure => file,
      owner  => 'root',
      group  => 'root',
      mode   => '0644',
      source => "${src}/policy/selsudo_login_guard.cil",
    }
    selinux::module { 'selsudo_login':
      ensure    => present,
      source_pp => "${src}/policy/selsudo_login.pp",
    }
    # The login module gives /etc/sudo.conf a type of its own, which the role domains may read (sesh reads it
    # there before every command; selsudo_role_guard.cil denies them etc_t). Checked on every run, not only
    # when the module changes: a run that skips it (a failed dependency) would otherwise leave the old label
    # for good. One file, so there is no tree a member could change under restorecon.
    selinux::exec_restorecon { '/etc/sudo.conf':
      recurse     => false,
      refreshonly => false,
      unless      => '/usr/sbin/matchpathcon -V /etc/sudo.conf',
      subscribe   => Selinux::Module['selsudo_login'],
    }
    # CIL, which selinux::module does not take. It refers to selsudo_login_t, so it follows the login module,
    # and it must be in place before any group is mapped (selinux::login comes after 'module post').
    selmodule { 'selsudo_login_guard':
      ensure        => present,
      selmodulepath => $guard,
      require       => [Selinux::Module['selsudo_login'], File[$guard]],
      before        => Anchor['selinux::module post'],
    }
    # The same for the role domains: no read of etc_t files (root-only files in /etc). It refers to the attribute
    # selsudo_role_domain of the login module. A module of its own, so that servers already running an
    # older selsudo get it: selmodule installs by name only.
    file { $role_guard:
      ensure => file,
      owner  => 'root',
      group  => 'root',
      mode   => '0644',
      source => "${src}/policy/selsudo_role_guard.cil",
    }
    selmodule { 'selsudo_role_guard':
      ensure        => present,
      selmodulepath => $role_guard,
      require       => [Selinux::Module['selsudo_login'], File[$role_guard]],
      before        => Anchor['selinux::module post'],
    }
    # Full-root roles (full_root in a role file): no access to their deny paths, no setenforce or new policy.
    # Fixed, like the other guards: the role modules only set its attributes, so a changed deny list is
    # an ordinary module update.
    file { $deny_guard:
      ensure => file,
      owner  => 'root',
      group  => 'root',
      mode   => '0644',
      source => "${src}/policy/selsudo_deny_guard.cil",
    }
    selmodule { 'selsudo_deny_guard':
      ensure        => present,
      selmodulepath => $deny_guard,
      require       => [Selinux::Module['selsudo_login'], File[$deny_guard]],
      before        => Anchor['selinux::module post'],
    }
  } else {
    # Back to etc_t once the login module, which gives it a type of its own, is gone.
    selinux::exec_restorecon { '/etc/sudo.conf':
      recurse     => false,
      refreshonly => false,
      unless      => '/usr/sbin/matchpathcon -V /etc/sudo.conf',
      subscribe   => Selinux::Module['selsudo_login'],
    }
    # The include and /etc/selsudo (the sudoers rules and check files) go first, before any mapping is
    # removed (selinux::login absent follows selinux::config). Files below /etc/selsudo autorequire it, so
    # it cannot wait for the modules: that would be a dependency cycle.
    file { $include:
      ensure => absent,
      before => Class['selinux::config'],
    }
    file { '/etc/selsudo':
      ensure  => absent,
      recurse => true,
      force   => true,
      before  => Class['selinux::config'],
    }
    # Mappings are removed before 'module pre'; the guard goes before the module it refers to.
    selmodule { ['selsudo_login_guard', 'selsudo_role_guard', 'selsudo_deny_guard']:
      ensure  => absent,
      require => Anchor['selinux::module pre'],
      before  => Selinux::Module['selsudo_login'],
    }
    selinux::module { 'selsudo_login':
      ensure => absent,
    }
    file { '/usr/share/selinux/selsudo':
      ensure  => absent,
      recurse => true,
      force   => true,
      require => Selinux::Module['selsudo_login'],
    }
  }
}
