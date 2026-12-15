# @summary The roles of one role file: role module, contexts files, group mappings, labels, sudoers.
#
# The title is the role file's `name` (module selsudo_<name>). Needs selsudo::login on the same server.
# Order, as README section 4: modules, labels, contexts files, group mappings, sudoers last. Removal runs
# the other way: sudoers first, so a ROLE= rule never outlives its group mapping.
#
# The sudoers rules are built here from the check file, one file per group in /etc/selsudo/sudoers.d,
# named after the role and the group. A role removed from the role file or a renamed group thus leaves a
# file nobody declares, which selsudo::login purges before any mapping is removed.
#
# Remove a role file with ensure => absent, never by deleting the declaration (selsudo::login purges its
# sudoers rules then, but its module, contexts files and labels stay behind). Groups and paths must be
# unique across the role files of a server: a group or path in two files fails the catalog.
#
# @param files
#   As for selsudo::login: "<module>/<path>" holding the output of `selsudo generate`.
# @param ensure
#   present or absent.
# @param manage_sudoers
#   false if sudoers is managed elsewhere (for example a sudo module that purges /etc/sudoers.d). Then
#   write the Defaults line and the rule of each group yourself (sudoers/selsudo_<name> in the output has
#   them; without the Defaults line, members' other sudo rules are denied), and order each like
#   this define does: with ensure => present `require => Selinux::Login['selsudo_<name> %<group>']`, with
#   ensure => absent, or when its group goes, `before => Class['selinux::config']`. Rules left behind
#   without their mappings give unrestricted root (README section 6).
define selsudo::roles (
  String[1] $files,
  Enum['present', 'absent'] $ensure = 'present',
  Boolean $manage_sudoers = true,
) {
  if $ensure == 'present' and defined(Class['selsudo::login']) and $selsudo::login::ensure == 'absent' {
    fail("selsudo::roles[${title}] is present but selsudo::login is absent: set the roles absent first")
  }
  $module = "selsudo_${title}"
  $src = "puppet:///modules/${files}"
  # The check file holds what Puppet needs: groups, roles, SELinux users and the paths to relabel.
  $data = parsejson(file("${files}/check/${module}.json"))
  $logins = $data['roles'].map |$r| { Selinux::Login["${module} %${r['group']}"] }

  # The sudoers fragment that early selsudo versions wrote. Nothing else removes it, and with it a ROLE= rule
  # could outlive its mapping and give unrestricted root. Gone before any mapping changes.
  file { "/etc/sudoers.d/${module}":
    ensure => absent,
    before => Class['selinux::config'],
  }

  selinux::module { $module:
    ensure    => $ensure,
    source_pp => $ensure ? { 'present' => "${src}/policy/${module}.pp", default => undef },
  }
  # Labels follow the module both ways: new types on install, the old ones again after removal. The tree is
  # walked only when the path's label differs from its rule, that is on install and removal, not on every
  # module update while members hold the role: a member could swap a directory for a symlink during the
  # walk and have root relabel a file elsewhere. On install it runs before any group is mapped.
  $data['relabel'].each |$path| {
    selinux::exec_restorecon { $path:
      onlyif    => "/usr/bin/test -e ${path}",
      unless    => "/usr/sbin/matchpathcon -V ${path}",
      subscribe => Selinux::Module[$module],
      before    => $ensure ? { 'present' => $logins, default => [] },
    }
  }

  if $ensure == 'present' {
    Selinux::Module['selsudo_login'] -> Selinux::Module[$module]
    $data['roles'].each |$r| {
      $ctx = "/etc/selinux/targeted/contexts/users/${r['user']}"
      $login = Selinux::Login["${module} %${r['group']}"]
      file { $ctx:
        ensure => file,
        owner  => 'root',
        group  => 'root',
        mode   => '0644',
        source => "${src}/contexts/users/${r['user']}",
      }
      selinux::login { "${module} %${r['group']}":
        selinux_login_name => "%${r['group']}",
        selinux_user       => $r['user'],
        selinux_mlsrange   => 's0-s0:c0.c1023',
        require            => File[$ctx],
      }
      if $manage_sudoers {
        # No dot in the name: sudo skips such files in an included directory.
        $group_slug = regsubst($r['group'], '[^A-Za-z0-9_]', '_', 'G')
        # The check file holds the role's sudoers lines, with its command list. A check file made by an
        # older selsudo has none: then the rule allows ALL.
        $rule = $r['sudoers'] ? {
          String[1] => $r['sudoers'],
          default   => "%${r['group']} ALL=(root) ROLE=${r['role']} TYPE=${r['domain']} ALL\n",
        }
        file { "/etc/selsudo/sudoers.d/${module}_${r['name']}_${group_slug}":
          ensure       => file,
          owner        => 'root',
          group        => 'root',
          mode         => '0440',
          content      => "# Managed by Puppet (selsudo::roles[${title}]): role ${r['name']}, group ${r['group']}.\n${rule}",
          validate_cmd => '/usr/sbin/visudo -cf %',
          require      => $login,
        }
      }
    }
    file { "/etc/selsudo/${module}.json":
      ensure => file,
      owner  => 'root',
      group  => 'root',
      mode   => '0644',
      source => "${src}/check/${module}.json",
    }
  } else {
    Selinux::Module[$module] -> Selinux::Module['selsudo_login']
    $data['roles'].each |$r| {
      if $manage_sudoers {
        $group_slug = regsubst($r['group'], '[^A-Za-z0-9_]', '_', 'G')
        file { "/etc/selsudo/sudoers.d/${module}_${r['name']}_${group_slug}":
          ensure => absent,
          before => Class['selinux::config'],
        }
      }
      selinux::login { "${module} %${r['group']}":
        ensure             => absent,
        selinux_login_name => "%${r['group']}",
        selinux_user       => $r['user'],
      }
      file { "/etc/selinux/targeted/contexts/users/${r['user']}":
        ensure  => absent,
        require => Selinux::Login["${module} %${r['group']}"],
      }
    }
    file { "/etc/selsudo/${module}.json":
      ensure => absent,
    }
  }
}
