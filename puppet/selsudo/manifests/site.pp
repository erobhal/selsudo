# @summary selsudo::login and one selsudo::roles per role file, from the roles.list `selsudo lint` writes.
#
# One line in the site's code instead of one declaration per role file:
#
#   class { 'selsudo::site': files => "profile/selsudo/el${facts['os']['release']['major']}" }
#
# roles.list has one line "<name> present|absent" per role file. `selsudo lint --roles-list` writes it
# only when the role files pass the checks across files (no group, role or path in two of them), so what
# is declared here is a set of role files known to work together. Put it in the module's files with the
# output of `selsudo generate`, by default next to the target directories: profile/selsudo/roles.list.
#
# A role file goes by listing it absent (selsudo lint --absent), never by deleting its line straight away:
# see selsudo::roles. When every server has run with it absent, delete the role file and its line.
#
# Without roles.list the catalog fails, on purpose: an empty or missing list must not read as "no roles",
# which would remove every role at the next run after a failed publish.
#
# @param files
#   As for selsudo::login: "<module>/<path>" holding the output of `selsudo generate` for this target.
# @param roles_list
#   "<module>/<path>" of roles.list. Default: roles.list in the directory above $files.
# @param ensure
#   For selsudo::login. With absent, every role file must be listed absent too (selsudo::roles fails the
#   catalog otherwise).
# @param manage_sudoers
#   Passed on to every selsudo::roles.
class selsudo::site (
  String[1] $files,
  Optional[String[1]] $roles_list = undef,
  Enum['present', 'absent'] $ensure = 'present',
  Boolean $manage_sudoers = true,
) {
  $list = pick($roles_list, "${regsubst($files, '/[^/]+$', '')}/roles.list")
  $path = find_file($list)
  if $path == undef {
    fail("selsudo::site: ${list} not found. Publish it with the output of selsudo generate (selsudo lint --roles-list); without it no role is declared or removed")
  }
  $lines = split(file($path), "\n").filter |$l| { $l.strip != '' }
  $roles = $lines.map |$l| {
    $f = split($l.strip, /\s+/)
    unless $f.length == 2 and $f[0] =~ /\A[a-z][a-z0-9]*(_[a-z0-9]+)*\z/ and $f[1] in ['present', 'absent'] {
      fail("selsudo::site: ${list}: '${l}' is not '<name> present|absent'")
    }
    $f
  }

  class { 'selsudo::login':
    files  => $files,
    ensure => $ensure,
  }
  contain selsudo::login

  $roles.each |$r| {
    selsudo::roles { $r[0]:
      ensure         => $r[1],
      files          => $files,
      manage_sudoers => $manage_sudoers,
    }
  }
}
