# Test manifest for tests/live/puppet.sh: used by `puppet apply` (masterless) and as site.pp on the
# OpenVox server alike. The external fact selsudo_test_ensure, set by the test in the VM, picks present
# or absent, or "undeclared": the login class stays and the role file's declaration is simply gone, as if
# deleted from the code; or "site": selsudo::site declares everything from roles.list, which the test
# writes (masterless only). The test never has to change the code on the server.
$ensure = $facts['selsudo_test_ensure'] ? {
  'absent' => 'absent',
  default  => 'present',
}
$files = "profile/selsudo/el${facts['os']['release']['major']}"

if $facts['selsudo_test_ensure'] == 'site' {
  class { 'selsudo::site':
    files => $files,
  }
} else {
  class { 'selsudo::login':
    files  => $files,
    ensure => $ensure,
  }
  if $facts['selsudo_test_ensure'] != 'undeclared' {
    selsudo::roles { 'myapp':
      files  => $files,
      ensure => $ensure,
    }
  }
}
if $ensure == 'present' {
  # Declared mappings must survive a purge; the test adds an undeclared one that must go.
  resources { 'selinux_login':
    purge => true,
  }
}
