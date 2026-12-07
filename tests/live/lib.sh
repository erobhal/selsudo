# Shared by the live tests (sourced, not run). tools/live-test.sh copies it to /tmp/selsudo-lib.sh.
# shellcheck shell=bash
pass=0; fail=0
OUTDIR=/tmp/selsudo-out
KEY=$HOME/.ssh/lab
as_user() {  # as_user account "command": logs in over SSH, so pam_selinux sets the real context
    ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o BatchMode=yes \
        -o LogLevel=ERROR "$1@localhost" "$2"
}
check() {  # check ok|deny "description" account "command"
    local want=$1 what=$2 who=$3 cmd=$4 got
    if as_user "$who" "$cmd" >/dev/null 2>&1; then got=ok; else got=deny; fi
    if [ "$got" = "$want" ]; then echo "PASS  $what ($got)"; pass=$((pass + 1))
    else echo "FAIL  $what: expected $want, got $got"; fail=$((fail + 1)); fi
}
root_check() {  # root_check ok|deny "description" "command": as tester (unconfined) through plain sudo
    local want=$1 what=$2 cmd=$3 got
    if sudo bash -c "$cmd" >/dev/null 2>&1; then got=ok; else got=deny; fi
    if [ "$got" = "$want" ]; then echo "PASS  $what ($got)"; pass=$((pass + 1))
    else echo "FAIL  $what: expected $want, got $got"; fail=$((fail + 1)); fi
}
equals() {  # equals "description" expected actual
    if [ "$2" = "$3" ]; then echo "PASS  $1 ($3)"; pass=$((pass + 1))
    else echo "FAIL  $1: expected '$2', got '$3'"; fail=$((fail + 1)); fi
}
ctx() { as_user "$1" "${2:-id -Z}" 2>&1 | tr -d '\0' | cut -d: -f1-3; }
result() { echo "RESULT: $pass passed, $fail failed"; [ "$fail" -eq 0 ]; }

require_enforcing() {
    [ "$(getenforce)" = Enforcing ] || { echo "ABORTED: SELinux is not enforcing"; exit 2; }
}

myapp_files() {  # the files and unit examples/myapp.yaml grants access to
    sudo mkdir -p /etc/myapp /var/log/myapp
    echo conf | sudo tee /etc/myapp/app.conf >/dev/null
    echo log | sudo tee /var/log/myapp/app.log >/dev/null
    printf '[Unit]\nDescription=test\n[Service]\nExecStart=/usr/bin/sleep infinity\n' \
        | sudo tee /etc/systemd/system/myapp.service >/dev/null
}

ssh_login() {  # ssh_login account...: home directory and the test key, for existing accounts
    [ -f "$KEY" ] || ssh-keygen -q -t ed25519 -N "" -f "$KEY"
    local u g
    for u in "$@"; do
        g=$(id -g "$u")
        sudo install -d -m 700 -o "$u" -g "$g" "/home/$u" "/home/$u/.ssh"
        sudo install -m 600 -o "$u" -g "$g" "$KEY.pub" "/home/$u/.ssh/authorized_keys"
        sudo restorecon -R "/home/$u"          # user_home_dir_t, ssh_home_t: sshd reads the key
    done
}

install_selsudo() {  # the way Puppet should (README section 4), from the output of selsudo generate
    local module=$1
    (
        set -e
        cd "$OUTDIR"
        # 1. login module and guard together, then the role module
        sudo semodule -i policy/selsudo_login.pp policy/selsudo_login_guard.cil policy/selsudo_role_guard.cil \
            policy/selsudo_deny_guard.cil "policy/$module.pp"
        # 2. labels: /etc/sudo.conf (login module), then the role file's paths
        sudo restorecon /etc/sudo.conf
        python3 -c 'import json,sys; print("\n".join(json.load(open(sys.argv[1]))["relabel"]))' \
            "check/$module.json" | xargs sudo restorecon -R -i
        # 3. contexts files, then group mappings (the SELinux users came with the role module)
        for f in contexts/users/*; do
            sudo install -m 0644 "$f" "/etc/selinux/targeted/contexts/users/${f##*/}"
        done
        sudo semanage import -f "semanage/$module.logins"
        # 4. sudoers last (NOPASSWD for the test)
        grep -v "^#" "sudoers/$module" | sed -E 's/ (ALL|SELSUDO_[A-Z0-9_]+)$/ NOPASSWD: \1/' > /tmp/selsudo-sudoers
        sudo visudo -cf /tmp/selsudo-sudoers >/dev/null
        sudo install -m 0440 /tmp/selsudo-sudoers /etc/sudoers.d/selsudo
        sudo systemctl daemon-reload
        sudo mkdir -p /etc/selsudo
        sudo install -m 0644 "check/$module.json" /etc/selsudo/
    )
}
