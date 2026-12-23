#!/usr/bin/bash
# Real console logins for C1: util-linux's own login on a pseudo-terminal, and
# its PAM service, with the real tuna-idbroker and SSSD running. Sourced by
# sssd-ad-client.sh and sssd-ipa-client.sh, whose helpers (ok, bad) it uses.
# console-login.py is the person at the terminal. It needs util-linux (for
# login) and python3. No agetty: login gets the user name as its argument.

# Takes the place of the package's /etc/pam.d/login. auth and account are the
# stack under test, where Fedora has system-auth. Left out of Fedora's file:
# - postlogin: messages only. password: nobody changes one here.
# - pam_selinux: there is no SELinux policy in a container.
# - pam_nologin: no systemd here that makes or removes /run/nologin.
# - pam_loginuid, pam_namespace, pam_keyinit, and system-auth's pam_limits and
#   pam_systemd: need a login service or rights that a container lacks.
write_login_pam() {
  cat >/etc/pam.d/login <<'PAM'
auth     substack tuna-sssd
account  include  tuna-sssd
password required pam_deny.so
session  required pam_unix.so
session  optional pam_sss.so
PAM
}

# console-login.py has a limit of 18 s itself, so that it can say what was on
# the terminal; the one here is for a driver that hangs.
console() { # NAME USER PASSWORD shell|incorrect|refused: see console-login.py
  local out rc
  out=$(CONSOLE_PW=$3 timeout -k 2 20 python3 /t/console-login.py "$2" "$4" 2>&1); rc=$?
  if [ "$rc" -eq 0 ]; then ok "$1"; else bad "$1" "exit $rc, want 0" "$out"; fi
}

console_logins() { # USER PASSWORD
  local name=${1%%@*}
  console "C1: console: $name, wrong password"         "$1" wrong      incorrect
  console "C1: console: $name logs in, gets a shell"   "$1" "$2"       shell
  console "C1: console: local user logs in"            bob  "local pw" shell
}
