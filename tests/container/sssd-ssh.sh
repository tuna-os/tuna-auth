#!/usr/bin/bash
# Real ssh logins for C1: OpenSSH's own client, a real sshd and its PAM service,
# with the real tuna-idbroker and SSSD running. Sourced by sssd-ad-client.sh and
# sssd-ipa-client.sh, whose helpers (ok, bad, stop, die, *_idbroker) and
# variables it uses. It needs openssh-server and openssh-clients.
SSH_PORT=2222
SSH_DIR=/tmp/ssh
# Both client scripts print it when the run fails.
SSHD_LOG=/tmp/sshd.log

start_sshd() {
  { (umask 077; mkdir "$SSH_DIR") && ssh-keygen -q -t ed25519 -N '' -f "$SSH_DIR/host_key"; } ||
    die "cannot make a host key"
  echo "[127.0.0.1]:$SSH_PORT $(cut -d' ' -f1,2 "$SSH_DIR/host_key.pub")" >"$SSH_DIR/known_hosts"
  # Run by ssh to get the password, so that it is in no argument and no log.
  # shellcheck disable=SC2016 # for the askpass script to expand
  printf '#!/usr/bin/bash\nprintf "%%s\\n" "$SSH_LOGIN_PW"\n' >"$SSH_DIR/askpass"
  chmod 0700 "$SSH_DIR/askpass"

  # Takes the place of the package's /etc/pam.d/sshd. auth and account are the
  # stack under test, where Fedora has password-auth. Left out of Fedora's file:
  # - postlogin, pam_motd: messages only. password: nobody changes one here.
  # - pam_sepermit, pam_selinux: there is no SELinux policy in a container.
  # - pam_nologin: no systemd here that makes or removes /run/nologin.
  # - pam_loginuid, pam_namespace, pam_keyinit, and password-auth's pam_limits
  #   and pam_systemd: need a login service or rights that a container lacks.
  cat >/etc/pam.d/sshd <<'PAM'
auth     substack tuna-sssd
account  include  tuna-sssd
password required pam_deny.so
session  required pam_unix.so
session  optional pam_sss.so
PAM
  # Not the package's configuration, nor its sshd_config.d. PerSourcePenalties:
  # every login comes from 127.0.0.1, and sshd would turn that away for some time
  # after the refused ones.
  cat >"$SSH_DIR/sshd_config" <<CONF
ListenAddress 127.0.0.1
Port $SSH_PORT
HostKey $SSH_DIR/host_key
PidFile none
LogLevel VERBOSE
UsePAM yes
PasswordAuthentication yes
KbdInteractiveAuthentication yes
PubkeyAuthentication no
PermitRootLogin no
PerSourcePenalties no
CONF
  : >"$SSHD_LOG"
  # The full path: sshd runs itself again for each connection.
  /usr/sbin/sshd -D -f "$SSH_DIR/sshd_config" -E "$SSHD_LOG" &
  SSHD=$!
  for _ in $(seq 50); do
    grep -q "Server listening on 127.0.0.1 port $SSH_PORT" "$SSHD_LOG" && return
    [ -e "/proc/$SSHD" ] || break
    sleep 0.1
  done
  cat "$SSHD_LOG"
  die "sshd did not start"
}
stop_sshd() { stop sshd "$SSHD"; rm -rf "$SSH_DIR"; }

# Sets SSH_OUT, SSH_ERR and SSH_RC, and SSH_LOG to what sshd logged meanwhile.
# One password, one method, at most 20 s.
ssh_login() { # METHOD USER PASSWORD
  local before
  before=$(wc -l <"$SSHD_LOG")
  SSH_OUT=$(SSH_LOGIN_PW=$3 SSH_ASKPASS=$SSH_DIR/askpass SSH_ASKPASS_REQUIRE=force LC_ALL=C \
    timeout -k 2 18 ssh -F none -T -p "$SSH_PORT" -l "$2" \
    -o PreferredAuthentications="$1" -o NumberOfPasswordPrompts=1 -o ConnectTimeout=5 \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$SSH_DIR/known_hosts" -o GlobalKnownHostsFile=none \
    127.0.0.1 id -un </dev/null 2>"$SSH_DIR/stderr"); SSH_RC=$?
  SSH_ERR=$(cat "$SSH_DIR/stderr")
  SSH_LOG=$(tail -n "+$((before + 1))" "$SSHD_LOG")
}
ssh_bad() { # NAME WANT
  bad "$1" "exit $SSH_RC, want $2" "stdout: $SSH_OUT"$'\n'"stderr: $SSH_ERR"$'\n'"sshd: $SSH_LOG"
}
ssh_accepted() { # NAME METHOD USER PASSWORD: runs a command, as that user
  ssh_login "$2" "$3" "$4"
  if [ "$SSH_RC" -eq 0 ] && [ "$SSH_OUT" = "$3" ]; then ok "$1"; else ssh_bad "$1" "0 and '$3'"; fi
}
# ssh exits with 255 for a lost connection too, so its message counts, and sshd
# must still be there.
ssh_wrong_password() { # NAME METHOD USER
  ssh_login "$2" "$3" wrong
  if [ "$SSH_RC" -eq 255 ] && [ -z "$SSH_OUT" ] && grep -q 'Permission denied' <<<"$SSH_ERR" && [ -e "/proc/$SSHD" ]
  then ok "$1"; else ssh_bad "$1" "255, 'Permission denied' and a running sshd"; fi
}
# sshd says this only after the password was right. It then closes the
# connection without a "Permission denied".
ssh_account_refused() { # NAME USER PASSWORD
  ssh_login password "$2" "$3"
  if [ "$SSH_RC" -eq 255 ] && [ -z "$SSH_OUT" ] && [ -e "/proc/$SSHD" ] &&
    grep -qF "Access denied for user $2 by PAM account configuration" <<<"$SSH_LOG"
  then ok "$1"; else ssh_bad "$1" "255, the account step's refusal in sshd's log, and a running sshd"; fi
}

# "password" runs PAM in sshd's monitor process, "keyboard-interactive" in a
# child of it, so the credentials and the session then come from a PAM handle
# that has not authenticated. A right password comes after each wrong one: the
# server counts the wrong ones in a row.
ssh_logins() { # USER PASSWORD
  local name=${1%%@*}
  ssh_wrong_password "C1: ssh: $name, wrong password"                       password             "$1"
  ssh_accepted       "C1: ssh: $name logs in, password"                     password             "$1" "$2"
  ssh_wrong_password "C1: ssh: $name, wrong password, keyboard-interactive" keyboard-interactive "$1"
  ssh_accepted       "C1: ssh: $name logs in, keyboard-interactive"         keyboard-interactive "$1" "$2"
  ssh_accepted       "C1: ssh: local user logs in"                          password             bob  "local pw"
}
