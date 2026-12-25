# SELinux policy for the broker

`tuna-auth.cil` lets the programs that log users in reach the broker on a system
with Fedora's targeted policy. Without it an enforcing system skips the broker for
ssh and console logins: sshd and `login` may not look at `/run/tuna-auth/pam.sock`,
`pam_tuna` answers "unavailable", and the PAM stack goes on to the next module.
Directory and local users still log in; a user of the broker cannot.

It gives `/run/tuna-auth` and the socket in it a type of their own,
`tuna_auth_runtime_t`, and lets the domains of the base policy's `login_pgm`
attribute (sshd, `login`, GDM) connect to it. The socket stays `0600 root:root`.

It also runs `tuna-idbroker` in a domain of its own, `tuna_idbroker_t`, so the
login programs get no access to the sockets of other services through this module.
The domain has what the broker does today: it reads `/etc`, writes to the journal,
answers on the socket from systemd, and reads `/etc/sssd` for the unit's
`--check-config`. It may also reach the system bus and send to logind, to lock
sessions ([`dist/polkit-1`](../polkit-1/rules.d/50-tuna-idbroker.rules) allows
that action).

For online sign-in it may resolve names, read the system trust store, and connect
by TCP to web ports (`http_port_t`, `http_cache_port_t`) and unreserved ports. A
provider on a reserved port of another type is refused. Its state directory,
`/var/lib/tuna-idbroker`, has the type `tuna_idbroker_var_lib_t`. No CI job signs
in online under SELinux yet: the VM jobs only ask the loaded policy for the main
permissions.

With `hsm_type = "tpm"` it may read and write the TPM (`tpm_device_t`). No CI job
runs the broker with a TPM under SELinux.

For other confined programs that call PAM it changes nothing.

## Install

It is one CIL file, so nothing has to be compiled and `selinux-policy-devel` is not
needed. Load it before `tuna-idbroker-pam.socket` first starts, and label the
broker if it is installed already:

```sh
semodule -i tuna-auth.cil
restorecon -F /usr/libexec/tuna-idbroker
# Only if the broker has run without the module:
restorecon -RF /var/lib/tuna-idbroker
```

systemd labels the listening socket when it creates it, from the label of the
binary. So if the socket unit runs already, make it anew:

```sh
systemctl stop tuna-idbroker.service tuna-idbroker-pam.socket
restorecon -RF /run/tuna-auth
systemctl start tuna-idbroker-pam.socket
```

- **Image build:** `semodule -n -i tuna-auth.cil`, which does not load the policy
  into the running kernel. If the broker is already installed in the image, then run
  `restorecon -F /usr/libexec/tuna-idbroker`; otherwise install the module before
  the broker. Without the label the broker runs in `unconfined_service_t`, and
  login programs cannot reach it. `/run` is empty at boot, so there is nothing to
  relabel there.
- **RPM package:** install the file below `%{_datadir}/selinux/packages/targeted/`,
  and use the macros of `selinux-policy`: `%selinux_modules_install -s targeted
  <file>` in `%post`, `%selinux_modules_uninstall -s targeted tuna-auth` in
  `%postun`. Then `restorecon` and restart as above.

Check with `ls -Zd /run/tuna-auth /run/tuna-auth/pam.sock` and, while the broker
runs, `ps -o label= -C tuna-idbroker`. Remove with `semodule -r tuna-auth`, then the
same `restorecon` of both and the same restart.

The jobs `SSSD with Samba AD (VM)` and `SSSD with FreeIPA (VM)` load the module and log in through Fedora's own
sshd, through its serial getty and `login`, and at GDM's greeter with a password. See
[the test plan](../../docs/test-plan-sssd.md#in-ci-samba-ad-with-a-vm-client).
