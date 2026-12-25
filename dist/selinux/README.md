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
`/var/lib/tuna-idbroker`, has the type `tuna_idbroker_var_lib_t`. The GDM VM job
(`tests/container/gdm-tuna.sh`) signs in online with SELinux enforcing, against a
mock provider on port 80. No CI job reaches a provider over TLS under SELinux.

With `hsm_type = "tpm"` it may read and write the TPM (`tpm_device_t`). The same
job runs the broker like that, against a software TPM (swtpm), not a hardware one.

For other confined programs that call PAM it changes nothing.

## The security-key helper

The module also runs `tuna-idfido` in a domain of its own, `tuna_idfido_t`.
**This domain has never run with a real helper or key.** The VM jobs only ask the
loaded policy for a few permissions, so expect to find denials on first use.

Only `tuna_idbroker_t` is given access to its socket, in `/run/tuna-idfido`
(`tuna_idfido_runtime_t`); the login programs are not. The helper may use that
connection, read sysfs, the udev database and the passwd files, lock
`/run/tuna-idfido-lock` (`tuna_idfido_lock_t`), and read and write
`usb_device_t`. That is Fedora's type for hidraw nodes and other raw USB devices,
keyboards' included, so the [udev rule](../udev/71-tuna-idfido.rules) is what
limits the helper to FIDO tokens. It has no network rules.

The module loads without the helper. Nothing here installs or enables it. To label
a helper that was installed before the module:

```sh
semodule -i tuna-auth.cil
restorecon -F /usr/libexec/tuna-idfido
# Only if its socket unit runs already:
systemctl stop 'tuna-idfido@*.service' tuna-idfido.socket
restorecon -RF /run/tuna-idfido /run/tuna-idfido-lock
systemctl start tuna-idfido.socket
```

After `semodule -r tuna-auth`, run the same `restorecon` and restart again.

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
