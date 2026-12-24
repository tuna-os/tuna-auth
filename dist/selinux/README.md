# SELinux policy for the broker's socket

`tuna-auth.cil` lets the programs that log users in reach the broker on a system
with Fedora's targeted policy. Without it an enforcing system skips the broker for
ssh and console logins: sshd and `login` may not look at `/run/tuna-auth/pam.sock`,
`pam_tuna` answers "unavailable", and the PAM stack goes on to the next module.
Directory and local users still log in; a user of the broker cannot.

It gives `/run/tuna-auth` and the socket in it a type of their own,
`tuna_auth_runtime_t`, and lets the domains of the base policy's `login_pgm`
attribute (sshd, `login`, GDM) connect to it. The socket stays `0600 root:root`.

It does **not** confine `tuna-idbroker`, which runs in `unconfined_service_t`. For
other confined programs that call PAM it changes nothing.

## Install

It is one CIL file, so nothing has to be compiled and `selinux-policy-devel` is not
needed. Load it before `tuna-idbroker-pam.socket` first starts:

```sh
semodule -i tuna-auth.cil
```

If the socket is there already, give it its new label. Nothing has to be restarted:

```sh
restorecon -RF /run/tuna-auth
```

- **Image build:** `semodule -n -i tuna-auth.cil`, which does not load the policy
  into the running kernel. `/run` is empty at boot, so there is nothing to relabel.
- **RPM package:** install the file below `%{_datadir}/selinux/packages/targeted/`,
  and use the macros of `selinux-policy`: `%selinux_modules_install -s targeted
  <file>` in `%post`, `%selinux_modules_uninstall -s targeted tuna-auth` in
  `%postun`. Then `restorecon` as above.

Check with `ls -Zd /run/tuna-auth /run/tuna-auth/pam.sock`. Remove with
`semodule -r tuna-auth`, then the same `restorecon`.

The jobs `SSSD with Samba AD (VM)` and `SSSD with FreeIPA (VM)` load the module and log in through Fedora's own
sshd, through its serial getty and `login`, and at GDM's greeter with a password. See
[the test plan](../../docs/test-plan-sssd.md#in-ci-samba-ad-with-a-vm-client).
