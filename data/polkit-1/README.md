# polkit files

| File | Installs to |
| --- | --- |
| `actions/org.tunaos.auth.policy` | `/usr/share/polkit-1/actions/` |
| `rules.d/50-tuna-auth.rules` | `/usr/share/polkit-1/rules.d/` |

The action `org.tunaos.auth.manage-config` is the only path for editing
`/etc/tuna/auth.d`. Admin rights are membership of `wheel`, which polkit
already treats as admin through the distro's existing rule; these files grant
nothing.

The broker's own rule is apart, in
[`dist/polkit-1`](../../dist/polkit-1/rules.d/50-tuna-idbroker.rules), and
installs to `/usr/share/polkit-1/rules.d/` too. It lets the user
`tuna-idbroker` take one action, `org.freedesktop.login1.lock-sessions`, so
that the broker can lock the sessions of a user whom the identity provider
disabled. Without it logind refuses, and the broker logs that it could not lock.

These files are shipped in no image until the security review in
tuna-os/tuna-desktop#1695.
