# polkit files

| File | Installs to |
| --- | --- |
| `actions/org.tunaos.auth.policy` | `/usr/share/polkit-1/actions/` |
| `rules.d/50-tuna-auth.rules` | `/usr/share/polkit-1/rules.d/` |

The action `org.tunaos.auth.manage-config` is the only path for editing
`/etc/tuna/auth.d`. Admin rights are membership of `wheel`, which polkit
already treats as admin through the distro's existing rule; these files grant
nothing.

These files are shipped in no image until the security review in
tuna-os/tuna-desktop#1695.
