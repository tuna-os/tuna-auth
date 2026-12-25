# PAM stack sketches

Not installed by anything. They show where `pam_tuna.so` goes: first, so
that it answers "unknown user" at once for anyone who is not its own and a
failure for one of its own users is fatal; then `pam_sss` (when SSSD is
configured); then `pam_unix`.

- `tuna-only.example`: Tuna's own users and local users.
- `tuna-sssd.example`: Tuna's own users, an enterprise directory through
  SSSD, and local users.

## Web login at GDM on Fedora

GDM uses `/etc/pam.d/switchable-auth` (service `gdm-switchable-auth`) only
when `enable-switchable-authentication` is true for its greeter. On Fedora,
authselect sets that key and locks it: to false in its `local` profile, and
in `sssd` unless `with-switchable-auth` is selected. The greeter then uses
`gdm-password` without saying why. So the web login needs both:

1. The `pam_tuna` lines in the `switchable-auth` stack. authselect manages
   that file, so selecting or applying a profile can replace a hand edit.
2. The key set to true in the same dconf database as authselect's lock, in a
   file that sorts after `20-authselect`, for example
   `/etc/dconf/db/distro.d/99-tuna`, followed by `dconf update`:

   ```ini
   [org/gnome/login-screen]
   enable-switchable-authentication=true
   ```

   A value or lock in `gdm.d` does not beat that lock. This prints what the
   greeter reads:
   `DCONF_PROFILE=gdm gsettings get org.gnome.login-screen enable-switchable-authentication`

`tests/container/gdm-tuna.sh` completes a sign-in on Fedora 45 with GDM 51,
using this dconf override, the `pam_tuna` lines in `switchable-auth`, a mock
provider, and a local account created beforehand with a UID in the broker's
range. That account is required because the broker provisions no users yet.
The test's steps for a local password (`hsm_type = "soft"`) pass
([run 51838535437](https://github.com/tuna-os/tuna-auth/actions/runs/51838535437)):
it is set at a second sign-in, the session is locked, and the lock screen is
unlocked with it. Steps for a PIN (`hsm_type = "tpm"`, with a software TPM) set
a password and a PIN at a third sign-in and unlock with the PIN. They were added
after that run, so take the PIN prompts as not tested until the test has passed
with them ([#124](https://github.com/tuna-os/tuna-auth/issues/124)).

gnome-shell shows a prompt as the placeholder of its entry, and cuts off what
does not fit. The screenshots of that run show this for the enrolment prompts
("Set a local password of at …"), which hid the length rule and that an empty
answer skips. The broker's prompts for a new password or PIN are now at most 28
characters. The security key prompt at enrolment is still longer, and no test
has drawn it.

Known mismatch, from reading the source of gnome-shell 51.2 and its `gnome-51`
branch (51.0 and 51.1 do not have it): `_onAskQuestion()` in
`js/gdm/authPrompt.js` focuses the entry and only then swaps in the password
entry. After a typed user name, the first password prompt therefore has no key
focus, and typed keys are lost. At the greeter this should affect the prompt to
set a local password, and likely the offline sign-in's password prompt. A user
picked from the user list is not affected, and the test signs in that way. The
fix belongs in gnome-shell.

Not every local account can be picked. gnome-shell leaves locked accounts out of
the list, and AccountsService counts an account whose password field in
`/etc/shadow` starts with `!` as locked, as plain `useradd` leaves it. The test
creates its account with `useradd -p '*'`, which no password matches either.
