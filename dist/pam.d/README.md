# PAM stack sketches

Not installed by anything. They show where `pam_tuna.so` goes: first, so
that it answers "unknown user" at once for anyone who is not its own and a
failure for one of its own users is fatal; then `pam_sss` (when SSSD is
configured); then `pam_unix`.

- `tuna-only.example`: Tuna's own users and local users.
- `tuna-sssd.example`: Tuna's own users, an enterprise directory through
  SSSD, and local users.
