#!/usr/bin/bash
# pam_tuna.so must export the six pam_sm_* functions and nothing else of
# its own, and must not link anything beyond libc, libpam and libgcc_s.
set -euo pipefail
TARGET=${CARGO_TARGET_DIR:-target}
cargo build -p pam_tuna --lib --release --locked
so="$TARGET/release/libpam_tuna.so"
want="pam_sm_acct_mgmt pam_sm_authenticate pam_sm_chauthtok pam_sm_close_session pam_sm_open_session pam_sm_setcred"
got=$(nm -D --defined-only "$so" | awk '$2 == "T" {print $3}' | sort | tr '\n' ' ' | sed 's/ $//')
if [ "$got" != "$want" ]; then
  echo "unexpected exports: $got"; exit 1
fi
libs=$(readelf -d "$so" | sed -n 's/.*(NEEDED).*\[\(.*\)\]/\1/p' | sort | tr '\n' ' ')
for l in $libs; do
  case "$l" in libc.so.*|libpam.so.*|libgcc_s.so.*|ld-linux*) ;; *) echo "unexpected dependency: $l"; exit 1;; esac
done
echo "exports: $got"; echo "needs: $libs"
