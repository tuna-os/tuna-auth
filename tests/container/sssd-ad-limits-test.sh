#!/usr/bin/bash
# sssd-ad.sh must end by itself, clean up and say why when a container
# blocks: the CI job's own limit would end it without any of that. Uses a stub
# engine and a stub cargo, so it needs neither podman nor a build.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/target/debug/examples"
touch "$tmp/target/debug/libpam_tuna.so" "$tmp/target/debug/tuna-idbroker" "$tmp/target/debug/examples/scripted_broker"
printf '#!/usr/bin/bash\n' >"$tmp/bin/cargo"
cat >"$tmp/bin/podman" <<'STUB'
#!/usr/bin/bash
echo "$*" >>"$STUB_CALLS"
case $1 in
  "$STUB_BLOCKS") [ "${2:-}" = -d ] || exec sleep 1000 ;;
  inspect) [[ $* == *Running* ]] && echo true || echo 192.0.2.1 ;;
  logs) echo "stub DC log" ;;
esac
STUB
chmod +x "$tmp/bin/"*

blocked() { # ENGINE_COMMAND MESSAGE
  local out=$tmp/$1.out calls=$tmp/$1.calls rc
  # To a file: a pipe would stay open for as long as a leftover process.
  PATH="$tmp/bin:$PATH" STUB_BLOCKS=$1 STUB_CALLS=$calls \
    SSSDTEST_DC_LIMIT=3 SSSDTEST_CLIENT_LIMIT=1 \
    timeout -k 5 50 tests/container/sssd-ad.sh "$tmp/target" >"$out" 2>&1; rc=$?
  # 2 is the script's own exit code; 124 is the limit above.
  if [ "$rc" -eq 2 ] && grep -q "$2" "$out" && grep -q "stub DC log" "$out" &&
    grep -q '^rm -f' "$calls" && grep -q '^network rm' "$calls"
  then echo "ok   a blocked '$1' ends the run"
  else echo "FAIL a blocked '$1' ends the run (exit $rc)"; sed 's/^/     /' "$out"; return 1; fi
}
blocked exec "domain controller did not come up" & exec_case=$!
blocked run "client did not finish" & run_case=$!
fail=0
wait "$exec_case" || fail=1
wait "$run_case" || fail=1
exit "$fail"
