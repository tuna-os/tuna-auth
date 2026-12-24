#!/bin/sh
# The review checklist (SECURITY.md) asks for at least an hour of fuzzing per
# target. Check that .github/workflows/fuzz.yml still gives that: one job per
# target in fuzz/Cargo.toml, 3600 s or more, inside the job time limit.
set -eu
cd "$(dirname "$0")/.."
wf=.github/workflows/fuzz.yml

fail() {
    echo "$wf: $*" >&2
    exit 1
}

targets=$(sed -n '/^\[\[bin\]\]/{n;s/^name = "\(.*\)"$/\1/p;}' fuzz/Cargo.toml | sort)
matrix=$(sed -n '/^ *target:$/,/^ *[a-z-]*:$/s/^ *- \([a-z0-9_]*\)$/\1/p' "$wf" | sort)
[ -n "$targets" ] || fail "no targets found in fuzz/Cargo.toml"
[ "$targets" = "$matrix" ] ||
    fail "the matrix targets differ from the [[bin]] names in fuzz/Cargo.toml"

seconds=$(sed -n 's/.*-max_total_time=\([0-9]*\).*/\1/p' "$wf")
minutes=$(sed -n 's/^ *timeout-minutes: \([0-9]*\)$/\1/p' "$wf")
[ "${seconds:-0}" -ge 3600 ] || fail "-max_total_time=${seconds:-unset}, need 3600 or more"
# 15 minutes to install the tools and build; 360 is the hosted runner's limit.
[ "${minutes:-0}" -ge $((seconds / 60 + 15)) ] && [ "$minutes" -le 360 ] ||
    fail "timeout-minutes=${minutes:-unset} does not fit a ${seconds} s run"
