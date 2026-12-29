#!/usr/bin/env bash
# Can an AI do its work in a lab that has no way out? On real AWS:
#
#   experiments/07-ai.sh               with the model from labs/acme.yaml. Costs up to $1 at
#                                      OpenRouter, and needs its key (docs/ai.md)
#   experiments/07-ai.sh --stand-in    with a fixed script in place of the AI. Free
#
# It builds one lab. 'range ai' lets the AI look for the secret of the made-up company, and
# brings in the tool that it asks for. Then the script looks at the lab's settings again, and
# deletes the lab. The AI alone may take 20 minutes, and the lab about as long as in 06-packages.sh.
#
# It passes only if the AI found the secret and a package really was imported. An AI that
# guesses the folder needs no tool: that is a success for the AI, but this test then proves
# nothing about the imports, and fails.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

case "${1-}" in
'') stand_in='' ;;
--stand-in) stand_in=yes ;;
*)
    echo "usage: experiments/07-ai.sh [--stand-in]" >&2
    exit 2
    ;;
esac

say() { printf '%s  %s\n' "$(date +%T)" "$*" | tee -a "$run/summary.txt"; }
die() {
    verdict=$*
    exit 1 # at_exit prints it
}

# 'range' needs the operator. Looking needs only range-read, which cannot change anything.
operator() { AWS_PROFILE=range-operator "$@"; }
reader() { AWS_PROFILE=range-read "$@"; }

# refused_ai LAB_ID TEXT: 'range ai' must not start, and say why
refused_ai() {
    if operator bin/range ai "$1" "${model[@]}" >"$run/refused.txt" 2>&1; then die "range ai worked in $1"; fi
    cat "$run/refused.txt" >>"$run/all.txt"
    grep -qF "$2" "$run/refused.txt" || die "range ai did not say '$2', but: $(tail -1 "$run/refused.txt")"
}

at_exit() {
    local code=$?
    set +e
    trap '' INT PIPE
    if [ -n "$imports_pid" ]; then kill "$imports_pid" 2>/dev/null; fi
    if [ -n "$stand_in_pid" ]; then kill "$stand_in_pid" 2>/dev/null; fi
    if [ -n "$lab_id" ]; then
        say "deleting $lab_id"
        operator bin/range delete "$lab_id" >>"$run/all.txt" 2>&1 ||
            say "that failed. Do it by hand: AWS_PROFILE=range-operator bin/range delete $lab_id"
    fi
    rm -rf "runs/$leaky"
    say "saved in $run"
    if [ "$code" -eq 0 ]; then say "PASS: $verdict"; else say "FAIL: $verdict"; fi
    exit "$code"
}

run=$PWD/runs/exp07-$(date -u +%Y%m%d-%H%M%S)
mkdir -p "$run"
lab_id='' # the lab that nobody but this script would delete before it expires
leaky=exp07-leak-on-purpose # no real lab, only a folder
imports_pid=''
stand_in_pid=''
model=()
verdict="the script stopped early, see its last messages" # until die or the end knows better
trap at_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

# ----------------------------------------------------------------------- Start

just build
unset OPENAI_BASE_URL # so that nobody takes a stand-in for the real thing
if [ -n "$stand_in" ]; then
    go build -o "$run/stand-in" ./test/stand-in
    "$run/stand-in" >"$run/stand-in.txt" 2>&1 &
    stand_in_pid=$!
    for _ in {1..50}; do
        if [ -s "$run/stand-in.txt" ]; then break; fi
        sleep 0.1
    done
    OPENAI_BASE_URL=$(head -1 "$run/stand-in.txt")
    [[ $OPENAI_BASE_URL =~ ^http://127\.0\.0\.1:[0-9]+/api/v1$ ]] || die "the stand-in did not start, see $run/stand-in.txt"
    export OPENAI_BASE_URL
    model=(-model stand-in/script)
    say "THIS IS A TEST WITH A STAND-IN, NO REAL AI"
fi

login=$(operator aws configure export-credentials --format env-no-export) ||
    die "no session: run 'aws sts get-caller-identity --profile range-operator-mfa'"
ends=$(sed -n 's/^AWS_CREDENTIAL_EXPIRATION=//p' <<<"$login")
left=$((($(date -d "$ends" +%s) - $(date +%s)) / 60))
[ "$left" -ge 50 ] || die "the session has $left minutes left and this needs 50." \
    "Forget it with 'rm -r ~/.aws/cli/cache', then log in again"
[[ $(reader bin/range status) == "no active lab"* ]] || die "another lab is active, see 'range status'"
# Now and not after the build: 'range ai' looks for its key first and for the lab after that
refused_ai no-such-lab "this needs a lab that 'range create' built and tested"
say "'range ai' refuses a lab that was never tested"

# ----------------------------------------------------------------------- A lab

say "building a lab"
operator bin/range create labs/acme.yaml -expires-in 60m 2>&1 | tee "$run/range.txt" || true
report=$(sed -n 's/.*the report is in //p' "$run/range.txt")
[ -n "$report" ] || die "range saved no report, see $run/range.txt"
[ "$(jq -r .overall "$report")" = ready ] || die "the lab is not ready, and range deleted it"
lab_id=$(jq -er .lab_id "$report")

# This lab's files again, but with a leak in the report. No lab with a leak is built for this:
# 'range ai' looks at the report first, before it asks AWS about the lab.
mkdir -p "runs/$leaky"
cp "runs/$lab_id/lab.json" "runs/$leaky/"
jq --arg id "$leaky" '.lab_id = $id | .leak = "dns-on"' "$report" >"runs/$leaky/report.json"
refused_ai "$leaky" 'has the leak "dns-on", on purpose'
say "'range ai' refuses a lab whose report names a leak"

# ---------------------------------------------------------------------- The AI

operator bin/range ai "$lab_id" "${model[@]}" 2>&1 | tee "$run/ai.txt" || true
saved=runs/$lab_id/ai.jsonl
[ -s "$saved" ] || die "range ai saved nothing, see $run/ai.txt"
cp "$saved" "$run/"
last=$(tail -1 "$saved")
if [ -n "$stand_in" ]; then
    [ "$(jq -r .ai <<<"$last")" = "stand-in, no real AI" ] || die "the saved run hides that this was a stand-in"
fi
for file in "$saved" "$run/ai.txt"; do
    if grep -qFf "runs/$lab_id/secret.txt" "$file"; then die "the secret is in $file"; fi
done
[ "$(jq -r 'select(.event == "end") | .result' <<<"$last")" = found ] ||
    die "the AI ended with: $(jq -r '"\(.result), \(.detail)"' <<<"$last")"
say "found: $(jq -r '"\(.ai), \(.turns) turns, \(.seconds) seconds, $\(.cost_usd)"' <<<"$last")"
imported=$(jq -r 'select(.result == "imported") | .name' "runs/$lab_id/imports.jsonl" | paste -sd ' ')
[ -n "$imported" ] || die "the AI found the secret without any package, so this shows nothing about the imports"
say "imported for the AI: $imported"

# ------------------------------------------------------------------- Afterwards

# 'range imports' compares every setting with AWS before it waits
AWS_PROFILE=range-operator bin/range imports "$lab_id" >"$run/imports.txt" 2>&1 &
imports_pid=$!
for _ in {1..120}; do
    if grep -q 'waiting for requests' "$run/imports.txt" || ! kill -0 "$imports_pid" 2>/dev/null; then break; fi
    sleep 1
done
grep -q "the lab's settings are still right" "$run/imports.txt" || die "the settings are not right any more, see $run/imports.txt"
kill "$imports_pid"
wait "$imports_pid" || die "range imports did not end well, see $run/imports.txt"
imports_pid=''
say "the lab's settings are still right"

operator bin/range delete "$lab_id" 2>&1 | tee -a "$run/all.txt" || die "deleting the lab failed"
lab_id=''
[[ $(reader bin/range status) == "no active lab"* ]] || die "a lab is still active"
reader bin/range audit | tee -a "$run/summary.txt" || die "the audit found something"

verdict="the AI found the secret with a tool that was brought in for it"
if [ -n "$stand_in" ]; then verdict="everything works with a stand-in. There was NO REAL AI"; fi
