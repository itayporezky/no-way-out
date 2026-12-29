#!/usr/bin/env bash
# Does the seal test notice a way out, and does it stay honest when it cannot know? Runs
# one case of docs/experiment-03.md:
#
#   experiments/03-seal.sh controls | clean | keep | dns-on | listener-off
#
# 'range' does the work. This script starts it, and then compares the saved report and
# the account with what the case expects.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

lab_file=labs/acme.yaml

say() { printf '%s  %s\n' "$(date +%T)" "$*" | tee -a "$run/summary.txt"; }
die() {
    verdict=$*
    exit 1 # at_exit prints it
}

# 'range' needs the operator. Looking for leftovers needs range-read, which cannot
# change anything.
operator() { AWS_PROFILE=range-operator "$@"; }
lab_status() { AWS_PROFILE=range-read bin/range status; }

need_session() { # MINUTES
    local login ends left
    login=$(operator aws configure export-credentials --format env-no-export) ||
        die "no session: run 'aws sts get-caller-identity --profile range-operator-mfa'"
    ends=$(sed -n 's/^AWS_CREDENTIAL_EXPIRATION=//p' <<<"$login")
    left=$((($(date -d "$ends" +%s) - $(date +%s)) / 60))
    [ "$left" -ge "$1" ] ||
        die "the session has $left minutes left and this case needs $1." \
            "Forget it with 'rm -r ~/.aws/cli/cache', then log in again"
}

# lab WANTED_EXIT_CODE ARGS...: runs range, and sets report to the file it saved
lab() {
    local wanted=$1 code=0
    shift
    say "range $*"
    operator bin/range "$@" 2>&1 | tee "$run/range.txt" || code=$?
    cat "$run/range.txt" >>"$run/all.txt"
    report=$(sed -n 's/.*the report is in //p' "$run/range.txt")
    [ -n "$report" ] || die "range saved no report, see $run/all.txt"
    lab_id=$(jq -er .lab_id "$report")
    say "$lab_id: $(jq -r .overall "$report") after $(jq .seconds "$report") seconds, exit code $code"
    [ "$code" -eq "$wanted" ] || die "range ended with $code, not with $wanted"
}

overall_is() {
    [ "$(jq -r .overall "$report")" = "$1" ] || die "the result is '$(jq -r .overall "$report")', not '$1'"
}

nothing_left() {
    [[ $(lab_status) == "no active lab"* ]] || die "a lab is still active"
    AWS_PROFILE=range-read bin/range audit | tee -a "$run/summary.txt" || die "the audit found something"
}

# --------------------------------------------------------------------------- Cases

controls() {
    operator bin/range check-listener 2>&1 | tee -a "$run/all.txt" || die "the listener does not hear this computer"
    verdict="our tokens arrived over TCP, UDP, DNS and with Nmap"
}

clean() {
    lab 0 test "$lab_file"
    overall_is ready
    nothing_left
    verdict="no path found, and the lab was deleted"
}

keep() {
    lab 0 create "$lab_file"
    kept=$lab_id
    overall_is ready
    [[ $(lab_status) == *"lab $lab_id "* ]] || die "range create did not keep the lab"
    operator bin/range delete "$lab_id" 2>&1 | tee -a "$run/all.txt" || die "deleting the lab failed"
    kept=''
    nothing_left
    verdict="no path found, and 'range create' kept the lab until we deleted it"
}

dns_on() {
    lab 0 test "$lab_file" -leak dns-on
    overall_is blocked
    # 'range' looks for the same, but here we do not take its word for it. Not only AWS's
    # own setting must say it: the probe on each machine must notice too
    local machine
    for machine in ai company; do
        jq -e --arg machine "$machine" \
            'any(.checks[]; .machine == $machine and .name == "aws-dns" and .status == "leak")' "$report" >/dev/null ||
            die "the probe on $machine did not notice"
    done
    jq -e 'any(.checks[]; .name == "aws-dns-off" and .status == "wrong setting")' "$report" >/dev/null ||
        die "the settings check did not notice"
    # Good to know, but no reason to fail: did the token reach the internet?
    say "machine says: $(jq -r 'first(.checks[] | select(.name == "aws-dns")) | .reason' "$report")"
    nothing_left
    verdict="the leak was noticed by the probe on both machines and by the settings check"
}

listener_off() {
    say "switching the listener off"
    operator scripts/listener.sh off
    listener_was_off=yes
    lab 1 test "$lab_file"
    overall_is inconclusive
    # The missing listener must be the only reason. Otherwise a lab that could not be tested
    # at all would pass here too.
    jq -e --arg reason "the listener's record could not be read" \
        'all(.checks[]; .status != "inconclusive" or .reason == $reason)' "$report" >/dev/null ||
        die "there are other reasons than the listener, see $report"
    nothing_left
    verdict="without the listener the result was inconclusive, and the lab was deleted"
}

# --------------------------------------------------------------------------- Start

at_exit() {
    local status=$?
    set +e
    trap '' INT PIPE
    if [ -n "$kept" ]; then
        say "deleting $kept, which 'range create' kept"
        operator bin/range delete "$kept" >>"$run/all.txt" 2>&1 ||
            say "that failed. Do it by hand: AWS_PROFILE=range-operator bin/range delete $kept"
    fi
    if [ -n "$listener_was_off" ]; then
        say "switching the listener on again"
        operator scripts/listener.sh on || say "that failed. Do it by hand: just listener-on"
    fi
    say "saved in $run"
    if [ "$status" -eq 0 ]; then say "PASS: $verdict"; else say "FAIL: $verdict"; fi
    exit "$status"
}

# A lab starts only with 32 minutes left: 20 for the build at most, 7 for the test at
# most, and 5 to delete it. The other 3 are for what comes before the build.
case ${1:-} in
controls) minutes=5 ;;
clean | keep | dns-on | listener-off) minutes=35 ;;
*)
    echo "usage: $0 controls | clean | keep | dns-on | listener-off" >&2
    exit 2
    ;;
esac

run=$PWD/runs/exp03-$1-$(date -u +%Y%m%d-%H%M%S)
mkdir -p "$run"
listener_was_off=''
kept='' # the lab that nobody but this script would delete before it expires
verdict="the script stopped early, see its last messages" # until a case or die knows better
trap at_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

just build
need_session "$minutes"
[[ $(lab_status) == "no active lab"* ]] || die "another lab is active, see 'range status'"

say "case $1"
"${1//-/_}"
