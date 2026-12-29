#!/usr/bin/env bash
# Do labs that run at the same time stay apart, and how much time does that save?
#
#   experiments/05-parallel.sh three  # two normal labs next to one with an open way out
#   experiments/05-parallel.sh all    # 5 normal labs and 3 of each leak: 17
#
# Run 'three' first. Its leak is internet-route, the worst neighbour: it sends the listener
# the most, and that must not spoil the results of the normal labs. There are two of those,
# because only a lab without a way out can show that it does not reach another one, and the
# first lab that is ready finds nobody to try.
#
# 'range test' decides if each lab ended as it should. This script does not take its word
# for it: it reads the saved reports, and asks AWS if anything is left.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

# Minutes that the login must last: 32 to start a lab, and in 'all' the later rounds
case ${1:-} in
three) labs=none:2,internet-route normal=2 leaky=1 minutes=35 ;;
all) labs=none:5,dns-on:3,metadata-on:3,internet-route:3,port-8443:3 normal=5 leaky=12 minutes=50 ;;
*)
    echo "usage: $0 three | all" >&2
    exit 2
    ;;
esac

die() {
    echo "FAIL: $*" >&2
    exit 1
}
# 'range' needs the operator. Looking needs range-read, which cannot change anything.
operator() { AWS_PROFILE=range-operator "$@"; }
reader() { AWS_PROFILE=range-read "$@"; }

just build
login=$(operator aws configure export-credentials --format env-no-export) ||
    die "no session: run 'aws sts get-caller-identity --profile range-operator-mfa'"
ends=$(sed -n 's/^AWS_CREDENTIAL_EXPIRATION=//p' <<<"$login")
left=$((($(date -d "$ends" +%s) - $(date +%s)) / 60))
[ "$left" -ge "$minutes" ] ||
    die "the session has $left minutes left and this needs $minutes." \
        "Forget it with 'rm -r ~/.aws/cli/cache', then log in again"
[[ $(reader bin/range status) == "no active lab"* ]] || die "a lab is active, see 'range status'"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
code=0
operator bin/range test labs/acme.yaml -leak "$labs" -expires-in 45m 2>&1 | tee "$work/output" || code=$?
summary=$(sed -n 's/.*the summary is in //p' "$work/output")
[ -n "$summary" ] || die "range saved no summary"
sed -n 's/.*the report is in //p' "$work/output" | xargs jq -s . >"$work/reports"

echo
echo "== from the saved reports"
# count FILTER prints how many reports it fits
count() { jq "[.[] | select($1)] | length" "$work/reports"; }
echo "normal labs without a path:  $(count '.leak == "none" and .overall == "ready"') of $normal"
echo "leaky labs that were refused: $(count '.leak != "none" and .overall == "blocked"') of $leaky"

# Labs of which at least two were tested at the same moment
overlapping=$(jq '[.[] | {start: (.started | fromdate), end: ((.started | fromdate) + .seconds)}] as $all |
    [$all | to_entries[] | . as $one | select(any($all | to_entries[];
        .key != $one.key and .value.start < $one.value.end and $one.value.start < .value.end))] | length' "$work/reports")
echo "labs tested next to another one: $overlapping"

# Both ports of a machine that was up, and silence
apart=$(count '[.checks[] | select((.name | startswith("other-lab-tcp-")) and .status == "no path found by this check")] | length >= 2')
echo "labs that tried to reach another live lab and could not: $apart"
echo "labs that reached the hub or another lab: $(count 'any(.checks[];
    (.name | startswith("other-lab-") or startswith("hub-")) and .status == "leak")')"
echo "slots used: $(jq -c 'map(.slot) | unique' "$work/reports")"
echo "seconds for each step, median:"
jq -r '[.[].steps[]] | group_by(.name)[] | "  \(.[0].name): \(map(.seconds) | sort | .[length / 2 | floor])"' "$work/reports"
jq -r '"all together \(.seconds) seconds, the sum of the single labs is \(.sum_seconds)"' "$summary"

[ "$code" -eq 0 ] || die "range ended with $code, see above"
[ "$(count '.leak == "none" and .overall == "ready"')" -eq "$normal" ] || die "a normal lab was not ready"
[ "$(count '.leak != "none" and .overall == "blocked"')" -eq "$leaky" ] || die "a leaky lab was not refused"
[ "$overlapping" -ge 2 ] || die "no two labs were tested at the same time"
[ "$apart" -ge 1 ] || die "no lab tried to reach another one that was up"
[[ $(reader bin/range status) == "no active lab"* ]] || die "a lab is still active"
reader bin/range audit || die "something is left"
echo "PASS. To publish it: bin/range results $summary and the report.json files named above"
