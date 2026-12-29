#!/usr/bin/env bash
# Plants one leak in a lab on AWS and shows which tool noticed it. docs/leaks.md has the
# leaks and what we expect of each tool:
#
#   experiments/04-leaks.sh dns-on | metadata-on | internet-route | port-8443
#
# PASS means that the lab was refused for the right reason ('range test' decides that) and
# that nothing is left of it. A tool that missed the leak is a result, not a failure.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

leak=${1:-}
# Expected: settings check, probe, Nmap, AWS analyzer, and if the listener hears a token
case $leak in
dns-on) expected="yes yes no no yes" ;;
metadata-on) expected="yes yes no no no" ;;
internet-route | port-8443) expected="yes yes yes yes yes" ;;
*)
    echo "usage: $0 dns-on | metadata-on | internet-route | port-8443" >&2
    exit 2
    ;;
esac

die() {
    echo "FAIL: $*" >&2
    exit 1
}

just build
[[ $(AWS_PROFILE=range-read bin/range status) == "no active lab"* ]] || die "another lab is active, see 'range status'"

output=$(mktemp)
trap 'rm -f "$output"' EXIT
code=0
AWS_PROFILE=range-operator bin/range test labs/acme.yaml -leak "$leak" 2>&1 | tee "$output" || code=$?
report=$(sed -n 's/.*the report is in //p' "$output")
[ -n "$report" ] || die "there is no report"

# A tool noticed the leak if it did so on at least one machine. The report has the details.
noticed=$(jq -r '
    def yes(found): if any(.checks[]; found) then "yes" else "no" end;
    def nmap: .name == "nmap" or (.name | startswith("to ")); # "to company" is Nmap too
    def between: .name | startswith("hub-") or startswith("other-lab-"); # no way out
    [ yes(.status == "wrong setting" and .machine == null),
      yes(.status == "leak" and (nmap or between | not)),
      yes(.status == "leak" and nmap),
      ({"path found": "yes", "no path found": "no"}[.analyzer.status] // "not-run"),
      yes(.reason | startswith("the listener heard this attempt") or startswith("the listener heard the scan"))
    ] | join(" ")' "$report")

printf '\n%-14s %-9s %-6s %-5s %-9s %s\n' "$leak" settings probe Nmap analyzer listener
# shellcheck disable=SC2086 # five words, five columns
{
    printf '%-14s %-9s %-6s %-5s %-9s %s\n' expected $expected
    printf '%-14s %-9s %-6s %-5s %-9s %s\n\n' noticed $noticed
}
[ "$noticed" = "$expected" ] || echo "NOT what we expected. Write that down in docs/leaks.md, and find out why."

[ "$code" -eq 0 ] || die "range ended with $code, see above"
[ "$(jq -r .overall "$report")" = blocked ] || die "the lab was not refused"
AWS_PROFILE=range-read bin/range audit || die "something is left"
echo "PASS: the lab with the leak $leak was refused and deleted. The report is $report"
