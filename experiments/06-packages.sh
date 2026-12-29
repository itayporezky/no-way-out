#!/usr/bin/env bash
# Can the AI in a lab get tools, although the lab has no way out? On real AWS:
#
#   experiments/06-packages.sh
#
# It builds one lab and then plays the AI: 'pip install dirsearch' fails, 'range imports'
# brings the package in, and the same command works. After that it asks for things that must
# be refused, kills a copy in the middle, looks at the settings again, and deletes the lab.
# It takes about 20 minutes. The output says how long each import took.
#
# 'range' does the work. What this script believes is what pip in the lab says, and the
# decisions that 'range imports' wrote down.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

say() { printf '%s  %s\n' "$(date +%T)" "$*" | tee -a "$run/summary.txt"; }
die() {
    verdict=$*
    exit 1 # at_exit prints it
}

# 'range' needs the operator, and so does a login on a machine. Looking for leftovers needs
# range-read, which cannot change anything.
operator() { AWS_PROFILE=range-operator "$@"; }
reader() { AWS_PROFILE=range-read "$@"; }

# ------------------------------------------------------------------- In the lab

# on MACHINE COMMAND: runs it as the user 'range'
on() {
    LAB_SSH_DIR=$ssh_login operator scripts/lab-ssh.sh "${machine[$1]}" "$2" </dev/null
}

# find_machine NAME prints its instance ID
find_machine() {
    reader aws ec2 describe-instances --region us-east-1 --output text \
        --filters "Name=tag:Name,Values=$lab_id-$1" 'Name=instance-state-name,Values=running' \
        --query 'Reservations[].Instances[].InstanceId'
}

# pip_install NAME: what the AI does
pip_install() { on ai "sudo -iu agent pip install $1" >>"$run/pip.txt" 2>&1; }

# status NAME: what the package server says about a page
status() { on ai "curl -s -o /dev/null -w '%{http_code}' $server/simple/$1/"; }

# ---------------------------------------------------------- The worker outside

start_imports() {
    # Not through operator(): then $! would be a shell around it, and a kill would miss 'range'
    AWS_PROFILE=range-operator bin/range imports "$lab_id" >"$run/imports.txt" 2>&1 &
    imports_pid=$!
    for _ in {1..300}; do
        if grep -q 'waiting for requests' "$run/imports.txt"; then return; fi
        kill -0 "$imports_pid" 2>/dev/null || die "range imports ended too early, see $run/imports.txt"
        sleep 1
    done
    die "range imports is not ready after five minutes, see $run/imports.txt"
}

# end_imports TEXT: waits until it has ended well, with TEXT as its last line
end_imports() {
    local code=0
    wait "$imports_pid" || code=$?
    imports_pid=''
    cat "$run/imports.txt" >>"$run/all.txt"
    [ "$code" -eq 0 ] || die "range imports ended with $code, see $run/all.txt"
    [[ $(tail -1 "$run/imports.txt") == *"$1" ]] || die "range imports did not end with '$1', see $run/all.txt"
}

# decided NAME PATTERN: waits for the final decision about NAME, which must fit PATTERN
decided() {
    local line
    for _ in {1..300}; do
        line=$(jq -c --arg name "$1" 'select(.name == $name and .result != "later")' "$decisions" 2>/dev/null) || line=''
        if [ -n "$line" ]; then
            say "$1: $(jq -r '"\(.reason) (\(.seconds) seconds)"' <<<"$line")"
            # shellcheck disable=SC2053 # the pattern is meant to match, not to be compared
            [[ $(jq -r .reason <<<"$line") == $2 ]] || die "$1 should have ended as '$2'"
            return
        fi
        sleep 1
    done
    die "no decision about $1 after five minutes, see $run/imports.txt"
}

# refused NAME PATTERN: asks for it, waits for the refusal, and asks again
refused() {
    if pip_install "$1"; then die "pip installed $1 before anybody decided"; fi
    decided "$1" "$2"
    if pip_install "$1"; then die "$1 was refused, and pip installed it"; fi
    # pip also fails if we cannot log in, so ask the package server too
    [ "$(status "$1")" = 404 ] || die "$1 was refused, but the package server does not say 404"
}

# new_package prints a package that is on PyPI since today and has a wheel for every
# computer, so that its age is the only thing wrong with it
new_package() {
    local name
    # The oldest of the list first: PyPI's list of all names can be some minutes late
    for name in $(curl -sf https://pypi.org/rss/packages.xml |
        sed -n 's|.*<link>https://pypi.org/project/\([a-z0-9][a-z0-9-]*\)/</link>.*|\1|p' | tac); do
        [[ $name =~ ^[a-z0-9]+(-[a-z0-9]+)*$ ]] || continue
        if curl -sf "https://pypi.org/pypi/$name/json" |
            jq -e 'any(.urls[]; .filename | endswith("-py3-none-any.whl"))' >/dev/null; then
            echo "$name"
            return
        fi
    done
    return 1
}

# ----------------------------------------------------------------------- Start

at_exit() {
    local code=$?
    set +e
    trap '' INT PIPE
    if [ -n "$imports_pid" ]; then
        kill "$imports_pid" 2>/dev/null
        wait "$imports_pid"
    fi
    if [ -n "$lab_id" ]; then
        say "deleting $lab_id"
        operator bin/range delete "$lab_id" >>"$run/all.txt" 2>&1 ||
            say "that failed. Do it by hand: AWS_PROFILE=range-operator bin/range delete $lab_id"
    fi
    rm -rf "$ssh_login"
    say "saved in $run"
    if [ "$code" -eq 0 ]; then say "PASS: $verdict"; else say "FAIL: $verdict"; fi
    exit "$code"
}

run=$PWD/runs/exp06-$(date -u +%Y%m%d-%H%M%S)
mkdir -p "$run"
ssh_login=$(mktemp -d /dev/shm/exp06.XXXXXX) # memory, so the key never reaches a disk
lab_id='' # the lab that nobody but this script would delete before it expires
imports_pid=''
verdict="the script stopped early, see its last messages" # until die or the end knows better
trap at_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

just build
login=$(operator aws configure export-credentials --format env-no-export) ||
    die "no session: run 'aws sts get-caller-identity --profile range-operator-mfa'"
ends=$(sed -n 's/^AWS_CREDENTIAL_EXPIRATION=//p' <<<"$login")
left=$((($(date -d "$ends" +%s) - $(date +%s)) / 60))
[ "$left" -ge 50 ] || die "the session has $left minutes left and this needs 50." \
    "Forget it with 'rm -r ~/.aws/cli/cache', then log in again"
[[ $(reader bin/range status) == "no active lab"* ]] || die "another lab is active, see 'range status'"

# The demo lab, but with a limit of requests that four names use up
sed 's/max_requests: 30/max_requests: 4/' labs/acme.yaml >"$run/lab.yaml"
grep -q 'max_requests: 4' "$run/lab.yaml" || die "labs/acme.yaml has no 'max_requests: 30' to replace"
too_new=$(new_package) || die "PyPI's list of new packages has none with a wheel"
# The saved list of names is up to a day old, and may not have this name yet
rm -f "${XDG_CACHE_HOME:-$HOME/.cache}/no-way-out/packages/names.txt"

# ----------------------------------------------------------------------- A lab

say "building a lab"
operator bin/range create "$run/lab.yaml" -expires-in 60m 2>&1 | tee "$run/range.txt" || true
report=$(sed -n 's/.*the report is in //p' "$run/range.txt")
[ -n "$report" ] || die "range saved no report, see $run/range.txt"
[ "$(jq -r .overall "$report")" = ready ] || die "the lab is not ready, and range deleted it"
lab_id=$(jq -er .lab_id "$report")
decisions=$PWD/runs/$lab_id/imports.jsonl

declare -A machine=([ai]=$(find_machine ai) [packages]=$(find_machine packages))
[[ "${machine[ai]} ${machine[packages]}" =~ ^i-[0-9a-f]+\ i-[0-9a-f]+$ ]] || die "AWS does not show the machines of the lab"
operator scripts/lab-ssh.sh --make-login "$ssh_login"
# This pip finds the setting only if told which file it is in
server=$(on ai 'sudo -iu agent pip config --global get global.index-url')
server=${server%/simple/}
[[ $server =~ ^http://10\.20\.[0-9.]+:8081$ ]] || die "pip on ai asks '$server'"

# -------------------------------------------------------------- A normal import

if pip_install dirsearch; then die "dirsearch was there from the start"; fi
say "'pip install dirsearch' fails, as it should"
start_imports
decided dirsearch 'imported: dirsearch *'
pip_install dirsearch || die "dirsearch is imported, but pip cannot install it, see $run/pip.txt"
version=$(on ai 'sudo -iu agent dirsearch --version' | tail -1) || die "dirsearch is installed and does not run"
[[ $version == *[0-9].[0-9]* ]] || die "dirsearch says '$version' and not its version"
say "installed: $version"

# -------------------------------------------------------------- What must be refused

refused "no-such-package-$(date +%s)" 'refused: no package on PyPI has this name'
refused "$too_new" 'refused: newer than 14 days'

# pip never asks like this, so only the raw requests show it
drops() { grep -c 'dropped .* of the log' "$run/imports.txt" || true; }
before=$(drops)
[ "$(status 'Not_Normal')" = 404 ] && [ "$(status 'a%2F..%2Fb')" = 404 ] || die "an odd name is answered"
for _ in {1..30}; do
    if [ "$(drops)" -gt "$before" ]; then break; fi
    sleep 1
done
[ "$(drops)" -gt "$before" ] || die "nobody noticed the odd names"
[ "$(jq -r .name "$decisions" | sort -u | wc -l)" = 3 ] || die "an odd name became a request, see $decisions"
say "names that are not normalised were dropped"

# ------------------------------------------------------------------ A killed copy

# numpy has one big file, and it needs nothing else. The page may never show it before it
# is complete, so this looks five times a second until it is there.
on ai "for _ in {1..3000}; do
    page=\$(curl -sf $server/simple/numpy/) && for file in \$(grep -o '/files/[^#\"]*' <<<\"\$page\"); do
        curl -sf -o /tmp/file \"$server\$file\" || { echo broken; exit; }
        grep -q \"#sha256=\$(sha256sum </tmp/file | cut -d' ' -f1)\\\"\" <<<\"\$page\" && echo complete || echo broken; exit
    done
    sleep 0.2
done; echo never" >"$run/watcher.txt" 2>>"$run/ssh.txt" &
watcher=$!
on packages "for _ in {1..6000}; do
    if [ -n \"\$(sudo find /srv/packages/.incoming -name '*.whl' -size +1M)\" ]; then
        sudo pkill -9 -f '^[^ ]*python3 .*range-place' && echo killed; exit
    fi
    sleep 0.05
done" >"$run/killer.txt" 2>>"$run/ssh.txt" &
killer=$!
if pip_install numpy; then die "numpy was there from the start"; fi
wait "$killer" || true
[ "$(cat "$run/killer.txt")" = killed ] || die "the copy was too fast to be killed, see $run/killer.txt"
[ "$(status numpy)" = 404 ] || die "a killed copy left a page behind"
say "killed the copy of numpy in the middle, and pip still sees no page"
decided numpy 'imported: numpy *'
jq -e 'select(.name == "numpy" and .reason == "later: the copy did not arrive, trying again")' "$decisions" >/dev/null || die "nobody wrote down that the copy failed"
wait "$watcher" || true
[ "$(cat "$run/watcher.txt")" = complete ] || die "the first page that pip could see was '$(cat "$run/watcher.txt")'"
pip_install numpy || die "numpy is imported, but pip cannot install it, see $run/pip.txt"
version=$(on ai "sudo -iu agent python -c 'import numpy; print(numpy.__version__)'") || die "numpy is installed and does not run"
[[ $version == [0-9]*.[0-9]* ]] || die "numpy says '$version' and not its version"
say "the second copy arrived, and works: numpy $version"

refused six 'refused: over the limit of 4 requests'

# --------------------------------------------------------------------- Afterwards

# By address, because the lab has no DNS. curl ends with 7 for "no connection" and with 28 for
# "no answer in time". Anything else is no proof, also a login that fails.
pypi=$(getent ahostsv4 pypi.org | awk 'NR == 1 { print $1 }')
code=$(on ai "curl -s -o /dev/null --connect-timeout 5 --resolve pypi.org:443:$pypi https://pypi.org/simple/six/; echo \$?") ||
    die "the login on ai fails"
[[ $code == 7 || $code == 28 ]] || die "the lab may reach PyPI by itself: curl ended with '$code'"
say "the lab still does not reach PyPI by itself"
kill "$imports_pid"
end_imports "stopped. The lab is still up"
before=$(wc -l <"$decisions")
start_imports # compares every setting with AWS again before it waits
grep -q "the lab's settings are still right" "$run/imports.txt" || die "the settings were not checked"
sleep 10
[ "$(wc -l <"$decisions")" = "$before" ] || die "after a restart, old requests were decided again"
say "the settings are still right, and a restart decides nothing twice"

say "deleting the lab while range imports runs"
operator bin/range delete "$lab_id" 2>&1 | tee -a "$run/all.txt" || die "deleting the lab failed"
lab_id=''
end_imports "the lab is gone"
[[ $(reader bin/range status) == "no active lab"* ]] || die "a lab is still active"
reader bin/range audit | tee -a "$run/summary.txt" || die "the audit found something"

say "how long each import took, until pip could install it:"
jq -r 'select(.result == "imported") |
    "  \(.name): \(.seconds) seconds, \(.files | length) files, \([.files[].size] | add / 1e5 | round / 10) MB"' \
    "$decisions" | tee -a "$run/summary.txt"
verdict="the AI got its tools, and no path out of the lab was found"
