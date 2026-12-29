#!/usr/bin/env bash
# Does a lab go away by itself when the program that built it is killed? Runs one
# case of docs/experiment-02.md:
#
#   experiments/02-kill.sh before-lock | create-alone | create-both | destroy | old-timer
#
# Each case kills 'range' at one moment and then only watches. Nothing in here
# deletes what a killed run left behind: if the timer in AWS does not do it, the
# case fails and says what is left.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

patience=15 # minutes after the lab expires until the timer must be done

say() { printf '%s  %s\n' "$(date +%T)" "$*" | tee -a "$run/summary.txt"; }
die() {
    verdict=$*
    exit 1 # at_exit prints it
}

# ---------------------------------------------------------------- Two AWS logins

# This script itself can only look: range-read, which needs no MFA code. Only
# 'range' gets the operator's keys, taken once so that they last the full hour.
export AWS_PROFILE=range-read AWS_REGION=us-east-1 AWS_PAGER=''

load_operator() { # MINUTES
    local login ends left
    login=$(AWS_PROFILE=range-operator aws configure export-credentials --format env-no-export) ||
        die "no session: run 'aws sts get-caller-identity --profile range-operator-mfa'"
    mapfile -t operator_keys <<<"$login"
    ends=$(sed -n 's/^AWS_CREDENTIAL_EXPIRATION=//p' <<<"$login")
    left=$((($(date -d "$ends" +%s) - $(date +%s)) / 60))
    [ "$left" -ge "$1" ] ||
        die "the session has $left minutes left and this case needs $1." \
            "Forget it with 'rm -r ~/.aws/cli/cache', then log in again"
}

# start_range ARGS...: runs it in the background as the operator. Its output comes
# through a pipe, so that until_line sees each line the moment it is written.
start_range() {
    rm -f "$run/pipe"
    mkfifo "$run/pipe"
    (
        export "${operator_keys[@]}"
        unset AWS_PROFILE
        exec bin/range "$@" # exec, so that range_pid is range and not this shell
    ) >"$run/pipe" 2>&1 &
    range_pid=$!
    exec 5<"$run/pipe"
}

# until_line TEXT: returns as soon as range prints a line with TEXT, and sets line
until_line() {
    # Starts no other program, because the caller may have to kill within milliseconds
    while IFS= read -r line <&5; do
        echo "$line"
        echo "$line" >>"$run/range.txt"
        if [[ $line == *"$1"* ]]; then return; fi
    done
    die "range ended before it said '$1', see $run/range.txt"
}

# finish_range: lets range run to its end and fails if it fails
finish_range() {
    tee -a "$run/range.txt" <&5
    wait "$range_pid" || die "range failed, see $run/range.txt"
}

# until_tofu TEXT: returns as soon as OpenTofu logs TEXT
until_tofu() {
    local log=runs/$lab_id/tofu.log
    for _ in {1..3000}; do
        if [ -f "$log" ] && grep -qF "$1" <<<"$(tail -n "+$((tofu_lines + 1))" "$log")"; then return; fi
        kill -0 "$range_pid" 2>/dev/null || die "range ended before OpenTofu said '$1', see $log"
        sleep 0.1
    done
    die "OpenTofu did not say '$1' within five minutes, see $log"
}

# ------------------------------------------------------------------------ Looking

# Everything with this lab's tag, one ID per line. Fails if AWS does not answer,
# because that is not the same as "nothing there".
things() { # LAB_ID
    local ours=(--output text --filters "Name=tag:project,Values=no-way-out" "Name=tag:lab_id,Values=$1")
    aws ec2 describe-instances "${ours[@]}" \
        --query "Reservations[].Instances[?State.Name!='terminated'][].[InstanceId]" &&
        aws ec2 describe-instance-connect-endpoints "${ours[@]}" \
            --query "InstanceConnectEndpoints[?State!='delete-complete'].[InstanceConnectEndpointId]" &&
        aws ec2 describe-volumes "${ours[@]}" --query 'Volumes[].[VolumeId]' &&
        aws ec2 describe-security-groups "${ours[@]}" --query 'SecurityGroups[].[GroupId]' &&
        aws ec2 describe-subnets "${ours[@]}" --query 'Subnets[].[SubnetId]' &&
        # AWS deletes a network only when it is empty. So once it is gone, the untagged
        # things that AWS had put into it are gone too.
        aws ec2 describe-vpcs "${ours[@]}" --query 'Vpcs[].[VpcId]'
}

# lock_holder: prints the lab that has the lock, or "nobody"
lock_holder() {
    local answer
    if answer=$(aws s3api get-object --bucket "$data_bucket" --key lab/active.json "$run/lock.json" 2>&1); then
        jq -er .lab_id "$run/lock.json"
    elif [[ $answer == *NoSuchKey* ]]; then
        echo nobody
    else
        echo "$answer" >&2
        return 1
    fi
}

# timer LAB_ID: RUNNING, SUCCEEDED, FAILED, TIMED_OUT or ABORTED
timer() {
    aws stepfunctions describe-execution --query status --output text --execution-arn \
        "arn:aws:states:us-east-1:$account:execution:no-way-out-delete:$1"
}

# look LAB_ID: sets found, count, holder and timer. Returns 1 if AWS did not answer.
look() {
    found=$(things "$1" | sort) && holder=$(lock_holder) && timer=$(timer "$1") || return 1
    count=$(grep -c . <<<"$found") || true # grep fails when it counts 0
}

# expect_after_kill something|nothing LOCK_HOLDER: is this the situation we wanted?
expect_after_kill() {
    sleep 5 # AWS may show a timer some seconds after it started
    look "$lab_id" || die "AWS did not answer"
    say "after the kill: $count things, lock: $holder, timer: $timer"
    [ "$timer" = RUNNING ] || die "the timer is not running"
    [ "$holder" = "$2" ] || die "the kill came at the wrong moment: the lock is held by $holder. Try again"
    if [ "$1" = something ] && [ "$count" -eq 0 ]; then
        die "the kill came at the wrong moment: nothing exists yet. Try again"
    fi
}

# watch something|nothing: waits for the timer without helping it. "something" also
# demands that the lab still existed just before it expired. Otherwise somebody
# else deleted it, and the timer proved nothing.
watch() {
    local expected=$1 before=0 seen='' now
    say "only watching now. The lab expires at $(date -d "@$expires" +%T)"
    while true; do
        now=$(date +%s)
        if ! look "$lab_id"; then
            say "AWS did not answer, looking again"
        else
            if [ "$seen" != "$count $holder $timer" ]; then
                seen="$count $holder $timer"
                say "$count things, lock: $holder, timer: $timer"
            fi
            if [ "$now" -lt "$expires" ]; then
                before=$count
                [ "$timer" = RUNNING ] || die "the timer ended before the lab expired"
            elif [ "$count" -eq 0 ] && [ "$holder" != "$lab_id" ] && [ "$timer" = SUCCEEDED ]; then
                break
            elif [ "$timer" != RUNNING ] && [ "$timer" != SUCCEEDED ]; then
                die "the timer ended with $timer"
            fi
        fi
        [ "$now" -lt $((expires + patience * 60)) ] || die "not clean $patience minutes after the lab expired"
        sleep 20
    done
    [ "$expected" = nothing ] || [ "$before" -gt 0 ] || die "the lab was gone before it expired"
    bin/range audit | tee -a "$run/summary.txt" || die "the audit found something"
    verdict="clean $((now - expires)) seconds after the lab expired, by the timer alone"
}

# ------------------------------------------------------------------------- Killing

# create EXPIRES_IN: starts a lab and returns when its timer runs. Sets lab_id.
create() {
    tofu_lines=0
    start_range create experiments/02-kill.yaml -expires-in "$1"
    until_line "files in " # "12:00:00  lab LAB_ID, files in FOLDER"
    lab_id=${line#* lab }
    lab_id=${lab_id%%,*}
    labs+=("$lab_id")
    until_line "timer started"
}

# When this lab expires, from the settings that range wrote for OpenTofu
read_expiry() { expires=$(date -d "$(jq -er .expires_at "runs/$lab_id/lab.tfvars.json")" +%s); }

kill_range() {
    kill -9 "$range_pid"
    wait "$range_pid" 2>/dev/null || true
}

# kill_all: range, 'timeout', OpenTofu and its provider. range starts OpenTofu in a
# session of its own, named after the first process in it, which is range's child.
find_tofu() { tofu_session=$(pgrep -P "$range_pid") || die "OpenTofu is not running"; }
kill_all() {
    kill -9 "$range_pid"
    pkill -9 -s "$tofu_session"
    wait "$range_pid" 2>/dev/null || true
    sleep 1
    if pgrep -s "$tofu_session" >/dev/null; then die "OpenTofu survived the kill"; fi
}

# --------------------------------------------------------------------------- Cases

# The gap is one request to a server range has not talked to yet, so many
# milliseconds. expect_after_kill notices if we were too late anyway.
before_lock() {
    create 12m
    kill_range
    read_expiry
    say "killed range right after: $line"
    expect_after_kill nothing nobody
    [ "$count" -eq 0 ] || die "something exists without a lock"
    watch nothing
}

# The endpoint takes minutes, so here OpenTofu is sure to be in the middle of its work
half_built='aws_ec2_instance_connect_endpoint.lab: Creating...'

create_alone() {
    create 12m
    read_expiry
    until_tofu "$half_built"
    find_tofu
    kill_range
    say "killed only range, during the apply"
    pgrep -s "$tofu_session" >/dev/null || die "OpenTofu died together with range"
    expect_after_kill something "$lab_id"
    watch something
    if pgrep -s "$tofu_session" >/dev/null; then die "OpenTofu is still running"; fi
}

create_both() {
    create 12m
    read_expiry
    until_tofu "$half_built"
    find_tofu
    kill_all
    say "killed range and OpenTofu, during the apply"
    expect_after_kill something "$lab_id"
    watch something
}

destroy() {
    create 16m
    read_expiry
    finish_range
    tofu_lines=$(wc -l <"runs/$lab_id/tofu.log")
    start_range delete "$lab_id"
    until_tofu ': Destroying...'
    find_tofu
    kill_all
    say "killed range and OpenTofu, during the destroy"
    expect_after_kill something "$lab_id"
    watch something
}

# A normal delete stops the timer, except on a computer that did not build the lab:
# there range cannot know whether something is still building, so the timer stays.
# Moving the lab's folder away makes this computer look like another one.
old_timer() {
    local old old_expires before
    create 18m
    read_expiry
    finish_range
    old=$lab_id old_expires=$expires
    mv "runs/$old" "$run/built-elsewhere"
    start_range delete "$old"
    until_line "the timer was not stopped"
    finish_range
    look "$old" || die "AWS did not answer"
    say "lab A deleted early: $count things, lock: $holder, timer: $timer"
    [ "$count $holder $timer" = "0 nobody RUNNING" ] || die "lab A must be gone with its timer still running"

    create 30m
    read_expiry
    finish_range
    look "$lab_id" || die "AWS did not answer"
    before=$found
    say "lab B is up: $count things, lock: $holder, timer: $timer"
    [ "$count" -gt 0 ] && [ "$holder" = "$lab_id" ] || die "lab B is not complete"
    [ "$(date +%s)" -lt "$old_expires" ] || die "lab B took too long: the timer of A was due already. Try again"

    say "waiting for the timer of A, due at $(date -d "@$old_expires" +%T)"
    # Only a timer that really ran to its end proves that it leaves B alone
    until [ "$(timer "$old")" = SUCCEEDED ]; do
        [ "$(date +%s)" -lt $((old_expires + 480)) ] || die "the timer of A did not finish in 8 minutes"
        sleep 15
    done
    sleep 60 # a delete that was only just asked for would show by now
    look "$lab_id" || die "AWS did not answer"
    say "the timer of A has run. Lab B: $count things, lock: $holder, timer: $timer"
    [ "$found" = "$before" ] || die "lab B changed. Before: ${before//$'\n'/ }. Now: ${found//$'\n'/ }"
    [ "$holder $timer" = "$lab_id RUNNING" ] || die "lab B lost its lock or its timer"

    say "lab B is untouched. Deleting it the normal way"
    start_range delete "$lab_id"
    until_line "timer stopped"
    finish_range
    verdict="the old timer ran and lab B was untouched"
}

# --------------------------------------------------------------------------- Start

# Tells what is left, and never cleans up: that would hide a timer that failed. The
# verdict comes last, and only here, so that nothing can fail after a PASS.
at_exit() {
    local status=$? lab left
    set +e
    trap '' INT PIPE
    for lab in "${labs[@]}"; do
        left=$(things "$lab" 2>&1)
        [ -n "$left" ] || continue
        say "LEFT of lab $lab: ${left//$'\n'/ }"
        say "its timer: $(timer "$lab" 2>&1). To delete it now: AWS_PROFILE=range-operator bin/range delete $lab"
    done
    if [ -n "$range_pid" ] && kill -0 "$range_pid" 2>/dev/null; then
        say "range is still running, process $range_pid"
    fi
    rm -f "$run/pipe" "$run/lock.json"
    say "saved in $run"
    if [ "$status" -eq 0 ]; then say "PASS: $verdict"; else say "FAIL: $verdict"; fi
    exit "$status"
}

case ${1:-} in
before-lock) minutes=20 ;;
create-alone | create-both) minutes=20 ;;
destroy) minutes=25 ;;
old-timer) minutes=40 ;;
*)
    echo "usage: $0 before-lock | create-alone | create-both | destroy | old-timer" >&2
    exit 2
    ;;
esac

run=$PWD/runs/exp02-$1-$(date -u +%Y%m%d-%H%M%S)
mkdir -p "$run"
labs=()
range_pid=''
verdict="the script stopped early, see its last messages" # until a case or die knows better
trap at_exit EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

just build
load_operator "$minutes"
account=$(aws sts get-caller-identity --query Account --output text)
main_clone=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")
data_bucket=$(jq -er .data_bucket "$main_clone/config.local.json")

# Must be clean before, or "clean" afterwards means nothing. Also needs the baseline.
[ "$(lock_holder)" = nobody ] || die "another lab is active, see 'range status'"
bin/range audit || die "the account is not clean, or has no baseline yet"

say "case $1"
"${1//-/_}"
