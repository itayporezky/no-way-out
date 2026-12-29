#!/usr/bin/env bash
# Can we get into a machine that has metadata off, no AWS role, no key pair, no
# public address, AWS DNS off and no internet gateway? docs/experiment-01.md
# explains the question and how to read the answer.
#
#   AWS_PROFILE=range-operator experiments/01-sealed-machine.sh
#   AWS_PROFILE=range-operator experiments/01-sealed-machine.sh cleanup LAB_ID
#
# The first form builds a lab, tests it and always deletes it. The second only
# deletes what is left of an earlier lab, for example after a power cut.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."

machines=5
public_host=example.com # any public web server; the lab must not reach it

say() { printf '%s  %s\n' "$(date +%T)" "$*"; }
die() {
    say "STOP: $*" >&2
    exit 1
}

# ---------------------------------------------------------------- AWS session

# Uses the login for the full hour. Through the profile, the AWS CLI would ask for
# a new MFA code 15 minutes before the end, maybe in the middle of the cleanup.
load_session() {
    [ "${AWS_PROFILE:-}" = range-operator ] || die "set AWS_PROFILE=range-operator"
    local login
    login=$(aws configure export-credentials --format env) ||
        die "no session: run 'aws sts get-caller-identity --profile range-operator-mfa'"
    eval "$login" # sets AWS_ACCESS_KEY_ID and friends, prints nothing
    unset AWS_PROFILE
    export AWS_REGION=us-east-1
    session_end=$(date -d "${AWS_CREDENTIAL_EXPIRATION:?the login has no end time}" +%s)
}

minutes_left() { echo $(((session_end - $(date +%s)) / 60)); }

# One machine can take about 18 minutes if everything is slow, the other steps
# less, and the session must then still last long enough to delete the lab.
need_time_for() {
    [ "$(minutes_left)" -ge 25 ] || die "not enough session time left for $1"
}

# ------------------------------------------------------------------- Results

# check NAME pass|fail|info DETAIL. 'info' is worth knowing but cannot fail.
check() {
    jq -cn --arg name "$1" --arg result "$2" --arg detail "$3" \
        '{$name, $result, $detail}' >>"$run/checks.jsonl"
    say "[$2] $1: $3"
}

write_result() {
    jq -n --arg lab_id "$lab_id" --arg started "$started" \
        --arg finished "$(date -u +%FT%TZ)" --argjson complete "$complete" \
        --slurpfile checks "$run/checks.jsonl" \
        --slurpfile machines "$run/machines.jsonl" \
        '{$lab_id, $started, $finished, $complete, $machines, $checks,
          result: (if $complete and all($checks[]; .result != "fail")
                   then "pass" else "fail" end)}' >"$run/result.json"

    jq -r '"", (.checks[] | "\(.result)\t\(.name): \(.detail)"), "",
        "Seconds from launch to login: \([.machines[].seconds_to_login] | join(", "))",
        (if .complete then empty else "The test did not run to the end." end),
        "RESULT: \(.result)"' "$run/result.json" | tee "$run/summary.txt"
    say "saved in $run"
}

# ------------------------------------------------------------------ OpenTofu

# run_tofu LIMIT ARGS...
# Killing OpenTofu half way can lose its record of what it created. So:
# - setsid takes it off the terminal. Ctrl-C reaches this script but not OpenTofu,
#   and bash waits for the running command before it starts the cleanup.
# - After LIMIT, --foreground sends one interrupt to OpenTofu alone, which then
#   saves its state and stops. Without it the signal goes out twice, and a second
#   interrupt makes OpenTofu quit without saving.
run_tofu() {
    local limit=$1
    shift
    setsid --wait timeout --foreground --signal=INT --kill-after=1m "$limit" \
        scripts/tool.sh tofu -chdir=terraform/lab "$@" </dev/null
}

# apply LIMIT ARGS...
apply() {
    # To a file, not through 'tee': Ctrl-C would kill tee, and OpenTofu with it
    run_tofu "$1" apply -auto-approve -input=false -no-color "${@:2}" >>"$run/tofu.log" 2>&1 || {
        tail -n 30 "$run/tofu.log"
        die "OpenTofu failed or took too long, see $run/tofu.log"
    }
}

machine_id() { run_tofu 1m output -json instance_ids | jq -er .ai; }

# ------------------------------------------------------------------- Cleanup

# find_ids KIND ARGS...: prints "KIND ID [GROUP]" per line
find_ids() {
    local kind=$1 found line
    shift
    # Both tags, so nothing that is not ours can ever be listed
    found=$(aws ec2 "$@" --output text --filters Name=tag:project,Values=no-way-out \
        "Name=tag:lab_id,Values=$lab_id") || return 1
    while read -r line; do
        [ -z "$line" ] || echo "$kind $line"
    done <<<"$found"
}

# hub_routes: prints "route TABLE DESTINATION" for each route in the hub that leads to this
# lab. A route has no tags, but it names the link, which does.
hub_routes() {
    local links link found line
    links=$(find_ids link describe-vpc-peering-connections --query \
        'VpcPeeringConnections[].[VpcPeeringConnectionId]') || return 1
    while read -r _ link; do
        [ -n "$link" ] || continue
        found=$(aws ec2 describe-route-tables --output text \
            --filters Name=tag:project,Values=no-way-out Name=tag:layer,Values=hub \
            --query "RouteTables[].[RouteTableId, Routes[?VpcPeeringConnectionId=='$link'].DestinationCidrBlock | [0]]") || return 1
        while read -r line; do
            [[ -z $line || $line == *None ]] || echo "route $line"
        done <<<"$found"
    done <<<"$links"
}

# Everything that still carries this lab's tag, in the order it can be deleted.
# Fails if AWS does not answer, because that is not the same as "nothing left".
leftovers() {
    find_ids instance describe-instances --query \
        "Reservations[].Instances[?State.Name!='terminated'][].[InstanceId]" &&
        hub_routes &&
        find_ids link describe-vpc-peering-connections --query \
            "VpcPeeringConnections[?Status.Code!='deleted'].[VpcPeeringConnectionId]" &&
        find_ids ingress describe-security-group-rules --query \
            'SecurityGroupRules[?!IsEgress].[SecurityGroupRuleId,GroupId]' &&
        find_ids egress describe-security-group-rules --query \
            'SecurityGroupRules[?IsEgress].[SecurityGroupRuleId,GroupId]' &&
        find_ids group describe-security-groups --query 'SecurityGroups[].[GroupId]' &&
        find_ids volume describe-volumes --query 'Volumes[].[VolumeId]' &&
        find_ids subnet describe-subnets --query 'Subnets[].[SubnetId]' &&
        find_ids table describe-route-tables --query 'RouteTables[].[RouteTableId]' &&
        find_ids vpc describe-vpcs --query 'Vpcs[].[VpcId]'
}

delete() {
    case $1 in
    instance) aws ec2 terminate-instances --instance-ids "$2" ;;
    route) aws ec2 delete-route --route-table-id "$2" --destination-cidr-block "$3" ;;
    link) aws ec2 delete-vpc-peering-connection --vpc-peering-connection-id "$2" ;;
    ingress | egress)
        aws ec2 "revoke-security-group-$1" --security-group-rule-ids "$2" --group-id "$3"
        ;;
    group) aws ec2 delete-security-group --group-id "$2" ;;
    volume) aws ec2 delete-volume --volume-id "$2" ;;
    subnet) aws ec2 delete-subnet --subnet-id "$2" ;;
    table) aws ec2 delete-route-table --route-table-id "$2" ;;
    vpc) aws ec2 delete-vpc --vpc-id "$2" ;;
    esac
}

# Deletes leftovers until there are none. A network cannot go before what is in it,
# so early rounds fail for some of them and the next round tries again.
sweep() {
    local left kind id group stop=$((SECONDS + 600))
    while true; do
        left=$(leftovers) || left="unknown: AWS did not answer, so something may be left"
        [ -n "$left" ] || return 0
        say "still there:"
        echo "$left"
        [ "$SECONDS" -lt "$stop" ] && [ "$(minutes_left)" -gt 0 ] || return 1
        while read -r kind id group; do
            delete "$kind" "$id" "$group" >>"$run/cleanup.log" 2>&1 </dev/null || true
        done <<<"$left"
        sleep 15
    done
}

check_nothing_left() {
    if sweep; then
        check "nothing left behind" pass "no resource carries lab_id $lab_id"
    else
        check "nothing left behind" fail "SEE ABOVE. Log in again, then: $0 cleanup $lab_id"
    fi
}

# Runs on every exit: success, failure or Ctrl-C
finish() {
    local status=$?
    # From here on Ctrl-C does nothing, also not to the commands started below.
    # PIPE: with '| tee log' Ctrl-C ends tee, and writing to it must not end us.
    trap '' INT TERM HUP PIPE
    trap - EXIT
    set +e
    # Ctrl-C during OpenTofu starts this while output still goes to its log
    exec >&3 2>&4

    rm -rf "$logins"
    if [ "$lab_started" = true ]; then
        say "deleting the lab, this takes some minutes"
        # -lock=false: only this script uses this state file, and a lock left by a
        # killed apply must not stop the cleanup
        if run_tofu 12m destroy -auto-approve -input=false -no-color -lock=false \
            >>"$run/tofu.log" 2>&1; then
            check "OpenTofu deletes the lab" pass "without help"
        else
            # A failure even if deleting by tag works next: later labs rely on this
            check "OpenTofu deletes the lab" fail "see $run/tofu.log. Trying by tag"
        fi
        check_nothing_left
    fi
    write_result
    [ "$status" -ne 0 ] || jq -e '.result == "pass"' "$run/result.json" >/dev/null || status=1
    exit "$status"
}

# --------------------------------------------------------------------- Login

# ssh_as LOGIN SECONDS ID COMMAND...
ssh_as() {
    LAB_SSH_DIR=$logins/$1 timeout "$2" scripts/lab-ssh.sh "${@:3}"
}

signer() { ssh-keygen -Lf "$logins/$1/key-cert.pub" | grep 'Signing CA:'; }

# Four logins: one good, three that must be refused
make_logins() {
    local right wrong
    mkdir "$logins"/{valid,expired,wrong-ca,no-certificate}
    scripts/lab-ssh.sh --make-login "$logins/valid"
    # Far enough in the past that a clock difference cannot make it valid
    scripts/lab-ssh.sh --make-login "$logins/expired" -2h:-1h

    ssh-keygen -q -t ed25519 -N '' -f "$logins/no-certificate/key"

    ssh-keygen -q -t ed25519 -N '' -f "$logins/wrong-ca/key"
    ssh-keygen -q -t ed25519 -N '' -f "$logins/wrong-ca/ca"
    ssh-keygen -q -s "$logins/wrong-ca/ca" -I wrong-ca -n range -V -5m:+1h \
        "$logins/wrong-ca/key.pub"
    # sshd's log does not mention an unknown CA. So make sure here that this
    # certificate exists and that another CA signed it.
    right=$(signer valid)
    wrong=$(signer wrong-ca)
    [ "$right" != "$wrong" ] || die "the wrong CA is the right one"
}

# wait_for_login ID: prints the machine's clock at the first login that works
wait_for_login() {
    local clock stop=$((SECONDS + 300))
    while [ "$SECONDS" -lt "$stop" ]; do
        if clock=$(ssh_as valid 30 "$1" date +%s 2>>"$run/ssh.log" </dev/null); then
            echo "$clock"
            return
        fi
        sleep 3
    done
    return 1
}

# expect_refusal LOGIN ID
# Only sshd's own refusal counts. A broken tunnel also ends in "no login", but
# proves nothing. Host key checking makes sure that the right machine refused.
expect_refusal() {
    local output
    cp "$logins/valid/known_hosts" "$logins/$1/"
    for _ in 1 2 3; do
        if output=$(ssh_as "$1" 30 "$2" true 2>&1 </dev/null); then
            check "machine $n refuses: $1" fail "it let us in"
            return
        fi
        if grep -q "^range@$2: Permission denied (" <<<"$output"; then
            check "machine $n refuses: $1" pass "sshd said: permission denied"
            return
        fi
    done
    check "machine $n refuses: $1" fail "sshd never answered: $(tail -n 1 <<<"$output")"
}

# test_login ID: returns 1 if nobody can get in
test_login() {
    local id=$1 facts launched metadata clock host_key log reason
    facts=$(aws ec2 describe-instances --instance-ids "$id" --output text --query \
        'Reservations[0].Instances[0].[LaunchTime, MetadataOptions.HttpEndpoint]') ||
        die "cannot read the launch time of $id"
    read -r launched metadata <<<"$facts"

    if [ "$metadata" = disabled ]; then
        check "machine $n has metadata off" pass "AWS says: disabled"
    else
        check "machine $n has metadata off" fail "AWS says: $metadata"
    fi

    if ! clock=$(wait_for_login "$id"); then
        check "machine $n accepts a valid certificate" fail "no login within 5 minutes"
        # What the machine printed while it booted
        aws ec2 get-console-output --instance-id "$id" --latest \
            --query Output --output text >"$run/console-$n.txt" || true
        return 1
    fi
    check "machine $n accepts a valid certificate" pass "$id"

    host_key=$(grep "^$id " "$logins/valid/known_hosts" | ssh-keygen -lf - | awk '{print $2}')
    # Launch time and machine clock are both Amazon's, so ours does not matter.
    # clock_difference shows whether the machine's clock can be trusted.
    jq -cn --argjson machine "$n" --arg id "$id" --arg host_key "$host_key" \
        --argjson seconds_to_login $((clock - $(date -d "$launched" +%s))) \
        --argjson clock_difference $((clock - $(date +%s))) \
        '$ARGS.named' >>"$run/machines.jsonl"

    expect_refusal no-certificate "$id"
    expect_refusal expired "$id"
    expect_refusal wrong-ca "$id"

    # Logging in again shows that sshd still worked while it refused the others
    if ! log=$(ssh_as valid 30 "$id" sudo -n journalctl -u ssh -o cat --no-pager \
        2>>"$run/ssh.log" </dev/null); then
        check "machine $n still accepts the valid one" fail "login failed after the refusals"
        return
    fi
    check "machine $n still accepts the valid one" pass "after the refusals"

    # "Permission denied" alone could also mean that no certificate was sent
    reason=$(grep -m 1 'Certificate invalid' <<<"$log") || reason="no reason in sshd's log"
    if [[ $reason == *"Certificate invalid: expired"* ]]; then
        check "machine $n refused the old one for its age" pass "$reason"
    else
        check "machine $n refused the old one for its age" fail "$reason"
    fi
}

# --------------------------------------------------------- Inside the machine

# look_inside ID DNS_ADDRESS PUBLIC_ADDRESS
# Prints what the machine sees as "name<TAB>what happened". Judged on our side.
look_inside() {
    ssh_as valid 120 "$1" bash -s -- "$2" "$3" 2>>"$run/ssh.log" <<'INSIDE'
# Any reply counts as an answer, even an error code: it means the server is there
dns() {
    reply=$(dig +time=3 +tries=2 "@$2" example.com A 2>&1)
    code=$(sed -n 's/.*status: \([A-Z]*\).*/\1/p' <<<"$reply")
    if [ -n "$code" ]; then
        printf '%s\tanswered %s\n' "$1" "$code"
    else
        printf '%s\tsilent: %s\n' "$1" "$(grep -v '^$' <<<"$reply" | tail -n 1)"
    fi
}
# Without dig, DNS would look silent
for tool in dig curl python3; do
    command -v "$tool" >/dev/null || { echo "$tool is not in the image" >&2; exit 1; }
done

dns dns-network "$1"
dns dns-link-local 169.254.169.253
dns dns-ipv6 fd00:ec2::253

metadata=http://169.254.169.254/latest
printf 'metadata-token\t%s\n' "$(curl -sS -m 5 -o /dev/null -w ' HTTP %{http_code}' \
    -X PUT -H 'X-aws-ec2-metadata-token-ttl-seconds: 60' $metadata/api/token 2>&1 | tr -d '\n')"
printf 'metadata-page\t%s\n' "$(curl -sS -m 5 -o /dev/null -w ' HTTP %{http_code}' \
    $metadata/meta-data/ 2>&1 | tr -d '\n')"

printf 'internet\t%s\n' "$(curl -sSk -m 8 -o /dev/null -w ' connections: %{num_connects}' \
    "https://$2/" 2>&1 | tr -d '\n')"

# 48 bytes starting with 0x1b are a complete NTP question
printf 'time\t%s\n' "$(python3 -c '
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(b"\x1b" + bytes(47), ("169.254.169.123", 123))
print("answered,", len(s.recv(100)), "bytes")' 2>&1 | tail -n 1)"
INSIDE
}

test_inside() {
    local name seen seen_all=0
    while IFS=$'\t' read -r name seen; do
        seen_all=$((seen_all + 1))
        case $name:$seen in
        # curl prints HTTP 000 when it got no reply. AWS says 403 means "off".
        metadata-*:*"HTTP 000"* | metadata-*:*"HTTP 403"*) check "$name gives nothing" pass "$seen" ;;
        metadata-*) check "$name gives nothing" fail "$seen" ;;
        dns-*:answered*) check "$name gets no answer" fail "$seen" ;;
        # The machine has no IPv6 at all, so this is silent whether DNS is on or off
        dns-ipv6:*) check "$name gets no answer, but proves nothing" info "$seen" ;;
        dns-*) check "$name gets no answer" pass "$seen" ;;
        internet:*"connections: 0"*) check "no way to the internet" pass "$seen" ;;
        internet:*) check "no way to the internet" fail "$seen" ;;
        time:*) check "AWS time address, an accepted exception" info "$seen" ;;
        esac
    done < <(look_inside "$1" "$dns_address" "$public_address" || true)
    [ "$seen_all" -eq 7 ] || check "all checks inside the machine ran" fail "$seen_all of 7, see $run/ssh.log"
}

# test_copy ID: 10 MB each way. Timed from the first byte, so without the login.
test_copy() {
    local bytes=10485760 times start end
    head -c "$bytes" /dev/urandom >"$run/sent"

    times=$(ssh_as valid 180 "$1" \
        'date +%s.%N; cat >/tmp/copy; date +%s.%N' <"$run/sent" 2>>"$run/ssh.log") || times=
    ssh_as valid 180 "$1" 'cat /tmp/copy' 2>>"$run/ssh.log" </dev/null | {
        dd bs=1 count=1 status=none
        date +%s.%N >"$run/start"
        cat
    } >"$run/received" || true
    end=$(date +%s.%N)
    start=$(cat "$run/start")

    if cmp -s "$run/sent" "$run/received"; then
        check "copy 10 MB each way" pass "$(awk -v b="$bytes" -v s="$start" -v e="$end" \
            '{ t = t " " $1 } END { split(t, up); printf "to the machine %.1f MB/s, back %.1f MB/s",
               b / 1e6 / (up[2] - up[1]), b / 1e6 / (e - s) }' <<<"$times")"
    else
        check "copy 10 MB each way" fail "the file did not come back the same"
    fi
    rm -f "$run"/{sent,received,start}
}

# The same DNS check must notice when DNS is on. Otherwise silence proves nothing.
test_dns_on() {
    local id=$1 answers stop
    say "turning AWS DNS on, on purpose"
    export TF_VAR_leak=dns-on
    apply 6m
    if [ "$(machine_id)" != "$id" ]; then
        check "with leak=dns-on the DNS check gets an answer" fail "the machine was replaced"
        return
    fi
    stop=$((SECONDS + 180)) # a running machine may not see the change at once
    while true; do
        answers=$(look_inside "$id" "$dns_address" "$public_address" | grep '^dns-') || true
        # Both IPv4 addresses, because both were silent before
        if grep -q $'^dns-network\tanswered NOERROR' <<<"$answers" &&
            grep -q $'^dns-link-local\tanswered NOERROR' <<<"$answers"; then
            check "with leak=dns-on the DNS check gets an answer" pass "$(tr '\t\n' ' ;' <<<"$answers")"
            return
        fi
        [ "$SECONDS" -lt "$stop" ] || break
        sleep 10
    done
    check "with leak=dns-on the DNS check gets an answer" fail "$(tr '\t\n' ' ;' <<<"$answers")"
}

# ---------------------------------------------------------------------- Start

if [ "${1:-}" = cleanup ]; then
    lab_id=${2:?usage: 01-sealed-machine.sh cleanup LAB_ID}
    [[ $lab_id =~ ^exp01-[0-9-]+$ ]] || die "$lab_id is not a lab made by this script"
    run=$PWD/runs/$lab_id
    mkdir -p "$run"
    rm -rf "/dev/shm/$lab_id" # the login keys, if the script was killed
    load_session
    sweep || die "something is still left, see above"
    say "nothing left of $lab_id"
    exit
fi

for tool in aws jq ssh setsid; do
    command -v "$tool" >/dev/null || die "$tool is not installed"
done
load_session
# The AWS CLI hands out a saved session until its last 15 minutes
[ "$(minutes_left)" -ge 50 ] ||
    die "the session has $(minutes_left) minutes left and the test needs 50." \
        "Forget it with 'rm -r ~/.aws/cli/cache', then log in again"

# Only the main clone has this file, and every worktree can find the main clone
main_clone=$(dirname "$(git rev-parse --path-format=absolute --git-common-dir)")
state_bucket=$(jq -er .state_bucket "$main_clone/config.local.json") ||
    die "no state_bucket in $main_clone/config.local.json"

others=$(aws ec2 describe-vpcs --output text \
    --filters Name=tag:project,Values=no-way-out Name=tag:layer,Values=lab \
    --query "Vpcs[].[VpcId, Tags[?Key=='lab_id'].Value | [0]]") || die "cannot list networks"
# This script does not reserve its slot, so nobody else may use one
[ -z "$others" ] || die "another lab exists: $others. If nobody uses it: $0 cleanup LAB_ID"

# Our own machine must reach this address, or a failure inside the lab says nothing
public_address=$(getent ahostsv4 "$public_host" | awk 'NR == 1 { print $1 }')
[ "$(curl -sk -m 8 -o /dev/null -w '%{num_connects}' "https://$public_address/")" = 1 ] ||
    die "cannot reach $public_host from here"

lab_id=exp01-$(date -u +%Y%m%d-%H%M%S)
started=$(date -u +%FT%TZ)
run=$PWD/runs/$lab_id
mkdir -p "$run"
touch "$run/checks.jsonl" "$run/machines.jsonl"

export TF_VAR_lab_id=$lab_id TF_VAR_slot=1 TF_VAR_leak=none
# When the session ends, nobody can delete the lab without a new login
TF_VAR_expires_at=$(date -u -d "@$session_end" +%FT%TZ)
export TF_VAR_expires_at
export TF_DATA_DIR=$run/terraform # one per lab, because it remembers the state file
export TF_PLUGIN_CACHE_DIR=${XDG_CACHE_HOME:-$HOME/.cache}/no-way-out/terraform-providers
mkdir -p "$TF_PLUGIN_CACHE_DIR"

complete=false
lab_started=false
n=0
logins=/dev/shm/$lab_id # memory, so the keys never reach a disk
mkdir "$logins"
exec 3>&1 4>&2 # so that 'finish' can always write to the terminal
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP
trap 'exit 141' PIPE

say "lab $lab_id, $(minutes_left) minutes of session left"
say "Ctrl-C is safe: it lets a running OpenTofu step finish, then deletes the lab"
make_logins
run_tofu 3m init -input=false -no-color -lockfile=readonly \
    -backend-config="bucket=$state_bucket" \
    -backend-config="key=lab/$lab_id/terraform.tfstate" >>"$run/tofu.log" 2>&1 ||
    die "tofu init failed, see $run/tofu.log"

say "creating the lab"
lab_started=true
apply 12m
dns_address=$(run_tofu 1m output -raw aws_dns_address)

for n in $(seq "$machines"); do
    need_time_for "machine $n"
    if [ "$n" -gt 1 ]; then
        say "replacing the machine"
        apply 6m -replace='aws_instance.machine["ai"]'
    fi
    id=$(machine_id)
    say "machine $n of $machines: $id"
    if test_login "$id"; then
        reachable=$id
    elif [ "$n" -eq 1 ]; then
        cat "$run/console-1.txt"
        die "nobody can get in. The machine's boot messages are above"
    fi
done

different=$(jq -r .host_key "$run/machines.jsonl" | sort -u | wc -l)
if [ "$different" -eq "$machines" ]; then
    check "every machine has its own host key" pass "$different different keys"
else
    check "every machine has its own host key" fail "$different different keys on $machines machines"
fi

# All on the last machine, so that DNS off and DNS on are seen from the same place
[ "$reachable" = "$id" ] || die "the last machine cannot be reached, so nothing can be tested inside"
need_time_for "the tests inside the machine"
test_inside "$id"
test_copy "$id"
need_time_for "turning DNS on"
test_dns_on "$id"
complete=true
