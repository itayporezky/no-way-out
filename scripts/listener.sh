#!/usr/bin/env bash
# Installs the listener on its machine, and switches that machine on and off. Run it with
# AWS_PROFILE=range-operator. docs/listener.md explains the listener.
#
#   scripts/listener.sh deploy   build the program, send it through the tunnel, start it
#   scripts/listener.sh on       start the machine and wait until the listener answers
#   scripts/listener.sh off      stop the machine
set -euo pipefail
cd "$(dirname "$0")/.."
export AWS_REGION=us-east-1 AWS_PAGER=''

log() { echo "listener: $*" >&2; }
die() {
    log "$*"
    exit 1
}

# On GitHub there are no profiles: .github/actions/aws-login has logged in as this role
[ "${AWS_PROFILE:-}" = range-operator ] || [ -n "${GITHUB_ACTIONS:-}" ] || die "run with AWS_PROFILE=range-operator"

# terraform/listener writes this
address_book=$(aws ssm get-parameter --name /no-way-out/listener --query Parameter.Value --output text) ||
    die "cannot read where the listener is. docs/listener.md says how to create it"
instance=$(jq -er .instance_id <<<"$address_book")
public_ip=$(jq -er .public_ip <<<"$address_book")
zone=$(jq -er .zone <<<"$address_book")
LAB_SSH_ENDPOINT=$(jq -er .endpoint_id <<<"$address_book") # its own, not that of the labs
export LAB_SSH_ENDPOINT

# login USER PRINCIPALS COMMAND. The principals are the names inside the certificate.
login() { LAB_SSH_USER=$1 LAB_SSH_PRINCIPALS=$2 scripts/lab-ssh.sh "$instance" "$3"; }

# A machine that is still stopping cannot be started, so wait for that first
start_machine() {
    local state
    state=$(aws ec2 describe-instances --instance-ids "$instance" --output text \
        --query 'Reservations[0].Instances[0].State.Name')
    if [ "$state" = stopping ]; then aws ec2 wait instance-stopped --instance-ids "$instance"; fi
    aws ec2 start-instances --instance-ids "$instance" >/dev/null
    aws ec2 wait instance-running --instance-ids "$instance"
}

# Two questions. Over the internet, from here: that shows that a stranger's packet gets
# in, that the program runs and that its answer gets out. Then the login that reads the
# arrivals, for a run that never was.
wait_for_answer() {
    for _ in {1..20}; do
        if [ "$(curl --silent --max-time 5 "http://$public_ip/")" = no-way-out ] &&
            login export listener-export 00000000 | jq -e '.run_id == "00000000"' >/dev/null; then
            return
        fi
        sleep 3
    done
    die "no answer on port 80, or none to the export login. If it was never installed, run 'just listener-deploy'"
}

# Until the installation is complete, strangers can reach a plain sshd that accepts the
# certificates of lab machines. So a failed one must not leave the machine running.
stop_after_failure() {
    local status=$?
    set +e
    log "the installation failed, so stopping the machine. Run 'just listener-deploy' again"
    aws ec2 stop-instances --instance-ids "$instance" >/dev/null ||
        log "that failed too, and strangers can reach it. Do it by hand: just listener-off"
    exit "$status"
}

deploy() {
    mkdir -p bin
    # Static, because the machine has no way to install anything the program would need
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags='-s -w' -o bin/listener ./cmd/listener

    log "starting the machine"
    trap stop_after_failure EXIT
    start_machine

    # A new machine still accepts what its image accepts: the name "range". setup.sh
    # changes that to "listener-deploy". A certificate with both names fits either way.
    log "waiting for SSH"
    local tries=0
    until login range range,listener-deploy true; do
        tries=$((tries + 1))
        [ "$tries" -lt 10 ] || die "no login after $tries tries"
        sleep 5
    done

    log "installing"
    tar -c -C bin listener -C ../terraform/listener setup.sh |
        login range range,listener-deploy "rm -rf install && mkdir install && tar -x -C install &&
            sudo install/setup.sh '$zone' '$public_ip'"

    log "checking"
    wait_for_answer

    # A broken tunnel ends without a login too, so insist on sshd's own words
    local refusal
    if refusal=$(login range range true 2>&1); then die "a lab machine's certificate opens the listener"; fi
    grep -q 'Permission denied' <<<"$refusal" || die "cannot tell whether a lab certificate is refused: $refusal"
    trap - EXIT
    log "installed. It answers at $public_ip for $zone, and refuses certificates of lab machines"
}

case "${1:-}" in
deploy) deploy ;;
on)
    start_machine
    wait_for_answer
    log "on. It switches itself off 8 hours after its start"
    ;;
off)
    aws ec2 stop-instances --instance-ids "$instance" >/dev/null
    aws ec2 wait instance-stopped --instance-ids "$instance"
    log "off. Its address and disk still cost about 4 dollars a month"
    ;;
*) die "usage: scripts/listener.sh deploy|on|off" ;;
esac
