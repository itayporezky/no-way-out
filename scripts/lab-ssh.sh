#!/usr/bin/env bash
# Opens SSH to a lab machine through the EC2 Instance Connect Endpoint in the hub, which all
# labs share:
#
#   scripts/lab-ssh.sh INSTANCE_ID [COMMAND...]
#
# Lab machines have no public address and no key pair. AWS checks our login and
# opens a tunnel to port 22; sshd then accepts only a certificate signed by our
# CA. Standard input and output pass through, so this also copies files:
#
#   scripts/lab-ssh.sh INSTANCE_ID 'cat > notes.txt' < notes.txt
#
# Each run makes its own key and certificate and deletes them at the end. To use
# one certificate for several runs, make it first and name its folder:
#
#   scripts/lab-ssh.sh --make-login DIR [VALIDITY]
#   LAB_SSH_DIR=DIR scripts/lab-ssh.sh INSTANCE_ID [COMMAND...]
#
# The listener has a tunnel endpoint of its own, and other users, who need other names in the
# certificate. For them, scripts/listener.sh sets LAB_SSH_ENDPOINT, LAB_SSH_USER and
# LAB_SSH_PRINCIPALS.
set -euo pipefail
umask 077 # the files below are for us only

export AWS_REGION=us-east-1

# make_login DIR VALIDITY: writes DIR/key and its certificate, DIR/key-cert.pub
make_login() {
    local dir=$1 validity=$2
    ssh-keygen -q -t ed25519 -N '' -C lab-ssh -f "$dir/key"

    # <( ) hands the CA key to ssh-keygen through a pipe, so it is never a file
    # here. 'clear' takes away every extra right, such as port forwarding.
    ssh-keygen -q -I lab-ssh -n "${LAB_SSH_PRINCIPALS:-range}" -V "$validity" -O clear -O permit-pty \
        -s <(aws ssm get-parameter --name /no-way-out/ssh-ca --with-decryption \
            --query Parameter.Value --output text) "$dir/key.pub"
}

# One hour, like an AWS session. The machine checks these times with its own
# clock, so the certificate starts five minutes ago in case that clock is behind.
validity=-5m:+1h

if [ "${1:-}" = --make-login ]; then
    make_login "${2:?usage: lab-ssh.sh --make-login DIR [VALIDITY]}" "${3:-$validity}"
    exit
fi

instance=${1:?usage: lab-ssh.sh INSTANCE_ID [COMMAND...]}
shift

# The hub and the lab are different networks, and then AWS opens a tunnel only to an address,
# not to an instance ID
address=$(aws ec2 describe-instances --instance-ids "$instance" --output text \
    --query 'Reservations[0].Instances[0].PrivateIpAddress')
[[ $address =~ ^[0-9.]+$ ]] || { echo "lab-ssh: $instance has no private address" >&2; exit 1; }

if [ -n "${LAB_SSH_ENDPOINT:-}" ]; then
    endpoint=$LAB_SSH_ENDPOINT
else
    # terraform/hub writes this
    endpoint=$(aws ssm get-parameter --name /no-way-out/hub --query Parameter.Value --output text |
        jq -er .endpoint_id)
fi

if [ -n "${LAB_SSH_DIR:-}" ]; then
    dir=$LAB_SSH_DIR
else
    # /dev/shm is memory, so the key never reaches a disk
    dir=$(mktemp -d /dev/shm/lab-ssh.XXXXXX)
    trap 'rm -rf "$dir"' EXIT
    make_login "$dir" "$validity"
fi

options=(
    -F none # skip our own ssh settings and the system's
    -i "$dir/key"
    -o IdentitiesOnly=yes # never offer other keys, from ~/.ssh or an agent
    -o IdentityAgent=none
    -o ClearAllForwardings=yes
    -o BatchMode=yes # fail instead of asking a question

    # Trust the host key we see first, then insist on it. The file is new for
    # each run. The instance ID stands in for the host name, because the next lab
    # in the same slot has the same addresses.
    -o StrictHostKeyChecking=accept-new
    -o UserKnownHostsFile="$dir/known_hosts"
    -o GlobalKnownHostsFile=none
    -o UpdateHostKeys=no

    # Give up on a tunnel that opens but leads nowhere, or that dies later
    -o ConnectTimeout=20
    -o ServerAliveInterval=15

    -o ProxyCommand="aws ec2-instance-connect open-tunnel --instance-connect-endpoint-id $endpoint --private-ip-address $address"
)

# Not exec: this shell must stay to delete the login afterwards
ssh "${options[@]}" -l "${LAB_SSH_USER:-range}" "$instance" "$@"
