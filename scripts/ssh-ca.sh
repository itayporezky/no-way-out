#!/bin/bash
# Creates the key that signs SSH certificates for lab machines, and stores it
# encrypted in AWS Parameter Store. Run it once. It never replaces an existing
# key, because machines built from older images would refuse the new one.
set -euo pipefail

name=/no-way-out/ssh-ca

if [ "${AWS_PROFILE:-}" != range-admin ]; then
    echo "ssh-ca: run with AWS_PROFILE=range-admin, the only role that may store the key" >&2
    exit 1
fi
export AWS_REGION=us-east-1

# /dev/shm is memory, not a disk, and mktemp lets only this user in.
dir=$(mktemp -d /dev/shm/ssh-ca.XXXXXX)
trap 'rm -rf "$dir"' EXIT
trap 'exit 1' INT TERM HUP # an interrupted script must still reach the line above

ssh-keygen -q -t ed25519 -N '' -C no-way-out-ca -f "$dir/key"

# file:// makes the CLI read the key itself, so it is not in the process list.
# Without --overwrite, AWS refuses if the parameter already exists.
if ! aws ssm put-parameter --name "$name" --type SecureString --value "file://$dir/key" \
    --description "Signs SSH certificates for lab machines" \
    --tags Key=project,Value=no-way-out Key=layer,Value=bootstrap >/dev/null; then
    echo "ssh-ca: not stored. If $name already exists, there is nothing to do." >&2
    exit 1
fi

echo "ssh-ca: stored $name, public half: $(ssh-keygen -lf "$dir/key.pub")"
