#!/bin/bash
# Runs images/build.sh against a fake aws command, to prove that it cleans up
# after success, failure and Ctrl-C. Needs no AWS login and takes a few seconds.
set -euo pipefail
cd "$(dirname "$0")"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
ln -s "$PWD/fake-aws.sh" "$work/bin/aws"
ln -s /bin/true "$work/bin/sleep" # no waiting
ssh-keygen -q -t ed25519 -N '' -f "$work/ca"

# expect SCENARIO EXIT_CODE WHAT_IS_LEFT
expect() {
    export SCENARIO=$1 FAKE=$work/state
    rm -rf "$FAKE"
    mkdir -p "$FAKE"/{instances,subnets,security-groups,route-tables,internet-gateways}
    cp "$work/ca" "$FAKE/ca"

    local status=0 left
    # setsid gives it its own process group, so the fake Ctrl-C stops only this
    PATH=$work/bin:$PATH setsid --wait ../build.sh >"$work/out" 2>"$work/err" || status=$?
    left=$(cd "$FAKE" && find . -mindepth 2 -type f -printf '%f\n' | sort | xargs)
    if [ "$status" != "$2" ] || [ "$left" != "$3" ]; then
        cat "$work/err" >&2
        echo "FAILED '$1': exit code $status, want $2. Left over '$left', want '$3'" >&2
        exit 1
    fi
    echo "ok: $1"
}

expect "success" 0 "ami-1 snap-1"
[ "$(cat "$work/out")" = ami-1 ]
grep -qx old-images "$work/state/deleted"
grep -qx old-snapshots "$work/state/deleted"

expect "setup fails" 1 ""
for call in create-vpc wait run-instances create-image; do
    expect "interrupt $call" 130 ""
done

expect "vpc stays" 1 "ami-1 snap-1 vpc-1"
grep -q "STILL THERE.*vpc-1" "$work/err"
expect "expired" 1 "i-1 igw-1 rtb-1 sg-1 subnet-1 vpc-1"
grep -q "STILL THERE.*unknown" "$work/err"
