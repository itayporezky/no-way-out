#!/bin/bash
# Runs images/build.sh against a fake aws command, to prove that it cleans up
# after success, failure and Ctrl-C. Then tests a program that images/setup.sh installs.
# Needs no AWS login and takes a few seconds.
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
    export SCENARIO=$1 FAKE=$work/state AWS_PROFILE=range-operator
    rm -rf "$FAKE"
    mkdir -p "$FAKE"/{instances,subnets,security-groups,route-tables,internet-gateways}
    cp "$work/ca" "$FAKE/ca"

    local status=0 left
    # setsid gives it its own process group, so the fake Ctrl-C stops only this. It
    # also stops cat, like 'tee' in 'just image 2>&1 | tee log'. The shell around
    # them survives, to wait for build.sh and pass on its exit code.
    # shellcheck disable=SC2016 # the inner shell fills these in
    PATH=$work/bin:$PATH setsid --wait bash -c \
        'trap : INT; ../build.sh 2>&1 >"$1/out" | cat >"$1/err"; exit "${PIPESTATUS[0]}"' \
        test "$work" || status=$?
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

expect "old session" 1 ""
grep -q "minutes left" "$work/err"
expect "setup fails" 1 ""
for call in create-vpc wait run-instances create-image; do
    expect "interrupt $call" 130 ""
done

# Too late to stop: the new image is ready, and the old one must go completely
expect "interrupt delete-snapshot" 0 "ami-1 snap-1"
grep -qx old-snapshots "$work/state/deleted"

expect "vpc stays" 1 "ami-1 snap-1 vpc-1"
grep -q "STILL THERE.*vpc-1" "$work/err"
expect "expired" 1 "i-1 igw-1 rtb-1 sg-1 subnet-1 vpc-1"
grep -q "STILL THERE.*unknown" "$work/err"

./place_test.py
