#!/bin/bash
# Stands in for the aws command in images/test/run.sh. Each "resource" is a file
# in $FAKE/KIND/. $SCENARIO says what goes wrong.
set -euo pipefail
call="$1 $2"
all="$*"

# Ctrl-C reaches every program in the terminal, so signal the whole process group
if [ "$SCENARIO" = "interrupt $2" ] && mkdir "$FAKE/interrupted" 2>/dev/null; then kill -INT 0; fi

if [ "$SCENARIO $2" = "expired create-image" ]; then touch "$FAKE/expired"; fi
if [ -e "$FAKE/expired" ]; then
    echo "ExpiredToken" >&2
    exit 255
fi

# build.sh must use the exported keys: the profile may stop and ask for an MFA code
if [ "$1" != configure ] && [ -n "${AWS_PROFILE:-}" ]; then
    echo "Enter MFA code" >&2
    exit 255
fi

add() {
    mkdir -p "$FAKE/$1"
    touch "$FAKE/$1/$2"
    echo "$2"
}

case $call in
"configure export-credentials")
    if [ "$SCENARIO" = "old session" ]; then left="30 minutes"; else left="1 hour"; fi
    echo "export AWS_CREDENTIAL_EXPIRATION=$(date -u -d "$left" +%FT%T+00:00)"
    ;;
"ssm get-parameter") cat "$FAKE/ca" ;;
"ec2 create-vpc") add vpcs vpc-1 ;;
"ec2 create-internet-gateway") add internet-gateways igw-1 ;;
"ec2 create-subnet") add subnets subnet-1 ;;
"ec2 create-route-table") add route-tables rtb-1 ;;
"ec2 create-security-group") add security-groups sg-1 ;;
"ec2 run-instances")
    # https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html
    data=${all#*--user-data } data=${data%% --tag-specifications*}
    size=$(wc -c <<<"$data")
    if [ "$size" -gt 16384 ]; then
        echo "user data is limited to 16384 bytes, not $size" >&2
        exit 254
    fi
    add instances i-1
    ;;
"ec2 create-image")
    add snapshots snap-1 >/dev/null
    add images ami-1
    ;;
"ec2 get-console-output")
    if [ "$SCENARIO" = "setup fails" ]; then echo "setup: FAILED: line 1"; fi
    ;;
"ec2 delete-vpc")
    # Like AWS, refuse while something is still inside
    if [ "$SCENARIO" = "vpc stays" ] || [ -n "$(find "$FAKE"/{instances,subnets,security-groups,route-tables,internet-gateways} -type f)" ]; then
        echo "DependencyViolation" >&2
        exit 254
    fi
    rm "$FAKE/vpcs/vpc-1"
    ;;
"ec2 terminate-instances" | "ec2 deregister-image" | "ec2 delete-"*)
    # The last argument is the ID. IDs of older builds have no file.
    echo "${all##* }" >>"$FAKE/deleted"
    find "$FAKE" -name "${all##* }" -delete
    ;;
"ec2 describe-instance-type-offerings") echo us-east-1a ;;
"ec2 describe-"*)
    case $all in
    *"--owners 099720109477"*) printf 'ami-ubuntu\t/dev/sda1\tubuntu-noble\n' ;;
    *"--owners self"*) echo old-build ;;
    *tag:build,Values=old-build*) echo "old-${2#describe-}" ;;
    *StateReason*)
        if [ "$SCENARIO" = "setup fails" ]; then
            printf 'running\tNone\n'
        else
            printf 'stopped\tClient.InstanceInitiatedShutdown\n'
        fi
        ;;
    *) ls "$FAKE/${2#describe-}" 2>/dev/null || true ;;
    esac
    ;;
esac
