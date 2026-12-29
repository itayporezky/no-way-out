#!/bin/bash
# Stands in for the aws command in test/docker/listener.sh. The "machine" is a container,
# and the "tunnel" is another container, inside the address range of the real endpoint.
set -euo pipefail

case "$1 $2 $*" in
"ssm get-parameter "*/no-way-out/listener*)
    echo '{"instance_id":"i-1","public_ip":"10.30.0.5","private_ip":"10.30.0.5","endpoint_id":"eice-1","zone":"leak.example.com"}'
    ;;
"ssm get-parameter "*/no-way-out/ssh-ca*) cat "$WORK/range-ca" ;;
"ec2-instance-connect open-tunnel "*"--instance-connect-endpoint-id eice-1 --private-ip-address 10.30.0.5") exec docker exec -i "$ENDPOINT" nc 10.30.0.5 22 ;;
"ec2 describe-instances "*PrivateIpAddress*) echo 10.30.0.5 ;;
"ec2 describe-instances "*) echo stopped ;;
"ec2 start-instances "*) docker start "$MACHINE" ;;
"ec2 stop-instances "*) docker stop "$MACHINE" ;;
"ec2 wait "*) ;;
*)
    echo "fake aws: unexpected call: $*" >&2
    exit 1
    ;;
esac
