#!/bin/bash
# Builds the base image for lab machines and prints its ID. Run it with
# AWS_PROFILE=range-operator (docs/images.md).
#
# It starts a stock Ubuntu machine in a temporary network, lets images/setup.sh
# set it up, and copies its disk into an image. Nobody logs in to the builder, so
# it needs no key pair. Everything temporary is deleted on success, failure and
# Ctrl-C. Only a killed script (kill -9, power cut) leaves things behind.
set -euo pipefail
cd "$(dirname "$0")"
export AWS_REGION=us-east-1 AWS_PAGER='' # no pager, which would wait for a key

build=$(date -u +%Y%m%d-%H%M%S)
time_limit=1200 # seconds. Must stay below the 60 minutes in setup.sh.
image_ready=no

log() { echo "build: $*" >&2; }

# Every resource gets these tags when it is created. "build" names this run, and
# the clean-up touches only what carries it.
tag() {
    echo "ResourceType=$1,Tags=[{Key=project,Value=no-way-out},{Key=layer,Value=image},{Key=image,Value=base},{Key=build,Value=$build}]"
}

# Creates one thing and prints its ID. Ctrl-C waits until AWS has answered, so the
# clean-up never misses something that was being created at that moment.
create() (
    trap '' INT TERM HUP
    aws ec2 "$@" --output text
)

# Lists what a build made: made BUILD KIND QUERY [EXTRA FILTER]
made() {
    aws ec2 "describe-$2" --query "$3" --output text --filters "Name=tag:project,Values=no-way-out" \
        "Name=tag:layer,Values=image" "Name=tag:build,Values=$1" "${@:4}"
}

machines() {
    made "$build" instances 'Reservations[].Instances[].InstanceId' \
        Name=instance-state-name,Values=pending,running,shutting-down,stopping,stopped
}

delete_image() { # BUILD
    for id in $(made "$1" images 'Images[].ImageId'); do
        log "deleting image $id"
        aws ec2 deregister-image --image-id "$id" >/dev/null
    done
    for id in $(made "$1" snapshots 'Snapshots[].SnapshotId'); do
        aws ec2 delete-snapshot --snapshot-id "$id"
    done
}

# The order matters: AWS refuses to delete a thing that another one still uses.
# The disk and the network card go together with the machine.
delete_temporary() {
    for id in $(machines); do
        aws ec2 terminate-instances --instance-ids "$id" >/dev/null
        aws ec2 wait instance-terminated --instance-ids "$id"
    done
    for id in $(made "$build" security-groups 'SecurityGroups[].GroupId'); do
        aws ec2 delete-security-group --group-id "$id" >/dev/null
    done
    for id in $(made "$build" subnets 'Subnets[].SubnetId'); do
        aws ec2 delete-subnet --subnet-id "$id"
    done
    for id in $(made "$build" route-tables 'RouteTables[].RouteTableId'); do
        aws ec2 delete-route-table --route-table-id "$id"
    done
    for id in $(made "$build" internet-gateways 'InternetGateways[].InternetGatewayId'); do
        for vpc in $(made "$build" vpcs 'Vpcs[].VpcId'); do
            aws ec2 detach-internet-gateway --internet-gateway-id "$id" --vpc-id "$vpc"
        done
        aws ec2 delete-internet-gateway --internet-gateway-id "$id"
    done
    for id in $(made "$build" vpcs 'Vpcs[].VpcId'); do
        aws ec2 delete-vpc --vpc-id "$id"
    done
    if [ "$image_ready" = no ]; then delete_image "$build"; fi
}

# Fails if any question to AWS fails, because then the answer is not "nothing"
leftovers() {
    machines &&
        made "$build" volumes 'Volumes[].VolumeId' &&
        made "$build" network-interfaces 'NetworkInterfaces[].NetworkInterfaceId' &&
        made "$build" security-groups 'SecurityGroups[].GroupId' &&
        made "$build" subnets 'Subnets[].SubnetId' &&
        made "$build" route-tables 'RouteTables[].RouteTableId' &&
        made "$build" internet-gateways 'InternetGateways[].InternetGatewayId' &&
        made "$build" vpcs 'Vpcs[].VpcId' &&
        if [ "$image_ready" = no ]; then
            made "$build" images 'Images[].ImageId' &&
                made "$build" snapshots 'Snapshots[].SnapshotId'
        fi
}

clean_up() {
    local status=$? left
    exec >&2 # standard output is only for the image ID
    trap - EXIT
    # A second Ctrl-C must not stop this. Nor must PIPE: with '| tee log', Ctrl-C
    # ends tee too, and the next message we write to it would end us.
    trap '' INT TERM HUP PIPE
    set +e # one failed delete must not stop the others
    log "cleaning up, this takes a minute or two"
    sleep 5 # AWS may need a moment to list what was created last
    for _ in {1..6}; do
        delete_temporary
        if ! left=$(leftovers); then
            left="unknown, AWS did not answer"
        elif [ -z "$left" ]; then
            log "nothing left over"
            exit "$status"
        fi
        sleep 10
    done
    log "STILL THERE, delete by hand (tag build=$build): $left"
    exit 1
}

console() { aws ec2 get-console-output --latest --instance-id "$builder" --query Output --output text; }

give_up() {
    log "$*. The end of the builder's console:"
    console | tail -n 40 >&2
    exit 1
}

# --- The AWS session

# Take the keys out of the profile and use them for their full hour. Through the
# profile, the AWS CLI would ask for a new MFA code 15 minutes before the end,
# maybe in the middle of the clean-up.
if [ "${AWS_PROFILE:-}" != range-operator ]; then
    log "run with AWS_PROFILE=range-operator"
    exit 1
fi
login=$(aws configure export-credentials --format env)
eval "$login" # sets AWS_ACCESS_KEY_ID and friends, prints nothing
unset AWS_PROFILE

# 20 minutes for setup, 10 for the image, and the rest for the clean-up
minutes_left=$((($(date -d "$AWS_CREDENTIAL_EXPIRATION" +%s) - $(date +%s)) / 60))
if [ "$minutes_left" -lt 45 ]; then
    log "the session has $minutes_left minutes left and a build can need 45." \
        "Forget it with 'rm -r ~/.aws/cli/cache', then log in again"
    exit 1
fi

# --- What we start from

# Only the public half of the key goes into the image. The private one passes
# through this pipe and is never written down.
if ! ca=$(aws ssm get-parameter --name /no-way-out/ssh-ca --with-decryption \
    --query Parameter.Value --output text | ssh-keygen -y -f /dev/stdin); then
    log "cannot read the SSH CA key. 'just ssh-ca' makes it, once"
    exit 1
fi
user_data=$(printf '#!/bin/bash\nCA_PUBLIC_KEY=%q\n' "$ca" && cat setup.sh)

# Anyone can publish an image with this name. 099720109477 is Canonical:
# https://documentation.ubuntu.com/aws/aws-how-to/instances/find-ubuntu-images/
newest=$(aws ec2 describe-images --owners 099720109477 --output text \
    --filters 'Name=name,Values=ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*' \
    --query 'sort_by(Images,&CreationDate)[-1].[ImageId,RootDeviceName,Name]')
read -r ubuntu root_device ubuntu_name <<<"$newest"
log "starting from $ubuntu_name"

# Not every zone has this machine size
zone=$(aws ec2 describe-instance-type-offerings --location-type availability-zone --output text \
    --filters Name=instance-type,Values=t3.small --query 'InstanceTypeOfferings[0].Location')

# --- A temporary network that only lets the builder out, to download packages

trap clean_up EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP
trap 'exit 141' PIPE

log "creating the network and the builder (tag build=$build)"
vpc=$(create create-vpc --cidr-block 10.98.0.0/24 --tag-specifications "$(tag vpc)" --query Vpc.VpcId)
aws ec2 wait vpc-available --vpc-ids "$vpc"
gateway=$(create create-internet-gateway --tag-specifications "$(tag internet-gateway)" \
    --query InternetGateway.InternetGatewayId)
aws ec2 attach-internet-gateway --internet-gateway-id "$gateway" --vpc-id "$vpc"
subnet=$(create create-subnet --vpc-id "$vpc" --cidr-block 10.98.0.0/28 --availability-zone "$zone" \
    --tag-specifications "$(tag subnet)" --query Subnet.SubnetId)
routes=$(create create-route-table --vpc-id "$vpc" --tag-specifications "$(tag route-table)" \
    --query RouteTable.RouteTableId)
aws ec2 create-route --route-table-id "$routes" --destination-cidr-block 0.0.0.0/0 \
    --gateway-id "$gateway" >/dev/null
aws ec2 associate-route-table --route-table-id "$routes" --subnet-id "$subnet" >/dev/null

# A new group lets nothing in and everything out. Leave only HTTP, which Ubuntu's
# package servers use. apt checks signatures, so it does not need HTTPS.
# Security groups never filter AWS DNS, so no rule is needed for it.
group=$(create create-security-group --vpc-id "$vpc" --group-name "image-builder-$build" \
    --description "Image builder: HTTP out only" --tag-specifications "$(tag security-group)" --query GroupId)
aws ec2 revoke-security-group-egress --group-id "$group" \
    --ip-permissions 'IpProtocol=-1,IpRanges=[{CidrIp=0.0.0.0/0}]' >/dev/null
aws ec2 authorize-security-group-egress --group-id "$group" \
    --ip-permissions 'IpProtocol=tcp,FromPort=80,ToPort=80,IpRanges=[{CidrIp=0.0.0.0/0}]' \
    --tag-specifications "$(tag security-group-rule)" >/dev/null

# --- The builder

# "stop" keeps the disk when the builder powers off. With "terminate", which lab
# machines use, the disk would be gone before we could copy it.
builder=$(create run-instances --image-id "$ubuntu" --instance-type t3.small \
    --subnet-id "$subnet" --security-group-ids "$group" --associate-public-ip-address \
    --instance-initiated-shutdown-behavior stop \
    --metadata-options HttpEndpoint=enabled,HttpTokens=required \
    --block-device-mappings "DeviceName=$root_device,Ebs={VolumeSize=8,VolumeType=gp3,DeleteOnTermination=true}" \
    --user-data "$user_data" \
    --tag-specifications "$(tag instance)" "$(tag volume)" "$(tag network-interface)" \
    --query 'Instances[0].InstanceId')

# setup.sh powers the machine off only after its last check, so "it switched
# itself off in time" means success. The console is only used to notice a failure
# early, because AWS does not promise to have its last lines.
log "waiting for setup on $builder, at most $((time_limit / 60)) minutes"
SECONDS=0
while true; do
    sleep 15
    state=$(aws ec2 describe-instances --instance-ids "$builder" --output text \
        --query 'Reservations[0].Instances[0].[State.Name,StateReason.Code]') || state=unknown
    # Checked after asking: if this laptop slept for an hour, the builder may have
    # been switched off by setup.sh's own 60-minute limit, which is not success.
    if [ "$SECONDS" -gt "$time_limit" ]; then give_up "setup took too long"; fi
    case $state in
    stopped*Client.InstanceInitiatedShutdown) break ;;
    stopped* | shutting-down* | terminated*) give_up "something else stopped the builder ($state)" ;;
    esac
    if grep -q 'setup: FAILED' <<<"$(console 2>/dev/null)"; then give_up "setup failed"; fi
done

# --- The image

log "setup took $SECONDS seconds, making the image"
image=$(create create-image --instance-id "$builder" --name "no-way-out-base-$build" \
    --description "From $ubuntu_name" \
    --tag-specifications "$(tag image)" "$(tag snapshot)" --query ImageId)
aws ec2 wait image-available --image-ids "$image"
image_ready=yes
log "the image is ready"
echo "$image"

# Keep this image and the one before it. Ctrl-C has to wait: between deleting an
# image and its snapshot, it would leave a snapshot that no later build looks for.
trap '' INT TERM HUP PIPE
for old in $(aws ec2 describe-images --owners self --output text \
    --filters Name=tag:project,Values=no-way-out Name=tag:layer,Values=image Name=tag:image,Values=base \
    --query "sort_by(Images,&CreationDate)[:-2].Tags[] | [?Key=='build'].Value"); do
    delete_image "$old"
done
