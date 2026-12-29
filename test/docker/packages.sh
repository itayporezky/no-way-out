#!/usr/bin/env bash
# Brings packages into a "lab" of two containers that cannot reach anything else:
#
#   packages:  the real nginx, sshd and range-place, as images/setup.sh sets them up
#   ai:        the real pip and sshd, and the user 'agent'
#
# Outside are the real 'range' code and the real container with pip. Only AWS, PyPI and OSV
# are fake: 'docker exec' is the tunnel, and the Go test plays the other two. It also kills
# copies in the middle, at every step. At the end, a stand-in for an AI does the whole demo.
#
# Needs Docker and Go. Contacts no AWS service, and removes everything it made, except the
# container image with pip: 'range imports' uses it too.
set -euo pipefail
cd "$(dirname "$0")/../.."

name=no-way-out-packages-$$
work=$(mktemp -d)

clean_up() {
    # The label finds what this run made, and nothing else
    docker ps -aq --filter "label=$name" | xargs -r docker rm -f >/dev/null
    docker network ls -q --filter "label=$name" | xargs -r docker network rm >/dev/null
    docker image rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap clean_up EXIT
trap 'exit 130' INT TERM

die() {
    echo "FAILED: $*" >&2
    exit 1
}

# cut_out FROM TO FILE: the lines of images/setup.sh between these two, so that this test
# notices when somebody changes the image
cut_out() { sed -n "/$1/,/$2/p" images/setup.sh | sed '1d;$d' >"$3"; }
cut_out "00-range.conf <<'EOF'\$" '^EOF$' "$work/range.conf"
cut_out "^echo \"setup: the AI's user\"" '^echo "setup: boot"' "$work/packages-setup.sh"
if ! grep -q '^AllowUsers range$' "$work/range.conf" || ! grep -q /usr/local/sbin/range-place "$work/packages-setup.sh"; then
    die "images/setup.sh does not have these parts any more"
fi
# A dead login ends after 3 seconds and not after 45, so that the test for it is fast
grep -q '^ClientAliveInterval 15$' "$work/range.conf" || die "images/setup.sh keeps dead logins"
sed -i 's/^ClientAliveInterval 15$/ClientAliveInterval 1/' "$work/range.conf"

ssh-keygen -q -t ed25519 -N '' -C test-ca -f "$work/range-ca"
docker build --quiet --tag "$name" --file test/docker/packages.Dockerfile "$work" >/dev/null

docker network create --label "$name" --internal "$name" >/dev/null
# systemd needs these rights to start services
packages=$(docker run -d --label "$name" --network "$name" --env container=docker \
    --cgroupns private --security-opt writable-cgroups=true --security-opt apparmor=unconfined \
    --cap-add SYS_ADMIN --tmpfs /run "$name")
ai=$(docker run -d --label "$name" --network "$name" "$name" sleep 600)
address_of() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$1"; }
address=$(address_of "$packages")
ai_address=$(address_of "$ai")
# The seal test does this in a real lab
printf '%s\n' '[global]' "index-url = http://$address:8081/simple/" "trusted-host = $address" \
    'disable-pip-version-check = true' | docker exec -i "$ai" tee /etc/pip.conf >/dev/null

# Stands in for the aws command, which guest.Login calls for the signing key and the tunnel
mkdir "$work/bin"
cat >"$work/bin/aws" <<AWS
#!/bin/bash
case "\$*" in
"ssm get-parameter --name /no-way-out/ssh-ca "*) cat "$work/range-ca" ;;
"ec2-instance-connect open-tunnel "*" --private-ip-address $address") exec docker exec -i $packages /usr/sbin/sshd -i ;;
"ec2-instance-connect open-tunnel "*" --private-ip-address $ai_address") exec docker exec -i $ai /usr/sbin/sshd -i ;;
*) echo "fake aws: unexpected call: \$*" >&2; exit 1 ;;
esac
AWS
chmod 755 "$work/bin/aws"

for _ in {1..60}; do
    if docker exec "$ai" curl -s -o /dev/null "http://$address:8081/"; then break; fi
    sleep 0.5
done
for service in range-packages ssh; do
    docker exec "$packages" systemctl is-active --quiet "$service.service" || die "$service does not run"
done

# The container with pip must never run a package's code, also not a hostile one's
REAL_PIP=1 go test -count=1 -v -run '^TestRealPip$' ./internal/imports

export PACKAGES_BOX=$packages PACKAGES_ADDRESS=$address PACKAGES_AI=$ai PACKAGES_AI_ADDRESS=$ai_address
PATH=$work/bin:$PATH go test -count=1 -v -run '^TestPackages' ./cmd/range

# The commands of 'range ai', and then the whole way with a stand-in for the AI
go test -count=1 -v -run '^TestCommandsInDocker$' ./internal/driver
PATH=$work/bin:$PATH go test -count=1 -v -run '^TestAIInDocker$' ./cmd/range
