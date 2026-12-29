#!/usr/bin/env bash
# Runs the real scripts/listener.sh and terraform/listener/setup.sh against a container
# with systemd and sshd in it, and a fake aws command. It shows who can log in to the
# listener, and that the program works inside its sandbox and after a restart.
#
# Needs Docker, Go, jq and curl. Contacts no AWS service, and removes everything it made.
set -euo pipefail
cd "$(dirname "$0")/../.."

name=no-way-out-test-$$
WORK=$(mktemp -d)
export WORK

clean_up() {
    # The label finds what this run made, and nothing else
    docker ps -aq --filter "label=$name" | xargs -r docker rm -f >/dev/null
    docker network ls -q --filter "label=$name" | xargs -r docker network rm >/dev/null
    docker image rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap clean_up EXIT
trap 'exit 130' INT TERM

ok() { echo "ok: $*"; }
die() {
    echo "FAILED: $*" >&2
    exit 1
}

mkdir "$WORK/bin"
ln -s "$PWD/test/docker/fake-aws.sh" "$WORK/bin/aws"
export PATH=$WORK/bin:$PATH AWS_PROFILE=range-operator
ssh-keygen -q -t ed25519 -N '' -f "$WORK/range-ca"
docker build --quiet --tag "$name" --file test/docker/machine.Dockerfile "$WORK" >/dev/null

# The same addresses as in terraform/listener/network.tf
docker network create --label "$name" --internal --subnet 10.30.0.0/24 "$name" >/dev/null
# systemd needs these rights to start services. The sandbox of the listener is its own.
MACHINE=$(docker run -d --label "$name" --network "$name" --ip 10.30.0.5 --env container=docker \
    --cgroupns private --security-opt writable-cgroups=true --security-opt apparmor=unconfined \
    --cap-add SYS_ADMIN --cap-add NET_ADMIN --tmpfs /run "$name")
ENDPOINT=$(docker run -d --label "$name" --network "$name" --ip 10.30.0.20 "$name" sleep 600)
stranger=$(docker run -d --label "$name" --network "$name" --ip 10.30.0.40 "$name" sleep 600)
export MACHINE ENDPOINT

login() { LAB_SSH_ENDPOINT=eice-1 LAB_SSH_USER=$1 LAB_SSH_PRINCIPALS=$2 scripts/lab-ssh.sh i-1 "$3" 2>&1; }

# refused USER PRINCIPALS: sshd itself must say no
refused() {
    local answer
    if answer=$(login "$1" "$2" 00000000); then die "a certificate for $2 opens $1"; fi
    [[ $answer == *"Permission denied"* ]] || die "no clear refusal for $2 as $1: $answer"
    ok "a certificate for $2 does not open $1"
}

echo "== first install"
scripts/listener.sh deploy
ok "installed"

echo "== who gets in"
refused range range           # a lab machine's login
refused export range
refused range listener-export # reading arrivals must not give a shell
refused export listener-deploy
refused root listener-deploy
[[ $(login export listener-export 'id; ls') == *"must be 8 characters"* ]] || die "the export login runs other commands"
ok "the export login runs nothing but the export"
if docker exec "$stranger" nc -z -w 3 10.30.0.5 22; then die "a stranger reaches sshd"; fi
ok "sshd is silent to everybody but the endpoint"

echo "== arrivals"
run=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
token=nwo$run$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
# Port 22 is the one that sshd refuses and the firewall lets in, so a leak there counts too
docker exec "$stranger" nmap -n -Pn -sS -p 22,8443 --max-retries 1 --data-string "$token" 10.30.0.5 >/dev/null
arrived=$(login export listener-export "$run" | grep '^{' | jq -c '[.arrivals[].port] | unique')
[ "$arrived" = '[22,8443]' ] || die "heard on $arrived, want 22 and 8443"
ok "a token on port 22 and one on a closed port are heard"

echo "== off and on"
scripts/listener.sh off
scripts/listener.sh on
refused range range
[[ $(login export listener-export "$run") == *$token* ]] || die "the arrivals are gone after a restart"
ok "it comes back by itself, with its arrivals"
[[ $(docker exec "$MACHINE" systemctl show range-poweroff.timer -p TimersMonotonic) == *"OnBootUSec=8h "* ]] ||
    die "the machine does not switch itself off after 8 hours"
ok "it switches itself off after 8 hours"

echo "== second install"
scripts/listener.sh deploy
[ "$(login export listener-export "$run" | grep '^{' | jq '.arrivals | length')" = 0 ] ||
    die "an install must start an empty record"
ok "a new version can be installed, and starts an empty record"
