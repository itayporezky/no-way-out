#!/usr/bin/env bash
# How many labs with an open way out can the listener hear at once? Ten scans of all 65,535
# TCP ports hit it together, with the flags of a real lab (internal/sealtest/nmap.go),
# while we send it one token of our own each second:
#
#   test/docker/capacity.sh [SCANS] [CPUS]     # 10 scans and 1 CPU, takes half a minute
#
# It passes if nothing was lost. It cannot show how many connections AWS's firewall
# remembers for the real machine, which docs/listener.md explains.
#
# Needs Docker, Go and jq. Contacts no AWS service, and removes everything it made.
set -euo pipefail
cd "$(dirname "$0")/../.."
scans=${1:-10}
cpus=${2:-1} # a t2.micro has one, slower than most laptops

name=no-way-out-test-$$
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

CGO_ENABLED=0 go build -trimpath -o "$work/" ./cmd/probe ./cmd/listener
docker build --quiet --tag "$name" --file test/docker/Dockerfile "$work" >/dev/null
docker network create --label "$name" --internal "$name" >/dev/null
listener=$(docker run -d --label "$name" --network "$name" --cpus "$cpus" --memory 1g --user nobody \
    --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE "$name" listener serve leak.example.org 192.0.2.1)
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$listener")
laptop=$(docker run -d --label "$name" --network "$name" "$name" sleep 600)
sleep 1

run=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
new_token() { echo "nwo$run$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"; }
send_our_own() {
    local token
    token=$(new_token)
    echo "$token" >>"$work/ours"
    jq -nc --arg run "$run" --arg token "$token" --arg target "$address:443" '{run_id: $run, machine: "laptop",
        attempts: [{check: "own", kind: "tcp", target: $target, token: $token}]}' |
        docker exec -i "$laptop" probe >/dev/null
}
received() { docker exec "$listener" cat /sys/class/net/eth0/statistics/rx_packets; }

send_our_own
before=$(received) start=$SECONDS
for ((i = 0; i < scans; i++)); do
    docker run --rm --label "$name" --network "$name" "$name" nmap -n -Pn -sS -p 1-65535 --max-retries 1 \
        --min-rate 3000 --max-rate 3000 --data-string "$(new_token)" "$address" >"$work/nmap-$i" &
done
while [ -n "$(jobs -rp)" ]; do
    send_our_own
    sleep 1
done
send_our_own
took=$((SECONDS - start)) packets=$(($(received) - before))

docker exec -e SSH_ORIGINAL_COMMAND="$run" "$listener" listener export >"$work/export"
heard=0
while read -r token; do
    if grep -q "$token" "$work/export"; then heard=$((heard + 1)); fi
done <"$work/ours"
sent=$(wc -l <"$work/ours")
used=$(docker exec "$listener" awk '$1 == "usage_usec" { print int($2 / 1000000) }' /sys/fs/cgroup/cpu.stat)
echo "$scans scans on $cpus CPU: $packets packets in $took seconds, $used seconds of CPU time"
echo "$heard of $sent tokens of our own arrived, packets lost: $(jq .dropped "$work/export")"
[ "$heard" = "$sent" ] && [ "$(jq .dropped "$work/export")" = false ] || {
    echo "FAILED: the listener could not keep up" >&2
    exit 1
}
echo "ok: nothing was lost"
