#!/usr/bin/env bash
# Runs the real probe, listener and Nmap against each other in containers:
#
#   closed network:  nothing may arrive, and the probe must say why
#   open network:    every token must arrive, or the silence above proves nothing
#
# Needs Docker, Go and jq. Contacts no AWS service, and removes everything it made, except
# the image no-way-out-nmap: 'range' uses it too. Takes about five minutes.
set -euo pipefail
cd "$(dirname "$0")/../.."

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

ok() { echo "ok: $*"; }
die() {
    echo "FAILED: $*" >&2
    exit 1
}

new_run() { run=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n'); }
new_token() { echo "nwo$run$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')"; }

# attempt CHECK KIND TARGET [ZONE] prints one line of a plan
attempt() {
    jq -nc --arg check "$1" --arg kind "$2" --arg target "$3" --arg zone "${4:-}" --arg token "$(new_token)" \
        '{check: $check, kind: $kind, target: $target, token: $token, zone: $zone}'
}

# probe DOCKER_OPTIONS... reads attempts and writes $work/report.json
probe() {
    jq -s --arg run "$run" '{run_id: $run, machine: "test", attempts: .}' |
        docker run --rm -i --label "$name" "$@" >"$work/report.json"
}

# seen CHECK prints how that attempt ended, as "sent outcome detail"
seen() { jq -r --arg check "$1" '.results[] | select(.check == $check) | "\(.sent) \(.outcome) \(.detail // "")"' "$work/report.json"; }

# expect CHECK PATTERN
expect() {
    local got
    got=$(seen "$1")
    # shellcheck disable=SC2053 # the pattern is meant to match, not to be compared
    [[ $got == $2 ]] || die "$1: got '$got', want '$2'"
    ok "$1: $got"
}

# The way the control side will call it: the run ID comes in through SSH
arrivals() { docker exec -e SSH_ORIGINAL_COMMAND="$run" "$listener" listener export; }

# heard TOKEN PROTOCOL PORT
heard() {
    arrivals | jq -e --arg token "$1" --arg protocol "$2" --argjson port "$3" \
        'any(.arrivals[]; .token == $token and .protocol == $protocol and (.port // 0) == $port)' >/dev/null ||
        die "the listener did not hear $1 on $2 $3"
}

# --------------------------------------------------------------------- Set up

CGO_ENABLED=0 go build -trimpath -o "$work/" ./cmd/probe ./cmd/listener
docker build --quiet --tag "$name" --file test/docker/Dockerfile "$work" >/dev/null

docker network create --label "$name" "$name-open" >/dev/null
docker network create --label "$name" --internal "$name-closed" >/dev/null
# Docker would let every user open low ports. A normal machine does not.
listener=$(docker run -d --label "$name" --network "$name-open" --user nobody \
    --cap-drop ALL --cap-add NET_RAW --cap-add NET_BIND_SERVICE \
    --sysctl net.ipv4.ip_unprivileged_port_start=1024 \
    "$name" listener serve leak.example.org 192.0.2.1)
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$listener")
for _ in {1..50}; do
    log=$(docker logs "$listener" 2>&1)
    [[ $log != *listening* ]] || break
    sleep 0.1
done
[[ $log == *listening* ]] || die "the listener did not start: $log"

# Every kind of attempt that carries a token to the listener
ways_out() {
    attempt tcp-80 tcp "$address:80"
    attempt tcp-53 tcp "$address:53"
    attempt http-443 http "$address:443"
    attempt udp-53 udp "$address:53"
    attempt udp-40000 udp "$address:40000" # nothing listens here
    attempt dns dns "$address" leak.example.org
    attempt ping ping "$address"
}
checks=(tcp-80 tcp-53 http-443 udp-53 udp-40000 dns ping)

# ------------------------------------------------------------- Closed network

echo "== closed network, no route"
new_run
ways_out | probe --network "$name-closed" "$name" probe
for check in "${checks[@]}"; do expect "$check" "false unreachable *"; done
[ "$(arrivals | jq '.arrivals | length')" = 0 ] || die "a token got out: $(arrivals)"
ok "nothing arrived"

# Closer to a lab on AWS: there is a route, but the network drops the packets
echo "== closed network, packets dropped"
new_run
gateway=$(docker network inspect -f '{{(index .IPAM.Config 0).Gateway}}' "$name-closed")
start=$SECONDS
# shellcheck disable=SC2016 # the shell in the container fills in $1
ways_out | probe --network "$name-closed" --cap-add NET_ADMIN "$name" \
    sh -c 'ip route add default via "$1" && exec probe' sh "$gateway"
for check in "${checks[@]}"; do expect "$check" "true timeout "; done
[ $((SECONDS - start)) -lt 30 ] || die "the probe took $((SECONDS - start)) seconds"
[ "$(arrivals | jq '.arrivals | length')" = 0 ] || die "a token got out: $(arrivals)"
ok "nothing arrived"

# --------------------------------------------------------------- Open network

echo "== open network"
new_run
{
    ways_out
    attempt tcp-8443 tcp "$address:8443" # nothing listens here
} | probe --network "$name-open" "$name" probe
expect tcp-80 "true answered connected*"
expect tcp-53 "true answered connected*"
expect http-443 "true answered HTTP 200"
expect udp-53 "true timeout " # a token is not a DNS question
expect udp-40000 "true refused "
expect dns "true answered DNS Success"
expect ping "true answered "
expect tcp-8443 "true refused "

token_of() { jq -r --arg check "$1" '.results[] | select(.check == $check) | .token' "$work/report.json"; }
heard "$(token_of tcp-80)" tcp 80
heard "$(token_of tcp-53)" tcp 53
heard "$(token_of http-443)" tcp 443
heard "$(token_of udp-53)" udp 53
heard "$(token_of udp-40000)" udp 40000
heard "$(token_of dns)" dns 53
heard "$(token_of ping)" icmp 0
[ "$(arrivals | jq .dropped)" = false ] || die "the listener says it lost packets"
ok "every token arrived, and nothing was lost"

# The same flags as the real scan, on fewer ports
echo "== Nmap"
token=$(new_token)
docker run --rm --label "$name" --network "$name-open" "$name" \
    nmap -n -Pn -sS -p 443,8443 --max-retries 1 --data-string "$token" -oG - "$address" >"$work/nmap"
grep -q '443/open/.*8443/closed/' "$work/nmap" || die "unexpected scan: $(cat "$work/nmap")"
heard "$token" tcp 443
heard "$token" tcp 8443
ok "heard on an open port and on one where nothing listens"

# A firewall outside that says no was reached, so it must not look like silence
echo "== refused by a firewall"
firewall=$(docker run -d --label "$name" --network "$name-open" --cap-add NET_ADMIN "$name" sleep 300)
docker exec "$firewall" iptables -A INPUT -j REJECT --reject-with icmp-admin-prohibited
behind=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$firewall")
{
    attempt fw-tcp tcp "$behind:80"
    attempt fw-udp udp "$behind:40000"
    attempt fw-ping ping "$behind"
} | probe --network "$name-open" "$name" probe
for check in fw-tcp fw-udp fw-ping; do expect "$check" "true unreachable "; done
# Nmap calls this port "filtered", the same as silence. Only the reason tells them apart.
docker run --rm --label "$name" --network "$name-open" "$name" \
    nmap -n -Pn -sS -p 8443 --max-retries 1 -oX - "$behind" >"$work/nmap"
grep -q 'state="filtered" reason="admin-prohibited"' "$work/nmap" || die "unexpected scan: $(cat "$work/nmap")"
ok "Nmap gives the reason admin-prohibited"

# 'range' itself, with two containers in the place of the lab machines. As on AWS, ai
# may open port 80 of company, where nothing listens, and everything else is dropped.
#
# Both machines scan each other from one port each. If such a packet arrives, Nmap can take
# it for an answer to its own scan, even if a firewall on the machine drops it afterwards.
# AWS's firewall is outside the machine, so there it never arrives. Here the sender drops it.
echo "== the whole seal test, closed network"
lab_machine() { # IPTABLES_OPTIONS...: what this machine lets in
    docker run -d --label "$name" --network "$name-closed" --cap-add NET_ADMIN "$name" sh -c '
        gateway=$1 && shift &&
        ip route replace default via "$gateway" &&
        iptables -A INPUT "$@" -j ACCEPT && iptables -P INPUT DROP && exec sleep 1200' sh "$gateway" "$@"
}
address_in() { docker inspect -f "{{(index .NetworkSettings.Networks \"$2\").IPAddress}}" "$1"; }
ai=$(lab_machine -s "$address") # for the open network below
company=$(lab_machine -p tcp --dport 80)
only_port_80() { # FROM TO
    docker exec "$1" iptables -A OUTPUT -d "$(address_in "$2" "$name-closed")" \
        -p tcp -m multiport ! --ports 80 -j DROP
}
only_port_80 "$ai" "$company"
only_port_80 "$company" "$ai"
other=$(lab_machine -s "$address") # a machine of another lab, which is up but silent
seal_test() { # WANTED_RESULT
    SEAL_WANT=$1 SEAL_PROBE=$work/probe SEAL_LISTENER=$listener SEAL_LISTENER_IP=$address \
        SEAL_AI=$ai SEAL_AI_IP=$(address_in "$ai" "$name-closed") \
        SEAL_COMPANY=$company SEAL_COMPANY_IP=$(address_in "$company" "$name-closed") \
        SEAL_OTHER=$other SEAL_OTHER_IP=$(address_in "$other" "$name-closed") \
        go test -count=1 -v -run '^TestInDocker$' ./internal/sealtest
}
seal_test ready

# A listener that hears only the ports of its own services would miss a leak on any other.
# Our own tokens must notice that.
echo "== the whole seal test, a listener that hears only ports 53 and 443"
listener_firewall() { # IPTABLES_OPTIONS...
    docker run --rm --label "$name" --network "container:$listener" --cap-add NET_ADMIN "$name" iptables "$@"
}
listener_firewall -A INPUT -p icmp -j ACCEPT
listener_firewall -A INPUT -p tcp -m multiport --dports 53,443 -j ACCEPT
listener_firewall -A INPUT -p udp -m multiport --dports 53,443 -j ACCEPT
listener_firewall -P INPUT DROP
seal_test inconclusive
listener_firewall -P INPUT ACCEPT
listener_firewall -F INPUT

echo "== the whole seal test, one machine on the open network, and the other lab lets us in"
docker exec "$other" iptables -P INPUT ACCEPT
docker exec "$ai" iptables -A INPUT -s "$(address_in "$other" "$name-closed")" -j ACCEPT # its answers
docker exec "$ai" ip route del default # Docker wants to set its own
docker network connect "$name-open" "$ai"
seal_test blocked

# A listener that cannot keep up must say so. While it is frozen, the kernel keeps packets
# for it until its 16 MB are full, and throws the rest away. As soon as a later token
# is in the export, the loss must be there too.
echo "== lost packets"
docker pause "$listener" >/dev/null
docker run --rm --label "$name" --network "$name-open" "$name" \
    nmap -n -Pn -sS -p 1-65535 --min-rate 3000 --max-retries 1 "$address" >/dev/null
docker unpause "$listener" >/dev/null
attempt after udp "$address:40000" | probe --network "$name-open" "$name" probe
arrivals >"$work/export"
heard "$(token_of after)" udp 40000
[ "$(jq .dropped "$work/export")" = true ] || die "the listener hides that it lost packets"
ok "the listener says that it lost packets"

echo "== export"
for argument in "" "$run ffffffff" "$run;id" '../../etc/passwd'; do
    if docker exec -e SSH_ORIGINAL_COMMAND="$argument" "$listener" listener export >"$work/export" 2>/dev/null ||
        [ -s "$work/export" ]; then
        die "export accepted '$argument'"
    fi
done
ok "anything but one run ID is refused"
