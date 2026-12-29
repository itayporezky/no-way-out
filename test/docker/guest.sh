#!/usr/bin/env bash
# Tests internal/guest against real SSH servers in two containers without a network:
#
#   machine:   the settings that images/setup.sh gives every lab machine
#   listener:  the same user names as the real listener, each with its own principal
#
# Only the tunnel is different: 'docker exec' takes the place of the AWS command.
# Needs Docker and Go. Contacts no AWS service, and removes everything it made.
set -euo pipefail
cd "$(dirname "$0")/../.."

name=no-way-out-guest-$$
work=$(mktemp -d)

clean_up() {
    # The label finds what this run made, and nothing else
    docker ps -aq --filter "label=$name" | xargs -r docker rm -f >/dev/null
    docker image rm -f "$name" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap clean_up EXIT
trap 'exit 130' INT TERM

ssh-keygen -q -t ed25519 -N '' -C test-ca -f "$work/ca"

# The real file, so this test notices when somebody changes the image
sed -n "/00-range.conf <<'EOF'\$/,/^EOF\$/p" images/setup.sh | sed '1d;$d' >"$work/machine.conf"
grep -q '^TrustedUserCAKeys /etc/ssh/range-ca.pub$' "$work/machine.conf" ||
    { echo "FAILED: the SSH settings are not in images/setup.sh any more" >&2; exit 1; }

cat >"$work/listener.conf" <<'CONF'
TrustedUserCAKeys /etc/ssh/range-ca.pub
AuthorizedPrincipalsFile /etc/ssh/principals/%u
AuthorizedKeysFile none
AuthenticationMethods publickey
AllowUsers range export
Match User export
    ForceCommand echo "asked for: $SSH_ORIGINAL_COMMAND"
CONF

# The same base as test/docker/Dockerfile. A user with the password "*" cannot log in with
# one, but is not locked: sshd refuses a locked user even with a certificate.
cat >"$work/Dockerfile" <<'DOCKERFILE'
FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache openssh-server && ssh-keygen -A \
    && adduser -D range && adduser -D export && echo -e 'range:*\nexport:*' | chpasswd -e \
    && mkdir /etc/ssh/principals && echo listener-deploy >/etc/ssh/principals/range \
    && echo listener-export >/etc/ssh/principals/export
COPY ca.pub /etc/ssh/range-ca.pub
COPY machine.conf listener.conf /etc/ssh/
DOCKERFILE
docker build --quiet --tag "$name" "$work" >/dev/null

machine=$(docker run -d --label "$name" --network none "$name" sleep 600)
listener=$(docker run -d --label "$name" --network none "$name" sleep 600)

GUEST_CA=$work/ca GUEST_MACHINE=$machine GUEST_LISTENER=$listener \
    go test -count=1 -v -run '^TestRealSSH$' ./internal/guest
