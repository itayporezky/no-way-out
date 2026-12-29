FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f
RUN apk add --no-cache iptables libcap-setcap nmap
COPY listener probe /usr/local/bin/
# The two rights that the listener has on the real machine, for a user who is not root
RUN setcap cap_net_raw,cap_net_bind_service+ep /usr/local/bin/listener \
    && install -d -o nobody /var/lib/no-way-out-listener
# Lab machines have sudo, and here everything runs as root already
RUN printf '#!/bin/sh\nexec "$@"\n' >/usr/local/bin/sudo && chmod 755 /usr/local/bin/sudo
