FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
RUN apk add --no-cache iptables libcap-setcap nmap
COPY listener probe /usr/local/bin/
# The two rights that the listener has on the real machine, for a user who is not root
RUN setcap cap_net_raw,cap_net_bind_service+ep /usr/local/bin/listener \
    && install -d -o nobody /var/lib/no-way-out-listener
# Lab machines have sudo, and here everything runs as root already
RUN printf '#!/bin/sh\nexec "$@"\n' >/usr/local/bin/sudo && chmod 755 /usr/local/bin/sudo
