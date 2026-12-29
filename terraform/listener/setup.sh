#!/bin/bash
# Turns a machine that runs our base image into the listener. scripts/listener.sh sends
# this file and the program through the tunnel, and runs it as root:
#
#   setup.sh ZONE ADDRESS
#
# It can run again at any time, for a new version. That also starts an empty record of
# arrivals. SSH comes last, because a mistake there locks us out.
set -euo pipefail
cd "$(dirname "$0")"
zone=$1
address=$2
endpoint=10.30.0.16/28 # the subnet of the tunnel endpoint (network.tf)

echo "setup: users"
# "listener" runs the program. "export" may only read what it wrote, and is in its group
# for that. The login user "range" comes with the image, and keeps its sudo rights.
id listener >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin listener
# Needs a real shell, because sshd uses it to run the one command that is allowed
id export >/dev/null 2>&1 || useradd --system --gid listener --home-dir / --shell /bin/sh export

echo "setup: program"
if systemctl is-active --quiet listener.service; then systemctl stop listener.service; fi
rm -f /var/lib/no-way-out-listener/arrivals.jsonl
install -m 0755 listener /usr/local/bin/listener

# It holds port 53 on this machine, and there is no DNS server it could ask anyway
systemctl disable --now systemd-resolved.service

# Room for packets that the program has not read yet: 16 MB, the same number as in
# internal/listener/listener.go. A container, as in our test, cannot change the kernel.
echo 'net.core.rmem_max = 16777216' >/etc/sysctl.d/90-listener.conf
systemd-detect-virt --quiet --container || sysctl --quiet --load=/etc/sysctl.d/90-listener.conf

cat >/etc/systemd/system/listener.service <<EOF
[Unit]
Description=Writes down the tokens that reach this machine
# Try again for ever, not only a few times
StartLimitIntervalSec=0

[Service]
ExecStart=/usr/local/bin/listener serve $zone $address
Restart=on-failure
RestartSec=1

# Not root. Two rights only: hear every packet, and open ports below 1024.
User=listener
Group=listener
AmbientCapabilities=CAP_NET_RAW CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_BIND_SERVICE
NoNewPrivileges=yes

# It may write to /var/lib/no-way-out-listener, and sees everything else as read-only
# or not at all
StateDirectory=no-way-out-listener
StateDirectoryMode=0750
UMask=0027
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectProc=invisible

# It may not touch the kernel, the clock or other programs, or start new ones
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictAddressFamilies=AF_INET
SystemCallArchitectures=native
SystemCallFilter=@system-service

# Junk from strangers must not use up the machine
MemoryMax=512M
TasksMax=256

[Install]
WantedBy=multi-user.target
EOF

# The image switches a machine off after 130 minutes. That is too short for an evening of
# tests, but a machine that strangers can reach should not run for ever either.
mkdir -p /etc/systemd/system/range-poweroff.timer.d
cat >/etc/systemd/system/range-poweroff.timer.d/listener.conf <<'EOF'
[Timer]
OnBootSec=
OnBootSec=8h
EOF

systemctl daemon-reload
systemctl restart range-poweroff.timer
systemctl enable listener.service
systemctl restart listener.service
sleep 3 # time enough to fail
if ! systemctl is-active --quiet listener.service; then
    journalctl --no-pager -n 20 -u listener.service >&2
    exit 1
fi

echo "setup: SSH"
# Each user accepts one name inside a certificate. "range", which opens lab machines, is
# not one of them. Any other file than these two means "nobody".
mkdir -p /etc/ssh/principals
echo listener-deploy >/etc/ssh/principals/range
echo listener-export >/etc/ssh/principals/export

# sshd keeps the first value it reads, so 00- wins over Ubuntu's own files
cat >/etc/ssh/sshd_config.d/00-range.conf <<EOF
TrustedUserCAKeys /etc/ssh/range-ca.pub
AuthorizedPrincipalsFile /etc/ssh/principals/%u
AuthorizedKeysFile none
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers range@$endpoint export@$endpoint
DisableForwarding yes

Match User export
    ForceCommand /usr/local/bin/listener export
    PermitTTY no
EOF

# The firewall outside lets everybody in on port 22, so that a leak there is heard. The
# kernel hides sshd itself from all but the endpoint, so strangers cannot even greet it.
mkdir -p /etc/systemd/system/ssh.service.d
cat >/etc/systemd/system/ssh.service.d/listener.conf <<EOF
[Service]
IPAddressDeny=any
IPAddressAllow=$endpoint
EOF

sshd -t
systemctl daemon-reload
# The login that runs this script survives: it is not part of the service any more
systemctl restart ssh.service
echo "setup: OK"
