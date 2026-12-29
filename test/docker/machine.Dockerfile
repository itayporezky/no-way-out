# Stands in for a machine that runs our base image: systemd, sshd and what
# images/setup.sh sets up for them, as far as terraform/listener/setup.sh depends on it.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get -q update && DEBIAN_FRONTEND=noninteractive apt-get -q -y install --no-install-recommends \
    netcat-openbsd nmap openssh-server sudo systemd systemd-resolved systemd-sysv
RUN systemctl disable ssh.socket && systemctl enable ssh.service \
    && useradd --create-home --shell /bin/bash range \
    && echo 'range ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/range
COPY range-ca.pub /etc/ssh/
COPY <<EOF /etc/ssh/sshd_config.d/00-range.conf
TrustedUserCAKeys /etc/ssh/range-ca.pub
AuthorizedKeysFile none
AuthenticationMethods publickey
AllowUsers range
EOF
COPY <<EOF /etc/systemd/system/range-poweroff.timer
[Timer]
OnBootSec=130min
[Install]
WantedBy=timers.target
EOF
COPY <<EOF /etc/systemd/system/range-poweroff.service
[Service]
ExecStart=/usr/bin/systemctl poweroff
EOF
RUN systemctl enable range-poweroff.timer
CMD ["/sbin/init"]
