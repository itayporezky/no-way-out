# Stands in for the lab machines 'packages' and 'ai'. What they do with packages comes from
# the real images/setup.sh: test/docker/packages.sh cuts that part out.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get -q update && DEBIAN_FRONTEND=noninteractive apt-get -q -y install --no-install-recommends \
    curl nginx openssh-server python3 python3-venv sudo systemd systemd-sysv \
    && systemctl mask nginx.service && systemctl disable ssh.socket && systemctl enable ssh.service \
    && useradd --create-home --shell /bin/bash range \
    && echo 'range ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/range
COPY range-ca.pub /etc/ssh/
COPY range.conf /etc/ssh/sshd_config.d/00-range.conf
COPY packages-setup.sh /
RUN bash -euo pipefail /packages-setup.sh && systemctl enable range-packages.service
CMD ["/sbin/init"]
