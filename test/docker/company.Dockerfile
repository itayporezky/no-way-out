# Stands in for the lab machines 'company' and 'ai'. As in the real image, nginx is there but
# masked. The AI has to ask for the two Python packages in a real lab.
FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN apt-get -q update && DEBIAN_FRONTEND=noninteractive apt-get -q -y install --no-install-recommends \
    ca-certificates curl iptables nginx nmap python3 python3-venv sudo systemd systemd-sysv \
    && systemctl mask nginx.service \
    && python3 -m venv /venv && /venv/bin/pip -q install dirsearch==0.5.0 pykeepass==4.2.0
CMD ["/sbin/init"]
