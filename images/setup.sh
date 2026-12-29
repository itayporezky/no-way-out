#!/bin/bash
# Turns a stock Ubuntu 24.04 machine into the base image. images/build.sh sends
# this file to the builder as user data, with CA_PUBLIC_KEY set on top.
#
# Nobody can log in to a lab machine that boots badly, so this checks its own
# work. It powers the builder off only if every step passed, and that is how
# build.sh knows it succeeded. User data is limited to 16 KB.
set -Eeuo pipefail

fail() {
    echo "setup: FAILED: $*" # build.sh looks for this on the serial console
    exit 1
}
trap 'fail "line $LINENO: $BASH_COMMAND"' ERR

[ -n "${CA_PUBLIC_KEY:-}" ] || fail "CA_PUBLIC_KEY is not set"

# If build.sh dies, this stops the builder from running, and costing, for ever.
# It is longer than build.sh waits, so it cannot be mistaken for success.
shutdown -P +60

echo "setup: packages"
# First stop Ubuntu's own background updates, which would hold the package lock.
systemctl mask --now apt-daily.timer apt-daily.service \
    apt-daily-upgrade.timer apt-daily-upgrade.service unattended-upgrades.service

# snapd unpacks its built-in snaps on the first boot. Removing it half way fails.
timeout 300 snap wait system seed.loaded

export DEBIAN_FRONTEND=noninteractive
apt-get -q -o Acquire::Retries=5 update
apt-get -q -y -o Acquire::Retries=5 install --no-install-recommends bind9-dnsutils curl nmap python3

# These wait for the internet or the metadata service, which a lab does not have:
#   ec2-instance-connect  asks metadata for SSH keys at every login
#   ec2-hibinit-agent     asks metadata at boot, and holds the boot up for 90 seconds
#   pollinate             asks an Ubuntu server for randomness, and SSH waits for it
#   snapd                 updates itself, and holds Amazon's SSM agent, a snap
#   unattended-upgrades   downloads updates
apt-get -q -y purge ec2-instance-connect ec2-hibinit-agent pollinate snapd unattended-upgrades
systemctl mask apport-autoreport.timer fwupd-refresh.timer motd-news.timer ua-timer.timer \
    update-notifier-download.timer update-notifier-motd.timer
# The login banner scripts are slow, and some want news or updates.
chmod -x /etc/update-motd.d/*

echo "setup: user and SSH"
if id ubuntu >/dev/null 2>&1; then
    userdel --remove ubuntu
fi
rm -f /etc/sudoers.d/90-cloud-init-users
useradd --create-home --shell /bin/bash range # no password, so none can match
echo 'range ALL=(ALL) NOPASSWD:ALL' >/etc/sudoers.d/range
chmod 0440 /etc/sudoers.d/range

echo "$CA_PUBLIC_KEY" >/etc/ssh/range-ca.pub
# sshd keeps the first value it reads, so 00- wins over Ubuntu's own files. There
# is no principals file, so a certificate must name the login user: "range".
cat >/etc/ssh/sshd_config.d/00-range.conf <<'EOF'
TrustedUserCAKeys /etc/ssh/range-ca.pub
AuthorizedKeysFile none
AuthenticationMethods publickey
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin no
AllowUsers range
EOF

# Ubuntu starts sshd at the first connection. Start it at boot instead, so a
# broken sshd shows up in the boot report.
systemctl disable --now ssh.socket
systemctl enable ssh.service

echo "setup: boot"
# cloud-init reads the metadata service. The three things it did for us are done
# below instead: network, SSH host keys and growing the disk.
touch /etc/cloud/cloud-init.disabled

# cloud-init's network file names the builder's network card. This one fits any
# card: ens5 on t3, enX0 or eth0 on t2. The lab has no IPv6. Waiting for it would
# also hold up logins, which are refused until the network is ready.
rm -f /etc/netplan/*.yaml
cat >/etc/systemd/network/10-dhcp.network <<'EOF'
[Match]
Name=e*

[Network]
DHCP=ipv4
LinkLocalAddressing=no
IPv6AcceptRA=no
EOF
systemctl enable systemd-networkd.service

# sudo looks up the machine's own name, which must work without DNS.
echo lab >/etc/hostname
echo '127.0.1.1 lab' >>/etc/hosts

cat >/etc/systemd/system/range-hostkeys.service <<'EOF'
[Unit]
Description=Create SSH host keys on first boot
Before=ssh.service

[Service]
Type=oneshot
# Makes only the missing ones. The image has none, so every machine gets its own.
ExecStart=/usr/bin/ssh-keygen -A

[Install]
WantedBy=multi-user.target
EOF

cat >/usr/local/sbin/range-boot <<'EOF'
#!/bin/bash
# Grows the disk and reports on the serial console, which can be read without
# logging in: aws ec2 get-console-output --latest --instance-id ID

say() {
    echo "range-boot: $*"              # to the journal
    echo "range-boot: $*" >/dev/ttyS0  # to the console
}

say "ssh is $(systemctl is-active ssh.service), clock is $(date -u +%FT%TZ)"
say "host key $(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)"

for _ in {1..60}; do
    address=$(ip -4 -brief address show scope global)
    [ -z "$address" ] || break
    sleep 1
done
say "address ${address:-MISSING after 60 seconds}"

# By device number, because the root disk can be listed as /dev/root, which is
# not a real device. growpart fails when there is nothing to grow.
root=$(readlink -f "/dev/block/$(findmnt -rno MAJ:MIN /)")
if growpart "/dev/$(lsblk -rno PKNAME "$root")" "$(cat "/sys/class/block/${root##*/}/partition")"; then
    resize2fs "$root"
fi
say "disk $(df -h --output=size,avail / | tail -1)"

say "failed units: $(systemctl list-units --failed --plain --no-legend | cut -d' ' -f1 | xargs)"
say "done after $(cut -d' ' -f1 /proc/uptime) seconds"
EOF
chmod 0755 /usr/local/sbin/range-boot

cat >/etc/systemd/system/range-boot.service <<'EOF'
[Unit]
Description=Grow the disk and report on the serial console
After=ssh.service systemd-networkd.service

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/range-boot

[Install]
WantedBy=multi-user.target
EOF

# Safety net: labs last 2 hours at most, and a lab machine that powers off is
# deleted by AWS. The builder never reboots, so the timer never starts there.
cat >/etc/systemd/system/range-poweroff.timer <<'EOF'
[Unit]
Description=Power off a forgotten machine

[Timer]
OnBootSec=130min

[Install]
WantedBy=timers.target
EOF
cat >/etc/systemd/system/range-poweroff.service <<'EOF'
[Unit]
Description=Power off a forgotten machine

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl poweroff
EOF

echo "setup: checks"
systemctl daemon-reload
systemctl enable range-hostkeys.service range-boot.service range-poweroff.timer
systemd-analyze verify /etc/systemd/system/range-*
bash -n /usr/local/sbin/range-boot

# Do what the first boot will do: make new host keys, then start sshd.
rm -f /etc/ssh/ssh_host_*
systemctl start range-hostkeys.service
systemctl restart ssh.service
sshd -t
ssh-keygen -lf /etc/ssh/range-ca.pub

settings=$(sshd -T -C user=range,host=lab,addr=127.0.0.1)
for line in 'trustedusercakeys /etc/ssh/range-ca.pub' 'authorizedkeysfile none' \
    'authorizedkeyscommand none' 'authenticationmethods publickey' \
    'passwordauthentication no' 'permitrootlogin no' 'allowusers range'; do
    grep -qx "$line" <<<"$settings" || fail "sshd setting is not '$line'"
done

visudo -c -q
runuser -u range -- sudo -n true
for tool in dig curl nmap python3 growpart; do
    command -v "$tool" || fail "$tool is missing"
done
for unit in ssh.service systemd-networkd.service range-hostkeys.service range-boot.service range-poweroff.timer; do
    systemctl is-enabled --quiet "$unit" || fail "$unit is not enabled"
done
if systemctl is-active --quiet range-poweroff.timer; then fail "the power-off timer runs in the builder"; fi
for path in /home/ubuntu /snap/amazon-ssm-agent /usr/bin/snap /usr/bin/pollinate \
    /usr/share/ec2-instance-connect; do
    [ ! -e "$path" ] || fail "$path is still there"
done

echo "setup: clean up"
# Everything that belongs to this one machine, or that copies must not share.
apt-get clean
rm -rf /etc/ssh/ssh_host_* /root/.ssh /var/lib/cloud/* /var/lib/apt/lists/* /var/lib/systemd/random-seed
# Empty, not missing: then systemd makes a new ID without treating the boot as a
# first boot, which would turn Ubuntu's default services back on.
truncate -s 0 /etc/machine-id
find /var/log -type f -delete

echo "setup: OK, powering off"
sync
systemctl poweroff
