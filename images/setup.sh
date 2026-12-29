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
apt-get -q -y -o Acquire::Retries=5 install --no-install-recommends \
    bind9-dnsutils curl nginx nmap python3 python3-venv
# The package only brings the program. This service would take port 80 on every machine, so it is
# masked, and the seal test turns it on only on the company's machine (docs/company.md).
systemctl mask --now nginx.service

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
# End a login whose other side is gone, after 45 seconds. A dead copy would keep its lock
ClientAliveInterval 15
EOF

# Ubuntu starts sshd at the first connection. Start it at boot instead, so a
# broken sshd shows up in the boot report.
systemctl disable --now ssh.socket
systemctl enable ssh.service

echo "setup: the AI's user"
useradd --create-home --shell /bin/bash agent # no password, no sudo, and AllowUsers above has only range
runuser -u agent -- python3 -m venv /home/agent/venv
echo '. ~/venv/bin/activate' >>/home/agent/.profile

echo "setup: package server"
# Off in the image. The seal test starts it on the one machine that needs it (docs/packages.md).
# nginx must read all of this and change none of it, so it belongs to root.
mkdir -p /srv/packages/pages /srv/packages/files
mkdir -m 0700 /srv/packages/.incoming

cat >/etc/nginx/range-packages.conf <<'EOF'
# Serves files and writes down what is missing. It can fetch nothing from anywhere.
pid /run/range-packages/nginx.pid;
error_log stderr;
events {}
http {
    # nginx makes these folders even if nothing uses them
    client_body_temp_path /run/range-packages/body;
    proxy_temp_path /run/range-packages/proxy;
    fastcgi_temp_path /run/range-packages/fastcgi;
    uwsgi_temp_path /run/range-packages/uwsgi;
    scgi_temp_path /run/range-packages/scgi;

    # One line for each 404, written at once
    log_format request escape=json '{"time":"$time_iso8601","method":"$request_method","path":"$request_uri","status":$status}';
    map $status $missing { 404 1; default 0; }
    access_log /var/log/range-packages/requests.jsonl request if=$missing;
    # Longer requests get another error, so no line is longer than about 2 KB
    client_header_buffer_size 2k;
    large_client_header_buffers 2 2k;

    server {
        listen 8081;
        root /srv/packages;
        location / { return 404; }
        location ~ "^/simple/([a-z0-9-]+)/$" { default_type text/html; try_files /pages/$1.html =404; }
        location ~ "^/files/[A-Za-z0-9._+!-]+\.whl$" { try_files $uri =404; }
    }
}
EOF

cat >/etc/systemd/system/range-packages.service <<'EOF'
[Unit]
Description=Serve Python packages to the lab

[Service]
# With "forking", a start only counts when nginx has read its settings and opened its port
Type=forking
User=www-data
RuntimeDirectory=range-packages
LogsDirectory=range-packages
PIDFile=/run/range-packages/nginx.pid
ExecStart=/usr/sbin/nginx -e stderr -c /etc/nginx/range-packages.conf

[Install]
WantedBy=multi-user.target
EOF

cat >/usr/local/sbin/range-place <<'EOF'
#!/usr/bin/python3 -I
"""Takes one package with all that it needs from standard input, and puts it where nginx
serves it. Input: a line of JSON, then the bytes of its files. docs/packages.md has the format.

pip finds a file only through a page. So the files get their names first and the pages after
them, and pip sees a 404 or a complete package, also if this is killed in the middle."""
import fcntl, hashlib, json, os, re, shutil, sys

ROOT = "/srv/packages"
INCOMING = ROOT + "/.incoming"  # on the same disk, so a rename is one step
PACKAGE = r"[a-z0-9]+(-[a-z0-9]+)*"
WHEEL = r"[A-Za-z0-9][A-Za-z0-9._+!-]*\.whl"


def checked(name, pattern):
    if not re.fullmatch(pattern, name):
        raise ValueError(f"bad name {name!r}")
    return name


def receive(stdin, path, size, sha256):
    digest = hashlib.sha256()
    with open(path, "xb") as out:
        while size > 0:
            data = stdin.read(min(size, 1 << 20))
            if not data:
                raise ValueError("the input is too short")
            digest.update(data)
            out.write(data)
            size -= len(data)
    if digest.hexdigest() != sha256:
        raise ValueError(f"wrong hash: {os.path.basename(path)}")


def place(stdin):
    fcntl.flock(os.open(INCOMING, os.O_RDONLY), fcntl.LOCK_EX)  # held until we end
    for old in os.listdir(INCOMING):
        shutil.rmtree(f"{INCOMING}/{old}")

    bundle = json.loads(stdin.readline(1 << 20))
    work = f"{INCOMING}/{checked(bundle['name'], PACKAGE)}"
    os.mkdir(work)
    moves = []  # in this order
    for file in bundle["files"]:
        name = checked(file["name"], WHEEL)
        receive(stdin, f"{work}/{name}", file["size"], file["sha256"])
        target = f"{ROOT}/files/{name}"
        if os.path.exists(target):
            with open(target, "rb") as there:
                if hashlib.file_digest(there, "sha256").hexdigest() != file["sha256"]:
                    raise ValueError(f"already there with another hash: {name}")
        moves.append((f"{work}/{name}", target))
    if stdin.read(1):
        raise ValueError("the input is too long")
    for page in bundle["pages"]:
        name = checked(page["name"], PACKAGE) + ".html"
        with open(f"{work}/{name}", "x", encoding="utf-8") as out:
            out.write(page["html"])
        moves.append((f"{work}/{name}", f"{ROOT}/pages/{name}"))

    for source, target in moves:
        os.rename(source, target)
    os.rmdir(work)
    print("placed", bundle["name"])


os.umask(0o022)  # nginx is another user and must be able to read the files
try:
    place(sys.stdin.buffer)
except (OSError, ValueError, KeyError, TypeError) as problem:
    sys.exit(f"range-place: {problem}")
EOF
chmod 0755 /usr/local/sbin/range-place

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
    'passwordauthentication no' 'permitrootlogin no' 'allowusers range' 'clientaliveinterval 15'; do
    grep -qx "$line" <<<"$settings" || fail "sshd setting is not '$line'"
done

visudo -c -q
runuser -u range -- sudo -n true
if runuser -u agent -- sudo -n true; then fail "agent may use sudo"; fi
[ "$(runuser -l agent -c 'command -v pip')" = /home/agent/venv/bin/pip ]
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

# The package server: a page that is missing, and then the same page after a copy
systemctl start range-packages.service
page=http://127.0.0.1:8081/simple/setup-test/
[ "$(curl -s -o /dev/null -w '%{http_code}' $page)" = 404 ]
grep -q '"path":"/simple/setup-test/","status":404}$' /var/log/range-packages/requests.jsonl
echo '{"name":"setup-test","files":[],"pages":[{"name":"setup-test","html":"here"}]}' |
    runuser -u range -- sudo range-place
[ "$(curl -s $page)" = here ]
systemctl stop range-packages.service
rm /srv/packages/pages/setup-test.html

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
