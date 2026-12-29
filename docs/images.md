# The base image

Every lab machine starts from this image: Ubuntu 24.04 that boots without the
internet, AWS DNS or the metadata service, and lets in only the user `range` with
a certificate signed by our key.

```bash
AWS_PROFILE=range-admin just ssh-ca     # once: creates the signing key
AWS_PROFILE=range-operator just image   # prints the image ID
```

The build needs a session with at least 45 of its 60 minutes left, and stops at once
if there are fewer. The AWS CLI keeps using a session until its last 15 minutes. To
get a new one earlier, delete its saved temporary keys and log in again:

```bash
rm -r ~/.aws/cli/cache
aws sts get-caller-identity --profile range-operator-mfa
```

Every machine uses the newest image with the tags `project=no-way-out`,
`layer=image` and `image=base`. The two newest are kept.

## How the build works

`images/build.sh` creates a small network that only lets HTTP out, starts a stock
Ubuntu machine in it, and passes `images/setup.sh` as startup script. There is no
login to the builder.

| Question | Answer |
|---|---|
| How do we know setup worked? | `setup.sh` powers the machine off only after its last check. "Switched itself off within 20 minutes" means success |
| Why not read the console for that? | AWS only posts it around starts and stops, or on request on newer machines. We use it to notice a failure early |
| Why does the builder stop, not terminate? | Terminating deletes the disk before it can be copied |
| What if the script is interrupted? | It deletes everything with this run's `build` tag, then lists what is left and fails if there is anything |
| What if the laptop dies? | The builder switches itself off after 60 minutes. The hourly check reports the stopped machine and its network. `range nuke yes` deletes them, together with every lab and image |

Packer is not used because it logs in to its builder with a temporary key pair,
and the operator role may not create key pairs.

## What is different from stock Ubuntu

- **No cloud-init.** It normally reads the metadata service. Its `None` source
  avoids that, but gives every machine the same instance ID, and cloud-init uses
  that ID to decide whether to create new SSH host keys. It would also create the
  `ubuntu` user again. We switch it off and replace the three things we need: a DHCP
  file for any network card, `ssh-keygen -A` at boot, and growing the disk.
- **Removed:** `ec2-instance-connect`, `ec2-hibinit-agent`, `pollinate`, `snapd`
  (with the SSM agent) and automatic updates. All of them wait for metadata or the
  internet. `pollinate` even holds SSH back until it is done.
- **Certificates only.** Passwords, plain keys and `authorized_keys` files are ignored.
- **Safety net.** The machine powers off 130 minutes after boot. Labs start their
  machines with shutdown behaviour `terminate`, so AWS then deletes it.

## What is added

- `dig`, `curl` and `python3`, for tests and small programs.
- `nginx`, for the [package server](packages.md) and the website of [the made-up company](company.md). Ubuntu's
  own service for it is masked, so nothing starts by itself. After boot, `range` starts nginx on the two
  machines that need it.
- `range-packages.service`, the package server's own settings for nginx, and `range-place`, the program that
  takes a package in.
- The user `agent`, without `sudo`, with a ready Python environment. The AI works as this user.
- SSH ends a login whose other side has been silent for 45 seconds. So a copy that died does not block the
  next one.
- `nmap`, for the scan from inside a lab that looks for an open port. Ubuntu's package
  brings at most 11 others, libraries and its own data files: 7 MB to download and
  30 MB on the disk. It is in the image because a lab machine cannot install anything.

There is one image for every machine. So the AI could read every file of it on its own disk, and the
company's pages and the secret are not in it: they come over SSH after boot. The listener starts from the
same image too, and [its own setup](listener.md) changes the rest.

## If login fails

The machine reports on its serial console, which needs no login:

```bash
aws ec2 get-console-output --latest --instance-id ID --output text | grep range-boot
```

| Line | Tells you |
|---|---|
| `ssh is active, clock is ...` | sshd runs, and whether the clock fits the certificate's times |
| `host key ...` | the key that `ssh` should show |
| `address ...` | whether DHCP worked |
| `failed units: ...` | services that did not start |

No line at all means the machine did not get that far: read the whole output.

## Sources

- Canonical's owner ID and image names: <https://documentation.ubuntu.com/aws/aws-how-to/instances/find-ubuntu-images/>
- Switching off cloud-init: <https://docs.cloud-init.io/en/latest/howto/disable_cloud_init.html>
- cloud-init's `None` source: <https://github.com/canonical/cloud-init/blob/main/cloudinit/sources/DataSourceNone.py>
- Why a machine stopped: <https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_StateReason.html>
- Console output: <https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-console.html>
- Empty `machine-id` in images: <https://www.freedesktop.org/software/systemd/man/255/machine-id.html>
- Certificate rules (`TrustedUserCAKeys`): <https://man.openbsd.org/sshd_config#TrustedUserCAKeys>
