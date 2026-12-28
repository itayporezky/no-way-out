# Experiment 1: can we get into a sealed machine?

## Question

A lab machine has no way out: no internet gateway, no AWS DNS, no metadata
service, no AWS role, no key pair and no public address. Can we still log in,
through an EC2 Instance Connect Endpoint, with a short-lived SSH certificate? If
not, the whole design has to change.

## Method

```bash
aws sts get-caller-identity --profile range-operator-mfa   # asks for the MFA code
AWS_PROFILE=range-operator experiments/01-sealed-machine.sh
```

Start it right after the MFA code: it needs 45 minutes of session. It needs the
base image and the SSH CA key to exist, and no other lab.

1. Build the lab from `terraform/lab` with one machine.
2. Five times, on a fresh machine: log in with a valid certificate, then try to get
   in with no certificate, an expired one and one signed by another CA.
3. On the last machine: ask the metadata service, all three AWS DNS addresses and a
   public web server. Copy 10 MB each way.
4. Turn AWS DNS on (`leak=dns-on`) and repeat the DNS check on the same machine.
5. Delete everything, then look for anything that still carries the lab's tag.

Ctrl-C is safe. It lets a running OpenTofu step finish first, because stopping
OpenTofu half way can lose the record of what it created. That can take minutes.

If the script itself is killed, or the session ends too early:

```bash
AWS_PROFILE=range-operator experiments/01-sealed-machine.sh cleanup LAB_ID
```

Every machine we could log in to also deletes itself after an hour.

## How to read the result

The summary has one line per check. `runs/LAB_ID/` keeps it, together with
`result.json`, the OpenTofu log and the SSH errors. Git ignores that folder.

- **Accepts a valid certificate** must pass 5 times out of 5. If the first machine
  fails, the script prints its boot messages and stops.
- **Refuses** passes only if sshd itself said "permission denied". A broken tunnel
  also ends without a login, but proves nothing, so it counts as a failure.
- **Gets no answer** (DNS): any reply fails, even an error code, because it shows
  that the server is there. The check with DNS on must then get an answer.
  Otherwise the silence before it means nothing.
- **Metadata gives nothing**: no reply, or HTTP 403, which AWS documents as "turned
  off". The exact answer is in the line.
- **AWS time address** is only recorded. AWS documents no way to turn it off, so it is an
  accepted exception.
- **Seconds from launch to login**: ignore the first number. That machine starts
  together with the endpoint and has to wait for it.
- **Copy speed** has no pass mark. AWS says it slows down large transfers through
  the endpoint.

What it does not test: other ways out over the private network, IPv6 metadata, or
anything but one public address. That is the job of the seal test in phase 3.

AWS documentation:
[endpoint limits](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-with-ec2-instance-connect-endpoint.html),
[DNS addresses](https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html),
[metadata error codes](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html#instance-metadata-returns).

## Result

Not run yet.
