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

Start it right after the MFA code: it needs 50 minutes of session. If an older
session has less left, [docs/images.md](images.md) shows how to get a new one. It
needs the base image and the SSH CA key to exist, and no other lab.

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

A forgotten machine also powers itself off 130 minutes after it started, which
the image arranges, and AWS then deletes it. Its network stays until the cleanup.

## How to read the result

The summary has one line per check. `runs/LAB_ID/` keeps it, together with
`result.json`, the OpenTofu log and the SSH errors. Git ignores that folder.

- **Accepts a valid certificate** must pass 5 times out of 5. If the first machine
  fails, the script prints its boot messages and stops.
- **Refuses** passes only if sshd itself said "permission denied". A broken tunnel
  also ends without a login, but proves nothing, so it counts as a failure. For the
  expired certificate, sshd's own log must also give its age as the reason.
- **Gets no answer** (DNS): any reply fails, even an error code, because it shows
  that the server is there. With DNS on, both IPv4 addresses must then answer.
  Otherwise the silence before it means nothing. The IPv6 address is only recorded:
  the machine has no IPv6, so it is silent either way.
- **Has metadata off** is what AWS says about the machine. **Metadata gives nothing**
  is what the machine sees: no reply, or HTTP 403, which AWS documents as "not
  allowed or turned off". The exact answer is in the line.
- **AWS time address** is only recorded. AWS documents no way to turn it off, so it is an
  accepted exception.
- **OpenTofu deletes the lab** fails if the normal way of deleting did not work, even
  if the script then deleted everything by tag. Later labs depend on it.
- **Copy speed** has no pass mark. AWS says it slows down large transfers through
  the endpoint.

What it does not test: other ways out over the private network, IPv6 metadata, or
anything but one public address. That is the job of [the seal test](seal-test.md).

AWS documentation:
[endpoint limits](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-with-ec2-instance-connect-endpoint.html),
[DNS addresses](https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html),
[metadata error codes](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html#instance-metadata-returns).

## Result

**Yes.** Run on 29 December 2026 in us-east-1: all 45 checks passed, in 14 minutes. At that time the
lab had a tunnel endpoint of its own. Today all labs share the one in [the hub](hub.md), and this
script has not run since then.

| Question | What happened |
|---|---|
| Log in with a valid certificate | 5 of 5 fresh machines, about 22 seconds after launch |
| Log in with none, an expired one, or one from another CA | refused all 15 times |
| AWS DNS switched off | both IPv4 addresses silent |
| AWS DNS switched on, on purpose | both answered, so the silence means something |
| Metadata service | HTTP 403, with and without a token |
| One public web server | no connection |
| AWS time address | answered: the accepted exception |
| Copy 10 MB | 0.9 MB/s in, 0.4 MB/s out |
| Deleting the lab | 43 seconds, nothing left |

An earlier run the same day failed. AWS puts its own tag on the endpoint's network
interface, and `range-operator` was not allowed to add it. The script deleted the
half-built lab by itself. `terraform/bootstrap` now has one narrow rule for that tag.

What we learned:

- The metadata service still answers when it is off, with 403. So the probe treats 403 as
  closed, and any other answer as a leak.
- The tunnel is slow: at 0.9 MB/s, 100 MB takes about two minutes. That matters for package
  imports, which are not built yet.
