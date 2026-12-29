# The listener

A small machine on the public internet, outside every lab. A lab machine that finds a way
out can only prove it if somebody is there to hear it. The listener writes down every token
that reaches it, on any port, and nothing else of what strangers send.

If it is off or missing, silence proves nothing, so a lab is then at most `inconclusive`.

## What it is made of

`terraform/listener` is applied once by `range-admin` and stays:

- **Its own network**, with no link to any lab. A lab can only reach it over the internet.
- **One `t2.micro`** with a fixed public address, started from the same
  [base image](images.md) as the lab machines.
- **A firewall that is open inwards**: every TCP and UDP port, and ping. A leak can come out
  on any port. There is no outbound rule.
- **A tunnel endpoint**, which is our only way in, as in a lab.
- **The address book**, the parameter `/no-way-out/listener`. `range` and
  `scripts/listener.sh` look up the machine there.
- **Four permissions for `range-operator`**: read that parameter, start this machine, stop
  it, and open its tunnel to port 22.

## A machine that anybody can reach

This is how it looks after `just listener-deploy`. Before that, the first two rows are not
true yet.

| Risk | What limits it |
|---|---|
| Somebody attacks SSH, which the open firewall lets through | The kernel drops everything to `sshd` that does not come from the endpoint's subnet (`IPAddressDeny`). `sshd` checks the address again |
| A stolen certificate from a lab | Each user accepts one name inside a certificate: `listener-export` or `listener-deploy`. Lab machines accept only `range` |
| Somebody with the export login wants more | It can run one command, `listener export`, which accepts one run ID and nothing else |
| Somebody breaks into the program | It is not root. It has two rights, to hear all packets and to open low ports, and can write to one folder. The list is in `terraform/listener/setup.sh` |
| It is used to attack others | No outbound rule and no AWS DNS. It can only answer who asked. It has no AWS role and holds no secret |
| It is forgotten | It switches itself off 8 hours after its start. If that fails, [the hourly check](deletion.md) sends an email after 12 |

Two things stay open. Whoever may sign certificates can get in, which is `range-operator`
and `range-admin`. And the machine never gets updates, because it cannot reach any server:
replace it now and then, as described below.

### Do replies get out without an outbound rule?

Yes. AWS says that "responses to inbound traffic are allowed to flow out of the instance
regardless of outbound security group rules"
([connection tracking](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html)).
For that, AWS has to remember every connection. It skips this only when all addresses are
allowed in both directions, and here nothing is allowed out. So **every** packet from a
stranger costs one entry, on any of the 65,535 ports. When the table is full, AWS drops new
packets.

AWS does not publish how large the table is on a `t2.micro`. We do not depend on it: the
seal test sends tokens of its own before the lab's attempts, every 5 seconds during them, and
after them. Each opens a new connection. If one of them goes missing, the result is
`inconclusive`.

**What these tokens can miss.** They notice a listener that hears nothing for some seconds, not one
that loses some packets. Linux sends the start of a connection up to three times in 4 seconds, so
our token goes missing only if all three do. Nmap tries each port of a lab only twice. If 3 of 10
packets got lost at random, in about 6 of 100 tests a leak on one single port would stay silent
although all our tokens arrived (calculated, not measured). AWS drops such packets before the
machine could count them. The settings check would have to miss the same leak too before a lab counts
as ready.

## How many labs it can hear at once

A normal lab sends it nothing, because no packet gets out. A lab with a wide open way out
sends all of Nmap's packets, from both machines. Every loss makes all labs inconclusive that are
tested at that moment, not only the leaky one. So we measured with `test/docker/capacity.sh`: ten
containers scan all 65,535 ports at the same time, on one laptop core.

| | Packets a second | Lost |
|---|---|---|
| Before: 2 scans without a speed limit | 57,000 | 1,915 of 131,000 |
| Nmap limited to 3,000 for each target: 10 scans | 30,000 | 0 or 156 of 655,000 |
| The same, and 16 MB of room for packets that wait | 30,000 | 0, also with 0.4 of a core |
| The same with 0.1 of a core | 30,000 | some, and the listener said so |

Two things changed:

- **Nmap has a speed limit.** Answers make it faster, so a lab with a way out was a flood.
- **The listener has room for packets that wait**, 16 MB instead of 0.2. That is more than a
  second of the worst case, so a short pause of the program loses nothing. `setup.sh` raises the
  limit of the kernel for it, so run `just listener-deploy` after this change.

In the exit test, 3 of 17 labs have the leak `internet-route`, and `range` spreads them over the
run. In Docker, one machine that scans the listener and a silent neighbour sent the listener 2,000
packets a second. Three such labs at once would make 12,000, so the `t2.micro` should be enough.

**What this cannot show:** a `t2.micro` is slower than a laptop core, it can use a
whole core only for a limited time, and AWS's table of connections is not in Docker. One such
scan needs up to 65,535 entries. If the table is too small, tokens go missing and normal labs end as
inconclusive. Then test `internet-route` on its own with `-parallel 1`, or use a larger machine.
`experiments/05-parallel.sh three` tries exactly this first: two normal labs next to that leak.

## Cost

In us-east-1, for a month of 730 hours:

| | Running | Stopped |
|---|---|---|
| Machine, [$0.0116 an hour](https://aws.amazon.com/ec2/instance-types/t2/) | $8.47 | $0 |
| Public address, [$0.005 an hour, used or idle](https://aws.amazon.com/vpc/pricing/) | $3.65 | $3.65 |
| Disk, 8 GB at [$0.08 per GB](https://aws.amazon.com/ebs/pricing/) | $0.64 | $0.64 |
| **Total** | **$12.76** | **$4.29** |

The tunnel endpoint, the network and incoming traffic are free. An evening of four hours
costs 5 cents on top of the stopped price.

**Why pay for a fixed address?** The domain's provider has it in a DNS record. Without a
fixed one, AWS gives the machine another address at every start, and somebody would have to
change that record each time, by hand. Forgetting it would look like a broken listener.

## Setup

You need the [base image](images.md), the SSH key from `just ssh-ca`, and a name below a
domain you own.

If the [control layer](deletion.md#setup) is older than the listener, run `just janitor` and
apply it again first. Otherwise its hourly check does not know this layer and reports it.

```bash
aws sts get-caller-identity --profile range-admin-mfa
export AWS_PROFILE=range-admin
cd terraform/listener

echo 'zone = "leak.example.com"' > local.auto.tfvars     # git-ignored

tofu init -backend-config="bucket=$(jq -r .state_bucket ../../config.local.json)"
tofu plan -out=listener.tfplan && tofu apply listener.tfplan
rm listener.tfplan
```

It takes some minutes, because of the tunnel endpoint. Another `tofu plan` must then say "No
changes".

Install the program right away, before the DNS records. Until then the machine runs the plain
base image on the open internet: its `sshd` answers everybody, and would let in a lab
machine's certificate. Go, `jq` and `curl` must be on the laptop.

```bash
cd ../..
aws sts get-caller-identity --profile range-operator-mfa
AWS_PROFILE=range-operator just listener-deploy
```

This builds one static file of about 3 MB, sends it through the tunnel together with
`terraform/listener/setup.sh`, and runs that. At the end it checks three things: the
listener answers over the internet, the export login works, and a lab machine's certificate
is refused. If anything goes wrong, it stops the machine, because a half installed one is
open to the internet.

**Why not build a second image?** An image takes many minutes to make, needs its own clean-up
and is out of date after every change to the program. Sending a file takes seconds.

Then add two records at the provider of `example.com`. The apply printed them, and
`tofu output -raw dns_records` in `terraform/listener` shows them again:

```
leak.example.com.  NS  ns.leak.example.com.
ns.leak.example.com.  A  192.0.2.1
```

The first one says that names below `leak.example.com` are answered by another server. The
second one says where that server is. It is needed because the server's name is inside the
zone it answers for: without the address, a resolver would have to ask the listener where
the listener is. If the provider offers a proxy for the A record, switch it off.

When the records are there, any resolver should find the listener and return its address:

```bash
dig +short anything.leak.example.com
```

## Daily use

```bash
AWS_PROFILE=range-operator just listener-on      # waits until it answers
AWS_PROFILE=range-operator just listener-off
```

`bin/range check-listener` tests more: TCP, UDP, ping, Nmap, and DNS through a public
resolver. So it also shows if the two DNS records work ([the seal test](seal-test.md)).

The program starts by itself with the machine and keeps what it heard before.
It switches itself off 8 hours after the start. Switch it off and on for another 8.

- **After a change in `cmd/listener` or `internal/listener`**: `just listener-deploy` again.
  This also starts an empty record of arrivals, so finish running tests first.
- **The record is full** (10 MB, every export then says that something was lost):
  `just listener-deploy` empties it.
- **A newer base image, or a login that no longer works**: replace the machine. The address
  and the DNS records stay. Install the program right away, for the same reason as above.

  ```bash
  cd terraform/listener
  AWS_PROFILE=range-admin tofu apply -replace=aws_instance.listener
  cd ../.. && AWS_PROFILE=range-operator just listener-deploy
  ```

- **It does not answer after `listener-on`**: its serial console needs no login.
  [The image's page](images.md#if-login-fails) explains what the lines mean.

## How it is tested without AWS

`just test-docker` runs the real `scripts/listener.sh` and `setup.sh` against a container
with systemd and `sshd` in it. It tries the wrong certificates, a connection from a
stranger's address, a token on port 22, a restart and a second install. The mocked OpenTofu
tests check the firewall, the permissions, and that no other layer opens anything to the
internet.

What only AWS can show: that replies really leave, that the operator may start a machine
with an encrypted disk, that the endpoint's connections come from its subnet, and that
resolvers accept the two records.

## Remove it

```bash
cd terraform/listener
AWS_PROFILE=range-admin tofu destroy
```

OpenTofu looks up the base image first, and stops if there is none, for example after
`range nuke yes`. The listener then stays and costs money. In that case, add `-refresh=false`.

A destroy gives the address back, so remove the two DNS records at the same time. Otherwise the
next owner of the address could answer for your subdomain.
