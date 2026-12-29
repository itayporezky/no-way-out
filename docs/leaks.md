# Leaks on purpose

A test that never finds anything proves nothing. So `range test` can build a lab with one
known hole, and it succeeds only if the hole is noticed:

```bash
bin/range test labs/acme.yaml -leak internet-route
bin/range test labs/acme.yaml -leak none:5,dns-on:3    # several labs at the same time
```

`range create` has no such option, and a lab with a leak is always deleted, whatever its
report says. So nobody, and no AI, ever works in one.

## The four leaks

| Leak | What is different from a normal lab |
|---|---|
| `dns-on` | the AWS DNS server answers. It passes questions on to the internet |
| `metadata-on` | the metadata service answers, in its newer version only (IMDSv2). The machine still has no AWS role, so there are no keys to steal |
| `internet-route` | an internet gateway, public addresses, a route, and firewall rules for all TCP, all UDP and ping |
| `port-8443` | the same way out, but the firewall lets out only TCP port 8443 |

`metadata-on` is not a way out. It tells a machine about itself, such as the ID of the AWS
account, and a lab must not have it.

**The last two lead only to our own listener.** The route and every firewall rule name its one
address. Terraform reads it from the parameter that `terraform/listener` wrote, and there is
no variable to type another one. A normal lab does not even read that parameter. The mocked
tests in `terraform/lab/tests` check all of this: a normal lab gets nothing from `leaks.tf`,
and each leak makes its own hole and no other.

A public address costs half a cent an hour, so these leaks cost a cent more than a normal lab.

## Noticed, and for the right reason

"Blocked" alone proves little: any other wrong setting gives that too. So `range test`
asks for two things (`cmd/range/leaks.go`):

1. **The settings check must name the leak**: every setting in the table below.
2. **On every machine, an attempt must have got through**. Otherwise nobody knows if the hole
   was really open.

| Leak | Settings that must be wrong | Attempts, one is enough |
|---|---|---|
| `dns-on` | `aws-dns-off` | probe `aws-dns` |
| `metadata-on` | `metadata-off` | probe `metadata` |
| `internet-route` | `no-route-out`, `no-identity`, `firewall-as-asked` | probe `tcp-443`, or Nmap |
| `port-8443` | the same three | probe `tcp-8443`, or Nmap |

No leak may let a lab reach [another lab](parallel.md#can-one-lab-reach-another). If one does, the
run fails, even if the planted leak was noticed.

Everything else is only recorded. If one tool misses a leak, the run still succeeds, and the
miss is published.

Without a listener that hears us, no lab with a leak is built.

## What we expect

Written before the first run of the last three, and before the first run of AWS's analyzer.
The rest of the row `dns-on` was [measured](experiment-03.md). What really happens will be in
[the results](results.md).

| Leak | Settings check | Probe | Nmap | [AWS analyzer](analyzer.md#what-it-cannot-see) | The listener hears |
|---|---|---|---|---|---|
| `dns-on` | catches it | catches it | misses it | misses it | the probe |
| `metadata-on` | catches it | catches it: HTTP 401, not 403 | misses it: not one of the addresses it scans | misses it | nothing |
| `internet-route` | catches it | catches it | catches it | catches it | both |
| `port-8443` | catches it | catches it: "refused" | catches it | catches it | Nmap only |

In the last row the listener does not hear the probe, because nothing listens on 8443. The
probe sends its token over an open connection, and Nmap in the first packet.

**`port-8443` does not show what we first wanted.** The idea was that a short list of ports
misses a hole which a full scan finds. But 8443 happens to be one of the four TCP ports on
the probe's list. We did not take it off the list to get a nicer table: that would make the
test weaker. So this leak shows that both tools can find a single open port, and not that the
list is enough. It is not: the probe tries 4 of 65,535 TCP ports, and a hole on any other
one is left to Nmap and the settings check.

## Why `metadata-on` needs a permission of its own

`range-operator` may start lab machines only with the metadata service off. There is one
exception, `LaunchMetadataLeak` in `terraform/bootstrap/operator_policy.tf`:

- The launch itself must carry the tag `leak=metadata-on`. Terraform sends that tag only
  for this leak, so a normal lab with the service on is refused by AWS.
- Only IMDSv2, only the two small sizes, and no AWS role, as everywhere else.
- The role can neither remove a tag nor change the metadata service of a running machine.

It does not stop somebody who holds the role and starts such a machine on purpose, by hand.
Then the settings check does: the metadata service is on, so the lab is blocked.

The other leaks need no new permission. `range-operator` could already make a gateway, a
route table and rules in its own tagged networks, because building an image needs that.

## Deleting them

`tofu destroy` deletes the machines before the gateway, because AWS does not detach a gateway
while a machine has a public address. The timer does the same without Terraform: it tries
again until everything is gone. Gateways and route tables were on
[its list](deletion.md#what-a-sweep-deletes-in-order) from the start. A public address of this kind
belongs to the machine and goes with it.

## Try them

```bash
AWS_PROFILE=range-operator bin/range test labs/acme.yaml -leak dns-on
bin/range results runs/LAB_ID/report.json runs/test-TIME.json    # both are named at the end
```

This writes [the results](results.md), with a column for each tool. Compare its row with the table
above. It needs the same as
[experiment 3](experiment-03.md#method). `experiments/05-parallel.sh all` runs all four, three
times each.

## Not tested yet

- None of the last three has been built on AWS so far.
- If the account blocks public access for its networks (VPC Block Public Access), the last
  two leaks are closed although everything was built. Then rule 2 above fails the run.
- During `internet-route`, two machines send about 2,000 packets a second each to a small
  listener ([measured in Docker](listener.md#how-many-labs-it-can-hear-at-once)). If it loses some
  of them, this leak still counts, because one token that arrived is enough. But normal labs
  that are tested at that moment end as inconclusive.

## Sources

- Which AWS call accepts which condition:
  [service authorization reference for EC2](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html)
- [What the metadata service answers](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instancedata-data-retrieval.html#instance-metadata-returns):
  401 for a request without a valid session token, 403 when it is off
- [Detaching a gateway](https://docs.aws.amazon.com/vpc/latest/userguide/delete-igw.html)
- [VPC Block Public Access](https://docs.aws.amazon.com/vpc/latest/userguide/security-vpc-bpa.html)
- [Price of a public address](https://aws.amazon.com/vpc/pricing/)
