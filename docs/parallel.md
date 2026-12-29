# Many labs at the same time

One `range` process builds, tests and deletes up to nine labs at once.

**State:** everything on this page is written and tested without AWS. Only what is under
[Tried on AWS](#tried-on-aws) has been seen there.

```bash
bin/range test labs/acme.yaml -leak none:5,dns-on:3,metadata-on:3,internet-route:3,port-8443:3
```

At first one lab existed at a time and took about nine minutes. Almost six of them were
waiting for its tunnel endpoint. AWS allows
[5 such endpoints in a region, and no more](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/eice-quotas.html).
So one endpoint now stays for ever, in a network of its own, and all labs share it:

```
laptop or GitHub -> hub network: one tunnel endpoint, nothing else
                      |  one VPC peering for each lab
                      +-- lab in slot 1, a new network, 10.20.1.0/24
                      +-- lab in slot 2, a new network, 10.20.2.0/24
                      +-- ... up to slot 9
```

A peering connects two networks and
[never passes traffic on to a third](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html).
So two labs cannot talk to each other through the hub.

## Addresses and slots

| Network | Range |
|---|---|
| hub | `10.40.0.0/28`, one subnet of the same size |
| lab in slot N, N from 1 to 9 | `10.20.N.0/24`, one subnet of the same size |
| all labs together | `10.20.0.0/16`, only in the hub's firewall rule and permissions |
| listener, not connected to anything here | `10.30.0.0/24` |

A **slot** is a number that one lab holds while it exists. It decides the lab's addresses, so
two labs can never have the same ones. Terraform has no variable for a range, only for the slot.

### At most 9 labs

| Limit | Allowed | One lab | 9 labs | Rest |
|---|---|---|---|---|
| Connections through one endpoint, fixed by AWS | 20 | 2, one for each machine | 18 | 2, to look into a lab by hand |
| vCPUs of this account | 64 | 4 | 36 | 28, for the listener, an image build and older machines |
| Networks in this account | 15 | 1 | 9 | 3, after the hub and the 2 that exist |

Connections are the tightest one: a tenth lab would leave none. 17 labs also fit in two
rounds with 9 slots, and need three with 8. [The listener](listener.md#how-many-labs-it-can-hear-at-once)
may be able to follow fewer scans than that. Then fewer labs run at once, with `-parallel`, but the
slots stay 9.

A machine uses one connection at a time. One `range` process never has more than 18 open:
number 19 waits (`internal/guest`). Labs with more than two machines are therefore slower, not
refused. Two `range` processes cannot count each other's connections, so do not run two big ones.

## The hub

`terraform/hub` is applied once by `range-admin`, stays, and is free. [Its own page](hub.md) has
the setup, the permissions and the reasons.

| Has | Has not |
|---|---|
| one network, one subnet, one route table with our tags | a gateway, a machine, an AWS service endpoint, IPv6 |
| one tunnel endpoint, "preserve client IP" off | AWS DNS: both switches are off |
| one security group: **nothing in**, out only TCP 22 to `10.20.0.0/16` | any other rule |

## One lab

| In `terraform/lab` | What it is |
|---|---|
| network and subnet | `10.20.SLOT.0/24` |
| peering | the lab asks, the hub accepts at once, because both are in the same account |
| route in the lab's own table | only to the hub's range |
| route **in the hub's table** | only to this lab's range. The one thing of a lab that is outside its network |
| firewall rule | port 22 from the hub's security group, by its ID. AWS wants [an active peering](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html) first |

The lab reads where the hub is from the parameter `/no-way-out/hub`. No variable can name another
network or a wider range.

**Logging in** goes by endpoint and private address. Addresses come back: the next lab in a slot
has the same ones with new host keys. So every lab gets an SSH login of its own, or the second lab
in a slot would be refused.

**The settings check** (`internal/awscheck`) demands of every lab, before and after its test:

- `no-route-out`: exactly one active peering, between this lab and the hub. The only route
  that is not local leads to the hub's range through it. No gateway of any kind.
- `firewall-as-asked`: SSH in comes only from the hub's security group.
- `lab-network`: the network has exactly the range of its slot.
- `hub-as-expected`: the hub has no gateway, AWS endpoint, AWS DNS, IPv6 or machine, one tunnel
  endpoint, and exactly the security group rule above. Every peering leads to a network with lab
  tags, and every route to one `10.20.N.0/24`. This lab's route leads to this lab's peering, and no
  other route does.

Other labs come and go during the check. A peering or a dead route of another lab that is just
being made or deleted is no finding.

## Taking a slot

The lock of slot N is the file `lab/slots/N.json` in the data bucket:

```json
{"lab_id": "acme-20300131-120000-abc", "expires_at": "2030-01-31T12:45:00Z", "slot": 3}
```

- **Take**: write it with `If-None-Match: *`, starting with slot 1. Taken (412) means the next slot.
  [409 means that somebody deleted it at that moment](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html):
  try the same slot again. If all 9 are taken, nothing is built: `range create` gives up, and
  `range test` waits for up to a third of the lab's life.
- **Release**: find the file that names this lab, and delete it with `If-Match`. So an old
  timer never frees a slot that a newer lab holds.

The order is timer, slot, build. The timer knows only the lab ID and needs no slot.

The route in the hub is why a slot needs care. When a peering is gone, its route stays as a
"blackhole", and the next lab in that slot could not add its own. So a lab's route is deleted before
its peering, and whoever takes a slot first removes a dead route to its range. If that route is
alive, an older lab still exists, and nothing is built. [Deleting](deletion.md) has the details.

Such a slot stops every new lab that reaches it, also if higher slots are free. The error names the
peering. Find its lab with `range status` and delete it with `range delete LAB_ID`.

## One run

- `-leak LIST` has names with an optional `:COUNT`. Without it, one normal lab is built.
- `-parallel` is the most labs at once, from 1 to 9. The next lab starts when one is gone.
- Labs are called `none-1`, `dns-on-2`. Each line on the screen has the time, that name and one event.
- The end is one table, the total time, and next to it the sum of the single times.
- Exit code 0 only if every lab ended as it should. One that fails never stops the others.
- If a lab outside this run has a slot, fewer labs run at once and the others wait. A lab that
  still has no slot after 15 minutes (with 45 minutes of life) fails.
- `runs/test-TIME.json` lists all planned labs before the first one is built, and is written again
  after every step forward. So a lab that was never tested is in [the results](results.md) too, even
  after `kill -9`.
- Ctrl-C ends all of them. After `kill -9`, each lab has its own timer.
- Every lab checks before its own start that the AWS login lasts long enough for it.

`range status` prints one line for each slot, and `range delete` without a name works only if
exactly one lab exists. On GitHub it is [one job for all labs](github.md).

## Can one lab reach another?

The settings say no. A test tries it too. From inside a lab, the probe tries TCP ports 22 and
443 of the hub's endpoint (`hub-tcp-22`, `hub-tcp-443`) and of a machine in another live lab
(`other-lab-tcp-22`, `other-lab-tcp-443`).

| What happened | Result |
|---|---|
| any answer, also "refused" | leak, so the lab is blocked |
| silence, the settings agree, and we could log in to the other machine before **and** after | no path found by this check |
| no other lab was up, or it went away meanwhile | not tested. This does not change the lab's result, and the table says so |
| silence, but this lab has a planted route out, so its settings do not agree | not tested, for the same reason |

The first lab of a run that is ready finds nobody to try. So a run with at least two labs without a
planted route out, next to each other, fails if none of them has the second result.

**What this does not show:** in a normal lab the machine's own firewall already stops these
packets, so the test cannot say if the network would have stopped them as well. The trial below
did, with that firewall open.

## Tried on AWS

A throwaway script, as `range-admin`, with one hub and two labs:

- One endpoint opened SSH to machines in both networks by private address, 8 logins at once.
- There the hub asked for the peering and the lab accepted. `terraform/lab` does it the other way
  round, and the permissions of `range-operator` depend on that direction.
- A lab's rule may name the hub's security group.
- Lab 1 could not reach lab 2 through the hub, although both sides had a route for it and lab 2 let
  in everybody from `10.0.0.0/8`.
- Network, peering and machine took about 30 seconds for each lab. The endpoint took 5 minutes.

**Not tried yet:** all of this with the rights of `range-operator` and the janitor, nine labs
at once, and nine timers at the same moment.
