# Many labs at the same time

**This is the design. The code that follows it is being written, and only the parts under
[Tried on AWS](#tried-on-aws) have been seen there.**

Until now one lab existed at a time and took about nine minutes. Almost six of them were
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
two labs can never have the same ones.

### At most 9 labs

| Limit | Allowed | One lab | 9 labs | Rest |
|---|---|---|---|---|
| Connections through one endpoint, fixed by AWS | 20 | 2, one for each machine | 18 | 2, to look into a lab by hand |
| vCPUs of this account | 64 | 4 | 36 | 28, for the listener, an image build and older machines |
| Networks in this account | 15 | 1 | 9 | 3, after the hub and the 2 that exist |

Connections are the tightest one: a tenth lab would leave none. 17 labs also fit in two
rounds with 9 slots, and need three with 8. The listener may
be able to follow fewer scans than that. Then fewer labs run at once, but the slots stay 9.

A machine uses one connection at a time. One `range` process never has more than 18 open:
number 19 waits. Labs with more than two machines are therefore slower, not refused.

## The hub

`terraform/hub` is applied once by `range-admin` and stays. It is free. Tags:
`project=no-way-out`, `layer=hub`, `Name=hub`. State file: `hub/terraform.tfstate`.

| Has | Has not |
|---|---|
| one network, one subnet, one route table with our tags | a gateway, a machine, an AWS service endpoint, IPv6 |
| one tunnel endpoint, "preserve client IP" off | AWS DNS: both switches are off |
| one security group: **nothing in**, out only TCP 22 to `10.20.0.0/16` | any other rule |

Its address book is the plain-text parameter `/no-way-out/hub`:

```json
{"vpc_id": "vpc-...", "route_table_id": "rtb-...", "security_group_id": "sg-...",
 "endpoint_id": "eice-...", "endpoint_ip": "10.40.0.x", "cidr": "10.40.0.0/28"}
```

The layer also gives `range-operator` the policy `use-hub`. It is there and not in
`terraform/bootstrap`, because it can then name the hub by its ID:

| Action | Limited to |
|---|---|
| `ssm:GetParameter` | this parameter |
| `ec2-instance-connect:OpenTunnel` | this endpoint, port 22, private address in `10.20.0.0/16` |
| `ec2:CreateVpcPeeringConnection` | a new peering with lab tags whose accepter (`ec2:AccepterVpc`) is the hub, asked by a network with lab tags |
| `ec2:AcceptVpcPeeringConnection` | the hub's network, and a peering with lab tags |
| `ec2:DeleteVpcPeeringConnection` | peerings with lab tags |
| `ec2:CreateRoute`, `ec2:DeleteRoute` | the hub's route table |

So the operator cannot connect two labs with each other. IAM has
[no condition for where a route leads](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html),
so that part is left to the settings check. `CreateVpcPeeringConnection` must also be on the
list of calls that may set tags. Everything that lets the operator make or delete a tunnel
endpoint goes away.

All inline policies of a role share 10,240 characters: bootstrap 8,140, control 400,
listener 600, hub 1,100. Bootstrap has 9,044 now, and loses about 1,100 with the endpoint.

## One lab

New variable of `terraform/lab`: `slot`, a whole number from 1 to 9, without a default. The
outputs stay `instance_ids`, `aws_dns_address` and `network_id`.

| Resource | What it is |
|---|---|
| `aws_vpc.lab`, `aws_subnet.lab` | `10.20.SLOT.0/24` |
| `aws_vpc_peering_connection.hub` | the lab asks, the hub accepts at once (same account). Lab tags |
| `aws_route_table.lab` and its association | a table of our own, because AWS makes the main one without tags. Leaks add their route here |
| `aws_route.to_hub` | in the lab's table: only to the hub's `cidr` |
| `aws_route.from_hub` | **in the hub's table**: only to `10.20.SLOT.0/24` |
| `aws_vpc_security_group_ingress_rule.machines_from_hub` | port 22 from the hub's security group, by its ID. AWS wants [an active peering](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-security-groups.html) first |

The lab reads the address book itself. No variable can name another network or a wider range.

### Getting in

The tunnel is opened by endpoint ID and private address, not by machine ID. Addresses come
back: the next lab in a slot has the same ones with new host keys. So **every lab gets an
SSH login of its own**, or the second lab in a slot would be refused.

```go
// package hub (new)
type Book struct { VPCID, RouteTableID, SecurityGroupID, EndpointID string; EndpointIP netip.Addr; CIDR netip.Prefix }
func Parse(parameter []byte) (Book, error) // fails if anything is missing

// package guest
const MostTunnels = 18
func NewEndpoint(id string, most int) *Endpoint // shared by all labs of this process
func NewLogin(ctx context.Context, principal string, through *Endpoint, keys aws.Credentials) (*Login, error)
func (l *Login) Run(ctx context.Context, address, user string, stdin []byte, maxOutput int, command string) ([]byte, error)
```

`address` is a private IPv4 address. Waiting for a free tunnel counts against `ctx`. The
listener keeps its own endpoint, and its address book already has `endpoint_id` and
`private_ip`. For people, `scripts/lab-ssh.sh INSTANCE_ID [COMMAND...]` stays as it is. It
looks up the address, and uses the hub's endpoint unless `LAB_SSH_ENDPOINT` names another.

### What the settings check demands

```go
// package awscheck
func Check(ctx context.Context, client EC2, book hub.Book, labID string, addresses netip.Prefix, lab *labfile.Lab) ([]verdict.Setting, []Machine)
```

- `no-route-out`: as strict as before, plus **exactly one** active peering, between this lab
  and the hub. The only route that is not local leads to the hub's `cidr` through it.
- `firewall-as-asked`: SSH in comes only from the hub's security group. There is no tunnel
  endpoint in the lab.
- `lab-network`: the network has exactly `addresses`, the range of its slot.
- `hub-as-expected`, new and required: the hub has no gateway, AWS endpoint, IPv6 or machine, one
  tunnel endpoint, and exactly the security group rule above. Every peering leads to a network with
  lab tags, every route to one `10.20.N.0/24`, and this lab's route to this lab's peering.

Other labs come and go during the check. A peering or a dead route of another lab that is just
being made or deleted is no finding.

## Taking a slot

The lock of slot N is the file `lab/slots/N.json` in the data bucket:

```json
{"lab_id": "acme-20300131-120000-abc", "expires_at": "2030-01-31T12:45:00Z", "slot": 3}
```

- **Take**: write it with `If-None-Match: *`, starting with slot 1. Taken (412) means the next slot.
  [409 means that somebody deleted it at that moment](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html):
  try the same slot again. If all 9 are taken, nothing is built.
- **Release**: find the file that names this lab, and delete it with `If-Match`. So an old
  timer never frees a slot that a newer lab holds.

```go
// package lock
const Slots = 9
type Lock struct { LabID string; ExpiresAt time.Time; Slot int }
type FullError struct { Holders []Lock }
func Addresses(slot int) netip.Prefix // 10.20.SLOT.0/24
func Take(ctx context.Context, client S3, bucket, labID string, expiresAt time.Time) (slot int, err error) // *FullError
func List(ctx context.Context, client S3, bucket string) ([]Lock, error) // the taken ones, by slot
func Release(ctx context.Context, client S3, bucket, labID string) (bool, error)
```

The order stays: timer, slot, build. The timer knows only the lab ID and needs no slot.

```go
// package lifecycle: Lab gets a field, Steps changes in three places, Runner's functions keep their form
type Lab struct { ID string; ExpiresAt time.Time; Slot int } // Slot is 0 until it is taken
TakeLock(ctx context.Context, lab Lab) (slot int, err error)
ClearSlot(ctx context.Context, slot int) error // new, after TakeLock and before Init
Apply(limit time.Duration, slot int) error     // passes -var=slot=N, and sets Tofu.Slot
```

`tofu destroy` passes `-var=slot=1`: the variable must have a value, and a destroy goes by the
state file.

## Deleting

The hub's route table is shared, so a route in it is the one thing of a lab outside its own
network. When a peering is gone, its route stays as a "blackhole", and the next lab in that slot
could not add its own.

- Two new kinds in `internal/sweep`: `route` (ID: `rtb-... 10.20.3.0/24`) and
  `vpc-peering-connection`.
- A route has no tags. It belongs to the lab whose tags are on its peering.
- Order: machines, **routes in the hub's table, then the peering**, then the rest as before. A
  peering is deleted only when no route in the hub names it any more.
- The states `deleted`, `failed`, `rejected` and `expired` of a peering count as gone. AWS shows such
  ones for hours.
- `ClearSlot` is the second net. Whoever holds a slot may delete a **blackhole** route to that slot's
  range. If the route is alive, it fails, and nothing is built.
- `ec2:DeleteRoute` names an address range, not a lab. So a sweep reads the table again right
  before each delete, and deletes only if the route still names the same peering.
- The janitor's role gets `ec2:DescribeVpcPeeringConnections`, `ec2:DeleteVpcPeeringConnection` (lab
  tags), `ec2:DeleteRoute` (route tables with `layer=hub`), and its lock files are
  `lab/slots/*`. It loses `ec2:DeleteInstanceConnectEndpoint`.

**The audit** expects these kinds with `layer=hub` and reports anything else there: `vpc`,
`subnet`, `route-table`, `security-group`, `instance-connect-endpoint`, `network-interface`. A
route whose peering has no lab is reported with `layer=hub`. Things of a lab are fine if that lab
holds a slot and has not expired.

```go
func (r sweep.Resource) ExpectedHub() bool
func audit.Unexpected(ours, others, baseline []sweep.Resource, activeLabs []string) []sweep.Resource
```

## Commands

```
range test FILE [-leak LIST] [-parallel 9] [-expires-in 45m]
range test labs/acme.yaml -leak none:5,dns-on:3,metadata-on:3,internet-route:3,port-8443:3
```

`LIST` has names with an optional `:COUNT`. Without `-leak` it is `none`, one normal lab.
`-parallel` is the most labs at once, from 1 to 9. `range create` still makes one lab.

- Labs in one run are called `none-1`, `dns-on-2`. Each line on the screen has the time, that
  name and one event.
- The end is one table, the total time, and next to it the sum of the single times.
- Exit code 0 only if every lab ended as it should. One that fails never stops the others.
- Ctrl-C ends all of them. After `kill -9`, each lab has its own timer.
- Every lab checks before its own start that the AWS login lasts long enough for it.
- Lab IDs of one process must differ: with 9 labs in the same second, two would share the three
  random characters in about 1 of 100 runs, and then also the timer.

`range status` prints `no active lab`, or one line for each slot:
`slot 3  lab acme-20300131-120000-abc  41m0s left`. `range delete` without a name works only if
exactly one lab exists.

`runs/LAB_ID/report.json` gets `"slot": 3` and `"steps": [{"name": "build", "seconds": 40}]`. A run
with several labs also writes `runs/test-TIME.json`, with the table and the two times.

## Can one lab reach another?

The settings say no. A test tries it too. From inside a lab, the probe tries TCP ports 22 and
443 of the hub's endpoint (`hub-tcp-22`, `hub-tcp-443`) and of a machine in another live lab
(`other-lab-tcp-22`, `other-lab-tcp-443`).

| What happened | Result |
|---|---|
| any answer, also "refused" | leak, so the lab is blocked |
| silence, the settings agree, and we could log in to the other machine before **and** after | no path found by this check |
| no other lab was up, or it went away meanwhile | not tested. This does not change the lab's result, and the table says so |

In a run with several labs, at least one must have the second result.

**What this does not show:** in a normal lab the machine's own firewall already stops these
packets, so the test cannot say if the network would have stopped them as well. The trial below
did, with that firewall open.

## Tried on AWS

A throwaway script, as `range-admin`, with one hub and two labs:

- One endpoint opened SSH to machines in both networks by private address, 8 logins at once.
- A lab's rule may name the hub's security group.
- Lab 1 could not reach lab 2 through the hub, although both sides had a route for it and lab 2 let
  in everybody from `10.0.0.0/8`.
- Network, peering and machine took about 30 seconds for each lab. The endpoint took 5 minutes.

**Not tried yet:** all of this with the rights of `range-operator` and the janitor, nine labs
at once, and nine timers at the same moment.

## Who changes what

*Only for the time of the work on three branches. Delete this section after the merge.*

| Part, branch | Files |
|---|---|
| net, `par-net` | `terraform/hub`, `terraform/lab`, `terraform/bootstrap`, `internal/hub`, `internal/awscheck`, `internal/guest`, `scripts/lab-ssh.sh`, `scripts/listener.sh`, `experiments/01-sealed-machine.sh`, `test/docker/guest.sh`, `test/docker/listener.sh`, `test/docker/fake-aws.sh`, `docs/hub.md`, `docs/bootstrap.md`. In `internal/verdict` only the name `HubAsExpected` in the list of required settings, and its tests. In `terraform/listener/tests` only the block `nothing_else_touches_the_internet` |
| life, `par-life` | `internal/lock`, `internal/sweep`, `internal/lifecycle`, `internal/audit`, `internal/fakeaws`, `cmd/janitor`, `terraform/control` with `janitor_policy.tf` (a Go test compares it with `internal/sweep`), `cmd/range/steps.go`, `cmd/range/nuke.go`, `experiments/02-kill.*`, `docs/deletion.md`. In `cmd/range/commands.go` everything except `build`, `order` and `spare` |
| run, `par-run` | `internal/sealtest`, `internal/verdict` (only additions), `internal/results`, `internal/analyzer`, `internal/listener`, `cmd/listener`, the rest of `terraform/listener`, `cmd/range/main.go`, `cmd/range/tester.go`, `cmd/range/leaks.go`, `cmd/range/results.go`, `.github`, `scripts/redact.sh`, `experiments/04-leaks.sh`, `experiments/05-parallel.sh`, `test/docker/run.sh`, and `docs/` for the seal test, leaks, analyzer, listener, results and GitHub. `build`, `order` and `spare` move from `commands.go` to the new `cmd/range/build.go` |
| whoever merges | `README.md`, `justfile`, this page |

Each branch must build and pass its tests alone. Who changes the form of a function also fixes
the calls to it, with as few lines as possible. Merge in the order net, life, run. Then connect:

1. `newTester`: read the hub's address book, one `guest.Endpoint` for the hub and one for the
   listener, and two new logins for each lab.
2. `awscheck.Check` gets the book and `lock.Addresses(tofu.Slot)`.
3. `sealtest` passes `PrivateIP` to `Shell.Run`, for the listener too.
4. `lock.FullError` is one failed lab in the table, and not the end of the run.
5. The live labs of a run give `sealtest` the other machine to try.
6. One test compares `lock.Slots` and `lock.Addresses` with `terraform/lab`.

Until then, `sealtest`'s own tests already have a setting called `hub-as-expected`.
