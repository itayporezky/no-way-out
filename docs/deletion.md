# How labs get deleted

A lab must disappear even if the laptop that built it is switched off. So the last
word is inside AWS, and it goes by tags, not by OpenTofu's record of the lab, which
can be incomplete after a crash. Up to nine labs live at the same time, and each one is
deleted on its own: one that fails or is late changes nothing for the others.

| Who deletes | When | How |
|---|---|---|
| `range delete` | you ask for it | `tofu destroy`, then a sweep by tag |
| the timer | the lab expires | sweep by tag |
| nobody | every hour | a check that only sends an email |

## The parts

`terraform/control` is applied once and stays. It costs practically nothing while
idle: a timer that waits is free, and the rest fits in what AWS gives away each month
([Step Functions](https://aws.amazon.com/step-functions/pricing/),
[Scheduler](https://aws.amazon.com/eventbridge/pricing/)). The logs cost cents.

- **The timer** is a Step Functions state machine, `no-way-out-delete`. Every lab gets
  its own execution, named after the lab.
- **The janitor** is one small Lambda (`cmd/janitor`) with three jobs: `sweep`,
  `release` and `audit`. Its role can only delete things that carry both tags
  `project=no-way-out` and `layer=lab`, and routes in the hub's table. AWS checks that, so
  a bug in our code cannot delete the older things in this account.
- **The slots** are the files `lab/slots/1.json` to `9.json` in the data bucket. Each names
  the lab that has the slot, and so [the addresses](parallel.md#addresses-and-slots) that
  belong to it. A missing file means that the slot is free.
- **The check** is the janitor's `audit`, started every hour by EventBridge Scheduler.

## What the timer does

1. Wait until `expires_at`.
2. Sweep: one pass over everything with this lab's tag. While anything is left, the pass
   counts as failed, and Step Functions tries again after 30 seconds, 80 times. That is
   at least 40 minutes. An error from AWS counts as failed too, never as "nothing left".
3. Wait a minute and sweep again. AWS lists can be late, and a create that was cut off
   may still have had a request under way.
4. Free the slot.

If step 2, 3 or 4 fails for good, it sends an email and fails, and **the slot stays
taken**. So no new lab gets the addresses of one that still exists. The other slots go on.

**Why the timer starts before the slot is taken.** The order is timer, slot, build. If
`range` is killed between any two of them, a timer is already running. If other labs have
all nine slots, the new timer is stopped and nothing was built.

**Why an old timer is harmless.** Say lab A is deleted early, lab B gets its slot, and then
A's timer goes off. It looks only for things tagged with A and finds none. It looks for a
slot file with A's name, finds B's, and leaves it. The delete also names the exact version
of the file that was read, so a slot that changed hands in between stays too.

**Many timers at the same moment** do not wait for each other. AWS may refuse some calls
then, because the account asks too much at once. The janitor repeats such a call up to 10
times, and what still fails is tried again 30 seconds later. The same happens if the account
may not run enough Lambdas at once, which is
[possible in a new one](https://docs.aws.amazon.com/lambda/latest/dg/gettingstarted-limits.html).
Nine timers and the hourly check need 10. In [experiment 2](experiment-02.md#nine-labs-at-once) nine
timers went off within seconds of each other, and everything was deleted.

**What a sleeping laptop can do.** OpenTofu runs under a time limit that ends 5 minutes
before the lab expires, but that clock stops while the laptop sleeps. If it falls asleep
early in a build, the timer can find an empty lab and end, and OpenTofu goes on building
when the laptop wakes up. So `range create` looks at the real time once more after the
build, and deletes a lab that came too late. One gap is left: if `range` was
also killed, or its AWS login ends before it is done, only the hourly check below reports
that lab. Its machines still switch themselves off 130 minutes after they started.

## What a sweep deletes, in order

Machines, the lab's route in the hub, the peering, internet gateway, loose network
interfaces, firewall rules, security groups, subnets, route tables, the network, loose
disks, DHCP options, and what [AWS's analyzer](analyzer.md) was asked about the lab.

That is everything `range-operator` can create for a lab. A pass does not wait: a
stopping machine holds on to its network for about a minute, AWS refuses to delete that
network with "dependency violation", and the next pass gets it.

- **Untagged things in a lab's network** count as part of the lab, because AWS makes some,
  such as a machine's network card. They go with the machine or the network. A
  loose untagged network interface is the exception: IAM cannot tell whose network it is
  in, so the janitor's role may not delete it. It then ends in an alert.
- **The route in the hub** is the one thing of a lab outside its own network. AWS does not
  delete it together with the peering. It would stay as a dead route, and block the next lab
  in the slot. A route cannot have tags, so it belongs to the lab whose peering it leads to.
  That is why the route goes first, and the peering only when no route in the hub leads to it.
- **A route is deleted by its addresses**, and the next lab in the slot has the same ones.
  So a sweep reads the hub's table again right before, and deletes the route only if it
  still leads to the dead lab. Between that look and the delete are some milliseconds. If a
  new lab got the slot in them, it would lose its route: nobody could log in, and its test
  would end as inconclusive.
- **`tofu destroy` does not look at all.** [It deletes the route by table and addresses](https://github.com/hashicorp/terraform-provider-aws/blob/v6.75.0/internal/service/ec2/vpc_route.go).
  So if a laptop falls asleep during `range delete` and wakes up when a new lab has the slot, that
  lab loses its route, with the same result. It is still deleted on time.
- **A new lab looks too.** Before it builds, it deletes a dead route to its own addresses. If
  the route still works, an older lab is not gone, and nothing is built.
- **Images are never deleted**, even with lab tags. Without the base image no lab starts.
- Anything with another project's tag is left alone, wherever it is.

## The hourly check

It sends an email, and deletes nothing, if it finds:

- a lab resource whose lab has no slot, or expired more than 15 minutes ago
- a slot whose lab expired more than 15 minutes ago
- a route in the hub that belongs to no lab
- anything else in [the hub](parallel.md#the-hub) that does not belong there, such as a machine or a gateway.
  Its network, subnet, route table, security group and tunnel endpoint are expected. It
  does not count them: a second one is found by the settings check of every lab
- a machine or network of an image build. A build takes up to half an hour, so **one
  email while you build an image is normal**. The base images themselves are fine.
- the listener's machine, if it has been running for more than 12 hours. It switches
  itself off after 8, so this means that something went wrong. The email comes every
  hour until the machine is off. The rest of [the listener](listener.md) is expected.
- anything else in the listener's layer or network, such as a NAT gateway
- something with our project tag in any other layer, or in none
- something in EC2 in us-east-1 that has no project tag and is not in the baseline
- no baseline, or no answer from AWS

Before it sends anything it looks again after a minute, so that a lab that is just
starting or stopping does not cause an alert.

**The baseline** is the list of what the account held before this project. It is the file
`control/baseline.json` in the data bucket:

```json
[{"type": "vpc", "id": "vpc-..."}, {"type": "volume", "id": "vol-..."}]
```

Record it when no lab exists, and read the list before you save it: whatever is in it is
never reported again. Only `range-admin` can write there. `range-operator` cannot, so it
cannot hide a leftover.

```bash
just build
AWS_PROFILE=range-admin bin/range audit -save-baseline
```

If one of the older projects makes something new, the check reports it once an hour.
Look at it, then record the baseline again.

What it does not see: other regions, and other services such as Lambda, S3 or load
balancers. `range-operator` cannot make anything there except files in our own buckets.
It leaves out network interfaces that AWS services manage themselves in older networks, and
analyzer questions without our tag, which cost nothing.

**If the check itself breaks**, AWS notices (`terraform/control/alarms.tf`). The janitor ends every
check that worked with the line `audit finished`. If there is none for 3 hours, CloudWatch sends an email,
and another one when the checks are back. A second alarm watches for a timer that failed, so you
may get two emails about the same lab. **One gap is left:** all of these emails go through the same
topic to the same address. If that is broken, nobody hears anything. `range audit` runs the same comparison
from the laptop, but gives an expired lab no 15 minutes of patience.

## Setup

```bash
just janitor                              # builds bin/janitor.zip
aws sts get-caller-identity --profile range-admin-mfa
export AWS_PROFILE=range-admin
cd terraform/control

cat > local.auto.tfvars <<EOT              # git-ignored
alert_email = "YOU@EXAMPLE.COM"
data_bucket = "$(jq -r .data_bucket ../../config.local.json)"
EOT

tofu init -backend-config="bucket=$(jq -r .state_bucket ../../config.local.json)"
tofu plan -out=control.tfplan && tofu apply control.tfplan
rm control.tfplan
```

Then **click the link in the email from AWS**. Until you do, alerts go nowhere. Record the
baseline next. The first check
[runs right after the apply](https://docs.aws.amazon.com/scheduler/latest/UserGuide/schedule-types.html),
so it says that there is none. That is normal once.

After a change in `cmd/janitor`, `internal/sweep` or `internal/lock`, run `just janitor`
again before `tofu plan`. The same source gives the same zip, so the plan shows a change
only if there is one. To see if AWS runs the janitor of the code in front of you:

```bash
AWS_PROFILE=range-read just janitor-check
```

## When an alert arrives

1. See what is left and why. The email has the last error. The log has every pass:

   ```bash
   aws logs tail /aws/lambda/no-way-out-janitor --since 2h --profile range-read
   ```

2. Fix the cause. For something the janitor may not delete, delete it by hand as
   `range-admin`.
3. Run `range delete LAB_ID`. It sweeps again and frees the slot once nothing is left. A
   route in the hub that belongs to no lab needs nothing: the next lab in that slot deletes
   it.

If a killed image build is what is left, `range nuke` lists it and `range nuke yes` deletes
it. That also deletes every lab and the base images, so run `just image` afterwards.

Do not delete a slot file by hand while anything is left. It keeps the next lab away from
these addresses.

## Remove it all

First make sure that no lab exists. Destroying this layer stops every timer.

```bash
cd terraform/control
AWS_PROFILE=range-admin tofu destroy
```

This also takes the timer permissions away from `range-operator` and `range-read`.
