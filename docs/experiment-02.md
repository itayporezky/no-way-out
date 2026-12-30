# Experiment 2: does a lab go away if everything here dies?

## Question

`range create` starts a timer inside AWS before it builds anything, and `range
delete` stops that timer only after everything is gone. So `kill -9` at any moment
should leave a lab that AWS deletes by itself. Does it?

## Method

You need the control layer (`terraform/control`), the base image, no active lab, and
a saved baseline. Save it once, while the account holds nothing of this project
except the base images. Only `range-admin` may write it:

```bash
just build
AWS_PROFILE=range-admin bin/range audit -save-baseline
```

`range create` also tests the lab that it built and deletes one that fails. So `destroy` and
`old-timer` need the listener too: `just listener-on`.

Then run the cases one after another: each wants an account without labs, so that "clean"
means something. Get a new MFA session when the script asks for one.

```bash
aws sts get-caller-identity --profile range-operator-mfa   # asks for the MFA code
experiments/02-kill.sh before-lock
```

| Case | Killed with `kill -9` | Minutes |
|---|---|---|
| `before-lock` | `range`, between starting the timer and taking a slot | 17 |
| `create-alone` | only `range`, while OpenTofu builds. OpenTofu goes on without it | 17 |
| `create-both` | `range` and OpenTofu, while the machine is being created | 17 |
| `destroy` | `range` and OpenTofu, while `range delete` destroys the lab | 20 |
| `old-timer` | nothing: lab A is deleted early, and its timer fires while lab B runs | 35 |
| `many` | `range` and nine OpenTofus, while one `range test` builds nine labs | 20 |

The minutes are estimates. The script finds the right moment in the normal output of
`range` and OpenTofu, so the product has no code that exists only for this test.
After the kill it checks that it hit the moment. If not, it stops and says so.

From then on it only watches, as `range-read`, which cannot change anything. If you
stop the script, it says what is left and how to delete it, but deletes nothing.

**What `many` adds.** Nine timers go off within seconds of each other, and the labs share the hub's
route table. All nine labs must go away and all slots must be free. While the dead labs
still hold every slot, the script also starts a tenth lab. It must be refused without
making anything.

**Why `old-timer` needs a trick.** A normal `range delete` stops the timer. It keeps
the timer if this computer did not build the lab, because then it cannot know whether
something elsewhere is still building it. The script moves lab A's folder out of
`runs/`, so this computer looks like another one. The timer that fires later is the
real one, started by the real `range create`.

### An untagged leftover, and the email about it

Things without our tags cannot be deleted by tag, so the audit must at least report
them. Our own roles cannot make one, so this uses `range-admin`. DHCP options are only
a saved setting: they are attached to nothing and do nothing.

See that the hourly check runs by itself. More than 65 minutes after you applied
`terraform/control` or last started the check by hand, its log must have a line with
"findings". So this can wait until the kill cases are done:

```bash
aws logs tail /aws/lambda/no-way-out-janitor --since 65m --profile range-read | grep findings
```

Make the leftover while no kill case runs, because they need a clean account. Let both
the laptop and the real Lambda find it:

```bash
leftover=$(AWS_PROFILE=range-admin aws ec2 create-dhcp-options \
  --dhcp-configurations Key=domain-name,Values=audit.test \
  --query DhcpOptions.DhcpOptionsId --output text)

AWS_PROFILE=range-read bin/range audit; echo "exit code $?"
# must list "dhcp-options" with that ID and "without our layer tag", and exit with 1

# Takes over a minute, because the check looks twice. The AWS CLI gives up after 60
# seconds and starts the check again, unless it is told to wait longer.
AWS_PROFILE=range-admin aws lambda invoke --region us-east-1 --cli-read-timeout 200 \
  --function-name no-way-out-janitor --cli-binary-format raw-in-base64-out \
  --payload '{"mode":"audit"}' /dev/stdout
# must show the ID under "findings", and an email with this ID must arrive

AWS_PROFILE=range-admin aws ec2 delete-dhcp-options --dhcp-options-id "$leftover"
AWS_PROFILE=range-read bin/range audit; echo "exit code $?"      # 0
```

The email is the point. It proves that the subscription is confirmed and that the Lambda
may send. Without it, every other alert of this design would be lost too.

### The timer's own alert

A timer that cannot finish must send an email, fail, and keep the slot. This starts one
for a lab without a name. The janitor refuses that before it asks AWS anything, so this
timer can delete nothing, and it has no slot. It can run next to the cases above.

```bash
export AWS_PROFILE=range-operator AWS_REGION=us-east-1
account=$(aws sts get-caller-identity --query Account --output text)
aws stepfunctions start-execution --name "alert-test-$(date +%s)" \
  --state-machine-arn "arn:aws:states:us-east-1:$account:stateMachine:no-way-out-delete" \
  --input "{\"lab_id\":\"\",\"expires_at\":\"$(date -u -d '+1 minute' +%FT%TZ)\"}" --query executionArn --output text
```

It tries 80 times, so wait about 45 minutes. Then an email "a lab was not deleted" must
arrive, and this must say `FAILED`:

```bash
aws stepfunctions describe-execution --profile range-read --query status --output text \
  --execution-arn EXECUTION_ARN
```

## How to read the result

The last line of a case says PASS or FAIL. `runs/exp02-CASE-TIME/` keeps the output.
All cases but `old-timer` pass only if all of this is true:

- Right after the kill, the timer runs, and the lab and its slot are as expected.
- Something of the lab still exists in the last look before it expires. Otherwise
  somebody else deleted it. Does not apply to `before-lock`, which builds nothing.
- At most 15 minutes after expiry, nothing carries the lab's tag, all slots are free, and
  the timer's own status is `SUCCEEDED`. The script asks EC2 itself, not `range`.
- `range audit` finds nothing unexpected.

`old-timer` passes only if the timer of A ran to its end and lab B then still has
exactly the same resources, its slot and its running timer. B gets the slot that A had.

The two alert tests pass only if their emails arrive.

What it does not test: a kill in every possible millisecond, or AWS itself failing.
The unit tests in `internal/lifecycle` kill a simulated `range` before every step. The
audit covers EC2 in us-east-1 only, not other services or regions.

## Result

**Yes.** All six cases passed, on 29 and 30 December 2026 in us-east-1, and both alert emails arrived.

### Nine labs at once

`many`, with the hub and slots as they are today:

| When | What was there |
|---|---|
| 28 seconds after `kill -9` | 63 things of nine half-built labs, all nine slots taken |
| 2 minutes 20 seconds after it | a tenth lab was refused: nothing built, its timer stopped |
| 43 seconds after the last lab expired | 40 things left |
| 86 seconds after | nothing left |
| 128 seconds after | all slots free, all nine timers `SUCCEEDED` |

The script looks about every 40 seconds, so the real times are a little shorter.

### One lab at a time

The other five cases ran twice: on 29 December, when every lab had a tunnel endpoint of its own, and in the night to
30 December with the hub and slots as they are today. This is the second time:

| Case | What happened | Clean after expiry |
|---|---|---|
| `before-lock` | nothing was built, the timer ran and ended | 57 seconds |
| `create-alone` | 7 things existed when `range` died, all deleted | 93 seconds |
| `create-both` | 5 things existed when both died, all deleted | 61 seconds |
| `destroy` | 7 things still existed after the kill, all deleted | 105 seconds |
| `old-timer` | A's timer ran while B was up. B kept its 7 things, its slot and its timer | does not apply |

"Clean" includes the second look of the timer and the release of the slot. The first time it took 80 to 108 seconds.

**`destroy` needed three tries, and none of the failures was the deletion.** In the first, the laptop itself crashed
while the script was watching. AWS did not need it: its log says that nothing was left of the lab 42 seconds after
expiry, and that the slot was free after 104. In the second, the tunnel refused one connection during the seal
test before the kill. So the lab was inconclusive, and `range` deleted it.

| Alert | What happened |
|---|---|
| Untagged leftover | reported by `range audit` and by the Lambda, email received |
| A timer that cannot finish | gave up after 40 minutes, status `FAILED`, email received |
| Hourly check | ran by itself an hour after the setup, nothing unexpected |

Each case ran once or twice, so this shows that the design works, not how often it could fail.
