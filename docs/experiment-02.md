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

Then run the cases one after another, because only one lab may exist. Get a new
MFA session when the script asks for one.

```bash
aws sts get-caller-identity --profile range-operator-mfa   # asks for the MFA code
experiments/02-kill.sh before-lock
```

| Case | Killed with `kill -9` | Minutes |
|---|---|---|
| `before-lock` | `range`, between starting the timer and taking the lock | 17 |
| `create-alone` | only `range`, while OpenTofu builds. OpenTofu goes on without it | 17 |
| `create-both` | `range` and OpenTofu, while the tunnel endpoint is being created | 17 |
| `destroy` | `range` and OpenTofu, while `range delete` destroys the lab | 20 |
| `old-timer` | nothing: lab A is deleted early, and its timer fires while lab B runs | 25 |

The minutes are estimates. The script finds the right moment in the normal output of
`range` and OpenTofu, so the product has no code that exists only for this test.
After the kill it checks that it hit the moment. If not, it stops and says so.

From then on it only watches, as `range-read`, which cannot change anything. If you
stop the script, it says what is left and how to delete it, but deletes nothing.

**Why `old-timer` needs a trick.** A normal `range delete` stops the timer. It keeps
the timer if this computer did not build the lab, because then it cannot know whether
something elsewhere is still building it. The script moves lab A's folder out of
`runs/`, so this computer looks like another one. The timer that fires later is the
real one, started by the real `range create`.

### An untagged leftover

Things without our tags cannot be deleted by tag, so the audit must at least report
them. Our own roles cannot make one, so this uses `range-admin`. DHCP options are only
a saved setting: they are attached to nothing and do nothing.

```bash
leftover=$(AWS_PROFILE=range-admin aws ec2 create-dhcp-options \
  --dhcp-configurations Key=domain-name,Values=audit.test \
  --query DhcpOptions.DhcpOptionsId --output text)

AWS_PROFILE=range-read bin/range audit; echo "exit code $?"
# must list "dhcp-options" with that ID and "none of our tags", and exit with 1

AWS_PROFILE=range-admin aws ec2 delete-dhcp-options --dhcp-options-id "$leftover"
AWS_PROFILE=range-read bin/range audit; echo "exit code $?"      # 0
```

## How to read the result

The last line of a case says PASS or FAIL. `runs/exp02-CASE-TIME/` keeps the output.
The first four cases pass only if all of this is true:

- Right after the kill, the timer runs, and the lab and its lock are as expected.
- Something of the lab still exists in the last look before it expires. Otherwise
  somebody else deleted it. Does not apply to `before-lock`, which builds nothing.
- At most 15 minutes after expiry, nothing carries the lab's tag, the lock is free, and
  the timer's own status is `SUCCEEDED`. The script asks EC2 itself, not `range`.
- `range audit` finds nothing unexpected.

`old-timer` passes only if the timer of A ran to its end and lab B then still has
exactly the same resources, its lock and its running timer.

What it does not test: a kill in every possible millisecond, or AWS itself failing.
The unit tests in `internal/lifecycle` kill a simulated `range` before every step. The
audit covers EC2 in us-east-1 only, not other services or regions.

## Result

Not run yet.
