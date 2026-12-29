# Experiment 5: do labs that run at the same time stay apart?

## Question

[Up to nine labs](parallel.md) share one tunnel endpoint, one listener and one AWS account. Does every
lab still get the right result? Can one reach another? And how much time does it save?

There is no experiment 4. `range test -leak` and [the results](results.md) took its place.

## Method

It needs the same as [experiment 3](experiment-03.md#method), and [the hub](hub.md).

```bash
aws sts get-caller-identity --profile range-operator-mfa   # asks for the MFA code
AWS_PROFILE=range-operator just listener-on
experiments/05-parallel.sh three    # login needed: 35 minutes left
experiments/05-parallel.sh all      # login needed: 50 minutes left
AWS_PROFILE=range-operator just listener-off
```

| Case | Labs |
|---|---|
| `three` | two normal ones next to one with `internet-route`, the leak that sends the listener the most |
| `all` | 17: five normal ones, and three of each of [the four leaks](leaks.md) |

## How to read the result

`range test` decides if each lab ended as it should. The script does not take its word for it. The last
line says PASS only if all of this is true:

- In the saved reports every normal lab is "ready", and every leaky one "blocked".
- At least two labs were tested at the same time.
- At least one lab tried to reach another one that was up, and could not.
- `range status` and `range audit` find nothing left.

## Result

**Yes.** Run on 29 December 2026 in us-east-1, from the laptop and [from GitHub](github.md):

| | Laptop | GitHub |
|---|---|---|
| Labs that ended as they should | 17 of 17 | 17 of 17 |
| Most labs at once | 9 | 6, because of the runner's memory |
| All together | **6 minutes 37 seconds** | **8 minutes 27 seconds** |
| Sum of the single labs | 53 minutes 5 seconds | 46 minutes 40 seconds |
| Tried to reach another live lab | 9 labs, none could | 8 labs, none could |

On GitHub, `range test` ran the same 17 labs without this script.

**With a third machine.** Later the demo lab got a [package server](packages.md), so only six labs fit at
once. The same 17 from the laptop, with this script: 17 of 17 as they should, **9 minutes 55 seconds**, 54
minutes 47 seconds for the single labs together. 9 labs tried to reach another live one, and none could.

- **One lab takes about three minutes**: 40 seconds to build, a minute and a half to test, a minute to
  delete. With an endpoint for each lab it was 8 to 11 minutes, and only one lab could exist.
- **Who noticed which leak** is in [the results](results.md), and [the leaks](leaks.md#who-notices-what)
  explain it. Nmap and AWS's analyzer each missed the same two of the four.
- **The listener kept up**, although it is a `t2.micro`.

### What went wrong first

`three` ran twice before that, in 183 and 198 seconds. Our own test was right about all three labs both
times. AWS's analyzer was not: in the first run it reported a path out of both normal labs. The cause
was [one firewall rule](analyzer.md#the-peering), which now names an address. After that the analyzer
warned that it could not look at everything, because it missed
[one read permission](analyzer.md#rights). In the second run its answers were right too. These
early runs are not in the results table.

### Before it: the trial

Before we built the hub, we tried the idea with a throwaway script and two labs:

- One endpoint opened SSH to machines in both networks, 8 logins at once.
- Lab 1 could not reach lab 2 through the hub, although both sides had a route for it and lab 2 let in
  everybody from `10.0.0.0/8`. So the network itself stops it, and not only the firewall.
- Network, peering and machine took about 30 seconds for each lab.

In the trial the hub asked for the peering. Today the lab does, because
[the permissions](hub.md#what-the-policy-allows) depend on that direction.

## What this does not show

52 labs in one account, one region and one evening are too few to say how often the test is wrong. And
the leaks are four that we thought of.
