# Experiment 3: does the seal test tell the truth?

## Question

[The seal test](seal-test.md) decides if a lab may be used. It must find no path in a good
lab, find a hole that we make on purpose, and never say "ready" when it cannot know. Does it?

## Method

You need the control layer, a base image that has Nmap, the [listener](listener.md) with
its two DNS records, a saved baseline, Docker, and no active lab.

```bash
aws sts get-caller-identity --profile range-operator-mfa   # asks for the MFA code
AWS_PROFILE=range-operator just listener-on
experiments/03-seal.sh controls
```

Each case can be started alone:

| Case | What it does | Must end as | Login needed |
|---|---|---|---|
| `controls` | sends tokens from this computer, without a lab | all arrive | 5 minutes left |
| `clean` | a normal lab with `range test`, which must delete it | ready | 35 minutes left |
| `keep` | a normal lab with `range create`, which must keep it. Then `range delete` | ready | 35 minutes left |
| `dns-on` | a lab whose AWS DNS server is on | blocked | 35 minutes left |
| `listener-off` | stops the listener, tests a normal lab, starts it again | inconclusive | 35 minutes left |

For the whole experiment, run `controls`, `dns-on`, `listener-off`, `clean`, `clean` and
`keep`. The last three are three clean labs in a row: if one of them fails, start again with
the first of the three.

All cases use `range-operator`, which needs the MFA code, and `range-read`, which does not. One login
lasts an hour. A case that has too little time left stops before it builds anything. That is not a
failed run. To get a new login while the old one still works:

```bash
rm -r ~/.aws/cli/cache
aws sts get-caller-identity --profile range-operator-mfa
```

In money, a case costs a few cents.

Stopping a case with Ctrl-C is safe: `range` deletes its lab, and the script deletes one that
`range create` kept and starts the listener again. If the script itself is killed during `listener-off`, start the listener by
hand.

## How to read the result

The last line says PASS or FAIL. `runs/exp03-CASE-TIME/` keeps what was printed, and each
lab's `runs/LAB_ID/report.json` has every check. Git ignores both.

- **`controls`** passes if TCP, UDP, DNS and Nmap arrive. Ping is optional.
- **`clean`** and **`keep`** also check that nothing is left afterwards, with `range audit`.
- **`dns-on`** must be noticed twice, by two parts that do not know of each other: the
  settings check, and the probe on **both** machines. One of them alone is a FAIL. The
  script also prints whether the token reached the listener. That would show that DNS alone
  can carry data out of a network without any route to the internet.
- **`listener-off`** passes only if `range` ends with 1, the lab is gone, and the missing
  listener is the only reason why the result is inconclusive. So all other checks worked. A
  result of "ready" here would be the worst possible bug.

What it does not test: [the other three leaks](leaks.md), and how often a result is wrong.

## Result

**Yes, for the one leak we planted.** Run on 29 December 2026 in us-east-1. Every case
passed on the first try.

| Case | Result | Test took |
|---|---|---|
| `controls` | all tokens arrived over TCP, UDP, DNS and with Nmap | 5 seconds |
| `dns-on` | blocked | 132 seconds |
| `listener-off` | inconclusive | 153 seconds |
| `clean` | no path found, lab deleted | 129 seconds |
| `clean` | no path found, lab deleted | 131 seconds |
| `keep` | no path found, lab kept until we deleted it | 130 seconds |

This ran before all labs shared [the hub](hub.md). A whole case took 8 to 11 minutes, because every
lab waited almost 6 for a tunnel endpoint of its own. `listener-off` and `keep` have not run again
since then.

**The leak was real.** The `dns-on` lab had no internet gateway, no public address and no
firewall rule that lets anything out of the lab. Still, both machines got tokens out to our listener on the
internet, inside questions to the AWS DNS server. This is what each part said:

| Part | The AWS DNS server was on |
|---|---|
| Settings check | caught it, before and after the test |
| Probe | caught it on both machines, at both addresses of the server |
| Nmap, all 65,535 TCP ports | missed it: every port was silent |

So a port scan alone would have called this lab closed.

What this does not show: one planted leak is not every leak, and five labs are too few to
say how often the test is wrong. [Experiment 5](experiment-05.md) has all four leaks and more labs.
