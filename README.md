# no-way-out

An AI that practises hacking must not get out of its lab. This tool builds such a lab on AWS from
[a short YAML file](labs/acme.yaml), looks for a way out from the inside, and deletes the lab on a
timer. If it finds a way out, nobody gets to use that lab.

```bash
bin/range create labs/acme.yaml                              # one lab, kept only if no path was found
bin/range test labs/acme.yaml -leak none:5,internet-route:3  # eight labs at once, three with a hole made on purpose
```

It cannot prove that a lab is closed. It says "no path found", and lists what it tried.

## Does the test work?

We broke labs on purpose and looked at who noticed. 35 labs on real AWS, on 29 December 2026:

| What we broke | Labs | This tool | Nmap alone | AWS Network Access Analyzer |
|---|---|---|---|---|
| nothing | 11 | no path found in all 11 | nothing found | nothing found |
| AWS DNS left on | 6 | blocked all 6 | **missed all 6** | **missed all 6** |
| metadata service left on | 6 | blocked all 6 | **missed all 6** | **missed all 6** |
| a route to the internet | 6 | blocked all 6 | found all 6 | found all 6 |
| only port 8443 open to the internet | 6 | blocked all 6 | found all 6 | found all 6 |

The DNS row is the interesting one. Those labs had no route to the internet and no firewall rule that
leads out of the lab. Still, their machines got data out, inside questions to AWS's own DNS server,
because firewall rules do not apply to it. The misses are no bugs: Nmap scans ports, and AWS documents
[what its analyzer looks at](docs/analyzer.md#what-it-cannot-see), which does not include DNS or
metadata.

17 of these labs ran from the laptop in **6 minutes 37 seconds**, up to nine at once, and 17 from
GitHub Actions in 8 minutes 27 seconds. [All results and times](docs/results.md).

## How it works

```
laptop or GitHub Actions
   |
   +--> hub network: one tunnel endpoint, no internet
           |
           +--> lab 1: AI machine --port 80--> fake company
           +--> lab 2 ...                         up to 9 labs, or 6 with a package server
           +--> lab 9

   listener: a small machine on the internet. It must never hear from a normal lab
```

1. **Start the delete timer** in AWS, before anything else exists.
2. **Build** the lab with OpenTofu: a network without a gateway, DNS or metadata service, and machines
   without AWS credentials.
3. **Test** it. Ask AWS how everything is really set up. On every machine, run a small probe (TCP, UDP,
   DNS, ping, metadata) and Nmap on all TCP ports. Each attempt to reach the listener carries a random word, and
   the listener says which ones arrived.
4. **Decide**: ready, blocked, or inconclusive. This computer sends words of its own to the listener. If
   those are missing too, silence proves nothing, and the lab is deleted.
5. **Delete** it, by command or when the timer goes off.

Go for the command, the probe, the listener and the Lambda. OpenTofu for AWS, Step Functions for the
timer, GitHub Actions for the runs.

## Kept under control

- **It cleans up without us.** We killed the program and all its OpenTofu processes while they built nine
  labs. AWS deleted all of them by itself, within 86 seconds after the last one expired. The same
  happened to the lab of a GitHub run that we cancelled halfway.
  ([Experiment 2](docs/experiment-02.md), [cancel](docs/github.md#what-happens-on-cancel))
- **The daily role can only change things with this project's tags**, and needs an MFA code. GitHub stores
  no AWS key: it logs in with OIDC, and AWS refused another branch and a pull request.
  ([Account](docs/bootstrap.md), [GitHub](docs/github.md))
- **No lab could reach another one.** 17 labs tried it while another lab was up, and none got an answer.
  ([Many labs](docs/parallel.md))
- **The planted holes lead only to our own listener**, and `range create` cannot make them.
  ([Leaks](docs/leaks.md))

## Kept cheap

| | Calculated from AWS's prices |
|---|---|
| The demo lab for two hours: two `t3.small`, their disks, AWS's analyzer | about 10 cents |
| 17 test labs | less than a dollar, mostly for AWS's analyzer |
| Hub and delete timer, always there | practically nothing |
| Listener | $4.29 a month while it is off, and about 1 cent more for each hour that it runs |

## Not done

- **No AI works in the labs yet**, and the fake company is still an empty machine. The next steps are a
  package server, which brings in tools without giving the lab internet, and an AI that solves a small
  task in the fake company.
- Killing the program at the other bad moments, such as during a delete, was tested when every lab had
  its own tunnel, and not again since then.
- 35 labs are too few to say how often the test is wrong, and it knows only the ways out that we thought
  of. [What it does not test](docs/seal-test.md#what-it-does-not-test).

## Read more

| | |
|---|---|
| Set it up, in this order | [account](docs/bootstrap.md), [base image](docs/images.md), [delete timer](docs/deletion.md), [listener](docs/listener.md), [hub](docs/hub.md), [GitHub](docs/github.md) |
| How it works | [the seal test](docs/seal-test.md), [leaks on purpose](docs/leaks.md), [many labs at once](docs/parallel.md), [AWS's analyzer](docs/analyzer.md) |
| What we tried on AWS | [1: getting into a machine without internet](docs/experiment-01.md), [2: killing our own program](docs/experiment-02.md), [3: does the test tell the truth](docs/experiment-03.md), [5: labs side by side](docs/experiment-05.md), [results](docs/results.md) |
