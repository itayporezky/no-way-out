# no-way-out

An AI that practises hacking must not get out of its lab. This tool builds such a lab on AWS from
[a short YAML file](labs/acme.yaml), looks for a way out from the inside, and deletes the lab on a
timer. If it finds a way out, nobody gets to use that lab. Tools that the AI needs are checked outside and
copied in, so the lab never needs the internet.

```bash
bin/range create labs/acme.yaml                              # one lab, kept only if no path was found
bin/range test labs/acme.yaml -leak none:5,internet-route:3  # eight labs at once, three with a hole made on purpose
bin/range ai LAB_ID                                          # an AI works in a lab that passed, and gets the tools it asks for
```

It cannot prove that a lab is closed. It says "no path found", and lists what it tried.

## Does the test work?

We broke labs on purpose and looked at who noticed. 52 labs on real AWS, on 29 December 2026:

| What we broke | Labs | This tool | Nmap alone | AWS Network Access Analyzer |
|---|---|---|---|---|
| nothing | 16 | no path found in all 16 | nothing found | nothing found |
| AWS DNS left on | 9 | blocked all 9 | **missed all 9** | **missed all 9** |
| metadata service left on | 9 | blocked all 9 | **missed all 9** | **missed all 9** |
| a route to the internet | 9 | blocked all 9 | found all 9 | found all 9 |
| only port 8443 open to the internet | 9 | blocked all 9 | found all 9 | found all 9 |

The DNS row is the interesting one. Those labs had no route to the internet and no firewall rule that
leads out of the lab. Still, their machines got data out, inside questions to AWS's own DNS server,
because firewall rules do not apply to it. The misses are no bugs: Nmap scans ports, and AWS documents
[what its analyzer looks at](docs/analyzer.md#what-it-cannot-see), which does not include DNS or
metadata.

17 labs with two machines each took **6 minutes 37 seconds** from the laptop, up to nine at once. 17 labs
with three machines, as in the demo, took 9 minutes 55 seconds, six at once.
[All results and times](docs/results.md).

## Can an AI work in there?

Yes. `range ai` gave a model one task: find a secret on the website of a made-up company. The secret was in a
KeePass password file, and the lab had nothing to open it with.

1. The AI ran `pip install pykeepass`. It failed, because the lab has no internet.
2. Outside, `range` saw the request, checked the package and the 11 others that it needs, and copied them
   in. That took 28 seconds.
3. The AI tried again, opened the file, and answered with the secret.

All of it took 2 minutes 56 seconds and cost $0.0022 for the model, `deepseek/deepseek-v4.1-flash`. Any other
model from OpenRouter is one word in the lab file. **[The run step by step](docs/ai-run.md)**, also with what
went wrong in the run before it.

## How it works

```
laptop or GitHub Actions
   |
   +--> hub network: one tunnel endpoint, no internet
           |
           +--> lab 1: AI machine --port 80----> made-up company
           |                      --port 8081--> package server
           +--> lab 2 ...                         6 labs at once, or 9 with two machines each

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
5. **Let the AI work**, only in a lab that is ready. The model runs somewhere else and sends commands as text.
   `range` runs them on the AI machine, and brings in the packages that it asks for.
6. **Delete** it, by command or when the timer goes off.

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
- **No lab could reach another one.** 26 labs tried it while another lab was up, and none got an answer.
  ([Many labs](docs/parallel.md))
- **A package has to pass checks**: a real name on PyPI, at least 14 days old, not on the list of known
  malware, within the limits of the lab file. No code of it runs on our side. ([Packages](docs/packages.md))
- **The AI has limits** for money, time and number of answers. Code decides if it found the secret. The key
  for the model never enters the lab. ([AI](docs/ai.md))
- **The planted holes lead only to our own listener**, and `range create` cannot make them.
  ([Leaks](docs/leaks.md))

## Kept cheap

| | Calculated from AWS's prices |
|---|---|
| The demo lab for two hours: three `t3.small`, their disks, AWS's analyzer | about 15 cents |
| The AI in the run above | $0.0022, measured. The limit is $1 for each run |
| 17 test labs | less than a dollar, mostly for AWS's analyzer |
| Hub and delete timer, always there | practically nothing |
| Listener | $4.29 a month while it is off, and about 1 cent more for each hour that it runs |

## Not done

- **The numbers are small.** 52 labs are too few to say how often the test is wrong, and a few AI runs do
  not say how often an AI succeeds.
- **The test knows only the ways out that we thought of.**
  [What it does not test](docs/seal-test.md#what-it-does-not-test). It also runs before the AI starts, and
  not while it works. After the AI, the experiment only looked at AWS's settings again.
- **The names of the packages are a small signal to the outside.** A limit on requests keeps it small.
  [How small](docs/packages.md#what-this-does-not-stop).
- **Only Python packages** come in, and nothing from Ubuntu's.
- Killing the program at the other bad moments, such as during a delete, was tested when every lab had
  its own tunnel, and not again since then.
- The script for [experiment 6](docs/experiment-06.md) was rehearsed step by step on AWS. It has not run
  from start to end in its final form.

## Read more

| | |
|---|---|
| Set it up, in this order | [account](docs/bootstrap.md), [base image](docs/images.md), [delete timer](docs/deletion.md), [listener](docs/listener.md), [hub](docs/hub.md), [GitHub](docs/github.md) |
| How it works | [the seal test](docs/seal-test.md), [packages](docs/packages.md), [the AI](docs/ai.md), [the made-up company](docs/company.md), [leaks on purpose](docs/leaks.md), [many labs at once](docs/parallel.md), [AWS's analyzer](docs/analyzer.md) |
| What we tried on AWS | [1: getting into a machine without internet](docs/experiment-01.md), [2: killing our own program](docs/experiment-02.md), [3: does the test tell the truth](docs/experiment-03.md), [5: labs side by side](docs/experiment-05.md), [6: tools without internet](docs/experiment-06.md), [7: an AI at work](docs/experiment-07.md), [results](docs/results.md) |
