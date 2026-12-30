# no-way-out

Builds AWS labs with no internet where an AI can practise hacking, tests them for ways out, and deletes them on a
timer. If it finds a way out, nobody gets to use that lab.

> **This is a research project, not a tool to rely on.** I built it to learn how to check that a lab for AI hacking
> tests is really closed. It ran on real AWS with 52 labs, but nobody has reviewed it, and it knows only the ways out
> that I thought of. Please do not use it to hold a dangerous model.


https://github.com/user-attachments/assets/230f9c14-9ce9-4d66-a2c2-3115ca82c05c


```bash
bin/range create labs/acme.yaml                              # one lab, kept only if no path was found
bin/range test labs/acme.yaml -leak none:5,internet-route:3  # eight labs at once, three with a hole made on purpose
bin/range ai LAB_ID                                          # an AI works in a lab that passed
```

It cannot prove that a lab is closed. It says "no path found", and lists what it tried.

## Why

In July 2026, Anthropic reported that [a mistake in the setup had left test machines with live internet
access](https://www.anthropic.com/news/investigating-incidents-cybersecurity-evals), and that its models had got into
the systems of three real organisations. The same month, OpenAI reported that its models had got out of a test [through
a package proxy that they were allowed to use](https://openai.com/index/hugging-face-model-evaluation-security-incident/).

So here every lab is tested before an AI gets it, and the package server has no way to the internet: checked packages
are copied in from outside.

## Does the test work?

I broke labs on purpose and looked at who noticed. 52 labs on real AWS, on 29 December 2026:

| What I broke | Labs | This tool | Nmap alone | AWS Network Access Analyzer |
|---|---|---|---|---|
| nothing | 16 | no path found | nothing found | nothing found |
| AWS DNS left on | 9 | blocked all | **missed all** | **missed all** |
| metadata service left on | 9 | blocked all | **missed all** | **missed all** |
| a route to the internet | 9 | blocked all | found all | found all |
| only port 8443 open to the internet | 9 | blocked all | found all | found all |

The DNS labs had no route to the internet, and still got data out, inside questions to AWS's own DNS server.
Firewall rules do not apply to it, Nmap only scans ports, and
[AWS's analyzer does not look at DNS](docs/analyzer.md#what-it-cannot-see). [All results and times](docs/results.md).

## Can an AI work in there?

Yes. It had to find a secret in a password file, and the lab had nothing to open it with. It ran `pip install`,
`range` checked the package outside and copied it in, and the AI opened the file. That took 2 minutes 56 seconds
and $0.0022 for the model. [The run step by step](docs/ai-run.md).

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

1. **Start the delete timer** in AWS, before anything else exists. It works [even if my program is killed](docs/experiment-02.md).
2. **Build** a network without a gateway, DNS or metadata service, and machines without AWS credentials.
3. **Test** it from every machine, with a probe and Nmap. Each attempt carries a random word, and the listener
   says which ones arrived.
4. **Decide**: ready, blocked, or inconclusive. If the listener does not hear my own test words either, silence proves nothing.
5. **Let the AI work.** The model runs outside and sends commands as text. [Packages are checked](docs/packages.md)
   before they go in, and the AI has [limits](docs/ai.md) for money and time.
6. **Delete** it, by command or by the timer.

Written in Go and OpenTofu. GitHub [stores no AWS key](docs/github.md), and the daily AWS role can
[only change this project's things](docs/bootstrap.md).

**Cost:** about 15 cents for the demo lab for two hours, and $4.29 a month for the listener while it is off.

## Limits

- 52 labs and a few AI runs are too few to say how often the test is wrong, or how often an AI succeeds.
- It knows only [the ways out that I thought of](docs/seal-test.md#what-it-does-not-test), and it tests before the AI
  starts, not while it works.
- The names of requested packages are [a small signal to the outside](docs/packages.md#what-this-does-not-stop).
- Only Python packages come in.

## Read more

| | |
|---|---|
| Set it up, in this order | [account](docs/bootstrap.md), [base image](docs/images.md), [delete timer](docs/deletion.md), [listener](docs/listener.md), [hub](docs/hub.md), [GitHub](docs/github.md) |
| How it works | [seal test](docs/seal-test.md), [packages](docs/packages.md), [AI](docs/ai.md), [made-up company](docs/company.md), [leaks on purpose](docs/leaks.md), [many labs at once](docs/parallel.md), [AWS's analyzer](docs/analyzer.md) |
| Experiments | [1: a machine without internet](docs/experiment-01.md), [2: killing my own program](docs/experiment-02.md), [3: does the test tell the truth](docs/experiment-03.md), [5: labs side by side](docs/experiment-05.md), [6: tools without internet](docs/experiment-06.md), [7: an AI at work](docs/experiment-07.md) |

## Disclaimer

This project comes as it is, without any warranty, and you use it at your own risk. I am not responsible for any damage,
data loss, AWS costs or security incidents that come from using it. "No path found" is not a guarantee that a lab is
closed. Use it only in an AWS account that is yours, and only against systems that you own or have permission to test.

[MIT license](LICENSE)
