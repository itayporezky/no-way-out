# no-way-out

It looks for a way out, and tells you if it finds one.

One YAML file builds a sealed AI-hacking lab on AWS, checks for ways out, and
deletes itself on a timer. Up to nine labs do that at the same time.

```bash
bin/range create labs/acme.yaml                              # one lab, kept if no path was found
bin/range test labs/acme.yaml -leak none:5,internet-route:3  # eight labs at once, three with a hole made on purpose
```

Every lab gets a network, an SSH login and a delete timer of its own. All labs share
[one tunnel in](docs/hub.md), and [cannot reach each other through it](docs/parallel.md).

Work in progress. What has been tested on AWS so far:

- [The account setup](docs/bootstrap.md): the daily role can only touch this project.
- [Experiment 1](docs/experiment-01.md): we can get into a machine that has no way out,
  and the lab is deleted afterwards.
- [Experiment 2](docs/experiment-02.md): we killed our own program with `kill -9` at four
  bad moments. AWS deleted the lab by itself every time, in under two minutes after its
  end time. [How that works](docs/deletion.md).
- [Experiment 3](docs/experiment-03.md): [the seal test](docs/seal-test.md) tries to get out
  of every new lab. Three normal labs in a row ended as "no path found". In a lab without
  internet, but with AWS DNS left on, both machines got data out to
  [our listener](docs/listener.md), and the lab was blocked. Nmap alone missed it.

These ran one lab at a time, and each lab had a tunnel of its own that took almost six minutes to
make.

Written, but not tried on AWS yet: [many labs at the same time](docs/parallel.md) through one
shared tunnel, [three more leaks](docs/leaks.md),
[a second opinion from AWS's own tool](docs/analyzer.md) and [labs from GitHub](docs/github.md).
Their [results](docs/results.md) will be one table, with the times.
