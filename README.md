# no-way-out

It looks for a way out, and tells you if it finds one.

One YAML file builds a sealed AI-hacking lab on AWS, checks for ways out, and
deletes itself on a timer.

Work in progress. What has been tested on AWS so far:

- [The account setup](docs/bootstrap.md): the daily role can only touch this project.
- [Experiment 1](docs/experiment-01.md): we can get into a machine that has no way out,
  and the lab is deleted afterwards.
- [Experiment 2](docs/experiment-02.md): we killed our own program with `kill -9` at four
  bad moments. AWS deleted the lab by itself every time, in under two minutes after its
  end time. [How that works](docs/deletion.md).

Written, but not tested on AWS yet:

- [The seal test](docs/seal-test.md): it tries to get out of every new lab, and a lab that
  fails is deleted.
- [The listener](docs/listener.md): the witness outside, which hears what gets out of a lab.
