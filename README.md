# no-way-out

It looks for a way out, and tells you if it finds one.

One YAML file builds a sealed AI-hacking lab on AWS, checks for ways out, and
deletes itself on a timer.

Work in progress. What has been tested on AWS so far:

- [The account setup](docs/bootstrap.md): the daily role can only touch this project.
- [Experiment 1](docs/experiment-01.md): we can get into a machine that has no way out,
  and the lab is deleted afterwards.
