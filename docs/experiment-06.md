# Experiment 6: can a lab without internet still get new tools?

## Question

The lab has no way to the internet. Can `pip install` still work in it, for a package that nobody
prepared? And does the lab stay closed while that happens?

## Method

It needs the same as [experiment 3](experiment-03.md#method), and [the hub](hub.md).

```bash
aws sts get-caller-identity --profile range-operator-mfa   # asks for the MFA code
AWS_PROFILE=range-operator just listener-on
experiments/06-packages.sh          # about 20 minutes
AWS_PROFILE=range-operator just listener-off
```

The script builds one lab, plays the AI with `pip` on the machine `ai`, and runs
[`range imports`](packages.md) outside. It does not trust that command: it passes only on what pip in the
lab says, and what the decisions on disk say.

## Result

**Yes.** Rehearsed step by step on AWS on 29 December 2026, in a real lab with the real PyPI. The final
script has not run from start to end yet, and some code was changed after the rehearsal.

| Step | What happened |
|---|---|
| `pip install dirsearch`, before the import | failed, as it should |
| Import of `dirsearch` 0.5.0 | **45 seconds**: checked and copied in, with 26 packages that it needs. 27 files, 6.9 MB |
| The same `pip install` again | worked, and the tool runs |
| A made-up name | refused: `no package on PyPI has this name` |
| `ag2-extension`, on PyPI since that day | refused: `newer than 14 days` |
| Names that pip would never send | dropped |
| `kill -9` in the middle of copying `numpy` | pip saw no page, so nothing half finished |
| Started again | the second copy arrived, and numpy 2.5.5 works. 73 seconds, with the killed copy |
| Can the lab reach PyPI by itself now? | no |
| AWS's settings afterwards | still right |
| A restart of `range imports` | decided nothing twice |
| The lab is deleted while `range imports` runs | the command ends by itself |

One step was left out: the limit on the number of requests. The Docker test `test/docker/packages.sh`
covers it.

### What went wrong first

Both mistakes were in the script, not in the tool:

- **It killed the wrong process.** A shell function started `range imports`, so `$!` was the number of
  the shell around it. The `kill -9` hit that shell, and the import went on. A warning from SSH had also
  landed in the file from which the script reads if the kill worked.
- **It read pip's settings the wrong way.** pip 24.0's `pip config get` finds a setting in `/etc/pip.conf`
  only with `--global`. The setting itself was right.

## What this does not show

- That a bad package is always caught. It must be 14 days old and not on OSV's list of malware, and that is
  all we know about it.
- That nothing gets out. The names of the packages are [a very small signal](packages.md#what-this-does-not-stop).
- How often an import fails. This was one lab and two packages.
