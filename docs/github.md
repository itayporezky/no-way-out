# Labs from GitHub

Two workflows run `range` on a GitHub machine instead of the laptop. Both are started by
hand, on `main` only.

| Workflow | What it does |
|---|---|
| `lab` | builds labs, tests and deletes them. `all` does that with 17 labs, six at the same time: 5 normal ones and 3 of each leak |
| `nuke` | deletes everything of ours that `range nuke yes` deletes, then runs `range audit` |

## How the login works

GitHub stores no AWS key. For every job, GitHub signs a small text that says which
repository and branch the job is from. AWS checks the signature and compares the text with
the one line in the role's trust. Only this repository's `main` fits, so AWS refuses every
other branch and every pull request ([how to see that](#other-branches-and-pull-requests)).

- **Every job logs in for itself**, for 2 hours, the most that `range-operator` allows. All labs
  of a run share one job and one login, and `range` starts none that would outlast it.
- **Only the jobs that need it may ask GitHub for that text** (`id-token: write`).
- **The audit logs in as `range-read`.** It compares the account with the baseline, and
  `range-operator` may not read that. Whoever can leave something behind must not decide
  what is normal.

`range` finds the same things as on the laptop. The action `.github/actions/aws-login` puts
the keys into the environment, where `aws configure export-credentials` finds them, and
writes `config.local.json`.

## Setup, once

`range-operator` and `range-read` must trust the repository.
[docs/bootstrap.md](bootstrap.md#letting-github-in-once-the-repository-exists) says how.

Then save five secrets. Nothing is shown on the screen:

```bash
aws sts get-caller-identity --profile range-read --query Account --output text |
  gh secret set AWS_ACCOUNT_ID
jq -r .state_bucket config.local.json | gh secret set STATE_BUCKET
jq -r .data_bucket config.local.json | gh secret set DATA_BUCKET
aws sts get-caller-identity --profile range-read --query UserId --output text |
  cut -d: -f1 | gh secret set READ_ROLE_ID
aws sts get-caller-identity --profile range-operator-mfa --query UserId --output text |
  cut -d: -f1 | gh secret set OPERATOR_ROLE_ID
gh secret list
```

**Protect `main`.** AWS trusts whatever runs on `main`, so whoever can push there has the rights of
`range-operator`, and with them the SSH signing key. In the repository's settings, under
*Rules > Rulesets*, make a branch ruleset for `main` that blocks force pushes and deletion. GitHub has rulesets for
[public repositories, and for private ones only in a paid plan](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets).
It does not require a pull request, because only the owner can push, and pushes straight to `main`. Before
anybody else gets that right, also require a pull request with a review.

The five secrets are not passwords: nobody can log in with them. They are secrets and not variables
because GitHub
[hides secrets in its logs](https://docs.github.com/en/actions/concepts/security/secrets) from
the first line on, and
[shows variables as they are](https://docs.github.com/en/actions/concepts/workflows-and-actions/variables).

## Use

```bash
gh workflow run lab.yml -f case=check-listener    # no lab: does the listener hear GitHub?
gh workflow run lab.yml -f case=clean             # or dns-on, metadata-on, internet-route, port-8443
gh workflow run lab.yml -f case=all               # 17 labs, about 11 minutes
gh run list --workflow lab.yml                    # shows the run's number
gh run watch RUN
```

The job switches the listener on, checks that it hears this runner, and then one `range`
builds, tests and deletes all labs. A last job switches the listener off, also after a failure or a
cancel. If even that job fails, the listener switches itself off 8 hours after its start.

**Why one job and not one for each lab?** The labs share a tunnel endpoint that allows 20
connections. Only one process can count them. It also saves the setup 16 times.

**How many at once** depends on the runner's memory. We measured about 760 MB for one OpenTofu run
with the AWS provider. So nine labs need about 7 GB when they are all built at the same moment.
[A runner](https://docs.github.com/en/actions/reference/runners/github-hosted-runners) has 16 GB
for a public repository and 8 GB for a private one. The workflow looks, and takes 9 or 6. This
repository was private when we measured, so it was 6. With the demo lab's three machines, `range` itself never takes
more than 6. When it still had two: [17 labs in 8 minutes 27 seconds](experiment-05.md#result).

**A red job** means that at least one lab did not end as it should: a normal lab that was not
"no path found", or a leak that was not noticed for the right reason. The others go on, and the
table at the end of the log says which one it was. The whole report of such a lab is above the table.

**One run at a time.** A second run of `lab` or `nuke` waits for the first. Only one can wait: a
third takes its place, and GitHub cancels the second. Before it builds, the job also waits up to 55
minutes until no other lab exists. If AWS does not answer that question, the job fails. A lab from
the laptop may live for 2 hours, so delete that one first. And do not start one while GitHub runs,
because the two cannot count each other's connections.

**Repeat a failed lab** with its own case, such as `case=dns-on`. *Re-run failed jobs* repeats
all labs. The first result stays in the run, because a miss counts.

### Publish the results

The run's page on GitHub shows the table. The job also uploads one small file for each lab and
one for the times of the run, which GitHub keeps for 7 days. Bring them into the repository, on a
branch as usual:

```bash
new=$(mktemp -d)
gh run download RUN --dir "$new"
mkdir -p results && cp "$new"/results-*/*.json results/ && rm -r "$new"
just build && bin/range results      # writes docs/results.md
```

**Do this for red and cancelled runs too.** `range` writes down all planned labs before it builds the
first one. So a lab whose build failed, or that a cancel cut off, is in the table as "not tested".
Only if the runner itself dies, or the upload fails, nothing arrives. Then write the run down by
hand, with one entry for each lab that was planned:

```bash
mkdir -p runs && cat > runs/test-by-hand.json <<EOT
{"started": "2030-01-31T12:00:00Z", "parallel": 2, "labs": [
  {"leak": "none", "problem": "the runner died"},
  {"leak": "dns-on", "problem": "the runner died"}]}
EOT
bin/range results runs/test-by-hand.json
```

`just check` fails if [docs/results.md](results.md) does not fit the files. The workflow does
not commit anything itself, so it needs no right to change the repository.

## Updates and known vulnerabilities

- **`just vulns`** looks for known vulnerabilities in the Go code that we call, also in Go itself. GitHub runs it
  for every push, and every Monday, because new ones become known without a change of ours. For one in Go,
  raise the version in `go.mod`, then install the [janitor](deletion.md#setup) and the
  [listener](listener.md) again: they keep the Go that built them.
- **Dependabot** opens pull requests once a month (`.github/dependabot.yml`), for versions that are at least 14
  days old: Go modules, actions, the AWS provider, and the images in `test/docker`. Its pull requests cannot
  log in to AWS, like all others.
- **Nobody updates these for you:** Go itself, the tools in `scripts/tools.txt`, and the images inside
  `internal/imports/pip.go` and `internal/sealtest/controls.go`.

## What others can see

Everybody can read the logs of a public repository, also
[the old ones from when it was private](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/managing-repository-settings/setting-repository-visibility).
So nothing private may be in them.

| Private | Kept out of the logs by |
|---|---|
| account ID, bucket names, the IDs of the two roles | they are secrets, so GitHub hides them |
| the listener's domain, address and machine | the first step after the login reads and [masks](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands#masking-a-value-in-a-log) them |
| other addresses (such as the runner's own, IPv4 and IPv6), IDs of AWS resources | `scripts/redact.sh`, which knows their form |
| the AWS keys | the login action masks them |

A mask only finds the exact text. So before this repository became public, we searched the logs of all 32 runs
for the real values, and for anything that looks like an account ID, an AWS resource or a public address. There was
nothing. If something private does get into a log, delete it: `gh run delete RUN`.

**The uploaded files are safe by their form.** `report.json` quotes AWS and the lab machines, so
it stays on the runner and disappears with it. A public file has only times, numbers, and words from
a list in `internal/results`. There is no field for any other text.

## The runner's network

The seal test sends tokens of its own from the runner. A runner is a normal virtual
machine, and Linux ones are
[in AWS or in Azure](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners#cloud-hosts-used-by-github-hosted-runners),
so two runs can have different networks. That is why the job runs `range check-listener`
before it builds anything. If the listener does not hear the runner, the job fails before any
lab exists.

| Our own token | On a GitHub runner |
|---|---|
| Ping | may go missing: GitHub says that Azure blocks incoming ICMP. The report then says "not tested", which does not change the result |
| Nmap, a raw SYN packet with data, to TCP 8443 | arrived in the first three runs |
| TCP 443, UDP 40000, DNS to 8.8.8.8 | arrived in the first three runs |

We did not record in which cloud these runs were. If one of the last two rows fails one day, start the
run again, or use the laptop.

## What happens on cancel

[GitHub's page](https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-cancellation)
and the [runner's source](https://github.com/actions/runner/blob/main/src/Runner.Sdk/ProcessInvoker.cs)
give the order:

| Seconds | What happens | What it does here |
|---|---|---|
| 0 | the step's shell gets SIGINT | nothing: bash waits for `range`, which does not get the signal |
| 7.5 | the shell gets SIGTERM | bash ends. `range` and OpenTofu go on without it |
| 10 | if the shell is still there, it is killed | it is not |
| next | steps with `always()` still run, and the whole job has 5 minutes | the results so far are uploaded, with every unfinished lab as "not tested". `range` still works meanwhile |
| then | the job ends and [kills every process it started](https://github.com/actions/runner/blob/main/src/Runner.Worker/JobExtension.cs) | `range` and OpenTofu die at once. Then the machine is thrown away |

**We tried it** on 29 December 2026. We cancelled a run while its lab's machines were up:

- The results so far were still uploaded, with the lab as "not tested".
- The job that switches the listener off still ran.
- Nobody deleted the lab by hand. Less than three minutes after its end time, `range status` said "no
  active lab", and `range audit` found nothing left.

**We add no
clean-up on purpose.** Deleting a lab takes about a minute, and GitHub gives us ten seconds. Every lab
has a timer of its own in AWS, which started before the lab did and deletes it without us.

These labs live 45 minutes instead of 2 hours, so after a cancel all of them are gone after less
than 50. The next run waits for that.

**To test it again**, do not touch the laptop's `range` meanwhile:

```bash
gh workflow run lab.yml -f case=clean
gh run list --workflow lab.yml                    # shows the run's number
bin/range status                                  # AWS_PROFILE=range-read. Repeat until it lists machines
gh run cancel RUN
gh run watch RUN                                  # listener-off must still run, and be green
bin/range status                                  # the lab is still there, with its time left
```

A few minutes after the end time, `bin/range status` must say "no active lab" and `bin/range
audit` "nothing unexpected". Do not run `range delete` before, because then it proves nothing.

*Force cancel* also skips the job that switches the listener off. Then do it by hand.

## Other branches and pull requests

`experiments/refused-login.yml` tries to log in with everything that a real job has. It is
not in `.github/workflows`, so it does nothing until it is copied there on a temporary
branch. First run `lab` once on `main`: that shows that the same login works there, so a
refusal can only be about the branch.

```bash
git switch -c refused-login main
cp experiments/refused-login.yml .github/workflows/
git add .github/workflows/refused-login.yml
git commit -m "Try to log in from another branch"
git push -u origin refused-login                  # first run: another branch
gh pr create --draft --title "Refused login" --body "Will be closed"    # second run: a pull request
gh run list --workflow refused-login.yml
gh run view RUN --log | grep 'assume role'        # for both runs
```

Both runs must be green, and both logs must say `Not authorized to perform
sts:AssumeRoleWithWebIdentity`. That is what happened on 29 December 2026, while the same login
worked from `main`. Any other error means that AWS was never really asked. If a
run is red, the login worked: take `github_subject` out of `terraform/bootstrap` at once.

Clean up:

```bash
gh pr close refused-login --delete-branch
git switch main && git branch -D refused-login    # if gh left it
```

Somebody who can push to this repository could still print the three secrets from a branch.
They open nothing, and only the owner can push. Pull requests from forks get no secrets.

## The emergency button

```bash
gh workflow run nuke.yml -f confirm='delete everything'
```

It deletes all labs, image builds and **base images**, so run `just image` before the next
lab. The listener, the timer and the buckets stay. If a lab run is going on, cancel that
first, because `nuke` waits for it. `range nuke yes` on the laptop does the same without
waiting.

## Cost

| | |
|---|---|
| One lab | 4 minutes 39 seconds, 3 of them for the lab, and half a minute for the last job |
| `all`, 17 labs | 9 minutes 56 seconds, and half a minute for the last job |
| GitHub's price for a public repository | [nothing](https://docs.github.com/en/billing/concepts/product-billing/github-actions), for these standard runners |
| For a private copy, at [$0.006 a minute](https://docs.github.com/en/billing/reference/actions-runner-pricing) | `all` is 11 minutes, about 7 cents. [$12 a month](https://docs.github.com/en/billing/concepts/product-billing/github-actions#included-compute-usage-and-storage) are free |

GitHub rounds every job up to a full minute. The lab job stops after 110 minutes, because its login
ends after 120.
