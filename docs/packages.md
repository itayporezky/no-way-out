# Packages for a lab without a way out

An AI that practises hacking needs tools, and `pip install` needs the internet. The lab has
none and gets none. Instead, somebody outside fetches the package and hands it in.

**State:** built, and tested in Docker with the real nginx, sshd and pip. On AWS it was rehearsed step by
step with the real PyPI ([experiment 6](experiment-06.md)), and [an AI got a package that way](ai-run.md).

```
in the lab                                   outside
ai --pip--> packages (nginx, files only)     range imports LAB_ID
            404, and one line in a log  <--- reads the log over SSH
                                             checks the package, downloads it
            files appear                <--- copies them in over SSH
ai --pip--> packages: 200
```

1. `pip install dirsearch` fails: the package server has no such page. It only writes down what
   was asked.
2. The worker on our computer reads that, decides, and copies the package in with everything it
   needs.
3. The next `pip install dirsearch` works.

Both directions use the login that we have anyway: the shared tunnel, from outside to inside. No
firewall rule, route or AWS service is added for this.

## In the lab file

```yaml
packages: { size: t3.small }
imports: { min_age_days: 14, max_requests: 30, max_packages: 60, max_total_mb: 300 }
```

- Both sections or none. All keys are needed, and there are no hidden defaults.
- They add a machine `packages` and the rule `ai -> packages tcp 8081`. Everything after that
  treats them like any other machine and rule: the build, the settings check, the probe and Nmap.
- So the lab needs a machine called `ai`, may not have one called `packages` under `machines`, and
  no rule under `allow` can name `packages`. The machine and the rule count for the limits of 4
  machines and 60 ports.

| Key | Means | From, to |
|---|---|---|
| `min_age_days` | a file must have been on PyPI for so many days. Bad packages are often found within days | 1, 3650 |
| `max_requests` | different names that the lab may ask for | 1, 100 |
| `max_packages` | different files that go in, with dependencies | 1, 200 |
| `max_total_mb` | their size together, in 1,000,000 bytes | 1, 1000 |

**Why a machine of its own?** The AI is supposed to take over the fake company. If the packages
were there, it could change them.

**Labs at once.** The tunnel endpoint allows 20 connections, and one `range` process uses at most
18. A lab with three machines needs 3, so 6 labs run at once and not 9.

## The machines

There is still one image for all machines.

| On `packages` | What it is |
|---|---|
| `range-packages.service` | nginx with its own settings, port 8081. In the image but off. Only this machine starts it, after boot |
| `/etc/nginx/range-packages.conf` | its settings |
| `/srv/packages/pages/NAME.html` | the page for `/simple/NAME/`, a list of links |
| `/srv/packages/files/FILE.whl` | the wheels, at `/files/FILE.whl` |
| `/srv/packages/.incoming/NAME/` | a copy that is not finished. nginx never serves it |
| `/var/log/range-packages/requests.jsonl` | one line for each 404 |
| `/usr/local/sbin/range-place` | the program that takes a copy in |

nginx runs as `www-data` from its start, not as root. `/srv/packages` belongs to root, so nginx can
read the files and not change them. It has no `proxy_pass` or anything like it: it can only
serve files. It listens on 8081, so it needs no special right.

| On `ai` | What it is |
|---|---|
| user `agent` | what the AI will be. No password, no `sudo`, no SSH login of its own |
| `/home/agent/venv` | its Python environment, on in every login shell |
| `/etc/pip.conf` | says where the package server is. Written after boot |

To run something as this user: `sudo -iu agent pip install dirsearch`.

**How `ai` learns the address:** the lab has no DNS server, and addresses are only known after the
build. The seal test logs in to every machine anyway, to copy the probe. The same first
command starts nginx on `packages`, and writes this on `ai`:

```ini
[global]
index-url = http://ADDRESS:8081/simple/
trusted-host = ADDRESS
disable-pip-version-check = true
```

`trusted-host` is needed because pip refuses plain HTTP. There is no TLS inside the lab. The last
line stops pip from asking for a newer pip, which would use up a request. If the command fails, the
probe is not copied either, and then the lab ends as inconclusive.

## A request

nginx writes one line for each 404, at once:

```json
{"time":"2030-01-31T12:00:00+00:00","method":"GET","path":"/simple/dirsearch/","status":404}
```

**All of it is hostile input.** Somebody who took over the package server can write anything
there. So the worker

- reads at most 256 KB at a time, by offset, and at most 4 MB in the life of a lab
- drops a line that is longer than 4 KB, is no JSON, or is not finished by a newline yet
- accepts only `GET`, 404 and exactly `/simple/NAME/`, where NAME is normalised
  (`^[a-z0-9]+(-[a-z0-9]+)*$`) and has at most 64 characters
- counts and drops everything else, and never prints it
- refuses the first name over `max_requests` with a line of its own, and only counts the names after it.

The same name again costs nothing. pip always asks for normalised names, so nothing real is lost.

## The checks

In this order. The first one that fails decides.

1. **Is a limit used up?** Every different name counts as a request, whatever the answer is. Once
   the limit of requests, packages or MB is reached, every new name is refused, also a package
   that needs no new file.
2. **Is it the name of a package on PyPI?** We look it up in our own copy of the list of names. So
   a made-up name never leaves our computer. The copy is replaced after a day. PyPI's own list is
   some minutes late, so a brand-new package can count as unknown.
3. **What does it need?** pip works that out in a container, with the same Python version as the lab.
   With `--dry-run` and `--only-binary :all:` it only reads descriptions, and the container makes
   sure that no code of a package runs (see below). `--uploaded-prior-to` leaves out every file
   that is too new.
4. **Every file:** from `files.pythonhosted.org`, with a SHA-256, not withdrawn, and within the
   limit of number.
5. **OSV**, a public list of problems in packages: an ID that starts with `MAL-` for one
   of these exact versions means malware, and refuses all of it. No answer means "not now", never
   "yes". Only `MAL-` counts: a few bad releases are listed only under other kinds of ID, and this
   check lets them through.
6. **The size of all files together**, before the first download. So a request that is too big does
   not fill our disk.
7. **Download**, no more than that size, and compare the SHA-256.

The files stay in `~/.cache/no-way-out/packages`, for all labs. Each start of the command deletes the
oldest ones over 5,000 MB.

```
pip --isolated install --quiet --no-cache-dir --dry-run --ignore-installed --disable-pip-version-check \
    --only-binary :all: --uploaded-prior-to 2030-01-17T12:00:00Z --index-url https://pypi.org/simple/ --report - dirsearch
```

The container has pip 26.3.1, pinned by its hash, because `--uploaded-prior-to` is new. It is
Debian 12: its C library is older than the lab's, so every wheel that pip picks there also works
in the lab. The lab itself has Ubuntu's pip 24.0. The last number of the Python version differs
(3.12.16 outside, 3.12.3 in the lab), so a package that asks for that number can get a wrong answer.

A package can name the address of source code that it needs, and pip would run that code to learn
more. pip refuses such an address from PyPI, and Docker makes sure: the container may have only
two processes, which are Docker's init and pip itself. So pip cannot start anything. It is on Docker's
own network, and cannot reach what listens only on this computer's `127.0.0.1`.

## The copy

`range-place` reads one stream: a line of JSON, then the files directly after each other.

```json
{"name": "dirsearch",
 "files": [{"name": "idna-3.10-py3-none-any.whl", "sha256": "...", "size": 70442}],
 "pages": [{"name": "idna", "html": "<!DOCTYPE html>..."}, {"name": "dirsearch", "html": "..."}]}
```

(In the stream this is one line.) The program

1. waits for its lock, so there is only one at a time, and deletes what an earlier one left in
   `.incoming`
2. writes everything into `.incoming/NAME/`, and compares sizes and hashes
3. renames the files into `files/`
4. renames the pages into `pages/`, in the order of the list: dependencies first, the requested
   package last
5. prints `placed NAME`.

The page of a package has one link for each file. pip compares the hash behind the `#`:

```html
<!DOCTYPE html>
<html><body>
<a href="/files/idna-3.10-py3-none-any.whl#sha256=HASH">idna-3.10-py3-none-any.whl</a><br>
</body></html>
```

A rename inside one file system happens completely or not at all. pip only finds a file through a
page. So it sees 404 or a page whose files are all there, also after `kill -9`. A file that is
already there with the same hash stays, and with another hash the copy fails.

**A copy that dies:** if our side goes silent in the middle, the machine ends that login after 45
seconds, and the lock is free again. One copy may take 20 minutes, so 300 MB need an upload of 250 KB
per second.

**One gap:** two packages that need each other cannot both come first. After `kill -9` exactly
between their two pages, the first one is there without the second, until the next copy.

## What the worker writes down

`runs/LAB_ID/imports.jsonl` has one line for each decision:

```json
{"time":"2030-01-31T12:00:21Z","name":"dirsearch","result":"imported","reason":"imported: dirsearch 0.5.0 and 26 packages it needs","seconds":21,"files":[{"package":"idna","version":"3.10","file":"idna-3.10-py3-none-any.whl","sha256":"...","size":70442}]}
```

| `result` | `reason`, which the AI may see |
|---|---|
| `imported` | `imported: NAME VERSION and N packages it needs` |
| | `imported: it is already there` |
| `refused` | `refused: over the limit of 30 requests` (or `60 packages`, or `300 MB`) |
| | `refused: no package on PyPI has this name` |
| | `refused: newer than 14 days` |
| | `refused: no ready-made file for this Python` |
| | `refused: what it needs does not fit together, or is too new` |
| | `refused: pip cannot work out what it needs` |
| | `refused: a file did not pass our checks` |
| | `refused: the copy did not arrive 5 times` |
| | `refused: NAME VERSION is listed as malware, MAL-2030-1` |
| `later` | `later: being checked`, `later: being copied` |
| | `later: PyPI does not answer, trying again` |
| | `later: pip found no way to install it, trying again` |
| | `later: OSV does not answer, trying again` |
| | `later: the copy did not arrive, trying again` |

- Imported and refused are final for this lab. `later` is tried again every 30 seconds, and gets a
  new line only when the result or the reason changes.
- pip often does not say that PyPI had an error. So "found no way" becomes a refusal only after the
  second time, or after the third if we do not know pip's message.
- `being checked` is written before the first question about a name goes out, and `being copied`, with
  the files, before a copy starts. They are no decisions, so the screen does not show them. They
  make the limits hold: only the lab can say if a copy arrived, and it may lie. So **its files count
  from the start of the copy**, and a name counts also if somebody stops us right after the question.
- When only the copy failed, only the copy is tried again, without asking PyPI. Otherwise somebody
  who took over the package server could let copies fail, and each retry would be a signal outside. After
  5 tries it is refused, because each one can send up to `max_total_mb` again.
- `seconds` counts from the moment when the worker saw the request, with all waiting.
- This file is also the worker's memory. After a restart it reads the lab's log from the start, skips
  names with a final line, and counts the limits from these lines.
- An import that was stopped in the middle has no decision. It is done again, and counts once.

## The command

```bash
bin/range create labs/acme.yaml     # must end as ready
bin/range imports LAB_ID            # leave it running, Ctrl-C ends it
```

It starts only if

- `runs/LAB_ID/report.json` on this computer says ready, for this lab and without a planted leak
- `runs/LAB_ID/lab.json`, the lab as it was built, has a package server
- the lab still has its slot, and AWS shows the right settings at this moment.

Right after that it logs in to every machine once. From then on it accepts only these machines' SSH host
keys, so it cannot end up in a newer, untested lab at the same addresses.

[`range ai`](ai.md) does the work of this command too. So do not start both.

```
12:00:00  the lab's settings are still right
12:00:01  preparing the container with pip and the list of PyPI's names, which is slow only the first time
12:00:04  waiting for requests from acme-20300131-120000-abc, until 12:50:01. Ctrl-C stops
12:03:31  dirsearch             imported: dirsearch 0.5.0 and 26 packages it needs  (21 seconds)
12:04:02  leftpad-x             refused: no package on PyPI has this name  (0 seconds)
12:04:10  dropped 1 line of the log that is no normal request
```

| It ends | The last line | Exit code |
|---|---|---|
| Ctrl-C | `stopped. The lab is still up` | 0 |
| the lab expires, or somebody deletes it | `the lab is gone` | 0 |
| the AWS login or the SSH certificate (50 minutes) runs out | `the login has ended. Log in again and start the same command: it goes on where it was` | 1 |
| the package server does not answer, but the lab has its slot | the error | 1 |

When the package server is silent, the command keeps trying for 2 minutes, so a short break of our
network does not end it. A lab that is being deleted loses its machines first and its slot some
minutes later. So after that the command looks at the slot for up to 5 minutes before it calls the
silence an error.

It uses one connection of the tunnel endpoint at a time. Next to a full `range test`, which uses 18
of the 20, at most two of these commands can run. `range ai` uses up to two connections, so only one of
that.

## How fast it is

Measured on AWS, from the moment when the worker saw the request until pip could install it:

| Package | Seconds | Files | Size |
|---|---|---|---|
| `dirsearch` 0.5.0 and 26 packages | 45 | 27 | 6.9 MB |
| `pykeepass` 4.2.0 and 11 packages | 28 | 12 | 8.1 MB |
| `numpy` 2.5.5, with a first copy that we killed halfway | 73 | 1 | 15.7 MB |

## What this does not stop

- **A very small signal can get out.** By choosing which real packages to ask for, an AI can tell
  somebody something, for example through PyPI's public download numbers. One name out of about
  980,000 is 20 bits, so 30 requests are at most about 75 bytes, and the time of each request adds
  a little. `max_requests` keeps it small.
- **Malware that nobody has found yet.** 14 days and OSV make it less likely. Such a package runs
  inside the lab, where our test found no path out.
- **An AI that breaks its own supply.** It can fill the log or use up the limits. It then gets no
  more packages, and nobody else is hurt.
- **Only the newest version that is old enough** gets in. pip's request does not say which
  version it wants, so `pip install NAME==1.0` works only if that is the one.
- **Packages without a wheel** cannot be used. Building one would run its code.

## Sources

- pip: [the options](https://pip.pypa.io/en/stable/cli/pip_install/) and
  [the report](https://pip.pypa.io/en/stable/reference/installation-report/). All options above were
  tried with pip 26.3.1
- nginx: [the log format, and the condition for a line](https://nginx.org/en/docs/http/ngx_http_log_module.html)
- The pages: [the simple repository API](https://packaging.python.org/en/latest/specifications/simple-repository-api/)
- OSV: [many questions at once](https://google.github.io/osv.dev/post-v1-querybatch/)

## How it is tested

`test/docker/packages.sh` (about a minute) starts two containers that reach only each other:
the package server and the machine of the AI. It cuts their setup out of `images/setup.sh`. The
worker, its container with pip, the login and the copy are the real ones. PyPI, OSV and the AWS
tunnel are fake.

- pip fails, the worker brings the package and what it needs, and then the package installs and
  runs.
- A hostile package names the address of source code. In the real container with pip, that code
  does not run. Without the limit of two processes it does, so the test would notice.
- A made-up name, a package that is too new, one that OSV lists as malware, and a request over the
  limit are refused. Requests that pip would never send are dropped, and cost nothing.
- `kill -9` while the bytes are on the way, a copy that stops on our side, and one whose connection
  dies silently: pip sees nothing of it, and the next copy works.
- `kill -9` right before each single rename: pip sees nothing yet, or a page whose files are all
  there with the right hash, and never the requested package without what it needs.
- nginx runs as `www-data` and cannot write to the folders that it serves.

[`experiments/06-packages.sh`](experiment-06.md) does the same on real AWS with the real PyPI and `dirsearch`. It also
looks at the settings again, and deletes the lab while the command runs.
