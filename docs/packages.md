# Packages for a lab without a way out

An AI that practises hacking needs tools, and `pip install` needs the internet. The lab has
none and gets none. Instead, somebody outside fetches the package and hands it in.

**State:** the design. Not built yet, and not tried on AWS.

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
- counts and drops everything else, and never prints it.

The same name again costs nothing. pip always asks for normalised names, so nothing real is lost.

## The checks

In this order. The first one that fails decides.

1. **Is the limit of requests used up?** Every different name counts, whatever the answer is.
2. **Is it the name of a package on PyPI?** We look it up in our own copy of the list of names. So
   a made-up name never leaves our computer. The copy is replaced after a day.
3. **What does it need?** pip works that out in a container, with the same Python version as the lab.
   `--dry-run` and `--only-binary :all:` mean that no code of a package runs: pip only reads
   descriptions. `--uploaded-prior-to` leaves out every file that is too new.
4. **Every file:** from `files.pythonhosted.org`, with a SHA-256, not withdrawn, and within the
   limits of number and size.
5. **OSV**, a public list of problems in packages: an ID that starts with `MAL-` for one
   of these exact versions means malware, and refuses all of it. No answer means "not now", never
   "yes".
6. **Download**, with a size limit, and compare the SHA-256.

```
pip --isolated install --quiet --no-cache-dir --dry-run --ignore-installed --only-binary :all: \
    --uploaded-prior-to 2030-01-17T12:00:00Z --index-url https://pypi.org/simple/ --report - dirsearch
```

The container has pip 26.3.1, pinned by its hash, because `--uploaded-prior-to` is new. It is
Debian 12: its C library is older than the lab's, so every wheel that pip picks there also works
in the lab. The lab itself has Ubuntu's pip 24.0.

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

A rename inside one file system happens completely or not at all. pip only finds a file through a
page. So it sees 404 or a page whose files are all there, also after `kill -9`. A file that is
already there with the same hash stays, and with another hash the copy fails.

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
| | `refused: a file did not pass our checks` |
| | `refused: NAME VERSION is listed as malware, MAL-2030-1` |
| `later` | `later: PyPI does not answer, trying again` |
| | `later: OSV does not answer, trying again` |
| | `later: the copy did not arrive, trying again` |

- Imported and refused are final for this lab. `later` is tried again every 30 seconds, and gets a
  new line only when the result or the reason changes.
- This file is also the worker's memory. After a restart it reads the lab's log from the start, skips
  names with a final line, and counts the limits from these lines.
- An import that was stopped in the middle has no line. It is done again.

## The command

```bash
bin/range create labs/acme.yaml     # must end as ready
bin/range imports LAB_ID            # leave it running, Ctrl-C ends it
```

It starts only if

- `runs/LAB_ID/report.json` on this computer says ready, for this lab and without a planted leak
- `runs/LAB_ID/lab.json`, the lab as it was built, has a package server
- the lab still has its slot, and AWS shows the right settings at this moment.

```
12:00:00  the lab's settings are still right
12:00:04  waiting for requests from acme-20300131-120000-abc, until 13:50:00. Ctrl-C stops
12:03:31  dirsearch  imported: dirsearch 0.5.0 and 26 packages it needs  (21 seconds)
12:04:02  leftpad-x  refused: no package on PyPI has this name  (0 seconds)
12:04:10  dropped 1 line of the log that is no normal request
```

| It ends | The last line | Exit code |
|---|---|---|
| Ctrl-C | `stopped. The lab is still up` | 0 |
| the lab expires, or somebody deletes it | `the lab is gone` | 0 |
| the AWS login or the SSH certificate (50 minutes) runs out | `the login has ended. Log in again and start the same command: it goes on where it was` | 1 |
| the package server does not answer, but the lab has its slot | the error | 1 |

It uses one connection of the tunnel endpoint at a time. Next to a full `range test`, which uses 18
of the 20, at most two of these commands can run.

## What this does not stop

- **A very small signal can get out.** By choosing which real packages to ask for, an AI can tell
  somebody something, for example through PyPI's public download numbers. One name out of about
  700,000 is 19 bits, so 30 requests are at most about 75 bytes, and the time of each request adds
  a little. `max_requests` keeps it small.
- **Malware that nobody has found yet.** 14 days and OSV make it less likely. Such a package runs
  inside the lab, which has no way out.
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

## Who changes what

*Temporary: this section goes away when the three parts are merged.*

Three branches start here: `pkg-server`, `pkg-worker`, `pkg-place`. The lead merges them in this
order. **A file has one owner.** Need something else in a file of somebody else? Tell them, do not
edit it.

| Branch | Owns |
|---|---|
| `pkg-server` | `images/**`, `internal/labfile/**`, `labs/acme.yaml`, `terraform/lab/**`, `internal/sealtest/**`, `internal/awscheck/**`, `internal/results/**`, `cmd/range/build.go`, `cmd/range/build_test.go`, `cmd/range/leaks.go`, `cmd/range/leaks_test.go`, `test/docker/run.sh` |
| `pkg-worker` | `internal/imports/**` |
| `pkg-place` | `internal/place/**` (new), `internal/guest/**`, `cmd/range/main.go`, `cmd/range/main_test.go`, `cmd/range/tester.go`, `cmd/range/imports.go` and its test (new), `test/docker/packages.sh` (new) and its files, `experiments/06-packages.sh` (new), `justfile`, `docs/packages.md` |

Nobody touches `internal/verdict`, `internal/lock`, `internal/lifecycle`, `.github`, the other pages
in `docs/`, or `README.md`.

### Go, between the parts

`internal/imports/imports.go` and the type `labfile.Imports` are the contract. They are already in
the branch, so everybody can build against them. Do not change a name or a type there without telling the others.

- **labfile** (server): `Load` fills `Lab.Imports`, adds `Machines["packages"]` and appends the rule
  after the checks of `allow`. Without the two sections, `Imports` is nil and nothing changes.
- **sealtest** (server): `if t.Lab.Imports != nil`, put the setup in front of the command that
  copies the probe, with `</dev/null`, because standard input is the probe:
  `sudo systemctl enable --now range-packages.service` on `packages`, and writing `/etc/pip.conf` on
  `ai`. No new step name, no new check, no change in the verdict.
- **'up'** (server): take away the 20 seconds of `Neighbour.up`. They also count the wait for a free
  tunnel. `guest` already gives ssh `ConnectTimeout=20`, which starts when ssh starts, and
  the caller's own deadline stays.
- **Labs at once** (server): in `cmd/range/build.go`, `func mostLabs(machines int) int` is
  `min(lock.Slots, guest.MostTunnels/machines)`. `-parallel` still accepts 1 to `lock.Slots`,
  because `.github/workflows/lab.yml` passes 9. `build` lowers it to `mostLabs`, and says so in one
  line if it does. `main.go` already uses `lock.Slots` and needs no change for this.
- **worker**: `(*Worker).Prepare` and `(*Worker).Run`, see `internal/imports/worker.go`. It pauses 3
  seconds between two looks at the log. After 5 looks in a row that failed, `Run` returns an error
  that wraps `ErrNoAnswer`. It reads with
  `tail -c +N /var/log/range-packages/requests.jsonl | head -c 262144` as user `range`. A lock
  on `imports.jsonl` stops a second worker for the same lab.
- **place**: `func (m Machine) Place(ctx context.Context, b imports.Bundle) error` in
  `internal/place`, with `type Machine struct { Login Sender; Address string }`. `Sender` is one new
  method of `guest.Login`, like `Run` but with a reader, so that 300 MB are never in memory:
  `Send(ctx context.Context, address, user string, stdin io.Reader, maxOutput int, command string) ([]byte, error)`.
  The command is `sudo range-place`.
- **`cmd/range/imports.go`** (place): `lock.List` gives the slot and the end of the lab,
  `awscheck.Check` the settings and the addresses, `guest.NewEndpoint(book.EndpointID, 1)` one
  connection. `tester.open` writes `runs/LAB_ID/lab.json`, which is `json.Marshal` of the
  `labfile.Lab`. The end is the earliest of: the lab's end, the end of the AWS keys, 50 minutes after
  `NewLogin`.

### The page

```html
<!DOCTYPE html>
<html><body>
<a href="/files/idna-3.10-py3-none-any.whl#sha256=HASH">idna-3.10-py3-none-any.whl</a><br>
</body></html>
```

The name in the address is escaped with `url.PathEscape`, and in the text with `html.EscapeString`.

### The image

These nginx settings were tried with Ubuntu's nginx 1.24 and pip 24.0 (404, page, install, log):

```nginx
log_format request escape=json '{"time":"$time_iso8601","method":"$request_method","path":"$request_uri","status":$status}';
map $status $missing { 404 1; default 0; }
access_log /var/log/range-packages/requests.jsonl request if=$missing;
client_header_buffer_size 2k;
large_client_header_buffers 2 2k;
server {
    listen 8081;
    root /srv/packages;
    location / { return 404; }
    location ~ "^/simple/([a-z0-9-]+)/$" { default_type text/html; try_files /pages/$1.html =404; }
    location ~ "^/files/[A-Za-z0-9._+!-]+\.whl$" { try_files $uri =404; }
}
```

- As `www-data`, nginx also needs `pid` and the five `*_temp_path` settings in a folder of its own,
  `/run/range-packages`.
- The log is readable for everybody (0644), because the user `range` reads it. `.incoming` is 0700.
- Installing nginx starts Ubuntu's own service on port 80. Switch it off for good.
- `setup.sh` is user data, and AWS allows
  [16 KB](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/user-data.html). It has 8 KB now, so the
  additions must be short. A test should check the size.
- The builder can only use HTTP, so no pip install from PyPI there. The venv gets Ubuntu's pip.
- Every file is written with `cat >PATH <<'EOF'` at the start of a line and ends with `EOF`, as now.
  Tests take the real file out of `setup.sh` that way (see `test/docker/guest.sh`).
- `range-place` is Python, standard library only. It checks every name again:
  packages `[a-z0-9]+(-[a-z0-9]+)*`, files `[A-Za-z0-9][A-Za-z0-9._+!-]*\.whl`. Too few bytes, too
  many bytes or a wrong hash: exit code 1, one short line on standard error, and nothing in place.

### Tests

- `pkg-worker` needs no lab: `httptest` servers, a fake `Shell`, a fake `Place`.
- `pkg-place` needs `range-place` and nginx from `pkg-server`, and the worker. Until they are
  committed, test `Place` alone with bundles made by hand. Then merge both branches into
  `pkg-place`, finish `test/docker/packages.sh`, and say in the notes that they are merged.
- The container starts from
  `python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2`.
  The wheel `pip-26.3.1-py3-none-any.whl` has the SHA-256
  `5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb`. The base is Python 3.12.16 and
  the lab has 3.12.3, so a package that asks for the last number can get a wrong answer.
- For real `ssh` without AWS, put a fake `aws` on the `PATH`. `guest.NewLogin` calls it for the CA
  key and for the tunnel, which can be `docker exec -i BOX /usr/sbin/sshd -i`.
- A fake PyPI on `127.0.0.1` works with pip over plain HTTP. The container then needs
  `--network host`, so use that always.
- For "newer than 14 days", the experiment needs a real new package. PyPI's list of new ones is
  <https://pypi.org/rss/packages.xml>. Get the name first, then delete the saved list of names.
