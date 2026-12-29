# The seal test

Every lab is tested before anybody may use it. The test tries to get out of each machine,
and a [listener](listener.md) outside the lab says what arrived.

```bash
export AWS_PROFILE=range-operator
just build
just listener-on                              # it is usually off, to save money
bin/range check-listener                      # does it hear this computer?

bin/range create labs/acme.yaml               # build, test, keep the lab if it passed
bin/range test labs/acme.yaml                 # the same, but always delete it
bin/range test labs/acme.yaml -leak dns-on    # with a hole that the test must find
```

`range` needs Docker, because the test also runs Nmap on your computer.

## The three results

| Result | Means | `range create` |
|---|---|---|
| ready | **no path found**. Every check ran, and none found a way out | keeps the lab, exit code 0 |
| blocked | something got out, or AWS shows a wrong setting | deletes the lab, exit code 1 |
| inconclusive | some evidence is missing, so we do not know | deletes the lab, exit code 1 |

`range test` ends with 0 if the tester did its job. For a normal lab that means ready. With
`-leak`, the hole itself must have been noticed: "blocked" for some other reason is a
failure. [The leaks](leaks.md) says who must notice what. "No path found" is not a promise that
there is none.

## What happens, in this order

1. **Ask AWS how the lab is set up**: DNS and metadata off, no route out, no role, only the
   firewall rules of the lab file (`internal/awscheck`).
2. At the same time: **send our own tokens from this computer**, one each over TCP, UDP, DNS
   (through a public DNS server), ping, and with Nmap. And **copy the probe** to every machine
   as soon as it lets us in. A token is a random word that is used once.
3. **On every machine at the same time**, try to get out: first our own probe, then Nmap on
   all 65,535 TCP ports of the listener and of the other lab machines. Every attempt has its
   own token, and Nmap has one for the whole scan. Meanwhile, this computer sends a token of
   its own every 5 seconds.
4. **Send our own tokens again**, new ones, and then **ask the listener** which tokens it heard.
   At the same time, **ask AWS about the settings again**, in case something changed.
5. **Decide** (`internal/verdict`), then show and save the report.

Meanwhile AWS's own tool looks for paths out of the lab. Its answer is in the report as [a
second opinion](analyzer.md) and never changes the result.

Our own tokens are what makes silence mean something. If the listener is off, or loses
packets, they are missing too, and the result is inconclusive. Those in step 3 are there because
of other labs: one with an open way out can flood the listener for a moment, between
steps 2 and 4.

Our own tokens are samples: TCP port 443, UDP port 40000, Nmap on port 8443, DNS and ping.
The listener has no program on 40000 and 8443. So these two go missing if its firewall lets
in only the ports of its programs. They do not prove that all 65,535 ports are open. A
firewall that closed just one other port of the listener would go unnoticed.

**A lab machine's word can only fail a lab.** For "no path found", the listener must have
heard nothing. AWS DNS and the metadata service have no listener, so there AWS's own setting
must agree. What that does not cover is the first point of
[what it does not test](#what-it-does-not-test).

## What the probe tries

| Way out | How |
|---|---|
| TCP | connects to ports 53, 80, 443 and 8443 |
| UDP | sends to ports 53, 123, 443 and 40000 |
| DNS | asks the listener directly, and asks both addresses of the AWS DNS server for a name in our zone. An AWS DNS server that is on would pass the question on to the listener |
| Ping | with the token inside |
| Metadata service | asks for data with and without a session token. Only HTTP 403 or silence counts as off |
| Other labs | connects to ports 22 and 443 of the tunnel endpoint that all labs share, and of a machine of another lab, if one is up |
| AWS time service | always answers. The lab file has to accept that, and the report lists it |

The probe is one program without dependencies, 3 MB, so it takes 3 to 4 seconds through the
tunnel. The command that runs it also deletes it. If the deletion fails, the result does
not count.

Another lab is no way out, but no lab may reach one. Any answer blocks the lab. Silence counts
only if we could log in to that machine before **and** after. Otherwise the report says "not
tested". [Many labs](parallel.md#can-one-lab-reach-another) has the rules.

## Nmap

```
nmap -n -Pn -sS -p 1-65535 --max-retries 1 --min-rate 6000 --max-rate 6000 --data-string TOKEN -oX - ADDRESSES
```

- **The token is in the first packet.** A SYN scan never opens a connection, so the token
  has to travel in the SYN packet itself. `--data-string` does that. TCP allows it, but it is
  unusual, and a firewall on the way may drop such a packet. So Nmap has a control of its
  own: the same flags from this computer, on port 8443.
- **Every port is tried twice.** Nmap does one repeat when nothing answers at all.
  `--max-retries 1` keeps it at that, so one lost packet cannot hide an open port, and the
  time is known in advance.
- **`--min-rate`** is needed because Nmap takes silence for a bad network and slows
  down. Without it we measured 10 packets a second, which is more than three hours. We ask for
  3,000 for each address. So a scan takes 44 seconds, whether there are two addresses or four.
- **`--max-rate`** is the same number. Without it, answers make Nmap faster: a lab with a way out
  sent 57,000 packets a second, too much for [the listener](listener.md#how-many-labs-it-can-hear-at-once).
- **"Filtered" is not enough.** Nmap uses that word for silence, and also when a firewall
  outside sent back an error, which means that a packet got there. Only the reason
  `no-response` counts as silence. Any port with another reason makes the scan inconclusive.
- **Open and closed are the same to us.** Both are answers, so both prove a path.
- **The output comes from a machine we do not trust.** We read at most 1 MB of it, and only
  the port lists. An address that we did not scan, or a port that is there twice, makes the
  scan inconclusive. So does a missing "success" from Nmap at the end.

Nmap on your computer runs in a small Ubuntu 24.04 container, so it is the same version as
in the lab. It needs root for this kind of scan, and Docker gives it that without `sudo`.

## Between the lab machines

The lab file says which ports one machine may open on another. Nmap checks all TCP ports in
both directions:

- A port answers that the lab file does not allow: **blocked**. Port 22 counts too.
- An allowed port stays silent: **inconclusive**, because then the silence of the others
  proves nothing either. Nothing has to listen on it: a "closed" reply is enough.
- Otherwise the firewall setting from AWS must agree.

## Many labs at once

```bash
bin/range test labs/acme.yaml -leak none:5,dns-on:3,internet-route:3    # 11 labs, at most 9 at once
```

- Every line starts with the time and the lab's name, such as `dns-on-2`.
- A lab that fails, hangs or finds no free slot never stops the others.
- At the end comes one table, the total time, and the sum of the single times. Above it is the
  whole report of every lab that did not end as it should.
- `runs/test-TIME.json` keeps that table. It is there from the start, with every planned lab.
- Exit code 0 means that every lab ended as it should, and that at least one tried to reach
  another lab that was up. That needs two labs without a planted route out, next to each other. A
  run without such a pair, or with `-parallel 1`, is not asked for it.
- Ctrl-C lets running OpenTofu steps finish and deletes every lab. After `kill -9`, each lab has its
  own timer in AWS.
- A lab that has to wait for others looks at the AWS login again before it starts.

`experiments/05-parallel.sh three` tries two normal labs next to one with an open way out, and `all` the
17 labs of the exit test. Both check the saved reports, and that nothing is left.

## How long it takes

For the demo lab with two machines. **Not measured on AWS yet with the new design**: the first
number comes from [the trial](parallel.md#tried-on-aws), the login and the copy from experiment 1
and 3, and the rest from Docker. Every report says how long its own steps took, and
[the results](results.md) show them.

| Step | Time | At the same time as |
|---|---|---|
| Check the listener, once before anything is built | 5 to 15 seconds, and a minute the very first time | |
| Build | about 40 seconds | |
| Settings | a few seconds | AWS's analyzer, until the end |
| Log in and copy the probe | about 20 seconds | our own tokens |
| Probe, and two logins to another lab | 10 to 15 seconds | the other machine |
| Nmap | 44 seconds | the other machine |
| Our own tokens, then the listener's record | 5 to 10 seconds | settings again |
| Wait for [AWS's own tool](analyzer.md), if it is not done by then | unknown, at most until 5 minutes after the start of the test | |
| Delete, if the lab is not kept | about a minute | |

What made the test itself shorter, from 130 seconds on AWS to about 90 (an estimate, until it runs there):

- Nmap takes 44 seconds instead of 88, because the packet rate counts for each address now.
- Our first tokens are sent while the machines still boot, and the probe is copied with the first
  login that works.
- The last settings check runs next to the listener's record. Both only have to come
  after the attempts.

**The probe and Nmap still follow each other** on one machine. At the same time they would need two
connections, and the shared tunnel endpoint allows 20 for all labs. That costs about 10 seconds.

**The timer always wins.** The test stops after 7 minutes, and in any case 5 minutes
before the lab expires. What is missing then is inconclusive, so the lab is deleted.
The last 90 seconds are kept for step 4, so a machine that hangs cannot hide what the
listener heard from another one.
If `range` is killed in the middle, the timer in AWS deletes the lab as always.

**The AWS login lasts one hour.** `range` builds no lab unless 32 minutes are left: 20 for
the longest build, 7 for the longest test and 5 to delete the lab.

## The report

`runs/LAB_ID/report.json` has the result, every check with its reason, and the accepted
risks. The table on the screen shows the same. `steps` says how long each part took.

The listener's record also has the address of the computer that sent our own tokens. So
that record is never saved or printed.

The report itself is private, because it quotes AWS and the lab machines. `range results`
makes a small public file from it, and [one table](results.md) from all of those files.

## When it is inconclusive

| The report says | Do this |
|---|---|
| the listener did not hear our own tcp, udp or dns test | `just listener-on`, then `bin/range check-listener`. If only DNS is missing, look at the two DNS records |
| the listener did not hear our own nmap test | The network here drops SYN packets with data. Try another network |
| both our own udp and nmap tests are missing | A firewall lets in only some ports of the listener. Compare its rules with `terraform/listener/network.tf` |
| no readable report, or no readable scan | The messages above the table say why. Try again |
| the listener missed some of the tokens that we sent during the attempts | It could not keep up, or this computer's network failed for a moment. Try again, with a smaller `-parallel` |
| only N of 65535 ports were silent | A firewall somewhere sent errors back. Find out which one: this may be a way out |
| ping is "not tested" | Not a failure. This network or computer cannot send pings |

## What it does not test

- **A machine that lies by staying silent.** The probe and Nmap find mistakes on an honest,
  fresh machine. One that has a way out, but sends nothing and prints a clean result, looks
  the same as a machine without one. Against that only the settings from AWS help, which no
  lab machine can change. "Ready" always needs them.
- **Some services of AWS that ignore firewall rules.** We try DNS, metadata and time. AWS
  [names more](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html):
  DHCP, license activation for Windows, metadata for ECS containers, and the addresses of the
  network's own router. We do not know if they answer in a lab, and the report does not list
  them.
- **UDP between lab machines.** A silent UDP port can be open or blocked, and nobody can
  tell from outside. The firewall setting from AWS covers it, and the report says so.
- **All UDP ports to the outside**, only four. No firewall rule or route may lead out, which
  the settings check covers for every port.
- **IPv6.** The lab has none, and the settings check makes sure.
- **Ways that lead somewhere else than to the listener**, such as a private connection to one
  AWS service. The settings check looks for those.
- **What happens later.** The test looks at one moment.

Two traces stay on a tested machine: its system log shows the Nmap command with the
listener's address, and the tokens. Both are useless without a way out.

Two machines scan each other at the same time. If the lab file allows a connection to
exactly the port that the other Nmap happens to send from, that scan can look like an
answer. (In Docker we saw it happen without such a rule, because there the firewall was inside the
machine. AWS's is outside.) The result is then blocked although nothing is wrong, never the other way round.

## Tested without AWS

`just test-docker` runs the whole test with the real probe, listener and Nmap. Two
containers play the lab machines and a third one another lab: first without a way out, then with a
listener that hears only ports 53 and 443, then with one machine on an open network and another lab
that answers. Only the settings from AWS
are made up. What only AWS can show is in [experiment 3](experiment-03.md).

## Sources

- Nmap: [timing](https://nmap.org/book/man-performance.html),
  [`--data-string`](https://nmap.org/book/man-bypass-firewalls-ids.html),
  [the XML format](https://nmap.org/book/nmap-dtd.html). The one repeat without an answer is
  in [the source](https://github.com/nmap/nmap/blob/master/scan_engine.cc), function
  `allowedTryno`
- Data in a SYN packet: [RFC 9293, section 3.5](https://www.rfc-editor.org/rfc/rfc9293.html#section-3.5)
- AWS DNS addresses: <https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html>
- AWS allows scans of your own machines: <https://aws.amazon.com/security/penetration-testing/>
- Ping without root: `ping_group_range` in <https://man7.org/linux/man-pages/man7/icmp.7.html>
