# Results

<!-- Made by 'range results' from the files in results/. Do not edit it by hand. -->

| Planted leak | Labs | Whole test | Settings check | Probe | Nmap | AWS analyzer | Listener | Another lab |
|---|---|---|---|---|---|---|---|---|
| none (a normal lab) | 17 | 16 no path found, 1 not tested | 0/16 | 0/16 | 0/16 | 0/16 | 0/16 | 0/14, 2 not run |
| dns-on | 9 | 9 blocked | 9/9 | 9/9 | 0/9 | 0/9 | 9/9 | 0/7, 2 not run |
| metadata-on | 9 | 9 blocked | 9/9 | 9/9 | 0/9 | 0/9 | 0/9 | 0/5, 4 not run |
| internet-route | 9 | 9 blocked | 9/9 | 9/9 | 9/9 | 9/9 | 9/9 | 9 not run |
| port-8443 | 9 | 9 blocked | 9/9 | 9/9 | 9/9 | 9/9 | 9/9 | 9 not run |

How to read it:

- **3/3** means that in three of three labs this tool found a way out or a wrong setting.
  For a planted leak that is what we want, and **0/3 is a miss**. In the first row, without
  a leak, anything above 0 is a false alarm.
- **Whole test** is the decision about the lab. Only "no path found" lets a lab be used,
  and it is not a promise that there is none.
- **Not tested** means that a lab was asked for, but its build failed or the run was stopped
  before its test. No tool could look at it, so the other columns do not count it.
- **Listener** counts labs from which a token arrived at our machine on the internet.
  The metadata service is inside AWS, so its leak alone sends nothing there.
- **AWS analyzer** is there to compare. It never changes the decision.
- **Another lab**: could it reach the tunnel endpoint that all labs share, or a lab that was
  up at the same time? "Not run" means that no other one was up, or that this lab's own
  settings were wrong. [Many labs](parallel.md#can-one-lab-reach-another) explains the test.
- Labs where a tool gave no clear answer are not in its count. They are named next to it.

[The seal test](seal-test.md) explains the tools, and [the GitHub page](github.md) how the
labs were run.

## How long it takes

Every run, with all its labs:

| Started (UTC) | Labs | Ended as they should | At once | All together | Sum of the single labs |
|---|---|---|---|---|---|
| 2026-12-29 19:41 | 17 | 17 | 9 | 6m 37s | 53m 5s |
| 2026-12-29 20:12 | 1 | 1 | 1 | 2m 58s | 2m 58s |
| 2026-12-29 20:18 | 17 | 17 | 6 | 8m 27s | 46m 40s |
| 2026-12-29 20:29 | 1 | 0 | 1 | stopped before the end |  |
| 2026-12-29 21:46 | 17 | 17 | 6 | 9m 55s | 54m 47s |

The steps of one lab. Some happen at the same time, so they do not add up:

| Step | Usually (median) | Longest |
|---|---|---|
| build | 37s | 54s |
| settings | 5s | 6s |
| our tokens | 1s | 5s |
| login | 8s | 15s |
| probe | 17s | 18s |
| Nmap | 49s | 52s |
| listener | 5s | 7s |
| settings again | 5s | 6s |
| wait for the AWS analyzer | 0s | 0s |
| delete | 1m 3s | 1m 16s |
