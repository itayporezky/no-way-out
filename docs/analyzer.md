# A second opinion from AWS

AWS sells a tool that answers nearly our question: Network Access Analyzer. It reads how
networks are set up and works out which paths a packet could take. It sends nothing. Every
seal test asks it too, and the report shows its answer next to ours.

**It never changes the verdict.** It is there to be compared: which planted leaks does a
ready-made tool find, and which does it miss? If it fails or is slow, the report says "not
run" and why, and the lab is judged as if nobody had asked.

## What it is asked

"Is there a path from anything in this lab's network to one of these?" The
[ready-made AWS question](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/getting-started.html)
about outbound paths, AWS-VPC-Egress, names the same five:

- an internet gateway, also through a NAT gateway
- a peering with another network
- a transit gateway
- a VPN gateway
- an endpoint to an AWS service

`internal/analyzer` makes the question (AWS calls it a Network Access Scope), starts the
analysis at the same time as the seal test, and reads the answer at the end.

| In the report | Means |
|---|---|
| `path found` | AWS lists at least one path, or says that there is one |
| `no path found` | the analysis finished, found nothing, and had no warning |
| `not run` | no answer: no permission, more than 5 minutes, a failure, or a warning that the answer may be incomplete |

AWS puts account IDs and resource IDs in its messages. The report keeps only error codes,
and drops every word with a digit from the rest.

## What it costs

AWS charges [$0.002 for each network interface](https://aws.amazon.com/vpc/pricing/), and
["all network interfaces in the account and Region are included in every analysis"](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/network-access-analyzer-limits.html).

| Network interfaces | Number |
|---|---|
| each demo lab that exists at that moment: two machines | 2, so 18 with nine labs |
| the tunnel endpoint that all labs share | 1 |
| the listener, also when it is off, and its tunnel endpoint | 2 |
| everything older in the account | as many as there are |

So one analysis costs about 1 cent for a lab alone and 4 cents next to eight others, plus $0.002
for each older one. 17 labs cost less than a dollar. That is the most: the price
page speaks only of interfaces of EC2 machines, so the tunnel endpoints may be free. The
report shows the number that AWS analysed.

It costs no extra time if AWS answers before our own tests end, which
takes about a minute and a half. AWS says "a few minutes". Otherwise the test waits for it, up to 5
minutes after the start. The report has this wait as a step of its own. If it turns out to be
long, `Limit` in `internal/analyzer` is the number to make smaller.

**Many labs at once** ask at the same time. AWS allows
[25 analyses at once](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/network-access-analyzer-limits.html),
and `range` runs at most 9 labs. Networks of other labs come and go during an analysis. AWS's pages
do not say if that can make one fail. If it does, the report says "not run", and the lab's result
stays the same.

## Why not Reachability Analyzer?

AWS has two tools for this.

| | Network Access Analyzer | Reachability Analyzer |
|---|---|---|
| Question | is there **any** path from here to such a thing? | can **this** source reach **this** destination? |
| For a lab | one question | one for each machine and each destination that we think of |
| Price | $0.002 for each network interface | [$0.10 for each question](https://aws.amazon.com/vpc/pricing/) |

[The second one](https://docs.aws.amazon.com/vpc/latest/reachability/how-reachability-analyzer-works.html)
is better at explaining why a path is blocked. But it answers only what we think of asking,
and a second opinion should also find what we did not think of.

## The peering

Every lab has a [peering](parallel.md) to the hub, and a peering is one of the five ends that we ask
about. In our first normal labs AWS did report a path to it, on port 80. The lab file lets the AI
machine reach port 80 of the company machine, and that rule named the company's security group.
The analyzer does not look up who is in the group, so to it the rule leads anywhere that has a route.
Security groups themselves do:
[only the addresses of the group's members count](https://docs.aws.amazon.com/vpc/latest/userguide/security-group-rules.html).

The rule now names the one address of the company machine, and we expect "no path found" for a
normal lab. A second opinion that always finds something is no use.

## What it cannot see

This is from the documentation. It is not measured: what it really found is in the results
table.

AWS lists
[what a path can start at, end at and pass through](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/how-network-access-analyzer-works.html):
gateways, network interfaces, endpoints, peerings, load balancers and firewalls. These are
not on the list:

| Way out | Why we expect a miss |
|---|---|
| **AWS DNS** (leak `dns-on`) | The DNS server is a part of every network, not a thing with an ID. [Firewall rules do not apply to it](https://docs.aws.amazon.com/vpc/latest/userguide/AmazonDNS-concepts.html) either, so there is no rule to find |
| **Metadata service** (leak `metadata-on`) | A setting of the machine, not a path in the network |
| **AWS time service** | The same, and it has no switch at all |
| **IPv6, and ping** | The analysis is "limited to IPv4, using UDP or TCP" |
| **Answers to somebody outside** | It looks in one direction, and we ask only about the way out |

[AWS's list of traffic that ignores security groups](https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html)
has the first three on it. The leaks `internet-route` and `port-8443` are what the analyzer
is made for: a gateway, a route, a public address and a firewall rule. There we expect
"path found".

Two more limits. AWS makes "a best effort attempt to return a diverse, representative set of
findings", so the number of paths is not a count of holes. And it only reads settings. That
the packets really arrive is what our own probe shows.

## What it leaves in AWS, and who deletes it

The question names one lab's network, so every lab needs a new one. A fixed one for the
whole account would also list the paths of the listener and of older networks.

The question and the analysis carry the lab's tags. So `range delete` and
[the timer](deletion.md) delete them with the lab, also if `range` was killed in the middle.
They cost nothing while they exist, and connect nothing. If the lab is kept, they stay with
it, and `range status` lists them.

If AWS is still busy with an analysis when the lab is deleted, it may refuse to delete that
analysis. Then the sweep tries again, as it does for everything else.

## Rights

`range-operator` gets one more policy, `terraform/bootstrap/analyzer_policy.tf`. It may make,
use and delete only questions and analyses with the tags of a lab. The analyzer reads the
network with the rights of whoever starts it, so the policy also has the read-only rights
that [AWS's own policy](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonVPCNetworkAccessAnalyzerFullAccessPolicy.html)
has for this. Left out are Global Accelerator, which
[AWS says can be omitted](https://docs.aws.amazon.com/vpc/latest/network-access-analyzer/security-iam-awsmanpol.html),
and resource groups, which we do not use. AWS says the same of Direct Connect, but without it
the analyzer warned that it could not analyze everything, and we do not count that as an answer.

After an update, apply `terraform/bootstrap`, then run `just janitor` and apply
`terraform/control`. Without the first, the report says "not run: UnauthorizedOperation".
Without the second, the timer does not know the two new things and leaves them behind.

## Tested without AWS

The tests play AWS: a path, no path, several pages of paths, a page that fails, a warning, a
failure, no rights, and an analysis that never ends. What only a real lab can show: that the
rights are enough, how long AWS takes, and which leaks it finds.
