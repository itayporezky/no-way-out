# The hub

One small network that stays for ever. It holds one tunnel endpoint, and every lab is linked
to it. So a new lab does not have to wait about five minutes for an endpoint of its own, and
many labs can exist at once. [Many labs at the same time](parallel.md) has the whole design,
and says which parts of it were tried on AWS.

```
our login -> tunnel endpoint in the hub -> link ("VPC peering") -> port 22 of a lab machine
```

AWS allows [5 endpoints in a region, one in each network, and 20 connections at once through
each](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/eice-quotas.html). None of these
can be raised.

## Why it is not a way out

| Somebody inside a lab wants to | What stops it |
|---|---|
| start a connection to the hub | The machine's firewall lets nothing out except what the lab file allows between machines. The hub's firewall lets nothing in |
| reach another lab through the hub | AWS [never passes traffic on from one linked network to the next](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html). A lab has no route to another lab either |
| reach the internet through the hub | The hub has no gateway. Even if it had one, [a linked network could not use it](https://docs.aws.amazon.com/vpc/latest/peering/vpc-peering-basics.html) |
| ask the hub's AWS DNS server | It is off, in the hub and in every normal lab |

And what if the code is wrong, or somebody changes the hub by hand? The seal test reads both
networks from AWS before and after every test. The setting `hub-as-expected` blocks the lab if
the hub has a gateway, AWS DNS, a machine, a second firewall rule, or a link or route to anything
that is no lab. The setting `no-route-out` allows a lab exactly one link and one route, to the hub.

## What is in it

`terraform/hub` is applied once by `range-admin`:

- **The network**, `10.40.0.0/28`, with one subnet of the same size, and AWS DNS off.
- **The tunnel endpoint.** Connections come from its own address ("preserve client IP" is off).
- **One firewall rule**: out to TCP port 22 of `10.20.0.0/16`, which is the range of all labs.
- **A route table.** Every lab adds one route to it, back to its own addresses, and removes it
  at the end. [Deleting](deletion.md) says what happens if that fails.
- **The address book**, the parameter `/no-way-out/hub`. `terraform/lab`, `range` and
  `scripts/lab-ssh.sh` look up the hub there, so nobody can type another network by mistake.
- **The policy `range-use-hub`** for `range-operator`.

It is free: AWS charges nothing for
[the endpoint](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/connect-with-ec2-instance-connect-endpoint.html),
[a link, or the traffic over it inside one zone](https://docs.aws.amazon.com/vpc/latest/peering/what-is-vpc-peering.html),
and the hub and all labs are in the same zone.

### What the policy allows

| `range-operator` may | Only |
|---|---|
| read the address book | this one parameter |
| open a tunnel | through this endpoint, to port 22 of an address in `10.20.0.0/16` |
| ask for a link | from a network with lab tags to the hub, and the link gets lab tags too |
| accept a link | in the hub, if the link has lab tags |
| delete a link | if it has lab tags |
| create and delete routes | in the hub's route table |

So it cannot link two labs with each other: the network that is asked must be the hub. AWS
checks the asking network and the new link
[separately](https://docs.aws.amazon.com/vpc/latest/peering/security-iam.html), and both must
be allowed.

**One gap stays.** AWS has
[no condition for where a route leads](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html).
The operator could write a wrong route into the hub's table. That gives nobody a way out,
because the hub leads nowhere, but it could break the login to a lab. The settings check and
the audit notice it.

The policy is a managed one and not inside the role. All policies inside a role share
[10,240 characters](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html).
This one needs about 1,550, and the others already take most of them.

## Setup

Apply [bootstrap](bootstrap.md#changing-bootstrap-later) again first, because the operator
needs new permissions. Then `just janitor` and the [control layer](deletion.md#setup).
Otherwise its hourly check reports the hub, and the timer cannot delete links.

```bash
aws sts get-caller-identity --profile range-admin-mfa
export AWS_PROFILE=range-admin
cd terraform/hub

tofu init -backend-config="bucket=$(jq -r .state_bucket ../../config.local.json)"
tofu plan -out=hub.tfplan && tofu apply hub.tfplan
rm hub.tfplan
```

It takes about five minutes, because of the endpoint. Another `tofu plan` must then say "No
changes", also while labs exist: OpenTofu leaves the routes of the labs alone.

## Check that the limits hold

As in [bootstrap](bootstrap.md#check-that-the-limits-hold): `DryRunOperation` means "allowed,
but not done", and `UnauthorizedOperation` means refused. The first link must be allowed.
Otherwise the refusals after it prove nothing. **Nobody has run this on AWS yet.** Run it from
the top of the repository, and before the first lab.

```bash
export AWS_PROFILE=range-operator
result() { grep -oE '\([A-Z][A-Za-z.]+\)' || echo 'no AWS error code'; }
lab='Tags=[{Key=project,Value=no-way-out},{Key=layer,Value=lab}]'
book=$(aws ssm get-parameter --name /no-way-out/hub --query Parameter.Value --output text)
hub=$(jq -r .vpc_id <<<"$book")
listener=$(aws ec2 describe-vpcs --filters Name=tag:layer,Values=listener \
  --query 'Vpcs[0].VpcId' --output text)

test_network() {
  aws ec2 create-vpc --cidr-block "$1" --tag-specifications "ResourceType=vpc,$lab" \
    --query Vpc.VpcId --output text
}
one=$(test_network 10.99.1.0/24)
two=$(test_network 10.99.2.0/24)

# link FROM TO [TAGS]
link() {
  aws ec2 create-vpc-peering-connection --dry-run --vpc-id "$1" --peer-vpc-id "$2" \
    ${3:+--tag-specifications "ResourceType=vpc-peering-connection,$3"} 2>&1 | result
}

link "$one" "$hub" "$lab"         # DryRunOperation
link "$one" "$hub"                # UnauthorizedOperation: no tags
link "$one" "$two" "$lab"         # UnauthorizedOperation: from lab to lab
link "$one" "$listener" "$lab"    # UnauthorizedOperation: to the listener
link "$listener" "$hub" "$lab"    # UnauthorizedOperation: the listener is no lab
```

The last question is a new one. A lab's firewall rule names the hub's security group, and
AWS's documentation does not say if that needs a permission for the hub's group too. This rule
is not created either:

```bash
group=$(aws ec2 create-security-group --vpc-id "$one" --group-name limits --description limits \
  --tag-specifications "ResourceType=security-group,$lab" --query GroupId --output text)
aws ec2 authorize-security-group-ingress --dry-run --group-id "$group" \
  --ip-permissions "IpProtocol=tcp,FromPort=22,ToPort=22,UserIdGroupPairs=[{GroupId=$(jq -r .security_group_id <<<"$book")}]" \
  --tag-specifications "ResourceType=security-group-rule,$lab" 2>&1 | result
```

`UnauthorizedOperation` would mean yes. Then do not give the operator that permission, because
it would also open the hub's own firewall. Let the lab's rule name the hub's address range
instead, in `terraform/lab/hub.tf` and in `internal/awscheck`. That is as strict, because
nothing but the endpoint is in the range.

Clean up:

```bash
aws ec2 delete-security-group --group-id "$group"
aws ec2 delete-vpc --vpc-id "$one"
aws ec2 delete-vpc --vpc-id "$two"
```

## Look into a lab by hand

```bash
AWS_PROFILE=range-operator scripts/lab-ssh.sh INSTANCE_ID
```

One `range` process opens at most 18 connections, so two of the 20 are free for this.

## Remove it

Only while no lab exists, because nobody could log in to one any more. `range status` must
say `no active lab`.

```bash
cd terraform/hub && AWS_PROFILE=range-admin tofu destroy
```
