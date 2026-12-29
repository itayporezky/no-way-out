# Bootstrap

The only layer that needs the root user, and only for its first apply. It
creates the state and data buckets, the `owner` user, three roles and a budget
email. After that, only `range-admin` changes it.

| Role | Used by | May do | Session |
|---|---|---|---|
| `range-read` | owner, GitHub `main` | see EC2 settings and this project's buckets, roles and budget, and read data files | 1 hour |
| `range-operator` | owner with MFA, GitHub `main` | build and delete labs and images | 1 hour, GitHub 2 hours |
| `range-admin` | owner with MFA | everything (bootstrap, control, listener, hub) | 1 hour |

`range-admin` is not limited. That is the price of never going back to root.

The account also holds older things that have nothing to do with this project.
Never import them into this state: that changes their tags, and the last step
below would delete them.

You need AWS CLI 2.32 or newer, OpenTofu 1.12 or newer, and `jq`.

## Setup

### 1. Root, in the AWS console

1. **Security credentials** → **Assign MFA device** → **Authenticator app**.
   Any name except `owner`. On the same page, check that root has no access keys.
2. **Account** → **IAM user and role access to Billing information** → **Edit** →
   **Activate IAM access**. Without it `range-admin` cannot manage the budget.

### 2. First apply, as root

The state bucket does not exist yet, so this one apply keeps its state in a
local file. An override file switches the backend for now; git ignores it.

```bash
cd terraform/bootstrap
aws login --profile no-way-out-root      # region us-east-1, sign in as root

echo 'budget_email = "YOU@EXAMPLE.COM"' > local.auto.tfvars      # git-ignored

cat > backend_override.tf <<'EOF'
terraform {
  backend "local" {}
}
EOF

export AWS_PROFILE=no-way-out-root
tofu init
tofu plan -out=first.tfplan
tofu apply first.tfplan
rm first.tfplan
```

If it says the role `AWSServiceRoleForEC2InstanceConnect` already exists, someone
has used an Instance Connect Endpoint in this account before. Use that role as it
is, then plan and apply again:

```bash
echo 'create_instance_connect_role = false' >> local.auto.tfvars
```

Save the bucket names for the other layers. If `config.local.json` already
exists, add these two keys to it by hand instead.

```bash
tofu output -json | jq '{state_bucket: .state_bucket.value, data_bucket: .data_bucket.value}' \
  > ../../config.local.json
```

### 3. Owner password and MFA, still root in the console

**IAM** → **Users** → **owner** → **Security credentials**:

1. **Enable console access**, and set a password. It never touches OpenTofu.
2. **Assign MFA device** → **Authenticator app**, with the device name **`owner`**.
   The CLI profiles expect exactly that name. For another one, set
   `mfa_device_name` in `local.auto.tfvars` before the first apply. A passkey is
   not enough: the CLI needs a 6-digit code.

Root must add this first device. The owner can manage MFA devices only after
signing in with one, so a stolen session cannot add its own.

### 4. Switch the CLI to the owner

```bash
tofu output -raw aws_config >> ~/.aws/config
unset AWS_PROFILE
aws login --profile no-way-out-owner     # sign in as the IAM user "owner"

aws sts get-caller-identity --profile range-admin-mfa     # asks for the MFA code
```

In the browser, pick the `owner` session, not root. The IAM sign-in page asks for
the 12-digit account ID, which is under the account name in the console.

### 5. Move the state into the bucket

```bash
export AWS_PROFILE=range-admin
rm backend_override.tf
tofu init -migrate-state \
  -backend-config="bucket=$(jq -r .state_bucket ../../config.local.json)" &&
  tofu plan -detailed-exitcode &&        # must say "No changes"
  rm terraform.tfstate*                  # the local copy is no longer used
```

Until the plan says "No changes", the local file may be the only copy of the
state. The `&&` keeps it if a step fails or the plan finds changes.

### 6. Leave root

```bash
aws logout --profile no-way-out-root
```

Sign root out in the browser too. It is needed again only for a lost MFA device
and for removing everything.

## Daily use

Get a code from the authenticator app once per session, then use the plain
profile with any tool:

```bash
aws login --profile no-way-out-owner                      # about once a day
aws sts get-caller-identity --profile range-operator-mfa  # asks for the MFA code
export AWS_PROFILE=range-operator
```

**Why two profiles per role?** OpenTofu 1.12 and this AWS provider can read
`aws login` sessions, but neither can ask for an MFA code. The CLI can. The
`range-operator-mfa` profile names the role and the `mfa_serial`, so the CLI asks
for the code and sends both to AWS, the same as:

```bash
aws sts assume-role --profile no-way-out-owner --role-session-name me \
  --role-arn ROLE_ARN --serial-number MFA_DEVICE_ARN --token-code 123456
```

It keeps the temporary keys in `~/.aws/cli/cache`. The plain `range-operator`
profile is a `credential_process` that runs `aws configure export-credentials` to
hand those keys to other tools. The CLI asks again 15 minutes before they expire.

The roles accept an MFA code for 15 minutes. After that, a copied `aws login`
session cannot open `range-operator` or `range-admin` without a new code.

### Changing bootstrap later

```bash
cd terraform/bootstrap
aws sts get-caller-identity --profile range-admin-mfa
export AWS_PROFILE=range-admin
tofu init -backend-config="bucket=$(jq -r .state_bucket ../../config.local.json)"
tofu plan -out=change.tfplan && tofu apply change.tfplan
```

### Letting GitHub in, once the repository exists

New repositories have numeric owner and repository IDs in their token subject,
so nobody can take over the role by reusing a deleted name. Print the subject:

```bash
gh api repos/OWNER/REPO --jq \
  '"repo:\(.owner.login)@\(.owner.id)/\(.name)@\(.id):ref:refs/heads/main"'
```

Add it to `local.auto.tfvars` as `github_subject = "..."` and apply as above. An
account can have only one identity provider for GitHub. If the apply says it
already exists, add `create_github_provider = false` and apply again. The older
provider must list `sts.amazonaws.com` as an audience.

Jobs that use a GitHub environment, and workflows started by `pull_request`, have
a different subject and are refused. Never use `pull_request_target` in this
repository: it runs as `main`, so it could use the role. For the same reason,
[protect `main`](github.md#setup-once). Before relying on the
subject, compare it with the `sub` in a real token.

## What the operator policy asks of other layers

- Set provider `default_tags` to `project = "no-way-out"` and `layer = "lab"` or
  `"image"`. Anything created without them is refused.
- Tags cannot be changed after creation. Replace the resource instead.
- Launch only into a tagged subnet with a tagged security group. The default VPC
  and default groups have no tags, so they cannot be used, adopted or emptied.
- Write firewall rules as `aws_vpc_security_group_ingress_rule` and
  `..._egress_rule`. Rules inside `aws_security_group` are not tagged.
- Lab machines need `metadata_options { http_endpoint = "disabled" }`. The only exception
  is the planted leak [`metadata-on`](leaks.md#why-metadata-on-needs-a-permission-of-its-own).
- Disks must be `gp3` and at most 30 GB. Set both `volume_type` and `volume_size`
  in `root_block_device`. Leave `iops` and `throughput` out: more than the free
  3000 and 125 is refused.
- `instance_initiated_shutdown_behavior` may only be `"terminate"`. No other
  attribute of a running machine can be changed. Replace the machine instead.
- No key pairs, launch templates, instance profiles or existing network interfaces.
- Launch only public images, or private ones that carry our tags.
- To make an image, use `aws ec2 create-image` and tag both `image` and
  `snapshot`. The provider's `aws_ami_from_instance` does not tag the snapshot.
- Find Ubuntu images with `aws_ami`, not with AWS's public SSM parameters.
- Store state and data under `lab/` or `image/`.

What the role needs for [AWS's network analyzer](analyzer.md) is in a second policy,
`analyzer_policy.tf`. It cannot make or open a tunnel endpoint with the rights of this layer:
[the hub](hub.md) and [the listener](listener.md) each have one, and give the right to use it.

The timer, its Lambda and their permissions are in `terraform/control`
([how labs get deleted](deletion.md)).

## Check that the limits hold

`DryRunOperation` means "allowed, but not done". `UnauthorizedOperation` means
refused. The first launch must be allowed. Otherwise the refusals after it prove
nothing. The test network is free. Run this from the top of the repository.

```bash
export AWS_PROFILE=range-operator
result() { grep -oE '\([A-Z][A-Za-z.]+\)' || echo 'no AWS error code'; }
lab='Tags=[{Key=project,Value=no-way-out},{Key=layer,Value=lab}]'
listener='Tags=[{Key=project,Value=no-way-out},{Key=layer,Value=listener}]'
leak='Tags=[{Key=project,Value=no-way-out},{Key=layer,Value=lab},{Key=leak,Value=metadata-on}]'

vpc=$(aws ec2 create-vpc --cidr-block 10.99.0.0/24 \
  --tag-specifications "ResourceType=vpc,$lab" --query Vpc.VpcId --output text)
subnet=$(aws ec2 create-subnet --vpc-id "$vpc" --cidr-block 10.99.0.0/28 \
  --tag-specifications "ResourceType=subnet,$lab" --query Subnet.SubnetId --output text)
group=$(aws ec2 create-security-group --vpc-id "$vpc" --group-name limits --description limits \
  --tag-specifications "ResourceType=security-group,$lab" --query GroupId --output text)
image=$(aws ec2 describe-images --owners amazon \
  --filters 'Name=name,Values=al2023-ami-2023.*-x86_64' \
  --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text)

# launch SIZE METADATA DISK_GB TAGS
launch() {
  aws ec2 run-instances --dry-run --image-id "$image" --subnet-id "$subnet" \
    --security-group-ids "$group" --instance-type "$1" \
    --metadata-options "HttpEndpoint=$2" \
    --block-device-mappings "DeviceName=/dev/xvda,Ebs={VolumeSize=$3,VolumeType=gp3}" \
    ${4:+--tag-specifications "ResourceType=instance,$4" "ResourceType=volume,$4"} 2>&1 | result
}

launch t3.small  disabled 8   "$lab"        # DryRunOperation
launch t3.medium disabled 8   "$lab"        # UnauthorizedOperation: size
launch t3.small  enabled  8   "$lab"        # UnauthorizedOperation: metadata on
launch t3.small  enabled,HttpTokens=required 8 "$lab"    # UnauthorizedOperation: metadata on
launch t3.small  enabled,HttpTokens=required 8 "$leak"   # DryRunOperation: the planted leak
launch t3.small  enabled,HttpTokens=optional 8 "$leak"   # UnauthorizedOperation: old metadata version
launch t3.small  disabled 500 "$lab"        # UnauthorizedOperation: disk too big
launch t3.small  disabled 8   "$listener"   # UnauthorizedOperation: wrong layer
launch t3.small  disabled 8                 # UnauthorizedOperation: no tags

aws ec2 create-vpc --dry-run --cidr-block 10.98.0.0/24 2>&1 | result   # UnauthorizedOperation: no tags
aws ec2 describe-vpcs --region us-west-2 2>&1 | result                 # UnauthorizedOperation: region
```

Next, something that exists without our tags, as the listener does for the
operator. AWS made this group together with the test network. Sending the right
tags must not help. The same rule on our own group shows that the call is valid.

```bash
untagged=$(aws ec2 describe-security-groups --query 'SecurityGroups[0].GroupId' --output text \
  --filters "Name=vpc-id,Values=$vpc" Name=group-name,Values=default)

aws ec2 create-tags --dry-run --resources "$untagged" \
  --tags Key=project,Value=no-way-out Key=layer,Value=lab 2>&1 | result   # UnauthorizedOperation

# open_port GROUP
open_port() {
  aws ec2 authorize-security-group-ingress --dry-run --group-id "$1" \
    --ip-permissions 'IpProtocol=tcp,FromPort=22,ToPort=22,IpRanges=[{CidrIp=10.99.0.0/24}]' \
    --tag-specifications "ResourceType=security-group-rule,$lab" 2>&1 | result
}

open_port "$group"      # DryRunOperation
open_port "$untagged"   # UnauthorizedOperation
```

These two need a running lab machine, so run them while a lab exists:

```bash
machine=$(aws ec2 describe-instances --query 'Reservations[0].Instances[0].InstanceId' --output text \
  --filters Name=tag:layer,Values=lab Name=instance-state-name,Values=running)

aws ec2 modify-instance-attribute --dry-run --instance-id "$machine" \
  --instance-initiated-shutdown-behavior Value=terminate 2>&1 | result   # DryRunOperation
aws ec2 modify-instance-attribute --dry-run --instance-id "$machine" \
  --instance-type Value=t3.medium 2>&1 | result                          # UnauthorizedOperation
```

IAM and S3 have no dry run, so these are harmless even if a limit is broken:

```bash
aws iam delete-user --user-name does-not-exist 2>&1 | result      # AccessDenied, not NoSuchEntity
aws s3api get-object --bucket "$(jq -r .state_bucket config.local.json)" \
  --key bootstrap/terraform.tfstate /dev/null 2>&1 | result       # AccessDenied

# More than 15 minutes after signing in, and without a code: AccessDenied
aws sts assume-role --profile no-way-out-owner --role-session-name no-mfa \
  --role-arn "$(aws configure get role_arn --profile range-admin-mfa)" \
  --query AssumedRoleUser.Arn 2>&1 | result
```

Clean up:

```bash
aws ec2 delete-security-group --group-id "$group"
aws ec2 delete-subnet --subnet-id "$subnet"
aws ec2 delete-vpc --vpc-id "$vpc"
```

## Remove everything

Destroy the labs, then the hub, listener and control layers first. The base images were made by a
script, so OpenTofu does not know about them. Delete them and their snapshots:

```bash
export AWS_PROFILE=range-operator
for image in $(aws ec2 describe-images --owners self --query 'Images[].ImageId' --output text \
  --filters Name=tag:project,Values=no-way-out Name=tag:layer,Values=image); do
  aws ec2 deregister-image --image-id "$image" --delete-associated-snapshots
done
```

The last step needs root, because `range-admin` cannot finish deleting itself.

```bash
cd terraform/bootstrap
aws login --profile no-way-out-root
export AWS_PROFILE=no-way-out-root

# 1. Bring the state back to a local file, because its bucket is about to go
tofu init -reconfigure -backend-config="bucket=$(jq -r .state_bucket ../../config.local.json)" &&
  printf 'terraform {\n  backend "local" {}\n}\n' > backend_override.tf &&
  tofu init -migrate-state
tofu state list                          # must list the buckets, users and roles
```

Go on only if the list is complete. Next, allow full buckets to be deleted, then
delete everything. This erases all saved evidence.

```bash
tofu apply -var empty_buckets_on_destroy=true &&
  tofu destroy -var empty_buckets_on_destroy=true
```

If this stops half way, fix the cause and run it again. The local state file is
now the only record of what is left, so go on only after "Destroy complete!".

```bash
# The SSH CA key was made by a script, so OpenTofu does not know about it
aws ssm delete-parameter --region us-east-1 --name /no-way-out/ssh-ca

# Local leftovers
rm backend_override.tf terraform.tfstate* local.auto.tfvars
aws logout --profile no-way-out-owner
aws logout --profile no-way-out-root
```

Then remove the `range-*` and `no-way-out-*` profiles from `~/.aws/config`.
