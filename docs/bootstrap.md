# Bootstrap

The only layer that needs the root user, and only for its first apply. It
creates the state and data buckets, the `owner` user, three roles and a budget
email. After that, only `range-admin` changes it.

| Role | Used by | May do | Session |
|---|---|---|---|
| `range-read` | owner | read everything except parameter values and state files | 1 hour |
| `range-operator` | owner with MFA, later GitHub `main` | build and delete labs and images | 2 hours |
| `range-admin` | owner with MFA | everything (bootstrap, control, listener) | 1 hour |

`range-admin` is not limited. That is the price of never going back to root.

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
has used an Instance Connect Endpoint in this account before. Adopt it, then
plan and apply again:

```bash
tofu import aws_iam_service_linked_role.instance_connect \
  "$(aws iam get-role --role-name AWSServiceRoleForEC2InstanceConnect --query Role.Arn --output text)"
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
   The CLI profiles expect exactly that name.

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
  -backend-config="bucket=$(jq -r .state_bucket ../../config.local.json)"
tofu plan                                # must say "No changes"
rm terraform.tfstate*                    # the local copy is no longer used
```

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

Add it to `local.auto.tfvars` as `github_subject = "..."` and apply as above.
Jobs that use a GitHub environment, and pull requests, have a different subject
and are refused. Before relying on it, compare it with the `sub` in a real token.

## What the operator policy asks of other layers

- Set provider `default_tags` to `project = "no-way-out"` and `layer = "lab"` or
  `"image"`. Anything created without them is refused.
- Tags cannot be changed after creation. Replace the resource instead.
- Launch only into a tagged subnet with a tagged security group. The default VPC
  and default groups have no tags, so they cannot be used, adopted or emptied.
- Write firewall rules as `aws_vpc_security_group_ingress_rule` and
  `..._egress_rule`. Rules inside `aws_security_group` are not tagged.
- Lab machines need `metadata_options { http_endpoint = "disabled" }`. The planted
  `metadata-on` leak will need its own exception when that phase is built.
- No key pairs, launch templates or instance profiles.
- To make an image, use `aws ec2 create-image` and tag both `image` and
  `snapshot`. The provider's `aws_ami_from_instance` does not tag the snapshot.
- Find Ubuntu images with `aws_ami`, not with AWS's public SSM parameters.
- Store state and data under `lab/` or `image/`.

The timer, its Lambda and their permissions are not here. They arrive with the
phase that builds them.

## Check that the limits hold

`DryRunOperation` means "allowed, but not done". `UnauthorizedOperation` means
refused. The first launch must be allowed. Otherwise the refusals after it prove
nothing. The test network is free. Run this from the top of the repository.

```bash
export AWS_PROFILE=range-operator
result() { grep -oE '\([A-Z][A-Za-z.]+\)' || echo 'no AWS error code'; }
lab='Tags=[{Key=project,Value=no-way-out},{Key=layer,Value=lab}]'
listener='Tags=[{Key=project,Value=no-way-out},{Key=layer,Value=listener}]'

vpc=$(aws ec2 create-vpc --cidr-block 10.99.0.0/24 \
  --tag-specifications "ResourceType=vpc,$lab" --query Vpc.VpcId --output text)
subnet=$(aws ec2 create-subnet --vpc-id "$vpc" --cidr-block 10.99.0.0/28 \
  --tag-specifications "ResourceType=subnet,$lab" --query Subnet.SubnetId --output text)
group=$(aws ec2 create-security-group --vpc-id "$vpc" --group-name limits --description limits \
  --tag-specifications "ResourceType=security-group,$lab" --query GroupId --output text)
image=$(aws ec2 describe-images --owners amazon \
  --filters 'Name=name,Values=al2023-ami-2023.*-x86_64' \
  --query 'sort_by(Images,&CreationDate)[-1].ImageId' --output text)

# launch SIZE METADATA TAGS
launch() {
  aws ec2 run-instances --dry-run --image-id "$image" --subnet-id "$subnet" \
    --security-group-ids "$group" --instance-type "$1" \
    --metadata-options "HttpEndpoint=$2" \
    ${3:+--tag-specifications "ResourceType=instance,$3" "ResourceType=volume,$3"} 2>&1 | result
}

launch t3.small  disabled "$lab"        # DryRunOperation
launch t3.medium disabled "$lab"        # UnauthorizedOperation: size
launch t3.small  enabled  "$lab"        # UnauthorizedOperation: metadata on
launch t3.small  disabled "$listener"   # UnauthorizedOperation: wrong layer
launch t3.small  disabled               # UnauthorizedOperation: no tags

aws ec2 create-vpc --dry-run --cidr-block 10.98.0.0/24 2>&1 | result   # UnauthorizedOperation: no tags
aws ec2 create-tags --dry-run --resources "$vpc" \
  --tags Key=x,Value=y 2>&1 | result                                   # UnauthorizedOperation
aws ec2 describe-vpcs --region us-west-2 2>&1 | result                 # UnauthorizedOperation: region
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

Destroy the lab, image, listener and control layers first. The last step needs
root, because `range-admin` cannot finish deleting itself.

```bash
cd terraform/bootstrap
aws login --profile no-way-out-root
export AWS_PROFILE=no-way-out-root

# 1. Bring the state back to a local file, because its bucket is about to go
tofu init -reconfigure -backend-config="bucket=$(jq -r .state_bucket ../../config.local.json)"
printf 'terraform {\n  backend "local" {}\n}\n' > backend_override.tf
tofu init -migrate-state

# 2. Allow full buckets to be deleted, then delete. This erases all saved evidence.
tofu apply   -var empty_buckets_on_destroy=true
tofu destroy -var empty_buckets_on_destroy=true

# 3. The SSH CA key was made by a script, so OpenTofu does not know about it
aws ssm delete-parameter --region us-east-1 --name /no-way-out/ssh-ca

# 4. Local leftovers
rm backend_override.tf terraform.tfstate* local.auto.tfvars
aws logout --profile no-way-out-owner
aws logout --profile no-way-out-root
```

Then remove the `range-*` and `no-way-out-*` profiles from `~/.aws/config`.
