# What range-operator may do. EC2 checks one call against every resource it
# touches: RunInstances needs a matching Allow for the new machine, its disk, its
# network card, the image, the subnet and the security group. One miss refuses it.
#
# Which action supports which condition comes from the AWS service authorization
# reference for EC2:
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html

locals {
  operator_layers = ["lab", "image"]

  ec2 = "arn:aws:ec2:us-east-1:${data.aws_caller_identity.current.account_id}"

  # Images and snapshots have no account ID in their ARN
  ec2_images = "arn:aws:ec2:us-east-1::"

  # Tags sent with the call, for things being created
  new_tags = {
    "aws:RequestTag/project" = "no-way-out"
    "aws:RequestTag/layer"   = local.operator_layers
  }

  # Tags already on the resource, for things that exist
  existing_tags = {
    "aws:ResourceTag/project" = "no-way-out"
    "aws:ResourceTag/layer"   = local.operator_layers
  }

  create_actions = [
    "AuthorizeSecurityGroupEgress",
    "AuthorizeSecurityGroupIngress",
    "CreateDhcpOptions",
    "CreateImage",
    "CreateInstanceConnectEndpoint",
    "CreateInternetGateway",
    "CreateRouteTable",
    "CreateSecurityGroup",
    "CreateSubnet",
    "CreateVpc",
  ]

  operator_statements = [
    # --- Starting machines

    {
      # Lab machines: small, no AWS role, metadata service off
      Sid      = "LaunchLabMachine"
      Effect   = "Allow"
      Action   = "ec2:RunInstances"
      Resource = "${local.ec2}:instance/*"
      Condition = {
        StringEquals = {
          "aws:RequestTag/project"   = "no-way-out"
          "aws:RequestTag/layer"     = "lab"
          "ec2:InstanceType"         = ["t2.micro", "t3.small"]
          "ec2:MetadataHttpEndpoint" = "disabled"
        }
        # True when the call names no instance profile
        Null = { "ec2:InstanceProfile" = "true" }
      }
    },
    {
      # Image builders: the same, but they may use the metadata service to set up
      Sid      = "LaunchImageBuilder"
      Effect   = "Allow"
      Action   = "ec2:RunInstances"
      Resource = "${local.ec2}:instance/*"
      Condition = {
        StringEquals = {
          "aws:RequestTag/project" = "no-way-out"
          "aws:RequestTag/layer"   = "image"
          "ec2:InstanceType"       = ["t2.micro", "t3.small"]
        }
        Null = { "ec2:InstanceProfile" = "true" }
      }
    },
    {
      Sid       = "LaunchWithTaggedDisk"
      Effect    = "Allow"
      Action    = "ec2:RunInstances"
      Resource  = "${local.ec2}:volume/*"
      Condition = { StringEquals = local.new_tags }
    },

    # --- Creating networks and images, and tagging them

    {
      Sid    = "CreateOnlyWithTags"
      Effect = "Allow"
      Action = [for name in local.create_actions : "ec2:${name}"]
      Resource = [
        "${local.ec2}:dhcp-options/*",
        "${local.ec2}:instance-connect-endpoint/*",
        "${local.ec2}:internet-gateway/*",
        "${local.ec2}:route-table/*",
        "${local.ec2}:security-group/*",
        "${local.ec2}:security-group-rule/*",
        "${local.ec2}:subnet/*",
        "${local.ec2}:vpc/*",
        "${local.ec2_images}image/*",
        "${local.ec2_images}snapshot/*",
      ]
      Condition = { StringEquals = local.new_tags }
    },
    {
      # New things may only go inside our own networks, never the default VPC or
      # the listener's. No key pair or launch template is listed, so none can be used.
      Sid    = "CreateInsideTaggedNetworks"
      Effect = "Allow"
      Action = [
        "ec2:CreateInstanceConnectEndpoint",
        "ec2:CreateNetworkInterface",
        "ec2:CreateRouteTable",
        "ec2:CreateSecurityGroup",
        "ec2:CreateSubnet",
        "ec2:RunInstances",
      ]
      Resource = [
        "${local.ec2}:security-group/*",
        "${local.ec2}:subnet/*",
        "${local.ec2}:vpc/*",
      ]
      Condition = { StringEquals = local.existing_tags }
    },
    {
      # ec2:CreateAction exists only while another call is creating the resource.
      # A plain CreateTags call is refused, so the operator cannot tag the
      # listener, or anything else that exists, to make it deletable.
      Sid      = "TagOnlyWhileCreating"
      Effect   = "Allow"
      Action   = "ec2:CreateTags"
      Resource = "arn:aws:ec2:us-east-1:*:*/*"
      Condition = {
        StringEquals = merge(local.new_tags, {
          "ec2:CreateAction" = concat(local.create_actions, ["RunInstances"])
        })
      }
    },

    # --- Changing and deleting

    {
      # ModifyInstanceAttribute and ModifyInstanceMetadataOptions are left out on
      # purpose: they could change the size or turn the metadata service back on.
      Sid    = "ChangeOrDeleteTagged"
      Effect = "Allow"
      Action = [
        "ec2:AssociateDhcpOptions",
        "ec2:AssociateRouteTable",
        "ec2:AttachInternetGateway",
        "ec2:AuthorizeSecurityGroupEgress",
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:CreateImage",
        "ec2:CreateRoute",
        "ec2:DeleteDhcpOptions",
        "ec2:DeleteInstanceConnectEndpoint",
        "ec2:DeleteInternetGateway",
        "ec2:DeleteRoute",
        "ec2:DeleteRouteTable",
        "ec2:DeleteSecurityGroup",
        "ec2:DeleteSnapshot",
        "ec2:DeleteSubnet",
        "ec2:DeleteVolume",
        "ec2:DeleteVpc",
        "ec2:DeregisterImage",
        "ec2:DetachInternetGateway",
        "ec2:DisassociateRouteTable",
        "ec2:GetConsoleOutput",
        "ec2:ModifySubnetAttribute",
        "ec2:ModifyVpcAttribute",
        "ec2:ReplaceRoute",
        "ec2:RevokeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupIngress",
        "ec2:StartInstances",
        "ec2:StopInstances",
        "ec2:TerminateInstances",
      ]
      Resource  = "*"
      Condition = { StringEquals = local.existing_tags }
    },

    # --- Cannot be limited by tag

    {
      # - image: public Ubuntu images do not carry our tags.
      # - network-interface: AWS makes these for machines and tunnel endpoints,
      #   and the AWS provider cannot tag them in the call that creates them.
      # Both are still limited: the subnet and security group must carry our tags.
      Sid    = "UntaggedPartsOfALaunch"
      Effect = "Allow"
      Action = ["ec2:CreateNetworkInterface", "ec2:RunInstances"]
      Resource = [
        "${local.ec2}:network-interface/*",
        "${local.ec2_images}image/*",
      ]
    },
    {
      # Before OpenTofu deletes our DHCP options it points our VPC back at the
      # AWS built-in set, called "default", which has no tags. The VPC must be ours.
      Sid      = "ReturnToDefaultDhcpOptions"
      Effect   = "Allow"
      Action   = "ec2:AssociateDhcpOptions"
      Resource = "${local.ec2}:dhcp-options/default"
    },
    {
      # EC2 Describe actions support no resource limits. They only read settings.
      Sid      = "SeeEc2"
      Effect   = "Allow"
      Action   = "ec2:Describe*"
      Resource = "*"
    },

    # --- Reaching machines

    {
      # AWS checks tags on the tunnel endpoint, not on the machine behind it. That
      # is enough: a lab's endpoint can only reach machines in its own network.
      Sid      = "TunnelToSshOnly"
      Effect   = "Allow"
      Action   = "ec2-instance-connect:OpenTunnel"
      Resource = "${local.ec2}:instance-connect-endpoint/*"
      Condition = {
        StringEquals  = local.existing_tags
        NumericEquals = { "ec2-instance-connect:remotePort" = "22" }
      }
    },
    {
      # Signs the short-lived SSH certificates. AWS's own key policy lets anyone who
      # may read the parameter decrypt it, so no KMS permission is needed.
      Sid      = "ReadSshCaKey"
      Effect   = "Allow"
      Action   = "ssm:GetParameter"
      Resource = "arn:aws:ssm:us-east-1:${data.aws_caller_identity.current.account_id}:parameter/no-way-out/ssh-ca"
    },

    # --- Files

    {
      # Delete is needed to release the state lock. Old versions cannot be deleted.
      Sid    = "OwnFiles"
      Effect = "Allow"
      Action = ["s3:DeleteObject", "s3:GetObject", "s3:PutObject"]
      Resource = flatten([
        for bucket in aws_s3_bucket.this : [
          for layer in local.operator_layers : "${bucket.arn}/${layer}/*"
        ]
      ])
    },
    {
      # Shows file names, not contents, in both buckets. Without it S3 answers "access
      # denied" instead of "not found", and the first init of a new layer fails.
      Sid      = "ListFiles"
      Effect   = "Allow"
      Action   = "s3:ListBucket"
      Resource = [for bucket in aws_s3_bucket.this : bucket.arn]
    },

    # --- Hard stops. A Deny wins over any Allow added later by mistake.

    {
      Sid       = "DenyOtherRegions"
      Effect    = "Deny"
      Action    = "*"
      Resource  = "*"
      Condition = { StringNotEquals = { "aws:RequestedRegion" = "us-east-1" } }
    },
    {
      Sid    = "DenyAccountAndIdentity"
      Effect = "Deny"
      Action = [
        "account:*",
        "billing:*",
        "budgets:*",
        "iam:*",
        "organizations:*",
        "sts:AssumeRole*",
      ]
      Resource = "*"
    },
  ]
}

resource "aws_iam_role_policy" "operator" {
  name = "labs-and-images"
  role = aws_iam_role.operator.name

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.operator_statements
  })
}
