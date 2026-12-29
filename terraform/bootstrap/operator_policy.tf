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

  # Each call that creates something, and the kinds of thing it creates
  creates = {
    AuthorizeSecurityGroupEgress  = ["security-group-rule"]
    AuthorizeSecurityGroupIngress = ["security-group-rule"]
    CreateDhcpOptions             = ["dhcp-options"]
    CreateImage                   = ["image", "snapshot"]
    CreateInstanceConnectEndpoint = ["instance-connect-endpoint"]
    CreateInternetGateway         = ["internet-gateway"]
    CreateRouteTable              = ["route-table"]
    CreateSecurityGroup           = ["security-group"]
    CreateSubnet                  = ["subnet"]
    CreateVpc                     = ["vpc"]
  }

  # One statement per call, so the tags sent for a new thing never count as
  # permission to use the existing network or firewall it goes into.
  create_statements = [
    for action, kinds in local.creates : {
      Sid    = "Tagged${action}"
      Effect = "Allow"
      Action = "ec2:${action}"
      # The account part is * because images and snapshots have none in their ARN
      Resource  = [for kind in kinds : "arn:aws:ec2:us-east-1:*:${kind}/*"]
      Condition = { StringEquals = local.new_tags }
    }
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
      # The one exception, for the planted leak metadata-on. AWS checks the tag that the
      # launch itself sends. terraform/lab sends it only for this leak, so a machine of a
      # normal lab is refused. And the operator can never take the tag off again. If one
      # got into a normal lab anyway, the settings check would block that lab.
      Sid      = "LaunchMetadataLeak"
      Effect   = "Allow"
      Action   = "ec2:RunInstances"
      Resource = "${local.ec2}:instance/*"
      Condition = {
        StringEquals = {
          "aws:RequestTag/project" = "no-way-out"
          "aws:RequestTag/layer"   = "lab"
          "aws:RequestTag/leak"    = "metadata-on"
          "ec2:InstanceType"       = ["t2.micro", "t3.small"]
          "ec2:MetadataHttpTokens" = "required"
        }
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
      # Disk limits are about cost: the account's vCPU limit does not cover disks,
      # and io1 and io2 disks can cost far more than the machine. So can extra gp3
      # speed: 3000 IOPS and 125 MiB/s are included in the price.
      Sid      = "LaunchWithSmallTaggedDisk"
      Effect   = "Allow"
      Action   = "ec2:RunInstances"
      Resource = "${local.ec2}:volume/*"
      Condition = {
        StringEquals          = merge(local.new_tags, { "ec2:VolumeType" = "gp3" })
        NumericLessThanEquals = { "ec2:VolumeSize" = "30" }
        # IfExists, because a launch that does not ask for a speed may not send one
        NumericLessThanEqualsIfExists = {
          "ec2:VolumeIops"       = "3000"
          "ec2:VolumeThroughput" = "125"
        }
      }
    },

    # --- Creating networks and images (create_statements above), and tagging them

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
          "ec2:CreateAction" = concat(keys(local.creates), ["RunInstances"])
        })
      }
    },
    {
      # An Instance Connect Endpoint makes its own network interface and puts an AWS
      # tag on it, not ours. As above, this works only while it is being created.
      Sid       = "TagTunnelInterfaceWhileCreating"
      Effect    = "Allow"
      Action    = "ec2:CreateTags"
      Resource  = "${local.ec2}:network-interface/*"
      Condition = { StringEquals = { "ec2:CreateAction" = "CreateNetworkInterface" } }
    },

    # --- Changing and deleting

    {
      # ModifyInstanceMetadataOptions is left out on purpose: it could turn the
      # metadata service back on. ModifyInstanceAttribute has its own rule below.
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
    {
      # Lab machines terminate when they power off. The AWS provider sets this with
      # a second call right after launch. Every other attribute, such as the size,
      # stays blocked.
      Sid      = "TerminateOnShutdown"
      Effect   = "Allow"
      Action   = "ec2:ModifyInstanceAttribute"
      Resource = "${local.ec2}:instance/*"
      Condition = {
        StringEquals = merge(local.existing_tags, {
          "ec2:Attribute/InstanceInitiatedShutdownBehavior" = "terminate"
        })
      }
    },

    # --- Cannot be limited by tag

    {
      # AWS makes a network interface for each machine, and the AWS provider cannot
      # tag it in the call that creates it. The subnet and security group must
      # still carry our tags. DenyExistingInterfaces below covers older interfaces.
      Sid      = "NetworkInterfaceOfALaunch"
      Effect   = "Allow"
      Action   = "ec2:RunInstances"
      Resource = "${local.ec2}:network-interface/*"
    },
    {
      # Public Ubuntu images do not carry our tags
      Sid       = "LaunchPublicImage"
      Effect    = "Allow"
      Action    = "ec2:RunInstances"
      Resource  = "arn:aws:ec2:us-east-1::image/*"
      Condition = { Bool = { "ec2:Public" = "true" } }
    },
    {
      # Private images must be ours. The account may hold older ones.
      Sid       = "LaunchOwnImage"
      Effect    = "Allow"
      Action    = "ec2:RunInstances"
      Resource  = "arn:aws:ec2:us-east-1::image/*"
      Condition = { StringEquals = local.existing_tags }
    },
    {
      # Creating an Instance Connect Endpoint needs this. An interface made on its own
      # has none of our tags, so the operator could not delete it.
      Sid      = "NetworkInterfaceForTunnelEndpoint"
      Effect   = "Allow"
      Action   = "ec2:CreateNetworkInterface"
      Resource = "${local.ec2}:network-interface/*"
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
      # Most EC2 Describe actions support no resource limits. They read settings.
      # The two that read startup scripts are denied below.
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
      # A new interface is checked as "network-interface/*", an existing one by its
      # ID. An existing one could put a machine in the listener's or an older network.
      Sid      = "DenyExistingInterfaces"
      Effect   = "Deny"
      Action   = "ec2:RunInstances"
      Resource = "${local.ec2}:network-interface/eni-*"
    },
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
    Statement = concat(local.create_statements, local.operator_statements, local.deny_other_user_data)
  })
}
