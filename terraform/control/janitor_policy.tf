# What the janitor may do. It can delete things in every lab, so the tag conditions
# below are what protects the older things in this account, even from a bug in our code.
#
# Which action supports tags comes from the AWS service authorization reference:
# https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonec2.html
# A Go test compares the EC2 actions here with the calls in internal/sweep.
resource "aws_iam_role_policy" "janitor" {
  name = "delete-labs"
  role = aws_iam_role.janitor.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # AWS offers no tag or resource limit for these. They read settings only.
        Sid    = "SeeEc2"
        Effect = "Allow"
        Action = [
          "ec2:DescribeAddresses",
          "ec2:DescribeDhcpOptions",
          "ec2:DescribeImages",
          "ec2:DescribeInstanceConnectEndpoints",
          "ec2:DescribeInstances",
          "ec2:DescribeInternetGateways",
          "ec2:DescribeNatGateways",
          "ec2:DescribeNetworkInsightsAccessScopeAnalyses",
          "ec2:DescribeNetworkInsightsAccessScopes",
          "ec2:DescribeNetworkInterfaces",
          "ec2:DescribeRouteTables",
          "ec2:DescribeSecurityGroupRules",
          "ec2:DescribeSecurityGroups",
          "ec2:DescribeSnapshots",
          "ec2:DescribeSubnets",
          "ec2:DescribeVolumes",
          "ec2:DescribeVpcEndpoints",
          "ec2:DescribeVpcPeeringConnections",
          "ec2:DescribeVpcs",
        ]
        Resource = "*"
      },
      {
        # Every one of these checks the tags of the thing itself. For a firewall rule
        # that is its group. So an untagged network interface is refused, also inside
        # a lab: IAM cannot tell whose network it is in. Then the timer sends an alert.
        Sid    = "DeleteLabThings"
        Effect = "Allow"
        Action = [
          "ec2:DeleteDhcpOptions",
          "ec2:DeleteInternetGateway",
          "ec2:DeleteNetworkInsightsAccessScope",
          "ec2:DeleteNetworkInsightsAccessScopeAnalysis",
          "ec2:DeleteNetworkInterface",
          "ec2:DeleteRouteTable",
          "ec2:DeleteSecurityGroup",
          "ec2:DeleteSubnet",
          "ec2:DeleteVolume",
          "ec2:DeleteVpc",
          "ec2:DeleteVpcPeeringConnection",
          "ec2:DetachInternetGateway",
          "ec2:RevokeSecurityGroupEgress",
          "ec2:RevokeSecurityGroupIngress",
          "ec2:TerminateInstances",
        ]
        Resource = "arn:aws:ec2:us-east-1:${local.account}:*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/project" = "no-way-out"
            "aws:ResourceTag/layer"   = "lab"
          }
        }
      },
      {
        # Every lab has a route in the hub's table, which stays. A route has no tags, and
        # IAM has no condition for where it leads. So only our code protects the routes of
        # other labs. The janitor cannot add a route, so it can cut labs off but not
        # connect anything.
        Sid      = "DeleteRoutesInTheHub"
        Effect   = "Allow"
        Action   = "ec2:DeleteRoute"
        Resource = "arn:aws:ec2:us-east-1:${local.account}:route-table/*"
        Condition = {
          StringEquals = {
            "aws:ResourceTag/project" = "no-way-out"
            "aws:ResourceTag/layer"   = "hub"
          }
        }
      },
      {
        # S3 needs GetObject as well for a delete that names the exact version
        Sid      = "FreeSlot"
        Effect   = "Allow"
        Action   = ["s3:DeleteObject", "s3:GetObject"]
        Resource = "arn:aws:s3:::${var.data_bucket}/lab/slots/*"
      },
      {
        Sid      = "ReadBaseline"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:aws:s3:::${var.data_bucket}/control/*"
      },
      {
        # Shows file names, not contents. Without it S3 answers "access denied"
        # instead of "not found", and a free slot would look like an error.
        Sid      = "TellMissingFromDenied"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = "arn:aws:s3:::${var.data_bucket}"
      },
      {
        Sid      = "SendAlerts"
        Effect   = "Allow"
        Action   = "sns:Publish"
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Sid      = "WriteLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.janitor.arn}:*"
      },
    ]
  })
}
