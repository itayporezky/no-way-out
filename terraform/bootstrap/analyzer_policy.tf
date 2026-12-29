# What range-operator needs for the second opinion of AWS Network Access Analyzer. The
# seal test makes a question (an "access scope") and an analysis for every lab, and both
# get the lab's tags. docs/analyzer.md explains it.
#
# A managed policy, because all inline policies of one role share 10240 characters and
# operator_policy.tf needs most of them. A managed one has 6144 of its own:
# https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html

locals {
  analyzer_scopes   = "${local.ec2}:network-insights-access-scope/*"
  analyzer_analyses = "${local.ec2}:network-insights-access-scope-analysis/*"

  # Tags sent with the call, and tags that are already there. Labs only, not images.
  analyzer_new_tags      = { "aws:RequestTag/project" = "no-way-out", "aws:RequestTag/layer" = "lab" }
  analyzer_existing_tags = { "aws:ResourceTag/project" = "no-way-out", "aws:ResourceTag/layer" = "lab" }
}

resource "aws_iam_policy" "analyzer" {
  name        = "range-analyzer"
  description = "Ask AWS Network Access Analyzer about a lab"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "NewScope"
        Effect    = "Allow"
        Action    = "ec2:CreateNetworkInsightsAccessScope"
        Resource  = local.analyzer_scopes
        Condition = { StringEquals = local.analyzer_new_tags }
      },
      {
        # AWS checks a start twice: here the new analysis, and below the scope it is for
        Sid       = "NewAnalysis"
        Effect    = "Allow"
        Action    = "ec2:StartNetworkInsightsAccessScopeAnalysis"
        Resource  = local.analyzer_analyses
        Condition = { StringEquals = local.analyzer_new_tags }
      },
      {
        Sid    = "UseAndDeleteTagged"
        Effect = "Allow"
        Action = [
          "ec2:DeleteNetworkInsightsAccessScope",
          "ec2:DeleteNetworkInsightsAccessScopeAnalysis",
          "ec2:GetNetworkInsightsAccessScopeAnalysisFindings",
          "ec2:StartNetworkInsightsAccessScopeAnalysis",
        ]
        Resource  = [local.analyzer_scopes, local.analyzer_analyses]
        Condition = { StringEquals = local.analyzer_existing_tags }
      },
      {
        # As in operator_policy.tf: tags only while one of these two is being created
        Sid      = "TagWhileCreating"
        Effect   = "Allow"
        Action   = "ec2:CreateTags"
        Resource = [local.analyzer_scopes, local.analyzer_analyses]
        Condition = {
          StringEquals = merge(local.analyzer_new_tags, {
            "ec2:CreateAction" = ["CreateNetworkInsightsAccessScope", "StartNetworkInsightsAccessScopeAnalysis"]
          })
        }
      },
      {
        # The analyzer reads the network with the rights of whoever starts it. These have no
        # tag limit and read settings only. The list is AWS's own, without what labs cannot
        # have, and ec2:Describe* is in operator_policy.tf:
        # https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonVPCNetworkAccessAnalyzerFullAccessPolicy.html
        Sid    = "ReadByTheAnalyzer"
        Effect = "Allow"
        Action = [
          "directconnect:Describe*", # not in use, but without it every answer has a warning
          "ec2:GetManagedPrefixListEntries",
          "ec2:GetTransitGateway*",
          "ec2:SearchTransitGatewayRoutes",
          "elasticloadbalancing:Describe*",
          "network-firewall:Describe*",
          "network-firewall:List*",
          "tiros:CreateQuery",
          "tiros:GetQueryAnswer",
        ]
        Resource = "*"
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "analyzer" {
  role       = aws_iam_role.operator.name
  policy_arn = aws_iam_policy.analyzer.arn
}
