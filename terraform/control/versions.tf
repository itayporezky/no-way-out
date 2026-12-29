# The control layer: the timer that deletes labs, and the hourly check. It stays up
# between labs and costs practically nothing while idle. docs/deletion.md explains it.
terraform {
  # True for both tools: OpenTofu 1.12 and current Terraform
  required_version = ">= 1.12.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.75.0"
    }
  }

  # The bucket name is not in git, so 'tofu init' gets it as an argument
  backend "s3" {
    key          = "control/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = {
      project = "no-way-out"
      layer   = "control"
    }
  }
}

data "aws_caller_identity" "current" {}

locals {
  account = data.aws_caller_identity.current.account_id
}
